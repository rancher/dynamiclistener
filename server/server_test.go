package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	assertPkg "github.com/stretchr/testify/assert"
)

const (
	// logWaitTimeout bounds how long a test waits for an asynchronously
	// written server log to show up, and logPollInterval how often it looks.
	logWaitTimeout  = 10 * time.Second
	logPollInterval = 10 * time.Millisecond

	// logSettleDelay is how long a test waits before asserting that a server
	// log was never written.
	logSettleDelay = 500 * time.Millisecond
)

type alwaysPanicHandler struct {
	msg string
}

func (z *alwaysPanicHandler) ServeHTTP(_ http.ResponseWriter, _ *http.Request) {
	panic(z.msg)
}

// safeWriter is used to allow writing to a buffer-based log in a web server
// and safely read from it in the client (i.e. this test code)
type safeWriter struct {
	writer *bytes.Buffer
	mutex  *sync.Mutex
}

func newSafeWriter(writer *bytes.Buffer, mutex *sync.Mutex) *safeWriter {
	return &safeWriter{writer: writer, mutex: mutex}
}

func (s *safeWriter) Write(p []byte) (n int, err error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.writer.Write(p)
}

func TestTLSHandshakeErrorWriter(t *testing.T) {
	tests := []struct {
		name                    string
		ignoreTLSHandshakeError bool
		message                 []byte
		expectedLevel           logrus.Level
	}{
		{
			name:          "TLS handshake error is logged as debug",
			message:       []byte("http: TLS handshake error: EOF"),
			expectedLevel: logrus.DebugLevel,
		},
		{
			name:          "other errors are logged as error",
			message:       []byte("some other server error"),
			expectedLevel: logrus.ErrorLevel,
		},
	}
	var baseLogLevel = logrus.GetLevel()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert := assertPkg.New(t)

			var buf bytes.Buffer
			logrus.SetOutput(&buf)
			logrus.SetLevel(logrus.DebugLevel)

			debugger := &TLSErrorDebugger{}
			n, err := debugger.Write(tt.message)

			assert.Nil(err)
			assert.Equal(len(tt.message), n)

			logOutput := buf.String()
			assert.Contains(logOutput, "level="+tt.expectedLevel.String())
			assert.Contains(logOutput, string(tt.message))
		})
	}
	logrus.SetLevel(baseLogLevel)
}

func TestHttpServerLogWithLogrus(t *testing.T) {
	assert := assertPkg.New(t)
	message := "debug-level writer"
	msg := fmt.Sprintf("panicking context: %s", message)
	var buf bytes.Buffer
	var mutex sync.Mutex
	safeWriter := newSafeWriter(&buf, &mutex)
	err := doRequest(safeWriter, 9012, message, logrus.ErrorLevel)
	assert.Nil(err)

	// ListenAndServe hands http.Server an ErrorLog backed by
	// logrus.Logger.WriterLevel, which is an *io.PipeWriter drained by a
	// background goroutine. The server's panic log therefore reaches the
	// logrus output some time after the client request has failed, so poll
	// for it instead of reading the buffer once.
	assert.Eventually(func() bool {
		mutex.Lock()
		defer mutex.Unlock()
		s := buf.String()
		return strings.Contains(s, msg) && strings.Contains(s, "panic serving 127.0.0.1")
	}, logWaitTimeout, logPollInterval, "server panic was never logged")
}

func TestHttpNoServerLogsWithLogrus(t *testing.T) {
	assert := assertPkg.New(t)

	message := "error-level writer"
	var buf bytes.Buffer
	var mutex sync.Mutex
	safeWriter := newSafeWriter(&buf, &mutex)
	err := doRequest(safeWriter, 9013, message, logrus.DebugLevel)
	assert.Nil(err)

	// Nothing to poll for here: give the asynchronous writer a chance to
	// emit before asserting that it never does.
	time.Sleep(logSettleDelay)

	mutex.Lock()
	s := buf.String()
	if len(s) > 0 {
		assert.NotContains(s, message)
	}
	mutex.Unlock()
}

func doRequest(safeWriter *safeWriter, httpPort int, message string, logLevel logrus.Level) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	host := "127.0.0.1"
	httpsPort := 0
	msg := fmt.Sprintf("panicking context: %s", message)
	handler := alwaysPanicHandler{msg: msg}
	listenOpts := &ListenOpts{
		BindHost:          host,
		DisplayServerLogs: logLevel == logrus.ErrorLevel,
	}

	logrus.StandardLogger().SetOutput(safeWriter)
	if err := ListenAndServe(ctx, httpsPort, httpPort, &handler, listenOpts); err != nil {
		return err
	}
	addr := fmt.Sprintf("%s:%d", host, httpPort)
	return makeTheHttpRequest(addr)
}

func makeTheHttpRequest(addr string) error {
	url := fmt.Sprintf("%s://%s/", "http", addr)

	waitTime := 10 * time.Millisecond
	totalTime := 0 * time.Millisecond
	const maxWaitTime = 10 * time.Second
	// Waiting for server to be ready..., max of maxWaitTime
	for {
		conn, err := net.Dial("tcp", addr)
		if err == nil {
			conn.Close()
			break
		} else if totalTime > maxWaitTime {
			return fmt.Errorf("timed out waiting for the server to start after %d msec", totalTime/1e6)
		}
		time.Sleep(waitTime)
		totalTime += waitTime
		waitTime += 10 * time.Millisecond
	}

	client := &http.Client{
		Timeout: 30 * time.Second,
	}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return fmt.Errorf("error creating request: %w", err)
	}
	resp, err := client.Do(req)
	if err == nil {
		return fmt.Errorf("server should have panicked on request")
	}
	if resp != nil {
		defer resp.Body.Close()
	}
	return nil
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// statusWithHeaderValues starts a plain HTTP server with opts and returns the
// status of a request carrying n separate values of the same header.
func statusWithHeaderValues(t *testing.T, opts *ListenOpts, n int) int {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	port := freePort(t)
	opts.BindHost = "127.0.0.1"
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})
	if err := ListenAndServe(ctx, 0, port, handler, opts); err != nil {
		t.Fatal(err)
	}

	return getWithHeaderValues(t, http.DefaultClient, fmt.Sprintf("http://127.0.0.1:%d/", port), n)
}

// statusWithHeaderValuesTLS is like statusWithHeaderValues but starts the HTTPS
// server, serving a generated self-signed certificate. With http2 the client
// negotiates HTTP/2 via ALPN, otherwise it is limited to HTTP/1.1.
func statusWithHeaderValuesTLS(t *testing.T, opts *ListenOpts, n int, http2 bool) int {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	cert, pool := selfSignedCert(t)
	port := freePort(t)
	opts.BindHost = "127.0.0.1"
	opts.NoRedirect = true
	opts.TLSListenerConfig.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}}
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})
	if err := ListenAndServe(ctx, port, 0, handler, opts); err != nil {
		t.Fatal(err)
	}

	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: pool},
		ForceAttemptHTTP2: http2,
	}
	if !http2 {
		transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	t.Cleanup(transport.CloseIdleConnections)

	return getWithHeaderValues(t, &http.Client{Transport: transport}, fmt.Sprintf("https://127.0.0.1:%d/", port), n)
}

func selfSignedCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// getWithHeaderValues sends a GET carrying n values of the same header,
// retrying until the server is accepting connections, and returns the status.
func getWithHeaderValues(t *testing.T, client *http.Client, url string, n int) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		req.Header.Add("Impersonate-Group", fmt.Sprintf("group-%d", i))
	}

	var resp *http.Response
	deadline := time.Now().Add(logWaitTimeout)
	for {
		resp, err = client.Do(req)
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(logPollInterval)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func TestMaxHeaderValueCountDefaultAllowsManyGroups(t *testing.T) {
	assertPkg.Equal(t, http.StatusOK,
		statusWithHeaderValues(t, &ListenOpts{}, 600))
}

func TestMaxHeaderValueCountDefaultRejectsFlood(t *testing.T) {
	assertPkg.Equal(t, http.StatusRequestHeaderFieldsTooLarge,
		statusWithHeaderValues(t, &ListenOpts{}, DefaultMaxHeaderValueCount+1))
}

func TestMaxHeaderValueCountOverride(t *testing.T) {
	assertPkg.Equal(t, http.StatusRequestHeaderFieldsTooLarge,
		statusWithHeaderValues(t, &ListenOpts{MaxHeaderValueCount: 100}, 150))
}

func TestMaxHeaderValueCountTLS(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		proto := map[bool]string{false: "http1", true: "http2"}[http2]
		t.Run(proto+"/default allows many groups", func(t *testing.T) {
			assertPkg.Equal(t, http.StatusOK,
				statusWithHeaderValuesTLS(t, &ListenOpts{}, 600, http2))
		})
		t.Run(proto+"/default rejects flood", func(t *testing.T) {
			assertPkg.Equal(t, http.StatusRequestHeaderFieldsTooLarge,
				statusWithHeaderValuesTLS(t, &ListenOpts{}, DefaultMaxHeaderValueCount+1, http2))
		})
		t.Run(proto+"/override", func(t *testing.T) {
			assertPkg.Equal(t, http.StatusRequestHeaderFieldsTooLarge,
				statusWithHeaderValuesTLS(t, &ListenOpts{MaxHeaderValueCount: 100}, 150, http2))
		})
	}
}
