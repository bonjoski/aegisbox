package proxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAdversarial_CredentialProxyServerTimeouts(t *testing.T) {
	p, err := NewCredentialProxy(Config{
		SessionID:   "timeout-check",
		HostSecrets: map[string]string{"OPENAI_API_KEY": "sk-test-123"},
	})
	if err != nil {
		t.Fatalf("NewCredentialProxy: %v", err)
	}
	defer func() { _ = p.Close() }()

	s := p.server
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.WriteTimeout <= 0 || s.IdleTimeout <= 0 || s.MaxHeaderBytes <= 0 {
		t.Fatalf("incomplete http.Server hardening: ReadHeaderTimeout=%v ReadTimeout=%v WriteTimeout=%v IdleTimeout=%v MaxHeaderBytes=%d",
			s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout, s.IdleTimeout, s.MaxHeaderBytes)
	}
}

func TestAdversarial_CredentialProxyCloseBeforeStart(t *testing.T) {
	p, err := NewCredentialProxy(Config{
		SessionID:   "close-before-start",
		HostSecrets: map[string]string{"OPENAI_API_KEY": "sk-test-123"},
	})
	if err != nil {
		t.Fatalf("NewCredentialProxy: %v", err)
	}
	addr := p.listener.Addr().String()
	if err = p.Close(); err != nil {
		t.Fatalf("Close before Start returned error: %v", err)
	}
	conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("listener FD leaked after Close() before Start() on %s", addr)
	}
}

func TestAdversarial_CredentialProxyMaxHeaderAndSlowloris(t *testing.T) {
	p, err := NewCredentialProxy(Config{
		SessionID:   "slowloris-check",
		HostSecrets: map[string]string{"OPENAI_API_KEY": "sk-test-123"},
	})
	if err != nil {
		t.Fatalf("NewCredentialProxy: %v", err)
	}
	p.server.ReadHeaderTimeout = 80 * time.Millisecond
	p.Start()
	defer func() { _ = p.Close() }()

	// 1. Slowloris partial header must be closed promptly.
	conn, err := net.DialTimeout("tcp", p.addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte("POST /openai/v1/chat/completions HTTP/1.1\r\nHost: " + p.addr + "\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
	buf := make([]byte, 64)
	var ne net.Error
	if _, err = conn.Read(buf); err == nil {
		t.Fatal("expected stalled header connection to be closed")
	} else if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("Slowloris connection was not dropped by ReadHeaderTimeout: %v", err)
	}

	// 2. Oversized header (> 64 KiB MaxHeaderBytes) must return HTTP 431.
	hConn, err := net.DialTimeout("tcp", p.addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hConn.Close() }()
	_, _ = hConn.Write([]byte("GET / HTTP/1.1\r\nHost: " + p.addr + "\r\nX-Pad: " + strings.Repeat("P", 70*1024) + "\r\n\r\n"))
	_ = hConn.SetReadDeadline(time.Now().Add(time.Second))
	statusLine, err := bufio.NewReader(hConn).ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "431") {
		t.Fatalf("expected HTTP 431 for oversized header, got status=%q err=%v", statusLine, err)
	}
}

func TestAdversarial_CredentialProxyServeErrorPropagation(t *testing.T) {
	p, err := NewCredentialProxy(Config{
		SessionID:   "serve-err-check",
		HostSecrets: map[string]string{"OPENAI_API_KEY": "sk-test-123"},
	})
	if err != nil {
		t.Fatalf("NewCredentialProxy: %v", err)
	}
	if p.Errors() == nil {
		t.Fatal("expected non-nil Errors() channel")
	}
	p.Start()
	// Force unexpected listener closure before Close() to verify Serve error propagation.
	_ = p.listener.Close()

	select {
	case serveErr := <-p.Errors():
		if serveErr == nil {
			t.Fatal("expected non-nil error from Errors() after forced listener close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Serve error propagation")
	}
	_ = p.Close()
}

func TestAdversarial_CredentialProxyConcurrentStartAndClose(t *testing.T) {
	for i := 0; i < 50; i++ {
		p, err := NewCredentialProxy(Config{
			SessionID:   "concurrent-start-close",
			HostSecrets: map[string]string{"OPENAI_API_KEY": "sk-test-123"},
		})
		if err != nil {
			t.Fatalf("NewCredentialProxy: %v", err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			p.Start()
		}()
		_ = p.Close()
		<-done
	}
}

type countingRoundTripper struct {
	calls atomic.Int64
}

func (c *countingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	c.calls.Add(1)
	if req.Body != nil {
		if _, err := io.Copy(io.Discard, req.Body); err != nil {
			return nil, err
		}
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
	}, nil
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestAdversarial_CredentialProxyMaxRequestBody(t *testing.T) {
	const maxBody int64 = 32 << 20
	rt := &countingRoundTripper{}
	p, err := NewCredentialProxy(Config{
		SessionID:   "max-body-check",
		HostSecrets: map[string]string{"OPENAI_API_KEY": "sk-test-123"},
		Transport:   rt,
	})
	if err != nil {
		t.Fatalf("NewCredentialProxy: %v", err)
	}
	defer func() { _ = p.Close() }()

	// 1. Known Content-Length > 32 MiB must return HTTP 413 without dialing upstream.
	req1 := httptest.NewRequest(http.MethodPost, "/openai/v1/chat/completions", io.LimitReader(zeroReader{}, maxBody+1))
	req1.Header.Set("Authorization", "Bearer "+p.ProxyToken())
	req1.ContentLength = maxBody + 1
	rec1 := httptest.NewRecorder()
	p.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("known Content-Length > 32 MiB: got status %d, want %d", rec1.Code, http.StatusRequestEntityTooLarge)
	}
	if got := rt.calls.Load(); got != 0 {
		t.Fatalf("known Content-Length > 32 MiB: upstream RoundTrip called %d times, want 0", got)
	}

	// 2. Unknown/chunked Content-Length streaming > 32 MiB must return HTTP 413 (not 502).
	req2 := httptest.NewRequest(http.MethodPost, "/openai/v1/chat/completions", io.LimitReader(zeroReader{}, maxBody+1))
	req2.Header.Set("Authorization", "Bearer "+p.ProxyToken())
	req2.ContentLength = -1
	rec2 := httptest.NewRecorder()
	p.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked body > 32 MiB: got status %d, want %d (body=%s)", rec2.Code, http.StatusRequestEntityTooLarge, rec2.Body.String())
	}
	if got := rt.calls.Load(); got != 1 {
		t.Fatalf("chunked body > 32 MiB: upstream RoundTrip called %d times, want 1", got)
	}
}

type failingRoundTripper struct {
	err error
}

func (f failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, f.err
}

func TestAdversarial_CredentialProxyUpstreamErrorRedactsQueryKey(t *testing.T) {
	canary := strings.Join([]string{"canary", "query", "val", "9f8e7d6c"}, "-")
	p, err := NewCredentialProxy(Config{
		SessionID:   "redact-query-err",
		HostSecrets: map[string]string{EnvGeminiAPIKey: canary},
		Transport:   failingRoundTripper{err: errors.New("dial tcp: connection refused")},
	})
	if err != nil {
		t.Fatalf("NewCredentialProxy: %v", err)
	}
	defer func() { _ = p.Close() }()

	req := httptest.NewRequest(http.MethodPost, "/gemini/v1beta/models/gemini-pro:generateContent?key="+p.ProxyToken(), strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected HTTP 502, got %d (body=%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), canary) {
		t.Fatalf("502 response leaked query credential: %s", rec.Body.String())
	}
}

func TestAdversarial_CredentialProxyMaxRequestBodyExactBoundaryAndChunkedTCP(t *testing.T) {
	const maxBody int64 = 32 << 20
	rt := &countingRoundTripper{}
	p, err := NewCredentialProxy(Config{
		SessionID:   "max-body-boundary-tcp",
		HostSecrets: map[string]string{"OPENAI_API_KEY": "sk-test-123"},
		Transport:   rt,
	})
	if err != nil {
		t.Fatalf("NewCredentialProxy: %v", err)
	}
	p.Start()
	defer func() { _ = p.Close() }()

	// 1. Exact ContentLength == 32<<20 must be allowed (non-413).
	reqExact := httptest.NewRequest(http.MethodPost, "/openai/v1/chat/completions", io.LimitReader(zeroReader{}, maxBody))
	reqExact.Header.Set("Authorization", "Bearer "+p.ProxyToken())
	reqExact.ContentLength = maxBody
	recExact := httptest.NewRecorder()
	p.ServeHTTP(recExact, reqExact)
	if recExact.Code == http.StatusRequestEntityTooLarge || recExact.Code != http.StatusOK {
		t.Fatalf("exact 32 MiB Content-Length: got status %d, want %d", recExact.Code, http.StatusOK)
	}
	if got := rt.calls.Load(); got != 1 {
		t.Fatalf("exact 32 MiB Content-Length: upstream RoundTrip called %d times, want 1", got)
	}

	// 2. Real chunked (32<<20)+1 streamed over loopback TCP must return HTTP 413 (not 502).
	client := &http.Client{Timeout: 15 * time.Second}
	tcpReq, err := http.NewRequest(http.MethodPost, p.BaseURL()+"/openai/v1/chat/completions", io.LimitReader(zeroReader{}, maxBody+1))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	tcpReq.Header.Set("Authorization", "Bearer "+p.ProxyToken())
	tcpReq.ContentLength = -1

	resp, err := client.Do(tcpReq)
	if err != nil {
		t.Fatalf("chunked TCP request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		t.Fatalf("chunked TCP > 32 MiB: got status %d, want %d (body=%s)", resp.StatusCode, http.StatusRequestEntityTooLarge, string(body))
	}
}
