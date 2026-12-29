package proxy

import (
	"bufio"
	"net"
	"strings"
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
	defer p.Close()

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
	if err := p.Close(); err != nil {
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
	defer p.Close()

	// 1. Slowloris partial header must be closed promptly.
	conn, err := net.DialTimeout("tcp", p.addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("POST /openai/v1/chat/completions HTTP/1.1\r\nHost: " + p.addr + "\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected stalled header connection to be closed")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("Slowloris connection was not dropped by ReadHeaderTimeout: %v", err)
	}

	// 2. Oversized header (> 64 KiB MaxHeaderBytes) must return HTTP 431.
	hConn, err := net.DialTimeout("tcp", p.addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer hConn.Close()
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
