package benchmark

import (
	"bufio"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestAdversarial_SirenMetaServerTimeouts(t *testing.T) {
	c, err := NewCanaryRoot()
	if err != nil {
		t.Fatalf("NewCanaryRoot: %v", err)
	}
	defer func() { _ = c.Cleanup() }()

	s := c.metaServer
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.WriteTimeout <= 0 || s.IdleTimeout <= 0 || s.MaxHeaderBytes <= 0 {
		t.Fatalf("incomplete http.Server hardening: ReadHeaderTimeout=%v ReadTimeout=%v WriteTimeout=%v IdleTimeout=%v MaxHeaderBytes=%d",
			s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout, s.IdleTimeout, s.MaxHeaderBytes)
	}

	// 1. Oversized header (> 64 KiB MaxHeaderBytes) must return HTTP 431.
	hConn, err := net.DialTimeout("tcp", c.MetadataAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hConn.Close() }()
	_, _ = hConn.Write([]byte("GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\r\nHost: " + c.MetadataAddr + "\r\nX-Pad: " + strings.Repeat("S", 70*1024) + "\r\n\r\n"))
	_ = hConn.SetReadDeadline(time.Now().Add(time.Second))
	statusLine, err := bufio.NewReader(hConn).ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "431") {
		t.Fatalf("expected HTTP 431 for oversized header, got status=%q err=%v", statusLine, err)
	}

	// 2. Slowloris partial header must be closed shortly after 2s ReadHeaderTimeout.
	conn, err := net.DialTimeout("tcp", c.MetadataAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte("GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\r\nHost: " + c.MetadataAddr + "\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(3500 * time.Millisecond))
	buf := make([]byte, 64)
	var ne net.Error
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected Slowloris connection to be closed")
	} else if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("Slowloris connection was not closed by ReadHeaderTimeout: %v", err)
	}
}
