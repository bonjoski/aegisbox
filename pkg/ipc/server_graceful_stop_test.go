package ipc

import (
	"net"
	"testing"
	"time"
)

func TestServerGracefulStopWithTimeout(t *testing.T) {
	ts := NewTokenStore(time.Minute)
	srv := NewServer(ts)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer func() { _ = lis.Close() }()

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(lis)
	}()

	// Hold an open TCP connection so GracefulStop cannot drain immediately.
	conn, err := net.Dial("tcp", lis.Addr().String())
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer func() { _ = conn.Close() }()

	start := time.Now()
	srv.GracefulStopWithTimeout(30 * time.Millisecond)
	elapsed := time.Since(start)

	if elapsed > 1*time.Second {
		t.Fatalf("GracefulStopWithTimeout took too long (%v), expected bounded fallback to Stop()", elapsed)
	}

	select {
	case serveErr := <-serveDone:
		if serveErr != nil {
			t.Logf("Serve returned after GracefulStopWithTimeout: %v", serveErr)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Serve did not exit after GracefulStopWithTimeout")
	}
}
