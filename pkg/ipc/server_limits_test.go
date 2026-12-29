package ipc

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	ipcv1 "github.com/bonjoski/aegisbox/pkg/ipc/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type oversizedReplyDaemonServer struct {
	mockDaemonServer
}

func (m *oversizedReplyDaemonServer) Handshake(ctx context.Context, req *ipcv1.HandshakeRequest) (*ipcv1.HandshakeResponse, error) {
	if req.ClientVersion == "trigger-oversized-reply" {
		return &ipcv1.HandshakeResponse{
			SessionToken:  "tok",
			DaemonVersion: strings.Repeat("D", MaxGRPCMsgSize+1024),
		}, nil
	}
	return m.mockDaemonServer.Handshake(ctx, req)
}

func TestAdversarial_GRPCServerMessageSizeAndTimeoutLimits(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping unix domain socket test on windows")
	}
	if MaxGRPCMsgSize <= 0 || DefaultGRPCConnectionTimeout <= 0 || DefaultMaxConcurrentStreams == 0 {
		t.Fatalf("expected positive gRPC bounds, got max=%d timeout=%v streams=%d",
			MaxGRPCMsgSize, DefaultGRPCConnectionTimeout, DefaultMaxConcurrentStreams)
	}

	tempDir, err := os.MkdirTemp("", "aglim_*")
	if err != nil {
		t.Fatalf("os.MkdirTemp: %v", err)
	}
	defer os.RemoveAll(tempDir)
	sockPath := filepath.Join(tempDir, "lim.sock")
	ln, err := ListenSecureIPC(sockPath)
	if err != nil {
		t.Fatalf("ListenSecureIPC: %v", err)
	}
	defer ln.Close()

	tokens := NewTokenStore(time.Hour)
	srv := NewServer(tokens)
	srv.RegisterDaemonService(&oversizedReplyDaemonServer{mockDaemonServer: mockDaemonServer{tokens: tokens}})

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	defer srv.GracefulStop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Dial with a larger client recv limit so oversized-reply rejection MUST come from the server's MaxSendMsgSize.
	rawConn, err := grpc.DialContext(ctx, "passthrough:///aegisboxd",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return DialSecureIPC(ctx, sockPath)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(MaxGRPCMsgSize*2),
			grpc.MaxCallSendMsgSize(MaxGRPCMsgSize*2),
		),
		grpc.WithBlock(),
	)
	if err != nil {
		t.Fatalf("raw grpc dial: %v", err)
	}
	defer rawConn.Close()
	rawClient := ipcv1.NewAegisboxDaemonServiceClient(rawConn)

	// 1. Oversized inbound message (> MaxGRPCMsgSize) must be rejected by server MaxRecvMsgSize.
	_, err = rawClient.Handshake(ctx, &ipcv1.HandshakeRequest{
		ClientVersion:  strings.Repeat("X", MaxGRPCMsgSize+1024),
		ClientPid:      1,
		ClientPlatform: runtime.GOOS,
	})
	st, ok := status.FromError(err)
	if !ok || st.Code() != codes.ResourceExhausted || !strings.Contains(st.Message(), "received message larger than max") {
		t.Fatalf("expected server MaxRecvMsgSize ResourceExhausted, got %v", err)
	}

	// 2. Oversized outbound message (> MaxGRPCMsgSize) must be rejected by server MaxSendMsgSize (not client recv limit).
	_, err = rawClient.Handshake(ctx, &ipcv1.HandshakeRequest{
		ClientVersion:  "trigger-oversized-reply",
		ClientPid:      1,
		ClientPlatform: runtime.GOOS,
	})
	st, ok = status.FromError(err)
	if !ok || st.Code() != codes.ResourceExhausted || !strings.Contains(st.Message(), "trying to send message larger than max") {
		t.Fatalf("expected server MaxSendMsgSize ResourceExhausted ('trying to send message larger than max'), got %v", err)
	}

	// 3. Normal handshake and heartbeat via standard Client still succeed.
	client, err := NewClient(ctx, sockPath)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()
	if _, err := client.Authenticate(ctx, "v1.0.0"); err != nil {
		t.Fatalf("normal Authenticate failed: %v", err)
	}
	if hb, err := client.Heartbeat(ctx); err != nil || !hb.IsHealthy {
		t.Fatalf("normal Heartbeat failed: hb=%v err=%v", hb, err)
	}
}

type blockingHeartbeatServer struct {
	mockDaemonServer
	entered chan struct{}
	release chan struct{}
}

func (b *blockingHeartbeatServer) Heartbeat(ctx context.Context, req *ipcv1.HeartbeatRequest) (*ipcv1.HeartbeatResponse, error) {
	close(b.entered)
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return b.mockDaemonServer.Heartbeat(ctx, req)
}

func TestAdversarial_IPCServerStopInterruptsGracefulStop(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping unix domain socket test on windows")
	}
	tempDir, err := os.MkdirTemp("", "agstop_*")
	if err != nil {
		t.Fatalf("os.MkdirTemp: %v", err)
	}
	defer os.RemoveAll(tempDir)
	sockPath := filepath.Join(tempDir, "stop.sock")
	ln, err := ListenSecureIPC(sockPath)
	if err != nil {
		t.Fatalf("ListenSecureIPC: %v", err)
	}
	defer ln.Close()

	tokens := NewTokenStore(time.Hour)
	srv := NewServer(tokens)
	entered := make(chan struct{})
	release := make(chan struct{})
	srv.RegisterDaemonService(&blockingHeartbeatServer{
		mockDaemonServer: mockDaemonServer{tokens: tokens},
		entered:          entered,
		release:          release,
	})

	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(ln) }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := NewClient(ctx, sockPath)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()
	if _, err := client.Authenticate(ctx, "v1.0.0"); err != nil {
		t.Fatalf("Authenticate: %v", err)
	}

	rpcDone := make(chan error, 1)
	go func() {
		_, err := client.Heartbeat(ctx)
		rpcDone <- err
	}()
	<-entered

	// GracefulStop blocks while RPC is in-flight; wait until listener stops accepting before calling Stop().
	gracefulDone := make(chan struct{})
	go func() {
		srv.GracefulStop()
		close(gracefulDone)
	}()

	// Wait until GracefulStop has closed the listening socket (proving it entered drain).
	pollDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(pollDeadline) {
		c, dialErr := DialSecureIPC(ctx, sockPath)
		if dialErr != nil {
			break
		}
		_ = c.Close()
		time.Sleep(5 * time.Millisecond)
	}

	// Second concurrent GracefulStop must not return before the in-flight RPC finishes draining.
	graceful2Done := make(chan struct{})
	go func() {
		srv.GracefulStop()
		close(graceful2Done)
	}()
	select {
	case <-graceful2Done:
		close(release)
		t.Fatal("second GracefulStop() returned before in-flight RPC drained")
	case <-time.After(30 * time.Millisecond):
	}

	stopDone := make(chan struct{})
	go func() {
		srv.Stop()
		close(stopDone)
	}()

	select {
	case <-stopDone:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("Stop() deadlocked waiting on s.mu held by GracefulStop()")
	}
	close(release)

	select {
	case <-gracefulDone:
	case <-time.After(3 * time.Second):
		t.Fatal("GracefulStop() did not finish after Stop()")
	}
	select {
	case <-graceful2Done:
	case <-time.After(3 * time.Second):
		t.Fatal("second GracefulStop() did not finish after Stop()")
	}
	<-rpcDone
	<-serveDone

	// Admin token file must not remain orphaned after Serve and Stop return.
	if _, statErr := os.Stat(filepath.Join(tempDir, "admin.token")); !os.IsNotExist(statErr) {
		t.Fatalf("expected admin.token to be cleaned up, stat err=%v", statErr)
	}
}

func TestAdversarial_IPCServerCleansAdminTokenOnEarlyStop(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping unix domain socket test on windows")
	}
	for i := 0; i < 10; i++ {
		tempDir, err := os.MkdirTemp("", "agtok_*")
		if err != nil {
			t.Fatalf("os.MkdirTemp: %v", err)
		}
		sockPath := filepath.Join(tempDir, "s.sock")
		ln, err := ListenSecureIPC(sockPath)
		if err != nil {
			_ = os.RemoveAll(tempDir)
			t.Fatalf("ListenSecureIPC: %v", err)
		}
		srv := NewServer(NewTokenStore(time.Hour))
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = srv.Serve(ln)
		}()
		srv.Stop()
		<-done
		_ = ln.Close()
		if _, statErr := os.Stat(filepath.Join(tempDir, "admin.token")); !os.IsNotExist(statErr) {
			_ = os.RemoveAll(tempDir)
			t.Fatalf("iter %d: admin.token leaked after concurrent Serve/Stop: %v", i, statErr)
		}
		_ = os.RemoveAll(tempDir)
	}
}
