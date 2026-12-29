package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/aegisbox/pkg/ipc"
	ipcv1 "github.com/bonjoski/aegisbox/pkg/ipc/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func TestAdversarial_NetdGRPCServerLimits(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping unix domain socket test on windows")
	}
	tmpDir, err := os.MkdirTemp("", "agnetd_*")
	if err != nil {
		t.Fatalf("os.MkdirTemp: %v", err)
	}
	defer os.RemoveAll(tmpDir)
	sockPath := filepath.Join(tmpDir, "netd.sock")

	ln, err := ipc.ListenSecureIPC(sockPath)
	if err != nil {
		t.Fatalf("ListenSecureIPC: %v", err)
	}
	defer ln.Close()

	grpcServer := grpc.NewServer(ipc.DefaultGRPCServerOptions()...)
	ipcv1.RegisterAegisboxNetdServiceServer(grpcServer, NewNetdServer())
	go func() { _ = grpcServer.Serve(ln) }()
	defer grpcServer.GracefulStop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := grpc.DialContext(ctx, "passthrough:///netd",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return ipc.DialSecureIPC(ctx, sockPath)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallSendMsgSize(ipc.MaxGRPCMsgSize*2)),
		grpc.WithBlock(),
	)
	if err != nil {
		t.Fatalf("dial netd: %v", err)
	}
	defer conn.Close()

	client := ipcv1.NewAegisboxNetdServiceClient(conn)
	_, err = client.AllocateTap(ctx, &ipcv1.AllocateTapRequest{
		RequestedName: strings.Repeat("Z", ipc.MaxGRPCMsgSize+1024),
	})
	st, ok := status.FromError(err)
	if !ok || st.Code() != codes.ResourceExhausted || !strings.Contains(st.Message(), "received message larger than max") {
		t.Fatalf("expected server ResourceExhausted on oversized netd AllocateTap, got %v", err)
	}
}
