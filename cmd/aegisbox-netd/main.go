//go:debug tlskex=no256ecc

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/bonjoski/aegisbox/pkg/ipc"
	ipcv1 "github.com/bonjoski/aegisbox/pkg/ipc/v1"
	"github.com/bonjoski/aegisbox/pkg/version"
	"google.golang.org/grpc"
)

func defaultNetdSocketPath() string {
	if runtime.GOOS == "linux" {
		return "/run/aegisbox/aegisbox-netd.sock"
	}
	return "/var/run/aegisbox/aegisbox-netd.sock"
}

func main() {
	socketPathFlag := flag.String("socket-path", defaultNetdSocketPath(), "Path to the root-owned privileged netd Unix socket or Windows pipe")
	foregroundFlag := flag.Bool("foreground", false, "Run in foreground with verbose standard logging")
	versionFlag := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *versionFlag {
		fmt.Printf("aegisbox-netd %s (Privileged Network Helper)\n", version.Version)
		os.Exit(0)
	}

	socketPath := *socketPathFlag
	if *foregroundFlag {
		log.Printf("[INFO] Initializing aegisbox-netd %s...", version.Version)
	}

	// 1. Initialize gRPC server with shared hardened limits
	grpcServer := grpc.NewServer(ipc.DefaultGRPCServerOptions()...)
	netdServer := NewNetdServer()
	ipcv1.RegisterAegisboxNetdServiceServer(grpcServer, netdServer)

	// 2. Bind secure listener
	listener, err := ipc.ListenSecureIPC(socketPath)
	if err != nil {
		log.Fatalf("[FATAL] Failed to bind privileged listener on %s: %v", socketPath, err)
	}
	defer listener.Close()

	if *foregroundFlag {
		log.Printf("[INFO] aegisbox-netd listening on %s", socketPath)
	}

	serverErr := make(chan error, 1)
	go func() {
		if err := grpcServer.Serve(listener); err != nil {
			serverErr <- err
		}
	}()

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := waitForNetdSignalOrError(sigCtx, serverErr); err != nil {
		stop()
		log.Fatalf("[FATAL] Server runtime error: %v", err)
	}
	stop()
	if *foregroundFlag {
		log.Printf("[INFO] Received shutdown signal, shutting down...")
	}

	timer := time.AfterFunc(5*time.Second, grpcServer.Stop)
	grpcServer.GracefulStop()
	timer.Stop()
	if err := ipc.RemoveConfinedFile(socketPath); err != nil && !os.IsNotExist(err) {
		log.Printf("[WARN] Failed to unlink socket %s: %v", socketPath, err)
	}

	if *foregroundFlag {
		log.Printf("[INFO] aegisbox-netd shutdown complete.")
	}
}

func waitForNetdSignalOrError(ctx context.Context, serverErr <-chan error) error {
	select {
	case <-ctx.Done():
		return nil
	case err := <-serverErr:
		return err
	}
}
