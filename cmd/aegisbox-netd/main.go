//go:debug tlskex=no256ecc

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := runNetd(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func runNetd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("aegisbox-netd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	socketPathFlag := fs.String("socket-path", defaultNetdSocketPath(), "Path to the root-owned privileged netd Unix socket or Windows pipe")
	foregroundFlag := fs.Bool("foreground", false, "Run in foreground with verbose standard logging")
	versionFlag := fs.Bool("version", false, "Print version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *versionFlag {
		_, _ = fmt.Fprintf(stdout, "aegisbox-netd %s (Privileged Network Helper)\n", version.Version)
		return 0
	}

	socketPath := *socketPathFlag
	if *foregroundFlag {
		log.Printf("[INFO] Initializing aegisbox-netd %s...", version.Version)
	}

	grpcServer := grpc.NewServer(ipc.DefaultGRPCServerOptions()...)
	netdServer := NewNetdServer()
	ipcv1.RegisterAegisboxNetdServiceServer(grpcServer, netdServer)

	listener, err := ipc.ListenSecureIPC(socketPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "[FATAL] Failed to bind privileged listener on %s: %v\n", socketPath, err)
		return 1
	}
	defer func() { _ = listener.Close() }()

	if *foregroundFlag {
		log.Printf("[INFO] aegisbox-netd listening on %s", socketPath)
	}

	serverErr := make(chan error, 1)
	go func() {
		if err := grpcServer.Serve(listener); err != nil {
			serverErr <- err
		}
	}()

	if err := waitForNetdSignalOrError(ctx, serverErr); err != nil {
		_, _ = fmt.Fprintf(stderr, "[FATAL] Server runtime error: %v\n", err)
		return 1
	}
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
	return 0
}

func waitForNetdSignalOrError(ctx context.Context, serverErr <-chan error) error {
	select {
	case <-ctx.Done():
		return nil
	case err := <-serverErr:
		return err
	}
}
