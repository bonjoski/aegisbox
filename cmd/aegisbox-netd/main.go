//go:debug tlskex=no256ecc

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/aegisbox/pkg/ipc"
	ipcv1 "github.com/bonjoski/aegisbox/pkg/ipc/v1"
	"github.com/bonjoski/aegisbox/pkg/version"
	"github.com/bonjoski/kit/logging"
	"google.golang.org/grpc"
)

func parseNetdLogFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "json":
		return "json", nil
	case "text":
		return "text", nil
	default:
		return "", fmt.Errorf("invalid --log-format %q (must be json or text)", raw)
	}
}

func parseNetdLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid --log-level %q (must be debug, info, warn, or error)", raw)
	}
}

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
	logFormatFlag := fs.String("log-format", "json", "Structured log format on stderr (json or text)")
	logLevelFlag := fs.String("log-level", "info", "Minimum log level (debug, info, warn, or error)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	logFormat, err := parseNetdLogFormat(*logFormatFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "aegisbox-netd: %v\n", err)
		return 2
	}
	logLevel, err := parseNetdLogLevel(*logLevelFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "aegisbox-netd: %v\n", err)
		return 2
	}

	if *versionFlag {
		_, _ = fmt.Fprintf(stdout, "aegisbox-netd %s (Privileged Network Helper)\n", version.Version)
		return 0
	}

	slog.SetDefault(logging.NewLogger(logging.Config{
		Format: logFormat,
		Level:  logLevel,
		Writer: stderr,
	}))

	socketPath := *socketPathFlag
	if *foregroundFlag {
		slog.Info("Initializing aegisbox-netd", "version", version.Version)
	}

	grpcServer := grpc.NewServer(ipc.DefaultGRPCServerOptions()...)
	netdServer := NewNetdServer()
	ipcv1.RegisterAegisboxNetdServiceServer(grpcServer, netdServer)

	listener, err := ipc.ListenSecureIPC(socketPath)
	if err != nil {
		slog.Error("Failed to bind privileged listener", "socket_path", socketPath, "error", err)
		return 1
	}
	defer func() { _ = listener.Close() }()

	if *foregroundFlag {
		slog.Info("aegisbox-netd listening", "socket_path", socketPath)
	}

	serverErr := make(chan error, 1)
	go func() {
		if err := grpcServer.Serve(listener); err != nil {
			serverErr <- err
		}
	}()

	if err := waitForNetdSignalOrError(ctx, serverErr); err != nil {
		slog.Error("Server runtime error", "error", err)
		return 1
	}
	if *foregroundFlag {
		slog.Info("Received shutdown signal, shutting down")
	}

	timer := time.AfterFunc(5*time.Second, grpcServer.Stop)
	grpcServer.GracefulStop()
	timer.Stop()
	if err := ipc.RemoveConfinedFile(socketPath); err != nil && !os.IsNotExist(err) {
		slog.Warn("Failed to unlink socket", "socket_path", socketPath, "error", err)
	}

	if *foregroundFlag {
		slog.Info("aegisbox-netd shutdown complete")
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
