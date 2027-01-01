package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/aegisbox/internal/telemetry"
	"github.com/bonjoski/aegisbox/internal/vmm"
	"github.com/bonjoski/aegisbox/pkg/ipc"
	"github.com/bonjoski/aegisbox/pkg/version"
	"github.com/bonjoski/aegisbox/pkg/workspace"
	"github.com/bonjoski/kit/logging"
)

type daemonConfig struct {
	socketPath         string
	quota              int
	poolSize           int
	version            bool
	foreground         bool
	allowDegradedLocal bool
	logFormat          string
	logLevel           string
	parsedLevel        slog.Level
}

func parseLogFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "json":
		return "json", nil
	case "text":
		return "text", nil
	default:
		return "", fmt.Errorf("invalid --log-format %q (must be json or text)", raw)
	}
}

func parseLogLevel(raw string) (slog.Level, error) {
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

func parseDaemonFlags(args []string, stderr io.Writer) (daemonConfig, int) {
	fs := flag.NewFlagSet("aegisboxd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfg daemonConfig
	fs.StringVar(&cfg.socketPath, "socket-path", "", "Path to the local Unix domain socket or Windows Named Pipe")
	fs.IntVar(&cfg.quota, "quota", 3, "Maximum concurrent microVM instances allowed per user")
	fs.IntVar(&cfg.poolSize, "pool-size", 2, "Size of the pre-warmed snapshot pool")
	fs.BoolVar(&cfg.version, "version", false, "Print daemon version and exit")
	fs.BoolVar(&cfg.foreground, "foreground", false, "Run daemon in foreground with verbose standard logging")
	fs.BoolVar(&cfg.allowDegradedLocal, "allow-degraded-local", false, "Explicitly permit degraded host-OS sandbox fallback when hardware hypervisor is unavailable")
	fs.StringVar(&cfg.logFormat, "log-format", "json", "Structured log format on stderr (json or text)")
	fs.StringVar(&cfg.logLevel, "log-level", "info", "Minimum log level (debug, info, warn, or error)")
	if err := fs.Parse(args); err != nil {
		return cfg, 2
	}
	fmtVal, err := parseLogFormat(cfg.logFormat)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "aegisboxd: %v\n", err)
		return cfg, 2
	}
	lvlVal, err := parseLogLevel(cfg.logLevel)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "aegisboxd: %v\n", err)
		return cfg, 2
	}
	cfg.logFormat = fmtVal
	cfg.parsedLevel = lvlVal
	return cfg, 0
}

func initDaemonDriver(ctx context.Context, cfg daemonConfig) (vmm.HypervisorDriver, error) {
	driver := vmm.NewPlatformDriver()
	if err := driver.VerifyPrerequisites(ctx); err != nil {
		if !cfg.allowDegradedLocal {
			return nil, fmt.Errorf("hardware hypervisor prerequisites unavailable (refusing silent downgrade; pass --allow-degraded-local to explicitly opt into degraded host confinement): %w", err)
		}
		slog.Warn("Hardware hypervisor not available; using degraded local sandbox driver (--allow-degraded-local)", "error", err)
		localDriver := vmm.NewLocalProcessDriver()
		if lErr := localDriver.VerifyPrerequisites(ctx); lErr != nil {
			return nil, fmt.Errorf("degraded local sandbox prerequisites also unavailable: %w", lErr)
		}
		return localDriver, nil
	}
	if cfg.foreground {
		slog.Info("Hypervisor driver initialized", "driver", driver.Name())
	}
	return driver, nil
}

func runDaemon(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cfg, parseCode := parseDaemonFlags(args, stderr)
	if parseCode != 0 {
		return parseCode
	}
	daemonVersion := version.Version
	if cfg.version {
		_, _ = fmt.Fprintf(stdout, "aegisboxd %s (Fabrial Sovereign Security Fabric)\n", daemonVersion)
		return 0
	}

	slog.SetDefault(logging.NewLogger(logging.Config{
		Format: cfg.logFormat,
		Level:  cfg.parsedLevel,
		Writer: stderr,
	}))

	socketPath := cfg.socketPath
	if socketPath == "" {
		var err error
		socketPath, err = ipc.DefaultSocketPath()
		if err != nil {
			slog.Error("Failed to determine default socket path", "error", err)
			return 1
		}
	}
	if cfg.foreground {
		slog.Info("Initializing aegisboxd", "version", daemonVersion)
	}

	driver, err := initDaemonDriver(ctx, cfg)
	if err != nil {
		slog.Error("Failed to initialize daemon driver", "error", err)
		return 1
	}

	supervisor := NewSupervisor(driver, cfg.quota, cfg.poolSize) //nolint:contextcheck // daemon-lifetime pool
	tokenStore := ipc.NewTokenStore(24 * time.Hour)
	server := ipc.NewServer(tokenStore) //nolint:contextcheck // daemon-lifetime gRPC server
	server.RegisterDaemonService(NewDaemonServer(supervisor, tokenStore, daemonVersion))

	listener, err := ipc.ListenSecureIPC(socketPath)
	if err != nil {
		slog.Error("Failed to bind secure IPC listener", "error", err)
		return 1
	}
	defer func() { _ = listener.Close() }()

	return serveDaemon(ctx, cfg, socketPath, listener, server, supervisor, stderr)
}

func serveDaemon(ctx context.Context, cfg daemonConfig, socketPath string, listener net.Listener, server *ipc.Server, supervisor *Supervisor, _ io.Writer) int {
	argusListener := telemetry.NewArgusListener("", nil)
	if err := argusListener.Start(); err != nil && cfg.foreground { //nolint:contextcheck // daemon-lifetime listener
		slog.Warn("Argus telemetry listener failed to bind", "error", err)
	}

	go func() {
		sessionsDir := filepath.Join(filepath.Dir(socketPath), "sessions")
		_, _ = workspace.ScavengeOrphanedSessions(sessionsDir, 24*time.Hour)
	}()

	if cfg.foreground {
		slog.Info("aegisboxd listening", "socket_path", socketPath, "mode", "0600", "uid_validated", true)
	}

	serverErr := make(chan error, 1)
	go func() {
		if err := server.Serve(listener); err != nil {
			serverErr <- err
		}
	}()

	exitCode := 0
	if err := waitForSignalOrError(ctx, serverErr); err != nil {
		slog.Error("Server encountered runtime error", "error", err)
		exitCode = 1
	} else if cfg.foreground {
		slog.Info("Received shutdown signal, initiating graceful shutdown")
	}

	teardownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	server.GracefulStop()
	supervisor.TeardownAll(teardownCtx)
	_ = argusListener.Stop(teardownCtx)

	if err := ipc.RemoveConfinedFile(socketPath); err != nil && !os.IsNotExist(err) {
		slog.Warn("Failed to unlink socket", "socket_path", socketPath, "error", err)
	}

	if cfg.foreground {
		slog.Info("aegisboxd shutdown complete")
	}
	return exitCode
}

func waitForSignalOrError(ctx context.Context, serverErr <-chan error) error {
	select {
	case <-ctx.Done():
		return nil
	case err := <-serverErr:
		return err
	}
}
