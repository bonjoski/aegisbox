package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/bonjoski/aegisbox/internal/telemetry"
	"github.com/bonjoski/aegisbox/internal/vmm"
	"github.com/bonjoski/aegisbox/pkg/ipc"
	"github.com/bonjoski/aegisbox/pkg/version"
	"github.com/bonjoski/aegisbox/pkg/workspace"
)

type daemonConfig struct {
	socketPath         string
	quota              int
	poolSize           int
	version            bool
	foreground         bool
	allowDegradedLocal bool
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
	if err := fs.Parse(args); err != nil {
		return cfg, 2
	}
	return cfg, 0
}

func initDaemonDriver(ctx context.Context, cfg daemonConfig) (vmm.HypervisorDriver, error) {
	driver := vmm.NewPlatformDriver()
	if err := driver.VerifyPrerequisites(ctx); err != nil {
		if !cfg.allowDegradedLocal {
			return nil, fmt.Errorf("hardware hypervisor prerequisites unavailable (refusing silent downgrade; pass --allow-degraded-local to explicitly opt into degraded host confinement): %w", err)
		}
		log.Printf("[WARN] Hardware hypervisor not available (%v); using degraded local sandbox driver (--allow-degraded-local).", err)
		localDriver := vmm.NewLocalProcessDriver()
		if lErr := localDriver.VerifyPrerequisites(ctx); lErr != nil {
			return nil, fmt.Errorf("degraded local sandbox prerequisites also unavailable: %w", lErr)
		}
		return localDriver, nil
	}
	if cfg.foreground {
		log.Printf("[INFO] Hypervisor driver initialized: %s", driver.Name())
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

	socketPath := cfg.socketPath
	if socketPath == "" {
		var err error
		socketPath, err = ipc.DefaultSocketPath()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "[FATAL] Failed to determine default socket path: %v\n", err)
			return 1
		}
	}
	if cfg.foreground {
		log.Printf("[INFO] Initializing aegisboxd %s...", daemonVersion)
	}

	driver, err := initDaemonDriver(ctx, cfg)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "[FATAL] %v\n", err)
		return 1
	}

	supervisor := NewSupervisor(driver, cfg.quota, cfg.poolSize) //nolint:contextcheck // daemon-lifetime pool
	tokenStore := ipc.NewTokenStore(24 * time.Hour)
	server := ipc.NewServer(tokenStore) //nolint:contextcheck // daemon-lifetime gRPC server
	server.RegisterDaemonService(NewDaemonServer(supervisor, tokenStore, daemonVersion))

	listener, err := ipc.ListenSecureIPC(socketPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "[FATAL] Failed to bind secure IPC listener: %v\n", err)
		return 1
	}
	defer func() { _ = listener.Close() }()

	return serveDaemon(ctx, cfg, socketPath, listener, server, supervisor, stderr)
}

func serveDaemon(ctx context.Context, cfg daemonConfig, socketPath string, listener net.Listener, server *ipc.Server, supervisor *Supervisor, stderr io.Writer) int {
	argusListener := telemetry.NewArgusListener("", nil)
	if err := argusListener.Start(); err != nil && cfg.foreground { //nolint:contextcheck // daemon-lifetime listener
		log.Printf("[WARN] Argus telemetry listener failed to bind: %v", err)
	}

	go func() {
		sessionsDir := filepath.Join(filepath.Dir(socketPath), "sessions")
		_, _ = workspace.ScavengeOrphanedSessions(sessionsDir, 24*time.Hour)
	}()

	if cfg.foreground {
		log.Printf("[INFO] aegisboxd listening on %s (mode 0600, UID validated)", socketPath)
	}

	serverErr := make(chan error, 1)
	go func() {
		if err := server.Serve(listener); err != nil {
			serverErr <- err
		}
	}()

	exitCode := 0
	if err := waitForSignalOrError(ctx, serverErr); err != nil {
		_, _ = fmt.Fprintf(stderr, "[FATAL] Server encountered runtime error: %v\n", err)
		exitCode = 1
	} else if cfg.foreground {
		log.Printf("[INFO] Received shutdown signal, initiating graceful shutdown...")
	}

	teardownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	server.GracefulStop()
	supervisor.TeardownAll(teardownCtx)
	_ = argusListener.Stop(teardownCtx)

	if err := ipc.RemoveConfinedFile(socketPath); err != nil && !os.IsNotExist(err) {
		log.Printf("[WARN] Failed to unlink socket %s: %v", socketPath, err)
	}

	if cfg.foreground {
		log.Printf("[INFO] aegisboxd shutdown complete.")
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
