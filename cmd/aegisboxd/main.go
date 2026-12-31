//go:debug tlskex=no256ecc

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/bonjoski/aegisbox/pkg/ipc"
	"github.com/bonjoski/aegisbox/pkg/telemetry"
	"github.com/bonjoski/aegisbox/pkg/version"
	"github.com/bonjoski/aegisbox/pkg/vmm"
	"github.com/bonjoski/aegisbox/pkg/workspace"
)

func main() {
	socketPathFlag := flag.String("socket-path", "", "Path to the local Unix domain socket or Windows Named Pipe")
	quotaFlag := flag.Int("quota", 3, "Maximum concurrent microVM instances allowed per user")
	poolSizeFlag := flag.Int("pool-size", 2, "Size of the pre-warmed snapshot pool")
	versionFlag := flag.Bool("version", false, "Print daemon version and exit")
	foregroundFlag := flag.Bool("foreground", false, "Run daemon in foreground with verbose standard logging")
	allowDegradedLocal := flag.Bool("allow-degraded-local", false, "Explicitly permit degraded host-OS sandbox fallback when hardware hypervisor is unavailable")
	flag.Parse()

	daemonVersion := version.Version
	if *versionFlag {
		fmt.Printf("aegisboxd %s (Fabrial Sovereign Security Fabric)\n", daemonVersion)
		os.Exit(0)
	}

	socketPath := *socketPathFlag
	if socketPath == "" {
		var err error
		socketPath, err = ipc.DefaultSocketPath()
		if err != nil {
			log.Fatalf("[FATAL] Failed to determine default socket path: %v", err)
		}
	}

	if *foregroundFlag {
		log.Printf("[INFO] Initializing aegisboxd %s...", daemonVersion)
	}

	// 1. Initialize hypervisor driver (fail closed unless --allow-degraded-local is explicitly set)
	driver := vmm.NewPlatformDriver()
	if err := driver.VerifyPrerequisites(context.Background()); err != nil {
		if !*allowDegradedLocal {
			log.Fatalf("[FATAL] Hardware hypervisor prerequisites unavailable (refusing silent downgrade; pass --allow-degraded-local to explicitly opt into degraded host confinement): %v", err)
		}
		log.Printf("[WARN] Hardware hypervisor not available (%v); using degraded local sandbox driver (--allow-degraded-local).", err)
		localDriver := vmm.NewLocalProcessDriver()
		if lErr := localDriver.VerifyPrerequisites(context.Background()); lErr != nil {
			log.Fatalf("[FATAL] Degraded local sandbox prerequisites also unavailable: %v", lErr)
		}
		driver = localDriver
	} else if *foregroundFlag {
		log.Printf("[INFO] Hypervisor driver initialized: %s", driver.Name())
	}

	// 2. Initialize supervisor
	supervisor := NewSupervisor(driver, *quotaFlag, *poolSizeFlag)

	// 3. Initialize secure token store and gRPC server
	tokenStore := ipc.NewTokenStore(24 * time.Hour)
	server := ipc.NewServer(tokenStore)
	daemonService := NewDaemonServer(supervisor, tokenStore, daemonVersion)
	server.RegisterDaemonService(daemonService)

	// 4. Bind secure local IPC listener
	listener, err := ipc.ListenSecureIPC(socketPath)
	if err != nil {
		log.Fatalf("[FATAL] Failed to bind secure IPC listener: %v", err)
	}
	defer listener.Close()

	// Start Argus telemetry listener for cross-subsystem event ingestion
	argusListener := telemetry.NewArgusListener("", nil)
	if err := argusListener.Start(); err != nil && *foregroundFlag {
		log.Printf("[WARN] Argus telemetry listener failed to bind: %v", err)
	}

	// Run background workspace scavenger for orphaned sessions >24h old
	go func() {
		sessionsDir := filepath.Join(filepath.Dir(socketPath), "sessions")
		_, _ = workspace.ScavengeOrphanedSessions(sessionsDir, 24*time.Hour)
	}()

	if *foregroundFlag {
		log.Printf("[INFO] aegisboxd listening on %s (mode 0600, UID validated)", socketPath)
	}

	// 5. Start serving gRPC in background
	serverErr := make(chan error, 1)
	go func() {
		if err := server.Serve(listener); err != nil {
			serverErr <- err
		}
	}()

	// 6. Signal handling for graceful shutdown
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := waitForSignalOrError(sigCtx, serverErr); err != nil {
		stop()
		log.Fatalf("[FATAL] Server encountered runtime error: %v", err)
	}
	stop()
	if *foregroundFlag {
		log.Printf("[INFO] Received shutdown signal, initiating graceful shutdown...")
	}

	// Graceful teardown
	teardownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	server.GracefulStop()
	supervisor.TeardownAll(teardownCtx)
	_ = argusListener.Stop(teardownCtx)

	// Unlink socket file via os.OpenRoot confinement
	if err := ipc.RemoveConfinedFile(socketPath); err != nil && !os.IsNotExist(err) {
		log.Printf("[WARN] Failed to unlink socket %s: %v", socketPath, err)
	}

	if *foregroundFlag {
		log.Printf("[INFO] aegisboxd shutdown complete.")
	}
}

func waitForSignalOrError(ctx context.Context, serverErr <-chan error) error {
	select {
	case <-ctx.Done():
		return nil
	case err := <-serverErr:
		return err
	}
}
