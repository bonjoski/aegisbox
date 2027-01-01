package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bonjoski/kit/logging"
)

func parseAgentLogFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "json":
		return "json", nil
	case "text":
		return "text", nil
	default:
		return "", fmt.Errorf("invalid --log-format %q (must be json or text)", raw)
	}
}

func parseAgentLogLevel(raw string) (slog.Level, error) {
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

const (
	// DefaultGuestSocket is the standard in-guest SPIFFE Workload API socket path.
	DefaultGuestSocket = "/run/spiffe/workload.sock"
	// DefaultHostVsockAddr is the standard host vsock/bridge address.
	DefaultHostVsockAddr = "127.0.0.1:9099"
)

// AgentConfig configures the in-guest SPIFFE proxy shim.
type AgentConfig struct {
	SocketPath  string
	HostAddr    string
	DialTimeout time.Duration
}

// SpiffeAgent proxies guest Unix socket connections to the host vsock endpoint.
type SpiffeAgent struct {
	cfg      AgentConfig
	listener net.Listener
	closed   chan struct{}
	wg       sync.WaitGroup
}

// NewSpiffeAgent creates a new SpiffeAgent instance.
func NewSpiffeAgent(cfg AgentConfig) *SpiffeAgent {
	if cfg.SocketPath == "" {
		cfg.SocketPath = DefaultGuestSocket
	}
	if cfg.HostAddr == "" {
		cfg.HostAddr = DefaultHostVsockAddr
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 5 * time.Second
	}
	return &SpiffeAgent{
		cfg:    cfg,
		closed: make(chan struct{}),
	}
}

func (a *SpiffeAgent) forward(ctx context.Context, client net.Conn) {
	defer func() { _ = client.Close() }()

	hostConn, err := (&net.Dialer{Timeout: a.cfg.DialTimeout}).DialContext(ctx, "tcp", a.cfg.HostAddr)
	if err != nil {
		slog.Warn("spiffe-agent: failed connecting to host vsock endpoint", "host_addr", a.cfg.HostAddr, "error", err)
		return
	}
	defer func() { _ = hostConn.Close() }()

	errCh := make(chan error, 2)
	go func() {
		_, err := io.Copy(hostConn, client)
		errCh <- err
	}()
	go func() {
		_, err := io.Copy(client, hostConn)
		errCh <- err
	}()

	if err := <-errCh; err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		slog.Warn("spiffe-agent relay error", "error", err)
	}
}

// Start binds the in-guest Unix domain socket and begins forwarding connections.
func (a *SpiffeAgent) Start() error {
	return a.StartContext(context.Background())
}

// StartContext binds the in-guest Unix domain socket and begins forwarding connections with ctx.
func (a *SpiffeAgent) StartContext(ctx context.Context) error {
	dir := filepath.Dir(a.cfg.SocketPath)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return fmt.Errorf("failed creating socket directory %s: %w", dir, err)
	}

	if err := os.Remove(a.cfg.SocketPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed removing stale socket %s: %w", a.cfg.SocketPath, err)
	}

	l, err := (&net.ListenConfig{}).Listen(ctx, "unix", a.cfg.SocketPath)
	if err != nil {
		return fmt.Errorf("failed listening on %s: %w", a.cfg.SocketPath, err)
	}

	// 0666 allows all in-guest containers and agents to access the workload socket
	if err := os.Chmod(a.cfg.SocketPath, 0666); err != nil { //nolint:gosec // G302: intentional dir/socket permission
		_ = l.Close()
		return fmt.Errorf("failed setting socket permissions: %w", err)
	}

	a.listener = l

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				select {
				case <-a.closed:
					return
				default:
					slog.Error("spiffe-agent accept error", "error", err)
					return
				}
			}
			a.wg.Add(1)
			go func(c net.Conn) {
				defer a.wg.Done()
				a.forward(ctx, c)
			}(conn)
		}
	}()

	return nil
}

// Stop shuts down the in-guest listener and cleans up the socket file.
func (a *SpiffeAgent) Stop() error {
	close(a.closed)
	var err error
	if a.listener != nil {
		err = a.listener.Close()
	}
	if rmErr := os.Remove(a.cfg.SocketPath); rmErr != nil && !os.IsNotExist(rmErr) && err == nil {
		err = fmt.Errorf("failed removing socket %s: %w", a.cfg.SocketPath, rmErr)
	}
	a.wg.Wait()
	return err
}

func runSpiffeAgent(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("aegisbox-spiffe-agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	socketFlag := fs.String("socket", DefaultGuestSocket, "In-guest Unix socket path to serve")
	hostAddrFlag := fs.String("host-addr", DefaultHostVsockAddr, "Host vsock bridge endpoint (e.g. 127.0.0.1:9099)")
	logFormatFlag := fs.String("log-format", "json", "Structured log format on stderr (json or text)")
	logLevelFlag := fs.String("log-level", "info", "Minimum log level (debug, info, warn, or error)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	logFormat, err := parseAgentLogFormat(*logFormatFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "aegisbox-spiffe-agent: %v\n", err)
		return 2
	}
	logLevel, err := parseAgentLogLevel(*logLevelFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "aegisbox-spiffe-agent: %v\n", err)
		return 2
	}
	slog.SetDefault(logging.NewLogger(logging.Config{
		Format: logFormat,
		Level:  logLevel,
		Writer: stderr,
	}))

	agent := NewSpiffeAgent(AgentConfig{
		SocketPath: *socketFlag,
		HostAddr:   *hostAddrFlag,
	})

	if err := agent.StartContext(ctx); err != nil {
		slog.Error("spiffe-agent fatal error", "error", err)
		return 1
	}

	_, _ = fmt.Fprintf(stdout, "⚡ [SPIFFE-Agent] Workload shim listening on %s -> forwarding to %s\n", *socketFlag, *hostAddrFlag)

	<-ctx.Done()
	_, _ = fmt.Fprintln(stdout, "\n⚡ [SPIFFE-Agent] Stopping shim...")
	_ = agent.Stop()
	return 0
}
