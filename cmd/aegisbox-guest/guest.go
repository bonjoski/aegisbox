package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bonjoski/aegisbox/pkg/bridge"
)

// DefaultVSockPort is the standard guest daemon listening port.
const DefaultVSockPort = 1024

// ExecutionRequest is the JSON payload sent from host to guest over vsock.
type ExecutionRequest struct {
	Command string            `json:"command"`
	Env     map[string]string `json:"env,omitempty"`
	WorkDir string            `json:"work_dir,omitempty"`
	Timeout time.Duration     `json:"timeout,omitempty"`
}

// ExecutionResponse is streamed back from guest to host.
type ExecutionResponse struct {
	Stdout   string `json:"stdout,omitempty"`
	Stderr   string `json:"stderr,omitempty"`
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error,omitempty"`
}

var (
	activeGuestInitMu sync.RWMutex
	activeGuestInit   *bridge.GuestInit
)

func runGuest(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("aegisbox-guest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	portFlag := fs.Int("port", DefaultVSockPort, "Port to listen on for vsock/TCP RPCs")
	addrFlag := fs.String("addr", "", "Override full address to bind (e.g. 127.0.0.1:0)")
	signalPortFlag := fs.Int("signal-port", int(bridge.SignalPort), "Port to listen on for vsock signal protocol (default 0x5161)")
	signalAddrFlag := fs.String("signal-addr", "", "Override signal address to bind (e.g. 127.0.0.1:0)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	addr := *addrFlag
	if addr == "" {
		addr = fmt.Sprintf("127.0.0.1:%d", *portFlag)
	}

	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Failed to bind guest listener: %v\n", err)
		return 1
	}
	defer func() { _ = listener.Close() }()

	_, _ = fmt.Fprintf(stdout, "✅ Guest daemon listening on %s (Ready for host RPCs)\n", listener.Addr().String())
	startGuestSignalBridge(ctx, addr, *signalAddrFlag, *signalPortFlag, stdout, stderr)

	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return 0
			}
			continue
		}
		go handleConnection(ctx, conn, stderr)
	}
}

func startGuestSignalBridge(ctx context.Context, addr, sigAddr string, signalPort int, stdout, stderr io.Writer) {
	if sigAddr == "" {
		if strings.Contains(addr, ":0") {
			sigAddr = "127.0.0.1:0"
		} else {
			sigAddr = fmt.Sprintf("127.0.0.1:%d", signalPort)
		}
	}

	sigListener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", sigAddr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "⚠️  Failed to bind guest signal listener: %v\n", err)
		return
	}
	_, _ = fmt.Fprintf(stdout, "✅ Guest signal bridge listening on %s (Port 0x%x)\n", sigListener.Addr().String(), bridge.SignalPort)

	go func() {
		<-ctx.Done()
		_ = sigListener.Close()
	}()

	go func() {
		for {
			sConn, err := sigListener.Accept()
			if err != nil {
				return
			}
			gi := bridge.NewGuestInit(sConn, bridge.GuestInitOpts{
				OnWatchdogTimeout: func() {
					_, _ = fmt.Fprintln(stderr, "⚠️  [Guest] Watchdog timeout: Host heartbeat lost. Halting.")
				},
				OnSignalReceived: func(sig syscall.Signal) {
					_, _ = fmt.Fprintf(stderr, "⚡ [Guest] Signal received over vsock: %v\n", sig)
				},
			})
			activeGuestInitMu.Lock()
			if activeGuestInit != nil {
				_ = activeGuestInit.Close()
			}
			activeGuestInit = gi
			activeGuestInitMu.Unlock()
		}
	}()
}

func handleConnection(ctx context.Context, conn net.Conn, stderr io.Writer) {
	defer func() { _ = conn.Close() }()

	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadBytes('\n')
		if err != nil {
			if !errors.Is(err, io.EOF) {
				_, _ = fmt.Fprintf(stderr, "Connection read error: %v\n", err)
			}
			return
		}

		var req ExecutionRequest
		if err = json.Unmarshal(line, &req); err != nil {
			resp := ExecutionResponse{
				ExitCode: -1,
				Error:    fmt.Sprintf("Invalid JSON request: %v", err),
			}
			data, _ := json.Marshal(resp)
			_, _ = conn.Write(append(data, '\n'))
			continue
		}

		resp := executeCommand(ctx, req)
		data, err := json.Marshal(resp)
		if err == nil {
			_, _ = conn.Write(append(data, '\n'))
		}
	}
}

func executeCommand(baseCtx context.Context, req ExecutionRequest) ExecutionResponse {
	ctx := baseCtx
	if req.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}

	cmd := exec.CommandContext(ctx, "sh", "-c", req.Command) //nolint:gosec // G204: validated/sandboxed subprocess
	if req.WorkDir != "" {
		cmd.Dir = req.WorkDir
	}

	envList := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"AEGISBOX_GUEST_ACTIVE=1",
	}
	for k, v := range req.Env {
		envList = append(envList, fmt.Sprintf("%s=%s", k, v))
	}
	cmd.Env = envList

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	setProcessGroup(cmd)

	if err := cmd.Start(); err != nil {
		return ExecutionResponse{Stderr: err.Error(), ExitCode: -1, Error: err.Error()}
	}

	activeGuestInitMu.RLock()
	gi := activeGuestInit
	activeGuestInitMu.RUnlock()

	if gi != nil && cmd.Process != nil {
		gi.SetTargetProcess(cmd.Process.Pid, cmd.Process.Pid)
	}
	err := cmd.Wait()
	if gi != nil {
		gi.SetTargetProcess(0, 0)
	}

	return buildExecutionResponse(err, gi, stdout.String(), stderr.String())
}

func buildExecutionResponse(err error, gi *bridge.GuestInit, stdout, stderr string) ExecutionResponse {
	exitCode := 0
	errMsg := ""
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
			if exitCode == 137 && gi != nil {
				_ = gi.ReportOOM(1)
			}
		} else {
			exitCode = -1
			errMsg = err.Error()
		}
	}
	if gi != nil {
		_ = gi.ReportExit(exitCode)
	}
	return ExecutionResponse{Stdout: stdout, Stderr: stderr, ExitCode: exitCode, Error: errMsg}
}
