package telemetry

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"runtime"
	"testing"
	"time"
)

func TestArgusListener_IngestAndFanout(t *testing.T) {
	// macOS Unix domain socket paths have a 104 character maximum limit; use /tmp on Darwin
	tmpDir := os.TempDir()
	if runtime.GOOS == "darwin" {
		tmpDir = "/tmp"
	}
	f, err := os.CreateTemp(tmpDir, "argus-*.sock")
	if err != nil {
		t.Fatalf("failed to create temp socket file: %v", err)
	}
	socketPath := f.Name()
	_ = f.Close()
	_ = os.Remove(socketPath)
	defer func() { _ = os.Remove(socketPath) }()

	eventCh := make(chan TelemetryEvent, 1)

	listener := NewArgusListener(socketPath, func(ev TelemetryEvent) {
		select {
		case eventCh <- ev:
		default:
		}
	})

	if err = listener.Start(); err != nil {
		t.Fatalf("failed to start listener: %v", err)
	}
	defer func() { _ = listener.Stop(context.Background()) }()

	// Connect client to socket
	network := listener.Addr().Network()
	addr := listener.Addr().String()

	conn, err := net.DialTimeout(network, addr, 2*time.Second)
	if err != nil {
		t.Fatalf("failed to dial argus socket: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Send an event in the enveloped Airlock ArgusStreamLogger format
	payload := map[string]any{
		"action": "telemetry_ingest",
		"telemetry": map[string]any{
			"source":     "airlock",
			"event_type": "execution.completed",
			"severity":   "INFO",
			"details": map[string]any{
				"command": "npm install",
			},
		},
	}

	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("failed to marshal: %v", err)
	}
	data = append(data, '\n')

	if _, err := conn.Write(data); err != nil {
		t.Fatalf("failed to write to argus socket: %v", err)
	}

	// Wait for event delivery
	var ev TelemetryEvent
	select {
	case ev = <-eventCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected to receive normalized telemetry event, got none")
	}

	if ev.VMID != "airlock" {
		t.Errorf("expected VMID 'airlock', got %q", ev.VMID)
	}
	if ev.Category != "audit" {
		t.Errorf("expected Category 'audit', got %q", ev.Category)
	}
	if ev.Message != "[airlock] execution.completed: npm install" {
		t.Errorf("unexpected message format: %q", ev.Message)
	}
}
