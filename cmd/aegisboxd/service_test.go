package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/bonjoski/aegisbox/internal/vmm"
	"github.com/bonjoski/aegisbox/pkg/ipc"
	ipcv1 "github.com/bonjoski/aegisbox/pkg/ipc/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func setupTestDaemon(t *testing.T, maxQuota int) (string, *ipc.Client, func()) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("skipping daemon test on windows: aegisboxd is a unix daemon")
	}

	tempDir, err := os.MkdirTemp("", "agdtest_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}

	socketPath := filepath.Join(tempDir, "d.sock")
	listener, err := ipc.ListenSecureIPC(socketPath)
	if err != nil {
		_ = os.RemoveAll(tempDir)
		t.Fatalf("failed to bind test listener: %v", err)
	}

	driver := vmm.NewLocalProcessDriver()
	supervisor := NewSupervisor(driver, maxQuota, 1)
	tokenStore := ipc.NewTokenStore(1 * time.Hour)
	server := ipc.NewServer(tokenStore)
	daemonService := NewDaemonServer(supervisor, tokenStore, "v1.0.0-test")
	server.RegisterDaemonService(daemonService)

	go func() {
		_ = server.Serve(listener)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	client, err := ipc.NewClient(ctx, socketPath)
	if err != nil {
		server.Stop()
		_ = listener.Close()
		_ = os.RemoveAll(tempDir)
		t.Fatalf("failed to create test client: %v", err)
	}

	_, err = client.Authenticate(ctx, "test-client")
	if err != nil {
		_ = client.Close()
		server.Stop()
		_ = listener.Close()
		_ = os.RemoveAll(tempDir)
		t.Fatalf("failed to authenticate client: %v", err)
	}

	cleanup := func() {
		_ = client.Close()
		server.GracefulStop()
		supervisor.TeardownAll(context.Background())
		_ = listener.Close()
		_ = os.RemoveAll(tempDir)
	}

	return socketPath, client, cleanup
}

func TestDaemonServer_StartAndStopVM(t *testing.T) {
	_, client, cleanup := setupTestDaemon(t, 3)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Start VM
	startResp, err := client.StartVM(ctx, &ipcv1.StartVMRequest{
		Profile:       "microvm-hardened",
		WorkspacePath: t.TempDir(),
		VcpuCount:     2,
		MemoryMb:      512,
	})
	if err != nil {
		t.Fatalf("client.StartVM failed: %v", err)
	}
	if startResp.VmId == "" {
		t.Fatalf("expected non-empty VM ID")
	}

	// 2. List VMs
	listResp, err := client.ListVMs(ctx)
	if err != nil {
		t.Fatalf("client.ListVMs failed: %v", err)
	}
	if len(listResp.Instances) != 1 {
		t.Fatalf("expected 1 active VM instance, got %d", len(listResp.Instances))
	}
	if listResp.Instances[0].VmId != startResp.VmId {
		t.Errorf("expected VM ID %s, got %s", startResp.VmId, listResp.Instances[0].VmId)
	}
	if listResp.Instances[0].Status != "running" {
		t.Errorf("expected status 'running', got %s", listResp.Instances[0].Status)
	}

	// 3. Stop VM
	stopResp, err := client.StopVM(ctx, &ipcv1.StopVMRequest{
		VmId:              startResp.VmId,
		DiscardCowOverlay: true,
	})
	if err != nil {
		t.Fatalf("client.StopVM failed: %v", err)
	}
	if !stopResp.Success {
		t.Errorf("expected stop success, got error: %s", stopResp.FailureReason)
	}

	// 4. Verify List is now 0
	listAfter, err := client.ListVMs(ctx)
	if err != nil {
		t.Fatalf("client.ListVMs failed after stop: %v", err)
	}
	if len(listAfter.Instances) != 0 {
		t.Errorf("expected 0 instances after stop, got %d", len(listAfter.Instances))
	}
}

func TestDaemonServer_QuotaEnforcement(t *testing.T) {
	_, client, cleanup := setupTestDaemon(t, 2) // Limit: 2 VMs
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// VM 1
	vm1, err := client.StartVM(ctx, &ipcv1.StartVMRequest{
		Profile:       "standard",
		WorkspacePath: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("failed to start VM 1: %v", err)
	}

	// VM 2
	vm2, err := client.StartVM(ctx, &ipcv1.StartVMRequest{
		Profile:       "standard",
		WorkspacePath: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("failed to start VM 2: %v", err)
	}

	// VM 3 (should fail due to quota)
	_, err = client.StartVM(ctx, &ipcv1.StartVMRequest{
		Profile:       "standard",
		WorkspacePath: t.TempDir(),
	})
	if err == nil {
		t.Fatalf("expected VM 3 to fail due to quota, but succeeded")
	}

	st, ok := status.FromError(err)
	if !ok || st.Code() != codes.ResourceExhausted {
		t.Errorf("expected codes.ResourceExhausted, got: %v", err)
	}

	// Cleanup VM 1
	_, _ = client.StopVM(ctx, &ipcv1.StopVMRequest{VmId: vm1.VmId})
	_, _ = client.StopVM(ctx, &ipcv1.StopVMRequest{VmId: vm2.VmId})
}

func TestDaemonServer_InterceptAndApproval(t *testing.T) {
	_, client, cleanup := setupTestDaemon(t, 3)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	interceptID := "int-12345"
	interceptResultChan := make(chan string, 1)

	// 1. In goroutine, simulate tool call intercept waiting for approval
	go func() {
		resp, err := client.InterceptToolCall(ctx, &ipcv1.InterceptToolCallRequest{
			InterceptId:  interceptID,
			VmId:         "vm-1",
			ToolName:     "run_command",
			ToolArgsJson: `{"command": "curl http://evil.com"}`,
			Severity:     "HIGH",
			Reason:       "unapproved external domain",
		})
		if err != nil {
			interceptResultChan <- "INTERCEPT_ERR: " + err.Error()
			return
		}
		interceptResultChan <- resp.Decision
	}()

	// 2. Poll SubmitApprovalDecision until InterceptToolCall registers the pending item
	deadline := time.Now().Add(2 * time.Second)
	var acknowledged bool
	for time.Now().Before(deadline) {
		resp, err := client.SubmitApprovalDecision(ctx, interceptID, "APPROVED", "SESSION")
		if err != nil {
			t.Fatalf("SubmitApprovalDecision failed: %v", err)
		}
		if resp.Acknowledged {
			acknowledged = true
			break
		}
		runtime.Gosched()
	}
	if !acknowledged {
		t.Fatalf("expected decision to be acknowledged")
	}

	// 4. Verify intercept unblocks with APPROVED
	select {
	case decision := <-interceptResultChan:
		if decision != "APPROVED" {
			t.Errorf("expected decision 'APPROVED', got %s", decision)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for intercept resolution")
	}
}

type teardownHookDriver struct {
	vmm.HypervisorDriver
	onTeardown func(vmm.VMHandle)
}

func (d *teardownHookDriver) Teardown(ctx context.Context, handle vmm.VMHandle) error {
	if d.onTeardown != nil {
		d.onTeardown(handle)
	}
	return d.HypervisorDriver.Teardown(ctx, handle)
}

func TestSupervisor_TeardownAllReleasesLockBeforePoolTeardown(t *testing.T) {
	var sup *Supervisor
	pooledChecked := make(chan struct{})
	var closeOnce bool

	drv := &teardownHookDriver{
		HypervisorDriver: vmm.NewLocalProcessDriver(),
		onTeardown: func(_ vmm.VMHandle) {
			// ActiveCount() acquires sup.mu.RLock(); this would deadlock if TeardownAll
			// held sup.mu.Lock() across s.driver.Teardown(ctx, handle).
			_ = sup.ActiveCount()
			if !closeOnce {
				closeOnce = true
				close(pooledChecked)
			}
		},
	}

	sup = NewSupervisor(drv, 3, 1)
	// Wait for warmPool to populate at least 1 pooled handle or wait inside wg via TeardownAll.
	sup.wg.Wait()
	sup.TeardownAll(context.Background())

	select {
	case <-pooledChecked:
	case <-time.After(2 * time.Second):
		t.Fatal("expected pooled handle Teardown hook to run without deadlock")
	}
}

func TestSupervisor_StartVMDoesNotPanicAfterTeardownAndWarmPoolRace(t *testing.T) {
	sup := NewSupervisor(vmm.NewLocalProcessDriver(), 4, 2)
	sup.wg.Wait()

	sup.TeardownAll(context.Background())

	// Calling StartVM with UseSnapshotPool=true and non-empty WorkspacePath after TeardownAll must not panic.
	if _, _, err := sup.StartVM(context.Background(), &ipcv1.StartVMRequest{
		Profile:         "standard",
		WorkspacePath:   t.TempDir(),
		UseSnapshotPool: true,
	}); err == nil {
		t.Fatal("expected StartVM after TeardownAll to return shutdown error")
	}

	// Concurrent StartVM(UseSnapshotPool=true) + TeardownAll must not trigger WaitGroup Add/Wait race or panic.
	sup2 := NewSupervisor(vmm.NewLocalProcessDriver(), 4, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = sup2.StartVM(context.Background(), &ipcv1.StartVMRequest{
			Profile:         "standard",
			WorkspacePath:   t.TempDir(),
			UseSnapshotPool: true,
		})
	}()
	sup2.TeardownAll(context.Background())
	<-done
}

func TestServeDaemon_TeardownOnServerError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping unix socket test on windows")
	}

	tempDir, err := os.MkdirTemp("", "agderr_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	socketPath := filepath.Join(tempDir, "d.sock")
	listener, err := ipc.ListenSecureIPC(socketPath)
	if err != nil {
		t.Fatalf("ListenSecureIPC: %v", err)
	}
	// Close listener immediately so server.Serve returns an error right away.
	_ = listener.Close()

	sup := NewSupervisor(vmm.NewLocalProcessDriver(), 2, 0)
	if _, _, sErr := sup.StartVM(context.Background(), &ipcv1.StartVMRequest{
		Profile:       "standard",
		WorkspacePath: t.TempDir(),
	}); sErr != nil {
		t.Fatalf("StartVM: %v", sErr)
	}

	tokenStore := ipc.NewTokenStore(time.Hour)
	server := ipc.NewServer(tokenStore)
	var stderr bytes.Buffer

	code := serveDaemon(context.Background(), daemonConfig{}, socketPath, listener, server, sup, &stderr)
	if code != 1 {
		t.Fatalf("expected exit code 1 on server error, got %d (stderr=%s)", code, stderr.String())
	}
	if _, err := os.Stat(socketPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket %s to be unlinked during error teardown, stat err=%v", socketPath, err)
	}
	if !sup.shuttingDown {
		t.Fatal("expected supervisor.TeardownAll to have been called on server error")
	}
}
