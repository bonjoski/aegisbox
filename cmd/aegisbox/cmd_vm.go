package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/bonjoski/aegisbox/pkg/ipc"
	ipcv1 "github.com/bonjoski/aegisbox/pkg/ipc/v1"
	"github.com/bonjoski/aegisbox/pkg/version"
)

func runVM(ctx context.Context, args []string) error {
	const usage = `Manage active microVMs via aegisboxd.

Usage:
  aegisbox vm <list|stop <vm-id>> [--json] [-q]

Commands:
  list, ls         List all running microVM instances
  stop <vm-id>     Terminate a running microVM instance`

	if len(args) == 0 || hasPOSIXHelpFlag([]string{args[0]}) || strings.EqualFold(args[0], "help") {
		fmt.Fprintln(os.Stdout, usage)
		return exitHelp()
	}

	sub := args[0]
	fs := flag.NewFlagSet("vm "+sub, flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Emit JSON output")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code, ok := parsePOSIXFlags(fs, args[1:], os.Stdout, os.Stderr, usage, "AEGISBOX_VM_FLAGS", "aegisbox vm --help"); !ok {
		if code != 0 {
			return exitWithCode(code, "", true)
		}
		return exitHelp()
	}

	switch sub {
	case "list", "ls":
		return vmList(ctx, *asJSON, *quiet)
	case "stop":
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: aegisbox vm stop <vm-id>")
		}
		return vmStop(ctx, fs.Arg(0), *asJSON, *quiet)
	default:
		return fmt.Errorf("unknown vm subcommand %q", sub)
	}
}

func vmList(ctx context.Context, asJSON, quiet bool) error {
	socketPath, err := ipc.DefaultSocketPath()
	if err != nil {
		return err
	}

	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	client, err := ipc.NewClient(dialCtx, socketPath)
	if err != nil {
		return fmt.Errorf("failed to connect to aegisboxd (%s): %w", socketPath, err)
	}
	defer client.Close()

	if _, err := client.Authenticate(dialCtx, version.Version); err != nil {
		return fmt.Errorf("failed to authenticate with daemon: %w", err)
	}

	resp, err := client.ListVMs(dialCtx)
	if err != nil {
		return fmt.Errorf("failed to list microVMs: %w", err)
	}

	if asJSON {
		b, _ := json.MarshalIndent(map[string]any{"instances": resp.Instances, "count": len(resp.Instances)}, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	if quiet {
		for _, inst := range resp.Instances {
			fmt.Println(inst.VmId)
		}
		return nil
	}

	if len(resp.Instances) == 0 {
		fmt.Println("No active microVM instances.")
		return nil
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "VM ID\tPROFILE\tVCPU\tRAM\tUPTIME\tSTATUS\tWORKSPACE")
	for _, inst := range resp.Instances {
		uptime := fmt.Sprintf("%ds", inst.UptimeSeconds)
		if inst.UptimeSeconds > 60 {
			uptime = fmt.Sprintf("%dm%ds", inst.UptimeSeconds/60, inst.UptimeSeconds%60)
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%dMB\t%s\t%s\t%s\n",
			inst.VmId, inst.Profile, inst.VcpuCount, inst.MemoryMb, uptime, inst.Status, inst.WorkspacePath)
	}
	return w.Flush()
}

func vmStop(ctx context.Context, vmID string, asJSON, quiet bool) error {
	socketPath, err := ipc.DefaultSocketPath()
	if err != nil {
		return err
	}

	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	client, err := ipc.NewClient(dialCtx, socketPath)
	if err != nil {
		return fmt.Errorf("failed to connect to aegisboxd (%s): %w", socketPath, err)
	}
	defer client.Close()

	if _, err := client.Authenticate(dialCtx, version.Version); err != nil {
		return fmt.Errorf("failed to authenticate with daemon: %w", err)
	}

	resp, err := client.StopVM(dialCtx, &ipcv1.StopVMRequest{
		VmId:              vmID,
		Force:             true,
		DiscardCowOverlay: true,
	})
	if err != nil {
		return fmt.Errorf("failed to stop microVM: %w", err)
	}

	if !resp.Success {
		return fmt.Errorf("failed to stop microVM: %s", resp.FailureReason)
	}

	if asJSON {
		b, _ := json.MarshalIndent(map[string]any{"vm_id": vmID, "terminated": true}, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	if !quiet {
		fmt.Printf("Terminated microVM %s\n", vmID)
	}
	return nil
}
