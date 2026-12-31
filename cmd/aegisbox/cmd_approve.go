package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/bonjoski/aegisbox/pkg/ipc"
	"github.com/bonjoski/aegisbox/pkg/version"
)

func runApprove(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	listFlag := fs.Bool("list", false, "List all pending approval requests")
	lastFlag := fs.Bool("last", false, "Approve or deny the most recent pending intercept")
	denyFlag := fs.Bool("deny", false, "Deny the request instead of approving")
	scopeFlag := fs.String("scope", "SESSION", "Scope of the approval (ONCE, SESSION, WORKSPACE)")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")

	const usage = "Usage: aegisbox approve [--list | --last | <intercept-id>] [--deny] [--scope SESSION] [--json] [-q]\n\nReview and approve/deny intercepted MCP tool calls headlessly."
	if code, ok := parsePOSIXFlags(fs, args, os.Stdout, os.Stderr, usage, "AEGISBOX_APPROVE_FLAGS", "aegisbox approve --help"); !ok {
		if code != 0 {
			return exitWithCode(code, "", true)
		}
		return exitHelp()
	}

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

	if *listFlag {
		return listPendingApprovals(ctx, client, *asJSON, *quiet)
	}

	decision := "APPROVE"
	if *denyFlag {
		decision = "DENY"
	}

	var interceptID string
	if *lastFlag {
		var done bool
		interceptID, done, err = selectLatestPendingIntercept(ctx, client, *asJSON, *quiet)
		if err != nil || done {
			return err
		}
	} else if fs.NArg() > 0 {
		interceptID = fs.Arg(0)
	} else {
		return fmt.Errorf("must specify intercept ID or use --last / --list")
	}

	submitResp, err := client.SubmitApprovalDecision(ctx, interceptID, decision, *scopeFlag)
	if err != nil {
		return fmt.Errorf("failed to submit approval decision: %w", err)
	}
	if !submitResp.Acknowledged {
		return fmt.Errorf("decision rejected: %s", submitResp.ErrorMessage)
	}
	renderApproveResult(interceptID, decision, *scopeFlag, *denyFlag, *asJSON, *quiet)
	return nil
}

func selectLatestPendingIntercept(ctx context.Context, client *ipc.Client, asJSON, quiet bool) (string, bool, error) {
	resp, err := client.ListPendingApprovals(ctx)
	if err != nil {
		return "", true, fmt.Errorf("failed to fetch pending approvals: %w", err)
	}
	if len(resp.Approvals) == 0 {
		if asJSON {
			fmt.Println(`{"pending":0,"approvals":[]}`)
		} else if !quiet {
			fmt.Println("No pending approval requests found.")
		}
		return "", true, nil
	}
	sort.Slice(resp.Approvals, func(i, j int) bool {
		return resp.Approvals[i].TimestampNs > resp.Approvals[j].TimestampNs
	})
	id := resp.Approvals[0].InterceptId
	if !asJSON && !quiet {
		fmt.Printf("Selected latest intercept %s (tool: %s, severity: %s)\n", id, resp.Approvals[0].ToolName, resp.Approvals[0].Severity)
	}
	return id, false, nil
}

func renderApproveResult(interceptID, decision, scope string, deny, asJSON, quiet bool) {
	if asJSON {
		b, _ := json.MarshalIndent(map[string]any{
			"intercept_id": interceptID, "decision": decision, "scope": scope, "acknowledged": true,
		}, "", "  ")
		fmt.Println(string(b))
		return
	}
	if !quiet {
		actionStr := "Approved"
		if deny {
			actionStr = "Denied"
		}
		fmt.Printf("✓ Successfully %s intercept %s [Scope: %s]\n", actionStr, interceptID, scope)
	}
}

func listPendingApprovals(ctx context.Context, client *ipc.Client, asJSON, quiet bool) error {
	resp, err := client.ListPendingApprovals(ctx)
	if err != nil {
		return fmt.Errorf("failed to fetch pending approvals: %w", err)
	}

	if asJSON {
		b, _ := json.MarshalIndent(map[string]any{"pending": len(resp.Approvals), "approvals": resp.Approvals}, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	if quiet {
		for _, app := range resp.Approvals {
			fmt.Println(app.InterceptId)
		}
		return nil
	}

	if len(resp.Approvals) == 0 {
		fmt.Println("No pending approval requests.")
		return nil
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "INTERCEPT ID\tVM ID\tTOOL\tSEVERITY\tREASON\tAGE")

	now := time.Now().UnixNano()
	for _, app := range resp.Approvals {
		age := time.Duration(now - app.TimestampNs).Truncate(time.Second)
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			app.InterceptId, app.VmId, app.ToolName, app.Severity, app.Reason, age)
	}

	return w.Flush()
}
