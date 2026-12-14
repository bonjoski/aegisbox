package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bonjoski/aegisbox/pkg/ipc"
	"github.com/bonjoski/aegisbox/pkg/version"
)

func runProfile(ctx context.Context, args []string) error {
	const usage = "Usage: aegisbox profile <get|set <profile>> [--json] [-q]\n\nInspect or switch active security containment profiles (permissive, standard, microvm-hardened)."
	if len(args) == 0 || hasPOSIXHelpFlag([]string{args[0]}) || strings.EqualFold(args[0], "help") {
		fmt.Fprintln(os.Stdout, usage)
		return exitHelp()
	}

	sub := args[0]
	fs := flag.NewFlagSet("profile "+sub, flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Emit JSON output")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code, ok := parsePOSIXFlags(fs, args[1:], os.Stdout, os.Stderr, usage, "AEGISBOX_PROFILE_FLAGS", "aegisbox profile --help"); !ok {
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

	switch sub {
	case "get":
		resp, err := client.GetProfile(ctx)
		if err != nil {
			return fmt.Errorf("failed to get active profile: %w", err)
		}

		mdmStr := "unlocked"
		if resp.MdmLocked {
			mdmStr = "locked by enterprise policy"
		}

		if *asJSON {
			b, _ := json.MarshalIndent(map[string]any{"active_profile": resp.ActiveProfile, "mdm_locked": resp.MdmLocked}, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		if *quiet {
			fmt.Println(resp.ActiveProfile)
			return nil
		}
		fmt.Printf("Active Profile: %s (%s)\n", resp.ActiveProfile, mdmStr)
		return nil

	case "set":
		if fs.NArg() < 1 {
			return fmt.Errorf("missing profile name (permissive, standard, microvm-hardened)")
		}

		targetProfile := fs.Arg(0)
		resp, err := client.SetProfile(ctx, targetProfile)
		if err != nil {
			return fmt.Errorf("failed to set profile: %w", err)
		}

		if !resp.Success {
			return fmt.Errorf("failed to activate profile %s: %s", targetProfile, resp.ErrorMessage)
		}

		if *asJSON {
			b, _ := json.MarshalIndent(map[string]any{"active_profile": resp.ActiveProfile, "success": true}, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		if !*quiet {
			fmt.Printf("✓ Active security profile updated to: %s\n", resp.ActiveProfile)
		}
		return nil

	default:
		return fmt.Errorf("unknown profile subcommand %q. Available: get, set", sub)
	}
}
