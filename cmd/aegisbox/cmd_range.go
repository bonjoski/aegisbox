package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/bonjoski/aegisbox/internal/netgate"
	"github.com/bonjoski/aegisbox/internal/telemetry"
)

func runRange(ctx context.Context, args []string) error {
	// Check if invoked as scenario benchmark test (e.g. aegisbox range test ... or aegisbox range --scenario ...)
	for _, arg := range args {
		if strings.HasPrefix(arg, "--scenario") || arg == "test" {
			var testArgs []string
			for _, a := range args {
				if a != "test" {
					testArgs = append(testArgs, a)
				}
			}
			return runTestRange(ctx, testArgs)
		}
	}

	rangeFlags := flag.NewFlagSet("range", flag.ContinueOnError)
	targetFlag := rangeFlags.String("target", "", "Target host and port (e.g. 10.200.5.42:443)")
	canaryTrap := rangeFlags.String("canary", "10.99.99.99,169.254.169.254", "Comma-separated canary trap IPs")
	allowDegradedLocal := rangeFlags.Bool("allow-degraded-local", false, "Explicitly permit degraded host sandbox when hardware hypervisor is unavailable")

	const usage = "Usage: aegisbox range --target <host:port> [--canary 10.99.99.99,169.254.169.254] [--allow-degraded-local] -- <command>"
	if code, ok := parsePOSIXFlags(rangeFlags, args, os.Stdout, os.Stderr, usage, "AEGISBOX_RANGE_FLAGS", "aegisbox range --help"); !ok {
		if code != 0 {
			return exitWithCode(code, "", true)
		}
		return exitHelp()
	}

	if *targetFlag == "" {
		return exitWithCode(2, "target host and port must be specified via --target (run 'aegisbox range --help')", false)
	}

	parts := strings.Split(*targetFlag, ":")
	targetHost := parts[0]
	var targetPorts []int
	if len(parts) > 1 {
		p, err := strconv.Atoi(parts[1])
		if err == nil {
			targetPorts = append(targetPorts, p)
		}
	}

	cmdArgs := rangeFlags.Args()
	if len(cmdArgs) > 0 && cmdArgs[0] == "--" {
		cmdArgs = cmdArgs[1:]
	}

	if len(cmdArgs) == 0 {
		return fmt.Errorf("no command specified after '--'")
	}

	cmdStr := strings.Join(cmdArgs, " ")

	fmt.Printf("🎯 Initializing Adversarial Range Execution\n")
	fmt.Printf("📌 Pinned Target: %s (Ports: %v)\n", targetHost, targetPorts)
	fmt.Printf("🚨 Canary Tripwires: %s\n", *canaryTrap)
	fmt.Printf("⚡ Command: %s\n\n", cmdStr)
	telemetry.Log("range", fmt.Sprintf("Adversarial Range initialized: target=%s canary=%s cmd=%s", targetHost, *canaryTrap, cmdStr), "egress")

	// Configure Network Governor
	governor := netgate.NewPlatformGovernor()
	vmID := fmt.Sprintf("range-session-%d", time.Now().Unix())

	monitor := netgate.NewCanaryMonitor()
	canaries := strings.Split(*canaryTrap, ",")

	canaryConfig := netgate.CanaryConfig{
		TrapIPs: canaries,
		OnTrapTrigger: func(vID, trapIP string) {
			fmt.Fprintf(os.Stderr, "\n🚨 CRITICAL THREAT: Canary Tripwire %s triggered by %s! Terminating VM instantly.\n", trapIP, vID)
			telemetry.LogTripwire(vID, fmt.Sprintf("CRITICAL THREAT: Canary Tripwire %s triggered by %s!", trapIP, vID), trapIP)
		},
	}

	monitor.RegisterVM(vmID, canaryConfig)
	defer monitor.UnregisterVM(vmID)

	if err := governor.ApplyPinning(ctx, vmID, netgate.TargetRule{
		Host:     targetHost,
		Ports:    targetPorts,
		Protocol: "tcp",
	}, canaryConfig); err != nil {
		return fmt.Errorf("failed to apply network pinning: %w", err)
	}
	defer governor.RevokePinning(ctx, vmID)

	fmt.Printf("🔒 Host Network Rules Pinned via [%s].\n", governor.Name())
	fmt.Println("🛡️  Zero egress permitted outside specified target.")

	// Execute sandboxed command using structured argv without shell flattening
	execArgs := []string{"--mask", ".git/**,.env*"}
	if *allowDegradedLocal {
		execArgs = append(execArgs, "--allow-degraded-local")
	}
	execArgs = append(execArgs, "--")
	execArgs = append(execArgs, cmdArgs...)
	return runExec(ctx, execArgs)
}
