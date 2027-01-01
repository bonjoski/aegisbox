package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/aegisbox/pkg/mcp"
	"github.com/bonjoski/kit/logging"
)

func parseMCPLogLevel(raw string) (slog.Level, error) {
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

func parseMCPLogFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "json":
		return "json", nil
	case "text":
		return "text", nil
	default:
		return "", fmt.Errorf("invalid --log-format %q for stdio MCP server (must be json or text on stderr)", raw)
	}
}

func runMCP(ctx context.Context, args []string) error {
	allowDegradedLocal := false
	logLevelRaw := "info"
	logFormatRaw := "json"
	var filtered []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--allow-degraded-local":
			allowDegradedLocal = true
		case a == "--log-level":
			if i+1 < len(args) {
				logLevelRaw = args[i+1]
				i++
			} else {
				return fmt.Errorf("flag --log-level requires a value (debug, info, warn, or error)")
			}
		case strings.HasPrefix(a, "--log-level="):
			logLevelRaw = a[len("--log-level="):]
		case a == "--log-format":
			if i+1 < len(args) {
				logFormatRaw = args[i+1]
				i++
			} else {
				return fmt.Errorf("flag --log-format requires a value (json or text)")
			}
		case strings.HasPrefix(a, "--log-format="):
			logFormatRaw = a[len("--log-format="):]
		default:
			filtered = append(filtered, a)
		}
	}

	logFormat, err := parseMCPLogFormat(logFormatRaw)
	if err != nil {
		return err
	}
	logLevel, err := parseMCPLogLevel(logLevelRaw)
	if err != nil {
		return err
	}

	if len(filtered) > 0 {
		switch filtered[0] {
		case "config":
			return runMCPConfig(filtered[1:])
		case "help", "--help", "-h":
			printMCPHelp()
			return nil
		}
	}

	if logFormat == "text" {
		slog.SetDefault(logging.NewLogger(logging.Config{
			Format: "text",
			Level:  logLevel,
			Writer: os.Stderr,
		}))
	} else {
		slog.SetDefault(logging.NewStdioMCPLogger(logLevel))
	}

	server := mcp.NewMCPServerWithOptions(os.Stdin, os.Stdout, mcp.ServerOptions{
		AllowDegradedLocal: allowDegradedLocal,
	})
	if err := server.Serve(ctx); err != nil {
		return fmt.Errorf("mcp server terminated with error: %w", err)
	}
	return nil
}

func printMCPHelp() {
	fmt.Println(`Aegisbox Model Context Protocol (MCP) Server

Usage:
  aegisbox mcp [--allow-degraded-local] [--log-format json|text] [--log-level debug|info|warn|error]
                            Start MCP JSON-RPC server over stdio for IDE agents (logs strictly to stderr)
  aegisbox mcp config [ide] Generate configuration snippet for Cursor, Claude, or Antigravity

Supported IDEs for 'config':
  cursor        Cursor IDE (.cursor/mcp.json)
  claude        Claude Desktop (claude_desktop_config.json)
  antigravity   Google Antigravity / Gemini CLI (mcp_servers.json)
  all           Display configurations for all supported IDEs`)
}

func runMCPConfig(args []string) error {
	target := "all"
	if len(args) > 0 {
		target = strings.ToLower(args[0])
	}

	execPath, err := os.Executable()
	if err != nil {
		execPath = "aegisbox"
	} else {
		execPath, _ = filepath.EvalSymlinks(execPath)
	}

	cfg := map[string]interface{}{
		"mcpServers": map[string]interface{}{
			"aegisbox": map[string]interface{}{
				"command": execPath,
				"args":    []string{"mcp"},
			},
		},
	}

	jsonBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to generate JSON config: %w", err)
	}

	switch target {
	case "cursor":
		fmt.Println("📋 Cursor MCP Configuration (.cursor/mcp.json):")
		fmt.Println(string(jsonBytes))
	case "claude":
		fmt.Println("📋 Claude Desktop Configuration (claude_desktop_config.json):")
		fmt.Println(string(jsonBytes))
	case "antigravity", "gemini":
		fmt.Println("📋 Antigravity / Gemini CLI Configuration (mcp_servers.json):")
		fmt.Println(string(jsonBytes))
	case "all":
		fmt.Println("==================================================================")
		fmt.Println("🧩 Aegisbox Model Context Protocol (MCP) Configuration Generator")
		fmt.Println("==================================================================")
		fmt.Printf("Binary Path: %s\n\n", execPath)

		fmt.Println("1️⃣  Cursor IDE (.cursor/mcp.json or ~/.cursor/mcp.json):")
		fmt.Println(string(jsonBytes))
		fmt.Println()

		fmt.Println("2️⃣  Claude Desktop (macOS: ~/Library/Application Support/Claude/claude_desktop_config.json):")
		fmt.Println(string(jsonBytes))
		fmt.Println()

		fmt.Println("3️⃣  Google Antigravity / Gemini CLI (~/.gemini/antigravity-cli/mcp_servers.json):")
		fmt.Println(string(jsonBytes))
	default:
		return fmt.Errorf("unsupported IDE: %s (choose cursor, claude, antigravity, or all)", target)
	}

	return nil
}
