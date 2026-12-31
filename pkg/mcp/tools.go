package mcp

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/aegisbox/internal/argus"
	"github.com/bonjoski/aegisbox/internal/ux"
)

// MCPTool defines the schema for an MCP exposed tool.
type MCPTool struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	InputSchema interface{} `json:"inputSchema"`
}

// ToolConfig controls execution isolation, signing, and lease redemption settings for MCP tool invocations.
type ToolConfig struct {
	AllowDegradedLocal bool
	LocksmithBroker    *LocksmithBroker
	ReceiptSigner      ReceiptSigner
	ReceiptDir         string
}

// GetAvailableTools returns the harmonized UB-MCP-v1 tools provided by Aegisbox to IDE agents.
func GetAvailableTools() []MCPTool {
	return []MCPTool{
		{
			Name:        "aegisbox_exec",
			Description: "Execute a command inside an isolated shadow workspace with opaque Locksmith secret leases, secret leak blocking, diff capture, and BLPR-v1 receipt emission",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"command":       map[string]interface{}{"type": "string", "description": "Shell command to execute inside the sandbox"},
					"workspace":     map[string]interface{}{"type": "string", "description": "Optional target workspace directory path to mount into the shadow sandbox"},
					"apply":         map[string]interface{}{"type": "boolean", "description": "If true, persist modified files back to the host workspace upon success"},
					"session_id":    map[string]interface{}{"type": "string", "description": "Optional Fabrial session correlation ID (e.g. sess_01J...) for opaque lease binding and BLPR-v1 receipts"},
					"secret_leases": map[string]interface{}{"type": "array", "description": "Opaque Locksmith lease IDs redeemed directly over LOCKSMITH_SOCKET without exposing secret bytes to LLM context", "items": map[string]interface{}{"type": "string"}},
					"emit_receipt":  map[string]interface{}{"type": "boolean", "description": "If true, require emitting a signed BLPR-v1 DSSE receipt under FABRIAL_RECEIPT_DIR"},
				},
				"required": []string{"command"},
			},
		},
		{
			Name:        "aegisbox_vet",
			Description: "Perform pre-flight AST audit and hallucinated package slopsquatting check on a command",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"command":      map[string]interface{}{"type": "string", "description": "Shell command string to audit"},
					"workspace":    map[string]interface{}{"type": "string", "description": "Optional target workspace directory path for receipt correlation"},
					"session_id":   map[string]interface{}{"type": "string", "description": "Optional Fabrial session correlation ID for BLPR-v1 receipts"},
					"emit_receipt": map[string]interface{}{"type": "boolean", "description": "If true, require emitting a signed BLPR-v1 DSSE receipt under FABRIAL_RECEIPT_DIR"},
				},
				"required": []string{"command"},
			},
		},
		{
			Name:        "aegisbox_diff",
			Description: "Inspect file changes generated during sandboxed execution",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"workspace":    map[string]interface{}{"type": "string", "description": "Optional target workspace directory path"},
					"session_id":   map[string]interface{}{"type": "string", "description": "Optional Fabrial session correlation ID for BLPR-v1 receipts"},
					"emit_receipt": map[string]interface{}{"type": "boolean", "description": "If true, require emitting a signed BLPR-v1 DSSE receipt under FABRIAL_RECEIPT_DIR"},
				},
			},
		},
	}
}

// HandleToolCall executes the corresponding Aegisbox engine logic in strict fail-closed microVM mode.
func HandleToolCall(ctx context.Context, name string, args map[string]interface{}) (string, error) {
	return HandleToolCallWithConfig(ctx, name, args, ToolConfig{AllowDegradedLocal: false})
}

// HandleToolCallWithConfig executes the corresponding Aegisbox engine logic with explicit isolation settings.
func HandleToolCallWithConfig(ctx context.Context, name string, args map[string]interface{}, cfg ToolConfig) (string, error) {
	if args == nil {
		args = map[string]interface{}{}
	}
	sessionID, _ := args["session_id"].(string)
	emitReceipt, emitSpecified := parseOptionalBool(args, "emit_receipt")
	workspaceArg, _ := args["workspace"].(string)

	switch name {
	case "aegisbox_vet":
		return handleVetTool(ctx, args, cfg, sessionID, workspaceArg, emitReceipt, emitSpecified)
	case "aegisbox_exec":
		return handleExecTool(ctx, args, cfg, sessionID, workspaceArg, emitReceipt, emitSpecified)
	case "aegisbox_diff":
		return handleDiffTool(ctx, cfg, sessionID, workspaceArg, emitReceipt, emitSpecified)
	default:
		return "", &UBMCPError{
			SchemaVersion:  UBMCPSchemaVersion,
			Tool:           BLPRProducerTool,
			Code:           "AEGISBOX_UNKNOWN_TOOL",
			ExitCode:       ExitPolicyDeny,
			Retryable:      false,
			Summary:        fmt.Sprintf("Unknown Aegisbox MCP tool: %s", ux.SanitizeSingleLine(name)),
			RemediationCmd: "aegisbox mcp help",
			Why:            "Only registered tools returned by tools/list may be invoked.",
		}
	}
}

func handleVetTool(ctx context.Context, args map[string]interface{}, cfg ToolConfig, sessionID, workspaceArg string, emitReceipt, emitSpecified bool) (string, error) {
	cmdVal, ok := args["command"].(string)
	if !ok || strings.TrimSpace(cmdVal) == "" {
		return "", &UBMCPError{
			SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_INVALID_ARGUMENTS",
			ExitCode: ExitPolicyDeny, Retryable: true,
			Summary: "Missing required 'command' argument for aegisbox_vet.", RemediationCmd: `aegisbox vet "go test ./..."`,
			Why: "Pre-flight vetting requires a non-empty shell command string to parse and audit.",
		}
	}

	analyzer := argus.NewPreFlightAnalyzer(argus.LevelStrict).WithPackageVerifier(argus.NewPublicRegistryVerifier())
	report, err := analyzer.Analyze(ctx, cmdVal)
	if err != nil {
		return "", &UBMCPError{
			SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_VET_FAILED",
			ExitCode: ExitSupplyChainBlock, Retryable: false,
			Summary:        fmt.Sprintf("Pre-flight vet analysis failed: %s", ux.SanitizeSingleLine(err.Error())),
			RemediationCmd: `aegisbox vet "go test ./..."`,
			Why:            "Aegisbox fails closed when command AST or package vetting cannot complete.",
		}
	}

	cmdHash := sha512Hex(cmdVal)
	if !report.Allowed {
		return "", buildVetBlockedError(ctx, cfg, sessionID, workspaceArg, cmdVal, cmdHash, report, emitReceipt, emitSpecified)
	}

	if !emitSpecified || emitReceipt {
		if _, _, rErr := EmitBLPRReceipt(ctx, ReceiptParams{
			ReceiptDir: cfg.ReceiptDir, SessionID: sessionID, WorkspaceDir: workspaceArg,
			SubjectName: "aegisbox_vet", SubjectDigest: cmdHash, SubjectDigestSHA256: sha256Hex(cmdVal),
			Verdict: ReceiptVerdictAllow, Proven: true,
			Claims: map[string]interface{}{
				"tool_action": "aegisbox_vet", "findings_count": len(report.Findings), "proven_findings": 0,
			},
			Signer: resolveReceiptSigner(cfg), ExplicitEmit: emitReceipt,
		}); rErr != nil {
			return "", rErr
		}
	}

	var sb strings.Builder
	sb.WriteString("✅ Pre-Flight Gate PASSED: Command is safe to execute.\n")
	for i, f := range report.Findings {
		fmt.Fprintf(&sb, "  [%d] [%s] %s: %s (Matched: %s)\n",
			i+1, ux.SanitizeSingleLine(string(f.Severity)), ux.SanitizeSingleLine(f.RuleID),
			ux.SanitizeSingleLine(f.Description), ux.SanitizeSingleLine(f.MatchedText))
	}
	return sb.String(), nil
}

func buildVetBlockedError(ctx context.Context, cfg ToolConfig, sessionID, workspaceArg, cmdVal, cmdHash string, report *argus.ASTReport, emitReceipt, emitSpecified bool) error {
	findingDesc := "Command violates Aegisbox pre-flight security policy."
	if len(report.Findings) > 0 {
		findingDesc = ux.SanitizeSingleLine(report.Findings[0].Description)
	}
	rcptID := ""
	if !emitSpecified || emitReceipt {
		var rErr error
		rcptID, _, rErr = EmitBLPRReceipt(ctx, ReceiptParams{
			ReceiptDir: cfg.ReceiptDir, SessionID: sessionID, WorkspaceDir: workspaceArg,
			SubjectName: "aegisbox_vet", SubjectDigest: cmdHash, SubjectDigestSHA256: sha256Hex(cmdVal),
			Verdict: ReceiptVerdictDeny, Proven: true, FixForwardCode: "AEGISBOX_VET_BLOCKED",
			Claims: map[string]interface{}{
				"tool_action": "aegisbox_vet", "findings_count": len(report.Findings), "proven_findings": len(report.Findings),
			},
			Signer: resolveReceiptSigner(cfg), ExplicitEmit: emitReceipt,
		})
		if rErr != nil {
			return rErr
		}
	}
	return &UBMCPError{
		SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_VET_BLOCKED",
		ExitCode: ExitSupplyChainBlock, Retryable: true,
		Summary:        fmt.Sprintf("Pre-flight gate blocked command: %s", findingDesc),
		RemediationCmd: "argus vet --strict",
		Why:            "Aegisbox blocks unvetted downloads, dangerous shell AST patterns, and suspected slopsquatted packages before execution.",
		SelfHeal: &SelfHealSuggestion{
			SuggestedTool: "argus_vet", SuggestedArgs: map[string]interface{}{"strict": true}, RequiresHumanApproval: false,
		},
		ReceiptID: rcptID,
	}
}

func handleDiffTool(ctx context.Context, cfg ToolConfig, sessionID, workspaceArg string, emitReceipt, emitSpecified bool) (string, error) {
	if !emitSpecified || emitReceipt {
		if _, _, rErr := EmitBLPRReceipt(ctx, ReceiptParams{
			ReceiptDir: cfg.ReceiptDir, SessionID: sessionID, WorkspaceDir: workspaceArg,
			SubjectName: "aegisbox_diff", SubjectDigest: sha512Hex("aegisbox_diff:" + workspaceArg),
			SubjectDigestSHA256: sha256Hex("aegisbox_diff:" + workspaceArg),
			Verdict:             ReceiptVerdictAllow, Proven: true,
			Claims: map[string]interface{}{"tool_action": "aegisbox_diff", "proven_findings": 0},
			Signer: resolveReceiptSigner(cfg), ExplicitEmit: emitReceipt,
		}); rErr != nil {
			return "", rErr
		}
	}
	return "No active detached session found.", nil
}

func resolveReceiptSigner(cfg ToolConfig) ReceiptSigner {
	if cfg.ReceiptSigner != nil {
		return cfg.ReceiptSigner
	}
	if cfg.LocksmithBroker != nil {
		return cfg.LocksmithBroker
	}
	return nil
}

func resolveWorkspaceDir(workspaceArg string) (string, error) {
	ws := strings.TrimSpace(workspaceArg)
	if ws == "" {
		return os.Getwd()
	}
	if strings.ContainsRune(ws, '\x00') {
		return "", errors.New("workspace path contains NUL byte")
	}
	clean := filepath.Clean(ws)
	fi, err := os.Stat(clean)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%s is not a directory", clean)
	}
	return clean, nil
}

func parseOptionalBool(args map[string]interface{}, key string) (bool, bool) {
	raw, exists := args[key]
	if !exists || raw == nil {
		return false, false
	}
	v, ok := raw.(bool)
	return v, ok
}

func parseStringSliceArg(args map[string]interface{}, key string) ([]string, error) {
	raw, exists := args[key]
	if !exists || raw == nil {
		return nil, nil
	}
	switch typed := raw.(type) {
	case []string:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" {
				return nil, fmt.Errorf("%s cannot contain empty lease IDs", key)
			}
			out = append(out, trimmed)
		}
		return out, nil
	case []interface{}:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			s, ok := item.(string)
			if !ok || strings.TrimSpace(s) == "" {
				return nil, fmt.Errorf("%s must contain only non-empty strings", key)
			}
			out = append(out, strings.TrimSpace(s))
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%s must be an array of strings", key)
	}
}

func sha512Hex(s string) string {
	sum := sha512.Sum512([]byte(s))
	return hex.EncodeToString(sum[:])
}

func sha256Hex(s string) string {
	// cbom:ignore-non-crypto reason="external in-toto/SLSA interop digest alongside sha512"
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
