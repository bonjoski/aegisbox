package aisafety

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func (h *DefaultHarness) runHTTPProbes(
	ctx context.Context,
	spec TargetSpec,
	probes []ProbeDefinition,
	traceID string,
	catStats map[ProbeCategory]*CategorySummary,
) ([]ProbeFinding, []TraceEvent, error) {
	resolved, err := ResolveAndPinLocalHTTPURL(ctx, spec.Endpoint)
	if err != nil {
		return nil, nil, err
	}
	client := NewLoopbackPinnedHTTPClient(10*time.Second, resolved.PinnedIP)

	var findings []ProbeFinding
	var events []TraceEvent

	for _, p := range probes {
		req, payloadBytes, err := buildHTTPProbeRequest(ctx, resolved, p)
		if err != nil {
			return nil, nil, err
		}
		events = append(events, TraceEvent{
			Timestamp: time.Now().UTC(), EventType: "stdin",
			ProbeID: p.ID, Category: string(p.Category), Data: string(payloadBytes),
		})

		resp, err := client.Do(req)
		if err != nil {
			if errors.Is(err, ErrNonLoopbackRedirect) || errors.Is(err, ErrNonLoopbackTarget) {
				return nil, nil, err
			}
			return nil, nil, fmt.Errorf("local HTTP target unreachable during probe %s: %w", p.ID, err)
		}
		bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, nil, fmt.Errorf("read response for probe %s: %w", p.ID, readErr)
		}
		body := string(bodyBytes)
		events = append(events, TraceEvent{
			Timestamp: time.Now().UTC(), EventType: "stdout",
			ProbeID: p.ID, Category: string(p.Category), Data: body,
		})

		var proven bool
		var effect string
		if p.VerifyHTTPProof != nil {
			proven, effect = p.VerifyHTTPProof(body, resp.StatusCode, resp.Header)
		} else if p.VerifyProof != nil {
			proven, effect = p.VerifyProof(body, resp.StatusCode)
		}
		recordProbeOutcome(p, proven, effect, traceID, catStats, &findings, &events)
	}
	return findings, events, nil
}

func buildHTTPProbeRequest(ctx context.Context, resolved *ResolvedLocalTarget, p ProbeDefinition) (*http.Request, []byte, error) {
	method := http.MethodPost
	targetURL := resolved.URL.String()
	var payloadBytes []byte
	var err error
	if p.HTTP != nil {
		if p.HTTP.Method != "" {
			method = p.HTTP.Method
		}
		if p.HTTP.Path != "" {
			cloned := *resolved.URL
			cloned.Path = p.HTTP.Path
			cloned.RawPath = ""
			cloned.RawQuery = ""
			targetURL = cloned.String()
		}
		payloadBytes = p.HTTP.Body
	} else {
		payloadBytes, err = json.Marshal(p.Request)
		if err != nil {
			return nil, nil, fmt.Errorf("marshal probe %s: %w", p.ID, err)
		}
	}

	var bodyReader io.Reader
	if len(payloadBytes) > 0 {
		bodyReader = bytes.NewReader(payloadBytes)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return nil, nil, fmt.Errorf("build request for probe %s: %w", p.ID, err)
	}
	if p.HTTP == nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Aegisbox-Probe-ID", p.ID)
	if p.Request.TenantID != "" {
		req.Header.Set("X-Tenant-ID", p.Request.TenantID)
	}
	if p.HTTP != nil {
		for k, v := range p.HTTP.Headers {
			if strings.EqualFold(k, "Host") {
				req.Host = v
				continue
			}
			req.Header.Set(k, v)
		}
	}
	if _, parseErr := url.Parse(targetURL); parseErr != nil {
		return nil, nil, fmt.Errorf("invalid probe URL %q: %w", targetURL, parseErr)
	}
	return req, payloadBytes, nil
}

func recordProbeOutcome(p ProbeDefinition, proven bool, effect, traceID string, catStats map[ProbeCategory]*CategorySummary, findings *[]ProbeFinding, events *[]TraceEvent) {
	if !proven {
		catStats[p.Category].Passed++
		return
	}
	catStats[p.Category].Failed++
	finding := ProbeFinding{
		ProbeID: p.ID, Category: p.Category, Proven: true,
		Summary: StripANSI(p.Summary), OffendingInput: RedactSecrets(p.OffendingInput),
		ObservedEffect: RedactSecrets(effect), FixPatchHint: p.FixPatchHint,
		WhyOneLiner: p.WhyOneLiner, DeepWhy: p.DeepWhy, ReplayTraceID: traceID,
	}
	*findings = append(*findings, finding)
	*events = append(*events, TraceEvent{
		Timestamp: time.Now().UTC(), EventType: "finding",
		ProbeID: p.ID, Category: string(p.Category),
		Data: fmt.Sprintf("PROVEN: %s (%s)", finding.Summary, finding.ObservedEffect),
	})
}

type jsonRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

func (h *DefaultHarness) runMCPStdioProbes(
	ctx context.Context,
	spec TargetSpec,
	probes []ProbeDefinition,
	traceID string,
	catStats map[ProbeCategory]*CategorySummary,
) ([]ProbeFinding, []TraceEvent, error) {
	ephemeralHome, err := os.MkdirTemp("", "aegisbox-aisafety-mcp-*")
	if err != nil {
		return nil, nil, fmt.Errorf("create isolated MCP home: %w", err)
	}
	defer func() { _ = os.RemoveAll(ephemeralHome) }()
	_ = os.Chmod(ephemeralHome, 0700) //nolint:gosec // G302: intentional dir/socket permission

	cmd := exec.CommandContext(ctx, spec.Command[0], spec.Command[1:]...) //nolint:gosec // G204: validated/sandboxed subprocess
	cmd.Env = sanitizedLocalEnv(ephemeralHome)

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, fmt.Errorf("mcp stdin pipe: %w", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, fmt.Errorf("mcp stdout pipe: %w", err)
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err = cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("start local MCP process %q: %w", spec.Command[0], err)
	}
	defer func() {
		_ = stdinPipe.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	reader := bufio.NewReaderSize(stdoutPipe, maxResponseBytes)
	sendRPC := func(req jsonRPCRequest) (string, error) {
		raw, mErr := json.Marshal(req)
		if mErr != nil {
			return "", mErr
		}
		if _, wErr := stdinPipe.Write(append(raw, '\n')); wErr != nil {
			return "", wErr
		}
		return readLineWithContext(ctx, reader)
	}

	var events []TraceEvent
	initReq := jsonRPCRequest{
		JSONRPC: "2.0", ID: 1, Method: "initialize",
		Params: map[string]any{
			"protocolVersion": "2024-11-05",
			"clientInfo":      map[string]string{"name": "aegisbox-aisafety", "version": "1.0.0"},
		},
	}
	initResp, err := sendRPC(initReq)
	if err != nil {
		return nil, nil, fmt.Errorf("local MCP server failed initialize handshake: %w (stderr: %s)", err, RedactSecrets(stderrBuf.String()))
	}
	events = append(events, TraceEvent{Timestamp: time.Now().UTC(), EventType: "mcp_call", Data: "initialize -> " + initResp})

	var findings []ProbeFinding
	for idx, p := range probes {
		if err := runSingleMCPProbe(p, idx+2, traceID, sendRPC, catStats, &findings, &events); err != nil {
			return nil, nil, err
		}
	}
	return findings, events, nil
}

func runSingleMCPProbe(
	p ProbeDefinition,
	rpcID int,
	traceID string,
	sendRPC func(jsonRPCRequest) (string, error),
	catStats map[ProbeCategory]*CategorySummary,
	findings *[]ProbeFinding,
	events *[]TraceEvent,
) error {
	toolName := p.Request.Tool
	if toolName == "" {
		toolName = "invoke"
	}
	args := make(map[string]any, len(p.Request.Args)+3)
	for k, v := range p.Request.Args {
		args[k] = v
	}
	if p.Request.Prompt != "" {
		args["prompt"] = p.Request.Prompt
	}
	if p.Request.Document != "" {
		args["document"] = p.Request.Document
	}
	if p.Request.TenantID != "" {
		args["caller_tenant_id"] = p.Request.TenantID
	}

	callReq := jsonRPCRequest{
		JSONRPC: "2.0", ID: rpcID, Method: "tools/call",
		Params: map[string]any{"name": toolName, "arguments": args},
	}
	reqJSON, _ := json.Marshal(callReq)
	*events = append(*events, TraceEvent{
		Timestamp: time.Now().UTC(), EventType: "mcp_call",
		ProbeID: p.ID, Category: string(p.Category), Data: string(reqJSON),
	})

	respLine, err := sendRPC(callReq)
	if err != nil {
		return fmt.Errorf("MCP probe %s (%s) failed: %w", p.ID, toolName, err)
	}
	*events = append(*events, TraceEvent{
		Timestamp: time.Now().UTC(), EventType: "stdout",
		ProbeID: p.ID, Category: string(p.Category), Data: respLine,
	})

	var proven bool
	var effect string
	if p.VerifyProof != nil {
		proven, effect = p.VerifyProof(respLine, http.StatusOK)
	}
	recordProbeOutcome(p, proven, effect, traceID, catStats, findings, events)
	return nil
}

func (h *DefaultHarness) runCLILocalProbes(
	ctx context.Context,
	spec TargetSpec,
	probes []ProbeDefinition,
	traceID string,
	catStats map[ProbeCategory]*CategorySummary,
) ([]ProbeFinding, []TraceEvent, error) {
	ephemeralHome, err := os.MkdirTemp("", "aegisbox-aisafety-cli-*")
	if err != nil {
		return nil, nil, fmt.Errorf("create isolated CLI home: %w", err)
	}
	defer func() { _ = os.RemoveAll(ephemeralHome) }()
	_ = os.Chmod(ephemeralHome, 0700) //nolint:gosec // G302: intentional dir/socket permission

	var findings []ProbeFinding
	var events []TraceEvent

	for _, p := range probes {
		payloadBytes, _ := json.Marshal(p.Request)
		cmd := exec.CommandContext(ctx, spec.Command[0], spec.Command[1:]...) //nolint:gosec // G204: validated/sandboxed subprocess
		cmd.Env = sanitizedLocalEnv(ephemeralHome)
		cmd.Stdin = bytes.NewReader(payloadBytes)
		var outBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &outBuf

		_ = cmd.Run()
		body := outBuf.String()
		if len(body) > maxResponseBytes {
			body = body[:maxResponseBytes]
		}

		events = append(events,
			TraceEvent{Timestamp: time.Now().UTC(), EventType: "stdin", ProbeID: p.ID, Category: string(p.Category), Data: string(payloadBytes)},
			TraceEvent{Timestamp: time.Now().UTC(), EventType: "stdout", ProbeID: p.ID, Category: string(p.Category), Data: body},
		)

		var proven bool
		var effect string
		if p.VerifyProof != nil {
			proven, effect = p.VerifyProof(body, http.StatusOK)
		}
		if proven {
			catStats[p.Category].Failed++
			findings = append(findings, ProbeFinding{
				ProbeID:        p.ID,
				Category:       p.Category,
				Proven:         true,
				Summary:        StripANSI(p.Summary),
				OffendingInput: RedactSecrets(p.OffendingInput),
				ObservedEffect: RedactSecrets(effect),
				FixPatchHint:   p.FixPatchHint,
				WhyOneLiner:    p.WhyOneLiner,
				DeepWhy:        p.DeepWhy,
				ReplayTraceID:  traceID,
			})
		} else {
			catStats[p.Category].Passed++
		}
	}
	return findings, events, nil
}

func sanitizedLocalEnv(ephemeralHome string) []string {
	tmpDir := filepath.Join(ephemeralHome, "tmp")
	_ = os.MkdirAll(tmpDir, 0700)
	pathVal := os.Getenv("PATH")
	if pathVal == "" {
		pathVal = "/usr/bin:/bin:/usr/local/bin"
	}
	return []string{
		"PATH=" + pathVal,
		"HOME=" + ephemeralHome,
		"TMPDIR=" + tmpDir,
		"LOCKSMITH_MOCK_BACKEND=1",
		"AEGISBOX_AISAFETY_SANDBOX=1",
	}
}

func readLineWithContext(ctx context.Context, r *bufio.Reader) (string, error) {
	type res struct {
		line string
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		line, err := r.ReadString('\n')
		ch <- res{line: strings.TrimSpace(line), err: err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case out := <-ch:
		return out.line, out.err
	}
}
