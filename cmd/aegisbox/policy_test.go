package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/bonjoski/aegisbox/internal/epvp"
	"github.com/bonjoski/aegisbox/internal/ux"
)

func TestCLI_PolicyManifestAndValidate(t *testing.T) {
	t.Run("manifest emits valid PPMS v1 JSON", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCLIWithIO([]string{"policy", "manifest", "--json"}, nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("invalid manifest JSON: %v", err)
		}
		if doc["tool"] != "aegisbox" || doc["manifest_version"] != "1.0" || doc["epvp_version"] != "1.0" || doc["category"] != "isolation_runtime" {
			t.Fatalf("unexpected manifest header: %+v", doc)
		}
	})

	t.Run("validate accepts valid stdin payload", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"airgapped","max_memory_mb":2048,"max_vcpus":2,"timeout_seconds":300,"ephemeral_cow":true}}`)
		code := runCLIWithIO([]string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || !resp.Valid {
			t.Fatalf("expected valid EPVP response, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate fails closed on invalid policy", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"airgapped","max_memory_mb":999999}}`)
		code := runCLIWithIO([]string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1, got %d", code)
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || resp.Valid || len(resp.Errors) == 0 {
			t.Fatalf("expected invalid EPVP response with errors, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate rejects missing --stdin or positional argv smuggling", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCLIWithIO([]string{"policy", "validate", `{"policy":{}}`}, strings.NewReader(""), &stdout, &stderr)
		if code != 2 {
			t.Fatalf("expected exit 2 (usage), got %d", code)
		}
	})
}

func TestCLI_StartupPolicyFailClosedRedactedAndEnforcement(t *testing.T) {
	const rawSentinel = "SECRET_UNTRUSTED_AEGISBOX_VALUE_9911!"

	t.Run("malformed BONJOSKI_POLICY_AEGISBOX fails closed with redacted UB-CLI-v2 JSON", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_AEGISBOX", `{"network_isolation":"`+rawSentinel+`","evil":1}`)
		var stdout, stderr bytes.Buffer
		code := runCLIWithIO([]string{"exec", "--dry-run", "--json", "--", "echo", "hi"}, nil, &stdout, &stderr)
		if code != 10 {
			t.Fatalf("expected exit 10, got %d (stderr=%q)", code, stderr.String())
		}
		if strings.Contains(stderr.String(), rawSentinel) || strings.Contains(stdout.String(), rawSentinel) {
			t.Fatalf("RAW_LEAK: raw policy value echoed to output: %q", stderr.String())
		}
		var ff ux.FixForwardError
		if err := json.Unmarshal(stderr.Bytes(), &ff); err != nil || ff.Code != "AEGISBOX_POLICY_INVALID" || ff.EnvVar != "BONJOSKI_POLICY_AEGISBOX" || ff.Field == "" || ff.RemediationCmd == "" {
			t.Fatalf("expected redacted UB-CLI-v2 FixForwardError JSON, got err=%v body=%q ff=%+v", err, stderr.String(), ff)
		}
	})

	t.Run("oversized, trailing, and duplicate BONJOSKI_POLICY_AEGISBOX fail closed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			val  string
		}{
			{"oversized", `{"network_isolation":"` + strings.Repeat("Z", epvp.MaxEnvPolicyBytes+16) + `"}`},
			{"trailing", `{"network_isolation":"airgapped"}{"extra":1}`},
			{"duplicate", `{"network_isolation":"bridge","network_isolation":"airgapped"}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("BONJOSKI_POLICY_AEGISBOX", tc.val)
				var stdout, stderr bytes.Buffer
				code := runCLIWithIO([]string{"exec", "--dry-run", "--json", "--", "echo", "hi"}, nil, &stdout, &stderr)
				if code != 10 {
					t.Fatalf("expected exit 10 for %s, got %d (stderr=%q)", tc.name, code, stderr.String())
				}
				if strings.Contains(stderr.String(), strings.Repeat("Z", 32)) {
					t.Fatalf("RAW_LEAK: oversized policy payload leaked to stderr")
				}
			})
		}
	})

	t.Run("exemptions stay operational even when BONJOSKI_POLICY_AEGISBOX is invalid", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_AEGISBOX", `{"network_isolation":"invalid_evil"}`)
		exemptCmds := [][]string{
			{"--help"},
			{"version", "--json"},
			{"policy", "manifest", "--json"},
			{"policy", "validate", "--stdin"},
		}
		for _, args := range exemptCmds {
			var stdout, stderr bytes.Buffer
			var stdin *strings.Reader
			if len(args) >= 2 && args[1] == "validate" {
				stdin = strings.NewReader(`{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"airgapped"}}`)
			} else {
				stdin = strings.NewReader("")
			}
			code := runCLIWithIO(args, stdin, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("exempt command %v failed under invalid BONJOSKI_POLICY_AEGISBOX: code=%d stderr=%q", args, code, stderr.String())
			}
		}
		if !isPolicyExemptCommand([]string{"doctor", "--json"}) {
			t.Fatalf("expected doctor to be policy-exempt")
		}
	})

	t.Run("behavioral enforcement of max_memory_mb, max_vcpus, timeout_seconds, ephemeral_cow, and network_isolation", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_AEGISBOX", `{"network_isolation":"airgapped","max_memory_mb":512,"max_vcpus":2,"timeout_seconds":30,"ephemeral_cow":true}`)

		// Compliant invocation succeeds in dry-run and reflects policy defaults.
		var stdout, stderr bytes.Buffer
		code := runCLIWithIO([]string{"exec", "--dry-run", "--json", "--", "echo", "hi"}, nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0 for compliant dry-run, got %d (stderr=%q)", code, stderr.String())
		}
		var rep map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("decode dry-run JSON: %v", err)
		}
		if rep["airgap"] != true || rep["memory_mb"] != float64(512) || rep["vcpus"] != float64(2) || rep["timeout_seconds"] != float64(30) {
			t.Fatalf("unexpected policy-enforced dry-run report: %+v", rep)
		}

		// Violations fail closed with exit 12 (AEGISBOX_POLICY_BLOCK).
		for _, bad := range []struct {
			name string
			args []string
		}{
			{"excess memory", []string{"exec", "--dry-run", "--mem", "1024", "--json", "--", "echo", "hi"}},
			{"excess vcpus", []string{"exec", "--dry-run", "--cpus", "8", "--json", "--", "echo", "hi"}},
			{"excess timeout", []string{"exec", "--dry-run", "--timeout", "120", "--json", "--", "echo", "hi"}},
			{"local engine violates ephemeral_cow", []string{"exec", "--dry-run", "--engine", "local", "--allow-degraded-local", "--json", "--", "echo", "hi"}},
			{"permissive profile violates airgapped", []string{"exec", "--dry-run", "--profile", "permissive", "--json", "--", "echo", "hi"}},
		} {
			t.Run(bad.name, func(t *testing.T) {
				var out, errBuf bytes.Buffer
				c := runCLIWithIO(bad.args, nil, &out, &errBuf)
				if c != 12 {
					t.Fatalf("%s: expected exit 12, got %d (stderr=%q)", bad.name, c, errBuf.String())
				}
				var ff ux.FixForwardError
				if err := json.Unmarshal(errBuf.Bytes(), &ff); err != nil || ff.Code != "AEGISBOX_POLICY_BLOCK" {
					t.Fatalf("%s: expected AEGISBOX_POLICY_BLOCK FixForwardError, got err=%v raw=%q", bad.name, err, errBuf.String())
				}
			})
		}
	})

	t.Run("help bypass prevention and credential proxy enforcement", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_AEGISBOX", `{"network_isolation":"invalid_evil"}`)
		for _, disguised := range [][]string{
			{"exec", "--mem", "512", "echo", "--help"},
			{"vet", "--corpus", "-h"},
			{"replay", "-corpus", "-h"},
			{"test", "--ai-safety", "--output", "-h", "--target", "http://127.0.0.1:1"},
			{"daemon", "start", "-h"},
			{"mcp", "foo", "-h"},
		} {
			var out, errBuf bytes.Buffer
			if code := runCLIWithIO(disguised, nil, &out, &errBuf); code != 10 {
				t.Fatalf("expected disguised help args %v to fail closed with exit 10, got %d (stderr=%q)", disguised, code, errBuf.String())
			}
		}

		// Negative resource limit flags fail closed, and unset policy dry-run reports network_isolation="default".
		t.Setenv("BONJOSKI_POLICY_AEGISBOX", "")
		_ = os.Unsetenv("BONJOSKI_POLICY_AEGISBOX")
		var negOut, negErr bytes.Buffer
		if code := runCLIWithIO([]string{"exec", "--dry-run", "--mem", "-1", "--json", "--", "echo", "hi"}, nil, &negOut, &negErr); code == 0 {
			t.Fatalf("expected negative --mem -1 to fail closed, got exit 0 (stdout=%q stderr=%q)", negOut.String(), negErr.String())
		}
		var defOut, defErr bytes.Buffer
		if code := runCLIWithIO([]string{"exec", "--dry-run", "--json", "--", "echo", "hi"}, nil, &defOut, &defErr); code != 0 {
			t.Fatalf("expected unset policy dry-run exit 0, got %d (stderr=%q)", code, defErr.String())
		}
		var defRep map[string]any
		if err := json.Unmarshal(defOut.Bytes(), &defRep); err != nil {
			t.Fatalf("decode unset dry-run report: %v", err)
		}
		if defRep["network_isolation"] != "default" {
			t.Fatalf("expected unset dry-run network_isolation=default, got %#v", defRep["network_isolation"])
		}

		// Airgapped blocks LLM credential relay & custom proxy route even in dry-run.
		t.Setenv("BONJOSKI_POLICY_AEGISBOX", `{"network_isolation":"airgapped","ephemeral_cow":true}`)
		t.Setenv("ANTHROPIC_API_KEY", "dummy-anthropic-fixture")
		for _, blocked := range [][]string{
			{"exec", "--dry-run", "--allow-env", "ANTHROPIC_API_KEY", "--json", "--", "echo", "hi"},
			{"exec", "--dry-run", "--proxy-route", "CUSTOM_KEY=https://api.example.com", "--json", "--", "echo", "hi"},
		} {
			var out, errBuf bytes.Buffer
			if code := runCLIWithIO(blocked, nil, &out, &errBuf); code != 12 {
				t.Fatalf("expected %v to be blocked with exit 12, got %d (stderr=%q)", blocked, code, errBuf.String())
			}
		}

		// Pinned allows matching provider host, populates pinned_domains, and blocks unpinned provider or alternate port.
		t.Setenv("BONJOSKI_POLICY_AEGISBOX", `{"network_isolation":"pinned","pinned_dns_domains":["api.anthropic.com"],"ephemeral_cow":true}`)
		var out, errBuf bytes.Buffer
		if code := runCLIWithIO([]string{"exec", "--dry-run", "--allow-env", "ANTHROPIC_API_KEY", "--json", "--", "echo", "hi"}, nil, &out, &errBuf); code != 0 {
			t.Fatalf("expected pinned provider dry-run exit 0, got %d (stderr=%q)", code, errBuf.String())
		}
		var rep map[string]any
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("decode dry-run report: %v", err)
		}
		doms, ok := rep["pinned_domains"].([]any)
		if !ok || len(doms) != 1 || doms[0] != "api.anthropic.com" {
			t.Fatalf("expected pinned_domains=[api.anthropic.com], got %#v", rep["pinned_domains"])
		}
		t.Setenv("OPENAI_API_KEY", "dummy-openai-fixture")
		out.Reset()
		errBuf.Reset()
		if code := runCLIWithIO([]string{"exec", "--dry-run", "--allow-env", "OPENAI_API_KEY", "--json", "--", "echo", "hi"}, nil, &out, &errBuf); code != 12 {
			t.Fatalf("expected unpinned OPENAI_API_KEY to be blocked with exit 12, got %d (stderr=%q)", code, errBuf.String())
		}
		out.Reset()
		errBuf.Reset()
		if code := runCLIWithIO([]string{"exec", "--dry-run", "--proxy-route", "CUSTOM_KEY=https://api.anthropic.com:8443/v1", "--json", "--", "echo", "hi"}, nil, &out, &errBuf); code != 12 {
			t.Fatalf("expected non-default port 8443 on pinned host to be blocked with exit 12, got %d (stderr=%q)", code, errBuf.String())
		}
	})
}
