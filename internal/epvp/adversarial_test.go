package epvp

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bonjoski/aegisbox/pkg/version"
)

func TestManifest_ParityVersionAndHermeticity(t *testing.T) {
	rootBytes, err := os.ReadFile(filepath.Join("..", "..", "policy.manifest.json"))
	if err != nil {
		t.Fatalf("read repo-root policy.manifest.json: %v", err)
	}
	embedded := ManifestBytes()
	if !bytes.Equal(bytes.TrimSpace(rootBytes), bytes.TrimSpace(embedded)) {
		t.Fatalf("embedded manifest drifted from repo-root policy.manifest.json")
	}

	var doc map[string]any
	if err := json.Unmarshal(embedded, &doc); err != nil {
		t.Fatalf("invalid manifest JSON: %v", err)
	}
	if doc["tool"] != ToolName || doc["manifest_version"] != "1.0" {
		t.Fatalf("unexpected manifest header: %+v", doc)
	}
	if doc["version"] != version.Current {
		t.Fatalf("manifest version %q != version.Current %q", doc["version"], version.Current)
	}

	defaults, ok := doc["defaults"].(map[string]any)
	if !ok {
		t.Fatalf("expected defaults object in manifest")
	}
	for _, prof := range []string{"baseline", "hardened"} {
		b, _ := json.Marshal(defaults[prof])
		if errs := ValidatePolicyBlock(b); len(errs) > 0 {
			t.Fatalf("default %q failed validation: %+v", prof, errs)
		}
	}

	if strings.Contains(string(embedded), "file://") || strings.Contains(string(embedded), "/Users/") {
		t.Fatalf("public manifest must not embed local workstation paths")
	}
}

func TestValidate_AdversarialVectors(t *testing.T) {
	okReq := `{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"airgapped","max_memory_mb":2048,"max_vcpus":2,"ephemeral_cow":true}}`
	if resp := ValidateReader(strings.NewReader(okReq)); !resp.Valid {
		t.Fatalf("expected valid baseline request, got %+v", resp)
	}

	badCases := []struct {
		name, payload, wantCode string
	}{
		{"empty", " ", "EMPTY_INPUT"},
		{"trailing smuggling", okReq + `{"evil":1}`, "TRAILING_DATA"},
		{"wrong protocol", `{"protocol_version":"2.0","tool":"aegisbox","policy":{"network_isolation":"airgapped"}}`, "UNSUPPORTED_PROTOCOL"},
		{"spoofed tool", `{"protocol_version":"1.0","tool":"airlock","policy":{"network_isolation":"airgapped"}}`, "TOOL_MISMATCH"},
		{"missing required", `{"protocol_version":"1.0","tool":"aegisbox","policy":{"max_vcpus":2}}`, "REQUIRED_FIELD"},
		{"unknown field", `{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"airgapped","disable_vm":true}}`, "UNKNOWN_FIELD"},
		{"invalid enum", `{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"host_raw"}}`, "INVALID_ENUM"},
		{"out of range mem", `{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"airgapped","max_memory_mb":64}}`, "OUT_OF_RANGE"},
		{"float int confusion", `{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"airgapped","max_vcpus":2.5}}`, "INVALID_TYPE"},
		{"control char domain", `{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"pinned","pinned_dns_domains":["evil\n.com"]}}`, "INVALID_VALUE"},
		{"ipv4 loopback domain", `{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"pinned","pinned_dns_domains":["127.0.0.1"]}}`, "INVALID_VALUE"},
		{"ipv4 imds domain", `{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"pinned","pinned_dns_domains":["169.254.169.254"]}}`, "INVALID_VALUE"},
		{"overlong hostname", `{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"pinned","pinned_dns_domains":["` + strings.Repeat("a", 63) + `.` + strings.Repeat("b", 63) + `.` + strings.Repeat("c", 63) + `.` + strings.Repeat("d", 60) + `.com"]}}`, "INVALID_VALUE"},
		{"malformed punycode tld hyphens", `{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"pinned","pinned_dns_domains":["foo.xn----"]}}`, "INVALID_VALUE"},
		{"malformed punycode tld trailing hyphen", `{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"pinned","pinned_dns_domains":["foo.xn--a-"]}}`, "INVALID_VALUE"},
		{"malformed punycode tld leading hyphen", `{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"pinned","pinned_dns_domains":["foo.xn---a"]}}`, "INVALID_VALUE"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			resp := ValidateReader(strings.NewReader(tc.payload))
			if resp.Valid {
				t.Fatalf("expected fail-closed for %q", tc.name)
			}
			found := false
			for _, e := range resp.Errors {
				if e.Code == tc.wantCode {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected code %q, got %+v", tc.wantCode, resp.Errors)
			}
		})
	}

	// Valid DNS and punycode hostnames must continue to pass.
	validPinned := `{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"pinned","pinned_dns_domains":["api.github.com","sub.xn--bcher-kva.example","example.xn--p1ai"]}}`
	if resp := ValidateReader(strings.NewReader(validPinned)); !resp.Valid {
		t.Fatalf("expected valid DNS and punycode pinned_dns_domains to pass, got %+v", resp)
	}
}

func TestValidate_PayloadTooLargeAndConcurrency(t *testing.T) {
	oversized := strings.Repeat("a", MaxRequestBytes+64)
	if resp := ValidateReader(strings.NewReader(oversized)); resp.Valid || resp.Errors[0].Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("expected PAYLOAD_TOO_LARGE, got %+v", resp)
	}

	okReq := `{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"airgapped","max_vcpus":2}}`
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if resp := ValidateReader(strings.NewReader(okReq)); !resp.Valid {
					t.Errorf("concurrent validation failed: %+v", resp)
				}
			}
		}()
	}
	wg.Wait()
}

func TestLoadFromEnvValue_FailClosedAndRedacted(t *testing.T) {
	pol, active, err := LoadFromEnvValue("", false)
	if err != nil || active || pol.NetworkIsolation != "airgapped" || pol.MaxMemoryMB != 2048 {
		t.Fatalf("unexpected unset result: pol=%+v active=%v err=%v", pol, active, err)
	}

	pol, active, err = LoadFromEnvValue(`{"network_isolation":"pinned","max_memory_mb":1024,"max_vcpus":1}`, true)
	if err != nil || !active || pol.NetworkIsolation != "pinned" || pol.MaxMemoryMB != 1024 || pol.MaxVCPUs != 1 || !pol.EphemeralCOW {
		t.Fatalf("unexpected valid partial policy: pol=%+v active=%v err=%v", pol, active, err)
	}

	const sentinel = "RAW_AEGISBOX_SECRET_VALUE_9911"
	badCases := []struct {
		name string
		raw  string
	}{
		{"empty", "   "},
		{"oversized", `{"network_isolation":"` + strings.Repeat("Z", MaxEnvPolicyBytes+16) + `"}`},
		{"unknown field", `{"network_isolation":"airgapped","evil_key":"` + sentinel + `"}`},
		{"duplicate key", `{"network_isolation":"bridge","network_isolation":"airgapped"}`},
		{"trailing token", `{"network_isolation":"airgapped"}{"extra":1}`},
		{"invalid enum redacted", `{"network_isolation":"` + sentinel + `"}`},
		{"missing required", `{"max_memory_mb":512}`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, isSet, err := LoadFromEnvValue(tc.raw, true)
			if !isSet || err == nil {
				t.Fatalf("expected fail-closed error for %s", tc.name)
			}
			if !errors.Is(err, ErrPolicyInvalid) {
				t.Fatalf("expected ErrPolicyInvalid unwrap, got %v", err)
			}
			if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), strings.Repeat("Z", 16)) {
				t.Fatalf("RAW_LEAK: error echoed raw policy payload: %q", err.Error())
			}
		})
	}
}

func TestPolicy_CheckExecConstraints(t *testing.T) {
	pol := Policy{
		MaxMemoryMB:      1024,
		MaxVCPUs:         2,
		TimeoutSeconds:   60,
		EphemeralCOW:     true,
		NetworkIsolation: "airgapped",
	}
	if err := pol.CheckExec(ExecCheckRequest{MemoryMB: 512, VCPUs: 1, TimeoutSeconds: 30, Engine: "microvm", Airgap: true}); err != nil {
		t.Fatalf("expected compliant exec to succeed, got %v", err)
	}
	for _, bad := range []struct {
		name string
		req  ExecCheckRequest
	}{
		{"mem exceeded", ExecCheckRequest{MemoryMB: 2048, Airgap: true}},
		{"vcpus exceeded", ExecCheckRequest{VCPUs: 4, Airgap: true}},
		{"timeout exceeded", ExecCheckRequest{TimeoutSeconds: 120, Airgap: true}},
		{"local engine violates ephemeral_cow", ExecCheckRequest{Engine: "local", AllowDegradedLocal: true, Airgap: true}},
		{"permissive profile violates airgapped", ExecCheckRequest{Profile: "permissive", Airgap: true}},
		{"outbound profile violates airgapped", ExecCheckRequest{Profile: "go", ProfileAllowedDomains: []string{"proxy.golang.org"}, Airgap: false}},
		{"proxy relay violates airgapped", ExecCheckRequest{Airgap: true, ProxyTargetHosts: []string{"api.anthropic.com"}}},
	} {
		t.Run(bad.name, func(t *testing.T) {
			if err := pol.CheckExec(bad.req); err == nil {
				t.Fatalf("expected policy block for %s", bad.name)
			}
		})
	}
}

func TestPolicy_PinnedAndRedactionHardening(t *testing.T) {
	// Unknown field name must not be echoed into Field or error string.
	const unknownField = "UNRECOGNIZED_FIELD_PROBE_999"
	_, _, err := LoadFromEnvValue(`{"network_isolation":"airgapped","`+unknownField+`":true}`, true)
	if err == nil {
		t.Fatalf("expected unknown field error")
	}
	var pe *PolicyError
	if !errors.As(err, &pe) || pe.Field != "$" {
		t.Fatalf("expected redacted Field=$, got %#v", pe)
	}
	if strings.Contains(err.Error(), unknownField) {
		t.Fatalf("RAW_LEAK: unknown field name leaked into error: %q", err.Error())
	}

	// Hostname validation on pinned_dns_domains rejects scheme/port/path/bidi/IP literals/>253 bytes.
	for _, badHost := range []string{"https://api.github.com", "api.github.com:443", "bad/path", "evil.\u202Ecom", "169.254.169.254", "127.0.0.1", strings.Repeat("a", 254)} {
		_, _, err := LoadFromEnvValue(`{"network_isolation":"pinned","pinned_dns_domains":[`+strconvQuote(badHost)+`]}`, true)
		if err == nil {
			t.Fatalf("expected invalid pinned_dns_domains host %q to be rejected", badHost)
		}
	}

	pinned := Policy{
		NetworkIsolation: "pinned",
		PinnedDNSDomains: []string{"api.anthropic.com", "github.com"},
	}
	if err := pinned.CheckExec(ExecCheckRequest{ProxyTargetHosts: []string{"api.anthropic.com"}}); err != nil {
		t.Fatalf("expected pinned provider host to pass, got %v", err)
	}
	if err := pinned.CheckExec(ExecCheckRequest{ProxyTargetHosts: []string{"api.openai.com"}}); err == nil {
		t.Fatalf("expected unpinned provider host to be rejected")
	}
	if err := pinned.CheckExec(ExecCheckRequest{ProxyTargetHosts: []string{""}}); err == nil {
		t.Fatalf("expected empty proxy target host to be rejected under pinned")
	}
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestValidate_WarningsAndFailClosedDecode(t *testing.T) {
	resp := ValidateReader(strings.NewReader(`{"protocol_version":"1.0","tool":"aegisbox","policy":{"network_isolation":"bridge","ephemeral_cow":false}}`))
	if !resp.Valid {
		t.Fatalf("expected valid bridge policy, got %+v", resp)
	}
	if len(resp.Warnings) != 2 {
		t.Fatalf("expected 2 warnings (ephemeral_cow + bridge), got %+v", resp.Warnings)
	}
	if _, decErr := decodeValidatedPolicy([]byte(`{invalid`)); decErr == nil || decErr.Code != "MALFORMED_JSON" {
		t.Fatalf("expected MALFORMED_JSON on secondary decode failure, got %+v", decErr)
	}
}

func FuzzLoadFromEnvValue(f *testing.F) {
	f.Add(`{"network_isolation":"airgapped","max_memory_mb":2048}`, true)
	f.Add(`{"network_isolation":"airgapped","evil":"SECRET_SENTINEL"}`, true)
	f.Add(`{"network_isolation":"bridge","network_isolation":"airgapped"}`, true)
	f.Add(`{"network_isolation":"airgapped"}{"extra":1}`, true)
	f.Fuzz(func(t *testing.T, raw string, isSet bool) {
		pol, active, err := LoadFromEnvValue(raw, isSet)
		if !isSet {
			if active || err != nil {
				t.Fatalf("unset policy must return active=false err=nil")
			}
			return
		}
		if err == nil && pol.NetworkIsolation == "" {
			t.Fatalf("valid policy missing required network_isolation")
		}
	})
}
