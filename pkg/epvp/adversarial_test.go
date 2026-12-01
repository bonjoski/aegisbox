package epvp

import (
	"bytes"
	"encoding/json"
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

	defaults := doc["defaults"].(map[string]any)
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
