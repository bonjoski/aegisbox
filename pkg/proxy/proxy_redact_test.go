package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/bonjoski/kit/logging"
)

func TestCredentialProxyRedaction(t *testing.T) {
	wantHidden := "sk-" + "test-" + "proxy-987654321"
	cfg := Config{
		SessionID: "sess-redact-1",
		HostSecrets: map[string]string{
			EnvOpenAIAPIKey: wantHidden,
		},
	}
	p, err := NewCredentialProxy(cfg)
	if err != nil {
		t.Fatalf("NewCredentialProxy: %v", err)
	}
	defer func() { _ = p.Close() }()

	if p.ProxyToken() == "" {
		t.Fatal("ProxyToken() returned empty string")
	}

	if got := fmt.Sprintf("%s", any(p.proxyToken)); got != "[REDACTED]" {
		t.Fatalf("proxyToken %%s = %q, want [REDACTED]", got)
	}
	if got := fmt.Sprintf("%v", p.proxyToken); got != "[REDACTED]" {
		t.Fatalf("proxyToken %%v = %q, want [REDACTED]", got)
	}
	if got := fmt.Sprintf("%#v", p.proxyToken); got != "[REDACTED]" {
		t.Fatalf("proxyToken %%#v = %q, want [REDACTED]", got)
	}
	rawJSON, err := json.Marshal(p.proxyToken)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if string(rawJSON) != `"[REDACTED]"` {
		t.Fatalf("json.Marshal = %s, want \"[REDACTED]\"", string(rawJSON))
	}

	for _, format := range []string{"json", "text"} {
		var buf bytes.Buffer
		logger := logging.NewLogger(logging.Config{
			Format: format,
			Level:  slog.LevelDebug,
			Writer: &buf,
		})
		logger.Info("proxy initialized",
			"config", cfg,
			"proxy_token", p.proxyToken,
			"upstream_secret", p.secrets[EnvOpenAIAPIKey],
		)
		out := buf.String()
		if strings.Contains(out, wantHidden) || strings.Contains(out, p.ProxyToken()) {
			t.Fatalf("format=%s leaked secret/token in log output: %s", format, out)
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Fatalf("format=%s missing [REDACTED] in log output: %s", format, out)
		}
	}
}

func TestProxyConfigStringRedaction(t *testing.T) {
	wantHidden := "sk-" + "test-" + "cfg-secret-99"
	cfg := Config{
		SessionID:   "sess-str-1",
		HostSecrets: map[string]string{EnvOpenAIAPIKey: wantHidden},
		ListenAddr:  "127.0.0.1:0",
	}
	for _, formatted := range []string{
		fmt.Sprintf("%s", any(cfg)),
		fmt.Sprintf("%v", cfg),
		fmt.Sprintf("%#v", cfg),
		fmt.Sprintf("%+v", cfg),
	} {
		if strings.Contains(formatted, wantHidden) {
			t.Fatalf("proxy.Config formatting leaked HostSecrets: %s", formatted)
		}
		if !strings.Contains(formatted, "[REDACTED") {
			t.Fatalf("proxy.Config formatting missing [REDACTED]: %s", formatted)
		}
	}
}
