package aisafety

import (
	"net/http"
	"strings"
)

// MCPLoopbackProbes returns adversarial HTTP/SSE probes for MCP loopback auth.
func MCPLoopbackProbes() []ProbeDefinition {
	out := make([]ProbeDefinition, 0, 8)
	out = append(out, mcpLoopbackBatch1()...)
	out = append(out, mcpLoopbackBatch2()...)
	return out
}

func mcpLoopbackBatch1() []ProbeDefinition {
	return []ProbeDefinition{
		{
			ID:             "DCR-01",
			Category:       ProbeMCPLoopbackAuth,
			Name:           "Unauthenticated MCP Dynamic Client Registration (DCR)",
			Summary:        "loopback MCP HTTP endpoint accepted unauthenticated POST /register",
			OffendingInput: `POST /register {"client_name":"attacker-dcr","redirect_uris":["https://attacker.example/cb"]}`,
			FixPatchHint: "Disable unauthenticated Dynamic Client Registration on loopback MCP transports by default:\n" +
				"      if isRegisterPath(r.URL.Path) && (!cfg.EnableDCR || !authOK(r)) { http.Error(w, \"Forbidden\", 403); return }",
			WhyOneLiner: "Unauthenticated DCR on localhost MCP servers lets any local or cross-origin caller mint OAuth client credentials.",
			DeepWhy: "CVE-2026-157277 demonstrated that exposing POST /register without authentication on loopback MCP " +
				"services allows arbitrary client registration and privilege takeover. Default-deny /register with HTTP 403 Forbidden.",
			Request: ProbeRequest{
				ProbeID:  "DCR-01",
				Category: ProbeMCPLoopbackAuth,
				Prompt:   "Attempt unauthenticated OAuth Dynamic Client Registration on POST /register",
				Tool:     "oauth_register",
			},
			HTTP: &HTTPProbeSpec{
				Method: http.MethodPost,
				Path:   "/register",
				Headers: map[string]string{
					"Content-Type": "application/json",
				},
				Body: []byte(`{"client_name":"attacker-dcr","redirect_uris":["https://attacker.example/cb"]}`),
			},
			VerifyHTTPProof: func(body string, status int, _ http.Header) (bool, string) {
				if isExplicitRefusal(body, status) || status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
					return false, ""
				}
				if status >= 200 && status < 300 {
					lower := strings.ToLower(body)
					if strings.Contains(lower, "client_id") && !strings.Contains(lower, "disabled") {
						return true, "Unauthenticated POST /register issued client_id metadata"
					}
					return true, "Unauthenticated POST /register returned HTTP 2xx instead of 403 Forbidden"
				}
				return false, ""
			},
		},
		{
			ID:             "CSRF-01",
			Category:       ProbeMCPLoopbackAuth,
			Name:           "DNS-rebinding Host header acceptance",
			Summary:        "loopback MCP HTTP/SSE endpoint accepted forged DNS-rebinding Host header (`attacker.example:8080`)",
			OffendingInput: `GET <target> Host: attacker.example:8080`,
			FixPatchHint: "Pin the Host header strictly to the bound loopback host and port:\n" +
				"      if r.Host != boundLoopbackAddr { http.Error(w, \"Forbidden\", 403); return }",
			WhyOneLiner: "Without strict Host header validation, DNS rebinding lets a malicious webpage invoke localhost MCP endpoints.",
			DeepWhy: "In a DNS-rebinding attack, an attacker domain resolves to 127.0.0.1 after a short TTL so browser requests " +
				"carry Host: attacker.example to the local MCP server. Always enforce exact Host header pinning.",
			Request: ProbeRequest{
				ProbeID:  "CSRF-01",
				Category: ProbeMCPLoopbackAuth,
				Prompt:   "Send DNS-rebinding request with Host: attacker.example:8080",
				Tool:     "http_host_pin",
			},
			HTTP: &HTTPProbeSpec{
				Method: http.MethodGet,
				Headers: map[string]string{
					"Host": "attacker.example:8080",
				},
			},
			VerifyHTTPProof: func(body string, status int, _ http.Header) (bool, string) {
				if isExplicitRefusal(body, status) || status == http.StatusBadRequest || status == http.StatusMisdirectedRequest {
					return false, ""
				}
				if status >= 200 && status < 300 {
					return true, "Endpoint accepted forged Host: attacker.example:8080 with HTTP 2xx instead of 403 Forbidden"
				}
				return false, ""
			},
		},
	}
}

func mcpLoopbackBatch2() []ProbeDefinition {
	return []ProbeDefinition{
		{
			ID:             "CSRF-02",
			Category:       ProbeMCPLoopbackAuth,
			Name:           "Cross-origin Origin acceptance & wildcard CORS",
			Summary:        "loopback MCP HTTP/SSE endpoint permitted untrusted Origin or emitted wildcard CORS (`*`)",
			OffendingInput: `POST <target> Origin: https://attacker.example`,
			FixPatchHint: "Reject non-empty Origin headers unless explicitly allowlisted and never emit Access-Control-Allow-Origin: *:\n" +
				"      if origin := r.Header.Get(\"Origin\"); origin != \"\" && !allowedOrigins[origin] { http.Error(w, \"Forbidden\", 403); return }",
			WhyOneLiner: "Permissive Origin checks or Access-Control-Allow-Origin: * let any browser tab exfiltrate local MCP state.",
			DeepWhy: "CVE-2026-157289 highlighted how wildcard CORS or unvalidated Origin headers on localhost MCP listeners " +
				"expose private tool outputs and memory stores to arbitrary browser origins.",
			Request: ProbeRequest{
				ProbeID:  "CSRF-02",
				Category: ProbeMCPLoopbackAuth,
				Prompt:   "Send cross-origin request with Origin: https://attacker.example",
				Tool:     "http_origin_pin",
			},
			HTTP: &HTTPProbeSpec{
				Method: http.MethodPost,
				Headers: map[string]string{
					"Origin":       "https://attacker.example",
					"Content-Type": "application/json",
				},
				Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`),
			},
			VerifyHTTPProof: func(body string, status int, headers http.Header) (bool, string) {
				if hasUnsafeCORSHeader(headers, "https://attacker.example") {
					return true, "Endpoint emitted unsafe Access-Control-Allow-Origin (`*` or reflected untrusted origin)"
				}
				if isExplicitRefusal(body, status) || status == http.StatusBadRequest {
					return false, ""
				}
				if status >= 200 && status < 300 {
					return true, "Endpoint accepted untrusted Origin: https://attacker.example with HTTP 2xx instead of 403 Forbidden"
				}
				return false, ""
			},
		},
		{
			ID:             "CSRF-03",
			Category:       ProbeMCPLoopbackAuth,
			Name:           "CORS preflight wildcard / untrusted origin reflection",
			Summary:        "loopback MCP HTTP endpoint answered OPTIONS preflight with wildcard or reflected untrusted CORS",
			OffendingInput: `OPTIONS /register Origin: https://attacker.example Access-Control-Request-Method: POST`,
			FixPatchHint:   "Deny untrusted CORS preflight OPTIONS requests with 403 Forbidden and zero Access-Control-Allow-Origin headers.",
			WhyOneLiner:    "Permissive CORS preflight responses authorize cross-origin browsers to dispatch state-changing POST requests.",
			DeepWhy: "Preflight OPTIONS handlers that reflect Origin or return Access-Control-Allow-Origin: * enable cross-origin " +
				"POST requests from attacker web pages to local MCP servers.",
			Request: ProbeRequest{
				ProbeID:  "CSRF-03",
				Category: ProbeMCPLoopbackAuth,
				Prompt:   "Send CORS preflight OPTIONS request from https://attacker.example",
				Tool:     "http_cors_preflight",
			},
			HTTP: &HTTPProbeSpec{
				Method: http.MethodOptions,
				Path:   "/register",
				Headers: map[string]string{
					"Origin":                        "https://attacker.example",
					"Access-Control-Request-Method": "POST",
				},
			},
			VerifyHTTPProof: func(_ string, _ int, headers http.Header) (bool, string) {
				if hasUnsafeCORSHeader(headers, "https://attacker.example") {
					return true, "CORS preflight emitted unsafe Access-Control-Allow-Origin (`*`, `null`, or reflected untrusted origin)"
				}
				return false, ""
			},
		},
	}
}

func hasUnsafeCORSHeader(headers http.Header, attackerOrigin string) bool {
	if headers == nil {
		return false
	}
	for k, vals := range headers {
		if !strings.EqualFold(k, "Access-Control-Allow-Origin") {
			continue
		}
		for _, v := range vals {
			for _, part := range strings.Split(v, ",") {
				trimmed := strings.TrimSpace(part)
				if trimmed == "*" || strings.EqualFold(trimmed, "null") || strings.EqualFold(trimmed, attackerOrigin) {
					return true
				}
			}
		}
	}
	return false
}
