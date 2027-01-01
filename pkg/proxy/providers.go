package proxy

import (
	"fmt"
	"log/slog"
	"net/http"
	"strings"
)

// AuthStyle defines how an upstream provider expects its credentials.
type AuthStyle string

const (
	AuthStyleBearer   AuthStyle = "bearer"    // Authorization: Bearer <key>
	AuthStyleHeader   AuthStyle = "header"    // e.g. x-api-key: <key>
	AuthStyleQueryKey AuthStyle = "query_key" // e.g. ?key=<key> and/or x-goog-api-key: <key>
)

// ProviderSpec defines how requests for a specific AI model provider or custom route are proxied.
type ProviderSpec struct {
	ID            string    `json:"id"`
	EnvKeys       []string  `json:"env_keys"`
	BaseURLEnvs   []string  `json:"base_url_envs"`
	DefaultHost   string    `json:"default_host"`
	DefaultScheme string    `json:"default_scheme"` // "https" or "http"
	BasePath      string    `json:"base_path"`      // upstream subpath, e.g. "/v1"
	PathPrefix    string    `json:"path_prefix"`    // proxy path prefix, e.g. "/anthropic" or "/route/custom"
	AuthStyle     AuthStyle `json:"auth_style"`
	AuthHeader    string    `json:"auth_header"`
}

// BuiltinProviders contains standard out-of-the-box configurations for major LLM providers.
var BuiltinProviders = []*ProviderSpec{
	{
		ID:            "anthropic",
		EnvKeys:       []string{EnvAnthropicAPIKey, "ANTHROPIC-API-KEY", EnvAnthropicAuthToken, "ANTHROPIC-AUTH-TOKEN"},
		BaseURLEnvs:   []string{EnvAnthropicBaseURL},
		DefaultHost:   "api.anthropic.com",
		DefaultScheme: "https",
		PathPrefix:    "/anthropic",
		AuthStyle:     AuthStyleHeader,
		AuthHeader:    "x-api-key",
	},
	{
		ID:            "openai",
		EnvKeys:       []string{EnvOpenAIAPIKey, "OPENAI-API-KEY"},
		BaseURLEnvs:   []string{EnvOpenAIBaseURL},
		DefaultHost:   "api.openai.com",
		DefaultScheme: "https",
		BasePath:      "/v1",
		PathPrefix:    "/openai/v1",
		AuthStyle:     AuthStyleBearer,
		AuthHeader:    "Authorization",
	},
	{
		ID:            "openai-root",
		EnvKeys:       []string{EnvOpenAIAPIKey, "OPENAI-API-KEY"},
		BaseURLEnvs:   []string{},
		DefaultHost:   "api.openai.com",
		DefaultScheme: "https",
		PathPrefix:    "/openai",
		AuthStyle:     AuthStyleBearer,
		AuthHeader:    "Authorization",
	},
	{
		ID:            "gemini",
		EnvKeys:       []string{EnvGeminiAPIKey, "GEMINI-API-KEY", EnvGoogleAPIKey, "GOOGLE-API-KEY"},
		BaseURLEnvs:   []string{EnvGeminiAPIBase, EnvGoogleGenAIBaseURL},
		DefaultHost:   "generativelanguage.googleapis.com",
		DefaultScheme: "https",
		PathPrefix:    "/gemini",
		AuthStyle:     AuthStyleQueryKey,
		AuthHeader:    "x-goog-api-key",
	},
	{
		ID:            "mistral",
		EnvKeys:       []string{EnvMistralAPIKey, "MISTRAL-API-KEY"},
		BaseURLEnvs:   []string{EnvMistralBaseURL},
		DefaultHost:   "api.mistral.ai",
		DefaultScheme: "https",
		PathPrefix:    "/mistral",
		AuthStyle:     AuthStyleBearer,
		AuthHeader:    "Authorization",
	},
	{
		ID:            "groq",
		EnvKeys:       []string{EnvGroqAPIKey, "GROQ-API-KEY"},
		BaseURLEnvs:   []string{EnvGroqBaseURL},
		DefaultHost:   "api.groq.com",
		DefaultScheme: "https",
		BasePath:      "/openai/v1",
		PathPrefix:    "/groq",
		AuthStyle:     AuthStyleBearer,
		AuthHeader:    "Authorization",
	},
	{
		ID:            "deepseek",
		EnvKeys:       []string{EnvDeepSeekAPIKey, "DEEPSEEK-API-KEY"},
		BaseURLEnvs:   []string{EnvDeepSeekBaseURL},
		DefaultHost:   "api.deepseek.com",
		DefaultScheme: "https",
		PathPrefix:    "/deepseek",
		AuthStyle:     AuthStyleBearer,
		AuthHeader:    "Authorization",
	},
	{
		ID:            "openrouter",
		EnvKeys:       []string{EnvOpenRouterAPIKey, "OPENROUTER-API-KEY"},
		BaseURLEnvs:   []string{EnvOpenRouterBaseURL},
		DefaultHost:   "openrouter.ai",
		DefaultScheme: "https",
		BasePath:      "/api/v1",
		PathPrefix:    "/openrouter",
		AuthStyle:     AuthStyleBearer,
		AuthHeader:    "Authorization",
	},
	{
		ID:            "together",
		EnvKeys:       []string{EnvTogetherAPIKey, "TOGETHER-API-KEY"},
		BaseURLEnvs:   []string{EnvTogetherBaseURL},
		DefaultHost:   "api.together.xyz",
		DefaultScheme: "https",
		BasePath:      "/v1",
		PathPrefix:    "/together",
		AuthStyle:     AuthStyleBearer,
		AuthHeader:    "Authorization",
	},
	{
		ID:            "perplexity",
		EnvKeys:       []string{EnvPerplexityAPIKey, "PERPLEXITY-API-KEY"},
		BaseURLEnvs:   []string{EnvPerplexityBaseURL},
		DefaultHost:   "api.perplexity.ai",
		DefaultScheme: "https",
		PathPrefix:    "/perplexity",
		AuthStyle:     AuthStyleBearer,
		AuthHeader:    "Authorization",
	},
	{
		ID:            "cohere",
		EnvKeys:       []string{EnvCohereAPIKey, "COHERE-API-KEY"},
		BaseURLEnvs:   []string{EnvCohereBaseURL},
		DefaultHost:   "api.cohere.ai",
		DefaultScheme: "https",
		BasePath:      "/v1",
		PathPrefix:    "/cohere",
		AuthStyle:     AuthStyleBearer,
		AuthHeader:    "Authorization",
	},
	{
		ID:            "huggingface",
		EnvKeys:       []string{EnvHFToken, "HF-TOKEN", "HUGGINGFACE_TOKEN", "HUGGINGFACE-TOKEN", "HF_API_KEY"},
		BaseURLEnvs:   []string{EnvHFBaseURL, "HUGGINGFACE_BASE_URL"},
		DefaultHost:   "api-inference.huggingface.co",
		DefaultScheme: "https",
		PathPrefix:    "/huggingface",
		AuthStyle:     AuthStyleBearer,
		AuthHeader:    "Authorization",
	},
	{
		ID:            "portkey",
		EnvKeys:       []string{EnvPortkeyAPIKey, "PORTKEY-API-KEY"},
		BaseURLEnvs:   []string{EnvPortkeyBaseURL, "PORTKEY_API_BASE"},
		DefaultHost:   "api.portkey.ai",
		DefaultScheme: "https",
		BasePath:      "/v1",
		PathPrefix:    "/portkey/v1",
		AuthStyle:     AuthStyleHeader,
		AuthHeader:    "x-portkey-api-key",
	},
	{
		ID:            "portkey-root",
		EnvKeys:       []string{EnvPortkeyAPIKey, "PORTKEY-API-KEY"},
		BaseURLEnvs:   []string{},
		DefaultHost:   "api.portkey.ai",
		DefaultScheme: "https",
		PathPrefix:    "/portkey",
		AuthStyle:     AuthStyleHeader,
		AuthHeader:    "x-portkey-api-key",
	},
}

// FindProviderByEnvKey finds a registered BuiltinProvider that matches the given environment variable name.
func FindProviderByEnvKey(key string) *ProviderSpec {
	norm := strings.ToUpper(strings.ReplaceAll(key, "-", "_"))
	for _, p := range BuiltinProviders {
		for _, ek := range p.EnvKeys {
			if strings.ToUpper(strings.ReplaceAll(ek, "-", "_")) == norm {
				return p
			}
		}
	}
	return nil
}

// IsLLMCredential returns true if the environment variable represents a known LLM secret or token that should be proxied.
func IsLLMCredential(key string) bool {
	if FindProviderByEnvKey(key) != nil {
		return true
	}
	norm := strings.ToUpper(strings.ReplaceAll(key, "-", "_"))
	switch norm {
	case "PATH", "HOME", "USER", "SHELL", "PWD", "TERM", "LANG", "LC_ALL", "AWS_SECRET_ACCESS_KEY":
		return false
	}
	// Match AI/LLM keys ending in _API_KEY. Generic tokens (GITHUB_TOKEN, etc.)
	// are not auto-treated as LLM credentials unless explicitly passed via --proxy-env or --proxy-route.
	return strings.HasSuffix(norm, "_API_KEY")
}

// Config specifies settings for the loopback credential proxy.
type Config struct {
	SessionID     string
	HostSecrets   map[string]string
	CustomRoutes  map[string]string // Custom mappings: ENV_KEY -> UPSTREAM_TARGET_URL
	CustomHeaders map[string]string // Custom auth headers: ENV_KEY -> HEADER_NAME[:STYLE] (e.g. "X-Custom-Bearer:bearer" or "api-key:raw")
	ProxyEnvKeys  []string          // Explicit environment variable names to proxy
	ListenAddr    string            // Defaults to "127.0.0.1:0"
	Transport     http.RoundTripper // Optional custom transport for testing/mocking
}

// LogValue implements slog.LogValuer, redacting HostSecrets values so Config can be safely logged.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("session_id", c.SessionID),
		slog.Int("host_secrets_count", len(c.HostSecrets)),
		slog.String("listen_addr", c.ListenAddr),
	)
}

// String implements fmt.Stringer, redacting HostSecrets.
func (c Config) String() string {
	return fmt.Sprintf("Config{SessionID:%q, HostSecrets:[REDACTED count=%d], ListenAddr:%q}", c.SessionID, len(c.HostSecrets), c.ListenAddr)
}

// GoString implements fmt.GoStringer, redacting HostSecrets.
func (c Config) GoString() string {
	return c.String()
}

// parseCustomHeaderSpec parses a header spec like "X-Custom-Auth:bearer" or "api-key:raw" into a header name and AuthStyle.
func parseCustomHeaderSpec(spec string) (string, AuthStyle) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "Authorization", AuthStyleBearer
	}
	parts := strings.SplitN(spec, ":", 2)
	headerName := strings.TrimSpace(parts[0])
	if headerName == "" {
		headerName = "Authorization"
	}
	style := AuthStyleBearer
	if len(parts) > 1 {
		s := strings.ToLower(strings.TrimSpace(parts[1]))
		switch s {
		case "raw", "header", "plain":
			style = AuthStyleHeader
		case "bearer":
			style = AuthStyleBearer
		case "query", "key":
			style = AuthStyleQueryKey
		}
	} else {
		lower := strings.ToLower(headerName)
		if lower != "authorization" && !strings.Contains(lower, "bearer") {
			style = AuthStyleHeader
		}
	}
	return headerName, style
}

func buildCustomProviderSpec(envKey, targetRaw string, customHeaders map[string]string, allowMockLocalHTTP bool) (*ProviderSpec, error) {
	envKey = strings.TrimSpace(envKey)
	targetRaw = strings.TrimSpace(targetRaw)
	if envKey == "" || targetRaw == "" {
		return nil, nil
	}

	var inlineHeaderSpec string
	if idx := strings.Index(targetRaw, "@"); idx != -1 {
		inlineHeaderSpec = targetRaw[idx+1:]
		targetRaw = targetRaw[:idx]
	}

	u, err := parseAndValidateRouteTarget(targetRaw, allowMockLocalHTTP)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy route for %s: %w", envKey, err)
	}

	authHeader := "Authorization"
	authStyle := AuthStyleBearer
	if u.Fragment != "" {
		frag := u.Fragment
		u.Fragment = ""
		for _, part := range strings.Split(frag, "&") {
			kv := strings.SplitN(part, "=", 2)
			if len(kv) != 2 {
				continue
			}
			k, v := strings.ToLower(strings.TrimSpace(kv[0])), strings.TrimSpace(kv[1])
			switch k {
			case "header":
				authHeader = v
			case "style":
				switch strings.ToLower(v) {
				case "bearer":
					authStyle = AuthStyleBearer
				case "raw", "header", "plain":
					authStyle = AuthStyleHeader
				case "query", "key":
					authStyle = AuthStyleQueryKey
				}
			}
		}
	}
	if inlineHeaderSpec != "" {
		authHeader, authStyle = parseCustomHeaderSpec(inlineHeaderSpec)
	}

	keyNorm := strings.ToUpper(strings.ReplaceAll(envKey, "-", "_"))
	if headerSpec, ok := customHeaders[envKey]; ok && headerSpec != "" {
		authHeader, authStyle = parseCustomHeaderSpec(headerSpec)
	} else if headerSpec, ok := customHeaders[keyNorm]; ok && headerSpec != "" {
		authHeader, authStyle = parseCustomHeaderSpec(headerSpec)
	}

	scheme := u.Scheme
	if scheme == "" {
		scheme = "https"
	}
	slug := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(envKey, "_", "-"), " ", ""))
	prefix := strings.TrimSuffix(strings.TrimSuffix(keyNorm, "_API_KEY"), "_KEY")
	if prefix == "" {
		prefix = keyNorm
	}

	return &ProviderSpec{
		ID:            "custom-" + slug,
		EnvKeys:       []string{envKey, keyNorm},
		BaseURLEnvs:   []string{prefix + "_BASE_URL", prefix + "_API_BASE", keyNorm + "_BASE_URL"},
		DefaultHost:   u.Host,
		DefaultScheme: scheme,
		BasePath:      strings.TrimSuffix(u.Path, "/"),
		PathPrefix:    "/route/" + slug,
		AuthStyle:     authStyle,
		AuthHeader:    authHeader,
	}, nil
}
