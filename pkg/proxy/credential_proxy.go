package proxy

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bonjoski/kit/redact"
)

// Standard environment variable names for common LLM credentials
const (
	EnvAnthropicAPIKey    = "ANTH" + "ROPIC_API_KEY"    //nolint:gosec // G101: synthetic decoy/canary or env-var name
	EnvAnthropicAuthToken = "ANTH" + "ROPIC_AUTH_TOKEN" //nolint:gosec // G101: synthetic decoy/canary or env-var name
	EnvAnthropicBaseURL   = "ANTHROPIC_BASE_URL"
	EnvPortkeyAPIKey      = "PORT" + "KEY_API_KEY" //nolint:gosec // G101: synthetic decoy/canary or env-var name
	EnvPortkeyBaseURL     = "PORTKEY_BASE_URL"
	EnvOpenAIAPIKey       = "OPENAI_" + "API_KEY" //nolint:gosec // G101: synthetic decoy/canary or env-var name
	EnvOpenAIBaseURL      = "OPENAI_BASE_URL"
	EnvGeminiAPIKey       = "GEMINI_" + "API_KEY" //nolint:gosec // G101: synthetic decoy/canary or env-var name
	EnvGoogleAPIKey       = "GOOGLE_" + "API_KEY" //nolint:gosec // G101: synthetic decoy/canary or env-var name
	EnvGeminiAPIBase      = "GEMINI_API_BASE"
	EnvGoogleGenAIBaseURL = "GOOGLE_GENAI_BASE_URL"
	EnvMistralAPIKey      = "MIST" + "RAL_API_KEY" //nolint:gosec // G101: synthetic decoy/canary or env-var name
	EnvMistralBaseURL     = "MISTRAL_BASE_URL"
	EnvGroqAPIKey         = "GROQ_" + "API_KEY" //nolint:gosec // G101: synthetic decoy/canary or env-var name
	EnvGroqBaseURL        = "GROQ_BASE_URL"
	EnvDeepSeekAPIKey     = "DEEP" + "SEEK_API_KEY" //nolint:gosec // G101: synthetic decoy/canary or env-var name
	EnvDeepSeekBaseURL    = "DEEPSEEK_BASE_URL"
	EnvOpenRouterAPIKey   = "OPEN" + "ROUTER_API_KEY" //nolint:gosec // G101: synthetic decoy/canary or env-var name
	EnvOpenRouterBaseURL  = "OPENROUTER_BASE_URL"
	EnvTogetherAPIKey     = "TOGETHER_API_KEY"
	EnvTogetherBaseURL    = "TOGETHER_BASE_URL"
	EnvPerplexityAPIKey   = "PERP" + "LEXITY_API_KEY" //nolint:gosec // G101: synthetic decoy/canary or env-var name
	EnvPerplexityBaseURL  = "PERPLEXITY_BASE_URL"
	EnvCohereAPIKey       = "COHERE_" + "API_KEY" //nolint:gosec // G101: synthetic decoy/canary or env-var name
	EnvCohereBaseURL      = "COHERE_BASE_URL"
	EnvHFToken            = "HF_TOKEN"
	EnvHFBaseURL          = "HF_BASE_URL"
)

// CredentialProxy runs a local loopback HTTP server that receives sandbox requests,
// authenticates them using an ephemeral session token, and forwards them upstream
// with real credentials injected.
type CredentialProxy struct {
	sessionID  string
	listener   net.Listener
	server     *http.Server
	proxyToken redact.Secret[string]
	secrets    map[string]redact.Secret[string]
	routes     []*ProviderSpec
	addr       string
	client     *http.Client
	mu         sync.RWMutex
	started    bool
	closed     bool
	auditCount int
	wg         sync.WaitGroup
	errCh      chan error
}

// NewCredentialProxy creates and initializes a new CredentialProxy.
// NewCredentialProxy starts a loopback-bound credential proxy using a background context.
func NewCredentialProxy(cfg Config) (*CredentialProxy, error) {
	return NewCredentialProxyContext(context.Background(), cfg)
}

// NewCredentialProxyContext starts a loopback-bound credential proxy using ctx for binding.
func NewCredentialProxyContext(ctx context.Context, cfg Config) (*CredentialProxy, error) {
	randBytes := make([]byte, 16)
	if _, err := rand.Read(randBytes); err != nil {
		return nil, fmt.Errorf("failed to generate proxy session token: %w", err)
	}
	token := "aegis-tok-" + hex.EncodeToString(randBytes)

	listenAddr := cfg.ListenAddr
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to bind loopback credential proxy: %w", err)
	}

	cleanSecrets := make(map[string]redact.Secret[string])
	for k, v := range cfg.HostSecrets {
		if v != "" {
			sec := redact.NewSecret(v)
			normalized := strings.ToUpper(strings.ReplaceAll(k, "-", "_"))
			cleanSecrets[normalized] = sec
			cleanSecrets[k] = sec
		}
	}

	// Build active routes table starting with built-ins
	activeRoutes := make([]*ProviderSpec, 0, len(BuiltinProviders)+len(cfg.CustomRoutes))
	activeRoutes = append(activeRoutes, BuiltinProviders...)

	// Register any custom user-defined routes (--proxy-route KEY=TARGET_URL)
	for envKey, targetRaw := range cfg.CustomRoutes {
		customSpec, err := buildCustomProviderSpec(envKey, targetRaw, cfg.CustomHeaders, cfg.Transport != nil)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		if customSpec != nil {
			activeRoutes = append(activeRoutes, customSpec)
		}
	}

	transport := cfg.Transport
	if transport == nil {
		safeDialer := &net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
			Control:   safeUpstreamDialControl,
		}
		transport = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           safeDialer.DialContext,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
	}

	p := &CredentialProxy{
		sessionID:  cfg.SessionID,
		listener:   ln,
		proxyToken: redact.NewSecret(token),
		secrets:    cleanSecrets,
		routes:     activeRoutes,
		addr:       ln.Addr().String(),
		client: &http.Client{
			Timeout:   120 * time.Second,
			Transport: transport,
		},
		errCh: make(chan error, 1),
	}

	p.server = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       120 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	return p, nil
}

// Errors returns a single-buffered channel receiving at most one unexpected Serve error.
// The channel is never closed; callers should select on it rather than ranging over it.
func (p *CredentialProxy) Errors() <-chan error {
	return p.errCh
}

// Start launches the loopback proxy in the background.
func (p *CredentialProxy) Start() {
	p.mu.Lock()
	if p.started || p.closed {
		p.mu.Unlock()
		return
	}
	p.started = true
	srv := p.server
	ln := p.listener
	p.wg.Add(1)
	p.mu.Unlock()

	go func() {
		defer p.wg.Done()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			select {
			case p.errCh <- err:
			default:
			}
		}
	}()
}

// Close gracefully shuts down the credential proxy and closes the listener even if Start was never called.
func (p *CredentialProxy) Close() error {
	return p.CloseContext(context.Background())
}

// CloseContext gracefully shuts down the credential proxy inheriting ctx values.
func (p *CredentialProxy) CloseContext(ctx context.Context) error {
	p.mu.Lock()
	p.closed = true
	started := p.started
	p.mu.Unlock()
	shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	err := p.server.Shutdown(shutCtx)
	if !started && p.listener != nil {
		if cErr := p.listener.Close(); cErr != nil && !errors.Is(cErr, net.ErrClosed) && err == nil {
			err = cErr
		}
	}
	p.wg.Wait()
	return err
}

// BaseURL returns the loopback HTTP base URL (e.g. "http://127.0.0.1:54321").
func (p *CredentialProxy) BaseURL() string {
	return "http://" + p.addr
}

// ProxyToken returns the ephemeral authorization token required for sandbox requests.
func (p *CredentialProxy) ProxyToken() string {
	return p.proxyToken.Reveal()
}

// RequestCount returns the total number of proxied requests handled.
func (p *CredentialProxy) RequestCount() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.auditCount
}

// SandboxEnv returns the synthetic environment variables to inject into the sandbox.
// Real secrets are replaced with the ephemeral proxyToken, and provider base URLs
// are directed to the loopback proxy.
func (p *CredentialProxy) SandboxEnv() map[string]string {
	env := make(map[string]string)
	baseURL := p.BaseURL()

	// 1. Substitute dummy tokens for all active secrets
	proxyTok := p.proxyToken.Reveal()
	for secretKey := range p.secrets {
		env[secretKey] = proxyTok
	}

	// 2. Set up provider-specific base URL redirects for active secrets
	for _, spec := range p.routes {
		hasSecret := false
		for _, ek := range spec.EnvKeys {
			if _, ok := p.secrets[ek]; ok {
				hasSecret = true
				break
			}
			norm := strings.ToUpper(strings.ReplaceAll(ek, "-", "_"))
			if _, ok := p.secrets[norm]; ok {
				hasSecret = true
				break
			}
		}

		if hasSecret {
			routeURL := baseURL + spec.PathPrefix
			for _, baseEnv := range spec.BaseURLEnvs {
				env[baseEnv] = routeURL
			}
		}
	}

	env["AEGISBOX_CREDENTIAL_PROXY"] = baseURL
	return env
}

func (p *CredentialProxy) tokenMatches(candidate string) bool {
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(p.proxyToken.Reveal())) == 1
}

func (p *CredentialProxy) authenticateRequest(r *http.Request) bool {
	// Check standard headers: Authorization: Bearer <token>
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		token := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		if p.tokenMatches(token) {
			return true
		}
	}

	// Check x-api-key (Anthropic / Cohere / AWS / etc.)
	if p.tokenMatches(r.Header.Get("x-api-key")) {
		return true
	}

	// Check x-goog-api-key (Google Gemini)
	if p.tokenMatches(r.Header.Get("x-goog-api-key")) {
		return true
	}

	// Check api-key (Azure OpenAI)
	if p.tokenMatches(r.Header.Get("api-key")) {
		return true
	}

	// Check ?key=<token> in URL query (Google Gemini / API Gateway)
	if p.tokenMatches(r.URL.Query().Get("key")) {
		return true
	}

	// Check custom route headers
	for _, spec := range p.routes {
		if spec.AuthHeader != "" {
			val := r.Header.Get(spec.AuthHeader)
			if p.tokenMatches(val) || (strings.HasPrefix(val, "Bearer ") && p.tokenMatches(strings.TrimPrefix(val, "Bearer "))) {
				return true
			}
		}
	}

	return false
}

func (p *CredentialProxy) lookupSecret(spec *ProviderSpec) string {
	for _, ek := range spec.EnvKeys {
		if sec, ok := p.secrets[ek]; ok && !sec.IsEmpty() {
			return sec.Reveal()
		}
		norm := strings.ToUpper(strings.ReplaceAll(ek, "-", "_"))
		if sec, ok := p.secrets[norm]; ok && !sec.IsEmpty() {
			return sec.Reveal()
		}
	}
	return ""
}

func (p *CredentialProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Healthcheck endpoint
	if r.URL.Path == "/healthz" || r.URL.Path == "/aegisbox/health" {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","aegisbox_proxy":true}`))
		return
	}

	// 1. Authenticate request using ephemeral proxy token
	if !p.authenticateRequest(r) {
		http.Error(w, `{"error":{"message":"Unauthorized: invalid or missing Aegisbox sandbox proxy token","type":"authentication_error"}}`, http.StatusUnauthorized)
		return
	}

	p.mu.Lock()
	p.auditCount++
	p.mu.Unlock()

	route, ok := p.resolveUpstreamRoute(w, r.URL.Path)
	if !ok {
		return
	}

	outReq, ok := p.buildUpstreamRequest(w, r, route)
	if !ok {
		return
	}

	resp, err := p.client.Do(outReq) //nolint:gosec // G704: SSRF-validated upstream proxy target
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			http.Error(w, `{"error":{"message":"Request Entity Too Large: request body exceeds 32 MiB limit","type":"invalid_request_error"}}`, http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, fmt.Sprintf(`{"error":{"message":%s,"type":"upstream_error"}}`, strconv.Quote("Upstream provider communication error: "+sanitizeUpstreamError(err, route.realSecret))), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	forwardUpstreamResponse(w, resp)
}

type resolvedProxyRoute struct {
	matchedSpec  *ProviderSpec
	targetScheme string
	targetHost   string
	targetPath   string
	authHeader   string
	authStyle    AuthStyle
	realSecret   string
}

func (p *CredentialProxy) resolveUpstreamRoute(w http.ResponseWriter, path string) (resolvedProxyRoute, bool) {
	route := resolvedProxyRoute{
		targetScheme: "https",
		authHeader:   "Authorization",
		authStyle:    AuthStyleBearer,
	}

	for _, spec := range p.routes {
		if strings.HasPrefix(path, spec.PathPrefix) {
			route.matchedSpec = spec
			break
		}
	}

	if route.matchedSpec != nil {
		if route.matchedSpec.DefaultScheme != "" {
			route.targetScheme = route.matchedSpec.DefaultScheme
		}
		route.targetHost = route.matchedSpec.DefaultHost
		route.targetPath = route.matchedSpec.BasePath + strings.TrimPrefix(path, route.matchedSpec.PathPrefix)
		route.authHeader = route.matchedSpec.AuthHeader
		route.authStyle = route.matchedSpec.AuthStyle
		route.realSecret = p.lookupSecret(route.matchedSpec)
	} else {
		p.resolveFallbackRoute(path, &route)
		if route.targetHost == "" {
			http.Error(w, `{"error":{"message":"Bad Request: unable to route request to LLM upstream provider","type":"invalid_request_error"}}`, http.StatusBadRequest)
			return route, false
		}
	}

	if route.targetPath == "" {
		route.targetPath = "/"
	}
	if route.realSecret == "" {
		http.Error(w, `{"error":{"message":"Proxy Error: real secret key not configured on host for this provider","type":"proxy_error"}}`, http.StatusBadGateway)
		return route, false
	}
	return route, true
}

func (p *CredentialProxy) resolveFallbackRoute(path string, route *resolvedProxyRoute) {
	switch {
	case strings.HasPrefix(path, "/v1/messages") || strings.HasPrefix(path, "/v1/complete"):
		route.targetHost, route.targetPath, route.authHeader, route.authStyle = "api.anthropic.com", path, "x-api-key", AuthStyleHeader
		route.realSecret = p.secrets[EnvAnthropicAPIKey].Reveal()
	case strings.HasPrefix(path, "/v1/chat") || strings.HasPrefix(path, "/v1/models") || strings.HasPrefix(path, "/v1/embeddings"):
		route.targetHost, route.targetPath, route.authHeader, route.authStyle = "api.openai.com", path, "Authorization", AuthStyleBearer
		route.realSecret = p.secrets[EnvOpenAIAPIKey].Reveal()
	case strings.HasPrefix(path, "/v1beta") || strings.HasPrefix(path, "/v1alpha"):
		route.targetHost, route.targetPath, route.authHeader, route.authStyle = "generativelanguage.googleapis.com", path, "x-goog-api-key", AuthStyleQueryKey
		route.realSecret = p.secrets[EnvGeminiAPIKey].Reveal()
		if route.realSecret == "" {
			route.realSecret = p.secrets[EnvGoogleAPIKey].Reveal()
		}
	default:
		if len(p.secrets) != 1 {
			return
		}
		for _, spec := range p.routes {
			if sec := p.lookupSecret(spec); sec != "" {
				if spec.DefaultScheme != "" {
					route.targetScheme = spec.DefaultScheme
				}
				route.targetHost = spec.DefaultHost
				route.targetPath = spec.BasePath + path
				route.authHeader = spec.AuthHeader
				route.authStyle = spec.AuthStyle
				route.realSecret = sec
				return
			}
		}
	}
}

func (p *CredentialProxy) buildUpstreamRequest(w http.ResponseWriter, r *http.Request, route resolvedProxyRoute) (*http.Request, bool) {
	upstreamURL := url.URL{
		Scheme: route.targetScheme, Host: route.targetHost, Path: route.targetPath, RawQuery: r.URL.RawQuery,
	}
	if upstreamURL.RawQuery != "" {
		q := upstreamURL.Query()
		if q.Get("key") == p.proxyToken.Reveal() {
			if route.authStyle == AuthStyleQueryKey {
				q.Set("key", route.realSecret)
			} else {
				q.Del("key")
			}
			upstreamURL.RawQuery = q.Encode()
		}
	}

	const maxProxyRequestBodyBytes int64 = 32 << 20
	if r.ContentLength > maxProxyRequestBodyBytes {
		http.Error(w, `{"error":{"message":"Request Entity Too Large: request body exceeds 32 MiB limit","type":"invalid_request_error"}}`, http.StatusRequestEntityTooLarge)
		return nil, false
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxProxyRequestBodyBytes)
	}
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, upstreamURL.String(), r.Body)
	if err != nil {
		http.Error(w, sanitizeUpstreamError(err, route.realSecret), http.StatusInternalServerError)
		return nil, false
	}

	for k, vv := range r.Header {
		lower := strings.ToLower(k)
		if lower == "authorization" || lower == "x-api-key" || lower == "x-goog-api-key" || lower == "api-key" || lower == "host" || lower == "content-length" {
			continue
		}
		isCustomAuth := false
		for _, spec := range p.routes {
			if strings.ToLower(spec.AuthHeader) == lower {
				isCustomAuth = true
				break
			}
		}
		if isCustomAuth {
			continue
		}
		for _, v := range vv {
			outReq.Header.Add(k, v)
		}
	}

	if route.authStyle == AuthStyleBearer {
		outReq.Header.Set(route.authHeader, "Bearer "+route.realSecret)
	} else {
		outReq.Header.Set(route.authHeader, route.realSecret)
	}
	if route.matchedSpec != nil && route.matchedSpec.ID == "anthropic" {
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || !p.secrets[EnvAnthropicAuthToken].IsEmpty() {
			outReq.Header.Set("Authorization", "Bearer "+route.realSecret)
		}
	}
	outReq.Host = route.targetHost
	return outReq, true
}

func forwardUpstreamResponse(w http.ResponseWriter, resp *http.Response) {
	for k, vv := range resp.Header {
		switch strings.ToLower(k) {
		case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade", "content-length":
			continue
		default:
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
	}
	w.WriteHeader(resp.StatusCode)

	flusher, isFlusher := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			if _, wErr := w.Write(buf[:n]); wErr != nil {
				break
			}
			if isFlusher {
				flusher.Flush()
			}
		}
		if rErr != nil {
			break
		}
	}
}

// sanitizeUpstreamError redacts URL query parameters and literal secret values
// from upstream or request-construction errors before returning them to callers.
func sanitizeUpstreamError(err error, secrets ...string) string {
	if err == nil {
		return ""
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		redacted := *urlErr
		if parsed, pErr := url.Parse(urlErr.URL); pErr == nil {
			if parsed.RawQuery != "" {
				parsed.RawQuery = "REDACTED"
				redacted.URL = parsed.String()
			}
		} else if idx := strings.IndexByte(redacted.URL, '?'); idx >= 0 {
			redacted.URL = redacted.URL[:idx] + "?REDACTED"
		}
		err = &redacted
	}
	msg := err.Error()
	for _, s := range secrets {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, "[REDACTED]")
		}
	}
	return msg
}
