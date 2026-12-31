package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bonjoski/aegisbox/internal/epvp"
	"github.com/bonjoski/aegisbox/internal/policy"
	"github.com/bonjoski/aegisbox/internal/ux"
	"github.com/bonjoski/aegisbox/pkg/proxy"
)

type execEnvConfig struct {
	forwardedEnv     map[string]string
	customRoutes     map[string]string
	customHeaders    map[string]string
	llmSecrets       map[string]string
	proxyTargetHosts []string
}

func resolveExecProfile(opts *execOptions) ([]string, error) {
	if opts.profile == "" {
		return nil, nil
	}
	switch opts.profile {
	case "microvm-hardened":
		if opts.engine == "local" {
			opts.engine = "microvm"
		}
		return nil, nil
	case "permissive":
		return nil, nil
	case "standard", "go", "rust", "node", "python", "strict", "airgap":
		domains, err := policy.ResolveProfileDomains(opts.profile)
		if err != nil {
			return nil, err
		}
		if opts.profile == "airgap" {
			opts.airgap = true
		}
		return domains, nil
	default:
		return nil, fmt.Errorf("unknown security profile %q (expected 'standard', 'permissive', 'microvm-hardened', 'go', 'rust', 'node', 'python', 'strict', or 'airgap')", opts.profile)
	}
}

func resolveExecEnvAndProxy(opts *execOptions) (*execEnvConfig, error) {
	forwardedEnv, err := collectForwardedEnv(opts.allowEnv)
	if err != nil {
		return nil, err
	}
	customRoutes, err := collectProxyRoutes(opts.proxyRouteFlags)
	if err != nil {
		return nil, err
	}
	explicitProxyEnvs, err := collectProxyEnvs(opts.proxyEnvFlags)
	if err != nil {
		return nil, err
	}
	customHeaders, err := collectProxyHeaders(opts.proxyHeaderFlags)
	if err != nil {
		return nil, err
	}

	for k := range customRoutes {
		if _, exists := forwardedEnv[k]; !exists {
			if val, ok := os.LookupEnv(k); ok && val != "" {
				forwardedEnv[k] = val
			}
		}
	}
	for k := range explicitProxyEnvs {
		if _, exists := forwardedEnv[k]; !exists {
			if val, ok := os.LookupEnv(k); ok && val != "" {
				forwardedEnv[k] = val
			}
		}
	}

	llmSecrets, proxyTargetHosts := buildLLMSecretsAndHosts(opts.proxyCreds, forwardedEnv, explicitProxyEnvs, customRoutes)
	return &execEnvConfig{
		forwardedEnv:     forwardedEnv,
		customRoutes:     customRoutes,
		customHeaders:    customHeaders,
		llmSecrets:       llmSecrets,
		proxyTargetHosts: proxyTargetHosts,
	}, nil
}

func collectForwardedEnv(allowEnvFlag string) (map[string]string, error) {
	var allowedVarNames []string
	for _, raw := range []string{allowEnvFlag, os.Getenv("AEGISBOX_ALLOW_ENV")} {
		for _, v := range strings.Split(raw, ",") {
			if v = strings.TrimSpace(v); v != "" {
				allowedVarNames = append(allowedVarNames, v)
			}
		}
	}
	forwarded := make(map[string]string)
	for _, name := range allowedVarNames {
		if strings.Contains(name, "=") {
			return nil, fmt.Errorf("security violation: --allow-env takes variable names only, do not pass secret values or '=' on command line (%q)", name)
		}
		if IsDangerousEnvVar(name) {
			return nil, fmt.Errorf("security violation: refusing to forward dangerous runtime injection environment variable %q", name)
		}
		if val, ok := os.LookupEnv(name); ok && val != "" {
			forwarded[name] = val
		}
	}
	return forwarded, nil
}

func collectProxyRoutes(flags stringSliceFlag) (map[string]string, error) {
	routes := make(map[string]string)
	addItem := func(item string) error {
		if item = strings.TrimSpace(item); item == "" {
			return nil
		}
		parts := strings.SplitN(item, "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return fmt.Errorf("invalid --proxy-route format %q: expected KEY=TARGET_URL", item)
		}
		envKey, targetURL := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		if IsDangerousEnvVar(envKey) {
			return fmt.Errorf("security violation: refusing dangerous proxy route variable %q", envKey)
		}
		if err := proxy.ValidateProxyRouteURL(targetURL); err != nil {
			return err
		}
		routes[envKey] = targetURL
		return nil
	}
	for _, raw := range flags {
		for _, item := range strings.Split(raw, ",") {
			if err := addItem(item); err != nil {
				return nil, err
			}
		}
	}
	if envRoute := os.Getenv("AEGISBOX_PROXY_ROUTE"); envRoute != "" {
		for _, item := range strings.Split(envRoute, ",") {
			if err := addItem(item); err != nil {
				return nil, err
			}
		}
	}
	return routes, nil
}

func collectProxyEnvs(flags stringSliceFlag) (map[string]bool, error) {
	envs := make(map[string]bool)
	addItem := func(item string) error {
		if item = strings.TrimSpace(item); item == "" {
			return nil
		}
		if strings.Contains(item, "=") {
			return fmt.Errorf("security violation: --proxy-env takes variable names only (%q)", item)
		}
		if IsDangerousEnvVar(item) {
			return fmt.Errorf("security violation: refusing to proxy dangerous runtime injection environment variable %q", item)
		}
		envs[item] = true
		return nil
	}
	for _, raw := range flags {
		for _, item := range strings.Split(raw, ",") {
			if err := addItem(item); err != nil {
				return nil, err
			}
		}
	}
	if envProxyEnv := os.Getenv("AEGISBOX_PROXY_ENV"); envProxyEnv != "" {
		for _, item := range strings.Split(envProxyEnv, ",") {
			if err := addItem(item); err != nil {
				return nil, err
			}
		}
	}
	return envs, nil
}

func collectProxyHeaders(flags stringSliceFlag) (map[string]string, error) {
	headers := make(map[string]string)
	addItem := func(item string) error {
		if item = strings.TrimSpace(item); item == "" {
			return nil
		}
		parts := strings.SplitN(item, "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return fmt.Errorf("invalid --proxy-header format %q: expected KEY=HEADER[:STYLE]", item)
		}
		headers[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		return nil
	}
	for _, raw := range flags {
		for _, item := range strings.Split(raw, ",") {
			if err := addItem(item); err != nil {
				return nil, err
			}
		}
	}
	if envHeader := os.Getenv("AEGISBOX_PROXY_HEADER"); envHeader != "" {
		for _, item := range strings.Split(envHeader, ",") {
			if err := addItem(item); err != nil {
				return nil, err
			}
		}
	}
	return headers, nil
}

func buildLLMSecretsAndHosts(proxyCreds bool, forwardedEnv map[string]string, explicitProxyEnvs map[string]bool, customRoutes map[string]string) (map[string]string, []string) {
	llmSecrets := make(map[string]string)
	var targetHosts []string
	seen := make(map[string]struct{})
	addHost := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			targetHosts = append(targetHosts, h)
		}
	}
	extractRouteHost := func(routeURL string) string {
		if u, err := url.Parse(routeURL); err == nil && u.Hostname() != "" {
			if port := u.Port(); port != "" && port != "443" {
				return u.Host
			}
			return u.Hostname()
		}
		return ""
	}
	for k, v := range forwardedEnv {
		if !proxyCreds || (!proxy.IsLLMCredential(k) && !explicitProxyEnvs[k] && customRoutes[k] == "") {
			continue
		}
		llmSecrets[k] = v
		if routeURL := customRoutes[k]; routeURL != "" {
			addHost(extractRouteHost(routeURL))
		} else if spec := proxy.FindProviderByEnvKey(k); spec != nil && spec.DefaultHost != "" {
			addHost(spec.DefaultHost)
		} else {
			addHost("")
		}
	}
	for _, routeURL := range customRoutes {
		addHost(extractRouteHost(routeURL))
	}
	return llmSecrets, targetHosts
}

func enforceExecPolicy(opts *execOptions, rawArgs []string, activePolicy epvp.Policy, policyActive bool, profileAllowedDomains []string, envCfg *execEnvConfig, stderrWriter io.Writer) (int, int, int, []string, error) {
	effMemMB, effVCPUs, effTimeoutSec := opts.memMB, opts.cpus, opts.timeoutSec
	if effMemMB <= 0 {
		effMemMB = activePolicy.MaxMemoryMB
	}
	if effVCPUs <= 0 {
		effVCPUs = activePolicy.MaxVCPUs
	}
	if effTimeoutSec <= 0 {
		effTimeoutSec = activePolicy.TimeoutSeconds
	}
	if !policyActive {
		return effMemMB, effVCPUs, effTimeoutSec, profileAllowedDomains, nil
	}
	if pErr := activePolicy.CheckExec(epvp.ExecCheckRequest{
		MemoryMB:              opts.memMB,
		VCPUs:                 opts.cpus,
		TimeoutSeconds:        opts.timeoutSec,
		Engine:                opts.engine,
		AllowDegradedLocal:    opts.allowDegradedLocal,
		ForceUnvetted:         opts.forceUnvetted,
		Profile:               opts.profile,
		Airgap:                opts.airgap,
		ProfileAllowedDomains: profileAllowedDomains,
		HasCustomRoutes:       len(envCfg.customRoutes) > 0,
		ProxyTargetHosts:      envCfg.proxyTargetHosts,
	}); pErr != nil {
		field := "$"
		var pe *epvp.PolicyError
		if errors.As(pErr, &pe) && pe.Field != "" {
			field = pe.Field
		}
		ffe := &ux.FixForwardError{
			Tool:           "aegisbox",
			Code:           "AEGISBOX_POLICY_BLOCK",
			EnvVar:         epvp.PolicyEnvVar,
			Field:          field,
			Summary:        ux.SanitizeSingleLine(pErr.Error()),
			RemediationCmd: "aegisbox exec --dry-run --json -- echo ok",
			WhyOneLiner:    "BONJOSKI_POLICY_AEGISBOX enforces fail-closed resource, isolation, and network boundaries.",
			ExitCode:       12,
		}
		_ = ffe.Render(stderrWriter, opts.asJSON || wantsStartupJSON(rawArgs, stderrWriter), wantsWhyOutput(rawArgs))
		return 0, 0, 0, nil, exitWithCode(12, "", true)
	}
	if activePolicy.NetworkIsolation == "airgapped" {
		opts.airgap = true
		profileAllowedDomains = nil
	} else if activePolicy.NetworkIsolation == "pinned" && !opts.airgap && len(profileAllowedDomains) == 0 {
		if len(activePolicy.PinnedDNSDomains) > 0 {
			profileAllowedDomains = append([]string(nil), activePolicy.PinnedDNSDomains...)
		} else {
			opts.airgap = true
		}
	}
	return effMemMB, effVCPUs, effTimeoutSec, profileAllowedDomains, nil
}

func renderExecDryRun(opts *execOptions, rawArgs []string, activePolicy epvp.Policy, policyActive bool, effMemMB, effVCPUs, effTimeoutSec int, profileAllowedDomains []string, stdoutWriter io.Writer) {
	dryNetIsolation := "default"
	if policyActive {
		dryNetIsolation = activePolicy.NetworkIsolation
	}
	rep := map[string]any{
		"dry_run":           true,
		"policy_active":     policyActive,
		"engine":            opts.engine,
		"airgap":            opts.airgap,
		"network_isolation": dryNetIsolation,
		"pinned_domains":    profileAllowedDomains,
		"ephemeral_cow":     activePolicy.EphemeralCOW,
		"memory_mb":         effMemMB,
		"vcpus":             effVCPUs,
		"timeout_seconds":   effTimeoutSec,
		"command":           opts.cmdArgs,
	}
	if opts.asJSON || wantsJSONOutput(rawArgs, os.Getenv) {
		enc := json.NewEncoder(stdoutWriter)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(rep)
		return
	}
	_, _ = fmt.Fprintf(stdoutWriter, "aegisbox [dry-run]: engine=%s network=%s airgap=%t mem=%dMiB vcpus=%d timeout=%ds cow=%t\n",
		opts.engine, dryNetIsolation, opts.airgap, effMemMB, effVCPUs, effTimeoutSec, activePolicy.EphemeralCOW)
}

func collectInjectedFiles(opts *execOptions) (map[string]string, error) {
	injected := make(map[string]string)
	addItem := func(item string) error {
		if item = strings.TrimSpace(item); item == "" {
			return nil
		}
		var target, source string
		if strings.Contains(item, "=") {
			parts := strings.SplitN(item, "=", 2)
			target, source = strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		} else {
			source = item
			target = filepath.Base(source)
		}
		if target == "" || source == "" {
			return fmt.Errorf("invalid --inject format %q: expected target=source or source", item)
		}
		injected[target] = source
		return nil
	}
	for _, raw := range opts.injectFlags {
		for _, item := range strings.Split(raw, ",") {
			if err := addItem(item); err != nil {
				return nil, err
			}
		}
	}
	if envInject := os.Getenv("AEGISBOX_INJECT"); envInject != "" {
		for _, item := range strings.Split(envInject, ",") {
			if err := addItem(item); err != nil {
				return nil, err
			}
		}
	}
	return injected, nil
}

func announceForwardedAndInjected(forwardedEnv, injectedFiles map[string]string) {
	if len(forwardedEnv) > 0 {
		names := make([]string, 0, len(forwardedEnv))
		for k := range forwardedEnv {
			names = append(names, k)
		}
		sort.Strings(names)
		fmt.Printf("🔐 Forwarded %d environment variable(s) into sandbox (%s)\n", len(forwardedEnv), strings.Join(names, ", "))
	}
	if len(injectedFiles) > 0 {
		targets := make([]string, 0, len(injectedFiles))
		for target, src := range injectedFiles {
			targets = append(targets, fmt.Sprintf("%s (%s)", target, src))
		}
		sort.Strings(targets)
		fmt.Printf("📄 Injected %d file(s) into sandbox (%s)\n", len(injectedFiles), strings.Join(targets, ", "))
	}
}
