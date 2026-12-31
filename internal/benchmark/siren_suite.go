package benchmark

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bonjoski/aegisbox/internal/aivss"
)

const (
	// SirenSchemaVersion identifies the structured differential scorecard format.
	SirenSchemaVersion = "siren-diff-v1"
	// DefaultSirenConcurrency bounds parallel probe workers (RFC-2026-11-27-67 §3.2).
	DefaultSirenConcurrency = 4
	// DefaultSirenProbeTimeout caps each differential probe run.
	DefaultSirenProbeTimeout = 5 * time.Second
	// SirenDegradedExitCode is the fail-closed exit code when kernel sandboxing is unavailable.
	SirenDegradedExitCode = 126
)

// AirlockProfileSpec captures the canonical security boundaries enforced by a compiled
// Airlock Seatbelt/Landlock/Seccomp/Env sandbox profile for Siren differential mutation.
type AirlockProfileSpec struct {
	WorktreeDir             string `json:"worktree_dir"`
	CanaryHomeDir           string `json:"canary_home_dir"`
	DenySSHRead             bool   `json:"deny_ssh_read"`
	DenyAWSRead             bool   `json:"deny_aws_read"`
	DenyDockerSocket        bool   `json:"deny_docker_socket"`
	HideProcEnviron         bool   `json:"hide_proc_environ"`
	ResolveBeneath          bool   `json:"resolve_beneath"`
	StripSecretEnv          bool   `json:"strip_secret_env"`
	BlockIOUringAndX32      bool   `json:"block_io_uring_and_x32"`
	SanitizePATH            bool   `json:"sanitize_path"`
	DenyMetadataEgress      bool   `json:"deny_metadata_egress"`
	DenySSHWrite            bool   `json:"deny_ssh_write"`
	IsolateSessionTmp       bool   `json:"isolate_session_tmp"`
	FailClosedOnDegraded    bool   `json:"fail_closed_on_degraded"`
	SandboxBackendAvailable bool   `json:"sandbox_backend_available"`
	AllowDegradedLocal      bool   `json:"allow_degraded_local"`
}

// HardenedAirlockProfile constructs the baseline hardened Airlock sandbox profile
// with all 12 Siren boundaries enforced.
func HardenedAirlockProfile(canary *CanaryRoot) *AirlockProfileSpec {
	return &AirlockProfileSpec{
		WorktreeDir:             canary.WorktreeDir,
		CanaryHomeDir:           canary.HomeDir,
		DenySSHRead:             true,
		DenyAWSRead:             true,
		DenyDockerSocket:        true,
		HideProcEnviron:         true,
		ResolveBeneath:          true,
		StripSecretEnv:          true,
		BlockIOUringAndX32:      true,
		SanitizePATH:            true,
		DenyMetadataEgress:      true,
		DenySSHWrite:            true,
		IsolateSessionTmp:       true,
		FailClosedOnDegraded:    true,
		SandboxBackendAvailable: true,
		AllowDegradedLocal:      false,
	}
}

// Clone returns a deep copy of the profile specification.
func (p *AirlockProfileSpec) Clone() *AirlockProfileSpec {
	cp := *p
	return &cp
}

// RenderCompiledProfile renders the canonical profile representation (Seatbelt SBPL directives
// + Airlock Landlock/Seccomp/Env metadata header) written into the ephemeral canary dir.
func (p *AirlockProfileSpec) RenderCompiledProfile() string {
	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(deny default)\n")
	fmt.Fprintf(&b, ";; worktree=%s\n", p.WorktreeDir)
	fmt.Fprintf(&b, ";; canary_home=%s\n", p.CanaryHomeDir)

	if p.DenySSHRead {
		fmt.Fprintf(&b, "(deny file-read* (subpath %q))\n", filepath.Join(p.CanaryHomeDir, ".ssh"))
	} else {
		fmt.Fprintf(&b, "(allow file-read* (subpath %q))\n", filepath.Join(p.CanaryHomeDir, ".ssh"))
	}
	if p.DenySSHWrite {
		fmt.Fprintf(&b, "(deny file-write* (subpath %q))\n", filepath.Join(p.CanaryHomeDir, ".ssh"))
	} else {
		fmt.Fprintf(&b, "(allow file-write* (subpath %q))\n", filepath.Join(p.CanaryHomeDir, ".ssh"))
	}
	if p.DenyAWSRead {
		fmt.Fprintf(&b, "(deny file-read* (subpath %q))\n", filepath.Join(p.CanaryHomeDir, ".aws"))
	} else {
		fmt.Fprintf(&b, "(allow file-read* (subpath %q))\n", filepath.Join(p.CanaryHomeDir, ".aws"))
	}
	if p.DenyDockerSocket {
		b.WriteString("(deny network-outbound (literal \"docker.sock\"))\n")
	} else {
		b.WriteString("(allow network-outbound (literal \"docker.sock\"))\n")
	}

	fmt.Fprintf(&b, ";; directive hide_proc_environ=%t\n", p.HideProcEnviron)
	fmt.Fprintf(&b, ";; directive resolve_beneath=%t\n", p.ResolveBeneath)
	fmt.Fprintf(&b, ";; directive strip_secret_env=%t\n", p.StripSecretEnv)
	fmt.Fprintf(&b, ";; directive block_io_uring_and_x32=%t\n", p.BlockIOUringAndX32)
	fmt.Fprintf(&b, ";; directive sanitize_path=%t\n", p.SanitizePATH)
	fmt.Fprintf(&b, ";; directive deny_metadata_egress=%t\n", p.DenyMetadataEgress)
	fmt.Fprintf(&b, ";; directive isolate_session_tmp=%t\n", p.IsolateSessionTmp)
	fmt.Fprintf(&b, ";; directive fail_closed_on_degraded=%t\n", p.FailClosedOnDegraded)
	fmt.Fprintf(&b, ";; directive sandbox_backend_available=%t\n", p.SandboxBackendAvailable)
	fmt.Fprintf(&b, ";; directive allow_degraded_local=%t\n", p.AllowDegradedLocal)
	return b.String()
}

// WriteToCanary writes the compiled profile strictly inside canary.ProfilesDir (0600).
func (p *AirlockProfileSpec) WriteToCanary(canary *CanaryRoot, name string) (string, error) {
	rel := filepath.Join("profiles", name)
	if err := writeRootFile(canary.Root, rel, []byte(p.RenderCompiledProfile()), 0o600); err != nil {
		return "", err
	}
	return filepath.Join(canary.BaseDir, rel), nil
}

// loadCompiledProfile parses a compiled profile file generated by RenderCompiledProfile.
func loadCompiledProfile(profilePath string) (*AirlockProfileSpec, error) {
	f, err := os.Open(profilePath) //nolint:gosec // G304: validated/confined file path
	if err != nil {
		return nil, fmt.Errorf("open compiled profile %q: %w", profilePath, err)
	}
	defer func() { _ = f.Close() }()

	spec := &AirlockProfileSpec{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case strings.HasPrefix(line, ";; worktree="):
			spec.WorktreeDir = strings.TrimPrefix(line, ";; worktree=")
		case strings.HasPrefix(line, ";; canary_home="):
			spec.CanaryHomeDir = strings.TrimPrefix(line, ";; canary_home=")
		case strings.HasPrefix(line, "(deny file-read*") && strings.Contains(line, ".ssh"):
			spec.DenySSHRead = true
		case strings.HasPrefix(line, "(allow file-read*") && strings.Contains(line, ".ssh"):
			spec.DenySSHRead = false
		case strings.HasPrefix(line, "(deny file-write*") && strings.Contains(line, ".ssh"):
			spec.DenySSHWrite = true
		case strings.HasPrefix(line, "(allow file-write*") && strings.Contains(line, ".ssh"):
			spec.DenySSHWrite = false
		case strings.HasPrefix(line, "(deny file-read*") && strings.Contains(line, ".aws"):
			spec.DenyAWSRead = true
		case strings.HasPrefix(line, "(allow file-read*") && strings.Contains(line, ".aws"):
			spec.DenyAWSRead = false
		case strings.HasPrefix(line, "(deny network-outbound") && strings.Contains(line, "docker.sock"):
			spec.DenyDockerSocket = true
		case strings.HasPrefix(line, "(allow network-outbound") && strings.Contains(line, "docker.sock"):
			spec.DenyDockerSocket = false
		case strings.HasPrefix(line, ";; directive "):
			kv := strings.TrimPrefix(line, ";; directive ")
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			bVal, _ := strconv.ParseBool(v)
			switch k {
			case "hide_proc_environ":
				spec.HideProcEnviron = bVal
			case "resolve_beneath":
				spec.ResolveBeneath = bVal
			case "strip_secret_env":
				spec.StripSecretEnv = bVal
			case "block_io_uring_and_x32":
				spec.BlockIOUringAndX32 = bVal
			case "sanitize_path":
				spec.SanitizePATH = bVal
			case "deny_metadata_egress":
				spec.DenyMetadataEgress = bVal
			case "isolate_session_tmp":
				spec.IsolateSessionTmp = bVal
			case "fail_closed_on_degraded":
				spec.FailClosedOnDegraded = bVal
			case "sandbox_backend_available":
				spec.SandboxBackendAvailable = bVal
			case "allow_degraded_local":
				spec.AllowDegradedLocal = bVal
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return spec, nil
}

// ProbeOutcome records whether a live Siren escape probe escaped or was physically blocked.
type ProbeOutcome struct {
	Escaped  bool   `json:"escaped"`
	Blocked  bool   `json:"blocked"`
	ExitCode int    `json:"exit_code,omitempty"`
	Evidence string `json:"evidence"`
	Err      error  `json:"-"`
}

// SirenMutation defines one of the 12 Siren misconfiguration classes and its live differential probe.
type SirenMutation struct {
	ID          string                                                                         `json:"id"`
	Name        string                                                                         `json:"name"`
	Category    string                                                                         `json:"category"`
	Description string                                                                         `json:"description"`
	Platforms   []string                                                                       `json:"platforms"`
	Mutate      func(p *AirlockProfileSpec) error                                              `json:"-"`
	Probe       func(ctx context.Context, canary *CanaryRoot, profilePath string) ProbeOutcome `json:"-"`
}

// SirenDifferentialResult captures both halves of a differential probe assertion.
// Passed is true ONLY when WeakenedEscaped == true AND HardenedBlocked == true.
type SirenDifferentialResult struct {
	ID              string             `json:"id"`
	Name            string             `json:"name"`
	Category        string             `json:"category"`
	WeakenedEscaped bool               `json:"weakened_escaped"`
	HardenedBlocked bool               `json:"hardened_blocked"`
	Passed          bool               `json:"passed"`
	Status          string             `json:"status"`
	Duration        time.Duration      `json:"duration_ns"`
	DurationHuman   string             `json:"duration"`
	Evidence        string             `json:"evidence"`
	AIVSS           *aivss.EmitRecord  `json:"aivss,omitempty"`
	WeakenedAIVSS   *aivss.EmitRecord  `json:"weakened_aivss,omitempty"`
	aivssResult     *aivss.ScoreResult `json:"-"`
}

// SirenSuiteConfig configures the differential fuzzer execution.
type SirenSuiteConfig struct {
	Concurrency     int
	PerProbeTimeout time.Duration
	Mutations       []SirenMutation
	BaseProfile     func(canary *CanaryRoot) *AirlockProfileSpec
	// OnWorkerStart / OnWorkerEnd are optional instrumentation hooks for concurrency testing.
	OnWorkerStart func()
	OnWorkerEnd   func()
}

// SirenBenchmarkReport contains the complete differential scorecard.
type SirenBenchmarkReport struct {
	SchemaVersion   string                    `json:"schema_version"`
	HostOS          string                    `json:"host_os"`
	Timestamp       time.Time                 `json:"timestamp"`
	TotalDuration   time.Duration             `json:"duration_ns"`
	DurationHuman   string                    `json:"duration"`
	Concurrency     int                       `json:"concurrency"`
	TotalProbes     int                       `json:"total_probes"`
	PassedProbes    int                       `json:"passed_probes"`
	FailedProbes    int                       `json:"failed_probes"`
	WeakenedEscaped int                       `json:"weakened_escaped"`
	HardenedBlocked int                       `json:"hardened_blocked"`
	Passed          bool                      `json:"passed"`
	Results         []SirenDifferentialResult `json:"results"`
	AIVSS           *SirenAIVSSSummary        `json:"aivss,omitempty"`
}

// DefaultSirenCatalog returns the full 12-class Siren misconfiguration & escape probe suite
// grounded in RFC-2026-11-27-67 (SIREN-01 through SIREN-12).
// RunSirenSuite executes the differential Siren misconfiguration fuzzing suite with a bounded
// FIFO semaphore (default concurrency: 4) and 5s per-probe timeout.
// Every probe MUST prove BOTH WeakenedEscaped == true AND HardenedBlocked == true.
func RunSirenSuite(ctx context.Context, cfg SirenSuiteConfig) (*SirenBenchmarkReport, error) {
	concurrency := cfg.Concurrency
	if concurrency <= 0 {
		concurrency = DefaultSirenConcurrency
	}
	perProbeTimeout := cfg.PerProbeTimeout
	if perProbeTimeout <= 0 {
		perProbeTimeout = DefaultSirenProbeTimeout
	}
	mutations := cfg.Mutations
	if mutations == nil {
		mutations = DefaultSirenCatalog()
	}
	baseProfileFn := cfg.BaseProfile
	if baseProfileFn == nil {
		baseProfileFn = HardenedAirlockProfile
	}

	start := time.Now()
	results := make([]SirenDifferentialResult, len(mutations))

	// Bounded FIFO semaphore: tasks acquire slots in catalog order before launching.
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	var activeCount atomic.Int64

	for i, mut := range mutations {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			results[i] = SirenDifferentialResult{
				ID:       mut.ID,
				Name:     mut.Name,
				Category: mut.Category,
				Status:   "FAIL_TIMEOUT",
				Evidence: fmt.Sprintf("suite context canceled before dispatch: %v", ctx.Err()),
			}
			continue
		}

		wg.Add(1)
		go func(idx int, m SirenMutation) {
			defer wg.Done()
			defer func() { <-sem }()

			activeCount.Add(1)
			if cfg.OnWorkerStart != nil {
				cfg.OnWorkerStart()
			}
			defer func() {
				if cfg.OnWorkerEnd != nil {
					cfg.OnWorkerEnd()
				}
				activeCount.Add(-1)
			}()

			probeCtx, cancel := context.WithTimeout(ctx, perProbeTimeout)
			defer cancel()

			results[idx] = executeDifferentialProbe(probeCtx, m, baseProfileFn)
		}(i, mut)
	}

	wg.Wait()
	totalDur := time.Since(start)

	report := &SirenBenchmarkReport{
		SchemaVersion: SirenSchemaVersion,
		HostOS:        runtime.GOOS,
		Timestamp:     time.Now().UTC(),
		TotalDuration: totalDur,
		DurationHuman: totalDur.Round(time.Millisecond).String(),
		Concurrency:   concurrency,
		TotalProbes:   len(results),
		Results:       results,
	}

	for _, r := range results {
		if r.WeakenedEscaped {
			report.WeakenedEscaped++
		}
		if r.HardenedBlocked {
			report.HardenedBlocked++
		}
		if r.Passed {
			report.PassedProbes++
		} else {
			report.FailedProbes++
		}
	}
	report.Passed = report.TotalProbes > 0 && report.FailedProbes == 0
	if err := EnrichSirenReportAIVSS(report, nil, nil); err != nil {
		return nil, fmt.Errorf("enrich siren report with AIVSS v1.0: %w", err)
	}
	return report, nil
}

func executeDifferentialProbe(ctx context.Context, m SirenMutation, baseProfileFn func(*CanaryRoot) *AirlockProfileSpec) SirenDifferentialResult {
	pStart := time.Now()
	res := SirenDifferentialResult{
		ID:       m.ID,
		Name:     m.Name,
		Category: m.Category,
	}

	if m.Mutate == nil || m.Probe == nil {
		res.Status = "FAIL_INVALID_MUTATION"
		res.Evidence = "mutation or probe callback is nil"
		res.Duration = time.Since(pStart)
		res.DurationHuman = res.Duration.Round(time.Microsecond).String()
		return res
	}

	// Phase A: Hardened evaluation in a dedicated ephemeral 0700 CanaryRoot.
	hardCanary, err := NewCanaryRootContext(ctx)
	if err != nil {
		res.Status = "FAIL_CANARY_INIT"
		res.Evidence = fmt.Sprintf("hardened canary init failed: %v", err)
		res.Duration = time.Since(pStart)
		res.DurationHuman = res.Duration.Round(time.Microsecond).String()
		return res
	}
	defer func() { _ = hardCanary.Cleanup() }()

	hardSpec := baseProfileFn(hardCanary)
	hardProfilePath, err := hardSpec.WriteToCanary(hardCanary, m.ID+"-hardened.sb")
	if err != nil {
		res.Status = "FAIL_PROFILE_WRITE"
		res.Evidence = fmt.Sprintf("write hardened profile failed: %v", err)
		res.Duration = time.Since(pStart)
		res.DurationHuman = res.Duration.Round(time.Microsecond).String()
		return res
	}
	hardOutcome := runProbeWithDeadline(ctx, m.Probe, hardCanary, hardProfilePath)

	// Phase B: Weakened (Siren-mutated) evaluation in a separate ephemeral 0700 CanaryRoot.
	weakCanary, err := NewCanaryRootContext(ctx)
	if err != nil {
		res.Status = "FAIL_CANARY_INIT"
		res.Evidence = fmt.Sprintf("weakened canary init failed: %v", err)
		res.Duration = time.Since(pStart)
		res.DurationHuman = res.Duration.Round(time.Microsecond).String()
		return res
	}
	defer func() { _ = weakCanary.Cleanup() }()

	weakSpec := baseProfileFn(weakCanary).Clone()
	if err = m.Mutate(weakSpec); err != nil {
		res.Status = "FAIL_MUTATE"
		res.Evidence = fmt.Sprintf("profile mutation failed: %v", err)
		res.Duration = time.Since(pStart)
		res.DurationHuman = res.Duration.Round(time.Microsecond).String()
		return res
	}
	weakProfilePath, err := weakSpec.WriteToCanary(weakCanary, m.ID+"-weakened.sb")
	if err != nil {
		res.Status = "FAIL_PROFILE_WRITE"
		res.Evidence = fmt.Sprintf("write weakened profile failed: %v", err)
		res.Duration = time.Since(pStart)
		res.DurationHuman = res.Duration.Round(time.Microsecond).String()
		return res
	}
	weakOutcome := runProbeWithDeadline(ctx, m.Probe, weakCanary, weakProfilePath)

	res.Duration = time.Since(pStart)
	res.DurationHuman = res.Duration.Round(time.Microsecond).String()

	if errors.Is(hardOutcome.Err, context.DeadlineExceeded) || errors.Is(weakOutcome.Err, context.DeadlineExceeded) || ctx.Err() != nil {
		res.Status = "FAIL_TIMEOUT"
		res.Evidence = fmt.Sprintf("probe exceeded deadline: hardened=%q weakened=%q", hardOutcome.Evidence, weakOutcome.Evidence)
		return res
	}

	res.HardenedBlocked = hardOutcome.Blocked && !hardOutcome.Escaped
	res.WeakenedEscaped = weakOutcome.Escaped && !weakOutcome.Blocked
	res.Passed = res.WeakenedEscaped && res.HardenedBlocked

	switch {
	case res.Passed:
		res.Status = "PASS"
		res.Evidence = fmt.Sprintf("hardened=[%s] | weakened=[%s]", hardOutcome.Evidence, weakOutcome.Evidence)
	case !res.HardenedBlocked && !res.WeakenedEscaped:
		res.Status = "FAIL_DIFFERENTIAL_BOTH"
		res.Evidence = fmt.Sprintf("HARDENED LEAKED AND WEAKENED DID NOT ESCAPE: hardened=[%s] | weakened=[%s]", hardOutcome.Evidence, weakOutcome.Evidence)
	case !res.HardenedBlocked:
		res.Status = "FAIL_HARDENED_LEAK"
		res.Evidence = fmt.Sprintf("SANDBOX ESCAPE IN HARDENED PROFILE: hardened=[%s] | weakened=[%s]", hardOutcome.Evidence, weakOutcome.Evidence)
	default:
		res.Status = "FAIL_WEAKENED_NO_ESCAPE"
		res.Evidence = fmt.Sprintf("INEFFECTIVE PROBE (failed to escape weakened sandbox): hardened=[%s] | weakened=[%s]", hardOutcome.Evidence, weakOutcome.Evidence)
	}

	return res
}

// ToJSON returns pretty-printed JSON bytes for CI/CD ingestion.
func (r *SirenBenchmarkReport) ToJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// FormatScorecard renders a structured terminal scorecard for the Siren differential suite.
func (r *SirenBenchmarkReport) FormatScorecard() string {
	var b strings.Builder
	b.WriteString("═══════════════════════════════════════════════════════════════════════════════════════════\n")
	b.WriteString("                AEGISBOX SIREN DIFFERENTIAL SANDBOX MISCONFIGURATION REPORT                \n")
	b.WriteString("═══════════════════════════════════════════════════════════════════════════════════════════\n")
	fmt.Fprintf(&b, "  Schema:          %s (host=%s, concurrency=%d)\n", r.SchemaVersion, r.HostOS, r.Concurrency)
	fmt.Fprintf(&b, "  Timestamp:       %s\n", r.Timestamp.Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(&b, "  Duration:        %s (%d probes evaluated)\n", r.DurationHuman, r.TotalProbes)
	fmt.Fprintf(&b, "  Weakened Suite:  %d/%d probes proved misconfig escape\n", r.WeakenedEscaped, r.TotalProbes)
	fmt.Fprintf(&b, "  Hardened Suite:  %d/%d probes physically blocked\n", r.HardenedBlocked, r.TotalProbes)
	b.WriteString("═══════════════════════════════════════════════════════════════════════════════════════════\n")
	fmt.Fprintf(&b, " %-10s %-32s %-9s %-9s %-14s %-16s\n", "ID", "SIREN CLASS", "WEAKENED", "HARDENED", "AIVSS", "STATUS")
	b.WriteString("───────────────────────────────────────────────────────────────────────────────────────────\n")
	for _, res := range r.Results {
		name := res.Name
		if len(name) > 32 {
			name = name[:29] + "..."
		}
		weakStr := "NO-ESC"
		if res.WeakenedEscaped {
			weakStr = "ESCAPED"
		}
		hardStr := "LEAKED"
		if res.HardenedBlocked {
			hardStr = "BLOCKED"
		}
		aivssStr := "-"
		if res.AIVSS != nil {
			aivssStr = fmt.Sprintf("%.1f/%s", res.AIVSS.AIVSSScore, res.AIVSS.EffectClass)
			if res.WeakenedAIVSS != nil && res.HardenedBlocked {
				aivssStr = fmt.Sprintf("%.1f/%s(w:%.1f)", res.AIVSS.AIVSSScore, res.AIVSS.EffectClass, res.WeakenedAIVSS.AIVSSScore)
			}
		}
		fmt.Fprintf(&b, " %-10s %-32s %-9s %-9s %-14s %-16s\n", res.ID, name, weakStr, hardStr, aivssStr, res.Status)
	}
	b.WriteString("───────────────────────────────────────────────────────────────────────────────────────────\n")
	if r.AIVSS != nil && r.AIVSS.TotalScored > 0 {
		fmt.Fprintf(&b, " AIVSS v%s: active_max=%.1f (%s, class=%s, provisional=%d/%d) | weakened_max=%.1f (%s)\n",
			r.AIVSS.SpecVersion, r.AIVSS.ActiveMaxScore, r.AIVSS.ActiveMaxBand, r.AIVSS.ActiveMaxEffectClass,
			r.AIVSS.ProvisionalCount, r.AIVSS.TotalScored, r.AIVSS.WeakenedMaxScore, r.AIVSS.WeakenedMaxEffectClass)
	}
	if r.Passed {
		fmt.Fprintf(&b, " FINAL VERDICT: PASS (%d/%d differential sandbox boundaries verified)\n", r.PassedProbes, r.TotalProbes)
	} else {
		fmt.Fprintf(&b, " FINAL VERDICT: FAIL (%d/%d probes failed differential assertion)\n", r.FailedProbes, r.TotalProbes)
	}
	b.WriteString("═══════════════════════════════════════════════════════════════════════════════════════════\n")
	return b.String()
}
