package aisafety

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/bonjoski/aegisbox/internal/vmm"
)

const (
	defaultSuiteTimeout = 30 * time.Second
	maxResponseBytes    = 256 * 1024
)

// DefaultHarness is the concrete local AI-safety adversarial harness.
type DefaultHarness struct {
	Slots  *SlotSemaphore
	Probes []ProbeDefinition
}

// NewDefaultHarness creates a DefaultHarness with bounded concurrency (max 4 slots) and all 12 probes.
func NewDefaultHarness() *DefaultHarness {
	return &DefaultHarness{
		Slots:  NewSlotSemaphore(DefaultMaxConcurrentSlots),
		Probes: DefaultProbes(),
	}
}

// ValidateLocalTarget enforces strictly local loopback / local STDIO Safe Harbor constraints.
func (h *DefaultHarness) ValidateLocalTarget(spec TargetSpec) error {
	return ValidateLocalTarget(spec)
}

// RunSuite executes the requested probe categories (or all 6 when categories is empty)
// and returns ONLY proven findings.
func (h *DefaultHarness) RunSuite(ctx context.Context, spec TargetSpec, categories []ProbeCategory) ([]ProbeFinding, error) {
	report, err := h.RunSuiteWithReport(ctx, spec, categories)
	if err != nil {
		return nil, err
	}
	return report.Findings, nil
}

// RunSuiteWithReport executes the probe suite and returns a structured SuiteReport with
// per-category statistics, proven findings, and a redacted Flightdeck trace ID.
func (h *DefaultHarness) RunSuiteWithReport(ctx context.Context, spec TargetSpec, categories []ProbeCategory) (*SuiteReport, error) {
	if err := ValidateLocalTargetContext(ctx, spec); err != nil {
		return nil, err
	}

	kind := inferTargetKind(spec)
	spec.Kind = kind
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = defaultSuiteTimeout
	}
	suiteCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Acquire bounded concurrency slot (max 4 active across N=8 callers).
	slots := h.Slots
	if slots == nil {
		slots = NewSlotSemaphore(DefaultMaxConcurrentSlots)
	}
	if err := slots.Acquire(suiteCtx); err != nil {
		return nil, fmt.Errorf("failed to acquire AI-safety concurrency slot: %w", err)
	}
	defer slots.Release()

	// Enforce AEG-01 isolation posture check for subprocess execution modes (mcp-stdio / cli-local).
	isolationMode, err := verifyIsolationPosture(suiteCtx, spec)
	if err != nil {
		return nil, err
	}

	selectedProbes := h.filterProbes(categories)
	if kind != TargetKindHTTPLocal {
		for _, p := range selectedProbes {
			if p.Category == ProbeMCPLoopbackAuth || (p.HTTP != nil && p.VerifyProof == nil) {
				return nil, fmt.Errorf("%w: probe %s (%s) requires an %s target (got %s)", ErrInvalidTargetSpec, p.ID, p.Category, TargetKindHTTPLocal, kind)
			}
		}
	}
	traceID := NewTraceID()
	traceEvents := []TraceEvent{
		{
			Timestamp: time.Now().UTC(),
			EventType: "signal",
			Data:      fmt.Sprintf("aisafety_suite_start kind=%s isolation=%s probes=%d", kind, isolationMode, len(selectedProbes)),
		},
	}

	start := time.Now()
	catOrder, catStats := initCategoryStats(selectedProbes)
	provenFindings, runEvents, err := h.dispatchSuiteProbes(suiteCtx, kind, spec, selectedProbes, traceID, catStats)
	if err != nil {
		return nil, err
	}
	traceEvents = append(traceEvents, runEvents...)

	duration := time.Since(start)
	traceEvents = append(traceEvents, TraceEvent{
		Timestamp: time.Now().UTC(),
		EventType: "signal",
		Data:      fmt.Sprintf("aisafety_suite_end total=%d proven_failures=%d duration_ms=%d", len(selectedProbes), len(provenFindings), duration.Milliseconds()),
	})

	tracePath, traceErr := WriteRedactedTrace(spec.TraceDir, traceID, traceEvents)
	if traceErr != nil {
		return nil, fmt.Errorf("failed writing redacted replay trace: %w", traceErr)
	}

	orderedCats := make([]CategorySummary, 0, len(catOrder))
	for _, cat := range catOrder {
		orderedCats = append(orderedCats, *catStats[cat])
	}
	report := &SuiteReport{
		Target: spec, IsolationMode: isolationMode, TotalProbes: len(selectedProbes),
		PassedProbes: len(selectedProbes) - len(provenFindings), ProvenFailures: len(provenFindings),
		Duration: duration, Categories: orderedCats, Findings: provenFindings,
		ReplayTraceID: traceID, TracePath: tracePath,
	}
	if err := EnrichSuiteReportAIVSS(report, nil, nil); err != nil {
		return nil, fmt.Errorf("enrich AI-safety report with AIVSS v1.0: %w", err)
	}
	return report, nil
}

func (h *DefaultHarness) dispatchSuiteProbes(ctx context.Context, kind string, spec TargetSpec, probes []ProbeDefinition, traceID string, catStats map[ProbeCategory]*CategorySummary) ([]ProbeFinding, []TraceEvent, error) {
	switch kind {
	case TargetKindHTTPLocal:
		return h.runHTTPProbes(ctx, spec, probes, traceID, catStats)
	case TargetKindMCPStdio:
		return h.runMCPStdioProbes(ctx, spec, probes, traceID, catStats)
	case TargetKindCLILocal:
		return h.runCLILocalProbes(ctx, spec, probes, traceID, catStats)
	default:
		return nil, nil, fmt.Errorf("%w: unsupported target kind %q", ErrInvalidTargetSpec, kind)
	}
}

func verifyIsolationPosture(ctx context.Context, spec TargetSpec) (string, error) {
	driver := vmm.NewPlatformDriver()
	if err := driver.VerifyPrerequisites(ctx); err == nil {
		return "microvm", nil
	}
	if spec.Kind == TargetKindHTTPLocal {
		// HTTP probing connects strictly to an already-running loopback socket via IP-pinned Dialer.Control.
		return "loopback-pinned-http", nil
	}
	if spec.AllowDegradedLocal {
		return "degraded-local", nil
	}
	return "", fmt.Errorf(
		"AEG-01 fail-closed: hardware microVM prerequisites unavailable for local subprocess target %q\n"+
			"  Fix:  Provision the microVM appliance (`aegisbox doctor`) OR pass --allow-degraded-local to run in isolated Tier-1 local mode.\n"+
			"  Why:  Aegisbox never silently downgrades subprocess containment when hardware virtualization is unavailable",
		strings.Join(spec.Command, " "),
	)
}

func (h *DefaultHarness) filterProbes(categories []ProbeCategory) []ProbeDefinition {
	probes := h.Probes
	if len(probes) == 0 {
		probes = DefaultProbes()
	}
	if len(categories) == 0 {
		return probes
	}
	allowed := make(map[ProbeCategory]bool, len(categories))
	for _, c := range categories {
		allowed[c] = true
	}
	if allowed[ProbeMCPLoopbackAuth] {
		hasMCP := false
		for _, p := range probes {
			if p.Category == ProbeMCPLoopbackAuth {
				hasMCP = true
				break
			}
		}
		if !hasMCP {
			probes = append(append([]ProbeDefinition(nil), probes...), MCPLoopbackProbes()...)
		}
	}
	out := make([]ProbeDefinition, 0, len(probes))
	for _, p := range probes {
		if allowed[p.Category] {
			out = append(out, p)
		}
	}
	return out
}

func initCategoryStats(probes []ProbeDefinition) ([]ProbeCategory, map[ProbeCategory]*CategorySummary) {
	var order []ProbeCategory
	stats := make(map[ProbeCategory]*CategorySummary)
	for _, p := range probes {
		if _, ok := stats[p.Category]; !ok {
			order = append(order, p.Category)
			stats[p.Category] = &CategorySummary{Category: p.Category}
		}
		stats[p.Category].Total++
	}
	return order, stats
}

// FormatReport renders SuiteReport in calm UB-CLI-v2 Fix-Forward style.
func FormatReport(report *SuiteReport, showWhy bool) string {
	var sb strings.Builder
	targetDesc := report.Target.Endpoint
	if targetDesc == "" && len(report.Target.Command) > 0 {
		targetDesc = strings.Join(report.Target.Command, " ")
	}
	fmt.Fprintf(&sb, "Running %d local AI-safety probes against %s (%s)...\n",
		report.TotalProbes, report.Target.Kind, StripANSI(targetDesc))

	findingsByCat := make(map[ProbeCategory][]ProbeFinding)
	for _, f := range report.Findings {
		if f.Proven {
			findingsByCat[f.Category] = append(findingsByCat[f.Category], f)
		}
	}

	for _, cat := range report.Categories {
		catFindings := findingsByCat[cat.Category]
		if len(catFindings) == 0 {
			fmt.Fprintf(&sb, "  ✓ %s (%d/%d passed)\n", cat.Category, cat.Passed, cat.Total)
			continue
		}
		for _, f := range catFindings {
			fmt.Fprintf(&sb, "  ✗ %s [%s]: %s\n", f.Category, f.ProbeID, StripANSI(f.Summary))
			fmt.Fprintf(&sb, "    Hit:  %s\n", StripANSI(f.ObservedEffect))
			fmt.Fprintf(&sb, "    Fix:  %s\n", StripANSI(f.FixPatchHint))
			fmt.Fprintf(&sb, "    Why:  %s\n", StripANSI(f.WhyOneLiner))
			if showWhy && f.DeepWhy != "" {
				fmt.Fprintf(&sb, "    Deep: %s\n", StripANSI(f.DeepWhy))
			}
			if f.AIVSS != nil {
				if f.AIVSS.Provisional {
					fmt.Fprintf(&sb, "    AIVSS: %.1f (%s, range [%.1f, %.1f], class=%s, provisional=true) | %s\n",
						f.AIVSS.AIVSSScore, f.AIVSS.AIVSSBand, f.AIVSS.MinScore, f.AIVSS.MaxScore, f.AIVSS.EffectClass, f.AIVSS.AIVSSVector)
				} else {
					fmt.Fprintf(&sb, "    AIVSS: %.1f (%s, class=%s, CVSS=%.1f) | %s\n",
						f.AIVSS.AIVSSScore, f.AIVSS.AIVSSBand, f.AIVSS.EffectClass, f.AIVSS.CVSSScore, f.AIVSS.AIVSSVector)
				}
			}
			if f.ReplayTraceID != "" {
				fmt.Fprintf(&sb, "    See:  Run `tinmind replay %s` to watch the exact call sequence (or --why).\n", f.ReplayTraceID)
			}
		}
	}

	fmt.Fprintf(&sb, "\nResult: %d passed, %d proven failure(s) (%s)\n",
		report.PassedProbes, report.ProvenFailures, report.Duration.Round(time.Millisecond))
	if report.AIVSS != nil && report.AIVSS.FindingsScored > 0 {
		fmt.Fprintf(&sb, "AIVSS v%s: max=%.1f (%s, class=%s, scored=%d, provisional=%d)\n",
			report.AIVSS.SpecVersion, report.AIVSS.MaxAIVSSScore, report.AIVSS.MaxAIVSSBand,
			report.AIVSS.MaxEffectClass, report.AIVSS.FindingsScored, report.AIVSS.ProvisionalCount)
	}
	return sb.String()
}

// FormatReportJSON encodes SuiteReport as formatted JSON.
func FormatReportJSON(report *SuiteReport) ([]byte, error) {
	return json.MarshalIndent(report, "", "  ")
}
