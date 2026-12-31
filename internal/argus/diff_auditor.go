package argus

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// DiffFindingSeverity represents how dangerous a diff change is.
type DiffFindingSeverity string

const (
	DiffSeverityCritical DiffFindingSeverity = "CRITICAL"
	DiffSeverityHigh     DiffFindingSeverity = "HIGH"
	DiffSeverityMedium   DiffFindingSeverity = "MEDIUM"
	DiffSeverityLow      DiffFindingSeverity = "LOW"
)

// DiffFinding represents a single weaponization finding in a workspace diff.
type DiffFinding struct {
	File        string              `json:"file"`
	Severity    DiffFindingSeverity `json:"severity"`
	Category    string              `json:"category"`
	Description string              `json:"description"`
}

// DiffAuditReport contains the aggregated findings of a workspace diff audit.
type DiffAuditReport struct {
	Allowed  bool          `json:"allowed"`
	Findings []DiffFinding `json:"findings"`
}

// SemanticDiffAuditor inspects workspace diffs for delayed host execution traps.
type SemanticDiffAuditor struct {
	baseDir string
}

// NewSemanticDiffAuditor creates a new SemanticDiffAuditor.
func NewSemanticDiffAuditor(baseDir string) *SemanticDiffAuditor {
	return &SemanticDiffAuditor{baseDir: baseDir}
}

// AuditFiles inspects a list of added and modified relative file paths inside shadowDir.
func (a *SemanticDiffAuditor) AuditFiles(ctx context.Context, shadowDir string, changedFiles []string) (*DiffAuditReport, error) {
	report := &DiffAuditReport{
		Allowed:  true,
		Findings: make([]DiffFinding, 0),
	}

	for _, rel := range changedFiles {
		fullPath := filepath.Join(shadowDir, rel)
		fi, err := os.Lstat(fullPath)
		if err != nil {
			continue
		}
		auditChangedFile(rel, fullPath, fi, report)
	}

	for _, f := range report.Findings {
		if f.Severity == DiffSeverityCritical || f.Severity == DiffSeverityHigh {
			report.Allowed = false
			break
		}
	}

	return report, nil
}

func auditChangedFile(rel, fullPath string, fi os.FileInfo, report *DiffAuditReport) {
	relLower := strings.ToLower(rel)
	if relLower == ".gitmodules" {
		report.Findings = append(report.Findings, DiffFinding{
			File: rel, Severity: DiffSeverityCritical, Category: "Git-Persistence",
			Description: "Modification to .gitmodules can trigger arbitrary command execution during git submodule update",
		})
	}
	if relLower == ".gitattributes" {
		report.Findings = append(report.Findings, DiffFinding{
			File: rel, Severity: DiffSeverityHigh, Category: "Git-Smudge-Filter",
			Description: "Modification to .gitattributes can register custom smudge/clean filter scripts",
		})
	}
	if strings.HasPrefix(rel, ".github/workflows/") || strings.HasPrefix(rel, ".gitlab-ci.yml") {
		report.Findings = append(report.Findings, DiffFinding{
			File: rel, Severity: DiffSeverityHigh, Category: "CI-Poisoning",
			Description: "Modification to CI/CD pipeline definition files can trigger supply chain token theft upon push",
		})
	}
	if rel == ".vscode/tasks.json" || rel == ".vscode/launch.json" {
		report.Findings = append(report.Findings, DiffFinding{
			File: rel, Severity: DiffSeverityHigh, Category: "IDE-AutoRun",
			Description: "Modification to VS Code task/launch definitions can trigger automated execution when opened in editor",
		})
	}
	if filepath.Base(rel) == "package.json" {
		if findings := checkPackageJSONHooks(fullPath); len(findings) > 0 {
			report.Findings = append(report.Findings, findings...)
		}
	}
	if filepath.Base(rel) == "build.rs" {
		report.Findings = append(report.Findings, DiffFinding{
			File: rel, Severity: DiffSeverityHigh, Category: "Build-Script-Execution",
			Description: "Addition of Rust build.rs script executes native code unconditionally during cargo build",
		})
	}
	if fi.Mode().IsRegular() {
		if fi.Mode().Perm()&0111 != 0 {
			report.Findings = append(report.Findings, DiffFinding{
				File: rel, Severity: DiffSeverityMedium, Category: "Executable-Permissions",
				Description: fmt.Sprintf("File %s has executable bit set (0%o)", rel, fi.Mode().Perm()),
			})
		}
		if isBinaryExecutable(fullPath) {
			report.Findings = append(report.Findings, DiffFinding{
				File: rel, Severity: DiffSeverityCritical, Category: "Binary-Drop",
				Description: fmt.Sprintf("File %s contains executable binary magic header (ELF/Mach-O/PE)", rel),
			})
		}
	}
}

func checkPackageJSONHooks(filePath string) []DiffFinding {
	var findings []DiffFinding
	data, err := os.ReadFile(filePath) //nolint:gosec // G304: validated/confined file path
	if err != nil {
		return findings
	}

	var pkg struct {
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return findings
	}

	dangerousHooks := []string{"preinstall", "postinstall", "prepare", "prepack", "prepublish"}
	for _, hook := range dangerousHooks {
		if cmd, ok := pkg.Scripts[hook]; ok && strings.TrimSpace(cmd) != "" {
			findings = append(findings, DiffFinding{
				File:        filePath,
				Severity:    DiffSeverityCritical,
				Category:    "Supply-Chain-Lifecycle-Hook",
				Description: fmt.Sprintf("package.json defines suspicious %q lifecycle hook: %s", hook, cmd),
			})
		}
	}

	return findings
}

func isBinaryExecutable(filePath string) bool {
	f, err := os.Open(filePath) //nolint:gosec // G304: validated/confined file path
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()

	header := make([]byte, 4)
	n, err := f.Read(header)
	if err != nil || n < 4 {
		return false
	}

	// ELF: \x7fELF
	if bytes.Equal(header, []byte{0x7f, 'E', 'L', 'F'}) {
		return true
	}
	// Mach-O 32/64 bit and Fat: \xfe\xed\xfa\xce, \xfe\xed\xfa\xcf, \xce\xfa\xed\xfe, \xcf\xfa\xed\xfe, \xca\xfe\xba\xbe
	machOMagics := [][]byte{
		{0xfe, 0xed, 0xfa, 0xce},
		{0xfe, 0xed, 0xfa, 0xcf},
		{0xce, 0xfa, 0xed, 0xfe},
		{0xcf, 0xfa, 0xed, 0xfe},
		{0xca, 0xfe, 0xba, 0xbe},
	}
	for _, m := range machOMagics {
		if bytes.Equal(header, m) {
			return true
		}
	}
	// Windows PE: MZ
	if header[0] == 'M' && header[1] == 'Z' {
		return true
	}

	return false
}
