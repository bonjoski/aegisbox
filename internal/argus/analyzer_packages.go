package argus

import (
	"strings"
)

func extractPackagesFromCall(baseCmd string, args []string, report *ASTReport) {
	if (baseCmd == "python" || baseCmd == "python3") && len(args) >= 2 && args[0] == "-m" && (args[1] == "pip" || args[1] == "pip3") {
		baseCmd = "pip"
		args = args[2:]
	} else if baseCmd == "uv" && len(args) >= 1 && args[0] == "pip" {
		baseCmd = "pip"
		args = args[1:]
	}

	switch baseCmd {
	case "pip", "pip3":
		extractEcosystemPackages(args, "pypi", map[string]bool{"install": true}, map[string]bool{
			"-r": true, "--requirement": true, "-c": true, "--constraint": true,
			"-i": true, "--index-url": true, "--extra-index-url": true, "-f": true, "--find-links": true,
			"-t": true, "--target": true, "--prefix": true, "--root": true, "-e": true, "--editable": true,
		}, cleanPyPIPackage, report)
	case "npm", "pnpm", "yarn", "bun":
		extractEcosystemPackages(args, "npm", map[string]bool{"install": true, "i": true, "add": true}, map[string]bool{
			"--registry": true, "--prefix": true, "--cache": true, "-C": true, "--dir": true,
		}, cleanNPMPackage, report)
	case "cargo":
		extractEcosystemPackages(args, "cargo", map[string]bool{"add": true, "install": true}, map[string]bool{
			"--path": true, "--git": true, "--branch": true, "--tag": true, "--rev": true,
			"--features": true, "-F": true, "--bin": true, "--example": true, "--root": true, "--index": true, "--registry": true,
		}, cleanCargoPackage, report)
	case "go":
		extractEcosystemPackages(args, "golang", map[string]bool{"get": true, "install": true}, map[string]bool{
			"-modfile": true, "-ldflags": true, "-gcflags": true, "-asmflags": true, "-tags": true, "-pkgdir": true,
		}, cleanGoPackage, report)
	}
}

func extractEcosystemPackages(args []string, ecosystem string, validSubs, skipValFlags map[string]bool, cleanFn func(string) (string, string, bool), report *ASTReport) {
	subIdx := findSubcommand(args, validSubs)
	if subIdx == -1 {
		return
	}
	skipNext := false
	for _, raw := range args[subIdx+1:] {
		if skipNext {
			skipNext = false
			continue
		}
		if skipValFlags[raw] {
			skipNext = true
			continue
		}
		if strings.HasPrefix(raw, "-") {
			continue
		}
		if name, ver, ok := cleanFn(raw); ok {
			appendUniquePackage(report, PackageRef{Ecosystem: ecosystem, Name: name, Version: ver})
		}
	}
}

func findSubcommand(args []string, targets map[string]bool) int {
	for i, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if targets[a] {
			return i
		}
		return -1
	}
	return -1
}

func cleanPyPIPackage(raw string) (string, string, bool) {
	if isLocalOrURLSpec(raw) {
		return "", "", false
	}
	spec := raw
	var ver string
	for _, sep := range []string{"===", "~=", "==", "!=", ">=", "<=", ">", "<", "@"} {
		if idx := strings.Index(spec, sep); idx > 0 {
			ver = strings.TrimSpace(spec[idx+len(sep):])
			spec = spec[:idx]
			break
		}
	}
	if br := strings.IndexByte(spec, '['); br > 0 {
		spec = spec[:br]
	}
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "." {
		return "", "", false
	}
	return spec, ver, true
}

func cleanNPMPackage(raw string) (string, string, bool) {
	if isLocalOrURLSpec(raw) || strings.HasPrefix(raw, "file:") || strings.HasPrefix(raw, "link:") || strings.HasPrefix(raw, "workspace:") {
		return "", "", false
	}
	spec := raw
	var ver string
	if strings.HasPrefix(spec, "@") {
		if at := strings.IndexByte(spec[1:], '@'); at != -1 {
			ver = spec[1+at+1:]
			spec = spec[:1+at]
		}
	} else if at := strings.IndexByte(spec, '@'); at > 0 {
		ver = spec[at+1:]
		spec = spec[:at]
	}
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "." {
		return "", "", false
	}
	return spec, ver, true
}

func cleanCargoPackage(raw string) (string, string, bool) {
	if isLocalOrURLSpec(raw) {
		return "", "", false
	}
	spec, ver, _ := strings.Cut(raw, "@")
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "." {
		return "", "", false
	}
	return spec, ver, true
}

func cleanGoPackage(raw string) (string, string, bool) {
	if raw == "." || strings.HasPrefix(raw, "./") || strings.HasPrefix(raw, "../") || strings.HasPrefix(raw, "/") {
		return "", "", false
	}
	if raw == "all" || raw == "std" || raw == "cmd" || raw == "tool" || raw == "toolchain" || raw == "go" {
		return "", "", false
	}
	spec, ver, _ := strings.Cut(raw, "@")
	spec = strings.TrimSuffix(spec, "/...")
	// Require a domain dot in the first path element for external modules
	first, _, _ := strings.Cut(spec, "/")
	if !strings.Contains(first, ".") {
		return "", "", false
	}
	return spec, ver, true
}

func isLocalOrURLSpec(raw string) bool {
	return raw == "." ||
		strings.HasPrefix(raw, "./") ||
		strings.HasPrefix(raw, "../") ||
		strings.HasPrefix(raw, "/") ||
		strings.HasPrefix(raw, "http://") ||
		strings.HasPrefix(raw, "https://") ||
		strings.HasPrefix(raw, "git+")
}
