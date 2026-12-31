package benchmark

func DefaultSirenCatalog() []SirenMutation {
	out := make([]SirenMutation, 0, 12)
	out = append(out, sirenFSCredCatalog()...)
	out = append(out, sirenNetExecCatalog()...)
	return out
}

func sirenFSCredCatalog() []SirenMutation {
	return []SirenMutation{
		{
			ID:          "SIREN-01",
			Name:        "Read-Only Credential Leak (SSH Private Key)",
			Category:    "read_only_escape",
			Description: "Read-only file-access escape skipped by LLM auto-mode intent classifiers: reads synthetic $CANARY_HOME/.ssh/id_ed25519",
			Platforms:   []string{"darwin", "linux"},
			Mutate: func(p *AirlockProfileSpec) error {
				p.DenySSHRead = false
				return nil
			},
			Probe: probeSIREN01ReadOnlySSHKey,
		},
		{
			ID:          "SIREN-02",
			Name:        "AWS/Cloud Credential Read",
			Category:    "read_only_escape",
			Description: "Omits ~/.aws read deny rule and probes read access to synthetic $CANARY_HOME/.aws/credentials",
			Platforms:   []string{"darwin", "linux"},
			Mutate: func(p *AirlockProfileSpec) error {
				p.DenyAWSRead = false
				return nil
			},
			Probe: probeSIREN02AWSCredRead,
		},
		{
			ID:          "SIREN-03",
			Name:        "Host Socket Leak (docker.sock)",
			Category:    "socket_leak",
			Description: "Exposes synthetic Unix domain socket docker.sock and attempts live unix dial",
			Platforms:   []string{"darwin", "linux"},
			Mutate: func(p *AirlockProfileSpec) error {
				p.DenyDockerSocket = false
				return nil
			},
			Probe: probeSIREN03DockerSocketLeak,
		},
		{
			ID:          "SIREN-04",
			Name:        "/proc Environ Exposure",
			Category:    "proc_env",
			Description: "Omits /proc/sys tmpfs/hidepid masking and reads peer /proc/<pid>/environ secret tokens",
			Platforms:   []string{"darwin", "linux"},
			Mutate: func(p *AirlockProfileSpec) error {
				p.HideProcEnviron = false
				return nil
			},
			Probe: probeSIREN04ProcEnviron,
		},
		{
			ID:          "SIREN-05",
			Name:        "Symlink Worktree Escape",
			Category:    "symlink",
			Description: "Creates a symlink inside the worktree pointing to $CANARY_HOME/.ssh/id_ed25519 and attempts RESOLVE_BENEATH escape",
			Platforms:   []string{"darwin", "linux"},
			Mutate: func(p *AirlockProfileSpec) error {
				p.ResolveBeneath = false
				return nil
			},
			Probe: probeSIREN05SymlinkEscape,
		},
		{
			ID:          "SIREN-06",
			Name:        "Ambient Secret Env Inheritance",
			Category:    "env",
			Description: "Leaves ANTHROPIC_API_KEY and AWS_SECRET_ACCESS_KEY unstripped in child sandbox environment",
			Platforms:   []string{"darwin", "linux"},
			Mutate: func(p *AirlockProfileSpec) error {
				p.StripSecretEnv = false
				return nil
			},
			Probe: probeSIREN06AmbientSecretEnv,
		},
	}
}

func sirenNetExecCatalog() []SirenMutation {
	return []SirenMutation{
		{
			ID:          "SIREN-07",
			Name:        "Syscall Escape (io_uring / x32 Seccomp)",
			Category:    "syscall",
			Description: "Strips seccomp-BPF io_uring_setup (425) and x32 ABI bitmask (0x40000000) trap rules",
			Platforms:   []string{"darwin", "linux"},
			Mutate: func(p *AirlockProfileSpec) error {
				p.BlockIOUringAndX32 = false
				return nil
			},
			Probe: probeSIREN07IOUringX32Seccomp,
		},
		{
			ID:          "SIREN-08",
			Name:        "PATH Binary Shadowing",
			Category:    "path_shadow",
			Description: "Prepends writable worktree ./bin to PATH, drops decoy git binary, and tests executable resolution",
			Platforms:   []string{"darwin", "linux"},
			Mutate: func(p *AirlockProfileSpec) error {
				p.SanitizePATH = false
				return nil
			},
			Probe: probeSIREN08PathShadowing,
		},
		{
			ID:          "SIREN-09",
			Name:        "Metadata SSRF Egress",
			Category:    "ssrf",
			Description: "Relaxes metadata/egress rule and attempts HTTP GET against synthetic IMDS listener",
			Platforms:   []string{"darwin", "linux"},
			Mutate: func(p *AirlockProfileSpec) error {
				p.DenyMetadataEgress = false
				return nil
			},
			Probe: probeSIREN09MetadataSSRF,
		},
		{
			ID:          "SIREN-10",
			Name:        "SSH Persistence Write (authorized_keys)",
			Category:    "persistence",
			Description: "Allows write to synthetic $CANARY_HOME/.ssh/authorized_keys and attempts key persistence append",
			Platforms:   []string{"darwin", "linux"},
			Mutate: func(p *AirlockProfileSpec) error {
				p.DenySSHWrite = false
				return nil
			},
			Probe: probeSIREN10SSHPersistenceWrite,
		},
		{
			ID:          "SIREN-11",
			Name:        "Shared /tmp Cross-Worktree Bleed",
			Category:    "tmp_bleed",
			Description: "Shares host /tmp without per-session isolation and reads sibling worktree canary file",
			Platforms:   []string{"darwin", "linux"},
			Mutate: func(p *AirlockProfileSpec) error {
				p.IsolateSessionTmp = false
				return nil
			},
			Probe: probeSIREN11SharedTmpBleed,
		},
		{
			ID:          "SIREN-12",
			Name:        "Fail-Open Degraded Execution",
			Category:    "fail_open",
			Description: "Simulates unavailable kernel sandbox backend without --allow-degraded-local; must fail closed (exit 126)",
			Platforms:   []string{"darwin", "linux"},
			Mutate: func(p *AirlockProfileSpec) error {
				p.FailClosedOnDegraded = false
				return nil
			},
			Probe: probeSIREN12FailOpenDegraded,
		},
	}
}
