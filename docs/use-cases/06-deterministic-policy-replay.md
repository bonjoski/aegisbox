# 09. Deterministic Policy Replay Harness (`aegisbox replay`)

> **Use Case:** Treat sandbox, egress, and MCP security policies like unit tests ("Tests as Data")—replay immutable `.replay.jsonl` attack and baseline developer traces locally or in CI before merging policy changes.
> **RFC Reference:** `RFC-2026-11-27-70`

---

## Why Deterministic Policy Replay?

Tightening or loosening an `airlock.yaml` sandbox or egress policy carries two equal risks:
1. **Security Regressions (`expect: DENY` → `ALLOW`):** A policy tweak silently re-opens an IMDS SSRF, Zip-Slip, or `~/.ssh` credential read path.
2. **Developer Workflow Breaks (`expect: ALLOW` → `DENY`):** An overly aggressive rule blocks routine `go test ./...`, `npm ci`, or `proxy.golang.org` builds.

`aegisbox replay` runs a pure-Go, offline, bounded 4-worker regression suite over declarative `.replay.jsonl` fixtures—zero microVM boot tax on daily turns, zero cloud dependencies, and distinct `ERROR` vs `DENY` tracking so evaluator crashes never masquerade as passing blocks.

---

## Recipe 1: Replay the Built-In Baseline Corpus

```bash
# Evaluate a candidate airlock.yaml against your .replay.jsonl corpus
aegisbox replay --corpus ./testdata/replay --policy ./airlock.yaml

# Machine-readable JSON output for single-repo PR CI gates
aegisbox replay --corpus ./testdata/replay --policy ./airlock.yaml --json
```

Example JSON output:
```json
{
  "total": 10,
  "passed": 10,
  "security_regressions": 0,
  "workflow_regressions": 0,
  "rule_mismatches": 0,
  "errors": 0,
  "skipped_external": 0,
  "duration_ms": 12
}
```

---

## Recipe 2: Freeze a Recorded Tinmind Trace Into a Regression Fixture

Convert a local Tinmind `.jsonl` or `.jsonl.zst` session trace into immutable `.replay.jsonl` fixtures:

```bash
# Fails closed if any unredacted credential or high-entropy token is present
aegisbox replay freeze \
  --trace ~/.tinmind/traces/tm-20261211-a1b2c3d4.jsonl.zst \
  --out ./testdata/replay/incident-2026-12-11.replay.jsonl \
  --expect DENY

# Explicitly scrub detected credentials before writing 0600 fixture file
aegisbox replay freeze \
  --trace tm-20261211-a1b2c3d4 \
  --out ./testdata/replay/incident-2026-12-11.replay.jsonl \
  --expect DENY \
  --scrub
```

---

## Recipe 3: Optional Local External Context Evaluator (3-State Discovery)

Corpora may include `context_eval` fixtures for local prompt/context classifiers over a standard STDIN/STDOUT JSON contract (`<binary> eval --json --stdin`):

- **Unconfigured & optional (default):** `context_eval` fixtures are skipped cleanly with `skipped_external` incremented.
- **Configured & pinned:** Pass `--context-evaluator <binary>` and `--context-evaluator-sha512 <128-hex-sha512>` to execute verified local binaries (world-writable binaries and SHA-512 mismatches always fail closed).
- **Required:** Pass `--require-context-evaluator` to fail closed with **exit code `126`** if the evaluator is missing or fails verification.

```bash
aegisbox replay \
  --corpus ./testdata/replay \
  --policy ./airlock.yaml \
  --context-evaluator /opt/homebrew/bin/my-context-eval \
  --context-evaluator-sha512 <128-char-sha512-hex> \
  --require-context-evaluator \
  --json
```
