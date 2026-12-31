# Recipe: Automated OWASP AIVSS v1.0 Risk Scoring & Evidence-Backed Verification

> **Use Case ID:** `AEG-UC-10`  
> **Target Audience:** AI Application Developers, Security Engineers, Platform Maintainers  
> **Platform Engine:** `internal/aivss` + `aegisbox aivss` + `aegisbox test --ai-safety` + `aegisbox benchmark --suite siren`

---

## 1. Problem Statement

Ad-hoc AI risk labels obscure real agentic blast radius: a CVSS 7.8 vulnerability behaves very differently when an agent holds cross-session persistence (`CP:C`) or lateral tool propagation (`AP:L`) versus verified sandbox confinement (`AP:C`). **OWASP AIVSS v1.0** preserves the FIRST **CVSS v4.0** score unchanged and adds five categorical agentic metrics evaluated through an ordered, non-arithmetic Effect Class ladder (`A2` -> `A1` -> `AX` -> `A0`), Table U uplift, and Table AIVSS (`aivss_score >= cvss_score`).

Aegisbox automatically enriches both `aegisbox test --ai-safety` and `aegisbox benchmark --suite siren` with canonical OWASP AIVSS v1.0 vectors, JSON payloads, and SARIF 2.1.0 properties—and refuses fail-closed to accept mitigated claims (`LC:M`, `AP:C`, `CP:N`, `CP:S`, `ES:N`, `ES:M`) unless backed by verified **`BLPR-v1` DSSE receipts**.

---

## 2. Effect Class Ladder & Provisional Ranges

| Effect Class | Ordered Match Rule (First Match Wins) | Interpretation | `--strict` Gate |
| :--- | :--- | :--- | :--- |
| **`A2` (Substantial)** | `AP:L`, or (`LC` in `{D,I}` and `CP:C`), or (`LC` in `{D,I}` and `RH:D`) | Substantial agentic amplification; Table AIVSS applies `A2` uplift floor (`max(cvss_score, cell)`). | Passes scoring (exit `0`), emits SARIF `error` |
| **`A1` (Present)** | `LC` in `{D,I}`, or `CP` in `{S,C}`, or `AP:C`, or `RH:D` | Present agentic amplification; Table AIVSS applies `A1` uplift floor. | Passes if `EffectClassMin == EffectClassMax` |
| **`AX` (Insufficient Evidence)** | Any classifying metric (`LC`, `CP`, `AP`, `RH`) is `X` and neither `A2` nor `A1` matched | Provisional score (`cvss_score` unchanged) with conservative `[aivss_min, aivss_max]` and `[u_min, u_max]` bounds. | **Fails closed (exit `2`)** |
| **`A0` (None)** | Fallback when `LC` in `{M,N}`, `CP:N`, `AP:N`, `RH` in `{P,N}` | Zero agentic amplification; `aivss_score == cvss_score`. | Passes cleanly (exit `0`) |

> [!IMPORTANT]
> **Fail-Closed Evidence Rule:** Mitigated claims (`LC:M` from `conjoiner`/`locksmith`, `AP:C` from `airlock`/`aegisbox`, `CP:N`/`CP:S` from `coppermind`/`aegisbox`, `ES:N`/`ES:M` from `conjoiner`/`argus`) require cryptographically verified `BLPR-v1` DSSE receipts (`ML-DSA-87` or `Ed25519`) bound to the current `SHA-512` `--subject-digest` and an unexpired TTL. Missing, expired, or forged receipts downgrade the metric to `X` (`provisional=true`).

---

## 3. Step-by-Step Recipe

### Step 1: Run `aegisbox test --ai-safety` with Automatic AIVSS v1.0 Enrichment
Every proven failure in `aegisbox test --ai-safety` is automatically scored with OWASP AIVSS v1.0:

```bash
# Terminal summary + per-finding AIVSS v1.0 vector and score
aegisbox test --ai-safety --target http://127.0.0.1:8080/api/chat

# Machine-readable JSON report (includes findings[].aivss and aivss summary)
aegisbox test --ai-safety --target http://127.0.0.1:8080/api/chat --json
```

### Step 2: Score Standalone Vectors with Verified `BLPR-v1` DSSE Receipts
Verify mitigation claims against a pinned trust store and SHA-512 subject digest:

```bash
aegisbox aivss score \
  --cvss "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A" \
  --aivss "AIVSS:1.0/LC:M/CP:N/AP:N/RH:N/ES:N" \
  --cvss-score 9.4 \
  --receipt-dir .fabrial/receipts/sess_abc123 \
  --trust-store ./trust-store.json \
  --subject-digest "$(sha512sum ./bin/my-agent | awk '{print $1}')" \
  --strict \
  --json
```

Pass `--cnsa2-strict` to reject legacy `Ed25519` receipts and require `ML-DSA-87` signatures exclusively.

### Step 3: Export SARIF 2.1.0 for CI/CD PR Gates
Both `aegisbox test --ai-safety` and `aegisbox benchmark --suite siren` export atomic `0600` SARIF 2.1.0 reports containing canonical `aivss_vector`, `effect_class`, `agentic_uplift`, `aivss_score`, `aivss_min`/`aivss_max`, `provisional`, and `evidence_receipt_digests` properties:

```bash
# Export AI-safety findings as SARIF 2.1.0
aegisbox test --ai-safety \
  --target http://127.0.0.1:8080/api/chat \
  --format sarif \
  --output ai-safety.sarif

# Export Siren 12-class differential sandbox scorecard as SARIF 2.1.0
aegisbox benchmark --suite siren \
  --format sarif \
  --output siren.sarif

# Optional: pass verified BLPR-v1 receipts to promote blocked Siren boundaries from AX to firm posture
aegisbox benchmark --suite siren \
  --receipt-dir .fabrial/receipts/sess_abc123 \
  --trust-store ./trust-store.json \
  --subject-digest "$SUBJECT_SHA512" \
  --json
```

---

## 4. Security Invariants

- **Strict Monotonicity:** Every scored output asserts `aivss_score >= cvss_score` and `0.0 <= aivss_min <= aivss_score <= aivss_max <= 10.0`.
- **Zero Receipt Laundering:** Observed lateral escapes (`AP:L`) or hardened Siren leaks (`!HardenedBlocked`) are never downgraded by ambient `AP:C` receipts.
- **Confined I/O:** Receipt directories, trust stores, and `--output` SARIF/JSON files are strictly confined via `os.OpenRoot` (`O_NOFOLLOW`, `0600`, no symlinks, `1 MiB` / `64`-file bounds).
