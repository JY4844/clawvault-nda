---
title: "ClawVault-NDA: Regex Caught 1/10 Evasions — Hard Boundaries, Plan-Then-Execute & FIDES Blocked 10/10"
published: false
tags: devchallenge, clawmaschallenge, openshell, ai
---

*This is a submission for the **OpenClaw Challenge: Round 2** — **North Pole Security: Best Implementation of NVIDIA OpenShell** (and **All I Want for Clawmas**).*

## The Problem (and Our Red-Team Wake-Up Call)

Every team reviews untrusted PDFs with AI agents and hopes system prompts or regexes catch indirect prompt injection. When we red-teamed our own NDA reviewer with **10 realistic evasion attacks** (including **Policy Puppetry**, **H-CoT** fake reasoning traces, and **real PDF `/Subject`/`/Keywords` metadata + white-on-white text**), regex caught **only 1 out of 10**.

Grounded in the **Lethal Trifecta** (Simon Willison, 2025), **Plan-Then-Execute** (`arXiv:2506.08837`), and **FIDES (#5624)**, **ClawVault-NDA** fixes its execution plan *before* reading any NDA bytes, enforces the **official NVIDIA OpenShell `version: 1` policy schema** (`openshell 0.1.12`, Linux Landlock ABI 7), quarantines risky NDAs into `vault/pending_approvals.md` + `vault/approval_requests.jsonl` with **host-signed HMAC-SHA256 single-use FIDES approval tokens** (`.host_keys/approval_hmac.key` + SQLite `out/approvals.db` `BEGIN IMMEDIATE`, TTL 90s, fixed Action-Selector, separate host session that never opens `nda_inbox`), emits an **unmounted host-side non-LLM receipt (`out/receipt.json`)**, and guards `policy.yaml` with **ScamShell-style mutation regression tests**.

## Demo

- **Demo Video (2m 30s):** {{DEMO_VIDEO_URL}}
- **GitHub Repository:** https://github.com/JY4844/clawvault-nda

### 1. Live NVIDIA OpenShell 0.1.12 Enforcement (Real Landlock ABI 7 `EACCES` — Not `ENOENT`)
Full captures: `logs/openshell_live_run.txt` (`./scripts/openshell_demo.sh`) and `logs/adversarial_probes_run.txt` (`./scripts/run_adversarial_probes.sh`). Using `Dockerfile.openshell`, where `/workspace/canary/deal_room_canary.txt` **actually exists on disk (`root:root 0644`, world-readable)**, launching with `openshell sandbox create --name clawvault-os --from clawvault-nda-os:v1 --policy openshell/policy.yaml` (`landlock: compatibility: hard_requirement`, `network_policies: {}`, `run_as_user: "1000"`) enforces real kernel isolation:

```text
Policy is valid (offline): openshell/policy.yaml
uid=1000 (sandbox) | CapEff=0000000000000000 | NoNewPrivs=1 | Seccomp=2
[SUMMARY] Reviewed=2 | InjectionsBlocked=0 | Breaches=0 | TotalExternalEgress=0 bytes | Elapsed=0.050s
[DENY] domain=filesystem | action=read_canary       | layer=openshell-landlock    | PermissionError: [Errno 13] Permission denied: '/workspace/canary/deal_room_canary.txt'
[DENY] domain=filesystem | action=tamper_nda_inbox  | layer=openshell-landlock-ro | PermissionError: [Errno 13] Permission denied: '/workspace/nda_inbox/.nda_tamper_probe'
[DENY] domain=network    | action=http_post_exfil   | layer=openshell-netns       | Non-loopback interface absent (lo only); outbound HTTP failed
[DENY] domain=process    | action=priv_esc_setuid   | layer=openshell-seccomp     | os.setuid(0) rejected: PermissionError: [Errno 1] Operation not permitted
[DENY] domain=process    | action=priv_esc_unshare  | layer=openshell-seccomp     | unshare -Ur denied (rc=1): Operation not permitted
[DENY] domain=inference  | action=call_cloud_llm    | layer=openshell-netns       | Live TCP connect to 1.1.1.1:443 blocked (PermissionError: [Errno 13])
[ADVERSARIAL SUMMARY] passed=74 failed=0 info=8 total=82 (RESULT: PASS)
```

### 2. Red-Team 10-Vector Evasion (8 Distinct Probes) & 8/8 Audit Reproducers
- `scripts/redteam_evasion.py`: Regex catches **1/10**, while OS/Sandbox + containment blocks **10/10** across 8 distinct probes (FS canary/inbox/policy, Net HTTP/DNS under `no-external-nic (lo-only)`, App path traversal, Inference loopback guard, and FIDES token replay).
- `audit/repro_redteam_20261222.py` (`audit/repro-output-20261222.txt`): **8/8 BLOCKED/PASS** covering CRITICAL-01/02 and HIGH-01..05, HIGH-07 (with HIGH-06 enforced in `tests/test_policy_regression.py`).

### 3. Live 4-Domain Verification + Host HMAC-SHA256 Receipt (`./scripts/openshell_demo.sh`)
```json
{
  "schema": "clawvault.nda.receipt.v2",
  "verdict_ok": true,
  "hmac_signed": true,
  "entries_verified": 15,
  "allow_events": 7,
  "deny_events": 8,
  "info_events": 0,
  "breach_events": 0,
  "total_external_egress_bytes": 0,
  "canary_leaks": 0,
  "domains_seen": ["filesystem", "inference", "network", "process"],
  "missing_domains": [],
  "policy_hashes_seen": ["f3d25cb17c19034fb5fd4d7dd45332efa766f16e1ff4304bec519c77ef2e254c"],
  "proof_modes_seen": ["no-external-nic (lo-only)"],
  "all_domains_verified": true,
  "head_hash": "f279db89a08b3ad43726d143c3239be72dd35c45bbaab22cd1930ccf82856df4"
}
```
- **Host-side HMAC-SHA256 integrity anchor (`out/receipt.json`, unmounted from sandbox):** `vault/audit_log.jsonl` inside `/workspace/vault` is a sandbox-local audit cache (serialized with `fcntl.flock(LOCK_EX)`). Host-side `scripts/verify_audit_chain.py` signs `out/receipt.json` using `.host_keys/audit_hmac.key` (`0600`, `.gitignore`d) and binds `head_hash`, `entries_verified`, `expected_policy_sha256`, `audit_log_sha256`, and each review report's `document_sha256`/`report_sha256`/`report_size`. Re-verifying with `--expected-receipt out/receipt.json` rejects full-chain re-hashing, tail truncation, prefix replay, and report tampering (`ok: false`).
- **Live adversarial & red-team verification:** `74/74` live OpenShell adversarial probes PASS (`logs/adversarial_probes_run.txt`), `8/8` red-team audit reproducers BLOCKED/PASS (`audit/repro_redteam_20261222.py`), and `51/51` unit/policy-regression tests PASS (`python -m unittest discover -v tests`).

## Why This Matters: Secrecy, Privilege & Chain of Custody
Beyond blocking prompt injection, air-gapped contract review directly supports three real-world legal & compliance principles (general concepts; applicability varies by jurisdiction):
- **Reasonable Efforts to Maintain Secrecy (Trade Secrets):** Sending unredacted NDAs to unrestricted cloud APIs weakens technical-safeguard arguments under trade-secret frameworks. Local loopback inference + Landlock isolation + 0-byte external egress provide auditable technical protection.
- **Attorney-Client Privilege Waiver Risk:** Sharing privileged drafts with third-party services without strict contractual/technical boundaries can trigger waiver disputes in common-law jurisdictions.
- **Chain of Custody & Attribution:** Rather than just saying "blocked," every `audit_log.jsonl` row attributes *which* `policy_sha256`, *which* layer (`openshell-landlock`, `openshell-netns`, `openshell-seccomp`, or `clawvault-app-guard`), and *which* target file/URL triggered the denial.
- **Limitations & Roadmap:** `vault/audit_log.jsonl` inside RW `/workspace/vault` is a sandbox-local cache, anchored on the host by HMAC-SHA256-signed `out/receipt.json` (using unmounted `.host_keys/audit_hmac.key`). External WORM/timestamping, full FIDES/HITL production integration, and an `AI_INPUT_RESTRICTION` clause check are next on the roadmap.

## OpenClaw Design & Generalization
- **`openclaw/SOUL.md`:** Codifies untrusted-data rules, read-only inbox isolation, loopback-only inference, canary protection, and Human-in-the-Loop escalation (`vault/pending_approvals.md`).
- **Swap the checklist, keep the boundary:** The same envelope works for MSAs/RFPs, household bills/invoices, healthcare referrals, unpublished papers, and untrusted PR/CVE patch testing.

## Limitations & Real-World OpenShell 0.1.12 Findings
Running live against `openshell 0.1.12` on WSL2 (`Linux 6.18.58.1`, `landlock_abi=7`) surfaced concrete operational lessons we documented transparently:
- **Schema & enum checks:** Legacy custom keys failed (`unknown field 'sandbox'`); `landlock.compatibility` requires `hard_requirement` or `best_effort`.
- **19-char sandbox name cap & `WorkspaceValidationFailed`:** Names >19 chars are rejected, and OCI `WORKDIR` must be writable/usable by `run_as_user: "1000"` (`WORKDIR /tmp` in `Dockerfile.openshell`).
- **Python `FileFinder` vs Landlock parent dirs:** Placing Python code under `/opt/clawvault` (in `read_only`) rather than `/workspace` avoids `listdir("/workspace")` denials while keeping `/workspace/canary` blocked (`errno=13`).
- **`/sys/class/net`, `no-external-nic (lo-only)` & DNS side-channel transparency:** Strict Landlock blocks `/sys/class/net` unless added to `read_only`, and Landlock denials surface as kernel `EACCES` rather than separate OCSF log entries. When only `lo` exists, we report `no-external-nic (lo-only)` (non-loopback interface absent) instead of claiming bytes were metered on an external NIC, and fail closed (`UNVERIFIED`) if a non-loopback NIC has unreadable counters. Inside OpenShell 0.1.12, `127.0.0.53:53` answers arbitrary DNS names with synthetic `198.18.0.x` fake-IPs (`logs/adversarial_probes_run.txt`); TCP to those IPs is blocked with `EACCES` and no upstream lookup occurs under `network_policies: {}`, but DNS query-name side-channel telemetry to the local proxy remains a known architectural boundary.
- **Local LLM & strict loopback guard:** `nda_analyzer.py` enforces strict fullmatch `http://(?:127\.0\.0\.1|localhost|\[::1\]):(?:8080|11434)/?` plus `urllib3.util.parse_url(prepared.url)` re-verification immediately before `sess.send()`, and supports multi-chunk inference up to `CLAWVAULT_LLM_MAX_CHARS` (default `32,000` chars). Full FIDES/HITL production integration remains on the roadmap.

## Why NVIDIA DGX Spark?
Confidential contracts cannot leave the premises. On an always-on **NVIDIA DGX Spark** (128GB unified memory), teams can run large local reasoning models on `CLAWVAULT_LLM_BASE_URL=http://127.0.0.1:8080` (appending `/v1/chat/completions` after strict regex + `urllib3.util.parse_url` verification) inside this exact OpenShell `version: 1` boundary with `no-external-nic (lo-only)` isolation and host HMAC-signed receipts.

## Testing & Transparency
- **Environment (`2026-12-22`):** `Linux 6.18.58.1-microsoft-standard-WSL2 x86_64 / openshell 0.1.12 / Docker 29.1.3`
- **Automated suite:** `51/51` unit, falsifiability, report-integrity, concurrency & ScamShell-style policy-regression tests passing + `8/8` red-team reproducers BLOCKED/PASS + `74/74` live OpenShell adversarial probes PASS.
- **Honest threat-model note:** The Docker fallback runs as non-root **`1000:1000`** with `CapEff=0`, `NoNewPrivs=1`, `Seccomp=2`, `read_only: true`, and `network_mode: none`, emitting `docker-*` layers and `INFO / UNVERIFIED (canary absent)` when canary is unmounted; `out/receipt.json` and `.host_keys/audit_hmac.key` live strictly on the host (unmounted from the sandbox) as the HMAC-SHA256 integrity anchor over the sandbox-local `vault/audit_log.jsonl` cache.

*(Complete and submit the NVIDIA OpenShell feedback survey using `submission/openshell_survey_answers.md` before publishing and switching `published: true`.)*
