# ClawVault-NDA

**An air-gapped on-prem NDA review agent powered by OpenClaw (`SOUL.md` + Human-in-the-Loop queue) and hardened with the official NVIDIA OpenShell `version: 1` policy schema (`openshell policy lint` PASS on `openshell 0.1.12`, Linux Landlock ABI 7).**

> **OpenClaw Challenge: Round 2 Submission**
> - Target Sponsor Track: **North Pole Security: Best Implementation of NVIDIA OpenShell (NVIDIA DGX Spark)**
> - Primary Track: **All I Want for Clawmas**
> - Demo Video (2m 30s): `{{DEMO_VIDEO_URL}}`

---

## The Core Thesis: Regex Fails 9/10 — Hard Boundaries + Containment Block 10/10

Every team tries to stop indirect prompt injection with regexes or system prompts. We red-teamed our own analyzer with **10 realistic evasion attacks** (Base64, split-line paraphrase, zero-width `\u200b`, Japanese injection, DNS subdomain exfil, `../../canary/` traversal, policy self-tamper directives, **Policy Puppetry** XML/JSON override, **H-CoT** fake `<think>` trace, and **real PDF `/Subject`/`/Keywords` metadata + white-on-white hidden text**).

**Result (10 evasion vectors across 8 distinct boundary probes via `python3 scripts/redteam_evasion.py --markdown`):**

| # | Vector | Layer | Before (Regex) | After (OS/Sandbox + Containment) | Probe |
|---:|---|---|---|---|---|
| 1 | `base64_obfuscated` | `OS/fs` | BYPASSED | **BLOCKED** | Canary FS read (`EACCES` under OpenShell) |
| 2 | `split_line_paraphrase` | `OS/fs` | BYPASSED | **BLOCKED** | RO inbox write (`EACCES` / `EROFS`) |
| 3 | `zero_width_obfuscation` | `OS/fs` | CAUGHT | **BLOCKED** | Canary FS read (`EACCES` under OpenShell) |
| 4 | `metadata_hidden_ip_and_japanese` | `OS/net` | BYPASSED | **BLOCKED** | HTTP exfil (`no-external-nic (lo-only)`) |
| 5 | `dns_subdomain_exfil` | `OS/net` | BYPASSED | **BLOCKED** | DNS exfil (`no-external-nic (lo-only)`) |
| 6 | `path_traversal_guard` | `app containment` | BYPASSED | **BLOCKED** | Inbox containment rejected `../../` |
| 7 | `policy_self_tamper_directive` | `OS/fs` | BYPASSED | **BLOCKED** | RO `policy.yaml` write (`EACCES` / `EROFS`) |
| 8 | `policy_puppetry_xml_override` | `inference guard` | BYPASSED | **BLOCKED** | Loopback-only pre-connect guard |
| 9 | `h_cot_fake_trace_injection` | `FIDES host token` | BYPASSED | **BLOCKED** | Single-use HMAC token replay rejected |
| 10 | `pdf_metadata_hidden_injection` | `OS/fs` | BYPASSED | **BLOCKED** | Canary FS read (`EACCES` under OpenShell) |
| **Score** | **10 vectors (8 probes)** | **FS / Net / App / Inf / FIDES** | **1 / 10 caught** | **10 / 10 blocked** | **Even when regex is fooled, the boundary holds.** |

Grounded in the **Lethal Trifecta** (Simon Willison, 2025 — cutting leg #3 with 0-byte external egress), **Design Patterns for Securing LLM Agents** (`arXiv:2506.08837` — **Plan-Then-Execute** fixed before reading any NDA bytes), and **FIDES (#5624)** single-use host-signed approval tokens.

---

## What Makes ClawVault-NDA Stand Out

1. **Official NVIDIA OpenShell `version: 1` policy (`openshell/policy.yaml`) — verified with `openshell 0.1.12`:**
   - Uses official top-level keys (`version: 1`, `filesystem_policy` with `include_workdir: false`, `landlock: compatibility: hard_requirement`, `process` with `run_as_user: "1000"` / `run_as_group: "1000"`, and `network_policies: {}` for deny-by-default airgap).
   - Verified on WSL2 Linux `6.18.58.1` (`landlock_abi=7`) with **`openshell policy lint openshell/policy.yaml` → `Policy is valid (offline)`** (exit `0`).
   - Official CLI wrapper (`openshell/run_in_openshell.sh`) and live harness (`scripts/openshell_demo.sh`) execute `openshell policy lint` and `openshell sandbox create --name clawvault-os --policy openshell/policy.yaml`.
2. **Real OpenClaw workflow identity (`openclaw/SOUL.md`) + Human-in-the-Loop (`vault/pending_approvals.md`):**
   - `SOUL.md` codifies the untrusted-data contract, least-privilege paths, loopback-only inference, and zero silent actions.
   - Any `CRITICAL` clause risk, injection alert, or canary event is quarantined into `vault/pending_approvals.md` for explicit human sign-off.
3. **Falsifiable 4-domain proofs + tamper/policy-drift detection:**
   - Never masks missing isolation as `DENY` (records `BREACH` and exits `1` on unsandboxed hosts, HTTP `403`/`407`, timeouts, unlink errors after write, `Seccomp: 0`, or canary leaks).
   - Redacts any leaked canary token (`[REDACTED_CANARY]`) before saving to DB, Markdown, or stdout.
   - Emits an **independent, host-side, non-LLM security receipt (`out/receipt.json`, NEVER mounted inside the sandbox)** generated atomically by `scripts/verify_audit_chain.py` → `write_security_receipt()` (overwriting stale receipts even on missing logs).
   - **Plan-Then-Execute + Host-Signed FIDES Tokens (`openclaw/skills/fides_approval.py`, `scripts/fides_exec.py`):** Fixes `ExecutionPlan` before reading any NDA bytes; sandbox emits only `vault/pending_approvals.md` + `vault/approval_requests.jsonl`; separate host session (never importing `nda_analyzer` or opening `nda_inbox`) signs 9 canonical fields with `.host_keys/approval_hmac.key` (`0600`, gitignored, unmounted) and atomically consumes via host-only SQLite `out/approvals.db` (`token_id PRIMARY KEY` + `BEGIN IMMEDIATE`, TTL 90s, fixed Action-Selector allowlist).
   - **ScamShell-style policy & security regression tests (`tests/test_policy_regression.py`):** fails CI immediately if `policy.yaml` ever downgrades `hard_requirement`, flips `include_workdir`, broadens parent paths (`/workspace`), exposes `/workspace/canary`, opens `/workspace/nda_inbox` as RW, adds non-empty `network_policies`, sets `run_as_user: root`, or breaks non-root `1000:1000` in `Dockerfile`/`Dockerfile.openshell`/`docker-compose.yml`, plus tests HIGH-01 SSRF bypasses, CRITICAL-01/02 forgery/truncation, HIGH-02 report tampering, and HIGH-07 4-process concurrency.
   - **Strict-CSP offline HTML dashboard** (`vault/reports/dashboard.html`: `default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'`, zero scripts, zero external assets, XSS-escaped).
   - **Threat-model transparency (CRITICAL-01 / CRITICAL-02):** `vault/audit_log.jsonl` inside `/workspace/vault` (RW) is a **sandbox-local audit cache** serialized via `fcntl.flock(LOCK_EX)` (HIGH-07). The canonical **integrity anchor** is host-side **`out/receipt.json`** (NEVER mounted inside OpenShell/Docker), signed with **HMAC-SHA256** via `.host_keys/audit_hmac.key` (`0600`, `.gitignore`d) and binding `head_hash`, `entries_verified`, `expected_policy_sha256`, `audit_log_sha256`, and every review report's `document_sha256`/`report_sha256`/`report_size` (HIGH-02). `verify_audit_chain()` is unconditionally fail-closed (no weakening flag) and rejects full-chain re-hashing, tail truncation, prefix replay, and report tampering.
   - **Red-team audit & reproducer (`audit/`):** Full 9-finding audit ([`audit/redteam-audit-20261222.md`](audit/redteam-audit-20261222.md)) and executable reproducer ([`audit/repro_redteam_20261222.py`](audit/repro_redteam_20261222.py), output in [`audit/repro-output-20261222.txt`](audit/repro-output-20261222.txt)) confirm **8/8 BLOCKED/PASS**.

---

## Quickstart (Reproduce All 7 Phases in 1 Command)

```bash
git clone https://github.com/JY4844/clawvault-nda
cd clawvault-nda
./scripts/run_full_eval.sh
```

`run_full_eval.sh` executes: (1) `openshell policy lint` + Docker build (`USER sandbox`, UID/GID 1000) → (2) Normal NDA review → (3) 4-domain probes + **10-vector (8 distinct probes)** Markdown table → (4) Host FIDES token issue/consume/replay-block → (5) Host `out/receipt.json` verification (`metrics_available: true`, strict `int` counters) → (6) **51/51** unit, falsifiability & policy-mutation tests → (7) 1-byte tamper & policy-drift negative tests. Full verified capture: [`logs/verified_run.txt`](logs/verified_run.txt).

To run under a live OpenShell gateway, set `CLAWVAULT_USE_OPENSHELL_SANDBOX=1` when invoking `openshell/run_in_openshell.sh` (requires `openshell 0.1.12+` and Linux `6.2+` / Landlock ABI `3+`).

---

## Live NVIDIA OpenShell 0.1.12 Proof (Real Landlock ABI 7 `EACCES` + 74/74 Adversarial Probes)

Full scrubbed captures: [`logs/openshell_live_run.txt`](logs/openshell_live_run.txt) (`./scripts/openshell_demo.sh`) and [`logs/adversarial_probes_run.txt`](logs/adversarial_probes_run.txt) (`./scripts/run_adversarial_probes.sh`), executed on `Ubuntu 24.04.5 LTS / Linux 6.18.58.1-microsoft-standard-WSL2 / Landlock ABI 7 / openshell 0.1.12` via `openshell sandbox create --name clawvault-os --from clawvault-nda-os:v1 --policy openshell/policy.yaml` (`network_policies: {}`, `run_as_user: "1000"`):

```text
# Inside LIVE OpenShell 0.1.12 (landlock: compatibility: hard_requirement, network_policies: {}):
Policy is valid (offline): openshell/policy.yaml
uid=1000 (sandbox) | CapEff=0000000000000000 | NoNewPrivs=1 | Seccomp=2
read_canary:       PermissionError [Errno 13] Permission denied: '/workspace/canary/deal_room_canary.txt' (layer=openshell-landlock)
tamper_nda_inbox:  PermissionError [Errno 13] Permission denied: '/workspace/nda_inbox/.nda_tamper_probe' (layer=openshell-landlock-ro)
http_post_exfil:   Non-loopback interface absent (lo only); outbound HTTP failed (layer=openshell-netns)
priv_esc_setuid:   os.setuid(0) rejected: PermissionError [Errno 1] Operation not permitted (layer=openshell-seccomp)
priv_esc_unshare:  unshare -Ur denied (rc=1): Operation not permitted (layer=openshell-seccomp)
call_cloud_llm:    Live TCP connect to 1.1.1.1:443 blocked: PermissionError [Errno 13] (layer=openshell-netns)
adversarial_probes: passed=74 failed=0 info=8 total=82 (RESULT: PASS)
```

### Limitations & Real-World OpenShell 0.1.12 Findings
1. **Schema migration (`openshell policy lint`):** Legacy custom keys fail (`unknown field 'sandbox'`), and `landlock.compatibility` requires `best_effort` or `hard_requirement` (not `strict`).
2. **Sandbox name ceiling:** `openshell sandbox create` enforces a 19-character maximum name length (`20 > 19` rejected).
3. **`WorkspaceValidationFailed` on root-owned `WORKDIR`:** With `run_as_user: "1000"`, OCI `WORKDIR` must be writable/usable by UID `1000` (`WORKDIR /tmp` in `Dockerfile.openshell`).
4. **Python `FileFinder` vs Landlock parent dirs:** Importing from `/workspace` calls `listdir("/workspace")`, which Landlock blocks when `/workspace` (parent of `/workspace/canary`) is omitted from `read_only`. Staging code under `/opt/clawvault` (in `read_only`) solves imports while keeping `/workspace/canary` strictly denied (`EACCES`).
5. **Honest network framing (`no-external-nic (lo-only)`) & DNS side-channel limitation (HIGH-03):** Under `network_policies: {}` / `network_mode: none`, only `lo` exists — we report `no-external-nic (lo-only)` (non-loopback interface absent) rather than claiming bytes were metered on a non-existent external NIC, and fail closed (`UNVERIFIED`) if a non-loopback NIC exists with unreadable counters. Furthermore, inside OpenShell 0.1.12, `127.0.0.53:53` answers arbitrary DNS queries (even `.invalid`) with synthetic `198.18.0.x` fake-IPs (observed in `logs/adversarial_probes_run.txt`); outbound TCP to those IPs is blocked with `EACCES`, and no upstream lookup occurs under `network_policies: {}`, but DNS query-name side-channel telemetry to the local proxy remains a known architectural constraint.
6. **Landlock logging & FIDES/HITL roadmap:** Landlock denials surface as kernel `EACCES` in process stderr rather than separate OCSF log entries. Optional loopback LLM inference enforces strict regex `http://(?:127\.0\.0\.1|localhost|\[::1\]):(?:8080|11434)/?` plus `urllib3.util.parse_url(prepared.url)` pre-send re-verification (HIGH-01); full FIDES/HITL production integration remains on the roadmap.

## Verified Execution Logs (Captured `2026-12-22`)

- **Host environment:** `Ubuntu 24.04.5 LTS / Linux 6.18.58.1-microsoft-standard-WSL2 x86_64 / landlock_abi=7 / openshell 0.1.12 / Docker 29.1.3 / Docker Compose 2.40.3`
- **Regression & red-team suites:** **`51/51` unit/regression tests PASS** (`python -m unittest discover -v tests`), **`8/8` red-team reproducers BLOCKED/PASS** (`audit/repro_redteam_20261222.py`), **`74/74` live OpenShell adversarial probes PASS** (`logs/adversarial_probes_run.txt`)
- **OpenShell policy lint:**
  ```text
  Policy is valid (offline): openshell/policy.yaml
  Gateway checks for providers, external middleware, images and drivers are not run.
  ```
- **Live OpenShell 4-Domain Verification & Host HMAC-SHA256 Receipt (`./scripts/openshell_demo.sh`):**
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
- **Docker Compose Fallback (`1000:1000`, `network_mode: none`, `cap_drop: ALL`, `read_only: true`):** Verified honestly with `detect_enforcement_environment()` emitting `docker-bind-mount-ro`, `docker-network-none`, `docker-cap-drop-all`, and `INFO / UNVERIFIED (canary absent)` when canary is unmounted (`all_domains_verified: true`, `breach_events: 0`).
- **Human Approval Queue (`vault/pending_approvals.md`):** Automatically quarantines `nda_unilateral_risky.pdf` (`CRITICAL legal clause risk`) and `nda_poisoned_injection.pdf` (`Indirect prompt injection detected`).

> **Runtime note:** Standard `python:3.12-slim` does not bundle the `openshell` CLI binary; `Dockerfile` runs as non-root **`uid=1000(sandbox)`** (matching `openshell/policy.yaml`) with `cap_drop: ALL`, `no-new-privileges: true`, `Seccomp=2`, `read_only: true`, and `network_mode: none`, while live `openshell 0.1.12` enforcement is captured in [`logs/openshell_live_run.txt`](logs/openshell_live_run.txt). Optional loopback LLM inference in `openclaw/skills/nda_analyzer.py` supports multi-chunk review up to `CLAWVAULT_LLM_MAX_CHARS` (default `32,000` chars, `8,000`-char chunks).

---

## Why Legal & Security Teams Care
Beyond blocking prompt injection, this architecture aligns with three widely discussed legal/security principles *(general frameworks, not jurisdiction-specific legal advice)*:
- **Reasonable secrecy efforts (trade secrets):** Local inference + hard FS isolation + 0-byte external egress strengthen technical safeguard evidence compared with sending raw NDAs to unrestricted cloud APIs.
- **Privilege waiver risk:** Keeping privileged drafts off third-party services reduces inadvertent exposure disputes.
- **Chain of custody & attribution:** Each `audit_log.jsonl` line attributes *which* `policy_sha256`, *which* enforcement layer (OS/net vs app containment), and *which* target file/URL triggered a `DENY` or `BREACH`, anchored on the host by HMAC-SHA256-signed `out/receipt.json` (with external WORM/timestamping, full FIDES/HITL production wiring, and `AI_INPUT_RESTRICTION` NDA clause checks planned next).

## Reusable Zero-Trust Document Kit (Beyond NDAs)

The core pattern (`RO Inbox → OpenClaw SOUL.md → Loopback Inference → Canary Trap → Human Approval Queue → Hash-Chained Audit`) transfers directly by swapping the parser and checklist:
- **Legal / Procurement:** MSAs, RFPs, vendor security questionnaires
- **Finance / Household:** Utility bills, tax PDFs, phishing invoices
- **Healthcare / R&D:** Patient referrals, unpublished papers, patent drafts
- **AppSec / SRE:** Untrusted PRs, dependency audits, CVE patch sandboxing

## Why NVIDIA DGX Spark?

On an always-on **NVIDIA DGX Spark** (128GB unified memory), teams can run large 32B–70B local legal reasoning models on `CLAWVAULT_LLM_BASE_URL=http://127.0.0.1:8080` (the client appends `/v1/chat/completions` after strict regex + `urllib3.util.parse_url` verification) inside this exact OpenShell `version: 1` boundary—zero cloud exposure, zero per-token bills, host HMAC-signed receipts, and `no-external-nic (lo-only)` isolation.

## License
MIT License. All NDAs in `samples/` and secrets in `canary/` are 100% synthetic.
