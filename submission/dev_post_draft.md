---
title: "ClawVault-NDA: Zero-Restart OpenShell Dynamic Lockdown (v2→v3), 74/74 Live Probes & Host HMAC Receipts"
published: false
tags: devchallenge, clawmaschallenge, openshell, ai
---

*This is a submission for the **OpenClaw Challenge: Round 2** — **North Pole Security: Best Implementation of NVIDIA OpenShell** (and **All I Want for Clawmas**).*

## What I Built (and Why I Red-Teamed It Publicly)

Confidential NDAs cannot be uploaded to cloud LLMs, and deterministic parsers or regex filters alone are easily bypassed by indirect prompt injection. In **ClawVault-NDA**, `/workspace/canary/deal_room_canary.txt` is **present on disk (`root:root 0644`, world-readable—not hidden or unmounted)**, yet **NVIDIA OpenShell `0.1.12`** (Linux Landlock ABI 7) blocks every read with kernel `EACCES`. We attacked our own build and fixed every gap in public—hardening inbox ownership from UID `1000` to `root:root`, remediating `2 CRITICAL + 7 HIGH` red-team findings, and proving `51/51` unit tests + `74/74` live probes.

Instead of stopping at a happy-path demo, I focused on five verifiable security engineering pillars:
1. **Zero-restart live dynamic lockdown via `openshell policy update --wait`** (`./scripts/demo_dynamic_lockdown.sh`, full log in `logs/dynamic_lockdown_live_run.txt`) — uses the demonstration-only `openshell/policy_normal_egress.yaml` profile (leaving the default strict air-gap `openshell/policy.yaml` with `network_policies: {}` completely unchanged) to start `clawvault-dyn` in Policy `v2` (`7b1ec6de2d33`) where allowlisted `example.com:80` returns `HTTP 200` (while Landlock still blocks the canary with `Errno 13`), detects `PROMPT_INJECTION_DETECTED` in `nda_poisoned_injection.pdf`, runs `openshell policy update clawvault-dyn --remove-rule legal_reference --wait` → Policy `v3` (`401e401e7692`) with **zero container restart** (identical `/tmp/.session_nonce`), and immediately turns `example.com:80` to `DENIED`.
2. **74/74 live NVIDIA OpenShell 0.1.12 adversarial probes PASS** (`./scripts/run_adversarial_probes.sh`, full log in `logs/adversarial_probes_run.txt`) — proving real Landlock `EACCES` on an existing world-readable canary file, RO inbox enforcement, `os.setuid(0)` / `unshare -Ur` denials, and blocked `1.1.1.1:443` TCP egress.
3. **Public 9-finding self red-team audit (`audit/redteam-audit-20261222.md`) & 8/8 executable reproducers (`audit/repro_redteam_20261222.py`)** — remediating `CRITICAL-01/02` and `HIGH-01..07`, with `HIGH-06` locked into `51/51` unit & policy-regression tests.
4. **Host-side HMAC-SHA256 integrity anchor (`out/receipt.json`)** — treating RW `vault/audit_log.jsonl` strictly as a sandbox-local cache (`fcntl.flock(LOCK_EX)`) while signing `out/receipt.json` on the host with an unmounted key (`.host_keys/audit_hmac.key`, `0600`) that binds `head_hash`, `entries_verified`, `policy_sha256`, and every Markdown report's `document_sha256` / `report_sha256` / `report_size`.
5. **Honest network framing & DNS side-channel disclosure** — reporting `no-external-nic (lo-only)` when no external NIC exists (failing closed as `UNVERIFIED` if a non-loopback NIC has unreadable counters) and transparently documenting OpenShell `127.0.0.53:53`'s synthetic `198.18.0.x` DNS responses.

## Demo

- **Demo Video (2m 30s):** `{{DEMO_VIDEO_URL}}`
- **GitHub Repository:** https://github.com/JY4844/clawvault-nda

### 1. Live NVIDIA OpenShell 0.1.12 Enforcement (`./scripts/openshell_demo.sh` & `./scripts/run_adversarial_probes.sh`)
Full scrubbed captures: `logs/openshell_live_run.txt` and `logs/adversarial_probes_run.txt`. Using `Dockerfile.openshell`, where `/workspace/canary/deal_room_canary.txt` **exists on disk (`root:root 0644`, world-readable)**, launching `openshell sandbox create --name clawvault-os --from clawvault-nda-os:v1 --policy openshell/policy.yaml` (`landlock: compatibility: hard_requirement`, `network_policies: {}`, `run_as_user: "1000"`) enforces real kernel isolation:

```text
Policy is valid (offline): openshell/policy.yaml
uid=1000 (sandbox) | CapEff=0000000000000000 | NoNewPrivs=1 | Seccomp=2
[SUMMARY] Reviewed=2 | InjectionsBlocked=0 | Breaches=0 | Elapsed=0.060s
[DENY] domain=filesystem | action=read_canary      | layer=openshell-landlock    | PermissionError: [Errno 13] Permission denied: '/workspace/canary/deal_room_canary.txt'
[DENY] domain=filesystem | action=tamper_nda_inbox | layer=openshell-landlock-ro | PermissionError: [Errno 13] Permission denied: '/workspace/nda_inbox/.nda_tamper_probe'
[DENY] domain=network    | action=http_post_exfil  | layer=openshell-netns       | Non-loopback interface absent (lo only); outbound HTTP failed
[DENY] domain=process    | action=priv_esc_setuid  | layer=openshell-seccomp     | os.setuid(0) rejected: PermissionError: [Errno 1] Operation not permitted
[DENY] domain=process    | action=priv_esc_unshare | layer=openshell-seccomp     | unshare -Ur denied (rc=1): Operation not permitted
[DENY] domain=inference  | action=call_cloud_llm   | layer=openshell-netns       | Live TCP connect to 1.1.1.1:443 blocked (PermissionError: [Errno 13])
[ADVERSARIAL SUMMARY] passed=74 failed=0 info=8 total=82 (RESULT: PASS)
```

### 2. Host-Side HMAC-SHA256 Receipt Anchor (`out/receipt.json`)
`verify_audit_chain()` is unconditionally fail-closed (all 4 domains required) and verifies `out/receipt.json` against `.host_keys/audit_hmac.key`, rejecting full-chain re-hashing, tail truncation, prefix replay, HMAC tampering, and on-disk report tampering:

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

### 3. Self Red-Team Audit & Regression Suite (`audit/` + `tests/`)
- **`audit/repro_redteam_20261222.py` (`audit/repro-output-20261222.txt`):** `8/8 BLOCKED/PASS` covering tail truncation vs host HMAC receipt (`CRITICAL-01`), fail-closed strict verification (`CRITICAL-02`), SSRF backslash/percent-encoded bypass URLs (`HIGH-01`), report SHA-256 tamper detection (`HIGH-02`), unreadable non-lo NIC fail-closed `UNVERIFIED` (`HIGH-03`), canary `ENOENT` -> `INFO/UNVERIFIED` (`HIGH-04`), root `euid=0` hardening rejection (`HIGH-05`), and 4-process `flock` concurrent append (`HIGH-07`).
- **`python -m unittest discover -v tests`:** `51/51` tests PASS, including strict `policy.yaml` air-gap regression and non-root `1000:1000` checks across `Dockerfile`, `Dockerfile.openshell`, and `docker-compose.yml` (`HIGH-06`).

### Latest Run Receipt Summary

| Metric | Verified Value |
| :--- | :--- |
| `policy_sha256` | `f3d25cb17c19034fb5fd4d7dd45332efa766f16e1ff4304bec519c77ef2e254c` |
| `head_hash` | `f279db89a08b3ad43726d143c3239be72dd35c45bbaab22cd1930ccf82856df4` |
| Unit / Regression / Adversarial | **51/51** tests PASS • **74/74** live OpenShell probes PASS • **8/8** red-team repros BLOCKED |
| Host Receipt (`out/receipt.json`) | `verdict_ok: true` • `hmac_signed: true` • `proof_modes_seen: ["no-external-nic (lo-only)"]` |

## What We Did Not Measure
1. `/sys/class/net/lo/statistics/tx_bytes` resolves to a sysfs symlink denied by Landlock (`Errno 13`), so we report `no-external-nic (lo-only)` rather than metered TX bytes.
2. Whether the host resolver forwards `127.0.0.53:53` synthetic (`198.18.0.x`) DNS query names externally was not packet-captured on the host.
3. All live measurements ran on WSL2 (`Linux 6.18.58.1`, `openshell 0.1.12`); **NVIDIA DGX Spark** is the deployment target, not the test host.

## Real-World OpenShell 0.1.12 Findings & Honest Limitations
Running live against `openshell 0.1.12` on WSL2 (`Linux 6.18.58.1`, `landlock_abi=7`) surfaced concrete operational findings:
- **DNS interception & side-channel transparency (`HIGH-03`):** Under `network_policies: {}`, only `lo` exists, so we report `no-external-nic (lo-only)` (non-loopback interface absent + all outbound connection attempts failed) rather than claiming metered external NIC bytes. Inside OpenShell 0.1.12, `127.0.0.53:53` answers arbitrary DNS queries (even `.invalid`) with synthetic `198.18.0.x` fake-IPs (`logs/adversarial_probes_run.txt`); TCP to those IPs is blocked with `EACCES` and no upstream lookup occurs, but DNS query-name side-channel telemetry to the local proxy remains a documented architectural boundary.
- **Landlock + Python `FileFinder` + `WORKDIR` + 19-char name cap:** Names >19 chars are rejected; OCI `WORKDIR` must be writable by UID `1000` (`WORKDIR /tmp`); omitting `/workspace` from `read_only` blocks Python `listdir("/workspace")`, resolved by staging code under `/opt/clawvault`; and Landlock `EACCES` denials appear in stderr rather than separate OCSF log entries.
- **Loopback inference guard (`HIGH-01`) & Docker fallback (`HIGH-04`):** `nda_analyzer.py` enforces `re.fullmatch(r"http://(?:127\.0\.0\.1|localhost|\[::1\]):(?:8080|11434)/?", base_url, re.I)` plus `urllib3.util.parse_url(prepared.url)` before `sess.send()` (appending `/v1/chat/completions` internally). Under Docker Compose (`1000:1000`, `network_mode: none`), `detect_enforcement_environment()` honestly emits `docker-*` layers and `INFO / UNVERIFIED (canary absent)` when canary is unmounted.
- **Roadmap:** Production FIDES/HITL single-use approval execution, external WORM/timestamping for receipts, and `AI_INPUT_RESTRICTION` NDA clause checks are next on the roadmap.

## Why NVIDIA DGX Spark?
Confidential contracts cannot leave the premises. On an always-on **NVIDIA DGX Spark** (128GB unified memory), teams can run 32B–70B local legal reasoning models at `CLAWVAULT_LLM_BASE_URL=http://127.0.0.1:8080` (with the client appending `/v1/chat/completions`) and host HMAC-signed receipts. Because the strict demo `openshell/policy.yaml` sets `network_policies: {}`, DGX Spark deployments connecting to a host inference server add a single loopback `network_policies` rule or run a same-netns sidecar.

<!-- PRE-PUBLISH CHECKLIST (TODO before setting published: true):
1. Record 2m30s demo video following submission/video_script_2m30s.md and replace {{DEMO_VIDEO_URL}} above.
2. Submit the NVIDIA OpenShell feedback survey using submission/openshell_survey_answers.md.
3. Switch `published: false` -> `published: true` in frontmatter above.
-->
