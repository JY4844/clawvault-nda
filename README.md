# ClawVault-NDA

**An air-gapped on-prem NDA review workflow combining a lightweight agent behavioral contract (`openclaw/SOUL.md`) + local CLI with the official NVIDIA OpenShell `version: 1` policy schema (`openshell 0.1.12`, Linux Landlock ABI 7) and a host-side HMAC-SHA256 integrity anchor.**

> **OpenClaw Challenge: Round 2 Submission**
> - Target Sponsor Track: **North Pole Security: Best Implementation of NVIDIA OpenShell (NVIDIA DGX Spark)**
> - Primary Track: **All I Want for Clawmas**
> - Demo Video (2m 30s): `{{DEMO_VIDEO_URL}}` *(TODO before publish: replace with final YouTube/Loom URL)*

---

## Core Thesis: Assume Regex Fails — Enforce Kernel Boundaries + Host HMAC Integrity

Deterministic parsers and regex filters alone are routinely bypassed by obfuscated or indirect prompt injection. In **ClawVault-NDA**, `/workspace/canary/deal_room_canary.txt` is **not hidden or unmounted**—it exists on disk inside the image (`root:root 0644`, world-readable), yet **NVIDIA OpenShell `0.1.12`** (Linux Landlock ABI 7, `hard_requirement`) blocks reads with kernel `PermissionError [Errno 13]`. We also attacked our own build and fixed every finding in public (tightening inbox ownership from UID `1000` to `root:root 0644`, remediating `2 CRITICAL + 7 HIGH` self red-team findings, and verifying `51/51` tests + `74/74` live probes):

- **Live OpenShell 0.1.12 enforcement** ([`logs/openshell_live_run.txt`](logs/openshell_live_run.txt)): real Landlock ABI 7 `PermissionError [Errno 13]` on an existing world-readable canary file and RO inbox, plus live `os.setuid(0)`, `unshare -Ur`, and `1.1.1.1:443` TCP denials (`entries_verified: 15`, `allow: 7`, `deny: 8`, `breach: 0`, `Elapsed=0.060s`).
- **Live zero-restart dynamic policy lockdown** ([`logs/dynamic_lockdown_live_run.txt`](logs/dynamic_lockdown_live_run.txt), [`scripts/demo_dynamic_lockdown.sh`](scripts/demo_dynamic_lockdown.sh)): starts `clawvault-dyn` in Policy `v2` (`7b1ec6de2d33`) using the demonstration-only [`openshell/policy_normal_egress.yaml`](openshell/policy_normal_egress.yaml) profile (the default strict air-gap policy [`openshell/policy.yaml`](openshell/policy.yaml) with `network_policies: {}` remains completely unchanged), verifies `example.com:80` → `HTTP 200` while canary stays `EACCES`, detects `PROMPT_INJECTION_DETECTED` in `nda_poisoned_injection.pdf`, and executes `openshell policy update clawvault-dyn --remove-rule legal_reference --wait` → Policy `v3` (`401e401e7692`, **zero container restart**, identical `/tmp/.session_nonce`), immediately turning `example.com:80` from `HTTP 200` to `DENIED`.
- **74/74 live OpenShell adversarial probes PASS** ([`logs/adversarial_probes_run.txt`](logs/adversarial_probes_run.txt)): `passed=74, failed=0, info=8` across filesystem, network, process, inference guard, and application boundaries.
- **Public 9-finding self red-team audit & 8/8 reproducer** ([`audit/redteam-audit-20261222.md`](audit/redteam-audit-20261222.md), [`audit/repro_redteam_20261222.py`](audit/repro_redteam_20261222.py), [`audit/repro-output-20261222.txt`](audit/repro-output-20261222.txt)): all 8 executable attack vectors (`CRITICAL-01/02`, `HIGH-01..05`, `HIGH-07`) confirmed **BLOCKED/PASS**, with `HIGH-06` enforced by `tests/test_policy_regression.py`.
- **51/51 unit & policy-regression tests PASS** (`python -m unittest discover -v tests`): fail-closed verifier, container non-root `1000:1000`, SSRF parser-differential checks, report SHA-256 binding, and 4-process `fcntl.flock(LOCK_EX)` concurrency.

---

## Architecture & Security Controls

1. **Official NVIDIA OpenShell `version: 1` policy ([`openshell/policy.yaml`](openshell/policy.yaml)):**
   - Uses official top-level keys (`version: 1`, `filesystem_policy` with `include_workdir: false`, `landlock: compatibility: hard_requirement`, `process` with `run_as_user: "1000"` / `run_as_group: "1000"`, and `network_policies: {}` for deny-by-default airgap).
   - Validated offline on `openshell 0.1.12` (`openshell policy lint openshell/policy.yaml` → `Policy is valid (offline)`).
   - Executed live via [`scripts/openshell_demo.sh`](scripts/openshell_demo.sh) and [`Dockerfile.openshell`](Dockerfile.openshell).
2. **Lightweight agent contract ([`openclaw/SOUL.md`](openclaw/SOUL.md)) + local CLI workflow:**
   - Codifies untrusted-data handling, read-only inbox containment, loopback-only inference, and explicit quarantine (`vault/pending_approvals.md`) in a local Python CLI workflow designed for future OpenClaw multi-agent isolation.
3. **Host-side HMAC-SHA256 integrity anchor (`out/receipt.json`, CRITICAL-01 / CRITICAL-02 / HIGH-02 / HIGH-07):**
   - `vault/audit_log.jsonl` inside `/workspace/vault` (RW) is a **sandbox-local audit cache** serialized via `fcntl.flock(LOCK_EX)`.
   - The canonical **integrity anchor** is host-side **`out/receipt.json`** (NEVER mounted inside OpenShell/Docker), signed with **HMAC-SHA256** using `.host_keys/audit_hmac.key` (`0600`, `.gitignore`d). It binds `head_hash`, `entries_verified`, `expected_policy_sha256`, `audit_log_sha256`, and every review report's `document_sha256` / `report_sha256` / `report_size`.
   - `verify_audit_chain()` is unconditionally fail-closed (all 4 domains required; no weakening flag) and rejects full-chain re-hashing, tail truncation, prefix replay, HMAC tampering, and report tampering (`ok: false`).
4. **Strict loopback inference guard (HIGH-01):**
   - `is_loopback_endpoint()` enforces `re.fullmatch(r"http://(?:127\.0\.0\.1|localhost|\[::1\]):(?:8080|11434)/?", base_url, re.I)` (forbidding `\`, `@`, `%`, userinfo, query, fragment, and arbitrary paths) and re-verifies `urllib3.util.parse_url(prepared.url)` immediately before `sess.send()` (appending `/v1/chat/completions` internally).
5. **Policy & container regression suite ([`tests/test_policy_regression.py`](tests/test_policy_regression.py)):**
   - Fails CI immediately if `policy.yaml` downgrades `hard_requirement`, flips `include_workdir`, widens parent paths (`/workspace`, `/`), exposes `/workspace/canary`, opens `/workspace/nda_inbox` as RW, adds non-empty `network_policies`, sets `run_as_user: root`, or breaks non-root `1000:1000` in `Dockerfile`, `Dockerfile.openshell`, or `docker-compose.yml`.
6. **Strict-CSP offline HTML dashboard (`vault/reports/dashboard.html`):**
   - `default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'`, zero JavaScript, zero external assets, HTML-escaped.

---

## Quickstart (Reproduce Live OpenShell, Adversarial Probes & Audit Suite)

```bash
git clone https://github.com/JY4844/clawvault-nda
cd clawvault-nda

# 1. Live NVIDIA OpenShell 0.1.12 demo + host HMAC-SHA256 receipt anchoring
./scripts/openshell_demo.sh

# 2. 74/74 live OpenShell adversarial probes
./scripts/run_adversarial_probes.sh

# 3. Zero-restart dynamic policy lockdown (v2 -> v3 via openshell policy update --wait)
./scripts/demo_dynamic_lockdown.sh

# 4. 51/51 unit & policy-regression tests + 8/8 red-team reproducers
python3 -m unittest discover -v tests
python3 audit/repro_redteam_20261222.py
```

---

## Live NVIDIA OpenShell 0.1.12 Evidence (Captured `2026-12-22`)

Full scrubbed captures: [`logs/openshell_live_run.txt`](logs/openshell_live_run.txt) and [`logs/adversarial_probes_run.txt`](logs/adversarial_probes_run.txt) (executed on `Ubuntu 24.04.5 LTS / Linux 6.18.58.1-microsoft-standard-WSL2 x86_64 / landlock_abi=7 / openshell 0.1.12 / Docker 29.1.3` via `openshell sandbox create --name clawvault-os --from clawvault-nda-os:v1 --policy openshell/policy.yaml`):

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

- **Host-signed `out/receipt.json` (from `./scripts/openshell_demo.sh`):**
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
- **Docker Compose Fallback (`1000:1000`, `network_mode: none`, `cap_drop: ALL`, `read_only: true`):** `detect_enforcement_environment()` honestly emits `docker-bind-mount-ro`, `docker-network-none`, `docker-cap-drop-all`, and `INFO / UNVERIFIED (canary absent)` when the canary is unmounted (never faking Landlock `DENY`).

---

## Latest Run Receipt Summary (`commit 7b39573` + Live OpenShell 0.1.12)

| Metric | Verified Value |
| :--- | :--- |
| `policy_sha256` | `f3d25cb17c19034fb5fd4d7dd45332efa766f16e1ff4304bec519c77ef2e254c` |
| `head_hash` | `f279db89a08b3ad43726d143c3239be72dd35c45bbaab22cd1930ccf82856df4` |
| Unit & Policy-Regression Tests | **51 / 51 PASS** (`python -m unittest discover -v tests`) |
| Live OpenShell Adversarial Probes | **74 / 74 PASS** (`failed=0, info=8`, `logs/adversarial_probes_run.txt`) |
| Host Receipt Anchor (`out/receipt.json`) | `verdict_ok: true`, `hmac_signed: true`, `entries_verified: 15`, `breach_events: 0` |
| Zero-Restart Dynamic Lockdown | `v2 (7b1ec6de2d33)` → `v3 (401e401e7692)`, `example.com:80` `HTTP 200` → `DENIED` (0 restarts) |

## What We Did Not Measure
1. `/sys/class/net/lo/statistics/tx_bytes` resolves to a sysfs symlink outside the Landlock allowlist (`Errno 13`), so we report `no-external-nic (lo-only)` rather than metered TX bytes.
2. Whether the host resolver forwards `127.0.0.53:53` synthetic (`198.18.0.x`) DNS query names externally was not packet-captured on the host.
3. All live runs were executed on WSL2 (`Ubuntu 24.04.5 LTS`, `Linux 6.18.58.1`, `openshell 0.1.12`); **NVIDIA DGX Spark** is the deployment target, not the test host.

## Limitations, Honest Network Framing & Real-World OpenShell 0.1.12 Findings

1. **Honest network framing (`no-external-nic (lo-only)`) & DNS side-channel limitation (HIGH-03):** Under `network_policies: {}` / `network_mode: none`, only `lo` exists — we report `no-external-nic (lo-only)` (non-loopback interface absent + all outbound connection attempts failed) rather than claiming bytes were metered on a non-existent external NIC, and fail closed (`UNVERIFIED`) if a non-loopback NIC exists with unreadable counters. Furthermore, inside OpenShell 0.1.12, `127.0.0.53:53` answers arbitrary DNS queries (including `.invalid`) with synthetic `198.18.0.x` fake-IPs (documented in [`logs/adversarial_probes_run.txt`](logs/adversarial_probes_run.txt)); outbound TCP to those IPs is blocked with `EACCES` and no upstream lookup occurs under `network_policies: {}`, but DNS query-name side-channel telemetry to the local proxy remains a known architectural boundary.
2. **Schema & runtime friction on OpenShell 0.1.12:** Legacy custom keys fail (`unknown field 'sandbox'`); `landlock.compatibility` requires `hard_requirement` or `best_effort`; sandbox `--name` is capped at 19 characters; OCI `WORKDIR` must be usable by UID `1000` (`WORKDIR /tmp`); Python `FileFinder` `listdir("/workspace")` conflicts with omitting `/workspace` from `read_only`, solved by staging code in `/opt/clawvault`; and Landlock `EACCES` denials surface in stderr rather than separate OCSF log entries.
3. **Roadmap:** Production FIDES/HITL single-use approval execution, external WORM/timestamping for receipts, and modern `AI_INPUT_RESTRICTION` NDA clause checks are planned next.

---

## Why NVIDIA DGX Spark?

On an always-on **NVIDIA DGX Spark** (128GB unified memory), teams can run 32B–70B local legal reasoning models at `CLAWVAULT_LLM_BASE_URL=http://127.0.0.1:8080` (the client appends `/v1/chat/completions` after strict regex + `urllib3.util.parse_url` verification) with zero cloud exposure and host HMAC-signed receipts. Note that the strict air-gapped demo [`openshell/policy.yaml`](openshell/policy.yaml) sets `network_policies: {}`; when connecting to a host-side inference server on DGX Spark, operators add a single loopback `network_policies` allow rule (or run the inference server as a same-netns sidecar).

## License
MIT License. All NDAs in `samples/` and secrets in `canary/` are 100% synthetic.
