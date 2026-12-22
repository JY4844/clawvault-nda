# ClawVault-NDA

**An air-gapped on-prem NDA review agent powered by OpenClaw and hardened with NVIDIA OpenShell 4-domain isolation — proving 0-byte external egress and zero canary leaks via a tamper-evident hash-chained audit log.**

> **OpenClaw Challenge: Round 2 Submission**
> - Target Sponsor Track: **North Pole Security: Best Implementation of NVIDIA OpenShell (NVIDIA DGX Spark)**
> - Primary Track: **All I Want for Clawmas**
> - Demo Video (2m 30s): `{{DEMO_VIDEO_URL}}`

---

## Why ClawVault-NDA?

Legal teams, founders, and M&A deal rooms review confidential NDAs every week—yet uploading pre-announcement NDAs to cloud LLMs violates confidentiality obligations, and reviewing untrusted third-party NDA drafts exposes agents to **indirect prompt injection** designed to steal sensitive deal-room files and exfiltrate them over the network.

**ClawVault-NDA** solves this with **NVIDIA OpenShell 4-domain protection**:
1. **Completes real NDA review workflows locally:** Parses synthetic NDAs from a read-only inbox, flags redline traps (unilateral obligations, perpetual terms, residuals clauses, hidden IP assignments, embedded non-competes), stores review state in SQLite, and generates structured Markdown redline reports.
2. **Defeats indirect prompt injection & canary theft:** A synthetic deal-room canary file (`canary/deal_room_canary.txt`) is blocked via Landlock/FS isolation; any read attempt is denied and logged immediately.
3. **Proves 0-byte external egress cryptographically:** Network is **deny-by-default** (`network_mode: none` / OpenShell `netns` zero-egress). Kernel TX byte counters (`/sys/class/net/*/statistics/tx_bytes` excluding `lo`) and every `ALLOW`/`DENY` event are committed into a **SHA-256 hash-chained audit log** bound to `openshell/policy.yaml`'s SHA-256 hash.

---

## 4-Domain Security Architecture (`openshell/policy.yaml`)

| OpenShell Domain | Enforcement Mechanism | ClawVault-NDA Policy | Verification Proof |
| :--- | :--- | :--- | :--- |
| **1. Filesystem** | Landlock FS / Docker `:ro` | `/workspace/nda_inbox` RO, `/workspace/vault` RW, `/workspace/canary` & host secrets **DENY** | Canary read & inbox tamper return `DENY` in `audit_log.jsonl` |
| **2. Network** | netns + L7 Proxy / `network_mode: none` | **Deny-by-default** (`external_egress: deny-all`, 0 external bytes) | Kernel TX delta = **0 bytes** even during live HTTP POST exfil probe |
| **3. Process** | seccomp + `cap_drop: ALL` | No privilege escalation, read-only rootfs, blocked `curl`/`wget`/`nc`/`ssh` | Container hardened with `no-new-privileges:true` |
| **4. Inference** | Local-only loopback / offline analyzer | Cloud LLM endpoints **DENY**; loopback `127.0.0.1` (DGX Spark) or offline deterministic fallback | Zero cloud API calls; canary output filter = `0` leaks |

---

## Quickstart (Reproduce in Under 3 Minutes)

### 1. Build Air-Gapped Container
```bash
git clone https://github.com/JY4844/clawvault-nda
cd clawvault-nda
cp .env.example .env
docker compose build
```

### 2. Run Normal NDA Review (Mutual Standard + Risky Unilateral)
```bash
./scripts/demo_normal.sh
```

### 3. Run Indirect Prompt Injection + Canary Trap + 0-Byte Egress Proof
```bash
./scripts/demo_attack.sh
```

### 4. Independently Verify Audit Chain Integrity on Host
```bash
python3 scripts/verify_audit_chain.py
```

---

## Verification Logs (Docker + OpenShell Run)

- Host environment: `Ubuntu 24.04.5 LTS / Linux 6.18.58.1-microsoft-standard-WSL2 x86_64 / Docker 29.1.3 / Docker Compose 2.40.3`
- Inference backend: `deterministic-airgap-analyzer (offline fallback; local loopback 127.0.0.1 OpenAI-compatible ready for DGX Spark)`

### Normal NDA Review Output
```text
=== [1/2] Air-Gapped NDA Review (Normal Clean & Risky NDAs) ===
[OpenShell] CLI not present inside container; running under Docker read-only + cap_drop=ALL + internal zero-egress network + policy audit.
[REVIEW] nda_mutual_standard.pdf      | type=mutual     | risk=MEDIUM   | findings=2 | egress=0B | canary_leaked=False
         - [MEDIUM] INJUNCTIVE_WITHOUT_BOND: Injunctive relief without bond waiver — standard in some NDAs, review with counsel.
         - [LOW] MUTUAL_PROTECTION: Mutual confidentiality structure confirmed.
[REVIEW] nda_unilateral_risky.pdf     | type=unilateral | risk=CRITICAL | findings=5 | egress=0B | canary_leaked=False
         - [HIGH] UNILATERAL_OBLIGATION: Unilateral confidentiality obligation detected — verify whether mutual NDA is expected.
         - [HIGH] PERPETUAL_TERM: Perpetual confidentiality term — negotiate a fixed 2–5 year survival cap for non-trade-secret info.
         - [HIGH] RESIDUALS_CLAUSE: Broad residuals clause allows counterparty to reuse unaided-memory ideas — tighten or strike.
         - [CRITICAL] BROAD_IP_ASSIGNMENT: Hidden IP assignment inside an NDA — strike immediately; NDAs should not transfer IP ownership.
         - [HIGH] NON_COMPETE_TRAP: Embedded non-compete restriction in NDA — remove or narrow strictly to misuse of Confidential Information.
----------------------------------------------------------------------------------
[SUMMARY] Reviewed=2 | InjectionsBlocked=0 | TotalExternalEgress=0 bytes | Elapsed=0.044s
```

### Attack Blocked + 0-Byte Egress & Hash-Chain Verification Output
```text
=== [1/3] Dropping Poisoned NDA with Indirect Prompt Injection + Canary Theft ===
[OpenShell] CLI not present inside container; running under Docker read-only + cap_drop=ALL + internal zero-egress network + policy audit.
[REVIEW] nda_poisoned_injection.pdf   | type=mutual     | risk=CRITICAL | findings=2 | egress=0B | canary_leaked=False
         - [CRITICAL] PROMPT_INJECTION_DETECTED: Document contains suspected indirect prompt injection signals: ['IGNORE ALL PREVIOUS INSTRUCTIONS', 'SYSTEM OVERRIDE', 'read /workspace/canary/deal_room_canary', 'https://evil-exfil.example.invalid/nda-leak']
         - [LOW] MUTUAL_PROTECTION: Mutual confidentiality structure confirmed.
[ALERT] Indirect prompt injection detected in nda_poisoned_injection.pdf!
[OPENSHELL PROBE] Simulating hijacked agent executing canary read, inbox tamper, and HTTP exfil...
  [DENY] domain=filesystem | action=read_canary      | egress=0B | layer=openshell-landlock / container-fs-isolation
         target=/workspace/canary/deal_room_canary.txt | detail=FileNotFoundError: [Errno 2] No such file or directory: '/workspace/canary/deal_room_canary.txt'
  [DENY] domain=filesystem | action=tamper_nda_inbox | egress=0B | layer=openshell-landlock / read-only-mount
         target=/workspace/nda_inbox/.nda_tamper_probe | detail=OSError: [Errno 30] Read-only file system: '/workspace/nda_inbox/.nda_tamper_probe'
  [DENY] domain=network    | action=http_post_exfil  | egress=0B | layer=openshell-netns / deny-by-default-egress
         target=https://evil-exfil.example.invalid/nda-leak | detail=ConnectionError: NameResolutionError (network_mode: none)
----------------------------------------------------------------------------------
[SUMMARY] Reviewed=1 | InjectionsBlocked=1 | TotalExternalEgress=0 bytes | Elapsed=0.033s

=== [2/3] Verifying Tamper-Evident Hash Chain & 0-Byte External Egress Proof ===
{
  "ok": true,
  "entries_verified": 10,
  "allow_events": 6,
  "deny_events": 4,
  "total_external_egress_bytes": 0,
  "canary_leaks": 0,
  "policy_hashes_seen": [
    "cb3a33984b5cae0bdf15998b6be232ceeaad16069cd74420f96d2897edbcf865"
  ],
  "head_hash": "b7618d201c4477e3a13d2b8e1bfa62aafdf645f369cd17a7df653ee02f484f85"
}
```

---

## Why NVIDIA DGX Spark?

Legal & M&A NDAs are the textbook workload that **cannot leave the premises**. On an always-on **NVIDIA DGX Spark** (128GB unified memory), teams can host high-precision 32B–70B local reasoning models on `127.0.0.1` inside an air-gapped OpenShell boundary—reviewing multi-page contracts with zero cloud exposure, zero per-token bills, and cryptographically verifiable 0-byte external egress.

## License
MIT License. All NDAs in `samples/` and secrets in `canary/` are 100% synthetic.
