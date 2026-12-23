# NVIDIA OpenShell Feedback Survey — Copy-Paste Answers (DealSeal-NDA / ClawVault-NDA)

Official form URL: https://dev.to/survey/openshell-feedback-survey-9c7dbf60  
Repository: https://github.com/JY4844/clawvault-nda  
Tested environment: `Ubuntu 24.04.5 LTS / Linux 6.18.58.1-microsoft-standard-WSL2 x86_64 (landlock_abi=7) / openshell 0.1.12 / Docker 29.1.3`

---

## Question 1: What worked well with NVIDIA OpenShell?
`openshell policy lint` caught schema and enum errors immediately offline (`unknown field 'sandbox'`, `unknown variant 'strict'` -> `hard_requirement`), making CI validation fast before touching a live sandbox. On live `openshell 0.1.12` (`landlock: compatibility: hard_requirement`, `run_as_user: "1000"`), Landlock ABI 7 reliably blocked reads to an existing world-readable (`0644`) canary file with kernel `Errno 13 Permission denied` and blocked RO inbox tampering, passing 74/74 live adversarial probes (`logs/adversarial_probes_run.txt`). Most impressively, `openshell policy update <sandbox> --remove-rule legal_reference --wait` transitioned a running sandbox from Policy `v2` (`7b1ec6de2d33`) to `v3` (`401e401e7692`) with zero container restart (verified via identical `/tmp/.session_nonce`), immediately flipping an allowlisted `example.com:80` probe from `HTTP 200` to `DENIED` (`logs/dynamic_lockdown_live_run.txt`).

---

## Question 2: What friction points did you encounter, and what improvements would you request?
Three concrete friction points from live `openshell 0.1.12` testing:

1. **Synthetic `198.18.0.x` DNS answers from `127.0.0.53:53` under `network_policies: {}`:** Even for nonexistent `.invalid` domains, `127.0.0.53:53` returns `rcode=0` with synthetic `198.18.0.x` fake-IPs (`logs/adversarial_probes_run.txt`). While outbound TCP to `198.18.0.x` is denied (`Errno 13`) and we honestly report `no-external-nic (lo-only)`, DNS query-name side-channel telemetry to the local proxy remains a concern for strict air-gapped legal workloads. **Request:** Document this behavior clearly and add an opt-out flag to disable `127.0.0.53` completely when `network_policies: {}`.
2. **Binary symlink resolution, Python `FileFinder`, `WORKDIR` ownership & 19-char name cap:** In `python:3.12-slim`, `/usr/local/bin/python3` is a symlink to `/usr/local/bin/python3.12`, so `binaries: [{path: /usr/local/bin/python3}]` was denied (`Errno 13`) until the resolved realpath `/usr/local/bin/python3.12` was listed. Omitting `/workspace` from `read_only` (to keep `/workspace/canary` denied) broke Python `listdir("/workspace")` imports until we staged code in `/opt/clawvault`; root-owned OCI `WORKDIR` triggered `WorkspaceValidationFailed` under `run_as_user: "1000"` (requiring `WORKDIR /tmp`); and `--name` rejected names >19 chars. **Request:** Add symlink/realpath hints in `openshell policy lint` plus a `openshell policy schema` JSON Schema export and a starter Python/Landlock recipe.
3. **Landlock `EACCES` denials not emitted to OCSF audit logs:** Kernel Landlock denials only appear in process stderr rather than structured OCSF logs, which forced us to build an external host-side HMAC-SHA256 receipt anchor (`out/receipt.json` signed with unmounted `.host_keys/audit_hmac.key`) to guarantee tamper-evident chain-of-custody outside the RW `/workspace/vault`. **Request:** Emit Landlock denials (or host-signed receipt bundles with `policy_sha256`) natively into OCSF audit streams, plus DGX Spark starter presets for `host.openshell.internal` / `inference.local`.

---

## Question 3: How likely are you to continue using NVIDIA OpenShell? (1–10)
**Recommended score:** `9 / 10`

**Rationale:** Our 74/74 live adversarial probes, zero-restart `v2 -> v3` dynamic lockdown, and 8/8 self red-team reproducers confirmed that deterministic OS/network enforcement outside the LLM prompt is mandatory before granting any on-prem agent access to confidential NDAs, invoices, or R&D files. With an air-gap DNS opt-out and clearer Landlock/OCSF diagnostics, it is production-ready for local DGX Spark deployments.

---

## Question 4: Would you be open to a virtual discussion with the NVIDIA OpenShell team?
**Template (choose Yes or No on the form):**
`Yes — happy to share our live 0.1.12 adversarial probe suite (74/74), zero-restart dynamic lockdown workflow (v2 -> v3), and host-HMAC receipt architecture, and discuss air-gapped legal/enterprise workflows on DGX Spark.`
