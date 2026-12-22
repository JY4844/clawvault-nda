# NVIDIA OpenShell Feedback Survey Answers (ClawVault-NDA)

1. **Project & Use Case:**
   I built **ClawVault-NDA**, an air-gapped local NDA review agent combining an OpenClaw `SOUL.md` privacy contract + Human-in-the-Loop approval queue (`pending_approvals.md`) + independent non-LLM receipt (`receipt.json`) with the official NVIDIA OpenShell `version: 1` policy schema (`openshell/policy.yaml`, passing `openshell policy lint` on `openshell 0.1.12`). Because our 8-vector red-team test (including Policy Puppetry) proved regex filters catch only 1/8 evasions, we enforce hard filesystem, network, process, and loopback-inference isolation outside the LLM and guard `policy.yaml` with CI regression tests.
2. **Environment:**
   - Host OS / Kernel: `Ubuntu 24.04.5 LTS / Linux 6.18.58.1-microsoft-standard-WSL2 x86_64` (`landlock_abi=7`)
   - OpenShell CLI: `openshell 0.1.12` (`openshell policy lint` passed offline)
   - Container Fallback: Docker `29.1.3` / Compose `2.40.3` (`network_mode: none`, `:ro` mounts, `cap_drop: ALL`, `NoNewPrivs=1`, `Seccomp=2`)
   - Inference: `deterministic-airgap-analyzer` (offline fallback; local loopback `http://127.0.0.1:{8080,11434}/v1` ready for DGX Spark)
3. **What Worked Well:**
   - `openshell policy lint` caught real schema errors immediately (`unknown field 'sandbox'`, `unknown variant 'strict'` → `hard_requirement`), making offline CI validation fast and reliable before touching a live sandbox.
   - Separating static startup fields (`filesystem_policy`, `landlock`, `process`) from dynamic `network_policies` with `binaries:` mapping mapped cleanly to real-world zero-trust threat modeling.
4. **Friction Points:**
   - Finding the exact `landlock.compatibility` enum values (`best_effort` / `hard_requirement`, not `strict`) and fixing our initial custom draft (`unknown field 'sandbox'`) required running `openshell policy lint` trial-and-error; clearer inline docs or a `--schema` export flag in the CLI would save substantial iteration time.
   - Standard container base images (`python:3.12-slim`) do not ship the `openshell` CLI binary, so CI/Docker fallback parity had to be wrapped manually. Also, distinguishing offline lint success (`Policy is valid (offline)`) from live `hard_requirement` kernel enforcement inside docs/output — plus clarifying `openshell policy set` full-replace behavior and Landlock denial visibility outside OCSF logs — would help developers avoid false confidence.
5. **Top Feature Requests:**
   - Built-in `openshell policy schema` (JSON Schema dump) for IDE autocomplete and automated validation.
   - Built-in `openshell verify-egress` / kernel TX-byte attestation attached natively to audit events, plus hash-chained JSONL/OCSF export with embedded `policy_sha256`.
   - Official starter presets for air-gapped loopback local-inference agents (`127.0.0.1:8080` / `11434`) on DGX Spark.
6. **Production / On-Prem Adoption:**
   Yes—our own red-team results (Regex `1/8` vs Hard Boundary+Containment `8/8`) proved deterministic OS/network enforcement outside the LLM prompt is mandatory before granting any always-on on-prem agent access to confidential NDAs, invoices, or R&D files.
