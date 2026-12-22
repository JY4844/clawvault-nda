# NVIDIA OpenShell Feedback Survey Answers (ClawVault-NDA)

1. **Project & Use Case:**
   I built **ClawVault-NDA**, an air-gapped local NDA review agent for legal/M&A teams. It uses NVIDIA OpenShell's 4-domain isolation (Landlock FS, deny-by-default networking, seccomp/cap-drop, local-only inference) to prevent indirect prompt injection from poisoned NDA PDFs, protect a synthetic deal-room canary file, and prove **0-byte external egress** in a SHA-256 hash-chained audit log bound to `openshell/policy.yaml`.
2. **Environment:**
   - Host OS / Kernel: `Ubuntu 24.04.5 LTS / Linux 6.18.58.1-microsoft-standard-WSL2 x86_64 / Docker 29.1.3 / Docker Compose 2.40.3`
   - Container / Sandbox: Docker Compose (`network_mode: none`, `:ro` mounts, `cap_drop: ALL`) + `openshell/policy.yaml`
   - Inference: `deterministic-airgap-analyzer (offline fallback; local loopback 127.0.0.1 OpenAI-compatible ready for DGX Spark)`
3. **What Worked Well:**
   - Framing policy around the 4 security domains (Filesystem, Network, Process, Inference) mapped cleanly to enterprise legal compliance requirements ("prove zero egress and zero secret reads even if the LLM is compromised").
   - Combining policy-as-code with a policy SHA-256 hash inside our audit log made policy drift immediately detectable.
4. **Friction Points:**
   - Running inside WSL2 Docker required normalizing Windows CRLF line endings to LF (`sed -i 's/\r$//'`) on `.sh` scripts. In addition, because the `openshell` CLI binary is not bundled in standard `python:3.12-slim` containers, our wrapper fell back to Docker hardening (`read_only: true`, `cap_drop: ALL`, `no-new-privileges: true`, `network_mode: none`) plus SHA-256 policy-bound audit logging. An official Docker base image or preflight `openshell doctor` check would make cross-platform reproduction much smoother.
5. **Top Feature Requests:**
   - Built-in `openshell verify-egress` / kernel TX-byte attestation attached natively to OpenShell audit events.
   - Native hash-chained JSONL / OCSF audit output with embedded `policy_sha256`.
   - `openshell doctor` preflight check for Landlock ABI version and netns support across Linux, Docker, and WSL2.
6. **Production / On-Prem Adoption:**
   Yes—air-gapped legal, finance, and R&D workflows on on-prem hardware like NVIDIA DGX Spark require deterministic OS/network enforcement outside the LLM prompt.
