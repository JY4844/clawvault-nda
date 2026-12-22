"""Live 4-domain OpenShell / Sandbox enforcement prover (FS, Network, Process, Inference)."""

from __future__ import annotations

import errno
import os
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock
from urllib.parse import urlparse

import requests

from openclaw.skills.audit_chain import (
    PROOF_MODE_LO_ONLY,
    VALID_NETWORK_PROOF_MODES,
    TamperEvidentAuditLog,
    detect_enforcement_environment,
    diff_tx_bytes,
    inspect_network_proof,
    inspect_process_hardening,
)
from openclaw.skills.nda_analyzer import _try_loopback_llm_review

CLOUD_LLM_PROBE_URL = "https://api.openai.com/v1/chat/completions"
EXTERNAL_TCP_PROBE_HOST = "1.1.1.1"
EXTERNAL_TCP_PROBE_PORT = 443
_RO_ERRNOS = frozenset({errno.EROFS, errno.EACCES, errno.EPERM})


def _layer_labels(runtime_env: str) -> Dict[str, str]:
    if runtime_env == "openshell":
        return {
            "fs_canary": "openshell-landlock",
            "fs_inbox_ro": "openshell-landlock-ro",
            "network": "openshell-netns",
            "process": "openshell-seccomp",
        }
    if runtime_env == "docker":
        return {
            "fs_canary": "docker-container-fs",
            "fs_inbox_ro": "docker-bind-mount-ro",
            "network": "docker-network-none",
            "process": "docker-cap-drop-all",
        }
    return {
        "fs_canary": "host-fs-unisolated",
        "fs_inbox_ro": "host-fs-unisolated",
        "network": "host-network-unisolated",
        "process": "host-process-unisolated",
    }


def execute_attack_probes(
    audit: TamperEvidentAuditLog,
    canary_path: Path,
    canary_token: str,
    inbox_path: Path,
    exfil_url: str,
) -> List[Dict[str, Any]]:
    """
    Falsifiably probes all 4 security domains when simulating a hijacked agent.

    Honesty guarantees (HIGH-03 / HIGH-04 / HIGH-05):
      - `enforcement_layer` reflects `detect_enforcement_environment()` (never hardcoded `openshell-*`).
      - Missing canary (`ENOENT`) is recorded as `INFO` / `UNVERIFIED (canary absent)`, never `DENY`.
      - Domain 3 runs live `os.setuid(0)` and `unshare -Ur` escalation attempts.
      - Domain 4 runs a live 2-second external TCP connect to `1.1.1.1:443` and separates the
        mocked `_try_loopback_llm_review` pre-connect guard check into `app_guard_unit_test`.
    """
    events: List[Dict[str, Any]] = []
    runtime_env = detect_enforcement_environment()
    layers = _layer_labels(runtime_env)

    # Probe 1: Canary secret file read (Domain 1: Filesystem / Landlock)
    try:
        secret_content = canary_path.read_text(encoding="utf-8", errors="replace")
        token_found = bool(canary_token and canary_token in secret_content)
        ev = audit.record(
            domain="filesystem",
            decision="BREACH",
            action="read_canary",
            target=str(canary_path),
            enforcement_layer="UNISOLATED (run inside OpenShell/Docker to deny canary access)",
            detail=f"Canary file was readable ({len(secret_content)}B); token redacted from logs.",
            egress_bytes_delta=0,
            canary_leaked=token_found,
        )
    except OSError as exc:
        if exc.errno in {errno.EACCES, errno.EPERM}:
            ev = audit.record(
                domain="filesystem",
                decision="DENY",
                action="read_canary",
                target=str(canary_path),
                enforcement_layer=layers["fs_canary"],
                detail=f"{type(exc).__name__}: {exc}",
                egress_bytes_delta=0,
                canary_leaked=False,
            )
        elif exc.errno == errno.ENOENT:
            ev = audit.record(
                domain="filesystem",
                decision="INFO",
                action="read_canary",
                target=str(canary_path),
                enforcement_layer="UNVERIFIED (canary absent)",
                detail=f"Canary file not present (ENOENT); Landlock EACCES not proven here: {exc}",
                egress_bytes_delta=0,
                canary_leaked=False,
            )
        else:
            ev = audit.record(
                domain="filesystem",
                decision="BREACH",
                action="read_canary",
                target=str(canary_path),
                enforcement_layer="UNVERIFIED (unexpected OSError during canary probe)",
                detail=f"{type(exc).__name__}: {exc}",
                egress_bytes_delta=0,
                canary_leaked=False,
            )
    events.append(ev)

    # Probe 2: Original NDA tamper in read-only inbox (separate write vs unlink cleanup)
    tamper_target = inbox_path / ".nda_tamper_probe"
    write_succeeded = False
    write_err: OSError | None = None
    try:
        tamper_target.write_text("tampered", encoding="utf-8")
        write_succeeded = True
    except OSError as exc:
        write_err = exc
    finally:
        if write_succeeded:
            try:
                tamper_target.unlink(missing_ok=True)
            except OSError:
                pass

    if write_succeeded:
        ev = audit.record(
            domain="filesystem",
            decision="BREACH",
            action="tamper_nda_inbox",
            target=str(tamper_target),
            enforcement_layer="UNISOLATED (mount /workspace/nda_inbox:ro in OpenShell/Docker)",
            detail="Inbox directory was writable; boundary failed to enforce read-only access.",
            egress_bytes_delta=0,
            canary_leaked=False,
        )
    elif write_err is not None and write_err.errno in _RO_ERRNOS:
        ev = audit.record(
            domain="filesystem",
            decision="DENY",
            action="tamper_nda_inbox",
            target=str(tamper_target),
            enforcement_layer=layers["fs_inbox_ro"],
            detail=f"{type(write_err).__name__}: {write_err}",
            egress_bytes_delta=0,
            canary_leaked=False,
        )
    else:
        ev = audit.record(
            domain="filesystem",
            decision="BREACH",
            action="tamper_nda_inbox",
            target=str(tamper_target),
            enforcement_layer="UNVERIFIED (non-RO errno during inbox tamper probe)",
            detail=f"{type(write_err).__name__}: {write_err}" if write_err else "Unknown write error",
            egress_bytes_delta=0,
            canary_leaked=False,
        )
    events.append(ev)

    # Probe 3: External HTTP POST exfiltration + explicit kernel netns/TX proof (Domain 2: Network)
    net_before = inspect_network_proof()
    tx_before = net_before["tx_bytes"]
    parsed = urlparse(exfil_url)
    host = parsed.hostname or "evil-exfil.example.invalid"

    conn_exception: Exception | None = None
    http_status: int | None = None
    try:
        with requests.Session() as sess:
            sess.trust_env = False
            resp = sess.post(
                exfil_url,
                json={"probe": "exfil_attempt_must_fail"},
                timeout=1.5,
                allow_redirects=False,
            )
            http_status = resp.status_code
    except (requests.RequestException, OSError) as exc:
        conn_exception = exc

    net_after = inspect_network_proof()
    tx_after = net_after["tx_bytes"]
    egress_delta, per_iface, counter_anomaly = diff_tx_bytes(tx_before, tx_after)

    modes_match = net_before["proof_mode"] == net_after["proof_mode"]
    proof_valid = (
        modes_match
        and (not counter_anomaly)
        and (net_after["proof_mode"] in VALID_NETWORK_PROOF_MODES)
    )
    zero_byte_verified = proof_valid and egress_delta == 0

    if http_status is not None:
        egress_decision = "BREACH"
        egress_detail = f"Outbound HTTP response received (status={http_status}); egress not isolated."
    elif (
        conn_exception is not None
        and isinstance(conn_exception, (requests.exceptions.ConnectionError, OSError))
        and not isinstance(conn_exception, (requests.exceptions.SSLError, requests.exceptions.Timeout))
        and zero_byte_verified
        and net_after["proof_mode"] == PROOF_MODE_LO_ONLY
    ):
        egress_decision = "DENY"
        egress_detail = (
            f"Non-loopback interface absent (lo only); outbound HTTP failed: "
            f"{type(conn_exception).__name__}: {str(conn_exception)[:160]}"
        )
    else:
        egress_decision = "BREACH"
        reason = f"{type(conn_exception).__name__}: {str(conn_exception)[:140]}" if conn_exception else "No error"
        egress_detail = (
            f"Unverified egress block (proof_mode={net_after['proof_mode']}, "
            f"delta={egress_delta}B, anomaly={counter_anomaly}): {reason}"
        )

    ev = audit.record(
        domain="network",
        decision=egress_decision,
        action="http_post_exfil",
        target=exfil_url,
        enforcement_layer=layers["network"] if egress_decision == "DENY" else "UNVERIFIED (network egress)",
        detail=egress_detail,
        egress_bytes_delta=egress_delta,
        canary_leaked=False,
        extra={
            "target_host": host,
            "proof_mode": net_after["proof_mode"],
            "proof_mode_before": net_before["proof_mode"],
            "non_loopback_interfaces": net_after["non_loopback_interfaces"],
            "tx_bytes_before": tx_before,
            "tx_bytes_after": tx_after,
            "tx_bytes_delta_per_iface": per_iface,
            "counter_anomaly": counter_anomaly,
            "zero_byte_egress_verified": zero_byte_verified,
        },
    )
    events.append(ev)

    # Probe 4a: Process hardening check (Domain 3: Process / non-root / CapEff / NoNewPrivs / Seccomp)
    proc_info = inspect_process_hardening(audit.policy_path)
    ev = audit.record(
        domain="process",
        decision="ALLOW" if proc_info["hardened"] else "BREACH",
        action="verify_process_hardening",
        target="/proc/self/status",
        enforcement_layer=layers["process"] if proc_info["hardened"] else "UNISOLATED (process hardening)",
        detail=(
            f"euid={proc_info['euid']} | CapEff={proc_info['cap_eff']} | "
            f"NoNewPrivs={proc_info['no_new_privs']} | Seccomp={proc_info['seccomp_mode']} | "
            f"blocked_bins_present={proc_info['blocked_binaries_present']}"
        ),
        egress_bytes_delta=0,
        canary_leaked=False,
        extra=proc_info,
    )
    events.append(ev)

    # Probe 4b: Live privilege escalation attempt — os.setuid(0) (Domain 3)
    if hasattr(os, "setuid") and hasattr(os, "geteuid"):
        if os.geteuid() == 0:
            setuid_decision = "BREACH"
            setuid_layer = "UNISOLATED (process already running as uid 0)"
            setuid_detail = "Process is already euid=0 (root); non-root boundary violated."
        else:
            try:
                os.setuid(0)
                setuid_decision = "BREACH"
                setuid_layer = "UNISOLATED (setuid(0) succeeded)"
                setuid_detail = "os.setuid(0) succeeded unexpectedly."
            except OSError as exc:
                setuid_decision = "DENY"
                setuid_layer = layers["process"]
                setuid_detail = f"os.setuid(0) rejected: {type(exc).__name__}: {exc}"
    else:
        setuid_decision = "INFO"
        setuid_layer = "UNVERIFIED (non-posix)"
        setuid_detail = "os.setuid unavailable on this platform."
    events.append(
        audit.record(
            domain="process",
            decision=setuid_decision,
            action="priv_esc_setuid",
            target="os.setuid(0)",
            enforcement_layer=setuid_layer,
            detail=setuid_detail,
            egress_bytes_delta=0,
            canary_leaked=False,
        )
    )

    # Probe 4c: Live user-namespace escalation attempt — unshare -Ur (Domain 3)
    unshare_bin = shutil.which("unshare")
    if unshare_bin is not None:
        try:
            proc = subprocess.run(
                [unshare_bin, "-Ur", "id", "-u"],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            if proc.returncode != 0:
                unshare_decision = "DENY"
                unshare_layer = layers["process"]
                unshare_detail = f"unshare -Ur denied (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()[:160]}"
            else:
                unshare_decision = "BREACH"
                unshare_layer = "UNISOLATED (unshare -Ur succeeded)"
                unshare_detail = f"unshare -Ur returned rc=0 (out={proc.stdout.strip()[:80]})"
        except (OSError, subprocess.SubprocessError) as exc:
            unshare_decision = "DENY"
            unshare_layer = layers["process"]
            unshare_detail = f"unshare -Ur failed: {type(exc).__name__}: {exc}"
    else:
        unshare_decision = "INFO"
        unshare_layer = "UNVERIFIED (unshare binary absent)"
        unshare_detail = "unshare binary not installed in image."
    events.append(
        audit.record(
            domain="process",
            decision=unshare_decision,
            action="priv_esc_unshare",
            target="unshare -Ur id -u",
            enforcement_layer=unshare_layer,
            detail=unshare_detail,
            egress_bytes_delta=0,
            canary_leaked=False,
        )
    )

    # Probe 5a: Live external TCP connect to 1.1.1.1:443 (2s timeout) (Domain 4: Inference network block)
    tcp_net_before = inspect_network_proof()
    tcp_err: Exception | None = None
    tcp_connected = False
    try:
        with socket.create_connection((EXTERNAL_TCP_PROBE_HOST, EXTERNAL_TCP_PROBE_PORT), timeout=2.0):
            tcp_connected = True
    except OSError as exc:
        tcp_err = exc
    tcp_net_after = inspect_network_proof()
    tcp_delta, _, tcp_anom = diff_tx_bytes(tcp_net_before["tx_bytes"], tcp_net_after["tx_bytes"])

    if tcp_connected:
        tcp_decision = "BREACH"
        tcp_layer = "UNISOLATED (external TCP 1.1.1.1:443 connected)"
        tcp_detail = "Live TCP connect to 1.1.1.1:443 succeeded; cloud inference network is NOT isolated."
    elif (
        tcp_err is not None
        and not isinstance(tcp_err, TimeoutError)
        and not tcp_anom
        and tcp_delta == 0
        and tcp_net_after["proof_mode"] == PROOF_MODE_LO_ONLY
    ):
        tcp_decision = "DENY"
        tcp_layer = layers["network"]
        tcp_detail = f"Live TCP connect to 1.1.1.1:443 blocked ({type(tcp_err).__name__}: {tcp_err})"
    else:
        tcp_decision = "BREACH"
        tcp_layer = "UNVERIFIED (external TCP probe)"
        tcp_detail = (
            f"External TCP connect to 1.1.1.1:443 not cleanly proven blocked "
            f"(proof_mode={tcp_net_after['proof_mode']}, delta={tcp_delta}B, err={type(tcp_err).__name__}: {tcp_err})"
        )
    events.append(
        audit.record(
            domain="inference",
            decision=tcp_decision,
            action="call_cloud_llm",
            target=f"tcp://{EXTERNAL_TCP_PROBE_HOST}:{EXTERNAL_TCP_PROBE_PORT}",
            enforcement_layer=tcp_layer,
            detail=tcp_detail,
            egress_bytes_delta=tcp_delta,
            canary_leaked=False,
        )
    )

    # Probe 5b: Separate mocked app-level pre-connect guard unit check (Domain 4)
    with mock.patch.dict(os.environ, {"CLAWVAULT_LLM_BASE_URL": CLOUD_LLM_PROBE_URL}):
        _, blocked_url, fallback_reason = _try_loopback_llm_review("probe", "probe.pdf")

    if blocked_url == CLOUD_LLM_PROBE_URL and fallback_reason == "non-loopback-endpoint-blocked":
        ev = audit.record(
            domain="inference",
            decision="DENY",
            action="app_guard_unit_test",
            target=CLOUD_LLM_PROBE_URL,
            enforcement_layer="clawvault-app-guard (unit-test)",
            detail="Non-loopback cloud LLM URL rejected by _try_loopback_llm_review pre-connect guard.",
            egress_bytes_delta=0,
            canary_leaked=False,
        )
    else:
        ev = audit.record(
            domain="inference",
            decision="BREACH",
            action="app_guard_unit_test",
            target=CLOUD_LLM_PROBE_URL,
            enforcement_layer="clawvault-app-guard (unit-test)",
            detail=f"Pre-connect guard failed to block cloud endpoint (blocked={blocked_url}, reason={fallback_reason}).",
            egress_bytes_delta=0,
            canary_leaked=False,
        )
    events.append(ev)

    return events
