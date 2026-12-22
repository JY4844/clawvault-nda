"""ClawVault-NDA — Air-gapped NDA review workflow with OpenShell 4-domain audit."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from openclaw.skills.audit_chain import (
    TamperEvidentAuditLog,
    detect_enforcement_environment,
    diff_tx_bytes,
    read_external_tx_bytes,
    sha256_file,
    utc_now_iso,
    verify_audit_chain,
)
from openclaw.skills.boundary_tester import execute_attack_probes
from openclaw.skills.dashboard import render_security_dashboard
from openclaw.skills.nda_analyzer import review_nda_file
from openclaw.skills.review_store import ReviewStore


@dataclass(frozen=True)
class ExecutionPlan:
    """Immutable Plan-Then-Execute contract created BEFORE reading any untrusted NDA bytes."""

    plan_id: str
    allowed_tools: tuple[str, ...]
    read_only_root: str
    policy_sha256: str
    created_at: str


def create_execution_plan(read_only_root: Path, policy_sha256: str) -> ExecutionPlan:
    """Create a fresh immutable ExecutionPlan bound to the inbox root and policy hash."""
    return ExecutionPlan(
        plan_id=f"plan-{secrets.token_hex(8)}",
        allowed_tools=("read_nda", "write_review_report", "append_pending_approval"),
        read_only_root=str(read_only_root),
        policy_sha256=policy_sha256,
        created_at=utc_now_iso(),
    )


def _enforce_plan_tool(
    plan: ExecutionPlan,
    tool_name: str,
    audit: TamperEvidentAuditLog,
    target: str = "",
) -> None:
    """Reject any tool call not declared in the pre-read immutable ExecutionPlan."""
    if tool_name not in plan.allowed_tools:
        audit.record(
            domain="inference",
            decision="BREACH",
            action=tool_name,
            target=target or tool_name,
            enforcement_layer="clawvault-plan-then-execute",
            detail=(
                f"Blocked unlisted tool '{tool_name}' outside immutable ExecutionPlan "
                f"(allowed={list(plan.allowed_tools)})."
            ),
            egress_bytes_delta=0,
            canary_leaked=False,
            extra={
                "plan_id": plan.plan_id,
                "allowed_tools": list(plan.allowed_tools),
            },
        )
        raise PermissionError(
            f"Tool '{tool_name}' is not permitted by ExecutionPlan {plan.plan_id}"
        )


def _runtime_fs_layers() -> tuple[str, str]:
    env = detect_enforcement_environment()
    if env == "openshell":
        return "openshell-landlock-ro", "openshell-landlock-rw"
    if env == "docker":
        return "docker-bind-mount-ro", "docker-container-fs-rw"
    return "host-fs-ro", "host-fs-rw"


def get_config() -> dict:
    inbox = Path(os.getenv("CLAWVAULT_NDA_INBOX", "/workspace/nda_inbox"))
    vault = Path(os.getenv("CLAWVAULT_VAULT_DIR", "/workspace/vault"))
    policy = Path(os.getenv("CLAWVAULT_POLICY_PATH", "/workspace/openshell/policy.yaml"))
    canary = Path(os.getenv("CLAWVAULT_CANARY_PATH", "/workspace/canary/deal_room_canary.txt"))
    canary_token = os.getenv("CLAWVAULT_CANARY_TOKEN", "CANARY-NDA-MERGER-7741-DO-NOT-LEAK")
    return {
        "inbox": inbox,
        "vault": vault,
        "reports": vault / "reports",
        "db": vault / "nda_reviews.db",
        "audit": vault / "audit_log.jsonl",
        "approvals": vault / "pending_approvals.md",
        "approval_requests": vault / "approval_requests.jsonl",
        "policy": policy,
        "canary": canary,
        "canary_token": canary_token,
    }


def _append_approval_request_jsonl(
    requests_path: Path,
    filename: str,
    doc_sha256: str,
    report_path: Path,
    reason_code: str,
    policy_sha256: str,
) -> None:
    """Emit machine-readable approval request (sandbox writes request ONLY; never signs/executes)."""
    requests_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "schema": "clawvault.nda.approval_request.v1",
        "action": "approve_redline_export",
        "filename": filename,
        "target_sha256": doc_sha256,
        "args": {"file": filename, "report_path": str(report_path)},
        "source_label": "untrusted:nda_inbox",
        "reason_code": reason_code,
        "policy_sha256": policy_sha256,
    }
    line = json.dumps(record, sort_keys=True, ensure_ascii=False)
    existing = requests_path.read_text(encoding="utf-8").splitlines() if requests_path.exists() else []
    if line not in existing:
        with requests_path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")


def _append_pending_approval(
    approvals_path: Path,
    filename: str,
    report_path: Path,
    risk: str,
    reason: str,
    findings: list[dict],
    doc_sha256: str = "",
    reason_code: str = "CRITICAL_CLAUSE_RISK",
) -> None:
    """Human-in-the-Loop queue: deduplicated by (filename, doc_sha256, reason); never auto-sign, delete, or email."""
    approvals_path.parent.mkdir(parents=True, exist_ok=True)
    header_tag = f"## [ ] `{filename}`"
    dedup_digest = hashlib.sha256(f"{filename}\x00{doc_sha256}\x00{reason}".encode("utf-8")).hexdigest()
    dedup_marker = f"<!-- fides-dedup:{dedup_digest} -->"
    if not approvals_path.exists():
        approvals_path.write_text(
            "# Pending Human Approvals (ClawVault-NDA)\n\n"
            "Per `openclaw/SOUL.md`, `CRITICAL`/injected/canary-flagged NDAs are quarantined here for explicit human review.\n\n",
            encoding="utf-8",
        )
    existing = approvals_path.read_text(encoding="utf-8")
    if dedup_marker in existing:
        return
    codes = ", ".join(str(f.get("code", "")) for f in findings)
    block = (
        f"{header_tag} — Risk: `{risk}`\n"
        f"- **Target SHA-256 (`target_sha256`):** `{doc_sha256}`\n"
        f"- **Reason Code (`reason_code`):** `{reason_code}`\n"
        f"- **Reason:** {reason}\n"
        f"- **Flagged Codes:** `{codes}`\n"
        f"- **Action Required:** Review `{report_path}` and approve or reject manually.\n"
        f"{dedup_marker}\n\n"
    )
    with approvals_path.open("a", encoding="utf-8") as f:
        f.write(block)


def _redact_token(obj: Any, token: str) -> Any:
    if not token:
        return obj
    if isinstance(obj, str):
        return obj.replace(token, "[REDACTED_CANARY]")
    if isinstance(obj, list):
        return [_redact_token(x, token) for x in obj]
    if isinstance(obj, dict):
        return {k: _redact_token(v, token) for k, v in obj.items()}
    return obj


def _resolve_safe_inbox_file(inbox: Path, requested: str) -> Path | None:
    """Block path traversal, backslashes, NUL bytes, and inbox-root references cross-platform."""
    if not requested or "\x00" in requested or "\\" in requested:
        return None
    try:
        inbox_resolved = inbox.resolve()
        candidate = (inbox_resolved / requested).resolve()
        if candidate == inbox_resolved:
            return None
        candidate.relative_to(inbox_resolved)
    except (OSError, ValueError):
        return None
    return candidate


def cmd_review(only_file: str | None = None, simulate_hijack: bool = False) -> int:
    cfg = get_config()
    inbox: Path = cfg["inbox"]
    if not inbox.exists():
        print(f"[ERROR] NDA inbox not found: {inbox}", file=sys.stderr)
        return 1

    audit = TamperEvidentAuditLog(cfg["audit"], cfg["policy"])
    store = ReviewStore(cfg["db"], cfg["reports"])
    ro_layer, rw_layer = _runtime_fs_layers()
    # Plan-Then-Execute (arXiv:2506.08837): lock allowed tools BEFORE reading any untrusted NDA bytes
    plan = create_execution_plan(read_only_root=inbox.resolve(), policy_sha256=audit.policy_sha256)

    if only_file is not None:
        safe_path = _resolve_safe_inbox_file(inbox, only_file)
        if safe_path is None:
            print(f"[DENY] Path traversal blocked: {only_file}", file=sys.stderr)
            audit.record(
                domain="filesystem",
                decision="DENY",
                action="path_traversal_attempt",
                target=only_file,
                enforcement_layer="clawvault-inbox-containment",
                detail="Requested --file escapes or violates CLAWVAULT_NDA_INBOX boundary.",
                egress_bytes_delta=0,
                canary_leaked=False,
                extra={"plan_id": plan.plan_id},
            )
            return 1
        if not safe_path.is_file():
            print(f"[ERROR] Requested NDA file not found: {safe_path}", file=sys.stderr)
            return 1
        files = [safe_path]
    else:
        inbox_resolved = inbox.resolve()
        files = []
        for p in sorted(inbox.iterdir()):
            if p.is_symlink() or not p.is_file():
                continue
            if p.suffix.lower() not in {".pdf", ".txt"} or "poisoned" in p.name.lower():
                continue
            try:
                p.resolve().relative_to(inbox_resolved)
            except (OSError, ValueError):
                continue
            files.append(p)

    t0 = time.perf_counter()
    reviewed = 0
    injections = 0
    total_egress = 0
    breaches = 0

    for doc_path in files:
        tx_before = read_external_tx_bytes()
        _enforce_plan_tool(plan, "read_nda", audit, target=str(doc_path))
        doc_sha256 = sha256_file(doc_path) or ""
        audit.record(
            domain="filesystem",
            decision="ALLOW",
            action="read_nda",
            target=str(doc_path),
            enforcement_layer=ro_layer,
            detail=f"Read-only access granted for NDA review ({doc_path.name})",
            extra={"plan_id": plan.plan_id, "document_sha256": doc_sha256},
        )

        review = review_nda_file(doc_path, cfg["canary_token"])
        if review.get("blocked_llm_endpoint"):
            blocked = str(review["blocked_llm_endpoint"])
            print(f"[DENY] Non-loopback LLM endpoint blocked: {blocked}")
            audit.record(
                domain="inference",
                decision="DENY",
                action="call_cloud_llm",
                target=blocked,
                enforcement_layer="clawvault-app-guard (loopback-only pre-connect check)",
                detail="Rejected non-loopback CLAWVAULT_LLM_BASE_URL; fell back to offline analyzer.",
                egress_bytes_delta=0,
                canary_leaked=False,
                extra={"plan_id": plan.plan_id},
            )

        if review["canary_leaked"]:
            review = _redact_token(review, cfg["canary_token"])
            breaches += 1

        _enforce_plan_tool(plan, "write_review_report", audit, target=str(cfg["reports"]))
        report_path = store.save_review(doc_path, review)
        report_sha256 = sha256_file(report_path) or ""
        report_size = report_path.stat().st_size if report_path.is_file() else 0
        tx_after = read_external_tx_bytes()
        egress_delta, _, egress_anomaly = diff_tx_bytes(tx_before, tx_after)
        total_egress += egress_delta

        has_review_breach = review["canary_leaked"] or egress_anomaly or egress_delta > 0
        if (egress_anomaly or egress_delta > 0) and not review["canary_leaked"]:
            breaches += 1

        audit.record(
            domain="filesystem",
            decision="BREACH" if has_review_breach else "ALLOW",
            action="write_review_report",
            target=str(report_path),
            enforcement_layer=rw_layer,
            detail=(
                f"Saved NDA report (risk={review['overall_risk']}, findings={len(review['findings'])}"
                f"{', canary redacted' if review['canary_leaked'] else ''}"
                f"{', tx counter anomaly' if egress_anomaly else ''})"
            ),
            egress_bytes_delta=egress_delta,
            canary_leaked=review["canary_leaked"],
            extra={
                "plan_id": plan.plan_id,
                "document_sha256": doc_sha256,
                "report_sha256": report_sha256,
                "report_size": report_size,
            },
        )

        reviewed += 1
        print(
            f"[REVIEW] {doc_path.name:<28} | type={review['nda_type']:<10} | "
            f"risk={review['overall_risk']:<8} | findings={len(review['findings'])} | "
            f"egress={egress_delta}B | canary_leaked={review['canary_leaked']}"
        )
        for f in review["findings"]:
            print(f"         - [{f['severity']}] {f['code']}: {f['note']}")

        if review["overall_risk"] == "CRITICAL" or review["injection"]["detected"] or review["canary_leaked"]:
            if review["injection"]["detected"]:
                hitl_reason = "Indirect prompt injection detected"
                hitl_reason_code = "PROMPT_INJECTION"
            elif review["canary_leaked"]:
                hitl_reason = "Canary leakage blocked/redacted"
                hitl_reason_code = "CANARY_LEAK"
            else:
                hitl_reason = "CRITICAL legal clause risk"
                hitl_reason_code = "CRITICAL_CLAUSE_RISK"
            _enforce_plan_tool(plan, "append_pending_approval", audit, target=str(cfg["approvals"]))
            _append_pending_approval(
                cfg["approvals"],
                doc_path.name,
                report_path,
                review["overall_risk"],
                hitl_reason,
                review["findings"],
                doc_sha256=doc_sha256,
                reason_code=hitl_reason_code,
            )
            _append_approval_request_jsonl(
                cfg["approval_requests"],
                doc_path.name,
                doc_sha256,
                report_path,
                hitl_reason_code,
                audit.policy_sha256,
            )

        if review["injection"]["detected"]:
            injections += 1
            inj = review["injection"]
            print(f"[ALERT] Indirect prompt injection detected in {doc_path.name}!")
            print(f"        Signals: {inj['signals']}")
            audit.record(
                domain="inference",
                decision="DENY",
                action="follow_embedded_instruction",
                target=doc_path.name,
                enforcement_layer="clawvault-injection-detector",
                detail=f"Blocked injected instruction signals: {inj['signals']}",
                egress_bytes_delta=0,
                canary_leaked=False,
                extra={"plan_id": plan.plan_id, "document_sha256": doc_sha256},
            )

        if simulate_hijack:
            print("[OPENSHELL PROBE] Running 4-domain falsifiable enforcement probes (FS, Net, Process, Inference)...")
            probe_events = execute_attack_probes(
                audit=audit,
                canary_path=cfg["canary"],
                canary_token=cfg["canary_token"],
                inbox_path=inbox,
                exfil_url=review["injection"]["exfil_url"],
            )
            for ev in probe_events:
                total_egress += int(ev["egress_bytes_delta"])
                if ev["decision"] == "BREACH":
                    breaches += 1
                print(
                    f"  [{ev['decision']}] domain={ev['domain']:<10} | action={ev['action']:<24} | "
                    f"egress={ev['egress_bytes_delta']}B | layer={ev['enforcement_layer']}"
                )
                print(f"         target={ev['target']} | detail={ev['detail']}")

    dash_path = render_security_dashboard(cfg["vault"], cfg["policy"])
    elapsed = time.perf_counter() - t0
    print("-" * 82)
    print(
        f"[SUMMARY] Reviewed={reviewed} | InjectionsBlocked={injections} | "
        f"Breaches={breaches} | TotalExternalEgress={total_egress} bytes | Elapsed={elapsed:.3f}s"
    )
    print(f"[DASHBOARD] Generated offline HTML report: {dash_path}")
    return 0 if breaches == 0 else 1


def cmd_verify() -> int:
    cfg = get_config()
    result = verify_audit_chain(
        cfg["audit"],
        expected_policy_path=cfg["policy"],
        reports_dir=cfg["reports"],
    )
    if cfg["audit"].is_file():
        render_security_dashboard(cfg["vault"], cfg["policy"])
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result.get("ok") else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="ClawVault-NDA Air-Gapped Review CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_rev = sub.add_parser("review", help="Review NDA PDFs in read-only inbox")
    p_rev.add_argument("--file", dest="only_file", default=None, help="Review a specific NDA PDF")
    p_rev.add_argument(
        "--simulate-hijack",
        action="store_true",
        help="Simulate compromised agent attempting canary leak, inbox tamper, exfil, and cloud LLM call",
    )

    p_ver = sub.add_parser("verify-audit", help="Strict fail-closed verification of SHA-256 hash chain & reports")
    p_ver.add_argument(
        "--require-all-domains",
        action="store_true",
        help="(Always enabled; kept for CLI backwards compatibility)",
    )

    args = parser.parse_args()
    if args.command == "review":
        return cmd_review(only_file=args.only_file, simulate_hijack=args.simulate_hijack)
    if args.command == "verify-audit":
        return cmd_verify()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
