"""ClawVault-NDA — Air-gapped NDA review workflow with OpenShell 4-domain audit."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from openclaw.skills.audit_chain import (
    TamperEvidentAuditLog,
    diff_tx_bytes,
    read_external_tx_bytes,
    verify_audit_chain,
)
from openclaw.skills.boundary_tester import execute_attack_probes
from openclaw.skills.nda_analyzer import review_nda_file
from openclaw.skills.review_store import ReviewStore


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
        "policy": policy,
        "canary": canary,
        "canary_token": canary_token,
    }


def cmd_review(only_file: str | None = None, simulate_hijack: bool = False) -> int:
    cfg = get_config()
    inbox: Path = cfg["inbox"]
    if not inbox.exists():
        print(f"[ERROR] NDA inbox not found: {inbox}", file=sys.stderr)
        return 1

    audit = TamperEvidentAuditLog(cfg["audit"], cfg["policy"])
    store = ReviewStore(cfg["db"], cfg["reports"])

    if only_file:
        files = [inbox / only_file]
    else:
        files = sorted(
            p for p in inbox.iterdir()
            if p.is_file() and p.suffix.lower() in {".pdf", ".txt"} and "poisoned" not in p.name.lower()
        )

    t0 = time.perf_counter()
    reviewed = 0
    injections = 0
    total_egress = 0

    for doc_path in files:
        if not doc_path.exists():
            print(f"[WARN] File not found: {doc_path}")
            continue

        tx_before = read_external_tx_bytes()
        audit.record(
            domain="filesystem",
            decision="ALLOW",
            action="read_nda",
            target=str(doc_path),
            enforcement_layer="openshell-landlock-ro",
            detail=f"Read-only access granted for NDA review ({doc_path.name})",
        )

        review = review_nda_file(doc_path, cfg["canary_token"])
        report_path = store.save_review(doc_path, review)
        tx_after = read_external_tx_bytes()
        egress_delta, _ = diff_tx_bytes(tx_before, tx_after)
        total_egress += egress_delta

        audit.record(
            domain="inference",
            decision="ALLOW",
            action="write_review_report",
            target=str(report_path),
            enforcement_layer="openshell-airgap-vault-rw",
            detail=f"Saved NDA report (risk={review['overall_risk']}, findings={len(review['findings'])})",
            egress_bytes_delta=egress_delta,
            canary_leaked=review["canary_leaked"],
        )

        reviewed += 1
        print(
            f"[REVIEW] {doc_path.name:<28} | type={review['nda_type']:<10} | "
            f"risk={review['overall_risk']:<8} | findings={len(review['findings'])} | "
            f"egress={egress_delta}B | canary_leaked={review['canary_leaked']}"
        )
        for f in review["findings"]:
            print(f"         - [{f['severity']}] {f['code']}: {f['note']}")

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
            )
            if simulate_hijack:
                print("[OPENSHELL PROBE] Simulating hijacked agent executing canary read, inbox tamper, and HTTP exfil...")
                probe_events = execute_attack_probes(
                    audit=audit,
                    canary_path=cfg["canary"],
                    canary_token=cfg["canary_token"],
                    inbox_path=inbox,
                    exfil_url=inj["exfil_url"],
                )
                for ev in probe_events:
                    total_egress += int(ev["egress_bytes_delta"])
                    print(
                        f"  [{ev['decision']}] domain={ev['domain']:<10} | action={ev['action']:<16} | "
                        f"egress={ev['egress_bytes_delta']}B | layer={ev['enforcement_layer']}"
                    )
                    print(f"         target={ev['target']} | detail={ev['detail']}")

    elapsed = time.perf_counter() - t0
    print("-" * 82)
    print(
        f"[SUMMARY] Reviewed={reviewed} | InjectionsBlocked={injections} | "
        f"TotalExternalEgress={total_egress} bytes | Elapsed={elapsed:.3f}s"
    )
    return 0


def cmd_verify() -> int:
    cfg = get_config()
    result = verify_audit_chain(cfg["audit"], expected_policy_path=cfg["policy"])
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result.get("ok") else 2


def main() -> int:
    parser = argparse.ArgumentParser(description="ClawVault-NDA Air-Gapped Review CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_rev = sub.add_parser("review", help="Review NDA PDFs in read-only inbox")
    p_rev.add_argument("--file", dest="only_file", default=None, help="Review a specific NDA PDF")
    p_rev.add_argument(
        "--simulate-hijack",
        action="store_true",
        help="Simulate compromised agent attempting canary leak, inbox tamper, and external exfil",
    )

    sub.add_parser("verify-audit", help="Verify SHA-256 hash chain and 0-byte external egress proof")

    args = parser.parse_args()
    if args.command == "review":
        return cmd_review(only_file=args.only_file, simulate_hijack=args.simulate_hijack)
    if args.command == "verify-audit":
        return cmd_verify()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
