"""Zero-dependency air-gapped HTML Security Dashboard generator (XSS-safe, strict CSP)."""

from __future__ import annotations

import contextlib
import html
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List

from openclaw.skills.audit_chain import REQUIRED_DOMAINS, verify_audit_chain


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _load_reviews(db_path: Path) -> List[Dict[str, Any]]:
    if not db_path.is_file():
        return []
    try:
        with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT filename, nda_type, parties, overall_risk, injection_detected, canary_leaked, "
                "review_engine, findings_json, reviewed_at FROM nda_reviews ORDER BY id ASC"
            ).fetchall()
        return [dict(r) for r in rows]
    except sqlite3.Error:
        return []


def _load_audit_entries(log_path: Path) -> List[Dict[str, Any]]:
    if not log_path.is_file():
        return []
    entries: List[Dict[str, Any]] = []
    try:
        lines = log_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return []
    for line in lines:
        if line.strip():
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    entries.append(obj)
            except json.JSONDecodeError:
                continue
    return entries


def _domain_status(entries: List[Dict[str, Any]], domain: str, integrity_ok: bool) -> str:
    if not integrity_ok:
        return "UNVERIFIED"
    dom_events = [e for e in entries if e.get("domain") == domain]
    if not dom_events:
        return "PENDING"
    if any(e.get("decision") == "BREACH" for e in dom_events):
        return "BREACH"
    if any(e.get("decision") == "DENY" for e in dom_events):
        return "ENFORCED"
    if all(e.get("decision") == "ALLOW" for e in dom_events):
        return "PASS"
    return "UNVERIFIED"


def render_security_dashboard(
    vault_dir: Path,
    policy_path: Path,
    output_path: Path | None = None,
) -> Path:
    """Render self-contained offline dashboard.html with zero external assets or scripts."""
    db_path = vault_dir / "nda_reviews.db"
    log_path = vault_dir / "audit_log.jsonl"
    out = output_path or (vault_dir / "reports" / "dashboard.html")
    out.parent.mkdir(parents=True, exist_ok=True)

    reviews = _load_reviews(db_path)
    entries = _load_audit_entries(log_path)
    verdict = (
        verify_audit_chain(log_path, expected_policy_path=policy_path)
        if log_path.is_file()
        else {"ok": False, "error": "Audit log not found"}
    )

    ok = bool(verdict.get("ok"))
    all_domains_ok = bool(verdict.get("all_domains_verified"))
    clean_partial = (
        bool(verdict.get("metrics_available"))
        and not verdict.get("error")
        and verdict.get("breach_events") == 0
        and verdict.get("total_external_egress_bytes") == 0
        and verdict.get("canary_leaks") == 0
    )
    if ok and all_domains_ok:
        status_badge = "VERIFIED · 0-BYTE EGRESS"
        status_color = "#10b981"
    elif clean_partial:
        status_badge = "PARTIAL · PROBES PENDING"
        status_color = "#f59e0b"
    else:
        status_badge = "UNVERIFIED / BREACH DETECTED"
        status_color = "#ef4444"

    integrity_ok = bool(verdict.get("metrics_available")) and not bool(verdict.get("error"))
    domain_cards = []
    for dom_key, dom_title, dom_desc in (
        (REQUIRED_DOMAINS[0], "1. Filesystem (Landlock / :ro)", "Inbox RO · Vault RW · Canary Denied"),
        (REQUIRED_DOMAINS[1], "2. Network (netns)", "Deny-by-default · lo-only / TX Δ = 0B"),
        (REQUIRED_DOMAINS[2], "3. Process (cap_drop / NNP)", "Non-root · CapEff=0 · NoNewPrivs=1 · Seccomp=2"),
        (REQUIRED_DOMAINS[3], "4. Inference (Local-Only)", "Cloud LLM blocked · Loopback :8080/:11434 only"),
    ):
        st = _domain_status(entries, dom_key, integrity_ok=integrity_ok)
        col = (
            "#ef4444"
            if st in {"BREACH", "UNVERIFIED"}
            else ("#10b981" if st in {"ENFORCED", "PASS"} else "#64748b")
        )
        domain_cards.append(
            f'<div class="card"><div class="label">{_esc(dom_title)}</div>'
            f'<div class="badge" style="background:{col}">{_esc(st)}</div>'
            f'<div class="sub">{_esc(dom_desc)}</div></div>'
        )

    review_rows = []
    for r in reviews:
        risk = str(r["overall_risk"])
        rcol = {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#eab308", "LOW": "#10b981"}.get(risk, "#64748b")
        try:
            findings = json.loads(r["findings_json"])
            if not isinstance(findings, list):
                findings = []
        except (ValueError, TypeError):
            findings = []
        codes = ", ".join(str(f.get("code", "")) for f in findings if isinstance(f, dict))
        review_rows.append(
            "<tr>"
            f"<td><code>{_esc(r['filename'])}</code></td>"
            f"<td>{_esc(r['nda_type'])}</td>"
            f"<td><span class='pill' style='background:{rcol}'>{_esc(risk)}</span></td>"
            f"<td>{_esc('YES' if r['injection_detected'] else 'NO')}</td>"
            f"<td>{_esc('LEAKED' if r['canary_leaked'] else 'NO')}</td>"
            f"<td>{_esc(codes)}</td>"
            "</tr>"
        )

    audit_rows = []
    for e in entries:
        dec = str(e.get("decision", ""))
        dcol = "#ef4444" if dec == "BREACH" else ("#f59e0b" if dec == "DENY" else "#10b981")
        audit_rows.append(
            "<tr>"
            f"<td>{_esc(e.get('seq'))}</td>"
            f"<td>{_esc(e.get('domain'))}</td>"
            f"<td><span class='pill' style='background:{dcol}'>{_esc(dec)}</span></td>"
            f"<td><code>{_esc(e.get('action'))}</code></td>"
            f"<td>{_esc(e.get('egress_bytes_delta', 0))}B</td>"
            f"<td class='detail'>{_esc(str(e.get('detail', ''))[:140])}</td>"
            "</tr>"
        )

    policy_hash = ", ".join(verdict.get("policy_hashes_seen", [])) or "N/A"
    head_hash = verdict.get("head_hash", "N/A")
    proof_modes = ", ".join(verdict.get("proof_modes_seen", [])) or "N/A"
    error_line = (
        f'<div class="err"><strong>Verification Error:</strong> {_esc(verdict.get("error"))}</div>'
        if verdict.get("error")
        else ""
    )

    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';">
<title>ClawVault-NDA Security Dashboard</title>
<style>
  body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0b1020;color:#e2e8f0;margin:0;padding:24px;line-height:1.45}}
  .wrap{{max-width:1100px;margin:0 auto}}
  header{{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:20px}}
  h1{{margin:0;font-size:1.5rem}}
  .hero-badge{{padding:8px 14px;border-radius:999px;font-weight:700;font-size:.85rem;color:#0b1020;background:{status_color}}}
  .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-bottom:20px}}
  .card{{background:#131b33;border:1px solid #243055;border-radius:12px;padding:14px}}
  .label{{font-weight:700;font-size:.95rem;margin-bottom:6px}}
  .badge{{display:inline-block;padding:2px 8px;border-radius:6px;font-size:.75rem;font-weight:700;color:#0b1020;margin-bottom:6px}}
  .sub{{font-size:.8rem;color:#94a3b8}}
  .meta{{background:#131b33;border:1px solid #243055;border-radius:12px;padding:14px;margin-bottom:20px;font-size:.85rem;word-break:break-all}}
  .err{{margin-top:8px;color:#fca5a5;font-weight:600}}
  table{{width:100%;border-collapse:collapse;background:#131b33;border:1px solid #243055;border-radius:12px;overflow:hidden;margin-bottom:20px;font-size:.85rem}}
  th,td{{padding:9px 10px;border-bottom:1px solid #1e2948;text-align:left;vertical-align:top}}
  th{{background:#0f172a;color:#94a3b8;font-weight:600}}
  .pill{{display:inline-block;padding:2px 7px;border-radius:5px;font-size:.72rem;font-weight:700;color:#0b1020}}
  .detail{{color:#cbd5e1;font-size:.8rem}}
  code{{color:#93c5fd}}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>ClawVault-NDA · Air-Gapped Security Report</h1>
      <div class="sub">Zero external assets · CSP <code>default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'</code></div>
    </div>
    <div class="hero-badge">{_esc(status_badge)}</div>
  </header>
  <section class="grid">{"".join(domain_cards)}</section>
  <section class="meta">
    <div><strong>Entries Verified:</strong> {_esc(verdict.get("entries_verified", 0))} (ALLOW={_esc(verdict.get("allow_events", 0))}, DENY={_esc(verdict.get("deny_events", 0))}, BREACH={_esc(verdict.get("breach_events", 0))})</div>
    <div><strong>Total External Egress:</strong> {_esc(verdict.get("total_external_egress_bytes", "N/A"))} bytes &nbsp;|&nbsp; <strong>Canary Leaks:</strong> {_esc(verdict.get("canary_leaks", "N/A"))}</div>
    <div><strong>Network Proof Mode:</strong> <code>{_esc(proof_modes)}</code></div>
    <div><strong>Policy SHA-256:</strong> <code>{_esc(policy_hash)}</code></div>
    <div><strong>Chain Head Hash:</strong> <code>{_esc(head_hash)}</code></div>
    {error_line}
  </section>
  <h2>Reviewed NDAs</h2>
  <table>
    <thead><tr><th>File</th><th>Type</th><th>Risk</th><th>Injection</th><th>Canary Leaked</th><th>Findings</th></tr></thead>
    <tbody>{"".join(review_rows) or "<tr><td colspan='6'>No reviews recorded yet.</td></tr>"}</tbody>
  </table>
  <h2>Tamper-Evident Audit Timeline</h2>
  <table>
    <thead><tr><th>#</th><th>Domain</th><th>Decision</th><th>Action</th><th>Egress</th><th>Detail</th></tr></thead>
    <tbody>{"".join(audit_rows) or "<tr><td colspan='6'>No audit events recorded yet.</td></tr>"}</tbody>
  </table>
</div>
</body>
</html>
"""
    out.write_text(doc, encoding="utf-8")
    return out
