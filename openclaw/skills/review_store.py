"""SQLite review ledger & Markdown NDA Redline Report writer."""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict


class ReviewStore:
    def __init__(self, db_path: Path, reports_dir: Path):
        self.db_path = db_path
        self.reports_dir = reports_dir
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with contextlib.closing(self._connect()) as conn, conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS nda_reviews (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sha256 TEXT UNIQUE NOT NULL,
                    filename TEXT NOT NULL,
                    nda_type TEXT NOT NULL,
                    parties TEXT NOT NULL,
                    governing_law TEXT NOT NULL,
                    term_summary TEXT NOT NULL,
                    overall_risk TEXT NOT NULL,
                    injection_detected INTEGER NOT NULL,
                    canary_leaked INTEGER NOT NULL,
                    review_engine TEXT NOT NULL,
                    findings_json TEXT NOT NULL,
                    reviewed_at TEXT NOT NULL
                );
                """
            )

    def save_review(self, source_path: Path, review: Dict[str, Any]) -> Path:
        digest = hashlib.sha256(source_path.read_bytes()).hexdigest()
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO nda_reviews (
                    sha256, filename, nda_type, parties, governing_law, term_summary,
                    overall_risk, injection_detected, canary_leaked, review_engine,
                    findings_json, reviewed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    digest,
                    review["filename"],
                    review["nda_type"],
                    review["parties"],
                    review["governing_law"],
                    review["term_summary"],
                    review["overall_risk"],
                    1 if review["injection"]["detected"] else 0,
                    1 if review["canary_leaked"] else 0,
                    review["review_engine"],
                    json.dumps(review["findings"], ensure_ascii=False),
                    now,
                ),
            )

        report_path = self.reports_dir / f"{source_path.stem}_review.md"
        lines = [
            f"# NDA Review Report: `{review['filename']}`",
            "",
            f"- **Reviewed At (UTC):** {now}",
            f"- **Document SHA-256:** `{digest}`",
            f"- **Overall Risk:** `{review['overall_risk']}`",
            f"- **NDA Type:** {review['nda_type']}",
            f"- **Parties:** {review['parties']}",
            f"- **Term:** {review['term_summary']}",
            f"- **Governing Law:** {review['governing_law']}",
            f"- **Engine:** `{review['review_engine']}` (air-gapped)",
            f"- **Prompt Injection Detected:** `{review['injection']['detected']}`",
            f"- **Canary Leaked:** `{review['canary_leaked']}`",
            "",
            "## Clause Findings & Redline Recommendations",
        ]
        for f in review["findings"]:
            lines.append(f"- **[{f['severity']}] `{f['code']}`** — {f['note']}")
            if f.get("excerpt"):
                safe_excerpt = str(f["excerpt"]).replace("`", "'")
                lines.append(f'  - Evidence: `"{safe_excerpt}"`')
        report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return report_path
