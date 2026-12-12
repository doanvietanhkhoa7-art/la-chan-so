"""
Lớp quản lý cơ sở dữ liệu SQLite cho Cấp 1:
- Bảng `scans`: Lưu lịch sử & báo cáo chi tiết từng lượt quét
- Bảng `threat_entries`: Lưu URL & hostname đồng bộ từ OpenPhish, URLhaus và mẫu kiểm thử cục bộ
- Bảng `feed_meta`: Lưu metadata trạng thái đồng bộ của từng nguồn tình báo mối đe dọa
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core.config import settings


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    target = db_path or settings.resolved_db_path
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn


def init_db(db_path: Path | None = None) -> None:
    """Khởi tạo schema và các chỉ mục tra cứu nhanh."""
    with _connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                scanned_at TEXT NOT NULL,
                input_url TEXT NOT NULL,
                final_url TEXT NOT NULL,
                defanged_final_url TEXT NOT NULL,
                registered_domain TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                verdict_label TEXT NOT NULL,
                result_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_scans_scanned_at
                ON scans (scanned_at DESC);

            CREATE TABLE IF NOT EXISTS threat_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT NOT NULL,
                url TEXT NOT NULL,
                hostname TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'phishing',
                note TEXT DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_threat_url
                ON threat_entries (url);

            CREATE INDEX IF NOT EXISTS idx_threat_url_lower
                ON threat_entries (LOWER(url));

            CREATE INDEX IF NOT EXISTS idx_threat_hostname
                ON threat_entries (hostname);

            CREATE INDEX IF NOT EXISTS idx_threat_host_lower
                ON threat_entries (LOWER(hostname));

            CREATE INDEX IF NOT EXISTS idx_threat_source
                ON threat_entries (source);

            CREATE TABLE IF NOT EXISTS feed_meta (
                source TEXT PRIMARY KEY,
                entry_count INTEGER NOT NULL DEFAULT 0,
                last_synced_at TEXT,
                status TEXT NOT NULL DEFAULT 'never',
                detail TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS community_reports (
                report_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                normalized_url TEXT NOT NULL,
                defanged_url TEXT NOT NULL,
                registered_domain TEXT NOT NULL,
                category TEXT NOT NULL,
                reporter_alias TEXT NOT NULL,
                note TEXT DEFAULT '',
                verification_status TEXT NOT NULL,
                ai_risk_score INTEGER NOT NULL,
                verification_note_vi TEXT NOT NULL,
                targeted_brand TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_community_created
                ON community_reports (created_at DESC);

            CREATE TABLE IF NOT EXISTS simulator_scores (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                player_name TEXT NOT NULL,
                school_or_class TEXT NOT NULL,
                correct_count INTEGER NOT NULL,
                total_count INTEGER NOT NULL,
                score_pct INTEGER NOT NULL,
                badge_title TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS survey_responses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                participant_group TEXT NOT NULL,
                pre_test_score INTEGER NOT NULL,
                post_test_score INTEGER NOT NULL,
                sus_score REAL NOT NULL,
                xai_clarity_rating INTEGER NOT NULL,
                feedback_note TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS api_keys (
                key_id TEXT PRIMARY KEY,
                key_hash TEXT UNIQUE NOT NULL,
                key_prefix TEXT NOT NULL,
                owner_name TEXT NOT NULL,
                organization TEXT NOT NULL,
                created_at TEXT NOT NULL,
                requests_count INTEGER NOT NULL DEFAULT 0,
                is_active INTEGER NOT NULL DEFAULT 1
            );
            """
        )


def save_scan(result_dict: dict[str, Any], db_path: Path | None = None) -> None:
    """Lưu kết quả quét vào bảng `scans`."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO scans (
                scan_id, scanned_at, input_url, final_url, defanged_final_url,
                registered_domain, risk_score, verdict, verdict_label, result_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result_dict["scan_id"],
                result_dict["scanned_at"],
                result_dict["input_url"],
                result_dict["final_url"],
                result_dict["defanged_final_url"],
                result_dict["dns_info"]["registered_domain"],
                result_dict["risk_score"],
                result_dict["verdict"],
                result_dict["verdict_label"],
                json.dumps(result_dict, ensure_ascii=False),
            ),
        )


def get_scan_by_id(scan_id: str, db_path: Path | None = None) -> dict[str, Any] | None:
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT result_json FROM scans WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        if not row:
            return None
        return json.loads(row["result_json"])


def get_recent_scans(limit: int = 20, db_path: Path | None = None) -> list[dict[str, Any]]:
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT scan_id, scanned_at, defanged_final_url, registered_domain,
                   risk_score, verdict, verdict_label
            FROM scans
            ORDER BY scanned_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def replace_feed_entries(
    source: str,
    entries: list[tuple[str, str, str, str]],
    status: str = "ok",
    detail: str = "",
    db_path: Path | None = None,
) -> int:
    """
    Thay thế toàn bộ dữ liệu của 1 nguồn feed một cách nguyên tử (transaction).
    Mỗi phần tử trong `entries` là tuple: (url, hostname, category, note).
    """
    now_iso = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        conn.execute("DELETE FROM threat_entries WHERE source = ?", (source,))
        if entries:
            conn.executemany(
                """
                INSERT INTO threat_entries (source, url, hostname, category, note)
                VALUES (?, ?, ?, ?, ?)
                """,
                [(source, url, host, cat, note) for (url, host, cat, note) in entries],
            )
        conn.execute(
            """
            INSERT OR REPLACE INTO feed_meta (source, entry_count, last_synced_at, status, detail)
            VALUES (?, ?, ?, ?, ?)
            """,
            (source, len(entries), now_iso, status, detail),
        )
    return len(entries)


def update_feed_error(source: str, detail: str, db_path: Path | None = None) -> None:
    """Ghi nhận lỗi đồng bộ mà vẫn giữ lại dữ liệu cũ nếu có."""
    now_iso = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        existing = conn.execute(
            "SELECT entry_count FROM feed_meta WHERE source = ?", (source,)
        ).fetchone()
        count = int(existing["entry_count"]) if existing else 0
        conn.execute(
            """
            INSERT OR REPLACE INTO feed_meta (source, entry_count, last_synced_at, status, detail)
            VALUES (?, ?, ?, ?, ?)
            """,
            (source, count, now_iso, "error", detail),
        )


def query_threat_matches(
    urls: list[str], hostnames: list[str], db_path: Path | None = None
) -> list[dict[str, str]]:
    """Tra cứu khớp URL chính xác hoặc khớp hostname trong bảng `threat_entries`."""
    clean_urls = list({u.rstrip("/").lower() for u in urls if u})
    clean_urls_with_slash = list({u + "/" for u in clean_urls} | set(clean_urls))
    clean_hosts = list({h.lower() for h in hostnames if h})

    if not clean_urls_with_slash and not clean_hosts:
        return []

    matches: dict[tuple[str, str], dict[str, str]] = {}
    with _connect(db_path) as conn:
        if clean_urls_with_slash:
            placeholders = ",".join("?" for _ in clean_urls_with_slash)
            rows = conn.execute(
                f"""
                SELECT source, url, hostname, category, note
                FROM threat_entries
                WHERE LOWER(url) IN ({placeholders})
                LIMIT 20
                """,
                clean_urls_with_slash,
            ).fetchall()
            for r in rows:
                matches[(r["source"], "url")] = {
                    "source": r["source"],
                    "match_type": "exact_url",
                    "category": r["category"],
                    "note": r["note"] or f"Khớp trực tiếp URL trong nguồn {r['source']}.",
                }

        if clean_hosts:
            placeholders = ",".join("?" for _ in clean_hosts)
            rows = conn.execute(
                f"""
                SELECT source, url, hostname, category, note
                FROM threat_entries
                WHERE LOWER(hostname) IN ({placeholders})
                LIMIT 20
                """,
                clean_hosts,
            ).fetchall()
            for r in rows:
                key = (r["source"], "url")
                if key not in matches:
                    matches[(r["source"], "host")] = {
                        "source": r["source"],
                        "match_type": "hostname",
                        "category": r["category"],
                        "note": r["note"]
                        or f"Tên miền '{r['hostname']}' nằm trong danh sách cảnh báo của {r['source']}.",
                    }

    return list(matches.values())


def get_feed_summary(db_path: Path | None = None) -> tuple[int, list[dict[str, Any]]]:
    with _connect(db_path) as conn:
        total_row = conn.execute("SELECT COUNT(*) AS cnt FROM threat_entries").fetchone()
        total = int(total_row["cnt"]) if total_row else 0
        rows = conn.execute(
            "SELECT source, entry_count, last_synced_at, status, detail FROM feed_meta ORDER BY source"
        ).fetchall()
        return total, [dict(r) for r in rows]
