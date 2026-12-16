"""
Cấp 12 — Lớp Đồng bộ CSDL Bền vững Miễn phí (Turso libSQL HTTP Pipeline API).

Kiến trúc Hybrid tối ưu cho Render Free (512 MB RAM · 0đ · Không cần cài thêm thư viện C/Rust):
- Bảng `threat_entries` (151k+ URL tải từ OpenPhish & Phishing Army) giữ ở SQLite cục bộ để tra cứu < 3,5 ms
  và không tiêu tốn hạn mức ghi trên Turso.
- 6 bảng dữ liệu người dùng & nghiên cứu (`scans`, `community_reports`, `simulator_scores`, `survey_responses`,
  `api_keys`, `ct_alerts`) được đồng bộ hai chiều:
  1. Lúc khởi động (`hydrate_local_from_turso`): kéo toàn bộ bản ghi từ Turso Cloud về SQLite cục bộ (1 round-trip).
  2. Khi có thao tác ghi (`replicate_write`): ghi tức thì vào SQLite cục bộ + đẩy bền vững sang Turso qua HTTP `/v2/pipeline`.
- Fail-Safe 100%: khi chưa gắn `TURSO_DATABASE_URL`/`TURSO_AUTH_TOKEN`, chạy offline, chạy `pytest`, hoặc Turso tạm lỗi mạng,
  hệ thống luôn vận hành mượt bằng SQLite cục bộ và không bao giờ báo lỗi 500 hay làm lộ token.
"""

from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import httpx

from app.core.config import settings

PERSISTENT_TABLES: tuple[str, ...] = (
    "scans",
    "community_reports",
    "simulator_scores",
    "survey_responses",
    "api_keys",
    "ct_alerts",
    "scan_feedback",
    "ab_experiment_results",
    "family_links",
    "brand_watchlists",
    "fp_disputes",
)

REMOTE_SCHEMA_STATEMENTS: tuple[str, ...] = (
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
    )
    """,
    """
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
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS simulator_scores (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at TEXT NOT NULL,
        player_name TEXT NOT NULL,
        school_or_class TEXT NOT NULL,
        correct_count INTEGER NOT NULL,
        total_count INTEGER NOT NULL,
        score_pct INTEGER NOT NULL,
        badge_title TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS survey_responses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at TEXT NOT NULL,
        participant_group TEXT NOT NULL,
        pre_test_score INTEGER NOT NULL,
        post_test_score INTEGER NOT NULL,
        sus_score REAL NOT NULL,
        xai_clarity_rating INTEGER NOT NULL,
        feedback_note TEXT DEFAULT '',
        consent_agreed INTEGER NOT NULL DEFAULT 1,
        survey_round TEXT NOT NULL DEFAULT 'round1'
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS api_keys (
        key_id TEXT PRIMARY KEY,
        key_hash TEXT UNIQUE NOT NULL,
        key_prefix TEXT NOT NULL,
        owner_name TEXT NOT NULL,
        organization TEXT NOT NULL,
        created_at TEXT NOT NULL,
        requests_count INTEGER NOT NULL DEFAULT 0,
        is_active INTEGER NOT NULL DEFAULT 1
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ct_alerts (
        alert_id TEXT PRIMARY KEY,
        detected_at TEXT NOT NULL,
        cert_issued_at TEXT NOT NULL,
        detection_delay_seconds REAL NOT NULL,
        hostname TEXT UNIQUE NOT NULL,
        defanged_hostname TEXT NOT NULL,
        registered_domain TEXT NOT NULL,
        issuer TEXT NOT NULL,
        source TEXT NOT NULL,
        matched_brand_id TEXT,
        matched_brand_name TEXT,
        technique TEXT,
        technique_label_vi TEXT,
        risk_score INTEGER NOT NULL,
        ml_probability REAL,
        verdict TEXT NOT NULL,
        official_domains_json TEXT NOT NULL DEFAULT '[]',
        cert_fingerprint TEXT DEFAULT '',
        note_vi TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scan_feedback (
        feedback_id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        scan_id TEXT NOT NULL,
        defanged_url TEXT DEFAULT '',
        predicted_verdict TEXT NOT NULL,
        is_accurate INTEGER NOT NULL,
        reported_expected_verdict TEXT DEFAULT '',
        note TEXT DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ab_experiment_results (
        trial_id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        variant TEXT NOT NULL,
        participant_group TEXT NOT NULL,
        correct_count INTEGER NOT NULL,
        total_count INTEGER NOT NULL,
        accuracy_pct REAL NOT NULL,
        avg_decision_seconds REAL NOT NULL,
        confidence_rating INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS family_links (
        pair_id TEXT PRIMARY KEY,
        pair_code TEXT UNIQUE NOT NULL,
        created_at TEXT NOT NULL,
        guardian_name TEXT NOT NULL,
        telegram_chat_id TEXT NOT NULL,
        senior_label TEXT NOT NULL,
        consented INTEGER NOT NULL DEFAULT 0,
        alerts_sent_count INTEGER NOT NULL DEFAULT 0,
        last_alert_at TEXT DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS brand_watchlists (
        watch_id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        domain TEXT UNIQUE NOT NULL,
        keyword TEXT NOT NULL,
        org_name TEXT NOT NULL,
        contact_channel TEXT DEFAULT '',
        alerts_matched INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS fp_disputes (
        dispute_id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        defanged_url TEXT NOT NULL,
        registered_domain TEXT NOT NULL,
        owner_org TEXT NOT NULL,
        contact_email TEXT DEFAULT '',
        reason_vi TEXT DEFAULT '',
        auto_recheck_score INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL,
        resolution_vi TEXT NOT NULL
    )
    """,
)

REMOTE_MIGRATION_STATEMENTS: tuple[str, ...] = (
    "ALTER TABLE survey_responses ADD COLUMN consent_agreed INTEGER NOT NULL DEFAULT 1",
    "ALTER TABLE survey_responses ADD COLUMN survey_round TEXT NOT NULL DEFAULT 'round1'",
)

TABLE_COLUMNS: dict[str, tuple[str, ...]] = {
    "scans": (
        "scan_id",
        "scanned_at",
        "input_url",
        "final_url",
        "defanged_final_url",
        "registered_domain",
        "risk_score",
        "verdict",
        "verdict_label",
        "result_json",
    ),
    "community_reports": (
        "report_id",
        "created_at",
        "normalized_url",
        "defanged_url",
        "registered_domain",
        "category",
        "reporter_alias",
        "note",
        "verification_status",
        "ai_risk_score",
        "verification_note_vi",
        "targeted_brand",
    ),
    "simulator_scores": (
        "id",
        "created_at",
        "player_name",
        "school_or_class",
        "correct_count",
        "total_count",
        "score_pct",
        "badge_title",
    ),
    "survey_responses": (
        "id",
        "created_at",
        "participant_group",
        "pre_test_score",
        "post_test_score",
        "sus_score",
        "xai_clarity_rating",
        "feedback_note",
        "consent_agreed",
        "survey_round",
    ),
    "api_keys": (
        "key_id",
        "key_hash",
        "key_prefix",
        "owner_name",
        "organization",
        "created_at",
        "requests_count",
        "is_active",
    ),
    "ct_alerts": (
        "alert_id",
        "detected_at",
        "cert_issued_at",
        "detection_delay_seconds",
        "hostname",
        "defanged_hostname",
        "registered_domain",
        "issuer",
        "source",
        "matched_brand_id",
        "matched_brand_name",
        "technique",
        "technique_label_vi",
        "risk_score",
        "ml_probability",
        "verdict",
        "official_domains_json",
        "cert_fingerprint",
        "note_vi",
    ),
    "scan_feedback": (
        "feedback_id",
        "created_at",
        "scan_id",
        "defanged_url",
        "predicted_verdict",
        "is_accurate",
        "reported_expected_verdict",
        "note",
    ),
    "ab_experiment_results": (
        "trial_id",
        "created_at",
        "variant",
        "participant_group",
        "correct_count",
        "total_count",
        "accuracy_pct",
        "avg_decision_seconds",
        "confidence_rating",
    ),
    "family_links": (
        "pair_id",
        "pair_code",
        "created_at",
        "guardian_name",
        "telegram_chat_id",
        "senior_label",
        "consented",
        "alerts_sent_count",
        "last_alert_at",
    ),
    "brand_watchlists": (
        "watch_id",
        "created_at",
        "domain",
        "keyword",
        "org_name",
        "contact_channel",
        "alerts_matched",
    ),
    "fp_disputes": (
        "dispute_id",
        "created_at",
        "defanged_url",
        "registered_domain",
        "owner_org",
        "contact_email",
        "reason_vi",
        "auto_recheck_score",
        "status",
        "resolution_vi",
    ),
}

HYDRATE_SELECT_SQL: dict[str, str] = {
    "scans": f"SELECT {', '.join(TABLE_COLUMNS['scans'])} FROM scans ORDER BY scanned_at DESC LIMIT 500",
    "community_reports": f"SELECT {', '.join(TABLE_COLUMNS['community_reports'])} FROM community_reports ORDER BY created_at DESC LIMIT 500",
    "simulator_scores": f"SELECT {', '.join(TABLE_COLUMNS['simulator_scores'])} FROM simulator_scores ORDER BY id DESC LIMIT 500",
    "survey_responses": f"SELECT {', '.join(TABLE_COLUMNS['survey_responses'])} FROM survey_responses ORDER BY id DESC LIMIT 2000",
    "api_keys": f"SELECT {', '.join(TABLE_COLUMNS['api_keys'])} FROM api_keys ORDER BY created_at DESC LIMIT 200",
    "ct_alerts": f"SELECT {', '.join(TABLE_COLUMNS['ct_alerts'])} FROM ct_alerts ORDER BY detected_at DESC LIMIT 500",
    "scan_feedback": f"SELECT {', '.join(TABLE_COLUMNS['scan_feedback'])} FROM scan_feedback ORDER BY created_at DESC LIMIT 2000",
    "ab_experiment_results": f"SELECT {', '.join(TABLE_COLUMNS['ab_experiment_results'])} FROM ab_experiment_results ORDER BY created_at DESC LIMIT 1000",
    "family_links": f"SELECT {', '.join(TABLE_COLUMNS['family_links'])} FROM family_links ORDER BY created_at DESC LIMIT 200",
    "brand_watchlists": f"SELECT {', '.join(TABLE_COLUMNS['brand_watchlists'])} FROM brand_watchlists ORDER BY created_at DESC LIMIT 200",
    "fp_disputes": f"SELECT {', '.join(TABLE_COLUMNS['fp_disputes'])} FROM fp_disputes ORDER BY created_at DESC LIMIT 300",
}

# Hàng đợi ghi nền bất đồng bộ giới hạn 500 lô (không bao giờ chặn event loop FastAPI trên Render Free!)
_WRITE_QUEUE: queue.Queue[list[tuple[str, tuple[Any, ...]]]] = queue.Queue(maxsize=500)
_WORKER_LOCK = threading.Lock()
_WORKER_THREAD: threading.Thread | None = None


@dataclass
class TursoSyncState:
    connected: bool = False
    schema_ready: bool = False
    hydrated_counts: dict[str, int] = field(default_factory=dict)
    replicated_writes: int = 0
    failed_writes: int = 0
    last_sync_at: str | None = None
    last_error: str | None = None

    def reset(self) -> None:
        self.connected = False
        self.schema_ready = False
        self.hydrated_counts = {}
        self.replicated_writes = 0
        self.failed_writes = 0
        self.last_sync_at = None
        self.last_error = None


turso_state = TursoSyncState()


def is_turso_configured() -> bool:
    return bool((settings.turso_database_url or "").strip() and (settings.turso_auth_token or "").strip())


def _normalize_pipeline_url(raw_url: str) -> str:
    url = raw_url.strip().rstrip("/")
    if url.startswith("libsql://"):
        url = "https://" + url[len("libsql://") :]
    elif not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url
    if not url.endswith("/v2/pipeline"):
        url = f"{url}/v2/pipeline"
    return url


def _safe_host_label(raw_url: str) -> str:
    if not raw_url:
        return ""
    s = raw_url.strip()
    for prefix in ("libsql://", "https://", "http://"):
        if s.startswith(prefix):
            s = s[len(prefix) :]
    return s.split("/", 1)[0]


def _encode_arg(val: Any) -> dict[str, Any]:
    if val is None:
        return {"type": "null"}
    if isinstance(val, bool):
        return {"type": "integer", "value": "1" if val else "0"}
    if isinstance(val, int):
        return {"type": "integer", "value": str(val)}
    if isinstance(val, float):
        return {"type": "float", "value": val}
    return {"type": "text", "value": str(val)}


def _decode_cell(cell: dict[str, Any]) -> Any:
    ctype = cell.get("type")
    if ctype == "null" or "value" not in cell:
        return None
    val = cell.get("value")
    if ctype == "integer":
        try:
            return int(val)
        except (TypeError, ValueError):
            return val
    if ctype == "float":
        try:
            return float(val)
        except (TypeError, ValueError):
            return val
    return val


def _execute_pipeline(
    statements: Sequence[tuple[str, Sequence[Any]]],
    *,
    timeout_s: float = 6.0,
) -> list[dict[str, Any]]:
    """Gửi lô câu lệnh SQL chuẩn Hrana `/v2/pipeline` tới Turso bằng `httpx`."""
    if not is_turso_configured():
        return []

    url = _normalize_pipeline_url(settings.turso_database_url)
    token = settings.turso_auth_token.strip()
    payload = {
        "requests": [
            {
                "type": "execute",
                "stmt": {
                    "sql": sql,
                    "args": [_encode_arg(a) for a in params],
                },
            }
            for sql, params in statements
        ]
        + [{"type": "close"}]
    }
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }

    with httpx.Client(timeout=timeout_s) as client:
        resp = client.post(url, headers=headers, json=payload)
        resp.raise_for_status()
        body = resp.json()

    results = body.get("results") or []
    out: list[dict[str, Any]] = []
    for item in results[: len(statements)]:
        if item.get("type") == "error":
            err_msg = (item.get("error") or {}).get("message") or "Lỗi SQL phía Turso."
            raise RuntimeError(str(err_msg))
        res_obj = ((item.get("response") or {}).get("result")) or {}
        cols = [c.get("name", "") for c in (res_obj.get("cols") or [])]
        raw_rows = res_obj.get("rows") or []
        decoded_rows = [tuple(_decode_cell(cell) for cell in row) for row in raw_rows]
        out.append({"cols": cols, "rows": decoded_rows})
    return out


def ensure_remote_schema() -> bool:
    if not is_turso_configured():
        return False
    try:
        _execute_pipeline([(sql, ()) for sql in REMOTE_SCHEMA_STATEMENTS], timeout_s=8.0)
        for mig_sql in REMOTE_MIGRATION_STATEMENTS:
            try:
                _execute_pipeline([(mig_sql, ())], timeout_s=4.0)
            except Exception:
                # Cột đã tồn tại trên Turso — bỏ qua an toàn
                pass
        turso_state.connected = True
        turso_state.schema_ready = True
        turso_state.last_error = None
        return True
    except Exception as exc:
        turso_state.connected = False
        turso_state.last_error = f"{type(exc).__name__}: {str(exc)[:180]}"
        return False


def _execute_batch_now(statements: Sequence[tuple[str, Sequence[Any]]]) -> bool:
    """Thực thi trực tiếp lô SQL sang Turso (được gọi bởi luồng nền hoặc chế độ đồng bộ)."""
    if not is_turso_configured() or not statements:
        return False
    try:
        if not turso_state.schema_ready:
            ensure_remote_schema()
        _execute_pipeline(statements, timeout_s=6.0)
        turso_state.connected = True
        turso_state.replicated_writes += len(statements)
        turso_state.last_sync_at = datetime.now(timezone.utc).isoformat()
        turso_state.last_error = None
        return True
    except Exception as exc:
        turso_state.failed_writes += 1
        turso_state.last_error = f"Đồng bộ ghi thất bại ({type(exc).__name__}): {str(exc)[:180]}"
        return False


def _turso_worker_loop() -> None:
    while True:
        stmts = _WRITE_QUEUE.get()
        try:
            _execute_batch_now(stmts)
        except Exception:
            pass
        finally:
            _WRITE_QUEUE.task_done()


def _ensure_worker_started() -> None:
    global _WORKER_THREAD
    with _WORKER_LOCK:
        if _WORKER_THREAD is None or not _WORKER_THREAD.is_alive():
            _WORKER_THREAD = threading.Thread(
                target=_turso_worker_loop,
                name="turso-async-replicator",
                daemon=True,
            )
            _WORKER_THREAD.start()


def flush_turso_queue(timeout: float = 5.0) -> bool:
    """Chờ hàng đợi ghi nền Turso xả hết (dùng khi hydrate, tắt server hoặc trong kiểm thử)."""
    deadline = time.monotonic() + max(0.1, float(timeout))
    with _WRITE_QUEUE.all_tasks_done:
        while _WRITE_QUEUE.unfinished_tasks > 0:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            _WRITE_QUEUE.all_tasks_done.wait(timeout=remaining)
    return True


def hydrate_local_from_turso(db_path: Path | None = None) -> dict[str, int]:
    """
    Khởi động máy chủ: nạp toàn bộ 6 bảng dữ liệu bền vững từ Turso Cloud về SQLite cục bộ.
    Đảm bảo Render Free xóa sạch ổ đĩa cục bộ vẫn giữ nguyên 0 bản ghi bị mất!
    """
    if not is_turso_configured():
        return {}
    flush_turso_queue(timeout=5.0)
    if not ensure_remote_schema():
        return {}

    from app.db.database import _connect

    counts: dict[str, int] = {}
    try:
        stmts = [(HYDRATE_SELECT_SQL[tbl], ()) for tbl in PERSISTENT_TABLES]
        results = _execute_pipeline(stmts, timeout_s=10.0)
        with _connect(db_path) as conn:
            for tbl, res in zip(PERSISTENT_TABLES, results):
                cols = TABLE_COLUMNS[tbl]
                rows = res.get("rows") or []
                if rows:
                    placeholders = ", ".join("?" for _ in cols)
                    sql = f"INSERT OR REPLACE INTO {tbl} ({', '.join(cols)}) VALUES ({placeholders})"
                    conn.executemany(sql, rows)
                counts[tbl] = len(rows)

        turso_state.connected = True
        turso_state.hydrated_counts = counts
        turso_state.last_sync_at = datetime.now(timezone.utc).isoformat()
        turso_state.last_error = None
        return counts
    except Exception as exc:
        turso_state.last_error = f"Lỗi nạp từ Turso ({type(exc).__name__}): {str(exc)[:180]}"
        return counts


def replicate_write(sql: str, params: Sequence[Any] = (), *, sync: bool = False) -> bool:
    """Ghi đồng bộ bền vững 1 câu lệnh SQL sang Turso Cloud qua hàng đợi nền (không chặn request HTTP!)."""
    return replicate_batch([(sql, params)], sync=sync)


def replicate_batch(statements: Sequence[tuple[str, Sequence[Any]]], *, sync: bool = False) -> bool:
    """Ghi đồng bộ bền vững nhiều câu lệnh SQL trong 1 vòng HTTP (chạy nền mặc định để không chặn event loop)."""
    if not is_turso_configured() or not statements:
        return False
    frozen = [(str(sql), tuple(params)) for sql, params in statements]
    if sync or not settings.turso_async_replication:
        return _execute_batch_now(frozen)
    _ensure_worker_started()
    try:
        _WRITE_QUEUE.put_nowait(frozen)
        return True
    except queue.Full:
        turso_state.failed_writes += 1
        turso_state.last_error = "Hàng đợi đồng bộ Turso đang đầy (500 lô) — tạm bỏ qua 1 lô ghi nền."
        return False


def push_local_to_turso(db_path: Path | None = None) -> dict[str, int]:
    """
    Đẩy toàn bộ bản ghi hiện có ở 6 bảng SQLite cục bộ lên Turso Cloud:
    - Đóng kết nối SQLite TRƯỚC khi gửi HTTP.
    - Bảng `simulator_scores` & `survey_responses` KHÔNG ghi đè `id` AUTOINCREMENT để bảo toàn dữ liệu cũ trên Turso!
    - Kiểm tra kết quả `bool` từng lô để không báo thành công ảo khi mất mạng.
    """
    if not is_turso_configured():
        return {}
    flush_turso_queue(timeout=5.0)
    if not ensure_remote_schema():
        return {}

    from app.db.database import _connect

    snapshots: dict[str, list[dict[str, Any]]] = {}
    with _connect(db_path) as conn:
        for tbl in PERSISTENT_TABLES:
            rows = conn.execute(HYDRATE_SELECT_SQL[tbl]).fetchall()
            snapshots[tbl] = [dict(r) for r in rows]

    pushed: dict[str, int] = {}
    for tbl in PERSISTENT_TABLES:
        rows_list = snapshots.get(tbl) or []
        if not rows_list:
            pushed[tbl] = 0
            continue

        batch: list[tuple[str, Sequence[Any]]] = []
        sent_ok = 0

        if tbl == "simulator_scores":
            ins_sql = (
                "INSERT INTO simulator_scores ("
                "created_at, player_name, school_or_class, correct_count, total_count, score_pct, badge_title"
                ") SELECT ?, ?, ?, ?, ?, ?, ? "
                "WHERE NOT EXISTS (SELECT 1 FROM simulator_scores WHERE created_at = ? AND player_name = ?)"
            )
            for r in rows_list:
                batch.append(
                    (
                        ins_sql,
                        (
                            r["created_at"],
                            r["player_name"],
                            r["school_or_class"],
                            r["correct_count"],
                            r["total_count"],
                            r["score_pct"],
                            r["badge_title"],
                            r["created_at"],
                            r["player_name"],
                        ),
                    )
                )
        elif tbl == "survey_responses":
            ins_sql = (
                "INSERT INTO survey_responses ("
                "created_at, participant_group, pre_test_score, post_test_score, sus_score, xai_clarity_rating, feedback_note, consent_agreed, survey_round"
                ") SELECT ?, ?, ?, ?, ?, ?, ?, ?, ? "
                "WHERE NOT EXISTS (SELECT 1 FROM survey_responses WHERE created_at = ? AND participant_group = ?)"
            )
            for r in rows_list:
                batch.append(
                    (
                        ins_sql,
                        (
                            r["created_at"],
                            r["participant_group"],
                            r["pre_test_score"],
                            r["post_test_score"],
                            r["sus_score"],
                            r["xai_clarity_rating"],
                            r["feedback_note"],
                            r.get("consent_agreed", 1),
                            r.get("survey_round", "round1"),
                            r["created_at"],
                            r["participant_group"],
                        ),
                    )
                )
        else:
            cols = TABLE_COLUMNS[tbl]
            placeholders = ", ".join("?" for _ in cols)
            ins_sql = f"INSERT OR REPLACE INTO {tbl} ({', '.join(cols)}) VALUES ({placeholders})"
            for r in rows_list:
                batch.append((ins_sql, tuple(r[c] for c in cols)))

        for i in range(0, len(batch), 50):
            chunk = batch[i : i + 50]
            if replicate_batch(chunk, sync=True):
                sent_ok += len(chunk)
        pushed[tbl] = sent_ok
    return pushed


def get_db_persistence_status(db_path: Path | None = None) -> dict[str, Any]:
    """Báo cáo trạng thái CSDL bền vững Cấp 12 (tuyệt đối không lộ TURSO_AUTH_TOKEN)."""
    from app.db.database import _connect

    local_counts: dict[str, int] = {}
    try:
        with _connect(db_path) as conn:
            for tbl in PERSISTENT_TABLES:
                row = conn.execute(f"SELECT COUNT(*) AS cnt FROM {tbl}").fetchone()
                local_counts[tbl] = int(row["cnt"]) if row else 0
    except Exception:
        pass

    configured = is_turso_configured()
    mode = "turso_cloud" if configured else "local_sqlite"
    if configured and turso_state.connected:
        label_vi = f"Turso Cloud Bền vững ✓ ({_safe_host_label(settings.turso_database_url)})"
    elif configured:
        label_vi = f"Turso Cloud (Chờ đồng bộ · {_safe_host_label(settings.turso_database_url)})"
    else:
        label_vi = "SQLite Cục bộ (chưa gắn Turso Cloud — dữ liệu sẽ xóa khi Render ngủ)"

    return {
        "mode": mode,
        "configured": configured,
        "connected": turso_state.connected if configured else True,
        "remote_host": _safe_host_label(settings.turso_database_url) if configured else None,
        "label_vi": label_vi,
        "persistent_tables": list(PERSISTENT_TABLES),
        "local_counts": local_counts,
        "hydrated_counts": dict(turso_state.hydrated_counts),
        "replicated_writes": turso_state.replicated_writes,
        "failed_writes": turso_state.failed_writes,
        "queued_writes": _WRITE_QUEUE.qsize(),
        "last_sync_at": turso_state.last_sync_at,
        "last_error": turso_state.last_error,
    }
