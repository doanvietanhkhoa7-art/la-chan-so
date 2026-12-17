"""
Đột phá v2.1 — Dịch vụ Tra cứu Nhanh 50 Câu Hỏi Phản biện Hội đồng Ban Giám khảo ViSEF / ISEF 2027 (`judge_qa_service.py`):
- Đọc trực tiếp từ `docs/VISEF_JUDGE_QA_50.md` (khi chạy cục bộ) hoặc bản JSON đóng gói sẵn `api/data/visef_judge_qa_50.json`
  (khi chạy trong container Render Free 512MB không chứa thư mục `docs/`).
- Hỗ trợ tìm kiếm tiếng Việt không dấu/có dấu tức thì theo từ khóa (vd: "SHAP", "CAPTCHA", "FPR", "ELA", "512MB", "Turso").
"""

from __future__ import annotations

import json
import re
import unicodedata
from pathlib import Path
from typing import Any

from app.core.config import settings

_QA_CACHE: list[dict[str, Any]] | None = None


def _fold(text: str) -> str:
    s = unicodedata.normalize("NFD", text or "")
    s = "".join(ch for ch in s if unicodedata.category(ch) != "Mn")
    return s.replace("đ", "d").replace("Đ", "D").lower()


def parse_judge_qa_markdown(md_path: Path) -> list[dict[str, Any]]:
    if not md_path.exists():
        return []
    items: list[dict[str, Any]] = []
    section = "Tổng quan"
    lines = md_path.read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if line.startswith("## "):
            section = line[3:].strip()
            i += 1
            continue
        m = re.match(r"^\d+\.\s+\*\*Câu\s+(\d+):\s*(.+?)\*\*\s*$", line)
        if m:
            num = int(m.group(1))
            q_text = m.group(2).strip()
            ans_parts: list[str] = []
            j = i + 1
            while j < len(lines):
                nxt = lines[j].strip()
                if not nxt or nxt.startswith("## ") or re.match(r"^\d+\.\s+\*\*Câu\s+\d+:", nxt):
                    break
                ans_parts.append(nxt)
                j += 1
            items.append(
                {
                    "number": num,
                    "section": section,
                    "question_vi": q_text,
                    "answer_vi": " ".join(ans_parts).strip(),
                }
            )
            i = j
            continue
        i += 1
    return items


def load_judge_qa_bank() -> list[dict[str, Any]]:
    global _QA_CACHE
    if _QA_CACHE is not None:
        return _QA_CACHE

    json_path = settings.data_dir / "visef_judge_qa_50.json"
    md_path = settings.repo_root / "docs" / "VISEF_JUDGE_QA_50.md"

    items: list[dict[str, Any]] = []
    if md_path.exists():
        items = parse_judge_qa_markdown(md_path)
    if not items and json_path.exists():
        try:
            raw = json.loads(json_path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                items = raw
        except Exception:
            items = []
    _QA_CACHE = items
    return items


def search_judge_qa(query: str = "", *, limit: int = 50) -> dict[str, Any]:
    bank = load_judge_qa_bank()
    q = (query or "").strip()
    if not q:
        matched = bank[:limit]
    else:
        qf = _fold(q)
        tokens = [t for t in re.split(r"\s+", qf) if t]
        scored: list[tuple[int, dict[str, Any]]] = []
        for item in bank:
            hay = _fold(f"{item['section']} {item['question_vi']} {item['answer_vi']}")
            if all(tok in hay for tok in tokens):
                score = 2 if qf in _fold(item["question_vi"]) else 1
                scored.append((score, item))
        scored.sort(key=lambda pair: (-pair[0], pair[1]["number"]))
        matched = [it for _, it in scored[:limit]]

    return {
        "total_in_bank": len(bank),
        "matched_count": len(matched),
        "query": q,
        "items": matched,
    }
