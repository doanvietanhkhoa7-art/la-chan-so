"""
Cấp 41 (⭐ LÕI THI) — Tách & Quét Mọi Link Trong Tin nhắn / Email:
- Bắt chữ hiển thị khác đường link đích thật (Anchor Text vs Href Mismatch trong HTML `<a href>` & Markdown `[text](url)`).
- Lột tự động lớp chuyển hướng bọc ngoài (Facebook `l.facebook.com/l.php`, YouTube `youtube.com/redirect`,
  Google `google.com/url`, Microsoft Outlook SafeLinks `safelinks.protection.outlook.com`) mà không gửi request mạng.
- Quét đồng loạt 1 bấm toàn bộ link tách được qua động cơ Tầng 1–2 + ML + Cấp 17 + Cấp 30A!
"""

from __future__ import annotations

import html as html_lib
import re
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from bs4 import BeautifulSoup

from app.core.security import InvalidUrlError, UnsafeTargetError, defang_url, normalize_url
from app.services.open_api import run_quick_check

MD_LINK_RE = re.compile(r"\[([^\]]{1,200})\]\((https?://[^\s)]+)\)", re.IGNORECASE)
DOMAIN_LIKE_RE = re.compile(
    r"(?:https?://)?(?:www\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+\.[a-z]{2,12}|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:vn|com|net|org|gov|edu|io|xyz|top|click|online|site|shop|app))",
    re.IGNORECASE,
)
RAW_URL_RE = re.compile(
    r"(?:hxxps?|https?)://[^\s<>'\"()\[\]]+|(?:www\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\[\.\]|\.)(?:com\.vn|gov\.vn|edu\.vn|org\.vn|net\.vn|vn|com|net|org|xyz|top|click|vip|online|site|icu|shop|info|cc|app|dev|io)(?:/[^\s<>'\"()]*)?",
    re.IGNORECASE,
)

WRAPPER_PARAMS: dict[str, tuple[str, ...]] = {
    "l.facebook.com": ("u",),
    "lm.facebook.com": ("u",),
    "m.facebook.com": ("u",),
    "l.instagram.com": ("u",),
    "www.youtube.com": ("q", "url"),
    "youtube.com": ("q", "url"),
    "www.google.com": ("q", "url"),
    "google.com": ("q", "url"),
    "l.messenger.com": ("u",),
    "click.redditmail.com": ("url",),
}


def unwrap_redirect_wrapper(raw_url: str) -> tuple[str, str | None]:
    """Lột lớp link bọc chuyển hướng Facebook/YouTube/Google/Outlook SafeLinks (tối đa 3 lớp, 100% tĩnh)."""
    current = (raw_url or "").strip()
    wrapper_used: str | None = None
    for _ in range(3):
        candidate = current
        if candidate.lower().startswith("hxxp://"):
            candidate = "http://" + candidate[7:]
        elif candidate.lower().startswith("hxxps://"):
            candidate = "https://" + candidate[8:]
        candidate = candidate.replace("[.]", ".")
        if not re.match(r"^https?://", candidate, re.IGNORECASE):
            break
        try:
            p = urlparse(candidate)
            host = (p.hostname or "").lower()
            qs = parse_qs(p.query)
        except Exception:
            break

        unwrapped: str | None = None
        if host.endswith("safelinks.protection.outlook.com"):
            vals = qs.get("url")
            if vals:
                unwrapped = unquote(vals[0]).strip()
                wrapper_used = wrapper_used or "Outlook SafeLinks"
        elif host in WRAPPER_PARAMS:
            for key in WRAPPER_PARAMS[host]:
                vals = qs.get(key)
                if vals and re.match(r"^https?://", unquote(vals[0]).strip(), re.IGNORECASE):
                    unwrapped = unquote(vals[0]).strip()
                    wrapper_used = wrapper_used or host
                    break

        if unwrapped and unwrapped != current:
            current = unwrapped
        else:
            break
    return current, wrapper_used


def _extract_visible_domain(visible_text: str) -> str | None:
    txt = (visible_text or "").strip().replace("[.]", ".")
    if not txt:
        return None
    m = DOMAIN_LIKE_RE.search(txt)
    if not m:
        return None
    raw = m.group(0).strip()
    if not re.match(r"^https?://", raw, re.IGNORECASE):
        raw = "https://" + raw
    try:
        return normalize_url(raw).registered_domain.lower()
    except (InvalidUrlError, UnsafeTargetError):
        return None


def audit_links_in_message(content: str, *, max_links: int = 30) -> dict[str, Any]:
    """
    Tách toàn bộ liên kết từ văn bản/HTML/Markdown, phát hiện bất khớp chữ hiển thị ↔ link thật,
    lột link bọc chuyển hướng và quét hàng loạt 1 bấm!
    """
    raw_text = (content or "").strip()
    if not raw_text:
        return {
            "total_links": 0,
            "mismatch_count": 0,
            "unwrapped_count": 0,
            "dangerous_count": 0,
            "suspicious_count": 0,
            "safe_count": 0,
            "overall_verdict": "safe",
            "summary_vi": "Không tìm thấy đường link nào trong nội dung đã dán.",
            "links": [],
        }

    candidates: list[dict[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()

    # 1. Phân tích thẻ HTML <a href="...">visible</a>
    if "<a" in raw_text.lower() and "href" in raw_text.lower():
        soup = BeautifulSoup(raw_text, "html.parser")
        for a_tag in soup.find_all("a", href=True):
            href = html_lib.unescape(str(a_tag.get("href") or "")).strip()
            vis = a_tag.get_text(" ", strip=True)[:200]
            if href and not href.lower().startswith(("mailto:", "tel:", "javascript:", "#")):
                key = (vis.lower(), href.lower())
                if key not in seen_pairs:
                    seen_pairs.add(key)
                    candidates.append({"visible_text": vis, "raw_href": href, "source_type": "html_anchor"})

    # 2. Phân tích liên kết Markdown [visible](url)
    for m in MD_LINK_RE.finditer(raw_text):
        vis = m.group(1).strip()[:200]
        href = m.group(2).strip().rstrip(".,;:")
        key = (vis.lower(), href.lower())
        if key not in seen_pairs:
            seen_pairs.add(key)
            candidates.append({"visible_text": vis, "raw_href": href, "source_type": "markdown_link"})

    # 3. Phân tích URL thuần trong văn bản (bỏ trùng với href đã tách)
    seen_urls_lower = {c["raw_href"].lower() for c in candidates}
    plain_text = BeautifulSoup(raw_text, "html.parser").get_text(" ") if "<" in raw_text else raw_text
    for m in RAW_URL_RE.finditer(plain_text):
        url_tok = m.group(0).strip().rstrip(".,;:!?)")
        if url_tok.lower() in seen_urls_lower:
            continue
        # Bỏ qua chuỗi là một phần của địa chỉ email (vd user@vietcombank.com.vn)
        start_idx = m.start()
        if start_idx > 0 and plain_text[start_idx - 1] == "@":
            continue
        seen_urls_lower.add(url_tok.lower())
        candidates.append({"visible_text": "", "raw_href": url_tok, "source_type": "plain_text"})

    audited_items: list[dict[str, Any]] = []
    mismatch_count = 0
    unwrapped_count = 0
    dangerous_count = 0
    suspicious_count = 0
    safe_count = 0

    for cand in candidates[:max_links]:
        raw_href = cand["raw_href"]
        visible_text = cand["visible_text"]
        unwrapped_url, wrapper_host = unwrap_redirect_wrapper(raw_href)
        was_unwrapped = wrapper_host is not None
        if was_unwrapped:
            unwrapped_count += 1

        clean_target = unwrapped_url.replace("[.]", ".")
        if clean_target.lower().startswith("hxxps://"):
            clean_target = "https://" + clean_target[8:]
        elif clean_target.lower().startswith("hxxp://"):
            clean_target = "http://" + clean_target[7:]

        try:
            parsed_target = normalize_url(clean_target)
            target_reg_domain = parsed_target.registered_domain.lower()
            quick = run_quick_check(parsed_target.normalized_url)
            risk_score = int(quick["risk_score"])
            verdict = str(quick["verdict"])
            verdict_label = str(quick["verdict_label"])
            reason_vi = str(quick.get("reason_vi") or "")
            defanged = str(quick.get("defanged_url") or defang_url(parsed_target.normalized_url))
        except (InvalidUrlError, UnsafeTargetError) as exc:
            target_reg_domain = ""
            risk_score = 85
            verdict = "dangerous"
            verdict_label = "Nguy hiểm cao"
            reason_vi = f"Liên kết bị chặn an toàn: {exc}"
            defanged = defang_url(clean_target)

        # Kiểm tra bất khớp chữ hiển thị vs link thật (Anchor Mismatch)
        visible_domain = _extract_visible_domain(visible_text)
        anchor_mismatch = False
        mismatch_note_vi = ""
        if visible_domain and target_reg_domain and visible_domain != target_reg_domain:
            anchor_mismatch = True
            mismatch_count += 1
            risk_score = max(risk_score, 90)
            verdict = "dangerous"
            verdict_label = "Nguy hiểm cao"
            mismatch_note_vi = (
                f"NGỤY TRANG ĐƯỜNG LINK: Chữ hiển thị ghi '{visible_domain}' "
                f"nhưng link đích thực sự dẫn sang '{target_reg_domain}'!"
            )
            reason_vi = f"{mismatch_note_vi} {reason_vi}".strip()

        if verdict == "dangerous":
            dangerous_count += 1
        elif verdict == "suspicious":
            suspicious_count += 1
        else:
            safe_count += 1

        audited_items.append(
            {
                "source_type": cand["source_type"],
                "visible_text": visible_text,
                "visible_domain": visible_domain,
                "target_registered_domain": target_reg_domain,
                "defanged_url": defanged,
                "was_unwrapped": was_unwrapped,
                "wrapper_host": wrapper_host,
                "anchor_mismatch": anchor_mismatch,
                "mismatch_note_vi": mismatch_note_vi,
                "risk_score": risk_score,
                "verdict": verdict,
                "verdict_label": verdict_label,
                "reason_vi": reason_vi,
            }
        )

    if dangerous_count > 0:
        overall = "dangerous"
    elif suspicious_count > 0:
        overall = "suspicious"
    else:
        overall = "safe"

    summary_parts = [f"Đã tách và kiểm tra {len(audited_items)} liên kết"]
    if mismatch_count:
        summary_parts.append(f"phát hiện {mismatch_count} link NGỤY TRANG chữ hiển thị khác đích thật")
    if unwrapped_count:
        summary_parts.append(f"lột {unwrapped_count} link bọc chuyển hướng")
    if dangerous_count:
        summary_parts.append(f"{dangerous_count} link NGUY HIỂM CAO")
    elif suspicious_count:
        summary_parts.append(f"{suspicious_count} link cần cảnh giác")
    else:
        summary_parts.append("toàn bộ đều an toàn")

    return {
        "total_links": len(audited_items),
        "mismatch_count": mismatch_count,
        "unwrapped_count": unwrapped_count,
        "dangerous_count": dangerous_count,
        "suspicious_count": suspicious_count,
        "safe_count": safe_count,
        "overall_verdict": overall,
        "summary_vi": " · ".join(summary_parts) + ".",
        "links": audited_items,
    }
