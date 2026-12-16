"""
Cấp 81 (⭐ LÕI THI) — Tự Động Che Mật khẩu / OTP / Token / PII Trong URL Trước Khi Lưu DB, Log Hoặc Gửi AI:
- Quét query parameters, userinfo (`user:pass@host`) và path tokens nhạy cảm (`password`, `pass`, `pwd`, `otp`,
  `token`, `access_token`, `id_token`, `refresh_token`, `api_key`, `apikey`, `auth`, `session`, `sessionid`,
  `secret`, `code`, `pin`, `cvv`, `cccd`, `cmnd`, `phone`, `sdt`, `email`, `signature`).
- Thay giá trị thật bằng `[REDACTED]` để đảm bảo **KPI Cấp 81: 0 dữ liệu nhạy cảm rò rỉ trong lịch sử DB, Turso, Log & Gemini AI**!
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SENSITIVE_PARAM_KEYS = {
    "password", "passwd", "pass", "pwd", "secret", "otp", "pin", "cvv", "cvc",
    "token", "access_token", "id_token", "refresh_token", "auth_token", "auth",
    "apikey", "api_key", "key", "session", "sessionid", "sid", "jsessionid",
    "code", "verify_code", "otp_code", "cccd", "cmnd", "idcard", "card",
    "card_number", "email", "mail", "phone", "sdt", "tel", "mobile", "signature", "sig",
}

JWT_RE = re.compile(r"\beyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
INLINE_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|otp|access_token|token|api_key|apikey|secret|sessionid|cccd)\s*[:=]\s*([^\s&;,\"']+)"
)


def redact_sensitive_url(raw_url: str) -> tuple[str, list[str]]:
    """
    Che mọi thông tin nhạy cảm trong URL (userinfo, query params nhạy cảm, JWT token) -> trả về (url_da_che, danh_sach_truong_da_che).
    """
    if not raw_url:
        return "", []
    redacted_fields: list[str] = []
    try:
        parts = urlsplit(raw_url)
    except Exception:
        return redact_sensitive_text(raw_url), ["raw_text"]

    # 1. Che user:pass@ trong netloc
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, hostpart = netloc.rsplit("@", 1)
        if ":" in userinfo:
            redacted_fields.append("url_userinfo_password")
        else:
            redacted_fields.append("url_userinfo")
        netloc = f"REDACTED@{hostpart}"

    # 2. Che path nếu chứa chuỗi JWT dài
    path = parts.path
    if JWT_RE.search(path):
        path = JWT_RE.sub("[REDACTED_JWT]", path)
        redacted_fields.append("path_jwt")

    # 3. Che giá trị query parameters nhạy cảm
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        new_pairs: list[tuple[str, str]] = []
        changed = False
        for k, v in pairs:
            kl = k.strip().lower()
            is_sens_key = kl in SENSITIVE_PARAM_KEYS or any(
                sub in kl for sub in ("pass", "token", "secret", "otp", "apikey", "api_key", "session", "auth", "cccd", "cvv")
            )
            if is_sens_key and v:
                new_pairs.append((k, "REDACTED"))
                redacted_fields.append(k)
                changed = True
            elif JWT_RE.search(v) or EMAIL_RE.search(v):
                new_pairs.append((k, "REDACTED"))
                redacted_fields.append(k)
                changed = True
            else:
                new_pairs.append((k, v))
        if changed:
            query = urlencode(new_pairs, doseq=True)

    # 4. Che fragment nếu chứa access_token= hoặc id_token=
    fragment = parts.fragment
    if fragment and ("token" in fragment.lower() or "pass" in fragment.lower() or "otp" in fragment.lower()):
        fragment = INLINE_SECRET_RE.sub(r"\1=REDACTED", fragment)
        redacted_fields.append("fragment_secret")

    cleaned = urlunsplit((parts.scheme, netloc, path, query, fragment))
    return cleaned, list(dict.fromkeys(redacted_fields))


def redact_sensitive_text(text: str) -> str:
    """Che chuỗi mật khẩu/OTP/token/JWT trong văn bản trước khi log hoặc gửi AI."""
    if not text:
        return ""
    out = JWT_RE.sub("[REDACTED_JWT]", text)
    out = INLINE_SECRET_RE.sub(r"\1=[REDACTED]", out)
    return out
