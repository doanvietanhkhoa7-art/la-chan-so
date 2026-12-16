"""
Cấp 21 & Cấp 22 — Bộ Giải mã JavaScript Làm rối Đa tầng (Tĩnh, Tối đa 5 Tầng, Tuyệt đối KHÔNG dùng eval())
& Bộ Phân tích Cú pháp JavaScript Nhẹ (Lightweight Syntax/AST Analyzer):
- Cấp 21: Gỡ tĩnh tối đa 5 lớp làm rối:
  1. Hex (`\\x68\\x74...`) & Unicode (`\\u0068\\u0074...`, `\\u{68}`)
  2. `String.fromCharCode(104, 116, 116, 112, ...)` (cả số thập phân lẫn 0x hex)
  3. Đảo chuỗi & nối mảng: `['a','b'].join('')`, `['p','t','t','h'].reverse().join('')`, `'...'.split('').reverse().join('')`
  4. Nối chuỗi lách Regex: `'fe' + 'tch'`, `"api." + "telegram" + ".org"`
  5. `decodeURIComponent(...)` / `unescape(...)` & `atob(...)` Base64 lồng nhiều tầng
- Cấp 22: Bộ tách từ (Lexer) chuẩn phân biệt Comment (`//`, `/* */`), Chuỗi và Mã thực thi:
  * Loại bỏ hoàn toàn báo nhầm khi từ khóa nguy hiểm chỉ xuất hiện trong ghi chú/comment!
  * Phát hiện chính xác lệnh nối chuỗi & truy cập động né bộ lọc (`window['fe'+'tch']`, `document['cook'+'ie']`, `(0, eval)`).
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from urllib.parse import unquote

_HEX_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
_UNI_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_UNI_BRACE_RE = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}")
_FROM_CHAR_CODE_RE = re.compile(
    r"String\s*\.\s*fromCharCode\s*\(\s*([0-9a-fA-FxX,\s]+)\s*\)"
)
_ARRAY_JOIN_RE = re.compile(
    r"""\[\s*((?:['"][^'"\n]{0,60}['"]\s*,\s*)*['"][^'"\n]{0,60}['"])\s*\]\s*(?:\.\s*reverse\s*\(\s*\)\s*)?\.\s*join\s*\(\s*(['"])([^'"]{0,4})\2\s*\)"""
)
_STRING_REVERSE_RE = re.compile(
    r"""(['"])([^'"\n]{4,500})\1\s*\.\s*split\s*\(\s*['"]['"]\s*\)\s*\.\s*reverse\s*\(\s*\)\s*\.\s*join\s*\(\s*['"]['"]\s*\)"""
)
_STRING_CONCAT_RE = re.compile(
    r"""(['"])([^'"\\\n]{0,300})\1\s*\+\s*(['"])([^'"\\\n]{0,300})\3"""
)
_DECODE_URI_RE = re.compile(
    r"""(?:decodeURIComponent|unescape)\s*\(\s*(['"])([^'"\n]{6,2000})\1\s*\)"""
)
_ATOB_RE = re.compile(
    r"""(?:window\s*\.\s*|self\s*\.\s*|globalThis\s*\.\s*)?atob\s*\(\s*(['"])([A-Za-z0-9+/=\s]{12,3000})\1\s*\)"""
)
_DYNAMIC_MEMBER_RE = re.compile(
    r"""\b(window|self|globalThis|document|navigator|location)\s*\[\s*(['"])([a-zA-Z_$][a-zA-Z0-9_$]{2,40})\2\s*\]""",
)
_INDIRECT_EVAL_RE = re.compile(
    r"""\(\s*0\s*,\s*(?:window\s*\.\s*)?eval\s*\)|globalThis\s*\[\s*['"]eval['"]\s*\]|window\s*\[\s*['"]Function['"]\s*\]""",
    re.IGNORECASE,
)

SUSPICIOUS_DYNAMIC_PROPS = {
    "eval",
    "Function",
    "fetch",
    "XMLHttpRequest",
    "atob",
    "cookie",
    "location",
    "sendBeacon",
    "clipboard",
    "writeText",
    "execCommand",
}


@dataclass
class DeobfuscationResult:
    original_code: str
    deobfuscated_code: str
    layers_decoded: int = 0
    techniques_used: list[str] = field(default_factory=list)
    decoded_payloads: list[str] = field(default_factory=list)


@dataclass
class JsSyntaxAuditResult:
    executable_code: str
    comments_stripped_count: int = 0
    concat_folded_count: int = 0
    dynamic_evasion_calls: list[str] = field(default_factory=list)
    indirect_eval_detected: bool = False


_REGEX_PRECEDING_CHARS = frozenset("(=,:[!&|?{};\n+-*%^~<>")
_REGEX_PRECEDING_KEYWORDS = frozenset(
    {
        "return",
        "case",
        "throw",
        "typeof",
        "void",
        "delete",
        "in",
        "instanceof",
        "of",
        "new",
        "yield",
        "await",
        "do",
        "else",
    }
)


def strip_js_comments(code: str) -> tuple[str, int]:
    """
    Cấp 22 — Lexer nhẹ loại bỏ comment `//...` và `/*...*/` mà tuyệt đối KHÔNG cắt nhầm:
    - `https://` bên trong chuỗi (`'...'`, `"..."`, `` `...` ``)
    - Regex literal kiểu `/https?:\\/\\//` trên mã JS đã minify 1 dòng!
    """
    if not code:
        return "", 0
    out: list[str] = []
    i = 0
    n = len(code)
    comments_removed = 0
    in_quote: str | None = None
    last_sig_char = ""
    last_word = ""
    cur_word: list[str] = []

    def _flush_word() -> None:
        nonlocal last_word
        if cur_word:
            last_word = "".join(cur_word)
            cur_word.clear()

    while i < n:
        ch = code[i]
        if in_quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(code[i + 1])
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
                last_sig_char = ch
                last_word = ""
            i += 1
            continue

        if ch in ("'", '"', "`"):
            _flush_word()
            in_quote = ch
            out.append(ch)
            i += 1
            continue

        if ch == "/" and i + 1 < n:
            nxt = code[i + 1]
            if nxt == "/":
                _flush_word()
                comments_removed += 1
                i += 2
                while i < n and code[i] != "\n":
                    i += 1
                continue
            if nxt == "*":
                _flush_word()
                comments_removed += 1
                i += 2
                while i + 1 < n and not (code[i] == "*" and code[i + 1] == "/"):
                    i += 1
                i += 2
                out.append(" ")
                continue

            # Kiểm tra Regex literal `/pattern/flags` (sau toán tử/dấu mở hoặc từ khóa biểu thức)
            _flush_word()
            can_start_regex = (
                last_sig_char == ""
                or last_sig_char in _REGEX_PRECEDING_CHARS
                or last_word in _REGEX_PRECEDING_KEYWORDS
            )
            if can_start_regex:
                out.append(ch)
                i += 1
                in_char_class = False
                while i < n:
                    rc = code[i]
                    if rc == "\n":
                        # Regex không thể kéo qua dòng mới trong JS chuẩn — tránh nuốt nhầm mã nếu lỗi cú pháp
                        out.append(rc)
                        i += 1
                        break
                    out.append(rc)
                    if rc == "\\" and i + 1 < n:
                        out.append(code[i + 1])
                        i += 2
                        continue
                    if rc == "[":
                        in_char_class = True
                    elif rc == "]":
                        in_char_class = False
                    elif rc == "/" and not in_char_class:
                        i += 1
                        break
                    i += 1
                last_sig_char = "/"
                last_word = ""
                continue

        out.append(ch)
        if ch.isalnum() or ch in ("_", "$"):
            cur_word.append(ch)
            last_sig_char = ch
        else:
            _flush_word()
            if ch == "\n":
                last_sig_char = "\n"
            elif not ch.isspace():
                last_sig_char = ch
                last_word = ""
        i += 1

    return "".join(out), comments_removed


def _safe_decode_b64(b64_raw: str) -> str | None:
    cleaned = re.sub(r"\s+", "", b64_raw)
    if len(cleaned) < 12:
        return None
    pad = (-len(cleaned)) % 4
    if pad:
        cleaned += "=" * pad
    try:
        raw = base64.b64decode(cleaned, validate=False)
        decoded = raw.decode("utf-8", errors="ignore")
        printable = sum(1 for c in decoded if c.isprintable() or c in "\r\n\t")
        if decoded and (printable / max(1, len(decoded))) >= 0.72:
            return decoded
    except Exception:
        return None
    return None


def _decode_one_layer(code: str) -> tuple[str, list[str], list[str]]:
    """Thực hiện 1 lượt giải mã tĩnh an toàn — trả về `(new_code, techniques, extracted_payloads)`."""
    updated = code
    techniques: list[str] = []
    payloads: list[str] = []

    # 1. Giải mã \xHH và \uHHHH / \u{...}
    if "\\x" in updated:
        def _hex_sub(m: re.Match[str]) -> str:
            val = int(m.group(1), 16)
            return chr(val) if 9 <= val <= 126 else m.group(0)
        new_u = _HEX_ESCAPE_RE.sub(_hex_sub, updated)
        if new_u != updated:
            updated = new_u
            techniques.append("hex_escape")

    if "\\u" in updated:
        def _uni_sub(m: re.Match[str]) -> str:
            val = int(m.group(1), 16)
            return chr(val) if 9 <= val <= 0xFFFF else m.group(0)
        new_u = _UNI_BRACE_RE.sub(_uni_sub, _UNI_ESCAPE_RE.sub(_uni_sub, updated))
        if new_u != updated:
            updated = new_u
            techniques.append("unicode_escape")

    # 2. Giải mã String.fromCharCode(...)
    if "fromCharCode" in updated:
        def _fcc_sub(m: re.Match[str]) -> str:
            parts = [p.strip() for p in m.group(1).split(",") if p.strip()]
            chars: list[str] = []
            for p in parts[:400]:
                try:
                    num = int(p, 16) if p.lower().startswith("0x") else int(p)
                    if 9 <= num <= 0x10FFFF:
                        chars.append(chr(num))
                except ValueError:
                    return m.group(0)
            decoded = "".join(chars)
            if len(decoded) >= 4:
                payloads.append(decoded[:500])
            return '"' + decoded.replace("\\", "\\\\").replace('"', '\\"') + '"'

        new_u = _FROM_CHAR_CODE_RE.sub(_fcc_sub, updated)
        if new_u != updated:
            updated = new_u
            techniques.append("fromCharCode")

    # 3. Giải mã ['a','b'].reverse().join('') / ['a','b'].join('')
    if ".join(" in updated:
        def _arr_sub(m: re.Match[str]) -> str:
            full_match = m.group(0)
            is_rev = ".reverse()" in full_match.replace(" ", "")
            sep = m.group(3)
            elems = re.findall(r"""(['"])([^'"\n]{0,60})\1""", m.group(1))
            vals = [e[1] for e in elems]
            if is_rev:
                vals.reverse()
            joined = sep.join(vals)
            if len(joined) >= 4:
                payloads.append(joined[:500])
            return '"' + joined.replace("\\", "\\\\").replace('"', '\\"') + '"'

        new_u = _ARRAY_JOIN_RE.sub(_arr_sub, updated)
        if new_u != updated:
            updated = new_u
            techniques.append("array_join_reverse")

    # 4. Giải mã "...".split('').reverse().join('')
    if ".reverse()" in updated and ".split(" in updated:
        def _rev_sub(m: re.Match[str]) -> str:
            rev = m.group(2)[::-1]
            if len(rev) >= 4:
                payloads.append(rev[:500])
            return '"' + rev.replace("\\", "\\\\").replace('"', '\\"') + '"'

        new_u = _STRING_REVERSE_RE.sub(_rev_sub, updated)
        if new_u != updated:
            updated = new_u
            techniques.append("string_reverse")

    # 5. Gom nối chuỗi 'fe' + 'tch' (tối đa 12 vòng nội bộ để gom chuỗi dài)
    if "+" in updated:
        folded = updated
        for _ in range(12):
            nxt = _STRING_CONCAT_RE.sub(lambda m: f'"{m.group(2)}{m.group(4)}"', folded)
            if nxt == folded:
                break
            folded = nxt
        if folded != updated:
            updated = folded
            techniques.append("string_concat")

    # 6. Giải mã decodeURIComponent / unescape
    if "decodeURIComponent" in updated or "unescape" in updated:
        def _uri_sub(m: re.Match[str]) -> str:
            raw = m.group(2)
            dec = unquote(raw)
            if dec != raw:
                payloads.append(dec[:500])
                return '"' + dec.replace("\\", "\\\\").replace('"', '\\"') + '"'
            return m.group(0)

        new_u = _DECODE_URI_RE.sub(_uri_sub, updated)
        if new_u != updated:
            updated = new_u
            techniques.append("url_decode")

    # 7. Giải mã atob(...) Base64 (hỗ trợ lồng nhau qua nhiều tầng vòng lặp ngoài!)
    if "atob" in updated:
        def _b64_sub(m: re.Match[str]) -> str:
            dec = _safe_decode_b64(m.group(2))
            if dec:
                payloads.append(dec[:800])
                # Thay bằng nội dung giải mã dạng chuỗi hoặc mã để vòng kế tiếp giải tiếp nếu lồng tầng!
                if "atob(" in dec or "String.fromCharCode" in dec or "\\x" in dec or "fetch(" in dec:
                    return dec
                return '"' + dec.replace("\\", "\\\\").replace('"', '\\"') + '"'
            return m.group(0)

        new_u = _ATOB_RE.sub(_b64_sub, updated)
        if new_u != updated:
            updated = new_u
            techniques.append("base64_atob")

    return updated, techniques, payloads


def deobfuscate_js_static(code: str, *, max_depth: int = 5) -> DeobfuscationResult:
    """
    Cấp 21 — Giải mã tĩnh đệ quy giới hạn độ sâu (`max_depth = 5`), tuyệt đối không dùng `eval()`!
    """
    if not code:
        return DeobfuscationResult(original_code="", deobfuscated_code="")

    current = code[:80_000]
    all_techs: list[str] = []
    all_payloads: list[str] = []
    layers = 0

    for _ in range(max(1, min(max_depth, 5))):
        nxt, techs, payloads = _decode_one_layer(current)
        if not techs or nxt == current:
            break
        layers += 1
        current = nxt[:120_000]
        for t in techs:
            if t not in all_techs:
                all_techs.append(t)
        for p in payloads:
            if p and p not in all_payloads:
                all_payloads.append(p)

    return DeobfuscationResult(
        original_code=code,
        deobfuscated_code=current,
        layers_decoded=layers,
        techniques_used=all_techs,
        decoded_payloads=all_payloads[:12],
    )


def analyze_js_syntax(code: str) -> JsSyntaxAuditResult:
    """
    Cấp 22 — Phân tích cú pháp JavaScript nhẹ:
    - Gỡ sạch comment trước khi quét (giảm báo nhầm trên mã JS sạch có ghi chú).
    - Gom nối chuỗi & phát hiện truy cập thuộc tính động né Regex (`window['fe'+'tch']`, `(0, eval)(...)`).
    """
    if not code:
        return JsSyntaxAuditResult(executable_code="")

    no_comments, comments_count = strip_js_comments(code[:80_000])
    # Đếm nối chuỗi trực tiếp để phát hiện thủ thuật chia cắt từ khóa
    folded = no_comments
    concat_count = 0
    for _ in range(10):
        nxt, n_subs = _STRING_CONCAT_RE.subn(lambda m: f'"{m.group(2)}{m.group(4)}"', folded)
        if n_subs == 0:
            break
        concat_count += n_subs
        folded = nxt

    evasion_calls: list[str] = []
    for m in _DYNAMIC_MEMBER_RE.finditer(folded):
        obj_name, prop_name = m.group(1), m.group(3)
        if prop_name in SUSPICIOUS_DYNAMIC_PROPS:
            sig = f"{obj_name}['{prop_name}']"
            if sig not in evasion_calls:
                evasion_calls.append(sig)

    indirect_eval = bool(_INDIRECT_EVAL_RE.search(folded))
    if indirect_eval and "(0, eval)" not in evasion_calls:
        evasion_calls.append("(0, eval)")

    return JsSyntaxAuditResult(
        executable_code=folded,
        comments_stripped_count=comments_count,
        concat_folded_count=concat_count,
        dynamic_evasion_calls=evasion_calls[:10],
        indirect_eval_detected=indirect_eval,
    )
