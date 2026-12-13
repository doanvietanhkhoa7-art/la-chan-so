"""
Cấp 23 — Nhận diện Phishing Kit Bằng Dấu vân tay Cấu trúc Mã nguồn (DOM/CSS 64-bit SimHash Clustering):
- Chuẩn hóa cấu trúc cây DOM + thuộc tính biểu mẫu/CSS (thẻ, cặp thẻ cha-con, loại input, class cấu trúc,
  từ khóa khung đăng nhập/OTP) thành tập đặc trưng trọng số, rồi tính mã băm SimHash 64-bit.
- So khớp khoảng cách Hamming (`<= 8` bit trên 64 bit) với kho chữ ký các họ Phishing Kit điển hình tại VN & quốc tế
  (Kit OTP Ngân hàng VN, Kit VNeID APK Clickjack, Kit Fake CAPTCHA ClickFix, Kit BitB Google/Facebook, Kit Web3 Drainer)
  => Phát hiện biến thể Phishing Kit ngay cả khi hacker đã đổi tên miền, đổi IP và sửa nhẹ chữ/màu sắc!
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Iterable

from bs4 import BeautifulSoup

# Ngưỡng khoảng cách Hamming KPI Cấp 23 (`<= 8` trên 64-bit)
SIMHASH_HAMMING_THRESHOLD = 8


def _hash64(token: str) -> int:
    digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest, "big")


def hamming_distance_64(a: int, b: int) -> int:
    return (a ^ b).bit_count()


def extract_dom_structural_tokens(html_dom: str) -> list[tuple[str, int]]:
    """
    Trích xuất đặc trưng cấu trúc cây DOM + biểu mẫu + CSS chuẩn hóa (không phụ thuộc tên miền hay nội dung text ngẫu nhiên).
    Mỗi phần tử trả về `(feature_token, weight)`.
    """
    if not html_dom or len(html_dom.strip()) < 40:
        return []

    soup = BeautifulSoup(html_dom[:250_000], "html.parser")
    tokens: list[tuple[str, int]] = []

    # 1. Cấu trúc thẻ cha -> con (DOM tree shingles)
    structural_tags = {
        "header", "nav", "main", "section", "form", "fieldset", "input", "button",
        "select", "textarea", "iframe", "canvas", "table", "modal", "dialog", "footer",
    }
    for el in soup.find_all(True):
        tag = (el.name or "").lower()
        if tag in ("script", "style", "meta", "link", "noscript", "br", "hr"):
            continue
        parent = el.parent.name.lower() if (el.parent and el.parent.name) else "root"
        if tag in structural_tags:
            tokens.append((f"edge:{parent}>{tag}", 2))
        elif tag in ("div", "h1", "h2", "h3", "label", "a", "img"):
            tokens.append((f"edge:{parent}>{tag}", 1))

        # 2. Thuộc tính input/form/iframe đặc trưng của Phishing Kit
        if tag == "input":
            itype = str(el.get("type") or "text").lower().strip()
            iname = re.sub(r"[0-9]+", "", str(el.get("name") or el.get("id") or "").lower())
            tokens.append((f"input_type:{itype}", 4))
            for key in ("otp", "pass", "pwd", "pin", "user", "phone", "card", "cvv", "cccd", "seed", "phrase"):
                if key in iname:
                    tokens.append((f"input_role:{key}", 5))
        elif tag == "form":
            method = str(el.get("method") or "get").lower()
            tokens.append((f"form_method:{method}", 3))
        elif tag == "iframe":
            style = str(el.get("style") or "").lower()
            if "opacity:0" in style.replace(" ", "") or "opacity:0.0" in style.replace(" ", ""):
                tokens.append(("iframe:hidden_overlay", 6))
        elif tag == "canvas":
            tokens.append(("element:canvas", 4))

        # 3. Tên lớp CSS cấu trúc (bỏ mã băm ngẫu nhiên)
        classes = el.get("class") or []
        for cls in classes[:5]:
            c_low = re.sub(r"[^a-z_-]", "", str(cls).lower())
            if 3 <= len(c_low) <= 28:
                tokens.append((f"cls:{c_low}", 2))

    # 4. Dấu hiệu hành vi chuẩn hóa trong mã nhúng
    low_html = html_dom.lower()
    for cue_name, pattern in (
        ("kit_cue:telegram", "api.telegram.org/bot"),
        ("kit_cue:discord", "discord.com/api/webhooks"),
        ("kit_cue:apk", ".apk"),
        ("kit_cue:clickfix", "powershell"),
        ("kit_cue:bitb_chrome", "accounts.google.com"),
        ("kit_cue:web3", "setapprovalforall"),
        ("kit_cue:seed", "recovery phrase"),
        ("kit_cue:otp_vn", "smart otp"),
        ("kit_cue:vneid", "vneid"),
    ):
        if pattern in low_html:
            tokens.append((cue_name, 5))

    return tokens


def compute_dom_simhash(html_dom: str) -> tuple[int, str]:
    """Tính mã băm 64-bit SimHash của cấu trúc DOM/CSS. Trả về `(int_64bit, hex_16char)`."""
    tokens = extract_dom_structural_tokens(html_dom)
    if not tokens:
        return 0, "0000000000000000"

    bits = [0] * 64
    for tok, weight in tokens:
        h = _hash64(tok)
        for i in range(64):
            if (h >> i) & 1:
                bits[i] += weight
            else:
                bits[i] -= weight

    val = 0
    for i in range(64):
        if bits[i] > 0:
            val |= 1 << i
    return val, f"{val:016x}"


@dataclass(frozen=True)
class PhishingKitSignature:
    kit_id: str
    kit_name_vi: str
    family: str
    simhash_int: int
    simhash_hex: str


@dataclass
class KitMatchResult:
    simhash_hex: str
    matched: bool = False
    kit_id: str | None = None
    kit_name_vi: str | None = None
    family: str | None = None
    hamming_distance: int | None = None
    explanation_vi: str | None = None


# Kho mẫu cấu trúc Phishing Kit chuẩn hóa (tính SimHash động lúc nạp, 0 phụ thuộc file ngoài!)
_CANONICAL_KIT_TEMPLATES: list[tuple[str, str, str, str]] = [
    (
        "kit_vn_bank_otp",
        "Họ Kit Đánh cắp SmartOTP Ngân hàng VN (Telegram/Form)",
        "vn_banking_otp",
        """
        <div class="login-card"><header><h2>Xác thực Smart OTP</h2></header>
        <form method="post" class="otp-form">
          <div class="field"><label>Số điện thoại</label><input type="text" name="phone" class="form-input"/></div>
          <div class="field"><label>Mật khẩu</label><input type="password" name="password" class="form-input"/></div>
          <div class="field"><label>Mã Smart OTP</label><input type="text" name="otp" class="form-input"/></div>
          <button type="submit" class="btn-submit">Xác nhận ngay</button>
        </form></div><!-- api.telegram.org/bot smart otp -->
        """,
    ),
    (
        "kit_vneid_apk_drop",
        "Họ Kit Giả mạo VNeID / Dịch vụ công Phát tán APK & Clickjack",
        "vn_gov_apk",
        """
        <main class="gov-portal"><section class="card-box"><h1>Cập nhật VNeID Mức 2</h1>
        <form method="post" class="cccd-form">
          <input type="text" name="cccd" class="input-field"/>
          <input type="text" name="phone" class="input-field"/>
          <a href="/VNeID-CapNhat.apk" class="btn-download">Tải ứng dụng APK</a>
        </form>
        <iframe src="about:blank" style="opacity:0;position:fixed;"></iframe>
        </section></main><!-- vneid .apk -->
        """,
    ),
    (
        "kit_fake_captcha_clickfix",
        "Họ Kit Fake CAPTCHA ClickFix (Dụ dán lệnh PowerShell)",
        "clickfix_malware",
        """
        <div class="captcha-modal"><div class="captcha-box">
          <h2>Verify you are human</h2>
          <label class="checkbox-row"><input type="checkbox" id="not-robot"/><span>I am not a robot</span></label>
          <div class="steps-box"><p>Press Win+R then Ctrl+V</p><button class="verify-btn">Copy & Verify</button></div>
        </div></div><!-- powershell -->
        """,
    ),
    (
        "kit_bitb_oauth_window",
        "Họ Kit Browser-in-the-Browser (Vẽ giả cửa sổ Google/Facebook)",
        "bitb_oauth",
        """
        <div class="bitb-window"><div class="title-bar"><span class="window-title">Sign in - Google Accounts</span>
          <div class="window-controls"><button class="btn-min">—</button><button class="btn-close">×</button></div></div>
          <div class="address-bar"><span class="lock-icon">🔒</span><span class="fake-url">https://accounts.google.com/signin</span></div>
          <div class="window-body"><form method="post"><input type="email" name="email"/><input type="password" name="password"/><button>Next</button></form></div>
        </div>
        """,
    ),
    (
        "kit_web3_drainer",
        "Họ Kit Rút ví Tiền số Web3 / Đòi 12-24 Từ Khôi phục (Seed Phrase)",
        "web3_drainer",
        """
        <main class="wallet-modal"><section class="connect-box"><h2>Connect Wallet & Claim Airdrop</h2>
          <form method="post" class="seed-form">
            <textarea name="seed_phrase" class="phrase-input"></textarea>
            <input type="text" name="wallet_seed" class="seed-input"/>
            <button type="button" class="connect-btn">Approve Wallet</button>
          </form>
        </section></main><!-- setApprovalForAll recovery phrase -->
        """,
    ),
]

_COMPILED_KIT_SIGNATURES: list[PhishingKitSignature] | None = None


def get_known_kit_signatures() -> list[PhishingKitSignature]:
    global _COMPILED_KIT_SIGNATURES
    if _COMPILED_KIT_SIGNATURES is not None:
        return _COMPILED_KIT_SIGNATURES
    sigs: list[PhishingKitSignature] = []
    for kit_id, name_vi, family, tmpl_html in _CANONICAL_KIT_TEMPLATES:
        sh_int, sh_hex = compute_dom_simhash(tmpl_html)
        sigs.append(
            PhishingKitSignature(
                kit_id=kit_id,
                kit_name_vi=name_vi,
                family=family,
                simhash_int=sh_int,
                simhash_hex=sh_hex,
            )
        )
    _COMPILED_KIT_SIGNATURES = sigs
    return sigs


def match_phishing_kit_simhash(
    html_dom: str,
    *,
    extra_signatures: Iterable[PhishingKitSignature] = (),
    threshold: int = SIMHASH_HAMMING_THRESHOLD,
) -> KitMatchResult:
    """
    Tính SimHash 64-bit cho HTML đích và so khớp khoảng cách Hamming với kho Phishing Kit.
    """
    sh_int, sh_hex = compute_dom_simhash(html_dom)
    if sh_int == 0:
        return KitMatchResult(simhash_hex=sh_hex, matched=False)

    best_sig: PhishingKitSignature | None = None
    best_dist = 65
    for sig in list(get_known_kit_signatures()) + list(extra_signatures):
        dist = hamming_distance_64(sh_int, sig.simhash_int)
        if dist < best_dist:
            best_dist = dist
            best_sig = sig

    if best_sig is not None and best_dist <= threshold:
        return KitMatchResult(
            simhash_hex=sh_hex,
            matched=True,
            kit_id=best_sig.kit_id,
            kit_name_vi=best_sig.kit_name_vi,
            family=best_sig.family,
            hamming_distance=best_dist,
            explanation_vi=(
                f"Cấu trúc DOM/CSS khớp dấu vân tay '{best_sig.kit_name_vi}' "
                f"(SimHash 64-bit `{sh_hex}`, khoảng cách Hamming = {best_dist}/64 ≤ {threshold})."
            ),
        )

    return KitMatchResult(
        simhash_hex=sh_hex,
        matched=False,
        hamming_distance=best_dist if best_dist <= 64 else None,
    )
