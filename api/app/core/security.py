"""
Mô-đun bảo mật cốt lõi:
- Chuẩn hóa & kiểm tra hợp lệ URL
- Phát hiện Punycode / Homograph (IDN) và sử dụng địa chỉ IP trực tiếp
- Vô hiệu hóa đường link (Defang URL) để hiển thị an toàn
- Bảo vệ chống tấn công SSRF (chặn IP nội bộ / loopback / link-local / cloud metadata)
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import tldextract

# Dùng snapshot PSL tích hợp sẵn để hoạt động ổn định, không cần tải mạng lúc khởi chạy
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

ALLOWED_SCHEMES = {"http", "https"}
FORBIDDEN_SCHEME_PREFIXES = (
    "javascript:",
    "data:",
    "vbscript:",
    "file:",
    "ftp:",
    "gopher:",
    "mailto:",
    "tel:",
    "blob:",
)
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
}
BLOCKED_HOSTNAME_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
)
MAX_URL_LENGTH = 2048


class InvalidUrlError(ValueError):
    """URL không hợp lệ hoặc dùng giao thức không được hỗ trợ."""


class UnsafeTargetError(ValueError):
    """Phát hiện địa chỉ nội bộ / nguy cơ tấn công SSRF."""


@dataclass(frozen=True)
class ParsedUrl:
    original_input: str
    normalized_url: str
    defanged_url: str
    scheme: str
    ascii_host: str
    unicode_host: str
    registered_domain: str
    port: int | None
    path: str
    query: str
    is_ip_literal: bool
    is_punycode: bool
    has_embedded_credentials: bool


def defang_url(url: str) -> str:
    """Chuyển đổi URL thành dạng vô hiệu hóa (Defanged URL) để ngăn bấm nhầm (an toàn & lũy đẳng)."""
    if not url:
        return ""
    if "[.]" in url and (url.lower().startswith("hxxp://") or url.lower().startswith("hxxps://")):
        return url
    result = re.sub(r"^https://", "hxxps://", url, flags=re.IGNORECASE)
    result = re.sub(r"^http://", "hxxp://", result, flags=re.IGNORECASE)
    try:
        parts = urlsplit(result)
        if parts.netloc:
            safe_netloc = parts.netloc.replace(".", "[.]")
            return urlunsplit((parts.scheme, safe_netloc, parts.path, parts.query, parts.fragment))
    except ValueError:
        pass
    return result.replace(".", "[.]")


def is_public_ip(ip_str: str) -> bool:
    """Kiểm tra chặt chẽ IP có thuộc không gian Internet công cộng hay không."""
    try:
        ip = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return False

    # Kiểm tra cả IPv4-mapped IPv6 (ví dụ ::ffff:127.0.0.1)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False

    # Chặn thêm dải CGNAT 100.64.0.0/10
    if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
        return False

    return True


def _check_hostname_not_local(ascii_host: str) -> None:
    host_lower = ascii_host.lower().rstrip(".")
    if not host_lower:
        raise InvalidUrlError("Đường link thiếu tên miền hợp lệ.")

    if host_lower in BLOCKED_HOSTNAMES or any(
        host_lower.endswith(suffix) for suffix in BLOCKED_HOSTNAME_SUFFIXES
    ):
        raise UnsafeTargetError(
            f"Đã chặn truy cập mục tiêu nội bộ (chống SSRF): '{host_lower}'."
        )


def normalize_url(raw_url: str) -> ParsedUrl:
    """Chuẩn hóa URL đầu vào, phân tích Punycode/IP và chặn giao thức/đích nội bộ."""
    if not raw_url or not isinstance(raw_url, str):
        raise InvalidUrlError("Vui lòng nhập một đường link hợp lệ.")

    cleaned = raw_url.strip()
    if len(cleaned) > MAX_URL_LENGTH:
        raise InvalidUrlError(f"Đường link quá dài (tối đa {MAX_URL_LENGTH} ký tự).")

    if any(ch in cleaned for ch in ("\r", "\n", "\t", "\x00")):
        raise InvalidUrlError("Đường link chứa ký tự điều khiển không hợp lệ.")

    lowered = cleaned.lower()
    for bad_prefix in FORBIDDEN_SCHEME_PREFIXES:
        if lowered.startswith(bad_prefix):
            raise InvalidUrlError(
                f"Giao thức '{bad_prefix.rstrip(':')}' không được hỗ trợ vì lý do an toàn. Chỉ chấp nhận http/https."
            )

    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"

    parts = urlsplit(cleaned)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise InvalidUrlError(
            f"Giao thức '{scheme}' không được hỗ trợ. Chỉ chấp nhận http và https."
        )

    if not parts.hostname:
        raise InvalidUrlError("Không tìm thấy tên miền hợp lệ trong đường link.")

    has_embedded_credentials = bool(parts.username or parts.password)

    # Kiểm tra port hợp lệ
    try:
        port = parts.port
    except ValueError as exc:
        raise InvalidUrlError("Số cổng (port) trong đường link không hợp lệ.") from exc

    raw_host = parts.hostname.strip().rstrip(".")
    if not raw_host:
        raise InvalidUrlError("Tên miền không được để trống.")

    # Kiểm tra xem host có phải địa chỉ IP trực tiếp không
    ip_obj = None
    try:
        ip_obj = ipaddress.ip_address(raw_host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        is_ip_literal = True
        ascii_host = str(ip_obj)
        unicode_host = ascii_host
        if not is_public_ip(ascii_host):
            raise UnsafeTargetError(
                f"Đã chặn địa chỉ IP nội bộ/đặc biệt (chống SSRF): '{ascii_host}'."
            )
    else:
        is_ip_literal = False
        # Không phải IP => xử lý như tên miền (IDNA / Punycode)
        try:
            ascii_host = raw_host.encode("idna").decode("ascii").lower()
            unicode_host = ascii_host.encode("ascii").decode("idna")
        except UnicodeError as exc:
            raise InvalidUrlError("Tên miền chứa ký tự quốc tế (IDN) không hợp lệ.") from exc

        _check_hostname_not_local(ascii_host)

        # Kiểm tra ký tự hợp lệ trên từng nhãn tên miền
        if "." not in ascii_host:
            raise InvalidUrlError(
                f"Tên miền '{ascii_host}' không đầy đủ (thiếu phần mở rộng như .com, .vn)."
            )

        label_pattern = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
        for label in ascii_host.split("."):
            if not label_pattern.match(label):
                raise InvalidUrlError(f"Tên miền chứa định dạng không hợp lệ: '{ascii_host}'.")

    is_punycode = any(label.startswith("xn--") for label in ascii_host.split("."))

    # Tách tên miền đăng ký gốc (ví dụ login.vietcombank.com.vn -> vietcombank.com.vn)
    if is_ip_literal:
        registered_domain = ascii_host
    else:
        extracted = _TLD_EXTRACTOR(ascii_host)
        if extracted.domain and extracted.suffix:
            registered_domain = f"{extracted.domain}.{extracted.suffix}"
        else:
            registered_domain = ascii_host

    # Tái tạo netloc chuẩn (không kèm user:pass nhạy cảm khi chuẩn hóa)
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    host_for_netloc = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    netloc = host_for_netloc if (port is None or default_port) else f"{host_for_netloc}:{port}"

    path = parts.path or "/"
    normalized = urlunsplit((scheme, netloc, path, parts.query, ""))

    return ParsedUrl(
        original_input=raw_url,
        normalized_url=normalized,
        defanged_url=defang_url(normalized),
        scheme=scheme,
        ascii_host=ascii_host,
        unicode_host=unicode_host,
        registered_domain=registered_domain,
        port=port,
        path=path,
        query=parts.query,
        is_ip_literal=is_ip_literal,
        is_punycode=is_punycode,
        has_embedded_credentials=has_embedded_credentials,
    )


def _sync_resolve_host(ascii_host: str) -> list[str]:
    infos = socket.getaddrinfo(ascii_host, None, proto=socket.IPPROTO_TCP)
    ips: list[str] = []
    for item in infos:
        ip = item[4][0]
        if ip not in ips:
            ips.append(ip)
    return ips


async def resolve_and_validate_host(ascii_host: str) -> tuple[list[str], str | None]:
    """
    Phân giải DNS của hostname và xác thực MỌI địa chỉ IP đều là IP công cộng.
    - Trả về (danh sách IP, lỗi DNS nếu không phân giải được).
    - Ném UnsafeTargetError nếu phát hiện bất kỳ IP nội bộ / SSRF nào.
    """
    _check_hostname_not_local(ascii_host)

    # Trường hợp là địa chỉ IP trực tiếp
    ip_obj = None
    try:
        ip_obj = ipaddress.ip_address(ascii_host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if not is_public_ip(str(ip_obj)):
            raise UnsafeTargetError(
                f"Đã chặn địa chỉ IP nội bộ/đặc biệt (chống SSRF): '{ascii_host}'."
            )
        return [str(ip_obj)], None

    loop = asyncio.get_running_loop()
    try:
        ips = await asyncio.wait_for(
            loop.run_in_executor(None, _sync_resolve_host, ascii_host),
            timeout=4.0,
        )
    except asyncio.TimeoutError:
        return [], "Hết thời gian phân giải DNS."
    except socket.gaierror:
        return [], "Tên miền không phân giải được DNS (có thể chưa đăng ký hoặc đã bị gỡ bỏ)."
    except OSError as exc:
        return [], f"Lỗi phân giải DNS: {exc}"

    for ip in ips:
        if not is_public_ip(ip):
            raise UnsafeTargetError(
                f"Tên miền '{ascii_host}' trỏ về địa chỉ IP nội bộ '{ip}' — đã chặn để chống SSRF."
            )

    return ips, None
