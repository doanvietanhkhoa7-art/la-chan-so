"""
Dịch vụ kiểm tra kỹ thuật tên miền thời gian thực:
- Chứng chỉ bảo mật TLS/SSL (tổ chức cấp, hạn dùng, lỗi chứng chỉ)
- Tra cứu RDAP/WHOIS chuẩn hiện đại (tuổi tên miền, nhà đăng ký — không cần API key)
"""

from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import datetime, timezone
from typing import Any

import httpx

from app.core.config import settings
from app.models.schemas import RdapInfo, SslInfo


def _parse_ssl_time(raw_time: str | None) -> datetime | None:
    if not raw_time:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime(raw_time, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _extract_x509_field(entries: tuple, keys: tuple[str, ...]) -> str | None:
    for rdn in entries or ():
        for k, v in rdn:
            if k in keys and v:
                return str(v)
    return None


def _sync_inspect_ssl(hostname: str, port: int, timeout: float) -> SslInfo:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                tls_ver = ssock.version()

        issuer = _extract_x509_field(
            cert.get("issuer", ()), ("organizationName", "commonName")
        )
        subject_cn = _extract_x509_field(cert.get("subject", ()), ("commonName",))
        subject_org = _extract_x509_field(cert.get("subject", ()), ("organizationName",))
        subject_biz = _extract_x509_field(cert.get("subject", ()), ("businessCategory",))
        san_entries = cert.get("subjectAltName", ()) or ()
        san_count = len(san_entries)

        not_before = _parse_ssl_time(cert.get("notBefore"))
        not_after = _parse_ssl_time(cert.get("notAfter"))

        now_utc = datetime.now(timezone.utc)
        days_remaining: int | None = None
        cert_age_days: int | None = None
        if not_after:
            days_remaining = (not_after - now_utc).days
        if not_before:
            cert_age_days = max(0, (now_utc - not_before).days)

        if subject_biz and subject_org:
            cert_type = "EV"
            cert_type_label_vi = f"EV — Xác thực Doanh nghiệp Mở rộng ({subject_org})"
        elif subject_org:
            cert_type = "OV"
            cert_type_label_vi = f"OV — Xác thực Tổ chức ({subject_org})"
        else:
            cert_type = "DV"
            cert_type_label_vi = "DV — Xác thực Tên miền cơ bản (thường miễn phí/tự động)"

        is_newly_issued_dv = bool(cert_type == "DV" and cert_age_days is not None and cert_age_days <= 7)

        return SslInfo(
            uses_https=True,
            is_valid=True,
            issuer=issuer or "Không xác định",
            subject_cn=subject_cn or hostname,
            subject_org=subject_org,
            cert_type=cert_type,
            cert_type_label_vi=cert_type_label_vi,
            cert_age_days=cert_age_days,
            is_newly_issued_dv=is_newly_issued_dv,
            san_count=san_count,
            tls_version=tls_ver,
            valid_from=not_before.date().isoformat() if not_before else None,
            valid_to=not_after.date().isoformat() if not_after else None,
            days_remaining=days_remaining,
            error=None,
        )
    except ssl.SSLCertVerificationError as exc:
        return SslInfo(
            uses_https=True,
            is_valid=False,
            error=f"Chứng chỉ SSL không hợp lệ hoặc không tin cậy: {exc.verify_message}",
        )
    except ssl.SSLError as exc:
        return SslInfo(
            uses_https=True,
            is_valid=False,
            error=f"Lỗi thiết lập kết nối mã hóa TLS/SSL: {exc.reason or exc}",
        )
    except (socket.timeout, TimeoutError):
        return SslInfo(
            uses_https=True,
            is_valid=None,
            error="Hết thời gian chờ khi kiểm tra chứng chỉ SSL.",
        )
    except OSError as exc:
        return SslInfo(
            uses_https=True,
            is_valid=None,
            error=f"Không thể kết nối cổng HTTPS để đọc chứng chỉ: {exc.strerror or exc}",
        )


async def inspect_ssl(
    hostname: str,
    scheme: str,
    port: int | None,
    dns_resolved: bool,
) -> SslInfo:
    if scheme != "https":
        return SslInfo(
            uses_https=False,
            is_valid=False,
            error="Trang web dùng giao thức HTTP không mã hóa (dữ liệu gửi đi dễ bị nghe lén).",
        )

    if not dns_resolved:
        return SslInfo(
            uses_https=True,
            is_valid=None,
            error="Bỏ qua kiểm tra SSL do tên miền không phân giải được DNS.",
        )

    target_port = port or 443
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(
        None, _sync_inspect_ssl, hostname, target_port, settings.ssl_timeout_seconds
    )


def _parse_iso_datetime(val: str | None) -> datetime | None:
    if not val:
        return None
    try:
        cleaned = val.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _extract_registrar(entities: list[dict[str, Any]]) -> str | None:
    for ent in entities or []:
        roles = [str(r).lower() for r in ent.get("roles", [])]
        if "registrar" in roles:
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for prop in vcard[1]:
                    if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                        return str(prop[3]).strip()
            handle = ent.get("handle")
            if handle:
                return str(handle)
    return None


async def inspect_rdap(registered_domain: str, is_ip_literal: bool) -> RdapInfo:
    """Tra cứu tuổi tên miền & nhà đăng ký qua RDAP chuẩn công khai (không cần API key)."""
    if is_ip_literal:
        return RdapInfo(
            available=False,
            error="URL sử dụng địa chỉ IP trực tiếp, không có hồ sơ đăng ký tên miền.",
        )

    if registered_domain.endswith(".invalid"):
        return RdapInfo(
            available=False,
            error="Tên miền đuôi .invalid (RFC 2606 — mẫu mô phỏng kiểm thử an toàn).",
        )

    url = f"https://rdap.org/domain/{registered_domain}"
    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=settings.rdap_timeout_seconds,
            headers={"Accept": "application/rdap+json, application/json"},
        ) as client:
            resp = await client.get(url)

        if resp.status_code != 200:
            return RdapInfo(
                available=False,
                error=(
                    f"Không lấy được hồ sơ RDAP (HTTP {resp.status_code} — "
                    "một số đuôi tên miền quốc gia như .vn chưa mở máy chủ RDAP công khai)."
                ),
            )

        data = resp.json()
        events = data.get("events", [])
        created_dt: datetime | None = None
        updated_dt: datetime | None = None
        expires_dt: datetime | None = None

        for ev in events:
            action = str(ev.get("eventAction", "")).lower()
            dt = _parse_iso_datetime(ev.get("eventDate"))
            if not dt:
                continue
            if action in ("registration", "registered"):
                created_dt = dt
            elif action in ("last changed", "last update of rdap database"):
                if updated_dt is None:
                    updated_dt = dt
            elif action == "expiration":
                expires_dt = dt

        age_days: int | None = None
        if created_dt:
            age_days = max(0, (datetime.now(timezone.utc) - created_dt).days)

        registrar = _extract_registrar(data.get("entities", []))
        statuses = [str(s) for s in data.get("status", [])][:5]

        return RdapInfo(
            available=True,
            registrar=registrar,
            created_at=created_dt.date().isoformat() if created_dt else None,
            updated_at=updated_dt.date().isoformat() if updated_dt else None,
            expires_at=expires_dt.date().isoformat() if expires_dt else None,
            domain_age_days=age_days,
            statuses=statuses,
            error=None,
        )
    except httpx.TimeoutException:
        return RdapInfo(
            available=False,
            error="Hết thời gian chờ khi tra cứu RDAP/WHOIS.",
        )
    except Exception as exc:
        return RdapInfo(
            available=False,
            error=f"Chưa tra cứu được RDAP ({type(exc).__name__}).",
        )
