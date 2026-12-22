#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Controlled HTTP redirect chain expansion (URL Expansion) module.

Aligns with:
- QsecR Phase 1 (Rafsanjani et al., IEEE Access 2023): redirection analysis to
  recover the ultimate destination URL hidden behind URL shorteners and multi-hop
  redirects before classification.
- Manuscript Section 3.2 & 10_quishing_pipeline_hardened.py:
  hop-by-hop redirect resolution with HEAD preference + bounded GET fallback,
  redirect-loop detection, max-hop enforcement, timeout limits, and SSRF IP
  blocking (loopback, private, link-local, multicast, reserved, unspecified).
"""
from __future__ import annotations

import ipaddress
import re
import socket
import time
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

import requests
import tldextract

from qr_decoder import classify_and_normalize_payload

REDIRECT_CODES = {301, 302, 303, 307, 308}

# QsecR Section III.A & Figure 1: executable and multimedia file extensions
# checked prior to redirect/page expansion to avoid unnecessary downloads.
DIRECT_FILE_EXTENSIONS = {
    ".apk",
    ".exe",
    ".msi",
    ".bat",
    ".cmd",
    ".bin",
    ".dll",
    ".dmg",
    ".iso",
    ".jar",
    ".scr",
    ".sh",
    ".elf",
    ".pdf",
    ".zip",
    ".rar",
    ".7z",
    ".tar",
    ".gz",
    ".mp3",
    ".mp4",
    ".avi",
    ".mov",
    ".mkv",
    ".wav",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".webp",
}

KNOWN_SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "rb.gy",
    "shorturl.at",
    "cutt.ly",
    "tiny.cc",
    "short.io",
    "bl.ink",
    "lnkd.in",
    "surl.li",
    "v.gd",
}

META_REFRESH_RE = re.compile(
    r'<meta[^>]+http-equiv\s*=\s*["\']?refresh["\']?[^>]*content\s*=\s*["\'][^"\']*url\s*=\s*([^"\'\s>]+)',
    re.IGNORECASE,
)

# Use bundled Public Suffix List offline so expansion requires no network fetch for PSL.
_TLD_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    include_psl_private_domains=True,
)


def extract_registered_domain(url: str) -> str:
    host = (urlsplit(url).hostname or "").strip().lower()
    if not host:
        return ""
    if host == "localhost":
        return "localhost"
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    ext = _TLD_EXTRACTOR(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    return host


def is_shortener_domain(registered_domain: str) -> bool:
    return registered_domain.lower() in KNOWN_SHORTENER_DOMAINS


def get_url_file_extension(url: str) -> str:
    """Return lowercase file extension from URL path if present, else empty."""
    path = (urlsplit(url).path or "").rstrip("/").lower()
    if "." not in path:
        return ""
    last_seg = path.rsplit("/", 1)[-1]
    if "." not in last_seg:
        return ""
    ext = "." + last_seg.rsplit(".", 1)[-1]
    return ext if ext in DIRECT_FILE_EXTENSIONS else ""


def is_ip_host_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").strip()
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class ExpansionSecurityError(ValueError):
    """Raised when a URL fails scheme or SSRF destination safety checks."""


def resolve_and_validate_ips(
    url: str,
    allow_loopback_ips: set[str] | None = None,
) -> list[str]:
    """Resolve hostname via DNS and block non-public IP addresses (SSRF guard)."""
    parts = urlsplit(url)
    host = parts.hostname
    if parts.scheme not in {"http", "https"} or not host:
        raise ExpansionSecurityError("Only valid HTTP(S) URLs are allowed")

    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ConnectionError(f"DNS resolution failed for {host}: {exc}") from exc

    ips = sorted({entry[4][0] for entry in infos})
    if not ips:
        raise ConnectionError(f"Hostname did not resolve: {host}")

    allowed_loopback = allow_loopback_ips or set()
    for ip_str in ips:
        if ip_str in allowed_loopback:
            continue
        ip_obj = ipaddress.ip_address(ip_str)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ExpansionSecurityError(
                f"Blocked non-public destination IP (SSRF protection): {ip_str}"
            )
    return ips


@dataclass(frozen=True)
class RedirectHop:
    hop: int
    url: str
    registered_domain: str
    resolved_ips: list[str]
    method: str
    status_code: int
    location_header: str | None
    hop_latency_ms: float
    is_shortener: bool


@dataclass
class URLExpansionResult:
    initial_url: str
    normalized_initial_url: str | None
    final_url: str | None
    initial_domain: str
    final_domain: str
    status: str
    redirect_count: int
    url_changed: bool
    domain_changed: bool
    used_get_fallback: bool
    meta_refresh_detected: bool
    meta_refresh_target: str | None
    elapsed_ms: float
    error: str | None = None
    file_extension: str = ""
    is_ip_host: bool = False
    redirect_chain: list[RedirectHop] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["redirect_chain"] = [asdict(h) for h in self.redirect_chain]
        return data


class URLExpander:
    """Controlled hop-by-hop HTTP redirect expander with SSRF and loop guards."""

    def __init__(
        self,
        timeout: float = 3.0,
        max_redirects: int = 12,
        user_agent: str = "QuishingResearchScanner/1.0",
        allow_loopback_ips: set[str] | None = None,
        allow_localhost: bool = False,
        inspect_meta_refresh: bool = True,
        skip_direct_file_extensions: bool = True,
        max_total_timeout: float | None = None,
    ) -> None:
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.user_agent = user_agent
        self.allow_loopback_ips = allow_loopback_ips or set()
        self.allow_localhost = allow_localhost
        self.inspect_meta_refresh = inspect_meta_refresh
        self.skip_direct_file_extensions = skip_direct_file_extensions
        self.max_total_timeout = max_total_timeout

    def _remaining_budget(self, started: float) -> float | None:
        if self.max_total_timeout is None:
            return None
        return self.max_total_timeout - (time.perf_counter() - started)

    def expand(self, raw_url: str) -> URLExpansionResult:
        started = time.perf_counter()
        _, is_http, normalized, norm_err = classify_and_normalize_payload(
            raw_url, allow_localhost=self.allow_localhost
        )
        if not is_http or not normalized:
            return URLExpansionResult(
                initial_url=str(raw_url),
                normalized_initial_url=None,
                final_url=None,
                initial_domain="",
                final_domain="",
                status="invalid_url",
                redirect_count=0,
                url_changed=False,
                domain_changed=False,
                used_get_fallback=False,
                meta_refresh_detected=False,
                meta_refresh_target=None,
                elapsed_ms=1000.0 * (time.perf_counter() - started),
                error=norm_err or "Invalid HTTP(S) URL",
            )

        initial_domain = extract_registered_domain(normalized)
        ext = get_url_file_extension(normalized)
        ip_host = is_ip_host_url(normalized)

        # QsecR Section III.A & Figure 1: direct executable/multimedia URLs skip
        # browser/redirect expansion and go directly to the URL classifier.
        if self.skip_direct_file_extensions and ext:
            return URLExpansionResult(
                initial_url=str(raw_url),
                normalized_initial_url=normalized,
                final_url=normalized,
                initial_domain=initial_domain,
                final_domain=initial_domain,
                status="direct_file_extension",
                redirect_count=0,
                url_changed=False,
                domain_changed=False,
                used_get_fallback=False,
                meta_refresh_detected=False,
                meta_refresh_target=None,
                elapsed_ms=1000.0 * (time.perf_counter() - started),
                error=None,
                file_extension=ext,
                is_ip_host=ip_host,
                redirect_chain=[],
            )

        chain: list[RedirectHop] = []
        visited_urls: set[str] = set()
        current = normalized
        used_get_fallback = False

        with requests.Session() as sess:
            sess.headers.update(
                {"User-Agent": self.user_agent, "Accept": "*/*"}
            )
            for hop in range(self.max_redirects + 1):
                remaining = self._remaining_budget(started)
                if remaining is not None and remaining <= 0.15:
                    if hop > 0:
                        final_dom = extract_registered_domain(current)
                        return URLExpansionResult(
                            initial_url=str(raw_url),
                            normalized_initial_url=normalized,
                            final_url=current,
                            initial_domain=initial_domain,
                            final_domain=final_dom,
                            status="expanded_partial",
                            redirect_count=hop,
                            url_changed=(current != normalized),
                            domain_changed=(final_dom != initial_domain),
                            used_get_fallback=used_get_fallback,
                            meta_refresh_detected=False,
                            meta_refresh_target=None,
                            elapsed_ms=1000.0 * (time.perf_counter() - started),
                            error="URL expansion budget exceeded; using last resolved hop",
                            redirect_chain=chain,
                        )
                    return URLExpansionResult(
                        initial_url=str(raw_url),
                        normalized_initial_url=normalized,
                        final_url=None,
                        initial_domain=initial_domain,
                        final_domain="",
                        status="timeout",
                        redirect_count=0,
                        url_changed=False,
                        domain_changed=False,
                        used_get_fallback=used_get_fallback,
                        meta_refresh_detected=False,
                        meta_refresh_target=None,
                        elapsed_ms=1000.0 * (time.perf_counter() - started),
                        error="URL expansion timed out before first response",
                        redirect_chain=chain,
                    )

                if current in visited_urls:
                    return URLExpansionResult(
                        initial_url=str(raw_url),
                        normalized_initial_url=normalized,
                        final_url=current,
                        initial_domain=initial_domain,
                        final_domain=extract_registered_domain(current),
                        status="loop_detected",
                        redirect_count=hop,
                        url_changed=(current != normalized),
                        domain_changed=(
                            extract_registered_domain(current) != initial_domain
                        ),
                        used_get_fallback=used_get_fallback,
                        meta_refresh_detected=False,
                        meta_refresh_target=None,
                        elapsed_ms=1000.0 * (time.perf_counter() - started),
                        error=f"Redirect loop detected at {current}",
                        redirect_chain=chain,
                    )
                visited_urls.add(current)

                hop_t0 = time.perf_counter()
                try:
                    ips = resolve_and_validate_ips(
                        current, allow_loopback_ips=self.allow_loopback_ips
                    )
                except ExpansionSecurityError as exc:
                    return URLExpansionResult(
                        initial_url=str(raw_url),
                        normalized_initial_url=normalized,
                        final_url=None,
                        initial_domain=initial_domain,
                        final_domain="",
                        status="ssrf_blocked",
                        redirect_count=hop,
                        url_changed=False,
                        domain_changed=False,
                        used_get_fallback=used_get_fallback,
                        meta_refresh_detected=False,
                        meta_refresh_target=None,
                        elapsed_ms=1000.0 * (time.perf_counter() - started),
                        error=str(exc),
                        redirect_chain=chain,
                    )
                except Exception as exc:
                    return URLExpansionResult(
                        initial_url=str(raw_url),
                        normalized_initial_url=normalized,
                        final_url=None,
                        initial_domain=initial_domain,
                        final_domain="",
                        status="network_error",
                        redirect_count=hop,
                        url_changed=False,
                        domain_changed=False,
                        used_get_fallback=used_get_fallback,
                        meta_refresh_detected=False,
                        meta_refresh_target=None,
                        elapsed_ms=1000.0 * (time.perf_counter() - started),
                        error=str(exc),
                        redirect_chain=chain,
                    )

                req_timeout = (
                    min(self.timeout, remaining)
                    if remaining is not None
                    else self.timeout
                )
                method = "HEAD"
                resp: requests.Response | None = None
                try:
                    resp = sess.request(
                        method,
                        current,
                        allow_redirects=False,
                        timeout=(req_timeout, req_timeout),
                        stream=True,
                    )
                    rem_after_head = self._remaining_budget(started)
                    can_retry_get = rem_after_head is None or rem_after_head > 0.35
                    if can_retry_get and (
                        resp.status_code in {403, 405} or resp.status_code >= 500
                    ):
                        resp.close()
                        method = "GET"
                        used_get_fallback = True
                        get_timeout = (
                            min(self.timeout, rem_after_head)
                            if rem_after_head is not None
                            else self.timeout
                        )
                        resp = sess.request(
                            method,
                            current,
                            allow_redirects=False,
                            timeout=(get_timeout, get_timeout),
                            stream=True,
                            headers={"Range": "bytes=0-4095"},
                        )
                except requests.Timeout as exc:
                    if resp is not None:
                        resp.close()
                    return URLExpansionResult(
                        initial_url=str(raw_url),
                        normalized_initial_url=normalized,
                        final_url=None,
                        initial_domain=initial_domain,
                        final_domain="",
                        status="timeout",
                        redirect_count=hop,
                        url_changed=False,
                        domain_changed=False,
                        used_get_fallback=used_get_fallback,
                        meta_refresh_detected=False,
                        meta_refresh_target=None,
                        elapsed_ms=1000.0 * (time.perf_counter() - started),
                        error=f"HTTP request timed out: {exc}",
                        redirect_chain=chain,
                    )
                except requests.RequestException as exc:
                    if resp is not None:
                        resp.close()
                    return URLExpansionResult(
                        initial_url=str(raw_url),
                        normalized_initial_url=normalized,
                        final_url=None,
                        initial_domain=initial_domain,
                        final_domain="",
                        status="network_error",
                        redirect_count=hop,
                        url_changed=False,
                        domain_changed=False,
                        used_get_fallback=used_get_fallback,
                        meta_refresh_detected=False,
                        meta_refresh_target=None,
                        elapsed_ms=1000.0 * (time.perf_counter() - started),
                        error=f"HTTP request failed: {exc}",
                        redirect_chain=chain,
                    )

                hop_ms = 1000.0 * (time.perf_counter() - hop_t0)
                hop_dom = extract_registered_domain(current)
                loc_header = resp.headers.get("Location")
                chain.append(
                    RedirectHop(
                        hop=hop,
                        url=current,
                        registered_domain=hop_dom,
                        resolved_ips=ips,
                        method=method,
                        status_code=int(resp.status_code),
                        location_header=loc_header,
                        hop_latency_ms=hop_ms,
                        is_shortener=is_shortener_domain(hop_dom),
                    )
                )

                if resp.status_code not in REDIRECT_CODES:
                    final_url = resp.url
                    meta_detected = False
                    meta_target = None
                    if (
                        self.inspect_meta_refresh
                        and method == "GET"
                        and "html" in resp.headers.get("Content-Type", "").lower()
                    ):
                        try:
                            snippet = resp.raw.read(4096, decode_content=True)
                            html_text = snippet.decode("utf-8", errors="ignore")
                            m = META_REFRESH_RE.search(html_text)
                            if m:
                                meta_detected = True
                                meta_target = urljoin(final_url, m.group(1))
                        except Exception:
                            pass
                    resp.close()
                    sess.cookies.clear()
                    final_domain = extract_registered_domain(final_url)
                    status = "expanded" if hop > 0 else "direct"
                    return URLExpansionResult(
                        initial_url=str(raw_url),
                        normalized_initial_url=normalized,
                        final_url=final_url,
                        initial_domain=initial_domain,
                        final_domain=final_domain,
                        status=status,
                        redirect_count=hop,
                        url_changed=(final_url != normalized),
                        domain_changed=(final_domain != initial_domain),
                        used_get_fallback=used_get_fallback,
                        meta_refresh_detected=meta_detected,
                        meta_refresh_target=meta_target,
                        elapsed_ms=1000.0 * (time.perf_counter() - started),
                        error=None,
                        redirect_chain=chain,
                    )

                resp.close()
                sess.cookies.clear()
                if not loc_header:
                    return URLExpansionResult(
                        initial_url=str(raw_url),
                        normalized_initial_url=normalized,
                        final_url=None,
                        initial_domain=initial_domain,
                        final_domain="",
                        status="missing_location",
                        redirect_count=hop,
                        url_changed=False,
                        domain_changed=False,
                        used_get_fallback=used_get_fallback,
                        meta_refresh_detected=False,
                        meta_refresh_target=None,
                        elapsed_ms=1000.0 * (time.perf_counter() - started),
                        error=f"HTTP {resp.status_code} redirect missing Location header",
                        redirect_chain=chain,
                    )

                next_raw = urljoin(current, loc_header.strip())
                _, next_is_http, next_norm, next_err = (
                    classify_and_normalize_payload(
                        next_raw, allow_localhost=self.allow_localhost
                    )
                )
                if not next_is_http or not next_norm:
                    return URLExpansionResult(
                        initial_url=str(raw_url),
                        normalized_initial_url=normalized,
                        final_url=None,
                        initial_domain=initial_domain,
                        final_domain="",
                        status="blocked_redirect_scheme",
                        redirect_count=hop,
                        url_changed=False,
                        domain_changed=False,
                        used_get_fallback=used_get_fallback,
                        meta_refresh_detected=False,
                        meta_refresh_target=None,
                        elapsed_ms=1000.0 * (time.perf_counter() - started),
                        error=f"Blocked unsafe redirect target ({next_raw}): {next_err}",
                        redirect_chain=chain,
                    )
                current = next_norm

        return URLExpansionResult(
            initial_url=str(raw_url),
            normalized_initial_url=normalized,
            final_url=None,
            initial_domain=initial_domain,
            final_domain="",
            status="max_redirects_exceeded",
            redirect_count=self.max_redirects,
            url_changed=False,
            domain_changed=False,
            used_get_fallback=used_get_fallback,
            meta_refresh_detected=False,
            meta_refresh_target=None,
            elapsed_ms=1000.0 * (time.perf_counter() - started),
            error=f"Redirect limit exceeded ({self.max_redirects})",
            redirect_chain=chain,
        )

