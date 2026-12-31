"""Strict SSRF prevention, URL validation, DNS resolution, and safe HTTP execution."""
from __future__ import annotations

import ipaddress
import socket
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlparse

import httpcore
import httpx

from app.config import settings
from app.utils.redaction import SENSITIVE_HEADER_NAMES, redact_url

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "kubernetes.default",
    "kubernetes.default.svc",
}

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
LINK_LOCAL_V4 = ipaddress.ip_network("169.254.0.0/16")
LINK_LOCAL_V6 = ipaddress.ip_network("fe80::/10")
METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}


class URLSecurityError(Exception):
    """Raised when a URL violates SSRF or security policy."""

    def __init__(self, reason: str, code: str = "SECURITY_BLOCKED", url: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.code = code
        self.url = redact_url(url)


class ResponseTooLargeError(Exception):
    """Raised when a response body exceeds the configured byte limit."""


@dataclass
class URLValidationResult:
    allowed: bool
    normalized_url: str
    hostname: str = ""
    resolved_ips: list[str] = field(default_factory=list)
    reason: str = ""
    code: str = "OK"


@dataclass
class SafeHTTPResponse:
    status_code: int
    headers: dict[str, str]
    content: bytes
    text: str
    latency_ms: float
    final_url: str
    redirect_chain: list[str] = field(default_factory=list)
    content_type: str = ""


def _effective_port(scheme: str, port: int | None) -> int | None:
    if port is not None:
        return port
    if scheme == "https":
        return 443
    if scheme == "http":
        return 80
    return None


def _is_loopback_host(hostname: str) -> bool:
    """Return True strictly for explicit loopback hostnames or loopback IP literals."""
    h = (hostname or "").strip().lower().rstrip(".")
    if h in ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"):
        return True
    try:
        ip_obj = ipaddress.ip_address(h)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        return bool(ip_obj.is_loopback)
    except ValueError:
        return False


def get_trusted_local_staging_origins() -> tuple[list[tuple[str, str, int, str]], list[str]]:
    """Parse administrator-configured exact loopback staging origins from settings.

    Returns (valid_origins, rejected_entries).
    Each valid origin tuple is (scheme, hostname, effective_port, normalized_origin).
    Only honored when settings.ALLOW_TRUSTED_LOCAL_STAGING is True and not in cloud mode.
    Never permits private RFC1918 networks, link-local, or cloud metadata endpoints.
    """
    if getattr(settings, "IS_CLOUD_MODE", False):
        return [], []
    if not getattr(settings, "ALLOW_TRUSTED_LOCAL_STAGING", False):
        return [], []

    raw_origins = getattr(settings, "TRUSTED_LOCAL_STAGING_ORIGINS", ()) or ()
    valid: list[tuple[str, str, int, str]] = []
    rejected: list[str] = []
    seen: set[tuple[str, str, int]] = set()

    for raw in raw_origins:
        entry = str(raw or "").strip().rstrip("/")
        if not entry:
            continue
        parsed = urlparse(entry)
        scheme = (parsed.scheme or "").lower()
        hostname = (parsed.hostname or "").strip().lower().rstrip(".")
        port = _effective_port(scheme, parsed.port)
        if (
            scheme not in ("http", "https")
            or not hostname
            or port is None
            or parsed.username
            or parsed.password
            or parsed.path not in ("", "/")
            or parsed.params
            or parsed.query
            or parsed.fragment
            or not _is_loopback_host(hostname)
        ):
            rejected.append(entry)
            continue
        key = (scheme, hostname, port)
        if key not in seen:
            seen.add(key)
            display_host = f"[{hostname}]" if ":" in hostname else hostname
            valid.append((scheme, hostname, port, f"{scheme}://{display_host}:{port}"))
    return valid, rejected


def is_trusted_local_staging_url(url: str) -> tuple[bool, str]:
    """Return (matched, normalized_origin) if URL matches an admin-authorized local staging origin."""
    valid_origins, _ = get_trusted_local_staging_origins()
    if not valid_origins:
        return False, ""
    parsed = urlparse((url or "").strip())
    if parsed.username or parsed.password:
        return False, ""
    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    port = _effective_port(scheme, parsed.port)
    if port is None:
        return False, ""
    for v_scheme, v_host, v_port, v_label in valid_origins:
        if scheme == v_scheme and hostname == v_host and port == v_port:
            return True, v_label
    return False, ""


def describe_trusted_local_staging() -> dict[str, Any]:
    """Return a read-only summary of the server-configured trusted local staging policy."""
    valid_origins, rejected = get_trusted_local_staging_origins()
    return {
        "enabled": bool(getattr(settings, "ALLOW_TRUSTED_LOCAL_STAGING", False)),
        "origins": [entry[3] for entry in valid_origins],
        "rejected_entries": rejected,
        "editable_via_ui": False,
    }


def _check_ip_safety(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[bool, str, str]:
    """Return (is_safe, code, reason) for a parsed IP address."""
    # Unwrap IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if ip_obj in METADATA_IPS:
        return (
            False,
            "CLOUD_METADATA_BLOCKED",
            f"Destination IP {ip_obj} is a cloud metadata endpoint and is blocked by SSRF policy.",
        )
    if ip_obj.is_loopback:
        return (
            False,
            "LOOPBACK_BLOCKED",
            f"Destination IP {ip_obj} is a loopback/localhost address and is blocked by SSRF policy.",
        )
    if ip_obj.is_unspecified:
        return (
            False,
            "UNSPECIFIED_IP_BLOCKED",
            f"Destination IP {ip_obj} is an unspecified address (0.0.0.0 / ::) and is blocked.",
        )
    if ip_obj.is_link_local or (
        isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in LINK_LOCAL_V4
    ) or (
        isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in LINK_LOCAL_V6
    ):
        return (
            False,
            "LINK_LOCAL_BLOCKED",
            f"Destination IP {ip_obj} is in a link-local range and is blocked by SSRF policy.",
        )
    if ip_obj.is_private:
        return (
            False,
            "PRIVATE_IP_BLOCKED",
            f"Destination IP {ip_obj} is in a private network range and is blocked by SSRF policy.",
        )
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NETWORK:
        return (
            False,
            "CGNAT_IP_BLOCKED",
            f"Destination IP {ip_obj} is in the carrier-grade NAT range (100.64.0.0/10) and is blocked.",
        )
    if ip_obj.is_multicast:
        return (
            False,
            "MULTICAST_BLOCKED",
            f"Destination IP {ip_obj} is a multicast address and is blocked.",
        )
    if ip_obj.is_reserved:
        return (
            False,
            "RESERVED_IP_BLOCKED",
            f"Destination IP {ip_obj} is in a reserved range and is blocked.",
        )
    return True, "OK", ""


def _resolve_hostname_ips(hostname: str, port: int | None) -> list[str]:
    """Resolve hostname via DNS to unique IP strings."""
    try:
        infos = socket.getaddrinfo(hostname, port or 80, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise URLSecurityError(
            f"DNS resolution failed for host '{hostname}': {exc}",
            code="DNS_ERROR",
            url=hostname,
        ) from exc

    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        ip_str = info[4][0]
        # Strip IPv6 zone identifier if present (e.g., fe80::1%eth0)
        if "%" in ip_str:
            ip_str = ip_str.split("%", 1)[0]
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    if not ips:
        raise URLSecurityError(
            f"Host '{hostname}' did not resolve to any IP address.",
            code="DNS_EMPTY",
            url=hostname,
        )
    return ips


def validate_url(
    url: str,
    *,
    allow_http: bool = True,
    resolve_dns: bool = True,
) -> URLValidationResult:
    """Validate URL format, scheme, hostname, and resolved IP addresses against SSRF policy."""
    raw = (url or "").strip()
    if not raw:
        return URLValidationResult(
            allowed=False,
            normalized_url="",
            code="EMPTY_URL",
            reason="URL is empty. Provide a valid http:// or https:// URL.",
        )

    if any(ch in raw for ch in ("\r", "\n", "\t", " ")):
        return URLValidationResult(
            allowed=False,
            normalized_url=raw,
            code="INVALID_URL",
            reason="URL contains invalid whitespace or control characters.",
        )

    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if scheme not in allowed_schemes:
        return URLValidationResult(
            allowed=False,
            normalized_url=raw,
            code="INVALID_SCHEME",
            reason=(
                f"URL scheme '{scheme or '(missing)'}' is not allowed. "
                f"Allowed schemes: {', '.join(allowed_schemes)}."
            ),
        )

    if parsed.username or parsed.password:
        return URLValidationResult(
            allowed=False,
            normalized_url=redact_url(raw),
            code="EMBEDDED_CREDENTIALS",
            reason="URLs with embedded username/password credentials are blocked. Use the Authentication section instead.",
        )

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        return URLValidationResult(
            allowed=False,
            normalized_url=raw,
            code="MISSING_HOST",
            reason="URL is missing a valid hostname.",
        )

    # Administrator-authorized exact loopback staging origin check (never user-controlled)
    trusted_ok, trusted_origin = is_trusted_local_staging_url(raw)
    if trusted_ok:
        resolved_ips = []
        try:
            lit = ipaddress.ip_address(hostname)
            if isinstance(lit, ipaddress.IPv6Address) and lit.ipv4_mapped is not None:
                lit = lit.ipv4_mapped
            if not lit.is_loopback:
                return URLValidationResult(
                    allowed=False,
                    normalized_url=raw,
                    hostname=hostname,
                    resolved_ips=[str(lit)],
                    code="LOOPBACK_BLOCKED",
                    reason=f"Trusted local staging origin '{trusted_origin}' did not resolve to a loopback IP.",
                )
            resolved_ips = [str(lit)]
        except ValueError:
            if resolve_dns:
                try:
                    resolved_ips = _resolve_hostname_ips(hostname, parsed.port)
                except URLSecurityError as exc:
                    return URLValidationResult(
                        allowed=False,
                        normalized_url=raw,
                        hostname=hostname,
                        code=exc.code,
                        reason=exc.reason,
                    )
                for ip_str in resolved_ips:
                    ip_obj = ipaddress.ip_address(ip_str)
                    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                        ip_obj = ip_obj.ipv4_mapped
                    if not ip_obj.is_loopback:
                        return URLValidationResult(
                            allowed=False,
                            normalized_url=raw,
                            hostname=hostname,
                            resolved_ips=resolved_ips,
                            code="LOOPBACK_BLOCKED",
                            reason=f"Trusted local staging host '{hostname}' resolved to non-loopback IP {ip_obj} and was blocked.",
                        )
            else:
                resolved_ips = ["127.0.0.1"]
        return URLValidationResult(
            allowed=True,
            normalized_url=raw,
            hostname=hostname,
            resolved_ips=resolved_ips,
            code="TRUSTED_LOCAL_STAGING",
            reason=f"Allowed by administrator-configured trusted local staging origin ({trusted_origin}).",
        )

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".localhost") or hostname.endswith(".local"):
        return URLValidationResult(
            allowed=False,
            normalized_url=raw,
            hostname=hostname,
            code="BLOCKED_HOSTNAME",
            reason=f"Hostname '{hostname}' is a localhost/internal/metadata host and is blocked by SSRF policy.",
        )

    # Reject literal IPs (including numeric forms) if unsafe
    resolved_ips: list[str] = []
    literal_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        # Handle decimal/hex/octal obfuscated IPv4 literals (e.g., 2130706433, 0x7f000001)
        if all(part.isdigit() or part.lower().startswith("0x") for part in hostname.split(".")):
            try:
                packed = socket.inet_aton(hostname)
                literal_ip = ipaddress.IPv4Address(packed)
            except OSError:
                literal_ip = None

    if literal_ip is not None:
        safe, code, reason = _check_ip_safety(literal_ip)
        if not safe:
            return URLValidationResult(
                allowed=False,
                normalized_url=raw,
                hostname=hostname,
                resolved_ips=[str(literal_ip)],
                code=code,
                reason=reason,
            )
        resolved_ips = [str(literal_ip)]
    elif resolve_dns:
        try:
            resolved_ips = _resolve_hostname_ips(hostname, parsed.port)
        except URLSecurityError as exc:
            return URLValidationResult(
                allowed=False,
                normalized_url=raw,
                hostname=hostname,
                code=exc.code,
                reason=exc.reason,
            )
        for ip_str in resolved_ips:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            safe, code, reason = _check_ip_safety(ip_obj)
            if not safe:
                return URLValidationResult(
                    allowed=False,
                    normalized_url=raw,
                    hostname=hostname,
                    resolved_ips=resolved_ips,
                    code=code,
                    reason=f"Host '{hostname}' resolved to blocked IP. {reason}",
                )

    return URLValidationResult(
        allowed=True,
        normalized_url=raw,
        hostname=hostname,
        resolved_ips=resolved_ips,
        code="OK",
        reason="URL passed security validation.",
    )


def ensure_url_safe(url: str, *, allow_http: bool = True, resolve_dns: bool = True) -> URLValidationResult:
    """Validate URL and raise URLSecurityError if blocked."""
    result = validate_url(url, allow_http=allow_http, resolve_dns=resolve_dns)
    if not result.allowed:
        raise URLSecurityError(reason=result.reason, code=result.code, url=url)
    return result


def _origin(url: str) -> tuple[str, str, int | None]:
    p = urlparse(url)
    scheme = (p.scheme or "").lower()
    host = (p.hostname or "").lower()
    port = p.port or (443 if scheme == "https" else 80 if scheme == "http" else None)
    return scheme, host, port


def _strip_sensitive_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        k: v
        for k, v in headers.items()
        if k.lower() not in SENSITIVE_HEADER_NAMES
        and not any(frag in k.lower() for frag in ("token", "secret", "password", "api-key", "apikey"))
    }


class _SafePinnedNetworkBackend(httpcore.SyncBackend):
    """Custom httpcore backend that pins connections to pre-validated IPs to mitigate DNS rebinding."""

    def __init__(
        self,
        pinned_ips: dict[str, str] | None = None,
        trusted_loopback_ports: set[tuple[str, int]] | None = None,
    ) -> None:
        super().__init__()
        self.pinned_ips: dict[str, str] = dict(pinned_ips or {})
        self.trusted_loopback_ports: set[tuple[str, int]] = set(trusted_loopback_ports or set())

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options=None,
    ) -> httpcore.NetworkStream:
        hl = (host or "").strip().lower().rstrip(".")
        target_ip = self.pinned_ips.get(hl)

        if target_ip is None:
            # Resolve once and validate every IP before connecting (no blind DNS re-resolution)
            ips = _resolve_hostname_ips(hl, port)
            allow_loopback = (hl, int(port)) in self.trusted_loopback_ports
            for ip_str in ips:
                ip_obj = ipaddress.ip_address(ip_str)
                if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                    ip_obj = ip_obj.ipv4_mapped
                if allow_loopback:
                    if not ip_obj.is_loopback:
                        raise URLSecurityError(
                            f"Trusted local staging host '{hl}' resolved to non-loopback IP {ip_obj}.",
                            code="LOOPBACK_BLOCKED",
                            url=hl,
                        )
                else:
                    safe, code, reason = _check_ip_safety(ip_obj)
                    if not safe:
                        raise URLSecurityError(
                            f"Host '{hl}' resolved to blocked IP. {reason}",
                            code=code,
                            url=hl,
                        )
            target_ip = ips[0]
            self.pinned_ips[hl] = target_ip

        return super().connect_tcp(
            target_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


def _create_pinned_client(
    timeout: float,
    initial_validation: URLValidationResult,
) -> tuple[httpx.Client, _SafePinnedNetworkBackend]:
    valid_origins, _ = get_trusted_local_staging_origins()
    trusted_ports = {(h, p) for _s, h, p, _lbl in valid_origins}
    pinned: dict[str, str] = {}
    if initial_validation.hostname and initial_validation.resolved_ips:
        pinned[initial_validation.hostname.lower()] = initial_validation.resolved_ips[0]

    backend = _SafePinnedNetworkBackend(
        pinned_ips=pinned,
        trusted_loopback_ports=trusted_ports,
    )
    transport = httpx.HTTPTransport(retries=0)
    transport._pool = httpcore.ConnectionPool(  # type: ignore[attr-defined]
        network_backend=backend,
        retries=0,
    )
    return httpx.Client(transport=transport, follow_redirects=False, timeout=timeout), backend


def safe_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    json_body: Any = None,
    data: Any = None,
    timeout_seconds: float | None = None,
    max_response_bytes: int | None = None,
    max_redirects: int | None = None,
    allow_http: bool = True,
    client: httpx.Client | None = None,
    in_process_transport: bool = False,
) -> SafeHTTPResponse:
    """Execute an HTTP request safely with SSRF checks, IP pinning, redirect validation, timeout, and body size cap.

    `in_process_transport=True` is strictly reserved for the internal Defect Simulation Lab
    and automated tests using `httpx.ASGITransport` / `TestClient`.
    """
    timeout = min(
        float(timeout_seconds or settings.DEFAULT_TIMEOUT_SECONDS),
        float(settings.MAX_TIMEOUT_SECONDS),
    )
    max_bytes = int(max_response_bytes or settings.MAX_RESPONSE_SIZE_BYTES)
    allowed_redirects = int(settings.MAX_REDIRECTS if max_redirects is None else max_redirects)

    current_url = url
    current_method = method.upper()
    current_headers = dict(headers or {})
    current_json = json_body
    current_data = data
    current_params = params
    redirect_chain: list[str] = []

    initial_validation: URLValidationResult | None = None
    if not in_process_transport:
        initial_validation = ensure_url_safe(current_url, allow_http=allow_http, resolve_dns=True)

    owns_client = client is None
    pinned_backend: _SafePinnedNetworkBackend | None = None
    if client is not None:
        http_client = client
    elif initial_validation is not None and not in_process_transport:
        http_client, pinned_backend = _create_pinned_client(timeout, initial_validation)
    else:
        http_client = httpx.Client(follow_redirects=False, timeout=timeout)

    start_total = time.perf_counter()
    deadline = start_total + timeout
    try:
        for _hop in range(allowed_redirects + 1):
            remaining_timeout = deadline - time.perf_counter()
            if remaining_timeout <= 0:
                raise httpx.TimeoutException(
                    f"Total request timeout ({timeout:.1f}s) exceeded across redirects."
                )
            req_kwargs: dict[str, Any] = {
                "headers": current_headers,
                "params": current_params,
                "timeout": remaining_timeout,
            }
            if current_json is not None:
                req_kwargs["json"] = current_json
            elif current_data is not None:
                req_kwargs["data"] = current_data

            with http_client.stream(current_method, current_url, **req_kwargs) as response:
                status = response.status_code
                location = response.headers.get("location")

                if status in (301, 302, 303, 307, 308) and location:
                    if len(redirect_chain) >= allowed_redirects:
                        raise URLSecurityError(
                            f"Too many redirects (exceeded limit of {allowed_redirects}).",
                            code="TOO_MANY_REDIRECTS",
                            url=current_url,
                        )
                    next_url = urljoin(current_url, location)
                    if not in_process_transport:
                        next_validation = ensure_url_safe(next_url, allow_http=allow_http, resolve_dns=True)
                        if pinned_backend is not None and next_validation.hostname and next_validation.resolved_ips:
                            pinned_backend.pinned_ips[next_validation.hostname.lower()] = next_validation.resolved_ips[0]
                    if _origin(next_url) != _origin(current_url):
                        current_headers = _strip_sensitive_headers(current_headers)
                    redirect_chain.append(redact_url(current_url))
                    current_url = next_url
                    current_params = None  # already encoded in redirect URL
                    if status == 303 or (status in (301, 302) and current_method == "POST"):
                        current_method = "GET"
                        current_json = None
                        current_data = None
                    continue

                # Stream body safely with strict byte cap
                content_length = response.headers.get("content-length")
                if content_length and content_length.isdigit() and int(content_length) > max_bytes:
                    raise ResponseTooLargeError(
                        f"Response Content-Length ({content_length} bytes) exceeds maximum allowed ({max_bytes} bytes)."
                    )

                chunks: list[bytes] = []
                total_read = 0
                for chunk in response.iter_bytes():
                    total_read += len(chunk)
                    if total_read > max_bytes:
                        raise ResponseTooLargeError(
                            f"Response body exceeded maximum allowed size ({max_bytes} bytes)."
                        )
                    chunks.append(chunk)

                elapsed_ms = (time.perf_counter() - start_total) * 1000.0
                raw_bytes = b"".join(chunks)
                encoding = response.encoding or "utf-8"
                text = raw_bytes.decode(encoding, errors="replace")
                resp_headers = {k: v for k, v in response.headers.items()}
                content_type = resp_headers.get("content-type", resp_headers.get("Content-Type", ""))

                return SafeHTTPResponse(
                    status_code=status,
                    headers=resp_headers,
                    content=raw_bytes,
                    text=text,
                    latency_ms=round(elapsed_ms, 2),
                    final_url=redact_url(current_url),
                    redirect_chain=redirect_chain,
                    content_type=content_type,
                )

        raise URLSecurityError(
            f"Too many redirects (exceeded limit of {allowed_redirects}).",
            code="TOO_MANY_REDIRECTS",
            url=current_url,
        )
    finally:
        if owns_client:
            http_client.close()
