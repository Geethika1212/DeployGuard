"""Security & SSRF URL validation tests (Scenario H)."""
from __future__ import annotations

import pytest

from app.engine.url_security import URLSecurityError, ensure_url_safe, validate_url


@pytest.mark.parametrize(
    "unsafe_url",
    [
        "http://localhost:8000/api",
        "http://localhost",
        "http://sub.localhost/test",
        "http://127.0.0.1:8000/health",
        "http://127.0.0.2/test",
        "http://[::1]:8000/",
        "http://[::ffff:127.0.0.1]/secret",
        "http://2130706433/",
        "http://0.0.0.0:8000/",
        "http://10.0.0.1/internal",
        "http://172.16.0.5/internal",
        "http://192.168.1.10/router",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "https://user:pass@example.com/api",
        "",
    ],
)
def test_unsafe_urls_are_blocked(unsafe_url: str) -> None:
    res = validate_url(unsafe_url, resolve_dns=False)
    assert res.allowed is False
    assert res.reason != ""
    with pytest.raises(URLSecurityError):
        ensure_url_safe(unsafe_url, resolve_dns=False)


def test_http_blocked_when_allow_http_false() -> None:
    res = validate_url("http://93.184.216.34/api", allow_http=False, resolve_dns=False)
    assert res.allowed is False
    assert res.code == "INVALID_SCHEME"


def test_public_ip_https_allowed() -> None:
    res = validate_url("https://93.184.216.34/api/v1/health", allow_http=False, resolve_dns=False)
    assert res.allowed is True
    assert res.code == "OK"
