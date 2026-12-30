"""Secret encryption at rest and redaction for logs, APIs, and reports."""
from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from cryptography.fernet import Fernet, InvalidToken

from app.config import settings

REDACTED = "***REDACTED***"

SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "apikey",
    "x-auth-token",
    "cookie",
    "set-cookie",
    "x-secret",
    "x-access-token",
}

SENSITIVE_KEY_NAMES = {
    "token",
    "access_token",
    "refresh_token",
    "bearer_token",
    "password",
    "passwd",
    "secret",
    "client_secret",
    "api_key",
    "api_key_value",
    "apikey",
    "key_value",
    "authorization",
    "credential",
    "credentials",
}

SENSITIVE_QUERY_FRAGMENTS = (
    "token",
    "secret",
    "password",
    "passwd",
    "apikey",
    "api-key",
    "api_key",
    "auth",
    "sig",
)

_BEARER_PATTERN = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_BASIC_PATTERN = re.compile(r"(Basic\s+)[A-Za-z0-9+/=]{6,}", re.IGNORECASE)


def _derive_fernet_key(raw: str) -> bytes:
    """Derive a valid 32-byte URL-safe base64 Fernet key from any passphrase."""
    digest = hashlib.sha256(raw.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def _get_fernet() -> Fernet:
    if settings.SECRET_KEY:
        try:
            return Fernet(settings.SECRET_KEY.encode("utf-8"))
        except Exception:
            return Fernet(_derive_fernet_key(settings.SECRET_KEY))

    key_file: Path = settings.DATA_DIR / ".secret.key"
    settings.ensure_dirs()
    if key_file.exists():
        key = key_file.read_bytes().strip()
        if key:
            return Fernet(key)

    key = Fernet.generate_key()
    key_file.write_bytes(key)
    try:
        key_file.chmod(0o600)
    except OSError:
        pass
    return Fernet(key)


def encrypt_dict(data: dict[str, Any] | None) -> str | None:
    """Encrypt a JSON-serializable dict for storage at rest."""
    if not data:
        return None
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    return _get_fernet().encrypt(raw).decode("ascii")


def decrypt_dict(token: str | None) -> dict[str, Any]:
    """Decrypt a stored dict; returns empty dict if absent or invalid."""
    if not token:
        return {}
    try:
        plaintext = _get_fernet().decrypt(token.encode("ascii"))
        parsed = json.loads(plaintext.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except (InvalidToken, ValueError, TypeError):
        return {}


def mask_value(value: Any) -> str:
    """Return a non-reversible masked placeholder for secret values."""
    if value is None or value == "":
        return ""
    return REDACTED


def redact_url(url: str) -> str:
    """Redact sensitive query parameters from a URL string."""
    if not url:
        return url
    try:
        parsed = urlparse(url)
        if not parsed.query:
            return url
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        clean_pairs = [
            (
                k,
                REDACTED
                if (
                    k.lower() in SENSITIVE_KEY_NAMES
                    or k.lower() == "key"
                    or k.lower().endswith("_key")
                    or k.lower().endswith("-key")
                    or any(frag in k.lower() for frag in SENSITIVE_QUERY_FRAGMENTS)
                )
                else v,
            )
            for k, v in pairs
        ]
        return urlunparse(parsed._replace(query=urlencode(clean_pairs)))
    except Exception:
        return url


def redact_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    """Return a copy of headers with sensitive values masked."""
    if not headers:
        return {}
    out: dict[str, str] = {}
    for k, v in headers.items():
        ks = str(k)
        if ks.lower() in SENSITIVE_HEADER_NAMES or any(
            frag in ks.lower() for frag in ("token", "secret", "password", "api-key", "apikey")
        ):
            out[ks] = REDACTED
        else:
            out[ks] = redact_text(str(v))
    return out


def redact_text(text: str, extra_secrets: list[str] | None = None) -> str:
    """Mask known secrets and auth token patterns in arbitrary text."""
    if not text:
        return text
    result = _BEARER_PATTERN.sub(rf"\1{REDACTED}", text)
    result = _BASIC_PATTERN.sub(rf"\1{REDACTED}", result)
    if extra_secrets:
        for secret in extra_secrets:
            if secret and len(secret) >= 4:
                result = result.replace(secret, REDACTED)
    return result


def redact_data(obj: Any, extra_secrets: list[str] | None = None) -> Any:
    """Recursively redact sensitive keys and values from nested dicts/lists."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in SENSITIVE_KEY_NAMES or kl in SENSITIVE_HEADER_NAMES:
                cleaned[str(k)] = REDACTED if v not in (None, "") else v
            elif kl == "headers" and isinstance(v, dict):
                cleaned[str(k)] = redact_headers(v)
            elif kl in {"url", "target_url", "base_url", "endpoint_url"} and isinstance(v, str):
                cleaned[str(k)] = redact_url(redact_text(v, extra_secrets))
            else:
                cleaned[str(k)] = redact_data(v, extra_secrets)
        return cleaned
    if isinstance(obj, list):
        return [redact_data(item, extra_secrets) for item in obj]
    if isinstance(obj, str):
        return redact_text(obj, extra_secrets)
    return obj


def collect_secrets_from_auth(auth_config: dict[str, Any] | None) -> list[str]:
    """Extract raw secret strings from an auth config so they can be redacted from outputs."""
    if not auth_config:
        return []
    secrets: list[str] = []
    for key in ("token", "password", "api_key", "api_key_value", "key_value", "secret"):
        val = auth_config.get(key)
        if isinstance(val, str) and len(val) >= 4:
            secrets.append(val)
    username = auth_config.get("username")
    password = auth_config.get("password")
    if isinstance(username, str) and isinstance(password, str) and password:
        raw_basic = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        secrets.append(raw_basic)
    return secrets
