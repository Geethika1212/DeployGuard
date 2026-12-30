"""Safe JSON and YAML parsing utilities."""
from __future__ import annotations

import json
from typing import Any

import yaml


class ParseError(ValueError):
    """Raised when JSON or YAML content cannot be parsed safely."""


def parse_json_or_yaml(
    content: str | bytes,
    preferred_format: str | None = None,
    max_bytes: int = 2 * 1024 * 1024,
) -> tuple[dict[str, Any], str]:
    """Parse OpenAPI JSON or YAML content safely and return (document, detected_format)."""
    raw_bytes = content.encode("utf-8") if isinstance(content, str) else content
    if len(raw_bytes) > max_bytes:
        raise ParseError(
            f"Document size ({len(raw_bytes)} bytes) exceeds limit of {max_bytes} bytes."
        )

    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        raise ParseError("Document is empty.")

    fmt = (preferred_format or "").strip().lower()
    if fmt in ("yml", "yaml"):
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ParseError(f"Invalid YAML syntax: {exc}") from exc
        if not isinstance(doc, dict):
            raise ParseError("YAML document must parse to an object/mapping at the top level.")
        return doc, "yaml"

    if fmt == "json":
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParseError(f"Invalid JSON syntax: {exc}") from exc
        if not isinstance(doc, dict):
            raise ParseError("JSON document must be an object at the top level.")
        return doc, "json"

    # Auto-detect: try JSON first if it starts with '{', otherwise YAML
    if text.startswith("{"):
        try:
            doc = json.loads(text)
            if isinstance(doc, dict):
                return doc, "json"
        except json.JSONDecodeError:
            pass

    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ParseError(f"Unable to parse document as JSON or YAML: {exc}") from exc

    if not isinstance(doc, dict):
        raise ParseError("Document must be a JSON/YAML object at the top level.")
    return doc, "yaml"
