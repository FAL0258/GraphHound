"""URL helpers that tolerate untrusted, templated strings.

Scripts frequently hold f-strings such as ``http://192.168.87.20:{port}/``; feeding
those to ``urlparse(...).port`` raises ``ValueError`` ("Port could not be cast to
integer"). Every parser must survive that, so all port reads go through
:func:`safe_port` and template-looking candidates are ignored by discovery.
"""

from __future__ import annotations

from typing import Any, Optional
from urllib.parse import SplitResult


def safe_port(parsed: Any, default: Optional[int] = None) -> Optional[int]:
    """Return ``parsed.port`` or ``default`` when the port is not numeric."""
    try:
        port = parsed.port
    except ValueError:
        return default
    return default if port is None else port


def looks_like_template(text: str) -> bool:
    """True when a URL/host token still contains an unresolved placeholder."""
    return any(char in str(text) for char in ("{", "}"))


__all__ = ["looks_like_template", "safe_port"]
