"""The page's words in Chinese, English and Spanish.

The Chinese sentence is the key, gettext style: code keeps reading as it did and a missing English or
Spanish entry falls back to the Chinese instead of to a bare key.  An entry is a template with
``{name}`` placeholders, or a ``{"one": ..., "other": ...}`` pair chosen by the ``n`` argument where a
count changes the words.  Everything else on the page -- paths, function names, tool messages, what the
model wrote -- is data and is never passed through here.

``tests/test_i18n.py`` checks that every key used in the code has an entry in every language with the
same placeholders, for this catalogue and for the page's own (``web/static/i18n.json``).
"""
from __future__ import annotations

from typing import Any

from .en import EN
from .es import ES

LANGS = ("zh", "en", "es")
DEFAULT = "zh"
CATALOG: dict[str, dict[str, Any]] = {"en": EN, "es": ES}
_SEP = {"zh": "、", "en": ", ", "es": ", "}


def norm(lang: object) -> str:
    """A language the page knows, from whatever the request said ("en-US", "ES", "", None...)."""
    text = str(lang or "").strip().lower()[:2]
    return text if text in LANGS else DEFAULT


def tr(lang: str, key: str, /, **values: Any) -> str:
    """``key`` in ``lang`` with ``values`` filled in (any name works as a placeholder, ``lang`` included)."""
    entry: Any = CATALOG.get(lang, {}).get(key, key) if lang != "zh" else key
    if isinstance(entry, dict):
        entry = entry["one"] if values.get("n") == 1 else entry["other"]
    return entry.format(**values) if values else entry


def join(lang: str, items: list[str]) -> str:
    """A list inside a sentence: 甲、乙 / a, b."""
    return _SEP.get(lang, "、").join(item for item in items if item)
