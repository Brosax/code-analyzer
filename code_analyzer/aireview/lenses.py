"""The fifteen lenses: what to look for, for one kind of targeted look.

A lens is a Markdown file with TOML front matter (``aireview/lenses/*.md``)::

    +++
    id = "memory"            # the file's stem
    version = "1.0.0"        # part of the cache key: edit the text, bump it
    contract = "findings"    # or "verdict" (only ``verify``)
    title = "..."
    sfr_catalogue = [...]    # SESIP catalogue names this lens serves
    rule_families = [...]    # tool-finding families it is the natural reviewer for
    symbols = [...]          # identifier substrings that make a function relevant
    requires = ""            # "attacker.physical": only when the ST's attacker is physical
    +++
    guidance ...

The body is guidance only; the answer format and the untrusted-data rule are
appended by the program (contracts.py), so every lens is held to the same
contract.  ``sfr-generic`` carries ``{sfr_id}`` and ``{sfr_text}``, filled with
the Security Target's own wording of the SFR it is used for.

Custom lenses (the page's "custom agents") are the same format, kept in a store
the server names (``use_custom_dir``), with ids ``custom-*`` and the
``findings`` contract only.  They are never chosen automatically -- ``load_all``
and the routing below see the built-ins alone -- only when a review names one
(``lens=``), so the measured automatic review does not change when someone adds
one.  Their version is derived from the file's text, so an edited prompt is a
new reviewer and looks again; and their looks never count towards a file being
已查 (sesip/conclusion.py leaves them out): a prompt anyone can write is not
what clears code.
"""
from __future__ import annotations

import hashlib
import re
import tomllib
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

from ..errors import UserError
from ..sesip.catalogue import BY_NAME

KEYS = {"id", "version", "contract", "title", "sfr_catalogue", "rule_families", "symbols", "requires"}
CONTRACTS = ("verdict", "findings")
MAX_WORDS = 600
VERIFY = "verify"
GENERIC = "sfr-generic"
CUSTOM_PREFIX = "custom-"
CUSTOM_ID = re.compile(r"custom-[a-z0-9][a-z0-9-]{0,40}")
MAX_CUSTOM = 50
MAX_TERMS = 40
MAX_TITLE = 120

_custom_dir: Path | None = None


@dataclass(frozen=True)
class Lens:
    id: str
    version: str
    contract: str
    title: str
    sfr_catalogue: tuple[str, ...]
    rule_families: tuple[str, ...]
    symbols: tuple[str, ...]
    requires: str
    body: str
    sha256: str
    custom: bool = False

    def text(self, *, sfr_id: str = "", sfr_text: str = "") -> str:
        if self.id != GENERIC:
            return self.body
        return self.body.replace("{sfr_id}", sfr_id or "(unnamed SFR)").replace(
            "{sfr_text}", sfr_text or "(the Security Target gives no wording for this SFR)")

    def applies(self, profile_data: dict[str, Any]) -> bool:
        if self.requires == "attacker.physical":
            return bool(profile_data.get("attacker", {}).get("physical"))
        return True

    def matches_symbol(self, name: str) -> bool:
        lowered = name.lower()
        return any(symbol in lowered for symbol in self.symbols)


def is_custom(lens_id: str) -> bool:
    return str(lens_id).startswith(CUSTOM_PREFIX)


def parse_lens(text: str, name: str, *, custom: bool = False) -> Lens:
    parts = text.split("+++")
    if len(parts) < 3 or parts[0].strip():
        raise UserError(f"lens {name}: expected TOML front matter between +++ lines")
    header = tomllib.loads(parts[1])
    body = "+++".join(parts[2:]).strip() + "\n"
    problems = []
    if set(header) != KEYS:
        problems.append(f"keys {sorted(set(header) ^ KEYS)} differ from {sorted(KEYS)}")
    if header.get("id") != name:
        problems.append(f"id {header.get('id')!r} is not the file name {name!r}")
    if header.get("contract") not in CONTRACTS:
        problems.append(f"contract must be one of {CONTRACTS}")
    unknown = [n for n in header.get("sfr_catalogue", []) if n not in BY_NAME]
    if unknown:
        problems.append(f"sfr_catalogue names not in the SESIP catalogue: {unknown}")
    if len(body.split()) > MAX_WORDS:
        problems.append(f"body has {len(body.split())} words (at most {MAX_WORDS})")
    if custom:
        if not CUSTOM_ID.fullmatch(name):
            problems.append(f"a custom lens id is {CUSTOM_PREFIX}<lowercase letters, digits, dashes>")
        if header.get("contract") != "findings":
            problems.append("a custom lens reviews code (contract findings); verify cannot be replaced")
        if header.get("requires"):
            problems.append("a custom lens has no requires condition")
    elif is_custom(name):
        problems.append(f"the {CUSTOM_PREFIX} prefix is kept for custom lenses")
    if problems:
        raise UserError(f"lens {name}: " + "; ".join(problems))
    sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    # A custom lens is edited on the page, by people who will not bump a version: its text is its version.
    version = f"custom.{sha[:12]}" if custom else str(header["version"])
    return Lens(name, version, str(header["contract"]), str(header["title"]),
                tuple(header["sfr_catalogue"]), tuple(header["rule_families"]),
                tuple(s.lower() for s in header["symbols"]), str(header["requires"]), body, sha, custom)


@lru_cache(maxsize=1)
def load_all() -> dict[str, Lens]:
    """The built-in lenses: the only ones automatic routing ever chooses."""
    folder = resources.files("code_analyzer.aireview").joinpath("lenses")
    lenses = {}
    for item in sorted(folder.iterdir(), key=lambda entry: entry.name):
        if item.name.endswith(".md"):
            name = item.name[:-3]
            lenses[name] = parse_lens(item.read_text(encoding="utf-8"), name)
    if VERIFY not in lenses or GENERIC not in lenses:
        raise UserError("the review lenses are incomplete: verify and sfr-generic are required")
    return lenses


def get(lens_id: str) -> Lens:
    lenses = everything()
    if lens_id not in lenses:
        raise UserError(f"no lens {lens_id!r}; known: {', '.join(sorted(lenses))}")
    return lenses[lens_id]


def for_catalogue(name: str) -> Lens:
    """The lens that serves a SESIP catalogue SFR: the catalogue's own assignment first, then any lens
    that lists the SFR, then sfr-generic."""
    entry = BY_NAME.get(name) or {}
    named = load_all().get(str(entry.get("lens", "")))
    if named is not None and named.contract == "findings":
        return named
    for lens in load_all().values():
        if lens.contract == "findings" and name in lens.sfr_catalogue and lens.id != GENERIC:
            return lens
    return get(GENERIC)


def for_family(family: str) -> Lens | None:
    for lens in load_all().values():
        if lens.contract == "findings" and family in lens.rule_families:
            return lens
    return None


def by_symbol(name: str) -> list[Lens]:
    return [lens for lens in load_all().values()
            if lens.contract == "findings" and lens.id != GENERIC and lens.matches_symbol(name)]


# -- custom lenses --------------------------------------------------------------------------------

def use_custom_dir(path: Path | None) -> None:
    """Where custom lenses live (the server sets it from its settings); None: there are none."""
    global _custom_dir  # noqa: PLW0603 -- one store per process, like the built-ins
    _custom_dir = path
    load_custom.cache_clear()


def custom_dir() -> Path | None:
    return _custom_dir


@lru_cache(maxsize=1)
def load_custom() -> dict[str, Lens]:
    """The custom lenses on disk.  A file that no longer parses is left out, never fatal."""
    if _custom_dir is None or not _custom_dir.is_dir():
        return {}
    out = {}
    for path in sorted(_custom_dir.glob(f"{CUSTOM_PREFIX}*.md")):
        try:
            out[path.stem] = parse_lens(path.read_text(encoding="utf-8"), path.stem, custom=True)
        except (UserError, OSError, UnicodeError, tomllib.TOMLDecodeError):
            continue
    return out


def everything() -> dict[str, Lens]:
    return {**load_all(), **load_custom()}


def render(*, lens_id: str, title: str, body: str, symbols: list[str], rule_families: list[str]) -> str:
    """A custom lens file: the header the program writes, the body the person wrote."""
    def toml_list(values: list[str]) -> str:
        return "[" + ", ".join(_toml_str(v) for v in values) + "]"
    header = "\n".join([
        f"id = {_toml_str(lens_id)}", 'version = "1"', 'contract = "findings"', f"title = {_toml_str(title)}",
        "sfr_catalogue = []", f"rule_families = {toml_list(rule_families)}", f"symbols = {toml_list(symbols)}",
        'requires = ""'])
    return f"+++\n{header}\n+++\n{body.strip()}\n"


def _terms(values: list[str] | None) -> list[str]:
    out: list[str] = []
    for value in values or []:
        word = " ".join(str(value).split())[:60]
        if word and word not in out:
            out.append(word)
    return out[:MAX_TERMS]


def save_custom(*, lens_id: str, title: str, body: str, symbols: list[str] | None = None,
                rule_families: list[str] | None = None) -> Lens:
    """Write (or replace) one custom lens after checking it parses exactly as the review will read it."""
    if _custom_dir is None:
        raise UserError("custom lenses are not available here")
    if not CUSTOM_ID.fullmatch(lens_id):
        raise UserError(f"a custom lens id is {CUSTOM_PREFIX}<lowercase letters, digits, dashes>")
    title = " ".join(str(title).split())[:MAX_TITLE]
    if not title:
        raise UserError("a custom lens needs a title")
    if not str(body).strip():
        raise UserError("the prompt is empty")
    if "+++" in body:
        raise UserError("the prompt may not contain +++ (it marks the header)")
    existing = load_custom()
    if lens_id not in existing and len(existing) >= MAX_CUSTOM:
        raise UserError(f"at most {MAX_CUSTOM} custom lenses")
    text = render(lens_id=lens_id, title=title, body=str(body).replace("\r\n", "\n"),
                  symbols=_terms([str(s).lower() for s in symbols or []]), rule_families=_terms(rule_families))
    lens = parse_lens(text, lens_id, custom=True)
    _custom_dir.mkdir(parents=True, exist_ok=True)
    temp = _custom_dir / f".{lens_id}.md.tmp"
    temp.write_text(text, encoding="utf-8")
    temp.replace(_custom_dir / f"{lens_id}.md")
    load_custom.cache_clear()
    return lens


def delete_custom(lens_id: str) -> None:
    if _custom_dir is None or not CUSTOM_ID.fullmatch(lens_id):
        raise UserError(f"no custom lens {lens_id!r}")
    path = _custom_dir / f"{lens_id}.md"
    if not path.is_file():
        raise UserError(f"no custom lens {lens_id!r}")
    path.unlink()
    load_custom.cache_clear()


def new_custom_id(title: str) -> str:
    """``custom-<slug of the title>`` when the title has ASCII words, else ``custom-<n>``; never one taken."""
    taken = set(load_custom())
    slug = re.sub(r"[^a-z0-9]+", "-", str(title).lower()).strip("-")[:30].strip("-")
    stem = f"{CUSTOM_PREFIX}{slug}" if slug else CUSTOM_PREFIX.rstrip("-")
    if slug and stem not in taken:
        return stem
    n = 1
    while f"{stem}-{n}" in taken:
        n += 1
    return f"{stem}-{n}"


def _toml_str(value: str) -> str:
    out = ['"']
    for char in value:
        if char in ('"', "\\"):
            out.append("\\" + char)
        elif ord(char) < 0x20 or char == "\x7f":
            out.append(f"\\u{ord(char):04x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)
