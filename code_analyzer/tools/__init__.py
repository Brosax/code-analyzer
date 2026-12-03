"""Native analyzer adapters."""
from __future__ import annotations

from typing import Any

from ..errors import UserError
from .adapter import Adapter, CompileDatabase, OutputBudget, RunContext

# The single registry of supported analyzers, in canonical execution order -- alphabetical, which is
# also the order a manifest written with sorted keys reads back in, so the two cannot disagree.
TOOL_NAMES: tuple[str, ...] = ("cppcheck", "flawfinder", "gcc", "splint")

# LLM scanners are producers, not native binaries: they have no executable to
# probe, no apt package, and no [tools.<name>] configuration section.
LLM_PRODUCERS: tuple[str, ...] = (
    "llm-memory-safety",
    "llm-security",
    "llm-firmware-concurrency",
    "llm-undefined-behavior",
    "llm-resource-error",
    "llm-logic",
)
PRODUCER_ORDER: tuple[str, ...] = TOOL_NAMES + LLM_PRODUCERS


def _registry() -> dict[str, Adapter]:
    # Imported inside the function so that importing ``TOOL_NAMES`` -- which
    # half the package does, including from modules the adapters themselves
    # reach -- never drags in the analyzer implementations.
    from . import cppcheck, flawfinder, gcc, splint

    declared = {module.ADAPTER.name: module.ADAPTER for module in (cppcheck, flawfinder, gcc, splint)}
    return {name: declared[name] for name in TOOL_NAMES}


def adapters() -> dict[str, Adapter]:
    """Every native adapter, keyed and ordered by ``TOOL_NAMES``."""
    global _ADAPTERS
    if _ADAPTERS is None:
        _ADAPTERS = _registry()
    return _ADAPTERS


def adapter(name: str) -> Adapter:
    """The adapter called ``name``.

    The only lookup.  An unknown name is a named error rather than a
    ``KeyError`` from a dictionary index buried outside a ``try``, and rather
    than the silent fallthrough that used to hand any unknown tool to splint.
    """
    try:
        return adapters()[name]
    except KeyError:
        raise UserError(
            f"unknown analyzer {name!r}: supported analyzers are {', '.join(TOOL_NAMES)}"
        ) from None


def configured_executable(name: str, config: dict[str, Any]) -> str:
    """The executable ``name`` is run as: the configuration's, or this host's override of the default.

    ``settings.toml`` ``[analyzers]`` says where a tool lives on this machine
    (a compiler too old on PATH, a build under ``~/.local``).  It replaces
    only the built-in default: a configuration that names an executable
    itself has already answered the question, and a build context -- which
    travels with the evaluation -- never records a host's path.
    """
    from ..config import DEFAULTS
    from ..settings import load_settings

    value = str(config["tools"][name]["executable"])
    if value != DEFAULTS["tools"][name]["executable"]:
        return value
    return load_settings().analyzers.get(name) or value


_ADAPTERS: dict[str, Adapter] | None = None

__all__ = [
    "Adapter",
    "CompileDatabase",
    "OutputBudget",
    "LLM_PRODUCERS",
    "PRODUCER_ORDER",
    "RunContext",
    "TOOL_NAMES",
    "adapter",
    "adapters",
    "configured_executable",
]
