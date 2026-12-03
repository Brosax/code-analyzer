"""Shared pytest configuration.

Keeps the package importable under a bare ``pytest`` invocation (which does
not put the repository root on ``sys.path``) and the shared ``helpers``
module importable regardless of the invocation directory.

It also keeps the suite honest about the provider.  Free text now routes to a
model by default, so without a seam "691 tests green" would quietly mean
"green on a machine whose GPU host happened to be up" -- and on a machine
where it is down, a blackholed endpoint costs 30 seconds per call.  The
autouse fixture below switches the model lane off and stubs the one function
that would reach it.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

_TESTS_DIR = Path(__file__).parent
for _entry in (str(_TESTS_DIR.parent), str(_TESTS_DIR)):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)


@pytest.fixture(autouse=True)
def no_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test opens a socket to a model unless it says so.

    Two mechanisms, because either alone leaves a hole.  ``CODE_ANALYZER_NO_MODEL``
    makes ``propose.gate`` refuse before anything connects, which covers code
    that calls the gate directly.  The stub on ``propose.propose`` covers the
    TUI, whose ``_propose_worker`` imports it inside the function -- so a
    module-attribute patch really is what it resolves.

    Deliberately NOT patched: ``propose.gate``.  ``propose()`` resolves it as a
    module global, so patching it would hijack the very tests that check the
    gate's own behaviour.
    """
    monkeypatch.setenv("CODE_ANALYZER_NO_MODEL", "1")

    from code_analyzer.llm import propose as propose_module

    def refused(utterance: str, config: object, **_kwargs: object) -> object:
        return propose_module.Proposal(
            "skipped", "CODE_ANALYZER_NO_MODEL=1 已关闭模型通道（测试）",
            model=str((config or {}).get("llm", {}).get("model") or None) if isinstance(config, dict) else None,
        )

    monkeypatch.setattr(propose_module, "propose", refused)


@pytest.fixture(autouse=True)
def private_home(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Nothing a test does lands in the operator's ~/.code-analyzer.

    Before this, the TUI tests wrote 612 session journals into the real
    sessions directory, where they were indistinguishable from real use.
    """
    home = tmp_path_factory.mktemp("code-analyzer-home")
    monkeypatch.setenv("CODE_ANALYZER_HOME", str(home))
    monkeypatch.setenv("CODE_ANALYZER_ASK_ROOT", str(home / "ask"))
    from code_analyzer import journal

    monkeypatch.setattr(journal, "SESSIONS_DIRECTORY", home / "sessions")
    return home


@pytest.fixture
def provider_lane_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """Opt back in: for the tests that exercise the gate's own refusals.

    They still never reach a live provider -- they point at an unconfigured or
    a closed endpoint -- but they need ``gate`` to get past the env switch.
    """
    monkeypatch.delenv("CODE_ANALYZER_NO_MODEL", raising=False)


# A compiler that analyses nothing and says so in valid SARIF.  `gcc` is the one analyzer every
# machine already has in some version: 9 on the development host (too old, the run would be partial),
# 13 on CI (it would really compile the fixtures), none in a slim container.  With this first on PATH
# the suite means the same thing on all three; the tests about GCC itself name their own executable.
FAKE_GCC = """#!/bin/sh
case "$1" in
  --version) echo "gcc (test double) 13.2.0"; exit 0 ;;
  --help) echo "Usage: gcc [options] file... -fanalyzer -fdiagnostics-format=sarif-stderr"; exit 0 ;;
esac
printf '%s\\n' '{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "GNU C17", "rules": []}}, "results": []}]}' >&2
"""


@pytest.fixture(scope="session")
def fake_gcc_directory(tmp_path_factory: pytest.TempPathFactory) -> Path:
    directory = tmp_path_factory.mktemp("fake-gcc")
    script = directory / "gcc"
    script.write_text(FAKE_GCC, encoding="utf-8")
    script.chmod(0o755)
    return directory


@pytest.fixture(autouse=True)
def fake_gcc(monkeypatch: pytest.MonkeyPatch, fake_gcc_directory: Path) -> Path:
    """Every run in the suite finds the same `gcc`, whatever the machine has installed."""
    monkeypatch.setenv("PATH", f"{fake_gcc_directory}{os.pathsep}{os.environ.get('PATH', '')}")
    return fake_gcc_directory / "gcc"
