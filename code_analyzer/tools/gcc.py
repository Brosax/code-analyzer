"""GCC's static analyzer (``-fanalyzer``), one translation unit at a time.

The analyzer is a pass of the compiler, so a unit is analysed only when it
compiles: a header that cannot be found ends the unit before any analysis.
That is the same position Splint is in, and the unit record carries the same
words (``analysis_reached``, ``failure_class``, ``missing_includes``) so the
build-context loop, the conclusion page and the flow panel read both alike.

The native report is SARIF 2.1.0.  GCC 13 can only write it next to the
working directory (``sarif-file``) or to stderr; the working directory is the
source tree, which a run never writes into, so the report is taken from
stderr.  A compiler that stops early prints one line of prose after the JSON
("compilation terminated."); the report is the first JSON object, whatever
surrounds it.

Only ``-Wanalyzer-*`` results are findings.  The compiler's ordinary warnings
stay in the report and are counted on the unit; its errors are diagnostics --
they say the unit was not analysed, not that the code has a defect.  C only:
the analyzer does not support C++.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Mapping, Sequence

from ..compile_db import arguments
from ..control import CANCELLED, RUN, SKIP_PRODUCER, SKIP_UNIT
from ..process import run_process
from ..runlog import error_excerpt
from ..status import aggregate_units, counts
from .adapter import Adapter, RunContext
from .common import (
    announce_never_ran,
    attach_artifacts,
    effective_units,
    output_room,
    unit_outcome,
)
from .splint import matching_overrides

ANALYZER_RULE_PREFIX = "-Wanalyzer-"
MAX_MISSING_INCLUDES = 200
MAX_NAMED_INCLUDES = 20
# Failure classes a different build context can change.
RECONFIGURABLE_CLASSES = frozenset({"include", "configuration", "parsing"})

_MISSING_INCLUDE = re.compile(r"^(.+?): No such file or directory\s*$")
_ERROR_DIRECTIVE = re.compile(r"^#error\s*(.*)$")
_VERSION = re.compile(r"\b(\d+\.\d+(?:\.\d+)?)\b")


def build_flags(build: Mapping[str, Any], relative: str | None = None) -> list[str]:
    """The ``[build]`` flags a source-only translation unit receives."""
    include = list(build["include"])
    system = list(build["system_include"])
    define = list(build["define"])
    undefine = list(build["undefine"])
    if relative is not None:
        for override in matching_overrides(build, relative):
            include.extend(override.get("include") or [])
            system.extend(override.get("system_include") or [])
            define.extend(override.get("define") or [])
            undefine.extend(override.get("undefine") or [])
    flags = [f"-I{x}" for x in include]
    for directory in system:
        flags.extend(["-isystem", str(directory)])
    return [*flags, *(f"-D{x}" for x in define), *(f"-U{x}" for x in undefine)]


def compile_flags(entry: Mapping[str, Any]) -> list[str]:
    """What a compilation command says about preprocessing and the language, and nothing else.

    Include paths are made absolute against the entry's directory because the
    unit runs from the source root.  Target, optimisation and warning options
    are left behind: they belong to the project's compiler, which this one may
    not be.
    """
    args = arguments(dict(entry))[1:]
    directory = Path(str(entry["directory"]))

    def absolute(value: str) -> str:
        path = Path(value)
        return str((path if path.is_absolute() else directory / path).resolve())

    result: list[str] = []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in {"-I", "-isystem", "-iquote", "-include"} and index + 1 < len(args):
            result.extend([arg, absolute(args[index + 1])])
            index += 2
            continue
        prefix = next((p for p in ("-isystem", "-iquote", "-I") if arg.startswith(p) and len(arg) > len(p)), None)
        if prefix:
            result.extend([prefix, absolute(arg[len(prefix):])])
        elif arg in {"-D", "-U"} and index + 1 < len(args):
            result.append(arg + args[index + 1])
            index += 1
        elif arg.startswith(("-D", "-U", "-std=")) and len(arg) > 2:
            result.append(arg)
        index += 1
    return result


def unit_argv(executable: str, flags: Sequence[str], relative: str) -> list[str]:
    """The one argv contract, shared by the run, the re-run and the canary.

    ``-S -o /dev/null``: the analyzer runs inside the compiler proper, so
    nothing needs assembling and nothing is written anywhere.
    """
    return [
        executable, "-fanalyzer", "-fdiagnostics-format=sarif-stderr", *flags,
        "-S", "-o", os.devnull, "./" + relative,
    ]


def read_report(text: str) -> tuple[dict[str, Any] | None, str | None]:
    """The SARIF document in a unit's stderr: ``(document, reason it is not one)``."""
    decoder = json.JSONDecoder()
    position = 0
    while True:
        position = text.find("{", position)
        if position < 0:
            return None, "GCC wrote no SARIF report"
        if position == 0 or text[position - 1] == "\n":
            try:
                document, _end = decoder.raw_decode(text, position)
            except json.JSONDecodeError:
                position += 1
                continue
            return validate_document(document)
        position += 1


def validate_document(document: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(document, dict) or document.get("version") != "2.1.0":
        return None, "GCC report is not SARIF 2.1.0"
    runs = document.get("runs")
    if not isinstance(runs, list) or not all(isinstance(run, dict) for run in runs):
        return None, "invalid GCC SARIF: runs must be an array of objects"
    for run in runs:
        results = run.get("results", [])
        if not isinstance(results, list) or not all(isinstance(result, dict) for result in results):
            return None, "invalid GCC SARIF: results must be an array of objects"
        for result in results:
            locations = result.get("locations", [])
            if not isinstance(locations, list) or not all(isinstance(location, dict) for location in locations):
                return None, "invalid GCC SARIF: locations must be an array of objects"
    return document, None


def without_contents(document: dict[str, Any]) -> dict[str, Any]:
    """The report minus the copy of every source file GCC embeds in it.

    GCC 13 writes each analysed file whole into ``artifacts[].contents``.
    The file is already in the inventory, hashed; a report that carries it
    verbatim would carry the whole client file into every place a report
    goes.  The raw stderr keeps it, and the shareable export withholds that
    file.  The one-line ``snippet`` of each location stays, exactly as
    Flawfinder's SARIF carries one per result.
    """
    for run in document.get("runs") or []:
        for artifact in run.get("artifacts") or []:
            if isinstance(artifact, dict):
                artifact.pop("contents", None)
    return document


def results_of(document: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [result for run in document.get("runs") or [] for result in run.get("results") or []]


def message_of(result: Mapping[str, Any]) -> str:
    message = result.get("message")
    return str(message.get("text", "")) if isinstance(message, dict) else str(message or "")


def is_error(result: Mapping[str, Any]) -> bool:
    """A result that stopped the compilation: GCC names these by level, or by kind when it gives no level."""
    return result.get("level") == "error" or str(result.get("ruleId") or "") in {"error", "fatal error", "sorry", "internal compiler error"}


def is_finding(result: Mapping[str, Any]) -> bool:
    return str(result.get("ruleId") or "").startswith(ANALYZER_RULE_PREFIX)


def diagnose(document: Mapping[str, Any] | None) -> dict[str, Any]:
    """One unit's report as the facts a reconfiguration needs: counts and identifiers, never a source line."""
    results = results_of(document) if document else []
    errors = [message_of(result) for result in results if is_error(result)]
    missing: dict[str, None] = {}
    directives: dict[str, None] = {}
    other = 0
    for text in errors:
        header = _MISSING_INCLUDE.match(text)
        directive = _ERROR_DIRECTIVE.match(text)
        if header:
            missing.setdefault(header.group(1).strip(), None)
        elif directive:
            directives.setdefault(directive.group(1).strip()[:200], None)
        else:
            other += 1
    findings = sum(1 for result in results if is_finding(result))
    return {
        "category": None,
        "first_error": errors[0][:300] if errors else "",
        "missing_includes": list(missing)[:MAX_MISSING_INCLUDES],
        "error_directives": list(directives)[:20],
        "parse_errors": other,
        "reserved_name_warnings": 0,
        "errors": len(errors),
        "findings": findings,
        "compiler_warnings": sum(1 for result in results if not is_error(result) and not is_finding(result)),
    }


def classify_failure(valid: bool, diagnosis: Mapping[str, Any]) -> str:
    """One word for why the unit analysed nothing; the vocabulary is Splint's."""
    if not valid:
        return "tool"
    if diagnosis["missing_includes"]:
        return "include"
    if diagnosis["error_directives"]:
        return "configuration"
    if diagnosis["parse_errors"]:
        return "parsing"
    return "tool"


def explain_failure(failure_class: str | None, diagnosis: Mapping[str, Any], exit_code: int | None) -> str:
    if failure_class == "include":
        names = list(diagnosis["missing_includes"])
        shown = ", ".join(names[:5]) + (f", …(+{len(names) - 5})" if len(names) > 5 else "")
        return f"compilation failed: {len(names)} missing include(s): {shown}"
    if failure_class == "configuration":
        return f"compilation failed: #error {diagnosis['error_directives'][0]}"[:300]
    if failure_class == "parsing":
        return f"compilation failed: {diagnosis['errors']} error(s): {diagnosis['first_error']}"[:300]
    return f"unexpected exit status {exit_code}"


def _unstarted(unit_id: str, relative: str, state: str, reason: str, evidence_context: str, attempt: int) -> dict[str, Any]:
    return {
        "id": unit_id, "status": state, "input_files": [relative], "valid_report": False,
        "reason": reason, "evidence_context": evidence_context, "artifacts": [],
        "analysis_reached": False, "failure_class": None, "attempt": attempt,
    }


def plan_units(
    source: Path, run_dir: Path, inventory: Sequence[Mapping[str, Any]], filtered_db: Sequence[Mapping[str, Any]],
    config: Mapping[str, Any], *, only_files: Sequence[str] | None = None, attempt: int = 1,
) -> list[tuple[str, str, list[str], str]]:
    """``(unit id, file, flags, evidence context)`` for every C file, or for ``only_files`` of them.

    The flags are part of a unit's identity, so the same file under a
    different build context is a different unit in a different directory.
    """
    c_files = [str(item["path"]) for item in inventory if Path(str(item["path"])).suffix.lower() == ".c"]
    by_file: dict[str, list[Mapping[str, Any]]] = {}
    for entry in filtered_db:
        try:
            relative = Path(str(entry["file"])).resolve().relative_to(source.resolve()).as_posix()
        except ValueError:
            continue
        if relative in c_files:
            by_file.setdefault(relative, []).append(entry)
    build = config["build"]
    standard = [f"-std={build['c_standard']}"] if build.get("c_standard") else []
    selected = c_files if only_files is None else [relative for relative in c_files if relative in set(only_files)]
    plans: list[tuple[str, str, list[str], str]] = []
    for relative in selected:
        entries = by_file.get(relative)
        configurations = [compile_flags(entry) for entry in entries] if entries else [[*standard, *build_flags(build, relative)]]
        seen: set[str] = set()
        for flags in configurations:
            unit_id = unit_identity(relative, flags)
            if unit_id in seen:
                continue
            seen.add(unit_id)
            if attempt > 1 and (run_dir / "tools" / "gcc" / unit_id).exists():
                unit_id = f"{unit_id}-a{attempt}"
            plans.append((unit_id, relative, list(flags), "build-aware" if entries else "source-only"))
    return plans


def unit_identity(relative: str, flags: Sequence[str]) -> str:
    fingerprint = hashlib.sha256((relative + "\0" + "\0".join(flags)).encode()).hexdigest()[:12]
    safe = "".join(char if char.isalnum() or char in "._-" else "_" for char in relative.replace("/", "__").replace("\\", "__"))
    return f"{safe[:80]}-{fingerprint}"


def run(
    executable: str, ctx: RunContext, *, only_files: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Compile every C file of the inventory (or ``only_files`` of them, on a re-run) under the analyzer."""
    source, run_dir, config = ctx.source, ctx.run_dir, ctx.config
    settings = config["tools"]["gcc"]
    c_files = [str(item["path"]) for item in ctx.inventory if Path(str(item["path"])).suffix.lower() == ".c"]
    plans = plan_units(source, run_dir, ctx.inventory, ctx.compile_db.entries, config,
                       only_files=only_files, attempt=ctx.attempt)
    total = max(1, len(plans))
    deadline = time.monotonic() + float(settings["total_timeout_seconds"])
    per_tu = float(settings["tu_timeout_seconds"])
    grace = float(config["run"]["termination_grace_seconds"])
    heartbeat_seconds = float(settings["heartbeat_seconds"])
    stop = threading.Event()

    def is_cancelled() -> bool:
        return stop.is_set() or ctx.cancelled()

    def execute(index: int, plan: tuple[str, str, list[str], str]) -> dict[str, Any]:
        unit_id, relative, flags, evidence_context = plan
        if is_cancelled():
            return _unstarted(unit_id, relative, "interrupted", "run interrupted", evidence_context, ctx.attempt)
        action = ctx.control.checkpoint("static", "gcc", unit_id) if ctx.control is not None else RUN
        if action == CANCELLED:
            stop.set()
            return _unstarted(unit_id, relative, "interrupted", "run interrupted", evidence_context, ctx.attempt)
        if action in {SKIP_PRODUCER, SKIP_UNIT}:
            return _unstarted(unit_id, relative, "unscheduled", "skipped by operator", evidence_context, ctx.attempt)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return _unstarted(unit_id, relative, "unscheduled", "total budget exhausted", evidence_context, ctx.attempt)
        directory = run_dir / "tools" / "gcc" / unit_id
        directory.mkdir(parents=True, exist_ok=True)
        stdout, stderr, report = directory / "stdout.raw", directory / "stderr.raw", directory / "report.sarif"
        unit_timeout = min(per_tu, max(0.001, remaining))
        argv = unit_argv(executable, flags, relative)
        facts = {"index": index, "total": total, "label": relative, "path": relative}
        ctx.unit_event(unit_id, "started", "analysing", (index - 1) / total, data={
            **facts, "argv": argv, "cwd": str(source), "timeout_seconds": round(unit_timeout, 3),
            "attempt": ctx.attempt, "evidence_context": evidence_context,
        })

        def beat(elapsed: float) -> None:
            ctx.unit_event(
                unit_id, "heartbeat", f"heartbeat; elapsed {elapsed:.1f}s; unit timeout {unit_timeout:.1f}s", None,
                data={**facts, "elapsed": round(elapsed, 1), "timeout_seconds": round(unit_timeout, 1)},
            )

        # stderr is the report itself: stored, never streamed line by line.
        process = run_process(
            argv, source, stdout, stderr, unit_timeout, grace,
            heartbeat=beat, heartbeat_seconds=heartbeat_seconds, cancelled=is_cancelled,
            max_output_bytes=output_room(ctx.output_budget),
        )
        if ctx.output_budget is not None:
            ctx.output_budget.spend(process)
        try:
            text = stderr.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        document, reason = read_report(text)
        valid = document is not None
        if not valid:
            first = next((line.strip() for line in text.splitlines() if line.strip()), "")
            reason = f"{reason}: {first[:200]}" if first else reason
        report.unlink(missing_ok=True)
        if valid:
            # The .sarif name is only given to what passed the contract.
            report.write_text(json.dumps(without_contents(document), ensure_ascii=False), encoding="utf-8")
        diagnosis = diagnose(document)
        # A report is not an analysis: a unit that stopped at its first
        # #include still writes valid SARIF.  The analyzer ran only when the
        # compiler finished without an error.
        reached = valid and process.exit_code == 0 and not diagnosis["errors"]
        killed = process.timed_out or process.interrupted
        failure_class = None if reached or killed else classify_failure(valid, diagnosis)
        diagnosis["category"] = failure_class
        state, reason = unit_outcome(
            process, valid, reached, reason, explain_failure(failure_class, diagnosis, process.exit_code),
        )
        missing = diagnosis["missing_includes"]
        unit = {
            "id": unit_id, "status": state, "input_files": [relative], "valid_report": valid,
            "process": process.as_dict(), "reason": reason, "evidence_context": evidence_context,
            "analysis_reached": reached and not killed,
            "failure_class": failure_class,
            "missing_includes": missing[:MAX_NAMED_INCLUDES],
            "missing_includes_more": max(0, len(missing) - MAX_NAMED_INCLUDES),
            "attempt": ctx.attempt,
            "diagnosis": diagnosis,
        }
        attach_artifacts(unit, directory, run_dir)
        ctx.unit_event(unit_id, state, f"{state} in {process.duration_seconds:.2f}s", index / total, data={
            **facts, "duration_seconds": process.duration_seconds, "exit_code": process.exit_code,
            "reason": reason, "failure_class": failure_class, "missing_includes": missing[:MAX_NAMED_INCLUDES],
            "analysis_reached": unit["analysis_reached"], "valid_report": valid, "attempt": ctx.attempt,
            "findings": diagnosis["findings"], "dir": str(directory.relative_to(run_dir)),
            "error_excerpt": error_excerpt(reason or "") if state != "completed" else None,
        })
        if process.interrupted:
            stop.set()
        return unit

    units: list[dict[str, Any]] = []
    jobs = min(int(settings["jobs"]), total)
    if jobs == 1:
        units = [execute(index, plan) for index, plan in enumerate(plans, 1)]
    else:
        with ThreadPoolExecutor(max_workers=jobs, thread_name_prefix="gcc") as executor:
            try:
                units = list(executor.map(execute, range(1, len(plans) + 1), plans))
            except KeyboardInterrupt:
                stop.set()
                raise
    announce_never_ran(ctx.unit_event, units, total)

    valid_files = {unit["input_files"][0] for unit in units if unit.get("valid_report")}
    reached_files = {unit["input_files"][0] for unit in units if unit.get("analysis_reached")}
    attempted_files = {unit["input_files"][0] for unit in units if "process" in unit}
    effective_total = len(c_files)
    return {
        "requested": True,
        "status": aggregate_units(units, applicable=bool(plans)),
        "jobs": jobs,
        "units": units,
        "valid_reports": sum(bool(unit.get("valid_report")) for unit in units),
        "coverage": {
            "metric": "tu_report_coverage", "covered": len(valid_files), "total": len(c_files),
            "attempted": len(attempted_files), "analyzed": len(valid_files), "excluded": 0,
            "effective_total": effective_total,
            "ratio": len(valid_files) / effective_total if effective_total else None,
            "analysis_reached": len(reached_files),
            "analysis_ratio": len(reached_files) / effective_total if effective_total else None,
        },
        "unit_counts": counts(units),
    }


def reconfigurable(record: Mapping[str, Any]) -> list[str]:
    """The effective units a different build context could rescue."""
    return [
        str(unit["id"]) for unit in effective_units(record.get("units") or [])
        if unit.get("status") in {"partial", "failed"} and not unit.get("analysis_reached")
        and unit.get("failure_class") in RECONFIGURABLE_CLASSES
    ]


def stale_files(
    record: Mapping[str, Any], source: Path, run_dir: Path, inventory: Sequence[Mapping[str, Any]],
    filtered_db: Sequence[Mapping[str, Any]], config: Mapping[str, Any],
) -> list[str]:
    """Files whose failed unit ran under flags the current build context no longer gives.

    A patch approved for another tool changes the context for this one too;
    the failed units it could rescue are the ones whose identity moved.
    """
    failed = {
        str(unit["input_files"][0]): str(unit["id"])
        for unit in effective_units(record.get("units") or [])
        if str(unit["id"]) in set(reconfigurable(record)) and unit.get("input_files")
    }
    if not failed:
        return []
    current = {relative: unit_id for unit_id, relative, _flags, _context in
               plan_units(source, run_dir, inventory, filtered_db, config, only_files=list(failed))}
    return sorted(relative for relative, unit_id in failed.items()
                  if relative in current and not unit_id.startswith(current[relative]))


# --- the adapter ------------------------------------------------------------


def _run(executable: str, ctx: RunContext) -> dict[str, Any]:
    return run(executable, ctx)


def _rerun(executable: str, ctx: RunContext, files: Sequence[str]) -> dict[str, Any]:
    """Re-run only ``files`` under ``ctx.config`` (already patched) as attempt ``ctx.attempt``."""
    return run(executable, ctx, only_files=list(files))


def _parse(source: Path, run_dir: Path, execution: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    from ..review import _parse_gcc_units  # late-bound; see cppcheck._parse

    return _parse_gcc_units(source, run_dir, execution)


def _severity(raw: str, _scale: str | None = None) -> str:
    return {"error": "high", "warning": "medium", "note": "info", "none": "unknown"}.get(str(raw or "").strip().lower(), "unknown")


def _canary(executable: str, root: Path) -> tuple[bool, str | None]:
    completed = subprocess.run(
        unit_argv(executable, [], "canary.c"), cwd=root, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, shell=False,
    )
    text = completed.stderr.decode("utf-8", errors="replace")
    document, reason = read_report(text)
    if document is None:
        first = next((line.strip() for line in text.splitlines() if line.strip()), "")
        return False, f"{reason}: {first[:200]}" if first else reason
    if completed.returncode != 0:
        return False, f"canary did not compile (exit {completed.returncode})"
    return True, None


def _reported_version(text: str) -> str | None:
    first = text.strip().splitlines()[0] if text.strip() else ""
    # "gcc (Ubuntu 13.2.0-23ubuntu4) 13.2.0": the version is the last number on the line.
    found = _VERSION.findall(first)
    return found[-1] if found else None


ADAPTER = Adapter(
    name="gcc",
    run=_run,
    parse=_parse,
    severity=_severity,
    version_argv=lambda executable: [executable, "--version"],
    reported_version=_reported_version,
    # `gcc --help` lists neither option, so the canary is what decides.
    required_capabilities=("-fanalyzer", "-fdiagnostics-format=sarif-stderr"),
    canary=_canary,
    apt_package="gcc libc6-dev",
    rerun=_rerun,
    reconfigurable=reconfigurable,
    stale=stale_files,
    translation_units=True,
)
