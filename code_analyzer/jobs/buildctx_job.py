"""Build context, driven from the conversation: diagnose, propose a patch, apply it on a click.

The pieces are the proven ones from build_context.py -- the per-unit diagnosis
the adapters record, the deterministic ``infer_patch``, ``validate_config``
underneath ``ConfigPatch.apply``, the Splint probe on a dozen failed units --
without the old in-run loop that stopped a scan and waited for a decision.
Here each step is a separate, visible act:

* ``diagnose`` reads counts from the last call's evidence (no process runs);
* ``propose`` infers a patch, probes it, stores it as ``buildctx/patches/P-n.json``
  and returns an approval card -- nothing is applied;
* ``apply`` (only after a human click on that card) writes the next build
  context version, re-runs only the units that failed, merges the new attempt
  into the call's evidence (old units are marked superseded, never
  overwritten), and rebuilds the list.  No model call anywhere in the loop.
"""
from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

from ..build_context import (
    ConfigPatch,
    PatchItem,
    diagnose_units,
    infer_patch,
    probe_patch,
    select_probe_files,
    write_round,
    write_stubs,
)
from ..compile_db import filter_database, resolve_compile_db
from ..errors import UserError
from ..evidence.analyze import current_buildctx, reindex, static_config
from ..evidence.buildctx_schema import buildctx_sha, buildctx_text
from ..evidence.workspace import Workspace, _atomic
from ..persist import json_bytes
from ..tools import (
    CompileDatabase,
    OutputBudget,
    RunContext,
    adapter,
    configured_executable,
)
from ..tools.common import merge_attempt

RECONFIGURABLE = ("splint", "cppcheck", "gcc")
PROBE_UNITS = 12


def last_call(workspace: Workspace) -> tuple[dict[str, Any], Path]:
    calls = [r for r in workspace.ledger.of("call_finished") if r.get("run_dir") and r.get("exit_code") != 130]
    if not calls:
        raise UserError("no tool run yet; run_tools first")
    return calls[-1], workspace.root / calls[-1]["run_dir"]


def _evidence(run_dir: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    inventory = json.loads((run_dir / "inputs" / "source-inventory.json").read_text(encoding="utf-8"))
    return manifest, [item for item in inventory.get("files") or [] if isinstance(item, dict)]


def diagnose(workspace: Workspace) -> dict[str, Any]:
    """Counts only: which units failed and why, which headers are missing and where they could be."""
    _, run_dir = last_call(workspace)
    manifest, inventory = _evidence(run_dir)
    out: dict[str, Any] = {}
    for tool in RECONFIGURABLE:
        record = manifest.get("tools", {}).get(tool)
        if not isinstance(record, dict) or not record.get("units"):
            continue
        diagnosis = diagnose_units(record, inventory, tool=tool)
        out[tool] = {
            **diagnosis.counts, "classes": diagnosis.classes,
            "top_missing": [{"header": h.name, "units": h.units, "kind": h.kind, "candidates": list(h.candidates[:3])}
                            for h in diagnosis.missing_headers[:12]],
            "error_directives": len(diagnosis.error_directives),
        }
    return out


def propose(workspace: Workspace, tool: str = "splint") -> dict[str, Any]:
    """Infer and probe a patch; store it; return what the approval card shows."""
    if tool not in RECONFIGURABLE:
        raise UserError(f"build context patches apply to {' or '.join(RECONFIGURABLE)}")
    call, run_dir = last_call(workspace)
    manifest, inventory = _evidence(run_dir)
    record = manifest.get("tools", {}).get(tool)
    if not isinstance(record, dict) or not record.get("units"):
        raise UserError(f"{tool} did not run in {call['call_id']}")
    diagnosis = diagnose_units(record, inventory, tool=tool)
    if not diagnosis.units_failed:
        return {"patch": None, "reason": f"no {tool} unit failed for lack of build context"}
    config = static_config(current_buildctx(workspace), output_root=run_dir.parent)
    number = len(workspace.ledger.of("patch_proposed")) + 1
    round_index = 100 + number   # rounds above any the old in-run loop recorded
    patch = infer_patch(diagnosis, config, source=workspace.source, round=round_index)
    if not patch.items:
        return {"patch": None, "reason": "nothing the tree proves could fix the failed units; "
                                         "a compilation database or the vendor's defines are needed"}
    preselected = [index for index, item in enumerate(patch.items) if item.preselected]
    probe = None
    executable = shutil.which(str(record.get("executable") or configured_executable(tool, config)))
    if tool == "splint" and preselected and executable:
        sample = select_probe_files(diagnosis, record, PROBE_UNITS)
        try:
            trial = patch.apply(config, run_dir, workspace.source, preselected)
            probe = probe_patch(executable, workspace.source, run_dir, trial, sample, round=round_index)
        except UserError as error:
            probe = {"sampled": 0, "reached_before": 0, "reached_after": 0, "error": str(error)}
        probe = {k: v for k, v in probe.items() if k != "per_file"}
    write_round(run_dir, round_index, diagnosis=diagnosis.as_dict(), patch=patch.as_dict(), probe=probe)
    document = {"patch_id": f"P-{number}", "tool": tool, "call_id": call["call_id"], "round": round_index,
                "items": [item.as_dict() for item in patch.items], "labels": [item.label() for item in patch.items],
                "preselected": preselected, "probe": probe, "failed_units": diagnosis.units_failed,
                "buildctx_sha": buildctx_sha(current_buildctx(workspace))}
    data = json_bytes(document)
    directory = workspace.root / "buildctx" / "patches"
    directory.mkdir(parents=True, exist_ok=True)
    _atomic(directory / f"P-{number}.json", data)
    sha = hashlib.sha256(data).hexdigest()
    workspace.ledger.append("patch_proposed", patch_id=f"P-{number}", tool=tool, sha256=sha, items=len(patch.items),
                            preselected=len(preselected), probe=probe)
    return {"patch": document, "sha256": sha}


def apply(workspace: Workspace, patch_id: str, selected: list[int], *, progress: Any = lambda _l: None,
          cancelled: Any = lambda: False) -> dict[str, Any]:
    """Apply an approved patch: new build context version, re-run the failed units, rebuild the list."""
    document = json.loads((workspace.root / "buildctx" / "patches" / f"{patch_id}.json").read_text(encoding="utf-8"))
    if document["buildctx_sha"] != buildctx_sha(current_buildctx(workspace)):
        raise UserError(f"{patch_id} was proposed against an older build context; propose again")
    call, run_dir = last_call(workspace)
    if call["call_id"] != document["call_id"]:
        raise UserError(f"{patch_id} belongs to {document['call_id']}, not the latest run; propose again")
    tool = document["tool"]
    patch = ConfigPatch(document["round"], [PatchItem(**item) for item in document["items"]])
    config = static_config(current_buildctx(workspace), output_root=run_dir.parent)
    patched = patch.apply(config, run_dir, workspace.source, selected)
    stubs = patch.selected_stubs(selected)
    if stubs:
        write_stubs(run_dir, document["round"], stubs, run_id=run_dir.name)
    context = {"build": patched["build"], "tools": patched["tools"]}
    number, sha = workspace.save_version("buildctx", buildctx_text(context))
    workspace.ledger.append("buildctx_version", version=number, sha256=buildctx_sha(context), by=f"patch {patch_id}")
    manifest, inventory = _evidence(run_dir)
    record = manifest["tools"][tool]
    diagnosis = diagnose_units(record, inventory, tool=tool)
    files = sorted({f for unit in record.get("units") or [] if str(unit.get("id")) in set(diagnosis.failed_unit_ids)
                    for f in unit.get("input_files") or []})
    attempt = document["round"] + 1
    progress(f"{tool}: re-running {len(files)} failed file(s) with build context v{number}")
    merged = _rerun(workspace, run_dir, manifest, inventory, tool, patched, files, attempt,
                    progress=progress, cancelled=cancelled)
    after = diagnose_units(merged, inventory, tool=tool)
    outcome = {"patch_id": patch_id, "tool": tool, "buildctx_version": number, "rerun_files": len(files),
               "failed_before": diagnosis.units_failed, "failed_after": after.units_failed,
               "reached_before": diagnosis.units_analysis_reached, "reached_after": after.units_analysis_reached}
    workspace.ledger.append("patch_applied", **outcome)
    # The context is the evaluation's, not one tool's: what this patch gave `tool` the others get too.
    followed = follow(workspace, by=f"patch {patch_id}", skip=(tool,), reindex_after=False,
                      progress=progress, cancelled=cancelled)
    if followed:
        outcome["followed"] = followed
    reindex(workspace, progress=progress)
    return outcome


def _rerun(workspace: Workspace, run_dir: Path, manifest: dict[str, Any], inventory: list[dict[str, Any]], tool: str,
           config: dict[str, Any], files: list[str], attempt: int, *, progress: Any, cancelled: Any) -> dict[str, Any]:
    """Re-run ``files`` with ``tool`` under ``config`` and fold the attempt into the call's manifest."""
    record = manifest["tools"][tool]
    declared = adapter(tool)
    executable = shutil.which(str(record.get("executable") or configured_executable(tool, config)))
    if declared.rerun is None or executable is None:
        raise UserError(f"{tool} cannot be re-run here")
    # The run's compilation database comes along: re-running a build-aware unit without it
    # would demote its evidence to source-only (the old tools-resume did exactly that).
    compile_path, entries, _degraded, _discovery = resolve_compile_db(workspace.source, config)
    filtered, covered = filter_database(workspace.source, inventory, entries)
    run_context = RunContext(source=workspace.source, run_dir=run_dir, inventory=inventory,
                             compile_db=CompileDatabase(entries=filtered, covered=frozenset(covered),
                                                        present=compile_path is not None),
                             config=config, progress=lambda message: progress(f"{tool}: {message}"),
                             cancelled=cancelled, unit_event=lambda *_args, **_kwargs: None,
                             output_budget=OutputBudget(64 * 1024 * 1024), attempt=attempt)
    result = declared.rerun(executable, run_context, files)
    result["executable"] = executable
    merged = merge_attempt(record, result, attempt=attempt)
    manifest["tools"][tool] = merged
    _atomic(run_dir / "manifest.json", json_bytes(manifest))
    return merged


def follow(workspace: Workspace, *, by: str, skip: tuple[str, ...] = (), reindex_after: bool = True,
           progress: Any = lambda _l: None, cancelled: Any = lambda: False) -> list[dict[str, Any]]:
    """Re-run the failed units the current build context would now run differently.

    A patch is inferred from one tool's failures and approved for it, but the include paths it adds
    are every tool's.  Without this, GCC's units that died on the header Splint's patch just located
    would stay failed: proposing for GCC finds nothing left to add, so nothing re-runs them.  Only
    the adapters that can say which units moved (``Adapter.stale``) take part, and only failed
    units are re-run -- a unit that was analysed is evidence and stands."""
    try:
        _call, run_dir = last_call(workspace)
    except UserError:
        return []
    manifest, inventory = _evidence(run_dir)
    config = static_config(current_buildctx(workspace), output_root=run_dir.parent)
    _compile_path, entries, _degraded, _discovery = resolve_compile_db(workspace.source, config)
    filtered, _covered = filter_database(workspace.source, inventory, entries)
    outcomes: list[dict[str, Any]] = []
    for tool in RECONFIGURABLE:
        record = manifest.get("tools", {}).get(tool)
        declared = adapter(tool)
        if tool in skip or declared.stale is None or not isinstance(record, dict) or not record.get("units") or cancelled():
            continue
        files = declared.stale(record, workspace.source, run_dir, inventory, filtered, config)
        if not files:
            continue
        before = diagnose_units(record, inventory, tool=tool)
        attempt = max(int(record.get("attempts") or 1), 100 + len(workspace.ledger.of("patch_proposed"))) + 1
        progress(f"{tool}: re-running {len(files)} failed file(s) under the current build context")
        try:
            merged = _rerun(workspace, run_dir, manifest, inventory, tool, config, files, attempt,
                            progress=progress, cancelled=cancelled)
        except UserError as error:
            progress(f"{tool}: not re-run ({error})")
            continue
        after = diagnose_units(merged, inventory, tool=tool)
        outcome = {"tool": tool, "by": by, "rerun_files": len(files),
                   "failed_before": before.units_failed, "failed_after": after.units_failed,
                   "reached_before": before.units_analysis_reached, "reached_after": after.units_analysis_reached}
        workspace.ledger.append("context_rerun", **outcome)
        outcomes.append(outcome)
    if outcomes and reindex_after:
        reindex(workspace, progress=progress)
    return outcomes


AUTO_ROUNDS = 3


def auto(workspace: Workspace, *, tool: str = "splint", by: str, progress: Any = lambda _l: None,
         cancelled: Any = lambda: False) -> list[dict[str, Any]]:
    """Give ``tool`` the build context the tree itself proves, without a click.

    Only the items ``infer_patch`` pre-selects are applied: an include directory in which the missing
    header was found unambiguously, the host's architecture define.  Never a stub and never a guess --
    those still need a person.  Each round is proposed, recorded and applied exactly like a clicked one,
    plus a ``patch_auto_applied`` record naming who stood in for the click.  Stops when nothing provable
    is left, when a round reaches no more files, or after ``AUTO_ROUNDS``."""
    outcomes: list[dict[str, Any]] = []
    for _ in range(AUTO_ROUNDS):
        if cancelled():
            break
        try:
            proposal = propose(workspace, tool)
        except UserError as error:
            progress(f"{tool}: no build-context patch ({error})")
            break
        patch = proposal.get("patch")
        if not patch or not patch["preselected"]:
            break
        labels = [patch["labels"][index] for index in patch["preselected"]]
        probe = patch.get("probe") or {}
        if probe.get("sampled") and probe.get("reached_after", 0) <= probe.get("reached_before", 0):
            progress(f"{tool}: {', '.join(labels)} would not reach more files; left for a person to decide")
            break
        workspace.ledger.append("patch_auto_applied", patch_id=patch["patch_id"], tool=tool, by=by, items=labels)
        progress(f"{tool}: applying what the tree proves: {', '.join(labels)}")
        outcome = apply(workspace, patch["patch_id"], list(patch["preselected"]), progress=progress,
                        cancelled=cancelled)
        outcomes.append(outcome)
        if outcome["failed_after"] == 0 or outcome["reached_after"] <= outcome["reached_before"]:
            break
    return outcomes

