from __future__ import annotations

import copy
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .compile_db import resolve_compile_db
from .config import validate_config
from .doctor import probe_tool
from .errors import UserError
from .includes import scan_includes
from .inventory import Discovery, discover, scope_summary
from .llm.doctor import endpoint_reachable
from .tools import TOOL_NAMES, configured_executable

LLM_PROBE_SECONDS = 15.0
# Above this share of quoted includes the tree cannot satisfy, Splint's
# preprocessing will mostly fail and the operator should hear it up front.
INCLUDE_WARNING_RATIO = 0.3


@dataclass(frozen=True)
class PreflightIssue:
    severity: str
    field: str | None
    message: str


@dataclass(frozen=True)
class PreflightResult:
    ok: bool
    issues: tuple[PreflightIssue, ...]
    compile_database: dict[str, Any] | None
    inventory_files: int | None
    tools: dict[str, dict[str, Any]]
    # The LLM endpoint's answer to "are you there and serving the model",
    # when the LLM lane is enabled; None otherwise.
    llm: dict[str, Any] | None = None
    # What a pre-run include scan predicts about Splint's preprocessing.
    build_context: dict[str, Any] | None = None


def run_preflight(source: Path, config: dict[str, Any], *, probe_tools: bool = True) -> PreflightResult:
    """Read-only validation used by the TUI before confirmation."""
    issues: list[PreflightIssue] = []
    source = source.expanduser().resolve()
    checked = copy.deepcopy(config)
    try:
        validate_config(checked)
    except UserError as exc:
        issues.append(PreflightIssue("error", _field_from_error(str(exc)), str(exc)))
        return PreflightResult(False, tuple(issues), None, None, {})
    if not source.is_dir():
        issues.append(PreflightIssue("error", "SOURCE", f"source is not a directory: {source}"))
        return PreflightResult(False, tuple(issues), None, None, {})
    selected = [name for name in TOOL_NAMES if checked["tools"][name]["enabled"]]
    if not selected:
        issues.append(PreflightIssue("error", "tools", "至少选择一个分析工具"))

    compile_info = None
    try:
        compile_path, entries, degraded, discovery = resolve_compile_db(source, checked)
        compile_info = {
            "path": str(compile_path) if compile_path else None,
            "entries": len(entries),
            "degraded": degraded,
            "discovery": discovery,
        }
        for message in degraded:
            issues.append(PreflightIssue("warning", "build.compile_database", message))
    except UserError as exc:
        issues.append(PreflightIssue("error", "build.compile_database", str(exc)))

    inventory_files: int | None = None
    try:
        output_root = Path(checked["run"]["output_root"])
        if output_root.resolve() == source:
            raise UserError("output root must not be identical to source")
        found = discover(source, checked, output_root)
        inventory_files = len(found.files)
        if not found.complete:
            # Better heard before the scan than read off the verdict after it.
            issues.append(PreflightIssue("warning", "SOURCE", _scope_warning(found)))
    except (OSError, UserError) as exc:
        issues.append(PreflightIssue("error", "run.output_root", str(exc)))

    tool_results: dict[str, dict[str, Any]] = {}
    if probe_tools:
        for name in selected:
            result = probe_tool(name, configured_executable(name, checked))
            tool_results[name] = result
            if result["status"] != "compatible":
                issues.append(PreflightIssue("warning", f"tools.{name}.executable", f"{name}: {result['status']}"))
    build_info: dict[str, Any] | None = None
    if probe_tools and checked["tools"]["splint"]["enabled"] and inventory_files:
        try:
            inventory = discover(source, checked, Path(checked["run"]["output_root"])).files
            build_info = scan_includes(source, inventory, checked["build"])
        except (OSError, UserError):
            build_info = None
        if build_info:
            total = sum(build_info["unresolved"].values())
            scanned = build_info["scanned_files"]
            if scanned and total and total >= INCLUDE_WARNING_RATIO * scanned:
                roots = ", ".join(f"{root or '.'} ({count})" for root, count in build_info["predicted_roots"][:4])
                top = ", ".join(list(build_info["unresolved"])[:5])
                issues.append(PreflightIssue(
                    "warning", "build.include",
                    f"{total} 处 #include 无法在源码树中解析（前 {scanned} 个 .c 文件）：{top}；"
                    f"预计可用的 include 根目录：{roots or '无'}；Splint 预处理很可能失败，[build] assist 可在运行中修补",
                ))
    llm_info: dict[str, Any] | None = None
    if probe_tools and checked["llm"]["enabled"]:
        # A scan that may run for hours must not find out one unit at a time
        # that the tunnel is down.
        reachable, reason = endpoint_reachable(checked["llm"], timeout=LLM_PROBE_SECONDS)
        llm_info = {
            "reachable": reachable, "reason": reason,
            "endpoint": checked["llm"].get("endpoint"), "model": checked["llm"].get("model"),
        }
        if not reachable:
            issues.append(PreflightIssue("warning", "llm.endpoint", f"LLM 端点不可达：{reason}"))
    return PreflightResult(
        not any(item.severity == "error" for item in issues), tuple(issues), compile_info, inventory_files,
        tool_results, llm_info, build_info,
    )


def _scope_warning(found: Discovery) -> str:
    scope = scope_summary(found)
    parts = [
        f"{scope[key]} {label}"
        for key, label in (
            ("unreadable_files", "个文件无法读取"),
            ("unreadable_directories", "个目录无法遍历"),
            ("unreadable_ignore_files", "个 .gitignore 无法读取"),
        )
        if scope[key]
    ]
    unknown = "；无法遍历的目录里有多少源文件本次无从知道" if scope["unreadable_directories"] else ""
    return (
        f"源码发现不完整：{'，'.join(parts)}{unknown}；"
        f"这次扫描的范围与覆盖率都只覆盖已发现的 {len(found.files)} 个文件，运行状态最好也只到 partial"
    )


def _field_from_error(message: str) -> str | None:
    prefixes = ("run.", "source.", "build.", "review.", "tools.")
    words = message.replace(":", " ").split()
    return next((word.rstrip(",") for word in words if word.startswith(prefixes)), None)
