"""The one-page conclusion: risks, what is clear, what could be tidier -- and "clear" is hard to earn."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest
from test_review import (  # noqa: F401 (fixtures used by name below)
    client,
    reply,
    run,
    verdict,
)
from test_review import workspace as workspace  # noqa: F401,PLC0414
from test_web import Client, _serve

from code_analyzer.aireview.code import CodeIndex
from code_analyzer.evidence.store import Store
from code_analyzer.evidence.workspace import Workspace
from code_analyzer.jobs import lens_job
from code_analyzer.sesip import active, conclusion
from code_analyzer.settings import Settings
from code_analyzer.web.server import App

EMPTY = {"findings": []}
BAD_LINE = "return tmp[4];"


@pytest.fixture
def model_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CODE_ANALYZER_NO_MODEL", raising=False)


def build(workspace: Workspace) -> dict[str, Any]:
    manifest, inventory, run_dir = conclusion.load_manifest(workspace)
    code = CodeIndex.for_run(workspace, run_dir)
    store = Store(workspace.index_path)
    try:
        return conclusion.build(workspace, store, active.active_profile(workspace), manifest=manifest,
                                inventory=inventory,
                                functions={path: [f.name for f in items] for path, items in code.by_path.items()})
    finally:
        store.close()


def part(result: dict[str, Any], path: str) -> dict[str, Any]:
    return next(p for p in result["parts"] if p["path"] == path)


def test_a_full_review_plans_every_function(workspace: Workspace) -> None:
    context = lens_job.setup(workspace)
    normal = {(t.key, t.lens) for t in lens_job.make_plan(context).targets if t.tier == "T2"}
    full = lens_job.make_plan(context, depth="full")
    looked = {t.key for t in full.targets if t.tier == "T2"} | {f"{t.path}::{t.function}" for t in full.targets
                                                                 if t.tier == "T1"}
    assert looked == {f.key for f in context.code.functions()}       # nothing is left unread
    assert normal <= {(t.key, t.lens) for t in full.targets}            # and nothing the normal plan had is lost
    assert all(len([t for t in full.targets if t.key == key and t.tier == "T2"]) <= 2 for key in looked)
    general = [t for t in full.targets if "every function is read (full review)" in t.reasons]
    assert general and all(t.score <= 0.2 for t in general if len(t.reasons) == 1)


def test_tools_alone_never_say_no_risk(workspace: Workspace) -> None:
    result = build(workspace)
    assert result["ready"] and result["ai"] == "none" and "AI 没有运行" in result["headline"]
    [risk] = result["risks"]
    assert (risk["pv_id"], risk["path"], risk["level"], risk["verdict"]) == ("PV-0001", "a.c", "high", "")
    assert risk["title"] == "缓冲区可能越界" and risk["fix_from"] == "generic" and "AI 没有复核" in risk["basis"]
    assert result["counts"]["clear"] == 0
    assert part(result, "a.c")["state"] == "risk" and part(result, "boot.c")["state"] == "tools_only"
    assert any("AI 没有运行" in note for note in result["notes"])


def test_clear_means_tools_and_every_function_and_nothing_open(workspace: Workspace, model_on: None) -> None:
    context = lens_job.setup(workspace)
    plan = lens_job.make_plan(context, depth="full")
    looks = sum(1 for t in plan.targets if t.tier == "T2")
    model, _ = client(reply(verdict("CONFIRMED", 6, BAD_LINE, summary_zh="读取了数组末尾之后的一个元素。",
                                    fix_zh="把下标改成 3，或把数组加大。")), *[reply(EMPTY)] * looks)
    outcome = run(workspace, model, depth="full")
    assert outcome["planned"] == outcome["started"] == looks + 1
    result = build(workspace)
    assert result["ai"] == "complete"
    boot = part(result, "boot.c")
    assert (boot["state"], boot["functions"], boot["looked"], boot["why"]) == ("clear", 2, 2, "")
    assert result["counts"]["clear"] == 1 and result["counts"]["high"] == 1
    [risk] = result["risks"]
    assert risk["verdict"] == "CONFIRMED" and risk["reason_from"] == "ai" and "AI 复核确认" in risk["basis"]
    # the page is read in Chinese: the AI's own one-line summary and fix replace the generic text
    assert (risk["reason"], risk["fix"], risk["fix_from"]) == ("读取了数组末尾之后的一个元素。", "把下标改成 3，或把数组加大。", "ai")


def test_an_entry_only_the_ai_ruled_out_is_shown_as_dismissed_and_its_file_is_not_clear(
        workspace: Workspace, model_on: None) -> None:
    looks = sum(1 for t in lens_job.make_plan(lens_job.setup(workspace), depth="full").targets if t.tier == "T2")
    model, _ = client(reply(verdict("FALSE_POSITIVE", 6, BAD_LINE)), *[reply(EMPTY)] * looks)
    run(workspace, model, depth="full")
    result = build(workspace)
    assert result["risks"] == [] and [d["dismissed_by"] for d in result["dismissed"]] == ["ai"]
    assert "没有发现达到清单阈值的风险" in result["headline"]
    a = part(result, "a.c")
    assert a["state"] == "partial" and "只由 AI 判为不成立" in a["why"]


def test_a_look_that_did_not_finish_keeps_the_file_out_of_clear(workspace: Workspace, model_on: None) -> None:
    looks = sum(1 for t in lens_job.make_plan(lens_job.setup(workspace), depth="full").targets if t.tier == "T2")
    garbage = reply({"nonsense": True})                      # an answer that does not follow the contract
    model, _ = client(reply(verdict("CONFIRMED", 6, BAD_LINE)), *[garbage] * looks)
    outcome = run(workspace, model, depth="full")
    assert outcome["planned"] == outcome["started"] + outcome["unscheduled"]
    assert [r["status"] for r in workspace.ledger.of("ai_review") if r["tier"] == "T2"] == ["failed"] * looks
    result = build(workspace)
    assert result["ai"] == "partial" and result["counts"]["clear"] == 0
    assert part(result, "boot.c")["state"] in ("partial", "tools_only")
    assert any("回答不合格" in note for note in result["notes"])


def test_an_ai_claim_its_second_look_did_not_confirm_keeps_the_file_out_of_clear(
        workspace: Workspace, model_on: None) -> None:
    finding = {"line": 3, "end_line": 3, "category": "out-of-bounds", "cwe": "CWE-125", "confidence": 0.8,
               "message": "the loop reads one past the hash", "evidence_quote": "for (i = 0; i <= 32; i++) {"}
    transport_replies = []
    for target in sorted((t for t in lens_job.make_plan(lens_job.setup(workspace), depth="full").targets),
                         key=lambda t: (t.tier != "T1", t.score <= 0.2, t.lens, -t.score, t.path, t.line_start)):
        if target.tier == "T1":
            transport_replies.append(reply(verdict("CONFIRMED", 6, BAD_LINE)))
        elif target.function == "check_hash" and not any(b"i <= 32" in r for r in transport_replies):
            transport_replies.append(reply({"findings": [finding]}))
        else:
            transport_replies.append(reply(EMPTY))
    transport_replies.append(reply(verdict("UNCERTAIN", 3, "for (i = 0; i <= 32; i++) {")))
    model, _ = client(*transport_replies)
    outcome = run(workspace, model, depth="full")
    assert outcome["promoted"] == 0 and workspace.ledger.of("ai_finding")
    boot = part(build(workspace), "boot.c")
    assert boot["state"] == "partial" and "复核后未确认" in boot["why"]


def test_everything_below_the_threshold_is_grouped_not_listed(workspace: Workspace) -> None:
    result = build(workspace)
    assert all(group["count"] >= 1 and group["title"] for group in result["improve"])
    assert sum(g["count"] for g in result["improve"]) == result["counts"]["improve_items"]
    store = Store(workspace.index_path)
    try:
        clusters, listed = store.counts()["clusters"], len(store.all_pvs())
    finally:
        store.close()
    # every cluster is in exactly one place: a risk, dismissed, or the improve groups
    assert len(result["risks"]) + len(result["dismissed"]) + result["counts"]["improve_items"] == clusters
    assert listed == len(result["risks"]) + len(result["dismissed"]) + \
        (result["counts"]["improve_items"] - (clusters - listed))


def test_binaries_in_the_upload_are_reported_as_unchecked(workspace: Workspace) -> None:
    (workspace.source / "vendor_blob.o").write_bytes(b"\x7fELF")
    (workspace.source / "README.md").write_text("notes")
    other = {item["kind"]: item for item in build(workspace)["other_files"]}
    assert other["binary"]["examples"] == ["vendor_blob.o"] and other["other"]["count"] >= 1
    assert build(workspace)["counts"]["unchecked"] >= 1


def test_the_quick_job_gives_a_tools_only_conclusion_when_the_model_is_off(tmp_path: Path, workspace: Workspace) -> None:
    """CODE_ANALYZER_NO_MODEL=1 (the suite's default): the job still finishes, and says why the AI did not run."""
    app = App(Settings(data_root=workspace.root.parent))
    httpd = _serve(app)
    try:
        web = Client(app)
        name = workspace.root.name
        assert web.get(f"/api/e/{name}/conclusion")["conclusion"]["ready"]
        started = web.post(f"/api/e/{name}/quick", {}, expect=202)
        assert started["job"]["kind"] == "quick"
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and web.get(f"/api/e/{name}")["jobs"][-1]["status"] == "running":
            time.sleep(0.2)
        assert web.get(f"/api/e/{name}")["jobs"][-1]["status"] == "finished"
        [skipped] = workspace.ledger.of("quick_review_skipped")
        assert "CODE_ANALYZER_NO_MODEL" in skipped["reason"]
        result = web.get(f"/api/e/{name}/conclusion")["conclusion"]
        assert result["ai"] == "none" and result["counts"]["clear"] == 0 and len(result["risks"]) == 1
    finally:
        httpd.shutdown()


def test_a_confirmed_defect_is_never_filed_under_tidy_ups() -> None:
    """Juliet, 2026-11-30: three stack overflows the AI CONFIRMED sat under "可以优化" because the tool that
    reported them only proposed level information."""
    ranks = {"error": 4, "warning": 3, "style": 2, "information": 1}
    unmapped = {"level_basis": "unmapped", "level": "unmapped", "proposed_level": "information", "origin": "tool"}
    level = conclusion._effective_level
    assert level(unmapped, {}, {}, ranks, False) == "information"                       # nobody confirmed it
    assert level(unmapped, {"level_suggestion": "error"}, {}, ranks, True) == "error"    # the AI may raise it
    assert level(unmapped, {"level_suggestion": "error"}, {}, ranks, False) == "information"  # only when it confirmed
    graded = {"level_basis": "native-exact", "level": "warning", "origin": "tool"}
    assert level(graded, {"level_suggestion": "style"}, {}, ranks, True) == "warning"     # never lower
    assert level(graded, {"level_suggestion": "error"}, {}, ranks, True) == "error"
    found_by_ai = {"level_basis": "unmapped", "level": "unmapped", "proposed_level": "", "origin": "ai"}
    assert level(found_by_ai, {}, {"level_suggestion": "warning"}, ranks, True) == "warning"
    assert level(found_by_ai, {}, {}, ranks, True) == ""                                  # shown as 待定级
    assert conclusion._said_level(unmapped, {}, {"level_suggestion": "error"}) == ""       # a tool row's member says nothing


def test_a_look_by_another_model_is_not_counted_as_done(workspace: Workspace, model_on: None) -> None:
    """Switching the review model must re-read the code: what one model missed says nothing about the next."""
    looks = sum(1 for t in lens_job.make_plan(lens_job.setup(workspace), depth="full").targets if t.tier == "T2")
    model, _ = client(reply(verdict("CONFIRMED", 6, BAD_LINE)), *[reply(EMPTY)] * looks)
    run(workspace, model, depth="full")
    context = lens_job.setup(workspace)
    assert lens_job.make_plan(context, depth="full", model="qwen").targets == []          # same model: all paid for
    again = lens_job.make_plan(context, depth="full", model="another-model")
    assert len(again.targets) == looks + 1
