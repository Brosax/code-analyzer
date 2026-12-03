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


def test_a_top_level_entry_only_the_ai_ruled_out_stays_listed_as_disputed(
        workspace: Workspace, model_on: None) -> None:
    looks = sum(1 for t in lens_job.make_plan(lens_job.setup(workspace), depth="full").targets if t.tier == "T2")
    model, _ = client(reply(verdict("FALSE_POSITIVE", 6, BAD_LINE)), *[reply(EMPTY)] * looks)
    run(workspace, model, depth="full")
    result = build(workspace)
    # PV-0001 is a top-level tool finding: the model saying no does not take it off the list
    [risk] = result["risks"]
    assert risk["disputed"] and risk["level"] == "high" and risk["reason_from"] == "tool"
    assert "待人确认" in risk["basis"] and risk["ai_opinion"]
    assert result["dismissed"] == [] and result["counts"]["disputed"] == 1
    assert part(result, "a.c")["state"] == "risk"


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


def test_the_conclusion_can_be_handed_on_as_a_document(workspace: Workspace) -> None:
    result = build(workspace)
    text = conclusion.to_markdown(result, "demo", source="/src/demo", at="2026-11-30 14:00")
    assert text.startswith("# 代码审查结论：demo\n") and "## 有风险" in text and "## 未发现风险" in text
    assert "## 可以优化" in text and "## 分析情况" in text
    assert "### 1. [高] 缓冲区可能越界（PV-0001）" in text and "`a.c:" in text
    assert "> AI 没有运行" in text and "| 仅工具 | `boot.c` |" in text
    app = App(Settings(data_root=workspace.root.parent))
    httpd = _serve(app)
    try:
        status, headers, payload = Client(app).request("GET", f"/api/e/{workspace.root.name}/conclusion.md")
        assert status == 200 and headers["content-type"].startswith("text/markdown")
        assert "attachment" in headers["content-disposition"] and payload.decode().startswith("# 代码审查结论")
    finally:
        httpd.shutdown()


class _Rows:
    """Just enough of the index for conclusion.build: the list rows, and no clusters beside them."""

    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows
        self.db = self

    def execute(self, *_args: Any) -> list[Any]:
        return []

    def all_pvs(self) -> list[dict[str, Any]]:
        return self.rows

    def cluster_members(self, _cluster: str) -> list[dict[str, Any]]:
        return [{"message": "tool message"}]

    def counts(self) -> dict[str, int]:
        return {"findings": len(self.rows), "clusters": len(self.rows)}

    def triage_counts(self) -> dict[str, int]:
        return {"listed": len(self.rows)}


@pytest.mark.parametrize(("row", "state"), [
    # below the threshold: unread it would sit under 可以优化 and block nothing, so refuted it blocks nothing
    ({"level_basis": "unmapped", "level": "unmapped", "proposed_level": "information"}, "clear"),
    # at the threshold: only the AI said no, and a certificate cannot rest on that alone
    ({"level_basis": "native-exact", "level": "warning", "proposed_level": ""}, "partial"),
])
def test_only_a_listed_level_entry_the_ai_ruled_out_keeps_a_file_from_clear(
        tmp_path: Path, row: dict[str, Any], state: str) -> None:
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
    ws = Workspace.create_at(tmp_path / "eval", source)
    active.select_builtin(ws, "generic-sesip")
    ws.ledger.append("ai_review", tier="T2", key="a.c::f", lens="memory", review_key="k1", path="a.c", function="f",
                     status="done", claims=0, claims_grounded=0)
    pv = {"pv_id": "PV-0001", "partition": "unmapped", "path": "a.c", "function": "f", "line_start": 1,
          "line_end": 1, "family": "buffer", "cluster_id": "K1", "tools": ["flawfinder"], "priority": 5,
          "status": "open", "origin": "tool", "sfr": [],
          "ai": {"verdict": "FALSE_POSITIVE", "rationale": "the length is checked on line 1"}, **row}
    manifest = {"tools": {"cppcheck": {"status": "completed", "units": [
        {"status": "completed", "valid_report": True, "input_files": ["a.c"]}]}}}
    result = conclusion.build(ws, _Rows([pv]), active.active_profile(ws), functions={"a.c": ["f"]},  # type: ignore[arg-type]
                              manifest=manifest, inventory=[{"path": "a.c", "is_header": False}])
    assert result["risks"] == [] and [d["dismissed_by"] for d in result["dismissed"]] == ["ai"]
    assert part(result, "a.c")["state"] == state


def test_an_ungraded_tidiness_hint_is_neither_verified_nor_a_risk(tmp_path: Path) -> None:
    """Splint -strict adds some 200 "declared but not used" on a dozen files; no rule grades them."""
    from code_analyzer.sesip import relevance  # noqa: PLC0415

    source = tmp_path / "src"
    source.mkdir()
    (source / "a.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
    ws = Workspace.create_at(tmp_path / "eval", source)
    active.select_builtin(ws, "generic-sesip")
    base = {"partition": "unmapped", "path": "a.c", "function": "f", "line_start": 1, "line_end": 1,
            "cluster_id": "K", "tools": ["splint"], "priority": 5, "status": "open", "origin": "tool", "sfr": [],
            "ai": None, "level_basis": "unmapped", "level": "unmapped", "proposed_level": "warning"}
    hint = {**base, "pv_id": "PV-0001", "family": "unknown"}
    leak = {**base, "pv_id": "PV-0002", "family": "resource-leak"}
    result = conclusion.build(ws, _Rows([hint, leak]), active.active_profile(ws), functions={"a.c": ["f"]},  # type: ignore[arg-type]
                              manifest={"tools": {}}, inventory=[{"path": "a.c", "is_header": False}])
    assert [r["pv_id"] for r in result["risks"]] == ["PV-0002"]           # the leak is a risk to verify
    assert [(g["family"], g["count"]) for g in result["improve"]] == [("unknown", 1)]

    class Code:
        facts = None

        def function_at(self, _path: str, _line: int) -> None:
            return None

        def lines(self, _path: str, start: int, end: int) -> dict[int, str]:
            return {n: "x" for n in range(start, end + 1)}

        def text_lines(self, _path: str) -> list[str]:
            return ["x"]

        def functions(self) -> list[Any]:
            return []

        def named(self, _name: str) -> list[Any]:
            return []

    plan = relevance.plan(pvs=[hint, leak], code=Code(), profile=active.active_profile(ws),  # type: ignore[arg-type]
                          reviewed=set(), depth="full")
    assert [t.key for t in plan.targets if t.tier == "T1"] == ["PV-0002"]
    assert plan.skipped.get("ungraded tidiness hint (not verified)") == 1
    normal = relevance.plan(pvs=[hint, leak], code=Code(), profile=active.active_profile(ws),  # type: ignore[arg-type]
                            reviewed=set(), depth="normal")
    assert {t.key for t in normal.targets if t.tier == "T1"} == {"PV-0001", "PV-0002"}   # an evaluator's review still does


def test_several_tools_on_one_defect_are_one_row(tmp_path: Path) -> None:
    """With splint working, one overflow was five rows (cppcheck, flawfinder, splint x3)."""
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
    ws = Workspace.create_at(tmp_path / "eval", source)
    active.select_builtin(ws, "generic-sesip")
    base = {"partition": "main", "path": "a.c", "function": "f", "line_end": 1, "family": "buffer", "status": "open",
            "origin": "tool", "sfr": [], "priority": 5, "cluster_id": "K", "proposed_level": ""}
    rows = [
        {**base, "pv_id": "PV-0001", "line_start": 3, "tools": ["splint"], "level_basis": "native-exact",
         "level": "warning", "ai": {"verdict": "CONFIRMED", "rationale": "100 bytes into 50"}},
        {**base, "pv_id": "PV-0002", "line_start": 5, "tools": ["cppcheck"], "level_basis": "native-exact",
         "level": "error", "ai": {"verdict": "FALSE_POSITIVE", "rationale": "no"}},           # disputed, high
        {**base, "pv_id": "PV-0003", "line_start": 9, "tools": ["flawfinder"], "level_basis": "native-exact",
         "level": "warning", "ai": None},
        {**base, "pv_id": "PV-0004", "line_start": 9, "tools": ["cppcheck"], "level_basis": "native-exact",
         "level": "error", "ai": None, "function": "g"},                                       # another function
    ]
    result = conclusion.build(ws, _Rows(rows), active.active_profile(ws), functions={"a.c": ["f", "g"]},  # type: ignore[arg-type]
                              manifest={"tools": {}}, inventory=[{"path": "a.c", "is_header": False}])
    by_function = {risk["function"]: risk for risk in result["risks"]}
    assert set(by_function) == {"f", "g"} and result["counts"]["high"] == 2
    merged = by_function["f"]
    # the confirmed member speaks, at the highest level any member has, and is not "disputed"
    assert (merged["pv_id"], merged["level"], merged["disputed"], merged["verdict"]) == ("PV-0001", "high", False, "CONFIRMED")
    assert [also["pv_id"] for also in merged["also"]] == ["PV-0003", "PV-0002"]
    assert "同一处另有 2 条同类告警" in merged["basis"] and "cppcheck" in merged["basis"]
    assert by_function["g"]["also"] == []


def test_a_tool_entry_the_ai_ruled_out_folds_into_its_confirmed_twin_in_the_same_function(tmp_path: Path) -> None:
    """fw-sample, mod_04 op_a (2026-12-03): verify called GCC's leak at line 30 not a defect, while the AI's own
    look at op_a found the leak (line 26) and its second look confirmed it -- one leak, "not a defect" under
    dismissed and "a defect" under risks.  The ruled-out entry joins the confirmed one, contradiction named."""
    source = tmp_path / "src"
    source.mkdir()
    (source / "mod_04.c").write_text("void op_a(void) { }\n", encoding="utf-8")
    ws = Workspace.create_at(tmp_path / "eval", source)
    active.select_builtin(ws, "generic-sesip")
    base = {"partition": "unmapped", "path": "src/mod_04.c", "function": "op_a", "line_end": 30,
            "family": "resource-leak", "status": "open", "sfr": [], "priority": 5, "level_basis": "unmapped",
            "level": "unmapped", "proposed_level": "warning"}
    rows = [
        {**base, "pv_id": "PV-0004", "line_start": 30, "tools": ["gcc"], "origin": "tool", "cluster_id": "K4",
         "ai": {"verdict": "FALSE_POSITIVE", "rationale": "data is freed by the caller."}},
        {**base, "pv_id": "PV-0006", "line_start": 26, "tools": ["ai"], "origin": "ai", "cluster_id": "K6",
         "proposed_level": "", "ai": None},
        # the same kind in another function, another kind in op_a, and what an analyst ruled out: all stay out
        {**base, "pv_id": "PV-0007", "line_start": 40, "function": "op_b", "tools": ["gcc"], "origin": "tool",
         "cluster_id": "K7", "ai": {"verdict": "FALSE_POSITIVE"}},
        {**base, "pv_id": "PV-0008", "line_start": 27, "family": "buffer", "tools": ["splint"], "origin": "tool",
         "cluster_id": "K8", "ai": {"verdict": "FALSE_POSITIVE"}},
        {**base, "pv_id": "PV-0009", "line_start": 28, "tools": ["splint"], "origin": "tool", "cluster_id": "K9",
         "status": "false_positive", "ai": None},
    ]
    result = conclusion.build(ws, _Rows(rows), active.active_profile(ws), functions={"src/mod_04.c": ["op_a", "op_b"]},  # type: ignore[arg-type]
                              manifest={"tools": {}}, inventory=[{"path": "src/mod_04.c", "is_header": False}])
    [risk] = result["risks"]
    assert risk["pv_id"] == "PV-0006" and risk["origin"] == "ai"
    assert [(a["pv_id"], a["line"], a["tools"], a["verdict"], a["contradicted"]) for a in risk["also"]] == [
        ("PV-0004", 30, ["gcc"], "FALSE_POSITIVE", True)]
    assert risk["basis"].endswith("；同一处 gcc 的告警（第 30 行，PV-0004）被 AI 复核判为不成立，与本条的确认不一致，请评估员确认")
    assert sorted(d["pv_id"] for d in result["dismissed"]) == ["PV-0007", "PV-0008", "PV-0009"]
    assert result["counts"]["ai_contradicted"] == 1 and result["counts"]["dismissed_by_ai"] == 2
    assert any(n.startswith("1 条工具告警被 AI 复核判为不成立，但同一函数里同类的风险已确认成立") for n in result["notes"])
    text = conclusion.to_markdown(result, "demo")
    assert "PV-0004" in text and "与本条的确认不一致" in text
    # only a confirmed risk takes it in: an unverified tool entry of the same kind does not
    rows[1] = {**rows[1], "origin": "tool", "tools": ["splint"], "ai": None}
    result = conclusion.build(ws, _Rows(rows), active.active_profile(ws), functions={"src/mod_04.c": ["op_a", "op_b"]},  # type: ignore[arg-type]
                              manifest={"tools": {}}, inventory=[{"path": "src/mod_04.c", "is_header": False}])
    assert "PV-0004" in {d["pv_id"] for d in result["dismissed"]} and result["counts"]["ai_contradicted"] == 0
    english = conclusion.build(ws, _Rows([rows[0], {**rows[1], "origin": "ai", "tools": ["ai"]}]),  # type: ignore[arg-type]
                               active.active_profile(ws), functions={"src/mod_04.c": ["op_a"]}, manifest={"tools": {}},
                               inventory=[{"path": "src/mod_04.c", "is_header": False}], lang="en")
    assert "was ruled out by the AI review, which contradicts this confirmation" in english["risks"][0]["basis"]


def test_a_false_positive_that_argues_against_itself_stays_a_risk(tmp_path: Path) -> None:
    """fw-sample, mod_01 op_a (PV-0046, 2026-12-03): splint's leak came back FALSE_POSITIVE with a summary and a
    rationale that both say the memory is never freed, and the known defect left the list.  An answer whose fix
    changes the code, or whose own words say the defect is there, does not dismiss the entry."""
    source = tmp_path / "src"
    source.mkdir()
    (source / "mod_01.c").write_text("void op_a(void) { }\n", encoding="utf-8")
    ws = Workspace.create_at(tmp_path / "eval", source)
    active.select_builtin(ws, "generic-sesip")
    base = {"partition": "unmapped", "path": "src/mod_01.c", "line_end": 13, "family": "resource-leak",
            "status": "open", "sfr": [], "priority": 5, "level_basis": "unmapped", "level": "unmapped",
            "proposed_level": "warning", "origin": "tool", "tools": ["splint"]}
    fp = {"verdict": "FALSE_POSITIVE", "fix_zh": "无需修改"}
    rows = [
        {**base, "pv_id": "PV-0046", "line_start": 13, "function": "op_a", "cluster_id": "K1", "ai": {
            **fp, "summary_zh": "函数 op_a 分配了内存但未在返回前释放，导致内存泄漏。",
            "rationale": "The function allocates memory at line 8 and returns at line 13 without calling free, which "
                         "is a resource leak. However, the function is declared as void op_a() and the caller op_b() "
                         "is also void, implying this is likely a test or initialization stub."}},
        # only the English rationale says it
        {**base, "pv_id": "PV-0047", "line_start": 20, "function": "op_b", "cluster_id": "K2", "ai": {
            **fp, "summary_zh": "调用方负责释放。", "rationale": "The pointer is never freed before the function returns."}},
        # the fix asks for a change
        {**base, "pv_id": "PV-0048", "line_start": 30, "function": "op_c", "cluster_id": "K3", "ai": {
            **fp, "fix_zh": "在函数返回前调用 free(data) 释放内存。", "summary_zh": "调用方负责释放。",
            "rationale": "The caller owns the buffer."}},
        # genuine dismissals, in both languages: the words deny the defect
        {**base, "pv_id": "PV-0049", "line_start": 40, "function": "op_d", "cluster_id": "K4", "ai": {
            **fp, "summary_zh": "调用方在使用后释放了 data，不会导致内存泄漏。",
            "rationale": "The caller frees data after use, so the allocation is not leaked."}},
        {**base, "pv_id": "PV-0050", "line_start": 50, "function": "op_e", "family": "buffer", "cluster_id": "K5",
         "ai": {**fp, "fix_zh": "无需修改。", "summary_zh": "拷贝长度等于缓冲区大小，没有越界。",
                "rationale": "The buffer holds 100 bytes and the copy writes 100, so no overflow occurs."}},
        # fw-sample mod_02 op_b (PV-0080): "未发生越界读取" denies the defect it names
        {**base, "pv_id": "PV-0052", "line_start": 68, "function": "op_g", "family": "buffer", "cluster_id": "K7",
         "ai": {**fp, "summary_zh": "代码在分配了10个元素的空间后，循环索引i从0到9访问数组，未发生越界读取。",
                "rationale": "The loop reads indices 0 to 9 of a 10-element allocation."}},
        # a later model ruled it out cleanly, an earlier one contradicted itself: one such answer is enough
        {**base, "pv_id": "PV-0051", "line_start": 60, "function": "op_f", "cluster_id": "K6", "ai": {
            **fp, "summary_zh": "调用方负责释放。", "rationale": "The caller frees it.", "models": [
                {"model": "a", **fp, "summary_zh": "导致内存泄漏。", "rationale": "x"},
                {"model": "b", **fp, "summary_zh": "调用方负责释放。", "rationale": "The caller frees it."}]}},
    ]
    result = conclusion.build(ws, _Rows(rows), active.active_profile(ws), functions={"src/mod_01.c": []},  # type: ignore[arg-type]
                              manifest={"tools": {}}, inventory=[{"path": "src/mod_01.c", "is_header": False}])
    risks = {risk["pv_id"]: risk for risk in result["risks"]}
    assert set(risks) == {"PV-0046", "PV-0047", "PV-0048", "PV-0051"}
    assert all(risk["disputed"] and risk["dismissed_by"] == "" for risk in risks.values())
    assert risks["PV-0046"]["basis"] == ("splint 报出；AI 复核判为不成立，但它的理由写着缺陷存在"
                                         "（“函数 op_a 分配了内存但未在返回前释放，导致内存泄漏。”），两者矛盾，保留待人确认")
    assert "never freed" in risks["PV-0047"]["basis"]
    assert "它写的修复建议要改代码（“在函数返回前调用 free(data) 释放内存。”）" in risks["PV-0048"]["basis"]
    assert sorted(d["pv_id"] for d in result["dismissed"]) == ["PV-0049", "PV-0050", "PV-0052"]
    assert result["counts"]["ai_self_contradicted"] == 4 and result["counts"]["dismissed_by_ai"] == 3
    assert any(n.startswith("4 条清单条目 AI 复核判为不成立，但它自己写的修复建议或理由说缺陷存在") for n in result["notes"])
    english = conclusion.build(ws, _Rows(rows), active.active_profile(ws), functions={"src/mod_01.c": []},  # type: ignore[arg-type]
                               manifest={"tools": {}}, inventory=[{"path": "src/mod_01.c", "is_header": False}], lang="en")
    assert "the AI review ruled it out, but its own reasoning says the defect is there" in english["risks"][0]["basis"]


class _RowsWith(_Rows):
    """_Rows with each cluster's own members."""

    def __init__(self, rows: list[dict[str, Any]], members: dict[str, list[dict[str, Any]]]) -> None:
        super().__init__(rows)
        self.members = members

    def cluster_members(self, cluster: str) -> list[dict[str, Any]]:
        return self.members.get(cluster, [{"message": "tool message"}])


def test_an_ai_finding_says_what_it_rests_on_and_where_its_level_came_from(tmp_path: Path) -> None:
    """fw-sample mod_01 op_a: the AI's own leak finding (PV-0278) said only "AI 发现，第二次独立复核确认" and stood
    unrated, beside splint's report of the same leak that the AI had ruled out (PV-0046)."""
    source = tmp_path / "src"
    source.mkdir()
    (source / "mod_01.c").write_text("void op_a(void) { }\n", encoding="utf-8")
    ws = Workspace.create_at(tmp_path / "eval", source)
    active.select_builtin(ws, "generic-sesip")
    base = {"partition": "unmapped", "path": "src/mod_01.c", "function": "op_a", "line_end": 13,
            "family": "resource-leak", "status": "open", "sfr": [], "priority": 5, "level_basis": "unmapped",
            "level": "unmapped"}
    rows = [
        {**base, "pv_id": "PV-0278", "line_start": 8, "origin": "ai", "tools": ["ai"], "cluster_id": "KA",
         "proposed_level": "warning", "proposed_source": "category", "ai": None},
        {**base, "pv_id": "PV-0046", "line_start": 13, "origin": "tool", "tools": ["splint"], "cluster_id": "KS",
         "proposed_level": "warning", "ai": {"verdict": "FALSE_POSITIVE", "fix_zh": "无需修改",
                                             "summary_zh": "调用方负责释放。", "rationale": "The caller frees it."}},
        {**base, "pv_id": "PV-0300", "line_start": 30, "function": "op_b", "family": "null-dereference",
         "origin": "ai", "tools": ["ai"], "cluster_id": "KB", "proposed_level": "error", "proposed_source": "tools",
         "ai": None},
    ]
    members = {"KA": [{"lens": "error-path", "line": "8", "evidence_quote": "data = (wchar_t *)malloc(100*sizeof(wchar_t));",
                       "verdict": "CONFIRMED", "message": "data is never freed"}],
               "KB": [{"lens": "memory", "line": "30", "evidence_quote": "", "verdict": "LIKELY", "message": "x"}]}
    result = conclusion.build(ws, _RowsWith(rows, members), active.active_profile(ws),  # type: ignore[arg-type]
                              functions={"src/mod_01.c": ["op_a", "op_b"]}, manifest={"tools": {}},
                              inventory=[{"path": "src/mod_01.c", "is_header": False}])
    risks = {risk["pv_id"]: risk for risk in result["risks"]}
    assert risks["PV-0278"]["level"] == "medium"                     # was "unrated": no rule, no AI level
    assert risks["PV-0278"]["basis"].startswith(
        "AI 发现（error-path，第 8 行：`data = (wchar_t *)malloc(100*sizeof(wchar_t));`），第二次独立复核确认成立；"
        "建议等级：警告（按缺陷类别）；同一函数的同类工具告警：PV-0046（AI 判为不成立）")
    assert risks["PV-0300"]["level"] == "high"
    assert risks["PV-0300"]["basis"] == ("AI 发现（memory，第 30 行：-），第二次独立复核认为很可能成立；"
                                         "建议等级：错误（跟随本评估同类工具告警的等级）")
    english = conclusion.build(ws, _RowsWith(rows, members), active.active_profile(ws),  # type: ignore[arg-type]
                               functions={"src/mod_01.c": ["op_a", "op_b"]}, manifest={"tools": {}},
                               inventory=[{"path": "src/mod_01.c", "is_header": False}], lang="en")
    assert "proposed level: error (as the tools' entries of the same kind in this evaluation)" in {
        r["pv_id"]: r for r in english["risks"]}["PV-0300"]["basis"]


def test_a_merged_entry_says_whose_proposal_its_level_is(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    (source / "mod_02.c").write_text("void op_c(void) { }\n", encoding="utf-8")
    ws = Workspace.create_at(tmp_path / "eval", source)
    active.select_builtin(ws, "generic-sesip")
    rows = [{"pv_id": "PV-0066", "partition": "unmapped", "path": "src/mod_02.c", "function": "op_c", "line_start": 19,
             "line_end": 19, "family": "uninitialized", "status": "open", "sfr": [], "priority": 5,
             "level_basis": "unmapped", "level": "unmapped", "proposed_level": "error", "proposed_source": "ai-category",
             "origin": "tool+ai", "tools": ["ai", "splint"], "cluster_id": "K1", "ai": {"verdict": "CONFIRMED"}}]
    result = conclusion.build(ws, _Rows(rows), active.active_profile(ws), functions={"src/mod_02.c": ["op_c"]},  # type: ignore[arg-type]
                              manifest={"tools": {}}, inventory=[{"path": "src/mod_02.c", "is_header": False}])
    [risk] = result["risks"]
    assert risk["level"] == "high"
    assert risk["basis"] == "splint 报出，AI 复核确认；建议等级：错误（来自 AI 发现，按缺陷类别）"


def test_what_argues_against_itself_is_not_counted_as_waiting_for_a_second_look(tmp_path: Path) -> None:
    """H7P after deploying 45b7afe: the note said 13 entries were dismissed waiting for a second look, but 3 of
    them argued against themselves and stood under risks -- 10 were waiting."""
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.c").write_text("void f(void) { }\n", encoding="utf-8")
    ws = Workspace.create_at(tmp_path / "eval", source)
    active.select_builtin(ws, "generic-sesip")
    base = {"partition": "unmapped", "path": "a.c", "line_end": 5, "family": "randomness", "status": "open",
            "sfr": [], "priority": 5, "level_basis": "unmapped", "level": "unmapped", "proposed_level": "warning",
            "origin": "tool", "tools": ["cppcheck"]}
    fp = {"verdict": "FALSE_POSITIVE", "summary_zh": "只用于测试。", "rationale": "Test only."}
    rows = [{**base, "pv_id": "PV-0001", "line_start": 1, "function": "f", "cluster_id": "K1", "ai": {**fp, "fix_zh": "无需修改"}},
            {**base, "pv_id": "PV-0002", "line_start": 3, "function": "g", "cluster_id": "K2",
             "ai": {**fp, "fix_zh": "改用硬件随机数发生器。"}}]
    result = conclusion.build(ws, _Rows(rows), active.active_profile(ws), functions={"a.c": ["f", "g"]},  # type: ignore[arg-type]
                              manifest={"tools": {}}, inventory=[{"path": "a.c", "is_header": False}])
    assert [d["pv_id"] for d in result["dismissed"]] == ["PV-0001"] and [r["pv_id"] for r in result["risks"]] == ["PV-0002"]
    assert result["counts"]["recheck_pending"] == 1
    assert any(n.startswith("1 条“不成立”还没有二次复核") for n in result["notes"])


def test_a_full_review_reads_a_function_even_where_a_tool_alarmed(workspace: Workspace) -> None:
    """a.c::copy carries a tool alarm in a memory family; the normal plan leaves the memory lens to T1,
    the full plan still reads it -- the look that finds what the alarm was not about."""
    context = lens_job.setup(workspace)
    normal = {(t.key, t.lens) for t in lens_job.make_plan(context).targets if t.tier == "T2"}
    full = {(t.key, t.lens) for t in lens_job.make_plan(context, depth="full").targets if t.tier == "T2"}
    assert ("a.c::copy", "memory") not in normal
    assert {("a.c::copy", "memory"), ("a.c::copy", "error-path")} <= full


def test_a_full_review_left_waiting_is_told_apart_from_the_reviews_the_page_can_start(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.c").write_text("int f(void) { return 0; }\nint g(void) { return 1; }\n", encoding="utf-8")
    ws = Workspace.create_at(tmp_path / "eval", source)
    active.select_builtin(ws, "generic-sesip")
    ws.ledger.append("review_started", job="J1", depth="full")
    ws.ledger.append("review_started", job="J2", depth="normal")
    look = {"tier": "T2", "lens": "memory", "path": "a.c", "line_start": 1, "line_end": 1}
    budget = "GPU budget used up"
    ws.ledger.append("ai_review", job="J1", key="a.c::f", function="f", review_key="k1", status="done",
                     model="model-a", **look)
    for key in ("k2", "k3", "k4"):     # left by the full review
        ws.ledger.append("ai_review", job="J1", key="a.c::g", function="g", review_key=key, status="unscheduled",
                         reason=budget, **look)
    # k4 waits again in the normal review: the later job is the one that left it waiting
    ws.ledger.append("ai_review", job="J2", key="a.c::g", function="g", review_key="k4", status="unscheduled",
                     reason=budget, **look)
    # k3 got its answer later: it waits nowhere
    ws.ledger.append("ai_review", job="J2", key="a.c::g", function="g", review_key="k3", status="done",
                     model="model-b", **look)
    manifest = {"tools": {"cppcheck": {"status": "completed", "units": [
        {"status": "completed", "valid_report": True, "input_files": ["a.c"]}]}}}
    result = conclusion.build(ws, _Rows([]), active.active_profile(ws), functions={"a.c": ["f", "g"]},  # type: ignore[arg-type]
                              manifest=manifest, inventory=[{"path": "a.c", "is_header": False}])
    notes = result["notes"]
    assert "AI 完成 2 次审查，1 次没有排上（时间额度用完）。" in notes
    assert "AI 审查用的模型：model-a 1 次、model-b 1 次。" in notes
    assert any(n.startswith("全面审查（每个函数都读）还有 1 次没有做（时间额度用完）") for n in notes), notes


def _named(name: str, *replies: bytes) -> Any:
    """A fake client whose model is ``name``: a second reviewer of the same code."""
    from fake_transport import FakeTransport  # noqa: PLC0415

    from code_analyzer.model.client import Endpoint, ModelClient  # noqa: PLC0415
    from code_analyzer.model.egress import open_target  # noqa: PLC0415
    return ModelClient(Endpoint("http://127.0.0.1:11434/v1", name), transport=FakeTransport(*replies),
                       egress=lambda ep: open_target(ep, resolver=lambda h, p: ("127.0.0.1",)))


def test_models_that_say_opposite_things_leave_the_entry_to_a_person(workspace: Workspace, model_on: None) -> None:
    from code_analyzer.evidence.analyze import reindex  # noqa: PLC0415
    run(workspace, _named("model-a", reply(verdict("CONFIRMED", 6, BAD_LINE, exploit_note="reads past tmp"))),
        depth="quick", job_id="J1")
    run(workspace, _named("model-b", reply(verdict("FALSE_POSITIVE", 6, BAD_LINE,
                                                   rationale="tmp has 5 elements here."))), depth="quick", job_id="J2")
    for _ in range(2):                    # as the job left it, and as a rebuild from the ledger replays it
        result = build(workspace)
        [risk] = result["risks"]
        assert risk["opposed"] and risk["disputed"] and not risk["decided"] and risk["ai_opinion"] == ""
        assert risk["basis"] == "各模型结论相反（model-a 确认成立、model-b 认为不成立），保留待人确认"
        # every model's evidence is on the row, and none of them speaks as the row's reason
        assert [(m["model"], m["verdict"], m["line"], m["quote"], m["rationale"], m["exploit"], m["job"])
                for m in risk["models"]] == [
            ("model-a", "CONFIRMED", 6, BAD_LINE, "tmp has 4 elements; index 4 is one past the end.", "reads past tmp", "J1"),
            ("model-b", "FALSE_POSITIVE", 6, BAD_LINE, "tmp has 5 elements here.", "", "J2")]
        assert "tmp has 5 elements" not in risk["reason"] and "tmp has 4 elements" not in risk["reason"]
        assert result["counts"]["models_opposed"] == 1 and result["counts"]["models_opposed_pending"] == 1
        assert result["dismissed"] == []
        assert any(n.startswith("1 条清单条目各模型结论相反") for n in result["notes"])
        assert part(result, "a.c")["state"] == "risk"
        store = Store(workspace.index_path)
        try:
            ai = store.pv("PV-0001")["ai"]  # type: ignore[index]
        finally:
            store.close()
        assert ai["verdict"] == "FALSE_POSITIVE" and ai["opposed"] and ai["split"]   # the latest is still the entry's
        reindex(workspace)
    text = conclusion.to_markdown(build(workspace), "demo", lang="zh")
    assert "各模型结论相反（model-a 确认成立、model-b 认为不成立）" in text
    assert "- 各模型证据（结论相反，待评估员判断）：" in text
    assert "  - **model-a**：确认成立，置信度 0.9，决定行 6" in text
    assert text.count(f"    - 引用的代码：`{BAD_LINE}`") == 2
    assert "    - 完整理由：tmp has 5 elements here. （英文原文）" in text
    assert "    - 可利用性：reads past tmp （英文原文）" in text
    assert "AI 意见（认为不成立" not in text                 # no empty single-opinion line for such a row
    english = conclusion.to_markdown(build(workspace), "demo", lang="en")
    assert "    - Full reasoning: tmp has 5 elements here." in english and "(English original)" not in english


def test_the_evaluator_decides_an_entry_the_models_disagree_on(workspace: Workspace, model_on: None) -> None:
    from code_analyzer.evidence import overlays  # noqa: PLC0415
    from code_analyzer.evidence.analyze import reindex  # noqa: PLC0415
    from code_analyzer.export.listing import export  # noqa: PLC0415
    run(workspace, _named("model-a", reply(verdict("CONFIRMED", 6, BAD_LINE))), depth="quick", job_id="J1")
    run(workspace, _named("model-b", reply(verdict("FALSE_POSITIVE", 6, BAD_LINE))), depth="quick", job_id="J2")
    internal = export(workspace, "internal", ["csv"])
    csv_text = (workspace.root / "exports" / internal["id"] / "pv-list.csv").read_text(encoding="utf-8")
    assert "model-a: CONFIRMED; model-b: FALSE_POSITIVE (models disagree - analyst decides)" in csv_text
    assert f"[model-b] FALSE_POSITIVE, confidence 0.9, line 6 `{BAD_LINE}`" in csv_text
    shared = export(workspace, "shareable", ["csv"])
    shared_text = (workspace.root / "exports" / shared["id"] / "pv-list.csv").read_text(encoding="utf-8")
    assert "models disagree" in shared_text and BAD_LINE not in shared_text   # the quote is source text

    store = Store(workspace.index_path)
    try:
        overlays.set_status(workspace, store, "PV-0001", "confirmed", "checked by hand", by="analyst")
    finally:
        store.close()
    for _ in range(2):                    # as decided, and after a rebuild replays the decision
        result = build(workspace)
        [risk] = result["risks"]
        assert risk["opposed"] and risk["decided"] == "confirmed" and not risk["disputed"]
        assert risk["basis"] == ("各模型结论相反（model-a 确认成立、model-b 认为不成立），评估员已确认成立；"
                                 "评估员备注：checked by hand")
        assert len(risk["models"]) == 2
        assert result["counts"]["models_opposed_pending"] == 0 and result["counts"]["disputed"] == 0
        assert "另有 1 条各模型结论相反的条目已由评估员确认成立。" in result["notes"]
        assert not any("待人确认" in n for n in result["notes"])
        reindex(workspace)
    assert "- 各模型证据（结论相反，评估员已确认成立）：" in conclusion.to_markdown(build(workspace), "demo")

    store = Store(workspace.index_path)
    try:
        overlays.set_status(workspace, store, "PV-0001", "false_positive", "", by="analyst")
    finally:
        store.close()
    result = build(workspace)
    assert result["risks"] == [] and [d["dismissed_by"] for d in result["dismissed"]] == ["analyst"]


def test_a_model_answering_again_replaces_only_its_own_verdict(workspace: Workspace, model_on: None) -> None:
    run(workspace, _named("model-a", reply(verdict("CONFIRMED", 6, BAD_LINE))), depth="quick", job_id="J1")
    run(workspace, _named("model-b", reply(verdict("UNCERTAIN", 6, BAD_LINE))), depth="quick", job_id="J2")
    run(workspace, _named("model-b", reply(verdict("LIKELY", 6, BAD_LINE))), depth="quick", job_id="J3",
        targets=["PV-0001"])
    result = build(workspace)
    [risk] = result["risks"]
    assert not risk["opposed"] and risk["models"] == [{"model": "model-a", "verdict": "CONFIRMED"},
                                                      {"model": "model-b", "verdict": "LIKELY"}]
    assert result["counts"]["models_split"] == 1 and result["counts"]["models_opposed"] == 0
    assert "- 各模型结论：model-a 确认成立、model-b 认为很可能成立" in conclusion.to_markdown(result, "demo")


def test_the_ais_findings_on_one_line_are_one_row_whatever_kind_each_was_filed_under(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.c").write_text("int check(void) {\n  return 0;\n}\nint other(void) { return 1; }\n",
                                encoding="utf-8")
    ws = Workspace.create_at(tmp_path / "eval", source)
    active.select_builtin(ws, "generic-sesip")

    def found(pv: str, family: str, line: int, level: str = "") -> dict[str, Any]:
        return {"pv_id": pv, "partition": "unmapped", "path": "a.c", "function": "check", "line_start": line,
                "line_end": line, "family": family, "cluster_id": f"K{pv}", "tools": ["ai"], "priority": 5,
                "status": "open", "origin": "ai", "sfr": [], "level_basis": "unmapped", "level": "unmapped",
                "proposed_level": level, "ai": None}

    rows = [found("PV-0001", "crypto-misuse", 2), found("PV-0002", "authentication", 2),
            found("PV-0003", "state-machine", 2, level="error"), found("PV-0004", "buffer", 4)]
    result = conclusion.build(ws, _Rows(rows), active.active_profile(ws),  # type: ignore[arg-type]
                              functions={"a.c": ["check", "other"]}, manifest={"tools": {}},
                              inventory=[{"path": "a.c", "is_header": False}])
    assert [(r["line"], len(r["also"])) for r in result["risks"]] == [(2, 2), (4, 0)]
    [one, _] = result["risks"]
    assert one["level"] == "high"                         # the highest level any of the three had
    assert {a["pv_id"] for a in one["also"]} | {one["pv_id"]} == {"PV-0001", "PV-0002", "PV-0003"}
    assert "同一行另有 2 条 AI 发现，归类不同" in one["basis"]

    # one the models disagree on keeps its own row, with every model's evidence: folding it into another
    # would leave the evaluator nothing to decide on
    views = [{"model": "model-a", "verdict": "CONFIRMED", "evidence_quote": "return 0;"},
             {"model": "model-b", "verdict": "FALSE_POSITIVE", "evidence_quote": "return 0;"}]
    disputed = {**found("PV-0005", "logic", 2), "origin": "tool", "tools": ["cppcheck"],
                "ai": {"verdict": "FALSE_POSITIVE", "models": views, "opposed": True, "split": True}}
    result = conclusion.build(ws, _Rows([*rows, disputed]), active.active_profile(ws),  # type: ignore[arg-type]
                              functions={"a.c": ["check", "other"]}, manifest={"tools": {}},
                              inventory=[{"path": "a.c", "is_header": False}])
    alone = [r for r in result["risks"] if r["pv_id"] == "PV-0005"]
    assert len(alone) == 1 and alone[0]["opposed"] and alone[0]["also"] == []
    assert [m["quote"] for m in alone[0]["models"]] == ["return 0;", "return 0;"]
    assert all(a["pv_id"] != "PV-0005" for r in result["risks"] for a in r["also"])


def test_a_later_failure_keeps_the_answer_and_a_lost_second_look_is_told_as_such(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
    ws = Workspace.create_at(tmp_path / "eval", source)
    active.select_builtin(ws, "generic-sesip")
    ws.ledger.append("review_started", job="J1", depth="full")
    ws.ledger.append("review_started", job="J2", depth="full")
    look = {"tier": "T2", "lens": "memory", "path": "a.c", "line_start": 1, "line_end": 1, "key": "a.c::f",
            "function": "f"}
    broke = "model host unreachable (SERVER); circuit breaker after 3 consecutive failures"
    ws.ledger.append("ai_review", job="J1", review_key="k1", status="done", model="model-a", **look)
    # another model fails the same look later: the answer still stands
    ws.ledger.append("ai_review", job="J2", review_key="k1", status="failed", model="model-b", **look)
    # model-b's own finding never got its second look before the host went away
    ws.ledger.append("ai_review", job="J2", review_key="V:AF-1", status="unscheduled", reason=broke,
                     model="model-b", **{**look, "tier": "V", "lens": "verify", "key": "AF-1"})
    manifest = {"tools": {"cppcheck": {"status": "completed", "units": [
        {"status": "completed", "valid_report": True, "input_files": ["a.c"]}]}}}
    result = conclusion.build(ws, _Rows([]), active.active_profile(ws), functions={"a.c": ["f"]},  # type: ignore[arg-type]
                              manifest=manifest, inventory=[{"path": "a.c", "is_header": False}])
    notes = result["notes"]
    assert "AI 完成 1 次审查。" in notes                                   # no "discarded", no "not scheduled"
    assert not any(n.startswith("全面审查") for n in notes)                 # a second look is not the full review's
    assert ("AI 提出的 1 个疑点没来得及做第二次复核（模型主机连续出错，任务中途停止），所以没有进入清单；它们来自 model-b，"
            "第二次复核只在提出疑点的那次审查里做，现在不能从页面补做。") in notes
