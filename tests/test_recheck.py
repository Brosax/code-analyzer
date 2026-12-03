"""A FALSE_POSITIVE that would take an entry off the list gets a second, separate look (analysis first).

On fw-sample (2026-12-03) the same model called the same leak "a leak" on one run and "not a defect" on
another, and a single answer was all that stood between a known defect and the dismissed list."""
from __future__ import annotations

import pytest
from test_gcc import _conclusion, _named, _pvs
from test_gcc import (
    reviewed as reviewed,  # noqa: F401,PLC0414 (the fixture, used by name)
)
from test_review import reply, run, verdict

from code_analyzer.evidence.analyze import reindex
from code_analyzer.evidence.workspace import Workspace
from code_analyzer.jobs import lens_job
from code_analyzer.sesip import conclusion

QUOTE = "strcpy(dst, tmp);"


def _fp(**extra: object) -> bytes:
    return reply(verdict("FALSE_POSITIVE", 5, QUOTE, rationale="dst is always a valid buffer here.",
                         fix_zh="无需修改", level_suggestion="none", **extra))


def test_a_second_look_that_disagrees_leaves_the_entry_to_the_evaluator(reviewed: Workspace) -> None:  # noqa: F811
    alone = _pvs(reviewed)["gcc"]["pv_id"]
    model = _named("model-a", _fp(), reply(verdict("CONFIRMED", 5, QUOTE, rationale="dst is never checked.",
                                                   analysis="dst comes from the caller and nothing checks it.")))
    run(reviewed, model, depth="quick", targets=[alone], job_id="J1")
    first, second = model.transport.bodies       # exactly two requests: the verify and its second look
    assert first != second
    schema = second["response_format"]["json_schema"]["schema"]
    assert schema["required"][0] == "analysis" and "analysis" not in first["response_format"]["json_schema"]["schema"]["properties"]
    asked = second["messages"][-1]["content"]
    assert "A second, separate look" in asked and "dst is always a valid buffer" not in asked   # independent
    assert [r["tier"] for r in reviewed.ledger.of("ai_review")] == ["T1", "R"]
    for _ in range(2):                    # as the job left it, and as a rebuild from the ledger replays it
        result = _conclusion(reviewed)
        row = next(r for r in result["risks"] if r["pv_id"] == alone)
        assert row["opposed"] and row["disputed"] and row["rechecked"] == "changed"
        assert row["basis"] == "各模型结论相反（model-a 认为不成立、model-a（二次复核） 确认成立），保留待人确认"
        assert [(m["model"], m["verdict"]) for m in row["models"]] == [("model-a", "FALSE_POSITIVE"),
                                                                     ("model-a（二次复核）", "CONFIRMED")]
        assert row["models"][1]["analysis"] == "dst comes from the caller and nothing checks it."
        assert result["counts"]["rechecked_changed"] == 1 and result["dismissed"] == []
        reindex(reviewed)


def test_a_second_look_that_agrees_dismisses_and_says_so(reviewed: Workspace) -> None:  # noqa: F811
    pvs = _pvs(reviewed)
    alone, shared = pvs["gcc"]["pv_id"], pvs["cppcheck,gcc"]["pv_id"]
    model = _named("model-a", _fp(), _fp(analysis="dst is set by every caller to a 64-byte buffer."))
    run(reviewed, model, depth="quick", targets=[alone], job_id="J1")
    assert len(model.transport.requests) == 2
    # a top-level entry stays on the list whatever the verify says: no second look is spent on it
    top = _named("model-a", reply(verdict("FALSE_POSITIVE", 6, "return tmp[4];", fix_zh="无需修改")))
    run(reviewed, top, depth="quick", targets=[shared], job_id="J2")
    assert len(top.transport.requests) == 1
    result = _conclusion(reviewed)
    [dismissed] = result["dismissed"]
    assert (dismissed["pv_id"], dismissed["rechecked"]) == (alone, "agreed")
    assert dismissed["basis"] == "gcc 报出，AI 两次复核都认为不成立（第二次先写分析再判断）"
    assert result["counts"]["rechecked_agreed"] == 1 and result["counts"]["recheck_pending"] == 0
    assert any(n.startswith("AI 对 1 条会让条目离开清单的“不成立”做了二次复核") for n in result["notes"])
    assert f"（AI 两次复核判定，{alone}）" in conclusion.to_markdown(result, "demo")
    # asked again by name: the verify answers from the cache and its second look is not paid for twice
    again = _named("model-a", _fp())
    run(reviewed, again, depth="quick", targets=[alone], job_id="J3")
    assert len(again.transport.requests) == 0


def test_a_false_positive_without_its_second_look_is_planned_and_priced(reviewed: Workspace,  # noqa: F811
                                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    pvs = _pvs(reviewed)
    alone, shared = pvs["gcc"]["pv_id"], pvs["cppcheck,gcc"]["pv_id"]
    context = lens_job.setup(reviewed)
    fresh = lens_job.make_plan(context, depth="quick", model="model-a")
    _seconds, basis = lens_job.estimate(reviewed, fresh, model="model-a")
    assert "另留 1 次（按 80% 的核实判为不成立估" in basis      # one of the two entries would leave the list
    run(reviewed, _named("model-a", reply(verdict("FALSE_POSITIVE", 6, "return tmp[4];", fix_zh="无需修改"))),
        depth="quick", targets=[shared], job_id="J0")      # the top-level entry: verified, never rechecked
    # an evaluation verified before second looks existed (or a budget that ran out before them)
    monkeypatch.setattr(lens_job, "leaves_on_false_positive", lambda _row, _profile: False)
    run(reviewed, _named("model-a", _fp()), depth="quick", targets=[alone], job_id="J1")
    monkeypatch.undo()
    result = _conclusion(reviewed)
    [dismissed] = result["dismissed"]
    assert dismissed["rechecked"] == "pending" and dismissed["basis"].endswith("；还没有二次复核")
    assert any(n.startswith("1 条“不成立”还没有二次复核") for n in result["notes"])
    plan = lens_job.make_plan(lens_job.setup(reviewed), depth="quick", model="model-a")
    assert [(t.tier, t.key) for t in plan.targets if t.key == alone] == [("R", alone)]
    _seconds, basis = lens_job.estimate(reviewed, plan, model="model-a")
    assert "“不成立”的二次复核 1 次已列入" in basis
    # another model has its own first look to take; this model's missing second look is planned only for it
    assert all(t.tier != "R" for t in lens_job.make_plan(lens_job.setup(reviewed), depth="quick",
                                                          model="model-b").targets)
    model = _named("model-a", _fp(analysis="Every caller passes a buffer."))
    run(reviewed, model, depth="quick", job_id="J2")
    assert len(model.transport.requests) == 1          # only the second look: the verify is already paid for
    assert _conclusion(reviewed)["dismissed"][0]["rechecked"] == "agreed"
