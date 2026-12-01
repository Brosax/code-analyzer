"""The GPU estimate a review asks for: a budget is a cap, so the estimate must not come in low."""
from __future__ import annotations

import math
from pathlib import Path
from types import SimpleNamespace

from code_analyzer.evidence.workspace import Workspace
from code_analyzer.jobs import lens_job
from code_analyzer.sesip.relevance import Target


def _workspace(tmp_path: Path) -> Workspace:
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
    return Workspace.create_at(tmp_path / "eval", source)


def _target(tier: str, lens: str, n: int) -> Target:
    return Target(tier, f"a.c::f{n}", lens, "a.c", f"f{n}", 1, 20, (1, 20), 1.0)


def _plan(verifies: int, looks: int) -> SimpleNamespace:
    return SimpleNamespace(targets=[_target("T1", "verify", n) for n in range(verifies)]
                           + [_target("T2", "memory", n) for n in range(looks)])


def _done(ws: Workspace, tier: str, lens: str, seconds: float, count: int) -> None:
    for n in range(count):
        ws.ledger.append("ai_review", tier=tier, lens=lens, review_key=f"{tier}{lens}{seconds}{n}", status="done",
                         gpu_seconds=seconds)


def test_with_nothing_measured_the_estimate_reads_the_code_and_reserves_second_looks(tmp_path: Path) -> None:
    seconds, basis = lens_job.estimate(_workspace(tmp_path), _plan(0, 10))  # type: ignore[arg-type]
    per_look = (20 * 12 + 2500) / lens_job.PREFILL_TOK_S + lens_job.ANSWER_SECONDS
    assert seconds == math.ceil(10 * per_look + lens_job.SECOND_LOOK_FACTOR * per_look)
    assert "token/s" in basis and "另留 1 次 AI 发现的二次复核" in basis


def test_a_kind_with_enough_answers_is_priced_by_its_own_mean_either_way(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    _done(ws, "T1", "verify", 70.0, 30)
    _done(ws, "T2", "memory", 20.0, 30)
    _done(ws, "V", "verify", 80.0, 3)
    seconds, basis = lens_job.estimate(ws, _plan(2, 30))  # type: ignore[arg-type]
    # the mean of the last 50 (about 46 s) would overprice the first looks and underprice the verifies
    verify_price = (27 * 70.0 + 3 * 80.0) / 30
    reserve = 3                                 # 3 second looks per 30 first looks seen here
    assert seconds == math.ceil(2 * verify_price + 30 * 20.0 + reserve * 80.0)
    assert "核实按最近 30 次核实平均 71 秒/次" in basis and "初看按最近 30 次初看平均 20 秒/次" in basis


def test_a_kind_with_too_few_answers_keeps_the_base(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    _done(ws, "T1", "verify", 30.0, 40)
    _done(ws, "T2", "memory", 2.0, 10)       # a handful of instant "nothing found" answers is not a price
    base = (40 * 30.0 + 10 * 2.0) / 50
    seconds, basis = lens_job.estimate(ws, _plan(0, 10))  # type: ignore[arg-type]
    assert seconds == math.ceil(10 * base + 1 * 3 * base) and "初看按" not in basis


def test_before_any_second_look_they_are_priced_at_a_multiple_of_the_base(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    _done(ws, "T2", "memory", 20.0, 10)
    seconds, basis = lens_job.estimate(ws, _plan(0, 20))  # type: ignore[arg-type]
    assert seconds == 20 * 20 + 2 * lens_job.SECOND_LOOK_FACTOR * 20
    assert "另留 2 次 AI 发现的二次复核（60 秒/次）" in basis


def test_a_model_is_priced_by_its_own_answers_once_it_has_enough(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    for n in range(10):
        ws.ledger.append("ai_review", tier="T2", lens="memory", review_key=f"a{n}", status="done", gpu_seconds=10.0,
                         model="model-a")
    for n in range(5):
        ws.ledger.append("ai_review", tier="T2", lens="memory", review_key=f"b{n}", status="done", gpu_seconds=40.0,
                         model="model-b")
    ws.ledger.append("ai_review", tier="T2", lens="memory", review_key="c0", status="done", gpu_seconds=99.0,
                     model="model-c")
    plan = _plan(0, 10)
    own, basis = lens_job.estimate(ws, plan, model="model-b")  # type: ignore[arg-type]
    assert own == 10 * 40 + 1 * 3 * 40 and "按其他模型" not in basis
    borrowed, basis = lens_job.estimate(ws, plan, model="model-c")  # type: ignore[arg-type]
    mean = (10 * 10.0 + 5 * 40.0 + 99.0) / 16
    assert borrowed == math.ceil(10 * mean + 3 * mean) and "model-c 在本评估还没有足够的实测，按其他模型的耗时估" in basis
