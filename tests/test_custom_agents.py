"""Review agents on the page: every prompt can be read, and custom agents steer a review without
changing the automatic one or what counts as 已查."""
from __future__ import annotations

from pathlib import Path

import pytest
from test_conclusion import BAD_LINE, EMPTY, build, part
from test_review import client, reply, run, verdict
from test_review import workspace as workspace  # noqa: F401,PLC0414
from test_web import Client, _evaluation, _serve, _wait

from code_analyzer.aireview import lenses as lens_mod
from code_analyzer.aireview import prompt
from code_analyzer.errors import UserError
from code_analyzer.evidence.workspace import Workspace
from code_analyzer.jobs import lens_job
from code_analyzer.jobs.engine import Task
from code_analyzer.sesip import relevance
from code_analyzer.settings import Settings
from code_analyzer.web.server import App

PROMPT = """# Hash comparisons

You review one function of embedded C. Report loops over a digest that read one element past its end.

## How to report
- Report only what the numbered lines prove.
"""


@pytest.fixture(autouse=True)
def model_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CODE_ANALYZER_NO_MODEL", raising=False)


@pytest.fixture
def store(tmp_path: Path):
    lens_mod.use_custom_dir(tmp_path / "lenses")
    yield tmp_path / "lenses"
    lens_mod.use_custom_dir(None)


# -- the store ------------------------------------------------------------------------------------

def test_a_custom_agent_is_versioned_by_its_text_and_never_routed_automatically(store: Path) -> None:
    lens = lens_mod.save_custom(lens_id="custom-hash", title='Hash "loops" \\ one', body=PROMPT,
                                symbols=["Hash", "check", "hash"], rule_families=["buffer"])
    assert lens.custom and lens.contract == "findings" and lens.symbols == ("hash", "check")
    assert lens_mod.get("custom-hash").title == 'Hash "loops" \\ one'          # the header is valid TOML
    assert "custom-hash" not in lens_mod.load_all()
    assert not any(other.custom for other in lens_mod.by_symbol("check_hash"))
    assert lens_mod.for_family("buffer").id == "memory"
    edited = lens_mod.save_custom(lens_id="custom-hash", title="Hash", body=PROMPT + "- also the loop bound\n")
    assert edited.version != lens.version and edited.version.startswith("custom.")
    assert lens_mod.new_custom_id("Hash") == "custom-hash-1" and lens_mod.new_custom_id("哈希比较") == "custom-1"
    lens_mod.delete_custom("custom-hash")
    assert "custom-hash" not in lens_mod.everything()
    with pytest.raises(UserError):
        lens_mod.get("custom-hash")


@pytest.mark.parametrize("lens_id, body", [
    ("memory", PROMPT),                        # a built-in name
    ("custom-../x", PROMPT),                   # not a slug
    ("custom-big", "word " * 700),             # over the word limit
    ("custom-split", PROMPT + "\n+++\n"),      # would end the header
    ("custom-empty", "  "),
])
def test_a_custom_agent_cannot_take_a_builtin_name_or_break_its_file(store: Path, lens_id: str, body: str) -> None:
    with pytest.raises(UserError):
        lens_mod.save_custom(lens_id=lens_id, title="x", body=body)
    assert not list(store.glob("*.md")) if store.exists() else True


def test_verify_cannot_be_replaced_by_a_custom_agent(store: Path) -> None:
    text = lens_mod.render(lens_id="custom-v", title="v", body=PROMPT, symbols=[], rule_families=[])
    with pytest.raises(UserError):
        lens_mod.parse_lens(text.replace('contract = "findings"', 'contract = "verdict"'), "custom-v", custom=True)
    with pytest.raises(UserError):   # nor can a built-in file take the custom prefix
        lens_mod.parse_lens(text, "custom-v")


# -- the review -----------------------------------------------------------------------------------

def test_a_review_uses_a_custom_agent_only_when_it_is_named(workspace: Workspace, store: Path) -> None:
    lens_mod.save_custom(lens_id="custom-hash", title="Hash", body=PROMPT, symbols=["hash", "boot"])
    context = lens_job.setup(workspace)
    automatic = lens_job.make_plan(context, depth="full")
    assert automatic.targets and not any(lens_mod.is_custom(t.lens) for t in automatic.targets)
    named = [t for t in lens_job.make_plan(context, depth="full", lens="custom-hash").targets if t.tier == "T2"]
    assert named and {t.lens for t in named} == {"custom-hash"}
    request = prompt.build(named[0], lens_mod.get("custom-hash"), context.code, context.profile)
    system = request.messages[0]["content"]
    assert system == prompt.system_message(lens_mod.get("custom-hash"))
    assert system.startswith("# Hash comparisons") and system.endswith(prompt.appended("findings"))
    # an edited prompt is another reviewer: what the old one answered is not taken as done
    before = {t.review_key for t in named}
    lens_mod.save_custom(lens_id="custom-hash", title="Hash", body=PROMPT + "- and the loop bound\n")
    again = [t for t in lens_job.make_plan(context, depth="full", lens="custom-hash").targets if t.tier == "T2"]
    assert again and before.isdisjoint({t.review_key for t in again})


def test_looks_by_a_custom_agent_never_make_a_file_clear(workspace: Workspace, store: Path) -> None:
    lens_mod.save_custom(lens_id="custom-hash", title="Hash", body=PROMPT)
    plan = lens_job.make_plan(lens_job.setup(workspace), depth="full", lens="custom-hash")
    looks = sum(1 for t in plan.targets if t.tier == "T2")
    model, _ = client(reply(verdict("CONFIRMED", 6, BAD_LINE)), *[reply(EMPTY)] * looks)
    outcome = run(workspace, model, depth="full", lens="custom-hash")
    assert outcome["planned"] == outcome["started"] == looks + 1
    records = workspace.ledger.of("ai_review")
    assert [r["status"] for r in records if r.get("custom")] == ["done"] * looks
    assert [r["lens"] for r in records if not r.get("custom")] == ["verify"]   # the built-in verify still counts
    result = build(workspace)
    boot = part(result, "boot.c")
    assert boot["state"] != "clear" and boot["looked"] == 0 and result["counts"]["clear"] == 0
    # the page shows what it sent; once the prompt is edited, it says the old text is gone
    app = App(Settings(data_root=store.parent / "evaluations", local_endpoint="http://127.0.0.1:11434/v1"))
    first = app.preview_lens(workspace, "custom-hash", "boot.c::check_hash")["sent"]
    assert first["identical"]
    old = lens_mod.get("custom-hash").version
    lens_mod.save_custom(lens_id="custom-hash", title="Hash", body=PROMPT + "- and the loop bound\n")
    later = app.preview_lens(workspace, "custom-hash", "boot.c::check_hash")["sent"]
    assert later["older_version"] == old and "identical" not in later


def test_the_second_look_at_a_custom_finding_is_marked_custom_too() -> None:
    def target(lens: str) -> relevance.Target:
        return relevance.Target("V", "AF-1", lens, "a.c", "f", 1, 9, (2, 2), 1.0)
    assert lens_job._custom_look(target("verify"), Task("AF-1", {"origin_lens": "custom-hash"}))
    assert lens_job._custom_look(target("custom-hash"), Task("x", {}))
    assert not lens_job._custom_look(target("verify"), Task("AF-1", {"origin_lens": "memory"}))


# -- the page -------------------------------------------------------------------------------------

@pytest.fixture
def server(tmp_path: Path):
    app = App(Settings(data_root=tmp_path / "evaluations"))
    httpd = _serve(app)
    yield app
    httpd.shutdown()
    lens_mod.use_custom_dir(None)


def test_the_page_shows_every_prompt_and_keeps_built_ins_read_only(server: App, tmp_path: Path) -> None:
    page = Client(server)
    listed = page.get("/api/lenses")["lenses"]
    assert len([lens for lens in listed if not lens["custom"]]) == 15
    memory = next(lens for lens in listed if lens["id"] == "memory")
    assert memory["body"].startswith("# Memory safety") and "## Untrusted material" in memory["appended"]
    assert memory["words"] == len(memory["body"].split())
    status, _, _ = page.request("POST", "/api/lenses", {"id": "memory", "title": "x", "body": PROMPT})
    assert status == 400                                       # copy it instead

    saved = page.post("/api/lenses", {"title": "Hash loops", "body": PROMPT, "symbols": "hash, boot\ncheck"})["lens"]
    assert saved["id"] == "custom-hash-loops" and saved["custom"] and saved["symbols"] == ["hash", "boot", "check"]
    assert (server.data_root.parent / "lenses" / "custom-hash-loops.md").is_file()
    edited = page.post("/api/lenses", {"id": saved["id"], "title": "Hash loops", "body": PROMPT + "More.\n"})["lens"]
    assert edited["version"] != saved["version"]
    assert page.request("POST", "/api/lenses", {"id": "custom-nope", "title": "x", "body": PROMPT})[0] == 404
    assert page.request("POST", "/api/lenses", {"title": "x", "body": "word " * 700})[0] == 400
    assert page.request("POST", "/api/lenses/custom-hash-loops/delete", {}, origin=False)[0] == 403

    evaluation, _ = _evaluation(server, page, tmp_path)
    page.post(f"/api/e/{evaluation}/run_tools", {}, expect=202)
    _wait(page, evaluation)
    plan = page.post(f"/api/e/{evaluation}/review/plan", {"depth": "full", "lens": saved["id"]})["plan"]
    assert plan["counts"]["T2"] and {s["lens"] for s in plan["sample"]} <= {saved["id"], "verify"}
    assert page.request("POST", f"/api/e/{evaluation}/review/plan", {"depth": "full", "lens": "verify"})[0] == 400

    # what would be sent, built from this evaluation's code -- and nothing is sent
    shown = page.post(f"/api/e/{evaluation}/lenses/{saved['id']}/preview", {})
    assert shown["messages"][0]["content"].startswith("# Hash comparisons")
    assert "<data" in shown["messages"][1]["content"] and shown["choices"] and shown["target"]["tier"] == "T2"
    assert shown["schema"]["required"] == ["findings"] and shown["tokens"] > 0
    verify = page.post(f"/api/e/{evaluation}/lenses/verify/preview", {})
    assert verify["target"]["key"] == "PV-0001" and "The candidate PV-0001" in verify["messages"][1]["content"]
    assert page.request("POST", f"/api/e/{evaluation}/lenses/memory/preview", {"target": "nope.c::x"})[0] == 400

    page.post(f"/api/lenses/{saved['id']}/delete", {})
    assert saved["id"] not in {lens["id"] for lens in page.get("/api/lenses")["lenses"]}
    assert page.request("POST", f"/api/lenses/{saved['id']}/delete", {})[0] == 404


def test_agents_are_not_changed_while_a_review_runs(server: App, monkeypatch: pytest.MonkeyPatch) -> None:
    page = Client(server)
    saved = page.post("/api/lenses", {"title": "Hash", "body": PROMPT})["lens"]
    running = type("Job", (), {"kind": "review"})()
    monkeypatch.setattr(server.jobs, "running_anywhere", lambda: [running])
    status, _, payload = page.request("POST", "/api/lenses", {"id": saved["id"], "title": "Hash", "body": PROMPT + "x\n"})
    assert status == 409 and b"review is running" in payload
    assert page.request("POST", f"/api/lenses/{saved['id']}/delete", {})[0] == 409
    assert page.get("/api/lenses")["lenses"]                   # reading them is always fine


def test_the_preview_of_a_unit_already_reviewed_is_what_was_sent(workspace: Workspace, tmp_path: Path) -> None:
    looks = sum(1 for t in lens_job.make_plan(lens_job.setup(workspace), depth="full").targets if t.tier == "T2")
    model, _ = client(reply(verdict("CONFIRMED", 6, BAD_LINE)), *[reply(EMPTY)] * looks)
    run(workspace, model, depth="full")
    app = App(Settings(data_root=tmp_path / "evaluations", local_endpoint="http://127.0.0.1:11434/v1"))
    try:
        for lens, target in (("verify", "PV-0001"), ("memory", "boot.c::check_hash")):
            shown = app.preview_lens(workspace, lens, target)
            assert shown["sent"] and shown["sent"]["identical"] and shown["sent"]["model"] == "qwen", (lens, shown["sent"])
            assert "every function is read (full review)" in shown["messages"][1]["content"] or lens == "verify"
        assert app.preview_lens(workspace, "input-auth", "boot.c::check_hash")["sent"] is None   # never looked
    finally:
        lens_mod.use_custom_dir(None)
