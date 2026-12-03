"""GCC's -fanalyzer as the fourth native analyzer: a unit is analysed only when it compiles."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from helpers import executable
from test_buildctx_job import _splint_that_needs_an_include
from test_evaluate import buildctx_file, fake_tools
from test_review import reply, run, verdict

from code_analyzer.aireview.code import CodeIndex
from code_analyzer.config import DEFAULTS
from code_analyzer.doctor import probe_tool
from code_analyzer.evidence.analyze import evaluate, reindex
from code_analyzer.evidence.buildctx_schema import load_buildctx
from code_analyzer.evidence.store import Store
from code_analyzer.evidence.workspace import Workspace
from code_analyzer.jobs import buildctx_job
from code_analyzer.review import _parse_gcc_units
from code_analyzer.sesip import active, conclusion
from code_analyzer.sesip.profile import load_profile
from code_analyzer.tools import configured_executable, gcc


def _sarif(results: list[dict]) -> str:
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "GNU C17"}}, "results": results}]})


def _gcc_that_needs_an_include(tools: Path) -> Path:
    """Compiles only when -I names the directory holding support.h; then reports one overflow per file."""
    return executable(tools / "gcc", """
        import json, sys
        if '--version' in sys.argv: print('gcc (fake) 13.2.0'); raise SystemExit()
        if '--help' in sys.argv: print('Usage: gcc -fanalyzer -fdiagnostics-format=sarif-stderr'); raise SystemExit()
        unit = sys.argv[-1]
        def result(rule, level, text, line, cwe=None):
            r = {'ruleId': rule, 'level': level, 'message': {'text': text},
                 'locations': [{'physicalLocation': {'artifactLocation': {'uri': unit, 'uriBaseId': 'PWD'},
                                                     'region': {'startLine': line, 'startColumn': 5}}}]}
            if cwe: r['taxa'] = [{'id': cwe, 'toolComponent': {'name': 'cwe'}}]
            return r
        if not any(a.startswith('-I') and a.rstrip('/').endswith('support') for a in sys.argv):
            results = [result('fatal error', 'error', 'support.h: No such file or directory', 1)]
            code = 1
        else:
            results = [result('-Wanalyzer-out-of-bounds', 'warning', 'stack-based buffer overflow', 2, '121'),
                       result('-Wunused-variable', 'warning', "unused variable 'x'", 2)]
            code = 0
        doc = {'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'GNU C17'}}, 'results': results}]}
        sys.stderr.write(json.dumps(doc) + '\\n')
        if code: sys.stderr.write('compilation terminated.\\n')
        raise SystemExit(code)
    """)


@pytest.fixture
def workspace(tmp_path: Path) -> Workspace:
    source = tmp_path / "project"
    (source / "support").mkdir(parents=True)
    (source / "support" / "support.h").write_text("int helper(void);\n")
    for name in ("main.c", "other.c"):
        (source / name).write_text('#include "support.h"\nint main(void) { return helper(); }\n')
    tools = fake_tools(tmp_path, source / "main.c")
    tools["splint"] = _splint_that_needs_an_include(tmp_path / "fake tools")
    tools["gcc"] = _gcc_that_needs_an_include(tmp_path / "fake tools")
    outcome = evaluate(source, eval_dir=tmp_path / "eval", profile="generic-sesip",
                       buildctx=load_buildctx(buildctx_file(tmp_path, tools)), compile_db=False)
    return outcome.workspace


def _gcc_record(workspace: Workspace) -> tuple[dict, Path]:
    run_dir = workspace.root / workspace.ledger.of("call_finished")[-1]["run_dir"]
    return json.loads((run_dir / "manifest.json").read_text())["tools"]["gcc"], run_dir


# --- the report ----------------------------------------------------------------


def test_the_report_is_the_json_in_stderr_whatever_prose_follows_it() -> None:
    document, reason = gcc.read_report(_sarif([]) + "\ncompilation terminated.\n")
    assert reason is None and document["version"] == "2.1.0"
    assert gcc.read_report("gcc: error: unrecognized command-line option '-fanalyzer'\n") == (
        None, "GCC wrote no SARIF report")
    assert gcc.read_report(json.dumps({"version": "2.0.0", "runs": []}))[1] == "GCC report is not SARIF 2.1.0"


def test_diagnosis_names_the_missing_header_and_counts_findings_apart_from_errors() -> None:
    document, _ = gcc.read_report(_sarif([
        {"ruleId": "fatal error", "level": "error", "message": {"text": "board.h: No such file or directory"}},
        {"ruleId": "error", "level": "error", "message": {"text": "#error \"define BOARD\""}},
        {"ruleId": "error", "level": "error", "message": {"text": "unknown type name 'T'"}},
        {"ruleId": "-Wanalyzer-null-dereference", "level": "warning", "message": {"text": "dereference of NULL"}},
        {"ruleId": "-Wunused-variable", "level": "warning", "message": {"text": "unused"}},
    ]))
    diagnosis = gcc.diagnose(document)
    assert diagnosis["missing_includes"] == ["board.h"]
    assert diagnosis["error_directives"] == ['"define BOARD"']
    assert (diagnosis["errors"], diagnosis["parse_errors"], diagnosis["findings"], diagnosis["compiler_warnings"]) == (3, 1, 1, 1)
    assert gcc.classify_failure(True, diagnosis) == "include"


# --- the run --------------------------------------------------------------------


def test_a_unit_that_stops_at_its_first_include_is_not_an_analysis(workspace: Workspace) -> None:
    record, _run_dir = _gcc_record(workspace)
    assert record["coverage"]["metric"] == "tu_report_coverage"
    assert (record["coverage"]["analysis_reached"], record["coverage"]["total"]) == (0, 2)
    for unit in record["units"]:
        # A valid SARIF of a failed compilation: a report, not an analysis.
        assert unit["valid_report"] is True and unit["analysis_reached"] is False
        assert unit["failure_class"] == "include" and unit["missing_includes"] == ["support.h"]
        assert unit["status"] == "partial"
    assert gcc.reconfigurable(record) == [unit["id"] for unit in record["units"]]


def test_analyzer_results_are_findings_with_their_cwe_and_compiler_warnings_are_not(workspace: Workspace) -> None:
    buildctx_job.auto(workspace, tool="gcc", by="test")
    record, run_dir = _gcc_record(workspace)
    findings, diagnostics = _parse_gcc_units(workspace.source, run_dir, record)
    current = [row for row in findings if not row["evidence_context"].endswith("/superseded")]
    assert {(row["rule_id"], row["cwe"], row["line"]) for row in current} == {("-Wanalyzer-out-of-bounds", "CWE-121", "2")}
    assert len(current) == 2  # one per file, the unused variable in neither
    # the failed first attempt is still evidence: its fatal error is a diagnostic, never a finding
    assert {row["category"] for row in diagnostics} == {"include"}
    assert all(row["fatal"] for row in diagnostics)


def test_gcc_proposes_its_own_include_patch_when_splint_did_not_run(workspace: Workspace) -> None:
    [outcome] = buildctx_job.auto(workspace, tool="gcc", by="upload (quick review)")
    assert (outcome["tool"], outcome["reached_before"], outcome["reached_after"]) == ("gcc", 0, 2)
    record, _ = _gcc_record(workspace)
    assert record["status"] == "completed" and record["unit_counts"]["superseded"] == 2


def test_a_patch_approved_for_splint_reruns_the_gcc_units_it_now_compiles(workspace: Workspace) -> None:
    """The include path is the evaluation's: proposing for gcc afterwards would find nothing left to add,
    so without the follow-up gcc's units would stay failed behind a context that already fixes them."""
    [outcome] = buildctx_job.auto(workspace, tool="splint", by="upload (quick review)")
    [followed] = outcome["followed"]
    assert (followed["tool"], followed["rerun_files"], followed["reached_after"]) == ("gcc", 2, 2)
    record, _ = _gcc_record(workspace)
    assert record["status"] == "completed" and record["coverage"]["analysis_reached"] == 2
    assert [r["tool"] for r in workspace.ledger.of("context_rerun")] == ["gcc"]
    # nothing is stale any more, and a second pass for gcc has nothing to do
    assert buildctx_job.follow(workspace, by="again") == []
    assert buildctx_job.auto(workspace, tool="gcc", by="again") == []


def test_the_conclusion_counts_gcc_as_a_tool_that_analysed_the_file(workspace: Workspace) -> None:
    from code_analyzer.sesip import conclusion  # noqa: PLC0415

    def reached() -> set[str]:
        manifest, _inventory, _run_dir = conclusion.load_manifest(workspace)
        return {path for unit in conclusion._current_units(manifest["tools"]["gcc"])
                if unit.get("analysis_reached") for path in unit["input_files"]}

    assert reached() == set()
    buildctx_job.auto(workspace, tool="splint", by="test")
    assert reached() == {"main.c", "other.c"}


def test_a_patch_approved_for_gcc_reruns_the_splint_units_it_now_reaches(workspace: Workspace) -> None:
    """The converse of the test above, seen on a two-file upload (2026-12-03): GCC's -I put the header on every
    tool's path, splint's failed units were never re-run, and the page still said splint's header was missing."""
    def splint_note() -> list[str]:
        result = _conclusion(workspace)
        return [note for note in result["notes"] if note.startswith("splint")]

    assert splint_note() == ["splint 有 2 个文件没能分析（缺头文件：support.h）。"]
    [outcome] = buildctx_job.auto(workspace, tool="gcc", by="upload (quick review)")
    [followed] = outcome["followed"]
    assert (followed["tool"], followed["rerun_files"], followed["reached_after"]) == ("splint", 2, 2)
    assert splint_note() == []
    assert buildctx_job.follow(workspace, by="again") == []


def _splint_that_needs_an_include_and_the_arch(tools: Path) -> Path:
    """Like the Juliet support code on glibc: once support.h is found, splint stops at gnu/stubs-32.h until
    the host's architecture macro is defined -- so an -I alone reaches nothing."""
    return executable(tools / "splint", """
        import pathlib, sys
        if '-help' in sys.argv: print('Splint 3.1.2'); raise SystemExit()
        report = pathlib.Path(sys.argv[sys.argv.index('+csv') + 1])
        report.write_text('Warning,Flag Code,Flag Name,Priority,File,Line,Column,Warning Text,Additional Text\\n')
        if not any(a.startswith('-I') and a.rstrip('/').endswith('support') for a in sys.argv):
            missing = 'support.h'
        elif not any(a.startswith('-D') for a in sys.argv):
            missing = 'gnu/stubs-32.h'
        else:
            print('Finished checking --- no code warnings', file=sys.stderr)
            raise SystemExit()
        print(f'main.c:1:10: Cannot find include file {missing} on search path', file=sys.stderr)
        print('Preprocessing error. (Use -preproc to inhibit warning)', file=sys.stderr)
        print('Cannot continue.', file=sys.stderr)
        raise SystemExit(1)
    """)


def test_the_upload_gives_splint_another_pass_after_gccs_patch_reruns_it(tmp_path: Path) -> None:
    """Splint's own -I reaches nothing (it also needs the arch macro), so its automatic patch stops; GCC's -I
    then re-runs splint, whose new failure names the glibc header -- and the upload's loop gives it the
    macro.  Splint reaches both files without a click."""
    import time  # noqa: PLC0415

    from test_web import Client, _serve  # noqa: PLC0415

    from code_analyzer.settings import Settings  # noqa: PLC0415
    from code_analyzer.web.server import App  # noqa: PLC0415

    source = tmp_path / "project"
    (source / "support").mkdir(parents=True)
    (source / "support" / "support.h").write_text("int helper(void);\n")
    for name in ("main.c", "other.c"):
        (source / name).write_text('#include "support.h"\nint main(void) { return helper(); }\n')
    tools = fake_tools(tmp_path, source / "main.c")
    tools["splint"] = _splint_that_needs_an_include_and_the_arch(tmp_path / "fake tools")
    tools["gcc"] = _gcc_that_needs_an_include(tmp_path / "fake tools")
    workspace = evaluate(source, eval_dir=tmp_path / "evals" / "e1", profile="generic-sesip",
                         buildctx=load_buildctx(buildctx_file(tmp_path, tools)), compile_db=False).workspace
    app = App(Settings(data_root=workspace.root.parent))
    httpd = _serve(app)
    try:
        web = Client(app)
        name = workspace.root.name
        web.post(f"/api/e/{name}/quick", {}, expect=202)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and web.get(f"/api/e/{name}")["jobs"][-1]["status"] == "running":
            time.sleep(0.2)
        job = web.get(f"/api/e/{name}")["jobs"][-1]
        assert job["status"] == "finished", job
    finally:
        httpd.shutdown()
    applied = [(r["tool"], r["items"]) for r in workspace.ledger.of("patch_auto_applied")]
    assert applied[0] == ("gcc", ["-I support"]) and applied[1][0] == "splint" and len(applied) == 2
    assert applied[1][1][0].startswith("-D ")
    assert "splint: analysis reached 0 -> 0 file(s)" in job["progress"]      # re-run by GCC's patch, still failing
    assert "splint: analysis reached 0 -> 2 file(s)" in job["progress"]      # then its own pass
    assert not [note for note in _conclusion(workspace)["notes"] if note.startswith("splint")]


# --- grading, executables, compatibility -------------------------------------------


@pytest.mark.parametrize("name", ["generic-sesip", "rt700-tp-v1.1"])
def test_gcc_warnings_are_graded_by_a_proposed_rule_not_by_the_word_warning(name: str) -> None:
    """GCC calls every analyzer result a warning; the test plan never named GCC's scale."""
    profile = load_profile(name)
    row = {"tool": "gcc", "original_severity": "warning", "rule_id": "-Wanalyzer-out-of-bounds",
           "family": "buffer", "cwe": "CWE-121"}
    assert profile.grade(row) == ("unmapped", "unmapped", "warning")
    # the exact rules still grade the tools whose native level the plan does name
    assert profile.grade({**row, "tool": "cppcheck"})[1] == "native-exact"


def test_a_host_override_replaces_only_the_default_executable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (home / "settings.toml").write_text('[analyzers]\ngcc = "arm-none-eabi-gcc"\n', encoding="utf-8")
    monkeypatch.setenv("CODE_ANALYZER_HOME", str(home))
    config = {"tools": {name: dict(values) for name, values in DEFAULTS["tools"].items()}}
    assert configured_executable("gcc", config) == "arm-none-eabi-gcc"
    assert configured_executable("splint", config) == "splint"
    config["tools"]["gcc"]["executable"] = "/opt/gcc-14/bin/gcc"
    assert configured_executable("gcc", config) == "/opt/gcc-14/bin/gcc"


def test_a_gcc_without_the_analyzer_is_incompatible(tmp_path: Path) -> None:
    old = executable(tmp_path / "gcc-9", """
        import sys
        if '--version' in sys.argv: print('gcc (Ubuntu 9.4.0-1ubuntu1~20.04.2) 9.4.0'); raise SystemExit()
        if '--help' in sys.argv: print('Usage: gcc [options] file...'); raise SystemExit()
        print("gcc: error: unrecognized command line option '-fanalyzer'", file=sys.stderr)
        raise SystemExit(1)
    """)
    probe = probe_tool("gcc", str(old))
    assert probe["status"] == "incompatible" and probe["version"] == "9.4.0"
    assert "unrecognized command line option" in probe["canary"]["reason"]
    assert "libc6-dev" in probe["guidance"]


def test_the_suite_double_is_a_compatible_gcc(fake_gcc: Path) -> None:
    assert probe_tool("gcc", str(fake_gcc))["status"] == "compatible"


def test_the_stored_report_and_the_export_carry_no_copy_of_the_source(tmp_path: Path) -> None:
    """GCC embeds each analysed file in its SARIF; the stored report drops it, the raw stderr stays home."""
    from code_analyzer.sanitize import GCC_RAW_REASON, _quotes_source  # noqa: PLC0415

    document = json.loads(_sarif([]))
    document["runs"][0]["artifacts"] = [{"location": {"uri": "./a.c"}, "contents": {"text": "int secret;\n"}}]
    stripped = gcc.without_contents(document)
    assert stripped["runs"][0]["artifacts"] == [{"location": {"uri": "./a.c"}}]
    assert _quotes_source(Path("tools/gcc/a.c-0123456789ab/stderr.raw")) == GCC_RAW_REASON
    assert _quotes_source(Path("tools/gcc/a.c-0123456789ab/report.sarif")) is None
    assert _quotes_source(Path("tools/splint/a.c-0123456789ab/stderr.raw")) is None


# --- the AI review over GCC's findings --------------------------------------------------------------


def _gcc_beside_cppcheck(tools: Path) -> Path:
    """On test_evaluate's SOURCE: the over-read cppcheck also reports (line 6), and a NULL argument only
    GCC sees (line 5) -- the shapes GCC 13.2 wrote on fw-sample and on an unchecked malloc."""
    return executable(tools / "gcc", """
        import json, sys
        if '--version' in sys.argv: print('gcc (fake) 13.2.0'); raise SystemExit()
        if '--help' in sys.argv: print('Usage: gcc -fanalyzer -fdiagnostics-format=sarif-stderr'); raise SystemExit()
        unit = sys.argv[-1]
        def result(rule, text, line, cwe):
            return {'ruleId': rule, 'level': 'warning', 'message': {'text': text},
                    'taxa': [{'id': cwe, 'toolComponent': {'name': 'cwe'}}],
                    'locations': [{'physicalLocation': {'artifactLocation': {'uri': unit, 'uriBaseId': 'PWD'},
                                                        'region': {'startLine': line, 'startColumn': 5}}}]}
        results = [result('-Wanalyzer-out-of-bounds', 'stack-based buffer over-read', 6, '121'),
                   result('-Wanalyzer-possible-null-argument', "use of possibly-NULL 'dst' where non-null expected",
                          5, '690')]
        doc = {'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'GNU C17'}}, 'results': results}]}
        sys.stderr.write(json.dumps(doc) + '\\n')
    """)


@pytest.fixture
def reviewed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Workspace:
    from test_evaluate import SOURCE  # noqa: PLC0415

    monkeypatch.delenv("CODE_ANALYZER_NO_MODEL", raising=False)
    source = tmp_path / "project"
    source.mkdir()
    (source / "a.c").write_text(SOURCE, encoding="utf-8")
    tools = fake_tools(tmp_path, source / "a.c")
    tools["gcc"] = _gcc_beside_cppcheck(tmp_path / "fake tools")
    return evaluate(source, eval_dir=tmp_path / "eval", profile="generic-sesip",
                    buildctx=load_buildctx(buildctx_file(tmp_path, tools)), compile_db=False).workspace


def _named(name: str, *replies: bytes):  # noqa: ANN202
    from fake_transport import FakeTransport  # noqa: PLC0415

    from code_analyzer.model.client import Endpoint, ModelClient  # noqa: PLC0415
    from code_analyzer.model.egress import open_target  # noqa: PLC0415
    return ModelClient(Endpoint("http://127.0.0.1:11434/v1", name), transport=FakeTransport(*replies),
                       egress=lambda ep: open_target(ep, resolver=lambda h, p: ("127.0.0.1",)))


def _conclusion(workspace: Workspace) -> dict:
    manifest, inventory, run_dir = conclusion.load_manifest(workspace)
    code = CodeIndex.for_run(workspace, run_dir)
    store = Store(workspace.index_path)
    try:
        return conclusion.build(workspace, store, active.active_profile(workspace), manifest=manifest,
                                inventory=inventory,
                                functions={path: [f.name for f in items] for path, items in code.by_path.items()})
    finally:
        store.close()


def _pvs(workspace: Workspace) -> dict[str, dict]:
    store = Store(workspace.index_path)
    try:
        return {",".join(row["tools"]): row for row in store.all_pvs()}
    finally:
        store.close()


def test_gccs_findings_go_through_the_ai_review_and_merge_on_the_conclusion(reviewed: Workspace) -> None:
    """Measured on fw-sample's mod_04 and mod_06 through the page (2026-12-03): one entry per defect whatever
    tools reported it, the entries only GCC reported verified like any other, and opposite verdicts on one
    left to the evaluator."""
    pvs = _pvs(reviewed)
    assert set(pvs) == {"cppcheck,gcc", "gcc"}
    shared, alone = pvs["cppcheck,gcc"]["pv_id"], pvs["gcc"]["pv_id"]
    assert pvs["gcc"]["family"] == "null-dereference" and pvs["gcc"]["level_basis"] == "unmapped"

    run(reviewed, _named("model-a", reply(verdict("CONFIRMED", 6, "return tmp[4];"))), depth="quick",
        targets=[shared], job_id="J1")
    run(reviewed, _named("model-a", reply(verdict("CONFIRMED", 5, "strcpy(dst, tmp);",
                                                  rationale="dst is never checked."))),
        depth="quick", targets=[alone], job_id="J2")
    result = _conclusion(reviewed)
    rows = {risk["pv_id"]: risk for risk in result["risks"]}
    assert set(rows) == {shared, alone}
    # cppcheck's two lines and GCC's line are one entry, and its basis names every tool
    assert rows[shared]["tools"] == ["cppcheck", "gcc"] and rows[shared]["also"] == []
    assert rows[shared]["basis"] == "cppcheck、gcc 报出，AI 复核确认" and rows[shared]["level"] == "high"
    # what only GCC reported was verified too, and is a risk on the model's word
    assert rows[alone]["basis"] == "gcc 报出，AI 复核确认" and rows[alone]["verdict"] == "CONFIRMED"
    assert rows[alone]["title"] == "可能使用空指针" and rows[alone]["reason"] == "dst is never checked."

    # a second model says the opposite on GCC's entry: neither speaks for it, the evaluator decides
    run(reviewed, _named("model-b", reply(verdict("FALSE_POSITIVE", 5, "strcpy(dst, tmp);",
                                                  rationale="every caller passes a buffer."))),
        depth="quick", targets=[alone], job_id="J3")
    for _ in range(2):                    # as the job left it, and as a rebuild from the ledger replays it
        result = _conclusion(reviewed)
        rows = {risk["pv_id"]: risk for risk in result["risks"]}
        assert rows[alone]["opposed"] and rows[alone]["disputed"] and rows[alone]["tools"] == ["gcc"]
        assert rows[alone]["basis"] == "各模型结论相反（model-a 确认成立、model-b 认为不成立），保留待人确认"
        assert [(m["model"], m["verdict"]) for m in rows[alone]["models"]] == [
            ("model-a", "CONFIRMED"), ("model-b", "FALSE_POSITIVE")]
        assert not rows[shared]["opposed"] and result["counts"]["models_opposed_pending"] == 1
        assert result["dismissed"] == []
        reindex(reviewed)
