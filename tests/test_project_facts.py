"""What the whole tree says about one unit: computed by the program, stated as exactly what was established."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fake_transport import delta, sse
from test_review import BOOT, USAGE, client, reply, run, verdict
from test_review import model_on as model_on  # noqa: F401,PLC0414 (autouse fixture)
from test_review import workspace as workspace  # noqa: F401,PLC0414

from code_analyzer.aireview import contracts, prompt
from code_analyzer.aireview import lenses as lens_mod
from code_analyzer.aireview.code import CodeIndex
from code_analyzer.aireview.facts import ProjectFacts, describe, render
from code_analyzer.evidence.store import Store
from code_analyzer.evidence.workspace import Workspace
from code_analyzer.jobs import lens_job
from code_analyzer.llm.index import build_index
from code_analyzer.sesip import active, conclusion

# A core header in the shape of CMSIS core_cm23.h: a guard, a fallback, and an #else arm that reads address 0.
CORE = """\
#ifndef CORE_M23_H
#define CORE_M23_H
#ifndef __VTOR_PRESENT
  #define __VTOR_PRESENT 0U /* default */
#endif
#ifndef GENERIC_ONLY
static unsigned get_vector(int irq)
{
#if defined (__VTOR_PRESENT) && (__VTOR_PRESENT == 1U)
  unsigned *vectors = (unsigned *) VTOR;
#else
  unsigned *vectors = (unsigned *)0x0U;
#endif
  return vectors[irq + IRQ_OFFSET];
}
#endif
#define IRQ_OFFSET 16
#endif
"""


def tree(tmp_path: Path, files: dict[str, str], units: int = 12) -> tuple[Path, list[dict[str, Any]]]:
    """A source tree with ``files`` and enough other translation units to count as a whole build."""
    source = tmp_path / "tree"
    files = {**{f"src/unit{i}.c": f"int unit{i}(void) {{ return {i}; }}\n" for i in range(units)}, **files}
    for name, text in files.items():
        (source / name).parent.mkdir(parents=True, exist_ok=True)
        (source / name).write_text(text, encoding="utf-8")
    inventory = [{"path": name, "language": "header" if name.endswith(".h") else "c",
                  "is_header": name.endswith(".h")} for name in sorted(files)]
    return source, inventory


def facts_of(tmp_path: Path, files: dict[str, str], **kwargs: Any) -> ProjectFacts:
    defines = kwargs.pop("defines", ())
    source, inventory = tree(tmp_path, files, **kwargs)
    return ProjectFacts.from_index(build_index(source, inventory), defines=defines)


def test_a_header_no_translation_unit_reaches_is_unreferenced_and_one_that_is_reached_is_included(
        tmp_path: Path) -> None:
    facts = facts_of(tmp_path, {
        "inc/core_m7.h": "int m7(void);\n", "inc/core_m23.h": CORE, "inc/device.h": '#include <core_m7.h>\n',
        "inc/old_device.h": '#include "core_m23.h"\n', "src/main.c": '#include "device.h"\nint main(void) { return 0; }\n'})
    used = facts.inclusion("inc/core_m7.h")
    assert used["state"] == "included" and used["units"] == 1 and used["direct"] == ["inc/device.h"]
    # Named, but only by a header nothing includes: no translation unit reaches it either way.
    unused = facts.inclusion("inc/core_m23.h")
    assert unused["state"] == "unreferenced" and unused["named_by"] == 1 and "computed" not in unused
    assert facts.inclusion("inc/old_device.h")["named_by"] == 0
    assert facts.inclusion("src/main.c")["state"] == "unit"   # whether a .c is compiled, the tree does not say


def test_an_uploaded_snippet_says_nothing_about_what_is_built(tmp_path: Path) -> None:
    facts = facts_of(tmp_path, {"core_m23.h": CORE}, units=1)
    assert facts.inclusion("core_m23.h") == {"files": 2, "units_total": 1, "state": "unknown", "why": "small"}
    data = facts.for_unit("core_m23.h", 7, 15, (12, 14))
    assert "translation unit" not in render(data) and describe(data)["statement"] == ""


def test_two_headers_of_one_name_leave_inclusion_unknown(tmp_path: Path) -> None:
    facts = facts_of(tmp_path, {"a/conf.h": "#define A 1\n", "b/conf.h": "#define A 2\n",
                                "src/main.c": '#include <conf.h>\nint main(void) { return A; }\n'})
    for path in ("a/conf.h", "b/conf.h"):
        assert facts.inclusion(path)["state"] == "unknown" and facts.inclusion(path)["why"] == "ambiguous"
    assert "more than one file" in render(facts.for_unit("a/conf.h", 1, 1))


def test_an_include_named_by_a_macro_is_followed_through_its_definitions(tmp_path: Path) -> None:
    files = {"inc/dev.h": "int dev(void);\n", "inc/spare.h": "int spare(void);\n",
             "src/main.c": "#include DEVICE_HEADER\nint main(void) { return 0; }\n"}
    defined = facts_of(tmp_path / "a", {**files, "inc/conf.h": '#define DEVICE_HEADER "dev.h"\n'})
    assert defined.inclusion("inc/dev.h")["state"] == "included"
    assert defined.inclusion("inc/spare.h") == {"files": 16, "units_total": 13, "state": "unreferenced",
                                                "name": "spare.h", "named_by": 0}
    # The tree defines it nowhere: only a command line can, and the fact says so instead of "not built".
    undefined = facts_of(tmp_path / "b", files).inclusion("inc/spare.h")
    assert undefined["state"] == "unreferenced" and undefined["computed"] == 1
    assert undefined["computed_macros"] == ["DEVICE_HEADER"]
    assert "compiler's command line" in render({"inclusion": undefined})
    given = facts_of(tmp_path / "c", files, defines=['DEVICE_HEADER="dev.h"'])
    assert given.inclusion("inc/dev.h")["state"] == "included"


def test_the_arms_around_a_unit_and_every_definition_of_what_they_test(tmp_path: Path) -> None:
    facts = facts_of(tmp_path, {"inc/core_m23.h": CORE, "inc/core_m33.h": "#define __VTOR_PRESENT 1U\n"})
    data = facts.for_unit("inc/core_m23.h", 7, 15, (12, 14),
                          ["  unsigned *vectors = (unsigned *)0x0U;", "#endif", "  return vectors[irq + IRQ_OFFSET];"])
    # The include guard says nothing about a build; the arm opened above the function does.
    assert data["outer"] == [{"line": 6, "text": "#ifndef GENERIC_ONLY"}]
    names = [m["name"] for m in data["macros"]]
    assert names == ["__VTOR_PRESENT", "IRQ_OFFSET", "GENERIC_ONLY"] and "U" not in names
    vtor = data["macros"][0]
    assert vtor["shown"] == [{"path": "inc/core_m23.h", "line": 4, "text": "#define __VTOR_PRESENT 0U",
                              "guard": "#ifndef __VTOR_PRESENT"}]
    assert vtor["elsewhere"] == 1 and vtor["in_condition"]       # core_m33.h is not connected to this file
    assert data["macros"][2]["shown"] == [] and data["macros"][2]["elsewhere"] == 0
    text = render(data)
    assert "#define __VTOR_PRESENT 0U   (inside #ifndef __VTOR_PRESENT)" in text
    assert "no #define anywhere in the scanned tree" in text and "line 6: #ifndef GENERIC_ONLY" in text
    assert "no #include directive in the tree names core_m23.h" in text
    page = describe(data, "en")
    assert page["state"] == "unreferenced" and "no #include in the source names core_m23.h" in page["statement"]
    assert page["macros"][0]["notes"] == ["1 more definition in a file not connected to this one by #include"]


def test_an_else_arm_says_which_condition_it_is_the_else_of(tmp_path: Path) -> None:
    facts = facts_of(tmp_path, {"src/port.c": "#if defined(FAST)\nint a;\n#elif SLOW > 1\nint b;\n#else\n"
                                              "int port(void)\n{\n  return 0;\n}\n#endif\n"})
    data = facts.for_unit("src/port.c", 6, 9)
    assert data["outer"] == [{"line": 5, "text": "#else branch of: #if defined(FAST); #elif SLOW > 1"}]
    assert [m["name"] for m in data["macros"]] == ["FAST", "SLOW"]


def test_facts_are_bounded_and_say_what_was_left_out(tmp_path: Path) -> None:
    facts = facts_of(tmp_path, {"inc/core_m23.h": CORE})
    text = render(facts.for_unit("inc/core_m23.h", 7, 15, (12, 14)), limit=260)
    assert len(text) < 360 and text.endswith("of facts not shown: the limit was reached)")


def test_a_lens_is_given_the_facts_as_data_and_the_rules_for_reading_them(workspace: Workspace) -> None:  # noqa: F811
    context = lens_job.setup(workspace)
    assert context.code.facts is not None and "boot.c" in context.code.facts.files
    (workspace.source / "boot.c").write_text("#define ROUNDS 32\n#ifdef BOOT_CHECK\n" + BOOT + "#endif\n",
                                             encoding="utf-8")
    inventory = [{"path": name, "language": "c", "is_header": False} for name in ("a.c", "boot.c")]
    context.code.facts = ProjectFacts.from_index(build_index(workspace.source, inventory), defines=["BOOT_CHECK=1"])
    plan = lens_job.make_plan(context)
    target = next(t for t in plan.targets if t.tier == "T1")
    request = prompt.build(target, lens_mod.get("verify"), context.code, context.profile,
                           candidate=lens_job.candidate_for(context, target))
    system, user = (m["content"] for m in request.messages)
    assert contracts.FACTS_RULE in system
    assert system.index("## Project facts") < system.index("## Untrusted material")
    # a.c has no condition, no macro on the candidate's lines and is a translation unit: nothing to say.
    assert "Project facts" not in user
    boot = next(f for f in context.code.functions() if f.name == "check_hash")
    where = (boot.line_start + 2, boot.line_end + 2)
    judged = lens_job.relevance.Target("T1", "PV-9", "verify", "boot.c", boot.name, *where, where, 1.0, ["test"])
    user = prompt.build(judged, lens_mod.get("verify"), context.code, context.profile,
                        candidate={"label": "PV-9", "family": "buffer", "members": []}).messages[1]["content"]
    assert '<data source="project facts" trust="untrusted">' in user and "line 2: #ifdef BOOT_CHECK" in user
    assert "given to the analysers on the command line as BOOT_CHECK=1" in user
    # A first look is not given them (measured: the block cost it findings); its prompt is what it was.
    look = lens_job.relevance.Target("T2", boot.key, "memory", "boot.c", boot.name, *where, where, 1.0, ["test"])
    first = prompt.build(look, lens_mod.get("memory"), context.code, context.profile).messages
    assert "Project facts" not in first[0]["content"] and "Project facts" not in first[1]["content"]
    # A macro a lens asks to see is found, not reported missing because it is not a function.
    (name, text), (_, missing) = prompt.need_code(context.code, ["ROUNDS", "NOPE"], path="boot.c")
    assert name == "ROUNDS" and "boot.c:1  #define ROUNDS 32" in text and "no definition of NOPE" in missing


def test_a_verify_is_asked_for_again_when_the_facts_under_its_unit_change(workspace: Workspace) -> None:  # noqa: F811
    """The unit's own text is the same; what the rest of the build says about it is not."""
    context = lens_job.setup(workspace)

    def plan(reviewed: set[str]) -> dict[str, dict[str, Any]]:
        made = lens_job.relevance.plan(pvs=context.pvs, code=context.code, profile=context.profile,
                                       reviewed=reviewed, depth="full")
        return {tier: {t.key + "/" + t.lens: t for t in made.targets if t.tier == tier} for tier in ("T1", "T2")}

    before = plan(set())
    assert before["T1"] and before["T2"]
    # Two plain translation units: no facts, and the key is the unit's text alone, as it always was.
    assert all(t.facts_sha == "" and t.review_key.count(":") == 3 for t in before["T1"].values())
    paid = {t.review_key for tier in before.values() for t in tier.values()}
    assert plan(paid) == {"T1": {}, "T2": {}}
    # The build now defines names the entries' lines use: the verifies are owed again, the first looks are not.
    inventory = [{"path": name, "language": "c", "is_header": False} for name in ("a.c", "boot.c")]
    context.code.facts = ProjectFacts.from_index(build_index(workspace.source, inventory),
                                                 defines=["memcpy=checked_copy", "strcpy=checked_str"])
    after = plan(paid)
    assert after["T1"] and after["T2"] == {}
    for name, target in after["T1"].items():
        assert target.text_sha == before["T1"][name].text_sha and target.facts_sha
        assert target.review_key.startswith(before["T1"][name].review_key + ":")
    assert plan(paid | {t.review_key for t in after["T1"].values()}) == {"T1": {}, "T2": {}}


def test_the_facts_are_cached_beside_the_function_index_and_rebuilt_when_missing(workspace: Workspace) -> None:  # noqa: F811
    context = lens_job.setup(workspace)
    caches = sorted(p.name for p in (workspace.root / "aireview").glob("*.json"))
    assert [name.split("-v")[0] for name in caches] == ["code-index", "project-facts"]
    # An index cached before there were facts: both are written again, not read without them.
    next((workspace.root / "aireview").glob("project-facts-*.json")).unlink()
    again = CodeIndex.for_run(workspace, context.run_dir)
    assert again.facts is not None and set(again.facts.files) == {"a.c", "boot.c"}


def test_an_entry_in_a_header_nothing_includes_says_so_and_stays_on_the_list(tmp_path: Path) -> None:
    class Code:
        facts = facts_of(tmp_path, {"inc/core_m23.h": CORE, "inc/used.h": "int used(void);\n",
                                    "src/main.c": '#include "used.h"\nint main(void) { return 0; }\n'})

    def items() -> list[dict[str, Any]]:
        return [{"path": "inc/core_m23.h", "dismissed_by": ""}, {"path": "inc/used.h", "dismissed_by": ""},
                {"path": "src/main.c", "dismissed_by": ""}, {"path": "inc/core_m23.h", "dismissed_by": "ai"}]

    rows = items()
    assert conclusion._mark_unbuilt(Code, rows, "zh") == 1          # open risks only; the dismissed one is marked too
    assert "源码里没有任何 #include 提到 core_m23.h" in rows[0]["unbuilt"] and rows[3]["unbuilt"] == rows[0]["unbuilt"]
    assert rows[1]["unbuilt"] == "" and rows[2]["unbuilt"] == "" and len(rows) == 4   # marked, never removed
    english = items()
    conclusion._mark_unbuilt(Code, english, "en")
    assert english[0]["unbuilt"].startswith("This file is a header. None of the 13 translation units scanned")
    assert conclusion._mark_unbuilt(None, items(), "zh") == 0


def test_opposite_verdicts_keep_the_entry_and_the_page_gets_the_tree_facts(workspace: Workspace) -> None:  # noqa: F811
    model, _ = client(reply(verdict("CONFIRMED", 6, "return tmp[4];", level_suggestion="error",
                                    summary_zh="越界", fix_zh="改下标")))
    run(workspace, model, targets=["PV-0001"])
    context = lens_job.setup(workspace)
    store = Store(workspace.index_path)
    try:
        result = conclusion.build(workspace, store, active.active_profile(workspace), code=context.code)
    finally:
        store.close()
    # Two translation units are a snippet: nothing is said about what is built, and nothing is marked.
    assert result["risks"] and all(risk["unbuilt"] == "" for risk in result["risks"])
    assert "构建（程序）" not in conclusion.to_markdown(result, "x")


def test_an_answer_cut_off_by_its_own_reasoning_is_asked_for_once_more_with_room(workspace: Workspace) -> None:  # noqa: F811
    """A model that thinks first can spend the whole cap before the answer: empty text, finish "length"."""
    full = verdict("FALSE_POSITIVE", 6, "return tmp[4];")
    cut = sse(delta(content=json.dumps(full)[:40], finish_reason="length"), USAGE)
    model, transport = client(cut, reply(full))
    result = run(workspace, model, targets=["PV-0001"])
    assert (result["started"], result["grounding"]) == (1, {"verify": [1, 1]})
    caps = [body["max_tokens"] for body in transport.bodies]
    assert caps == [lens_job.LOCAL_MAX_TOKENS["verdict"], lens_job.LOCAL_MAX_TOKENS["verdict"] * 3]


def test_an_answer_that_never_comes_is_one_failed_look(workspace: Workspace) -> None:  # noqa: F811
    """Still nothing with three times the room: said as a failed look, not retried as a host failure."""
    silent = sse(delta(content="", finish_reason="length"), USAGE)
    model, transport = client(silent, silent)
    run(workspace, model, targets=["PV-0001"])
    record = workspace.ledger.of("ai_review")[-1]
    assert record["status"] == "failed" and "empty response" in record["reason"] and len(transport.bodies) == 2
