"""The page in Chinese, English and Spanish: every word has all three, and nothing Chinese leaks into the others.

The catalogues are keyed by the Chinese sentence, so these tests read the code itself for the keys: every Chinese
string constant in the modules that word the page, every Chinese literal in app.js and every data-t key in
index.html must have an English and a Spanish entry with the same placeholders.
"""
from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

import pytest
from test_conclusion import (  # noqa: F401 (fixture used by name)
    BAD_LINE,
    EMPTY,
    build,
    model_on,
)
from test_review import client, reply, run, verdict
from test_review import workspace as workspace  # noqa: F401,PLC0414
from test_web import Client, _serve

from code_analyzer.aireview.code import CodeIndex
from code_analyzer.analysis import CancellationToken
from code_analyzer.evidence.store import Store
from code_analyzer.evidence.workspace import Workspace
from code_analyzer.i18n import CATALOG, norm, tr
from code_analyzer.jobs import lens_job
from code_analyzer.model.broker import Broker, Preempted
from code_analyzer.sesip import active, conclusion, translate
from code_analyzer.settings import Settings
from code_analyzer.web.blocks import block
from code_analyzer.web.server import App

ROOT = Path(__file__).resolve().parents[1] / "code_analyzer"
STATIC = ROOT / "web" / "static"
CJK = re.compile(r"[\u3000-\u303f\u4e00-\u9fff\uff00-\uffef“”]")
PLACEHOLDER = re.compile(r"\{(\w+)\}")


def _check(keys: list[str], catalogs: dict[str, dict[str, Any]]) -> list[str]:
    problems = []
    for lang, catalog in catalogs.items():
        for key in keys:
            if key not in catalog:
                problems.append(f"{lang}: no entry for {key!r}")
                continue
            entry, wanted = catalog[key], set(PLACEHOLDER.findall(key))
            for name, form in (entry.items() if isinstance(entry, dict) else [("", entry)]):
                found = set(PLACEHOLDER.findall(form))
                # the singular may spell its count out ("1 file"): it alone may drop {n}
                if found != wanted and not (name == "one" and found == wanted - {"n"}):
                    problems.append(f"{lang}: placeholders differ for {key!r}: {form!r}")
                if CJK.search(form):
                    problems.append(f"{lang}: Chinese left in the entry for {key!r}")
    return problems


def _python_keys(path: Path) -> tuple[list[str], list[str]]:
    """(Chinese string constants outside docstrings, Chinese text inside f-strings)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docs = {id(node.body[0].value) for node in ast.walk(tree)
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and node.body
            and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)}
    keys, fstrings = [], []
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            fstrings += [v.value for v in node.values if isinstance(v, ast.Constant) and CJK.search(str(v.value))]
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs \
                and CJK.search(node.value):
            keys.append(node.value)
    return keys, fstrings


def test_every_server_word_is_in_english_and_spanish() -> None:
    keys: list[str] = []
    for path in (ROOT / "sesip" / "conclusion.py", ROOT / "web" / "blocks.py"):
        found, fstrings = _python_keys(path)
        assert fstrings == [], f"{path.name}: Chinese inside an f-string cannot be translated: {fstrings}"
        keys += found
    server = (ROOT / "web" / "server.py").read_text(encoding="utf-8")
    keys += re.findall(r'\btr\(\w+, "([^"]+)"', server)
    assert len(keys) > 200
    assert _check(sorted(set(keys)), CATALOG) == []


def test_every_page_word_is_in_english_and_spanish() -> None:
    catalogs = json.loads((STATIC / "i18n.json").read_text(encoding="utf-8"))
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    keys = []
    for line in script.splitlines():
        if line.lstrip().startswith(("//", "*", "/*")):
            continue
        for match in re.finditer(r"`[^`]*`", line):
            text = re.sub(r"\$\{(?:[^{}]|\{[^{}]*\})*\}", "", match.group(0))  # what is inside ${} is code
            assert not CJK.search(text), f"Chinese in a template literal cannot be translated: {line.strip()}"
        keys += [k for k in re.findall(r"'((?:[^'\\\n]|\\.)*)'", line) if CJK.search(k) and k != "中文"]
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    keys += re.findall(r'data-t(?:-aria|-placeholder)?="([^"]+)"', html)
    assert len(set(keys)) > 400
    assert _check(sorted(set(keys)), {"en": catalogs["en"], "es": catalogs["es"]}) == []


def test_language_and_plural() -> None:
    assert (norm("en-US"), norm("ES"), norm(""), norm(None), norm("fr")) == ("en", "es", "zh", "zh", "zh")
    assert tr("en", "{n} 个二进制文件", n=1) == "1 binary file" and tr("en", "{n} 个二进制文件", n=3) == "3 binary files"
    assert tr("zh", "{n} 个二进制文件", n=3) == "3 个二进制文件"
    assert tr("es", "一句没有收录的话") == "一句没有收录的话"   # a missing entry shows the Chinese, never a bare key


def test_the_conclusion_in_english_and_spanish(workspace: Workspace) -> None:
    for lang, heading in (("en", "## Risks"), ("es", "## Riesgos")):
        result = build_in(workspace, lang)
        risk = result["risks"][0]
        assert result["lang"] == lang and not CJK.search(result["headline"]) and not CJK.search(risk["title"])
        assert not any(CJK.search(note) for note in result["notes"])
        assert not any(CJK.search(p["why"]) for p in result["parts"])
        text = conclusion.to_markdown(result, "demo", source="/src/demo", at="2026-11-30 14:00", lang=lang)
        assert heading in text and not CJK.search(text), [line for line in text.splitlines() if CJK.search(line)]
    assert build_in(workspace, "en")["risks"][0]["title"] == "Possible buffer overflow"
    assert build_in(workspace, "es")["risks"][0]["title"] == "Posible desbordamiento de búfer"


def build_in(workspace: Workspace, lang: str) -> dict[str, Any]:
    manifest, inventory, run_dir = conclusion.load_manifest(workspace)
    code = CodeIndex.for_run(workspace, run_dir)
    store = Store(workspace.index_path)
    try:
        return conclusion.build(workspace, store, active.active_profile(workspace), manifest=manifest,
                                inventory=inventory, lang=lang,
                                functions={path: [f.name for f in items] for path, items in code.by_path.items()})
    finally:
        store.close()


def test_what_the_ai_wrote_is_marked_until_translated(workspace: Workspace, model_on: None) -> None:  # noqa: F811
    looks = sum(1 for t in lens_job.make_plan(lens_job.setup(workspace), depth="full").targets if t.tier == "T2")
    summary, fix = "读取了数组末尾之后的一个元素。", "把下标改成 3，或把数组加大。"
    model, _ = client(reply(verdict("CONFIRMED", 6, BAD_LINE, summary_zh=summary, fix_zh=fix)), *[reply(EMPTY)] * looks)
    run(workspace, model, depth="full")
    assert build(workspace)["untranslated"] == []                       # Chinese needs no translation
    es = build_in(workspace, "es")
    [risk] = es["risks"]
    # not translated yet: the AI's own English rationale, marked, and the generic advice in Spanish
    assert risk["reason_lang"] == "en" and not CJK.search(risk["reason"])
    assert risk["fix_from"] == "generic" and risk["fix"].startswith("Comprobar")
    assert sorted(es["untranslated"]) == sorted([summary, fix])
    en = build_in(workspace, "en")
    assert en["risks"][0]["reason_lang"] == "" and en["risks"][0]["reason"] == risk["reason"]
    workspace.ledger.append("ai_translation", lang="es", model="m", items=[
        [conclusion.text_sha(summary), "Lee un elemento más allá del final del array."],
        [conclusion.text_sha(fix), "Cambiar el índice a 3 o agrandar el array."]])
    es = build_in(workspace, "es")
    [risk] = es["risks"]
    assert (risk["reason"], risk["reason_lang"]) == ("Lee un elemento más allá del final del array.", "")
    assert (risk["fix"], risk["fix_from"], risk["fix_lang"]) == ("Cambiar el índice a 3 o agrandar el array.", "ai", "")
    assert es["untranslated"] == [] and build_in(workspace, "en")["untranslated"] == sorted([summary, fix])


def test_a_translation_answer_is_parsed_strictly() -> None:
    assert translate.parse('{"t": ["a", "b"]}', 2) == ["a", "b"]
    assert translate.parse('```json\n{"t": ["a"]}\n```', 1) == ["a"]
    assert translate.parse('Sure: {"t": ["a"]}', 1) == ["a"]
    assert translate.parse('{"t": ["a"]}', 2) is None                  # one sentence short: none is trusted
    assert translate.parse('{"t": ["a", ""]}', 2) is None
    assert translate.parse("not json", 1) is None
    messages = translate.messages("es", ["一句"])
    assert "Spanish" in messages[0]["content"] and json.loads(messages[1]["content"]) == ["一句"]


class _PreemptOnce(Broker):
    """The conversation takes the GPU once, in the middle of the translation."""

    def __init__(self) -> None:
        super().__init__(resume_after=0)
        self.preempted = False

    def chat(self, *args: Any, **kwargs: Any) -> Any:
        if not self.preempted:
            self.preempted = True
            raise Preempted()
        return super().chat(*args, **kwargs)


def test_the_translation_pass_records_what_the_model_wrote(workspace: Workspace, model_on: None) -> None:  # noqa: F811
    model, transport = client(reply({"t": ["Uno.", "Dos."]}))
    lines: list[str] = []
    done = translate.run(workspace, client=model, broker=_PreemptOnce(), token=CancellationToken(), lang="es",
                         texts=["一。", "二。", "一。"], progress=lines.append)
    assert done == 2 and any("yielded the GPU" in line for line in lines)      # waited, did not give up
    [record] = workspace.ledger.of("ai_translation")
    assert record["lang"] == "es" and record["items"] == [[conclusion.text_sha("一。"), "Uno."],
                                                          [conclusion.text_sha("二。"), "Dos."]]
    assert conclusion.translations(workspace, "es") == {conclusion.text_sha("一。"): "Uno.",
                                                         conclusion.text_sha("二。"): "Dos."}
    assert conclusion.translations(workspace, "en") == {}
    model, _ = client(reply({"t": ["only one"]}))                               # a short answer is not used
    assert translate.run(workspace, client=model, broker=Broker(resume_after=0), token=CancellationToken(),
                         lang="en", texts=["一。", "二。"]) == 0
    assert len(workspace.ledger.of("ai_translation")) == 1


def test_the_timeline_in_english() -> None:
    record = {"seq": 3, "at": "", "kind": "call_finished", "call_id": "C1", "status": "partial", "exit_code": 10}
    item = block(record, "en")
    assert item is not None and item["title"].startswith("Tools finished C1: done;") and not CJK.search(item["detail"])
    job = {"seq": 4, "at": "", "kind": "event_said", "text": "任务 J1（quick）结束，退出码 0",
           "job_event": {"id": "J1", "kind": "quick", "status": "finished", "exit_code": 0, "error": ""}}
    assert block(job, "es")["detail"] == "Tarea J1 (quick): ha terminado, código de salida 0"  # type: ignore[index]
    assert block(job)["detail"] == "任务 J1（quick）结束，退出码 0"                          # type: ignore[index]
    done = {"seq": 5, "at": "", "kind": "ai_translation", "lang": "es", "items": [["a", "x"], ["b", "y"]]}
    assert block(done, "en")["title"] == "AI notes translated (es)"                       # type: ignore[index]
    assert block(done)["detail"] == "2 句" and block(done, "en")["detail"] == "2 sentences"  # type: ignore[index]


@pytest.mark.parametrize("lang", ["en", "es"])
def test_the_server_answers_in_the_page_language(workspace: Workspace, lang: str) -> None:  # noqa: F811
    app = App(Settings(data_root=workspace.root.parent))
    httpd = _serve(app)
    try:
        base = f"/api/e/{workspace.root.name}"
        status, _, payload = Client(app).request("GET", f"{base}/conclusion?lang={lang}")
        body = json.loads(payload)["conclusion"]
        assert status == 200 and body["lang"] == lang and not CJK.search(body["headline"])
        status, headers, payload = Client(app).request("GET", f"{base}/conclusion.md?lang={lang}")
        assert status == 200 and f"conclusion-{lang}.md" in headers["content-disposition"]
        assert not CJK.search(payload.decode())
        status, _, payload = Client(app).request("GET", f"{base}?lang={lang}")
        assert status == 200 and not any(CJK.search(b["title"]) for b in json.loads(payload)["blocks"])
        status, _, payload = Client(app).request("GET", f"{base}/conclusion")             # no lang: Chinese
        assert "AI 没有运行" in json.loads(payload)["conclusion"]["headline"]
        status, _, payload = Client(app).request("GET", "/static/i18n.json")
        assert status == 200 and "en" in json.loads(payload)
    finally:
        httpd.shutdown()
