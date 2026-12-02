"""M3: the local web server -- its security boundary and the deterministic evaluation flow."""
from __future__ import annotations

import http.client
import io
import json
import threading
import time
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from test_evaluate import fake_tools, project

from code_analyzer.evidence.analyze import _record_buildctx
from code_analyzer.evidence.buildctx_schema import default_buildctx
from code_analyzer.evidence.workspace import Workspace
from code_analyzer.settings import Settings
from code_analyzer.web.blocks import blocks
from code_analyzer.web.server import App, make_handler


def _serve(app: App) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
    httpd.daemon_threads = True
    app.port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


@pytest.fixture
def server(tmp_path: Path):
    app = App(Settings(data_root=tmp_path / "evaluations"))
    httpd = _serve(app)
    yield app
    httpd.shutdown()


PROXIED = "192.168.5.34:8787"


@pytest.fixture
def proxied(tmp_path: Path):
    """The page published by a reverse proxy on this host at /code-analyzer/ (settings web_url)."""
    app = App(Settings(data_root=tmp_path / "evaluations", web_url=f"http://{PROXIED}/code-analyzer/"))
    httpd = _serve(app)
    yield app
    httpd.shutdown()


class Client:
    def __init__(self, app: App, *, host: str | None = None) -> None:
        self.app = app
        self.host = host or f"127.0.0.1:{app.port}"
        self.cookie = ""

    def request(self, method: str, path: str, body: Any = None, *, headers: dict[str, str] | None = None,
                origin: bool = True, raw: bytes | None = None) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port, timeout=30)
        sent = {"Host": self.host, **(headers or {})}
        if self.cookie:
            sent["Cookie"] = self.cookie
        data = raw
        if body is not None:
            data = json.dumps(body).encode()
            sent.setdefault("Content-Type", "application/json")
        if method == "POST" and origin:
            sent.setdefault("Origin", f"http://{self.host}")
        conn.request(method, path, body=data, headers=sent)
        response = conn.getresponse()
        payload = response.read()
        result = response.status, {k.lower(): v for k, v in response.getheaders()}, payload
        conn.close()
        return result

    def login(self) -> Client:
        """Sign-in was dropped (2026-11-30); kept so the flow tests read as before."""
        return self

    def get(self, path: str) -> Any:
        status, _, payload = self.request("GET", path)
        assert status == 200, payload
        return json.loads(payload)

    def post(self, path: str, body: Any, expect: int = 200) -> Any:
        status, _, payload = self.request("POST", path, body)
        assert status == expect, payload
        return json.loads(payload)


def test_no_sign_in_but_the_host_is_still_checked(server: App) -> None:
    anonymous = Client(server)
    for path in ("/", "/static/app.js", "/api/state"):
        status, headers, _ = anonymous.request("GET", path)
        assert status == 200 and "default-src 'self'" in headers["content-security-policy"]
        assert "set-cookie" not in headers
    # an old bookmarked sign-in link lands on the page
    status, headers, _ = anonymous.request("GET", "/login?token=whatever")
    assert status == 303 and headers["location"] == "./"
    status, _, payload = anonymous.request("GET", "/health")
    assert status == 200 and json.loads(payload) == {"ok": True}
    assert Client(server, host="evil.example:80").request("GET", "/health")[0] == 403
    assert Client(server, host="evil.example:80").request("GET", "/api/state")[0] == 403


def test_the_proxy_address_is_accepted_only_when_configured(server: App, proxied: App) -> None:
    through = Client(proxied, host=PROXIED)
    assert through.request("GET", "/api/state")[0] == 200
    assert through.request("POST", "/api/evaluations", {"source": "/nonexistent"})[0] == 400  # past Host and Origin
    assert through.request("POST", "/api/evaluations", {"source": "/tmp"},
                           headers={"Origin": "http://evil.example"})[0] == 403
    assert proxied.urls() == [f"http://{PROXIED}/code-analyzer/", f"http://127.0.0.1:{proxied.port}/"]
    assert Client(proxied).request("GET", "/api/state")[0] == 200
    assert Client(server, host=PROXIED).request("GET", "/api/state")[0] == 403


def test_the_page_uses_relative_urls_so_it_works_under_a_path_prefix() -> None:
    """Behind the gateway the page lives at /code-analyzer/; a root-absolute URL would reach another service."""
    static = Path(__file__).parents[1] / "code_analyzer" / "web" / "static"
    for name in ("index.html", "app.js", "app.css"):
        text = (static / name).read_text(encoding="utf-8")
        for quote in ("'", '"', "`", "("):
            for root in ("/api", "/static", "/login", "/health"):
                assert f"{quote}{root}" not in text, f"{name}: root-absolute {quote}{root}"


def test_host_origin_and_content_type_are_enforced(server: App) -> None:
    client = Client(server)
    assert Client(server, host="evil.example:80").request("GET", "/api/state")[0] == 403
    assert client.request("POST", "/api/evaluations", {"source": "/tmp"}, origin=False)[0] == 403
    assert client.request("POST", "/api/evaluations", {"source": "/tmp"},
                          headers={"Origin": "http://evil.example"})[0] == 403
    status, _, _ = client.request("POST", "/api/evaluations", raw=b"source=/tmp",
                                  headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 415


def _evaluation(server: App, client: Client, tmp_path: Path, profile: str = "generic-sesip") -> tuple[str, Workspace]:
    store = server.sources / f"t-{len(list(server.sources.glob('t-*')))}"
    store.mkdir(parents=True)
    source = project(store)
    created = client.post("/api/evaluations", {"source": str(source), "confidentiality": "public",
                                               "profile": profile}, expect=201)
    workspace = Workspace(server.data_root / created["id"])
    context = default_buildctx()
    for name, path in fake_tools(tmp_path, source / "a.c").items():
        context["tools"][name]["executable"] = str(path)
    _record_buildctx(workspace, context)
    return created["id"], workspace


def _wait(client: Client, evaluation: str, timeout: float = 60) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        jobs = client.get(f"/api/e/{evaluation}")["jobs"]
        if jobs and all(job["status"] != "running" for job in jobs):
            return jobs[-1]
        time.sleep(0.2)
    raise AssertionError("job did not finish")


def test_the_whole_flow_with_buttons_only(server: App, tmp_path: Path) -> None:
    client = Client(server).login()
    evaluation, workspace = _evaluation(server, client, tmp_path)
    started = client.post(f"/api/e/{evaluation}/run_tools", {}, expect=202)
    assert started["job"]["id"] == "J1"
    assert client.request("POST", f"/api/e/{evaluation}/run_tools", {})[0] in (202, 409)
    job = _wait(client, evaluation)
    assert job["status"] == "finished" and job["exit_code"] == 0, job

    view = client.get(f"/api/e/{evaluation}")
    assert view["triage"]["partition_main"] == 1 and view["profile"]["status"] == "builtin"
    kinds = [b["kind"] for b in view["blocks"]]
    assert kinds[:2] == ["event", "profile"] and "summary" in kinds

    listing = client.get(f"/api/e/{evaluation}/pvs?partition=main")
    [row] = listing["rows"]
    detail = client.get(f"/api/e/{evaluation}/pvs/{row['pv_id']}")
    # What the whole tree says about the entry's unit rides along (aireview/facts.py); a two-file sample
    # with no conditions around the entry has nothing to say, and says nothing.
    assert detail["tree"] == {}
    assert len(detail["members"]) == 2 and any(line["marked"] for line in detail["source"]["lines"])

    marked = client.post(f"/api/e/{evaluation}/pvs/{row['pv_id']}/status",
                         {"status": "false_positive", "note": "bounds checked by caller"})
    assert marked["pv"]["status"] == "false_positive"
    assert client.request("POST", f"/api/e/{evaluation}/pvs/{row['pv_id']}/status", {"status": "maybe"})[0] == 400

    exported = client.post(f"/api/e/{evaluation}/export", {"variant": "shareable", "formats": ["xlsx", "md", "csv"]})
    export = exported["export"]
    assert export["leak_check"] == "passed" and export["dispositioned"] == 1 and export["entries"] == 0
    status, headers, data = client.request("GET", f"/api/e/{evaluation}/exports/{export['id']}/pv-list.xlsx")
    assert status == 200 and "attachment" in headers["content-disposition"]
    with zipfile.ZipFile(io.BytesIO(data)) as book:
        sheet = book.read("xl/worksheets/sheet2.xml").decode()
    assert "bounds checked by caller" in sheet and str(tmp_path) not in sheet

    # the disposition survives a rebuild of the index
    client.post(f"/api/e/{evaluation}/profile/confirm", {"by": "fgt"})
    _wait(client, evaluation)
    assert client.get(f"/api/e/{evaluation}/pvs/{row['pv_id']}")["pv"]["status"] == "false_positive"
    assert client.get(f"/api/e/{evaluation}")["profile"]["status"] == "confirmed"


def test_source_never_leaves_the_scanned_tree(server: App, tmp_path: Path) -> None:
    client = Client(server).login()
    evaluation, _ = _evaluation(server, client, tmp_path)
    (tmp_path / "secret.txt").write_text("key", encoding="utf-8")
    for path in ("../secret.txt", "/etc/passwd", "a.c/../../secret.txt"):
        status, _, _ = client.request("GET", f"/api/e/{evaluation}/source?path={path}&line=1")
        assert status in (400, 404), path
    view = client.get(f"/api/e/{evaluation}/source?path=a.c&line=4&radius=2")
    assert [line["n"] for line in view["lines"]] == [2, 3, 4, 5, 6]


def _zip(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


@pytest.mark.parametrize(("name", "data", "expect"), [
    ("st.pdf", b"%PDF-1.7\n...", 200),
    ("st.pdf", b"not a pdf", 400),
    ("st.exe", b"MZ", 400),
    ("st.docx", _zip({"word/document.xml": b"<w:document/>"}), 200),
    ("bomb.docx", _zip({"word/document.xml": b"0" * (5 * 1024 * 1024)}), 400),
    ("empty.docx", _zip({"other.xml": b"x"}), 400),
])
def test_document_uploads_are_checked(server: App, tmp_path: Path, name: str, data: bytes, expect: int) -> None:
    client = Client(server).login()
    evaluation, workspace = _evaluation(server, client, tmp_path)
    status, _, payload = client.request("POST", f"/api/e/{evaluation}/documents", raw=data,
                                        headers={"Content-Type": "application/octet-stream", "X-Filename": name})
    assert status == expect, payload
    if expect == 200:
        assert workspace.ledger.of("document_added")[-1]["name"] == name


def test_blocks_are_derived_from_the_ledger_only() -> None:
    records = [{"seq": 1, "kind": "evaluation_created", "source": "/s", "confidentiality": "client"},
               {"seq": 2, "kind": "something_internal"},
               {"seq": 3, "kind": "pv_status", "pv_id": "PV-0001", "status": "false_positive", "note": "n", "by": "a"}]
    out = blocks(records)
    assert [b["id"] for b in out] == ["1", "3"] and out[1]["refs"] == {"pv": "PV-0001"}
    assert blocks(records, after=1)[0]["id"] == "3"


def test_saying_something_needs_the_model_lane(server: App, tmp_path: Path) -> None:
    client = Client(server).login()
    evaluation, _ = _evaluation(server, client, tmp_path)
    status, _, payload = client.request("POST", f"/api/e/{evaluation}/say", {"text": "你好"})
    assert status == 409 and "CODE_ANALYZER_NO_MODEL" in json.loads(payload)["error"]
    view = client.get(f"/api/e/{evaluation}")
    assert view["agent"]["available"] is False and view["approvals"] == []


def test_an_approval_card_is_decided_by_the_page_only_with_its_hash(server: App, tmp_path: Path) -> None:
    from code_analyzer.kernel import approvals

    client = Client(server).login()
    evaluation, workspace = _evaluation(server, client, tmp_path)
    client.post(f"/api/e/{evaluation}/run_tools", {}, expect=202)
    _wait(client, evaluation)
    card = approvals.show(workspace, {"tool": "export", "arguments": {"variant": "internal", "formats": ["csv"]},
                                      "summary": "导出清单", "writes": ["pv-list.csv"]})
    view = client.get(f"/api/e/{evaluation}")
    assert [a["approval_id"] for a in view["approvals"]] == [card["approval_id"]]
    [shown] = [b for b in view["blocks"] if b["kind"] == "approval"]
    assert shown["refs"]["sha"] == card["args_sha256"] and shown["refs"]["expires_at"] == card["expires_at"]
    status, _, _ = client.request("POST", f"/api/e/{evaluation}/approvals/{card['approval_id']}/decide",
                                  {"decision": "approve", "sha": "bad"})
    assert status == 400
    card = approvals.show(workspace, {"tool": "export", "arguments": {"variant": "internal", "formats": ["csv"]},
                                      "summary": "导出清单", "writes": ["pv-list.csv"]})
    decided = client.post(f"/api/e/{evaluation}/approvals/{card['approval_id']}/decide",
                          {"decision": "approve", "sha": card["args_sha256"]})
    assert decided["card"]["kind"] == "export" and workspace.ledger.of("export_written")


def test_review_is_planned_by_the_page_and_started_only_with_a_budget(server: App, tmp_path: Path) -> None:
    client = Client(server).login()
    evaluation, workspace = _evaluation(server, client, tmp_path)
    client.post(f"/api/e/{evaluation}/run_tools", {}, expect=202)
    _wait(client, evaluation)
    plan = client.post(f"/api/e/{evaluation}/review/plan", {"depth": "quick"})["plan"]
    assert plan["counts"]["T1"] == 1 and plan["budget_minutes"] >= 1 and plan["basis"].startswith("估算")
    status, _, _ = client.request("POST", f"/api/e/{evaluation}/review/start", {"depth": "quick"})
    assert status == 400                      # no budget, no GPU time
    status, _, payload = client.request("POST", f"/api/e/{evaluation}/review/start",
                                        {"depth": "quick", "budget_minutes": 5})
    assert status == 409 and "CODE_ANALYZER_NO_MODEL" in json.loads(payload)["error"]
    assert not workspace.ledger.of("review_granted")
    view = client.get(f"/api/e/{evaluation}/coverage")["coverage"]
    assert view["listed"] == 1 and view["verified"] == 0 and view["triage"]["partition_main"] == 1


def test_the_page_plans_a_full_review_and_says_when_it_takes_more_than_one_run(
        server: App, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from code_analyzer.jobs import lens_job  # noqa: PLC0415
    client = Client(server).login()
    evaluation, _workspace = _evaluation(server, client, tmp_path)
    client.post(f"/api/e/{evaluation}/run_tools", {}, expect=202)
    _wait(client, evaluation)
    normal = client.post(f"/api/e/{evaluation}/review/plan", {"depth": "normal"})["plan"]
    full = client.post(f"/api/e/{evaluation}/review/plan", {"depth": "full"})["plan"]
    assert full["targets"] > normal["targets"] and full["max_minutes"] == 240
    assert full["needed_minutes"] == full["budget_minutes"] <= full["max_minutes"]
    # ten hours of looks: one run gets the most it may take, and the plan says what the whole needs
    monkeypatch.setattr(lens_job, "estimate", lambda _ws, _plan, **_kw: (36000.0, "估算：测试"))
    long = client.post(f"/api/e/{evaluation}/review/plan", {"depth": "full"})["plan"]
    assert long["budget_minutes"] == 240 and long["needed_minutes"] == 720


def test_an_unpinned_evaluation_is_pinned_by_a_click(server: App, tmp_path: Path) -> None:
    client = Client(server).login()
    evaluation, workspace = _evaluation(server, client, tmp_path)
    data = workspace.evaluation
    data["model_pin"] = None
    (workspace.root / "evaluation.json").write_text(json.dumps(data), encoding="utf-8")
    assert client.get(f"/api/e/{evaluation}")["model_pin"] is None
    pinned = client.post(f"/api/e/{evaluation}/pin_model", {})["model_pin"]
    assert pinned["addresses"] and workspace.evaluation["model_pin"]["host"] == pinned["host"]
    assert workspace.ledger.of("model_pinned")[-1]["by"] == "analyst"
    assert any(b["title"].startswith("模型主机已钉住") for b in client.get(f"/api/e/{evaluation}")["blocks"])


def test_an_index_from_an_older_version_is_rebuilt_when_the_page_opens(server: App, tmp_path: Path) -> None:
    client = Client(server).login()
    evaluation, workspace = _evaluation(server, client, tmp_path)
    client.post(f"/api/e/{evaluation}/run_tools", {}, expect=202)
    _wait(client, evaluation)
    import sqlite3
    with sqlite3.connect(workspace.index_path) as db:
        db.execute("UPDATE meta SET value = '1' WHERE key = 'schema_version'")
    view = client.get(f"/api/e/{evaluation}")
    assert view["jobs"][-1]["kind"] == "reindex"
    _wait(client, evaluation)
    assert client.get(f"/api/e/{evaluation}")["triage"]["partition_main"] == 1


def test_only_a_public_evaluation_can_switch_the_public_model_on(server: App, tmp_path: Path) -> None:
    client = Client(server).login()
    evaluation, workspace = _evaluation(server, client, tmp_path)          # created public
    view = client.get(f"/api/e/{evaluation}")["public_model"]
    assert view["configured"] is False and view["allowed"] is False
    switched = client.post(f"/api/e/{evaluation}/allow_public_model", {"allow": True})["public_model"]
    assert switched["switched_on"] is True and switched["allowed"] is False   # nothing configured to use
    assert workspace.ledger.of("public_model_allowed")[-1]["by"] == "analyst"
    data = workspace.evaluation
    data["confidentiality"], data["allow_public_model"] = "client", False
    (workspace.root / "evaluation.json").write_text(json.dumps(data), encoding="utf-8")
    status, _, payload = client.request("POST", f"/api/e/{evaluation}/allow_public_model", {"allow": True})
    assert status == 400 and "local GPU" in json.loads(payload)["error"]


def test_a_diff_against_an_old_index_rebuilds_it_first(server: App, tmp_path: Path) -> None:
    client = Client(server).login()
    first, base = _evaluation(server, client, tmp_path)
    client.post(f"/api/e/{first}/run_tools", {}, expect=202)
    _wait(client, first)
    import sqlite3
    with sqlite3.connect(base.index_path) as db:
        db.execute("UPDATE meta SET value = '1' WHERE key = 'schema_version'")
    status, _, payload = client.request("GET", f"/api/e/{first}/diff?against={first}")
    assert status == 409 and "being rebuilt" in json.loads(payload)["error"]
    _wait(client, first)
    diff = client.get(f"/api/e/{first}/diff?against={first}")["diff"]
    assert diff["counts"]["kept"] == 1 and diff["counts"]["new"] == diff["counts"]["gone"] == 0


def test_job_numbers_continue_across_a_restart(server: App, tmp_path: Path) -> None:
    client = Client(server).login()
    evaluation, workspace = _evaluation(server, client, tmp_path)
    assert client.post(f"/api/e/{evaluation}/run_tools", {}, expect=202)["job"]["id"] == "J1"
    _wait(client, evaluation)
    restarted = App(Settings(data_root=server.data_root))            # a new server process, same evaluation
    job = restarted.jobs.start(evaluation, "noop", lambda _job: 0)
    assert job.id == "J2" and workspace.ledger.of("job_started")[-1]["job"] == "J2"


def test_a_review_may_use_another_model_the_host_lists_and_no_other(
        server: App, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client = Client(server).login()
    default = server.settings.review_model
    # with the model channel off nothing is asked of the host: the configured model is the only choice
    assert client.get("/api/models")["models"] == {"available": [default], "default": default,
                                                    "chat": server.settings.local_model, "listed": False,
                                                    "reason": "CODE_ANALYZER_NO_MODEL=1"}
    evaluation, workspace = _evaluation(server, client, tmp_path)
    client.post(f"/api/e/{evaluation}/run_tools", {}, expect=202)
    _wait(client, evaluation)
    status, _, payload = client.request("POST", f"/api/e/{evaluation}/review/plan",
                                        {"depth": "quick", "model": "model-b"})
    assert status == 409 and "only the configured" in json.loads(payload)["error"]

    listed = {"available": [default, "model-b"], "default": default, "chat": default, "listed": True, "reason": ""}
    monkeypatch.setattr(server, "models", lambda: listed)
    # the default model already answered the one entry: its plan is empty, model-b's is not
    from code_analyzer.jobs import lens_job  # noqa: PLC0415
    key = lens_job.make_plan(lens_job.setup(workspace), depth="quick").targets[0].review_key
    workspace.ledger.append("ai_review", tier="T1", key="PV-0001", lens="verify", review_key=key, status="done",
                            model=default, gpu_seconds=10.0)
    assert client.post(f"/api/e/{evaluation}/review/plan", {"depth": "quick"})["plan"]["targets"] == 0
    plan = client.post(f"/api/e/{evaluation}/review/plan", {"depth": "quick", "model": "model-b"})["plan"]
    assert plan["model"] == "model-b" and plan["targets"] == 1
    status, _, payload = client.request("POST", f"/api/e/{evaluation}/review/plan",
                                        {"depth": "quick", "model": "model-c"})
    assert status == 409 and "does not serve model-c" in json.loads(payload)["error"]
    status, _, payload = client.request("POST", f"/api/e/{evaluation}/quick", {"model": "model-c"})
    assert status == 409 and "does not serve model-c" in json.loads(payload)["error"]


def test_a_review_client_talks_to_the_chosen_model_on_the_pinned_host(server: App, tmp_path: Path) -> None:
    from code_analyzer.model.evaluation import client_for  # noqa: PLC0415
    client = Client(server).login()
    _evaluation_id, workspace = _evaluation(server, client, tmp_path)
    chosen = client_for(workspace, server.settings, review=True, model="model-b")
    default = client_for(workspace, server.settings, review=True)
    assert chosen.endpoint.model == "model-b" and default.endpoint.model == server.settings.review_model
    assert chosen.endpoint.base_url == default.endpoint.base_url
