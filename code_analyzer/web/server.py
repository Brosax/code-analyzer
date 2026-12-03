"""The local web server: the evaluation page and its JSON API (docs/v3-web-api.md).

Security, in order of the checks every request meets:

1. Bound to 127.0.0.1 only.  Other machines reach it only through a reverse
   proxy on this host, at the address named by the ``web_url`` setting.
2. ``Host`` must be ``127.0.0.1:<port>``, ``localhost:<port>`` or the host of
   ``web_url`` -- a page on another origin that DNS-rebinds a name to this
   machine is refused.
3. No sign-in: the page is meant for the lab's internal network, and anyone who
   can reach it may use it (decided 2026-11-30; the one-time link and session
   cookie are gone, and an old ``/login`` link just lands on the page).
4. A new evaluation's source tree is an uploaded archive, unpacked under
   ``<home>/sources`` (upload.py); a create naming a directory is accepted only
   inside that store, so no request can point an evaluation at the rest of this
   machine's disk.
5. A POST also needs a same-origin ``Origin`` and a JSON body (uploads: an
   octet-stream with ``X-Filename``), so another local page cannot drive it.
6. Responses carry ``Content-Security-Policy: default-src 'self'``; the page
   has no inline script and inserts every piece of data with textContent.

The model is reached only by the conversation and by review/extraction jobs, always through
the one broker and the evaluation's pinned host (model/evaluation.py).
"""
from __future__ import annotations

import errno
import hashlib
import io
import json
import re
import shutil
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from ..aireview import contracts
from ..aireview import lenses as lens_mod
from ..aireview import prompt as lens_prompt
from ..aireview.code import CodeIndex
from ..aireview.facts import describe as describe_facts
from ..errors import UserError
from ..evidence import overlays
from ..evidence.analyze import carry_buildctx, ensure_index, evaluate, reindex
from ..evidence.store import Store, index_current
from ..evidence.workspace import EVALUATION_FILE, Workspace, _atomic
from ..export.listing import LeakFound, export
from ..i18n import norm as norm_lang
from ..i18n import tr
from ..jobs import buildctx_job, compile_db_job, extract_job, lens_job
from ..jobs.manager import Job, JobManager
from ..kernel import approvals, tools
from ..kernel.loop import Kernel
from ..kernel.session import Conversation
from ..kernel.tools import review_plan
from ..model.broker import Broker
from ..model.client import Endpoint, ModelClient, ModelError, disabled_by_env
from ..model.evaluation import (
    client_for,
    local_endpoint,
    local_models,
    pin_local,
    public_allowed,
)
from ..model.probe import latest_probe
from ..persist import json_bytes
from ..sesip import active, conclusion, relevance
from ..sesip import translate as translate_job
from ..sesip.coverage import coverage
from ..sesip.diff import compare
from ..sesip.profile import BUILTINS
from ..settings import Settings, home, load_settings
from ..tools import TOOL_NAMES
from . import upload
from .blocks import blocks

BIND_HOST = "127.0.0.1"
MAX_REVIEW_MINUTES = 240.0
MODELS_TTL = 60.0                # seconds the model host's list is trusted before asking again
QUICK_REVIEW_MINUTES = 60.0      # the GPU time an upload's automatic review may use
MAX_JSON = 1024 * 1024
MAX_PREVIEW_CHOICES = 500
MAX_DOCUMENT = 64 * 1024 * 1024
DOCX_LIMITS = {"unpacked": 200 * 1024 * 1024, "entries": 2000, "part": 50 * 1024 * 1024, "ratio": 100}
SOURCE_RADIUS = 40
STATIC = {"app.js": "text/javascript; charset=utf-8", "app.css": "text/css; charset=utf-8",
          "i18n.json": "application/json; charset=utf-8"}
_ID = r"[A-Za-z0-9._-]+"


class HttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class App:
    def __init__(self, settings: Settings | None = None, *, port: int = 0) -> None:
        self.settings = settings or load_settings()
        self.data_root = self.settings.data_root.expanduser()
        self.data_root.mkdir(parents=True, exist_ok=True)
        self.port = port
        self.jobs = JobManager(on_finish=self._job_finished, on_start=self._job_started, seed=self._last_job_number)
        # One GPU, one broker, shared by every evaluation this server hosts.
        self.broker = Broker()
        self._conversations: dict[str, Conversation] = {}
        self._deltas: dict[str, list[dict[str, Any]]] = {}
        self._conclusions: dict[tuple[str, str], tuple[tuple[int, int], dict[str, Any]]] = {}
        self._models: tuple[float, dict[str, Any]] | None = None
        self._code: dict[str, tuple[str, CodeIndex]] = {}
        self.codec = _probed_codec(self.settings)
        self._lock = threading.Lock()
        self.sources = upload.sources_root(home())
        # Custom review agents (lenses written on the page) sit beside the evaluations they serve.
        lens_mod.use_custom_dir(self.data_root.parent / "lenses")
        # Reconcile once, at startup: a call left open now was left by a process
        # that died.  Never again while serving -- a call open then is this
        # server's own running job.
        for root in self.data_root.iterdir():
            if (root / EVALUATION_FILE).is_file():
                try:
                    Workspace.open(root)
                except (OSError, UserError, ValueError):
                    continue

    def urls(self) -> list[str]:
        """Where the page is: through the proxy first when there is one, then direct."""
        direct = f"http://{BIND_HOST}:{self.port}/"
        return [self.settings.web_url, direct] if self.settings.web_url else [direct]

    # -- evaluations ------------------------------------------------------------------
    def workspace(self, evaluation: str) -> Workspace:
        if not re.fullmatch(_ID, evaluation):
            raise HttpError(404, "no such evaluation")
        root = self.data_root / evaluation
        if not (root / EVALUATION_FILE).is_file():
            raise HttpError(404, "no such evaluation")
        return Workspace(root)

    def evaluations(self) -> list[dict[str, Any]]:
        out = []
        for root in sorted(self.data_root.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            if (root / EVALUATION_FILE).is_file():
                try:
                    out.append(self.summary(Workspace(root)))
                except (OSError, ValueError):
                    continue
        return out

    def summary(self, workspace: Workspace) -> dict[str, Any]:
        evaluation = workspace.evaluation
        profile = active.active_profile(workspace)
        running = self.jobs.running(workspace.root.name)
        return {"id": workspace.root.name, "name": workspace.root.name, "source": evaluation["source"],
                "confidentiality": evaluation["confidentiality"], "created_at": evaluation.get("created_at"),
                "profile": {"name": profile.name, "status": profile.status}, "counts": self.triage(workspace),
                "running_job": running.summary() if running else None}

    def triage(self, workspace: Workspace) -> dict[str, int] | None:
        if not index_current(workspace.index_path):
            return None
        store = Store(workspace.index_path)
        try:
            return store.triage_counts() or None
        finally:
            store.close()

    def create(self, body: dict[str, Any]) -> dict[str, Any]:
        """A new evaluation of a tree already in the upload store (e.g. the same upload, another profile)."""
        source = Path(str(body.get("source") or "")).expanduser()
        if not source.is_absolute() or not source.is_dir():
            raise HttpError(400, "the source must be an absolute path to a directory")
        if not source.resolve().is_relative_to(self.sources.resolve()):
            raise HttpError(403, f"only an uploaded source tree (under {self.sources}) can be evaluated "
                                 "from the page; upload the code as an archive or a folder")
        return self._create(source, body, name="")

    def create_from_upload(self, stream: Any, length: int, filename: str, options: dict[str, Any]) -> dict[str, Any]:
        """Receive an archive, unpack it into the store, and create the evaluation over it."""
        self._options(options)
        try:
            model = self.check_model(options.get("model")) if options.get("review") != "off" else ""
        except UserError as error:
            raise HttpError(400, str(error)) from None
        archive, digest = upload.receive(stream, length, self.sources)
        try:
            unpacked = upload.unpack(archive, filename, self.sources, sha256=digest)
        finally:
            archive.unlink(missing_ok=True)
        try:
            created = self._create(unpacked.source, options, name=unpacked.name)
        except BaseException:
            shutil.rmtree(unpacked.root, ignore_errors=True)
            raise
        workspace = self.workspace(created["id"])
        workspace.ledger.append("source_uploaded", **unpacked.record(filename))
        job = self.quick(workspace, norm_lang(options.get("lang")), model) if options.get("review") != "off" else None
        return {**created, "files": unpacked.files, "bytes": unpacked.bytes, "skipped": unpacked.skipped,
                "job": job.summary() if job else None}

    def _options(self, body: dict[str, Any]) -> tuple[str, str]:
        confidentiality = body.get("confidentiality") or "client"
        if confidentiality not in ("client", "public"):
            raise HttpError(400, "confidentiality must be client or public")
        profile = str(body.get("profile") or "generic-sesip")
        if profile not in BUILTINS:
            raise HttpError(400, f"unknown built-in profile {profile}")
        if body.get("buildctx_from"):
            self.workspace(str(body["buildctx_from"]))
        return confidentiality, profile

    def _create(self, source: Path, body: dict[str, Any], *, name: str) -> dict[str, Any]:
        confidentiality, profile = self._options(body)
        workspace = Workspace.create(self.data_root, source, confidentiality=confidentiality,
                                     name=name, pin=pin_local(self.settings))
        active.select_builtin(workspace, profile)
        if body.get("buildctx_from"):
            carry_buildctx(self.workspace(str(body["buildctx_from"])), workspace)
        return {"id": workspace.root.name}

    # -- review agents (lenses) --------------------------------------------------------------
    def lenses(self) -> dict[str, Any]:
        """Every review agent with the whole system message it sends: built-ins (read-only) and custom ones."""
        return {"lenses": [_lens_view(lens) for lens in lens_mod.everything().values()],
                "max_words": lens_mod.MAX_WORDS, "max_custom": lens_mod.MAX_CUSTOM,
                "store": str(lens_mod.custom_dir() or "")}

    def _no_review_running(self) -> None:
        busy = [job for job in self.jobs.running_anywhere() if job.kind in ("review", "quick")]
        if busy:
            raise HttpError(409, "an AI review is running; change the agents when it has finished")

    def save_lens(self, body: dict[str, Any]) -> dict[str, Any]:
        """Create or replace a custom agent.  A built-in one is never changed: copy it into a new one."""
        lens_id = str(body.get("id") or "").strip()
        title = str(body.get("title") or "")
        if lens_id and not lens_mod.is_custom(lens_id):
            raise HttpError(400, "a built-in agent cannot be changed; save a copy as a new agent")
        if lens_id and lens_id not in lens_mod.load_custom():
            raise HttpError(404, f"no custom agent {lens_id}")
        self._no_review_running()
        lens = lens_mod.save_custom(lens_id=lens_id or lens_mod.new_custom_id(title), title=title,
                                    body=str(body.get("body") or ""), symbols=_words(body.get("symbols")),
                                    rule_families=_words(body.get("rule_families")))
        return {"lens": _lens_view(lens)}

    def delete_lens(self, lens_id: str) -> None:
        if lens_id not in lens_mod.load_custom():
            raise HttpError(404, f"no custom agent {lens_id}")
        self._no_review_running()
        lens_mod.delete_custom(lens_id)

    def preview_lens(self, workspace: Workspace, lens_id: str, target_key: str) -> dict[str, Any]:
        """The exact messages the agent would be sent about one unit of this evaluation -- nothing is sent."""
        lens = lens_mod.get(lens_id)
        context = lens_job.setup(workspace)
        verdict = lens.contract == "verdict"
        if verdict:
            listed = [r for r in sorted(context.pvs, key=lambda r: (-int(r.get("priority", 0)), str(r["pv_id"])))
                      if r.get("partition") in ("main", "unmapped")]
            choices = [str(r["pv_id"]) for r in listed]
        else:
            functions = list(context.code.functions())
            in_toe = [f for f in functions if context.profile.module_of(f.path) is not None] or functions
            choices = [f.key for f in in_toe]
        if not choices:
            raise HttpError(409, "nothing to show: the list is empty" if verdict else "no functions were found")
        key = target_key or choices[0]
        if key not in choices:
            raise HttpError(400, f"{key} is not one of this evaluation's "
                                 + ("list entries" if verdict else "functions"))
        plan = relevance.plan(pvs=context.pvs, code=context.code, profile=context.profile, reviewed=set(),
                              targets=[key], lens="" if verdict else lens_id)
        if not plan.targets:
            raise HttpError(409, f"{key} cannot be shown ({', '.join(plan.skipped) or 'not readable'})")
        target = plan.targets[0]
        # When this agent, at this version, already looked at the unit, show that look: the context lines a
        # plan writes (why the unit was chosen, the SFR) are the ones it was sent with.
        sent, older = _last_look(workspace, target, lens)
        if sent is not None:
            target.reasons = [str(r) for r in sent.get("reasons") or []] or target.reasons
            target.sfr_id, target.module = str(sent.get("sfr_id") or ""), str(sent.get("module") or target.module)
        candidate = lens_job.candidate_for(context, target) if verdict else None
        request = lens_prompt.build(target, lens, context.code, context.profile, candidate=candidate)
        return {"lens": lens.id, "target": target.as_dict(), "choices": choices[:MAX_PREVIEW_CHOICES],
                "messages": request.messages, "schema": request.schema,
                "tokens": lens_prompt.estimate_tokens(request),
                "sent": _sent_view(sent, request, lens, self.settings.local_endpoint) or older}

    # -- the conversation -------------------------------------------------------------------
    def models(self) -> dict[str, Any]:
        """The models a review may use: what the local host lists (asked at most once a minute)."""
        if disabled_by_env():
            return {"available": [self.settings.review_model], "default": self.settings.review_model,
                    "chat": self.settings.local_model, "listed": False, "reason": "CODE_ANALYZER_NO_MODEL=1"}
        with self._lock:
            cached = self._models
        if cached is not None and time.monotonic() - cached[0] < MODELS_TTL:
            return cached[1]
        found = local_models(self.settings)
        with self._lock:
            self._models = (time.monotonic(), found)
        return found

    def check_model(self, model: Any) -> str:
        """The review model to use: the configured one when none is named, else a model the host lists."""
        name = str(model or "").strip()
        if not name or name == self.settings.review_model:
            return self.settings.review_model
        found = self.models()
        if not found["listed"]:
            raise UserError(f"cannot use {name}: the model list could not be read ({found['reason']}); "
                            f"only the configured {self.settings.review_model} can be used now")
        if name not in found["available"]:
            raise UserError(f"the model host does not serve {name}; it serves {', '.join(found['available'])}")
        return name

    def agent_available(self, lang: str = "zh") -> tuple[bool, str]:
        if disabled_by_env():
            return False, tr(lang, "CODE_ANALYZER_NO_MODEL=1：模型通道已关闭，按钮仍可用")
        return True, ""

    def conversation(self, workspace: Workspace) -> Conversation:
        key = workspace.root.name
        with self._lock:
            conversation = self._conversations.get(key)
            if conversation is None:
                conversation = Conversation(workspace, lambda: self._kernel(workspace),
                                            on_delta=lambda event, key=key: self._delta(key, event))
                conversation.start()
                self._conversations[key] = conversation
            return conversation

    def _kernel(self, workspace: Workspace) -> Kernel:
        client = client_for(workspace, self.settings, tool_mode="native" if self.codec == "native" else "text")
        return Kernel(workspace, client, self.broker, self.services(), codec=self.codec,
                      triage=lambda: self.triage(workspace),
                      jobs=lambda: [job.summary() for job in self.jobs.jobs(workspace.root.name)])

    def services(self) -> tools.Services:
        return tools.Services(
            run_tools=lambda ws, chosen: self.run_tools(ws, chosen),
            jobs=lambda ws: [job.summary() for job in self.jobs.jobs(ws.root.name)],
            export=lambda ws, variant, formats: export(ws, variant, formats),
            rebuild=lambda ws: self.rebuild(ws),
            apply_patch=lambda ws, patch_id, selected: self.apply_patch(ws, patch_id, selected),
            review=lambda ws, arguments: self.review(ws, arguments),
            compile_db=lambda ws, number: self.compile_db(ws, number))

    def compile_db(self, workspace: Workspace, number: int) -> Job:
        def work(job: Job) -> int:
            outcome = compile_db_job.run(workspace, number, progress=lambda line: self.jobs.log(job, line),
                                         cancelled=job.token.is_cancelled)
            return 0 if outcome["usable"] else 20
        return self.jobs.start(workspace.root.name, "compile_db", work)

    def review(self, workspace: Workspace, arguments: dict[str, Any]) -> Job:
        """Start a targeted review job within the GPU budget the arguments carry (a human granted it)."""
        available, reason = self.agent_available()
        if not available:
            raise UserError(reason)
        budget = max(60.0, min(float(arguments.get("budget_minutes") or 10), MAX_REVIEW_MINUTES) * 60)

        channel = "public" if arguments.get("channel") == "public" else "local"
        model = self.check_model(arguments.get("model")) if channel == "local" else ""
        client = client_for(workspace, self.settings, review=True, channel=channel,
                            model=model)  # refuses before the job

        def work(job: Job) -> int:
            lens_job.run(workspace, client=client, broker=self.broker, token=job.token, job_id=job.id,
                         budget_seconds=budget, focus=arguments.get("focus") or {},
                         targets=list(arguments.get("targets") or []), depth=str(arguments.get("depth") or "normal"),
                         lens=str(arguments.get("lens") or ""), progress=lambda line: self.jobs.log(job, line))
            return 0
        return self.jobs.start(workspace.root.name, "review", work)

    def quick(self, workspace: Workspace, lang: str = "zh", model: str = "") -> Job:
        """The upload's own review: the tools, then the AI reading every function, as one job.

        Uploading is the grant for the AI time (recorded as such).  When the model cannot be used the
        job still finishes with the tools' result, and the ledger says why the AI did not run.  ``lang``: the
        uploader's page language -- what the AI wrote for the page is translated into it at the end.  ``model``:
        the review model the uploader chose (checked by the caller); the translation uses it too."""
        def work(job: Job) -> int:
            def log(line: str) -> None:
                self.jobs.log(job, line)

            outcome = evaluate(workspace.source, eval_dir=workspace.root, tools=None, progress=log,
                               cancellation=job.token)
            job.call_id = outcome.call_id
            if job.token.is_cancelled() or outcome.exit_code == 130:
                return outcome.exit_code
            # Splint and GCC need include paths a bare upload does not carry; give them the ones the tree
            # proves.  A patch for one re-runs the other's failed units too (buildctx_job.follow), so the
            # second pass only adds what the first tool never needed.  A tool a follow-up re-ran and left
            # failing gets another pass: its new failure may ask for what it could not ask for before (seen:
            # splint, once GCC's -I found its header, needing the host's architecture define).
            queue, passes = ["splint", "gcc"], 0
            while queue and passes < 6 and not job.token.is_cancelled():
                tool, passes = queue.pop(0), passes + 1
                try:
                    fixed = buildctx_job.auto(workspace, tool=tool, by="upload (quick review)", progress=log,
                                              cancelled=job.token.is_cancelled)
                    followed = [f for outcome in fixed for f in outcome.get("followed") or []]
                    for item in [*fixed, *followed]:
                        log(f"{item['tool']}: analysis reached {item['reached_before']} -> {item['reached_after']} file(s)")
                    queue += [f["tool"] for f in followed
                              if f["failed_after"] and f["tool"] in ("splint", "gcc") and f["tool"] not in queue]
                except (UserError, OSError, ValueError, KeyError) as error:
                    log(f"build context: automatic patch for {tool} skipped ({error})")
            available, reason = self.agent_available()
            if available and not workspace.evaluation.get("model_pin"):
                available, reason = False, "the model host could not be pinned when the code was uploaded"
            if available:
                try:
                    client = client_for(workspace, self.settings, review=True, model=model)
                    workspace.ledger.append("review_granted", budget_seconds=QUICK_REVIEW_MINUTES * 60,
                                            by="upload (quick review)", job=job.id,
                                            arguments={"depth": "full", **({"model": model} if model else {})})
                    lens_job.run(workspace, client=client, broker=self.broker, token=job.token, job_id=job.id,
                                 budget_seconds=QUICK_REVIEW_MINUTES * 60, depth="full", progress=log)
                    if lang != "zh" and not job.token.is_cancelled():
                        try:
                            self._translate(workspace, client, job, lang)
                        except Exception as error:  # noqa: BLE001 -- the review is done; its translation is extra
                            log(f"translate: failed: {error}")
                    return outcome.exit_code
                except (UserError, ModelError) as error:
                    reason = getattr(error, "message", None) or str(error)
            workspace.ledger.append("quick_review_skipped", job=job.id, reason=reason)
            log(f"AI review skipped: {reason}")
            return outcome.exit_code
        return self.jobs.start(workspace.root.name, "quick", work)

    def _translate(self, workspace: Workspace, client: Any, job: Job, lang: str) -> int:
        """What the AI wrote for the conclusion, into ``lang``.  A failure here costs the page its
        translation, never the job its result."""
        if not index_current(workspace.index_path):
            ensure_index(workspace)
        texts = self.conclusion(workspace, lang).get("untranslated") or []
        if not texts:
            return 0
        self.jobs.log(job, f"translate: {len(texts)} sentences the AI wrote into {lang}")
        try:
            return translate_job.run(workspace, client=client, broker=self.broker, token=job.token, lang=lang,
                                     texts=texts, progress=lambda line: self.jobs.log(job, line))
        except (UserError, ModelError) as error:
            self.jobs.log(job, f"translate: failed: {getattr(error, 'message', None) or error}")
            return 0

    def translate(self, workspace: Workspace, lang: str) -> Job:
        def work(job: Job) -> int:
            client = client_for(workspace, self.settings, review=True)
            self._translate(workspace, client, job, lang)
            return 0
        return self.jobs.start(workspace.root.name, "translate", work)

    def code(self, workspace: Workspace) -> CodeIndex | None:
        """The function index of the evaluation's last tool run, with what the whole tree says about a unit
        (aireview/facts.py); kept between requests, since those facts are megabytes to read."""
        _, _, run_dir = conclusion.load_manifest(workspace)
        if run_dir is None or not (run_dir / "inputs" / "source-inventory.json").is_file():
            return None
        with self._lock:
            cached = self._code.get(workspace.root.name)
        if cached is not None and cached[0] == run_dir.name:
            return cached[1]
        code = CodeIndex.for_run(workspace, run_dir)
        with self._lock:
            self._code[workspace.root.name] = (run_dir.name, code)
        return code

    def tree_facts(self, workspace: Workspace, entry: dict[str, Any]) -> dict[str, Any]:
        """What the program read off the whole tree about the unit a list entry sits in; {} when unknown."""
        try:
            code = self.code(workspace)
        except (OSError, ValueError, InterruptedError):
            return {}
        if code is None or code.facts is None:
            return {}
        _, start, end = relevance.pv_unit(code, entry)
        focus = (int(entry["line_start"]), int(entry["line_end"]))
        return code.facts.for_unit(str(entry["path"]), start, end, focus,
                                   code.lines(str(entry["path"]), *focus).values())

    def conclusion(self, workspace: Workspace, lang: str = "zh") -> dict[str, Any]:
        """The one-page conclusion, rebuilt only when the ledger or the index changed."""
        key = (workspace.root.name, lang)
        try:
            stamp = ((workspace.root / "ledger.jsonl").stat().st_size,
                     workspace.index_path.stat().st_mtime_ns if workspace.index_path.exists() else 0)
        except OSError:
            stamp = (0, 0)
        with self._lock:
            cached = self._conclusions.get(key)
        if cached is not None and cached[0] == stamp:
            return cached[1]
        manifest, inventory, run_dir = conclusion.load_manifest(workspace)
        if manifest is None or run_dir is None or not index_current(workspace.index_path):
            return {"ready": False}
        code = self.code(workspace) or CodeIndex.for_run(workspace, run_dir)
        functions = {path: [f.name for f in items] for path, items in code.by_path.items()}
        store = Store(workspace.index_path)
        try:
            result = conclusion.build(workspace, store, active.active_profile(workspace), functions=functions,
                                      manifest=manifest, inventory=inventory, lang=lang, code=code)
        finally:
            store.close()
        with self._lock:
            self._conclusions[key] = (stamp, result)
        return result

    def apply_patch(self, workspace: Workspace, patch_id: str, selected: list[int]) -> Job:
        def work(job: Job) -> int:
            outcome = buildctx_job.apply(workspace, patch_id, selected, progress=lambda line: self.jobs.log(job, line),
                                         cancelled=job.token.is_cancelled)
            self.jobs.log(job, f"{outcome['tool']}: failed units {outcome['failed_before']} -> "
                               f"{outcome['failed_after']}, reached {outcome['reached_before']} -> "
                               f"{outcome['reached_after']}")
            return 0
        return self.jobs.start(workspace.root.name, "patch", work)

    def _delta(self, key: str, event: dict[str, Any]) -> None:
        with self._lock:
            events = self._deltas.setdefault(key, [])
            events.append(event)
            del events[:-2000]
        self.jobs.poke()

    def deltas_since(self, key: str, index: int) -> tuple[list[dict[str, Any]], int]:
        with self._lock:
            events = self._deltas.get(key, [])
            start = max(0, len(events) - 2000) if index > len(events) else index
            return events[start:], len(events)

    def _job_started(self, job: Job) -> None:
        self.workspace(job.evaluation).ledger.append("job_started", job=job.id, job_kind=job.kind)

    def _last_job_number(self, evaluation: str) -> int:
        numbers = [int(match.group(1)) for record in self.workspace(evaluation).ledger.read()
                   for value in (record.get("job"), record.get("job_id"))
                   if isinstance(value, str) and (match := re.fullmatch(r"J(\d+)", value))]
        return max(numbers, default=0)

    def _job_finished(self, job: Job) -> None:
        conversation = self._conversations.get(job.evaluation)
        if conversation is None or not self.agent_available()[0]:
            return
        if job.kind in ("reindex", "translate"):
            return
        outcome = {"finished": "结束", "failed": "失败", "stopped": "已停止"}.get(job.status, job.status)
        text = f"任务 {job.id}（{job.kind}）{outcome}，退出码 {job.exit_code}" + (f"：{job.error}" if job.error else "")
        conversation.event(job.id, text, job_event={"id": job.id, "kind": job.kind, "status": job.status,
                                                    "exit_code": job.exit_code, "error": job.error or ""})

    # -- jobs ---------------------------------------------------------------------------
    def run_tools(self, workspace: Workspace, tools: list[str] | None) -> Job:
        def work(job: Job) -> int:
            outcome = evaluate(workspace.source, eval_dir=workspace.root, tools=tools or None,
                               progress=lambda line: self.jobs.log(job, line), cancellation=job.token)
            job.call_id = outcome.call_id
            return outcome.exit_code
        return self.jobs.start(workspace.root.name, "static", work)

    def extract_profile(self, workspace: Workspace) -> Job:
        def work(job: Job) -> int:
            extract_job.run(workspace, self.settings, self.broker, token=job.token,
                            progress=lambda line: self.jobs.log(job, line))
            return 0
        return self.jobs.start(workspace.root.name, "extract", work)

    def rebuild(self, workspace: Workspace) -> Job | None:
        """Re-grade and renumber under a changed profile.  Skipped while a job runs: that job
        rebuilds the list itself when it finishes, with the profile current then."""
        if not workspace.ledger.of("call_finished") or self.jobs.running(workspace.root.name):
            return None

        def work(job: Job) -> int:
            reindex(workspace, progress=lambda line: self.jobs.log(job, line))
            return 0
        return self.jobs.start(workspace.root.name, "reindex", work)


def make_handler(app: App) -> type[BaseHTTPRequestHandler]:
    routes_get: list[tuple[re.Pattern[str], str]] = [
        (re.compile(r"/api/state"), "state"),
        (re.compile(r"/api/models"), "models"),
        (re.compile(rf"/api/e/({_ID})"), "evaluation"),
        (re.compile(rf"/api/e/({_ID})/pvs"), "pvs"),
        (re.compile(rf"/api/e/({_ID})/pvs/(PV-\d+)"), "pv"),
        (re.compile(rf"/api/e/({_ID})/findings"), "findings"),
        (re.compile(rf"/api/e/({_ID})/source"), "source"),
        (re.compile(rf"/api/e/({_ID})/stream"), "stream"),
        (re.compile(rf"/api/e/({_ID})/exports/(E\d+)/({_ID})"), "download"),
        (re.compile(rf"/api/e/({_ID})/coverage"), "coverage"),
        (re.compile(rf"/api/e/({_ID})/conclusion"), "conclusion"),
        (re.compile(rf"/api/e/({_ID})/conclusion\.md"), "conclusion_md"),
        (re.compile(rf"/api/e/({_ID})/diff"), "diff"),
        (re.compile(r"/api/lenses"), "lenses"),
    ]
    routes_post: list[tuple[re.Pattern[str], str]] = [
        (re.compile(r"/api/evaluations"), "create"),
        (re.compile(r"/api/evaluations/upload"), "upload"),
        (re.compile(rf"/api/e/({_ID})/run_tools"), "run_tools"),
        (re.compile(rf"/api/e/({_ID})/quick"), "quick"),
        (re.compile(rf"/api/e/({_ID})/translate"), "translate"),
        (re.compile(rf"/api/e/({_ID})/jobs/(J\d+)/stop"), "stop"),
        (re.compile(rf"/api/e/({_ID})/pvs/(PV-\d+)/status"), "status"),
        (re.compile(rf"/api/e/({_ID})/pvs/accept_proposed"), "accept"),
        (re.compile(rf"/api/e/({_ID})/profile"), "profile"),
        (re.compile(rf"/api/e/({_ID})/profile/confirm"), "confirm"),
        (re.compile(rf"/api/e/({_ID})/export"), "export"),
        (re.compile(rf"/api/e/({_ID})/documents"), "document"),
        (re.compile(rf"/api/e/({_ID})/extract"), "extract"),
        (re.compile(rf"/api/e/({_ID})/say"), "say"),
        (re.compile(rf"/api/e/({_ID})/interrupt"), "interrupt"),
        (re.compile(rf"/api/e/({_ID})/typing"), "typing"),
        (re.compile(rf"/api/e/({_ID})/approvals/(A\d+)/decide"), "decide"),
        (re.compile(rf"/api/e/({_ID})/review/plan"), "review_plan"),
        (re.compile(rf"/api/e/({_ID})/review/start"), "review_start"),
        (re.compile(rf"/api/e/({_ID})/pin_model"), "pin_model"),
        (re.compile(rf"/api/e/({_ID})/allow_public_model"), "allow_public"),
        (re.compile(rf"/api/e/({_ID})/compile_db/propose"), "compile_db_propose"),
        (re.compile(rf"/api/e/({_ID})/compile_db/run"), "compile_db_run"),
        (re.compile(r"/api/lenses"), "lens_save"),
        (re.compile(r"/api/lenses/(custom-[a-z0-9-]{1,41})/delete"), "lens_delete"),
        (re.compile(rf"/api/e/({_ID})/lenses/([a-z0-9-]{{1,48}})/preview"), "lens_preview"),
    ]

    class Handler(BaseHTTPRequestHandler):
        server_version = "code-analyzer"
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args: Any) -> None:
            return

        # -- plumbing -----------------------------------------------------------------
        def _host_ok(self) -> bool:
            host = self.headers.get("Host", "")
            allowed = {f"127.0.0.1:{app.port}", f"localhost:{app.port}"}
            if app.settings.web_url:
                allowed.add(urlsplit(app.settings.web_url).netloc)
            return host in allowed

        def _send(self, status: int, body: bytes, content_type: str = "application/json",
                  headers: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, value: Any) -> None:
            self._send(status, json_bytes(value))

        def _error(self, status: int, message: str) -> None:
            self._json(status, {"error": message})

        def _guard(self) -> bool:
            if not self._host_ok():
                self.close_connection = True
                self._error(403, "wrong Host header")
                return False
            return True

        def _body(self, limit: int = MAX_JSON) -> bytes:
            length = int(self.headers.get("Content-Length") or 0)
            if length > limit:
                raise HttpError(413, f"request body exceeds {limit} bytes")
            return self.rfile.read(length)

        def _json_body(self) -> dict[str, Any]:
            if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
                raise HttpError(415, "the request body must be application/json")
            try:
                value = json.loads(self._body().decode("utf-8") or "{}")
            except (UnicodeError, json.JSONDecodeError):
                raise HttpError(400, "the request body is not valid JSON") from None
            if not isinstance(value, dict):
                raise HttpError(400, "the request body must be a JSON object")
            return value

        # -- GET ----------------------------------------------------------------------
        def do_GET(self) -> None:  # noqa: N802
            if not self._guard():
                return
            split = urlsplit(self.path)
            path, query = split.path, {k: v[-1] for k, v in parse_qs(split.query).items()}
            try:
                if path == "/login":  # a bookmarked sign-in link from before sign-in was dropped
                    return self._send(303, b"", "text/plain", {"Location": "./"})
                if path == "/health":
                    return self._json(200, {"ok": True})
                if path in ("/", "/index.html"):
                    return self._static("index.html", "text/html; charset=utf-8")
                if path.startswith("/static/") and path[8:] in STATIC:
                    return self._static(path[8:], STATIC[path[8:]])
                for pattern, name in routes_get:
                    match = pattern.fullmatch(path)
                    if match:
                        return getattr(self, f"get_{name}")(*match.groups(), query=query)
                self._error(404, "not found")
            except HttpError as error:
                self._error(error.status, str(error))
            except (UserError, ValueError, KeyError) as error:
                self._error(400, str(error).strip("'"))
            except (BrokenPipeError, ConnectionResetError):
                return

        def _static(self, name: str, content_type: str) -> None:
            data = resources.files("code_analyzer.web").joinpath("static", name).read_bytes()
            self._send(200, data, content_type)

        def get_models(self, *, query: dict[str, str]) -> None:
            self._json(200, {"models": app.models()})

        def get_state(self, *, query: dict[str, str]) -> None:
            self._json(200, {"evaluations": app.evaluations(), "builtin_profiles": list(BUILTINS), "agent": False,
                             "settings": {"local_model": app.settings.local_endpoint,
                                          "model_name": app.settings.local_model, "data_root": str(app.data_root),
                                          "max_upload": upload.MAX_UPLOAD}})

        def _lang(self) -> str:
            """The page's language: ``?lang=`` on every request the page makes (zh when absent)."""
            return norm_lang(parse_qs(urlsplit(self.path).query).get("lang", [""])[-1])

        def get_evaluation(self, evaluation: str, *, query: dict[str, str]) -> None:
            workspace = app.workspace(evaluation)
            lang = self._lang()
            if not index_current(workspace.index_path):
                app.rebuild(workspace)  # derived data from an older version: rebuilt in the background
            available, reason = app.agent_available(lang)
            pin = workspace.evaluation.get("model_pin")
            if available and not pin:
                available, reason = False, tr(lang, "还没有钉住模型主机：在「档案」页点「钉住本地模型主机」")
            conversation = app._conversations.get(evaluation)
            self._json(200, {"evaluation": app.summary(workspace),
                             "profile": active.view(active.active_profile(workspace)),
                             "jobs": [job.summary() for job in app.jobs.jobs(evaluation)],
                             "blocks": blocks(workspace.ledger.read(), lang=lang), "triage": app.triage(workspace),
                             "agent": {"available": available, "reason": reason, "codec": app.codec,
                                       "busy": bool(conversation and conversation.busy),
                                       "model": app.settings.local_model},
                             "approvals": [_card(a) for a in approvals.pending(workspace)],
                             "review": _review_summary(workspace),
                             "model_pin": {k: pin.get(k) for k in ("host", "port", "model", "addresses")}
                             if pin else None,
                             "public_model": _public_view(workspace, app.settings)})

        def _store(self, workspace: Workspace) -> Store:
            if app.jobs.running(workspace.root.name) is None and not ensure_index(workspace):
                raise HttpError(409, "no list yet: run the tools first")
            if not workspace.index_path.exists():
                raise HttpError(409, "the list is being built; try again when the job finishes")
            return Store(workspace.index_path)

        def get_pvs(self, evaluation: str, *, query: dict[str, str]) -> None:
            store = self._store(app.workspace(evaluation))
            try:
                where = {k: query[k] for k in ("partition", "level", "module", "sfr", "status", "path", "family", "ai",
                                               "origin") if query.get(k)}
                result = store.list_pvs(where, sort=query.get("sort", "priority"), page=_page(query))
            finally:
                store.close()
            self._json(200, {**result, "page_size": 20})

        def get_pv(self, evaluation: str, pv_id: str, *, query: dict[str, str]) -> None:
            workspace = app.workspace(evaluation)
            store = self._store(workspace)
            try:
                entry = store.pv(pv_id)
                if entry is None:
                    raise HttpError(404, f"no {pv_id}")
                members = store.cluster_members(entry["cluster_id"])
            finally:
                store.close()
            fields = ("tool", "rule_id", "line", "column", "review_level", "original_severity", "message", "cwe",
                      "evidence_context", "fingerprint", "engine", "af_id", "lens", "verdict", "evidence_quote")
            rows = [{k: m.get(k, "") for k in fields} for m in members]
            marked = {_int(m.get("line")) for m in members}
            source = _source(workspace, entry["path"], int(entry["line_start"]), 12, marked)
            self._json(200, {"pv": entry, "members": rows, "source": source,
                             "tree": describe_facts(app.tree_facts(workspace, entry), self._lang())})

        def get_coverage(self, evaluation: str, *, query: dict[str, str]) -> None:
            workspace = app.workspace(evaluation)
            store = Store(workspace.index_path) if index_current(workspace.index_path) else None
            try:
                self._json(200, {"coverage": coverage(workspace, store, active.active_profile(workspace))})
            finally:
                if store is not None:
                    store.close()

        def get_lenses(self, *, query: dict[str, str]) -> None:
            self._json(200, app.lenses())

        def get_conclusion(self, evaluation: str, *, query: dict[str, str]) -> None:
            self._json(200, {"conclusion": app.conclusion(app.workspace(evaluation), self._lang())})

        def get_conclusion_md(self, evaluation: str, *, query: dict[str, str]) -> None:
            workspace = app.workspace(evaluation)
            lang = self._lang()
            result = app.conclusion(workspace, lang)
            if not result.get("ready"):
                raise HttpError(409, "there is no conclusion yet; the tools have not run")
            text = conclusion.to_markdown(result, evaluation, source=str(workspace.evaluation.get("source") or ""),
                                          at=time.strftime("%Y-%m-%d %H:%M"), lang=lang)
            suffix = "" if lang == "zh" else f"-{lang}"
            self._send(200, text.encode("utf-8"), "text/markdown; charset=utf-8", {
                "Content-Disposition": f'attachment; filename="{evaluation}-conclusion{suffix}.md"'})

        def get_diff(self, evaluation: str, *, query: dict[str, str]) -> None:
            head = app.workspace(evaluation)
            base = app.workspace(query.get("against", ""))
            stale = [ws for ws in (base, head) if not index_current(ws.index_path)]
            for workspace in stale:
                app.rebuild(workspace)   # derived data from an older version: rebuilt in the background
            if stale:
                raise HttpError(409, f"{', '.join(ws.root.name for ws in stale)}: the list is being rebuilt for this "
                                     "version; compare again when that job has finished")
            try:
                result = compare(base, head)
            except UserError as error:
                raise HttpError(409, str(error)) from None
            limit = 200
            self._json(200, {"diff": {**result, **{k: result[k][:limit] for k in ("kept", "new", "gone")},
                                      "truncated_to": limit}})

        def get_findings(self, evaluation: str, *, query: dict[str, str]) -> None:
            store = self._store(app.workspace(evaluation))
            try:
                where = {k: query[k] for k in ("view_class", "tool", "level", "path", "rule", "cluster") if query.get(k)}
                result = store.list_findings(where, page=_page(query))
            finally:
                store.close()
            self._json(200, {**result, "page_size": 20})

        def get_source(self, evaluation: str, *, query: dict[str, str]) -> None:
            workspace = app.workspace(evaluation)
            radius = min(max(int(query.get("radius", "12")), 1), SOURCE_RADIUS)
            self._json(200, _source(workspace, query.get("path", ""), int(query.get("line", "1")), radius, set()))

        def get_download(self, evaluation: str, export_id: str, name: str, *, query: dict[str, str]) -> None:
            workspace = app.workspace(evaluation)
            target = workspace.root / "exports" / export_id / name
            if not target.is_file() or target.resolve().parent != (workspace.root / "exports" / export_id).resolve():
                raise HttpError(404, "no such export file")
            kind = {"xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    "md": "text/markdown; charset=utf-8", "csv": "text/csv; charset=utf-8"}.get(
                target.suffix.lstrip("."), "application/octet-stream")
            self._send(200, target.read_bytes(), kind,
                       {"Content-Disposition": f'attachment; filename="{workspace.root.name}-{export_id}-{name}"'})

        def get_stream(self, evaluation: str, *, query: dict[str, str]) -> None:
            workspace = app.workspace(evaluation)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                after = int(self.headers.get("Last-Event-ID") or query.get("after") or 0)
            except ValueError:
                after = 0
            version = -1
            lang = self._lang()
            seen_jobs: dict[str, str] = {}
            _, delta_index = app.deltas_since(evaluation, 0)
            deadline = time.monotonic() + 3600
            try:
                while time.monotonic() < deadline:
                    records = workspace.ledger.read()
                    for item in blocks(records, after, lang):
                        self._event("block", item, item["id"])
                        if item["kind"] == "summary":
                            self._event("triage", app.triage(workspace) or {})
                    if records:
                        after = max(after, max(int(record["seq"]) for record in records))
                    deltas, delta_index = app.deltas_since(evaluation, delta_index)
                    for item in deltas:
                        self._event("delta", item)
                    for job in app.jobs.jobs(evaluation):
                        summary = job.summary()
                        key = json.dumps([summary["status"], len(summary["progress"]), summary["progress"][-1:]])
                        if seen_jobs.get(job.id) != key:
                            seen_jobs[job.id] = key
                            self._event("job", summary)
                    self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
                    version = app.jobs.wait(version, timeout=1.0)
            except (BrokenPipeError, ConnectionResetError, OSError):
                return

        def _event(self, name: str, data: Any, event_id: str | None = None) -> None:
            payload = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
            head = f"id: {event_id}\n" if event_id else ""
            self.wfile.write(f"{head}event: {name}\ndata: {payload}\n\n".encode("utf-8"))

        # -- POST ---------------------------------------------------------------------
        def do_POST(self) -> None:  # noqa: N802
            if not self._guard():
                return
            origin = self.headers.get("Origin", "")
            if not origin or urlsplit(origin).netloc != self.headers.get("Host", ""):
                self.close_connection = True  # the body was not read
                return self._error(403, "a change needs a same-origin request")
            path = urlsplit(self.path).path
            try:
                for pattern, name in routes_post:
                    match = pattern.fullmatch(path)
                    if match:
                        return getattr(self, f"post_{name}")(*match.groups())
                self._error(404, "not found")
            except HttpError as error:
                self._error(error.status, str(error))
            except LeakFound as error:
                self._error(409, str(error))
            except (UserError, ValueError) as error:
                self._error(400, str(error))
            except KeyError as error:
                self._error(404, f"not found: {str(error).strip(chr(39))}")

        def post_create(self) -> None:
            self._json(201, app.create(self._json_body()))

        def post_upload(self) -> None:
            """The body is the archive itself; the options ride in the query string."""
            if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/octet-stream":
                self.close_connection = True
                raise HttpError(415, "upload the archive as application/octet-stream")
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0 or length > upload.MAX_UPLOAD:
                self.close_connection = True
                raise HttpError(413 if length > 0 else 411,
                                f"send the archive with a Content-Length of at most {upload.MAX_UPLOAD // 1024 ** 3} GiB")
            options = {k: v[-1] for k, v in parse_qs(urlsplit(self.path).query).items()}
            filename = unquote(self.headers.get("X-Filename", "upload.zip"))[:300] or "upload.zip"
            try:
                created = app.create_from_upload(self.rfile, length, filename, options)
            except (UserError, HttpError):
                self.close_connection = True  # the rest of the body may still be in the socket
                raise
            except OSError as error:
                self.close_connection = True
                raise HttpError(400, f"the upload could not be stored or unpacked: {error}") from None
            self._json(201, created)

        def post_run_tools(self, evaluation: str) -> None:
            body = self._json_body()
            workspace = app.workspace(evaluation)
            tools = [t for t in body.get("tools") or [] if t in TOOL_NAMES]
            try:
                job = app.run_tools(workspace, tools)
            except UserError as error:
                raise HttpError(409, str(error)) from None
            self._json(202, {"job": job.summary()})

        def post_quick(self, evaluation: str) -> None:
            """Run the tools and the full AI review again (e.g. after the model host came back)."""
            body = self._json_body()
            try:
                job = app.quick(app.workspace(evaluation), self._lang(), app.check_model(body.get("model")))
            except UserError as error:
                raise HttpError(409, str(error)) from None
            self._json(202, {"job": job.summary()})

        def post_translate(self, evaluation: str) -> None:
            """Translate what the AI wrote for the conclusion into the page's language (local model)."""
            self._json_body()
            lang = self._lang()
            if lang == "zh":
                raise HttpError(400, "the AI already wrote the page's sentences in Chinese")
            workspace = app.workspace(evaluation)
            available, reason = app.agent_available(lang)
            if not available or not workspace.evaluation.get("model_pin"):
                raise HttpError(409, reason or "no pinned model host")
            try:
                job = app.translate(workspace, lang)
            except UserError as error:
                raise HttpError(409, str(error)) from None
            self._json(202, {"job": job.summary()})

        def post_stop(self, evaluation: str, job_id: str) -> None:
            self._json_body()
            self._json(200, {"job": app.jobs.stop(evaluation, job_id).summary()})

        def post_status(self, evaluation: str, pv_id: str) -> None:
            body = self._json_body()
            workspace = app.workspace(evaluation)
            store = self._store(workspace)
            try:
                entry = overlays.set_status(workspace, store, pv_id, str(body.get("status", "")),
                                            str(body.get("note", "")), by="analyst")
            finally:
                store.close()
            self._json(200, {"pv": entry})

        def post_accept(self, evaluation: str) -> None:
            body = self._json_body()
            ids = [str(i) for i in body.get("pv_ids") or [] if re.fullmatch(r"PV-\d+", str(i))]
            workspace = app.workspace(evaluation)
            store = self._store(workspace)
            try:
                count = overlays.accept_proposed(workspace, store, ids, by="analyst")
            finally:
                store.close()
            self._json(200, {"accepted": count})

        def post_profile(self, evaluation: str) -> None:
            body = self._json_body()
            workspace = app.workspace(evaluation)
            if body.get("builtin"):
                profile = active.select_builtin(workspace, str(body["builtin"]))
            elif isinstance(body.get("toml"), str):
                profile = active.save_draft(workspace, body["toml"])
            else:
                raise HttpError(400, "send either builtin or toml")
            app.rebuild(workspace)
            self._json(200, {"profile": active.view(profile)})

        def post_confirm(self, evaluation: str) -> None:
            body = self._json_body()
            workspace = app.workspace(evaluation)
            profile = active.confirm(workspace, str(body.get("by", "")))
            app.rebuild(workspace)
            self._json(200, {"profile": active.view(profile)})

        def post_export(self, evaluation: str) -> None:
            body = self._json_body()
            workspace = app.workspace(evaluation)
            if not workspace.index_path.exists():
                raise HttpError(409, "no list yet: run the tools first")
            result = export(workspace, str(body.get("variant", "internal")),
                            [str(f) for f in body.get("formats") or []])
            self._json(200, {"export": result})

        def post_say(self, evaluation: str) -> None:
            body = self._json_body()
            available, reason = app.agent_available()
            if not available:
                raise HttpError(409, reason)
            workspace = app.workspace(evaluation)
            if not workspace.evaluation.get("model_pin"):
                raise HttpError(409, "this evaluation has no pinned model host yet; pin one on the profile page")
            self._json(202, app.conversation(workspace).say(str(body.get("text", ""))))

        def post_interrupt(self, evaluation: str) -> None:
            self._json_body()
            conversation = app._conversations.get(evaluation)
            self._json(200, {"interrupted": bool(conversation and conversation.interrupt())})

        def post_typing(self, evaluation: str) -> None:
            self._json_body()
            app.broker.note_activity()
            conversation = app._conversations.get(evaluation)
            if conversation is not None:
                conversation.typing()
            self._json(200, {"ok": True})

        def post_decide(self, evaluation: str, approval_id: str) -> None:
            body = self._json_body()
            decision = str(body.get("decision", ""))
            if decision not in ("approve", "reject"):
                raise HttpError(400, "decision must be approve or reject")
            workspace = app.workspace(evaluation)
            context = tools.ToolContext(workspace, app.services())
            result = approvals.decide(workspace, context, approval_id, decision, by="analyst",
                                      sha=str(body.get("sha", "")))
            self._json(200, {"result": result.content, "card": result.card})

        def _review_arguments(self) -> dict[str, Any]:
            body = self._json_body()
            lens = str(body.get("lens") or "")
            if lens and (lens not in lens_mod.everything() or lens_mod.get(lens).contract != "findings"):
                raise HttpError(400, f"{lens} is not an agent that reviews code")
            focus = body.get("focus") if isinstance(body.get("focus"), dict) else {}
            return {"focus": {k: str(focus[k]) for k in ("sfr", "module", "partition") if focus.get(k)},
                    "targets": [str(t) for t in body.get("targets") or [] if isinstance(t, str)][:200],
                    "depth": body.get("depth") if body.get("depth") in ("quick", "full") else "normal",
                    "lens": str(body.get("lens") or ""), "budget_minutes": body.get("budget_minutes"),
                    "channel": "public" if body.get("channel") == "public" else "local",
                    "model": str(body.get("model") or "")[:200]}

        def post_lens_save(self) -> None:
            self._json(200, app.save_lens(self._json_body()))

        def post_lens_delete(self, lens_id: str) -> None:
            self._json_body()
            app.delete_lens(lens_id)
            self._json(200, {"deleted": lens_id})

        def post_lens_preview(self, evaluation: str, lens_id: str) -> None:
            body = self._json_body()
            try:
                self._json(200, app.preview_lens(app.workspace(evaluation), lens_id, str(body.get("target") or "")))
            except UserError as error:
                raise HttpError(409, str(error)) from None

        def post_review_plan(self, evaluation: str) -> None:
            arguments = self._review_arguments()
            workspace = app.workspace(evaluation)
            try:
                if arguments["channel"] == "local":
                    arguments["model"] = app.check_model(arguments["model"])
                self._json(200, {"plan": {**review_plan(workspace, arguments), "model": arguments["model"]}})
            except UserError as error:
                raise HttpError(409, str(error)) from None

        def post_review_start(self, evaluation: str) -> None:
            arguments = self._review_arguments()
            workspace = app.workspace(evaluation)
            try:
                minutes = min(float(arguments.get("budget_minutes") or 0), MAX_REVIEW_MINUTES)
            except (TypeError, ValueError):
                minutes = 0
            if minutes < 1:
                raise HttpError(400, "budget_minutes must be at least 1")
            arguments["budget_minutes"] = minutes
            try:
                if arguments["channel"] == "local":
                    arguments["model"] = app.check_model(arguments["model"])
                job = app.review(workspace, arguments)
            except (UserError, ModelError) as error:
                raise HttpError(409, getattr(error, "message", None) or str(error)) from None
            # The click is the grant: recorded like an approved card, by the analyst.
            workspace.ledger.append("review_granted", budget_seconds=minutes * 60, by="analyst", job=job.id,
                                    arguments={k: v for k, v in arguments.items() if k != "budget_minutes"})
            self._json(202, {"job": job.summary()})

        def post_compile_db_propose(self, evaluation: str) -> None:
            body = self._json_body()
            defines = body.get("defines") if isinstance(body.get("defines"), dict) else {}
            try:
                proposal = compile_db_job.propose(app.workspace(evaluation), preset=str(body.get("preset") or ""),
                                                  generator=str(body.get("generator") or ""), defines=defines,
                                                  toolchain_file=str(body.get("toolchain_file") or ""))
            except UserError as error:
                raise HttpError(400, str(error)) from None
            self._json(200, {"proposal": proposal})

        def post_compile_db_run(self, evaluation: str) -> None:
            body = self._json_body()
            try:
                job = app.compile_db(app.workspace(evaluation), int(body.get("number") or 0))
            except (UserError, ValueError) as error:
                raise HttpError(409, str(error)) from None
            self._json(202, {"job": job.summary()})

        def post_allow_public(self, evaluation: str) -> None:
            body = self._json_body()
            workspace = app.workspace(evaluation)
            try:
                workspace.allow_public_model(bool(body.get("allow")), by="analyst")
            except UserError as error:
                raise HttpError(400, str(error)) from None
            self._json(200, {"public_model": _public_view(workspace, app.settings)})

        def post_pin_model(self, evaluation: str) -> None:
            self._json_body()
            workspace = app.workspace(evaluation)
            pin = pin_local(app.settings)
            if pin is None:
                raise HttpError(409, f"cannot resolve the local model host {app.settings.local_endpoint}; "
                                     "check settings.toml and the network, then try again")
            workspace.pin_model(pin, by="analyst")
            self._json(200, {"model_pin": {k: pin.get(k) for k in ("host", "port", "model", "addresses")}})

        def post_document(self, evaluation: str) -> None:
            if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/octet-stream":
                raise HttpError(415, "upload the document as application/octet-stream")
            # Browsers only send Latin-1 headers, so the page percent-encodes the name.
            name = Path(unquote(self.headers.get("X-Filename", "document"))).name[:200] or "document"
            data = self._body(MAX_DOCUMENT)
            kind = _document_kind(name, data)
            workspace = app.workspace(evaluation)
            digest = hashlib.sha256(data).hexdigest()
            docs = workspace.root / "docs"
            docs.mkdir(exist_ok=True)
            _atomic(docs / f"{digest}.{kind}", data)
            role = self.headers.get("X-Role", "") or extract_job.guess_role(name)
            if role not in extract_job.ROLES:
                raise HttpError(400, "X-Role must be security_target or test_plan")
            workspace.ledger.append("document_added", name=name, sha256=digest, doc_kind=kind, bytes=len(data),
                                    role=role)
            self._json(200, {"document": {"sha256": digest, "name": name, "role": role, "pages": None}})

        def post_extract(self, evaluation: str) -> None:
            self._json_body()
            workspace = app.workspace(evaluation)
            try:
                job = app.extract_profile(workspace)
            except UserError as error:
                raise HttpError(409, str(error)) from None
            self._json(202, {"job": job.summary()})

    return Handler


def serve(settings: Settings | None = None, *, port: int | None = None,
          announce: Any = print) -> None:  # pragma: no cover - interactive
    app = App(settings)
    chosen = port if port is not None else app.settings.port
    try:
        server = ThreadingHTTPServer((BIND_HOST, chosen), make_handler(app))
    except OSError as error:
        if error.errno == errno.EADDRINUSE:
            raise UserError(f"port {chosen} is already in use (another code-analyzer?); pass --port") from None
        raise
    server.daemon_threads = True
    app.port = server.server_address[1]
    for url in app.urls():
        announce(f"code-analyzer: open {url}")
    try:
        server.serve_forever()
    finally:
        server.server_close()


def _public_view(workspace: Workspace, settings: Settings) -> dict[str, Any]:
    allowed, reason = public_allowed(workspace, settings)
    endpoint = settings.public_endpoint
    return {"configured": settings.has_public_model, "allowed": allowed, "reason": reason,
            "switched_on": bool(workspace.evaluation.get("allow_public_model")),
            "model": settings.public_model, "host": urlsplit(endpoint).hostname if endpoint else ""}


def _lens_view(lens: lens_mod.Lens) -> dict[str, Any]:
    return {"id": lens.id, "title": lens.title, "version": lens.version, "contract": lens.contract,
            "custom": lens.custom, "sfr_catalogue": list(lens.sfr_catalogue), "rule_families": list(lens.rule_families),
            "symbols": list(lens.symbols), "requires": lens.requires, "body": lens.body,
            "words": len(lens.body.split()), "appended": lens_prompt.appended(lens.contract)}


def _last_look(workspace: Workspace, target: Any,
               lens: lens_mod.Lens) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """(the latest answered look by this lens version at this unit's current text, or None;
    when there is none, the latest look by an earlier version of the lens, said as such -- its prompt
    text is not kept, so it cannot be shown)."""
    looks = [r for r in workspace.ledger.of("ai_review")
             if r.get("tier") == target.tier and r.get("key") == target.key and r.get("lens") == lens.id
             and r.get("text_sha") == target.text_sha and r.get("status") in ("done", "cached")]
    same = [r for r in looks if r.get("lens_version") == lens.version and r.get("prompt_sha256")]
    if same:
        return same[-1], None
    if looks:
        last = looks[-1]
        return None, {"at": last.get("at"), "job": last.get("job"), "model": last.get("model"),
                      "older_version": str(last.get("lens_version") or "")}
    return None, None


def _sent_view(record: dict[str, Any] | None, request: Any, lens: lens_mod.Lens,
               endpoint: str) -> dict[str, Any] | None:
    """Whether the preview is byte for byte the request that look sent (through the local channel): the same
    body hashes the same.  Nothing is sent; the client only builds the body."""
    if record is None:
        return None
    body = ModelClient(Endpoint(endpoint, str(record.get("model") or ""))).body(
        request.messages, max_tokens=lens_job.LOCAL_MAX_TOKENS[lens.contract],
        response_format=contracts.response_format(request.contract, request.schema))
    return {"at": record.get("at"), "job": record.get("job"), "model": record.get("model"),
            "identical": hashlib.sha256(json_bytes(body)).hexdigest() == record.get("prompt_sha256")}


def _words(value: Any) -> list[str]:
    """A list of words from the page: a JSON list, or one string separated by commas or new lines."""
    if isinstance(value, list):
        return [str(v) for v in value if isinstance(v, (str, int, float))]
    return [part for part in re.split(r"[,\n，、]", str(value or "")) if part.strip()]


def _review_summary(workspace: Workspace) -> dict[str, int]:
    if not index_current(workspace.index_path):
        return {"verified": 0, "listed": 0}
    store = Store(workspace.index_path)
    try:
        counts = store.ai_counts()
    finally:
        store.close()
    return {"verified": sum(n for verdict, n in counts.items() if verdict), "listed": sum(counts.values())}


def _card(record: dict[str, Any]) -> dict[str, Any]:
    return {"approval_id": record["approval_id"], "tool": record["tool"], "arguments": record["arguments"],
            "sha": record["args_sha256"], "summary": record.get("summary", ""), "writes": record.get("writes", []),
            "expires_at": record["expires_at"]}


def _probed_codec(settings: Settings) -> str:
    """The codec the last full probe chose for the configured model; native when never probed."""
    probe = latest_probe(local_endpoint(settings))
    codec = (probe or {}).get("verdict", {}).get("codec")
    return codec if codec in ("native", "json") else "native"


def _page(query: dict[str, str]) -> int:
    try:
        return max(1, int(query.get("page", "1")))
    except ValueError:
        return 1


def _int(value: Any) -> int:
    try:
        return int(str(value).split("-")[0])
    except ValueError:
        return 0


def _source(workspace: Workspace, relative: str, line: int, radius: int, marked: set[int]) -> dict[str, Any]:
    """Lines of one file of the scanned tree.  Anything that resolves outside it is refused."""
    root = workspace.source.resolve()
    if not relative or relative.startswith("/") or "\x00" in relative:
        raise HttpError(400, "path must be relative to the scanned tree")
    target = (root / relative).resolve()
    if not target.is_relative_to(root) or not target.is_file():
        raise HttpError(404, "no such file in the scanned tree")
    text = target.read_bytes()[:8 * 1024 * 1024].decode("utf-8", "replace").splitlines()
    start, end = max(1, line - radius), min(len(text), line + radius)
    return {"path": relative, "start": start, "end": end,
            "lines": [{"n": n, "text": text[n - 1][:2000], "marked": n in marked or n == line}
                      for n in range(start, end + 1)]}


def _document_kind(name: str, data: bytes) -> str:
    lower = name.lower()
    if lower.endswith(".pdf") and data.startswith(b"%PDF-"):
        return "pdf"
    if lower.endswith(".docx") and data.startswith(b"PK\x03\x04"):
        _check_docx(data)
        return "docx"
    raise HttpError(400, "only .pdf or .docx files are accepted, and the content must match the extension")


def _check_docx(data: bytes) -> None:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise HttpError(400, "the .docx is not a valid zip archive") from None
    infos = archive.infolist()
    if len(infos) > DOCX_LIMITS["entries"]:
        raise HttpError(400, "the .docx has too many parts")
    total = 0
    for info in infos:
        total += info.file_size
        if info.file_size > DOCX_LIMITS["part"]:
            raise HttpError(400, "a part of the .docx is too large")
        if info.compress_size and info.file_size / info.compress_size > DOCX_LIMITS["ratio"]:
            raise HttpError(400, "the .docx is compressed suspiciously well (possible zip bomb)")
    if total > DOCX_LIMITS["unpacked"]:
        raise HttpError(400, "the .docx unpacks to more than 200 MB")
    if "word/document.xml" not in archive.namelist():
        raise HttpError(400, "the .docx has no word/document.xml")
