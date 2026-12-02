# v3 web API

Served by `code-analyzer` (web/server.py) on 127.0.0.1 only. All responses are JSON unless noted.
The page is `/` (index.html) plus `/static/app.js` and `/static/app.css`. No inline script or style:
the CSP is `default-src 'self'`. Every URL the page uses is relative (`api/state`, `static/app.js`), so
the same page works at `/` and behind a reverse proxy under a path prefix.

## Security
- No sign-in (2026-11-30). The page is for the lab's internal network and anyone who can reach it may use
  it: read every evaluation's source and findings, upload code, start jobs. Startup prints the page's
  address(es). The one-time link and the session cookie are gone; an old `GET /login?token=…` just
  redirects to `./`. `GET /health` answers `{"ok": true}` (the gateway homepage's status dot).
- Source trees come in by upload only. `POST /api/evaluations/upload` unpacks the archive under
  `~/.code-analyzer/sources/` (web/upload.py: absolute or `..` paths refuse the whole archive; links and
  devices are skipped; real bytes, entries and free disk are capped), and `POST /api/evaluations` with a
  `source` path is accepted only inside that store (403 otherwise), so no request can point an evaluation
  at the rest of this machine's disk.
- `Host` must be `127.0.0.1:<port>`, `localhost:<port>`, or the host of the `web_url` setting; anything
  else: 403.

- Every POST needs a same-origin `Origin` header and `Content-Type: application/json`. The exceptions are
  `POST /api/evaluations/upload` and `POST /api/e/<id>/documents`, which take `application/octet-stream`
  with a percent-encoded `X-Filename` header.
- Untrusted text (paths, messages, source) must be inserted into the page with `textContent`, never `innerHTML`.

## Behind the bench gateway
The office network lets only 22 and 8787 through to the bench. The Caddy gateway on :8787
(LowCostBaseStation `station/tools/gateway/Caddyfile`) publishes the page at `/code-analyzer/`:
`redir /code-analyzer /code-analyzer/`, then `handle_path /code-analyzer/*` to `127.0.0.1:8765` with
`flush_interval -1` (the SSE stream). Caddy passes the browser's `Host` through, so settings.toml says
`web_url = "http://192.168.5.34:8787/code-analyzer/"`. The server runs as the systemd user service
`code-analyzer-web` (`deploy/code-analyzer-web.service`).

The page shares its origin (`192.168.5.34:8787`) with everything else on the gateway, and with no sign-in
anyone on the office network can open it. Client source should be evaluated here only while that is
acceptable.

## Errors
A non-2xx response carries `{"error": "<human sentence>"}`.

## Language
The page is in Chinese, English or Spanish (picker in the top bar; first visit follows the browser, the choice is
kept in `localStorage` `code-analyzer.lang`). Every request the page makes carries `?lang=zh|en|es` (anything
else, or none, is `zh`), and the server words what it builds -- the conclusion, its Markdown export, the
timeline blocks, the agent's "not available" reason -- in that language (`code_analyzer/i18n`, keyed by the
Chinese sentence). The page's own words are in `static/i18n.json`. `tests/test_i18n.py` checks every key in
the code has an English and a Spanish entry with the same placeholders.

What the AI wrote for the page (`summary_zh`, `fix_zh`) is Chinese. In English or Spanish the conclusion uses
a translation when there is one (`ai_translation` ledger records: `{"lang", "model", "items": [[sha16 of the
Chinese, text]]}`), else the AI's English `rationale` and the generic fix, and marks any sentence it could not
show in the page's language (`reason_lang` / `fix_lang` / `ai_opinion_lang`: `""`, `"en"` or `"zh"`).
`"untranslated": [str]` lists the Chinese sentences still waiting.
- `POST /api/e/<id>/translate?lang=en|es` `{}` → `202 {"job": JobSummary}` (kind `translate`): those sentences
  through the evaluation's own local model, 25 per call; a failed answer is skipped, never half-used. The
  automatic review does the same at its end when the upload was made from a page in English or Spanish.

## Endpoints

### Global
- `GET /api/state` → `{"evaluations": [EvalSummary], "settings": {"local_model": "http://…", "model_name": "qwen3.8:27b",
  "data_root": "…", "max_upload": <bytes>}, "builtin_profiles": ["rt700-tp-v1.1", "generic-sesip"], "agent": false}`
  - EvalSummary = `{"id", "name", "source", "confidentiality": "client"|"public", "created_at", "profile": {"name",
    "status"}, "counts": Triage|null, "running_job": JobSummary|null}`
- `POST /api/evaluations/upload?confidentiality=client|public&profile=generic-sesip[&buildctx_from=<id>]`, body = the
  archive (.zip, .tar, .tar.gz/.tgz, .tar.bz2, .tar.xz; at most 4 GiB, 16 GiB unpacked), `Content-Type:
  application/octet-stream`, `X-Filename: <percent-encoded name>` → `201 {"id", "files", "bytes", "skipped":
  {"symlink"|"hardlink"|"special": n}}`. The page packs a picked folder into a tar itself (without `.git`).
  A single top-level directory becomes the source root. The ledger records `source_uploaded` (archive name,
  sha256, sizes, skipped entries) right after `evaluation_created`. The id is the archive name reduced to
  `[A-Za-z0-9._-]` (`upload` when nothing is left) plus 8 hex digits.
  Unless the query says `review=off`, the upload starts the automatic review at once (below) and the reply
  carries its `"job"`. The default profile is `generic-sesip`.
- `POST /api/e/<id>/quick` `{}` → `202 {"job": JobSummary}` (kind `quick`): the automatic review -- the static
  tools, then the AI at depth `full` (every listed entry verified, every function read through the SFR lenses
  that fit it or the two general ones), within 60 minutes of GPU time. The upload is the grant
  (`review_granted`, by `upload (quick review)`). If the model cannot be used the job still finishes with the
  tools' result and the ledger records `quick_review_skipped` with the reason.
- `GET /api/e/<id>/conclusion` → `{"conclusion": {"ready": false}}` before the first tool run, else
  `{"ready", "ai": "none"|"partial"|"complete", "headline", "counts", "risks": [Risk], "dismissed": [Risk],
  "parts": [Part], "other_files": [...], "improve": [Group], "notes": [str], "lang", "untranslated"}`
  (sesip/conclusion.py; the words are built server-side in `?lang`).
  - Risk = `{"pv_id", "level": "high"|"medium"|"unrated", "title", "path", "line", "function", "reason",
    "reason_from": "ai"|"tool", "fix", "fix_from": "ai"|"generic"|"", "sfr": [names], "basis", "verdict",
    "origin", "dismissed_by": ""|"ai"|"analyst", "unbuilt"}`. `unbuilt` (2026-12-02): one sentence when the
    entry is in a header that no translation unit of the tree includes, else ""; a fact the program read from
    the #include directives, which never moves the entry. Levels come from the profile: its top level is `high`, the
    others at or above `pv_min_level` are `medium`; an entry no rule graded takes the AI's or a proposed
    rule's level.
  - Part = one source file: `{"path", "state", "functions", "looked", "tools", "why"}`. `clear` -- the only
    state that means "no risk found" -- needs a tool that really analysed the file, a finished AI look at
    every function, and nothing open: an unfinished or failed look, an ungrounded answer, an AI claim its
    second look did not confirm, or an entry only the AI ruled out all make it `partial`.
  - Group = everything below the list threshold, by defect family: `{"family", "title", "fix", "count",
    "files", "top_file"}`.
  - Every cluster is in exactly one of risks / dismissed / improve; nothing is dropped.
- `POST /api/e/<id>/review/plan|start` accept `"depth": "full"` as well as `quick` and `normal`.
- `POST /api/evaluations` body `{"source": "<a tree under ~/.code-analyzer/sources>", "confidentiality", "profile"}`
  → `201 {"id": …}`: another evaluation of an already uploaded tree; any other path is 403.

### One evaluation (`<id>` = evaluation id)
- `GET /api/e/<id>` → `{"evaluation": EvalSummary, "profile": ProfileView, "jobs": [JobSummary],
  "blocks": [Block], "triage": Triage|null}`
  - Triage = `{"in_toe", "partition_main", "partition_unmapped", "partition_below", "outside_toe", "listed", "kept",
    "new", "retired", "findings", "clusters"}` (integers)
  - ProfileView = `{"name", "status": "builtin"|"draft"|"confirmed", "sha256", "text": "<toml>", "sfr": [{"id", "title"}],
    "levels": [{"id", "label", "rank", "description"}], "toe_modules": [{"id", "paths": [...]}], "excludes": [...],
    "grading_rules": [{"match", "level", "basis"}]}`
- `GET /api/e/<id>/pvs?partition=main|unmapped&level=&module=&sfr=&status=&path=&sort=priority|level|path&page=1`
  → `{"total", "page", "page_size": 20, "rows": [PvRow], "by_partition": {…}, "by_level": {…}}`
  - PvRow = `{"pv_id", "partition", "level", "level_basis", "proposed_level", "module", "sfr": [{"id", "basis"}], "path",
    "function", "family", "line_start", "line_end", "members", "tools": "cppcheck,flawfinder", "priority",
    "status": "open"|"confirmed"|"false_positive"|"not_exploitable"|"needs_test", "note"}`
- `GET /api/e/<id>/pvs/<pv_id>` → `{"pv": PvRow + {"priority_why": {…}, "anchor", "cluster_id"}, "members": [FindingRow],
  "source": SourceView, "tree": TreeFacts}`
  - TreeFacts (2026-12-02, `aireview/facts.py`): what the program read off the whole tree about the entry's unit,
    worded in the request's `lang`; `{}` when there is nothing to say. `{"state": "included"|"unreferenced"|
    "unknown"|"unit", "statement", "outer": [{"line", "text"}], "macros": [{"name", "in_condition", "definitions":
    [{"path", "line", "text", "guard"}], "notes": [str]}], "macros_more", "note"}`. Computed, never a verdict.
  - FindingRow = `{"tool", "rule_id", "line", "column", "review_level", "original_severity", "message", "cwe",
    "evidence_context", "fingerprint"}`
  - SourceView = `{"path", "start", "end", "lines": [{"n": 12, "text": "…", "marked": true}]}` (untrusted text)
- `GET /api/e/<id>/findings?view_class=finding|diagnostic|out_of_tree|superseded|*&tool=&level=&path=&page=`
  → like pvs but rows are FindingRow + `{"path", "view_class", "cluster_id"}`
- `GET /api/e/<id>/source?path=<relative>&line=<n>&radius=<≤40>` → SourceView (only files in the scanned tree)
- `POST /api/e/<id>/run_tools` body `{"tools": ["cppcheck", …]?}` → `202 {"job": JobSummary}`. 409 if a job is running.
  - JobSummary = `{"id": "J1", "kind": "static", "status": "running"|"finished"|"failed"|"stopped", "started_at",
    "finished_at", "exit_code", "progress": ["…last 50 lines…"], "call_id"}`
- `POST /api/e/<id>/jobs/<job_id>/stop` → `{"job": JobSummary}`
- `POST /api/e/<id>/pvs/<pv_id>/status` body `{"status": …, "note": "…"}` → `{"pv": PvRow}`
- `POST /api/e/<id>/pvs/accept_proposed` body `{"pv_ids": ["PV-0003", …]}`: an analyst accepts the level that
  a proposed rule suggested. The entry moves from `unmapped` to `main` with `level_basis: "analyst"`.
  → `{"accepted": n}`
- `POST /api/e/<id>/profile` body `{"builtin": "generic-sesip"}` or `{"toml": "<text>"}` → `{"profile": ProfileView}`
  (validated; a TOML becomes the next draft version)
- `POST /api/e/<id>/profile/confirm` body `{"by": "<analyst name>"}` → `{"profile": ProfileView}`. A draft becomes
  confirmed. A builtin is copied into the evaluation, then confirmed.
- `POST /api/e/<id>/export` body `{"variant": "internal"|"shareable", "formats": ["xlsx", "md", "csv"]}`
  → `{"export": {"id": "E1", "files": [{"name", "sha256", "bytes"}], "leak_check": "passed"}}`
- `GET /api/e/<id>/exports/<export_id>/<name>` → the file (`Content-Disposition: attachment`)
- `POST /api/e/<id>/documents` (octet-stream, `X-Filename`) → `{"document": {"sha256", "name", "pages": null}}`.
  pdf/docx only, ≤64 MB, magic bytes checked; a docx must be a sane zip (≤200 MB unpacked, ≤2000 entries,
  ≤50 MB per part, compression ratio ≤100).
- `GET /api/e/<id>/stream` → SSE. Events: `block` (a new Block), `job` (JobSummary), `triage` (Triage). Honours
  `Last-Event-ID`.

### Block (the timeline, derived from the ledger)
`{"id": "<ledger seq>", "kind": "event"|"job"|"summary"|"status"|"export"|"profile", "title": "…", "detail": "…",
"at": "…", "refs": {"job"?, "pv"?, "export"?}}`

## M5: the conversation

- `GET /api/e/<id>` additionally returns
  `"agent": {"available": bool, "reason": "…", "codec": "native"|"json", "busy": bool, "model": "qwen3.8:27b"}`
  and `"approvals": [{"approval_id": "A1", "tool": "export", "arguments": {…}, "sha": "<args sha256>",
  "summary": "导出清单（shareable）", "writes": ["pv-list.xlsx"], "expires_at": <epoch seconds>}]` (pending cards only).
- `POST /api/e/<id>/say` `{"text": "…"}` → `202 {"queued": false}` or `{"queued": true}` when a turn is running
  (the message is sent after it, marked as written during it). 409 with a reason when the model lane is off or
  the evaluation has no pinned model host.
- `POST /api/e/<id>/interrupt` `{}` → `{"interrupted": bool}`. Stops the running turn.
- `POST /api/e/<id>/typing` `{}`: call at most every 2 s while the evaluator types. It keeps background GPU
  work paused and holds off wake-ups.
- `POST /api/e/<id>/approvals/<A…>/decide` `{"decision": "approve"|"reject", "sha": "<the card's sha>"}`
  → `{"result": "…", "card": {…}|null}`. 400 when the card is expired, already decided, or its state changed.
  **Only the approve button may call this; typed text is never an approval.**
- SSE `delta` events: `{"kind": "text"|"reasoning"|"tool"|"end", "text": "…"}`. They carry the agent's reply as
  it streams; "end" means the turn is over and the final `agent` block follows.
- New Block kinds:
  - `user`: detail is the evaluator's text.
  - `queued`: the text was queued during a turn.
  - `agent`: detail is the agent's answer in Markdown-ish text. Render it as text; code fences may be shown in
    monospace. refs `{"calls": "list、show", "meta": "第 2 步 · 首字 5.1s · 输入 2549 token"}`.
  - `tool`: title "show → R3"; detail is the tool result (untrusted text; show it collapsed). refs
    `{"card": {"kind": "job"|"export"|"profile", …}, "handle": "R3"}`.
  - `approval`: refs `{"approval": "A1", "sha": "…", "tool": "export", "arguments": {…}, "expires_at": <epoch>}`.
    Draw 批准 / 拒绝 buttons while the card is pending: listed in `approvals` on load, or arrived on the stream
    and not yet closed by a `status` block with the same `refs.approval`.
  - `status`: an approval decided or expired, a turn interrupted, or "no conclusion in 3 steps".
  - `error`: the agent failed (for example the model host is unreachable). Show it plainly; buttons still work.

## M7: targeted AI review

- `GET /api/e/<id>` additionally returns `"review": {"verified", "listed"}` (listed entries with a grounded AI
  verdict) and `"model_pin": {"host", "port", "model", "addresses"}|null`. With no pin, `agent.available` is false
  and says to pin on the profile page.
- `POST /api/e/<id>/pin_model` `{}` → `{"model_pin": {…}}`: pins the configured local model host (a human act,
  recorded as `model_pinned`). 409 when the host cannot be resolved.
- `POST /api/e/<id>/review/plan` `{"focus": {"sfr": "SESIP-SIP,SESIP-SS"?, "module"?, "partition"?}, "targets":
  ["PV-0007"]?, "depth": "quick"|"normal", "lens"?}` → `{"plan": {"counts": {"T1", "T2", "V"}, "targets", "skipped":
  {reason: n}, "estimate_seconds", "basis": "估算：…", "budget_minutes", "sample": [Target], "grant": {"granted",
  "used", "left"}}}`. Deterministic; no model call. `quick` = verify listed entries only (T1); `normal` adds T2
  (functions with no tool alarm that the profile ties to an SFR or TSFI).
- `POST /api/e/<id>/review/start` same body + `"budget_minutes"` (1–240) → `202 {"job": JobSummary}` (kind
  `review`). The click is the grant (`review_granted`). 400 without a budget, 409 when the model lane is off or a
  job is running.
- `GET /api/e/<id>/coverage` → `{"coverage": {"triage", "sfr": [{"id", "title"}], "modules": [...], "matrix":
  {sfr: {module: {"listed", "verified", "looked"}}}, "lenses": {lens: {"asked", "answered", "failed",
  "unscheduled", "claims", "grounded", "grounding_failure_rate", "gpu_seconds"}}, "verdicts": {"CONFIRMED", …,
  "none"}, "listed", "verified", "promoted", "origin", "unreviewed": {reason: n}, "jobs", "granted_seconds"}}`.
- PvRow gains `ai_verdict` (list), and the entry (`GET …/pvs/<pv_id>`) gains `ai`: `{"verdict", "confidence",
  "decisive_line", "evidence_quote", "rationale", "exploit_note", "level_suggestion", "category_suggestion", "sfr",
  "lens", "lens_version", "model", "prompt_sha256", "job", "at"}|null` (grounded verdicts only), `proposed_from`
  (`rule`|`ai`|""), and `origin` (`tool`|`tool+ai`|`ai`). Filter `?ai=CONFIRMED`.
- Members of a promoted AI finding carry `engine: "llm"`, `af_id`, `lens`, `verdict`, `evidence_quote`.
- New Block titles: 模型主机已钉住, AI 审查 J… 开始 / 结束 (planned = reviewed + unscheduled, with reasons),
  AI 发现 AF-n 经复核进入未分级分区.
- The chat's `review` tool plans the same way; it shows an approval card (GPU minutes) unless the plan has at
  most 3 units and the GPU time already granted covers the estimate.

### Review agents (lenses): reading every prompt, writing custom ones (2026-12-01)

The page's 审查 Agent tab. A review agent is a lens (`aireview/lenses/*.md`); its system message is the lens text
followed by what the program appends for its contract (answer format + untrusted-data rule).

- `GET /api/lenses` → `{"lenses": [{"id", "title", "version", "contract": "findings"|"verdict", "custom",
  "sfr_catalogue", "rule_families", "symbols", "requires", "body", "words", "appended"}], "max_words",
  "max_custom", "store"}`. `body` + `"\n\n"` + `appended` is the system message, exactly as sent (for
  `sfr-generic`, `{sfr_id}`/`{sfr_text}` are filled per SFR).
- `POST /api/lenses` `{"id"?, "title", "body", "symbols"?, "rule_families"?}` → `{"lens": …}`: creates a custom
  agent (no `id`: `custom-<slug of the title>` or `custom-<n>`) or replaces one (`id` = an existing `custom-*`).
  Built-ins are read-only (400: copy one instead); `symbols`/`rule_families` are a list or one comma/newline
  separated string. Checked by the same parser the review uses (≤ 600 words, no `+++`). 409 while any `review` or
  `quick` job runs.
- `POST /api/lenses/<custom-id>/delete` `{}` → `{"deleted"}`; 404 for an unknown or built-in id, 409 while a
  review runs. Ledger records of its looks stay.
- `POST /api/e/<id>/lenses/<lens>/preview` `{"target"?: "path::function" | "PV-0001"}` → `{"lens", "target":
  Target, "choices": [up to 500 function keys or PV ids], "messages": [{"role", "content"}], "schema", "tokens"}`:
  the exact request that agent would send about one unit of this evaluation (a function for a `findings` agent,
  a list entry for `verify`; default the first). Nothing is sent to a model. 409 when the evaluation has no list.
- `review/plan|start` take `"lens": "<findings agent id>"` (400 for `verify` or an unknown id): that agent then
  reads the functions in place of the per-SFR choice (`normal`: the SFR-related functions; `full`: every function).

Rules that keep the measured review intact: custom agents live in `<data_root>/../lenses/` (`~/.code-analyzer/lenses`;
the sandbox's `/data/lenses`), ids `custom-*`, contract `findings` only -- `verify`, which decides what an AI
finding needs to enter the list, cannot be replaced. They are never chosen automatically (the upload's quick review
and per-SFR routing see built-ins only). A custom agent's version is `custom.<sha of its file>`, so an edited prompt
looks again instead of reusing answers. Its `ai_review` records carry `"custom": true` (also the verify second look
at what it found), and the conclusion leaves them out: a file only a custom agent read is never 已查.

## M8: the public channel and re-evaluation

- `GET /api/e/<id>` additionally returns `"public_model": {"configured", "allowed", "reason", "switched_on", "model",
  "host"}`.
- `POST /api/e/<id>/allow_public_model` `{"allow": bool}` → `{"public_model": {…}}`: only a public evaluation may
  switch it on (400 otherwise); recorded as `public_model_allowed` with `by`. The conversation never uses the
  public model; a review job uses it only when its plan/start body says `"channel": "public"` and the switch is on.
- `POST /api/evaluations` accepts `"buildctx_from": "<evaluation id>"`: the new evaluation starts from that
  evaluation's build context with paths into the old source tree moved to the new one (`buildctx_carried`).
- `GET /api/e/<id>/diff?against=<base evaluation id>` → `{"diff": {"base", "head", "counts": {"kept", "new", "gone",
  "how": {"fingerprint", "anchor", "moved"}, "dispositions_to_reuse"}, "kept": [...], "new": [...], "gone": [...],
  "truncated_to": 200}}`. Kept rows carry the base's `base_pv_id`, `base_status`, `base_note`.
