"""Translating what the AI wrote for the conclusion page into the page's language.

The review lens writes its one-line summary and fix in Chinese (``summary_zh`` / ``fix_zh``).  When the page
is read in English or Spanish, those sentences -- only the ones the page shows -- go through the same local
model once more, as a plain translation, and land in the ledger as an ``ai_translation`` record keyed by the
sha of the Chinese sentence.  Nothing here touches a verdict, its grounding, or what counts as reviewed: a
missing or failed translation only means the page shows the AI's English rationale, or the Chinese, marked.

The sentences describe client code, so the call goes through the evaluation's own client (local channel).
"""
from __future__ import annotations

import json
import re
import threading
from collections.abc import Callable
from typing import Any

from ..evidence.workspace import Workspace
from ..model.broker import BACKGROUND, Preempted
from ..model.client import CancelToken
from .conclusion import text_sha

LANGUAGE = {"en": "English", "es": "Spanish (Spain)"}
BATCH = 25
MAX_CHARS = 400
SCHEMA = {"type": "object", "additionalProperties": False, "required": ["t"],
          "properties": {"t": {"type": "array", "items": {"type": "string", "maxLength": MAX_CHARS}}}}


def messages(lang: str, texts: list[str]) -> list[dict[str, str]]:
    system = (f"You translate short Simplified Chinese sentences from a C/C++ security code review into "
              f"{LANGUAGE[lang]}.  Keep code, identifiers, file names, numbers and CWE ids exactly as written.  "
              "Plain, precise wording for an evaluator; no comments of your own.  Answer with one JSON object and "
              'nothing else: {"t": [...]} -- one translation per input sentence, in the same order.')
    return [{"role": "system", "content": system},
            {"role": "user", "content": json.dumps(texts, ensure_ascii=False)}]


def parse(text: str, count: int) -> list[str] | None:
    """The translations, or None when the answer is not a list of ``count`` strings."""
    body = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip())
    try:
        value = json.loads(body)
    except ValueError:
        match = re.search(r"\{.*\}", body, re.S)
        if not match:
            return None
        try:
            value = json.loads(match.group(0))
        except ValueError:
            return None
    items = value.get("t") if isinstance(value, dict) else value
    if not isinstance(items, list) or len(items) != count or not all(isinstance(i, str) and i.strip() for i in items):
        return None
    return [item.strip()[:MAX_CHARS] for item in items]


def run(workspace: Workspace, *, client: Any, broker: Any, token: Any, lang: str, texts: list[str],
        progress: Callable[[str], None] = lambda _line: None) -> int:
    """Translate ``texts`` (Chinese) into ``lang``; returns how many were recorded.  ``token``: the job's."""
    if lang not in LANGUAGE:
        return 0
    stop = CancelToken()

    def watch() -> None:
        while not stop.cancelled:
            if token.is_cancelled():
                stop.cancel("stopped")
            stop.wait(0.5)

    threading.Thread(target=watch, daemon=True, name="translate-stop").start()
    done = 0
    todo = [text for text in dict.fromkeys(texts) if text.strip()]
    try:
        for start in range(0, len(todo), BATCH):
            if stop.cancelled:
                break
            chunk = todo[start:start + BATCH]
            reply = None
            while reply is None and not stop.cancelled:
                try:
                    reply = broker.chat(client, BACKGROUND, stop=stop, messages=messages(lang, chunk),
                                        max_tokens=600 + 200 * len(chunk), timeout=300.0, purpose="translate",
                                        response_format={"type": "json_schema", "json_schema": {
                                            "name": "translation", "schema": SCHEMA, "strict": True}})
                except Preempted:
                    progress("translate: yielded the GPU to the conversation; resuming when it is quiet")
            if reply is None:
                break
            out = parse(reply.text, len(chunk))
            if out is None:
                progress(f"translate: the answer for {len(chunk)} sentences was not usable; skipped")
                continue
            workspace.ledger.append("ai_translation", lang=lang, model=str(client.endpoint.model),
                                    items=[[text_sha(zh), text] for zh, text in zip(chunk, out, strict=True)])
            done += len(chunk)
            progress(f"translate: {done}/{len(todo)} sentences into {lang}")
    finally:
        stop.cancel("finished")
    return done
