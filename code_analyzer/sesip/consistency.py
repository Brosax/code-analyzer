"""Whether an AI verdict argues against itself.

A FALSE_POSITIVE whose fix changes the code, or whose own words say the defect is there, is not a dismissal a
person can rely on.  Seen on fw-sample (2026-12-03): splint's leak in op_a (PV-0046) came back FALSE_POSITIVE
with the summary "函数 op_a 分配了内存但未在返回前释放，导致内存泄漏。" and left the list.  The answer's
fields are the verify contract's (aireview/contracts.py): for FALSE_POSITIVE the fix is "无需修改".

Deterministic and deliberately simple: a sentence that asserts a defect counts unless it also denies one.
It errs towards keeping an entry for a person, never towards dismissing it.
"""
from __future__ import annotations

import re
from typing import Any

_NO_FIX = re.compile(r"无需|无须|不需要|不必|^\s*无\s*[。.]?\s*$|\bnone\b|\bn/?a\b|\bno (?:fix|change|modification)s?\b|"
                     r"\bnot (?:needed|required|necessary)\b|\bnothing to (?:fix|change)\b", re.I)
_SAYS_DEFECT = re.compile(
    r"导致(?:了)?(?:内存|资源)?泄[漏露]|导致.{0,12}(?:越界|溢出|空指针|未定义行为|崩溃)|"
    r"(?:存在|发生|造成)(?:了)?(?:内存泄[漏露]|资源泄[漏露]|缓冲区溢出|越界|空指针解引用|未初始化)|"
    r"未(?:在返回前)?释放|没有释放|从未释放|未初始化(?:就|即)(?:被)?使用|缺陷(?:确实)?成立|"
    r"\b(?:is|causes?|causing|results? in|resulting in|constitutes?|leads? to)\b[^.;]{0,40}\b(?:memory |resource )?leak|"
    r"\bleaks? (?:memory|the allocat)|\bwithout (?:ever )?(?:calling )?free\b|\bnever (?:freed|released)\b|"
    r"\b(?:buffer|stack|heap)[- ](?:overflow|over-?read)s? (?:occurs|happens)|"
    r"\bout[- ]of[- ]bounds (?:read|write|access)(?:es)? (?:occurs|happens)|\bdereferenc\w* (?:a )?null\b|"
    r"\b(?:uses?|reads?) (?:an |the )?uninitiali[sz]ed\b|\bthe defect is real\b|\bis a real defect\b", re.I)
_NEGATED = re.compile(r"不会|不存在|不构成|并非|不是|误报|不可达|没有(?:问题|缺陷)|安全|未(?:发生|出现|造成)|没有(?:发生|出现|造成)|并未|无(?:越界|溢出|泄[漏露])|"
                      r"\b(?:not|no|cannot|can't|isn't|aren't|doesn't|won't|unreachable|safe|false positive)\b", re.I)
# "not freed" says the defect, it does not deny it.
_NOT_DEFECT_WORDS = re.compile(r"\bnot (?:freed|released|deallocated|initiali[sz]ed|checked|validated|bounded)\b", re.I)
_SENTENCES = re.compile(r"(?<=[。！？；!?;])|(?<=\.)\s+")


def contradiction(view: dict[str, Any]) -> tuple[str, str]:
    """("fix", the fix) when the answer is FALSE_POSITIVE yet its fix changes the code; ("words", the sentence)
    when its summary or rationale says the defect is there; ("", "") otherwise."""
    if str(view.get("verdict") or "") != "FALSE_POSITIVE":
        return "", ""
    fix = str(view.get("fix_zh") or "").strip()
    if fix and not _NO_FIX.search(fix):
        return "fix", fix[:80]
    for name in ("summary_zh", "rationale"):
        for sentence in _SENTENCES.split(str(view.get(name) or "")):
            if _SAYS_DEFECT.search(sentence) and not _NEGATED.search(_NOT_DEFECT_WORDS.sub("", sentence)):
                return "words", sentence.strip()[:120]
    return "", ""
