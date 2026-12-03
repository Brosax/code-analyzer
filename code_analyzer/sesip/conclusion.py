"""The conclusion: where the risk is, where none was found, and what could be tidier.

A pure reading of what the evaluation already recorded -- the list (index), the
AI review's ledger records, the last tool run's manifest and the function
index.  Nothing here asks a model or runs a tool, and nothing is hidden: every
list entry lands in exactly one of

    risks       listed entries at or above the profile's list threshold -- including a top-level
                entry that only the AI ruled out, which stays here marked "disputed"
    dismissed   listed entries an analyst ruled out, or the AI did when below the top level -- unless its
                answer argues against itself (a fix that changes the code, or words that say the defect is
                there: it stays a risk, disputed), or unless a
                confirmed risk of the same kind sits in the same function: then the AI said both "there is
                such a defect here" and "this tool's report of it is wrong", and the entry is folded into
                that risk with the contradiction named, not dropped
    improve     everything below the threshold, grouped by kind

and every source file lands in exactly one state:

    risk        it carries an open risk (shown above, not repeated)
    clear       a tool analysed it AND the AI looked at every function in it AND
                nothing is open on it -- the only state that means "no risk found"
    partial     looked at, but not all of it, or something is unresolved
    tools_only  tools analysed it, the AI did not look
    unchecked   nothing analysed it

"clear" is deliberately hard to earn.  A look the budget did not reach, an
answer that failed its contract or its grounding, an UNCERTAIN verdict, an AI
claim its second look did not confirm, and an entry only the AI ruled out all
keep a file out of it: a certificate cannot rest on "nobody said anything".
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from ..evidence.store import Store
from ..evidence.workspace import Workspace
from ..i18n import join, tr
from . import consistency
from .profile import Profile
from .relevance import QUALITY_FAMILIES

# What a defect family is called on the page, and the usual way to fix it.  The fix is generic by
# nature; when the AI wrote one for the entry itself, that one is shown instead.
FAMILY_ZH: dict[str, tuple[str, str]] = {
    "buffer": ("缓冲区可能越界", "写入前检查长度不超过缓冲区大小，改用带长度上限的函数。"),
    "out-of-bounds": ("数组或指针访问可能越界", "访问前检查下标和长度。"),
    "unsafe-copy": ("不安全的内存或字符串拷贝", "拷贝前检查长度，改用带长度上限的函数。"),
    "null-dereference": ("可能使用空指针", "使用指针前检查是否为空，并处理分配或查找失败的情况。"),
    "uninitialized": ("使用了未初始化的变量", "声明时赋初值，或确保每条路径在使用前都已赋值。"),
    "resource-leak": ("资源没有释放", "在每条返回路径上释放已分配的内存或句柄。"),
    "integer-overflow": ("整数运算可能溢出", "运算前检查取值范围，长度计算用足够宽的无符号类型。"),
    "sign-conversion": ("有符号数和无符号数混用", "统一类型，比较和运算前显式检查负值。"),
    "undefined-behavior": ("存在未定义行为", "按 C 标准改写，不要依赖编译器的具体行为。"),
    "lifetime": ("使用了已失效的对象", "不要返回或保存局部变量的地址。"),
    "use-after-free": ("释放后继续使用", "释放后把指针置空，并检查所有后续使用。"),
    "double-free": ("同一块内存释放了两次", "释放后把指针置空，明确由谁负责释放。"),
    "format": ("格式化字符串使用不当", "格式串用常量，参数的类型和个数与格式串一致。"),
    "randomness": ("随机数来源不适合安全用途", "安全相关的随机数改用硬件真随机数或经过认证的发生器。"),
    "crypto-misuse": ("密码算法使用不当", "使用经过认证的算法和模式，不要自己拼装密码流程。"),
    "input-validation": ("外部输入没有校验", "在使用前校验长度、范围和格式，不合法就拒绝。"),
    "protocol-parsing": ("协议解析没有校验长度或字段", "解析每个字段前先检查剩余长度。"),
    "authentication": ("身份验证可以被绕过或不完整", "在执行受保护操作之前完成验证，失败时立即返回。"),
    "authorization": ("权限检查缺失", "在每个受保护的入口检查调用方权限。"),
    "hardcoded-secret": ("密钥或口令写死在代码里", "改为每台设备独立的凭据，存放在安全存储里。"),
    "info-leak": ("可能泄露敏感信息", "不要把密钥、内存内容或内部状态输出到日志或接口。"),
    "residual-data": ("敏感数据用完没有清除", "用完后用不会被优化掉的方式清零。"),
    "trust-boundary": ("跨信任边界的数据没有校验", "把来自非安全侧的指针和长度当作不可信输入处理。"),
    "toctou": ("检查和使用之间数据可能被改动", "先拷贝到安全侧，再检查和使用同一份拷贝。"),
    "firmware-update": ("固件更新流程有缺口", "更新前验证签名和版本，失败时保持原固件。"),
    "secure-boot": ("安全启动流程有缺口", "每一级启动都验证下一级，验证失败不得继续执行。"),
    "debug-access": ("调试接口保护不足", "量产固件关闭调试接口，或要求每台设备独立的解锁凭据。"),
    "key-management": ("密钥管理不当", "密钥只存放在安全存储里，使用后清除内存中的副本。"),
    "fault-injection": ("关键判断容易被故障注入绕过", "关键判断做冗余检查，并使用不易被翻转的常量。"),
    "race": ("存在竞争条件", "对共享数据的访问加锁或关中断保护。"),
    "isr-safety": ("中断处理不安全", "中断里不要调用不可重入的函数，共享变量加保护。"),
    "volatile-misuse": ("硬件寄存器或共享变量缺少 volatile", "给寄存器和中断共享变量加上 volatile。"),
    "mmio": ("硬件寄存器访问不当", "按芯片手册的顺序和位宽访问寄存器。"),
    "dma": ("DMA 缓冲区使用不当", "保证 DMA 期间缓冲区有效，并校验传输长度。"),
    "error-path": ("出错路径处理不当", "每个错误都要处理，出错时释放资源并返回失败。"),
    "unchecked-return": ("函数返回值没有检查", "检查返回值，失败时不要继续使用结果。"),
    "state-machine": ("状态机可以进入不该到达的状态", "对每个状态转换做合法性检查。"),
    "inverted-condition": ("判断条件写反了", "核对条件的方向，补一个覆盖两种情况的测试。"),
    "unreachable-branch": ("有永远不会执行的分支", "删除或修正这个条件。"),
    "dead-code": ("有不会执行的代码", "删除不用的代码。"),
    "CWE-467": ("对指针使用了 sizeof", "改用所指对象或数组的大小。"),
    "CWE-369": ("可能除以零", "做除法前检查除数。"),
    "CWE-398": ("代码质量问题", "按工具的提示整理这段代码。"),
    "CWE-570": ("条件永远为假", "核对这个条件，删除或修正它。"),
    "CWE-571": ("条件永远为真", "核对这个条件，删除或修正它。"),
    "stack-usage": ("栈上分配的大小没有上限", "给栈上分配的长度加上限，或改用固定大小的缓冲区。"),
    "unknown": ("其他编码规范提示", ""),
    "CWE-563": ("变量赋值后没有使用", "删除多余的赋值，或确认是否漏用了这个值。"),
    "CWE-628": ("函数调用的参数可能不对", "核对参数的个数、顺序和类型。"),
    "CWE-561": ("有不会执行的代码", "删除不用的代码。"),
    "CWE-758": ("依赖了未定义或未指明的行为", "按 C 标准改写，不要依赖编译器的具体行为。"),
}
SFR_ZH = {
    "Verification of Platform Identity": "平台身份验证",
    "Verification of Platform Instance Identity": "平台实例身份验证",
    "Attestation of Platform Genuineness": "平台真实性证明",
    "Attestation of Platform State": "平台状态证明",
    "Secure Initialization of Platform": "安全启动",
    "Secure Update of Platform": "安全更新",
    "Secure Communication Support": "安全通信支持",
    "Secure Communication Enforcement": "安全通信强制",
    "Secure Storage": "安全存储",
    "Secure Encrypted Storage": "加密存储",
    "Secure External Storage": "外部安全存储",
    "Secure Debugging": "安全调试",
    "Cryptographic Operation": "密码运算",
    "Cryptographic Random Number Generation": "密码学随机数",
    "Cryptographic KeyStore": "密钥存储",
    "Residual Information Purging": "残留信息清除",
    "Audit Log Generation and Storage": "审计日志",
    "Software Attacker Resistance: Isolation of Platform": "抗软件攻击：平台隔离",
    "Software Attacker Resistance: Isolation of Platform Parts": "抗软件攻击：平台内部隔离",
    "Physical Attacker Resistance": "抗物理攻击",
    "Limited Physical Attacker Resistance": "有限抗物理攻击",
    "Factory Reset": "恢复出厂设置",
    "Field Return of Platform": "返厂处理",
    "Decommission of Platform": "设备退役",
}
# Kinds of finding that are about tidiness even when they are true (relevance.QUALITY_FAMILIES).  A confirmed
# defect of any other kind is a risk whatever level a tool or the model put on it; an entry of one of these
# kinds that no rule graded is a tidy-up whatever level a proposed rule suggested.
VERDICT_ZH = {"CONFIRMED": "AI 复核确认", "LIKELY": "AI 复核认为很可能成立", "UNCERTAIN": "AI 无法判断",
              "FALSE_POSITIVE": "AI 复核认为不成立", "": "AI 没有复核"}
BINARY_SUFFIXES = {".o", ".a", ".so", ".lib", ".dll", ".bin", ".hex", ".elf", ".axf", ".out", ".srec", ".s19",
                   ".obj", ".ko", ".img"}
FAILURE_ZH = {"include": "缺头文件", "preprocessor": "预处理失败", "parse": "语法解析失败", "parsing": "这个工具解析不了这段代码",
              "timeout": "超时"}
# What one model said, in a list of the models that disagree about an entry.
MODEL_VERDICT_ZH = {"CONFIRMED": "确认成立", "LIKELY": "认为很可能成立", "UNCERTAIN": "无法判断",
                    "FALSE_POSITIVE": "认为不成立"}
_VERDICT_ORDER = {"CONFIRMED": 0, "LIKELY": 1, "": 2, "UNCERTAIN": 3, "FALSE_POSITIVE": 4}
_BUCKET_ORDER = {"high": 0, "medium": 1, "unrated": 2}
MAX_WALK = 50_000
# A profile level's name on the page (the built-in profiles' ids).
PROFILE_LEVEL_ZH = {"error": "错误", "warning": "警告", "style": "风格", "information": "信息"}
HEADER_SUFFIXES = {".h", ".hh", ".hpp", ".hxx", ".h++"}


def self_contradiction(view: dict[str, Any], lang: str = "zh") -> str:
    """Why a FALSE_POSITIVE answer contradicts itself, in the page's words ("" when it does not)."""
    kind, text = consistency.contradiction(view)
    if kind == "fix":
        return tr(lang, "它写的修复建议要改代码（“{fix}”）", fix=text)
    if kind == "words":
        return tr(lang, "它的理由写着缺陷存在（“{text}”）", text=text)
    return ""


def build(workspace: Workspace, store: Store, profile: Profile, *, functions: dict[str, list[str]] | None = None,
          manifest: dict[str, Any] | None = None, inventory: list[dict[str, Any]] | None = None,
          lang: str = "zh", code: Any = None) -> dict[str, Any]:
    """``functions``: path -> the names of the functions in it (None: no function index yet).

    ``code``: the function index (aireview/code.py), for what the whole tree says about a file -- an entry
    in a header that no translation unit includes says so on its row.  It stays on the list all the same.

    ``lang``: the page's words.  What the AI wrote for the page it wrote in Chinese; in another language
    its translation is used when one was made (``ai_translation`` records), else the AI's own English
    ``rationale``, and ``untranslated`` lists the Chinese sentences still waiting for one."""
    buckets = _level_buckets(profile)
    ranks = {str(item["id"]): int(item.get("rank", 0)) for item in profile.data.get("level", [])}
    sfr_titles = {s["id"]: _sfr_name(s, lang) for s in profile.data.get("sfr", [])}
    words = _Words(lang, translations(workspace, lang) if lang != "zh" else {})
    # A custom lens (a prompt written on the page) never clears a file: its looks are left out here.
    reviews = [r for r in workspace.ledger.of("ai_review") if not _custom(r)]
    ai_ran = any(r.get("status") in ("done", "cached") for r in reviews)

    risks: list[dict[str, Any]] = []
    dismissed: list[dict[str, Any]] = []
    low: list[tuple[str, str]] = []                     # (family, path) of listed entries below the threshold
    open_on: Counter[str] = Counter()                   # path -> open risks
    ai_ruled_out: Counter[str] = Counter()
    uncertain_on: Counter[str] = Counter()
    opposed_n = split_n = opposed_decided = 0
    recheck_agreed = recheck_changed = 0
    rows = store.all_pvs()
    kin = _kin(rows)
    for row in rows:
        ai = row.get("ai") or {}
        verdict = str(ai.get("verdict") or "")
        members = store.cluster_members(str(row.get("cluster_id") or ""))
        # Models that say opposite things about an entry: neither answer is the entry's, a person decides.
        opposed = bool(ai.get("opposed"))
        opposed_n += opposed
        recheck_changed += _recheck_state(ai) == "changed"
        split_n += bool(ai.get("split")) and not opposed
        confirmed = verdict in ("CONFIRMED", "LIKELY") or row.get("origin") == "ai" or opposed
        level = _effective_level(row, ai, members[0] if members else {}, ranks, confirmed)
        bucket = buckets.get(level, "unrated")
        if row.get("level_basis") == "unmapped" and str(row.get("family") or "") in QUALITY_FAMILIES:
            bucket = "low"
        if bucket == "low" and confirmed and str(row.get("family") or "") not in QUALITY_FAMILIES:
            # A confirmed overflow is a risk even when the tool that reported it proposed "information" and
            # the model, asked for a level, said "style" (both seen on Juliet): a person grades it.
            bucket = "unrated"
        if row.get("status") in ("false_positive", "not_exploitable"):
            dismissed.append(_item(row, members, sfr_titles, bucket, words, by="analyst"))
        elif opposed:
            # Every model's evidence goes on the row, none of them speaks for it: the person decides with
            # the page's 处置 (a "confirmed" there settles it; "false positive" took the branch above).
            item = _item(row, members, sfr_titles, "unrated" if bucket == "low" else bucket, words)
            decided = row.get("status") == "confirmed"
            opposed_decided += decided
            tool_words = "" if row.get("origin") == "ai" else str((members[0] if members else {}).get("message") or "")
            item.update(disputed=not decided, opposed=True, decided="confirmed" if decided else "",
                        reason=tool_words[:900], reason_from="tool" if tool_words else "", reason_lang="",
                        models=_model_evidence(ai, words),
                        basis=tr(lang, "各模型结论相反（{views}），评估员已确认成立" if decided
                                 else "各模型结论相反（{views}），保留待人确认", views=_model_views(ai, lang)))
            if decided and row.get("note"):
                item["basis"] += tr(lang, "；") + tr(lang, "评估员备注：{note}", note=str(row["note"])[:400])
            risks.append(item)
            open_on[str(row["path"])] += 1
        elif verdict == "FALSE_POSITIVE" and bucket == "high":
            # Seen on the de-labelled Juliet run: a NULL dereference cppcheck reported at level error, the
            # model answered FALSE_POSITIVE with a rationale that says the defect is proven.  A top-level
            # tool finding does not leave the list on the model's word; a person settles it.
            item = _item(row, members, sfr_titles, bucket, words)
            opinion, opinion_lang = words.ai(ai.get("summary_zh"), ai.get("rationale"))
            generic = FAMILY_ZH.get(str(row.get("family") or ""), ("", ""))[1]
            item.update(disputed=True, reason=str((members[0] if members else {}).get("message") or "")[:900],
                        reason_from="tool", reason_lang="", fix=tr(lang, generic) if generic else "",
                        fix_from="generic", fix_lang="", ai_opinion=opinion[:400], ai_opinion_lang=opinion_lang,
                        basis=tr(lang, "{tools} 报出；AI 复核认为不成立，等级为高，保留待人确认",
                                 tools=join(lang, item["tools"]) or tr(lang, "工具")))
            risks.append(item)
            open_on[str(row["path"])] += 1
        elif verdict == "FALSE_POSITIVE":
            item = _item(row, members, sfr_titles, bucket, words, by="ai", kin=kin)
            if bucket != "low" and item["rechecked"] == "agreed":
                recheck_agreed += 1
                item["basis"] = tr(lang, "{tools} 报出，AI 两次复核都认为不成立（第二次先写分析再判断）",
                                   tools=join(lang, item["tools"]) or tr(lang, "工具"))
            elif bucket != "low" and row.get("status") not in ("false_positive", "not_exploitable"):
                item["rechecked"] = "pending"
                item["basis"] += tr(lang, "；") + tr(lang, "还没有二次复核")
            if bucket != "low":
                # Every model's answer is read: one that ruled it out while saying the defect is there is enough.
                item["contradiction"] = next((why for why in (self_contradiction(view, lang)
                                                              for view in (ai.get("models") or [ai])) if why), "")
            dismissed.append(item)
            if bucket != "low":
                # A hint below the list threshold never blocks "clear" when nobody read it, so it must
                # not block it because the AI read it and said no.
                ai_ruled_out[str(row["path"])] += 1
        elif bucket == "low":
            low.append((str(row.get("family") or ""), str(row["path"])))
        else:
            item = _item(row, members, sfr_titles, bucket, words, kin=kin)
            if item["rechecked"] == "changed":
                # first FALSE_POSITIVE, then another answer on the second look: the latest speaks, both are shown
                item["basis"] += tr(lang, "；") + tr(lang, "第一次复核认为不成立，二次复核{verdict}，留给评估员",
                                                   verdict=tr(lang, MODEL_VERDICT_ZH.get(verdict, verdict)))
                item["disputed"] = True
            risks.append(item)
            open_on[str(row["path"])] += 1
            if verdict == "UNCERTAIN":
                uncertain_on[str(row["path"])] += 1
    risks = _merge_same(risks, lang)
    dismissed, contradicted = _fold_contradicted(risks, dismissed, lang)
    for item in contradicted:
        if item["level"] != "low":          # counted above only when it was at the list's level
            ai_ruled_out[item["path"]] -= 1
    # What the fold did not take in and argues against itself stays a risk, for a person to settle.
    self_contradicted = [item for item in dismissed if item.get("contradiction")]
    dismissed = [item for item in dismissed if not item.get("contradiction")]
    # Counted after both: only what is still dismissed on one answer is waiting for its second look.
    recheck_pending = sum(1 for item in dismissed if item.get("rechecked") == "pending")
    for item in self_contradicted:
        item.update(disputed=True, dismissed_by="",
                    basis=tr(lang, "{tools} 报出；AI 复核判为不成立，但{why}，两者矛盾，保留待人确认",
                             tools=join(lang, item["tools"]) or tr(lang, "工具"), why=item["contradiction"]))
        risks.append(item)
        open_on[item["path"]] += 1
        ai_ruled_out[item["path"]] -= 1
    unbuilt_n = _mark_unbuilt(code, [*risks, *dismissed], lang)
    risks.sort(key=lambda r: (_BUCKET_ORDER[r["level"]], _VERDICT_ORDER.get(r["verdict"], 2), -r["priority"],
                              r["path"], r["line"]))

    improve = _improve(store, low, lang)
    parts, other = _parts(workspace, reviews, functions, manifest, inventory, open_on, ai_ruled_out, ai_ran, lang)
    states = Counter(part["state"] for part in parts)
    notes = _notes(workspace, store, manifest, reviews, ai_ran, lang)
    if recheck_agreed or recheck_changed:
        notes.append(tr(lang, "AI 对 {n} 条会让条目离开清单的“不成立”做了二次复核（先写分析再判断）：{agreed} 条两次都判不成立，"
                              "已排除；{changed} 条两次结论不同，留给评估员。", n=recheck_agreed + recheck_changed,
                        agreed=recheck_agreed, changed=recheck_changed))
    if recheck_pending:
        notes.append(tr(lang, "{n} 条“不成立”还没有二次复核，暂按第一次的结论排除；下次开始 AI 审查时会先补上。",
                        n=recheck_pending))
    if self_contradicted:
        notes.append(tr(lang, "{n} 条清单条目 AI 复核判为不成立，但它自己写的修复建议或理由说缺陷存在，两者矛盾；"
                              "这些条目没有排除，留在“有风险”里待人确认。", n=len(self_contradicted)))
    if contradicted:
        notes.append(tr(lang, "{n} 条工具告警被 AI 复核判为不成立，但同一函数里同类的风险已确认成立；两次判断不一致，"
                              "这些告警没有排除，已并入那条风险，请评估员确认。", n=len(contradicted)))
    if unbuilt_n:
        notes.append(tr(lang, "{n} 条风险所在的头文件没有被任何翻译单元包含（见各条的“构建”一行）。这是程序读 #include 得出的"
                              "事实，不是判定：这些条目仍在清单里。", n=unbuilt_n))
    if opposed_n - opposed_decided:
        notes.append(tr(lang, "{n} 条清单条目各模型结论相反（有的确认成立、有的认为不成立），已留在“有风险”里待人确认；"
                              "每个模型的判断、引用的代码行和理由都写在该条目下。", n=opposed_n - opposed_decided))
    if opposed_decided:
        notes.append(tr(lang, "另有 {n} 条各模型结论相反的条目已由评估员确认成立。", n=opposed_decided))
    if split_n:
        notes.append(tr(lang, "另有 {n} 条各模型结论不同但不相反，按最近一次的结论处理；各模型的结论在清单明细里。",
                        n=split_n))
    counts = {"disputed": sum(1 for r in risks if r["disputed"]),
              "models_opposed": opposed_n, "models_opposed_pending": opposed_n - opposed_decided,
              "models_split": split_n,
              "high": sum(1 for r in risks if r["level"] == "high"),
              "medium": sum(1 for r in risks if r["level"] == "medium"),
              "unrated": sum(1 for r in risks if r["level"] == "unrated"),
              "dismissed_by_ai": sum(1 for d in dismissed if d["dismissed_by"] == "ai"),
              "ai_contradicted": len(contradicted), "ai_self_contradicted": len(self_contradicted),
              "rechecked_agreed": recheck_agreed, "rechecked_changed": recheck_changed,
              "recheck_pending": recheck_pending,
              "dismissed_by_analyst": sum(1 for d in dismissed if d["dismissed_by"] == "analyst"),
              "clear": states["clear"], "partial": states["partial"], "tools_only": states["tools_only"],
              "unchecked": states["unchecked"] + sum(o["count"] for o in other if o["kind"] == "binary"),
              "files_with_risk": states["risk"], "improve_kinds": len(improve),
              "improve_items": sum(group["count"] for group in improve)}
    ai_state = "none" if not ai_ran else "partial" if any(
        r.get("status") in ("unscheduled", "failed") for r in _latest(reviews).values()) else "complete"
    return {"ready": manifest is not None, "lang": lang, "ai": ai_state, "counts": counts,
            "headline": _headline(counts, ai_state, lang), "risks": risks, "dismissed": dismissed, "parts": parts,
            "other_files": other, "improve": improve, "notes": notes, "untranslated": sorted(words.missing)}


# -- what the AI wrote, in the page's language ----------------------------------------------------
def text_sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def translations(workspace: Workspace, lang: str) -> dict[str, str]:
    """sha of a Chinese sentence -> its translation, from every ``ai_translation`` record (latest wins)."""
    out: dict[str, str] = {}
    for record in workspace.ledger.of("ai_translation"):
        if record.get("lang") == lang:
            for sha, text in record.get("items") or []:
                if isinstance(sha, str) and isinstance(text, str) and text.strip():
                    out[sha] = text.strip()
    return out


class _Words:
    """Picks, for one sentence the AI wrote in Chinese, what the page in ``lang`` shows -- and says in what
    language that is, so the page can mark a sentence it could not show in its own."""

    def __init__(self, lang: str, table: dict[str, str]) -> None:
        self.lang, self.table, self.missing = lang, table, set()

    def zh(self, text: Any) -> tuple[str, str]:
        """(text, its language) for a Chinese sentence: its translation, or itself, marked."""
        text = str(text or "").strip()
        if not text or self.lang == "zh":
            return text, ""
        found = self.table.get(text_sha(text))
        if found:
            return found, ""
        self.missing.add(text)
        return text, "zh"

    def ai(self, summary_zh: Any, rationale: Any) -> tuple[str, str]:
        """The AI's one-line summary for the page, falling back to its English rationale."""
        summary, rationale = str(summary_zh or "").strip(), str(rationale or "").strip()
        if self.lang == "zh":
            return summary or rationale, "en" if rationale and not summary else ""
        if summary:
            text, marked = self.zh(summary)
            if not marked:
                return text, ""
        if rationale:
            return rationale, "" if self.lang == "en" else "en"
        return summary, "zh" if summary else ""


# -- entries ------------------------------------------------------------------------------------
def _merge_same(risks: list[dict[str, Any]], lang: str) -> list[dict[str, Any]]:
    """One row per defect.  Three tools reporting the same kind of thing in the same function are one item:
    the member with the firmest verdict speaks, at the highest level any member has, and the others are
    named in its basis (and kept, with their own numbers, in the full list).

    Then the AI's own findings on one line are one item whatever kind each was filed under: each lens names
    the line where the defect happens and files it in its own words ("crypto misuse", "authentication",
    "state machine" for one stubbed token check), so one defect came out as three rows."""
    alone = [risk for risk in risks if risk.get("opposed")]   # models disagree: its evidence stays its own
    risks = [risk for risk in risks if not risk.get("opposed")]
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for risk in risks:
        where = risk["function"] or str(risk["line"])     # at file scope only the same line is the same place
        groups.setdefault((risk["path"], where, risk["title"]), []).append(risk)
    out = [_fold(members, lang) for members in groups.values()]
    by_line: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for risk in out:
        if risk["origin"] == "ai":
            by_line.setdefault((risk["path"], risk["line"]), []).append(risk)
    folded = {id(members[0]): _fold(members, lang, kinds=True) for members in by_line.values() if len(members) > 1}
    gone = {id(r) for members in by_line.values() if len(members) > 1 for r in members}
    merged = []
    for risk in out:
        if id(risk) in folded:
            merged.append(folded[id(risk)])
        elif id(risk) not in gone:
            merged.append(risk)
    return [*merged, *alone]


def _settled(risk: dict[str, Any]) -> bool:
    """A risk the AI (or a person) confirmed: not merely listed, not disputed, not left to a person."""
    return not risk["disputed"] and not risk["opposed"] and (
        risk["verdict"] in ("CONFIRMED", "LIKELY") or risk["origin"] == "ai" or risk.get("decided") == "confirmed")


def _fold_contradicted(risks: list[dict[str, Any]], dismissed: list[dict[str, Any]],
                       lang: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Fold each tool entry only the AI ruled out into a confirmed risk of the same kind in the same function.

    Seen on fw-sample (2026-12-03): splint's leak in op_a (PV-0046) came back FALSE_POSITIVE with a rationale
    that says the memory is never freed, while the AI's own look at op_a found that leak and its second look
    confirmed it (PV-0278) -- the page said "not a defect" and "a defect" about one leak.  The place is the
    one ``_merge_same`` uses (function, or the line at file scope, and the kind).  An analyst's dismissal
    stands.  Returns (what stays dismissed, what was folded)."""
    by_place: dict[tuple[str, str, str], dict[str, Any]] = {}
    for risk in risks:
        if _settled(risk):
            by_place.setdefault((risk["path"], risk["function"] or str(risk["line"]), risk["title"]), risk)
    kept, folded = [], []
    for item in dismissed:
        risk = by_place.get((item["path"], item["function"] or str(item["line"]), item["title"]))
        if item["dismissed_by"] != "ai" or risk is None:
            kept.append(item)
            continue
        risk["also"].append({"pv_id": item["pv_id"], "line": item["line"], "tools": item["tools"],
                             "verdict": item["verdict"], "origin": item["origin"], "title": item["title"],
                             "contradicted": True})
        risk["basis"] += tr(lang, "；") + tr(lang, "同一处 {tools} 的告警（第 {line} 行，{pv}）被 AI 复核判为不成立，"
                                                   "与本条的确认不一致，请评估员确认",
                                          tools=join(lang, item["tools"]) or tr(lang, "工具"), line=item["line"],
                                          pv=item["pv_id"])
        folded.append(item)
    return kept, folded


def _fold(members: list[dict[str, Any]], lang: str, *, kinds: bool = False) -> dict[str, Any]:
    """The member that speaks for ``members``, the others named in its basis.  ``kinds``: the members are
    the AI's findings on one line, filed under different kinds."""
    members = sorted(members, key=lambda r: (r["disputed"], _VERDICT_ORDER.get(r["verdict"], 2),
                                             _BUCKET_ORDER[r["level"]], -r["priority"], r["line"]))
    main, rest = members[0], members[1:]
    main["level"] = min((r["level"] for r in members), key=lambda level: _BUCKET_ORDER[level])
    main["also"] = [*main.get("also", []),
                    *({"pv_id": r["pv_id"], "line": r["line"], "tools": r["tools"], "verdict": r["verdict"],
                       "origin": r["origin"], "title": r["title"]} for r in rest),
                    *(also for r in rest for also in r.get("also", []))]
    if rest and kinds:
        titles = [title for title in dict.fromkeys(r["title"] for r in rest) if title != main["title"]]
        main["basis"] += tr(lang, "；") + tr(lang, "同一行另有 {n} 条 AI 发现，归类不同（{titles}）", n=len(rest),
                                           titles=join(lang, titles) or main["title"])
    elif rest:
        tools = sorted({tool for r in rest for tool in (r["tools"] or (["AI"] if r["origin"] == "ai" else []))})
        lines = sorted({r["line"] for r in rest})
        main["basis"] += tr(lang, "；") + tr(lang, "同一处另有 {n} 条同类告警（{tools}，第 {lines} 行）", n=len(rest),
                                           tools=join(lang, tools), lines=join(lang, [str(n) for n in lines]))
    return main


def _level_buckets(profile: Profile) -> dict[str, str]:
    levels = sorted(profile.data.get("level", []), key=lambda item: -int(item.get("rank", 0)))
    minimum = str((profile.data.get("advanced") or {}).get("pv_min_level") or "")
    floor = next((int(item.get("rank", 0)) for item in levels if item["id"] == minimum), None)
    out = {}
    for index, item in enumerate(levels):
        rank = int(item.get("rank", 0))
        out[item["id"]] = "low" if floor is not None and rank < floor else "high" if index == 0 else "medium"
    return out


def leaves_on_false_positive(row: dict[str, Any], profile: Profile) -> bool:
    """Whether a FALSE_POSITIVE takes this entry off the list -- what build() does with it: a top-level entry
    stays (disputed) and one below the list threshold is a tidy-up either way.  An analyst's disposition is
    not the AI's to second."""
    if row.get("status") in ("false_positive", "not_exploitable", "confirmed"):
        return False
    base = str(row.get("level") or "") if row.get("level_basis") != "unmapped" else str(row.get("proposed_level") or "")
    bucket = _level_buckets(profile).get(base, "unrated")
    if row.get("level_basis") == "unmapped" and str(row.get("family") or "") in QUALITY_FAMILIES:
        bucket = "low"
    return bucket not in ("high", "low")


def _views(ai: dict[str, Any]) -> list[dict[str, Any]]:
    return list(ai.get("models") or ([ai] if ai.get("verdict") else []))


def _recheck_state(ai: dict[str, Any]) -> str:
    """"agreed": a FALSE_POSITIVE's second look said FALSE_POSITIVE too; "changed": it said something else;
    "" when there was no second look."""
    views = _views(ai)
    again = [v for v in views if v.get("pass") == "recheck"]
    if not again:
        return ""
    return "agreed" if all(v.get("verdict") == "FALSE_POSITIVE" for v in views) else "changed"


def _model_label(view: dict[str, Any], lang: str = "zh") -> str:
    model = str(view.get("model") or "?")
    return tr(lang, "{model}（二次复核）", model=model) if view.get("pass") == "recheck" else model


def _said_level(row: dict[str, Any], ai: dict[str, Any], first: dict[str, Any]) -> str:
    """The level the AI gave a defect it confirmed (its verdict on the entry, or on its own finding)."""
    return str(ai.get("level_suggestion") or (first.get("level_suggestion") if row.get("origin") == "ai" else "") or "")


def _effective_level(row: dict[str, Any], ai: dict[str, Any], first: dict[str, Any], ranks: dict[str, int],
                     confirmed: bool) -> str:
    """The level the page shows.

    A rule's grade stands.  For an entry no rule graded it is the proposed rule's level.  When the AI
    confirmed the defect, the level it gave can raise either -- never lower: an opinion may make the page
    more careful, not less."""
    base = str(row.get("level") or "") if row.get("level_basis") != "unmapped" else str(row.get("proposed_level") or "")
    said = _said_level(row, ai, first) if confirmed else ""
    if said and ranks.get(said, 0) > ranks.get(base, 0):
        return said
    return base or said


def _sfr_name(sfr: dict[str, Any], lang: str = "zh") -> str:
    catalogue = str(sfr.get("catalogue") or "")
    if lang == "en" and catalogue:
        return catalogue
    return tr(lang, SFR_ZH[catalogue]) if catalogue in SFR_ZH else str(sfr.get("title") or catalogue or sfr["id"])


def _kin(rows: list[dict[str, Any]]) -> dict[tuple[str, str, str], list[dict[str, Any]]]:
    """(path, function, kind) -> the tools' entries there: what an AI finding's basis names beside it."""
    out: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        if row.get("origin") != "ai" and row.get("function"):
            out[(str(row["path"]), str(row["function"]), str(row.get("family") or ""))].append(row)
    return out


def _ai_basis(row: dict[str, Any], first: dict[str, Any], lang: str,
              kin: dict[tuple[str, str, str], list[dict[str, Any]]]) -> str:
    """What an AI finding rests on: the lens that found it, the line and the code it quoted, the second look,
    where its proposed level came from, and the tools' entries of the same kind in the same function."""
    quote = " ".join(str(first.get("evidence_quote") or "").split())[:120]
    basis = tr(lang, "AI 发现（{lens}，第 {line} 行：{quote}），第二次独立复核{verdict}",
               lens=str(first.get("lens") or "?"), line=str(first.get("line") or row.get("line_start")),
               quote=f"`{quote}`" if quote else "-",
               verdict=tr(lang, "确认成立" if str(first.get("verdict")) == "CONFIRMED" else "认为很可能成立"))
    level = str(row.get("proposed_level") or "")
    if level and row.get("proposed_source") in ("tools", "category"):
        basis += tr(lang, "；") + tr(lang, "建议等级：{level}（{how}）",
                                     level=tr(lang, PROFILE_LEVEL_ZH.get(level, level)),
                                     how=tr(lang, "跟随本评估同类工具告警的等级" if row["proposed_source"] == "tools"
                                            else "按缺陷类别"))
    neighbours = kin.get((str(row["path"]), str(row.get("function") or ""), str(row.get("family") or "")), [])
    if neighbours:
        named = []
        for other in sorted(neighbours, key=lambda r: str(r["pv_id"])):
            if other.get("status") in ("false_positive", "not_exploitable"):
                named.append(tr(lang, "{pv}（评估员排除）", pv=other["pv_id"]))
            elif str((other.get("ai") or {}).get("verdict") or "") == "FALSE_POSITIVE":
                named.append(tr(lang, "{pv}（AI 判为不成立）", pv=other["pv_id"]))
            else:
                named.append(str(other["pv_id"]))
        basis += tr(lang, "；") + tr(lang, "同一函数的同类工具告警：{list}", list=join(lang, named))
    return basis


def _item(row: dict[str, Any], members: list[dict[str, Any]], sfr_titles: dict[str, str], bucket: str,
          words: _Words, *, by: str = "",
          kin: dict[tuple[str, str, str], list[dict[str, Any]]] | None = None) -> dict[str, Any]:
    lang = words.lang
    first = members[0] if members else {}
    ai = row.get("ai") or {}
    verdict = str(ai.get("verdict") or "")
    family = str(row.get("family") or "")
    title, fix = FAMILY_ZH.get(family, ("", ""))
    from_ai = row.get("origin") == "ai"
    tools = [t for t in row.get("tools") or [] if t != "ai"]
    if from_ai:
        basis = _ai_basis(row, first, lang, kin or {})
    else:
        basis = tr(lang, "{tools} 报出，{verdict}", tools=join(lang, tools) or tr(lang, "工具"),
                   verdict=tr(lang, VERDICT_ZH[verdict]) if verdict in VERDICT_ZH else verdict)
        merged = {"tool": "来自工具的建议", "ai-category": "来自 AI 发现，按缺陷类别",
                  "ai-tools": "来自 AI 发现，跟随本评估同类工具告警的等级"}
        if row.get("origin") == "tool+ai" and row.get("proposed_source") in merged and row.get("proposed_level") \
                and row.get("level_basis") == "unmapped":
            # a tool and the AI on one defect: say which of the two proposed the level shown
            basis += tr(lang, "；") + tr(lang, "建议等级：{level}（{how}）",
                                         level=tr(lang, PROFILE_LEVEL_ZH.get(row["proposed_level"], row["proposed_level"])),
                                         how=tr(lang, merged[row["proposed_source"]]))
    reason, reason_lang = words.ai(ai.get("summary_zh") or first.get("summary_zh"),
                                   ai.get("rationale") or first.get("rationale"))
    if not reason:
        reason = str(first.get("message") or "")  # the tool's own words, as the tool wrote them
    ai_fix, fix_lang = words.zh(ai.get("fix_zh") or first.get("fix_zh"))
    if fix_lang and fix:
        ai_fix = ""  # not translated yet: the generic advice in the page's language reads better
    return {
        "pv_id": row["pv_id"], "level": bucket,
        "title": tr(lang, title) if title else str(first.get("message") or family or tr(lang, "工具告警"))[:160],
        "path": str(row["path"]), "line": int(row["line_start"]), "line_end": int(row["line_end"]),
        "function": str(row.get("function") or ""),
        "reason": reason[:900], "reason_lang": reason_lang,
        "reason_from": "ai" if (ai.get("summary_zh") or ai.get("rationale") or from_ai) else "tool",
        "fix": ai_fix or (tr(lang, fix) if fix else ""), "fix_lang": fix_lang if ai_fix else "",
        "fix_from": "ai" if ai_fix else "generic" if fix else "",
        "sfr": [sfr_titles.get(link["id"], link["id"]) for link in row.get("sfr") or []],
        "basis": basis, "verdict": verdict, "origin": "ai" if from_ai else "tool", "tools": tools,
        "priority": int(row.get("priority") or 0), "dismissed_by": by, "disputed": False, "ai_opinion": "",
        "also": [], "opposed": False, "decided": "", "unbuilt": "", "rechecked": _recheck_state(ai),
        # each model's verdict, when more than one model (or a second look) judged this entry
        "models": [{"model": _model_label(v, lang), "verdict": str(v.get("verdict") or "")}
                   for v in ai.get("models") or []] if len(ai.get("models") or []) > 1 else [],
        "ai_opinion_lang": "",
    }


def _mark_unbuilt(code: Any, items: list[dict[str, Any]], lang: str) -> int:
    """Say, on each entry in a header no translation unit of the tree includes, that the tree does not build
    it (aireview/facts.py).  Returns how many open risks that is.  Only headers are asked about, so a tree
    with no entry in a header never reads the facts at all."""
    if code is None:
        return 0
    # Imported here: aireview imports this package's planner.
    from ..aireview.facts import inclusion_words

    words: dict[str, str] = {}
    count = 0
    for item in items:
        path = item["path"]
        if path not in words:
            words[path] = ""
            if Path(path).suffix.lower() in HEADER_SUFFIXES and code.facts is not None:
                inclusion = code.facts.inclusion(path)
                if inclusion.get("state") == "unreferenced":
                    words[path] = inclusion_words(inclusion, lang)
        item["unbuilt"] = words[path]
        count += bool(words[path]) and not item.get("dismissed_by")
    return count


def _model_views(ai: dict[str, Any], lang: str = "zh") -> str:
    """"model-a 确认成立、model-b 认为不成立"."""
    return join(lang, [tr(lang, "{model} {verdict}", model=_model_label(v, lang),
                          verdict=tr(lang, MODEL_VERDICT_ZH.get(str(v.get("verdict")), str(v.get("verdict")))))
                       for v in ai.get("models") or []])


def _model_evidence(ai: dict[str, Any], words: _Words) -> list[dict[str, Any]]:
    """Everything each model gave for its verdict, for the person who has to choose between them."""
    out = []
    for view in ai.get("models") or []:
        summary, summary_lang = words.zh(view.get("summary_zh"))
        out.append({"model": _model_label(view, words.lang), "verdict": str(view.get("verdict") or ""),
                    "analysis": str(view.get("analysis") or "")[:1500],
                    "confidence": view.get("confidence"), "line": int(view.get("decisive_line") or 0),
                    "quote": str(view.get("evidence_quote") or "")[:400],
                    "summary": summary[:400], "summary_lang": summary_lang,
                    "rationale": str(view.get("rationale") or "")[:2000],
                    "exploit": str(view.get("exploit_note") or "")[:600],
                    "lens": str(view.get("lens") or ""), "job": str(view.get("job") or ""),
                    "at": str(view.get("at") or "")})
    return out


def _improve(store: Store, low: list[tuple[str, str]], lang: str = "zh") -> list[dict[str, Any]]:
    """Everything below the list threshold, one row per kind of thing."""
    rows = [(str(r[0] or ""), str(r[1] or "")) for r in store.db.execute(
        "SELECT family, path FROM clusters WHERE cluster_id NOT IN (SELECT cluster_id FROM pvs)")]
    groups: dict[str, Counter[str]] = defaultdict(Counter)
    for family, path in [*rows, *low]:
        groups[family][path] += 1
    out = []
    for family, paths in groups.items():
        title, fix = FAMILY_ZH.get(family, ("", ""))
        count = sum(paths.values())
        top, top_count = paths.most_common(1)[0]
        out.append({"family": family, "fix": tr(lang, fix) if fix else "",
                    "title": tr(lang, title) if title else tr(lang, "其他工具提示（{kind}）",
                                                             kind=family or tr(lang, "未分类")),
                    "count": count, "files": len(paths), "top_file": top, "top_file_count": top_count})
    return sorted(out, key=lambda group: (-group["count"], group["family"]))


# -- files --------------------------------------------------------------------------------------
def _custom(record: dict[str, Any]) -> bool:
    return bool(record.get("custom")) or str(record.get("lens") or "").startswith("custom-")


def _latest(reviews: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The record that stands for each (unit, lens) look.  An answer beats a failed attempt, which beats
    'unscheduled', whatever the order; of two of the same standing the later one does, so the job that last
    left a look waiting is the one named.  A failure after an answer (another model, the host gone) adds
    nothing to the answer and must not take its place."""
    rank = {"done": 2, "cached": 2, "failed": 1}
    latest: dict[str, dict[str, Any]] = {}
    for record in reviews:
        key = str(record.get("review_key") or record.get("seq"))
        if key not in latest or rank.get(str(record.get("status")), 0) >= rank.get(str(latest[key].get("status")), 0):
            latest[key] = record
    return latest


def _parts(workspace: Workspace, reviews: list[dict[str, Any]], functions: dict[str, list[str]] | None,
           manifest: dict[str, Any] | None, inventory: list[dict[str, Any]] | None, open_on: Counter[str],
           ai_ruled_out: Counter[str], ai_ran: bool,
           lang: str = "zh") -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    reached: dict[str, set[str]] = defaultdict(set)     # path -> tools that really analysed it
    for tool, record in ((manifest or {}).get("tools") or {}).items():
        for unit in _current_units(record):
            ok = unit.get("analysis_reached") if "analysis_reached" in unit else \
                unit.get("status") == "completed" and unit.get("valid_report", True)
            if ok:
                for path in unit.get("input_files") or []:
                    reached[str(path)].add(str(tool))

    looked: dict[str, set[str]] = defaultdict(set)      # path -> functions with a finished look
    unfinished: dict[str, set[str]] = defaultdict(set)  # path -> functions with a look that did not finish
    ungrounded: Counter[str] = Counter()
    for record in _latest(reviews).values():
        path, name = str(record.get("path") or ""), str(record.get("function") or "")
        if record.get("status") in ("done", "cached"):
            looked[path].add(name)
            ungrounded[path] += int(record.get("claims", 0)) - int(record.get("claims_grounded", 0))
        else:
            unfinished[path].add(name)
    promoted = {str(r["af"]) for r in workspace.ledger.of("ai_promoted")}
    unconfirmed: Counter[str] = Counter()
    for af, path in {(str(r["af"]), str(r["path"])) for r in workspace.ledger.of("ai_finding")}:
        if af not in promoted:
            unconfirmed[path] += 1

    parts = []
    known = set()
    for item in inventory or []:
        path = str(item.get("path") or "")
        known.add(path)
        names = (functions or {}).get(path, [])
        if not names and item.get("is_header") and path in reached:
            continue  # a header with no code of its own, seen through the files that include it
        done = [n for n in names if n in looked[path]]
        tools = sorted(reached.get(path, ()))
        why = []
        if open_on[path]:
            state = "risk"
        elif not tools and not done:
            state = "unchecked"
            why.append(tr(lang, "工具和 AI 都没有分析到这个文件"))
        elif not ai_ran or not names or not done:
            state = "tools_only"
            why.append(tr(lang, "AI 没有运行" if not ai_ran else "文件里没有函数" if not names else "AI 没有看这个文件"))
        else:
            missing = len(names) - len(done)
            if missing:
                why.append(tr(lang, "{n} 个函数 AI 没看完", n=missing))
            if any(n in unfinished[path] for n in names):
                why.append(tr(lang, "部分审查没有完成"))
            if ungrounded[path] > 0:
                why.append(tr(lang, "AI 有 {n} 个说法没通过原文核对", n=ungrounded[path]))
            if unconfirmed[path]:
                why.append(tr(lang, "AI 提出的 {n} 个疑点复核后未确认", n=unconfirmed[path]))
            if ai_ruled_out[path]:
                why.append(tr(lang, "{n} 条达到清单阈值的工具告警只由 AI 判为不成立", n=ai_ruled_out[path]))
            if not tools:
                why.append(tr(lang, "静态工具没能分析这个文件"))
            state = "partial" if why else "clear"
        parts.append({"path": path, "state": state, "functions": len(names), "looked": len(done), "tools": tools,
                      "open": open_on[path], "why": tr(lang, "；").join(why)})
    order = {"unchecked": 0, "partial": 1, "tools_only": 2, "clear": 3, "risk": 4}
    parts.sort(key=lambda part: (order[part["state"]], part["path"]))
    return parts, _other_files(workspace.source, known, lang)


def _other_files(source: Path, known: set[str], lang: str = "zh") -> list[dict[str, Any]]:
    """What was uploaded but is not C/C++ source: binaries cannot be reviewed at all, and say so."""
    binary: list[str] = []
    rest = 0
    seen = 0
    for path in sorted(source.rglob("*")):
        seen += 1
        if seen > MAX_WALK:
            break
        if not path.is_file():
            continue
        relative = path.relative_to(source).as_posix()
        if relative in known:
            continue
        if path.suffix.lower() in BINARY_SUFFIXES:
            binary.append(relative)
        else:
            rest += 1
    out = []
    if binary:
        out.append({"kind": "binary", "count": len(binary), "examples": binary[:5],
                    "why": tr(lang, "只有二进制，没有源码，无法检查")})
    if rest:
        out.append({"kind": "other", "count": rest, "examples": [],
                    "why": tr(lang, "不是 C/C++ 源码（文档、脚本、配置等），没有分析")})
    return out


def _current_units(record: dict[str, Any]) -> list[dict[str, Any]]:
    """The attempt that stands for each set of input files: a later build-context attempt replaces the first."""
    latest: dict[tuple[str, ...], dict[str, Any]] = {}
    for unit in record.get("units") or []:
        key = tuple(sorted(str(path) for path in unit.get("input_files") or [])) or (str(unit.get("id")),)
        if key not in latest or int(unit.get("attempt") or 0) >= int(latest[key].get("attempt") or 0):
            latest[key] = unit
    return list(latest.values())


# -- words --------------------------------------------------------------------------------------
def _notes(workspace: Workspace, store: Store, manifest: dict[str, Any] | None, reviews: list[dict[str, Any]],
           ai_ran: bool, lang: str = "zh") -> list[str]:
    notes = []
    for tool, record in ((manifest or {}).get("tools") or {}).items():
        units = _current_units(record)
        failed = [u for u in units if (u.get("analysis_reached") is False) or u.get("status") in ("failed", "timed_out")]
        if record.get("status") in (None, "completed", "not_requested") and not failed:
            continue
        if not failed:
            notes.append(tr(lang, "{tool} 没有完整运行（状态 {status}）。", tool=tool, status=record.get("status")))
            continue
        files = sum(len(u.get("input_files") or []) for u in failed)
        classes = Counter(str(u.get("failure_class") or "") for u in failed)
        kind, _ = classes.most_common(1)[0]
        missing = Counter(name for u in failed for name in u.get("missing_includes") or [])
        detail = tr(lang, FAILURE_ZH[kind]) if kind in FAILURE_ZH else kind or tr(lang, "原因见明细")
        if missing:
            detail += tr(lang, "：") + join(lang, [name for name, _ in missing.most_common(3)])
        notes.append(tr(lang, "{tool} 有 {n} 个文件没能分析（{detail}）。", tool=tool, n=files, detail=detail))
    counts = store.counts()
    triage = store.triage_counts()
    if counts.get("findings"):
        notes.append(tr(lang, "工具原始输出 {findings} 条，合并重复后 {clusters} 条，其中 {listed} 条达到清单阈值。",
                        findings=counts["findings"], clusters=counts["clusters"], listed=triage.get("listed", 0)))
    if not ai_ran:
        notes.append(tr(lang, "AI 没有运行：以上只有静态工具的结果，“未发现风险”一栏因此为空。"))
    else:
        latest = _latest(reviews).values()
        done = sum(1 for r in latest if r.get("status") in ("done", "cached"))
        failed = sum(1 for r in latest if r.get("status") == "failed")
        # A look left over from the upload's full review (every function read) is not one a review started
        # from the page will ever plan, so it is counted apart: more GPU time on the page does not reach it.
        depth = {str(r.get("job")): str(r.get("depth") or "") for r in workspace.ledger.of("review_started")}
        unscheduled = [r for r in latest if r.get("status") == "unscheduled"]
        # A second look at the AI's own finding exists only inside the run that raised it: no plan schedules
        # it again, so it is neither "not scheduled yet" nor "left by the full review".
        second = [r for r in unscheduled if r.get("tier") == "V"]
        unscheduled = [r for r in unscheduled if r.get("tier") != "V"]
        waiting = Counter(str(r.get("reason") or "") for r in unscheduled if depth.get(str(r.get("job"))) != "full")
        full_left = Counter(str(r.get("reason") or "") for r in unscheduled if depth.get(str(r.get("job"))) == "full")
        parts = [tr(lang, "AI 完成 {n} 次审查", n=done)]
        if failed:
            parts.append(tr(lang, "{n} 次回答不合格被丢弃", n=failed))
        if waiting:
            reason, _ = waiting.most_common(1)[0]
            parts.append(tr(lang, "{n} 次没有排上（{why}）", n=sum(waiting.values()), why=_reason_text(reason, lang)))
        notes.append(tr(lang, "，").join(parts) + tr(lang, "。"))
        models = Counter(str(r.get("model")) for r in latest if r.get("status") in ("done", "cached") and r.get("model"))
        if models:
            notes.append(tr(lang, "AI 审查用的模型：{list}。", list=join(lang, [
                tr(lang, "{model} {n} 次", model=name, n=n) for name, n in models.most_common()])))
        if full_left:
            reason, _ = full_left.most_common(1)[0]
            notes.append(tr(lang, "全面审查（每个函数都读）还有 {n} 次没有做（{why}）；普通审查不包含这部分，"
                                  "要在“开始 AI 审查”里选“全面审查”深度接着做。", n=sum(full_left.values()), why=_reason_text(reason, lang)))
        if second:
            reason, _ = Counter(str(r.get("reason") or "") for r in second).most_common(1)[0]
            notes.append(tr(lang, "AI 提出的 {n} 个疑点没来得及做第二次复核（{why}），所以没有进入清单；它们来自 {models}，"
                                  "第二次复核只在提出疑点的那次审查里做，现在不能从页面补做。", n=len(second),
                            why=_reason_text(reason, lang),
                            models=join(lang, sorted({str(r.get("model") or "?") for r in second}))))
    return notes


def _reason_text(reason: str, lang: str = "zh") -> str:
    if "circuit breaker" in reason.lower() or "unreachable" in reason.lower():
        return tr(lang, "模型主机连续出错，任务中途停止")
    if "budget" in reason.lower():
        return tr(lang, "时间额度用完")
    if "window" in reason.lower():
        return tr(lang, "函数太长，超出模型窗口")
    return reason or tr(lang, "原因未记录")


def _headline(counts: dict[str, int], ai_state: str, lang: str = "zh") -> str:
    risks = counts["high"] + counts["medium"] + counts["unrated"]
    if risks:
        parts = [tr(lang, "高 {n}", n=counts["high"]) if counts["high"] else "",
                 tr(lang, "中 {n}", n=counts["medium"]) if counts["medium"] else "",
                 tr(lang, "待定级 {n}", n=counts["unrated"]) if counts["unrated"] else ""]
        text = tr(lang, "发现 {n} 处需要处理的风险（{parts}）。", n=risks, parts=join(lang, parts))
    else:
        text = tr(lang, "没有发现达到清单阈值的风险。")
    if ai_state == "none":
        return text + tr(lang, "AI 没有运行，这只是静态工具的结果。")
    text += tr(lang, "{n} 个文件完整检查后没有发现问题", n=counts["clear"])
    unfinished = counts["partial"] + counts["tools_only"] + counts["unchecked"]
    return text + (tr(lang, "，{n} 个文件没有查完或无法检查。", n=unfinished) if unfinished else tr(lang, "。"))


def load_manifest(workspace: Workspace) -> tuple[dict[str, Any] | None, list[dict[str, Any]] | None, Path | None]:
    """(manifest, source inventory, run directory) of the last tool run that finished; Nones before the first."""
    calls = [r for r in workspace.ledger.of("call_finished") if r.get("run_dir") and r.get("exit_code") != 130]
    if not calls:
        return None, None, None
    run_dir = workspace.root / calls[-1]["run_dir"]
    try:
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        inventory = json.loads((run_dir / "inputs" / "source-inventory.json").read_text(encoding="utf-8")).get("files")
    except (OSError, ValueError):
        return None, None, run_dir
    return manifest, [item for item in inventory or [] if isinstance(item, dict)], run_dir


LEVEL_ZH = {"high": "高", "medium": "中", "unrated": "待定级", "low": "低"}
STATE_ZH = {"clear": "已查", "partial": "部分检查", "tools_only": "仅工具", "unchecked": "未检查"}


def _evidence_lines(risk: dict[str, Any], lang: str, t: Any, marked: Any) -> list[str]:
    """Each model's verdict and what it rested on, one block per model, for an entry the models disagree on."""
    english = "" if lang == "en" else "en"      # the model's rationale is in English
    lines = [t("- 各模型证据（结论相反，评估员已确认成立）：" if risk.get("decided")
               else "- 各模型证据（结论相反，待评估员判断）：")]
    for view in risk.get("models") or []:
        head = [t(MODEL_VERDICT_ZH.get(view["verdict"], view["verdict"]))]
        if view.get("confidence") is not None:
            head.append(t("置信度 {n}", n=view["confidence"]))
        if view.get("line"):
            head.append(t("决定行 {n}", n=view["line"]))
        lines.append(t("  - **{model}**：{verdict}", model=view["model"] or "?", verdict=t("，").join(head)))
        if view.get("quote"):
            lines.append(t("    - 引用的代码：{text}", text="`" + view["quote"].replace("`", "'").replace("\n", " ") + "`"))
        if view.get("summary"):
            lines.append(t("    - 理由：{text}", text=marked(view["summary"], view.get("summary_lang", ""))))
        if view.get("rationale"):
            lines.append(t("    - 完整理由：{text}", text=marked(view["rationale"].replace("\n", " "), english)))
        if view.get("exploit"):
            lines.append(t("    - 可利用性：{text}", text=marked(view["exploit"].replace("\n", " "), english)))
        lines.append(t("    - 来源：{lens} 透镜 · {job} · {at}", lens=view.get("lens") or "?", job=view.get("job") or "?",
                       at=view.get("at") or "?"))
    return lines


def to_markdown(result: dict[str, Any], name: str, *, source: str = "", at: str = "", lang: str = "zh") -> str:
    """The conclusion as a document to hand on: the same three sections, nothing the page does not say."""
    def t(key: str, /, **values: Any) -> str:
        return tr(lang, key, **values)

    def marked(text: str, text_lang: str) -> str:
        return f"{text} {t('（中文原文）' if text_lang == 'zh' else '（英文原文）')}" if text_lang else text

    lines = [t("# 代码审查结论：{name}", name=name), ""]
    if source or at:
        lines += [" · ".join(part for part in (t("源码 `{source}`", source=source) if source else "", at) if part), ""]
    lines += [result.get("headline", ""), ""]
    if result.get("ai") == "none":
        lines += [t("> AI 没有运行，以下只有静态工具的结果。"), ""]
    elif result.get("ai") == "partial":
        lines += [t("> AI 审查没有全部完成，“未发现风险”一节因此不完整。"), ""]
    lines += [t("## 有风险"), ""]
    if not result["risks"]:
        lines += [t("没有达到清单阈值的风险。"), ""]
    for index, risk in enumerate(result["risks"], 1):
        where = f"`{risk['path']}:{risk['line']}`" + (f" · `{risk['function']}()`" if risk["function"] else "")
        lines += [t("### {i}. [{level}] {title}（{pv}）", i=index, level=t(LEVEL_ZH.get(risk["level"], risk["level"])),
                    title=risk["title"], pv=risk["pv_id"]), "",
                  t("- 位置：{where}", where=where)]
        if risk["reason"]:
            lines.append(t("- 原因（AI）：{text}" if risk["reason_from"] == "ai" else "- 原因（工具）：{text}",
                           text=marked(risk["reason"], risk.get("reason_lang", ""))))
        if risk.get("unbuilt"):
            lines.append(t("- 构建（程序）：{text}", text=risk["unbuilt"]))
        if risk["sfr"]:
            lines.append(t("- SESIP：{names}", names=join(lang, risk["sfr"])))
        if risk.get("opposed"):
            lines += _evidence_lines(risk, lang, t, marked)
        elif risk["disputed"]:
            lines.append(t("- AI 意见（认为不成立，待人确认）：{text}",
                           text=marked(risk["ai_opinion"], risk.get("ai_opinion_lang", ""))))
        if risk["fix"]:
            lines.append(t("- 建议（AI）：{text}" if risk["fix_from"] == "ai" else "- 建议（通用）：{text}",
                           text=marked(risk["fix"], risk.get("fix_lang", ""))))
        if len(risk.get("models") or []) > 1 and not risk.get("opposed"):
            lines.append(t("- 各模型结论：{views}", views=_model_views({"models": risk["models"]}, lang)))
        lines += [t("- 依据：{text}", text=risk["basis"]), ""]
    if result["dismissed"]:
        lines += [t("另有 {n} 条工具告警被判为不成立，没有列在上面：", n=len(result["dismissed"])), ""]
        lines += [f"- `{d['path']}:{d['line']}` " + t(("{title}（AI 两次复核判定，{pv}）" if d.get("rechecked") == "agreed"
                                                       else "{title}（AI 判定，{pv}）") if d["dismissed_by"] == "ai"
                                                      else "{title}（人工判定，{pv}）", title=d["title"], pv=d["pv_id"])
                  for d in result["dismissed"]]
        lines.append("")
    lines += [t("## 未发现风险"), "",
              t("只有工具分析过、AI 把每个函数都看过、并且没有任何未决问题的文件，才算“已查”。"),
              t("“已查”表示工具和 AI 都看过、没有发现问题，不等于证明没有缺陷：实测中 AI 通读会漏掉一部分缺陷。"), "",
              t("| 状态 | 文件 | 说明 |"), "|---|---|---|"]
    for part in result["parts"]:
        if part["state"] == "risk":
            continue
        note = (t("{tools} + AI，{n} 个函数全部看过", tools=" + ".join(part["tools"]), n=part["functions"])
                if part["state"] == "clear"
                else t("；").join(x for x in (t("AI 看过 {looked}/{n} 个函数", looked=part["looked"], n=part["functions"])
                                              if part["functions"] else "", part["why"]) if x))
        lines.append(f"| {t(STATE_ZH[part['state']])} | `{part['path']}` | {note} |")
    for other in result["other_files"]:
        binary = other["kind"] == "binary"
        lines.append(f"| {t('未检查' if binary else '未分析')} | "
                     f"{t('{n} 个二进制文件' if binary else '{n} 个其他文件', n=other['count'])} | {other['why']} |")
    lines += ["", t("## 可以优化"), ""]
    if not result["improve"]:
        lines.append(t("没有低于阈值的提示。"))
    for group in result["improve"]:
        where = (t("分布在 {n} 个文件，最多的是 `{top}`", n=group["files"], top=group["top_file"]) if group["files"] > 1
                 else t("在 `{top}`", top=group["top_file"]))
        lines.append(t("- {n} 处{title}：{where}", n=group["count"], title=group["title"], where=where)
                     + (t("。{fix}", fix=group["fix"]) if group["fix"] else ""))
    lines += ["", t("## 分析情况"), ""] + [f"- {note}" for note in result["notes"]]
    return "\n".join(lines) + "\n"
