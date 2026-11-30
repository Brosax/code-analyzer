"""The conclusion: where the risk is, where none was found, and what could be tidier.

A pure reading of what the evaluation already recorded -- the list (index), the
AI review's ledger records, the last tool run's manifest and the function
index.  Nothing here asks a model or runs a tool, and nothing is hidden: every
list entry lands in exactly one of

    risks       listed entries at or above the profile's list threshold -- including a top-level
                entry that only the AI ruled out, which stays here marked "disputed"
    dismissed   listed entries an analyst ruled out, or the AI did when below the top level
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

import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from ..evidence.store import Store
from ..evidence.workspace import Workspace
from .profile import Profile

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
# Kinds of finding that are about tidiness even when they are true.  A confirmed defect of any other kind
# is a risk whatever level a tool or the model put on it.
QUALITY_FAMILIES = frozenset({"dead-code", "unreachable-branch", "CWE-398", "CWE-561", "CWE-563", "CWE-570",
                              "CWE-571", "unknown", ""})
VERDICT_ZH = {"CONFIRMED": "AI 复核确认", "LIKELY": "AI 复核认为很可能成立", "UNCERTAIN": "AI 无法判断",
              "FALSE_POSITIVE": "AI 复核认为不成立", "": "AI 没有复核"}
BINARY_SUFFIXES = {".o", ".a", ".so", ".lib", ".dll", ".bin", ".hex", ".elf", ".axf", ".out", ".srec", ".s19",
                   ".obj", ".ko", ".img"}
FAILURE_ZH = {"include": "缺头文件", "preprocessor": "预处理失败", "parse": "语法解析失败", "timeout": "超时"}
_VERDICT_ORDER = {"CONFIRMED": 0, "LIKELY": 1, "": 2, "UNCERTAIN": 3, "FALSE_POSITIVE": 4}
_BUCKET_ORDER = {"high": 0, "medium": 1, "unrated": 2}
MAX_WALK = 50_000


def build(workspace: Workspace, store: Store, profile: Profile, *, functions: dict[str, list[str]] | None = None,
          manifest: dict[str, Any] | None = None, inventory: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """``functions``: path -> the names of the functions in it (None: no function index yet)."""
    buckets = _level_buckets(profile)
    ranks = {str(item["id"]): int(item.get("rank", 0)) for item in profile.data.get("level", [])}
    sfr_titles = {s["id"]: _sfr_name(s) for s in profile.data.get("sfr", [])}
    reviews = workspace.ledger.of("ai_review")
    ai_ran = any(r.get("status") in ("done", "cached") for r in reviews)

    risks: list[dict[str, Any]] = []
    dismissed: list[dict[str, Any]] = []
    low: list[tuple[str, str]] = []                     # (family, path) of listed entries below the threshold
    open_on: Counter[str] = Counter()                   # path -> open risks
    ai_ruled_out: Counter[str] = Counter()
    uncertain_on: Counter[str] = Counter()
    for row in store.all_pvs():
        ai = row.get("ai") or {}
        verdict = str(ai.get("verdict") or "")
        members = store.cluster_members(str(row.get("cluster_id") or ""))
        confirmed = verdict in ("CONFIRMED", "LIKELY") or row.get("origin") == "ai"
        level = _effective_level(row, ai, members[0] if members else {}, ranks, confirmed)
        bucket = buckets.get(level, "unrated")
        if bucket == "low" and confirmed and str(row.get("family") or "") not in QUALITY_FAMILIES:
            # A confirmed overflow is a risk even when the tool that reported it proposed "information" and
            # the model, asked for a level, said "style" (both seen on Juliet): a person grades it.
            bucket = "unrated"
        if row.get("status") in ("false_positive", "not_exploitable"):
            dismissed.append(_item(row, members, sfr_titles, bucket, by="analyst"))
        elif verdict == "FALSE_POSITIVE" and bucket == "high":
            # Seen on the de-labelled Juliet run: a NULL dereference cppcheck reported at level error, the
            # model answered FALSE_POSITIVE with a rationale that says the defect is proven.  A top-level
            # tool finding does not leave the list on the model's word; a person settles it.
            item = _item(row, members, sfr_titles, bucket)
            item.update(disputed=True, reason=str((members[0] if members else {}).get("message") or "")[:900],
                        reason_from="tool", fix=FAMILY_ZH.get(str(row.get("family") or ""), ("", ""))[1],
                        fix_from="generic", ai_opinion=str(ai.get("summary_zh") or ai.get("rationale") or "")[:400],
                        basis=f"{'、'.join(item['tools']) or '工具'} 报出；AI 复核认为不成立，等级为高，保留待人确认")
            risks.append(item)
            open_on[str(row["path"])] += 1
        elif verdict == "FALSE_POSITIVE":
            dismissed.append(_item(row, members, sfr_titles, bucket, by="ai"))
            if bucket != "low":
                # A hint below the list threshold never blocks "clear" when nobody read it, so it must
                # not block it because the AI read it and said no.
                ai_ruled_out[str(row["path"])] += 1
        elif bucket == "low":
            low.append((str(row.get("family") or ""), str(row["path"])))
        else:
            risks.append(_item(row, members, sfr_titles, bucket))
            open_on[str(row["path"])] += 1
            if verdict == "UNCERTAIN":
                uncertain_on[str(row["path"])] += 1
    risks.sort(key=lambda r: (_BUCKET_ORDER[r["level"]], _VERDICT_ORDER.get(r["verdict"], 2), -r["priority"],
                              r["path"], r["line"]))

    improve = _improve(store, low)
    parts, other = _parts(workspace, reviews, functions, manifest, inventory, open_on, ai_ruled_out, ai_ran)
    states = Counter(part["state"] for part in parts)
    notes = _notes(workspace, store, manifest, reviews, ai_ran)
    counts = {"disputed": sum(1 for r in risks if r["disputed"]),
              "high": sum(1 for r in risks if r["level"] == "high"),
              "medium": sum(1 for r in risks if r["level"] == "medium"),
              "unrated": sum(1 for r in risks if r["level"] == "unrated"),
              "dismissed_by_ai": sum(1 for d in dismissed if d["dismissed_by"] == "ai"),
              "dismissed_by_analyst": sum(1 for d in dismissed if d["dismissed_by"] == "analyst"),
              "clear": states["clear"], "partial": states["partial"], "tools_only": states["tools_only"],
              "unchecked": states["unchecked"] + sum(o["count"] for o in other if o["kind"] == "binary"),
              "files_with_risk": states["risk"], "improve_kinds": len(improve),
              "improve_items": sum(group["count"] for group in improve)}
    ai_state = "none" if not ai_ran else "partial" if any(
        r.get("status") in ("unscheduled", "failed") for r in _latest(reviews).values()) else "complete"
    return {"ready": manifest is not None, "ai": ai_state, "counts": counts, "headline": _headline(counts, ai_state),
            "risks": risks, "dismissed": dismissed, "parts": parts, "other_files": other, "improve": improve,
            "notes": notes}


# -- entries ------------------------------------------------------------------------------------
def _level_buckets(profile: Profile) -> dict[str, str]:
    levels = sorted(profile.data.get("level", []), key=lambda item: -int(item.get("rank", 0)))
    minimum = str((profile.data.get("advanced") or {}).get("pv_min_level") or "")
    floor = next((int(item.get("rank", 0)) for item in levels if item["id"] == minimum), None)
    out = {}
    for index, item in enumerate(levels):
        rank = int(item.get("rank", 0))
        out[item["id"]] = "low" if floor is not None and rank < floor else "high" if index == 0 else "medium"
    return out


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


def _sfr_name(sfr: dict[str, Any]) -> str:
    catalogue = str(sfr.get("catalogue") or "")
    return SFR_ZH.get(catalogue) or str(sfr.get("title") or catalogue or sfr["id"])


def _item(row: dict[str, Any], members: list[dict[str, Any]], sfr_titles: dict[str, str], bucket: str, *,
          by: str = "") -> dict[str, Any]:
    first = members[0] if members else {}
    ai = row.get("ai") or {}
    verdict = str(ai.get("verdict") or "")
    family = str(row.get("family") or "")
    title, fix = FAMILY_ZH.get(family, ("", ""))
    from_ai = row.get("origin") == "ai"
    tools = [t for t in row.get("tools") or [] if t != "ai"]
    if from_ai:
        basis = "AI 发现，第二次独立复核" + ("确认" if str(first.get("verdict")) == "CONFIRMED" else "认为很可能成立")
    else:
        basis = f"{'、'.join(tools) or '工具'} 报出，{VERDICT_ZH.get(verdict, verdict)}"
    return {
        "pv_id": row["pv_id"], "level": bucket,
        "title": title or str(first.get("message") or family or "工具告警")[:160],
        "path": str(row["path"]), "line": int(row["line_start"]), "line_end": int(row["line_end"]),
        "function": str(row.get("function") or ""),
        "reason": str(ai.get("summary_zh") or first.get("summary_zh") or ai.get("rationale")
                      or first.get("rationale") or first.get("message") or "")[:900],
        "reason_from": "ai" if (ai.get("summary_zh") or ai.get("rationale") or from_ai) else "tool",
        "fix": str(ai.get("fix_zh") or first.get("fix_zh") or fix),
        "fix_from": "ai" if (ai.get("fix_zh") or first.get("fix_zh")) else "generic" if fix else "",
        "sfr": [sfr_titles.get(link["id"], link["id"]) for link in row.get("sfr") or []],
        "basis": basis, "verdict": verdict, "origin": "ai" if from_ai else "tool", "tools": tools,
        "priority": int(row.get("priority") or 0), "dismissed_by": by, "disputed": False, "ai_opinion": "",
    }


def _improve(store: Store, low: list[tuple[str, str]]) -> list[dict[str, Any]]:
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
        out.append({"family": family, "title": title or f"其他工具提示（{family or '未分类'}）", "fix": fix,
                    "count": count, "files": len(paths), "top_file": top, "top_file_count": top_count})
    return sorted(out, key=lambda group: (-group["count"], group["family"]))


# -- files --------------------------------------------------------------------------------------
def _latest(reviews: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The record that stands for each (unit, lens) look: a real answer beats an earlier 'unscheduled'."""
    latest: dict[str, dict[str, Any]] = {}
    for record in reviews:
        key = str(record.get("review_key") or record.get("seq"))
        if record.get("status") in ("done", "cached", "failed") or key not in latest:
            latest[key] = record
    return latest


def _parts(workspace: Workspace, reviews: list[dict[str, Any]], functions: dict[str, list[str]] | None,
           manifest: dict[str, Any] | None, inventory: list[dict[str, Any]] | None, open_on: Counter[str],
           ai_ruled_out: Counter[str], ai_ran: bool) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    reached: dict[str, set[str]] = defaultdict(set)     # path -> tools that really analysed it
    for tool, record in ((manifest or {}).get("tools") or {}).items():
        for unit in record.get("units") or []:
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
            why.append("工具和 AI 都没有分析到这个文件")
        elif not ai_ran or not names or not done:
            state = "tools_only"
            why.append("AI 没有运行" if not ai_ran else "文件里没有函数" if not names else "AI 没有看这个文件")
        else:
            missing = len(names) - len(done)
            if missing:
                why.append(f"{missing} 个函数 AI 没看完")
            if any(n in unfinished[path] for n in names):
                why.append("部分审查没有完成")
            if ungrounded[path] > 0:
                why.append(f"AI 有 {ungrounded[path]} 个说法没通过原文核对")
            if unconfirmed[path]:
                why.append(f"AI 提出的 {unconfirmed[path]} 个疑点复核后未确认")
            if ai_ruled_out[path]:
                why.append(f"{ai_ruled_out[path]} 条达到清单阈值的工具告警只由 AI 判为不成立")
            if not tools:
                why.append("静态工具没能分析这个文件")
            state = "partial" if why else "clear"
        parts.append({"path": path, "state": state, "functions": len(names), "looked": len(done), "tools": tools,
                      "open": open_on[path], "why": "；".join(why)})
    order = {"unchecked": 0, "partial": 1, "tools_only": 2, "clear": 3, "risk": 4}
    parts.sort(key=lambda part: (order[part["state"]], part["path"]))
    return parts, _other_files(workspace.source, known)


def _other_files(source: Path, known: set[str]) -> list[dict[str, Any]]:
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
                    "why": "只有二进制，没有源码，无法检查"})
    if rest:
        out.append({"kind": "other", "count": rest, "examples": [],
                    "why": "不是 C/C++ 源码（文档、脚本、配置等），没有分析"})
    return out


# -- words --------------------------------------------------------------------------------------
def _notes(workspace: Workspace, store: Store, manifest: dict[str, Any] | None, reviews: list[dict[str, Any]],
           ai_ran: bool) -> list[str]:
    notes = []
    for tool, record in ((manifest or {}).get("tools") or {}).items():
        units = record.get("units") or []
        failed = [u for u in units if (u.get("analysis_reached") is False) or u.get("status") in ("failed", "timed_out")]
        if record.get("status") in (None, "completed", "not_requested") and not failed:
            continue
        if not failed:
            notes.append(f"{tool} 没有完整运行（状态 {record.get('status')}）。")
            continue
        files = sum(len(u.get("input_files") or []) for u in failed)
        classes = Counter(str(u.get("failure_class") or "") for u in failed)
        kind, _ = classes.most_common(1)[0]
        missing = Counter(name for u in failed for name in u.get("missing_includes") or [])
        detail = FAILURE_ZH.get(kind, kind or "原因见明细")
        if missing:
            detail += "：" + "、".join(name for name, _ in missing.most_common(3))
        notes.append(f"{tool} 有 {files} 个文件没能分析（{detail}）。")
    counts = store.counts()
    triage = store.triage_counts()
    if counts.get("findings"):
        notes.append(f"工具原始输出 {counts['findings']} 条，合并重复后 {counts['clusters']} 条，"
                     f"其中 {triage.get('listed', 0)} 条达到清单阈值。")
    if not ai_ran:
        notes.append("AI 没有运行：以上只有静态工具的结果，“未发现风险”一栏因此为空。")
    else:
        latest = _latest(reviews).values()
        done = sum(1 for r in latest if r.get("status") in ("done", "cached"))
        failed = sum(1 for r in latest if r.get("status") == "failed")
        waiting = Counter(str(r.get("reason") or "") for r in latest if r.get("status") == "unscheduled")
        text = f"AI 完成 {done} 次审查"
        if failed:
            text += f"，{failed} 次回答不合格被丢弃"
        if waiting:
            reason, _ = waiting.most_common(1)[0]
            text += f"，{sum(waiting.values())} 次没有排上（{_reason_zh(reason)}）"
        notes.append(text + "。")
    return notes


def _reason_zh(reason: str) -> str:
    if "budget" in reason.lower():
        return "时间额度用完"
    if "window" in reason.lower():
        return "函数太长，超出模型窗口"
    return reason or "原因未记录"


def _headline(counts: dict[str, int], ai_state: str) -> str:
    risks = counts["high"] + counts["medium"] + counts["unrated"]
    if risks:
        parts = [f"高 {counts['high']}" if counts["high"] else "", f"中 {counts['medium']}" if counts["medium"] else "",
                 f"待定级 {counts['unrated']}" if counts["unrated"] else ""]
        text = f"发现 {risks} 处需要处理的风险（{'、'.join(p for p in parts if p)}）。"
    else:
        text = "没有发现达到清单阈值的风险。"
    if ai_state == "none":
        return text + "AI 没有运行，这只是静态工具的结果。"
    text += f"{counts['clear']} 个文件完整检查后没有发现问题"
    unfinished = counts["partial"] + counts["tools_only"] + counts["unchecked"]
    return text + (f"，{unfinished} 个文件没有查完或无法检查。" if unfinished else "。")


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


def to_markdown(result: dict[str, Any], name: str, *, source: str = "", at: str = "") -> str:
    """The conclusion as a document to hand on: the same three sections, nothing the page does not say."""
    lines = [f"# 代码审查结论：{name}", ""]
    if source or at:
        lines += [" · ".join(part for part in (f"源码 `{source}`" if source else "", at) if part), ""]
    lines += [result.get("headline", ""), ""]
    if result.get("ai") == "none":
        lines += ["> AI 没有运行，以下只有静态工具的结果。", ""]
    elif result.get("ai") == "partial":
        lines += ["> AI 审查没有全部完成，“未发现风险”一节因此不完整。", ""]
    lines += ["## 有风险", ""]
    if not result["risks"]:
        lines += ["没有达到清单阈值的风险。", ""]
    for index, risk in enumerate(result["risks"], 1):
        where = f"`{risk['path']}:{risk['line']}`" + (f" · `{risk['function']}()`" if risk["function"] else "")
        lines += [f"### {index}. [{LEVEL_ZH.get(risk['level'], risk['level'])}] {risk['title']}（{risk['pv_id']}）", "",
                  f"- 位置：{where}",
                  f"- 原因（{'AI' if risk['reason_from'] == 'ai' else '工具'}）：{risk['reason']}"]
        if risk["sfr"]:
            lines.append(f"- SESIP：{'、'.join(risk['sfr'])}")
        if risk["disputed"]:
            lines.append(f"- AI 意见（认为不成立，待人确认）：{risk['ai_opinion']}")
        if risk["fix"]:
            lines.append(f"- 建议{'（AI）' if risk['fix_from'] == 'ai' else '（通用）'}：{risk['fix']}")
        lines += [f"- 依据：{risk['basis']}", ""]
    if result["dismissed"]:
        lines += [f"另有 {len(result['dismissed'])} 条工具告警被判为不成立，没有列在上面：", ""]
        lines += [f"- `{d['path']}:{d['line']}` {d['title']}（{'AI' if d['dismissed_by'] == 'ai' else '人工'}判定，{d['pv_id']}）"
                  for d in result["dismissed"]]
        lines.append("")
    lines += ["## 未发现风险", "",
              "只有工具分析过、AI 把每个函数都看过、并且没有任何未决问题的文件，才算“已查”。",
              "“已查”表示工具和 AI 都看过、没有发现问题，不等于证明没有缺陷：实测中 AI 通读会漏掉一部分缺陷。", "",
              "| 状态 | 文件 | 说明 |", "|---|---|---|"]
    for part in result["parts"]:
        if part["state"] == "risk":
            continue
        note = (f"{' + '.join(part['tools'])} + AI，{part['functions']} 个函数全部看过" if part["state"] == "clear"
                else "；".join(x for x in (f"AI 看过 {part['looked']}/{part['functions']} 个函数" if part["functions"] else "",
                                          part["why"]) if x))
        lines.append(f"| {STATE_ZH[part['state']]} | `{part['path']}` | {note} |")
    for other in result["other_files"]:
        kind = "二进制文件" if other["kind"] == "binary" else "其他文件"
        lines.append(f"| {'未检查' if other['kind'] == 'binary' else '未分析'} | {other['count']} 个{kind} | {other['why']} |")
    lines += ["", "## 可以优化", ""]
    if not result["improve"]:
        lines.append("没有低于阈值的提示。")
    for group in result["improve"]:
        where = (f"分布在 {group['files']} 个文件，最多的是 `{group['top_file']}`" if group["files"] > 1
                 else f"在 `{group['top_file']}`")
        lines.append(f"- {group['count']} 处{group['title']}：{where}" + (f"。{group['fix']}" if group["fix"] else ""))
    lines += ["", "## 分析情况", ""] + [f"- {note}" for note in result["notes"]]
    return "\n".join(lines) + "\n"

