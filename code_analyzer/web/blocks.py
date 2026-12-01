"""The timeline: every ledger record, as one block the page can draw.

Pure and UI-free, so it is tested with pytest rather than in a browser, and the
page needs no logic of its own to explain what happened: it renders
``{id, kind, title, detail, at, refs}`` by kind and nothing else.  The
previous front ends kept two copies of this translation (Python and a JS
rewrite in serve.py); there is one now.
"""
from __future__ import annotations

from typing import Any

from ..i18n import join, tr

STATUS_LABELS = {"open": "未处置", "confirmed": "确认", "false_positive": "误报", "not_exploitable": "不可利用",
                 "needs_test": "需测试"}


def block(record: dict[str, Any], lang: str = "zh") -> dict[str, Any] | None:
    def t(key: str, /, **values: Any) -> str:
        return tr(lang, key, **values)

    kind = record["kind"]
    base = {"id": str(record["seq"]), "at": record.get("at", ""), "refs": {}}
    if kind == "evaluation_created":
        confidentiality = t("客户·仅本地 GPU" if record.get("confidentiality") == "client" else "公开代码")
        return {**base, "kind": "event", "title": t("评估已创建"), "detail": f"{record.get('source')} · {confidentiality}"}
    if kind == "source_uploaded":
        skipped = record.get("skipped") or {}
        names = {"symlink": "符号链接", "hardlink": "硬链接", "special": "特殊文件"}
        dropped = t("，跳过 {what}", what=join(lang, [f"{t(names[k]) if k in names else k} {v}"
                                                   for k, v in skipped.items()])) if skipped else ""
        return {**base, "kind": "event", "title": t("源码已上传：{name}", name=record.get("archive")),
                "detail": t("{n} 个文件 · {size} · 压缩包 sha256 {sha}{dropped}", n=record.get("files"),
                            size=_size(record.get("bytes")), sha=str(record.get("sha256", ""))[:12], dropped=dropped)}
    if kind == "profile_selected":
        status = {"builtin": "内置", "draft": "草稿", "confirmed": "已确认"}.get(record.get("status", ""), "")
        by = t("，确认人 {by}", by=record["by"]) if record.get("by") else ""
        return {**base, "kind": "profile", "title": t("档案：{name}（{status}）", name=record.get("name"),
                                                      status=t(status) if status else ""),
                "detail": f"sha256 {str(record.get('sha256', ''))[:12]}{by}"}
    if kind == "buildctx_version":
        return {**base, "kind": "event", "title": t("构建上下文 v{version}", version=record.get("version")),
                "detail": f"sha256 {str(record.get('sha256', ''))[:12]}"}
    if kind == "call_started":
        return {**base, "kind": "job", "title": t("开始跑工具 {call}", call=record.get("call_id")),
                "detail": join(lang, list(record.get("tools") or [])), "refs": {"call": record.get("call_id")}}
    if kind == "call_finished":
        reconciled = t("（进程中断，重开时对账）") if record.get("reconciled") else ""
        # In plain words first: "partial" and a non-zero exit code read as "it all failed", which they are not.
        outcome = {"complete": "全部完成", "partial": "完成，有些文件个别工具没能分析（见结论页底部）",
                   "failed": "失败", "interrupted": "被中断"}.get(str(record.get("status")))
        return {**base, "kind": "job", "title": t("工具结束 {call}：{outcome}", call=record.get("call_id"),
                                                  outcome=t(outcome) if outcome else str(record.get("status"))),
                "detail": t("状态 {status} · 退出码 {code}", status=record.get("status"), code=record.get("exit_code"))
                + reconciled, "refs": {"call": record.get("call_id")}}
    if kind == "patch_auto_applied":
        return {**base, "kind": "event", "title": t("已自动给 {tool} 补上构建上下文", tool=record.get("tool")),
                "detail": join(lang, list(record.get("items") or [])) + t("（只用了源码树自己能证明的项）")}
    if kind == "quick_review_skipped":
        return {**base, "kind": "event", "title": t("AI 没有运行，结论只有工具结果"), "detail": str(record.get("reason") or "")}
    if kind == "index_built":
        return {**base, "kind": "summary", "title": t("清单已更新"),
                "detail": t("主分区 {main} · 待核实 {unmapped} · 低于阈值 {below}；保持编号 {kept}，新增 {new}，退役 {retired}",
                            main=record.get("partition_main", 0), unmapped=record.get("partition_unmapped", 0),
                            below=record.get("partition_below", 0), kept=record.get("kept", 0),
                            new=record.get("new", 0), retired=record.get("retired", 0))}
    if kind == "pv_status":
        note = t("：") + str(record["note"]) if record.get("note") else ""
        status = STATUS_LABELS.get(str(record.get("status")), "")
        return {**base, "kind": "status", "title": t("{pv} 标为{status}", pv=record.get("pv_id"),
                                                     status=t(status) if status else ""),
                "detail": f"{record.get('by')}{note}", "refs": {"pv": record.get("pv_id")}}
    if kind == "level_accepted":
        return {**base, "kind": "status", "title": t("{pv} 采纳等级 {level}", pv=record.get("pv_id"), level=record.get("level")),
                "detail": t("{by}（来自 proposed 规则）", by=record.get("by")), "refs": {"pv": record.get("pv_id")}}
    if kind == "export_written":
        files = join(lang, [f["name"] for f in record.get("files", [])])
        return {**base, "kind": "export", "title": t("导出 {id}（{variant}）", id=record.get("export_id"),
                                                     variant=record.get("variant")),
                "detail": t("{files} · 泄露复验 {check}", files=files, check=record.get("leak_check")),
                "refs": {"export": record.get("export_id")}}
    if kind == "gate_triggered":
        return {**base, "kind": "event", "title": t("质量门禁触发"), "detail": t("策略 {policy}", policy=record.get("policy"))}
    if kind == "profile_extracted":
        problems = record.get("problems", [])[:2]
        return {**base, "kind": "profile", "title": t("档案草稿 {version} 已从文档抽取", version=record.get("version")),
                "detail": t("SFR {sfr} · 等级 {levels} · 分类 {categories} · TOE 模块 {modules}；{n} 项引文未核实",
                            sfr=record.get("sfr", 0), levels=record.get("levels", 0),
                            categories=record.get("categories", 0), modules=record.get("toe_modules", 0),
                            n=len(record.get("unverified", [])))
                + "".join(t("；") + str(problem) for problem in problems)}
    if kind == "user_said":
        return {**base, "kind": "user", "title": t("评估员"), "detail": record.get("text", "")}
    if kind == "user_queued":
        return {**base, "kind": "queued", "title": t("排队中（本回合结束后发送）"), "detail": record.get("text", "")}
    if kind == "event_said":
        job = record.get("job_event")
        if isinstance(job, dict):  # written as data, so it reads in the page's language
            outcome = {"finished": "结束", "failed": "失败", "stopped": "已停止"}.get(str(job.get("status")))
            text = t("任务 {id}（{kind}）{outcome}，退出码 {code}", id=job.get("id"), kind=job.get("kind"),
                     outcome=t(outcome) if outcome else str(job.get("status")), code=job.get("exit_code"))
            return {**base, "kind": "event", "title": t("事件"),
                    "detail": text + (t("：") + str(job["error"]) if job.get("error") else "")}
        return {**base, "kind": "event", "title": t("事件"), "detail": record.get("text", "")}
    if kind == "agent_said":
        calls = join(lang, [f"{c['name']}" for c in record.get("calls", [])])
        usage = record.get("usage") or {}
        timing = record.get("first_token_seconds")
        meta = t("第 {n} 步", n=record.get("step")) \
            + (t(" · 首字 {s}s", s=f"{timing:.1f}") if isinstance(timing, (int, float)) else "") \
            + (t(" · 输入 {n} token", n=usage["prompt_tokens"]) if usage.get("prompt_tokens") else "")
        return {**base, "kind": "agent", "title": "agent", "detail": record.get("say", ""),
                "refs": {"calls": calls, "meta": meta}}
    if kind == "tool_result":
        if record.get("approval_id") and not record.get("approved"):
            return None  # the approval card itself is the block
        title = f"{record.get('name')} → {record.get('handle')}" + (t("（出错）") if record.get("error") else "")
        return {**base, "kind": "tool", "title": title, "detail": record.get("content", ""),
                "refs": {"card": record.get("card"), "handle": record.get("handle")}}
    if kind == "approval_shown":
        return {**base, "kind": "approval", "title": t("批准卡 {id}：{summary}", id=record["approval_id"],
                                                       summary=record.get("summary", "")),
                "detail": t("将写入：{what} · 参数 sha256 {sha}", what=join(lang, list(record.get("writes") or [])),
                            sha=str(record.get("args_sha256", ""))[:12]),
                "refs": {"approval": record["approval_id"], "sha": record.get("args_sha256"),
                         "tool": record.get("tool"), "arguments": record.get("arguments"),
                         "expires_at": record.get("expires_at")}}
    if kind in ("approval_granted", "approval_rejected", "approval_expired"):
        verb = {"approval_granted": "已批准", "approval_rejected": "已拒绝", "approval_expired": "已失效"}[kind]
        return {**base, "kind": "status", "title": f"{record['approval_id']} {t(verb)}",
                "detail": record.get("by") or record.get("reason", ""), "refs": {"approval": record["approval_id"]}}
    if kind == "turn_cancelled":
        return {**base, "kind": "status", "title": t("本回合已中断"), "detail": record.get("reason", "")}
    if kind == "agent_error":
        return {**base, "kind": "error", "title": t("agent 出错"), "detail": f"{record.get('code')}: {record.get('message')}"}
    if kind == "turn_finished" and record.get("ended_by") == "limit":
        return {**base, "kind": "status", "title": t("agent 在 3 步内没能给出结论"), "detail": t("可以换个问法，或直接用按钮")}
    if kind == "patch_proposed":
        probe = record.get("probe") or {}
        detail = t("{n} 项（{pre} 项预选）", n=record.get("items"), pre=record.get("preselected"))
        if probe:
            detail += t("；试跑 {reached}/{sampled} 个失败单元恢复预处理", reached=probe.get("reached_after"),
                        sampled=probe.get("sampled"))
        return {**base, "kind": "event", "title": t("构建上下文补丁 {id}（{tool}）", id=record.get("patch_id"),
                                                    tool=record.get("tool")), "detail": detail}
    if kind == "patch_applied":
        return {**base, "kind": "summary", "title": t("补丁 {id} 已应用，构建上下文 v{version}", id=record.get("patch_id"),
                                                      version=record.get("buildctx_version")),
                "detail": t("{tool}：失败单元 {fb} → {fa}，进入分析 {rb} → {ra}", tool=record.get("tool"),
                            fb=record.get("failed_before"), fa=record.get("failed_after"),
                            rb=record.get("reached_before"), ra=record.get("reached_after"))}
    if kind == "model_pinned":
        return {**base, "kind": "event", "title": t("模型主机已钉住：{host}:{port}", host=record.get("host"),
                                                    port=record.get("port")),
                "detail": f"{record.get('model')} · {', '.join(record.get('addresses') or [])} · {record.get('by')}"}
    if kind == "public_model_allowed":
        return {**base, "kind": "event", "title": t("允许批量任务使用公开模型" if record.get("allow") else "已关闭公开模型"),
                "detail": t("{by}：只用于公开代码的 AI 审查；对话始终走本地 GPU", by=record.get("by"))}
    if kind == "review_started":
        counts = record.get("counts") or {}
        return {**base, "kind": "job", "title": t("AI 审查 {job} 开始", job=record.get("job")),
                "detail": t("核实 {t1} 条清单条目、查看 {t2} 个无告警单元；GPU 额度 {minutes} 分钟",
                            t1=counts.get("T1", 0), t2=counts.get("T2", 0),
                            minutes=round(float(record.get("budget_seconds") or 0) / 60))
                + (t("；模型 {model}", model=record["model"]) if record.get("model") else ""),
                "refs": {"job": record.get("job")}}
    if kind == "review_finished":
        reasons = t("；").join(f"{k} {v}" for k, v in (record.get("unscheduled_reasons") or {}).items())
        return {**base, "kind": "summary", "title": t("AI 审查 {job} 结束", job=record.get("job")),
                "detail": t("计划 {planned} = 已审 {started} + 未排上 {unscheduled}{reasons}；GPU {gpu} 秒；"
                            "新进入清单的 AI 发现 {promoted} 条", planned=record.get("planned"),
                            started=record.get("started"), unscheduled=record.get("unscheduled"),
                            reasons=t("（{text}）", text=reasons) if reasons else "",
                            gpu=record.get("gpu_seconds"), promoted=record.get("promoted", 0)),
                "refs": {"job": record.get("job")}}
    if kind == "ai_promoted":
        return {**base, "kind": "event", "title": t("AI 发现 {af} 经复核（{verdict}）进入未分级分区", af=record.get("af"),
                                                    verdict=record.get("verdict")),
                "detail": f"{record.get('path')}:{record.get('line')} {record.get('message')}"}
    if kind == "document_added":
        return {**base, "kind": "event", "title": t("文档已上传：{name}", name=record.get("name")),
                "detail": f"sha256 {str(record.get('sha256', ''))[:12]}"}
    if kind == "ai_translation":
        return {**base, "kind": "event", "title": t("AI 说明已翻译（{lang}）", lang=record.get("lang")),
                "detail": t("{n} 句", n=len(record.get("items") or []))}
    return None


def blocks(records: list[dict[str, Any]], after: int = 0, lang: str = "zh") -> list[dict[str, Any]]:
    out = []
    for record in records:
        if int(record.get("seq", 0)) > after:
            item = block(record, lang)
            if item is not None:
                out.append(item)
    return out


def _size(value: object) -> str:
    size = float(value) if isinstance(value, (int, float)) else 0.0
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return ""
