"""JSON exports and a human-reviewable Markdown report."""

from __future__ import annotations

import json
from pathlib import Path

from .merge import endpoints_for_export
from .util import now_iso, redact_data, redact_text

LIMITATIONS = [
    "结果是本次身份、本次会话与本次预算内的可追溯证据，不代表目标系统的完整接口全集。",
    "静态候选只表示代码中存在请求调用；只有实际请求与响应分别记录后才算动态观测，业务效果不被自动确认。",
    "页面状态指纹是启发式摘要，可能把不同业务状态合并，也可能对微小 DOM 变化过度拆分；原始快照保留用于人工核查。",
    "一次动作时间窗内的请求只是时间关联，后台轮询同样可能落入窗口，不能单独证明因果。",
    "路径模板化只在静态模板或有结构的重复观测支持下进行；单个数字路径段不会被武断替换为 ID。",
    "统一 RPC 或 GraphQL 地址可能承载多个业务操作，未提取 operationName 时 URL 数不等于业务操作数。",
    "干预式操作受 allow_form_submit 与 allow_business_mutations 限制；默认不提交表单、不执行业务写操作。",
    "Service Worker、WebSocket、缓存与跨域 iframe 仅做有限记录，未做完整协议级还原。",
    "模型推断字段带有来源标记，不等同于代码事实；模型输出不能直接执行任意代码。",
]


def _escape(value) -> str:
    text = str(value if value is not None else "")
    return text.replace("|", "\\|").replace("\n", " ")[:500]


def _code(value) -> str:
    text = str(value if value is not None else "")
    return "`" + text.replace("`", "'") + "`"


def _table(headers: list[str], rows: list[list]) -> str:
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(_escape(item) for item in row) + " |")
    return "\n".join(lines)


def _write_json(path: Path, payload) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def export_report(*, storage, config, run_dir: Path, run_id: str, merge_result,
                  explorer_summary: dict, browser_summary: dict, asset_summary: dict,
                  network_summary: dict, static_summary: dict, model_summary: dict,
                  object_binding_summary: dict | None = None,
                  started_at: str, finished_at: str, stop_reason: str) -> dict:
    run_dir = Path(run_dir)
    endpoints_payload = endpoints_for_export(merge_result)
    secrets = list(getattr(storage, "secrets", []) or [])
    states = storage.list_page_states()
    interactions = storage.list_interactions()
    blocked = storage.list_blocked()
    callsites = storage.list_callsites()
    model_calls = storage.list_model_calls()
    evidence = storage.list_evidence()
    assets = storage.list_assets()
    requests = storage.list_requests()
    responses = storage.list_responses()

    coverage = {
        "identity": config.target.identity_label,
        "allowed_origins": config.target.allowed_origins,
        "start_url": config.target.start_url,
        "budget": explorer_summary.get("budget") or {},
        "assets": asset_summary,
        "network": network_summary,
        "static_analysis": static_summary,
        "metrics": {
            "actions_per_endpoint": round(
                (explorer_summary.get("interactions") or 0) / max(1, len(merge_result.endpoints)), 2
            ),
            "callsites_with_parameter_sources": sum(
                1 for call in callsites if call.get("param_sources_json")
            ),
            "callsites_total": len(callsites),
            "traceable_endpoints": sum(
                1 for endpoint in merge_result.endpoints
                if endpoint.get("callsites") and endpoint.get("status", {}).get("request_sent")
            ),
            "unique_operations": len({
                endpoint.get("operation_name") for endpoint in merge_result.endpoints
                if endpoint.get("operation_name")
            }),
        },
        "exploration": {
            "stop_reason": stop_reason,
            "observations": explorer_summary.get("observations"),
            "unique_states": len(states),
            "actions_executed": explorer_summary.get("interactions"),
            "attempted_action_keys": explorer_summary.get("attempted_actions"),
            "blocked_actions": len(blocked),
            "frontier_remaining": explorer_summary.get("frontier_remaining"),
            "exhausted_states": explorer_summary.get("exhausted_states"),
            "notes": explorer_summary.get("notes") or [],
        },
        "model": model_summary,
        "object_binding": object_binding_summary or {},
        "browser": browser_summary,
        "capture_scope": {
            "response_body_limit": config.capture.max_response_body_bytes,
            "service_worker_mode": config.capture.service_worker_mode,
            "request_body_captured": config.capture.capture_request_body,
            "redaction": config.capture.redact_secrets,
        },
        "authenticated": browser_summary.get("login_state") in {"submitted", "storage_state"},
        "evidence_records": len(evidence),
        "unexecuted_actions_note": "未执行动作包含被策略阻止的入口与未及探索的状态；本报告不宣称已枚举全部页面动作。",
    }
    run_payload = {
        "run_id": run_id,
        "started_at": started_at,
        "finished_at": finished_at,
        "target": config.target.start_url,
        "allowed_origins": config.target.allowed_origins,
        "identity": config.target.identity_label,
        "model_enabled": bool(config.model.enabled and config.model.model),
        "stop_reason": stop_reason,
    }
    endpoints_payload["run"] = run_payload
    endpoints_payload["coverage"] = coverage
    endpoints_payload["limitations"] = LIMITATIONS
    endpoints_payload = redact_data(endpoints_payload, secrets)
    _write_json(run_dir / "endpoints.json", endpoints_payload)
    _write_json(run_dir / "run_summary.json", redact_data({
        "run": run_payload, "coverage": coverage, "limitations": LIMITATIONS,
    }, secrets))
    _write_json(run_dir / "evidence" / "callsites.json", redact_data(callsites, secrets))
    _write_json(run_dir / "evidence" / "states.json", redact_data(states, secrets))
    _write_json(run_dir / "evidence" / "interactions.json", redact_data(interactions, secrets))
    _write_json(run_dir / "evidence" / "blocked.json", redact_data(blocked, secrets))
    _write_json(run_dir / "evidence" / "model_calls.json", redact_data(model_calls, secrets))
    _write_json(run_dir / "evidence" / "requests.json", redact_data([{
        **request,
        "responses": [response for response in responses
                      if response["request_id"] == request["id"]],
    } for request in requests], secrets))
    _write_json(run_dir / "evidence" / "assets.json", redact_data(assets, secrets))

    lines: list[str] = []
    add = lines.append
    add(f"# 前端 API 发现与交互探索报告：{run_id}")
    add("")
    add(f"- 目标：{config.target.start_url}")
    add(f"- 允许来源：{', '.join(config.target.allowed_origins)}")
    add(f"- 测试身份标签：{config.target.identity_label}")
    add(f"- 运行时间：{started_at} → {finished_at}")
    add(f"- 停止原因：{stop_reason}")
    add(f"- 模型：{'启用' if config.model.enabled else '未启用（确定性静态分析 + 规则探索）'}")
    add("")
    add("## 1. 摘要")
    add("")
    summary = endpoints_payload["summary"]
    add(_table(["指标", "数值"], [
        ["接口记录", summary["endpoints"]],
        ["仅静态候选", summary["static_only"]],
        ["仅动态观测", summary["dynamic_only"]],
        ["静态 + 动态", summary["static_and_dynamic"]],
        ["静态调用点", summary["static_callsites"]],
        ["纳入记录的实际请求数", summary["observed_requests"]],
        ["唯一页面状态", len(states)],
        ["执行动作", explorer_summary.get("interactions")],
        ["被策略阻止的动作", len(blocked)],
        ["资源（脚本/HTML）", asset_summary.get("count")],
        ["捕获请求总数", network_summary.get("requests")],
        ["其中 API 候选", network_summary.get("api_candidates")],
        ["可追溯（静态+动态）接口", coverage["metrics"]["traceable_endpoints"]],
        ["每接口平均动作数", coverage["metrics"]["actions_per_endpoint"]],
        ["含参数来源的静态调用点", coverage["metrics"]["callsites_with_parameter_sources"]],
        ["浏览器弹窗 / WebSocket", f"{network_summary.get('dialogs', 0)} / {network_summary.get('websockets', 0)}"],
        ["对象绑定：有目标实体", (object_binding_summary or {}).get("with_target_entity", 0)],
        ["对象绑定：有字段", (object_binding_summary or {}).get("with_field_bindings", 0)],
        ["模型调用", model_summary.get("calls")],
    ]))
    add("")
    add("接口记录按 origin + HTTP 方法 + 路径模板归并；不同查询参数、请求体和调用点作为变体保留。")
    add("")
    add("## 2. 范围、身份与预算")
    add("")
    add(_table(["项", "值"], [
        ["起始地址", config.target.start_url],
        ["允许来源", ", ".join(config.target.allowed_origins)],
        ["身份标签", config.target.identity_label],
        ["登录状态", browser_summary.get("login_state")],
        ["最长运行", f"{config.budget.max_duration_seconds}s"],
        ["动作预算", config.budget.max_actions],
        ["状态预算", config.budget.max_states],
        ["资源预算", f"{config.budget.max_assets} 个 / {config.budget.max_asset_bytes} bytes"],
        ["表单提交", config.exploration.allow_form_submit],
        ["业务修改", config.exploration.allow_business_mutations],
        ["响应正文上限", config.capture.max_response_body_bytes],
        ["Service Worker", config.capture.service_worker_mode],
    ]))
    add("")
    add("> 测试身份不同可能暴露不同页面与资源。本报告只覆盖上述身份的一次运行，不合并多身份结果。")
    add("")
    add("## 3. 接口目录")
    add("")
    if not merge_result.endpoints:
        add("本次运行没有形成接口记录。")
    else:
        rows = []
        for endpoint in merge_result.endpoints:
            status = endpoint.get("status") or {}
            rows.append([
                endpoint.get("endpoint_id"),
                endpoint.get("method"),
                endpoint.get("path_template"),
                endpoint.get("operation_name") or "",
                ", ".join(endpoint.get("discovery_sources") or []),
                status.get("request_count", 0),
                status.get("evidence_level"),
            ])
        add(_table(["ID", "方法", "路径模板", "操作", "来源", "请求数", "证据等级"], rows))
    add("")
    add("证据等级：`static` 仅代码；`action_window` 动作窗口内实际请求；"
        "`static+action_window` 静态与动态均有；`repeated` 多次观测或多动作触发。"
        "所有记录的业务效果字段均为未确认。")
    add("")
    if object_binding_summary:
        add("### 对象绑定摘要")
        add("")
        add(_table(["指标", "数值"], [
            ["接口数", object_binding_summary.get("endpoints", 0)],
            ["有目标实体", object_binding_summary.get("with_target_entity", 0)],
            ["有字段绑定", object_binding_summary.get("with_field_bindings", 0)],
            ["高置信度目标", object_binding_summary.get("high_confidence", 0)],
            ["仍有未解析项", object_binding_summary.get("with_unknowns", 0)],
        ]))
        add("")
        add("完整对象绑定见 `object_bindings.json` 与 `object_bindings.md`。"
            "字段绑定表示代码/请求中出现的依赖，不代表服务端必填或当前对象状态。")
        add("")

    callsite_by_id = {call["id"]: call for call in callsites}
    response_by_request = {}
    for response in responses:
        response_by_request.setdefault(response["request_id"], response)
    add("## 4. 接口详情")
    add("")
    if len(merge_result.endpoints) > 80:
        add(f"接口较多，以下展示前 80 条；完整记录见 `endpoints.json`。")
        add("")
    for endpoint in merge_result.endpoints[:80]:
        status = endpoint.get("status") or {}
        add(f"### {endpoint.get('endpoint_id')} · `{endpoint.get('method')} {endpoint.get('path_template')}`")
        add("")
        add(f"- Origin：{endpoint.get('origin')}")
        if endpoint.get("operation_name"):
            add(f"- 操作名：{endpoint.get('operation_name')}")
        add(f"- 来源：{', '.join(endpoint.get('discovery_sources') or [])}")
        add(f"- 状态：静态候选={status.get('static_candidate')}；请求已发出={status.get('request_sent')}；"
            f"响应已收到={status.get('response_received')}；业务效果确认={status.get('business_effect_confirmed')}")
        add(f"- 证据等级：{status.get('evidence_level')}；请求 {status.get('request_count')} 次；"
            f"关联动作 {status.get('action_count')} 个；后台请求 {status.get('background_requests')} 次")
        if status.get("status_codes"):
            add(f"- HTTP 状态：{status.get('status_codes')}")
        if endpoint.get("telemetry_suspected"):
            add("- 提示：该地址疑似遥测/监控流量，仍需人工确认。")
        add("")
        static_calls = [callsite_by_id[cid] for cid in endpoint.get("callsites") or []
                        if cid in callsite_by_id]
        if static_calls:
            add("**静态调用点**")
            add("")
            rows = []
            for call in static_calls[:20]:
                rows.append([
                    call.get("id"),
                    call.get("kind"),
                    call.get("source_url"),
                    call.get("line"),
                    call.get("confidence"),
                    (call.get("quote") or "")[:160],
                ])
            add(_table(["Callsite", "类型", "资源", "行", "置信度", "代码片段"], rows))
            add("")
            for call in static_calls[:5]:
                conditions = call.get("conditions_json") or []
                params = call.get("param_sources_json") or []
                if conditions:
                    add(f"- {call['id']} 前端条件：" + "; ".join(
                        f"{item.get('kind')}: {item.get('expr')}" for item in conditions[:5]
                    ))
                if params:
                    add(f"- {call['id']} 参数来源：" + "; ".join(
                        f"{item.get('name')}({item.get('role')}) ← {item.get('expr') or item.get('source')}"
                        for item in params[:8]
                    ))
            add("")
        variants = endpoint.get("request_variants") or []
        if variants:
            add("**请求变体**")
            add("")
            for variant in variants[:10]:
                query = ", ".join(field.get("name") for field in variant.get("query_fields") or []) or "—"
                body = ", ".join(variant.get("body_fields") or []) or "—"
                add(f"- `{variant.get('variant_id')}` 查询字段：{query}；请求体字段：{body}；"
                    f"状态：{variant.get('status_codes')}；动作：{', '.join(variant.get('action_ids') or []) or '后台/未关联'}")
                samples = variant.get("body_samples") or []
                if samples:
                    add("  - 请求体样例：" + _code(samples[0][:300]))
        if endpoint.get("static_params"):
            add("")
            add("**静态参数线索**：" + "; ".join(
                f"{item.get('name')}({item.get('role')})" for item in endpoint["static_params"][:12]
            ))
        if endpoint.get("static_conditions"):
            add("")
            add("**静态条件线索**：" + "; ".join(
                f"{item.get('kind')}: {item.get('expr')}" for item in endpoint["static_conditions"][:8]
            ))
        unresolved = endpoint.get("unresolved") or []
        if unresolved:
            add("")
            add("**未解析 / 缺口**")
            add("")
            for item in unresolved[:12]:
                add(f"- {item}")
        add("")

    add("## 5. 已探索页面状态")
    add("")
    if states:
        rows = []
        for state in states[:120]:
            summary_state = state.get("summary_json") or {}
            rows.append([
                state.get("id"),
                state.get("url"),
                state.get("title"),
                ", ".join(state.get("dialog_names_json") or []),
                state.get("element_count"),
                state.get("parent_state_id") or "",
                ", ".join((summary_state.get("headings") or [])[:2]),
            ])
        add(_table(["State", "URL", "标题", "弹窗", "元素数", "父状态", "页面标题线索"], rows))
        if len(states) > 120:
            add("")
            add(f"仅展示前 120 个状态；完整记录见 `evidence/states.json`。")
    else:
        add("没有记录到页面状态。")
    add("")
    add("状态指纹由规范化 URL、身份、可见交互元素语义、弹窗和关键状态标签生成；"
        "原始 DOM 快照位于 `evidence/states/`，可用于核查错误归并。")
    add("")
    add("## 6. 交互轨迹")
    add("")
    if interactions:
        rows = []
        for interaction in interactions[:160]:
            gain = interaction.get("info_gain_json") or {}
            rows.append([
                interaction.get("action_id"),
                interaction.get("state_id"),
                (interaction.get("action_json") or {}).get("type"),
                (interaction.get("action_json") or {}).get("name"),
                interaction.get("status"),
                interaction.get("requests_count"),
                gain.get("new_state"),
                interaction.get("result_state_id") or "",
                (interaction.get("error") or "")[:120],
            ])
        add(_table(["Action", "From", "类型", "目标", "结果", "请求数", "新状态", "To", "错误"], rows))
        if len(interactions) > 160:
            add("")
            add(f"仅展示前 160 条；完整记录见 `evidence/interactions.json`。")
    else:
        add("没有执行自动交互。")
    add("")

    add("## 7. 未执行或被阻止的入口")
    add("")
    if blocked:
        grouped: dict[str, int] = {}
        for item in blocked:
            grouped[item.get("reason") or "unknown"] = grouped.get(item.get("reason") or "unknown", 0) + 1
        add(_table(["原因", "数量"], [[reason, count] for reason, count in grouped.items()]))
        add("")
        for item in blocked[:80]:
            action = item.get("action_json") or {}
            add(f"- `{item.get('id')}` {action.get('type')} · {action.get('name')} — {item.get('reason')}")
        if len(blocked) > 80:
            add(f"- …… 另有 {len(blocked) - 80} 条，见 `evidence/blocked.json`。")
    else:
        add("没有被策略阻止的入口。")
    add("")
    add("受阻不等于该入口不存在业务请求；可能只是当前身份、前置对象或授权范围不满足。")
    if explorer_summary.get("frontier_states"):
        add("")
        add("停在动作预算前、仍有未尝试动作的前沿状态："
            + ", ".join(explorer_summary["frontier_states"]))
    add("")

    add("## 8. 资源获取范围")
    add("")
    add(_table(["项", "值"], [
        ["资源数", asset_summary.get("count")],
        ["总字节", asset_summary.get("total_bytes")],
        ["按来源", asset_summary.get("by_source")],
        ["按内容类型", asset_summary.get("by_content_type")],
        ["队列剩余", asset_summary.get("queued")],
        ["截断资源", ", ".join(asset_summary.get("truncated_assets") or []) or "无"],
    ]))
    if network_summary.get("by_classification"):
        add("")
        add("网络流量分类：")
        add("")
        add(_table(["分类", "请求数"], [
            [key, value] for key, value in network_summary["by_classification"].items()
        ]))
    if merge_result.excluded_requests:
        add("")
        add("未纳入接口记录的请求（按原因）：")
        add("")
        grouped_excluded: dict[str, int] = {}
        for item in merge_result.excluded_requests:
            reason = item.get("reason") or "unknown"
            grouped_excluded[reason] = grouped_excluded.get(reason, 0) + 1
        add(_table(["原因", "数量"], [[key, value] for key, value in grouped_excluded.items()]))
        add("")
        for item in merge_result.excluded_requests[:20]:
            add(f"- {item.get('method')} {item.get('url')} — {item.get('reason')}")
    if asset_summary.get("errors"):
        add("")
        add("资源获取错误：")
        for error in asset_summary["errors"][:20]:
            add(f"- {error.get('url')}: {error.get('error')}")
    add("")
    if assets:
        add("已保存资源（最多列出 40 个）：")
        add("")
        for asset in assets[:40]:
            add(f"- {asset.get('id')} · {asset.get('final_url')} · {asset.get('size_bytes')} bytes · {asset.get('source')}")
    add("")
    add("## 9. 未解析代码与采集问题")
    add("")
    if merge_result.unresolved_callsites:
        add("以下静态调用点没有可用的路径模板：")
        add("")
        for item in merge_result.unresolved_callsites[:40]:
            add(f"- {item.get('callsite_id')} · {item.get('source_url')}:{item.get('line')} · "
                f"{item.get('unresolved')}")
    else:
        add("没有缺失路径模板的静态调用点。")
    add("")
    if static_summary.get("errors"):
        add("静态分析诊断：")
        add("")
        for error in static_summary["errors"][:20]:
            add(f"- {error}")
        add("")
    if network_summary.get("capture_errors"):
        add("网络采集诊断：")
        add("")
        for error in network_summary["capture_errors"][:20]:
            add(f"- {error}")
        add("")
    if explorer_summary.get("notes"):
        add("探索器备注：")
        add("")
        for note in explorer_summary["notes"][:20]:
            add(f"- {note}")
        add("")
    if model_summary.get("calls"):
        add("模型调用：")
        add("")
        for call in model_calls[:30]:
            add(f"- {call.get('id')} · {call.get('purpose')} · {call.get('stage')} · "
                f"{'OK' if call.get('ok') else 'FAILED'} · {call.get('duration_ms')}ms · "
                f"{call.get('error') or ''}")
        add("")
    add("## 10. 证据与复现")
    add("")
    add("```text")
    add(f"{run_dir.name}/")
    add("  run.sqlite                 # 状态、请求、响应、调用点、证据索引")
    add("  assets/                    # 按内容哈希保存的 HTML/JS")
    add("  evidence/states/           # 页面观察 JSON 与 DOM 快照")
    add("  evidence/responses/        # 脱敏后的响应正文")
    add("  evidence/model_calls/      # 每次模型输入与回复")
    add("  endpoints.json             # 接口记录、变体、证据引用、覆盖范围")
    add("  report.md                  # 本报告")
    add("```")
    add("")
    add("复现一次运行：")
    add("")
    add("```powershell")
    add(f"python -m engine.src.main --config {config.source_path} --headless")
    add("```")
    add("")
    add("## 11. 已知限制")
    add("")
    for item in LIMITATIONS:
        add(f"- {item}")
    add("")

    report_text = redact_text("\n".join(lines), getattr(storage, "secrets", []) or [])
    (run_dir / "report.md").write_text(report_text, encoding="utf-8")
    return {
        "endpoints": len(merge_result.endpoints),
        "report_path": str(run_dir / "report.md"),
        "endpoints_path": str(run_dir / "endpoints.json"),
        "summary": summary,
    }
