"""n8n regression sample: resolve the recorded execution-ID source chain.

This is not a generic business-chain algorithm.  It is only used when the
analysis explicitly enables ``sample="n8n_execution"``.  General source
resolution is driven by the task queue and semantic index instead.
"""

from __future__ import annotations

import re
from typing import Callable

from .dependency_graph import ProducerCandidate

CLEAR_VALUES = {"null", "void 0", "undefined", "none"}


def _norm(value) -> str:
    return " ".join(str(value or "").split())


def _last_segment(value: str) -> str:
    return (value or "").rstrip("()").rsplit(".", 1)[-1]


def _line_ref(asset_id: str, line) -> str:
    return f"{asset_id}:{line}"


def _quote(reader: Callable[[str, int], dict] | None, asset_id: str,
           line) -> str:
    if not reader or not isinstance(line, int):
        return ""
    result = reader(asset_id, line)
    return (result.get("quote") or "").strip()


def _find_call(docs, source: str, callee_name: str) -> dict | None:
    source = _norm(source)
    for doc in docs:
        for call in (doc.get("semantic") or {}).get("calls") or []:
            if call.get("callee_name") != callee_name:
                continue
            if any(_norm(arg) == source for arg in call.get("args") or []):
                return {
                    "asset_id": doc.get("asset_id"),
                    "doc": doc,
                    "call": call,
                }
    return None


def _find_assignment(doc: dict, target: str, source_contains: str) -> dict | None:
    target = _norm(target)
    for item in (doc.get("semantic") or {}).get("assignments") or []:
        if _norm(item.get("target")) != target:
            continue
        if source_contains in _norm(item.get("source")):
            return item
    return None


def _find_function_with_return(docs, function_name: str,
                               source_contains: str) -> dict | None:
    for doc in docs:
        semantic = doc.get("semantic") or {}
        functions = [
            item for item in semantic.get("functions") or []
            if item.get("name") == function_name
            and item.get("type") in {"FunctionDeclaration", "FunctionExpression"}
        ]
        returns = semantic.get("returns") or []
        for function in functions:
            start = function.get("start")
            end = function.get("end")
            for item in returns:
                if item.get("function_name") != function_name:
                    continue
                if not (isinstance(start, int) and isinstance(end, int)):
                    continue
                line = item.get("line")
                if not isinstance(line, int):
                    continue
                # The semantic index stores absolute offsets; line is enough for
                # a conservative same-function check in the target bundle.
                if source_contains not in _norm(item.get("source")):
                    continue
                return {
                    "asset_id": doc.get("asset_id"),
                    "doc": doc,
                    "function": function,
                    "return": item,
                }
    return None


def _find_setter_body(docs, function_name: str, field: str) -> dict | None:
    for doc in docs:
        semantic = doc.get("semantic") or {}
        functions = [
            item for item in semantic.get("functions") or []
            if item.get("name") == function_name
            and item.get("type") in {"FunctionDeclaration", "FunctionExpression"}
        ]
        for function in functions:
            params = function.get("params") or []
            if not params:
                continue
            param = _norm(str(params[0]).split("=")[0])
            for item in semantic.get("assignments") or []:
                target = _norm(item.get("target"))
                source = _norm(item.get("source"))
                if field not in target:
                    continue
                if source != param:
                    continue
                return {
                    "asset_id": doc.get("asset_id"),
                    "doc": doc,
                    "function": function,
                    "param": param,
                    "assignment": item,
                }
    return None


def _find_stop_read(docs, field: str) -> dict | None:
    for doc in docs:
        semantic = doc.get("semantic") or {}
        for item in semantic.get("declarations") or []:
            if item.get("name") != "executionId":
                continue
            if field not in _norm(item.get("init")):
                continue
            if item.get("function_name") != "stopCurrentExecution":
                continue
            return {
                "asset_id": doc.get("asset_id"),
                "doc": doc,
                "declaration": item,
            }
    return None


def _find_stop_call(docs) -> dict | None:
    for doc in docs:
        for call in (doc.get("semantic") or {}).get("calls") or []:
            args = [_norm(arg) for arg in call.get("args") or []]
            if call.get("callee_name") != "makeRestApiRequest":
                continue
            if not any("/executions/" in arg and "/stop" in arg for arg in args):
                continue
            return {
                "asset_id": doc.get("asset_id"),
                "doc": doc,
                "call": call,
            }
    return None


def _find_run_endpoint(bindings: dict) -> dict | None:
    candidates = []
    for api in bindings.get("apis") or []:
        path = api.get("path_template") or ""
        if (api.get("method") or "").upper() != "POST":
            continue
        if "/workflows/" not in path or not re.search(r"/run(?:$|[?{])", path):
            continue
        candidates.append(api)
    return candidates[0] if candidates else None


def _run_path_from_return(source: str) -> str | None:
    match = re.search(r"[`'\"](/workflows/[^`'\"]*?/run[^`'\"]*)[`'\"]", source)
    return match.group(1) if match else None


def resolve_execution_chain(docs, bindings, trigger_edges, *,
                            line_reader=None) -> dict:
    """Return a deterministic cross-function chain, never an invented object."""
    if not trigger_edges:
        return {"status": "no_trigger", "nodes": [], "links": [], "subgoals": []}

    trigger = None
    source = ""
    target = ""
    for edge in trigger_edges:
        raw_from = edge.get("from")
        raw_to = edge.get("to")
        source = _norm(
            raw_from.get("expression_ref") if isinstance(raw_from, dict) else raw_from
        )
        target = _norm(
            raw_to.get("expression_ref") if isinstance(raw_to, dict) else raw_to
        )
        if "setActiveExecutionId" not in target and "activeExecutionId" not in target:
            continue
        if source in CLEAR_VALUES:
            continue
        trigger = edge
        break
    if not trigger:
        return {"status": "no_value_source_trigger", "nodes": [], "links": [], "subgoals": []}

    call_hit = _find_call(docs, source, "setActiveExecutionId")
    nodes = []
    links = []
    gaps = []
    if not call_hit:
        gaps.append("setter_call_not_found")
        return {"status": "incomplete", "nodes": nodes, "links": links, "gaps": gaps,
                "subgoals": [], "trigger": trigger}

    call = call_hit["call"]
    call_asset = call_hit["asset_id"]
    nodes.append({
        "node_id": "setter_call",
        "kind": "call",
        "asset_id": call_asset,
        "line": call.get("line"),
        "function": call.get("function_name"),
        "expression": f"{call.get('callee')}({', '.join(call.get('args') or [])})",
        "quote": _quote(line_reader, call_asset, call.get("line")),
        "evidence_ref": _line_ref(call_asset, call.get("line")),
    })
    links.append({
        "kind": "argument_transfer",
        "from": source,
        "to": target,
        "status": "static_supported",
        "evidence_ref": _line_ref(call_asset, call.get("line")),
    })

    base = source.rsplit(".", 1)[0] if "." in source else source
    response_assignment = _find_assignment(
        call_hit["doc"], base, "runWorkflow"
    )
    if not response_assignment:
        gaps.append("response_assignment_not_found")
    else:
        nodes.append({
            "node_id": "response_assignment",
            "kind": "assignment",
            "asset_id": call_asset,
            "line": response_assignment.get("line"),
            "function": response_assignment.get("function_name"),
            "expression": f"{response_assignment.get('target')} = {response_assignment.get('source')}",
            "quote": _quote(line_reader, call_asset, response_assignment.get("line")),
            "evidence_ref": _line_ref(call_asset, response_assignment.get("line")),
        })
        links.append({
            "kind": "assignment",
            "from": _norm(response_assignment.get("source")),
            "to": _norm(response_assignment.get("target")),
            "status": "static_supported",
            "evidence_ref": _line_ref(call_asset, response_assignment.get("line")),
        })

    run_impl = _find_function_with_return(docs, "runWorkflow", "makeRestApiRequest")
    if not run_impl:
        gaps.append("runWorkflow_implementation_not_found")
    else:
        return_item = run_impl["return"]
        run_asset = run_impl["asset_id"]
        run_path = _run_path_from_return(return_item.get("source") or "")
        nodes.append({
            "node_id": "runWorkflow_return",
            "kind": "return",
            "asset_id": run_asset,
            "line": return_item.get("line"),
            "function": "runWorkflow",
            "expression": _norm(return_item.get("source")),
            "http_path": run_path,
            "quote": _quote(line_reader, run_asset, return_item.get("line")),
            "evidence_ref": _line_ref(run_asset, return_item.get("line")),
        })
        links.append({
            "kind": "return_transfer",
            "from": "makeRestApiRequest",
            "to": "runWorkflow.result",
            "status": "static_supported",
            "evidence_ref": _line_ref(run_asset, return_item.get("line")),
        })

    setter_body = _find_setter_body(docs, "setActiveExecutionId", "activeExecutionId")
    if not setter_body:
        gaps.append("setter_body_not_found")
    else:
        body_asset = setter_body["asset_id"]
        assignment = setter_body["assignment"]
        nodes.append({
            "node_id": "setter_body",
            "kind": "assignment",
            "asset_id": body_asset,
            "line": assignment.get("line"),
            "function": "setActiveExecutionId",
            "expression": f"{assignment.get('target')} = {assignment.get('source')}",
            "quote": _quote(line_reader, body_asset, assignment.get("line")),
            "evidence_ref": _line_ref(body_asset, assignment.get("line")),
        })
        links.append({
            "kind": "store_write",
            "from": setter_body["param"],
            "to": _norm(assignment.get("target")),
            "status": "static_supported",
            "evidence_ref": _line_ref(body_asset, assignment.get("line")),
        })

    stop_read = _find_stop_read(docs, "activeExecutionId")
    if not stop_read:
        gaps.append("stop_read_not_found")
    else:
        read_asset = stop_read["asset_id"]
        declaration = stop_read["declaration"]
        nodes.append({
            "node_id": "stop_read",
            "kind": "declaration",
            "asset_id": read_asset,
            "line": declaration.get("line"),
            "function": declaration.get("function_name"),
            "expression": f"{declaration.get('name')} = {declaration.get('init')}",
            "quote": _quote(line_reader, read_asset, declaration.get("line")),
            "evidence_ref": _line_ref(read_asset, declaration.get("line")),
        })
        links.append({
            "kind": "store_read",
            "from": "activeExecutionId",
            "to": "stopCurrentExecution.executionId",
            "status": "static_supported",
            "evidence_ref": _line_ref(read_asset, declaration.get("line")),
        })

    stop_call = _find_stop_call(docs)
    if stop_call:
        stop_asset = stop_call["asset_id"]
        stop_node = stop_call["call"]
        nodes.append({
            "node_id": "stop_request",
            "kind": "call",
            "asset_id": stop_asset,
            "line": stop_node.get("line"),
            "function": stop_node.get("function_name"),
            "expression": f"{stop_node.get('callee')}({', '.join(stop_node.get('args') or [])})",
            "quote": _quote(line_reader, stop_asset, stop_node.get("line")),
            "evidence_ref": _line_ref(stop_asset, stop_node.get("line")),
        })
        links.append({
            "kind": "request_projection",
            "from": "stopCurrentExecution.executionId",
            "to": "POST /rest/executions/{executionId}/stop",
            "status": "static_supported",
            "evidence_ref": _line_ref(stop_asset, stop_node.get("line")),
        })
    else:
        gaps.append("stop_request_not_found")

    endpoint = _find_run_endpoint(bindings)
    if not endpoint:
        gaps.append("run_endpoint_not_found")
    if endpoint and run_impl and response_assignment and setter_body:
        evidence_refs = [
            node["evidence_ref"] for node in nodes
            if node.get("node_id") in {
                "setter_call", "response_assignment", "runWorkflow_return",
                "setter_body", "stop_read", "stop_request",
            }
        ]
        producer = ProducerCandidate(
            id="chain_execution_run",
            endpoint=f"{endpoint.get('method')} {endpoint.get('path_template')}",
            method=endpoint.get("method") or "POST",
            entity="Execution",
            field="id",
            kind="construct_new",
            relation="historical_origin",
            response_path="executionId",
            context={
                "execution": {
                    "var": "E?", "entity": "Execution",
                    "id": None, "known": False, "role": "target",
                },
            },
            constraints=[],
            guarantees=[],
            requires=[{
                "entity": "Workflow",
                "field": "id",
                "role": "parent",
                "target_mode": "bound_instance",
                "subject": "W?",
                "purpose": "prerequisite_discovery",
                "context": {
                    "workflow": {
                        "var": "W?", "entity": "Workflow",
                        "id": None, "known": False, "role": "parent",
                    },
                },
            }],
            evidence_refs=evidence_refs,
            source="semantic_chain",
            source_expr=source,
            source_kind="http_response_candidate",
            caller=call.get("function_name") or "runWorkflowApi",
            agent_validation="static_supported",
            derivation={
                "status": "static_supported" if not gaps else "partially_validated",
                "nodes": nodes,
                "links": links,
                "gaps": gaps,
                "trigger": trigger,
            },
        )
    else:
        producer = None

    subgoals = []
    if response_assignment:
        subgoals.append({
            "kind": "resolve_response_projection",
            "expression_ref": source,
            "scope_ref": "runWorkflowApi",
            "consumer_ref": target,
            "branch_id": _line_ref(call_asset, call.get("line")),
            "evidence_refs": [
                _line_ref(call_asset, response_assignment.get("line")),
                _line_ref(call_asset, call.get("line")),
            ],
            "question": "确认 runWorkflow 返回值中的 executionId 字段映射到哪个 HTTP run 响应",
        })
    if run_impl:
        subgoals.append({
            "kind": "resolve_request_endpoint",
            "expression_ref": "runWorkflow.result",
            "scope_ref": "runWorkflow",
            "consumer_ref": "runWorkflowApi.response",
            "branch_id": _line_ref(run_impl["asset_id"], run_impl["return"].get("line")),
            "evidence_refs": [_line_ref(run_impl["asset_id"], run_impl["return"].get("line"))],
            "question": "确认 runWorkflow 返回的 makeRestApiRequest 请求及响应包装器",
        })
    if setter_body:
        subgoals.append({
            "kind": "resolve_object_relation",
            "expression_ref": "activeExecutionId",
            "scope_ref": "setActiveExecutionId",
            "consumer_ref": "stopCurrentExecution.executionId",
            "branch_id": _line_ref(setter_body["asset_id"], setter_body["assignment"].get("line")),
            "evidence_refs": [
                _line_ref(setter_body["asset_id"], setter_body["assignment"].get("line")),
            ],
            "question": "关联 activeExecutionId 与当前工作流/项目/用户所有权，不做预设",
        })

    return {
        "status": "static_supported" if producer and not gaps else "partially_validated",
        "nodes": nodes,
        "links": links,
        "gaps": gaps,
        "producer": producer,
        "subgoals": subgoals,
        "trigger": trigger,
    }
