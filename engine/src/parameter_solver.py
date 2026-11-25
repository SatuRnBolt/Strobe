"""Generic request-parameter construction & backward dataflow analysis.

No business entity, endpoint, field, or setter name is assumed.

Two layers:
1. ``solve_parameters(api, callsite, docs)``: extracts path, query, body fields
   (including pre-call mutations like ``sendData.projectId = ...``), external
   inputs, and unresolved tasks for a single callsite.
2. ``trace_expression_origin(...)``: generic cross-function, cross-store,
   cross-endpoint backward dataflow tracer that follows:
   - local variable declarations & assignments
   - formal parameters -> callers' actual arguments (with object-literal field projection)
   - computed/getter definitions -> underlying reactive refs
   - reactive ref / store field writes & auto-detected setter functions
   - await/call return values -> upstream HTTP API wrapper endpoints
   - optional validated Agent edges from ``AnalysisState``.
"""

from __future__ import annotations

import re
from collections import deque
from urllib.parse import urlsplit

from .semantic_index import (
    CLEAR_VALUES, IDENT_RE, SemanticIndex, field_leaf, norm_expr,
)

LITERAL_RE = re.compile(
    r"^(?:['\"`].*['\"`]|true|false|null|undefined|-?\d+(?:\.\d+)?)$", re.I
)
MEMBER_RE = re.compile(r"^[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)+$")
CALL_RE = re.compile(r"^(?:await\s+)?[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*\s*\(")
CALL_NAME_RE = re.compile(r"^(?:await\s+)?(?:[A-Za-z_$][\w$]*\??\.)*([A-Za-z_$][\w$]*)\s*\(")
PLACEHOLDER_RE = re.compile(r"(?<!\$)\{([^{}]+)\}")
GENERIC_LIFECYCLE_FUNCS = {
    "setup", "render", "mounted", "unmounted", "created", "beforeMount",
    "beforeUnmount", "watch", "watchEffect", "computed", "handler",
    "anonymous", "default", "callback", "fn",
}


def _norm(value) -> str:
    return " ".join(str(value or "").split())


def _source_kind(expr: str) -> str:
    expr = _norm(expr)
    if not expr or expr == "?":
        return "unknown"
    if LITERAL_RE.match(expr):
        return "literal"
    if expr.startswith("`") or "${" in expr:
        return "template"
    if CALL_RE.match(expr):
        return "call"
    if MEMBER_RE.match(expr):
        return "member"
    if IDENT_RE.match(expr):
        return "identifier"
    return "expression"


def _semantic_call_context(docs, asset_id, line, index: SemanticIndex | None = None):
    if index is not None:
        return index.call_at(asset_id, line)
    for doc in docs:
        if doc.get("asset_id") != asset_id:
            continue
        calls = (doc.get("semantic") or {}).get("calls") or []
        for call in calls:
            if call.get("line") == line:
                return call
        near = [
            call for call in calls
            if isinstance(call.get("line"), int) and abs(call["line"] - line) <= 3
        ]
        if near:
            return min(near, key=lambda item: abs(item["line"] - line))
    return None


def _request_body_expression(call: dict | None) -> str | None:
    if not call:
        return None
    callee = (call.get("callee_name") or "").lower()
    args = [_norm(item) for item in call.get("args") or []]
    if callee in {"makerestapirequest", "restapirequest", "makerestapirequestwithauthorization"}:
        candidate = args[3] if len(args) >= 4 else None
    elif callee in {"post", "put", "patch"}:
        candidate = args[1] if len(args) >= 2 else None
    else:
        if len(args) < 3:
            return None
        candidate = args[-1]
    if not candidate:
        return None
    if candidate.upper() in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
        return None
    if candidate in {"true", "false", "null", "undefined", "void 0"}:
        return None
    if candidate.startswith("/") or candidate.startswith("`/") or candidate.startswith("?"):
        return None
    if candidate.endswith("/") and candidate.count("/") >= 2:
        return None
    if candidate in args[:2]:
        return None
    return candidate


def _function_params(docs, asset_id, function_name, index: SemanticIndex | None = None):
    if not function_name:
        return []
    if index is not None:
        for fn in index.functions_by_name.get(function_name) or []:
            if fn.get("asset_id") == asset_id:
                return list(fn.get("clean_params") or [])
    for doc in docs:
        if doc.get("asset_id") != asset_id:
            continue
        for function in (doc.get("semantic") or {}).get("functions") or []:
            if function.get("name") == function_name:
                return [str(item) for item in function.get("params") or []]
    return []


def _extract_object_prop_expr(obj_literal: str, prop: str) -> str | None:
    """Extract value expression for ``prop`` in a flat/nested JS object literal string."""
    text = _norm(obj_literal)
    if not (text.startswith("{") and text.endswith("}")):
        return None
    # Match `prop: value` or shorthand `prop` at top level
    pattern = re.compile(rf"(?:^|[{{\s,])(?:['\"]?{re.escape(prop)}['\"]?)\s*:\s*([^,}}]+)")
    match = pattern.search(text)
    if match:
        return _norm(match.group(1))
    shorthand = re.compile(rf"(?:^|[{{\s,]){re.escape(prop)}(?=\s*[,}}])")
    if shorthand.search(text):
        return prop
    return None


def _field(name: str, role: str, expr: str, *, line=None,
           source_hint=None) -> dict:
    kind = _source_kind(expr)
    resolution = "unresolved"
    if kind == "literal":
        resolution = "resolved_constant"
    elif kind == "identifier":
        resolution = "needs_scope_binding"
    elif kind == "member":
        resolution = "needs_member_origin"
    elif kind == "call":
        resolution = "needs_call_binding"
    elif kind == "template":
        resolution = "needs_template_binding"
    return {
        "field_path": name,
        "location": role,
        "construction_expression": None if not expr or expr == "?" else expr,
        "source_kind": source_hint or kind,
        "transform": None,
        "constraints": [],
        "requiredness": "unknown",
        "resolution": resolution,
        "line": line,
        "evidence_refs": [],
    }


def solve_parameters(api: dict, callsite: dict, docs: list[dict] | None = None,
                     *, task_prefix: str = "param",
                     index: SemanticIndex | None = None) -> dict:
    """Return parameter structure, external inputs, tasks and unresolved items."""
    docs = docs or []
    method = (api.get("method") or callsite.get("method") or "").upper()
    path = api.get("path_template") or callsite.get("path_template") or ""
    asset_id = callsite.get("asset_id")
    line = callsite.get("line")
    call = _semantic_call_context(docs, asset_id, line, index=index) or {}
    enclosing = index.enclosing_function(asset_id, line) if (index and asset_id and isinstance(line, int)) else None
    function_name = callsite.get("wrapper") or (enclosing or {}).get("name") or call.get("function_name")
    params = _function_params(docs, asset_id, function_name, index=index)
    evidence_refs = [
        ref for ref in (
            f"{asset_id}:{line}" if asset_id and line else None,
            callsite.get("id"),
            callsite.get("evidence_id"),
        ) if ref
    ]
    fields: list[dict] = []
    external_inputs: list[dict] = []
    tasks: list[dict] = []
    unresolved: list[dict] = []

    seen = set()
    path_placeholders = PLACEHOLDER_RE.findall(path)
    raw_path = callsite.get("path_raw") or path
    query_bindings = {}
    for key, value in re.findall(r"(?:^|[?&])([^=&#]+)=([^&]*)", urlsplit(raw_path).query):
        match = re.fullmatch(r"\$\{([^{}]+)\}|\{([^{}]+)\}", value)
        inner = next((item for item in (match.groups() if match else []) if item), None)
        if inner:
            query_bindings[inner] = key

    for item in callsite.get("param_sources_json") or []:
        name = str(item.get("name") or "").lstrip("?")
        expr = _norm(item.get("expr"))
        role = item.get("role") or "unknown"
        if expr.startswith("?"):
            role = "query"
            expr = expr.lstrip("?")
        if role == "path" and name not in path_placeholders:
            if expr in query_bindings:
                role = "query"
                name = query_bindings[expr]
            elif name in query_bindings:
                role = "query"
                name = query_bindings[name]
        key = (name, role, expr)
        if key in seen:
            continue
        seen.add(key)
        field = _field(name, role, expr, line=item.get("line"))
        field["evidence_refs"] = list(evidence_refs)
        if field["source_kind"] == "identifier" and expr in params:
            field["resolution"] = "external_input"
            field["requiredness"] = "frontend_required"
            external_inputs.append({
                "field_path": name,
                "input_name": expr,
                "location": role,
                "evidence_refs": list(evidence_refs),
            })
        if field["resolution"] != "resolved_constant":
            task_kind = {
                "identifier": "resolve_expression_origin",
                "member": "resolve_member_origin",
                "call": "resolve_call_binding",
                "template": "resolve_expression_origin",
            }.get(field["source_kind"], "resolve_request_parameter")
            tasks.append({
                "task_id": f"{task_prefix}_{len(tasks) + 1:04d}",
                "kind": task_kind,
                "question": f"解析 {role}.{name} 的来源和构造表达式",
                "expression_ref": expr or None,
                "known_context": {
                    "endpoint_id": api.get("endpoint_id"),
                    "callsite_ref": callsite.get("id"),
                    "asset_id": asset_id,
                    "line": line,
                    "function": function_name,
                    "location": role,
                    "field": name,
                },
                "evidence_refs": list(evidence_refs),
                "priority": 1,
            })
            unresolved.append({
                "field_path": name,
                "location": role,
                "reason": field["resolution"],
                "expression": expr or None,
            })
        fields.append(field)

    for item in callsite.get("body_fields_json") or []:
        name = str(item.get("name") or "")
        expr = _norm(item.get("expr") or item.get("value_preview"))
        if not name or any(field["field_path"] == name and field["location"] == "body"
                           for field in fields):
            continue
        field = _field(name, "body", expr)
        field["evidence_refs"] = list(evidence_refs)
        fields.append(field)
        if field["resolution"] != "resolved_constant":
            tasks.append({
                "task_id": f"{task_prefix}_{len(tasks) + 1:04d}",
                "kind": (
                    "resolve_member_origin" if field["source_kind"] == "member"
                    else "resolve_expression_origin"
                ),
                "question": f"解析 body.{name} 的来源和构造表达式",
                "expression_ref": expr or None,
                "known_context": {
                    "endpoint_id": api.get("endpoint_id"),
                    "callsite_ref": callsite.get("id"),
                    "asset_id": asset_id,
                    "line": line,
                    "function": function_name,
                    "location": "body",
                    "field": name,
                },
                "evidence_refs": list(evidence_refs),
                "priority": 1,
            })
            unresolved.append({
                "field_path": name,
                "location": "body",
                "reason": field["resolution"],
                "expression": expr or None,
            })

    # Detect variable body argument + pre-call body mutations (preserving full dotted paths!
    # e.g. startRunData.workflowData.settings = void 0 -> body.workflowData.settings, NEVER body.workflowData)
    body_expr = _request_body_expression(call)
    if body_expr and IDENT_RE.match(body_expr) and index is not None and asset_id and function_name and isinstance(line, int):
        fn_start = (enclosing or {}).get("line") or 0
        prefix = f"{body_expr}."
        for assign in index.assignments_by_function.get((asset_id, function_name)) or []:
            aline = assign.get("line") or 0
            if aline >= line or (fn_start and aline < fn_start):
                continue
            target = _norm(assign.get("target") or "")
            if not target.startswith(prefix):
                continue
            full_prop = target[len(prefix):]
            segments = full_prop.split(".")
            if not segments or not all(IDENT_RE.match(seg) for seg in segments):
                continue
            if any(f["field_path"] == full_prop and f["location"] == "body" for f in fields):
                continue
            src = _norm(assign.get("source") or "")
            field = _field(full_prop, "body", src, line=aline)
            field["evidence_refs"] = list(dict.fromkeys([f"{asset_id}:{aline}", *evidence_refs]))
            field["requiredness"] = "declared"
            field["is_nested_mutation"] = len(segments) > 1
            fields.append(field)
            if field["resolution"] != "resolved_constant":
                tasks.append({
                    "task_id": f"{task_prefix}_{len(tasks) + 1:04d}",
                    "kind": (
                        "resolve_member_origin" if field["source_kind"] == "member"
                        else "resolve_expression_origin"
                    ),
                    "question": f"解析 body.{full_prop} 的来源和构造表达式",
                    "expression_ref": src or None,
                    "known_context": {
                        "endpoint_id": api.get("endpoint_id"),
                        "callsite_ref": callsite.get("id"),
                        "asset_id": asset_id,
                        "line": aline,
                        "function": function_name,
                        "location": "body",
                        "field": full_prop,
                    },
                    "evidence_refs": list(field["evidence_refs"]),
                    "priority": 1,
                })
                unresolved.append({
                    "field_path": full_prop,
                    "location": "body",
                    "reason": field["resolution"],
                    "expression": src or None,
                })

    if not any(field["location"] == "body" for field in fields):
        if body_expr:
            field = _field("body", "body", body_expr)
            field["evidence_refs"] = list(evidence_refs)
            if field["source_kind"] == "identifier" and body_expr in params:
                field["resolution"] = "external_input"
                field["requiredness"] = "frontend_required"
                external_inputs.append({
                    "field_path": "body",
                    "input_name": body_expr,
                    "location": "body",
                    "evidence_refs": list(evidence_refs),
                })
            fields.append(field)
            if field["resolution"] != "resolved_constant":
                tasks.append({
                    "task_id": f"{task_prefix}_{len(tasks) + 1:04d}",
                    "kind": (
                        "resolve_member_origin" if field["source_kind"] == "member"
                        else "resolve_expression_origin"
                    ),
                    "question": "解析请求 body 的来源和构造表达式",
                    "expression_ref": body_expr,
                    "known_context": {
                        "endpoint_id": api.get("endpoint_id"),
                        "callsite_ref": callsite.get("id"),
                        "asset_id": asset_id,
                        "line": line,
                        "function": function_name,
                        "location": "body",
                        "field": "body",
                    },
                    "evidence_refs": list(evidence_refs),
                    "priority": 1,
                })
                unresolved.append({
                    "field_path": "body",
                    "location": "body",
                    "reason": field["resolution"],
                    "expression": body_expr,
                })

    placeholders = PLACEHOLDER_RE.findall(path)
    for name in placeholders:
        if any(field["field_path"] == name and field["location"] == "path"
               for field in fields):
            continue
        field = _field(name, "path", "?", source_hint="unknown")
        field["evidence_refs"] = list(evidence_refs)
        field["requiredness"] = "unknown"
        fields.append(field)
        tasks.append({
            "task_id": f"{task_prefix}_{len(tasks) + 1:04d}",
            "kind": "resolve_request_parameter",
            "question": f"解析路径参数 {name} 的调用上下文",
            "expression_ref": None,
            "known_context": {
                "endpoint_id": api.get("endpoint_id"),
                "callsite_ref": callsite.get("id"),
                "asset_id": asset_id,
                "line": line,
                "function": function_name,
                "location": "path",
                "field": name,
            },
            "evidence_refs": list(evidence_refs),
            "priority": 0,
        })
        unresolved.append({
            "field_path": name,
            "location": "path",
            "reason": "path_placeholder_without_callsite_expression",
        })

    merged: dict[tuple[str, str], dict] = {}
    priorities = {
        "resolved_constant": 4,
        "external_input": 3,
        "needs_member_origin": 2,
        "needs_call_binding": 2,
        "needs_template_binding": 2,
        "needs_scope_binding": 2,
        "unresolved": 1,
    }
    for field in fields:
        key = (field.get("location") or "unknown", field.get("field_path") or "")
        previous = merged.get(key)
        if previous is None:
            merged[key] = field
            continue
        previous["evidence_refs"] = list(dict.fromkeys([
            *previous.get("evidence_refs", []),
            *field.get("evidence_refs", []),
        ]))
        previous_score = priorities.get(previous.get("resolution"), 0)
        field_score = priorities.get(field.get("resolution"), 0)
        if (field.get("construction_expression") not in {None, previous.get("field_path")}
                and previous.get("construction_expression") in {None, previous.get("field_path")}):
            field_score += 1
        if field_score > previous_score:
            merged[key] = field
    fields = list(merged.values())

    query = urlsplit(path).query
    shape = {
        "method": method,
        "path_template": path,
        "path": [field["field_path"] for field in fields
                 if field["location"] == "path"],
        "query": [field["field_path"] for field in fields
                  if field["location"] == "query"],
        "body": [field["field_path"] for field in fields
                 if field["location"] == "body"],
        "content_type": (
            "application/json" if any(field["location"] == "body" for field in fields)
            else "none_observed"
        ),
    }
    return {
        "endpoint_id": api.get("endpoint_id"),
        "method": method,
        "path_template": path,
        "callsite_ref": callsite.get("id"),
        "call_context": {
            "asset_id": asset_id,
            "line": line,
            "function": function_name,
            "wrapper": callsite.get("wrapper"),
            "request_expression": callsite.get("quote"),
            "source_version": callsite.get("evidence_id"),
        },
        "shape": shape,
        "parameter_construction": fields,
        "external_inputs": external_inputs,
        "tasks": tasks,
        "unresolved": unresolved,
        "evidence_refs": evidence_refs,
        "coverage": {
            "callsite_present": bool(callsite.get("id")),
            "semantic_call_present": bool(call),
            "query_present": bool(query),
        },
    }


def trace_expression_origin(
    expr: str,
    *,
    asset_id: str,
    function_name: str,
    line: int | None,
    index: SemanticIndex,
    endpoint_by_wrapper: dict[str, list[dict]],
    extra_edges: list[dict] | None = None,
    max_depth: int = 8,
    max_nodes: int = 80,
) -> dict:
    """Generic backward dataflow tracer across functions, stores, and HTTP wrappers.

    Returns:
      upstream_endpoints: list of statically linked upstream HTTP producers
      event_inputs:       list of event/callback sources (kept distinct from HTTP)
      constants:          list of constant literal sources
      external_inputs:    list of unresolved caller/route/user inputs
      trace_nodes:        all visited dataflow steps for auditability
    """
    expr = _norm(expr)
    if not expr or expr == "?":
        return {
            "upstream_endpoints": [],
            "event_inputs": [],
            "constants": [],
            "external_inputs": [],
            "trace_nodes": [],
        }

    # Index optional Agent-validated edges by target expression / callee
    extra_by_target: dict[str, list[dict]] = {}
    for edge in extra_edges or []:
        if edge.get("validation") != "static_supported":
            continue
        tgt = _norm(edge.get("to") or "")
        if tgt:
            extra_by_target.setdefault(tgt, []).append(edge)
            leaf = field_leaf(tgt)
            if leaf:
                extra_by_target.setdefault(leaf, []).append(edge)

    upstream_endpoints: list[dict] = []
    seen_upstream: set[tuple[str, str]] = set()
    event_inputs: list[dict] = []
    constants: list[dict] = []
    ambiguous_candidates: list[dict] = []
    external_inputs: list[dict] = []
    trace_nodes: list[dict] = []

    def _callers_for_function(fn_asset: str, fn_name: str, fn_decl_id: str | None) -> list[dict]:
        """Return callers of ``fn_name``, refusing generic lifecycle names and preferring decl_id."""
        if not fn_name or fn_name in GENERIC_LIFECYCLE_FUNCS:
            return []
        if fn_decl_id:
            direct = list(index.calls_by_callee_decl.get((fn_asset, fn_decl_id)) or [])
            # Also include member calls like `store.fn(...)` (where callee_decl_id is None)
            member_calls = [
                c for c in index.calls_by_callee.get(fn_name) or []
                if c.get("callee_decl_id") is None
            ]
            seen_c = set()
            merged = []
            for c in direct + member_calls:
                ck = (c.get("asset_id"), c.get("line"), c.get("callee"))
                if ck not in seen_c:
                    seen_c.add(ck)
                    merged.append(c)
            if merged:
                return merged
        return list(index.calls_by_callee.get(fn_name) or [])

    # Queue items: (expr, asset_id, func_name, line, projected_prop, depth, steps)
    queue: deque[tuple[str, str, str, int | None, str | None, int, list[dict]]] = deque([
        (expr, asset_id, function_name, line, None, 0, [])
    ])
    visited: set[tuple[str, str, str, str | None]] = set()
    expanded_count = 0

    def record_upstream(ep_info: dict, output_field: str | None, steps: list[dict], ev_ref: str):
        ep_id = ep_info.get("endpoint_id") or ep_info.get("endpoint")
        key = (str(ep_id), str(output_field or "id"))
        if key in seen_upstream:
            return
        seen_upstream.add(key)
        all_refs = [s["evidence_ref"] for s in steps if s.get("evidence_ref")]
        if ev_ref:
            all_refs.append(ev_ref)
        if ep_info.get("evidence_ref"):
            all_refs.append(ep_info["evidence_ref"])
        upstream_endpoints.append({
            "endpoint_id": ep_info.get("endpoint_id"),
            "endpoint": ep_info.get("endpoint"),
            "method": ep_info.get("method"),
            "path_template": ep_info.get("path_template"),
            "wrapper": ep_info.get("wrapper"),
            "output_field": output_field or "id",
            "support": "static_dataflow_supported",
            "derivation": steps,
            "evidence_refs": list(dict.fromkeys(all_refs)),
        })

    def match_wrapper_call(text: str) -> tuple[str | None, list[dict]]:
        m = CALL_NAME_RE.match(_norm(text))
        if not m:
            return None, []
        cname = m.group(1)
        if cname in endpoint_by_wrapper:
            return cname, endpoint_by_wrapper[cname]
        return cname, []

    while queue and expanded_count < max_nodes:
        cur_expr, cur_asset, cur_fn, cur_line, proj_prop, depth, steps = queue.popleft()
        cur_expr = _norm(cur_expr)
        if not cur_expr or cur_expr.lower() in CLEAR_VALUES or depth > max_depth:
            continue
        # Strip nullish fallback like `data.executionId ?? null` -> `data.executionId`
        if " ?? " in cur_expr:
            left_part = cur_expr.split(" ?? ", 1)[0].strip()
            if left_part and left_part.lower() not in CLEAR_VALUES:
                cur_expr = left_part

        vkey = (cur_expr, cur_asset or "", cur_fn or "", cur_line if depth <= 1 else None, proj_prop)
        if vkey in visited:
            continue
        visited.add(vkey)
        expanded_count += 1
        cur_ref = f"{cur_asset}:{cur_line}" if cur_asset and cur_line else ""
        trace_nodes.append({
            "expr": cur_expr,
            "asset_id": cur_asset,
            "function": cur_fn,
            "line": cur_line,
            "projected_prop": proj_prop,
            "depth": depth,
        })

        # 1. Constant literal
        if LITERAL_RE.match(cur_expr):
            constants.append({"value": cur_expr, "evidence_ref": cur_ref, "derivation": steps})
            continue

        # 2. Direct call to an HTTP wrapper (e.g. `await workflowsStore.runWorkflow(runData)`)
        cname, wrapper_eps = match_wrapper_call(cur_expr)
        if wrapper_eps:
            for ep_info in wrapper_eps:
                step = {
                    "kind": "http_wrapper_return",
                    "from": ep_info["endpoint"],
                    "to": cur_expr,
                    "output_field": proj_prop or "id",
                    "evidence_ref": cur_ref or ep_info.get("evidence_ref"),
                }
                record_upstream(ep_info, proj_prop or "id", steps + [step], cur_ref)
            continue

        # Also check if cur_expr is a call to a non-wrapper helper whose return is an expression
        JS_BUILTIN_METHODS = {
            "find", "filter", "map", "reduce", "some", "every", "includes",
            "indexOf", "lastIndexOf", "slice", "splice", "push", "pop",
            "shift", "unshift", "concat", "join", "split", "replace",
            "replaceAll", "match", "trim", "toLowerCase", "toUpperCase",
            "startsWith", "endsWith", "call", "apply", "bind", "keys",
            "values", "entries", "assign", "from", "isArray", "stringify",
            "parse", "toString", "valueOf", "hasOwnProperty", "then",
            "catch", "finally", "resolve", "reject", "all", "get", "set",
            "has", "delete", "forEach", "sort", "flat", "flatMap", "at",
        }
        if cname and CALL_RE.match(cur_expr) and cname not in JS_BUILTIN_METHODS:
            all_fns = list(index.functions_by_name.get(cname) or [])
            same_asset_fns = [fn for fn in all_fns if fn.get("asset_id") == cur_asset] if cur_asset else []
            fn_cands = same_asset_fns if same_asset_fns else all_fns
            # Only follow return_transfer when the callee is reasonably unambiguous
            # (avoid jumping into unrelated minified helpers like `t9()` / `fn2()`).
            if 1 <= len(fn_cands) <= 2:
                for fn in fn_cands:
                    f_asset = fn["asset_id"]
                    for ret in (index.returns_by_function.get((f_asset, cname)) or [])[:3]:
                        rsrc = _norm(ret.get("source") or "")
                        if rsrc and rsrc.lower() not in CLEAR_VALUES:
                            step = {
                                "kind": "return_transfer",
                                "from": rsrc,
                                "to": f"{cname}()",
                                "evidence_ref": f"{f_asset}:{ret.get('line')}",
                            }
                            queue.append((rsrc, f_asset, cname, ret.get("line"), proj_prop, depth + 1, steps + [step]))

        # 3. Check Agent-validated extra edges matching cur_expr or its field leaf
        for extra in extra_by_target.get(cur_expr, []) + extra_by_target.get(field_leaf(cur_expr), []):
            src_expr = _norm(extra.get("from") or "")
            if src_expr and src_expr.lower() not in CLEAR_VALUES:
                ev = (extra.get("evidence_refs") or [""])[0]
                ev_asset = ev.split(":")[0] if ":" in ev else cur_asset
                ev_line = int(ev.split(":")[1]) if ":" in ev and ev.split(":")[1].isdigit() else cur_line
                step = {
                    "kind": f"agent_{extra.get('kind') or 'edge'}",
                    "from": src_expr,
                    "to": cur_expr,
                    "evidence_ref": ev,
                }
                queue.append((src_expr, ev_asset, cur_fn, ev_line, proj_prop, depth + 1, steps + [step]))

        # 4. Bare identifier: check local init -> formal param -> store/computed symbol
        if IDENT_RE.match(cur_expr):
            progressed = False
            if cur_asset and cur_fn:
                # 4a. Local declaration / assignment inside cur_fn
                inits = index.find_variable_init(cur_asset, cur_fn, cur_expr, before_line=cur_line)
                for init in inits[:4]:
                    src = init["source"]
                    step = {
                        "kind": init["kind"],
                        "from": src,
                        "to": cur_expr,
                        "function": cur_fn,
                        "evidence_ref": f"{cur_asset}:{init.get('line')}",
                    }
                    queue.append((src, cur_asset, cur_fn, init.get("line"), proj_prop, depth + 1, steps + [step]))
                    progressed = True

                # 4b. Formal parameter of cur_fn -> walk to callers
                fn_defs = [
                    fn for fn in index.functions_by_name.get(cur_fn) or []
                    if fn.get("asset_id") == cur_asset
                ]
                if isinstance(cur_line, int):
                    covering = [
                        fn for fn in fn_defs
                        if (fn.get("line") or 0) <= cur_line <= (fn.get("end_line") or (cur_line + 1))
                    ]
                    if covering:
                        fn_defs = covering
                for fn in fn_defs[:2]:
                    fparams = fn.get("clean_params") or []
                    if cur_expr not in fparams:
                        continue
                    pidx = fparams.index(cur_expr)
                    callers = _callers_for_function(cur_asset, cur_fn, fn.get("decl_id"))
                    if not callers:
                        # Callback / event handler parameter with no direct callers
                        if proj_prop or cur_expr in {"data", "event", "payload", "msg"}:
                            event_inputs.append({
                                "expr": f"{cur_expr}.{proj_prop}" if proj_prop else cur_expr,
                                "function": cur_fn,
                                "evidence_ref": cur_ref,
                                "derivation": steps,
                            })
                        else:
                            external_inputs.append({
                                "expr": cur_expr,
                                "function": cur_fn,
                                "evidence_ref": cur_ref,
                            })
                        progressed = True
                        continue
                    for caller_call in callers[:15]:
                        cargs = caller_call.get("args") or []
                        if pidx >= len(cargs):
                            continue
                        arg_expr = _norm(cargs[pidx])
                        if not arg_expr or arg_expr.lower() in CLEAR_VALUES:
                            continue
                        c_asset = caller_call.get("asset_id") or ""
                        c_fn = caller_call.get("function_name") or ""
                        c_line = caller_call.get("line")
                        # If we are projecting `.prop` and arg is an object literal, extract that prop!
                        next_expr = arg_expr
                        next_proj = proj_prop
                        if proj_prop and arg_expr.startswith("{"):
                            extracted = _extract_object_prop_expr(arg_expr, proj_prop)
                            if extracted:
                                next_expr = extracted
                                next_proj = None
                        step = {
                            "kind": "argument_transfer",
                            "from": arg_expr,
                            "to": f"{cur_fn}.param[{pidx}]({cur_expr})",
                            "caller": c_fn,
                            "evidence_ref": f"{c_asset}:{c_line}",
                        }
                        queue.append((next_expr, c_asset, c_fn, c_line, next_proj, depth + 1, steps + [step]))
                        progressed = True

            # 4c. Reactive ref / store symbol / computed defined at module or store level
            if not progressed:
                _enqueue_field_writers(
                    cur_expr, proj_prop, depth, steps, index, queue,
                    cur_asset=cur_asset, is_member_access=False,
                    ambiguous_out=ambiguous_candidates,
                )
            continue

        # 5. Member expression (e.g. response.executionId, workflowsStore.activeExecutionId, startRunData.workflowData.id)
        if MEMBER_RE.match(cur_expr):
            clean = cur_expr.replace("?.", ".")
            parts = [p for p in clean.split(".") if p]
            base_var = parts[0]
            tail_props = [p for p in parts[1:] if p != "value"]
            leaf = field_leaf(clean)
            progressed = False

            # 5a. Is `base_var` a local variable in cur_fn? (e.g. `response = await workflowsStore.runWorkflow(...)`)
            if cur_asset and cur_fn and base_var not in {"this", "props", "_ctx", "window", "document"}:
                inits = index.find_variable_init(cur_asset, cur_fn, base_var, before_line=cur_line)
                for init in inits[:4]:
                    src = init["source"]
                    # Check directly if `src` is a wrapper call (e.g. `await workflowsStore.runWorkflow(runData)`)
                    target_prop = tail_props[-1] if tail_props else proj_prop
                    w_name, w_eps = match_wrapper_call(src)
                    if w_eps:
                        for ep_info in w_eps:
                            step1 = {
                                "kind": init["kind"],
                                "from": src,
                                "to": base_var,
                                "function": cur_fn,
                                "evidence_ref": f"{cur_asset}:{init.get('line')}",
                            }
                            step2 = {
                                "kind": "response_projection",
                                "from": f"{ep_info['endpoint']} -> response.{target_prop or 'id'}",
                                "to": cur_expr,
                                "evidence_ref": cur_ref or f"{cur_asset}:{init.get('line')}",
                            }
                            record_upstream(ep_info, target_prop or "id", steps + [step1, step2], cur_ref)
                        progressed = True
                        continue
                    # Otherwise keep tracing `src` with projected property
                    if src and src.lower() not in CLEAR_VALUES:
                        step = {
                            "kind": "member_base_init",
                            "from": src,
                            "to": base_var,
                            "projected_prop": target_prop,
                            "evidence_ref": f"{cur_asset}:{init.get('line')}",
                        }
                        queue.append((src, cur_asset, cur_fn, init.get("line"), target_prop, depth + 1, steps + [step]))
                        progressed = True

                # 5b. Is `base_var` a formal parameter of `cur_fn`? (e.g. `startRunData.workflowData.id` or `data.executionId`)
                if not progressed:
                    fn_defs = [
                        fn for fn in index.functions_by_name.get(cur_fn) or []
                        if fn.get("asset_id") == cur_asset
                    ]
                    for fn in fn_defs[:2]:
                        fparams = fn.get("clean_params") or []
                        if base_var not in fparams:
                            continue
                        pidx = fparams.index(base_var)
                        callers = _callers_for_function(cur_asset, cur_fn, fn.get("decl_id"))
                        if not callers:
                            event_inputs.append({
                                "expr": cur_expr,
                                "function": cur_fn,
                                "evidence_ref": cur_ref,
                                "derivation": steps,
                            })
                            progressed = True
                            break
                        for caller_call in callers[:15]:
                            cargs = caller_call.get("args") or []
                            if pidx >= len(cargs):
                                continue
                            arg_expr = _norm(cargs[pidx])
                            if not arg_expr or arg_expr.lower() in CLEAR_VALUES:
                                continue
                            c_asset = caller_call.get("asset_id") or ""
                            c_fn = caller_call.get("function_name") or ""
                            c_line = caller_call.get("line")
                            first_prop = tail_props[0] if tail_props else proj_prop
                            rest_prop = tail_props[-1] if len(tail_props) > 1 else proj_prop
                            if first_prop and arg_expr.startswith("{"):
                                extracted = _extract_object_prop_expr(arg_expr, first_prop)
                                if extracted:
                                    step = {
                                        "kind": "argument_field_projection",
                                        "from": extracted,
                                        "to": cur_expr,
                                        "caller": c_fn,
                                        "evidence_ref": f"{c_asset}:{c_line}",
                                    }
                                    queue.append((extracted, c_asset, c_fn, c_line, rest_prop, depth + 1, steps + [step]))
                                    progressed = True
                                    continue
                            step = {
                                "kind": "argument_transfer",
                                "from": arg_expr,
                                "to": f"{cur_fn}.{base_var}",
                                "caller": c_fn,
                                "evidence_ref": f"{c_asset}:{c_line}",
                            }
                            queue.append((arg_expr, c_asset, c_fn, c_line, tail_props[-1] if tail_props else proj_prop, depth + 1, steps + [step]))
                            progressed = True

            # 5c. Store / computed / reactive field read (e.g. workflowsStore.activeExecutionId, projectStore.currentProjectId)
            if not progressed and leaf:
                if _enqueue_field_writers(
                    leaf, proj_prop, depth, steps, index, queue,
                    cur_asset=cur_asset, cur_expr=cur_expr, is_member_access=True,
                    ambiguous_out=ambiguous_candidates,
                ):
                    progressed = True
                elif len(parts) >= 2 and parts[-1] == "id" and len(tail_props) >= 2:
                    parent_field = tail_props[-2]
                    _enqueue_field_writers(
                        parent_field, "id", depth, steps, index, queue,
                        cur_asset=cur_asset, cur_expr=cur_expr, is_member_access=True,
                        ambiguous_out=ambiguous_candidates,
                    )
                elif len(parts) >= 2 and parts[-1] == "id":
                    _enqueue_field_writers(
                        base_var, "id", depth, steps, index, queue,
                        cur_asset=cur_asset, cur_expr=cur_expr, is_member_access=True,
                        ambiguous_out=ambiguous_candidates,
                    )

    return {
        "upstream_endpoints": upstream_endpoints,
        "event_inputs": event_inputs,
        "constants": constants,
        "ambiguous_candidates": ambiguous_candidates,
        "external_inputs": external_inputs,
        "trace_nodes": trace_nodes,
    }


GENERIC_OBJECT_PROPS = {
    "name", "id", "value", "type", "key", "data", "index", "label", "title",
    "text", "status", "state", "options", "config", "props", "slots", "items",
    "params", "settings", "url", "path", "code", "message", "error", "result",
    "length", "size", "count", "enabled", "disabled", "active", "visible",
    "open", "selected", "checked", "loading",
}


def _is_compatible_member_write(cur_expr: str | None, target_expr: str, field_name: str) -> bool:
    """Check whether a member assignment ``target_expr`` can legitimately write ``cur_expr``."""
    t_parts = [p for p in (target_expr or "").replace("?.", ".").split(".") if p]
    if not t_parts:
        return False
    t_is_ref = len(t_parts) >= 2 and t_parts[-1] == "value" and t_parts[-2] == field_name
    t_recv = t_parts[0]
    t_is_store = len(t_parts) >= 2 and (t_recv in {"this", "state"} or "store" in t_recv.lower())

    if not cur_expr:
        return t_is_ref or t_is_store or field_name.lower() not in GENERIC_OBJECT_PROPS

    c_parts = [p for p in cur_expr.replace("?.", ".").split(".") if p]
    c_is_ref = len(c_parts) >= 2 and c_parts[-1] == "value" and c_parts[-2] == field_name
    c_recv = c_parts[0] if len(c_parts) >= 2 else ""
    c_is_store = bool(c_recv) and (c_recv in {"this", "state"} or "store" in c_recv.lower())

    # If the current expression reads a generic property on a non-store object
    # (e.g. `node2.value.name`), only match writes on the SAME object receiver,
    # NEVER an unrelated object (`props2.name`) or unrelated store!
    if field_name.lower() in GENERIC_OBJECT_PROPS and not (c_is_ref or c_is_store or len(c_parts) == 1):
        c_base = re.sub(r"\d+$", "", c_recv)
        t_base = re.sub(r"\d+$", "", t_recv)
        return bool(c_base) and c_base == t_base and not t_is_ref

    # Vue ref (`foo.value`) or store (`fooStore.bar`) writes match store/ref/bare reads of `field_name`
    if t_is_ref or t_is_store:
        return True
    # Otherwise require matching receiver base name
    c_base = re.sub(r"\d+$", "", c_recv)
    t_base = re.sub(r"\d+$", "", t_recv)
    return bool(c_base) and c_base == t_base


def _enqueue_field_writers(
    field_name: str,
    proj_prop: str | None,
    depth: int,
    steps: list[dict],
    index: SemanticIndex,
    queue: deque,
    *,
    cur_asset: str | None = None,
    cur_expr: str | None = None,
    is_member_access: bool = True,
    ambiguous_out: list[dict] | None = None,
) -> bool:
    """Enqueue computed definitions, store/member writes, and setter callers for ``field_name``.

    Scope-safety rules:
    - Bare local variable assignments (e.g. ``version2 = "1.0"`` inside an unrelated
      library function) are NEVER treated as store writes. Only member/ref writes
      (``store_assignments_by_field``) with compatible receivers and genuine store/ref
      setters are followed.
    - Generic property names (e.g. ``.name`` on ``node2.value.name``) are never jumped
      across unrelated objects (e.g. ``props2.name``).
    - When multiple unrelated computed/getter definitions share ``field_name`` across
      different scopes and cannot be disambiguated, record them in ``ambiguous_out``
      rather than silently picking one.
    """
    enqueued = False

    # Do not expand generic property reads on non-store objects via global computed/setter lookup
    c_parts = [p for p in (cur_expr or "").replace("?.", ".").split(".") if p]
    c_is_store_or_ref = (
        not c_parts
        or len(c_parts) == 1
        or (len(c_parts) >= 2 and c_parts[-1] == "value" and c_parts[-2] == field_name)
        or (len(c_parts) >= 2 and (c_parts[0] in {"this", "state"} or "store" in c_parts[0].lower()))
    )
    if field_name.lower() in GENERIC_OBJECT_PROPS and not c_is_store_or_ref:
        return False

    # 1. Computed / getter definition (e.g. currentProjectId = computed(() => currentProject.value?.id))
    all_preds = list(index.predicates_by_name.get(field_name) or [])
    if cur_asset:
        same_asset_preds = [p for p in all_preds if p.get("asset_id") == cur_asset]
        preds = same_asset_preds if same_asset_preds else (all_preds if is_member_access and len(all_preds) <= 2 else [])
    else:
        preds = all_preds if len(all_preds) <= 2 else []
    if len(preds) > 2:
        if ambiguous_out is not None:
            ambiguous_out.append({
                "symbol": field_name,
                "reason": "multiple_computed_definitions",
                "candidates": [f"{p.get('asset_id')}:{p.get('line')}" for p in preds[:6]],
            })
        preds = []
    for pred in preds:
        pexpr = _norm(pred.get("expr") or "")
        if pexpr and pexpr.lower() not in CLEAR_VALUES and pexpr != field_name:
            clean_pexpr = pexpr.replace("?.", ".")
            step = {
                "kind": "computed_getter",
                "from": pexpr,
                "to": field_name,
                "evidence_ref": f"{pred['asset_id']}:{pred.get('line')}",
            }
            if MEMBER_RE.match(clean_pexpr) or IDENT_RE.match(clean_pexpr) or CALL_RE.match(clean_pexpr):
                queue.append((
                    clean_pexpr, pred["asset_id"], pred.get("function_name") or "",
                    pred.get("line"), proj_prop, depth + 1, steps + [step],
                ))
                enqueued = True

    # 2. Auto-detected setters (e.g. setActiveExecutionId(id2) { activeExecutionId.value = id2 })
    for setter in (index.setters_by_field.get(field_name) or [])[:6]:
        if not _is_compatible_member_write(cur_expr, setter.get("target") or "", field_name):
            continue
        s_fn = setter["function_name"]
        s_pidx = setter["param_index"]
        s_ref = f"{setter['asset_id']}:{setter['line']}"
        for caller_call in (index.calls_by_callee.get(s_fn) or [])[:20]:
            cargs = caller_call.get("args") or []
            if s_pidx >= len(cargs):
                continue
            arg_expr = _norm(cargs[s_pidx])
            if not arg_expr or arg_expr.lower() in CLEAR_VALUES:
                continue
            c_asset = caller_call.get("asset_id") or ""
            c_fn = caller_call.get("function_name") or ""
            c_line = caller_call.get("line")
            step1 = {
                "kind": "store_write_setter",
                "from": f"{s_fn}({setter['param_name']})",
                "to": setter["target"],
                "evidence_ref": s_ref,
            }
            step2 = {
                "kind": "argument_transfer",
                "from": arg_expr,
                "to": f"{s_fn}.argument[{s_pidx}]",
                "caller": c_fn,
                "evidence_ref": f"{c_asset}:{c_line}",
            }
            queue.append((
                arg_expr, c_asset, c_fn, c_line, proj_prop,
                depth + 1, steps + [step1, step2],
            ))
            enqueued = True

    # 3. Direct STORE/MEMBER assignments ONLY (with compatible receiver!)
    setter_lines = {(s["asset_id"], s["line"]) for s in index.setters_by_field.get(field_name) or []}
    store_writes = [
        a for a in (index.store_assignments_by_field.get(field_name) or [])
        if a.get("operator") == "="
        and (a["asset_id"], a.get("line")) not in setter_lines
        and _norm(a.get("source") or "").lower() not in CLEAR_VALUES
        and _is_compatible_member_write(cur_expr, a.get("target") or "", field_name)
    ]
    for assign in store_writes[:15]:
        src = _norm(assign.get("source") or "")
        append_match = re.match(r"^\[\s*\.\.\.[^,\]]+,\s*([A-Za-z_$][\w$]*)\s*\]$", src)
        if append_match:
            src = append_match.group(1)
        step = {
            "kind": "store_write",
            "from": src,
            "to": assign.get("target"),
            "function": assign.get("function_name"),
            "evidence_ref": f"{assign['asset_id']}:{assign.get('line')}",
        }
        queue.append((
            src, assign["asset_id"], assign.get("function_name") or "",
            assign.get("line"), proj_prop, depth + 1, steps + [step],
        ))
        enqueued = True

    return enqueued
