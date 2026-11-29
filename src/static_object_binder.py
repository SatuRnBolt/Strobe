"""Static-analysis-driven API <-> Object (input & output) binding.

Augments URL-based object binding with genuine static code evidence from the
AST semantic index:

1. Pre-call request body mutations (e.g. ``sendData.projectId = store.currentProjectId``)
   so non-literal body variables still bind to their real business fields.
2. Caller-passed object literal keys into API wrapper functions.
3. Static response/output object binding by tracing how callers consume the
   return value of each endpoint's wrapper function (e.g. ``response.executionId``
   after ``response = await runWorkflow(...)``).
4. Static store-write links (e.g. ``projects.value = await getAllProjects(...)``).
5. Inter-object relation graph (e.g. ``Workflow.projectId -> Project.id``).

Completely generic: zero product, entity, or route names are hardcoded.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from .object_binding import (
    ACTION_SEGMENTS, FIELD_SUFFIXES, GENERIC_FIELD_NAMES,
    _add_field, _is_control_field, _related_object, _singularize, _title,
    entity_for_field, entity_for_segment,
)
from .semantic_index import CLEAR_VALUES, IDENT_RE, SemanticIndex, field_leaf, norm_expr

HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
NON_ENTITY_FIELD_BASES = {
    "id", "ids", "uuid", "key", "ref", "name", "type", "status", "state",
    "mode", "data", "body", "value", "values", "active", "enabled", "disabled",
    "created", "updated", "deleted", "started", "stopped", "finished",
    "current", "next", "prev", "previous", "parent", "child", "source", "target",
    "resource", "object", "item", "entity", "record", "client", "request",
    "response", "error", "message", "code", "version", "index", "count",
    "total", "limit", "offset", "page", "size", "sort", "order", "filter",
    "query", "search", "flag", "option", "options", "config", "meta", "metadata",
    "context", "scope", "scopes", "permission", "permissions", "result", "results",
}
OBJECT_LITERAL_KEY_RE = re.compile(r"(?:^|[{,\s])([A-Za-z_$][\w$]*)\s*(?=:|[},])")


def infer_entity_from_field_generic(name: str) -> tuple[str | None, str]:
    """Infer an entity name from any ``*Id`` / ``*Uuid`` / ``*Ref`` field.

    Tries ``entity_for_field`` first; if not in the built-in vocabulary,
    derives a generic PascalCase entity name from the suffix-stripped base
    (e.g. ``workspaceId`` -> ``Workspace``, ``jobRunId`` -> ``JobRun``).
    """
    entity, reason = entity_for_field(name)
    if entity:
        return entity, reason
    raw = (name or "").strip()
    if not raw or raw.lower() in GENERIC_FIELD_NAMES:
        return None, "generic_id"
    matched_suffix = None
    for suffix in FIELD_SUFFIXES:
        if raw.endswith(suffix) and len(raw) > len(suffix):
            matched_suffix = suffix
            break
    if not matched_suffix:
        return None, "plain_field"
    base = raw[:-len(matched_suffix)].strip("_")
    if not base:
        return None, "generic_id"
    # Strip leading qualifier adjectives like active/current/selected/source/target/parent
    cleaned = re.sub(
        r"^(?:active|current|selected|source|target|parent|child|new|old|prev|previous|home|default|main|primary)(?=[A-Z_])",
        "",
        base,
    ).lstrip("_")
    candidate = cleaned or base
    lowered = candidate.lower()
    if lowered in NON_ENTITY_FIELD_BASES or len(lowered) < 2:
        return None, "generic_id"
    return _title(_singularize(candidate)), "generic_id_suffix"


def _extract_body_arg(call: dict | None, method: str) -> str | None:
    if not call:
        return None
    callee = (call.get("callee_name") or "").lower()
    args = [norm_expr(a) for a in call.get("args") or []]
    if callee in {"makerestapirequest", "restapirequest", "makerestapirequestwithauthorization"}:
        cand = args[3] if len(args) >= 4 else None
    elif callee in {"post", "put", "patch"}:
        cand = args[1] if len(args) >= 2 else None
    elif callee == "fetch" and len(args) >= 2:
        # Look for body: X inside options object
        match = re.search(r"\bbody\s*:\s*(?:JSON\.stringify\s*\(\s*)?([A-Za-z_$][\w$.]*)", args[1])
        cand = match.group(1) if match else None
    else:
        cand = args[-1] if len(args) >= 3 else None
    if not cand:
        return None
    if cand.upper() in HTTP_METHODS or cand.lower() in CLEAR_VALUES | {"true", "false"}:
        return None
    if cand.startswith(("/", "`/", "'/", '"/', "?")):
        return None
    return cand


def _parse_object_literal_entries(expr: str) -> tuple[list[dict], list[str]]:
    """Parse a top-level JS object literal ``{ ... }`` into ``(fields, spreads)``.

    Preserves exact property order, value expressions (including shorthand ``{ name }``),
    and unresolved spread expressions (``...base``).
    """
    text = norm_expr(expr)
    if not (text.startswith("{") and text.endswith("}")):
        return [], []
    inner = text[1:-1].strip()
    if not inner:
        return [], []

    parts: list[str] = []
    depth = 0
    quote = None
    cur: list[str] = []
    for i, ch in enumerate(inner):
        if quote:
            cur.append(ch)
            if ch == quote and (i == 0 or inner[i - 1] != "\\"):
                quote = None
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
            cur.append(ch)
        elif ch in "{[(":
            depth += 1
            cur.append(ch)
        elif ch in "}])":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            part = "".join(cur).strip()
            if part:
                parts.append(part)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)

    fields: list[dict] = []
    spreads: list[str] = []
    for order_idx, part in enumerate(parts):
        if part.startswith("..."):
            spread_expr = part[3:].strip()
            if spread_expr:
                spreads.append(spread_expr)
            continue
        if ":" in part:
            # Find top-level colon (not inside nested braces/strings)
            colon_idx = -1
            cdepth = 0
            cquote = None
            for idx, ch in enumerate(part):
                if cquote:
                    if ch == cquote and (idx == 0 or part[idx - 1] != "\\"):
                        cquote = None
                    continue
                if ch in {"'", '"', "`"}:
                    cquote = ch
                elif ch in "{[(":
                    cdepth += 1
                elif ch in "}])":
                    cdepth = max(0, cdepth - 1)
                elif ch == ":" and cdepth == 0:
                    colon_idx = idx
                    break
            if colon_idx > 0:
                key = part[:colon_idx].strip().strip("'\"")
                val = part[colon_idx + 1:].strip()
                if IDENT_RE.match(key):
                    fields.append({"field": key, "value_expr": val, "order": order_idx})
                continue
        # Shorthand property `{ name }` -> `name: name`
        key = part.strip().strip("'\"")
        if IDENT_RE.match(key):
            fields.append({"field": key, "value_expr": key, "order": order_idx})
    return fields, spreads


def _extract_object_literal_keys(expr: str) -> list[str]:
    fields, _spreads = _parse_object_literal_entries(expr)
    return [f["field"] for f in fields]


def _is_collection_create(path: str, method: str, target_entity: str | None) -> bool:
    if method not in {"POST", "PUT"}:
        return False
    segments = [seg for seg in (urlsplit(path).path or "").split("/") if seg]
    if not segments:
        return False
    last = segments[-1]
    if last.startswith(("{", ":")) or last.lower() in ACTION_SEGMENTS:
        return False
    entity, _ = entity_for_segment(last)
    return bool(entity and (not target_entity or entity == target_entity))


def _is_read_endpoint(path: str, method: str) -> bool:
    return method == "GET"


def _analyze_endpoint_static(api: dict, callsites: list[dict], index: SemanticIndex) -> dict:
    """Extract static wrapper, body mutations, caller literals, and response outputs."""
    method = (api.get("method") or "").upper()
    path = api.get("path_template") or "/"
    target_entity = api.get("target_entity")

    wrappers: list[dict] = []
    seen_wrappers: set[tuple[str, str, int]] = set()
    body_mutations: list[dict] = []
    caller_body_fields: list[dict] = []
    body_spreads: list[dict] = []
    outputs: list[dict] = []
    seen_outputs: set[tuple[str, str, str]] = set()
    store_writes: list[dict] = []

    def add_output(entity: str, field: str, response_field: str | None,
                   source: str, evidence_ref: str, *, store_field: str | None = None,
                   wrapper_name: str | None = None):
        key = (entity, field, response_field or "")
        if key in seen_outputs:
            return
        seen_outputs.add(key)
        outputs.append({
            "entity": entity,
            "field": field,
            "response_field": response_field,
            "source": source,
            "store_field": store_field,
            "wrapper": wrapper_name,
            "evidence_refs": [evidence_ref] if evidence_ref else [],
        })

    for cs in callsites:
        asset_id = cs.get("asset_id")
        line = cs.get("line")
        if not asset_id or not isinstance(line, int):
            continue
        call = index.call_at(asset_id, line)
        enclosing = index.enclosing_function(asset_id, line)
        func_name = (
            (enclosing or {}).get("name")
            or (call or {}).get("function_name")
            or cs.get("wrapper")
        )
        if not func_name:
            continue
        params = (enclosing or {}).get("clean_params") or []
        fn_start = (enclosing or {}).get("line") or 0
        fn_end = (enclosing or {}).get("end_line") or (line + 120)
        body_expr = _extract_body_arg(call, method)
        returns_result = index.function_returns_call(asset_id, func_name, line)

        wkey = (asset_id, func_name, line)
        if wkey not in seen_wrappers:
            seen_wrappers.add(wkey)
            wrappers.append({
                "asset_id": asset_id,
                "function_name": func_name,
                "params": params,
                "line": line,
                "function_line": fn_start,
                "body_arg": body_expr,
                "returns_result": returns_result,
                "callsite_id": cs.get("id"),
            })

        # 1. Pre-call body mutations: preserve full dotted property path!
        #    e.g. sendData.projectId = ... -> field="projectId" (top-level)
        #    e.g. startRunData.workflowData.settings = void 0 -> field="workflowData.settings" (nested, never overwrites workflowData!)
        if body_expr and IDENT_RE.match(body_expr):
            prefix = f"{body_expr}."
            for assign in index.assignments_by_function.get((asset_id, func_name)) or []:
                aline = assign.get("line") or 0
                if aline >= line or (fn_start and aline < fn_start):
                    continue
                target = norm_expr(assign.get("target") or "")
                if not target.startswith(prefix):
                    continue
                full_prop = target[len(prefix):]
                segments = full_prop.split(".")
                if not segments or not all(IDENT_RE.match(seg) for seg in segments):
                    continue
                src = norm_expr(assign.get("source") or "")
                assign_guards = [
                    g.get("expr") for g in (assign.get("guards") or [])
                    if isinstance(g, dict) and g.get("expr")
                ]
                body_mutations.append({
                    "body_var": body_expr,
                    "field": full_prop,
                    "top_level_field": segments[0],
                    "is_nested": len(segments) > 1,
                    "is_conditional": bool(assign_guards),
                    "condition_guards": assign_guards,
                    "source_expr": src,
                    "asset_id": asset_id,
                    "function_name": func_name,
                    "line": aline,
                    "evidence_ref": f"{asset_id}:{aline}",
                })

            # 2. Caller-passed object literal fields & spreads when body_expr is a parameter
            #    (including 1-hop local object literal initializers like `const payload = { ...base, name }`)
            if body_expr in params:
                pidx = params.index(body_expr)
                for caller_call in (index.calls_by_callee.get(func_name) or [])[:30]:
                    cargs = caller_call.get("args") or []
                    if pidx >= len(cargs):
                        continue
                    c_asset = caller_call.get("asset_id")
                    c_fn = caller_call.get("function_name")
                    c_line = caller_call.get("line")
                    arg_text = norm_expr(cargs[pidx])
                    obj_expr = arg_text
                    ev_ref = f"{c_asset}:{c_line}"
                    if not obj_expr.startswith("{") and IDENT_RE.match(obj_expr) and c_asset and c_fn:
                        inits = index.find_variable_init(c_asset, c_fn, obj_expr, before_line=c_line)
                        if inits:
                            init_src = norm_expr(inits[-1].get("source") or "")
                            if init_src.startswith("{"):
                                obj_expr = init_src
                                ev_ref = f"{c_asset}:{inits[-1].get('line') or c_line}"
                    parsed_fields, parsed_spreads = _parse_object_literal_entries(obj_expr)
                    for pf in parsed_fields:
                        caller_body_fields.append({
                            "field": pf["field"],
                            "value_expr": pf["value_expr"],
                            "order": pf["order"],
                            "source_expr": obj_expr[:160],
                            "asset_id": c_asset,
                            "caller": c_fn,
                            "line": c_line,
                            "evidence_ref": ev_ref,
                        })
                    for sp in parsed_spreads:
                        body_spreads.append({
                            "spread_expr": sp,
                            "asset_id": c_asset,
                            "caller": c_fn,
                            "line": c_line,
                            "evidence_ref": ev_ref,
                        })

        # 3. Direct store write inside wrapper (e.g. currentProject.value = await getProject(...))
        for assign in index.assignments_by_function.get((asset_id, func_name)) or []:
            aline = assign.get("line") or 0
            if abs(aline - line) <= 3:
                leaf = field_leaf(assign.get("target") or "")
                if leaf:
                    store_writes.append({
                        "store_field": leaf,
                        "target": norm_expr(assign.get("target")),
                        "asset_id": asset_id,
                        "function_name": func_name,
                        "line": aline,
                        "evidence_ref": f"{asset_id}:{aline}",
                    })

        # 4. Response property usage in wrapper itself (const res = await http(...); res.id)
        for decl in index.declarations_by_function.get((asset_id, func_name)) or []:
            dline = decl.get("line") or 0
            if abs(dline - line) <= 3 and decl.get("name"):
                res_var = decl["name"]
                for read in index.find_property_reads_of(asset_id, func_name, res_var, after_line=dline):
                    prop = read["property"]
                    ent, _ = infer_entity_from_field_generic(prop)
                    if ent:
                        add_output(
                            ent, "id", prop, "static_response_usage",
                            f"{asset_id}:{read['line']}", wrapper_name=func_name,
                        )
                    elif prop == "id" and target_entity and target_entity != "Unknown":
                        add_output(
                            target_entity, "id", "id", "static_response_usage",
                            f"{asset_id}:{read['line']}", wrapper_name=func_name,
                        )

        # 5. Response property usage & store writes in CALLERS of wrapper (if wrapper returns HTTP result)
        if returns_result:
            # A collection POST or GET that returns result naturally outputs its target entity
            if target_entity and target_entity != "Unknown":
                if _is_collection_create(path, method, target_entity):
                    add_output(
                        target_entity, "id", "id", "static_create_return",
                        f"{asset_id}:{line}", wrapper_name=func_name,
                    )
                elif _is_read_endpoint(path, method):
                    add_output(
                        target_entity, "id", "id", "static_query_return",
                        f"{asset_id}:{line}", wrapper_name=func_name,
                    )

            for caller_call in (index.calls_by_callee.get(func_name) or [])[:40]:
                c_asset = caller_call.get("asset_id")
                c_fn = caller_call.get("function_name")
                c_line = caller_call.get("line")
                if not c_asset or not c_fn or not isinstance(c_line, int):
                    continue
                # Check if caller assigns wrapper call result into a variable or store field
                res_vars = []
                for decl in index.declarations_by_function.get((c_asset, c_fn)) or []:
                    if abs((decl.get("line") or 0) - c_line) <= 2 and decl.get("name"):
                        if func_name in (decl.get("init") or ""):
                            res_vars.append((decl["name"], decl.get("line") or c_line))
                for assign in index.assignments_by_function.get((c_asset, c_fn)) or []:
                    if abs((assign.get("line") or 0) - c_line) <= 2 and func_name in (assign.get("source") or ""):
                        tgt = norm_expr(assign.get("target") or "")
                        if IDENT_RE.match(tgt):
                            res_vars.append((tgt, assign.get("line") or c_line))
                        else:
                            leaf = field_leaf(tgt)
                            if leaf:
                                store_writes.append({
                                    "store_field": leaf,
                                    "target": tgt,
                                    "asset_id": c_asset,
                                    "function_name": c_fn,
                                    "line": assign.get("line") or c_line,
                                    "evidence_ref": f"{c_asset}:{assign.get('line') or c_line}",
                                })
                                if target_entity and target_entity != "Unknown":
                                    add_output(
                                        target_entity, "id", "id", "static_store_assignment",
                                        f"{c_asset}:{assign.get('line') or c_line}",
                                        store_field=leaf, wrapper_name=func_name,
                                    )

                for res_var, var_line in res_vars:
                    # Check if res_var is appended/assigned to a store ref (e.g. myProjects.value = [...myProjects.value, newProject])
                    for assign in index.assignments_by_function.get((c_asset, c_fn)) or []:
                        if (assign.get("line") or 0) > var_line:
                            if re.search(rf"\b{re.escape(res_var)}\b", assign.get("source") or ""):
                                leaf = field_leaf(assign.get("target") or "")
                                if leaf and leaf != res_var:
                                    store_writes.append({
                                        "store_field": leaf,
                                        "target": norm_expr(assign.get("target")),
                                        "asset_id": c_asset,
                                        "function_name": c_fn,
                                        "line": assign.get("line"),
                                        "evidence_ref": f"{c_asset}:{assign.get('line')}",
                                    })
                    # Check property reads on res_var (e.g. response.executionId)
                    for read in index.find_property_reads_of(c_asset, c_fn, res_var, after_line=var_line):
                        prop = read["property"]
                        ent, _ = infer_entity_from_field_generic(prop)
                        if ent:
                            add_output(
                                ent, "id", prop, "static_response_usage",
                                f"{c_asset}:{read['line']}", wrapper_name=func_name,
                            )
                        elif prop == "id" and target_entity and target_entity != "Unknown":
                            add_output(
                                target_entity, "id", "id", "static_response_usage",
                                f"{c_asset}:{read['line']}", wrapper_name=func_name,
                            )

    return {
        "wrappers": wrappers,
        "body_mutations": body_mutations,
        "caller_body_fields": caller_body_fields,
        "body_spreads": body_spreads,
        "outputs": outputs,
        "store_writes": store_writes,
    }


def enrich_object_bindings_with_static(bindings: dict, callsites: list[dict],
                                       semantic_docs: list[dict] | None = None,
                                       *, index: SemanticIndex | None = None,
                                       endpoint_rows: dict[str, dict] | None = None) -> dict:
    """Enrich an ``object_bindings`` payload using static AST analysis.

    Returns a new enriched bindings dict containing:
    - Updated ``objects`` fields from pre-call body mutations and caller body literals
    - Per-API ``wrappers``, ``outputs``, ``body_mutations``, ``store_writes``
    - Top-level ``relations`` (entity-to-entity dependencies inferred statically)
    """
    if index is None:
        index = SemanticIndex(semantic_docs or [])
    if not index.docs:
        return bindings

    callsite_by_id = {item["id"]: item for item in callsites or [] if item.get("id")}
    enriched_apis = []
    relations: list[dict] = []
    seen_relations: set[tuple[str, str, str, str]] = set()

    for raw_api in bindings.get("apis") or []:
        api = dict(raw_api)
        objects = [
            {**obj, "fields": [dict(f) for f in obj.get("fields") or []]}
            for obj in api.get("objects") or []
        ]
        api["objects"] = objects
        target_obj = next((o for o in objects if o.get("role") == "target"), None)
        ep_row = (endpoint_rows or {}).get(api.get("endpoint_id")) or {}
        cs_ids = api.get("callsites") or ep_row.get("callsites_json") or ep_row.get("callsites") or []
        api_callsites = [callsite_by_id[cid] for cid in cs_ids if cid in callsite_by_id]

        static_info = _analyze_endpoint_static(api, api_callsites, index)
        api["wrappers"] = static_info["wrappers"]
        api["outputs"] = static_info["outputs"]
        api["body_mutations"] = static_info["body_mutations"]
        api["caller_body_fields"] = static_info["caller_body_fields"]
        api["body_spreads"] = static_info["body_spreads"]
        api["store_writes"] = static_info["store_writes"]

        # Merge pre-call body mutations into bound objects (skip nested sub-property
        # mutations like `workflowData.settings = void 0` from overwriting parent entity fields)
        for mut in static_info["body_mutations"]:
            if mut.get("is_nested"):
                continue
            fname = mut["field"]
            if _is_control_field(fname):
                continue
            ent_hint, _ = infer_entity_from_field_generic(fname)
            if ent_hint and target_obj:
                obj = _related_object(objects, ent_hint, target_obj["entity"])
                field_name = "id" if fname.lower().endswith(("id", "uuid", "key")) else fname
                _add_field(
                    obj, name=field_name, source="static_body_mutation",
                    source_name=fname, confidence="high", required="declared",
                    value_kind=mut["source_expr"], evidence=[mut["evidence_ref"]],
                )
            elif target_obj:
                _add_field(
                    target_obj, name=fname, source="static_body_mutation",
                    source_name=fname, confidence="medium", required="declared",
                    value_kind=mut["source_expr"], evidence=[mut["evidence_ref"]],
                )

        # Merge caller object literal keys into bound objects
        seen_caller_fields = set()
        for cf in static_info["caller_body_fields"]:
            fname = cf["field"]
            if fname in seen_caller_fields or _is_control_field(fname):
                continue
            seen_caller_fields.add(fname)
            ent_hint, _ = infer_entity_from_field_generic(fname)
            if ent_hint and target_obj:
                obj = _related_object(objects, ent_hint, target_obj["entity"])
                field_name = "id" if fname.lower().endswith(("id", "uuid", "key")) else fname
                _add_field(
                    obj, name=field_name, source="static_caller_body",
                    source_name=fname, confidence="high", required="declared",
                    value_kind=cf["source_expr"], evidence=[cf["evidence_ref"]],
                )
            elif target_obj:
                _add_field(
                    target_obj, name=fname, source="static_caller_body",
                    source_name=fname, confidence="medium", required="declared",
                    value_kind=cf["source_expr"], evidence=[cf["evidence_ref"]],
                )

        # Derive inter-object relations from input -> output bindings
        target_ent = api.get("target_entity")
        out_entities = {o["entity"] for o in static_info["outputs"] if o.get("entity")}
        if target_ent and target_ent != "Unknown":
            for obj in objects:
                if obj["entity"] in {target_ent, "Unknown"}:
                    continue
                for field in obj.get("fields") or []:
                    if field["name"] == "id":
                        rkey = (target_ent, obj["entity"], "requires_parent", api.get("endpoint_id") or "")
                        if rkey not in seen_relations:
                            seen_relations.add(rkey)
                            relations.append({
                                "from_entity": target_ent,
                                "to_entity": obj["entity"],
                                "kind": "requires_parent",
                                "via_field": field.get("source_name") or field["name"],
                                "endpoint": f"{api.get('method')} {api.get('path_template')}",
                                "endpoint_id": api.get("endpoint_id"),
                                "evidence_refs": field.get("evidence_refs") or [],
                            })
            # Output entity produced from target entity (e.g. POST /workflows/{id}/run -> Execution)
            for out in static_info["outputs"]:
                out_ent = out.get("entity")
                if out_ent and out_ent != target_ent:
                    rkey = (out_ent, target_ent, "produced_from", api.get("endpoint_id") or "")
                    if rkey not in seen_relations:
                        seen_relations.add(rkey)
                        relations.append({
                            "from_entity": out_ent,
                            "to_entity": target_ent,
                            "kind": "produced_from",
                            "via_field": out.get("response_field") or out.get("field"),
                            "endpoint": f"{api.get('method')} {api.get('path_template')}",
                            "endpoint_id": api.get("endpoint_id"),
                            "evidence_refs": out.get("evidence_refs") or [],
                        })

        if any(obj["fields"] for obj in objects):
            api["unknowns"] = [
                u for u in api.get("unknowns") or []
                if u != "已推断实体，但没有找到明确的字段绑定"
            ]
        enriched_apis.append(api)

    with_fields = sum(1 for item in enriched_apis if any(obj["fields"] for obj in item["objects"]))
    with_outputs = sum(1 for item in enriched_apis if item.get("outputs"))
    summary = dict(bindings.get("summary") or {})
    summary["with_field_bindings"] = with_fields
    summary["with_static_outputs"] = with_outputs
    summary["object_relations"] = len(relations)

    return {
        **bindings,
        "summary": summary,
        "apis": enriched_apis,
        "relations": relations,
    }
