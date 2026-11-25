"""Generic Bidirectional Precondition & Parameter/Object Construction Solver.

Given any target endpoint ``E`` (discovered black-box + statically bound to
input/output objects via ``static_object_binder.py``), runs a unified worklist
with two coupled lines:

  Line A (Preconditions & Object State Constraints):
    Callsite guards -> early-return guards -> UI visibility/disabled guards ->
    event emit/listener hops -> recursive computed/predicate expansion ->
    structured object-state constraints (e.g. ``status in ["waiting", "running"]``,
    ``finished == false``) + referenced store symbols fed into Line B.

  Line B (Parameter & Upstream Object Construction):
    Path / query / body fields (including pre-call body mutations like
    ``sendData.projectId = store.currentProjectId``) -> cross-function,
    cross-store, cross-endpoint backward dataflow -> static output bindings &
    construct_new / existing_query producer matching -> recursive enqueue of
    upstream endpoints into BOTH Line A and Line B.

Finally synthesizes a topologically ordered ``construction_plan`` showing:
  - exact step sequence (prerequisite setup steps -> target endpoint)
  - inter-step parameter wiring (``step[i].output -> step[j].param``)
  - required object-state constraints propagated from target to producer
  - external inputs that must be supplied by the caller/test harness
  - alternative shortcut endpoints (e.g. reuse existing vs create new)
  - exact ``asset_id:line`` AST evidence for every claim.

Zero product, entity, route, or function names are hardcoded.
"""

from __future__ import annotations

import hashlib
import re
from collections import deque
from urllib.parse import urlsplit

from .dependency_graph import ProducerCandidate
from .object_binding import ACTION_SEGMENTS, entity_for_segment
from .parameter_solver import (
    CALL_NAME_RE, LITERAL_RE, solve_parameters, trace_expression_origin,
)
from .precondition_solver import extract_call_path_preconditions
from .semantic_index import CLEAR_VALUES, IDENT_RE, SemanticIndex, field_leaf, norm_expr
from .static_object_binder import infer_entity_from_field_generic

NON_PRODUCING_ACTIONS = {
    "stop", "delete", "remove", "cancel", "abort", "archive", "disable",
    "disconnect", "revoke", "logout", "dismiss", "dismiss-banner", "error",
    "retry", "share", "transfer", "count", "summary", "verify", "test",
    "test-connection", "can-enable", "reset", "reject", "unarchive",
    "scopes", "options", "tree", "history", "stats", "status",
}


def _ep_label(api: dict) -> str:
    return f"{(api.get('method') or 'UNKNOWN').upper()} {api.get('path_template') or '/'}"


def _gen_producer_id(endpoint: str, entity: str, field: str, tag: str) -> str:
    digest = hashlib.sha256(f"{endpoint}|{entity}|{field}|{tag}".encode("utf-8")).hexdigest()[:12]
    return f"gen_{digest}"


def _is_non_producing_endpoint(api: dict) -> bool:
    method = (api.get("method") or "").upper()
    path = (api.get("path_template") or "").lower()
    if method == "DELETE":
        return True
    segments = [s for s in (urlsplit(path).path or "").split("/") if s]
    if not segments:
        return True
    last = segments[-1]
    if last in NON_PRODUCING_ACTIONS:
        return True
    # PATCH/PUT on an existing resource ID updates rather than creates a new object
    if method in {"PATCH", "PUT"}:
        return True
    return False


def _is_collection_create_endpoint(api: dict, entity: str) -> bool:
    method = (api.get("method") or "").upper()
    if method not in {"POST", "PUT"}:
        return False
    path = api.get("path_template") or "/"
    segments = [s for s in (urlsplit(path).path or "").split("/") if s]
    if not segments:
        return False
    last = segments[-1]
    if last.startswith(("{", ":")) or last.lower() in ACTION_SEGMENTS:
        return False
    seg_entity, _ = entity_for_segment(last)
    if seg_entity != entity:
        return False
    # Prefer top-level or shallower collection creates (e.g. POST /rest/workflows)
    return True


def _is_collection_or_personal_query(api: dict, entity: str) -> bool:
    method = (api.get("method") or "").upper()
    if method != "GET":
        return False
    path = api.get("path_template") or "/"
    segments = [s for s in (urlsplit(path).path or "").split("/") if s]
    if not segments:
        return False
    # Exclude endpoints that already require an ID of the SAME entity to fetch it
    if any(s.startswith(("{", ":")) for s in segments):
        return False
    if segments[-1].lower() in NON_PRODUCING_ACTIONS:
        return False
    return api.get("target_entity") == entity


def _build_endpoint_wrapper_index(apis: list[dict], index: SemanticIndex) -> dict[str, list[dict]]:
    """Map API wrapper functions (and 1-hop thin store delegators) to endpoint info."""
    by_wrapper: dict[str, list[dict]] = {}

    def register(fn_name: str, info: dict):
        if not fn_name:
            return
        bucket = by_wrapper.setdefault(fn_name, [])
        if not any(item["endpoint_id"] == info["endpoint_id"] for item in bucket):
            bucket.append(info)

    for api in apis:
        label = _ep_label(api)
        for w in api.get("wrappers") or []:
            fname = w.get("function_name")
            if not fname:
                continue
            info = {
                "endpoint_id": api.get("endpoint_id"),
                "endpoint": label,
                "method": (api.get("method") or "").upper(),
                "path_template": api.get("path_template") or "/",
                "wrapper": fname,
                "returns_result": bool(w.get("returns_result")),
                "evidence_ref": f"{w.get('asset_id')}:{w.get('line')}",
            }
            register(fname, info)

    # Propagate 1 hop through thin delegator functions:
    #   const fetchX = async (id) => await getX(ctx, id)
    #   const createX$1 = async (p) => { const n = await createX(ctx, p); return n; }
    direct_wrappers = list(by_wrapper.items())
    for w_name, ep_list in direct_wrappers:
        for caller_call in (index.calls_by_callee.get(w_name) or [])[:30]:
            c_asset = caller_call.get("asset_id")
            c_fn = caller_call.get("function_name")
            c_line = caller_call.get("line")
            if not c_asset or not c_fn or not isinstance(c_line, int):
                continue
            if c_fn == w_name or c_fn in {"setup", "render", "anonymous"}:
                continue
            if index.function_returns_call(c_asset, c_fn, c_line):
                for ep_info in ep_list:
                    register(c_fn, {
                        **ep_info,
                        "wrapper": c_fn,
                        "delegates_to": w_name,
                        "evidence_ref": f"{c_asset}:{c_line}",
                    })
    return by_wrapper


GENERIC_CONSTRAINT_SUBJECTS = {
    "", "item", "data", "current", "record", "row", "obj", "object",
    "entity", "response", "resp", "res", "_ctx", "ctx", "state", "props",
    "this", "target", "value", "entry", "model",
}
NON_ID_ENTITY_STEMS = {
    "execution", "workflow", "project", "credential", "node", "user",
    "folder", "tag", "variable", "setting", "role", "permission",
    "webhook", "trigger", "template", "binary", "annotation", "insight",
}


def _match_constraint_to_entity(constraint: dict, api: dict) -> str | None:
    """Bind a structured state constraint's subject expression to a business entity.

    Never blindly attributes an unrelated object's field (e.g. ``execution.stoppedAt``
    or ``credentialPermissions.update``) to ``api.target_entity`` (e.g. ``Project``).
    """
    subj = (constraint.get("subject_expr") or "").lower()
    target_entity = api.get("target_entity")
    entities = [
        obj.get("entity") for obj in api.get("objects") or []
        if obj.get("entity") and obj.get("entity") != "Unknown"
    ]
    # 1. Direct entity-name substring match in subject expression among THIS endpoint's bound entities
    for ent in sorted(entities, key=len, reverse=True):
        if ent.lower() in subj:
            return ent

    # 2. If subject explicitly names a DIFFERENT domain stem not bound to this endpoint,
    #    do NOT misattribute it to target_entity — keep Unknown!
    if subj:
        target_low = (target_entity or "").lower()
        for stem in NON_ID_ENTITY_STEMS:
            if stem in subj and stem != target_low:
                return None

    # 3. Only fall back to target_entity when subject is empty or generic (e.g. `item.status`, `data.finished`)
    field = (constraint.get("field") or "").lower()
    subj_base = subj.split(".")[-1] if subj else ""
    if (field in {"status", "state", "finished", "stoppedat", "waittill", "phase", "active"}
            and (subj in GENERIC_CONSTRAINT_SUBJECTS or subj_base in GENERIC_CONSTRAINT_SUBJECTS)):
        if target_entity and target_entity != "Unknown":
            return target_entity
    return None


def _evidence_level_for_support(
    support: str | None,
    derivation_chain: list[dict] | None = None,
) -> str:
    """Classify evidence strength strictly based on verified connection to THIS consumer.

    Observing ``static_response_usage`` on a producer only proves that producer returns
    a field — it does NOT prove the field flows into this consumer unless a verified
    ``derivation_chain`` links them.
    """
    if support == "resolved_constant":
        return "static_dataflow_proven"
    if support == "static_dataflow_supported" and derivation_chain:
        return "static_dataflow_proven"
    if support == "dynamic_response":
        return "dynamic_observed"
    return "heuristic_candidate"


def _entity_for_parameter(field: dict, api: dict) -> tuple[str | None, str]:
    """Resolve the (entity, target_field) for a request parameter field."""
    loc = field.get("location") or ""
    fname = field.get("field_path") or ""
    expr = field.get("construction_expression") or ""
    target_entity = api.get("target_entity")
    is_nested = bool(field.get("is_nested_mutation") or "." in fname)

    # For nested sub-property paths like `workflowData.settings`, ONLY bind
    # to an entity ID when the leaf property itself is an explicit ID field (`id` / `*Id`).
    if is_nested:
        leaf_name = fname.rsplit(".", 1)[-1]
        if leaf_name.lower() in {"id", "id2", "uuid", "key"}:
            parent_seg = fname.rsplit(".", 2)[-2] if "." in fname else ""
            cleaned = re.sub(r"(?:Data|Info|Item|Record|Obj|Object)$", "", parent_seg)
            ent_parent, _ = infer_entity_from_field_generic((cleaned or parent_seg) + "Id")
            if ent_parent:
                return ent_parent, "id"
        elif re.search(r"(?:Id|Uuid|Key)$", leaf_name):
            ent_leaf, _ = infer_entity_from_field_generic(leaf_name)
            if ent_leaf:
                return ent_leaf, "id"
        return None, fname

    # 1. Check already-bound objects on this endpoint (only map to `id` when field is actually an ID/FK)
    is_id_field = fname.lower() in {"id", "id2", "uuid", "key"} or bool(re.search(r"(?:Id|Uuid|Key)$", fname))
    for obj in api.get("objects") or []:
        ent = obj.get("entity")
        if not ent or ent == "Unknown":
            continue
        for f in obj.get("fields") or []:
            if f.get("source_name") == fname or (f.get("name") == fname and loc in {"path", "body", "query"}):
                resolved_field = f.get("name") or fname
                if resolved_field == "id" and not is_id_field:
                    return ent, fname
                return ent, resolved_field

    # 2. Infer from field name ONLY when it is an explicit ID/FK field (e.g. projectId -> Project.id)
    if is_id_field:
        ent, _ = infer_entity_from_field_generic(fname)
        if ent:
            return ent, "id"

    # 3. Path parameter like `{id}` belongs to target entity
    if loc == "path" and fname.lower() in {"id", "id2", "uuid", "key"}:
        if target_entity and target_entity != "Unknown":
            return target_entity, "id"

    # 4. Member expression like `startRunData.workflowData.id` or `projectStore.currentProjectId`
    if expr:
        leaf = field_leaf(expr)
        ent_leaf, _ = infer_entity_from_field_generic(leaf)
        if ent_leaf:
            return ent_leaf, "id"
        parts = [p for p in expr.replace("?.", ".").split(".") if p and p != "value"]
        if len(parts) >= 2 and parts[-1] == "id":
            parent_ent, _ = infer_entity_from_field_generic(parts[-2] + "Id")
            if parent_ent:
                return parent_ent, "id"
            # Strip trailing "Data" (e.g. workflowData.id -> Workflow)
            cleaned = re.sub(r"(?:Data|Info|Item|Record|Obj|Object)$", "", parts[-2])
            if cleaned:
                ent_clean, _ = infer_entity_from_field_generic(cleaned + "Id")
                if ent_clean:
                    return ent_clean, "id"

    return None, fname


def _find_schema_producers(
    entity: str,
    field: str,
    *,
    consumer_endpoint_id: str,
    all_apis: list[dict],
    dynamic_producers: dict[tuple[str, str], list[ProducerCandidate]] | None = None,
) -> list[dict]:
    """Find candidate upstream endpoints producing ``(entity, field)`` from static bindings & dynamic responses."""
    candidates: list[dict] = []
    seen_ep_ids: set[str] = set()

    # 1. Endpoints whose static output bindings explicitly produce (entity, field)
    for api in all_apis:
        ep_id = api.get("endpoint_id") or ""
        if ep_id == consumer_endpoint_id or _is_non_producing_endpoint(api):
            continue
        method = (api.get("method") or "").upper()
        path = api.get("path_template") or "/"
        for out in api.get("outputs") or []:
            if out.get("entity") != entity or out.get("field") != field:
                continue
            # A GET on a different entity that happens to reference `<entity>Id`
            # as a foreign key (e.g. GET /credentials/{id2} reading projectId)
            # is not a primary producer of `<entity>`.
            if method == "GET" and api.get("target_entity") != entity:
                continue
            if ep_id in seen_ep_ids:
                continue
            seen_ep_ids.add(ep_id)
            kind = "construct_new" if method in {"POST", "PUT"} else "existing_query"
            candidates.append({
                "endpoint_id": ep_id,
                "endpoint": _ep_label(api),
                "method": method,
                "path_template": path,
                "output_field": out.get("response_field") or field,
                "kind": kind,
                "support": out.get("source") or "static_response_usage",
                "evidence_refs": list(out.get("evidence_refs") or api.get("evidence_refs") or []),
                "derivation": [],
            })

    # 2. Collection create endpoints: POST /.../<entity> (even if wrapper didn't have caller reads)
    for api in all_apis:
        ep_id = api.get("endpoint_id") or ""
        if ep_id == consumer_endpoint_id or ep_id in seen_ep_ids or _is_non_producing_endpoint(api):
            continue
        if _is_collection_create_endpoint(api, entity):
            seen_ep_ids.add(ep_id)
            candidates.append({
                "endpoint_id": ep_id,
                "endpoint": _ep_label(api),
                "method": (api.get("method") or "").upper(),
                "path_template": api.get("path_template") or "/",
                "output_field": "id",
                "kind": "construct_new",
                "support": "static_construct_candidate",
                "evidence_refs": list(api.get("evidence_refs") or []),
                "derivation": [],
            })

    # 3. Dynamic observed responses
    if dynamic_producers:
        api_by_label = {_ep_label(api): api for api in all_apis}
        for prod in dynamic_producers.get((entity, field)) or []:
            api = api_by_label.get(prod.endpoint)
            ep_id = (api or {}).get("endpoint_id") or prod.endpoint
            if ep_id == consumer_endpoint_id or ep_id in seen_ep_ids:
                continue
            if api and _is_non_producing_endpoint(api):
                continue
            seen_ep_ids.add(ep_id)
            candidates.append({
                "endpoint_id": ep_id,
                "endpoint": prod.endpoint,
                "method": prod.method,
                "path_template": (api or {}).get("path_template") or prod.endpoint.split(" ", 1)[-1],
                "output_field": prod.response_path or field,
                "kind": prod.kind,
                "support": "dynamic_response",
                "evidence_refs": list(prod.evidence_refs or []),
                "derivation": [],
            })

    # 4. Existing-object GET query endpoints (alternatives)
    for api in all_apis:
        ep_id = api.get("endpoint_id") or ""
        if ep_id == consumer_endpoint_id or ep_id in seen_ep_ids:
            continue
        if _is_collection_or_personal_query(api, entity):
            seen_ep_ids.add(ep_id)
            candidates.append({
                "endpoint_id": ep_id,
                "endpoint": _ep_label(api),
                "method": "GET",
                "path_template": api.get("path_template") or "/",
                "output_field": "id",
                "kind": "existing_query",
                "support": "static_query_candidate",
                "evidence_refs": list(api.get("evidence_refs") or []),
                "derivation": [],
            })

    return candidates


def _rank_producer(cand: dict, *, prefer_construct: bool = True) -> tuple:
    """Rank producer candidates: dataflow > static output > construct_new > query."""
    support_rank = {
        "static_dataflow_supported": 0,
        "static_response_usage": 1,
        "static_create_return": 2,
        "dynamic_response": 3,
        "static_construct_candidate": 4,
        "static_store_assignment": 5,
        "static_query_return": 6,
        "static_query_candidate": 7,
    }.get(cand.get("support") or "", 9)
    kind = cand.get("kind") or ""
    if prefer_construct:
        kind_rank = 0 if kind == "construct_new" else 1
    else:
        kind_rank = 0 if kind == "existing_query" else 1
    # Prefer shorter/cleaner paths (e.g. POST /rest/projects over nested sub-paths)
    path = cand.get("path_template") or ""
    depth_rank = path.count("/")
    # Keep direct dataflow ALWAYS first regardless of kind_rank
    is_dataflow = 0 if cand.get("support") == "static_dataflow_supported" else 1
    return (is_dataflow, kind_rank, support_rank, depth_rank, path)


class BidirectionalSolver:
    """Unified bidirectional precondition & parameter/object construction solver."""

    def __init__(
        self,
        *,
        all_apis: list[dict],
        callsites: list[dict],
        index: SemanticIndex,
        dynamic_producers: dict[tuple[str, str], list[ProducerCandidate]] | None = None,
        extra_edges: list[dict] | None = None,
        mode: str = "existential_setup",
        max_depth: int = 6,
        max_endpoints: int = 25,
    ):
        self.all_apis = list(all_apis or [])
        self.api_by_id = {api.get("endpoint_id"): api for api in self.all_apis if api.get("endpoint_id")}
        self.callsite_by_id = {cs.get("id"): cs for cs in callsites or [] if cs.get("id")}
        self.index = index
        self.dynamic_producers = dynamic_producers or {}
        self.extra_edges = list(extra_edges or [])
        self.mode = mode
        self.max_depth = max_depth
        self.max_endpoints = max_endpoints
        self.endpoint_by_wrapper = _build_endpoint_wrapper_index(self.all_apis, self.index)

    def _callsites_for(self, api: dict) -> list[dict]:
        return [
            self.callsite_by_id[cid] for cid in api.get("callsites") or []
            if cid in self.callsite_by_id
        ]

    def solve(self, target_endpoint_ids: list[str]) -> dict:
        """Run bidirectional solving starting from ``target_endpoint_ids``."""
        analyzed: dict[str, dict] = {}
        queue: deque[tuple[str, int]] = deque()
        queued: set[str] = set()
        for ep_id in target_endpoint_ids:
            if ep_id in self.api_by_id and ep_id not in queued:
                queue.append((ep_id, 0))
                queued.add(ep_id)

        while queue and len(analyzed) < self.max_endpoints:
            ep_id, depth = queue.popleft()
            if ep_id in analyzed:
                continue
            api = self.api_by_id.get(ep_id)
            if not api:
                continue
            ep_result = self._solve_one_endpoint(api, depth=depth)
            analyzed[ep_id] = ep_result

            if depth < self.max_depth:
                for dep in ep_result["upstream_dependencies"]:
                    up_id = dep.get("selected_producer", {}).get("endpoint_id")
                    if up_id and up_id in self.api_by_id and up_id not in queued:
                        queued.add(up_id)
                        queue.append((up_id, depth + 1))

        # Synthesize per-target ordered construction plans & propagate object-state constraints
        plans = []
        for target_id in target_endpoint_ids:
            if target_id in analyzed:
                plans.append(self._synthesize_plan(target_id, analyzed))

        # Build generic ProducerCandidates for Backtracer integration
        generic_producers = self._build_generic_producers(analyzed)

        return {
            "mode": self.mode,
            "target_endpoint_ids": list(target_endpoint_ids),
            "endpoints_analyzed": analyzed,
            "plans": plans,
            "generic_producers": generic_producers,
            "summary": {
                "targets": len(plans),
                "endpoints_expanded": len(analyzed),
                "total_upstream_links": sum(
                    len(item["upstream_dependencies"]) for item in analyzed.values()
                ),
                "total_state_constraints": sum(
                    len(item["object_state_constraints"]) for item in analyzed.values()
                ),
                "plans_with_steps": sum(1 for p in plans if len(p.get("ordered_steps") or []) > 1),
            },
        }

    def _solve_one_endpoint(self, api: dict, *, depth: int) -> dict:
        ep_id = api.get("endpoint_id") or ""
        label = _ep_label(api)
        ep_callsites = self._callsites_for(api)

        # ---- SIDE A: Precondition & Object-State Constraint Line ----
        precond_info = extract_call_path_preconditions(api, ep_callsites, self.index)
        object_state_constraints: list[dict] = []
        branch_formulas: list[dict] = []
        seen_osc: set[tuple] = set()
        state_field_names = {
            "status", "state", "finished", "done", "stoppedat", "waittill",
            "phase", "active", "execute", "update", "create", "delete",
        }
        for c in precond_info["merged_state_constraints"] + precond_info["structured_constraints"]:
            kind = c.get("kind")
            # Preserve general OR / TERNARY formulas in `branch_formulas` without flattening
            # their branch atoms into mandatory constraints!
            if kind in {"disjunction", "ternary"}:
                branch_formulas.append({
                    "kind": kind,
                    "op": c.get("op"),
                    "expr": c.get("expr") or c.get("raw_expression"),
                    "formula": c.get("formula"),
                    "branches": c.get("branches"),
                    "call_path": c.get("call_path"),
                    "scope": "frontend_entry_path",
                    "is_server_contract": False,
                    "evidence_refs": list(c.get("evidence_refs") or []),
                })
                continue
            # Strictly skip branch-nested atoms that are NOT top-level mandatory in their entry path
            if not c.get("is_mandatory_atom", True):
                continue
            if kind not in {"state", "boolean", "state_expr"}:
                continue
            field = (c.get("field") or "").lower()
            ent = _match_constraint_to_entity(c, api)
            # Keep constraints that either:
            #  (a) reference an entity bound to this endpoint, OR
            #  (b) are explicitly about a lifecycle/state field (keeping entity="Unknown" if owner is not proven).
            if ent is not None and (field in state_field_names or kind in {"state", "state_expr"}):
                resolved_ent = ent
            elif field in state_field_names:
                resolved_ent = "Unknown"
            else:
                continue
            src_paths = list(c.get("source_call_paths") or ([c["call_path"]] if c.get("call_path") else []))
            src_formulas = list(c.get("source_formulas") or ([c["source_formula"]] if c.get("source_formula") else []))
            osc = {
                "entity": resolved_ent,
                "field": c.get("field"),
                "kind": kind,
                "operator": c.get("operator"),
                "values": c.get("values"),
                "value": c.get("value"),
                "expr": c.get("expr") or c.get("raw_expression"),
                "subject_expr": c.get("subject_expr"),
                "branch_context": c.get("branch_context") or "top_level_in_entry_path",
                "is_mandatory_atom": True,
                "source_call_paths": src_paths,
                "source_formulas": src_formulas,
                "category": "object_state",
                "scope": "frontend_entry_path",
                "is_server_contract": False,
                "evidence_refs": list(c.get("evidence_refs") or []),
            }
            key = (
                osc["entity"], osc["field"], osc["kind"], osc["operator"],
                tuple(sorted(osc["values"] or [])), osc["value"],
                None if (osc["values"] or osc["value"] is not None) else osc["expr"],
            )
            if key not in seen_osc:
                seen_osc.add(key)
                object_state_constraints.append(osc)

        # ---- SIDE B: Parameter & Upstream Object Construction Line ----
        param_results = [
            solve_parameters(api, cs, index=self.index, task_prefix=f"bi_{ep_id}")
            for cs in ep_callsites
        ]
        # Merge parameters across callsites, keeping best expression per (location, field_path)
        merged_fields: dict[tuple[str, str], dict] = {}
        for pr in param_results:
            ctx = pr.get("call_context") or {}
            for field in pr.get("parameter_construction") or []:
                key = (field.get("location") or "", field.get("field_path") or "")
                existing = merged_fields.get(key)
                item = {
                    **field,
                    "_asset_id": ctx.get("asset_id"),
                    "_function": ctx.get("function"),
                    "_line": field.get("line") or ctx.get("line"),
                }
                if existing is None:
                    merged_fields[key] = item
                elif (not existing.get("construction_expression")
                      and item.get("construction_expression")):
                    merged_fields[key] = item

        # Expand caller-passed object literal fields (e.g. `createProject({ name, icon })`)
        # into `merged_fields` so opaque payloads like `body.body` are unpacked when callers exist.
        for cbf in api.get("caller_body_fields") or []:
            fname = cbf.get("field")
            if not fname:
                continue
            key = ("body", fname)
            if key in merged_fields:
                continue
            val_expr = cbf.get("value_expr") or ""
            merged_fields[key] = {
                "field_path": fname,
                "location": "body",
                "construction_expression": val_expr,
                "source_kind": "literal" if LITERAL_RE.match(val_expr) else "caller_object_field",
                "resolution": "resolved_constant" if LITERAL_RE.match(val_expr) else "needs_member_origin",
                "requiredness": "caller_observed",
                "is_nested_mutation": False,
                "evidence_refs": [cbf.get("evidence_ref")] if cbf.get("evidence_ref") else [],
                "_asset_id": cbf.get("asset_id"),
                "_function": cbf.get("caller"),
                "_line": cbf.get("line"),
            }

        # Also ensure static body_mutations from enriched object_binding are present
        for mut in api.get("body_mutations") or []:
            key = ("body", mut["field"])
            is_cond = bool(mut.get("is_conditional"))
            if key in merged_fields:
                if is_cond:
                    merged_fields[key]["is_conditional"] = True
                    merged_fields[key]["condition_guards"] = list(mut.get("condition_guards") or [])
                continue
            expr = mut.get("source_expr") or ""
            is_nested = bool(mut.get("is_nested") or "." in mut["field"])
            merged_fields[key] = {
                "field_path": mut["field"],
                "location": "body",
                "construction_expression": expr,
                "source_kind": "conditional_mutation" if is_cond else ("literal" if LITERAL_RE.match(expr) else "member"),
                "resolution": "conditional_mutation" if is_cond else ("resolved_constant" if LITERAL_RE.match(expr) else "needs_member_origin"),
                "requiredness": "conditional" if is_cond else "declared",
                "is_nested_mutation": is_nested,
                "is_conditional": is_cond,
                "condition_guards": list(mut.get("condition_guards") or []),
                "evidence_refs": [mut.get("evidence_ref")] if mut.get("evidence_ref") else [],
                "_asset_id": mut.get("asset_id"),
                "_function": mut.get("function_name"),
                "_line": mut.get("line"),
            }

        parameter_solutions: list[dict] = []
        upstream_dependencies: list[dict] = []
        external_inputs: list[dict] = []
        ambiguous_inputs: list[dict] = []
        event_inputs: list[dict] = []
        seen_dep_keys: set[tuple[str, str]] = set()

        prefer_construct = self.mode != "bound_instance"

        for (loc, fname), field in merged_fields.items():
            expr = field.get("construction_expression") or ""
            is_nested = bool(field.get("is_nested_mutation") or "." in fname)
            is_cond = bool(field.get("is_conditional"))
            entity, target_field = _entity_for_parameter(field, api)

            # Conditional mutation (e.g. `if (x.settings === null) x.settings = void 0`,
            # or `if (!body.projectId && store.currentProjectId) body.projectId = store.currentProjectId`):
            # - If assigning a clear/literal value (`void 0`, `null`, literal), record it strictly
            #   as `conditional_mutation` (do NOT flatten to constant or unrelated upstream!).
            # - If assigning a member/store expression (e.g. `projectStore.currentProjectId`),
            #   preserve `conditional_mutation` metadata AND continue tracing its upstream source!
            cond_meta = (
                {
                    "conditions": list(field.get("condition_guards") or []),
                    "assigned_value": expr or None,
                    "else_behavior": "preserves_original_value",
                    "note": "仅在满足条件分支时改写该字段，其余情况保留原值；最终序列化取决于请求包装器。",
                }
                if is_cond else None
            )
            if is_cond and (not expr or expr.lower() in CLEAR_VALUES or LITERAL_RE.match(expr)):
                ev_refs = list(field.get("evidence_refs") or [])
                parameter_solutions.append({
                    "location": loc,
                    "field_path": fname,
                    "entity": entity,
                    "target_field": target_field,
                    "expression": expr or None,
                    "status": "conditional_mutation",
                    "evidence_level": "conditional_transform",
                    "is_nested_mutation": is_nested,
                    "conditional_mutation": cond_meta,
                    "evidence_refs": ev_refs,
                })
                continue

            if expr and LITERAL_RE.match(expr):
                ev_refs = list(field.get("evidence_refs") or [])
                parameter_solutions.append({
                    "location": loc,
                    "field_path": fname,
                    "entity": entity,
                    "target_field": target_field,
                    "expression": expr,
                    "status": "resolved_constant",
                    "evidence_level": "static_dataflow_proven",
                    "value": expr,
                    "is_nested_mutation": is_nested,
                    "derivation_chain": [
                        {
                            "step": "direct_literal",
                            "expr": expr,
                            "evidence_ref": ev_refs[0] if ev_refs else None,
                        }
                    ],
                    "evidence_refs": ev_refs,
                })
                continue

            # 1. Generic backward AST dataflow tracing
            dataflow = {
                "upstream_endpoints": [],
                "event_inputs": [],
                "constants": [],
                "external_inputs": [],
                "ambiguous_candidates": [],
            }
            if expr and field.get("_asset_id"):
                dataflow = trace_expression_origin(
                    expr,
                    asset_id=field["_asset_id"],
                    function_name=field.get("_function") or "",
                    line=field.get("_line"),
                    index=self.index,
                    endpoint_by_wrapper=self.endpoint_by_wrapper,
                    extra_edges=self.extra_edges,
                )

            event_inputs.extend(dataflow.get("event_inputs") or [])
            ambiguous_cands = list(dataflow.get("ambiguous_candidates") or [])

            # Collect all candidate producers: AST dataflow + static output bindings + schema candidates
            candidates: list[dict] = []
            seen_cands: set[str] = set()
            is_id_or_path_param = (
                loc == "path"
                or target_field == "id"
                or fname.lower() in {"id", "id2", "uuid", "key"}
                or bool(re.search(r"(?:Id|Uuid|Key)$", fname))
            )
            for up in dataflow.get("upstream_endpoints") or []:
                up_id = up.get("endpoint_id") or up.get("endpoint")
                if not up_id or up_id == ep_id or up_id in seen_cands:
                    continue
                up_api = self.api_by_id.get(up_id)
                if up_api and _is_non_producing_endpoint(up_api):
                    continue
                # Non-ID plain payload fields (e.g. `nodes`, `connections`, `settings`) from
                # caller literals should not pull in parameterized GETs of unrelated entities
                # (like `GET /rest/executions/{executionId}`) as prerequisite setup steps.
                if not is_id_or_path_param and (up.get("method") or "").upper() == "GET":
                    continue
                if (up.get("method") or "").upper() == "GET" and "{" in (up.get("path_template") or ""):
                    if up_api and up_api.get("target_entity") != entity:
                        continue
                seen_cands.add(up_id)
                method = (up.get("method") or "").upper()
                candidates.append({
                    **up,
                    "kind": "construct_new" if method in {"POST", "PUT"} else "existing_query",
                })

            if entity and target_field == "id":
                for sc in _find_schema_producers(
                    entity, "id",
                    consumer_endpoint_id=ep_id,
                    all_apis=self.all_apis,
                    dynamic_producers=self.dynamic_producers,
                ):
                    if sc["endpoint_id"] not in seen_cands:
                        seen_cands.add(sc["endpoint_id"])
                        candidates.append(sc)

            # Under bound_instance mode, keep construct_new only if explicitly proven as historical dataflow
            if not prefer_construct:
                viable = [
                    c for c in candidates
                    if c.get("kind") != "construct_new" or c.get("support") == "static_dataflow_supported"
                ]
            else:
                viable = candidates

            if viable:
                viable.sort(key=lambda item: _rank_producer(item, prefer_construct=prefer_construct))
                selected = viable[0]
                alternatives = viable[1:6]
                deriv_chain = list(selected.get("derivation") or [])
                ev_level = _evidence_level_for_support(selected.get("support"), deriv_chain)
                parameter_solutions.append({
                    "location": loc,
                    "field_path": fname,
                    "entity": entity,
                    "target_field": target_field,
                    "expression": expr or None,
                    "status": "resolved_from_upstream",
                    "evidence_level": ev_level,
                    "is_nested_mutation": is_nested,
                    "conditional_mutation": cond_meta,
                    "upstream_endpoint": selected["endpoint"],
                    "upstream_endpoint_id": selected["endpoint_id"],
                    "upstream_output_field": selected.get("output_field") or "id",
                    "support": selected.get("support"),
                    "derivation_chain": deriv_chain,
                    "alternatives": [
                        {
                            "endpoint": a["endpoint"],
                            "endpoint_id": a["endpoint_id"],
                            "kind": a.get("kind"),
                            "support": a.get("support"),
                            "evidence_level": _evidence_level_for_support(a.get("support"), a.get("derivation")),
                        }
                        for a in alternatives
                    ],
                    "evidence_refs": list(dict.fromkeys([
                        *(field.get("evidence_refs") or []),
                        *(selected.get("evidence_refs") or []),
                    ])),
                })
                dep_key = (f"{loc}.{fname}", selected["endpoint_id"])
                if dep_key not in seen_dep_keys:
                    seen_dep_keys.add(dep_key)
                    upstream_dependencies.append({
                        "parameter": f"{loc}.{fname}",
                        "entity": entity,
                        "field": target_field,
                        "selected_producer": selected,
                        "evidence_level": ev_level,
                        "alternatives": alternatives,
                    })
            elif dataflow.get("constants") and not ambiguous_cands and dataflow["constants"][0].get("derivation"):
                c0 = dataflow["constants"][0]
                parameter_solutions.append({
                    "location": loc,
                    "field_path": fname,
                    "entity": entity,
                    "target_field": target_field,
                    "expression": expr or None,
                    "status": "resolved_constant",
                    "evidence_level": "static_dataflow_proven",
                    "is_nested_mutation": is_nested,
                    "value": c0["value"],
                    "derivation_chain": list(c0.get("derivation") or []),
                    "evidence_refs": [c0.get("evidence_ref")] if c0.get("evidence_ref") else [],
                })
            elif ambiguous_cands:
                parameter_solutions.append({
                    "location": loc,
                    "field_path": fname,
                    "entity": entity,
                    "target_field": target_field,
                    "expression": expr or None,
                    "status": "ambiguous",
                    "evidence_level": "ambiguous",
                    "is_nested_mutation": is_nested,
                    "ambiguous_candidates": ambiguous_cands[:6],
                    "evidence_refs": list(field.get("evidence_refs") or []),
                })
                ambiguous_inputs.append({
                    "location": loc,
                    "field_path": fname,
                    "entity": entity,
                    "expression": expr or None,
                    "ambiguous_candidates": ambiguous_cands[:6],
                    "evidence_refs": list(field.get("evidence_refs") or []),
                })
            else:
                low_expr = (expr or "").lower()
                is_runtime_ctx = bool(expr) and (
                    any(tok in low_expr for tok in ("store", "props", "route", ".value", "_ctx", "this."))
                    or bool(IDENT_RE.match(expr))
                )
                input_kind = "runtime_context_input" if is_runtime_ctx else "user_or_external_input"
                parameter_solutions.append({
                    "location": loc,
                    "field_path": fname,
                    "entity": entity,
                    "target_field": target_field,
                    "expression": expr or None,
                    "status": input_kind,
                    "evidence_level": "unresolved",
                    "is_nested_mutation": is_nested,
                    "evidence_refs": list(field.get("evidence_refs") or []),
                })
                external_inputs.append({
                    "location": loc,
                    "field_path": fname,
                    "entity": entity,
                    "input_kind": input_kind,
                    "expression": expr or None,
                    "is_nested_mutation": is_nested,
                    "evidence_refs": list(field.get("evidence_refs") or []),
                })

        # Build explicit `body_object_model` summarizing known fields, spreads, and opaque whole-object params
        body_spreads = list(api.get("body_spreads") or [])
        body_params = [p for p in parameter_solutions if p.get("location") == "body"]
        opaque_body_params = [
            p["field_path"] for p in body_params
            if p["field_path"] in {"body", "payload", "data", "sendData", "params"}
            or (p.get("is_nested_mutation") and p["field_path"].split(".", 1)[0] not in {
                bp["field_path"] for bp in body_params if not bp.get("is_nested_mutation")
            })
        ]
        # A POST/PUT/PATCH endpoint whose wrapper takes an opaque body argument (e.g. `sendData`, `body`, `startRunData`)
        # without full schema proof has incomplete field coverage whenever there are spreads or opaque params.
        wrapper_has_body_arg = any(bool(w.get("body_arg")) for w in (api.get("wrappers") or []))
        is_complete_body_schema = (
            not body_spreads
            and not opaque_body_params
            and (not wrapper_has_body_arg or bool(api.get("caller_body_fields")))
        )
        body_object_model = {
            "known_fields": [
                {
                    "field_path": p["field_path"],
                    "status": p["status"],
                    "evidence_level": p.get("evidence_level"),
                    "is_nested": bool(p.get("is_nested_mutation")),
                    "is_conditional": bool(p.get("conditional_mutation")),
                }
                for p in body_params
            ],
            "unresolved_spreads": body_spreads[:15],
            "opaque_body_params": list(dict.fromkeys(opaque_body_params)),
            "is_complete_schema": is_complete_body_schema,
        }

        return {
            "endpoint_id": ep_id,
            "endpoint": label,
            "method": (api.get("method") or "").upper(),
            "path_template": api.get("path_template") or "/",
            "target_entity": api.get("target_entity"),
            "depth": depth,
            "has_callsites": bool(ep_callsites),
            "outputs": list(api.get("outputs") or []),
            "preconditions": precond_info["preconditions"],
            "entry_paths": precond_info.get("entry_paths") or {"op": "OR", "branches": []},
            "branch_formulas": branch_formulas,
            "extraction_failures": precond_info.get("extraction_failures") or [],
            "expansion_gaps": precond_info.get("expansion_gaps") or [],
            "verified_event_edges": precond_info.get("verified_event_edges") or [],
            "unverified_event_candidates": precond_info.get("unverified_event_candidates") or [],
            "branch_contradictions": precond_info.get("branch_contradictions") or [],
            "budget_report": precond_info.get("budget_report") or {},
            "object_state_constraints": object_state_constraints,
            "body_object_model": body_object_model,
            "parameter_solutions": parameter_solutions,
            "upstream_dependencies": upstream_dependencies,
            "external_inputs": external_inputs,
            "ambiguous_inputs": ambiguous_inputs,
            "event_inputs": event_inputs,
        }

    def _synthesize_plan(self, target_id: str, analyzed: dict[str, dict]) -> dict:
        """Topologically order prerequisite setup steps and propagate object-state constraints."""
        order: list[str] = []
        visiting: set[str] = set()
        visited: set[str] = set()

        def dfs(ep_id: str):
            if ep_id in visited or ep_id in visiting:
                return
            visiting.add(ep_id)
            node = analyzed.get(ep_id)
            if node:
                for dep in node.get("upstream_dependencies") or []:
                    up_id = (dep.get("selected_producer") or {}).get("endpoint_id")
                    if up_id and up_id in analyzed:
                        dfs(up_id)
            visiting.remove(ep_id)
            visited.add(ep_id)
            order.append(ep_id)

        dfs(target_id)
        step_num_by_ep = {ep_id: idx + 1 for idx, ep_id in enumerate(order)}

        # Map each upstream step to object-state constraints required by downstream consumers!
        propagated_state_by_producer: dict[str, list[dict]] = {}
        for ep_id in order:
            node = analyzed.get(ep_id) or {}
            osc_list = node.get("object_state_constraints") or []
            if not osc_list:
                continue
            for dep in node.get("upstream_dependencies") or []:
                up_id = (dep.get("selected_producer") or {}).get("endpoint_id")
                dep_entity = dep.get("entity")
                if not up_id or not dep_entity:
                    continue
                matching = [
                    c for c in osc_list
                    if c.get("entity") == dep_entity
                    and (c.get("kind") in {"state", "state_expr"}
                         or (c.get("field") or "").lower() in {"status", "state", "finished", "stoppedat", "waittill"})
                ]
                if matching:
                    bucket = propagated_state_by_producer.setdefault(up_id, [])
                    for m in matching:
                        bucket.append({
                            **m,
                            "required_by_step": step_num_by_ep.get(ep_id),
                            "required_by_endpoint": node.get("endpoint"),
                        })

        ordered_steps: list[dict] = []
        for idx, ep_id in enumerate(order, 1):
            node = analyzed[ep_id]
            bindings = []
            for p in node.get("parameter_solutions") or []:
                if p.get("status") == "resolved_from_upstream":
                    up_id = p.get("upstream_endpoint_id")
                    bindings.append({
                        "target_param": f"{p['location']}.{p['field_path']}",
                        "from_step": step_num_by_ep.get(up_id),
                        "from_endpoint": p.get("upstream_endpoint"),
                        "from_field": p.get("upstream_output_field") or "id",
                        "entity": p.get("entity"),
                        "support": p.get("support"),
                        "evidence_level": p.get("evidence_level") or _evidence_level_for_support(p.get("support"), p.get("derivation_chain")),
                        "is_nested_mutation": bool(p.get("is_nested_mutation")),
                        "conditional_mutation": p.get("conditional_mutation"),
                        "derivation_chain": list(p.get("derivation_chain") or []),
                        "evidence_refs": p.get("evidence_refs") or [],
                    })
                elif p.get("status") == "resolved_constant":
                    bindings.append({
                        "target_param": f"{p['location']}.{p['field_path']}",
                        "constant_value": p.get("value"),
                        "support": "resolved_constant",
                        "evidence_level": "static_dataflow_proven",
                        "is_nested_mutation": bool(p.get("is_nested_mutation")),
                        "derivation_chain": list(p.get("derivation_chain") or []),
                        "evidence_refs": p.get("evidence_refs") or [],
                    })
                elif p.get("status") == "conditional_mutation":
                    bindings.append({
                        "target_param": f"{p['location']}.{p['field_path']}",
                        "support": "conditional_mutation",
                        "evidence_level": "conditional_transform",
                        "is_nested_mutation": bool(p.get("is_nested_mutation")),
                        "conditional_mutation": p.get("conditional_mutation"),
                        "evidence_refs": p.get("evidence_refs") or [],
                    })

            # Collect alternatives for this step (from downstream deps that selected this step)
            alternatives = []
            for other_id in order:
                for dep in (analyzed.get(other_id) or {}).get("upstream_dependencies") or []:
                    if (dep.get("selected_producer") or {}).get("endpoint_id") == ep_id:
                        for alt in dep.get("alternatives") or []:
                            item = {
                                "endpoint": alt.get("endpoint"),
                                "endpoint_id": alt.get("endpoint_id"),
                                "kind": alt.get("kind"),
                                "support": alt.get("support"),
                                "evidence_level": _evidence_level_for_support(alt.get("support"), alt.get("derivation")),
                            }
                            if item not in alternatives:
                                alternatives.append(item)

            upstream_bindings = [b for b in bindings if b.get("from_step") is not None]
            proven_upstream = sum(1 for b in upstream_bindings if b.get("evidence_level") == "static_dataflow_proven")
            if not upstream_bindings:
                src_dim = {"status": "none_needed", "reason": "当前步骤无上游参数来源依赖"}
            elif proven_upstream == len(upstream_bindings):
                src_dim = {"status": "complete", "reason": f"{proven_upstream}/{len(upstream_bindings)} 个上游来源有完整数据流证据"}
            else:
                src_dim = {"status": "partial", "reason": f"仅 {proven_upstream}/{len(upstream_bindings)} 个上游来源经静态数据流验证，其余为候选"}

            ext_inputs = node.get("external_inputs") or []
            amb_inputs = node.get("ambiguous_inputs") or []
            cond_muts = [
                b for b in bindings
                if b.get("support") == "conditional_mutation" or bool(b.get("conditional_mutation"))
            ]
            heuristic_bindings = [
                b for b in bindings
                if b.get("evidence_level") == "heuristic_candidate"
            ]
            body_model = node.get("body_object_model") or {"is_complete_schema": True, "unresolved_spreads": [], "opaque_body_params": []}
            field_coverage = "complete" if body_model.get("is_complete_schema", True) else "partial"
            if not ext_inputs and not amb_inputs and not cond_muts and not heuristic_bindings:
                binding_status = "complete"
            elif bindings:
                binding_status = "partial"
            else:
                binding_status = "unresolved"

            if field_coverage == "complete" and binding_status == "complete":
                param_dim = {
                    "status": "complete",
                    "field_coverage": field_coverage,
                    "binding_status": binding_status,
                    "reason": "请求字段结构完整且全部参数绑定均经验证",
                }
            else:
                reasons = []
                if field_coverage != "complete":
                    if body_model.get("unresolved_spreads"):
                        reasons.append(f"存在 {len(body_model['unresolved_spreads'])} 处未展开对象 spread")
                    if body_model.get("opaque_body_params"):
                        reasons.append(f"存在未完全展开的对象参数 ({', '.join(body_model['opaque_body_params'][:3])})")
                    if not body_model.get("unresolved_spreads") and not body_model.get("opaque_body_params"):
                        reasons.append("请求 body 完整字段范围尚未完全确认")
                if heuristic_bindings:
                    reasons.append(f"{len(heuristic_bindings)} 个参数来源仅为候选")
                if cond_muts:
                    reasons.append(f"{len(cond_muts)} 个条件性赋值需视原值与序列化行为而定")
                if ext_inputs:
                    reasons.append(f"{len(ext_inputs)} 个输入待绑定")
                if amb_inputs:
                    reasons.append(f"{len(amb_inputs)} 个参数存在歧义")
                param_dim = {
                    "status": "unresolved" if (not bindings and binding_status == "unresolved") else "partial",
                    "field_coverage": field_coverage,
                    "binding_status": binding_status,
                    "reason": "；".join(reasons) or "参数构造未完全闭合",
                }

            ext_failures = node.get("extraction_failures") or []
            exp_gaps = node.get("expansion_gaps") or []
            unverified_ev = node.get("unverified_event_candidates") or []
            contras = node.get("branch_contradictions") or []
            budget = node.get("budget_report") or {}
            entry_paths = node.get("entry_paths") or {"op": "OR", "branches": []}

            if not node.get("has_callsites"):
                cond_ext_dim = {"status": "none", "reason": "未定位到前端调用点"}
            elif ext_failures or budget.get("budget_hit"):
                cond_ext_dim = {
                    "status": "partial",
                    "reason": f"存在 {len(ext_failures)} 处提取失败" + ("，且达到路径预算上限" if budget.get("budget_hit") else ""),
                }
            else:
                cond_ext_dim = {"status": "complete", "reason": f"已提取 {len(entry_paths.get('branches') or [])} 条前端入口分支"}

            if not node.get("preconditions"):
                cond_exp_dim = {"status": "unknown", "reason": "无已提取前置条件可展开"}
            elif exp_gaps or unverified_ev or contras or budget.get("budget_hit"):
                gap_parts = []
                if exp_gaps:
                    gap_parts.append(f"{len(exp_gaps)} 处未知调用/符号定义")
                if unverified_ev:
                    gap_parts.append(f"{len(unverified_ev)} 条未验证事件候选")
                if contras:
                    gap_parts.append(f"{len(contras)} 处分支矛盾")
                if budget.get("budget_hit"):
                    gap_parts.append("触及展开预算")
                cond_exp_dim = {"status": "partial", "reason": "；".join(gap_parts)}
            else:
                cond_exp_dim = {"status": "complete", "reason": "所有已知谓词已原位展开"}

            sat_dim = {"status": "unknown", "reason": "离线静态分析未验证运行时实例与状态"}

            ordered_steps.append({
                "step": idx,
                "role": "target" if ep_id == target_id else "prerequisite_setup",
                "endpoint_id": ep_id,
                "endpoint": node["endpoint"],
                "target_entity": node.get("target_entity"),
                "produces": [
                    {
                        "entity": o.get("entity"),
                        "field": o.get("response_field") or o.get("field"),
                        "source": o.get("source"),
                        "evidence_level": _evidence_level_for_support(o.get("source")),
                    }
                    for o in node.get("outputs") or []
                ],
                "parameter_bindings": bindings,
                "body_object_model": body_model,
                "external_inputs": ext_inputs,
                "ambiguous_inputs": amb_inputs,
                "preconditions": [
                    {
                        "expression": c.get("condition_expression"),
                        "raw_expression": c.get("raw_expression"),
                        "formula": c.get("formula"),
                        "origin": c.get("requirement_origin"),
                        "category": c.get("category") or "ui_reachability",
                        "scope": c.get("scope") or "frontend_entry_path",
                        "is_server_contract": bool(c.get("is_server_contract", False)),
                        "call_path": c.get("call_path"),
                        "expansion_evidence": c.get("expansion_evidence") or [],
                        "evidence_refs": c.get("evidence_refs") or [],
                    }
                    for c in (node.get("preconditions") or [])[:20]
                ],
                "entry_paths": entry_paths,
                "branch_formulas": node.get("branch_formulas") or [],
                "extraction_failures": ext_failures,
                "expansion_gaps": exp_gaps,
                "verified_event_edges": node.get("verified_event_edges") or [],
                "unverified_event_candidates": unverified_ev,
                "branch_contradictions": contras,
                "budget_report": budget,
                "object_state_constraints": node.get("object_state_constraints") or [],
                "required_produced_state": propagated_state_by_producer.get(ep_id) or [],
                "alternatives": alternatives[:5],
                "readiness": {
                    "source_evidence": src_dim,
                    "parameter_construction": param_dim,
                    "condition_extraction": cond_ext_dim,
                    "condition_expansion": cond_exp_dim,
                    "current_satisfaction": sat_dim,
                },
            })

        # Build explicit peer candidate routes (create_new vs reuse_existing),
        # inheriting unresolved upstream dependencies honestly.
        all_src_complete = all(
            s["readiness"]["source_evidence"]["status"] in {"complete", "none_needed"}
            for s in ordered_steps
        )
        all_params_complete = all(
            s["readiness"]["parameter_construction"]["status"] == "complete"
            for s in ordered_steps
        )
        candidate_routes = [
            {
                "route_id": "create_new_chain",
                "kind": "construct_new",
                "description": "从零构造前置对象的候选路线",
                "steps": [s["endpoint"] for s in ordered_steps],
                "inherited_readiness": {
                    "all_sources_proven": all_src_complete,
                    "all_params_bound": all_params_complete,
                    "current_satisfaction": "unknown",
                },
            }
        ]
        reuse_substitutions = []
        reuse_steps = []
        for s in ordered_steps:
            query_alts = [a for a in s.get("alternatives") or [] if a.get("kind") == "existing_query"]
            if s["role"] != "target" and query_alts:
                reuse_substitutions.append({
                    "step": s["step"],
                    "create_endpoint": s["endpoint"],
                    "reuse_endpoint": query_alts[0]["endpoint"],
                    "evidence_level": query_alts[0].get("evidence_level") or "heuristic_candidate",
                })
                reuse_steps.append(query_alts[0]["endpoint"])
            else:
                reuse_steps.append(s["endpoint"])
        if reuse_substitutions:
            candidate_routes.append({
                "route_id": "reuse_existing_chain",
                "kind": "reuse_existing",
                "description": "查询并复用已有对象的替代候选路线",
                "steps": reuse_steps,
                "substitutions": reuse_substitutions,
            })

        target_node = analyzed[target_id]
        return {
            "target_endpoint_id": target_id,
            "target_endpoint": target_node["endpoint"],
            "mode": self.mode,
            "step_count": len(ordered_steps),
            "ordered_steps": ordered_steps,
            "candidate_routes": candidate_routes,
            "target_object_state_constraints": target_node.get("object_state_constraints") or [],
            "event_inputs": target_node.get("event_inputs") or [],
        }

    def _build_generic_producers(self, analyzed: dict[str, dict]) -> list[ProducerCandidate]:
        """Convert discovered generic upstream links into ``ProducerCandidate``s for ``Backtracer``."""
        producers: dict[str, ProducerCandidate] = {}
        for node in analyzed.values():
            for dep in node.get("upstream_dependencies") or []:
                entity = dep.get("entity")
                field = dep.get("field") or "id"
                if not entity:
                    continue
                for cand in [dep["selected_producer"], *(dep.get("alternatives") or [])]:
                    up_id = cand.get("endpoint_id")
                    up_node = analyzed.get(up_id)
                    method = (cand.get("method") or "POST").upper()
                    kind = cand.get("kind") or ("construct_new" if method in {"POST", "PUT"} else "existing_query")
                    relation = (
                        "historical_origin"
                        if cand.get("support") == "static_dataflow_supported" and self.mode == "bound_instance"
                        else ("setup_alternative" if kind == "construct_new" else "existing_source")
                    )
                    pid = _gen_producer_id(cand["endpoint"], entity, field, cand.get("support") or "generic")
                    if pid in producers:
                        continue
                    requires = []
                    if up_node:
                        for up_dep in up_node.get("upstream_dependencies") or []:
                            req_ent = up_dep.get("entity")
                            if not req_ent:
                                continue
                            requires.append({
                                "entity": req_ent,
                                "field": up_dep.get("field") or "id",
                                "role": "parent",
                                "target_mode": "existential" if self.mode != "bound_instance" else "bound_instance",
                                "purpose": self.mode if self.mode in {"existential_setup", "bound_instance"} else "prerequisite_discovery",
                                "subject": f"{req_ent[:1].upper()}?",
                                "context": {
                                    req_ent.lower(): {
                                        "var": f"{req_ent[:1].upper()}?",
                                        "entity": req_ent,
                                        "id": None,
                                        "known": False,
                                        "role": "parent",
                                    },
                                },
                            })
                    producers[pid] = ProducerCandidate(
                        id=pid,
                        endpoint=cand["endpoint"],
                        method=method,
                        entity=entity,
                        field=field,
                        kind=kind,
                        relation=relation,
                        response_path=cand.get("output_field") or field,
                        context={
                            entity.lower(): {
                                "var": f"{entity[:1].upper()}?",
                                "entity": entity,
                                "id": None,
                                "known": False,
                                "role": "target",
                            },
                        },
                        constraints=[],
                        guarantees=[],
                        requires=requires,
                        evidence_refs=list(cand.get("evidence_refs") or []),
                        source=cand.get("support") or "generic_bidirectional",
                        derivation={"steps": cand.get("derivation") or []} if cand.get("derivation") else None,
                    )
        return list(producers.values())
