"""Build a context-aware prerequisite graph from an existing demo run.

This is the first implementation of the corrected model:

- requirements are tied to a consumer and carry context variables;
- producer candidates are only candidates until unified;
- bound instances cannot be replaced by newly constructed objects;
- unresolved constraints become investigation tasks and do not stop expansion.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from .bidirectional_solver import BidirectionalSolver
from .dependency_graph import (
    Backtracer, ProducerCandidate, Requirement, export_dependency_graph,
)
from .object_binding import (
    ACTION_SEGMENTS, build_object_bindings, entity_for_field, entity_for_segment,
    resource_objects,
)
from .parameter_solver import solve_parameters
from .precondition_solver import solve_preconditions
from .semantic_binding import semantic_producers
from .semantic_fact_store import AnalysisState, CLEAR_VALUES
from .semantic_index import SemanticIndex
from .semantic_investigator import SemanticInvestigator, investigate_semantic
from .semantic_source_chain import resolve_execution_chain
from .static_object_binder import enrich_object_bindings_with_static
from .util import now_iso

TARGET_METHODS = {"POST", "PUT", "PATCH"}


def _endpoint_key(method: str, path: str) -> str:
    return f"{(method or 'UNKNOWN').upper()} {path or '/'}"


def _var_prefix(entity: str) -> str:
    return (entity or "V")[:1].upper() or "V"


def _binding_target_entity(api: dict) -> str | None:
    objects = api.get("objects") or []
    target = next((obj for obj in objects if obj.get("role") == "target"), None)
    return target.get("entity") if target else None


def _endpoint_map(bindings: dict) -> dict[str, dict]:
    return {
        _endpoint_key(api.get("method"), api.get("path_template")): api
        for api in bindings.get("apis") or []
    }


def _context_for_objects(objects: list[dict]) -> tuple[dict, dict]:
    """Return context bindings and entity -> var id, without inventing IDs."""
    context: dict[str, dict] = {}
    variables: dict[str, str] = {}
    used: dict[str, int] = {}
    for obj in objects:
        entity = obj.get("entity") or "Unknown"
        base = entity.lower()
        used[base] = used.get(base, 0) + 1
        key = base if used[base] == 1 else f"{base}{used[base]}"
        var_id = f"{_var_prefix(entity)}{used[base]}"
        variables[entity] = var_id
        context[key] = {
            "var": var_id,
            "entity": entity,
            "id": None,
            "known": False,
            "role": obj.get("role"),
        }
    return context, variables


def requirements_for_endpoint(api: dict, callsites: list[dict] | None = None,
                              id_start: int = 1, *,
                              setup_mode: bool = False) -> list[Requirement]:
    objects = api.get("objects") or []
    if not objects:
        return []
    context, variables = _context_for_objects(objects)
    target = next((obj for obj in objects if obj.get("role") == "target"), None)
    if not target:
        return []
    target_var = variables.get(target.get("entity"), "V1")
    endpoint_label = _endpoint_key(api.get("method"), api.get("path_template"))
    callsite_by_id = {call["id"]: call for call in (callsites or [])}
    endpoint_calls = [
        callsite_by_id[cid] for cid in api.get("callsites") or []
        if cid in callsite_by_id
    ]
    if not endpoint_calls:
        endpoint_calls = [None]
    requirements: list[Requirement] = []
    index = id_start - 1
    for call in endpoint_calls:
        conditions = []
        if call:
            for item in call.get("conditions_json") or []:
                if isinstance(item, dict):
                    conditions.append({
                        "kind": "frontend_predicate",
                        "expr": item.get("expr"),
                        "line": item.get("line"),
                        "status": "unresolved",
                        "source": "static",
                        "callsite": call.get("id"),
                    })
        call_path = (
            f"{call.get('asset_id') or call.get('source_url')}:{call.get('line')}"
            if call else endpoint_label
        )
        call_refs = [call.get("id")] if call else []
        if call and call.get("evidence_id"):
            call_refs.append(call.get("evidence_id"))
        call_refs.extend(api.get("evidence_refs") or [])
        for obj in objects:
            entity = obj.get("entity") or "Unknown"
            if entity == "Unknown":
                continue
            obj_var = variables.get(entity, "V1")
            for field in obj.get("fields") or []:
                index += 1
                source = field.get("source")
                if setup_mode:
                    target_mode = "existential"
                    req_purpose = "existential_setup"
                else:
                    target_mode = "bound_instance" if (
                        obj.get("role") == "target" and source == "path_param"
                    ) else "existential"
                    if source == "path_param" and obj.get("role") in {"parent", "related"}:
                        target_mode = "bound_instance"
                    req_purpose = "prerequisite_discovery"
                requirements.append(Requirement(
                    id=f"req_{index:04d}",
                    entity=entity,
                    field=field.get("name") or "id",
                    consumer_endpoint=endpoint_label,
                    consumer_callsites=[call.get("id")] if call else list(api.get("callsites") or []),
                    role=obj.get("role") or "target",
                    target_mode=target_mode,
                    purpose=req_purpose,
                    subject=obj_var,
                    context=context,
                    constraints=conditions,
                    evidence_refs=call_refs,
                    unresolved=list(api.get("unresolved") or []),
                    call_path=call_path,
                ))
    return requirements


RELATION_ENTITIES = {
    "workflow": "Workflow", "workflowData": "Workflow", "workflows": "Workflow",
    "homeProject": "Project", "project": "Project", "projects": "Project",
    "execution": "Execution", "executions": "Execution",
    "credential": "Credential", "credentials": "Credential",
    "user": "User", "users": "User", "owner": "User",
    "nodes": "Node", "node": "Node",
    "providers": "Provider", "secrets": "Secret",
    "role": "Role", "roles": "Role",
}
RELATION_FIELD_ENTITIES = {
    "executionId": "Execution", "workflowId": "Workflow",
    "projectId": "Project", "userId": "User", "ownerId": "User",
    "credentialId": "Credential", "folderId": "Folder",
}


def _record_context(record: dict, entity: str, record_id) -> dict:
    context = {
        entity.lower(): {
            "var": f"{entity[:1].upper()}?", "entity": entity,
            "id": str(record_id), "known": True,
        }
    }
    for key, value in record.items():
        target_entity = RELATION_FIELD_ENTITIES.get(key)
        if target_entity and isinstance(value, (str, int)) and not isinstance(value, bool):
            context[target_entity.lower()] = {
                "var": f"{target_entity[:1].upper()}?", "entity": target_entity,
                "id": str(value), "known": True,
            }
        if key in RELATION_ENTITIES and isinstance(value, dict) and "id" in value:
            target_entity = RELATION_ENTITIES[key]
            context[target_entity.lower()] = {
                "var": f"{target_entity[:1].upper()}?", "entity": target_entity,
                "id": str(value["id"]), "known": True,
            }
    return context


def _extract_records(payload, root_entity: str | None) -> list[dict]:
    """Extract object records at JSON object boundaries.

    A nested record's own `id` stays with that nested object. It must never be
    re-attributed to the root target entity merely because the key is `id`.
    """
    records: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add(entity: str | None, record_id, path: str, record: dict):
        if not entity or record_id in (None, ""):
            return
        key = (entity, path)
        if key in seen:
            return
        seen.add(key)
        records.append({
            "entity": entity,
            "id": record_id,
            "path": path,
            "record": record,
            "context": _record_context(record, entity, record_id),
        })

    def walk(value, entity: str | None, path: str, depth: int, in_container: bool = False):
        if depth > 5:
            return
        if isinstance(value, dict):
            record_id = value.get("id")
            record_entity = entity
            record_path = path
            if record_id is None and "executionId" in value:
                record_entity = "Execution"
                record_id = value.get("executionId")
                record_path = f"{path}.executionId" if path else "executionId"
            if record_entity and record_id not in (None, ""):
                id_path = record_path
                if record_path != f"{path}.executionId" and value.get("id") is record_id:
                    id_path = f"{path}.id" if path and not path.endswith(".id") else (path or "id")
                add(record_entity, record_id, id_path or "$", value)
            for key, child in value.items():
                if key in {"id", "executionId"}:
                    continue
                child_path = f"{path}.{key}" if path else key
                if key in RELATION_ENTITIES:
                    child_entity = RELATION_ENTITIES[key]
                elif key in {"items", "results", "data", "records"}:
                    child_entity = entity
                elif isinstance(child, (dict, list)):
                    child_entity = None
                else:
                    continue
                walk(child, child_entity, child_path, depth + 1, key in {"items", "results", "data", "records"})
        elif isinstance(value, list):
            for index, item in enumerate(value[:50]):
                walk(item, entity, f"{path}[{index}]" if path else f"[{index}]",
                     depth + 1, True)

    walk(payload, root_entity, "$", 0)
    return records


def _producer_id(endpoint: str, entity: str, field: str, path: str | None) -> str:
    digest = hashlib.sha256(
        f"{endpoint}|{entity}|{field}|{path or ''}".encode("utf-8")
    ).hexdigest()[:12]
    return f"prod_{digest}"


def _constructs_new(path: str, method: str, target_entity: str | None,
                    produced_entity: str) -> bool:
    """Conservative construction inference: an existing path ID is not a create."""
    if method not in TARGET_METHODS:
        return False
    if produced_entity and target_entity and produced_entity != target_entity:
        # e.g. POST /workflows/{id}/run produces an Execution.
        return True
    segments = [segment for segment in (urlsplit(path).path or "").split("/") if segment]
    for index, segment in enumerate(segments):
        entity, _ = entity_for_segment(segment)
        if entity != produced_entity:
            continue
        next_segment = segments[index + 1] if index + 1 < len(segments) else ""
        if next_segment.startswith("{") or next_segment.startswith(":"):
            return False
        if next_segment.lower() in ACTION_SEGMENTS:
            return False
    return True


def build_producers(storage, bindings: dict,
                    semantic_docs: list[dict] | None = None,
                    *, sample_semantic: bool = False
                    ) -> tuple[dict[tuple[str, str], list[ProducerCandidate]], list[dict]]:
    """Derive candidate producers from captured responses.

    Static store/call-graph producers can be added by a later semantic index.
    This layer only says: "this endpoint returned this field", not "it is the
    object needed by the current call path".
    """
    apis = _endpoint_map(bindings)
    endpoint_by_id = {api.get("endpoint_id"): api for api in bindings.get("apis") or []}
    requests = {row["id"]: row for row in storage.list_requests()}
    responses = storage.list_responses()
    index: dict[tuple[str, str], list[ProducerCandidate]] = {}
    semantic_findings: list[dict] = []

    for response in responses:
        text = response.get("body_text")
        if not text or len(text) > 500_000:
            continue
        try:
            payload = json.loads(text)
        except (TypeError, ValueError):
            continue
        request = requests.get(response.get("request_id")) or {}
        endpoint = request.get("url") or ""
        path = urlsplit(endpoint).path if endpoint else ""
        method = (request.get("method") or "GET").upper()
        api = apis.get(_endpoint_key(method, path))
        target_entity = _binding_target_entity(api) if api else None
        if not target_entity:
            segments = resource_objects(path)
            target_entity = segments[-1]["entity"] if segments else None
        if not target_entity:
            continue
        for record in _extract_records(payload, target_entity):
            entity = record["entity"]
            value = record["id"]
            response_path = record["path"]
            context = record.get("context") or {}
            kind = (
                "construct_new"
                if _constructs_new(path, method, target_entity, entity)
                else "existing_query"
            )
            relation = "setup_alternative" if kind == "construct_new" else "existing_source"
            field = "id"
            producer = ProducerCandidate(
                id=_producer_id(endpoint, entity, field, response_path),
                endpoint=f"{method} {path}",
                method=method,
                entity=entity,
                field=field,
                kind=kind,
                relation=relation,
                response_path=response_path,
                context=context,
                constraints=[],
                requires=[],
                evidence_refs=[response.get("id"), request.get("id")],
                source="dynamic_response",
            )
            index.setdefault((entity, field), []).append(producer)

    # Static producer candidates from object bindings: a create endpoint that
    # returns an object ID can be a producer even when no response was captured.
    for api in bindings.get("apis") or []:
        method = (api.get("method") or "").upper()
        target = _binding_target_entity(api)
        if not target or method not in TARGET_METHODS:
            continue
        path = api.get("path_template") or ""
        if not _constructs_new(path, method, target, target):
            continue
        producer = ProducerCandidate(
            id=_producer_id(path, target, "id", None),
            endpoint=f"{method} {path}",
            method=method,
            entity=target,
            field="id",
            kind="construct_new",
            relation="setup_alternative",
            response_path=None,
            context={},
            constraints=[],
            requires=[],
            evidence_refs=list(api.get("evidence_refs") or []),
            source="static_construct",
        )
        index.setdefault((target, "id"), []).append(producer)
        index[(target, "id")] = list({
            item.id: item for item in index[(target, "id")]
        }.values())

    if semantic_docs and sample_semantic:
        semantic_index, semantic_findings = semantic_producers(semantic_docs, bindings)
        for key, candidates in semantic_index.items():
            index.setdefault(key, []).extend(candidates)
        for key, candidates in list(index.items()):
            index[key] = list({item.id: item for item in candidates}.values())
    return index, semantic_findings


def _make_line_reader(run_dir, storage, docs):
    investigator = SemanticInvestigator(run_dir=run_dir, storage=storage, docs=docs)

    def read_line(asset_id: str, line: int) -> dict:
        result = investigator.read_context(asset_id, line, line, context_lines=0)
        code = result.get("code") or ""
        quote = ""
        for text in code.split("\n"):
            if ":" in text:
                quote = text.split(":", 1)[-1].strip()
                break
        return {
            "quote": quote or code.strip(),
            "asset_hash": result.get("asset_hash"),
        }

    return read_line


def build_prerequisite_analysis(*, storage, config, bindings: dict,
                                endpoint_ids: list[str] | None = None,
                                semantic_docs: list[dict] | None = None,
                                callsites: list[dict] | None = None,
                                agent=None, purpose: str | None = None,
                                sample: str | None = None) -> dict:
    callsites = callsites if callsites is not None else storage.list_callsites()
    endpoint_rows = {row.get("id"): row for row in storage.list_endpoints()}
    endpoint_by_key = {
        _endpoint_key(row.get("method"), row.get("path_template")): row
        for row in endpoint_rows.values()
    }
    sem_index = SemanticIndex(semantic_docs or [])
    enriched_bindings = (
        enrich_object_bindings_with_static(
            bindings, callsites, index=sem_index, endpoint_rows=endpoint_rows,
        )
        if sem_index.docs else bindings
    )

    def _join_api(raw_api: dict) -> dict:
        api = dict(raw_api)
        endpoint = endpoint_rows.get(api.get("endpoint_id")) or endpoint_by_key.get(
            _endpoint_key(api.get("method"), api.get("path_template"))
        )
        if endpoint:
            api.setdefault("callsites", endpoint.get("callsites_json") or [])
            api.setdefault("static_conditions", endpoint.get("static_conditions") or [])
            api.setdefault("unresolved", endpoint.get("unresolved_json") or [])
        return api

    all_joined_apis = [_join_api(api) for api in enriched_bindings.get("apis") or []]
    if endpoint_ids:
        wanted = set(endpoint_ids)
        apis = [api for api in all_joined_apis if api.get("endpoint_id") in wanted]
    else:
        apis = list(all_joined_apis)

    callsite_by_id = {item.get("id"): item for item in callsites or []}
    parameter_analysis = []
    precondition_analysis = []
    analysis_tasks = []
    external_inputs = []
    general_unresolved = []
    for api in apis:
        endpoint_callsites = [
            callsite_by_id[cid] for cid in api.get("callsites") or []
            if cid in callsite_by_id
        ]
        if not endpoint_callsites:
            endpoint_callsites = [None]
        for callsite in endpoint_callsites:
            if callsite is None:
                continue
            parameter = solve_parameters(
                api, callsite, semantic_docs or [],
                task_prefix=f"param_{api.get('endpoint_id')}",
                index=sem_index if sem_index.docs else None,
            )
            precondition = solve_preconditions(
                api, callsite, semantic_docs or [],
                task_prefix=f"pre_{api.get('endpoint_id')}",
                index=sem_index if sem_index.docs else None,
            )
            parameter_analysis.append(parameter)
            precondition_analysis.append(precondition)
            external_inputs.extend(parameter.get("external_inputs") or [])
            general_unresolved.extend(parameter.get("unresolved") or [])
            general_unresolved.extend(precondition.get("unresolved") or [])
            for task in (parameter.get("tasks") or []) + (precondition.get("tasks") or []):
                item = dict(task)
                item["endpoint_id"] = api.get("endpoint_id")
                item["callsite_ref"] = callsite.get("id")
                item["task_id"] = f"task_{len(analysis_tasks) + 1:04d}"
                analysis_tasks.append(item)

    setup_mode = (purpose == "existential_setup") and (sample != "n8n_execution")
    requirements: list[Requirement] = []
    for api in apis:
        requirements.extend(requirements_for_endpoint(api, callsites, setup_mode=setup_mode))
    # IDs must be unique across endpoints; local endpoint numbering is not enough.
    for index, requirement in enumerate(requirements, 1):
        requirement.id = f"req_{index:04d}"
    producers, semantic_findings = build_producers(
        storage, enriched_bindings, semantic_docs,
        sample_semantic=sample == "n8n_execution",
    )

    # Run generic bidirectional precondition + parameter/object construction solver
    bi_mode = "bound_instance" if purpose == "bound_instance" else "existential_setup"
    target_ids = [api.get("endpoint_id") for api in apis if api.get("endpoint_id")]
    bidirectional = None
    if sample != "n8n_execution" and target_ids:
        bi_solver = BidirectionalSolver(
            all_apis=all_joined_apis,
            callsites=callsites,
            index=sem_index,
            dynamic_producers=producers,
            mode=bi_mode,
        )
        bidirectional = bi_solver.solve(target_ids)
        for gen_prod in bidirectional.get("generic_producers") or []:
            key = (gen_prod.entity, gen_prod.field)
            existing_ids = {item.id for item in producers.get(key, [])}
            if gen_prod.id not in existing_ids:
                producers.setdefault(key, []).append(gen_prod)

    def lookup(entity: str, field: str):
        return producers.get((entity, field), [])

    engine = Backtracer(producer_lookup=lookup)
    payload = engine.run(requirements)
    payload["semantic_findings"] = semantic_findings
    if sample == "n8n_execution":
        payload["semantic_investigations"] = investigate_semantic(
            run_dir=storage.path.parent, storage=storage, bindings=bindings,
            fields=["activeExecutionId"],
        )
    else:
        payload["semantic_investigations"] = {
            "status": "generic_queue",
            "reports": [],
            "tasks": analysis_tasks,
        }
    payload["parameter_analysis"] = parameter_analysis
    payload["precondition_analysis"] = precondition_analysis
    payload["analysis_tasks"] = analysis_tasks
    payload["external_inputs"] = external_inputs
    payload["general_unresolved"] = general_unresolved
    payload["object_relations"] = enriched_bindings.get("relations") or []
    if bidirectional is not None:
        payload["construction_plans"] = bidirectional.get("plans") or []
        payload["bidirectional_summary"] = bidirectional.get("summary") or {}
    else:
        payload["construction_plans"] = []
        payload["bidirectional_summary"] = {}
    payload["analysis_scope"] = {
        "mode": "generic_bidirectional_precondition_and_parameter",
        "purpose": purpose or "endpoint_prerequisite_analysis",
        "sample": sample,
        "endpoints": len(apis),
        "callsites": sum(len(api.get("callsites") or []) for api in apis),
        "parameter_fields": sum(
            len(item.get("parameter_construction") or [])
            for item in parameter_analysis
        ),
        "preconditions": sum(
            len(item.get("preconditions") or [])
            for item in precondition_analysis
        ),
        "object_state_constraints": sum(
            len(plan.get("target_object_state_constraints") or [])
            for plan in payload["construction_plans"]
        ),
    }
    payload["run_id"] = storage.get_meta("run_id")
    payload["input_manifest"] = {
        "run_id": storage.get_meta("run_id"),
        "requests": len(storage.list_requests()),
        "responses": len(storage.list_responses()),
        "endpoints": len(bindings.get("apis") or []),
        "callsites": len(callsites),
        "semantic_docs": len(semantic_docs or []),
        "asset_hashes": [
            asset.get("sha256") for asset in storage.list_assets()[:100]
        ],
        "analysis_version": 2,
    }
    if agent is not None:
        if sample == "n8n_execution" and hasattr(agent, "run"):
            agent_result = agent.run(payload["semantic_investigations"])
        elif hasattr(agent, "run_tasks"):
            agent_result = agent.run_tasks(analysis_tasks)
        else:
            agent_result = agent.run(payload["semantic_investigations"])
        before = payload
        line_reader = _make_line_reader(
            storage.path.parent, storage, semantic_docs or [],
        )
        state = AnalysisState(
            base_index=producers,
            requirements=requirements,
            docs=semantic_docs or [],
            bindings=bindings,
            run_dir=storage.path.parent,
            line_reader=line_reader,
            chain_resolver=(
                resolve_execution_chain if sample == "n8n_execution" else None
            ),
        )
        for validation in agent_result.get("validations") or []:
            state.apply_validation_delta(validation)
        state.build_chain()
        _index, lookup_after = state.build_lookup()
        recheck = Backtracer(producer_lookup=lookup_after).run(requirements)

        # Queue the unresolved relation gaps as real follow-up tasks.  The
        # second Agent batch reuses the same facts and shares the total budget.
        subgoals = state.next_subgoals()
        previous_validations = len(agent_result.get("validations") or [])
        if subgoals and getattr(agent, "available", False):
            agent_result = agent.run_subgoals(subgoals)
            for validation in (agent_result.get("validations") or [])[previous_validations:]:
                state.apply_validation_delta(validation)
            state.build_chain()
            _index, lookup_after = state.build_lookup()
            recheck = Backtracer(producer_lookup=lookup_after).run(requirements)
            subgoals = state.next_subgoals()
            # Queue the newly discovered subgoals even when the model budget is
            # exhausted. They stay pending instead of being silently dropped.
            previous_validations = len(agent_result.get("validations") or [])
            if getattr(agent, "available", False):
                agent_result = agent.run_subgoals(subgoals)
                new_validations = (agent_result.get("validations") or [])[previous_validations:]
                if new_validations:
                    for validation in new_validations:
                        state.apply_validation_delta(validation)
                    state.build_chain()
                    _index, lookup_after = state.build_lookup()
                    recheck = Backtracer(producer_lookup=lookup_after).run(requirements)
                    subgoals = state.next_subgoals()

        validated = state.validated_relations
        candidates = state.candidate_relations
        fact_status_by_line = {}
        for fact in validated:
            for ev in fact.get("evidence") or []:
                key = (ev.get("asset_id"), ev.get("start_line"))
                fact_status_by_line[key] = "relation_supported"
        for fact in candidates:
            for ev in fact.get("evidence") or []:
                key = (ev.get("asset_id"), ev.get("start_line"))
                fact_status_by_line.setdefault(key, "candidate")
        for item in state.rejected_relations:
            for line in item.get("lines") or []:
                fact_status_by_line.setdefault(line, "rejected")
        validated_reports = 0
        partially_validated_reports = 0
        for report in (payload.get("semantic_investigations") or {}).get("reports") or []:
            statuses = []
            for call in report.get("setter_calls") or []:
                source = call.get("source_expr")
                key = (call.get("asset_id"), call.get("line"))
                status = fact_status_by_line.get(key)
                if not status:
                    status = (
                        "clear_or_reset"
                        if " ".join(str(source or "").split()).lower() in CLEAR_VALUES
                        else "proposed"
                    )
                call["declaration_status"] = status
                statuses.append(status)
            report["declaration_statuses"] = statuses
            report["agent_investigated"] = any(
                status != "proposed" for status in statuses
            )
            if statuses and all(status == "relation_supported" for status in statuses):
                report["status"] = "validated"
                validated_reports += 1
            elif any(status in {"relation_supported", "candidate"} for status in statuses):
                report["status"] = "partially_validated"
                partially_validated_reports += 1
            else:
                report["status"] = "proposed"

        agent_result["usage"] = {
            **(agent_result.get("usage") or {}),
            "model_calls": getattr(getattr(agent, "model", None), "calls", 0),
        }
        agent_result["remaining_subgoals"] = subgoals
        agent_result["validated_relations"] = validated
        agent_result["candidate_relations"] = candidates

        # Generic Agent closed-loop: feed validated edges back into BidirectionalSolver
        updated_plans = before.get("construction_plans") or []
        updated_bi_summary = before.get("bidirectional_summary") or {}
        if sample != "n8n_execution" and target_ids and validated:
            bi_after = BidirectionalSolver(
                all_apis=all_joined_apis,
                callsites=callsites,
                index=sem_index,
                dynamic_producers=producers,
                extra_edges=validated,
                mode=bi_mode,
            ).solve(target_ids)
            updated_plans = bi_after.get("plans") or updated_plans
            updated_bi_summary = bi_after.get("summary") or updated_bi_summary
            for gen_prod in bi_after.get("generic_producers") or []:
                if gen_prod.id not in {item.id for item in state.fact_producers}:
                    state.fact_producers.append(gen_prod)
            _index, lookup_after = state.build_lookup()
            recheck = Backtracer(producer_lookup=lookup_after).run(requirements)

        before_ids = {item["requirement_id"] for item in before["requirements"]}
        after_ids = {item["requirement_id"] for item in recheck["requirements"]}
        new_requirements = [
            item for item in recheck["requirements"]
            if item["requirement_id"] not in before_ids
        ]
        payload = recheck
        for key in (
            "parameter_analysis", "precondition_analysis", "analysis_tasks",
            "external_inputs", "general_unresolved", "analysis_scope",
            "object_relations",
        ):
            payload[key] = before.get(key)
        payload["construction_plans"] = updated_plans
        payload["bidirectional_summary"] = updated_bi_summary
        payload["before_snapshot"] = {
            "summary": before["summary"],
            "unknowns": before["unknowns"],
            "requirement_ids": sorted(before_ids),
        }
        payload["semantic_findings"] = semantic_findings
        payload["semantic_investigations"] = (
            (before.get("semantic_investigations") or {})
        )
        payload["agent"] = agent_result
        payload["accepted_facts"] = validated
        payload["candidate_facts"] = candidates
        payload["rejected_relations"] = state.rejected_relations
        payload["analysis_state"] = state.snapshot()
        chain_output = dict(state.chain)
        producer_obj = chain_output.pop("producer", None)
        if producer_obj is not None:
            chain_output["producer_id"] = getattr(producer_obj, "id", None)
            chain_output["producer"] = (
                producer_obj.to_dict()
                if hasattr(producer_obj, "to_dict") else producer_obj
            )
        payload["source_chain"] = chain_output
        payload["remaining_subgoals"] = subgoals
        payload["agent_recheck"] = {
            "summary": recheck["summary"],
            "unknowns": len(recheck["unknowns"]),
            "conflicts": len(recheck["conflicts"]),
        }
        payload["analysis_diff"] = {
            "agent_tasks": len(agent_result.get("tasks") or []),
            "proposals": len(agent_result.get("proposals") or []),
            "model_calls": getattr(getattr(agent, "model", None), "calls", 0),
            "queries": len(agent_result.get("query_log") or []),
            "accepted_edges": len(validated),
            "candidate_edges": len(candidates),
            "rejected_edges": len(state.rejected_relations),
            "clear_reset_edges": len(state.clear_relations),
            "value_source_edges": len(state.value_source_relations),
            "http_value_edges": len(state.http_value_relations),
            "event_source_edges": len(state.event_relations),
            "store_parameter_edges": len(state.store_parameter_relations),
            "generic_relation_edges": len(state.generic_relations),
            "condition_relation_edges": len(state.condition_relations),
            "complete_production_chains": len(state.fact_producers),
            "validated_semantic_reports": validated_reports,
            "partially_validated_semantic_reports": partially_validated_reports,
            "fact_producers": [item.id for item in state.fact_producers],
            "new_requirements": len(new_requirements),
            "new_requirement_ids": [item["requirement_id"] for item in new_requirements],
            "before": before["summary"],
            "after": recheck["summary"],
            "unknowns_before": len(before["unknowns"]),
            "unknowns_after": len(recheck["unknowns"]),
            "subgoals": len(subgoals),
            "parameter_fields": (before.get("analysis_scope") or {}).get("parameter_fields"),
            "preconditions": (before.get("analysis_scope") or {}).get("preconditions"),
            "analysis_tasks": len(before.get("analysis_tasks") or []),
            "same_final_state": True,
            "note": "最终图来自使用新增事实重建 lookup 后的第二次求解；局部符号来源与实例身份分开报告。",
        }
    payload["target"] = {
        "endpoint_ids": endpoint_ids or [api.get("endpoint_id") for api in apis],
        "target": config.target.start_url,
        "identity": config.target.identity_label,
        "purpose": purpose or "endpoint_prerequisite_analysis",
    }
    payload.setdefault("source_chain", {
        "status": "not_configured",
        "nodes": [],
        "links": [],
        "gaps": [],
        "subgoals": [],
    })
    payload.setdefault("accepted_facts", [])
    payload.setdefault("candidate_facts", [])
    payload.setdefault("remaining_subgoals", [])
    payload["input_bindings"] = {
        "endpoints": len(apis),
        "requirements": len(requirements),
        "producer_keys": len(producers),
    }
    return payload
