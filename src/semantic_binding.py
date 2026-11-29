"""n8n regression sample: semantic store/UI adapters.

This module is not part of the generic analysis path.  It is only enabled by
``--sample n8n_execution`` for the recorded n8n regression fixture.  Generic
parameter and precondition analysis lives in ``parameter_solver.py`` and
``precondition_solver.py``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .dependency_graph import ProducerCandidate


def load_semantic_docs(run_dir: str | Path) -> list[dict]:
    directory = Path(run_dir) / "evidence" / "semantic"
    if not directory.exists():
        return []
    docs = []
    for path in sorted(directory.glob("*.json")):
        try:
            docs.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
    return docs


def _endpoint_lookup(bindings: dict) -> list[dict]:
    return list(bindings.get("apis") or [])


def _find_endpoint(apis: list[dict], *, path_contains: str,
                   method: str | None = None) -> dict | None:
    for api in apis:
        path = (api.get("path_template") or "").lower()
        if path_contains.lower() not in path:
            continue
        if method and (api.get("method") or "").upper() != method:
            continue
        return api
    return None


def _is_stop_entry(callee: str) -> bool:
    lowered = (callee or "").lower()
    return (
        "stopcurrentexecution" in lowered
        or "stopexecution" in lowered
        or "onstopexecution" in lowered
        or "onstopwaitingforwebhook" in lowered
    )


def _is_execution_id(expr: str) -> bool:
    return bool(re.search(r"(?i)(executionId|execution\.id|\.executionId)", expr or ""))


def semantic_producers(docs: list[dict], bindings: dict) -> tuple[dict, list[dict]]:
    """Return (producer index additions, semantic findings)."""
    apis = _endpoint_lookup(bindings)
    index: dict[tuple[str, str], list[ProducerCandidate]] = {}
    findings: list[dict] = []

    def add(entity: str, field: str, endpoint: dict, kind: str, *,
            evidence: list[str], context: dict | None = None, reason: str,
            relation: str = "setup_alternative", requires: list[dict] | None = None,
            source_expr: str | None = None, source_kind: str | None = None,
            caller: str | None = None):
        if not endpoint:
            return
        label = f"{endpoint.get('method')} {endpoint.get('path_template')}"
        candidate = ProducerCandidate(
            id=f"sem_{len(findings) + 1:04d}",
            endpoint=label,
            method=endpoint.get("method") or "UNKNOWN",
            entity=entity,
            field=field,
            kind=kind,
            relation=relation,
            response_path=None,
            context=context or {},
            constraints=[],
            guarantees=[],
            requires=requires or [],
            evidence_refs=evidence,
            source="semantic_static",
            source_expr=source_expr,
            source_kind=source_kind,
            caller=caller,
        )
        index.setdefault((entity, field), []).append(candidate)
        findings.append({
            "kind": reason,
            "entity": entity,
            "field": field,
            "endpoint": label,
            "evidence_refs": evidence,
            "source_expr": source_expr,
            "source_kind": source_kind,
            "caller": caller,
        })

    run_api = _find_endpoint(apis, path_contains="/run", method="POST")
    store_endpoint = {"method": "STORE", "path_template": "activeExecutionId"}
    stop_api = _find_endpoint(apis, path_contains="/stop", method="POST")

    for doc in docs:
        semantic = doc.get("semantic") or {}
        source = doc.get("source_url") or doc.get("asset_id")
        for call in semantic.get("calls") or []:
            callee = str(call.get("callee_name") or "")
            args = [str(arg) for arg in call.get("args") or []]
            line = call.get("line")
            evidence = [f"{doc.get('asset_id')}:{line}"]
            # Store write from a real function that names the active execution.
            # This is a historical-origin candidate, not a setup alternative.
            if ("activeexecution" in callee.lower()
                    and any(_is_execution_id(arg) for arg in args)):
                source_expr = next((arg for arg in args if _is_execution_id(arg)), None)
                if source_expr and "response." in source_expr:
                    source_kind = "http_response_candidate"
                elif source_expr and ("data." in source_expr or "event" in source_expr):
                    source_kind = "event_input"
                else:
                    source_kind = "caller_parameter"
                add("Execution", "id", store_endpoint, "store_write",
                    relation="historical_origin",
                    evidence=evidence + [source],
                    reason="semantic_store_write",
                    source_expr=source_expr,
                    source_kind=source_kind,
                    caller=call.get("function_name"))
            # A stop call consumes an execution ID. It is an entry/consumer,
            # not a producer of Execution.id.
            if _is_stop_entry(callee) and args:
                if any(_is_execution_id(arg) or arg.strip() == "id" for arg in args):
                    findings.append({
                        "kind": "stop_entry",
                        "entity": "Execution",
                        "field": "id",
                        "endpoint": f"{stop_api.get('method')} {stop_api.get('path_template')}"
                        if stop_api else None,
                        "callee": callee,
                        "args": args,
                        "source_expr": args[0] if args else None,
                        "source_kind": "caller_parameter",
                        "caller": call.get("function_name"),
                        "evidence_refs": evidence + [source],
                    })
            elif _is_stop_entry(callee) and not args:
                findings.append({
                    "kind": "stop_entry",
                    "entity": "Execution",
                    "field": "id",
                    "endpoint": f"{stop_api.get('method')} {stop_api.get('path_template')}"
                    if stop_api else None,
                    "callee": callee,
                    "args": [],
                    "source_expr": "requires store read of activeExecutionId",
                    "source_kind": "store_read",
                    "caller": call.get("function_name"),
                    "evidence_refs": evidence + [source],
                })
        for assignment in semantic.get("assignments") or []:
            target = str(assignment.get("target") or "")
            source_expr = str(assignment.get("source") or "")
            line = assignment.get("line")
            if "activeExecutionId" in target and _is_execution_id(source_expr):
                add("Execution", "id", store_endpoint, "store_write",
                    relation="historical_origin",
                    evidence=[f"{doc.get('asset_id')}:{line}", source],
                    reason="semantic_assignment",
                    source_expr=source_expr,
                    source_kind=("http_response_candidate" if "response." in source_expr
                                 else ("event_input" if "data." in source_expr else "unknown")),
                    caller=assignment.get("function_name"))
        for declaration in semantic.get("declarations") or []:
            name = str(declaration.get("name") or "")
            if name == "activeExecutionId":
                findings.append({
                    "kind": "semantic_symbol",
                    "symbol": name,
                    "init": declaration.get("init"),
                    "line": declaration.get("line"),
                    "source": source,
                })
    return index, findings
