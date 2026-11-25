"""Main orchestrator for the decoupled Dynamic Verifier & LLM Reasoning Plugin."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from .executor import (
    HttpSession,
    RuntimeBindingStore,
    classify_http_failure,
    extract_dot_path,
    find_unresolved_placeholders,
    generate_replay_script,
    resolve_placeholders,
)
from .llm_client import client_from_yaml, render_reasoning_markdown
from .packet_builder import _load_asset_map, build_step_evidence_packet

PROMPT_PATH = Path(__file__).resolve().parent / "prompt.md"
VALID_PROPOSAL_ACTIONS = {
    "repair_current_request",
    "reuse_existing_query",
    "rebuild_upstream",
    "investigate",
    "mark_blocked",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _fallback_request_from_step(step: dict) -> dict:
    """Deterministic fallback request template when LLM is disabled."""
    ep = step.get("endpoint") or "GET /"
    parts = ep.split(" ", 1)
    method = parts[0].upper() if len(parts) == 2 else "GET"
    path = parts[1] if len(parts) == 2 else ep
    query = {}
    body = {}
    for b in step.get("parameter_bindings") or []:
        tp = b.get("target_param") or ""
        loc, _, field = tp.partition(".")
        if b.get("from_step") is not None:
            val = f"{{{{step_{b['from_step']}.{b.get('from_field') or 'id'}}}}}"
        elif b.get("constant_value") is not None:
            val = b["constant_value"]
        else:
            continue
        if loc == "path":
            path = path.replace(f"{{{field}}}", str(val))
        elif loc == "query":
            query[field] = val
        elif loc == "body":
            body[field] = val
    return {
        "reasoning": "离线回退模式（未启用 LLM），仅填充静态已绑定字段。",
        "repair_proposal": {
            "action": "repair_current_request",
            "failure_class": "none",
            "upstream_step": None,
            "target_query_endpoint": None,
            "requirement_feedback": "",
            "proposed_changes": [],
            "remaining_unknowns": [],
        },
        "method": method,
        "path": path,
        "query": query,
        "headers": {},
        "body": body if method in {"POST", "PUT", "PATCH"} else None,
        "extract_outputs": {
            (p.get("field") or "id"): [f"data.{p.get('field') or 'id'}", p.get("field") or "id"]
            for p in (step.get("produces") or [{"field": "id"}])[:3]
        },
        "assumptions": ["未调用 LLM，其余 partial/unknown 字段需补充"],
    }


def verify_repair_proposal(
    proposal: dict | None,
    *,
    current_step: int,
    steps_by_num: dict[int, dict],
    mode: str,
) -> tuple[bool, str]:
    """Deterministically validate an LLM ``repair_proposal`` before updating execution plan."""
    if not isinstance(proposal, dict):
        return False, "missing_proposal_dict"
    action = str(proposal.get("action") or "repair_current_request").strip()
    if action not in VALID_PROPOSAL_ACTIONS:
        return False, f"invalid_action:{action}"

    if action == "rebuild_upstream":
        if mode == "bound_instance":
            return False, "bound_instance_mode_forbids_object_substitution"
        up_raw = proposal.get("upstream_step")
        try:
            up_step = int(up_raw) if up_raw is not None else None
        except (TypeError, ValueError):
            up_step = None
        if up_step is None or up_step not in steps_by_num:
            return False, f"unknown_upstream_step:{up_raw}"
        if up_step >= current_step:
            return False, f"non_preceding_upstream_step:{up_step}>={current_step}"
        feedback = str(proposal.get("requirement_feedback") or "").strip()
        changes = proposal.get("proposed_changes") or []
        if not feedback and not changes:
            return False, "rebuild_upstream_missing_feedback_and_changes"
        return True, "verified"

    if action == "reuse_existing_query":
        target_q = str(proposal.get("target_query_endpoint") or "").strip()
        cur_obj = steps_by_num.get(current_step) or {}
        alt_eps = {
            str(a.get("endpoint") or "").strip()
            for a in (cur_obj.get("alternatives") or [])
            if (a.get("kind") == "existing_query" or str(a.get("endpoint") or "").upper().startswith("GET "))
        }
        known_get = {
            str(s.get("endpoint") or "").strip()
            for s in steps_by_num.values()
            if str(s.get("endpoint") or "").upper().startswith("GET ")
        }
        if not target_q or (target_q not in alt_eps and target_q not in known_get):
            return False, f"unverified_query_candidate:{target_q}"
        return True, "verified"

    return True, "verified"


def _symbolize_request_for_replay(
    req_spec: dict,
    *,
    current_step: int,
    binding_store: RuntimeBindingStore,
    step_obj: dict,
) -> dict:
    """Ensure ``replay_test.py`` uses ``{{step_N.field}}`` symbolic bindings instead of stale live IDs."""
    dep_keys: set[str] = set()
    for b in step_obj.get("parameter_bindings") or []:
        if b.get("from_step") is not None and int(b["from_step"]) < current_step:
            dep_keys.add(f"step_{b['from_step']}.{b.get('from_field') or 'id'}")

    # Only substitute back values belonging to strictly earlier steps that aren't trivial short tokens
    substitutions: list[tuple[object, str]] = []
    for rec in binding_store.snapshot():
        if int(rec.get("source_step") or 0) >= current_step:
            continue
        val = rec.get("value")
        key = rec["key"]
        if val is None:
            continue
        if isinstance(val, str):
            if len(val) >= 3 or key in dep_keys:
                substitutions.append((val, f"{{{{{key}}}}}"))
        elif not isinstance(val, bool) and (isinstance(val, int) and (abs(val) >= 100 or key in dep_keys)):
            substitutions.append((val, f"{{{{{key}}}}}"))

    # Longest string first so partial substrings don't shadow full IDs
    substitutions.sort(key=lambda item: len(str(item[0])), reverse=True)

    def _walk(node):
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [_walk(v) for v in node]
        if isinstance(node, str):
            out = node
            for raw_val, ph in substitutions:
                if isinstance(raw_val, str):
                    if out == raw_val:
                        return ph
                    if len(raw_val) >= 3:
                        out = re.sub(
                            rf"(?<=[/=]){re.escape(raw_val)}(?=[/?&]|$)",
                            ph,
                            out,
                        )
                elif isinstance(raw_val, int):
                    sval = str(raw_val)
                    if out == sval:
                        return ph
                    out = re.sub(rf"(?<=[/=]){re.escape(sval)}(?=[/?&]|$)", ph, out)
            return out
        if not isinstance(node, bool) and isinstance(node, int):
            for raw_val, ph in substitutions:
                if isinstance(raw_val, int) and node == raw_val:
                    return ph
        return node

    out_spec = dict(req_spec or {})
    for field in ("path", "query", "headers", "body"):
        if field in out_spec and out_spec[field] is not None:
            out_spec[field] = _walk(out_spec[field])
    return out_spec


def _build_downstream_context(
    step: dict,
    *,
    ordered_steps: list[dict],
    target_step: dict | None,
    plan_mode: str,
    upstream_feedback: list[dict] | None = None,
) -> dict:
    """Assemble consumer demand context passed upstream to a preparation step."""
    snum = step.get("step")
    if step.get("role") == "target":
        return {
            "mode": plan_mode,
            "is_target_consumer": True,
            "target_object_state_constraints": (target_step or {}).get("object_state_constraints") or [],
            "target_branch_formulas": [
                {"expr": bf.get("expr"), "call_path": bf.get("call_path")}
                for bf in ((target_step or {}).get("branch_formulas") or [])[:4]
            ],
            "upstream_rebuild_feedback": list(upstream_feedback or []),
        }

    consumers = []
    for ds in ordered_steps:
        if (ds.get("step") or 0) <= (snum or 0):
            continue
        bound_params = [
            b.get("target_param")
            for b in ds.get("parameter_bindings") or []
            if b.get("from_step") == snum
        ]
        if bound_params:
            consumers.append({
                "consumer_step": ds.get("step"),
                "consumer_endpoint": ds.get("endpoint"),
                "bound_params": bound_params,
                "consumer_object_state_constraints": [
                    {
                        "entity": c.get("entity"),
                        "field": c.get("field"),
                        "operator": c.get("operator"),
                        "values": c.get("values"),
                        "value": c.get("value"),
                    }
                    for c in (ds.get("object_state_constraints") or [])[:4]
                ],
                "consumer_branch_formulas": [
                    {"expr": bf.get("expr"), "call_path": bf.get("call_path")}
                    for bf in (ds.get("branch_formulas") or [])[:3]
                ],
            })

    target_summary = {}
    if target_step:
        target_summary = {
            "target_endpoint": target_step.get("endpoint"),
            "target_branch_formulas": [
                {"expr": bf.get("expr"), "call_path": bf.get("call_path")}
                for bf in (target_step.get("branch_formulas") or [])[:4]
            ],
            "target_object_state_constraints": [
                {
                    "entity": c.get("entity"),
                    "field": c.get("field"),
                    "operator": c.get("operator"),
                    "values": c.get("values"),
                    "value": c.get("value"),
                }
                for c in (target_step.get("object_state_constraints") or [])[:6]
            ],
        }
    return {
        "mode": plan_mode,
        "downstream_consumers": consumers,
        "final_target_demands": target_summary,
        "upstream_rebuild_feedback": list(upstream_feedback or []),
    }


def run_dynamic_verifier(
    *,
    prerequisites_path: str | Path,
    run_dir: str | Path | None = None,
    config_path: str | Path | None = None,
    output_dir: str | Path | None = None,
    base_url: str | None = None,
    client=None,
    execute_http: bool = True,
    dry_run: bool = False,
    max_repairs: int = 2,
    max_cross_step_rebuilds: int = 2,
    extra_headers: dict | None = None,
    login_email: str | None = None,
    login_password: str | None = None,
) -> dict:
    """Run bounded cross-step LLM construction, proposal verification & dynamic execution."""
    prereq_file = Path(prerequisites_path)
    payload = json.loads(prereq_file.read_text(encoding="utf-8"))
    plans = payload.get("construction_plans") or []
    if not plans:
        raise ValueError(f"No construction_plans found in {prereq_file}")
    plan = plans[0]
    plan_mode = plan.get("mode") or payload.get("mode") or "existential_setup"
    ordered_steps = list(plan.get("ordered_steps") or [])
    steps_by_num = {int(s["step"]): s for s in ordered_steps if s.get("step") is not None}
    index_by_num = {int(s["step"]): i for i, s in enumerate(ordered_steps) if s.get("step") is not None}
    target_step = ordered_steps[-1] if ordered_steps else None

    resolved_run_dir = Path(run_dir) if run_dir else prereq_file.parent
    out_dir = Path(output_dir) if output_dir else (prereq_file.parent / "dynamic_verifier")
    out_dir.mkdir(parents=True, exist_ok=True)

    if client is None and not dry_run and config_path:
        client = client_from_yaml(config_path)

    # Read target.start_url from config_path if base_url not explicitly passed
    if not base_url and config_path and Path(config_path).exists():
        try:
            import yaml
            cfg_data = yaml.safe_load(Path(config_path).read_text(encoding="utf-8")) or {}
            base_url = (cfg_data.get("target") or {}).get("start_url")
        except Exception:
            pass

    system_prompt = PROMPT_PATH.read_text(encoding="utf-8")
    prompt_sha256 = hashlib.sha256(system_prompt.encode("utf-8")).hexdigest()[:16]
    asset_map = _load_asset_map(resolved_run_dir)
    session = HttpSession(base_url, extra_headers=extra_headers) if (execute_http and base_url and not dry_run) else None
    login_result = None
    if session and (login_email or os.environ.get("EXPLORER_USERNAME")):
        login_result = session.login_n8n_if_configured(
            login_email or os.environ.get("EXPLORER_USERNAME"),
            login_password or os.environ.get("EXPLORER_PASSWORD"),
        )

    trace_json_path = out_dir / "llm_reasoning_trace.json"
    trace_md_path = out_dir / "llm_reasoning_trace.md"
    report_json_path = out_dir / "dynamic_verification_report.json"
    report_md_path = out_dir / "dynamic_verification_report.md"
    replay_path = out_dir / "replay_test.py"
    target_endpoint_label = plan.get("target_endpoint") or ""

    def _flush_traces():
        trace_json_path.write_text(
            json.dumps(reasoning_traces, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        trace_md_path.write_text(
            render_reasoning_markdown(reasoning_traces, target_endpoint=target_endpoint_label),
            encoding="utf-8",
        )

    binding_store = RuntimeBindingStore()
    reasoning_traces: list[dict] = []
    step_report_by_num: dict[int, dict] = {}
    replay_step_by_num: dict[int, dict] = {}
    upstream_feedback_by_step: dict[int, list[dict]] = {}
    plan_changes: list[dict] = []
    accepted_requests: list[dict] = []
    rejected_conditions: list[dict] = []
    remaining_gaps: list[dict] = []
    text_only_suggestions: list[dict] = []
    executed_repairs: list[dict] = []

    plan_version = 1
    cross_step_rebuilds = 0
    server_reachable = True if session else False
    step_idx = 0

    while step_idx < len(ordered_steps):
        step = ordered_steps[step_idx]
        snum = int(step.get("step") or (step_idx + 1))
        ep = step.get("endpoint") or ""
        attempt = 0
        last_error: dict | None = None
        verified = False
        final_req_spec: dict | None = None
        exec_history: list[dict] = []
        seen_failures: set[tuple] = set()
        perm_fail_count = 0
        early_stop_reason: str | None = None
        blocked_by_proposal = False
        jumped_upstream = False
        max_attempts = (1 + max_repairs) if (session and server_reachable) else 1

        available_upstream = [s for s in steps_by_num if s < snum]
        ds_ctx = _build_downstream_context(
            step,
            ordered_steps=ordered_steps,
            target_step=target_step,
            plan_mode=plan_mode,
            upstream_feedback=upstream_feedback_by_step.get(snum),
        )

        while attempt < max_attempts:
            attempt += 1
            runtime_vars = binding_store.as_value_map()
            packet = build_step_evidence_packet(
                step,
                run_dir=resolved_run_dir,
                asset_map=asset_map,
                runtime_variables=runtime_vars,
                runtime_bindings_provenance=binding_store.snapshot(),
                previous_attempt_error=last_error,
                downstream_requirements=ds_ctx,
                plan_context={
                    "plan_version": plan_version,
                    "mode": plan_mode,
                    "available_upstream_steps": available_upstream,
                    "remaining_cross_step_rebuilds": max(0, max_cross_step_rebuilds - cross_step_rebuilds),
                },
            )
            trigger_reason = (
                f"error_repair({last_error.get('failure_class') or last_error.get('status')})"
                if last_error
                else ("upstream_rebuild" if upstream_feedback_by_step.get(snum) else "initial_step_synthesis")
            )

            if client is not None and not dry_run:
                print(
                    f"[dynamic_verifier] Step {snum} (v{plan_version}) attempt {attempt}: LLM synthesizing {ep} ({trigger_reason})...",
                    file=sys.stderr,
                    flush=True,
                )
                try:
                    llm_res = client.complete_with_reasoning(
                        system=system_prompt,
                        payload=packet,
                        stage=f"v{plan_version}_step_{snum}_attempt_{attempt}",
                    )
                except Exception as exc:
                    print(
                        f"[dynamic_verifier] Step {snum} attempt {attempt}: LLM FAILED: {exc}",
                        file=sys.stderr,
                        flush=True,
                    )
                    reasoning_traces.append({
                        "step": snum,
                        "endpoint": ep,
                        "attempt": attempt,
                        "plan_version": plan_version,
                        "trigger_reason": trigger_reason,
                        "model": getattr(client, "model", "unknown"),
                        "code_slices_refs": [s["ref"] for s in packet.get("code_slices") or []],
                        "reasoning_content": "",
                        "think_blocks": [],
                        "parsed": None,
                        "raw_content": "",
                        "error": str(exc),
                        "usage": {},
                    })
                    _flush_traces()
                    last_error = {"failure_class": "transient_network", "error": f"LLM failed: {exc}", "status": None}
                    if final_req_spec is None:
                        final_req_spec = _fallback_request_from_step(step)
                    break

                req_spec = llm_res["parsed"]
                print(
                    f"[dynamic_verifier] Step {snum} attempt {attempt}: LLM ok (tokens={llm_res.get('usage', {}).get('total_tokens', '?')})",
                    file=sys.stderr,
                    flush=True,
                )
                reasoning_traces.append({
                    "step": snum,
                    "endpoint": ep,
                    "attempt": attempt,
                    "plan_version": plan_version,
                    "trigger_reason": trigger_reason,
                    "model": llm_res["model"],
                    "code_slices_refs": [s["ref"] for s in packet.get("code_slices") or []],
                    "reasoning_content": llm_res["reasoning_content"],
                    "think_blocks": llm_res["think_blocks"],
                    "parsed": req_spec,
                    "raw_content": llm_res["raw_content"],
                    "usage": llm_res["usage"],
                })
                _flush_traces()
            else:
                req_spec = _fallback_request_from_step(step)
                reasoning_traces.append({
                    "step": snum,
                    "endpoint": ep,
                    "attempt": attempt,
                    "plan_version": plan_version,
                    "trigger_reason": "static_fallback",
                    "model": "none",
                    "code_slices_refs": [s["ref"] for s in packet.get("code_slices") or []],
                    "reasoning_content": "",
                    "think_blocks": [],
                    "parsed": req_spec,
                    "raw_content": json.dumps(req_spec, ensure_ascii=False, indent=2),
                    "usage": {},
                })
                _flush_traces()

            final_req_spec = req_spec
            proposal = req_spec.get("repair_proposal") if isinstance(req_spec, dict) else None
            proposal_action = str((proposal or {}).get("action") or "repair_current_request").strip()

            # Inspect cross-step / terminal proposals BEFORE sending another HTTP request!
            if isinstance(proposal, dict) and proposal_action in {
                "rebuild_upstream",
                "mark_blocked",
                "investigate",
                "reuse_existing_query",
            }:
                ok_prop, prop_reason = verify_repair_proposal(
                    proposal,
                    current_step=snum,
                    steps_by_num=steps_by_num,
                    mode=plan_mode,
                )
                if proposal_action == "rebuild_upstream":
                    if ok_prop and cross_step_rebuilds < max_cross_step_rebuilds:
                        up_step = int(proposal["upstream_step"])
                        invalidated = binding_store.invalidate_from_step(up_step)
                        plan_version += 1
                        cross_step_rebuilds += 1
                        fb_entry = {
                            "from_step": snum,
                            "from_endpoint": ep,
                            "plan_version": plan_version,
                            "failure_class": proposal.get("failure_class") or (last_error or {}).get("failure_class") or "object_state_unsatisfied",
                            "requirement_feedback": proposal.get("requirement_feedback") or "",
                            "proposed_changes": list(proposal.get("proposed_changes") or []),
                            "last_error": last_error,
                        }
                        upstream_feedback_by_step.setdefault(up_step, []).append(fb_entry)
                        change_rec = {
                            "plan_version": plan_version,
                            "kind": "rebuild_upstream",
                            "status": "executed",
                            "consumer_step": snum,
                            "upstream_step": up_step,
                            "invalidated_bindings": invalidated,
                            "requirement_feedback": fb_entry["requirement_feedback"],
                            "proposed_changes": fb_entry["proposed_changes"],
                        }
                        plan_changes.append(change_rec)
                        executed_repairs.append(change_rec)
                        # Drop invalid downstream replay steps >= up_step
                        for old_s in list(replay_step_by_num):
                            if old_s >= up_step:
                                replay_step_by_num.pop(old_s, None)
                        print(
                            f"[dynamic_verifier] Plan v{plan_version}: rebuild_upstream verified Step {snum} -> jumping back to Step {up_step} (invalidated {invalidated})",
                            file=sys.stderr,
                            flush=True,
                        )
                        jumped_upstream = True
                        break
                    else:
                        rej_reason = prop_reason if not ok_prop else "cross_step_rebuild_budget_exhausted"
                        change_rec = {
                            "plan_version": plan_version,
                            "kind": "rebuild_upstream",
                            "status": "rejected",
                            "reason": rej_reason,
                            "consumer_step": snum,
                            "upstream_step": proposal.get("upstream_step"),
                            "proposal": proposal,
                        }
                        plan_changes.append(change_rec)
                        text_only_suggestions.append({
                            "step": snum,
                            "endpoint": ep,
                            "reason": rej_reason,
                            "proposal": proposal,
                        })
                        if prop_reason == "bound_instance_mode_forbids_object_substitution":
                            rejected_conditions.append({
                                "step": snum,
                                "endpoint": ep,
                                "failure_class": "bound_instance_blocked",
                                "reason": prop_reason,
                            })
                            blocked_by_proposal = True
                            early_stop_reason = prop_reason
                            break
                        remaining_gaps.append({
                            "step": snum,
                            "endpoint": ep,
                            "kind": "rejected_cross_step_proposal",
                            "reason": rej_reason,
                        })
                        early_stop_reason = rej_reason
                        break

                elif proposal_action in {"mark_blocked", "investigate"}:
                    blocked_by_proposal = True
                    early_stop_reason = f"proposal_{proposal_action}"
                    for unk in proposal.get("remaining_unknowns") or []:
                        remaining_gaps.append({
                            "step": snum,
                            "endpoint": ep,
                            "kind": proposal_action,
                            "detail": unk,
                        })
                    if not (proposal.get("remaining_unknowns")):
                        remaining_gaps.append({
                            "step": snum,
                            "endpoint": ep,
                            "kind": proposal_action,
                            "detail": proposal.get("requirement_feedback") or (last_error or {}).get("response_text") or proposal_action,
                        })
                    break

                elif proposal_action == "reuse_existing_query":
                    if not ok_prop:
                        text_only_suggestions.append({
                            "step": snum,
                            "endpoint": ep,
                            "reason": prop_reason,
                            "proposal": proposal,
                        })
                        early_stop_reason = prop_reason
                        break
                    target_q = str(proposal.get("target_query_endpoint") or "").strip()
                    q_parts = target_q.split(" ", 1)
                    if len(q_parts) == 2:
                        req_spec["method"] = q_parts[0].upper()
                        if not str(req_spec.get("path") or "").startswith(q_parts[1].split("{", 1)[0]):
                            req_spec["path"] = q_parts[1]
                    plan_version += 1
                    change_rec = {
                        "plan_version": plan_version,
                        "kind": "reuse_existing_query",
                        "status": "executed",
                        "step": snum,
                        "from_endpoint": ep,
                        "to_endpoint": target_q,
                        "requirement_feedback": proposal.get("requirement_feedback") or "",
                    }
                    plan_changes.append(change_rec)
                    executed_repairs.append(change_rec)
                    ep = target_q

            if not (session and server_reachable):
                break

            resolved_path = resolve_placeholders(req_spec.get("path") or "/", runtime_vars)
            resolved_query = resolve_placeholders(req_spec.get("query") or {}, runtime_vars)
            resolved_headers = resolve_placeholders(req_spec.get("headers") or {}, runtime_vars)
            resolved_body = resolve_placeholders(req_spec.get("body"), runtime_vars)

            # Pre-send binding check: NEVER send raw unresolved {{step_N.field}} placeholders!
            missing_ph = find_unresolved_placeholders([resolved_path, resolved_query, resolved_headers, resolved_body])
            if missing_ph:
                print(
                    f"[dynamic_verifier] Step {snum} attempt {attempt}: BLOCKED BEFORE SEND due to unresolved placeholders {missing_ph}",
                    file=sys.stderr,
                    flush=True,
                )
                exec_history.append({
                    "attempt": attempt,
                    "blocked_before_send": True,
                    "unresolved_placeholders": missing_ph,
                    "request": {
                        "method": req_spec.get("method"),
                        "path": resolved_path,
                        "query": resolved_query,
                        "body": resolved_body,
                    },
                    "response": {
                        "reachable": True,
                        "ok": False,
                        "status": None,
                        "failure_class": "reference_or_binding",
                        "response_text": f"Blocked before send: unresolved placeholders {missing_ph}",
                        "error": "unresolved_placeholders",
                    },
                })
                rejected_conditions.append({
                    "step": snum,
                    "endpoint": ep,
                    "attempt": attempt,
                    "failure_class": "reference_or_binding",
                    "reason": f"未绑定引用未解析: {missing_ph}",
                })
                last_error = {
                    "status": None,
                    "failure_class": "reference_or_binding",
                    "unresolved_placeholders": missing_ph,
                    "response_text": f"Blocked before send: unresolved placeholders {missing_ph}. Only reference already-executed steps in runtime_variables.",
                    "error": "unresolved_placeholders",
                }
                continue

            resp = session.execute(
                method=req_spec.get("method") or "GET",
                path=resolved_path,
                query=resolved_query,
                headers=resolved_headers,
                body=resolved_body,
            )
            print(
                f"[dynamic_verifier] Step {snum} attempt {attempt}: HTTP {resp.get('status') or resp.get('error')} {req_spec.get('method')} {resolved_path}",
                file=sys.stderr,
                flush=True,
            )
            if not resp["reachable"]:
                exec_history.append({
                    "attempt": attempt,
                    "request": {
                        "method": req_spec.get("method"),
                        "path": resolved_path,
                        "query": resolved_query,
                        "body": resolved_body,
                    },
                    "response": {
                        "reachable": False,
                        "ok": False,
                        "status": None,
                        "failure_class": "transient_network",
                        "response_text": "",
                        "error": resp["error"],
                    },
                })
                server_reachable = False
                last_error = {"failure_class": "transient_network", "error": resp["error"], "reachable": False}
                break

            if resp["ok"]:
                verified = True
                exec_history.append({
                    "attempt": attempt,
                    "request": {
                        "method": req_spec.get("method"),
                        "path": resolved_path,
                        "query": resolved_query,
                        "body": resolved_body,
                    },
                    "response": {
                        "reachable": True,
                        "ok": True,
                        "status": resp["status"],
                        "response_text": resp["response_text"][:600],
                        "error": None,
                    },
                })
                parsed_resp = resp.get("response_json")
                extracted_now: dict = {}
                if isinstance(parsed_resp, dict):
                    for out_name, cand_paths in (req_spec.get("extract_outputs") or {}).items():
                        if isinstance(cand_paths, str):
                            cand_paths = [cand_paths]
                        for cp in cand_paths or []:
                            val = extract_dot_path(parsed_resp, cp)
                            if val is not None:
                                key = binding_store.record(
                                    step_num=snum,
                                    attempt=attempt,
                                    field_name=out_name,
                                    value=val,
                                    response_field_path=cp,
                                    plan_version=plan_version,
                                    evidence_ref=f"http:step_{snum}.attempt_{attempt}.{cp}",
                                    context={"endpoint": ep, "target_entity": step.get("target_entity")},
                                )
                                extracted_now[key] = val
                                break
                accepted_requests.append({
                    "step": snum,
                    "endpoint": ep,
                    "attempt": attempt,
                    "plan_version": plan_version,
                    "status": resp["status"],
                    "method": req_spec.get("method"),
                    "path": resolved_path,
                    "extracted_bindings": extracted_now,
                })
                if attempt > 1:
                    executed_repairs.append({
                        "plan_version": plan_version,
                        "kind": proposal_action or "repair_current_request",
                        "status": "executed",
                        "step": snum,
                        "endpoint": ep,
                        "attempt": attempt,
                    })
                break

            # Failure classification & duplicate-error early stop
            cls_info = classify_http_failure(resp["status"], resp["response_text"], True)
            fclass = cls_info["failure_class"]
            exec_history.append({
                "attempt": attempt,
                "request": {
                    "method": req_spec.get("method"),
                    "path": resolved_path,
                    "query": resolved_query,
                    "body": resolved_body,
                },
                "response": {
                    "reachable": True,
                    "ok": False,
                    "status": resp["status"],
                    "failure_class": fclass,
                    "failure_reason": cls_info["reason"],
                    "response_text": resp["response_text"][:600],
                    "error": resp["error"],
                },
            })
            rejected_conditions.append({
                "step": snum,
                "endpoint": ep,
                "attempt": attempt,
                "status": resp["status"],
                "failure_class": fclass,
                "reason": resp["response_text"][:300],
            })
            req_sig = (
                str(req_spec.get("method") or "").upper(),
                resolved_path,
                json.dumps(resolved_query or {}, sort_keys=True, ensure_ascii=False),
                json.dumps(resolved_body, sort_keys=True, ensure_ascii=False),
                fclass,
                resp["status"],
            )
            if fclass == "permission_or_license":
                perm_fail_count += 1
            if req_sig in seen_failures:
                early_stop_reason = "duplicate_structural_failure"
                break
            seen_failures.add(req_sig)
            if perm_fail_count >= 2:
                early_stop_reason = "repeated_permission_or_license_blocker"
                break

            last_error = {
                "status": resp["status"],
                "failure_class": fclass,
                "failure_reason": cls_info["reason"],
                "response_text": resp["response_text"][:800],
                "error": resp["error"],
            }

        if jumped_upstream:
            up_step = int(plan_changes[-1]["upstream_step"])
            step_idx = index_by_num[up_step]
            continue

        if verified:
            dyn_status = "dynamic_verified"
            sym_spec = _symbolize_request_for_replay(
                final_req_spec or {},
                current_step=snum,
                binding_store=binding_store,
                step_obj=step,
            )
            replay_step_by_num[snum] = {"step": snum, "endpoint": ep, "request": sym_spec}
        elif session and not server_reachable:
            dyn_status = "synthesized_server_unreachable"
            sym_spec = _symbolize_request_for_replay(
                final_req_spec or {},
                current_step=snum,
                binding_store=binding_store,
                step_obj=step,
            )
            replay_step_by_num[snum] = {"step": snum, "endpoint": ep, "request": sym_spec}
        elif blocked_by_proposal or early_stop_reason:
            dyn_status = f"blocked:{early_stop_reason}"
        elif session and exec_history:
            dyn_status = "failed_after_repairs"
        else:
            dyn_status = "synthesized_only"
            replay_step_by_num[snum] = {"step": snum, "endpoint": ep, "request": final_req_spec or {}}

        if not verified and dyn_status != "synthesized_only":
            remaining_gaps.append({
                "step": snum,
                "endpoint": ep,
                "kind": dyn_status,
                "detail": (last_error or {}).get("response_text") or early_stop_reason or "未能验证通过",
            })

        cur_vars = binding_store.as_value_map()
        step_report_by_num[snum] = {
            "step": snum,
            "endpoint": ep,
            "static_readiness": step.get("readiness") or {},
            "dynamic_status": dyn_status,
            "early_stop_reason": early_stop_reason,
            "attempts": attempt,
            "plan_version": plan_version,
            "synthesized_request": final_req_spec,
            "execution_history": exec_history,
            "extracted_runtime_vars": {
                k: v for k, v in cur_vars.items() if k.startswith(f"step_{snum}.")
            },
            "supplemented_evidence": (
                [
                    f"已实测 {ep} 返回 2xx（请求被服务端接受，未做字段删减实验）",
                    *(
                        [f"已从真实响应提取 {', '.join(k for k in cur_vars if k.startswith(f'step_{snum}.'))}"]
                        if any(k.startswith(f"step_{snum}.") for k in cur_vars) else []
                    ),
                ]
                if verified else []
            ),
        }
        step_idx += 1

    step_reports = [step_report_by_num[n] for n in sorted(step_report_by_num)]
    replay_steps = [replay_step_by_num[n] for n in sorted(replay_step_by_num)]

    _flush_traces()
    replay_path.write_text(
        generate_replay_script(replay_steps, default_base_url=base_url or "http://127.0.0.1:5678"),
        encoding="utf-8",
    )

    target_step_report = step_report_by_num.get(int(target_step["step"])) if target_step else None
    target_verified = bool(target_step_report and target_step_report.get("dynamic_status") == "dynamic_verified")

    report_payload = {
        "generated_at": _now_iso(),
        "target_endpoint": plan.get("target_endpoint"),
        "mode": plan_mode,
        "base_url": base_url,
        "server_reachable": server_reachable if session else None,
        "login_result": login_result,
        "prompt_sha256": prompt_sha256,
        "plan_version": plan_version,
        "cross_step_rebuilds": cross_step_rebuilds,
        "llm_calls": len(reasoning_traces),
        "llm_usage": getattr(client, "usage", {}) if client else {},
        "runtime_bindings": binding_store.snapshot(),
        "accepted_requests": accepted_requests,
        "rejected_conditions": rejected_conditions,
        "plan_changes": plan_changes,
        "remaining_gaps": remaining_gaps,
        "summary": {
            "params_constructed": all(
                sr.get("dynamic_status") == "dynamic_verified" or sr.get("synthesized_request") is not None
                for sr in step_reports
            ),
            "target_condition_satisfied": "verified_accepted_2xx" if target_verified else "not_satisfied",
            "executed_repairs": executed_repairs,
            "text_only_suggestions": text_only_suggestions,
            "next_agent_tasks": remaining_gaps,
        },
        "steps": step_reports,
        "outputs": {
            "reasoning_trace_json": str(trace_json_path),
            "reasoning_trace_md": str(trace_md_path),
            "replay_script": str(replay_path),
        },
    }
    report_json_path.write_text(
        json.dumps(report_payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    report_md_lines = [
        f"# 动态验证与证据补充报告（目标：`{plan.get('target_endpoint')}`）",
        "",
        f"- 模式：`{plan_mode}` | 最终计划版本：`v{plan_version}`（跨步重建 {cross_step_rebuilds} 次） | Prompt SHA：`{prompt_sha256}`",
        f"- 目标服务：`{base_url or '未指定'}` | 连通性：`{report_payload['server_reachable']}` | 目标验收：`{report_payload['summary']['target_condition_satisfied']}`",
        f"- LLM 推理次数：**{len(reasoning_traces)}** | 思考留痕：[llm_reasoning_trace.md](file:///{str(trace_md_path).replace(chr(92), '/')})",
        f"- 可直接运行测试脚本：[replay_test.py](file:///{str(replay_path).replace(chr(92), '/')})",
        "",
        "| 步骤 | 接口 | 动态验证状态 | 尝试次数 | 补充的硬证据 |",
        "| ---: | --- | --- | ---: | --- |",
    ]
    for sr in step_reports:
        ev = "；".join(sr["supplemented_evidence"]) or (sr["synthesized_request"] or {}).get("reasoning", "—")[:80]
        report_md_lines.append(
            f"| {sr['step']} | `{sr['endpoint']}` | `{sr['dynamic_status']}` | {sr['attempts']} | {ev.replace('|', '/')} |"
        )
    report_md_path.write_text("\n".join(report_md_lines), encoding="utf-8")

    return report_payload
