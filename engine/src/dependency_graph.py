"""Context-aware reverse dependency graph for prerequisite analysis.

The important design point is that `entity + field` is only a *recall key*.
A dependency edge is not created unless the producer candidate can be unified
with the consumer's context, constraints and target mode.

Terms:
  requirement       What a specific consumer needs (not just an object field).
  producer          A candidate that can supply the requirement.
  context binding   Variable-level identities (E1, W1, P1, U1), not type names.
  target_mode       bound_instance: a specific existing instance is required.
                    existential:    any instance satisfying constraints is enough.
  unresolved        The candidate is kept, and the unknown becomes a new task.
  conflict          The candidate is rejected with evidence/reason.
"""

from __future__ import annotations

import copy
import json
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable

from .util import now_iso, stable_json

TARGET_MODES = {"bound_instance", "existential"}
PURPOSES = {"prerequisite_discovery", "bound_instance", "existential_setup"}
PRODUCER_KINDS = {"existing_query", "construct_new", "store_write", "route_param", "manual"}
PRODUCER_RELATIONS = {"historical_origin", "setup_alternative", "existing_source", "caller_input"}


def _var_id(prefix: str = "V") -> str:
    return prefix


def _normalise_var(value) -> dict:
    """Return a variable descriptor without inventing an identity."""
    if isinstance(value, dict):
        result = dict(value)
        result.setdefault("var", result.get("id") or "?")
        result.setdefault("entity", result.get("entity") or "Unknown")
        result.setdefault("known", bool(result.get("id")))
        return result
    if isinstance(value, str):
        return {"var": value, "entity": "Unknown", "id": None, "known": False}
    return {"var": "?", "entity": "Unknown", "id": None, "known": False}


@dataclass
class Requirement:
    id: str
    entity: str
    field: str
    consumer_endpoint: str
    consumer_callsites: list[str] = field(default_factory=list)
    role: str = "target"
    target_mode: str = "existential"
    purpose: str = "prerequisite_discovery"
    subject: str = "V1"
    context: dict[str, dict] = field(default_factory=dict)
    constraints: list[dict] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    call_path: str | None = None

    def __post_init__(self):
        if self.target_mode not in TARGET_MODES:
            raise ValueError(f"invalid target_mode: {self.target_mode}")
        if self.purpose not in PURPOSES:
            raise ValueError(f"invalid purpose: {self.purpose}")
        self.context = {key: _normalise_var(value) for key, value in self.context.items()}

    def signature(self) -> str:
        return stable_json({
            "entity": self.entity,
            "field": self.field,
            "consumer": self.consumer_endpoint,
            "callsites": sorted(self.consumer_callsites),
            "role": self.role,
            "target_mode": self.target_mode,
            "purpose": self.purpose,
            "subject": self.subject,
            "context": self.context,
            "constraints": self.constraints,
        })

    def to_dict(self) -> dict:
        return {
            "requirement_id": self.id,
            "entity": self.entity,
            "field": self.field,
            "consumer": {
                "endpoint": self.consumer_endpoint,
                "callsites": self.consumer_callsites,
                "call_path": self.call_path,
            },
            "role": self.role,
            "target_mode": self.target_mode,
            "purpose": self.purpose,
            "subject": self.subject,
            "context": self.context,
            "constraints": self.constraints,
            "evidence_refs": self.evidence_refs,
            "unresolved": self.unresolved,
        }


@dataclass
class ProducerCandidate:
    id: str
    endpoint: str
    method: str
    entity: str
    field: str
    kind: str = "existing_query"
    relation: str = "setup_alternative"
    response_path: str | None = None
    context: dict[str, dict] = field(default_factory=dict)
    constraints: list[dict] = field(default_factory=list)
    guarantees: list[dict] = field(default_factory=list)
    requires: list[dict] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    source: str = "static"
    source_expr: str | None = None
    source_kind: str | None = None
    caller: str | None = None
    agent_validation: str | None = None
    derivation: dict | None = None
    validated_relations: list[dict] = field(default_factory=list)

    def __post_init__(self):
        if self.kind not in PRODUCER_KINDS:
            raise ValueError(f"invalid producer kind: {self.kind}")
        if self.relation not in PRODUCER_RELATIONS:
            raise ValueError(f"invalid producer relation: {self.relation}")
        self.context = {key: _normalise_var(value) for key, value in self.context.items()}

    def to_dict(self) -> dict:
        return {
            "producer_id": self.id,
            "endpoint": self.endpoint,
            "method": self.method,
            "entity": self.entity,
            "field": self.field,
            "kind": self.kind,
            "relation": self.relation,
            "response_path": self.response_path,
            "context": self.context,
            "constraints": self.constraints,
            "guarantees": self.guarantees,
            "requires": [
                item.to_dict() if isinstance(item, Requirement) else item
                for item in self.requires
            ],
            "evidence_refs": self.evidence_refs,
            "source": self.source,
            "source_expr": self.source_expr,
            "source_kind": self.source_kind,
            "caller": self.caller,
            "agent_validation": self.agent_validation,
            "derivation": self.derivation,
            "validated_relations": self.validated_relations,
        }


def _constraint_key(constraint: dict) -> str:
    return stable_json(constraint, )


def _requirements_conflict(left: dict, right: dict) -> bool:
    """Only explicit contradictions count; unknown is not a conflict."""
    if (left.get("kind") != right.get("kind")
            and not ({left.get("kind"), right.get("kind")} <= {"state", "status"})):
        return False
    if left.get("kind") == "equality":
        return (left.get("subject") == right.get("subject")
                and left.get("field") == right.get("field")
                and left.get("value") != right.get("value"))
    if left.get("kind") == "state":
        if (left.get("subject") != right.get("subject")
                or left.get("field") != right.get("field")):
            return False
        left_values = left.get("values")
        right_values = right.get("values")
        if isinstance(left_values, list) and isinstance(right_values, list):
            return not set(left_values) & set(right_values)
        if left.get("operator") == "eq" and right.get("operator") == "eq":
            return left.get("value") != right.get("value")
    if left.get("kind") == "status":
        if (left.get("subject") != right.get("subject")
                or left.get("field") != right.get("field")):
            return False
        left_values = left.get("values")
        right_values = right.get("values")
        if isinstance(left_values, list) and isinstance(right_values, list):
            return not set(left_values) & set(right_values)
    return False


def _constraint_proven(required: dict, facts: list[dict]) -> tuple[bool, dict | None]:
    """Return (proven, conflict). Only explicit supported predicates count."""
    kind = required.get("kind")
    if kind not in {"equality", "state", "status", "boolean"}:
        return False, None
    for fact in facts:
        if _requirements_conflict(required, fact):
            return False, fact
        if kind == "equality":
            if (fact.get("kind") == "equality"
                    and fact.get("subject") == required.get("subject")
                    and fact.get("field") == required.get("field")
                    and fact.get("value") == required.get("value")):
                return True, None
        elif kind == "boolean":
            if (fact.get("kind") == "boolean"
                    and fact.get("subject") == required.get("subject")
                    and fact.get("field") == required.get("field")
                    and fact.get("value") == required.get("value")):
                return True, None
        elif kind in {"state", "status"}:
            if (fact.get("kind") in {"state", "status"}
                    and fact.get("subject") == required.get("subject")
                    and fact.get("field") == required.get("field")):
                req_values = required.get("values")
                fact_values = fact.get("values")
                if (isinstance(req_values, list) and isinstance(fact_values, list)
                        and set(fact_values).issubset(set(req_values))):
                    return True, None
    return False, None


class Backtracer:
    def __init__(self, *, producer_lookup: Callable[[str, str], list[ProducerCandidate]],
                 relation_lookup: Callable[[str, str], list[dict]] | None = None,
                 max_tasks: int = 1500, max_depth: int = 8,
                 max_candidates: int = 20):
        self.producer_lookup = producer_lookup
        self.relation_lookup = relation_lookup
        self.max_tasks = max_tasks
        self.max_depth = max_depth
        self.max_candidates = max_candidates
        self.tasks = 0
        self.budget_exhausted = False
        self.requirements: list[Requirement] = []
        self.producers: list[ProducerCandidate] = []
        self.edges: list[dict] = []
        self.conflicts: list[dict] = []
        self.unknowns: list[dict] = []
        self.investigations: list[dict] = []
        self._seen_requirements: set[str] = set()
        self._seen_producers: set[str] = set()
        self._id_counter = 0

    def _next_requirement_id(self) -> str:
        self._id_counter += 1
        return f"req_{self._id_counter:04d}"

    def _error(self, message: str, **extra):
        return {"message": message, **extra}

    def _add_investigation(self, data: dict) -> None:
        item = {
            "task_id": f"inv_{len(self.investigations) + 1:04d}",
            "status": "blocked",
            "required_input": data.get("reason") or "需要额外代码或响应证据",
            **data,
        }
        self.investigations.append(item)

    def _add_requirement(self, requirement: Requirement) -> bool:
        key = requirement.signature()
        if key in self._seen_requirements:
            return False
        self._seen_requirements.add(key)
        self.requirements.append(requirement)
        return True

    def _add_producer(self, producer: ProducerCandidate) -> bool:
        if producer.id in self._seen_producers:
            return False
        self._seen_producers.add(producer.id)
        self.producers.append(producer)
        return True

    def unify(self, requirement: Requirement, producer: ProducerCandidate) -> dict:
        """Unify a producer with the consumer context.

        Returns:
          status: supported | candidate | conflict
          bindings: variable bindings that became known
          unresolved: constraints that still need an investigation
          conflicts: concrete contradictions
        """
        bindings: dict[str, dict] = {}
        unresolved: list[dict] = []
        conflicts: list[dict] = []

        # A bound instance cannot be replaced by a setup alternative.
        # Historical origin is different: the current object may have been
        # created by an earlier run, but that does not allow creating a new
        # object as a substitute now.
        if (requirement.target_mode == "bound_instance"
                and producer.kind == "construct_new"
                and producer.relation == "setup_alternative"):
            conflicts.append({
                "kind": "target_mode",
                "reason": "bound_instance_cannot_be_substituted",
                "requirement": requirement.id,
                "producer": producer.id,
                "detail": "目标要求特定对象实例，不能用新建实例替代",
            })
        if (requirement.purpose == "bound_instance"
                and producer.relation == "setup_alternative"
                and producer.kind == "construct_new"):
            conflicts.append({
                "kind": "purpose",
                "reason": "bound_instance_setup_alternative_rejected",
                "requirement": requirement.id,
                "producer": producer.id,
                "detail": "绑定实例分析不允许把新建对象作为替代方案",
            })

        target_context_keys = {
            key for key, value in requirement.context.items()
            if value.get("role") == "target" or value.get("entity") == requirement.entity
        }
        # Context keys are variable-level identities, never just type names.
        for key, consumer_var in requirement.context.items():
            producer_var = producer.context.get(key)
            if producer_var is None:
                unresolved.append({
                    "kind": "context_missing",
                    "key": key,
                    "entity": consumer_var.get("entity"),
                    "requirement": requirement.id,
                    "producer": producer.id,
                    "reason": f"生产者没有提供 {key} 的上下文",
                })
                continue
            c_known = consumer_var.get("known")
            p_known = producer_var.get("known")
            c_id = consumer_var.get("id")
            p_id = producer_var.get("id")
            if c_known and p_known and c_id != p_id:
                conflicts.append({
                    "kind": "context_identity",
                    "key": key,
                    "consumer": consumer_var,
                    "producer": producer_var,
                    "reason": "上下文变量指向不同实例",
                })
            elif c_known and not p_known:
                unresolved.append({
                    "kind": "context_identity",
                    "key": key,
                    "consumer": consumer_var,
                    "producer": producer_var,
                    "reason": "生产者上下文尚未绑定到当前实例",
                })
            elif not c_known and p_known:
                if requirement.target_mode == "bound_instance" and key in target_context_keys:
                    # A concrete existing object can be a candidate for a
                    # bound target, but it cannot be treated as the target
                    # until the identity is independently matched.
                    unresolved.append({
                        "kind": "bound_instance_identity_unconfirmed",
                        "key": key,
                        "consumer": consumer_var,
                        "producer": producer_var,
                        "requirement": requirement.id,
                        "producer_id": producer.id,
                        "reason": "目标要求特定实例，候选对象 ID 尚未与当前目标匹配",
                    })
                else:
                    bindings[key] = producer_var
            elif not c_known and not p_known:
                unresolved.append({
                    "kind": "context_identity",
                    "key": key,
                    "entity": consumer_var.get("entity"),
                    "requirement": requirement.id,
                    "producer": producer.id,
                    "reason": "双方上下文都未确定",
                })
            # both known and equal -> supported
        for key, producer_var in producer.context.items():
            if key not in requirement.context:
                unresolved.append({
                    "kind": "context_added",
                    "key": key,
                    "producer": producer_var,
                    "requirement": requirement.id,
                    "reason": "生产者引入了消费者未声明的上下文",
                })

        # Producer constraints must be compatible with consumer constraints.
        for producer_constraint in producer.constraints:
            matched = False
            for consumer_constraint in requirement.constraints:
                if _constraint_key(producer_constraint) == _constraint_key(consumer_constraint):
                    matched = True
                    break
                if _requirements_conflict(producer_constraint, consumer_constraint):
                    conflicts.append({
                        "kind": "constraint_conflict",
                        "consumer": consumer_constraint,
                        "producer": producer_constraint,
                        "reason": "生产者约束与消费点约束矛盾",
                    })
                    matched = True
                    break
            if not matched:
                unresolved.append({
                    "kind": "constraint_unproven",
                    "constraint": producer_constraint,
                    "requirement": requirement.id,
                    "producer": producer.id,
                    "reason": "生产者声明的约束没有在消费点得到证明",
                })

        # Solve the consumer's own predicates against producer guarantees.
        # A missing fact is unresolved, never silently supported.
        for required_constraint in requirement.constraints:
            proven, contradicting = _constraint_proven(
                required_constraint, producer.guarantees
            )
            if contradicting:
                conflicts.append({
                    "kind": "consumer_constraint_conflict",
                    "required": required_constraint,
                    "fact": contradicting,
                    "reason": "生产者保证与消费点要求矛盾",
                })
            elif not proven:
                unresolved.append({
                    "kind": "consumer_requirement_unproven",
                    "constraint": required_constraint,
                    "requirement": requirement.id,
                    "producer": producer.id,
                    "reason": "消费点要求的状态/条件没有生产者证据",
                })

        status = "conflict" if conflicts else ("candidate" if unresolved else "supported")
        return {
            "status": status,
            "bindings": bindings,
            "unresolved": unresolved,
            "conflicts": conflicts,
        }

    def _resolve_relations(self, requirement: Requirement, result: dict) -> None:
        """Turn unresolved context relations into investigation tasks.

        The resolver is intentionally optional. Without code evidence we must
        keep the unknown and keep searching, not silently accept it.
        """
        if self.relation_lookup:
            for item in result.get("unresolved", []):
                if item.get("kind") not in {
                    "context_identity", "context_missing",
                    "bound_instance_identity_unconfirmed",
                }:
                    continue
                key = item.get("key")
                entity = (requirement.context.get(key) or {}).get("entity")
                if not entity:
                    continue
                for relation in self.relation_lookup(key, entity):
                    self._add_investigation({
                        "requirement": requirement.id,
                        "context_key": key,
                        "entity": entity,
                        **relation,
                    })

    def run(self, initial_requirements: list[Requirement]) -> dict:
        used_ids = []
        for requirement in initial_requirements:
            try:
                used_ids.append(int(requirement.id.rsplit("_", 1)[-1]))
            except (TypeError, ValueError):
                pass
        self._id_counter = max(used_ids or [0])
        queue: deque[tuple[Requirement, int, str | None]] = deque()
        for requirement in initial_requirements:
            queue.append((requirement, 0, "root"))
        while queue:
            if self.tasks >= self.max_tasks:
                self.budget_exhausted = True
                break
            requirement, depth, parent = queue.popleft()
            self.tasks += 1
            if not self._add_requirement(requirement):
                continue
            if depth > self.max_depth:
                self.unknowns.append({
                    "kind": "depth_exhausted",
                    "requirement": requirement.id,
                    "depth": depth,
                    "reason": "超过调用上下文深度预算",
                })
                continue
            candidates = self.producer_lookup(requirement.entity, requirement.field)
            if not candidates:
                self.unknowns.append({
                    "kind": "missing_source",
                    "requirement": requirement.id,
                    "reason": "没有找到生产者候选",
                })
            outcomes = []
            for index, producer in enumerate(candidates[: self.max_candidates]):
                self._add_producer(producer)
                result = self.unify(requirement, producer)
                outcomes.append(result["status"])
                edge = {
                    "from": requirement.id,
                    "to": producer.id,
                    "kind": "produced_by",
                    "status": result["status"],
                    "bindings": result["bindings"],
                    "unresolved": result["unresolved"],
                    "conflicts": result["conflicts"],
                    "evidence_refs": producer.evidence_refs,
                }
                self.edges.append(edge)
                if result["status"] == "conflict":
                    self.conflicts.extend(result["conflicts"])
                    continue
                if result["status"] == "candidate":
                    for item in result["unresolved"]:
                        self.unknowns.append({
                            "kind": "unresolved_constraint",
                            "requirement": requirement.id,
                            "producer": producer.id,
                            **item,
                        })
                    if self.relation_lookup:
                        self._resolve_relations(requirement, result)
                    else:
                        for item in result["unresolved"]:
                            self._add_investigation({
                                "requirement": requirement.id,
                                "producer": producer.id,
                                "kind": item.get("kind"),
                                "reason": item.get("reason"),
                            })
                    # Keep expanding: uncertainty is a task, not a stop sign.
                    for sub in producer.requires or []:
                        sub_req = self._sub_requirement(
                            sub, parent=producer, requirement=requirement,
                            bindings=result["bindings"], depth=depth + 1,
                        )
                        queue.append((sub_req, depth + 1, producer.id))
                    continue
                # supported: expand producer inputs as AND requirements
                for sub in producer.requires or []:
                    sub_req = self._sub_requirement(
                        sub, parent=producer, requirement=requirement,
                        bindings=result["bindings"], depth=depth + 1,
                    )
                    queue.append((sub_req, depth + 1, producer.id))
            if candidates and outcomes and all(status == "conflict" for status in outcomes):
                self.unknowns.append({
                    "kind": "no_viable_candidate",
                    "requirement": requirement.id,
                    "reason": "所有生产者候选均被冲突拒绝",
                })
        return self.result()

    def _sub_requirement(self, spec: dict, *, parent: ProducerCandidate,
                         requirement: Requirement, bindings: dict,
                         depth: int) -> Requirement:
        context = copy.deepcopy(requirement.context)
        context.update(bindings)
        context.update(spec.get("context") or {})
        return Requirement(
            id=self._next_requirement_id(),
            entity=spec.get("entity") or "Unknown",
            field=spec.get("field") or "id",
            consumer_endpoint=parent.endpoint,
            consumer_callsites=parent.evidence_refs,
            role=spec.get("role") or "required",
            target_mode=spec.get("target_mode") or "existential",
            purpose=spec.get("purpose") or "prerequisite_discovery",
            subject=spec.get("subject") or _var_id("V"),
            context=context,
            constraints=list(spec.get("constraints") or []),
            evidence_refs=parent.evidence_refs,
            unresolved=[],
            call_path=parent.endpoint,
        )

    def result(self) -> dict:
        supported = sum(1 for edge in self.edges if edge["status"] == "supported")
        candidate = sum(1 for edge in self.edges if edge["status"] == "candidate")
        return {
            "schema_version": 1,
            "generated_at": now_iso(),
            "requirements": [item.to_dict() for item in self.requirements],
            "producers": [item.to_dict() for item in self.producers],
            "edges": self.edges,
            "conflicts": self.conflicts,
            "unknowns": self.unknowns,
            "investigations": self.investigations,
            "summary": {
                "requirements": len(self.requirements),
                "producers": len(self.producers),
                "edges": len(self.edges),
                "supported_edges": supported,
                "candidate_edges": candidate,
                "conflicts": len(self.conflicts),
                "unknowns": len(self.unknowns),
                "tasks": self.tasks,
                "budget_exhausted": self.budget_exhausted,
            },
            "coverage": {
                "trace_coverage": "partial" if (self.unknowns or self.budget_exhausted) else "complete",
                "hierarchy_coverage": "partial" if self.requirements else "none",
                "instance_coverage": "unverified",
                "predicate_coverage": "unknown" if any(
                    req.get("constraints") for req in [item.to_dict() for item in self.requirements]
                ) else "none",
                "closed": bool(self.requirements) and not self.unknowns and not self.budget_exhausted,
                "note": "closed 仅表示本次证据和预算内没有未解决项，不证明服务端状态。",
            },
        }


def export_dependency_graph(payload: dict, run_dir) -> dict:
    from pathlib import Path
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    graph_path = run_dir / "dependency_graph.json"
    graph_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# 前置依赖回溯",
        "",
        f"- 需求数：{payload['summary']['requirements']}",
        f"- 生产者候选：{payload['summary']['producers']}",
        f"- 边：{payload['summary']['edges']}",
        f"- 已支持边：{payload['summary']['supported_edges']}",
        f"- 候选边：{payload['summary']['candidate_edges']}",
        f"- 冲突：{payload['summary']['conflicts']}",
        f"- 未知：{payload['summary']['unknowns']}",
        f"- 预算耗尽：{payload['summary']['budget_exhausted']}",
        "",
    ]
    plans = payload.get("construction_plans") or []
    if plans:
        lines += ["## 双向前置构造方案", ""]
        for plan in plans:
            lines += [
                f"### 目标接口：`{plan.get('target_endpoint')}`（模式：`{plan.get('mode')}`，共 {plan.get('step_count')} 步）",
                "",
                "| 步骤 | 角色 | 接口 | 产出 | 参数绑定（含证据强度） | 外部输入 / 歧义 | 五维就绪度（来源/参数/提取/展开/满足） | 备选接口 |",
                "| ---: | --- | --- | --- | --- | --- | --- | --- |",
            ]
            for step in plan.get("ordered_steps") or []:
                produces = ", ".join(
                    f"{p.get('entity')}.{p.get('field')}" for p in step.get("produces") or []
                ) or "—"
                bindings_parts = []
                for b in step.get("parameter_bindings") or []:
                    ev_level = b.get("evidence_level") or ""
                    ev_tag = (
                        "已证实" if ev_level == "static_dataflow_proven"
                        else ("条件改写" if ev_level == "conditional_transform" else "候选")
                    )
                    if b.get("from_step") is not None:
                        bindings_parts.append(
                            f"{b['target_param']} ← Step {b['from_step']}.{b.get('from_field') or 'id'} [{ev_tag}:{b.get('support')}]"
                        )
                    elif b.get("constant_value") is not None:
                        bindings_parts.append(f"{b['target_param']} = {b['constant_value']} [{ev_tag}]")
                    elif b.get("support") == "conditional_mutation":
                        cm = b.get("conditional_mutation") or {}
                        conds = " && ".join(cm.get("conditions") or []) or "if(...)"
                        bindings_parts.append(
                            f"{b['target_param']} = {cm.get('assigned_value')} when ({conds}) [条件改写]"
                        )
                ext_parts = [
                    f"{e.get('location')}.{e.get('field_path')}"
                    for e in (step.get("external_inputs") or [])[:6]
                ]
                amb_parts = [
                    f"⚠{a.get('location')}.{a.get('field_path')}(歧义)"
                    for a in (step.get("ambiguous_inputs") or [])[:4]
                ]
                ext_all = ext_parts + amb_parts
                rd = step.get("readiness") or {}
                def _dim_badge(d):
                    if isinstance(d, dict):
                        st = d.get("status")
                        return {"complete": "完整", "partial": "部分", "none_needed": "无依赖", "none": "无", "unresolved": "未解", "unknown": "unknown"}.get(st, str(st))
                    return "✓" if d else "✗"
                rd_str = "/".join([
                    _dim_badge(rd.get("source_evidence")),
                    _dim_badge(rd.get("parameter_construction")),
                    _dim_badge(rd.get("condition_extraction")),
                    _dim_badge(rd.get("condition_expansion")),
                    _dim_badge(rd.get("current_satisfaction")),
                ])
                alt_parts = [a.get("endpoint") for a in (step.get("alternatives") or [])[:3] if a.get("endpoint")]
                lines.append(
                    "| {step} | {role} | `{ep}` | {prod} | {bind} | {ext} | {rd} | {alt} |".format(
                        step=step.get("step"),
                        role=step.get("role"),
                        ep=step.get("endpoint"),
                        prod=produces.replace("|", "\\|"),
                        bind=("; ".join(bindings_parts) or "—").replace("|", "\\|"),
                        ext=(", ".join(ext_all) or "—").replace("|", "\\|"),
                        rd=rd_str,
                        alt=(", ".join(alt_parts) or "—").replace("|", "\\|"),
                    )
                )
            # Render candidate routes (create_new vs reuse_existing)
            routes = plan.get("candidate_routes") or []
            if routes:
                lines += ["", "#### 候选构造路线（并行备选）", ""]
                for r in routes:
                    step_chain = " -> ".join(f"`{s}`" for s in (r.get("steps") or []))
                    lines.append(f"- **{r.get('route_id')}**（{r.get('description') or r.get('kind')}）：{step_chain}")

            # Render per-entry OR/AND preconditions with category & scope
            pre_rows = []
            for step in plan.get("ordered_steps") or []:
                for p in (step.get("preconditions") or [])[:8]:
                    pre_rows.append((step.get("step"), p))
            if pre_rows:
                lines += [
                    "",
                    "#### 前端入口前置条件（同入口为 AND，不同入口为 OR；作用域为前端入口可达性，非服务端契约）",
                    "",
                    "| 步骤 | 类别 | 调用入口 | 条件表达式 | 证据 |",
                    "| ---: | --- | --- | --- | --- |",
                ]
                for snum, p in pre_rows:
                    expr = str(p.get("expression") or "—").replace("|", "\\|")
                    call_path = str(p.get("call_path") or "—").replace("|", "\\|")
                    cat = p.get("category") or "ui_reachability"
                    refs = ", ".join((p.get("evidence_refs") or [])[:3]) or "—"
                    lines.append(f"| {snum} | {cat} | `{call_path}` | `{expr}` | {refs} |")

            # Render object-state constraints for target & propagated producer constraints
            state_rows = []
            for step in plan.get("ordered_steps") or []:
                for c in step.get("object_state_constraints") or []:
                    state_rows.append((step.get("step"), step.get("endpoint"), "消费要求", c))
                for c in step.get("required_produced_state") or []:
                    state_rows.append((step.get("step"), step.get("endpoint"), "产出状态要求", c))
            if state_rows:
                lines += [
                    "",
                    "#### 参数/对象状态构造约束（附来源入口路径，仅在对应前端入口分支内生效，非所有调用共同要求）",
                    "",
                    "| 步骤 | 约束位置 | 对象 | 字段 | 条件/取值 | 来源入口路径 | 证据 |",
                    "| ---: | --- | --- | --- | --- | --- | --- |",
                ]
                for snum, _sep, loc_label, c in state_rows:
                    if c.get("values"):
                        cond_desc = f"{c.get('operator')} {c.get('values')}"
                    elif c.get("value") is not None:
                        cond_desc = f"{c.get('operator')} {c.get('value')}"
                    else:
                        cond_desc = str(c.get("expr") or "—")
                    src_paths = ", ".join((c.get("source_call_paths") or [])[:2]) or "—"
                    lines.append(
                        f"| {snum} | {loc_label} | {c.get('entity') or '—'} | "
                        f"{c.get('field') or '—'} | `{cond_desc.replace('|', '\\\\|')}` | "
                        f"`{src_paths.replace('|', '\\\\|')}` | "
                        f"{', '.join((c.get('evidence_refs') or [])[:4]) or '—'} |"
                    )
            lines.append("")
    lines += [
        "## 需求",
        "",
        "| 需求 | 对象 | 字段 | 模式 | 目的 | 消费点 | 未解决 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for req in payload["requirements"]:
        lines.append(
            "| {id} | {entity} | {field} | {mode} | {purpose} | {consumer} | {unknown} |".format(
                id=req["requirement_id"], entity=req["entity"], field=req["field"],
                mode=req["target_mode"], purpose=req.get("purpose") or "—",
                consumer=req["consumer"]["endpoint"],
                unknown="; ".join(
                    (item.get("reason", "") if isinstance(item, dict) else str(item))
                    for item in req.get("unresolved", [])
                ) or "—",
            )
        )
    lines += ["", "## 依赖边", "", "| 从 | 候选生产者 | 关系 | 状态 | 证据 |", "| --- | --- | --- | --- | --- |"]
    producer_by_id = {item["producer_id"]: item for item in payload.get("producers", [])}
    for edge in payload["edges"]:
        producer = producer_by_id.get(edge["to"], {})
        target = producer.get("endpoint") or edge["to"]
        lines.append(
            f"| {edge['from']} | {target} | {producer.get('relation') or '—'} | {edge['status']} | "
            f"{', '.join(edge.get('evidence_refs') or []) or '—'} |"
        )
    lines += ["", "## 未知", "", "| 需求 | 原因 |", "| --- | --- |"]
    for unknown in payload["unknowns"]:
        lines.append(f"| {unknown.get('requirement') or '—'} | {unknown.get('reason') or unknown.get('kind')} |")
    lines += ["", "## 冲突", "", "| 需求/候选 | 原因 |", "| --- | --- |"]
    for conflict in payload["conflicts"]:
        lines.append(f"| {conflict.get('producer') or conflict.get('requirement') or '—'} | {conflict.get('reason')} |")
    findings = payload.get("semantic_findings") or []
    if findings:
        lines += ["", "## 语义线索", "", "| 类型 | 对象/字段 | 接口 | 证据 |", "| --- | --- | --- | --- |"]
        for finding in findings:
            entity = finding.get("entity")
            field = finding.get("field")
            subject = f"{entity}.{field}" if entity and field else (
                finding.get("symbol") or "—"
            )
            source = finding.get("source_kind")
            if source and finding.get("source_expr"):
                source = f"{source}: {finding.get('source_expr')}"
            lines.append(
                f"| {finding.get('kind')} | {subject} | "
                f"{finding.get('endpoint') or finding.get('symbol') or '—'} | "
                f"{source or ', '.join(finding.get('evidence_refs') or []) or '—'} |"
            )
    investigations = payload.get("investigations") or []
    if investigations:
        lines += ["", "## 调查任务", "", "| 任务 | 状态 | 需求 | 类型 | 需要什么 |", "| --- | --- | --- | --- | --- |"]
        for task in investigations:
            lines.append(
                f"| {task.get('task_id')} | {task.get('status')} | "
                f"{task.get('requirement') or '—'} | {task.get('kind') or '—'} | "
                f"{task.get('required_input') or '—'} |"
            )
    parameters = payload.get("parameter_analysis") or []
    if parameters:
        lines += [
            "", "## 参数构造", "",
            "| 接口 | 调用点 | 位置/字段 | 构造表达式 | 来源类型 | 求解 | 必填性 |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        for item in parameters:
            endpoint = f"{item.get('method')} {item.get('path_template')}"
            for field in item.get("parameter_construction") or []:
                lines.append(
                    f"| {endpoint} | {item.get('callsite_ref') or '—'} | "
                    f"{field.get('location')}.{field.get('field_path')} | "
                    f"{field.get('construction_expression') or '—'} | "
                    f"{field.get('source_kind') or '—'} | "
                    f"{field.get('resolution') or '—'} | "
                    f"{field.get('requiredness') or '—'} |"
                )
    preconditions = payload.get("precondition_analysis") or []
    if preconditions:
        lines += [
            "", "## 前置条件", "",
            "| 接口 | 调用点 | 条件 | 来源 | 满足情况 | 证据 |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for item in preconditions:
            endpoint = f"{item.get('method')} {item.get('path_template')}"
            for condition in item.get("preconditions") or []:
                lines.append(
                    f"| {endpoint} | {item.get('callsite_ref') or '—'} | "
                    f"{condition.get('condition_expression') or condition.get('kind') or '—'} | "
                    f"{condition.get('requirement_origin') or '—'} | "
                    f"{condition.get('satisfaction') or '—'} | "
                    f"{', '.join(condition.get('evidence_refs') or []) or '—'} |"
                )
    external_inputs = payload.get("external_inputs") or []
    if external_inputs:
        lines += ["", "## 外部输入", "", "| 位置/字段 | 输入 | 证据 |", "| --- | --- | --- |"]
        for item in external_inputs[:100]:
            lines.append(
                f"| {item.get('location')}.{item.get('field_path')} | "
                f"{item.get('input_name') or '—'} | "
                f"{', '.join(item.get('evidence_refs') or []) or '—'} |"
            )
    general_unresolved = payload.get("general_unresolved") or []
    if general_unresolved:
        lines += ["", "## 通用未解项", "", "| 位置/字段 | 原因 | 表达式 |", "| --- | --- | --- |"]
        for item in general_unresolved[:100]:
            lines.append(
                f"| {item.get('location') or '—'}.{item.get('field_path') or '—'} | "
                f"{item.get('reason') or '—'} | {item.get('expression') or '—'} |"
            )
    semantic_investigations = payload.get("semantic_investigations") or {}
    reports = semantic_investigations.get("reports") or []
    if reports:
        lines += ["", "## 语义调查", "", "| 字段 | 报告状态 | 声明状态 | 写入来源 | 调用者 | 证据 |", "| --- | --- | --- | --- | --- | --- |"]
        for report in reports:
            for call in (report.get("setter_calls") or [])[:20]:
                lines.append(
                    f"| {report.get('goal')} | {report.get('status')} | "
                    f"{call.get('declaration_status') or '—'} | "
                    f"{call.get('source_kind')}：{call.get('source_expr') or '—'} | "
                    f"{call.get('caller') or '—'} | {call.get('line') or '—'} |"
                )
    agent = payload.get("agent") or {}
    if agent:
        lines += [
            "", "## Agent 调查", "",
            f"- 状态：{agent.get('status')}",
            f"- 任务：{len(agent.get('tasks') or [])}",
            f"- 查询：{len(agent.get('query_log') or [])}",
            f"- 提案：{len(agent.get('proposals') or [])}",
            f"- 未启用原因：{agent.get('reason') or '—'}",
        ]
        diff = payload.get("analysis_diff") or {}
        if diff:
            lines += [
                f"- 接纳事实：{diff.get('accepted_edges')}",
                f"- 候选事实：{diff.get('candidate_edges')}",
                f"- 拒绝边：{diff.get('rejected_edges')}",
                f"- 有效值来源 / 清空重置 / 事件来源：{diff.get('http_value_edges')} / "
                f"{diff.get('clear_reset_edges')} / {diff.get('event_source_edges')}",
                f"- 通用来源 / 条件关系：{diff.get('generic_relation_edges')} / "
                f"{diff.get('condition_relation_edges')}",
                f"- 完整生产链：{diff.get('complete_production_chains')}",
                f"- 新增需求：{diff.get('new_requirements')}",
                f"- 重算未知：{diff.get('unknowns_before')} → {diff.get('unknowns_after')}",
                f"- 已部分核验语义报告：{diff.get('partially_validated_semantic_reports')}",
                f"- 剩余子目标：{diff.get('subgoals')}",
                f"- 说明：{diff.get('note') or '—'}",
            ]
        facts = payload.get("accepted_facts") or []
        if facts:
            lines += [
                "", "| 来源 | 目标 | 关系 | 校验 | 证据 |",
                "| --- | --- | --- | --- | --- |",
            ]
            for fact in facts:
                raw_from = fact.get("from")
                raw_to = fact.get("to")
                source = raw_from.get("expression_ref") if isinstance(raw_from, dict) else raw_from
                target = raw_to.get("expression_ref") if isinstance(raw_to, dict) else raw_to
                lines.append(
                    f"| {source or '—'} | "
                    f"{target or '—'} | "
                    f"{fact.get('kind') or '—'} | {fact.get('validation') or '—'} | "
                    f"{', '.join(fact.get('evidence_refs') or []) or '—'} |"
                )
        chain = payload.get("source_chain") or {}
        if chain:
            lines += [
                "", "## 来源链", "",
                f"- 状态：{chain.get('status') or '—'}",
                f"- 生产者：{chain.get('producer_id') or '—'}",
                f"- 缺口：{', '.join(chain.get('gaps') or []) or '—'}",
            ]
            nodes = chain.get("nodes") or []
            if nodes:
                lines += [
                    "", "| 节点 | 函数 | 行 | 证据 |",
                    "| --- | --- | --- | --- |",
                ]
                for node in nodes:
                    lines.append(
                        f"| {node.get('node_id')} | {node.get('function') or '—'} | "
                        f"{node.get('asset_id')}:{node.get('line')} | "
                        f"{(node.get('quote') or node.get('expression') or '—')[:120]} |"
                    )
        subgoals = payload.get("remaining_subgoals") or []
        if subgoals:
            lines += [
                "", "## 剩余子目标", "",
                "| 任务 | 种类 | 来源 | 问题 |",
                "| --- | --- | --- | --- |",
            ]
            for item in subgoals[:30]:
                lines.append(
                    f"| {item.get('subgoal_id') or '—'} | {item.get('kind')} | "
                    f"{item.get('expression_ref') or '—'} | "
                    f"{item.get('question') or '—'} |"
                )
    md_path = run_dir / "prerequisites.md"
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"graph_path": str(graph_path), "md_path": str(md_path),
            "summary": payload["summary"]}
