"""Analysis state for validated Agent relations.

The state is deliberately separate from report decoration. It owns the
producer index used by the second solver and the structured subgoals produced
by unresolved relation gaps.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .dependency_graph import ProducerCandidate

CLEAR_VALUES = {"null", "void 0", "undefined", "none"}


def _norm(value) -> str:
    return " ".join(str(value or "").split())


def _stable(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _fact_id(kind: str, source: str, target: str, evidence: list[dict]) -> str:
    digest = hashlib.sha256(_stable({
        "kind": kind, "from": source, "to": target,
        "evidence": evidence,
    }).encode("utf-8")).hexdigest()[:16]
    return f"fact_{digest}"


class AnalysisState:
    def __init__(self, *, base_index: dict, requirements: list,
                 docs: list[dict], bindings: dict, run_dir,
                 line_reader=None, chain_resolver=None):
        self.base_index = base_index
        self.requirements = requirements
        self.docs = docs
        self.bindings = bindings
        self.run_dir = Path(run_dir)
        self.line_reader = line_reader
        self.chain_resolver = chain_resolver
        self.validated_relations: list[dict] = []
        self.candidate_relations: list[dict] = []
        self.rejected_relations: list[dict] = []
        self.clear_relations: list[dict] = []
        self.value_source_relations: list[dict] = []
        self.event_relations: list[dict] = []
        self.http_value_relations: list[dict] = []
        self.store_parameter_relations: list[dict] = []
        self.generic_relations: list[dict] = []
        self.condition_relations: list[dict] = []
        self.symbol_sources: dict[str, dict] = {}
        self._relation_keys: set[str] = set()
        self._subgoal_keys: set[str] = set()
        self.subgoals: list[dict] = []
        self.chain: dict = {}
        self.fact_producers: list[ProducerCandidate] = []
        self.enriched_producers: list[str] = []

    # ------------------------------------------------------------------
    # Validation -> state
    # ------------------------------------------------------------------
    def apply_validation_delta(self, validation: dict) -> None:
        evidence_map = {
            item.get("evidence_id"): item
            for item in validation.get("evidence") or []
            if item.get("status") == "valid"
        }
        for item in validation.get("rejected_edges") or []:
            edge = item.get("edge") or {}
            source = _norm((edge.get("from") or {}).get("expression_ref"))
            target = _norm((edge.get("to") or {}).get("expression_ref"))
            rejected_refs = [
                evidence_map[ref] for ref in edge.get("evidence_refs") or []
                if ref in evidence_map
            ]
            self.rejected_relations.append({
                "kind": edge.get("kind"),
                "from": source,
                "to": target,
                "reason": item.get("reason"),
                "details": item.get("details"),
                "lines": [
                    (ref.get("asset_id"), ref.get("start_line"))
                    for ref in rejected_refs
                ],
            })
        for edge in validation.get("accepted_edges") or []:
            refs = [
                evidence_map[ref] for ref in edge.get("evidence_refs") or []
                if ref in evidence_map
            ]
            if not refs:
                continue
            source = _norm((edge.get("from") or {}).get("expression_ref"))
            target = _norm((edge.get("to") or {}).get("expression_ref"))
            evidence = [{
                "asset_id": ref.get("asset_id"),
                "asset_hash": ref.get("asset_hash"),
                "start_line": ref.get("start_line"),
                "end_line": ref.get("end_line"),
                "quote": ref.get("quote"),
            } for ref in refs]
            fact = {
                "fact_id": _fact_id(edge.get("kind"), source, target, evidence),
                "kind": edge.get("kind"),
                "from": source,
                "to": target,
                "validation": edge.get("validation"),
                "reason": edge.get("validation_reason"),
                "gaps": list(edge.get("gaps") or []),
                "matched_node": edge.get("matched_node"),
                "evidence": evidence,
                "evidence_refs": [
                    f"{ref.get('asset_id')}:{ref.get('start_line')}"
                    for ref in refs
                ],
            }
            key = _stable({
                "kind": fact["kind"],
                "from": fact["from"],
                "to": fact["to"],
                "evidence": evidence,
            })
            if key in self._relation_keys:
                continue
            self._relation_keys.add(key)
            if fact["validation"] == "static_supported":
                self.validated_relations.append(fact)
            elif fact["validation"] == "agent_inferred":
                self.candidate_relations.append(fact)
            else:
                continue
            if fact["kind"] in {
                "parameter_source", "member_read", "member_write",
                "call_binding", "response_mapping", "return_transfer",
                "store_read",
            }:
                self.generic_relations.append(fact)
            elif fact["kind"] in {
                "branch_condition", "validation_condition", "identity_check",
            }:
                self.condition_relations.append(fact)
            elif source in CLEAR_VALUES or _norm(source).lower() in CLEAR_VALUES:
                self.clear_relations.append(fact)
            else:
                self.value_source_relations.append(fact)
                lowered = source.lower()
                if "data." in lowered or "event" in lowered:
                    self.event_relations.append(fact)
                elif fact.get("kind") == "store_write" and "executionid" not in lowered:
                    self.store_parameter_relations.append(fact)
                elif "executionid" in lowered:
                    self.http_value_relations.append(fact)
            if fact["validation"] == "static_supported":
                symbol_key = (
                    f"{source}@{fact['evidence_refs'][0]}"
                    if fact.get("evidence_refs") else source
                )
                previous = self.symbol_sources.get(symbol_key)
                if not previous or previous.get("status") != "static_supported":
                    self.symbol_sources[symbol_key] = {
                        "status": "static_supported",
                        "expression": source,
                        "relation": fact["kind"],
                        "target": target,
                        "evidence_refs": fact["evidence_refs"],
                        "fact_id": fact["fact_id"],
                    }
            else:
                symbol_key = (
                    f"{source}@{fact['evidence_refs'][0]}"
                    if fact.get("evidence_refs") else source
                )
                self.symbol_sources.setdefault(symbol_key, {
                    "status": "agent_inferred",
                    "expression": source,
                    "relation": fact["kind"],
                    "target": target,
                    "evidence_refs": fact["evidence_refs"],
                    "fact_id": fact["fact_id"],
                })
            self._add_edge_gaps(fact)

    def _add_edge_gaps(self, fact: dict) -> None:
        for gap in fact.get("gaps") or []:
            mapping = {
                "resolve_setter_body": "resolve_setter_body",
                "resolve_store_member_binding": "resolve_receiver",
                "resolve_value_origin": "resolve_value_origin",
                "resolve_return_origin": "resolve_return_origin",
                "resolve_store_member_read": "resolve_receiver",
                "resolve_event_source": "resolve_event_source",
                "resolve_response_projection": "resolve_response_projection",
            }
            kind = mapping.get(gap)
            if not kind:
                continue
            self.add_subgoal({
                "kind": kind,
                "expression_ref": fact.get("from"),
                "scope_ref": (fact.get("matched_node") or {}).get("function") or "",
                "consumer_ref": fact.get("to"),
                "branch_id": fact.get("fact_id"),
                "evidence_refs": fact.get("evidence_refs") or [],
                "question": {
                    "resolve_setter_body": "定位 setter 内部的字段写入和参数绑定",
                    "resolve_receiver": "解析接收者对象的实际实现，排除同名函数",
                    "resolve_value_origin": "定位该表达式的实际赋值来源",
                    "resolve_return_origin": "定位返回值来自哪个函数/请求",
                    "resolve_event_source": "区分事件输入与 HTTP 响应，不把事件源当成响应",
                    "resolve_response_projection": "解析返回包装器和字段投影路径",
                }.get(kind, kind),
                "source": "validation_gap",
                "priority": 2,
            })
        # A value source edge always creates a next-layer origin question, even
        # when the local edge itself is already statically supported.
        if fact.get("kind") in {"argument_transfer", "assignment", "store_write"}:
            source = fact.get("from") or ""
            if source and source not in CLEAR_VALUES:
                scope = (fact.get("matched_node") or {}).get("function") or ""
                self.add_subgoal({
                    "kind": "resolve_value_origin",
                    "expression_ref": source,
                    "scope_ref": scope,
                    "consumer_ref": fact.get("to"),
                    "branch_id": fact.get("fact_id"),
                    "evidence_refs": fact.get("evidence_refs") or [],
                    "question": "定位该表达式的有效赋值和返回调用来源",
                    "source": "value_source",
                    "priority": 1,
                })

    # ------------------------------------------------------------------
    # Chain, lookup and subgoals
    # ------------------------------------------------------------------
    def build_chain(self) -> dict:
        triggers = self.value_source_relations
        if not self.chain_resolver:
            self.chain = {
                "status": "not_configured",
                "nodes": [],
                "links": [],
                "gaps": [],
                "subgoals": [],
            }
            return self.chain
        chain = self.chain_resolver(
            self.docs, self.bindings, triggers,
            line_reader=self.line_reader,
        )
        self.chain = chain
        for subgoal in chain.get("subgoals") or []:
            self.add_subgoal({**subgoal, "source": "source_chain", "priority": 2})
        producer = chain.get("producer")
        if producer is not None and producer.id not in {
            item.id for item in self.fact_producers
        }:
            self.fact_producers.append(producer)
        return chain

    def build_lookup(self):
        index: dict[tuple[str, str], list[ProducerCandidate]] = {
            key: list(value) for key, value in self.base_index.items()
        }
        fact_by_source = {}
        for fact in self.validated_relations + self.candidate_relations:
            fact_by_source.setdefault(fact.get("from"), []).append(fact)
        for candidates in index.values():
            for producer in candidates:
                producer_refs = set(producer.evidence_refs or [])
                facts = [
                    fact for fact in fact_by_source.get(producer.source_expr or "") or []
                    if not fact.get("evidence_refs")
                    or any(ref in producer_refs for ref in fact.get("evidence_refs") or [])
                ]
                if not facts:
                    continue
                producer.agent_validation = (
                    "static_supported"
                    if any(fact.get("validation") == "static_supported" for fact in facts)
                    else "agent_inferred"
                )
                for fact in facts:
                    if fact not in producer.validated_relations:
                        producer.validated_relations.append(fact)
                    for ref in fact.get("evidence_refs") or []:
                        if ref not in producer.evidence_refs:
                            producer.evidence_refs.append(ref)
                self.enriched_producers.append(producer.id)
        for producer in self.fact_producers:
            key = (producer.entity, producer.field)
            existing = {item.id for item in index.get(key, [])}
            if producer.id not in existing:
                index.setdefault(key, []).append(producer)

        def lookup(entity: str, field: str):
            return index.get((entity, field), [])

        return index, lookup

    def add_subgoal(self, subgoal: dict) -> None:
        key = _stable({
            "kind": subgoal.get("kind"),
            "expression_ref": subgoal.get("expression_ref"),
            "consumer_ref": subgoal.get("consumer_ref"),
            "branch_id": subgoal.get("branch_id"),
        })
        if key in self._subgoal_keys:
            return
        self._subgoal_keys.add(key)
        item = dict(subgoal)
        item.setdefault("status", "pending")
        item["subgoal_id"] = f"sg_{len(self.subgoals) + 1:04d}"
        self.subgoals.append(item)

    def next_subgoals(self) -> list[dict]:
        return sorted(
            self.subgoals,
            key=lambda item: (item.get("priority") or 9, item.get("subgoal_id") or ""),
        )

    def snapshot(self) -> dict:
        return {
            "validated_relations": len(self.validated_relations),
            "candidate_relations": len(self.candidate_relations),
            "rejected_relations": len(self.rejected_relations),
            "clear_relations": len(self.clear_relations),
            "value_source_relations": len(self.value_source_relations),
            "http_value_relations": len(self.http_value_relations),
            "event_relations": len(self.event_relations),
            "store_parameter_relations": len(self.store_parameter_relations),
            "generic_relations": len(self.generic_relations),
            "condition_relations": len(self.condition_relations),
            "symbol_sources": self.symbol_sources,
            "fact_producers": [item.id for item in self.fact_producers],
            "enriched_producers": sorted(set(self.enriched_producers)),
            "subgoals": len(self.subgoals),
            "chain_status": self.chain.get("status"),
            "chain_gaps": self.chain.get("gaps") or [],
        }
