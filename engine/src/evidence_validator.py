"""Validate Agent proposals against the actual run evidence.

Reference validity and relation validity are deliberately separate:

  rejected         the cited code is invalid, or the cited AST node proves a
                   different direction/call/index
  agent_inferred   the quote exists, but the relation is not proven by an AST
                   node in the cited scope; it becomes a candidate only
  static_supported the cited AST node proves this exact local relation
  observed_supported a concrete dynamic instance is referenced

Never promote a token co-occurrence, a comment, or a log string to a relation.
"""

from __future__ import annotations

import re
from pathlib import Path

from .semantic_investigator import SemanticInvestigator
from .source_text import display_line, split_source_lines

RELATION_KINDS = {
    "assignment", "argument_transfer", "return_transfer",
    "store_write", "store_read", "response_projection", "event_input",
    "parameter_source", "member_read", "member_write", "call_binding",
    "branch_condition", "validation_condition", "identity_check",
    "response_mapping",
}


def _norm(value) -> str:
    return " ".join(str(value or "").split())


def _last_segment(value: str) -> str:
    return (value or "").rstrip("()").rsplit(".", 1)[-1]


class EvidenceValidator:
    def __init__(self, *, run_dir, storage, docs):
        self.run_dir = Path(run_dir)
        self.storage = storage
        self.docs = docs
        self.investigator = SemanticInvestigator(
            run_dir=run_dir, storage=storage, docs=docs,
        )
        self.assets = {asset["id"]: asset for asset in storage.list_assets()}
        self.semantic = {
            doc.get("asset_id"): (doc.get("semantic") or {})
            for doc in docs
        }
        self._lines: dict[str, list[str]] = {}

    def validate(self, proposal: dict) -> dict:
        proposal_id = proposal.get("proposal_id") or proposal.get("task_id")
        accepted_edges = []
        rejected_edges = []
        candidate_edges = []
        evidence_results = []
        evidence_by_id = {}

        for evidence in proposal.get("evidence") or []:
            result = self._validate_evidence(evidence)
            evidence_results.append(result)
            if result["status"] == "valid":
                evidence_by_id[evidence.get("id")] = result

        for edge in proposal.get("proposed_edges") or []:
            refs = [evidence_by_id[ref] for ref in edge.get("evidence_refs") or []
                    if ref in evidence_by_id]
            if not refs:
                rejected_edges.append({
                    "edge": edge,
                    "reason": "没有通过引用校验的证据",
                })
                continue
            relation = self._validate_relation(edge, refs)
            status = relation["status"]
            if status == "rejected":
                rejected_edges.append({
                    "edge": edge,
                    "reason": relation.get("reason") or "关系与代码位置不符",
                    "details": relation.get("details"),
                })
                continue
            accepted = {
                **edge,
                "validation": status,
                "validation_reason": relation.get("reason"),
                "gaps": relation.get("gaps") or [],
                "matched_node": relation.get("matched_node"),
                "evidence_refs": [ref["evidence_id"] for ref in refs],
            }
            accepted_edges.append(accepted)
            if status == "agent_inferred":
                candidate_edges.append(accepted)

        static_edges = [
            edge for edge in accepted_edges
            if edge["validation"] == "static_supported"
        ]
        status = (
            "static_supported" if static_edges
            else ("agent_inferred" if accepted_edges else "rejected")
        )
        return {
            "proposal_id": proposal_id,
            "task_id": proposal.get("task_id"),
            "status": status,
            "partial": bool(accepted_edges and rejected_edges),
            "accepted_edges": accepted_edges,
            "candidate_edges": candidate_edges,
            "rejected_edges": rejected_edges,
            "edge_statuses": [
                {
                    "from": (edge.get("from") or {}).get("expression_ref"),
                    "to": (edge.get("to") or {}).get("expression_ref"),
                    "kind": edge.get("kind"),
                    "status": edge["validation"],
                }
                for edge in accepted_edges
            ] + [
                {
                    "from": (item.get("edge", {}).get("from") or {}).get("expression_ref"),
                    "to": (item.get("edge", {}).get("to") or {}).get("expression_ref"),
                    "kind": item.get("edge", {}).get("kind"),
                    "status": "rejected",
                    "reason": item.get("reason"),
                }
                for item in rejected_edges
            ],
            "evidence": evidence_results,
            "remaining_constraints": proposal.get("remaining_constraints") or [],
        }

    def _validate_evidence(self, evidence: dict) -> dict:
        asset_id = evidence.get("asset_id")
        asset = self.assets.get(asset_id)
        result = {
            "evidence_id": evidence.get("id") or evidence.get("evidence_id"),
            "asset_id": asset_id,
            "status": "rejected",
            "reason": None,
        }
        if not asset:
            result["reason"] = "asset 不存在"
            return result
        provided_hash = str(evidence.get("asset_hash") or "")
        if (re.fullmatch(r"[0-9a-fA-F]{64}", provided_hash)
                and provided_hash.lower() != str(asset.get("sha256") or "").lower()):
            result["reason"] = "asset hash 不匹配"
            return result
        try:
            start = int(evidence.get("start_line"))
            end = int(evidence.get("end_line") or start)
        except (TypeError, ValueError):
            result["reason"] = "行号无效"
            return result
        lines = self._asset_lines(asset_id)
        if lines is None:
            result["reason"] = "资产文本不可读"
            return result
        if start < 1 or end < start or end > len(lines):
            result["reason"] = "行号超出实际文本"
            return result
        quote = str(evidence.get("quote") or "").strip()
        if not quote:
            result["reason"] = "缺少 quote"
            return result
        window = "\n".join(display_line(line) for line in lines[start - 1:end])
        if quote not in window:
            result["reason"] = "quote 不在指定的行范围内"
            return result
        result.update({
            "status": "valid",
            "start_line": start,
            "end_line": end,
            "quote": quote,
            "asset_hash": asset.get("sha256"),
            "hash_status": (
                "verified" if provided_hash else "missing"
            ) if not provided_hash or re.fullmatch(r"[0-9a-fA-F]{64}", provided_hash)
            else "ignored_non_sha256",
            "coverage": (next(
                (doc.get("coverage") for doc in self.docs
                 if doc.get("asset_id") == asset_id), {}
            )),
        })
        return result

    def _asset_lines(self, asset_id: str) -> list[str] | None:
        if asset_id in self._lines:
            return self._lines[asset_id]
        asset = self.assets.get(asset_id)
        if not asset:
            return None
        path = self.run_dir / (asset.get("stored_path") or "")
        try:
            lines = split_source_lines(
                path.read_text(encoding="utf-8", errors="replace")
            )
        except OSError:
            return None
        self._lines[asset_id] = lines
        return lines

    def _records(self, refs: list[dict], key: str) -> list[dict]:
        result = []
        for ref in refs:
            sem = self.semantic.get(ref.get("asset_id")) or {}
            for item in sem.get(key) or []:
                line = item.get("line")
                if isinstance(line, int) and ref["start_line"] <= line <= ref["end_line"]:
                    result.append(item)
        return result

    def _all_records(self, refs: list[dict], key: str) -> list[dict]:
        result = []
        for ref in refs:
            sem = self.semantic.get(ref.get("asset_id")) or {}
            result.extend(sem.get(key) or [])
        return result

    def _validate_relation(self, edge: dict, refs: list[dict]) -> dict:
        kind = edge.get("kind")
        source = _norm((edge.get("from") or {}).get("expression_ref"))
        target = _norm((edge.get("to") or {}).get("expression_ref"))
        if kind not in RELATION_KINDS:
            return {
                "status": "agent_inferred",
                "reason": "unknown_relation_kind",
                "gaps": ["relation_kind_not_supported"],
            }

        if kind == "argument_transfer":
            return self._validate_argument_transfer(source, target, refs)
        if kind == "assignment":
            return self._validate_assignment(source, target, refs)
        if kind == "store_write":
            return self._validate_store_write(source, target, refs)
        if kind == "store_read":
            return self._validate_store_read(source, target, refs)
        if kind == "return_transfer":
            return self._validate_return_transfer(source, target, refs)
        if kind in {"parameter_source", "member_read", "member_write",
                    "response_mapping"}:
            return self._validate_source_binding(source, target, refs)
        if kind == "call_binding":
            if re.match(r"^.+\.argument\[\d+\]$", target):
                return self._validate_argument_transfer(source, target, refs)
            return self._validate_source_binding(source, target, refs)
        if kind in {"branch_condition", "validation_condition", "identity_check"}:
            return {
                "status": "agent_inferred",
                "reason": "condition_requires_runtime_or_branch_evidence",
                "gaps": ["resolve_branch_condition", "resolve_condition_subject"],
            }
        return self._validate_generic(source, target, refs, kind)

    def _validate_source_binding(self, source: str, target: str,
                                 refs: list[dict]) -> dict:
        assignment = self._validate_assignment(source, target, refs)
        if assignment["status"] == "static_supported":
            return {
                **assignment,
                "reason": f"exact_source_binding:{assignment.get('reason')}",
            }
        for key in ("declarations", "assignments"):
            for item in self._records(refs, key):
                item_target = _norm(item.get("target") or item.get("name"))
                item_source = _norm(item.get("source") or item.get("init"))
                if item_target == target and item_source == source:
                    return {
                        "status": "static_supported",
                        "reason": "exact_source_binding",
                        "matched_node": {
                            "target": item_target,
                            "source": item_source,
                            "line": item.get("line"),
                        },
                    }
        if re.match(r"^.+\.argument\[\d+\]$", target):
            return self._validate_argument_transfer(source, target, refs)
        return {
            "status": "agent_inferred",
            "reason": "source_binding_not_proven",
            "gaps": ["resolve_expression_origin"],
        }

    def _validate_argument_transfer(self, source: str, target: str,
                                    refs: list[dict]) -> dict:
        match = re.match(
            r"^(?P<callee>[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)"
            r"\.argument\[(?P<index>\d+)\]$",
            target,
        )
        if not match:
            return {
                "status": "agent_inferred",
                "reason": "target_is_not_argument_ref",
                "gaps": ["argument_ref_required"],
            }
        callee = match.group("callee")
        index = int(match.group("index"))
        callee_name = _last_segment(callee)
        calls = self._records(refs, "calls")
        for call in calls:
            call_callee = _norm(call.get("callee"))
            if call.get("callee_name") != callee_name and not call_callee.endswith(callee):
                continue
            args = call.get("args") or []
            if index >= len(args):
                return {
                    "status": "rejected",
                    "reason": "argument_index_out_of_range",
                    "details": {
                        "callee": call_callee,
                        "args": args,
                        "index": index,
                        "line": call.get("line"),
                    },
                }
            if _norm(args[index]) != source:
                return {
                    "status": "rejected",
                    "reason": "argument_source_mismatch",
                    "details": {
                        "callee": call_callee,
                        "expected": source,
                        "actual": _norm(args[index]),
                        "line": call.get("line"),
                    },
                }
            return {
                "status": "static_supported",
                "reason": "exact_argument_transfer",
                "matched_node": {
                    "callee": call_callee,
                    "index": index,
                    "line": call.get("line"),
                },
            }
        # A call outside the cited range is an evidence gap, not proof.
        any_call = [
            call for call in self._all_records(refs, "calls")
            if call.get("callee_name") == callee_name
            or _norm(call.get("callee")).endswith(callee)
        ]
        if not any_call:
            return {
                "status": "rejected",
                "reason": "target_call_not_found",
                "gaps": ["cited_scope_has_no_matching_callee"],
            }
        return {
            "status": "agent_inferred",
            "reason": "matching_callee_outside_cited_scope",
            "gaps": ["cite_the_exact_call_line"],
        }

    def _validate_assignment(self, source: str, target: str,
                             refs: list[dict]) -> dict:
        assignments = self._records(refs, "assignments")
        for item in assignments:
            item_target = _norm(item.get("target"))
            item_source = _norm(item.get("source"))
            if item_target != target:
                continue
            if item.get("operator") != "=":
                return {
                    "status": "agent_inferred",
                    "reason": "compound_assignment_not_simple_transfer",
                    "gaps": ["simple_assignment_required"],
                }
            if item_source != source:
                return {
                    "status": "rejected",
                    "reason": "assignment_source_mismatch",
                    "details": {
                        "expected": source,
                        "actual": item_source,
                        "line": item.get("line"),
                    },
                }
            return {
                "status": "static_supported",
                "reason": "exact_simple_assignment",
                "matched_node": {
                    "target": item_target,
                    "source": item_source,
                    "line": item.get("line"),
                },
            }
        for item in assignments:
            if _norm(item.get("target")) == source and _norm(item.get("source")) == target:
                return {
                    "status": "rejected",
                    "reason": "assignment_direction_reversed",
                    "details": {
                        "actual_target": item.get("target"),
                        "actual_source": item.get("source"),
                        "line": item.get("line"),
                    },
                }
        any_target = [
            item for item in self._all_records(refs, "assignments")
            if _norm(item.get("target")) == target
        ]
        if any_target:
            return {
                "status": "agent_inferred",
                "reason": "assignment_outside_cited_scope",
                "gaps": ["cite_the_exact_assignment_line"],
            }
        return {
            "status": "agent_inferred",
            "reason": "no_assignment_ast_node",
            "gaps": ["provide_exact_assignment_evidence"],
        }

    def _validate_store_write(self, source: str, target: str,
                              refs: list[dict]) -> dict:
        # A write into a call argument is only an argument transfer. The setter
        # body write is a separate proof obligation and must not be inferred
        # from the call alone.
        if re.match(r"^.+\.argument\[\d+\]$", target):
            transfer = self._validate_argument_transfer(source, target, refs)
            if transfer["status"] == "rejected":
                return transfer
            return {
                "status": "agent_inferred",
                "reason": "store_write_requires_setter_body",
                "gaps": ["resolve_setter_body", "resolve_store_member_binding"],
                "matched_node": transfer.get("matched_node"),
            }
        assignment = self._validate_assignment(source, target, refs)
        if assignment["status"] == "static_supported":
            # This proves a local field write, not the full store membership
            # or the call path that reaches it.
            return {
                "status": "static_supported",
                "reason": "local_store_field_write",
                "gaps": ["resolve_store_member_binding"],
                "matched_node": assignment.get("matched_node"),
            }
        return assignment

    def _validate_store_read(self, source: str, target: str,
                             refs: list[dict]) -> dict:
        for key in ("declarations", "assignments"):
            for item in self._records(refs, key):
                item_target = _norm(item.get("target") or item.get("name"))
                item_source = _norm(item.get("source") or item.get("init"))
                if item_target == target and source in item_source:
                    return {
                        "status": "static_supported",
                        "reason": "exact_store_read",
                        "matched_node": {
                            "target": item_target,
                            "source": item_source,
                            "line": item.get("line"),
                        },
                    }
        return {
            "status": "agent_inferred",
            "reason": "store_read_not_proven",
            "gaps": ["resolve_store_member_read"],
        }

    def _validate_return_transfer(self, source: str, target: str,
                                  refs: list[dict]) -> dict:
        for item in self._records(refs, "returns"):
            if _norm(item.get("source")) == source:
                return {
                    "status": "static_supported",
                    "reason": "exact_return_expression",
                    "matched_node": {
                        "source": source,
                        "line": item.get("line"),
                    },
                }
        return {
            "status": "agent_inferred",
            "reason": "return_transfer_not_proven",
            "gaps": ["resolve_return_origin"],
        }

    def _validate_generic(self, source: str, target: str,
                          refs: list[dict], kind: str) -> dict:
        for key in ("assignments", "declarations"):
            for item in self._records(refs, key):
                item_target = _norm(item.get("target") or item.get("name"))
                item_source = _norm(item.get("source") or item.get("init"))
                if item_target == target and item_source == source:
                    return {
                        "status": "static_supported",
                        "reason": f"exact_{kind}",
                        "matched_node": {
                            "target": item_target,
                            "source": item_source,
                            "line": item.get("line"),
                        },
                    }
        return {
            "status": "agent_inferred",
            "reason": f"{kind}_not_proven",
            "gaps": [f"resolve_{kind}"],
        }
