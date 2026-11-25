"""Bounded Agent loop for semantic gaps.

The Agent can request only the whitelisted investigator tools. It never
executes model-generated code. Its output is a proposal; EvidenceValidator
decides whether it is rejected, inferred, or statically supported.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import inspect
from pathlib import Path

from .evidence_validator import EvidenceValidator
from .semantic_investigator import SemanticInvestigator


class SemanticAgent:
    def __init__(self, *, run_dir, storage, docs, model_client=None,
                 max_tasks: int = 6, max_rounds: int = 2,
                 max_queries: int = 8, log=None):
        self.run_dir = Path(run_dir)
        self.storage = storage
        self.docs = docs
        self.model = model_client
        self.max_tasks = max_tasks
        self.max_rounds = max_rounds
        self.max_queries = max_queries
        self.log = log or (lambda *args, **kwargs: None)
        self.investigator = SemanticInvestigator(
            run_dir=run_dir, storage=storage, docs=docs,
        )
        self.validator = EvidenceValidator(run_dir=run_dir, storage=storage, docs=docs)
        self.tasks: list[dict] = []
        self.proposals: list[dict] = []
        self.validations: list[dict] = []
        self.query_log: list[dict] = []
        self.available = bool(
            model_client and getattr(model_client, "enabled", False)
        )
        if self.available:
            available = getattr(model_client, "available", None)
            if callable(available):
                self.available = bool(available())
        self._evidence_seq = 0

    def _context_line(self, call: dict) -> dict | None:
        asset_id = call.get("asset_id")
        line = call.get("line")
        if not asset_id or not isinstance(line, int):
            return None
        result = self.investigator.read_context(asset_id, line, line, context_lines=0)
        code = result.get("code") or ""
        quote = ""
        for text in code.splitlines():
            if text.strip().startswith(str(line)) or ":" in text:
                quote = text.split(":", 1)[-1].strip()
                break
        if not quote:
            quote = code.strip()
        return {
            "id": f"ev_{self._evidence_counter()}",
            "asset_id": asset_id,
            "asset_hash": result.get("asset_hash"),
            "start_line": line,
            "end_line": line,
            "quote": quote,
        }

    def _evidence_counter(self) -> int:
        self._evidence_seq += 1
        return self._evidence_seq

    def build_generic_tasks(self, tasks: list[dict]) -> list[dict]:
        result = []
        for item in tasks or []:
            if not isinstance(item, dict):
                continue
            result.append({
                "task_id": item.get("task_id") or f"agent_{len(result) + 1:04d}",
                "goal": item.get("question") or item.get("goal") or "调查当前表达式",
                "status": "pending",
                "kind": item.get("kind"),
                "expression_ref": item.get("expression_ref"),
                "known_context": item.get("known_context") or {},
                "evidence_refs": item.get("evidence_refs") or [],
                "remaining_constraints": [
                    "只提交有原文或 AST 支撑的关系",
                    "实体/字段名称不是全局身份",
                ],
                "previous_attempts": 0,
            })
        self.tasks = result
        for index, task in enumerate(self.tasks):
            if index >= self.max_tasks:
                task["status"] = "pending"
        return self.tasks

    def run_tasks(self, tasks: list[dict]) -> dict:
        self.build_generic_tasks(tasks)
        if not self.available:
            return {
                "enabled": False,
                "status": "agent_unavailable",
                "reason": "model client is disabled or missing",
                "tasks": self.tasks,
                "proposals": [],
                "validations": [],
                "query_log": [],
            }
        for task in self.tasks[:self.max_tasks]:
            self._run_task(task)
            if len(self.query_log) >= self.max_queries:
                break
        return self._result()

    def build_tasks(self, semantic_report: dict) -> list[dict]:
        """Fallback for the explicit n8n regression sample.

        Generic callers use :meth:`run_tasks` with parameter/precondition tasks.
        """
        candidates = []
        seen = set()
        for report in semantic_report.get("reports") or []:
            for call in (report.get("setter_calls") or []):
                key = (
                    call.get("asset_id"), call.get("line"),
                    call.get("source_expr"), call.get("source_kind"),
                )
                if key in seen:
                    continue
                seen.add(key)
                source_kind = call.get("source_kind") or "unknown"
                candidates.append({
                    "goal": report.get("goal") or "解析 activeExecutionId 的写入来源",
                    "expression_ref": call.get("source_expr"),
                    "known_context": {
                        "asset_id": call.get("asset_id"),
                        "line": call.get("line"),
                        "caller": call.get("caller"),
                        "source_kind": source_kind,
                    },
                    "_priority": 1 if source_kind == "clear_or_reset" else 0,
                })
        candidates.sort(key=lambda item: (
            item["_priority"],
            item["known_context"].get("asset_id") or "",
            item["known_context"].get("line") or 0,
        ))
        tasks = []
        for item in candidates:
            item.pop("_priority", None)
            tasks.append({
                "task_id": f"agent_{len(tasks) + 1:04d}",
                "goal": item["goal"],
                "status": "pending",
                "expression_ref": item["expression_ref"],
                "known_context": item["known_context"],
                "remaining_constraints": [
                    "连接是否由实际赋值/实参传递支撑",
                    "对象实例身份另行核验",
                ],
                "previous_attempts": 0,
            })
        # Leave part of the task budget for structured follow-up subgoals.
        initial_limit = max(1, self.max_tasks // 2)
        self.tasks = tasks[:initial_limit]
        return self.tasks

    def run(self, semantic_report: dict) -> dict:
        tasks = self.build_tasks(semantic_report)
        if not self.available:
            return {
                "enabled": False,
                "status": "agent_unavailable",
                "reason": "model client is disabled or missing",
                "tasks": tasks,
                "proposals": [],
                "validations": [],
                "query_log": [],
            }
        for task in tasks:
            self._run_task(task)
            if len(self.query_log) >= self.max_queries:
                break
        return self._result()

    def run_subgoals(self, subgoals: list[dict]) -> dict:
        """Queue structured follow-up tasks without resetting prior evidence."""
        new_tasks = []
        existing = {
            (
                (task.get("subgoal") or {}).get("kind"),
                (task.get("subgoal") or {}).get("expression_ref"),
                (task.get("subgoal") or {}).get("consumer_ref"),
                (task.get("subgoal") or {}).get("branch_id"),
            )
            for task in self.tasks
        }
        for subgoal in subgoals or []:
            key = (
                subgoal.get("kind"), subgoal.get("expression_ref"),
                subgoal.get("consumer_ref"), subgoal.get("branch_id"),
            )
            if key in existing:
                continue
            existing.add(key)
            new_tasks.append({
                "task_id": f"agent_sg_{len(self.tasks) + len(new_tasks) + 1:04d}",
                "goal": subgoal.get("question") or "调查未解决关系",
                "status": "pending",
                "expression_ref": subgoal.get("expression_ref"),
                "known_context": {
                    "subgoal": subgoal,
                    "evidence_refs": subgoal.get("evidence_refs") or [],
                },
                "subgoal": subgoal,
                "remaining_constraints": [
                    "只提交有原文或 AST 支撑的关系",
                    "不能把事件输入当成 HTTP 响应",
                ],
                "previous_attempts": 0,
            })
        self.tasks.extend(new_tasks)
        if not self.available:
            return self._result()
        budget = max(0, self.max_tasks - len(self.tasks) + len(new_tasks))
        for task in new_tasks[:budget]:
            self._run_task(task)
            if len(self.query_log) >= self.max_queries:
                break
        return self._result()

    def _result(self) -> dict:
        pending = any(
            task.get("status") in {"pending", "investigating"}
            for task in self.tasks
        )
        status = "completed"
        if not self.available:
            status = "agent_unavailable"
        elif pending:
            status = "partial"
        return {
            "enabled": self.available,
            "status": status,
            "tasks": self.tasks,
            "proposals": self.proposals,
            "validations": self.validations,
            "query_log": self.query_log,
            "usage": {
                "queries": len(self.query_log),
                "rounds": sum(item.get("rounds", 0) for item in self.tasks),
                "model_calls": getattr(self.model, "calls", 0),
            },
            "remaining_subgoals": [
                task.get("subgoal") for task in self.tasks
                if task.get("status") in {"pending", "investigating", "exhausted", "blocked"}
            ],
        }

    def _run_task(self, task: dict) -> None:
        task["status"] = "investigating"
        local_queries = []
        observations = []
        for round_index in range(self.max_rounds):
            if len(self.query_log) >= self.max_queries:
                break
            must_propose = (
                round_index >= self.max_rounds - 1
                or len(self.query_log) >= self.max_queries - 1
            )
            payload = {
                "task": task,
                "must_propose": must_propose,
                "instruction": (
                    "查询预算即将用完。必须直接返回 action=proposal；"
                    "不能再返回 action=query。"
                    if must_propose else
                    "优先补充关键证据；关键赋值/参数传递已足够时立即返回提案。"
                ),
                "available_tools": [
                    "search_code", "read_context", "find_definitions",
                    "find_callers", "find_writers", "inspect_response",
                ],
                "previous_queries": local_queries,
                "observations": observations,
                "protocol": {
                    "action": "query | proposal",
                    "queries": [{"tool": "find_callers", "arguments": {}}],
                    "proposal": {
                        "status": "proposed",
                        "proposed_edges": [],
                        "evidence": [],
                        "remaining_constraints": [],
                    },
                },
            }
            try:
                result = self._complete_json(
                    system=self._prompt(), payload=payload,
                    purpose="semantic_agent", stage=task["task_id"],
                )
            except Exception as error:
                task["status"] = "blocked"
                task["error"] = str(error)[:300]
                return
            task["rounds"] = round_index + 1
            action = result.get("action")
            if action == "query":
                if must_propose:
                    break
                queries = result.get("queries") or []
                if not queries:
                    task["status"] = "blocked"
                    return
                for query in queries[:3]:
                    if len(self.query_log) >= self.max_queries:
                        break
                    outcome = self._dispatch(query)
                    local_queries.append({"query": query, "result_count": len(outcome) if isinstance(outcome, list) else 1})
                    self.query_log.append({
                        "task_id": task["task_id"],
                        "query": query,
                        "result": outcome,
                    })
                    observations.append(outcome)
                continue
            proposal = result.get("proposal") or result
            self._accept_proposal(task, proposal)
            return
        if observations:
            self._force_proposal(task, local_queries, observations)
        else:
            task["status"] = "exhausted"

    def _accept_proposal(self, task: dict, proposal: dict) -> None:
        proposal["task_id"] = task["task_id"]
        proposal.setdefault("proposal_id", f"prop_{task['task_id']}")
        validation = self.validator.validate(proposal)
        self.proposals.append(proposal)
        self.validations.append(validation)
        task["status"] = "applied" if validation["status"] in {
            "static_supported", "agent_inferred",
        } else "rejected"
        task["validation_status"] = validation["status"]

    def _force_proposal(self, task: dict, local_queries: list[dict],
                        observations: list[dict]) -> None:
        payload = {
            "task": task,
            "must_propose": True,
            "instruction": (
                "查询预算已用尽。现在只能根据已有观察返回一个 JSON 提案，"
                "禁止再查询；如果证据不足，请在 remaining_constraints 中说明。"
            ),
            "available_tools": [],
            "previous_queries": local_queries[-6:],
            "observations": self._slim_observations(observations)[-6:],
            "protocol": {
                "action": "proposal",
                "proposal": {
                    "status": "proposed",
                    "proposed_edges": [],
                    "evidence": [],
                    "remaining_constraints": [],
                },
            },
        }
        try:
            result = self._complete_json(
                system=self._prompt(), payload=payload,
                purpose="semantic_agent_finalize", stage=task["task_id"],
            )
        except Exception as error:
            task["status"] = "exhausted"
            task["error"] = str(error)[:300]
            return
        task["rounds"] = task.get("rounds", 0) + 1
        task["finalized"] = True
        if result.get("action") == "query":
            task["status"] = "exhausted"
            task["error"] = "model kept querying when asked to finalize"
            return
        proposal = result.get("proposal") or result
        if not proposal.get("proposed_edges"):
            task["status"] = "exhausted"
            task["error"] = "finalization produced no proposed_edges"
            return
        self._accept_proposal(task, proposal)

    @staticmethod
    def _slim_observations(observations: list[dict]) -> list[dict]:
        drop = {"coverage", "target_lines", "target_hits", "limits", "counts", "truncated"}

        def slim(value):
            if isinstance(value, dict):
                return {key: slim(item) for key, item in value.items() if key not in drop}
            if isinstance(value, list):
                return [slim(item) for item in value]
            return value

        return [slim(item) for item in observations]

    def _complete_json(self, **kwargs):
        """Support both the real async ModelClient and synchronous test doubles."""
        result = self.model.complete_json(**kwargs)
        if not inspect.isawaitable(result):
            return result
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(result)
        # A caller already owns an event loop; run the awaitable in a dedicated
        # loop so the Agent's synchronous orchestration stays usable.
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, result).result()

    def _prompt(self) -> str:
        path = Path(__file__).resolve().parent.parent / "prompts" / "semantic_investigator.md"
        try:
            return path.read_text(encoding="utf-8")
        except OSError:
            return "你是语义调查器。只能通过提供的工具查询代码，并输出 JSON 提案。"

    def _dispatch(self, query: dict):
        tool = query.get("tool")
        args = query.get("arguments") or {}
        if tool not in {
            "search_code", "read_context", "find_definitions",
            "find_callers", "find_writers", "inspect_response",
        }:
            return {"error": "tool_not_allowed"}
        try:
            if tool == "search_code":
                return self.investigator.search_code(
                    str(args.get("query") or "")[:200],
                    asset_scope=args.get("asset_scope"),
                    limit=min(int(args.get("limit") or 20), 30),
                )
            if tool == "read_context":
                return self.investigator.read_context(
                    str(args.get("asset_id") or ""),
                    int(args.get("start_line") or 1),
                    int(args.get("end_line") or args.get("start_line") or 1),
                )
            if tool == "find_definitions":
                return self.investigator.find_definitions(str(args.get("symbol") or ""))
            if tool == "find_callers":
                return self.investigator.find_callers(str(args.get("function_name") or ""))
            if tool == "find_writers":
                return self.investigator.find_writers(str(args.get("field_name") or ""))
            if tool == "inspect_response":
                return self.investigator.inspect_response(
                    str(args.get("request_id") or ""),
                    str(args.get("pointer") or ""),
                )
        except Exception as error:
            return {"error": str(error)[:300]}
        return {"error": "tool_not_allowed"}
