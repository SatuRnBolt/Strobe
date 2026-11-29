from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .llm import AgentLLMClient
from .tools import WorkerToolBelt
from .workspace import WorkspaceStore

VALID_SKILLS = ("model-skill", "fixture-skill", "verify-skill")


def load_skill_markdown(skill_name: str, skills_root: Path | None = None) -> str:
    if skill_name not in VALID_SKILLS:
        raise ValueError(f"Unsupported skill: {skill_name}. Expected one of {VALID_SKILLS}")
    root = skills_root or (Path(__file__).resolve().parent.parent / "skills")
    skill_path = root / skill_name / "SKILL.md"
    if not skill_path.exists():
        raise FileNotFoundError(f"Missing SKILL.md at {skill_path}")
    return skill_path.read_text(encoding="utf-8")


WORKER_BASE_SYSTEM = """You are an autonomous Worker Agent executing a focused authorization conformance sub-task inside a shared file workspace.
You possess general-purpose reasoning and HTTP/AST/workspace tools.
Your specialized behavior, constraints, and required deliverables are defined by the loaded Skill below.

Rules:
1. Work strictly within the scope of your loaded Skill and the Planner's TaskAssignment objective.
2. Persist all discoveries to workspace files using the provided tools before finishing.
3. Never fabricate HTTP responses, handle IDs, or state changes. Every item in verified_facts MUST cite a real workspace file path in evidence_ref (such as evidence/tx_*.json, state/transition_table.json, state/fixture_pool.json, or findings/<id>/execution_output.json).
4. When your objective is achieved (or blocked by a concrete missing precondition), call finish_worker_task immediately with a concise WorkerReceipt.
"""


class WorkerAgent:
    def __init__(
        self,
        *,
        llm: AgentLLMClient,
        workspace: WorkspaceStore,
        skills_root: Path | None = None,
        max_steps: int = 24,
        verbose: bool = True,
    ) -> None:
        self.llm = llm
        self.workspace = workspace
        self.skills_root = skills_root
        self.max_steps = max_steps
        self.verbose = verbose

    def execute_assignment(self, assignment: dict[str, Any], worker_seq: int = 1) -> dict[str, Any]:
        skill_name = str(assignment.get("skill") or "")
        skill_md = load_skill_markdown(skill_name, self.skills_root)
        tool_belt = WorkerToolBelt(self.workspace, skill_name=skill_name)
        tools_schema = tool_belt.tool_schemas()

        system_prompt = f"{WORKER_BASE_SYSTEM}\n\n=== LOADED SKILL: {skill_name} ===\n{skill_md}"
        user_envelope = {
            "task_assignment": {
                "worker_seq": worker_seq,
                "skill": skill_name,
                "workspace_dir": str(self.workspace.root),
                "base_url": self.workspace.base_url,
                "objective": str(assignment.get("objective") or ""),
                "focus_refs": assignment.get("focus_refs") or {},
            }
        }

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": json.dumps(user_envelope, ensure_ascii=False, indent=2)},
        ]
        step_trace: list[dict[str, Any]] = []

        for step_idx in range(1, self.max_steps + 1):
            if step_idx == self.max_steps:
                messages.append({
                    "role": "user",
                    "content": "Step budget reached. Call finish_worker_task now summarizing completed workspace updates and verified_facts.",
                })

            assistant_msg = self.llm.chat_completion(messages=messages, tools=tools_schema)
            messages.append(assistant_msg)

            tool_calls = assistant_msg.get("tool_calls") or []
            if not tool_calls:
                messages.append({
                    "role": "user",
                    "content": "Please invoke a tool to progress or call finish_worker_task to return your structured WorkerReceipt.",
                })
                continue

            for tc in tool_calls:
                fn = (tc or {}).get("function") or {}
                t_name = str(fn.get("name") or "")
                raw_args = fn.get("arguments") or "{}"
                try:
                    parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
                except Exception:
                    parsed_args = {}

                if self.verbose:
                    print(f"  [Worker#{worker_seq}][{skill_name}] step {step_idx}: {t_name}({list(parsed_args.keys())})", flush=True)

                tool_out = tool_belt.dispatch(t_name, parsed_args)
                step_trace.append({
                    "step": step_idx,
                    "tool": t_name,
                    "args": parsed_args,
                    "result_ok": tool_out.get("ok"),
                })

                messages.append({
                    "role": "tool",
                    "tool_call_id": str(tc.get("id") or f"call_{step_idx}"),
                    "content": json.dumps(tool_out, ensure_ascii=False),
                })

                if tool_belt.finished_receipt is not None:
                    trace_rel = f"receipts/worker_{worker_seq:02d}_{skill_name}_trace.json"
                    trace_path = self.workspace.root / trace_rel
                    trace_path.write_text(
                        json.dumps({"assignment": assignment, "steps": step_trace}, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8",
                    )
                    return tool_belt.finished_receipt

        fallback_receipt = {
            "status": "PARTIAL_GAP",
            "skill_used": skill_name,
            "workspace_mutations": {},
            "verified_facts": [],
            "open_hypotheses": ["Worker reached max_steps before calling finish_worker_task"],
            "next_hint": "Inspect current workspace state and resume remaining steps.",
        }
        rel = self.workspace.save_receipt(fallback_receipt)
        fallback_receipt["receipt_ref"] = rel
        return fallback_receipt
