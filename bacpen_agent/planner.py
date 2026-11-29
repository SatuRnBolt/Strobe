from __future__ import annotations

import json
import time
from typing import Any

from .llm import AgentLLMClient
from .worker import VALID_SKILLS, WorkerAgent
from .workspace import WorkspaceStore

PLANNER_SYSTEM_PROMPT = """You are the Planner Agent for Web/API Multi-Role Authorization Conformance Verification.
You coordinate a single generic Worker Sub-Agent by dynamically mounting one of three Skills per assignment:
1. "model-skill": Harvests frontend HTML/JS bundles via the local Babel AST slicer, searches slices, and incrementally builds/updates state/transition_table.json (covering both guarded write actions AND scoped collection/active/RPC read endpoints, plus resolving upstream creation/activation/privacy-state steps).
2. "fixture-skill": Authenticates roles in env/principals.json, executes upstream transition recipes as the legitimate owner to mint live surrogate handles in the required from_state (protecting seed accounts from entering the consumable pool), and ensures the peer principal satisfies benign outer entry gates.
3. "verify-skill": Selects dual principals across actor_guard, performs triangulated counterfactual verification on a single ready surrogate handle (including split-slot pinning if applicable), records verdicts in state/verification_ledger.json, and writes+runs standalone Python reproduction scripts under findings/<id>/reproduce.py.

Strategic Discipline:
- Never inspect raw JS bundles or send HTTP requests yourself; always delegate via spawn_worker with a sharp, bounded objective.
- Do not stop after checking only one endpoint if other high-value write_action or read_exposure candidates in transition_table.json remain unverified in verification_ledger!
- Only treat a finding as confirmed when confirmed_findings shows repro_exit_code == 0 and repro_verdict == "vulnerable".

Coverage & Prioritization Mandate:
- Prioritize testing high-risk boundary classes FIRST before generic static getters:
  (a) Role/scope asymmetry (lower-privilege role such as org-admin, editor, or team member invoking delete/update/add/group/page actions on higher-privilege surrogates, restricted sub-fields, or cross-event/cross-course/cross-patient handles);
  (b) Scoped collection, export, widget, cache-dependent, or public-template sub-action reads where canonical per-object read denies the peer (including owner-preheat then immediate peer-read patterns and non-200 HTML <title> metadata leaks);
  (c) Unauthenticated (anonymous) access to guest orders, package registries, or export downloads;
  (d) Stateful lifecycle control actions (stop, cancel, revoke, archive, activate, transfer, delete) on surrogates prepared in the required non-default from_state.
- Group 2 to 4 related transitions into each verify-skill assignment so rounds are used efficiently across multi-endpoint applications.
- Do NOT call complete_assessment while high-priority guarded write_action or read_exposure candidates remain unverified in verification_ledger.
- When spawning verify-skill, instruct the worker explicitly to ensure a fresh owner-owned surrogate exists in the required from_state, run the triangulated counterfactual check, and write+run a standalone reproduce.py via write_repro_script for every confirmed inconsistency.

Respond strictly with a single JSON object matching ONE of these two actions:
Action 1 (Spawn a Worker with a Skill):
{
  "action": "spawn_worker",
  "rationale": "Concise reason based on current workspace gaps",
  "assignment": {
    "skill": "model-skill" | "fixture-skill" | "verify-skill",
    "objective": "Specific, actionable assignment for this Worker",
    "focus_refs": {
      "transitions": ["..."],
      "surrogates": ["..."],
      "principals": ["..."]
    }
  }
}

Action 2 (Complete Assessment once guarded write_action and read_exposure candidates are modeled and verified):
{
  "action": "complete_assessment",
  "rationale": "Why all modeled authorization boundaries have been thoroughly verified",
  "confirmed_finding_ids": ["..."],
  "executive_summary": "Concise technical summary of confirmed authorization inconsistencies and enforced boundaries"
}
"""


class PlannerAgent:
    def __init__(
        self,
        *,
        llm: AgentLLMClient,
        workspace: WorkspaceStore,
        max_rounds: int = 12,
        worker_max_steps: int = 24,
        verbose: bool = True,
    ) -> None:
        self.llm = llm
        self.workspace = workspace
        self.max_rounds = max_rounds
        self.worker_max_steps = worker_max_steps
        self.verbose = verbose

    def run(self) -> dict[str, Any]:
        started = time.time()
        receipt_history: list[dict[str, Any]] = []
        planner_rounds: list[dict[str, Any]] = []
        final_decision: dict[str, Any] = {}

        for round_idx in range(1, self.max_rounds + 1):
            digest = self.workspace.build_planner_digest()
            user_payload = {
                "round": round_idx,
                "max_rounds": self.max_rounds,
                "workspace_digest": digest,
                "recent_worker_receipts": receipt_history[-5:],
            }
            decision, reasoning = self.llm.chat_json(
                system_prompt=PLANNER_SYSTEM_PROMPT,
                user_payload=user_payload,
            )
            action = str(decision.get("action") or "")
            planner_rounds.append({
                "round": round_idx,
                "decision": decision,
                "reasoning_preview": reasoning[:600],
            })

            if self.verbose:
                print(
                    f"[Planner] Round {round_idx}/{self.max_rounds}: action={action} rationale={decision.get('rationale', '')}",
                    flush=True,
                )

            if action == "complete_assessment":
                valid_findings = {
                    f["finding_id"]
                    for f in digest.get("confirmed_findings", [])
                    if f.get("repro_exit_code") == 0 and f.get("repro_verdict") == "vulnerable"
                }
                claimed = [fid for fid in (decision.get("confirmed_finding_ids") or []) if fid in valid_findings]
                if not claimed and valid_findings:
                    claimed = sorted(valid_findings)
                final_decision = {
                    "status": "completed",
                    "rounds_used": round_idx,
                    "confirmed_finding_ids": claimed,
                    "executive_summary": str(decision.get("executive_summary") or ""),
                }
                break

            if action == "spawn_worker":
                assignment = dict(decision.get("assignment") or {})
                skill_name = str(assignment.get("skill") or "")
                if skill_name not in VALID_SKILLS:
                    skill_name = "model-skill" if not digest["ast_slices_summary"].get("sliced") else "verify-skill"
                    assignment["skill"] = skill_name

                worker = WorkerAgent(
                    llm=self.llm,
                    workspace=self.workspace,
                    max_steps=self.worker_max_steps,
                    verbose=self.verbose,
                )
                receipt = worker.execute_assignment(assignment, worker_seq=round_idx)
                receipt_history.append(receipt)
                if self.verbose:
                    print(
                        f"[Planner] Worker#{round_idx} ({skill_name}) -> status={receipt.get('status')} next_hint={receipt.get('next_hint', '')[:140]}",
                        flush=True,
                    )
                continue

        if not final_decision:
            digest = self.workspace.build_planner_digest()
            valid_findings = sorted(
                f["finding_id"]
                for f in digest.get("confirmed_findings", [])
                if f.get("repro_exit_code") == 0 and f.get("repro_verdict") == "vulnerable"
            )
            final_decision = {
                "status": "max_rounds_reached",
                "rounds_used": self.max_rounds,
                "confirmed_finding_ids": valid_findings,
                "executive_summary": "Assessment reached round limit.",
            }

        elapsed = round(time.time() - started, 2)
        report = {
            **final_decision,
            "elapsed_seconds": elapsed,
            "llm_calls": self.llm.total_calls,
            "token_usage": self.llm.usage,
            "final_digest": self.workspace.build_planner_digest(),
            "planner_rounds": planner_rounds,
        }
        (self.workspace.root / "assessment_report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return report
