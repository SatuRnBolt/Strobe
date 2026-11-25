import json
import unittest
from pathlib import Path

from engine.src.config import load_config
from engine.src.prerequisite_analysis import build_prerequisite_analysis
from engine.src.semantic_binding import load_semantic_docs
from engine.src.storage import Storage

RUN_DIR = Path(__file__).resolve().parents[1] / "runs" / "n8n_test_20261118"


class FakeAgent:
    available = True
    model = None

    def __init__(self, validation):
        self.validation = validation

    def _result(self):
        return {
            "enabled": True,
            "status": "completed",
            "tasks": [],
            "proposals": [{"task_id": "fake"}],
            "validations": [self.validation],
            "query_log": [],
            "usage": {"model_calls": 0, "queries": 0},
        }

    def run(self, semantic_report):
        return self._result()

    def run_subgoals(self, subgoals):
        return self._result()


@unittest.skipUnless(RUN_DIR.exists(), "requires the recorded n8n run")
class PrerequisiteAgentIntegrationTests(unittest.TestCase):
    def test_default_mode_is_generic_and_has_parameter_and_condition_tasks(self):
        run_dir = RUN_DIR
        storage = Storage(run_dir / "run.sqlite")
        docs = load_semantic_docs(run_dir)
        bindings = json.loads(
            (run_dir / "object_bindings.json").read_text(encoding="utf-8")
        )
        config = load_config(
            str(Path(__file__).resolve().parents[1] / "my_target.yaml")
        )
        payload = build_prerequisite_analysis(
            storage=storage, config=config, bindings=bindings,
            endpoint_ids=["ep_0043"], semantic_docs=docs,
        )
        self.assertIsNone(payload["analysis_scope"]["sample"])
        self.assertEqual(payload["semantic_findings"], [])
        self.assertTrue(payload["parameter_analysis"])
        self.assertTrue(payload["precondition_analysis"])
        self.assertTrue(payload["analysis_tasks"])
        self.assertFalse(any(
            producer["producer_id"] == "chain_execution_run"
            for producer in payload["producers"]
        ))
        self.assertEqual(payload["source_chain"]["status"], "not_configured")

    def test_validated_fact_changes_second_solve_and_adds_workflow_requirement(self):
        run_dir = RUN_DIR
        storage = Storage(run_dir / "run.sqlite")
        docs = load_semantic_docs(run_dir)
        bindings = json.loads(
            (run_dir / "object_bindings.json").read_text(encoding="utf-8")
        )
        config = load_config(
            str(Path(__file__).resolve().parents[1] / "my_target.yaml")
        )
        validation = {
            "evidence": [{
                "evidence_id": "ev_integration",
                "status": "valid",
                "asset_id": "asset_0004",
                "asset_hash": "dee4ed9a296e4505c047595bb2c8c2a29b80838b9c99c88d41df4c5a964aca48",
                "start_line": 300926,
                "end_line": 300926,
                "quote": "workflowsStore.setActiveExecutionId(response.executionId);",
            }],
            "accepted_edges": [{
                "from": {"expression_ref": "response.executionId"},
                "to": {"expression_ref": "setActiveExecutionId.argument[0]"},
                "kind": "argument_transfer",
                "validation": "static_supported",
                "gaps": [],
                "evidence_refs": ["ev_integration"],
            }],
            "rejected_edges": [],
        }
        payload = build_prerequisite_analysis(
            storage=storage, config=config, bindings=bindings,
            endpoint_ids=["ep_0043"], semantic_docs=docs,
            agent=FakeAgent(validation), sample="n8n_execution",
        )
        self.assertEqual(payload["agent_recheck"]["summary"], payload["summary"])
        self.assertIn("before_snapshot", payload)
        self.assertEqual(payload["before_snapshot"]["summary"]["requirements"], 2)
        self.assertGreaterEqual(payload["summary"]["requirements"], 3)
        self.assertTrue(any(
            item["entity"] == "Workflow" and item["field"] == "id"
            for item in payload["requirements"]
        ))
        self.assertEqual(payload["source_chain"]["status"], "static_supported")
        self.assertTrue(any(
            producer["producer_id"] == "chain_execution_run"
            for producer in payload["producers"]
        ))
        self.assertGreaterEqual(payload["analysis_diff"]["new_requirements"], 1)
        self.assertEqual(payload["analysis_diff"]["same_final_state"], True)


if __name__ == "__main__":
    unittest.main()
