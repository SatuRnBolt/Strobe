import json
import tempfile
import unittest
from pathlib import Path

from engine.src.semantic_agent import SemanticAgent
from engine.src.evidence_validator import EvidenceValidator


class FakeStorage:
    def __init__(self, run_dir: Path):
        self.path = run_dir / "run.sqlite"
        self.asset = {"id": "asset_1", "sha256": "abc", "stored_path": "assets/app.js"}

    def list_assets(self):
        return [self.asset]

    def list_responses(self):
        return []


class FakeModel:
    enabled = True

    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = 0

    def complete_json(self, **kwargs):
        self.calls += 1
        return self.replies.pop(0)


class AsyncFakeModel(FakeModel):
    async def complete_json(self, **kwargs):
        return super().complete_json(**kwargs)


class SemanticAgentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.run_dir = Path(self.temp.name)
        (self.run_dir / "assets").mkdir()
        (self.run_dir / "assets" / "app.js").write_text(
            "const activeExecutionId = ref();\n"
            "activeExecutionId.value = response.executionId;\n",
            encoding="utf-8",
        )
        semantic_dir = self.run_dir / "evidence" / "semantic"
        semantic_dir.mkdir(parents=True)
        self.doc = {
            "asset_id": "asset_1",
            "source_url": "http://x/app.js",
            "coverage": {"truncated": {}},
            "semantic": {
                "functions": [], 
                "assignments": [{
                    "target": "activeExecutionId.value",
                    "source": "response.executionId",
                    "operator": "=",
                    "function_name": "runWorkflowApi",
                    "line": 2,
                }],
                "declarations": [],
                "calls": [],
            },
        }
        (semantic_dir / "asset_1.json").write_text(json.dumps(self.doc), encoding="utf-8")
        self.storage = FakeStorage(self.run_dir)
        self.report = {"reports": [{
            "goal": "解析 activeExecutionId",
            "setter_calls": [{"asset_id": "asset_1", "line": 2,
                              "source_expr": "response.executionId",
                              "source_kind": "http_response_candidate",
                              "caller": "runWorkflowApi"}],
        }]}

    def tearDown(self):
        self.temp.cleanup()

    def test_agent_proposal_is_validated_and_applied(self):
        proposal = {
            "action": "proposal",
            "proposal": {
                "status": "proposed",
                "proposed_edges": [{
                    "from": {"expression_ref": "response.executionId"},
                    "to": {"expression_ref": "activeExecutionId.value"},
                    "kind": "store_write",
                    "evidence_refs": ["ev_1"],
                }],
                "evidence": [{
                    "id": "ev_1", "asset_id": "asset_1", "asset_hash": "abc",
                    "start_line": 2, "end_line": 2,
                    "quote": "activeExecutionId.value = response.executionId;",
                }],
                "remaining_constraints": ["response 的生产请求尚未解析"],
            },
        }
        agent = SemanticAgent(
            run_dir=self.run_dir, storage=self.storage, docs=[self.doc],
            model_client=FakeModel([proposal]),
        )
        result = agent.run(self.report)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(len(result["validations"]), 1)
        self.assertEqual(result["validations"][0]["status"], "static_supported")
        self.assertTrue(result["proposals"])

    def test_call_target_token_is_static_supported(self):
        (self.run_dir / "assets" / "app.js").write_text(
            "const activeExecutionId = ref();\n"
            "workflowsStore.setActiveExecutionId(response.executionId);\n",
            encoding="utf-8",
        )
        self.doc["semantic"]["calls"] = [{
            "callee": "workflowsStore.setActiveExecutionId",
            "callee_name": "setActiveExecutionId",
            "args": ["response.executionId"],
            "function_name": "runWorkflowApi",
            "line": 2,
        }]
        validator = EvidenceValidator(
            run_dir=self.run_dir, storage=self.storage, docs=[self.doc],
        )
        result = validator.validate({
            "evidence": [{
                "id": "ev_call", "asset_id": "asset_1", "asset_hash": "abc",
                "start_line": 2, "end_line": 2,
                "quote": "workflowsStore.setActiveExecutionId(response.executionId);",
            }],
            "proposed_edges": [{
                "from": {"expression_ref": "response.executionId"},
                "to": {"expression_ref": "setActiveExecutionId.argument[0]"},
                "kind": "argument_transfer",
                "evidence_refs": ["ev_call"],
            }],
        })
        self.assertEqual(result["status"], "static_supported")

    def test_unicode_line_separator_does_not_shift_lines(self):
        (self.run_dir / "assets" / "app.js").write_text(
            "const weird = 'a\x85b';\n"
            "activeExecutionId.value = response.executionId;\n",
            encoding="utf-8",
        )
        validator = EvidenceValidator(
            run_dir=self.run_dir, storage=self.storage, docs=[self.doc],
        )
        result = validator.validate({
            "evidence": [{
                "id": "ev_u85", "asset_id": "asset_1", "asset_hash": "abc",
                "start_line": 2, "end_line": 2,
                "quote": "activeExecutionId.value = response.executionId;",
            }],
            "proposed_edges": [{
                "from": {"expression_ref": "response.executionId"},
                "to": {"expression_ref": "activeExecutionId.value"},
                "kind": "store_write",
                "evidence_refs": ["ev_u85"],
            }],
        })
        self.assertEqual(result["evidence"][0]["status"], "valid")
        self.assertEqual(result["status"], "static_supported")

    def test_async_model_client_is_supported(self):
        proposal = {
            "action": "proposal",
            "proposal": {
                "proposed_edges": [{
                    "from": {"expression_ref": "response.executionId"},
                    "to": {"expression_ref": "activeExecutionId.value"},
                    "kind": "store_write",
                    "evidence_refs": ["ev_async"],
                }],
                "evidence": [{
                    "id": "ev_async", "asset_id": "asset_1", "asset_hash": "abc",
                    "start_line": 2, "end_line": 2,
                    "quote": "activeExecutionId.value = response.executionId;",
                }],
            },
        }
        agent = SemanticAgent(
            run_dir=self.run_dir, storage=self.storage, docs=[self.doc],
            model_client=AsyncFakeModel([proposal]),
        )
        result = agent.run(self.report)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["validations"][0]["status"], "static_supported")

    def test_finalization_forces_proposal_after_query_budget(self):
        proposal = {
            "action": "proposal",
            "proposal": {
                "proposed_edges": [{
                    "from": {"expression_ref": "response.executionId"},
                    "to": {"expression_ref": "activeExecutionId.value"},
                    "kind": "store_write",
                    "evidence_refs": ["ev_final"],
                }],
                "evidence": [{
                    "id": "ev_final", "asset_id": "asset_1", "asset_hash": "abc",
                    "start_line": 2, "end_line": 2,
                    "quote": "activeExecutionId.value = response.executionId;",
                }],
            },
        }
        query = {"action": "query", "queries": [
            {"tool": "find_writers", "arguments": {"field_name": "activeExecutionId"}}
        ]}
        model = FakeModel([query, query, proposal])
        agent = SemanticAgent(
            run_dir=self.run_dir, storage=self.storage, docs=[self.doc],
            model_client=model, max_rounds=2, max_queries=10,
        )
        result = agent.run(self.report)
        self.assertEqual(result["validations"][0]["status"], "static_supported")
        self.assertTrue(result["tasks"][0].get("finalized"))
        self.assertEqual(model.calls, 3)

    def test_reversed_assignment_is_rejected(self):
        (self.run_dir / "assets" / "app.js").write_text(
            "const activeExecutionId = ref();\n"
            "response.executionId = activeExecutionId.value;\n",
            encoding="utf-8",
        )
        self.doc["semantic"]["assignments"] = [{
            "target": "response.executionId",
            "source": "activeExecutionId.value",
            "operator": "=",
            "function_name": "runWorkflowApi",
            "line": 2,
        }]
        validator = EvidenceValidator(
            run_dir=self.run_dir, storage=self.storage, docs=[self.doc],
        )
        result = validator.validate({
            "evidence": [{
                "id": "ev_reverse", "asset_id": "asset_1", "asset_hash": "abc",
                "start_line": 2, "end_line": 2,
                "quote": "response.executionId = activeExecutionId.value;",
            }],
            "proposed_edges": [{
                "from": {"expression_ref": "response.executionId"},
                "to": {"expression_ref": "activeExecutionId.value"},
                "kind": "assignment",
                "evidence_refs": ["ev_reverse"],
            }],
        })
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["rejected_edges"][0]["reason"],
                         "assignment_direction_reversed")

    def test_wrong_argument_index_is_rejected(self):
        self.doc["semantic"]["calls"] = [{
            "callee": "workflowsStore.setActiveExecutionId",
            "callee_name": "setActiveExecutionId",
            "args": ["response.executionId"],
            "function_name": "runWorkflowApi",
            "line": 2,
        }]
        (self.run_dir / "assets" / "app.js").write_text(
            "const activeExecutionId = ref();\n"
            "workflowsStore.setActiveExecutionId(response.executionId);\n",
            encoding="utf-8",
        )
        validator = EvidenceValidator(
            run_dir=self.run_dir, storage=self.storage, docs=[self.doc],
        )
        result = validator.validate({
            "evidence": [{
                "id": "ev_index", "asset_id": "asset_1", "asset_hash": "abc",
                "start_line": 2, "end_line": 2,
                "quote": "workflowsStore.setActiveExecutionId(response.executionId);",
            }],
            "proposed_edges": [{
                "from": {"expression_ref": "response.executionId"},
                "to": {"expression_ref": "setActiveExecutionId.argument[9]"},
                "kind": "argument_transfer",
                "evidence_refs": ["ev_index"],
            }],
        })
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["rejected_edges"][0]["reason"],
                         "argument_index_out_of_range")

    def test_wrong_receiver_is_rejected(self):
        self.doc["semantic"]["calls"] = [{
            "callee": "workflowsStore.setActiveExecutionId",
            "callee_name": "setActiveExecutionId",
            "args": ["response.executionId"],
            "function_name": "runWorkflowApi",
            "line": 2,
        }]
        (self.run_dir / "assets" / "app.js").write_text(
            "const activeExecutionId = ref();\n"
            "workflowsStore.setActiveExecutionId(response.executionId);\n",
            encoding="utf-8",
        )
        validator = EvidenceValidator(
            run_dir=self.run_dir, storage=self.storage, docs=[self.doc],
        )
        result = validator.validate({
            "evidence": [{
                "id": "ev_receiver", "asset_id": "asset_1", "asset_hash": "abc",
                "start_line": 2, "end_line": 2,
                "quote": "workflowsStore.setActiveExecutionId(response.executionId);",
            }],
            "proposed_edges": [{
                "from": {"expression_ref": "response.executionId"},
                "to": {"expression_ref": "unrelated.argument[0]"},
                "kind": "argument_transfer",
                "evidence_refs": ["ev_receiver"],
            }],
        })
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["rejected_edges"][0]["reason"],
                         "target_call_not_found")

    def test_comment_only_relation_is_not_static(self):
        (self.run_dir / "assets" / "app.js").write_text(
            "const activeExecutionId = ref();\n"
            "// response.executionId flows to activeExecutionId.value\n",
            encoding="utf-8",
        )
        self.doc["semantic"]["assignments"] = []
        validator = EvidenceValidator(
            run_dir=self.run_dir, storage=self.storage, docs=[self.doc],
        )
        result = validator.validate({
            "evidence": [{
                "id": "ev_comment", "asset_id": "asset_1", "asset_hash": "abc",
                "start_line": 2, "end_line": 2,
                "quote": "// response.executionId flows to activeExecutionId.value",
            }],
            "proposed_edges": [{
                "from": {"expression_ref": "response.executionId"},
                "to": {"expression_ref": "activeExecutionId.value"},
                "kind": "assignment",
                "evidence_refs": ["ev_comment"],
            }],
        })
        self.assertEqual(result["status"], "agent_inferred")
        self.assertEqual(result["accepted_edges"][0]["validation"], "agent_inferred")

    def test_mixed_proposal_is_handled_per_edge(self):
        self.doc["semantic"]["calls"] = [{
            "callee": "workflowsStore.setActiveExecutionId",
            "callee_name": "setActiveExecutionId",
            "args": ["response.executionId"],
            "function_name": "runWorkflowApi",
            "line": 2,
        }]
        (self.run_dir / "assets" / "app.js").write_text(
            "const activeExecutionId = ref();\n"
            "workflowsStore.setActiveExecutionId(response.executionId);\n",
            encoding="utf-8",
        )
        validator = EvidenceValidator(
            run_dir=self.run_dir, storage=self.storage, docs=[self.doc],
        )
        result = validator.validate({
            "evidence": [{
                "id": "ev_mix", "asset_id": "asset_1", "asset_hash": "abc",
                "start_line": 2, "end_line": 2,
                "quote": "workflowsStore.setActiveExecutionId(response.executionId);",
            }],
            "proposed_edges": [
                {
                    "from": {"expression_ref": "response.executionId"},
                    "to": {"expression_ref": "setActiveExecutionId.argument[0]"},
                    "kind": "argument_transfer",
                    "evidence_refs": ["ev_mix"],
                },
                {
                    "from": {"expression_ref": "response.executionId"},
                    "to": {"expression_ref": "setActiveExecutionId.argument[4]"},
                    "kind": "argument_transfer",
                    "evidence_refs": ["ev_mix"],
                },
            ],
        })
        self.assertTrue(result["partial"])
        self.assertEqual(result["status"], "static_supported")
        self.assertEqual(len(result["accepted_edges"]), 1)
        self.assertEqual(len(result["rejected_edges"]), 1)

    def test_subgoals_are_queued_and_pending_not_completed(self):
        proposal = {
            "action": "proposal",
            "proposal": {
                "proposed_edges": [{
                    "from": {"expression_ref": "response.executionId"},
                    "to": {"expression_ref": "activeExecutionId.value"},
                    "kind": "assignment",
                    "evidence_refs": ["ev_sg"],
                }],
                "evidence": [{
                    "id": "ev_sg", "asset_id": "asset_1", "asset_hash": "abc",
                    "start_line": 2, "end_line": 2,
                    "quote": "activeExecutionId.value = response.executionId;",
                }],
            },
        }
        agent = SemanticAgent(
            run_dir=self.run_dir, storage=self.storage, docs=[self.doc],
            model_client=FakeModel([proposal]), max_tasks=1,
        )
        agent.run(self.report)
        subgoal = {
            "kind": "resolve_value_origin",
            "expression_ref": "response.executionId",
            "consumer_ref": "activeExecutionId.value",
            "branch_id": "branch_1",
            "question": "定位 response 的赋值",
        }
        result = agent.run_subgoals([subgoal])
        self.assertEqual(result["status"], "partial")
        self.assertTrue(any(
            task.get("status") == "pending" for task in result["tasks"]
        ))
        before = len(result["tasks"])
        agent.run_subgoals([subgoal])
        self.assertEqual(len(agent.tasks), before)

    def test_non_sha256_hash_field_is_ignored_but_wrong_hash_is_rejected(self):
        validator = EvidenceValidator(
            run_dir=self.run_dir, storage=self.storage, docs=[self.doc],
        )
        base = {
            "evidence": [{
                "id": "ev_hash", "asset_id": "asset_1", "asset_hash": "asset_1",
                "start_line": 2, "end_line": 2,
                "quote": "activeExecutionId.value = response.executionId;",
            }],
            "proposed_edges": [{
                "from": {"expression_ref": "response.executionId"},
                "to": {"expression_ref": "activeExecutionId.value"},
                "kind": "assignment",
                "evidence_refs": ["ev_hash"],
            }],
        }
        result = validator.validate(base)
        self.assertEqual(result["evidence"][0]["status"], "valid")
        self.assertEqual(result["evidence"][0]["hash_status"], "ignored_non_sha256")
        base["evidence"][0]["asset_hash"] = "0" * 64
        result = validator.validate(base)
        self.assertEqual(result["evidence"][0]["status"], "rejected")
        self.assertEqual(result["evidence"][0]["reason"], "asset hash 不匹配")

    def test_parameter_source_uses_exact_binding(self):
        validator = EvidenceValidator(
            run_dir=self.run_dir, storage=self.storage, docs=[self.doc],
        )
        result = validator.validate({
            "evidence": [{
                "id": "ev_param", "asset_id": "asset_1", "asset_hash": "abc",
                "start_line": 2, "end_line": 2,
                "quote": "activeExecutionId.value = response.executionId;",
            }],
            "proposed_edges": [{
                "from": {"expression_ref": "response.executionId"},
                "to": {"expression_ref": "activeExecutionId.value"},
                "kind": "parameter_source",
                "evidence_refs": ["ev_param"],
            }],
        })
        self.assertEqual(result["status"], "static_supported")
        self.assertEqual(result["accepted_edges"][0]["validation_reason"],
                         "exact_source_binding:exact_simple_assignment")

    def test_branch_condition_stays_inferred(self):
        validator = EvidenceValidator(
            run_dir=self.run_dir, storage=self.storage, docs=[self.doc],
        )
        result = validator.validate({
            "evidence": [{
                "id": "ev_branch", "asset_id": "asset_1", "asset_hash": "abc",
                "start_line": 2, "end_line": 2,
                "quote": "activeExecutionId.value = response.executionId;",
            }],
            "proposed_edges": [{
                "from": {"expression_ref": "activeExecutionId.value"},
                "to": {"expression_ref": "call_path_reachable"},
                "kind": "branch_condition",
                "evidence_refs": ["ev_branch"],
            }],
        })
        self.assertEqual(result["status"], "agent_inferred")
        self.assertEqual(result["accepted_edges"][0]["gaps"],
                         ["resolve_branch_condition", "resolve_condition_subject"])

    def test_wrong_quote_is_rejected(self):
        proposal = {
            "action": "proposal",
            "proposal": {
                "proposed_edges": [{
                    "from": {"expression_ref": "response.executionId"},
                    "to": {"expression_ref": "activeExecutionId.value"},
                    "kind": "store_write",
                    "evidence_refs": ["ev_bad"],
                }],
                "evidence": [{
                    "id": "ev_bad", "asset_id": "asset_1", "asset_hash": "abc",
                    "start_line": 2, "end_line": 2, "quote": "not in this line",
                }],
            },
        }
        agent = SemanticAgent(
            run_dir=self.run_dir, storage=self.storage, docs=[self.doc],
            model_client=FakeModel([proposal]),
        )
        result = agent.run(self.report)
        self.assertEqual(result["validations"][0]["status"], "rejected")

    def test_query_loop(self):
        proposal = {
            "action": "proposal",
            "proposal": {
                "proposed_edges": [{
                    "from": {"expression_ref": "response.executionId"},
                    "to": {"expression_ref": "activeExecutionId.value"},
                    "kind": "assignment",
                    "evidence_refs": ["ev_1"],
                }],
                "evidence": [{
                    "id": "ev_1", "asset_id": "asset_1", "asset_hash": "abc",
                    "start_line": 2, "end_line": 2,
                    "quote": "activeExecutionId.value = response.executionId;",
                }],
            },
        }
        model = FakeModel([
            {"action": "query", "queries": [
                {"tool": "find_writers", "arguments": {"field_name": "activeExecutionId"}}
            ]},
            proposal,
        ])
        agent = SemanticAgent(
            run_dir=self.run_dir, storage=self.storage, docs=[self.doc],
            model_client=model, max_rounds=2,
        )
        result = agent.run(self.report)
        self.assertEqual(len(result["query_log"]), 1)
        self.assertEqual(result["validations"][0]["status"], "static_supported")

    def test_agent_unavailable_without_model(self):
        agent = SemanticAgent(
            run_dir=self.run_dir, storage=self.storage, docs=[self.doc],
            model_client=None,
        )
        result = agent.run(self.report)
        self.assertEqual(result["status"], "agent_unavailable")
        self.assertFalse(result["enabled"])


class ValidatorTests(unittest.TestCase):
    def test_invalid_asset_and_hash(self):
        with tempfile.TemporaryDirectory() as temp:
            run_dir = Path(temp)
            (run_dir / "assets").mkdir()
            (run_dir / "assets" / "app.js").write_text("line1\nline2\n", encoding="utf-8")
            storage = FakeStorage(run_dir)
            validator = EvidenceValidator(run_dir=run_dir, storage=storage, docs=[])
            result = validator._validate_evidence({
                "id": "ev", "asset_id": "missing", "start_line": 1,
                "end_line": 1, "quote": "line1",
            })
            self.assertEqual(result["status"], "rejected")
            result = validator._validate_evidence({
                "id": "ev", "asset_id": "asset_1", "asset_hash": "0" * 64,
                "start_line": 1, "end_line": 1, "quote": "line1",
            })
            self.assertEqual(result["status"], "rejected")


if __name__ == "__main__":
    unittest.main()
