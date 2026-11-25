import json
import tempfile
import unittest
from pathlib import Path

from engine.src.semantic_investigator import SemanticInvestigator


class FakeStorage:
    def __init__(self, run_dir: Path):
        self.path = run_dir / "run.sqlite"
        self.asset = {
            "id": "asset_1", "sha256": "abc",
            "stored_path": "assets/app.js",
        }

    def list_assets(self):
        return [self.asset]

    def list_responses(self):
        return [{
            "id": "rsp_1", "request_id": "req_1",
            "body_text": '{"data":{"id":"E1","status":"running"}}',
            "received_at": "2026-11-19T10:00:00Z",
        }]


class SemanticInvestigatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.run_dir = Path(self.temp.name)
        (self.run_dir / "assets").mkdir()
        (self.run_dir / "assets" / "app.js").write_text(
            "const activeExecutionId = ref();\n"
            "activeExecutionId.value = response.executionId;\n"
            "stopCurrentExecution(activeExecutionId.value);\n",
            encoding="utf-8",
        )
        semantic_dir = self.run_dir / "evidence" / "semantic"
        semantic_dir.mkdir(parents=True)
        (semantic_dir / "asset_1.json").write_text(json.dumps({
            "asset_id": "asset_1",
            "source_url": "http://x/app.js",
            "coverage": {"truncated": {"calls": False}, "limits": {"calls": 50000}},
            "semantic": {
                "schema_version": 3,
                "functions": [{"name": "runWorkflowApi", "line": 1, "start": 0, "end": 100}],
                "declarations": [{"name": "activeExecutionId", "line": 1,
                                  "init": "ref()", "init_call": "ref",
                                  "function_name": "runWorkflowApi"}],
                "assignments": [{"target": "activeExecutionId.value",
                                 "source": "response.executionId",
                                 "function_name": "runWorkflowApi", "line": 2}],
                "calls": [{"callee_name": "stopCurrentExecution",
                           "args": ["activeExecutionId.value"],
                           "function_name": "handleStop", "line": 3}],
            },
        }), encoding="utf-8")
        self.storage = FakeStorage(self.run_dir)
        self.investigator = SemanticInvestigator(
            run_dir=self.run_dir, storage=self.storage,
            docs=[json.loads((semantic_dir / "asset_1.json").read_text(encoding="utf-8"))],
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_search_and_context(self):
        result = self.investigator.search_code("activeExecutionId")
        self.assertGreaterEqual(len(result["matches"]), 1)
        context = self.investigator.read_context("asset_1", 2, 2)
        self.assertIn("response.executionId", context["code"])

    def test_find_writers_and_definitions(self):
        writers = self.investigator.find_writers("activeExecutionId")
        self.assertTrue(writers["writers"])
        self.assertEqual(writers["writers"][0]["source_kind"], "http_response_candidate")
        definitions = self.investigator.find_definitions("activeExecutionId")
        self.assertTrue(definitions["definitions"])

    def test_inspect_response_pointer(self):
        response = self.investigator.inspect_response("req_1", "$.data.status")
        self.assertEqual(response["value"], "running")

    def test_investigate_store_write_is_not_auto_resolved(self):
        report = self.investigator.investigate_store_write("activeExecutionId")
        self.assertIn(report["status"], {"proposed", "blocked"})
        self.assertTrue(report["unresolved"])


if __name__ == "__main__":
    unittest.main()
