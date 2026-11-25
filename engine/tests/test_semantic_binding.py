import unittest

from engine.src.semantic_binding import semantic_producers


BINDINGS = {
    "apis": [
        {"endpoint_id": "ep_stop", "method": "POST",
         "path_template": "/rest/executions/{executionId}/stop", "callsites": ["cs_stop"]},
        {"endpoint_id": "ep_run", "method": "POST",
         "path_template": "/rest/workflows/{id}/run", "callsites": ["cs_run"]},
    ]
}


class SemanticBindingTests(unittest.TestCase):
    def test_store_write_and_ui_caller_are_candidates(self):
        docs = [{
            "asset_id": "asset_1",
            "source_url": "http://x/app.js",
            "semantic": {
                "calls": [
                    {"callee_name": "setActiveExecutionId",
                     "args": ["response.executionId"], "line": 10,
                     "function_name": "runWorkflowApi"},
                    {"callee_name": "stopExecution",
                     "args": ["execution.id"], "line": 20,
                     "function_name": "onStop"},
                ],
                "assignments": [],
                "declarations": [],
            },
        }]
        index, findings = semantic_producers(docs, BINDINGS)
        run_candidates = index[("Execution", "id")]
        self.assertTrue(any(item.endpoint == "STORE activeExecutionId" for item in run_candidates))
        self.assertFalse(any(item.endpoint == "POST /rest/workflows/{id}/run" for item in run_candidates))
        self.assertTrue(any(item.kind == "store_write" for item in run_candidates))
        self.assertTrue(any(item.relation == "historical_origin" for item in run_candidates))
        self.assertTrue(any(item["kind"] == "stop_entry" for item in findings))
        self.assertGreaterEqual(len(findings), 2)

    def test_assignment_is_also_detected(self):
        docs = [{
            "asset_id": "asset_2",
            "source_url": "http://x/app.js",
            "semantic": {
                "calls": [],
                "assignments": [
                    {"target": "workflowsStore.activeExecutionId",
                     "source": "response.executionId", "line": 30},
                ],
            },
        }]
        index, findings = semantic_producers(docs, BINDINGS)
        self.assertIn(("Execution", "id"), index)
        self.assertTrue(any(item["kind"] == "semantic_assignment" for item in findings))


if __name__ == "__main__":
    unittest.main()
