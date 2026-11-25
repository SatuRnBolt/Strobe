import unittest

from engine.src.prerequisite_analysis import (
    _constructs_new, _extract_records, requirements_for_endpoint,
)


class ResponseRecordTests(unittest.TestCase):
    def test_nested_ids_keep_their_own_entity(self):
        payload = {
            "data": {
                "id": "E1",
                "workflowId": "W1",
                "workflowData": {
                    "id": "W1",
                    "nodes": [{"id": "N1", "name": "Wait"}],
                },
            }
        }
        records = _extract_records(payload, "Execution")
        pairs = {(record["entity"], record["id"]) for record in records}
        self.assertIn(("Execution", "E1"), pairs)
        self.assertIn(("Workflow", "W1"), pairs)
        self.assertIn(("Node", "N1"), pairs)
        execution = next(item for item in records if item["entity"] == "Execution")
        self.assertEqual(execution["path"], "$.data.id")
        self.assertEqual(execution["context"]["workflow"]["id"], "W1")

    def test_execution_id_field_is_a_record(self):
        records = _extract_records({"executionId": "E2"}, "Workflow")
        self.assertTrue(any(item["entity"] == "Execution" and item["id"] == "E2"
                            for item in records))


class RequirementTests(unittest.TestCase):
    def test_callsite_conditions_are_not_duplicated_across_entries(self):
        api = {
            "endpoint_id": "ep_stop",
            "method": "POST",
            "path_template": "/rest/executions/{executionId}/stop",
            "callsites": ["cs_a", "cs_b"],
            "evidence_refs": ["ev_1"],
            "static_conditions": [{"kind": "if", "expr": "endpointCondition", "line": 1}],
            "objects": [{
                "role": "target", "entity": "Execution",
                "fields": [{"name": "id", "source": "path_param"}],
            }],
        }
        callsites = [
            {"id": "cs_a", "line": 10, "conditions_json": [{"expr": "a", "line": 10}]},
            {"id": "cs_b", "line": 20, "conditions_json": [{"expr": "b", "line": 20}]},
        ]
        requirements = requirements_for_endpoint(api, callsites)
        self.assertEqual(len(requirements), 2)
        self.assertEqual(requirements[0].constraints[0]["expr"], "a")
        self.assertEqual(requirements[1].constraints[0]["expr"], "b")
        self.assertTrue(all(req.purpose == "prerequisite_discovery" for req in requirements))

    def test_construct_new_is_false_for_action_paths(self):
        self.assertFalse(_constructs_new(
            "/rest/executions/{executionId}/stop", "POST", "Execution", "Execution"
        ))
        self.assertFalse(_constructs_new(
            "/rest/executions/delete", "POST", "Execution", "Execution"
        ))
        self.assertTrue(_constructs_new("/rest/executions", "POST", "Execution", "Execution"))


if __name__ == "__main__":
    unittest.main()
