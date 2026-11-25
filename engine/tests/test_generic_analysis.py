import unittest

from engine.src.parameter_solver import solve_parameters
from engine.src.precondition_solver import solve_preconditions


API = {
    "endpoint_id": "ep_widgets",
    "method": "POST",
    "path_template": "/api/widgets/{widgetId}/activate",
    "callsites": ["cs_widgets"],
}

CALLSITE = {
    "id": "cs_widgets",
    "asset_id": "asset_widgets",
    "method": "POST",
    "path_template": "/api/widgets/{widgetId}/activate",
    "line": 10,
    "quote": "activateWidget(root, widget.id, { reason: reason })",
    "param_sources_json": [
        {"name": "widgetId", "role": "path", "expr": "widget.id", "line": 10},
        {"name": "reason", "role": "body", "expr": "reason", "line": None},
    ],
    "body_fields_json": [
        {"name": "reason", "value_kind": "identifier", "expr": "reason"},
    ],
    "conditions_json": [
        {"kind": "if", "expr": "widget.status === 'ready'", "line": 9},
    ],
}

DOCS = [{
    "asset_id": "asset_widgets",
    "semantic": {
        "calls": [{
            "callee": "activateWidget",
            "callee_name": "activateWidget",
            "args": ["root", "widget.id", "{ reason: reason }"],
            "function_name": "handleActivate",
            "line": 10,
        }],
        "functions": [{
            "name": "handleActivate",
            "type": "FunctionDeclaration",
            "params": ["widget", "reason"],
            "line": 8,
            "start": 0,
            "end": 100,
        }],
        "assignments": [],
        "declarations": [],
        "returns": [],
    },
}]


class GenericAnalysisTests(unittest.TestCase):
    def test_parameters_are_solved_without_business_names(self):
        result = solve_parameters(API, CALLSITE, DOCS)
        fields = {item["field_path"]: item for item in result["parameter_construction"]}
        self.assertEqual(fields["widgetId"]["source_kind"], "member")
        self.assertEqual(fields["widgetId"]["resolution"], "needs_member_origin")
        self.assertEqual(fields["reason"]["source_kind"], "identifier")
        self.assertEqual(fields["reason"]["resolution"], "external_input")
        self.assertEqual(result["shape"]["path"], ["widgetId"])
        self.assertEqual(result["shape"]["body"], ["reason"])
        self.assertEqual(
            {task["kind"] for task in result["tasks"]},
            {"resolve_member_origin", "resolve_expression_origin"},
        )
        self.assertTrue(result["external_inputs"])
        self.assertNotIn("activeExecutionId", str(result))

    def test_preconditions_are_callsite_scoped_and_unknown(self):
        result = solve_preconditions(API, CALLSITE, DOCS)
        self.assertEqual(len(result["preconditions"]), 1)
        condition = result["preconditions"][0]
        self.assertEqual(condition["condition_expression"], "widget.status === 'ready'")
        self.assertEqual(condition["satisfaction"], "unknown")
        self.assertEqual(condition["requirement_origin"], "frontend_callsite")
        self.assertEqual(result["tasks"][0]["kind"], "resolve_branch_condition")
        self.assertFalse(result["coverage"]["evaluated"])

    def test_request_body_detected_from_call_argument(self):
        api = {
            "endpoint_id": "ep_body", "method": "POST",
            "path_template": "/api/widgets",
        }
        callsite = {
            "id": "cs_body", "asset_id": "asset_body",
            "method": "POST", "path_template": "/api/widgets",
            "line": 5, "param_sources_json": [], "body_fields_json": [],
            "conditions_json": [],
        }
        docs = [{
            "asset_id": "asset_body",
            "semantic": {
                "calls": [{
                    "callee": "callApi", "callee_name": "callApi",
                    "args": ["ctx", '"POST"', '"/api/widgets"', "payload"],
                    "function_name": "createWidget", "line": 5,
                }],
                "functions": [{
                    "name": "createWidget", "type": "FunctionDeclaration",
                    "params": ["payload"], "line": 4, "start": 0, "end": 50,
                }],
                "assignments": [], "declarations": [], "returns": [],
            },
        }]
        result = solve_parameters(api, callsite, docs)
        body = next(
            item for item in result["parameter_construction"]
            if item["location"] == "body"
        )
        self.assertEqual(body["construction_expression"], "payload")
        self.assertEqual(body["resolution"], "external_input")
        self.assertIn("body", result["shape"]["body"])

    def test_query_placeholder_does_not_become_a_path_field(self):
        api = {
            "endpoint_id": "ep_query", "method": "POST",
            "path_template": "/api/widgets/{id}/run",
        }
        callsite = {
            "id": "cs_query", "asset_id": "asset_query",
            "method": "POST", "path_template": "/api/widgets/{id}/run",
            "path_raw": "/api/widgets/{id}/run?version={version.value}",
            "line": 12,
            "param_sources_json": [
                {"name": "id", "role": "path", "expr": "widget.id", "line": 12},
                {"name": "version", "role": "path", "expr": "version.value", "line": 12},
            ],
            "body_fields_json": [], "conditions_json": [],
        }
        docs = [{
            "asset_id": "asset_query",
            "semantic": {
                "calls": [{
                    "callee": "callApi", "callee_name": "callApi",
                    "args": ["ctx", '"POST"', '"/api/widgets/{id}/run?version={version.value}"'],
                    "function_name": "runWidget", "line": 12,
                }],
                "functions": [], "assignments": [], "declarations": [], "returns": [],
            },
        }]
        result = solve_parameters(api, callsite, docs)
        locations = {
            (item["location"], item["field_path"])
            for item in result["parameter_construction"]
        }
        self.assertIn(("path", "id"), locations)
        self.assertIn(("query", "version"), locations)
        self.assertNotIn(("path", "version"), locations)

    def test_path_placeholder_without_source_becomes_a_task(self):
        callsite = dict(CALLSITE)
        callsite["param_sources_json"] = [
            item for item in CALLSITE["param_sources_json"]
            if item.get("name") != "widgetId"
        ]
        result = solve_parameters(API, callsite, DOCS)
        field = next(
            item for item in result["parameter_construction"]
            if item["field_path"] == "widgetId"
        )
        self.assertEqual(field["construction_expression"], None)
        self.assertTrue(any(
            task["kind"] == "resolve_request_parameter"
            for task in result["tasks"]
        ))


if __name__ == "__main__":
    unittest.main()
