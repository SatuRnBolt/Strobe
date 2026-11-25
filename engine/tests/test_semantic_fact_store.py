import unittest

from engine.src.dependency_graph import Backtracer, ProducerCandidate, Requirement
from engine.src.semantic_fact_store import AnalysisState
from engine.src.semantic_source_chain import resolve_execution_chain


def _minimal_docs():
    return [{
        "asset_id": "asset_1",
        "source_url": "http://x/app.js",
        "semantic": {
            "calls": [
                {
                    "callee": "workflowsStore.setActiveExecutionId",
                    "callee_name": "setActiveExecutionId",
                    "args": ["response.executionId"],
                    "function_name": "runWorkflowApi",
                    "line": 10,
                },
                {
                    "callee": "makeRestApiRequest",
                    "callee_name": "makeRestApiRequest",
                    "args": ["rootStore.restApiContext", '"POST"',
                             '`/executions/${executionId}/stop`'],
                    "function_name": "stopCurrentExecution",
                    "line": 40,
                },
            ],
            "assignments": [
                {
                    "target": "response",
                    "source": "await workflowsStore.runWorkflow(runData)",
                    "operator": "=",
                    "function_name": "runWorkflowApi",
                    "line": 5,
                },
                {
                    "target": "activeExecutionId.value",
                    "source": "id2",
                    "operator": "=",
                    "function_name": "setActiveExecutionId",
                    "line": 20,
                },
            ],
            "functions": [
                {
                    "name": "setActiveExecutionId", "type": "FunctionDeclaration",
                    "params": ["id2"], "line": 19, "start": 0, "end": 100,
                },
                {
                    "name": "runWorkflow", "type": "FunctionDeclaration",
                    "params": ["startRunData"], "line": 30, "start": 200, "end": 300,
                },
            ],
            "returns": [{
                "source": 'return await makeRestApiRequest(root, "POST", '
                          '`/workflows/${startRunData.workflowData.id}/run`, '
                          'startRunData)',
                "function_name": "runWorkflow",
                "line": 31,
            }],
            "declarations": [{
                "name": "executionId",
                "init": "workflowsStore.activeExecutionId",
                "function_name": "stopCurrentExecution",
                "line": 39,
            }],
        },
    }]


def _validation(source="response.executionId", target="setActiveExecutionId.argument[0]",
                validation="static_supported"):
    return {
        "evidence": [{
            "evidence_id": "ev_1", "status": "valid", "asset_id": "asset_1",
            "asset_hash": "abc", "start_line": 10, "end_line": 10,
            "quote": "workflowsStore.setActiveExecutionId(response.executionId);",
        }],
        "accepted_edges": [{
            "from": {"expression_ref": source},
            "to": {"expression_ref": target},
            "kind": "argument_transfer",
            "validation": validation,
            "evidence_refs": ["ev_1"],
        }],
        "rejected_edges": [],
    }


def _requirement():
    return Requirement(
        id="req_0001",
        entity="Execution",
        field="id",
        consumer_endpoint="POST /rest/executions/{executionId}/stop",
        target_mode="bound_instance",
        context={"execution": {
            "var": "E1", "entity": "Execution", "id": None,
            "known": False, "role": "target",
        }},
    )


class AnalysisStateTests(unittest.TestCase):
    def test_second_solve_consumes_fact_producer_and_adds_workflow_requirement(self):
        base = {("Execution", "id"): [
            ProducerCandidate(
                id="sem_1", endpoint="STORE activeExecutionId", method="STORE",
                entity="Execution", field="id", kind="store_write",
                relation="historical_origin", context={},
                source="semantic_static", source_expr="response.executionId",
            ),
        ]}
        bindings = {"apis": [{
            "method": "POST", "path_template": "/rest/workflows/{id}/run",
        }]}
        state = AnalysisState(
            base_index=base, requirements=[_requirement()],
            docs=_minimal_docs(), bindings=bindings, run_dir=".",
            chain_resolver=resolve_execution_chain,
        )
        state.apply_validation_delta(_validation())
        chain = state.build_chain()
        self.assertEqual(chain["status"], "static_supported")
        self.assertEqual(chain["gaps"], [])
        _index, lookup = state.build_lookup()
        ids = [item.id for item in lookup("Execution", "id")]
        self.assertIn("chain_execution_run", ids)
        result = Backtracer(producer_lookup=lookup).run([_requirement()])
        self.assertIn("Workflow", [item["entity"] for item in result["requirements"]])
        self.assertEqual(result["summary"]["supported_edges"], 0)
        self.assertGreaterEqual(result["summary"]["unknowns"], 1)

    def test_clear_is_not_a_value_source(self):
        state = AnalysisState(
            base_index={}, requirements=[_requirement()],
            docs=[], bindings={}, run_dir=".",
        )
        state.apply_validation_delta(_validation(source="void 0"))
        self.assertEqual(len(state.clear_relations), 1)
        self.assertEqual(len(state.value_source_relations), 0)
        self.assertEqual(
            state.symbol_sources["void 0@asset_1:10"]["status"],
            "static_supported",
        )

    def test_same_expression_in_different_scopes_is_not_merged(self):
        state = AnalysisState(
            base_index={}, requirements=[_requirement()],
            docs=[], bindings={}, run_dir=".",
        )
        first = _validation()
        first["evidence"][0]["start_line"] = 10
        second = _validation()
        second["evidence"][0]["start_line"] = 100
        second["evidence"][0]["end_line"] = 100
        state.apply_validation_delta(first)
        state.apply_validation_delta(second)
        self.assertEqual(len(state.validated_relations), 2)
        self.assertEqual(len(state.symbol_sources), 2)
        self.assertIn("response.executionId@asset_1:10", state.symbol_sources)
        self.assertIn("response.executionId@asset_1:100", state.symbol_sources)

    def test_agent_inferred_does_not_become_validated(self):
        state = AnalysisState(
            base_index={}, requirements=[_requirement()],
            docs=_minimal_docs(), bindings={
                "apis": [{"method": "POST", "path_template": "/rest/workflows/{id}/run"}],
            }, run_dir=".",
        )
        state.apply_validation_delta(_validation(validation="agent_inferred"))
        self.assertEqual(len(state.validated_relations), 0)
        self.assertEqual(len(state.candidate_relations), 1)
        result = Backtracer(producer_lookup=lambda e, f: []).run([_requirement()])
        self.assertEqual(result["summary"]["supported_edges"], 0)


if __name__ == "__main__":
    unittest.main()
