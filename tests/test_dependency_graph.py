import tempfile
import unittest
from pathlib import Path

from engine.src.dependency_graph import (
    Backtracer, ProducerCandidate, Requirement, export_dependency_graph,
)


def req(**overrides):
    values = {
        "id": "req_0001",
        "entity": "Execution",
        "field": "id",
        "consumer_endpoint": "POST /rest/executions/{executionId}/stop",
        "consumer_callsites": ["cs_0208"],
        "target_mode": "bound_instance",
        "subject": "E1",
        "context": {
            "execution": {"var": "E1", "entity": "Execution", "id": "E123", "known": True},
            "workflow": {"var": "W1", "entity": "Workflow", "id": "W1", "known": True},
            "project": {"var": "P1", "entity": "Project", "id": "P1", "known": True},
            "user": {"var": "U1", "entity": "User", "id": "U1", "known": True},
        },
        "constraints": [
            {"kind": "status", "subject": "E1", "field": "status",
             "operator": "in", "values": ["running", "waiting"]},
        ],
        "evidence_refs": ["ev_1"],
    }
    values.update(overrides)
    return Requirement(**values)


def producer(**overrides):
    values = {
        "id": "prod_1",
        "endpoint": "GET /rest/executions",
        "method": "GET",
        "entity": "Execution",
        "field": "id",
        "kind": "existing_query",
        "context": {
            "execution": {"var": "E1", "entity": "Execution", "id": "E123", "known": True},
            "workflow": {"var": "W1", "entity": "Workflow", "id": "W1", "known": True},
            "project": {"var": "P1", "entity": "Project", "id": "P1", "known": True},
            "user": {"var": "U1", "entity": "User", "id": "U1", "known": True},
        },
        "constraints": [
            {"kind": "status", "subject": "E1", "field": "status",
             "operator": "in", "values": ["running", "waiting"]},
        ],
        "guarantees": [
            {"kind": "state", "subject": "E1", "field": "status",
             "values": ["running"]},
        ],
        "evidence_refs": ["rsp_1"],
    }
    values.update(overrides)
    return ProducerCandidate(**values)


class UnifyTests(unittest.TestCase):
    def test_matching_context_is_supported(self):
        engine = Backtracer(producer_lookup=lambda entity, field: [])
        result = engine.unify(req(), producer())
        self.assertEqual(result["status"], "supported")
        self.assertFalse(result["conflicts"])

    def test_cross_project_context_is_conflict(self):
        candidate = producer(context={
            **producer().context,
            "project": {"var": "P2", "entity": "Project", "id": "P2", "known": True},
        })
        result = Backtracer(producer_lookup=lambda e, f: []).unify(req(), candidate)
        self.assertEqual(result["status"], "conflict")
        self.assertEqual(result["conflicts"][0]["kind"], "context_identity")

    def test_bound_instance_rejects_new_execution(self):
        candidate = producer(
            id="prod_run",
            endpoint="POST /rest/workflows/{workflowId}/run",
            method="POST",
            kind="construct_new",
        )
        result = Backtracer(producer_lookup=lambda e, f: []).unify(req(), candidate)
        self.assertEqual(result["status"], "conflict")
        self.assertIn("bound_instance_cannot_be_substituted",
                      str(result["conflicts"]))

    def test_existential_allows_new_execution(self):
        candidate = producer(
            id="prod_run",
            endpoint="POST /rest/workflows/{workflowId}/run",
            method="POST",
            kind="construct_new",
        )
        result = Backtracer(producer_lookup=lambda e, f: []).unify(
            req(target_mode="existential"), candidate
        )
        self.assertNotEqual(result["status"], "conflict")

    def test_unknown_context_is_not_a_conflict(self):
        candidate = producer(context={
            "execution": {"var": "E1", "entity": "Execution", "known": False},
            "workflow": {"var": "W1", "entity": "Workflow", "known": False},
            "project": {"var": "P1", "entity": "Project", "known": False},
            "user": {"var": "U1", "entity": "User", "known": False},
        })
        result = Backtracer(producer_lookup=lambda e, f: []).unify(req(), candidate)
        self.assertEqual(result["status"], "candidate")
        self.assertFalse(result["conflicts"])
        self.assertTrue(result["unresolved"])

    def test_bound_target_with_concrete_candidate_stays_unconfirmed(self):
        candidate = producer(
            context={
                "execution": {"var": "E2", "entity": "Execution", "id": "E999", "known": True},
                "workflow": {"var": "W1", "entity": "Workflow", "id": "W1", "known": True},
                "project": {"var": "P1", "entity": "Project", "id": "P1", "known": True},
                "user": {"var": "U1", "entity": "User", "id": "U1", "known": True},
            },
        )
        target = req(context={
            "execution": {"var": "E1", "entity": "Execution", "known": False},
            "workflow": {"var": "W1", "entity": "Workflow", "id": "W1", "known": True},
            "project": {"var": "P1", "entity": "Project", "id": "P1", "known": True},
            "user": {"var": "U1", "entity": "User", "id": "U1", "known": True},
        })
        result = Backtracer(producer_lookup=lambda e, f: []).unify(target, candidate)
        self.assertEqual(result["status"], "candidate")
        self.assertTrue(any(
            item.get("kind") == "bound_instance_identity_unconfirmed"
            for item in result["unresolved"]
        ))

    def test_status_without_guarantee_is_not_supported(self):
        target = req()
        candidate = producer(guarantees=[])
        result = Backtracer(producer_lookup=lambda e, f: []).unify(target, candidate)
        self.assertEqual(result["status"], "candidate")
        self.assertTrue(any(
            item.get("kind") == "consumer_requirement_unproven"
            for item in result["unresolved"]
        ))

    def test_conflicting_status_is_conflict(self):
        target = req()
        candidate = producer(guarantees=[
            {"kind": "state", "subject": "E1", "field": "status", "values": ["success"]},
        ])
        result = Backtracer(producer_lookup=lambda e, f: []).unify(target, candidate)
        self.assertEqual(result["status"], "conflict")

    def test_historical_origin_is_not_a_setup_substitution(self):
        target = req()
        candidate = producer(kind="construct_new", relation="historical_origin")
        result = Backtracer(producer_lookup=lambda e, f: []).unify(target, candidate)
        self.assertNotEqual(result["status"], "conflict")


class ClosedTests(unittest.TestCase):
    def test_missing_source_is_not_closed(self):
        engine = Backtracer(producer_lookup=lambda e, f: [])
        payload = engine.run([req()])
        self.assertFalse(payload["coverage"]["closed"])
        self.assertTrue(any(item["kind"] == "missing_source" for item in payload["unknowns"]))

    def test_all_conflicts_is_not_closed(self):
        engine = Backtracer(producer_lookup=lambda e, f: [
            producer(kind="construct_new", relation="setup_alternative"),
        ])
        payload = engine.run([req()])
        self.assertFalse(payload["coverage"]["closed"])
        self.assertTrue(any(item["kind"] == "no_viable_candidate" for item in payload["unknowns"]))


class BacktracerTests(unittest.TestCase):
    def test_supported_chain_and_sub_requirements(self):
        target = req(target_mode="existential")
        run = producer(
            id="prod_run", endpoint="POST /rest/workflows/{workflowId}/run",
            method="POST", kind="construct_new",
            requires=[{
                "entity": "Workflow", "field": "id", "target_mode": "bound_instance",
                "subject": "W1",
            }],
        )
        workflow = producer(
            id="prod_workflow", endpoint="GET /rest/workflows", method="GET",
            kind="existing_query", entity="Workflow", field="id",
            context={"workflow": {"var": "W1", "entity": "Workflow", "id": "W1", "known": True}},
        )
        lookup = {
            ("Execution", "id"): [run],
            ("Workflow", "id"): [workflow],
        }
        engine = Backtracer(producer_lookup=lambda e, f: lookup.get((e, f), []))
        payload = engine.run([target])
        self.assertEqual(payload["summary"]["conflicts"], 0)
        # target bound_instance must reject run, but the Workflow requirement is
        # still explored because the engine continues on candidate/supported edges.
        self.assertGreaterEqual(payload["summary"]["requirements"], 2)
        self.assertTrue(any(edge["from"] == "req_0001" for edge in payload["edges"]))

    def test_unknown_continues_and_creates_investigation(self):
        target = req()
        candidate = producer(context={
            "execution": {"var": "E1", "entity": "Execution", "known": False},
            "workflow": {"var": "W1", "entity": "Workflow", "known": False},
            "project": {"var": "P1", "entity": "Project", "known": False},
            "user": {"var": "U1", "entity": "User", "known": False},
        }, requires=[{"entity": "Workflow", "field": "id", "subject": "W1"}])
        engine = Backtracer(
            producer_lookup=lambda e, f: [candidate] if (e, f) == ("Execution", "id") else [],
            relation_lookup=lambda key, entity: [{"kind": "relation_hint", "key": key}],
        )
        payload = engine.run([target])
        self.assertEqual(payload["summary"]["conflicts"], 0)
        self.assertGreaterEqual(payload["summary"]["unknowns"], 1)
        self.assertGreaterEqual(len(payload["investigations"]), 1)
        self.assertGreaterEqual(payload["summary"]["requirements"], 2)

    def test_cycle_and_budget_do_not_hang(self):
        target = req()
        loop = producer(
            id="prod_loop", endpoint="GET /rest/loop", method="GET",
            kind="existing_query", requires=[{
                "entity": "Execution", "field": "id", "subject": "E1",
            }],
        )
        engine = Backtracer(
            producer_lookup=lambda e, f: [loop] if (e, f) == ("Execution", "id") else [],
            max_tasks=20,
        )
        payload = engine.run([target])
        self.assertLessEqual(payload["summary"]["tasks"], 20)

    def test_export_creates_files(self):
        target = req()
        candidate = producer()
        engine = Backtracer(producer_lookup=lambda e, f: [candidate])
        payload = engine.run([target])
        with tempfile.TemporaryDirectory() as temp:
            info = export_dependency_graph(payload, Path(temp))
            self.assertTrue(Path(info["graph_path"]).exists())
            self.assertTrue(Path(info["md_path"]).exists())


if __name__ == "__main__":
    unittest.main()
