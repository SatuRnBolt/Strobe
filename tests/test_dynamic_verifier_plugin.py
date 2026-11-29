import ast
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from engine.plugins.dynamic_verifier.plugin import run_dynamic_verifier


class _FakeReasoningLLM:
    def __init__(self):
        self.calls = 0
        self.usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}

    def complete_with_reasoning(self, *, system: str, payload: dict, stage: str = "") -> dict:
        self.calls += 1
        self.usage["total_tokens"] += 100
        step = payload.get("step")
        err = payload.get("previous_attempt_error")
        if step == 1 and not err:
            # Intentionally omit `name` on first attempt to trigger 400 repair!
            parsed = {
                "reasoning": "先尝试用空对象创建项目，看服务端是否要求必填字段。",
                "method": "POST",
                "path": "/rest/projects",
                "query": {},
                "headers": {},
                "body": {},
                "extract_outputs": {"id": ["data.id", "id"]},
                "assumptions": ["暂未填 name"],
            }
            return {
                "stage": stage,
                "model": "fake-reasoner",
                "reasoning_content": "Step 1 initial reasoning_content: check /rest/projects",
                "think_blocks": ["initial thought"],
                "raw_content": json.dumps(parsed, ensure_ascii=False),
                "parsed": parsed,
                "usage": {"total_tokens": 100},
            }
        if step == 1 and err:
            parsed = {
                "reasoning": f"收到 {err.get('status')} 报错：{err.get('response_text')}，补充 name 字段重试。",
                "method": "POST",
                "path": "/rest/projects",
                "query": {},
                "headers": {},
                "body": {"name": "demo-project"},
                "extract_outputs": {"id": ["data.id", "id"]},
                "assumptions": ["补充最小合法 name"],
            }
            return {
                "stage": stage,
                "model": "fake-reasoner",
                "reasoning_content": "Step 1 repair reasoning_content: add missing name",
                "think_blocks": [],
                "raw_content": json.dumps(parsed, ensure_ascii=False),
                "parsed": parsed,
                "usage": {"total_tokens": 100},
            }
        rv = payload.get("runtime_variables") or {}
        pid = rv.get("step_1.id", "{{step_1.id}}")
        parsed = {
            "reasoning": f"使用 Step 1 返回的真实项目 ID {pid} 创建工作流。",
            "method": "POST",
            "path": "/rest/workflows",
            "query": {},
            "headers": {},
            "body": {"name": "wait-wf", "projectId": pid, "nodes": [{"type": "n8n-nodes-base.wait"}]},
            "extract_outputs": {"id": ["data.id", "id"]},
            "assumptions": [],
        }
        return {
            "stage": stage,
            "model": "fake-reasoner",
            "reasoning_content": "Step 2 reasoning_content: wire step_1.id",
            "think_blocks": [],
            "raw_content": json.dumps(parsed, ensure_ascii=False),
            "parsed": parsed,
            "usage": {"total_tokens": 100},
        }


class DynamicVerifierPluginTests(unittest.TestCase):
    def test_plugin_is_decoupled_from_core_src(self):
        plugin_dir = Path(__file__).resolve().parents[1] / "plugins" / "dynamic_verifier"
        for py in plugin_dir.glob("*.py"):
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertFalse(alias.name.startswith(("engine.src", "demo.src")))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertFalse(node.module.startswith(("engine.src", "demo.src")))

    def test_http_execution_with_400_repair_and_reasoning_trace(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                if self.path == "/rest/projects":
                    if not body.get("name"):
                        self.send_response(400)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({"message": "name is required"}).encode("utf-8"))
                        return
                    self.send_response(201)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"data": {"id": "proj_999"}}).encode("utf-8"))
                    return
                if self.path == "/rest/workflows":
                    if body.get("projectId") != "proj_999":
                        self.send_response(400)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"data": {"id": "wf_777"}}).encode("utf-8"))
                    return
                self.send_response(404)
                self.end_headers()

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                prereq = tmp / "prerequisites.json"
                prereq.write_text(json.dumps({
                    "construction_plans": [{
                        "target_endpoint": "POST /rest/workflows",
                        "ordered_steps": [
                            {
                                "step": 1,
                                "role": "prerequisite_setup",
                                "endpoint": "POST /rest/projects",
                                "target_entity": "Project",
                                "produces": [{"entity": "Project", "field": "id"}],
                                "parameter_bindings": [],
                                "external_inputs": [{"location": "body", "field_path": "body"}],
                                "readiness": {"parameter_construction": {"status": "unresolved"}},
                            },
                            {
                                "step": 2,
                                "role": "target",
                                "endpoint": "POST /rest/workflows",
                                "target_entity": "Workflow",
                                "produces": [{"entity": "Workflow", "field": "id"}],
                                "parameter_bindings": [{
                                    "target_param": "body.projectId",
                                    "from_step": 1,
                                    "from_field": "id",
                                    "evidence_level": "heuristic_candidate",
                                }],
                                "external_inputs": [],
                                "readiness": {"parameter_construction": {"status": "partial"}},
                            },
                        ],
                    }]
                }), encoding="utf-8")

                res = run_dynamic_verifier(
                    prerequisites_path=prereq,
                    output_dir=tmp / "out",
                    base_url=f"http://127.0.0.1:{port}",
                    client=_FakeReasoningLLM(),
                    execute_http=True,
                    max_repairs=2,
                )
                self.assertEqual(res["llm_calls"], 3)
                self.assertEqual(res["steps"][0]["dynamic_status"], "dynamic_verified")
                self.assertEqual(res["steps"][0]["attempts"], 2)
                self.assertEqual(res["steps"][0]["extracted_runtime_vars"], {"step_1.id": "proj_999"})
                self.assertEqual(res["steps"][1]["dynamic_status"], "dynamic_verified")
                self.assertEqual(res["steps"][1]["extracted_runtime_vars"], {"step_2.id": "wf_777"})

                traces = json.loads(Path(res["outputs"]["reasoning_trace_json"]).read_text(encoding="utf-8"))
                self.assertEqual(len(traces), 3)
                self.assertIn("reasoning_content", traces[0])
                self.assertTrue(Path(res["outputs"]["reasoning_trace_md"]).exists())
                self.assertTrue(Path(res["outputs"]["replay_script"]).exists())
        finally:
            server.shutdown()
            server.server_close()

    def test_prompt_has_no_domain_specific_hints(self):
        prompt_path = Path(__file__).resolve().parents[1] / "plugins" / "dynamic_verifier" / "prompt.md"
        text = prompt_path.read_text(encoding="utf-8").lower()
        for forbidden in ("wait", "workflow", "sampleworkflow", "executionid", "projectid", "n8n"):
            self.assertNotIn(forbidden, text, f"Found domain-specific hint {forbidden!r} in prompt.md")

    def test_unresolved_placeholder_blocked_before_send(self):
        requests_seen = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_POST(self):
                requests_seen.append(self.path)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"id":"ok_1"}')

        class _BadPlaceholderLLM:
            def __init__(self):
                self.usage = {"total_tokens": 0}

            def complete_with_reasoning(self, *, system: str, payload: dict, stage: str = ""):
                err = payload.get("previous_attempt_error")
                if not err:
                    # Emit non-existent placeholder {{step_99.id}}
                    parsed = {
                        "reasoning": "Use phantom step placeholder.",
                        "method": "POST",
                        "path": "/pipelines/{{step_99.id}}/run",
                        "query": {},
                        "headers": {},
                        "body": {},
                        "extract_outputs": {},
                        "assumptions": [],
                    }
                else:
                    parsed = {
                        "reasoning": "Fixed missing binding after pre-send block.",
                        "method": "POST",
                        "path": "/pipelines/pipe_1/run",
                        "query": {},
                        "headers": {},
                        "body": {},
                        "extract_outputs": {"id": ["id"]},
                        "assumptions": [],
                    }
                return {
                    "stage": stage, "model": "fake", "reasoning_content": "",
                    "think_blocks": [], "raw_content": json.dumps(parsed),
                    "parsed": parsed, "usage": {"total_tokens": 10},
                }

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                prereq = tmp / "prereq.json"
                prereq.write_text(json.dumps({
                    "construction_plans": [{
                        "target_endpoint": "POST /pipelines/{id}/run",
                        "mode": "existential_setup",
                        "ordered_steps": [{
                            "step": 1, "role": "target", "endpoint": "POST /pipelines/{id}/run",
                            "produces": [{"field": "id"}], "parameter_bindings": [],
                        }],
                    }]
                }), encoding="utf-8")
                res = run_dynamic_verifier(
                    prerequisites_path=prereq, output_dir=tmp / "out",
                    base_url=f"http://127.0.0.1:{port}", client=_BadPlaceholderLLM(),
                )
                # Server must NEVER receive {{step_99.id}}!
                self.assertEqual(requests_seen, ["/pipelines/pipe_1/run"])
                self.assertTrue(res["steps"][0]["execution_history"][0]["blocked_before_send"])
                self.assertEqual(res["steps"][0]["dynamic_status"], "dynamic_verified")
        finally:
            server.shutdown()
            server.server_close()

    def test_cross_step_rebuild_and_generated_replay_script(self):
        """Generic Pipeline -> RunJob -> CancelJob scenario testing:
        1. Step 1 builds `fast` Pipeline -> Step 2 creates `job_1` (completed) -> Step 3 CancelJob gets 500
           (`Only active jobs can be canceled; job_1 is completed`).
        2. LLM proposes `rebuild_upstream` on Step 1 -> executor invalidates `step_1.*` and `step_2.*`,
           rebuilds Step 1 (`slow`), re-runs Step 2 (`job_2` active), Step 3 CancelJob succeeds (200 OK).
        3. Generated `replay_test.py` executes cleanly in a subprocess against the same server using
           JSON loading (with `false`/`null` values!) and fresh extracted IDs (not stale `job_1`/`job_2`).
        """
        state = {"pipelines": {}, "jobs": {}, "seq_p": 0, "seq_j": 0, "calls": []}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                state["calls"].append((self.path, body))
                if self.path == "/pipelines":
                    state["seq_p"] += 1
                    pid = f"pipe_{state['seq_p']}"
                    state["pipelines"][pid] = {"mode": body.get("mode", "fast")}
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"data": {"id": pid, "active": False, "meta": None}}).encode("utf-8"))
                    return
                if self.path.startswith("/pipelines/") and self.path.endswith("/jobs"):
                    pid = self.path.split("/")[2]
                    state["seq_j"] += 1
                    jid = f"job_{state['seq_j']}"
                    pmode = (state["pipelines"].get(pid) or {}).get("mode", "fast")
                    status = "active" if pmode == "slow" else "completed"
                    state["jobs"][jid] = status
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"data": {"jobId": jid, "status": status}}).encode("utf-8"))
                    return
                if self.path.startswith("/jobs/") and self.path.endswith("/cancel"):
                    jid = self.path.split("/")[2]
                    jstatus = state["jobs"].get(jid)
                    if jstatus != "active":
                        self.send_response(500)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({
                            "message": f"Only active jobs can be canceled and {jid} is currently {jstatus}"
                        }).encode("utf-8"))
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"data": {"jobId": jid, "status": "canceled"}}).encode("utf-8"))
                    return
                self.send_response(404)
                self.end_headers()

        class _CrossStepLLM:
            def __init__(self):
                self.usage = {"total_tokens": 0}

            def complete_with_reasoning(self, *, system: str, payload: dict, stage: str = ""):
                step = payload["step"]
                rv = payload.get("runtime_variables") or {}
                ds_fb = (payload.get("downstream_requirements") or {}).get("upstream_rebuild_feedback") or []
                err = payload.get("previous_attempt_error")

                if step == 1:
                    mode = "slow" if ds_fb else "fast"
                    parsed = {
                        "reasoning": f"Construct pipeline mode={mode}",
                        "repair_proposal": {"action": "repair_current_request"},
                        "method": "POST", "path": "/pipelines",
                        "query": {}, "headers": {},
                        "body": {"mode": mode, "paused": False, "tag": None},
                        "extract_outputs": {"id": ["data.id"]},
                        "assumptions": [],
                    }
                elif step == 2:
                    pid = rv["step_1.id"]
                    parsed = {
                        "reasoning": f"Trigger job on pipeline {pid}",
                        "repair_proposal": {"action": "repair_current_request"},
                        "method": "POST", "path": f"/pipelines/{pid}/jobs",
                        "query": {}, "headers": {},
                        "body": {"pipelineId": pid},
                        "extract_outputs": {"jobId": ["data.jobId"]},
                        "assumptions": [],
                    }
                else:
                    jid = rv["step_2.jobId"]
                    if err and err.get("failure_class") == "object_state_unsatisfied":
                        parsed = {
                            "reasoning": "Upstream job completed immediately; rebuild Step 1 as slow.",
                            "repair_proposal": {
                                "action": "rebuild_upstream",
                                "failure_class": "object_state_unsatisfied",
                                "upstream_step": 1,
                                "requirement_feedback": "Need slow mode pipeline so job remains active",
                                "proposed_changes": [{"field": "mode", "to": "slow"}],
                            },
                            "method": "POST", "path": f"/jobs/{jid}/cancel",
                            "query": {}, "headers": {}, "body": {}, "extract_outputs": {},
                        }
                    else:
                        parsed = {
                            "reasoning": f"Cancel job {jid}",
                            "repair_proposal": {"action": "repair_current_request"},
                            "method": "POST", "path": f"/jobs/{jid}/cancel",
                            "query": {}, "headers": {}, "body": {},
                            "extract_outputs": {"status": ["data.status"]},
                            "assumptions": [],
                        }
                return {
                    "stage": stage, "model": "fake", "reasoning_content": "",
                    "think_blocks": [], "raw_content": json.dumps(parsed),
                    "parsed": parsed, "usage": {"total_tokens": 20},
                }

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                prereq = tmp / "prereq.json"
                prereq.write_text(json.dumps({
                    "construction_plans": [{
                        "target_endpoint": "POST /jobs/{jobId}/cancel",
                        "mode": "existential_setup",
                        "ordered_steps": [
                            {
                                "step": 1, "role": "prerequisite_setup",
                                "endpoint": "POST /pipelines", "target_entity": "Pipeline",
                                "produces": [{"entity": "Pipeline", "field": "id"}],
                                "parameter_bindings": [],
                            },
                            {
                                "step": 2, "role": "prerequisite_setup",
                                "endpoint": "POST /pipelines/{id}/jobs", "target_entity": "Job",
                                "produces": [{"entity": "Job", "field": "jobId"}],
                                "parameter_bindings": [{
                                    "target_param": "path.id", "from_step": 1, "from_field": "id",
                                }],
                            },
                            {
                                "step": 3, "role": "target",
                                "endpoint": "POST /jobs/{jobId}/cancel", "target_entity": "Job",
                                "produces": [],
                                "parameter_bindings": [{
                                    "target_param": "path.jobId", "from_step": 2, "from_field": "jobId",
                                }],
                                "branch_formulas": [{"expr": "job.status === 'active'", "call_path": "ui"}],
                            },
                        ],
                    }]
                }), encoding="utf-8")
                res = run_dynamic_verifier(
                    prerequisites_path=prereq, output_dir=tmp / "out",
                    base_url=f"http://127.0.0.1:{port}", client=_CrossStepLLM(),
                    max_cross_step_rebuilds=2,
                )
                self.assertEqual(res["plan_version"], 2)
                self.assertEqual(res["cross_step_rebuilds"], 1)
                self.assertEqual(res["summary"]["target_condition_satisfied"], "verified_accepted_2xx")
                # Confirm old job_1 binding was invalidated and replaced with job_2!
                job_binding = next(b for b in res["runtime_bindings"] if b["key"] == "step_2.jobId")
                self.assertEqual(job_binding["value"], "job_2")
                self.assertEqual(job_binding["plan_version"], 2)

                # Replay script MUST execute offline against live mock server with fresh IDs (pipe_3, job_3)!
                replay_script = Path(res["outputs"]["replay_script"])
                proc = subprocess.run(
                    [sys.executable, str(replay_script)],
                    env={**os.environ, "TARGET_BASE_URL": f"http://127.0.0.1:{port}"},
                    capture_output=True, text=True, check=True,
                )
                self.assertIn("job_3", proc.stdout)
                self.assertIn("-> 200 OK", proc.stdout)
        finally:
            server.shutdown()
            server.server_close()

    def test_bound_instance_mode_rejects_upstream_substitution_and_duplicate_403_stops(self):
        calls = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_POST(self):
                calls.append(self.path)
                self.send_response(403 if "plans" in self.path else 500)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                if "plans" in self.path:
                    self.wfile.write(b'{"message":"Plan lacks license for this feature"}')
                else:
                    self.wfile.write(b'{"message":"Only running objects can be stopped"}')

        class _StaticLLM:
            def __init__(self):
                self.usage = {"total_tokens": 0}

            def complete_with_reasoning(self, *, system: str, payload: dict, stage: str = ""):
                step = payload["step"]
                err = payload.get("previous_attempt_error")
                if step == 1:
                    parsed = {
                        "reasoning": "try create plan",
                        "repair_proposal": {"action": "repair_current_request"},
                        "method": "POST", "path": "/plans",
                        "query": {}, "headers": {}, "body": {"name": "same"},
                        "extract_outputs": {"id": ["id"]},
                    }
                else:
                    if err:
                        parsed = {
                            "reasoning": "propose rebuild_upstream even in bound_instance mode",
                            "repair_proposal": {
                                "action": "rebuild_upstream",
                                "upstream_step": 1,
                                "requirement_feedback": "substitute object",
                                "proposed_changes": [],
                            },
                            "method": "POST", "path": "/fixed/stop",
                            "query": {}, "headers": {}, "body": {}, "extract_outputs": {},
                        }
                    else:
                        parsed = {
                            "reasoning": "call stop",
                            "repair_proposal": {"action": "repair_current_request"},
                            "method": "POST", "path": "/fixed/stop",
                            "query": {}, "headers": {}, "body": {}, "extract_outputs": {},
                        }
                return {
                    "stage": stage, "model": "fake", "reasoning_content": "",
                    "think_blocks": [], "raw_content": json.dumps(parsed),
                    "parsed": parsed, "usage": {"total_tokens": 10},
                }

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                prereq = tmp / "prereq.json"
                prereq.write_text(json.dumps({
                    "construction_plans": [{
                        "target_endpoint": "POST /fixed/stop",
                        "mode": "bound_instance",
                        "ordered_steps": [
                            {"step": 1, "role": "prerequisite_setup", "endpoint": "POST /plans", "parameter_bindings": []},
                            {"step": 2, "role": "target", "endpoint": "POST /fixed/stop", "parameter_bindings": []},
                        ],
                    }]
                }), encoding="utf-8")
                res = run_dynamic_verifier(
                    prerequisites_path=prereq, output_dir=tmp / "out",
                    base_url=f"http://127.0.0.1:{port}", client=_StaticLLM(), max_repairs=3,
                )
                # Step 1 should stop early after duplicate 403 without burning all 4 attempts!
                self.assertEqual(res["steps"][0]["attempts"], 2)
                self.assertEqual(res["steps"][0]["early_stop_reason"], "duplicate_structural_failure")
                # Step 2's rebuild_upstream proposal must be REJECTED under bound_instance mode!
                self.assertTrue(
                    any(
                        c["status"] == "rejected"
                        and c["reason"] == "bound_instance_mode_forbids_object_substitution"
                        for c in res["plan_changes"]
                    ),
                    f"expected rejected bound_instance proposal in {res['plan_changes']}",
                )
                self.assertEqual(res["cross_step_rebuilds"], 0)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
