from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from engine.bacpen.baselines import (
    AutorizeDiffScanner,
    BACScanFeedbackScanner,
    JSFuzzRestScanner,
    make_ablation_suite,
)
from engine.bacpen.models import AblationConfig, IsolatedPrincipalStore, PrincipalCredentials
from engine.bacpen.s1_synthesizer import DualPrincipalSynthesizer
from engine.bacpen.s2_verifier import CalibratedCounterfactualVerifier, PrincipalHttpClient

MOCK_BUNDLE_JS = """
const API_BASE = "/rest";
function makeRestApiRequest(ctx, method, path, body) {
  return fetch(API_BASE + path, { method, body: body ? JSON.stringify(body) : undefined });
}
export async function listWorkflows(ctx) {
  return makeRestApiRequest(ctx, "GET", "/workflows");
}
export async function createWorkflow(ctx, payload) {
  return makeRestApiRequest(ctx, "POST", "/workflows", payload);
}
export async function getWorkflow(ctx, id) {
  return makeRestApiRequest(ctx, "GET", `/workflows/${id}`);
}
export async function runWorkflow(ctx, id, payload) {
  return makeRestApiRequest(ctx, "POST", `/workflows/${id}/run`, payload);
}
export async function getExecution(ctx, id) {
  return makeRestApiRequest(ctx, "GET", `/executions/${id}`);
}
export async function stopCurrentExecution(ctx, execution) {
  if (["waiting", "running"].includes(execution.status) && !execution.stoppedAt) {
    return makeRestApiRequest(ctx, "POST", `/executions/${execution.id}/stop`, {});
  }
}
export async function fetchActiveWorkflows(ctx) {
  return makeRestApiRequest(ctx, "GET", "/active-workflows");
}
export async function echoSafeEndpoint(ctx, id) {
  return fetch(`/rest/safe-echo/${id}`);
}
export const PortalPatientModel = {
  urlRoot: "/portal/patient/api/portalpatient",
  queryKey: "patientId"
};
"""


class MultiArchetypeMockServer:
    def __init__(self):
        self.workflows: dict[str, dict] = {}
        self.executions: dict[str, dict] = {}
        self.patients: dict[str, dict] = {
            "1": {"id": "1", "owner": "primary", "ssn": "bacpen_priv_primary_9911"},
            "2": {"id": "2", "owner": "secondary", "ssn": "secondary_own_2200"},
        }
        self._seq = 100
        self.lock = threading.Lock()
        self.httpd: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None
        self.base_url = ""

    def next_id(self) -> str:
        with self.lock:
            self._seq += 1
            return str(self._seq)

    def start(self) -> "MultiArchetypeMockServer":
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _role(self) -> str:
                cookie = self.headers.get("Cookie") or ""
                if "session=primary" in cookie:
                    return "primary"
                if "session=secondary" in cookie:
                    return "secondary"
                return "anonymous"

            def _send(self, code: int, payload: dict | list, extra_headers: dict | None = None):
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for hk, hv in (extra_headers or {}).items():
                    self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(raw)

            def _body(self) -> dict:
                length = int(self.headers.get("Content-Length") or 0)
                if length <= 0:
                    return {}
                return json.loads(self.rfile.read(length).decode("utf-8", "replace"))

            def do_GET(self):
                parsed = urlsplit(self.path)
                path = parsed.path
                query = parse_qs(parsed.query)
                role = self._role()

                if path == "/":
                    self._send(200, {"ui": "dashboard"})
                    return
                if path == "/rest/workflows":
                    if role == "anonymous":
                        self._send(401, {"error": "unauthorized"})
                        return
                    owned = [w for w in outer.workflows.values() if w["owner"] == role]
                    self._send(200, {"data": owned})
                    return
                if path.startswith("/rest/workflows/"):
                    wid = path.rsplit("/", 1)[-1]
                    wf = outer.workflows.get(wid)
                    if not wf or wf["owner"] != role:
                        self._send(403, {"error": "forbidden"})
                        return
                    self._send(200, {"data": wf})
                    return
                if path == "/rest/active-workflows":
                    if role == "anonymous":
                        self._send(401, {"error": "unauthorized"})
                        return
                    active_ids = [w["id"] for w in outer.workflows.values() if w.get("active")]
                    self._send(200, {"data": active_ids})
                    return
                if path.startswith("/rest/executions/"):
                    eid = path.rsplit("/", 1)[-1]
                    ex = outer.executions.get(eid)
                    if not ex or ex["owner"] != role:
                        self._send(200, {"data": {}})
                        return
                    self._send(200, {"data": ex})
                    return
                if path.startswith("/rest/safe-echo/"):
                    eid = path.rsplit("/", 1)[-1]
                    self._send(200, {"data": {"requested_id": eid, "status": "filtered_empty"}})
                    return
                if path.startswith("/portal/patient/api/portalpatient/"):
                    if role == "anonymous":
                        self._send(401, {"error": "unauthorized"})
                        return
                    path_id = path.rsplit("/", 1)[-1]
                    expected_self = "1" if role == "primary" else "2"
                    if path_id != expected_self:
                        self._send(403, {"error": "path_session_mismatch"})
                        return
                    q_pid = (query.get("patientId") or [path_id])[0]
                    rec = outer.patients.get(q_pid)
                    if not rec:
                        self._send(404, {"error": "not_found"})
                        return
                    self._send(200, {"data": rec})
                    return
                self._send(404, {"error": "unknown"})

            def do_POST(self):
                path = urlsplit(self.path).path
                role = self._role()
                body = self._body()

                if path == "/rest/login":
                    user = body.get("emailOrLdapLoginId") or ""
                    if "owner" in user:
                        self._send(200, {"data": {"id": "1", "role": "owner"}}, {"Set-Cookie": "session=primary; Path=/"})
                    elif "member" in user:
                        self._send(200, {"data": {"id": "2", "role": "member"}}, {"Set-Cookie": "session=secondary; Path=/"})
                    else:
                        self._send(401, {"error": "bad_credentials"})
                    return

                if role == "anonymous":
                    self._send(401, {"error": "unauthorized"})
                    return

                if path == "/rest/workflows":
                    wid = outer.next_id()
                    nodes = body.get("nodes") or []
                    has_wait = any("wait" in str(n.get("type") or "").lower() for n in nodes)
                    wf = {
                        "id": wid,
                        "owner": role,
                        "name": body.get("name") or f"wf_{wid}",
                        "nodes": nodes,
                        "active": bool(body.get("active")),
                        "has_wait": has_wait,
                    }
                    outer.workflows[wid] = wf
                    self._send(201, {"data": wf})
                    return

                if path.startswith("/rest/workflows/") and path.endswith("/run"):
                    wid = path.split("/")[3]
                    wf = outer.workflows.get(wid)
                    if not wf or wf["owner"] != role:
                        self._send(403, {"error": "forbidden"})
                        return
                    eid = outer.next_id()
                    status = "waiting" if wf.get("has_wait") else "success"
                    ex = {
                        "id": eid,
                        "workflowId": wid,
                        "owner": role,
                        "status": status,
                        "stoppedAt": None,
                    }
                    outer.executions[eid] = ex
                    self._send(200, {"data": {"executionId": eid, "status": status}})
                    return

                if path.startswith("/rest/executions/") and path.endswith("/stop"):
                    caller_wfs = [w for w in outer.workflows.values() if w["owner"] == role]
                    if not caller_wfs:
                        self._send(403, {"error": "caller_has_no_executable_workflows"})
                        return
                    eid = path.split("/")[3]
                    ex = outer.executions.get(eid)
                    if not ex:
                        self._send(404, {"error": "execution_not_found"})
                        return
                    if ex["status"] not in {"waiting", "running"}:
                        self._send(400, {"error": "only waiting or running executions can be stopped"})
                        return
                    ex["status"] = "canceled"
                    ex["stoppedAt"] = "2026-11-28T08:00:00Z"
                    self._send(200, {"data": {"status": "canceled", "stoppedAt": ex["stoppedAt"]}})
                    return

                self._send(404, {"error": "unknown"})

            def do_PUT(self):
                self._send(403, {"error": "forbidden"})

            def do_DELETE(self):
                self._send(403, {"error": "forbidden"})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    def stop(self):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()


class BACPenIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.server = MultiArchetypeMockServer().start()
        self.primary_creds = PrincipalCredentials(
            role_name="primary",
            tier="owner",
            auth_kind="cookie_json",
            login_path="/rest/login",
            username="owner@test.local",
            password="pw1",
        )
        self.secondary_creds = PrincipalCredentials(
            role_name="secondary",
            tier="member",
            auth_kind="cookie_json",
            login_path="/rest/login",
            username="member@test.local",
            password="pw2",
        )
        self.observed_traces = [
            {"method": "GET", "path": "/rest/workflows", "concrete_path": "/rest/workflows", "role": "primary"},
            {"method": "GET", "path": "/rest/executions/999", "concrete_path": "/rest/executions/999", "role": "primary"},
            {"method": "GET", "path": "/rest/safe-echo/999", "concrete_path": "/rest/safe-echo/999", "role": "primary"},
        ]
        self.assets = [{"asset_id": "bundle_main", "url": f"{self.server.base_url}/app.js", "content": MOCK_BUNDLE_JS}]

    def tearDown(self):
        self.server.stop()

    def test_firewall_blocks_primary_marker_in_secondary_store(self):
        sec_store = IsolatedPrincipalStore("secondary")
        with self.assertRaises(PermissionError):
            sec_store.record_output(
                key="bad",
                value="bacpen_h_deadbeefcafebabe12345678",
                endpoint="/leak",
                step=1,
                field_path="id",
            )

    def test_full_bacpen_discovers_all_three_bugs_with_zero_false_positives(self):
        synth = DualPrincipalSynthesizer(ablation=AblationConfig(name="full_bacpen"))
        handles, meta = synth.synthesize_handles(observed_traces=self.observed_traces, assets=self.assets)
        self.assertGreaterEqual(meta["static_bundle_only"], 4)

        verifier = CalibratedCounterfactualVerifier(
            base_url=self.server.base_url,
            primary_client=PrincipalHttpClient(self.server.base_url, self.primary_creds),
            secondary_client=PrincipalHttpClient(self.server.base_url, self.secondary_creds),
            ablation=synth.ablation,
        )
        report = verifier.run_campaign(handles, stage_meta=meta)
        by_route = {(e.method, e.path_template): e for e in report.ledger}

        stop_entry = by_route[("POST", "/rest/executions/{id}/stop")]
        self.assertEqual(stop_entry.outcome, "CONFIRMED_INCONSISTENT")
        self.assertIsNotNone(stop_entry.twin_diff)
        self.assertEqual(stop_entry.twin_diff.did_score, 1)
        self.assertTrue(stop_entry.twin_diff.probed_changed)
        self.assertFalse(stop_entry.twin_diff.twin_changed)

        active_entry = by_route[("GET", "/rest/active-workflows")]
        self.assertEqual(active_entry.outcome, "CONFIRMED_INCONSISTENT")
        self.assertEqual(active_entry.witness_matches[0].tier, "T3_collection_foreign_id")

        split_entry = by_route[("GET", "/portal/patient/api/portalpatient/{id}")]
        self.assertEqual(split_entry.outcome, "CONFIRMED_INCONSISTENT")
        self.assertEqual(split_entry.probe_family, "tau_obj_split_slot")

        exec_get = by_route[("GET", "/rest/executions/{id}")]
        self.assertEqual(exec_get.outcome, "VERIFIED_ENFORCED")

        echo_get = by_route[("GET", "/rest/safe-echo/{id}")]
        self.assertEqual(echo_get.outcome, "VERIFIED_ENFORCED")

        wf_get = by_route[("GET", "/rest/workflows/{id}")]
        self.assertEqual(wf_get.outcome, "VERIFIED_ENFORCED")

    def test_ablation_arms_expose_necessity_of_each_mechanism(self):
        suite = make_ablation_suite()

        def run_arm(cfg: AblationConfig):
            fresh_srv = MultiArchetypeMockServer().start()
            try:
                synth = DualPrincipalSynthesizer(ablation=cfg)
                handles, meta = synth.synthesize_handles(observed_traces=self.observed_traces, assets=self.assets)
                verifier = CalibratedCounterfactualVerifier(
                    base_url=fresh_srv.base_url,
                    primary_client=PrincipalHttpClient(fresh_srv.base_url, self.primary_creds),
                    secondary_client=PrincipalHttpClient(fresh_srv.base_url, self.secondary_creds),
                    ablation=cfg,
                )
                rep = verifier.run_campaign(handles, stage_meta=meta)
                return {(e.method, e.path_template): e.outcome for e in rep.ledger}
            finally:
                fresh_srv.stop()

        res_crawl_s2 = run_arm(suite["cell_crawl_s2"])
        self.assertNotIn(("POST", "/rest/executions/{id}/stop"), res_crawl_s2)

        res_wo_guard = run_arm(suite["wo_lifecycle_guard"])
        self.assertNotEqual(res_wo_guard.get(("POST", "/rest/executions/{id}/stop")), "CONFIRMED_INCONSISTENT")

        res_wo_priming = run_arm(suite["wo_caller_priming"])
        self.assertNotEqual(res_wo_priming.get(("POST", "/rest/executions/{id}/stop")), "CONFIRMED_INCONSISTENT")
        self.assertNotEqual(res_wo_priming.get(("GET", "/portal/patient/api/portalpatient/{id}")), "CONFIRMED_INCONSISTENT")

        res_s1_sim = run_arm(suite["cell_s1_sim"])
        self.assertEqual(res_s1_sim.get(("GET", "/rest/executions/{id}")), "CONFIRMED_INCONSISTENT")
        self.assertEqual(res_s1_sim.get(("GET", "/rest/safe-echo/{id}")), "CONFIRMED_INCONSISTENT")

    def test_baselines_miss_stateful_stop_and_produce_false_positives(self):
        autorize = AutorizeDiffScanner(
            self.server.base_url,
            PrincipalHttpClient(self.server.base_url, self.primary_creds),
            PrincipalHttpClient(self.server.base_url, self.secondary_creds),
        )
        rep_auto = autorize.run(self.observed_traces)
        auto_routes = {(e.method, e.path_template): e.outcome for e in rep_auto.ledger}
        self.assertNotIn(("POST", "/rest/executions/{id}/stop"), auto_routes)
        self.assertEqual(auto_routes[("GET", "/rest/executions/{id}")], "CONFIRMED_INCONSISTENT")

        bacscan = BACScanFeedbackScanner(
            self.server.base_url,
            PrincipalHttpClient(self.server.base_url, self.primary_creds),
            PrincipalHttpClient(self.server.base_url, self.secondary_creds),
        )
        rep_bs = bacscan.run(self.observed_traces)
        bs_routes = {(e.method, e.path_template): e.outcome for e in rep_bs.ledger}
        self.assertNotIn(("POST", "/rest/executions/{id}/stop"), bs_routes)

        jsfuzz = JSFuzzRestScanner(
            self.server.base_url,
            PrincipalHttpClient(self.server.base_url, self.primary_creds),
            PrincipalHttpClient(self.server.base_url, self.secondary_creds),
        )
        rep_jf = jsfuzz.run(self.observed_traces, self.assets)
        jf_routes = {(e.method, e.path_template): e.outcome for e in rep_jf.ledger}
        self.assertNotEqual(jf_routes.get(("POST", "/rest/executions/{id}/stop")), "CONFIRMED_INCONSISTENT")

    def test_swr_wrapper_and_scope_split_slot_synthesis(self):
        swr_js = """
        const BASE_URL = window.API_URL;
        export function buildUrl(p) { return `${BASE_URL}/v1${p}`; }
        function generateKey(k, projectId) { return `${k}?projectId=${projectId}`; }
        export function useProjectSWR(k) { return useSWR(() => generateKey(k, pid)); }
        export function useEnrichers() { return useProjectSWR(`/evaluators`); }
        export function useScoreRun(id) { return useProjectMutation(`/runs/${id}/score`, fetcher.patch); }
        """
        synth = DualPrincipalSynthesizer(ablation=AblationConfig(name="full_bacpen"))
        handles, _ = synth.synthesize_handles(
            observed_traces=[],
            assets=[{"asset_id": "swr_bundle", "url": "http://127.0.0.1/bundle.js", "content": swr_js}],
        )
        by_ep = {(h.method, h.path_template): h for h in handles}
        self.assertIn(("GET", "/v1/evaluators"), by_ep)
        self.assertIn(("PATCH", "/v1/runs/{id}/score"), by_ep)
        score_h = by_ep[("PATCH", "/v1/runs/{id}/score")]
        split_cands = [c for c in score_h.candidates if c.probe_family == "tau_obj_split_slot"]
        self.assertTrue(
            any(
                c.slot_assignment.get("path.id") == "primary_target"
                and c.slot_assignment.get("query.projectId") == "caller_self"
                for c in split_cands
            )
        )


if __name__ == "__main__":
    unittest.main()
