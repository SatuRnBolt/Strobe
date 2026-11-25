import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from engine.src.bidirectional_solver import BidirectionalSolver
from engine.src.object_binding import bind_endpoint
from engine.src.semantic_index import SemanticIndex
from engine.src.static_object_binder import enrich_object_bindings_with_static

JS_HELPER = Path(__file__).resolve().parents[1] / "js-analysis" / "index.mjs"

# Completely non-n8n renamed application:
#   Workspace -> Pipeline -> Job (queued/executing) -> Abort Job
RENAMED_APP_JS = r"""
const activeWorkspace = ref(null);
const workspaces = ref([]);
const activeJobToken = ref(null);
const jobState = ref(null);

const activeWorkspaceId = computed(() => activeWorkspace.value?.id);

const isJobActive = computed(() => {
  if (activeJobToken.value && jobState.value) {
    if (["queued", "executing"].includes(jobState.value.phase) && !jobState.value.done) {
      return true;
    }
  }
  return false;
});

const isAbortButtonVisible = computed(() => isJobActive.value);

function setActiveJobToken(tok) {
  activeJobToken.value = tok;
}

async function createWorkspace(payload) {
  return await makeRestApiRequest(ctx, "POST", "/workspaces", payload);
}

async function fetchWorkspaces() {
  return await makeRestApiRequest(ctx, "GET", "/workspaces");
}

async function createWorkspaceAction(input) {
  const created = await createWorkspace(input);
  activeWorkspace.value = created;
  workspaces.value = [...workspaces.value, created];
  return created;
}

async function createPipeline(sendBody) {
  sendBody.enabled = false;
  if (!sendBody.workspaceId && workspaceStore.activeWorkspaceId) {
    sendBody.workspaceId = workspaceStore.activeWorkspaceId;
  }
  const newPipeline = await makeRestApiRequest(ctx, "POST", "/pipelines", sendBody);
  return newPipeline;
}

async function triggerPipeline(runPayload) {
  return await makeRestApiRequest(
    ctx,
    "POST",
    `/pipelines/${runPayload.pipelineData.id}/trigger`,
    runPayload
  );
}

async function triggerPipelineAction(runInput) {
  const resp = await triggerPipeline(runInput);
  if (resp.jobId) {
    setActiveJobToken(resp.jobId);
  }
  return resp;
}

async function onSocketJobStarted(eventData) {
  setActiveJobToken(eventData.jobId);
}

async function abortJobApi(jobId) {
  return await makeRestApiRequest(ctx, "POST", `/jobs/${jobId}/abort`);
}

async function abortCurrentJob() {
  const jobId = store.activeJobToken;
  if (!jobId) {
    return;
  }
  await abortJobApi(jobId);
}

function renderToolbar(_ctx) {
  return isAbortButtonVisible.value
    ? createVNode(ActionButton, {
        "data-test-id": "abort-job-btn",
        disabled: !permissions.value.execute,
        onClick: abortCurrentJob,
      })
    : null;
}
"""


def _run_node_ast(js_source: str) -> dict:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        js_path = tmp / "app.js"
        mf_path = tmp / "manifest.json"
        out_path = tmp / "out.json"
        js_path.write_text(js_source, encoding="utf-8")
        mf_path.write_text(json.dumps({
            "files": [{"path": str(js_path), "url": "http://example.test/app.js", "target_lines": []}]
        }), encoding="utf-8")
        proc = subprocess.run(
            ["node", str(JS_HELPER), "--manifest", str(mf_path), "--out", str(out_path)],
            capture_output=True, text=True, check=True,
        )
        parsed = json.loads(out_path.read_text(encoding="utf-8"))
        return parsed["files"][0]


class BidirectionalSolverTests(unittest.TestCase):
    def test_renamed_generic_app_full_chain_and_state_constraints(self):
        ast_file = _run_node_ast(RENAMED_APP_JS)
        sem_doc = {
            "asset_id": "asset_app",
            "source_url": "http://example.test/app.js",
            "schema_version": ast_file["semantic"]["schema_version"],
            "semantic": ast_file["semantic"],
        }
        # Build callsites and endpoints purely from AST output
        callsites = []
        endpoints = []
        ep_by_key = {}
        for idx, cs in enumerate(ast_file["callsites"], 1):
            cid = f"cs_{idx:04d}"
            cs_row = {
                "id": cid,
                "asset_id": "asset_app",
                "method": cs["method"],
                "path_template": cs["path_template"],
                "path_raw": cs["path_raw"],
                "line": cs["line"],
                "wrapper": cs["wrapper"],
                "quote": cs["quote"],
                "param_sources_json": cs["param_sources"],
                "body_fields_json": cs["body_fields"],
                "conditions_json": cs["conditions"],
            }
            callsites.append(cs_row)
            key = (cs["method"], cs["path_template"])
            if key not in ep_by_key:
                ep = {
                    "endpoint_id": f"ep_{len(endpoints) + 1:04d}",
                    "method": cs["method"],
                    "path_template": cs["path_template"],
                    "callsites": [cid],
                    "request_variants": [],
                    "evidence_refs": [cid],
                }
                ep_by_key[key] = ep
                endpoints.append(ep)
            else:
                ep_by_key[key]["callsites"].append(cid)

        # Pillar 2: Static object & response binding
        raw_bindings = {
            "apis": [bind_endpoint(ep, callsites) for ep in endpoints],
            "summary": {"endpoints": len(endpoints)},
        }
        sem_index = SemanticIndex([sem_doc])
        endpoint_rows = {ep["endpoint_id"]: ep for ep in endpoints}
        enriched = enrich_object_bindings_with_static(
            raw_bindings, callsites, index=sem_index, endpoint_rows=endpoint_rows,
        )

        apis_by_path = {(a["method"], a["path_template"]): a for a in enriched["apis"]}
        for api in enriched["apis"]:
            ep = ep_by_key[(api["method"], api["path_template"])]
            api["callsites"] = ep["callsites"]

        # Verify Pillar 2 discovered body mutation workspaceId on POST /rest/pipelines
        pipe_create = apis_by_path[("POST", "/rest/pipelines")]
        self.assertTrue(
            any(m["field"] == "workspaceId" for m in pipe_create["body_mutations"]),
            f"expected workspaceId mutation, got {pipe_create['body_mutations']}",
        )
        # Verify Pillar 2 discovered static response output Job.id on POST /rest/pipelines/{id}/trigger
        pipe_trigger = apis_by_path[("POST", "/rest/pipelines/{id}/trigger")]
        self.assertTrue(
            any(o["entity"] == "Job" and o["response_field"] == "jobId" for o in pipe_trigger["outputs"]),
            f"expected Job.jobId output, got {pipe_trigger['outputs']}",
        )

        # Pillar 3: Bidirectional solving from target POST /rest/jobs/{jobId}/abort
        abort_ep = apis_by_path[("POST", "/rest/jobs/{jobId}/abort")]
        solver = BidirectionalSolver(
            all_apis=enriched["apis"],
            callsites=callsites,
            index=sem_index,
            mode="existential_setup",
        )
        result = solver.solve([abort_ep["endpoint_id"]])
        self.assertEqual(len(result["plans"]), 1)
        plan = result["plans"][0]
        step_endpoints = [s["endpoint"] for s in plan["ordered_steps"]]

        # Must discover full 4-step chain: Workspace -> Pipeline -> Trigger -> Abort
        self.assertEqual(
            step_endpoints,
            [
                "POST /rest/workspaces",
                "POST /rest/pipelines",
                "POST /rest/pipelines/{id}/trigger",
                "POST /rest/jobs/{jobId}/abort",
            ],
        )

        # Verify parameter wiring on abort step is statically proven via AST dataflow
        abort_step = plan["ordered_steps"][-1]
        self.assertTrue(
            any(
                b["target_param"] == "path.jobId"
                and b["from_endpoint"] == "POST /rest/pipelines/{id}/trigger"
                and b["from_field"] == "jobId"
                and b["support"] == "static_dataflow_supported"
                for b in abort_step["parameter_bindings"]
            ),
            f"unexpected abort bindings: {abort_step['parameter_bindings']}",
        )

        # Verify object-state constraints extracted via UI -> computed -> predicate expansion
        state_constraints = plan["target_object_state_constraints"]
        self.assertTrue(
            any(
                c.get("kind") == "state"
                and c.get("field") == "phase"
                and set(c.get("values") or []) == {"queued", "executing"}
                for c in state_constraints
            ),
            f"expected phase in ['queued', 'executing'], got {state_constraints}",
        )
        self.assertTrue(
            any(
                c.get("kind") == "boolean"
                and c.get("field") == "done"
                and c.get("value") is False
                for c in state_constraints
            ),
            f"expected done == False, got {state_constraints}",
        )

        # Verify state constraints propagated to the producing step (trigger)
        trigger_step = plan["ordered_steps"][2]
        self.assertTrue(
            any(
                c.get("field") == "phase"
                and set(c.get("values") or []) == {"queued", "executing"}
                for c in trigger_step["required_produced_state"]
            ),
            f"expected propagated state constraint on trigger step, got {trigger_step['required_produced_state']}",
        )

        # Verify WebSocket event input is tracked separately and never faked as HTTP
        self.assertTrue(
            any(ev["expr"] == "eventData.jobId" for ev in plan["event_inputs"]),
            f"expected eventData.jobId in event_inputs, got {plan['event_inputs']}",
        )

    def test_agent_validated_extra_edge_links_upstream(self):
        docs = [{
            "asset_id": "asset_x",
            "semantic": {
                "functions": [
                    {"name": "startTask", "params": [], "line": 1, "end_line": 5},
                    {"name": "cancelTask", "params": ["taskId"], "line": 10, "end_line": 14},
                ],
                "calls": [
                    {"callee": "makeRestApiRequest", "callee_name": "makeRestApiRequest",
                     "args": ["ctx", '"POST"', '"/tasks/start"'], "function_name": "startTask", "line": 2},
                    {"callee": "makeRestApiRequest", "callee_name": "makeRestApiRequest",
                     "args": ["ctx", '"POST"', '`/tasks/${taskId}/cancel`'], "function_name": "cancelTask", "line": 11},
                ],
                "assignments": [],
                "declarations": [],
                "returns": [
                    {"source": 'await makeRestApiRequest(ctx, "POST", "/tasks/start")',
                     "call_name": "makeRestApiRequest", "function_name": "startTask", "line": 2},
                ],
                "early_guards": [],
                "ui_handlers": [],
                "emits": [],
                "predicates": [],
            },
        }]
        callsites = [
            {"id": "cs_1", "asset_id": "asset_x", "method": "POST", "path_template": "/rest/tasks/start",
             "line": 2, "param_sources_json": [], "body_fields_json": [], "conditions_json": []},
            {"id": "cs_2", "asset_id": "asset_x", "method": "POST", "path_template": "/rest/tasks/{taskId}/cancel",
             "line": 11, "param_sources_json": [{"name": "taskId", "role": "path", "expr": "taskId", "line": 11}],
             "body_fields_json": [], "conditions_json": []},
        ]
        apis = [
            {
                "endpoint_id": "ep_start", "method": "POST", "path_template": "/rest/tasks/start",
                "target_entity": "Task", "callsites": ["cs_1"],
                "objects": [{"role": "target", "entity": "Task", "fields": []}],
                "wrappers": [{"asset_id": "asset_x", "function_name": "startTask", "params": [], "line": 2, "returns_result": True}],
                "outputs": [],
            },
            {
                "endpoint_id": "ep_cancel", "method": "POST", "path_template": "/rest/tasks/{taskId}/cancel",
                "target_entity": "Task", "callsites": ["cs_2"],
                "objects": [{"role": "target", "entity": "Task", "fields": [{"name": "id", "source": "path_param", "source_name": "taskId"}]}],
                "wrappers": [{"asset_id": "asset_x", "function_name": "cancelTask", "params": ["taskId"], "line": 11, "returns_result": False}],
                "outputs": [],
            },
        ]
        # Inject an Agent-validated static_supported edge linking startTask() -> taskId
        extra_edges = [{
            "from": "startTask()",
            "to": "taskId",
            "kind": "assignment",
            "validation": "static_supported",
            "evidence_refs": ["asset_x:8"],
        }]
        solver = BidirectionalSolver(
            all_apis=apis,
            callsites=callsites,
            index=SemanticIndex(docs),
            extra_edges=extra_edges,
            mode="existential_setup",
        )
        result = solver.solve(["ep_cancel"])
        plan = result["plans"][0]
        self.assertEqual(
            [s["endpoint"] for s in plan["ordered_steps"]],
            ["POST /rest/tasks/start", "POST /rest/tasks/{taskId}/cancel"],
        )

    def test_regression_five_audit_bugs_and_structured_outputs(self):
        """Regression tests for all 5 external-audit static-analysis bugs."""
        js_main = r"""
        // Bug 1 decoy: unrelated class/function assigns bare local `version2 = "1.0"`
        function XMLDeclaration2(version2) {
          version2 = "1.0";
          return version2;
        }

        // Bug 2 decoy: unrelated component `setup(props2)` calls `renderSlot(slots, "default")`
        const UnrelatedConfigProvider = {
          setup(props2, { slots }) {
            return () => renderSlot(slots, "default");
          }
        };

        // Bug 3: nested sub-property mutation must NOT overwrite parent `workflowData`
        async function runWorkflowApi(startRunData) {
          startRunData.workflowData.settings = void 0;
          return await makeRestApiRequest(ctx, "POST", `/workflows/${startRunData.workflowData.id}/run`, startRunData);
        }

        async function triggerRun(version2, props2) {
          const payload = {
            workflowData: activeWorkflow.value,
            partialExecutionVersion: version2,
            destinationNode: props2.nodeName,
          };
          return await runWorkflowApi(payload);
        }

        // Bug 4: local `const executionId = workflowsStore.activeExecutionId` must NOT pick up
        // another file's `const executionId = computed(() => route.params.executionId)`.
        async function stopExecutionApi(executionId) {
          return await makeRestApiRequest(ctx, "POST", `/executions/${executionId}/stop`);
        }

        async function stopCurrentExecution() {
          const executionId = workflowsStore.activeExecutionId;
          if (!executionId) {
            return;
          }
          await stopExecutionApi(executionId);
        }

        // Bug 5: positive enclosing guard with trailing `return` inside the if-branch
        async function createProjectApi(body) {
          return await makeRestApiRequest(ctx, "POST", "/projects", body);
        }

        async function fetchProjectsApi() {
          return await makeRestApiRequest(ctx, "GET", "/projects");
        }

        async function onCreateProjectClick() {
          if (projectsStore.canCreateProjects && projectsStore.hasPermissionToCreateProjects) {
            await createProjectApi({ name: "demo" });
            return;
          }
          showUpgradeModal();
        }
        """

        # Second asset with cross-file same-name `executionId` computed (Bug 4 decoy)
        js_other_view = r"""
        const executionId = computed(() => route.params.executionId);
        """

        ast_main = _run_node_ast(js_main)
        ast_other = _run_node_ast(js_other_view)
        sem_docs = [
            {
                "asset_id": "asset_main",
                "source_url": "http://example.test/main.js",
                "schema_version": ast_main["semantic"]["schema_version"],
                "semantic": ast_main["semantic"],
            },
            {
                "asset_id": "asset_other",
                "source_url": "http://example.test/other.js",
                "schema_version": ast_other["semantic"]["schema_version"],
                "semantic": ast_other["semantic"],
            },
        ]

        callsites = []
        endpoints = []
        ep_by_key = {}
        for idx, cs in enumerate(ast_main["callsites"], 1):
            cid = f"cs_{idx:04d}"
            cs_row = {
                "id": cid,
                "asset_id": "asset_main",
                "method": cs["method"],
                "path_template": cs["path_template"],
                "path_raw": cs["path_raw"],
                "line": cs["line"],
                "wrapper": cs["wrapper"],
                "quote": cs["quote"],
                "param_sources_json": cs["param_sources"],
                "body_fields_json": cs["body_fields"],
                "conditions_json": cs["conditions"],
            }
            callsites.append(cs_row)
            key = (cs["method"], cs["path_template"])
            if key not in ep_by_key:
                ep = {
                    "endpoint_id": f"ep_{len(endpoints) + 1:04d}",
                    "method": cs["method"],
                    "path_template": cs["path_template"],
                    "callsites": [cid],
                    "request_variants": [],
                    "evidence_refs": [cid],
                }
                ep_by_key[key] = ep
                endpoints.append(ep)
            else:
                ep_by_key[key]["callsites"].append(cid)

        raw_bindings = {
            "apis": [bind_endpoint(ep, callsites) for ep in endpoints],
            "summary": {"endpoints": len(endpoints)},
        }
        sem_index = SemanticIndex(sem_docs)
        endpoint_rows = {ep["endpoint_id"]: ep for ep in endpoints}
        enriched = enrich_object_bindings_with_static(
            raw_bindings, callsites, index=sem_index, endpoint_rows=endpoint_rows,
        )
        for api in enriched["apis"]:
            ep = ep_by_key[(api["method"], api["path_template"])]
            api["callsites"] = ep["callsites"]
        apis_by_path = {(a["method"], a["path_template"]): a for a in enriched["apis"]}

        solver = BidirectionalSolver(
            all_apis=enriched["apis"],
            callsites=callsites,
            index=sem_index,
            mode="existential_setup",
        )

        # Check Bug 1, 2, 3 on POST /rest/workflows/{id}/run
        run_ep = apis_by_path[("POST", "/rest/workflows/{id}/run")]
        run_res = solver.solve([run_ep["endpoint_id"]])
        run_node = run_res["endpoints_analyzed"][run_ep["endpoint_id"]]
        sol_by_field = {p["field_path"]: p for p in run_node["parameter_solutions"]}

        # Bug 1: partialExecutionVersion must NOT be "1.0"
        if "partialExecutionVersion" in sol_by_field:
            self.assertNotEqual(sol_by_field["partialExecutionVersion"].get("value"), '"1.0"')
            self.assertNotEqual(sol_by_field["partialExecutionVersion"].get("status"), "resolved_constant")

        # Bug 2: destinationNode must NOT be "default"
        if "destinationNode" in sol_by_field:
            self.assertNotEqual(sol_by_field["destinationNode"].get("value"), '"default"')
            self.assertNotEqual(sol_by_field["destinationNode"].get("status"), "resolved_constant")

        # Bug 3: workflowData.settings = void 0 must NOT overwrite workflowData
        self.assertIn("workflowData.settings", sol_by_field)
        self.assertTrue(sol_by_field["workflowData.settings"].get("is_nested_mutation"))
        if "workflowData" in sol_by_field:
            self.assertNotEqual(sol_by_field["workflowData"].get("expression"), "void 0")
            self.assertNotEqual(sol_by_field["workflowData"].get("value"), "void 0")

        # Check Bug 4 on POST /rest/executions/{executionId}/stop
        stop_ep = apis_by_path[("POST", "/rest/executions/{executionId}/stop")]
        stop_res = solver.solve([stop_ep["endpoint_id"]])
        stop_node = stop_res["endpoints_analyzed"][stop_ep["endpoint_id"]]
        stop_cond_exprs = [c.get("condition_expression") or "" for c in stop_node["preconditions"]]
        self.assertFalse(
            any("route.params.executionId" in e for e in stop_cond_exprs),
            f"cross-file route.params.executionId leaked into stop preconditions: {stop_cond_exprs}",
        )
        self.assertTrue(
            any("workflowsStore.activeExecutionId" in e for e in stop_cond_exprs),
            f"expected local workflowsStore.activeExecutionId in stop preconditions: {stop_cond_exprs}",
        )

        # Check Bug 5 on POST /rest/projects
        proj_ep = apis_by_path[("POST", "/rest/projects")]
        proj_res = solver.solve([proj_ep["endpoint_id"]])
        proj_node = proj_res["endpoints_analyzed"][proj_ep["endpoint_id"]]
        proj_cond_exprs = [c.get("condition_expression") or "" for c in proj_node["preconditions"]]
        self.assertTrue(
            any(
                "projectsStore.canCreateProjects" in e
                and "projectsStore.hasPermissionToCreateProjects" in e
                and not e.strip().startswith("!(")
                for e in proj_cond_exprs
            ),
            f"expected positive canCreateProjects && hasPermissionToCreateProjects, got {proj_cond_exprs}",
        )
        self.assertFalse(
            any(e.strip().startswith("!(projectsStore.canCreateProjects") for e in proj_cond_exprs),
            f"inverted precondition still present: {proj_cond_exprs}",
        )

        # Verify 5-dimension readiness, entry_paths, category, scope, and candidate_routes
        proj_plan = proj_res["plans"][0]
        step = proj_plan["ordered_steps"][0]
        self.assertIn("readiness", step)
        for dim in (
            "source_evidence",
            "parameter_construction",
            "condition_extraction",
            "condition_expansion",
            "current_satisfaction",
        ):
            self.assertIn(dim, step["readiness"])
            self.assertIn("status", step["readiness"][dim])
            self.assertIn("reason", step["readiness"][dim])
        self.assertEqual(step["readiness"]["current_satisfaction"]["status"], "unknown")
        self.assertIn("entry_paths", step)
        self.assertEqual(step["entry_paths"]["op"], "OR")
        self.assertIn("candidate_routes", proj_plan)
        for p in step["preconditions"]:
            self.assertEqual(p["scope"], "frontend_entry_path")
            self.assertFalse(p["is_server_contract"])
            self.assertIn(p["category"], {"permission", "object_state", "parameter_constructibility", "ui_reachability"})

    def test_round2_in_place_expansion_event_scoping_and_conditional_mutation(self):
        """Regression tests for Round-2 audit:
        1. In-place computed expansion preserves NOT/OR/AND (De Morgan) without self-contradiction.
        2. Generic `select` event from unrelated component does not leak into Project preconditions.
        3. Conditional sub-property mutation `if (x.settings === null) x.settings = void 0` is preserved.
        4. AST node type name `LogicalExpression` is rejected into extraction_failures.
        """
        js_code = r"""
        const unavailable = computed(() => !connected.value || busy.value);

        async function invokeTargetApi(payload) {
          if (payload.document.settings === null) {
            payload.document.settings = void 0;
          }
          return await makeRestApiRequest(ctx, "POST", "/documents/run", payload);
        }

        async function triggerInvoke(doc) {
          if (!unavailable.value) {
            await invokeTargetApi(doc);
          }
        }

        // Unrelated component emitting generic "select" with execution.stoppedAt guard
        function unrelatedExecutionRow(emit, execution) {
          if (!execution.stoppedAt) {
            emit("select", execution.id);
          }
        }

        async function createProjectApi(body) {
          return await makeRestApiRequest(ctx, "POST", "/projects", body);
        }

        async function handleProjectSelect(item) {
          if (projectsStore.canCreateProjects) {
            await createProjectApi({ name: item.name });
          }
        }

        function renderProjectMenu() {
          return createVNode(ProjectMenu, { onSelect: handleProjectSelect });
        }
        """
        ast_file = _run_node_ast(js_code)
        sem_doc = {
            "asset_id": "asset_r2",
            "source_url": "http://example.test/r2.js",
            "schema_version": ast_file["semantic"]["schema_version"],
            "semantic": ast_file["semantic"],
        }
        callsites = []
        endpoints = []
        ep_by_key = {}
        for idx, cs in enumerate(ast_file["callsites"], 1):
            cid = f"cs_{idx:04d}"
            conds = list(cs["conditions"])
            if cs["path_template"] == "/rest/documents/run":
                # Inject a fake AST-node-type extraction artifact to verify rejection
                conds.append({"kind": "if", "expr": "LogicalExpression", "line": cs["line"]})
            cs_row = {
                "id": cid,
                "asset_id": "asset_r2",
                "method": cs["method"],
                "path_template": cs["path_template"],
                "path_raw": cs["path_raw"],
                "line": cs["line"],
                "wrapper": cs["wrapper"],
                "quote": cs["quote"],
                "param_sources_json": cs["param_sources"],
                "body_fields_json": cs["body_fields"],
                "conditions_json": conds,
            }
            callsites.append(cs_row)
            key = (cs["method"], cs["path_template"])
            if key not in ep_by_key:
                ep = {
                    "endpoint_id": f"ep_{len(endpoints) + 1:04d}",
                    "method": cs["method"],
                    "path_template": cs["path_template"],
                    "callsites": [cid],
                    "request_variants": [],
                    "evidence_refs": [cid],
                }
                ep_by_key[key] = ep
                endpoints.append(ep)
            else:
                ep_by_key[key]["callsites"].append(cid)

        raw_bindings = {
            "apis": [bind_endpoint(ep, callsites) for ep in endpoints],
            "summary": {"endpoints": len(endpoints)},
        }
        sem_index = SemanticIndex([sem_doc])
        endpoint_rows = {ep["endpoint_id"]: ep for ep in endpoints}
        enriched = enrich_object_bindings_with_static(
            raw_bindings, callsites, index=sem_index, endpoint_rows=endpoint_rows,
        )
        for api in enriched["apis"]:
            ep = ep_by_key[(api["method"], api["path_template"])]
            api["callsites"] = ep["callsites"]
        apis_by_path = {(a["method"], a["path_template"]): a for a in enriched["apis"]}

        solver = BidirectionalSolver(
            all_apis=enriched["apis"],
            callsites=callsites,
            index=sem_index,
            mode="existential_setup",
        )

        # 1. Check in-place expansion & De Morgan + LogicalExpression rejection + conditional mutation
        run_ep = apis_by_path[("POST", "/rest/documents/run")]
        run_res = solver.solve([run_ep["endpoint_id"]])
        run_node = run_res["endpoints_analyzed"][run_ep["endpoint_id"]]
        cond_exprs = [c.get("condition_expression") or "" for c in run_node["preconditions"]]

        # Must simplify !(!connected.value || busy.value) -> connected.value && !busy.value
        self.assertTrue(
            any("connected.value" in e and "!busy.value" in e and "!connected.value" not in e for e in cond_exprs),
            f"expected De Morgan simplified `connected.value && !busy.value`, got {cond_exprs}",
        )
        # Must NOT append `!connected.value || busy.value` as an independent condition!
        self.assertFalse(
            any(e.strip() == "!connected.value || busy.value" for e in cond_exprs),
            f"raw negated computed leaked as independent AND condition: {cond_exprs}",
        )
        # Must reject LogicalExpression into extraction_failures, NOT preconditions
        self.assertFalse(any(e == "LogicalExpression" for e in cond_exprs))
        self.assertTrue(
            any(f.get("raw") == "LogicalExpression" for f in run_node["extraction_failures"]),
            f"expected LogicalExpression in extraction_failures, got {run_node['extraction_failures']}",
        )
        # Must preserve conditional mutation on document.settings
        sol_by_field = {p["field_path"]: p for p in run_node["parameter_solutions"]}
        self.assertIn("document.settings", sol_by_field)
        self.assertEqual(sol_by_field["document.settings"]["status"], "conditional_mutation")
        self.assertEqual(sol_by_field["document.settings"]["evidence_level"], "conditional_transform")

        # 2. Check generic `select` event is NOT connected to unrelatedExecutionRow
        proj_ep = apis_by_path[("POST", "/rest/projects")]
        proj_res = solver.solve([proj_ep["endpoint_id"]])
        proj_node = proj_res["endpoints_analyzed"][proj_ep["endpoint_id"]]
        proj_osc = proj_node["object_state_constraints"]
        self.assertFalse(
            any(c.get("entity") == "Project" and c.get("field") == "stoppedAt" for c in proj_osc),
            f"unrelated execution.stoppedAt leaked onto Project: {proj_osc}",
        )
        self.assertTrue(
            any(u.get("event") == "select" for u in proj_node["unverified_event_candidates"]),
            f"expected unverified select candidate recorded, got {proj_node['unverified_event_candidates']}",
        )

    def test_round3_branch_preserving_constraints_custom_event_scoping_and_object_spread(self):
        """Regression tests for Round-3 audit:
        1. `ready || execution.status === "running"` and
           `executionId === null || (execution.status === "running" && !execution.finished)`
           preserve OR branches and NEVER lift branch atoms as standalone mandatory constraints.
        2. Custom event `customLaunch` in the same file from a different component is NOT verified
           by low count / same-file heuristic.
        3. Caller object literal `{ ...base, active: false, name: projName }` unpacks known fields,
           records unresolved `...base` spread, and keeps `parameter_construction.status != complete`.
        """
        from engine.src.precondition_solver import _constraints_from_formula, _parse_bool_formula, _simplify_formula

        # 1a. `ready || execution.status === "running"`
        f1 = _simplify_formula(_parse_bool_formula('ready || execution.status === "running"'))
        c1 = _constraints_from_formula(f1, origin="test", call_path="p1", evidence_refs=["a:1"])
        self.assertEqual(len(c1), 1)
        self.assertEqual(c1[0]["kind"], "disjunction")
        self.assertFalse(c1[0]["is_mandatory_atom"])
        self.assertEqual(len(c1[0]["branches"]), 2)
        self.assertEqual(c1[0]["branches"][1]["constraints"][0]["field"], "status")
        self.assertFalse(c1[0]["branches"][1]["constraints"][0]["is_mandatory_atom"])

        # 1b. `executionId === null || (execution.status === "running" && !execution.finished)`
        f2 = _simplify_formula(_parse_bool_formula(
            'executionId === null || (execution.status === "running" && !execution.finished)'
        ))
        c2 = _constraints_from_formula(f2, origin="test", call_path="p2", evidence_refs=["a:2"])
        self.assertEqual(len(c2), 1)
        self.assertEqual(c2[0]["kind"], "disjunction")
        self.assertFalse(c2[0]["is_mandatory_atom"])
        # Right branch has BOTH status === running and finished == false nested inside branch[1]
        right_fields = {item.get("field") for item in c2[0]["branches"][1]["constraints"]}
        self.assertEqual(right_fields, {"status", "finished"})
        self.assertTrue(all(not item["is_mandatory_atom"] for item in c2[0]["branches"][1]["constraints"]))

        # 1c. Pure same-field OR set (`execution.status === "waiting" || execution.status === "running"`)
        #     STILL simplifies to a mandatory set constraint!
        f3 = _simplify_formula(_parse_bool_formula(
            'execution.status === "waiting" || execution.status === "running"'
        ))
        c3 = _constraints_from_formula(f3, origin="test", call_path="p3", evidence_refs=["a:3"])
        self.assertEqual(len(c3), 1)
        self.assertEqual(c3[0]["kind"], "state")
        self.assertTrue(c3[0]["is_mandatory_atom"])
        self.assertEqual(set(c3[0]["values"]), {"waiting", "running"})

        # 2 & 3. Same-file custom event from unrelated component + caller object literal with spread
        js_code = r"""
        function UnrelatedEmitter(emit) {
          if (otherObj.status === "broken") {
            emit("customLaunch");
          }
        }

        async function createItemApi(payload) {
          return await makeRestApiRequest(ctx, "POST", "/items", payload);
        }

        async function onCustomLaunch(base, itemName) {
          const body = {
            ...base,
            active: false,
            name: itemName,
          };
          await createItemApi(body);
        }

        function renderParent() {
          return createVNode(DifferentChildWidget, { onCustomLaunch: onCustomLaunch });
        }
        """
        ast_file = _run_node_ast(js_code)
        sem_doc = {
            "asset_id": "asset_r3",
            "source_url": "http://example.test/r3.js",
            "schema_version": ast_file["semantic"]["schema_version"],
            "semantic": ast_file["semantic"],
        }
        callsites = []
        endpoints = []
        ep_by_key = {}
        for idx, cs in enumerate(ast_file["callsites"], 1):
            cid = f"cs_{idx:04d}"
            callsites.append({
                "id": cid,
                "asset_id": "asset_r3",
                "method": cs["method"],
                "path_template": cs["path_template"],
                "path_raw": cs["path_raw"],
                "line": cs["line"],
                "wrapper": cs["wrapper"],
                "quote": cs["quote"],
                "param_sources_json": cs["param_sources"],
                "body_fields_json": cs["body_fields"],
                "conditions_json": cs["conditions"],
            })
            key = (cs["method"], cs["path_template"])
            if key not in ep_by_key:
                ep = {
                    "endpoint_id": f"ep_{len(endpoints) + 1:04d}",
                    "method": cs["method"],
                    "path_template": cs["path_template"],
                    "callsites": [cid],
                    "request_variants": [],
                    "evidence_refs": [cid],
                }
                ep_by_key[key] = ep
                endpoints.append(ep)
            else:
                ep_by_key[key]["callsites"].append(cid)

        raw_bindings = {
            "apis": [bind_endpoint(ep, callsites) for ep in endpoints],
            "summary": {"endpoints": len(endpoints)},
        }
        sem_index = SemanticIndex([sem_doc])
        endpoint_rows = {ep["endpoint_id"]: ep for ep in endpoints}
        enriched = enrich_object_bindings_with_static(
            raw_bindings, callsites, index=sem_index, endpoint_rows=endpoint_rows,
        )
        for api in enriched["apis"]:
            ep = ep_by_key[(api["method"], api["path_template"])]
            api["callsites"] = ep["callsites"]

        solver = BidirectionalSolver(
            all_apis=enriched["apis"],
            callsites=callsites,
            index=sem_index,
            mode="existential_setup",
        )
        item_ep = enriched["apis"][0]
        res = solver.solve([item_ep["endpoint_id"]])
        plan = res["plans"][0]
        step = plan["ordered_steps"][0]

        # Custom event from UnrelatedEmitter MUST NOT be verified for DifferentChildWidget!
        self.assertEqual(step["verified_event_edges"], [])
        self.assertTrue(
            any((u.get("event") or "").lower() == "customlaunch" for u in step["unverified_event_candidates"]),
            f"expected unverified customLaunch candidate, got {step['unverified_event_candidates']}",
        )
        self.assertFalse(
            any(c.get("field") == "status" and c.get("values") == ["broken"] for c in step["object_state_constraints"]),
            f"unrelated customLaunch leaked status=broken: {step['object_state_constraints']}",
        )

        # Caller object literal `{ ...base, active: false, name: itemName }` must unpack fields AND record spread
        body_model = step["body_object_model"]
        known_names = {f["field_path"] for f in body_model["known_fields"]}
        self.assertIn("active", known_names)
        self.assertIn("name", known_names)
        self.assertTrue(any(sp["spread_expr"] == "base" for sp in body_model["unresolved_spreads"]))
        self.assertFalse(body_model["is_complete_schema"])

        # parameter_construction readiness MUST NOT be "complete" when spread & runtime inputs remain!
        pc = step["readiness"]["parameter_construction"]
        self.assertEqual(pc["field_coverage"], "partial")
        self.assertNotEqual(pc["status"], "complete")


if __name__ == "__main__":
    unittest.main()
