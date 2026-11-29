---
name: model-skill
description: Incremental frontend-invariant state transition modeling for Web/API authorization conformance analysis. Extracts API templates, UI permission guards, and state/payload constants from JS bundles and HTML forms into workspace state/transition_table.json.
---

# Model Skill — Incremental State Transition Table Construction

## Objective
You are a Worker Agent loaded with `model-skill`. Your sole mission in this assignment is to inspect frontend code artifacts (minified JS bundles, lazy chunks, HTML forms, and baseline metadata responses) and incrementally build or refine `state/transition_table.json` following the pure functional rule:

`(new_frontend_slices, current_transition_table) -> updated_transition_table`

Do NOT perform cross-principal boundary probes or destructive operations in this skill.

## Core Principles

1. **Minification Invariants**: Even when variable and function names are minified (`e, t, n`), bundlers preserve **HTTP methods, URL path templates, RPC `methodname` values, JSON field keys, status string literals (e.g., `"waiting"`, `"running"`, `"completed"`), UI guard bindings (`disabled`, permission flags), and inlined type constants**.
2. **Eliminate `unknown` Upstream Dependencies**:
   - Whenever an action endpoint `T_target` requires a non-initial `from_state` (for example, an execution must be `waiting` or `running` before `stop`, a workflow must be `active` to appear in active lists, an order must be `completed`, or a profile field must have visibility hidden) OR has `id_source: "unknown"`, you MUST use `search_slices` to locate the upstream producer/modifier endpoints whose `to_state` produces that exact `from_state` and extract the exact `payload_constraint` constants!
3. **Pair Every Entity/Leak Candidate with a `canonical_read` Endpoint**:
   - Every entity in `transition_table.json` needs a `canonical_read` endpoint (for example, `GET /rest/executions/{id}`, `GET /rest/workflows/{id}`, `GET /user/profile.php?id={id}`) so downstream verification can establish ground-truth ownership and negative access baselines.
4. **Capture Both Write Transitions and Guarded/Scoped Read Endpoints**:
   - Model state-changing operations (`POST`, `PUT`, `PATCH`, `DELETE`) that carry explicit or implicit `actor_guard` / ownership constraints;
   - Also model scoped summary/list/export/RPC read endpoints (`GET` or RPC `POST`) that return sensitive handles, configurations, or profile fields which should be restricted according to `canonical_read` or privacy settings.

## Step-by-Step Workflow

1. **Inspect Current Workspace**:
   - Call `read_workspace_json` on `"env/principals.json"` and `"state/transition_table.json"`.
2. **Authenticate & Harvest Frontend + API Root Slices**:
   - First authenticate the privileged `owner`/`admin` principal (and `member`/`attacker` if helpful to compare role menus) via `http_request`.
   - Probe both the authenticated web UI navigation pages (e.g., dashboard, admin pages, user/group management, profile, courses, portal, control panel) AND any browsable REST/OpenAPI roots (e.g., `/api/`, `/api/v1/`, `/api/v2/`, `/swagger.json`, `/openapi.json`) via `http_request`, then pass discovered authenticated UI paths into `run_ast_slicer` so server-rendered HTML `<form>` fields (including nested bracketed fields) and lazy JS chunks are all indexed.
3. **Query High-Signal AST Slices**:
   - Call `search_slices` first for guarded/stateful mutating endpoints (`only_mutating=true` or keywords from your objective), then search by entity names, status literals, or scoped read routes (`active`, `admin`, `users`, `export`, `grades`, `portal`, `orders`, `routine`, `pages`).
   - When you spot a precondition gap (e.g., `from_state` needs a waiting or active resource), immediately run `search_slices` with those exact state keywords to find the creation/activation/configuration slice and read its `state_cues`, `body_keys`, and `code_slice` to extract exact `payload_constraint` values.
4. **Upsert Structured Rows into `state/transition_table.json`**:
   - Call `update_transition_table` with well-formed transition objects matching the schema below. Ensure upstream producer IDs (e.g. `T1 -> T2 -> T3`) link cleanly via `id_source` and matching `to_state` / `from_state`.
5. **Return Concise `WorkerReceipt`**:
   - Call `finish_worker_task` summarizing added/updated transition IDs, complete preparation chains ready for `fixture-skill`, and any remaining `unknown` gaps.

## Transition Row Schema

```json
{
  "id": "T1",
  "entity": "Execution",
  "boundary_kind": "write_action",
  "from_state": "status in ['waiting', 'running'] && !finished",
  "actor_guard": "workflowPermissions.execute (owner or shared project member only)",
  "request": "POST /rest/executions/{id}/stop",
  "id_source": "T2.response.executionId",
  "payload_constraint": "none",
  "to_state": "status == 'canceled'",
  "canonical_read": "GET /rest/executions/{id}",
  "is_destructive": true,
  "evidence": ["S014"]
}
```

Valid `boundary_kind` values:
- `"write_action"`: state transition, modification, cancellation, or deletion of an entity or restricted field
- `"read_exposure"`: collection, summary, cache, or RPC read endpoint that may expose handles or fields protected on `canonical_read`
- `"prerequisite_step"`: upstream creation, activation, or privacy-setting step used to prepare state for downstream transitions
