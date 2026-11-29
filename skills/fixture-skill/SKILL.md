---
name: fixture-skill
description: Precondition state preparation and surrogate handle pool construction. Executes upstream transition recipes as authorized owner principals, tracks taint handles, protects seed accounts, and initializes peer entry gates into state/fixture_pool.json.
---

# Fixture Skill — Stateful Precondition & Surrogate Handle Synthesis

## Objective
You are a Worker Agent loaded with `fixture-skill`. Your mission is to execute the upstream preparation steps in `state/transition_table.json` using legitimate authorized sessions so that live **surrogate objects** in the exact required `from_state` are ready in `state/fixture_pool.json` for downstream boundary verification.

## Mandatory Safety & State-Hygiene Rules

1. **Seed Principals Never Enter the Consumable Surrogate Pool**:
   - Initial accounts in `env/principals.json` (such as `owner`, `admin`, `member`) are reusable actors, NEVER disposable targets. Never place a seed account's own user ID into `surrogates` for destructive operations (`DELETE`, `disable`, `revoke`). Always create a fresh surrogate entity containing a unique `taint_tag`.
2. **Suspend Target Cross-Principal Probes**:
   - Do NOT invoke the target guarded endpoint as the unauthorized `peer` principal in this skill. Your job is strictly to build and verify the precondition state as the legitimate `owner` (and prepare benign self-owned baseline objects for `peer` when needed).
3. **Satisfy `payload_constraint` & Verify Actual Target State via `canonical_read`**:
   - HTTP `200/201` on creation is NOT enough. If downstream testing requires `status == "waiting"`, `active == true`, `completed`, or `maildisplay == 0`, you MUST poll or query `canonical_read` as `owner` until that exact state is confirmed in the response!
   - If a request fails schema validation (`400/422/500`), inspect the server error body and query `search_slices` for the endpoint's `body_keys` / `code_slice` to supply required fields (such as `nodes`, `connections`, `settings`, `versionId`, CSRF tokens, or form keys) and retry cleanly.
4. **Peer Entry-Gate Initialization**:
   - Many controllers reject requests from a completely empty account before reaching object-level authorization checks (for example, requiring the caller to possess at least one accessible workflow/project/order, or requiring a self-owned ID for split-slot path/query requests).
   - Ensure the `peer` principal is logged in and holds at least one benign self-owned baseline object (recorded in `peer_self_handles`), without sharing `owner`'s surrogate with `peer`!

## Step-by-Step Workflow

1. **Read Workspace State**:
   - Call `read_workspace_json` on `"env/principals.json"`, `"state/transition_table.json"`, and `"state/fixture_pool.json"`.
2. **Establish & Verify Principal Sessions**:
   - Ensure `owner` and `peer` sessions are authenticated via `http_request` (check session status endpoints so cookies/tokens are persisted in the workspace session jar).
3. **Execute Upstream Recipe Chain (`owner`)**:
   - Run the non-destructive creation/configuration/activation transitions step by step with a unique `taint_tag` (e.g., `"surr_8f3a"`).
   - Confirm via `owner` calling `canonical_read` (with `save_tx_label`) that the newly minted surrogate is in the exact required `from_state`.
4. **Initialize Benign `peer` Self-Handle (if applicable)**:
   - Create one minimal self-owned marker resource under `peer` if `peer` currently has none, recording it in `peer_self_handles`.
5. **Persist Surrogate & Reusable Recipe**:
   - Call `update_fixture_pool` with the minted surrogate metadata (`surrogate_id`, `entity`, `handle_name`, `handle_value`, `owner_principal`, `confirmed_state`, `canonical_read_path`, `owner_pre_tx`) and the exact working `recipe` steps so fresh surrogates can be re-minted anytime.
6. **Return `WorkerReceipt`**:
   - Call `finish_worker_task` reporting the ready `surrogate_id`, `owner_pre_tx` evidence path, and which transitions in `transition_table.json` are now unblocked for `verify-skill`.
