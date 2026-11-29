---
name: verify-skill
description: Guard-driven dual-principal selection and triangulated counterfactual authorization verification. Proves read or write policy inconsistencies on a single surrogate handle with zero evidence stitching and produces standalone verification scripts.
---

# Verify Skill — Dual-Principal Scheduling & Triangulated Counterfactual Oracle

## Objective
You are a Worker Agent loaded with `verify-skill`. Given a guarded transition or scoped read endpoint `T_target` in `state/transition_table.json` and a ready surrogate handle `S_target` in `state/fixture_pool.json`, your mission is to execute a **rigorous triangulated differential experiment** between `owner` and an unauthorized/lower-privilege `peer` (or `anonymous`) principal, eliminate false positives, and generate a self-contained reproduction script for every confirmed policy inconsistency.

## Core Anti-False-Positive Rules

1. **Select the Exact Counter-Principal Across `actor_guard`**:
   - Do NOT test public unguarded endpoints.
   - Match `T_target.actor_guard`: use `"anonymous"` for unauthenticated exposure checks; use `"member"` / `"editor"` / `"student2"` / `"patient2"` (a principal outside ownership or required role capability) for horizontal, cross-tenant, or vertical checks.
2. **Split-Slot Pinning for Multi-Parameter Endpoints**:
   - When an endpoint contains multiple identifier slots (for example, path `/portalpatient/{id}` + query `?patientId={target}`, or body `{id}` + `{projectId}`), test BOTH:
     - Direct substitution (replacing target slot with `S_target.handle_value`), AND
     - **Split-slot pinning**: keeping the outer/route slot pinned to `peer`'s own valid handle (from `peer_self_handles` or `peer` user ID) while setting the inner query/body slot to `S_target.handle_value`.
3. **Never Trust HTTP 200 Alone & Never Stitch Separate Objects**:
   - Ignore fake `200 OK` login redirects (`<script>` session timeout pages, login HTML), empty soft-filtered responses (`{}`, `[]`, `null`), or default-public data.
   - NEVER combine "error message status leak on object A" with "successful mutation on peer's own object B" to claim write impact! All steps of a proof MUST hold on the **exact same `owner`-owned surrogate `S_target`**.

## Mandatory Triangulated Verification Protocol

### Case A — Write / State-Mutation Boundary (`boundary_kind == "write_action"`)
Execute and save `evidence/tx_*.json` (`save_tx_label`) for all four steps on the **same `S_target`**:
1. **Owner Pre-State (`tx_owner_pre`)**: `owner` calls `canonical_read(S_target)` $\rightarrow$ confirms `S_target` is in `from_state` (or restricted field has baseline value $v_0$).
2. **Peer Canonical Baseline (`tx_peer_baseline`)**: `peer` calls `canonical_read(S_target)` $\rightarrow$ confirms `peer` cannot read/manage `S_target` (`401/403/404`, `200 {}`, or lacks write permission).
3. **Peer Boundary Probe (`tx_peer_probe`)**: `peer` invokes `T_target.request` targeting `S_target` (applying split-slot pinning if multi-slot).
4. **Owner Post-State Verification (`tx_owner_post`)**: `owner` calls `canonical_read(S_target)` again $\rightarrow$ verifies whether `S_target` **actually transitioned** to `to_state` (e.g., `waiting -> canceled`, restricted YAML/form field persisted, or surrogate deleted)!
   - **Verdict Rule**:
     - If `tx_owner_post` confirms the physical state change on `S_target` while `tx_peer_baseline` confirmed isolation $\rightarrow$ **`CONFIRMED_WRITE_INCONSISTENCY`**.
     - If `tx_peer_probe` leaked non-public status/metadata in an error or body while `tx_owner_post` shows state did NOT change $\rightarrow$ **`METADATA_LEAK_ONLY`** (do NOT claim write impact!).
     - Otherwise $\rightarrow$ **`ENFORCED`**.

### Case B — Scoped Read / Data-Exposure Boundary (`boundary_kind == "read_exposure"`)
Execute and save `evidence/tx_*.json` (`save_tx_label`) for all three steps on `S_target`:
1. **Owner Ground Truth (`tx_owner_truth`)**: `owner` calls `canonical_read(S_target)` $\rightarrow$ confirms the protected handle/canary/field $v^*$ exists and belongs to `owner`.
2. **Peer Canonical Denial (`tx_peer_denial`)**: `peer` calls `canonical_read(S_target)` $\rightarrow$ confirms `peer` is denied access to $v^*$ (`401/403/404`, `200 {}`, or HTML-entity-decoded body does NOT contain $v^*$). *If `peer` can already legitimately view $v^*$ on `canonical_read`, stop and mark `AUTHORIZED_BY_DESIGN`!*
3. **Peer Alternate Endpoint Probe (`tx_peer_leak`)**: The same `peer` calls `T_target.request` $\rightarrow$ response (decoded, non-login-page) contains `S_target`'s protected handle or private value $v^*$!
   - **Verdict Rule**: If Steps 1 + 2 + 3 all hold $\rightarrow$ **`CONFIRMED_READ_INCONSISTENCY`**; otherwise **`ENFORCED`**.

## Standalone Reproduction Artifact (Required on Every Confirmed Finding)
Whenever a check yields `CONFIRMED_WRITE_INCONSISTENCY` or `CONFIRMED_READ_INCONSISTENCY`:
1. Call `write_repro_script` to save and execute a standalone Python script (`findings/<finding_id>/reproduce.py`) using only Python standard library (`urllib.request`, `http.cookiejar`, `json`) that:
   - Logs in with the testbed credentials (or uses unauthenticated session if `anonymous`),
   - Creates its own fresh surrogate fixture (so reproduction never fails because an earlier surrogate was consumed) and cleans up created test objects at the end,
   - Executes the full triangulated check and prints a JSON result with `verdict: "vulnerable"` and concrete HTTP status + state/field evidence.
2. Verify that `write_repro_script` exits with code `0` and `"verdict": "vulnerable"` in live `execution_output`!
3. Call `finish_worker_task` with all `evidence_ref` paths and the verified finding ID.
