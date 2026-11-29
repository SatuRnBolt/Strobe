from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def normalize_principals_input(raw_data: Any) -> list[dict[str, Any]]:
    principals: list[dict[str, Any]] = []
    if isinstance(raw_data, dict):
        if "principals" in raw_data and isinstance(raw_data["principals"], list):
            items = raw_data["principals"]
            for idx, entry in enumerate(items):
                if not isinstance(entry, dict):
                    continue
                pid = str(entry.get("id") or entry.get("principal_id") or entry.get("role") or f"p{idx+1}")
                principals.append({**entry, "id": pid})
        else:
            for key, val in raw_data.items():
                if isinstance(val, dict):
                    principals.append({"id": str(key), **val})
    elif isinstance(raw_data, list):
        for idx, entry in enumerate(raw_data):
            if isinstance(entry, dict):
                pid = str(entry.get("id") or entry.get("principal_id") or f"p{idx+1}")
                principals.append({**entry, "id": pid})

    if not any(p.get("id") == "anonymous" for p in principals):
        principals.append({
            "id": "anonymous",
            "role": "unauthenticated",
            "unauthenticated": True,
        })
    return principals


class WorkspaceStore:
    def __init__(self, workspace_dir: str | Path, base_url: str, principals_raw: Any = None) -> None:
        self.root = Path(workspace_dir).resolve()
        self.base_url = base_url.rstrip("/")
        self.env_dir = self.root / "env"
        self.sessions_dir = self.env_dir / "sessions"
        self.artifacts_dir = self.root / "artifacts"
        self.raw_web_dir = self.artifacts_dir / "raw_web"
        self.state_dir = self.root / "state"
        self.evidence_dir = self.root / "evidence"
        self.findings_dir = self.root / "findings"
        self.receipts_dir = self.root / "receipts"

        for d in (
            self.env_dir,
            self.sessions_dir,
            self.artifacts_dir,
            self.raw_web_dir,
            self.state_dir,
            self.evidence_dir,
            self.findings_dir,
            self.receipts_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

        self.principals_path = self.env_dir / "principals.json"
        self.slices_path = self.artifacts_dir / "slices.json"
        self.transition_table_path = self.state_dir / "transition_table.json"
        self.fixture_pool_path = self.state_dir / "fixture_pool.json"
        self.ledger_path = self.state_dir / "verification_ledger.json"

        if principals_raw is not None or not self.principals_path.exists():
            normalized = normalize_principals_input(principals_raw or {})
            self._write_json(self.principals_path, {
                "base_url": self.base_url,
                "principals": normalized,
            })

        if not self.transition_table_path.exists():
            self._write_json(self.transition_table_path, {
                "updated_at": _now_iso(),
                "transitions": [],
            })

        if not self.fixture_pool_path.exists():
            seed_ids: list[str] = []
            p_doc = self.read_json("env/principals.json")
            for p in p_doc.get("principals", []):
                for k in ("user_id", "uid", "email", "username", "login"):
                    if p.get(k):
                        seed_ids.append(str(p[k]))
            self._write_json(self.fixture_pool_path, {
                "updated_at": _now_iso(),
                "seed_protected_ids": sorted(set(seed_ids)),
                "surrogates": [],
                "peer_self_handles": [],
                "recipes": [],
            })

        if not self.ledger_path.exists():
            self._write_json(self.ledger_path, {
                "updated_at": _now_iso(),
                "entries": [],
            })

    def _write_json(self, path: Path, obj: Any) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    def resolve_rel(self, rel_path: str) -> Path:
        clean = rel_path.lstrip("/")
        candidate = (self.root / clean).resolve()
        if not str(candidate).startswith(str(self.root)):
            raise ValueError(f"Path escapes workspace: {rel_path}")
        return candidate

    def read_json(self, rel_path: str) -> Any:
        target = self.resolve_rel(rel_path)
        if not target.exists():
            return {}
        return json.loads(target.read_text(encoding="utf-8"))

    def load_session_state(self, principal_id: str) -> dict[str, Any]:
        sfile = self.sessions_dir / f"{principal_id}.json"
        if not sfile.exists():
            return {"principal_id": principal_id, "cookies": {}, "headers": {}, "authenticated_user": None}
        return json.loads(sfile.read_text(encoding="utf-8"))

    def save_session_state(self, principal_id: str, state: dict[str, Any]) -> None:
        sfile = self.sessions_dir / f"{principal_id}.json"
        self._write_json(sfile, state)

    def register_seed_protected_id(self, value: str) -> None:
        if not value:
            return
        pool = self.read_json("state/fixture_pool.json")
        protected = set(str(x) for x in pool.get("seed_protected_ids", []))
        protected.add(str(value))
        pool["seed_protected_ids"] = sorted(protected)
        pool["updated_at"] = _now_iso()
        self._write_json(self.fixture_pool_path, pool)

    def upsert_transitions(self, new_rows: list[dict[str, Any]]) -> dict[str, Any]:
        doc = self.read_json("state/transition_table.json")
        existing: list[dict[str, Any]] = list(doc.get("transitions") or [])
        by_id = {str(r.get("id")): idx for idx, r in enumerate(existing) if r.get("id")}
        by_req = {str(r.get("request", "")).strip(): idx for idx, r in enumerate(existing) if r.get("request")}

        upserted_ids: list[str] = []
        for row in new_rows:
            if not isinstance(row, dict):
                continue
            tid = str(row.get("id") or "").strip()
            req = str(row.get("request") or "").strip()
            target_idx = None
            if tid and tid in by_id:
                target_idx = by_id[tid]
            elif req and req in by_req:
                target_idx = by_req[req]
                if not tid:
                    tid = str(existing[target_idx].get("id"))
            if not tid:
                tid = f"T{len(existing) + 1}"

            normalized = {
                "id": tid,
                "entity": str(row.get("entity") or "Resource"),
                "boundary_kind": str(row.get("boundary_kind") or "write_action"),
                "from_state": str(row.get("from_state") or "unknown"),
                "actor_guard": str(row.get("actor_guard") or "unknown"),
                "request": req,
                "id_source": str(row.get("id_source") or "unknown"),
                "payload_constraint": str(row.get("payload_constraint") or "none"),
                "to_state": str(row.get("to_state") or "unknown"),
                "canonical_read": str(row.get("canonical_read") or "unknown"),
                "is_destructive": bool(row.get("is_destructive", False)),
                "evidence": list(row.get("evidence") or []),
            }
            if target_idx is not None:
                prev = existing[target_idx]
                for key, val in normalized.items():
                    if val in ("unknown", "", []) and prev.get(key) not in (None, "unknown", "", []):
                        normalized[key] = prev[key]
                existing[target_idx] = normalized
            else:
                by_id[tid] = len(existing)
                if req:
                    by_req[req] = len(existing)
                existing.append(normalized)
            upserted_ids.append(tid)

        doc["transitions"] = existing
        doc["updated_at"] = _now_iso()
        self._write_json(self.transition_table_path, doc)
        return {"upserted_ids": upserted_ids, "total_transitions": len(existing)}

    def update_fixture_pool(
        self,
        *,
        surrogate: dict[str, Any] | None = None,
        peer_self_handle: dict[str, Any] | None = None,
        recipe: dict[str, Any] | None = None,
        mark_consumed_surrogate_id: str | None = None,
    ) -> dict[str, Any]:
        pool = self.read_json("state/fixture_pool.json")
        protected = set(str(x) for x in pool.get("seed_protected_ids", []))
        surrogates: list[dict[str, Any]] = list(pool.get("surrogates") or [])
        peer_handles: list[dict[str, Any]] = list(pool.get("peer_self_handles") or [])
        recipes: list[dict[str, Any]] = list(pool.get("recipes") or [])

        if surrogate:
            hval = str(surrogate.get("handle_value") or "").strip()
            if not hval:
                raise ValueError("surrogate.handle_value is required")
            if hval in protected:
                raise ValueError(
                    f"Handle {hval} belongs to a protected seed principal and cannot enter consumable surrogates"
                )
            sid = str(surrogate.get("surrogate_id") or f"surr_{len(surrogates) + 1:02d}")
            entry = {
                "surrogate_id": sid,
                "entity": str(surrogate.get("entity") or "Resource"),
                "handle_name": str(surrogate.get("handle_name") or "id"),
                "handle_value": hval,
                "owner_principal": str(surrogate.get("owner_principal") or "owner"),
                "confirmed_state": str(surrogate.get("confirmed_state") or "created"),
                "canonical_read_path": str(surrogate.get("canonical_read_path") or ""),
                "owner_pre_tx": str(surrogate.get("owner_pre_tx") or ""),
                "consumed": bool(surrogate.get("consumed", False)),
                "extra": surrogate.get("extra") or {},
            }
            replaced = False
            for idx, item in enumerate(surrogates):
                if item.get("surrogate_id") == sid:
                    surrogates[idx] = entry
                    replaced = True
                    break
            if not replaced:
                surrogates.append(entry)

        if mark_consumed_surrogate_id:
            for item in surrogates:
                if item.get("surrogate_id") == mark_consumed_surrogate_id:
                    item["consumed"] = True

        if peer_self_handle:
            peer_handles.append(dict(peer_self_handle))

        if recipe:
            rid = str(recipe.get("recipe_id") or f"recipe_{len(recipes) + 1:02d}")
            r_entry = {"recipe_id": rid, **recipe}
            replaced = False
            for idx, item in enumerate(recipes):
                if item.get("recipe_id") == rid:
                    recipes[idx] = r_entry
                    replaced = True
                    break
            if not replaced:
                recipes.append(r_entry)

        pool["surrogates"] = surrogates
        pool["peer_self_handles"] = peer_handles
        pool["recipes"] = recipes
        pool["updated_at"] = _now_iso()
        self._write_json(self.fixture_pool_path, pool)
        return {
            "active_surrogates": len([s for s in surrogates if not s.get("consumed")]),
            "peer_self_handles": len(peer_handles),
            "recipes": len(recipes),
        }

    def save_http_evidence(self, label: str, record: dict[str, Any]) -> str:
        existing = list(self.evidence_dir.glob("tx_*.json"))
        seq = len(existing) + 1
        safe_label = "".join(ch if ch.isalnum() or ch in "_-" else "_" for ch in (label or "req"))[:32]
        rel = f"evidence/tx_{seq:03d}_{safe_label}.json"
        self._write_json(self.root / rel, {"tx_id": f"tx_{seq:03d}", "saved_at": _now_iso(), **record})
        return rel

    def record_ledger_entry(self, entry: dict[str, Any]) -> str:
        ledger = self.read_json("state/verification_ledger.json")
        if isinstance(ledger, list):
            ledger = {"entries": ledger}
        elif not isinstance(ledger, dict):
            ledger = {}
        entries: list[dict[str, Any]] = list(ledger.get("entries") or [])
        eid = str(entry.get("entry_id") or f"V{len(entries) + 1:02d}")
        normalized = {"entry_id": eid, "recorded_at": _now_iso(), **entry}
        replaced = False
        for idx, prev in enumerate(entries):
            if prev.get("entry_id") == eid or (
                entry.get("transition_id") and prev.get("transition_id") == entry.get("transition_id")
            ):
                entries[idx] = normalized
                replaced = True
                break
        if not replaced:
            entries.append(normalized)
        ledger["entries"] = entries
        ledger["updated_at"] = _now_iso()
        self._write_json(self.ledger_path, ledger)
        return eid

    def save_receipt(self, receipt: dict[str, Any]) -> str:
        existing = list(self.receipts_dir.glob("receipt_*.json"))
        seq = len(existing) + 1
        rel = f"receipts/receipt_{seq:02d}_{receipt.get('skill_used', 'worker')}.json"
        self._write_json(self.root / rel, {"receipt_seq": seq, "created_at": _now_iso(), **receipt})
        return rel

    def build_planner_digest(self) -> dict[str, Any]:
        p_doc = self.read_json("env/principals.json")
        principals_summary = []
        for p in p_doc.get("principals", []):
            pid = str(p.get("id"))
            sess = self.load_session_state(pid)
            principals_summary.append({
                "id": pid,
                "role": p.get("role") or ("unauthenticated" if p.get("unauthenticated") else "user"),
                "has_active_session": bool(sess.get("cookies") or sess.get("headers") or p.get("unauthenticated")),
            })

        slices_stats: dict[str, Any] = {"sliced": False}
        if self.slices_path.exists():
            s_doc = self.read_json("artifacts/slices.json")
            slices_stats = {
                "sliced": True,
                **(s_doc.get("stats") or {}),
                "inferred_prefixes": s_doc.get("inferred_prefixes") or [],
            }

        t_doc = self.read_json("state/transition_table.json")
        pool_doc = self.read_json("state/fixture_pool.json")
        ledger_doc = self.read_json("state/verification_ledger.json")
        if isinstance(ledger_doc, list):
            ledger_doc = {"entries": ledger_doc}
        elif not isinstance(ledger_doc, dict):
            ledger_doc = {}

        findings_list = []
        for fdir in sorted(self.findings_dir.iterdir()):
            if not fdir.is_dir():
                continue
            exec_file = fdir / "execution_output.json"
            meta_file = fdir / "meta.json"
            meta = json.loads(meta_file.read_text(encoding="utf-8")) if meta_file.exists() else {}
            exec_out = json.loads(exec_file.read_text(encoding="utf-8")) if exec_file.exists() else {}
            findings_list.append({
                "finding_id": fdir.name,
                "summary": meta.get("summary", ""),
                "transition_id": meta.get("transition_id", ""),
                "repro_exit_code": exec_out.get("exit_code"),
                "repro_verdict": exec_out.get("parsed_verdict"),
            })

        return {
            "base_url": self.base_url,
            "principals": principals_summary,
            "ast_slices_summary": slices_stats,
            "transition_table": t_doc.get("transitions") or [],
            "fixture_pool_summary": {
                "seed_protected_count": len(pool_doc.get("seed_protected_ids") or []),
                "ready_surrogates": [
                    {
                        "surrogate_id": s.get("surrogate_id"),
                        "entity": s.get("entity"),
                        "handle_name": s.get("handle_name"),
                        "handle_value": s.get("handle_value"),
                        "owner_principal": s.get("owner_principal"),
                        "confirmed_state": s.get("confirmed_state"),
                    }
                    for s in (pool_doc.get("surrogates") or [])
                    if not s.get("consumed")
                ],
                "peer_self_handles": pool_doc.get("peer_self_handles") or [],
                "recipes": [r.get("recipe_id") for r in (pool_doc.get("recipes") or [])],
            },
            "verification_ledger": ledger_doc.get("entries") or [],
            "confirmed_findings": findings_list,
        }
