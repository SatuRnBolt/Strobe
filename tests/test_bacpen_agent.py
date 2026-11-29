from __future__ import annotations

import json
import tempfile
import tokenize
import unittest
from pathlib import Path

from BACPen.bacpen_agent.workspace import WorkspaceStore, normalize_principals_input
from BACPen.bacpen_agent.tools import WorkerToolBelt
from BACPen.bacpen_agent.worker import load_skill_markdown, VALID_SKILLS


class TestBacpenAgentArchitecture(unittest.TestCase):
    def test_skills_load_cleanly(self) -> None:
        for sname in VALID_SKILLS:
            md = load_skill_markdown(sname)
            self.assertIn(sname, md)
            self.assertGreater(len(md), 400)

    def test_workspace_and_seed_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            accounts = {
                "owner": {"email": "owner@example.test", "password": "pw1", "role": "global:owner", "user_id": "u_root_1"},
                "member": {"email": "member@example.test", "password": "pw2", "role": "global:member"},
            }
            ws = WorkspaceStore(tmp, "http://127.0.0.1:5678", accounts)
            norm = normalize_principals_input(accounts)
            self.assertEqual(len(norm), 3)
            self.assertTrue(any(p["id"] == "anonymous" for p in norm))

            with self.assertRaises(ValueError):
                ws.update_fixture_pool(surrogate={
                    "entity": "User",
                    "handle_name": "id",
                    "handle_value": "u_root_1",
                    "owner_principal": "owner",
                })

            res = ws.update_fixture_pool(surrogate={
                "surrogate_id": "surr_01",
                "entity": "Execution",
                "handle_name": "executionId",
                "handle_value": "10042",
                "owner_principal": "owner",
                "confirmed_state": "waiting",
            })
            self.assertEqual(res["active_surrogates"], 1)

    def test_worker_receipt_requires_real_evidence_ref(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = WorkspaceStore(tmp, "http://127.0.0.1:5678", {"owner": {"email": "a@b.c"}})
            belt = WorkerToolBelt(ws, "verify-skill")
            bad = belt.dispatch("finish_worker_task", {
                "status": "COMPLETED",
                "verified_facts": [{"statement": "fake", "evidence_ref": "evidence/tx_999.json"}],
                "next_hint": "done",
            })
            self.assertFalse(bad["ok"])

            tx_rel = ws.save_http_evidence("owner_pre", {"status": 200})
            good = belt.dispatch("finish_worker_task", {
                "status": "COMPLETED",
                "verified_facts": [{"statement": "real", "evidence_ref": tx_rel}],
                "next_hint": "done",
            })
            self.assertTrue(good["ok"])
            self.assertIsNotNone(belt.finished_receipt)

    def test_zero_comments_in_bacpen_agent_code(self) -> None:
        pkg_dir = Path(__file__).resolve().parent.parent / "bacpen_agent"
        for py_file in pkg_dir.glob("*.py"):
            with py_file.open("rb") as fh:
                tokens = list(tokenize.tokenize(fh.readline))
            comments = [tok for tok in tokens if tok.type == tokenize.COMMENT]
            self.assertEqual(comments, [], f"Found comment in {py_file}")


if __name__ == "__main__":
    unittest.main()
