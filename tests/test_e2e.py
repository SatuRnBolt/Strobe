import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

try:
    import playwright  # noqa: F401
    PLAYWRIGHT_AVAILABLE = True
except Exception:
    PLAYWRIGHT_AVAILABLE = False

from engine.tests.fixtures.site.server import FixtureServer


ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(PLAYWRIGHT_AVAILABLE, "playwright is not installed")
class EndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = FixtureServer(0).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def test_controlled_site_run(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            stdout = io.StringIO()
            stderr = io.StringIO()
            from engine.src.main import main
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = main([
                    "--config", str(ROOT / "engine" / "config.example.yaml"),
                    "--target", self.server.base_url + "/",
                    "--run-root", str(temp),
                    "--run-id", "e2e",
                    "--headless",
                    "--no-model",
                    "--allow-form-submit",
                    "--allow-business-mutations",
                    "--max-actions", "26",
                    "--max-states", "30",
                    "--max-seconds", "150",
                ])
            output = stdout.getvalue() + stderr.getvalue()
            self.assertEqual(code, 0, output[-4000:])
            run_dir = temp / "e2e"
            self.assertTrue((run_dir / "run.sqlite").exists())
            self.assertTrue((run_dir / "report.md").exists())
            self.assertFalse((run_dir / "run_error.json").exists())

            payload = json.loads((run_dir / "endpoints.json").read_text(encoding="utf-8"))
            paths = {(endpoint["method"], endpoint["path_template"])
                     for endpoint in payload["endpoints"]}
            expected = {
                ("GET", "/api/session/bootstrap"),
                ("GET", "/api/health"),
                ("GET", "/api/lazy/stats"),
                ("GET", "/api/items"),
                ("POST", "/api/items"),
                ("GET", "/api/items/{itemId}"),
                ("GET", "/api/items/{itemId}/history"),
                ("POST", "/api/items/{itemId}/update"),
            }
            self.assertTrue(expected.issubset(paths), sorted(paths))
            item_endpoints = [endpoint for endpoint in payload["endpoints"]
                              if endpoint["path_template"].startswith("/api/items")]
            self.assertTrue(all(endpoint["discovery_sources"] for endpoint in item_endpoints))
            dynamic_items = [endpoint for endpoint in item_endpoints
                             if endpoint["status"]["request_sent"]]
            self.assertGreaterEqual(len(dynamic_items), 4)

            report = (run_dir / "report.md").read_text(encoding="utf-8")
            everything = report + json.dumps(payload, ensure_ascii=False)
            self.assertNotIn("demo-secret-token-123456", everything)
            self.assertNotIn("secret-cookie-value", everything)
            self.assertIn("已知限制", report)
            self.assertIn("接口目录", report)
            bindings = json.loads(
                (run_dir / "object_bindings.json").read_text(encoding="utf-8")
            )
            self.assertEqual(bindings["summary"]["endpoints"], len(payload["endpoints"]))
            self.assertGreater(bindings["summary"]["with_target_entity"], 0)
            history = next(
                api for api in bindings["apis"]
                if api["path_template"] == "/api/items/{itemId}/history"
            )
            self.assertEqual(history["target_entity"], "Item")
            self.assertEqual(history["objects"][0]["fields"][0]["name"], "id")
            self.assertTrue((run_dir / "object_bindings.md").exists())
            states = json.loads((run_dir / "evidence" / "states.json").read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(states), 5)
            interactions = json.loads(
                (run_dir / "evidence" / "interactions.json").read_text(encoding="utf-8")
            )
            self.assertGreaterEqual(len(interactions), 8)
            blocked = json.loads(
                (run_dir / "evidence" / "blocked.json").read_text(encoding="utf-8")
            )
            self.assertIsInstance(blocked, list)


if __name__ == "__main__":
    unittest.main()
