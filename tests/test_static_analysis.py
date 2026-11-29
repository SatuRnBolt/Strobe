import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "engine" / "js-analysis" / "index.mjs"
APP = ROOT / "engine" / "tests" / "fixtures" / "site" / "static" / "app.js"
ITEMS = ROOT / "engine" / "tests" / "fixtures" / "site" / "static" / "items.js"


def run_helper(files):
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        manifest = temp / "manifest.json"
        out = temp / "out.json"
        manifest.write_text(json.dumps({"files": files}), encoding="utf-8")
        process = subprocess.run(
            ["node", str(HELPER), "--manifest", str(manifest), "--out", str(out)],
            capture_output=True, text=True, timeout=60,
        )
        if process.returncode == 3:
            raise unittest.SkipTest("Babel parser is not installed")
        if process.returncode != 0:
            raise AssertionError(process.stderr or process.stdout)
        return json.loads(out.read_text(encoding="utf-8"))


class AstHelperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        result = run_helper([
            {"path": str(APP), "url": "http://demo.test/static/app.js"},
            {"path": str(ITEMS), "url": "http://demo.test/static/items.js"},
        ])
        cls.files = {item["url"]: item for item in result["files"]}

    def test_wrapper_is_discovered(self):
        app = self.files["http://demo.test/static/app.js"]
        names = [wrapper["name"] for wrapper in app["wrappers"]]
        self.assertIn("apiRequest", names)
        wrapper = next(item for item in app["wrappers"] if item["name"] == "apiRequest")
        self.assertEqual(wrapper["method"], "{method}")
        self.assertEqual(wrapper["calls"][0]["path_template"], "/api{path}")

    def test_wrapper_call_resolves_method_and_path(self):
        app = self.files["http://demo.test/static/app.js"]
        calls = {(call["line"], call.get("path_template")) for call in app["callsites"]
                 if call["kind"] == "wrapper_call"}
        self.assertIn((21, "/api/session/bootstrap"), calls)
        self.assertIn((90, "/api/items"), calls)
        by_path = {call.get("path_template"): call for call in app["callsites"]}
        self.assertEqual(by_path["/api/items"]["method"], "GET")

    def test_dynamic_path_and_post_body(self):
        items = self.files["http://demo.test/static/items.js"]
        calls = {call.get("path_template"): call for call in items["callsites"]}
        self.assertIn("/api/items/{itemId}/history", calls)
        self.assertIn("/api/items/{itemId}/update", calls)
        create = calls["/api/items"]
        self.assertEqual(create["method"], "POST")
        fields = {field["name"] for field in create["body_fields"]}
        self.assertIn("name", fields)
        self.assertIn("marker", fields)

    def test_fetches_are_marked_as_request_calls(self):
        app = self.files["http://demo.test/static/app.js"]
        health = [call for call in app["callsites"] if call.get("path_template") == "/api/health"]
        self.assertEqual(len(health), 1)
        self.assertEqual(health[0]["method"], "GET")


if __name__ == "__main__":
    unittest.main()
