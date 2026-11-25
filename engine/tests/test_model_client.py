import asyncio
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

from engine.src.model_client import ModelClient, ModelError
from engine.src.storage import Storage


class Handler(BaseHTTPRequestHandler):
    replies: list[str] = []
    requests: list[dict] = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(length))
        Handler.requests.append(payload)
        content = Handler.replies.pop(0) if Handler.replies else "{}"
        result = {
            "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7},
        }
        body = json.dumps(result).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ModelClientTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        Handler.replies = []
        Handler.requests = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.temp = tempfile.TemporaryDirectory()
        self.run_dir = Path(self.temp.name)
        self.storage = Storage(self.run_dir / "run.sqlite")
        self.config = SimpleNamespace(
            budget=SimpleNamespace(max_model_calls=10),
            model=SimpleNamespace(
                enabled=True,
                endpoint=f"http://127.0.0.1:{self.server.server_address[1]}/v1/chat/completions",
                model="test-model", api_key="test-key", api_key_env="TEST_KEY",
                timeout_seconds=10, temperature=0, max_calls=10,
            ),
        )

    def tearDown(self):
        self.storage.close()
        self.temp.cleanup()
        self.server.shutdown()
        self.server.server_close()

    async def test_completion_logs_and_redacts(self):
        Handler.replies = ['{"ok": true, "nested": {"value": 1}}']
        client = ModelClient(
            self.config, run_dir=self.run_dir, secrets=["secret-value"], storage=self.storage,
            log=lambda *args: None,
        )
        result = await client.complete_json(
            system="system prompt", payload={"token": "secret-value", "x": 1}, purpose="test",
        )
        self.assertEqual(result["ok"], True)
        self.assertEqual(client.calls, 1)
        self.assertEqual(client.usage["total_tokens"], 7)
        log_text = (self.run_dir / "evidence" / "model_calls" / "call_001_request.json").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("secret-value", log_text)
        self.assertIn("[REDACTED]", log_text)
        self.assertEqual(len(Handler.requests), 1)

    async def test_retry_on_invalid_json(self):
        Handler.replies = ["not-json", '{"ok": true}']
        client = ModelClient(
            self.config, run_dir=self.run_dir, secrets=[], storage=self.storage,
            log=lambda *args: None,
        )
        result = await client.complete_json(system="s", payload={}, purpose="retry")
        self.assertEqual(result["ok"], True)
        self.assertEqual(client.calls, 1)
        self.assertEqual(len(Handler.requests), 2)
        self.assertIn("format_error", Handler.requests[1]["messages"][1]["content"])

    async def test_budget_is_enforced(self):
        Handler.replies = ['{"ok": true}']
        client = ModelClient(
            self.config, run_dir=self.run_dir, secrets=[], storage=self.storage,
            log=lambda *args: None,
        )
        client.max_calls = 1
        await client.complete_json(system="s", payload={}, purpose="one")
        with self.assertRaises(ModelError):
            await client.complete_json(system="s", payload={}, purpose="two")


if __name__ == "__main__":
    unittest.main()
