import tempfile
import unittest
from pathlib import Path

from engine.src.storage import Storage


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.storage = Storage(Path(self.temp.name) / "run.sqlite")

    def tearDown(self):
        self.storage.close()
        self.temp.cleanup()

    def test_ids_and_assets_deduplicate_by_content(self):
        first, created = self.storage.insert_asset(
            url="http://a.test/app.js", final_url="http://a.test/app.js",
            sha256="abc", content_type="text/javascript", size_bytes=3,
            stored_path="assets/a.js", page_url="http://a.test/", source="browser",
            ref={"url": "http://a.test/app.js"},
        )
        second, created_again = self.storage.insert_asset(
            url="http://a.test/app.js?v=2", final_url="http://a.test/app.js",
            sha256="abc", content_type="text/javascript", size_bytes=3,
            stored_path="assets/a.js", page_url="http://a.test/", source="download",
            ref={"url": "http://a.test/app.js?v=2"},
        )
        self.assertTrue(created)
        self.assertFalse(created_again)
        self.assertEqual(first, second)
        self.assertEqual(len(self.storage.list_assets()), 1)
        self.assertEqual(len(self.storage.list_assets()[0]["refs_json"]), 2)

    def test_request_response_and_state_roundtrip(self):
        request_id = self.storage.start_request({
            "method": "POST", "url": "http://a.test/api/items",
            "resource_type": "fetch", "classification": "api",
            "headers": {"Content-Type": "application/json"},
            "post_data": '{"name":"demo"}', "api_candidate": True,
        })
        response_id = self.storage.add_response({
            "request_id": request_id, "status": 201,
            "headers": {"Content-Type": "application/json"},
            "content_type": "application/json",
        })
        self.storage.set_response_body(
            request_id=request_id, body_path="evidence/responses/r.json",
            body_bytes=10, captured_bytes=10, truncated=False,
            body_sha256="x", content_kind="json", body_text='{"id":"1"}',
        )
        self.storage.finish_request(request_id)
        requests = self.storage.list_requests()
        responses = self.storage.list_responses()
        self.assertEqual(requests[0]["id"], request_id)
        self.assertEqual(responses[0]["id"], response_id)
        self.assertEqual(responses[0]["body_text"], '{"id":"1"}')
        self.assertIsNotNone(requests[0]["finished_at"])

        state_id = self.storage.add_page_state({
            "fingerprint": "f1", "url": "http://a.test/", "title": "home",
            "identity": "default", "summary": {"headings": ["Home"]},
            "path": [], "dialog_names": [], "element_count": 3,
        })
        found = self.storage.find_state_by_fingerprint("f1")
        self.assertEqual(found["id"], state_id)
        self.assertEqual(found["summary_json"]["headings"], ["Home"])

    def test_endpoint_upsert_is_idempotent(self):
        data = {
            "endpoint_key": "http://a.test|GET|/api/items|",
            "method": "GET", "origin": "http://a.test",
            "path_template": "/api/items",
            "discovery_sources": ["static"],
            "callsites": ["cs_0001"], "request_variants": [],
            "action_refs": [], "evidence_refs": [], "unresolved": [],
            "status": {"static_candidate": True},
        }
        first = self.storage.upsert_endpoint(data)
        second = self.storage.upsert_endpoint({**data, "callsites": ["cs_0002"]})
        self.assertEqual(first, second)
        rows = self.storage.list_endpoints()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["callsites_json"], ["cs_0002"])


if __name__ == "__main__":
    unittest.main()
