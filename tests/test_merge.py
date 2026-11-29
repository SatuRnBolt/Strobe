import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from engine.src.merge import build_endpoints
from engine.src.storage import Storage


def make_config():
    return SimpleNamespace(target=SimpleNamespace(
        start_url="http://demo.test/",
        allowed_origins=["http://demo.test"],
    ))


class MergeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.storage = Storage(Path(self.temp.name) / "run.sqlite")
        self.config = make_config()

    def tearDown(self):
        self.storage.close()
        self.temp.cleanup()

    def add_call(self, method, path, *, origin="http://demo.test", discovery="static",
                 conditions=None, params=None, body=None):
        return self.storage.add_callsite({
            "source_url": origin + "/static/app.js",
            "kind": "client",
            "method": method,
            "path_template": path,
            "path_raw": path,
            "origin": origin,
            "line": 10,
            "quote": f"{method} {path}",
            "conditions": conditions or [],
            "param_sources": params or [],
            "body_fields": body or [],
            "unresolved": [],
            "discovery": discovery,
            "confidence": "static_ast" if discovery == "static" else discovery,
        })

    def add_request(self, method, url, *, body=None, status=200, content_type="application/json",
                    operation=None, resource_type="xhr", body_text='{"items":[{"id":"1"}]}'):
        request_id = self.storage.start_request({
            "method": method, "url": url, "resource_type": resource_type,
            "classification": "api", "headers": {"content-type": content_type},
            "post_data": body, "operation_name": operation, "api_candidate": True,
            "page_ref": "page_1",
        })
        self.storage.add_response({
            "request_id": request_id, "status": status,
            "headers": {"Content-Type": content_type},
            "content_type": content_type, "body_text": body_text,
        })
        return request_id

    def test_static_and_dynamic_merge_with_variants(self):
        self.add_call("GET", "/api/items/{id}")
        self.add_call("POST", "/api/items")
        self.add_request("GET", "http://demo.test/api/items/it_001")
        self.add_request("POST", "http://demo.test/api/items",
                         body='{"name": "demo", "marker": "run-1"}')
        result = build_endpoints(self.storage, self.config)
        by_key = {(item["method"], item["path_template"]): item for item in result.endpoints}
        self.assertEqual(len(result.endpoints), 2)
        get = by_key[("GET", "/api/items/{id}")]
        self.assertEqual(get["discovery_sources"], ["dynamic", "static"])
        self.assertTrue(get["status"]["request_sent"])
        self.assertEqual(get["status"]["request_count"], 1)
        post = by_key[("POST", "/api/items")]
        self.assertEqual(post["request_variants"][0]["body_fields"], ["name", "marker"])
        self.assertIn("name", post["request_variants"][0]["body_fields"])
        self.assertEqual(post["request_variants"][0]["status_codes"], {"200": 1})

    def test_numeric_ids_need_repeated_observations(self):
        self.add_request("GET", "http://demo.test/api/orders/1001")
        self.add_request("GET", "http://demo.test/api/orders/1002")
        self.add_request("GET", "http://demo.test/api/tickets/1")
        self.add_request("GET", "http://demo.test/api/v1/config")
        result = build_endpoints(self.storage, self.config)
        paths = {(item["method"], item["path_template"]) for item in result.endpoints}
        self.assertIn(("GET", "/api/orders/{id}"), paths)
        self.assertIn(("GET", "/api/tickets/1"), paths)
        self.assertIn(("GET", "/api/v1/config"), paths)
        single = next(item for item in result.endpoints if item["path_template"] == "/api/tickets/1")
        self.assertTrue(any("numeric path segment" in item for item in single["unresolved"]))

    def test_query_and_body_shapes_are_separate_variants(self):
        self.add_request("GET", "http://demo.test/api/search?q=a")
        self.add_request("GET", "http://demo.test/api/search?q=b")
        self.add_request("POST", "http://demo.test/api/search", body='{"name":"a"}')
        self.add_request("POST", "http://demo.test/api/search", body='{"other":1}')
        result = build_endpoints(self.storage, self.config)
        get = next(item for item in result.endpoints if item["method"] == "GET")
        post = next(item for item in result.endpoints if item["method"] == "POST")
        self.assertEqual(get["request_variants"][0]["request_count"], 2)
        self.assertEqual(len(post["request_variants"]), 2)

    def test_internal_wrapper_calls_are_not_endpoints(self):
        self.add_call("GET", "/api{path}", discovery="internal")
        self.add_call("GET", "/api/session")
        result = build_endpoints(self.storage, self.config)
        paths = {item["path_template"] for item in result.endpoints}
        self.assertNotIn("/api{path}", paths)
        self.assertIn("/api/session", paths)
        self.assertTrue(result.unresolved_callsites)

    def test_graphql_operations_stay_separate(self):
        self.add_request("POST", "http://demo.test/graphql",
                         body='{"operationName":"GetUser","variables":{}}', operation="GetUser")
        self.add_request("POST", "http://demo.test/graphql",
                         body='{"operationName":"SaveItem","variables":{}}', operation="SaveItem")
        result = build_endpoints(self.storage, self.config)
        self.assertEqual(len(result.endpoints), 2)
        self.assertEqual({item["operation_name"] for item in result.endpoints},
                         {"GetUser", "SaveItem"})

    def test_unknown_static_method_is_enriched_by_observation(self):
        self.add_call(None, "/api/unknown")
        self.add_request("GET", "http://demo.test/api/unknown")
        result = build_endpoints(self.storage, self.config)
        self.assertEqual(len(result.endpoints), 1)
        self.assertEqual(result.endpoints[0]["method"], "GET")
        self.assertEqual(result.endpoints[0]["discovery_sources"], ["dynamic", "static"])


if __name__ == "__main__":
    unittest.main()
