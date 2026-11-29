import unittest

from engine.src.util import (
    classify_response, extract_operation_name, redact_data, redact_headers,
    redact_text, truncate_text,
)


class RedactionTests(unittest.TestCase):
    def test_redacts_headers_and_nested_fields(self):
        headers = redact_headers({
            "Authorization": "Bearer abcdefghijklmnop",
            "Cookie": "session=secret",
            "Content-Type": "application/json",
        })
        self.assertEqual(headers["Authorization"], "[REDACTED]")
        self.assertEqual(headers["Cookie"], "[REDACTED]")
        self.assertEqual(headers["Content-Type"], "application/json")

        payload = redact_data({
            "user": {"id": "u1", "password": "hunter2"},
            "token": "demo-secret-token-123456",
            "items": [{"access_token": "abc", "name": "ok"}],
        })
        self.assertEqual(payload["user"]["password"], "[REDACTED]")
        self.assertEqual(payload["token"], "[REDACTED]")
        self.assertEqual(payload["items"][0]["access_token"], "[REDACTED]")
        self.assertEqual(payload["items"][0]["name"], "ok")

    def test_redacts_json_string_and_url_query(self):
        text = redact_data('{"password": "abc", "name": "demo"}')
        self.assertIn("[REDACTED]", text)
        url = redact_data("http://example.test/cb?token=secret&ok=1")
        self.assertIn("token=[REDACTED]", url)
        self.assertIn("ok=1", url)

    def test_bearer_and_secret_literals(self):
        text = redact_text("Authorization: Bearer abcdefghijklmnop password=hunter2")
        self.assertNotIn("abcdefghijklmnop", text)
        self.assertNotIn("hunter2", text)

    def test_truncate(self):
        value, truncated = truncate_text("abcdef", 3)
        self.assertTrue(truncated)
        self.assertEqual(value, "abc")


class ClassificationTests(unittest.TestCase):
    def test_api_and_telemetry(self):
        self.assertEqual(classify_response("xhr", "http://a.test/api/x", ""), "api")
        self.assertEqual(classify_response("image", "http://a.test/logo.png", ""), "image")
        self.assertEqual(
            classify_response("other", "https://www.google-analytics.com/collect", ""),
            "telemetry",
        )

    def test_operation_name(self):
        self.assertEqual(
            extract_operation_name("POST", "http://a.test/graphql",
                                   '{"operationName":"GetUser","variables":{}}'),
            "GetUser",
        )
        self.assertEqual(
            extract_operation_name("POST", "http://a.test/graphql",
                                   '{"query":"mutation SaveItem { save { id } }"}'),
            "SaveItem",
        )
        self.assertIsNone(extract_operation_name("GET", "http://a.test/items", None))


if __name__ == "__main__":
    unittest.main()
