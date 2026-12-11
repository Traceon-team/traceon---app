"""Exercise the same Groq HTTP handler used by the deployment, without an API key."""
import io
import json
import os
import threading
import unittest
from http.server import HTTPServer
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from api.groq import handler


class FakeGroqResponse(io.BytesIO):
    status = 200


class GroqHttpTests(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/api/groq"

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()

    def send_query(self):
        body = json.dumps({
            "model": "llama-3.1-8b-instant",
            "messages": [{"role": "user", "content": "Find research on forensic ink analysis"}],
        }).encode()
        return urlopen(Request(self.url, data=body, headers={
            "Content-Type": "application/json",
            "Origin": "http://127.0.0.1:8000",
        }), timeout=3)

    def test_query_returns_model_response_via_server(self):
        fixture = {"choices": [{"message": {"content": "Example research finding"}}]}
        with patch.dict(os.environ, {"GROQ_API_KEY": "fake-key", "ALLOWED_ORIGINS": "http://127.0.0.1:8000"}):
            with patch("api.groq.urllib.request.urlopen", return_value=FakeGroqResponse(json.dumps(fixture).encode())) as upstream:
                with self.send_query() as response:
                    self.assertEqual(response.status, 200)
                    self.assertEqual(json.load(response), fixture)
        request = upstream.call_args.args[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer fake-key")
        self.assertEqual(json.loads(request.data)["messages"][0]["content"], "Find research on forensic ink analysis")

    def test_missing_server_key_returns_actionable_error(self):
        with patch.dict(os.environ, {"GROQ_API_KEY": "", "ALLOWED_ORIGINS": "http://127.0.0.1:8000"}):
            with self.assertRaises(HTTPError) as result:
                self.send_query()
        with result.exception as response:
            self.assertEqual(response.code, 503)
            self.assertIn("not configured", json.load(response)["error"]["message"])
