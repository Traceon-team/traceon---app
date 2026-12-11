"""Contract checks for the scholarly proxy's outbound request handling."""
import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from api.scholar import _SCHOLAR_OPENER, default_scholar_fetcher


class ScholarTransportTests(unittest.TestCase):
    def test_provider_redirect_is_not_followed_or_forwarded(self):
        url = "https://api.openalex.org/works"
        redirect = HTTPError(url, 302, "Found", {}, None)
        with patch.object(_SCHOLAR_OPENER, "open", side_effect=redirect) as upstream:
            status, body, content_type = default_scholar_fetcher(url, {"Accept": "application/json"})
        self.assertEqual(upstream.call_count, 1)
        self.assertEqual(status, 502)
        self.assertEqual(content_type.split(";")[0], "application/json")
        self.assertIn("redirected unexpectedly", json.loads(body)["error"]["message"])
        handler = next(h for h in _SCHOLAR_OPENER.handlers if type(h).__name__ == "_NoUpstreamRedirects")
        self.assertIsNone(handler.redirect_request(None, None, 302, "", {}, "https://api.crossref.org/works"))
