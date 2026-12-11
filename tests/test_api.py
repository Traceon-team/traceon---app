"""Unit & integration tests for TRACEON Python Vercel backend and patched index.html."""

from __future__ import annotations

import json
import os
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import patch

from api._security import (
    ALLOWED_MODELS,
    MAX_BODY_BYTES,
    InMemoryRateLimiter,
    ValidationError,
    is_origin_allowed,
    validate_groq_payload,
    validate_scholar_url,
)
from api.groq import process_groq_request
from api.health import get_health_payload
from api.scholar import process_scholar_request


class SecurityValidationTests(unittest.TestCase):
    def test_all_ui_models_are_allowed(self) -> None:
        for model in ("openai/gpt-oss-120b", "llama-3.3-70b-versatile", "qwen/qwen3-32b", "allam-2-7b"):
            self.assertIn(model, ALLOWED_MODELS)
            raw = json.dumps({
                "model": model,
                "messages": [{"role": "user", "content": "Test"}],
            }).encode("utf-8")
            sanitized = validate_groq_payload(raw)
            self.assertEqual(sanitized["model"], model)

    def test_valid_payload_sanitized_and_extra_fields_stripped(self) -> None:
        raw = json.dumps({
            "model": "llama-3.3-70b-versatile",
            "messages": [{"role": "user", "content": "Find forensic gaps"}],
            "temperature": 2.5,
            "max_tokens": 99999,
            "response_format": {"type": "json_object"},
            "evil_field": "should_be_removed",
        }).encode("utf-8")

        result = validate_groq_payload(raw)
        self.assertEqual(result["temperature"], 1.0)
        self.assertEqual(result["max_completion_tokens"], 6000)
        self.assertEqual(result["response_format"], {"type": "json_object"})
        self.assertNotIn("evil_field", result)

    def test_disallowed_model_rejected(self) -> None:
        raw = json.dumps({
            "model": "unapproved-model",
            "messages": [{"role": "user", "content": "hello"}],
        }).encode("utf-8")
        with self.assertRaises(ValidationError) as ctx:
            validate_groq_payload(raw)
        self.assertEqual(ctx.exception.status_code, 400)

    def test_oversized_payload_rejected_with_413(self) -> None:
        raw = b"x" * (MAX_BODY_BYTES + 1)
        with self.assertRaises(ValidationError) as ctx:
            validate_groq_payload(raw)
        self.assertEqual(ctx.exception.status_code, 413)

    def test_origin_allowlist_blocks_untrusted_origin(self) -> None:
        self.assertTrue(is_origin_allowed("https://traceon-app.vercel.app"))
        self.assertTrue(is_origin_allowed(None))
        self.assertFalse(is_origin_allowed("https://evil.example.com"))

    def test_scholar_ssrf_allowlist(self) -> None:
        approved = [
            ("europepmc", "https://www.ebi.ac.uk/europepmc/webservices/rest/search?query=dna"),
            ("ncbi_esearch", "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi?db=pubmed&term=dna"),
            ("ncbi_efetch", "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/efetch.fcgi?db=pubmed&id=123"),
            ("plos", "https://api.plos.org/search?q=dna"),
            ("semanticscholar", "https://api.semanticscholar.org/graph/v1/paper/search?query=dna"),
            ("doaj", "https://doaj.org/api/search/articles/forensic%20dna?pageSize=20"),
            ("openalex", "https://api.openalex.org/works?search=dna"),
            ("crossref", "https://api.crossref.org/works?query.bibliographic=dna"),
        ]
        for expected_provider, url in approved:
            provider, _ = validate_scholar_url(url)
            self.assertEqual(provider, expected_provider)

        blocked = [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8000/api/health",
            "https://evil.example.com/works",
            "https://api.openalex.org/works/../../admin",
            "https://doaj.org/api/search/articles/",
        ]
        for bad_url in blocked:
            with self.assertRaises(ValidationError):
                validate_scholar_url(bad_url)


class EndpointBehaviorTests(unittest.TestCase):
    def test_health_reports_status_without_exposing_secrets(self) -> None:
        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_secret_12345678901234567890", "NCBI_API_KEY": "ncbi_secret"}, clear=False):
            payload = get_health_payload()
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["groq_configured"])
        self.assertTrue(payload["scholar_proxy"])
        self.assertTrue(payload["server_keys"]["ncbi"])
        dumped = json.dumps(payload)
        self.assertNotIn("gsk_secret", dumped)
        self.assertNotIn("ncbi_secret", dumped)

    def test_groq_error_shape_matches_index_html(self) -> None:
        status, body, _ = process_groq_request(
            raw_body=b"{}",
            origin="https://traceon-app.vercel.app",
            client_ip="1.2.3.4",
            api_key="",
            rate_limiter=InMemoryRateLimiter(5, 60),
        )
        self.assertEqual(status, 503)
        parsed = json.loads(body.decode("utf-8"))
        self.assertIn("message", parsed["error"])
        self.assertIn("message", parsed)

    def test_groq_rate_limits_excessive_requests(self) -> None:
        limiter = InMemoryRateLimiter(max_requests=2, window_seconds=60)
        raw = json.dumps({
            "model": "qwen/qwen3-32b",
            "messages": [{"role": "user", "content": "test"}],
        }).encode("utf-8")
        fake_fetcher = lambda payload, key: (200, b'{"choices":[{"message":{"content":"ok"}}]}')

        s1, _, _ = process_groq_request(raw, "https://traceon-app.vercel.app", "9.9.9.9", "gsk_test", limiter, fake_fetcher)
        s2, _, _ = process_groq_request(raw, "https://traceon-app.vercel.app", "9.9.9.9", "gsk_test", limiter, fake_fetcher)
        s3, _, headers3 = process_groq_request(raw, "https://traceon-app.vercel.app", "9.9.9.9", "gsk_test", limiter, fake_fetcher)

        self.assertEqual((s1, s2, s3), (200, 200, 429))
        self.assertIn("Retry-After", headers3)

    def test_scholar_injects_server_keys_and_preserves_xml(self) -> None:
        captured = {}

        def fake_scholar(url, headers):
            captured["url"] = url
            captured["headers"] = headers
            return 200, b"<PubmedArticleSet></PubmedArticleSet>", "application/xml"

        target = "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/efetch.fcgi?db=pubmed&id=123&retmode=xml"
        qs = urllib.parse.urlencode({"url": target})
        with patch.dict(os.environ, {"NCBI_API_KEY": "server_ncbi_key"}, clear=False):
            status, body, headers = process_scholar_request(
                query_string=qs,
                origin="https://traceon-app.vercel.app",
                client_ip="7.7.7.7",
                accept_header="application/xml, text/xml",
                rate_limiter=InMemoryRateLimiter(10, 60),
                fetcher=fake_scholar,
            )
        self.assertEqual(status, 200)
        self.assertIn("api_key=server_ncbi_key", captured["url"])
        self.assertIn("application/xml", headers["Content-Type"])
        self.assertIn(b"PubmedArticleSet", body)

    def test_index_html_patches_verified(self) -> None:
        html = Path("index.html").read_text(encoding="utf-8")
        self.assertNotIn("https://https://api.groq.com", html)
        self.assertIn('const GROQ_CHAT_ENDPOINT = "https://api.groq.com/openai/v1/chat/completions";', html)
        self.assertNotIn('Promise.resolve({ ok: true, reason: "served" })', html)
        self.assertIn("window.TRACEON_SCHOLAR_PROXY", html)


if __name__ == "__main__":
    unittest.main()
