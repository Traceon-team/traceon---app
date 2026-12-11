"""Vercel Python Serverless Function: GET /api/scholar.

SSRF-hardened proxy for TRACEON's 7 scholarly databases:
Europe PMC, PubMed/NCBI (esearch & efetch), PLOS, Semantic Scholar, DOAJ, OpenAlex, Crossref.
Injects optional server-side API keys (NCBI_API_KEY, SEMANTIC_SCHOLAR_API_KEY,
OPENALEX_API_KEY, CONTACT_EMAIL) without ever exposing them to the browser.
"""

from __future__ import annotations

import os
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler
from typing import Callable, Dict, Optional, Tuple

from api._security import (
    SCHOLAR_RATE_LIMITER,
    SCHOLAR_TIMEOUT_SECONDS,
    InMemoryRateLimiter,
    ValidationError,
    build_security_headers,
    error_bytes,
    extract_client_ip,
    is_origin_allowed,
    validate_scholar_url,
)

ScholarFetcher = Callable[[str, Dict[str, str]], Tuple[int, bytes, str]]

class _NoUpstreamRedirects(urllib.request.HTTPRedirectHandler):
    """Do not forward an allow-listed provider request or its credentials to a new URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_SCHOLAR_OPENER = urllib.request.build_opener(_NoUpstreamRedirects)


def _inject_server_credentials(provider: str, target_url: str, accept: str) -> Tuple[str, Dict[str, str]]:
    """Inject server-side scholarly API keys & polite-pool headers without overriding client keys."""
    parsed = urllib.parse.urlsplit(target_url)
    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
    headers: Dict[str, str] = {
        "Accept": accept or "application/json",
        "User-Agent": "TRACEON-Research-Platform/1.0 (https://traceon-app.vercel.app)",
    }

    contact_email = os.environ.get("CONTACT_EMAIL", "").strip()
    if contact_email:
        headers["User-Agent"] = f"TRACEON-Research-Platform/1.0 (mailto:{contact_email})"

    if provider in ("ncbi_esearch", "ncbi_efetch"):
        ncbi_key = os.environ.get("NCBI_API_KEY", "").strip()
        if ncbi_key and "api_key" not in params:
            params["api_key"] = [ncbi_key]
    elif provider == "semanticscholar":
        s2_key = os.environ.get("SEMANTIC_SCHOLAR_API_KEY", "").strip()
        if s2_key:
            headers["x-api-key"] = s2_key
    elif provider == "openalex":
        oa_key = os.environ.get("OPENALEX_API_KEY", "").strip()
        if oa_key and "api_key" not in params:
            params["api_key"] = [oa_key]
        if contact_email and "mailto" not in params:
            params["mailto"] = [contact_email]
    elif provider == "crossref":
        if contact_email and "mailto" not in params:
            params["mailto"] = [contact_email]

    new_query = urllib.parse.urlencode(params, doseq=True)
    final_url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, new_query, ""))
    return final_url, headers


def default_scholar_fetcher(url: str, headers: Dict[str, str]) -> Tuple[int, bytes, str]:
    """Fetch scholarly database response with safe redirect handling."""
    req = urllib.request.Request(url=url, method="GET", headers=headers)
    try:
        with _SCHOLAR_OPENER.open(req, timeout=SCHOLAR_TIMEOUT_SECONDS) as resp:
            content_type = resp.headers.get("Content-Type", "application/json; charset=utf-8")
            return resp.status, resp.read(), content_type
    except urllib.error.HTTPError as err:
        if 300 <= err.code < 400:
            return 502, error_bytes("Scholarly database redirected unexpectedly."), "application/json; charset=utf-8"
        return err.code, error_bytes(f"Scholarly database returned HTTP {err.code}."), "application/json; charset=utf-8"
    except (urllib.error.URLError, TimeoutError):
        return 504, error_bytes("Scholarly database request timed out."), "application/json; charset=utf-8"


def process_scholar_request(
    query_string: str,
    origin: Optional[str],
    client_ip: str,
    accept_header: str = "application/json",
    rate_limiter: Optional[InMemoryRateLimiter] = None,
    fetcher: ScholarFetcher = default_scholar_fetcher,
) -> Tuple[int, bytes, Dict[str, str]]:
    """Pure request processor for GET /api/scholar?url=..."""
    headers = build_security_headers(origin)

    if not is_origin_allowed(origin):
        return 403, error_bytes("Origin not allowed."), headers

    limiter = rate_limiter or SCHOLAR_RATE_LIMITER
    allowed, retry_after = limiter.allow(client_ip)
    if not allowed:
        headers["Retry-After"] = str(retry_after)
        return 429, error_bytes("Too many database queries. Please retry shortly."), headers

    qs = urllib.parse.parse_qs(query_string, keep_blank_values=False)
    target_url = (qs.get("url") or [""])[0].strip()

    try:
        provider, validated_url = validate_scholar_url(target_url)
    except ValidationError as exc:
        return exc.status_code, error_bytes(str(exc)), headers

    safe_accept = "application/xml, text/xml" if "xml" in (accept_header or "").lower() else "application/json"
    final_url, upstream_headers = _inject_server_credentials(provider, validated_url, safe_accept)
    status, body, upstream_ct = fetcher(final_url, upstream_headers)

    # Preserve XML for PubMed efetch, otherwise default to JSON
    resp_ct = "application/xml; charset=utf-8" if "xml" in upstream_ct.lower() else "application/json; charset=utf-8"
    resp_headers = build_security_headers(origin, content_type=resp_ct)
    return status, body, resp_headers


class handler(BaseHTTPRequestHandler):
    def _send_raw(self, status_code: int, body: bytes, extra_headers: Dict[str, str]) -> None:
        self.send_response(status_code)
        for key, value in extra_headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:
        origin = self.headers.get("Origin")
        headers = build_security_headers(origin)
        if not is_origin_allowed(origin):
            self._send_raw(403, error_bytes("Origin not allowed."), headers)
            return
        self.send_response(204)
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()

    def do_GET(self) -> None:
        origin = self.headers.get("Origin")
        parsed = urllib.parse.urlsplit(self.path)
        client_ip = extract_client_ip(self.headers, fallback=self.client_address[0] if self.client_address else "unknown")
        accept = self.headers.get("Accept", "application/json")
        status, body, resp_headers = process_scholar_request(
            query_string=parsed.query,
            origin=origin,
            client_ip=client_ip,
            accept_header=accept,
        )
        self._send_raw(status, body, resp_headers)

    def log_message(self, format: str, *args: object) -> None:
        return
