"""Vercel Python Serverless Function: POST /api/groq."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler
from typing import Any, Callable, Dict, Optional, Tuple

from api._security import (
    GROQ_RATE_LIMITER,
    GROQ_UPSTREAM_URL,
    MAX_BODY_BYTES,
    UPSTREAM_TIMEOUT_SECONDS,
    InMemoryRateLimiter,
    ValidationError,
    build_security_headers,
    error_bytes,
    extract_client_ip,
    is_origin_allowed,
    validate_groq_payload,
)

UpstreamFetcher = Callable[[Dict[str, Any], str], Tuple[int, bytes]]


def default_groq_fetcher(payload: Dict[str, Any], api_key: str) -> Tuple[int, bytes]:
    """Forward sanitized payload to the hardcoded Groq Chat Completions endpoint."""
    encoded = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url=GROQ_UPSTREAM_URL,
        data=encoded,
        method="POST",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "TRACEON-Backend/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=UPSTREAM_TIMEOUT_SECONDS) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        upstream_status = err.code
        if upstream_status == 401 or upstream_status == 403:
            msg = "Server Groq API key was rejected by Groq."
        elif upstream_status == 429:
            msg = "Groq rate limit reached. Please retry shortly."
        elif upstream_status == 400:
            # Surface safe schema/model error hint without leaking secrets
            msg = "Groq rejected the request format or model."
            try:
                raw_err = json.loads(err.read().decode("utf-8", errors="ignore"))
                err_msg = str((raw_err.get("error") or {}).get("message", ""))[:180]
                if err_msg and "gsk_" not in err_msg:
                    msg = err_msg
            except Exception:
                pass
        elif 400 < upstream_status < 500:
            msg = f"Groq request failed (HTTP {upstream_status})."
        else:
            msg = "Groq AI service is temporarily unavailable."
        return upstream_status, error_bytes(msg)
    except (urllib.error.URLError, TimeoutError):
        return 504, error_bytes("Groq AI request timed out or could not be reached.")


def process_groq_request(
    raw_body: bytes,
    origin: Optional[str],
    client_ip: str,
    api_key: Optional[str] = None,
    rate_limiter: Optional[InMemoryRateLimiter] = None,
    fetcher: UpstreamFetcher = default_groq_fetcher,
) -> Tuple[int, bytes, Dict[str, str]]:
    """Pure request processor for POST /api/groq."""
    headers = build_security_headers(origin)

    if not is_origin_allowed(origin):
        return 403, error_bytes("Origin not allowed."), headers

    limiter = rate_limiter or GROQ_RATE_LIMITER
    allowed, retry_after = limiter.allow(client_ip)
    if not allowed:
        headers["Retry-After"] = str(retry_after)
        return 429, error_bytes("Too many AI requests. Please wait a moment and retry."), headers

    resolved_key = (api_key if api_key is not None else os.environ.get("GROQ_API_KEY", "")).strip()
    if not resolved_key:
        return 503, error_bytes("GROQ_API_KEY is not configured on the Vercel server."), headers

    try:
        sanitized = validate_groq_payload(raw_body)
    except ValidationError as exc:
        return exc.status_code, error_bytes(str(exc)), headers

    status, response_bytes = fetcher(sanitized, resolved_key)
    return status, response_bytes, headers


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

    def do_POST(self) -> None:
        origin = self.headers.get("Origin")
        headers = build_security_headers(origin)

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_raw(400, error_bytes("Invalid Content-Length header."), headers)
            return

        if content_length > MAX_BODY_BYTES:
            self._send_raw(413, error_bytes("Request payload exceeds maximum allowed size."), headers)
            return

        raw_body = self.rfile.read(content_length) if content_length > 0 else b""
        client_ip = extract_client_ip(self.headers, fallback=self.client_address[0] if self.client_address else "unknown")
        status, body, resp_headers = process_groq_request(
            raw_body=raw_body,
            origin=origin,
            client_ip=client_ip,
        )
        self._send_raw(status, body, resp_headers)

    def log_message(self, format: str, *args: object) -> None:
        return
