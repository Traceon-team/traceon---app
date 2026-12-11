"""Vercel Python Serverless Function: GET /api/health."""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler
from typing import Dict

from api._security import build_security_headers, error_bytes, is_origin_allowed


def get_health_payload() -> Dict[str, object]:
    """Return health and capability flags without ever exposing secrets."""
    return {
        "ok": True,
        "service": "traceon-backend",
        "groq_configured": bool(os.environ.get("GROQ_API_KEY", "").strip()),
        "scholar_proxy": True,
        "server_keys": {
            "ncbi": bool(os.environ.get("NCBI_API_KEY", "").strip()),
            "semantic_scholar": bool(os.environ.get("SEMANTIC_SCHOLAR_API_KEY", "").strip()),
            "openalex": bool(os.environ.get("OPENALEX_API_KEY", "").strip()),
            "contact_email": bool(os.environ.get("CONTACT_EMAIL", "").strip()),
        },
    }


class handler(BaseHTTPRequestHandler):
    def _send_bytes(self, status_code: int, body: bytes, origin: str | None) -> None:
        self.send_response(status_code)
        for key, value in build_security_headers(origin).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:
        origin = self.headers.get("Origin")
        if not is_origin_allowed(origin):
            self._send_bytes(403, error_bytes("Origin not allowed."), origin)
            return
        self.send_response(204)
        for key, value in build_security_headers(origin).items():
            self.send_header(key, value)
        self.end_headers()

    def do_GET(self) -> None:
        origin = self.headers.get("Origin")
        if not is_origin_allowed(origin):
            self._send_bytes(403, error_bytes("Origin not allowed."), origin)
            return
        body = json.dumps(get_health_payload()).encode("utf-8")
        self._send_bytes(200, body, origin)

    def log_message(self, format: str, *args: object) -> None:
        return
