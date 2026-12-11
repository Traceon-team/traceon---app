"""Local development server (http://127.0.0.1:8000) serving index.html + /api/health + /api/groq + /api/scholar."""

from __future__ import annotations

import json
import os
import urllib.parse
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path

from api._security import MAX_BODY_BYTES, build_security_headers, error_bytes, extract_client_ip, is_origin_allowed
from api.groq import process_groq_request
from api.health import get_health_payload
from api.scholar import process_scholar_request


def _load_dotenv(env_path: Path) -> None:
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


class LocalDevHandler(SimpleHTTPRequestHandler):
    def _send_bytes(self, status_code: int, body: bytes, headers: dict[str, str]) -> None:
        self.send_response(status_code)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if path in ("/api/health", "/api/groq", "/api/scholar"):
            origin = self.headers.get("Origin")
            headers = build_security_headers(origin)
            if not is_origin_allowed(origin):
                self._send_bytes(403, error_bytes("Origin not allowed."), headers)
                return
            self.send_response(204)
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            return
        self.send_error(405)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        origin = self.headers.get("Origin")
        if parsed.path == "/api/health":
            headers = build_security_headers(origin)
            if not is_origin_allowed(origin):
                self._send_bytes(403, error_bytes("Origin not allowed."), headers)
                return
            self._send_bytes(200, json.dumps(get_health_payload()).encode("utf-8"), headers)
            return
        if parsed.path == "/api/scholar":
            client_ip = extract_client_ip(self.headers, fallback=self.client_address[0])
            accept = self.headers.get("Accept", "application/json")
            status, body, resp_headers = process_scholar_request(
                query_string=parsed.query,
                origin=origin,
                client_ip=client_ip,
                accept_header=accept,
            )
            self._send_bytes(status, body, resp_headers)
            return
        super().do_GET()

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != "/api/groq":
            self.send_error(404)
            return
        origin = self.headers.get("Origin")
        headers = build_security_headers(origin)
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_bytes(400, error_bytes("Invalid Content-Length."), headers)
            return
        if length > MAX_BODY_BYTES:
            self._send_bytes(413, error_bytes("Payload too large."), headers)
            return
        raw_body = self.rfile.read(length) if length > 0 else b""
        client_ip = extract_client_ip(self.headers, fallback=self.client_address[0])
        status, body, resp_headers = process_groq_request(raw_body=raw_body, origin=origin, client_ip=client_ip)
        self._send_bytes(status, body, resp_headers)


if __name__ == "__main__":
    _load_dotenv(Path(".env"))
    host = "127.0.0.1"
    port = int(os.environ.get("PORT", "8000"))
    print(f"TRACEON local server running at http://{host}:{port}")
    HTTPServer((host, port), LocalDevHandler).serve_forever()
