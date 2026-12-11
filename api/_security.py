"""Shared security, validation, CORS, SSRF allow-list, and rate-limiting helpers for TRACEON."""

from __future__ import annotations

import json
import os
import time
import urllib.parse
from collections import deque
from typing import Any, Dict, List, Optional, Tuple

GROQ_UPSTREAM_URL = "https://api.groq.com/openai/v1/chat/completions"
MAX_BODY_BYTES = 120_000  # 120 KB (supports manuscript reviews + literature context)
MAX_MESSAGES = 20
MAX_SINGLE_MESSAGE_CHARS = 45_000
MAX_TOTAL_MESSAGE_CHARS = 90_000
MAX_TOKENS_CAP = 6000
DEFAULT_MAX_TOKENS = 2600
UPSTREAM_TIMEOUT_SECONDS = 52
SCHOLAR_TIMEOUT_SECONDS = 25

# Exact models exposed in index.html (#groqModel) + safe fast fallback
ALLOWED_MODELS = frozenset({
    "openai/gpt-oss-120b",
    "llama-3.3-70b-versatile",
    "qwen/qwen3-32b",
    "allam-2-7b",
    "llama-3.1-8b-instant",
})

ALLOWED_ROLES = frozenset({"system", "user", "assistant"})

# Strict SSRF allow-list: only the 7 scholarly databases used by TRACEON
ALLOWED_SCHOLAR_PREFIXES: Dict[str, str] = {
    "europepmc": "https://www.ebi.ac.uk/europepmc/webservices/rest/search",
    "ncbi_esearch": "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi",
    "ncbi_efetch": "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/efetch.fcgi",
    "plos": "https://api.plos.org/search",
    "semanticscholar": "https://api.semanticscholar.org/graph/v1/paper/search",
    "doaj": "https://doaj.org/api/search/articles/",
    "openalex": "https://api.openalex.org/works",
    "crossref": "https://api.crossref.org/works",
}

DEFAULT_ALLOWED_ORIGINS = (
    "https://traceon-app.vercel.app",
    "http://127.0.0.1:8000",
    "http://localhost:8000",
)


def error_bytes(message: str) -> bytes:
    """Build JSON error payload compatible with index.html (reads error.message or message)."""
    return json.dumps({"error": {"message": message}, "message": message}).encode("utf-8")


def get_allowed_origins() -> set[str]:
    """Build the CORS origin allow-list from environment and Vercel metadata."""
    raw = os.environ.get("ALLOWED_ORIGINS", "")
    origins = {o.strip().rstrip("/") for o in raw.split(",") if o.strip()}
    if not origins:
        origins = set(DEFAULT_ALLOWED_ORIGINS)

    for env_key in ("VERCEL_URL", "VERCEL_PROJECT_PRODUCTION_URL"):
        vercel_host = os.environ.get(env_key, "").strip()
        if vercel_host:
            if not vercel_host.startswith("http"):
                vercel_host = f"https://{vercel_host}"
            origins.add(vercel_host.rstrip("/"))
    return origins


def is_origin_allowed(origin: Optional[str]) -> bool:
    """Allow same-origin requests without Origin header, or allow-listed browser origins."""
    if not origin:
        return True
    normalized = origin.strip().rstrip("/")
    return normalized in get_allowed_origins()


def build_security_headers(origin: Optional[str], content_type: str = "application/json; charset=utf-8") -> Dict[str, str]:
    """Return strict security and CORS headers."""
    headers = {
        "Content-Type": content_type,
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Vary": "Origin",
    }
    if origin and is_origin_allowed(origin):
        headers["Access-Control-Allow-Origin"] = origin.strip().rstrip("/")
        headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        headers["Access-Control-Allow-Headers"] = "Content-Type, Accept"
        headers["Access-Control-Max-Age"] = "600"
    return headers


class ValidationError(ValueError):
    """Raised when client input fails boundary validation."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def validate_groq_payload(raw_body: bytes) -> Dict[str, Any]:
    """Validate and sanitize incoming JSON payload for Groq chat completions."""
    if not raw_body:
        raise ValidationError("Request body is required.", 400)
    if len(raw_body) > MAX_BODY_BYTES:
        raise ValidationError("Request payload exceeds maximum allowed size.", 413)

    try:
        data = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError("Invalid JSON payload.", 400) from exc

    if not isinstance(data, dict):
        raise ValidationError("JSON body must be an object.", 400)

    model = data.get("model", "openai/gpt-oss-120b")
    if not isinstance(model, str) or model not in ALLOWED_MODELS:
        raise ValidationError(
            f"Unsupported model '{model}'. Allowed: {', '.join(sorted(ALLOWED_MODELS))}.",
            400,
        )

    messages = data.get("messages")
    if not isinstance(messages, list) or not (1 <= len(messages) <= MAX_MESSAGES):
        raise ValidationError(
            f"'messages' must be a non-empty list with at most {MAX_MESSAGES} items.",
            400,
        )

    sanitized_messages: List[Dict[str, str]] = []
    total_chars = 0
    for idx, msg in enumerate(messages):
        if not isinstance(msg, dict):
            raise ValidationError(f"Message at index {idx} must be an object.", 400)
        role = msg.get("role")
        content = msg.get("content")
        if role not in ALLOWED_ROLES:
            raise ValidationError(f"Invalid role at index {idx}.", 400)
        if not isinstance(content, str) or not content.strip():
            raise ValidationError(f"Message content at index {idx} must be a non-empty string.", 400)
        if len(content) > MAX_SINGLE_MESSAGE_CHARS:
            raise ValidationError(f"Message at index {idx} exceeds character limit.", 413)
        total_chars += len(content)
        if total_chars > MAX_TOTAL_MESSAGE_CHARS:
            raise ValidationError("Total message content exceeds maximum allowed length.", 413)
        sanitized_messages.append({"role": role, "content": content})

    raw_temp = data.get("temperature", 0.15)
    try:
        temperature = float(raw_temp)
    except (TypeError, ValueError) as exc:
        raise ValidationError("'temperature' must be a number.", 400) from exc
    temperature = max(0.0, min(1.0, temperature))

    raw_max_tokens = data.get("max_completion_tokens", data.get("max_tokens", DEFAULT_MAX_TOKENS))
    try:
        max_tokens = int(raw_max_tokens)
    except (TypeError, ValueError) as exc:
        raise ValidationError("'max_tokens' must be an integer.", 400) from exc
    max_tokens = max(1, min(MAX_TOKENS_CAP, max_tokens))

    sanitized: Dict[str, Any] = {
        "model": model,
        "messages": sanitized_messages,
        "temperature": temperature,
        "max_completion_tokens": max_tokens,
    }

    response_format = data.get("response_format")
    if response_format is not None:
        if isinstance(response_format, dict) and response_format.get("type") == "json_object":
            sanitized["response_format"] = {"type": "json_object"}
        else:
            raise ValidationError("Only response_format={'type': 'json_object'} is supported.", 400)

    return sanitized


def validate_scholar_url(target_url: str) -> Tuple[str, str]:
    """Validate target URL against the strict 7-database SSRF allow-list.

    Returns (provider_key, validated_url).
    """
    if not target_url or len(target_url) > 4096:
        raise ValidationError("Missing or overly long target URL.", 400)

    parsed = urllib.parse.urlsplit(target_url)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise ValidationError("Only clean HTTPS scholarly API URLs are permitted.", 400)

    # Reject path traversal segments
    if ".." in parsed.path or "\\" in parsed.path:
        raise ValidationError("Invalid URL path.", 400)

    normalized_base = f"https://{parsed.netloc.lower()}{parsed.path}"
    for provider, allowed_prefix in ALLOWED_SCHOLAR_PREFIXES.items():
        if provider == "doaj":
            if normalized_base.startswith(allowed_prefix) and len(normalized_base) > len(allowed_prefix):
                return provider, target_url
        else:
            if normalized_base == allowed_prefix:
                return provider, target_url

    raise ValidationError("Target URL is not in the approved scholarly database allow-list.", 403)


class InMemoryRateLimiter:
    """Lightweight per-IP sliding-window rate limiter (best-effort on serverless)."""

    def __init__(self, max_requests: int = 25, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: Dict[str, deque[float]] = {}

    def allow(self, client_key: str, now: Optional[float] = None) -> Tuple[bool, int]:
        current = time.monotonic() if now is None else now
        bucket = self._hits.setdefault(client_key, deque())
        cutoff = current - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_requests:
            retry_after = max(1, int(self.window_seconds - (current - bucket[0])))
            return False, retry_after
        bucket.append(current)
        return True, 0


GROQ_RATE_LIMITER = InMemoryRateLimiter(
    max_requests=int(os.environ.get("RATE_LIMIT_MAX_REQUESTS", "25")),
    window_seconds=int(os.environ.get("RATE_LIMIT_WINDOW_SECONDS", "60")),
)

SCHOLAR_RATE_LIMITER = InMemoryRateLimiter(
    max_requests=int(os.environ.get("SCHOLAR_RATE_LIMIT_MAX_REQUESTS", "120")),
    window_seconds=int(os.environ.get("RATE_LIMIT_WINDOW_SECONDS", "60")),
)


def extract_client_ip(headers: Any, fallback: str = "unknown") -> str:
    """Extract client IP from Vercel/proxy headers safely."""
    forwarded = headers.get("X-Forwarded-For") if headers else None
    if forwarded:
        first_ip = forwarded.split(",")[0].strip()
        if first_ip:
            return first_ip
    real_ip = headers.get("X-Real-IP") if headers else None
    if real_ip:
        return real_ip.strip()
    return fallback
