"""Small shared helpers: URL identity, redaction, classification and hashing."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from urllib.parse import parse_qsl, quote_plus, urljoin, urlsplit, urlunsplit

HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
VOLATILE_QUERY_KEYS = {
    "_", "_t", "t", "ts", "timestamp", "cache", "cachebust", "cache_bust",
    "fbclid", "gclid", "msclkid", "yclid", "spm", "from", "_rsc",
}
SENSITIVE_KEY = re.compile(
    r"(?i)(password|passwd|pwd|secret|api[_-]?key|private[_-]?key|authorization|"
    r"cookie|access[_-]?token|refresh[_-]?token|id[_-]?token|csrf|xsrf|session[_-]?token|"
    r"^token$|^session$|client[_-]?secret|signature|^sign$)"
)
SENSITIVE_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token",
}
TELEMETRY_HOST_HINTS = (
    "google-analytics.com", "googletagmanager.com", "doubleclick.net",
    "sentry.io", "segment.io", "mixpanel.com", "hotjar.com", "clarity.ms",
    "datadoghq.com", "bugsnag.com", "amplitude.com", "umami.is",
)
TELEMETRY_PATH_HINTS = (
    "/collect", "/analytics", "/telemetry", "/metrics", "/beacon", "/track",
    "/tracking", "/log", "/logs", "/rum", "/sentry", "/gtag", "/pixel",
)
TEXT_CONTENT_HINTS = (
    "json", "text/", "javascript", "xml", "x-www-form-urlencoded",
    "graphql", "html",
)


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="milliseconds")


def unix_ms() -> int:
    return int(time.time() * 1000)


def origin(url: str) -> str:
    """Return scheme://host[:port] without credentials, or raise ValueError."""
    parts = urlsplit(url or "")
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError(f"not an HTTP(S) URL: {url!r}")
    if parts.username or parts.password:
        raise ValueError("URL must not contain embedded credentials")
    host = f"[{parts.hostname.lower()}]" if ":" in parts.hostname else parts.hostname.lower()
    default = (parts.scheme == "http" and parts.port == 80) or (parts.scheme == "https" and parts.port == 443)
    return f"{parts.scheme}://{host}" + (f":{parts.port}" if parts.port and not default else "")


def same_origin(url: str, base: str) -> bool:
    try:
        return origin(url) == origin(base)
    except ValueError:
        return False


def canonical_url(url: str, drop_volatile: bool = False) -> str:
    """Normalize a URL for identity, without touching business query params."""
    parts = urlsplit(url)
    query = parse_qsl(parts.query, keep_blank_values=True)
    if drop_volatile:
        query = [(k, v) for k, v in query if k.lower() not in VOLATILE_QUERY_KEYS
                 and not k.lower().startswith("utm_")]
    query.sort()
    path = parts.path or "/"
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path,
                       "&".join(f"{k}={v}" for k, v in query), ""))


def normalize_path_join(base: str, path: str) -> str:
    """Join a base path/URL and a request path without duplicating slashes."""
    if not path:
        return path
    if path.startswith(("http://", "https://", "//")):
        return path
    if not base:
        return path if path.startswith("/") else "/" + path
    if base.startswith(("http://", "https://")):
        return urljoin(base.rstrip("/") + "/", path.lstrip("/"))
    joined = base.rstrip("/") + "/" + path.lstrip("/")
    return joined if joined.startswith("/") else "/" + joined


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def stable_json(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def short_hash(value, length: int = 16) -> str:
    if not isinstance(value, str):
        value = stable_json(value)
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:length]


def truncate_text(text: str, limit: int) -> tuple[str, bool]:
    if text is None:
        return "", False
    if len(text.encode("utf-8", "replace")) <= limit:
        return text, False
    return text.encode("utf-8", "replace")[:limit].decode("utf-8", "ignore"), True


def decode_body(raw: bytes, content_type: str = "") -> tuple[str | None, bool]:
    """Decode a response body only when it is textual; return (text, is_text)."""
    ctype = (content_type or "").lower()
    is_text = any(hint in ctype for hint in TEXT_CONTENT_HINTS) or ctype == ""
    if not is_text:
        # Sniff short JSON bodies even if the server mislabels them.
        head = raw[:64].lstrip()
        is_text = head.startswith((b"{", b"[", b"<"))
        if not is_text:
            return None, False
    charset = "utf-8"
    match = re.search(r"charset=([\w.-]+)", ctype)
    if match:
        charset = match.group(1)
    for candidate in (charset, "utf-8", "gb18030", "latin-1"):
        try:
            return raw.decode(candidate), True
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("utf-8", "replace"), True


def redact_text(text: str, secrets: list[str] | None = None) -> str:
    if not isinstance(text, str):
        return text
    for secret in sorted(secrets or [], key=len, reverse=True):
        if not secret:
            continue
        for encoded in {secret, quote_plus(secret)}:
            text = text.replace(encoded, "[REDACTED]")
    text = re.sub(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}", r"\1[REDACTED]", text)
    text = re.sub(
        r"(?i)((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|"
        r"token|csrf|xsrf)=)[^&\s\"']+", r"\1[REDACTED]", text,
    )
    text = re.sub(
        r"""(?i)(["'](?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|token)["']\s*:\s*["'])([^"']*)(["'])""",
        r"\1[REDACTED]\3", text,
    )
    return text


def _redact_scalar(value, key: str, secrets: list[str]):
    if isinstance(value, str):
        if SENSITIVE_KEY.search(key) and not key.lower().endswith("_type"):
            return "[REDACTED]"
        if value.startswith(("http://", "https://")):
            try:
                parts = urlsplit(value)
                query = [
                    (k, "[REDACTED]" if SENSITIVE_KEY.search(k) else v)
                    for k, v in parse_qsl(parts.query, keep_blank_values=True)
                ]
                value = urlunsplit((parts.scheme, parts.netloc, parts.path,
                                    "&".join(f"{k}={v}" for k, v in query), parts.fragment))
            except ValueError:
                pass
        return redact_text(value, secrets)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return "[REDACTED]" if SENSITIVE_KEY.search(key) and key.lower() not in {"id", "status"} else value
    return value


def redact_data(value, secrets: list[str] | None = None):
    """Recursively redact secret-looking object fields and URL query values."""
    secrets = list(secrets or [])
    if isinstance(value, dict):
        return {k: _redact_scalar(v, str(k), secrets) if not isinstance(v, (dict, list))
                else redact_data(v, secrets) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_data(v, secrets) for v in value]
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
        except (ValueError, TypeError):
            decoded = None
        if isinstance(decoded, (dict, list)):
            return json.dumps(redact_data(decoded, secrets), ensure_ascii=False)
        return redact_text(value, secrets)
    return value


def redact_headers(headers: dict | None) -> dict:
    result = {}
    for key, value in (headers or {}).items():
        lowered = key.lower()
        if lowered in SENSITIVE_HEADERS or SENSITIVE_KEY.search(lowered):
            result[key] = "[REDACTED]"
        else:
            result[key] = truncate_text(str(value), 2000)[0]
    return result


def redact_post_data(post_data: str | None, content_type: str, secrets: list[str] | None) -> str | None:
    if not post_data:
        return None
    text = post_data
    if "application/x-www-form-urlencoded" in (content_type or ""):
        try:
            pairs = parse_qsl(text, keep_blank_values=True)
            text = "&".join(
                f"{k}={'[REDACTED]' if SENSITIVE_KEY.search(k) else v}" for k, v in pairs
            )
            return redact_text(text, secrets)
        except ValueError:
            pass
    return redact_data(text, secrets)


def header_value(headers: dict | None, name: str) -> str:
    for key, value in (headers or {}).items():
        if key.lower() == name.lower():
            return str(value)
    return ""


def infer_content_kind(content_type: str, body: str | None = None) -> str:
    ctype = (content_type or "").split(";", 1)[0].strip().lower()
    if "json" in ctype:
        return "json"
    if "graphql" in ctype:
        return "graphql"
    if "html" in ctype:
        return "html"
    if "javascript" in ctype or "ecmascript" in ctype:
        return "javascript"
    if "xml" in ctype:
        return "xml"
    if "x-www-form-urlencoded" in ctype:
        return "form"
    if "text/" in ctype:
        return "text"
    if not ctype and body:
        head = body.lstrip()[:1]
        if head in "{[":
            return "json"
        if head == "<":
            return "xml_or_html"
    return "binary"


def classify_response(resource_type: str, url: str, content_type: str = "",
                      method: str = "GET") -> str:
    """Classify a network event, keeping API candidates discoverable."""
    resource = (resource_type or "").lower()
    host = (urlsplit(url).hostname or "").lower()
    path = (urlsplit(url).path or "").lower()
    if resource in {"xhr", "fetch"}:
        return "api"
    if resource == "document":
        return "document"
    if resource in {"script", "stylesheet", "image", "font", "media"}:
        return resource
    if resource == "websocket":
        return "websocket"
    if any(hint in host for hint in TELEMETRY_HOST_HINTS):
        return "telemetry"
    if any(hint in path for hint in TELEMETRY_PATH_HINTS):
        return "telemetry"
    if "json" in (content_type or "").lower():
        return "api_json"
    if method.upper() not in {"GET", "HEAD", "OPTIONS"}:
        return "non_get"
    return "other"


def telemetry_likely(url: str, resource_type: str = "") -> bool:
    host = (urlsplit(url).hostname or "").lower()
    path = (urlsplit(url).path or "").lower()
    if any(h in host for h in TELEMETRY_HOST_HINTS):
        return True
    if "/api/" in path or path.startswith("/api"):
        return False
    return resource_type == "telemetry" or any(p in path for p in TELEMETRY_PATH_HINTS)


def is_probable_api(method: str, url: str, resource_type: str, content_type: str,
                    status: int | None = None) -> bool:
    """Broad candidate filter; report keeps the classification for review."""
    resource = (resource_type or "").lower()
    if resource in {"xhr", "fetch"}:
        return True
    if method.upper() not in {"GET", "HEAD", "OPTIONS"}:
        return True
    if "json" in (content_type or "").lower():
        return True
    path = (urlsplit(url).path or "").lower()
    return any(seg in path for seg in ("/api/", "/rest/", "/graphql", "/rpc/", "/v1/", "/v2/"))


def extract_operation_name(method: str, url: str, post_data: str | None) -> str | None:
    query = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))
    for key in ("operationName", "operation", "op", "action"):
        if query.get(key):
            return str(query[key])[:120]
    if post_data:
        try:
            payload = json.loads(post_data)
        except (ValueError, TypeError):
            payload = None
        if isinstance(payload, dict):
            for key in ("operationName", "operation", "op", "action", "method_name"):
                value = payload.get(key)
                if isinstance(value, str) and value and key != "method":
                    return value[:120]
            if isinstance(payload.get("query"), str):
                match = re.search(r"\b(?:query|mutation|subscription)\s+([A-Za-z_]\w*)", payload["query"])
                if match:
                    return match.group(1)[:120]
    return None


def json_body(value) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2)


def parse_json_or_none(text: str | None):
    if not text:
        return None
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


def b64_head(raw: bytes, limit: int = 32) -> str:
    return base64.b64encode(raw[:limit]).decode("ascii")


def safe_segment(value: str, limit: int = 60) -> str:
    text = re.sub(r"[^A-Za-z0-9._-]+", "_", value or "").strip("._")
    return (text or "x")[:limit]
