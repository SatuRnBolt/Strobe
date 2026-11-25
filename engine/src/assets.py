"""HTML/JS asset collection, content-hash storage and reference discovery."""

from __future__ import annotations

import asyncio
import re
from collections import deque
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

from .util import (
    decode_body, header_value, now_iso, origin, redact_data, redact_text,
    same_origin, sha256_bytes, truncate_text,
)

SCRIPT_EXTENSIONS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")
ASSET_EXTENSIONS = SCRIPT_EXTENSIONS + (".css", ".map", ".json", ".wasm", ".html", ".htm", ".svg")

HTML_SCRIPT_PATTERNS = (
    re.compile(r'''<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']''', re.I),
    re.compile(r'''<link\b[^>]*\brel\s*=\s*["'](?:modulepreload|preload)["'][^>]*\bhref\s*=\s*["']([^"']+)["']''', re.I),
    re.compile(r'''<link\b[^>]*\bhref\s*=\s*["']([^"']+\.(?:m?js)(?:\?[^"']*)?)["'][^>]*>''', re.I),
)
HTML_BASE_PATTERN = re.compile(r'''<base\b[^>]*\bhref\s*=\s*["']([^"']+)["']''', re.I)

JS_IMPORT_PATTERNS = (
    re.compile(r'''\bimport\s*(?:\(\s*)?["']([^"']+)["']'''),
    re.compile(r'''\bfrom\s*["']([^"']+)["']'''),
    re.compile(r'''\brequire\s*\(\s*["']([^"']+)["']'''),
    re.compile(r'''\bimport\s*\(\s*`([^`$]+)`\s*\)'''),
)
JS_LITERAL_CHUNK_PATTERN = re.compile(
    r'''["'`]((?:\.{0,2}/|/)[^"'`\s]{0,220}\.m?js(?:\?[^"'`\s]*)?)["'`]'''
)


def _strip_fragment(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def _extension(url: str, content_type: str = "") -> str:
    path = urlsplit(url).path.lower()
    for ext in sorted(ASSET_EXTENSIONS, key=len, reverse=True):
        if path.endswith(ext):
            return ext
    ctype = (content_type or "").lower()
    if "html" in ctype:
        return ".html"
    if "javascript" in ctype or "ecmascript" in ctype:
        return ".js"
    return ".txt"


class AssetManager:
    def __init__(self, *, context, storage, config, run_dir: Path, secrets: list[str], log):
        self.context = context
        self.storage = storage
        self.config = config
        self.run_dir = Path(run_dir)
        self.assets_dir = self.run_dir / "assets"
        self.assets_dir.mkdir(parents=True, exist_ok=True)
        self.secrets = secrets
        self.log = log
        self.queue: deque[dict] = deque()
        self.seen_urls: set[str] = set()
        self.ingested_sha: set[str] = set()
        self.total_bytes = 0
        self.errors: list[dict] = []
        self._lock = asyncio.Lock()

    # ---- scope and bookkeeping -------------------------------------------
    def allowed(self, url: str) -> bool:
        try:
            return origin(url) in self.config.target.allowed_origins
        except ValueError:
            return False

    def enqueue(self, url: str, *, base_url: str, source: str,
                page_url: str | None = None, ref: dict | None = None) -> None:
        if not url or url.startswith(("data:", "blob:", "javascript:", "mailto:")):
            return
        try:
            absolute = urljoin(base_url, url) if base_url else url
        except ValueError:
            return
        absolute = _strip_fragment(absolute)
        if not absolute.startswith(("http://", "https://")) or not self.allowed(absolute):
            return
        if absolute in self.seen_urls:
            return
        if len(self.storage.list_assets()) >= self.config.budget.max_assets:
            return
        self.seen_urls.add(absolute)
        self.queue.append({
            "url": absolute,
            "source": source,
            "page_url": page_url,
            "ref": ref or {"url": absolute, "source": source, "page_url": page_url},
        })

    async def download_pending(self, limit: int = 30) -> int:
        """Fetch queued assets with the browser context (sharing cookies)."""
        downloaded = 0
        while self.queue and downloaded < limit:
            if self.storage.asset_count() >= self.config.budget.max_assets:
                break
            item = self.queue.popleft()
            url = item["url"]
            try:
                response = await self.context.request.get(
                    url,
                    timeout=self.config.exploration.action_timeout_ms,
                    headers={"Accept": "*/*"},
                )
            except Exception as error:  # a broken chunk must not stop the run
                self.errors.append({"url": redact_text(url, self.secrets), "error": str(error)[:300]})
                continue
            try:
                if response.status >= 400:
                    self.errors.append({"url": redact_text(url, self.secrets),
                                        "error": f"HTTP {response.status}"})
                    continue
                if not self.allowed(response.url or url):
                    self.errors.append({"url": redact_text(url, self.secrets),
                                        "error": "redirected outside allowed origins"})
                    continue
                body = await response.body()
                headers = response.headers
                content_type = header_value(headers, "content-type")
                await self.ingest(
                    url=url, final_url=response.url or url, content=body,
                    content_type=content_type, page_url=item.get("page_url"),
                    source=item.get("source") or "download", ref=item.get("ref"),
                )
                downloaded += 1
            except Exception as error:
                self.errors.append({"url": redact_text(url, self.secrets), "error": str(error)[:300]})
            finally:
                try:
                    await response.dispose()
                except Exception:
                    pass
            await asyncio.sleep(0)  # let network callbacks interleave
        return downloaded

    async def observe_response(self, *, url: str, final_url: str, content: bytes | None,
                               content_type: str, resource_type: str,
                               page_url: str | None) -> None:
        """Ingest document/script bodies observed by the browser."""
        if not content or not self.allowed(final_url):
            return
        if resource_type not in {"document", "script"}:
            return
        if resource_type == "script" and not urlsplit(final_url).path.lower().endswith(SCRIPT_EXTENSIONS):
            return
        try:
            await self.ingest(
                url=url, final_url=final_url, content=content,
                content_type=content_type, page_url=page_url,
                source="browser", ref={"url": url, "source": "browser", "page_url": page_url},
            )
        except Exception as error:
            self.errors.append({"url": redact_text(final_url, self.secrets),
                                "error": str(error)[:300]})

    # ---- ingestion --------------------------------------------------------
    async def ingest(self, *, url: str, final_url: str, content: bytes,
                     content_type: str, page_url: str | None, source: str,
                     ref: dict | None = None) -> str:
        async with self._lock:
            sha = sha256_bytes(content)
            if sha in self.ingested_sha:
                asset = next(
                    (a for a in self.storage.list_assets() if a["sha256"] == sha), None
                )
                if asset:
                    return asset["id"]
            limit = self.config.budget.max_asset_bytes
            truncated = len(content) > limit
            stored = content[:limit]
            text, is_text = decode_body(stored, content_type)
            if text is None:
                text = ""
            safe_text = redact_text(text, self.secrets) if is_text else None
            ext = _extension(final_url, content_type)
            name = f"{sha[:16]}{ext}"
            target = self.assets_dir / name
            if safe_text is not None:
                target.write_text(safe_text, encoding="utf-8")
            else:
                target.write_bytes(stored)
            safe_url = redact_text(url, self.secrets)
            safe_final = redact_text(_strip_fragment(final_url), self.secrets)
            safe_ref = redact_data(ref or {}, self.secrets)
            asset_id, created = self.storage.insert_asset(
                url=safe_url, final_url=safe_final, sha256=sha,
                content_type=content_type, size_bytes=len(content),
                stored_path=str(target.relative_to(self.run_dir)),
                page_url=redact_text(page_url, self.secrets) if page_url else None,
                source=source, ref=safe_ref, truncated=truncated,
            )
            self.ingested_sha.add(sha)
            self.total_bytes += len(stored)
            if created:
                self.seen_urls.add(_strip_fragment(final_url))
                self.seen_urls.add(_strip_fragment(url))
                self.storage.add_evidence("asset", str(target.relative_to(self.run_dir)), {
                    "asset_id": asset_id, "url": safe_final, "sha256": sha,
                    "bytes": len(content), "truncated": truncated,
                    "content_type": content_type, "source": source,
                })
                if text:
                    for target_url, kind in self.extract_references(
                        text, base_url=final_url, content_type=content_type
                    ):
                        self.enqueue(target_url, base_url=final_url, source=kind,
                                     page_url=page_url)
            return asset_id

    def extract_references(self, text: str, *, base_url: str,
                           content_type: str) -> list[tuple[str, str]]:
        """Return (url, reference_kind) pairs discovered inside HTML/JS."""
        found: list[tuple[str, str]] = []
        if "html" in (content_type or "").lower() or text.lstrip().lower().startswith("<!doctype"):
            base = base_url
            base_match = HTML_BASE_PATTERN.search(text)
            if base_match:
                base = urljoin(base_url, base_match.group(1))
            for pattern in HTML_SCRIPT_PATTERNS:
                for match in pattern.finditer(text):
                    found.append((urljoin(base, match.group(1)), "html_reference"))
            return found
        if not ("javascript" in (content_type or "").lower()
                or urlsplit(base_url).path.lower().endswith(SCRIPT_EXTENSIONS)
                or text.lstrip().startswith(("import ", "export ", "const ", "var ", "function ", "(()"))):
            return []
        for pattern in JS_IMPORT_PATTERNS:
            for match in pattern.finditer(text):
                value = match.group(1).strip()
                if not value:
                    continue
                absolute = urljoin(base_url, value)
                if value.startswith(("http://", "https://")) and not same_origin(absolute, base_url):
                    continue
                found.append((absolute, "js_import"))
        for match in JS_LITERAL_CHUNK_PATTERN.finditer(text):
            value = match.group(1)
            if value.startswith(("data:", "blob:")):
                continue
            found.append((urljoin(base_url, value), "js_literal_chunk"))
        # Keep deterministic order while removing duplicates.
        unique, seen = [], set()
        for value, kind in found:
            if value in seen or not value.lower().split("?")[0].endswith(ASSET_EXTENSIONS):
                continue
            seen.add(value)
            unique.append((value, kind))
        return unique

    def summary(self) -> dict:
        assets = self.storage.list_assets()
        by_source: dict[str, int] = {}
        by_type: dict[str, int] = {}
        for asset in assets:
            by_source[asset.get("source") or "unknown"] = by_source.get(asset.get("source") or "unknown", 0) + 1
            ctype = (asset.get("content_type") or "unknown").split(";")[0]
            by_type[ctype] = by_type.get(ctype, 0) + 1
        return {
            "count": len(assets),
            "queued": len(self.queue),
            "total_bytes": sum(int(a.get("size_bytes") or 0) for a in assets),
            "by_source": by_source,
            "by_content_type": by_type,
            "errors": self.errors,
            "truncated_assets": [a["id"] for a in assets if a.get("truncated")],
        }
