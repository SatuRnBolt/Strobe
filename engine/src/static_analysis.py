"""Static request-candidate extraction: Babel AST helper, regex fallback, model review."""

from __future__ import annotations

import asyncio
import json
import re
import shutil
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from .source_text import display_line, split_source_lines
from .util import (
    HTTP_METHODS, now_iso, origin, redact_data, redact_text, same_origin, truncate_text,
)

REQUEST_HINT = re.compile(
    r"\b(fetch|axios|XMLHttpRequest|\.open\s*\(|sendBeacon|\.ajax\s*\(|\.request\s*\(|"
    r"\$http|superagent|ky\s*\(|ofetch|useFetch|apiRequest|request\()", re.I
)
PREFILTER_HINT = re.compile(
    r"(fetch\s*\(|axios|XMLHttpRequest|\.open\s*\(\s*[\"'](?:GET|POST|PUT|PATCH|DELETE)|"
    r"sendBeacon|\.ajax\s*\(|https?://|[\"'][^\"']*/[^\"']*[\"'])", re.I
)
REGEX_PATTERNS = (
    ("fetch", re.compile(r"""\bfetch\s*\(\s*[`'"]([^`'"]{1,300})[`'"]""")),
    ("client", re.compile(r"""\.(get|post|put|patch|delete)\s*\(\s*[`'"]([^`'"]{1,300})[`'"]""")),
    ("xhr", re.compile(r"""\.open\s*\(\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']\s*,\s*[`'"]([^`'"]{1,300})[`'"]""", re.I)),
    ("url_option", re.compile(r"""\burl\s*:\s*[`'"]([^`'"]{1,300})[`'"]""")),
)
BASE_PATTERN = re.compile(
    r"""(?:baseURL|BASE_URL|API_BASE|basePath|BASE_PATH|API_URL)\s*[:=]\s*[`'"]([^`'"]{1,200})[`'"]"""
)


def _line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _normalize_template(value: str) -> str | None:
    if not value:
        return None
    text = value.strip()
    if text.startswith(("data:", "blob:", "javascript:", "#")):
        return None
    text = re.sub(r"\$\{[^}]{1,120}\}", "{param}", text)
    text = re.sub(r"\{%[^}]*\}", "{param}", text)
    text = re.sub(r"/{2,}", "/", text)
    if "://" in text:
        try:
            parts = urlsplit(text)
            text = parts.path or "/"
        except ValueError:
            return None
    if not text.startswith("/"):
        text = "/" + text
    text = text.split("?", 1)[0]
    return text[:300] if len(text) <= 300 else None


class StaticAnalyzer:
    def __init__(self, *, config, storage, run_dir: Path, model_client, log):
        self.config = config
        self.storage = storage
        self.run_dir = Path(run_dir)
        self.model = model_client
        self.log = log
        self.secrets = list(getattr(model_client, "secrets", []) or [])
        self.semantic_dir = self.run_dir / "evidence" / "semantic"
        self.semantic_dir.mkdir(parents=True, exist_ok=True)
        self.reviewed: set[str] = set()
        self.last_stats: dict = {}
        self.totals = {"analyzed_assets": 0, "skipped_assets": 0, "callsites": 0,
                       "model_reviewed": 0}
        self.errors: list[dict] = []
        self.prompt = self._load_prompt()

    def _load_prompt(self) -> str:
        prompt_path = Path(__file__).resolve().parent.parent / "prompts" / "static_analyst.md"
        try:
            return prompt_path.read_text(encoding="utf-8")
        except OSError:
            return "你是前端 API 证据分析器。只输出 JSON。"

    # ---- orchestration ----------------------------------------------------
    async def analyze_pending(self, model_review: bool = True) -> dict:
        pending = self.storage.pending_assets(200)
        if not pending:
            return {"analyzed": 0, "callsites": 0, "skipped": 0}
        script_assets = []
        skipped = 0
        for asset in pending:
            ctype = (asset.get("content_type") or "").lower()
            path = (asset.get("final_url") or "").lower().split("?")[0]
            is_script = "javascript" in ctype or "ecmascript" in ctype or path.endswith(
                (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")
            )
            if not is_script:
                self.storage.mark_asset_analyzed(asset["id"])
                skipped += 1
                continue
            lowered_url = (asset.get("final_url") or "").lower()
            if any(pattern.lower() in lowered_url
                   for pattern in self.config.static_analysis.exclude_patterns):
                self.storage.mark_asset_analyzed(asset["id"])
                skipped += 1
                continue
            size = int(asset.get("size_bytes") or 0)
            if size > self.config.static_analysis.max_file_bytes:
                self.storage.mark_asset_analyzed(asset["id"])
                skipped += 1
                continue
            script_assets.append(asset)
        if not self.config.static_analysis.enabled:
            for asset in script_assets:
                self.storage.mark_asset_analyzed(asset["id"])
            return {"analyzed": 0, "callsites": 0, "skipped": skipped + len(script_assets),
                    "disabled": True}
        batch_size = max(1, self.config.static_analysis.max_files_per_batch)
        total_calls = 0
        analyzed = 0
        for index in range(0, len(script_assets), batch_size):
            batch = script_assets[index:index + batch_size]
            results = await self._run_ast_helper(batch)
            if results is None:
                added = self._fallback_regex(batch)
                for asset in batch:
                    self.storage.mark_asset_analyzed(asset["id"])
                total_calls += added
                analyzed += len(batch)
                continue
            for file_result in results.get("files", []):
                added = self._store_ast_result(file_result)
                total_calls += added
            analyzed += len(batch)
            for asset in batch:
                self.storage.mark_asset_analyzed(asset["id"])
        if model_review and self.model and getattr(self.model, "available", lambda: False)():
            reviewed = await self.review_with_model()
        else:
            reviewed = 0
        self.last_stats = {
            "analyzed_assets": analyzed,
            "skipped_assets": skipped,
            "callsites": total_calls,
            "model_reviewed": reviewed,
            "errors": self.errors[-10:],
        }
        self.totals["analyzed_assets"] += analyzed
        self.totals["skipped_assets"] += skipped
        self.totals["callsites"] += total_calls
        self.totals["model_reviewed"] += reviewed
        return self.last_stats

    async def _run_ast_helper(self, assets: list[dict]) -> dict | None:
        helper = Path(self.config.static_analysis.js_helper)
        if not helper.exists():
            self.errors.append({"error": f"js helper missing: {helper}"})
            return None
        node = shutil.which(self.config.static_analysis.node_binary)
        if not node:
            self.errors.append({"error": "node binary not found on PATH"})
            return None
        work = self.run_dir / "evidence" / "ast"
        work.mkdir(parents=True, exist_ok=True)
        target_lines: dict[str, set[int]] = {}
        for call in self.storage.list_callsites():
            asset_id = call.get("asset_id")
            line = call.get("line")
            if asset_id and isinstance(line, int):
                bucket = target_lines.setdefault(asset_id, set())
                for offset in range(max(1, line - 3), line + 4):
                    bucket.add(offset)
        manifest = []
        for asset in assets:
            path = self.run_dir / (asset.get("stored_path") or "")
            if not path.exists():
                continue
            manifest.append({
                "path": str(path),
                "url": asset.get("final_url"),
                "target_lines": sorted(target_lines.get(asset["id"], set())),
            })
        if not manifest:
            return {"files": []}
        stamp = f"{int(time.time() * 1000)}"
        manifest_path = work / f"manifest_{stamp}.json"
        out_path = work / f"ast_{stamp}.json"
        manifest_path.write_text(json.dumps({"files": manifest}, ensure_ascii=False), encoding="utf-8")
        try:
            process = await asyncio.create_subprocess_exec(
                node, str(helper), "--manifest", str(manifest_path), "--out", str(out_path),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=180)
        except Exception as error:
            self.errors.append({"error": f"AST helper failed: {str(error)[:300]}"})
            return None
        if process.returncode != 0 or not out_path.exists():
            self.errors.append({
                "error": f"AST helper exit {process.returncode}",
                "stderr": (stderr or b"").decode("utf-8", "replace")[-1000:],
                "stdout": (stdout or b"").decode("utf-8", "replace")[-500:],
            })
            return None
        try:
            return json.loads(out_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            self.errors.append({"error": f"AST helper output invalid: {error}"})
            return None

    def _asset_by_url(self, url: str) -> dict | None:
        for asset in self.storage.list_assets():
            if asset["final_url"] == url or asset["url"] == url:
                return asset
        try:
            wanted = urlsplit(url)
        except ValueError:
            return None
        for asset in self.storage.list_assets():
            try:
                candidate = urlsplit(asset["final_url"])
            except ValueError:
                continue
            if (candidate.scheme, candidate.netloc, candidate.path) == (
                wanted.scheme, wanted.netloc, wanted.path
            ):
                return asset
        return None

    def _store_ast_result(self, file_result: dict) -> int:
        asset = self._asset_by_url(file_result.get("url") or "")
        if not asset:
            return 0
        wrapper_templates = {
            call.get("path_template")
            for wrapper in file_result.get("wrappers") or []
            for call in wrapper.get("calls") or []
            if call.get("path_template")
        }
        added = 0
        for call in file_result.get("callsites") or []:
            method = call.get("method")
            if method and str(method).upper() in HTTP_METHODS:
                method = str(method).upper()
            else:
                method = None
            path_template = call.get("path_template")
            if path_template:
                path_template = str(path_template)[:300]
                if not path_template.startswith("/"):
                    path_template = "/" + path_template
                first_segment = path_template.strip("/").split("/", 1)[0]
                if (not first_segment
                        or "{" in first_segment
                        or "%7B" in first_segment.upper()
                        or "%7D" in first_segment.upper()
                        or not re.match(r"^[A-Za-z][A-Za-z0-9._~-]{1,}$", first_segment)):
                    unresolved = list(call.get("unresolved") or [])
                    unresolved.append("path starts with a placeholder or non-route segment")
                    self.errors.append({
                        "asset": asset["id"], "callsite": call.get("kind"),
                        "skipped_template": path_template[:120],
                        "reason": unresolved[-1],
                    })
                    continue
            if not path_template and not call.get("path_raw"):
                continue
            line = call.get("line")
            if self.storage.callsite_exists(asset["id"], method, path_template, line):
                continue
            unresolved = list(call.get("unresolved") or [])
            if method is None:
                unresolved.append("HTTP method not statically resolved")
            internal = (
                call.get("kind") != "wrapper_call"
                and path_template in wrapper_templates
            )
            evidence_id = self.storage.add_evidence("callsite", None, {
                "asset_id": asset["id"],
                "source_url": asset["final_url"],
                "line": line,
                "quote": redact_text(call.get("quote") or "", []),
                "path_template": path_template,
                "internal_wrapper_call": internal,
            })
            self.storage.add_callsite({
                "asset_id": asset["id"],
                "source_url": asset["final_url"],
                "kind": call.get("kind") or "unknown",
                "method": method,
                "path_raw": call.get("path_raw"),
                "path_template": path_template,
                "base_url": call.get("base_url"),
                "wrapper": call.get("wrapper"),
                "line": line,
                "column_start": call.get("column_start"),
                "offset_start": call.get("offset_start"),
                "offset_end": call.get("offset_end"),
                "quote": redact_text(call.get("quote") or "", self.secrets),
                "conditions": redact_data(call.get("conditions") or [], self.secrets),
                "param_sources": redact_data(call.get("param_sources") or [], self.secrets),
                "body_fields": redact_data(call.get("body_fields") or [], self.secrets),
                "unresolved": unresolved,
                "confidence": "static_internal" if internal else "static_ast",
                "origin": self._call_origin(call, asset),
                "discovery": "internal" if internal else "static",
                "evidence_id": evidence_id,
            })
            added += 1
        if file_result.get("parse_error"):
            self.errors.append({"asset": asset["id"], "parse_error": file_result["parse_error"]})
        semantic = file_result.get("semantic")
        if isinstance(semantic, dict):
            semantic_path = self.semantic_dir / f"{asset['id']}.json"
            semantic_path.write_text(json.dumps({
                "asset_id": asset["id"],
                "source_url": asset["final_url"],
                "line_base": 1,
                "schema_version": semantic.get("schema_version", 3),
                "coverage": semantic.get("coverage") or {},
                "semantic": semantic,
            }, ensure_ascii=False), encoding="utf-8")
            self.storage.add_evidence("semantic_index", str(semantic_path.relative_to(self.run_dir)), {
                "asset_id": asset["id"],
                "functions": len(semantic.get("functions") or []),
                "calls": len(semantic.get("calls") or []),
                "assignments": len(semantic.get("assignments") or []),
            })
        self.storage.add_evidence("ast_result", asset.get("stored_path"), {
            "asset_id": asset["id"],
            "callsites": len(file_result.get("callsites") or []),
            "wrappers": file_result.get("wrappers") or [],
            "imports": (file_result.get("imports") or [])[:100],
            "parse_error": file_result.get("parse_error"),
        })
        return added

    @staticmethod
    def _call_origin(call: dict, asset: dict) -> str | None:
        request_origin = call.get("request_origin")
        if request_origin:
            try:
                return origin(request_origin)
            except ValueError:
                pass
        base = call.get("base_url")
        if isinstance(base, str) and base.startswith(("http://", "https://")):
            try:
                return origin(base)
            except ValueError:
                return None
        try:
            return origin(asset["final_url"])
        except ValueError:
            return None

    def _fallback_regex(self, assets: list[dict]) -> int:
        added = 0
        for asset in assets:
            path = self.run_dir / (asset.get("stored_path") or "")
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            bases = [match.group(1) for match in BASE_PATTERN.finditer(text)]
            base = bases[0] if bases else None
            for kind, pattern in REGEX_PATTERNS:
                for match in pattern.finditer(text):
                    if kind == "client":
                        method, raw = match.group(1).upper(), match.group(2)
                    elif kind == "xhr":
                        method, raw = match.group(1).upper(), match.group(2)
                    elif kind == "url_option":
                        method, raw = None, match.group(1)
                    else:
                        method, raw = "GET", match.group(1)
                    template = _normalize_template(raw)
                    if not template:
                        continue
                    line = _line_number(text, match.start())
                    if self.storage.callsite_exists(asset["id"], method, template, line):
                        continue
                    quote = text[max(0, match.start() - 80):match.end() + 120].replace("\n", " ")
                    evidence_id = self.storage.add_evidence("callsite", None, {
                        "asset_id": asset["id"], "source_url": asset["final_url"],
                        "line": line, "quote": redact_text(quote, self.secrets),
                        "path_template": template, "extractor": "regex_fallback",
                    })
                    self.storage.add_callsite({
                        "asset_id": asset["id"], "source_url": asset["final_url"],
                        "kind": kind, "method": method, "path_raw": raw,
                        "path_template": template, "base_url": base,
                        "line": line, "quote": redact_text(quote[:320], self.secrets),
                        "conditions": [], "param_sources": [],
                        "body_fields": [],
                        "unresolved": ["regex fallback: parameters, conditions and wrapper baseURL not resolved"],
                        "confidence": "static_regex", "origin": None,
                        "discovery": "static", "evidence_id": evidence_id,
                    })
                    added += 1
        if added:
            self.errors.append({"warning": "AST helper unavailable, regex fallback used"})
        return added

    # ---- model review -----------------------------------------------------
    async def review_with_model(self, limit: int = 6) -> int:
        if not (self.model and self.model.available()):
            return 0
        callsites = [
            c for c in self.storage.list_callsites()
            if c["id"] not in self.reviewed
            and (c.get("unresolved_json") or not c.get("method") or c.get("kind") == "wrapper_call")
        ][:limit]
        added = 0
        for call in callsites:
            if not self.model.available():
                break
            self.reviewed.add(call["id"])
            added += await self._review_one(call)
        self.totals["model_reviewed"] += added
        return added

    def _snippet(self, call: dict) -> dict | None:
        asset = self.storage.get_asset(call["asset_id"]) if call.get("asset_id") else None
        if not asset:
            return None
        path = self.run_dir / (asset.get("stored_path") or "")
        try:
            lines = split_source_lines(
                path.read_text(encoding="utf-8", errors="replace")
            )
        except OSError:
            return None
        line = int(call.get("line") or 1)
        half = max(10, self.config.model.snippet_lines // 2)
        start = max(1, line - half)
        end = min(len(lines), line + half)
        return {
            "asset_id": asset["id"],
            "source_url": asset.get("final_url"),
            "start_line": start,
            "end_line": end,
            "code": "\n".join(
                f"{number:>6}: {display_line(lines[number - 1])}"
                for number in range(start, end + 1)
            ),
        }

    async def _review_one(self, call: dict) -> int:
        snippet = self._snippet(call)
        if not snippet:
            return 0
        payload = {
            "task": "analyze_callsite",
            "callsite": self._callsite_view(call),
            "code_window": snippet,
            "output_schema": {
                "request_candidates": [{
                    "callsite_id": "optional, echo an id if known",
                    "method": "GET|POST|... or null",
                    "path_template": "/path/{id} or null",
                    "base_url": "string or null",
                    "parameter_sources": [{"name": "id", "role": "path|query|body|method",
                                           "expr": "code expression", "line": 1}],
                    "frontend_conditions": [{"kind": "if|ternary|guard|switch", "expr": "text", "line": 1}],
                    "evidence_quote": "verbatim code text proving the finding",
                    "unresolved": ["what is still unknown"],
                    "confidence": "high|medium|low",
                }],
                "unresolved": ["list"],
                "requested_code_context": [{
                    "asset_id": "asset_...", "start_line": 1, "end_line": 20,
                    "query": "optional literal search instead of a line range",
                }],
            },
        }
        rounds = 0
        result = None
        try:
            while rounds <= self.config.model.max_context_rounds:
                result = await self.model.complete_json(
                    system=self.prompt, payload=payload, purpose="static_analysis",
                    stage=f"callsite:{call['id']}",
                )
                context_requests = result.get("requested_code_context") or []
                if not context_requests or rounds >= self.config.model.max_context_rounds:
                    break
                payload["code_context"] = self._resolve_context_requests(context_requests)
                rounds += 1
        except Exception as error:
            self.errors.append({"callsite": call["id"], "model_error": str(error)[:300]})
            return 0
        if not isinstance(result, dict):
            return 0
        candidates = result.get("request_candidates")
        if not isinstance(candidates, list):
            return 0
        added = 0
        for candidate in candidates[:3]:
            if not isinstance(candidate, dict):
                continue
            if self._store_model_candidate(call, candidate):
                added += 1
        return added

    def _callsite_view(self, call: dict) -> dict:
        return {
            "id": call["id"],
            "source_url": call.get("source_url"),
            "kind": call.get("kind"),
            "method": call.get("method"),
            "path_raw": call.get("path_raw"),
            "path_template": call.get("path_template"),
            "base_url": call.get("base_url"),
            "wrapper": call.get("wrapper"),
            "line": call.get("line"),
            "conditions": call.get("conditions_json"),
            "param_sources": call.get("param_sources_json"),
            "body_fields": (call.get("body_fields_json") or [])[:30],
            "unresolved": call.get("unresolved_json"),
            "quote": call.get("quote"),
        }

    def _store_model_candidate(self, original: dict, candidate: dict) -> bool:
        method = candidate.get("method")
        method = str(method).upper() if method and str(method).upper() in HTTP_METHODS else None
        template = candidate.get("path_template")
        if isinstance(template, str):
            template = _normalize_template(template) or template[:300]
        else:
            template = original.get("path_template")
        if not template:
            return False
        asset = self.storage.get_asset(original["asset_id"]) if original.get("asset_id") else None
        if not asset:
            return False
        quote = str(candidate.get("evidence_quote") or "")[:400]
        asset_text = ""
        path = self.run_dir / (asset.get("stored_path") or "")
        try:
            asset_text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        if quote and quote[:120] not in asset_text:
            self.errors.append({
                "callsite": original["id"],
                "model_candidate_rejected": "evidence_quote not found in the asset",
            })
            return False
        param_sources = []
        for source in candidate.get("parameter_sources") or []:
            if not isinstance(source, dict):
                continue
            param_sources.append({
                "name": str(source.get("name") or "param")[:80],
                "role": source.get("role") or "unknown",
                "expr": str(source.get("expr") or "")[:200],
                "line": source.get("line"),
                "confidence": "inferred_from_code",
            })
        conditions = []
        for condition in candidate.get("frontend_conditions") or []:
            if isinstance(condition, dict):
                conditions.append({
                    "kind": condition.get("kind") or "condition",
                    "expr": str(condition.get("expr") or "")[:300],
                    "line": condition.get("line"),
                    "source": "model",
                })
        unresolved = [str(item)[:300] for item in (candidate.get("unresolved") or [])][:20]
        if self.storage.callsite_exists(asset["id"], method, template, original.get("line")):
            return False
        evidence_id = self.storage.add_evidence("model_callsite", None, {
            "callsite_id": original["id"],
            "asset_id": asset["id"],
            "line": original.get("line"),
            "evidence_quote": quote,
            "candidate": candidate,
        })
        self.storage.add_callsite({
            "asset_id": asset["id"],
            "source_url": asset.get("final_url"),
            "kind": "model_review",
            "method": method,
            "path_raw": candidate.get("path_raw") or original.get("path_raw"),
            "path_template": template,
            "base_url": candidate.get("base_url") or original.get("base_url"),
            "wrapper": original.get("wrapper"),
            "line": original.get("line"),
            "column_start": original.get("column_start"),
            "quote": redact_text(quote or original.get("quote") or "", []),
            "conditions": redact_data(conditions, self.secrets),
            "param_sources": redact_data(param_sources, self.secrets),
            "body_fields": redact_data(original.get("body_fields_json") or [], self.secrets),
            "unresolved": unresolved,
            "confidence": f"model_{candidate.get('confidence') or 'medium'}",
            "origin": original.get("origin"),
            "discovery": "model",
            "evidence_id": evidence_id,
        })
        return True

    def _resolve_context_requests(self, requests: list) -> list[dict]:
        if not isinstance(requests, list):
            return []
        results = []
        for request in requests[:4]:
            if not isinstance(request, dict):
                continue
            asset = self.storage.get_asset(str(request.get("asset_id") or ""))
            if not asset:
                results.append({"request": request, "error": "asset_id not found in this run"})
                continue
            path = self.run_dir / (asset.get("stored_path") or "")
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError as error:
                results.append({"request": request, "error": str(error)[:200]})
                continue
            if request.get("query"):
                query = str(request["query"])[:120]
                matches = []
                for index, line in enumerate(split_source_lines(text), 1):
                    if query and query in line:
                        matches.append({"line": index, "text": display_line(line)[:300]})
                    if len(matches) >= 20:
                        break
                results.append({"request": request, "matches": matches})
                continue
            lines = split_source_lines(text)
            try:
                start = max(1, int(request.get("start_line") or 1))
                end = min(len(lines), int(request.get("end_line") or start + 40))
            except (TypeError, ValueError):
                start, end = 1, min(40, len(lines))
            if end < start:
                start, end = end, start
            end = min(end, start + 80)
            results.append({
                "request": request,
                "start_line": start,
                "end_line": end,
                "code": "\n".join(
                    f"{n:>6}: {display_line(lines[n - 1])}"
                    for n in range(start, end + 1)
                ),
            })
        return results

    def summary(self) -> dict:
        callsites = self.storage.list_callsites()
        return {
            **self.totals,
            "last_run": self.last_stats,
            "stored_callsites": len(callsites),
            "by_confidence": {
                value: sum(1 for row in callsites if row.get("confidence") == value)
                for value in sorted({row.get("confidence") for row in callsites})
            },
            "errors": self.errors[-20:],
        }


def reindex_semantic_docs(run_dir: str | Path, storage, config,
                          *, force: bool = False) -> dict:
    """Re-run the Babel AST semantic indexer on captured JS assets in a run.

    Updates ``evidence/semantic/<asset_id>.json`` to schema v4 (early_guards,
    ui_handlers, emits, predicates, function end_lines) without touching
    existing SQLite callsites or endpoints.
    """
    import subprocess
    run_path = Path(run_dir)
    semantic_dir = run_path / "evidence" / "semantic"
    semantic_dir.mkdir(parents=True, exist_ok=True)
    helper = Path(config.static_analysis.js_helper)
    node = shutil.which(config.static_analysis.node_binary)
    if not helper.exists() or not node:
        return {"updated": 0, "skipped": 0, "error": "node_or_helper_missing"}

    target_lines: dict[str, set[int]] = {}
    for call in storage.list_callsites():
        asset_id = call.get("asset_id")
        line = call.get("line")
        if asset_id and isinstance(line, int):
            bucket = target_lines.setdefault(asset_id, set())
            for offset in range(max(1, line - 3), line + 4):
                bucket.add(offset)

    assets_to_index = []
    skipped = 0
    for asset in storage.list_assets():
        ctype = (asset.get("content_type") or "").lower()
        final_url = (asset.get("final_url") or "").lower().split("?")[0]
        is_script = (
            "javascript" in ctype or "ecmascript" in ctype
            or final_url.endswith((".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"))
        )
        if not is_script:
            skipped += 1
            continue
        stored = run_path / (asset.get("stored_path") or "")
        if not stored.exists():
            skipped += 1
            continue
        sem_path = semantic_dir / f"{asset['id']}.json"
        if not force and sem_path.exists():
            try:
                existing = json.loads(sem_path.read_text(encoding="utf-8"))
                if int(existing.get("schema_version") or 0) >= 6:
                    skipped += 1
                    continue
            except (OSError, ValueError):
                pass
        assets_to_index.append((asset, stored))

    updated = 0
    errors: list[str] = []
    batch_size = max(1, min(int(config.static_analysis.max_files_per_batch or 8), 8))
    with tempfile.TemporaryDirectory(prefix="reindex_sem_") as tmp_dir:
        tmp = Path(tmp_dir)
        for index in range(0, len(assets_to_index), batch_size):
            batch = assets_to_index[index:index + batch_size]
            manifest = [{
                "path": str(stored.resolve()),
                "url": asset.get("final_url"),
                "target_lines": sorted(target_lines.get(asset["id"], set())),
            } for asset, stored in batch]
            mf_path = tmp / f"manifest_{index}.json"
            out_path = tmp / f"out_{index}.json"
            mf_path.write_text(json.dumps({"files": manifest}, ensure_ascii=False), encoding="utf-8")
            try:
                proc = subprocess.run(
                    [node, str(helper), "--manifest", str(mf_path), "--out", str(out_path)],
                    capture_output=True, text=True, timeout=240,
                )
            except Exception as exc:
                errors.append(f"batch {index}: {exc}")
                continue
            if proc.returncode != 0 or not out_path.exists():
                errors.append(f"batch {index}: exit {proc.returncode} {proc.stderr[-300:]}")
                continue
            try:
                parsed = json.loads(out_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                errors.append(f"batch {index}: invalid json {exc}")
                continue
            by_path = {str(stored.resolve()): asset for asset, stored in batch}
            for item in parsed.get("files") or []:
                asset = by_path.get(item.get("path") or "")
                semantic = item.get("semantic")
                if not asset or not isinstance(semantic, dict):
                    continue
                sem_path = semantic_dir / f"{asset['id']}.json"
                sem_path.write_text(json.dumps({
                    "asset_id": asset["id"],
                    "source_url": asset.get("final_url"),
                    "line_base": 1,
                    "schema_version": semantic.get("schema_version", 4),
                    "coverage": semantic.get("coverage") or {},
                    "semantic": semantic,
                }, ensure_ascii=False), encoding="utf-8")
                updated += 1
    return {"updated": updated, "skipped": skipped, "errors": errors}
