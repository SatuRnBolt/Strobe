"""Deterministic semantic investigation helpers.

These are the bounded query primitives an Agent may call later. They do not
upgrade a connection to "supported"; they return evidence, coverage and gaps.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .semantic_binding import load_semantic_docs
from .source_text import display_line, split_source_lines
from .util import redact_text


class SemanticInvestigator:
    def __init__(self, *, run_dir: str | Path, storage, docs: list[dict]):
        self.run_dir = Path(run_dir)
        self.storage = storage
        self.docs = docs
        self.assets = {
            asset.get("id"): asset for asset in storage.list_assets()
        }

    def _doc_for_asset(self, asset_id: str) -> dict | None:
        for doc in self.docs:
            if doc.get("asset_id") == asset_id:
                return doc
        return None

    def _path_for_asset(self, asset_id: str) -> Path | None:
        asset = self.assets.get(asset_id)
        if not asset or not asset.get("stored_path"):
            return None
        return self.run_dir / asset["stored_path"]

    def search_code(self, query: str, *, asset_scope: list[str] | None = None,
                    limit: int = 40) -> dict:
        """Bounded text search over already collected assets."""
        limit = max(1, min(int(limit or 30), 30))
        if not query:
            return {"matches": [], "truncated": False, "coverage": "empty_query"}
        scope = set(asset_scope or self.assets.keys())
        pattern = re.compile(re.escape(query))
        matches = []
        truncated = False
        for asset_id in scope:
            path = self._path_for_asset(asset_id)
            if not path or not path.exists():
                continue
            try:
                lines = split_source_lines(
                    path.read_text(encoding="utf-8", errors="replace")
                )
            except OSError:
                continue
            for number, line in enumerate(lines, 1):
                if query not in line:
                    continue
                if len(matches) >= limit:
                    truncated = True
                    break
                function = None
                doc = self._doc_for_asset(asset_id)
                if doc:
                    offset = sum(len(value) + 1 for value in lines[:number - 1])
                    for fn in (doc.get("semantic") or {}).get("functions") or []:
                        start = fn.get("start")
                        end = fn.get("end")
                        if isinstance(start, int) and isinstance(end, int) and start <= offset <= end:
                            function = fn.get("name")
                            break
                matches.append({
                    "asset_id": asset_id,
                    "asset_hash": (self.assets.get(asset_id) or {}).get("sha256"),
                    "line": number,
                    "function": function,
                    "quote": redact_text(display_line(line).strip()[:300], []),
                })
            if truncated:
                break
        return {
            "matches": matches,
            "truncated": truncated,
            "coverage": "bounded_text_search",
            "note": "零匹配不等于没有定义；需检查缺失 asset/截断索引",
        }

    def read_context(self, asset_id: str, start_line: int, end_line: int,
                     context_lines: int = 12) -> dict:
        path = self._path_for_asset(asset_id)
        if not path or not path.exists():
            return {"error": "asset_not_found", "asset_id": asset_id}
        lines = split_source_lines(
            path.read_text(encoding="utf-8", errors="replace")
        )
        doc = self._doc_for_asset(asset_id) or {}
        start = max(1, int(start_line) - context_lines)
        end = min(len(lines), int(end_line) + context_lines)
        end = min(end, start + 120)
        code = "\n".join(
            f"{number:>6}: {redact_text(display_line(lines[number - 1]), [])}"
            for number in range(start, end + 1)
        )
        if len(code) > 24000:
            code = code[:24000]
        return {
            "asset_id": asset_id,
            "asset_hash": (self.assets.get(asset_id) or {}).get("sha256"),
            "start_line": start,
            "end_line": end,
            "code": code,
            "coverage": (doc.get("coverage") or {}),
            "truncated": len(code) >= 24000,
        }

    def find_definitions(self, symbol: str, *, limit: int = 30) -> dict:
        results = []
        for doc in self.docs:
            semantic = doc.get("semantic") or {}
            for declaration in semantic.get("declarations") or []:
                if declaration.get("name") == symbol:
                    results.append({
                        "asset_id": doc.get("asset_id"),
                        "line": declaration.get("line"),
                        "function": declaration.get("function_name"),
                        "init": declaration.get("init"),
                        "init_call": declaration.get("init_call"),
                    })
            for function in semantic.get("functions") or []:
                if function.get("name") == symbol:
                    results.append({
                        "asset_id": doc.get("asset_id"),
                        "line": function.get("line"),
                        "function": function.get("name"),
                        "params": function.get("params"),
                        "kind": "function",
                    })
            if len(results) >= limit:
                break
        return {"definitions": results[:limit], "truncated": len(results) >= limit,
                "coverage": "semantic_documents"}

    def find_callers(self, function_name: str, *, limit: int = 40) -> dict:
        results = []
        for doc in self.docs:
            semantic = doc.get("semantic") or {}
            for call in semantic.get("calls") or []:
                if call.get("callee_name") == function_name:
                    results.append({
                        "asset_id": doc.get("asset_id"),
                        "line": call.get("line"),
                        "caller": call.get("function_name"),
                        "args": call.get("args"),
                        "callee": call.get("callee"),
                    })
            if len(results) >= limit:
                break
        return {"callers": results[:limit], "truncated": len(results) >= limit,
                "coverage": "semantic_documents"}

    def find_writers(self, field_name: str, *, limit: int = 40) -> dict:
        results = []
        for doc in self.docs:
            semantic = doc.get("semantic") or {}
            for assignment in semantic.get("assignments") or []:
                if field_name in (assignment.get("target") or ""):
                    source = assignment.get("source") or ""
                    if "response." in source:
                        source_kind = "http_response_candidate"
                    elif "data." in source or "event" in (assignment.get("target") or ""):
                        source_kind = "event_input"
                    elif "runWorkflow" in source:
                        source_kind = "http_call_candidate"
                    else:
                        source_kind = "unknown"
                    results.append({
                        "asset_id": doc.get("asset_id"),
                        "line": assignment.get("line"),
                        "function": assignment.get("function_name"),
                        "target": assignment.get("target"),
                        "source": source,
                        "source_kind": source_kind,
                    })
            for call in semantic.get("calls") or []:
                callee_text = call.get("callee") or ""
                if field_name not in callee_text:
                    continue
                if "set" not in (call.get("callee_name") or "").lower() and \
                        "write" not in callee_text.lower():
                    continue
                results.append({
                    "asset_id": doc.get("asset_id"),
                    "line": call.get("line"),
                    "function": call.get("function_name"),
                    "callee": call.get("callee"),
                    "args": call.get("args"),
                    "source_kind": "call_expression",
                })
            if len(results) >= limit:
                break
        return {
            "field": field_name,
            "writers": results[:limit],
            "truncated": len(results) >= limit,
            "coverage": "semantic_documents",
            "note": "多个写入者必须保留分支，不能按源码位置选最后一次写入作为运行时当前值",
        }

    def inspect_response(self, request_id: str, pointer: str = "") -> dict:
        responses = [row for row in self.storage.list_responses()
                     if row.get("request_id") == request_id]
        if not responses:
            return {"error": "response_not_found", "request_id": request_id}
        response = responses[-1]
        payload = None
        try:
            payload = json.loads(response.get("body_text") or "null")
        except (TypeError, ValueError):
            pass
        value = payload
        if pointer and payload is not None:
            for part in pointer.strip("$.").split("."):
                if not part:
                    continue
                match = re.match(r"(.+)\[(\d+)\]$", part)
                try:
                    if match:
                        value = value[match.group(1)][int(match.group(2))]
                    else:
                        value = value[part]
                except (KeyError, IndexError, TypeError):
                    value = None
                    break
        return {
            "request_id": request_id,
            "response_id": response.get("id"),
            "pointer": pointer,
            "value": value,
            "observed_at": response.get("received_at"),
            "coverage": "stored_response_snapshot",
        }

    def investigate_store_write(self, field_name: str) -> dict:
        definitions = self.find_definitions(field_name)
        writers = self.find_writers(field_name)
        setter_calls = self.find_callers("setActiveExecutionId")
        callers = []
        for call in setter_calls.get("callers") or []:
            source_expr = (call.get("args") or [None])[0]
            if source_expr and "response." in source_expr:
                source_kind = "http_response_candidate"
            elif source_expr and ("data." in source_expr or "event" in source_expr):
                source_kind = "event_input"
            elif source_expr in {"null", "void 0"}:
                source_kind = "clear_or_reset"
            else:
                source_kind = "caller_parameter"
            callers.append({**call, "source_expr": source_expr, "source_kind": source_kind})
        return {
            "goal": f"解析 {field_name} 的定义和写入来源",
            "definitions": definitions,
            "writers": writers,
            "setter_calls": callers,
            "status": "proposed" if (writers.get("writers") or callers) else "blocked",
            "unresolved": [
                "写入来源需要关联到具体请求或事件",
                "尚未证明多个写入者之间的执行顺序",
            ],
        }


def investigate_semantic(*, run_dir: str | Path, storage, bindings: dict,
                         fields: list[str] | None = None) -> dict:
    """n8n regression sample helper; not used by the generic queue."""
    docs = load_semantic_docs(run_dir)
    investigator = SemanticInvestigator(run_dir=run_dir, storage=storage, docs=docs)
    fields = fields or []
    reports = []
    for field in fields:
        reports.append(investigator.investigate_store_write(field))
    return {
        "schema_version": 1,
        "documents": len(docs),
        "reports": reports,
        "coverage": {
            "semantic_documents": len(docs),
            "truncated_documents": sum(
                1 for doc in docs
                if any((doc.get("coverage") or {}).get("truncated", {}).values())
            ),
        },
    }
