"""Merge static callsites and observed traffic into reviewed endpoint records."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from urllib.parse import parse_qsl, urlsplit

from .util import (
    canonical_url, is_probable_api, origin, parse_json_or_none, redact_data,
    telemetry_likely,
)

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{16,64}$")
LONG_OPAQUE_RE = re.compile(r"^[A-Za-z0-9_-]{20,80}$")
NUMERIC_RE = re.compile(r"^\d+$")
TEMPLATE_VAR_RE = re.compile(r"\{[^}/]{1,60}\}|:[A-Za-z_][A-Za-z0-9_]*")


def _clean_path(path: str) -> str:
    if not path:
        return "/"
    path = path.split("#", 1)[0]
    path = re.sub(r"(\{[^}/]{1,60}\})(\{[^}/]{1,60}\})$", r"\1", path)
    path = re.sub(r"/{2,}", "/", path)
    if len(path) > 1:
        path = path.rstrip("/")
    return path or "/"


def _template_regex(template: str) -> re.Pattern:
    parts = []
    cursor = 0
    for match in re.finditer(r"\{[^}/]{1,60}\}|:[A-Za-z_][A-Za-z0-9_]*", template):
        parts.append(re.escape(template[cursor:match.start()]))
        parts.append(r"[^/]+")
        cursor = match.end()
    parts.append(re.escape(template[cursor:]))
    return re.compile("^" + "".join(parts) + "$")


def _opaque_segment(segment: str) -> bool:
    return bool(UUID_RE.match(segment) or HEX_RE.match(segment))


def _numeric_shape(path: str) -> str:
    return re.sub(r"/\d+(?=/|$)", "/{num}", path)


def _looks_api_request(request: dict, response: dict | None) -> bool:
    resource = (request.get("resource_type") or "").lower()
    method = (request.get("method") or "GET").upper()
    content_type = (response or {}).get("content_type") or ""
    if resource in {"document", "script", "stylesheet", "image", "font", "media", "websocket"}:
        if method in {"GET", "HEAD", "OPTIONS"} and "json" not in content_type.lower():
            return False
    if is_probable_api(method, request.get("url") or "", resource, content_type,
                       (response or {}).get("status")):
        return True
    path = (urlsplit(request.get("url") or "").path or "").lower()
    return any(hint in path for hint in ("/api", "/rest", "/graphql", "/rpc", "/query", "/mutation"))


def _body_fields(post_data: str | None, content_type: str) -> tuple[list[str], dict | None]:
    if not post_data:
        return [], None
    ctype = (content_type or "").lower()
    if "json" in ctype or post_data.lstrip().startswith(("{", "[")):
        payload = parse_json_or_none(post_data)
        if payload is None:
            return ["<invalid-json>"], None
        fields: list[str] = []

        def walk(value, prefix="", depth=0):
            if depth > 2:
                return
            if isinstance(value, dict):
                for key, item in value.items():
                    path = f"{prefix}.{key}" if prefix else str(key)
                    fields.append(path)
                    if isinstance(item, (dict, list)):
                        walk(item, path, depth + 1)
            elif isinstance(value, list) and value:
                walk(value[0], prefix + "[]", depth + 1)

        walk(payload)
        return fields[:60], payload
    if "x-www-form-urlencoded" in ctype:
        pairs = parse_qsl(post_data, keep_blank_values=True)
        return [key for key, _ in pairs][:60], None
    if "multipart/form-data" in ctype:
        return ["<multipart>"], None
    return ["<raw:" + (ctype or "unknown") + ">"], None


def _response_shape(response: dict | None) -> list[str]:
    if not response:
        return []
    payload = parse_json_or_none(response.get("body_text"))
    if payload is None:
        return []
    if isinstance(payload, dict):
        return [str(key) for key in list(payload.keys())[:40]]
    if isinstance(payload, list) and payload and isinstance(payload[0], dict):
        return ["[]." + str(key) for key in list(payload[0].keys())[:40]]
    return ["<array>"]


def _query_fields(url: str) -> tuple[list[dict], dict]:
    pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    fields = []
    for key, value in pairs:
        fields.append({"name": key, "sample": value[:200]})
    return fields, {key: value[:200] for key, value in pairs}


def _headers_subset(headers: dict | None) -> dict:
    wanted = {"content-type", "accept", "x-requested-with", "content-length"}
    return {key: value for key, value in (headers or {}).items() if key.lower() in wanted}


class MergeResult:
    def __init__(self):
        self.endpoints: list[dict] = []
        self.static_only = 0
        self.dynamic_only = 0
        self.both = 0
        self.excluded_requests: list[dict] = []
        self.unresolved_callsites: list[dict] = []

    def summary(self) -> dict:
        return {
            "endpoints": len(self.endpoints),
            "static_only": self.static_only,
            "dynamic_only": self.dynamic_only,
            "static_and_dynamic": self.both,
            "static_callsites": sum(len(item.get("callsites") or []) for item in self.endpoints),
            "observed_requests": sum(
                int((item.get("status") or {}).get("request_count") or 0)
                for item in self.endpoints
            ),
            "operations": len({item.get("operation_name") for item in self.endpoints
                               if item.get("operation_name")}),
            "unresolved_callsites": len(self.unresolved_callsites),
            "excluded_requests": len(self.excluded_requests),
        }


GENERIC_PLACEHOLDER_NAMES = {
    "endpoint", "path", "url", "uri", "route", "action", "method",
    "resource", "target", "expression", "computed", "param", "value",
}


def _generic_template(path: str) -> bool:
    placeholders = re.findall(r"\{([^}/]{1,60})\}", path or "")
    return any(name.strip().lower() in GENERIC_PLACEHOLDER_NAMES for name in placeholders)


def _route_like(path: str) -> bool:
    first = (path or "").strip("/").split("/", 1)[0]
    return bool(first
                and "{" not in first
                and "%7B" not in first.upper()
                and "%7D" not in first.upper()
                and re.match(r"^[A-Za-z][A-Za-z0-9._~-]{1,}$", first))


def _template_score(path: str) -> int:
    return sum(len(match.group(1)) for match in re.finditer(r"\{([^}/]{1,60})\}", path or ""))


def _prefer_template(record: dict, path: str) -> None:
    if _template_score(path) > _template_score(record.get("path_template") or ""):
        record["path_template"] = path


def build_endpoints(storage, config) -> MergeResult:
    callsites = storage.list_callsites()
    requests = storage.list_requests()
    responses = storage.list_responses()
    evidence = storage.list_evidence()
    response_by_request: dict[str, dict] = {}
    for response in responses:
        response_by_request.setdefault(response["request_id"], response)
    evidence_by_request: dict[str, list[str]] = defaultdict(list)
    for item in evidence:
        detail = item.get("detail_json") or {}
        request_id = detail.get("request_id")
        if request_id and item.get("kind") in {"response", "response_body"}:
            evidence_by_request[request_id].append(item["id"])

    static_templates = []
    for call in callsites:
        template = call.get("path_template")
        if template and _route_like(_clean_path(template)):
            static_templates.append({
                "method": call.get("method"),
                "path": _clean_path(template),
                "regex": _template_regex(_clean_path(template)),
                "call": call,
            })
    static_templates.sort(key=lambda item: len(item["path"]), reverse=True)
    wrapper_call_templates = {
        _clean_path(call.get("path_template"))
        for call in callsites
        if call.get("kind") == "wrapper_call" and call.get("path_template")
    }

    result = MergeResult()
    for call in callsites:
        if not call.get("path_template"):
            result.unresolved_callsites.append({
                "callsite_id": call["id"],
                "source_url": call.get("source_url"),
                "line": call.get("line"),
                "kind": call.get("kind"),
                "unresolved": call.get("unresolved_json"),
            })
            continue
        if call.get("discovery") == "internal":
            if _clean_path(template) in wrapper_call_templates:
                result.unresolved_callsites.append({
                    "callsite_id": call["id"],
                    "source_url": call.get("source_url"),
                    "line": call.get("line"),
                    "kind": call.get("kind"),
                    "unresolved": ["request helper implementation is represented by resolved wrapper call sites"],
                })
                continue
            internal_unreferenced = True
        else:
            internal_unreferenced = False

    def match_static(method: str, path: str) -> dict | None:
        best = None
        for item in static_templates:
            if item["method"] and item["method"] not in {method, "ANY"}:
                continue
            if _generic_template(item["path"]):
                continue
            if item["regex"].match(path):
                if best is None or len(item["path"]) > len(best["path"]):
                    best = item
        return best

    dynamic_rows = []
    numeric_groups: dict[tuple, set[str]] = defaultdict(set)
    for request in requests:
        response = response_by_request.get(request["id"])
        if not _looks_api_request(request, response):
            result.excluded_requests.append({
                "request_id": request["id"], "method": request.get("method"),
                "url": request.get("url"), "resource_type": request.get("resource_type"),
                "reason": "not an API-like request after classification",
            })
            continue
        path = _clean_path(urlsplit(request.get("url") or "").path or "/")
        try:
            request_origin = origin(request.get("url") or config.target.start_url)
        except ValueError:
            result.excluded_requests.append({
                "request_id": request["id"], "method": request.get("method"),
                "url": request.get("url"), "reason": "invalid or credential-bearing URL",
            })
            continue
        if request_origin not in config.target.allowed_origins:
            result.excluded_requests.append({
                "request_id": request["id"], "method": request.get("method"),
                "url": request.get("url"), "resource_type": request.get("resource_type"),
                "reason": "origin is outside the configured allowed_origins",
            })
            continue
        matched = match_static((request.get("method") or "GET").upper(), path)
        template = matched["path"] if matched else path
        if not matched:
            segments = [segment for segment in path.split("/") if segment]
            replaced = []
            for index, segment in enumerate(segments):
                if _opaque_segment(segment):
                    replaced.append("{id}")
                else:
                    replaced.append(segment)
            template = "/" + "/".join(replaced)
            if template != path:
                template = _clean_path(template)
            elif any(NUMERIC_RE.match(segment) for segment in segments):
                key = (
                    origin(request.get("url") or config.target.start_url),
                    request.get("method") or "GET", _numeric_shape(path),
                )
                numeric_groups[key].add(path)
                template = path
        dynamic_rows.append({
            "request": request, "response": response, "raw_path": path,
            "path_template": template, "static_match": matched,
        })
    for row in dynamic_rows:
        if row["path_template"] != row["raw_path"]:
            continue
        key = (
            origin(row["request"].get("url") or config.target.start_url),
            row["request"].get("method") or "GET", _numeric_shape(row["raw_path"]),
        )
        if len(numeric_groups.get(key, set())) >= 2:
            row["path_template"] = _clean_path(_numeric_shape(row["raw_path"]).replace("{num}", "{id}"))
            row["numeric_inferred"] = True
        else:
            row["numeric_inferred"] = False

    grouped: dict[str, dict] = {}

    def endpoint_for(*, method: str, path: str, origin_value: str,
                     operation: str | None) -> dict:
        method = method or "UNKNOWN"
        path = _clean_path(path)
        operation = operation or None
        structural = re.sub(r"\{[^}/]{1,60}\}", "{}", path)
        key = f"{origin_value}|{method}|{structural}|{operation or ''}"
        if key in grouped:
            return grouped[key]
        if method != "UNKNOWN":
            unknown_key = f"{origin_value}|UNKNOWN|{structural}|{operation or ''}"
            if unknown_key in grouped:
                record = grouped.pop(unknown_key)
                record["method"] = method
                record["endpoint_key"] = key
                grouped[key] = record
                return record
        record = {
            "endpoint_key": key,
            "method": method,
            "origin": origin_value,
            "path_template": path,
            "operation_name": operation,
            "callsites": [],
            "requests": [],
            "unresolved": set(),
            "discovery_sources": set(),
        }
        grouped[key] = record
        return record

    for call in callsites:
        template = call.get("path_template")
        if not template:
            continue
        if not _route_like(_clean_path(template)):
            result.unresolved_callsites.append({
                "callsite_id": call["id"],
                "source_url": call.get("source_url"),
                "line": call.get("line"),
                "kind": call.get("kind"),
                "unresolved": ["path starts with a placeholder or non-route segment"],
            })
            continue
        if _generic_template(_clean_path(template)):
            result.unresolved_callsites.append({
                "callsite_id": call["id"],
                "source_url": call.get("source_url"),
                "line": call.get("line"),
                "kind": call.get("kind"),
                "unresolved": ["generic request helper template; concrete endpoint is not resolved"],
            })
            continue
        method = call.get("method") or "UNKNOWN"
        call_origin = call.get("origin")
        if not call_origin:
            try:
                call_origin = origin(call.get("source_url") or config.target.start_url)
            except ValueError:
                call_origin = config.target.start_url
        if call_origin not in config.target.allowed_origins:
            result.unresolved_callsites.append({
                "callsite_id": call["id"],
                "source_url": call.get("source_url"),
                "line": call.get("line"),
                "kind": call.get("kind"),
                "unresolved": ["static callsite origin is outside allowed_origins"],
            })
            continue
        record = endpoint_for(method=method, path=template, origin_value=call_origin,
                              operation=None)
        _prefer_template(record, _clean_path(template))
        if internal_unreferenced:
            record["unresolved"].add(
                "request helper is not referenced by a resolved wrapper call site"
            )
        record["callsites"].append(call["id"])
        record["discovery_sources"].add("model" if call.get("discovery") == "model" else "static")
        for unresolved in call.get("unresolved_json") or []:
            record["unresolved"].add(str(unresolved)[:300])
        if method == "UNKNOWN":
            record["unresolved"].add("HTTP method unknown in static evidence")
        if call.get("kind") == "wrapper_call":
            record["discovery_sources"].add("static")
        if not record.get("callsite_evidence"):
            record["callsite_evidence"] = []
        if call.get("evidence_id"):
            record["callsite_evidence"].append(call["evidence_id"])
        if not record.get("static_conditions"):
            record["static_conditions"] = []
        for condition in call.get("conditions_json") or []:
            if isinstance(condition, dict):
                record["static_conditions"].append(condition)
        if not record.get("static_params"):
            record["static_params"] = []
        for param in call.get("param_sources_json") or []:
            if isinstance(param, dict):
                record["static_params"].append(param)

    for row in dynamic_rows:
        request = row["request"]
        response = row["response"]
        request_origin = origin(request.get("url") or config.target.start_url)
        operation = request.get("operation_name")
        record = endpoint_for(
            method=(request.get("method") or "GET").upper(),
            path=row["path_template"], origin_value=request_origin,
            operation=operation,
        )
        _prefer_template(record, _clean_path(row["path_template"]))
        record["requests"].append((request, response, row))
        record["discovery_sources"].add("dynamic")
        if request.get("failure"):
            record["unresolved"].add(f"request failed: {request['failure'][:200]}")
        if row.get("numeric_inferred"):
            record["unresolved"].add("numeric path segment inferred as object id from repeated observations")
        elif NUMERIC_RE.search(urlsplit(row["raw_path"]).path.rsplit("/", 1)[-1] or ""):
            record["unresolved"].add("numeric path segment kept literal; id templating not proven")
        if not row.get("static_match"):
            record["unresolved"].add("dynamic request has no matching static callsite")
        if response and response.get("truncated"):
            record["unresolved"].add("response body truncated by capture budget")
        if response and response.get("read_error"):
            record["unresolved"].add(f"response body unavailable: {response['read_error'][:160]}")

    # Variant records are grouped by query/body shape, not by URL alone.
    for record in grouped.values():
        variants: dict[tuple, dict] = {}
        action_refs: set[str] = set()
        evidence_refs: set[str] = set()
        statuses: dict[str, int] = defaultdict(int)
        background = 0
        for request, response, row in record["requests"]:
            query_fields, _ = _query_fields(request.get("url") or "")
            content_type = ((response or {}).get("content_type")
                            or (request.get("request_headers_json") or {}).get("content-type")
                            or "")
            body_keys, _ = _body_fields(request.get("post_data"), content_type)
            key = (
                tuple(sorted(field["name"] for field in query_fields)),
                tuple(sorted(body_keys)),
                (content_type or "").split(";")[0].lower(),
            )
            variant = variants.setdefault(key, {
                "query_fields": query_fields,
                "body_fields": body_keys,
                "body_samples": [],
                "content_types": [],
                "status_codes": {},
                "request_count": 0,
                "action_ids": [],
                "page_refs": [],
                "request_ids": [],
                "request_headers": _headers_subset(request.get("request_headers_json")),
                "response_shape": [],
                "temporal_association": "background" if not request.get("action_id") else "action_window",
                "background": not bool(request.get("action_id")),
                "failures": [],
            })
            variant["request_count"] += 1
            if request.get("post_data") and len(variant["body_samples"]) < 2:
                variant["body_samples"].append(request["post_data"][:2000])
            if content_type and content_type not in variant["content_types"]:
                variant["content_types"].append(content_type)
            status = str((response or {}).get("status") or ("FAILED" if request.get("failure") else "unknown"))
            variant["status_codes"][status] = variant["status_codes"].get(status, 0) + 1
            statuses[status] += 1
            if request.get("action_id"):
                action_refs.add(request["action_id"])
                if request["action_id"] not in variant["action_ids"]:
                    variant["action_ids"].append(request["action_id"])
            else:
                background += 1
            if request.get("page_ref") and request["page_ref"] not in variant["page_refs"]:
                variant["page_refs"].append(request["page_ref"])
            variant["request_ids"].append(request["id"])
            if response:
                shape = _response_shape(response)
                for field in shape:
                    if field not in variant["response_shape"]:
                        variant["response_shape"].append(field)
                evidence_refs.update(evidence_by_request.get(request["id"], []))
            if request.get("failure"):
                variant["failures"].append(request["failure"][:200])
        record["request_variants"] = list(variants.values())
        record["action_refs"] = sorted(action_refs)
        record["evidence_refs"] = sorted(evidence_refs | set(record.get("callsite_evidence") or []))
        record["statuses"] = dict(statuses)
        record["background_requests"] = background
        record["request_count"] = len(record["requests"])
        discovery = sorted(record["discovery_sources"])
        static = "static" in discovery or "model" in discovery
        dynamic = "dynamic" in discovery
        if static and dynamic:
            result.both += 1
        elif static:
            result.static_only += 1
        else:
            result.dynamic_only += 1
        if static and not dynamic:
            record["unresolved"].add("no dynamic request observed in this run")
        if dynamic and not static:
            record["unresolved"].add("no static callsite linked")
        if dynamic and not record.get("operation_name"):
            path = record["path_template"].lower()
            if any(hint in path for hint in ("graphql", "/rpc", "/query", "/mutation")):
                record["unresolved"].add("RPC/GraphQL operation name not extracted")
        if telemetry_likely(record["requests"][0][0]["url"] if record.get("requests") else "",
                            record["requests"][0][0].get("classification") if record.get("requests") else ""):
            record["telemetry_suspected"] = True
        if record["request_count"] >= 3 or len(action_refs) >= 2:
            evidence_level = "repeated"
        elif static and dynamic:
            evidence_level = "static+action_window"
        elif dynamic:
            evidence_level = "action_window"
        else:
            evidence_level = "static"
        record["status"] = {
            "static_candidate": static,
            "request_sent": dynamic,
            "response_received": any((response is not None) for _, response, _ in record["requests"]),
            "business_effect_confirmed": False,
            "business_effect_note": "not asserted by this demo",
            "evidence_level": evidence_level,
            "request_count": record["request_count"],
            "action_count": len(action_refs),
            "background_requests": background,
            "status_codes": dict(statuses),
            "failure_count": sum(1 for request, _, _ in record["requests"] if request.get("failure")),
        }
        record["request_variants"] = record["request_variants"][:20]
        for index, variant in enumerate(record["request_variants"], 1):
            variant["variant_id"] = f"variant_{index:02d}"
            variant["request_ids"] = variant["request_ids"][:20]
        record["unresolved"] = sorted(record["unresolved"])[:30]
        record["callsites"] = sorted(set(record["callsites"]))
        record["evidence_refs"] = record["evidence_refs"][:80]
        record["discovery_sources"] = discovery
        record["static_conditions"] = (record.get("static_conditions") or [])[:50]
        record["static_params"] = (record.get("static_params") or [])[:80]
        record.pop("requests", None)
        record.pop("callsite_evidence", None)

    ordered = sorted(grouped.values(), key=lambda item: (
        item["path_template"], item["method"], item["origin"], item.get("operation_name") or ""
    ))
    for record in ordered:
        endpoint_id = storage.upsert_endpoint(record)
        record["id"] = endpoint_id
        record["endpoint_id"] = endpoint_id
    result.endpoints = ordered
    return result


def endpoints_for_export(result: MergeResult) -> dict:
    return {
        "schema_version": 1,
        "summary": result.summary(),
        "endpoints": result.endpoints,
        "unresolved_callsites": result.unresolved_callsites,
        "excluded_requests": result.excluded_requests[:100],
    }
