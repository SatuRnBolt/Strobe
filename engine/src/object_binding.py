"""Bind API endpoints to the business objects and fields they require.

This module deliberately stops at the first two levels of object binding:

1. Which entity does an endpoint operate on?
2. Which fields of that entity are required or declared?

It does not claim that an object instance exists, that a state predicate is
true, or that the server will accept the request. Those need dynamic evidence.
"""

from __future__ import annotations

import json
import re
from collections import OrderedDict
from pathlib import Path
from urllib.parse import urlsplit

from .util import now_iso, stable_json

SCHEMA_VERSION = 1

# Resource words that carry business meaning. Values are canonical entity names.
ENTITY_WORDS = {
    "workflow": "Workflow",
    "workflows": "Workflow",
    "item": "Item",
    "items": "Item",
    "report": "Report",
    "reports": "Report",
    "notification": "Notification",
    "notifications": "Notification",
    "document": "Document",
    "documents": "Document",
    "order": "Order",
    "orders": "Order",
    "product": "Product",
    "products": "Product",
    "account": "Account",
    "accounts": "Account",
    "dashboard": "Dashboard",
    "dashboards": "Dashboard",
    "execution": "Execution",
    "executions": "Execution",
    "credential": "Credential",
    "credentials": "Credential",
    "project": "Project",
    "projects": "Project",
    "folder": "Folder",
    "folders": "Folder",
    "user": "User",
    "users": "User",
    "role": "Role",
    "roles": "Role",
    "tag": "Tag",
    "tags": "Tag",
    "variable": "Variable",
    "variables": "Variable",
    "api-key": "ApiKey",
    "api-keys": "ApiKey",
    "apikey": "ApiKey",
    "apikeys": "ApiKey",
    "invitation": "Invitation",
    "invitations": "Invitation",
    "license": "License",
    "licenses": "License",
    "setting": "Setting",
    "settings": "Setting",
    "provider": "Provider",
    "providers": "Provider",
    "secret": "Secret",
    "secrets": "Secret",
    "node": "Node",
    "nodes": "Node",
    "node-type": "NodeType",
    "node-types": "NodeType",
    "community-node-type": "CommunityNodeType",
    "community-node-types": "CommunityNodeType",
    "community-package": "CommunityPackage",
    "community-packages": "CommunityPackage",
    "webhook": "Webhook",
    "webhooks": "Webhook",
    "event": "Event",
    "events": "Event",
    "eventbus": "EventBus",
    "insight": "Insight",
    "insights": "Insight",
    "source-control": "SourceControl",
    "external-secret": "ExternalSecret",
    "external-secrets": "ExternalSecret",
    "mfa": "Mfa",
    "ldap": "Ldap",
    "sso": "Sso",
    "oidc": "Oidc",
    "saml": "Saml",
    "oauth1": "OAuth1",
    "oauth2": "OAuth2",
    "password": "Password",
    "session": "Session",
    "sessions": "Session",
    "login": "Session",
    "logout": "Session",
    "me": "User",
    "owner": "Owner",
    "auth": "Auth",
    "ai": "AI",
    "cta": "Cta",
    "test-webhook": "TestWebhook",
    "active-workflow": "Workflow",
    "active-workflows": "Workflow",
    "user-setting": "UserSetting",
    "user-settings": "UserSetting",
    "user-settings/nps-survey": "UserSetting",
    "project-relation": "ProjectRelation",
    "project-relations": "ProjectRelation",
    "role-mapping-rule": "RoleMappingRule",
    "role-mapping-rules": "RoleMappingRule",
    "credential-translation": "CredentialTranslation",
    "node-translation-header": "NodeTranslationHeader",
    "node-translation-headers": "NodeTranslationHeader",
    "dynamic-node-parameter": "DynamicNodeParameter",
    "dynamic-node-parameters": "DynamicNodeParameter",
    "local-resource-mapper-field": "ResourceMapperField",
    "local-resource-mapper-fields": "ResourceMapperField",
    "resource-mapper-field": "ResourceMapperField",
    "resource-mapper-fields": "ResourceMapperField",
    "resource-locator-result": "ResourceLocatorResult",
    "resource-locator-results": "ResourceLocatorResult",
    "action-result": "ActionResult",
    "insights": "Insight",
    "cta": "Cta",
}

PREFIX_SEGMENTS = {"rest", "api", "internal", "v1", "v2", "v3", "v4", "types", "type"}
ACTION_SEGMENTS = {
    "delete", "remove", "create", "new", "edit", "update", "patch", "save",
    "stop", "retry", "archive", "unarchive", "share", "transfer", "run",
    "execute", "test", "connect", "disconnect", "activate", "renew",
    "trigger", "start", "abort", "cancel", "pause", "resume", "publish",
    "unpublish", "clone", "duplicate", "dispatch", "invoke", "complete",
    "approve", "close", "reopen",
    "toggle", "config", "metadata", "initsso", "accept", "reject",
    "revoke", "reset", "find", "search", "count", "summary", "status",
    "preferences", "branches", "generate-key-pair", "pull-workfolder",
    "push-workfolder", "get-status", "get-branches", "from-url", "by-time",
    "by-workflow", "scopes", "options", "preview", "sync", "verify",
    "can-enable", "disable", "enable", "setup", "dismiss-banner", "survey",
    "password-reset-link", "nps-survey", "testmessage", "eventnames",
    "session-started", "error", "tree", "history",
    "password", "apply-suggestion", "free-credits", "become-creator",
    "request-trial", "request_trial", "community-registered", "qr",
    "test-connection", "timezones", "worker", "enterprise", "personal",
    "resolve-password-token", "resolve-signup-token", "resolve",
    "destination", "build", "chat", "ask-ai", "nps-survey",
    "detail", "details", "stats", "bootstrap", "summary",
}
GENERIC_FIELD_NAMES = {
    "id", "id2", "id3", "key", "key2", "uuid", "guid", "ref", "reference",
    "param", "value", "itemid", "objectid", "pk", "rowid", "index",
}
OPTIONAL_QUERY_NAMES = {
    "q", "query", "search", "keyword", "filter", "range", "tab", "page",
    "limit", "offset", "sort", "order", "force", "include", "exclude",
    "active", "type", "status", "mode", "source", "target",
}

CONTROL_FIELD_NAMES = {
    "includedata", "includescopes", "includefolders", "onlysharedwithme",
    "sharecredentials", "skip", "take", "sortby", "sort", "order", "limit",
    "offset", "page", "pagesize", "range", "tab", "q", "query", "search",
    "keyword", "filter", "filters", "preview", "dryrun", "force", "include",
    "exclude", "expand", "fields",
}

FIELD_SUFFIXES = (
    "Id", "ID", "Ids", "IDs", "_id", "_ids", "Uuid", "UUID", "Ref", "Key",
)


def _norm(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (value or "").lower()).strip("-")


def _split_words(value: str) -> list[str]:
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", value or "")
    return [part for part in re.split(r"[^A-Za-z0-9]+", value) if part]


def _title(value: str) -> str:
    parts = _split_words(value)
    if not parts:
        return "Unknown"
    return "".join(part[:1].upper() + part[1:] for part in parts)


def _singularize(word: str) -> str:
    lowered = (word or "").lower()
    if lowered.endswith("ies") and len(lowered) > 3:
        return lowered[:-3] + "y"
    if lowered.endswith(("sses", "shes", "ches", "xes", "zes")):
        return lowered[:-2]
    if lowered.endswith("s") and not lowered.endswith(("ss", "us", "is")):
        return lowered[:-1]
    return lowered


def entity_for_segment(segment: str) -> tuple[str | None, str]:
    """Return (canonical entity, confidence/reason) for a path resource word."""
    raw = (segment or "").strip().lower()
    raw = raw.split(".", 1)[0]
    if not raw:
        return None, "empty"
    if raw in ENTITY_WORDS:
        return ENTITY_WORDS[raw], "known_resource"
    # active-workflows -> workflows, project-relations -> relations
    parts = raw.split("-")
    for index in range(1, len(parts)):
        suffix = "-".join(parts[index:])
        if suffix in ENTITY_WORDS:
            return ENTITY_WORDS[suffix], "resource_suffix"
    singular = _singularize(raw)
    if singular in ENTITY_WORDS:
        return ENTITY_WORDS[singular], "singularized_resource"
    if raw in PREFIX_SEGMENTS or raw in ACTION_SEGMENTS:
        return None, "non_resource"
    return _title(singular), "heuristic_title"


def entity_for_field(name: str) -> tuple[str | None, str]:
    """Infer an entity from a request field name such as executionId."""
    raw = (name or "").strip()
    if not raw:
        return None, "empty"
    lowered = raw.lower()
    if lowered in GENERIC_FIELD_NAMES:
        return None, "generic_id"
    base = raw
    for suffix in FIELD_SUFFIXES:
        if base.endswith(suffix) and len(base) > len(suffix):
            base = base[: -len(suffix)]
            break
    base = base.strip("_")
    if not base:
        return None, "generic_id"
    norm = "-".join(part.lower() for part in _split_words(base))
    if not norm:
        norm = _norm(base)
    if norm in ENTITY_WORDS:
        return ENTITY_WORDS[norm], "field_entity"
    singular = _singularize(norm)
    if singular in ENTITY_WORDS:
        return ENTITY_WORDS[singular], "field_entity_singular"
    # parentFolderId -> folder, sourceWorkflowId -> workflow
    for word in sorted(ENTITY_WORDS, key=len, reverse=True):
        if norm == word or norm.endswith("-" + word) or norm.endswith("_" + word):
            return ENTITY_WORDS[word], "field_entity_suffix"
    return None, "plain_field"


def _path_segments(path: str) -> list[str]:
    path = urlsplit(path or "").path or "/"
    return [segment for segment in path.split("/") if segment]


def resource_objects(path: str) -> list[dict]:
    """Return resource objects in path order: [{segment, entity, confidence}]."""
    objects: list[dict] = []
    for segment in _path_segments(path):
        if segment.startswith("{") or segment.startswith(":"):
            continue
        lowered = segment.lower()
        if lowered in PREFIX_SEGMENTS or lowered in ACTION_SEGMENTS:
            continue
        if re.fullmatch(r"\d+", lowered):
            continue
        entity, reason = entity_for_segment(segment)
        if not entity:
            continue
        objects.append({
            "segment": segment,
            "entity": entity,
            "confidence": "high" if reason in {"known_resource", "resource_suffix"} else "medium",
            "reason": reason,
            "heuristic": reason == "heuristic_title",
        })
    if any(not item.get("heuristic") for item in objects):
        objects = [item for item in objects if not item.get("heuristic")]
    for item in objects:
        item.pop("heuristic", None)
    # Collapse repeated entity names (e.g. /projects/{id}/projects)
    unique = []
    seen = set()
    for item in objects:
        key = item["entity"]
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


def _field_object(objects: list[dict], entity: str | None) -> dict | None:
    if entity:
        for item in objects:
            if item["entity"] == entity:
                return item
    return objects[0] if objects else None


def _new_object(role: str, entity: str, confidence: str, reason: str) -> dict:
    return {
        "role": role,
        "entity": entity,
        "confidence": confidence,
        "reason": reason,
        "fields": [],
        "unknowns": [],
    }


def _object_for_entity(objects: list[dict], entity: str, *, role: str = "related",
                       confidence: str = "medium", reason: str = "field_reference") -> dict:
    for item in objects:
        if item["entity"] == entity:
            return item
    item = _new_object(role, entity, confidence, reason)
    objects.append(item)
    return item


def _related_object(objects: list[dict], entity: str, target_entity: str) -> dict:
    for item in objects:
        if item["entity"] == entity and item["role"] in {"parent", "related"}:
            return item
    role = "parent" if entity != target_entity else "related"
    item = _new_object(role, entity, "medium", "field_reference")
    objects.append(item)
    return item


def _is_control_field(name: str, *, query: bool = False) -> bool:
    normalized = re.sub(r"[^a-z0-9]", "", (name or "").lower())
    if normalized in CONTROL_FIELD_NAMES:
        return True
    if query and normalized in OPTIONAL_QUERY_NAMES:
        return True
    return False


def _add_field(obj: dict, *, name: str, source: str, source_name: str | None,
               confidence: str, required: str | None, value_kind: str | None = None,
               evidence: list[str] | None = None) -> None:
    if not name:
        return
    normalized_name = name.split(".")[-1]
    for existing in obj["fields"]:
        if existing["name"] == normalized_name and existing["source"] == source:
            existing["evidence_refs"] = sorted(set(existing.get("evidence_refs") or []) |
                                               set(evidence or []))
            if value_kind and not existing.get("value_kind"):
                existing["value_kind"] = value_kind
            return
    obj["fields"].append({
        "name": normalized_name,
        "source": source,
        "source_name": source_name,
        "confidence": confidence,
        "required": required,
        "value_kind": value_kind,
        "evidence_refs": sorted(set(evidence or [])),
    })


def _entity_for_param(param_name: str, objects: list[dict]) -> tuple[dict | None, str]:
    entity, reason = entity_for_field(param_name)
    if entity:
        target = _field_object(objects, entity)
        if target:
            return target, reason
        return _object_for_entity(
            objects, entity, role="related", confidence="medium", reason="field_reference",
        ), reason
    if len(objects) == 1:
        return objects[0], "single_object"
    return None, "ambiguous"


def bind_endpoint(endpoint: dict, callsites: list[dict]) -> dict:
    """Bind one merged endpoint to target/parent entities and fields."""
    path = endpoint.get("path_template") or "/"
    method = endpoint.get("method") or "UNKNOWN"
    resources = resource_objects(path)
    objects: list[dict] = []
    unknowns: list[str] = []
    controls: list[dict] = []

    if resources:
        target = resources[-1]
        objects.append(_new_object(
            "target", target["entity"], target["confidence"], target["reason"],
        ))
        for parent in resources[:-1]:
            objects.append(_new_object(
                "parent", parent["entity"], parent["confidence"], parent["reason"],
            ))
        target_obj = objects[0]
    else:
        target_obj = _new_object("target", "Unknown", "low", "no_resource_word")
        objects.append(target_obj)
        unknowns.append("无法从路径中确定目标实体")

    # Path parameters are structural requirements.
    # Also remember the immediately preceding resource segment for positional binding
    # (e.g. /pipelines/{id}/customAction binds {id} -> Pipeline even if customAction is unknown).
    segs = _path_segments(path)
    preceding_entity_by_param: dict[str, str] = {}
    last_resource_entity = None
    for seg in segs:
        if seg.startswith("{") and seg.endswith("}"):
            if last_resource_entity:
                preceding_entity_by_param[seg[1:-1]] = last_resource_entity
        elif seg.startswith(":"):
            if last_resource_entity:
                preceding_entity_by_param[seg[1:]] = last_resource_entity
        else:
            ent, _ = entity_for_segment(seg)
            if ent:
                last_resource_entity = ent

    for param_name in re.findall(r"\{([^}/]{1,80})\}|:([A-Za-z_][A-Za-z0-9_]*)", path):
        name = param_name[0] or param_name[1]
        obj, reason = _entity_for_param(name, objects)
        if obj is None and name in preceding_entity_by_param:
            obj = _field_object(objects, preceding_entity_by_param[name])
            reason = "positional_parent_resource"
        if obj is None:
            unknowns.append(f"路径参数 {name} 无法确定属于哪个对象")
            continue
        field_name = "id" if (entity_for_field(name)[0] == obj["entity"]
                              or name.lower() in GENERIC_FIELD_NAMES
                              or name.lower().endswith("id")) else name
        confidence = "high" if reason in {"field_entity", "field_entity_suffix"} else "medium"
        _add_field(obj, name=field_name, source="path_param", source_name=name,
                   confidence=confidence, required="yes")

    callsite_by_id = {item["id"]: item for item in callsites}
    endpoint_calls = [callsite_by_id[cid] for cid in endpoint.get("callsites") or []
                      if cid in callsite_by_id]
    default_refs = [call["id"] for call in endpoint_calls]

    for call in endpoint_calls:
        refs = [call["id"]]
        for param in call.get("param_sources_json") or []:
            if not isinstance(param, dict):
                continue
            role = param.get("role")
            name = str(param.get("name") or "")
            if role == "path":
                # Already handled from the path template.
                continue
            if _is_control_field(name, query=(role == "query")):
                controls.append({
                    "name": name,
                    "source": role or "parameter",
                    "evidence_refs": refs,
                })
                continue
            entity_hint, reason = entity_for_field(name)
            obj = (_related_object(objects, entity_hint, target_obj["entity"])
                   if entity_hint else target_obj)
            if obj is None:
                if name:
                    unknowns.append(f"参数 {name} 的所属对象不明确")
                continue
            if role == "query":
                field_name = "id" if name.lower().endswith(("id", "uuid", "key")) else name
                _add_field(obj, name=field_name, source="query_param", source_name=name,
                           confidence="medium" if entity_hint else "low",
                           required="no", evidence=refs)
            elif role == "body":
                field_name = "id" if name.lower().endswith(("id", "uuid", "key")) else name
                _add_field(obj, name=field_name, source="body_field", source_name=name,
                           confidence="high" if entity_hint else "medium",
                           required="declared", value_kind=param.get("source"),
                           evidence=refs)
        for field in call.get("body_fields_json") or []:
            if not isinstance(field, dict):
                continue
            name = str(field.get("name") or "")
            if _is_control_field(name):
                controls.append({
                    "name": name,
                    "source": "body_field",
                    "evidence_refs": refs,
                })
                continue
            entity_hint, _ = entity_for_field(name)
            obj = (_related_object(objects, entity_hint, target_obj["entity"])
                   if entity_hint else target_obj)
            if obj is None:
                unknowns.append(f"请求体字段 {name} 的所属对象不明确")
                continue
            field_name = "id" if name.lower().endswith(("id", "uuid", "key")) else name
            _add_field(obj, name=field_name, source="body_field", source_name=name,
                       confidence="high" if entity_hint else "medium",
                       required="declared", value_kind=field.get("value_kind"),
                       evidence=refs)

    # Dynamic request variants confirm fields that static code may have missed.
    for variant in endpoint.get("request_variants") or []:
        refs = [str(item) for item in variant.get("request_ids") or []][:10]
        for field in variant.get("query_fields") or []:
            name = str(field.get("name") or "")
            if not name or _is_control_field(name, query=True):
                if name:
                    controls.append({
                        "name": name, "source": "observed_query",
                        "evidence_refs": refs,
                    })
                continue
            entity_hint, _ = entity_for_field(name)
            obj = (_related_object(objects, entity_hint, target_obj["entity"])
                   if entity_hint else target_obj)
            if obj is None:
                continue
            field_name = "id" if name.lower().endswith(("id", "uuid", "key")) else name
            _add_field(obj, name=field_name, source="observed_query",
                       source_name=name, confidence="medium", required="no",
                       evidence=refs)
        for name in variant.get("body_fields") or []:
            if not isinstance(name, str):
                continue
            if _is_control_field(name):
                controls.append({
                    "name": name, "source": "observed_body",
                    "evidence_refs": refs,
                })
                continue
            entity_hint, _ = entity_for_field(name)
            obj = (_related_object(objects, entity_hint, target_obj["entity"])
                   if entity_hint else target_obj)
            if obj is None:
                unknowns.append(f"观测字段 {name} 的所属对象不明确")
                continue
            field_name = "id" if name.lower().endswith(("id", "uuid", "key")) else name
            _add_field(obj, name=field_name, source="observed_body",
                       source_name=name, confidence="high", required="observed",
                       evidence=refs)

    # A generic id on multiple objects is not enough evidence for a hard binding.
    if len(objects) > 1:
        for obj in objects:
            if obj["role"] == "target" and any(
                field["name"] == "id" and field["source"] == "path_param"
                for field in obj["fields"]
            ):
                break
        # No error here; confidence on each field already carries the uncertainty.

    for obj in objects:
        for field in obj["fields"]:
            if not field.get("evidence_refs") and default_refs:
                field["evidence_refs"] = list(default_refs)
        obj["fields"].sort(key=lambda item: (
            0 if item.get("required") == "yes" else 1,
            0 if item.get("source") == "path_param" else 1,
            item.get("name") or "",
        ))
        obj["unknowns"] = list(dict.fromkeys(obj.get("unknowns") or []))

    seen_controls = set()
    unique_controls = []
    for item in controls:
        key = (item["name"], item["source"])
        if key in seen_controls:
            continue
        seen_controls.add(key)
        unique_controls.append(item)

    has_fields = any(obj["fields"] for obj in objects)
    if not has_fields and target_obj["entity"] != "Unknown":
        unknowns.append("已推断实体，但没有找到明确的字段绑定")
    return {
        "endpoint_id": endpoint.get("endpoint_id") or endpoint.get("id"),
        "method": method,
        "path_template": path,
        "operation_name": endpoint.get("operation_name"),
        "target_entity": target_obj["entity"],
        "objects": objects,
        "controls": unique_controls,
        "confidence": "high" if target_obj["confidence"] == "high" else "medium"
        if target_obj["entity"] != "Unknown" else "low",
        "unknowns": list(dict.fromkeys(unknowns)),
        "evidence_refs": sorted(set(endpoint.get("evidence_refs") or [])),
    }


def build_object_bindings(storage, config, endpoints=None,
                          *, semantic_docs: list[dict] | None = None) -> dict:
    endpoints = endpoints if endpoints is not None else storage.list_endpoints()
    callsites = storage.list_callsites()
    apis = [bind_endpoint(endpoint, callsites) for endpoint in endpoints]
    apis.sort(key=lambda item: (item.get("path_template") or "", item.get("method") or ""))

    with_target = sum(1 for item in apis if item["target_entity"] != "Unknown")
    with_fields = sum(1 for item in apis if any(obj["fields"] for obj in item["objects"]))
    high_confidence = sum(1 for item in apis if item["confidence"] == "high")
    ambiguous = sum(1 for item in apis if item["unknowns"])
    entities: dict[str, dict] = {}
    for api in apis:
        for obj in api["objects"]:
            if obj["entity"] == "Unknown":
                continue
            entry = entities.setdefault(obj["entity"], {
                "entity": obj["entity"],
                "api_count": 0,
                "roles": {},
                "fields": {},
            })
            if obj["role"] == "target":
                entry["api_count"] += 1
            entry["roles"][obj["role"]] = entry["roles"].get(obj["role"], 0) + 1
            for field in obj["fields"]:
                field_entry = entry["fields"].setdefault(field["name"], {
                    "name": field["name"],
                    "sources": {},
                    "confidence": field["confidence"],
                })
                field_entry["sources"][field["source"]] = (
                    field_entry["sources"].get(field["source"], 0) + 1
                )

    payload = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": now_iso(),
        "run": {
            "run_id": storage.get_meta("run_id") if hasattr(storage, "get_meta") else None,
            "target": config.target.start_url,
            "identity": config.target.identity_label,
        },
        "summary": {
            "endpoints": len(apis),
            "with_target_entity": with_target,
            "with_field_bindings": with_fields,
            "high_confidence": high_confidence,
            "with_unknowns": ambiguous,
        },
        "entities": entities,
        "apis": apis,
        "limitations": [
            "对象实体和字段来自路径、参数名、请求体、静态代码分析和响应样本的证据；不代表服务端必填约束。",
            "通用 id、id2、key 等字段只有在能匹配到明确实体时才绑定，否则保留为 unknown。",
            "对象实例是否存在、当前状态和权限需要后续动态验证。",
        ],
    }
    if semantic_docs:
        from .static_object_binder import enrich_object_bindings_with_static
        endpoint_rows = {
            (row.get("endpoint_id") or row.get("id")): row
            for row in endpoints if isinstance(row, dict)
        }
        payload = enrich_object_bindings_with_static(
            payload, callsites, semantic_docs, endpoint_rows=endpoint_rows,
        )
    return payload


def _md_escape(value) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")[:300]


def export_object_bindings(payload: dict, run_dir: str | Path) -> dict:
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    json_path = run_dir / "object_bindings.json"
    md_path = run_dir / "object_bindings.md"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "# API 对象绑定",
        "",
        f"- 目标：{payload.get('run', {}).get('target')}",
        f"- 身份：{payload.get('run', {}).get('identity')}",
        f"- 接口数：{payload['summary']['endpoints']}",
        f"- 有目标实体：{payload['summary']['with_target_entity']}",
        f"- 有字段绑定：{payload['summary']['with_field_bindings']}",
        f"- 高置信度目标：{payload['summary']['high_confidence']}",
        "",
        "## 实体概览",
        "",
        "| 实体 | 作为目标出现 | 字段数 | 角色分布 |",
        "| --- | ---: | ---: | --- |",
    ]
    for entity, info in sorted(payload["entities"].items()):
        roles = ", ".join(f"{key}={value}" for key, value in sorted(info["roles"].items()))
        lines.append(
            f"| {entity} | {info['api_count']} | {len(info['fields'])} | {roles} |"
        )
    lines += [
        "",
        "## API 绑定",
        "",
        "| API | 目标实体 | 父对象 | 字段 | 置信度 | 备注 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for api in payload["apis"]:
        objects = api["objects"]
        target = next((obj for obj in objects if obj["role"] == "target"), None)
        parents = [obj for obj in objects if obj["role"] == "parent"]
        field_parts = []
        for obj in objects:
            for field in obj["fields"]:
                required = field.get("required")
                suffix = " *" if required in {"yes", "observed"} else ""
                field_parts.append(
                    f"{obj['entity']}.{field['name']} ({field['source']}{suffix})"
                )
        unknown = "; ".join(api["unknowns"][:2])
        lines.append(
            "| "
            + " | ".join([
                _md_escape(f"{api['method']} {api['path_template']}"),
                _md_escape(target["entity"] if target else "Unknown"),
                _md_escape(", ".join(obj["entity"] for obj in parents) or "—"),
                _md_escape(", ".join(field_parts) or "—"),
                _md_escape(api["confidence"]),
                _md_escape(unknown or "—"),
            ])
            + " |"
        )
    lines += [
        "",
        "`*` 表示路径参数或本次实际请求中出现过的字段，不是服务端必填校验。",
        "",
        "## 说明",
        "",
        "- `path_param`：URL 路径中的对象 ID，结构性必需。",
        "- `body_field`：前端请求体对象字面量中声明或实际发送的字段。",
        "- `query_param` / `observed_query`：查询字段，通常用于筛选或定位。",
        "- `observed_body`：本次动态请求中实际出现的字段。",
        "- `confidence` 只表示绑定证据强度，不代表服务端行为或权限。",
        "",
    ]
    lines += ["## 限制", ""]
    for item in payload.get("limitations") or []:
        lines.append(f"- {item}")
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"json_path": str(json_path), "md_path": str(md_path),
            "summary": payload.get("summary", {})}
