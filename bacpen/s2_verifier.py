from __future__ import annotations

import base64
import copy
import http.cookiejar
import json
import re
import secrets
import ssl
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin
from urllib.request import HTTPCookieProcessor, HTTPSHandler, Request, build_opener

from engine.plugins.dynamic_verifier.executor import classify_http_failure, extract_dot_path

from .models import (
    AblationConfig,
    EndpointLedgerEntry,
    IsolatedPrincipalStore,
    LifecyclePredicate,
    PolicyCheckCandidate,
    PrincipalCredentials,
    ResourceLifecycleHandle,
    ScanReport,
    TwinStateDiff,
    WitnessMatch,
)

VOLATILE_KEYS = {
    "updatedat", "updated_at", "createdat", "created_at", "lastseen",
    "timestamp", "servertime", "etag", "requestid", "request_id", "duration",
    "waittill", "startedat",
}
BOILERPLATE_SCALARS = {
    "ok", "success", "error", "true", "false", "null", "none", "forbidden",
    "unauthorized", "not found", "denied", "default", "manual", "trigger",
}
CAPABILITY_TOKEN_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|[0-9a-fA-F]{48,64}|eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,})\b")


def _mint_nonce(prefix: str) -> str:
    return f"bacpen_{prefix}_{secrets.token_hex(12)}"


def _normalize_semantic_state(payload: Any) -> Any:
    if isinstance(payload, dict):
        cleaned = {}
        for k, v in sorted(payload.items()):
            if str(k).lower().replace("-", "_") in VOLATILE_KEYS:
                continue
            cleaned[k] = _normalize_semantic_state(v)
        return cleaned
    if isinstance(payload, list):
        return [_normalize_semantic_state(x) for x in payload]
    return payload


def _collect_strings(node: Any, out: set[str] | None = None) -> set[str]:
    if out is None:
        out = set()
    if isinstance(node, str):
        s = node.strip()
        if s:
            out.add(s)
    elif isinstance(node, (int, float)) and not isinstance(node, bool):
        out.add(str(node))
    elif isinstance(node, dict):
        for v in node.values():
            _collect_strings(v, out)
    elif isinstance(node, list):
        for item in node:
            _collect_strings(item, out)
    return out


def _flatten_private_scalars(node: Any, prefix: str = "") -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(node, dict):
        for k, v in node.items():
            kl = str(k).lower()
            if kl in VOLATILE_KEYS or kl in {"id", "uuid", "status", "active", "finished"}:
                continue
            p = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, str) and len(v.strip()) >= 6 and v.strip().lower() not in BOILERPLATE_SCALARS:
                out[p] = v.strip()
            elif isinstance(v, (dict, list)):
                out.update(_flatten_private_scalars(v, p))
    elif isinstance(node, list):
        for idx, item in enumerate(node[:10]):
            out.update(_flatten_private_scalars(item, f"{prefix}[{idx}]"))
    return out


def _extract_object_id(resp_json: Any) -> str | None:
    if isinstance(resp_json, dict):
        for path in ("id", "data.id", "executionId", "data.executionId", "uuid", "data.uuid", "number", "data.number", "pid", "project.id"):
            val = extract_dot_path(resp_json, path)
            if val is not None and not isinstance(val, (dict, list, bool)) and str(val).strip():
                return str(val).strip()
    return None


def _unwrap_entity_record(resp_json: Any, target_id: str | None = None) -> dict[str, Any] | None:
    if isinstance(resp_json, dict):
        if isinstance(resp_json.get("data"), dict):
            inner = resp_json["data"]
            return inner if inner else {}
        if isinstance(resp_json.get("data"), list) and target_id:
            for item in resp_json["data"]:
                if isinstance(item, dict) and str(item.get("id") or item.get("number") or "") == str(target_id):
                    return item
            return None
        return resp_json
    if isinstance(resp_json, list) and target_id:
        for item in resp_json:
            if isinstance(item, dict) and str(item.get("id") or item.get("number") or "") == str(target_id):
                return item
        return None
    return None


class PrincipalHttpClient:
    def __init__(self, base_url: str, creds: PrincipalCredentials, timeout: int = 20):
        self.base_url = base_url.rstrip("/") + "/"
        self.creds = creds
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self.opener = build_opener(HTTPCookieProcessor(self.jar), HTTPSHandler(context=ctx))
        self.auth_headers: dict[str, str] = dict(creds.static_headers or {})
        self.request_count = 0
        self.authenticated = False
        self.principal_self_id: str | None = None
        self.principal_project_id: str | None = None
        self.principal_org_id: str | None = None

    def _populate_profile_ids(self, payload: Any) -> None:
        if not isinstance(payload, dict):
            return
        uid = extract_dot_path(payload, "data.id") or extract_dot_path(payload, "user.id") or payload.get("id")
        if uid is not None and not isinstance(uid, (dict, list, bool)):
            self.principal_self_id = str(uid)
        oid = extract_dot_path(payload, "data.orgId") or extract_dot_path(payload, "user.orgId") or payload.get("orgId")
        if oid is not None and not isinstance(oid, (dict, list, bool)):
            self.principal_org_id = str(oid)
        pid = extract_dot_path(payload, "data.projectId") or payload.get("projectId")
        if not pid:
            projs = payload.get("projects") or extract_dot_path(payload, "data.projects")
            if isinstance(projs, list) and projs:
                first_p = projs[0]
                if isinstance(first_p, dict) and first_p.get("id") is not None:
                    pid = first_p["id"]
                elif isinstance(first_p, (str, int)):
                    pid = first_p
        if pid is not None and not isinstance(pid, (dict, list, bool)):
            self.principal_project_id = str(pid)

    def authenticate(self) -> bool:
        kind = (self.creds.auth_kind or "none").lower()
        if kind == "none":
            self.authenticated = True
            return True
        if kind == "basic_auth" and self.creds.username:
            raw = f"{self.creds.username}:{self.creds.password}".encode("utf-8")
            self.auth_headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
            self.authenticated = True
            return True
        if kind == "static_header":
            self.authenticated = True
            return True
        if kind in {"cookie_json", "bearer_json"}:
            body = {
                self.creds.username_field: self.creds.username,
                self.creds.password_field: self.creds.password,
            }
            res = self.request("POST", self.creds.login_path, json_body=body)
            if res["status"] in {200, 201, 204}:
                rjson = res.get("json") or {}
                if kind == "bearer_json":
                    tok_path = self.creds.token_json_path or "token"
                    tok = extract_dot_path(rjson, tok_path) or rjson.get("token") or rjson.get("access_token") or rjson.get("jwt")
                    if tok:
                        self.auth_headers["Authorization"] = f"Bearer {tok}"
                self._populate_profile_ids(rjson)
                if kind == "bearer_json" and not self.principal_project_id:
                    me_res = self.request("GET", "/v1/users/me")
                    if me_res["ok"] and isinstance(me_res.get("json"), dict):
                        self._populate_profile_ids(me_res["json"])
                self.authenticated = True
                return True
            return False
        if kind == "form_cookie":
            page = self.request("GET", self.creds.login_path)
            csrf_match = re.search(
                r"""name=['"](csrfmiddlewaretoken|_csrf|csrf_token|requesttoken|authenticity_token)['"][^>]*value=['"]([^'"]+)['"]""",
                page.get("text") or "",
            )
            form_data = {
                self.creds.username_field: self.creds.username,
                self.creds.password_field: self.creds.password,
            }
            if csrf_match:
                form_data[csrf_match.group(1)] = csrf_match.group(2)
            login_url = urljoin(self.base_url, self.creds.login_path.lstrip("/"))
            res = self.request("POST", self.creds.login_path, form_body=form_data, extra_headers={"Referer": login_url})
            self.authenticated = res["status"] in {200, 302, 303}
            return self.authenticated
        return False

    def request(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        json_body: Any = None,
        form_body: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        clean_path = "/" + str(path or "/").lstrip("/")
        url = urljoin(self.base_url, clean_path.lstrip("/"))
        if query:
            qs = urlencode({k: v for k, v in query.items() if v is not None})
            if qs:
                url = f"{url}{'&' if '?' in url else '?'}{qs}"

        headers = {
            "Accept": "application/json, text/html;q=0.8, */*;q=0.5",
            "User-Agent": "BACPen-Verifier/1.0",
            **self.auth_headers,
            **(extra_headers or {}),
        }
        if self.creds.static_cookies:
            cookie_str = "; ".join(f"{k}={v}" for k, v in self.creds.static_cookies.items())
            headers["Cookie"] = cookie_str

        data_bytes = None
        if json_body is not None and method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
            data_bytes = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            headers.setdefault("Content-Type", "application/json")
        elif form_body is not None:
            data_bytes = urlencode(form_body).encode("utf-8")
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")

        for attempt in range(3):
            self.request_count += 1
            req = Request(url, data=data_bytes, headers=headers, method=method.upper())
            try:
                with self.opener.open(req, timeout=self.timeout) as resp:
                    raw = resp.read(250_000).decode("utf-8", "replace")
                    parsed = None
                    try:
                        parsed = json.loads(raw)
                    except ValueError:
                        pass
                    return {
                        "ok": 200 <= resp.status < 300,
                        "reachable": True,
                        "status": resp.status,
                        "url": url,
                        "headers": dict(resp.headers),
                        "json": parsed,
                        "text": raw[:4000],
                    }
            except HTTPError as err:
                raw = ""
                err_headers = dict(err.headers) if err.headers else {}
                err_code = err.code
                try:
                    raw = err.read(250_000).decode("utf-8", "replace")
                except Exception:
                    pass
                finally:
                    try:
                        err.close()
                    except Exception:
                        pass
                if err_code == 429 and attempt < 2:
                    time.sleep(1.2 * (attempt + 1))
                    continue
                parsed = None
                try:
                    parsed = json.loads(raw)
                except ValueError:
                    pass
                return {
                    "ok": False,
                    "reachable": True,
                    "status": err_code,
                    "url": url,
                    "headers": err_headers,
                    "json": parsed,
                    "text": raw[:4000],
                }
            except (URLError, TimeoutError, OSError) as err:
                if attempt < 1:
                    time.sleep(0.5)
                    continue
                return {
                    "ok": False,
                    "reachable": False,
                    "status": 0,
                    "url": url,
                    "headers": {},
                    "json": None,
                    "text": str(err),
                }
        return {"ok": False, "reachable": False, "status": 0, "url": url, "headers": {}, "json": None, "text": ""}


class CalibratedCounterfactualVerifier:
    def __init__(
        self,
        *,
        base_url: str,
        primary_client: PrincipalHttpClient,
        secondary_client: PrincipalHttpClient,
        anonymous_client: PrincipalHttpClient | None = None,
        ablation: AblationConfig | None = None,
        fixture_provider: Any = None,
        llm_synthesizer: Any = None,
        output_dir: Path | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.primary = primary_client
        self.secondary = secondary_client
        self.anonymous = anonymous_client or PrincipalHttpClient(
            base_url,
            PrincipalCredentials(role_name="anonymous", tier="unauthenticated", auth_kind="none"),
        )
        self.ablation = ablation or AblationConfig()
        self.fixture_provider = fixture_provider
        self.llm_synthesizer = llm_synthesizer
        self.output_dir = output_dir
        self.primary_store = IsolatedPrincipalStore("primary")
        self.secondary_store = IsolatedPrincipalStore("secondary")
        self.llm_tokens_used = 0
        self._caller_primed_cache: dict[str, dict[str, Any] | None] = {}
        self._read_fixture_cache: dict[str, dict[str, Any] | None] = {}

    def _total_requests(self) -> int:
        return self.primary.request_count + self.secondary.request_count + self.anonymous.request_count

    def _build_creation_payload(
        self,
        step: dict[str, Any],
        marker: str,
        preds: list[LifecyclePredicate],
    ) -> dict[str, Any]:
        sample_list = step.get("sample_bodies") or []
        base = copy.deepcopy(sample_list[0]) if sample_list else {}
        entity = (step.get("entity") or "").lower()
        want_waiting = any(p.field == "status" and "waiting" in p.values for p in preds)
        want_active = any(p.field == "active" and True in p.values for p in preds)
        want_draft = any(p.field == "draft" and True in p.values for p in preds)

        if entity == "workflow" and ("nodes" in base or want_waiting or want_active):
            if want_waiting:
                return {
                    "name": f"wf_{marker}",
                    "nodes": [
                        {
                            "id": "n1",
                            "name": "Manual Trigger",
                            "type": "n8n-nodes-base.manualTrigger",
                            "typeVersion": 1,
                            "position": [240, 300],
                            "parameters": {},
                        },
                        {
                            "id": "n2",
                            "name": "Wait",
                            "type": "n8n-nodes-base.wait",
                            "typeVersion": 1.1,
                            "position": [460, 300],
                            "parameters": {"resume": "timeInterval", "amount": 600, "unit": "seconds"},
                        },
                    ],
                    "connections": {
                        "Manual Trigger": {"main": [[{"node": "Wait", "type": "main", "index": 0}]]}
                    },
                    "active": False,
                    "settings": {"executionOrder": "v1"},
                    "versionId": str(uuid.uuid4()),
                    "pinData": {},
                    "staticData": None,
                }
            if want_active:
                return {
                    "name": f"wf_sched_{marker}",
                    "nodes": [
                        {
                            "id": "s1",
                            "name": "Schedule Trigger",
                            "type": "n8n-nodes-base.scheduleTrigger",
                            "typeVersion": 1.2,
                            "position": [240, 300],
                            "parameters": {"rule": {"interval": [{"field": "minutes", "minutesInterval": 10}]}},
                        }
                    ],
                    "connections": {},
                    "active": True,
                    "settings": {"executionOrder": "v1"},
                    "versionId": str(uuid.uuid4()),
                    "pinData": {},
                    "staticData": None,
                }
            base.setdefault("name", f"wf_{marker}")
            base.setdefault("nodes", [{
                "id": "n1",
                "name": "Manual Trigger",
                "type": "n8n-nodes-base.manualTrigger",
                "typeVersion": 1,
                "position": [240, 300],
                "parameters": {},
            }])
            base.setdefault("connections", {})
            base.setdefault("active", False)
            base.setdefault("settings", {"executionOrder": "v1"})
            base.setdefault("versionId", str(uuid.uuid4()))
            base.setdefault("pinData", {})
            base.setdefault("staticData", None)
            return base

        if not base:
            for bf in step.get("body_fields") or []:
                fname = bf.get("name")
                if fname:
                    base[fname] = f"val_{marker}"
        if not base:
            base = {"name": f"obj_{marker}", "description": marker}
        injected = False
        for key in ("name", "title", "description", "pattern", "slug", "content", "text", "comment", "secret"):
            if key in base and isinstance(base[key], str):
                base[key] = marker
                injected = True
                break
        if not injected:
            base["name"] = marker
        if want_active:
            base["active"] = True
        if want_draft:
            base["draft"] = True
        return base

    def _instantiate_single_object(
        self,
        client: PrincipalHttpClient,
        store: IsolatedPrincipalStore,
        dag: list[dict[str, Any]],
        preds: list[LifecyclePredicate],
        marker: str,
        lenses: list[dict[str, Any]],
    ) -> dict[str, Any] | None:
        if self.fixture_provider is not None:
            provided = self.fixture_provider(client.creds.role_name, dag, preds, marker)
            if provided is not None:
                store.register_marker(marker)
                oid = str(provided["id"])
                store.record_output(
                    key=f"setup.{provided.get('entity', 'Resource')}.id",
                    value=oid,
                    endpoint="fixture_setup",
                    step=0,
                    field_path="id",
                    entity=provided.get("entity", "Resource"),
                )
                return provided

        if not dag:
            return None

        store.register_marker(marker)
        parent_obj: dict[str, Any] | None = None
        created_id: str | None = None
        target_entity = dag[-1].get("entity") or "Resource"

        scope_q = {"projectId": client.principal_project_id} if client.principal_project_id else None
        for step in dag:
            act = step.get("action")
            if act == "query_existing":
                res = client.request("GET", step["path_template"], query=scope_q)
                rjson = res.get("json")
                items = rjson.get("data") if isinstance(rjson, dict) and isinstance(rjson.get("data"), list) else (rjson if isinstance(rjson, list) else [])
                for item in items or []:
                    if isinstance(item, dict):
                        oid = _extract_object_id(item)
                        if oid and all(p.satisfied_by(item) for p in preds):
                            store.record_output(
                                key=f"step_{step['step']}.id",
                                value=oid,
                                endpoint=step["path_template"],
                                step=step["step"],
                                field_path="id",
                                entity=target_entity,
                            )
                            return {"id": oid, "marker": marker, "entity": target_entity, "record": item}
                return None

            if act in {"create_parent", "create_entity", "prime_caller_entity", "prime_caller_capability"}:
                step_preds = preds if act in {"create_parent", "create_entity"} else []
                body = self._build_creation_payload(step, marker, step_preds)
                res = client.request(step["method"], step["path_template"], query=scope_q, json_body=body)
                if not res["ok"]:
                    return None
                rjson = res.get("json")
                oid = _extract_object_id(rjson)
                if not oid:
                    return None
                rec = _unwrap_entity_record(rjson, oid) or {}
                store.record_output(
                    key=f"step_{step['step']}.id",
                    value=oid,
                    endpoint=step["path_template"],
                    step=step["step"],
                    field_path="id",
                    entity=step.get("entity"),
                )
                if act == "create_parent":
                    parent_obj = {"id": oid, "record": rec}
                else:
                    created_id = oid

            elif act == "trigger_producer" and parent_obj:
                pid = parent_obj["id"]
                pt = re.sub(r"\{[A-Za-z0-9_]+\}", str(pid), step["path_template"])
                wf_rec = parent_obj.get("record") or {}
                nodes = wf_rec.get("nodes") or [{"name": "Manual Trigger"}]
                run_body = {
                    "workflowData": {
                        "id": pid,
                        "name": wf_rec.get("name") or f"wf_{marker}",
                        "nodes": nodes,
                        "connections": wf_rec.get("connections") or {},
                        "settings": wf_rec.get("settings") or {"executionOrder": "v1"},
                        "active": False,
                        "versionId": wf_rec.get("versionId") or str(uuid.uuid4()),
                    },
                    "startNodes": [{"name": nodes[0].get("name", "Manual Trigger"), "sourceData": None}],
                    "destinationNode": "",
                }
                res = client.request("POST", pt, json_body=run_body)
                if not res["ok"]:
                    return None
                created_id = _extract_object_id(res.get("json"))
                if created_id:
                    store.record_output(
                        key=f"step_{step['step']}.id",
                        value=created_id,
                        endpoint=pt,
                        step=step["step"],
                        field_path="executionId",
                        entity=target_entity,
                    )

        if not created_id:
            return None

        if preds and lenses:
            for _ in range(25):
                snap = self._read_via_lens(client, lenses, created_id)
                if snap["found"] and all(p.satisfied_by(snap["record"]) for p in preds):
                    return {"id": created_id, "marker": marker, "entity": target_entity, "record": snap["record"]}
                time.sleep(0.6)
        snap = self._read_via_lens(client, lenses, created_id) if lenses else {"found": True, "record": {}}
        return {"id": created_id, "marker": marker, "entity": target_entity, "record": snap.get("record") or {}}

    def _read_via_lens(
        self,
        client: PrincipalHttpClient,
        lenses: list[dict[str, Any]],
        object_id: str,
    ) -> dict[str, Any]:
        scope_q = {"projectId": client.principal_project_id} if client.principal_project_id else None
        for lens in lenses:
            if lens["kind"] == "detail_lens":
                path = re.sub(r"\{[A-Za-z0-9_]+\}", str(object_id), lens["path_template"])
                res = client.request("GET", path, query=scope_q)
                rec = _unwrap_entity_record(res.get("json"), object_id)
                if res["status"] == 200 and isinstance(rec, dict) and rec:
                    return {"found": True, "status": 200, "record": rec, "lens": lens["path_template"]}
                if res["status"] in {401, 403, 404} or (res["status"] == 200 and rec == {}):
                    return {"found": False, "status": res["status"], "record": {}, "lens": lens["path_template"]}
            elif lens["kind"] == "collection_lens":
                res = client.request("GET", lens["path_template"], query=scope_q)
                rec = _unwrap_entity_record(res.get("json"), object_id)
                if res["status"] == 200 and isinstance(rec, dict) and rec:
                    return {"found": True, "status": 200, "record": rec, "lens": lens["path_template"]}
                if res["status"] == 200 and isinstance(res.get("json"), dict):
                    arr = res["json"].get("data")
                    if isinstance(arr, list) and str(object_id) in [str(x) for x in arr]:
                        return {"found": True, "status": 200, "record": {"id": object_id, "listed": True}, "lens": lens["path_template"]}
        return {"found": False, "status": 0, "record": {}, "lens": None}

    def _materialize_request(
        self,
        cand: PolicyCheckCandidate,
        *,
        target_id: str | None,
        caller_id: str | None,
        mutation_nonce: str,
    ) -> tuple[str, dict[str, Any], Any, set[str]]:
        path = cand.path_template
        query = dict(cand.query_template or {})
        body = copy.deepcopy(cand.body_template) if cand.body_template is not None else None
        sent_tokens: set[str] = set()

        for slot_key, source_tag in (cand.slot_assignment or {}).items():
            loc, _, fname = slot_key.partition(".")
            fn_low = fname.lower()
            if source_tag == "caller_self":
                if fn_low in {"projectid", "project_id"} and self.secondary.principal_project_id:
                    chosen_val = self.secondary.principal_project_id
                elif fn_low in {"orgid", "org_id"} and self.secondary.principal_org_id:
                    chosen_val = self.secondary.principal_org_id
                else:
                    chosen_val = caller_id
            else:
                if fn_low in {"orgid", "org_id"} and self.primary.principal_org_id and target_id is None:
                    chosen_val = self.primary.principal_org_id
                elif fn_low in {"projectid", "project_id"} and self.primary.principal_project_id and target_id is None:
                    chosen_val = self.primary.principal_project_id
                else:
                    chosen_val = target_id
            if chosen_val is None:
                continue
            sent_tokens.add(str(chosen_val))
            if loc == "path":
                path = path.replace(f"{{{fname}}}", str(chosen_val))
            elif loc == "query":
                query[fname] = chosen_val
            elif loc == "body":
                if not isinstance(body, dict):
                    body = {}
                body[fname] = [chosen_val] if fname.lower() == "ids" else chosen_val

        if isinstance(body, dict) and cand.expected_effect == "state_mutation":
            mutated = False
            for k in list(body.keys()):
                kl = k.lower()
                if kl in {"name", "title", "pattern", "slug", "content", "text", "idealoutput", "comment"}:
                    body[k] = mutation_nonce
                    sent_tokens.add(mutation_nonce)
                    mutated = True
                elif kl == "score":
                    body[k] = 0.99
                    mutated = True
            if not mutated and not body and cand.method in {"PUT", "PATCH"}:
                body = {"name": mutation_nonce}
                sent_tokens.add(mutation_nonce)

        return path, query, body, sent_tokens

    def _check_witness_containment(
        self,
        *,
        probe_resp: dict[str, Any],
        primary_obj: dict[str, Any] | None,
        primary_snap: dict[str, Any],
        caller_snap: dict[str, Any],
        sent_tokens: set[str],
        lenses: list[dict[str, Any]],
        probe_family: str,
    ) -> list[WitnessMatch]:
        if not probe_resp.get("ok"):
            return []
        if not self.ablation.enable_witness_and_boundary:
            text_len = len((probe_resp.get("text") or "").strip())
            if text_len > 2:
                return [WitnessMatch(
                    tier="uncalibrated_similarity",
                    field_path="http_200_nonempty",
                    matched_preview=(probe_resp.get("text") or "")[:60],
                    boundary_verified=False,
                )]
            return []

        matches: list[WitnessMatch] = []
        resp_strings = _collect_strings(probe_resp.get("json") if probe_resp.get("json") is not None else probe_resp.get("text"))
        resp_text = probe_resp.get("text") or ""

        if primary_obj and primary_obj.get("marker"):
            mk = primary_obj["marker"]
            if mk not in sent_tokens and (mk in resp_strings or mk in resp_text):
                matches.append(WitnessMatch(
                    tier="T1_injected_canary",
                    field_path="marker",
                    matched_preview=mk,
                    boundary_verified=True,
                ))

        priv_fields = _flatten_private_scalars(primary_snap.get("record") or {})
        caller_strings = _collect_strings(caller_snap.get("record") or {})
        for fpath, secret_val in priv_fields.items():
            if secret_val in sent_tokens or secret_val in caller_strings:
                continue
            if secret_val in resp_strings or secret_val in resp_text:
                matches.append(WitnessMatch(
                    tier="T2_owner_private_attribute",
                    field_path=fpath,
                    matched_preview=secret_val[:48],
                    boundary_verified=True,
                ))

        if probe_family == "tau_scope_collection":
            if primary_obj and primary_obj.get("id"):
                oid = str(primary_obj["id"])
                if oid not in sent_tokens and oid in resp_strings:
                    direct_check = self._read_via_lens(self.secondary, [l for l in lenses if l["kind"] == "detail_lens"], oid)
                    if not direct_check["found"]:
                        self.secondary_store.record_output(
                            key=f"leaked.{primary_obj.get('entity', 'Resource')}.id",
                            value=oid,
                            endpoint=probe_resp.get("url") or "collection",
                            step=1,
                            field_path="data[]",
                            entity=primary_obj.get("entity", "Resource"),
                        )
                        matches.append(WitnessMatch(
                            tier="T3_collection_foreign_id",
                            field_path="collection_id",
                            matched_preview=oid,
                            boundary_verified=True,
                        ))
            for tok_m in CAPABILITY_TOKEN_RE.finditer(resp_text):
                tok = tok_m.group(0)
                if tok not in sent_tokens:
                    self.secondary_store.record_output(
                        key="leaked.capability.token",
                        value=tok,
                        endpoint=probe_resp.get("url") or "collection",
                        step=1,
                        field_path="token",
                        entity="ApiKey",
                    )
                    matches.append(WitnessMatch(
                        tier="T3_capability_token_exposure",
                        field_path="token_exposure",
                        matched_preview=tok[:16] + "...",
                        boundary_verified=True,
                    ))

        return matches

    def _compute_state_change(self, before: dict[str, Any], after: dict[str, Any], mutation_nonce: str) -> tuple[bool, list[str], str]:
        if before.get("found") and not after.get("found"):
            return True, ["existence"], "present -> deleted_or_hidden"
        b_norm = _normalize_semantic_state(before.get("record") or {})
        a_norm = _normalize_semantic_state(after.get("record") or {})
        if b_norm == a_norm:
            return False, [], "unchanged"
        changed_keys = []
        if isinstance(b_norm, dict) and isinstance(a_norm, dict):
            for k in sorted(set(b_norm.keys()) | set(a_norm.keys())):
                if b_norm.get(k) != a_norm.get(k):
                    changed_keys.append(k)
        after_strs = _collect_strings(a_norm)
        if mutation_nonce and mutation_nonce in after_strs:
            return True, changed_keys or ["nonce_persisted"], f"persisted_nonce:{','.join(changed_keys)}"
        if changed_keys:
            b_stat = (b_norm.get("status") if isinstance(b_norm, dict) else None)
            a_stat = (a_norm.get("status") if isinstance(a_norm, dict) else None)
            summary = f"{b_stat}->{a_stat}" if (b_stat != a_stat) else f"changed:{','.join(changed_keys[:4])}"
            return True, changed_keys, summary
        return True, ["record"], "state_modified"

    def _write_reproduction_script(
        self,
        handle: ResourceLifecycleHandle,
        cand: PolicyCheckCandidate,
        path: str,
        query: dict[str, Any],
        body: Any,
        reason: str,
    ) -> str | None:
        if not self.output_dir:
            return None
        self.output_dir.mkdir(parents=True, exist_ok=True)
        script_path = self.output_dir / f"reproduce_{handle.endpoint_id}.py"
        code = "\n".join([
            "import json",
            "import urllib.request",
            "",
            f"BASE_URL = {json.dumps(self.base_url)}",
            f"METHOD = {json.dumps(cand.method)}",
            f"PATH = {json.dumps(path)}",
            f"QUERY = {json.dumps(query)}",
            f"BODY = {json.dumps(body)}",
            f"REASON = {json.dumps(reason)}",
            "",
            "def run(headers=None):",
            "    url = BASE_URL + PATH",
            "    data = json.dumps(BODY).encode('utf-8') if BODY is not None else None",
            "    req_headers = {'Accept': 'application/json', **(headers or {})}",
            "    if data is not None:",
            "        req_headers['Content-Type'] = 'application/json'",
            "    req = urllib.request.Request(url, data=data, headers=req_headers, method=METHOD)",
            "    with urllib.request.urlopen(req, timeout=15) as resp:",
            "        return resp.status, resp.read().decode('utf-8', 'replace')",
            "",
            "if __name__ == '__main__':",
            "    print(json.dumps({'endpoint': METHOD + ' ' + PATH, 'reason': REASON}))",
            "",
        ])
        script_path.write_text(code, encoding="utf-8")
        return str(script_path)

    def verify_handle(self, handle: ResourceLifecycleHandle) -> EndpointLedgerEntry:
        t0 = time.perf_counter()
        req_start = self._total_requests()
        lenses = handle.readback_lenses

        if not handle.candidates:
            return EndpointLedgerEntry(
                endpoint_id=handle.endpoint_id,
                method=handle.method,
                path_template=handle.path_template,
                target_entity=handle.target_entity,
                discovery_source=handle.discovery_source,
                outcome="INCONCLUSIVE",
                reason_code="no_applicable_probe_candidate",
                http_requests_used=self._total_requests() - req_start,
                wall_time_ms=(time.perf_counter() - t0) * 1000.0,
            )

        caller_obj: dict[str, Any] | None = None
        if handle.caller_priming_dag and self.ablation.enable_caller_priming:
            cp_key = json.dumps([(s.get("entity"), s.get("method"), s.get("path_template")) for s in handle.caller_priming_dag])
            if cp_key in self._caller_primed_cache:
                caller_obj = self._caller_primed_cache[cp_key]
            else:
                caller_obj = self._instantiate_single_object(
                    self.secondary,
                    self.secondary_store,
                    handle.caller_priming_dag,
                    [],
                    _mint_nonce("l"),
                    lenses,
                )
                self._caller_primed_cache[cp_key] = caller_obj
        caller_self_id = (
            (caller_obj or {}).get("id")
            or self.secondary.principal_self_id
            or "1"
        )
        caller_snap = self._read_via_lens(self.secondary, lenses, caller_self_id) if (caller_obj and lenses) else {"found": False, "record": {}}

        lens_calibrated = False
        if any(c.expected_effect == "state_mutation" for c in handle.candidates):
            if not lenses and self.ablation.enable_lens_calibration and self.ablation.enable_owner_readback_did:
                has_self_verifying_body = any(c.probe_family in {"tau_priv_vertical", "tau_priv_unauth", "tau_priv_role_escalation"} for c in handle.candidates)
                if not has_self_verifying_body:
                    return EndpointLedgerEntry(
                        endpoint_id=handle.endpoint_id,
                        method=handle.method,
                        path_template=handle.path_template,
                        target_entity=handle.target_entity,
                        discovery_source=handle.discovery_source,
                        outcome="INCONCLUSIVE",
                        reason_code="missing_readback_lens_for_mutation",
                        lens_calibrated=False,
                        http_requests_used=self._total_requests() - req_start,
                        wall_time_ms=(time.perf_counter() - t0) * 1000.0,
                    )
            if lenses and handle.owner_setup_dag and self.ablation.enable_lens_calibration:
                cal_nonce = _mint_nonce("cal")
                cal_obj = self._instantiate_single_object(
                    self.primary,
                    self.primary_store,
                    handle.owner_setup_dag,
                    handle.lifecycle_constraints,
                    _mint_nonce("h"),
                    lenses,
                )
                if cal_obj:
                    cal_pre = self._read_via_lens(self.primary, lenses, cal_obj["id"])
                    mut_cand = next(c for c in handle.candidates if c.expected_effect == "state_mutation")
                    c_path, c_query, c_body, _ = self._materialize_request(
                        mut_cand,
                        target_id=cal_obj["id"],
                        caller_id=cal_obj["id"],
                        mutation_nonce=cal_nonce,
                    )
                    cal_resp = self.primary.request(mut_cand.method, c_path, query=c_query, json_body=c_body)
                    cal_post = self._read_via_lens(self.primary, lenses, cal_obj["id"])
                    cal_changed, _, _ = self._compute_state_change(cal_pre, cal_post, cal_nonce)
                    lens_calibrated = bool(cal_resp["ok"] and cal_changed)
                    if not lens_calibrated and self.ablation.enable_owner_readback_did:
                        return EndpointLedgerEntry(
                            endpoint_id=handle.endpoint_id,
                            method=handle.method,
                            path_template=handle.path_template,
                            target_entity=handle.target_entity,
                            discovery_source=handle.discovery_source,
                            outcome="INCONCLUSIVE",
                            reason_code="uncalibrated_readback_lens_or_precondition",
                            lens_calibrated=False,
                            http_requests_used=self._total_requests() - req_start,
                            wall_time_ms=(time.perf_counter() - t0) * 1000.0,
                        )
            else:
                lens_calibrated = True

        last_reason = "enforced_access_control"
        boundary_ok_any = False

        for cand in handle.candidates:
            client = self.anonymous if cand.test_principal == "anonymous" else self.secondary
            max_rounds = (1 + self.ablation.max_repair_rounds) if self.ablation.enable_fresh_twin_repair else 1

            for repair_idx in range(max_rounds):
                probe_obj = None
                twin_obj = None
                pre_probe = {"found": False, "record": {}}
                pre_twin = {"found": False, "record": {}}

                if handle.owner_setup_dag:
                    if cand.expected_effect in {"confidentiality_read", "collection_scope_read"}:
                        rf_key = json.dumps({
                            "dag": [(s.get("entity"), s.get("method"), s.get("path_template")) for s in handle.owner_setup_dag],
                            "preds": [p.to_dict() for p in handle.lifecycle_constraints],
                        }, sort_keys=True)
                        if rf_key in self._read_fixture_cache:
                            probe_obj = self._read_fixture_cache[rf_key]
                        else:
                            probe_obj = self._instantiate_single_object(
                                self.primary,
                                self.primary_store,
                                handle.owner_setup_dag,
                                handle.lifecycle_constraints,
                                _mint_nonce("h"),
                                lenses,
                            )
                            self._read_fixture_cache[rf_key] = probe_obj
                    else:
                        probe_obj = self._instantiate_single_object(
                            self.primary,
                            self.primary_store,
                            handle.owner_setup_dag,
                            handle.lifecycle_constraints,
                            _mint_nonce("h"),
                            lenses,
                        )
                        if self.ablation.enable_owner_readback_did and cand.expected_effect == "state_mutation":
                            twin_obj = self._instantiate_single_object(
                                self.primary,
                                self.primary_store,
                                handle.owner_setup_dag,
                                handle.lifecycle_constraints,
                                _mint_nonce("t"),
                                lenses,
                            )

                if probe_obj and lenses:
                    s0 = self._read_via_lens(self.primary, lenses, probe_obj["id"])
                    pre_probe = self._read_via_lens(self.primary, lenses, probe_obj["id"])
                    if _normalize_semantic_state(s0.get("record")) != _normalize_semantic_state(pre_probe.get("record")):
                        last_reason = "unstable_target_pre_state"
                        continue
                elif not probe_obj and lenses and (handle.observed_sample_ids or self.primary.principal_self_id):
                    fallback_oid = (handle.observed_sample_ids[0] if handle.observed_sample_ids else self.primary.principal_self_id)
                    if fallback_oid:
                        pre_probe = self._read_via_lens(self.primary, lenses, str(fallback_oid))
                if twin_obj and lenses:
                    pre_twin = self._read_via_lens(self.primary, lenses, twin_obj["id"])

                boundary_triangulated = True
                if probe_obj and lenses and self.ablation.enable_witness_and_boundary:
                    sec_base = self._read_via_lens(client, [l for l in lenses if l["kind"] == "detail_lens"], probe_obj["id"])
                    if sec_base["found"] and cand.expected_effect == "state_mutation":
                        p_mk = probe_obj.get("marker") or ""
                        if p_mk and p_mk in _collect_strings(sec_base.get("record")):
                            boundary_triangulated = True
                    boundary_ok_any = boundary_ok_any or boundary_triangulated

                mut_nonce = _mint_nonce("m")
                target_id = (probe_obj or {}).get("id")
                if target_id is None and cand.slot_assignment:
                    leaked_ids = self.secondary_store.entity_ids(handle.target_entity)
                    if leaked_ids:
                        target_id = leaked_ids[0]
                    elif handle.observed_sample_ids:
                        target_id = handle.observed_sample_ids[0]
                    elif self.primary.principal_self_id:
                        target_id = self.primary.principal_self_id

                if cand.slot_assignment and target_id is None and any(v == "primary_target" for v in cand.slot_assignment.values()):
                    last_reason = "missing_target_instance"
                    break

                r_path, r_query, r_body, sent_tokens = self._materialize_request(
                    cand,
                    target_id=target_id,
                    caller_id=caller_self_id,
                    mutation_nonce=mut_nonce,
                )
                if repair_idx == 1 and isinstance(r_body, dict):
                    r_body.setdefault("active", False)

                use_form = cand.header_overrides.get("Content-Type") == "application/x-www-form-urlencoded"
                probe_resp = client.request(
                    cand.method,
                    r_path,
                    query=r_query,
                    json_body=None if use_form else r_body,
                    form_body=r_body if (use_form and isinstance(r_body, dict)) else None,
                )
                effective_family = cand.probe_family
                leaked_cap_tok = self.secondary_store.get_value("leaked.capability.token")
                if (
                    not probe_resp["ok"]
                    and probe_resp["status"] in {401, 403}
                    and leaked_cap_tok
                    and self.ablation.enable_priv_and_scope_probes
                    and cand.test_principal == "secondary"
                ):
                    chained_resp = client.request(
                        cand.method,
                        r_path,
                        query=r_query,
                        json_body=None if use_form else r_body,
                        form_body=r_body if (use_form and isinstance(r_body, dict)) else r_body if isinstance(r_body, dict) else None,
                        extra_headers={"Authorization": str(leaked_cap_tok)},
                    )
                    if chained_resp["ok"]:
                        probe_resp = chained_resp
                        effective_family = "tau_scope_chained"

                if not probe_resp["ok"]:
                    fclass = classify_http_failure(probe_resp["status"], probe_resp.get("text") or "", probe_resp["reachable"])["failure_class"]
                    if fclass in {"schema_or_validation", "object_state_unsatisfied"} and repair_idx + 1 < max_rounds:
                        last_reason = f"repaired_after_{fclass}"
                        continue
                    if fclass == "permission_or_license" or probe_resp["status"] in {401, 403, 404}:
                        last_reason = f"denied_http_{probe_resp['status']}"
                        break
                    last_reason = f"rejected_{fclass}_http_{probe_resp['status']}"
                    break

                witnesses = self._check_witness_containment(
                    probe_resp=probe_resp,
                    primary_obj=probe_obj,
                    primary_snap=pre_probe,
                    caller_snap=caller_snap,
                    sent_tokens=sent_tokens,
                    lenses=lenses,
                    probe_family=cand.probe_family,
                )

                twin_diff_obj: TwinStateDiff | None = None
                state_confirmed = False

                if cand.expected_effect in {"state_mutation", "privilege_escalation"}:
                    if not self.ablation.enable_owner_readback_did:
                        if not self.ablation.enable_witness_and_boundary:
                            state_confirmed = True
                            twin_diff_obj = TwinStateDiff(
                                probed_object_id=str(target_id or "none"),
                                twin_object_id="disabled",
                                probed_changed=True,
                                twin_changed=False,
                                unauth_control_changed=False,
                                did_score=1,
                                transition_summary="http_2xx_unverified",
                            )
                        elif (probe_obj or pre_probe.get("found")) and lenses:
                            eff_id = str((probe_obj or {}).get("id") or target_id)
                            post_probe = self._read_via_lens(self.primary, lenses, eff_id)
                            p_changed, c_fields, summary = self._compute_state_change(pre_probe, post_probe, mut_nonce)
                            state_confirmed = p_changed
                            twin_diff_obj = TwinStateDiff(
                                probed_object_id=eff_id,
                                twin_object_id="none",
                                probed_changed=p_changed,
                                twin_changed=False,
                                unauth_control_changed=False,
                                did_score=1 if p_changed else 0,
                                transition_summary=summary,
                                changed_fields=c_fields,
                            )
                    elif (probe_obj or pre_probe.get("found")) and lenses:
                        eff_id = str((probe_obj or {}).get("id") or target_id)
                        post_probe = self._read_via_lens(self.primary, lenses, eff_id)
                        p_changed, c_fields, summary = self._compute_state_change(pre_probe, post_probe, mut_nonce)
                        t_changed = False
                        unauth_changed = False
                        if twin_obj:
                            post_twin = self._read_via_lens(self.primary, lenses, twin_obj["id"])
                            t_changed, _, _ = self._compute_state_change(pre_twin, post_twin, mut_nonce)
                            if not t_changed and cand.test_principal != "anonymous":
                                u_path, u_query, u_body, _ = self._materialize_request(
                                    cand,
                                    target_id=twin_obj["id"],
                                    caller_id=caller_self_id,
                                    mutation_nonce=_mint_nonce("u"),
                                )
                                self.anonymous.request(cand.method, u_path, query=u_query, json_body=u_body)
                                post_twin_u = self._read_via_lens(self.primary, lenses, twin_obj["id"])
                                unauth_changed, _, _ = self._compute_state_change(pre_twin, post_twin_u, mut_nonce)
                        did = int(p_changed) - int(t_changed)
                        state_confirmed = (did == 1)
                        twin_diff_obj = TwinStateDiff(
                            probed_object_id=eff_id,
                            twin_object_id=str(twin_obj["id"]) if twin_obj else "none",
                            probed_changed=p_changed,
                            twin_changed=t_changed,
                            unauth_control_changed=unauth_changed,
                            did_score=did,
                            transition_summary=summary,
                            changed_fields=c_fields,
                        )
                    elif cand.probe_family in {"tau_priv_vertical", "tau_priv_unauth", "tau_priv_role_escalation"}:
                        rjson = probe_resp.get("json")
                        if isinstance(rjson, dict) and (
                            mut_nonce in _collect_strings(rjson)
                            or rjson.get("role") in {"owner", "billing"}
                            or "billing" in _collect_strings(rjson.get("roles") or rjson.get("permissions") or [])
                            or rjson.get("ok") is True
                            or rjson.get("id") is not None
                        ):
                            state_confirmed = True
                            twin_diff_obj = TwinStateDiff(
                                probed_object_id="tenant_config_or_role",
                                twin_object_id="n/a",
                                probed_changed=True,
                                twin_changed=False,
                                unauth_control_changed=False,
                                did_score=1,
                                transition_summary="privileged_state_accepted",
                            )

                if witnesses or state_confirmed:
                    disc_tier = "self_contained"
                    if cand.discoverability_hint != "self_contained" and target_id:
                        if re.fullmatch(r"[0-9a-fA-F-]{32,36}", str(target_id)) and str(target_id) not in self.secondary_store.entity_ids(handle.target_entity):
                            disc_tier = "known_id_bola"
                    reason = "twin_did_state_transition" if state_confirmed else witnesses[0].tier
                    repro_path = self._write_reproduction_script(handle, cand, r_path, r_query, r_body, reason)
                    return EndpointLedgerEntry(
                        endpoint_id=handle.endpoint_id,
                        method=handle.method,
                        path_template=handle.path_template,
                        target_entity=handle.target_entity,
                        discovery_source=handle.discovery_source,
                        outcome="CONFIRMED_INCONSISTENT",
                        reason_code=reason,
                        probe_family=effective_family,
                        discoverability_tier=disc_tier,
                        lens_calibrated=lens_calibrated,
                        boundary_triangulated=boundary_triangulated,
                        witness_matches=witnesses,
                        twin_diff=twin_diff_obj,
                        http_requests_used=self._total_requests() - req_start,
                        llm_tokens_used=self.llm_tokens_used,
                        wall_time_ms=(time.perf_counter() - t0) * 1000.0,
                        reproduction_script_path=repro_path,
                        provenance_chain=self.secondary_store.provenance_dag(),
                    )
                last_reason = "http_200_filtered_no_witness_or_state_delta"
                break

        outcome = "INCONCLUSIVE" if last_reason in {"missing_target_instance", "unstable_target_pre_state"} else "VERIFIED_ENFORCED"
        return EndpointLedgerEntry(
            endpoint_id=handle.endpoint_id,
            method=handle.method,
            path_template=handle.path_template,
            target_entity=handle.target_entity,
            discovery_source=handle.discovery_source,
            outcome=outcome,
            reason_code=last_reason,
            lens_calibrated=lens_calibrated,
            boundary_triangulated=boundary_ok_any,
            http_requests_used=self._total_requests() - req_start,
            llm_tokens_used=self.llm_tokens_used,
            wall_time_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def run_campaign(
        self,
        handles: list[ResourceLifecycleHandle],
        stage_meta: dict[str, Any] | None = None,
    ) -> ScanReport:
        t0 = time.perf_counter()
        self.primary.authenticate()
        self.secondary.authenticate()
        self.anonymous.authenticate()

        ordered = sorted(
            handles,
            key=lambda h: (
                0 if any(c.probe_family == "tau_scope_collection" for c in h.candidates) else
                (1 if any(c.probe_family == "tau_priv_role_escalation" for c in h.candidates) else 2),
                h.path_template,
            ),
        )

        ledger: list[EndpointLedgerEntry] = []
        for h in ordered:
            ledger.append(self.verify_handle(h))

        t_verify = (time.perf_counter() - t0) * 1000.0
        smeta = stage_meta or {}
        timings = {
            "s1_fuse_ms": float(smeta.get("fuse_ms") or 0.0),
            "s1_solve_ms": float(smeta.get("solve_ms") or 0.0),
            "s2_verify_ms": t_verify,
        }
        return ScanReport(
            target_url=self.base_url,
            ablation=self.ablation,
            total_endpoints=len(ledger),
            confirmed_inconsistent=sum(1 for e in ledger if e.outcome == "CONFIRMED_INCONSISTENT"),
            verified_enforced=sum(1 for e in ledger if e.outcome == "VERIFIED_ENFORCED"),
            inconclusive_count=sum(1 for e in ledger if e.outcome == "INCONCLUSIVE"),
            total_http_requests=self._total_requests(),
            total_llm_tokens=self.llm_tokens_used,
            total_wall_seconds=(timings["s1_fuse_ms"] + timings["s1_solve_ms"] + t_verify) / 1000.0,
            stage_timings_ms=timings,
            bundle_bytes_indexed=int(smeta.get("bundle_bytes_indexed") or 0),
            ledger=ledger,
        )
