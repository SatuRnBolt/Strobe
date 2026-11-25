"""HTTP dynamic executor with placeholder substitution, output extraction, and replay script generation."""

from __future__ import annotations

import http.cookiejar
import json
import re
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin
from urllib.request import HTTPCookieProcessor, Request, build_opener

PLACEHOLDER_RE = re.compile(r"\{\{\s*(step_\d+\.[A-Za-z0-9_.-]+)\s*\}\}")


def find_unresolved_placeholders(value) -> list[str]:
    """Recursively find any unresolved ``{{step_N.field}}`` placeholders."""
    found: list[str] = []

    def _walk(node):
        if isinstance(node, str):
            for m in PLACEHOLDER_RE.finditer(node):
                key = m.group(1)
                if key not in found:
                    found.append(key)
        elif isinstance(node, list):
            for item in node:
                _walk(item)
        elif isinstance(node, dict):
            for v in node.values():
                _walk(v)

    _walk(value)
    return found


def classify_http_failure(status: int | None, response_text: str, reachable: bool) -> dict:
    """Classify an HTTP/network failure using status AND response body semantics."""
    low = (response_text or "").lower()
    if not reachable or status in {502, 503, 504}:
        return {
            "failure_class": "transient_network",
            "reason": "目标服务不可达、连接超时或网关临时错误",
        }
    if status in {401, 403} or any(
        tok in low for tok in ("license", "plan lacks", "forbidden", "unauthorized", "permission", "quota", "limit exceeded")
    ):
        return {
            "failure_class": "permission_or_license",
            "reason": "身份认证、权限、许可证或配额受限",
        }
    if any(
        tok in low for tok in (
            "only running", "only waiting", "currently success", "already finished",
            "already stopped", "invalid state", "cannot be stopped", "cannot be canceled",
            "not in state", "state must be", "only active", "is completed",
        )
    ):
        return {
            "failure_class": "object_state_unsatisfied",
            "reason": "目标对象当前生命周期/业务状态不满足前置条件",
        }
    if status == 404 or any(
        tok in low for tok in ("not found", "does not exist", "invalid input syntax", "unknown id", "foreign key")
    ):
        return {
            "failure_class": "reference_or_binding",
            "reason": "对象引用不存在、ID 格式无效或前置绑定已失效",
        }
    if status in {400, 422} or any(
        tok in low for tok in ("required", "must be", "invalid", "validation", "schema", "missing")
    ):
        return {
            "failure_class": "schema_or_validation",
            "reason": "请求参数结构、类型或必填字段未通过服务端校验",
        }
    return {
        "failure_class": "unknown",
        "reason": f"未归类的 HTTP {status} 错误",
    }


class RuntimeBindingStore:
    """Provenance-aware store of runtime bindings extracted from executed steps."""

    def __init__(self):
        self._records: dict[str, dict] = {}

    def record(
        self,
        *,
        step_num: int,
        attempt: int,
        field_name: str,
        value,
        response_field_path: str,
        plan_version: int,
        evidence_ref: str,
        context: dict | None = None,
    ) -> str:
        key = f"step_{step_num}.{field_name}"
        self._records[key] = {
            "key": key,
            "value": value,
            "source_step": step_num,
            "attempt": attempt,
            "response_field_path": response_field_path,
            "plan_version": plan_version,
            "evidence_ref": evidence_ref,
            "context": dict(context or {}),
        }
        return key

    def as_value_map(self) -> dict:
        return {k: rec["value"] for k, rec in self._records.items()}

    def invalidate_from_step(self, step_num: int) -> list[str]:
        invalidated = [
            k for k, rec in self._records.items()
            if int(rec.get("source_step") or 0) >= step_num
        ]
        for k in invalidated:
            del self._records[k]
        return invalidated

    def snapshot(self) -> list[dict]:
        return [dict(rec) for rec in self._records.values()]


def extract_dot_path(obj, dot_path: str):
    cur = obj
    for seg in (dot_path or "").split("."):
        if not seg:
            continue
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        elif isinstance(cur, list) and seg.isdigit() and int(seg) < len(cur):
            cur = cur[int(seg)]
        else:
            return None
    return cur


def resolve_placeholders(value, runtime_vars: dict):
    """Recursively substitute ``{{step_N.field}}`` placeholders with runtime values."""
    if isinstance(value, str):
        m = PLACEHOLDER_RE.fullmatch(value.strip())
        if m:
            key = m.group(1)
            if key in runtime_vars:
                return runtime_vars[key]
        return PLACEHOLDER_RE.sub(
            lambda match: str(runtime_vars.get(match.group(1), match.group(0))),
            value,
        )
    if isinstance(value, list):
        return [resolve_placeholders(v, runtime_vars) for v in value]
    if isinstance(value, dict):
        return {k: resolve_placeholders(v, runtime_vars) for k, v in value.items()}
    return value


class HttpSession:
    """Cookie-aware HTTP executor using stdlib ``urllib``."""

    def __init__(self, base_url: str, *, extra_headers: dict | None = None, timeout: int = 15):
        self.base_url = (base_url or "").rstrip("/") + "/"
        self.jar = http.cookiejar.CookieJar()
        self.opener = build_opener(HTTPCookieProcessor(self.jar))
        self.extra_headers = dict(extra_headers or {})
        self.timeout = timeout

    def login_n8n_if_configured(self, email: str | None, password: str | None) -> dict | None:
        if not (email and password):
            return None
        res = self.execute(
            method="POST",
            path="/rest/login",
            body={"emailOrLdapLoginId": email, "password": password},
        )
        return res

    def execute(
        self,
        *,
        method: str,
        path: str,
        query: dict | None = None,
        headers: dict | None = None,
        body=None,
    ) -> dict:
        clean_path = "/" + str(path or "/").lstrip("/")
        url = urljoin(self.base_url, clean_path.lstrip("/"))
        if query:
            qs = urlencode({k: v for k, v in query.items() if v is not None})
            if qs:
                sep = "&" if "?" in url else "?"
                url = f"{url}{sep}{qs}"

        req_headers = {"Accept": "application/json", **self.extra_headers, **(headers or {})}
        data_bytes = None
        if body is not None and method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
            if isinstance(body, (dict, list)):
                data_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
                req_headers.setdefault("Content-Type", "application/json")
            elif isinstance(body, str):
                data_bytes = body.encode("utf-8")

        req = Request(url, data=data_bytes, headers=req_headers, method=method.upper())
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                raw_text = resp.read(200_000).decode("utf-8", "replace")
                parsed_json = None
                try:
                    parsed_json = json.loads(raw_text)
                except ValueError:
                    pass
                return {
                    "ok": 200 <= resp.status < 300,
                    "reachable": True,
                    "status": resp.status,
                    "url": url,
                    "response_json": parsed_json,
                    "response_text": raw_text[:2000],
                    "error": None,
                }
        except HTTPError as err:
            raw_text = ""
            try:
                raw_text = err.read(200_000).decode("utf-8", "replace")
            except Exception:
                pass
            parsed_json = None
            try:
                parsed_json = json.loads(raw_text)
            except ValueError:
                pass
            return {
                "ok": False,
                "reachable": True,
                "status": err.code,
                "url": url,
                "response_json": parsed_json,
                "response_text": raw_text[:2000],
                "error": f"HTTP {err.code}",
            }
        except (URLError, TimeoutError, OSError, Exception) as err:
            return {
                "ok": False,
                "reachable": False,
                "status": None,
                "url": url,
                "response_json": None,
                "response_text": "",
                "error": str(err)[:300],
            }


def generate_replay_script(
    step_specs: list[dict],
    *,
    default_base_url: str,
    login_path: str = "/rest/login",
) -> str:
    """Generate a standalone runnable Python script from verified route bindings."""
    steps_json = json.dumps(step_specs, ensure_ascii=False, indent=2).replace("'''", "\\u0027\\u0027\\u0027")
    return f'''"""Auto-generated standalone replay test script from dynamic_verifier."""

import http.cookiejar
import json
import os
import re
import sys
from urllib.error import HTTPError
from urllib.parse import urlencode, urljoin
from urllib.request import HTTPCookieProcessor, Request, build_opener

BASE_URL = os.environ.get("TARGET_BASE_URL", {default_base_url!r}).rstrip("/") + "/"
LOGIN_PATH = os.environ.get("TARGET_LOGIN_PATH", {login_path!r}).lstrip("/")
STEPS_JSON = r\'\'\'
{steps_json}
\'\'\'
STEPS = json.loads(STEPS_JSON)
PLACEHOLDER_RE = re.compile(r"\\{{\\{{\\s*(step_\\d+\\.[A-Za-z0-9_.-]+)\\s*\\}}\\}}")


def extract_dot_path(obj, dot_path):
    cur = obj
    for seg in (dot_path or "").split("."):
        if not seg:
            continue
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        elif isinstance(cur, list) and seg.isdigit() and int(seg) < len(cur):
            cur = cur[int(seg)]
        else:
            return None
    return cur


def resolve(val, vars_map):
    if isinstance(val, str):
        m = PLACEHOLDER_RE.fullmatch(val.strip())
        if m and m.group(1) in vars_map:
            return vars_map[m.group(1)]
        return PLACEHOLDER_RE.sub(lambda mm: str(vars_map.get(mm.group(1), mm.group(0))), val)
    if isinstance(val, list):
        return [resolve(v, vars_map) for v in val]
    if isinstance(val, dict):
        return {{k: resolve(v, vars_map) for k, v in val.items()}}
    return val


def find_unresolved(val):
    missing = []
    if isinstance(val, str):
        for m in PLACEHOLDER_RE.finditer(val):
            if m.group(1) not in missing:
                missing.append(m.group(1))
    elif isinstance(val, list):
        for item in val:
            for k in find_unresolved(item):
                if k not in missing:
                    missing.append(k)
    elif isinstance(val, dict):
        for v in val.values():
            for k in find_unresolved(v):
                if k not in missing:
                    missing.append(k)
    return missing


def authenticate_if_configured(opener):
    cookie = os.environ.get("TARGET_COOKIE")
    email = os.environ.get("TARGET_EMAIL")
    password = os.environ.get("TARGET_PASSWORD")
    if email and password:
        login_url = urljoin(BASE_URL, LOGIN_PATH)
        payload = json.dumps({{"emailOrLdapLoginId": email, "password": password}}).encode("utf-8")
        req = Request(login_url, data=payload, headers={{"Content-Type": "application/json"}}, method="POST")
        with opener.open(req, timeout=20) as resp:
            print(f"Auth login -> {{resp.status}}")
    return cookie


def main():
    if not STEPS:
        print("No verified executable steps in replay plan.")
        sys.exit(1)
    jar = http.cookiejar.CookieJar()
    opener = build_opener(HTTPCookieProcessor(jar))
    cookie_header = authenticate_if_configured(opener)
    runtime_vars = {{}}
    for s in STEPS:
        req_spec = s["request"]
        method = req_spec.get("method", "GET").upper()
        path = resolve(req_spec.get("path", "/"), runtime_vars).lstrip("/")
        query = resolve(req_spec.get("query") or {{}}, runtime_vars)
        headers = resolve({{"Accept": "application/json", **(req_spec.get("headers") or {{}})}}, runtime_vars)
        if cookie_header and "Cookie" not in headers:
            headers["Cookie"] = cookie_header
        body = resolve(req_spec.get("body"), runtime_vars)

        unresolved = find_unresolved([path, query, headers, body])
        if unresolved:
            print(f"Blocked Step {{s['step']}} before send: unresolved bindings {{unresolved}}", file=sys.stderr)
            sys.exit(2)

        url = urljoin(BASE_URL, path)
        if query:
            url += ("&" if "?" in url else "?") + urlencode(query)
        data = None
        if body is not None and method in {{"POST", "PUT", "PATCH", "DELETE"}}:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers.setdefault("Content-Type", "application/json")
        print(f"Step {{s['step']}}: {{method}} {{url}}")
        req = Request(url, data=data, headers=headers, method=method)
        try:
            with opener.open(req, timeout=20) as resp:
                raw = resp.read().decode("utf-8", "replace")
                print(f"  -> {{resp.status}} OK")
                parsed = json.loads(raw) if raw.strip().startswith(("{{", "[")) else {{}}
        except HTTPError as err:
            print(f"  -> HTTP {{err.code}}: {{err.read().decode('utf-8', 'replace')[:400]}}", file=sys.stderr)
            sys.exit(1)
        for out_name, cand_paths in (req_spec.get("extract_outputs") or {{}}).items():
            if isinstance(cand_paths, str):
                cand_paths = [cand_paths]
            extracted = False
            for cp in cand_paths or []:
                val = extract_dot_path(parsed, cp)
                if val is not None:
                    runtime_vars[f"step_{{s['step']}}.{{out_name}}"] = val
                    print(f"  extracted step_{{s['step']}}.{{out_name}} = {{val!r}} (via {{cp}})")
                    extracted = True
                    break
            if not extracted:
                print(f"  warning: output {{out_name}} not found in Step {{s['step']}} response", file=sys.stderr)


if __name__ == "__main__":
    main()
'''
