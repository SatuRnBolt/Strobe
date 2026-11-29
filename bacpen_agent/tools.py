from __future__ import annotations

import hashlib
import html
import json
import os
import re
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .llm import _is_direct_host
from .workspace import WorkspaceStore

SCRIPT_SRC_RE = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
LAZY_CHUNK_RE = re.compile(r"""["']((?:\./|/)?assets/[A-Za-z0-9_.-]+\.m?js)["']""")
HIGH_VALUE_CHUNK_RE = re.compile(
    r"(execution|workflow|user|member|admin|role|permission|project|share|credential|order|checkout|grade|profile|patient|portal|note|routine|page|form|org|team|dashboard)",
    re.IGNORECASE,
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _extract_set_cookies(headers_msg: Any) -> dict[str, str]:
    cookies: dict[str, str] = {}
    if headers_msg is None:
        return cookies
    raw_list: list[str] = []
    if hasattr(headers_msg, "get_all"):
        raw_list = list(headers_msg.get_all("Set-Cookie") or [])
    elif isinstance(headers_msg, dict):
        for k, v in headers_msg.items():
            if k.lower() == "set-cookie":
                if isinstance(v, list):
                    raw_list.extend(str(x) for x in v)
                else:
                    raw_list.append(str(v))
    for item in raw_list:
        first_part = str(item).split(";", 1)[0].strip()
        if "=" in first_part:
            ck_name, ck_val = first_part.split("=", 1)
            ck_name = ck_name.strip()
            ck_val = ck_val.strip()
            if ck_val.lower() in {"deleted", '""', "''"} or ck_val == "":
                cookies.pop(ck_name, None)
            else:
                cookies[ck_name] = ck_val
    return cookies


def _detect_soft_login_shell(status: int, content_type: str, body_text: str) -> bool:
    if status not in (200, 302, 303):
        return False
    low = (body_text or "")[:1500].lower()
    if "text/html" not in (content_type or "").lower() and "<html" not in low and "<script" not in low:
        return False
    markers = (
        "login",
        "sign in",
        "session timeout",
        "top level window",
        "auth/login",
        "name=\"password\"",
    )
    hits = sum(1 for m in markers if m in low)
    return hits >= 2


class WorkerToolBelt:
    def __init__(self, workspace: WorkspaceStore, skill_name: str) -> None:
        self.workspace = workspace
        self.skill_name = skill_name
        self.finished_receipt: dict[str, Any] | None = None
        self.slicer_script = (
            Path(__file__).resolve().parent.parent / "skills" / "model-skill" / "scripts" / "ast_slice_js.mjs"
        )

    def _build_http_opener(self, follow_redirects: bool) -> urllib.request.OpenerDirector:
        handlers: list[Any] = []
        if _is_direct_host(self.workspace.base_url):
            handlers.append(urllib.request.ProxyHandler({}))
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
        if not follow_redirects:
            handlers.append(_NoRedirectHandler())
        return urllib.request.build_opener(*handlers)

    def tool_schemas(self) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": "read_workspace_json",
                    "description": "Read a JSON file inside the shared workspace such as env/principals.json, state/transition_table.json, state/fixture_pool.json, state/verification_ledger.json, or evidence/tx_*.json.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "rel_path": {"type": "string"},
                        },
                        "required": ["rel_path"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "http_request",
                    "description": "Send an HTTP request to base_url using a managed principal session (cookies and custom headers persist automatically per principal_id). Optionally save full transaction to evidence/tx_*.json via save_tx_label.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "principal_id": {"type": "string", "description": "Principal ID from env/principals.json, e.g. owner, member, anonymous"},
                            "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]},
                            "path": {"type": "string", "description": "Relative URL path starting with /, may include query string"},
                            "query": {"type": "object", "description": "Optional query string key-value dictionary"},
                            "json_body": {"description": "Optional JSON payload (object or array)"},
                            "form_body": {"type": "object", "description": "Optional application/x-www-form-urlencoded payload"},
                            "extra_headers": {"type": "object", "description": "Optional extra request headers"},
                            "follow_redirects": {"type": "boolean"},
                            "save_tx_label": {"type": "string", "description": "If set, saves immutable evidence/tx_NNN_<label>.json and returns evidence_ref"},
                        },
                        "required": ["principal_id", "method", "path"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "set_principal_session_meta",
                    "description": "Persist a custom auth header (e.g. Authorization Bearer token or CSRF header) for a principal_id, and/or register its seed user_id into seed_protected_ids.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "principal_id": {"type": "string"},
                            "headers": {"type": "object"},
                            "seed_user_id": {"type": "string"},
                        },
                        "required": ["principal_id"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "run_ast_slicer",
                    "description": "Fetch HTML pages and JS bundles (including lazy route chunks) from base_url and run the local Babel AST slicer script to populate artifacts/slices.json.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "entry_paths": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Entry paths to crawl for HTML forms and JS bundles, e.g. ['/']",
                            },
                            "principal_id": {"type": "string", "description": "Principal session used when fetching pages, default owner"},
                            "force_refresh": {"type": "boolean"},
                        },
                        "required": ["entry_paths"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "search_slices",
                    "description": "Search extracted frontend AST slices in artifacts/slices.json by keywords (endpoint path, entity, state literal like waiting/active, guard cue, form field) and HTTP method.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "keywords": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Keywords to match across path_template, state_cues, guard_cues, body_keys, code_slice",
                            },
                            "method": {"type": "string"},
                            "only_mutating": {"type": "boolean"},
                            "limit": {"type": "integer"},
                        },
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "update_transition_table",
                    "description": "Insert or update structured rows in state/transition_table.json.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "transitions": {
                                "type": "array",
                                "items": {"type": "object"},
                            },
                        },
                        "required": ["transitions"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "update_fixture_pool",
                    "description": "Register a newly minted surrogate handle, a peer_self_handle, or a reusable preparation recipe in state/fixture_pool.json.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "surrogate": {"type": "object"},
                            "peer_self_handle": {"type": "object"},
                            "recipe": {"type": "object"},
                            "mark_consumed_surrogate_id": {"type": "string"},
                        },
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "record_verification_result",
                    "description": "Record a triangulated verification verdict for a transition in state/verification_ledger.json citing saved evidence/tx_*.json files.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "transition_id": {"type": "string"},
                            "verdict": {
                                "type": "string",
                                "enum": [
                                    "CONFIRMED_WRITE_INCONSISTENCY",
                                    "CONFIRMED_READ_INCONSISTENCY",
                                    "METADATA_LEAK_ONLY",
                                    "ENFORCED",
                                    "AUTHORIZED_BY_DESIGN",
                                    "INCONCLUSIVE",
                                ],
                            },
                            "owner_principal": {"type": "string"},
                            "peer_principal": {"type": "string"},
                            "surrogate_id": {"type": "string"},
                            "evidence_txs": {"type": "array", "items": {"type": "string"}},
                            "summary": {"type": "string"},
                        },
                        "required": ["transition_id", "verdict", "evidence_txs", "summary"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "write_repro_script",
                    "description": "Save a self-contained Python 3 reproduction script under findings/<finding_id>/reproduce.py and immediately execute it against base_url to verify cold-start reproducibility.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "finding_id": {"type": "string"},
                            "transition_id": {"type": "string"},
                            "summary": {"type": "string"},
                            "script_code": {"type": "string"},
                            "cli_args": {"type": "array", "items": {"type": "string"}},
                        },
                        "required": ["finding_id", "transition_id", "summary", "script_code"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "finish_worker_task",
                    "description": "Complete the current Worker assignment and return a structured WorkerReceipt to the Planner.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "status": {"type": "string", "enum": ["COMPLETED", "PARTIAL_GAP", "BLOCKED"]},
                            "workspace_mutations": {"type": "object"},
                            "verified_facts": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "statement": {"type": "string"},
                                        "evidence_ref": {"type": "string"},
                                    },
                                    "required": ["statement", "evidence_ref"],
                                },
                            },
                            "open_hypotheses": {"type": "array", "items": {"type": "string"}},
                            "next_hint": {"type": "string"},
                        },
                        "required": ["status", "verified_facts", "next_hint"],
                    },
                },
            },
        ]

    def dispatch(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        try:
            handler = getattr(self, f"_tool_{name}", None)
            if handler is None:
                return {"ok": False, "error": f"Unknown tool: {name}"}
            return handler(arguments or {})
        except Exception as err:
            return {"ok": False, "error": f"{type(err).__name__}: {err}"}

    def _tool_read_workspace_json(self, args: dict[str, Any]) -> dict[str, Any]:
        rel_path = str(args.get("rel_path") or "")
        data = self.workspace.read_json(rel_path)
        return {"ok": True, "rel_path": rel_path, "data": data}

    def _tool_set_principal_session_meta(self, args: dict[str, Any]) -> dict[str, Any]:
        pid = str(args.get("principal_id") or "")
        sess = self.workspace.load_session_state(pid)
        if isinstance(args.get("headers"), dict):
            merged = dict(sess.get("headers") or {})
            for k, v in args["headers"].items():
                if v is None or v == "":
                    merged.pop(str(k), None)
                else:
                    merged[str(k)] = str(v)
            sess["headers"] = merged
        if args.get("seed_user_id"):
            uid = str(args["seed_user_id"])
            sess["authenticated_user"] = uid
            self.workspace.register_seed_protected_id(uid)
        self.workspace.save_session_state(pid, sess)
        return {"ok": True, "principal_id": pid, "header_keys": list((sess.get("headers") or {}).keys())}

    def _tool_http_request(self, args: dict[str, Any]) -> dict[str, Any]:
        pid = str(args.get("principal_id") or "anonymous")
        method = str(args.get("method") or "GET").upper()
        raw_path = str(args.get("path") or "/")
        if not raw_path.startswith("/") and not raw_path.startswith("http"):
            raw_path = "/" + raw_path
        url = raw_path if raw_path.startswith("http") else f"{self.workspace.base_url}{raw_path}"

        query = args.get("query")
        if isinstance(query, dict) and query:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{urllib.parse.urlencode(query, doseq=True)}"

        sess = self.workspace.load_session_state(pid)
        headers: dict[str, str] = {
            "User-Agent": "bacpen-conformance-verifier/1.0",
            "Accept": "application/json, text/html, */*",
        }
        if pid != "anonymous":
            for hk, hv in (sess.get("headers") or {}).items():
                headers[str(hk)] = str(hv)
            cookies = sess.get("cookies") or {}
            if cookies:
                headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())

        if isinstance(args.get("extra_headers"), dict):
            for hk, hv in args["extra_headers"].items():
                headers[str(hk)] = str(hv)

        body_bytes: bytes | None = None
        if "json_body" in args and args["json_body"] is not None:
            body_bytes = json.dumps(args["json_body"], ensure_ascii=False).encode("utf-8")
            headers.setdefault("Content-Type", "application/json")
        elif isinstance(args.get("form_body"), dict):
            body_bytes = urllib.parse.urlencode(args["form_body"], doseq=True).encode("utf-8")
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")

        follow = bool(args.get("follow_redirects", False))
        opener = self._build_http_opener(follow_redirects=follow)
        req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)

        status = 0
        resp_headers: dict[str, str] = {}
        new_cookies: dict[str, str] = {}
        raw_resp_bytes = b""
        final_url = url

        try:
            with opener.open(req, timeout=30) as resp:
                status = int(resp.status)
                resp_headers = {k: v for k, v in resp.headers.items()}
                new_cookies = _extract_set_cookies(resp.headers)
                raw_resp_bytes = resp.read(2_000_000)
                final_url = resp.geturl()
        except urllib.error.HTTPError as err:
            status = int(err.code)
            resp_headers = {k: v for k, v in (err.headers.items() if err.headers else [])}
            new_cookies = _extract_set_cookies(err.headers)
            raw_resp_bytes = err.read(2_000_000) if err.fp else b""
            final_url = err.geturl() or url

        if pid != "anonymous" and new_cookies:
            merged_cookies = dict(sess.get("cookies") or {})
            merged_cookies.update(new_cookies)
            sess["cookies"] = merged_cookies
            self.workspace.save_session_state(pid, sess)

        body_text = raw_resp_bytes.decode("utf-8", "replace")
        decoded_text = html.unescape(body_text)
        parsed_json: Any = None
        try:
            parsed_json = json.loads(body_text)
        except Exception:
            parsed_json = None

        if pid != "anonymous" and isinstance(parsed_json, dict):
            inner = parsed_json.get("data") if isinstance(parsed_json.get("data"), dict) else parsed_json
            if isinstance(inner, dict) and inner.get("id") and ("email" in inner or "role" in inner or "username" in inner):
                self.workspace.register_seed_protected_id(str(inner["id"]))

        ctype = resp_headers.get("Content-Type") or resp_headers.get("content-type") or ""
        soft_login = _detect_soft_login_shell(status, ctype, body_text)

        title_match = re.search(r"<title[^>]*>(.*?)</title>", decoded_text, re.IGNORECASE | re.DOTALL)
        html_title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:240] if title_match else None
        detected_tokens: dict[str, str] = {}
        for im in re.finditer(r"<input\b[^>]*>", decoded_text, re.IGNORECASE):
            tag = im.group(0)
            nm = re.search(r"""\bname\s*=\s*["']([^"']+)["']""", tag, re.IGNORECASE)
            vm = re.search(r"""\bvalue\s*=\s*["']([^"']*)["']""", tag, re.IGNORECASE)
            if nm and vm and re.search(r"(nonce|csrf|sesskey|token)", nm.group(1), re.IGNORECASE):
                detected_tokens[nm.group(1)] = vm.group(1)[:200]

        evidence_ref = None
        if args.get("save_tx_label"):
            evidence_ref = self.workspace.save_http_evidence(
                str(args["save_tx_label"]),
                {
                    "principal_id": pid,
                    "method": method,
                    "request_url": url,
                    "request_body": args.get("json_body") if "json_body" in args else args.get("form_body"),
                    "status": status,
                    "location": resp_headers.get("Location") or resp_headers.get("location"),
                    "content_type": ctype,
                    "html_title": html_title,
                    "is_soft_login_shell": soft_login,
                    "response_json": parsed_json,
                    "response_text_head": decoded_text[:4000],
                },
            )

        result: dict[str, Any] = {
            "ok": True,
            "principal_id": pid,
            "method": method,
            "url": final_url,
            "status": status,
            "content_type": ctype,
            "location": resp_headers.get("Location") or resp_headers.get("location"),
            "cookies_updated": list(new_cookies.keys()),
            "is_soft_login_shell": soft_login,
        }
        if html_title:
            result["html_title"] = html_title
        if detected_tokens:
            result["detected_form_tokens"] = detected_tokens
        if evidence_ref:
            result["evidence_ref"] = evidence_ref
        if parsed_json is not None:
            json_str = json.dumps(parsed_json, ensure_ascii=False)
            if len(json_str) <= 3500:
                result["json"] = parsed_json
            else:
                result["json_preview"] = json_str[:3500] + "...(truncated)"
        else:
            result["decoded_body_preview"] = decoded_text[:2500]
        return result

    def _fetch_raw_asset(self, path_or_url: str, principal_id: str) -> tuple[int, str, str]:
        url = path_or_url if path_or_url.startswith("http") else f"{self.workspace.base_url}/{path_or_url.lstrip('/')}"
        base_host = urllib.parse.urlparse(self.workspace.base_url).netloc
        target_host = urllib.parse.urlparse(url).netloc
        if target_host and target_host != base_host:
            return 0, "", ""

        sess = self.workspace.load_session_state(principal_id)
        headers = {"User-Agent": "bacpen-asset-collector/1.0", "Accept": "*/*", "Accept-Encoding": "gzip"}
        if principal_id != "anonymous":
            for hk, hv in (sess.get("headers") or {}).items():
                headers[str(hk)] = str(hv)
            if sess.get("cookies"):
                headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in sess["cookies"].items())

        opener = self._build_http_opener(follow_redirects=True)
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with opener.open(req, timeout=45) as resp:
                status = int(resp.status)
                ctype = resp.headers.get("Content-Type") or ""
                enc = (resp.headers.get("Content-Encoding") or "").lower()
                raw_bytes = resp.read(30_000_000)
                if "gzip" in enc:
                    import gzip
                    raw_bytes = gzip.decompress(raw_bytes)
                data = raw_bytes.decode("utf-8", "replace")
                return status, ctype, data
        except Exception:
            return 0, "", ""

    def _tool_run_ast_slicer(self, args: dict[str, Any]) -> dict[str, Any]:
        if not args.get("force_refresh") and self.workspace.slices_path.exists():
            cached = self.workspace.read_json("artifacts/slices.json")
            if cached.get("slices"):
                top_preview = [
                    {
                        "slice_id": s.get("slice_id"),
                        "method": s.get("method"),
                        "path_template": s.get("path_template"),
                        "guard_cues": (s.get("guard_cues") or [])[:3],
                        "state_cues": (s.get("state_cues") or [])[:3],
                    }
                    for s in (cached.get("slices") or [])[:25]
                ]
                return {
                    "ok": True,
                    "cached": True,
                    "parser_mode": cached.get("parser_mode"),
                    "inferred_prefixes": cached.get("inferred_prefixes"),
                    "stats": cached.get("stats"),
                    "top_slices_preview": top_preview,
                }
        entry_paths = list(args.get("entry_paths") or ["/"])
        pid = str(args.get("principal_id") or "owner")
        script_urls: list[str] = []
        saved_files: list[str] = []
        crawled_paths: set[str] = set()
        queue_paths: list[str] = [str(p) for p in entry_paths[:16]]

        href_re = re.compile(r"""<a\b[^>]*\bhref\s*=\s*["']([^"'#]+)["']""", re.IGNORECASE)
        idx = 0
        while queue_paths and idx < 24:
            ep = queue_paths.pop(0)
            norm_ep = "/" + ep.lstrip("/") if not ep.startswith("http") else urllib.parse.urlparse(ep).path
            if norm_ep in crawled_paths or re.search(r"(logout|signout|delete|remove|\.(png|jpg|svg|css|pdf|zip)$)", norm_ep, re.IGNORECASE):
                continue
            crawled_paths.add(norm_ep)
            status, ctype, html_text = self._fetch_raw_asset(str(ep), pid)
            if status == 0 or not html_text:
                continue
            idx += 1
            safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", norm_ep.strip("/")) or f"index_{idx}"
            html_file = self.workspace.raw_web_dir / f"page_{idx}_{safe_name[:40]}.html"
            html_file.write_text(html_text, encoding="utf-8")
            saved_files.append(html_file.name)
            for m in SCRIPT_SRC_RE.finditer(html_text):
                src = m.group(1).strip()
                resolved = urllib.parse.urljoin(f"{self.workspace.base_url}{norm_ep}", src)
                if resolved not in script_urls:
                    script_urls.append(resolved)
            if len(queue_paths) < 20:
                for hm in href_re.finditer(html_text):
                    href = hm.group(1).strip()
                    full_h = urllib.parse.urljoin(f"{self.workspace.base_url}{norm_ep}", href)
                    parsed_h = urllib.parse.urlparse(full_h)
                    if parsed_h.netloc == urllib.parse.urlparse(self.workspace.base_url).netloc:
                        cand_p = parsed_h.path + (f"?{parsed_h.query}" if parsed_h.query else "")
                        if cand_p not in crawled_paths and cand_p not in queue_paths and len(cand_p) <= 120:
                            queue_paths.append(cand_p)

        lazy_candidates: list[str] = []
        for s_url in script_urls[:20]:
            status, _, js_code = self._fetch_raw_asset(s_url, pid)
            if status != 200 or not js_code:
                continue
            base_name = Path(urllib.parse.urlparse(s_url).path).name or f"bundle_{hashlib.md5(s_url.encode()).hexdigest()[:8]}.js"
            if not base_name.endswith(".js") and not base_name.endswith(".mjs"):
                base_name += ".js"
            out_js = self.workspace.raw_web_dir / base_name
            out_js.write_text(js_code, encoding="utf-8")
            saved_files.append(out_js.name)

            for lm in LAZY_CHUNK_RE.finditer(js_code):
                rel_chunk = lm.group(1).lstrip("./")
                if not rel_chunk.startswith("/"):
                    rel_chunk = "/" + rel_chunk
                if HIGH_VALUE_CHUNK_RE.search(rel_chunk):
                    full_chunk = f"{self.workspace.base_url}{rel_chunk}"
                    if full_chunk not in script_urls and full_chunk not in lazy_candidates:
                        lazy_candidates.append(full_chunk)

        for l_url in lazy_candidates[:28]:
            status, _, js_code = self._fetch_raw_asset(l_url, pid)
            if status != 200 or not js_code:
                continue
            base_name = Path(urllib.parse.urlparse(l_url).path).name
            out_js = self.workspace.raw_web_dir / base_name
            if not out_js.exists():
                out_js.write_text(js_code, encoding="utf-8")
                saved_files.append(out_js.name)

        env = dict(os.environ)
        env["PATH"] = f"/opt/homebrew/bin:/usr/local/bin:{env.get('PATH', '')}"
        proc = subprocess.run(
            ["node", str(self.slicer_script), "--input-dir", str(self.workspace.raw_web_dir), "--out", str(self.workspace.slices_path)],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        if proc.returncode != 0:
            return {
                "ok": False,
                "error": f"ast_slice_js.mjs failed (rc={proc.returncode}): {proc.stderr[:500]}",
                "saved_files": saved_files,
            }

        s_doc = self.workspace.read_json("artifacts/slices.json")
        existing_slices: list[dict[str, Any]] = list(s_doc.get("slices") or [])
        known_keys = {f"{s.get('method')} {s.get('path_template')}" for s in existing_slices}

        for api_root in ("/api/v2/", "/api/v1/"):
            st_api, ct_api, txt_api = self._fetch_raw_asset(api_root, pid)
            if st_api == 200 and txt_api.lstrip().startswith("{"):
                try:
                    root_map = json.loads(txt_api)
                    if isinstance(root_map, dict):
                        for rname, rurl in list(root_map.items())[:80]:
                            if not isinstance(rurl, str):
                                continue
                            rpath = urllib.parse.urlparse(rurl).path
                            if not rpath.startswith("/"):
                                continue
                            for mth, ptmpl in (("GET", rpath), ("POST", rpath), ("GET", f"{rpath.rstrip('/')}/{{id}}/"), ("PATCH", f"{rpath.rstrip('/')}/{{id}}/")):
                                k = f"{mth} {ptmpl}"
                                if k not in known_keys:
                                    known_keys.add(k)
                                    existing_slices.append({
                                        "slice_id": f"S{len(existing_slices) + 1:03d}",
                                        "method": mth,
                                        "path_template": ptmpl,
                                        "raw_path_template": ptmpl,
                                        "entity_guess": str(rname),
                                        "is_mutating": mth != "GET",
                                        "has_guard_or_state": True,
                                        "body_keys": [],
                                        "guard_cues": ["api_root_discovered"],
                                        "state_cues": [],
                                        "constants": [str(rname)],
                                        "evidence": [f"api_root:{api_root}"],
                                        "code_slice": f"{rname}: {mth} {ptmpl}",
                                    })
                except Exception:
                    pass

        s_doc["slices"] = existing_slices
        if "stats" in s_doc and isinstance(s_doc["stats"], dict):
            s_doc["stats"]["total_unique_endpoints"] = len(existing_slices)
            s_doc["stats"]["mutating_endpoints"] = len([x for x in existing_slices if x.get("is_mutating")])
        self.workspace._write_json(self.workspace.slices_path, s_doc)

        top_preview = [
            {
                "slice_id": s.get("slice_id"),
                "method": s.get("method"),
                "path_template": s.get("path_template"),
                "guard_cues": (s.get("guard_cues") or [])[:3],
                "state_cues": (s.get("state_cues") or [])[:3],
            }
            for s in (s_doc.get("slices") or [])[:25]
        ]
        return {
            "ok": True,
            "parser_mode": s_doc.get("parser_mode"),
            "inferred_prefixes": s_doc.get("inferred_prefixes"),
            "stats": s_doc.get("stats"),
            "downloaded_assets_count": len(saved_files),
            "top_slices_preview": top_preview,
        }

    def _tool_search_slices(self, args: dict[str, Any]) -> dict[str, Any]:
        if not self.workspace.slices_path.exists():
            return {"ok": False, "error": "artifacts/slices.json does not exist yet; call run_ast_slicer first"}
        s_doc = self.workspace.read_json("artifacts/slices.json")
        all_slices: list[dict[str, Any]] = list(s_doc.get("slices") or [])
        keywords = [str(k).lower() for k in (args.get("keywords") or []) if str(k).strip()]
        method_filter = str(args.get("method") or "").upper().strip()
        only_mutating = bool(args.get("only_mutating", False))
        limit = min(max(int(args.get("limit") or 15), 1), 40)

        scored: list[tuple[int, dict[str, Any]]] = []
        for item in all_slices:
            if method_filter and item.get("method") != method_filter:
                continue
            if only_mutating and not item.get("is_mutating"):
                continue
            hay_path = f"{item.get('path_template', '')} {item.get('entity_guess', '')}".lower()
            hay_full = json.dumps(item, ensure_ascii=False).lower()
            if not keywords:
                score = (5 if item.get("is_mutating") else 0) + len(item.get("guard_cues") or []) * 2 + len(item.get("state_cues") or [])
                scored.append((score, item))
                continue
            score = 0
            for kw in keywords:
                if kw in hay_path:
                    score += 8
                elif kw in hay_full:
                    score += 3
            if score > 0:
                scored.append((score, item))

        scored.sort(key=lambda pair: (-pair[0], str(pair[1].get("slice_id"))))
        matches = [pair[1] for pair in scored[:limit]]
        return {
            "ok": True,
            "total_matches": len(scored),
            "returned": len(matches),
            "slices": matches,
        }

    def _tool_update_transition_table(self, args: dict[str, Any]) -> dict[str, Any]:
        rows = list(args.get("transitions") or [])
        res = self.workspace.upsert_transitions(rows)
        return {"ok": True, **res}

    def _tool_update_fixture_pool(self, args: dict[str, Any]) -> dict[str, Any]:
        res = self.workspace.update_fixture_pool(
            surrogate=args.get("surrogate"),
            peer_self_handle=args.get("peer_self_handle"),
            recipe=args.get("recipe"),
            mark_consumed_surrogate_id=args.get("mark_consumed_surrogate_id"),
        )
        return {"ok": True, **res}

    def _tool_record_verification_result(self, args: dict[str, Any]) -> dict[str, Any]:
        txs = [str(x) for x in (args.get("evidence_txs") or [])]
        missing = [tx for tx in txs if not self.workspace.resolve_rel(tx).exists()]
        if missing:
            return {"ok": False, "error": f"Referenced evidence files do not exist: {missing}"}
        eid = self.workspace.record_ledger_entry({
            "transition_id": str(args.get("transition_id") or ""),
            "verdict": str(args.get("verdict") or "INCONCLUSIVE"),
            "owner_principal": str(args.get("owner_principal") or ""),
            "peer_principal": str(args.get("peer_principal") or ""),
            "surrogate_id": str(args.get("surrogate_id") or ""),
            "evidence_txs": txs,
            "summary": str(args.get("summary") or ""),
        })
        return {"ok": True, "entry_id": eid}

    def _tool_write_repro_script(self, args: dict[str, Any]) -> dict[str, Any]:
        finding_id = re.sub(r"[^A-Za-z0-9_-]", "_", str(args.get("finding_id") or "finding_01"))
        fdir = self.workspace.findings_dir / finding_id
        fdir.mkdir(parents=True, exist_ok=True)
        script_path = fdir / "reproduce.py"
        script_code = str(args.get("script_code") or "")
        script_path.write_text(script_code, encoding="utf-8")

        meta = {
            "finding_id": finding_id,
            "transition_id": str(args.get("transition_id") or ""),
            "summary": str(args.get("summary") or ""),
            "script_rel_path": f"findings/{finding_id}/reproduce.py",
        }
        (fdir / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

        cli_args = [str(a) for a in (args.get("cli_args") or [])]
        env = dict(os.environ)
        for pk in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
            env.pop(pk, None)
        env["NO_PROXY"] = "*"
        env["no_proxy"] = "*"
        env["BASE_URL"] = self.workspace.base_url

        proc = subprocess.run(
            [sys.executable, str(script_path), *cli_args],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        stdout_txt = (proc.stdout or "").strip()
        stderr_txt = (proc.stderr or "").strip()
        parsed_verdict = None
        try:
            obj = json.loads(stdout_txt)
            if isinstance(obj, dict) and "verdict" in obj:
                parsed_verdict = obj["verdict"]
        except Exception:
            pass
        if parsed_verdict is None:
            for line in reversed(stdout_txt.splitlines()):
                line = line.strip()
                if line.startswith("{") and line.endswith("}"):
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict) and "verdict" in obj:
                            parsed_verdict = obj["verdict"]
                            break
                    except Exception:
                        pass

        exec_record = {
            "exit_code": proc.returncode,
            "parsed_verdict": parsed_verdict,
            "stdout": stdout_txt[:6000],
            "stderr": stderr_txt[:3000],
        }
        exec_rel = f"findings/{finding_id}/execution_output.json"
        (fdir / "execution_output.json").write_text(
            json.dumps(exec_record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        return {
            "ok": proc.returncode == 0,
            "finding_id": finding_id,
            "script_ref": f"findings/{finding_id}/reproduce.py",
            "execution_ref": exec_rel,
            "exit_code": proc.returncode,
            "parsed_verdict": parsed_verdict,
            "stdout_tail": stdout_txt[-1500:],
            "stderr_tail": stderr_txt[-800:],
        }

    def _tool_finish_worker_task(self, args: dict[str, Any]) -> dict[str, Any]:
        vfacts = list(args.get("verified_facts") or [])
        missing_refs = []
        for vf in vfacts:
            if isinstance(vf, dict):
                ref = str(vf.get("evidence_ref") or "").strip()
                if not ref or not self.workspace.resolve_rel(ref).exists():
                    missing_refs.append(ref or "<empty>")
        if missing_refs:
            return {
                "ok": False,
                "error": f"Every verified_fact must cite an existing workspace file in evidence_ref (e.g. evidence/tx_*.json, state/transition_table.json, findings/...). Invalid refs: {missing_refs}",
            }

        receipt = {
            "status": str(args.get("status") or "COMPLETED"),
            "skill_used": self.skill_name,
            "workspace_mutations": args.get("workspace_mutations") or {},
            "verified_facts": vfacts,
            "open_hypotheses": list(args.get("open_hypotheses") or []),
            "next_hint": str(args.get("next_hint") or ""),
        }
        rel = self.workspace.save_receipt(receipt)
        receipt["receipt_ref"] = rel
        self.finished_receipt = receipt
        return {"ok": True, "receipt_ref": rel}
