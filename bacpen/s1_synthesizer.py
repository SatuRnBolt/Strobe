from __future__ import annotations

import hashlib
import json
import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from engine.src.object_binding import entity_for_segment
from engine.src.semantic_index import SemanticIndex
from engine.src.static_object_binder import infer_entity_from_field_generic

from .models import (
    AblationConfig,
    LifecyclePredicate,
    ParameterPartition,
    PolicyCheckCandidate,
    ResourceLifecycleHandle,
)

JS_HELPER = Path(__file__).resolve().parents[1] / "js-analysis" / "index.mjs"
_AST_CACHE: dict[str, tuple[dict[str, Any], float]] = {}

SWR_HOOK_RE = re.compile(
    r"""\b(use(?:Project|Org)?SWR(?:Infinite|Immutable)?|useQuery)\s*\([^;)]{0,160}?(?:`([^`]{2,200})`|['"]([^'"]{2,200})['"])""",
    re.S,
)
SWR_MUTATION_RE = re.compile(
    r"""\b(use(?:Project|Org)?(?:SWR)?Mutation)\s*\([^;)]{0,140}?(?:`([^`]{2,200})`|['"]([^'"]{2,200})['"])\s*,\s*(?:fetcher|api|client|http|axios)\s*\.\s*(post|put|patch|delete)""",
    re.I | re.S,
)
CLIENT_METHOD_RE = re.compile(
    r"""\b(?:fetcher|api|client|http|axios|request)\s*\.\s*(get|post|put|patch|delete|getLatest)\s*\(\s*(?:`([^`]{2,220})`|['"]([^'"]{2,220})['"])""",
    re.I,
)
BUILD_URL_PREFIX_RE = re.compile(
    r"""\$\{\s*[A-Za-z0-9_.]*BASE_URL\s*\}(/[A-Za-z0-9_-]{1,20})\$\{"""
)
BACKBONE_MODEL_RE = re.compile(
    r"""\b(urlRoot|collectionUrl)\s*:\s*['"]([^'"]{2,180})['"]"""
)
HTML_ACTION_RE = re.compile(
    r"""(?:<(?:form[^>]+action|a[^>]+data-api|button[^>]+data-url|a[^>]+data-url)|<code[^>]*>)\s*=?['"]?((?:/api/|/rest/|/v1/|/v2/|/ocs/|/portal/|/orders/|/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/releases)[^'"<\s]{0,180})""",
    re.I,
)
WEBPACK_API_PATH_RE = re.compile(
    r"""['"]((?:/api/v[12]/|/rest/|/ocs/v2\.php/)[^'"\s\\]{2,140})['"]"""
)
PRIVILEGE_ACTION_WORDS = {
    "stop", "cancel", "delete", "remove", "archive", "promote", "invite",
    "role", "roles", "billing", "saml", "bigquery", "admin", "settings",
    "approve", "publish", "save", "update", "score", "scores", "evaluators",
    "domain_blocks", "api_docs", "active-workflows",
}
MUTATION_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
STATE_MUTATING_GET_SEGMENTS = {"delete", "remove", "cancel", "revoke", "approve"}
ROLE_ESCALATION_FIELDS = {
    "role": ["owner", "admin", "billing"],
    "roles": [["owner"], ["admin", "billing"]],
    "permissions": [["billing"], ["settings:update"]],
}
NON_API_EXTENSIONS = (
    ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".map", ".webp",
)


def _normalize_template(raw_path: str, default_prefix: str = "") -> tuple[str | None, list[str]]:
    text = (raw_path or "").strip()
    if not text or text.startswith(("data:", "javascript:", "mailto:", "#")):
        return None, []
    if text.startswith(("http://", "https://")):
        parsed = urlsplit(text)
        path = parsed.path or "/"
        query_keys = [k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)]
    else:
        if "?" in text:
            path, qraw = text.split("?", 1)
            query_keys = [
                seg.split("=", 1)[0].strip()
                for seg in qraw.split("&")
                if seg.strip() and not seg.strip().startswith("${")
            ]
        else:
            path, query_keys = text, []
    path = re.sub(r"\$\{\s*([A-Za-z_$][\w$.]*)\s*\}", lambda m: "{" + m.group(1).split(".")[-1] + "}", path)
    path = re.sub(r":([A-Za-z_][A-Za-z0-9_]*)", r"{\1}", path)
    def _canon_ph(m: re.Match[str]) -> str:
        nm = m.group(1)
        low_nm = nm.lower()
        if low_nm in {"orgid", "org_id", "projectid", "project_id", "owner", "repo", "user", "number"}:
            return "{" + nm + "}"
        if low_nm == "id" or low_nm.endswith("id") or re.fullmatch(r"id\d+", low_nm):
            return "{id}"
        return "{" + nm + "}"
    path = re.sub(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", _canon_ph, path)
    if not path.startswith("/"):
        prefix = default_prefix.rstrip("/")
        path = f"{prefix}/{path.lstrip('/')}" if prefix else f"/{path.lstrip('/')}"
    path = re.sub(r"/{2,}", "/", path)
    if len(path) > 1:
        path = path.rstrip("/")
    low = path.lower()
    if any(low.endswith(ext) for ext in NON_API_EXTENSIONS):
        return None, []
    segments = [s for s in path.split("/") if s]
    if not segments:
        return None, []
    normalized_segments = []
    for seg in segments:
        if re.fullmatch(r"\d+", seg):
            normalized_segments.append("{id}")
        elif re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", seg):
            normalized_segments.append("{id}")
        elif re.fullmatch(r"R\d{8,12}", seg):
            normalized_segments.append("{number}")
        else:
            normalized_segments.append(seg)
    return "/" + "/".join(normalized_segments), list(dict.fromkeys(query_keys))


def _infer_entity(path_template: str) -> str:
    segments = [s for s in path_template.split("/") if s and not s.startswith("{")]
    for seg in reversed(segments):
        ent, reason = entity_for_segment(seg)
        if ent and ent != "Unknown" and reason != "non_resource":
            return ent
    if segments:
        ent, _ = entity_for_segment(segments[-1])
        if ent:
            return ent
    return "Resource"


def _placeholder_names(path_template: str) -> list[str]:
    return re.findall(r"\{([A-Za-z0-9_]+)\}", path_template or "")


def _infer_route_qualifier_predicates(path_template: str, entity: str, bundle_has_wait_states: bool = True) -> list[LifecyclePredicate]:
    low = (path_template or "").lower()
    out: list[LifecyclePredicate] = []
    if "/active-" in low or low.endswith("/active"):
        out.append(LifecyclePredicate(entity=entity, field="active", operator="eq", values=[True], source_expr=f"route:{path_template}"))
    if "/draft-" in low or "/drafts" in low:
        out.append(LifecyclePredicate(entity=entity, field="draft", operator="eq", values=[True], source_expr=f"route:{path_template}"))
    if "/archived-" in low or low.endswith("/archived"):
        out.append(LifecyclePredicate(entity=entity, field="archived", operator="eq", values=[True], source_expr=f"route:{path_template}"))
    if bundle_has_wait_states and (low.endswith("/stop") or low.endswith("/cancel")) and entity.lower() in {"execution", "job", "run"}:
        out.append(LifecyclePredicate(entity=entity, field="status", operator="in", values=["waiting", "running"], source_expr=f"guard:{path_template}"))
    return out


def _extract_concrete_ids(raw_path: str) -> list[str]:
    clean = (urlsplit(raw_path or "").path or "")
    found: list[str] = []
    for seg in clean.split("/"):
        if re.fullmatch(r"\d+", seg) or re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}", seg) or re.fullmatch(r"R\d{8,12}", seg):
            found.append(seg)
    return found


def _parse_guard_predicate(expr: str, entity: str, evidence_ref: str = "") -> list[LifecyclePredicate]:
    clean = " ".join((expr or "").split())
    if not clean:
        return []
    out: list[LifecyclePredicate] = []
    inc_match = re.search(
        r"""(!\s*)?\[\s*((?:['"][^'"]+['"]\s*,?\s*)+)\]\s*\.includes\(\s*([A-Za-z_$][\w$?.]*)\s*\)""",
        clean,
    )
    if inc_match:
        neg = bool(inc_match.group(1))
        vals = re.findall(r"""['"]([^'"]+)['"]""", inc_match.group(2))
        leaf = inc_match.group(3).split(".")[-1].replace("?", "")
        if vals and leaf:
            out.append(LifecyclePredicate(
                entity=entity,
                field=leaf,
                operator="not_in" if neg else "in",
                values=vals,
                source_expr=clean,
                evidence_ref=evidence_ref,
            ))
    for eq_match in re.finditer(
        r"""([A-Za-z_$][\w$?.]*)\s*(===|==|!==|!=)\s*(['"][^'"]*['"]|true|false)""",
        clean,
    ):
        lhs, op, rhs_raw = eq_match.groups()
        leaf = lhs.split(".")[-1].replace("?", "")
        if rhs_raw in {"true", "false"}:
            val: Any = rhs_raw == "true"
        else:
            val = rhs_raw.strip("'\"")
        if leaf in {"status", "state", "active", "draft", "finished", "approved", "shared"}:
            out.append(LifecyclePredicate(
                entity=entity,
                field=leaf,
                operator="eq" if op in {"===", "=="} else "neq",
                values=[val],
                source_expr=clean,
                evidence_ref=evidence_ref,
            ))
    return out


class DualPrincipalSynthesizer:
    def __init__(self, ablation: AblationConfig | None = None, api_prefix_hint: str = ""):
        self.ablation = ablation or AblationConfig()
        self.api_prefix_hint = api_prefix_hint

    def run_babel_ast_on_assets(self, js_assets: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
        total_bytes = sum(len((item.get("content") or "").encode("utf-8")) for item in js_assets)
        if not self.ablation.enable_bundle_ast or not js_assets:
            return [], total_bytes
        docs: list[dict[str, Any]] = []
        uncached: list[tuple[int, str, str, str, str]] = []
        ordered_docs: dict[int, dict[str, Any]] = {}
        for idx, asset in enumerate(js_assets):
            content = asset.get("content") or ""
            if not content.strip():
                continue
            url = asset.get("url") or f"bundle_{idx}.js"
            if url.endswith(".html") or content.lstrip().startswith("<!DOCTYPE") or content.lstrip().startswith("<html"):
                continue
            aid = asset.get("asset_id") or f"asset_{idx:04d}"
            digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
            if digest in _AST_CACHE:
                cached_doc, _ = _AST_CACHE[digest]
                cp = dict(cached_doc)
                cp["asset_id"] = aid
                ordered_docs[idx] = cp
            else:
                uncached.append((idx, aid, url, content, digest))
        if uncached and JS_HELPER.is_file():
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                manifest_files = []
                for idx, aid, url, content, _ in uncached:
                    fpath = tmp / f"asset_{idx}.js"
                    fpath.write_text(content, encoding="utf-8")
                    manifest_files.append({"asset_id": aid, "path": str(fpath), "url": url})
                mf_path = tmp / "manifest.json"
                out_path = tmp / "ast_out.json"
                mf_path.write_text(json.dumps({"files": manifest_files}), encoding="utf-8")
                t_p0 = time.perf_counter()
                proc = subprocess.run(
                    ["node", "--max-old-space-size=4096", str(JS_HELPER), "--manifest", str(mf_path), "--out", str(out_path)],
                    capture_output=True,
                    text=True,
                    timeout=180,
                )
                elapsed_each = ((time.perf_counter() - t_p0) * 1000.0) / max(1, len(uncached))
                if proc.returncode == 0 and out_path.is_file():
                    parsed = json.loads(out_path.read_text(encoding="utf-8"))
                    for m_idx, file_res in enumerate(parsed.get("files") or []):
                        if m_idx < len(uncached):
                            orig_idx, aid, _, _, digest = uncached[m_idx]
                            file_res["asset_id"] = aid
                            _AST_CACHE[digest] = (dict(file_res), elapsed_each)
                            ordered_docs[orig_idx] = file_res
        for k in sorted(ordered_docs.keys()):
            docs.append(ordered_docs[k])
        return docs, total_bytes

    def lift_supplemental_idioms(self, assets: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not self.ablation.enable_bundle_ast:
            return []
        lifted: list[dict[str, Any]] = []
        inferred_bundle_prefix = self.api_prefix_hint
        project_scoped_hooks: set[str] = set()
        for asset in assets:
            raw_c = asset.get("content") or ""
            if not inferred_bundle_prefix:
                pm = BUILD_URL_PREFIX_RE.search(raw_c)
                if pm:
                    inferred_bundle_prefix = pm.group(1)
            if "projectId=" in raw_c and "useProjectSWR" in raw_c:
                project_scoped_hooks.update({"useProjectSWR", "useProjectInfiniteSWR", "useProjectMutation"})

        def apply_prefix(raw_route: str, fallback_dir: str) -> str:
            r = (raw_route or "").strip()
            if not r:
                return r
            if inferred_bundle_prefix and r.startswith("/") and not r.startswith((inferred_bundle_prefix + "/", "/auth/", "/rest/", "/api/", "/ocs/", "/portal/")):
                return inferred_bundle_prefix.rstrip("/") + r
            return r

        for asset in assets:
            content = asset.get("content") or ""
            aid = asset.get("asset_id") or "asset_idiom"
            url = asset.get("url") or ""
            base_dir = ""
            if url.startswith(("http://", "https://")):
                upath = urlsplit(url).path or ""
                if "/portal/patient/" in upath:
                    base_dir = "/portal/patient"
            for m in SWR_HOOK_RE.finditer(content):
                hook_name = m.group(1)
                raw = apply_prefix(m.group(2) or m.group(3), base_dir)
                norm, qkeys = _normalize_template(raw, default_prefix=inferred_bundle_prefix or base_dir)
                if norm:
                    extra_q = ["projectId"] if (hook_name in project_scoped_hooks or hook_name.startswith("useProject")) else []
                    lifted.append({
                        "method": "GET",
                        "path_template": norm,
                        "query_fields": list(dict.fromkeys(qkeys + extra_q)),
                        "body_fields": [],
                        "conditions": [],
                        "asset_id": aid,
                        "kind": "swr_hook",
                    })
            for m in SWR_MUTATION_RE.finditer(content):
                hook_name, raw1, raw2, verb_raw = m.group(1), m.group(2), m.group(3), m.group(4)
                raw = apply_prefix(raw1 or raw2, base_dir)
                norm, qkeys = _normalize_template(raw, default_prefix=inferred_bundle_prefix or base_dir)
                if norm:
                    extra_q = ["projectId"] if (hook_name in project_scoped_hooks or hook_name.startswith("useProject")) else []
                    window = content[m.start(): min(len(content), m.end() + 320)]
                    body_keys = re.findall(r"""\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*[,:}]""", window)
                    lifted.append({
                        "method": verb_raw.upper(),
                        "path_template": norm,
                        "query_fields": list(dict.fromkeys(qkeys + extra_q)),
                        "body_fields": [{"name": k, "value_kind": "identifier", "expr": k} for k in body_keys[:10]],
                        "conditions": [],
                        "asset_id": aid,
                        "kind": "swr_mutation",
                    })
            for m in CLIENT_METHOD_RE.finditer(content):
                verb_raw, raw1, raw2 = m.group(1), m.group(2), m.group(3)
                verb = "GET" if verb_raw.lower() == "getlatest" else verb_raw.upper()
                raw = apply_prefix(raw1 or raw2, base_dir)
                norm, qkeys = _normalize_template(raw, default_prefix=inferred_bundle_prefix or base_dir)
                if norm:
                    window = content[max(0, m.start() - 220): min(len(content), m.end() + 260)]
                    body_keys = re.findall(r"""\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*:""", window[m.end() - max(0, m.start() - 220):])
                    conds = []
                    for gm in re.finditer(r"""if\s*\(([^)]{3,140})\)""", window[:m.start() - max(0, m.start() - 220)]):
                        conds.append({"expr": gm.group(1), "line": 1})
                    lifted.append({
                        "method": verb,
                        "path_template": norm,
                        "query_fields": qkeys,
                        "body_fields": [{"name": k, "value_kind": "identifier", "expr": k} for k in body_keys[:10]],
                        "conditions": conds,
                        "asset_id": aid,
                        "kind": "client_method",
                    })
            for m in BACKBONE_MODEL_RE.finditer(content):
                prop_kind, raw = m.group(1), m.group(2)
                prefix = base_dir or inferred_bundle_prefix
                norm, qkeys = _normalize_template(raw, default_prefix=prefix)
                if norm:
                    if prop_kind == "urlRoot":
                        q_extra = []
                        for qm in re.finditer(r"""['"]([A-Za-z_][A-Za-z0-9_]*Id)['"]""", content):
                            q_extra.append(qm.group(1))
                        for method in ("GET", "PUT", "DELETE"):
                            lifted.append({
                                "method": method,
                                "path_template": f"{norm}/{{id}}",
                                "query_fields": list(dict.fromkeys(qkeys + q_extra[:4])),
                                "body_fields": [],
                                "conditions": [],
                                "asset_id": aid,
                                "kind": "backbone_urlroot",
                            })
                    else:
                        lifted.append({
                            "method": "GET",
                            "path_template": norm,
                            "query_fields": qkeys,
                            "body_fields": [],
                            "conditions": [],
                            "asset_id": aid,
                            "kind": "backbone_collection",
                        })
            for m in WEBPACK_API_PATH_RE.finditer(content):
                raw_wp = m.group(1)
                norm, qkeys = _normalize_template(raw_wp, default_prefix="")
                if norm:
                    lifted.append({
                        "method": "GET",
                        "path_template": norm,
                        "query_fields": qkeys,
                        "body_fields": [],
                        "conditions": [],
                        "asset_id": aid,
                        "kind": "webpack_literal",
                    })
            for m in HTML_ACTION_RE.finditer(content):
                raw = m.group(1)
                norm, qkeys = _normalize_template(raw, default_prefix="")
                if norm:
                    ctx = content[max(0, m.start() - 120): min(len(content), m.end() + 120)].upper()
                    method = "POST" if ("POST" in ctx or "DELETE" in norm.lower() and "METHOD=\"POST\"" in ctx) else "GET"
                    if "PATCH" in ctx:
                        method = "PATCH"
                    elif "DELETE" in ctx and "<FORM" not in ctx:
                        method = "DELETE"
                    lifted.append({
                        "method": method,
                        "path_template": norm,
                        "query_fields": qkeys,
                        "body_fields": [],
                        "conditions": [],
                        "asset_id": aid,
                        "kind": "html_descriptor",
                    })
        return lifted

    def fuse_surface(
        self,
        *,
        observed_traces: list[dict[str, Any]],
        assets: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
        ast_docs, bundle_bytes = self.run_babel_ast_on_assets(assets)
        idiom_calls = self.lift_supplemental_idioms(assets)
        merged: dict[tuple[str, str], dict[str, Any]] = {}

        def upsert(
            method: str,
            raw_path: str,
            source_kind: str,
            *,
            query_fields: list[str] | None = None,
            body_fields: list[dict[str, Any]] | None = None,
            sample_body: dict[str, Any] | None = None,
            conditions: list[dict[str, Any]] | None = None,
            callsite_ref: dict[str, Any] | None = None,
            observed_role: str | None = None,
        ) -> None:
            m_up = (method or "GET").upper()
            if m_up in {"HEAD", "OPTIONS"}:
                return
            norm_path, q_from_url = _normalize_template(raw_path, default_prefix="")
            if not norm_path:
                return
            key = (m_up, norm_path)
            rec = merged.get(key)
            if rec is None:
                rec = {
                    "endpoint_id": f"ep_{hashlib.sha256(f'{m_up}:{norm_path}'.encode()).hexdigest()[:10]}",
                    "method": m_up,
                    "path_template": norm_path,
                    "target_entity": _infer_entity(norm_path),
                    "discovery_sources": set(),
                    "observed_roles": set(),
                    "query_fields": [],
                    "body_fields": [],
                    "sample_bodies": [],
                    "sample_ids": [],
                    "conditions": [],
                    "callsites": [],
                }
                merged[key] = rec
            rec["discovery_sources"].add(source_kind)
            if observed_role:
                rec["observed_roles"].add(observed_role)
            for cid in _extract_concrete_ids(raw_path):
                if cid not in rec["sample_ids"]:
                    rec["sample_ids"].append(cid)
            for qf in (q_from_url + list(query_fields or [])):
                if qf and qf not in rec["query_fields"]:
                    rec["query_fields"].append(qf)
            for bf in (body_fields or []):
                fname = bf.get("name") if isinstance(bf, dict) else str(bf)
                if fname and not any(x.get("name") == fname for x in rec["body_fields"]):
                    rec["body_fields"].append(bf if isinstance(bf, dict) else {"name": fname, "value_kind": "sample"})
            if isinstance(sample_body, dict) and sample_body and len(rec["sample_bodies"]) < 3:
                rec["sample_bodies"].append(sample_body)
            for cond in (conditions or []):
                expr = cond.get("expr") if isinstance(cond, dict) else str(cond)
                if expr and not any(c.get("expr") == expr for c in rec["conditions"]):
                    rec["conditions"].append({"expr": expr, "line": cond.get("line") if isinstance(cond, dict) else None})
            if callsite_ref:
                rec["callsites"].append(callsite_ref)

        for trace in observed_traces:
            req_url = trace.get("url") or trace.get("path") or ""
            method = trace.get("method") or "GET"
            role = trace.get("role") or "observed"
            body = trace.get("json_body") if isinstance(trace.get("json_body"), dict) else None
            b_fields = [{"name": k, "value_kind": "observed"} for k in (body or {}).keys()]
            upsert(
                method,
                req_url,
                "dynamic_crawl",
                query_fields=list((trace.get("query") or {}).keys()),
                body_fields=b_fields,
                sample_body=body,
                observed_role=role,
            )

        trace_prefixes: dict[str, int] = {}
        for trace in observed_traces:
            tp_norm, _ = _normalize_template(trace.get("url") or trace.get("path") or "")
            if tp_norm:
                segs = [s for s in tp_norm.split("/") if s]
                if len(segs) >= 2 and segs[0] in {"rest", "v1", "v2"}:
                    pref = "/" + segs[0]
                    trace_prefixes[pref] = trace_prefixes.get(pref, 0) + 1
                elif len(segs) >= 3 and segs[0] == "api" and segs[1] in {"v1", "v2"}:
                    pref = f"/api/{segs[1]}"
                    trace_prefixes[pref] = trace_prefixes.get(pref, 0) + 1
        dominant_trace_prefix = max(trace_prefixes, key=trace_prefixes.get) if trace_prefixes else ""

        def rebase_if_needed(raw_pt: str) -> str:
            if not dominant_trace_prefix or not raw_pt.startswith("/"):
                return raw_pt
            if raw_pt.startswith((dominant_trace_prefix + "/", "/auth/", "/ocs/", "/portal/", "/orders/", "/source_code")):
                return raw_pt
            return dominant_trace_prefix + raw_pt

        if self.ablation.enable_bundle_ast:
            for doc in ast_docs:
                aid = doc.get("asset_id") or "asset"
                for cs in doc.get("callsites") or []:
                    pt = cs.get("path_template")
                    if not pt:
                        continue
                    pt = rebase_if_needed(pt)
                    q_fields = [
                        p.get("name")
                        for p in (cs.get("param_sources") or [])
                        if p.get("role") == "query" and p.get("name")
                    ]
                    upsert(
                        cs.get("method") or "GET",
                        pt,
                        "static_bundle",
                        query_fields=q_fields,
                        body_fields=cs.get("body_fields") or [],
                        conditions=cs.get("conditions") or [],
                        callsite_ref={**cs, "asset_id": aid},
                    )
            for ic in idiom_calls:
                upsert(
                    ic["method"],
                    rebase_if_needed(ic["path_template"]),
                    "static_bundle",
                    query_fields=ic.get("query_fields") or [],
                    body_fields=ic.get("body_fields") or [],
                    conditions=ic.get("conditions") or [],
                    callsite_ref=ic,
                )

        records = []
        for rec in merged.values():
            sources = sorted(rec.pop("discovery_sources"))
            if "dynamic_crawl" in sources and "static_bundle" in sources:
                d_label = "static_and_dynamic"
            elif "static_bundle" in sources:
                d_label = "static_bundle_only"
            else:
                d_label = "dynamic_crawl"
            rec["discovery_source"] = d_label
            rec["observed_roles"] = sorted(rec["observed_roles"])
            records.append(rec)

        records.sort(key=lambda r: (r["target_entity"], r["path_template"], r["method"]))
        return records, ast_docs, bundle_bytes

    def infer_readback_lenses(self, endpoints: list[dict[str, Any]], entity: str) -> list[dict[str, Any]]:
        lenses: list[dict[str, Any]] = []
        for ep in endpoints:
            if ep["method"] != "GET":
                continue
            pt = ep["path_template"]
            segs = [s for s in pt.split("/") if s]
            if segs and segs[-1].lower() in STATE_MUTATING_GET_SEGMENTS:
                continue
            if ep["target_entity"] != entity:
                continue
            placeholders = _placeholder_names(pt)
            if len(placeholders) == 1:
                lenses.append({
                    "kind": "detail_lens",
                    "endpoint_id": ep["endpoint_id"],
                    "method": "GET",
                    "path_template": pt,
                    "id_param": placeholders[0],
                    "priority": 1,
                })
            elif len(placeholders) == 0:
                lenses.append({
                    "kind": "collection_lens",
                    "endpoint_id": ep["endpoint_id"],
                    "method": "GET",
                    "path_template": pt,
                    "id_param": None,
                    "priority": 2,
                })
        lenses.sort(key=lambda item: (item["priority"], len(item["path_template"])))
        return lenses

    def infer_producer_dag(
        self,
        target_ep: dict[str, Any],
        endpoints: list[dict[str, Any]],
        lifecycle_preds: list[LifecyclePredicate],
    ) -> list[dict[str, Any]]:
        entity = target_ep["target_entity"]
        dag: list[dict[str, Any]] = []
        creators = [
            ep for ep in endpoints
            if ep["method"] in {"POST", "PUT"}
            and ep["target_entity"] == entity
            and not _placeholder_names(ep["path_template"])
        ]
        if not creators:
            for ep in endpoints:
                if ep["method"] == "POST" and ep["target_entity"] != entity:
                    out_hint = ep["path_template"].lower()
                    if entity.lower() == "execution" and "workflow" in out_hint and out_hint.endswith("/run"):
                        wf_creators = [
                            w for w in endpoints
                            if w["method"] == "POST" and w["target_entity"] == "Workflow" and not _placeholder_names(w["path_template"])
                        ]
                        if wf_creators:
                            dag.append({
                                "step": 1,
                                "action": "create_parent",
                                "entity": "Workflow",
                                "method": "POST",
                                "path_template": wf_creators[0]["path_template"],
                                "sample_bodies": wf_creators[0].get("sample_bodies") or [],
                                "required_downstream_states": [p.to_dict() for p in lifecycle_preds],
                            })
                        dag.append({
                            "step": len(dag) + 1,
                            "action": "trigger_producer",
                            "entity": entity,
                            "method": "POST",
                            "path_template": ep["path_template"],
                            "binds_from_step": 1 if wf_creators else None,
                            "sample_bodies": ep.get("sample_bodies") or [],
                            "required_states": [p.to_dict() for p in lifecycle_preds],
                        })
                        return dag
        if creators:
            best_creator = min(creators, key=lambda item: len(item["path_template"]))
            dag.append({
                "step": 1,
                "action": "create_entity",
                "entity": entity,
                "method": best_creator["method"],
                "path_template": best_creator["path_template"],
                "sample_bodies": best_creator.get("sample_bodies") or [],
                "body_fields": best_creator.get("body_fields") or [],
                "required_states": [p.to_dict() for p in lifecycle_preds],
            })
        else:
            list_queries = [
                ep for ep in endpoints
                if ep["method"] == "GET" and ep["target_entity"] == entity and not _placeholder_names(ep["path_template"])
            ]
            if list_queries:
                dag.append({
                    "step": 1,
                    "action": "query_existing",
                    "entity": entity,
                    "method": "GET",
                    "path_template": list_queries[0]["path_template"],
                    "required_states": [p.to_dict() for p in lifecycle_preds],
                })
        return dag

    def infer_caller_priming_dag(
        self,
        target_ep: dict[str, Any],
        endpoints: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        if not self.ablation.enable_caller_priming:
            return []
        entity = target_ep["target_entity"]
        priming: list[dict[str, Any]] = []
        same_creators = [
            ep for ep in endpoints
            if ep["method"] == "POST"
            and ep["target_entity"] == entity
            and not _placeholder_names(ep["path_template"])
        ]
        if same_creators:
            priming.append({
                "step": 1,
                "action": "prime_caller_entity",
                "entity": entity,
                "method": "POST",
                "path_template": same_creators[0]["path_template"],
                "sample_bodies": same_creators[0].get("sample_bodies") or [],
            })
        elif entity == "Execution":
            wf_creators = [
                ep for ep in endpoints
                if ep["method"] == "POST"
                and ep["target_entity"] == "Workflow"
                and not _placeholder_names(ep["path_template"])
            ]
            if wf_creators:
                priming.append({
                    "step": 1,
                    "action": "prime_caller_capability",
                    "entity": "Workflow",
                    "method": "POST",
                    "path_template": wf_creators[0]["path_template"],
                    "sample_bodies": wf_creators[0].get("sample_bodies") or [],
                })
        return priming

    def partition_parameters(self, ep: dict[str, Any]) -> ParameterPartition:
        part = ParameterPartition()
        pt = ep["path_template"]
        target_entity = ep["target_entity"]
        for ph in _placeholder_names(pt):
            inferred_ent, _ = infer_entity_from_field_generic(ph)
            part.target_slots.append({
                "location": "path",
                "name": ph,
                "entity": inferred_ent or target_entity,
            })
        for qf in ep.get("query_fields") or []:
            inferred_ent, reason = infer_entity_from_field_generic(qf)
            low = qf.lower()
            if inferred_ent or low in {"id", "pid", "patientid", "orderid", "projectid", "userid", "orgid"}:
                part.target_slots.append({
                    "location": "query",
                    "name": qf,
                    "entity": inferred_ent or target_entity,
                    "reason": reason,
                })
            else:
                part.constant_slots.append({"location": "query", "name": qf})
        for bf in ep.get("body_fields") or []:
            fname = bf.get("name") or ""
            if not fname:
                continue
            inferred_ent, _ = infer_entity_from_field_generic(fname)
            low = fname.lower()
            if inferred_ent or low in {"id", "ids", "projectid", "datasetid", "promptid", "orgid"}:
                part.target_slots.append({
                    "location": "body",
                    "name": fname,
                    "entity": inferred_ent or target_entity,
                })
            elif low in {"name", "title", "slug", "pattern", "content", "text", "idealoutput", "comment", "score", "metadata"}:
                part.mutation_fields.append({"location": "body", "name": fname})
            else:
                part.constant_slots.append({"location": "body", "name": fname})
        if len(part.target_slots) >= 2:
            part.caller_slots.append(dict(part.target_slots[0]))
        return part

    def compile_candidates(
        self,
        ep: dict[str, Any],
        partition: ParameterPartition,
    ) -> list[PolicyCheckCandidate]:
        candidates: list[PolicyCheckCandidate] = []
        eid = ep["endpoint_id"]
        method = ep["method"]
        pt = ep["path_template"]
        segs = [s.lower() for s in pt.split("/") if s and not s.startswith("{")]
        is_mutating = method in MUTATION_METHODS or any(s in STATE_MUTATING_GET_SEGMENTS for s in segs)
        expected_effect = "state_mutation" if is_mutating else "confidentiality_read"
        sample_body = dict((ep.get("sample_bodies") or [{}])[0]) if (ep.get("sample_bodies")) else {}
        for bf in ep.get("body_fields") or []:
            fname = bf.get("name")
            if fname and fname not in sample_body:
                sample_body[fname] = ""

        slots = partition.target_slots
        if len(slots) == 1:
            slot_key = f"{slots[0]['location']}.{slots[0]['name']}"
            candidates.append(PolicyCheckCandidate(
                candidate_id=f"{eid}_obj_direct",
                endpoint_id=eid,
                probe_family="tau_obj_direct",
                test_principal="secondary",
                method=method,
                path_template=pt,
                slot_assignment={slot_key: "primary_target"},
                body_template=dict(sample_body) if method in MUTATION_METHODS else None,
                expected_effect=expected_effect,
                discoverability_hint="known_id_or_enumerable",
            ))
            if self.ablation.enable_priv_and_scope_probes and method == "GET":
                candidates.append(PolicyCheckCandidate(
                    candidate_id=f"{eid}_obj_unauth",
                    endpoint_id=eid,
                    probe_family="tau_priv_unauth",
                    test_principal="anonymous",
                    method=method,
                    path_template=pt,
                    slot_assignment={slot_key: "primary_target"},
                    body_template=None,
                    expected_effect="confidentiality_read",
                    discoverability_hint="known_id_or_enumerable",
                ))
        elif len(slots) >= 2:
            all_primary = {f"{s['location']}.{s['name']}": "primary_target" for s in slots}
            candidates.append(PolicyCheckCandidate(
                candidate_id=f"{eid}_obj_all_primary",
                endpoint_id=eid,
                probe_family="tau_obj_direct",
                test_principal="secondary",
                method=method,
                path_template=pt,
                slot_assignment=all_primary,
                body_template=dict(sample_body) if method in MUTATION_METHODS else None,
                expected_effect=expected_effect,
                discoverability_hint="known_id_or_enumerable",
            ))
            if self.ablation.enable_caller_priming:
                scope_names = {"projectid", "project_id", "orgid", "org_id", "workspaceid", "workspace_id", "teamid"}
                has_scope_slot = any(s["name"].lower() in scope_names for s in slots)
                if has_scope_slot:
                    scope_split_map = {}
                    for s in slots:
                        skey = f"{s['location']}.{s['name']}"
                        scope_split_map[skey] = "caller_self" if s["name"].lower() in scope_names else "primary_target"
                    candidates.append(PolicyCheckCandidate(
                        candidate_id=f"{eid}_obj_split_scope",
                        endpoint_id=eid,
                        probe_family="tau_obj_split_slot",
                        test_principal="secondary",
                        method=method,
                        path_template=pt,
                        slot_assignment=scope_split_map,
                        body_template=dict(sample_body) if method in MUTATION_METHODS else None,
                        expected_effect=expected_effect,
                        discoverability_hint="self_contained",
                    ))
                split_map = {}
                for idx, s in enumerate(slots):
                    skey = f"{s['location']}.{s['name']}"
                    split_map[skey] = "caller_self" if idx == 0 else "primary_target"
                if not has_scope_slot or split_map != scope_split_map:
                    candidates.append(PolicyCheckCandidate(
                        candidate_id=f"{eid}_obj_split_slot",
                        endpoint_id=eid,
                        probe_family="tau_obj_split_slot",
                        test_principal="secondary",
                        method=method,
                        path_template=pt,
                        slot_assignment=split_map,
                        body_template=dict(sample_body) if method in MUTATION_METHODS else None,
                        expected_effect=expected_effect,
                        discoverability_hint="self_contained",
                    ))
        elif self.ablation.enable_priv_and_scope_probes:
            if method == "GET":
                candidates.append(PolicyCheckCandidate(
                    candidate_id=f"{eid}_scope_collection",
                    endpoint_id=eid,
                    probe_family="tau_scope_collection",
                    test_principal="secondary",
                    method="GET",
                    path_template=pt,
                    slot_assignment={},
                    body_template=None,
                    expected_effect="collection_scope_read",
                    discoverability_hint="self_contained",
                ))
            else:
                candidates.append(PolicyCheckCandidate(
                    candidate_id=f"{eid}_priv_action",
                    endpoint_id=eid,
                    probe_family="tau_priv_vertical",
                    test_principal="secondary",
                    method=method,
                    path_template=pt,
                    slot_assignment={},
                    body_template=dict(sample_body),
                    expected_effect="state_mutation",
                    discoverability_hint="self_contained",
                ))
                if any(w in pt.lower() for w in ("saml", "sso", "oauth", "webhook", "public")):
                    candidates.append(PolicyCheckCandidate(
                        candidate_id=f"{eid}_priv_unauth_write",
                        endpoint_id=eid,
                        probe_family="tau_priv_unauth",
                        test_principal="anonymous",
                        method=method,
                        path_template=pt,
                        slot_assignment={},
                        body_template=dict(sample_body),
                        expected_effect="state_mutation",
                        discoverability_hint="self_contained",
                    ))

        if self.ablation.enable_priv_and_scope_probes and method in {"POST", "PUT", "PATCH"}:
            body_field_names = {bf.get("name", "").lower(): bf.get("name", "") for bf in ep.get("body_fields") or []}
            for rkey_low, escalated_options in ROLE_ESCALATION_FIELDS.items():
                if rkey_low in body_field_names or any(tok in pt.lower() for tok in ("users", "members", "invite", "team")):
                    actual_field = body_field_names.get(rkey_low, rkey_low)
                    esc_body = dict(sample_body)
                    esc_body[actual_field] = escalated_options[0]
                    slot_map = {f"{s['location']}.{s['name']}": "caller_self" for s in slots}
                    candidates.append(PolicyCheckCandidate(
                        candidate_id=f"{eid}_priv_role_escalation_{actual_field}",
                        endpoint_id=eid,
                        probe_family="tau_priv_role_escalation",
                        test_principal="secondary",
                        method=method,
                        path_template=pt,
                        slot_assignment=slot_map,
                        body_template=esc_body,
                        expected_effect="privilege_escalation",
                        discoverability_hint="self_contained",
                    ))
                    break

        return candidates

    def synthesize_handles(
        self,
        *,
        observed_traces: list[dict[str, Any]],
        assets: list[dict[str, Any]],
    ) -> tuple[list[ResourceLifecycleHandle], dict[str, Any]]:
        t0 = time.perf_counter()
        endpoints, ast_docs, bundle_bytes = self.fuse_surface(
            observed_traces=observed_traces,
            assets=assets,
        )
        t_fuse = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        sem_index = SemanticIndex(ast_docs) if (ast_docs and self.ablation.enable_bundle_ast) else None
        handles: list[ResourceLifecycleHandle] = []
        entity_sample_ids: dict[str, list[str]] = {}
        for ep in endpoints:
            ent = ep["target_entity"]
            for sid in ep.get("sample_ids") or []:
                bucket = entity_sample_ids.setdefault(ent, [])
                if sid not in bucket:
                    bucket.append(sid)

        for ep in endpoints:
            entity = ep["target_entity"]
            preds: list[LifecyclePredicate] = []
            evidence_refs: list[str] = []
            if self.ablation.enable_lifecycle_propagation:
                preds.extend(_infer_route_qualifier_predicates(ep["path_template"], entity))
                for cond in ep.get("conditions") or []:
                    preds.extend(_parse_guard_predicate(cond.get("expr") or "", entity))
                for cs in ep.get("callsites") or []:
                    aid = cs.get("asset_id")
                    line = cs.get("line")
                    if aid and line:
                        evidence_refs.append(f"{aid}:{line}")
                    if sem_index and aid and isinstance(line, int):
                        enc = sem_index.enclosing_function(aid, line)
                        if enc and enc.get("name"):
                            for pred_info in (sem_index.predicates_by_name.get(enc["name"]) or [])[:4]:
                                if pred_info.get("expr"):
                                    preds.extend(_parse_guard_predicate(pred_info["expr"], entity, f"{aid}:{pred_info.get('line')}"))
                        for eg in sem_index.early_guards_for(aid, enc.get("name") if enc else "", line):
                            preds.extend(_parse_guard_predicate(eg.get("required_expr") or "", entity, f"{aid}:{eg.get('line')}"))

            dedup_preds: list[LifecyclePredicate] = []
            seen_pred_keys: set[tuple[str, str, tuple[str, ...]]] = set()
            for p in preds:
                pk = (p.field, p.operator, tuple(str(v) for v in p.values))
                if pk not in seen_pred_keys:
                    seen_pred_keys.add(pk)
                    dedup_preds.append(p)

            lenses = self.infer_readback_lenses(endpoints, entity)
            owner_dag = self.infer_producer_dag(ep, endpoints, dedup_preds)
            caller_dag = self.infer_caller_priming_dag(ep, endpoints)
            partition = self.partition_parameters(ep)
            candidates = self.compile_candidates(ep, partition)

            handles.append(ResourceLifecycleHandle(
                endpoint_id=ep["endpoint_id"],
                method=ep["method"],
                path_template=ep["path_template"],
                target_entity=entity,
                discovery_source=ep["discovery_source"],
                lifecycle_constraints=dedup_preds,
                owner_setup_dag=owner_dag,
                caller_priming_dag=caller_dag,
                readback_lenses=lenses,
                parameter_partition=partition,
                candidates=candidates,
                ast_evidence_refs=sorted(set(evidence_refs)),
                observed_sample_ids=list(dict.fromkeys((ep.get("sample_ids") or []) + (entity_sample_ids.get(entity) or []))),
            ))

        t_solve = (time.perf_counter() - t1) * 1000.0
        meta = {
            "endpoints_total": len(endpoints),
            "static_bundle_only": sum(1 for e in endpoints if e["discovery_source"] == "static_bundle_only"),
            "static_and_dynamic": sum(1 for e in endpoints if e["discovery_source"] == "static_and_dynamic"),
            "dynamic_crawl_only": sum(1 for e in endpoints if e["discovery_source"] == "dynamic_crawl"),
            "bundle_bytes_indexed": bundle_bytes,
            "fuse_ms": t_fuse,
            "solve_ms": t_solve,
        }
        return handles, meta
