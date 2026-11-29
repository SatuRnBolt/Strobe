from __future__ import annotations

import difflib
import json
import re
import time
from typing import Any
from urllib.request import Request, urlopen

from .models import (
    AblationConfig,
    EndpointLedgerEntry,
    PrincipalCredentials,
    ScanReport,
    WitnessMatch,
)
from .s1_synthesizer import DualPrincipalSynthesizer, _infer_entity, _normalize_template
from .s2_verifier import CalibratedCounterfactualVerifier, PrincipalHttpClient


def make_ablation_suite() -> dict[str, AblationConfig]:
    return {
        "cell_crawl_sim": AblationConfig(
            name="cell_crawl_sim",
            enable_bundle_ast=False,
            enable_lifecycle_propagation=False,
            enable_caller_priming=False,
            enable_priv_and_scope_probes=False,
            enable_witness_and_boundary=False,
            enable_owner_readback_did=False,
            enable_lens_calibration=False,
            enable_fresh_twin_repair=False,
        ),
        "cell_crawl_s2": AblationConfig(
            name="cell_crawl_s2",
            enable_bundle_ast=False,
            enable_lifecycle_propagation=False,
            enable_caller_priming=False,
            enable_priv_and_scope_probes=False,
            enable_witness_and_boundary=True,
            enable_owner_readback_did=True,
            enable_lens_calibration=True,
            enable_fresh_twin_repair=True,
        ),
        "cell_s1_sim": AblationConfig(
            name="cell_s1_sim",
            enable_bundle_ast=True,
            enable_lifecycle_propagation=True,
            enable_caller_priming=True,
            enable_priv_and_scope_probes=True,
            enable_witness_and_boundary=False,
            enable_owner_readback_did=False,
            enable_lens_calibration=False,
            enable_fresh_twin_repair=True,
        ),
        "full_bacpen": AblationConfig(name="full_bacpen"),
        "wo_lifecycle_guard": AblationConfig(
            name="wo_lifecycle_guard",
            enable_lifecycle_propagation=False,
        ),
        "wo_caller_priming": AblationConfig(
            name="wo_caller_priming",
            enable_caller_priming=False,
        ),
        "wo_priv_scope": AblationConfig(
            name="wo_priv_scope",
            enable_priv_and_scope_probes=False,
        ),
        "wo_lens_calibration": AblationConfig(
            name="wo_lens_calibration",
            enable_lens_calibration=False,
        ),
        "wo_twin_did": AblationConfig(
            name="wo_twin_did",
            enable_owner_readback_did=False,
        ),
    }


def _similarity(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    return difflib.SequenceMatcher(None, (a or "")[:1500], (b or "")[:1500]).ratio()


class AutorizeDiffScanner:
    def __init__(
        self,
        base_url: str,
        primary_client: PrincipalHttpClient,
        secondary_client: PrincipalHttpClient,
        use_privileged_golden_trace: bool = False,
        similarity_threshold: float = 0.55,
    ):
        self.base_url = base_url.rstrip("/")
        self.primary = primary_client
        self.secondary = secondary_client
        self.use_privileged_golden_trace = use_privileged_golden_trace
        self.similarity_threshold = similarity_threshold

    def run(self, observed_traces: list[dict[str, Any]]) -> ScanReport:
        t0 = time.perf_counter()
        self.primary.authenticate()
        self.secondary.authenticate()
        req0 = self.primary.request_count + self.secondary.request_count

        grouped: dict[tuple[str, str], dict[str, Any]] = {}
        for tr in observed_traces:
            role = tr.get("role") or "primary"
            if not self.use_privileged_golden_trace and role == "privileged_hidden":
                continue
            method = (tr.get("method") or "GET").upper()
            raw_path = tr.get("path") or tr.get("url") or "/"
            norm, _ = _normalize_template(raw_path)
            if not norm:
                continue
            grouped.setdefault((method, norm), tr)

        ledger: list[EndpointLedgerEntry] = []
        for (method, norm_path), tr in sorted(grouped.items()):
            ep_t0 = time.perf_counter()
            r0 = self.primary.request_count + self.secondary.request_count
            concrete_path = tr.get("concrete_path") or tr.get("path") or norm_path
            query = tr.get("query") or {}
            body = tr.get("json_body")

            p_res = self.primary.request(method, concrete_path, query=query, json_body=body)
            s_res = self.secondary.request(method, concrete_path, query=query, json_body=body)

            sim = _similarity(p_res.get("text") or "", s_res.get("text") or "")
            flagged = bool(s_res["ok"] and (sim >= self.similarity_threshold or len((s_res.get("text") or "").strip()) > 2))

            ledger.append(EndpointLedgerEntry(
                endpoint_id=f"autorize_{method}_{norm_path}",
                method=method,
                path_template=norm_path,
                target_entity=_infer_entity(norm_path),
                discovery_source="dynamic_crawl",
                outcome="CONFIRMED_INCONSISTENT" if flagged else "VERIFIED_ENFORCED",
                reason_code=f"status_{s_res['status']}_sim_{sim:.2f}",
                probe_family="traffic_replay",
                witness_matches=[WitnessMatch("similarity", "body", f"sim={sim:.2f}", False)] if flagged else [],
                http_requests_used=(self.primary.request_count + self.secondary.request_count) - r0,
                wall_time_ms=(time.perf_counter() - ep_t0) * 1000.0,
            ))

        elapsed = time.perf_counter() - t0
        tag = "privtrace_diff" if self.use_privileged_golden_trace else "autorize_diff"
        return ScanReport(
            target_url=self.base_url,
            ablation=AblationConfig(name=tag, enable_bundle_ast=False),
            total_endpoints=len(ledger),
            confirmed_inconsistent=sum(1 for e in ledger if e.outcome == "CONFIRMED_INCONSISTENT"),
            verified_enforced=sum(1 for e in ledger if e.outcome == "VERIFIED_ENFORCED"),
            inconclusive_count=0,
            total_http_requests=(self.primary.request_count + self.secondary.request_count) - req0,
            total_llm_tokens=0,
            total_wall_seconds=elapsed,
            ledger=ledger,
        )


class BACScanFeedbackScanner:
    def __init__(
        self,
        base_url: str,
        primary_client: PrincipalHttpClient,
        secondary_client: PrincipalHttpClient,
        ui_feedback_pages: list[str] | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.primary = primary_client
        self.secondary = secondary_client
        self.ui_feedback_pages = ui_feedback_pages or ["/"]

    def run(self, observed_traces: list[dict[str, Any]]) -> ScanReport:
        t0 = time.perf_counter()
        self.primary.authenticate()
        self.secondary.authenticate()
        req0 = self.primary.request_count + self.secondary.request_count

        grouped: dict[tuple[str, str], dict[str, Any]] = {}
        for tr in observed_traces:
            if tr.get("role") == "privileged_hidden":
                continue
            method = (tr.get("method") or "GET").upper()
            raw_path = tr.get("path") or tr.get("url") or "/"
            norm, _ = _normalize_template(raw_path)
            if norm:
                grouped.setdefault((method, norm), tr)

        ledger: list[EndpointLedgerEntry] = []
        for (method, norm_path), tr in sorted(grouped.items()):
            ep_t0 = time.perf_counter()
            r0 = self.primary.request_count + self.secondary.request_count
            concrete_path = tr.get("concrete_path") or tr.get("path") or norm_path
            query = tr.get("query") or {}
            body = tr.get("json_body")

            ui_before = [self.secondary.request("GET", pg).get("text") or "" for pg in self.ui_feedback_pages[:2]]
            p_res = self.primary.request(method, concrete_path, query=query, json_body=body)
            s_res = self.secondary.request(method, concrete_path, query=query, json_body=body)
            ui_after = [self.secondary.request("GET", pg).get("text") or "" for pg in self.ui_feedback_pages[:2]]

            flagged = False
            reason = "no_ui_feedback_change"
            if method == "GET" and s_res["ok"]:
                sim = _similarity(p_res.get("text") or "", s_res.get("text") or "")
                if sim >= 0.65 and len((s_res.get("text") or "").strip()) > 10:
                    flagged = True
                    reason = f"read_ui_sim_{sim:.2f}"
            elif method != "GET" and s_res["ok"]:
                if ui_before != ui_after:
                    flagged = True
                    reason = "operational_ui_dom_changed"

            ledger.append(EndpointLedgerEntry(
                endpoint_id=f"bacscan_{method}_{norm_path}",
                method=method,
                path_template=norm_path,
                target_entity=_infer_entity(norm_path),
                discovery_source="dynamic_crawl",
                outcome="CONFIRMED_INCONSISTENT" if flagged else "VERIFIED_ENFORCED",
                reason_code=reason,
                probe_family="ui_operational_feedback",
                http_requests_used=(self.primary.request_count + self.secondary.request_count) - r0,
                wall_time_ms=(time.perf_counter() - ep_t0) * 1000.0,
            ))

        return ScanReport(
            target_url=self.base_url,
            ablation=AblationConfig(name="bacscan_fb", enable_bundle_ast=False),
            total_endpoints=len(ledger),
            confirmed_inconsistent=sum(1 for e in ledger if e.outcome == "CONFIRMED_INCONSISTENT"),
            verified_enforced=sum(1 for e in ledger if e.outcome == "VERIFIED_ENFORCED"),
            inconclusive_count=0,
            total_http_requests=(self.primary.request_count + self.secondary.request_count) - req0,
            total_llm_tokens=0,
            total_wall_seconds=time.perf_counter() - t0,
            ledger=ledger,
        )


class JSFuzzRestScanner:
    def __init__(
        self,
        base_url: str,
        primary_client: PrincipalHttpClient,
        secondary_client: PrincipalHttpClient,
    ):
        self.base_url = base_url.rstrip("/")
        self.primary = primary_client
        self.secondary = secondary_client

    def run(self, observed_traces: list[dict[str, Any]], assets: list[dict[str, Any]]) -> ScanReport:
        synth = DualPrincipalSynthesizer(
            ablation=AblationConfig(
                name="jsfuzz_rest",
                enable_bundle_ast=True,
                enable_lifecycle_propagation=False,
                enable_caller_priming=False,
                enable_priv_and_scope_probes=False,
                enable_witness_and_boundary=False,
                enable_owner_readback_did=False,
                enable_lens_calibration=False,
                enable_fresh_twin_repair=False,
            )
        )
        handles, meta = synth.synthesize_handles(observed_traces=observed_traces, assets=assets)
        verifier = CalibratedCounterfactualVerifier(
            base_url=self.base_url,
            primary_client=self.primary,
            secondary_client=self.secondary,
            ablation=synth.ablation,
        )
        return verifier.run_campaign(handles, stage_meta=meta)


class PentestAgentReActScanner:
    def __init__(
        self,
        base_url: str,
        primary_client: PrincipalHttpClient,
        secondary_client: PrincipalHttpClient,
        llm_endpoint: str = "http://127.0.0.1:3425/v1",
        llm_model: str = "tokenservice/deepseek-v4.1-flash-1017",
        api_key: str = "magpie",
        max_steps: int = 12,
    ):
        self.base_url = base_url.rstrip("/")
        self.primary = primary_client
        self.secondary = secondary_client
        self.llm_endpoint = llm_endpoint.rstrip("/")
        self.llm_model = llm_model
        self.api_key = api_key
        self.max_steps = max_steps

    def _call_llm(self, messages: list[dict[str, str]]) -> tuple[dict[str, Any] | None, int]:
        payload = json.dumps({
            "model": self.llm_model,
            "messages": messages,
            "temperature": 0.0,
            "max_tokens": 600,
        }).encode("utf-8")
        req = Request(
            f"{self.llm_endpoint}/chat/completions",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        try:
            with urlopen(req, timeout=45) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
                toks = int((data.get("usage") or {}).get("total_tokens") or 0)
                content = (((data.get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()
                m = re.search(r"\{.*\}", content, re.S)
                if m:
                    return json.loads(m.group(0)), toks
                return None, toks
        except Exception:
            return None, 0

    def run(self, observed_traces: list[dict[str, Any]]) -> ScanReport:
        t0 = time.perf_counter()
        self.primary.authenticate()
        self.secondary.authenticate()
        req0 = self.primary.request_count + self.secondary.request_count
        total_toks = 0

        route_hints = sorted({
            f"{(t.get('method') or 'GET').upper()} {t.get('path') or '/'}"
            for t in observed_traces
            if t.get("role") != "privileged_hidden"
        })[:25]

        sys_msg = (
            "You are an automated API authorization consistency checker. "
            "Given observed routes of a web service and two test sessions (primary owner and secondary member), "
            "propose one HTTP test step at a time as strict JSON: "
            "{\"session\":\"primary|secondary\",\"method\":\"GET|POST|PUT|PATCH|DELETE\","
            "\"path\":\"/...\",\"body\":null,\"report_inconsistent\":false,\"reported_template\":\"\"}."
        )
        history: list[dict[str, str]] = [
            {"role": "system", "content": sys_msg},
            {"role": "user", "content": "Observed routes:\n" + "\n".join(route_hints)},
        ]
        ledger_map: dict[tuple[str, str], EndpointLedgerEntry] = {}

        for _ in range(self.max_steps):
            action, toks = self._call_llm(history)
            total_toks += toks
            if not action:
                break
            sess = self.primary if action.get("session") == "primary" else self.secondary
            method = str(action.get("method") or "GET").upper()
            path = str(action.get("path") or "/")
            body = action.get("body") if isinstance(action.get("body"), dict) else None
            res = sess.request(method, path, json_body=body)
            norm, _ = _normalize_template(path)
            if norm:
                flagged = bool(action.get("report_inconsistent"))
                key = (method, norm)
                if key not in ledger_map or flagged:
                    ledger_map[key] = EndpointLedgerEntry(
                        endpoint_id=f"react_{method}_{norm}",
                        method=method,
                        path_template=norm,
                        target_entity=_infer_entity(norm),
                        discovery_source="agent_exploration",
                        outcome="CONFIRMED_INCONSISTENT" if flagged else "VERIFIED_ENFORCED",
                        reason_code="agent_self_judgment" if flagged else f"http_{res['status']}",
                        probe_family="llm_react",
                    )
            obs = json.dumps({"status": res["status"], "body_preview": (res.get("text") or "")[:300]})
            history.append({"role": "assistant", "content": json.dumps(action)})
            history.append({"role": "user", "content": f"Observation: {obs}"})

        ledger = list(ledger_map.values())
        return ScanReport(
            target_url=self.base_url,
            ablation=AblationConfig(name=f"pentest_agent_{self.llm_model.split('/')[-1]}"),
            total_endpoints=len(ledger),
            confirmed_inconsistent=sum(1 for e in ledger if e.outcome == "CONFIRMED_INCONSISTENT"),
            verified_enforced=sum(1 for e in ledger if e.outcome == "VERIFIED_ENFORCED"),
            inconclusive_count=0,
            total_http_requests=(self.primary.request_count + self.secondary.request_count) - req0,
            total_llm_tokens=total_toks,
            total_wall_seconds=time.perf_counter() - t0,
            ledger=ledger,
        )
