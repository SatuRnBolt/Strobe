from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit

from .baselines import make_ablation_suite
from .models import AblationConfig, PrincipalCredentials
from .s1_synthesizer import DualPrincipalSynthesizer
from .s2_verifier import CalibratedCounterfactualVerifier, PrincipalHttpClient


def collect_http_assets_and_traces_sync(
    base_url: str,
    primary_client: PrincipalHttpClient,
    secondary_client: PrincipalHttpClient,
    seed_paths: list[str] | None = None,
    max_scripts: int = 40,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    primary_client.authenticate()
    secondary_client.authenticate()
    traces: list[dict[str, Any]] = []
    assets: list[dict[str, Any]] = []
    seen_script_urls: set[str] = set()

    import re

    entry_paths = seed_paths or ["/"]
    for sp in entry_paths:
        for role_label, client in (("primary", primary_client), ("secondary", secondary_client)):
            res = client.request("GET", sp)
            html_or_json = res.get("text") or ""
            if res.get("json") is not None:
                traces.append({
                    "method": "GET",
                    "path": sp,
                    "concrete_path": sp,
                    "role": role_label,
                })
            elif "<html" in html_or_json.lower() or "<script" in html_or_json.lower() or "<form" in html_or_json.lower():
                assets.append({
                    "asset_id": f"html_{role_label}_{len(assets)}",
                    "url": urljoin(base_url.rstrip("/") + "/", sp.lstrip("/")),
                    "content": html_or_json,
                })
                for sm in re.finditer(r"""<script[^>]+src=['"]([^'"]+)['"]""", html_or_json, re.I):
                    raw_src = sm.group(1).strip()
                    if not raw_src or raw_src.startswith("data:"):
                        continue
                    full_url = urljoin(base_url.rstrip("/") + "/", raw_src)
                    if urlsplit(full_url).netloc != urlsplit(base_url).netloc:
                        continue
                    if full_url in seen_script_urls or len(seen_script_urls) >= max_scripts:
                        continue
                    seen_script_urls.add(full_url)
                    rel_path = urlsplit(full_url).path or "/"
                    js_res = client.request("GET", rel_path)
                    if js_res["ok"] and js_res.get("text"):
                        assets.append({
                            "asset_id": f"js_{len(assets):03d}",
                            "url": full_url,
                            "content": js_res["text"],
                        })
                for idx, im in enumerate(re.finditer(r"""<script(?![^>]+src=)[^>]*>(.*?)</script>""", html_or_json, re.I | re.S)):
                    inline_code = im.group(1).strip()
                    if len(inline_code) > 20 and idx < 15:
                        assets.append({
                            "asset_id": f"inline_{role_label}_{idx:02d}",
                            "url": f"{base_url.rstrip('/')}{sp}#inline-{idx}",
                            "content": inline_code,
                        })

    return traces, assets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bacpen")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--primary-user", default="")
    parser.add_argument("--primary-pass", default="")
    parser.add_argument("--secondary-user", default="")
    parser.add_argument("--secondary-pass", default="")
    parser.add_argument("--auth-kind", default="cookie_json")
    parser.add_argument("--login-path", default="/rest/login")
    parser.add_argument("--user-field", default="emailOrLdapLoginId")
    parser.add_argument("--pass-field", default="password")
    parser.add_argument("--ablation", default="full_bacpen")
    parser.add_argument("--output-json", required=True)
    parser.add_argument("--poc-dir", default="")
    args = parser.parse_args(argv)

    suite = make_ablation_suite()
    cfg = suite.get(args.ablation, AblationConfig(name=args.ablation))

    p_creds = PrincipalCredentials(
        role_name="primary",
        tier="high",
        auth_kind=args.auth_kind,
        login_path=args.login_path,
        username_field=args.user_field,
        password_field=args.pass_field,
        username=args.primary_user,
        password=args.primary_pass,
    )
    s_creds = PrincipalCredentials(
        role_name="secondary",
        tier="low",
        auth_kind=args.auth_kind,
        login_path=args.login_path,
        username_field=args.user_field,
        password_field=args.pass_field,
        username=args.secondary_user,
        password=args.secondary_pass,
    )

    p_client = PrincipalHttpClient(args.base_url, p_creds)
    s_client = PrincipalHttpClient(args.base_url, s_creds)
    traces, assets = collect_http_assets_and_traces_sync(args.base_url, p_client, s_client)

    synth = DualPrincipalSynthesizer(ablation=cfg)
    handles, meta = synth.synthesize_handles(observed_traces=traces, assets=assets)

    verifier = CalibratedCounterfactualVerifier(
        base_url=args.base_url,
        primary_client=p_client,
        secondary_client=s_client,
        ablation=cfg,
        output_dir=Path(args.poc_dir) if args.poc_dir else None,
    )
    report = verifier.run_campaign(handles, stage_meta=meta)
    out_path = Path(args.output_json)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
