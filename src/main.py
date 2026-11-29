"""CLI entry point: wire browser, capture, static analysis, exploration and report."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
import traceback
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

if __package__ in {None, ""}:  # allow `python demo/src/main.py`
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from engine.src.assets import AssetManager
    from engine.src.browser import browser_session
    from engine.src.config import config_summary, load_config
    from engine.src.explorer import Explorer
    from engine.src.merge import build_endpoints
    from engine.src.model_client import ModelClient
    from engine.src.network import NetworkCollector
    from engine.src.object_binding import build_object_bindings, export_object_bindings
    from engine.src.report import export_report
    from engine.src.semantic_binding import load_semantic_docs
    from engine.src.static_analysis import StaticAnalyzer
    from engine.src.storage import Storage
    from engine.src.util import now_iso, origin, redact_text, safe_segment
else:
    from .assets import AssetManager
    from .browser import browser_session
    from .config import config_summary, load_config
    from .explorer import Explorer
    from .merge import build_endpoints
    from .model_client import ModelClient
    from .network import NetworkCollector
    from .object_binding import build_object_bindings, export_object_bindings
    from .report import export_report
    from .semantic_binding import load_semantic_docs
    from .static_analysis import StaticAnalyzer
    from .storage import Storage
    from .util import now_iso, origin, redact_text, safe_segment


class RunLogger:
    def __init__(self, path: Path):
        self.path = path
        self.started = time.monotonic()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.handle = path.open("a", encoding="utf-8")

    def __call__(self, message: str):
        elapsed = time.monotonic() - self.started
        line = f"[{elapsed:7.1f}s] {message}"
        print(line, flush=True)
        self.handle.write(line + "\n")
        self.handle.flush()

    def close(self):
        try:
            self.handle.close()
        except Exception:
            pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="demo-api-discovery",
        description="前端 API 发现与交互探索 Demo（静态分析 + 浏览器网络监听 + 有状态探索）",
    )
    parser.add_argument("--config", default=str(Path(__file__).resolve().parent.parent / "config.example.yaml"),
                        help="YAML 配置文件")
    parser.add_argument("--target", help="覆盖 target.start_url")
    parser.add_argument("--run-id", help="运行目录名")
    parser.add_argument("--run-root", help="覆盖 runs 根目录")
    parser.add_argument("--storage-state", help="覆盖浏览器 storage_state_path")
    parser.add_argument("--headless", action="store_true", help="无界面浏览器")
    parser.add_argument("--headed", action="store_true", help="显示浏览器窗口")
    parser.add_argument("--pause-login", action="store_true",
                        help="打开页面后暂停，人工登录，回车继续")
    parser.add_argument("--no-model", action="store_true", help="禁用模型，仅静态规则与规则探索")
    parser.add_argument("--no-static", action="store_true", help="禁用 AST 静态分析")
    parser.add_argument("--allow-form-submit", action="store_true")
    parser.add_argument("--allow-business-mutations", action="store_true")
    parser.add_argument("--max-actions", type=int)
    parser.add_argument("--max-seconds", type=int)
    parser.add_argument("--max-states", type=int)
    parser.add_argument("--max-model-calls", type=int)
    parser.add_argument("--allow-origin", action="append", default=[],
                        help="追加允许来源，可重复")
    return parser


def make_run_dir(config, args) -> tuple[Path, str]:
    run_root = Path(args.run_root).resolve() if args.run_root else Path(config.run_root)
    host = safe_segment(urlsplit(config.target.start_url).hostname or "target", 40)
    run_id = args.run_id or f"{datetime.now().strftime('%Y%m%d_%H%M%S')}_{host}"
    run_id = safe_segment(run_id, 120)
    target = run_root / run_id
    suffix = 2
    while target.exists():
        target = run_root / f"{run_id}_{suffix}"
        suffix += 1
    target.mkdir(parents=True, exist_ok=False)
    return target, target.name


def apply_cli_overrides(config, args) -> None:
    if args.target:
        config.target.start_url = args.target.strip()
    if args.storage_state:
        config.target.storage_state_path = str(Path(args.storage_state).resolve())
    if args.headless:
        config.target.headless = True
    if args.headed:
        config.target.headless = False
    if args.allow_form_submit:
        config.exploration.allow_form_submit = True
    if args.allow_business_mutations:
        config.exploration.allow_business_mutations = True
    if args.max_actions:
        config.budget.max_actions = args.max_actions
    if args.max_seconds:
        config.budget.max_duration_seconds = args.max_seconds
    if args.max_states:
        config.budget.max_states = args.max_states
    if args.max_model_calls:
        config.budget.max_model_calls = args.max_model_calls
        config.model.max_calls = args.max_model_calls
    if args.allow_origin:
        for value in args.allow_origin:
            config.target.allowed_origins.append(origin(value))
    if args.no_static:
        config.static_analysis.enabled = False
    if args.no_model:
        config.model.enabled = False
    # A CLI target replaces the config target but keeps explicitly allowed origins.
    if args.target:
        allowed = list(dict.fromkeys([
            origin(config.target.start_url),
            *[origin(value) for value in args.allow_origin],
        ]))
        config.target.allowed_origins = allowed


async def run_async(args) -> int:
    config = load_config(args.config)
    apply_cli_overrides(config, args)
    if not config.target.start_url:
        raise ValueError("缺少运行目标 URL：请通过 --target 或任务上下文传入 start_url")
    if not config.target.start_url.startswith(("http://", "https://")):
        raise ValueError("target.start_url 必须是 http(s) 地址")
    run_dir, run_id = make_run_dir(config, args)
    log = RunLogger(run_dir / "run.log")
    started_at = now_iso()
    storage = Storage(run_dir / "run.sqlite")
    storage.secrets = []
    storage.set_meta("run_id", run_id)
    storage.set_meta("started_at", started_at)
    storage.set_meta("config", config_summary(config))
    storage.set_meta("target", config.target.start_url)
    for warning in config.warnings:
        log(f"config warning: {warning}")
    log(f"run {run_id} -> {run_dir}")
    log(f"target={config.target.start_url} origins={config.target.allowed_origins}")

    merge_result = None
    object_bindings = None
    object_binding_summary = {}
    explorer_summary = {
        "stop_reason": "not_started",
        "observations": 0,
        "interactions": 0,
        "attempted_actions": 0,
        "blocked_actions": 0,
        "frontier_remaining": 0,
        "exhausted_states": 0,
        "budget": {},
        "notes": [],
    }
    browser_summary = {}
    asset_summary = {}
    network_summary = {}
    static_summary = {}
    model_summary = {}
    stop_reason = "not_started"
    error_text = None
    session = None
    try:
        async with browser_session(config, log) as session:
            storage.secrets = session.secrets
            network = NetworkCollector(
                context=session.context, storage=storage, config=config,
                run_dir=run_dir, secrets=session.secrets, log=log,
            )
            assets = AssetManager(
                context=session.context, storage=storage, config=config,
                run_dir=run_dir, secrets=session.secrets, log=log,
            )
            network.asset_manager = assets
            network.attach()
            model = ModelClient(
                config, run_dir=run_dir, secrets=session.secrets,
                storage=storage, log=log,
            )
            static = StaticAnalyzer(
                config=config, storage=storage, run_dir=run_dir,
                model_client=model, log=log,
            )
            page = await session.context.new_page()
            network.register_page(page)
            if config.auth.login_url:
                session.page = page
                await session.login()
                await page.goto(config.target.start_url, wait_until="domcontentloaded",
                                timeout=config.exploration.action_timeout_ms * 2)
            else:
                await page.goto(config.target.start_url, wait_until="domcontentloaded",
                                timeout=config.exploration.action_timeout_ms * 2)
            if args.pause_login:
                log("已打开浏览器。请在窗口中完成登录，然后回到终端按回车继续。")
                await asyncio.to_thread(input)
                await page.goto(config.target.start_url, wait_until="domcontentloaded",
                                timeout=config.exploration.action_timeout_ms * 2)
            if await session.open_login_detected() and not config.auth.login_url:
                session.notes.append(
                    "page still shows a password field; pass --pause-login or configure auth/storage_state"
                )
            await asyncio.sleep(0.4)
            log("page ready; flushing initial response bodies")
            await network.flush()
            log("initial response bodies flushed; downloading referenced assets")
            await assets.download_pending(40)
            log(f"asset download complete: {storage.asset_count()} assets")
            initial_static = await static.analyze_pending(model_review=False)
            log(f"initial static analysis complete: {initial_static}")

            explorer = Explorer(
                config=config, storage=storage, network=network, assets=assets,
                model_client=model, run_dir=run_dir, log=log,
                identity=config.target.identity_label,
            )
            explorer_summary = await explorer.run(page, static_analyzer=static)
            stop_reason = explorer_summary.get("stop_reason") or "finished"
            log("exploration finished; draining final assets")

            await assets.download_pending(80)
            log("final asset download complete")
            await network.flush()
            log("network capture flushed")
            await static.analyze_pending(model_review=False)
            log("final static analysis complete")
            if model.enabled and model.available() and config.model.static_analysis:
                reviewed = await static.review_with_model(limit=min(6, model.max_calls - model.calls))
                if reviewed:
                    log(f"model reviewed {reviewed} additional static candidates")
            merge_result = build_endpoints(storage, config)
            log(
                f"merged endpoints: {len(merge_result.endpoints)} "
                f"(static-only {merge_result.static_only}, dynamic-only {merge_result.dynamic_only}, "
                f"both {merge_result.both})"
            )
            semantic_docs = load_semantic_docs(run_dir)
            object_bindings = build_object_bindings(
                storage, config, merge_result.endpoints, semantic_docs=semantic_docs,
            )
            log(f"object bindings: {object_bindings['summary']}")
            browser_summary = session.summary()
            asset_summary = assets.summary()
            network_summary = network.summary()
            static_summary = static.summary()
            model_summary = {
                "enabled": bool(model.enabled),
                "model": config.model.model if model.enabled else None,
                "calls": model.calls,
                "max_calls": model.max_calls,
                "usage": model.usage,
            }
            await network.shutdown()
    except Exception as error:
        error_text = redact_text(f"{type(error).__name__}: {error}", getattr(storage, "secrets", []))
        log(f"ERROR: {error_text}")
        log(redact_text(traceback.format_exc()[-4000:], getattr(storage, "secrets", [])))
        stop_reason = "run_error"
    finally:
        if session is not None:
            browser_summary = browser_summary or session.summary()
        if not asset_summary:
            try:
                asset_summary = {"count": storage.asset_count(), "errors": []}
            except Exception:
                asset_summary = {}
        if not network_summary:
            try:
                network_summary = {"requests": storage.request_count()}
            except Exception:
                network_summary = {}
        if not static_summary:
            try:
                static_summary = {"stored_callsites": len(storage.list_callsites())}
            except Exception:
                static_summary = {}
        if not model_summary:
            model_summary = {"enabled": False, "calls": 0, "usage": {}}
        try:
            if merge_result is None:
                merge_result = build_endpoints(storage, config)
        except Exception as error:
            log(f"merge failed: {error}")
        try:
            if object_bindings is None and merge_result is not None:
                semantic_docs = load_semantic_docs(run_dir)
                object_bindings = build_object_bindings(
                    storage, config, merge_result.endpoints, semantic_docs=semantic_docs,
                )
            if object_bindings is not None:
                binding_info = export_object_bindings(object_bindings, run_dir)
                object_binding_summary = binding_info.get("summary") or {}
                log(f"object bindings: {object_binding_summary}")
        except Exception as error:
            log(f"object binding export failed: {error}")
        finished_at = now_iso()
        try:
            report_info = export_report(
                storage=storage, config=config, run_dir=run_dir, run_id=run_id,
                merge_result=merge_result,
                explorer_summary=explorer_summary, browser_summary=browser_summary,
                asset_summary=asset_summary, network_summary=network_summary,
                static_summary=static_summary, model_summary=model_summary,
                object_binding_summary=object_binding_summary,
                started_at=started_at, finished_at=finished_at,
                stop_reason=stop_reason,
            )
            storage.set_meta("finished_at", finished_at)
            storage.set_meta("stop_reason", stop_reason)
            storage.set_meta("report", report_info)
            log(f"report: {report_info.get('report_path')}")
            log(f"endpoints: {report_info.get('endpoints_path')}")
            if error_text:
                (run_dir / "run_error.json").write_text(json.dumps({
                    "error": error_text, "stop_reason": stop_reason,
                }, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception as error:
            log(f"report export failed: {error}")
            log(traceback.format_exc()[-2000:])
            error_text = error_text or str(error)
        storage.close()
        log.close()
    if error_text:
        print(f"运行失败：{error_text}", file=sys.stderr)
        return 2
    return 0


def _loop_exception_handler(loop, context):
    error = context.get("exception")
    message = str(error or context.get("message") or "")
    if error is not None and type(error).__name__ in {"TargetClosedError", "Error"} \
            and ("closed" in message.lower() or "Network.getResponseBody" in message):
        return
    loop.default_exception_handler(context)


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.set_exception_handler(_loop_exception_handler)
    try:
        return loop.run_until_complete(run_async(args))
    except KeyboardInterrupt:
        print("中断。", file=sys.stderr)
        return 130
    finally:
        loop.close()


if __name__ == "__main__":
    raise SystemExit(main())
