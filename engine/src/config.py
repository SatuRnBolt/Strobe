"""YAML configuration with explicit defaults and scope validation."""

from __future__ import annotations

import copy
import os
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

import yaml

from .util import origin


DEFAULTS: dict[str, Any] = {
    "paths": {"run_root": "../runs"},
    "browser": {
        "headless": True,
        "ignore_https_errors": False,
        "viewport_width": 1280,
        "viewport_height": 900,
        "user_agent": None,
        "locale": "zh-CN",
    },
    "target": {
        "start_url": "",
        "allowed_origins": [],
        "storage_state_path": None,
        "identity_label": "default",
        "headless": True,
        "ignore_https_errors": False,
        "viewport_width": 1280,
        "viewport_height": 900,
        "user_agent": None,
        "locale": "zh-CN",
    },
    "auth": {
        "login_url": None,
        "username_env": "EXPLORER_USERNAME",
        "password_env": "EXPLORER_PASSWORD",
        "username_selector": 'input[name="username"], input[type="email"]',
        "password_selector": 'input[type="password"]',
        "submit_selector": 'button[type="submit"], input[type="submit"]',
        "success_url_contains": None,
        "timeout_ms": 15000,
    },
    "budget": {
        "max_duration_seconds": 600,
        "max_actions": 80,
        "max_states": 40,
        "max_assets": 300,
        "max_asset_bytes": 5_000_000,
        "max_model_calls": 60,
    },
    "exploration": {
        "allow_form_submit": False,
        "allow_business_mutations": False,
        "action_timeout_ms": 8000,
        "observation_window_ms": 1500,
        "settle_quiet_ms": 400,
        "max_depth": 15,
        "no_info_stop_steps": 5,
        "scroll_steps": 3,
        "search_seed": "demo",
        "allow_hover": True,
        "close_popups": True,
        "max_actions_per_state": 40,
    },
    "capture": {
        "max_response_body_bytes": 1_000_000,
        "max_post_data_bytes": 200_000,
        "service_worker_mode": "preserve",
        "redact_secrets": True,
        "save_response_bodies": True,
        "capture_request_body": True,
        "max_pending_reads": 8,
        "response_read_timeout_ms": 5000,
    },
    "model": {
        "enabled": False,
        "endpoint": "https://api.openai.com/v1/chat/completions",
        "model": "",
        "api_key": "",
        "api_key_env": "OPENAI_API_KEY",
        "timeout_seconds": 120,
        "temperature": 0,
        "max_calls": 60,
        "snippet_lines": 40,
        "planning": True,
        "static_analysis": True,
        "max_context_rounds": 2,
    },
    "static_analysis": {
        "enabled": True,
        "node_binary": "node",
        "js_helper": "js-analysis/index.mjs",
        "max_files_per_batch": 20,
        "max_file_bytes": 5_000_000,
        "prefilter": True,
        "exclude_patterns": [
            "typescript.worker", "monaco", "codemirror", "filesaver",
            "polyfills", "sentry", "pdf.worker", "tinymce",
            "node_modules/", "/vendor/", "-vendor.", "chart.js",
        ],
    },
}


def _deep_merge(base: dict, override: dict) -> dict:
    result = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def _unknown_keys(data: dict, schema: dict, prefix: str = "") -> list[str]:
    warnings = []
    for key, value in data.items():
        path = f"{prefix}{key}"
        if key not in schema:
            warnings.append(f"unknown config key: {path}")
        elif isinstance(value, dict) and isinstance(schema.get(key), dict):
            warnings.extend(_unknown_keys(value, schema[key], path + "."))
    return warnings


@dataclass
class TargetConfig:
    start_url: str = ""
    allowed_origins: list[str] = field(default_factory=list)
    storage_state_path: str | None = None
    identity_label: str = "default"
    headless: bool = True
    ignore_https_errors: bool = False
    viewport_width: int = 1280
    viewport_height: int = 900
    user_agent: str | None = None
    locale: str = "zh-CN"


@dataclass
class AuthConfig:
    login_url: str | None = None
    username_env: str = "EXPLORER_USERNAME"
    password_env: str = "EXPLORER_PASSWORD"
    username_selector: str = 'input[name="username"], input[type="email"]'
    password_selector: str = 'input[type="password"]'
    submit_selector: str = 'button[type="submit"], input[type="submit"]'
    success_url_contains: str | None = None
    timeout_ms: int = 15000


@dataclass
class BudgetConfig:
    max_duration_seconds: int = 600
    max_actions: int = 80
    max_states: int = 40
    max_assets: int = 300
    max_asset_bytes: int = 5_000_000
    max_model_calls: int = 60


@dataclass
class ExplorationConfig:
    allow_form_submit: bool = False
    allow_business_mutations: bool = False
    action_timeout_ms: int = 8000
    observation_window_ms: int = 1500
    settle_quiet_ms: int = 400
    max_depth: int = 15
    no_info_stop_steps: int = 5
    scroll_steps: int = 3
    search_seed: str = "demo"
    allow_hover: bool = True
    close_popups: bool = True
    max_actions_per_state: int = 40


@dataclass
class CaptureConfig:
    max_response_body_bytes: int = 1_000_000
    max_post_data_bytes: int = 200_000
    service_worker_mode: str = "preserve"
    redact_secrets: bool = True
    save_response_bodies: bool = True
    capture_request_body: bool = True
    max_pending_reads: int = 8
    response_read_timeout_ms: int = 5000


@dataclass
class ModelConfig:
    enabled: bool = False
    endpoint: str = "https://api.openai.com/v1/chat/completions"
    model: str = ""
    api_key: str = ""
    api_key_env: str = "OPENAI_API_KEY"
    timeout_seconds: int = 120
    temperature: float = 0
    max_calls: int = 60
    snippet_lines: int = 40
    planning: bool = True
    static_analysis: bool = True
    max_context_rounds: int = 2


@dataclass
class StaticAnalysisConfig:
    enabled: bool = True
    node_binary: str = "node"
    js_helper: str = "js-analysis/index.mjs"
    max_files_per_batch: int = 20
    max_file_bytes: int = 5_000_000
    prefilter: bool = True
    exclude_patterns: list[str] = field(default_factory=lambda: [
        "typescript.worker", "monaco", "codemirror", "filesaver",
        "polyfills", "sentry", "pdf.worker", "tinymce",
        "node_modules/", "/vendor/", "-vendor.", "chart.js",
    ])


@dataclass
class Config:
    target: TargetConfig
    auth: AuthConfig
    budget: BudgetConfig
    exploration: ExplorationConfig
    capture: CaptureConfig
    model: ModelConfig
    static_analysis: StaticAnalysisConfig
    run_root: str = "runs"
    source_path: str = ""
    warnings: list[str] = field(default_factory=list)
    raw: dict = field(default_factory=dict)


def _build(cls, data: dict):
    allowed = {f.name for f in fields(cls)}
    return cls(**{k: v for k, v in data.items() if k in allowed})


def load_config(path: str | Path, overrides: dict | None = None) -> Config:
    config_path = Path(path).resolve()
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8-sig")) or {}
    if not isinstance(raw, dict):
        raise ValueError("配置文件顶层必须是对象")
    warnings = _unknown_keys(raw, DEFAULTS)
    merged = _deep_merge(DEFAULTS, raw)
    if overrides:
        merged = _deep_merge(merged, overrides)

    browser_raw = merged.get("browser") or {}
    target_raw = dict(merged.get("target") or {})
    explicit_target = (raw.get("target") or {}) if isinstance(raw.get("target"), dict) else {}
    for key in ("headless", "ignore_https_errors", "viewport_width", "viewport_height", "user_agent", "locale"):
        if key not in explicit_target and key in browser_raw:
            target_raw[key] = browser_raw[key]

    config = Config(
        target=_build(TargetConfig, target_raw),
        auth=_build(AuthConfig, merged["auth"]),
        budget=_build(BudgetConfig, merged["budget"]),
        exploration=_build(ExplorationConfig, merged["exploration"]),
        capture=_build(CaptureConfig, merged["capture"]),
        model=_build(ModelConfig, merged["model"]),
        static_analysis=_build(StaticAnalysisConfig, merged["static_analysis"]),
        warnings=warnings,
        raw=merged,
    )
    config.run_root = str((config_path.parent / merged["paths"]["run_root"]).resolve())
    config.source_path = str(config_path)

    if config.target.start_url:
        config.target.start_url = config.target.start_url.strip()
        if not config.target.start_url.startswith(("http://", "https://")):
            raise ValueError("target.start_url 必须是 http(s) 地址")
        config.target.allowed_origins = [
            origin(value) for value in [config.target.start_url, *config.target.allowed_origins]
        ]
        config.target.allowed_origins = list(dict.fromkeys(config.target.allowed_origins))
    elif config.target.allowed_origins:
        config.target.allowed_origins = list(dict.fromkeys(origin(v) for v in config.target.allowed_origins))
    if config.target.storage_state_path:
        state_path = Path(config.target.storage_state_path)
        if not state_path.is_absolute():
            state_path = (config_path.parent / state_path).resolve()
        config.target.storage_state_path = str(state_path)

    if config.capture.service_worker_mode not in {"preserve", "block"}:
        raise ValueError("capture.service_worker_mode 只能是 preserve 或 block")
    for name in ("max_duration_seconds", "max_actions", "max_states", "max_assets",
                 "max_asset_bytes", "max_model_calls"):
        if int(getattr(config.budget, name)) <= 0:
            raise ValueError(f"budget.{name} 必须大于 0")
    if config.exploration.observation_window_ms < 0:
        raise ValueError("exploration.observation_window_ms 不能为负")
    helper = Path(config.static_analysis.js_helper)
    if not helper.is_absolute():
        helper = (config_path.parent / helper).resolve()
    config.static_analysis.js_helper = str(helper)

    if not config.model.model:
        config.model.enabled = False
    if config.model.enabled and not (config.model.api_key or os.environ.get(config.model.api_key_env)):
        warnings.append(
            f"model.enabled=true 但未提供 {config.model.api_key_env}/api_key，已回退为无模型模式"
        )
        config.model.enabled = False
    return config


def config_summary(config: Config) -> dict:
    """Serializable scope record; credentials are never included."""
    return {
        "source_path": config.source_path,
        "target": {
            "start_url": config.target.start_url,
            "allowed_origins": config.target.allowed_origins,
            "identity_label": config.target.identity_label,
            "headless": config.target.headless,
            "storage_state_loaded": bool(config.target.storage_state_path),
        },
        "budget": config.budget.__dict__,
        "exploration": config.exploration.__dict__,
        "capture": config.capture.__dict__,
        "model": {
            "enabled": config.model.enabled,
            "endpoint": config.model.endpoint,
            "model": config.model.model,
            "planning": config.model.planning,
            "static_analysis": config.model.static_analysis,
            "max_calls": config.model.max_calls,
        },
        "static_analysis": config.static_analysis.__dict__,
    }
