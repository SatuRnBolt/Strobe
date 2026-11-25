"""OpenAI-compatible LLM client that preserves full model reasoning & raw replies."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

THINK_BLOCK_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL)


def _extract_json_object(text: str) -> dict:
    cleaned = (text or "").strip()
    cleaned_no_think = THINK_BLOCK_RE.sub("", cleaned).strip()
    if cleaned_no_think.startswith("```"):
        cleaned_no_think = (
            cleaned_no_think.split("\n", 1)[1] if "\n" in cleaned_no_think else cleaned_no_think
        )
        if cleaned_no_think.rstrip().endswith("```"):
            cleaned_no_think = cleaned_no_think.rstrip()[:-3]
    try:
        obj = json.loads(cleaned_no_think)
        if isinstance(obj, dict):
            return obj
    except (ValueError, TypeError):
        pass
    start = cleaned_no_think.find("{")
    end = cleaned_no_think.rfind("}")
    if start >= 0 and end > start:
        obj = json.loads(cleaned_no_think[start:end + 1])
        if isinstance(obj, dict):
            return obj
    raise ValueError("LLM response did not contain a valid JSON object")


class ReasoningChatClient:
    """Chat Completions client capturing ``reasoning_content``, ``<think>`` blocks, and raw replies."""

    def __init__(
        self,
        *,
        endpoint: str,
        model: str,
        api_key: str,
        timeout: int = 120,
        temperature: float = 0.0,
    ):
        endpoint = (endpoint or "").strip().rstrip("/")
        if endpoint and not endpoint.endswith("/chat/completions"):
            endpoint = f"{endpoint}/chat/completions"
        self.endpoint = endpoint
        self.model = model
        self.api_key = api_key
        self.timeout = timeout
        self.temperature = temperature
        self.calls = 0
        self.usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}

    @property
    def enabled(self) -> bool:
        return bool(self.endpoint and self.model and self.api_key)

    def complete_with_reasoning(
        self,
        *,
        system: str,
        payload: dict,
        stage: str = "",
        max_retries: int = 2,
    ) -> dict:
        """Call LLM and return ``{parsed, reasoning_content, think_blocks, raw_content, usage, model}``."""
        if not self.enabled:
            raise RuntimeError("LLM client is not configured")
        body = {
            "model": self.model,
            "stream": False,
            "temperature": self.temperature,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
            ],
        }
        effective_timeout = max(int(self.timeout or 0), 240)
        encoded = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }

        last_err: Exception | None = None
        for retry_idx in range(max_retries + 1):
            req = Request(self.endpoint, data=encoded, headers=headers, method="POST")
            try:
                with urlopen(req, timeout=effective_timeout) as resp:
                    raw = json.load(resp)
                self.calls += 1
                usage = raw.get("usage") or {}
                for k in ("prompt_tokens", "completion_tokens", "total_tokens"):
                    self.usage[k] += int(usage.get(k) or 0)

                choices = raw.get("choices") or []
                msg = (choices[0] or {}).get("message") or {} if choices else {}
                reasoning_content = msg.get("reasoning_content") or msg.get("reasoning") or ""
                content = msg.get("content") or ""
                if isinstance(content, list):
                    content = "\n".join(
                        part.get("text", "") for part in content if isinstance(part, dict)
                    )
                raw_content = str(content)
                think_blocks = [m.strip() for m in THINK_BLOCK_RE.findall(raw_content) if m.strip()]
                parsed = _extract_json_object(raw_content)
                return {
                    "stage": stage,
                    "model": self.model,
                    "reasoning_content": str(reasoning_content).strip(),
                    "think_blocks": think_blocks,
                    "raw_content": raw_content,
                    "parsed": parsed,
                    "usage": usage,
                }
            except HTTPError as err:
                detail = ""
                try:
                    detail = err.read(500).decode("utf-8", "replace")
                except Exception:
                    pass
                raise RuntimeError(f"HTTP {err.code}: {detail}") from err
            except (URLError, TimeoutError, OSError, ValueError) as err:
                last_err = err
                if retry_idx < max_retries:
                    time.sleep(2)
                    continue
                if isinstance(err, ValueError):
                    raise RuntimeError(f"Invalid LLM JSON response: {err}") from err
                raise RuntimeError(f"Network error: {err}") from err
        raise RuntimeError(f"Network error: {last_err}")


def client_from_yaml(config_path: str | Path) -> ReasoningChatClient | None:
    path = Path(config_path)
    if not path.exists():
        return None
    try:
        import yaml
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception:
        return None
    model_cfg = data.get("model") or {}
    if not isinstance(model_cfg, dict) or not model_cfg.get("enabled"):
        return None
    api_key = model_cfg.get("api_key") or os.environ.get(
        str(model_cfg.get("api_key_env") or "OPENAI_API_KEY"), ""
    )
    endpoint = str(model_cfg.get("endpoint") or "")
    model_name = str(model_cfg.get("model") or "")
    if not (endpoint and model_name and api_key):
        return None
    return ReasoningChatClient(
        endpoint=endpoint,
        model=model_name,
        api_key=str(api_key),
        timeout=int(model_cfg.get("timeout_seconds") or 120),
        temperature=float(model_cfg.get("temperature") or 0.0),
    )


def render_reasoning_markdown(traces: list[dict], *, target_endpoint: str) -> str:
    lines = [
        f"# LLM 动态构造推理与回复留痕（目标：`{target_endpoint}`）",
        "",
        f"共记录 **{len(traces)}** 次大模型推理调用。",
        "",
    ]
    for idx, tr in enumerate(traces, 1):
        lines += [
            f"## 调用 #{idx}：Step {tr.get('step')} `{tr.get('endpoint')}`（第 {tr.get('attempt', 1)} 轮）",
            "",
            f"- 模型：`{tr.get('model')}` | 触发原因：`{tr.get('trigger_reason')}`",
            f"- 喂给模型的上下文：`{len(tr.get('code_slices_refs') or [])}` 段前端切片（{', '.join(tr.get('code_slices_refs') or []) or '无'}）",
            "",
        ]
        if tr.get("reasoning_content"):
            lines += [
                "### 模型原生思考（`reasoning_content`）",
                "",
                "```text",
                tr["reasoning_content"],
                "```",
                "",
            ]
        if tr.get("think_blocks"):
            lines += [
                "### 模型 `<think>` 思考块",
                "",
                "```text",
                "\n\n".join(tr["think_blocks"]),
                "```",
                "",
            ]
        parsed = tr.get("parsed") or {}
        if parsed.get("reasoning"):
            lines += [
                "### 模型结构化推理（`parsed.reasoning`）",
                "",
                str(parsed["reasoning"]),
                "",
            ]
        if parsed.get("assumptions"):
            lines += [
                "### 模型标注的假设/待验证项（`assumptions`）",
                "",
                *[f"- {a}" for a in parsed["assumptions"]],
                "",
            ]
        lines += [
            "### 模型原始回复（`raw_content`）",
            "",
            "```json",
            tr.get("raw_content") or "{}",
            "```",
            "",
        ]
    return "\n".join(lines)
