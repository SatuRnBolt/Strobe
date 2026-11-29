from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

THINK_RE = re.compile(r"<think>.*?</think>", re.DOTALL)


def extract_json_dict(raw_text: str) -> dict[str, Any]:
    cleaned = THINK_RE.sub("", (raw_text or "").strip()).strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("\n", 1)[1] if "\n" in cleaned else cleaned
        if cleaned.rstrip().endswith("```"):
            cleaned = cleaned.rstrip()[:-3].strip()
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass
    first = cleaned.find("{")
    last = cleaned.rfind("}")
    if first >= 0 and last > first:
        snippet = cleaned[first : last + 1]
        parsed = json.loads(snippet)
        if isinstance(parsed, dict):
            return parsed
    raise ValueError(f"Failed to parse JSON object from LLM output: {cleaned[:300]}")


def _is_direct_host(url: str) -> bool:
    try:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
    except Exception:
        return False
    if host in {"127.0.0.1", "localhost", "::1"}:
        return True
    if host.startswith("100.") or host.startswith("10.") or host.startswith("192.168."):
        return True
    return False


class AgentLLMClient:
    def __init__(
        self,
        *,
        endpoint: str | None = None,
        model: str | None = None,
        fallback_model: str | None = None,
        api_key: str | None = None,
        timeout: int = 180,
    ) -> None:
        raw_ep = (
            endpoint
            or os.environ.get("BACPEN_LLM_ENDPOINT")
            or os.environ.get("OPENAI_BASE_URL")
            or "http://127.0.0.1:3425/v1"
        ).strip().rstrip("/")
        if not raw_ep.endswith("/chat/completions"):
            raw_ep = f"{raw_ep}/chat/completions"
        self.endpoint = raw_ep
        self.model = (
            model
            or os.environ.get("BACPEN_LLM_MODEL")
            or "tokenservice/deepseek-v4.1-flash-1017"
        )
        self.fallback_model = (
            fallback_model
            or os.environ.get("BACPEN_LLM_FALLBACK_MODEL")
            or ("tokenservice/kimi-k3" if "deepseek" in self.model.lower() else "tokenservice/deepseek-v4.1-flash-1017")
        )
        self.api_key = (
            api_key
            or os.environ.get("BACPEN_LLM_API_KEY")
            or os.environ.get("OPENAI_API_KEY")
            or "magpie"
        )
        self.timeout = timeout
        self.total_calls = 0
        self.usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        if _is_direct_host(self.endpoint):
            self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        else:
            self._opener = urllib.request.build_opener()

    def _send_raw(self, payload: dict[str, Any], target_model: str) -> dict[str, Any]:
        req_body = dict(payload)
        req_body["model"] = target_model
        if "kimi" in target_model.lower():
            req_body.pop("temperature", None)
        elif "temperature" not in req_body:
            req_body["temperature"] = 0.0
        encoded = json.dumps(req_body, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        req = urllib.request.Request(self.endpoint, data=encoded, headers=headers, method="POST")
        with self._opener.open(req, timeout=self.timeout) as resp:
            data = json.load(resp)
        self.total_calls += 1
        usage = data.get("usage") or {}
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            self.usage[key] += int(usage.get(key) or 0)
        return data

    def chat_completion(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        max_retries: int = 2,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "messages": messages,
            "stream": False,
        }
        if tools:
            payload["tools"] = tools

        models_to_try = [self.model]
        if self.fallback_model and self.fallback_model != self.model:
            models_to_try.append(self.fallback_model)

        last_err: Exception | None = None
        for candidate_model in models_to_try:
            for attempt in range(max_retries + 1):
                try:
                    raw = self._send_raw(payload, candidate_model)
                    choices = raw.get("choices") or []
                    if not choices:
                        raise RuntimeError(f"Empty choices from {candidate_model}")
                    msg = dict((choices[0] or {}).get("message") or {})
                    if isinstance(msg.get("content"), list):
                        msg["content"] = "\n".join(
                            part.get("text", "") for part in msg["content"] if isinstance(part, dict)
                        )
                    return msg
                except urllib.error.HTTPError as err:
                    detail = err.read().decode("utf-8", "replace")[:400]
                    last_err = RuntimeError(f"HTTP {err.code} from {candidate_model}: {detail}")
                    if attempt < max_retries:
                        time.sleep(1.5 * (attempt + 1))
                except Exception as err:
                    last_err = err
                    if attempt < max_retries:
                        time.sleep(1.5 * (attempt + 1))
        raise RuntimeError(f"All LLM attempts failed: {last_err}")

    def chat_json(
        self,
        *,
        system_prompt: str,
        user_payload: dict[str, Any],
    ) -> tuple[dict[str, Any], str]:
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False, indent=2)},
        ]
        msg = self.chat_completion(messages=messages, tools=None)
        raw_content = str(msg.get("content") or "")
        reasoning = str(msg.get("reasoning_content") or "")
        parsed = extract_json_dict(raw_content)
        return parsed, reasoning
