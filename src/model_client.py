"""Provider-neutral Chat Completions adapter with call accounting and logs."""

from __future__ import annotations

import asyncio
import json
import os
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .util import now_iso, redact_data, redact_text, truncate_text


class ModelError(RuntimeError):
    pass


def _extract_json(text: str) -> dict:
    cleaned = (text or "").strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("\n", 1)[1] if "\n" in cleaned else cleaned
        if cleaned.rstrip().endswith("```"):
            cleaned = cleaned.rstrip()[:-3]
    try:
        value = json.loads(cleaned)
        if isinstance(value, dict):
            return value
        raise ValueError("top-level JSON must be an object")
    except (ValueError, TypeError):
        pass
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start >= 0 and end > start:
        value = json.loads(cleaned[start:end + 1])
        if isinstance(value, dict):
            return value
    raise ValueError("response does not contain a JSON object")


class ModelClient:
    def __init__(self, config, *, run_dir: Path, secrets: list[str], storage, log):
        self.config = config
        self.model = config.model
        self.run_dir = Path(run_dir)
        self.secrets = secrets
        self.storage = storage
        self.log = log
        self.calls = 0
        self.usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        self.log_dir = self.run_dir / "evidence" / "model_calls"
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.api_key = self.model.api_key or os.environ.get(self.model.api_key_env, "")
        self.max_calls = min(self.model.max_calls, config.budget.max_model_calls)

    @property
    def enabled(self) -> bool:
        return bool(self.model.enabled and self.api_key and self.model.model)

    def available(self) -> bool:
        return self.enabled and self.calls < self.max_calls

    def _request(self, system: str, payload: dict, timeout: int) -> tuple[str, dict]:
        body = {
            "model": self.model.model,
            "stream": False,
            "temperature": self.model.temperature,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
            ],
        }
        request = Request(
            self.model.endpoint,
            data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        try:
            with urlopen(request, timeout=timeout) as response:
                result = json.load(response)
        except HTTPError as error:
            detail = ""
            try:
                detail = error.read(500).decode("utf-8", "replace")
            except Exception:
                pass
            raise ModelError(f"model HTTP {error.code}: {redact_text(detail, self.secrets)[:300]}") from None
        except URLError as error:
            raise ModelError(f"model connection failed: {str(error.reason)[:200]}") from None
        except TimeoutError:
            raise ModelError("model request timed out") from None
        try:
            choice = result["choices"][0]
            content = choice["message"]["content"]
            if isinstance(content, list):
                content = "".join(part.get("text", "") for part in content if isinstance(part, dict))
            usage = result.get("usage") or {}
            for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                self.usage[key] += int(usage.get(key) or 0)
            return content, usage
        except (KeyError, IndexError, TypeError) as error:
            raise ModelError(f"unexpected model response shape: {error}") from None

    async def complete_json(self, *, system: str, payload: dict, purpose: str,
                            stage: str = "", retries: int = 1) -> dict:
        if not self.enabled:
            raise ModelError("model is disabled")
        if self.calls >= self.max_calls:
            raise ModelError("model call budget exhausted")
        self.calls += 1
        call_id = f"call_{self.calls:03d}"
        request_path = self.log_dir / f"{call_id}_request.json"
        response_path = self.log_dir / f"{call_id}_response.txt"
        started = now_iso()
        started_mono = time.monotonic()
        safe_system = redact_text(system, self.secrets)
        safe_payload = redact_data(payload, self.secrets)
        request_path.write_text(json.dumps({
            "purpose": purpose, "stage": stage, "system": safe_system, "payload": safe_payload,
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        last_error = None
        content = ""
        for attempt in range(retries + 1):
            try:
                content, _ = await asyncio.to_thread(
                    self._request, system,
                    safe_payload if attempt == 0 else {
                        **safe_payload,
                        "previous_reply": truncate_text(
                            redact_text(content, self.secrets), 12000
                        )[0],
                        "format_error": str(last_error)[:500],
                        "instruction": "只返回符合要求的 JSON 对象，不要使用 Markdown 代码围栏。",
                    },
                    self.model.timeout_seconds,
                )
                parsed = _extract_json(content)
                safe_content = redact_text(content, self.secrets)
                response_path.write_text(safe_content, encoding="utf-8")
                self.storage.add_model_call({
                    "purpose": purpose, "stage": stage, "started_at": started,
                    "duration_ms": int((time.monotonic() - started_mono) * 1000),
                    "input_chars": len(safe_system) + len(json.dumps(safe_payload, ensure_ascii=False)),
                    "output_chars": len(safe_content), "ok": True,
                    "request_path": str(request_path.relative_to(self.run_dir)),
                    "response_path": str(response_path.relative_to(self.run_dir)),
                })
                self.log(f"model {purpose}: {len(parsed)} keys, {self.calls}/{self.max_calls} calls")
                return parsed
            except (ModelError, ValueError, json.JSONDecodeError) as error:
                last_error = error
                if attempt >= retries:
                    break
        safe_content = redact_text(content, self.secrets)
        response_path.write_text(safe_content or "", encoding="utf-8")
        self.storage.add_model_call({
            "purpose": purpose, "stage": stage, "started_at": started,
            "duration_ms": int((time.monotonic() - started_mono) * 1000),
            "input_chars": len(safe_system) + len(json.dumps(safe_payload, ensure_ascii=False)),
            "output_chars": len(safe_content), "ok": False, "error": str(last_error)[:500],
            "request_path": str(request_path.relative_to(self.run_dir)),
            "response_path": str(response_path.relative_to(self.run_dir)),
        })
        raise ModelError(str(last_error))
