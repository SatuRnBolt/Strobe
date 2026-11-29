"""BrowserContext-level network listeners with bounded response-body reads."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

from .util import (
    classify_response, decode_body, header_value, infer_content_kind, is_probable_api,
    now_iso, parse_json_or_none, redact_data, redact_headers, redact_post_data,
    redact_text, sha256_bytes, truncate_text, extract_operation_name,
)


class NetworkCollector:
    def __init__(self, *, context, storage, config, run_dir: Path, secrets: list[str],
                 asset_manager=None, log=None):
        self.context = context
        self.storage = storage
        self.config = config
        self.run_dir = Path(run_dir)
        self.secrets = secrets
        self.asset_manager = asset_manager
        self.log = log or (lambda *args, **kwargs: None)
        self.evidence_dir = self.run_dir / "evidence" / "responses"
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self._request_ids: dict[int, str] = {}
        self._page_refs: dict[int, str] = {}
        self._body_tasks: set[asyncio.Task] = set()
        self._semaphore = asyncio.Semaphore(config.capture.max_pending_reads)
        self._page_counter = 0
        self.current_action_id: str | None = None
        self.last_activity = time.monotonic()
        self.dialogs: list[dict] = []
        self.websockets: list[dict] = []
        self.page_errors: list[dict] = []
        self.capture_errors: list[dict] = []
        self._attached = False

    # ---- registration -----------------------------------------------------
    def attach(self) -> None:
        if self._attached:
            return
        self.context.on("request", self._on_request)
        self.context.on("response", self._on_response)
        self.context.on("requestfinished", self._on_request_finished)
        self.context.on("requestfailed", self._on_request_failed)
        self.context.on("page", lambda page: self.register_page(page))
        self._attached = True

    def register_page(self, page) -> str:
        key = id(page)
        if key in self._page_refs:
            return self._page_refs[key]
        self._page_counter += 1
        ref = f"page_{self._page_counter}"
        self._page_refs[key] = ref
        page.on("dialog", lambda dialog: asyncio.create_task(self._on_dialog(page, dialog)))
        page.on("websocket", lambda ws: self._on_websocket(page, ws))
        page.on("pageerror", lambda error: self._on_page_error(page, error))
        return ref

    def page_ref(self, page) -> str | None:
        return self._page_refs.get(id(page)) if page else None

    def _page_of(self, request):
        try:
            return request.frame.page
        except Exception:
            return None

    def begin_action(self, action_id: str) -> None:
        self.current_action_id = action_id

    def end_action(self) -> None:
        self.current_action_id = None

    # ---- request lifecycle ------------------------------------------------
    def _on_request(self, request) -> None:
        try:
            page = self._page_of(request)
            page_ref = self.register_page(page) if page else None
            page_url = redact_text(page.url, self.secrets) if page else None
            resource_type = request.resource_type
            headers = redact_headers(request.headers)
            content_type = header_value(headers, "content-type")
            post_data = None
            truncated = False
            if self.config.capture.capture_request_body and request.post_data:
                post_data, truncated = truncate_text(
                    request.post_data, self.config.capture.max_post_data_bytes
                )
                post_data = redact_post_data(post_data, content_type, self.secrets)
            url = redact_text(request.url, self.secrets)
            classification = classify_response(resource_type, request.url, content_type,
                                               request.method)
            operation = extract_operation_name(request.method, request.url,
                                              request.post_data or post_data)
            request_id = self.storage.start_request({
                "action_id": self.current_action_id,
                "page_ref": page_ref,
                "page_url": page_url,
                "method": request.method.upper(),
                "url": url,
                "resource_type": resource_type,
                "classification": classification,
                "headers": headers,
                "post_data": post_data,
                "post_data_truncated": truncated,
                "is_navigation": request.is_navigation_request(),
                "redirected_from": (redact_text(request.redirected_from.url, self.secrets)
                                    if request.redirected_from else None),
                "operation_name": operation,
                "api_candidate": is_probable_api(request.method, request.url, resource_type,
                                                 content_type),
            })
            self._request_ids[id(request)] = request_id
            self.last_activity = time.monotonic()
        except Exception as error:
            self.capture_errors.append({"event": "request", "error": str(error)[:300]})

    def _on_response(self, response) -> None:
        try:
            request_id = self._request_ids.get(id(response.request))
            if not request_id:
                # Defensive: a response without a request event still deserves a row.
                self._on_request(response.request)
                request_id = self._request_ids.get(id(response.request))
            if not request_id:
                return
            resource_type = response.request.resource_type
            content_type = header_value(response.headers, "content-type")
            classification = classify_response(resource_type, response.url, content_type,
                                               response.request.method)
            self.storage.update_request_classification(
                request_id, classification,
                is_probable_api(response.request.method, response.url, resource_type,
                                content_type, response.status),
            )
            status = response.status
            redirect = 300 <= status < 400
            no_body = status in {204, 304} or redirect
            body_path = None
            read_error = "redirect or empty body" if no_body else None
            if not no_body and self.config.capture.save_response_bodies:
                task = asyncio.create_task(
                    self._read_body(response, request_id, content_type, resource_type)
                )
                self._body_tasks.add(task)
                task.add_done_callback(self._body_tasks.discard)
            response_id = self.storage.add_response({
                "request_id": request_id,
                "status": status,
                "status_text": response.status_text,
                "headers": redact_headers(response.headers),
                "content_type": content_type,
                "body_path": body_path,
                "read_error": read_error,
                "received_at": now_iso(),
                "content_kind": infer_content_kind(content_type),
            })
            if not no_body:
                self.storage.add_evidence("response", None, {
                    "response_id": response_id,
                    "request_id": request_id,
                    "status": status,
                    "content_type": content_type,
                })
            self.last_activity = time.monotonic()
        except Exception as error:
            self.capture_errors.append({"event": "response", "error": str(error)[:300]})

    async def _read_body(self, response, request_id: str, content_type: str,
                         resource_type: str) -> None:
        async with self._semaphore:
            try:
                body = await asyncio.wait_for(
                    response.body(),
                    timeout=self.config.capture.response_read_timeout_ms / 1000,
                )
            except Exception as error:
                self.capture_errors.append({
                    "request_id": request_id, "event": "body_read",
                    "error": str(error)[:300],
                })
                self.storage.set_response_body_error(request_id, f"body read failed: {error}"[:400])
                return
            try:
                raw_size = len(body)
                limit = self.config.capture.max_response_body_bytes
                truncated = raw_size > limit
                stored = body[:limit]
                text, is_text = decode_body(stored, content_type)
                content_kind = infer_content_kind(content_type, text)
                safe_text = redact_text(text, self.secrets) if text is not None else None
                suffix = ".bin"
                if safe_text is not None:
                    suffix = ".txt"
                    if content_kind == "json":
                        suffix = ".json"
                    elif content_kind in {"html", "xml_or_html"}:
                        suffix = ".html"
                body_file = self.evidence_dir / f"{request_id}{suffix}"
                if safe_text is not None:
                    body_file.write_text(safe_text, encoding="utf-8")
                else:
                    body_file.write_bytes(stored)
                relative = str(body_file.relative_to(self.run_dir))
                preview = safe_text
                if preview is not None and len(preview) > 200_000:
                    preview = preview[:200_000]
                self.storage.set_response_body(
                    request_id=request_id,
                    body_path=relative,
                    body_bytes=raw_size,
                    captured_bytes=len(stored),
                    truncated=truncated,
                    body_sha256=sha256_bytes(body),
                    content_kind=content_kind,
                    body_text=preview,
                )
                self.storage.add_evidence("response_body", relative, {
                    "request_id": request_id,
                    "bytes": raw_size,
                    "truncated": truncated,
                    "content_kind": content_kind,
                })
                if self.asset_manager and resource_type in {"document", "script"}:
                    await self.asset_manager.observe_response(
                        url=response.request.url,
                        final_url=response.url,
                        content=body,
                        content_type=content_type,
                        resource_type=resource_type,
                        page_url=self._page_of(response.request).url
                        if self._page_of(response.request) else None,
                    )
            except Exception as error:
                self.capture_errors.append({
                    "request_id": request_id, "event": "body_store",
                    "error": str(error)[:300],
                })

    def _on_request_finished(self, request) -> None:
        request_id = self._request_ids.get(id(request))
        if request_id:
            self.storage.finish_request(request_id)
        self.last_activity = time.monotonic()

    def _on_request_failed(self, request) -> None:
        request_id = self._request_ids.get(id(request))
        failure = request.failure or "request failed"
        if request_id:
            self.storage.finish_request(request_id, failure=str(failure)[:500])
        self.capture_errors.append({
            "request_id": request_id, "event": "request_failed",
            "url": redact_text(request.url, self.secrets), "error": str(failure)[:300],
        })
        self.last_activity = time.monotonic()

    async def _on_dialog(self, page, dialog) -> None:
        record = {
            "page_ref": self.page_ref(page),
            "page_url": page.url,
            "action_id": self.current_action_id,
            "type": dialog.type,
            "message": redact_text(dialog.message[:1000], self.secrets),
        }
        self.dialogs.append(record)
        self.storage.add_evidence("dialog", None, record)
        try:
            await dialog.dismiss()
        except Exception as error:
            self.capture_errors.append({"event": "dialog", "error": str(error)[:300]})

    def _on_websocket(self, page, websocket) -> None:
        record = {
            "page_ref": self.page_ref(page),
            "page_url": page.url,
            "action_id": self.current_action_id,
            "url": redact_text(websocket.url, self.secrets),
        }
        self.websockets.append(record)
        self.storage.add_evidence("websocket", None, record)

    def _on_page_error(self, page, error) -> None:
        record = {
            "page_ref": self.page_ref(page),
            "page_url": page.url,
            "action_id": self.current_action_id,
            "error": redact_text(str(error)[:1000], self.secrets),
        }
        self.page_errors.append(record)
        self.storage.add_evidence("page_error", None, record)

    # ---- queries and shutdown --------------------------------------------
    def requests_for_action(self, action_id: str) -> list[dict]:
        return [row for row in self.storage.list_requests() if row.get("action_id") == action_id]

    def action_request_count(self, action_id: str) -> int:
        return sum(1 for row in self.storage.list_requests() if row.get("action_id") == action_id)

    async def settle(self, quiet_ms: int, max_ms: int) -> None:
        """Wait for a quiet network window, bounded by max_ms."""
        started = time.monotonic()
        while True:
            elapsed = (time.monotonic() - started) * 1000
            quiet = (time.monotonic() - self.last_activity) * 1000
            if elapsed >= max_ms or (quiet >= quiet_ms and elapsed >= min(quiet_ms, max_ms)):
                return
            await asyncio.sleep(0.05)

    async def flush(self, timeout: float = 30.0) -> None:
        pending = [task for task in self._body_tasks if not task.done()]
        if pending:
            try:
                await asyncio.wait_for(asyncio.gather(*pending, return_exceptions=True), timeout)
            except asyncio.TimeoutError:
                for task in pending:
                    if not task.done():
                        task.cancel()
                self.capture_errors.append({
                    "event": "flush", "error": f"response body reads timed out after {timeout}s",
                })

    async def shutdown(self) -> None:
        """Flush body tasks and consume their exceptions before browser close."""
        await self.flush(timeout=5)
        pending = [task for task in self._body_tasks if not task.done()]
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

    def summary(self) -> dict:
        requests = self.storage.list_requests()
        by_classification: dict[str, int] = {}
        for row in requests:
            key = row.get("classification") or "unknown"
            by_classification[key] = by_classification.get(key, 0) + 1
        return {
            "requests": len(requests),
            "responses": len(self.storage.list_responses()),
            "api_candidates": sum(1 for row in requests if row.get("api_candidate")),
            "failures": sum(1 for row in requests if row.get("failure")),
            "with_action": sum(1 for row in requests if row.get("action_id")),
            "background": sum(1 for row in requests if not row.get("action_id")),
            "by_classification": by_classification,
            "dialogs": len(self.dialogs),
            "websockets": len(self.websockets),
            "page_errors": len(self.page_errors),
            "capture_errors": self.capture_errors[-20:],
        }
