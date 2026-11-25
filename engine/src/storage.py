"""SQLite-backed evidence store for one exploration run."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS run_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS counters (
    prefix TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    url TEXT NOT NULL,
    final_url TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    content_type TEXT,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    stored_path TEXT,
    page_url TEXT,
    source TEXT,
    refs_json TEXT NOT NULL DEFAULT '[]',
    fetched_at TEXT NOT NULL,
    truncated INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    analyzed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_assets_sha ON assets(sha256);
CREATE INDEX IF NOT EXISTS idx_assets_url ON assets(final_url);
CREATE TABLE IF NOT EXISTS callsites (
    id TEXT PRIMARY KEY,
    asset_id TEXT,
    source_url TEXT,
    kind TEXT,
    method TEXT,
    path_raw TEXT,
    path_template TEXT,
    base_url TEXT,
    wrapper TEXT,
    line INTEGER,
    column_start INTEGER,
    offset_start INTEGER,
    offset_end INTEGER,
    quote TEXT,
    conditions_json TEXT NOT NULL DEFAULT '[]',
    param_sources_json TEXT NOT NULL DEFAULT '[]',
    body_fields_json TEXT NOT NULL DEFAULT '[]',
    unresolved_json TEXT NOT NULL DEFAULT '[]',
    confidence TEXT NOT NULL DEFAULT 'static',
    origin TEXT,
    discovery TEXT NOT NULL DEFAULT 'static',
    evidence_id TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_callsites_method_path ON callsites(method, path_template);
CREATE TABLE IF NOT EXISTS requests (
    id TEXT PRIMARY KEY,
    action_id TEXT,
    page_ref TEXT,
    page_url TEXT,
    method TEXT,
    url TEXT,
    resource_type TEXT,
    classification TEXT,
    started_at TEXT,
    finished_at TEXT,
    request_headers_json TEXT NOT NULL DEFAULT '{}',
    post_data TEXT,
    post_data_truncated INTEGER NOT NULL DEFAULT 0,
    is_navigation INTEGER NOT NULL DEFAULT 0,
    failure TEXT,
    redirected_from TEXT,
    operation_name TEXT,
    api_candidate INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_requests_action ON requests(action_id);
CREATE INDEX IF NOT EXISTS idx_requests_url ON requests(url);
CREATE TABLE IF NOT EXISTS responses (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    status INTEGER,
    status_text TEXT,
    headers_json TEXT NOT NULL DEFAULT '{}',
    content_type TEXT,
    body_path TEXT,
    body_bytes INTEGER NOT NULL DEFAULT 0,
    captured_bytes INTEGER NOT NULL DEFAULT 0,
    truncated INTEGER NOT NULL DEFAULT 0,
    read_error TEXT,
    received_at TEXT,
    content_kind TEXT,
    body_sha256 TEXT,
    body_text TEXT
);
CREATE INDEX IF NOT EXISTS idx_responses_request ON responses(request_id);
CREATE TABLE IF NOT EXISTS page_states (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    url TEXT NOT NULL,
    title TEXT,
    identity TEXT,
    summary_json TEXT NOT NULL DEFAULT '{}',
    snapshot_path TEXT,
    html_path TEXT,
    created_at TEXT NOT NULL,
    parent_state_id TEXT,
    path_json TEXT NOT NULL DEFAULT '[]',
    dialog_names_json TEXT NOT NULL DEFAULT '[]',
    element_count INTEGER NOT NULL DEFAULT 0,
    is_duplicate_of TEXT
);
CREATE INDEX IF NOT EXISTS idx_states_fingerprint ON page_states(fingerprint);
CREATE TABLE IF NOT EXISTS interactions (
    id TEXT PRIMARY KEY,
    state_id TEXT,
    action_id TEXT,
    action_key TEXT,
    action_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL,
    started_at TEXT,
    ended_at TEXT,
    observation_end TEXT,
    error TEXT,
    result_state_id TEXT,
    new_state INTEGER NOT NULL DEFAULT 0,
    requests_count INTEGER NOT NULL DEFAULT 0,
    info_gain_json TEXT NOT NULL DEFAULT '{}',
    blocked_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_interactions_state ON interactions(state_id);
CREATE TABLE IF NOT EXISTS endpoints (
    id TEXT PRIMARY KEY,
    endpoint_key TEXT NOT NULL UNIQUE,
    method TEXT,
    origin TEXT,
    path_template TEXT,
    operation_name TEXT,
    discovery_sources_json TEXT NOT NULL DEFAULT '[]',
    callsites_json TEXT NOT NULL DEFAULT '[]',
    request_variants_json TEXT NOT NULL DEFAULT '[]',
    action_refs_json TEXT NOT NULL DEFAULT '[]',
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    unresolved_json TEXT NOT NULL DEFAULT '[]',
    status_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    ref TEXT,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS model_calls (
    id TEXT PRIMARY KEY,
    purpose TEXT,
    stage TEXT,
    started_at TEXT,
    duration_ms INTEGER,
    input_chars INTEGER,
    output_chars INTEGER,
    ok INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    request_path TEXT,
    response_path TEXT
);
CREATE TABLE IF NOT EXISTS blocked (
    id TEXT PRIMARY KEY,
    state_id TEXT,
    action_key TEXT,
    action_json TEXT NOT NULL DEFAULT '{}',
    reason TEXT,
    created_at TEXT NOT NULL
);
"""

JSON_FIELDS = {
    "assets": ["refs_json"],
    "callsites": ["conditions_json", "param_sources_json", "body_fields_json", "unresolved_json"],
    "requests": ["request_headers_json"],
    "responses": ["headers_json"],
    "page_states": ["summary_json", "path_json", "dialog_names_json"],
    "interactions": ["action_json", "info_gain_json"],
    "endpoints": ["discovery_sources_json", "callsites_json", "request_variants_json",
                   "action_refs_json", "evidence_refs_json", "unresolved_json", "status_json"],
    "evidence": ["detail_json"],
    "blocked": ["action_json"],
}


def _dump(value) -> str:
    return json.dumps(value, ensure_ascii=False)


def _load(value, default):
    if value is None:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


class Storage:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(SCHEMA)
        self.conn.commit()
        self._lock = threading.RLock()

    # ---- ids and metadata -------------------------------------------------
    def next_id(self, prefix: str, width: int = 4) -> str:
        with self._lock:
            row = self.conn.execute("SELECT value FROM counters WHERE prefix=?", (prefix,)).fetchone()
            value = (row["value"] if row else 0) + 1
            self.conn.execute(
                "INSERT INTO counters(prefix, value) VALUES(?, ?) "
                "ON CONFLICT(prefix) DO UPDATE SET value=excluded.value",
                (prefix, value),
            )
            self.conn.commit()
            return f"{prefix}_{value:0{width}d}"

    def set_meta(self, key: str, value) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO run_meta(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, _dump(value) if not isinstance(value, str) else value),
            )
            self.conn.commit()

    def get_meta(self, key: str, default=None):
        with self._lock:
            row = self.conn.execute("SELECT value FROM run_meta WHERE key=?", (key,)).fetchone()
        if not row:
            return default
        text = row["value"]
        try:
            return json.loads(text)
        except (TypeError, ValueError):
            return text

    # ---- assets -----------------------------------------------------------
    def insert_asset(self, *, url: str, final_url: str, sha256: str, content_type: str,
                     size_bytes: int, stored_path: str | None, page_url: str | None,
                     source: str, ref: dict | None = None, truncated: bool = False,
                     error: str | None = None) -> tuple[str, bool]:
        from .util import now_iso

        ref = ref or {}
        with self._lock:
            existing = self.conn.execute(
                "SELECT * FROM assets WHERE sha256=? ORDER BY id LIMIT 1", (sha256,)
            ).fetchone()
            if existing:
                refs = _load(existing["refs_json"], [])
                if ref and ref not in refs:
                    refs.append(ref)
                self.conn.execute(
                    "UPDATE assets SET refs_json=?, page_url=COALESCE(page_url, ?), "
                    "source=COALESCE(source, ?), error=COALESCE(error, ?) WHERE id=?",
                    (_dump(refs), page_url, source, error, existing["id"]),
                )
                self.conn.commit()
                return existing["id"], False
            asset_id = self.next_id("asset")
            self.conn.execute(
                "INSERT INTO assets(id, url, final_url, sha256, content_type, size_bytes, "
                "stored_path, page_url, source, refs_json, fetched_at, truncated, error) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (asset_id, url, final_url, sha256, content_type, size_bytes, stored_path,
                 page_url, source, _dump([ref] if ref else []), now_iso(),
                 int(truncated), error),
            )
            self.conn.commit()
            return asset_id, True

    def pending_assets(self, limit: int = 100) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM assets WHERE analyzed_at IS NULL AND error IS NULL "
                "AND stored_path IS NOT NULL ORDER BY id LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    def mark_asset_analyzed(self, asset_id: str) -> None:
        from .util import now_iso

        with self._lock:
            self.conn.execute("UPDATE assets SET analyzed_at=? WHERE id=?", (now_iso(), asset_id))
            self.conn.commit()

    def get_asset(self, asset_id: str) -> dict | None:
        with self._lock:
            row = self.conn.execute("SELECT * FROM assets WHERE id=?", (asset_id,)).fetchone()
        return dict(row) if row else None

    def list_assets(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM assets ORDER BY id").fetchall()
        return [_decode_row("assets", dict(row)) for row in rows]

    def asset_count(self) -> int:
        with self._lock:
            return self.conn.execute("SELECT COUNT(*) AS n FROM assets").fetchone()["n"]

    # ---- callsites --------------------------------------------------------
    def add_callsite(self, data: dict) -> str:
        from .util import now_iso

        call_id = self.next_id("cs")
        with self._lock:
            self.conn.execute(
                "INSERT INTO callsites(id, asset_id, source_url, kind, method, path_raw, "
                "path_template, base_url, wrapper, line, column_start, offset_start, offset_end, "
                "quote, conditions_json, param_sources_json, body_fields_json, unresolved_json, "
                "confidence, origin, discovery, evidence_id, created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (call_id, data.get("asset_id"), data.get("source_url"), data.get("kind"),
                 data.get("method"), data.get("path_raw"), data.get("path_template"),
                 data.get("base_url"), data.get("wrapper"), data.get("line"),
                 data.get("column_start"), data.get("offset_start"), data.get("offset_end"),
                 data.get("quote"), _dump(data.get("conditions") or []),
                 _dump(data.get("param_sources") or []), _dump(data.get("body_fields") or []),
                 _dump(data.get("unresolved") or []), data.get("confidence") or "static",
                 data.get("origin"), data.get("discovery") or "static",
                 data.get("evidence_id"), now_iso()),
            )
            self.conn.commit()
        return call_id

    def list_callsites(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM callsites ORDER BY id").fetchall()
        return [_decode_row("callsites", dict(row)) for row in rows]

    def callsite_exists(self, asset_id: str, method: str, path_template: str,
                        line: int | None) -> bool:
        with self._lock:
            row = self.conn.execute(
                "SELECT 1 FROM callsites WHERE asset_id=? AND method IS ? AND "
                "path_template IS ? AND line IS ? LIMIT 1",
                (asset_id, method, path_template, line),
            ).fetchone()
        return bool(row)

    # ---- requests / responses --------------------------------------------
    def start_request(self, data: dict) -> str:
        from .util import now_iso

        request_id = self.next_id("req")
        with self._lock:
            self.conn.execute(
                "INSERT INTO requests(id, action_id, page_ref, page_url, method, url, resource_type, "
                "classification, started_at, request_headers_json, post_data, post_data_truncated, "
                "is_navigation, redirected_from, operation_name, api_candidate) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (request_id, data.get("action_id"), data.get("page_ref"), data.get("page_url"),
                 data.get("method"), data.get("url"), data.get("resource_type"),
                 data.get("classification"), data.get("started_at") or now_iso(),
                 _dump(data.get("headers") or {}), data.get("post_data"),
                 int(bool(data.get("post_data_truncated"))), int(bool(data.get("is_navigation"))),
                 data.get("redirected_from"), data.get("operation_name"),
                 int(bool(data.get("api_candidate")))),
            )
            self.conn.commit()
        return request_id

    def finish_request(self, request_id: str, *, finished_at: str | None = None,
                       failure: str | None = None) -> None:
        from .util import now_iso

        with self._lock:
            self.conn.execute(
                "UPDATE requests SET finished_at=?, failure=COALESCE(?, failure) WHERE id=?",
                (finished_at or now_iso(), failure, request_id),
            )
            self.conn.commit()

    def update_request_classification(self, request_id: str, classification: str,
                                      api_candidate: bool) -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE requests SET classification=?, api_candidate=? WHERE id=?",
                (classification, int(bool(api_candidate)), request_id),
            )
            self.conn.commit()

    def add_response(self, data: dict) -> str:
        from .util import now_iso

        response_id = self.next_id("rsp")
        with self._lock:
            self.conn.execute(
                "INSERT INTO responses(id, request_id, status, status_text, headers_json, "
                "content_type, body_path, body_bytes, captured_bytes, truncated, read_error, "
                "received_at, content_kind, body_sha256, body_text) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (response_id, data.get("request_id"), data.get("status"),
                 data.get("status_text"), _dump(data.get("headers") or {}),
                 data.get("content_type"), data.get("body_path"), data.get("body_bytes") or 0,
                 data.get("captured_bytes") or 0, int(bool(data.get("truncated"))),
                 data.get("read_error"), data.get("received_at") or now_iso(),
                 data.get("content_kind"), data.get("body_sha256"),
                 data.get("body_text")),
            )
            self.conn.commit()
        return response_id

    def set_response_body(self, *, request_id: str, body_path: str | None,
                          body_bytes: int, captured_bytes: int, truncated: bool,
                          body_sha256: str | None, content_kind: str | None,
                          body_text: str | None) -> None:
        with self._lock:
            row = self.conn.execute(
                "SELECT id FROM responses WHERE request_id=? ORDER BY id DESC LIMIT 1",
                (request_id,),
            ).fetchone()
            if not row:
                return
            self.conn.execute(
                "UPDATE responses SET body_path=?, body_bytes=?, captured_bytes=?, truncated=?, "
                "read_error=NULL, content_kind=?, body_sha256=?, body_text=? WHERE id=?",
                (body_path, body_bytes, captured_bytes, int(bool(truncated)), content_kind,
                 body_sha256, body_text, row["id"]),
            )
            self.conn.commit()

    def set_response_body_error(self, request_id: str, error: str) -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE responses SET read_error=? WHERE request_id=?",
                (error[:500], request_id),
            )
            self.conn.commit()

    def list_requests(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM requests ORDER BY id").fetchall()
        return [_decode_row("requests", dict(row)) for row in rows]

    def list_responses(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM responses ORDER BY id").fetchall()
        return [_decode_row("responses", dict(row)) for row in rows]

    def request_count(self) -> int:
        with self._lock:
            return self.conn.execute("SELECT COUNT(*) AS n FROM requests").fetchone()["n"]

    # ---- page states ------------------------------------------------------
    def add_page_state(self, data: dict) -> str:
        from .util import now_iso

        state_id = self.next_id("st")
        with self._lock:
            self.conn.execute(
                "INSERT INTO page_states(id, fingerprint, url, title, identity, summary_json, "
                "snapshot_path, html_path, created_at, parent_state_id, path_json, "
                "dialog_names_json, element_count, is_duplicate_of) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (state_id, data["fingerprint"], data["url"], data.get("title"),
                 data.get("identity"), _dump(data.get("summary") or {}),
                 data.get("snapshot_path"), data.get("html_path"), now_iso(),
                 data.get("parent_state_id"), _dump(data.get("path") or []),
                 _dump(data.get("dialog_names") or []), data.get("element_count") or 0,
                 data.get("is_duplicate_of")),
            )
            self.conn.commit()
        return state_id

    def find_state_by_fingerprint(self, fingerprint: str) -> dict | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM page_states WHERE fingerprint=? ORDER BY id LIMIT 1",
                (fingerprint,),
            ).fetchone()
        return _decode_row("page_states", dict(row)) if row else None

    def get_state(self, state_id: str) -> dict | None:
        with self._lock:
            row = self.conn.execute("SELECT * FROM page_states WHERE id=?", (state_id,)).fetchone()
        return _decode_row("page_states", dict(row)) if row else None

    def attach_state_html(self, state_id: str, html_path: str) -> None:
        with self._lock:
            self.conn.execute("UPDATE page_states SET html_path=? WHERE id=?", (html_path, state_id))
            self.conn.commit()

    def list_page_states(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM page_states ORDER BY id").fetchall()
        return [_decode_row("page_states", dict(row)) for row in rows]

    def state_count(self) -> int:
        with self._lock:
            return self.conn.execute("SELECT COUNT(*) AS n FROM page_states").fetchone()["n"]

    # ---- interactions -----------------------------------------------------
    def start_interaction(self, data: dict) -> str:
        from .util import now_iso

        action_id = data.get("action_id") or self.next_id("act")
        interaction_id = self.next_id("int")
        with self._lock:
            self.conn.execute(
                "INSERT INTO interactions(id, state_id, action_id, action_key, action_json, "
                "status, started_at, requests_count) VALUES(?,?,?,?,?,?,?,?)",
                (interaction_id, data.get("state_id"), action_id, data.get("action_key"),
                 _dump(data.get("action") or {}), data.get("status") or "running",
                 data.get("started_at") or now_iso(), data.get("requests_count") or 0),
            )
            self.conn.commit()
        return interaction_id

    def finish_interaction(self, interaction_id: str, data: dict) -> None:
        from .util import now_iso

        with self._lock:
            self.conn.execute(
                "UPDATE interactions SET status=?, ended_at=?, observation_end=?, error=?, "
                "result_state_id=?, new_state=?, requests_count=?, info_gain_json=?, "
                "blocked_reason=? WHERE id=?",
                (data.get("status") or "done", data.get("ended_at") or now_iso(),
                 data.get("observation_end"), data.get("error"),
                 data.get("result_state_id"), int(bool(data.get("new_state"))),
                 data.get("requests_count") or 0, _dump(data.get("info_gain") or {}),
                 data.get("blocked_reason"), interaction_id),
            )
            self.conn.commit()

    def list_interactions(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM interactions ORDER BY id").fetchall()
        return [_decode_row("interactions", dict(row)) for row in rows]

    def interaction_count(self) -> int:
        with self._lock:
            return self.conn.execute("SELECT COUNT(*) AS n FROM interactions").fetchone()["n"]

    # ---- endpoints, evidence, blocked, model calls -----------------------
    def upsert_endpoint(self, data: dict) -> str:
        from .util import now_iso

        with self._lock:
            row = self.conn.execute(
                "SELECT id FROM endpoints WHERE endpoint_key=?", (data["endpoint_key"],)
            ).fetchone()
            endpoint_id = row["id"] if row else self.next_id("ep")
            self.conn.execute(
                "INSERT INTO endpoints(id, endpoint_key, method, origin, path_template, "
                "operation_name, discovery_sources_json, callsites_json, request_variants_json, "
                "action_refs_json, evidence_refs_json, unresolved_json, status_json, updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(endpoint_key) DO UPDATE SET method=excluded.method, origin=excluded.origin, "
                "path_template=excluded.path_template, operation_name=excluded.operation_name, "
                "discovery_sources_json=excluded.discovery_sources_json, "
                "callsites_json=excluded.callsites_json, "
                "request_variants_json=excluded.request_variants_json, "
                "action_refs_json=excluded.action_refs_json, "
                "evidence_refs_json=excluded.evidence_refs_json, "
                "unresolved_json=excluded.unresolved_json, status_json=excluded.status_json, "
                "updated_at=excluded.updated_at",
                (endpoint_id, data["endpoint_key"], data.get("method"), data.get("origin"),
                 data.get("path_template"), data.get("operation_name"),
                 _dump(data.get("discovery_sources") or []),
                 _dump(data.get("callsites") or []),
                 _dump(data.get("request_variants") or []),
                 _dump(data.get("action_refs") or []),
                 _dump(data.get("evidence_refs") or []),
                 _dump(data.get("unresolved") or []),
                 _dump(data.get("status") or {}), now_iso()),
            )
            self.conn.commit()
        return endpoint_id

    def list_endpoints(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM endpoints ORDER BY id").fetchall()
        return [_decode_row("endpoints", dict(row)) for row in rows]

    def add_evidence(self, kind: str, ref: str | None, detail: dict | None = None) -> str:
        from .util import now_iso

        evidence_id = self.next_id("ev")
        with self._lock:
            self.conn.execute(
                "INSERT INTO evidence(id, kind, ref, detail_json, created_at) VALUES(?,?,?,?,?)",
                (evidence_id, kind, ref, _dump(detail or {}), now_iso()),
            )
            self.conn.commit()
        return evidence_id

    def list_evidence(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM evidence ORDER BY id").fetchall()
        return [_decode_row("evidence", dict(row)) for row in rows]

    def add_blocked(self, state_id: str | None, action_key: str, action: dict,
                    reason: str) -> str:
        from .util import now_iso

        blocked_id = self.next_id("blk")
        with self._lock:
            self.conn.execute(
                "INSERT INTO blocked(id, state_id, action_key, action_json, reason, created_at) "
                "VALUES(?,?,?,?,?,?)",
                (blocked_id, state_id, action_key, _dump(action), reason, now_iso()),
            )
            self.conn.commit()
        return blocked_id

    def list_blocked(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM blocked ORDER BY id").fetchall()
        return [_decode_row("blocked", dict(row)) for row in rows]

    def add_model_call(self, data: dict) -> str:
        call_id = self.next_id("mc")
        with self._lock:
            self.conn.execute(
                "INSERT INTO model_calls(id, purpose, stage, started_at, duration_ms, input_chars, "
                "output_chars, ok, error, request_path, response_path) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (call_id, data.get("purpose"), data.get("stage"), data.get("started_at"),
                 data.get("duration_ms"), data.get("input_chars"), data.get("output_chars"),
                 int(bool(data.get("ok"))), data.get("error"), data.get("request_path"),
                 data.get("response_path")),
            )
            self.conn.commit()
        return call_id

    def model_call_count(self) -> int:
        with self._lock:
            return self.conn.execute("SELECT COUNT(*) AS n FROM model_calls").fetchone()["n"]

    def list_model_calls(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM model_calls ORDER BY id").fetchall()
        return [dict(row) for row in rows]

    def close(self) -> None:
        with self._lock:
            try:
                self.conn.commit()
            finally:
                self.conn.close()


def _decode_row(table: str, row: dict) -> dict:
    for field in JSON_FIELDS.get(table, []):
        row[field] = _load(row.get(field), [] if field.endswith("_json") else {})
    return row
