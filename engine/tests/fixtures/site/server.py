"""Controlled fixture site with known APIs, lazy loading, modals and polling."""

from __future__ import annotations

import json
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from html import escape
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
ITEMS: dict[str, dict] = {}
NEXT_ID = [1]
LOCK = threading.Lock()


def _json(handler: BaseHTTPRequestHandler, status: int, payload) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _html(handler: BaseHTTPRequestHandler, status: int, body: str) -> None:
    data = body.encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Content-Length", str(len(data)))
    handler.end_headers()
    handler.wfile.write(data)


def _page(title: str, body: str, script: str = "/static/app.js") -> str:
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <link rel="modulepreload" href="{script}">
</head>
<body>
  <header>
    <strong>Demo 控制台</strong>
    <nav aria-label="主导航">
      <a href="/dashboard">仪表盘</a>
      <a href="/lazy">懒加载</a>
      <a href="/items">数据项</a>
      <a href="/about">关于</a>
    </nav>
  </header>
  <main>{body}</main>
  <script type="module" src="{script}"></script>
</body>
</html>"""


def _dashboard() -> str:
    return _page("仪表盘", """
<h1>业务仪表盘</h1>
<div role="tablist" aria-label="指标分类">
  <button role="tab" aria-selected="true" data-tab="sales">销售</button>
  <button role="tab" aria-selected="false" data-tab="users">用户</button>
  <button role="tab" aria-selected="false" data-tab="traffic">流量</button>
</div>
<section>
  <h2>指标</h2>
  <p id="metric-value">等待加载</p>
  <button id="reload-metrics">刷新指标</button>
</section>
<section>
  <h2>通知</h2>
  <button id="open-notifications" aria-haspopup="dialog">查看通知</button>
  <div id="notification-dialog" role="dialog" aria-modal="true" hidden>
    <h2>未读通知</h2>
    <p id="notification-text">尚未加载</p>
    <button id="close-notifications">关闭</button>
  </div>
</section>
<section>
  <h2>对象搜索</h2>
  <form id="quick-search" role="search">
    <label for="quick-q">关键词</label>
    <input id="quick-q" name="q" placeholder="输入关键词" maxlength="30">
    <button type="submit">搜索</button>
  </form>
  <ul id="quick-results"></ul>
</section>
""")


def _lazy() -> str:
    return _page("懒加载", """
<h1>懒加载页面</h1>
<p>页面加载后自动请求统计数据。</p>
<div id="lazy-stats">加载中…</div>
<button id="load-report">加载报告</button>
<div id="report-box"></div>
<button id="fail-request">模拟失败</button>
<div id="failure-box"></div>
""", script="/static/lazy.js")


def _items() -> str:
    return _page("数据项", """
<h1>数据项</h1>
<form id="search-form" role="search">
  <label for="q">搜索</label>
  <input id="q" name="q" placeholder="至少 2 个字符">
  <button type="submit">搜索</button>
</form>
<p id="search-status"></p>
<ul id="item-list"></ul>
<section>
  <h2>新建数据项</h2>
  <form id="create-form">
    <label for="item-name">名称</label>
    <input id="item-name" name="name" placeholder="名称" maxlength="40">
    <button type="submit">创建</button>
  </form>
  <p id="create-status"></p>
  <div id="created-box"></div>
</section>
""", script="/static/items.js")


def _item_detail(item: dict) -> str:
    return _page(f"数据项 {item['id']}", f"""
<h1>{escape(item['name'])}</h1>
<p>编号：<span id="item-id">{escape(item['id'])}</span></p>
<p id="item-status">状态：{escape(item['status'])}</p>
<button id="load-history">加载历史</button>
<ul id="history-list"></ul>
<form id="update-form">
  <label for="new-name">新名称</label>
  <input id="new-name" name="name" maxlength="40">
  <button type="submit">保存修改</button>
</form>
""", script="/static/items.js")


def _about() -> str:
    return _page("关于", "<h1>关于本演示站点</h1><p>这是受控测试站点。</p>")


def _login() -> str:
    return _page("登录", """
<h1>登录</h1>
<form method="post" action="/login">
  <label for="username">账号</label>
  <input id="username" name="username" autocomplete="username">
  <label for="password">密码</label>
  <input id="password" name="password" type="password" autocomplete="current-password">
  <button type="submit">登录</button>
</form>
""", script="/static/app.js")


class Handler(BaseHTTPRequestHandler):
    server_version = "DemoFixture/1.0"

    def log_message(self, format, *args):  # keep test output quiet
        pass

    def _send_file(self, path: Path, content_type: str):
        if not path.exists():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        data = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        query = parse_qs(parts.query)
        if path == "/":
            _html(self, 200, _dashboard())
        elif path == "/dashboard":
            _html(self, 200, _dashboard())
        elif path == "/lazy":
            _html(self, 200, _lazy())
        elif path == "/items":
            _html(self, 200, _items())
        elif path.startswith("/items/"):
            item_id = path.rsplit("/", 1)[-1]
            item = ITEMS.get(item_id)
            if not item:
                _html(self, 404, "<h1>未找到</h1>")
            else:
                _html(self, 200, _item_detail(item))
        elif path == "/about":
            _html(self, 200, _about())
        elif path == "/login":
            _html(self, 200, _login())
        elif path == "/static/app.js":
            self._send_file(STATIC / "app.js", "text/javascript; charset=utf-8")
        elif path == "/static/lazy.js":
            self._send_file(STATIC / "lazy.js", "text/javascript; charset=utf-8")
        elif path == "/static/items.js":
            self._send_file(STATIC / "items.js", "text/javascript; charset=utf-8")
        elif path == "/static/report-chunk.js":
            self._send_file(STATIC / "report-chunk.js", "text/javascript; charset=utf-8")
        elif path == "/api/session/bootstrap":
            _json(self, 200, {
                "user": {"id": "u_1001", "name": "Demo Tester", "role": "tester"},
                "token": "demo-secret-token-123456",
                "features": {"notifications": True, "reports": True},
            })
        elif path == "/api/notifications":
            _json(self, 200, {
                "unread": 2,
                "items": [
                    {"id": "n_1", "title": "欢迎", "read": False},
                    {"id": "n_2", "title": "待处理任务", "read": False},
                ],
            })
        elif path == "/api/dashboard/metrics":
            tab = (query.get("tab") or ["sales"])[0]
            _json(self, 200, {
                "tab": tab,
                "value": {"sales": 1280, "users": 42, "traffic": 9031}.get(tab, 0),
                "series": [1, 2, 3, 4],
                "updated_at": int(time.time()),
            })
        elif path == "/api/lazy/stats":
            _json(self, 200, {"orders": 12, "users": 3, "updated_at": int(time.time())})
        elif path == "/api/reports/summary":
            _json(self, 200, {
                "range": (query.get("range") or ["7d"])[0],
                "total": 99,
                "rows": [{"id": "r_1", "name": "示例报告"}],
            })
        elif path == "/api/reports/detail":
            _json(self, 200, {
                "range": (query.get("range") or ["7d"])[0],
                "total": 120,
                "rows": [{"id": "r_1", "name": "示例报告"}, {"id": "r_2", "name": "周报"}],
            })
        elif path == "/api/items":
            q = (query.get("q") or [""])[0].strip()
            if q and len(q) < 2:
                _json(self, 400, {"error": "query too short"})
                return
            with LOCK:
                rows = [item for item in ITEMS.values() if not q or q.lower() in item["name"].lower()]
            _json(self, 200, {"items": rows, "total": len(rows), "q": q})
        elif path.startswith("/api/items/"):
            remainder = path[len("/api/items/"):]
            item_id = remainder.split("/", 1)[0]
            if remainder.endswith("/history"):
                _json(self, 200, {
                    "items": [
                        {"id": "h_1", "action": "created", "at": "2026-11-11T10:00:00Z"},
                        {"id": "h_2", "action": "viewed", "at": "2026-11-11T10:01:00Z"},
                    ],
                    "item_id": item_id,
                })
                return
            item = ITEMS.get(item_id)
            if not item:
                _json(self, 404, {"error": "not found"})
            else:
                _json(self, 200, item)
        elif path == "/api/health":
            _json(self, 200, {"ok": True, "time": int(time.time())})
        elif path == "/api/error":
            _json(self, 500, {"error": "intentional failure for testing"})
        else:
            self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self):
        parts = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if parts.path == "/login":
            form = parse_qs(raw.decode("utf-8", "replace"))
            if (form.get("username") or [""])[0] == "demo" and (form.get("password") or [""])[0] == "demo":
                self.send_response(303)
                self.send_header("Location", "/dashboard")
                self.send_header("Set-Cookie", "demo_session=secret-cookie-value; Path=/; HttpOnly")
                self.end_headers()
            else:
                _html(self, 401, '<h1>登录失败</h1><a href="/login">返回</a>')
            return
        if parts.path == "/api/items":
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except ValueError:
                payload = {}
            name = str(payload.get("name") or "").strip()
            if not name:
                _json(self, 400, {"error": "name required"})
                return
            with LOCK:
                item_id = f"it_{NEXT_ID[0]:03d}"
                NEXT_ID[0] += 1
                item = {
                    "id": item_id,
                    "name": name,
                    "status": "new",
                    "owner": "u_1001",
                    "created_at": "2026-11-11T10:00:00Z",
                }
                ITEMS[item_id] = item
            _json(self, 201, item)
            return
        if parts.path.startswith("/api/items/") and parts.path.endswith("/update"):
            item_id = parts.path[len("/api/items/"):].split("/", 1)[0]
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except ValueError:
                payload = {}
            item = ITEMS.get(item_id)
            if not item:
                _json(self, 404, {"error": "not found"})
                return
            item["name"] = str(payload.get("name") or item["name"])
            _json(self, 200, item)
            return
        _json(self, 404, {"error": "not found"})

    def do_DELETE(self):
        parts = urlsplit(self.path)
        if parts.path.startswith("/api/items/"):
            item_id = parts.path[len("/api/items/"):]
            with LOCK:
                removed = ITEMS.pop(item_id, None)
            if removed:
                _json(self, 200, {"deleted": item_id})
            else:
                _json(self, 404, {"error": "not found"})
            return
        _json(self, 404, {"error": "not found"})


class FixtureServer:
    def __init__(self, port: int = 0):
        with LOCK:
            ITEMS.clear()
            NEXT_ID[0] = 1
        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.port = self.server.server_address[1]

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc, tb):
        self.stop()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    server = FixtureServer(args.port)
    print(f"fixture listening on {server.base_url}", flush=True)
    try:
        server.server.serve_forever()
    except KeyboardInterrupt:
        pass
