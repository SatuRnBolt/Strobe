"""Page state fingerprinting, action enumeration, policy and bounded exploration."""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections import deque
from datetime import date
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .util import (
    canonical_url, now_iso, origin, redact_data, redact_text, safe_segment, sha256_text,
    stable_json, truncate_text,
)

OBSERVE_JS = r"""
() => {
  document.querySelectorAll('[data-demo-ref]').forEach((el) => el.removeAttribute('data-demo-ref'));
  const isVisible = (el) => {
    if (!el || !el.isConnected) return false;
    const style = getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) return false;
    const rect = el.getBoundingClientRect();
    if (rect.width < 2 || rect.height < 2) return false;
    if (rect.bottom < -40 || rect.top > innerHeight + 40) return false;
    return true;
  };
  const normalize = (value, limit = 140) => String(value || '').replace(/\s+/g, ' ').trim().slice(0, limit);
  const labelFor = (el) => {
    if (el.id) {
      const label = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
      if (label) return normalize(label.innerText || label.textContent, 100);
    }
    const wrapping = el.closest('label');
    if (wrapping) return normalize(wrapping.innerText || wrapping.textContent, 100);
    return '';
  };
  const nameOf = (el) => {
    const aria = el.getAttribute('aria-label');
    if (aria) return normalize(aria);
    const labelledBy = el.getAttribute('aria-labelledby');
    if (labelledBy) {
      const text = labelledBy.split(/\s+/).map((id) => document.getElementById(id)?.innerText || '').join(' ');
      if (text.trim()) return normalize(text);
    }
    const tag = el.tagName.toLowerCase();
    if (tag === 'input') {
      const type = (el.getAttribute('type') || 'text').toLowerCase();
      if (['button', 'submit', 'reset'].includes(type)) return normalize(el.value || el.getAttribute('aria-label') || type);
      return normalize(labelFor(el) || el.getAttribute('placeholder') || el.getAttribute('title') || el.getAttribute('name') || type);
    }
    if (tag === 'textarea') return normalize(labelFor(el) || el.getAttribute('placeholder') || el.getAttribute('name') || 'textarea');
    if (tag === 'select') return normalize(labelFor(el) || el.getAttribute('name') || 'select');
    const text = normalize(el.innerText || el.textContent, 140);
    if (text) return text;
    const alt = el.getAttribute('alt') || el.getAttribute('title') || el.getAttribute('value');
    if (alt) return normalize(alt);
    const testid = el.getAttribute('data-testid') || el.getAttribute('data-test-id');
    return testid ? normalize(testid) : '';
  };
  const roleOf = (el) => {
    const explicit = (el.getAttribute('role') || '').trim();
    if (explicit) return explicit;
    const tag = el.tagName.toLowerCase();
    if (tag === 'a') return 'link';
    if (tag === 'button' || tag === 'summary') return 'button';
    if (tag === 'select') return 'combobox';
    if (tag === 'textarea') return 'textbox';
    if (tag === 'input') {
      const type = (el.getAttribute('type') || 'text').toLowerCase();
      if (['submit', 'button', 'reset', 'image'].includes(type)) return 'button';
      if (type === 'checkbox') return 'checkbox';
      if (type === 'radio') return 'radio';
      if (type === 'range') return 'slider';
      return 'textbox';
    }
    return tag;
  };
  const cssPath = (el) => {
    const parts = [];
    let node = el;
    while (node && node.nodeType === 1 && parts.length < 6) {
      let part = node.tagName.toLowerCase();
      if (node.id && node.id.length < 80 && !/\d{4,}/.test(node.id)) {
        part += '#' + CSS.escape(node.id);
        parts.unshift(part);
        break;
      }
      const testid = node.getAttribute('data-testid') || node.getAttribute('data-test-id');
      if (testid) {
        part += `[data-testid="${CSS.escape(testid)}"]`;
        parts.unshift(part);
        break;
      }
      const parent = node.parentElement;
      if (parent) {
        const siblings = [...parent.children].filter((item) => item.tagName === node.tagName);
        if (siblings.length > 1) part += `:nth-of-type(${siblings.indexOf(node) + 1})`;
      }
      parts.unshift(part);
      node = parent;
    }
    return 'css=' + parts.join(' > ');
  };
  const selectorOf = (el) => {
    const testid = el.getAttribute('data-testid') || el.getAttribute('data-test-id');
    if (testid) return `css=[data-testid="${CSS.escape(testid)}"]`;
    if (el.id && el.id.length < 80 && !/^[0-9]/.test(el.id) && !/\d{4,}/.test(el.id)) {
      return 'css=#' + CSS.escape(el.id);
    }
    const nameAttr = el.getAttribute('name');
    if (nameAttr && (el.tagName === 'INPUT' || el.tagName === 'SELECT' || el.tagName === 'TEXTAREA')) {
      return `css=${el.tagName.toLowerCase()}[name="${CSS.escape(nameAttr)}"]`;
    }
    const aria = el.getAttribute('aria-label');
    if (aria) return `css=${el.tagName.toLowerCase()}[aria-label="${CSS.escape(aria)}"]`;
    if (el.tagName === 'A' && el.getAttribute('href')) {
      return `css=a[href="${CSS.escape(el.getAttribute('href'))}"]`;
    }
    return 'css=' + cssPath(el).slice(4);
  };
  const containerOf = (el) => {
    const node = el.closest('nav,[role="tablist"],form,main,header,footer,[role="dialog"],dialog');
    if (!node) return 'other';
    const tag = node.tagName.toLowerCase();
    if (tag === 'nav') return 'nav';
    if (tag === 'form') return 'form';
    if (tag === 'main') return 'main';
    if (tag === 'header') return 'header';
    if (tag === 'footer') return 'footer';
    if (node.getAttribute('role') === 'tablist') return 'tablist';
    if (tag === 'dialog' || node.getAttribute('role') === 'dialog') return 'dialog';
    return 'other';
  };
  const dialogOf = (el) => {
    const node = el.closest('[role="dialog"],dialog[open],[aria-modal="true"]');
    if (!node) return '';
    const heading = node.querySelector('h1,h2,h3,[role="heading"]');
    return normalize(heading?.innerText || node.getAttribute('aria-label') || 'dialog', 80);
  };
  const sectionOf = (el) => {
    const section = el.closest('section,article');
    if (!section) return '';
    const heading = section.querySelector('h1,h2,h3,h4,[role="heading"]');
    return normalize(heading?.innerText || section.getAttribute('aria-label') || '', 80);
  };
  const candidates = new Set();
  const selectors = [
    'a[href]', 'button', 'input:not([type="hidden"])', 'textarea', 'select', 'summary',
    '[role="button"]', '[role="tab"]', '[role="menuitem"]', '[role="option"]',
    '[role="checkbox"]', '[role="radio"]', '[role="switch"]', '[role="link"]',
    '[contenteditable="true"]', '[onclick]'
  ];
  for (const selector of selectors) {
    for (const el of document.querySelectorAll(selector)) candidates.add(el);
  }
  const elements = [];
  let index = 0;
  for (const el of candidates) {
    if (!isVisible(el)) continue;
    const tag = el.tagName.toLowerCase();
    const role = roleOf(el);
    const ref = `d${++index}`;
    el.setAttribute('data-demo-ref', ref);
    const type = (el.getAttribute('type') || '').toLowerCase();
    const options = tag === 'select'
      ? [...el.options].slice(0, 30).map((option) => ({
          value: normalize(option.value, 100), label: normalize(option.textContent, 100),
          disabled: option.disabled, selected: option.selected,
        }))
      : [];
    const form = el.closest('form');
    const rect = el.getBoundingClientRect();
    elements.push({
      ref,
      tag,
      role,
      name: nameOf(el),
      label: labelFor(el),
      href: tag === 'a' && el.href ? el.href : '',
      target: el.getAttribute('target') || '',
      type,
      input_name: el.getAttribute('name') || '',
      placeholder: el.getAttribute('placeholder') || '',
      testid: el.getAttribute('data-testid') || el.getAttribute('data-test-id') || '',
      selector: selectorOf(el),
      disabled: Boolean(el.disabled) || el.getAttribute('aria-disabled') === 'true',
      readonly: Boolean(el.readOnly),
      required: Boolean(el.required) || el.getAttribute('aria-required') === 'true',
      maxlength: el.getAttribute('maxlength') ? Number(el.getAttribute('maxlength')) : null,
      pattern: el.getAttribute('pattern') || '',
      autocomplete: el.getAttribute('autocomplete') || '',
      checked: Boolean(el.checked),
      has_value: Boolean(el.value) && type !== 'password',
      selected_value: tag === 'select' && el.selectedOptions && el.selectedOptions[0]
        ? normalize(el.selectedOptions[0].value, 100) : '',
      options,
      aria_expanded: el.getAttribute('aria-expanded'),
      aria_selected: el.getAttribute('aria-selected'),
      aria_haspopup: el.getAttribute('aria-haspopup'),
      aria_controls: el.getAttribute('aria-controls'),
      in_dialog: dialogOf(el),
      container: containerOf(el),
      section: sectionOf(el),
      form_id: form ? (form.id || form.getAttribute('name') || 'form') : '',
      form_action: form ? (form.getAttribute('action') || '') : '',
      form_method: form ? (form.getAttribute('method') || 'get').toLowerCase() : '',
      form_has_submit: form ? Boolean(form.querySelector('[type="submit"],button:not([type])')) : false,
      x: Math.round(rect.x), y: Math.round(rect.y),
      width: Math.round(rect.width), height: Math.round(rect.height),
    });
  }
  const visibleDialogs = [...document.querySelectorAll('[role="dialog"],dialog[open],[aria-modal="true"]')]
    .filter(isVisible)
    .slice(0, 5)
    .map((dialog) => ({
      name: normalize(dialog.getAttribute('aria-label') || dialog.querySelector('h1,h2,h3,[role="heading"]')?.innerText || '', 80),
      text: normalize(dialog.innerText || dialog.textContent, 240),
    }));
  const headings = [...document.querySelectorAll('h1,h2,h3,[role="heading"]')]
    .filter(isVisible).slice(0, 12)
    .map((heading) => normalize(heading.innerText || heading.textContent, 100))
    .filter(Boolean);
  const statusLabels = [...document.querySelectorAll('[data-status],[data-state],[role="status"],[aria-live],.badge,.status')]
    .filter(isVisible).slice(0, 12)
    .map((node) => normalize(node.innerText || node.textContent, 80))
    .filter(Boolean);
  const forms = [...document.forms].filter(isVisible).slice(0, 6).map((form) => ({
    id: form.id || form.getAttribute('name') || 'form',
    action: form.getAttribute('action') || '',
    method: (form.getAttribute('method') || 'get').toLowerCase(),
    text: normalize(form.innerText, 180),
    fields: [...form.querySelectorAll('input,select,textarea')]
      .filter((field) => field.type !== 'hidden')
      .slice(0, 20)
      .map((field) => ({
        name: field.getAttribute('name') || '',
        type: (field.getAttribute('type') || field.tagName).toLowerCase(),
        required: Boolean(field.required),
        disabled: Boolean(field.disabled),
      })),
  }));
  const scrolling = document.scrollingElement || document.documentElement;
  const main = document.querySelector('main') || document.body;
  return {
    url: location.href,
    title: document.title,
    ready_state: document.readyState,
    viewport: { width: innerWidth, height: innerHeight },
    scroll: {
      y: Math.round(scrolling ? scrolling.scrollTop : 0),
      height: Math.round(scrolling ? scrolling.scrollHeight : 0),
      client_height: Math.round(scrolling ? scrolling.clientHeight : 0),
    },
    elements,
    dialogs: visibleDialogs,
    headings,
    status_labels: statusLabels,
    forms,
    text_excerpt: normalize(main ? main.innerText : '', 600),
    active_dialog: visibleDialogs.length > 0,
  };
}
"""

SEARCH_WORDS = re.compile(r"search|query|keyword|filter|搜索|查询|关键词|筛选|查找", re.I)
WRITE_WORDS = re.compile(
    r"submit|save|create|delete|remove|update|edit|send|publish|start|stop|run|execute|"
    r"approve|reject|share|revoke|reset|enable|disable|logout|login|"
    r"提交|保存|创建|新建|删除|移除|更新|编辑|发送|发布|启动|停止|运行|执行|"
    r"通过|驳回|分享|撤销|重置|启用|禁用|退出|登录", re.I
)
PAGING_WORDS = re.compile(r"next|previous|prev|page|more|下一页|上一页|下页|上页|更多|加载更多", re.I)
CLOSE_WORDS = re.compile(r"close|cancel|dismiss|关闭|取消|知道了|确定", re.I)
DANGEROUS_FIELDS = re.compile(r"password|passwd|otp|code|verif|captcha|token|secret|密码|验证码", re.I)


def normalize_name(value: str) -> str:
    return re.sub(r"\s+", " ", (value or "").strip().lower())[:140]


def href_path(url: str) -> str:
    try:
        parts = urlsplit(url)
        return parts.path or "/"
    except ValueError:
        return url or ""


class Explorer:
    def __init__(self, *, config, storage, network, assets, model_client, run_dir: Path,
                 log, identity: str):
        self.config = config
        self.storage = storage
        self.network = network
        self.assets = assets
        self.model = model_client
        self.run_dir = Path(run_dir)
        self.log = log
        self.identity = identity
        self.states_dir = self.run_dir / "evidence" / "states"
        self.states_dir.mkdir(parents=True, exist_ok=True)
        self.state_paths: dict[str, list[dict]] = {}
        self.frontier: deque[str] = deque()
        self.exhausted: set[str] = set()
        self.attempted: set[tuple[str, str]] = set()
        self.blocked_keys: set[tuple[str, str]] = set()
        self.current_state: dict | None = None
        self.current_page = None
        self.started = time.monotonic()
        self.actions_executed = 0
        self.no_info_steps = 0
        self.new_state_count = 0
        self.observation_count = 0
        self.stop_reason = ""
        self.start_url = config.target.start_url
        self.known_ids: list[str] = []
        self.visited_urls: set[str] = set()
        self.recent_interactions: list[dict] = []
        self.prompt = self._load_prompt()
        self.run_notes: list[str] = []
        self.global_tab_history: set[str] = set()
        self.global_click_history: set[tuple] = set()

    def _load_prompt(self) -> str:
        path = Path(__file__).resolve().parent.parent / "prompts" / "interaction_planner.md"
        try:
            return path.read_text(encoding="utf-8")
        except OSError:
            return "你是页面探索规划器，只输出 JSON。"

    # ---- observation ------------------------------------------------------
    async def observe(self, page, *, parent_state_id: str | None = None,
                      path: list[dict] | None = None, new_state: bool = True) -> dict:
        self.observation_count += 1
        path = path or []
        try:
            raw = await page.evaluate(OBSERVE_JS)
        except Exception as error:
            raw = {"url": page.url, "title": "", "elements": [], "error": str(error)[:300]}
        raw["url"] = page.url
        raw["title"] = raw.get("title") or ""
        safe_page_url = redact_text(page.url, self.network.secrets)
        url_normalized = canonical_url(safe_page_url, drop_volatile=True)
        elements = raw.get("elements") or []
        dialogs = raw.get("dialogs") or []
        headings = raw.get("headings") or []
        status_labels = raw.get("status_labels") or []
        forms = raw.get("forms") or []
        fingerprint_payload = {
            "url": url_normalized,
            "identity": self.identity,
            "dialogs": [d.get("name") for d in dialogs],
            "headings": headings,
            "status_labels": status_labels,
            "elements": [
                [
                    element.get("role"), normalize_name(element.get("name")),
                    element.get("type"), element.get("input_name"),
                    element.get("href") and href_path(element.get("href")),
                    element.get("checked"),
                    element.get("selected_value"),
                    element.get("aria_selected"),
                    element.get("in_dialog"),
                ]
                for element in elements
            ],
        }
        fingerprint = sha256_text(stable_json(fingerprint_payload))[:20]
        self.visited_urls.add(url_normalized)
        summary = {
            "url_normalized": url_normalized,
            "title": raw.get("title"),
            "headings": headings,
            "status_labels": status_labels,
            "dialogs": dialogs,
            "forms": forms,
            "text_excerpt": raw.get("text_excerpt", ""),
            "scroll": raw.get("scroll") or {},
            "viewport": raw.get("viewport") or {},
            "counts": {
                "elements": len(elements),
                "dialogs": len(dialogs),
                "forms": len(forms),
            },
            "identity": self.identity,
        }
        summary = redact_data(summary, self.network.secrets)
        existing = self.storage.find_state_by_fingerprint(fingerprint)
        if existing:
            self.state_paths.setdefault(existing["id"], path)
            if len(path) < len(self.state_paths.get(existing["id"], [])):
                self.state_paths[existing["id"]] = path
            observation_path = self._save_observation(
                fingerprint, raw, duplicate_of=existing["id"],
            )
            self.log(f"state {existing['id']} (duplicate) {safe_page_url}")
            return {
                "state": existing, "observation": raw, "fingerprint": fingerprint,
                "is_new": False, "observation_path": observation_path,
            }
        if not new_state:
            return {
                "state": None, "observation": raw, "fingerprint": fingerprint,
                "is_new": False, "observation_path": None,
            }
        state_id_placeholder = fingerprint
        observation_path = self._save_observation(fingerprint, raw, prefix=state_id_placeholder)
        state_id = self.storage.add_page_state({
            "fingerprint": fingerprint,
            "url": safe_page_url,
            "title": redact_text(raw.get("title") or "", self.network.secrets),
            "identity": self.identity,
            "summary": summary,
            "snapshot_path": observation_path,
            "html_path": None,
            "parent_state_id": parent_state_id,
            "path": redact_data(path, self.network.secrets),
            "dialog_names": [redact_text(d.get("name") or "", self.network.secrets)
                             for d in dialogs if d.get("name")],
            "element_count": len(elements),
            "is_duplicate_of": None,
        })
        # Save the normalized DOM snapshot for manual troubleshooting.
        try:
            html, _ = truncate_text(await page.content(), 2_000_000)
            html_path = self.states_dir / f"{state_id}.html"
            html_path.write_text(redact_text(html, self.network.secrets), encoding="utf-8")
            self.storage.attach_state_html(state_id, str(html_path.relative_to(self.run_dir)))
        except Exception as error:
            self.run_notes.append(f"html snapshot failed for {state_id}: {error}")
        state = self.storage.get_state(state_id)
        self.state_paths[state_id] = path
        self.new_state_count += 1
        self.log(f"state {state_id} new ({len(elements)} elements) {safe_page_url}")
        return {
            "state": state, "observation": raw, "fingerprint": fingerprint,
            "is_new": True, "observation_path": observation_path,
        }

    def _save_observation(self, fingerprint: str, raw: dict, *, duplicate_of: str | None = None,
                          prefix: str | None = None) -> str:
        name = f"{prefix or fingerprint}_{self.observation_count}.json"
        path = self.states_dir / safe_segment(name, 100)
        payload = redact_text(stable_json(raw), self.network.secrets)
        path.write_text(payload, encoding="utf-8")
        return str(path.relative_to(self.run_dir))

    # ---- enumeration ------------------------------------------------------
    def enumerate_actions(self, state: dict, observation: dict) -> list[dict]:
        elements = observation.get("elements") or []
        actions: list[dict] = []
        seen: set[str] = set()
        for element in elements:
            action = self._build_action(state, element)
            if not action:
                continue
            if action["action_key"] in seen:
                continue
            seen.add(action["action_key"])
            actions.append(action)
        scroll = observation.get("scroll") or {}
        viewport = observation.get("viewport") or {}
        scrollable = int(scroll.get("height") or 0) > int(viewport.get("height") or 0) + 80
        scroll_attempts = sum(1 for key, _ in self.attempted if key == state["fingerprint"]
                              and _.startswith("scroll|"))
        if scrollable and scroll_attempts < self.config.exploration.scroll_steps:
            actions.append({
                "action_key": f"scroll|down|{scroll_attempts}",
                "type": "scroll",
                "group": "scroll",
                "role": "scroll",
                "name": f"向下滚动（第 {scroll_attempts + 1} 次）",
                "selector": None,
                "priority": 80,
                "risk": "read",
                "replayable": True,
                "arguments": {"y": 600},
            })
        actions.sort(key=lambda item: (item.get("priority", 99), item.get("name", "")))
        limit = self.config.exploration.max_actions_per_state
        return actions[:limit]

    def _build_action(self, state: dict, element: dict) -> dict | None:
        tag = (element.get("tag") or "").lower()
        role = (element.get("role") or "").lower()
        name = element.get("name") or element.get("label") or element.get("placeholder") or ""
        element_type = (element.get("type") or "").lower()
        href = element.get("href") or ""
        is_field = tag in {"input", "textarea", "select"} or role in {
            "textbox", "combobox", "checkbox", "radio", "switch", "slider",
        }
        is_submit = element_type in {"submit", "image"} or (
            role == "button" and element.get("form_id") and not element_type
            and element.get("form_has_submit")
        )
        if is_submit and not element.get("form_id"):
            is_submit = False
        if tag == "a" and href.startswith("javascript:"):
            return None
        if tag == "a" and not href:
            return None
        if role == "tab" and element.get("aria_selected") == "true":
            return None
        if role == "tab" and normalize_name(name) in self.global_tab_history:
            return None
        if href and href_path(href) == href_path(state.get("url") or ""):
            return None
        if href and canonical_url(href.split("#")[0], True) in self.visited_urls:
            return None
        action_type = "click"
        group = "other"
        priority = 55
        risk = "read"
        value = None
        if href:
            try:
                href_origin = origin(href)
            except ValueError:
                href_origin = None
            if href_origin and href_origin not in self.config.target.allowed_origins:
                group = "navigation"
                priority = 10
                action_type = "navigate"
                risk = "external_navigation"
            else:
                group = "navigation"
                priority = 10 if canonical_url(href.split("#")[0], True) not in self.visited_urls else 85
                action_type = "navigate"
        elif role == "tab":
            group = "tab"
            priority = 20
        elif role in {"menuitem"} or tag == "summary" or element.get("aria_haspopup"):
            group = "menu"
            priority = 24
        elif element.get("in_dialog"):
            group = "dialog"
            priority = 30 if CLOSE_WORDS.search(name) else 44
        elif is_field and tag == "select":
            group = "filter" if not element.get("form_id") else "form"
            priority = 34 if group == "filter" else 50
            action_type = "select"
            value = self._select_value(element)
        elif is_field and role in {"checkbox", "radio", "switch"}:
            group = "filter"
            priority = 34
        elif is_field:
            group = "search" if SEARCH_WORDS.search(
                " ".join([name, element.get("input_name") or "", element.get("placeholder") or ""])
            ) else "form"
            priority = 32 if group == "search" else 50
            action_type = "fill"
            value = self._fill_value(element)
        elif is_submit or WRITE_WORDS.search(name) or role == "button":
            group = "submit" if is_submit else "other"
            priority = 36 if SEARCH_WORDS.search(name) else (70 if is_submit else 45)
            risk = "form_submit" if is_submit else "read"
            if WRITE_WORDS.search(name) and not SEARCH_WORDS.search(name):
                risk = "business_write" if (element.get("form_method") == "post" or is_submit) else "maybe_write"
            if element.get("form_method") == "post" and not is_submit:
                risk = "business_write" if WRITE_WORDS.search(name) else risk
        elif role == "link":
            group = "navigation"
            priority = 60
            action_type = "navigate"
        elif tag in {"input", "textarea", "select"}:
            group = "form"
            priority = 50
        else:
            group = "other"
            priority = 55
        if PAGING_WORDS.search(name):
            group = "paging"
            priority = 40
        if SEARCH_WORDS.search(name) and role in {"button"}:
            group = "search"
            priority = 36
        if action_type == "click" and role in {"checkbox", "radio", "switch"}:
            risk = "read"
        if element.get("disabled"):
            pass
        input_category = "select" if tag == "select" else element_type or role
        key = "|".join([
            action_type, group, role, normalize_name(name), input_category,
            href_path(href) if href else "",
            str(element.get("checked")) if role in {"checkbox", "radio", "switch"} else "",
            element.get("selected_value") or "",
        ])
        descriptor = {
            "type": action_type,
            "selector": element.get("selector"),
            "role": role,
            "name": name,
            "value": value,
            "href": href,
            "form_method": element.get("form_method"),
            "form_id": element.get("form_id"),
            "risk": risk,
        }
        global_key = (action_type, group, normalize_name(name), element.get("selector"))
        if (action_type == "click" and risk == "read" and group in {"menu", "other"}
                and global_key in self.global_click_history):
            return None
        return {
            "action_key": key,
            "type": action_type,
            "group": group,
            "role": role,
            "name": name or "(unnamed)",
            "selector": element.get("selector"),
            "ref": element.get("ref"),
            "href": href,
            "input_type": input_category,
            "options": element.get("options") or [],
            "disabled": bool(element.get("disabled")),
            "required": bool(element.get("required")),
            "maxlength": element.get("maxlength"),
            "form_method": element.get("form_method"),
            "form_id": element.get("form_id"),
            "form_action": element.get("form_action"),
            "in_dialog": element.get("in_dialog"),
            "priority": priority,
            "risk": risk,
            "value": value,
            "replayable": risk in {"read", "external_navigation", "maybe_write"},
            "descriptor": descriptor,
        }

    def _fill_value(self, element: dict) -> str | None:
        label = " ".join([
            element.get("name") or "", element.get("label") or "",
            element.get("input_name") or "", element.get("placeholder") or "",
        ])
        etype = (element.get("type") or "").lower()
        if DANGEROUS_FIELDS.search(label) or etype == "password":
            return None
        if etype == "email":
            value = "demo.tester@example.com"
        elif etype in {"number", "range"}:
            value = "1"
        elif etype == "date":
            value = date.today().isoformat()
        elif etype in {"datetime-local"}:
            value = date.today().isoformat() + "T10:00"
        elif etype == "time":
            value = "10:00"
        elif etype in {"tel", "phone"}:
            value = "13800000000"
        elif etype in {"url"}:
            value = self.start_url
        elif etype in {"color"}:
            value = "#336699"
        elif re.search(r"search|query|keyword|搜索|查询|关键词", label, re.I):
            value = self.config.exploration.search_seed
        elif re.search(r"\b(id|uuid|编号|标识)\b|_id|Id", label):
            value = self._known_id() or "1"
        elif re.search(r"name|title|名称|标题", label, re.I):
            value = "demo-item"
        elif re.search(r"desc|remark|comment|描述|备注|说明", label, re.I):
            value = "demo"
        else:
            value = self.config.exploration.search_seed or "demo"
        maxlength = element.get("maxlength")
        if isinstance(maxlength, int) and maxlength > 0:
            value = value[:maxlength]
        return value

    @staticmethod
    def _select_value(element: dict) -> str | None:
        options = element.get("options") or []
        usable = [option for option in options if not option.get("disabled")]
        for option in usable:
            if option.get("selected"):
                continue
            if option.get("value") not in {None, "", "-1"}:
                return option.get("value")
            if option.get("label") and option.get("label") not in {"请选择", "全部", "Select"}:
                return option.get("label")
        return usable[0].get("value") if usable else None

    def _known_id(self) -> str | None:
        if not self.known_ids:
            self.refresh_known_ids()
        return self.known_ids[0] if self.known_ids else None

    def refresh_known_ids(self) -> None:
        found: list[str] = []
        id_keys = {"id", "uuid", "key", "code", "itemid", "item_id", "objectid", "object_id", "pk"}
        for response in self.storage.list_responses():
            text = response.get("body_text")
            if not text or len(text) > 200_000:
                continue
            try:
                payload = json.loads(text)
            except (TypeError, ValueError):
                continue
            stack = [payload]
            while stack and len(found) < 50:
                value = stack.pop()
                if isinstance(value, dict):
                    for key, item in value.items():
                        if str(key).lower() in id_keys and isinstance(item, (str, int)) and not isinstance(item, bool):
                            text_value = str(item)
                            if 1 <= len(text_value) <= 80 and text_value not in found:
                                found.append(text_value)
                        elif isinstance(item, (dict, list)):
                            stack.append(item)
                elif isinstance(value, list):
                    stack.extend(value[:20])
        self.known_ids = found

    # ---- policy -----------------------------------------------------------
    def filter_actions(self, state: dict, actions: list[dict],
                       observation: dict | None = None) -> tuple[list[dict], list[dict]]:
        allowed, blocked = [], []
        depth = len(self.state_paths.get(state["id"], []))
        dialog_open = bool((observation or {}).get("active_dialog"))
        for action in actions:
            key = (state["fingerprint"], action["action_key"])
            if key in self.attempted:
                continue
            reason = None
            if action.get("disabled"):
                reason = "element is disabled"
            elif dialog_open and not action.get("in_dialog") and action.get("group") != "dialog":
                reason = "another dialog is open; close it before using the page behind it"
            elif action.get("form_action") and str(action["form_action"]).startswith(("http://", "https://")):
                try:
                    form_origin = origin(action["form_action"])
                except ValueError:
                    form_origin = None
                if form_origin and form_origin not in self.config.target.allowed_origins:
                    reason = "form action target is outside allowed origins"
            if reason:
                pass
            elif action.get("risk") == "external_navigation":
                reason = "navigation target is outside allowed origins"
            elif action.get("type") in {"fill", "select"} and not action.get("value"):
                reason = "no safe input value can be derived"
            elif action.get("risk") == "business_write" and not self.config.exploration.allow_business_mutations:
                reason = "business mutation is not authorized in this run"
            elif action.get("risk") == "form_submit" and not self.config.exploration.allow_form_submit:
                reason = "form submission is not authorized in this run"
            elif (action.get("risk") == "form_submit" and action.get("form_method") == "post"
                  and not self.config.exploration.allow_business_mutations):
                reason = "POST form submission requires business mutation authorization"
            elif depth >= self.config.exploration.max_depth and action.get("type") == "navigate":
                reason = "maximum exploration depth reached"
            if reason:
                blocked.append({**action, "blocked_reason": reason})
            else:
                allowed.append(action)
        return allowed, blocked

    def record_blocked(self, state: dict, blocked: list[dict]) -> None:
        for action in blocked:
            key = (state["fingerprint"], action["action_key"])
            if key in self.blocked_keys:
                continue
            self.blocked_keys.add(key)
            self.storage.add_blocked(state["id"], action["action_key"], {
                "type": action.get("type"),
                "group": action.get("group"),
                "name": action.get("name"),
                "selector": action.get("selector"),
                "risk": action.get("risk"),
            }, action.get("blocked_reason") or "blocked")

    # ---- selection --------------------------------------------------------
    async def choose_action(self, state: dict, allowed: list[dict],
                            blocked: list[dict]) -> dict:
        if (self.model and self.model.available() and self.config.model.planning
                and len(allowed) > 1):
            selected = await self._plan_with_model(state, allowed, blocked)
            if selected:
                return selected
        return allowed[0]

    async def _plan_with_model(self, state: dict, allowed: list[dict],
                               blocked: list[dict]) -> dict | None:
        candidates = [{
            "action_id": action["action_key"],
            "type": action["type"],
            "group": action["group"],
            "name": action["name"],
            "risk": action["risk"],
            "href": action.get("href") or None,
            "value": action.get("value"),
            "disabled": action.get("disabled"),
        } for action in allowed[:40]]
        payload = {
            "task": "choose_next_action",
            "state": state.get("summary_json") or state.get("summary") or {},
            "state_id": state["id"],
            "actions": candidates,
            "blocked_actions": [{
                "name": item.get("name"), "group": item.get("group"),
                "risk": item.get("risk"), "reason": item.get("blocked_reason"),
            } for item in blocked[:20]],
            "history": self.recent_interactions[-15:],
            "static_clues": self._static_clues(),
            "scope": {
                "allow_form_submit": self.config.exploration.allow_form_submit,
                "allow_business_mutations": self.config.exploration.allow_business_mutations,
                "allowed_origins": self.config.target.allowed_origins,
            },
            "output_schema": {
                "chosen_action_id": "one action_id from actions",
                "arguments": {"value": "optional fill/select value"},
                "expected_information_gain": "short text",
                "missing_preconditions": ["list"],
                "stop_reason": "optional",
            },
        }
        try:
            result = await self.model.complete_json(
                system=self.prompt, payload=payload, purpose="interaction_planning",
                stage=state["id"],
            )
        except Exception as error:
            self.run_notes.append(f"planner failed at {state['id']}: {error}")
            return None
        if not isinstance(result, dict):
            return None
        chosen = None
        wanted = result.get("chosen_action_id")
        for action in allowed:
            if action["action_key"] == wanted or action.get("ref") == wanted:
                chosen = action
                break
        if not chosen:
            self.run_notes.append(f"planner chose unknown action: {str(wanted)[:80]}")
            return None
        arguments = result.get("arguments") if isinstance(result.get("arguments"), dict) else {}
        value = arguments.get("value")
        if isinstance(value, str) and chosen["type"] in {"fill", "select"}:
            if len(value) <= 300 and "\n" not in value:
                if chosen["type"] == "select":
                    option_values = {str(option.get("value")) for option in chosen.get("options") or []}
                    option_labels = {str(option.get("label")) for option in chosen.get("options") or []}
                    if value not in option_values and value not in option_labels:
                        self.run_notes.append(f"planner select value rejected: {value[:60]}")
                        value = None
                if value:
                    chosen = {**chosen, "value": value}
        return chosen

    def _static_clues(self) -> dict:
        callsites = self.storage.list_callsites()
        unresolved = [c for c in callsites if c.get("unresolved_json")][:6]
        methods = []
        seen = set()
        for call in callsites:
            key = (call.get("method"), call.get("path_template"))
            if key in seen or not key[1]:
                continue
            seen.add(key)
            methods.append({"method": call.get("method"), "path": key[1],
                            "source": call.get("source_url"), "line": call.get("line")})
            if len(methods) >= 10:
                break
        return {
            "known_request_callsites": methods,
            "unresolved_callsites": [{
                "method": c.get("method"), "path": c.get("path_template"),
                "line": c.get("line"), "unresolved": c.get("unresolved_json"),
            } for c in unresolved],
        }

    # ---- execution --------------------------------------------------------
    async def execute(self, page, state: dict, action: dict) -> dict:
        action_id = self.storage.next_id("act")
        interaction_id = self.storage.start_interaction({
            "state_id": state["id"], "action_id": action_id,
            "action_key": action["action_key"],
            "action": redact_data({
                "type": action["type"], "group": action["group"],
                "name": action["name"], "risk": action["risk"],
                "selector": action.get("selector"), "value": action.get("value"),
                "href": action.get("href"),
            }, self.network.secrets),
        })
        self.attempted.add((state["fingerprint"], action["action_key"]))
        assets_before = self.storage.asset_count()
        pages_before = list(page.context.pages)
        started = time.monotonic()
        error = None
        self.network.begin_action(action_id)
        status = "ok"
        try:
            locator = await self._locate(page, action)
            timeout = self.config.exploration.action_timeout_ms
            if action["type"] == "fill":
                await locator.fill(action["value"], timeout=timeout)
            elif action["type"] == "select":
                try:
                    await locator.select_option(value=action["value"], timeout=timeout)
                except Exception:
                    await locator.select_option(label=action["value"], timeout=timeout)
            elif action["type"] == "hover":
                await locator.hover(timeout=timeout)
            elif action["type"] == "scroll":
                await page.evaluate("(y) => window.scrollBy(0, y)", action.get("arguments", {}).get("y", 600))
            elif action["type"] == "back":
                await page.go_back(timeout=timeout)
            elif action["type"] == "wait":
                await asyncio.sleep(0.5)
            else:
                await locator.click(timeout=timeout)
            try:
                await page.wait_for_load_state("domcontentloaded", timeout=timeout)
            except Exception:
                pass
            await self.network.settle(
                self.config.exploration.settle_quiet_ms,
                self.config.exploration.observation_window_ms,
            )
            await asyncio.sleep(0.15)
        except Exception as exc:
            error = str(exc)[:500]
            status = "failed"
        finally:
            self.network.end_action()
        # A click may have opened a tab; keep the newest live page.
        new_pages = [item for item in page.context.pages if item not in pages_before and not item.is_closed()]
        current = new_pages[-1] if new_pages else page
        if current.is_closed():
            live = [item for item in page.context.pages if not item.is_closed()]
            current = live[-1] if live else page
        self.network.register_page(current)
        self.current_page = current
        try:
            observation = await self.observe(
                current, parent_state_id=state["id"],
                path=self.state_paths.get(state["id"], []) + [action.get("descriptor") or {
                    "type": action["type"], "selector": action.get("selector"),
                    "role": action.get("role"), "name": action.get("name"),
                    "value": action.get("value"), "href": action.get("href"),
                }],
            )
        except Exception as exc:
            error = error or f"observe after action failed: {exc}"
            observation = {
                "state": state, "observation": {"elements": [], "dialogs": [], "scroll": {}},
                "is_new": False, "fingerprint": state["fingerprint"],
            }
        requests = self.network.requests_for_action(action_id)
        new_state = observation["state"]
        is_new = bool(observation.get("is_new"))
        assets_after = self.storage.asset_count()
        info_gain = {
            "new_state": is_new,
            "requests": len(requests),
            "api_requests": sum(1 for row in requests if row.get("api_candidate")),
            "new_assets": max(0, assets_after - assets_before),
            "new_state_id": new_state["id"] if new_state else None,
        }
        self.storage.finish_interaction(interaction_id, {
            "status": status if not error else "failed",
            "ended_at": now_iso(),
            "observation_end": now_iso(),
            "error": error,
            "result_state_id": new_state["id"] if new_state else None,
            "new_state": is_new,
            "requests_count": len(requests),
            "info_gain": info_gain,
        })
        self.actions_executed += 1
        if action.get("group") == "tab":
            self.global_tab_history.add(normalize_name(action.get("name") or ""))
        if (action.get("type") == "click" and action.get("risk") == "read"
                and action.get("group") in {"menu", "other"}):
            self.global_click_history.add((
                action.get("type"), action.get("group"),
                normalize_name(action.get("name") or ""), action.get("selector"),
            ))
        interaction = {
            "action_id": action_id,
            "state_id": state["id"],
            "type": action["type"],
            "group": action["group"],
            "name": action["name"],
            "status": status,
            "error": error,
            "requests": len(requests),
            "new_state": is_new,
            "result_state_id": new_state["id"] if new_state else None,
        }
        self.recent_interactions.append(interaction)
        if is_new and new_state and new_state["id"] not in self.frontier:
            self.frontier.append(new_state["id"])
        if action["type"] in {"click", "navigate", "select", "scroll"} and not is_new and not requests:
            self.no_info_steps += 1
        elif is_new or requests:
            self.no_info_steps = 0
        self.log(
            f"action {action_id} {action['type']} {action['name'][:50]!r} -> "
            f"{'new state ' + new_state['id'] if is_new else 'same state'}, {len(requests)} requests"
            + (f", error={error[:100]}" if error else "")
        )
        if self.config.exploration.close_popups:
            for item in page.context.pages:
                if item is not current and not item.is_closed():
                    try:
                        await item.close()
                    except Exception:
                        pass
        self.current_state = new_state
        return {
            "action": action, "interaction_id": interaction_id,
            "state": new_state, "observation": observation,
            "is_new": is_new, "requests": requests, "error": error,
        }

    async def _locate(self, page, action: dict):
        selector = action.get("selector")
        if selector:
            try:
                locator = page.locator(selector).first
                await locator.wait_for(state="attached", timeout=1500)
                return locator
            except Exception:
                pass
        role = action.get("role")
        name = action.get("name")
        if role and name:
            try:
                locator = page.get_by_role(role, name=name, exact=False).first
                await locator.wait_for(state="attached", timeout=1500)
                return locator
            except Exception:
                pass
        if name:
            try:
                locator = page.get_by_text(name, exact=True).first
                await locator.wait_for(state="attached", timeout=1500)
                return locator
            except Exception:
                pass
        raise RuntimeError(f"element not found: {action.get('type')} {name!r} {selector!r}")

    # ---- restoration ------------------------------------------------------
    async def restore_state(self, state: dict) -> bool:
        path = self.state_paths.get(state["id"]) or state.get("path_json") or []
        if any(step.get("risk") in {"business_write", "form_submit"} for step in path):
            self.run_notes.append(f"state {state['id']} not replayable: path contains a write")
            return False
        context = self.current_page.context if self.current_page else None
        if context is None:
            return False
        page = await context.new_page()
        self.network.register_page(page)
        try:
            await page.goto(self.start_url, wait_until="domcontentloaded",
                            timeout=self.config.exploration.action_timeout_ms)
            await asyncio.sleep(0.3)
            for step in path:
                action = {
                    "type": step.get("type") or "click",
                    "selector": step.get("selector"),
                    "role": step.get("role"),
                    "name": step.get("name"),
                    "value": step.get("value"),
                    "arguments": {},
                }
                locator = await self._locate(page, action)
                timeout = self.config.exploration.action_timeout_ms
                if action["type"] == "fill":
                    await locator.fill(action["value"], timeout=timeout)
                elif action["type"] == "select":
                    try:
                        await locator.select_option(value=action["value"], timeout=timeout)
                    except Exception:
                        await locator.select_option(label=action["value"], timeout=timeout)
                elif action["type"] == "hover":
                    await locator.hover(timeout=timeout)
                elif action["type"] == "scroll":
                    await page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
                else:
                    await locator.click(timeout=timeout)
                await asyncio.sleep(0.25)
            result = await self.observe(page, parent_state_id=state.get("parent_state_id"), path=path)
            if result["fingerprint"] != state["fingerprint"]:
                self.run_notes.append(
                    f"restore fingerprint mismatch for {state['id']}: "
                    f"{result['fingerprint']} != {state['fingerprint']}"
                )
                if self.config.exploration.close_popups:
                    await page.close()
                return False
        except Exception as error:
            self.run_notes.append(f"restore failed for {state['id']}: {error}")
            try:
                await page.close()
            except Exception:
                pass
            return False
        old = self.current_page
        self.current_page = page
        self.current_state = result["state"]
        if old and old is not page and not old.is_closed() and self.config.exploration.close_popups:
            try:
                await old.close()
            except Exception:
                pass
        self.log(f"restored {state['id']} via {len(path)} steps")
        return True

    # ---- loop -------------------------------------------------------------
    def budget_state(self) -> dict:
        elapsed = time.monotonic() - self.started
        return {
            "elapsed_seconds": round(elapsed, 1),
            "actions": self.actions_executed,
            "states": self.storage.state_count(),
            "max_duration_seconds": self.config.budget.max_duration_seconds,
            "max_actions": self.config.budget.max_actions,
            "max_states": self.config.budget.max_states,
        }

    def budget_available(self) -> tuple[bool, str]:
        elapsed = time.monotonic() - self.started
        if elapsed >= self.config.budget.max_duration_seconds:
            return False, "duration budget exhausted"
        if self.actions_executed >= self.config.budget.max_actions:
            return False, "action budget exhausted"
        if self.storage.state_count() >= self.config.budget.max_states:
            return False, "state budget exhausted"
        if self.no_info_steps >= self.config.exploration.no_info_stop_steps:
            return False, "no new information for consecutive steps"
        return True, ""

    async def run(self, page, static_analyzer=None) -> dict:
        self.started = time.monotonic()
        self.current_page = page
        self.network.register_page(page)
        initial = await self.observe(page, path=[])
        self.current_state = initial["state"]
        if initial["state"]:
            self.frontier.append(initial["state"]["id"])
        last_asset_count = self.storage.asset_count()
        while True:
            available, reason = self.budget_available()
            if not available:
                self.stop_reason = reason
                break
            if static_analyzer:
                current_assets = self.storage.asset_count()
                if current_assets != last_asset_count:
                    last_asset_count = current_assets
                    await self.assets.download_pending(20)
                    await static_analyzer.analyze_pending(model_review=False)
            state = self.current_state
            if not state:
                self.stop_reason = "no observable page state"
                break
            observation = await self._current_observation(self.current_page)
            if not observation:
                self.stop_reason = "page observation failed"
                break
            actions = self.enumerate_actions(state, observation)
            allowed, blocked = self.filter_actions(state, actions, observation)
            self.record_blocked(state, blocked)
            if not allowed:
                self.exhausted.add(state["id"])
                if not await self._advance_frontier():
                    self.stop_reason = "frontier empty or all remaining paths blocked"
                    break
                continue
            action = await self.choose_action(state, allowed, blocked)
            result = await self.execute(self.current_page, state, action)
            if result.get("error") and result["state"] is None:
                self.no_info_steps += 1
            if result.get("state") is None:
                if not await self._advance_frontier():
                    self.stop_reason = "page lost and no frontier state"
                    break
        await self.network.flush()
        return {
            "stop_reason": self.stop_reason,
            "budget": self.budget_state(),
            "observations": self.observation_count,
            "new_states": self.new_state_count,
            "interactions": self.actions_executed,
            "attempted_actions": len(self.attempted),
            "blocked_actions": len(self.blocked_keys),
            "frontier_remaining": len([s for s in self.frontier if s not in self.exhausted]),
            "frontier_states": [s for s in list(self.frontier)[:20] if s not in self.exhausted],
            "exhausted_states": len(self.exhausted),
            "notes": self.run_notes[-30:],
        }

    async def _current_observation(self, page) -> dict | None:
        if page is None or page.is_closed():
            return None
        try:
            return await page.evaluate(OBSERVE_JS)
        except Exception:
            try:
                await page.wait_for_load_state("domcontentloaded", timeout=3000)
                return await page.evaluate(OBSERVE_JS)
            except Exception:
                return None

    async def _advance_frontier(self) -> bool:
        while self.frontier:
            state_id = self.frontier.popleft()
            if state_id in self.exhausted:
                continue
            if self.current_state and state_id == self.current_state["id"]:
                continue
            state = self.storage.get_state(state_id)
            if not state:
                continue
            if await self.restore_state(state):
                return True
            self.exhausted.add(state_id)
        return False
