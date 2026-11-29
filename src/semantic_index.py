"""Unified in-memory index over per-asset Babel AST semantic documents.

Provides fast O(1)/O(log N) lookups across functions, calls, assignments,
declarations, returns, early-return guards, UI event handlers, event emits,
computed/boolean predicates, and automatically detected store/field setters.

No product-specific symbol, entity, or route names appear anywhere here.
"""

from __future__ import annotations

import bisect
import re
from collections import defaultdict

CLEAR_VALUES = {"null", "void 0", "undefined", "none", '""', "''"}
HTTP_CALL_NAMES = {
    "fetch", "makeRestApiRequest", "restApiRequest",
    "makeRestApiRequestWithAuthorization", "sendBeacon",
    "get", "post", "put", "patch", "delete", "request", "ajax", "axios",
}
IDENT_RE = re.compile(r"^[A-Za-z_$][\w$]*$")


def norm_expr(value) -> str:
    return " ".join(str(value or "").split())


def clean_param_name(raw: str) -> str:
    text = norm_expr(raw)
    if "=" in text:
        text = text.split("=", 1)[0].strip()
    if ":" in text:
        text = text.split(":", 1)[0].strip()
    if text.startswith("..."):
        text = text[3:].strip()
    return text


def field_leaf(expr: str) -> str:
    """Return the primary field/store property name for a target expression.

    Examples:
      activeExecutionId.value -> activeExecutionId
      state.currentProject    -> currentProject
      workflowsStore.workflow -> workflow
      this.activeJob          -> activeJob
    """
    text = norm_expr(expr).replace("?.", ".")
    parts = [p for p in text.split(".") if p]
    if not parts:
        return ""
    if parts[-1] == "value" and len(parts) >= 2:
        return parts[-2]
    return parts[-1]


def normalize_event_name(event_prop: str) -> str:
    """Normalize Vue/React event handler prop to bare event name.

    Examples:
      onStopExecution -> stopExecution
      onStop          -> stop
      onExecution:stop -> execution:stop
    """
    text = norm_expr(event_prop)
    if text.startswith("on") and len(text) > 2 and text[2].isupper():
        return text[2].lower() + text[3:]
    return text


class SemanticIndex:
    """Generic whole-bundle AST index for static object binding and solving."""

    def __init__(self, docs: list[dict] | None = None):
        self.docs: list[dict] = list(docs or [])
        self.docs_by_asset: dict[str, dict] = {}
        self.functions_by_name: dict[str, list[dict]] = defaultdict(list)
        self.functions_by_asset: dict[str, list[dict]] = defaultdict(list)
        self._func_starts_by_asset: dict[str, list[int]] = {}
        self.calls_by_callee: dict[str, list[dict]] = defaultdict(list)
        self.calls_by_callee_decl: dict[tuple[str, str], list[dict]] = defaultdict(list)
        self.calls_by_function: dict[tuple[str, str], list[dict]] = defaultdict(list)
        self.calls_by_line: dict[tuple[str, int], list[dict]] = defaultdict(list)
        self.assignments_by_function: dict[tuple[str, str], list[dict]] = defaultdict(list)
        self.assignments_by_field: dict[str, list[dict]] = defaultdict(list)
        self.store_assignments_by_field: dict[str, list[dict]] = defaultdict(list)
        self.assignments_by_decl_id: dict[tuple[str, str], list[dict]] = defaultdict(list)
        self.declarations_by_function: dict[tuple[str, str], list[dict]] = defaultdict(list)
        self.declarations_by_name: dict[str, list[dict]] = defaultdict(list)
        self.declarations_by_decl_id: dict[tuple[str, str], dict] = {}
        self.returns_by_function: dict[tuple[str, str], list[dict]] = defaultdict(list)
        self.early_guards_by_function: dict[tuple[str, str], list[dict]] = defaultdict(list)
        self.ui_handlers_by_handler: dict[str, list[dict]] = defaultdict(list)
        self.ui_handlers_by_event: dict[str, list[dict]] = defaultdict(list)
        self.emits_by_function: dict[tuple[str, str], list[dict]] = defaultdict(list)
        self.emits_by_event: dict[str, list[dict]] = defaultdict(list)
        self.predicates_by_name: dict[str, list[dict]] = defaultdict(list)
        self.predicates_by_decl_id: dict[tuple[str, str], dict] = {}
        self.module_imports_by_asset: dict[str, list[dict]] = defaultdict(list)
        self.setters_by_field: dict[str, list[dict]] = defaultdict(list)
        self.wrapper_functions: dict[tuple[str, str], dict] = {}
        self._build()

    def _build(self) -> None:
        for doc in self.docs:
            asset_id = doc.get("asset_id") or ""
            if not asset_id:
                continue
            self.docs_by_asset[asset_id] = doc
            sem = doc.get("semantic") or {}

            for fn in sem.get("functions") or []:
                entry = {
                    **fn,
                    "asset_id": asset_id,
                    "clean_params": [clean_param_name(p) for p in fn.get("params") or []],
                }
                name = entry.get("name")
                if name:
                    self.functions_by_name[name].append(entry)
                self.functions_by_asset[asset_id].append(entry)

            for call in sem.get("calls") or []:
                entry = {**call, "asset_id": asset_id}
                cname = entry.get("callee_name")
                if cname:
                    self.calls_by_callee[cname].append(entry)
                cdecl = entry.get("callee_decl_id")
                if cdecl:
                    self.calls_by_callee_decl[(asset_id, cdecl)].append(entry)
                fname = entry.get("function_name")
                if fname:
                    self.calls_by_function[(asset_id, fname)].append(entry)
                line = entry.get("line")
                if isinstance(line, int):
                    self.calls_by_line[(asset_id, line)].append(entry)

            for assign in sem.get("assignments") or []:
                entry = {**assign, "asset_id": asset_id}
                fname = entry.get("function_name")
                if fname:
                    self.assignments_by_function[(asset_id, fname)].append(entry)
                target_str = norm_expr(entry.get("target") or "")
                leaf = field_leaf(target_str)
                is_bare = entry.get("target_is_bare")
                if is_bare is None:
                    is_bare = bool(IDENT_RE.match(target_str))
                if leaf:
                    self.assignments_by_field[leaf].append(entry)
                    if not is_bare:
                        self.store_assignments_by_field[leaf].append(entry)
                tdecl = entry.get("target_decl_id")
                if tdecl:
                    self.assignments_by_decl_id[(asset_id, tdecl)].append(entry)

            for decl in sem.get("declarations") or []:
                entry = {**decl, "asset_id": asset_id}
                fname = entry.get("function_name")
                if fname:
                    self.declarations_by_function[(asset_id, fname)].append(entry)
                name = entry.get("name")
                if name:
                    self.declarations_by_name[name].append(entry)
                did = entry.get("decl_id")
                if did:
                    self.declarations_by_decl_id[(asset_id, did)] = entry

            for ret in sem.get("returns") or []:
                entry = {**ret, "asset_id": asset_id}
                fname = entry.get("function_name")
                if fname:
                    self.returns_by_function[(asset_id, fname)].append(entry)

            for guard in sem.get("early_guards") or []:
                entry = {**guard, "asset_id": asset_id}
                fname = entry.get("function_name")
                if fname:
                    self.early_guards_by_function[(asset_id, fname)].append(entry)

            for ui in sem.get("ui_handlers") or []:
                entry = {**ui, "asset_id": asset_id}
                handler = entry.get("handler")
                if handler:
                    self.ui_handlers_by_handler[handler].append(entry)
                event_name = normalize_event_name(entry.get("event") or "")
                if event_name:
                    self.ui_handlers_by_event[event_name].append(entry)

            for em in sem.get("emits") or []:
                entry = {**em, "asset_id": asset_id}
                fname = entry.get("function_name")
                if fname:
                    self.emits_by_function[(asset_id, fname)].append(entry)
                ev = entry.get("event_name")
                if ev:
                    self.emits_by_event[ev].append(entry)

            for pred in sem.get("predicates") or []:
                entry = {**pred, "asset_id": asset_id}
                name = entry.get("name")
                if name:
                    self.predicates_by_name[name].append(entry)
                pdid = entry.get("decl_id")
                if pdid:
                    self.predicates_by_decl_id[(asset_id, pdid)] = entry

            for imp in sem.get("module_imports") or []:
                self.module_imports_by_asset[asset_id].append({**imp, "asset_id": asset_id})

        # Sort per-asset functions by start line for fast enclosing lookup.
        for asset_id, funcs in self.functions_by_asset.items():
            funcs.sort(key=lambda item: (item.get("line") or 0, -(item.get("end_line") or item.get("line") or 0)))
            self._func_starts_by_asset[asset_id] = [item.get("line") or 0 for item in funcs]

        # Automatically detect generic setter functions: fn(p_i) { field(.value) = p_i }
        self._index_setters()

    def _index_setters(self) -> None:
        seen: set[tuple[str, str, str, int]] = set()
        for (asset_id, fname), assigns in self.assignments_by_function.items():
            if not fname:
                continue
            candidates = [
                fn for fn in self.functions_by_name.get(fname) or []
                if fn.get("asset_id") == asset_id
            ]
            if not candidates:
                continue
            for fn in candidates:
                params = fn.get("clean_params") or []
                if not params:
                    continue
                fn_start = fn.get("line") or 0
                fn_end = fn.get("end_line") or (fn_start + 500)
                for assign in assigns:
                    if assign.get("operator") != "=":
                        continue
                    aline = assign.get("line") or 0
                    if fn_start and fn_end and not (fn_start <= aline <= fn_end):
                        continue
                    src = norm_expr(assign.get("source") or "")
                    if src not in params:
                        continue
                    param_index = params.index(src)
                    target = norm_expr(assign.get("target") or "")
                    leaf = field_leaf(target)
                    if not leaf or leaf == src:
                        continue
                    # Only index genuine store/ref/state setters (e.g. `foo.value = p`,
                    # `this.foo = p`, `state.foo = p`, `fooStore.bar = p`), NOT arbitrary
                    # local/param object mutations like `props2.name = name2` in `renderSlot`.
                    target_parts = [p for p in target.replace("?.", ".").split(".") if p]
                    is_ref_write = len(target_parts) >= 2 and target_parts[-1] == "value"
                    recv = target_parts[0] if target_parts else ""
                    is_store_write = (
                        len(target_parts) >= 2
                        and (recv in {"this", "state"} or "store" in recv.lower())
                    )
                    if not (is_ref_write or is_store_write):
                        continue
                    key = (asset_id, fname, leaf, param_index)
                    if key in seen:
                        continue
                    seen.add(key)
                    self.setters_by_field[leaf].append({
                        "asset_id": asset_id,
                        "function_name": fname,
                        "param_name": src,
                        "param_index": param_index,
                        "target": target,
                        "field": leaf,
                        "line": aline,
                    })

    # ------------------------------------------------------------------
    # Query helpers
    # ------------------------------------------------------------------
    def enclosing_function(self, asset_id: str, line: int) -> dict | None:
        """Return the innermost named function covering (asset_id, line)."""
        if not asset_id or not isinstance(line, int):
            return None
        funcs = self.functions_by_asset.get(asset_id) or []
        if not funcs:
            return None
        starts = self._func_starts_by_asset.get(asset_id) or []
        idx = bisect.bisect_right(starts, line) - 1
        best = None
        best_span = 10**9
        # Walk backwards within a reasonable window to find the tightest named scope.
        for pos in range(idx, max(-1, idx - 80), -1):
            fn = funcs[pos]
            start = fn.get("line") or 0
            end = fn.get("end_line")
            if end is not None:
                if start <= line <= end and fn.get("name"):
                    span = end - start
                    if span < best_span:
                        best = fn
                        best_span = span
            else:
                # Schema v3 fallback without end_line
                if start <= line and line - start <= 120 and fn.get("name"):
                    if best is None:
                        best = fn
                    break
        return best

    def call_at(self, asset_id: str, line: int, window: int = 3) -> dict | None:
        """Return the AST call expression at or near (asset_id, line)."""
        if not asset_id or not isinstance(line, int):
            return None
        exact = self.calls_by_line.get((asset_id, line)) or []
        if exact:
            # Prefer HTTP-like calls if multiple calls sit on the same line.
            for item in exact:
                if item.get("callee_name") in HTTP_CALL_NAMES:
                    return item
            return exact[0]
        for delta in range(1, window + 1):
            for candidate_line in (line - delta, line + delta):
                hits = self.calls_by_line.get((asset_id, candidate_line)) or []
                if hits:
                    for item in hits:
                        if item.get("callee_name") in HTTP_CALL_NAMES:
                            return item
                    return hits[0]
        return None

    def function_returns_call(self, asset_id: str, function_name: str, call_line: int) -> bool:
        """Return True if ``function_name`` returns the result of the call near ``call_line``."""
        if not asset_id or not function_name:
            return False
        returns = self.returns_by_function.get((asset_id, function_name)) or []
        for ret in returns:
            rline = ret.get("line") or 0
            if abs(rline - call_line) <= 3:
                return True
        # Also check: const res = await httpCall(...); ... return res;
        assigned_vars = set()
        for decl in self.declarations_by_function.get((asset_id, function_name)) or []:
            dline = decl.get("line") or 0
            if abs(dline - call_line) <= 3 and decl.get("name"):
                assigned_vars.add(decl["name"])
        for assign in self.assignments_by_function.get((asset_id, function_name)) or []:
            aline = assign.get("line") or 0
            if abs(aline - call_line) <= 3 and IDENT_RE.match(norm_expr(assign.get("target"))):
                assigned_vars.add(norm_expr(assign["target"]))
        if assigned_vars:
            for ret in returns:
                src = norm_expr(ret.get("source") or "")
                for var in assigned_vars:
                    if src == var or re.search(rf"\b{re.escape(var)}\b", src):
                        return True
        return False

    def early_guards_for(self, asset_id: str, function_name: str, line: int) -> list[dict]:
        """Return early-return/throw guards active strictly AFTER the exiting if-statement.

        For ``if (A) { invoke(); return; } rest();``:
        - ``invoke()`` sits inside ``[line, stmt_end_line]`` -> NOT negated here
          (its positive condition ``A`` comes from ``call['guards']``).
        - ``rest()`` sits in ``(stmt_end_line, block_end_line]`` -> guarded by ``!A``.
        """
        if not asset_id or not function_name or not isinstance(line, int):
            return []
        result = []
        for guard in self.early_guards_by_function.get((asset_id, function_name)) or []:
            stmt_end = guard.get("stmt_end_line")
            if not isinstance(stmt_end, int):
                stmt_end = guard.get("line") or 0
            gend = guard.get("block_end_line") or 10**9
            if stmt_end < line <= gend:
                result.append(guard)
        return result

    def enclosing_guards_for_call(self, asset_id: str, line: int,
                                  callee_name: str | None = None) -> list[dict]:
        """Return direct enclosing if/else/ternary guards recorded on the call at (asset_id, line)."""
        if not asset_id or not isinstance(line, int):
            return []
        for call in self.calls_by_line.get((asset_id, line)) or []:
            if callee_name and call.get("callee_name") != callee_name:
                continue
            if call.get("guards"):
                return list(call["guards"])
        return []

    def find_lex_declaration(self, asset_id: str, decl_id: str | None) -> dict | None:
        if not asset_id or not decl_id:
            return None
        return self.declarations_by_decl_id.get((asset_id, decl_id))

    def find_lex_assignments(self, asset_id: str, decl_id: str | None) -> list[dict]:
        if not asset_id or not decl_id:
            return []
        return list(self.assignments_by_decl_id.get((asset_id, decl_id)) or [])

    def find_variable_init(self, asset_id: str, function_name: str, var_name: str,
                           before_line: int | None = None) -> list[dict]:
        """Find declarations and assignments to ``var_name`` inside ``function_name``."""
        results = []
        for decl in self.declarations_by_function.get((asset_id, function_name)) or []:
            if decl.get("name") == var_name and decl.get("init"):
                if before_line is None or (decl.get("line") or 0) <= before_line:
                    results.append({
                        "kind": "declaration",
                        "asset_id": asset_id,
                        "function_name": function_name,
                        "line": decl.get("line"),
                        "target": var_name,
                        "source": norm_expr(decl.get("init")),
                        "init_call": decl.get("init_call"),
                    })
        for assign in self.assignments_by_function.get((asset_id, function_name)) or []:
            if norm_expr(assign.get("target")) == var_name and assign.get("operator") == "=":
                if before_line is None or (assign.get("line") or 0) <= before_line:
                    src = norm_expr(assign.get("source"))
                    if src.lower() not in CLEAR_VALUES:
                        results.append({
                            "kind": "assignment",
                            "asset_id": asset_id,
                            "function_name": function_name,
                            "line": assign.get("line"),
                            "target": var_name,
                            "source": src,
                            "init_call": None,
                        })
        return results

    def find_property_reads_of(self, asset_id: str, function_name: str, var_name: str,
                               after_line: int | None = None) -> list[dict]:
        """Find property accesses ``var_name.<prop>`` inside ``function_name`` after ``after_line``."""
        pattern = re.compile(rf"\b{re.escape(var_name)}\??\.([A-Za-z_$][\w$]*)")
        seen: set[tuple[str, int | None]] = set()
        props: list[dict] = []

        def scan(text: str, line: int | None, context_kind: str):
            if after_line is not None and isinstance(line, int) and line < after_line:
                return
            for match in pattern.finditer(text or ""):
                prop = match.group(1)
                if prop in {"then", "catch", "finally", "length", "map", "filter", "forEach", "slice"}:
                    continue
                key = (prop, line)
                if key in seen:
                    continue
                seen.add(key)
                props.append({
                    "property": prop,
                    "expr": f"{var_name}.{prop}",
                    "line": line,
                    "asset_id": asset_id,
                    "function_name": function_name,
                    "context": context_kind,
                })

        for call in self.calls_by_function.get((asset_id, function_name)) or []:
            for arg in call.get("args") or []:
                scan(arg, call.get("line"), f"call:{call.get('callee_name')}")
        for assign in self.assignments_by_function.get((asset_id, function_name)) or []:
            scan(assign.get("source") or "", assign.get("line"), "assignment")
        for decl in self.declarations_by_function.get((asset_id, function_name)) or []:
            scan(decl.get("init") or "", decl.get("line"), "declaration")
        for ret in self.returns_by_function.get((asset_id, function_name)) or []:
            scan(ret.get("source") or "", ret.get("line"), "return")
        return props
