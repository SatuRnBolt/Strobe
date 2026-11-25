"""Generic call-path precondition & object-state constraint extraction.

Two layers:
1. ``solve_preconditions(api, callsite, docs)``: single-callsite baseline
   (kept backwards-compatible with existing tests and task queue).
2. ``extract_call_path_preconditions(api, callsites, index)``: full upward
   call-graph traversal that collects:
   - direct callsite branch conditions (with if/else/ternary polarity)
   - early-return / early-throw guards (``if (!x) return;`` -> ``truthy(x)``)
   - UI render visibility & disabled guards (``cond ? <Btn onClick=h>``)
   - event emit -> parent listener hops (``emit("evt")`` -> ``onEvt``)
   - recursive expansion of ``computed`` / boolean helper / status-mapper
     predicates into structured object-state constraints (e.g.
     ``status in ["waiting", "running"]``, ``finished == false``).

Zero product or entity names are hardcoded.
"""

from __future__ import annotations

import re
from collections import deque

from .semantic_index import SemanticIndex, field_leaf, norm_expr, normalize_event_name

INCLUDES_RE = re.compile(
    r"""(?P<neg>!\s*)?\[\s*(?P<vals>(?:['"][^'"]+['"]\s*,?\s*)+)\]\s*\.includes\(\s*(?P<subj>[A-Za-z_$][\w$?.]*)\s*\)"""
)
STRING_LITERAL_RE = re.compile(r"""['"]([^'"]+)['"]""")
EQ_LITERAL_RE = re.compile(
    r"""(?P<lhs>[A-Za-z_$][\w$?.]*)\s*(?P<op>===|==|!==|!=)\s*(?P<rhs>['"][^'"]*['"]|true|false|null|undefined|void\s+0|-?\d+)"""
)
REV_EQ_LITERAL_RE = re.compile(
    r"""(?P<lhs>['"][^'"]*['"]|true|false|null|undefined|void\s+0|-?\d+)\s*(?P<op>===|==|!==|!=)\s*(?P<rhs>[A-Za-z_$][\w$?.]*)"""
)
UNARY_BOOL_RE = re.compile(r"""^(?P<neg>!)?\s*(?P<expr>[A-Za-z_$][\w$?.]+)$""")
IDENT_CHAIN_RE = re.compile(r"[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*")
JS_KEYWORDS = {
    "true", "false", "null", "undefined", "void", "return", "typeof", "new",
    "in", "of", "and", "or", "const", "let", "var", "await", "async",
    "unref", "computed", "ref", "props", "_ctx", "value", "includes",
    "length", "some", "every", "filter", "map", "Object", "Array", "Set",
    "String", "Number", "Boolean",
}
GENERIC_LIFECYCLE_NAMES = {
    "setup", "render", "mounted", "unmounted", "created", "beforeMount",
    "beforeUnmount", "watch", "watchEffect", "computed", "handler",
    "anonymous", "default", "init", "update", "change", "click", "submit",
    "callback", "fn", "onClick", "onSubmit", "onChange", "onConfirm",
    "onCancel", "onClose", "onOpen", "onSave", "handleClick", "handleSubmit",
    "handleChange", "handleClose", "handleConfirm", "handleCancel",
}
GENERIC_PREDICATE_STOPWORDS = {
    "id", "name", "type", "mode", "value", "data", "item", "items",
    "options", "config", "props", "state", "states", "key", "keys",
    "label", "title", "text", "error", "loading", "visible", "disabled",
    "readonly", "active", "selected", "current", "index", "count",
    "size", "width", "height", "style", "class", "slot", "slots",
    "route", "router", "store", "node", "nodes", "parameter", "parameters",
}
AST_NODE_TYPE_NAMES = {
    "LogicalExpression", "BinaryExpression", "UnaryExpression",
    "ConditionalExpression", "MemberExpression", "CallExpression",
    "Identifier", "ObjectExpression", "ArrayExpression",
    "ArrowFunctionExpression", "FunctionExpression", "AssignmentExpression",
    "SequenceExpression", "UpdateExpression", "AwaitExpression",
    "NewExpression", "TemplateLiteral", "OptionalMemberExpression",
    "OptionalCallExpression", "ChainExpression",
}
GENERIC_EVENT_NAMES = {
    "click", "change", "input", "submit", "blur", "focus", "keydown", "keyup",
    "select", "update", "close", "open", "cancel", "confirm", "toggle",
    "error", "load", "scroll", "resize", "mouseenter", "mouseleave",
    "mousedown", "mouseup", "hover", "reset", "clear",
}
FUNC_DEF_RE = re.compile(
    r"^(?:async\s+)?(?:\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>|function\b)"
)


def _is_function_def_expr(expr: str) -> bool:
    return bool(FUNC_DEF_RE.match(_norm(expr)))


def _strip_outer_parens(expr: str) -> str:
    s = _norm(expr)
    while len(s) >= 2 and s[0] == "(" and s[-1] == ")":
        depth = 0
        quote = None
        balanced_full = True
        for i, ch in enumerate(s):
            if quote:
                if ch == quote and (i == 0 or s[i - 1] != "\\"):
                    quote = None
                continue
            if ch in {"'", '"', "`"}:
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(s) - 1:
                    balanced_full = False
                    break
        if balanced_full and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _split_top_level(expr: str, sep: str) -> list[str]:
    """Split ``expr`` on ``sep`` (e.g. ``||`` or ``&&``) only at depth 0 outside strings."""
    parts: list[str] = []
    depth_paren = depth_brack = depth_brace = 0
    quote = None
    start = 0
    i = 0
    n = len(expr)
    slen = len(sep)
    while i < n:
        ch = expr[i]
        if quote:
            if ch == quote and (i == 0 or expr[i - 1] != "\\"):
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
            i += 1
            continue
        if ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
        elif ch == "[":
            depth_brack += 1
        elif ch == "]":
            depth_brack = max(0, depth_brack - 1)
        elif ch == "{":
            depth_brace += 1
        elif ch == "}":
            depth_brace = max(0, depth_brace - 1)
        elif (depth_paren == 0 and depth_brack == 0 and depth_brace == 0
              and expr[i:i + slen] == sep):
            parts.append(expr[start:i].strip())
            i += slen
            start = i
            continue
        i += 1
    parts.append(expr[start:].strip())
    return [p for p in parts if p]


def _split_top_level_ternary(expr: str) -> tuple[str, str, str] | None:
    """Split top-level ``cond ? then_expr : else_expr`` (ignoring ``?.`` and ``??``)."""
    depth_paren = depth_brack = depth_brace = 0
    quote = None
    q_idx = -1
    nested_q = 0
    n = len(expr)
    i = 0
    while i < n:
        ch = expr[i]
        if quote:
            if ch == quote and (i == 0 or expr[i - 1] != "\\"):
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
            i += 1
            continue
        if ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
        elif ch == "[":
            depth_brack += 1
        elif ch == "]":
            depth_brack = max(0, depth_brack - 1)
        elif ch == "{":
            depth_brace += 1
        elif ch == "}":
            depth_brace = max(0, depth_brace - 1)
        elif depth_paren == 0 and depth_brack == 0 and depth_brace == 0:
            if ch == "?":
                nxt = expr[i + 1] if i + 1 < n else ""
                prv = expr[i - 1] if i > 0 else ""
                if nxt not in {".", "?"} and prv != "?":
                    if q_idx == -1:
                        q_idx = i
                    else:
                        nested_q += 1
            elif ch == ":" and q_idx != -1:
                if nested_q == 0:
                    cond = expr[:q_idx].strip()
                    then_e = expr[q_idx + 1:i].strip()
                    else_e = expr[i + 1:].strip()
                    if cond and then_e and else_e:
                        return cond, then_e, else_e
                    return None
                nested_q -= 1
        i += 1
    return None


def _parse_bool_formula(expr: str) -> dict:
    """Parse a JS boolean expression into a structured formula AST."""
    s = _strip_outer_parens(expr)
    if not s:
        return {"op": "ATOM", "expr": ""}

    # 1. Ternary at top level
    tern = _split_top_level_ternary(s)
    if tern:
        cond, then_e, else_e = tern
        return {
            "op": "TERNARY",
            "cond": _parse_bool_formula(cond),
            "then": _parse_bool_formula(then_e),
            "else": _parse_bool_formula(else_e),
        }

    # 2. OR at top level
    or_parts = _split_top_level(s, "||")
    if len(or_parts) > 1:
        return {"op": "OR", "args": [_parse_bool_formula(p) for p in or_parts]}

    # 3. AND at top level
    and_parts = _split_top_level(s, "&&")
    if len(and_parts) > 1:
        return {"op": "AND", "args": [_parse_bool_formula(p) for p in and_parts]}

    # 4. Leading unary NOT
    if s.startswith("!") and not s.startswith("!="):
        inner = s[1:].strip()
        if inner:
            return {"op": "NOT", "arg": _parse_bool_formula(inner)}

    # 5. Leaf classification
    if any(op in s for op in ("===", "!==", "==", "!=", ".includes(", ">=", "<=", ">", "<")):
        return {"op": "COMPARE", "expr": s}
    if "(" in s and s.endswith(")"):
        return {"op": "CALL", "expr": s}
    return {"op": "ATOM", "expr": s}


def _simplify_formula(node: dict) -> dict:
    """Apply sound Boolean equivalences (double-negation & De Morgan's laws)."""
    op = node.get("op")
    if op == "NOT":
        inner = _simplify_formula(node["arg"])
        iop = inner.get("op")
        if iop == "NOT":
            return inner["arg"]
        if iop == "OR":
            return _simplify_formula({
                "op": "AND",
                "args": [{"op": "NOT", "arg": a} for a in inner["args"]],
            })
        if iop == "AND":
            return _simplify_formula({
                "op": "OR",
                "args": [{"op": "NOT", "arg": a} for a in inner["args"]],
            })
        if iop == "COMPARE":
            # Flip simple === / !== when negated directly
            ce = inner.get("expr") or ""
            m = EQ_LITERAL_RE.match(ce)
            if m and m.end() == len(ce):
                flip = {"===": "!==", "!==": "===", "==": "!=", "!=": "=="}.get(m.group("op"))
                if flip:
                    return {"op": "COMPARE", "expr": f"{m.group('lhs')} {flip} {m.group('rhs')}"}
        return {"op": "NOT", "arg": inner}

    if op in {"AND", "OR"}:
        flat: list[dict] = []
        for a in node.get("args") or []:
            sa = _simplify_formula(a)
            if sa.get("op") == op:
                flat.extend(sa.get("args") or [])
            else:
                flat.append(sa)
        if len(flat) == 1:
            return flat[0]
        return {"op": op, "args": flat}

    if op == "TERNARY":
        return {
            "op": "TERNARY",
            "cond": _simplify_formula(node["cond"]),
            "then": _simplify_formula(node["then"]),
            "else": _simplify_formula(node["else"]),
        }

    return node


def _formula_to_expr(node: dict) -> str:
    """Render a structured formula AST back into a readable JS boolean expression."""
    op = node.get("op")
    if op in {"ATOM", "COMPARE", "CALL"}:
        return node.get("expr") or ""
    if op == "NOT":
        arg = node["arg"]
        s = _formula_to_expr(arg)
        if arg.get("op") in {"AND", "OR", "TERNARY", "COMPARE"}:
            return f"!({s})"
        return f"!{s}"
    if op == "AND":
        parts = []
        for a in node.get("args") or []:
            s = _formula_to_expr(a)
            parts.append(f"({s})" if a.get("op") in {"OR", "TERNARY"} else s)
        return " && ".join(parts)
    if op == "OR":
        parts = []
        for a in node.get("args") or []:
            s = _formula_to_expr(a)
            parts.append(f"({s})" if a.get("op") == "TERNARY" else s)
        return " || ".join(parts)
    if op == "TERNARY":
        return f"({_formula_to_expr(node['cond'])} ? {_formula_to_expr(node['then'])} : {_formula_to_expr(node['else'])})"
    return ""


def _top_level_conjuncts(formula: dict) -> list[dict]:
    """Return top-level AND conjunct nodes without splitting OR or TERNARY."""
    if formula.get("op") == "AND":
        out: list[dict] = []
        for a in formula.get("args") or []:
            out.extend(_top_level_conjuncts(a))
        return out
    return [formula]


def _detect_branch_contradictions(conditions: list[dict]) -> list[dict]:
    """Detect direct contradictions (A AND NOT(A), x === null AND x !== null) within one AND branch."""
    pos_atoms: dict[str, str] = {}
    neg_atoms: dict[str, str] = {}
    eq_vals: dict[tuple[str, str], tuple[object, str]] = {}
    contradictions: list[dict] = []

    for cond in conditions:
        formula = cond.get("formula")
        if not isinstance(formula, dict):
            continue
        for conj in _top_level_conjuncts(formula):
            op = conj.get("op")
            if op == "ATOM":
                sym = _norm(conj.get("expr") or "")
                if sym:
                    pos_atoms[sym] = sym
                    if sym in neg_atoms:
                        contradictions.append({
                            "kind": "boolean_contradiction",
                            "symbol": sym,
                            "detail": f"同一 AND 分支同时要求 {sym} 与 !{sym}",
                        })
            elif op == "NOT" and conj.get("arg", {}).get("op") == "ATOM":
                sym = _norm(conj["arg"].get("expr") or "")
                if sym:
                    neg_atoms[sym] = f"!{sym}"
                    if sym in pos_atoms:
                        contradictions.append({
                            "kind": "boolean_contradiction",
                            "symbol": sym,
                            "detail": f"同一 AND 分支同时要求 {sym} 与 !{sym}",
                        })
            elif op == "COMPARE":
                ce = _norm(conj.get("expr") or "")
                m = EQ_LITERAL_RE.match(ce)
                if m and m.end() == len(ce):
                    lhs = _norm(m.group("lhs"))
                    rhs = _parse_literal(m.group("rhs"))
                    cop = m.group("op")
                    if cop in {"===", "=="}:
                        prev = eq_vals.get((lhs, "eq"))
                        if prev and prev[0] != rhs:
                            contradictions.append({
                                "kind": "equality_contradiction",
                                "symbol": lhs,
                                "detail": f"同一 AND 分支要求 {lhs} 同时等于 {prev[0]!r} 和 {rhs!r}",
                            })
                        eq_vals[(lhs, "eq")] = (rhs, ce)
                        if rhs is None and lhs in pos_atoms:
                            contradictions.append({
                                "kind": "null_contradiction",
                                "symbol": lhs,
                                "detail": f"同一 AND 分支同时要求 {lhs} 为 null 且为真",
                            })
                    elif cop in {"!==", "!="} and rhs is None:
                        prev_eq = eq_vals.get((lhs, "eq"))
                        if prev_eq and prev_eq[0] is None:
                            contradictions.append({
                                "kind": "null_contradiction",
                                "symbol": lhs,
                                "detail": f"同一 AND 分支同时要求 {lhs} === null 与 {lhs} !== null",
                            })
    return contradictions


def _norm(value) -> str:
    return " ".join(str(value or "").split())


def _strip_string_literals(expr: str) -> str:
    """Replace quoted string literals with spaces so identifier scanning never matches inside strings."""
    out: list[str] = []
    quote = None
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if quote:
            out.append(" ")
            if ch == quote and (i == 0 or expr[i - 1] != "\\"):
                quote = None
        elif ch in {"'", '"', "`"}:
            quote = ch
            out.append(" ")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _identifiers(expr: str) -> list[str]:
    cleaned = _strip_string_literals(expr or "")
    values = IDENT_CHAIN_RE.findall(cleaned)
    return [value for value in values if value not in {"true", "false", "null", "undefined"}]


def _split_subject_field(expr: str) -> tuple[str, str]:
    """Split ``workflowExecutionData.value.status`` into ``(workflowExecutionData, status)``."""
    clean = _norm(expr).replace("?.", ".").replace(".value.", ".")
    if clean.endswith(".value"):
        clean = clean[:-6]
    clean = re.sub(r"^(?:_ctx|props|__props|this)\.", "", clean)
    parts = [p for p in clean.split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[:-1]), parts[-1]
    if len(parts) == 1:
        return parts[0], parts[0]
    return "", ""


def _parse_literal(raw: str):
    text = _norm(raw)
    if len(text) >= 2 and text[0] in {"'", '"'} and text[-1] == text[0]:
        return text[1:-1]
    if text == "true":
        return True
    if text == "false":
        return False
    if text in {"null", "undefined", "void 0"}:
        return None
    try:
        return int(text)
    except ValueError:
        return text


def parse_structured_constraints(expr: str, *, origin: str, call_path: str,
                                 evidence_refs: list[str],
                                 negated_outer: bool = False) -> list[dict]:
    """Parse a JS boolean guard expression into structured predicate constraints."""
    text = _norm(expr)
    if not text:
        return []
    results: list[dict] = []

    # 1. ["waiting", "running"].includes(obj.status)
    for match in INCLUDES_RE.finditer(text):
        vals = STRING_LITERAL_RE.findall(match.group("vals"))
        subj_expr = match.group("subj")
        neg = bool(match.group("neg")) ^ bool(negated_outer)
        subj, field = _split_subject_field(subj_expr)
        if vals and field:
            results.append({
                "kind": "state",
                "subject_expr": subj,
                "field": field,
                "operator": "not_in" if neg else "in",
                "values": list(dict.fromkeys(vals)),
                "raw_expression": match.group(0),
                "origin": origin,
                "call_path": call_path,
                "evidence_refs": list(evidence_refs),
            })

    # 2. obj.status === "running" || obj.status === "waiting" (group OR equalities on same subject.field)
    eq_by_field: dict[tuple[str, str, str], list] = {}
    eq_matches = []
    for match in EQ_LITERAL_RE.finditer(text):
        eq_matches.append((match.group("lhs"), match.group("op"), match.group("rhs"), match.group(0)))
    for match in REV_EQ_LITERAL_RE.finditer(text):
        eq_matches.append((match.group("rhs"), match.group("op"), match.group("lhs"), match.group(0)))

    for lhs, op, rhs, raw in eq_matches:
        val = _parse_literal(rhs)
        subj, field = _split_subject_field(lhs)
        if not field:
            continue
        is_eq = op in {"===", "=="}
        if negated_outer:
            is_eq = not is_eq
        if val is None:
            results.append({
                "kind": "non_null" if not is_eq else "is_null",
                "subject_expr": subj,
                "field": field,
                "operator": "ne" if not is_eq else "eq",
                "value": None,
                "raw_expression": raw,
                "origin": origin,
                "call_path": call_path,
                "evidence_refs": list(evidence_refs),
            })
        elif isinstance(val, bool):
            results.append({
                "kind": "boolean",
                "subject_expr": subj,
                "field": field,
                "operator": "eq",
                "value": val if is_eq else (not val),
                "raw_expression": raw,
                "origin": origin,
                "call_path": call_path,
                "evidence_refs": list(evidence_refs),
            })
        elif isinstance(val, str):
            op_key = "in" if is_eq else "not_in"
            eq_by_field.setdefault((subj, field, op_key), []).append((val, raw))

    for (subj, field, op_key), items in eq_by_field.items():
        vals = list(dict.fromkeys(v for v, _ in items))
        results.append({
            "kind": "state",
            "subject_expr": subj,
            "field": field,
            "operator": op_key if len(vals) > 1 else ("eq" if op_key == "in" else "ne"),
            "values": vals,
            "raw_expression": " || ".join(r for _, r in items),
            "origin": origin,
            "call_path": call_path,
            "evidence_refs": list(evidence_refs),
        })

    # 3. Conjunction atoms: split on && (at top level) for simple !x.finished or x.execute checks
    top_conjuncts = [part.strip() for part in re.split(r"\s*&&\s*", text) if part.strip()]
    for atom in top_conjuncts:
        if "||" in atom or "includes(" in atom or "===" in atom or "!==" in atom or "==" in atom or "!=" in atom:
            continue
        cleaned = atom.strip("()")
        m = UNARY_BOOL_RE.match(cleaned)
        if not m:
            continue
        neg = bool(m.group("neg")) ^ bool(negated_outer)
        expr_body = m.group("expr")
        subj, field = _split_subject_field(expr_body)
        if not field or field in JS_KEYWORDS:
            continue
        if subj == field:
            # Bare identifier guard (e.g. early return if (!executionId) return -> truthy(executionId))
            results.append({
                "kind": "non_null" if not neg else "falsy",
                "subject_expr": subj,
                "field": field,
                "operator": "truthy" if not neg else "falsy",
                "value": not neg,
                "raw_expression": atom,
                "origin": origin,
                "call_path": call_path,
                "evidence_refs": list(evidence_refs),
            })
        else:
            results.append({
                "kind": "boolean",
                "subject_expr": subj,
                "field": field,
                "operator": "eq",
                "value": not neg,
                "raw_expression": atom,
                "origin": origin,
                "call_path": call_path,
                "evidence_refs": list(evidence_refs),
            })

    # 4. Disjunction of property checks like !_ctx.execution.stoppedAt || _ctx.execution.waitTill
    if "||" in text and not results:
        idents = [i for i in _identifiers(text) if "." in i]
        if idents:
            subj, _ = _split_subject_field(idents[0])
            results.append({
                "kind": "state_expr",
                "subject_expr": subj,
                "field": None,
                "operator": "expr",
                "expr": text,
                "raw_expression": text,
                "origin": origin,
                "call_path": call_path,
                "evidence_refs": list(evidence_refs),
            })

    return results


def classify_condition_category(expr: str, constraint: dict | None = None,
                                origin: str = "") -> str:
    """Classify a precondition into one of 4 explicit categories:
    - ``permission``
    - ``object_state``
    - ``parameter_constructibility``
    - ``ui_reachability``
    """
    low = _norm(expr).lower()
    field = ((constraint or {}).get("field") or "").lower()
    kind = (constraint or {}).get("kind") or ""
    if any(k in low for k in ("permission", "cancreate", "canedit", "candelete", "canexecute", "readonly", "role", "rbac", "scope")) or field in {"execute", "update", "create", "delete"}:
        return "permission"
    if kind in {"state", "state_expr"} or field in {"status", "state", "finished", "done", "stoppedat", "waittill", "phase", "active"}:
        return "object_state"
    if origin == "frontend_early_guard" or kind == "non_null" or field.endswith("id"):
        return "parameter_constructibility"
    return "ui_reachability"


def _replace_token_in_place(expr: str, token: str, replacement: str) -> str:
    """Replace exact occurrences of ``token`` outside string literals with ``(replacement)``."""
    escaped = re.escape(token)
    pattern = re.compile(rf"(?<![A-Za-z0-9_$.]){escaped}(?![A-Za-z0-9_$])")
    wrapped = f"({replacement})"
    # Split expression into code segments and quoted string segments so string literals
    # like `"running"` in `["waiting", "running"].includes(...)` are NEVER modified!
    segments: list[tuple[bool, str]] = []
    quote = None
    start = 0
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if quote:
            if ch == quote and (i == 0 or expr[i - 1] != "\\"):
                segments.append((True, expr[start:i + 1]))
                start = i + 1
                quote = None
        elif ch in {"'", '"', "`"}:
            if i > start:
                segments.append((False, expr[start:i]))
            start = i
            quote = ch
        i += 1
    if start < n:
        segments.append((bool(quote), expr[start:]))
    return "".join(
        seg if is_str else pattern.sub(lambda _m: wrapped, seg)
        for is_str, seg in segments
    )


def _expand_expr_in_place(
    expr: str,
    index: SemanticIndex,
    *,
    asset_id: str | None = None,
    function_name: str | None = None,
    line: int | None = None,
    negated_outer: bool = False,
    max_depth: int = 4,
) -> dict:
    """Scope-safe in-place expansion of local vars, computed getters & status mappers.

    Unlike naive definition appending, this substitutes each referenced symbol IN PLACE
    so outer negation (``!unavailable.value``), conjunction (``&&``), disjunction (``||``),
    and ternary branches remain semantically intact. Expansion steps are stored separately
    in ``expansion_evidence`` and never appended as independent AND constraints.
    """
    current = _norm(expr)
    if negated_outer and current:
        current = f"!({current})"

    expansion_evidence: list[dict] = []
    expansion_gaps: list[dict] = []
    seen_tokens: set[tuple[str, str | None]] = set()
    cur_asset = asset_id
    cur_fn = function_name
    cur_line = line

    def pick_preds(sym: str, c_asset: str | None, *, is_member: bool) -> list[dict]:
        all_defs = index.predicates_by_name.get(sym) or []
        if not all_defs:
            return []
        if c_asset:
            same = [p for p in all_defs if p.get("asset_id") == c_asset]
            if same:
                return same[:2]
        if not is_member:
            return []
        if len(all_defs) > 4:
            return []
        return all_defs[:2]

    for _round in range(max_depth):
        changed = False

        # 1. Status-mapper comparison pattern: `foo.value?.prop === "val"` -> replace comparison in place
        for match in list(EQ_LITERAL_RE.finditer(current)):
            full_cmp = match.group(0)
            lhs = match.group("lhs")
            rhs_val = _parse_literal(match.group("rhs"))
            op = match.group("op")
            if op not in {"===", "=="} or not isinstance(rhs_val, str):
                continue
            parts = [p for p in lhs.replace("?.", ".").replace(".value.", ".").split(".") if p and p != "value"]
            if len(parts) < 2:
                continue
            base_sym, target_prop = parts[0], parts[-1]
            if base_sym.lower() in GENERIC_PREDICATE_STOPWORDS:
                continue
            mkey = (f"map:{full_cmp}", cur_asset)
            if mkey in seen_tokens:
                continue
            for pred in pick_preds(base_sym, cur_asset, is_member=False):
                pexpr = pred.get("expr") or ""
                for callee_match in re.finditer(r"([A-Za-z_$][\w$]*)\s*\(", pexpr):
                    mapper_name = callee_match.group(1)
                    for mpred in pick_preds(mapper_name, pred.get("asset_id"), is_member=True):
                        for vm in mpred.get("value_mappings") or []:
                            if vm.get("target_prop") == target_prop and vm.get("mapped_value") == rhs_val:
                                pos = [c["expr"] for c in vm.get("conditions") or [] if not c.get("negated")]
                                if pos:
                                    repl = " && ".join(pos)
                                    seen_tokens.add(mkey)
                                    current = current.replace(full_cmp, f"({repl})", 1)
                                    expansion_evidence.append({
                                        "symbol": full_cmp,
                                        "replaced_with": repl,
                                        "kind": "status_mapper",
                                        "evidence_refs": [
                                            f"{pred['asset_id']}:{pred.get('line')}",
                                            f"{mpred['asset_id']}:{vm.get('line')}",
                                        ],
                                    })
                                    changed = True
                                    break
                        if changed:
                            break
                    if changed:
                        break
                if changed:
                    break

        # 2. Identifiers / member chains -> in-place substitution
        # Sort longest tokens first so `foo.value` is replaced before bare `foo`
        tokens = sorted(set(_identifiers(current)), key=len, reverse=True)
        for token in tokens:
            is_bare = "." not in token
            sym = field_leaf(token)
            if not sym or sym in JS_KEYWORDS or sym.lower() in GENERIC_PREDICATE_STOPWORDS:
                continue
            skey = (token, cur_asset)
            if skey in seen_tokens:
                continue

            # Rule 1: Local variable in current function takes absolute precedence
            if is_bare and cur_asset and cur_fn:
                local_inits = index.find_variable_init(cur_asset, cur_fn, sym, before_line=cur_line)
                if local_inits:
                    init = local_inits[-1]
                    src = _norm(init.get("source") or "")
                    if src and src != sym and len(src) <= 220:
                        seen_tokens.add(skey)
                        if _is_function_def_expr(src):
                            expansion_gaps.append({
                                "symbol": token,
                                "reason": "function_definition_requires_call_binding",
                                "evidence_ref": f"{cur_asset}:{init.get('line')}",
                            })
                            continue
                        new_expr = _replace_token_in_place(current, token, src)
                        if new_expr != current:
                            current = new_expr
                            expansion_evidence.append({
                                "symbol": token,
                                "replaced_with": src,
                                "kind": "local_init",
                                "evidence_refs": [f"{cur_asset}:{init.get('line')}"],
                            })
                            changed = True
                    continue

            # Rule 2 & 3: Computed / predicate definition
            is_store_member = ("." in token) and not token.endswith(".value")
            preds = pick_preds(sym, cur_asset, is_member=is_store_member)
            if not preds:
                continue
            if len(preds) > 1:
                # Multiple candidate definitions for the same symbol -> record gap, don't silently pick one
                seen_tokens.add(skey)
                expansion_gaps.append({
                    "symbol": token,
                    "reason": "ambiguous_predicate_definitions",
                    "candidates": [f"{p.get('asset_id')}:{p.get('line')}" for p in preds[:4]],
                })
                continue

            pred = preds[0]
            ref = f"{pred['asset_id']}:{pred.get('line')}"
            repl = None
            if pred.get("true_paths"):
                path_strs = []
                for path in pred["true_paths"]:
                    pos_exprs = [c["expr"] for c in path if c.get("expr")]
                    if pos_exprs:
                        path_strs.append(" && ".join(pos_exprs))
                if path_strs:
                    repl = " || ".join(f"({p})" if len(path_strs) > 1 else p for p in path_strs)
            elif pred.get("expr"):
                repl = _norm(pred["expr"])

            if not repl or repl == token or len(repl) > 300:
                continue
            seen_tokens.add(skey)
            if _is_function_def_expr(repl):
                expansion_gaps.append({
                    "symbol": token,
                    "reason": "function_definition_requires_call_binding",
                    "evidence_ref": ref,
                })
                continue

            new_expr = _replace_token_in_place(current, token, repl)
            if new_expr != current:
                current = new_expr
                expansion_evidence.append({
                    "symbol": token,
                    "replaced_with": repl,
                    "kind": "computed_predicate",
                    "evidence_refs": [ref],
                })
                # Shift asset context if we crossed into a store file
                if pred.get("asset_id"):
                    cur_asset = pred["asset_id"]
                    cur_fn = pred.get("function_name")
                    cur_line = pred.get("line")
                changed = True

        if not changed:
            break

    formula = _simplify_formula(_parse_bool_formula(current))
    rendered = _formula_to_expr(formula) or current

    # Detect unresolved function calls inside the final formula
    def _collect_call_gaps(node: dict):
        op = node.get("op")
        if op == "CALL":
            ce = node.get("expr") or ""
            if ce and not ce.startswith("hasPermission"):
                expansion_gaps.append({
                    "symbol": ce[:120],
                    "reason": "unresolved_function_call",
                })
        elif op == "NOT":
            _collect_call_gaps(node["arg"])
        elif op in {"AND", "OR"}:
            for a in node.get("args") or []:
                _collect_call_gaps(a)
        elif op == "TERNARY":
            _collect_call_gaps(node["cond"])

    _collect_call_gaps(formula)

    return {
        "raw_expr": _norm(expr),
        "expanded_expr": rendered,
        "formula": formula,
        "expansion_evidence": expansion_evidence,
        "expansion_gaps": expansion_gaps,
    }


def _try_extract_same_field_or_set(
    or_node: dict,
    *,
    origin: str,
    call_path: str,
    evidence_refs: list[str],
    source_formula: str,
) -> dict | None:
    """Only simplify an OR node into a set constraint when EVERY disjunct is a
    positive equality comparison on the EXACT SAME ``(subject_expr, field)`` with string literals.
    """
    args = or_node.get("args") or []
    if len(args) < 2:
        return None
    target_key: tuple[str, str] | None = None
    values: list[str] = []
    for arg in args:
        if arg.get("op") != "COMPARE":
            return None
        ce = _norm(arg.get("expr") or "")
        m = EQ_LITERAL_RE.match(ce)
        lhs = op = rhs = None
        if m and m.end() == len(ce):
            lhs, op, rhs = m.group("lhs"), m.group("op"), m.group("rhs")
        else:
            rm = REV_EQ_LITERAL_RE.match(ce)
            if rm and rm.end() == len(ce):
                rhs, op, lhs = rm.group("lhs"), rm.group("op"), rm.group("rhs")
        if not lhs or op not in {"===", "=="}:
            return None
        val = _parse_literal(rhs)
        if not isinstance(val, str):
            return None
        subj, field = _split_subject_field(lhs)
        if not field:
            return None
        if target_key is None:
            target_key = (subj, field)
        elif target_key != (subj, field):
            return None
        if val not in values:
            values.append(val)
    if not target_key or not values:
        return None
    return {
        "kind": "state",
        "subject_expr": target_key[0],
        "field": target_key[1],
        "operator": "in",
        "values": values,
        "raw_expression": _formula_to_expr(or_node),
        "source_formula": source_formula,
        "branch_context": "top_level_in_entry_path",
        "is_mandatory_atom": True,
        "origin": origin,
        "call_path": call_path,
        "evidence_refs": list(evidence_refs),
    }


def _constraints_from_formula(
    formula: dict,
    *,
    origin: str,
    call_path: str,
    evidence_refs: list[str],
    _inside_branch: bool = False,
    _root_formula_str: str | None = None,
) -> list[dict]:
    """Extract structured constraints while strictly preserving branch structure.

    Rules:
    - Top-level AND conjuncts produce mandatory atoms for THIS entry path
      (marked ``is_mandatory_atom=True``, carrying ``call_path`` & ``source_formula``).
    - An OR node is simplified to ``field in [...]`` ONLY when EVERY disjunct is a
      positive string equality on the EXACT SAME ``(subject, field)``.
    - Any general OR (e.g. ``ready || execution.status === "running"`` or
      ``executionId === null || (execution.status === "running" && !execution.finished)``)
      is preserved as a ``kind="disjunction"`` node with per-branch sub-constraints
      nested inside ``branches[i]`` (``is_mandatory_atom=False``) — NEVER lifted out
      as independent globally mandatory AND constraints!
    - TERNARY nodes preserve ``cond`` / ``then`` / ``else`` without flattening branches.
    """
    root_str = _root_formula_str if _root_formula_str is not None else _formula_to_expr(formula)
    out: list[dict] = []
    for conj in _top_level_conjuncts(formula):
        op = conj.get("op")
        if op == "TERNARY":
            out.append({
                "kind": "ternary",
                "op": "TERNARY",
                "formula": conj,
                "expr": _formula_to_expr(conj),
                "raw_expression": _formula_to_expr(conj),
                "source_formula": root_str,
                "branch_context": "ternary_formula",
                "is_mandatory_atom": False,
                "origin": origin,
                "call_path": call_path,
                "evidence_refs": list(evidence_refs),
            })
            continue
        if op == "OR":
            # Only simplify pure same-field positive equality disjunctions (`s === "a" || s === "b"`)
            same_set = _try_extract_same_field_or_set(
                conj, origin=origin, call_path=call_path,
                evidence_refs=evidence_refs, source_formula=root_str,
            )
            if same_set is not None:
                if _inside_branch:
                    same_set["branch_context"] = "nested_branch_only"
                    same_set["is_mandatory_atom"] = False
                out.append(same_set)
                continue
            # General OR: preserve exact branch structure; NEVER lift branch atoms to top level!
            branches_payload = []
            for bidx, arg in enumerate(conj.get("args") or []):
                sub_constraints = _constraints_from_formula(
                    arg, origin=origin, call_path=call_path,
                    evidence_refs=evidence_refs,
                    _inside_branch=True,
                    _root_formula_str=root_str,
                )
                branches_payload.append({
                    "branch_index": bidx,
                    "expr": _formula_to_expr(arg),
                    "formula": arg,
                    "constraints": sub_constraints,
                })
            or_expr = _formula_to_expr(conj)
            out.append({
                "kind": "disjunction",
                "op": "OR",
                "formula": conj,
                "expr": or_expr,
                "raw_expression": or_expr,
                "source_formula": root_str,
                "branches": branches_payload,
                "branch_context": "disjunction_formula",
                "is_mandatory_atom": False,
                "origin": origin,
                "call_path": call_path,
                "evidence_refs": list(evidence_refs),
            })
            continue
        if op == "NOT":
            inner = conj["arg"]
            if inner.get("op") in {"COMPARE", "ATOM"}:
                for c in parse_structured_constraints(
                    _formula_to_expr(inner), origin=origin, call_path=call_path,
                    evidence_refs=evidence_refs, negated_outer=True,
                ):
                    c["source_formula"] = root_str
                    c["branch_context"] = "nested_branch_only" if _inside_branch else "top_level_in_entry_path"
                    c["is_mandatory_atom"] = not _inside_branch
                    out.append(c)
            continue
        if op in {"COMPARE", "ATOM"}:
            for c in parse_structured_constraints(
                _formula_to_expr(conj), origin=origin, call_path=call_path,
                evidence_refs=evidence_refs, negated_outer=False,
            ):
                c["source_formula"] = root_str
                c["branch_context"] = "nested_branch_only" if _inside_branch else "top_level_in_entry_path"
                c["is_mandatory_atom"] = not _inside_branch
                out.append(c)
    return out


def _is_verified_event_edge(
    ui: dict,
    em: dict,
    index: SemanticIndex,
) -> tuple[bool, str, dict | None]:
    """Verify whether ``em`` (emit) and ``ui`` (listener) share a proven component binding.

    Unified evidence rule for BOTH generic and custom events:
    - Never verify an event edge solely by same-file proximity, non-generic event name,
      or low emit count.
    - Require a concrete component identity on ``ui`` (``createVNode(Comp, { onX: h })``)
      that resolves to the component / function scope containing ``em``.
    """
    ev_name = normalize_event_name(ui.get("event") or "")
    if not ev_name:
        return False, "empty_event_name", None
    ui_comp = (ui.get("component") or "").strip()
    if not ui_comp:
        return False, f"missing_listener_component_identity:{ev_name}", None

    ui_asset = ui.get("asset_id") or ""
    em_asset = em.get("asset_id") or ""
    em_fn = (em.get("function_name") or "").strip()
    em_line = em.get("line")

    # Resolve component aliases in the listener's asset (e.g. `const CompAlias = ActualComp`)
    comp_candidates = {ui_comp}
    for decl in index.declarations_by_name.get(ui_comp) or []:
        if decl.get("asset_id") == ui_asset:
            init_expr = _norm(decl.get("init") or "")
            if init_expr and IDENT_CHAIN_RE.fullmatch(init_expr):
                comp_candidates.add(init_expr.split(".")[-1])

    # Check 1: Direct same-asset component function match (e.g. `function ChildComp() { emit("x") }`)
    if ui_asset == em_asset and em_fn and any(c.lower() == em_fn.lower() for c in comp_candidates):
        proof = {
            "event": ev_name,
            "component": ui_comp,
            "listener_ref": f"{ui_asset}:{ui.get('line')}",
            "emitter_ref": f"{em_asset}:{em_line}",
            "handler": ui.get("handler"),
            "proof_kind": "same_asset_component_function_match",
        }
        return True, "verified_component_instance_binding", proof

    # Check 2: Emit line falls lexically inside a declaration/function named after `ui_comp`
    # (e.g. `const ChildComp = defineComponent({ setup(_, { emit }) { emit("x") } })`)
    if ui_asset == em_asset and isinstance(em_line, int):
        for cand_name in comp_candidates:
            for fn in index.functions_by_name.get(cand_name) or []:
                if fn.get("asset_id") != em_asset:
                    continue
                fstart = fn.get("line") or 0
                fend = fn.get("end_line") or fstart
                if fstart <= em_line <= fend:
                    proof = {
                        "event": ev_name,
                        "component": ui_comp,
                        "listener_ref": f"{ui_asset}:{ui.get('line')}",
                        "emitter_ref": f"{em_asset}:{em_line}",
                        "handler": ui.get("handler"),
                        "proof_kind": "component_definition_scope_containment",
                    }
                    return True, "verified_component_instance_binding", proof

    return False, f"unverified_component_binding:{ev_name}", None


def extract_call_path_preconditions(api: dict, callsites: list[dict],
                                    index: SemanticIndex,
                                    *, max_caller_depth: int = 5,
                                    max_queue_items: int = 200) -> dict:
    """Walk upward from every callsite of ``api`` to collect all guards & state constraints."""
    endpoint_label = f"{(api.get('method') or '').upper()} {api.get('path_template') or ''}".strip()
    preconditions: list[dict] = []
    structured_constraints: list[dict] = []
    entry_paths: dict[str, dict] = {}
    referenced_symbols: set[str] = set()
    extraction_failures: list[dict] = []
    expansion_gaps: list[dict] = []
    verified_event_edges: list[dict] = []
    unverified_event_candidates: list[dict] = []
    seen_preconds: set[tuple[str, str, str]] = set()
    seen_constraints: set[tuple] = set()
    seen_unverified_events: set[tuple[str, str, str]] = set()

    def process_guard_and_expand(expr: str, kind: str, origin: str, call_path: str,
                                 evidence_refs: list[str], *, negated_outer: bool = False,
                                 guard_asset_id: str | None = None,
                                 guard_function: str | None = None,
                                 guard_line: int | None = None):
        raw = _norm(expr)
        if not raw:
            return
        # Reject raw AST node type names (e.g. "LogicalExpression") as extraction failures!
        if raw in AST_NODE_TYPE_NAMES:
            extraction_failures.append({
                "raw": raw,
                "reason": "ast_node_type_not_expression",
                "call_path": call_path,
                "evidence_refs": list(dict.fromkeys(evidence_refs)),
            })
            return
        if _is_function_def_expr(raw):
            expansion_gaps.append({
                "symbol": raw[:120],
                "reason": "function_definition_as_guard",
                "call_path": call_path,
                "evidence_refs": list(dict.fromkeys(evidence_refs)),
            })
            return

        exp = _expand_expr_in_place(
            raw, index,
            asset_id=guard_asset_id,
            function_name=guard_function,
            line=guard_line,
            negated_outer=negated_outer,
        )
        final_expr = exp["expanded_expr"]
        formula = exp["formula"]
        exp_evidence = exp["expansion_evidence"]
        for gap in exp["expansion_gaps"]:
            expansion_gaps.append({**gap, "call_path": call_path})

        all_refs = list(dict.fromkeys([
            *evidence_refs,
            *(r for item in exp_evidence for r in (item.get("evidence_refs") or [])),
        ]))
        cat = classify_condition_category(final_expr, origin=origin)
        key = (final_expr, origin, call_path)
        if key not in seen_preconds:
            seen_preconds.add(key)
            idents = _identifiers(final_expr)
            for ident in idents:
                leaf = field_leaf(ident)
                if leaf and leaf not in JS_KEYWORDS:
                    referenced_symbols.add(ident)
            cond_record = {
                "condition_expression": final_expr,
                "raw_expression": raw,
                "formula": formula,
                "kind": kind,
                "category": cat,
                "scope": "frontend_entry_path",
                "is_server_contract": False,
                "negated": bool(negated_outer),
                "subject_bindings": idents,
                "call_path": call_path,
                "requirement_origin": origin,
                "expansion_evidence": exp_evidence,
                "satisfaction": "unknown",
                "evidence_refs": all_refs,
            }
            preconditions.append(cond_record)
            branch = entry_paths.setdefault(call_path, {
                "call_path": call_path,
                "op": "AND",
                "scope": "frontend_entry_path",
                "conditions": [],
                "constraints": [],
                "contradictions": [],
            })
            branch["conditions"].append(cond_record)

        for c in _constraints_from_formula(
            formula, origin=origin, call_path=call_path, evidence_refs=all_refs,
        ):
            c["category"] = classify_condition_category(final_expr, constraint=c, origin=origin)
            c["scope"] = "frontend_entry_path"
            c["is_server_contract"] = False
            ckey = (
                c.get("kind"), c.get("subject_expr"), c.get("field"),
                c.get("operator"), tuple(c.get("values") or []),
                c.get("value"), c.get("expr"), call_path,
            )
            if ckey not in seen_constraints:
                seen_constraints.add(ckey)
                structured_constraints.append(c)
                branch = entry_paths.setdefault(call_path, {
                    "call_path": call_path,
                    "op": "AND",
                    "scope": "frontend_entry_path",
                    "conditions": [],
                    "constraints": [],
                    "contradictions": [],
                })
                branch["constraints"].append(c)

    # Queue of (asset_id, function_name, call_line, depth, path_trace)
    queue: deque[tuple[str, str, int, int, list[str]]] = deque()
    visited_funcs: set[tuple[str, str]] = set()
    items_processed = 0
    budget_hit = False

    for cs in callsites:
        asset_id = cs.get("asset_id") or ""
        line = cs.get("line")
        cs_ref = f"{asset_id}:{line}" if asset_id and line else (cs.get("id") or "")
        base_refs = [r for r in (cs_ref, cs.get("id"), cs.get("evidence_id")) if r]

        # 1. Direct callsite AST conditions
        enclosing = index.enclosing_function(asset_id, line) if (asset_id and isinstance(line, int)) else None
        call = index.call_at(asset_id, line) if (asset_id and isinstance(line, int)) else None
        fname = (enclosing or {}).get("name") or (call or {}).get("function_name") or cs.get("wrapper")
        for cond in cs.get("conditions_json") or []:
            if isinstance(cond, dict) and cond.get("expr"):
                process_guard_and_expand(
                    cond["expr"], cond.get("kind") or "if",
                    "frontend_callsite", endpoint_label, base_refs,
                    guard_asset_id=asset_id, guard_function=fname, guard_line=line,
                )

        if asset_id and isinstance(line, int) and fname and fname not in GENERIC_LIFECYCLE_NAMES:
            queue.append((asset_id, fname, line, 0, [f"{fname}@{cs_ref}"]))

    while queue:
        if items_processed >= max_queue_items:
            budget_hit = True
            break
        items_processed += 1
        asset_id, fname, line, depth, trace = queue.popleft()
        if fname in GENERIC_LIFECYCLE_NAMES:
            continue
        path_str = " <- ".join(trace)
        # Positive/negative enclosing if/else/ternary guards directly wrapping the call at `line`
        for eguard in index.enclosing_guards_for_call(asset_id, line):
            if eguard.get("expr"):
                gref = f"{asset_id}:{eguard.get('line') or line}"
                process_guard_and_expand(
                    eguard["expr"], f"enclosing_{eguard.get('kind') or 'if'}",
                    "frontend_branch_guard", path_str, [gref, f"{asset_id}:{line}"],
                    guard_asset_id=asset_id, guard_function=fname, guard_line=line,
                )

        # Early-return / throw guards active strictly AFTER the exiting if-statement
        for guard in index.early_guards_for(asset_id, fname, line):
            gref = f"{asset_id}:{guard.get('line')}"
            process_guard_and_expand(
                guard.get("effective_expr") or "",
                "early_return_guard",
                "frontend_early_guard",
                path_str,
                [gref, f"{asset_id}:{line}"],
                guard_asset_id=asset_id, guard_function=fname, guard_line=line,
            )

        # UI handlers directly bound to `fname` (strictly prefer same asset)
        all_ui = index.ui_handlers_by_handler.get(fname) or []
        same_asset_ui = [u for u in all_ui if u.get("asset_id") == asset_id]
        matched_ui = same_asset_ui if same_asset_ui else (all_ui[:3] if len(all_ui) <= 3 else [])
        for ui in matched_ui:
            uiref = f"{ui['asset_id']}:{ui.get('line')}"
            ui_path = f"{path_str} <- UI:{ui.get('event')}({fname})@{uiref}"
            for guard in ui.get("guards") or []:
                if guard.get("expr"):
                    gref = f"{ui['asset_id']}:{guard.get('line') or ui.get('line')}"
                    process_guard_and_expand(
                        guard["expr"], f"ui_{guard.get('kind') or 'guard'}",
                        "frontend_ui_visibility", ui_path, [gref, uiref],
                        guard_asset_id=ui.get("asset_id"),
                        guard_function=ui.get("function_name"),
                        guard_line=ui.get("line"),
                    )
            if ui.get("disabled"):
                process_guard_and_expand(
                    ui["disabled"], "ui_enabled",
                    "frontend_ui_enabled", ui_path, [uiref],
                    negated_outer=True,
                    guard_asset_id=ui.get("asset_id"),
                    guard_function=ui.get("function_name"),
                    guard_line=ui.get("line"),
                )

        if depth >= max_caller_depth:
            continue
        if (asset_id, fname) in visited_funcs:
            continue
        visited_funcs.add((asset_id, fname))

        # Walk up direct callers of `fname` (API wrappers in main bundle are often called from view chunks)
        all_callers = index.calls_by_callee.get(fname) or []
        same_asset_callers = [c for c in all_callers if c.get("asset_id") == asset_id]
        other_asset_callers = [c for c in all_callers if c.get("asset_id") != asset_id]
        chosen_callers = same_asset_callers + other_asset_callers
        for caller_call in chosen_callers[:20]:
            c_asset = caller_call.get("asset_id")
            c_fn = caller_call.get("function_name")
            c_line = caller_call.get("line")
            if not c_asset or not c_fn or not isinstance(c_line, int):
                continue
            if c_fn in GENERIC_LIFECYCLE_NAMES:
                continue
            if (c_asset, c_fn) == (asset_id, fname) and c_line == line:
                continue
            cref = f"{c_asset}:{c_line}"
            queue.append((c_asset, c_fn, c_line, depth + 1, trace + [f"{c_fn}@{cref}"]))

        # Walk up event-listener -> emitter edges ONLY when component binding is verified!
        for ui in matched_ui:
            ev_name = normalize_event_name(ui.get("event") or "")
            if not ev_name:
                continue
            emits = index.emits_by_event.get(ev_name) or []
            for em in emits[:15]:
                e_asset = em.get("asset_id")
                e_fn = em.get("function_name")
                e_line = em.get("line")
                if not (e_asset and e_fn and e_fn not in GENERIC_LIFECYCLE_NAMES and isinstance(e_line, int)):
                    continue
                verified, reason, proof = _is_verified_event_edge(ui, em, index)
                eref = f"{e_asset}:{e_line}"
                uiref = f"{ui.get('asset_id')}:{ui.get('line')}"
                if verified and proof:
                    if proof not in verified_event_edges:
                        verified_event_edges.append(proof)
                    queue.append((
                        e_asset, e_fn, e_line, depth + 1,
                        trace + [f"emit({ev_name})@{eref}"],
                    ))
                else:
                    ukey = (ev_name, uiref, eref)
                    if ukey not in seen_unverified_events and len(unverified_event_candidates) < 25:
                        seen_unverified_events.add(ukey)
                        unverified_event_candidates.append({
                            "event": ev_name,
                            "component": ui.get("component"),
                            "listener_ref": uiref,
                            "emitter_ref": eref,
                            "emitter_function": e_fn,
                            "reason": reason,
                        })

    # Run per-branch contradiction checks
    all_contradictions: list[dict] = []
    for branch in entry_paths.values():
        contras = _detect_branch_contradictions(branch["conditions"])
        branch["contradictions"] = contras
        for c in contras:
            all_contradictions.append({**c, "call_path": branch["call_path"]})

    # Merge same-subject/same-field state values across OR call paths into a summary constraint,
    # strictly skipping branch-nested/non-mandatory atoms and preserving source call paths & formulas!
    state_summary: dict[tuple[str, str], dict] = {}
    for c in structured_constraints:
        if not c.get("is_mandatory_atom", True):
            continue
        if c.get("kind") == "state" and c.get("operator") in {"in", "eq"}:
            key = (c.get("subject_expr") or "", c.get("field") or "")
            bucket = state_summary.setdefault(key, {
                "kind": "state",
                "subject_expr": c.get("subject_expr"),
                "field": c.get("field"),
                "operator": "in",
                "values": [],
                "branch_context": "entry_path_union",
                "is_mandatory_atom": True,
                "source_call_paths": [],
                "source_formulas": [],
                "evidence_refs": [],
                "origins": [],
            })
            for v in c.get("values") or []:
                if v not in bucket["values"]:
                    bucket["values"].append(v)
            if c.get("call_path") and c["call_path"] not in bucket["source_call_paths"]:
                bucket["source_call_paths"].append(c["call_path"])
            if c.get("source_formula") and c["source_formula"] not in bucket["source_formulas"]:
                bucket["source_formulas"].append(c["source_formula"])
            for ref in c.get("evidence_refs") or []:
                if ref not in bucket["evidence_refs"]:
                    bucket["evidence_refs"].append(ref)
            if c.get("origin") and c["origin"] not in bucket["origins"]:
                bucket["origins"].append(c["origin"])

    return {
        "endpoint_id": api.get("endpoint_id"),
        "method": (api.get("method") or "").upper(),
        "path_template": api.get("path_template"),
        "preconditions": preconditions,
        "structured_constraints": structured_constraints,
        "merged_state_constraints": list(state_summary.values()),
        "entry_paths": {
            "op": "OR",
            "note": "不同前端入口之间为 OR 关系（满足任一入口路径即可），单条入口路径内为 AND 关系；前端条件不等同于服务端契约。",
            "branches": list(entry_paths.values()),
        },
        "extraction_failures": extraction_failures,
        "expansion_gaps": expansion_gaps[:40],
        "verified_event_edges": verified_event_edges,
        "unverified_event_candidates": unverified_event_candidates,
        "branch_contradictions": all_contradictions,
        "budget_report": {
            "paths_explored": items_processed,
            "max_queue_items": max_queue_items,
            "budget_hit": budget_hit,
            "entry_branch_count": len(entry_paths),
            "extraction_failures_count": len(extraction_failures),
            "expansion_gaps_count": len(expansion_gaps),
            "verified_event_edges_count": len(verified_event_edges),
            "unverified_event_candidates_count": len(unverified_event_candidates),
            "contradictions_count": len(all_contradictions),
        },
        "referenced_symbols": sorted(referenced_symbols),
    }


def solve_preconditions(api: dict, callsite: dict,
                        docs: list[dict] | None = None,
                        *, task_prefix: str = "pre",
                        index: SemanticIndex | None = None) -> dict:
    """Per-callsite precondition analysis (backwards-compatible with v1 tests)."""
    docs = docs or []
    asset_id = callsite.get("asset_id")
    line = callsite.get("line")
    evidence_refs = [
        ref for ref in (
            f"{asset_id}:{line}" if asset_id and line else None,
            callsite.get("id"),
            callsite.get("evidence_id"),
        ) if ref
    ]
    call_context = {
        "asset_id": asset_id,
        "line": line,
        "wrapper": callsite.get("wrapper"),
        "request_expression": callsite.get("quote"),
    }
    conditions = []
    structured_constraints = []
    tasks = []
    unresolved = []
    raw_conditions = callsite.get("conditions_json") or []
    call_path = f"{callsite.get('method') or ''} {callsite.get('path_template') or ''}".strip()

    for item in raw_conditions:
        if not isinstance(item, dict):
            continue
        expr = _norm(item.get("expr"))
        condition = {
            "condition_expression": expr or None,
            "kind": item.get("kind") or "condition",
            "subject_bindings": _identifiers(expr),
            "call_path": call_path,
            "evidence_scope": {
                "asset_id": asset_id,
                "line": item.get("line") or line,
                "callsite_ref": callsite.get("id"),
            },
            "requirement_origin": "frontend_callsite",
            "satisfaction": "unknown",
            "evidence_refs": evidence_refs,
        }
        conditions.append(condition)
        if expr:
            structured_constraints.extend(
                parse_structured_constraints(
                    expr, origin="frontend_callsite",
                    call_path=call_path, evidence_refs=evidence_refs,
                )
            )
        tasks.append({
            "task_id": f"{task_prefix}_{len(tasks) + 1:04d}",
            "kind": "resolve_branch_condition",
            "question": f"解析调用前条件：{expr or condition['kind']}",
            "expression_ref": expr or None,
            "known_context": {
                "endpoint_id": api.get("endpoint_id"),
                "callsite_ref": callsite.get("id"),
                "asset_id": asset_id,
                "line": item.get("line") or line,
                "function": callsite.get("wrapper"),
                "condition_kind": condition["kind"],
            },
            "evidence_refs": evidence_refs,
            "priority": 1,
        })
        unresolved.append({
            "kind": "condition_unproven",
            "condition_expression": expr or None,
            "reason": "前端条件尚未与具体当前对象状态核验",
        })

    if not raw_conditions:
        tasks.append({
            "task_id": f"{task_prefix}_{len(tasks) + 1:04d}",
            "kind": "resolve_branch_condition",
            "question": "检查调用前分支、早退和校验条件",
            "expression_ref": "call_path_reachable",
            "known_context": {
                "endpoint_id": api.get("endpoint_id"),
                "callsite_ref": callsite.get("id"),
                "asset_id": asset_id,
                "line": line,
                "function": callsite.get("wrapper"),
            },
            "evidence_refs": evidence_refs,
            "priority": 2,
        })
        unresolved.append({
            "kind": "condition_coverage_gap",
            "condition_expression": None,
            "reason": "callsite 未索引到显式条件，需检查调用前分支",
        })

    # If a SemanticIndex is provided (full bidirectional run), enrich with upward guards
    call_path_analysis = None
    if index is not None:
        call_path_analysis = extract_call_path_preconditions(api, [callsite], index)

    result = {
        "endpoint_id": api.get("endpoint_id"),
        "method": api.get("method") or callsite.get("method"),
        "path_template": api.get("path_template") or callsite.get("path_template"),
        "callsite_ref": callsite.get("id"),
        "call_context": call_context,
        "preconditions": conditions,
        "structured_constraints": structured_constraints,
        "tasks": tasks,
        "unresolved": unresolved,
        "coverage": {
            "conditions_indexed": len(raw_conditions),
            "evaluated": False,
        },
        "evidence_refs": evidence_refs,
    }
    if call_path_analysis is not None:
        result["call_path_preconditions"] = call_path_analysis["preconditions"]
        result["call_path_constraints"] = call_path_analysis["structured_constraints"]
        result["merged_state_constraints"] = call_path_analysis["merged_state_constraints"]
        result["referenced_symbols"] = call_path_analysis["referenced_symbols"]
    return result
