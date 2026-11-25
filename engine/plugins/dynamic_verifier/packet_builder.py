"""Build per-step targeted Evidence Packets for LLM executable request synthesis."""

from __future__ import annotations

import json
import re
from pathlib import Path

ASSET_LINE_RE = re.compile(r"^(asset_\d+):(\d+)$")


def _load_asset_map(run_dir: Path) -> dict[str, Path]:
    assets_json = run_dir / "evidence" / "assets.json"
    mapping: dict[str, Path] = {}
    if assets_json.exists():
        try:
            rows = json.loads(assets_json.read_text(encoding="utf-8"))
            if isinstance(rows, list):
                for row in rows:
                    aid = row.get("id")
                    sp = row.get("stored_path")
                    if aid and sp:
                        p = run_dir / sp
                        if p.exists():
                            mapping[aid] = p
        except (OSError, ValueError):
            pass
    assets_dir = run_dir / "assets"
    if assets_dir.exists():
        for p in assets_dir.iterdir():
            if p.is_file():
                stem = p.stem
                if stem.startswith("asset_") and stem not in mapping:
                    mapping[stem] = p
    return mapping


def _read_slice(path: Path, center_line: int, radius: int = 22, max_chars: int = 2400) -> str:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    if not lines:
        return ""
    start = max(1, center_line - radius)
    end = min(len(lines), center_line + radius)
    chunk = [f"{ln}: {lines[ln - 1]}" for ln in range(start, end + 1)]
    text = "\n".join(chunk)
    if len(text) > max_chars:
        text = text[:max_chars] + "\n... [truncated]"
    return text


def _collect_step_slices(
    step: dict,
    asset_map: dict[str, Path],
    *,
    max_slices: int = 5,
    radius: int = 22,
) -> list[dict]:
    """Extract compact code slices for a step's bindings, body model, spreads, and state constraints."""
    refs: list[tuple[str, str, int]] = []
    seen: set[tuple[str, int]] = set()

    def add_ref(ref: str, reason: str):
        m = ASSET_LINE_RE.match(str(ref or "").strip())
        if not m:
            return
        aid, ln = m.group(1), int(m.group(2))
        if aid not in asset_map or (aid, ln) in seen:
            return
        seen.add((aid, ln))
        refs.append((reason, aid, ln))

    for b in step.get("parameter_bindings") or []:
        for r in b.get("evidence_refs") or []:
            add_ref(r, f"param_binding:{b.get('target_param')}")
    for sp in (step.get("body_object_model") or {}).get("unresolved_spreads") or []:
        add_ref(sp.get("evidence_ref"), f"spread:{sp.get('spread_expr')}")
    for e in step.get("external_inputs") or []:
        for r in e.get("evidence_refs") or []:
            add_ref(r, f"external_input:{e.get('field_path')}")
    for c in step.get("required_produced_state") or []:
        for r in c.get("evidence_refs") or []:
            add_ref(r, f"required_state:{c.get('entity')}.{c.get('field')}")

    slices: list[dict] = []
    for reason, aid, ln in refs[:max_slices]:
        snippet = _read_slice(asset_map[aid], ln, radius=radius)
        if snippet:
            slices.append({
                "ref": f"{aid}:{ln}",
                "reason": reason,
                "snippet": snippet,
            })

    # If there are unresolved spreads (e.g. `sampleWorkflow`), search for their definition
    spreads = [
        sp.get("spread_expr")
        for sp in (step.get("body_object_model") or {}).get("unresolved_spreads") or []
        if sp.get("spread_expr")
    ]
    if spreads and len(slices) < max_slices:
        target_sym = spreads[0].split(".", 1)[0]
        def_pat = re.compile(rf"\b(?:const|let|var)\s+{re.escape(target_sym)}\s*=")
        for aid, apath in list(asset_map.items())[:12]:
            try:
                text = apath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            m = def_pat.search(text)
            if m:
                ln = text[:m.start()].count("\n") + 1
                if (aid, ln) not in seen:
                    seen.add((aid, ln))
                    slices.append({
                        "ref": f"{aid}:{ln}",
                        "reason": f"spread_definition:{target_sym}",
                        "snippet": _read_slice(apath, ln, radius=28),
                    })
                break

    return slices


def build_step_evidence_packet(
    step: dict,
    *,
    run_dir: Path | None = None,
    asset_map: dict[str, Path] | None = None,
    runtime_variables: dict | None = None,
    runtime_bindings_provenance: list[dict] | None = None,
    previous_attempt_error: dict | None = None,
    downstream_requirements: dict | None = None,
    plan_context: dict | None = None,
) -> dict:
    """Build a compact, self-contained Evidence Packet for one step in ``ordered_steps``."""
    if asset_map is None and run_dir is not None:
        asset_map = _load_asset_map(run_dir)
    asset_map = asset_map or {}

    return {
        "step": step.get("step"),
        "role": step.get("role"),
        "endpoint": step.get("endpoint"),
        "target_entity": step.get("target_entity"),
        "plan_context": plan_context or {},
        "readiness": step.get("readiness") or {},
        "produces": step.get("produces") or [],
        "alternatives": [
            {
                "endpoint": a.get("endpoint"),
                "kind": a.get("kind"),
                "support": a.get("support"),
                "evidence_level": a.get("evidence_level"),
            }
            for a in (step.get("alternatives") or [])[:5]
        ],
        "parameter_bindings": [
            {
                "target_param": b.get("target_param"),
                "from_step": b.get("from_step"),
                "from_field": b.get("from_field"),
                "constant_value": b.get("constant_value"),
                "conditional_mutation": b.get("conditional_mutation"),
                "evidence_level": b.get("evidence_level"),
            }
            for b in step.get("parameter_bindings") or []
        ],
        "body_object_model": step.get("body_object_model") or {},
        "external_inputs": [
            {
                "location": e.get("location"),
                "field_path": e.get("field_path"),
                "input_kind": e.get("input_kind"),
                "expression": e.get("expression"),
            }
            for e in (step.get("external_inputs") or [])[:15]
        ],
        "ambiguous_inputs": [
            {
                "location": a.get("location"),
                "field_path": a.get("field_path"),
                "expression": a.get("expression"),
            }
            for a in (step.get("ambiguous_inputs") or [])[:8]
        ],
        "required_produced_state": [
            {
                "entity": c.get("entity"),
                "field": c.get("field"),
                "operator": c.get("operator"),
                "values": c.get("values"),
                "value": c.get("value"),
                "expr": c.get("expr"),
                "source_call_paths": c.get("source_call_paths") or [],
            }
            for c in (step.get("required_produced_state") or [])[:8]
        ],
        "branch_formulas": [
            {"expr": bf.get("expr"), "call_path": bf.get("call_path")}
            for bf in (step.get("branch_formulas") or [])[:4]
        ],
        "downstream_requirements": downstream_requirements or {},
        "runtime_variables": runtime_variables or {},
        "runtime_bindings_provenance": runtime_bindings_provenance or [],
        "previous_attempt_error": previous_attempt_error,
        "code_slices": _collect_step_slices(step, asset_map),
    }
