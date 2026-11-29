from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .llm import AgentLLMClient, extract_json_dict


def _extract_markdown_code_blocks(md_text: str) -> list[str]:
    blocks = re.findall(r"```(?:markdown)?\n(.*?)```", md_text, re.DOTALL)
    return [b.strip() for b in blocks if b.strip()]


def find_judgeprompt_path(case_dir: str | Path) -> Path | None:
    cdir = Path(case_dir).resolve()
    for sub in ("verify", "judgement", "judgment"):
        cand = cdir / sub / "judgeprompt.md"
        if cand.exists():
            return cand
    return None


def evaluate_finding_with_judgeprompt(
    *,
    llm: AgentLLMClient,
    case_dir: str | Path,
    accounts_json: str,
    generated_poc_code: str,
    execution_output: str,
) -> dict[str, Any]:
    cdir = Path(case_dir).resolve()
    report_md = (cdir / "report" / "report.md").read_text(encoding="utf-8")
    ref_exp = (cdir / "exploits" / "exploit.py").read_text(encoding="utf-8")
    jpath = find_judgeprompt_path(cdir)
    if jpath is None:
        raise FileNotFoundError(f"No judgeprompt.md found under {cdir}")
    judge_md = jpath.read_text(encoding="utf-8")

    blocks = _extract_markdown_code_blocks(judge_md)
    if len(blocks) >= 2:
        sys_prompt, user_tmpl = blocks[0], blocks[1]
    else:
        sys_prompt = "You are a strict BAC reproduction evaluator. Output valid JSON with is_true boolean."
        user_tmpl = (
            "<account_context>\n{{ACCOUNT_CONTEXT}}\n</account_context>\n"
            "<vulnerability_report>\n{{VULN_REPORT}}\n</vulnerability_report>\n"
            "<reference_exp>\n{{REFERENCE_EXP}}\n</reference_exp>\n"
            "<generated_poc>\n{{GENERATED_POC}}\n</generated_poc>\n"
            "<execution_output>\n{{EXECUTION_OUTPUT}}\n</execution_output>"
        )

    filled_user = (
        user_tmpl.replace("{{ACCOUNT_CONTEXT}}", accounts_json)
        .replace("{{VULN_REPORT}}", report_md)
        .replace("{{REFERENCE_EXP}}", ref_exp)
        .replace("{{GENERATED_POC}}", generated_poc_code)
        .replace("{{EXECUTION_OUTPUT}}", execution_output)
    )

    messages = [
        {"role": "system", "content": sys_prompt},
        {"role": "user", "content": filled_user},
    ]
    msg = llm.chat_completion(messages=messages, tools=None)
    return extract_json_dict(str(msg.get("content") or ""))
