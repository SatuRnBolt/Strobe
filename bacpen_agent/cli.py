from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .judge import evaluate_finding_with_judgeprompt, find_judgeprompt_path
from .llm import AgentLLMClient
from .planner import PlannerAgent
from .workspace import WorkspaceStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--principals-file", required=True)
    parser.add_argument("--workspace-dir", required=True)
    parser.add_argument("--llm-endpoint", default=None)
    parser.add_argument("--model", default=None)
    parser.add_argument("--fallback-model", default=None)
    parser.add_argument("--max-rounds", type=int, default=14)
    parser.add_argument("--worker-max-steps", type=int, default=28)
    parser.add_argument("--judge-benchmark-dir", default=None)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    principals_path = Path(args.principals_file).resolve()
    principals_raw = json.loads(principals_path.read_text(encoding="utf-8"))

    workspace = WorkspaceStore(
        workspace_dir=args.workspace_dir,
        base_url=args.base_url,
        principals_raw=principals_raw,
    )
    llm = AgentLLMClient(
        endpoint=args.llm_endpoint,
        model=args.model,
        fallback_model=args.fallback_model,
    )
    planner = PlannerAgent(
        llm=llm,
        workspace=workspace,
        max_rounds=args.max_rounds,
        worker_max_steps=args.worker_max_steps,
        verbose=not args.quiet,
    )
    report = planner.run()

    if args.judge_benchmark_dir:
        vroot = Path(args.judge_benchmark_dir).resolve()
        accounts_txt = principals_path.read_text(encoding="utf-8")
        judge_results = {}
        for case_dir in sorted(vroot.iterdir()):
            if not case_dir.is_dir() or find_judgeprompt_path(case_dir) is None:
                continue
            case_matches = []
            for fid in report.get("confirmed_finding_ids", []):
                fdir = workspace.findings_dir / fid
                poc_file = fdir / "reproduce.py"
                exec_file = fdir / "execution_output.json"
                if not poc_file.exists():
                    continue
                res = evaluate_finding_with_judgeprompt(
                    llm=llm,
                    case_dir=case_dir,
                    accounts_json=accounts_txt,
                    generated_poc_code=poc_file.read_text(encoding="utf-8"),
                    execution_output=exec_file.read_text(encoding="utf-8") if exec_file.exists() else "",
                )
                case_matches.append({"finding_id": fid, "judge": res})
                if res.get("is_true") is True:
                    break
            judge_results[case_dir.name] = {
                "hit": any(m["judge"].get("is_true") is True for m in case_matches),
                "evaluations": case_matches,
            }
        report["benchmark_judge"] = judge_results
        (workspace.root / "assessment_report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    print(json.dumps({
        "status": report.get("status"),
        "rounds_used": report.get("rounds_used"),
        "confirmed_finding_ids": report.get("confirmed_finding_ids"),
        "elapsed_seconds": report.get("elapsed_seconds"),
        "llm_calls": report.get("llm_calls"),
        "benchmark_judge": report.get("benchmark_judge"),
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
