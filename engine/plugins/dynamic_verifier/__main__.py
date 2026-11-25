"""CLI entrypoint for the decoupled Dynamic Verifier & LLM Reasoning Plugin."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .plugin import run_dynamic_verifier


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run decoupled LLM request synthesis, reasoning trace capture, and dynamic HTTP verification."
    )
    parser.add_argument("--prerequisites", required=True, help="Path to prerequisites.json")
    parser.add_argument("--run-dir", default=None, help="Run directory containing evidence/assets")
    parser.add_argument("--config", default=None, help="YAML config with model/target settings")
    parser.add_argument("--output-dir", default=None, help="Output directory")
    parser.add_argument("--base-url", default=None, help="Live target base URL")
    parser.add_argument("--no-http", action="store_true", help="Synthesize requests & reasoning without sending HTTP")
    parser.add_argument("--dry-run", action="store_true", help="Fallback without calling LLM or HTTP")
    parser.add_argument("--max-repairs", type=int, default=2, help="Max 4xx LLM repair retries per step")
    parser.add_argument("--cookie", default=None, help="Optional Cookie header for authenticated target")
    parser.add_argument("--login-email", default=None, help="Optional login email")
    parser.add_argument("--login-password", default=None, help="Optional login password")
    args = parser.parse_args(argv)

    extra_headers = {"Cookie": args.cookie} if args.cookie else None
    result = run_dynamic_verifier(
        prerequisites_path=args.prerequisites,
        run_dir=args.run_dir,
        config_path=args.config,
        output_dir=args.output_dir,
        base_url=args.base_url,
        execute_http=not args.no_http,
        dry_run=args.dry_run,
        max_repairs=args.max_repairs,
        extra_headers=extra_headers,
        login_email=args.login_email,
        login_password=args.login_password,
    )
    print(json.dumps({
        "target_endpoint": result["target_endpoint"],
        "server_reachable": result["server_reachable"],
        "llm_calls": result["llm_calls"],
        "llm_usage": result["llm_usage"],
        "steps": [
            {"step": s["step"], "endpoint": s["endpoint"], "dynamic_status": s["dynamic_status"]}
            for s in result["steps"]
        ],
        "outputs": result["outputs"],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
