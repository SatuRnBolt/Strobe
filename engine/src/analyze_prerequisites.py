"""Offline prerequisite backtrace for an existing run.

Usage:
  python -m engine.src.analyze_prerequisites \
    --run-dir runs/n8n_test_20261118 \
    --config engine/config.example.yaml \
    --endpoint-id ep_0043
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from engine.src.config import load_config
    from engine.src.dependency_graph import export_dependency_graph
    from engine.src.merge import build_endpoints
    from engine.src.object_binding import build_object_bindings, export_object_bindings
    from engine.src.prerequisite_analysis import build_prerequisite_analysis
    from engine.src.semantic_agent import SemanticAgent
    from engine.src.semantic_binding import load_semantic_docs
    from engine.src.static_analysis import reindex_semantic_docs
    from engine.src.model_client import ModelClient
    from engine.src.storage import Storage
else:
    from .config import load_config
    from .dependency_graph import export_dependency_graph
    from .merge import build_endpoints
    from .object_binding import build_object_bindings, export_object_bindings
    from .prerequisite_analysis import build_prerequisite_analysis
    from .semantic_agent import SemanticAgent
    from .semantic_binding import load_semantic_docs
    from .static_analysis import reindex_semantic_docs
    from .model_client import ModelClient
    from .storage import Storage


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="对已有运行产物做前置依赖回溯")
    parser.add_argument("--run-dir", required=True, help="包含 run.sqlite 的运行目录")
    parser.add_argument("--config", default=None, help="引擎配置文件；默认使用 engine/config.example.yaml")
    parser.add_argument("--endpoint-id", action="append", default=[],
                        help="只分析指定 endpoint；可重复")
    parser.add_argument("--max-tasks", type=int, default=1500)
    parser.add_argument("--max-depth", type=int, default=8)
    parser.add_argument("--agent", action="store_true", help="启用有界语义调查 Agent")
    parser.add_argument("--agent-max-tasks", type=int, default=6)
    parser.add_argument("--agent-max-rounds", type=int, default=2)
    parser.add_argument("--agent-max-queries", type=int, default=8)
    parser.add_argument("--output-dir", default=None, help="复制最终分析产物的目录")
    parser.add_argument("--purpose", default="existential_setup",
                        help="分析目的：existential_setup（默认，构造前置状态）或 bound_instance")
    parser.add_argument("--reindex-semantic", action="store_true",
                        help="用新版 Babel AST 索引器重跑已有资产的语义索引并刷新静态对象绑定")
    parser.add_argument("--sample", default=None,
                        help="可选的回归样本，例如 n8n_execution；默认通用分析")
    args = parser.parse_args(argv)

    run_dir = Path(args.run_dir).resolve()
    db_path = run_dir / "run.sqlite"
    if not db_path.exists():
        print(f"缺少 {db_path}", file=sys.stderr)
        return 2
    config_path = args.config or str(
        Path(__file__).resolve().parent.parent / "config.example.yaml"
    )
    config = load_config(config_path)
    storage = Storage(db_path)

    if args.reindex_semantic:
        reindex_info = reindex_semantic_docs(run_dir, storage, config, force=True)
        print(f"[reindex] {json.dumps(reindex_info, ensure_ascii=False)}", file=sys.stderr)

    semantic_docs = load_semantic_docs(run_dir)
    bindings_path = run_dir / "object_bindings.json"
    if bindings_path.exists() and not args.reindex_semantic:
        bindings = json.loads(bindings_path.read_text(encoding="utf-8"))
    else:
        merge = build_endpoints(storage, config)
        bindings = build_object_bindings(
            storage, config, merge.endpoints, semantic_docs=semantic_docs,
        )
        export_object_bindings(bindings, run_dir)
    agent = None
    if args.agent:
        model = ModelClient(
            config, run_dir=run_dir, secrets=[], storage=storage,
            log=lambda message: print(f"[agent] {message}"),
        )
        agent = SemanticAgent(
            run_dir=run_dir, storage=storage, docs=semantic_docs,
            model_client=model, max_tasks=args.agent_max_tasks,
            max_rounds=args.agent_max_rounds,
            max_queries=args.agent_max_queries,
        )
    payload = build_prerequisite_analysis(
        storage=storage, config=config, bindings=bindings,
        endpoint_ids=args.endpoint_id or None,
        semantic_docs=semantic_docs,
        agent=agent,
        purpose=args.purpose,
        sample=args.sample,
    )
    info = export_dependency_graph(payload, run_dir)
    prerequisite_path = run_dir / "prerequisites.json"
    prerequisite_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    agent_result = payload.get("agent") or {}
    if agent_result:
        (run_dir / "agent_tasks.json").write_text(
            json.dumps(agent_result.get("tasks") or [], ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        (run_dir / "agent_proposals.json").write_text(
            json.dumps(agent_result.get("proposals") or [], ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        (run_dir / "validation_results.json").write_text(
            json.dumps(agent_result.get("validations") or [], ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    if args.output_dir:
        output_dir = Path(args.output_dir).resolve()
        output_dir.mkdir(parents=True, exist_ok=True)
        for name in (
            "dependency_graph.json", "prerequisites.json", "prerequisites.md",
            "agent_tasks.json", "agent_proposals.json", "validation_results.json",
        ):
            source = run_dir / name
            if source.exists():
                (output_dir / name).write_bytes(source.read_bytes())
    print(json.dumps({
        "dependency_graph": info["graph_path"],
        "prerequisites": str(prerequisite_path),
        "report": info["md_path"],
        "summary": info["summary"],
        "agent": {
            "enabled": args.agent,
            "status": agent_result.get("status") if agent_result else "not_requested",
        },
    }, ensure_ascii=False, indent=2))
    storage.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
