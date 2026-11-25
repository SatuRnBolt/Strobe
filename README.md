# Strobe

> **S**tatic-**T**o-**R**untime **O**bject **B**inding **E**ngine — 面向 Web API 的静动融合前置状态求解与动态构造验证框架。

当前项目分为以下目录：

- `engine/`：前端 API 发现、静态语义分析、双向参数/前置条件求解与通用 HTTP 动态构造验证引擎。
- `web/`：前端任务控制台源码（Vue 3 + Vite），用于录入任务描述、资产与目标并驱动引擎执行。
- `docs/`：设计方案与各轮迭代评审文档。
- `runs/`：本地采集与回归测试数据（不提交至版本库）。

引擎详细使用说明见 [engine/README.md](engine/README.md)。

## 当前能力

1. **动静态融合采集与语义索引**：结合 Playwright 浏览器探索、网络流量监听与 Babel AST（schema v6）提取前端 API 调用点、词法作用域、条件分支与事件绑定。
2. **对象绑定与双向求解**：在无产品硬编码前提下，从调用点反推业务实体绑定、参数构造来源、分支保真的前置状态公式，并输出 5 维 `readiness` 与 `candidate_routes`。
3. **通用动态构造与验证插件（`engine/plugins/dynamic_verifier/`）**：与核心引擎零耦合，按步骤组装前端源码与接口证据包，由 LLM 补全请求并执行真实 HTTP 调用，支持未解析占位符拦截、语义失败分类、跨步骤绑定失效与重建、完整思考过程留痕（`llm_reasoning_trace.{json,md}`）以及独立可执行的 `replay_test.py` 回放脚本生成。
4. **配置与任务解耦**：静态配置文件（`engine/config.example.yaml`）仅维护引擎级参数（模型、浏览器默认项、安全预算、AST 分析器）；具体目标地址（`target`）与认证信息（`auth`）作为任务级上下文在运行时动态传入。

## 提交范围

版本管理保留源码、测试与测试夹具、依赖声明、示例配置和设计文档。`runs/`、`results/`、`engine/js-analysis/node_modules/`、本地目标配置、会话文件和环境变量文件由 `.gitignore` 排除。
