# Strobe Engine (`engine/`)

> **S**tatic-**T**o-**R**untime **O**bject **B**inding **E**ngine 核心分析与动态验证引擎。

面向**授权测试环境**的分析与验证引擎：结合前端 Babel AST 静态分析、浏览器网络监听、有状态交互探索、双向参数/前置条件求解以及通用 HTTP 动态构造验证，输出可追溯的接口调用链与可执行回放脚本。

核心输出不是 URL 清单，而是：

> 某个接口在哪个页面、什么条件下、通过什么交互触发，携带哪些参数，参数与对象状态从哪条上游链路构造，以及有哪些静态代码或动态执行证据。

全程不硬编码任何具体产品的接口路径、业务对象或提示词。

---

## 快速开始（受控测试站点）

### 1. 安装依赖

```powershell
cd 'D:\毕业工具冲！'
python -m pip install -r engine/requirements.txt
python -m playwright install chromium
```

AST 提取器需要 Node.js 和 Babel parser：

```powershell
cd engine/js-analysis
npm install
```

当仓库的 `web/node_modules` 已包含 `@babel/parser` 时，辅助程序也会自动回退使用；未安装 Node/Babel 时静态分析将降级为正则提取并在报告中标记。

### 2. 启动受控测试站点

```powershell
python engine/tests/fixtures/site/server.py --port 8765
```

站点包含：直接请求、懒加载、动态 import chunk、标签页、弹窗、搜索、表单校验、创建对象后的详情入口、动态资源路径、后台轮询与失败请求。

### 3. 运行探索与分析

静态配置 `engine/config.example.yaml` 仅包含引擎级参数（不包含 `target` / `auth`），目标地址通过 `--target` 或任务上下文在运行时传入：

```powershell
python -m engine.src.main `
  --config engine/config.example.yaml `
  --target http://127.0.0.1:8765/ `
  --headless
```

默认输出至仓库外层 `runs/<run_id>/`：

```text
run.sqlite                 状态、请求、响应、调用点、证据索引
assets/                    按内容哈希保存的 HTML/JS（文本已脱敏）
evidence/states/           页面观察 JSON 与 DOM 快照
evidence/responses/        脱敏后的响应正文
evidence/semantic/         Babel AST schema v6 语义索引
evidence/model_calls/      每次模型输入与回复（启用模型时）
evidence/callsites.json    静态调用点导出
evidence/requests.json     请求/响应导出
endpoints.json             接口记录、请求变体、证据引用、覆盖范围
object_bindings.json       API → 业务对象/字段绑定
object_bindings.md         对象绑定审阅表
report.md                  中文审阅报告
```

### 4. 允许表单/业务写操作

默认不提交表单、不执行业务修改，仅在明确授权范围内开启：

```powershell
python -m engine.src.main `
  --config engine/config.example.yaml `
  --target http://127.0.0.1:8765/ `
  --headed --allow-form-submit --allow-business-mutations
```

---

## 配置设计：静态引擎配置 vs 运行时任务上下文

`engine/config.example.yaml` 仅保存**引擎级全局配置**：

- `paths`：默认运行目录根路径（`../runs`）
- `browser`：无头模式、视口尺寸、语言、HTTPS 校验等通用浏览器默认值
- `budget`：单次任务最大耗时、最大动作/状态/资产/模型调用上限
- `exploration` & `capture`：探索深度、响应体截断与敏感字段脱敏护栏
- `model`：OpenAI 兼容接口地址、模型名、API Key 环境变量、超时与温度
- `static_analysis`：Node 路径、`js-analysis/index.mjs` 与第三方库排除规则

**目标地址（`target`）与认证会话（`auth`）** 属于任务级输入，不在静态 YAML 中写死，而是由前端任务台 / Agent 在发起任务时作为运行时上下文注入，或通过 CLI 参数临时指定：

| 参数 | 作用 |
| --- | --- |
| `--target URL` | 指定本次任务起始地址，并自动加入允许来源 |
| `--allow-origin URL` | 追加允许来源，可重复 |
| `--storage-state FILE` | 传入 Playwright `storage_state` 会话文件 |
| `--pause-login` | 打开页面后暂停等待人工登录，回车继续 |
| `--run-root DIR` / `--run-id NAME` | 覆盖运行目录根路径与任务目录名 |
| `--headless` / `--headed` | 无界面 / 显示浏览器 |
| `--no-model` / `--no-static` | 禁用模型或 AST 静态分析 |
| `--allow-form-submit` / `--allow-business-mutations` | 授权表单提交 / 业务写操作 |
| `--max-actions` / `--max-seconds` / `--max-states` / `--max-model-calls` | 覆盖单次任务预算 |

---

## 核心分析流水线

### 1. 静态分析与语义索引（`js-analysis/index.mjs` + `src/semantic_index.py`）
- 基于 Babel AST（schema v6）提取 `fetch`/axios/XHR/包装器调用点、词法作用域 `scope_id`/`decl_id`、`early_guards`、条件分支 `guards`、状态赋值与 UI 组件事件绑定。
- 无法静态证明的值保留为占位符并记入 `unresolved`，不做猜测。

### 2. 对象绑定与双向前置条件求解（`src/analyze_prerequisites.py`）
对已有采集目录执行离线双向参数与前置条件求解（`parameter_solver.py`、`precondition_solver.py`、`bidirectional_solver.py`）：

```powershell
python -m engine.src.analyze_prerequisites `
  --run-dir runs/<run_id> `
  --config engine/config.example.yaml `
  --endpoint-id ep_0043 `
  --reindex-semantic
```

输出 `prerequisites.json`、`prerequisites.md` 与 `dependency_graph.json`，包含：
- 参数构造来源与上游依赖链；
- 分支保真的前置状态公式（`AND`/`OR`/`TERNARY`）；
- 5 维 `readiness` 评估与并行 `candidate_routes`。

可选启用有界语义调查 Agent（`--agent`），其所有提案必须通过 `evidence_validator.py` 的 AST/行号/哈希/方向校验后才写入 `semantic_fact_store.py`。

### 3. 通用动态构造与验证插件（`plugins/dynamic_verifier/`）
与 `engine/src` 完全零耦合，读取 `prerequisites.json` 与前端源码资产，按步骤驱动 LLM 补全请求并向目标环境执行真实 HTTP 验证：

```powershell
python -m engine.plugins.dynamic_verifier `
  --prerequisites runs/<run_id>/prerequisites.json `
  --run-dir runs/<run_id> `
  --endpoint-id ep_0043 `
  --base-url http://your-target-host `
  --output-dir results/verify_ep_0043
```

核心能力：
- **领域无关提示词**（`plugins/dynamic_verifier/prompt.md`），零产品提示词；
- **发送前占位符拦截**与**语义失败分类**（权限/绑定/状态/Schema）；
- **带来源追踪的运行时绑定存储**与**跨步骤结构化修复回溯**（`bound_instance` 保护 + 上游失效重建）；
- **完整推理留痕**：实时落盘 `llm_reasoning_trace.json` 与可读版 `llm_reasoning_trace.md`；
- **独立回放脚本**：自动生成零依赖可执行的 `replay_test.py`。

---

## 证据与脱敏

- Cookie、Authorization、Set-Cookie、CSRF、token、password 等请求/响应头与字段自动替换为 `[REDACTED]`；
- 会话凭证与导出报告分离，模型 API Key 通过环境变量注入，不写入报告或日志。

---

## 测试

```powershell
# 全量测试（含受控站点端到端探索、AST 提取、双向求解与动态验证插件）
python -m unittest discover -s engine/tests -p "test_*.py" -v
```

---

## 目录结构

```text
engine/
├── config.example.yaml             引擎级静态配置模板（无 target/auth）
├── requirements.txt                Python 依赖
├── requirements.lock.txt           锁定版本依赖
├── js-analysis/
│   └── index.mjs                   Babel AST 静态提取器（schema v6）
├── prompts/                        核心引擎提示词（static_analyst / interaction_planner / semantic_investigator）
├── plugins/
│   └── dynamic_verifier/           独立通用动态构造与验证插件
│       ├── prompt.md               领域无关通用提示词
│       ├── packet_builder.py       按步骤证据包组装
│       ├── llm_client.py           OpenAI 兼容客户端（保存 reasoning_content）
│       ├── executor.py             HTTP 执行、绑定存储、跨步骤修复与 replay_test.py 生成
│       ├── plugin.py               主循环编排与推理日志落盘
│       └── __main__.py             插件 CLI 入口
├── src/
│   ├── main.py                     探索与采集主 CLI
│   ├── analyze_prerequisites.py    离线前置依赖与双向求解 CLI
│   ├── config.py / util.py         配置加载、脱敏、分类、URL 工具
│   ├── browser.py / explorer.py    Playwright 浏览器会话与状态探索
│   ├── network.py / assets.py      网络监听与前端 JS 资产收集
│   ├── storage.py / merge.py       SQLite 证据库与动静态接口归并
│   ├── static_analysis.py          AST 提取器调度与正则回退
│   ├── semantic_index.py           schema v6 词法/guard/事件语义索引
│   ├── object_binding.py           API → 业务对象/字段绑定
│   ├── static_object_binder.py     基于静态语义的对象角色绑定
│   ├── parameter_solver.py         参数构造与上游来源求解
│   ├── precondition_solver.py      分支保真前置状态公式求解
│   ├── bidirectional_solver.py     双向求解器（readiness 与 candidate_routes）
│   ├── dependency_graph.py         依赖图与反向搜索
│   ├── prerequisite_analysis.py    前置分析编排
│   ├── semantic_agent.py           有界语义调查 Agent
│   ├── semantic_investigator.py    白名单代码查询工具
│   ├── evidence_validator.py       AST/行号/哈希证据校验器
│   ├── semantic_fact_store.py      已校验事实状态库
│   ├── model_client.py             核心引擎模型适配器
│   └── report.py                   JSON / Markdown 报告导出
└── tests/                          单元测试、集成测试与受控站点夹具
```
