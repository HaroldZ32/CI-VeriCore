# 原生 LSP 3.17 与 `vericore/*` JSON-RPC 2.0 协议手册

`CI-VeriCore` 在**单条 JSON-RPC 2.0（标准 `Content-Length` 帧）通道**上同时提供**LSP 3.17 语言服务** 与 **`vericore/*` EDA 深度扩展**，共享同一份热增量内存状态（`VeriCoreDb` + `SymbolIndex` + `DesignGraph`）。

---

## 1. 三种传输与部署模式

### 1.1 标准编辑器模式（`stdio`）
适合 VS Code、Neovim、Zed 等任意 LSP 客户端直接拉起：

```bash
vericore-cli lsp \
  --filelist /path/to/chip.f \
  --libdb /path/to/tech.libdb \
  --sgdc /path/to/chip.sgdc \
  --allow-blackbox
```

### 1.2 本地多客户端共享内存模式（Unix Domain Socket）
适合本地编辑器与可视化看板、原理图/波形插件同时连接同一份热数据库：

```bash
vericore-cli daemon \
  --socket /tmp/vericore.sock \
  --filelist /path/to/chip.f \
  --libdb /path/to/tech.libdb \
  --sgdc /path/to/chip.sgdc \
  --jobs 16 \
  --allow-blackbox
```

### 1.3 远程计算服务器模式（Loopback TCP + SSH 隧道）
在 64/128 核 Linux EDA 服务器上启动常驻进程：

```bash
# 远端 Linux 服务器
vericore-cli daemon \
  --tcp 127.0.0.1:9257 \
  --filelist /proj/soc/chip.f \
  --libdb /proj/soc/tech.libdb \
  --sgdc /proj/soc/soc.sgdc \
  --jobs 32 \
  --allow-blackbox
```

在本地开发机建立 SSH 端口转发：

```bash
ssh -N -L 9257:127.0.0.1:9257 user@eda-server
```

本地前端直接连接 `127.0.0.1:9257` 即可享有远端多核热索引与毫秒级实时增量诊断。

---

## 2. 标准 LSP 3.17 能力清单

增量分析的实现边界和验证方法见[增量分析路线](INCREMENTAL-ROADMAP.md)。

- **文档同步**使用 LSP 增量模式。服务端声明 `textDocumentSync.change = 2`、`openClose = true` 和 `save.includeText = false`。
- **跨工程导航与重构**：`textDocument/definition`、`declaration`、`references`、`rename`（重命名子模块端口时联动更新所有父模块 `.port(...)` 例化点）、`documentSymbol`、`workspace/symbol`。
- **EDA 增强悬停与内联提示**：`textDocument/hover`（展示类型、展开后位宽、Clock/Reset 角色、驱动与负载数）、`textDocument/inlayHint`。
- **抗残缺语法容错补全**：`textDocument/completion`（触发字符 `.` 与 `:`，可在当前行尚未写完时基于缓存 `Lint-ILM` 补全子模块未连端口、包成员与局部信号）。
- **快速修复与生成 Waiver**：`textDocument/codeAction`（支持确定性 Quick Fix 及一键生成对象级 `.vcw.toml` Waiver 片段）。
- **外挂代码格式化（可选）**：`textDocument/formatting` 委托给外部可选子进程 `verible-verilog-format` 或 `slang-format`。发现优先级严格为：**`--formatter` / RPC 显式路径 > `bundled` > `local checkout` > `PATH` > `VERICORE_FORMATTER` 环境变量**。未安装时优雅返回空编辑数组，绝不报错；子进程超时或 `EPIPE` 时安全强杀并降级，绝不拖垮主进程。

---

### 编辑、保存和诊断的时序

1. 打开文件时用 `textDocument/didOpen` 发送全文和版本号。每次 `didChange` 递增版本号。一个通知内的多处 `contentChanges` 按数组顺序应用，每一项的 `range` 基于前一项修改后的文本，行号从 0 开始，列按 UTF-16 码元计数。兼容旧客户端发送的无 `range` 全文替换。
2. 编辑器按 URI 接收 `textDocument/publishDiagnostics`。同一版本可收到多次通知，先显示语法和局部检查，跨模块检查完成后再收到包含局部结果的完整列表。每次用整个数组替换，空数组清除诊断。丢弃早于本地文档版本的推送，同一版本按接收顺序更新。连续编辑时允许跳过中间版本，客户端无需等每次编辑的通知。
3. 保存时发送 `didSave` 即可。若当前版本已在分析，保存会复用该任务。后台完成后可主动推送，客户端无需轮询。关闭时发送 `didClose` 释放缓冲区并清除当前诊断。
4. 悬停、跳转和补全可以在跨模块检查完成前返回。RPC 请求按 `id` 匹配响应。需要工作区完整快照时可调用 `vericore/analysis/getDiagnostics` 或 `vericore/hierarchy/getTree`，它们可能等待最新编辑完成。可以通过标准 `$/cancelRequest` 取消仍在等待的请求。

在第 2 行第 10 列前插入逗号的范围编辑示例如下。

```json
{
  "jsonrpc": "2.0",
  "method": "textDocument/didChange",
  "params": {
    "textDocument": { "uri": "file:///proj/leaf.sv", "version": 7 },
    "contentChanges": [{
      "range": {
        "start": { "line": 1, "character": 9 },
        "end": { "line": 1, "character": 9 }
      },
      "text": ","
    }]
  }
}
```

### 从被跳过的 IP 恢复到明文 Stub

例如 `top.sv` 例化了 `ip`，而 `ip.v` 最初是二进制文件。daemon 保留这个路径，第一次收到同一路径的明文内容后即可进行增量分析。

```mermaid
sequenceDiagram
    participant E as 编辑器
    participant D as daemon
    participant B as 工作区数据库
    E->>D: workspace/buildIndex
    D->>B: 读取 top.sv 和 ip.v
    B-->>D: 记录 ip.v 跳过原因
    D-->>E: 发布文件告警和未解析引用
    E->>D: didChange 提交完整明文 Stub
    D->>B: 解析 ip 并重新展开 top
    B-->>D: 更新模块接口与依赖图
    D-->>E: 刷新 ip.v 和 top.sv 的诊断
```

图中方法名省略了 `vericore/` 或 `textDocument/` 前缀。传入明文的 `didOpen` 或 `didSave` 也可触发恢复。保存事件若未附带文本，服务端优先使用已打开的缓冲区，其次读取磁盘。仅替换磁盘文件且没有编辑器事件时，请主动调用 `vericore/workspace/buildIndex`。

用以下请求检查仍未分析的文件。为便于阅读，示例省略传输帧头。

```json
{
  "jsonrpc": "2.0",
  "id": 19,
  "method": "vericore/analysis/getDiagnostics",
  "params": { "rule_id": "VC-L1-SOURCE-SKIPPED", "include_waived": true }
}
```

`result.total` 给出匹配数量，`result.items[].finding.span.file` 给出路径。有效的 Stub 可消除对应的未解析引用，但仅有接口定义时仍无法检查原 IP 的内部实现。

## 3. `vericore/*` JSON-RPC 2.0 扩展方法参考

### 3.1 工作区与工艺库管理（`vericore/workspace/*`）

| 方法 | 请求参数关键字段 | 返回说明 |
| :--- | :--- | :--- |
| `vericore/workspace/configure` | `root_dir`, `cache_dir`, `filelist`, `source_files`, `vhdl_files`, `include_dirs`, `defines`, `lib_files`, `lib_dirs`, `libdb_files`, `sgdc_files`, `vcilm_files`, `vcilm_dirs`, `top_modules`, `jobs`, `allow_blackbox`, `policy_path`, `waiver_path`, `formatter_bin`, `yosys_bin`, `formal_solver_bin`, `formal_max_depth`, `formal_timeout_sec`, `formal_max_mem_mb`, `formal_artifact_dir`, `formal_on_save`, `vhdl_worker_bin`, `ghdl_bin`, `vhdl_std`, `vhdl_timeout_sec` | `{ "ok": true }` |
| `vericore/workspace/buildIndex` | `{}` | 触发全工程冷/热索引并推送全部文件诊断，返回 `{ total_modules, cache_hits, cache_misses, abstracted_modules, vhdl_entities, vhdl_backend, elapsed_ms, active_findings, waived_findings, clusters, lib_cells, revision }` |
| `vericore/workspace/reloadConstraints` | `policy_path`, `waiver_path`, `sgdc_files` | 热重载策略、Waiver 与 SGDC 约束并重算推送诊断 |
| `vericore/workspace/compileLibdb` | `lib_files`, `lib_dirs`, `output_path` | 编译 `.lib` 为 `.libdb` 并立即加载进当前会话，返回 `{ ok, stats }` |
| `vericore/workspace/exportIlm` | `module`, `output_path`（可选）, `include_waivers`（默认 `true`） | 对已展开子系统合成跨层级 `.vcilm` 抽象模型（含传递性穿透矩阵、时钟复位角色、常量输出、逻辑深度与内嵌 Waiver）并可选落盘，返回 `{ ok, module_name, output_path, ports, feedthroughs, clock_reset_roles, const_outputs, embedded_waivers, abstracted_module_count, max_internal_comb_depth, interface_hash, summary_hash }` |
| `vericore/workspace/toolchainStatus` | `{}` | 汇报可选外挂工具（Formatter / Formal Worker + `formal_detail` / VHDL Worker + `vhdl_detail`）发现来源与可用状态（严格按 `explicit > bundled > local checkout > PATH > env`） |

### 3.2 层次结构与符号拓扑（`vericore/hierarchy/*`）

| 方法 | 请求参数关键字段 | 返回说明 |
| :--- | :--- | :--- |
| `vericore/hierarchy/getTree` | `module`（可选过滤） | 返回模块层次树、文件路径、直接子模块列表与当前活跃告警计数 |
| `vericore/hierarchy/getIlmSummary` | `module` | 返回指定模块的 `LintIlm`（端口、位级穿透矩阵、时钟复位角色、常量输出） |
| `vericore/hierarchy/resolveSymbol` | `hier_path`（如 `"soc_top.u_alu.res_o"`） | 返回目标对象源码 `span` 以及在位级图上的全部 `drivers` 与 `loads` 边 |

### 3.3 深度分析、根因折叠与逻辑锥（`vericore/analysis/*`）

| 方法 | 请求参数关键字段 | 返回说明 |
| :--- | :--- | :--- |
| `vericore/analysis/getDiagnostics` | `include_waived`, `rule_id`, `hier_prefix`, `offset`, `limit` | 分页拉取诊断列表（适配大规模工程虚拟滚动表格） |
| `vericore/analysis/getRootCauseClusters` | `{}` | 返回 Graph-RCA 折叠后的全部 `RootCauseCluster`（含根因诊断索引、衍生索引与波及模块） |
| `vericore/analysis/getConeOfInfluence` | `hier_path`, `direction` (`"fanin"`/`"fanout"`/`"both"`/`"loop"`), `max_depth`, `max_nodes` | 返回带源码 `SourceSpan` 的轻量化局部逻辑锥 `{ anchor, direction, nodes, edges }`，供外部原理图或 LLM 插件消费 |
| `vericore/analysis/runFormal` | `module`（派发任务）或 `job_id`（轮询结果）或 `list_jobs: true`；可选 `wait`, `refute_comb_loops`, `max_depth`, `timeout_sec`, `max_mem_mb`, `artifact_dir` | 默认后台异步非阻塞派发 Tier-3 Auto-Formal（零卡顿主线程），返回 `{ job_id, module_name, state, report }`；`report` 含自动合成属性、FSM 报告、静态 L3 假环证伪（`refutations`）、`VC-L4-*` 告警与 Surfer/GTKWave 可加载的 `vcd_artifacts`（含 `vcd_path`、`trigger_cycle`、`key_signals`）；外部工具缺失时优雅返回 `degraded_tool_missing` |
| `vericore/analysis/exportSarif` | `output_path`（可选，省略则直接返回 JSON） | 导出含 `cluster_id`、`ast_fingerprint` 与 `suppressions` 的 SARIF 2.1.0 报告 |

### 3.4 对象级 Waiver 治理（`vericore/waiver/*`）

| 方法 | 请求参数关键字段 | 返回说明 |
| :--- | :--- | :--- |
| `vericore/waiver/list` | `{}` | 列出已加载 Waiver 及各自实时 `hit_count` |
| `vericore/waiver/add` | `id`, `rule_id`, `hier_path`, `signal`, `ast_fingerprint`, `author`, `reason`, `ticket` | 原子写入 `.vcw.toml` 并实时重算活跃计数 |
| `vericore/waiver/remove` | `id` | 移除指定 Waiver 并重算 |
| `vericore/waiver/audit` | `{}` | 返回 `WaiverAuditReport`（含 `stale_waivers` 失效列表） |
| `vericore/waiver/promote` | `prefix`, `output_path`（可选） | 幂等晋升层次前缀并可选落盘 |
