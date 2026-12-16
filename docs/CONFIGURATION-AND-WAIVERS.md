# 策略配置（`.vericore.toml`）、对象级 Waiver（`.vcw.toml`）与 SGDC / SDC 参考

---

## 1. 规则策略配置：`.vericore.toml`

### 选择内置规则集

| 规则集 | 默认范围 | 执行入口 |
| --- | --- | --- |
| `LINT_RTL` | L1、L2 共 85 条，覆盖文件、模块、位宽、过程逻辑等检查 | `check`、`ci-run`、工作区索引与全量 Lint |
| `LINT_RTL_ENHANCED` | L1 至 L3 共 100 条，加入跨层连通性、工艺库、时钟及复位检查 | 同上，静态检查默认采用这套规则 |
| `LINT_FUNCTIONAL_RTL` | L4 共 8 条，覆盖越界、除零、溢出、分支和 FSM 等自动形式验证 | `formal --module` 或 `vericore/analysis/runFormal` |

规则集按层级选取规则，新增规则自动归入所属层级。静态 Lint 不启动求解器。执行 `formal` 或 `runFormal` 时自动选择功能验证规则集，并沿用同一份工程配置的 L4 开关和严重度。未安装可选工具时，请检查报告的工具状态，未求解的属性不代表验证通过。使用功能验证策略的 RPC 工作区可以先调用 `buildIndex` 准备模块数据，再显式请求 `runFormal`。

```bash
vericore-cli rule-list --profile LINT_RTL_ENHANCED --format toml > project-lint.toml
vericore-cli rule-list --config project-lint.toml --format json
vericore-cli check --filelist chip.f --config project-lint.toml --rule VC-L2-INFER-LATCH=error
vericore-cli ci-run --filelist chip.f --profile LINT_RTL --rule VC-L1-LINE-STYLE=off
vericore-cli formal --filelist chip.f --module alu --profile LINT_FUNCTIONAL_RTL --timeout 120
```

`rule-list` 列出整个目录，`enabled` 和 `severity` 显示当前生效值，JSON 还保留 `default_severity`。TOML 输出包含当前策略和可取消注释的单条规则示例。请输出到新文件，避免重定向清空正在读取的配置。

### 解读模块级 Formal 报告

- `formal` 和 `runFormal` 使用当前模块的源文件目录、工程 include 目录和宏定义。工作副本按周期建模，忽略形如 `q <= #1 d;` 的整数非阻塞赋值延时并在 `notes` 中记录数量。其他时序控制仍由前端检查。
- 自动生成的属性仅覆盖所选模块。检查 `synthesized_properties` 和各项 `results[].verdict`。零条属性表示本次没有可求解的目标，顶层的 `completed` 不代表子模块均通过。
- 使用 rIC3 1.5 的 `check` 接口时，断言和覆盖目标按名称分别求解，共享求解超时。断言存在反例时返回 `falsified`，覆盖目标可达时返回 `proved`。求解器返回 `UNKNOWN` 时，该项保留为 `unknown_timeout`，不能据此判定分支不可达。
- 前端或求解器执行错误时，报告状态为 `error`，RPC 任务状态为 `failed`，CLI 写完报告后以非零状态退出。缺少可选工具时仍返回 `degraded_tool_missing`。如需让已检出的功能问题导致 CLI 失败，传入 `--fail-on-finding`。

### 加载与覆盖

- `--config` 或工作区 `policy_path` 显式指定文件。省略时从文件列表所在目录、RPC 工程根目录或 `rule-list` 的当前目录向上查找最近的 `.vericore.toml`，到达用户主目录时停止。缺失自动发现的配置时使用默认策略。显式路径无法读取、字段拼错、规则 ID 未知或严重度无效时会报告错误。
- `--profile` 替换文件中的基础规则集，保留工程覆盖。开关和严重度各自按优先级解析，从高到低为 `--rule`、`[rules.ID]`、`[categories.类别]`、分层开关与规则集默认值。单独指定文件中的 `severity` 不会打开已禁用的规则。显式 `enabled = true` 可以把某条 L3 规则加入 `LINT_RTL`。
- `--rule` 可以重复使用，作用于本次运行。值可为 `on`、`off`、`error`、`warning`、`info`、`hint`，设置严重度会同时启用该规则。静态与形式验证入口各自只执行所属引擎的规则。
- 类别可选 `ExpressionWidth`、`ProceduralCase`、`ConnectivityDrivers`、`SynthesisStyle`、`HierarchyNetlist`、`ClockResetHygiene`、`XPropConsistency`、`FormalFunctional`。局部实例例外建议使用下文的 Waiver。
- `VC-L1-SYNTAX-ERR` 与 `VC-L1-SOURCE-SKIPPED` 是独立的前端和输入覆盖诊断。只能用单条规则设置覆盖。关闭或降级可能让有语法错误或缺失源码的工程通过 CI。

### 工程配置示例

```toml
profile = "LINT_RTL_ENHANCED"

# 分层总开关（均默认 true）
enable_l1 = true   # 词法 / 语法 / 风格 / 可综合 hygiene
enable_l2 = true   # 单模块展开 / Slang DFA / 位宽 / 锁存器 / X 态检查
enable_l3 = true   # 跨模块位级连通图 / CombLoop / 时钟复位卫生 / .libdb 检查
enable_l4 = true   # 形式化规则，任务通过 formal 或 runFormal 单独启动

# 组合逻辑深度告警阈值（规则 VC-L3-LOGIC-DEPTH，默认 32）
max_logic_depth = 32

# 遇到未知模块时是否降级为 VC-L3-UNRESOLVED-BBOX 告警而非阻断错误（默认 false）
allow_unresolved_blackbox = false

# 抑制指定模块的未解析引用诊断。要跳过模块内部展开，请使用 SGDC。
blackboxes = [
  "PLL_ANALOG_MACRO",
  "SERDES_PHY_ENC",
]

[analysis]
# 仅在支持后台任务的 RPC 客户端中启用。省略时同步等待完成。
# rpc_wait_ms = 1000

[categories.ExpressionWidth]
severity = "warning"

[rules.VC-L2-WIDTH-TRUNC]
severity = "error"

[style]
max_line_length = 120
forbid_tabs = true
forbid_trailing_whitespace = true
check_module_snake_case = true
check_param_upper_snake = true

# 按规则 ID 精细覆写开关与严重度（error / warning / info / hint）
[rules."VC-L1-LINE-STYLE"]
enabled = false

[rules."VC-L2-INFER-LATCH"]
enabled = true
severity = "error"

[rules."VC-L3-FLOP-NO-RESET"]
enabled = true
severity = "warning"
```

---

### 长时间运行的检查

`check` 和 `ci-run` 默认等待全工程分析结束。首次建索引、全工程 Lint 和策略刷新可以配置 [RPC 后台任务](LSP-AND-RPC-PROTOCOL.md#全工程任务与等待时间)。`rpc_wait_ms` 仅控制首次响应的等待时间，任务继续运行。外部工具有各自的进程限制，例如 `formal --timeout` 的单位为秒。

### 如何选择黑盒策略

| 需求 | 配置 | 影响 |
| --- | --- | --- |
| 让缺失模块阻止 CI 通过 | 保持默认的 `allow_unresolved_blackbox = false` | `check` 和 `ci-run` 保留未知模块错误。例外包括显式黑盒和与跳过文件同名的模块。 |
| 只抑制指定名称的未知模块诊断 | 在 TOML 的 `blackboxes` 中列出模块名 | 已存在的明文定义仍参与分析。 |
| 跳过指定模块内部展开 | 在 SGDC 中声明 `blackbox -module PHY_ENC` | 作用于模块边界，源文件仍需要读取。 |
| 首次接入时临时放宽全部未知模块检查 | `--allow-blackbox` 或 `allow_unresolved_blackbox = true` | 未解析引用按 `VC-L3-UNRESOLVED-BBOX` 处理，默认级别为 Warning。 |

上述黑盒选项不会消除文件级 `VC-L1-SOURCE-SKIPPED` 告警。若使用 `--fail-on-warning`，请先检查未覆盖的文件清单。需要豁免单个文件时，可从 JSON 报告复制对应的 `ast_fingerprint`。它包含路径信息，工作区路径改变后应重新核对。

## 2. 对象级外部 Waiver：`.vcw.toml`

传统基于行号的 Waiver 在 RTL 增删空行或注释后即大面积失效。`CI-VeriCore` 强制采用**对象锚定（Object-Anchored）Waiver**，匹配维度为：

1. `rule_id`（必填，精确匹配规则 ID）
2. `hier_path`（可选，支持 `*`、`?` 与跨层级 `**` 通配符）
3. `signal`（可选，支持通配符）
4. `ast_fingerprint`（可选，16 位十六进制行号无关摘要，自动剔除注释与多余空白）

### 完整 `.vcw.toml` 示例

```toml
schema_version = 1

[[waiver]]
id = "WVR-ALU-001"
rule_id = "VC-L2-WIDTH-TRUNC"
hier_path = "alu_core.res_o"
signal = "res_o"
ast_fingerprint = "9f4b21c8a30e71d2"
author = "rtl-owner"
reason = "Intentional lower-16-bit slice verified by unit test"
ticket = "ASIC-1042"

[[waiver]]
id = "WVR-IP-002"
rule_id = "VC-L2-UNUSED-PORT"
hier_path = "soc_top.u_legacy_ip.**"
author = "soc-integ"
reason = "Third-party wrapper spare tie-off ports"
```

### Waiver 审计与 Block 至 Top 晋升

```bash
# 审计失效（Stale）Waiver：如果某条 Waiver 命中次数为 0，--fail-on-stale 返回非零退出码
./vericore-cli waiver-audit \
  --filelist chip.f \
  --libdb tech.libdb \
  --sgdc chip.sgdc \
  --waivers block_alu.vcw.toml \
  --fail-on-stale

# Block 级 Waiver 一键晋升到 SoC 顶层（幂等追加层次前缀，不重复叠加）
./vericore-cli waiver-audit \
  --filelist chip.f \
  --waivers block_alu.vcw.toml \
  --promote-prefix soc_top.u_cpu_sub \
  --out soc_top_alu.vcw.toml
```

---

## 3. SGDC / SDC 约束支持子集

`vericore-sgdc` 同时兼容标准 SGDC 语法与常用 SDC Tcl 语法（支持 `#` / `//` 注释、`\` 续行符、引号/花括号列表以及 `[get_ports ...]` / `[get_pins ...]` / `[get_nets ...]`），并自动静默忽略无关命令（如 CDC / UPF / 时序例外）。

| 命令 | 语法示例 | 在 `CI-VeriCore` 中的作用 |
| :--- | :--- | :--- |
| `current_design` | `current_design soc_top` | 设定默认顶层模块（与 `--top` 协同） |
| `clock` | `clock -name clk_sys -period 2.0` | 将信号标记为显式时钟根（豁免行波/门控误报，激活 `ClockAsData` 等追踪） |
| `create_clock` | `create_clock -name clk_a -period 5.0 [get_ports clk_a]` | SDC 格式显式时钟声明 |
| `reset` | `reset -name rst_n -value 0` / `reset -name rst_s -value 1 -sync` | 声明同步/异步复位根及有效电平，驱动复位卫生与极性一致性检查 |
| `set_case_analysis` | `set_case_analysis -name scan_mode -value 0` 或 `set_case_analysis 0 [get_ports scan_mode]` | **核心去噪能力**：在位级连通图中对常量选择的三元 Mux 与与门进行分支剪枝，消除 DFT/Scan 假组合环与假复位毛刺 |
| `quasi_static` | `quasi_static -name cfg_mode` | 标记准静态配置信号 |
| `blackbox` / `stop` | `blackbox -module PLL_ANALOG` / `stop -module PHY_ENC` | 声明黑盒模块，跳过内部展开并抑制 `UnknownModule` / `VC-L3-UNRESOLVED-BBOX` |
| `abstract_port` | `abstract_port -ports "dbg_o" -module soc_top -clock clk_sys` | 记录抽象端口边界元数据 |
