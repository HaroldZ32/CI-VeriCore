# 策略配置（`.vericore.toml`）、对象级 Waiver（`.vcw.toml`）与 SGDC / SDC 参考

---

## 1. 规则策略配置：`.vericore.toml`

`CI-VeriCore` 支持通过 `--config <path>` 显式指定策略文件；未指定时自动从工程根目录向上查找 `.vericore.toml`（并在 `$HOME` 处安全停止，缺失配置文件属于正常情况而非报错）。

### 完整配置模板

```toml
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

### 如何选择黑盒策略

| 需求 | 配置 | 影响 |
| --- | --- | --- |
| 让缺失模块阻止 CI 通过 | 保持默认的 `allow_unresolved_blackbox = false` | `check` 和 `ci-run` 保留未知模块错误。例外包括显式黑盒和与跳过文件同名的模块。 |
| 只抑制指定名称的未知模块诊断 | 在 TOML 的 `blackboxes` 中列出模块名 | 已存在的明文定义仍参与分析。 |
| 跳过指定模块内部展开 | 在 SGDC 中声明 `blackbox -module PHY_ENC` | 作用于模块边界，源文件仍需要读取。 |
| 首次接入时临时放宽全部未知模块检查 | `--allow-blackbox` 或 `allow_unresolved_blackbox = true` | 未解析引用按 `VC-L3-UNRESOLVED-BBOX` 处理，默认级别为 Warning。 |

这些选项不会消除文件级 `VC-L1-SOURCE-SKIPPED` 告警。若使用 `--fail-on-warning`，请先检查未覆盖的文件清单。需要豁免单个文件时，可从 JSON 报告复制对应的 `ast_fingerprint`。它包含路径信息，工作区路径改变后应重新核对。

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
