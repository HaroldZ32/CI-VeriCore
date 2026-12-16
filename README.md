# CI-VeriCore

**CI-VeriCore** 是面向 Verilog、SystemVerilog 和混合 VHDL 工程的 RTL Lint 引擎。CI 流水线用 `vericore-cli` 批量检查设计，编辑器通过常驻 daemon 查询层次、跳转到定义并接收增量诊断。两种入口共用 Rust 分析内核和 C++20 `libslang` 桥接层。

[下载 v0.1.2](https://github.com/HaroldZ32/CI-VeriCore/releases/tag/v0.1.2) · [SoC 接入指南](docs/USER-GUIDE-LARGE-SOC.md) · [规则目录](docs/RULE-CATALOG.md) · [LSP 与 RPC](docs/LSP-AND-RPC-PROTOCOL.md)

## v0.1.2 更新

- **按工程选择规则**。静态检查默认使用 `LINT_RTL_ENHANCED`，也可以选择 `LINT_RTL`。模块级形式验证通过 `formal` 单独运行 `LINT_FUNCTIONAL_RTL`。在 [`.vericore.toml`](docs/CONFIGURATION-AND-WAIVERS.md) 中按类别或单条规则调整开关和严重度。
- **大工程可在后台分析**。首次建索引、全工程 Lint 和刷新约束默认同步等待。支持[后台任务协议](docs/LSP-AND-RPC-PROTOCOL.md)的客户端可设置 `[analysis]` 下的 `rpc_wait_ms`。设为 `0` 可立即获取任务 ID，分析继续进行。宿主自身的超时仍由宿主控制。
- **编辑时分批接收诊断**。LSP 支持增量文本同步，先返回当前文档的局部诊断，再按文档版本更新完整结果。连续编辑可复用已有分析。

## 从源码跑通示例

在仓库根目录执行以下命令。首次构建需要 Rust 1.99.0、C++20 编译器、CMake 和 Ninja。构建脚本会下载并校验固定版本的 `libslang` v12.2。

```bash
cargo build --release --locked -p vericore-cli
cli=./target/release/vericore-cli
soc=tests/fixtures/soc-smoke
work=$(mktemp -d)

cp "$soc/tech/synth_stdcells.liberty.txt" "$work/cells.lib"
"$cli" libdb-compile --lib "$work/cells.lib" --out "$work/tech.libdb"
"$cli" ci-run --filelist "$soc/chip.f" --libdb "$work/tech.libdb" \
  --sgdc "$soc/constraints/soc.sgdc" --jobs 2 --cache-dir "$work/cache" \
  --json-out "$work/report.json" --sarif-out "$work/report.sarif.json" \
  --summary-md "$work/summary.md"
echo "$work"
```

示例包含嵌套 filelist、库目录、两个工艺单元和 SGDC 约束。使用默认策略时预期得到 `modules=5`、`errors=0` 和 `warnings=3`。最后一行给出报告和缓存所在的临时目录。

## 系统架构

```mermaid
flowchart TB
    batch["CI 流水线 · check / ci-run"] --> db
    editor["编辑器 · LSP / JSON-RPC"] --> db
    db["工作区数据库 · vericore-db<br/>文件分流与增量缓存"]
    db --> sv["Verilog / SV<br/>Slang 沙盒展开"]
    db --> vhdl["VHDL<br/>Rust 解析器"]
    db --> skip["跳过的 IP<br/>保留路径和告警"]
    sv --> design["模块接口与位级连通图"]
    vhdl --> design
    models["工艺库、SGDC、.vcilm"] --> design
    design --> lint["规则检查与根因分析"]
    lint --> out["诊断与豁免<br/>CLI 报告 / LSP 推送"]
    skip --> out
    classDef core fill:#e3f1ff,stroke:#3572a5,color:#102f49
    classDef warn fill:#fff3d6,stroke:#bd7b17,color:#613d0c
    class db,design,out core
    class skip warn
```

图中展示静态 Lint 的数据流。遇到可读的明文定义时，工具使用真实接口检查端口和连接。只有未知模块才需要按文件名或显式配置判断黑盒。详细分流条件见 [SoC 接入指南](docs/USER-GUIDE-LARGE-SOC.md)。

### 分析能力

| 场景 | 使用方式 |
| --- | --- |
| 增量分析 | Tier 0 提供单文件检查。Tier 1 处理模块内部修改。Tier 2 沿模块依赖图传播接口变化。Tier 3 负责异步形式化任务。 |
| 静态 Lint | L1–L3 覆盖风格、位宽、锁存器、驱动、跨层次组合环、时钟与复位。可按根因聚类并查询逻辑锥。 |
| 工艺与约束 | 从 Liberty 提取端口、时序单元角色和组合穿透关系，预编译为 `.libdb`。用 SGDC / SDC 声明时钟、复位、常量模式和黑盒。 |
| 层次化集成 | `.vcilm` 保存子系统接口、位级穿透关系、逻辑深度、时钟复位角色、常量输出与可选豁免。 |
| 混合语言 | 内置 VHDL-2008 解析器提取实体、接口和结构信息。可选用独立的 GHDL 进程或 JSON Worker 补充检查。 |
| 形式化检查 | 使用 `formal` 或 `vericore/analysis/runFormal` 调用可选外部工具，执行 L4 有界检查并导出可用的 VCD 反例。 |
| 报告与基线 | `.vcw.toml` 支持对象级豁免和失效审计。`baseline-diff` 按规则映射比较 SARIF、CSV 或文本报告。 |

## 接入自己的工程

以下示例中的路径和模块名需替换为工程实际值。首次接入可直接运行 `vericore-cli check --filelist chip.f`。如果模块名与加密文件名不一致，优先提供接口模型或通过 SGDC 声明黑盒。`--allow-blackbox` 会放宽**所有**未知模块的检查，也可能掩盖例化名称拼写错误。

静态检查默认采用 `LINT_RTL_ENHANCED`。基础检查用 `--profile LINT_RTL`，模块级功能验证用 `formal --module <模块名> --profile LINT_FUNCTIONAL_RTL`。执行 `vericore-cli rule-list --format toml > project-lint.toml` 可以导出[可编辑的工程策略](docs/CONFIGURATION-AND-WAIVERS.md)，再用 `--config project-lint.toml` 加载。大工程可按需启用 [RPC 后台分析与进度查询](docs/LSP-AND-RPC-PROTOCOL.md#全工程任务与等待时间)。

### 1. 预编译工艺库 `.lib` 为 `.libdb`

```bash
./target/release/vericore-cli libdb-compile \
  --lib-dir /path/to/foundry/libs \
  --out ./cache/tech.libdb
```

### 2. 多核运行全芯片 RTL Lint 并输出 SARIF / JSON / Markdown 摘要

```bash
./target/release/vericore-cli ci-run \
  --filelist /path/to/soc/chip.f \
  --libdb ./cache/tech.libdb \
  --sgdc /path/to/soc/chip.sgdc \
  --top soc_top \
  --jobs 32 \
  --cache-dir ./.vericore/cache \
  --sarif-out ./out/vericore.sarif.json \
  --json-out ./out/vericore.json \
  --summary-md ./out/summary.md
```

### 3. 与外部 Lint 报告比对

```bash
./target/release/vericore-cli baseline-diff \
  --vericore-json ./out/vericore.json \
  --baseline /path/to/baseline/moresimple.rpt \
  --line-window 3 \
  --markdown-out ./out/diff.md \
  --json-out ./out/diff.json
```

### 4. 启动原生 LSP / 远程守护进程

```bash
# 供 VS Code / Neovim / Zed 直接拉起（stdio）
./target/release/vericore-cli lsp --filelist chip.f --libdb tech.libdb --sgdc chip.sgdc

# 在 64 核 Linux 服务器监听 loopback TCP（配合 SSH 隧道本地接入）
./target/release/vericore-cli daemon \
  --tcp 127.0.0.1:9257 \
  --filelist chip.f \
  --libdb tech.libdb \
  --sgdc chip.sgdc
```

### 5. 运行模块级 Tier-3 Auto-Formal 并导出 VCD 反例

```bash
./target/release/vericore-cli formal \
  --filelist chip.f \
  --module u_ctrl_fsm \
  --max-depth 16 \
  --timeout 30 \
  --vcd-dir ./out/formal_vcd \
  --refute-comb-loops \
  --json-out ./out/formal.json
```

### 6. 层次化 `.vcilm` 子系统抽象与顶层集成（`ilm-export`）

```bash
# 子系统签核后导出 .vcilm（含传递性穿透矩阵、时钟复位角色、常量输出与 Block 级 Waiver）
./target/release/vericore-cli ilm-export \
  --filelist subsys/subsys.f \
  --module subsys_top \
  --waivers subsys/subsys.vcw.toml \
  --out ./ilms/subsys_top.vcilm

# 顶层集成直接加载 .vcilm（无需重展开子系统 RTL）并自动晋升 Block->Top Waiver
./target/release/vericore-cli ci-run \
  --filelist top/soc_top.f \
  --vcilm-dir ./ilms \
  --promoted-waivers-out ./out/top_promoted.vcw.toml \
  --json-out ./out/soc_top.json
```

### 7. 验证并打包 Linux x86-64 版本

全量检查还需要 clang-format、clang-tidy 和 cargo-deny。最后的 CPU 兼容性测试使用 qemu-user 提供的 qemu-x86_64。

```bash
bash scripts/gates.sh --job all
bash scripts/package-release.sh --version v0.1.2 --out-dir dist

bash scripts/check-release-x86-64.sh dist/ci-vericore-v0.1.2-linux-x86_64.tar.gz

# 查看全部 108 条内置规则
./target/release/vericore-cli rule-list --format text
```

---

## 文档导航

| 文档 | 内容说明 |
| :--- | :--- |
| [docs/USER-GUIDE-LARGE-SOC.md](docs/USER-GUIDE-LARGE-SOC.md) | **千级文件 SoC + 全套 `.lib` 实战指南**：服务器部署、`.libdb` 预编译、工业 `.f` / `.sgdc` 适配、多核调优、黑盒治理、Tier-3 Auto-Formal 与基线差分对拍全流程 |
| [docs/CONFIGURATION-AND-WAIVERS.md](docs/CONFIGURATION-AND-WAIVERS.md) | `.vericore.toml` 规则策略配置、`.vcw.toml` 对象级 Waiver 语法与 Block 至 Top 晋升、SGDC / SDC 支持子集详解 |
| [docs/RULE-CATALOG.md](docs/RULE-CATALOG.md) | 全部 **108 条内置 L1 / L2 / L3 / L4 规则** 完整手册（规则 ID、分层、默认严重度、Quick Fix 与行业参考标签对照） |
| [docs/LSP-AND-RPC-PROTOCOL.md](docs/LSP-AND-RPC-PROTOCOL.md) | 标准编辑器 LSP 3.17 接入、外挂 Formatter 配置、远程 SSH 守护模式及全部 `vericore/*` JSON-RPC 2.0 接口契约（含异步 `vericore/analysis/runFormal`） |

---

## 开源许可与依赖边界

- 本仓库核心代码采用 **[GNU LGPL v2.1](LICENSE)** 许可。
- Rust / C++ 内核仅链接 permissive 或 LGPL 兼容组件（由 `cargo-deny` 与 `deny.toml` 强门禁审计）。
- 外部工具（Formatter / 可选形式化或混合语言 Worker）均通过独立子进程边界调用。缺少相应工具时，对应功能会降级。
