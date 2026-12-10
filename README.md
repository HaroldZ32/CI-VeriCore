# CI-VeriCore

**CI-VeriCore** 是一个面向 SystemVerilog / Verilog RTL 工程的**无头（Headless）、多核并行、可实时增量重构**的 **RTL Lint + 原生 LSP 3.17 核心引擎**（Rust 主引擎 + 极薄 C++20 `libslang` 桥接，核心安全代码启用 `#![forbid(unsafe_code)]`）。

它既可以作为零 License 核数限制的高吞吐批处理 CLI（`vericore-cli`）运行在 Linux 计算服务器上分析上千文件的完整 SoC 与工艺库 `.lib`，也可以作为常驻增量守护进程（`vericore-cli daemon` / `vericore-cli lsp`）在单条 JSON-RPC 2.0 通道上同时服务标准编辑器（VS Code / Neovim / Zed）与外部 EDA 平台。

---

## 核心特性

- **四级实时增量与异步形式化架构（Tier 0 / Tier 1 / Tier 2 / Tier 3）**：
  - 通过 **Module Stub 沙盒局部展开** 与落盘 **`Lint-ILM` 接口穿透缓存**，常规模块 Body 修改仅重展开单个模块（100 模块基准下实测 Tier 1 P95 低于 **1 ms**，远优于 150 ms 交互预算），修改端口/参数/`package` 时沿 `Module DAG` 仅重算最小脏锥。
  - 冷启动支持基于 `std::thread::scope` 的多核并发解析与拓扑波次并行展开（`--jobs` 自动吃满本机 CPU 核数）。
  - **Tier 3 进程隔离异步 Auto-Formal（`vericore-formal`）**：独立沙盒目录 + 严格超时/内存（`max_mem_mb`）熔断 + 进程树强杀，支持 `yosys` (`yosys-slang`) → `BTOR2`/`SMT2` → `rIC3`/`btormc`/`bitwuzla`/`yosys-smtbmc`/`z3`；自动合成动态 OOB、除零/溢出、`unique`/`priority`/`full_case`/`parallel_case`、三态竞争、死分支与 FSM 不可达/死锁验证，输出 Surfer/GTKWave 可加载 `.vcd` 反例并支持静态 L3 假组合环有界证伪去噪；外部工具缺失时优雅降级。
- **68 条内置 L1 / L2 / L3 / L4 高价值 RTL 规则**：
  - 覆盖表达式与位宽安全、过程块/锁存器/`case` 规范、驱动与连通性、可综合风格、**跨层次位级组合环（同向量异位切片 0 误报）**、**时钟/复位结构卫生**（ICG 识别 vs RTL 门控时钟、行波时钟、时钟/复位作数据、异步复位毛刺、极性冲突）、X 态传播与前后仿一致性。
  - 每条规则附带行业标准参考标签（`ref_tags`），内置 `baseline-diff` 命令一键完成与外部基线报告（SARIF 2.1.0 / CSV / 表格文本）的 Precision / Recall 差分对拍。
- **完整 Liberty `.lib` 工艺库感知与 `.libdb` 预编译缓存**：
  - 纯 Rust 流式跳过 `timing` / `internal_power` / `leakage_power` / `pg_pin` 大表，高速提取标准单元、ICG 时钟门控、触发器/锁存器、三态缓冲、Tie 单元、IO Pad 与 SRAM 宏的端口/总线位宽、时钟复位角色与组合穿透关系；一键编译为 `.libdb` 实现毫秒级冷加载。
- **工业级 Filelist 与 SGDC / SDC 约束引擎**：
  - 原生支持递归 `-f` / `-F`（带循环保护）、`$ENV_VAR` / `${VAR}` 展开、`+incdir+`、`+define+`、`-v`、`-y` + `+libext+`、`--top` 及常见仿真器标志容错。
  - 支持 `current_design`、`clock`、`create_clock`、`reset`、`set_case_analysis`（自动剪枝 DFT/Scan Mux 假组合环）、`quasi_static`、`blackbox` / `stop`、`abstract_port`；自动优雅跳过无关的 CDC/UPF 约束命令。
- **确定性 Graph-RCA 与局部逻辑锥导出**：
  - 沿位级连通图自动将级联衍生违规折叠到上游根因集群（`RootCauseCluster`），并支持按需导出带源码行号锚点的局部逻辑锥（`vericore/analysis/getConeOfInfluence`）。
- **对象级外部 Waiver（`.vcw.toml`）**：
  - 基于 `HierPath` 通配符与行号无关的 `ast_fingerprint` 匹配，增删注释和空行不漂移；支持 Block 至 Top 层次前缀一键晋升（`--promote-prefix`）与失效 Waiver 审计（`waiver-audit --fail-on-stale`）。
- **亿门级层次化抽象流（`.vcilm` / `lint_abstract`）与可选隔离 VHDL 支持**：
  - `vericore-cli ilm-export` 对已签核子系统自动计算跨多级子模块的传递性位级穿透矩阵、逻辑深度权重、时钟/复位角色与常量输出并封装为自校验 `.vcilm`（内置 Block 级 Waiver）；顶层集成通过 `--vcilm` / `--vcilm-dir` 直接加载，**免去子系统 RTL 重复展开**且跨边界组合环/端口/常量/时钟复位检查零丢失，同时按实例化路径自动完成 Block→Top Waiver 批量晋升。
  - `filelist` 自动按语言路由 `.v`/`.sv` 与 `.vhd`/`.vhdl`；内置纯 Rust 零 GPL 链接的 VHDL-2008 接口与结构提取器（`vericore-vhdl`）自动生成 SV Stub 与 `LintIlm` 支持混合语言跨边界位宽/组合环检查，并可选通过独立沙盒进程隔离调用外部 `ghdl` 或自定义 JSON Worker（严格保持 `cargo-deny` 0 GPL 链接）。
- **自动化可重定位发布与极简动态库闭包**：
  - 抗残缺语法 <5 ms 容错补全、跨模块跳转/引用/端口联动重命名、EDA 增强悬停与 Inlay Hints、外挂 Formatter（`verible-verilog-format` / `slang-format`）优雅降级。
  - `scripts/package-release.sh` 与 `.github/workflows/release.yml` 一键构建 `$ORIGIN/../lib` 可重定位 Release 包、强审计 `scripts/check-ldd-closure.sh` 最小动态库闭包、生成 SHA-256 校验文件与 `AC-MATRIX.md` 验收证据，无缝部署进外部 Platform 运行时。

---

## 系统架构

```mermaid
flowchart TD
    Caller["CI 流水线 / 标准编辑器 / 外部 EDA 平台"]
    CLI["vericore-cli (ci-run / ilm-export / formal / libdb-compile / baseline-diff / waiver-audit)"]
    RPC["vericore-rpc (统一 LSP 3.17 + vericore/* over stdio / TCP / Unix Socket)"]

    Caller --> CLI
    Caller --> RPC

    subgraph Core["CI-VeriCore Workspace (Rust, #![forbid(unsafe_code)])"]
        DB["vericore-db (混合语言 Filelist / 多核波次并行 / Module DAG / .vcilm 与 Lint-ILM)"]
        LSP["vericore-lsp (符号索引 / 容错补全 / 跨模块重命名 / 外挂 Formatter)"]
        GRAPH["vericore-graph (位级连通图 / Tarjan CombLoop / 时钟复位卫生 / .vcilm 合成)"]
        RULES["vericore-rules (68 条 L1/L2/L3/L4 规则 / .vericore.toml 策略)"]
        FORMAL["vericore-formal (进程隔离 Tier-3 Auto-Formal / FSM / 假环证伪 / VCD)"]
        WAIVER["vericore-waiver (.vcw.toml 对象级 Waiver / Block->Top 晋升 / Stale 审计)"]
        RCA["vericore-rca (确定性 Graph-RCA 根因折叠 / Cone-of-Influence)"]
        LIBDB["vericore-libdb (流式 Liberty .lib 解析 / .libdb 缓存)"]
        SGDC["vericore-sgdc (SGDC / SDC 约束与 set_case_analysis)"]
        VHDL["vericore-vhdl (零 GPL 内置 VHDL-2008 抽取 / 可选隔离 ghdl 子进程)"]
        IR["vericore-ir (SourceSpan / HierPath / ModuleIr / LintIlm / VcIlmArchive)"]
        BRIDGE["vericore-slang-bridge (薄 C++20 libslang cxx FFI 沙盒)"]
    end

    CLI --> DB
    CLI --> RULES
    CLI --> FORMAL
    CLI --> WAIVER
    CLI --> RCA
    RPC --> DB
    RPC --> LSP
    RPC --> RULES
    RPC --> FORMAL
    RPC --> WAIVER
    RPC --> RCA
    FORMAL --> RULES
    FORMAL --> SGDC
    DB --> LIBDB
    DB --> SGDC
    DB --> VHDL
    DB --> BRIDGE
    VHDL --> IR
    GRAPH --> IR
    GRAPH --> LIBDB
    GRAPH --> SGDC
    RULES --> GRAPH
    RCA --> GRAPH
    BRIDGE --> IR
```

---

## 快速构建与验证

### 环境前提
- Rust 工具链：按 [rust-toolchain.toml](rust-toolchain.toml) 锁定（`1.99.0`）
- C++20 编译器、CMake、Ninja（用于自动编译 `scripts/versions.env` 中 SHA-256 锁定的 `libslang` v12.2）

### 构建 Release 单二进制

```bash
# 构建优化后的无头二进制（首次运行将自动拉取并校验 pinned libslang）
cargo build --release -p vericore-cli

# 验证最小动态库闭包（确认无杂散宿主 .so 依赖）
bash scripts/check-ldd-closure.sh target/release/vericore-cli
```

### 运行全套本地质量门禁

```bash
bash scripts/gates.sh --job all
```

---

## 5 分钟快速上手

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
  --allow-blackbox \
  --cache-dir ./.vericore/cache \
  --sarif-out ./out/vericore.sarif.json \
  --json-out ./out/vericore.json \
  --summary-md ./out/summary.md
```

### 3. 与外部基线 Lint 报告一键差分对拍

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
  --sgdc chip.sgdc \
  --allow-blackbox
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

### 7. 构建可重定位 Release 包并查看全部 68 条内置规则

```bash
# 构建可重定位 Release 包 + LDD 闭包审计 + SHA-256 + AC-MATRIX.md
bash scripts/package-release.sh --version v0.1.0 --out-dir dist

# 查看全部 68 条内置规则
./target/release/vericore-cli rule-list --format text
```

---

## 完整文档导航

| 文档 | 内容说明 |
| :--- | :--- |
| [docs/USER-GUIDE-LARGE-SOC.md](docs/USER-GUIDE-LARGE-SOC.md) | **千级文件 SoC + 全套 `.lib` 实战指南**：服务器部署、`.libdb` 预编译、工业 `.f` / `.sgdc` 适配、多核调优、黑盒治理、Tier-3 Auto-Formal 与基线差分对拍全流程 |
| [docs/CONFIGURATION-AND-WAIVERS.md](docs/CONFIGURATION-AND-WAIVERS.md) | `.vericore.toml` 规则策略配置、`.vcw.toml` 对象级 Waiver 语法与 Block 至 Top 晋升、SGDC / SDC 支持子集详解 |
| [docs/RULE-CATALOG.md](docs/RULE-CATALOG.md) | 全部 **68 条内置 L1 / L2 / L3 / L4 规则** 完整手册（规则 ID、分层、默认严重度、Quick Fix 与行业参考标签对照） |
| [docs/LSP-AND-RPC-PROTOCOL.md](docs/LSP-AND-RPC-PROTOCOL.md) | 标准编辑器 LSP 3.17 接入、外挂 Formatter 配置、远程 SSH 守护模式及全部 `vericore/*` JSON-RPC 2.0 接口契约（含异步 `vericore/analysis/runFormal`） |

---

## 开源许可与依赖边界

- 本仓库核心代码采用 **[GNU LGPL v2.1](LICENSE)** 许可。
- Rust / C++ 内核仅链接 permissive 或 LGPL 兼容组件（由 `cargo-deny` 与 `deny.toml` 强门禁审计）。
- 外部工具（Formatter / 可选形式化或混合语言 Worker）均通过独立子进程边界调用，零传染且缺失时优雅降级。
