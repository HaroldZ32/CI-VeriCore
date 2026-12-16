# 大规模 SoC 工程（千级文件 + 全套 `.lib`）实战与基线对拍指南

本指南面向实际芯片工程落地场景——当你拥有**上千个 SystemVerilog / Verilog 文件、多层嵌套 `.f` 文件列表、完整工艺标准单元/SRAM `.lib` 库与 `.sgdc`/`.sdc` 约束**，并希望在 Linux 计算服务器上跑通 `CI-VeriCore`、与现有商业基线报告做系统化差分比对时，请按本手册逐步操作。

---

## 1. 部署到 Linux EDA 服务器

### 1.1 下载与校验

从 [v0.1.2 发布页](https://github.com/HaroldZ32/CI-VeriCore/releases/tag/v0.1.2) 下载 Linux x86-64 压缩包和同名 `.sha256` 文件，在下载目录运行以下命令。后续示例假设已经把解压目录下的 `bin` 加入 `PATH`。

```bash
pkg=ci-vericore-v0.1.2-linux-x86_64
sha256sum -c "$pkg.tar.gz.sha256" && tar -xzf "$pkg.tar.gz"
export PATH="$PWD/$pkg/bin:$PATH"
cat "$pkg/MANIFEST.txt"
vericore-cli --help
vericore-cli rule-list --format text
```

### 1.2 核对 CPU 和系统运行库

发布包的 `MANIFEST.txt` 应包含 `version=v0.1.2` 和 `isa=x86-64-baseline`。Rust、C++ 桥接层和 libslang 均按基线指令集构建。发布工作流用 QEMU 关闭 AVX 等扩展后运行帮助命令和最小 RTL 检查。

如果启动时提示缺少 `GLIBC_*` 或 `GLIBCXX_*`，请用 `ldd "$pkg/bin/vericore-cli"` 核对动态库，并使用兼容的容器或平台运行时。CPU 兼容性与系统库版本需要分别确认。自行打包时请使用第 7.3 节的脚本，`--skip-build` 会把指令集标记为 `unverified`。

---

## 2. 第一步：将全套工艺 `.lib` 预编译为 `.libdb`

真实的 SoC RTL 中普遍直接例化了工艺厂标准单元（如 `CKLNQD*` ICG 时钟门控、`DFCNQD*` 同步器触发器、IO Pad、SRAM 编译器宏）。如果不加载 `.lib`，解析器会把这些单元视为未知模块导致误报或展开中断。

### 2.1 批量编译整个工艺库目录
`vericore-libdb` 采用流式字节跳过解析器，会跳过 NLDM/CCS `timing()`、`internal_power()`、`leakage_power()` 大表以及 `pg_pin()` 电源地引脚，仅保留 Lint 必需的端口/总线位宽、方向、时钟/复位属性、ICG 标识、`three_state`、`dont_use` 与组合穿透关系：

```bash
vericore-cli libdb-compile \
  --lib-dir /proj/pdk/stdcell/lib \
  --lib-dir /proj/pdk/sram/lib \
  --lib /proj/pdk/io/io_pad_tt.lib \
  --out ./vericore_work/tech.libdb
```

成功输出示例：

```text
libdb-compile: libraries=14 cells=3842 icgs=28 seq_ffs=612 macros=19 dont_use=145 elapsed_ms=412.500 out=./vericore_work/tech.libdb
```

默认生成的 `.libdb` 仍为 JSON，适合与旧版工具共用。给上面的 `libdb-compile` 命令加上 `--binary` 可生成带版本标识的紧凑二进制文件。新版 `--libdb` 会自动识别两种格式，无需修改分析命令。二进制加载会解码到内存，尚未使用内存映射。旧版工具需要继续使用 JSON 文件。

> **提示（压缩 `.lib.gz` 文件）**：如果工艺目录中存在 `.lib.gz` 文件，`libdb-compile` 会自动安全跳过并在 stderr 给出数量提示而不会中断。建议先在临时目录用 `gunzip -k *.lib.gz` 解压后再编译一次 `.libdb`，之后日常运行只需加载编译好的单文件 `tech.libdb`（毫秒级加载）。

> **提示（PG 电源引脚与 `inout` 端口）**：`vericore-libdb` 已自动过滤 `pg_pin(...)` 与 `direction : internal` 引脚，不会因为 RTL 例化未连 `VDD`/`VSS` 而误报 `VC-L2-UNCONNECTED-PORT`；双向 Pad 引脚会自动生成合法的 `inout wire` Stub。

---

## 3. 第二步：准备 Filelist（`.f`）与约束（`.sgdc` / `.sdc`）

### 3.1 工业级 Filelist 支持清单
你可以直接复用现有的仿真/综合/Lint `.f` 文件，无需手动摊平。`vericore-db` 内置的 filelist 解析器原生支持：
- 递归包含：`-f sub.f` 与 `-F sub/rel.f`（`-F` 相对子 `.f` 目录解析，自动防循环引用）
- 环境变量展开：`$PROJ_ROOT/rtl/alu.sv`、`${IP_HOME}/inc`、`~/...`
- 头文件路径与宏定义：`+incdir+dir1+dir2`、`-I dir`、`+define+SYNTHESIS+WIDTH=32`、`-D MACRO`
- 行为库文件与目录：`-v cell_models.v`、`-y /path/to/lib_dir` 配合 `+libext+.v+.sv`
- 顶层指定：`-top soc_top` / `--top soc_top`
- 注释与仿真器标志容错：支持 `/* ... */`、`//`、`#` 行内与整行注释；自动安全忽略 `-sv`、`-sverilog`、`+v2k`、`-timescale=...`、`-work ...` 等常见仿真器参数。

> **检查环境变量**：执行前确保 `.f` 中引用的 `$PROJ_ROOT` 等环境变量已在当前 Shell `export`。

#### 与 SpyGlass 共用含加密 IP 的 filelist

```mermaid
flowchart TB
    source["Verilog / SV 源文件"] --> read{"读取成功？"}
    read -->|否| fail["报告路径和 I/O 错误<br/>构建失败"]
    read -->|是| kind{"是否符合跳过条件？"}
    kind -->|否| parse["交给 Slang 解析<br/>保留语法错误"]
    kind -->|是| skip["VC-L1-SOURCE-SKIPPED<br/>标记未分析的文件"]
    parse --> link["结合接口模型和约束<br/>检查模块引用"]
    skip --> link
    classDef warn fill:#fff3d6,stroke:#bd7b17,color:#613d0c
    classDef err fill:#ffe9e5,stroke:#b94c3c,color:#752820
    classDef core fill:#e3f1ff,stroke:#3572a5,color:#102f49
    class skip warn
    class fail err
    class link core
```

加密 IP 可以保留在原来的 `.f` 中，包括嵌套列表、`-v` 和 `-y` 引入的 Verilog / SystemVerilog 源文件。遇到非法 UTF-8、NUL、密集二进制控制字符，或整份文件由一对 `` `pragma protect begin_protected `` / `` `pragma protect end_protected `` 或 `` `protected `` / `` `endprotected `` 包裹时，工具跳过该文件，继续分析其他 RTL。含明文 RTL 的 UTF-8 混合保护文件仍由 Slang 解析。

上述判断只用于作为源文件载入的 Verilog / SystemVerilog。

每个跳过的文件都会产生一条 `VC-L1-SOURCE-SKIPPED` 告警。请检查报告里的路径和原因，特别是采用其他文本编码的普通 RTL，必要时转换为 UTF-8 再分析。工具不解密 IP，无法检查被跳过的内部逻辑。`--fail-on-warning` 仍会把未豁免的告警计入失败条件。文件缺失、读取失败和普通 RTL 语法错误仍会报错。

例如跳过 `SERDES_PHY.v` 后，如果找不到 `SERDES_PHY` 的定义，`check` 和 `ci-run` 会按未解析黑盒告警。同名的明文模块或接口模型仍优先使用。文件名去掉最后一个扩展名后须与模块名完全一致，区分大小写。若一个文件包含多个 IP 或文件名与模块名不同，可用下节的 SGDC 按模块声明黑盒，也可以在首轮摸底时启用 `--allow-blackbox`。后者会放宽所有未知模块的检查。

使用下面的命令列出所有被跳过的路径和原因，包括已豁免的记录。此处读取第 4 节生成的报告，需要 `jq`。

```bash
jq -r '.findings[].finding | select(.rule_id == "VC-L1-SOURCE-SKIPPED") |
  [.span.file, .message] | @tsv' ./vericore_work/out/vericore.json
```

### 3.2 复用现有 `.sgdc` / `.sdc` 约束
直接通过 `--sgdc`（可重复传入多个文件）喂入芯片现有 SGDC 或 SDC 文件即可：

```tcl
# 示例：soc_lint.sgdc
current_design soc_top

clock -name clk_sys_i -period 2.0
create_clock -name clk_apb_i -period 10.0 [get_ports clk_apb_i]

reset -name rst_sys_ni -value 0

# 关键：在 DFT/Scan 模式下屏蔽测试旁路 Mux，消除假组合环与假复位毛刺
set_case_analysis -name scan_mode_i -value 0
set_case_analysis -name dft_rst_bypass_i -value 0

# 对加密 IP 或无 RTL/Liberty 模型的模拟宏显式声明黑盒
blackbox -module PLL_ANALOG_TOP
blackbox -module SERDES_PHY_ENC
```

> **重要设计**：生产 `.sgdc` 中通常混有 `cdc_*`、`power_*`、旧工具 `waive` 等命令。`vericore-sgdc` 会静默跳过这些非 Lint 命令并计入 `ignored_commands`，**绝不会因为无关命令解析失败**。

---

## 4. 第三步：多核运行全芯片 Lint（`ci-run`）

推荐首轮摸底命令（启用 `--allow-blackbox` 防止个别未收录模拟/加密宏中断全芯片分析）：

```bash
vericore-cli ci-run \
  --filelist /proj/soc/flist/chip.f \
  --libdb ./vericore_work/tech.libdb \
  --sgdc /proj/soc/constraints/soc.sgdc \
  --top soc_top \
  --jobs 32 \
  --allow-blackbox \
  --cache-dir ./vericore_work/cache \
  --config ./.vericore.toml \
  --waivers ./waivers/soc.vcw.toml \
  --sarif-out ./vericore_work/out/vericore.sarif.json \
  --json-out ./vericore_work/out/vericore.json \
  --summary-md ./vericore_work/out/summary.md
```

### 关键参数说明
- `--jobs <N>`：冷启动多核并行解析与波次并行展开线程数；不传时 `ci-run` 默认为 `0`（自动取本机全部可用 CPU 核数）。
- `--allow-blackbox`：遇到既不在 RTL filelist、也不在 `.libdb`、也未在 SGDC `blackbox` 声明的未知模块时，将其从阻断型错误降级为 `VC-L3-UNRESOLVED-BBOX` 告警。这也会放宽对模块名拼写错误的检查，建议签核前逐项核对。
- `--cache-dir <dir>`：持久化每个模块的 `Lint-ILM` 缓存。二次重跑未改动模块时自动命中磁盘缓存。
- `--summary-md <path>`：输出面向人工审阅的 Markdown 总览报告（含模块/缓存耗时、`.lib`/SGDC 统计、按规则分布排行与 Graph-RCA 根因折叠表）。
- `--fail-on-warning`：CI 门禁严格模式（有任意未 Waive 的 Warning 即返回非零退出码）。

### 输出产物
1. `vericore.json`：完整结构化报告，包含 `lib_stats`、`constraint_summary`、Graph-RCA `clusters`、Waiver 审计 `audit` 与全部 `findings`（含 `hier_path`、`ast_fingerprint`、`ref_tags`）。
2. `vericore.sarif.json`：标准 SARIF 2.1.0，含 `cluster_id`、`ast_fingerprint` 与 Waiver `suppressions`，可直接导入 GitHub Code Scanning、VS Code SARIF Viewer 或自定义看板。
3. `summary.md`：人类可读的 Markdown 汇总。

---

## 5. 第四步：与外部基线报告差分比对（`baseline-diff`）

当你已有商业工具跑出的文本报表（如 `moresimple.rpt` 风格表格）、CSV/TSV 或 SARIF 2.1.0 报告时，直接运行：

```bash
vericore-cli baseline-diff \
  --vericore-json ./vericore_work/out/vericore.json \
  --baseline /proj/soc/lint_baseline/moresimple.rpt \
  --line-window 3 \
  --markdown-out ./vericore_work/out/diff.md \
  --json-out ./vericore_work/out/diff.json
```

终端输出示例：

```text
baseline-diff: vc_active=1420 base_total=1680 base_mapped=1390 base_unmapped=290 matched=1265 vc_only=155 base_only=125 precision=89.1% recall=91.0%
```

### 如何阅读 `diff.md` 并开展调优
1. **Overall Metrics**：总览已映射规则上的 `Matched (TP)`、`Precision`、`Recall` 与 `Baseline Unmapped Findings`。
2. **Per-Rule Comparison**：逐条规则对比 `Matched`、`VeriCore-Only`（候选误报或额外检出）与 `Baseline-Only`（候选漏报）。
3. **Top Unmapped Baseline Rules**：按命中次数倒序排列基线报告中尚未映射的规则名，帮助你按二八法则一眼锁定下一批最值得补充的规则！
4. **策略收敛**：将确认无需关注的风格/提示类规则在 `.vericore.toml` 中关闭或调低级别，将合法设计特例写入对象级 `.vcw.toml` Waiver（详见 [CONFIGURATION-AND-WAIVERS.md](CONFIGURATION-AND-WAIVERS.md)）。

---

## 6. 第五步（可选）：模块级 Tier-3 Auto-Formal 功能验证与假环证伪（`formal`）

当需要针对关键控制/运算模块进行免断言自动形式化深挖（覆盖动态数组越界、除零/溢出、`unique`/`priority`/`full_case`/`parallel_case`、三态总线竞争、死分支与 FSM 不可达/死锁状态），或对静态 L3 疑似假 `VC-L3-COMB-LOOP` 进行有界证伪去噪时，可使用 `vericore-cli formal`：

```bash
vericore-cli formal \
  --filelist /proj/soc/flist/chip.f \
  --module u_ctrl_fsm \
  --sgdc /proj/soc/constraints/soc.sgdc \
  --max-depth 16 \
  --timeout 30 \
  --max-mem-mb 1024 \
  --vcd-dir ./vericore_work/formal_vcd \
  --refute-comb-loops \
  --json-out ./vericore_work/out/u_ctrl_fsm.formal.json \
  --sarif-out ./vericore_work/out/u_ctrl_fsm.formal.sarif.json
```

### 外挂工具与优雅降级
- 支持独立子进程接入 `yosys`（自动探测 `yosys-slang` 插件或回退内置 `read_verilog -sv -formal`）/ `sby` 与求解器 `rIC3` / `btormc` / `bitwuzla` / `yosys-smtbmc` / `z3`；发现优先级严格为 `--yosys`/`--solver` > `bundled` > `.vericore/tools/bin` > `PATH` > `VERICORE_YOSYS`/`VERICORE_FORMAL_SOLVER`。
- 未安装外部形式化工具时**不报错不崩溃**，以 `status: "degraded_tool_missing"` 优雅退出，并仍输出自动合成属性清单、工业级 FSM 结构解析报告与符号级假组合环证伪结果。
- 检出反例时自动将 BTOR2 witness 或求解器波形落盘为标准 IEEE 1364 `.vcd`（记录于 `vcd_artifacts` 并附 `trigger_cycle` 与 `key_signals`），可直接交由 Surfer 或 GTKWave 打开定位。

---

## 7. 第六步（超大规模 SoC）：`.vcilm` 层次化抽象与混合语言 VHDL 集成

### 7.1 分层签核抽象流（`ilm-export` → `--vcilm-dir`）
面对亿门级或子系统团队分工协作的 SoC，先对已签核的子系统导出 `.vcilm` 接口抽象模型：

```bash
vericore-cli ilm-export \
  --filelist /proj/soc/subsys_cpu/cpu.f \
  --module cpu_subsys \
  --libdb ./vericore_work/tech.libdb \
  --sgdc /proj/soc/subsys_cpu/cpu.sgdc \
  --waivers /proj/soc/subsys_cpu/cpu.vcw.toml \
  --out ./vericore_work/ilms/cpu_subsys.vcilm
```

顶层集成时，在 `top.f` 中**不再包含 `cpu_subsys` 内部 RTL**，改用 `--vcilm` 或 `--vcilm-dir` 直接挂载抽象模型：

```bash
vericore-cli ci-run \
  --filelist /proj/soc/top/soc_top.f \
  --libdb ./vericore_work/tech.libdb \
  --vcilm-dir ./vericore_work/ilms \
  --promoted-waivers-out ./vericore_work/out/soc_top_promoted.vcw.toml \
  --json-out ./vericore_work/out/soc_top.json
```

- **零重复展开**：顶层跳过子系统全部内部模块解析与展开，大幅压低内存与耗时。
- **跨边界检查**：`.vcilm` 内含传递闭合后的位级组合穿透矩阵、逻辑深度权重、时钟/复位角色与常量输出，顶层跨边界 `VC-L3-COMB-LOOP`、`VC-L3-CONST-FLOP`、`VC-L3-GATED-CLK-NON-ICG`、`VC-L3-LOGIC-DEPTH` 与端口位宽检查可使用这些摘要信息。抽象模型不提供子系统内部源码级诊断。
- **自动 Block→Top Waiver 晋升**：子系统内嵌的 `.vcw.toml` Waiver 自动按顶层所有例化路径（如 `soc_top.u_cpu0`、`soc_top.u_cpu1`）替换模块前缀并生成唯一 ID 生效，同时可落盘供顶层审计。

### 7.2 混合语言 SystemVerilog / Verilog + VHDL 工程
- `filelist`（`.f`）自动按后缀分类：`.v`/`.vh`/`.sv`/`.svh` 交由 Slang 处理，`.vhd`/`.vhdl`（含 `-vhdl <file>` 及 `-y` + `+libext+.vhd+.vhdl`）自动路由至 `vericore-vhdl`，绝不把 VHDL 文件送给 Slang 引发语法崩溃。
- 内置纯 Rust、零 GPL 依赖的 VHDL-2008 解析器可直接抽取 `entity`/`generic`/`port`/`architecture` 构造精确 SV Stub 与 `LintIlm`，在 SV↔VHDL 边界原生触发位宽失配（`VC-L2-PORT-WIDTH-EXPAND`/`TRUNC`）与跨语言组合环/时钟复位检查。
- 如本机已安装 `ghdl` 或外部 JSON Worker，可通过 `--ghdl <path>` / `--vhdl-worker <path>` 或 `VERICORE_GHDL` / `VERICORE_VHDL_WORKER` 启用完全子进程隔离的深度 IEEE-1076 语义检查（带严格超时进程树强杀与缺失优雅降级）。

### 7.3 从源码构建并验证可重定位发布包

在 Linux x86-64 构建机的仓库根目录执行以下命令。最后一步需要安装 qemu-user。
```bash
bash scripts/package-release.sh --version v0.1.2 --out-dir dist
bash scripts/check-release-x86-64.sh dist/ci-vericore-v0.1.2-linux-x86_64.tar.gz
```
产出 `dist/ci-vericore-v0.1.2-linux-x86_64.tar.gz`（含 `$ORIGIN/../lib` 相对 RPATH、`bin/vericore-cli`、`bin/vericore-daemon` 包装脚本）、`.sha256` 校验文件及 `dist/evidence/v0.1.2/AC-MATRIX.md`。

---

## 8. 大规模工程常见问题排查（FAQ）

| 现象 | 原因与解决办法 |
| :--- | :--- |
| 报错 `failed to read filelist` 或找不到文件 | 检查 `.f` 中是否使用了 `$ENV_VAR` 且未在当前终端 `export`。 |
| 出现 `VC-L1-SOURCE-SKIPPED` | 先核对文件路径和编码。普通 RTL 如采用其他编码，请转换为 UTF-8。加密 IP 可提供 Stub 或接口模型。 |
| 大量 `VC-L3-UNRESOLVED-BBOX` 告警 | 1) 确认工艺 `.lib` 目录均已编译进 `.libdb`（检查是否漏了 `.lib.gz`）；2) 确认 `-y` / `-v` 行为模型库目录正确；3) 对模拟/加密宏在 `.sgdc` 中添加 `blackbox -module <name>`。 |
| DFT 扫描链或测试模式处报 `VC-L3-COMB-LOOP` | 在 `.sgdc` 中为测试选择信号添加 `set_case_analysis -name <scan_mode> -value 0`，重新运行即可自动剪枝假环。 |
| 首次冷启动耗时偏长 | 使用 `--jobs $(nproc)` 并指定固定 `--cache-dir`，二次运行与 Daemon 增量编辑将直接复用 `Lint-ILM` 缓存。 |
| 风格类提示过多干扰比对 | 在 `.vericore.toml` 中设置 `enable_l1 = false` 或按需关闭 `VC-L1-LINE-STYLE` / `VC-L1-NAMING-CONVENTION`，先聚焦 L2/L3 核心缺陷对拍。 |
