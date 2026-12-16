# CI-VeriCore 内置规则目录（108 条 L1 / L2 / L3 / L4 核心规则）

运行 `vericore-cli rule-list --format markdown` 可查看与下表一致的 108 条规则。可在 `.vericore.toml` 中按规则 ID 设置策略，并通过 `ref_tags` 参与基线比对。

## 报告中还会出现哪些诊断？

| 诊断 ID | 来源与默认级别 | 处理建议 |
| --- | --- | --- |
| `VC-L1-SOURCE-SKIPPED` | 文件读取阶段的 Warning，每个跳过的源文件一条 | 检查路径、编码与 IP 模型。该文件内部没有被分析。 |
| `VC-L1-SYNTAX-ERR` | CLI 保留的语法或展开 Error | 检查消息中的前端错误码，例如 `UnknownModule`。 |
| `VC-L3-UNRESOLVED-BBOX` | 规则目录中的 L3 Warning | 核对例化名称、接口模型和黑盒配置。严格模式下还可能同时出现未知模块错误。 |

前两项是独立的文件或前端诊断，不计入 108 条内置规则。`VC-L1-SOURCE-SKIPPED` 记录未分析的文件，`VC-L3-UNRESOLVED-BBOX` 标记引用位置，二者可能同时出现。详见[黑盒策略](CONFIGURATION-AND-WAIVERS.md)。

---

## 分层说明

- **L1（Fast Syntax & Style，10 条）**：单文件词法/语法/可综合风格检查，Tier 0 击键即刻响应（< 20 ms）。
- **L2（Semantic, DFA & X-Prop，75 条）**：单模块沙盒展开 + Slang 前端/数据流分析 + 过程块与 X 态传播一致性检查，Tier 1 毫秒级增量更新。
- **L3（Cross-Hierarchy Graph, `.libdb` & Clock/Reset，15 条）**：跨模块位级连通图、Liberty `.lib` 单元属性与 SGDC 约束驱动的深度网表与时钟复位结构检查。
- **L4（Tier-3 Auto-Formal Functional Lint，8 条）**：进程隔离、资源熔断的异步模块级自动形式化功能验证（`lint_functional_rtl` 核心子集：动态数组/总线越界、动态除零/算术溢出、`unique`/`priority`/`full_case`/`parallel_case`、三态总线竞争、不可达死分支、FSM 不可达与死锁状态，并支持输出 Surfer/GTKWave 可加载的 VCD 反例波形）。

---

## 全部 108 条规则完整列表

| Rule ID | Tier | Default Severity | Quick Fix | Reference Tags | Description |
| :--- | :---: | :---: | :---: | :--- | :--- |
| `VC-L2-WIDTH-TRUNC` | L2 | Warning | No | W164a, WIDTHTRUNC | Implicit conversion truncates RHS expression width to narrower LHS target. |
| `VC-L2-WIDTH-EXPAND` | L2 | Warning | No | W164b, WIDTHEXPAND | Implicit conversion widens narrower RHS expression to wider LHS target. |
| `VC-L2-PORT-WIDTH-TRUNC` | L2 | Warning | No | W110, W164a | Port connection implicitly truncates connected expression width. |
| `VC-L2-PORT-WIDTH-EXPAND` | L2 | Warning | No | W110, W164b | Port connection implicitly expands connected expression width. |
| `VC-L2-SIGN-COMPARE` | L2 | Warning | No | W362, SIGNCOMPARE | Implicit signedness conversion or comparison between signed and unsigned operands. |
| `VC-L2-ARITH-OP-MISMATCH` | L2 | Warning | No | W116 | Arithmetic, bitwise, or relational operands have mismatched widths or types. |
| `VC-L2-UNSIZED-CONCAT` | L2 | Warning | No | W337 | Unsized integer literal inside concatenation uses implicit 32-bit width. |
| `VC-L2-SHIFT-HAZARD` | L2 | Warning | No | W486 | Suspicious arithmetic/logical shift sign usage or out-of-range shift count. |
| `VC-L2-INDEX-OOB-STATIC` | L2 | Error | No | W263, ArrayIndex | Constant bit/range/array select index is out of declared bounds. |
| `VC-L2-DIV-BY-ZERO-STATIC` | L2 | Error | No | DivByZero | Constant division or modulo by zero. |
| `VC-L2-INFER-LATCH` | L2 | Warning | No | InferLatch, LATCH | Combinational block leaves variable unassigned on at least one path, inferring a latch. |
| `VC-L2-INFER-COMB-IN-LATCH` | L2 | Warning | No | InferComb | always_latch assigns variable on all control paths, inferring combinational logic. |
| `VC-L2-BLK-IN-SEQ` | L2 | Warning | No | W416, STARC05-2.2.3.1, BLKSEQ | Blocking assignment ('=') used inside sequential always_ff/edge-triggered always block. |
| `VC-L2-NBA-IN-COMB` | L2 | Warning | No | W416, STARC05-2.2.3.1, COMBDLY | Non-blocking assignment ('<=') used inside combinational always_comb/always @(*) block. |
| `VC-L2-MIXED-BLK-NBA` | L2 | Warning | No | W416 | Signal is assigned with both blocking ('=') and non-blocking ('<=') assignments. |
| `VC-L2-CASE-INCOMPLETE` | L2 | Warning | No | W71, CASEINCOMPLETE | Case statement does not cover all possible input or enum values. |
| `VC-L2-CASE-OVERLAP` | L2 | Warning | No | W336, CASEOVERLAP | Case statement contains duplicate, overlapping, or unreachable case items. |
| `VC-L2-CASE-NO-DEFAULT` | L2 | Warning | Yes | W71, STARC05-2.8.1.3 | Case statement lacks an explicit default branch. |
| `VC-L2-DANGLING-ELSE` | L2 | Warning | No | STARC05-2.7.1.3 | Ambiguous dangling else or unique/priority if missing final else branch. |
| `VC-L2-INCOMPLETE-FUNC-RETURN` | L2 | Warning | No | W442b | Non-void function does not assign or return a value on all control paths. |
| `VC-L2-MULTI-DRIVEN` | L2 | Error | No | W415, W415a, MULTIDRIVEN | Signal is driven by multiple conflicting procedural or continuous drivers. |
| `VC-L2-MULTI-WRITE-EXPR` | L2 | Warning | No | W415 | Variable is modified multiple times or both read and modified in the same expression. |
| `VC-L2-UNUSED-PORT` | L2 | Warning | No | W240, UNUSEDSIGNAL | Declared module input/inout port is never read inside the module. |
| `VC-L2-UNDRIVEN-PORT` | L2 | Warning | No | UndrivenOutTerm, UNDRIVEN | Declared module output port is never driven inside the module. |
| `VC-L2-UNUSED-SIGNAL` | L2 | Warning | No | W120, UNUSEDSIGNAL | Internal net or variable is declared but never used. |
| `VC-L2-SET-BUT-NOT-READ` | L2 | Warning | No | W528, UNUSEDSIGNAL | Signal is driven/assigned but its value is never read. |
| `VC-L2-UNDRIVEN-SIGNAL` | L2 | Warning | No | W123, UNDRIVEN | Internal net or variable is read but never driven/assigned. |
| `VC-L2-UNCONNECTED-PORT` | L2 | Warning | No | W287a, W287b, W287c, PINMISSING | Child module instantiation omits or leaves a port connection empty. |
| `VC-L2-PORT-COERCION` | L2 | Warning | No | W287 | Port direction coercion or net-type/implicit port connection mismatch. |
| `VC-L2-SHADOW-DECL` | L2 | Warning | No | W490, VARHIDDEN | Inner declaration shadows a symbol with the same name in an outer scope. |
| `VC-L1-NO-CASEX` | L1 | Warning | Yes | W193, STARC05-2.8.1.5, CASEX | Avoid 'casex' because X-wildcard matching causes pre/post-synthesis mismatches. |
| `VC-L1-NO-DEFPARAM` | L1 | Warning | No | W213, STARC05-1.1.4.5 | Avoid deprecated 'defparam'; use parameterized module instantiation '#(...)'. |
| `VC-L1-NO-DELAY-IN-RTL` | L1 | Warning | No | W122, STARC05-2.1.3.1 | Delay control ('#delay') in RTL is ignored by synthesis and causes sim/synth mismatch. |
| `VC-L1-NO-INITIAL-IN-RTL` | L1 | Warning | No | W121, STARC05-2.1.3.2 | Avoid 'initial' procedural blocks in synthesizable ASIC RTL; use explicit reset. |
| `VC-L1-NO-ASSIGN-X` | L1 | Warning | No | NoAssignX-ML | Explicit 'x' value assignment can cause synthesis don't-care / simulation mismatch. |
| `VC-L1-IMPLICIT-NET` | L1 | Warning | No | W19, IMPLICIT | Implicitly declared net detected; declare all signals explicitly. |
| `VC-L1-NO-POSITIONAL-PORT` | L1 | Warning | No | STARC05-1.6.1.1 | Use named port connections ('.port(sig)') instead of positional port connections. |
| `VC-L1-UNNAMED-GENERATE` | L1 | Warning | No | STARC05-2.10.3.6 | Generate block should have an explicit label for deterministic hierarchy paths. |
| `VC-L1-NAMING-CONVENTION` | L1 | Info | No | STARC05-1.1.1.1 | Module names should use snake_case and parameter/localparam names UPPER_SNAKE_CASE. |
| `VC-L1-LINE-STYLE` | L1 | Hint | Yes | STARC05-3.1.3.1 | Line exceeds configured max width, contains tab characters, or has trailing spaces. |
| `VC-L3-COMB-LOOP` | L3 | Error | No | CombLoop, UNOPTFLAT | Bit-accurate combinational feedback loop detected within or across module boundaries. |
| `VC-L3-HIER-MULTI-DRIVEN` | L3 | Error | No | W415, MultiDrivenNet | Net bit-slice is driven by multiple conflicting drivers across module/instance boundaries. |
| `VC-L3-UNDRIVEN-IN-TERM` | L3 | Warning | No | UndrivenInTerm-ML, UndrivenInTerm | Child module or Liberty cell input terminal is connected to an undriven signal. |
| `VC-L3-UNLOADED-OUT-TERM` | L3 | Warning | No | UnloadedOutTerm-ML, UnloadedOutTerm | Child module or Liberty cell output terminal drives an internal net with zero loads. |
| `VC-L3-UNRESOLVED-BBOX` | L3 | Warning | No | ErrorAnalyzeBBox, W241 | Instantiated module is absent from RTL sources, Liberty cell libraries, and SGDC blackboxes. |
| `VC-L3-LIB-DONT-USE` | L3 | Warning | No | DontUseCell | Design instantiates a Liberty technology cell marked 'dont_use : true'. |
| `VC-L3-LOGIC-DEPTH` | L3 | Info | No | LogicDepth, LogicLevels | Combinational dependency cone exceeds the configured logic-depth budget. |
| `VC-L3-CLK-AS-DATA` | L3 | Warning | No | ClockAsData, W402b | Clock signal is sampled or combined as a non-clock data input. |
| `VC-L3-RST-AS-DATA` | L3 | Warning | No | ResetAsData | Asynchronous reset signal is mixed into regular combinational data logic. |
| `VC-L3-GATED-CLK-NON-ICG` | L3 | Warning | No | GatedClock, STARC05-1.4.1.1 | Clock net is gated with RTL combinational logic instead of an approved Liberty ICG cell. |
| `VC-L3-RIPPLE-CLK` | L3 | Warning | No | RippleClock, STARC05-1.3.1.3 | Sequential register output directly drives a downstream clock pin without SGDC declaration. |
| `VC-L3-RST-COMB-GLITCH` | L3 | Warning | No | W402a, AsyncResetGlitch | Asynchronous reset input is driven by multi-input combinational logic susceptible to glitches. |
| `VC-L3-FLOP-NO-RESET` | L3 | Info | No | FlopWithoutReset, Ar_unsync01 | Sequential flip-flop lacks an asynchronous or synchronous reset path. |
| `VC-L3-MIXED-RST-POLARITY` | L3 | Warning | No | STARC05-1.3.1.2, ResetPolarity | Same reset signal is used with both active-high and active-low edge sensitivity. |
| `VC-L3-CONST-FLOP` | L3 | Warning | No | FlopDataConstant, FlopEConst | Sequential register data input resolves to a constant value across hierarchy. |
| `VC-L2-SYNTH-OFF-PRAGMA` | L2 | Warning | No | SynthOff, W468, SynthesisPragma | Synthesis directive (translate_off / full_case / parallel_case) risks pre/post-synthesis mismatch. |
| `VC-L2-CASEZ-WITH-X` | L2 | Warning | No | W193, CasezWithX | casez branch literal contains explicit 'x' instead of '?' or 'z'. |
| `VC-L2-TWO-STATE-PORT` | L2 | Info | No | TwoStatePort, XOptimism | Module boundary port uses a 2-state type (bit/int/byte) that silently swallows X/Z values. |
| `VC-L2-X-COMPARISON` | L2 | Warning | No | W467, XComparison | Logical equality ('==' / '!=') against an explicit 'x'/'z' literal always evaluates to X. |
| `VC-L2-SENSITIVITY-LIST` | L2 | Warning | No | W122, W456 | Explicit combinational sensitivity list 'always @(...)' omits a signal read in the block body. |
| `VC-L2-LITERAL-OVERFLOW` | L2 | Warning | No | VectorLiteralOverflow, SignedIntegerOverflow, RealLiteralOverflow | A numeric literal exceeds its representable range. |
| `VC-L2-CHAINED-COMPARISON` | L2 | Warning | No | ConsecutiveComparison | A chained comparison uses a Boolean result as the next operand. |
| `VC-L2-BITWISE-PRECEDENCE` | L2 | Info | No | BitwiseOpParentheses | Mixed bitwise operators rely on implicit precedence. |
| `VC-L2-LOGICAL-PRECEDENCE` | L2 | Info | No | LogicalOpParentheses | Mixed logical operators rely on implicit precedence. |
| `VC-L2-SHIFT-PRECEDENCE` | L2 | Warning | No | ArithInShift | Arithmetic and shift operators have ambiguous grouping. |
| `VC-L2-NOT-PRECEDENCE` | L2 | Warning | No | LogicalNotParentheses | Logical negation binds before the comparison. |
| `VC-L2-MASK-PRECEDENCE` | L2 | Warning | No | BitwiseRelPrecedence | A comparison binds more tightly than the bitwise mask. |
| `VC-L2-CONSTANT-EVENT` | L2 | Warning | No | EventExpressionConstant | An event control waits on a constant expression. |
| `VC-L2-CASE-OUTSIDE-RANGE` | L2 | Warning | No | CaseOutsideRange | A case item is outside the range of the selector. |
| `VC-L2-CASE-TYPE-MISMATCH` | L2 | Warning | No | CaseTypeMismatch | Case item and selector have incompatible comparison types. |
| `VC-L2-CASE-NOT-WILDCARD` | L2 | Warning | No | CaseNotWildcard | An X or Z digit in an ordinary case item matches literally. |
| `VC-L2-CASE-REDUNDANT-DEFAULT` | L2 | Info | No | CaseRedundantDefault | A default branch suppresses a unique or priority case completeness check. |
| `VC-L2-EMPTY-BODY` | L2 | Warning | No | EmptyBody | A control statement has an empty body. |
| `VC-L2-LOOP-VAR-MODIFIED` | L2 | Warning | No | LoopVarModify | The loop body also writes the iteration variable. |
| `VC-L2-UNUSED-PARAMETER` | L2 | Info | No | UnusedParameter, UnusedTypeParameter | A parameter is never referenced. |
| `VC-L2-UNUSED-TYPEDEF` | L2 | Info | No | UnusedTypedef | A type alias is never referenced. |
| `VC-L2-UNUSED-GENVAR` | L2 | Info | No | UnusedGenvar | A generate index is never used. |
| `VC-L2-UNUSED-ARGUMENT` | L2 | Info | No | UnusedArgument | A subroutine argument is never read. |
| `VC-L2-UNUSED-SUBROUTINE` | L2 | Info | No | UnusedSubroutine | A local function or task is never called. |
| `VC-L2-IGNORED-RETURN` | L2 | Warning | No | UnusedResult | A non-void function result is discarded implicitly. |
| `VC-L2-MULTIBIT-EDGE` | L2 | Warning | No | MultiBitEdge | An edge control observes a vector instead of a single clock or reset bit. |
| `VC-L2-REVERSED-SELECT` | L2 | Warning | No | RangeSelectReversed | A part select reverses the declared vector direction. |
| `VC-L2-REVERSED-RANGE` | L2 | Warning | No | ReversedValueRange | A value range has its lower bound above its upper bound. |
| `VC-L2-VECTOR-TO-BOOL` | L2 | Info | No | IntBoolConv | A multi-bit integer is used as a Boolean condition without an explicit reduction. |
| `VC-L2-CONDITIONAL-PRECEDENCE` | L2 | Warning | No | ConditionalPrecedence | A conditional expression implicitly uses the preceding operation as its selector. |
| `VC-L2-REDUNDANT-CAST` | L2 | Info | No | UselessCast | A cast leaves the operand type and size unchanged. |
| `VC-L2-REAL-UNDERFLOW` | L2 | Warning | No | RealLiteralUnderflow | A real literal is too small to represent. |
| `VC-L2-NESTED-COMMENT` | L2 | Warning | No | NestedBlockComment | A nested block comment marker does not open a second comment. |
| `VC-L2-DUPLICATE-ATTRIBUTE` | L2 | Warning | No | DuplicateAttribute | An attribute is specified more than once on the same declaration. |
| `VC-L2-SELF-INITIALIZATION` | L2 | Warning | No | InitSelf | A variable reads itself in its initializer. |
| `VC-L2-STATIC-INIT-VALUE` | L2 | Warning | No | StaticInitValue | A static initializer reads a value that may be unavailable at initialization. |
| `VC-L2-REAL-TO-INTEGER` | L2 | Warning | No | FloatIntConv | An implicit real-to-integer conversion may round or lose precision. |
| `VC-L2-INTEGER-TO-REAL` | L2 | Info | No | IntFloatConv | An integer is implicitly converted to a real value. |
| `VC-L2-REAL-TO-BOOL` | L2 | Warning | No | FloatBoolConv | A real value is implicitly converted to a Boolean condition. |
| `VC-L2-REAL-NARROW` | L2 | Warning | No | FloatNarrow | An implicit conversion to a narrower real type can lose precision. |
| `VC-L2-PACKED-ARRAY-CONVERSION` | L2 | Info | No | PackedArrayConv | An implicit packed array conversion changes the dimension layout. |
| `VC-L2-SINGLE-BIT-COUNTER` | L2 | Warning | No | IncDecBit | Increment or decrement of a single bit wraps after one step. |
| `VC-L2-DUPLICATE-GENERATE-CASE` | L2 | Warning | No | CaseGenerateDup | Duplicate generate-case choices hide an elaboration branch. |
| `VC-L2-UNUSED-ASSERTION` | L2 | Info | No | UnusedAssertionDecl | An assertion declaration is never referenced. |
| `VC-L2-REDUNDANT-VOID-CAST` | L2 | Info | No | PointlessVoidCast | A void cast discards no result because the function already returns void. |
| `VC-L4-DYNAMIC-OOB` | L4 | Error | No | ArrayIndex, W263, FormalOOB | Bounded formal check found a reachable out-of-bounds dynamic array or vector index. |
| `VC-L4-DIV-BY-ZERO` | L4 | Error | No | DivByZero, FormalDivByZero | Bounded formal check found a reachable dynamic division or modulo by zero. |
| `VC-L4-ARITH-OVERFLOW` | L4 | Warning | No | ArithOverflow, W164a, FormalOverflow | Bounded formal check found a reachable arithmetic overflow truncating the result. |
| `VC-L4-CASE-FULL-PARALLEL` | L4 | Error | No | W71, W336, FullCase, ParallelCase | Formal verification falsified unique/priority/full_case/parallel_case coverage or mutual exclusion. |
| `VC-L4-TRISTATE-CONTENTION` | L4 | Error | No | BusContention, W415, TriState | Formal check found multiple tri-state bus drivers enabled simultaneously causing contention. |
| `VC-L4-DEAD-BRANCH` | L4 | Warning | No | DeadCode, W528, UnreachableBranch | Bounded formal reachability proved conditional branch is unreachable dead code. |
| `VC-L4-FSM-UNREACHABLE` | L4 | Warning | No | FSMUnreachable, STARC05-2.11.3.1 | FSM state is unreachable from reset state under formal reachability analysis. |
| `VC-L4-FSM-DEADLOCK` | L4 | Error | No | FSMDeadlock, STARC05-2.11.3.2 | FSM state has no reachable exit transition and forms a deadlock/trap state. |
