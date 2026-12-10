//! Side-by-side Verilog/SystemVerilog vs VHDL-2008 full lint parity E2E test suite.
//!
//! Enforces the strict equivalence invariant: every L1, L2 (Groups A/B/C/D/G), L3 (Groups E/F/G
//! via `DesignGraph`), L4 (`vericore-formal` FSM & property synthesis), `.vcilm` export, and
//! incremental edit capability fires identically on equivalent Verilog and VHDL designs.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use vericore_db::{DbConfig, EditTier, VeriCoreDb};
use vericore_ir::VcIlmArchive;
use vericore_lsp::{SymbolIndex, document_symbols, goto_definition, hover_at};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vericore_parity_{tag}_{}_{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run_ci_and_collect_rules(work: &Path, fl: &Path, extra_args: &[&str]) -> BTreeSet<String> {
    let cli = env!("CARGO_BIN_EXE_vericore-cli");
    let json_out = work.join("report.json");
    let cache = work.join("cache");
    let mut args = vec![
        "ci-run",
        "--filelist",
        fl.to_str().unwrap(),
        "--cache-dir",
        cache.to_str().unwrap(),
        "--allow-blackbox",
        "--json-out",
        json_out.to_str().unwrap(),
    ];
    args.extend_from_slice(extra_args);
    let out = Command::new(cli).args(&args).output().expect("run ci-run");
    assert!(
        json_out.is_file(),
        "ci-run did not write report.json\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: Value = serde_json::from_str(&fs::read_to_string(&json_out).unwrap()).unwrap();
    rep["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["finding"]["rule_id"].as_str().map(ToString::to_string))
        .collect()
}

#[test]
fn l1_and_l2_rules_fire_equivalently_on_paired_verilog_and_vhdl() {
    let sv_dir = temp_dir("l1_l2_sv");
    let vhd_dir = temp_dir("l1_l2_vhd");

    // Configure low max_line_length & enable style/naming checks identically for both runs.
    let cfg_toml =
        "[style]\nmax_line_length = 100\nforbid_tabs = true\nforbid_trailing_whitespace = true\n";
    fs::write(sv_dir.join(".vericore.toml"), cfg_toml).unwrap();
    fs::write(vhd_dir.join(".vericore.toml"), cfg_toml).unwrap();

    // --- SystemVerilog paired design exercising L1 + L2 Groups A, B, C, D, G ---
    let sv_child = r#"
module child_blk (
    input  logic [7:0] in_a,
    input  logic [3:0] in_b,
    input  logic       in_c,
    output logic [7:0] out_y,
    output logic       out_z
);
    assign out_y = in_a + {4'b0, in_b};
    assign out_z = in_c;
endmodule
"#;
    let sv_top = "\
module BadTopName #(
    parameter int badParam = 4
) (
    input  logic       clk,
    input  logic       rst_n,
    input  bit         two_state_in,
    input  logic       unused_in,
    input  wire        coerce_in,
    input  logic [1:0] sel,
    input  logic [7:0] a8,
    input  logic [3:0] a4,
    input  logic signed [7:0] s8,
    input  logic unsigned [7:0] u8,
    output logic [3:0] trunc_o,
    output logic [7:0] exp_o,
    output logic       undriven_o,
    output logic       latch_o,
    output logic       case_o,
    output logic       blk_q,
    output logic       nba_y,
    output logic       multi_o,
    output logic       x_o,
    output logic       del_o,
    output logic       sens_o
);
\tlogic unused_sig;
    logic set_only_sig;
    logic undriven_sig;
    logic [7:0] wide_out;
    logic [3:0] arr4 [0:3];
    logic [7:0] arith_o;
    logic [7:0] shift_o;
    logic [7:0] concat_o;
    logic [7:0] div_o;
    logic [3:0] oob_o;
    logic       cmp_o;
    logic       sign_o;
    logic       init_reg;

    // synopsys translate_off
    initial init_reg = 1'b0;
    // synopsys translate_on

    assign trunc_o  = a8;
    assign exp_o    = a4;
    assign arith_o  = a8 + a4;
    assign sign_o   = (s8 < u8);
    assign concat_o = {a4, 3};
    assign shift_o  = a8 << 12;
    assign oob_o    = arr4[9];
    assign div_o    = a8 / 0;
    assign x_o      = 1'bx;
    assign cmp_o    = (a8 == 8'hxx);
    assign set_only_sig = undriven_sig ^ two_state_in ^ init_reg ^ arith_o[0] ^ shift_o[0] ^ concat_o[0] ^ div_o[0] ^ oob_o[0] ^ cmp_o ^ sign_o;
    assign #5 del_o = a4[0];

    function automatic logic bad_fn(input logic v);
        if (v) return 1'b1;
    endfunction

    typedef enum logic [1:0] { E_A = 2'd0, E_B = 2'd1, E_C = 2'd2 } mode_e;
    mode_e mode_s;
    assign mode_s = mode_e'(sel);
    assign coerce_in = 1'b1;

    // Latch + case incomplete + case overlap + case missing default + dangling else + casez with x + casex
    always_comb begin
        logic a4;
        a4 = sel[0];
        if (sel[0])
            if (sel[1])
                latch_o = a4;
            else
                latch_o = 1'b1;

        case (mode_s)
            E_A: case_o = 1'b0;
            E_A: case_o = 1'b1;
        endcase

        casez (sel)
            2'b1x: ;
            default: ;
        endcase
        casex (sel)
            2'b1x: ;
            default: ;
        endcase
    end

    // Blocking in sequential
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) blk_q = 1'b0;
        else blk_q = bad_fn(sel[0]);
    end

    // Non-blocking in comb
    always_comb begin
        nba_y <= sel[0];
    end

    // Multi-driven + mixed blocking/NBA
    always_ff @(posedge clk) multi_o <= sel[0];
    always_comb multi_o = sel[1];

    // Incomplete sensitivity list
    always @(sel) begin
        sens_o = sel[0] & a4[0];
    end

    // Positional port + port width trunc/expand + unconnected port
    child_blk u_pos (a4, a8, sel[0], wide_out, set_only_sig);
    child_blk u_unconn (.in_a(a8), .in_b(a4), .out_y(wide_out));
endmodule
";
    fs::write(sv_dir.join("child_blk.sv"), sv_child).unwrap();
    fs::write(sv_dir.join("bad_top.sv"), sv_top).unwrap();
    let sv_fl = sv_dir.join("sv.f");
    fs::write(&sv_fl, "child_blk.sv\nbad_top.sv\n").unwrap();

    // --- VHDL-2008 paired design exercising the EXACT SAME L1 + L2 Groups A, B, C, D, G ---
    let vhd_child = r#"
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity child_blk is
    port (
        in_a  : in  std_logic_vector(7 downto 0);
        in_b  : in  std_logic_vector(3 downto 0);
        in_c  : in  std_logic;
        out_y : out std_logic_vector(7 downto 0);
        out_z : out std_logic
    );
end entity child_blk;

architecture rtl of child_blk is
begin
    out_y <= std_logic_vector(unsigned(in_a) + unsigned("0000" & in_b));
    out_z <= in_c;
end architecture rtl;
"#;
    let vhd_top = "\
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity BadTopName is
    generic (
        badParam : integer := 4
    );
    port (
        clk          : in  std_logic;
        rst_n        : in  std_logic;
        two_state_in : in  boolean;
        unused_in    : in  std_logic;
        sel          : in  std_logic_vector(1 downto 0);
        a8           : in  std_logic_vector(7 downto 0);
        a4           : in  std_logic_vector(3 downto 0);
        s8           : in  signed(7 downto 0);
        u8           : in  unsigned(7 downto 0);
        trunc_o      : out std_logic_vector(3 downto 0);
        exp_o        : out std_logic_vector(7 downto 0);
        undriven_o   : out std_logic;
        latch_o      : out std_logic;
        case_o       : out std_logic;
        blk_q        : out std_logic;
        nba_y        : out std_logic;
        multi_o      : out std_logic;
        x_o          : out std_logic;
        del_o        : out std_logic;
        sens_o       : out std_logic
    );
end entity BadTopName;

architecture rtl of BadTopName is
\tsignal unused_sig   : std_logic;
    signal set_only_sig : std_logic;
    signal undriven_sig : std_logic;
    signal wide_out     : std_logic_vector(7 downto 0);
    type arr4_t is array (0 to 3) of std_logic_vector(3 downto 0);
    signal arr4         : arr4_t;
    signal arith_o      : std_logic_vector(7 downto 0);
    signal shift_o      : unsigned(7 downto 0);
    signal concat_o     : std_logic_vector(7 downto 0);
    signal div_o        : unsigned(7 downto 0);
    signal oob_o        : std_logic_vector(3 downto 0);
    signal cmp_o        : std_logic;
    signal sign_o       : std_logic;
    signal init_reg     : std_logic := '0';
    signal comb_mid     : std_logic;
    signal coerce_in    : std_logic;

    function bad_fn(v : std_logic) return std_logic is
    begin
        if v = '1' then
            return '1';
        end if;
    end function bad_fn;
begin
    -- synopsys translate_off
    -- synopsys translate_on

    trunc_o  <= a8;
    exp_o    <= a4;
    arith_o  <= a8 and a4;
    sign_o   <= '1' when s8 < u8 else '0';
    concat_o <= a4 & 3;
    shift_o  <= shift_left(u8, 12);
    oob_o    <= arr4(9);
    div_o    <= u8 / 0;
    x_o      <= 'X';
    cmp_o    <= '1' when a8 = \"XXXXXXXX\" else '0';
    set_only_sig <= undriven_sig xor init_reg xor arith_o(0) xor shift_o(0) xor concat_o(0) xor div_o(0) xor oob_o(0) xor cmp_o xor sign_o when two_state_in else '0';
    del_o    <= a4(0) after 5 ns;

    p_comb : process (all)
        variable a4 : std_logic;
    begin
        a4 := sel(0);
        if sel = \"00\" then
            latch_o <= a4;
        elsif sel = \"01\" then
            latch_o <= '1';
        end if;

        case sel is
            when \"00\" => case_o <= '0';
            when \"00\" => case_o <= '1';
        end case;

        case? sel is
            when \"1X\" => null;
            when others => null;
        end case?;
    end process p_comb;

    p_seq : process (clk, rst_n)
        variable state_v : std_logic;
    begin
        if rst_n = '0' then
            blk_q <= '0';
        elsif rising_edge(clk) then
            blk_q <= state_v;
            state_v := bad_fn(sel(0));
        end if;
    end process p_seq;

    p_nba_comb : process (all)
    begin
        comb_mid <= sel(0);
        nba_y    <= comb_mid;
    end process p_nba_comb;

    p_multi_seq : process (clk)
    begin
        if rising_edge(clk) then
            multi_o <= sel(0);
        end if;
    end process p_multi_seq;
    multi_o <= sel(1);

    p_sens : process (sel)
    begin
        sens_o <= sel(0) and a4(0);
    end process p_sens;

    u_pos : entity work.child_blk
        port map (a4, a8, sel(0), wide_out, a4(0));

    u_unconn : entity work.child_blk
        port map (
            in_a  => a8,
            in_b  => a4,
            out_y => wide_out
        );
end architecture rtl;
";
    fs::write(vhd_dir.join("child_blk.vhd"), vhd_child).unwrap();
    fs::write(vhd_dir.join("bad_top.vhd"), vhd_top).unwrap();
    let vhd_fl = vhd_dir.join("vhd.f");
    fs::write(&vhd_fl, "child_blk.vhd\nbad_top.vhd\n").unwrap();

    let sv_rules = run_ci_and_collect_rules(&sv_dir, &sv_fl, &[]);
    let vhd_rules = run_ci_and_collect_rules(&vhd_dir, &vhd_fl, &[]);

    // Assert EVERY SINGLE core L1 & L2 rule fires identically on BOTH Verilog/SV AND VHDL!
    let required_parity_rules = [
        // Group A (10/10)
        "VC-L2-WIDTH-TRUNC",
        "VC-L2-WIDTH-EXPAND",
        "VC-L2-PORT-WIDTH-TRUNC",
        "VC-L2-PORT-WIDTH-EXPAND",
        "VC-L2-SIGN-COMPARE",
        "VC-L2-ARITH-OP-MISMATCH",
        "VC-L2-UNSIZED-CONCAT",
        "VC-L2-SHIFT-HAZARD",
        "VC-L2-INDEX-OOB-STATIC",
        "VC-L2-DIV-BY-ZERO-STATIC",
        // Group B (9/10; infer-comb-in-latch tested separately below)
        "VC-L2-INFER-LATCH",
        "VC-L2-BLK-IN-SEQ",
        "VC-L2-NBA-IN-COMB",
        "VC-L2-MIXED-BLK-NBA",
        "VC-L2-CASE-INCOMPLETE",
        "VC-L2-CASE-OVERLAP",
        "VC-L2-CASE-NO-DEFAULT",
        "VC-L2-DANGLING-ELSE",
        "VC-L2-INCOMPLETE-FUNC-RETURN",
        // Group C (9/10)
        "VC-L2-MULTI-DRIVEN",
        "VC-L2-UNUSED-PORT",
        "VC-L2-UNDRIVEN-PORT",
        "VC-L2-UNUSED-SIGNAL",
        "VC-L2-SET-BUT-NOT-READ",
        "VC-L2-UNDRIVEN-SIGNAL",
        "VC-L2-UNCONNECTED-PORT",
        "VC-L2-PORT-COERCION",
        "VC-L2-SHADOW-DECL",
        // Group D (7/10 L1)
        "VC-L1-NO-CASEX",
        "VC-L1-NO-DELAY-IN-RTL",
        "VC-L1-NO-INITIAL-IN-RTL",
        "VC-L1-NO-ASSIGN-X",
        "VC-L1-NO-POSITIONAL-PORT",
        "VC-L1-NAMING-CONVENTION",
        "VC-L1-LINE-STYLE",
        // Group G L2 (5/5)
        "VC-L2-SYNTH-OFF-PRAGMA",
        "VC-L2-CASEZ-WITH-X",
        "VC-L2-TWO-STATE-PORT",
        "VC-L2-X-COMPARISON",
        "VC-L2-SENSITIVITY-LIST",
    ];

    for rule in required_parity_rules {
        assert!(
            sv_rules.contains(rule),
            "SV parity fixture missing expected rule {rule}; got SV={sv_rules:?}"
        );
        assert!(
            vhd_rules.contains(rule),
            "VHDL parity fixture MISSING rule {rule} (SV had it!); got VHDL={vhd_rules:?}"
        );
    }

    let _ = fs::remove_dir_all(&sv_dir);
    let _ = fs::remove_dir_all(&vhd_dir);
}

#[test]
fn l3_design_graph_rules_fire_equivalently_on_paired_verilog_and_vhdl() {
    let sv_dir = temp_dir("l3_sv");
    let vhd_dir = temp_dir("l3_vhd");

    let cfg_toml = "max_logic_depth = 3\n";
    fs::write(sv_dir.join(".vericore.toml"), cfg_toml).unwrap();
    fs::write(vhd_dir.join(".vericore.toml"), cfg_toml).unwrap();

    // --- SV L3 Graph Design ---
    let sv_sub = r#"
module sub_l3 (
    input  logic clk,
    input  logic rst_n,
    input  logic d_i,
    output logic y_o,
    output logic tie_lo
);
    assign y_o = ~d_i;
    assign tie_lo = 1'b0;
endmodule
"#;
    let sv_top = r#"
module top_l3 (
    input  logic clk,
    input  logic rst_n,
    input  logic en,
    input  logic din,
    output logic q_no_rst,
    output logic q_const,
    output logic q_ripple,
    output logic q_gated,
    output logic q_glitch,
    output logic q_mixed_hi,
    output logic clk_data_o,
    output logic rst_data_o,
    output logic depth_o,
    output logic loop_a
);
    logic loop_b;
    logic w_multi, w_undrv, w_unld, w_tie;
    logic clk_gated, clk_div, rst_glitched;
    logic d1, d2, d3, d4;

    // 1. Comb loop
    assign loop_a = ~loop_b;
    assign loop_b = ~loop_a;

    // 2. Logic depth > 3
    assign d1 = ~din;
    assign d2 = d1 ^ en;
    assign d3 = d2 & din;
    assign d4 = d3 | en;
    assign depth_o = ~d4;

    // 3. Hier multi-driven + undriven in term + unloaded out term + const flop
    sub_l3 u_s0 (.clk(clk), .rst_n(rst_n), .d_i(w_undrv), .y_o(w_multi), .tie_lo(w_tie));
    sub_l3 u_s1 (.clk(clk), .rst_n(rst_n), .d_i(din),     .y_o(w_multi), .tie_lo(w_unld));

    // 4. Unresolved blackbox
    missing_ip u_miss (.a(din));

    // 5. Gated clock (non-ICG), Ripple clock, Reset comb glitch, Mixed reset polarity, Flop no reset, Clk/Rst as data, Const flop
    assign clk_gated = clk & en;
    assign rst_glitched = rst_n & en;

    always_ff @(posedge clk) begin
        q_no_rst <= din;
        clk_div  <= ~clk_div;
    end
    always_ff @(posedge clk_div or negedge rst_n) begin
        if (!rst_n) q_ripple <= 1'b0;
        else q_ripple <= din;
    end
    always_ff @(posedge clk_gated or negedge rst_n) begin
        if (!rst_n) q_gated <= 1'b0;
        else q_gated <= din;
    end
    always_ff @(posedge clk or negedge rst_glitched) begin
        if (!rst_glitched) q_glitch <= 1'b0;
        else q_glitch <= din;
    end
    always_ff @(posedge clk or posedge rst_n) begin
        if (rst_n) q_mixed_hi <= 1'b0;
        else q_mixed_hi <= din;
    end
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) q_const <= 1'b0;
        else q_const <= w_tie;
    end
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) clk_data_o <= 1'b0;
        else clk_data_o <= clk;
    end
    assign rst_data_o = rst_n ^ en;
endmodule
"#;
    fs::write(sv_dir.join("sub_l3.sv"), sv_sub).unwrap();
    fs::write(sv_dir.join("top_l3.sv"), sv_top).unwrap();
    let sv_fl = sv_dir.join("sv.f");
    fs::write(&sv_fl, "sub_l3.sv\ntop_l3.sv\n").unwrap();

    // --- VHDL L3 Graph Design (exact 1:1 equivalent) ---
    let vhd_sub = r#"
library ieee;
use ieee.std_logic_1164.all;

entity sub_l3 is
    port (
        clk    : in  std_logic;
        rst_n  : in  std_logic;
        d_i    : in  std_logic;
        y_o    : out std_logic;
        tie_lo : out std_logic
    );
end entity sub_l3;

architecture rtl of sub_l3 is
begin
    y_o    <= not d_i;
    tie_lo <= '0';
end architecture rtl;
"#;
    let vhd_top = r#"
library ieee;
use ieee.std_logic_1164.all;

entity top_l3 is
    port (
        clk        : in  std_logic;
        rst_n      : in  std_logic;
        en         : in  std_logic;
        din        : in  std_logic;
        q_no_rst   : out std_logic;
        q_const    : out std_logic;
        q_ripple   : out std_logic;
        q_gated    : out std_logic;
        q_glitch   : out std_logic;
        q_mixed_hi : out std_logic;
        clk_data_o : out std_logic;
        rst_data_o : out std_logic;
        depth_o    : out std_logic;
        loop_a     : out std_logic
    );
end entity top_l3;

architecture rtl of top_l3 is
    signal loop_b, loop_a_int : std_logic;
    signal w_multi, w_undrv, w_unld, w_tie : std_logic;
    signal clk_gated, clk_div, rst_glitched : std_logic;
    signal d1, d2, d3, d4 : std_logic;
begin
    -- 1. Comb loop
    loop_a_int <= not loop_b;
    loop_b     <= not loop_a_int;
    loop_a     <= loop_a_int;

    -- 2. Logic depth > 3
    d1      <= not din;
    d2      <= d1 xor en;
    d3      <= d2 and din;
    d4      <= d3 or en;
    depth_o <= not d4;

    -- 3. Hier multi-driven + undriven in term + unloaded out term + const flop
    u_s0 : entity work.sub_l3
        port map (clk => clk, rst_n => rst_n, d_i => w_undrv, y_o => w_multi, tie_lo => w_tie);
    u_s1 : entity work.sub_l3
        port map (clk => clk, rst_n => rst_n, d_i => din,     y_o => w_multi, tie_lo => w_unld);

    -- 4. Unresolved blackbox
    u_miss : entity work.missing_ip
        port map (a => din);

    -- 5. Clock/reset hygiene + const flop
    clk_gated    <= clk and en;
    rst_glitched <= rst_n and en;

    p_no_rst : process (clk)
    begin
        if rising_edge(clk) then
            q_no_rst <= din;
            clk_div  <= not clk_div;
        end if;
    end process p_no_rst;

    p_ripple : process (clk_div, rst_n)
    begin
        if rst_n = '0' then
            q_ripple <= '0';
        elsif rising_edge(clk_div) then
            q_ripple <= din;
        end if;
    end process p_ripple;

    p_gated : process (clk_gated, rst_n)
    begin
        if rst_n = '0' then
            q_gated <= '0';
        elsif rising_edge(clk_gated) then
            q_gated <= din;
        end if;
    end process p_gated;

    p_glitch : process (clk, rst_glitched)
    begin
        if rst_glitched = '0' then
            q_glitch <= '0';
        elsif rising_edge(clk) then
            q_glitch <= din;
        end if;
    end process p_glitch;

    p_mixed : process (clk, rst_n)
    begin
        if rst_n = '1' then
            q_mixed_hi <= '0';
        elsif rising_edge(clk) then
            q_mixed_hi <= din;
        end if;
    end process p_mixed;

    p_const : process (clk, rst_n)
    begin
        if rst_n = '0' then
            q_const <= '0';
        elsif rising_edge(clk) then
            q_const <= w_tie;
        end if;
    end process p_const;

    p_clk_data : process (clk, rst_n)
    begin
        if rst_n = '0' then
            clk_data_o <= '0';
        elsif rising_edge(clk) then
            clk_data_o <= clk;
        end if;
    end process p_clk_data;

    rst_data_o <= rst_n xor en;
end architecture rtl;
"#;
    fs::write(vhd_dir.join("sub_l3.vhd"), vhd_sub).unwrap();
    fs::write(vhd_dir.join("top_l3.vhd"), vhd_top).unwrap();
    let vhd_fl = vhd_dir.join("vhd.f");
    fs::write(&vhd_fl, "sub_l3.vhd\ntop_l3.vhd\n").unwrap();

    let sv_rules = run_ci_and_collect_rules(&sv_dir, &sv_fl, &[]);
    let vhd_rules = run_ci_and_collect_rules(&vhd_dir, &vhd_fl, &[]);

    let required_l3_rules = [
        "VC-L3-COMB-LOOP",
        "VC-L3-HIER-MULTI-DRIVEN",
        "VC-L3-UNDRIVEN-IN-TERM",
        "VC-L3-UNLOADED-OUT-TERM",
        "VC-L3-UNRESOLVED-BBOX",
        "VC-L3-LOGIC-DEPTH",
        "VC-L3-CLK-AS-DATA",
        "VC-L3-RST-AS-DATA",
        "VC-L3-GATED-CLK-NON-ICG",
        "VC-L3-RIPPLE-CLK",
        "VC-L3-RST-COMB-GLITCH",
        "VC-L3-FLOP-NO-RESET",
        "VC-L3-MIXED-RST-POLARITY",
        "VC-L3-CONST-FLOP",
    ];

    for rule in required_l3_rules {
        assert!(
            sv_rules.contains(rule),
            "SV L3 fixture missing expected rule {rule}; got SV={sv_rules:?}"
        );
        assert!(
            vhd_rules.contains(rule),
            "VHDL L3 fixture MISSING rule {rule} (SV had it!); got VHDL={vhd_rules:?}"
        );
    }

    let _ = fs::remove_dir_all(&sv_dir);
    let _ = fs::remove_dir_all(&vhd_dir);
}

#[test]
fn l4_formal_fsm_and_vcilm_and_incremental_edit_parity_for_vhdl() {
    let dir = temp_dir("l4_vcilm_inc");
    let cli = env!("CARGO_BIN_EXE_vericore-cli");

    // 1. Paired SV & VHDL FSM with 1 unreachable state (S_DEAD_UNREACH) and 1 deadlock state (S_TRAP),
    //    plus dynamic OOB, div-by-zero, tri-state contention, and dead branch.
    let sv_fsm = r#"
module fsm_dut (
    input  logic       clk,
    input  logic       rst_n,
    input  logic       go,
    input  logic [3:0] idx,
    input  logic [7:0] num,
    input  logic [7:0] den,
    input  logic       en0,
    input  logic       en1,
    output logic [7:0] dout,
    output logic       tri_bus
);
    typedef enum logic [1:0] { S_IDLE, S_RUN, S_TRAP, S_UNREACH } state_t;
    state_t state, next_state;
    logic [7:0] mem [0:5];

    assign tri_bus = en0 ? num[0] : 1'bz;
    assign tri_bus = en1 ? den[0] : 1'bz;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= S_IDLE;
            dout  <= 8'd0;
        end else begin
            state <= next_state;
            if (go && !go) dout <= num / den;
            else dout <= mem[idx];
        end
    end

    always_comb begin
        next_state = state;
        case (state)
            S_IDLE: if (go) next_state = S_RUN;
            S_RUN:  next_state = S_TRAP;
            S_TRAP: next_state = S_TRAP;
            default: next_state = S_IDLE;
        endcase
    end
endmodule
"#;
    let vhd_fsm = r#"
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity fsm_dut is
    port (
        clk     : in  std_logic;
        rst_n   : in  std_logic;
        go      : in  std_logic;
        idx     : in  unsigned(3 downto 0);
        num     : in  unsigned(7 downto 0);
        den     : in  unsigned(7 downto 0);
        en0     : in  std_logic;
        en1     : in  std_logic;
        dout    : out unsigned(7 downto 0);
        tri_bus : out std_logic
    );
end entity fsm_dut;

architecture rtl of fsm_dut is
    type state_t is (S_IDLE, S_RUN, S_TRAP, S_UNREACH);
    signal state, next_state : state_t;
    type mem_t is array (0 to 5) of unsigned(7 downto 0);
    signal mem : mem_t;
begin
    tri_bus <= num(0) when en0 = '1' else 'Z';
    tri_bus <= den(0) when en1 = '1' else 'Z';

    p_fsm_seq : process (clk, rst_n)
    begin
        if rst_n = '0' then
            state <= S_IDLE;
            dout  <= (others => '0');
        elsif rising_edge(clk) then
            state <= next_state;
            if go = '1' and go = '0' then
                dout <= num / den;
            else
                dout <= mem(to_integer(idx));
            end if;
        end if;
    end process p_fsm_seq;

    p_fsm_comb : process (all)
    begin
        next_state <= state;
        case state is
            when S_IDLE =>
                if go = '1' then
                    next_state <= S_RUN;
                end if;
            when S_RUN =>
                next_state <= S_TRAP;
            when S_TRAP =>
                next_state <= S_TRAP;
            when others =>
                next_state <= S_IDLE;
        end case;
    end process p_fsm_comb;
end architecture rtl;
"#;
    fs::write(dir.join("fsm_sv.sv"), sv_fsm).unwrap();
    fs::write(dir.join("fsm_vhd.vhd"), vhd_fsm).unwrap();
    fs::write(dir.join("sv.f"), "fsm_sv.sv\n").unwrap();
    fs::write(dir.join("vhd.f"), "fsm_vhd.vhd\n").unwrap();

    let sv_formal_json = dir.join("formal_sv.json");
    let vhd_formal_json = dir.join("formal_vhd.json");
    for (fl, out_j) in [("sv.f", &sv_formal_json), ("vhd.f", &vhd_formal_json)] {
        let out = Command::new(cli)
            .args([
                "formal",
                "--filelist",
                dir.join(fl).to_str().unwrap(),
                "--module",
                "fsm_dut",
                "--cache-dir",
                dir.join(format!("cache_{fl}")).to_str().unwrap(),
                "--json-out",
                out_j.to_str().unwrap(),
            ])
            .output()
            .expect("run formal");
        assert!(
            out.status.success() && out_j.is_file(),
            "formal failed for {fl}\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let sv_rep: Value =
        serde_json::from_str(&fs::read_to_string(&sv_formal_json).unwrap()).unwrap();
    let vhd_rep: Value =
        serde_json::from_str(&fs::read_to_string(&vhd_formal_json).unwrap()).unwrap();

    assert_eq!(sv_rep["fsms"].as_array().unwrap().len(), 1);
    assert_eq!(vhd_rep["fsms"].as_array().unwrap().len(), 1);
    assert_eq!(
        sv_rep["fsms"][0]["static_unreachable_states"],
        vhd_rep["fsms"][0]["static_unreachable_states"]
    );
    assert_eq!(
        sv_rep["fsms"][0]["static_deadlock_states"],
        vhd_rep["fsms"][0]["static_deadlock_states"]
    );

    let prop_rules = |rep: &Value| -> BTreeSet<String> {
        rep["synthesized_properties"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["rule_id"].as_str().map(ToString::to_string))
            .collect()
    };
    let sv_l4 = prop_rules(&sv_rep);
    let vhd_l4 = prop_rules(&vhd_rep);
    for rule in [
        "VC-L4-DYNAMIC-OOB",
        "VC-L4-DIV-BY-ZERO",
        "VC-L4-TRISTATE-CONTENTION",
        "VC-L4-DEAD-BRANCH",
        "VC-L4-FSM-UNREACHABLE",
        "VC-L4-FSM-DEADLOCK",
    ] {
        assert!(sv_l4.contains(rule), "SV formal missing {rule}: {sv_l4:?}");
        assert!(
            vhd_l4.contains(rule),
            "VHDL formal missing {rule}: {vhd_l4:?}"
        );
    }

    // 2. `.vcilm` export directly from a pure-VHDL module!
    let vcilm_out = dir.join("fsm_dut.vcilm");
    let exp = Command::new(cli)
        .args([
            "ilm-export",
            "--filelist",
            dir.join("vhd.f").to_str().unwrap(),
            "--module",
            "fsm_dut",
            "--cache-dir",
            dir.join("cache_ilm").to_str().unwrap(),
            "--out",
            vcilm_out.to_str().unwrap(),
        ])
        .output()
        .expect("run ilm-export on VHDL");
    assert!(
        exp.status.success() && vcilm_out.is_file(),
        "VHDL ilm-export failed:\nstderr={}",
        String::from_utf8_lossy(&exp.stderr)
    );
    let arc = VcIlmArchive::load_from_path(&vcilm_out).expect("load VHDL .vcilm");
    assert_eq!(arc.module_name, "fsm_dut");
    assert!(
        arc.ilm
            .clock_reset_roles
            .iter()
            .any(|r| r.port_name == "clk")
    );

    // 3. Incremental edit on a VHDL child file propagates Tier-1 vs Tier-2 to a mixed SV parent!
    let mix_dir = dir.join("mix_inc");
    fs::create_dir_all(&mix_dir).unwrap();
    let vhd_leaf = mix_dir.join("leaf_v.vhd");
    let sv_parent = mix_dir.join("parent_sv.sv");
    let leaf_orig = r#"
entity leaf_v is
    port (
        a : in  std_logic_vector(7 downto 0);
        y : out std_logic_vector(7 downto 0)
    );
end entity leaf_v;
architecture rtl of leaf_v is
begin
    y <= a;
end architecture rtl;
"#;
    let parent_orig = r#"
module parent_sv (
    input  logic [7:0] din,
    output logic [7:0] dout
);
    leaf_v u_leaf (.a(din), .y(dout));
endmodule
"#;
    fs::write(&vhd_leaf, leaf_orig).unwrap();
    fs::write(&sv_parent, parent_orig).unwrap();
    let (mut db, _) = VeriCoreDb::build_cold(DbConfig {
        root_dir: mix_dir.clone(),
        cache_dir: mix_dir.join(".cache"),
        source_files: vec![sv_parent],
        vhdl_files: vec![vhd_leaf.clone()],
        ..DbConfig::default()
    })
    .expect("build mixed DB");

    // Body-only VHDL edit -> Tier1BodyOnly (parent SV NOT re-elaborated!)
    let leaf_body_edit = leaf_orig.replace("y <= a;", "y <= not a;");
    let r1 = db
        .apply_file_edit(&vhd_leaf, &leaf_body_edit)
        .expect("tier1 vhdl edit");
    assert_eq!(r1.tier, EditTier::Tier1BodyOnly);
    assert_eq!(r1.reelaborated_modules, vec!["leaf_v".to_string()]);

    // Port-width VHDL edit -> Tier2InterfaceChange (parent SV IS re-elaborated!)
    let leaf_port_edit = leaf_orig.replace("7 downto 0", "15 downto 0");
    let r2 = db
        .apply_file_edit(&vhd_leaf, &leaf_port_edit)
        .expect("tier2 vhdl edit");
    assert_eq!(r2.tier, EditTier::Tier2InterfaceChange);
    assert!(r2.reelaborated_modules.iter().any(|m| m == "parent_sv"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn remaining_rules_and_bidirectional_mixed_language_boundary_parity() {
    let dir = temp_dir("extra_rules_and_bidir");
    let cli = env!("CARGO_BIN_EXE_vericore-cli");

    // 1. Remaining L1 / L2 / L3 (.lib dont_use) / L4 (case full_case) rules parity.
    let tiny_lib = r#"
library (test_parity_lib) {
  cell (BAD_CELL) {
    dont_use : true;
    pin (A) { direction : input; }
    pin (Y) { direction : output; function : "A"; }
  }
}
"#;
    let lib_path = dir.join("tiny.lib");
    fs::write(&lib_path, tiny_lib).unwrap();

    let sv_dir = dir.join("sv_extra");
    fs::create_dir_all(&sv_dir).unwrap();
    let sv_src = r#"
module child_defp #(parameter int P = 1) (input logic a, output logic y);
    assign y = a;
endmodule

module extra_dut (
    input  logic       en,
    input  logic [1:0] sel,
    input  logic       din,
    output logic       q_comb,
    output logic       q_mw,
    output logic       q_cell,
    output logic       q_gen
);
    // VC-L1-NO-DEFPARAM
    child_defp u_c (.a(din), .y(q_gen));
    defparam u_c.P = 2;

    // VC-L1-IMPLICIT-NET (`w_imp` never declared)
    assign w_imp = din;

    // VC-L1-UNNAMED-GENERATE
    if (1) begin
        logic g_unused;
        assign g_unused = w_imp;
    end

    // VC-L2-INFER-COMB-IN-LATCH + VC-L2-MULTI-WRITE-EXPR + VC-L4-CASE-FULL-PARALLEL
    int tmp_mw;
    always_latch begin
        q_comb = din;
        tmp_mw = 0;
        q_mw = (tmp_mw++) + (++tmp_mw) != 0;
        case (sel) // synopsys full_case parallel_case
            2'b00: q_comb = en;
            2'b01: q_comb = ~en;
        endcase
    end

    // VC-L3-LIB-DONT-USE
    BAD_CELL u_bad (.A(din), .Y(q_cell));
endmodule
"#;
    fs::write(sv_dir.join("extra_dut.sv"), sv_src).unwrap();
    let sv_fl = sv_dir.join("sv.f");
    fs::write(&sv_fl, "extra_dut.sv\n").unwrap();

    let vhd_dir = dir.join("vhd_extra");
    fs::create_dir_all(&vhd_dir).unwrap();
    let vhd_src = r#"
library ieee;
use ieee.std_logic_1164.all;

entity extra_dut is
    port (
        en     : in  std_logic;
        sel    : in  std_logic_vector(1 downto 0);
        din    : in  std_logic;
        q_comb : out std_logic;
        q_mw   : out std_logic;
        q_cell : out std_logic;
        q_gen  : out std_logic
    );
end entity extra_dut;

architecture rtl of extra_dut is
    component BAD_CELL is
        port (
            A : in  std_logic;
            Y : out std_logic
        );
    end component;
begin
    -- VC-L1-IMPLICIT-NET (`w_imp` never declared)
    w_imp <= din;

    -- VC-L1-UNNAMED-GENERATE
    if true generate
        q_gen <= w_imp;
    end generate;

    -- VC-L2-INFER-COMB-IN-LATCH + VC-L2-MULTI-WRITE-EXPR + VC-L4-CASE-FULL-PARALLEL
    p_latch_comb : process (en, sel, din) -- vericore: latch
    begin
        q_comb <= din;
        q_mw <= '0';
        q_mw <= din;
        case sel is -- synthesis full_case parallel_case
            when "00" => q_comb <= en;
            when others => q_comb <= din;
        end case;
    end process p_latch_comb;

    -- VC-L3-LIB-DONT-USE
    u_bad : BAD_CELL
        port map (A => din, Y => q_cell);
end architecture rtl;

-- VC-L1-NO-DEFPARAM (VHDL out-of-band configuration `generic map` override equivalent)
configuration cfg_extra of extra_dut is
    for rtl
        for u_bad : BAD_CELL
            use entity work.BAD_CELL generic map (P => 2);
        end for;
    end for;
end configuration cfg_extra;
"#;
    fs::write(vhd_dir.join("extra_dut.vhd"), vhd_src).unwrap();
    let vhd_fl = vhd_dir.join("vhd.f");
    fs::write(&vhd_fl, "extra_dut.vhd\n").unwrap();

    let lib_arg = lib_path.to_str().unwrap();
    let sv_rules = run_ci_and_collect_rules(&sv_dir, &sv_fl, &["--lib", lib_arg]);
    let vhd_rules = run_ci_and_collect_rules(&vhd_dir, &vhd_fl, &["--lib", lib_arg]);

    for rule in [
        "VC-L1-NO-DEFPARAM",
        "VC-L1-IMPLICIT-NET",
        "VC-L1-UNNAMED-GENERATE",
        "VC-L2-INFER-COMB-IN-LATCH",
        "VC-L2-MULTI-WRITE-EXPR",
        "VC-L3-LIB-DONT-USE",
    ] {
        assert!(sv_rules.contains(rule), "SV missing {rule}: {sv_rules:?}");
        assert!(
            vhd_rules.contains(rule),
            "VHDL missing {rule} (SV had it!): {vhd_rules:?}"
        );
    }

    // Verify VC-L4-CASE-FULL-PARALLEL parity in `vericore-cli formal`.
    for (sub, fl) in [(&sv_dir, &sv_fl), (&vhd_dir, &vhd_fl)] {
        let out_j = sub.join("formal_case.json");
        let out = Command::new(cli)
            .args([
                "formal",
                "--filelist",
                fl.to_str().unwrap(),
                "--module",
                "extra_dut",
                "--cache-dir",
                sub.join("fcache").to_str().unwrap(),
                "--json-out",
                out_j.to_str().unwrap(),
            ])
            .output()
            .expect("formal extra_dut");
        assert!(out.status.success() && out_j.is_file());
        let rep: Value = serde_json::from_str(&fs::read_to_string(&out_j).unwrap()).unwrap();
        let has_case_prop = rep["synthesized_properties"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["rule_id"].as_str() == Some("VC-L4-CASE-FULL-PARALLEL"));
        assert!(has_case_prop, "Missing VC-L4-CASE-FULL-PARALLEL in {sub:?}");
    }

    // 2. Bidirectional Mixed-Language Boundary Parity:
    //    Direction A: VHDL Top -> Verilog Core
    //    Direction B: Verilog Top -> VHDL Component
    //    Direction C: 3-Layer Alternating Verilog Top -> VHDL Mid -> Verilog Leaf
    let dir_a = dir.join("dir_a_vhdl_top_sv_core");
    fs::create_dir_all(&dir_a).unwrap();
    fs::write(
        dir_a.join("sv_core.sv"),
        r#"
module sv_core (
    input  logic       clk,
    input  logic       in_a,
    input  logic       loop_in,
    output logic       out_y,
    output logic       loop_out
);
    assign out_y    = in_a & clk;
    assign loop_out = ~loop_in;
endmodule
"#,
    )
    .unwrap();
    fs::write(
        dir_a.join("vhdl_top.vhd"),
        r#"
library ieee;
use ieee.std_logic_1164.all;

entity vhdl_top is
    port (
        clk : in  std_logic;
        y   : out std_logic
    );
end entity vhdl_top;

architecture rtl of vhdl_top is
    component sv_core is
        port (
            clk      : in  std_logic;
            in_a     : in  std_logic;
            loop_in  : in  std_logic;
            out_y    : out std_logic;
            loop_out : out std_logic
        );
    end component;
    signal w_undrv, w_unld, w_fb_a, w_fb_b : std_logic;
begin
    u_core : sv_core
        port map (
            clk      => clk,
            in_a     => w_undrv,
            loop_in  => w_fb_a,
            out_y    => w_unld,
            loop_out => w_fb_b
        );
    w_fb_a <= not w_fb_b;
    y      <= w_fb_b;
end architecture rtl;
"#,
    )
    .unwrap();
    let fl_a = dir_a.join("dir_a.f");
    fs::write(&fl_a, "sv_core.sv\nvhdl_top.vhd\n").unwrap();

    let dir_b = dir.join("dir_b_sv_top_vhdl_comp");
    fs::create_dir_all(&dir_b).unwrap();
    fs::write(
        dir_b.join("vhdl_comp.vhd"),
        r#"
library ieee;
use ieee.std_logic_1164.all;

entity vhdl_comp is
    port (
        clk      : in  std_logic;
        in_a     : in  std_logic;
        loop_in  : in  std_logic;
        out_y    : out std_logic;
        loop_out : out std_logic
    );
end entity vhdl_comp;

architecture rtl of vhdl_comp is
begin
    out_y    <= in_a and clk;
    loop_out <= not loop_in;
end architecture rtl;
"#,
    )
    .unwrap();
    fs::write(
        dir_b.join("sv_top.sv"),
        r#"
module sv_top (
    input  logic clk,
    output logic y
);
    logic w_undrv, w_unld, w_fb_a, w_fb_b;
    vhdl_comp u_comp (
        .clk      (clk),
        .in_a     (w_undrv),
        .loop_in  (w_fb_a),
        .out_y    (w_unld),
        .loop_out (w_fb_b)
    );
    assign w_fb_a = ~w_fb_b;
    assign y      = w_fb_b;
endmodule
"#,
    )
    .unwrap();
    let fl_b = dir_b.join("dir_b.f");
    fs::write(&fl_b, "vhdl_comp.vhd\nsv_top.sv\n").unwrap();

    let rules_a = run_ci_and_collect_rules(&dir_a, &fl_a, &["--top", "vhdl_top"]);
    let rules_b = run_ci_and_collect_rules(&dir_b, &fl_b, &["--top", "sv_top"]);

    // Neither direction may produce unresolved blackboxes across the cross-language boundary!
    assert!(
        !rules_a.contains("VC-L3-UNRESOLVED-BBOX"),
        "Dir A (VHDL top -> SV core) had unresolved bbox: {rules_a:?}"
    );
    assert!(
        !rules_b.contains("VC-L3-UNRESOLVED-BBOX"),
        "Dir B (SV top -> VHDL comp) had unresolved bbox: {rules_b:?}"
    );
    for rule in [
        "VC-L3-UNDRIVEN-IN-TERM",
        "VC-L3-UNLOADED-OUT-TERM",
        "VC-L3-COMB-LOOP",
    ] {
        assert!(
            rules_a.contains(rule),
            "Dir A (VHDL top -> SV core) missing {rule}: {rules_a:?}"
        );
        assert!(
            rules_b.contains(rule),
            "Dir B (SV top -> VHDL comp) missing {rule}: {rules_b:?}"
        );
    }

    // Direction C: 3-Layer Alternating `Verilog Top -> VHDL Mid -> Verilog Leaf` sandwich!
    let dir_c = dir.join("dir_c_sandwich");
    fs::create_dir_all(&dir_c).unwrap();
    fs::write(
        dir_c.join("leaf_sv.sv"),
        "module leaf_sv (input logic a, output logic y); assign y = ~a; endmodule\n",
    )
    .unwrap();
    fs::write(
        dir_c.join("mid_vhd.vhd"),
        r#"
library ieee;
use ieee.std_logic_1164.all;
entity mid_vhd is
    port (a : in std_logic; y : out std_logic);
end entity mid_vhd;
architecture rtl of mid_vhd is
    component leaf_sv is
        port (a : in std_logic; y : out std_logic);
    end component;
begin
    u_leaf : leaf_sv port map (a => a, y => y);
end architecture rtl;
"#,
    )
    .unwrap();
    fs::write(
        dir_c.join("top_sv.sv"),
        "module top_sv (input logic a, output logic y); mid_vhd u_mid (.a(a), .y(y)); endmodule\n",
    )
    .unwrap();
    let fl_c = dir_c.join("dir_c.f");
    fs::write(&fl_c, "leaf_sv.sv\nmid_vhd.vhd\ntop_sv.sv\n").unwrap();
    let rules_c = run_ci_and_collect_rules(&dir_c, &fl_c, &["--top", "top_sv"]);
    assert!(
        !rules_c.contains("VC-L3-UNRESOLVED-BBOX"),
        "Dir C (SV -> VHDL -> SV sandwich) had unresolved bbox: {rules_c:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn neorv32_vhdl_regressions_and_bidirectional_lsp_navigation() {
    let dir = temp_dir("neorv32_reg_lsp");

    // 1. NEORV32 precision regressions:
    //    - Record field bit-packing & enum-indexed array of records (`iodev_rsp(IODEV_A).data`/`.ack`)
    //    - IEEE 1076 null `for`-generate range (`NUM_REGIONS = 0` -> `-1 downto 0` = 0 iterations!)
    //    - `boolean(...)`, `sel_natural_f(...)`, three-valued `false and (G > 0)`, mutually-exclusive
    //      symbolic generate guards (`if ARCHSEL = 0` vs `if ARCHSEL = 1`)
    //    - Unconstrained `natural` generic without `:= default` (no bogus `-1..0` OOB!)
    let vhd_reg = r#"
library ieee;
use ieee.std_logic_1164.all;

package neorv32_mini_pkg is
    type bus_rsp_t is record
        data : std_ulogic_vector(31 downto 0);
        ack  : std_ulogic;
        err  : std_ulogic;
    end record;
    constant rsp_term_c : bus_rsp_t := (data => (others => '0'), ack => '0', err => '0');
end package neorv32_mini_pkg;

library ieee;
use ieee.std_logic_1164.all;
use work.neorv32_mini_pkg.all;

entity neorv32_reg_dut is
    generic (
        TAG_WIDTH   : natural;
        ARCHSEL     : natural;
        NUM_REGIONS : natural range 0 to 16 := 0;
        DUAL_CORE   : boolean := false;
        GPIO_NUM    : natural := 0
    );
    port (
        clk_i   : in  std_ulogic;
        rstn_i  : in  std_ulogic;
        din_i   : in  std_ulogic_vector(31 downto 0);
        tag_o   : out std_ulogic_vector(31 downto 0);
        arch_o  : out std_ulogic;
        fail_o  : out std_ulogic;
        rsp_o   : out bus_rsp_t
    );
end entity neorv32_reg_dut;

architecture rtl of neorv32_reg_dut is
    constant num_cores_c : natural := sel_natural_f(DUAL_CORE, 2, 1);
    constant gpio_en_c   : boolean := boolean(GPIO_NUM > 0);
    type dev_enum_t is (DEV_A, DEV_B);
    type dev_rsp_arr_t is array (dev_enum_t) of bus_rsp_t;
    signal dev_rsp : dev_rsp_arr_t;
    signal fail_chain : std_ulogic_vector(NUM_REGIONS downto 0);
begin
    -- Unconstrained generic symbolic slice partition (must NOT trigger OOB or multi-driven!)
    tag_o(TAG_WIDTH-1 downto 0) <= din_i(TAG_WIDTH-1 downto 0);
    tag_o(31 downto TAG_WIDTH)  <= (others => '0');

    -- Mutually exclusive symbolic integer guards (must NOT both elaborate!)
    arch0_gen : if (ARCHSEL = 0) generate
        arch_o <= din_i(0);
    end generate;
    arch1_gen : if (ARCHSEL = 1) generate
        arch_o <= not din_i(0);
    end generate;

    -- Null for-generate range (`-1 downto 0` when NUM_REGIONS = 0): 0 iterations!
    fail_chain(NUM_REGIONS) <= din_i(1);
    pmp_prio_gen : for r in NUM_REGIONS-1 downto 0 generate
        fail_chain(r) <= fail_chain(r + 1);
    end generate;
    fail_o <= fail_chain(0);

    -- `boolean(GPIO_NUM > 0)` + `sel_natural_f` + array-of-records disjoint field writes
    gpio_on : if gpio_en_c and (TAG_WIDTH > 0) generate
        dev_rsp(DEV_A) <= rsp_term_c;
    end generate;
    gpio_off : if not gpio_en_c generate
        dev_rsp(DEV_A).data <= din_i;
        dev_rsp(DEV_A).ack  <= '1';
        dev_rsp(DEV_A).err  <= '0';
    end generate;

    single_core : if num_cores_c = 1 generate
        dev_rsp(DEV_B) <= rsp_term_c;
    end generate;
    dual_core : if num_cores_c = 2 generate
        dev_rsp(DEV_B).data <= din_i;
    end generate;

    p_out : process (clk_i, rstn_i)
    begin
        if rstn_i = '0' then
            rsp_o <= rsp_term_c;
        elsif rising_edge(clk_i) then
            rsp_o <= dev_rsp(DEV_A);
        end if;
    end process p_out;
end architecture rtl;
"#;
    let reg_dir = dir.join("reg");
    fs::create_dir_all(&reg_dir).unwrap();
    fs::write(reg_dir.join("neorv32_reg_dut.vhd"), vhd_reg).unwrap();
    let reg_fl = reg_dir.join("reg.f");
    fs::write(&reg_fl, "neorv32_reg_dut.vhd\n").unwrap();
    let reg_rules = run_ci_and_collect_rules(&reg_dir, &reg_fl, &["--top", "neorv32_reg_dut"]);
    for forbidden in [
        "VC-L2-INDEX-OOB-STATIC",
        "VC-L2-MULTI-DRIVEN",
        "VC-L3-HIER-MULTI-DRIVEN",
        "VC-L3-COMB-LOOP",
    ] {
        assert!(
            !reg_rules.contains(forbidden),
            "NEORV32 VHDL regression triggered false-positive {forbidden}: {reg_rules:?}"
        );
    }

    // 2. Verilog-2001 `(* src="..." *) always @(posedge clk)` parity for `VC-L3-FLOP-NO-RESET`.
    let v2k_dir = dir.join("v2k");
    fs::create_dir_all(&v2k_dir).unwrap();
    fs::write(
        v2k_dir.join("v2k_flop.v"),
        r#"
module v2k_flop (
    input  clk_i,
    input  d_i,
    output reg q_o
);
    (* src="neorv32_cpu.vhd:100.5" *) always @(posedge clk_i)
        q_o <= d_i;
endmodule
"#,
    )
    .unwrap();
    let v2k_fl = v2k_dir.join("v2k.f");
    fs::write(&v2k_fl, "v2k_flop.v\n").unwrap();
    let v2k_rules = run_ci_and_collect_rules(&v2k_dir, &v2k_fl, &["--top", "v2k_flop"]);
    assert!(
        v2k_rules.contains("VC-L3-FLOP-NO-RESET"),
        "Verilog-2001 attributed always @(posedge) missed VC-L3-FLOP-NO-RESET: {v2k_rules:?}"
    );

    // 3. Bidirectional LSP Navigation (`goto_definition`, `hover_at`, `document_symbols`)
    //    across BOTH `SV -> VHDL` (`.port(...)`) AND `VHDL -> SV` (`port => ...`).
    let lsp_dir = dir.join("lsp_bidir");
    fs::create_dir_all(&lsp_dir).unwrap();
    let sv_leaf_path = lsp_dir.join("sv_leaf.sv");
    let vhd_mid_path = lsp_dir.join("vhd_mid.vhd");
    let sv_top_path = lsp_dir.join("sv_top.sv");

    let sv_leaf_src = "module sv_leaf (\n    input  logic [7:0] leaf_din,\n    output logic [7:0] leaf_dout\n);\n    assign leaf_dout = ~leaf_din;\nendmodule\n";
    let vhd_mid_src = r#"library ieee;
use ieee.std_logic_1164.all;

entity vhd_mid is
    port (
        mid_din  : in  std_ulogic_vector(7 downto 0);
        mid_dout : out std_ulogic_vector(7 downto 0)
    );
end entity vhd_mid;

architecture rtl of vhd_mid is
    component sv_leaf is
        port (
            leaf_din  : in  std_ulogic_vector(7 downto 0);
            leaf_dout : out std_ulogic_vector(7 downto 0)
        );
    end component;
begin
    u_leaf : sv_leaf
        port map (
            leaf_din  => mid_din,
            leaf_dout => mid_dout
        );
end architecture rtl;
"#;
    let sv_top_src = "module sv_top (\n    input  logic [7:0] top_in,\n    output logic [7:0] top_out\n);\n    vhd_mid u_mid (\n        .mid_din  (top_in),\n        .mid_dout (top_out)\n    );\nendmodule\n";

    fs::write(&sv_leaf_path, sv_leaf_src).unwrap();
    fs::write(&vhd_mid_path, vhd_mid_src).unwrap();
    fs::write(&sv_top_path, sv_top_src).unwrap();

    let (mut db, _) = VeriCoreDb::build_cold(DbConfig {
        root_dir: lsp_dir.clone(),
        cache_dir: lsp_dir.join(".cache"),
        source_files: vec![sv_leaf_path.clone(), sv_top_path.clone()],
        vhdl_files: vec![vhd_mid_path.clone()],
        ..DbConfig::default()
    })
    .expect("build mixed LSP DB");
    let index = SymbolIndex::build_from_db(&mut db, &BTreeMap::new()).expect("build SymbolIndex");

    // Document symbols work on BOTH SV and VHDL files!
    assert!(!document_symbols(&index, &sv_top_path).is_empty());
    assert!(!document_symbols(&index, &vhd_mid_path).is_empty());

    // SV -> VHDL: entity goto-definition (`vhd_mid` at line 5, col 5) and port goto-definition (`.mid_din` at line 6, col 10)
    let sv_to_vhd_ent = goto_definition(&index, &sv_top_path, sv_top_src, 5, 5);
    assert!(
        sv_to_vhd_ent
            .iter()
            .any(|l| l.span.file.ends_with("vhd_mid.vhd")),
        "SV->VHDL entity goto_definition failed: {sv_to_vhd_ent:?}"
    );
    let sv_to_vhd_port = goto_definition(&index, &sv_top_path, sv_top_src, 6, 10);
    assert!(
        sv_to_vhd_port
            .iter()
            .any(|l| l.span.file.ends_with("vhd_mid.vhd") && l.span.start_line == 6),
        "SV->VHDL port goto_definition failed: {sv_to_vhd_port:?}"
    );

    // VHDL -> SV: module goto-definition (`sv_leaf` at line 19, col 14) and port goto-definition (`leaf_din =>` at line 21, col 13)
    let vhd_to_sv_mod = goto_definition(&index, &vhd_mid_path, vhd_mid_src, 19, 14);
    assert!(
        vhd_to_sv_mod
            .iter()
            .any(|l| l.span.file.ends_with("sv_leaf.sv")),
        "VHDL->SV module goto_definition failed: {vhd_to_sv_mod:?}"
    );
    let vhd_to_sv_port = goto_definition(&index, &vhd_mid_path, vhd_mid_src, 21, 13);
    assert!(
        vhd_to_sv_port
            .iter()
            .any(|l| l.span.file.ends_with("sv_leaf.sv") && l.span.start_line == 2),
        "VHDL->SV port goto_definition failed: {vhd_to_sv_port:?}"
    );

    // Hover on VHDL port uses `vhdl` code block, hover on SV port from VHDL `leaf_din =>` shows 8-bit SV port!
    let vhd_hover = hover_at(&index, &vhd_mid_path, vhd_mid_src, 6, 10).expect("VHDL port hover");
    assert!(
        vhd_hover.markdown.contains("```vhdl"),
        "got: {}",
        vhd_hover.markdown
    );
    assert!(
        vhd_hover.markdown.contains("8-bit"),
        "got: {}",
        vhd_hover.markdown
    );

    let xlang_hover =
        hover_at(&index, &vhd_mid_path, vhd_mid_src, 21, 13).expect("VHDL->SV port hover");
    assert!(
        xlang_hover.markdown.contains("leaf_din"),
        "got: {}",
        xlang_hover.markdown
    );
    assert!(
        xlang_hover.markdown.contains("8-bit"),
        "got: {}",
        xlang_hover.markdown
    );

    let _ = fs::remove_dir_all(&dir);
}
