#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use vericore_db::{DbConfig, EditTier, VeriCoreDb, parse_filelist};
use vericore_ir::DiagSeverity;
use vericore_libdb::LibDb;
use vericore_sgdc::ConstraintSet;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "vericore_m2_db_{label}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn industrial_filelist_nested_env_libdirs_and_comments() {
    let ws = temp_dir("filelist");
    let sub = ws.join("sub");
    let libv = ws.join("lib_v");
    let inc = ws.join("inc");
    fs::create_dir_all(&sub).unwrap();
    fs::create_dir_all(&libv).unwrap();
    fs::create_dir_all(&inc).unwrap();

    let a_sv = sub.join("a.sv");
    let b_v = libv.join("cell_b.v");
    let v_file = ws.join("extra_lib.v");
    fs::write(&a_sv, "module a; endmodule\n").unwrap();
    fs::write(&b_v, "module cell_b; endmodule\n").unwrap();
    fs::write(&v_file, "module extra_lib; endmodule\n").unwrap();

    // Nested sub.f with self-cycle reference to parent chip.f (must NOT infinite loop!)
    fs::write(
        sub.join("sub.f"),
        "/* nested filelist */\na.sv // inline comment\n-F ../chip.f\n",
    )
    .unwrap();

    fs::write(
        ws.join("chip.f"),
        "# Industrial chip.f\n\
         -sv -sverilog +v2k -timescale=1ns/1ps -work worklib\n\
         +incdir+inc\n\
         +define+SYNTHESIS+WIDTH=16\n\
         +libext+.v+.sv\n\
         -y lib_v\n\
         -v extra_lib.v\n\
         -F sub/sub.f\n\
         --top soc_top\n",
    )
    .unwrap();

    let parsed = parse_filelist(&ws.join("chip.f")).expect("parse_filelist");
    assert_eq!(parsed.top_modules, vec!["soc_top".to_string()]);
    assert!(parsed.defines.contains(&"SYNTHESIS".to_string()));
    assert!(parsed.defines.contains(&"WIDTH=16".to_string()));
    assert_eq!(parsed.include_dirs.len(), 1);
    assert_eq!(parsed.source_files.len(), 3);
    assert!(parsed.ignored_flags.iter().any(|f| f == "-sv"));

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn parallel_cold_build_matches_single_thread_and_supports_liberty_and_sgdc_blackbox() {
    let ws = temp_dir("parallel_lib");
    let rtl = ws.join("rtl");
    fs::create_dir_all(&rtl).unwrap();

    let lib_text = r#"
library (m2_test_lib) {
    type (bus_d8) { bit_width : 8; bit_from : 7; bit_to : 0; }
    cell (ICG_CELL) {
        clock_gating_integrated_cell : latch_posedge_precontrol;
        pg_pin (VDD) { pg_type : primary_power; }
        pin (CK)  { direction : input; clock : true; clock_gate_clock_pin : true; }
        pin (EN)  { direction : input; clock_gate_enable_pin : true; }
        pin (GCK) { direction : output; clock_gate_out_pin : true; }
    }
    cell (SRAM_MINI) {
        is_macro_cell : true;
        memory () { address_width : 4; word_width : 8; }
        pin (CLK) { direction : input; clock : true; }
        bus (D)   { bus_type : bus_d8; direction : input; }
        bus (Q)   { bus_type : bus_d8; direction : output; }
    }
}
"#;
    let mut lib_db = LibDb::new();
    lib_db.merge_library(LibDb::parse_lib_str("m2.lib", lib_text).expect("parse lib"));

    let sgdc = ConstraintSet::parse_str("m2.sgdc", "blackbox -module ANALOG_PLL\n").unwrap();

    // Create 20 modules (> PARALLEL_FILE_THRESHOLD = 16) + 1 top instantiating Liberty cells & SGDC blackbox.
    let mut files = Vec::new();
    let pkg_path = rtl.join("m2_pkg.sv");
    fs::write(
        &pkg_path,
        "package m2_pkg;\n  typedef logic [7:0] byte_t;\nendpackage\n",
    )
    .unwrap();
    files.push(pkg_path);

    for i in 0..18usize {
        let p = rtl.join(format!("leaf_{i:02}.sv"));
        fs::write(
            &p,
            format!(
                "import m2_pkg::*;\n\
                 module leaf_{i:02} (\n\
                     input  logic  clk,\n\
                     input  byte_t d,\n\
                     output byte_t q\n\
                 );\n\
                     always_ff @(posedge clk) q <= d ^ 8'h{i:02x};\n\
                 endmodule\n"
            ),
        )
        .unwrap();
        files.push(p);
    }

    let top_path = rtl.join("top_soc.sv");
    let mut top_sv = String::from(
        "import m2_pkg::*;\n\
         module top_soc (\n\
             input  logic  clk,\n\
             input  logic  en,\n\
             input  byte_t din,\n\
             output byte_t dout\n\
         );\n\
             logic gclk;\n\
             logic pll_clk;\n\
             byte_t stage [0:17];\n\
             byte_t sram_q;\n\
             ICG_CELL u_icg (.CK(clk), .EN(en), .GCK(gclk));\n\
             ANALOG_PLL u_pll (.REF(clk), .OUT(pll_clk));\n\
             SRAM_MINI u_sram (.CLK(gclk), .D(din), .Q(sram_q));\n",
    );
    for i in 0..18usize {
        let src_expr = if i == 0 {
            "sram_q".to_string()
        } else {
            format!("stage[{}]", i - 1)
        };
        top_sv.push_str(&format!(
            "    leaf_{i:02} u_l{i:02} (.clk(pll_clk), .d({src_expr}), .q(stage[{i}]));\n"
        ));
    }
    top_sv.push_str("    assign dout = stage[17];\nendmodule\n");
    fs::write(&top_path, &top_sv).unwrap();
    files.push(top_path.clone());

    let cfg_1 = DbConfig {
        root_dir: ws.clone(),
        cache_dir: ws.join("cache_1"),
        source_files: files.clone(),
        include_dirs: vec![],
        defines: vec![],
        lib_db: Some(lib_db.clone()),
        constraints: Some(sgdc.clone()),
        top_modules: vec!["top_soc".to_string()],
        jobs: 1,
        ..DbConfig::default()
    };
    let cfg_4 = DbConfig {
        cache_dir: ws.join("cache_4"),
        jobs: 4,
        ..cfg_1.clone()
    };

    let (db_1, rep_1) = VeriCoreDb::build_cold(cfg_1).expect("single-thread cold build");
    let (mut db_4, rep_4) = VeriCoreDb::build_cold(cfg_4).expect("4-thread cold build");

    assert_eq!(rep_1.total_modules, 19);
    assert_eq!(rep_4.total_modules, 19);
    assert_eq!(db_1.all_ilms(), db_4.all_ilms());

    // Zero errors on top_soc: Liberty cells (ICG_CELL, SRAM_MINI) and SGDC blackbox (ANALOG_PLL) resolved cleanly!
    let top_ir = db_4.get_ir("top_soc").expect("top_soc IR");
    let top_errs: Vec<_> = top_ir
        .diagnostics
        .iter()
        .filter(|d| d.severity == DiagSeverity::Error)
        .collect();
    assert!(
        top_errs.is_empty(),
        "unexpected errors on top_soc: {top_errs:?}"
    );

    // Interactive Tier 1 edit after parallel cold build works seamlessly (lazy main session load)!
    let leaf0_path = rtl.join("leaf_00.sv");
    let leaf0_orig = fs::read_to_string(&leaf0_path).unwrap();
    let leaf0_edit = leaf0_orig.replace("8'h00", "8'hff");
    let edit_rep = db_4
        .apply_file_edit(&leaf0_path, &leaf0_edit)
        .expect("tier1 edit after parallel build");
    assert_eq!(edit_rep.tier, EditTier::Tier1BodyOnly);
    assert_eq!(edit_rep.reelaborated_modules, vec!["leaf_00".to_string()]);

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn multi_module_same_file_achieves_100_percent_warm_cache_hit() {
    let ws = temp_dir("multi_mod_warm");
    let ext_path = ws.join("ext_leaf.v");
    let multi_path = ws.join("multi_bundle.v");
    let top_path = ws.join("top_wrap.v");

    fs::write(
        &ext_path,
        "module ext_leaf (input a, output y); assign y = ~a; endmodule\n",
    )
    .unwrap();
    fs::write(
        &multi_path,
        "module bundle_a (input a, output y); ext_leaf u_ext (.a(a), .y(y)); endmodule\n\
         module bundle_b (input a, output y); bundle_a u_a (.a(a), .y(y)); endmodule\n\
         module bundle_c (input a, output y); bundle_b u_b (.a(a), .y(y)); endmodule\n",
    )
    .unwrap();
    fs::write(
        &top_path,
        "module top_wrap (input a, output y); bundle_c u_c (.a(a), .y(y)); endmodule\n",
    )
    .unwrap();

    let cfg = DbConfig {
        root_dir: ws.clone(),
        cache_dir: ws.join("cache"),
        source_files: vec![ext_path, multi_path, top_path],
        include_dirs: vec![],
        defines: vec![],
        lib_db: None,
        constraints: None,
        top_modules: vec!["top_wrap".to_string()],
        jobs: 4,
        ..DbConfig::default()
    };

    let (_, cold) = VeriCoreDb::build_cold(cfg.clone()).expect("cold build");
    assert_eq!(cold.total_modules, 5);
    assert_eq!(cold.cache_misses, 5);

    let (_, warm) = VeriCoreDb::build_cold(cfg).expect("warm build");
    assert_eq!(warm.total_modules, 5);
    assert_eq!(
        warm.cache_hits, 5,
        "multi-module files must not create same-file cache cycles: hits={}, misses={}",
        warm.cache_hits, warm.cache_misses
    );
    assert_eq!(warm.cache_misses, 0);

    let _ = fs::remove_dir_all(&ws);
}
