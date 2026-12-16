#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use vericore_ir::{ClkRstRole, PortDirection};
use vericore_libdb::{LibDb, LibPinDir};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "vericore_libdb_{label}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

const SAMPLE_LIB: &str = r#"
/* Synthetic clean-room Liberty library for unit & E2E verification */
library (synth_stdcells_tt) {
    delay_model : table_lookup;
    lu_table_template (delay_7x7) {
        variable_1 : input_net_transition;
        variable_2 : total_output_net_capacitance;
        index_1 ("0.01, 0.05, 0.1, 0.2");
        index_2 ("0.001, 0.01, 0.05, 0.1");
    }

    type (bus_addr_6) {
        base_type : array;
        data_type : bit;
        bit_width : 6;
        bit_from : 5;
        bit_to : 0;
    }

    type (bus_data_32) {
        base_type : array;
        data_type : bit;
        bit_width : 32;
        bit_from : 31;
        bit_to : 0;
    }

    cell (AND2_X1) {
        area : 1.2;
        pg_pin (VDD) { voltage_name : VDD; pg_type : primary_power; }
        pg_pin (VSS) { voltage_name : VSS; pg_type : primary_ground; }
        pin (A1) { direction : input; capacitance : 0.002; }
        pin (A2) { direction : input; capacitance : 0.002; }
        pin (ZN) {
            direction : output;
            function : "(A1 * A2)";
            timing () {
                related_pin : "A1";
                cell_rise (delay_7x7) {
                    values ("0.01, 0.02", \
                            "0.03, 0.04");
                }
            }
            internal_power () {
                related_pin : "A1";
                rise_power (delay_7x7) { values ("0.1, 0.2"); }
            }
        }
    }

    cell (DFFR_X1) {
        ff (IQ, IQN) {
            clocked_on : "CK";
            next_state : "D";
            clear : "!RN";
        }
        pg_pin (VDD) { pg_type : primary_power; }
        pin (CK) { direction : input; clock : true; }
        pin (RN) { direction : input; }
        pin (D)  { direction : input; }
        pin (Q)  { direction : output; function : "IQ"; }
        pin (INT_NODE) { direction : internal; }
    }

    cell (ICG_X4) {
        clock_gating_integrated_cell : latch_posedge_precontrol;
        pin (CK)  { direction : input; clock : true; clock_gate_clock_pin : true; }
        pin (EN)  { direction : input; clock_gate_enable_pin : true; }
        pin (TE)  { direction : input; clock_gate_enable_pin : true; }
        pin (GCK) { direction : output; clock_gate_out_pin : true; }
    }

    cell (TBUF_X2) {
        dont_use : true;
        pin (A)  { direction : input; }
        pin (OE) { direction : input; }
        pin (Z)  { direction : output; function : "A"; three_state : "!OE"; }
    }

    cell (TIEHI_X1) {
        pin (Z) { direction : output; function : "1"; }
    }

    cell (PAD_BI) {
        pad_cell : true;
        pin (PAD) { direction : inout; }
        pin (I)   { direction : input; }
        pin (O)   { direction : output; function : "PAD"; }
    }

    cell (SRAM_64X32) {
        is_macro_cell : true;
        memory () {
            type : ram;
            address_width : 6;
            word_width : 32;
        }
        pg_pin (VDD) { pg_type : primary_power; }
        pg_pin (VSS) { pg_type : primary_ground; }
        pin (CLK) { direction : input; clock : true; }
        pin (CEB) { direction : input; }
        pin (WEB) { direction : input; }
        bus (A) {
            bus_type : bus_addr_6;
            direction : input;
        }
        bus (D) {
            bus_type : bus_data_32;
            direction : input;
        }
        bus (Q) {
            bus_type : bus_data_32;
            direction : output;
        }
    }
}
"#;

#[test]
fn parse_stdcells_icg_sram_and_roundtrip_libdb_fast() {
    let lib = LibDb::parse_lib_str("synth.lib", SAMPLE_LIB).expect("parse sample lib");
    assert_eq!(lib.name, "synth_stdcells_tt");
    assert_eq!(lib.cells.len(), 7);

    let mut db = LibDb::new();
    db.merge_library(lib);
    let stats = db.stats();
    assert_eq!(stats.libraries, 1);
    assert_eq!(stats.cells, 7);
    assert_eq!(stats.clock_gates, 1);
    assert_eq!(stats.sequential_ffs, 1);
    assert_eq!(stats.macros, 1);
    assert_eq!(stats.memories, 1);
    assert_eq!(stats.pads, 1);
    assert_eq!(stats.dont_use_cells, 1);

    // 1. Combinational AND2: PG pins excluded, feedthroughs A1->ZN & A2->ZN extracted.
    let and2 = db.get_cell("AND2_X1").expect("AND2_X1");
    let and2_stub = and2.to_module_stub();
    assert_eq!(and2_stub.ports.len(), 3);
    assert!(!and2_stub.ports.iter().any(|p| p.name == "VDD"));
    let and2_ilm = and2.to_lint_ilm();
    assert!(
        and2_ilm
            .feedthroughs
            .iter()
            .any(|f| f.in_port == "A1" && f.out_port == "ZN")
    );
    assert!(
        and2_ilm
            .feedthroughs
            .iter()
            .any(|f| f.in_port == "A2" && f.out_port == "ZN")
    );

    // 2. DFFR: internal pin excluded from stub, CK=Clock, RN=AsyncResetActiveLow, no combinational feedthrough.
    let dff = db.get_cell("DFFR_X1").expect("DFFR_X1");
    assert!(dff.is_sequential_ff);
    let dff_stub = dff.to_module_stub();
    assert_eq!(dff_stub.ports.len(), 4);
    assert!(!dff_stub.ports.iter().any(|p| p.name == "INT_NODE"));
    let dff_ilm = dff.to_lint_ilm();
    assert!(dff_ilm.feedthroughs.is_empty());
    assert!(
        dff_ilm
            .clock_reset_roles
            .iter()
            .any(|r| r.port_name == "CK" && r.role == ClkRstRole::Clock)
    );
    assert!(
        dff_ilm
            .clock_reset_roles
            .iter()
            .any(|r| r.port_name == "RN" && r.role == ClkRstRole::AsyncResetActiveLow)
    );

    // 3. ICG: clock_gate flag, CK->GCK feedthrough, CK=Clock.
    let icg = db.get_cell("ICG_X4").expect("ICG_X4");
    assert!(icg.is_clock_gate);
    let icg_ilm = icg.to_lint_ilm();
    assert!(
        icg_ilm
            .feedthroughs
            .iter()
            .any(|f| f.in_port == "CK" && f.out_port == "GCK")
    );

    // 4. TBUF: three_state + dont_use.
    let tbuf = db.get_cell("TBUF_X2").expect("TBUF_X2");
    assert!(tbuf.dont_use);
    assert!(
        tbuf.pins
            .iter()
            .any(|p| p.name == "Z" && p.is_three_state && p.direction == LibPinDir::Output)
    );

    // 5. TIEHI: const_outputs has 1'b1.
    let tiehi = db.get_cell("TIEHI_X1").expect("TIEHI_X1");
    let tie_ilm = tiehi.to_lint_ilm();
    assert!(
        tie_ilm
            .const_outputs
            .iter()
            .any(|c| c.port_name == "Z" && c.const_value == "1'b1")
    );

    // 6. PAD_BI: inout stub uses `wire` (valid SV!).
    let pad = db.get_cell("PAD_BI").expect("PAD_BI");
    assert!(pad.is_pad);
    let pad_sv = pad.to_module_stub().to_sv_stub();
    assert!(pad_sv.contains("inout wire PAD"));

    // 7. SRAM_64X32: bus widths resolved accurately from library `type(...)` blocks.
    let sram = db.get_cell("SRAM_64X32").expect("SRAM_64X32");
    assert!(sram.is_macro && sram.is_memory);
    let sram_stub = sram.to_module_stub();
    assert!(
        sram_stub
            .ports
            .iter()
            .any(|p| p.name == "A" && p.width == 6 && p.direction == PortDirection::Input)
    );
    assert!(
        sram_stub
            .ports
            .iter()
            .any(|p| p.name == "Q" && p.width == 32 && p.direction == PortDirection::Output)
    );
    let sram_sv = sram_stub.to_sv_stub();
    assert!(sram_sv.contains("output logic [31:0] Q"));

    // 8. Save & reload `.libdb` + directory discovery (including skipping `.lib.gz`).
    let dir = temp_dir("roundtrip");
    let lib_file = dir.join("cells.lib");
    let gz_file = dir.join("ignored.lib.gz");
    let cache_file = dir.join("tech.libdb");
    fs::write(&lib_file, SAMPLE_LIB).expect("write lib");
    fs::write(&gz_file, b"fake gz").expect("write gz");

    let mut dir_db = LibDb::new();
    let loaded_cnt = dir_db.load_lib_dir(&dir).expect("load_lib_dir");
    assert_eq!(loaded_cnt, 1);
    assert_eq!(dir_db.stats().skipped_compressed_files, 1);
    assert_eq!(dir_db.cells.len(), 7);

    dir_db.save_libdb(&cache_file).expect("save libdb");
    let t0 = Instant::now();
    let reloaded = LibDb::load_libdb(&cache_file).expect("load libdb");
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(reloaded.cells, dir_db.cells);
    assert!(elapsed_ms < 50.0, "reload took {elapsed_ms:.3} ms");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parses_standalone_per_cell_liberty_fragments_without_library_wrapper() {
    let dir = temp_dir("standalone_cell");
    let cell_lib = dir.join("tech__icg_1__tt_025C_5v00.lib");
    let header_lib = dir.join("tech__tt_025C_5v00.lib");

    fs::write(
        &header_lib,
        r#"
library (tech__tt_025C_5v00) {
    delay_model : table_lookup;
    time_unit : 1ns;
}
"#,
    )
    .expect("write header lib");

    fs::write(
        &cell_lib,
        r#"
cell ("tech__icg_1") {
    clock_gating_integrated_cell : "latch_posedge_precontrol";
    pin ("CLK") { direction : "input"; clock_gate_clock_pin : true; }
    pin ("E")   { direction : "input"; clock_gate_enable_pin : true; }
    pin ("GCLK") { direction : "output"; clock_gate_out_pin : true; function : "(CLK * E)"; }
}
"#,
    )
    .expect("write cell lib");

    let mut db = LibDb::new();
    let cnt = db
        .load_lib_dir(&dir)
        .expect("load dir with header + standalone cell");
    assert_eq!(cnt, 2);
    let cell = db.get_cell("tech__icg_1").expect("tech__icg_1 parsed");
    assert!(cell.is_clock_gate);
    assert_eq!(cell.pins.len(), 3);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn binary_and_legacy_caches_roundtrip_and_reject_corruption() {
    let dir = temp_dir("binary");
    let source = dir.join("cells.lib");
    fs::write(&source, SAMPLE_LIB).unwrap();
    let mut db = LibDb::new();
    db.load_lib_file(&source).unwrap();
    let path = dir.join("cells.libdb");
    db.save_libdb(&path).unwrap();
    let legacy = fs::metadata(&path).unwrap().len();
    assert_eq!(LibDb::load_libdb(&path).unwrap(), db);
    db.save_binary_libdb(&path).unwrap();
    let bytes = fs::read(&path).unwrap();
    assert!(bytes.len() < legacy as usize);
    assert_eq!(LibDb::load_libdb(&path).unwrap(), db);
    for n in [0, 7, 8, 16, bytes.len() / 2, bytes.len() - 1] {
        fs::write(&path, &bytes[..n]).unwrap();
        assert!(LibDb::load_libdb(&path).is_err());
    }
    let mut extra = bytes.clone();
    extra.push(0);
    fs::write(&path, extra).unwrap();
    assert!(LibDb::load_libdb(&path).is_err());
    let mut bad_count = bytes;
    bad_count[12..16].fill(0xff);
    fs::write(&path, bad_count).unwrap();
    assert!(LibDb::load_libdb(&path).is_err());
    db.schema_version += 1;
    db.save_binary_libdb(&path).unwrap();
    assert!(matches!(
        LibDb::load_libdb(&path),
        Err(vericore_libdb::LibError::UnsupportedSchema { .. })
    ));
    fs::remove_dir_all(dir).unwrap();
}
