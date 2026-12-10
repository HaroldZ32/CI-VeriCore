use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use vericore_db::{DbConfig, SourceLanguage, VeriCoreDb, classify_source_language, parse_filelist};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vericore_db_m4_{tag}_{}_{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn filelist_classifies_verilog_sv_and_vhdl_sources_without_feeding_vhdl_to_slang() {
    let dir = temp_dir("filelist_lang");
    let lib_dir = dir.join("lib");
    fs::create_dir_all(&lib_dir).unwrap();

    fs::write(dir.join("top.sv"), "module top; endmodule\n").unwrap();
    fs::write(dir.join("legacy.v"), "module legacy; endmodule\n").unwrap();
    fs::write(
        dir.join("block.vhd"),
        "entity block is port (a : in std_logic; y : out std_logic); end entity block;\n",
    )
    .unwrap();
    fs::write(
        lib_dir.join("helper.vhdl"),
        "entity helper is port (x : in std_logic; z : out std_logic); end entity helper;\n",
    )
    .unwrap();

    let fl = dir.join("mixed.f");
    fs::write(
        &fl,
        "top.sv\nlegacy.v\n-vhdl block.vhd\n+libext+.v+.sv+.vhdl\n-y lib\n",
    )
    .unwrap();

    assert_eq!(
        classify_source_language(std::path::Path::new("a.v")),
        SourceLanguage::Verilog
    );
    assert_eq!(
        classify_source_language(std::path::Path::new("a.sv")),
        SourceLanguage::SystemVerilog
    );
    assert_eq!(
        classify_source_language(std::path::Path::new("a.vhd")),
        SourceLanguage::Vhdl
    );
    assert_eq!(
        classify_source_language(std::path::Path::new("a.vhdl")),
        SourceLanguage::Vhdl
    );

    let parsed = parse_filelist(&fl).expect("parse mixed filelist");
    assert_eq!(parsed.source_files.len(), 2);
    assert_eq!(parsed.vhdl_files.len(), 2);

    // Even if someone passes `.vhd` inside `DbConfig.source_files`, VeriCoreDb routes it safely to
    // `vericore-vhdl` rather than passing VHDL syntax to Slang!
    let mut mixed_sources = parsed.source_files.clone();
    mixed_sources.extend(parsed.vhdl_files.clone());
    let (db, report) = VeriCoreDb::build_cold(DbConfig {
        root_dir: dir.clone(),
        cache_dir: dir.join(".cache"),
        source_files: mixed_sources,
        ..DbConfig::default()
    })
    .expect("cold build mixed SV + VHDL");

    assert_eq!(report.total_modules, 4);
    assert_eq!(report.vhdl_entities, 2);
    assert!(db.get_ilm("block").is_some());
    assert!(db.get_ir("block").is_some());
    assert!(db.get_ilm("helper").is_some());
    assert!(db.get_ir("helper").is_some());
    assert!(db.collect_diagnostics().is_empty());

    let _ = fs::remove_dir_all(&dir);
}
