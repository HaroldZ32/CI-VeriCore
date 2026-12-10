use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use vericore_db::{
    DbConfig, EditTier, SourceLanguage, VeriCoreDb, VhdlConfig, classify_source_language,
    parse_filelist,
};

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

#[test]
fn editing_vhdl_package_invalidates_vhdl_consumers_and_sv_parents() {
    let dir = temp_dir("vhdl_pkg_inval");
    let pkg_path = dir.join("defs_pkg.vhd");
    let leaf_path = dir.join("vhdl_leaf.vhd");
    let top_path = dir.join("sv_parent.sv");

    let pkg_v1 = r#"
library ieee;
use ieee.std_logic_1164.all;

package defs_pkg is
    constant DATA_W  : natural := 8;
    constant INNER_W : natural := 4;
end package defs_pkg;
"#;
    let leaf_src = r#"
library ieee;
use ieee.std_logic_1164.all;
use work.defs_pkg.all;

entity vhdl_leaf is
    port (
        d_i : in  std_logic_vector(DATA_W-1 downto 0);
        d_o : out std_logic_vector(DATA_W-1 downto 0)
    );
end entity vhdl_leaf;

architecture rtl of vhdl_leaf is
    signal scratch : std_logic_vector(INNER_W-1 downto 0);
begin
    scratch <= d_i(INNER_W-1 downto 0);
    d_o     <= d_i;
end architecture rtl;
"#;
    let top_src = r#"
module sv_parent (
    input  logic [7:0] din,
    output logic [7:0] dout
);
    vhdl_leaf u_leaf (.d_i(din), .d_o(dout));
endmodule
"#;
    fs::write(&pkg_path, pkg_v1).unwrap();
    fs::write(&leaf_path, leaf_src).unwrap();
    fs::write(&top_path, top_src).unwrap();

    let (mut db, _) = VeriCoreDb::build_cold(DbConfig {
        root_dir: dir.clone(),
        cache_dir: dir.join(".cache"),
        source_files: vec![top_path],
        vhdl_files: vec![pkg_path.clone(), leaf_path],
        ..DbConfig::default()
    })
    .expect("cold build mixed package + VHDL leaf + SV parent");

    assert_eq!(db.get_ilm("vhdl_leaf").unwrap().ports[0].width, 8);

    // 1. Edit package-only VHDL file changing `INNER_W` (internal net width only, ports unchanged):
    //    consumer `vhdl_leaf` MUST be reported in `reelaborated_modules` (non-empty!) so LSP & findings refresh.
    let pkg_v2 = pkg_v1.replace("INNER_W : natural := 4;", "INNER_W : natural := 6;");
    let r_inner = db
        .apply_file_edit(&pkg_path, &pkg_v2)
        .expect("package internal-constant edit");
    assert_eq!(r_inner.tier, EditTier::Tier1BodyOnly);
    assert!(
        r_inner
            .reelaborated_modules
            .iter()
            .any(|m| m == "vhdl_leaf"),
        "editing VHDL package must invalidate consumer vhdl_leaf, got {:?}",
        r_inner.reelaborated_modules
    );
    let leaf_ir_v2 = db.get_ir("vhdl_leaf").expect("updated vhdl_leaf IR");
    assert_eq!(
        leaf_ir_v2
            .nets
            .iter()
            .find(|n| n.name == "scratch")
            .unwrap()
            .width,
        6
    );

    // 2. Edit package-only VHDL file changing `DATA_W` from 8 to 16 (port width changes!):
    //    MUST trigger Tier2InterfaceChange AND re-elaborate BOTH `vhdl_leaf` AND SV parent `sv_parent`!
    let pkg_v3 = pkg_v2.replace("DATA_W  : natural := 8;", "DATA_W  : natural := 16;");
    let r_port = db
        .apply_file_edit(&pkg_path, &pkg_v3)
        .expect("package port-width edit");
    assert_eq!(r_port.tier, EditTier::Tier2InterfaceChange);
    assert!(
        r_port.reelaborated_modules.iter().any(|m| m == "vhdl_leaf"),
        "expected vhdl_leaf in reelaborated_modules, got {:?}",
        r_port.reelaborated_modules
    );
    assert!(
        r_port.reelaborated_modules.iter().any(|m| m == "sv_parent"),
        "expected SV parent sv_parent to re-elaborate after VHDL package changed leaf port width, got {:?}",
        r_port.reelaborated_modules
    );
    assert_eq!(db.get_ilm("vhdl_leaf").unwrap().ports[0].width, 16);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn mixed_build_overlaps_ghdl_with_slang_and_live_edits_never_respawn_ghdl() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("ghdl_parallel_live");
    let cache_dir = dir.join(".cache");
    let log_file = dir.join("ghdl_invocations.log");
    let vhd_path = dir.join("vhdl_leaf.vhd");
    let sv_path = dir.join("sv_top.sv");

    let vhd_v1 = r#"
library ieee;
use ieee.std_logic_1164.all;

entity vhdl_leaf is
    port (
        a : in  std_logic_vector(7 downto 0);
        y : out std_logic_vector(7 downto 0)
    );
end entity vhdl_leaf;

architecture rtl of vhdl_leaf is
begin
    y <= a;
end architecture rtl;
"#;
    let sv_v1 = r#"
module sv_top (
    input  logic [7:0] din,
    output logic [7:0] dout
);
    vhdl_leaf u_leaf (.a(din), .y(dout));
endmodule
"#;
    fs::write(&vhd_path, vhd_v1).unwrap();
    fs::write(&sv_path, sv_v1).unwrap();

    let mock_ghdl = dir.join("ghdl");
    let script = format!(
        r#"#!/bin/sh
echo "call $*" >> '{}'
for a in "$@"; do
  case "$a" in
    *.vhd|*.vhdl) echo "$a:4:1:warning: mock ghdl diagnostic" >&2 ;;
  esac
done
exit 0
"#,
        log_file.display()
    );
    fs::write(&mock_ghdl, script).unwrap();
    let mut perms = fs::metadata(&mock_ghdl).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&mock_ghdl, perms).unwrap();

    let count_calls = || -> usize {
        fs::read_to_string(&log_file)
            .unwrap_or_default()
            .lines()
            .count()
    };

    let mk_cfg = || DbConfig {
        root_dir: dir.clone(),
        cache_dir: cache_dir.clone(),
        source_files: vec![sv_path.clone()],
        vhdl_files: vec![vhd_path.clone()],
        vhdl_config: VhdlConfig {
            explicit_worker: Some(dir.join("absent_worker")),
            explicit_ghdl: Some(mock_ghdl.clone()),
            ..VhdlConfig::default()
        },
        ..DbConfig::default()
    };

    // 1. Cold build overlaps `ghdl -a` with Slang elaboration (exactly 1 spawn) and merges
    //    GHDL diagnostics cleanly into `collect_diagnostics()`.
    let (db1, rep1) = VeriCoreDb::build_cold(mk_cfg()).expect("cold mixed build with ghdl");
    assert_eq!(rep1.vhdl_entities, 1);
    assert_eq!(db1.vhdl_result().backend_used, "ghdl_and_builtin");
    assert_eq!(count_calls(), 1, "expected 1 ghdl spawn on cold build");
    assert!(
        db1.collect_diagnostics()
            .iter()
            .any(|d| d.source == "ghdl" && d.message.contains("mock ghdl diagnostic")),
        "expected merged ghdl diagnostic in collect_diagnostics(): {:?}",
        db1.collect_diagnostics()
    );

    // 2. Warm rebuild reusing `cache_dir` hits persistent GHDL cache -> ZERO new spawns!
    let (mut db2, _) = VeriCoreDb::build_cold(mk_cfg()).expect("warm mixed build with ghdl");
    assert_eq!(db2.vhdl_result().backend_used, "ghdl_and_builtin");
    assert_eq!(
        count_calls(),
        1,
        "warm build must reuse persistent GHDL cache with zero subprocess spawns"
    );
    assert!(
        db2.collect_diagnostics()
            .iter()
            .any(|d| d.source == "ghdl" && d.message.contains("mock ghdl diagnostic")),
        "warm build must retain cached ghdl diagnostics"
    );

    // 3. Live incremental edits (both VHDL and SV) stay strictly on pure-Rust engine and
    //    NEVER respawn external `ghdl -a` on keystrokes!
    let vhd_v2 = vhd_v1.replace("7 downto 0", "15 downto 0");
    let edit_vhd = db2
        .apply_file_edit(&vhd_path, &vhd_v2)
        .expect("live VHDL edit");
    assert_eq!(edit_vhd.tier, EditTier::Tier2InterfaceChange);
    assert_eq!(db2.get_ilm("vhdl_leaf").unwrap().ports[0].width, 16);
    assert_eq!(
        count_calls(),
        1,
        "live VHDL editor edits must never respawn external ghdl"
    );

    let sv_v2 = sv_v1.replace("[7:0]", "[15:0]");
    let _edit_sv = db2.apply_file_edit(&sv_path, &sv_v2).expect("live SV edit");
    assert_eq!(
        count_calls(),
        1,
        "live SV edits touching VHDL hierarchy must never respawn external ghdl"
    );

    let _ = fs::remove_dir_all(&dir);
}
