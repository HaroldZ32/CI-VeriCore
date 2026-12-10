use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use vericore_ir::{ClkRstRole, DiagSeverity, PortDirection};
use vericore_vhdl::{
    VhdlConfig, VhdlToolSource, analyze_vhdl_files, discover_vhdl_toolchain, extract_vhdl_sources,
    parse_ghdl_diagnostics,
};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vericore_vhdl_e2e_{tag}_{}_{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[cfg(unix)]
fn write_exec_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join(name);
    fs::write(&p, body).expect("write script");
    let mut perms = fs::metadata(&p).expect("metadata").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&p, perms).expect("chmod");
    p
}

#[test]
fn pure_rust_vhdl2008_extractor_handles_packages_generics_ports_clkrst_feedthroughs_and_consts() {
    let pkg = r#"
package bus_pkg is
    constant BUS_W : integer := 16;
end package bus_pkg;
"#;
    let ent = r#"
-- Multi-feature IEEE 1076-2008 entity
entity dsp_core is
    generic (
        DATA_W : integer := 12;
        SCALE  : natural := 2
    );
    port (
        clk, rst_n : in    std_logic;
        a, b       : in    signed(DATA_W - 1 downto 0);
        bus_in     : in    std_logic_vector(BUS_W - 1 downto 0);
        pad_io     : inout std_logic;
        comb_in    : in    std_logic;
        comb_out   : out   std_logic;
        tie_lo     : out   std_logic;
        tie_vec    : out   std_logic_vector(7 downto 0);
        y_reg      : out   unsigned(DATA_W - 1 downto 0)
    );
end entity dsp_core;

architecture rtl of dsp_core is
    signal mid_wire : std_logic;
begin
    /* VHDL-2008 block comment */
    mid_wire <= comb_in;
    comb_out <= not mid_wire;
    tie_lo   <= '0';
    tie_vec  <= x"00";

    u_sub : entity work.mac_unit
        port map (
            clk => clk
        );

    p_seq : process (clk, rst_n)
    begin
        if rst_n = '0' then
            y_reg <= (others => '0');
        elsif rising_edge(clk) then
            y_reg <= unsigned(a);
        end if;
    end process p_seq;
end architecture rtl;
"#;

    let (entities, diags) = extract_vhdl_sources(&[
        ("bus_pkg.vhd".to_string(), pkg.to_string()),
        ("dsp_core.vhd".to_string(), ent.to_string()),
    ]);
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    assert_eq!(entities.len(), 1);

    let dsp = &entities[0];
    assert_eq!(dsp.entity_name, "dsp_core");
    assert_eq!(dsp.child_entities, vec!["mac_unit".to_string()]);

    let find_port = |name: &str| {
        dsp.ilm
            .ports
            .iter()
            .find(|p| p.name == name)
            .unwrap_or_else(|| panic!("missing port '{name}' in {:?}", dsp.ilm.ports))
    };
    assert_eq!(find_port("clk").direction, PortDirection::Input);
    assert_eq!(find_port("clk").width, 1);
    assert_eq!(find_port("a").width, 12);
    assert!(find_port("a").is_signed);
    assert_eq!(find_port("b").width, 12);
    assert_eq!(find_port("bus_in").width, 16);
    assert_eq!(find_port("pad_io").direction, PortDirection::Inout);
    assert_eq!(find_port("y_reg").direction, PortDirection::Output);
    assert_eq!(find_port("y_reg").width, 12);
    assert!(!find_port("y_reg").is_signed);

    assert!(
        dsp.ilm
            .clock_reset_roles
            .iter()
            .any(|r| r.port_name == "clk" && r.role == ClkRstRole::Clock)
    );
    assert!(
        dsp.ilm
            .clock_reset_roles
            .iter()
            .any(|r| r.port_name == "rst_n" && r.role == ClkRstRole::AsyncResetActiveLow)
    );

    assert!(
        dsp.ilm
            .feedthroughs
            .iter()
            .any(|ft| ft.in_port == "comb_in" && ft.out_port == "comb_out")
    );
    assert!(
        !dsp.ilm
            .feedthroughs
            .iter()
            .any(|ft| ft.in_port == "a" && ft.out_port == "y_reg"),
        "registered path a -> y_reg must not appear as combinational feedthrough"
    );

    assert!(
        dsp.ilm
            .const_outputs
            .iter()
            .any(|c| c.port_name == "tie_lo" && c.const_value == "1'b0")
    );
    assert!(
        dsp.ilm
            .const_outputs
            .iter()
            .any(|c| c.port_name == "tie_vec" && c.const_value == "8'h00")
    );

    // Generated SystemVerilog ModuleStub must cleanly represent generics, directions, signedness, and widths.
    let sv_stub = dsp.stub.to_sv_stub();
    assert!(sv_stub.contains("module dsp_core #("));
    assert!(sv_stub.contains("parameter int DATA_W = 12"));
    assert!(sv_stub.contains("input logic signed [11:0] a"));
    assert!(sv_stub.contains("input logic [15:0] bus_in"));
    assert!(sv_stub.contains("inout logic pad_io"));
    assert!(sv_stub.contains("output logic [11:0] y_reg"));
}

#[test]
fn missing_external_vhdl_tools_degrade_gracefully_without_error() {
    let dir = temp_dir("missing_tools");
    let vhd = dir.join("tiny.vhd");
    let src = "entity tiny is port (a : in std_logic; y : out std_logic); end entity tiny;\n\
               architecture rtl of tiny is begin y <= a; end architecture rtl;\n";
    fs::write(&vhd, src).expect("write vhd");

    let cfg = VhdlConfig {
        explicit_worker: Some(dir.join("missing_worker")),
        explicit_ghdl: Some(dir.join("missing_ghdl")),
        ..VhdlConfig::default()
    };
    let status = discover_vhdl_toolchain(&cfg);
    assert!(status.builtin_interface_parser);
    assert_eq!(status.vhdl_worker.source, VhdlToolSource::Missing);
    assert_eq!(status.ghdl.source, VhdlToolSource::Missing);
    assert_eq!(status.active_mode, "builtin_only");

    let res = analyze_vhdl_files(&[(vhd, src.to_string())], &cfg);
    assert_eq!(res.backend_used, "builtin_only");
    assert_eq!(res.entities.len(), 1);
    assert_eq!(res.entities[0].entity_name, "tiny");
    assert!(res.diagnostics.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn isolated_ghdl_mock_json_worker_and_timeout_breaker_protect_parent() {
    let dir = temp_dir("isolated_workers");
    let vhd = dir.join("unit.vhd");
    let src = "entity unit is port (clk : in std_logic; y : out std_logic); end entity unit;\n";
    fs::write(&vhd, src).expect("write vhd");

    // 1. Mock ghdl emitting IEEE-1076 diagnostic.
    let fake_ghdl = write_exec_script(
        &dir,
        "ghdl",
        &format!(
            "#!/bin/sh\necho '{}:1:10:error: undeclared identifier foo' >&2\nexit 1\n",
            vhd.display()
        ),
    );
    let ghdl_cfg = VhdlConfig {
        explicit_worker: Some(dir.join("absent_worker")),
        explicit_ghdl: Some(fake_ghdl),
        ..VhdlConfig::default()
    };
    let res_ghdl = analyze_vhdl_files(&[(vhd.clone(), src.to_string())], &ghdl_cfg);
    assert_eq!(res_ghdl.backend_used, "ghdl_and_builtin");
    assert_eq!(res_ghdl.entities.len(), 1);
    assert_eq!(res_ghdl.diagnostics.len(), 1);
    assert_eq!(res_ghdl.diagnostics[0].severity, DiagSeverity::Error);
    assert_eq!(res_ghdl.diagnostics[0].source, "ghdl");
    assert!(
        res_ghdl.diagnostics[0]
            .message
            .contains("undeclared identifier foo")
    );

    // 2. Mock JSON VHDL worker overriding entity summary over temp JSON file.
    let fake_worker = write_exec_script(
        &dir,
        "vericore-vhdl-worker",
        r#"#!/bin/sh
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--out" ]; then out="$2"; shift 2; else shift; fi
done
cat << 'JSON' > "$out"
{"entities":[],"diagnostics":[{"code":"RustHdlCheck","severity":"Warning","message":"unused generic G","span":{"file":"unit.vhd","start_line":1,"start_col":1,"end_line":1,"end_col":5},"hier_path":"unit","source":"rust_hdl"}]}
JSON
exit 0
"#,
    );
    let worker_cfg = VhdlConfig {
        explicit_worker: Some(fake_worker),
        explicit_ghdl: Some(dir.join("absent_ghdl")),
        ..VhdlConfig::default()
    };
    let res_worker = analyze_vhdl_files(&[(vhd.clone(), src.to_string())], &worker_cfg);
    assert_eq!(res_worker.backend_used, "external_worker");
    assert_eq!(res_worker.entities.len(), 1);
    assert!(
        res_worker
            .diagnostics
            .iter()
            .any(|d| d.code == "RustHdlCheck" && d.source == "rust_hdl")
    );

    // 3. Timeout circuit breaker kills runaway subprocess tree and degrades cleanly without panic.
    let runaway_worker = write_exec_script(
        &dir,
        "hang_worker",
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'hang 1.0'; exit 0; fi\nsleep 20\n",
    );
    let hang_cfg = VhdlConfig {
        explicit_worker: Some(runaway_worker),
        timeout_sec: 1,
        ..VhdlConfig::default()
    };
    let t0 = std::time::Instant::now();
    let res_hang = analyze_vhdl_files(&[(vhd, src.to_string())], &hang_cfg);
    assert!(
        t0.elapsed().as_secs() < 5,
        "runaway VHDL worker should be terminated promptly after 1s timeout"
    );
    assert_eq!(res_hang.backend_used, "builtin_fallback");
    assert!(
        res_hang
            .degraded_reason
            .as_deref()
            .is_some_and(|r| r.contains("timed out"))
    );
    assert_eq!(res_hang.entities.len(), 1);

    // 4. Discovery precedence: explicit > bundled > local checkout.
    let bdir = dir.join("bundled");
    let ldir = dir.join("ws/tools/bin");
    fs::create_dir_all(&bdir).unwrap();
    fs::create_dir_all(&ldir).unwrap();
    let b_ghdl = write_exec_script(&bdir, "ghdl", "#!/bin/sh\necho 'GHDL 4.0'\n");
    let _l_ghdl = write_exec_script(&ldir, "ghdl", "#!/bin/sh\necho 'GHDL local'\n");
    let disc = discover_vhdl_toolchain(&VhdlConfig {
        bundled_dir: Some(bdir),
        workspace_root: Some(dir.join("ws")),
        ..VhdlConfig::default()
    });
    assert_eq!(disc.ghdl.source, VhdlToolSource::Bundled);
    assert_eq!(disc.ghdl.path, Some(b_ghdl));

    let parsed = parse_ghdl_diagnostics("a.vhd:12:3:warning: latch inferred\n");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].severity, DiagSeverity::Warning);
    assert_eq!(parsed[0].span.start_line, 12);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn first_assignment_in_sequential_process_is_not_misclassified_as_feedthrough() {
    let src = r#"
entity reg_only is
    port (
        clk : in  std_logic;
        d   : in  std_logic;
        q   : out std_logic
    );
end entity reg_only;

architecture rtl of reg_only is
begin
    p_ff : process (clk)
    begin
        if rising_edge(clk) then
            q <= d;
        end if;
    end process p_ff;
end architecture rtl;
"#;
    let (entities, diags) = extract_vhdl_sources(&[("reg_only.vhd".to_string(), src.to_string())]);
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    assert_eq!(entities.len(), 1);
    assert!(
        entities[0].ilm.feedthroughs.is_empty(),
        "registered path d -> q inside first statement of sequential process must not be a feedthrough, got {:?}",
        entities[0].ilm.feedthroughs
    );
}

#[test]
fn vhdl_bit_permutation_feedthrough_preserves_exact_cross_bit_mapping() {
    let src = r#"
library ieee;
use ieee.std_logic_1164.all;

entity swap_bits is
    port (
        a : in  std_logic_vector(1 downto 0);
        y : out std_logic_vector(1 downto 0)
    );
end entity swap_bits;

architecture rtl of swap_bits is
begin
    y(0) <= a(1);
    y(1) <= a(0);
end architecture rtl;
"#;
    let (entities, diags) = extract_vhdl_sources(&[("swap_bits.vhd".to_string(), src.to_string())]);
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    assert_eq!(entities.len(), 1);
    let fts = &entities[0].ilm.feedthroughs;
    assert_eq!(
        fts.len(),
        2,
        "bit permutation must emit two exact 1-bit feedthrough slices (never a lane-wise 2-bit slice), got {fts:?}"
    );
    assert!(
        fts.iter().any(|f| f.in_port == "a"
            && f.in_msb == 1
            && f.in_lsb == 1
            && f.out_port == "y"
            && f.out_msb == 0
            && f.out_lsb == 0),
        "missing a[1] -> y[0] feedthrough in {fts:?}"
    );
    assert!(
        fts.iter().any(|f| f.in_port == "a"
            && f.in_msb == 0
            && f.in_lsb == 0
            && f.out_port == "y"
            && f.out_msb == 1
            && f.out_lsb == 1),
        "missing a[0] -> y[1] feedthrough in {fts:?}"
    );
}

#[cfg(unix)]
#[test]
fn external_worker_and_ghdl_stage_unsaved_in_memory_vhdl_over_disk_file() {
    let dir = temp_dir("stage_in_mem");
    let vhd = dir.join("edited.vhd");

    // Disk holds the OLD version containing marker `OLD_DISK_PORT`.
    let old_disk = r#"
entity edited is
    port (OLD_DISK_PORT : in std_logic);
end entity edited;
"#;
    fs::write(&vhd, old_disk).unwrap();

    // Caller supplies an UNSAVED in-memory edit containing `NEW_MEM_PORT`.
    let new_mem = r#"
entity edited is
    port (NEW_MEM_PORT : in std_logic);
end entity edited;
"#;

    // 1. Mock `ghdl` verifies the staged input file contains `NEW_MEM_PORT` (not `OLD_DISK_PORT`),
    //    and prints a diagnostic referencing the staged file path — which must be remapped back to `vhd`.
    let fake_ghdl = write_exec_script(
        &dir,
        "ghdl",
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "GHDL 4.1.0"; exit 0; fi
target=""
for a in "$@"; do
  case "$a" in
    *.vhd|*.vhdl) target="$a" ;;
  esac
done
if grep -q "NEW_MEM_PORT" "$target"; then
  echo "$target:3:5:warning: saw in-memory buffer" >&2
  exit 0
else
  echo "$target:1:1:error: read stale disk file instead of staged buffer" >&2
  exit 1
fi
"#,
    );
    let ghdl_res = analyze_vhdl_files(
        &[(vhd.clone(), new_mem.to_string())],
        &VhdlConfig {
            explicit_worker: Some(dir.join("absent_worker")),
            explicit_ghdl: Some(fake_ghdl),
            ..VhdlConfig::default()
        },
    );
    assert_eq!(ghdl_res.backend_used, "ghdl_and_builtin");
    assert!(
        ghdl_res.diagnostics.iter().any(|d| {
            d.source == "ghdl"
                && d.message.contains("saw in-memory buffer")
                && d.span.file == vhd.to_string_lossy()
        }),
        "ghdl must analyze staged in-memory buffer and remap diagnostic path back to original file; got {:?}",
        ghdl_res.diagnostics
    );

    // 2. Mock external JSON worker also reads the staged file, emits a diagnostic referencing the
    //    staged path, and asserts it sees `NEW_MEM_PORT`.
    let fake_worker = write_exec_script(
        &dir,
        "vericore-vhdl-worker",
        r#"#!/bin/sh
out=""
target=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--out" ]; then out="$2"; shift 2; else target="$1"; shift; fi
done
if grep -q "NEW_MEM_PORT" "$target"; then
  printf '{"entities":[],"diagnostics":[{"code":"WorkerCheck","severity":"Warning","message":"worker saw in-memory buffer","span":{"file":"%s","start_line":3,"start_col":5,"end_line":3,"end_col":16},"hier_path":"edited","source":"rust_hdl"}]}\n' "$target" > "$out"
  exit 0
else
  echo "worker read stale disk file" >&2
  exit 1
fi
"#,
    );
    let worker_res = analyze_vhdl_files(
        &[(vhd.clone(), new_mem.to_string())],
        &VhdlConfig {
            explicit_worker: Some(fake_worker),
            explicit_ghdl: Some(dir.join("absent_ghdl")),
            ..VhdlConfig::default()
        },
    );
    assert_eq!(worker_res.backend_used, "external_worker");
    assert!(
        worker_res.diagnostics.iter().any(|d| {
            d.code == "WorkerCheck"
                && d.message.contains("worker saw in-memory buffer")
                && d.span.file == vhd.to_string_lossy()
        }),
        "external worker must analyze staged in-memory buffer and remap diagnostic path; got {:?}",
        worker_res.diagnostics
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn ghdl_persistent_cache_skips_warm_runs_and_analyzes_only_dirty_cone() {
    let dir = temp_dir("ghdl_incr_cache");
    let cache_dir = dir.join("cache");
    let log_file = dir.join("ghdl_calls.log");

    let pkg_path = dir.join("defs_pkg.vhd");
    let leaf_path = dir.join("leaf.vhd");
    let top_path = dir.join("top.vhd");

    let pkg_v1 = r#"
library ieee;
use ieee.std_logic_1164.all;
package defs_pkg is
    constant W : natural := 8;
end package defs_pkg;
"#;
    let leaf_v1 = r#"
library ieee;
use ieee.std_logic_1164.all;
use work.defs_pkg.all;
-- WARN_LEAF
entity leaf is
    port (a : in std_logic_vector(W-1 downto 0); y : out std_logic_vector(W-1 downto 0));
end entity leaf;
architecture rtl of leaf is
begin
    y <= a;
end architecture rtl;
"#;
    let top_v1 = r#"
library ieee;
use ieee.std_logic_1164.all;
use work.defs_pkg.all;
-- WARN_TOP
entity top is
    port (d_i : in std_logic_vector(W-1 downto 0); d_o : out std_logic_vector(W-1 downto 0));
end entity top;
architecture rtl of top is
begin
    u_leaf : entity work.leaf port map (a => d_i, y => d_o);
end architecture rtl;
"#;

    let script = format!(
        r#"#!/bin/sh
files=""
count=0
has_err=0
for a in "$@"; do
  case "$a" in
    *.vhd|*.vhdl)
      count=$((count + 1))
      base=$(basename "$a")
      files="$files $base"
      if grep -q "WARN_LEAF" "$a"; then
        echo "$a:5:1:warning: leaf cached warning" >&2
      fi
      if grep -q "WARN_TOP" "$a"; then
        echo "$a:5:1:warning: top cached warning" >&2
      fi
      if grep -q "SYNTAX_ERR" "$a"; then
        echo "$a:6:1:error: simulated ghdl syntax error" >&2
        has_err=1
      fi
      ;;
  esac
done
printf '%s|%s\n' "$count" "$files" >> '{}'
exit $has_err
"#,
        log_file.display()
    );
    let mock_ghdl = write_exec_script(&dir, "ghdl", &script);

    let cfg = VhdlConfig {
        explicit_worker: Some(dir.join("absent_worker")),
        explicit_ghdl: Some(mock_ghdl),
        cache_dir: Some(cache_dir),
        ..VhdlConfig::default()
    };

    let read_log = || -> Vec<String> {
        fs::read_to_string(&log_file)
            .unwrap_or_default()
            .lines()
            .map(ToString::to_string)
            .collect()
    };

    // 1. Cold run: analyzes all 3 files once (zero `--version` probes).
    let files_v1 = vec![
        (pkg_path.clone(), pkg_v1.to_string()),
        (leaf_path.clone(), leaf_v1.to_string()),
        (top_path.clone(), top_v1.to_string()),
    ];
    let r1 = analyze_vhdl_files(&files_v1, &cfg);
    assert_eq!(r1.backend_used, "ghdl_and_builtin");
    let log1 = read_log();
    assert_eq!(log1.len(), 1, "expected 1 cold ghdl call, got {log1:?}");
    assert!(
        log1[0].starts_with("3|"),
        "cold run should analyze 3 files: {log1:?}"
    );
    assert!(r1.diagnostics.iter().any(|d| {
        d.source == "ghdl"
            && d.message.contains("leaf cached warning")
            && d.span.file == leaf_path.to_string_lossy()
            && d.hier_path.as_ref().map(|h| h.0.as_str()) == Some("leaf")
    }));
    assert!(r1.diagnostics.iter().any(|d| {
        d.source == "ghdl"
            && d.message.contains("top cached warning")
            && d.span.file == top_path.to_string_lossy()
            && d.hier_path.as_ref().map(|h| h.0.as_str()) == Some("top")
    }));

    // 2. Warm cache hit (identical contents): ZERO ghdl subprocesses spawned!
    let r2 = analyze_vhdl_files(&files_v1, &cfg);
    assert_eq!(r2.backend_used, "ghdl_and_builtin");
    let log2 = read_log();
    assert_eq!(
        log2.len(),
        1,
        "warm hit must spawn ZERO ghdl subprocesses, got {log2:?}"
    );
    assert!(
        r2.diagnostics
            .iter()
            .any(|d| d.message.contains("leaf cached warning"))
    );
    assert!(
        r2.diagnostics
            .iter()
            .any(|d| d.message.contains("top cached warning"))
    );

    // 3. Single non-package edit on `top.vhd`: re-analyzes ONLY `top.vhd` (1 file) while
    //    preserving untouched `leaf.vhd` cached warning!
    let top_clean = top_v1.replace("-- WARN_TOP", "-- CLEAN_TOP");
    let files_v2 = vec![
        (pkg_path.clone(), pkg_v1.to_string()),
        (leaf_path.clone(), leaf_v1.to_string()),
        (top_path.clone(), top_clean.clone()),
    ];
    let r3 = analyze_vhdl_files(&files_v2, &cfg);
    assert_eq!(r3.backend_used, "ghdl_and_builtin");
    let log3 = read_log();
    assert_eq!(
        log3.len(),
        2,
        "expected 1 incremental ghdl call, got {log3:?}"
    );
    assert!(
        log3[1].starts_with("1|") && log3[1].contains("top_"),
        "dirty edit to top.vhd must pass ONLY top.vhd to ghdl, got {:?}",
        log3[1]
    );
    assert!(
        r3.diagnostics
            .iter()
            .any(|d| d.message.contains("leaf cached warning"))
    );
    assert!(
        !r3.diagnostics
            .iter()
            .any(|d| d.message.contains("top cached warning"))
    );

    // 3b. Single edit on child entity `leaf.vhd`: dirty cone includes `leaf.vhd` + parent `top.vhd`
    //     (2 files, leaf before top), while skipping untouched `defs_pkg.vhd`!
    let leaf_v2 = leaf_v1.replace("y <= a;", "y <= a; -- touched");
    let files_v2b = vec![
        (pkg_path.clone(), pkg_v1.to_string()),
        (leaf_path.clone(), leaf_v2.clone()),
        (top_path.clone(), top_clean.clone()),
    ];
    let r3b = analyze_vhdl_files(&files_v2b, &cfg);
    assert_eq!(r3b.backend_used, "ghdl_and_builtin");
    let log3b = read_log();
    assert_eq!(
        log3b.len(),
        3,
        "expected 1 incremental dirty-cone call, got {log3b:?}"
    );
    assert!(
        log3b[2].starts_with("2|")
            && log3b[2].contains("leaf_")
            && log3b[2].contains("top_")
            && !log3b[2].contains("defs_pkg_"),
        "dirty edit to leaf.vhd must pass ONLY [leaf, top] (not defs_pkg), got {:?}",
        log3b[2]
    );
    assert!(
        log3b[2].find("leaf_").unwrap() < log3b[2].find("top_").unwrap(),
        "dirty cone must preserve topological order (leaf before top): {:?}",
        log3b[2]
    );

    // 4. Failed incremental run (`SYNTAX_ERR` in `top.vhd`) reports error + untouched leaf warning
    //    WITHOUT poisoning `manifest.json`; fixing `top.vhd` restores warm caching.
    let top_broken = top_clean.replace("-- CLEAN_TOP", "-- SYNTAX_ERR");
    let files_broken = vec![
        (pkg_path.clone(), pkg_v1.to_string()),
        (leaf_path.clone(), leaf_v2.clone()),
        (top_path.clone(), top_broken),
    ];
    let r_err = analyze_vhdl_files(&files_broken, &cfg);
    assert_eq!(r_err.backend_used, "ghdl_and_builtin");
    let log_err = read_log();
    assert_eq!(log_err.len(), 4);
    assert!(log_err[3].starts_with("1|"));
    assert!(r_err.diagnostics.iter().any(|d| {
        d.source == "ghdl"
            && d.severity == DiagSeverity::Error
            && d.message.contains("simulated ghdl syntax error")
            && d.span.file == top_path.to_string_lossy()
    }));
    assert!(
        r_err
            .diagnostics
            .iter()
            .any(|d| d.message.contains("leaf cached warning"))
    );

    // Revert to `top_clean`: still hits the clean manifest -> ZERO spawns!
    let r_reverted = analyze_vhdl_files(&files_v2b, &cfg);
    assert_eq!(r_reverted.backend_used, "ghdl_and_builtin");
    assert_eq!(
        read_log().len(),
        4,
        "manifest must remain unpoisoned after non-zero ghdl exit"
    );

    // 5. Package edit triggers safe full rebuild (all 3 files).
    let pkg_v2 = pkg_v1.replace("W : natural := 8;", "W : natural := 16;");
    let files_pkg = vec![
        (pkg_path, pkg_v2),
        (leaf_path, leaf_v2),
        (top_path, top_clean),
    ];
    let r_pkg = analyze_vhdl_files(&files_pkg, &cfg);
    assert_eq!(r_pkg.backend_used, "ghdl_and_builtin");
    let log_pkg = read_log();
    assert_eq!(log_pkg.len(), 5);
    assert!(
        log_pkg[4].starts_with("3|"),
        "package edit must trigger full 3-file ghdl rebuild, got {:?}",
        log_pkg[4]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn vhdl_procedural_control_dependencies_and_local_variables_preserve_comb_paths_and_feedthroughs() {
    let src = r#"
library ieee;
use ieee.std_logic_1164.all;

entity ctrl_and_var is
    port (
        sel   : in  std_logic;
        sel2  : in  std_logic_vector(1 downto 0);
        a     : in  std_logic;
        bvec  : in  std_logic_vector(1 downto 0);
        y_if  : out std_logic;
        y_cs  : out std_logic_vector(1 downto 0);
        y_var : out std_logic;
        y_cv  : out std_logic;
        y_swp : out std_logic_vector(1 downto 0)
    );
end entity ctrl_and_var;

architecture rtl of ctrl_and_var is
begin
    p_if : process (sel)
    begin
        if sel = '1' then
            y_if <= '0';
        else
            y_if <= '1';
        end if;
    end process p_if;

    p_case : process (sel2)
    begin
        case sel2 is
            when "01"   => y_cs <= "10";
            when others => y_cs <= "00";
        end case;
    end process p_case;

    p_var : process (a, sel, bvec)
        variable tmp1 : std_logic;
        variable tmp2 : std_logic;
        variable cvar : std_logic;
        variable vswp : std_logic_vector(1 downto 0);
    begin
        tmp1 := a;
        tmp2 := tmp1;
        y_var <= tmp2;

        if sel = '1' then
            cvar := '0';
        else
            cvar := '1';
        end if;
        y_cv <= cvar;

        vswp(0) := bvec(1);
        vswp(1) := bvec(0);
        y_swp(0) <= vswp(0);
        y_swp(1) <= vswp(1);
    end process p_var;
end architecture rtl;
"#;
    let (entities, diags) =
        extract_vhdl_sources(&[("ctrl_and_var.vhd".to_string(), src.to_string())]);
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    assert_eq!(entities.len(), 1);
    let fts = &entities[0].ilm.feedthroughs;

    // 1. Control dependency through `if sel = '1' then y_if <= '0'; else y_if <= '1';`
    assert!(
        fts.iter()
            .any(|f| f.in_port == "sel" && f.out_port == "y_if"),
        "expected sel -> y_if feedthrough from procedural if/else condition; got {fts:?}"
    );
    // 2. Multi-bit `case sel2` control dependency must reach ALL bits of `y_cs` (cross-bit too!)
    assert!(
        fts.iter().any(|f| f.in_port == "sel2"
            && f.out_port == "y_cs"
            && f.in_lsb <= 1
            && f.in_msb >= 1
            && f.out_lsb == 0),
        "expected cross-bit sel2[1] -> y_cs[0] feedthrough from case selector; got {fts:?}"
    );
    // 3. Process-local variable chain `tmp1 := a; tmp2 := tmp1; y_var <= tmp2;`
    assert!(
        fts.iter()
            .any(|f| f.in_port == "a" && f.out_port == "y_var"),
        "expected a -> y_var feedthrough through chained local variables; got {fts:?}"
    );
    // 4. Control dependency flowing through a local variable `if sel then cvar := '0' ...; y_cv <= cvar;`
    assert!(
        fts.iter()
            .any(|f| f.in_port == "sel" && f.out_port == "y_cv"),
        "expected sel -> y_cv feedthrough combining control dep and local variable; got {fts:?}"
    );
    // 5. Bit-sliced local variable swap preserves exact cross-bit permutation (`bvec[1] -> y_swp[0]`, `bvec[0] -> y_swp[1]`)
    assert!(
        fts.iter().any(|f| f.in_port == "bvec"
            && f.in_msb == 1
            && f.in_lsb == 1
            && f.out_port == "y_swp"
            && f.out_msb == 0
            && f.out_lsb == 0),
        "expected exact bvec[1] -> y_swp[0] permutation through local variable; got {fts:?}"
    );
    assert!(
        fts.iter().any(|f| f.in_port == "bvec"
            && f.in_msb == 0
            && f.in_lsb == 0
            && f.out_port == "y_swp"
            && f.out_msb == 1
            && f.out_lsb == 1),
        "expected exact bvec[0] -> y_swp[1] permutation through local variable; got {fts:?}"
    );
}
