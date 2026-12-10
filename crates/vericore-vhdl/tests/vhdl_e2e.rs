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
