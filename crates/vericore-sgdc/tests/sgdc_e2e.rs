#![forbid(unsafe_code)]

use vericore_sgdc::ConstraintSet;

#[test]
fn parse_mixed_sgdc_and_sdc_constraints_with_graceful_cdc_skip() {
    let text = r#"
# Production-style SGDC + SDC constraint file
current_design soc_top

clock -name clk_sys \
      -period 2.5
create_clock -name clk_aux -period 10.0 [get_ports {clk_aux_i}]

reset -name rst_sys_n -value 0
reset -name rst_sync  -value 1 -sync

set_case_analysis -name scan_mode_i -value 0
set_case_analysis 1 [get_pins u_dft/test_bypass]

quasi_static -name cfg_reg_mode
blackbox -module PLL_ANALOG_MACRO
stop -module PHY_SERDES_ENC
abstract_port -ports "dbg_out" -module soc_top -clock clk_sys

// Unknown CDC/UPF commands in shared project files must be skipped gracefully.
cdc_false_path -from clk_sys -to clk_aux
waive -rule Ac_unsync01 -comment "handled by CDC flow"
"#;

    let cs = ConstraintSet::parse_str("soc.sgdc", text).expect("parse sgdc");
    assert_eq!(cs.current_design.as_deref(), Some("soc_top"));
    assert_eq!(cs.clocks.len(), 2);
    assert!(cs.is_declared_clock("clk_sys"));
    assert!(cs.is_declared_clock("soc_top.clk_aux_i"));
    assert_eq!(cs.resets.len(), 2);
    assert_eq!(
        cs.declared_reset("rst_sys_n").unwrap().active_value,
        Some(0)
    );
    assert!(cs.declared_reset("rst_sync").unwrap().is_sync);
    assert_eq!(cs.case_value("scan_mode_i"), Some(0));
    assert_eq!(cs.case_value("u_dft.test_bypass"), Some(1));
    assert_eq!(cs.case_value("soc_top.u_dft.test_bypass"), Some(1));
    assert!(cs.is_quasi_static("cfg_reg_mode"));
    assert!(cs.is_blackbox("PLL_ANALOG_MACRO"));
    assert!(cs.is_blackbox("PHY_SERDES_ENC"));
    assert_eq!(cs.abstract_ports.len(), 1);
    assert_eq!(cs.ignored_commands, 2);
}

#[test]
fn invalid_case_analysis_value_returns_structured_error() {
    let bad = "set_case_analysis -name scan_mode -value 2\n";
    let err = ConstraintSet::parse_str("bad.sgdc", bad).unwrap_err();
    assert!(err.to_string().contains("line 1"));
}
