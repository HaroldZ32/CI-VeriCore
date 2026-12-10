module clk_rst_ctrl (
    input  logic clk_i,
    input  logic rst_ni,
    input  logic clk_en_i,
    input  logic scan_mode_i,
    input  logic d_in_i,
    output logic gclk_o,
    output logic scan_safe_o
);
    logic fb_mux;

    // Approved Liberty ICG cell (must NOT trigger VC-L3-GATED-CLK-NON-ICG).
    ICG_STD u_icg (
        .CK (clk_i),
        .EN (clk_en_i),
        .GCK(gclk_o)
    );

    // DFT scan feedback mux masked by SGDC `set_case_analysis -name scan_mode_i -value 0`
    // (must NOT trigger VC-L3-COMB-LOOP when constraints are loaded).
    assign fb_mux      = scan_mode_i ? scan_safe_o : d_in_i;
    assign scan_safe_o = ~fb_mux;

    // Sync reset status bit using `-y lib_v` behavioral library cell.
    logic synced_rst_unused;
    sync_cell u_sync (
        .clk_i (clk_i),
        .rst_ni(rst_ni),
        .d_i   (clk_en_i),
        .q_o   (synced_rst_unused)
    );
endmodule
