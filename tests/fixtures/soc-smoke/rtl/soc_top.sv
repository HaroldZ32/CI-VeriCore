import soc_pkg::*;

module soc_top (
    input  logic       clk_i,
    input  logic       rst_ni,
    input  logic       clk_en_i,
    input  logic       scan_mode_i,
    input  logic [4:0] addr_i,
    input  word_t      in_a_i,
    input  word_t      in_b_i,
    output word_t      out_data_o,
    output logic       scan_safe_o,
    output logic       pll_lock_o
);
    logic  gclk;
    word_t alu_res;

    clk_rst_ctrl u_clk_rst (
        .clk_i      (clk_i),
        .rst_ni     (rst_ni),
        .clk_en_i   (clk_en_i),
        .scan_mode_i(scan_mode_i),
        .d_in_i     (in_a_i[0]),
        .gclk_o     (gclk),
        .scan_safe_o(scan_safe_o)
    );

    alu_core u_alu (
        .clk_i (gclk),
        .rst_ni(rst_ni),
        .op_a_i(in_a_i),
        .op_b_i(in_b_i),
        .res_o (alu_res)
    );

    sram_wrap u_sram_wrap (
        .clk_i     (gclk),
        .addr_i    (addr_i),
        .wdata_i   (alu_res),
        .rdata_o   (out_data_o),
        .pll_lock_o(pll_lock_o)
    );
endmodule
