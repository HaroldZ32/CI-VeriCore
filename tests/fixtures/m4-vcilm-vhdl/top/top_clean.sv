module top_clean (
    input  logic       clk,
    input  logic       rst_n,
    input  logic [3:0] low_in,
    input  logic       c_in,
    output logic [7:0] out_bus,
    output logic       c_out,
    output logic       tie_obs
);
    logic [7:0] sub_in;
    logic [7:0] sub_out;
    logic       sub_const;
    logic       vhdl_tie;

    // Safe cross-slice feedback: upper [7:4] is registered inside abstracted `subsys_top.vcilm`!
    assign sub_in[3:0] = low_in;
    assign sub_in[7:4] = sub_out[7:4];

    subsys_top u_sub0 (
        .clk_i          (clk),
        .rst_ni         (rst_n),
        .data_i         (sub_in),
        .data_o         (sub_out),
        .status_const_o (sub_const)
    );

    vhdl_filter #(
        .WIDTH (8)
    ) u_vhdl (
        .clk      (clk),
        .rst_n    (rst_n),
        .din      (sub_out),
        .dout     (out_bus),
        .comb_in  (c_in),
        .comb_out (c_out),
        .tie_zero (vhdl_tie)
    );

    assign tie_obs = sub_const | vhdl_tie;
endmodule
