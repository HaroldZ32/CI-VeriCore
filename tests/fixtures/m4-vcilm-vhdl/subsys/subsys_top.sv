module subsys_top (
    input  logic       clk_i,
    input  logic       rst_ni,
    input  logic [7:0] data_i,
    output logic [7:0] data_o,
    output logic       status_const_o
);
    logic [7:0] mid_out;
    logic       leaf_const;

    leaf_comb u_leaf (
        .clk       (clk_i),
        .rst_n     (rst_ni),
        .din       (data_i),
        .dout      (mid_out),
        .tie_const (leaf_const)
    );

    assign data_o         = mid_out;
    assign status_const_o = leaf_const;
endmodule
