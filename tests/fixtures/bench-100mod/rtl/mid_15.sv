import bench_pkg::*;

module mid_15 (
    input  logic  clk,
    input  logic  rst_n,
    input  data_t din,
    output data_t dout
);
    localparam data_t MID_MASK = 8'h71;
    data_t leaf_out_0;
    data_t leaf_out_1;
    data_t leaf_out_2;
    data_t leaf_out_3;
    data_t comb_sum;
    data_t mid_q;

    leaf_64 u_leaf_0 (
        .clk(clk),
        .rst_n(rst_n),
        .din(din),
        .dout(leaf_out_0)
    );
    leaf_65 u_leaf_1 (
        .clk(clk),
        .rst_n(rst_n),
        .din(leaf_out_0),
        .dout(leaf_out_1)
    );
    leaf_66 u_leaf_2 (
        .clk(clk),
        .rst_n(rst_n),
        .din(leaf_out_1),
        .dout(leaf_out_2)
    );
    leaf_67 u_leaf_3 (
        .clk(clk),
        .rst_n(rst_n),
        .din(leaf_out_2),
        .dout(leaf_out_3)
    );

    assign comb_sum = leaf_out_0 ^ leaf_out_1 ^ leaf_out_2 ^ leaf_out_3 ^ MID_MASK;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            mid_q <= 8'h00;
        end else begin
            mid_q <= comb_sum;
        end
    end

    assign dout = mid_q;
endmodule : mid_15
