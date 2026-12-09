import bench_pkg::*;

module leaf_19 (
    input  logic  clk,
    input  logic  rst_n,
    input  data_t din,
    output data_t dout
);
    localparam data_t TAP_MASK = 8'h14;
    data_t stage_q;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            stage_q <= 8'h00;
        end else begin
            stage_q <= din ^ TAP_MASK;
        end
    end

    assign dout = stage_q;
endmodule : leaf_19
