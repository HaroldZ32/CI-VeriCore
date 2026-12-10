import soc_pkg::*;

module alu_core (
    input  logic  clk_i,
    input  logic  rst_ni,
    input  word_t op_a_i,
    input  word_t op_b_i,
    output word_t res_o
);
    always_ff @(posedge clk_i or negedge rst_ni) begin
        if (!rst_ni) begin
            res_o <= '0;
        end else begin
            res_o <= op_a_i ^ op_b_i;
        end
    end
endmodule
