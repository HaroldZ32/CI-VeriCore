module leaf_comb (
    input  logic       clk,
    input  logic       rst_n,
    input  logic [7:0] din,
    output logic [7:0] dout,
    output logic       tie_const
);
    // Lower 4 bits are combinational feedthrough; upper 4 bits are registered.
    assign dout[3:0] = din[3:0] ^ 4'hA;
    assign tie_const = 1'b0;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            dout[7:4] <= 4'd0;
        end else begin
            dout[7:4] <= din[7:4];
        end
    end
endmodule
