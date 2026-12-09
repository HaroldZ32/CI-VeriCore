module sync_cell (
    input  logic clk_i,
    input  logic rst_ni,
    input  logic d_i,
    output logic q_o
);
    logic stage0;
    always_ff @(posedge clk_i or negedge rst_ni) begin
        if (!rst_ni) begin
            stage0 <= 1'b0;
            q_o    <= 1'b0;
        end else begin
            stage0 <= d_i;
            q_o    <= stage0;
        end
    end
endmodule
