module oob_clean (
    input  logic       clk,
    input  logic       rst_n,
    input  logic [1:0] idx,
    input  logic [7:0] wr_data,
    input  logic       wr_en,
    output logic [7:0] rd_data
);
    logic [7:0] mem [0:3];

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            rd_data <= 8'd0;
        end else begin
            if (wr_en) begin
                mem[idx] <= wr_data;
            end
            rd_data <= mem[idx];
        end
    end
endmodule
