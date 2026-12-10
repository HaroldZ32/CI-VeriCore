module dead_branch_bug (
    input  logic [1:0] sel,
    output logic [7:0] y
);
    always_comb begin
        y = 8'd0;
        if (sel == 2'b00 && sel == 2'b01) begin
            y = 8'hFF;
        end else begin
            y = 8'h01;
        end
    end
endmodule
