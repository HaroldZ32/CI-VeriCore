module case_bug (
    input  logic [1:0] sel,
    output logic [7:0] y
);
    always_comb begin
        y = 8'd0;
        unique case (sel)
            2'b00: y = 8'd1;
            2'b01: y = 8'd2;
            2'b10: y = 8'd3;
        endcase
    end
endmodule
