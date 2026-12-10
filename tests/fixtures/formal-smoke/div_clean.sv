module div_clean (
    input  logic [7:0] num,
    output logic [7:0] quot
);
    assign quot = num / 8'd4;
endmodule
