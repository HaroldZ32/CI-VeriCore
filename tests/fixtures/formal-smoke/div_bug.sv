module div_bug (
    input  logic [7:0] num,
    input  logic [7:0] den,
    output logic [7:0] quot
);
    assign quot = num / den;
endmodule
