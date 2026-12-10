module false_loop (
    input  logic       sel,
    input  logic [7:0] din,
    output logic [7:0] a,
    output logic [7:0] b
);
    assign a = sel ? b : din;
    assign b = (!sel) ? a : din;
endmodule
