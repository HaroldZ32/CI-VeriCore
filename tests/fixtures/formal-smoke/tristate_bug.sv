module tristate_bug (
    input  logic       en1,
    input  logic       en2,
    input  logic [7:0] d1,
    input  logic [7:0] d2,
    output wire  [7:0] tri_bus
);
    assign tri_bus = en1 ? d1 : 8'bz;
    assign tri_bus = en2 ? d2 : 8'bz;
endmodule
