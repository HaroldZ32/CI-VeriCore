import soc_pkg::*;

module sram_wrap (
    input  logic       clk_i,
    input  logic [4:0] addr_i,
    input  word_t      wdata_i,
    output word_t      rdata_o,
    output logic       pll_lock_o
);
    // Liberty SRAM macro with bus_type pins and skipped PG pins.
    SRAM_32X16 u_sram (
        .CLK(clk_i),
        .A  (addr_i),
        .D  (wdata_i),
        .Q  (rdata_o)
    );

    // Explicitly SGDC-blackboxed analog macro (0 errors, 0 unresolved-bbox warnings).
    PLL_ANALOG_MACRO u_pll (
        .REFCLK(clk_i),
        .LOCK  (pll_lock_o)
    );
endmodule
