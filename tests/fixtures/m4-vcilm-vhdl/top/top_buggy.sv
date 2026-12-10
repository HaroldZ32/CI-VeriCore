module top_buggy (
    input  logic       clk,
    input  logic       clk_en,
    input  logic       rst_n,
    input  logic [3:0] narrow_bus,
    output logic [7:0] out_bus,
    output logic       const_q,
    output logic       loop_obs
);
    // 1. Non-ICG gated clock driving abstracted `subsys_top.clk_i` (propagated via .vcilm!)
    logic gclk;
    assign gclk = clk & clk_en;

    // 2. Real combinational loop through abstracted `subsys_top.vcilm` lower [3:0] feedthrough!
    logic [7:0] sub_in;
    logic [7:0] sub_out;
    logic       sub_const;

    assign sub_in[3:0] = sub_out[3:0];
    assign sub_in[7:4] = 4'd0;

    subsys_top u_sub0 (
        .clk_i          (gclk),
        .rst_ni         (rst_n),
        .data_i         (sub_in),
        .data_o         (sub_out),
        .status_const_o (sub_const)
    );

    // 3. Flop driven solely by `subsys_top.status_const_o` (propagated via .vcilm!)
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            const_q <= 1'b0;
        end else begin
            const_q <= sub_const;
        end
    end

    // 4. Mixed-language SV <-> VHDL boundary: width mismatch on `din` (4-bit -> 8-bit)
    //    AND combinational loop across VHDL `comb_in -> comb_out`!
    logic vhdl_loop;
    logic vhdl_tie;
    vhdl_filter #(
        .WIDTH (8)
    ) u_vhdl (
        .clk      (clk),
        .rst_n    (rst_n),
        .din      (narrow_bus),
        .dout     (out_bus),
        .comb_in  (vhdl_loop),
        .comb_out (vhdl_loop),
        .tie_zero (vhdl_tie)
    );

    assign loop_obs = vhdl_loop | vhdl_tie;
endmodule
