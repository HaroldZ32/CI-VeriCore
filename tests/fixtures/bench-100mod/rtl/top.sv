import bench_pkg::*;

module top (
    input  logic  clk,
    input  logic  rst_n,
    input  data_t din,
    output data_t dout
);
    localparam data_t TOP_MASK = 8'h5a;
    data_t mid_out_0;
    data_t mid_out_1;
    data_t mid_out_2;
    data_t mid_out_3;
    data_t mid_out_4;
    data_t mid_out_5;
    data_t mid_out_6;
    data_t mid_out_7;
    data_t mid_out_8;
    data_t mid_out_9;
    data_t mid_out_10;
    data_t mid_out_11;
    data_t mid_out_12;
    data_t mid_out_13;
    data_t mid_out_14;
    data_t mid_out_15;
    data_t mid_out_16;
    data_t mid_out_17;
    data_t mid_out_18;
    data_t top_comb;
    data_t top_q;

    mid_00 u_mid_00 (
        .clk(clk),
        .rst_n(rst_n),
        .din(din),
        .dout(mid_out_0)
    );
    mid_01 u_mid_01 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_0),
        .dout(mid_out_1)
    );
    mid_02 u_mid_02 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_1),
        .dout(mid_out_2)
    );
    mid_03 u_mid_03 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_2),
        .dout(mid_out_3)
    );
    mid_04 u_mid_04 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_3),
        .dout(mid_out_4)
    );
    mid_05 u_mid_05 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_4),
        .dout(mid_out_5)
    );
    mid_06 u_mid_06 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_5),
        .dout(mid_out_6)
    );
    mid_07 u_mid_07 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_6),
        .dout(mid_out_7)
    );
    mid_08 u_mid_08 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_7),
        .dout(mid_out_8)
    );
    mid_09 u_mid_09 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_8),
        .dout(mid_out_9)
    );
    mid_10 u_mid_10 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_9),
        .dout(mid_out_10)
    );
    mid_11 u_mid_11 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_10),
        .dout(mid_out_11)
    );
    mid_12 u_mid_12 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_11),
        .dout(mid_out_12)
    );
    mid_13 u_mid_13 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_12),
        .dout(mid_out_13)
    );
    mid_14 u_mid_14 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_13),
        .dout(mid_out_14)
    );
    mid_15 u_mid_15 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_14),
        .dout(mid_out_15)
    );
    mid_16 u_mid_16 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_15),
        .dout(mid_out_16)
    );
    mid_17 u_mid_17 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_16),
        .dout(mid_out_17)
    );
    mid_18 u_mid_18 (
        .clk(clk),
        .rst_n(rst_n),
        .din(mid_out_17),
        .dout(mid_out_18)
    );

    assign top_comb = mid_out_0 ^ mid_out_1 ^ mid_out_2 ^ mid_out_3 ^ mid_out_4 ^ mid_out_5 ^ mid_out_6 ^ mid_out_7 ^ mid_out_8 ^ mid_out_9 ^ mid_out_10 ^ mid_out_11 ^ mid_out_12 ^ mid_out_13 ^ mid_out_14 ^ mid_out_15 ^ mid_out_16 ^ mid_out_17 ^ mid_out_18 ^ TOP_MASK;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            top_q <= 8'h00;
        end else begin
            top_q <= top_comb;
        end
    end

    assign dout = top_q;
endmodule : top
