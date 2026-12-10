module fsm_clean (
    input  logic clk,
    input  logic rst_n,
    input  logic go,
    output logic done
);
    localparam logic [1:0] ST_IDLE = 2'd0;
    localparam logic [1:0] ST_WAIT = 2'd1;
    localparam logic [1:0] ST_DONE = 2'd2;

    logic [1:0] state, next_state;
    logic [3:0] cnt;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= ST_IDLE;
            cnt <= 4'd0;
        end else begin
            state <= next_state;
            if (state == ST_WAIT) cnt <= cnt + 4'd1;
            else cnt <= 4'd0;
        end
    end

    always_comb begin
        next_state = state;
        case (state)
            ST_IDLE: if (go) next_state = ST_WAIT;
            ST_WAIT: if (cnt == 4'd4) next_state = ST_DONE;
            ST_DONE: next_state = ST_IDLE;
            default: next_state = ST_IDLE;
        endcase
    end

    assign done = (state == ST_DONE);
endmodule
