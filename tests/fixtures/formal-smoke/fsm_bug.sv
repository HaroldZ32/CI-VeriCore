module fsm_bug (
    input  logic clk,
    input  logic rst_n,
    input  logic start,
    input  logic fail,
    output logic busy
);
    typedef enum logic [1:0] {
        S_IDLE = 2'd0,
        S_RUN  = 2'd1,
        S_TRAP = 2'd2,
        S_DEAD = 2'd3
    } state_t;

    state_t state, next_state;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= S_IDLE;
        end else begin
            state <= next_state;
        end
    end

    always_comb begin
        next_state = state;
        case (state)
            S_IDLE: begin
                if (start) next_state = S_RUN;
            end
            S_RUN: begin
                if (fail) next_state = S_TRAP;
                else next_state = S_IDLE;
            end
            S_TRAP: begin
                next_state = S_TRAP;
            end
            S_DEAD: begin
                next_state = S_IDLE;
            end
        endcase
    end

    assign busy = (state == S_RUN);
endmodule
