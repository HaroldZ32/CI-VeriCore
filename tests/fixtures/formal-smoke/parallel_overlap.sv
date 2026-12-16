module parallel_overlap(input logic [3:0] op, output logic hit);
    always_comb begin
        casex (op) /* parallel_case */
            4'b1xxx: hit = 1;
            4'bx1xx: hit = 1;
            default: hit = 0;
        endcase
    end
endmodule
