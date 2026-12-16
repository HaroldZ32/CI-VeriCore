module parallel_disjoint(input logic [3:0] op, output logic hit);
    always_comb begin
        casez (op) /* parallel_case */
            4'b0???, 4'b00??: hit = 1;
            4'b10??: hit = 1;
            default: hit = 0;
        endcase
    end
endmodule
