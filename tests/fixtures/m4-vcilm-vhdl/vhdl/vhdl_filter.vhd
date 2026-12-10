-- Clean-room IEEE 1076-2008 VHDL fixture for mixed-language SV <-> VHDL validation.
library ieee;
use ieee.std_logic_1164.all;

entity vhdl_filter is
    generic (
        WIDTH : integer := 8
    );
    port (
        clk      : in  std_logic;
        rst_n    : in  std_logic;
        din      : in  std_logic_vector(WIDTH - 1 downto 0);
        dout     : out std_logic_vector(WIDTH - 1 downto 0);
        comb_in  : in  std_logic;
        comb_out : out std_logic;
        tie_zero : out std_logic
    );
end entity vhdl_filter;

architecture rtl of vhdl_filter is
    signal q_reg : std_logic_vector(WIDTH - 1 downto 0);
    signal mid_c : std_logic;
begin
    -- Combinational feedthrough across two internal hops: comb_in -> mid_c -> comb_out
    mid_c    <= not comb_in;
    comb_out <= mid_c;
    tie_zero <= '0';

    p_reg : process (clk, rst_n)
    begin
        if rst_n = '0' then
            q_reg <= (others => '0');
        elsif rising_edge(clk) then
            q_reg <= din;
        end if;
    end process p_reg;

    dout <= q_reg;
end architecture rtl;
