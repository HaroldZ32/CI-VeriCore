// Clean-room synthetic multi-hierarchy SoC filelist exercising nested -F, +incdir+,
// +define+, -y +libext+, and --top.
-sv
+incdir+inc
+define+SYNTHESIS
+libext+.v
-y lib_v
rtl/soc_pkg.sv
-F sub/cpu.f
rtl/clk_rst_ctrl.sv
rtl/sram_wrap.sv
rtl/soc_top.sv
--top soc_top
