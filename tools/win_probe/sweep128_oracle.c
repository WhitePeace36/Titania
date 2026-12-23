/* sweep128_oracle.c - suite "q1440tests2": the red tests of windows, drawing, controls, COM, media and network, see testrun.inc */
#include "testrun.inc"
static const Test tests[] = {
    { "user32_585", "", 12000 }, { "wave_1152_anticheat_wmi_net_input", "", 15000 }, { "wave_1015_sweep69_70", "", 10000 }, { "wave_1351_media_tls_p5_siblings", "", 15000 }, { "wave_980", "", 10000 },
    { "wave_1404_h4_ui_gdi_0xmm", "", 15000 }, { "wave_982", "", 10000 }, { "wave_1383_p4_net_com_media", "", 15000 }, { "p1_closure_434", "", 10000 }, { "wave_863", "", 10000 },
    { "wave_1245_sax_file_url", "", 10000 }, { "wave_1410_h4_sibs_d2d_dshow_flush", "", 22000 }, { "wave_1395_h3_deadlock_vk_leaks", "", 22000 }, { "wave_1018_audit23_24", "", 12000 }, { "wave_917", "", 10000 },
    { "wave_1132_sweep91_u32_gdi", "", 12000 }, { "wave_1334_comctl32_quartz_user32_closure", "", 12000 }, { "test_missing_dlls_1433", "", 10000 }, { "wave_1044_sweep83_84", "", 12000 }, { "wave_1009_sweep59_60", "", 12000 }, { "wave_946", "", 10000 }, { "wave_958", "", 10000 },
    { "wave_1384_p4_gfx_ole_ui2", "", 15000 }, { "wave_1323_richedit_conformance", "", 10000 }, { "test_hunt6_dcomp_sync_com_perf_1438", "", 15000 }, { "test_p2_com_mf_wmv_1440", "", 15000 }, { "wave_908", "", 10000 },
};
static void grp_run(int arg) { (void)arg; run_tests(tests, (int)(sizeof tests / sizeof *tests), 2); }     /* 2: they share the desktop */
static const Group groups[] = { { "tests_env", grp_env, 0, 0, 5000 }, { "run", grp_run, 0, 0, 78000 } };
int main(int argc, char **argv) { (void)SKIPROW; return frame_main(argc, argv, groups, 2, "q1440tests2"); }
