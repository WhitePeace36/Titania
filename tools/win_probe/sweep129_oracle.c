/* sweep129_oracle.c - suite "q1440tests3": tests that are red now and then, and those with lines that TESTS-PROVEN-WRONG.md names, see testrun.inc */
#include "testrun.inc"
static const Test tests[] = {
    { "iocp", "", 15000 }, { "syscall", "", 10000 }, { "threads", "", 20000 }, { "ntdll", "", 20000 }, { "process", "", 24000 }, { "files", "", 20000 }, { "dirwatch", "", 15000 }, { "console", "", 10000 }, { "avrt", "", 10000 },
    { "addrspace", "", 10000 }, { "oleaut32", "", 10000 }, { "shlwapi", "", 10000 }, { "p4_win32u_458", "", 10000 }, { "guardrail_burndown_608", "", 15000 }, { "audit_vm_seh", "", 15000 }, { "wave_834", "", 10000 },
    { "wave_841", "", 10000 }, { "wave_887", "", 10000 }, { "wave_905", "", 10000 }, { "wave_949", "", 10000 }, { "wave_965", "", 10000 }, { "wave_969", "", 10000 }, { "wave_1354_arc_imm_apc_final", "", 15000 },
    { "wave_1396_sib_recmutex_fl", "", 15000 }, { "wave_1298_wait_monotonic", "", 15000 }, { "wave_1028_audit29_31", "", 15000 }, { "wave_1040_sweep81_82", "", 15000 }, { "wave_1063_wine_conf_http_wic", "", 15000 },
    { "wave_1066_sweep85_86_core", "", 15000 }, { "wave_1167_wayland_u32_gdi_clip_repeat", "", 10000 }, { "wave_1223_wineism_ui_com", "", 15000 }, { "wave_1274_ioctl_steam_sibs", "", 10000 },
    { "wave_1335_track4_pass4_opengl32", "", 10000 }, { "wave_1392_h3e_core_scale", "", 20000 }, { "test_user32_win_msg_1434", "", 15000 }, { "test_wave_z_k32_preexist_1439", "", 15000 },
};
static void grp_run(int arg) { (void)arg; run_tests(tests, (int)(sizeof tests / sizeof *tests), 4); }
static const Group groups[] = { { "tests_env", grp_env, 0, 0, 5000 }, { "run", grp_run, 0, 0, 78000 } };
int main(int argc, char **argv) { (void)SKIPROW; return frame_main(argc, argv, groups, 2, "q1440tests3"); }
