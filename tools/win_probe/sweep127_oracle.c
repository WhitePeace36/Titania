/* sweep127_oracle.c - suite "q1440tests1": the red tests of the kernel, the loader, files and exceptions, see testrun.inc */
#include "testrun.inc"
static const Test tests[] = {
    { "export_parity", "", 10000 }, { "stackalign", "", 15000 }, { "wave_957", "", 10000 }, { "wave_1307_ntdll_conformance", "", 15000 }, { "wave_1170_core_vm_sync_loader_fixes", "", 15000 },
    { "siblings_545", "", 10000 }, { "arc_ntremoveio_536", "", 10000 }, { "realgame_arc_probe_496", "", 10000 }, { "wave_1401_titania_h_tls", "", 15000 }, { "wave_911", "", 10000 },
    { "wave_1150_go_afunix_acceptex", "", 10000 }, { "wave_851", "", 10000 }, { "wave_956", "", 10000 }, { "ntdll_conf_583", "", 10000 },
    { "cxx_n-fh3\\cxxeh64", "", 8000 }, { "cxx_n-fh3\\cxxeh64", "noexcept", 8000 }, { "cxx_n-fh3\\cxxeh64", "dtorthrow", 8000 }, { "cxx_n-fh3\\cxxeh64", "sehdtorthrow", 8000 }, { "cxx_n-fh3\\cxxeh64", "nesteddtorthrow", 8000 },
    { "cxx_b-fh3\\cxxeh64", "", 8000 }, { "cxx_b-fh3\\cxxeh64", "noexcept", 8000 }, { "cxx_b-fh3\\cxxeh64", "dtorthrow", 8000 }, { "cxx_b-fh3\\cxxeh64", "sehdtorthrow", 8000 }, { "cxx_b-fh3\\cxxeh64", "nesteddtorthrow", 8000 },
#ifdef _WIN64
    { "cxx_n-fh4\\cxxeh64", "", 8000 }, { "cxx_n-fh4\\cxxeh64", "nesteddtorthrow", 8000 }, { "cxx_b-fh4\\cxxeh64", "", 8000 }, { "cxx_b-fh4\\cxxeh64", "nesteddtorthrow", 8000 },
#endif
    { "wave_1345_winstack_livegame_regressions", "", 15000 }, { "wave_1113_sweep90_gdi_job_fiber", "", 15000 }, { "wave_1348_core_handles_iocp_siblings", "", 15000 }, { "ntdll_wave1_530", "", 10000 },
    { "wave_1043_wine_conf_k32", "", 15000 }, { "wave_1217_wineism_ntdll_sec_k32", "", 15000 }, { "win26100_errcodes_749", "", 15000 }, { "test_hunt5_vm_sync", "", 20000 },
    { "wave_1340_siblings_async_locks_xproc", "", 15000 }, { "wave_1419_hunt5_sync", "", 22000 },
};
static const Test alone[] = { { "procscope_581", "", 15000 }, { "kernelext", "", 30000 } };       /* other programs disturb them */
static void grp_alone(int arg) { (void)arg; run_tests(alone, 2, 1); }
static void grp_run(int arg) { (void)arg; run_tests(tests, (int)(sizeof tests / sizeof *tests), 4); }
static const Group groups[] = { { "tests_env", grp_env, 0, 0, 5000 }, { "run_alone", grp_alone, 0, 0, 46000 }, { "run", grp_run, 0, 0, 78000 } };
int main(int argc, char **argv) { (void)SKIPROW; return frame_main(argc, argv, groups, 3, "q1440tests1"); }
