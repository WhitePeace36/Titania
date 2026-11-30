/* A DLL for tests/unload.c whose exports forward to unload_dep.dll (tests/unload_fwd.def). */
__declspec(dllexport) int fwd_own(void) { return 5; }
