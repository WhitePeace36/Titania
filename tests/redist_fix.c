/* tests/vcredist.sh: the DLL the stand-in installer (tests/vcredist_fake.c, VCFAKE_DLL) puts into the prefix under
 * the runtime's DLL names; tests/redist_import.c imports it as msvcr100.dll and msvcp100.dll. */
__declspec(dllexport) int redist_r(void) { return 100; }
__declspec(dllexport) int redist_p(void) { return 101; }
