/* LoadLibraryEx's search (tests/run_tests.sh), DLLs in build/tests/altdir, which is not the program's directory:
 * altmain.dll imports altdep.dll beside it (only a search of the DLL's directory finds it); altapp.dll imports
 * fakedll.dll, which is in the program's directory (LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR alone does not look there). */
#include <windows.h>
#if defined(DEP)
__declspec(dllexport) int altdep_value(void) { return 42; }
#elif defined(APP)
__declspec(dllimport) int fakedll_marker(void);
__declspec(dllexport) int altapp_value(void) { return fakedll_marker() + 1; }
#else
__declspec(dllimport) int altdep_value(void);
__declspec(dllexport) int altmain_value(void) { return altdep_value() + 1; }
#endif
