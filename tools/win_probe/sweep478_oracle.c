/*
 * sweep478_oracle.c - suite "q1440profile30": sweep474 child and kinds once more, now with a profile of the package (CreateAppContainerProfile; without it Windows starts no container: 2), and the kinds for a medium level that is no container.
 */
#define Q474_PART
#define PROFILE do { HRESULT (WINAPI *mk)(const WCHAR *, const WCHAR *, const WCHAR *, void *, DWORD, PSID *) = (void *)GetProcAddress(LoadLibraryW(L"userenv.dll"), "CreateAppContainerProfile"); PSID o = NULL; if (mk) mk(L"q1440.container", L"q", L"q", NULL, 0, &o); } while (0)
#include "sweep474_oracle.c"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "userenv.lib")
#pragma comment(lib, "ole32.lib")
#endif
static void grp_end(int arg) { HRESULT (WINAPI *rm)(const WCHAR *) = (void *)GetProcAddress(LoadLibraryW(L"userenv.dll"), "DeleteAppContainerProfile"); (void)arg; if (rm) INFO("deleted", "%lX", (ULONG)rm(L"q1440.container")); }
static const Group groups[] = { { "child", grp_child, 0, 0, 14000 }, { "kinds", grp_kinds, 0, 0, 24000 }, { "kinds_medium_no_container", grp_kinds, 2, 0, 24000 }, { "end", grp_end, 0, 0, 4000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)sv_rows; (void)drop; (void)run_lines; (void)restart_rows; (void)start; (void)grp_place; (void)grp_debug; (void)grp_attr; (void)inside; if (argc > 2 && !strcmp(argv[1], "x")) { Sleep(8000); return 0; } return frame_main(argc, argv, groups, 4, "q1440profile30"); }
