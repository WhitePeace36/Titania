/*
 * sweep476_oracle.c - suite "q1440dllcontext30": question 51 b and d, rows ACB-3, ACB-4, NCH-3 (run30/p30.c with a30.dll). The letters are the manifests of the current context: C and D the contexts that the DLL activates, K the caller's, A E M those inside a DLL; - none, * the current context is not NULL.
 *   left  a context that DllMain leaves active     exit  what DLL_PROCESS_DETACH sees     bad  a manifest inside a DLL that is not valid     names  LoadLibrary and GetModuleHandle of odd names     pool  a callback queued in DllMain     place  a DLL that the context names and that lies elsewhere
 *   reset  MEM_RESET_UNDO of pages that were written to
 */
#include "q20.h"
#include "run30/one30.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
static void go(const char *args) { WCHAR e[MAX_PATH], a[MAX_PATH], d[MAX_PATH], x[MAX_PATH]; beside30(e, L"p30.exe"); beside30(a, L"a30.dll"); _snwprintf(d, MAX_PATH, L"%ls\\p%d", g_dir, g_cur); CreateDirectoryW(d, NULL); _snwprintf(x, MAX_PATH, L"%ls\\a30.dll", d); CopyFileW(a, x, FALSE); _snwprintf(x, MAX_PATH, L"%ls\\p30.exe", d); CopyFileW(e, x, FALSE); one(x, args, g_cur, 5000, 1500); put_row(); }
static void grp_left(int arg)
{
    static const char *const h[] = { "nothing", "ATTACH", "ATTACH_two", "THREAD_ATTACH", "TLS_callback" }; int i, m, c; char a[60]; (void)arg;
    for (i = 0; i < 5; i++) for (m = 0; m < 2; m++) for (c = 0; c < 3; c++) if (!(c == 2 && i == 3) && CASE("%s.%s.%s", h[i], m ? "DLL_with_manifest_2" : "DLL_without", c == 0 ? "caller_without" : c == 1 ? "caller_with_a_context" : "caller_gives_his_back_first")) { o_[0] = 0; snprintf(a, 60, "left %d %d %d %d", m, i, c != 0, c == 2); go(a); }
}
static void grp_exit(int arg) { static const char *const h[] = { "ExitProcess_in_ATTACH", "loaded_and_ExitProcess_later", "not_loaded" }; int i, c; char a[60]; (void)arg; for (i = 0; i < 3; i++) for (c = 0; c < 2; c++) if (CASE("%s.%s", h[i], c ? "caller_with_a_context" : "caller_without")) { o_[0] = 0; snprintf(a, 60, "exit %c %d", "aln"[i], c); go(a); } }
static void grp_bad(int arg) { static const char *const h[] = { "not_XML", "cut_off", "unknown_element", "missing_assembly", "the_same_file_twice", "good" }; int i, c, r; char a[60]; (void)arg; for (i = 0; i < 6; i++) for (r = 1; r < 4; r++) for (c = 0; c < 2; c++) if (CASE("%s.resource_%d.%s", h[i], r, c ? "caller_with_a_context" : "caller_without")) { o_[0] = 0; snprintf(a, 60, "bad %d %d %d", i, c, r); go(a); } }
static void grp_names(int arg) { int i; char a[60]; (void)arg; for (i = 0; i < 24; i++) if (CASE("%d", i)) { o_[0] = 0; snprintf(a, 60, "name %d", i); go(a); } }
static void grp_pool(int arg) { static const char *const h[] = { "ATTACH_succeeds", "ATTACH_succeeds.FreeLibrary_at_once", "ATTACH_fails" }; int i; char a[60]; (void)arg; for (i = 0; i < 3; i++) if (CASE("%s", h[i])) { o_[0] = 0; snprintf(a, 60, "pool %d %d", i == 2, i == 1); go(a); } }
static void grp_place(int arg)
{
    static const char *const p[] = { "nowhere", "beside_the_program", "System32", "AddDllDirectory", "AddDllDirectory_and_SetDefaultDllDirectories", "PATH" }, *const d[] = { "q1440z.dll", "comctl32.dll", "version.dll" }; int i, l, r, n; char a[60]; (void)arg;
    for (n = 0; n < 3; n++) for (i = 0; i < 6; i++) for (l = 0; l < 2; l++) for (r = 0; r < 2; r++) if (!(n && (i == 2 || i == 4 || i == 5)) && !(i == 4 && l) && !(i == 0 && n == 0 && l) && CASE("%s.%s.%s.%s", d[n], p[i], l ? "loaded_before" : "not_loaded", r ? "manifest_file" : "HMODULE_and_2")) { o_[0] = 0; snprintf(a, 60, "place %c %c %c %s", "npsddP"[i], i == 4 ? 'S' : l ? 'l' : 'n', r ? 'f' : 'h', d[n]); go(a); }
}
static void grp_reset(int arg)
{
    static const char *const s[] = { "READWRITE", "NOACCESS", "READONLY", "GUARD", "reserved", "decommitted" }, *const b[] = { "never_written", "written", "MEM_RESET_before", "MEM_RESET_after_the_protection" }; int i, j, n; (void)arg;
    for (n = 1; n < 5; n += 3) for (i = 0; i < 6; i++) for (j = 0; j < 4; j++) if (!(i == 4 && j) && CASE("%d_pages.%s.%s", n, s[i], b[j])) { DWORD o, z = n * 0x1000; char *p = VirtualAlloc(NULL, 0x10000, i == 4 ? MEM_RESERVE : MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), *q; o_[0] = 0; if (j) memset(p, 0x55, z); if (j == 2) VirtualAlloc(p, z, MEM_RESET, PAGE_READWRITE); if (i == 1) VirtualProtect(p, z, PAGE_NOACCESS, &o); if (i == 2) VirtualProtect(p, z, PAGE_READONLY, &o); if (i == 3) VirtualProtect(p, z, PAGE_READWRITE | PAGE_GUARD, &o); if (i == 5) VirtualFree(p, z, MEM_DECOMMIT); if (j == 3) VirtualAlloc(p, z, MEM_RESET, PAGE_READWRITE); SetLastError(SEED); q = VirtualAlloc(p, z, 0x1000000, PAGE_READWRITE); SAY("%s/%lu", q == p ? "the_address" : q ? "another" : "NULL", GetLastError() == SEED ? 0 : GetLastError()); put_row(); VirtualFree(p, 0, MEM_RELEASE); }
}
static const Group groups[] = { { "left", grp_left, 0, 0, 14000 }, { "exit", grp_exit, 0, 0, 7000 }, { "bad", grp_bad, 0, 0, 14000 }, { "names", grp_names, 0, 0, 12000 }, { "pool", grp_pool, 0, 0, 6000 }, { "place", grp_place, 0, 0, 20000 }, { "reset", grp_reset, 0, 0, 5000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)sv_rows; (void)run_lines; (void)restart_rows; (void)beside; return frame_main(argc, argv, groups, 7, "q1440dllcontext30"); }
