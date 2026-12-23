/*
 * sweep228_oracle.c - suite "q1440return": what push 18 left open of 295, 253 and 274.
 *   returns  295  the exit code of a program whose entry point returns, how long it lives and with how many threads
 *   peak     253  ProcessAppMemoryInfo.PeakPrivateCommitUsage in whole MB, step by step
 *   signs    274  every locale whose decimal sign is no '.' or ',', and LOCALE_STHOUSAND beyond ASCII
 * Frame and output: see q1440.h; the children are those of sweep225_oracle.c.
 */
#define groups groups225
#define main main225
#include "sweep225_oracle.c"
#undef groups
#undef main
#include <tlhelp32.h>
#include <psapi.h>
#define SAY(...) snprintf(o + strlen(o), sizeof o - strlen(o), __VA_ARGS__)
static int threads_of(HANDLE p) { THREADENTRY32 t; HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); DWORD id = GetProcessId(p); int n = 0; t.dwSize = sizeof t; if (Thread32First(s, &t)) do n += t.th32OwnerProcessID == id; while (Thread32Next(s, &t)); CloseHandle(s); return n; }
static void grp_returns(int arg)
{
    static const struct { const char *n, *a; int v; } c[] = { { "at_once", "e0R", 0 }, { "at_once.wiped_above_the_return_address", "e1R", 0 }, { "after_calls", "e0r", 0 }, { "after_calls.wiped_above_the_return_address", "e1r", 0 }, { "at_once.reserve_8M", "e0R", 1 } }; int i, th[5]; WCHAR a[MAX_PATH], b[MAX_PATH]; DWORD end; (void)arg; kids = 0;
    for (i = 0; i < 2; i++) { files(i, a, b); variant(b, sv[i].r, sv[i].c, (void *)my_entry, 0); } for (i = 0; i < 5; i++) { files(c[i].v, a, b); launch(b, c[i].a, ""); }
    end = GetTickCount() + 55000; Sleep(3000); for (i = 0; i < 5; i++) th[i] = kid[i].p ? threads_of(kid[i].p) : -1;
    for (i = 0; i < 5; i++) if (CASE("entry_point_returns_42.%s", c[i].n)) { DWORD x = 0; double s = 0; const char *st = collect(&kid[i], &x, &s, end); g_ret = x; g_exc = 0; g_err = SEED; if (strcmp(st, "ran")) ROW("not_started error=%lu", kid[i].err); else ROW("exit_code=%08lX ended=%s threads_after_3_s=%d went_through=%s", x, took(s), th[i], strstr(s_text, "=return") ? "all_calls" : "none"); }
}
typedef struct { ULONG64 avail, priv, peak, total; } App;
static void grp_peak(int arg)
{
    static const char *const sn[] = { "start", "64_MB_committed", "64_MB_touched", "released", "128_MB_committed", "released_again" }; PF(BOOL, (WINAPI *gpi))(HANDLE, int, void *, DWORD) = GET(GetModuleHandleW(L"kernel32.dll"), "GetProcessInformation"); void *m = NULL; int s; (void)arg;
    for (s = 0; s < 6; s++) {
        if (s == 1) m = VirtualAlloc(NULL, 64 << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); if (s == 2) memset(m, 1, 64 << 20); if (s == 3 || s == 5) VirtualFree(m, 0, MEM_RELEASE); if (s == 4) m = VirtualAlloc(NULL, 128 << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (CASE("%s", sn[s])) { App a; PROCESS_MEMORY_COUNTERS_EX p; memset(&a, 0, sizeof a); CALL(gpi(GetCurrentProcess(), 2, &a, sizeof a)); p.cb = sizeof p; GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&p, sizeof p); ROW("PrivateCommit=%lu_MB PeakPrivateCommit=%lu_MB PagefileUsage=%lu_MB PeakPagefileUsage=%lu_MB peak_is_below_the_present_value=%d", (unsigned long)((a.priv + 0x80000) >> 20), (unsigned long)((a.peak + 0x80000) >> 20), (unsigned long)((p.PagefileUsage + 0x80000) >> 20), (unsigned long)((p.PeakPagefileUsage + 0x80000) >> 20), a.peak < a.priv); }
    }
}
static struct { WCHAR v[8]; char names[1500]; int n; } sg[40]; static int sgs, all;
static BOOL CALLBACK on_locale(LPWSTR n, DWORD f, LPARAM what)
{
    WCHAR v[8] = L""; int i; char a[90]; (void)f; if (!*n) return TRUE; all++; if (!GetLocaleInfoEx(n, (LCTYPE)what | LOCALE_NOUSEROVERRIDE, v, 8)) return TRUE; for (i = 0; i < sgs && wcscmp(sg[i].v, v); i++) { } if (i == sgs) { if (sgs == 40) return TRUE; wcscpy(sg[sgs++].v, v); } sg[i].n++; WideCharToMultiByte(CP_UTF8, 0, n, -1, a, 90, NULL, NULL); if (strlen(sg[i].names) + strlen(a) + 2 < sizeof sg[i].names) { strcat(sg[i].names, a); strcat(sg[i].names, " "); } return TRUE;
}
static void grp_signs(int arg)
{
    static const struct { const char *n; LCTYPE t; } c[] = { { "LOCALE_SDECIMAL", LOCALE_SDECIMAL }, { "LOCALE_STHOUSAND", LOCALE_STHOUSAND }, { "LOCALE_SMONDECIMALSEP", LOCALE_SMONDECIMALSEP }, { "LOCALE_SMONTHOUSANDSEP", LOCALE_SMONTHOUSANDSEP }, { "LOCALE_SNEGATIVESIGN", LOCALE_SNEGATIVESIGN }, { "LOCALE_SLIST", LOCALE_SLIST }, { "LOCALE_SDATE", LOCALE_SDATE }, { "LOCALE_STIME", LOCALE_STIME } }; int k, i, j; (void)arg;
    for (k = 0; k < 8; k++) { memset(sg, 0, sizeof sg); sgs = all = 0; EnumSystemLocalesEx(on_locale, LOCALE_ALL, (LPARAM)c[k].t, NULL); for (i = 0; i < sgs; i++) { char h[60] = ""; for (j = 0; sg[i].v[j]; j++) sprintf(h + strlen(h), "%s%04X", j ? "_" : "", sg[i].v[j]); if (CASE("%s.%s", c[k].n, *h ? h : "empty")) { CALL(sg[i].n); ROW("of_%d %s", all, sg[i].n > 150 ? "(too many to list)" : sg[i].names); } } }
}
static const Group groups[] = { { "return_env", grp_env, 0, 0, 5000 }, { "signs", grp_signs, 0, 0, 8000 }, { "peak", grp_peak, 0, 0, 5000 }, { "returns", grp_returns, 0, 0, 62000 } };
int main(int argc, char **argv) { BYTE *sp = ENTRY_SP(); if (argc > 1 && !strcmp(argv[1], "stk295")) return child_main(sp); (void)groups225; (void)main225; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440return"); }
