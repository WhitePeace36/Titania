/*
 * sweep363_oracle.c - suite "q1440cpus": processors, affinity, CPU sets.
 *   topo      the runner's own records of the processors, name of the processor in the registry     cpusets   default CPU sets through handles of several rights, own process and child
 *   mask      thread and process masks that lie partly outside     child   programs and threads started by a pinned thread, a pinned process, cmd's start /affinity
 *   pdh       instances of Processor and Processor Information     power   is the callback of a power setting called at once
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include "bytes_run.inc"
#include <pdh.h>
#include <powrprof.h>
#if defined(_M_X64) || defined(__x86_64__) || defined(_M_IX86) || defined(__i386__)
#ifdef _MSC_VER
#include <intrin.h>
#define CPUID(r, l) __cpuid((int *)(r), (int)(l))
#else
#include <cpuid.h>
#define CPUID(r, l) __cpuid(l, (r)[0], (r)[1], (r)[2], (r)[3])
#endif
#endif
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "pdh.lib")
#pragma comment(lib, "powrprof.lib")
#endif
static void sv_work(int m) { (void)m; }
/* ==== topo ==== */
static void grp_topo(int arg)
{
    static BYTE b[65536]; DWORD z, i; (void)arg;
    if (CASE("GetSystemInfo")) { SYSTEM_INFO s; ULONG h = 77; DWORD_PTR a = 0, c = 0; GetNativeSystemInfo(&s); o_[0] = 0; SAY("processors=%lu mask=%llX level=%u revision=%04X type=%lu", s.dwNumberOfProcessors, (unsigned long long)s.dwActiveProcessorMask, s.wProcessorLevel, s.wProcessorRevision, s.dwProcessorType); GetProcessAffinityMask(GetCurrentProcess(), &a, &c); SAY(" masks=%llX/%llX", (unsigned long long)a, (unsigned long long)c); GetNumaHighestNodeNumber(&h); SAY(" highest node=%lu groups=%u/%u active=%lu maximum=%lu", h, GetActiveProcessorGroupCount(), GetMaximumProcessorGroupCount(), GetActiveProcessorCount(ALL_PROCESSOR_GROUPS), GetMaximumProcessorCount(ALL_PROCESSOR_GROUPS)); put_row(); }
    if (CASE("GetLogicalProcessorInformation")) { SYSTEM_LOGICAL_PROCESSOR_INFORMATION *p = (void *)b; z = sizeof b; o_[0] = 0; if (!GetLogicalProcessorInformation(p, &z)) SAY("error %lu", GetLastError()); else for (i = 0; i < z / sizeof *p; i++) { SAY("%d:%llX", p[i].Relationship, (unsigned long long)p[i].ProcessorMask); if (p[i].Relationship == RelationCache) SAY(",L%u type=%d ways=%u line=%u size=%lu", p[i].Cache.Level, p[i].Cache.Type, p[i].Cache.Associativity, p[i].Cache.LineSize, p[i].Cache.Size); else SAY(",%u", p[i].ProcessorCore.Flags); SAY(" | "); } put_row(); }
    for (i = 0; i < 9; i++) { static const DWORD k[] = { 0, 1, 2, 3, 4, 5, 6, 7, 0xFFFF }; if (CASE("GetLogicalProcessorInformationEx.%lu", k[i])) { DWORD o, j; z = sizeof b; o_[0] = 0; SetLastError(77); if (!GetLogicalProcessorInformationEx((LOGICAL_PROCESSOR_RELATIONSHIP)k[i], (void *)b, &z)) SAY("error %lu length=%lu", GetLastError(), z); else for (o = 0; o < z && i < 8; ) { DWORD n; memcpy(&n, b + o + 4, 4); SAY("size=%lu ", n); for (j = 0; j < n && j < 160; j++) SAY("%02X", b[o + j]); SAY(" | "); if (!n) break; o += n; } if (i == 8) SAY("length=%lu", z); put_row(); } }
    if (CASE("GetSystemCpuSetInformation")) { ULONG n = 0, o, j; o_[0] = 0; if (!GetSystemCpuSetInformation((void *)b, sizeof b, &n, GetCurrentProcess(), 0)) SAY("error %lu", GetLastError()); for (o = 0; o + 8 <= n; ) { DWORD s; memcpy(&s, b + o, 4); for (j = 0; j < s && j < 64; j++) SAY("%02X", b[o + j]); SAY(" | "); if (!s) break; o += s; } put_row(); }
    if (CASE("ProcessorNameString")) { HKEY k; DWORD ty = 0, r[4], l; char s[120]; o_[0] = 0; memset(s, 0, sizeof s); z = sizeof s; if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", 0, KEY_READ, &k)) { RegQueryValueExA(k, "ProcessorNameString", NULL, &ty, (BYTE *)s, &z); SAY("registry=[%s] type=%lu bytes=%lu", s, ty, z); z = sizeof s; memset(s, 0, sizeof s); RegQueryValueExA(k, "Identifier", NULL, &ty, (BYTE *)s, &z); SAY(" identifier=[%s]", s); z = sizeof s; memset(s, 0, sizeof s); RegQueryValueExA(k, "VendorIdentifier", NULL, &ty, (BYTE *)s, &z); SAY(" vendor=[%s]", s); RegCloseKey(k); } memset(s, 0, sizeof s); for (l = 0; l < 3; l++) { CPUID(r, 0x80000002u + l); memcpy(s + 16 * l, r, 16); } SAY(" cpuid=[%s] characters=%d", s, (int)strlen(s)); SAY(" PROCESSOR_IDENTIFIER=[%s]", getenv("PROCESSOR_IDENTIFIER") ? getenv("PROCESSOR_IDENTIFIER") : "none"); put_row(); }
}
/* ==== cpusets ==== */
static ULONG set_id(int n) { static BYTE b[65536]; ULONG g = 0, o = 0, s; if (!GetSystemCpuSetInformation((void *)b, sizeof b, &g, GetCurrentProcess(), 0)) return 0; while (o + 8 <= g) { memcpy(&s, b + o, 4); if (!s) break; if (!n--) { memcpy(&s, b + o + 8, 4); return s; } o += s; } return 0; }
static HANDLE sleeper(HANDLE *t) { STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR me[MAX_PATH], c[MAX_PATH + 20]; memset(&si, 0, sizeof si); si.cb = sizeof si; GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(c, MAX_PATH + 20, L"\"%ls\" cpu_", me); if (!CreateProcessW(me, c, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) return NULL; *t = pi.hThread; return pi.hProcess; }
static void grp_cpusets(int arg)
{
    static const struct { const char *n; DWORD a; } ac[] = { { "pseudo", 0 }, { "PROCESS_ALL_ACCESS", PROCESS_ALL_ACCESS }, { "SET_LIMITED_INFORMATION", 0x2000 }, { "QUERY_LIMITED_INFORMATION", 0x1000 }, { "SET_INFORMATION", 0x200 }, { "QUERY_INFORMATION", 0x400 }, { "SYNCHRONIZE", SYNCHRONIZE }, { "NULL", 1 }, { "bad", 2 } }; int c, i; ULONG id = set_id(1); (void)arg;
    if (CASE("ids")) { o_[0] = 0; SAY("%lX %lX %lX", set_id(0), id, set_id(2)); put_row(); }
    for (c = 0; c < 2; c++) { HANDLE t = NULL, kid = c ? sleeper(&t) : NULL; for (i = c; i < 9; i++) if (CASE("%s.%s", c ? "child" : "own_process", ac[i].n)) { HANDLE h = !i ? GetCurrentProcess() : i == 7 ? NULL : i == 8 ? (HANDLE)(ULONG_PTR)0x1440 : OpenProcess(ac[i].a, FALSE, c ? GetProcessId(kid) : GetCurrentProcessId()); ULONG g[8] = { 0 }, n = 77; BOOL r; o_[0] = 0; SetLastError(77); r = SetProcessDefaultCpuSets(h, &id, 1); SAY("set=%d/%lu", r, GetLastError()); SetLastError(77); r = GetProcessDefaultCpuSets(h, g, 8, &n); SAY(" get=%d/%lu n=%lu %s", r, GetLastError(), n, g[0] == id ? "the id" : g[0] ? "another" : "none"); n = 77; SetLastError(77); r = GetProcessDefaultCpuSets(h, NULL, 0, &n); SAY(" length=%d/%lu n=%lu", r, GetLastError(), n); SetLastError(77); r = SetProcessDefaultCpuSets(h, NULL, 0); SAY(" clear=%d/%lu", r, GetLastError()); put_row(); } if (kid) { TerminateProcess(kid, 0); CloseHandle(kid); CloseHandle(t); } }
    if (CASE("unknown_id")) { ULONG x[2]; BOOL r; o_[0] = 0; x[0] = 0x55555; x[1] = id; SetLastError(77); r = SetProcessDefaultCpuSets(GetCurrentProcess(), x, 1); SAY("%d/%lu", r, GetLastError()); SetLastError(77); r = SetProcessDefaultCpuSets(GetCurrentProcess(), x, 2); SAY(" with a good one %d/%lu", r, GetLastError()); SetLastError(77); r = SetThreadSelectedCpuSets(GetCurrentThread(), x, 1); SAY(" thread %d/%lu", r, GetLastError()); SetLastError(77); r = SetProcessDefaultCpuSets(GetCurrentProcess(), &id, 0); SAY(" count 0 %d/%lu", r, GetLastError()); SetProcessDefaultCpuSets(GetCurrentProcess(), NULL, 0); put_row(); }
    if (CASE("with_an_affinity_mask")) { DWORD_PTR a = 0, s = 0; BOOL r; o_[0] = 0; r = SetProcessDefaultCpuSets(GetCurrentProcess(), &id, 1); GetProcessAffinityMask(GetCurrentProcess(), &a, &s); SAY("set=%d process mask=%s", r, a == s ? "all" : "less"); Sleep(20); SAY(" runs on=%lu", GetCurrentProcessorNumber()); r = SetProcessAffinityMask(GetCurrentProcess(), 1); Sleep(20); SAY(" SetProcessAffinityMask(1)=%d runs on=%lu", r, GetCurrentProcessorNumber()); SetProcessAffinityMask(GetCurrentProcess(), s); SetProcessDefaultCpuSets(GetCurrentProcess(), NULL, 0); put_row(); }
}
/* ==== mask ==== */
typedef struct { NTSTATUS e; void *teb; HANDLE p, t; ULONG_PTR mask; LONG pr, bp; } tbi_t;
static ULONG_PTR tmask(void) { tbi_t t; memset(&t, 0, sizeof t); NT(NTSTATUS, "NtQueryInformationThread", HANDLE, int, void *, ULONG, ULONG *)(GetCurrentThread(), 0, &t, sizeof t, NULL); return t.mask; }
static void grp_mask(int arg)
{
    DWORD_PTR a, s; int p, i, c; static const char *const n[] = { "0", "first", "second", "first_and_second", "one_above_the_system", "all_bits", "only_above_the_system", "highest_bit", "system" }; (void)arg; GetProcessAffinityMask(GetCurrentProcess(), &a, &s); if (CASE("system")) { o_[0] = 0; SAY("%llX", (unsigned long long)s); put_row(); }
    for (p = 0; p < 2; p++) for (c = 0; c < 3; c++) for (i = 0; i < 9; i++) if (CASE("process_mask_%s.%s.%s", p ? "2" : "all", c == 0 ? "NtSetInformationThread" : c == 1 ? "SetThreadAffinityMask" : "SetProcessAffinityMask", n[i])) { ULONG_PTR m = i == 0 ? 0 : i == 1 ? 1 : i == 2 ? 2 : i == 3 ? 3 : i == 4 ? 1 | (s + 1) : i == 5 ? ~(ULONG_PTR)0 : i == 6 ? s + 1 : i == 7 ? (ULONG_PTR)1 << (sizeof m * 8 - 1) : s; DWORD_PTR q, r; BOOL ok; SetProcessAffinityMask(GetCurrentProcess(), p ? 2 : s); o_[0] = 0; SetLastError(77);
        if (c == 0) SAY("%08lX", NT(NTSTATUS, "NtSetInformationThread", HANDLE, int, void *, ULONG)(GetCurrentThread(), 4, &m, sizeof m)); else if (c == 1) { r = SetThreadAffinityMask(GetCurrentThread(), m); SAY("%llX/%lu", (unsigned long long)r, GetLastError()); } else { ok = SetProcessAffinityMask(GetCurrentProcess(), m); SAY("%d/%lu", ok, GetLastError()); } SAY(" thread=%llX", (unsigned long long)tmask()); GetProcessAffinityMask(GetCurrentProcess(), &q, &r); SAY(" process=%llX", (unsigned long long)q); SetProcessAffinityMask(GetCurrentProcess(), s); SetThreadAffinityMask(GetCurrentThread(), s); put_row(); }
}
/* ==== child ==== */
static void tell(void) { SYSTEM_INFO s; DWORD_PTR a = 0, c = 0; ULONG g[8], n = 77; GetSystemInfo(&s); GetProcessAffinityMask(GetCurrentProcess(), &a, &c); printf("processors=%lu mask=%llX environment=%s process=%llX system=%llX thread=%llX", s.dwNumberOfProcessors, (unsigned long long)s.dwActiveProcessorMask, getenv("NUMBER_OF_PROCESSORS") ? getenv("NUMBER_OF_PROCESSORS") : "none", (unsigned long long)a, (unsigned long long)c, (unsigned long long)tmask()); n = 77; GetProcessDefaultCpuSets(GetCurrentProcess(), g, 8, &n); printf(" default sets=%lu", n); n = 77; GetThreadSelectedCpuSets(GetCurrentThread(), g, 8, &n); printf(" thread sets=%lu", n); }
static ULONG_PTR seen_; static ULONG seen_sets_;
static DWORD WINAPI look(void *p) { ULONG g[8]; seen_ = tmask(); seen_sets_ = 77; GetThreadSelectedCpuSets(GetCurrentThread(), g, 8, &seen_sets_); if (p) SetEvent((HANDLE)p); return 0; }
static int how_;
static DWORD WINAPI starter(void *arg)
{
    WCHAR o[MAX_PATH], me[MAX_PATH], cmd[MAX_PATH * 2], sys[MAX_PATH]; HANDLE h, p, e = CreateEventW(NULL, FALSE, FALSE, NULL), t; char *b; int k = how_; ULONG id = set_id(1); DWORD_PTR s, a; STARTUPINFOW si; (void)arg; (void)si; GetProcessAffinityMask(GetCurrentProcess(), &a, &s); o_[0] = 0;
    if (k == 1 || k == 5) SAY("SetThreadAffinityMask=%llX ", (unsigned long long)SetThreadAffinityMask(GetCurrentThread(), 2)); if (k == 2) SAY("SetProcessAffinityMask=%d ", SetProcessAffinityMask(GetCurrentProcess(), 2)); if (k == 3) SAY("SetThreadSelectedCpuSets=%d ", SetThreadSelectedCpuSets(GetCurrentThread(), &id, 1)); if (k == 4) SAY("SetProcessDefaultCpuSets=%d ", SetProcessDefaultCpuSets(GetCurrentProcess(), &id, 1));
    t = CreateThread(NULL, 0, look, NULL, 0, NULL); WaitForSingleObject(t, 2000); CloseHandle(t); SAY("[new thread: mask=%llX sets=%lu] ", (unsigned long long)seen_, seen_sets_); QueueUserWorkItem(look, e, 0); WaitForSingleObject(e, 2000); SAY("[pool thread: mask=%llX sets=%lu] ", (unsigned long long)seen_, seen_sets_);
    GetModuleFileNameW(NULL, me, MAX_PATH); h = outfile(o, 20 + k); if (k >= 5) { GetSystemDirectoryW(sys, MAX_PATH); wcscat(sys, L"\\cmd.exe"); _snwprintf(cmd, MAX_PATH * 2, k == 7 ? L"/c \"\"%ls\" cpu_\"" : k == 6 ? L"/c \"start /affinity 2 /b /wait \"x\" \"%ls\" cpu_\"" : L"/c \"start /affinity 1 /b /wait \"x\" \"%ls\" cpu_\"", me); p = start(sys, cmd, h); } else p = start(me, L"cpu_", h);
    if (!p) { SAY("not started %lu", GetLastError()); CloseHandle(h); return 0; } if (WaitForSingleObject(p, 6000)) TerminateProcess(p, 0xDEAD); { DWORD c = 0; GetExitCodeProcess(p, &c); if (c) SAY("exit code=%lX ", c); } CloseHandle(p); b = slurp(h); b[strcspn(b, "\r\n")] = 0; SAY("child: %s", b); free(b); return 0;
}
static void grp_child(int arg) { static const char *const n[] = { "nothing", "pinned_thread", "pinned_process", "thread_with_CPU_sets", "process_with_CPU_sets", "pinned_thread.cmd_start_affinity_1", "cmd_start_affinity_2", "cmd" }; (void)arg; for (how_ = 0; how_ < 8; how_++) if (CASE("%s", n[how_])) { HANDLE t = CreateThread(NULL, 0, starter, NULL, 0, NULL); WaitForSingleObject(t, 12000); CloseHandle(t); put_row(); NEXT_PROCESS(); } }
/* ==== pdh ==== */
static void multi(const WCHAR *w, DWORD n) { DWORD i; for (i = 0; i + 1 < n; i++) SAY("%c", w[i] ? w[i] < 127 ? (char)w[i] : '?' : '|'); }
static void grp_pdh(int arg)
{
    static const WCHAR *const o[] = { L"Processor", L"Processor Information", L"Processor Performance" }; static const WCHAR *const p[] = { L"\\Processor(*)\\% Processor Time", L"\\Processor Information(*)\\% Processor Time", L"\\Processor Information(0,*)\\% Processor Time", L"\\Processor Information(_Total)\\*", L"\\Processor Information(0,0)\\% Processor Utility" }; int i, k; (void)arg;
    for (i = 0; i < 3; i++) if (CASE("PdhEnumObjectItems.%ls", o[i])) { static WCHAR c[20000], n[20000]; DWORD zc = 20000, zn = 20000; PDH_STATUS s = PdhEnumObjectItemsW(NULL, NULL, o[i], c, &zc, n, &zn, PERF_DETAIL_WIZARD, 0); o_[0] = 0; SAY("%08lX instances=", s); if (!s) { multi(n, zn); SAY(" counters="); multi(c, zc); } put_row(); }
    for (k = 0; k < 2; k++) for (i = 0; i < 5; i++) if (CASE("%s.%d", k ? "PdhExpandWildCardPath" : "PdhExpandCounterPath", i)) { static WCHAR b[20000]; DWORD z = 20000; PDH_STATUS s = k ? PdhExpandWildCardPathW(NULL, p[i], b, &z, 0) : PdhExpandCounterPathW(p[i], b, &z); o_[0] = 0; SAY("%08lX ", s); if (!s) multi(b, z > 2400 ? 2400 : z); put_row(); }
}
/* ==== power ==== */
static volatile LONG calls_; static DWORD ty_, len_, val_, tid_;
static ULONG CALLBACK pcb(void *c, ULONG t, void *s) { POWERBROADCAST_SETTING *p = s; (void)c; ty_ = t; tid_ = GetCurrentThreadId(); if (p) { len_ = p->DataLength; if (len_ >= 4) memcpy(&val_, p->Data, 4); } InterlockedIncrement(&calls_); return 0; }
static void grp_power(int arg)
{
    static const struct { const char *n; GUID g; } g[] = { { "GUID_CONSOLE_DISPLAY_STATE", { 0x6FE69556, 0x704A, 0x47A0, { 0x8F, 0x24, 0xC2, 0x8D, 0x93, 0x6F, 0xDA, 0x47 } } }, { "GUID_ACDC_POWER_SOURCE", { 0x5D3E9A59, 0xE9D5, 0x4B00, { 0xA6, 0xBD, 0xFF, 0x34, 0xFF, 0x51, 0x65, 0x48 } } }, { "GUID_POWERSCHEME_PERSONALITY", { 0x245D8541, 0x3943, 0x4422, { 0xB0, 0x25, 0x13, 0xA7, 0x84, 0xF6, 0x79, 0xB7 } } }, { "GUID_POWER_SAVING_STATUS", { 0xE00958C0, 0xC213, 0x4ACE, { 0xAC, 0x77, 0xFE, 0xCC, 0xED, 0x2E, 0xEE, 0xA5 } } }, { "GUID_BATTERY_PERCENTAGE_REMAINING", { 0xA7AD8041, 0xB45A, 0x4CAE, { 0x87, 0xA3, 0xEE, 0xCB, 0xB4, 0x68, 0xA9, 0xE1 } } }, { "GUID_SESSION_USER_PRESENCE", { 0x3C0F4548, 0xC03F, 0x4C4D, { 0xB9, 0xF2, 0x23, 0x7E, 0xDE, 0x68, 0x63, 0x76 } } }, { "unknown", { 0x14401440, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } } } }; int i, k; (void)arg;
    for (k = 0; k < 2; k++) for (i = 0; i < 7; i++) if (CASE("%s.%s", k ? "RegisterPowerSettingNotification" : "PowerSettingRegisterNotification", g[i].n)) { struct { ULONG (CALLBACK *Callback)(void *, ULONG, void *); void *Context; } d; HPOWERNOTIFY h = NULL; DWORD r = 0; LONG c0, c1; d.Callback = pcb; d.Context = NULL; calls_ = 0; ty_ = len_ = val_ = tid_ = 0; o_[0] = 0; SetLastError(77); if (k) h = RegisterPowerSettingNotification((HANDLE)&d, &g[i].g, 2); else r = PowerSettingRegisterNotification(&g[i].g, 2, (HANDLE)&d, &h); c0 = calls_; SAY("%lu/%lu handle=%s calls before the return=%ld", r, GetLastError(), h ? "yes" : "NULL", c0); Sleep(300); c1 = calls_; SAY(" after 300 ms=%ld type=%lX length=%lu value=%lu", c1, ty_, len_, len_ >= 4 ? val_ : 0); if (c1) SAY(" thread=%s", tid_ == GetCurrentThreadId() ? "the caller" : "another"); if (h) { if (k) SAY(" unregister=%d", UnregisterPowerSettingNotification(h)); else SAY(" unregister=%lu", PowerSettingUnregisterNotification(h)); } put_row(); }
}
static const Group groups[] = { { "topo", grp_topo, 0, 0, 8000 }, { "cpusets", grp_cpusets, 0, 0, 8000 }, { "mask", grp_mask, 0, 0, 5000 }, { "child", grp_child, 0, 0, 20000 }, { "pdh", grp_pdh, 0, 0, 14000 }, { "power", grp_power, 0, 0, 9000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; (void)run_lines; (void)restart_rows; if (argc > 1 && !strcmp(argv[1], "cpu_")) { g_nt = GetModuleHandleW(L"ntdll.dll"); tell(); return 0; } return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440cpus"); }
