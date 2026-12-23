/*
 * sweep224_oracle.c - suite "q1440clocks": questions 250 to 253, which clock the system reads, and the memory counters of a process.
 *   stamps   250  the time stamps of a new, a written and a renamed file between two reads of the clock
 *   seconds  251  time, _time32, _time64 and _ftime64 of ucrtbase.dll and msvcrt.dll at three changes of the second
 *   timeofday 252 NtQuerySystemInformation(SystemTimeOfDayInformation) between two reads of GetSystemTimeAsFileTime
 *   memory   253  the private and page file counters by three calls while 64 MB are reserved, committed, touched, freed, mapped
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <psapi.h>
#include <mmsystem.h>
#ifdef _MSC_VER
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "winmm.lib")
#endif
#define SAY(...) snprintf(o + strlen(o), sizeof o - strlen(o), __VA_ARGS__)
static LONGLONG ll(FILETIME f) { return (LONGLONG)(((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime); }
static LONGLONG now(void) { FILETIME f; GetSystemTimeAsFileTime(&f); return ll(f); }
static LONGLONG exact(void) { FILETIME f; GetSystemTimePreciseAsFileTime(&f); return ll(f); }
static LONGLONG page(void) { volatile LONG *p = (volatile LONG *)(ULONG_PTR)0x7FFE0014; LONG h, l; do { h = p[1]; l = p[0]; } while (h != p[2]); return ((LONGLONG)h << 32) | (DWORD)l; }

/* ==== 250 ==== */
static void grp_stamps(int arg)
{
    static const char *const kn[] = { "new_file", "file_written_again", "new_directory", "renamed_file", "new_file.timeBeginPeriod_1", "SetEndOfFile", "GetFileTime_of_the_open_handle" }, *const tn[] = { "CreationTime", "LastWriteTime", "LastAccessTime", "ChangeTime" }; int k, i, j, t; (void)arg;
    for (k = 0; k < 7; k++) if (CASE("%s", kn[k])) {
        int below[4] = { 0 }, equal[4] = { 0 }, between[4] = { 0 }, after[4] = { 0 }, same_page = 0, ticks = 0, done = 0, exact_like[4] = { 0 }; LONGLONG last = 0; char o[1200] = ""; if (k == 4) timeBeginPeriod(1);
        for (i = 0; i < 300; i++) {
            WCHAR p[MAX_PATH], q[MAX_PATH], n[30]; HANDLE h = NULL; DWORD w; LONGLONG t0, t1, p0, e0, v[4]; FILE_BASIC_INFO b; memset(&b, 0, sizeof b); _snwprintf(n, 30, L"s%d_%d", k, i); path_in(p, n); _snwprintf(n, 30, L"r%d_%d", k, i); path_in(q, n);
            if (k == 1 || k == 3 || k == 5) { h = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, "abc", 3, &w, NULL); CloseHandle(h); if (i % 20 == 0) Sleep(1); }
            t0 = now(); p0 = page(); e0 = exact();
            if (k == 2) { CreateDirectoryW(p, NULL); h = CreateFileW(p, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL); } else if (k == 3) { MoveFileExW(p, q, 0); h = CreateFileW(q, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL); }
            else { h = CreateFileW(p, GENERIC_WRITE | GENERIC_READ, 7, NULL, k == 1 || k == 5 ? OPEN_EXISTING : CREATE_ALWAYS, 0, NULL); if (k == 5) SetEndOfFile(h); else WriteFile(h, "abcd", 4, &w, NULL); if (k != 6) { CloseHandle(h); h = CreateFileW(p, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL); } }
            t1 = now(); if (!GetFileInformationByHandleEx(h, FileBasicInfo, &b, sizeof b)) { CloseHandle(h); continue; } CloseHandle(h); if (k == 2) RemoveDirectoryW(p); else { DeleteFileW(p); DeleteFileW(q); } done++; same_page += t0 == p0; ticks += t0 != last; last = t0; v[0] = b.CreationTime.QuadPart; v[1] = b.LastWriteTime.QuadPart; v[2] = b.LastAccessTime.QuadPart; v[3] = b.ChangeTime.QuadPart;
            for (t = 0; t < 4; t++) { if (v[t] < t0) below[t]++; else if (v[t] == t0) equal[t]++; else if (v[t] <= t1) between[t]++; else after[t]++; if (v[t] >= e0) exact_like[t]++; }
        }
        if (k == 4) timeEndPeriod(1); g_ret = done; g_exc = 0; g_err = SEED; SAY("clock_equals_the_page=%d ticks_seen=%d;", same_page, ticks); for (j = 0; j < 4; j++) SAY(" %s: below_the_time_read_before=%d equal_to_it=%d up_to_the_time_read_after=%d above_that=%d not_below_the_exact_time_before=%d;", tn[j], below[j], equal[j], between[j], after[j], exact_like[j]); ROW("%s", o);
    }
}

/* ==== 251 ==== */
#define UNIX0 116444736000000000LL
static void grp_seconds(int arg)
{
    static const struct { int d; const char *n; int kind; } fn[] = { { 0, "_time64", 0 }, { 0, "_time32", 1 }, { 0, "_ftime64", 2 }, { 1, "_time64", 0 }, { 1, "_time32", 1 }, { 1, "time", 3 }, { 1, "_ftime64", 2 }, { 0, "_ftime32", 2 } }; HMODULE m[2]; int f, b; (void)arg; m[0] = LoadLibraryA("ucrtbase.dll"); m[1] = LoadLibraryA("msvcrt.dll");
    for (f = 0; f < 8; f++) if (CASE("%s.%s", fn[f].d ? "msvcrt" : "ucrtbase", fn[f].n)) {
        void *p = GET(m[fn[f].d], fn[f].n); int behind = 0, ahead = 0, calls = 0, switched_with_page = 0; LONGLONG lag[3] = { -1, -1, -1 }, plag[3] = { -1, -1, -1 }; if (!p) { SKIPROW("no_export"); continue; }
        for (b = 0; b < 3; b++) {
            LONGLONG e = exact(), next = (e / 10000000 + 1) * 10000000, lim; while ((e = exact()) < next - 30000) { if (next - e > 200000) Sleep(1); } lim = next + 300000;
            do { LONGLONG v, g, x; e = exact(); if (fn[f].kind == 0) v = ((LONGLONG (__cdecl *)(void *))p)(NULL); else if (fn[f].kind == 1) v = ((LONG (__cdecl *)(void *))p)(NULL); else if (fn[f].kind == 3) v = sizeof(void *) == 8 ? ((LONGLONG (__cdecl *)(void *))p)(NULL) : ((LONG (__cdecl *)(void *))p)(NULL);
                else { BYTE t[32]; memset(t, 0, sizeof t); ((void (__cdecl *)(void *))p)(t); v = strstr(fn[f].n, "32") ? *(LONG *)t : *(LONGLONG *)t; }
                g = now(); x = v * 10000000 + UNIX0; calls++; if (x < e - e % 10000000) behind++; else if (x > g - g % 10000000) ahead++; if (x == next && lag[b] < 0) { lag[b] = (exact() - next) / 10; } if (g >= next && plag[b] < 0) { plag[b] = (exact() - next) / 10; if (lag[b] >= 0 && plag[b] - lag[b] < 300) switched_with_page++; }
            } while (e < lim);
        }
        g_ret = 3; g_exc = 0; g_err = SEED; ROW("calls=%s a_second_behind_the_exact_clock_before=%s(%s) a_second_ahead_of_the_page_time_after=%s in_step_with_the_page=%d_of_3 first_seen_after_the_change=%s", calls > 1000 ? "more_than_1000" : "few", behind ? "yes" : "never", !behind ? "0" : behind * 100 / calls < 1 ? "less_than_1_percent" : behind * 100 / calls < 60 ? "up_to_a_tick" : "more", ahead ? "yes" : "never", switched_with_page, lag[0] < 0 && lag[1] < 0 ? "never" : lag[0] < 50 && lag[1] < 50 && lag[2] < 50 ? "at_once_3_times" : "late_at_least_once");
    }
}

/* ==== 252 ==== */
static void grp_tod(int arg)
{
    static const char *const fn[] = { "SystemTimeOfDayInformation", "NtQuerySystemTime", "GetSystemTime", "GetSystemTimePreciseAsFileTime", "RtlGetSystemTimePrecise" }; PF(NTS, (WINAPI *q))(ULONG, void *, ULONG, ULONG *) = GET(g_nt, "NtQuerySystemInformation"); PF(NTS, (WINAPI *s))(LARGE_INTEGER *) = GET(g_nt, "NtQuerySystemTime"); PF(LONGLONG, (WINAPI *r))(void) = GET(g_nt, "RtlGetSystemTimePrecise"); int f, i; (void)arg;
    for (f = 0; f < 5; f++) if (CASE("%s", fn[f])) {
        int below = 0, equal = 0, between = 0, second = 0, above = 0, ticks = 0, n = f == 0 ? 300000 : 100000; LONGLONG last = 0; if (f == 4 && !r) { SKIPROW("no_export"); continue; }
        for (i = 0; i < n; i++) { LONGLONG a = now(), v, b; if (f == 0) { LONGLONG t[6]; t[1] = 0; q(3, t, 48, NULL); v = t[1]; } else if (f == 1) { LARGE_INTEGER l; s(&l); v = l.QuadPart; } else if (f == 2) { SYSTEMTIME st; FILETIME ft; GetSystemTime(&st); SystemTimeToFileTime(&st, &ft); v = ll(ft); a -= a % 10000; } else if (f == 3) v = exact(); else v = r(); b = now(); if (f == 2) b -= b % 10000; if (a != last) ticks++; last = a; if (v < a) below++; else if (v == a) equal++; else if (v > b) above++; else if (v == b) second++; else between++; }
        g_ret = n; g_exc = 0; g_err = SEED; ROW("changes_of_the_page_time=%s below_the_first=%s equal_to_the_first=%s equal_to_the_second=%s between=%s above_the_second=%s", ticks > 1 ? "several" : "none", below ? "yes" : "never", equal == n ? "always" : equal > n - 100 ? "nearly_always" : equal ? "sometimes" : "never", second ? "at_a_change" : "never", between > 100 ? "often" : between ? "seldom" : "never", above > n / 2 ? "mostly" : above ? "sometimes" : "never");
    }
}

/* ==== 253 ==== */
typedef struct { DWORD cb, PageFaultCount; SIZE_T PeakWs, Ws, QPeakPaged, QPaged, QPeakNon, QNon, Pagefile, PeakPagefile, Private, PrivateWs; ULONG64 Shared; } Pmc2;
typedef struct { ULONG64 AvailableCommit, PrivateCommit, PeakPrivateCommit, TotalCommit; } AppMem;
typedef struct { SIZE_T v[14]; } Vm;    /* PeakVirtualSize VirtualSize PageFaultCount PeakWs Ws QPeakPaged QPaged QPeakNon QNon Pagefile PeakPagefile | Private | PrivateWs, Shared (64 bits each in _EX2) */
static const char *mb(LONGLONG v) { static char b[16][24]; static int k; char *p = b[k++ & 15]; LONGLONG a = v < 0 ? -v : v, m = (a + (1 << 19)) >> 20; if (!v) return "0"; if (!m) return a < 65536 ? "~0" : "below_half_a_MB"; sprintf(p, "%s%lldMB", v < 0 ? "-" : "", m); return p; }
static void grp_memory(int arg)
{
    static const char *const sn[] = { "start", "64_MB_reserved", "64_MB_committed", "64_MB_touched", "32_MB_decommitted", "all_released", "64_MB_PAGE_NOACCESS_committed", "released_again", "section_made", "section_mapped", "section_touched", "section_unmapped", "written_copy_of_16_MB_of_a_section", "end" }; PF(BOOL, (WINAPI *gpi))(HANDLE, int, void *, DWORD) = GET(g_k32, "GetProcessInformation"); PF(NTS, (WINAPI *qip))(HANDLE, ULONG, void *, ULONG, ULONG *) = GET(g_nt, "NtQueryInformationProcess"); static Pmc2 p0, p; static AppMem a0, a; static Vm v0, v; static BYTE *mem, *view; static HANDLE sec; int s, i; const SIZE_T M = 1 << 20; (void)arg;
    GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&p, sizeof(PROCESS_MEMORY_COUNTERS_EX));       /* loads what the calls need */
    for (s = 0; s < 14; s++) if (CASE("%s", sn[s])) {
        LONG rv; DWORD ok2, okx, oka; ULONG n = 0; PROCESS_MEMORY_COUNTERS_EX x; char o[1600] = "";
        switch (s) { case 1: mem = VirtualAlloc(NULL, 64 * M, MEM_RESERVE, PAGE_READWRITE); break; case 2: VirtualAlloc(mem, 64 * M, MEM_COMMIT, PAGE_READWRITE); break; case 3: for (i = 0; i < 64 * 256; i++) mem[i * 4096] = 1; break; case 4: VirtualFree(mem, 32 * M, MEM_DECOMMIT); break; case 5: VirtualFree(mem, 0, MEM_RELEASE); break; case 6: mem = VirtualAlloc(NULL, 64 * M, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS); break; case 7: VirtualFree(mem, 0, MEM_RELEASE); break;
        case 8: sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)(64 * M), NULL); break; case 9: view = MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0); break; case 10: for (i = 0; i < 64 * 256; i++) view[i * 4096] = 1; break; case 11: UnmapViewOfFile(view); break; case 12: view = MapViewOfFile(sec, FILE_MAP_COPY, 0, 0, 0); for (i = 0; i < 16 * 256; i++) view[i * 4096] = 2; break; case 13: UnmapViewOfFile(view); CloseHandle(sec); break; }
        memset(&p, 0, sizeof p); memset(&x, 0, sizeof x); memset(&a, 0, sizeof a); memset(&v, 0, sizeof v); p.cb = sizeof p; ok2 = GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&p, sizeof p); x.cb = sizeof x; okx = GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&x, sizeof x); oka = gpi ? gpi(GetCurrentProcess(), 2 /* ProcessAppMemoryInfo */, &a, sizeof a) : 0; rv = qip(GetCurrentProcess(), 3, &v, 12 * sizeof(SIZE_T), &n); if (s == 0) { p0 = p; a0 = a; v0 = v; }
        SAY("EX2=%lu EX=%lu app=%lu vm=%08lX/%lu;", ok2, okx, oka, (unsigned long)rv, n); SAY(" more_than_at_the_start: WorkingSet=%s PrivateWorkingSet=%s Pagefile=%s PeakPagefile=%s Private=%s SharedCommit=%s;", mb((LONGLONG)p.Ws - (LONGLONG)p0.Ws), mb((LONGLONG)p.PrivateWs - (LONGLONG)p0.PrivateWs), mb((LONGLONG)p.Pagefile - (LONGLONG)p0.Pagefile), mb((LONGLONG)p.PeakPagefile - (LONGLONG)p0.PeakPagefile), mb((LONGLONG)p.Private - (LONGLONG)p0.Private), mb((LONGLONG)p.Shared - (LONGLONG)p0.Shared)); SAY(" PrivateUsage=PagefileUsage: EX2 %d EX %d vm %d;", p.Private == p.Pagefile, x.PrivateUsage == x.PagefileUsage, v.v[11] == v.v[9]);
        SAY(" app: Available=%s PrivateCommit=%s PeakPrivateCommit=%s TotalCommit=%s PrivateCommit=PrivateUsage:%d TotalCommit-PrivateCommit=SharedCommit:%d Peak=PeakPagefile:%d;", mb((LONGLONG)(a.AvailableCommit - a0.AvailableCommit)), mb((LONGLONG)(a.PrivateCommit - a0.PrivateCommit)), mb((LONGLONG)(a.PeakPrivateCommit - a0.PeakPrivateCommit)), mb((LONGLONG)(a.TotalCommit - a0.TotalCommit)), a.PrivateCommit == p.Private, a.TotalCommit - a.PrivateCommit == p.Shared, a.PeakPrivateCommit == p.PeakPagefile); SAY(" vm: VirtualSize=%s PeakVirtualSize=%s Pagefile=%s PeakPagefile=%s Private=%s", mb((LONGLONG)v.v[1] - (LONGLONG)v0.v[1]), mb((LONGLONG)v.v[0] - (LONGLONG)v0.v[0]), mb((LONGLONG)v.v[9] - (LONGLONG)v0.v[9]), mb((LONGLONG)v.v[10] - (LONGLONG)v0.v[10]), mb((LONGLONG)v.v[11] - (LONGLONG)v0.v[11])); g_ret = 0; g_exc = 0; g_err = SEED; ROW("%s", o);
    }
    { static const int sz[] = { 40, 44, 48, 60, 64, 72, 80, 88, 96, 104, 112, 120, 128 }; for (i = 0; i < 13; i++) { if (CASE("size.ProcessVmCounters.%d", sz[i])) { BYTE b[200]; ULONG n = 0x55; int w; memset(b, 0x55, sizeof b); CALL(qip(GetCurrentProcess(), 3, b, (ULONG)sz[i], &n)); for (w = 199; w >= 0 && b[w] == 0x55; w--) {} g_err = SEED; ROWST("length=%lu last_byte_written=%d", n, w + 1); } if (CASE("size.GetProcessMemoryInfo.%d", sz[i])) { BYTE b[200]; int w; memset(b, 0x55, sizeof b); CALL(GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)b, (DWORD)sz[i])); { DWORD c; memcpy(&c, b, 4); for (w = 199; w >= 0 && b[w] == 0x55; w--) {} ROW("cb=%lu last_byte_written=%d", c, w + 1); } } if (CASE("size.ProcessAppMemoryInfo.%d", sz[i])) { BYTE b[200]; int w; memset(b, 0x55, sizeof b); CALL(gpi(GetCurrentProcess(), 2, b, (DWORD)sz[i])); for (w = 199; w >= 0 && b[w] == 0x55; w--) {} ROW("last_byte_written=%d", w + 1); } } }
}
static const Group groups[] = { { "clocks_env", grp_env, 0, 0, 5000 }, { "stamps", grp_stamps, 0, 0, 20000 }, { "seconds", grp_seconds, 0, 0, 35000 }, { "timeofday", grp_tod, 0, 0, 8000 }, { "memory", grp_memory, 0, 0, 10000 } };
int main(int argc, char **argv) { return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440clocks"); }
