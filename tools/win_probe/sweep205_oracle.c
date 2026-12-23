/*
 * sweep205_oracle.c - suite "q1440clock": question 221 and what push 13 left open.
 *   clock   the steps of InterruptTime, SystemTime and TickCount in the page at 7FFE0000, and how far they are behind after a Sleep
 *   rename  SetFileInformationByHandle(FileRenameInfo): does FileNameLength count, or the NUL behind the text; what is a bare name relative to
 *   locale  which locale names DirectWrite takes (sweep204: "31 characters" is not the rule)
 *   lastrel, draw   the Draw rows of sweep204 with a renderer that offers only the interfaces it has
 * Frame and output: see q1440.h.
 */
#define Q_PART204
#include "sweep204_oracle.c"
#pragma comment(lib, "winmm.lib")
#include <mmsystem.h>

/* ==== 221 ==== */
#define PAGE_ ((volatile BYTE *)0x7FFE0000)
static LONGLONG k_time(int at) { LONG h, l; do { h = *(volatile LONG *)(PAGE_ + at + 4); l = *(volatile LONG *)(PAGE_ + at); } while (h != *(volatile LONG *)(PAGE_ + at + 8)); return ((LONGLONG)h << 32) | (DWORD)l; }
static LONGLONG k_tick(void) { return k_time(0x320); }
static LONGLONG qpc(void) { LARGE_INTEGER q; QueryPerformanceCounter(&q); return q.QuadPart; }
static LONGLONG g_f; static LONGLONG hns(LONGLONG q) { return q * 10000000 / g_f; }
enum { F_INTERRUPT, F_SYSTEM, F_TICK, F_GTC, F_ALL }; static const char *const kn[] = { "InterruptTime", "SystemTime", "TickCountQuad", "GetTickCount64" };
static LONGLONG k_read(int f) { return f == F_INTERRUPT ? k_time(8) : f == F_SYSTEM ? k_time(0x14) : f == F_TICK ? k_tick() : (LONGLONG)GetTickCount64(); }
static int by_value(const void *a, const void *b) { LONGLONG d = *(const LONGLONG *)a - *(const LONGLONG *)b; return d < 0 ? -1 : d > 0; }
static void grp_clock(int arg)
{
    static const char *const mn[] = { "default", "timeBeginPeriod_1", "after_timeEndPeriod", "NtSetTimerResolution_5000", "after_NtSetTimerResolution_off" }; HMODULE nt = GetModuleHandleW(L"ntdll.dll"); NTS (WINAPI *sr)(ULONG, BOOLEAN, ULONG *) = GET(nt, "NtSetTimerResolution"), (WINAPI *qr)(ULONG *, ULONG *, ULONG *) = GET(nt, "NtQueryTimerResolution"); void (WINAPI *pr)(FILETIME *) = GET(GetModuleHandleW(L"kernel32.dll"), "GetSystemTimePreciseAsFileTime"); void (WINAPI *ip)(ULONGLONG *) = GET(GetModuleHandleW(L"kernelbase.dll"), "QueryInterruptTimePrecise"); LARGE_INTEGER q; int m, f; ULONG c1 = 0, c2 = 0, c3 = 0; (void)arg;
    QueryPerformanceFrequency(&q); g_f = q.QuadPart; INFO("page", "TickCountMultiplier=%08lX frequency=%lld", *(volatile ULONG *)(PAGE_ + 4), g_f);
    for (m = 0; m < 5; m++) {
        ULONG act; if (m == 1) timeBeginPeriod(1); if (m == 2) timeEndPeriod(1); if (m == 3) sr(5000, 1, &act); if (m == 4) sr(5000, 0, &act); Sleep(30);
        for (f = 0; f < F_ALL; f++) {       /* one clock at a time, 100 ms */
            static LONGLONG dv[4000], dt[4000]; int n = 0; LONGLONG a, b, t0, t, last = 0, first; if (!CASE("steps.%s.%s", mn[m], kn[f])) continue; qr(&c1, &c2, &c3); first = a = k_read(f); t0 = qpc(); do { b = k_read(f); t = qpc(); if (b != a) { if (last && n < 4000) { dv[n] = b - a; dt[n++] = hns(t - last); } last = t; a = b; } } while (hns(t - t0) < 1000000);
            g_ret = 0; g_exc = 0; if (n) { qsort(dv, (size_t)n, sizeof *dv, by_value); qsort(dt, (size_t)n, sizeof *dt, by_value); } ROWST("steps=%d value min=%lld median=%lld max=%lld; apart (100 ns) min=%lld median=%lld max=%lld; whole change=%lld; resolution=%lu", n, n ? dv[0] : 0, n ? dv[n / 2] : 0, n ? dv[n - 1] : 0, n ? dt[0] : 0, n ? dt[n / 2] : 0, n ? dt[n - 1] : 0, a - first, c3);
        }
        if (CASE("together.%s", mn[m])) {   /* do they move at once */
            LONGLONG t0 = qpc(), t; int i = 0, s = 0, k = 0, alone = 0; LONGLONG a = k_read(0), b = k_read(1), c = k_read(2), x, y, z; do { x = k_read(0); y = k_read(1); z = k_read(2); t = qpc(); if (x != a || y != b || z != c) { x = k_read(0); y = k_read(1); z = k_read(2); i += x != a; s += y != b; k += z != c; alone += (x != a) != (y != b); a = x; b = y; c = z; } } while (hns(t - t0) < 1000000); g_ret = 0; g_exc = 0; ROWST("moved: InterruptTime=%d SystemTime=%d TickCountQuad=%d; InterruptTime or SystemTime alone=%d", i, s, k, alone);
        }
        for (f = 0; f < 3; f++) if (CASE("after_Sleep_200.%s.%d", mn[m], f)) {
            FILETIME p0, p1, p2; ULONGLONG u0 = 0, u1 = 0; LONGLONG q0, q1, i0, i1, s0, s1, t0, t1, g0, g1, v0, v1; i0 = k_read(0); s0 = k_read(1); t0 = k_read(2); g0 = k_read(3); q0 = qpc(); pr(&p0); if (ip) ip(&u0); Sleep(200); i1 = k_read(0); s1 = k_read(1); t1 = k_read(2); g1 = k_read(3); q1 = qpc(); pr(&p1); if (ip) ip(&u1); pr(&p2); memcpy(&v0, &p0, 8); memcpy(&v1, &p1, 8); g_ret = 0; g_exc = 0;
            ROWST("QueryPerformanceCounter=%lld InterruptTime=%lld SystemTime=%lld TickCountQuad=%lld GetTickCount64=%lld precise time=%lld precise interrupt time=%lld; behind the precise clock afterwards: SystemTime=%lld InterruptTime=%lld", hns(q1 - q0), i1 - i0, s1 - s0, t1 - t0, g1 - g0, v1 - v0, (LONGLONG)(u1 - u0), v1 - s1, (LONGLONG)u1 - i1);
        }
    }
}

/* ==== rename ==== */
typedef struct { DWORD Replace; HANDLE Root; ULONG Length; WCHAR Name[1]; } Ren;
static void list(char *o, const WCHAR *d) { WIN32_FIND_DATAW fd; HANDLE h; WCHAR s[MAX_PATH]; int n = 0; *o = 0; _snwprintf(s, MAX_PATH, L"%ls\\*", d); h = FindFirstFileW(s, &fd); if (h == INVALID_HANDLE_VALUE) return; do if (fd.cFileName[0] != L'.') n += sprintf(o + n, " %.30ls", fd.cFileName); while (FindNextFileW(h, &fd)); FindClose(h); }
static void grp_rename(int arg)
{
    /* the buffer holds "newname", NUL, "behind", NUL; len < 0: as described */
    static const struct { const char *n; int len, size; } c[] = { { "exact", 14, 0 }, { "with_the_NUL", 16, 0 }, { "shorter", 6, 0 }, { "count_of_characters", 7, 0 }, { "0", 0, 0 }, { "FFFFFFFE", -2, 0 }, { "longer_than_the_buffer", 400, 0 }, { "exact.size_ends_before_the_NUL", 14, -2 }, { "exact.size_of_the_struct_alone", 14, -1000 }, { "exact.size_with_the_text_behind", 14, 14 }, { "size_and_length_0", 0, -1000 } }; static const char *const pn[] = { "full_path", "bare_name", "bare_name.root_handle", "dot_slash", "nt_path" }; int k, p, i; WCHAR old[MAX_PATH]; (void)arg; GetCurrentDirectoryW(MAX_PATH, old);
    for (k = 0; k < 2; k++) for (p = 0; p < 5; p++) for (i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        static BYTE b[4000]; WCHAR d[MAX_PATH], e[MAX_PATH], s[MAX_PATH], t[MAX_PATH]; Ren *r = (Ren *)b; HANDLE h, f, dir = NULL; DWORD w; int n; LONG size; char in_d[200], in_e[200]; if (p && i > 4) continue; if (!CASE("%s.%s.length_%s", k ? "FileRenameInfoEx" : "FileRenameInfo", pn[p], c[i].n)) continue;
        path_in(d, L"ra"); rmtree(d); CreateDirectoryW(d, NULL); path_in(e, L"rb"); rmtree(e); CreateDirectoryW(e, NULL); _snwprintf(s, MAX_PATH, L"%ls\\old", d); f = CreateFileW(s, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(f, "x", 1, &w, NULL); CloseHandle(f); SetCurrentDirectoryW(e); h = CreateFileW(s, DELETE | GENERIC_READ | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, 0, NULL);
        memset(b, 0, sizeof b); if (p == 2) r->Root = dir = CreateFileW(d, FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_ADD_FILE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL); if (p == 0) _snwprintf(t, MAX_PATH, L"%ls\\newname", d); else if (p == 4) _snwprintf(t, MAX_PATH, L"\\??\\%ls\\newname", d); else wcscpy(t, p == 3 ? L".\\newname" : L"newname"); n = (int)wcslen(t); memcpy(r->Name, t, (size_t)n * 2); memcpy(r->Name + n + 1, L"behind", 14);
        r->Length = c[i].len == -2 ? 0xFFFFFFFE : c[i].len == 7 ? (ULONG)n : c[i].len ? (ULONG)(c[i].len + 2 * (n - 7)) : 0; size = (LONG)((BYTE *)(r->Name + n + 1) - b) + c[i].size; if (c[i].size == -1000) size = sizeof(Ren);
        CALL(SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)(k ? 22 : 3), b, (DWORD)size)); CloseHandle(h); if (dir) CloseHandle(dir); SetCurrentDirectoryW(old); { LONGLONG ret = g_ret; DWORD er = g_err; list(in_d, d); list(in_e, e); g_ret = ret; g_err = er; } ROW("the file's directory:%s; the current directory:%s", in_d, in_e); rmtree(d); rmtree(e);
    }
}

static void grp_locale2(int arg)
{
    static const WCHAR *const n[] = { L"abcdefgh-abcdefgh", L"abcdefgh-abcdefgh-abcdefgh", L"abcdefgh-abcdefgh-abcdefgh-abcd", L"abcdefgh-abcdefgh-abcdefgh-abcdefgh", L"en--us", L"-en", L"en-", L"en-1", L"1", L"a1", L"1a", L"12", L"e.n", L"en/us", L"en.us", L"_en", L"en_", L"en@x", L"zh-Hans-CN", L"zh-hans-cn-pinyin", L"i-klingon", L"de-DE_phoneb", L"en-abcdefghi", L"abcdefghi-en", L"en-us-", L"en-us ", L"a-b-c-d-e-f-g-h", L"en-1234567", L"en-12345678", L"en-123456789", L"abcd", L"abcde", L"en-us-us-us" }; static const int parts[] = { 6, 9, 10, 11, 20 }; int f, i; (void)arg; if (!dw()) { INFO("setup", "no dwrite"); return; }
    for (f = 0; f < 2; f++) for (i = 0; i < 38; i++) {
        WCHAR s[300]; void *t = NULL, *l = NULL; int j; if (i < 33) wcscpy(s, n[i]); else for (*s = 0, j = 0; j < parts[i - 33]; j++) wcscat(s, j ? L"-abcdefgh" : L"abcdefgh"); if (i < 33) { if (!CASE("%s.%ls", f ? "SetLocaleName" : "CreateTextFormat", s)) continue; } else if (!CASE("%s.%d_parts_of_8.%d_characters", f ? "SetLocaleName" : "CreateTextFormat", parts[i - 33], (int)wcslen(s))) continue;
        if (!f) CALL(format(L"Arial", s, 16, &t)); else { l = layout(500); CALL(VT(l, 41, const WCHAR *, Range)(l, s, ALL)); } ROWST("-"); rel(t); rel(l);
    }
}
static const Group groups205[] = { { "clock", grp_clock, 0, 0, 14000 }, { "rename", grp_rename, 0, 0, 10000 }, { "locale", grp_locale2, 0, 0, 5000 }, { "lastrel", grp_lastrel, 0, 0, 12000 }, { "draw", grp_find, Q_DRAW, 0, 8000 } };
int main(int argc, char **argv) { (void)grp_names; (void)grp_effect; (void)grp_inline; (void)grp_locale; (void)grp_queue; (void)grp_suspend; (void)grp_defproc; (void)grp_jobui; return frame_main(argc, argv, groups205, sizeof groups205 / sizeof *groups205, "q1440clock"); }
