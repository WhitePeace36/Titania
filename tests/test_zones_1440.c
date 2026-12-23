/*
 * The time zone a program sees (src/kernel32.cpp, src/kuser.cpp, src/msvcrt_time.cpp, src/registry.cpp).
 *
 *  - rules WINTER (TIME-4): Ireland and Morocco are described on Linux with a negative daylight saving time: tm_isdst is set in
 *    winter there (XST-1XDT0,...: Morocco's rule until 2026, always in the same weeks). Windows' daylight time is the larger offset of the year. Bug: summer and winter time were swapped in the CRT
 *    and in the registry's ActiveTimeBias. Run with London too: the same answers as Dublin. WINTER: a UTC time with the
 *    standard offset.
 *  - years (TIME-15): rules of years after 2037. Bug: 32-bit programs had no daylight saving time there (time_t). Years the calendar
 *    does not have: 65535 (bug: November to May) and 1601 (recorded, RUN18-ANSWERS.md, I: Bias -60; bug: -65, the local time of 1601).
 *  - set (W11-8; recorded, RUN2-ANSWERS.md, Q38: SetTimeZoneInformation and SetDynamicTimeZoneInformation are followed at once by
 *    GetLocalTime, FileTimeToLocalFileTime and SystemTimeToTzSpecificLocalTime(NULL), in the caller and in a process that already
 *    runs). Bug: only by the last one, only in the caller.
 *  - follow FILE [none] (TIME-10): the PC's zone changes from Vienna, or from no /etc/localtime at all (UTC), to Tokyo
 *    (tests/zones_1440.sh does it once FILE is there). Bug: some calls followed after a minute, the others never.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
#define PAGE ((const volatile BYTE *)0x7FFE0000)

struct ms_tm { int sec, min, hour, mday, mon, year, wday, yday, isdst; };
static struct crt {
    const char *dll;
    struct ms_tm *(__cdecl *lt)(const __int64 *);
    __int64 (__cdecl *mk)(struct ms_tm *);
    size_t (__cdecl *fmt)(char *, size_t, const char *, const struct ms_tm *);
} crts[2] = { { "ucrtbase.dll" }, { "msvcrt.dll" } };
static LONG (NTAPI *qsi)(ULONG, void *, ULONG, ULONG *);
static BOOL (WINAPI *to_tz_ex)(const DYNAMIC_TIME_ZONE_INFORMATION *, const SYSTEMTIME *, SYSTEMTIME *);

static ULONGLONG v64(FILETIME f) { return (ULONGLONG)f.dwHighDateTime << 32 | f.dwLowDateTime; }
static ULONGLONG st64(const SYSTEMTIME *s) { FILETIME f = { 0, 0 }; SystemTimeToFileTime(s, &f); return v64(f); }
static LONG minutes(LONGLONG d) { return (LONG)((d + (d < 0 ? -300000000 : 300000000)) / 600000000); }   /* 100 ns, to the nearest */
static LONGLONG page_bias(void)
{
    LONG hi, lo;
    do { hi = *(const volatile LONG *)(PAGE + 0x24); lo = *(const volatile LONG *)(PAGE + 0x20); } while (hi != *(const volatile LONG *)(PAGE + 0x28));
    return (LONGLONG)hi << 32 | (DWORD)lo;
}
/* UTC - local in minutes, as each call sees it now */
struct seen { LONG local, filetime, back, specific, page, query, rules, dynamic, crt[2]; };
static void look(struct seen *s)
{
    FILETIME now, f; SYSTEMTIME u, l; TIME_ZONE_INFORMATION tz; DYNAMIC_TIME_ZONE_INFORMATION dtz;
    struct { LONGLONG boot, now, bias; ULONG id, reserved; ULONGLONG boot_bias, sleep_bias; } tod = { 0 };
    GetLocalTime(&l); GetSystemTimeAsFileTime(&now);
    s->local = minutes((LONGLONG)(v64(now) - st64(&l)));
    FileTimeToLocalFileTime(&now, &f); s->filetime = minutes((LONGLONG)(v64(now) - v64(f)));
    LocalFileTimeToFileTime(&now, &f); s->back = minutes((LONGLONG)(v64(f) - v64(now)));
    FileTimeToSystemTime(&now, &u); SystemTimeToTzSpecificLocalTime(NULL, &u, &l); s->specific = minutes((LONGLONG)(st64(&u) - st64(&l)));
    s->page = minutes(page_bias());
    qsi(3, &tod, sizeof tod, NULL); s->query = minutes(tod.bias);
    DWORD id = GetTimeZoneInformation(&tz); s->rules = tz.Bias + (id == 2 ? tz.DaylightBias : id == 1 ? tz.StandardBias : 0);
    id = GetDynamicTimeZoneInformation(&dtz); s->dynamic = dtz.Bias + (id == 2 ? dtz.DaylightBias : id == 1 ? dtz.StandardBias : 0);
    for (int i = 0; i < 2; i++) {
        __int64 t = (__int64)(v64(now) / 10000000 - 11644473600ull); struct ms_tm *m = crts[i].lt(&t);
        SYSTEMTIME c = { (WORD)(m->year + 1900), (WORD)(m->mon + 1), 0, (WORD)m->mday, (WORD)m->hour, (WORD)m->min, (WORD)m->sec, 0 };
        s->crt[i] = minutes((LONGLONG)(v64(now) - st64(&c)));
    }
}
static BOOL all(const struct seen *s, LONG want) { for (size_t i = 0; i < sizeof *s / sizeof(LONG); i++) if (((const LONG *)s)[i] != want) return FALSE; return TRUE; }
#define CHECK_SEEN(s, want, who) CHECK(all(s, want), "%s: expected %ld: GetLocalTime %ld, FileTimeToLocalFileTime %ld, LocalFileTimeToFileTime %ld, " \
    "SystemTimeToTzSpecificLocalTime %ld, the page %ld, NtQuerySystemInformation %ld, GetTimeZoneInformation %ld, GetDynamicTimeZoneInformation %ld, ucrtbase %ld, msvcrt %ld", \
    who, (LONG)(want), (s)->local, (s)->filetime, (s)->back, (s)->specific, (s)->page, (s)->query, (s)->rules, (s)->dynamic, (s)->crt[0], (s)->crt[1])

/* ---- rules */
static void rules(__int64 winter)
{
    static const __int64 summer = 1784116800;   /* 15 July 2026, 12:00 UTC */
    BOOL uk = winter == 1797336000;             /* 15 December 2026: London and Dublin, whose names the CRT knows */
    for (int i = 0; i < 2; i++) for (int s = 0; s < 2; s++) {
        __int64 t = s ? summer : winter; char z[64] = "", n[64] = "";
        struct ms_tm m = *crts[i].lt(&t);
        CHECK(m.hour == 12 + s && m.isdst == s, "%s, %s: %d h, tm_isdst %d", crts[i].dll, s ? "summer" : "winter", m.hour, m.isdst);
        crts[i].fmt(z, sizeof z, "%z", &m); crts[i].fmt(n, sizeof n, "%Z", &m);
        if (uk && !i) CHECK(!strcmp(z, s ? "+0100" : "+0000"), "%s, %s: %%z is %s", crts[i].dll, s ? "summer" : "winter", z);
        if (uk) CHECK(!strcmp(n, s ? "GMT Daylight Time" : "GMT Standard Time"), "%s, %s: %%Z is %s", crts[i].dll, s ? "summer" : "winter", n);
        for (int flag = -1; flag <= 1; flag++) if (flag < 0 || flag == s) {
            struct ms_tm b = m; b.isdst = flag; __int64 r = crts[i].mk(&b);
            CHECK(r == t && b.isdst == s && b.hour == m.hour, "%s, %s, tm_isdst %d: _mktime64 is %lld s off, tm_isdst %d", crts[i].dll, s ? "summer" : "winter", flag, (long long)(r - t), b.isdst);
        }
    }
    TIME_ZONE_INFORMATION tz; DWORD id = GetTimeZoneInformation(&tz);
    LONG bias = tz.Bias + (id == 2 ? tz.DaylightBias : id == 1 ? tz.StandardBias : 0), active = -1; DWORD n = sizeof active;
    LSTATUS e = RegGetValueW(HKEY_LOCAL_MACHINE, L"System\\CurrentControlSet\\Control\\TimeZoneInformation", L"ActiveTimeBias", RRF_RT_REG_DWORD, NULL, &active, &n);
    CHECK(!e && active == bias, "ActiveTimeBias %ld (error %ld), the bias now is %ld", active, e, bias);
    struct seen s; look(&s); CHECK_SEEN(&s, bias, "now");
}
/* ---- years (Vienna) */
static void years(void)
{
    static const WORD ys[] = { 2037, 2038, 2045, 2500, 65535 };
    BOOL (WINAPI *of_year)(USHORT, DYNAMIC_TIME_ZONE_INFORMATION *, TIME_ZONE_INFORMATION *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetTimeZoneInformationForYear");
    TIME_ZONE_INFORMATION old = { 0 };
    CHECK(of_year(1601, NULL, &old) && old.Bias == -60, "1601: bias %ld", old.Bias);
    for (int i = 0; i < 5; i++) {
        SYSTEMTIME u = { ys[i], 7, 0, 1, 12, 0, 0, 0 }, l = { 0 }; TIME_ZONE_INFORMATION tz = { 0 };
        if (ys[i] <= 30827) CHECK(to_tz_ex(NULL, &u, &l) && l.wHour == 14, "1 July %d, 12:00 UTC is %d h in Vienna", ys[i], l.wHour);
        u.wMonth = 1;
        if (ys[i] <= 30827) CHECK(to_tz_ex(NULL, &u, &l) && l.wHour == 13, "1 January %d, 12:00 UTC is %d h in Vienna", ys[i], l.wHour);
        CHECK(of_year(ys[i], NULL, &tz) && tz.Bias == -60 && tz.DaylightBias == -60 && tz.DaylightDate.wMonth == 3 && tz.DaylightDate.wDay == 5 && tz.DaylightDate.wHour == 2 &&
              tz.StandardDate.wMonth == 10 && tz.StandardDate.wDay == 5 && tz.StandardDate.wHour == 3,
              "%d: bias %ld, daylight %ld from month %d, week %d to month %d, week %d", ys[i], tz.Bias, tz.DaylightBias, tz.DaylightDate.wMonth, tz.DaylightDate.wDay, tz.StandardDate.wMonth, tz.StandardDate.wDay);
    }
}
/* ---- set */
static struct seen *shared;   /* what the process that already runs sees */
static void watch(void)
{
    HANDLE parent = OpenProcess(SYNCHRONIZE, FALSE, (DWORD)atoi(getenv("ZONES_PARENT")));
    while (WaitForSingleObject(parent, 2) == WAIT_TIMEOUT) { struct seen s; look(&s); for (size_t i = 0; i < sizeof s / sizeof(LONG); i++) InterlockedExchange((LONG *)shared + i, ((LONG *)&s)[i]); }
}
static HANDLE start(const char *what)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 32]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    GetModuleFileNameA(NULL, exe, MAX_PATH); snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, what);
    CHECK(CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "error %lu", GetLastError());
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
static BOOL reaches(LONG want) { for (DWORD t = GetTickCount(); GetTickCount() - t < 20000; Sleep(1)) if (all(shared, want)) return TRUE; return FALSE; }
/* the zone was just set: this process, the one that runs, a new one */
static void check_set(const char *who, LONG want)
{
    struct seen s; look(&s); CHECK_SEEN(&s, want, who);
    CHECK(reaches(want), "%s", who); s = *shared; CHECK_SEEN(&s, want, "the process that already runs");
    HANDLE p = start("once"); DWORD code = 0;
    WaitForSingleObject(p, 20000); GetExitCodeProcess(p, &code); CloseHandle(p);
    CHECK((LONG)code - 10000 == want, "%s: a new process has %ld, expected %ld", who, (LONG)code - 10000, want);
}
static void set(void)
{
    BOOL (WINAPI *set_dyn)(const DYNAMIC_TIME_ZONE_INFORMATION *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetDynamicTimeZoneInformation");
    DYNAMIC_TIME_ZONE_INFORMATION odyn, dyn = { 0 }; TIME_ZONE_INFORMATION orig, tz = { 0 }; struct seen s; char pid[16];
    GetTimeZoneInformation(&orig); GetDynamicTimeZoneInformation(&odyn);
    look(&s); const LONG host = s.local; CHECK_SEEN(&s, host, "before");
    snprintf(pid, sizeof pid, "%lu", GetCurrentProcessId()); SetEnvironmentVariableA("ZONES_PARENT", pid);
    HANDLE child = start("watch");
    CHECK(reaches(host), "the second process does not start");
    /* the recorded zones */
    tz.Bias = 330; wcscpy(tz.StandardName, L"Zones A"); wcscpy(tz.DaylightName, L"Zones A");
    CHECK(SetTimeZoneInformation(&tz), "error %lu", GetLastError()); check_set("SetTimeZoneInformation(330)", 330);
    dyn.Bias = -210; wcscpy(dyn.StandardName, L"Zones B"); wcscpy(dyn.TimeZoneKeyName, L"Zones B"); dyn.DynamicDaylightTimeDisabled = TRUE;
    CHECK(set_dyn(&dyn), "error %lu", GetLastError()); check_set("SetDynamicTimeZoneInformation(-210)", -210);
    /* without a key name: the rules of a year are those of the zone that was set, too (bug: the PC's) */
    TIME_ZONE_INFORMATION y = { 0 }; dyn.TimeZoneKeyName[0] = 0;
    CHECK(set_dyn(&dyn), "error %lu", GetLastError());
    CHECK(GetTimeZoneInformationForYear(2026, NULL, &y) && y.Bias == -210 && !wcscmp(y.StandardName, L"Zones B"), "bias %ld, %ls", y.Bias, y.StandardName);
    /* daylight saving time by the zone's own rule: one of the two halves of the year has it, whatever the PC's zone does now */
    for (int south = 0; south < 2; south++) {
        SYSTEMTIME u, l, spring = { 0, 3, 0, 1, 2, 0, 0, 0 }, autumn = { 0, 9, 0, 1, 2, 0, 0, 0 };
        tz.Bias = 300; tz.DaylightBias = -60; tz.DaylightDate = south ? autumn : spring; tz.StandardDate = south ? spring : autumn;
        CHECK(SetTimeZoneInformation(&tz), "error %lu", GetLastError());
        GetSystemTime(&u); SystemTimeToTzSpecificLocalTime(&tz, &u, &l); LONG want = minutes((LONGLONG)(st64(&u) - st64(&l)));
        BOOL dst = (u.wMonth > 3 && u.wMonth < 9) != south;
        if (u.wMonth != 3 && u.wMonth != 9) CHECK(want == (dst ? 240 : 300), "%ld in month %d", want, u.wMonth);
        look(&s); CHECK_SEEN(&s, want, south ? "southern rule" : "northern rule");
        CHECK(GetTimeZoneInformation(&tz) == (want == 240 ? 2u : 1u) && *(const volatile DWORD *)(PAGE + 0x240) == (want == 240 ? 2u : 1u), "bias %ld, the page's id %lu", want, *(const volatile DWORD *)(PAGE + 0x240));
        CHECK(reaches(want), "%ld", want);
    }
    /* back to the PC's zone */
    CHECK(set_dyn(&odyn), "error %lu", GetLastError()); check_set("the PC's zone (dynamic)", host);
    tz.Bias = -765; memset(&tz.DaylightDate, 0, sizeof tz.DaylightDate); tz.StandardDate = tz.DaylightDate;
    CHECK(SetTimeZoneInformation(&tz), "error %lu", GetLastError()); check_set("SetTimeZoneInformation(-765)", -765);
    CHECK(SetTimeZoneInformation(&orig), "error %lu", GetLastError()); check_set("the PC's zone", host);
    GetDynamicTimeZoneInformation(&dyn);
    CHECK(!wcscmp(dyn.TimeZoneKeyName, odyn.TimeZoneKeyName) && !wcscmp(dyn.StandardName, odyn.StandardName), "%ls, before %ls", dyn.TimeZoneKeyName, odyn.TimeZoneKeyName);
    TerminateProcess(child, 0); CloseHandle(child);
}
/* ---- follow */
static void follow(const char *file, BOOL none)
{
    struct seen s; DYNAMIC_TIME_ZONE_INFORMATION d; char z[64] = ""; __int64 t = 1784116800;
    look(&s); CHECK_SEEN(&s, s.local, "before"); CHECK(none ? s.local == 0 : s.local == -60 || s.local == -120, "%ld: not %s", s.local, none ? "UTC" : "Vienna");
    GetDynamicTimeZoneInformation(&d); if (!none) CHECK(!wcscmp(d.TimeZoneKeyName, L"W. Europe Standard Time"), "%ls", d.TimeZoneKeyName);
    CloseHandle(CreateFileA(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    DWORD t0 = GetTickCount();
    while (page_bias() == s.page * 600000000ll && GetTickCount() - t0 < 20000) Sleep(1);
    look(&s); CHECK_SEEN(&s, -540, "after");
    GetDynamicTimeZoneInformation(&d); CHECK(!wcscmp(d.TimeZoneKeyName, L"Tokyo Standard Time") && !wcscmp(d.StandardName, L"Tokyo Standard Time"), "%ls, %ls", d.TimeZoneKeyName, d.StandardName);
    crts[0].fmt(z, sizeof z, "%z %Z", crts[0].lt(&t)); CHECK(!strcmp(z, "+0900 Tokyo Standard Time"), "strftime: %s", z);
}
int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    qsi = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    to_tz_ex = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SystemTimeToTzSpecificLocalTimeEx");
    for (int i = 0; i < 2; i++) {
        HMODULE m = LoadLibraryA(crts[i].dll);
        crts[i].lt = (void *)GetProcAddress(m, "_localtime64"); crts[i].mk = (void *)GetProcAddress(m, "_mktime64"); crts[i].fmt = (void *)GetProcAddress(m, "strftime");
    }
    if (!strcmp(what, "once")) { struct seen s; look(&s); return all(&s, s.local) ? 10000 + s.local : 1; }
    if (!strcmp(what, "set") || !strcmp(what, "watch")) {
        shared = MapViewOfFile(CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof *shared, "zones-1440"), FILE_MAP_ALL_ACCESS, 0, 0, 0);
        if (*what == 'w') { watch(); return 0; }
        memset(shared, 0x7f, sizeof *shared); set();
    } else if (!strcmp(what, "rules") && argc > 2) rules(_atoi64(argv[2]));
    else if (!strcmp(what, "years")) years();
    else if (!strcmp(what, "follow") && argc > 2) follow(argv[2], argc > 3);
    else CHECK(0, "usage: rules WINTER | years | set | follow FILE [none]");
    if (!fails) printf("TEST_ZONES_1440 OK\n");
    return fails != 0;
}
