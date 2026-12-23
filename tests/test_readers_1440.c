/*
 * What only reads shared data writes nothing that other threads read, and does not get slower with what is loaded.
 * tests/step_count.py runs the program and counts the instructions of a call and the locked ones, so no result depends on
 * the load of the PC.
 *   lazydir  VirtualQuery and VirtualProtect cost the same with 40 more DLLs loaded (VM-LAZYDIR-1)
 *   monitor  GetSystemMetrics and GetMonitorInfo take no lock (SCALE-9)
 *   change   monitors that come, change and go: every answer is the old list or the new one (user32!TitaniaWlTestHotplug)
 *   locale   GetLocaleInfo takes no lock before SetLocaleInfo was used, and sees what it set (SCALE-8)
 *   cng      BCryptOpenAlgorithmProvider on two processors: no lock that both take (SCALE-12)
 *   speed N  not a check: calls per second of the readers with 1 and N threads
 */
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG fails;
#define CHECK(c, ...) do { if (!(c)) { InterlockedIncrement(&fails); printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* the instructions of fn(), counted by tests/step_count.py; the first call is not counted (it may build tables) */
static int g_locked;
static int steps(void (*fn)(void))
{
    int n = 0, locked = 0;
    fn();
    __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory");
    fn();
    __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n), "=d"(locked) :: "memory");
    g_locked = locked;
    return n;
}

/* ------------------------------------------------------------------ lazydir */

static BYTE *page;
static void do_query(void) { MEMORY_BASIC_INFORMATION mbi; CHECK(VirtualQuery(page, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_COMMIT, "gle %lu", GetLastError()); }
static void do_protect(void) { DWORD old; CHECK(VirtualProtect(page, 4096, PAGE_READWRITE, &old) && old == PAGE_READWRITE, "gle %lu", GetLastError()); }

static void test_lazydir(void)
{
    static const char *const more[] = {
        "ws2_32", "winmm", "ole32", "oleaut32", "shell32", "shlwapi", "comctl32", "comdlg32", "version", "setupapi", "crypt32", "bcrypt", "ncrypt",
        "wininet", "winhttp", "urlmon", "iphlpapi", "dnsapi", "psapi", "dbghelp", "dinput8", "dsound", "xinput1_4", "avrt", "propsys", "uxtheme",
        "dwmapi", "imm32", "msimg32", "winspool.drv", "userenv", "wtsapi32", "netapi32", "secur32", "hid", "cfgmgr32", "powrprof", "wintrust",
        "mpr", "opengl32", };
    int loaded = 0;
    for (int i = 0; i < 6; i++) LoadLibraryA(more[i]);
    /* memory of the program between two of Titania's DLLs, as a 32-bit program's is */
    BYTE *lo = (BYTE *)GetModuleHandleA("ntdll"), *hi = lo;
    for (int i = 0; i < 6; i++) {
        BYTE *b = (BYTE *)GetModuleHandleA(more[i]);
        if (b && b < lo) lo = b;
        if (b > hi) hi = b;
    }
    for (BYTE *at = hi - 0x10000; at > lo && !page; at -= 0x10000) page = VirtualAlloc(at, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page, "no room between %p and %p", lo, hi);
    if (!page) return;
    int q = steps(do_query), p = steps(do_protect);
    for (int i = 6; i < ARRAYSIZE(more); i++) loaded += !GetModuleHandleA(more[i]) && LoadLibraryA(more[i]);
    int q2 = steps(do_query), p2 = steps(do_protect);
    printf("lazydir: %d more DLLs: VirtualQuery %d -> %d instructions, VirtualProtect %d -> %d\n", loaded, q, q2, p, p2);
    CHECK(loaded >= 20, "%d DLLs", loaded);
    CHECK(q > 50 && p > 50, "nothing was stepped");
    /* (a few more levels of a search tree are no fault; looking at every DLL took 45 each) */
    CHECK(q2 - q < 4 * loaded, "%d instructions for each DLL", (q2 - q) / loaded);
    CHECK(p2 - p < 4 * loaded, "%d instructions for each DLL", (p2 - p) / loaded);
    /* the export directories nobody has read yet are built by the reading all the same: by a query first, and by a plain read */
    for (int i = 0; i < ARRAYSIZE(more); i++) {
        BYTE *b = (BYTE *)GetModuleHandleA(more[i]);
        if (!b) continue;
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
        IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (!dd->VirtualAddress) continue;
        IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + dd->VirtualAddress);
        MEMORY_BASIC_INFORMATION mbi;
        if (i & 1) CHECK(VirtualQuery(ed, &mbi, sizeof mbi) && mbi.Protect == PAGE_READONLY, "%s: protection %#lx", more[i], mbi.Protect);
        CHECK(ed->NumberOfNames && ed->NumberOfFunctions, "%s: %lu names", more[i], ed->NumberOfNames);
        const char *name = (const char *)b + ((DWORD *)(b + ed->AddressOfNames))[0];
        WORD o = ((WORD *)(b + ed->AddressOfNameOrdinals))[0];
        void *fn = b + ((DWORD *)(b + ed->AddressOfFunctions))[o];
        if ((BYTE *)fn >= (BYTE *)ed && (BYTE *)fn < (BYTE *)ed + dd->Size) continue;   /* (a forwarder) */
        CHECK(fn == (void *)GetProcAddress((HMODULE)b, name), "%s!%s: %p, GetProcAddress %p", more[i], name, fn, (void *)GetProcAddress((HMODULE)b, name));
    }
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ monitor */

static HMONITOR mon0;
static void do_metrics(void) { CHECK(GetSystemMetrics(SM_CXSCREEN) > 0 && GetSystemMetrics(SM_CMONITORS) > 0, "metrics"); }
static void do_info(void) { MONITORINFO mi = { sizeof mi }; CHECK(GetMonitorInfoW(mon0, &mi) && mi.rcMonitor.right > 0, "gle %lu", GetLastError()); }
static void do_from(void) { CHECK(MonitorFromPoint((POINT){ 0, 0 }, MONITOR_DEFAULTTOPRIMARY) == mon0, "another monitor"); }

static void test_monitor(void)
{
    static const struct { const char *name; void (*fn)(void); } f[] = { { "GetSystemMetrics", do_metrics }, { "GetMonitorInfo", do_info }, { "MonitorFromPoint", do_from } };
    mon0 = MonitorFromPoint((POINT){ 0, 0 }, MONITOR_DEFAULTTOPRIMARY);
    for (int i = 0; i < ARRAYSIZE(f); i++) {
        int n = steps(f[i].fn);
        printf("monitor: %s: %d instructions, %d locked\n", f[i].name, n, g_locked);
        CHECK(n > 20, "nothing was stepped");
        /* GetMonitorInfo: the one is "add 0" to the caller's own MONITORINFO, which asks whether it can be written */
        CHECK(g_locked <= (f[i].fn == do_info), "%s: %d writes to what other threads read", f[i].name, g_locked);
    }
}

/* the window station decides which monitors a program sees; asked with every question about them */
static void test_winsta(void)
{
    HWINSTA old = GetProcessWindowStation(), own = CreateWindowStationW(NULL, 0, MAXIMUM_ALLOWED, NULL);
    int w = GetSystemMetrics(SM_CXSCREEN);
    CHECK(own && SetProcessWindowStation(own), "gle %lu", GetLastError());
    CHECK(GetSystemMetrics(SM_CXSCREEN) == 1024 && GetSystemMetrics(SM_CYSCREEN) == 768, "%dx%d", GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
    CHECK(!CloseWindowStation(own), "closed the station of the process");
    CHECK(GetSystemMetrics(SM_CXSCREEN) == 1024, "%d", GetSystemMetrics(SM_CXSCREEN));
    CHECK(SetProcessWindowStation(old) && CloseWindowStation(own), "gle %lu", GetLastError());
    CHECK(GetSystemMetrics(SM_CXSCREEN) == w, "%d, was %d", GetSystemMetrics(SM_CXSCREEN), w);
}

/* ------------------------------------------------------------------ change */

enum { REMOVE_ALL, ADD, MODE, DONE, XDG_DONE };
static DWORD (WINAPI *hotplug)(int op, int x, int y);
static void screen_is(int w, int h, int line)
{
    MONITORINFO mi = { sizeof mi };
    CHECK(GetSystemMetrics(SM_CXSCREEN) == w && GetSystemMetrics(SM_CYSCREEN) == h && GetSystemMetrics(SM_CMONITORS) == 1, "(called at %d) %dx%d on %d, want %dx%d",
          line, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), GetSystemMetrics(SM_CMONITORS), w, h);
    CHECK(GetMonitorInfoW(MonitorFromPoint((POINT){ 0, 0 }, MONITOR_DEFAULTTOPRIMARY), &mi) && mi.rcMonitor.right == w && mi.rcMonitor.bottom == h &&
          (mi.dwFlags & MONITORINFOF_PRIMARY), "(called at %d) %ldx%ld, want %dx%d", line, mi.rcMonitor.right, mi.rcMonitor.bottom, w, h);
}
#define SCREEN(w, h) screen_is(w, h, __LINE__)
static volatile LONG changing;
static DWORD WINAPI watcher(void *arg)
{
    LONG looks = 0;
    (void)arg;
    while (changing || !looks) {
        MONITORINFOEXW mi = { { sizeof mi } };
        DEVMODEW dm = { .dmSize = sizeof dm };
        looks++;
        if (GetMonitorInfoW(MonitorFromPoint((POINT){ 0, 0 }, MONITOR_DEFAULTTOPRIMARY), (MONITORINFO *)&mi)) {   /* (or it was unplugged) */
            LONG w = mi.rcMonitor.right, h = mi.rcMonitor.bottom;
            CHECK((w == 1280 && h == 1024) || (w == 2560 && h == 1440) || (w == 1920 && h == 1080), "%ldx%ld is no monitor there ever was", w, h);
        }
        CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm), "gle %lu", GetLastError());
        CHECK((dm.dmPelsWidth == 1280 && dm.dmPelsHeight == 1024 && dm.dmDisplayFrequency == 144) || (dm.dmPelsWidth == 2560 && dm.dmPelsHeight == 1440 && dm.dmDisplayFrequency == 144) ||
              (dm.dmPelsWidth == 1920 && dm.dmPelsHeight == 1080 && dm.dmDisplayFrequency == 60), "%lux%lu@%lu is no mode there ever was", dm.dmPelsWidth, dm.dmPelsHeight, dm.dmDisplayFrequency);
    }
    return 0;
}
static void test_change(void)
{
    DEVMODEW dm = { .dmSize = sizeof dm, .dmFields = DM_PELSWIDTH | DM_PELSHEIGHT, .dmPelsWidth = 800, .dmPelsHeight = 600 };
    hotplug = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaWlTestHotplug");
    if (!hotplug || !hotplug(REMOVE_ALL, 0, 0)) { CHECK(0, "no hotplug hook (TITANIA_TEST_HOOKS=1, no compositor)"); return; }
    SCREEN(1920, 1080);
    CHECK(hotplug(ADD, 0, 0) && hotplug(MODE, 1280, 1024), "add");
    SCREEN(1920, 1080);   /* the compositor is not done telling: still the old list */
    CHECK(hotplug(DONE, 0, 0), "done");
    SCREEN(1280, 1024);
    CHECK(hotplug(MODE, 2560, 1440), "mode");
    SCREEN(1280, 1024);
    CHECK(hotplug(ADD, 0, 0) && hotplug(DONE, 0, 0), "a second one that has told nothing yet, while the first is done");
    SCREEN(2560, 1440);
    /* the mode the program asked for stays while the monitor changes, and goes with it */
    CHECK(ChangeDisplaySettingsW(&dm, CDS_FULLSCREEN) == DISP_CHANGE_SUCCESSFUL, "800x600");
    SCREEN(800, 600);
    CHECK(hotplug(DONE, 0, 0), "done");
    SCREEN(800, 600);
    CHECK(ChangeDisplaySettingsW(NULL, 0) == DISP_CHANGE_SUCCESSFUL, "back");
    SCREEN(2560, 1440);
    HANDLE t[2];
    changing = 1;
    for (int i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, watcher, NULL, 0, NULL);
    for (int i = 0; i < 300; i++) {
        BOOL big = i & 1;
        CHECK(hotplug(MODE, big ? 2560 : 1280, big ? 1440 : 1024) && hotplug(DONE, 0, 0), "round %d", i);
        if (i % 10 == 9) CHECK(hotplug(REMOVE_ALL, 0, 0) && hotplug(ADD, 0, 0), "round %d", i);
        SwitchToThread();
    }
    changing = 0;
    CHECK(WaitForMultipleObjects(2, t, TRUE, 10000) == WAIT_OBJECT_0, "gle %lu", GetLastError());
}

/* ------------------------------------------------------------------ locale */

static void do_locale(void) { WCHAR b[32]; CHECK(GetLocaleInfoW(0x0409, LOCALE_SDECIMAL, b, 32) == 2 && b[0] == '.', "gle %lu", GetLastError()); }
static void do_date(void)
{
    static const SYSTEMTIME st = { 2026, 12, 3, 23, 1, 2, 3, 4 };
    WCHAR b[64];
    CHECK(GetDateFormatW(0x0409, 0, &st, L"yyyy-MM-dd", b, 64) == 11 && !lstrcmpW(b, L"2026-12-23"), "%ls", b);
}
static DWORD WINAPI other_locale(void *arg)
{
    WCHAR b[32] = {};
    (void)arg;
    CHECK(GetLocaleInfoW(0x0409, LOCALE_SDECIMAL, b, 32) == 3 && !lstrcmpW(b, L"##"), "%ls", b);
    return 0;
}
static void test_locale(void)
{
    int n = steps(do_locale);
    printf("locale: GetLocaleInfo: %d instructions, %d locked\n", n, g_locked);
    CHECK(n > 20, "nothing was stepped");
    CHECK(!g_locked, "GetLocaleInfo: %d writes to what other threads read", g_locked);
    n = steps(do_date);
    printf("locale: GetDateFormat: %d instructions, %d locked\n", n, g_locked);
    CHECK(!g_locked, "GetDateFormat: %d writes to what other threads read", g_locked);
    CHECK(SetLocaleInfoW(0x0409, LOCALE_SDECIMAL, L"##"), "gle %lu", GetLastError());
    other_locale(NULL);
    HANDLE t = CreateThread(NULL, 0, other_locale, NULL, 0, NULL);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "gle %lu", GetLastError());
    CloseHandle(t);
    CHECK(SetLocaleInfoW(0x0409, LOCALE_SDECIMAL, L"."), "gle %lu", GetLastError());
    do_locale();
}

/* ------------------------------------------------------------------ cng */

static void do_open(void)
{
    BCRYPT_ALG_HANDLE a = NULL;
    CHECK(!BCryptOpenAlgorithmProvider(&a, BCRYPT_SHA256_ALGORITHM, NULL, 0) && a && !BCryptCloseAlgorithmProvider(a, 0), "%p", a);
}
static HANDLE counted, leave;
static DWORD WINAPI open_thread(void *arg)
{
    BCRYPT_ALG_HANDLE held;
    CHECK(SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)arg), "gle %lu", GetLastError());
    for (int i = 0; i < 4; i++) {   /* another object each time: the places its handle leads to are not what is meant */
        int n = steps(do_open);
        CHECK(n > 20, "nothing was stepped");
        CHECK(!BCryptOpenAlgorithmProvider(&held, BCRYPT_SHA256_ALGORITHM, NULL, 0), "held");
    }
    SetEvent(counted);
    WaitForSingleObject(leave, 20000);   /* (the other thread gets another stack: a lock is also the probe of the handle's variable) */
    return 0;
}
static void test_cng(void)
{
    DWORD_PTR mine = 0, all = 0, one, two;
    GetProcessAffinityMask(GetCurrentProcess(), &mine, &all);
    one = mine & -mine; two = (mine ^ one) & -(mine ^ one);
    CHECK(two, "one processor only: nothing to compare");
    HANDLE t[2];
    counted = CreateEventW(NULL, FALSE, FALSE, NULL);
    leave = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 2; i++) {
        t[i] = CreateThread(NULL, 0, open_thread, (void *)(i ? two : one), 0, NULL);
        CHECK(WaitForSingleObject(counted, 20000) == WAIT_OBJECT_0, "gle %lu", GetLastError());
    }
    SetEvent(leave);
    CHECK(WaitForMultipleObjects(2, t, TRUE, 20000) == WAIT_OBJECT_0, "gle %lu", GetLastError());
    int same = -1;
    __asm__ volatile("int3; jmp 1f; .ascii \"SAME\"; 1:" : "=a"(same) : "c"(8) : "memory");
    printf("cng: every BCryptOpenAlgorithmProvider and Close writes to %d places with a lock\n", same);
    CHECK(same == 0, "%d", same);
}

/* ------------------------------------------------------------------ speed */

static volatile LONG go;
static void (*speed_fn)(void);
static DWORD WINAPI speed_thread(void *arg)
{
    LONGLONG n = 0;
    while (!go) YieldProcessor();
    while (go == 1) { for (int i = 0; i < 64; i++) speed_fn(); n += 64; }
    *(LONGLONG *)arg = n;
    return 0;
}
static void test_speed(int threads)
{
    static const struct { const char *name; void (*fn)(void); } f[] = {
        { "GetSystemMetrics", do_metrics }, { "GetMonitorInfo", do_info }, { "GetLocaleInfo", do_locale }, { "GetDateFormat", do_date },
        { "BCryptOpen + Close", do_open }, };
    mon0 = MonitorFromPoint((POINT){ 0, 0 }, MONITOR_DEFAULTTOPRIMARY);
    for (int i = 0; i < ARRAYSIZE(f); i++) {
        double r[2];
        f[i].fn();
        for (int k = 0; k < 2; k++) {
            HANDLE t[16];
            LONGLONG n[16] = {}, sum = 0;
            int c = k ? threads : 1;
            speed_fn = f[i].fn;
            go = 0;
            for (int j = 0; j < c; j++) t[j] = CreateThread(NULL, 0, speed_thread, &n[j], 0, NULL);
            go = 1;
            Sleep(60);
            go = 2;
            WaitForMultipleObjects(c, t, TRUE, INFINITE);
            for (int j = 0; j < c; j++) { sum += n[j]; CloseHandle(t[j]); }
            r[k] = (double)sum / 60000.0;
        }
        printf("speed: %-18s 1 thread %8.2f million/s, %d threads %8.2f (x%.2f)\n", f[i].name, r[0], threads, r[1], r[1] / r[0]);
    }
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!strcmp(part, "speed")) { test_speed(argc > 2 ? atoi(argv[2]) : 8); return 0; }
    if (!*part || !strcmp(part, "monitor")) { test_monitor(); test_winsta(); }
    if (!*part || !strcmp(part, "change")) test_change();
    if (!*part || !strcmp(part, "locale")) test_locale();
    if (!*part || !strcmp(part, "cng")) test_cng();
    if (!*part || !strcmp(part, "lazydir")) test_lazydir();
    if (fails) { printf("%ld failures\n", fails); return 1; }
    printf("TEST_READERS_1440 OK\n");
    return 0;
}
