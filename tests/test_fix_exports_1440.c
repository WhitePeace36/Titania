/* Exports as Windows 11 10.0.26100 has them (WW7B and KEXP rows). Bugs: about 2400 names and ordinals of 60 DLLs were functions
 * of their own where Windows forwards them (advapi32's Perf functions, setupapi's CM_ functions, secur32, msvcrt40, ICU ...) or
 * had another spelling of the target; combase's ordinals 110 to 112 did nothing; dcomp had no compositor clock; the kernel's
 * files said they were DLLs; NtQueryInformationThread(ThreadHideFromDebugger) checked its arguments in another order. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { if (!(cond)) { fprintf(stderr, "FAIL %d: " fmt "\n", __LINE__, ##__VA_ARGS__); g_fail++; } } while (0)

static const struct { BYTE arch; const char *dll, *name; WORD ord; const char *fwd; } rows[] = {
#define R(arch, dll, name, ord, fwd) { arch, dll, name, ord, fwd },
#include "eat_forwarders_26100.inc"
};
#define ARCH (sizeof(void *) == 8 ? 1 : 2)

/* the export directory's forwarder string of a name or ordinal, NULL: none */
static const char *dir_forwarder(HMODULE m, const char *name, WORD ord)
{
    const BYTE *b = (const BYTE *)m;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + ((const IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_DATA_DIRECTORY d = nt->OptionalHeader.DataDirectory[0];
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(b + d.VirtualAddress);
    const DWORD *names = (const DWORD *)(b + ed->AddressOfNames);
    DWORD lo = 0, hi = ed->NumberOfNames, i = ord - ed->Base;
    if (name) {
        i = ~0u;
        while (lo < hi) {
            DWORD mid = (lo + hi) / 2;
            int c = strcmp(name, (const char *)b + names[mid]);
            if (!c) { i = ((const WORD *)(b + ed->AddressOfNameOrdinals))[mid]; break; }
            if (c < 0) hi = mid; else lo = mid + 1;
        }
    }
    if (i >= ed->NumberOfFunctions) return NULL;
    DWORD r = ((const DWORD *)(b + ed->AddressOfFunctions))[i];
    return r >= d.VirtualAddress && r < d.VirtualAddress + d.Size ? (const char *)b + r : NULL;
}

/* every recorded forwarder: the same text in the directory, and GetProcAddress gives the target DLL's function */
static void test_forwarders(void)
{
    int n = 0;
    const char *last = "";
    HMODULE m = NULL;
    for (size_t i = 0; i < sizeof rows / sizeof *rows; i++) {
        if (!(rows[i].arch & ARCH)) continue;
        const char *want = rows[i].fwd, *dot = strrchr(want, '.');
        char lib[80], id[16];
        if (strcmp(last, rows[i].dll)) CHECK((m = LoadLibraryA(last = rows[i].dll)), "%s does not load", last);
        if (!m) continue;
        n++;
        snprintf(id, sizeof id, "#%u", rows[i].ord);
        const char *f = dir_forwarder(m, rows[i].name, rows[i].ord), *who = rows[i].name ? rows[i].name : id;
        CHECK(f && !strcmp(f, want), "%s!%s forwards to %s, Windows: %s", last, who, f ? f : "-", want);
        snprintf(lib, sizeof lib, "%.*s.dll", (int)(dot - want), want);
        FARPROC p = GetProcAddress(m, rows[i].name ? rows[i].name : (const char *)(ULONG_PTR)rows[i].ord);
        FARPROC t = GetProcAddress(LoadLibraryA(lib), dot[1] == '#' ? (const char *)(ULONG_PTR)strtoul(dot + 2, NULL, 10) : dot + 1);
        CHECK(p && p == t, "%s!%s is %p, %s is %p", last, who, (void *)p, want, (void *)t);
    }
    printf("%d forwarders\n", n);
    CHECK(n > (ARCH == 1 ? 2800 : 3800), "%d forwarders", n);
}

static int g_refs;
static HRESULT WINAPI disp_qi(void *me, REFGUID id, void **out) { (void)me; (void)id; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI disp_add(void *me) { (void)me; return ++g_refs; }
static ULONG WINAPI disp_release(void *me) { (void)me; return --g_refs; }
/* what ole32 forwards to combase's ordinals 110 to 112 */
static void test_combase(void)
{
    HMODULE cb = LoadLibraryA("combase.dll"), ole = LoadLibraryA("ole32.dll");
    HRESULT (WINAPI *init)(void *, DWORD) = (void *)GetProcAddress(ole, "CoInitializeEx"), (WINAPI *reg)(REFGUID, void *) = (void *)GetProcAddress(cb, (LPCSTR)112);
    void (WINAPI *setd)(void *) = (void *)GetProcAddress(cb, (LPCSTR)110), (WINAPI *pump)(void) = (void *)GetProcAddress(cb, (LPCSTR)111);
    void *vt[] = { (void *)disp_qi, (void *)disp_add, (void *)disp_release, (void *)disp_release }, *disp = vt;
    GUID id = { 0x12345678, 1, 2, { 3 } };
    CHECK(init(NULL, 2 /* COINIT_APARTMENTTHREADED */) >= 0, "CoInitializeEx");
    setd(&disp);
    CHECK(g_refs == 1, "combase #110 took %d references", g_refs);
    setd(NULL);
    CHECK(g_refs == 0, "combase #110 left %d references", g_refs);
    pump();
    CHECK(reg(&id, NULL) == (HRESULT)((HRESULT (WINAPI *)(REFGUID, void *))(void *)GetProcAddress(ole, "CoRegisterChannelHook"))(&id, NULL), "combase #112");
    CHECK(GetProcAddress(ole, "CoSetMessageDispatcher") == (FARPROC)setd, "CoSetMessageDispatcher");
}

typedef struct { USHORT len, max; WCHAR *s; } USTR;
static void test_apiset(void)
{
    LONG (WINAPI *q)(const USTR *, BOOLEAN *, BOOLEAN *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "ApiSetQueryApiSetPresenceEx");
    WCHAR w[] = L"ext-ms-win-wer-xbox-l1-1-3";
    USTR s = { sizeof w - 2, sizeof w, w };
    BOOLEAN in = 9, here = 9;
    LONG st = q(&s, &in, &here);
    CHECK(!st && in == 1 && here == 0, "%ls: %lx %d %d", w, st, in, here);
}

typedef struct { UINT64 start, target, period; } FSTATS;
typedef struct { LUID display, render; UINT source, target, unique; } TARGET;
typedef struct { UINT presents, refreshes, virt; UINT64 time; } CSTATS;
typedef struct { UINT outstanding; UINT64 present, vblank; CSTATS presented, completed; } TSTATS;
static UINT64 qpc(void) { LARGE_INTEGER l; QueryPerformanceCounter(&l); return l.QuadPart; }

static void test_clock(void)
{
    HMODULE d = LoadLibraryA("dcomp.dll");
    DWORD (WINAPI *wait)(UINT, const HANDLE *, DWORD) = (void *)GetProcAddress(d, "DCompositionWaitForCompositorClock");
    HRESULT (WINAPI *boost)(BOOL) = (void *)GetProcAddress(d, "DCompositionBoostCompositorClock");
    HRESULT (WINAPI *id)(int, UINT64 *) = (void *)GetProcAddress(d, "DCompositionGetFrameId");
    HRESULT (WINAPI *stat)(UINT64, FSTATS *, UINT, TARGET *, UINT *) = (void *)GetProcAddress(d, "DCompositionGetStatistics");
    HRESULT (WINAPI *tstat)(UINT64, const TARGET *, TSTATS *) = (void *)GetProcAddress(d, "DCompositionGetTargetStatistics");
    CHECK(wait && boost && id && stat && tstat, "dcomp's clock %p %p %p %p %p", (void *)wait, (void *)boost, (void *)id, (void *)stat, (void *)tstat);
    if (!wait || !boost || !id || !stat || !tstat) return;
    CHECK(boost(TRUE) == S_OK && boost(FALSE) == S_OK, "DCompositionBoostCompositorClock");

    UINT64 a = 0, b = 0, c = 0, t0 = qpc();
    FSTATS f = { 0 };
    UINT n = 0;
    CHECK(id(0, &a) == S_OK && a && stat(a, &f, 0, NULL, &n) == S_OK, "the current frame %llu", (unsigned long long)a);
    CHECK(f.period >= 5000 && f.period <= 10000000 && f.target == f.start + f.period, "frame of %llu", (unsigned long long)f.period);
    CHECK(f.start <= qpc() && f.start + 2 * f.period + 10000 > t0, "frame started at %llu, now %llu", (unsigned long long)f.start, (unsigned long long)t0);
    CHECK(n >= 1, "%u targets", n);

    /* ten ticks: each returns the count, one period apart, never two at once */
    for (int i = 0; i < 10; i++) CHECK(!wait(0, NULL, INFINITE), "clock tick");
    UINT64 took = qpc() - t0;
    CHECK(took + 10000 >= 9 * f.period, "10 ticks in %llu, period %llu", (unsigned long long)took, (unsigned long long)f.period);
    CHECK(id(0, &b) == S_OK && b >= a + 9, "10 ticks from frame %llu to %llu", (unsigned long long)a, (unsigned long long)b);
    CHECK(id(1, &c) == S_OK && c && c <= b && id(2, &c) == S_OK && c <= b + 1, "confirmed and completed frames");

    /* with handles: a set one gives its index, else the tick gives the count, else the time runs out */
    HANDLE h[33];
    for (int i = 0; i < 33; i++) h[i] = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(wait(2, h, INFINITE) == 2, "tick with two handles");
    SetEvent(h[1]);
    CHECK(wait(2, h, INFINITE) == 1, "the second handle");
    CHECK(wait(0, NULL, INFINITE) == 0 && wait(2, h, 0) == WAIT_TIMEOUT && wait(0, NULL, 0) == WAIT_TIMEOUT, "no time to wait");
    CHECK(wait(33, h, 0) == 0xC000000D, "33 handles");
    CHECK(wait(1, h + 32, 1000) == 1, "tick within a second");
    for (int i = 0; i < 33; i++) CloseHandle(h[i]);
    CHECK(wait(1, h, 1000) == 0xC0000008, "closed handle");

    TARGET t[8] = { { { 0 } } };
    TSTATS s;
    memset(&s, 0xCC, sizeof s);
    n = 0;
    CHECK(id(0, &a) == S_OK && stat(a - 2, &f, 8, t, &n) == S_OK && n >= 1 && (t[0].display.LowPart || t[0].display.HighPart), "targets %u", n);
    CHECK(tstat(a - 2, t, &s) == S_OK && !s.outstanding && s.vblank == f.period && s.present > f.start && s.present <= f.target + 1, "frame shown at %llu, target %llu",
          (unsigned long long)s.present, (unsigned long long)f.target);
    CHECK(s.presented.time == s.present && !memcmp(&s.presented.time, &s.completed.time, 8), "presented");
    t[0].unique++;
    CHECK(tstat(a - 2, t, &s) == E_INVALIDARG, "unknown target");
    CHECK(id(3, &a) == E_INVALIDARG && id(0, NULL) == E_INVALIDARG && stat(b + 1000000, &f, 0, NULL, NULL) == E_INVALIDARG && stat(b, NULL, 0, NULL, NULL) == E_INVALIDARG,
          "bad arguments");
}

/* VS_FIXEDFILEINFO and strings of the kernel's files, as recorded */
static void test_versions(void)
{
    static const struct { const char *file; DWORD type, sub; const char *desc, *internal, *original; } v[] = {
        { "ci.dll", 3, 7, "Code Integrity Module", "ci.dll", "ci.dll.mui" }, { "kd.dll", 3, 10, "Local Kernel Debugger", "kd.dll", "kd.dll" },
        { "hal.dll", 2, 0, 0, 0, 0 }, { "ntoskrnl.exe", 1, 0, 0, 0, 0 },
        { "drivers\\tcpip.sys", 3, 6, "TCP/IP Driver", "tcpip.sys", "tcpip.sys.mui" },
        { "drivers\\ndis.sys", 3, 6, "Network Driver Interface Specification (NDIS)", "NDIS.SYS", "NDIS.SYS.MUI" },
        { "drivers\\clfs.sys", 3, 7, "Common Log File System Driver", "clfs.sys", "Clfs.Sys" },
        { "drivers\\ntfs.sys", 3, 7, "NT File System Driver", "ntfs.sys", "ntfs.sys.mui" },
        { "win32k.sys", 3, 7, "Multi-User Win32 Driver", "win32k.sys", "win32k.sys" },
    };
    HMODULE ver = LoadLibraryA("version.dll");
    DWORD (WINAPI *size)(const char *, DWORD *) = (void *)GetProcAddress(ver, "GetFileVersionInfoSizeA");
    BOOL (WINAPI *get)(const char *, DWORD, DWORD, void *) = (void *)GetProcAddress(ver, "GetFileVersionInfoA"), (WINAPI *val)(void *, const char *, void **, UINT *) = (void *)GetProcAddress(ver, "VerQueryValueA");
    BOOL (WINAPI *redir)(void **) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Wow64DisableWow64FsRedirection");
    void *old;
    if (ARCH == 2) redir(&old);   /* System32, as the 64-bit recording */
    for (size_t i = 0; i < sizeof v / sizeof *v; i++) {
        char path[MAX_PATH], buf[8192];
        void *p = NULL;
        UINT n = 0;
        snprintf(path, sizeof path, "C:\\windows\\system32\\%s", v[i].file);
        if (!size(path, NULL) || !get(path, 0, sizeof buf, buf)) { CHECK(0, "%s: no version (%lu)", path, GetLastError()); continue; }
        CHECK(val(buf, "\\", &p, &n), "%s: no fixed info", v[i].file);
        VS_FIXEDFILEINFO *ffi = p;
        CHECK(ffi->dwFileType == v[i].type && ffi->dwFileSubtype == v[i].sub, "%s: type %lu.%lu, Windows %lu.%lu", v[i].file, ffi->dwFileType, ffi->dwFileSubtype, v[i].type, v[i].sub);
        const char *want[] = { v[i].desc, v[i].internal, v[i].original }, *key[] = { "FileDescription", "InternalName", "OriginalFilename" };
        for (int k = 0; k < 3 && v[i].desc; k++) {
            char q[80];
            snprintf(q, sizeof q, "\\StringFileInfo\\040904B0\\%s", key[k]);
            CHECK(val(buf, q, &p, &n) && !strcmp(p, want[k]), "%s: %s is %s, Windows: %s", v[i].file, key[k], (char *)p, want[k]);
        }
    }
    if (ARCH == 2) ((BOOL (WINAPI *)(void *))(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Wow64RevertWow64FsRedirection"))(old);
}

/* ThreadHideFromDebugger: ReturnLength first, then the length, the handle, the buffer (recorded: q1440.hide.query.*) */
static void test_hide_query(void)
{
    LONG (WINAPI *q)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationThread");
    HANDLE me = GetCurrentThread(), none = (HANDLE)(ULONG_PTR)0xDEAC, ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    void *bad = (void *)0x1000;
    BYTE b[8] = { 9, 9, 9 };
    ULONG n = 0;
    const struct { HANDLE h; void *buf; ULONG len; ULONG *ret; LONG want; } c[] = {
        { me, b, 0, bad, 0xC0000005 }, { none, bad, 4, bad, 0xC0000005 }, { none, bad, 1, bad, 0xC0000005 }, { none, bad, 1, NULL, 0xC0000008 },
        { none, NULL, 1, NULL, 0xC0000008 }, { ev, bad, 1, NULL, 0xC0000024 }, { me, bad, 1, NULL, 0xC0000005 }, { me, NULL, 1, NULL, 0xC0000005 },
        { me, b, 0, NULL, 0xC0000004 }, { NULL, bad, 4, NULL, 0xC0000004 },   /* the length before the handle and the buffer */
        { me, b + 1, 1, &n, 0 },
    };
    for (size_t i = 0; i < sizeof c / sizeof *c; i++) {
        LONG st = q(c[i].h, 17, c[i].buf, c[i].len, c[i].ret);
        CHECK(st == c[i].want, "class 17, case %u: %lx, Windows %lx", (unsigned)i, st, c[i].want);
    }
    CHECK(n == 1 && b[0] == 9 && b[1] <= 1 && b[2] == 9, "class 17: length %lu, %u", n, b[1]);
    CloseHandle(ev);
}

int main(void)
{
    test_forwarders();
    test_combase();
    test_apiset();
    test_clock();
    test_versions();
    test_hide_query();
    if (!g_fail) printf("TEST_FIX_EXPORTS_1440 OK\n");
    return g_fail != 0;
}
