/*
 * sweep130_oracle.c - suite "q1440kern": the values behind the red test lines of the kernel, the loader and files, in the
 * exact form of the tests (scans/red-tests-causes.md section 7, numbers in the group comments), RtlSetEnvironmentVariable
 * with a name that is there twice, and a service status. Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <winsvc.h>
#include <winioctl.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
#define BADP ((void *)(ULONG_PTR)0x100)
#define ST_ROW(...) ROWST(__VA_ARGS__)

/* 1. export_parity:141 */
static void grp_procnum(int arg)
{
    PF(void, (WINAPI *r))(PROCESSOR_NUMBER *) = GET(g_nt, "RtlGetCurrentProcessorNumberEx");
    PF(void, (WINAPI *k))(PROCESSOR_NUMBER *) = GET(g_k32, "GetCurrentProcessorNumberEx");
    static const char *const n[] = { "good", "null", "100" };
    int i, w;
    (void)arg;
    for (w = 0; w < 2; w++) for (i = 0; i < 3; i++) {
        PROCESSOR_NUMBER pn = { 0xFFFF, 0xFF, 0xFF };
        if (!CASE("%s.%s", w ? "GetCurrentProcessorNumberEx" : "RtlGetCurrentProcessorNumberEx", n[i])) continue;
        CALL(((w ? k : r)(i == 0 ? &pn : i == 1 ? NULL : (PROCESSOR_NUMBER *)BADP), 1));
        ROW("group=%X reserved=%X access=%llu address=%llX", pn.Group, pn.Reserved, g_exc ? (unsigned long long)g_xp[0] : 99, g_exc ? (unsigned long long)g_xp[1] : 0);
    }
}

/* 4. wave_957:190 */
static void grp_ntcontinue(int arg)
{
    typedef struct { ULONG type, flags; ULONGLONG res[2]; } Karg;
    PF(NTS, (WINAPI *c))(CONTEXT *, void *) = GET(g_nt, "NtContinueEx");
    static const int off[] = { 0, 1, 2, 4 };
    static CONTEXT ctx;
    static __int64 raw[8];
    int i, f;
    (void)arg;
    for (f = 0; f < 2; f++) for (i = 0; i < 4; i++) {
        Karg *k = (Karg *)((BYTE *)raw + off[i]);
        ULONG t[2];
        if (!CASE("type_99.%s.address_mod8_%d", f ? "flags_FF" : "flags_0", off[i])) continue;
        if (!c) { SKIPROW("missing"); continue; }
        memset(&ctx, 0, sizeof ctx);
        memset(raw, 0, sizeof raw);
        t[0] = 99; t[1] = f ? 0xFF : 0;
        memcpy(k, t, sizeof t);
        CALL(c(&ctx, k));
        ROWST("context=zero");
    }
}

/* 5. wave_1307:556-568, the same calls in the same order */
static void grp_pbi(int arg)
{
    PF(NTS, (WINAPI *qp))(HANDLE, int, void *, ULONG, ULONG *) = GET(g_nt, "NtQueryInformationProcess");
    PF(NTS, (WINAPI *sp))(HANDLE, int, void *, ULONG) = GET(g_nt, "NtSetInformationProcess");
    PF(NTS, (WINAPI *qt))(HANDLE, int, void *, ULONG, ULONG *) = GET(g_nt, "NtQueryInformationThread");
    PF(NTS, (WINAPI *st))(HANDLE, int, void *, ULONG) = GET(g_nt, "NtSetInformationThread");
    struct { NTS ExitStatus; void *Teb; HANDLE Pid, Tid; ULONG_PTR Aff; LONG Priority, BasePrio; } t;
    struct { NTS ExitStatus; void *Peb; ULONG_PTR Aff; LONG BasePrio; ULONG_PTR Pid, Ppid; } p;
    static const char *const n[] = { "1_start", "2_after_ThreadPriority_12", "3_after_SetPriorityClass_below_normal", "4_after_ProcessBasePriority_5", "5_after_SetPriorityClass_high", "6_after_SetPriorityClass_idle" };
    int i;
    (void)arg;
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST);
    for (i = 0; i < 6; i++) {
        LONG v = i == 1 ? 12 : 5, set = 0, bp;
        if (!CASE("%s", n[i])) continue;
        if (i == 1) set = st(GetCurrentThread(), 2, &v, sizeof v);
        if (i == 2) set = !SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
        if (i == 3) set = sp(GetCurrentProcess(), 5, &v, sizeof v);
        if (i == 4) set = !SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
        if (i == 5) set = !SetPriorityClass(GetCurrentProcess(), IDLE_PRIORITY_CLASS);
        memset(&t, 0xA5, sizeof t);
        qt(GetCurrentThread(), 0, &t, sizeof t, NULL);
        memset(&p, 0xA5, sizeof p);
        CALL(qp(GetCurrentProcess(), 0, &p, sizeof p, NULL));
        bp = p.BasePrio;
        memset(&p, 0, sizeof p);
        qp(GetCurrentProcess(), 0, &p, sizeof p, NULL);
        ROWST("set=%08lX process_BasePriority: buffer_filled_with_A5=%ld buffer_zeroed=%ld thread_priority=%ld thread_base=%ld class=%lX", set, bp, p.BasePrio, t.Priority, t.BasePrio, GetPriorityClass(GetCurrentProcess()));
    }
    SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS);
}

/* 6. kernelext:2411, 2507 */
static void grp_heap(int arg)
{
    static const char *const hn[] = { "new_heap", "process_heap", "fixed_heap", "no_serialize" };
    static const int sz[] = { 1, 8, 16, 24, 32, 48, 300, 5000 };
    HANDLE hs[4];
    int h, i, k;
    (void)arg;
    hs[0] = HeapCreate(0, 0, 0); hs[1] = GetProcessHeap(); hs[2] = HeapCreate(0, 0, 0x100000); hs[3] = HeapCreate(HEAP_NO_SERIALIZE, 0x10000, 0);
    if (CASE("kernelext_2411")) {
        HANDLE h1 = HeapCreate(0, 0, 0), h2 = HeapCreate(HEAP_NO_SERIALIZE, 0x10000, 0);
        BYTE *a, *b, *c;
        PCALL(h1);
        a = HeapAlloc(h1, HEAP_ZERO_MEMORY, 300); b = HeapAlloc(h1, 0, 5000); c = HeapAlloc(h2, 0, 24);
        g_ret = a && b && c;
        ROW("a_mod16=%d b_mod16=%d c_mod16=%d heaps_mod64k=%X,%X", (int)((ULONG_PTR)a & 15), (int)((ULONG_PTR)b & 15), (int)((ULONG_PTR)c & 15), (unsigned)((ULONG_PTR)h1 & 0xFFFF), (unsigned)((ULONG_PTR)h2 & 0xFFFF));
    }
    if (CASE("kernelext_2507")) {
        HANDLE g = HeapCreate(0, 0, 0);
        BYTE *s1, *s2, *s3;
        PCALL(g);
        s1 = HeapAlloc(g, 0, 16); s2 = HeapAlloc(g, 0, 16); s3 = HeapAlloc(g, 0, 16);
        g_ret = s1 && s2 && s3;
        ROW("s2-s1=%ld s3-s2=%ld", (long)(s2 - s1), (long)(s3 - s2));
    }
    for (h = 0; h < 4; h++) for (i = 0; i < 8; i++) {
        BYTE *p[20];
        int m8 = 0, m16 = 0;
        long d[3];
        if (!CASE("%s.%d", hn[h], sz[i])) continue;
        for (k = 0; k < 20; k++) { p[k] = HeapAlloc(hs[h], 0, sz[i]); m8 += ((ULONG_PTR)p[k] & 7) == 0; m16 += ((ULONG_PTR)p[k] & 15) == 0; }
        for (k = 0; k < 3; k++) d[k] = (long)(p[k + 1] - p[k]);
        PCALL(p[0] != NULL);
        if (h == 1) ROW("aligned_8=%d", m8);       /* the process heap has holes: distances depend on them */
        else ROW("aligned_8=%d aligned_16=%s distance=%ld,%ld,%ld", m8, m16 == 20 ? "all" : "not_all", d[0], d[1], d[2]);
    }
}

/* 7. wave_1113, wave_1170:562, 572, 601, wave_1348:698 */
static volatile LONG g_h1, g_h2;
static DWORD g_s2 = 0xFFFFFFFF, g_s1;
static void WINAPI cb2(void *v) { if (v == (void *)(ULONG_PTR)0xBEEF2) InterlockedIncrement(&g_h2); }
static void WINAPI cb1(void *v) { if (v == (void *)(ULONG_PTR)0xBEEF1) { InterlockedIncrement(&g_h1); FlsSetValue(g_s2, (void *)(ULONG_PTR)0xBEEF2); } }
static DWORD WINAPI fls_thread(void *a) { FlsSetValue(g_s1, (void *)(ULONG_PTR)0xBEEF1); if (a) ExitThread(0); return 0; }
static void WINAPI fls_fiber(void *back)
{
    CALL((ULONG_PTR)FlsGetValue(g_s1));
    SwitchToFiber(back);
}
static void grp_fls(int arg)
{
    static const DWORD ix[] = { 0, 1234, 0x7FF, 4079, 4080, 4095, 4096, 0xFFFFFFFF };
    int i, k;
    DWORD t;
    (void)arg;
    for (i = 0; i < 8; i++) for (k = 0; k < 4; k++) {        /* get, set, get, set NULL: on indexes that were never allocated */
        static const char *const n[] = { "1_get", "2_set", "3_get_again", "4_free" };
        if (!CASE("never_allocated.%lu.%s", ix[i], n[k])) continue;
        if (k == 1) CALL(FlsSetValue(ix[i], (void *)(ULONG_PTR)0x1234));
        else if (k == 3) CALL(FlsFree(ix[i]));
        else PCALL(FlsGetValue(ix[i]));
        ROW("-");
    }
    if (CASE("freed.set")) { t = FlsAlloc(NULL); FlsFree(t); CALL(FlsSetValue(t, (void *)(ULONG_PTR)0x5678)); ROW("-"); }
    if (CASE("freed.get")) { t = FlsAlloc(NULL); FlsSetValue(t, (void *)(ULONG_PTR)0x5678); FlsFree(t); PCALL(FlsGetValue(t)); ROW("-"); }
    if (CASE("freed.set_then_alloc_get")) { t = FlsAlloc(NULL); FlsFree(t); k = FlsSetValue(t, (void *)(ULONG_PTR)0x5678); i = FlsAlloc(NULL) == t; PCALL(FlsGetValue(t)); ROW("set=%d same_index=%d", k, i); }
    if (CASE("freed.free_twice")) { t = FlsAlloc(NULL); FlsFree(t); CALL(FlsFree(t)); ROW("-"); }
    if (CASE("fresh_fiber.get_of_allocated")) { void *me = ConvertThreadToFiber(NULL), *f; g_s1 = FlsAlloc(NULL); FlsSetValue(g_s1, (void *)1); f = CreateFiber(0, fls_fiber, me); SwitchToFiber(f); ROW("-"); DeleteFiber(f); ConvertFiberToThread(); }
    /* a callback at thread end that sets another slot: is that one called too */
    for (i = 0; i < 4; i++) {
        HANDLE th;
        if (!CASE("callback_sets_other_slot.%s.%s", i & 1 ? "other_slot_higher" : "other_slot_lower", i & 2 ? "ExitThread" : "return")) continue;
        g_h1 = g_h2 = 0;
        if (!(i & 1)) g_s2 = FlsAlloc(cb2);
        g_s1 = FlsAlloc(cb1);
        if (i & 1) g_s2 = FlsAlloc(cb2);
        th = CreateThread(NULL, 0, fls_thread, (void *)(ULONG_PTR)(i & 2), 0, NULL);
        CALL(WaitForSingleObject(th, 5000));
        ROW("first_callback=%ld second_callback=%ld other_slot_is_higher=%d", g_h1, g_h2, g_s2 > g_s1);
        FlsFree(g_s1); FlsFree(g_s2);
    }
}

/* 8. siblings_545:152, 155, 164 */
static void grp_mount(int arg)
{
    static const char *const gn[] = { "unknown_guid", "drive_C", "unknown_guid.no_backslash", "not_a_volume_name", "drive_letter" };
    char tmp[MAX_PATH], mp[MAX_PATH + 20], sys[80] = "", found[MAX_PATH];
    int i;
    (void)arg;
    GetTempPathA(MAX_PATH, tmp);
    GetVolumeNameForVolumeMountPointA("C:\\", sys, sizeof sys);
    for (i = 0; i < 5; i++) {
        const char *v = i == 0 ? "\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\" : i == 1 ? sys : i == 2 ? "\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}" : i == 3 ? "\\\\?\\Volumf\\" : "C:\\";
        HANDLE hf;
        DWORD fe, de, at;
        BOOL d;
        LONGLONG r;
        DWORD e, x;
        if (!CASE("SetVolumeMountPointA.%s", gn[i])) continue;
        snprintf(mp, sizeof mp, "%sq1440_mp\\", tmp);
        CreateDirectoryA(mp, NULL);
        CALL(SetVolumeMountPointA(mp, v));
        r = g_ret; e = g_err; x = g_exc;
        at = GetFileAttributesA(mp);
        SetLastError(SEED);
        hf = FindFirstVolumeMountPointA(tmp, found, sizeof found); fe = GetLastError();
        if (hf != INVALID_HANDLE_VALUE) { fe = 0; FindVolumeMountPointClose(hf); }
        SetLastError(SEED);
        d = DeleteVolumeMountPointA(mp); de = GetLastError();
        g_ret = r; g_err = e; g_exc = x;
        ROW("attributes_of_the_folder=%lX FindFirstVolumeMountPoint(temp folder)=%d/%lu DeleteVolumeMountPoint=%d/%ld", at, hf != INVALID_HANDLE_VALUE, fe, d, de == SEED ? -1L : (long)de);
        RemoveDirectoryA(mp);
    }
    if (CASE("FindFirstVolumeMountPointA.C_root")) { HANDLE h; CALL((h = FindFirstVolumeMountPointA("C:\\", found, sizeof found)) != INVALID_HANDLE_VALUE); ROW("-"); if (h != INVALID_HANDLE_VALUE) FindVolumeMountPointClose(h); }
}

/* 9. arc_ntremoveio_536:156-164, 215-234, 397, 398; ntdll_ext_433:655; wave_850:183 */
static void grp_iocp(int arg)
{
    PF(NTS, (WINAPI *rm))(HANDLE, void *, void *, void *, void *) = GET(g_nt, "NtRemoveIoCompletion");
    PF(NTS, (WINAPI *rx))(HANDLE, void *, ULONG, void *, void *, BOOLEAN) = GET(g_nt, "NtRemoveIoCompletionEx");
    PF(NTS, (WINAPI *q))(HANDLE, int, void *, ULONG, void *) = GET(g_nt, "NtQueryIoCompletion");
    PF(NTS, (WINAPI *fl))(HANDLE, void *) = GET(g_nt, "NtFlushBuffersFile");
    static const char *const hn[] = { "current_process", "event", "bad_handle", "port", "port_without_rights" };
    static const char *const bn[] = { "good", "null", "9", "1001", "10" /* aligned, unmapped */, "readonly", "guard" };
    static __int64 page[4], ibuf[4];
    HANDLE hs[5], file;
    LARGE_INTEGER zero;
    BYTE *pg = VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    void *bad[7];
    DWORD old;
    WCHAR p[MAX_PATH];
    int h, a, b, k;
    (void)arg;
    zero.QuadPart = 0;
    hs[0] = GetCurrentProcess(); hs[1] = CreateEventA(NULL, TRUE, FALSE, NULL); hs[2] = (HANDLE)(ULONG_PTR)0xDEAD0; hs[3] = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    DuplicateHandle(GetCurrentProcess(), hs[3], GetCurrentProcess(), &hs[4], SYNCHRONIZE, FALSE, 0);
    VirtualProtect(pg + 0x1000, 0x1000, PAGE_READONLY, &old);
    bad[0] = page; bad[1] = NULL; bad[2] = (void *)(ULONG_PTR)9; bad[3] = pg + 1; bad[4] = (void *)(ULONG_PTR)0x10; bad[5] = pg + 0x1000; bad[6] = pg + 0x2000;
    /* NtQueryIoCompletion(handle, 0, info, length, returned) */
    for (h = 0; h < 5; h++) for (a = 0; a < 7; a++) for (b = 0; b < 7; b++) for (k = 0; k < 3; k++) {
        static const int len[] = { 4, 0, 8 };
        if (k && h != 3 && h != 2) continue;
        if (!CASE("NtQueryIoCompletion.%s.info_%s.length_%d.returned_%s", hn[h], bn[a], len[k], bn[b])) continue;
        VirtualProtect(pg + 0x2000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old);
        page[0] = ibuf[0] = 0x5555;
        CALL(q(hs[h], 0, a ? bad[a] : ibuf, len[k], b ? bad[b] : page));
        ROWST("info=%X returned=%X", (unsigned)ibuf[0], (unsigned)page[0]);
    }
    if (CASE("NtQueryIoCompletion.current_process.class_99")) { CALL(q(hs[0], 99, NULL, 0, NULL)); ROWST("-"); }
    /* NtRemoveIoCompletionEx(handle, entries, count, removed, timeout, alertable) with one packet waiting */
    for (h = 0; h < 5; h++) for (k = 0; k < 2; k++) for (a = 0; a < 5; a++) for (b = 0; b < 5; b++) {
        ULONG depth = 99, n;
        static BYTE ent[64];
        if (h == 4 && a + b) continue;
        if (!CASE("NtRemoveIoCompletionEx.%s.count_%d.entries_%s.removed_%s", hn[h], k, bn[a], bn[b])) continue;
        PostQueuedCompletionStatus(hs[3], 1, 2, (OVERLAPPED *)(ULONG_PTR)0x5678);
        CALL(rx(hs[h], a ? bad[a] : ent, k, b ? bad[b] : page, &zero, FALSE));
        q(hs[3], 0, &depth, 4, &n);
        while (rx(hs[3], ent, 1, &n, &zero, FALSE) == 0) ;
        ROWST("packets_left=%lu", depth);
    }
    for (h = 0; h < 5; h++) for (a = 0; a < 5; a++) {        /* the timeout pointer */
        ULONG n;
        static BYTE ent[64];
        if (h != 3 && h != 2 && h != 0) continue;
        for (k = 0; k < 2; k++) {
            if (!CASE("NtRemoveIoCompletionEx.%s.count_%d.timeout_%s", hn[h], k, a ? bn[a] : "zero")) continue;
            if (h == 3 && a == 1) { SKIPROW("waits"); continue; }
            CALL(rx(hs[h], ent, k, &n, a ? bad[a] : &zero, FALSE));
            ROWST("-");
        }
    }
    for (h = 0; h < 4; h++) for (a = 0; a < 5; a++) {        /* NtRemoveIoCompletion: key, apc, iosb pointers */
        static ULONG_PTR key; static void *apc; static Iosb io;
        for (k = 0; k < 3; k++) {
            if (!CASE("NtRemoveIoCompletion.%s.%s_%s", hn[h], k == 0 ? "key" : k == 1 ? "apc" : "iosb", bn[a])) continue;
            CALL(rm(hs[h], k == 0 && a ? bad[a] : (void *)&key, k == 1 && a ? bad[a] : (void *)&apc, k == 2 && a ? bad[a] : (void *)&io, &zero));
            ROWST("-");
        }
    }
    file = CreateFileW(path_in(p, L"flush.bin"), GENERIC_READ | GENERIC_WRITE, 3, NULL, CREATE_ALWAYS, 0, NULL);
    for (h = 0; h < 2; h++) for (a = 0; a < 7; a++) {
        if (!CASE("NtFlushBuffersFile.%s.iosb_%s", h ? "bad_handle" : "file", bn[a])) continue;
        VirtualProtect(pg + 0x2000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old);
        CALL(fl(h ? hs[2] : file, a ? bad[a] : page));
        ROWST("-");
    }
    if (CASE("NtFlushBuffersFile.file.iosb_mod8_4")) { CALL(fl(file, (BYTE *)page + 4)); ROWST("-"); }
    if (CASE("NtFlushBuffersFile.file.iosb_mod4_2")) { CALL(fl(file, (BYTE *)page + 2)); ROWST("-"); }
    CloseHandle(file);
}

/* 10. realgame_arc_probe_496:433 */
static void grp_qip(int arg)
{
    PF(NTS, (WINAPI *q))(HANDLE, int, void *, ULONG, void *) = GET(g_nt, "NtQueryInformationProcess");
    static const int cls[] = { 0, 7, 30, 31, 26, 29, 27 };
    static const char *const hn[] = { "null_handle", "bad_handle", "current_process", "event" }, *const bn[] = { "null", "100", "good" }, *const rn[] = { "good", "null", "100" };
    static ULONG_PTR buf[64];
    HANDLE hs[4];
    int c, h, b, r;
    (void)arg;
    hs[0] = NULL; hs[1] = (HANDLE)(ULONG_PTR)0xDEAD0; hs[2] = GetCurrentProcess(); hs[3] = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (c = 0; c < 7; c++) for (h = 0; h < 4; h++) for (b = 0; b < 3; b++) for (r = 0; r < 3; r++) {
        ULONG rl = 0x5555, len = cls[c] == 0 ? 6 * sizeof(void *) : cls[c] == 27 ? 256 : cls[c] == 31 || cls[c] == 29 ? 4 : sizeof(void *);
        if (!CASE("class_%d.%s.buffer_%s.returned_%s", cls[c], hn[h], bn[b], rn[r])) continue;
        CALL(q(hs[h], cls[c], b == 0 ? NULL : b == 1 ? BADP : buf, len, r == 0 ? (void *)&rl : r == 1 ? NULL : BADP));
        ROWST("length=%lu returned=%lX", len, rl);
    }
}

/* 11. wave_1401:139 */
static void grp_gqcs(int arg)
{
    PF(ULONG, (WINAPI *mark))(NTS) = GET(g_nt, "RtlNtStatusToDosError");
    PF(NTS, (WINAPI *get))(void) = GET(g_nt, "RtlGetLastNtStatus");
    static const char *const n[] = { "GetQueuedCompletionStatus.broken_pipe", "GetQueuedCompletionStatus.timeout", "GetQueuedCompletionStatusEx.broken_pipe", "GetQueuedCompletionStatusEx.timeout", "GetOverlappedResult.broken_pipe", "GetQueuedCompletionStatus.success", "GetQueuedCompletionStatus.bad_handle" };
    int i;
    (void)arg;
    for (i = 0; i < 7; i++) {
        HANDLE srv, cli, cp;
        OVERLAPPED ov, *out = NULL;
        OVERLAPPED_ENTRY en[2];
        ULONG_PTR key;
        DWORD n1 = 0, before;
        char b[16];
        WCHAR name[80];
        if (!CASE("%s", n[i])) continue;
        _snwprintf(name, 80, L"\\\\.\\pipe\\q1440_%lu_%d", GetCurrentProcessId(), i);
        srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
        cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        cp = CreateIoCompletionPort(srv, NULL, 0x1401, 0);
        memset(&ov, 0, sizeof ov);
        if (i == 0 || i == 2 || i == 4 || i == 5) { ReadFile(srv, b, sizeof b, NULL, &ov); if (i == 5) { OVERLAPPED w; memset(&w, 0, sizeof w); WriteFile(cli, "x", 1, NULL, &w); Sleep(20); } else CloseHandle(cli); }
        mark((NTS)0xC00000BB);
        before = get();
        switch (i) {
        case 0: case 5: CALL(GetQueuedCompletionStatus(cp, &n1, &key, &out, 5000)); break;
        case 1: CALL(GetQueuedCompletionStatus(cp, &n1, &key, &out, 0)); break;
        case 2: CALL(GetQueuedCompletionStatusEx(cp, en, 2, &n1, 5000, FALSE)); break;
        case 3: CALL(GetQueuedCompletionStatusEx(cp, en, 2, &n1, 0, FALSE)); break;
        case 4: CALL(GetOverlappedResult(srv, &ov, &n1, FALSE)); break;
        case 6: CALL(GetQueuedCompletionStatus((HANDLE)(ULONG_PTR)0xDEAD0, &n1, &key, &out, 0)); break;
        }
        before = before == 0xC00000BB;
        ROW("marker_set=%lu LastStatusValue_afterwards=%08lX", before, (DWORD)get());
        CloseHandle(srv); CloseHandle(cp);
    }
}

/* 12. wave_911:295 against wave_1150:249 */
static void grp_pipedir(int arg)
{
    PF(NTS, (WINAPI *cf))(HANDLE *, DWORD, OAttr *, Iosb *, void *, ULONG, ULONG, ULONG, ULONG, void *, ULONG) = GET(g_nt, "NtCreateFile");
    static const char *const n[] = { "wave_911.NtCreateFile", "wave_1150.CreateFileW.trailing_backslash", "CreateFileW.no_backslash" };
    static WCHAR nt[] = L"\\Device\\NamedPipe\\";
    int i, o;
    (void)arg;
    for (i = 0; i < 3; i++) for (o = 0; o < 3; o++) {
        BY_HANDLE_FILE_INFORMATION fi;
        HANDLE h = INVALID_HANDLE_VALUE;
        DWORD oe = 0;
        BYTE *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
        if (!CASE("%s.%s", n[i], o == 0 ? "good" : o == 1 ? "null" : "readonly")) continue;
        if (!i) {
            OAttr oa; UStr u; Iosb io;
            u.Buffer = nt; u.Length = sizeof nt - 2; u.MaximumLength = sizeof nt;
            memset(&oa, 0, sizeof oa); oa.Length = sizeof oa; oa.ObjectName = &u; oa.Attributes = 0x40;
            oe = (DWORD)cf(&h, FILE_LIST_DIRECTORY | SYNCHRONIZE | FILE_READ_ATTRIBUTES, &oa, &io, NULL, 0, 3, 1, 0x21, NULL, 0);
        } else {
            h = CreateFileW(i == 1 ? L"\\\\.\\pipe\\" : L"\\\\.\\pipe", GENERIC_READ, 3, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS, NULL);
            if (h == INVALID_HANDLE_VALUE) oe = GetLastError();
        }
        memset(&fi, 0xCC, sizeof fi);
        CALL(GetFileInformationByHandle(h, o == 0 ? &fi : o == 1 ? NULL : (BY_HANDLE_FILE_INFORMATION *)ro));
        ROW("open_error=%lX attributes=%lX links=%lX size=%lX volume=%lX", oe, fi.dwFileAttributes, fi.nNumberOfLinks, fi.nFileSizeLow, fi.dwVolumeSerialNumber);
        CloseHandle(h);
    }
}

/* 13. wave_1150:309, 368 */
static BOOL junction(const WCHAR *link, const WCHAR *prefix, const WCHAR *target)       /* make_junction_win of the test */
{
    static BYTE b[2048];
    WCHAR sub[MAX_PATH + 64];
    WORD sl, pl, w[4];
    DWORD tag = IO_REPARSE_TAG_MOUNT_POINT, n, e;
    BOOL ok;
    HANDLE h;
    CreateDirectoryW(link, NULL);
    h = CreateFileW(link, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    _snwprintf(sub, MAX_PATH + 64, L"%ls%ls", prefix, target);
    sl = (WORD)(wcslen(sub) * 2); pl = (WORD)(wcslen(target) * 2);
    memset(b, 0, sizeof b);
    memcpy(b, &tag, 4);
    w[0] = (WORD)(8 + sl + 2 + pl + 2); memcpy(b + 4, w, 2);
    w[0] = 0; w[1] = sl; w[2] = (WORD)(sl + 2); w[3] = pl;
    memcpy(b + 8, w, 8);
    memcpy(b + 16, sub, sl); memcpy(b + 16 + sl + 2, target, pl);
    SetLastError(SEED);
    ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, b, 8 + 8 + sl + 2 + pl + 2, NULL, 0, &n, NULL);
    e = GetLastError();
    CloseHandle(h);
    SetLastError(e);
    return ok;
}
static void grp_reparse(int arg)
{
    static const char *const ln[] = { "dangling_file_link", "file_link", "folder_link", "junction_to_missing", "file", "missing" };
    static const char *const fn[] = { "wave_1150_309", "no_OPEN_REPARSE_POINT", "OPEN_REPARSE_POINT_only", "access_read" };
    static const WCHAR *const pre[] = { L"\\??\\", L"\\\\?\\", L"\\\\.\\", L"", L"\\DosDevices\\" };
    static const char *const pn[] = { "nt_prefix", "win32_prefix", "device_prefix", "no_prefix", "DosDevices" };
    WCHAR l[MAX_PATH], t[MAX_PATH], p[MAX_PATH], q[MAX_PATH + 2];
    int i, f, s;
    (void)arg;
    CloseHandle(CreateFileW(path_in(t, L"real.txt"), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL));
    CreateDirectoryW(path_in(t, L"realdir"), NULL);
    CreateSymbolicLinkW(path_in(l, L"dangling_file_link"), L"no_such_file", 2);
    CreateSymbolicLinkW(path_in(l, L"file_link"), L"real.txt", 2);
    CreateSymbolicLinkW(path_in(l, L"folder_link"), L"realdir", 3);
    junction(path_in(l, L"junction_to_missing"), L"\\??\\", path_in(t, L"no_such_dir"));
    CloseHandle(CreateFileW(path_in(t, L"file"), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL));
    for (i = 0; i < 6; i++) for (f = 0; f < 4; f++) for (s = 0; s < 2; s++) {
        HANDLE h;
        WCHAR w[40];
        if (!CASE("%s.%s.%s", ln[i], fn[f], s ? "backslash" : "plain")) continue;
        _snwprintf(w, 40, L"%hs", ln[i]);
        _snwprintf(q, MAX_PATH + 2, L"%ls%ls", path_in(p, w), s ? L"\\" : L"");
        CALL((h = CreateFileW(q, f == 3 ? GENERIC_READ : 0, 0, NULL, OPEN_EXISTING, (f == 2 ? 0 : FILE_FLAG_BACKUP_SEMANTICS) | (f == 1 ? 0 : FILE_FLAG_OPEN_REPARSE_POINT), NULL)) != INVALID_HANDLE_VALUE);
        ROW("link_exists=%d", GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    for (i = 0; i < 5; i++) for (s = 0; s < 2; s++) {
        HANDLE h;
        WIN32_FIND_DATAW fd;
        LONGLONG r;
        DWORD e, x, de = 0;
        WCHAR c[MAX_PATH];
        if (!CASE("junction_target.%s.%s", pn[i], s ? "C_Windows" : "C_root")) continue;
        path_in(l, L"junc");
        CALL(junction(l, pre[i], s ? L"C:\\Windows" : L"C:\\"));
        r = g_ret; e = g_err; x = g_exc;
        _snwprintf(c, MAX_PATH, L"%ls\\*", l);
        SetLastError(0);
        h = FindFirstFileW(c, &fd);
        if (h == INVALID_HANDLE_VALUE) de = GetLastError(); else FindClose(h);
        g_ret = r; g_err = e; g_exc = x;
        ROW("attributes=%lX listing_works=%d/%lu", GetFileAttributesW(l), h != INVALID_HANDLE_VALUE, de);
        RemoveDirectoryW(l);
    }
}

/* 14. wave_851:359, 360, 362 */
static void grp_slashes(int arg)
{
    static const WCHAR *const pre[] = { L"", L"\\??\\", L"\\\\?\\GLOBALROOT\\??\\", L"\\\\?\\", L"\\\\.\\" };
    static const char *const pn[] = { "plain", "nt_prefix", "GLOBALROOT", "win32_verbatim", "device_prefix" }, *const sn[] = { "single", "double_before_file", "double_in_path", "forward" };
    static const WCHAR *const rest[] = { L"C:\\Windows\\win.ini", L"C:\\Windows\\\\win.ini", L"C:\\\\Windows\\win.ini", L"C:/Windows/win.ini" };
    WCHAR tmp[MAX_PATH], f[MAX_PATH], d[MAX_PATH], q[MAX_PATH + 40];
    int i, k, s;
    (void)arg;
    for (i = 0; i < 5; i++) for (s = 0; s < 4; s++) for (k = 0; k < 2; k++) {
        HANDLE h;
        if (!CASE("%s.%s.%s", pn[i], sn[s], k ? "CreateFileW" : "GetFileAttributesW")) continue;
        _snwprintf(q, MAX_PATH + 40, L"%ls%ls", pre[i], rest[s]);
        if (k) { CALL((h = CreateFileW(q, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE); ROW("-"); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
        else { CALL((int)GetFileAttributesW(q)); ROW("-"); }
    }
    /* the test itself: the temp path ends with a backslash and the test adds one */
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(d, MAX_PATH, L"%ls\\q1440_w851", tmp);
    CreateDirectoryW(d, NULL);
    _snwprintf(f, MAX_PATH, L"%ls\\base.txt", d);
    CloseHandle(CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    for (i = 0; i < 5; i++) for (k = 0; k < 2; k++) {
        HANDLE h;
        if (!CASE("wave_851.%s.%s", pn[i], k ? "CreateFileW" : "GetFileAttributesW")) continue;
        _snwprintf(q, MAX_PATH + 40, L"%ls%ls", pre[i], f);
        if (k) { CALL((h = CreateFileW(q, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE); ROW("-"); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
        else { CALL((int)GetFileAttributesW(q)); ROW("temp_path_ends_with_backslash=%d", tmp[wcslen(tmp) - 1] == '\\'); }
    }
    DeleteFileW(f); RemoveDirectoryW(d);
}

/* 15. ntdll_conf_583:149-178, and question 85: RtlSetCurrentEnvironment with a read-only parameter block, names that are there twice */
typedef NTS (WINAPI *rsce_t)(WCHAR *, WCHAR **);
typedef NTS (WINAPI *rse_t)(WCHAR **, UStr *, UStr *);
static BYTE *params(void)
{
    BYTE *peb = *(BYTE **)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x60 : 0x30));
    return *(BYTE **)(peb + (sizeof(void *) == 8 ? 0x20 : 0x10));
}
#define ENV_AT (*(WCHAR **)(params() + (sizeof(void *) == 8 ? 0x80 : 0x48)))
static const WCHAR *find_in(const WCHAR *v, const WCHAR *name) { while (v && *v && wcsncmp(v, name, wcslen(name))) v += wcslen(v) + 1; return v && *v ? v : L"(none)"; }
static DWORD WINAPI set_thread(void *p) { (void)p; return SetEnvironmentVariableW(L"Q1440LATER", L"1") ? 1 : 0x10000 | GetLastError(); }
static const char *later(void)      /* can another thread set a variable now */
{
    static char b[40];
    DWORD c = 0;
    HANDLE t = CreateThread(NULL, 0, set_thread, NULL, 0, NULL);
    if (WaitForSingleObject(t, 2000)) return "HANGS";
    GetExitCodeThread(t, &c);
    snprintf(b, sizeof b, "%lX", c);
    return b;
}
static void grp_env2(int arg)
{
    PF(NTS, (WINAPI *mk))(BOOLEAN, WCHAR **) = GET(g_nt, "RtlCreateEnvironment");
    PF(NTS, (WINAPI *del))(WCHAR *) = GET(g_nt, "RtlDestroyEnvironment");
    rsce_t set = (rsce_t)GET(g_nt, "RtlSetCurrentEnvironment");
    rse_t var = (rse_t)GET(g_nt, "RtlSetEnvironmentVariable");
    static const char *const bl[] = { "A,B=first,B=second,C", "A,B=first,C,B=second,D", "B=1,B=2,B=3", "A,b=first,B=second,C" };
    static const WCHAR *const bv[] = { L"A=1\0B=first\0B=second\0C=3\0", L"A=1\0B=first\0C=3\0B=second\0D=4\0", L"B=1\0B=2\0B=3\0", L"A=1\0b=first\0B=second\0C=3\0" };
    static const int bn[] = { 25, 29, 12, 25 };     /* characters without the last zero */
    static const char *const op[] = { "delete", "delete_twice", "set_same_length", "set_longer", "set_shorter", "delete_lower_case", "set_new_name_AA", "delete_missing" };
    int i, k, w;
    (void)arg;
    for (i = 0; i < 4; i++) for (k = 0; k < 8; k++) for (w = 0; w < 2; w++) {
        WCHAR *env, *v;
        UStr n, val;
        char txt[200] = "";
        if (w && k > 3) continue;
        if (!CASE("twice.%s.%s.%s", w ? "VirtualAlloc" : "heap", bl[i], op[k])) continue;
        env = w ? VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) : HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 0x2000);
        memcpy(env, bv[i], bn[i] * sizeof(WCHAR));
        n.Buffer = k == 5 ? L"b" : k == 6 ? L"AA" : k == 7 ? L"ZZ" : L"B"; n.Length = (USHORT)(wcslen(n.Buffer) * 2); n.MaximumLength = n.Length + 2;
        val.Buffer = k == 3 ? L"a much longer value than before" : k == 4 ? L"x" : i == 2 ? L"9" : L"third"; val.Length = (USHORT)(wcslen(val.Buffer) * 2); val.MaximumLength = val.Length + 2;
        if (k == 1) var(&env, &n, NULL);
        CALL(var(&env, &n, k == 2 || k == 3 || k == 4 || k == 6 ? &val : NULL));
        for (v = env; *v && strlen(txt) < 150; v += wcslen(v) + 1) snprintf(txt + strlen(txt), 50, "%.30ls;", v);
        ROWST("block=%s", txt);
    }
    if (CASE("conf583.moved")) {        /* lines 153 to 176 in order */
        WCHAR *a = NULL, *orig = NULL, *x = NULL, *moved, *y = NULL;
        NTS s1, s2, s3;
        char first[200];
        SIZE_T sz, sx;
        int same_a, same_o;
        SetEnvironmentVariableW(L"TT583", L"one");
        mk(TRUE, &a);
        s1 = set(a, &orig);
        SetEnvironmentVariableW(L"TT583", L"two");
        s2 = set(orig, &x);
        same_a = x == a;
        snprintf(first, sizeof first, "status=%08lX,%08lX old_is_a=%d value_in_old=%ls", s1, s2, same_a, find_in(x, L"TT583="));
        s3 = set(a, &x); same_o = x == orig; del(orig);
        sz = HeapSize(GetProcessHeap(), 0, a);
        moved = HeapReAlloc(GetProcessHeap(), 0, a, sz + (1 << 20));
        CALL(set(moved, &y));
        sx = y ? HeapSize(GetProcessHeap(), 0, y) : 0;
        ROWST("lines_160_to_165: %s; then status=%08lX old_is_orig=%d block_moved=%d old_is_null=%d old_is_a_the_freed_address=%d old_is_moved=%d HeapSize_of_old_fails=%d", first, s3, same_o, moved != a, y == NULL, y == a, y == moved, sx == (SIZE_T)-1);
        NEXT_PROCESS();
    }
    if (CASE("conf583.set_the_same")) { WCHAR *a = NULL, *o = NULL, *x = NULL; mk(TRUE, &a); set(a, &o); CALL(set(a, &x)); ROWST("old_is_the_block=%d heap_block_alive=%d", x == a, HeapSize(GetProcessHeap(), 0, a) != (SIZE_T)-1); NEXT_PROCESS(); }
    if (CASE("conf583.old_null")) { WCHAR *a = NULL, *b = NULL, *o = NULL; mk(TRUE, &a); mk(TRUE, &b); set(a, &o); CALL(set(b, NULL)); ROWST("current_is_new=%d previous_block_alive=%d", ENV_AT == b, HeapSize(GetProcessHeap(), 0, a) != (SIZE_T)-1); NEXT_PROCESS(); }
    for (i = 0; i < 6; i++) {
        static const char *const n[] = { "RtlSetCurrentEnvironment.params_readonly", "RtlSetCurrentEnvironment.params_readonly.old_null", "RtlSetCurrentEnvironment.old_unreadable", "RtlSetCurrentEnvironment.old_readonly", "RtlSetEnvironmentVariable.params_readonly.same_length", "RtlSetEnvironmentVariable.params_readonly.longer" };
        WCHAR *a = NULL, *o = NULL, *before;
        BYTE *page = (BYTE *)((ULONG_PTR)&ENV_AT & ~(ULONG_PTR)0xFFF), *na = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, i == 2 ? PAGE_NOACCESS : PAGE_READONLY);
        DWORD old, x;
        LONGLONG r;
        UStr nm, val;
        if (!CASE("%s", n[i])) continue;
        SetEnvironmentVariableW(L"Q1440P", L"one");
        mk(TRUE, &a);
        before = ENV_AT;
        nm.Buffer = L"Q1440P"; nm.Length = 12; nm.MaximumLength = 14;
        val.Buffer = i == 5 ? VirtualAlloc(NULL, 0x20000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) : L"two"; if (i == 5) wmemset(val.Buffer, L'x', 0x5000);
        val.Length = (USHORT)(wcslen(val.Buffer) * 2); val.MaximumLength = val.Length + 2;
        if (i != 2 && i != 3) VirtualProtect(page, 0x1000, PAGE_READONLY, &old);
        if (i == 0) CALL(set(a, &o));
        if (i == 1) CALL(set(a, NULL));
        if (i == 2 || i == 3) CALL(set(a, (WCHAR **)na));
        if (i >= 4) CALL(var(NULL, &nm, &val));
        r = g_ret; x = g_exc;
        if (i != 2 && i != 3) VirtualProtect(page, 0x1000, PAGE_READWRITE, &old);
        g_ret = r; g_exc = x;
        ROWST("current_is_new=%d current_unchanged=%d old_set=%d value=%.12ls another_thread_sets=%s", ENV_AT == a, ENV_AT == before, o != NULL, find_in(ENV_AT, L"Q1440P="), later());
        NEXT_PROCESS();
    }
}

/* question 87: wave_956:230 */
static void grp_regsam(int arg)
{
    static const WCHAR root[] = L"Software\\Q1440sam";
    static const char *const n[] = { "new.sam_0", "new.sam_0.no_disposition", "new.volatile.sam_0", "existing.sam_0", "new.sam_MAXIMUM_ALLOWED", "new.sam_ACCESS_SYSTEM_SECURITY", "new.sam_WOW64_only", "new.sam_bad_bits", "new.two_levels.sam_0", "HKCU_itself.empty_name.sam_0" };
    static const REGSAM sam[] = { 0, 0, 0, 0, MAXIMUM_ALLOWED, ACCESS_SYSTEM_SECURITY, KEY_WOW64_64KEY, 0x0000F000 << 4, 0, 0 };
    HKEY r = NULL;
    int i;
    (void)arg;
    RegDeleteTreeW(HKEY_CURRENT_USER, root);
    RegCreateKeyExW(HKEY_CURRENT_USER, root, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &r, NULL);
    for (i = 0; i < 10; i++) {
        HKEY h = NULL, h2 = NULL;
        DWORD d = 0xDEADBEEF, v = 1;
        LONG o, s;
        LONGLONG ret;
        if (!CASE("RegCreateKeyExW.%s", n[i])) continue;
        if (i == 3) { RegCreateKeyExW(r, L"phantom", 0, NULL, 0, KEY_READ, NULL, &h2, NULL); RegCloseKey(h2); h2 = NULL; }
        CALL(RegCreateKeyExW(r, i == 8 ? L"phantom\\sub" : i == 9 ? L"" : L"phantom", 0, NULL, i == 2 ? REG_OPTION_VOLATILE : 0, sam[i], NULL, &h, i == 1 ? NULL : &d));
        ret = g_ret;
        s = h ? RegSetValueExW(h, L"v", 0, REG_DWORD, (BYTE *)&v, 4) : -1;
        o = RegOpenKeyExW(r, L"phantom", 0, KEY_READ, &h2);
        g_ret = ret;
        ROW("handle=%d disposition=%lX RegSetValueEx_through_it=%ld key_exists_afterwards=%ld", h != NULL, d, s, o);
        if (h) RegCloseKey(h);
        if (h2) RegCloseKey(h2);
        RegDeleteTreeW(r, L"phantom");
    }
    for (i = 0; i < 2; i++) {
        HKEY h = NULL;
        if (!CASE("RegOpenKeyExW.%s", i ? "sam_ACCESS_SYSTEM_SECURITY" : "sam_0")) continue;
        CALL(RegOpenKeyExW(HKEY_CURRENT_USER, root, 0, i ? ACCESS_SYSTEM_SECURITY : 0, &h));
        ROW("handle=%d", h != NULL);
    }
    RegCloseKey(r);
    RegDeleteTreeW(HKEY_CURRENT_USER, root);
}

/* wave_1274_ioctl_steam_sibs.c:478-490: NtFsControlFile itself with FSCTL_QUERY_ALLOCATED_RANGES (run 6 asked DeviceIoControl) */
static volatile LONG g_apcs;
static void WINAPI fs_apc(void *c, Iosb *io, ULONG r) { (void)c; (void)io; (void)r; InterlockedIncrement(&g_apcs); }
static void grp_fsctl(int arg)
{
    PF(NTS, (WINAPI *fc))(HANDLE, HANDLE, void *, void *, void *, ULONG, void *, ULONG, void *, ULONG) = GET(g_nt, "NtFsControlFile");
    static const char *const hn[] = { "wave_1274.port.skip_on_success", "port", "no_port", "synchronous" }, *const cn[] = { "event_and_context", "event", "context", "nothing", "apc", "after_DeviceIoControl" };
    static const DWORD len[] = { 16, 64, 32, 24, 8, 0 };
    int h, l, c, k;
    (void)arg;
    for (h = 0; h < 4; h++) for (l = 0; l < 6; l++) for (c = 0; c < 6; c++) {
        WCHAR p[MAX_PATH];
        HANDLE f, ev, port = NULL;
        OVERLAPPED ov, *po = NULL;
        BYTE block[4096], out[64];
        LONGLONG q[2] = { 0, 512 * 1024 };
        Iosb io;
        DWORD n = 0, ge, dio = 0, b = 0;
        ULONG_PTR key = 0;
        BOOL gq = 0;
        int pend, evs;
        if (c == 4 && h < 2) continue;          /* an APC on a handle with a port is an error of its own */
        if (!CASE("%s.length_%lu.%s", hn[h], len[l], cn[c])) continue;
        f = CreateFileW(path_in(p, L"ranges.bin"), GENERIC_READ | GENERIC_WRITE, 3, NULL, CREATE_ALWAYS, h == 3 ? 0 : FILE_FLAG_OVERLAPPED, NULL);
        ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        memset(block, 0x5A, sizeof block);
        for (k = 0; k < 3; k++) {
            memset(&ov, 0, sizeof ov); ov.hEvent = ev; ov.Offset = k == 2 ? 256 * 1024 : 0;
            if (!(k ? WriteFile(f, block, sizeof block, &n, &ov) : DeviceIoControl(f, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &n, &ov)) && GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(f, &ov, &n, TRUE);
        }
        if (h < 2) port = CreateIoCompletionPort(f, NULL, 0xA110, 1);
        if (h == 0) SetFileCompletionNotificationModes(f, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS);
        if (c == 5) {
            memset(&ov, 0, sizeof ov); ov.hEvent = ev; ResetEvent(ev); SetLastError(0);
            if (!DeviceIoControl(f, FSCTL_QUERY_ALLOCATED_RANGES, q, sizeof q, out, len[l], &n, &ov)) dio = GetLastError();
            if (port) { GetQueuedCompletionStatus(port, &n, &key, &po, 0); po = NULL; key = 0; }
        }
        g_apcs = 0;
        ResetEvent(ev);
        memset(out, 0x77, sizeof out);
        memset(&io, 0x55, sizeof io);
        CALL(fc(f, c == 2 || c == 3 || c == 4 ? NULL : ev, c == 4 ? (void *)fs_apc : NULL, c == 0 || c == 2 || c == 4 || c == 5 ? (void *)(ULONG_PTR)0x6101 : NULL, &io, FSCTL_QUERY_ALLOCATED_RANGES, q, sizeof q, out, len[l]));
        pend = *(volatile LONG *)&io == 0x103;
        evs = WaitForSingleObject(ev, 0) == WAIT_OBJECT_0;
        SetLastError(0);
        if (port) gq = GetQueuedCompletionStatus(port, &b, &key, &po, 20);
        ge = GetLastError();
        if (c == 4) SleepEx(0, TRUE);
        ROWST("iosb=%08lX information=%llX pending_at_first=%d event=%d packet=%s GetQueuedCompletionStatus=%d/%lu bytes=%lu apcs=%ld first_range=%d DeviceIoControl_before=%lu", *(LONG *)&io, (unsigned long long)((ULONG_PTR *)&io)[1], pend, evs, !port ? "-" : po ? "yes" : "no", gq, port ? ge : 0, b, g_apcs, out[8] != 0x77, dio);
        CloseHandle(f); CloseHandle(ev);
        if (port) CloseHandle(port);
        DeleteFileW(p);
    }
}

/* 16. wave_1419:680: this program is the service too */
#define SVC L"Q1440Service"
static SERVICE_STATUS_HANDLE g_ssh;
static HANDLE g_sstop;
static DWORD WINAPI svc_handler(DWORD c, DWORD t, void *d, void *x) { (void)t; (void)d; (void)x; if (c == SERVICE_CONTROL_STOP) SetEvent(g_sstop); return 0; }
static const SERVICE_STATUS g_st[] = {
    { SERVICE_WIN32_OWN_PROCESS, SERVICE_START_PENDING, 0, 0, 0, 7, 3000 }, { SERVICE_WIN32_OWN_PROCESS, SERVICE_START_PENDING, 0, 0, 0, 5, 3000 }, { SERVICE_WIN32_OWN_PROCESS, SERVICE_RUNNING, SERVICE_ACCEPT_STOP, 0, 0, 1419, 0 },
    { SERVICE_WIN32_OWN_PROCESS, SERVICE_RUNNING, SERVICE_ACCEPT_STOP, 0, 0, 1420, 777 }, { SERVICE_WIN32_OWN_PROCESS, SERVICE_PAUSED, SERVICE_ACCEPT_STOP, 5, 6, 1421, 778 }, { SERVICE_WIN32_OWN_PROCESS, SERVICE_STOP_PENDING, 0, 0, 0, 9, 1000 }, { SERVICE_WIN32_OWN_PROCESS, SERVICE_STOPPED, 0, 0, 0, 11, 12 } };
static void WINAPI svc_main(DWORD c, WCHAR **v)
{
    int i;
    (void)c; (void)v;
    g_sstop = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_ssh = RegisterServiceCtrlHandlerExW(SVC, svc_handler, NULL);
    for (i = 0; i < 7; i++) { SERVICE_STATUS s = g_st[i]; SetServiceStatus(g_ssh, &s); if (i < 6) Sleep(700); }
}
static void grp_service(int arg)
{
    static const char *const n[] = { "START_PENDING.7", "START_PENDING.5", "RUNNING.1419", "RUNNING.1420.hint_777", "PAUSED.1421", "STOP_PENDING.9", "STOPPED.11" };
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS), s;
    WCHAR me[MAX_PATH], cmd[MAX_PATH + 20];
    DWORD t0;
    int i;
    (void)arg;
    GetModuleFileNameW(NULL, me, MAX_PATH);
    _snwprintf(cmd, MAX_PATH + 20, L"\"%ls\" svc", me);
    s = CreateServiceW(m, SVC, SVC, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);
    INFO("setup", "created=%d started=%d error=%lu", s != NULL, s && StartServiceW(s, 0, NULL), GetLastError());
    t0 = GetTickCount();
    for (i = 0; i < 7; i++) {       /* the service holds every status for 700 ms */
        SERVICE_STATUS q;
        SERVICE_STATUS_PROCESS x;
        DWORD need;
        if (!CASE("%s", n[i])) continue;
        memset(&q, 0, sizeof q);
        memset(&x, 0, sizeof x);
        while (GetTickCount() - t0 < 12000 && QueryServiceStatus(s, &q) && !(q.dwCurrentState == g_st[i].dwCurrentState && GetTickCount() - t0 > (DWORD)(i * 700 + 200))) Sleep(20);
        if (i == 1 || i == 3) Sleep(250);
        CALL(QueryServiceStatus(s, &q));
        QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO, (BYTE *)&x, sizeof x, &need);
        ROW("state=%lu accepted=%lX exit=%lu,%lu checkpoint=%lu hint=%lu Ex: checkpoint=%lu hint=%lu", q.dwCurrentState, q.dwControlsAccepted, q.dwWin32ExitCode, q.dwServiceSpecificExitCode, q.dwCheckPoint, q.dwWaitHint, x.dwCheckPoint, x.dwWaitHint);
    }
    if (s) DeleteService(s);
    for (i = 0; i < 6; i++) {       /* question 89: display names that are there already */
        static const char *const dn[] = { "display_name_of_another_service", "display_name_of_another_service.other_case", "display_name_is_a_service_name", "service_name_is_a_display_name", "same_service_name", "ChangeServiceConfig.display_name_of_another" };
        SC_HANDLE a, b = NULL;
        LONGLONG r;
        DWORD e;
        if (!CASE("CreateServiceW.%s", dn[i])) continue;
        a = CreateServiceW(m, L"Q1440SvcA", L"Q1440 Display A", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);
        if (i == 5) { b = CreateServiceW(m, L"Q1440SvcB", L"Q1440 Display B", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);
            CALL(ChangeServiceConfigW(b, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, L"Q1440 Display A")); }
        else CALL((b = CreateServiceW(m, i == 3 ? L"Q1440 Display A" : i == 4 ? L"Q1440SvcA" : L"Q1440SvcB", i == 0 ? L"Q1440 Display A" : i == 1 ? L"q1440 DISPLAY a" : i == 2 ? L"Q1440SvcA" : L"Q1440 Display C", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL)) != NULL);
        r = g_ret; e = g_err;
        if (b) { DeleteService(b); CloseServiceHandle(b); }
        if (a) { DeleteService(a); CloseServiceHandle(a); }
        g_ret = r; g_err = e;
        ROW("first_service=%d", a != NULL);
    }
}

static const Group groups[] = {
    { "kern_env", grp_env, 0, 0, 5000 },
    { "procnum", grp_procnum, 0, 0, 5000 },
    { "ntcontinue", grp_ntcontinue, 0, 0, 5000 },
    { "pbi", grp_pbi, 0, 0, 5000 },
    { "heap", grp_heap, 0, 0, 5000 },
    { "fls", grp_fls, 0, 0, 10000 },
    { "mount", grp_mount, 0, 0, 8000 },
    { "iocp", grp_iocp, 0, 0, 10000 },
    { "qip", grp_qip, 0, 0, 8000 },
    { "gqcs", grp_gqcs, 0, 0, 10000 },
    { "pipedir", grp_pipedir, 0, 0, 5000 },
    { "reparse", grp_reparse, 0, 0, 8000 },
    { "slashes", grp_slashes, 0, 0, 5000 },
    { "env2", grp_env2, 0, 0, 25000 },
    { "regsam", grp_regsam, 0, 0, 5000 },
    { "fsctl", grp_fsctl, 0, 0, 10000 },
    { "service", grp_service, 0, 0, 16000 },
};
int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "svc")) {
        SERVICE_TABLE_ENTRYW t[] = { { SVC, svc_main }, { NULL, NULL } };
        return !StartServiceCtrlDispatcherW(t);
    }
    return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440kern");
}
