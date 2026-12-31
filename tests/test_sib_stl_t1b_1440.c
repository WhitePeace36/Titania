/*
 * Focused dual-arch regression test for w1440-sib-stl-t1b:
 * Exercises every Tier 1 Part B core-runtime locked-STL guarded path across:
 *   dbghelp, fiber, kernel32_nls_cal_ext, kernel32_p3_ext, loader,
 *   ntdll_trace_ext, perflib, pipe, powrprof, process_env, registry,
 *   rstrtmgr, security, spawn, tdh, threadpool, wevtapi, winsqlite3.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

/* 1. Fiber: thread exit after borrowing a CreateFiber stack (intrusive to_unmap list) */
static LPVOID g_fiber_main_f;
static LPVOID g_fiber_worker_f;
static volatile LONG g_fiber_ran;

static VOID WINAPI fiber_proc(LPVOID param)
{
    (void)param;
    InterlockedIncrement(&g_fiber_ran);
    /* Convert this borrowed fiber stack into the thread's own stack and exit thread directly:
     * exercises fiber.cpp tt_fiber_thread_exit intrusive to_unmap teardown without heap allocs. */
    ConvertFiberToThread();
    ExitThread(0);
}

static DWORD WINAPI fiber_thread_proc(LPVOID param)
{
    (void)param;
    g_fiber_main_f = ConvertThreadToFiber(NULL);
    if (!g_fiber_main_f) return 1;
    g_fiber_worker_f = CreateFiber(0, fiber_proc, NULL);
    if (!g_fiber_worker_f) { ConvertFiberToThread(); return 2; }
    SwitchToFiber(g_fiber_worker_f);
    return 0;
}

static void test_fiber(void)
{
    HANDLE th = CreateThread(NULL, 0, fiber_thread_proc, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread fiber failed");
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "fiber thread wait failed");
        CloseHandle(th);
    }
    CHECK(g_fiber_ran == 1, "fiber_proc did not run");
}

/* 2. kernel32_nls_cal_ext: Alternate computer names */
static void test_alt_comp_names(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef DWORD (WINAPI *add_fn)(LPCWSTR, ULONG);
    typedef DWORD (WINAPI *rem_fn)(LPCWSTR, ULONG);
    typedef DWORD (WINAPI *enum_fn)(int, ULONG, LPWSTR, LPDWORD);
    add_fn pAdd = (add_fn)GetProcAddress(k32, "AddLocalAlternateComputerNameW");
    rem_fn pRem = (rem_fn)GetProcAddress(k32, "RemoveLocalAlternateComputerNameW");
    enum_fn pEnum = (enum_fn)GetProcAddress(k32, "EnumerateLocalComputerNamesW");
    if (!pAdd || !pRem || !pEnum) return;

    DWORD r = pAdd(L"titania-sib-t1b.local", 0);
    CHECK(r == ERROR_SUCCESS || r == ERROR_ALREADY_EXISTS, "AddLocalAlternateComputerNameW err=%lu", (unsigned long)r);
    DWORD n = 0;
    r = pEnum(2 /* All */, 0, NULL, &n);
    CHECK(r == ERROR_MORE_DATA && n > 2, "EnumerateLocalComputerNamesW size err=%lu n=%lu", (unsigned long)r, (unsigned long)n);
    if (n > 0 && n < 8192) {
        WCHAR *buf = (WCHAR *)calloc(n + 1, sizeof(WCHAR));
        if (buf) {
            r = pEnum(2, 0, buf, &n);
            CHECK(r == ERROR_SUCCESS, "EnumerateLocalComputerNamesW fill err=%lu", (unsigned long)r);
            free(buf);
        }
    }
    r = pRem(L"titania-sib-t1b.local", 0);
    CHECK(r == ERROR_SUCCESS, "RemoveLocalAlternateComputerNameW err=%lu", (unsigned long)r);
}

/* 3. kernel32_p3_ext: SetVolumeLabelW, CreateMailslotW + GetKernelObjectSecurity, MapLS/MapSL/UnMapLS */
static void test_k32_p3(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(SetVolumeLabelW(L"C:\\", L"TITANIA_T1B") != 0, "SetVolumeLabelW failed gle=%lu", (unsigned long)GetLastError());

    HANDLE ms = CreateMailslotW(L"\\\\.\\mailslot\\titania_sib_t1b_slot", 0, 0, NULL);
    CHECK(ms != INVALID_HANDLE_VALUE, "CreateMailslotW failed gle=%lu", (unsigned long)GetLastError());
    if (ms != INVALID_HANDLE_VALUE) {
        BYTE sd[256];
        DWORD need = 0;
        GetKernelObjectSecurity(ms, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION, sd, sizeof(sd), &need);
        CloseHandle(ms);
    }

    typedef DWORD (WINAPI *map_ls_fn)(void *);
    typedef void *(WINAPI *map_sl_fn)(DWORD);
    typedef void (WINAPI *unmap_ls_fn)(DWORD);
    map_ls_fn pMapLS = (map_ls_fn)GetProcAddress(k32, "MapLS");
    map_sl_fn pMapSL = (map_sl_fn)GetProcAddress(k32, "MapSL");
    unmap_ls_fn pUnMapLS = (unmap_ls_fn)GetProcAddress(k32, "UnMapLS");
    if (pMapLS && pMapSL && pUnMapLS) {
        int dummy = 42;
        DWORD sel = pMapLS(&dummy);
        CHECK(sel != 0, "MapLS failed");
        CHECK(pMapSL(sel) == &dummy, "MapSL mismatch");
        pUnMapLS(sel);
    }
}

/* 4. Pipe: overlapped read/write, 0-byte message write, DisconnectNamedPipe + CloseHandle PipeDoneList */
static void test_pipe(void)
{
    const WCHAR *pname = L"\\\\.\\pipe\\titania_sib_t1b_pipe";
    HANDLE srv = CreateNamedPipeW(
        pname,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
        2, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW failed gle=%lu", (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    OVERLAPPED ovc = { 0 };
    ovc.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL cc = ConnectNamedPipe(srv, &ovc);
    DWORD cg = GetLastError();
    CHECK(cc || cg == ERROR_IO_PENDING || cg == ERROR_PIPE_CONNECTED, "ConnectNamedPipe gle=%lu", (unsigned long)cg);

    HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe failed gle=%lu", (unsigned long)GetLastError());
    if (cli != INVALID_HANDLE_VALUE) {
        if (!cc && cg == ERROR_IO_PENDING) WaitForSingleObject(ovc.hEvent, 3000);

        /* Queue two overlapped reads on server, then write 0-byte message + payload from client */
        OVERLAPPED ovr1 = { 0 }, ovr2 = { 0 }, ovw = { 0 };
        ovr1.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        ovr2.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        ovw.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        char rbuf1[32] = { 0 }, rbuf2[32] = { 0 };
        DWORD got1 = 0, got2 = 0, wr = 0;

        ReadFile(srv, rbuf1, sizeof(rbuf1), &got1, &ovr1);
        ReadFile(srv, rbuf2, sizeof(rbuf2), &got2, &ovr2);

        /* 0-byte message satisfies first queued read, payload satisfies second */
        WriteFile(cli, "", 0, &wr, &ovw);
        GetOverlappedResult(cli, &ovw, &wr, TRUE);
        CHECK(GetOverlappedResult(srv, &ovr1, &got1, TRUE) && got1 == 0, "0-byte msg read failed got1=%lu", (unsigned long)got1);

        ResetEvent(ovw.hEvent);
        WriteFile(cli, "hello", 5, &wr, &ovw);
        GetOverlappedResult(cli, &ovw, &wr, TRUE);
        CHECK(GetOverlappedResult(srv, &ovr2, &got2, TRUE) && got2 == 5 && memcmp(rbuf2, "hello", 5) == 0, "payload read failed");

        /* Queue an outstanding read and tear down via DisconnectNamedPipe (exercises conn_fail_dir_locked + PipeDoneList) */
        OVERLAPPED ovr3 = { 0 };
        ovr3.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        ReadFile(srv, rbuf1, sizeof(rbuf1), &got1, &ovr3);
        CHECK(DisconnectNamedPipe(srv) != 0, "DisconnectNamedPipe failed");
        CHECK(!GetOverlappedResult(srv, &ovr3, &got1, TRUE), "pending read after disconnect should fail");

        CloseHandle(ovr1.hEvent);
        CloseHandle(ovr2.hEvent);
        CloseHandle(ovr3.hEvent);
        CloseHandle(ovw.hEvent);
        CloseHandle(cli);
    }
    CloseHandle(ovc.hEvent);
    CloseHandle(srv);
}

/* 5. PowrProf: EnumPwrSchemes, PowerEnumerate, PowerDuplicateScheme/Delete, PowerRegisterEnvironmentalMonitor */
static int g_pwr_schemes_seen;
static BOOLEAN CALLBACK pwr_enum_cb(UINT idx, DWORD nlen, LPWSTR name, DWORD dlen, LPWSTR desc, LPVOID pol, LPARAM lp)
{
    (void)idx; (void)nlen; (void)name; (void)dlen; (void)desc; (void)pol; (void)lp;
    g_pwr_schemes_seen++;
    return TRUE;
}

static void test_powrprof(void)
{
    HMODULE pp = LoadLibraryA("powrprof.dll");
    CHECK(pp != NULL, "LoadLibrary powrprof failed");
    if (!pp) return;

    typedef BOOLEAN (WINAPI *enum_legacy_fn)(BOOLEAN (CALLBACK *)(UINT, DWORD, LPWSTR, DWORD, LPWSTR, LPVOID, LPARAM), LPARAM);
    typedef DWORD (WINAPI *enum_fn)(HKEY, const GUID *, const GUID *, DWORD, ULONG, UCHAR *, DWORD *);
    typedef DWORD (WINAPI *dup_fn)(HKEY, const GUID *, GUID **);
    typedef DWORD (WINAPI *del_fn)(HKEY, const GUID *);
    typedef DWORD (WINAPI *reg_env_fn)(const void *, HANDLE *);
    typedef DWORD (WINAPI *cls_env_fn)(HANDLE);

    enum_legacy_fn pEnumLegacy = (enum_legacy_fn)GetProcAddress(pp, "EnumPwrSchemes");
    enum_fn pEnum = (enum_fn)GetProcAddress(pp, "PowerEnumerate");
    dup_fn pDup = (dup_fn)GetProcAddress(pp, "PowerDuplicateScheme");
    del_fn pDel = (del_fn)GetProcAddress(pp, "PowerDeleteScheme");
    reg_env_fn pRegEnv = (reg_env_fn)GetProcAddress(pp, "PowerRegisterEnvironmentalMonitor");
    cls_env_fn pClsEnv = (cls_env_fn)GetProcAddress(pp, "PowerCloseEnvironmentalMonitor");

    if (pEnumLegacy) {
        g_pwr_schemes_seen = 0;
        CHECK(pEnumLegacy(pwr_enum_cb, 0) != 0, "EnumPwrSchemes failed");
        CHECK(g_pwr_schemes_seen >= 3, "EnumPwrSchemes saw %d < 3", g_pwr_schemes_seen);
    }
    if (pEnum && pDup && pDel) {
        GUID g0 = { 0 };
        DWORD sz = sizeof(g0);
        CHECK(pEnum(NULL, NULL, NULL, 16 /* ACCESS_SCHEME */, 0, (UCHAR *)&g0, &sz) == ERROR_SUCCESS, "PowerEnumerate failed");
        GUID *dup = NULL;
        DWORD dr = pDup(NULL, &g0, &dup);
        CHECK(dr == ERROR_SUCCESS && dup != NULL, "PowerDuplicateScheme failed dr=%lu", (unsigned long)dr);
        if (dup) {
            CHECK(pDel(NULL, dup) == ERROR_SUCCESS, "PowerDeleteScheme failed");
            LocalFree(dup);
        }
    }
    if (pRegEnv && pClsEnv) {
        DWORD params = 1;
        HANDLE eh = NULL;
        CHECK(pRegEnv(&params, &eh) == ERROR_SUCCESS && eh != NULL, "PowerRegisterEnvironmentalMonitor failed");
        if (eh) CHECK(pClsEnv(eh) == ERROR_SUCCESS, "PowerCloseEnvironmentalMonitor failed");
    }
    FreeLibrary(pp);
}

/* 6. Restart Manager: RmStartSession / RmAddFilter / RmRemoveFilter / RmEndSession */
static void test_rstrtmgr(void)
{
    HMODULE rm = LoadLibraryA("rstrtmgr.dll");
    CHECK(rm != NULL, "LoadLibrary rstrtmgr failed");
    if (!rm) return;

    typedef DWORD (WINAPI *start_fn)(DWORD *, DWORD, WCHAR *);
    typedef DWORD (WINAPI *addf_fn)(DWORD, LPCWSTR, const void *, LPCWSTR, DWORD);
    typedef DWORD (WINAPI *remf_fn)(DWORD, LPCWSTR, const void *, LPCWSTR);
    typedef DWORD (WINAPI *end_fn)(DWORD);

    start_fn pStart = (start_fn)GetProcAddress(rm, "RmStartSession");
    addf_fn pAddF = (addf_fn)GetProcAddress(rm, "RmAddFilter");
    remf_fn pRemF = (remf_fn)GetProcAddress(rm, "RmRemoveFilter");
    end_fn pEnd = (end_fn)GetProcAddress(rm, "RmEndSession");
    CHECK(pStart && pAddF && pRemF && pEnd, "rstrtmgr exports missing");
    if (pStart && pAddF && pRemF && pEnd) {
        DWORD sess = 0;
        WCHAR key[64] = { 0 };
        CHECK(pStart(&sess, 0, key) == ERROR_SUCCESS, "RmStartSession failed");
        CHECK(pAddF(sess, L"C:\\test_t1b.exe", NULL, NULL, 1 /* RmNoShutdown */) == ERROR_SUCCESS, "RmAddFilter failed");
        CHECK(pRemF(sess, L"C:\\test_t1b.exe", NULL, NULL) == ERROR_SUCCESS, "RmRemoveFilter failed");
        CHECK(pEnd(sess) == ERROR_SUCCESS, "RmEndSession failed");
    }
    FreeLibrary(rm);
}

/* 7. Security: DuplicateTokenEx, CreateRestrictedToken, GetTokenInformation(GroupsAndPrivileges/AccessInformation/Capabilities) */
static void test_security(void)
{
    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &tok) != 0, "OpenProcessToken failed");
    if (!tok) return;

    HANDLE dup = NULL;
    CHECK(DuplicateTokenEx(tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &dup) != 0 && dup != NULL, "DuplicateTokenEx failed");
    if (dup) {
        DWORD classes[3] = { 13 /* TokenGroupsAndPrivileges */, 22 /* TokenAccessInformation */, 30 /* TokenCapabilities */ };
        for (int i = 0; i < 3; i++) {
            DWORD need = 0;
            GetTokenInformation(dup, (TOKEN_INFORMATION_CLASS)classes[i], NULL, 0, &need);
            CHECK(need > 0, "GetTokenInformation(%lu) size=0 gle=%lu", (unsigned long)classes[i], (unsigned long)GetLastError());
            if (need > 0 && need < 65536) {
                void *buf = calloc(1, need);
                if (buf) {
                    CHECK(GetTokenInformation(dup, (TOKEN_INFORMATION_CLASS)classes[i], buf, need, &need) != 0,
                          "GetTokenInformation(%lu) fill failed gle=%lu", (unsigned long)classes[i], (unsigned long)GetLastError());
                    free(buf);
                }
            }
        }
        CloseHandle(dup);
    }
    CloseHandle(tok);
}

/* 8. Spawn: Nested Job objects (job_plan_assign_locked, job_put_self_locked, job_sweep) */
static void test_spawn_jobs(void)
{
    HANDLE j1 = CreateJobObjectW(NULL, NULL);
    HANDLE j2 = CreateJobObjectW(NULL, NULL);
    CHECK(j1 != NULL && j2 != NULL, "CreateJobObjectW failed");
    if (j1 && j2) {
        CHECK(AssignProcessToJobObject(j1, GetCurrentProcess()) != 0, "AssignProcessToJobObject j1 failed gle=%lu", (unsigned long)GetLastError());
        CHECK(AssignProcessToJobObject(j2, GetCurrentProcess()) != 0, "AssignProcessToJobObject j2 failed gle=%lu", (unsigned long)GetLastError());
        BOOL in1 = FALSE, in2 = FALSE;
        CHECK(IsProcessInJob(GetCurrentProcess(), j1, &in1) && in1, "IsProcessInJob j1 false");
        CHECK(IsProcessInJob(GetCurrentProcess(), j2, &in2) && in2, "IsProcessInJob j2 false");
    }
    if (j2) CloseHandle(j2);
    if (j1) CloseHandle(j1);
}

/* 9. TDH: TdhOpenDecodingHandle / TdhSetDecodingParameter / TdhGetDecodingParameter / TdhCloseDecodingHandle */
static void test_tdh(void)
{
    HMODULE tdh = LoadLibraryA("tdh.dll");
    CHECK(tdh != NULL, "LoadLibrary tdh failed");
    if (!tdh) return;

    struct tdh_ctx_param { ULONGLONG val; DWORD type; DWORD size; };
    typedef ULONG (WINAPI *open_fn)(HANDLE *);
    typedef ULONG (WINAPI *set_fn)(HANDLE, const struct tdh_ctx_param *);
    typedef ULONG (WINAPI *get_fn)(HANDLE, struct tdh_ctx_param *);
    typedef ULONG (WINAPI *close_fn)(HANDLE);

    open_fn pOpen = (open_fn)GetProcAddress(tdh, "TdhOpenDecodingHandle");
    set_fn pSet = (set_fn)GetProcAddress(tdh, "TdhSetDecodingParameter");
    get_fn pGet = (get_fn)GetProcAddress(tdh, "TdhGetDecodingParameter");
    close_fn pClose = (close_fn)GetProcAddress(tdh, "TdhCloseDecodingHandle");
    if (pOpen && pSet && pGet && pClose) {
        HANDLE dh = NULL;
        CHECK(pOpen(&dh) == ERROR_SUCCESS && dh != NULL, "TdhOpenDecodingHandle failed");
        if (dh) {
            struct tdh_ctx_param p = { 0x12345678ULL, 1, 8 }, q = { 0, 1, 0 };
            CHECK(pSet(dh, &p) == ERROR_SUCCESS, "TdhSetDecodingParameter failed");
            CHECK(pGet(dh, &q) == ERROR_SUCCESS && q.val == 0x12345678ULL && q.size == 8, "TdhGetDecodingParameter mismatch");
            CHECK(pClose(dh) == ERROR_SUCCESS, "TdhCloseDecodingHandle failed");
        }
    }
    FreeLibrary(tdh);
}

/* 10. Threadpool: CreateThreadpool / CloseThreadpool + DeleteTimerQueueEx with multiple timers */
static VOID CALLBACK dummy_timer_cb(PVOID param, BOOLEAN fired)
{
    (void)param; (void)fired;
}

static void test_threadpool(void)
{
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "CreateThreadpool failed");
    if (pool) CloseThreadpool(pool);

    HANDLE tq = CreateTimerQueue();
    CHECK(tq != NULL, "CreateTimerQueue failed");
    if (tq) {
        HANDLE t1 = NULL, t2 = NULL, t3 = NULL;
        CHECK(CreateTimerQueueTimer(&t1, tq, dummy_timer_cb, NULL, 60000, 0, WT_EXECUTEDEFAULT) != 0, "CreateTimerQueueTimer 1 failed");
        CHECK(CreateTimerQueueTimer(&t2, tq, dummy_timer_cb, NULL, 60000, 0, WT_EXECUTEINTIMERTHREAD) != 0, "CreateTimerQueueTimer 2 failed");
        CHECK(CreateTimerQueueTimer(&t3, tq, dummy_timer_cb, NULL, 60000, 0, WT_EXECUTEDEFAULT) != 0, "CreateTimerQueueTimer 3 failed");
        CHECK(DeleteTimerQueueEx(tq, INVALID_HANDLE_VALUE) != 0, "DeleteTimerQueueEx failed gle=%lu", (unsigned long)GetLastError());
    }
}

/* 11. DbgHelp: SymInitialize, SymAddSymbol, SymEnumSymbols, SymEnumSymbolsForAddr, SymEnumerateModules64, SymEnumProcesses, MapDebugInformation */
static int g_sym_hits;
static BOOL CALLBACK sym_enum_cb(void *si, ULONG sz, void *ctx)
{
    (void)si; (void)sz; (void)ctx;
    g_sym_hits++;
    return TRUE;
}
static BOOL CALLBACK mod_enum_cb(const char *name, DWORD64 base, void *ctx)
{
    (void)name; (void)base; (void)ctx;
    g_sym_hits++;
    return TRUE;
}
static BOOL CALLBACK proc_enum_cb(HANDLE h, void *ctx)
{
    (void)h; (void)ctx;
    g_sym_hits++;
    return TRUE;
}

static void test_dbghelp(void)
{
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    CHECK(dh != NULL, "LoadLibrary dbghelp failed");
    if (!dh) return;

    typedef BOOL (WINAPI *init_fn)(HANDLE, const char *, BOOL);
    typedef BOOL (WINAPI *clean_fn)(HANDLE);
    typedef DWORD64 (WINAPI *load_fn)(HANDLE, HANDLE, const char *, const char *, DWORD64, DWORD, void *, DWORD);
    typedef BOOL (WINAPI *add_fn)(HANDLE, ULONG64, const char *, DWORD64, DWORD, DWORD);
    typedef BOOL (WINAPI *enum_fn)(HANDLE, ULONG64, const char *, BOOL (CALLBACK *)(void *, ULONG, void *), void *);
    typedef BOOL (WINAPI *efaddr_fn)(HANDLE, DWORD64, BOOL (CALLBACK *)(void *, ULONG, void *), void *);
    typedef BOOL (WINAPI *emod_fn)(HANDLE, BOOL (CALLBACK *)(const char *, DWORD64, void *), void *);
    typedef BOOL (WINAPI *eproc_fn)(BOOL (CALLBACK *)(HANDLE, void *), void *);
    typedef void *(WINAPI *mapdbg_fn)(HANDLE, const char *, const char *, ULONG);
    typedef BOOL (WINAPI *unmapdbg_fn)(void *);

    init_fn pInit = (init_fn)GetProcAddress(dh, "SymInitialize");
    clean_fn pClean = (clean_fn)GetProcAddress(dh, "SymCleanup");
    load_fn pLoad = (load_fn)GetProcAddress(dh, "SymLoadModuleEx");
    add_fn pAdd = (add_fn)GetProcAddress(dh, "SymAddSymbol");
    enum_fn pEnum = (enum_fn)GetProcAddress(dh, "SymEnumSymbols");
    efaddr_fn pEfAddr = (efaddr_fn)GetProcAddress(dh, "SymEnumSymbolsForAddr");
    emod_fn pEMod = (emod_fn)GetProcAddress(dh, "SymEnumerateModules64");
    eproc_fn pEProc = (eproc_fn)GetProcAddress(dh, "SymEnumProcesses");
    mapdbg_fn pMapDbg = (mapdbg_fn)GetProcAddress(dh, "MapDebugInformation");
    unmapdbg_fn pUnmapDbg = (unmapdbg_fn)GetProcAddress(dh, "UnmapDebugInformation");

    HANDLE hp = (HANDLE)(uintptr_t)0x51B71B;
    CHECK(pInit && pInit(hp, "C:\\symbols", FALSE) != 0, "SymInitialize failed");
    if (pLoad && pAdd && pEnum && pEfAddr && pEMod && pEProc) {
        DWORD64 base = pLoad(hp, NULL, "fake_t1b.dll", "fake_t1b", 0x10000000ULL, 0x10000, NULL, 1 /* SLMFLAG_VIRTUAL */);
        CHECK(base == 0x10000000ULL, "SymLoadModuleEx failed base=%llx", (unsigned long long)base);
        CHECK(pAdd(hp, base, "TestT1bSym", base + 0x100, 0x40, 0) != 0, "SymAddSymbol failed");

        g_sym_hits = 0;
        CHECK(pEnum(hp, base, "*", sym_enum_cb, NULL) != 0 && g_sym_hits >= 1, "SymEnumSymbols failed hits=%d", g_sym_hits);
        g_sym_hits = 0;
        CHECK(pEfAddr(hp, base + 0x100, sym_enum_cb, NULL) != 0 && g_sym_hits >= 1, "SymEnumSymbolsForAddr failed hits=%d", g_sym_hits);
        g_sym_hits = 0;
        CHECK(pEMod(hp, mod_enum_cb, NULL) != 0 && g_sym_hits >= 1, "SymEnumerateModules64 failed hits=%d", g_sym_hits);
        g_sym_hits = 0;
        CHECK(pEProc(proc_enum_cb, NULL) != 0 && g_sym_hits >= 1, "SymEnumProcesses failed hits=%d", g_sym_hits);
    }
    if (pMapDbg && pUnmapDbg) {
        void *di = pMapDbg(NULL, "nonexistent_t1b.dll", NULL, 0);
        if (di) CHECK(pUnmapDbg(di) != 0, "UnmapDebugInformation failed");
    }
    if (pClean) CHECK(pClean(hp) != 0, "SymCleanup failed");
    FreeLibrary(dh);
}

/* 12. Perflib: PerfEnumerateCounterSet */
static void test_perflib(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    if (!adv) return;
    typedef ULONG (WINAPI *enum_cs_fn)(LPCWSTR, GUID *, DWORD, DWORD *);
    enum_cs_fn pEnum = (enum_cs_fn)GetProcAddress(adv, "PerfEnumerateCounterSet");
    if (pEnum) {
        DWORD actual = 0;
        ULONG r = pEnum(NULL, NULL, 0, &actual);
        CHECK(r == ERROR_SUCCESS || r == ERROR_NOT_ENOUGH_MEMORY || r == ERROR_INSUFFICIENT_BUFFER,
              "PerfEnumerateCounterSet unexpected r=%lu", (unsigned long)r);
    }
    FreeLibrary(adv);
}

/* 13. Wevtapi: EvtCreateRenderContext / EvtClose (alloc_handle) */
static void test_wevtapi(void)
{
    HMODULE we = LoadLibraryA("wevtapi.dll");
    if (!we) return;
    typedef HANDLE (WINAPI *crc_fn)(DWORD, LPCWSTR *, DWORD);
    typedef BOOL (WINAPI *cls_fn)(HANDLE);
    crc_fn pCrc = (crc_fn)GetProcAddress(we, "EvtCreateRenderContext");
    cls_fn pCls = (cls_fn)GetProcAddress(we, "EvtClose");
    if (pCrc && pCls) {
        HANDLE h = pCrc(0, NULL, 1 /* EvtRenderContextSystem */);
        CHECK(h != NULL, "EvtCreateRenderContext failed gle=%lu", (unsigned long)GetLastError());
        if (h) CHECK(pCls(h) != 0, "EvtClose failed");
    }
    FreeLibrary(we);
}

/* 14. Winsqlite3: sqlite3_open + sqlite3_busy_handler (get_or_create_db_hooks -> sh.map.emplace) + sqlite3_close */
static int WINAPI busy_cb(void *ctx, int count)
{
    (void)ctx; (void)count;
    return 0;
}

static void test_winsqlite3(void)
{
    HMODULE sq = LoadLibraryA("winsqlite3.dll");
    if (!sq) return;
    typedef int (WINAPI *open_fn)(const char *, void **);
    typedef int (WINAPI *busy_fn)(void *, int (WINAPI *)(void *, int), void *);
    typedef int (WINAPI *close_fn)(void *);
    open_fn pOpen = (open_fn)GetProcAddress(sq, "sqlite3_open");
    busy_fn pBusy = (busy_fn)GetProcAddress(sq, "sqlite3_busy_handler");
    close_fn pClose = (close_fn)GetProcAddress(sq, "sqlite3_close");
    if (pOpen && pBusy && pClose) {
        void *db = NULL;
        if (pOpen(":memory:", &db) == 0 && db) {
            CHECK(pBusy(db, busy_cb, NULL) == 0, "sqlite3_busy_handler failed");
            CHECK(pClose(db) == 0, "sqlite3_close failed");
        }
    }
    FreeLibrary(sq);
}

/* 15. Registry Fonts seeding off-lock formatting path */
static void test_registry_fonts(void)
{
    HKEY hk = NULL;
    LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Fonts", 0, KEY_READ, &hk);
    CHECK(r == ERROR_SUCCESS || r == ERROR_FILE_NOT_FOUND, "RegOpenKeyExW Fonts unexpected r=%ld", (long)r);
    if (hk) RegCloseKey(hk);
}

int main(void)
{
    test_fiber();
    test_alt_comp_names();
    test_k32_p3();
    test_pipe();
    test_powrprof();
    test_rstrtmgr();
    test_security();
    test_spawn_jobs();
    test_tdh();
    test_threadpool();
    test_dbghelp();
    test_perflib();
    test_wevtapi();
    test_winsqlite3();
    test_registry_fonts();

    if (g_fails != 0) {
        printf("TEST_SIB_STL_T1B_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_STL_T1B_1440 OK\n");
    return 0;
}
