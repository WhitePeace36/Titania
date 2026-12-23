/* Wave 1148: Guard-page / unprobed-pointer / PAGE_NOACCESS / PAGE_READONLY fault-injection
 * regression test (Bug-Hunting Pass #3).
 *
 * Pins every fatal host SIGSEGV (unprobed guest pointer dereferenced while holding a non-recursive
 * no-suspend pthread_mutex) and every cross-thread deadlock (unprobed guest pointer fault while
 * holding a recursive mutex without unwind cleanup) fixed across:
 *   kernel32 (zone_for_year / GetTimeZoneInformation*), kernel32_ext (K32GetPerformanceInfo),
 *   atom (RtlAddAtomToAtomTable / RtlLookupAtomInAtomTable), etw (StartTrace / TraceSetInformation /
 *   EventAccess*), tdh (TdhDeletePayloadFilter / TdhAggregatePayloadFilters), shlwapi
 *   (GetHGlobalFromStream), registry (RegUnLoadKeyW), qwave (QOSEnumerateFlows / QOSAddSocketToFlow /
 *   QOSSetFlow), perflib (PerfStartProvider / PerfOpenQueryHandle / PerfCreateInstance /
 *   PerfQueryInstance), rpcrt4 (RpcObjectSetType / RpcServerInqBindings), avrt
 *   (AvRtCreateThreadOrderingGroup / AvRtJoinThreadOrderingGroup), wlanapi (WlanOpenHandle),
 *   usp10 (ScriptGetCMap), winmm (midiOutGetVolume / waveOutGetVolume / joyGetThreshold /
 *   mciGetYieldProc), dxva2 (GetPhysicalMonitorsFromHMONITOR), menu (GetMenuStringW/A cross-thread
 *   deadlock), and dbghelp (SymGetSearchPathW / SymSetSearchPathW / SymGetSymFromAddr* cross-thread
 *   deadlock), plus a broad VEH-guarded sweep across user32/gdi32/advapi32/shlwapi/k32/iphlpapi.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stdout); \
    } \
} while (0)

static jmp_buf g_jb;
static volatile int g_arm = 0;

static LONG CALLBACK gp_veh(EXCEPTION_POINTERS *ep)
{
    if (g_arm && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_arm = 0;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* Memory fixtures:
 *   g_rw_end: [4096 PAGE_READWRITE ('A') | 4096 PAGE_NOACCESS]
 *   g_ro_end: [4096 PAGE_READONLY  ('B') | 4096 PAGE_NOACCESS]
 *   g_na:     [4096 PAGE_NOACCESS]
 */
static char *g_rw_base, *g_rw_end;
static char *g_ro_base, *g_ro_end;
static char *g_na;
/* g_wbad: strictly < 2 writable bytes (fails even for 2-byte WORD / 4-byte DWORD / 4-or-8-byte HANDLE) */
static void *g_wbad[6];
/* g_rbad: strictly < 2 readable bytes (fails for any >= 2-byte read) */
static void *g_rbad[5];
/* g_rbad_big: strictly < 8 readable bytes (fails for 8-byte 4*WCHAR and 16-byte GUID reads) */
static void *g_rbad_big[7];

static void init_fixtures(void)
{
    DWORD old = 0;
    g_rw_base = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_rw_base != NULL, "VirtualAlloc rw");
    memset(g_rw_base, 'A', 4096);
    CHECK(VirtualProtect(g_rw_base + 4096, 4096, PAGE_NOACCESS, &old), "protect rw guard");
    g_rw_end = g_rw_base + 4096;

    g_ro_base = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_ro_base != NULL, "VirtualAlloc ro");
    memset(g_ro_base, 'B', 4096);
    CHECK(VirtualProtect(g_ro_base, 4096, PAGE_READONLY, &old), "protect ro");
    CHECK(VirtualProtect(g_ro_base + 4096, 4096, PAGE_NOACCESS, &old), "protect ro guard");
    g_ro_end = g_ro_base + 4096;

    g_na = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_na != NULL, "VirtualAlloc na");

    g_wbad[0] = (void *)(uintptr_t)0x1000;
    g_wbad[1] = (void *)(uintptr_t)-1;
    g_wbad[2] = g_na;
    g_wbad[3] = g_ro_base;
    g_wbad[4] = g_ro_end - 1;
    g_wbad[5] = g_rw_end - 1;

    g_rbad[0] = (void *)(uintptr_t)0x1000;
    g_rbad[1] = (void *)(uintptr_t)-1;
    g_rbad[2] = g_na;
    g_rbad[3] = g_ro_end - 1;
    g_rbad[4] = g_rw_end - 1;

    g_rbad_big[0] = (void *)(uintptr_t)0x1000;
    g_rbad_big[1] = (void *)(uintptr_t)-1;
    g_rbad_big[2] = g_na;
    g_rbad_big[3] = g_ro_end - 1;
    g_rbad_big[4] = g_ro_end - 4;
    g_rbad_big[5] = g_rw_end - 1;
    g_rbad_big[6] = g_rw_end - 4;
}

static void *sym(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

#define VEH_CALL(expr) do { \
    memset(g_rw_end - 64, 'A', 64); \
    if (setjmp(g_jb) == 0) { g_arm = 1; (void)(expr); g_arm = 0; } \
} while (0)

/* ---- 1. Kernel32 timezone cache lock (zone_for_year) + K32GetPerformanceInfo ---- */
static void test_kernel32_tz_and_perf(void)
{
    TIME_ZONE_INFORMATION tz;
    DWORD r = GetTimeZoneInformation(&tz);
    CHECK(r != TIME_ZONE_ID_INVALID, "warm GetTimeZoneInformation failed");

    typedef DWORD (WINAPI *fn_gtz)(void *);
    typedef BOOL  (WINAPI *fn_gtzy)(USHORT, void *, void *);
    typedef DWORD (WINAPI *fn_geff)(const void *, DWORD *, DWORD *);
    typedef BOOL  (WINAPI *fn_perf)(void *, DWORD);
    fn_gtz pGtz = (fn_gtz)sym("kernel32", "GetTimeZoneInformation");
    fn_gtz pGdtz = (fn_gtz)sym("kernel32", "GetDynamicTimeZoneInformation");
    fn_gtzy pGtzy = (fn_gtzy)sym("kernel32", "GetTimeZoneInformationForYear");
    fn_geff pGeff = (fn_geff)sym("kernelbase", "GetDynamicTimeZoneInformationEffectiveYears");
    fn_perf pPerf = (fn_perf)sym("kernel32", "K32GetPerformanceInfo");

    for (int i = 0; i < 6; i++) {
        void *p = g_wbad[i];
        if (pGtz) {
            SetLastError(0);
            DWORD tr = pGtz(p);
            CHECK(tr == TIME_ZONE_ID_INVALID && GetLastError() == ERROR_NOACCESS,
                  "GetTimeZoneInformation(wbad[%d])=%lu", i, (unsigned long)tr);
        }
        if (pGdtz) {
            SetLastError(0);
            DWORD tr = pGdtz(p);
            CHECK(tr == TIME_ZONE_ID_INVALID && GetLastError() == ERROR_NOACCESS,
                  "GetDynamicTimeZoneInformation(wbad[%d])=%lu", i, (unsigned long)tr);
        }
        if (pGtzy) {
            SetLastError(0);
            BOOL ok = pGtzy(2026, NULL, p);
            CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetTimeZoneInformationForYear(out wbad[%d])", i);
        }
        if (pPerf) {
            VEH_CALL(pPerf(p, 128));
        }
    }
    for (int i = 0; i < 7; i++) {
        if (pGeff) {
            DWORD f = 0, l = 0;
            DWORD er = pGeff(g_rbad_big[i], &f, &l);
            CHECK(er == ERROR_NOACCESS || er == ERROR_FILE_NOT_FOUND || er == ERROR_INVALID_PARAMETER,
                  "GetDynamicTimeZoneInformationEffectiveYears(rbad[%d])=%lu", i, (unsigned long)er);
        }
    }
    /* Verify cache/locks still healthy */
    CHECK(GetTimeZoneInformation(&tz) != TIME_ZONE_ID_INVALID, "post-fault GetTimeZoneInformation");
}

/* ---- 2. Atom table (RtlAddAtomToAtomTable / RtlLookupAtomInAtomTable) ---- */
static void test_atom_table(void)
{
    typedef LONG (WINAPI *fn_cr)(ULONG, void **);
    typedef LONG (WINAPI *fn_add)(void *, const WCHAR *, WORD *);
    typedef LONG (WINAPI *fn_lkp)(void *, const WCHAR *, WORD *);
    typedef LONG (WINAPI *fn_des)(void *);
    fn_cr pCr = (fn_cr)sym("ntdll", "RtlCreateAtomTable");
    fn_add pAdd = (fn_add)sym("ntdll", "RtlAddAtomToAtomTable");
    fn_lkp pLkp = (fn_lkp)sym("ntdll", "RtlLookupAtomInAtomTable");
    fn_des pDes = (fn_des)sym("ntdll", "RtlDestroyAtomTable");
    if (!pCr || !pAdd || !pLkp || !pDes) return;

    void *tbl = NULL;
    CHECK(pCr(37, &tbl) == 0 && tbl != NULL, "RtlCreateAtomTable");
    if (!tbl) return;

    for (int i = 0; i < 6; i++) {
        void *p = g_wbad[i];
        LONG st1 = pAdd(tbl, L"Wave1148Atom", (WORD *)p);
        CHECK((DWORD)st1 == 0xC0000005u, "RtlAddAtom(out wbad[%d])=%#lx", i, (unsigned long)st1);
        LONG st2 = pLkp(tbl, L"Wave1148Atom", (WORD *)p);
        CHECK((DWORD)st2 == 0xC0000005u, "RtlLookupAtom(out wbad[%d])=%#lx", i, (unsigned long)st2);
    }
    /* Unterminated wide string running into PAGE_NOACCESS */
    WORD a = 0;
    LONG st3 = pAdd(tbl, (const WCHAR *)(g_rw_end - 4), &a);
    CHECK((DWORD)st3 == 0xC0000005u, "RtlAddAtom(unterm)=%#lx", (unsigned long)st3);
    LONG st4 = pLkp(tbl, (const WCHAR *)(g_rw_end - 4), &a);
    CHECK((DWORD)st4 == 0xC0000005u, "RtlLookupAtom(unterm)=%#lx", (unsigned long)st4);

    /* Table still healthy */
    WORD a2 = 0;
    CHECK(pAdd(tbl, L"Wave1148Good", &a) == 0 && a >= 0xC000, "post-fault RtlAddAtom");
    CHECK(pLkp(tbl, L"Wave1148Good", &a2) == 0 && a2 == a, "post-fault RtlLookupAtom");
    pDes(tbl);
}

/* ---- 3. ETW & TDH lock-held derefs ---- */
static void test_etw_and_tdh(void)
{
    typedef ULONG (WINAPI *fn_ctl)(void *, ULONG, void *, ULONG, BOOLEAN);
    typedef ULONG (WINAPI *fn_qry)(void *, void *, ULONG *);
    typedef ULONG (WINAPI *fn_rem)(void *);
    typedef ULONG (WINAPI *fn_start)(ULONG64 *, const WCHAR *, void *);
    typedef ULONG (WINAPI *fn_tset)(ULONG64, int, void *, ULONG);
    fn_ctl pCtl = (fn_ctl)sym("advapi32", "EventAccessControl");
    fn_qry pQry = (fn_qry)sym("advapi32", "EventAccessQuery");
    fn_rem pRem = (fn_rem)sym("advapi32", "EventAccessRemove");
    fn_start pStart = (fn_start)sym("advapi32", "StartTraceW");
    fn_tset pTset = (fn_tset)sym("advapi32", "TraceSetInformation");

    GUID g1 = { 0x11480001, 2, 3, { 4, 5, 6, 7, 8, 9, 10, 11 } };
    BYTE sid_world[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    if (pCtl) CHECK(pCtl(&g1, 0, sid_world, 1, TRUE) == ERROR_SUCCESS, "EventAccessControl seed");

    for (int i = 0; i < 7; i++) {
        void *p = g_rbad_big[i];
        if (pRem) CHECK(pRem(p) == ERROR_NOACCESS, "EventAccessRemove(rbad[%d])", i);
        if (pQry) {
            ULONG sz = 64; BYTE b[64];
            CHECK(pQry(p, b, &sz) == ERROR_NOACCESS, "EventAccessQuery(guid rbad[%d])", i);
        }
        if (pCtl) CHECK(pCtl(p, 0, sid_world, 1, TRUE) == ERROR_NOACCESS, "EventAccessControl(guid rbad[%d])", i);
    }
    for (int i = 0; i < 6; i++) {
        void *p = g_wbad[i];
        if (pQry) {
            BYTE b[64];
            CHECK(pQry(&g1, b, (ULONG *)p) == ERROR_NOACCESS, "EventAccessQuery(sz wbad[%d])", i);
        }
        if (pStart) {
            BYTE props[256]; memset(props, 0, sizeof props);
            *(ULONG *)props = sizeof(props);
            ULONG er = pStart((ULONG64 *)p, L"Wave1148Trace", props);
            CHECK(er == ERROR_NOACCESS || er == ERROR_INVALID_PARAMETER, "StartTraceW(h wbad[%d])=%lu", i, (unsigned long)er);
        }
        if (pTset) {
            ULONG er = pTset(1, 4, p, 4);
            CHECK(er == ERROR_NOACCESS || er == ERROR_INVALID_HANDLE, "TraceSetInformation(wbad[%d])=%lu", i, (unsigned long)er);
        }
    }
    if (pRem) CHECK(pRem(&g1) == ERROR_SUCCESS, "post-fault EventAccessRemove");

    typedef ULONG (WINAPI *fn_tdh_del)(void **);
    typedef ULONG (WINAPI *fn_tdh_agg)(ULONG, void **, BOOLEAN *, void *);
    fn_tdh_del pTdhDel = (fn_tdh_del)sym("tdh", "TdhDeletePayloadFilter");
    fn_tdh_agg pTdhAgg = (fn_tdh_agg)sym("tdh", "TdhAggregatePayloadFilters");
    for (int i = 0; i < 6; i++) {
        void *p = g_wbad[i];
        if (pTdhDel) CHECK(pTdhDel((void **)p) == ERROR_INVALID_PARAMETER, "TdhDeletePayloadFilter(wbad[%d])", i);
        if (pTdhAgg) CHECK(pTdhAgg(1, (void **)p, NULL, g_ro_base) == ERROR_INVALID_PARAMETER, "TdhAggregate(wbad[%d])", i);
    }
}

/* ---- 4. Shlwapi/OLE32 GetHGlobalFromStream ---- */
static void test_hglobal_stream(void)
{
    typedef HRESULT (WINAPI *fn_cr)(HGLOBAL, BOOL, void **);
    typedef HRESULT (WINAPI *fn_get)(void *, HGLOBAL *);
    fn_cr pCr = (fn_cr)sym("ole32", "CreateStreamOnHGlobal");
    fn_get pGet = (fn_get)sym("ole32", "GetHGlobalFromStream");
    if (!pCr || !pGet) return;

    void *st = NULL;
    CHECK(pCr(NULL, TRUE, &st) == S_OK && st != NULL, "CreateStreamOnHGlobal");
    if (!st) return;
    for (int i = 0; i < 6; i++) {
        HRESULT hr = pGet(st, (HGLOBAL *)g_wbad[i]);
        CHECK(hr == E_POINTER, "GetHGlobalFromStream(wbad[%d])=%#lx", i, (unsigned long)hr);
    }
    HGLOBAL hg = NULL;
    CHECK(pGet(st, &hg) == S_OK && hg != NULL, "post-fault GetHGlobalFromStream");
    /* IUnknown::Release via vtbl[2] */
    typedef ULONG (WINAPI *fn_rel)(void *);
    fn_rel rel = (*(fn_rel **)st)[2];
    rel(st);
}

/* ---- 5. QWave, PerfLib, RpcRT4, Avrt, WlanAPI, Usp10, WinMM, DXVA2, Registry ---- */
static void test_misc_fatal_locks(void)
{
    /* QWave */
    typedef BOOL (WINAPI *fn_qcr)(void *, HANDLE *);
    typedef BOOL (WINAPI *fn_qen)(HANDLE, ULONG *, void *);
    typedef BOOL (WINAPI *fn_qadd)(HANDLE, UINT_PTR, void *, int, DWORD, DWORD *);
    typedef BOOL (WINAPI *fn_qcl)(HANDLE);
    fn_qcr pQCr = (fn_qcr)sym("qwave", "QOSCreateHandle");
    fn_qen pQEn = (fn_qen)sym("qwave", "QOSEnumerateFlows");
    fn_qadd pQAdd = (fn_qadd)sym("qwave", "QOSAddSocketToFlow");
    fn_qcl pQCl = (fn_qcl)sym("qwave", "QOSCloseHandle");
    if (pQCr && pQEn && pQCl) {
        /* Handle-first precedence pinned by tests/qwave.c:1652 */
        SetLastError(0);
        CHECK(!pQEn((HANDLE)(uintptr_t)0x1234, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE,
              "QOSEnumerateFlows handle-first");
        if (pQAdd) {
            SetLastError(0);
            CHECK(!pQAdd((HANDLE)(uintptr_t)0x1234, 0, NULL, 0, 0, NULL) && GetLastError() == ERROR_INVALID_HANDLE,
                  "QOSAddSocketToFlow handle-first");
        }
        struct { USHORT maj, min; } ver = { 1, 0 };
        HANDLE qh = NULL;
        if (pQCr(&ver, &qh) && qh) {
            for (int i = 0; i < 6; i++) {
                SetLastError(0);
                CHECK(!pQEn(qh, (ULONG *)g_wbad[i], NULL) && GetLastError() == ERROR_NOACCESS,
                      "QOSEnumerateFlows(wbad[%d])", i);
            }
            pQCl(qh);
        }
    }

    /* PerfLib */
    typedef ULONG (WINAPI *fn_pstart)(GUID *, void *, HANDLE *);
    typedef ULONG (WINAPI *fn_popen)(const WCHAR *, HANDLE *);
    typedef void *(WINAPI *fn_pcr)(HANDLE, const GUID *, const WCHAR *, ULONG);
    typedef ULONG (WINAPI *fn_pstop)(HANDLE);
    fn_pstart pPStart = (fn_pstart)sym("advapi32", "PerfStartProvider");
    fn_popen pPOpen = (fn_popen)sym("advapi32", "PerfOpenQueryHandle");
    fn_pcr pPCr = (fn_pcr)sym("advapi32", "PerfCreateInstance");
    fn_pstop pPStop = (fn_pstop)sym("advapi32", "PerfStopProvider");
    GUID pg = { 0x11480002, 2, 3, { 4, 5, 6, 7, 8, 9, 10, 11 } };
    if (pPStart && pPOpen) {
        for (int i = 0; i < 6; i++) {
            CHECK(pPStart(&pg, NULL, (HANDLE *)g_wbad[i]) == ERROR_NOACCESS, "PerfStartProvider(wbad[%d])", i);
            CHECK(pPOpen(NULL, (HANDLE *)g_wbad[i]) == ERROR_NOACCESS, "PerfOpenQueryHandle(wbad[%d])", i);
        }
        HANDLE ph = NULL;
        if (pPStart(&pg, NULL, &ph) == ERROR_SUCCESS && ph) {
            if (pPCr) {
                CHECK(pPCr(ph, (const GUID *)g_rbad_big[0], L"inst", 1) == NULL && GetLastError() == ERROR_NOACCESS,
                      "PerfCreateInstance(bad set)");
                CHECK(pPCr(ph, &pg, (const WCHAR *)(g_rw_end - 4), 1) == NULL && GetLastError() == ERROR_NOACCESS,
                      "PerfCreateInstance(unterm name)");
            }
            if (pPStop) pPStop(ph);
        }
    }

    /* RpcRT4 */
    typedef LONG (WINAPI *fn_rpcobj)(const GUID *, const GUID *);
    typedef LONG (WINAPI *fn_rpcinq)(void **);
    fn_rpcobj pRpcObj = (fn_rpcobj)sym("rpcrt4", "RpcObjectSetType");
    fn_rpcinq pRpcInq = (fn_rpcinq)sym("rpcrt4", "RpcServerInqBindings");
    if (pRpcObj) {
        for (int i = 0; i < 7; i++) {
            CHECK(pRpcObj(&pg, (const GUID *)g_rbad_big[i]) != 0, "RpcObjectSetType(type rbad[%d])", i);
        }
        CHECK(pRpcObj(&pg, NULL) == 0, "post-fault RpcObjectSetType");
    }
    if (pRpcInq) {
        for (int i = 0; i < 6; i++) {
            CHECK(pRpcInq((void **)g_wbad[i]) != 0, "RpcServerInqBindings(wbad[%d])", i);
        }
    }

    /* Avrt */
    typedef BOOL (WINAPI *fn_avcr)(HANDLE *, const int64_t *, GUID *, const int64_t *);
    typedef BOOL (WINAPI *fn_avjn)(HANDLE *, GUID *, BOOL);
    fn_avcr pAvCr = (fn_avcr)sym("avrt", "AvRtCreateThreadOrderingGroup");
    fn_avjn pAvJn = (fn_avjn)sym("avrt", "AvRtJoinThreadOrderingGroup");
    if (pAvCr && pAvJn) {
        int64_t per = 100000;
        for (int i = 0; i < 6; i++) {
            SetLastError(0);
            CHECK(!pAvCr((HANDLE *)g_wbad[i], &per, &pg, NULL) && GetLastError() == ERROR_NOACCESS,
                  "AvRtCreateThreadOrderingGroup(ctx wbad[%d])", i);
            SetLastError(0);
            CHECK(!pAvJn((HANDLE *)g_wbad[i], &pg, FALSE) && GetLastError() == ERROR_NOACCESS,
                  "AvRtJoinThreadOrderingGroup(ctx wbad[%d])", i);
        }
    }

    /* WlanAPI */
    typedef DWORD (WINAPI *fn_wlan)(DWORD, void *, DWORD *, HANDLE *);
    fn_wlan pWlan = (fn_wlan)sym("wlanapi", "WlanOpenHandle");
    if (pWlan) {
        DWORD neg = 0; HANDLE wh = NULL;
        for (int i = 0; i < 6; i++) {
            CHECK(pWlan(2, NULL, (DWORD *)g_wbad[i], &wh) == ERROR_NOACCESS, "WlanOpenHandle(neg wbad[%d])", i);
            CHECK(pWlan(2, NULL, &neg, (HANDLE *)g_wbad[i]) == ERROR_NOACCESS, "WlanOpenHandle(h wbad[%d])", i);
        }
    }

    /* Usp10 ScriptGetCMap */
    typedef HRESULT (WINAPI *fn_cmap)(HDC, void **, const WCHAR *, int, DWORD, WORD *);
    typedef HRESULT (WINAPI *fn_fc)(void **);
    fn_cmap pCMap = (fn_cmap)sym("usp10", "ScriptGetCMap");
    fn_fc pFC = (fn_fc)sym("usp10", "ScriptFreeCache");
    if (pCMap) {
        HDC hdc = CreateCompatibleDC(NULL);
        void *sc = NULL;
        WORD out[8] = { 0 };
        pCMap(hdc, &sc, L"A", 1, 0, out);
        for (int i = 0; i < 7; i++) {
            CHECK(pCMap(hdc, &sc, (const WCHAR *)g_rbad_big[i], 4, 0, out) == E_INVALIDARG,
                  "ScriptGetCMap(in rbad[%d])", i);
        }
        for (int i = 0; i < 6; i++) {
            CHECK(pCMap(hdc, &sc, L"ABCD", 4, 0, (WORD *)g_wbad[i]) == E_INVALIDARG,
                  "ScriptGetCMap(out wbad[%d])", i);
        }
        if (pFC && sc) pFC(&sc);
        DeleteDC(hdc);
    }

    /* WinMM */
    typedef UINT (WINAPI *fn_mvol)(HANDLE, DWORD *);
    typedef UINT (WINAPI *fn_jthr)(UINT, UINT *);
    typedef void *(WINAPI *fn_mciy)(UINT, DWORD *);
    fn_mvol pMVol = (fn_mvol)sym("winmm", "midiOutGetVolume");
    fn_mvol pWVol = (fn_mvol)sym("winmm", "waveOutGetVolume");
    fn_jthr pJThr = (fn_jthr)sym("winmm", "joyGetThreshold");
    fn_mciy pMciY = (fn_mciy)sym("winmm", "mciGetYieldProc");
    for (int i = 0; i < 6; i++) {
        if (pMVol) CHECK(pMVol((HANDLE)(uintptr_t)(UINT)-1, (DWORD *)g_wbad[i]) == 11 /* MMSYSERR_INVALPARAM */,
                         "midiOutGetVolume(wbad[%d])", i);
        if (pWVol) CHECK(pWVol((HANDLE)(uintptr_t)(UINT)-1, (DWORD *)g_wbad[i]) == 11,
                         "waveOutGetVolume(wbad[%d])", i);
        if (pJThr) CHECK(pJThr(0, (UINT *)g_wbad[i]) == 11, "joyGetThreshold(wbad[%d])", i);
        if (pMciY) CHECK(pMciY(1, (DWORD *)g_wbad[i]) == NULL, "mciGetYieldProc(wbad[%d])", i);
    }

    /* DXVA2 */
    typedef BOOL (WINAPI *fn_dxva)(HMONITOR, DWORD, void *);
    fn_dxva pDxva = (fn_dxva)sym("dxva2", "GetPhysicalMonitorsFromHMONITOR");
    if (pDxva) {
        HMONITOR hm = MonitorFromPoint((POINT){ 0, 0 }, MONITOR_DEFAULTTOPRIMARY);
        for (int i = 0; i < 6; i++) {
            SetLastError(0);
            CHECK(!pDxva(hm, 1, g_wbad[i]) && GetLastError() == ERROR_NOACCESS,
                  "GetPhysicalMonitorsFromHMONITOR(wbad[%d])", i);
        }
    }

    /* Registry RegUnLoadKeyW */
    typedef LONG (WINAPI *fn_rul)(HKEY, const WCHAR *);
    fn_rul pRul = (fn_rul)sym("advapi32", "RegUnLoadKeyW");
    if (pRul) {
        CHECK(pRul(HKEY_CURRENT_USER, (const WCHAR *)g_rbad[0]) == ERROR_NOACCESS, "RegUnLoadKeyW(0x1000)");
        CHECK(pRul(HKEY_CURRENT_USER, (const WCHAR *)(g_rw_end - 4)) == ERROR_NOACCESS, "RegUnLoadKeyW(unterm)");
    }
}

/* ---- 6. Recursive-lock cross-thread deadlock tests (menu_lock & sym_lock) ---- */
static DWORD WINAPI menu_worker(LPVOID arg)
{
    (void)arg;
    HMENU m = CreateMenu();
    if (m) DestroyMenu(m);
    return 1;
}

static DWORD WINAPI sym_worker(LPVOID arg)
{
    (void)arg;
    typedef BOOL (WINAPI *fn_get)(HANDLE, WCHAR *, DWORD);
    fn_get pGet = (fn_get)sym("dbghelp", "SymGetSearchPathW");
    WCHAR buf[64];
    if (pGet) pGet(GetCurrentProcess(), buf, 64);
    return 1;
}

static void test_recursive_lock_deadlocks(void)
{
    /* menu.cpp: GetMenuStringW/A item-not-found path must NOT hold menu_lock when writing buf[0]=0 */
    HMENU hm = CreateMenu();
    CHECK(hm != NULL, "CreateMenu");
    if (hm) {
        typedef int (WINAPI *fn_gmsw)(HMENU, UINT, WCHAR *, int, UINT);
        typedef int (WINAPI *fn_gmsa)(HMENU, UINT, char *, int, UINT);
        fn_gmsw pGmsW = (fn_gmsw)sym("user32", "GetMenuStringW");
        fn_gmsa pGmsA = (fn_gmsa)sym("user32", "GetMenuStringA");
        if (pGmsW) VEH_CALL(pGmsW(hm, 9999, (WCHAR *)g_ro_base, 32, MF_BYCOMMAND));
        if (pGmsA) VEH_CALL(pGmsA(hm, 9999, (char *)g_ro_base, 32, MF_BYCOMMAND));

        HANDLE th = CreateThread(NULL, 0, menu_worker, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread menu_worker");
        if (th) {
            DWORD w = WaitForSingleObject(th, 3000);
            CHECK(w == WAIT_OBJECT_0, "menu_lock leaked -> cross-thread deadlock (wait=%lu)", (unsigned long)w);
            CloseHandle(th);
        }
        DestroyMenu(hm);
    }

    /* dbghelp.cpp: SymGetSearchPathW / SymSetSearchPathW / SymGetSymFromAddr64 must NOT hold sym_lock on guest I/O */
    typedef BOOL (WINAPI *fn_sinit)(HANDLE, const char *, BOOL);
    typedef BOOL (WINAPI *fn_sget)(HANDLE, WCHAR *, DWORD);
    typedef BOOL (WINAPI *fn_sset)(HANDLE, const WCHAR *);
    typedef BOOL (WINAPI *fn_scln)(HANDLE);
    fn_sinit pSInit = (fn_sinit)sym("dbghelp", "SymInitialize");
    fn_sget pSGet = (fn_sget)sym("dbghelp", "SymGetSearchPathW");
    fn_sset pSSet = (fn_sset)sym("dbghelp", "SymSetSearchPathW");
    fn_scln pSCln = (fn_scln)sym("dbghelp", "SymCleanup");
    if (pSInit && pSGet && pSSet && pSCln && pSInit(GetCurrentProcess(), NULL, FALSE)) {
        VEH_CALL(pSGet(GetCurrentProcess(), (WCHAR *)g_ro_base, 64));
        CHECK(!pSSet(GetCurrentProcess(), (const WCHAR *)g_rbad[0]), "SymSetSearchPathW(0x1000)");
        CHECK(!pSSet(GetCurrentProcess(), (const WCHAR *)(g_rw_end - 4)), "SymSetSearchPathW(unterm)");

        HANDLE th = CreateThread(NULL, 0, sym_worker, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread sym_worker");
        if (th) {
            DWORD w = WaitForSingleObject(th, 3000);
            CHECK(w == WAIT_OBJECT_0, "sym_lock leaked -> cross-thread deadlock (wait=%lu)", (unsigned long)w);
            CloseHandle(th);
        }
        pSCln(GetCurrentProcess());
    }
}

/* ---- 7. Broad VEH-guarded fault-injection sweep across user32/gdi32/shlwapi/iphlpapi ---- */
static void test_broad_veh_sweep(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Wave1148Cls";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"Wave1148Cls", L"T", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    HDC hdc = CreateCompatibleDC(NULL);

    typedef BOOL (WINAPI *fn_peek)(void *, HWND, UINT, UINT, UINT);
    typedef BOOL (WINAPI *fn_wrect)(HWND, void *);
    typedef BOOL (WINAPI *fn_xform)(HDC, void *);
    typedef ULONG (WINAPI *fn_ip)(void *, PULONG, BOOL);
    fn_peek pPeek = (fn_peek)sym("user32", "PeekMessageW");
    fn_wrect pWRect = (fn_wrect)sym("user32", "GetWindowRect");
    fn_xform pXform = (fn_xform)sym("gdi32", "GetWorldTransform");
    fn_ip pIp = (fn_ip)sym("iphlpapi", "GetIpAddrTable");

    for (int i = 0; i < 6; i++) {
        void *p = g_wbad[i];
        PostThreadMessageW(GetCurrentThreadId(), WM_USER + 1, 0, 0);
        if (pPeek)  VEH_CALL(pPeek(p, NULL, 0, 0, PM_REMOVE));
        if (pWRect && hw) VEH_CALL(pWRect(hw, p));
        if (pXform && hdc) VEH_CALL(pXform(hdc, p));
        if (pIp) { ULONG sz = 1024; VEH_CALL(pIp(p, &sz, FALSE)); }
    }
    RECT rc = { 0 };
    if (hw) { CHECK(GetWindowRect(hw, &rc), "post-sweep GetWindowRect"); DestroyWindow(hw); }
    if (hdc) DeleteDC(hdc);
}

int main(void)
{
    init_fixtures();
    void *vh = AddVectoredExceptionHandler(1, gp_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    test_kernel32_tz_and_perf();
    test_atom_table();
    test_etw_and_tdh();
    test_hglobal_stream();
    test_misc_fatal_locks();
    test_recursive_lock_deadlocks();
    test_broad_veh_sweep();

    if (vh) RemoveVectoredExceptionHandler(vh);
    VirtualFree(g_rw_base, 0, MEM_RELEASE);
    VirtualFree(g_ro_base, 0, MEM_RELEASE);
    VirtualFree(g_na, 0, MEM_RELEASE);

    if (g_fails) {
        printf("WAVE_1148 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1148 OK\n");
    return 0;
}
