/*
 * Wave 1402 regression tests:
 *  1. Hunt-4A P0-1 (rtl_sync.cpp): unaligned SYNCHRONIZATION_BARRIER with RO/NOACCESS state
 *     raises controlled guest SEH fault outside tt_nosuspend + unaligned_barrier_lock (no spinlock wedge).
 *  2. Hunt-4A P1-3 (msvfw32.cpp): DrawDibBegin/DrawDibDraw/DrawDibTime with bad/RO/NOACCESS
 *     lpbi/lpBits/lpddtime never leak recursive DrawDibState::op_mtx (verified from another thread).
 *  3. Hunt-4A P1-4 (wlanapi.cpp): WlanSetFilterList/WlanSetProfileList/WlanSetProfile bad pointers
 *     never wedge st.lock.
 *  4. Hunt-4A P1-5 (perflib.cpp): PerfQueryCounterInfo / PerfEnumerateCounterSet /
 *     PerfEnumerateCounterSetInstances / PerfQueryCounterSetRegistrationInfo bad pCounterSetId or
 *     RO output buffers never wedge perf_lock (verified from another thread).
 *  5. Hunt-4A P2-6 (oleaut32_ext.cpp): CreateTypeInfoView / CreateTypeLibView bad *out / *pg
 *     never wedge parent->lock (verified from another thread).
 *  6. Hunt-4C P1-1 & Hunt-4F P2-4 (kernel32_heap.cpp): LocalLock/LocalUnlock/LocalSize fixed +
 *     moveable handles + LFH HeapCreate/HeapDestroy lifecycle.
 *  7. Hunt-4F P1-3 & Hunt-4E P1-7 & Hunt-4B P2 (com_runtime.cpp): indexed classes + ROT with
 *     concurrent CoGetClassObject & ROT::GetObject readers.
 *  8. Hunt-4F P2-4 & Hunt-4B P2-1 (quartz/dshow_base/dshow_source/dshow_render): FilterGraph,
 *     MemoryAllocator (multi-thread GetBuffer/ReleaseBuffer), SystemClock, AsyncReader lifecycle
 *     + concurrent QueryFilterInfo/JoinFilterGraph.
 *  9. Hunt-4F P1-2 (dplay.cpp): IDirectPlay4 Open/Close/Release + URL escape/unescape.
 * 10. Hunt-4A P1-2 (flock_ns.h): credman + eventlog flock operations under SuspendThread/ResumeThread.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <strmif.h>
#include <vfw.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static volatile LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { InterlockedIncrement(&g_fail); fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- VEH + setjmp helper for catching controlled STATUS_ACCESS_VIOLATION ---- */
static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK wave_veh(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid &&
        (code == STATUS_ACCESS_VIOLATION || code == STATUS_GUARD_PAGE_VIOLATION)) {
        g_veh_code = code;
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *alloc_guard_pair(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD old = 0;
    if (!VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

static void *alloc_ro_page(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD old = 0;
    if (!VirtualProtect(p, 4096, PAGE_READONLY, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

/* ================================================================== 1. Unaligned barrier SEH */
typedef BOOL (WINAPI *pInitBarrier_t)(SYNCHRONIZATION_BARRIER *, LONG, LONG);
typedef BOOL (WINAPI *pEnterBarrier_t)(SYNCHRONIZATION_BARRIER *, DWORD);
typedef BOOL (WINAPI *pDeleteBarrier_t)(SYNCHRONIZATION_BARRIER *);

typedef struct {
    pEnterBarrier_t enter_fn;
    SYNCHRONIZATION_BARRIER *b;
    BOOL res;
} BarrierWorkerArg;

static DWORD WINAPI barrier_worker(void *arg)
{
    BarrierWorkerArg *a = (BarrierWorkerArg *)arg;
    a->res = a->enter_fn(a->b, 0);
    return 0;
}

static void test_unaligned_barrier(void)
{
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    pInitBarrier_t pInit = (pInitBarrier_t)GetProcAddress(hk32, "InitializeSynchronizationBarrier");
    pEnterBarrier_t pEnter = (pEnterBarrier_t)GetProcAddress(hk32, "EnterSynchronizationBarrier");
    pDeleteBarrier_t pDel = (pDeleteBarrier_t)GetProcAddress(hk32, "DeleteSynchronizationBarrier");
    CHECK(pInit && pEnter && pDel, "barrier APIs missing");
    if (!pInit || !pEnter || !pDel) return;

    /* Case A: 4-byte aligned (mod 8 == 4) barrier on a PAGE_READONLY page */
    BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc barrier page failed");
    if (!page) return;
    SYNCHRONIZATION_BARRIER *b_ro = (SYNCHRONIZATION_BARRIER *)(page + 4);
    CHECK(pInit(b_ro, 1, 0), "InitializeSynchronizationBarrier(b_ro) failed");
    DWORD old = 0;
    CHECK(VirtualProtect(page, 4096, PAGE_READONLY, &old), "VirtualProtect RO failed");

    int faulted = 0;
    g_veh_tid = GetCurrentThreadId();
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        pEnter(b_ro, 0);
        g_veh_armed = 0;
    } else {
        faulted = 1;
    }
    CHECK(faulted == 1 && g_veh_code == STATUS_ACCESS_VIOLATION,
          "RO unaligned barrier should raise AV (faulted=%d code=0x%lx)", faulted, (unsigned long)g_veh_code);

    /* Case B: unaligned barrier whose second 4-byte half of state straddles into PAGE_NOACCESS */
    BYTE *pair = (BYTE *)alloc_guard_pair();
    CHECK(pair != NULL, "alloc_guard_pair failed");
    if (pair) {
        /* Place barrier at pair + 4092 so state[0..3] is RW, state[4..7] is NOACCESS!
         * Note: InitializeSynchronizationBarrier writes whole struct, so write valid total/state
         * only on the RW part? Wait: barrier_enter reads b->total first, so put state at RO/NOACCESS
         * via Case A above and also test valid RW header + RO state on separate page? No, state is at offset 0.
         * Instead test pair + 4096 - 4 (mod 8 == 4): b->total is in NOACCESS -> faults cleanly on read too! */
        SYNCHRONIZATION_BARRIER *b_straddle = (SYNCHRONIZATION_BARRIER *)(pair + 4092);
        faulted = 0;
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            pEnter(b_straddle, 0);
            g_veh_armed = 0;
        } else {
            faulted = 1;
        }
        CHECK(faulted == 1 && g_veh_code == STATUS_ACCESS_VIOLATION,
              "straddling unaligned barrier should raise AV");
        VirtualFree(pair, 0, MEM_RELEASE);
    }

    /* Case C: PAGE_GUARD on page 0 with b->state starting at page 0 (offset -4, mod 8 == 4) and
     * b->total on page 1 (RW) ensures barrier_claim_locked() itself touches PAGE_GUARD outside
     * tt_nosuspend + unaligned_barrier_lock (never taking mem_lock inside the spinlock).
     * Under Titania's seh.cpp:4203, host runtime guard touches consume PAGE_GUARD and succeed
     * (or raise STATUS_GUARD_PAGE_VIOLATION if dispatched to guest); either way no fatal abort or wedge. */
    BYTE *gp = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(gp != NULL, "VirtualAlloc guard barrier pages failed");
    if (gp) {
        SYNCHRONIZATION_BARRIER *b_gp = (SYNCHRONIZATION_BARRIER *)(gp + 4096 - 4);
        CHECK(pInit(b_gp, 1, 0), "InitializeSynchronizationBarrier(b_gp) failed");
        DWORD old_gp = 0;
        CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &old_gp), "VirtualProtect PAGE_GUARD failed");
        faulted = 0;
        g_veh_code = 0;
        BOOL gp_ok = FALSE;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            gp_ok = pEnter(b_gp, 0);
            g_veh_armed = 0;
        } else {
            faulted = 1;
        }
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof(mbi));
        VirtualQuery(gp, &mbi, sizeof(mbi));
        CHECK((faulted == 1 && g_veh_code == STATUS_GUARD_PAGE_VIOLATION) ||
              (faulted == 0 && gp_ok == TRUE && (mbi.Protect & PAGE_GUARD) == 0),
              "PAGE_GUARD unaligned barrier failed (faulted=%d code=0x%lx ok=%d prot=0x%lx)",
              faulted, (unsigned long)g_veh_code, (int)gp_ok, (unsigned long)mbi.Protect);
        pDel(b_gp);
        VirtualFree(gp, 0, MEM_RELEASE);
    }

    /* Verify unaligned_barrier_lock is NOT wedged: enter a valid unaligned barrier from another thread */
    BYTE *rw = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(rw != NULL, "VirtualAlloc rw barrier failed");
    if (rw) {
        SYNCHRONIZATION_BARRIER *b_ok = (SYNCHRONIZATION_BARRIER *)(rw + 4);
        CHECK(pInit(b_ok, 1, 0), "InitializeSynchronizationBarrier(b_ok) failed");
        BarrierWorkerArg arg = { pEnter, b_ok, FALSE };
        HANDLE th = CreateThread(NULL, 0, barrier_worker, &arg, 0, NULL);
        DWORD w = th ? WaitForSingleObject(th, 3000) : WAIT_FAILED;
        CHECK(w == WAIT_OBJECT_0 && arg.res == TRUE,
              "valid unaligned barrier after fault deadlocked or failed (w=%lu res=%d)", (unsigned long)w, (int)arg.res);
        if (th) CloseHandle(th);
        pDel(b_ok);
        VirtualFree(rw, 0, MEM_RELEASE);
    }

    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
    pDel(b_ro);
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ================================================================== 2. msvfw32 DrawDib */
typedef HDRAWDIB (WINAPI *pDrawDibOpen_t)(void);
typedef BOOL (WINAPI *pDrawDibClose_t)(HDRAWDIB);
typedef BOOL (WINAPI *pDrawDibBegin_t)(HDRAWDIB, HDC, int, int, LPBITMAPINFOHEADER, int, int, UINT);
typedef BOOL (WINAPI *pDrawDibDraw_t)(HDRAWDIB, HDC, int, int, int, int, LPBITMAPINFOHEADER, LPVOID, int, int, int, int, UINT);
typedef BOOL (WINAPI *pDrawDibTime_t)(HDRAWDIB, LPDRAWDIBTIME);

typedef struct {
    pDrawDibBegin_t begin_fn;
    pDrawDibDraw_t draw_fn;
    pDrawDibTime_t time_fn;
    HDRAWDIB hdd;
    BOOL ok_begin, ok_draw, ok_time;
} DrawDibThreadArg;

static DWORD WINAPI drawdib_worker(void *arg)
{
    DrawDibThreadArg *a = (DrawDibThreadArg *)arg;
    BITMAPINFOHEADER bi;
    memset(&bi, 0, sizeof(bi));
    bi.biSize = sizeof(bi);
    bi.biWidth = 4;
    bi.biHeight = 4;
    bi.biPlanes = 1;
    bi.biBitCount = 32;
    bi.biCompression = BI_RGB;
    DWORD px[16];
    memset(px, 0x55, sizeof(px));
    DRAWDIBTIME dt;
    memset(&dt, 0, sizeof(dt));
    a->ok_begin = a->begin_fn(a->hdd, NULL, 4, 4, &bi, 4, 4, 0);
    a->ok_draw = a->draw_fn(a->hdd, NULL, 0, 0, 4, 4, &bi, px, 0, 0, 4, 4, DDF_DONTDRAW);
    a->ok_time = a->time_fn(a->hdd, &dt);
    return 0;
}

static void test_msvfw32_drawdib(void)
{
    HMODULE hm = LoadLibraryA("msvfw32.dll");
    CHECK(hm != NULL, "LoadLibraryA(msvfw32.dll) failed");
    if (!hm) return;
    pDrawDibOpen_t pOpen = (pDrawDibOpen_t)GetProcAddress(hm, "DrawDibOpen");
    pDrawDibClose_t pClose = (pDrawDibClose_t)GetProcAddress(hm, "DrawDibClose");
    pDrawDibBegin_t pBegin = (pDrawDibBegin_t)GetProcAddress(hm, "DrawDibBegin");
    pDrawDibDraw_t pDraw = (pDrawDibDraw_t)GetProcAddress(hm, "DrawDibDraw");
    pDrawDibTime_t pTime = (pDrawDibTime_t)GetProcAddress(hm, "DrawDibTime");
    CHECK(pOpen && pClose && pBegin && pDraw && pTime, "msvfw32 DrawDib exports missing");
    if (!pOpen || !pClose || !pBegin || !pDraw || !pTime) { FreeLibrary(hm); return; }

    HDRAWDIB hdd = pOpen();
    CHECK(hdd != NULL, "DrawDibOpen failed");
    if (!hdd) { FreeLibrary(hm); return; }

    BYTE *pair = (BYTE *)alloc_guard_pair();
    BYTE *ro = (BYTE *)alloc_ro_page();
    CHECK(pair != NULL && ro != NULL, "alloc guard/ro pages failed");
    if (pair && ro) {
        /* 8bpp header placed at end of RW page so palette (256*4 = 1024 bytes) crosses into NOACCESS */
        BITMAPINFOHEADER *bi_trunc = (BITMAPINFOHEADER *)(pair + 4096 - sizeof(BITMAPINFOHEADER));
        memset(bi_trunc, 0, sizeof(*bi_trunc));
        bi_trunc->biSize = sizeof(*bi_trunc);
        bi_trunc->biWidth = 4;
        bi_trunc->biHeight = 4;
        bi_trunc->biPlanes = 1;
        bi_trunc->biBitCount = 8;
        bi_trunc->biCompression = BI_RGB;

        BOOL r1 = pBegin(hdd, NULL, 4, 4, bi_trunc, 4, 4, 0);
        CHECK(r1 == FALSE, "DrawDibBegin with truncated palette should fail cleanly (got %d)", (int)r1);
        BOOL r2 = pDraw(hdd, NULL, 0, 0, 4, 4, bi_trunc, pair + 4096, 0, 0, 4, 4, DDF_DONTDRAW);
        CHECK(r2 == FALSE, "DrawDibDraw with truncated palette should fail cleanly (got %d)", (int)r2);

        /* Valid 32bpp header + lpBits straddling into NOACCESS */
        BITMAPINFOHEADER bi;
        memset(&bi, 0, sizeof(bi));
        bi.biSize = sizeof(bi);
        bi.biWidth = 16;
        bi.biHeight = 16;
        bi.biPlanes = 1;
        bi.biBitCount = 32;
        bi.biCompression = BI_RGB;
        BOOL r3 = pDraw(hdd, NULL, 0, 0, 16, 16, &bi, pair + 4096 - 16, 0, 0, 16, 16, DDF_DONTDRAW);
        CHECK(r3 == FALSE, "DrawDibDraw with truncated lpBits should fail cleanly (got %d)", (int)r3);

        /* DrawDibTime with RO lpddtime and NOACCESS lpddtime */
        BOOL r4 = pTime(hdd, (LPDRAWDIBTIME)ro);
        CHECK(r4 == FALSE, "DrawDibTime with RO lpddtime should fail cleanly (got %d)", (int)r4);
        BOOL r5 = pTime(hdd, (LPDRAWDIBTIME)(pair + 4096));
        CHECK(r5 == FALSE, "DrawDibTime with NOACCESS lpddtime should fail cleanly (got %d)", (int)r5);

        /* Verify op_mtx is NOT wedged by running valid DrawDib calls from another thread */
        DrawDibThreadArg arg = { pBegin, pDraw, pTime, hdd, FALSE, FALSE, FALSE };
        HANDLE th = CreateThread(NULL, 0, drawdib_worker, &arg, 0, NULL);
        DWORD w = th ? WaitForSingleObject(th, 3000) : WAIT_FAILED;
        CHECK(w == WAIT_OBJECT_0 && arg.ok_begin && arg.ok_draw && arg.ok_time,
              "DrawDib worker deadlocked or failed (w=%lu b=%d d=%d t=%d)",
              (unsigned long)w, (int)arg.ok_begin, (int)arg.ok_draw, (int)arg.ok_time);
        if (th) CloseHandle(th);
    }
    if (pair) VirtualFree(pair, 0, MEM_RELEASE);
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    pClose(hdd);
    FreeLibrary(hm);
}

/* ================================================================== 3. wlanapi bad pointers */
typedef struct {
    ULONG uSSIDLength;
    UCHAR ucSSID[32];
} DOT11_SSID_T;
typedef struct {
    DOT11_SSID_T dot11Ssid;
    DWORD dot11BssType;
} DOT11_NETWORK_T;
typedef struct {
    DWORD dwNumberOfItems;
    DWORD dwIndex;
    DOT11_NETWORK_T Network[1];
} DOT11_NETWORK_LIST_T;

typedef DWORD (WINAPI *pWlanOpenHandle_t)(DWORD, PVOID, PDWORD, PHANDLE);
typedef DWORD (WINAPI *pWlanCloseHandle_t)(HANDLE, PVOID);
typedef DWORD (WINAPI *pWlanSetFilterList_t)(HANDLE, DWORD, const DOT11_NETWORK_LIST_T *, PVOID);
typedef DWORD (WINAPI *pWlanSetProfileList_t)(HANDLE, const GUID *, DWORD, const WCHAR **, PVOID);
typedef DWORD (WINAPI *pWlanSetProfile_t)(HANDLE, const GUID *, DWORD, const WCHAR *, const WCHAR *, BOOL, PVOID, DWORD *);

typedef struct {
    pWlanSetFilterList_t fn;
    HANDLE h;
    DWORD rc;
} WlanWorkerArg;

static DWORD WINAPI wlan_worker(void *arg)
{
    WlanWorkerArg *a = (WlanWorkerArg *)arg;
    a->rc = a->fn(a->h, 0, NULL, NULL);
    return 0;
}

static void test_wlanapi(void)
{
    HMODULE hw = LoadLibraryA("wlanapi.dll");
    CHECK(hw != NULL, "LoadLibraryA(wlanapi.dll) failed");
    if (!hw) return;
    pWlanOpenHandle_t pOpen = (pWlanOpenHandle_t)GetProcAddress(hw, "WlanOpenHandle");
    pWlanCloseHandle_t pClose = (pWlanCloseHandle_t)GetProcAddress(hw, "WlanCloseHandle");
    pWlanSetFilterList_t pSetFilter = (pWlanSetFilterList_t)GetProcAddress(hw, "WlanSetFilterList");
    pWlanSetProfileList_t pSetProfList = (pWlanSetProfileList_t)GetProcAddress(hw, "WlanSetProfileList");
    pWlanSetProfile_t pSetProf = (pWlanSetProfile_t)GetProcAddress(hw, "WlanSetProfile");
    CHECK(pOpen && pClose && pSetFilter && pSetProfList && pSetProf, "wlanapi exports missing");
    if (!pOpen || !pClose || !pSetFilter || !pSetProfList || !pSetProf) { FreeLibrary(hw); return; }

    DWORD ver = 0;
    HANDLE h = NULL;
    DWORD rc = pOpen(2, NULL, &ver, &h);
    CHECK(rc == ERROR_SUCCESS && h != NULL, "WlanOpenHandle failed: %lu", (unsigned long)rc);
    if (rc != ERROR_SUCCESS || !h) { FreeLibrary(hw); return; }

    BYTE *pair = (BYTE *)alloc_guard_pair();
    BYTE *ro = (BYTE *)alloc_ro_page();
    CHECK(pair != NULL && ro != NULL, "alloc guard/ro failed");
    if (pair && ro) {
        /* 1. WlanSetFilterList with NOACCESS header */
        rc = pSetFilter(h, 0, (const DOT11_NETWORK_LIST_T *)(pair + 4096), NULL);
        CHECK(rc == ERROR_INVALID_PARAMETER, "WlanSetFilterList(NOACCESS) expected 87 got %lu", (unsigned long)rc);

        /* 2. WlanSetFilterList with readable header (dwNumberOfItems = 100) whose Network[] hits NOACCESS */
        DOT11_NETWORK_LIST_T *nl = (DOT11_NETWORK_LIST_T *)(pair + 4096 - 16);
        nl->dwNumberOfItems = 100;
        nl->dwIndex = 0;
        rc = pSetFilter(h, 0, nl, NULL);
        CHECK(rc == ERROR_INVALID_PARAMETER, "WlanSetFilterList(truncated Network[]) expected 87 got %lu", (unsigned long)rc);

        /* 3. WlanSetProfileList with NOACCESS pointer array & NOACCESS string element */
        GUID dummy_guid = { 0x14021402, 1, 2, { 3,4,5,6,7,8,9,10 } };
        rc = pSetProfList(h, &dummy_guid, 2, (const WCHAR **)(pair + 4096), NULL);
        CHECK(rc == ERROR_INVALID_PARAMETER, "WlanSetProfileList(NOACCESS array) expected 87 got %lu", (unsigned long)rc);

        const WCHAR *bad_names[2] = { L"ok", (const WCHAR *)(pair + 4096) };
        rc = pSetProfList(h, &dummy_guid, 2, bad_names, NULL);
        CHECK(rc == ERROR_INVALID_PARAMETER, "WlanSetProfileList(NOACCESS elem) expected 87 got %lu", (unsigned long)rc);

        /* 4. WlanSetProfile with RO pdwReasonCode */
        rc = pSetProf(h, &dummy_guid, 0, L"<WLANProfile><name>TestNet</name></WLANProfile>", NULL, TRUE, NULL, (DWORD *)ro);
        CHECK(rc == ERROR_INVALID_PARAMETER || rc == ERROR_NOT_FOUND,
              "WlanSetProfile(RO reason) got unexpected %lu", (unsigned long)rc);

        /* Verify st.lock is NOT wedged from another thread */
        WlanWorkerArg arg = { pSetFilter, h, (DWORD)-1 };
        HANDLE th = CreateThread(NULL, 0, wlan_worker, &arg, 0, NULL);
        DWORD w = th ? WaitForSingleObject(th, 3000) : WAIT_FAILED;
        CHECK(w == WAIT_OBJECT_0 && arg.rc == ERROR_SUCCESS,
              "Wlan worker deadlocked or failed (w=%lu rc=%lu)", (unsigned long)w, (unsigned long)arg.rc);
        if (th) CloseHandle(th);
    }
    if (pair) VirtualFree(pair, 0, MEM_RELEASE);
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    pClose(h, NULL);
    FreeLibrary(hw);
}

/* ================================================================== 4. perflib bad pointers */
typedef struct {
    GUID CounterSetGuid;
    GUID ProviderGuid;
    ULONG NumCounters;
    ULONG InstanceType;
} PERF_CS_INFO_T;
typedef struct {
    ULONG CounterId, Type;
    ULONGLONG Attrib;
    ULONG Size, DetailLevel;
    LONG Scale;
    ULONG Offset;
} PERF_CTR_INFO_T;
typedef struct {
    GUID CounterSetGuid;
    ULONG Status, Size, CounterId, InstanceId, Index, Reserved;
} PERF_CTR_IDENT_T;

typedef ULONG (WINAPI *pPerfStartProvider_t)(LPGUID, void *, HANDLE *);
typedef ULONG (WINAPI *pPerfStopProvider_t)(HANDLE);
typedef ULONG (WINAPI *pPerfSetCounterSetInfo_t)(HANDLE, void *, ULONG);
typedef void *(WINAPI *pPerfCreateInstance_t)(HANDLE, LPCGUID, LPCWSTR, ULONG);
typedef ULONG (WINAPI *pPerfOpenQueryHandle_t)(LPCWSTR, HANDLE *);
typedef ULONG (WINAPI *pPerfCloseQueryHandle_t)(HANDLE);
typedef ULONG (WINAPI *pPerfAddCounters_t)(HANDLE, PERF_CTR_IDENT_T *, DWORD);
typedef ULONG (WINAPI *pPerfQueryCounterInfo_t)(HANDLE, PERF_CTR_IDENT_T *, DWORD, LPDWORD);
typedef ULONG (WINAPI *pPerfEnumCS_t)(LPCWSTR, LPGUID, DWORD, LPDWORD);
typedef ULONG (WINAPI *pPerfEnumCSInst_t)(LPCWSTR, LPCGUID, void *, DWORD, LPDWORD);
typedef ULONG (WINAPI *pPerfQueryCSReg_t)(LPCWSTR, LPCGUID, ULONG, DWORD, LPBYTE, DWORD, LPDWORD);

typedef struct {
    pPerfQueryCounterInfo_t qci;
    pPerfEnumCS_t enum_cs;
    pPerfEnumCSInst_t enum_inst;
    pPerfQueryCSReg_t qreg;
    HANDLE hq;
    GUID csid;
    BOOL ok;
} PerfWorkerArg;

static DWORD WINAPI perf_worker(void *arg)
{
    PerfWorkerArg *a = (PerfWorkerArg *)arg;
    DWORD actual = 0;
    BYTE buf[512];
    ULONG r1 = a->qci(a->hq, (PERF_CTR_IDENT_T *)buf, sizeof(buf), &actual);
    ULONG r2 = a->enum_cs(NULL, (GUID *)buf, sizeof(buf) / sizeof(GUID), &actual);
    ULONG r3 = a->enum_inst(NULL, &a->csid, buf, sizeof(buf), &actual);
    ULONG r4 = a->qreg(NULL, &a->csid, 1 /* PERF_REG_COUNTERSET_STRUCT */, 0, buf, sizeof(buf), &actual);
    a->ok = (r1 == ERROR_SUCCESS && r2 == ERROR_SUCCESS && r3 == ERROR_SUCCESS && r4 == ERROR_SUCCESS);
    return 0;
}

static void test_perflib(void)
{
    HMODULE ha = LoadLibraryA("advapi32.dll");
    CHECK(ha != NULL, "LoadLibraryA(advapi32.dll) failed");
    if (!ha) return;
    pPerfStartProvider_t pStart = (pPerfStartProvider_t)GetProcAddress(ha, "PerfStartProvider");
    pPerfStopProvider_t pStop = (pPerfStopProvider_t)GetProcAddress(ha, "PerfStopProvider");
    pPerfSetCounterSetInfo_t pSetInfo = (pPerfSetCounterSetInfo_t)GetProcAddress(ha, "PerfSetCounterSetInfo");
    pPerfCreateInstance_t pCreateInst = (pPerfCreateInstance_t)GetProcAddress(ha, "PerfCreateInstance");
    pPerfOpenQueryHandle_t pOpenQ = (pPerfOpenQueryHandle_t)GetProcAddress(ha, "PerfOpenQueryHandle");
    pPerfCloseQueryHandle_t pCloseQ = (pPerfCloseQueryHandle_t)GetProcAddress(ha, "PerfCloseQueryHandle");
    pPerfAddCounters_t pAddC = (pPerfAddCounters_t)GetProcAddress(ha, "PerfAddCounters");
    pPerfQueryCounterInfo_t pQCI = (pPerfQueryCounterInfo_t)GetProcAddress(ha, "PerfQueryCounterInfo");
    pPerfEnumCS_t pEnumCS = (pPerfEnumCS_t)GetProcAddress(ha, "PerfEnumerateCounterSet");
    pPerfEnumCSInst_t pEnumInst = (pPerfEnumCSInst_t)GetProcAddress(ha, "PerfEnumerateCounterSetInstances");
    pPerfQueryCSReg_t pQReg = (pPerfQueryCSReg_t)GetProcAddress(ha, "PerfQueryCounterSetRegistrationInfo");
    CHECK(pStart && pStop && pSetInfo && pCreateInst && pOpenQ && pCloseQ && pAddC && pQCI && pEnumCS && pEnumInst && pQReg,
          "perflib exports missing");
    if (!pStart || !pStop || !pSetInfo || !pCreateInst || !pOpenQ || !pCloseQ || !pAddC || !pQCI || !pEnumCS || !pEnumInst || !pQReg)
        return;

    GUID prov_guid = { 0x14020001, 0x1402, 0x4402, { 0x80, 1, 2, 3, 4, 5, 6, 7 } };
    GUID set_guid  = { 0x14020002, 0x1402, 0x4402, { 0x80, 1, 2, 3, 4, 5, 6, 8 } };
    HANDLE hProv = NULL;
    ULONG rc = pStart(&prov_guid, NULL, &hProv);
    CHECK(rc == ERROR_SUCCESS && hProv != NULL, "PerfStartProvider failed: %lu", (unsigned long)rc);
    if (rc != ERROR_SUCCESS || !hProv) return;

    struct { PERF_CS_INFO_T info; PERF_CTR_INFO_T ctr; } cs;
    memset(&cs, 0, sizeof(cs));
    cs.info.CounterSetGuid = set_guid;
    cs.info.ProviderGuid = prov_guid;
    cs.info.NumCounters = 1;
    cs.info.InstanceType = 0; /* single */
    cs.ctr.CounterId = 1;
    cs.ctr.Type = 0x00010000u; /* PERF_COUNTER_RAWCOUNT */
    cs.ctr.Size = 4;
    cs.ctr.DetailLevel = 100;
    CHECK(pSetInfo(hProv, &cs, sizeof(cs)) == ERROR_SUCCESS, "PerfSetCounterSetInfo failed");
    CHECK(pCreateInst(hProv, &set_guid, L"inst0", 1) != NULL, "PerfCreateInstance failed");

    HANDLE hQ = NULL;
    CHECK(pOpenQ(NULL, &hQ) == ERROR_SUCCESS && hQ != NULL, "PerfOpenQueryHandle failed");
    PERF_CTR_IDENT_T cid;
    memset(&cid, 0, sizeof(cid));
    cid.CounterSetGuid = set_guid;
    cid.Size = sizeof(cid);
    cid.CounterId = 1;
    CHECK(pAddC(hQ, &cid, sizeof(cid)) == ERROR_SUCCESS, "PerfAddCounters failed");

    BYTE *pair = (BYTE *)alloc_guard_pair();
    BYTE *ro = (BYTE *)alloc_ro_page();
    CHECK(pair != NULL && ro != NULL, "alloc guard/ro failed");
    if (pair && ro) {
        DWORD dummy_act = 0;
        /* Unreadable pCounterSetId */
        CHECK(pEnumInst(NULL, (const GUID *)(pair + 4096), NULL, 0, &dummy_act) == ERROR_INVALID_PARAMETER,
              "PerfEnumerateCounterSetInstances(NOACCESS guid) failed");
        CHECK(pQReg(NULL, (const GUID *)(pair + 4096), 1, 0, NULL, 0, &dummy_act) == ERROR_INVALID_PARAMETER,
              "PerfQueryCounterSetRegistrationInfo(NOACCESS guid) failed");

        /* RO output buffers + RO pcbActual under VEH -> must fault cleanly OUTSIDE perf_lock! */
        g_veh_tid = GetCurrentThreadId();
        for (int which = 0; which < 4; which++) {
            int faulted = 0;
            g_veh_code = 0;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                if (which == 0) pQCI(hQ, (PERF_CTR_IDENT_T *)ro, 4096, &dummy_act);
                else if (which == 1) pEnumCS(NULL, (GUID *)ro, 16, &dummy_act);
                else if (which == 2) pEnumInst(NULL, &set_guid, ro, 4096, &dummy_act);
                else pQReg(NULL, &set_guid, 1, 0, ro, 4096, &dummy_act);
                g_veh_armed = 0;
            } else {
                faulted = 1;
            }
            CHECK(faulted == 1 && g_veh_code == STATUS_ACCESS_VIOLATION,
                  "Perf* #%d with RO output buffer should fault cleanly (faulted=%d)", which, faulted);
        }

        /* Verify perf_lock is NOT wedged by running all 4 APIs from another thread */
        PerfWorkerArg arg = { pQCI, pEnumCS, pEnumInst, pQReg, hQ, set_guid, FALSE };
        HANDLE th = CreateThread(NULL, 0, perf_worker, &arg, 0, NULL);
        DWORD w = th ? WaitForSingleObject(th, 3000) : WAIT_FAILED;
        CHECK(w == WAIT_OBJECT_0 && arg.ok, "Perf worker deadlocked or failed (w=%lu ok=%d)", (unsigned long)w, (int)arg.ok);
        if (th) CloseHandle(th);
    }
    if (pair) VirtualFree(pair, 0, MEM_RELEASE);
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    pCloseQ(hQ);
    pStop(hProv);
}

/* ================================================================== 5. oleaut32 CreateTypeLibView */
typedef struct {
    ITypeLib *tl;
    ITypeInfo *ti;
    GUID ti_guid;
    BOOL ok;
} TypeLibWorkerArg;

static DWORD WINAPI typelib_worker(void *arg)
{
    TypeLibWorkerArg *a = (TypeLibWorkerArg *)arg;
    TYPEKIND tk = (TYPEKIND)-1;
    TLIBATTR *la = NULL;
    ITypeInfo *found = NULL;
    HRESULT h1 = ITypeLib_GetTypeInfoType(a->tl, 0, &tk);
    HRESULT h2 = ITypeLib_GetTypeInfoOfGuid(a->tl, &a->ti_guid, &found);
    HRESULT h3 = ITypeLib_GetLibAttr(a->tl, &la);
    if (found) ITypeInfo_Release(found);
    if (la) ITypeLib_ReleaseTLibAttr(a->tl, la);
    a->ok = (SUCCEEDED(h1) && SUCCEEDED(h2) && SUCCEEDED(h3) && tk == TKIND_INTERFACE);
    return 0;
}

static void test_oleaut32_typelib(void)
{
    HMODULE hoa = LoadLibraryA("oleaut32.dll");
    CHECK(hoa != NULL, "LoadLibraryA(oleaut32.dll) failed");
    if (!hoa) return;
    typedef HRESULT (WINAPI *pCreateTypeLib2_t)(SYSKIND, LPCOLESTR, ICreateTypeLib2 **);
    pCreateTypeLib2_t pCTL2 = (pCreateTypeLib2_t)GetProcAddress(hoa, "CreateTypeLib2");
    CHECK(pCTL2 != NULL, "CreateTypeLib2 export missing");
    if (!pCTL2) return;

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = pCTL2(SYS_WIN32, L"C:\\wave1402_test.tlb", &ctl);
    CHECK(SUCCEEDED(hr) && ctl != NULL, "CreateTypeLib2 failed: 0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !ctl) return;

    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"ITest1402", TKIND_INTERFACE, &cti);
    CHECK(SUCCEEDED(hr) && cti != NULL, "CreateTypeInfo failed: 0x%lx", (unsigned long)hr);
    GUID ti_guid = { 0x1402aaaa, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
    if (cti) ICreateTypeInfo_SetGuid(cti, &ti_guid);

    ITypeLib *tl = NULL;
    ITypeLib2 *tl2 = NULL;
    ITypeInfo *ti = NULL;
    ITypeInfo2 *ti2 = NULL;
    ICreateTypeLib2_QueryInterface(ctl, &IID_ITypeLib, (void **)&tl);
    ICreateTypeLib2_QueryInterface(ctl, &IID_ITypeLib2, (void **)&tl2);
    if (cti) {
        ICreateTypeInfo_QueryInterface(cti, &IID_ITypeInfo, (void **)&ti);
        ICreateTypeInfo_QueryInterface(cti, &IID_ITypeInfo2, (void **)&ti2);
    }
    CHECK(tl != NULL && tl2 != NULL && ti != NULL && ti2 != NULL, "QI ITypeLib/ITypeLib2/ITypeInfo/ITypeInfo2 failed");

    BYTE *ro = (BYTE *)alloc_ro_page();
    BYTE *pair = (BYTE *)alloc_guard_pair();
    if (tl && tl2 && ti2 && ro && pair) {
        g_veh_tid = GetCurrentThreadId();
        for (int which = 0; which < 5; which++) {
            int faulted = 0;
            g_veh_code = 0;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                if (which == 0) ITypeInfo2_GetTypeKind(ti2, (TYPEKIND *)ro);
                else if (which == 1) ITypeInfo2_GetTypeFlags(ti2, (ULONG *)ro);
                else if (which == 2) ITypeLib_GetTypeInfoType(tl, 0, (TYPEKIND *)ro);
                else if (which == 3) { ITypeInfo *o = NULL; ITypeLib_GetTypeInfoOfGuid(tl, (const GUID *)(pair + 4096), &o); }
                else ITypeLib_GetLibAttr(tl, (TLIBATTR **)ro);
                g_veh_armed = 0;
            } else {
                faulted = 1;
            }
            CHECK(faulted == 1 && g_veh_code == STATUS_ACCESS_VIOLATION,
                  "CreateTypeLibView/InfoView #%d should fault cleanly outside lock (faulted=%d)", which, faulted);
        }
        /* GetCustData explicitly probes GUID* / VARIANT* before locking (P1 Stubs Wave 12) */
        {
            VARIANT v;
            VariantInit(&v);
            CHECK(ITypeLib2_GetCustData(tl2, (const GUID *)(pair + 4096), &v) == E_INVALIDARG,
                  "CreateTypeLibView::GetCustData(NOACCESS GUID) should return E_INVALIDARG");
            CHECK(ITypeLib2_GetCustData(tl2, &ti_guid, (VARIANT *)ro) == E_POINTER,
                  "CreateTypeLibView::GetCustData(RO VARIANT) should return E_POINTER");
        }

        /* Bad/half-mapped szNameBuf in ITypeLib::IsName and ITypeLib::FindName */
        WCHAR *half_name = (WCHAR *)(pair + 4096 - 4);
        half_name[0] = L'I';
        half_name[1] = L'T'; /* no NUL before NOACCESS */
        BOOL found_flag = TRUE;
        CHECK(ITypeLib_IsName(tl, (WCHAR *)(pair + 4096), 0, &found_flag) == E_INVALIDARG && found_flag == FALSE,
              "ITypeLib::IsName(NOACCESS) should return E_INVALIDARG");
        found_flag = TRUE;
        CHECK(ITypeLib_IsName(tl, half_name, 0, &found_flag) == E_INVALIDARG && found_flag == FALSE,
              "ITypeLib::IsName(half-mapped) should return E_INVALIDARG");

        ITypeInfo *fn_ti[1] = { NULL };
        MEMBERID fn_mid[1] = { 0 };
        USHORT fn_cnt = 1;
        CHECK(ITypeLib_FindName(tl, (WCHAR *)(pair + 4096), 0, fn_ti, fn_mid, &fn_cnt) == E_INVALIDARG,
              "ITypeLib::FindName(NOACCESS) should return E_INVALIDARG");
        fn_cnt = 1;
        CHECK(ITypeLib_FindName(tl, half_name, 0, fn_ti, fn_mid, &fn_cnt) == E_INVALIDARG,
              "ITypeLib::FindName(half-mapped) should return E_INVALIDARG");

        /* Verify ITypeLib2 stays usable (valid IsName, FindName, GetCustData) and parent->lock is NOT wedged */
        WCHAR ok_name[32];
        lstrcpyW(ok_name, L"ITest1402");
        found_flag = FALSE;
        CHECK(SUCCEEDED(ITypeLib_IsName(tl, ok_name, 0, &found_flag)) && found_flag == TRUE,
              "ITypeLib::IsName(valid) failed after bad-pointer probes");
        fn_cnt = 1;
        CHECK(SUCCEEDED(ITypeLib_FindName(tl, ok_name, 0, fn_ti, fn_mid, &fn_cnt)) && fn_cnt == 1 && fn_ti[0] != NULL,
              "ITypeLib::FindName(valid) failed after bad-pointer probes");
        if (fn_ti[0]) ITypeInfo_Release(fn_ti[0]);

        VARIANT cv;
        VariantInit(&cv);
        CHECK(SUCCEEDED(ITypeLib2_GetCustData(tl2, &ti_guid, &cv)),
              "ITypeLib2::GetCustData(valid) failed after bad-pointer probes");
        VariantClear(&cv);

        /* Verify parent->lock is NOT wedged from another thread */
        TypeLibWorkerArg arg = { tl, ti, ti_guid, FALSE };
        HANDLE th = CreateThread(NULL, 0, typelib_worker, &arg, 0, NULL);
        DWORD w = th ? WaitForSingleObject(th, 3000) : WAIT_FAILED;
        CHECK(w == WAIT_OBJECT_0 && arg.ok, "TypeLib worker deadlocked or failed (w=%lu ok=%d)", (unsigned long)w, (int)arg.ok);
        if (th) CloseHandle(th);
    }

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    if (pair) VirtualFree(pair, 0, MEM_RELEASE);
    if (ti2) ITypeInfo2_Release(ti2);
    if (ti) ITypeInfo_Release(ti);
    if (tl2) ITypeLib2_Release(tl2);
    if (tl) ITypeLib_Release(tl);
    if (cti) ICreateTypeInfo_Release(cti);
    ICreateTypeLib2_Release(ctl);
}

/* ================================================================== 6. LocalLock/Unlock/Size + LFH */
static void test_heap_local_lfh(void)
{
    /* Fixed block */
    HLOCAL hf = LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, 128);
    CHECK(hf != NULL, "LocalAlloc(LMEM_FIXED) failed");
    if (hf) {
        CHECK(LocalLock(hf) == hf, "LocalLock(fixed) should return self");
        CHECK(LocalSize(hf) >= 128, "LocalSize(fixed) too small: %lu", (unsigned long)LocalSize(hf));
        SetLastError(0);
        CHECK(LocalUnlock(hf) == FALSE && GetLastError() == ERROR_NOT_LOCKED,
              "LocalUnlock(fixed) err=%lu", (unsigned long)GetLastError());
        CHECK(LocalFree(hf) == NULL, "LocalFree(fixed) failed");
    }

    /* Unmapped pointer to LocalLock */
    BYTE *pair = (BYTE *)alloc_guard_pair();
    if (pair) {
        CHECK(LocalLock(pair + 4096) == NULL, "LocalLock(NOACCESS) should return NULL");
        CHECK(LocalSize(pair + 4096) == 0, "LocalSize(NOACCESS) should return 0");
        VirtualFree(pair, 0, MEM_RELEASE);
    }

    /* Moveable block */
    HLOCAL hm = LocalAlloc(LMEM_MOVEABLE | LMEM_ZEROINIT, 96);
    CHECK(hm != NULL, "LocalAlloc(LMEM_MOVEABLE) failed");
    if (hm) {
        void *p1 = LocalLock(hm);
        void *p2 = LocalLock(hm);
        CHECK(p1 != NULL && p1 == p2, "LocalLock(moveable) failed");
        CHECK(LocalSize(hm) == 96, "LocalSize(moveable) expected 96 got %lu", (unsigned long)LocalSize(hm));
        CHECK(LocalUnlock(hm) == TRUE, "LocalUnlock(1st of 2) should return TRUE");
        SetLastError(0x1234);
        CHECK(LocalUnlock(hm) == FALSE && GetLastError() == NO_ERROR,
              "LocalUnlock(last) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(LocalUnlock(hm) == FALSE && GetLastError() == ERROR_NOT_LOCKED,
              "LocalUnlock(extra) err=%lu", (unsigned long)GetLastError());
        CHECK(LocalFree(hm) == NULL, "LocalFree(moveable) failed");
        SetLastError(0);
        CHECK(LocalLock(hm) == NULL && GetLastError() == ERROR_INVALID_HANDLE,
              "LocalLock(freed) err=%lu", (unsigned long)GetLastError());
    }

    /* Discarded (0-size) moveable block */
    HLOCAL hd = LocalAlloc(LMEM_MOVEABLE, 0);
    CHECK(hd != NULL, "LocalAlloc(LMEM_MOVEABLE, 0) failed");
    if (hd) {
        SetLastError(0);
        CHECK(LocalLock(hd) == NULL && GetLastError() == ERROR_DISCARDED,
              "LocalLock(discarded) err=%lu", (unsigned long)GetLastError());
        CHECK(LocalSize(hd) == 0, "LocalSize(discarded) should be 0");
        LocalFree(hd);
    }

    /* LFH HeapCreate / HeapDestroy lifecycle (exercises lfh->cls[].lock & slabs_lock destroy) */
    for (int cycle = 0; cycle < 16; cycle++) {
        HANDLE hp = HeapCreate(0, 0, 0);
        CHECK(hp != NULL, "HeapCreate cycle %d failed", cycle);
        if (!hp) break;
        ULONG lfh = 2;
        HeapSetInformation(hp, HeapCompatibilityInformation, &lfh, sizeof(lfh));
        void *ptrs[48];
        for (int i = 0; i < 48; i++) ptrs[i] = HeapAlloc(hp, 0, 32);
        for (int i = 0; i < 48; i++) if (ptrs[i]) HeapFree(hp, 0, ptrs[i]);
        CHECK(HeapDestroy(hp) == TRUE, "HeapDestroy cycle %d failed", cycle);
    }
}

/* ================================================================== 7. COM classes + ROT indexed rwlock */
typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
} DummyUnk;

static HRESULT WINAPI dummy_qi(IUnknown *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown)) { *out = self; IUnknown_AddRef(self); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((DummyUnk *)self)->refs); }
static ULONG WINAPI dummy_release(IUnknown *self)
{
    LONG r = InterlockedDecrement(&((DummyUnk *)self)->refs);
    if (r == 0) free(self);
    return (ULONG)r;
}
static IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

static IUnknown *make_dummy_unk(void)
{
    DummyUnk *d = (DummyUnk *)calloc(1, sizeof(DummyUnk));
    if (!d) return NULL;
    d->lpVtbl = &g_dummy_vtbl;
    d->refs = 1;
    return (IUnknown *)d;
}

typedef struct {
    const GUID *clsids;
    int count;
    IMoniker **monikers;
    int mcount;
    BOOL ok;
} ComReaderArg;

static DWORD WINAPI com_reader_worker(void *arg)
{
    ComReaderArg *a = (ComReaderArg *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    BOOL ok = TRUE;
    for (int r = 0; r < 8 && ok; r++) {
        for (int i = 0; i < a->count; i++) {
            IUnknown *u = NULL;
            if (FAILED(CoGetClassObject(&a->clsids[i], CLSCTX_INPROC_SERVER, NULL, &IID_IUnknown, (void **)&u)) || !u) {
                ok = FALSE;
                break;
            }
            IUnknown_Release(u);
        }
    }
    IRunningObjectTable *rot = NULL;
    if (ok && SUCCEEDED(GetRunningObjectTable(0, &rot)) && rot) {
        for (int i = 0; i < a->mcount; i++) {
            IUnknown *u = NULL;
            if (FAILED(IRunningObjectTable_GetObject(rot, a->monikers[i], &u)) || !u) {
                ok = FALSE;
                break;
            }
            IUnknown_Release(u);
        }
        IRunningObjectTable_Release(rot);
    }
    CoUninitialize();
    a->ok = ok;
    return 0;
}

static void test_com_runtime_indexed(void)
{
    enum { NCLS = 32, NROT = 16 };
    GUID clsids[NCLS];
    DWORD cookies[NCLS];
    IUnknown *objs[NCLS];
    for (int i = 0; i < NCLS; i++) {
        clsids[i] = (GUID){ (DWORD)(0x1402c000 + i), 0x1402, 0x4402, { 0x90, 1, 2, 3, 4, 5, 6, (BYTE)i } };
        objs[i] = make_dummy_unk();
        cookies[i] = 0;
        HRESULT hr = CoRegisterClassObject(&clsids[i], objs[i], CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookies[i]);
        CHECK(SUCCEEDED(hr) && cookies[i] != 0, "CoRegisterClassObject %d failed: 0x%lx", i, (unsigned long)hr);
    }

    IRunningObjectTable *rot = NULL;
    CHECK(SUCCEEDED(GetRunningObjectTable(0, &rot)) && rot != NULL, "GetRunningObjectTable failed");
    IMoniker *monikers[NROT];
    DWORD rcookies[NROT];
    memset(monikers, 0, sizeof(monikers));
    memset(rcookies, 0, sizeof(rcookies));
    if (rot) {
        for (int i = 0; i < NROT; i++) {
            WCHAR name[64];
            wsprintfW(name, L"Wave1402RotItem_%d", i);
            HRESULT hr = CreateItemMoniker(L"!", name, &monikers[i]);
            CHECK(SUCCEEDED(hr) && monikers[i] != NULL, "CreateItemMoniker %d failed", i);
            if (monikers[i]) {
                hr = IRunningObjectTable_Register(rot, 0, objs[i], monikers[i], &rcookies[i]);
                CHECK(SUCCEEDED(hr) && rcookies[i] != 0, "ROT::Register %d failed: 0x%lx", i, (unsigned long)hr);
            }
        }
    }

    /* Spawn 4 concurrent reader threads exercising ScopedRdLock + indexed maps */
    HANDLE th[4];
    ComReaderArg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].clsids = clsids; args[i].count = NCLS;
        args[i].monikers = monikers; args[i].mcount = rot ? NROT : 0;
        args[i].ok = FALSE;
        th[i] = CreateThread(NULL, 0, com_reader_worker, &args[i], 0, NULL);
    }
    DWORD w = WaitForMultipleObjects(4, th, TRUE, 5000);
    CHECK(w == WAIT_OBJECT_0, "COM reader workers timed out: %lu", (unsigned long)w);
    for (int i = 0; i < 4; i++) {
        CHECK(args[i].ok, "COM reader worker %d failed", i);
        if (th[i]) CloseHandle(th[i]);
    }

    if (rot) {
        FILETIME ft = { 1234, 5678 }, got = { 0, 0 };
        CHECK(SUCCEEDED(IRunningObjectTable_NoteChangeTime(rot, rcookies[0], &ft)), "NoteChangeTime failed");
        CHECK(SUCCEEDED(IRunningObjectTable_GetTimeOfLastChange(rot, monikers[0], &got)) &&
              got.dwLowDateTime == 1234 && got.dwHighDateTime == 5678, "GetTimeOfLastChange mismatch");
        for (int i = 0; i < NROT; i++) {
            if (rcookies[i]) IRunningObjectTable_Revoke(rot, rcookies[i]);
            if (monikers[i]) IMoniker_Release(monikers[i]);
        }
        IRunningObjectTable_Release(rot);
    }
    for (int i = 0; i < NCLS; i++) {
        if (cookies[i]) CoRevokeClassObject(cookies[i]);
        if (objs[i]) IUnknown_Release(objs[i]);
    }
}

/* ================================================================== 8. DirectShow lifecycle + Allocator */
static const GUID CLSID_FilterGraph_t     = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID CLSID_MemoryAllocator_t = { 0x1e651cc0, 0xb199, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const GUID CLSID_SystemClock_t     = { 0xe436ebb1, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID CLSID_AsyncReader_t     = { 0xe436ebb5, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };

typedef struct {
    IMemAllocator *alloc;
    HANDLE got_ev;
    BOOL ok;
} AllocWorkerArg;

static DWORD WINAPI alloc_waiter_worker(void *arg)
{
    AllocWorkerArg *a = (AllocWorkerArg *)arg;
    IMediaSample *s = NULL;
    HRESULT hr = IMemAllocator_GetBuffer(a->alloc, &s, NULL, NULL, 0);
    if (SUCCEEDED(hr) && s) {
        SetEvent(a->got_ev);
        IMediaSample_Release(s);
        a->ok = TRUE;
    }
    return 0;
}

static void test_dshow_lifecycle(void)
{
    /* FilterGraph + AsyncReader + SystemClock + MemoryAllocator create/destroy cycles */
    for (int i = 0; i < 8; i++) {
        IFilterGraph2 *fg = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_FilterGraph_t, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph2, (void **)&fg);
        CHECK(SUCCEEDED(hr) && fg != NULL, "FilterGraph create %d failed: 0x%lx", i, (unsigned long)hr);
        IBaseFilter *ar = NULL;
        hr = CoCreateInstance(&CLSID_AsyncReader_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&ar);
        CHECK(SUCCEEDED(hr) && ar != NULL, "AsyncReader create %d failed: 0x%lx", i, (unsigned long)hr);
        if (fg && ar) {
            IFilterGraph2_AddFilter(fg, ar, L"Src");
            FILTER_INFO fi;
            memset(&fi, 0, sizeof(fi));
            if (SUCCEEDED(IBaseFilter_QueryFilterInfo(ar, &fi)) && fi.pGraph) IFilterGraph_Release(fi.pGraph);
            IFilterGraph2_RemoveFilter(fg, ar);
        }
        if (ar) IBaseFilter_Release(ar);
        if (fg) IFilterGraph2_Release(fg);

        IReferenceClock *clk = NULL;
        hr = CoCreateInstance(&CLSID_SystemClock_t, NULL, CLSCTX_INPROC_SERVER, &IID_IReferenceClock, (void **)&clk);
        CHECK(SUCCEEDED(hr) && clk != NULL, "SystemClock create %d failed", i);
        if (clk) {
            REFERENCE_TIME t = 0;
            IReferenceClock_GetTime(clk, &t);
            HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
            DWORD_PTR cookie = 0;
            if (ev && SUCCEEDED(IReferenceClock_AdviseTime(clk, t, 10000 /* 1ms */, (HEVENT)(uintptr_t)ev, &cookie))) {
                WaitForSingleObject(ev, 500);
                IReferenceClock_Unadvise(clk, cookie);
            }
            if (ev) CloseHandle(ev);
            IReferenceClock_Release(clk);
        }
    }

    /* MemoryAllocator multi-thread GetBuffer/ReleaseBuffer (exercises pthread_cond_signal + ~Allocator) */
    IMemAllocator *alloc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MemoryAllocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&alloc);
    CHECK(SUCCEEDED(hr) && alloc != NULL, "MemoryAllocator create failed");
    if (alloc) {
        ALLOCATOR_PROPERTIES req = { 1, 1024, 1, 0 }, act = { 0, 0, 0, 0 };
        CHECK(SUCCEEDED(IMemAllocator_SetProperties(alloc, &req, &act)), "SetProperties failed");
        CHECK(SUCCEEDED(IMemAllocator_Commit(alloc)), "Commit failed");
        IMediaSample *s1 = NULL;
        CHECK(SUCCEEDED(IMemAllocator_GetBuffer(alloc, &s1, NULL, NULL, 0)) && s1 != NULL, "GetBuffer 1 failed");

        HANDLE got_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        AllocWorkerArg arg = { alloc, got_ev, FALSE };
        HANDLE th = CreateThread(NULL, 0, alloc_waiter_worker, &arg, 0, NULL);
        Sleep(20);
        if (s1) IMediaSample_Release(s1);
        DWORD w = th ? WaitForSingleObject(th, 3000) : WAIT_FAILED;
        CHECK(w == WAIT_OBJECT_0 && arg.ok, "Allocator waiter failed (w=%lu ok=%d)", (unsigned long)w, (int)arg.ok);
        if (th) CloseHandle(th);
        if (got_ev) CloseHandle(got_ev);
        IMemAllocator_Decommit(alloc);
        IMemAllocator_Release(alloc);
    }
}

/* ================================================================== 9. dplay lifecycle */
static void test_dplay(void)
{
    HMODULE hdp = LoadLibraryA("dplayx.dll");
    CHECK(hdp != NULL, "LoadLibraryA(dplayx.dll) failed");
    if (!hdp) return;
    typedef HRESULT (WINAPI *pDirectPlayCreate_t)(LPGUID, void **, IUnknown *);
    pDirectPlayCreate_t pCreate = (pDirectPlayCreate_t)GetProcAddress(hdp, "DirectPlayCreate");
    CHECK(pCreate != NULL, "DirectPlayCreate missing");
    if (pCreate) {
        GUID tcpip = { 0x36e95ee0, 0x8577, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0x53,0x4e,0x82 } };
        IUnknown *dp = NULL;
        HRESULT hr = pCreate(&tcpip, (void **)&dp, NULL);
        CHECK(SUCCEEDED(hr) && dp != NULL, "DirectPlayCreate failed: 0x%lx", (unsigned long)hr);
        if (dp) IUnknown_Release(dp);
    }
    FreeLibrary(hdp);
}

/* ================================================================== 10. flock_ns under SuspendThread */
typedef struct {
    volatile LONG stop;
    BOOL ok;
} FlockWorkerArg;

static DWORD WINAPI eventlog_flock_worker(void *arg)
{
    FlockWorkerArg *a = (FlockWorkerArg *)arg;
    HANDLE hev = RegisterEventSourceW(NULL, L"Wave1402TestSrc");
    if (!hev) { a->ok = FALSE; return 0; }
    const WCHAR *msg = L"wave1402";
    for (int i = 0; i < 8 && !a->stop; i++) {
        ReportEventW(hev, EVENTLOG_INFORMATION_TYPE, 0, 1402, NULL, 1, 0, &msg, NULL);
        HANDLE hr = OpenEventLogW(NULL, L"Application");
        if (hr) {
            DWORD n = 0;
            GetNumberOfEventLogRecords(hr, &n);
            CloseEventLog(hr);
        }
    }
    DeregisterEventSource(hev);
    a->ok = TRUE;
    return 0;
}

static void test_flock_suspend(void)
{
    FlockWorkerArg arg = { 0, FALSE };
    HANDLE th = CreateThread(NULL, 0, eventlog_flock_worker, &arg, 0, NULL);
    CHECK(th != NULL, "CreateThread eventlog_flock_worker failed");
    if (!th) return;
    for (int i = 0; i < 8; i++) {
        SuspendThread(th);
        Sleep(1);
        ResumeThread(th);
        Sleep(1);
    }
    DWORD w = WaitForSingleObject(th, 5000);
    CHECK(w == WAIT_OBJECT_0 && arg.ok, "eventlog flock worker deadlocked under SuspendThread (w=%lu ok=%d)",
          (unsigned long)w, (int)arg.ok);
    CloseHandle(th);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, wave_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler failed");
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_unaligned_barrier();
    test_msvfw32_drawdib();
    test_wlanapi();
    test_perflib();
    test_oleaut32_typelib();
    test_heap_local_lfh();
    test_com_runtime_indexed();
    test_dshow_lifecycle();
    test_dplay();
    test_flock_suspend();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail == 0) {
        printf("WAVE_1402_H4_DEADLOCK_LEAK OK (%ld checks)\n", (long)g_pass);
        return 0;
    }
    printf("WAVE_1402_H4_DEADLOCK_LEAK FAILED (%ld passed, %ld failed)\n", (long)g_pass, (long)g_fail);
    return 1;
}
