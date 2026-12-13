/*
 * Wave 886A regression tests:
 *  1. Fresh OS-zeroed xheap segments skip redundant full-buffer memset (AllocADsMem / MoCreateMediaType /
 *     MoInitMediaType / HeapAlloc(HEAP_ZERO_MEMORY)), while still clearing xh_link words and still zeroing
 *     recycled chunks.
 *  2. prntvpt!BindPTProviderThunk + winspool CUPS enumeration returns in <500ms without 1s mDNS stall.
 *  3. winmm!timeSetEvent rejects invalid flags (bit 0x2, conflicting 0x30) and non-executable timer/mmTaskCreate
 *     callbacks do not fault on background threads (keeping waveInGetDevCapsA clean).
 *  4. gdiplus!GdipAlloc/GdipFree use process heap (bogus GdipFree never calls glibc abort), and
 *     GdipReversePath / GdipPathIter* / GdipSetPenBrushFill validate handles via gp_obj_valid.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL [L%d]: %s\n", __LINE__, (msg)); g_fails++; } \
} while (0)

typedef void *(WINAPI *fn_AllocADsMem)(DWORD);
typedef BOOL (WINAPI *fn_FreeADsMem)(void *);
typedef HRESULT (WINAPI *fn_MoCreateMediaType)(void **, DWORD);
typedef HRESULT (WINAPI *fn_MoDeleteMediaType)(void *);
typedef HRESULT (WINAPI *fn_MoInitMediaType)(void *, DWORD);
typedef HRESULT (WINAPI *fn_MoFreeMediaType)(void *);
typedef HRESULT (WINAPI *fn_BindPTProviderThunk)(LPCWSTR, DWORD, DWORD, void **, DWORD *);
typedef UINT (WINAPI *fn_timeSetEvent)(UINT, UINT, void *, DWORD_PTR, UINT);
typedef UINT (WINAPI *fn_timeKillEvent)(UINT);
typedef UINT (WINAPI *fn_mmTaskCreate)(void (__cdecl *)(DWORD_PTR), HANDLE *, DWORD_PTR);
typedef UINT (WINAPI *fn_waveInGetDevCapsA)(UINT_PTR, void *, UINT);

typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput_;
typedef int (WINAPI *fn_GdiplusStartup)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
typedef void (WINAPI *fn_GdiplusShutdown)(ULONG_PTR);
typedef void *(WINAPI *fn_GdipAlloc)(SIZE_T);
typedef void (WINAPI *fn_GdipFree)(void *);
typedef int (WINAPI *fn_GdipCreatePath)(int, void **);
typedef int (WINAPI *fn_GdipDeletePath)(void *);
typedef int (WINAPI *fn_GdipAddPathLine)(void *, float, float, float, float);
typedef int (WINAPI *fn_GdipReversePath)(void *);
typedef int (WINAPI *fn_GdipGetPointCount)(void *, int *);
typedef int (WINAPI *fn_GdipCreatePathIter)(void **, void *);
typedef int (WINAPI *fn_GdipDeletePathIter)(void *);
typedef int (WINAPI *fn_GdipPathIterNextSubpath)(void *, int *, int *, int *, BOOL *);
typedef int (WINAPI *fn_GdipPathIterNextSubpathPath)(void *, int *, void *, BOOL *);
typedef int (WINAPI *fn_GdipPathIterNextMarker)(void *, int *, int *, int *);
typedef int (WINAPI *fn_GdipPathIterNextMarkerPath)(void *, int *, void *);
typedef int (WINAPI *fn_GdipSetPenBrushFill)(void *, void *);

static volatile DWORD_PTR g_task_got;
static void __cdecl valid_task_cb(DWORD_PTR inst) { g_task_got = inst; }
static void WINAPI valid_timer_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)id; (void)msg; (void)user; (void)dw1; (void)dw2;
}

static void test_heap_zero_fast(void)
{
    /* Fresh large HeapAlloc(HEAP_ZERO_MEMORY) must zero first/last words (xh_link) and middle */
    HANDLE h = HeapCreate(0, 0, 0);
    CHECK(h != NULL, "HeapCreate");
    if (h) {
        size_t sz = 4 * 1024 * 1024;
        uint8_t *p = (uint8_t *)HeapAlloc(h, HEAP_ZERO_MEMORY, sz);
        CHECK(p != NULL, "HeapAlloc 4 MiB HEAP_ZERO_MEMORY");
        if (p) {
            CHECK(((size_t *)p)[0] == 0, "fresh large block first word zero");
            CHECK(p[sz / 2] == 0 && p[sz - 1] == 0, "fresh large block middle/last byte zero");
            memset(p, 0xA5, 4096);
            p[sz - 1] = 0x5A;
            HeapFree(h, 0, p);
        }
        /* Recycled chunk must still be zeroed by HEAP_ZERO_MEMORY */
        uint8_t *p2 = (uint8_t *)HeapAlloc(h, HEAP_ZERO_MEMORY, sz);
        CHECK(p2 != NULL, "recycled HeapAlloc 4 MiB HEAP_ZERO_MEMORY");
        if (p2) {
            CHECK(p2[0] == 0 && p2[4095] == 0 && p2[sz - 1] == 0, "recycled block fully zeroed");
            HeapFree(h, 0, p2);
        }
        HeapDestroy(h);
    }

#ifdef _WIN64
    /* 64-bit huge zero-init allocations must finish in <500ms without faulting 500k pages */
    HMODULE ads = LoadLibraryA("activeds.dll");
    CHECK(ads != NULL, "LoadLibrary activeds.dll");
    if (ads) {
        fn_AllocADsMem pAlloc = (fn_AllocADsMem)GetProcAddress(ads, "AllocADsMem");
        fn_FreeADsMem pFree = (fn_FreeADsMem)GetProcAddress(ads, "FreeADsMem");
        CHECK(pAlloc && pFree, "AllocADsMem/FreeADsMem exports");
        if (pAlloc && pFree) {
            DWORD t0 = GetTickCount();
            uint8_t *q = (uint8_t *)pAlloc(0x7F55AA55u);
            DWORD dt = GetTickCount() - t0;
            CHECK(q != NULL, "AllocADsMem(0x7F55AA55) non-NULL on x64");
            CHECK(dt < 500, "AllocADsMem(0x7F55AA55) completes in <500ms");
            if (q) {
                CHECK(q[0] == 0 && q[0x7F55AA54u] == 0, "AllocADsMem endpoints zeroed");
                CHECK(pFree(q), "FreeADsMem huge block");
            }
        }
    }

    HMODULE dmo = LoadLibraryA("msdmo.dll");
    CHECK(dmo != NULL, "LoadLibrary msdmo.dll");
    if (dmo) {
        fn_MoCreateMediaType pCreate = (fn_MoCreateMediaType)GetProcAddress(dmo, "MoCreateMediaType");
        fn_MoDeleteMediaType pDelete = (fn_MoDeleteMediaType)GetProcAddress(dmo, "MoDeleteMediaType");
        fn_MoInitMediaType pInit = (fn_MoInitMediaType)GetProcAddress(dmo, "MoInitMediaType");
        fn_MoFreeMediaType pFreeMt = (fn_MoFreeMediaType)GetProcAddress(dmo, "MoFreeMediaType");
        CHECK(pCreate && pDelete && pInit && pFreeMt, "msdmo exports");
        if (pCreate && pDelete && pInit && pFreeMt) {
            void *mt = NULL;
            DWORD t0 = GetTickCount();
            HRESULT hr = pCreate(&mt, 0x7F55AA55u);
            DWORD dt = GetTickCount() - t0;
            CHECK(hr == S_OK && mt != NULL, "MoCreateMediaType(0x7F55AA55) S_OK on x64");
            CHECK(dt < 500, "MoCreateMediaType(0x7F55AA55) completes in <500ms");
            if (mt) pDelete(mt);

            uint8_t mt_buf[128];
            memset(mt_buf, 0xCC, sizeof(mt_buf));
            t0 = GetTickCount();
            hr = pInit(mt_buf, 0x7F55AA55u);
            dt = GetTickCount() - t0;
            CHECK(hr == S_OK, "MoInitMediaType(0x7F55AA55) S_OK on x64");
            CHECK(dt < 500, "MoInitMediaType(0x7F55AA55) completes in <500ms");
            if (hr == S_OK) pFreeMt(mt_buf);
        }
    }
#endif
}

static void test_prntvpt_fast(void)
{
    HMODULE pt = LoadLibraryA("prntvpt.dll");
    CHECK(pt != NULL, "LoadLibrary prntvpt.dll");
    if (!pt) return;
    fn_BindPTProviderThunk pBind = (fn_BindPTProviderThunk)GetProcAddress(pt, "BindPTProviderThunk");
    CHECK(pBind != NULL, "BindPTProviderThunk export");
    if (!pBind) return;
    void *prov = (void *)0x1234;
    DWORD used = 99;
    DWORD t0 = GetTickCount();
    HRESULT hr = pBind(L"NoSuchPrinter_Wave886A", 1, 1, &prov, &used);
    DWORD dt = GetTickCount() - t0;
    CHECK(hr == (HRESULT)0x80070709, "BindPTProviderThunk invalid printer returns 0x80070709");
    CHECK(dt < 500, "BindPTProviderThunk completes in <500ms without CUPS mDNS stall");
}

static void test_winmm_safety(void)
{
    HMODULE mm = LoadLibraryA("winmm.dll");
    CHECK(mm != NULL, "LoadLibrary winmm.dll");
    if (!mm) return;
    fn_timeSetEvent pSet = (fn_timeSetEvent)GetProcAddress(mm, "timeSetEvent");
    fn_timeKillEvent pKill = (fn_timeKillEvent)GetProcAddress(mm, "timeKillEvent");
    fn_mmTaskCreate pTask = (fn_mmTaskCreate)GetProcAddress(mm, "mmTaskCreate");
    fn_waveInGetDevCapsA pCaps = (fn_waveInGetDevCapsA)GetProcAddress(mm, "waveInGetDevCapsA");
    CHECK(pSet && pKill && pTask && pCaps, "winmm exports");
    if (!pSet || !pKill || !pTask || !pCaps) return;

    /* Invalid timeSetEvent flags must be rejected with 0 */
    CHECK(pSet(3, 3, (void *)valid_timer_cb, 0, 3) == 0, "timeSetEvent rejects invalid flag bit 0x2");
    CHECK(pSet(3, 3, (void *)valid_timer_cb, 0, 0x30) == 0, "timeSetEvent rejects EVENT_SET|EVENT_PULSE");

    /* Non-executable buffer as timer callback must not crash timer thread or poison waveInGetDevCapsA */
    static DWORD bad_cb[16];
    bad_cb[0] = 0xDEAD0001u;
    UINT tid = pSet(1, 1, (void *)bad_cb, 1, 1 /* TIME_PERIODIC */);
    Sleep(15);
    if (tid) pKill(tid);
    char caps_buf[128];
    CHECK(pCaps(0x7F55AA55u, caps_buf, sizeof(caps_buf)) == 2 /* MMSYSERR_BADDEVICEID */,
          "waveInGetDevCapsA returns BADDEVICEID cleanly after bogus timer");

    /* Non-executable buffer passed to mmTaskCreate must not crash worker thread */
    HANDLE h = NULL;
    CHECK(pTask((void (__cdecl *)(DWORD_PTR))bad_cb, &h, 1) == 0 && h != NULL, "mmTaskCreate with data ptr returns 0");
    if (h) {
        CHECK(WaitForSingleObject(h, 2000) == WAIT_OBJECT_0, "mmTaskCreate data-ptr worker exits cleanly");
        CloseHandle(h);
    }

    /* Valid mmTaskCreate callback still executes normally */
    g_task_got = 0;
    h = NULL;
    CHECK(pTask(valid_task_cb, &h, 0x5A5Au) == 0 && h != NULL, "mmTaskCreate valid callback");
    if (h) {
        CHECK(WaitForSingleObject(h, 2000) == WAIT_OBJECT_0, "valid mmTaskCreate worker finishes");
        CHECK(g_task_got == 0x5A5Au, "valid mmTaskCreate callback received inst");
        CloseHandle(h);
    }
}

static void test_gdiplus_safety(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary gdiplus.dll");
    if (!gp) return;
    fn_GdiplusStartup pStart = (fn_GdiplusStartup)GetProcAddress(gp, "GdiplusStartup");
    fn_GdiplusShutdown pStop = (fn_GdiplusShutdown)GetProcAddress(gp, "GdiplusShutdown");
    fn_GdipAlloc pAlloc = (fn_GdipAlloc)GetProcAddress(gp, "GdipAlloc");
    fn_GdipFree pFree = (fn_GdipFree)GetProcAddress(gp, "GdipFree");
    fn_GdipCreatePath pCreatePath = (fn_GdipCreatePath)GetProcAddress(gp, "GdipCreatePath");
    fn_GdipDeletePath pDeletePath = (fn_GdipDeletePath)GetProcAddress(gp, "GdipDeletePath");
    fn_GdipAddPathLine pAddLine = (fn_GdipAddPathLine)GetProcAddress(gp, "GdipAddPathLine");
    fn_GdipReversePath pReverse = (fn_GdipReversePath)GetProcAddress(gp, "GdipReversePath");
    fn_GdipGetPointCount pCount = (fn_GdipGetPointCount)GetProcAddress(gp, "GdipGetPointCount");
    fn_GdipCreatePathIter pCreateIter = (fn_GdipCreatePathIter)GetProcAddress(gp, "GdipCreatePathIter");
    fn_GdipDeletePathIter pDeleteIter = (fn_GdipDeletePathIter)GetProcAddress(gp, "GdipDeletePathIter");
    fn_GdipPathIterNextSubpath pNextSub = (fn_GdipPathIterNextSubpath)GetProcAddress(gp, "GdipPathIterNextSubpath");
    fn_GdipPathIterNextSubpathPath pNextSubP = (fn_GdipPathIterNextSubpathPath)GetProcAddress(gp, "GdipPathIterNextSubpathPath");
    fn_GdipPathIterNextMarker pNextMk = (fn_GdipPathIterNextMarker)GetProcAddress(gp, "GdipPathIterNextMarker");
    fn_GdipPathIterNextMarkerPath pNextMkP = (fn_GdipPathIterNextMarkerPath)GetProcAddress(gp, "GdipPathIterNextMarkerPath");
    fn_GdipSetPenBrushFill pSetPenBrush = (fn_GdipSetPenBrushFill)GetProcAddress(gp, "GdipSetPenBrushFill");
    CHECK(pStart && pStop && pAlloc && pFree && pReverse && pNextSub && pNextSubP && pNextMk && pNextMkP && pSetPenBrush,
          "gdiplus exports");
    if (!pStart || !pStop || !pAlloc || !pFree) return;

    ULONG_PTR tok = 0;
    GdiplusStartupInput_ in = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &in, NULL) == 0, "GdiplusStartup");

    /* GdipAlloc/GdipFree normal + bogus pointers must not glibc-abort */
    void *mem = pAlloc(64);
    CHECK(mem != NULL, "GdipAlloc(64)");
    if (mem) { memset(mem, 0x42, 64); pFree(mem); }
    pFree(NULL);
    pFree((void *)(uintptr_t)0xDEAD0001u);
    DWORD bogus[64];
    for (int i = 0; i < 64; i++) bogus[i] = 0x7F55AA55u;
    bogus[0] = 0xDEAD0001u;
    pFree(bogus);

    /* Bogus object pointers must return InvalidParameter (2), never crash/hang */
    int res = 0, s = 0, e = 0;
    BOOL closed = FALSE;
    CHECK(pReverse(bogus) == 2, "GdipReversePath(bogus) == InvalidParameter");
    CHECK(pNextSub(bogus, &res, &s, &e, &closed) == 2, "GdipPathIterNextSubpath(bogus) == InvalidParameter");
    CHECK(pNextSubP(bogus, &res, bogus, &closed) == 2, "GdipPathIterNextSubpathPath(bogus) == InvalidParameter");
    CHECK(pNextMk(bogus, &res, &s, &e) == 2, "GdipPathIterNextMarker(bogus) == InvalidParameter");
    CHECK(pNextMkP(bogus, &res, bogus) == 2, "GdipPathIterNextMarkerPath(bogus) == InvalidParameter");
    CHECK(pSetPenBrush(bogus, bogus) == 2, "GdipSetPenBrushFill(bogus) == InvalidParameter");

    /* Real path + iterator still work end-to-end */
    void *path = NULL, *iter = NULL;
    CHECK(pCreatePath(0, &path) == 0 && path != NULL, "GdipCreatePath");
    if (path) {
        CHECK(pAddLine(path, 0.f, 0.f, 10.f, 20.f) == 0, "GdipAddPathLine");
        CHECK(pReverse(path) == 0, "GdipReversePath valid");
        int n = 0;
        CHECK(pCount(path, &n) == 0 && n == 2, "GdipGetPointCount == 2");
        CHECK(pCreateIter(&iter, path) == 0 && iter != NULL, "GdipCreatePathIter");
        if (iter) {
            CHECK(pNextSub(iter, &res, &s, &e, &closed) == 0 && res == 2 && s == 0 && e == 1,
                  "GdipPathIterNextSubpath valid");
            CHECK(pDeleteIter(iter) == 0, "GdipDeletePathIter");
        }
        CHECK(pDeletePath(path) == 0, "GdipDeletePath");
    }

    pStop(tok);
}

int main(void)
{
    test_heap_zero_fast();
    test_prntvpt_fast();
    test_winmm_safety();
    test_gdiplus_safety();
    if (g_fails) { printf("WAVE_886A FAIL (%d)\n", g_fails); return 1; }
    printf("WAVE_886A OK\n");
    return 0;
}
