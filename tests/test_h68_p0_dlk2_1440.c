/*
 * Focused dual-arch regression test for Hunt 68 H68-DLK-02 [P0] & H68-DLK-04 [P1]:
 *   1. H68-DLK-02 (src/d3dkmt.cpp, src/vblank.cpp):
 *      - TerminateThread during D3DKMTWaitForVerticalBlankEvent2 (NumObjects >= 1),
 *        verifying off-stack cleanup node, PlainLock ev_wait_head unlinking, and
 *        deferred handle close / object release without ev_wait_head corruption,
 *        deadlock under concurrent SuspendThread, or resource leaks.
 *   2. H68-DLK-04 (src/util/gdeflate.h, src/dstorage.cpp):
 *      - TerminateThread during active multi-threaded GDeflate DecompressBuffer
 *        (<= 64 tiles inline_offsets AND > 64 tiles heap_offsets) with concurrent
 *        SuspendThread on the terminator, verifying O(1) non-blocking at_end=true
 *        batch abandonment, worker self-release, no stack/buffer UAF, and intact
 *        subsequent multi-threaded decompression.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <initguid.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define ST_SUCCESS           ((LONG)0x00000000L)
#define DS_COMP_GDEFLATE     1
#define E_DS_DECOMPRESSION_ERROR ((HRESULT)0x89240030L)

typedef struct { UINT hAdapter; LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO Adapters[16]; } KMT_ENUMADAPTERS;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER;
typedef struct { UINT hAdapter; UINT hDevice; UINT VidPnSourceId; } KMT_WAITVBLANK;
typedef struct {
    UINT hAdapter;
    UINT hDevice;
    UINT VidPnSourceId;
    UINT NumObjects;
    HANDLE ObjectHandleArray[8];
} KMT_WAITVBLANK2;

typedef LONG (WINAPI *pfn_D3DKMTEnumAdapters)(KMT_ENUMADAPTERS *);
typedef LONG (WINAPI *pfn_D3DKMTCloseAdapter)(const KMT_CLOSEADAPTER *);
typedef LONG (WINAPI *pfn_D3DKMTWaitForVerticalBlankEvent)(const KMT_WAITVBLANK *);
typedef LONG (WINAPI *pfn_D3DKMTWaitForVerticalBlankEvent2)(const KMT_WAITVBLANK2 *);

#define IUNK(T) \
    HRESULT (WINAPI *QueryInterface)(T *, REFIID, void **); \
    ULONG   (WINAPI *AddRef)(T *); \
    ULONG   (WINAPI *Release)(T *);

typedef struct IDStorageCompressionCodec { const struct { IUNK(struct IDStorageCompressionCodec)
    HRESULT (WINAPI *CompressBuffer)(struct IDStorageCompressionCodec *, const void *, size_t, INT32, void *, size_t, size_t *);
    HRESULT (WINAPI *DecompressBuffer)(struct IDStorageCompressionCodec *, const void *, size_t, void *, size_t, size_t *);
    size_t  (WINAPI *CompressBufferBound)(struct IDStorageCompressionCodec *, size_t);
} *lpVtbl; } IDStorageCompressionCodec;

DEFINE_GUID(IID_IDStorageCompressionCodec, 0x84ef5121, 0x9b43, 0x4d03, 0xb5, 0xc1, 0xcc, 0x34, 0x60, 0x6b, 0x26, 0x2d);

typedef HRESULT (WINAPI *pfn_DStorageCreateCompressionCodec)(UINT8, UINT32, REFIID, void **);

/* ---- Part 1: H68-DLK-02 (D3DKMTWaitForVerticalBlankEvent2 + TerminateThread) ---- */

typedef struct {
    pfn_D3DKMTWaitForVerticalBlankEvent2 fn;
    UINT hAdapter;
    HANDLE hEv1;
    HANDLE hEv2;
    UINT num_objs;
    volatile LONG entered;
} Vb2Arg;

static DWORD WINAPI vb2_waiter_thread(LPVOID param)
{
    Vb2Arg *a = (Vb2Arg *)param;
    KMT_WAITVBLANK2 req;
    memset(&req, 0, sizeof(req));
    req.hAdapter = a->hAdapter;
    req.VidPnSourceId = 0;
    req.NumObjects = a->num_objs;
    req.ObjectHandleArray[0] = a->hEv1;
    req.ObjectHandleArray[1] = a->hEv2;
    InterlockedExchange(&a->entered, 1);
    for (;;) {
        LONG st = a->fn(&req);
        if (st != ST_SUCCESS) break;
    }
    return 0;
}

typedef struct {
    HANDLE hTarget;
    volatile LONG stop;
    volatile LONG cycles;
} SuspPokeArg;

static DWORD WINAPI suspend_poke_thread(LPVOID param)
{
    SuspPokeArg *a = (SuspPokeArg *)param;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        DWORD sc = SuspendThread(a->hTarget);
        if (sc != (DWORD)-1) {
            ResumeThread(a->hTarget);
            InterlockedIncrement(&a->cycles);
        }
        Sleep(1);
    }
    return 0;
}

static void test_h68_dlk02_vblank2(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibraryA(gdi32.dll) failed");
    if (!gdi) return;

    pfn_D3DKMTEnumAdapters pEnum = (pfn_D3DKMTEnumAdapters)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    pfn_D3DKMTCloseAdapter pClose = (pfn_D3DKMTCloseAdapter)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    pfn_D3DKMTWaitForVerticalBlankEvent pWait1 = (pfn_D3DKMTWaitForVerticalBlankEvent)(void *)GetProcAddress(gdi, "D3DKMTWaitForVerticalBlankEvent");
    pfn_D3DKMTWaitForVerticalBlankEvent2 pWait2 = (pfn_D3DKMTWaitForVerticalBlankEvent2)(void *)GetProcAddress(gdi, "D3DKMTWaitForVerticalBlankEvent2");
    CHECK(pEnum && pClose && pWait1 && pWait2, "missing D3DKMT vblank exports");
    if (!pEnum || !pClose || !pWait1 || !pWait2) return;

    KMT_ENUMADAPTERS ea;
    memset(&ea, 0, sizeof(ea));
    LONG st = pEnum(&ea);
    CHECK(st == ST_SUCCESS && ea.NumAdapters >= 1, "D3DKMTEnumAdapters st=%#lx n=%lu", (unsigned long)st, (unsigned long)ea.NumAdapters);
    if (st != ST_SUCCESS || ea.NumAdapters == 0) return;

    UINT hAdapter = ea.Adapters[0].hAdapter;
    HANDLE ev1 = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev2 = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev_sig = CreateEventA(NULL, TRUE, TRUE, NULL);
    CHECK(ev1 && ev2 && ev_sig, "CreateEvent failed");

    /* Baseline: signaled event returns immediately; unsignaled event returns on next vblank. */
    KMT_WAITVBLANK2 req;
    memset(&req, 0, sizeof(req));
    req.hAdapter = hAdapter;
    req.VidPnSourceId = 0;
    req.NumObjects = 1;
    req.ObjectHandleArray[0] = ev_sig;
    CHECK(pWait2(&req) == ST_SUCCESS, "baseline signaled WaitForVerticalBlankEvent2 failed");

    req.ObjectHandleArray[0] = ev1;
    CHECK(pWait2(&req) == ST_SUCCESS, "baseline unsignaled WaitForVerticalBlankEvent2 failed");

    /* TerminateThread stress while concurrent SuspendThread pokes the terminator + sibling waiter. */
    HANDLE hSelfDup = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &hSelfDup,
                    THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION, FALSE, 0);
    SuspPokeArg sp = { hSelfDup, 0, 0 };
    HANDLE hPoker = hSelfDup ? CreateThread(NULL, 0, suspend_poke_thread, &sp, 0, NULL) : NULL;

    for (int iter = 0; iter < 24; iter++) {
        Vb2Arg a = { pWait2, hAdapter, ev1, ev2, (iter & 1) ? 2u : 1u, 0 };
        HANDLE th = CreateThread(NULL, 0, vb2_waiter_thread, &a, 0, NULL);
        CHECK(th != NULL, "vb2 CreateThread iter=%d failed", iter);
        if (!th) break;
        while (!InterlockedCompareExchange(&a.entered, 0, 0)) Sleep(0);
        /* Let the thread enter kmt_wait_vblank2_slow and register in ev_wait_head. */
        Sleep((iter % 3) + 1);
        CHECK(TerminateThread(th, 0xBEEF) != 0, "TerminateThread(vb2) iter=%d failed", iter);
        DWORD w = WaitForSingleObject(th, 5000);
        CHECK(w == WAIT_OBJECT_0, "vb2 thread join hung iter=%d w=%lu", iter, (unsigned long)w);
        CloseHandle(th);
    }

    if (hPoker) {
        InterlockedExchange(&sp.stop, 1);
        CHECK(WaitForSingleObject(hPoker, 5000) == WAIT_OBJECT_0, "vb2 suspend poker hung");
        CloseHandle(hPoker);
    }
    if (hSelfDup) CloseHandle(hSelfDup);

    /* Post-stress sanity: ev_wait_head must stay intact and subsequent vblank waits must succeed. */
    req.NumObjects = 2;
    req.ObjectHandleArray[0] = ev1;
    req.ObjectHandleArray[1] = ev2;
    CHECK(pWait2(&req) == ST_SUCCESS, "post-stress WaitForVerticalBlankEvent2 failed");

    KMT_WAITVBLANK req1 = { hAdapter, 0, 0 };
    CHECK(pWait1(&req1) == ST_SUCCESS, "post-stress WaitForVerticalBlankEvent failed");

    CloseHandle(ev1);
    CloseHandle(ev2);
    CloseHandle(ev_sig);
    KMT_CLOSEADAPTER ca = { hAdapter };
    pClose(&ca);
}

/* ---- Part 2: H68-DLK-04 (GDeflate DecompPool + TerminateThread + SuspendThread) ---- */

static void fill_compressible(uint8_t *buf, size_t n, uint32_t seed)
{
    /* Semi-compressible mix so decompression takes several ms across 4 threads. */
    uint32_t x = seed ? seed : 0x12345678u;
    for (size_t i = 0; i < n; i++) {
        if ((i & 31u) < 12u) {
            buf[i] = (uint8_t)((i >> 4) ^ (seed & 0xFFu));
        } else {
            x ^= x << 13; x ^= x >> 17; x ^= x << 5;
            buf[i] = (uint8_t)(x & 0x3Fu);
        }
    }
}

typedef struct {
    IDStorageCompressionCodec *codec;
    const uint8_t *comp;
    size_t comp_sz;
    size_t raw_sz;
    volatile LONG entered;
} GDefArg;

static DWORD WINAPI gdeflate_worker_thread(LPVOID param)
{
    GDefArg *a = (GDefArg *)param;
    uint8_t *out = (uint8_t *)malloc(a->raw_sz);
    if (!out) return 1;
    InterlockedExchange(&a->entered, 1);
    for (;;) {
        size_t got = 0;
        HRESULT hr = a->codec->lpVtbl->DecompressBuffer(a->codec, a->comp, a->comp_sz, out, a->raw_sz, &got);
        if (hr != S_OK || got != a->raw_sz) break;
    }
    free(out);
    return 0;
}

static void test_h68_dlk04_gdeflate(void)
{
    HMODULE ds = LoadLibraryA("dstorage.dll");
    CHECK(ds != NULL, "LoadLibraryA(dstorage.dll) failed");
    if (!ds) return;

    pfn_DStorageCreateCompressionCodec pCreateCodec =
        (pfn_DStorageCreateCompressionCodec)(void *)GetProcAddress(ds, "DStorageCreateCompressionCodec");
    CHECK(pCreateCodec != NULL, "missing DStorageCreateCompressionCodec");
    if (!pCreateCodec) return;

    IDStorageCompressionCodec *codec = NULL;
    HRESULT hr = pCreateCodec(DS_COMP_GDEFLATE, 4, &IID_IDStorageCompressionCodec, (void **)&codec);
    CHECK(hr == S_OK && codec != NULL, "DStorageCreateCompressionCodec(4) hr=%#lx", (unsigned long)hr);
    if (!codec) return;

    /* Two payloads:
     *  - small_sz = 1 MiB (16 tiles: exercises inline_offsets[64] + 4-thread DecompPool)
     *  - big_sz   = 5 MiB (80 tiles: exercises heap_offsets (>64) + 4-thread DecompPool) */
    const size_t sizes[2] = { 1024u * 1024u, 5u * 1024u * 1024u };
    uint8_t *raws[2] = { NULL, NULL };
    uint8_t *comps[2] = { NULL, NULL };
    size_t comp_szs[2] = { 0, 0 };

    for (int k = 0; k < 2; k++) {
        raws[k] = (uint8_t *)malloc(sizes[k]);
        CHECK(raws[k] != NULL, "malloc raw[%d]", k);
        fill_compressible(raws[k], sizes[k], (uint32_t)(0xA5A50001u + k));
        size_t bound = codec->lpVtbl->CompressBufferBound(codec, sizes[k]);
        comps[k] = (uint8_t *)malloc(bound);
        CHECK(comps[k] != NULL, "malloc comp[%d]", k);
        hr = codec->lpVtbl->CompressBuffer(codec, raws[k], sizes[k], 0, comps[k], bound, &comp_szs[k]);
        CHECK(hr == S_OK && comp_szs[k] > 8, "CompressBuffer[%d] hr=%#lx csz=%zu", k, (unsigned long)hr, comp_szs[k]);
    }

    /* Verify baseline multi-threaded decompression matches bit-for-bit. */
    for (int k = 0; k < 2; k++) {
        uint8_t *dec = (uint8_t *)malloc(sizes[k]);
        size_t got = 0;
        hr = codec->lpVtbl->DecompressBuffer(codec, comps[k], comp_szs[k], dec, sizes[k], &got);
        CHECK(hr == S_OK && got == sizes[k] && memcmp(dec, raws[k], sizes[k]) == 0,
              "baseline DecompressBuffer[%d] hr=%#lx got=%zu", k, (unsigned long)hr, got);
        free(dec);
    }

    /* TerminateThread during active multi-threaded DecompressBuffer while another thread
     * concurrently suspends/resumes the terminating thread (verifies at_end=true never blocks
     * in tt_futex_wait under tt_nosuspend and never dereferences popped stack). */
    HANDLE hSelfDup = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &hSelfDup,
                    THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION, FALSE, 0);
    SuspPokeArg sp = { hSelfDup, 0, 0 };
    HANDLE hPoker = hSelfDup ? CreateThread(NULL, 0, suspend_poke_thread, &sp, 0, NULL) : NULL;

    for (int iter = 0; iter < 20; iter++) {
        int k = iter & 1; /* alternate 16-tile (inline) and 80-tile (heap_offsets) */
        GDefArg a = { codec, comps[k], comp_szs[k], sizes[k], 0 };
        HANDLE th = CreateThread(NULL, 0, gdeflate_worker_thread, &a, 0, NULL);
        CHECK(th != NULL, "gdeflate CreateThread iter=%d failed", iter);
        if (!th) break;
        while (!InterlockedCompareExchange(&a.entered, 0, 0)) Sleep(0);
        Sleep((iter % 4) + 1);
        DWORD t0 = GetTickCount();
        CHECK(TerminateThread(th, 0xCAFE) != 0, "TerminateThread(gdeflate) iter=%d failed", iter);
        DWORD dt = GetTickCount() - t0;
        CHECK(dt < 2000, "TerminateThread(gdeflate) stalled for %lu ms iter=%d", (unsigned long)dt, iter);
        DWORD w = WaitForSingleObject(th, 5000);
        CHECK(w == WAIT_OBJECT_0, "gdeflate thread join hung iter=%d w=%lu", iter, (unsigned long)w);
        CloseHandle(th);
    }

    if (hPoker) {
        InterlockedExchange(&sp.stop, 1);
        CHECK(WaitForSingleObject(hPoker, 5000) == WAIT_OBJECT_0, "gdeflate suspend poker hung");
        CloseHandle(hPoker);
    }
    if (hSelfDup) CloseHandle(hSelfDup);

    /* Post-stress verification: all DecompPool worker slots must have self-released cleanly and
     * subsequent multi-threaded DecompressBuffer calls (both 16-tile and 80-tile) must succeed. */
    for (int k = 0; k < 2; k++) {
        uint8_t *dec = (uint8_t *)calloc(1, sizes[k]);
        size_t got = 0;
        hr = codec->lpVtbl->DecompressBuffer(codec, comps[k], comp_szs[k], dec, sizes[k], &got);
        CHECK(hr == S_OK && got == sizes[k] && memcmp(dec, raws[k], sizes[k]) == 0,
              "post-stress DecompressBuffer[%d] hr=%#lx got=%zu", k, (unsigned long)hr, got);
        free(dec);
    }

    /* Corrupt compressed tile must fail cleanly with E_DS_DECOMPRESSION_ERROR (no owned-buf leak). */
    uint8_t *bad = (uint8_t *)malloc(comp_szs[0]);
    memcpy(bad, comps[0], comp_szs[0]);
    bad[comp_szs[0] - 1] ^= 0xFFu;
    bad[comp_szs[0] / 2] ^= 0xAAu;
    uint8_t *dec_bad = (uint8_t *)malloc(sizes[0]);
    size_t got_bad = 123;
    hr = codec->lpVtbl->DecompressBuffer(codec, bad, comp_szs[0], dec_bad, sizes[0], &got_bad);
    CHECK(hr == E_DS_DECOMPRESSION_ERROR && got_bad == 0, "corrupt DecompressBuffer hr=%#lx got=%zu", (unsigned long)hr, got_bad);
    free(bad);
    free(dec_bad);

    /* Single-threaded codec also works cleanly after multi-threaded terminate stress. */
    IDStorageCompressionCodec *codec1 = NULL;
    hr = pCreateCodec(DS_COMP_GDEFLATE, 1, &IID_IDStorageCompressionCodec, (void **)&codec1);
    CHECK(hr == S_OK && codec1 != NULL, "DStorageCreateCompressionCodec(1) hr=%#lx", (unsigned long)hr);
    if (codec1) {
        uint8_t *dec1 = (uint8_t *)malloc(sizes[0]);
        size_t got1 = 0;
        hr = codec1->lpVtbl->DecompressBuffer(codec1, comps[0], comp_szs[0], dec1, sizes[0], &got1);
        CHECK(hr == S_OK && got1 == sizes[0] && memcmp(dec1, raws[0], sizes[0]) == 0,
              "single-thread DecompressBuffer hr=%#lx got=%zu", (unsigned long)hr, got1);
        free(dec1);
        codec1->lpVtbl->Release(codec1);
    }

    for (int k = 0; k < 2; k++) { free(raws[k]); free(comps[k]); }
    codec->lpVtbl->Release(codec);
}

int main(void)
{
    test_h68_dlk02_vblank2();
    test_h68_dlk04_gdeflate();
    if (g_fails) {
        fprintf(stderr, "TEST_H68_P0_DLK2_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H68_P0_DLK2_1440 OK (%d checks)\n", g_checks);
    return 0;
}
