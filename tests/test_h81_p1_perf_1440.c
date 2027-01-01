/*
 * Focused dual-arch regression test for Bug Hunt 81 Domain 3 (H81-PRF-01, 03, 04, 05, 06, 07, 08, 09, 11):
 *   - H81-PRF-01 (src/pipe.cpp): 0-spill leaf tt_pipe_busy (pending connect, connected, client_dropped)
 *   - H81-PRF-03 (src/winmm_wave.cpp): TT_NOSP tt_waveOutGetPosition (0-spill, 0-canary, param/size/handle checks)
 *   - H81-PRF-04 (src/d3dkmt.cpp): TT_NOSP + 0-BB0-spill on all 7 D3DKMT* exports
 *   - H81-PRF-05 (src/kernel32_heap.cpp): 0-spill tt_GlobalReAlloc (fixed, moveable, locked discard refusal, GMEM_MODIFY|MOVEABLE)
 *   - H81-PRF-06 (src/mf_ext.cpp): TT_NOSP HandleByteStream::EndWrite (async BeginWrite/EndWrite + invalid arg probes)
 *   - H81-PRF-07 (src/clipboard.cpp): TT_NOSP + outlined SHM fallback on GetOpenClipboardWindow & GetClipboardViewer
 *   - H81-PRF-08 (src/util/io_closed.h, iocp.cpp, uring.cpp, sync.cpp): tt_test_io_pauses_on inline gate (IOCP + ReadFileEx APC)
 *   - H81-PRF-09 (src/gdi_blit.cpp, user32_display.cpp, kernel32_vm.cpp): atomic+pthread_once test hooks (0 __cxa_guard_acquire)
 *   - H81-PRF-11 (src/ntdll_obj.cpp, threadpool.cpp): TT_NOSP + 0-spill local NtQueryEvent/Mutant/Timer; single tt_peek_copy TP_CALLBACK_ENVIRON snapshot
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <mfapi.h>
#include <mfidl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __thread xmm128_t g_xs[10];
#define XMM_BEGIN() load_xmm_canary(g_xs)
#define XMM_END(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_END(tag) ((void)0)
#endif

/* =========================================================================
 * 1. H81-PRF-01: src/pipe.cpp — 0-spill tt_pipe_busy / client_dropped
 * ========================================================================= */
static void test_pipe_busy(void)
{
    WCHAR name[128];
    wsprintfW(name, L"\\\\.\\pipe\\titania_h81_perf_%lu_%lu", (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    HANDLE srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW failed");
    if (srv == INVALID_HANDLE_VALUE) return;

    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    /* ov.hEvent == NULL so ConnectNamedPipe completion clears transfer_busy and signals srv (Win11) */
    BOOL ok = ConnectNamedPipe(srv, &ov);
    DWORD gle = GetLastError();
    CHECK(!ok && gle == ERROR_IO_PENDING, "ConnectNamedPipe expected IO_PENDING, got ok=%d gle=%lu", ok, (unsigned long)gle);

    /* Pending overlapped ConnectNamedPipe -> pipe is busy (WaitForSingleObject(srv, 0) == WAIT_TIMEOUT) */
    XMM_BEGIN();
    DWORD wr = WaitForSingleObject(srv, 0);
    XMM_END("WaitForSingleObject(pipe pending connect)");
    CHECK(wr == WAIT_TIMEOUT, "pending connect pipe should be busy (got %lu)", (unsigned long)wr);

    HANDLE cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW client pipe failed");
    if (cli != INVALID_HANDLE_VALUE) {
        DWORD xfer = 0;
        CHECK(GetOverlappedResult(srv, &ov, &xfer, TRUE), "GetOverlappedResult connect failed");

        /* Connected idle pipe -> signaled on both ends */
        XMM_BEGIN();
        DWORD ws = WaitForSingleObject(srv, 5000);
        DWORD wc = WaitForSingleObject(cli, 0);
        XMM_END("WaitForSingleObject(pipe connected)");
        CHECK(ws == WAIT_OBJECT_0, "connected server pipe should be signaled (got %lu)", (unsigned long)ws);
        CHECK(wc == WAIT_OBJECT_0, "connected client pipe should be signaled (got %lu)", (unsigned long)wc);

        /* DisconnectNamedPipe -> client_dropped(p) == true -> client wait returns WAIT_TIMEOUT */
        CHECK(DisconnectNamedPipe(srv), "DisconnectNamedPipe failed");
        XMM_BEGIN();
        DWORD wd = WaitForSingleObject(cli, 0);
        XMM_END("WaitForSingleObject(pipe client_dropped)");
        CHECK(wd == WAIT_TIMEOUT, "disconnected client pipe should be busy/unsignaled (got %lu)", (unsigned long)wd);

        CloseHandle(cli);
    }
    CloseHandle(srv);
}

/* =========================================================================
 * 2. H81-PRF-03: src/winmm_wave.cpp — TT_NOSP tt_waveOutGetPosition
 * ========================================================================= */
static void test_waveout_get_position(void)
{
    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof(wf));
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 48000 * 4;

    HWAVEOUT hwo = NULL;
    MMRESULT mr = waveOutOpen(&hwo, WAVE_MAPPER, &wf, 0, 0, CALLBACK_NULL);
    CHECK(mr == MMSYSERR_NOERROR && hwo != NULL, "waveOutOpen failed mr=%u", mr);
    if (mr != MMSYSERR_NOERROR || !hwo) return;

    MMTIME mt;
    memset(&mt, 0, sizeof(mt));
    mt.wType = TIME_BYTES;
    XMM_BEGIN();
    MMRESULT r1 = waveOutGetPosition(hwo, &mt, sizeof(mt));
    XMM_END("waveOutGetPosition(TIME_BYTES)");
    CHECK(r1 == MMSYSERR_NOERROR && mt.wType == TIME_BYTES && mt.u.cb == 0,
          "waveOutGetPosition(TIME_BYTES) r=%u type=%u cb=%lu", r1, mt.wType, (unsigned long)mt.u.cb);

    memset(&mt, 0, sizeof(mt));
    mt.wType = TIME_SAMPLES;
    XMM_BEGIN();
    MMRESULT r2 = waveOutGetPosition(hwo, &mt, sizeof(mt));
    XMM_END("waveOutGetPosition(TIME_SAMPLES)");
    CHECK(r2 == MMSYSERR_NOERROR && mt.wType == TIME_SAMPLES, "waveOutGetPosition(TIME_SAMPLES) r=%u", r2);

    XMM_BEGIN();
    MMRESULT r3 = waveOutGetPosition(hwo, NULL, sizeof(mt));
    MMRESULT r4 = waveOutGetPosition(hwo, &mt, 4);
    MMRESULT r5 = waveOutGetPosition((HWAVEOUT)(uintptr_t)0xdead0001u, &mt, sizeof(mt));
    XMM_END("waveOutGetPosition(errors)");
    CHECK(r3 == MMSYSERR_INVALPARAM, "waveOutGetPosition(NULL) expected INVALPARAM got %u", r3);
    CHECK(r4 == MMSYSERR_ERROR, "waveOutGetPosition(small) expected ERROR got %u", r4);
    CHECK(r5 == MMSYSERR_INVALHANDLE, "waveOutGetPosition(bad handle) expected INVALHANDLE got %u", r5);

    waveOutClose(hwo);
}

/* =========================================================================
 * 3. H81-PRF-04: src/d3dkmt.cpp — 7 TT_NOSP D3DKMT* exports
 * ========================================================================= */
typedef LONG (WINAPI *kmt_fn_t)(void *);

typedef struct {
    HDC hDc;
    UINT hAdapter;
    LUID AdapterLuid;
    UINT VidPnSourceId;
} KMT_OPEN_ADAPTER_HDC_;

typedef struct {
    UINT hAdapter;
    UINT Flags;
    UINT hDevice;
    void *pCommandBuffer;
    UINT CommandBufferSize;
    void *pAllocationList;
    UINT AllocationListSize;
    void *pPatchLocationList;
    UINT PatchLocationListSize;
} KMT_CREATE_DEVICE_;

typedef struct {
    UINT hDevice;
    UINT Type;
    UINT QueuedPresentLimit;
} KMT_SET_QL_;

typedef struct {
    uint32_t hContext;
    int Priority;
} KMT_CTX_PRIO_;

typedef struct {
    uint32_t hDevice;
    uint32_t Priority;
    uint32_t hPagingQueue;
    uint32_t hSyncObject;
    void    *FenceValueCPUVirtualAddress;
    uint32_t PhysicalAdapterIndex;
} KMT_CREATE_PQ_;

typedef struct {
    UINT hDevice;
    UINT hResource;
    const UINT *phAllocationList;
    UINT AllocationCount;
    UINT *pResidencyStatus;
} KMT_QUERY_RES_;

static void test_d3dkmt_7(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibrary(gdi32) failed");
    if (!gdi) return;

    kmt_fn_t fn_open_hdc    = (kmt_fn_t)(void *)GetProcAddress(gdi, "D3DKMTOpenAdapterFromHdc");
    kmt_fn_t fn_close_ad    = (kmt_fn_t)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn_t fn_create_dev  = (kmt_fn_t)(void *)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn_t fn_destroy_dev = (kmt_fn_t)(void *)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn_t fn_set_ql      = (kmt_fn_t)(void *)GetProcAddress(gdi, "D3DKMTSetQueuedLimit");
    kmt_fn_t fn_dest_km     = (kmt_fn_t)(void *)GetProcAddress(gdi, "D3DKMTDestroyKeyedMutex");
    kmt_fn_t fn_set_cp      = (kmt_fn_t)(void *)GetProcAddress(gdi, "D3DKMTSetContextSchedulingPriority");
    kmt_fn_t fn_get_cp      = (kmt_fn_t)(void *)GetProcAddress(gdi, "D3DKMTGetContextSchedulingPriority");
    kmt_fn_t fn_set_icp     = (kmt_fn_t)(void *)GetProcAddress(gdi, "D3DKMTSetContextInProcessSchedulingPriority");
    kmt_fn_t fn_get_icp     = (kmt_fn_t)(void *)GetProcAddress(gdi, "D3DKMTGetContextInProcessSchedulingPriority");
    kmt_fn_t fn_create_pq   = (kmt_fn_t)(void *)GetProcAddress(gdi, "D3DKMTCreatePagingQueue");
    kmt_fn_t fn_dest_pq     = (kmt_fn_t)(void *)GetProcAddress(gdi, "D3DKMTDestroyPagingQueue");
    kmt_fn_t fn_query_res   = (kmt_fn_t)(void *)GetProcAddress(gdi, "D3DKMTQueryAllocationResidency");

    CHECK(fn_set_ql && fn_dest_km && fn_set_cp && fn_set_icp && fn_create_pq && fn_dest_pq && fn_query_res,
          "all 7 D3DKMT exports must resolve");
    if (!fn_set_ql || !fn_dest_km || !fn_set_cp || !fn_set_icp || !fn_create_pq || !fn_dest_pq || !fn_query_res)
        return;

    /* NULL checks (BB0 0-spill fast path) */
    XMM_BEGIN();
    CHECK(fn_set_ql(NULL) == (LONG)0xC000000DL, "D3DKMTSetQueuedLimit(NULL)");
    CHECK(fn_dest_km(NULL) == (LONG)0xC000000DL, "D3DKMTDestroyKeyedMutex(NULL)");
    CHECK(fn_set_cp(NULL) == (LONG)0xC000000DL, "D3DKMTSetContextSchedulingPriority(NULL)");
    CHECK(fn_set_icp(NULL) == (LONG)0xC000000DL, "D3DKMTSetContextInProcessSchedulingPriority(NULL)");
    CHECK(fn_create_pq(NULL) == (LONG)0xC000000DL, "D3DKMTCreatePagingQueue(NULL)");
    CHECK(fn_dest_pq(NULL) == (LONG)0xC000000DL, "D3DKMTDestroyPagingQueue(NULL)");
    CHECK(fn_query_res(NULL) == (LONG)0xC000000DL, "D3DKMTQueryAllocationResidency(NULL)");
    XMM_END("D3DKMT 7 NULL checks");

    /* DestroyKeyedMutex invalid handle */
    UINT bad_km = 0x77771234u;
    XMM_BEGIN();
    LONG st_km = fn_dest_km(&bad_km);
    XMM_END("D3DKMTDestroyKeyedMutex(invalid)");
    CHECK(st_km != 0, "D3DKMTDestroyKeyedMutex(invalid) should fail");

    /* Context scheduling priority roundtrips */
    KMT_CTX_PRIO_ cp = { 0x1234u, 2 };
    KMT_CTX_PRIO_ cp_get = { 0x1234u, 0 };
    XMM_BEGIN();
    LONG st_scp = fn_set_cp(&cp);
    LONG st_gcp = fn_get_cp ? fn_get_cp(&cp_get) : 0;
    XMM_END("D3DKMTSet/GetContextSchedulingPriority");
    CHECK(st_scp == 0 && st_gcp == 0 && cp_get.Priority == 2, "Set/GetContextSchedulingPriority failed");

    KMT_CTX_PRIO_ icp = { 0x5678u, -1 };
    KMT_CTX_PRIO_ icp_get = { 0x5678u, 0 };
    XMM_BEGIN();
    LONG st_sicp = fn_set_icp(&icp);
    LONG st_gicp = fn_get_icp ? fn_get_icp(&icp_get) : 0;
    XMM_END("D3DKMTSet/GetContextInProcessSchedulingPriority");
    CHECK(st_sicp == 0 && st_gicp == 0 && icp_get.Priority == -1, "Set/GetContextInProcessSchedulingPriority failed");

    /* Valid adapter + device roundtrip for SetQueuedLimit, Create/DestroyPagingQueue, QueryAllocationResidency */
    HDC hdc = GetDC(NULL);
    if (hdc && fn_open_hdc && fn_create_dev) {
        KMT_OPEN_ADAPTER_HDC_ oa;
        memset(&oa, 0, sizeof(oa));
        oa.hDc = hdc;
        if (fn_open_hdc(&oa) == 0 && oa.hAdapter) {
            KMT_CREATE_DEVICE_ cd;
            memset(&cd, 0, sizeof(cd));
            cd.hAdapter = oa.hAdapter;
            if (fn_create_dev(&cd) == 0 && cd.hDevice) {
                KMT_SET_QL_ ql = { cd.hDevice, 1 /* SET_PRESENT */, 4 };
                KMT_SET_QL_ qlg = { cd.hDevice, 2 /* GET_PRESENT */, 0 };
                XMM_BEGIN();
                LONG s1 = fn_set_ql(&ql);
                LONG s2 = fn_set_ql(&qlg);
                XMM_END("D3DKMTSetQueuedLimit(valid)");
                CHECK(s1 == 0 && s2 == 0 && qlg.QueuedPresentLimit == 4,
                      "SetQueuedLimit roundtrip s1=0x%lx s2=0x%lx lim=%u", (unsigned long)s1, (unsigned long)s2, qlg.QueuedPresentLimit);

                KMT_CREATE_PQ_ pq;
                memset(&pq, 0, sizeof(pq));
                pq.hDevice = cd.hDevice;
                XMM_BEGIN();
                LONG spq = fn_create_pq(&pq);
                XMM_END("D3DKMTCreatePagingQueue(valid)");
                CHECK(spq == 0 && pq.hPagingQueue != 0 && pq.hSyncObject != 0,
                      "CreatePagingQueue failed spq=0x%lx h=%u", (unsigned long)spq, pq.hPagingQueue);
                if (spq == 0 && pq.hPagingQueue) {
                    UINT hpq = pq.hPagingQueue;
                    XMM_BEGIN();
                    LONG sdpq = fn_dest_pq(&hpq);
                    XMM_END("D3DKMTDestroyPagingQueue(valid)");
                    CHECK(sdpq == 0, "DestroyPagingQueue failed sdpq=0x%lx", (unsigned long)sdpq);
                }

                UINT allocs[2] = { 1, 2 };
                UINT status[2] = { 0, 0 };
                KMT_QUERY_RES_ qr = { cd.hDevice, 0, allocs, 2, status };
                XMM_BEGIN();
                LONG sqr = fn_query_res(&qr);
                XMM_END("D3DKMTQueryAllocationResidency(valid)");
                CHECK(sqr == 0 && status[0] == 1 && status[1] == 1,
                      "QueryAllocationResidency failed sqr=0x%lx st=%u,%u", (unsigned long)sqr, status[0], status[1]);

                if (fn_destroy_dev) { UINT hd = cd.hDevice; fn_destroy_dev(&hd); }
            }
            if (fn_close_ad) { UINT ha = oa.hAdapter; fn_close_ad(&ha); }
        }
        ReleaseDC(NULL, hdc);
    }
}

/* =========================================================================
 * 4. H81-PRF-05: src/kernel32_heap.cpp — 0-spill tt_GlobalReAlloc
 * ========================================================================= */
static void test_global_realloc(void)
{
    /* Fixed block resize + zero-init */
    HGLOBAL g1 = GlobalAlloc(GPTR, 64);
    CHECK(g1 != NULL, "GlobalAlloc(GPTR) failed");
    if (g1) {
        memset(g1, 0x5A, 64);
        XMM_BEGIN();
        HGLOBAL g2 = GlobalReAlloc(g1, 256, GMEM_MOVEABLE | GMEM_ZEROINIT);
        XMM_END("GlobalReAlloc(fixed grow)");
        CHECK(g2 != NULL, "GlobalReAlloc fixed grow failed");
        if (g2) {
            const unsigned char *b = (const unsigned char *)g2;
            CHECK(b[0] == 0x5A && b[63] == 0x5A && b[64] == 0 && b[255] == 0, "GlobalReAlloc data/zero mismatch");
            /* Convert fixed block to moveable via GMEM_MODIFY | GMEM_MOVEABLE */
            XMM_BEGIN();
            HGLOBAL gm = GlobalReAlloc(g2, 0, GMEM_MODIFY | GMEM_MOVEABLE);
            XMM_END("GlobalReAlloc(GMEM_MODIFY|GMEM_MOVEABLE)");
            CHECK(gm != NULL && gm != g2, "GlobalReAlloc fixed->moveable failed");
            if (gm) {
                unsigned char *p = (unsigned char *)GlobalLock(gm);
                CHECK(p != NULL && p[0] == 0x5A && p[63] == 0x5A, "converted moveable contents mismatch");
                GlobalUnlock(gm);
                GlobalFree(gm);
            } else {
                GlobalFree(g2);
            }
        }
    }

    /* Moveable block: locked discard / discardable refusal vs unlocked resize */
    HGLOBAL hm = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 64);
    CHECK(hm != NULL, "GlobalAlloc(GMEM_MOVEABLE) failed");
    if (hm) {
        unsigned char *p = (unsigned char *)GlobalLock(hm);
        CHECK(p != NULL, "GlobalLock failed");
        if (p) {
            p[0] = 0xAB;
            XMM_BEGIN();
            HGLOBAL r_disc = GlobalReAlloc(hm, 0, 0);
            HGLOBAL r_mkd  = GlobalReAlloc(hm, 64, GMEM_DISCARDABLE);
            XMM_END("GlobalReAlloc(locked refuse)");
            CHECK(r_disc == NULL, "locked GlobalReAlloc(n=0) must refuse");
            CHECK(r_mkd == NULL, "locked GlobalReAlloc(GMEM_DISCARDABLE) must refuse");
            GlobalUnlock(hm);

            XMM_BEGIN();
            HGLOBAL r_ok = GlobalReAlloc(hm, 192, GMEM_ZEROINIT);
            XMM_END("GlobalReAlloc(moveable grow)");
            CHECK(r_ok == hm, "unlocked GlobalReAlloc grow failed");
            p = (unsigned char *)GlobalLock(hm);
            CHECK(p != NULL && p[0] == 0xAB && p[191] == 0, "moveable grow data mismatch");
            GlobalUnlock(hm);
        }
        GlobalFree(hm);
    }
}

/* =========================================================================
 * 5. H81-PRF-06: src/mf_ext.cpp — TT_NOSP HandleByteStream::EndWrite
 * ========================================================================= */
typedef struct {
    IMFAsyncCallback iface;
    LONG ref;
    HANDLE ev;
    IMFAsyncResult *result;
} mf_cb_t;

static HRESULT STDMETHODCALLTYPE mf_cb_qi(IMFAsyncCallback *self, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAsyncCallback)) {
        *ppv = self;
        IMFAsyncCallback_AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mf_cb_addref(IMFAsyncCallback *self)
{
    return (ULONG)InterlockedIncrement(&((mf_cb_t *)self)->ref);
}
static ULONG STDMETHODCALLTYPE mf_cb_release(IMFAsyncCallback *self)
{
    return (ULONG)InterlockedDecrement(&((mf_cb_t *)self)->ref);
}
static HRESULT STDMETHODCALLTYPE mf_cb_get_params(IMFAsyncCallback *self, DWORD *f, DWORD *q)
{
    (void)self; *f = 0; *q = 0; return S_OK;
}
static HRESULT STDMETHODCALLTYPE mf_cb_invoke(IMFAsyncCallback *self, IMFAsyncResult *ar)
{
    mf_cb_t *c = (mf_cb_t *)self;
    IMFAsyncResult_AddRef(ar);
    c->result = ar;
    SetEvent(c->ev);
    return S_OK;
}
static const IMFAsyncCallbackVtbl k_mf_cb_vtbl = {
    mf_cb_qi, mf_cb_addref, mf_cb_release, mf_cb_get_params, mf_cb_invoke
};

static void test_mf_endwrite(void)
{
    typedef HRESULT (WINAPI *mf_startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mf_shutdown_t)(void);
    typedef HRESULT (WINAPI *mf_create_file_t)(MF_FILE_ACCESSMODE, MF_FILE_OPENMODE, MF_FILE_FLAGS, LPCWSTR, IMFByteStream **);

    HMODULE mf = LoadLibraryA("mfplat.dll");
    CHECK(mf != NULL, "LoadLibrary(mfplat) failed");
    if (!mf) return;
    mf_startup_t fn_start = (mf_startup_t)(void *)GetProcAddress(mf, "MFStartup");
    mf_shutdown_t fn_stop = (mf_shutdown_t)(void *)GetProcAddress(mf, "MFShutdown");
    mf_create_file_t fn_cf = (mf_create_file_t)(void *)GetProcAddress(mf, "MFCreateFile");
    if (!fn_start || !fn_cf) return;

    CHECK(SUCCEEDED(fn_start(MF_VERSION, MFSTARTUP_NOSOCKET)), "MFStartup failed");

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(tmp_file, L"%stitania_h81_mf_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());

    IMFByteStream *bs = NULL;
    HRESULT hr = fn_cf(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, MF_FILEFLAGS_NONE, tmp_file, &bs);
    CHECK(SUCCEEDED(hr) && bs != NULL, "MFCreateFile failed hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && bs) {
        /* Invalid args to EndWrite */
        ULONG wr = 99;
        XMM_BEGIN();
        HRESULT hr_bad = IMFByteStream_EndWrite(bs, NULL, &wr);
        XMM_END("HandleByteStream::EndWrite(NULL)");
        CHECK(hr_bad == E_INVALIDARG, "EndWrite(NULL) expected E_INVALIDARG got 0x%lx", (unsigned long)hr_bad);

        mf_cb_t cb;
        cb.iface.lpVtbl = (IMFAsyncCallbackVtbl *)&k_mf_cb_vtbl;
        cb.ref = 1;
        cb.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        cb.result = NULL;

        static const BYTE payload[16] = "H81_PRF_06_TEST";
        hr = IMFByteStream_BeginWrite(bs, payload, sizeof(payload), &cb.iface, NULL);
        CHECK(SUCCEEDED(hr), "BeginWrite failed hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            CHECK(WaitForSingleObject(cb.ev, 5000) == WAIT_OBJECT_0 && cb.result != NULL, "BeginWrite callback timeout");
            if (cb.result) {
                wr = 0;
                XMM_BEGIN();
                HRESULT hr_ew = IMFByteStream_EndWrite(bs, cb.result, &wr);
                XMM_END("HandleByteStream::EndWrite(valid)");
                CHECK(SUCCEEDED(hr_ew) && wr == sizeof(payload), "EndWrite failed hr=0x%lx wr=%lu", (unsigned long)hr_ew, (unsigned long)wr);
                IMFAsyncResult_Release(cb.result);
                cb.result = NULL;
            }
        }
        CloseHandle(cb.ev);
        IMFByteStream_Close(bs);
        IMFByteStream_Release(bs);
    }
    DeleteFileW(tmp_file);
    if (fn_stop) fn_stop();
}

/* =========================================================================
 * 6. H81-PRF-07: src/clipboard.cpp — GetOpenClipboardWindow / GetClipboardViewer
 * ========================================================================= */
static void test_clipboard_getters(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitaniaH81ClipWnd";
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"clip", 0, 0, 0, 16, 16, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW failed");
    if (!hwnd) return;

    XMM_BEGIN();
    HWND open0 = GetOpenClipboardWindow();
    HWND view0 = GetClipboardViewer();
    XMM_END("GetOpenClipboardWindow/Viewer(idle)");
    CHECK(open0 == NULL, "expected no open clipboard window initially");
    CHECK(view0 == NULL, "expected no clipboard viewer initially");

    if (OpenClipboard(hwnd)) {
        XMM_BEGIN();
        HWND open1 = GetOpenClipboardWindow();
        XMM_END("GetOpenClipboardWindow(open)");
        CHECK(open1 == hwnd, "GetOpenClipboardWindow expected %p got %p", (void *)hwnd, (void *)open1);
        CloseClipboard();
    } else {
        CHECK(0, "OpenClipboard failed");
    }

    HWND prev = SetClipboardViewer(hwnd);
    (void)prev;
    XMM_BEGIN();
    HWND view1 = GetClipboardViewer();
    XMM_END("GetClipboardViewer(set)");
    CHECK(view1 == hwnd, "GetClipboardViewer expected %p got %p", (void *)hwnd, (void *)view1);
    ChangeClipboardChain(hwnd, NULL);
    XMM_BEGIN();
    HWND view2 = GetClipboardViewer();
    XMM_END("GetClipboardViewer(cleared)");
    CHECK(view2 == NULL, "GetClipboardViewer after ChangeClipboardChain expected NULL");

    DestroyWindow(hwnd);
}

/* =========================================================================
 * 7. H81-PRF-08: iocp/uring/sync — inline tt_test_io_pauses_on gate
 * ========================================================================= */
static volatile LONG g_io_apc_done = 0;
static DWORD g_io_apc_bytes = 0;
static void CALLBACK file_io_apc(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)ov;
    if (err == 0) g_io_apc_bytes = bytes;
    InterlockedExchange(&g_io_apc_done, 1);
}

static void test_async_io_and_apc(void)
{
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(tmp_file, L"%stitania_h81_io_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());

    HANDLE f = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFileW overlapped failed");
    if (f == INVALID_HANDLE_VALUE) return;

    HANDLE port = CreateIoCompletionPort(f, NULL, 0x1440u, 1);
    CHECK(port != NULL, "CreateIoCompletionPort failed");

    char wbuf[64];
    memset(wbuf, 'Z', sizeof(wbuf));
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    DWORD wr = 0;
    BOOL ok = WriteFile(f, wbuf, sizeof(wbuf), &wr, &ov);
    CHECK(ok || GetLastError() == ERROR_IO_PENDING, "overlapped WriteFile failed");
    if (port) {
        DWORD got = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED pov = NULL;
        CHECK(GetQueuedCompletionStatus(port, &got, &key, &pov, 5000) && key == 0x1440u && got == sizeof(wbuf) && pov == &ov,
              "GQCS write completion mismatch got=%lu key=%lu", (unsigned long)got, (unsigned long)key);
        CloseHandle(port);
    }
    CloseHandle(f);

    /* ReadFileEx -> exercises uring/iocp completion + tt_apc_let_go */
    HANDLE f2 = CreateFileW(tmp_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(f2 != INVALID_HANDLE_VALUE, "CreateFileW ReadFileEx failed");
    if (f2 != INVALID_HANDLE_VALUE) {
        char rbuf[64];
        memset(rbuf, 0, sizeof(rbuf));
        memset(&ov, 0, sizeof(ov));
        InterlockedExchange(&g_io_apc_done, 0);
        g_io_apc_bytes = 0;
        CHECK(ReadFileEx(f2, rbuf, sizeof(rbuf), &ov, file_io_apc), "ReadFileEx failed");
        DWORD sw = SleepEx(5000, TRUE);
        CHECK(sw == WAIT_IO_COMPLETION && g_io_apc_done == 1 && g_io_apc_bytes == sizeof(rbuf) && rbuf[0] == 'Z',
              "ReadFileEx APC mismatch sw=%lu done=%ld bytes=%lu", (unsigned long)sw, (long)g_io_apc_done, (unsigned long)g_io_apc_bytes);
        CloseHandle(f2);
    }
    DeleteFileW(tmp_file);
}

/* =========================================================================
 * 8. H81-PRF-09: gdi_blit, user32_display, kernel32_vm atomic test hooks
 * ========================================================================= */
static void test_atomic_test_hooks(void)
{
    /* gdi_blit: PatBlt + BitBlt */
    HDC mdc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateBitmap(64, 64, 1, 32, NULL);
    if (mdc && bm) {
        HGDIOBJ old = SelectObject(mdc, bm);
        CHECK(PatBlt(mdc, 0, 0, 64, 64, WHITENESS), "PatBlt failed");
        CHECK(BitBlt(mdc, 0, 0, 32, 32, mdc, 32, 32, SRCCOPY), "BitBlt failed");
        SelectObject(mdc, old);
        DeleteObject(bm);
        DeleteDC(mdc);
    } else {
        CHECK(0, "CreateCompatibleDC/CreateBitmap failed");
    }

    /* user32_display: QueryDisplayConfig (hits signal_of / qdc_test_pixelrate) */
    UINT32 np = 0, nm = 0;
    LONG rsz = GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm);
    CHECK(rsz == ERROR_SUCCESS && np > 0 && nm > 0, "GetDisplayConfigBufferSizes failed r=%ld np=%u nm=%u", (long)rsz, np, nm);
    if (rsz == ERROR_SUCCESS && np > 0 && nm > 0) {
        DISPLAYCONFIG_PATH_INFO *pi = (DISPLAYCONFIG_PATH_INFO *)calloc(np, sizeof(*pi));
        DISPLAYCONFIG_MODE_INFO *mi = (DISPLAYCONFIG_MODE_INFO *)calloc(nm, sizeof(*mi));
        LONG rq = QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, pi, &nm, mi, NULL);
        CHECK(rq == ERROR_SUCCESS, "QueryDisplayConfig failed r=%ld", (long)rq);
        free(pi);
        free(mi);
    }

    /* kernel32_vm: VirtualAlloc/Protect/Free */
    void *mem = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc failed");
    if (mem) {
        memset(mem, 0x3C, 4096);
        DWORD oldp = 0;
        CHECK(VirtualProtect(mem, 4096, PAGE_READONLY, &oldp), "VirtualProtect failed");
        CHECK(VirtualFree(mem, 0, MEM_RELEASE), "VirtualFree failed");
    }
}

/* =========================================================================
 * 9. H81-PRF-11: NtQueryEvent/Mutant/Timer + threadpool TP_CALLBACK_ENVIRON
 * ========================================================================= */
typedef LONG (WINAPI *nt_query_ev_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef LONG (WINAPI *nt_query_mu_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef LONG (WINAPI *nt_query_tm_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef LONG (WINAPI *tp_alloc_work_t)(PTP_WORK *, PTP_WORK_CALLBACK, PVOID, PTP_CALLBACK_ENVIRON);
typedef LONG (WINAPI *tp_simple_post_t)(PTP_SIMPLE_CALLBACK, PVOID, PTP_CALLBACK_ENVIRON);

static volatile LONG g_tp_ran = 0;
static volatile LONG g_tp_fin = 0;
static void CALLBACK tp_simple_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)inst;
    InterlockedAdd(&g_tp_ran, (LONG)(intptr_t)ctx);
}
static void CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    InterlockedAdd(&g_tp_ran, (LONG)(intptr_t)ctx);
}
static void CALLBACK tp_fin_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)inst; (void)ctx;
    InterlockedIncrement(&g_tp_fin);
}

static void test_ntquery_and_threadpool(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nt_query_ev_t q_ev = (nt_query_ev_t)(void *)GetProcAddress(nt, "NtQueryEvent");
    nt_query_mu_t q_mu = (nt_query_mu_t)(void *)GetProcAddress(nt, "NtQueryMutant");
    nt_query_tm_t q_tm = (nt_query_tm_t)(void *)GetProcAddress(nt, "NtQueryTimer");
    tp_alloc_work_t tp_aw = (tp_alloc_work_t)(void *)GetProcAddress(nt, "TpAllocWork");
    tp_simple_post_t tp_sp = (tp_simple_post_t)(void *)GetProcAddress(nt, "TpSimpleTryPost");

    CHECK(q_ev && q_mu && q_tm, "NtQueryEvent/Mutant/Timer must resolve");

    /* NtQueryEvent */
    if (q_ev) {
        HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
        LONG info[2] = { -1, -1 };
        ULONG rl = 0;
        XMM_BEGIN();
        LONG st1 = q_ev(ev, 0, info, sizeof(info), &rl);
        LONG st_cls = q_ev(ev, 99, info, sizeof(info), &rl);
        LONG st_len = q_ev(ev, 0, info, 4, &rl);
        XMM_END("NtQueryEvent");
        CHECK(st1 == 0 && info[0] == 0 && info[1] == 1 && rl == 8, "NtQueryEvent signaled mismatch st=0x%lx", (unsigned long)st1);
        CHECK(st_cls == (LONG)0xC0000003L, "NtQueryEvent bad class expected C0000003 got 0x%lx", (unsigned long)st_cls);
        CHECK(st_len == (LONG)0xC0000004L, "NtQueryEvent bad len expected C0000004 got 0x%lx", (unsigned long)st_len);
        ResetEvent(ev);
        XMM_BEGIN();
        LONG st2 = q_ev(ev, 0, info, sizeof(info), &rl);
        XMM_END("NtQueryEvent(reset)");
        CHECK(st2 == 0 && info[0] == 0 && info[1] == 0, "NtQueryEvent reset mismatch");
        CloseHandle(ev);
    }

    /* NtQueryMutant (Basic + Owner + trailing padding bytes untouched) */
    if (q_mu) {
        HANDLE mu = CreateMutexW(NULL, TRUE, NULL);
        BYTE buf[8];
        memset(buf, 0xCC, sizeof(buf));
        ULONG rl = 0;
        XMM_BEGIN();
        LONG st1 = q_mu(mu, 0, buf, 8, &rl);
        XMM_END("NtQueryMutant(owned basic)");
        LONG cnt = 0;
        memcpy(&cnt, buf, 4);
        CHECK(st1 == 0 && cnt == 0 && buf[4] == 1 && buf[5] == 0 && buf[6] == 0xCC && buf[7] == 0xCC && rl == 8,
              "NtQueryMutant basic mismatch st=0x%lx cnt=%ld mine=%u pad=%02x%02x",
              (unsigned long)st1, (long)cnt, buf[4], buf[6], buf[7]);

        ULONG_PTR cid[2] = { 0, 0 };
        XMM_BEGIN();
        LONG st_own = q_mu(mu, 1, cid, sizeof(cid), &rl);
        XMM_END("NtQueryMutant(owner)");
        CHECK(st_own == 0 && cid[0] == (ULONG_PTR)GetCurrentProcessId() && cid[1] == (ULONG_PTR)GetCurrentThreadId(),
              "NtQueryMutant owner mismatch st=0x%lx pid=%lu tid=%lu", (unsigned long)st_own, (unsigned long)cid[0], (unsigned long)cid[1]);

        ReleaseMutex(mu);
        memset(buf, 0xDD, sizeof(buf));
        XMM_BEGIN();
        LONG st2 = q_mu(mu, 0, buf, 8, &rl);
        LONG st_bad = q_mu(mu, 5, buf, 8, &rl);
        XMM_END("NtQueryMutant(free+bad)");
        memcpy(&cnt, buf, 4);
        CHECK(st2 == 0 && cnt == 1 && buf[4] == 0 && buf[6] == 0xDD && buf[7] == 0xDD, "NtQueryMutant free mismatch");
        CHECK(st_bad == (LONG)0xC0000003L, "NtQueryMutant bad class expected C0000003 got 0x%lx", (unsigned long)st_bad);
        CloseHandle(mu);
    }

    /* NtQueryTimer */
    if (q_tm) {
        HANDLE tm = CreateWaitableTimerW(NULL, TRUE, NULL);
        BYTE tbuf[16];
        memset(tbuf, 0xEE, sizeof(tbuf));
        ULONG rl = 0;
        XMM_BEGIN();
        LONG st1 = q_tm(tm, 0, tbuf, 16, &rl);
        LONG st_bad = q_tm(tm, 0, tbuf, 8, &rl);
        XMM_END("NtQueryTimer(unarmed)");
        LONGLONG rem = 0;
        memcpy(&rem, tbuf, 8);
        CHECK(st1 == 0 && rem < 0 && tbuf[8] == 0 && tbuf[9] == 0xEE && rl == 16,
              "NtQueryTimer unarmed mismatch st=0x%lx rem=%lld sig=%u", (unsigned long)st1, (long long)rem, tbuf[8]);
        CHECK(st_bad == (LONG)0xC0000004L, "NtQueryTimer bad len expected C0000004 got 0x%lx", (unsigned long)st_bad);

        LARGE_INTEGER due;
        due.QuadPart = -50000000LL; /* 5s relative */
        CHECK(SetWaitableTimer(tm, &due, 0, NULL, NULL, FALSE), "SetWaitableTimer failed");
        XMM_BEGIN();
        LONG st2 = q_tm(tm, 0, tbuf, 16, &rl);
        XMM_END("NtQueryTimer(armed)");
        memcpy(&rem, tbuf, 8);
        CHECK(st2 == 0 && rem > 0 && tbuf[8] == 0, "NtQueryTimer armed mismatch st=0x%lx rem=%lld", (unsigned long)st2, (long long)rem);
        CancelWaitableTimer(tm);
        CloseHandle(tm);
    }

    /* Threadpool: TP_CALLBACK_ENVIRON v3, v1 at page-end boundary, invalid priority/version */
    TP_CALLBACK_ENVIRON env3;
    InitializeThreadpoolEnvironment(&env3);
    env3.Version = 3;
    env3.CallbackPriority = TP_CALLBACK_PRIORITY_LOW;
    env3.Size = sizeof(env3);
    env3.FinalizationCallback = tp_fin_cb;

    InterlockedExchange(&g_tp_ran, 0);
    InterlockedExchange(&g_tp_fin, 0);
    XMM_BEGIN();
    BOOL ok_sub = TrySubmitThreadpoolCallback(tp_simple_cb, (PVOID)10, &env3);
    XMM_END("TrySubmitThreadpoolCallback(v3)");
    CHECK(ok_sub, "TrySubmitThreadpoolCallback(v3) failed");

    /* Invalid priority (3 > TP_CALLBACK_PRIORITY_LOW) must fail */
    TP_CALLBACK_ENVIRON env_bad = env3;
    env_bad.CallbackPriority = 3;
    XMM_BEGIN();
    BOOL bad_sub = TrySubmitThreadpoolCallback(tp_simple_cb, (PVOID)1, &env_bad);
    XMM_END("TrySubmitThreadpoolCallback(bad prio)");
    CHECK(!bad_sub && GetLastError() == ERROR_INVALID_PARAMETER, "invalid priority must fail");

    if (tp_sp) {
        XMM_BEGIN();
        LONG st_sp_bad = tp_sp(tp_simple_cb, (PVOID)1, &env_bad);
        XMM_END("TpSimpleTryPost(bad prio)");
        CHECK(st_sp_bad == (LONG)0xC000000DL, "TpSimpleTryPost(bad prio) expected STATUS_INVALID_PARAMETER");
    }

    /* Invalid version */
    TP_CALLBACK_ENVIRON env_badv = env3;
    env_badv.Version = 2;
    CHECK(!TrySubmitThreadpoolCallback(tp_simple_cb, (PVOID)1, &env_badv), "Version=2 must fail");

    /* TpAllocWork / CreateThreadpoolWork with v3 env */
    if (tp_aw) {
        PTP_WORK w = NULL;
        XMM_BEGIN();
        LONG st_aw = tp_aw(&w, tp_work_cb, (PVOID)20, &env3);
        XMM_END("TpAllocWork(v3)");
        CHECK(st_aw == 0 && w != NULL, "TpAllocWork(v3) failed st=0x%lx", (unsigned long)st_aw);
        if (w) {
            SubmitThreadpoolWork(w);
            WaitForThreadpoolWorkCallbacks(w, FALSE);
            CloseThreadpoolWork(w);
        }
    }

    /* Partial v1 TP_CALLBACK_ENVIRON right against PAGE_GUARD page (must not consume PAGE_GUARD!) */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    DWORD ps = si.dwPageSize ? si.dwPageSize : 4096;
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, ps * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages failed");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + ps, ps, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect PAGE_GUARD failed");
        /* Place v1 struct so FinalizationCallback ends right at pages+ps (sizeof(TP_CALLBACK_ENVIRON) crosses into PAGE_GUARD) */
        size_t v1_fin_sz = offsetof(TP_CALLBACK_ENVIRON, FinalizationCallback) + sizeof(void *);
        TP_CALLBACK_ENVIRON *ev1 = (TP_CALLBACK_ENVIRON *)(pages + ps - v1_fin_sz);
        memset(ev1, 0, v1_fin_sz);
        ev1->Version = 1;
        XMM_BEGIN();
        BOOL ok_v1 = TrySubmitThreadpoolCallback(tp_simple_cb, (PVOID)30, ev1);
        XMM_END("TrySubmitThreadpoolCallback(v1 PAGE_GUARD boundary)");
        CHECK(ok_v1, "v1 TP_CALLBACK_ENVIRON at PAGE_GUARD boundary failed");
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof(mbi));
        CHECK(VirtualQuery(pages + ps, &mbi, sizeof(mbi)) && (mbi.Protect & PAGE_GUARD) != 0,
              "v1 env_snapshot must not consume adjacent PAGE_GUARD (prot=0x%lx)", (unsigned long)mbi.Protect);

        /* CreateThreadpoolIo with NULL cb and PAGE_GUARD env must fail without consuming guard page */
        PTP_IO bad_io = CreateThreadpoolIo(INVALID_HANDLE_VALUE, NULL, NULL, (PTP_CALLBACK_ENVIRON)(pages + ps));
        CHECK(bad_io == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CreateThreadpoolIo(NULL cb) must fail");
        memset(&mbi, 0, sizeof(mbi));
        CHECK(VirtualQuery(pages + ps, &mbi, sizeof(mbi)) && (mbi.Protect & PAGE_GUARD) != 0,
              "CreateThreadpoolIo(NULL cb) must not consume guard_env PAGE_GUARD (prot=0x%lx)", (unsigned long)mbi.Protect);
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    for (int i = 0; i < 200 && g_tp_ran < 60; i++) Sleep(10);
    CHECK(g_tp_ran == 60, "expected g_tp_ran==60 got %ld", (long)g_tp_ran);
    CHECK(g_tp_fin >= 2, "expected g_tp_fin>=2 got %ld", (long)g_tp_fin);
}

int main(void)
{
    test_pipe_busy();
    test_waveout_get_position();
    test_d3dkmt_7();
    test_global_realloc();
    test_mf_endwrite();
    test_clipboard_getters();
    test_async_io_and_apc();
    test_atomic_test_hooks();
    test_ntquery_and_threadpool();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H81_P1_PERF_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H81_P1_PERF_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
