/* Bug Hunt 47 P1/P2 GPU & Input perf/contention regression test:
 * - H47-PRF-03: shared-lock GetPixel / SetPixel / SetPixelV (unclipped, single-rect clip,
 *   multi-rect clip, default 1x1 mono bitmap) + concurrent private G_MEMDC draw/blit ops
 *   (MoveToEx, LineTo, Polyline, Rectangle, Polygon, Ellipse, RoundRect, PatBlt, FillRect,
 *    StretchBlt, GdiAlphaBlend, GdiTransparentBlt).
 * - H47-PRF-04: D3DKMTQueryVideoMemoryInfo (fast_adapters[] + TT_NOSP) & D3DKMTQueryStatistics
 *   (single-adapter LUID lookup + VRAM queried once on type==3,sub_id==0) + XMM6-15 preservation.
 * - H47-PRF-05: DirectInput relative mouse lock-free GetDeviceState (atomic delta accumulation,
 *   zero-loss concurrent polling, invalid-pointer non-consumption, button state) + 0-acquired
 *   keyboard/button hook fast path + XMM6-15 preservation.
 * - H47-PRF-09: waveOutGetVolume / waveOutSetVolume(WAVE_MAPPER) single-enumeration path. */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define DIRECTINPUT_VERSION 0x0800
#include <windows.h>
#include <initguid.h>
#include <mmsystem.h>
#include <dinput.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, msg, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct __attribute__((aligned(16))) { uint64_t lo, hi; } xmm128_t;
static xmm128_t g_xmm_in[10], g_xmm_out[10];

static void __attribute__((noinline)) xmm_seed(uint64_t tag)
{
    for (int i = 0; i < 10; i++) {
        g_xmm_in[i].lo = 0x1122334455667700ULL ^ (tag * 0x9E3779B97F4A7C15ULL) ^ (uint64_t)i;
        g_xmm_in[i].hi = 0xAABBCCDDEEFF0011ULL ^ (tag * 0xBF58476D1CE4E5B9ULL) ^ ((uint64_t)i << 8);
    }
    __asm__ volatile(
        "movdqa 0(%0),   %%xmm6\n\t"
        "movdqa 16(%0),  %%xmm7\n\t"
        "movdqa 32(%0),  %%xmm8\n\t"
        "movdqa 48(%0),  %%xmm9\n\t"
        "movdqa 64(%0),  %%xmm10\n\t"
        "movdqa 80(%0),  %%xmm11\n\t"
        "movdqa 96(%0),  %%xmm12\n\t"
        "movdqa 112(%0), %%xmm13\n\t"
        "movdqa 128(%0), %%xmm14\n\t"
        "movdqa 144(%0), %%xmm15\n\t"
        : : "r"(g_xmm_in) : "memory"
    );
}

static int __attribute__((noinline)) xmm_verify(void)
{
    __asm__ volatile(
        "movdqa %%xmm6,  0(%0)\n\t"
        "movdqa %%xmm7,  16(%0)\n\t"
        "movdqa %%xmm8,  32(%0)\n\t"
        "movdqa %%xmm9,  48(%0)\n\t"
        "movdqa %%xmm10, 64(%0)\n\t"
        "movdqa %%xmm11, 80(%0)\n\t"
        "movdqa %%xmm12, 96(%0)\n\t"
        "movdqa %%xmm13, 112(%0)\n\t"
        "movdqa %%xmm14, 128(%0)\n\t"
        "movdqa %%xmm15, 144(%0)\n\t"
        : : "r"(g_xmm_out) : "memory"
    );
    return memcmp(g_xmm_in, g_xmm_out, sizeof g_xmm_in) == 0;
}
#endif

/* ---- H47-PRF-03: GDI shared-lock GetPixel/SetPixel & private MemDC draw/blit ---- */

static HBITMAP make_dib32(HDC hdc, int w, int h, uint32_t **out_bits)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP hb = CreateDIBSection(hdc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (out_bits) *out_bits = (uint32_t *)bits;
    return hb;
}

typedef struct {
    int id;
    int fails;
} gdi_worker_arg;

static DWORD WINAPI gdi_memdc_worker(LPVOID param)
{
    gdi_worker_arg *a = (gdi_worker_arg *)param;
    HDC dc = CreateCompatibleDC(NULL);
    HDC sdc = CreateCompatibleDC(NULL);
    uint32_t *dbits = NULL, *sbits = NULL;
    HBITMAP db = make_dib32(dc, 64, 64, &dbits);
    HBITMAP sb = make_dib32(sdc, 32, 32, &sbits);
    if (!dc || !sdc || !db || !sb || !dbits || !sbits) {
        a->fails++;
        return 1;
    }
    HGDIOBJ old_d = SelectObject(dc, db);
    HGDIOBJ old_s = SelectObject(sdc, sb);
    HBRUSH br = CreateSolidBrush(RGB(16 + a->id * 30, 80, 200));
    HPEN pen = CreatePen(PS_SOLID, 1, RGB(240, 40 + a->id * 20, 10));
    HGDIOBJ old_br = SelectObject(dc, br);
    HGDIOBJ old_pen = SelectObject(dc, pen);

    for (int iter = 0; iter < 50; iter++) {
        COLORREF c = RGB((iter * 5 + a->id * 17) & 0xFF, 0x44, 0x99);
        if (SetPixel(dc, 2, 2, c) != c) a->fails++;
        if (GetPixel(dc, 2, 2) != c) a->fails++;
        if (!SetPixelV(dc, 3, 3, RGB(0x11, 0x22, 0x33))) a->fails++;
        if (GetPixel(dc, 3, 3) != RGB(0x11, 0x22, 0x33)) a->fails++;

        RECT rc = { 4, 4, 20, 20 };
        if (!FillRect(dc, &rc, br)) a->fails++;
        if (GetPixel(dc, 10, 10) != RGB(16 + a->id * 30, 80, 200)) a->fails++;

        if (!PatBlt(dc, 24, 4, 12, 12, WHITENESS)) a->fails++;
        if (GetPixel(dc, 28, 8) != RGB(255, 255, 255)) a->fails++;

        POINT oldp = { -1, -1 };
        if (!MoveToEx(dc, 5, 40, &oldp)) a->fails++;
        if (!LineTo(dc, 25, 40)) a->fails++;
        if (GetPixel(dc, 15, 40) != RGB(240, 40 + a->id * 20, 10)) a->fails++;

        POINT poly[3] = { { 40, 40 }, { 56, 40 }, { 48, 56 } };
        if (!Polyline(dc, poly, 3)) a->fails++;
        if (!Polygon(dc, poly, 3)) a->fails++;
        if (!Rectangle(dc, 4, 22, 20, 36)) a->fails++;
        if (!Ellipse(dc, 22, 22, 38, 36)) a->fails++;
        if (!RoundRect(dc, 40, 22, 58, 36, 6, 6)) a->fails++;

        /* Source surface filled with green, stretch + transparent + alpha blend into dst */
        for (int i = 0; i < 32 * 32; i++) sbits[i] = 0xFF00C000u; /* opaque green */
        if (!StretchBlt(dc, 40, 4, 16, 16, sdc, 0, 0, 32, 32, SRCCOPY)) a->fails++;
        if (GetPixel(dc, 48, 12) != RGB(0, 0xC0, 0)) a->fails++;

        sbits[0] = 0xFF123456u;
        if (!GdiTransparentBlt(dc, 0, 50, 8, 8, sdc, 0, 0, 8, 8, RGB(0, 0xC0, 0))) a->fails++;
        if (GetPixel(dc, 0, 50) != RGB(0x12, 0x34, 0x56)) a->fails++;

        BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, 0 };
        if (!GdiAlphaBlend(dc, 10, 50, 8, 8, sdc, 0, 0, 8, 8, bf)) a->fails++;
        if (GetPixel(dc, 11, 50) != RGB(0, 0xC0, 0)) a->fails++;
    }

    /* Concurrent default_bitmap MemDC draws must fall back safely without racing */
    {
        HDC fdc = CreateCompatibleDC(NULL);
        if (fdc) {
            PatBlt(fdc, 0, 0, 1, 1, WHITENESS);
            RECT frc = { 0, 0, 1, 1 };
            FillRect(fdc, &frc, br);
            Rectangle(fdc, 0, 0, 1, 1);
            DeleteDC(fdc);
        }
    }

    SelectObject(dc, old_pen);
    SelectObject(dc, old_br);
    DeleteObject(pen);
    DeleteObject(br);
    SelectObject(dc, old_d);
    SelectObject(sdc, old_s);
    DeleteObject(db);
    DeleteObject(sb);
    DeleteDC(dc);
    DeleteDC(sdc);
    return 0;
}

static void test_gdi_shared_paths(void)
{
    /* Fresh MemDC with default 1x1 stock mono bitmap rejects GetPixel/SetPixel */
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    CHECK(GetPixel(dc, 0, 0) == CLR_INVALID, "default mono GetPixel");
    CHECK(SetPixel(dc, 0, 0, RGB(1, 2, 3)) == CLR_INVALID, "default mono SetPixel");

    uint32_t *bits = NULL;
    HBITMAP hb = make_dib32(dc, 32, 32, &bits);
    CHECK(hb != NULL && bits != NULL, "make_dib32");
    HGDIOBJ old = SelectObject(dc, hb);

    /* Unclipped SetPixel / SetPixelV / GetPixel + ROP2 + OOB */
    CHECK(SetPixel(dc, 5, 6, RGB(0x12, 0x34, 0x56)) == RGB(0x12, 0x34, 0x56), "SetPixel unclipped");
    CHECK(GetPixel(dc, 5, 6) == RGB(0x12, 0x34, 0x56), "GetPixel unclipped");
    CHECK(SetPixel(dc, -1, 0, RGB(1, 2, 3)) == CLR_INVALID, "SetPixel OOB neg");
    CHECK(SetPixel(dc, 32, 0, RGB(1, 2, 3)) == CLR_INVALID, "SetPixel OOB hi");
    CHECK(GetPixel(dc, 32, 0) == CLR_INVALID, "GetPixel OOB hi");

    SetROP2(dc, R2_XORPEN);
    CHECK(SetPixel(dc, 5, 6, RGB(0xFF, 0x00, 0xFF)) == RGB(0xFF, 0x00, 0xFF), "SetPixel R2_XORPEN ret");
    CHECK(GetPixel(dc, 5, 6) == RGB(0xED, 0x34, 0xA9), "GetPixel after R2_XORPEN");
    SetROP2(dc, R2_COPYPEN);

    /* Single-rect clip region (fast path in SetPixel) */
    HRGN r1 = CreateRectRgn(4, 4, 12, 12);
    SelectClipRgn(dc, r1);
    CHECK(SetPixel(dc, 6, 6, RGB(0xAA, 0xBB, 0xCC)) == RGB(0xAA, 0xBB, 0xCC), "SetPixel inside single-rect clip");
    CHECK(GetPixel(dc, 6, 6) == RGB(0xAA, 0xBB, 0xCC), "GetPixel inside single-rect clip");
    CHECK(SetPixel(dc, 2, 2, RGB(0xFF, 0x00, 0x00)) == CLR_INVALID, "SetPixel outside single-rect clip");
    CHECK(GetPixel(dc, 2, 2) == CLR_INVALID, "GetPixel outside single-rect clip");
    CHECK(!SetPixelV(dc, 2, 2, RGB(0xFF, 0x00, 0x00)), "SetPixelV outside single-rect clip");

    /* Complex multi-rect clip region (fallback path in SetPixel) */
    HRGN r2 = CreateRectRgn(18, 4, 26, 12);
    HRGN rcomb = CreateRectRgn(0, 0, 1, 1);
    CombineRgn(rcomb, r1, r2, RGN_OR);
    SelectClipRgn(dc, rcomb);
    CHECK(SetPixel(dc, 20, 6, RGB(0x33, 0x66, 0x99)) == RGB(0x33, 0x66, 0x99), "SetPixel inside multi-rect clip");
    CHECK(GetPixel(dc, 20, 6) == RGB(0x33, 0x66, 0x99), "GetPixel inside multi-rect clip");
    CHECK(SetPixel(dc, 14, 6, RGB(0x77, 0x77, 0x77)) == CLR_INVALID, "SetPixel in multi-rect clip gap");
    CHECK(GetPixel(dc, 14, 6) == CLR_INVALID, "GetPixel in multi-rect clip gap");

    SelectClipRgn(dc, NULL);
    DeleteObject(rcomb);
    DeleteObject(r2);
    DeleteObject(r1);
    SelectObject(dc, old);
    DeleteObject(hb);
    DeleteDC(dc);

    /* Concurrent threads exercising all shared-lock MemDC draw/blit/pixel ops */
    HANDLE th[4];
    gdi_worker_arg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].id = i;
        args[i].fails = 0;
        th[i] = CreateThread(NULL, 0, gdi_memdc_worker, &args[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread gdi worker %d", i);
    }
    WaitForMultipleObjects(4, th, TRUE, 15000);
    for (int i = 0; i < 4; i++) {
        CloseHandle(th[i]);
        CHECK(args[i].fails == 0, "gdi_memdc_worker[%d] fails=%d", i, args[i].fails);
    }
}

/* ---- H47-PRF-04: D3DKMTQueryStatistics & D3DKMTQueryVideoMemoryInfo ---- */

typedef struct { UINT hAdapter; LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecisePresentRegionsPreferred; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO *pAdapters; } KMT_ENUMADAPTERS2;
typedef struct { UINT hAdapter; UINT Type; void *pPrivateDriverData; UINT PrivateDriverDataSize; } KMT_QUERYADAPTERINFO;
typedef struct { ULONGLONG DedicatedVideoMemorySize, DedicatedSystemMemorySize, SharedSystemMemorySize; } KMT_SEGMENTSIZEINFO;
typedef struct {
    HANDLE hProcess;
    UINT hAdapter;
    UINT MemorySegmentGroup;
    ULONGLONG Budget, CurrentUsage, CurrentReservation, AvailableForReservation;
    UINT PhysicalAdapterIndex;
} KMT_QUERYVIDEOMEMORYINFO;
typedef struct { ULONGLONG TotalBytesEvicted; ULONG AllocsCommitted, AllocsResident; } KMT_QS_MEMORY;
typedef struct {
    ULONG NbSegments, NodeCount, VidPnSourceCount, VSyncEnabled, TdrDetectedCount;
    LONGLONG ZeroLengthDmaBuffers;
    ULONGLONG RestartedPeriod;
    BYTE Rest[776 - 40];
} KMT_QS_ADAPTER_INFO;
typedef struct {
    ULONGLONG CommitLimit, BytesCommitted, BytesResident;
    KMT_QS_MEMORY Memory;
    ULONG Aperture;
    ULONGLONG TotalBytesEvictedByPriority[5];
    ULONG64 SystemMemoryEndAddress, PowerFlags, Reserved[6];
} KMT_QS_SEGMENT_INFO;
typedef struct { ULONG NodeCount, VidPnSourceCount; BYTE Rest[144 - 8]; } KMT_QS_PROCESS_INFO;
typedef struct { ULONG NbSegments, NodeCount, VidPnSourceCount, VirtualMemoryUsage; BYTE Rest[256 - 16]; } KMT_QS_PROCESS_ADAPTER_INFO;
typedef struct {
    ULONGLONG BytesCommitted, MaximumWorkingSet, MinimumWorkingSet;
    ULONG NbReferencedAllocationEvictedInPeriod;
    BYTE Rest[216 - 28];
} KMT_QS_PROCESS_SEGMENT_INFO;
typedef union {
    KMT_QS_ADAPTER_INFO AdapterInformation;
    KMT_QS_SEGMENT_INFO SegmentInformation;
    KMT_QS_PROCESS_INFO ProcessInformation;
    KMT_QS_PROCESS_ADAPTER_INFO ProcessAdapterInformation;
    KMT_QS_PROCESS_SEGMENT_INFO ProcessSegmentInformation;
    ULONG64 Raw[97];
} KMT_QS_RESULT;
typedef struct {
    UINT Type;
    LUID AdapterLuid;
    HANDLE hProcess;
    KMT_QS_RESULT QueryResult;
    union {
        struct { ULONG SegmentId; } QuerySegment;
        struct { ULONG SegmentId; } QueryProcessSegment;
    };
} KMT_QUERYSTATISTICS;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER;
typedef LONG (WINAPI *pfn_kmt)(void *);

static void test_d3dkmt_fastpaths(void)
{
    HMODULE g = GetModuleHandleA("gdi32.dll");
    CHECK(g != NULL, "GetModuleHandleA(gdi32)");
    pfn_kmt pEnum2 = (pfn_kmt)GetProcAddress(g, "D3DKMTEnumAdapters2");
    pfn_kmt pClose = (pfn_kmt)GetProcAddress(g, "D3DKMTCloseAdapter");
    pfn_kmt pQAI   = (pfn_kmt)GetProcAddress(g, "D3DKMTQueryAdapterInfo");
    pfn_kmt pQVMI  = (pfn_kmt)GetProcAddress(g, "D3DKMTQueryVideoMemoryInfo");
    pfn_kmt pStats = (pfn_kmt)GetProcAddress(g, "D3DKMTQueryStatistics");
    CHECK(pEnum2 && pClose && pQAI && pQVMI && pStats, "D3DKMT exports resolved");
    if (!pEnum2 || !pClose || !pQAI || !pQVMI || !pStats) return;

    KMT_ADAPTERINFO infos[16];
    KMT_ENUMADAPTERS2 e2 = { 16, infos };
    CHECK(pEnum2(&e2) == 0 && e2.NumAdapters >= 1, "D3DKMTEnumAdapters2 n=%lu", (unsigned long)e2.NumAdapters);
    if (e2.NumAdapters < 1) return;

    UINT hAd = infos[0].hAdapter;
    KMT_SEGMENTSIZEINFO seg = { 0 };
    KMT_QUERYADAPTERINFO qai = { hAd, 3 /* GETSEGMENTSIZE */, &seg, sizeof seg };
    CHECK(pQAI(&qai) == 0 && seg.DedicatedVideoMemorySize > 0 && seg.SharedSystemMemorySize > 0, "GETSEGMENTSIZE");

    /* D3DKMTQueryVideoMemoryInfo through fast_adapters[] + TT_NOSP */
    CHECK(pQVMI(NULL) == (LONG)0xC000000D, "QVMI NULL");
    KMT_QUERYVIDEOMEMORYINFO vmi;
    memset(&vmi, 0, sizeof vmi);
    vmi.hAdapter = hAd;
    vmi.MemorySegmentGroup = 0;
#ifdef __x86_64__
    xmm_seed(1);
#endif
    LONG st0 = pQVMI(&vmi);
#ifdef __x86_64__
    CHECK(xmm_verify(), "XMM6-15 preserved across D3DKMTQueryVideoMemoryInfo(local)");
#endif
    CHECK(st0 == 0 && vmi.Budget == seg.DedicatedVideoMemorySize &&
          vmi.CurrentUsage <= vmi.Budget && vmi.CurrentReservation == 0 &&
          vmi.AvailableForReservation == vmi.Budget / 2, "QVMI local");

    vmi.MemorySegmentGroup = 1;
#ifdef __x86_64__
    xmm_seed(2);
#endif
    LONG st1 = pQVMI(&vmi);
#ifdef __x86_64__
    CHECK(xmm_verify(), "XMM6-15 preserved across D3DKMTQueryVideoMemoryInfo(shared)");
#endif
    CHECK(st1 == 0 && vmi.Budget == seg.SharedSystemMemorySize &&
          vmi.CurrentUsage == 0 && vmi.AvailableForReservation == vmi.Budget / 2, "QVMI shared");

    vmi.MemorySegmentGroup = 2;
    CHECK(pQVMI(&vmi) == (LONG)0xC000000D, "QVMI bad group");
    vmi.MemorySegmentGroup = 0;
    vmi.PhysicalAdapterIndex = 1;
    CHECK(pQVMI(&vmi) == (LONG)0xC000000D, "QVMI bad phys idx");
    vmi.PhysicalAdapterIndex = 0;
    vmi.hProcess = (HANDLE)(ULONG_PTR)0xdeadbeef;
    CHECK(pQVMI(&vmi) == (LONG)0xC0000008, "QVMI bad hProcess");

    HANDLE hLim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    HANDLE hSyn = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
    if (hLim) {
        vmi.hProcess = hLim;
        CHECK(pQVMI(&vmi) == 0 && vmi.Budget == seg.DedicatedVideoMemorySize, "QVMI hLim");
    }
    if (hSyn) {
        vmi.hProcess = hSyn;
        CHECK(pQVMI(&vmi) == (LONG)0xC0000022, "QVMI hSyn ACCESS_DENIED");
    }

    /* D3DKMTQueryStatistics via lock-free single-adapter LUID lookup + TT_NOSP */
    CHECK(pStats(NULL) == (LONG)0xC000000D, "QueryStatistics NULL");
    KMT_QUERYSTATISTICS qs;
    memset(&qs, 0, sizeof qs);
    qs.Type = 0;
    qs.AdapterLuid.LowPart = 0xdeadbeef;
    CHECK(pStats(&qs) == (LONG)0xC000000D, "QueryStatistics bad LUID");

    memset(&qs, 0, sizeof qs);
    qs.Type = 0;
    qs.AdapterLuid = infos[0].AdapterLuid;
#ifdef __x86_64__
    xmm_seed(3);
#endif
    LONG qs0 = pStats(&qs);
#ifdef __x86_64__
    CHECK(xmm_verify(), "XMM6-15 preserved across D3DKMTQueryStatistics(ADAPTER)");
#endif
    CHECK(qs0 == 0 && qs.QueryResult.AdapterInformation.NbSegments == 2 &&
          qs.QueryResult.AdapterInformation.NodeCount == 1 &&
          qs.QueryResult.AdapterInformation.VSyncEnabled == 1, "QueryStatistics ADAPTER");

    memset(&qs, 0, sizeof qs);
    qs.Type = 3;
    qs.AdapterLuid = infos[0].AdapterLuid;
    qs.QuerySegment.SegmentId = 0;
#ifdef __x86_64__
    xmm_seed(4);
#endif
    LONG qs3 = pStats(&qs);
#ifdef __x86_64__
    CHECK(xmm_verify(), "XMM6-15 preserved across D3DKMTQueryStatistics(SEGMENT 0)");
#endif
    CHECK(qs3 == 0 && qs.QueryResult.SegmentInformation.CommitLimit == seg.DedicatedVideoMemorySize &&
          qs.QueryResult.SegmentInformation.BytesCommitted == qs.QueryResult.SegmentInformation.BytesResident &&
          qs.QueryResult.SegmentInformation.BytesCommitted <= seg.DedicatedVideoMemorySize &&
          qs.QueryResult.SegmentInformation.Aperture == 0, "QueryStatistics SEGMENT 0");

    qs.QuerySegment.SegmentId = 1;
    CHECK(pStats(&qs) == 0 && qs.QueryResult.SegmentInformation.CommitLimit == seg.SharedSystemMemorySize &&
          qs.QueryResult.SegmentInformation.Aperture == 1, "QueryStatistics SEGMENT 1");
    qs.QuerySegment.SegmentId = 2;
    CHECK(pStats(&qs) == (LONG)0xC000000D, "QueryStatistics SEGMENT 2 invalid");

    memset(&qs, 0, sizeof qs);
    qs.Type = 1;
    qs.AdapterLuid = infos[0].AdapterLuid;
    qs.hProcess = (HANDLE)(ULONG_PTR)0xdeadbeef;
    CHECK(pStats(&qs) == (LONG)0xC0000008, "QueryStatistics PROCESS bad handle");
    if (hLim) {
        qs.hProcess = hLim;
        CHECK(pStats(&qs) == 0 && qs.QueryResult.ProcessInformation.NodeCount == 1, "QueryStatistics PROCESS hLim");
    }
    if (hSyn) {
        qs.hProcess = hSyn;
        CHECK(pStats(&qs) == (LONG)0xC0000022, "QueryStatistics PROCESS hSyn");
    }

    if (hLim) CloseHandle(hLim);
    if (hSyn) CloseHandle(hSyn);
    for (ULONG i = 0; i < e2.NumAdapters; i++) {
        KMT_CLOSEADAPTER ca = { infos[i].hAdapter };
        pClose(&ca);
    }
}

/* ---- H47-PRF-05: DirectInput relative mouse lock-free GetDeviceState ---- */

typedef HRESULT (WINAPI *pfn_DirectInput8Create)(HINSTANCE, DWORD, REFIID, LPVOID *, LPUNKNOWN);

static volatile LONG g_mouse_done = 0;

static DWORD WINAPI mouse_injector_thread(LPVOID param)
{
    (void)param;
    for (int i = 0; i < 400; i++) {
        mouse_event(MOUSEEVENTF_MOVE, 2, -1, 0, 0);
        if ((i & 31) == 0) Sleep(0);
    }
    InterlockedExchange(&g_mouse_done, 1);
    return 0;
}

static void test_dinput_relative_mouse(void)
{
    /* Exercise 0-acquired-device fast path in keyboard/mouse_button hooks */
    keybd_event(VK_F8, 0, 0, 0);
    keybd_event(VK_F8, 0, KEYEVENTF_KEYUP, 0);
    mouse_event(MOUSEEVENTF_RIGHTDOWN, 0, 0, 0, 0);
    mouse_event(MOUSEEVENTF_RIGHTUP, 0, 0, 0, 0);

    HMODULE hdi = LoadLibraryA("dinput8.dll");
    CHECK(hdi != NULL, "LoadLibrary(dinput8.dll)");
    if (!hdi) return;
    pfn_DirectInput8Create pCreate = (pfn_DirectInput8Create)GetProcAddress(hdi, "DirectInput8Create");
    CHECK(pCreate != NULL, "GetProcAddress(DirectInput8Create)");
    if (!pCreate) return;

    IDirectInput8A *di = NULL;
    HRESULT hr = pCreate(GetModuleHandleA(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di, NULL);
    CHECK(hr == DI_OK && di != NULL, "DirectInput8Create hr=0x%08lx", (unsigned long)hr);
    if (hr != DI_OK || !di) return;

    IDirectInputDevice8A *m = NULL;
    hr = IDirectInput8_CreateDevice(di, &GUID_SysMouse, &m, NULL);
    CHECK(hr == DI_OK && m != NULL, "CreateDevice(SysMouse) hr=0x%08lx", (unsigned long)hr);
    if (hr != DI_OK || !m) { IDirectInput8_Release(di); return; }

    /* Build standard DIMOUSESTATE2 relative format */
    DIOBJECTDATAFORMAT rgodf[11];
    memset(rgodf, 0, sizeof rgodf);
    rgodf[0].pguid = &GUID_XAxis;  rgodf[0].dwOfs = 0;  rgodf[0].dwType = DIDFT_AXIS | DIDFT_ANYINSTANCE;
    rgodf[1].pguid = &GUID_YAxis;  rgodf[1].dwOfs = 4;  rgodf[1].dwType = DIDFT_AXIS | DIDFT_ANYINSTANCE;
    rgodf[2].pguid = &GUID_ZAxis;  rgodf[2].dwOfs = 8;  rgodf[2].dwType = DIDFT_AXIS | DIDFT_ANYINSTANCE | DIDFT_OPTIONAL;
    for (int b = 0; b < 8; b++) {
        rgodf[3 + b].pguid = &GUID_Button;
        rgodf[3 + b].dwOfs = (DWORD)(12 + b);
        rgodf[3 + b].dwType = DIDFT_BUTTON | DIDFT_ANYINSTANCE | DIDFT_OPTIONAL;
    }
    DIDATAFORMAT df = { sizeof(DIDATAFORMAT), sizeof(DIOBJECTDATAFORMAT), DIDF_RELAXIS, sizeof(DIMOUSESTATE2), 11, rgodf };
    CHECK(IDirectInputDevice8_SetDataFormat(m, &df) == DI_OK, "SetDataFormat(mouse rel)");
    CHECK(IDirectInputDevice8_SetCooperativeLevel(m, NULL, DISCL_BACKGROUND | DISCL_NONEXCLUSIVE) == DI_OK, "SetCooperativeLevel");
    CHECK(IDirectInputDevice8_Acquire(m) == DI_OK, "Acquire mouse");

    /* Accumulate relative moves, wheel, and button down */
    mouse_event(MOUSEEVENTF_MOVE, 11, -7, 0, 0);
    mouse_event(MOUSEEVENTF_MOVE, 4, 2, 0, 0);
    mouse_event(MOUSEEVENTF_WHEEL, 0, 0, WHEEL_DELTA, 0);
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);

    /* Invalid output pointer must return E_POINTER and NOT consume accumulated relative deltas */
    CHECK(IDirectInputDevice8_GetDeviceState(m, sizeof(DIMOUSESTATE2), (void *)(ULONG_PTR)0x1) == E_POINTER,
          "GetDeviceState invalid ptr -> E_POINTER");

    DIMOUSESTATE2 s;
    memset(&s, 0x55, sizeof s);
#ifdef __x86_64__
    xmm_seed(5);
#endif
    hr = IDirectInputDevice8_GetDeviceState(m, sizeof s, &s);
#ifdef __x86_64__
    CHECK(xmm_verify(), "XMM6-15 preserved across relative mouse GetDeviceState");
#endif
    CHECK(hr == DI_OK, "GetDeviceState #1 hr=0x%08lx", (unsigned long)hr);
    CHECK(s.lX == 15 && s.lY == -5 && s.lZ == WHEEL_DELTA && s.rgbButtons[0] == 0x80 && s.rgbButtons[1] == 0,
          "GetDeviceState #1 got (%ld,%ld,%ld) btn0=0x%02x", (long)s.lX, (long)s.lY, (long)s.lZ, s.rgbButtons[0]);

    /* Idle second poll: axes must be 0 while button stays held */
    hr = IDirectInputDevice8_GetDeviceState(m, sizeof s, &s);
    CHECK(hr == DI_OK && s.lX == 0 && s.lY == 0 && s.lZ == 0 && s.rgbButtons[0] == 0x80,
          "GetDeviceState #2 idle got (%ld,%ld,%ld) btn0=0x%02x", (long)s.lX, (long)s.lY, (long)s.lZ, s.rgbButtons[0]);

    /* Pending motion must survive button state transition (publish_snap_locked) */
    mouse_event(MOUSEEVENTF_MOVE, 9, -3, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    hr = IDirectInputDevice8_GetDeviceState(m, sizeof s, &s);
    CHECK(hr == DI_OK && s.lX == 9 && s.lY == -3 && s.rgbButtons[0] == 0,
          "GetDeviceState #3 after btn release got (%ld,%ld) btn0=0x%02x", (long)s.lX, (long)s.lY, s.rgbButtons[0]);

    /* Concurrent injection & polling: zero lost relative deltas */
    g_mouse_done = 0;
    HANDLE th = CreateThread(NULL, 0, mouse_injector_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread mouse_injector");
    long long sum_x = 0, sum_y = 0;
    while (!InterlockedCompareExchange(&g_mouse_done, 0, 0)) {
        if (IDirectInputDevice8_GetDeviceState(m, sizeof s, &s) == DI_OK) {
            sum_x += s.lX;
            sum_y += s.lY;
        }
    }
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    if (IDirectInputDevice8_GetDeviceState(m, sizeof s, &s) == DI_OK) {
        sum_x += s.lX;
        sum_y += s.lY;
    }
    CHECK(sum_x == 800 && sum_y == -400, "concurrent relative mouse sum=(%lld,%lld) want (800,-400)", sum_x, sum_y);

    /* Unacquire -> SetDataFormat with swapped X/Y offsets -> re-Acquire must remap rel_slot cleanly */
    CHECK(IDirectInputDevice8_Unacquire(m) == DI_OK, "Unacquire mouse before reformat");
    rgodf[0].dwOfs = 4; /* X at offset 4 */
    rgodf[1].dwOfs = 0; /* Y at offset 0 */
    CHECK(IDirectInputDevice8_SetDataFormat(m, &df) == DI_OK, "SetDataFormat swapped X/Y");
    CHECK(IDirectInputDevice8_Acquire(m) == DI_OK, "Re-Acquire swapped X/Y");
    mouse_event(MOUSEEVENTF_MOVE, 7, -11, 0, 0);
    hr = IDirectInputDevice8_GetDeviceState(m, sizeof s, &s);
    CHECK(hr == DI_OK && s.lX == -11 && s.lY == 7, "swapped X/Y got (%ld,%ld) want (-11,7)", (long)s.lX, (long)s.lY);

    IDirectInputDevice8_Unacquire(m);
    IDirectInputDevice8_Release(m);
    IDirectInput8_Release(di);
}

/* ---- H47-PRF-09: waveOutGetVolume / waveOutSetVolume(WAVE_MAPPER) ---- */

typedef MMRESULT (WINAPI *pfn_waveOutGetVolume)(HWAVEOUT, LPDWORD);
typedef MMRESULT (WINAPI *pfn_waveOutSetVolume)(HWAVEOUT, DWORD);

static void test_winmm_wave_mapper_volume(void)
{
    HMODULE hm = LoadLibraryA("winmm.dll");
    CHECK(hm != NULL, "LoadLibrary(winmm.dll)");
    if (!hm) return;
    pfn_waveOutGetVolume pGet = (pfn_waveOutGetVolume)GetProcAddress(hm, "waveOutGetVolume");
    pfn_waveOutSetVolume pSet = (pfn_waveOutSetVolume)GetProcAddress(hm, "waveOutSetVolume");
    CHECK(pGet && pSet, "waveOutGetVolume/SetVolume exports");
    if (!pGet || !pSet) return;

    DWORD vol = 0xDEADBEEFu;
    MMRESULT mr = pGet((HWAVEOUT)(UINT_PTR)WAVE_MAPPER, &vol);
    CHECK(mr == MMSYSERR_NOERROR || mr == MMSYSERR_NODRIVER, "waveOutGetVolume(WAVE_MAPPER) mr=%u", (unsigned)mr);
    if (mr == MMSYSERR_NOERROR) {
        DWORD orig = vol;
        DWORD test_v = 0x40008000u;
        MMRESULT ms = pSet((HWAVEOUT)(UINT_PTR)WAVE_MAPPER, test_v);
        CHECK(ms == MMSYSERR_NOERROR, "waveOutSetVolume(WAVE_MAPPER) ms=%u", (unsigned)ms);
        DWORD got = 0;
        CHECK(pGet((HWAVEOUT)(UINT_PTR)WAVE_MAPPER, &got) == MMSYSERR_NOERROR, "waveOutGetVolume after set");
        /* Restore original volume */
        pSet((HWAVEOUT)(UINT_PTR)WAVE_MAPPER, orig);
    }
    /* Repeated calls exercise single-enumeration default_id() path cleanly */
    for (int i = 0; i < 16; i++) {
        DWORD v2 = 0;
        MMRESULT r2 = pGet((HWAVEOUT)(UINT_PTR)WAVE_MAPPER, &v2);
        CHECK(r2 == MMSYSERR_NOERROR || r2 == MMSYSERR_NODRIVER, "waveOutGetVolume loop[%d] r=%u", i, (unsigned)r2);
    }
}

int main(void)
{
    test_gdi_shared_paths();
    test_d3dkmt_fastpaths();
    test_dinput_relative_mouse();
    test_winmm_wave_mapper_volume();
    if (g_fail) {
        fprintf(stderr, "TEST_H47_P1_PRF_GPU_IN_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H47_P1_PRF_GPU_IN_1440 OK\n");
    return 0;
}
