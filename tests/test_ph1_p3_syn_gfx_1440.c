/*
 * PerfHunt 1 P3 regression tests (Wave 1440):
 *   1. PH1-SYN-12: O(1) tt_threads / live_tebs / OpenThread (live + ended + >64 threads)
 *                  and SystemProcessInformation /proc openat + single-read stats parity.
 *   2. PH1-GFX-12: ExtTextOutW cached glyph reuse (shared + exclusive, surrogate pairs,
 *                  bounds rect, concurrent threads) and memdc_shared_lock on secondary
 *                  GDI draw primitives (PolylineTo, PolyPolyline, PolyPolygon, PolyBezier,
 *                  PolyBezierTo, PolyDraw, Arc/Chord/Pie/ArcTo, AngleArc).
 *   3. PH1-WIN-13: Filtered PeekMessageW with overdue WM_TIMER (lock-free fast path +
 *                  timers_seen / GetQueueStatus parity) and tt_imm_thread_exit O(K+M)
 *                  multi-IMC assoc cleanup preserving NULL-disabled windows.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <imm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Part 1: PH1-SYN-12 ---- */

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_;

typedef struct {
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER CreateTime;
    ULONG WaitTime;
    PVOID StartAddress;
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
    LONG Priority;
    LONG BasePriority;
    ULONG ContextSwitches;
    ULONG ThreadState;
    ULONG WaitReason;
} SYS_THREAD_INFO_;

typedef struct {
    SYS_THREAD_INFO_ ThreadInfo;
    PVOID StackBase;
    PVOID StackLimit;
    PVOID Win32StartAddress;
    PVOID TebBase;
    ULONG_PTR Reserved2;
    ULONG_PTR Reserved3;
    ULONG_PTR Reserved4;
} SYS_EXT_THREAD_INFO_;

typedef struct {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING_ ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivatePageCount;
    LARGE_INTEGER ReadOperationCount;
    LARGE_INTEGER WriteOperationCount;
    LARGE_INTEGER OtherOperationCount;
    LARGE_INTEGER ReadTransferCount;
    LARGE_INTEGER WriteTransferCount;
    LARGE_INTEGER OtherTransferCount;
} SYS_PROC_INFO_;

typedef LONG (NTAPI *PFN_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);

typedef struct {
    HANDLE ready_ev;
    HANDLE go_ev;
    volatile LONG *ready_cnt;
} syn_worker_arg;

static DWORD WINAPI syn_worker(LPVOID p)
{
    syn_worker_arg *a = (syn_worker_arg *)p;
    InterlockedIncrement(a->ready_cnt);
    if (a->ready_ev) SetEvent(a->ready_ev);
    WaitForSingleObject(a->go_ev, 10000);
    return 0x1234u;
}

static DWORD WINAPI syn_short_worker(LPVOID p)
{
    (void)p;
    Sleep(1);
    return 0;
}

typedef struct {
    PFN_NtQuerySystemInformation qsi;
    volatile LONG stop;
    volatile LONG iters;
} qsi_poll_arg;

static DWORD WINAPI qsi_poll_worker(LPVOID p)
{
    qsi_poll_arg *a = (qsi_poll_arg *)p;
    ULONG sz = 256 * 1024;
    void *buf = VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) return 1;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        ULONG ret = 0;
        a->qsi(5u, buf, sz, &ret);
        InterlockedIncrement(&a->iters);
    }
    VirtualFree(buf, 0, MEM_RELEASE);
    return 0;
}

static int count_open_proc_fds(void)
{
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(L"Z:\\proc\\self\\fd\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int cnt = 0;
    do {
        if (fd.cFileName[0] >= L'0' && fd.cFileName[0] <= L'9') cnt++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return cnt;
}

static void test_ph1_syn_12(void)
{
    enum { N = 80, HALF = 40 };
    HANDLE go_a = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE go_b = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(go_a && go_b, "CreateEvent failed");

    volatile LONG ready_cnt = 0;
    syn_worker_arg arg_a = { NULL, go_a, &ready_cnt };
    syn_worker_arg arg_b = { NULL, go_b, &ready_cnt };

    HANDLE th[N];
    DWORD tids[N];
    memset(th, 0, sizeof th);
    memset(tids, 0, sizeof tids);

    for (int i = 0; i < N; i++) {
        th[i] = CreateThread(NULL, 64 * 1024, syn_worker, (i < HALF) ? &arg_a : &arg_b, 0, &tids[i]);
        CHECK(th[i] != NULL && tids[i] != 0, "CreateThread %d failed", i);
    }

    for (int spin = 0; spin < 500 && InterlockedCompareExchange(&ready_cnt, 0, 0) < N; spin++)
        Sleep(5);
    CHECK(ready_cnt == N, "expected %d workers ready, got %ld", N, (long)ready_cnt);

    /* O(1) live OpenThread lookup across all 80 live threads */
    for (int i = 0; i < N; i++) {
        HANDLE oh = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tids[i]);
        CHECK(oh != NULL, "OpenThread live %d (tid=%lu) failed err=%lu", i, (unsigned long)tids[i], (unsigned long)GetLastError());
        if (oh) {
            CHECK(GetThreadId(oh) == tids[i], "OpenThread GetThreadId mismatch %lu vs %lu",
                  (unsigned long)GetThreadId(oh), (unsigned long)tids[i]);
            CloseHandle(oh);
        }
    }
    HANDLE bad = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0x7FFFFFFEu);
    CHECK(bad == NULL, "OpenThread bogus tid unexpectedly succeeded");
    if (bad) CloseHandle(bad);

    /* SystemProcessInformation (5) & SystemExtendedProcessInformation (57) */
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    PFN_NtQuerySystemInformation pQSI = (PFN_NtQuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation");
    CHECK(pQSI != NULL, "NtQuerySystemInformation not found");
    if (pQSI) {
        DWORD self_pid = GetCurrentProcessId();
        ULONG classes[2] = { 5u, 57u };
        for (int ci = 0; ci < 2; ci++) {
            ULONG cls = classes[ci];
            ULONG sz = 256 * 1024;
            BYTE *buf = (BYTE *)malloc(sz);
            ULONG ret = 0;
            LONG st = pQSI(cls, buf, sz, &ret);
            while (st == (LONG)0xC0000004L && sz < 8 * 1024 * 1024) {
                sz = ret + 65536;
                buf = (BYTE *)realloc(buf, sz);
                st = pQSI(cls, buf, sz, &ret);
            }
            CHECK(st == 0 && ret > 0, "QSI(%lu) failed st=%#lx", (unsigned long)cls, (unsigned long)st);
            if (st == 0) {
                int found_self = 0;
                int matched_tids = 0;
                const BYTE *p = buf;
                for (;;) {
                    const SYS_PROC_INFO_ *spi = (const SYS_PROC_INFO_ *)p;
                    if ((DWORD)(ULONG_PTR)spi->UniqueProcessId == self_pid) {
                        found_self = 1;
                        CHECK(spi->NumberOfThreads >= (ULONG)(N + 1),
                              "QSI(%lu) NumberOfThreads=%lu < %d", (unsigned long)cls, (unsigned long)spi->NumberOfThreads, N + 1);
                        CHECK(spi->WorkingSetSize > 0, "QSI(%lu) WorkingSetSize == 0", (unsigned long)cls);
                        CHECK(spi->VirtualSize > 0, "QSI(%lu) VirtualSize == 0", (unsigned long)cls);
                        const BYTE *tp = p + sizeof(SYS_PROC_INFO_);
                        size_t step = (cls == 57u) ? sizeof(SYS_EXT_THREAD_INFO_) : sizeof(SYS_THREAD_INFO_);
                        for (ULONG j = 0; j < spi->NumberOfThreads; j++) {
                            const SYS_THREAD_INFO_ *sti = (const SYS_THREAD_INFO_ *)(tp + j * step);
                            CHECK(sti->ContextSwitches >= 1, "QSI(%lu) thread %lu ContextSwitches == 0", (unsigned long)cls, (unsigned long)j);
                            CHECK(sti->StartAddress != NULL, "QSI(%lu) thread %lu StartAddress == NULL", (unsigned long)cls, (unsigned long)j);
                            DWORD wt = (DWORD)(ULONG_PTR)sti->UniqueThread;
                            for (int k = 0; k < N; k++) {
                                if (tids[k] == wt) { matched_tids++; break; }
                            }
                        }
                        break;
                    }
                    if (!spi->NextEntryOffset) break;
                    p += spi->NextEntryOffset;
                }
                CHECK(found_self, "QSI(%lu) did not find self pid %lu", (unsigned long)cls, (unsigned long)self_pid);
                CHECK(matched_tids == N, "QSI(%lu) matched %d/%d worker tids", (unsigned long)cls, matched_tids, N);
            }
            free(buf);
        }
    }

    /* Exit first HALF while keeping their handles open -> ended_threads + ended_tid_map */
    SetEvent(go_a);
    for (int i = 0; i < HALF; i++) {
        CHECK(WaitForSingleObject(th[i], 5000) == WAIT_OBJECT_0, "wait group A %d", i);
    }
    for (int i = 0; i < HALF; i++) {
        HANDLE oh = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tids[i]);
        CHECK(oh != NULL, "OpenThread ended (handle open) %d tid=%lu failed", i, (unsigned long)tids[i]);
        if (oh) {
            DWORD ec = 0;
            CHECK(GetExitCodeThread(oh, &ec) && ec == 0x1234u, "ended thread exit code %#lx", (unsigned long)ec);
            CloseHandle(oh);
        }
    }
    /* Close handles for first HALF -> tt_thread_object_destroy O(1) unlink from ended_threads */
    for (int i = 0; i < HALF; i++) {
        CloseHandle(th[i]);
        th[i] = NULL;
    }
    for (int i = 0; i < HALF; i++) {
        HANDLE oh = NULL;
        /* Exiting thread drops its own tt_object ref right after signaling WaitForSingleObject */
        for (int spin = 0; spin < 100; spin++) {
            oh = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tids[i]);
            if (!oh) break;
            CloseHandle(oh);
            Sleep(1);
        }
        CHECK(oh == NULL, "OpenThread after final close %d tid=%lu should fail", i, (unsigned long)tids[i]);
    }
    /* Verify second HALF still live and findable via OpenThread after swapping/deleting first HALF */
    for (int i = HALF; i < N; i++) {
        HANDLE oh = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tids[i]);
        CHECK(oh != NULL, "OpenThread group B still live %d tid=%lu failed", i, (unsigned long)tids[i]);
        if (oh) CloseHandle(oh);
    }

    SetEvent(go_b);
    for (int i = HALF; i < N; i++) {
        CHECK(WaitForSingleObject(th[i], 5000) == WAIT_OBJECT_0, "wait group B %d", i);
        CloseHandle(th[i]);
    }

    /* Second wave: spawn 32 more threads to verify table invariants after heavy backward-shift deletes */
    ResetEvent(go_a);
    ready_cnt = 0;
    HANDLE th2[32];
    DWORD tids2[32];
    for (int i = 0; i < 32; i++) {
        th2[i] = CreateThread(NULL, 64 * 1024, syn_worker, &arg_a, 0, &tids2[i]);
        CHECK(th2[i] != NULL && tids2[i] != 0, "wave2 CreateThread %d", i);
    }
    for (int spin = 0; spin < 500 && InterlockedCompareExchange(&ready_cnt, 0, 0) < 32; spin++)
        Sleep(5);
    for (int i = 0; i < 32; i++) {
        HANDLE oh = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tids2[i]);
        CHECK(oh != NULL && GetThreadId(oh) == tids2[i], "wave2 OpenThread %d", i);
        if (oh) CloseHandle(oh);
    }
    SetEvent(go_a);
    for (int i = 0; i < 32; i++) {
        WaitForSingleObject(th2[i], 5000);
        CloseHandle(th2[i]);
    }

    /* Review follow-up regression (Finding #2 & #3):
     * - Threads exiting mid-SystemProcessInformation must not disable schedstat ContextSwitches for active threads.
     * - TerminateThread unwinding SystemProcessInformation must not leak procfs FDs. */
    if (pQSI) {
        /* 2a. Churn short-lived threads while querying QSI(5); verify main thread still reports ContextSwitches > 1 */
        DWORD main_tid = GetCurrentThreadId();
        DWORD self_pid = GetCurrentProcessId();
        ULONG max_cs = 0;
        ULONG sz = 256 * 1024;
        BYTE *buf = (BYTE *)malloc(sz);
        for (int round = 0; round < 10; round++) {
            HANDLE churn[6];
            for (int i = 0; i < 6; i++)
                churn[i] = CreateThread(NULL, 64 * 1024, syn_short_worker, NULL, 0, NULL);
            for (int q = 0; q < 4; q++) {
                ULONG ret = 0;
                LONG st = pQSI(5u, buf, sz, &ret);
                if (st == 0) {
                    const BYTE *p = buf;
                    for (;;) {
                        const SYS_PROC_INFO_ *spi = (const SYS_PROC_INFO_ *)p;
                        if ((DWORD)(ULONG_PTR)spi->UniqueProcessId == self_pid) {
                            const SYS_THREAD_INFO_ *ts = (const SYS_THREAD_INFO_ *)(p + sizeof(SYS_PROC_INFO_));
                            for (ULONG j = 0; j < spi->NumberOfThreads; j++) {
                                if ((DWORD)(ULONG_PTR)ts[j].UniqueThread == main_tid && ts[j].ContextSwitches > max_cs)
                                    max_cs = ts[j].ContextSwitches;
                            }
                            break;
                        }
                        if (!spi->NextEntryOffset) break;
                        p += spi->NextEntryOffset;
                    }
                }
            }
            for (int i = 0; i < 6; i++) {
                if (churn[i]) { WaitForSingleObject(churn[i], 5000); CloseHandle(churn[i]); }
            }
        }
        free(buf);
        CHECK(max_cs > 1, "schedstat ContextSwitches stayed <= 1 (%lu) under concurrent thread exit churn", (unsigned long)max_cs);

        /* 2b. TerminateThread while worker polls QSI(5): verify zero procfs FD leak */
        int fds_before = count_open_proc_fds();
        for (int k = 0; k < 16; k++) {
            qsi_poll_arg qa = { pQSI, 0, 0 };
            HANDLE ph = CreateThread(NULL, 64 * 1024, qsi_poll_worker, &qa, 0, NULL);
            CHECK(ph != NULL, "CreateThread qsi_poll_worker %d", k);
            if (ph) {
                for (int s = 0; s < 100 && InterlockedCompareExchange(&qa.iters, 0, 0) < 2; s++)
                    Sleep(1);
                CHECK(TerminateThread(ph, 0x99u), "TerminateThread qsi_poll_worker %d", k);
                WaitForSingleObject(ph, 5000);
                CloseHandle(ph);
            }
        }
        Sleep(20); /* let reaped thread stacks settle */
        int fds_after = count_open_proc_fds();
        if (fds_before >= 0 && fds_after >= 0) {
            CHECK(fds_after <= fds_before + 4,
                  "SystemProcessInformation TerminateThread leaked FDs: before=%d after=%d", fds_before, fds_after);
        }
    }

    CloseHandle(go_a);
    CloseHandle(go_b);
}

/* ---- Part 2: PH1-GFX-12 ---- */

static HBITMAP create_32bpp_dib(int w, int h, uint32_t **out_px)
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
    HBITMAP bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (out_px) *out_px = (uint32_t *)bits;
    return bm;
}

static int count_non_bg(const uint32_t *px, int w, int h, uint32_t bg)
{
    int c = 0;
    for (int i = 0; i < w * h; i++) {
        if ((px[i] & 0x00FFFFFFu) != (bg & 0x00FFFFFFu)) c++;
    }
    return c;
}

static DWORD WINAPI gfx_stress_worker(LPVOID idx_p)
{
    int idx = (int)(INT_PTR)idx_p;
    uint32_t *px = NULL;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = create_32bpp_dib(256, 256, &px);
    HBITMAP old_bm = (HBITMAP)SelectObject(dc, bm);
    HPEN pen = CreatePen(PS_SOLID, 1, RGB(220, 40 + idx * 30, 60));
    HBRUSH br = CreateSolidBrush(RGB(40, 120 + idx * 20, 200));
    HFONT fnt = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH, L"Arial");
    HPEN old_pen = (HPEN)SelectObject(dc, pen);
    HBRUSH old_br = (HBRUSH)SelectObject(dc, br);
    HFONT old_fnt = (HFONT)SelectObject(dc, fnt);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB(255, 255, 255));

    const WCHAR *txt = L"PerfHunt1 GFX-12 shared text & draw!";
    int tlen = (int)wcslen(txt);
    for (int iter = 0; iter < 40; iter++) {
        memset(px, 0, 256 * 256 * 4);
        CHECK(ExtTextOutW(dc, 8, 8, 0, NULL, txt, (UINT)tlen, NULL), "mt ExtTextOutW");

        MoveToEx(dc, 10, 40, NULL);
        POINT pl_to[3] = { { 40, 50 }, { 70, 40 }, { 100, 60 } };
        CHECK(PolylineTo(dc, pl_to, 3), "mt PolylineTo");

        POINT ppl[4] = { { 10, 70 }, { 60, 70 }, { 10, 80 }, { 60, 80 } };
        DWORD ppl_c[2] = { 2, 2 };
        CHECK(PolyPolyline(dc, ppl, ppl_c, 2), "mt PolyPolyline");

        POINT ppg[6] = { { 120, 40 }, { 150, 40 }, { 135, 70 }, { 160, 40 }, { 190, 40 }, { 175, 70 } };
        INT ppg_c[2] = { 3, 3 };
        CHECK(PolyPolygon(dc, ppg, ppg_c, 2), "mt PolyPolygon");

        POINT pb[4] = { { 10, 100 }, { 30, 80 }, { 60, 120 }, { 90, 100 } };
        CHECK(PolyBezier(dc, pb, 4), "mt PolyBezier");

        MoveToEx(dc, 10, 130, NULL);
        POINT pbt[3] = { { 40, 110 }, { 70, 150 }, { 100, 130 } };
        CHECK(PolyBezierTo(dc, pbt, 3), "mt PolyBezierTo");

        POINT pd[5] = { { 120, 100 }, { 160, 100 }, { 170, 120 }, { 150, 140 }, { 120, 140 } };
        BYTE pdt[5] = { PT_MOVETO, PT_LINETO, PT_BEZIERTO, PT_BEZIERTO, PT_BEZIERTO | PT_CLOSEFIGURE };
        CHECK(PolyDraw(dc, pd, pdt, 5), "mt PolyDraw");

        CHECK(Arc(dc, 10, 160, 60, 210, 60, 185, 35, 160), "mt Arc");
        CHECK(Chord(dc, 70, 160, 120, 210, 120, 185, 70, 185), "mt Chord");
        CHECK(Pie(dc, 130, 160, 180, 210, 180, 185, 155, 160), "mt Pie");
        MoveToEx(dc, 190, 185, NULL);
        CHECK(ArcTo(dc, 190, 160, 240, 210, 240, 185, 215, 160), "mt ArcTo");
        MoveToEx(dc, 20, 230, NULL);
        CHECK(AngleArc(dc, 40, 230, 18, 0.0f, 180.0f), "mt AngleArc");
    }

    CHECK(count_non_bg(px, 256, 256, 0) > 100, "mt worker %d drew too few pixels", idx);

    SelectObject(dc, old_fnt);
    SelectObject(dc, old_br);
    SelectObject(dc, old_pen);
    SelectObject(dc, old_bm);
    DeleteObject(fnt);
    DeleteObject(br);
    DeleteObject(pen);
    DeleteObject(bm);
    DeleteDC(dc);
    return 0;
}

static void test_ph1_gfx_12(void)
{
    /* 1. ExtTextOutW parity: cold (exclusive) vs warm (shared), custom dx, ETO_PDY, surrogate pair, bounds rect, >128 chars */
    uint32_t *px1 = NULL, *px2 = NULL;
    HDC dc1 = CreateCompatibleDC(NULL);
    HDC dc2 = CreateCompatibleDC(NULL);
    HBITMAP bm1 = create_32bpp_dib(320, 96, &px1);
    HBITMAP bm2 = create_32bpp_dib(320, 96, &px2);
    HBITMAP old1 = (HBITMAP)SelectObject(dc1, bm1);
    HBITMAP old2 = (HBITMAP)SelectObject(dc2, bm2);

    /* Fresh unique font size so first ExtTextOutW hits exclusive path and second hits text_out_shared */
    HFONT fnt = CreateFontW(-19, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY, DEFAULT_PITCH, L"Arial");
    HFONT of1 = (HFONT)SelectObject(dc1, fnt);
    HFONT of2 = (HFONT)SelectObject(dc2, fnt);
    SetBkMode(dc1, TRANSPARENT); SetTextColor(dc1, RGB(255, 255, 255));
    SetBkMode(dc2, TRANSPARENT); SetTextColor(dc2, RGB(255, 255, 255));

    const WCHAR *sample = L"Hello GlyphCache 0123456789!";
    UINT slen = (UINT)wcslen(sample);
    memset(px1, 0, 320 * 96 * 4);
    memset(px2, 0, 320 * 96 * 4);
    CHECK(ExtTextOutW(dc1, 10, 10, 0, NULL, sample, slen, NULL), "ExtTextOutW cold failed");
    CHECK(ExtTextOutW(dc2, 10, 10, 0, NULL, sample, slen, NULL), "ExtTextOutW warm shared failed");
    CHECK(count_non_bg(px1, 320, 96, 0) > 20, "ExtTextOutW cold drew nothing");
    CHECK(memcmp(px1, px2, 320 * 96 * 4) == 0, "ExtTextOutW cold vs warm shared pixel mismatch");

    /* Custom dx + ETO_PDY + surrogate pair */
    const WCHAR surr[5] = { L'A', 0xD83D, 0xDE00, L'B', 0 };
    INT pdy_dx[8] = { 14, 0, 14, 2, 0, 0, 14, -2 };
    memset(px1, 0, 320 * 96 * 4);
    SetBoundsRect(dc1, NULL, DCB_ENABLE | DCB_RESET);
    CHECK(ExtTextOutW(dc1, 12, 24, ETO_PDY, NULL, surr, 4, pdy_dx), "ExtTextOutW surrogate+PDY failed");
    RECT brc = { 0, 0, 0, 0 };
    UINT bflags = GetBoundsRect(dc1, &brc, 0);
    CHECK((bflags & DCB_SET) == DCB_SET && brc.right > brc.left && brc.bottom > brc.top,
          "ExtTextOutW GetBoundsRect invalid flags=%#x rect=(%ld,%ld,%ld,%ld)",
          bflags, brc.left, brc.top, brc.right, brc.bottom);
    CHECK(count_non_bg(px1, 320, 96, 0) > 5, "ExtTextOutW surrogate+PDY drew nothing");

    /* Long string (> 128 chars, exercises exclusive heap gls_buf) */
    WCHAR long_s[200];
    for (int i = 0; i < 199; i++) long_s[i] = (WCHAR)(L'A' + (i % 26));
    long_s[199] = 0;
    CHECK(ExtTextOutW(dc1, 4, 50, 0, NULL, long_s, 199, NULL), "ExtTextOutW >128 chars failed");

    /* 2. Secondary GDI draw primitives: CP updates, pixel output, error validation, path recording */
    HPEN pen = CreatePen(PS_SOLID, 1, RGB(255, 255, 255));
    HBRUSH br = CreateSolidBrush(RGB(100, 180, 240));
    HPEN op1 = (HPEN)SelectObject(dc1, pen);
    HBRUSH ob1 = (HBRUSH)SelectObject(dc1, br);

    /* PolylineTo */
    memset(px1, 0, 320 * 96 * 4);
    MoveToEx(dc1, 10, 10, NULL);
    POINT pt_to[2] = { { 50, 10 }, { 50, 40 } };
    CHECK(PolylineTo(dc1, pt_to, 2), "PolylineTo failed");
    POINT cp = { 0, 0 };
    GetCurrentPositionEx(dc1, &cp);
    CHECK(cp.x == 50 && cp.y == 40, "PolylineTo CP (%ld,%ld) != (50,40)", cp.x, cp.y);
    CHECK(count_non_bg(px1, 320, 96, 0) > 20, "PolylineTo drew nothing");

    /* PolyPolyline + invalid count < 2 */
    memset(px1, 0, 320 * 96 * 4);
    POINT ppl[4] = { { 10, 20 }, { 80, 20 }, { 10, 30 }, { 80, 30 } };
    DWORD ppl_c[2] = { 2, 2 };
    CHECK(PolyPolyline(dc1, ppl, ppl_c, 2), "PolyPolyline failed");
    CHECK(count_non_bg(px1, 320, 96, 0) > 40, "PolyPolyline drew nothing");
    DWORD bad_c[1] = { 1 };
    SetLastError(0);
    CHECK(!PolyPolyline(dc1, ppl, bad_c, 1) && GetLastError() == ERROR_INVALID_PARAMETER,
          "PolyPolyline bad count err=%lu", (unsigned long)GetLastError());

    /* PolyPolygon */
    memset(px1, 0, 320 * 96 * 4);
    POINT ppg[6] = { { 10, 10 }, { 40, 10 }, { 40, 40 }, { 60, 10 }, { 90, 10 }, { 90, 40 } };
    INT ppg_c[2] = { 3, 3 };
    CHECK(PolyPolygon(dc1, ppg, ppg_c, 2), "PolyPolygon failed");
    CHECK(count_non_bg(px1, 320, 96, 0) > 200, "PolyPolygon drew too few pixels");

    /* PolyBezier + invalid count */
    memset(px1, 0, 320 * 96 * 4);
    POINT pb[4] = { { 10, 50 }, { 40, 10 }, { 80, 90 }, { 110, 50 } };
    CHECK(PolyBezier(dc1, pb, 4), "PolyBezier failed");
    CHECK(count_non_bg(px1, 320, 96, 0) > 30, "PolyBezier drew nothing");
    SetLastError(0);
    CHECK(!PolyBezier(dc1, pb, 2) && GetLastError() == ERROR_INVALID_PARAMETER,
          "PolyBezier bad count err=%lu", (unsigned long)GetLastError());

    /* PolyBezierTo */
    memset(px1, 0, 320 * 96 * 4);
    MoveToEx(dc1, 10, 50, NULL);
    POINT pbt[3] = { { 40, 10 }, { 80, 90 }, { 110, 50 } };
    CHECK(PolyBezierTo(dc1, pbt, 3), "PolyBezierTo failed");
    GetCurrentPositionEx(dc1, &cp);
    CHECK(cp.x == 110 && cp.y == 50, "PolyBezierTo CP (%ld,%ld)", cp.x, cp.y);
    CHECK(count_non_bg(px1, 320, 96, 0) > 30, "PolyBezierTo drew nothing");

    /* PolyDraw valid + invalid leaves CP unchanged */
    memset(px1, 0, 320 * 96 * 4);
    MoveToEx(dc1, 5, 5, NULL);
    POINT pd[4] = { { 10, 10 }, { 60, 10 }, { 60, 40 }, { 10, 40 } };
    BYTE pdt[4] = { PT_MOVETO, PT_LINETO, PT_LINETO, PT_LINETO | PT_CLOSEFIGURE };
    CHECK(PolyDraw(dc1, pd, pdt, 4), "PolyDraw failed");
    GetCurrentPositionEx(dc1, &cp);
    CHECK(cp.x == 10 && cp.y == 40, "PolyDraw CP (%ld,%ld)", cp.x, cp.y);
    CHECK(count_non_bg(px1, 320, 96, 0) > 50, "PolyDraw drew nothing");
    BYTE bad_pdt[2] = { PT_MOVETO, PT_CLOSEFIGURE };
    CHECK(!PolyDraw(dc1, pd, bad_pdt, 2), "PolyDraw invalid type should fail");
    GetCurrentPositionEx(dc1, &cp);
    CHECK(cp.x == 10 && cp.y == 40, "PolyDraw invalid mutated CP to (%ld,%ld)", cp.x, cp.y);

    /* Arc, Chord, Pie, ArcTo, AngleArc */
    memset(px1, 0, 320 * 96 * 4);
    CHECK(Arc(dc1, 10, 10, 60, 60, 60, 35, 35, 10), "Arc failed");
    CHECK(count_non_bg(px1, 320, 96, 0) > 10, "Arc drew nothing");

    memset(px1, 0, 320 * 96 * 4);
    CHECK(Chord(dc1, 10, 10, 60, 60, 60, 35, 10, 35), "Chord failed");
    CHECK(count_non_bg(px1, 320, 96, 0) > 100, "Chord drew too few pixels");

    memset(px1, 0, 320 * 96 * 4);
    CHECK(Pie(dc1, 10, 10, 60, 60, 60, 35, 35, 10), "Pie failed");
    CHECK(count_non_bg(px1, 320, 96, 0) > 80, "Pie drew too few pixels");

    memset(px1, 0, 320 * 96 * 4);
    MoveToEx(dc1, 10, 10, NULL);
    CHECK(ArcTo(dc1, 20, 20, 80, 80, 80, 50, 50, 20), "ArcTo failed");
    GetCurrentPositionEx(dc1, &cp);
    CHECK(cp.x != 10 || cp.y != 10, "ArcTo did not update CP");
    CHECK(count_non_bg(px1, 320, 96, 0) > 10, "ArcTo drew nothing");

    memset(px1, 0, 320 * 96 * 4);
    MoveToEx(dc1, 10, 50, NULL);
    CHECK(AngleArc(dc1, 50, 50, 30, 0.0f, 180.0f), "AngleArc failed");
    GetCurrentPositionEx(dc1, &cp);
    CHECK(cp.x == 20 && cp.y == 50, "AngleArc CP (%ld,%ld) != (20,50)", cp.x, cp.y);
    CHECK(count_non_bg(px1, 320, 96, 0) > 20, "AngleArc drew nothing");

    /* Path recording under memdc_shared_lock */
    CHECK(BeginPath(dc1), "BeginPath failed");
    MoveToEx(dc1, 10, 10, NULL);
    CHECK(PolylineTo(dc1, pt_to, 2), "Path PolylineTo failed");
    CHECK(PolyBezierTo(dc1, pbt, 3), "Path PolyBezierTo failed");
    CHECK(AngleArc(dc1, 50, 50, 20, 0.0f, 90.0f), "Path AngleArc failed");
    CHECK(EndPath(dc1), "EndPath failed");
    int npath = GetPath(dc1, NULL, NULL, 0);
    CHECK(npath >= 6, "Path GetPath returned %d < 6", npath);

    /* Concurrent 4-thread stress across text_out_shared + all 8 memdc_shared_lock primitives */
    HANDLE workers[4];
    for (int i = 0; i < 4; i++)
        workers[i] = CreateThread(NULL, 64 * 1024, gfx_stress_worker, (LPVOID)(INT_PTR)i, 0, NULL);
    for (int i = 0; i < 4; i++) {
        CHECK(workers[i] != NULL, "gfx worker %d", i);
        if (workers[i]) { WaitForSingleObject(workers[i], 10000); CloseHandle(workers[i]); }
    }

    SelectObject(dc1, ob1); SelectObject(dc1, op1);
    SelectObject(dc1, of1); SelectObject(dc2, of2);
    SelectObject(dc1, old1); SelectObject(dc2, old2);
    DeleteObject(br); DeleteObject(pen); DeleteObject(fnt);
    DeleteObject(bm1); DeleteObject(bm2);
    DeleteDC(dc1); DeleteDC(dc2);
}

/* ---- Part 3: PH1-WIN-13 ---- */

typedef struct {
    HWND *hwnds;
    int count;
    HIMC created[12];
} imm_worker_arg;

static DWORD WINAPI imm_exit_worker(LPVOID p)
{
    imm_worker_arg *a = (imm_worker_arg *)p;
    for (int i = 0; i < 12; i++) {
        a->created[i] = ImmCreateContext();
        CHECK(a->created[i] != NULL, "ImmCreateContext %d failed", i);
    }
    for (int i = 0; i < a->count; i++) {
        ImmAssociateContext(a->hwnds[i], a->created[i % 12]);
    }
    /* Exit WITHOUT destroying the 12 custom IMCs so tt_imm_thread_exit cleans them + all assoc entries */
    return 0;
}

static void test_ph1_win_13(void)
{
    /* 1. Filtered PeekMessageW with overdue WM_TIMER */
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {}

    UINT_PTR t1 = SetTimer(NULL, 0, 15, NULL);
    CHECK(t1 != 0, "SetTimer t1 failed");
    Sleep(35); /* ensure t1 is overdue */

    /* Poll filtered key range and PM_QS_INPUT: must stay lock-free, return FALSE, never eat WM_TIMER */
    for (int i = 0; i < 500; i++) {
        CHECK(!PeekMessageW(&msg, NULL, WM_KEYFIRST, WM_KEYLAST, PM_REMOVE),
              "filtered key PeekMessageW unexpectedly got msg=%#x", msg.message);
        CHECK(!PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE | PM_QS_INPUT),
              "PM_QS_INPUT PeekMessageW unexpectedly got msg=%#x", msg.message);
    }

    /* After filtered PeekMessageW (with QS_TIMER in mask), GetQueueStatus(QS_TIMER) shows QS_TIMER present */
    DWORD qs = GetQueueStatus(QS_TIMER);
    CHECK((HIWORD(qs) & QS_TIMER) != 0, "GetQueueStatus(QS_TIMER) missing present bit qs=%#lx", (unsigned long)qs);

    /* Unfiltered PeekMessageW must still deliver overdue WM_TIMER */
    BOOL got = PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE);
    CHECK(got && msg.message == WM_TIMER && msg.wParam == t1,
          "expected overdue WM_TIMER t1=%lu, got=%d msg=%#x wp=%lu",
          (unsigned long)t1, (int)got, msg.message, (unsigned long)msg.wParam);

    /* Verify a 2nd timer becoming due later still reports QS_TIMER in changed/present and delivers */
    UINT_PTR t2 = SetTimer(NULL, 0, 20, NULL);
    CHECK(t2 != 0, "SetTimer t2 failed");
    Sleep(40);
    /* First filtered poll with PM_QS_INPUT (excludes QS_TIMER) must NOT clear QS_TIMER changed */
    CHECK(!PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE | PM_QS_INPUT), "PM_QS_INPUT should not match t2");
    DWORD qs2 = GetQueueStatus(QS_TIMER);
    CHECK((HIWORD(qs2) & QS_TIMER) != 0 && (LOWORD(qs2) & QS_TIMER) != 0,
          "t2 GetQueueStatus(QS_TIMER) expected present+changed, got %#lx", (unsigned long)qs2);

    KillTimer(NULL, t1);
    KillTimer(NULL, t2);
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {}

    /* 2. tt_imm_thread_exit O(K+M) multi-IMC assoc cleanup */
    enum { M = 32 };
    HWND hwnds[M];
    for (int i = 0; i < M; i++) {
        hwnds[i] = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(hwnds[i] != NULL, "CreateWindowExW %d failed", i);
    }
    HWND h_disabled = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h_disabled != NULL, "CreateWindowExW disabled failed");
    ImmAssociateContext(h_disabled, NULL);
    CHECK(ImmGetContext(h_disabled) == NULL, "h_disabled should have NULL IMC before worker exit");

    imm_worker_arg ia;
    memset(&ia, 0, sizeof ia);
    ia.hwnds = hwnds;
    ia.count = M;
    HANDLE iw = CreateThread(NULL, 64 * 1024, imm_exit_worker, &ia, 0, NULL);
    CHECK(iw != NULL, "CreateThread imm_exit_worker failed");
    if (iw) {
        CHECK(WaitForSingleObject(iw, 5000) == WAIT_OBJECT_0, "imm_exit_worker wait failed");
        CloseHandle(iw);
    }
    /* Brief wait so detached/cleanup finishes if async; thread exit runs synchronously before thread signal */
    for (int i = 0; i < M; i++) {
        HIMC cur = ImmGetContext(hwnds[i]);
        CHECK(cur != NULL, "hwnd[%d] ImmGetContext after worker exit returned NULL", i);
        for (int k = 0; k < 12; k++) {
            CHECK(cur != ia.created[k], "hwnd[%d] still associated with dead worker IMC[%d]!", i, k);
        }
        if (cur) ImmReleaseContext(hwnds[i], cur);
        DestroyWindow(hwnds[i]);
    }
    /* NULL-disabled window must stay disabled (NULL must NOT have been erased from assoc) */
    CHECK(ImmGetContext(h_disabled) == NULL, "h_disabled association was mistakenly cleared on thread exit");
    DestroyWindow(h_disabled);
}

int main(void)
{
    test_ph1_syn_12();
    test_ph1_gfx_12();
    test_ph1_win_13();
    if (g_fail) {
        fprintf(stderr, "TEST_PH1_P3_SYN_GFX_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_PH1_P3_SYN_GFX_1440 OK\n");
    return 0;
}
