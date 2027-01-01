/*
 * Focused dual-arch regression test for Bug Hunt 82 Domain 3 (H82-PRF-01..10)
 * plus same-file DLK fixes (H82-DLK-02 #3/#4, H82-DLK-06 #6):
 *   - H82-PRF-01 (gdi_blit.cpp): FrameRect, FillRgn, PaintRgn, FrameRgn, InvertRect, InvertRgn
 *   - H82-PRF-02 + H82-DLK-02 #3 (kernel32_heap.cpp): >16 KiB/private HeapAlloc, Rtl*User*Heap,
 *     HeapValidate/RtlValidateHeap, and RtlCreateHeap custom CommitRoutine growth + destroy
 *   - H82-PRF-03 + H82-DLK-02 #4 (threadpool.cpp): SetThreadpoolWait/Ex (incl. unreadable timeout),
 *     WaitForThreadpoolWaitCallbacks, RegisterWaitForSingleObject, RtlRegisterWait,
 *     CreateTimerQueueTimer/ChangeTimerQueueTimer/RtlCreateTimer, and pool worker spawn + CallbackMayRunLong
 *   - H82-PRF-04 (ntdll.cpp): NtQueryInformationFile, NtSetInformationFile, NtFlushBuffersFile (valid & NULL IOSB),
 *     NtFlushBuffersFileEx, NtDeviceIoControlFile, NtFsControlFile (pipe + fallback)
 *   - H82-PRF-05 + H82-DLK-06 #6 (registry.cpp): RegLock write/delete/flush/QueryMultipleValues + RegRdLock
 *     reads/upgrades + child process registry.gen un-flocked mapping exit cleanup
 *   - H82-PRF-06 (etw.cpp): EventActivityIdControl codes 1..5 + invalid/unwritable probes
 *   - H82-PRF-07 (dsound_fx.cpp): DirectSound FX IMediaParams::SetParam (FxObj & I3DL2Obj) valid + E_INVALIDARG
 *   - H82-PRF-08 (vcruntime.cpp): __RTDynamicCast virtual-base displacement (checked_vbase_this_pointer)
 *   - H82-PRF-09 (d3dkmt.cpp, gdi_dc.cpp): D3DKMTCheckVidPnExclusiveOwnership & GetTransform(0x402 inverse)
 *   - H82-PRF-10 (iocp.cpp, rtworkq.cpp): CancelSynchronousIo / NtCancelSynchronousIoFile & RtwqRegisterPlatformWithMMCSS
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <math.h>
#include <stddef.h>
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

/* ================================================================== H82-PRF-01: gdi_blit.cpp */
static void test_prf01_gdi_blit(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 64;
    bi.bmiHeader.biHeight = -64;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    uint32_t *bits = NULL;
    HBITMAP bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    CHECK(bmp != NULL && bits != NULL, "CreateDIBSection");
    HGDIOBJ old_bmp = SelectObject(dc, bmp);

    HBRUSH red = CreateSolidBrush(RGB(0xFF, 0x00, 0x00));
    HBRUSH green = CreateSolidBrush(RGB(0x00, 0xFF, 0x00));
    HBRUSH blue = CreateSolidBrush(RGB(0x00, 0x00, 0xFF));

    /* FrameRect: border pixels red, interior untouched */
    memset(bits, 0, 64 * 64 * 4);
    RECT fr = { 4, 4, 20, 20 };
    XMM_BEGIN();
    int r1 = FrameRect(dc, &fr, red);
    XMM_END("FrameRect");
    CHECK(r1 != 0, "FrameRect failed");
    CHECK((bits[4 * 64 + 4] & 0xFFFFFFu) == 0x00FF0000u, "FrameRect top-left pixel 0x%08x", bits[4 * 64 + 4]);
    CHECK((bits[19 * 64 + 19] & 0xFFFFFFu) == 0x00FF0000u, "FrameRect bottom-right pixel 0x%08x", bits[19 * 64 + 19]);
    CHECK((bits[10 * 64 + 10] & 0xFFFFFFu) == 0x00000000u, "FrameRect interior touched 0x%08x", bits[10 * 64 + 10]);

    /* FillRgn & PaintRgn & FrameRgn & InvertRgn & InvertRect */
    HRGN rgn = CreateRectRgn(24, 4, 44, 24);
    CHECK(rgn != NULL, "CreateRectRgn");
    XMM_BEGIN();
    BOOL ok_fill = FillRgn(dc, rgn, green);
    XMM_END("FillRgn");
    CHECK(ok_fill, "FillRgn");
    CHECK((bits[10 * 64 + 30] & 0xFFFFFFu) == 0x0000FF00u, "FillRgn pixel 0x%08x", bits[10 * 64 + 30]);

    HGDIOBJ old_br = SelectObject(dc, blue);
    XMM_BEGIN();
    BOOL ok_paint = PaintRgn(dc, rgn);
    XMM_END("PaintRgn");
    CHECK(ok_paint, "PaintRgn");
    CHECK((bits[10 * 64 + 30] & 0xFFFFFFu) == 0x000000FFu, "PaintRgn pixel 0x%08x", bits[10 * 64 + 30]);
    SelectObject(dc, old_br);

    memset(bits, 0, 64 * 64 * 4);
    XMM_BEGIN();
    BOOL ok_frame = FrameRgn(dc, rgn, red, 2, 2);
    XMM_END("FrameRgn");
    CHECK(ok_frame, "FrameRgn");
    CHECK((bits[4 * 64 + 24] & 0xFFFFFFu) == 0x00FF0000u, "FrameRgn border pixel 0x%08x", bits[4 * 64 + 24]);
    CHECK((bits[12 * 64 + 34] & 0xFFFFFFu) == 0x00000000u, "FrameRgn interior pixel 0x%08x", bits[12 * 64 + 34]);
    CHECK(!FrameRgn(dc, rgn, red, 0, 2), "FrameRgn w=0 must fail");

    RECT ir = { 0, 0, 4, 4 };
    XMM_BEGIN();
    BOOL ok_ir = InvertRect(dc, &ir);
    BOOL ok_irgn = InvertRgn(dc, rgn);
    XMM_END("InvertRect/InvertRgn");
    CHECK(ok_ir && ok_irgn, "InvertRect/InvertRgn");
    CHECK((bits[0] & 0xFFFFFFu) == 0x00FFFFFFu, "InvertRect pixel 0x%08x", bits[0]);
    CHECK((bits[12 * 64 + 34] & 0xFFFFFFu) == 0x00FFFFFFu, "InvertRgn pixel 0x%08x", bits[12 * 64 + 34]);

    /* System color brush in FrameRect */
    XMM_BEGIN();
    int rsys = FrameRect(dc, &fr, (HBRUSH)(uintptr_t)(COLOR_WINDOW + 1));
    XMM_END("FrameRect(syscol)");
    CHECK(rsys != 0, "FrameRect syscol");

    DeleteObject(rgn);
    DeleteObject(red);
    DeleteObject(green);
    DeleteObject(blue);
    SelectObject(dc, old_bmp);
    DeleteObject(bmp);
    DeleteDC(dc);
}

/* ================================================================== H82-PRF-02 + H82-DLK-02 #3: kernel32_heap.cpp */
typedef LONG (NTAPI *RtlCommitRoutine_fn)(PVOID Base, PVOID *CommitAddress, PSIZE_T CommitSize);
typedef struct {
    ULONG Length;
    SIZE_T SegmentReserve;
    SIZE_T SegmentCommit;
    SIZE_T DeCommitFreeBlockThreshold;
    SIZE_T DeCommitTotalFreeThreshold;
    SIZE_T MaximumAllocationSize;
    SIZE_T VirtualMemoryThreshold;
    SIZE_T InitialCommit;
    SIZE_T InitialReserve;
    RtlCommitRoutine_fn CommitRoutine;
    SIZE_T Reserved[2];
} RTL_HEAP_PARAMS_T;

typedef PVOID (NTAPI *RtlCreateHeap_fn)(ULONG Flags, PVOID HeapBase, SIZE_T ReserveSize, SIZE_T CommitSize, PVOID Lock, RTL_HEAP_PARAMS_T *Params);
typedef PVOID (NTAPI *RtlDestroyHeap_fn)(PVOID HeapHandle);
typedef PVOID (NTAPI *RtlAllocateHeap_fn)(PVOID HeapHandle, ULONG Flags, SIZE_T Size);
typedef BOOLEAN (NTAPI *RtlFreeHeap_fn)(PVOID HeapHandle, ULONG Flags, PVOID BaseAddress);
typedef BOOLEAN (NTAPI *RtlValidateHeap_fn)(PVOID HeapHandle, ULONG Flags, const void *BaseAddress);
typedef BOOLEAN (NTAPI *RtlGetUserInfoHeap_fn)(PVOID HeapHandle, ULONG Flags, PVOID BaseAddress, PVOID *UserValue, PULONG UserFlags);
typedef BOOLEAN (NTAPI *RtlSetUserValueHeap_fn)(PVOID HeapHandle, ULONG Flags, PVOID BaseAddress, PVOID UserValue);
typedef BOOLEAN (NTAPI *RtlSetUserFlagsHeap_fn)(PVOID HeapHandle, ULONG Flags, PVOID BaseAddress, ULONG ClearFlags, ULONG SetFlags);

static volatile LONG g_commit_calls = 0;
static LONG NTAPI test_commit_routine(PVOID Base, PVOID *CommitAddress, PSIZE_T CommitSize)
{
    (void)Base;
    InterlockedIncrement(&g_commit_calls);
    void *p = VirtualAlloc(*CommitAddress, *CommitSize, MEM_COMMIT, PAGE_READWRITE);
    return p ? 0 : (LONG)0xC0000017L;
}

static void test_prf02_dlk02_heap(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    RtlCreateHeap_fn pRtlCreateHeap = (RtlCreateHeap_fn)GetProcAddress(nt, "RtlCreateHeap");
    RtlDestroyHeap_fn pRtlDestroyHeap = (RtlDestroyHeap_fn)GetProcAddress(nt, "RtlDestroyHeap");
    RtlAllocateHeap_fn pRtlAllocateHeap = (RtlAllocateHeap_fn)GetProcAddress(nt, "RtlAllocateHeap");
    RtlFreeHeap_fn pRtlFreeHeap = (RtlFreeHeap_fn)GetProcAddress(nt, "RtlFreeHeap");
    RtlValidateHeap_fn pRtlValidateHeap = (RtlValidateHeap_fn)GetProcAddress(nt, "RtlValidateHeap");
    RtlGetUserInfoHeap_fn pRtlGetUI = (RtlGetUserInfoHeap_fn)GetProcAddress(nt, "RtlGetUserInfoHeap");
    RtlSetUserValueHeap_fn pRtlSetUV = (RtlSetUserValueHeap_fn)GetProcAddress(nt, "RtlSetUserValueHeap");
    RtlSetUserFlagsHeap_fn pRtlSetUF = (RtlSetUserFlagsHeap_fn)GetProcAddress(nt, "RtlSetUserFlagsHeap");
    CHECK(pRtlCreateHeap && pRtlDestroyHeap && pRtlAllocateHeap && pRtlFreeHeap && pRtlValidateHeap && pRtlGetUI && pRtlSetUV && pRtlSetUF, "ntdll heap exports");
    if (!pRtlCreateHeap || !pRtlGetUI) return;

    HANDLE ph = GetProcessHeap();
    HANDLE priv = HeapCreate(0, 0, 0);
    CHECK(priv != NULL, "HeapCreate");

    /* Large (>16 KiB) process heap + private heap allocs */
    XMM_BEGIN();
    uint8_t *big_p = (uint8_t *)HeapAlloc(ph, HEAP_ZERO_MEMORY, 32768);
    uint8_t *big_priv = (uint8_t *)HeapAlloc(priv, HEAP_ZERO_MEMORY, 40960);
    uint8_t *sm_priv = (uint8_t *)HeapAlloc(priv, HEAP_ZERO_MEMORY, 128);
    XMM_END("HeapAlloc big/priv");
    CHECK(big_p && big_p[0] == 0 && big_p[32767] == 0, "process heap 32 KiB zeroed");
    CHECK(big_priv && big_priv[0] == 0 && big_priv[40959] == 0, "private heap 40 KiB zeroed");
    CHECK(sm_priv != NULL, "private heap small");

    /* RtlAllocateHeap with HEAP_ADD_USER_INFO (0x100) + user flags (0x200) on large & private blocks */
    XMM_BEGIN();
    void *ui_big = pRtlAllocateHeap(ph, HEAP_ZERO_MEMORY | 0x300u, 24576);
    void *ui_priv = pRtlAllocateHeap(priv, HEAP_ZERO_MEMORY | 0x500u, 20480);
    XMM_END("RtlAllocateHeap user_info");
    CHECK(ui_big != NULL && ui_priv != NULL, "user_info allocs");

    void *uval = (void *)(uintptr_t)0x12345678u;
    ULONG ufl = 0;
    XMM_BEGIN();
    BOOLEAN v1 = pRtlValidateHeap(ph, 0, ui_big);
    BOOLEAN v2 = pRtlValidateHeap(priv, 0, ui_big); /* wrong heap -> FALSE */
    BOOLEAN sv = pRtlSetUV(ph, 0, ui_big, uval);
    BOOLEAN sf = pRtlSetUF(ph, 0, ui_big, 0x200u, 0x400u);
    void *got_val = NULL;
    BOOLEAN gv = pRtlGetUI(ph, 0, ui_big, &got_val, &ufl);
    XMM_END("Rtl*User*Heap");
    CHECK(v1 && !v2, "RtlValidateHeap cross-heap");
    CHECK(sv && sf && gv && got_val == uval && ufl == 0x400u, "RtlGet/SetUserInfoHeap val=%p fl=0x%lx", got_val, (unsigned long)ufl);

    pRtlFreeHeap(ph, 0, ui_big);
    pRtlFreeHeap(priv, 0, ui_priv);
    HeapFree(ph, 0, big_p);
    HeapFree(priv, 0, big_priv);
    HeapFree(priv, 0, sm_priv);
    HeapDestroy(priv);

    /* H82-DLK-02 #3: RtlCreateHeap with custom CommitRoutine exercising xh_grow_commit */
    g_commit_calls = 0;
    void *hbase = VirtualAlloc(NULL, 256 * 1024, MEM_RESERVE, PAGE_READWRITE);
    CHECK(hbase != NULL, "VirtualAlloc HeapBase");
    void *hcomm = hbase ? VirtualAlloc(hbase, 4096, MEM_COMMIT, PAGE_READWRITE) : NULL;
    CHECK(hcomm == hbase, "VirtualAlloc initial commit");
    RTL_HEAP_PARAMS_T hp;
    memset(&hp, 0, sizeof hp);
    hp.Length = sizeof hp;
    hp.CommitRoutine = test_commit_routine;
    void *ch = hbase ? pRtlCreateHeap(0x00000002u /* HEAP_GROWABLE */, hbase, 256 * 1024, 4096, NULL, &hp) : NULL;
    CHECK(ch != NULL, "RtlCreateHeap with CommitRoutine");
    if (ch) {
        void *ptrs[8];
        memset(ptrs, 0, sizeof ptrs);
        for (int i = 0; i < 8; i++) {
            ptrs[i] = pRtlAllocateHeap(ch, HEAP_ZERO_MEMORY, 12 * 1024);
            CHECK(ptrs[i] != NULL, "CommitRoutine alloc %d", i);
        }
        CHECK(g_commit_calls > 0, "CommitRoutine was invoked (%ld)", (long)g_commit_calls);
        for (int i = 0; i < 8; i++) if (ptrs[i]) pRtlFreeHeap(ch, 0, ptrs[i]);
        CHECK(pRtlDestroyHeap(ch) == NULL, "RtlDestroyHeap(CommitRoutine) succeeded without deadlock");
    }
    if (hbase) VirtualFree(hbase, 0, MEM_RELEASE);
}

/* ================================================================== H82-PRF-03 + H82-DLK-02 #4: threadpool.cpp */
typedef LONG (NTAPI *RtlRegisterWait_fn)(PHANDLE, HANDLE, WAITORTIMERCALLBACK, PVOID, ULONG, ULONG);
typedef LONG (NTAPI *RtlDeregisterWaitEx_fn)(HANDLE, HANDLE);
typedef LONG (NTAPI *RtlCreateTimer_fn)(HANDLE, PHANDLE, WAITORTIMERCALLBACK, PVOID, ULONG, ULONG, ULONG);
typedef LONG (NTAPI *RtlDeleteTimer_fn)(HANDLE, HANDLE, HANDLE);

static volatile LONG g_tp_wait_hits = 0;
static volatile LONG g_tp_legacy_wait_hits = 0;
static volatile LONG g_tp_timer_hits = 0;
static volatile LONG g_tp_work_hits = 0;
static HANDLE g_tp_done_ev = NULL;

static VOID CALLBACK tp_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)wait; (void)res;
    InterlockedIncrement(&g_tp_wait_hits);
    if (ctx) SetEvent((HANDLE)ctx);
}
static VOID CALLBACK legacy_wait_cb(PVOID ctx, BOOLEAN timed_out)
{
    (void)timed_out;
    InterlockedIncrement(&g_tp_legacy_wait_hits);
    if (ctx) SetEvent((HANDLE)ctx);
}
static VOID CALLBACK legacy_timer_cb(PVOID ctx, BOOLEAN timed_out)
{
    (void)timed_out;
    InterlockedIncrement(&g_tp_timer_hits);
    if (ctx) SetEvent((HANDLE)ctx);
}
static VOID CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)work;
    CallbackMayRunLong(inst);
    if (InterlockedIncrement(&g_tp_work_hits) == 12 && ctx)
        SetEvent((HANDLE)ctx);
}

static void test_prf03_dlk02_threadpool(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    RtlRegisterWait_fn pRtlRegisterWait = (RtlRegisterWait_fn)GetProcAddress(nt, "RtlRegisterWait");
    RtlDeregisterWaitEx_fn pRtlDeregisterWaitEx = (RtlDeregisterWaitEx_fn)GetProcAddress(nt, "RtlDeregisterWaitEx");
    RtlCreateTimer_fn pRtlCreateTimer = (RtlCreateTimer_fn)GetProcAddress(nt, "RtlCreateTimer");
    RtlDeleteTimer_fn pRtlDeleteTimer = (RtlDeleteTimer_fn)GetProcAddress(nt, "RtlDeleteTimer");
    CHECK(pRtlRegisterWait && pRtlDeregisterWaitEx && pRtlCreateTimer && pRtlDeleteTimer, "ntdll tp exports");

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE done = CreateEventW(NULL, TRUE, FALSE, NULL);
    void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(ev && done && noacc, "tp test handles");

    /* SetThreadpoolWait / SetThreadpoolWaitEx: unreadable timeout -> FALSE, valid timeout -> fires */
    PTP_WAIT w = CreateThreadpoolWait(tp_wait_cb, done, NULL);
    CHECK(w != NULL, "CreateThreadpoolWait");
    XMM_BEGIN();
    BOOL bad_ex = SetThreadpoolWaitEx(w, ev, (PFILETIME)noacc, NULL);
    SetThreadpoolWait(w, ev, (PFILETIME)noacc);
    XMM_END("SetThreadpoolWait unreadable timeout");
    CHECK(!bad_ex, "SetThreadpoolWaitEx unreadable timeout must return FALSE");

    FILETIME ft;
    int64_t rel = -100000LL; /* 10ms */
    memcpy(&ft, &rel, sizeof ft);
    g_tp_wait_hits = 0;
    XMM_BEGIN();
    BOOL was_armed = SetThreadpoolWaitEx(w, ev, &ft, NULL);
    XMM_END("SetThreadpoolWaitEx valid");
    CHECK(!was_armed, "first SetThreadpoolWaitEx was not armed");
    CHECK(WaitForSingleObject(done, 5000) == WAIT_OBJECT_0, "TP_WAIT timed out");
    XMM_BEGIN();
    WaitForThreadpoolWaitCallbacks(w, FALSE);
    WaitForThreadpoolWaitCallbacks(w, TRUE);
    XMM_END("WaitForThreadpoolWaitCallbacks");
    CHECK(g_tp_wait_hits == 1, "tp_wait_hits=%ld", (long)g_tp_wait_hits);
    CloseThreadpoolWait(w);

    /* RegisterWaitForSingleObject & RtlRegisterWait */
    ResetEvent(done);
    SetEvent(ev);
    g_tp_legacy_wait_hits = 0;
    HANDLE rw1 = NULL, rw2 = NULL;
    XMM_BEGIN();
    BOOL ok_rw = RegisterWaitForSingleObject(&rw1, ev, legacy_wait_cb, done, 5000, WT_EXECUTEONLYONCE);
    XMM_END("RegisterWaitForSingleObject");
    CHECK(ok_rw && rw1 != NULL, "RegisterWaitForSingleObject");
    CHECK(WaitForSingleObject(done, 5000) == WAIT_OBJECT_0, "RegisterWaitForSingleObject fired");
    CHECK(UnregisterWaitEx(rw1, INVALID_HANDLE_VALUE), "UnregisterWaitEx");

    ResetEvent(done);
    if (pRtlRegisterWait && pRtlDeregisterWaitEx) {
        XMM_BEGIN();
        LONG st = pRtlRegisterWait(&rw2, ev, legacy_wait_cb, done, 5000, WT_EXECUTEONLYONCE);
        XMM_END("RtlRegisterWait");
        CHECK(st == 0 && rw2 != NULL, "RtlRegisterWait st=0x%lx", (unsigned long)st);
        CHECK(WaitForSingleObject(done, 5000) == WAIT_OBJECT_0, "RtlRegisterWait fired");
        CHECK(pRtlDeregisterWaitEx(rw2, INVALID_HANDLE_VALUE) == 0, "RtlDeregisterWaitEx");
    }

    /* CreateTimerQueueTimer, ChangeTimerQueueTimer, RtlCreateTimer */
    ResetEvent(done);
    g_tp_timer_hits = 0;
    HANDLE tq = CreateTimerQueue();
    HANDLE t1 = NULL, t2 = NULL;
    XMM_BEGIN();
    BOOL ok_t1 = CreateTimerQueueTimer(&t1, tq, legacy_timer_cb, done, 10, 0, WT_EXECUTEONLYONCE);
    XMM_END("CreateTimerQueueTimer");
    CHECK(ok_t1 && t1 != NULL, "CreateTimerQueueTimer");
    CHECK(WaitForSingleObject(done, 5000) == WAIT_OBJECT_0, "CreateTimerQueueTimer fired");
    CHECK(DeleteTimerQueueTimer(tq, t1, INVALID_HANDLE_VALUE), "DeleteTimerQueueTimer");

    ResetEvent(done);
    if (pRtlCreateTimer && pRtlDeleteTimer) {
        XMM_BEGIN();
        LONG st = pRtlCreateTimer(tq, &t2, legacy_timer_cb, done, 5000, 0, WT_EXECUTEONLYONCE);
        XMM_END("RtlCreateTimer");
        CHECK(st == 0 && t2 != NULL, "RtlCreateTimer st=0x%lx", (unsigned long)st);
        CHECK(ChangeTimerQueueTimer(tq, t2, 5, 0), "ChangeTimerQueueTimer");
        CHECK(WaitForSingleObject(done, 5000) == WAIT_OBJECT_0, "RtlCreateTimer fired after Change");
        CHECK(pRtlDeleteTimer(tq, t2, INVALID_HANDLE_VALUE) == 0, "RtlDeleteTimer");
    }
    CHECK(DeleteTimerQueueEx(tq, INVALID_HANDLE_VALUE), "DeleteTimerQueueEx");

    /* H82-DLK-02 #4: custom pool min/max/submit_cold_ms/start_workers + CallbackMayRunLong */
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "CreateThreadpool");
    if (pool) {
        SetThreadpoolThreadMaximum(pool, 4);
        CHECK(SetThreadpoolThreadMinimum(pool, 1), "SetThreadpoolThreadMinimum");
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool);
        ResetEvent(done);
        g_tp_work_hits = 0;
        g_tp_done_ev = done;
        PTP_WORK wk = CreateThreadpoolWork(tp_work_cb, done, &env);
        CHECK(wk != NULL, "CreateThreadpoolWork");
        for (int i = 0; i < 12; i++) SubmitThreadpoolWork(wk);
        SetThreadpoolThreadMaximum(pool, 6);
        CHECK(WaitForSingleObject(done, 5000) == WAIT_OBJECT_0, "custom pool work burst");
        WaitForThreadpoolWorkCallbacks(wk, FALSE);
        CloseThreadpoolWork(wk);
        DestroyThreadpoolEnvironment(&env);
        CloseThreadpool(pool);
    }

    VirtualFree(noacc, 0, MEM_RELEASE);
    CloseHandle(done);
    CloseHandle(ev);
}

/* ================================================================== H82-PRF-04: ntdll.cpp */
typedef struct {
    union { LONG Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_T;
typedef LONG (NTAPI *NtQueryInformationFile_fn)(HANDLE, IO_STATUS_BLOCK_T *, PVOID, ULONG, ULONG);
typedef LONG (NTAPI *NtFlushBuffersFile_fn)(HANDLE, IO_STATUS_BLOCK_T *);
typedef LONG (NTAPI *NtFlushBuffersFileEx_fn)(HANDLE, ULONG, PVOID, ULONG, IO_STATUS_BLOCK_T *);
typedef LONG (NTAPI *NtDeviceIoControlFile_fn)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_T *, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef LONG (NTAPI *NtFsControlFile_fn)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_T *, ULONG, PVOID, ULONG, PVOID, ULONG);

static void test_prf04_ntdll_file(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NtQueryInformationFile_fn pQIF = (NtQueryInformationFile_fn)GetProcAddress(nt, "NtQueryInformationFile");
    NtFlushBuffersFile_fn pFlush = (NtFlushBuffersFile_fn)GetProcAddress(nt, "NtFlushBuffersFile");
    NtFlushBuffersFileEx_fn pFlushEx = (NtFlushBuffersFileEx_fn)GetProcAddress(nt, "NtFlushBuffersFileEx");
    NtDeviceIoControlFile_fn pIoctl = (NtDeviceIoControlFile_fn)GetProcAddress(nt, "NtDeviceIoControlFile");
    NtFsControlFile_fn pFsctl = (NtFsControlFile_fn)GetProcAddress(nt, "NtFsControlFile");
    CHECK(pQIF && pFlush && pFlushEx && pIoctl && pFsctl, "ntdll file exports");
    if (!pQIF || !pFlush || !pFsctl) return;

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"h82", 0, tmp_file);
    HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW");
    DWORD wr = 0;
    WriteFile(hf, "hello-h82", 9, &wr, NULL);

    IO_STATUS_BLOCK_T iosb = { { -1 }, 0 };
    uint8_t std_info[64] = { 0 };
    XMM_BEGIN();
    LONG qst = pQIF(hf, &iosb, std_info, 24, 5 /* FileStandardInformation */);
    LONG qbad = pQIF((HANDLE)(uintptr_t)0xDEAD1234u, &iosb, std_info, 24, 5);
    LONG fst = pFlush(hf, &iosb);
    LONG fnull = pFlush(hf, NULL);
    LONG fex = pFlushEx(hf, 2 /* FLUSH_FLAGS_NO_SYNC */, NULL, 0, &iosb);
    LONG ist = pIoctl(hf, NULL, NULL, NULL, &iosb, 0x000900FFu, NULL, 0, NULL, 0);
    LONG fsst = pFsctl(hf, NULL, NULL, NULL, &iosb, 0x000100FFu, NULL, 0, NULL, 0);
    XMM_END("ntdll file ops");
    CHECK(qst == 0, "NtQueryInformationFile st=0x%lx", (unsigned long)qst);
    CHECK(qbad == (LONG)0xC0000008L, "NtQueryInformationFile invalid handle st=0x%lx", (unsigned long)qbad);
    CHECK(fst == 0, "NtFlushBuffersFile st=0x%lx", (unsigned long)fst);
    CHECK(fnull == (LONG)0xC000000DL || fnull == (LONG)0xC0000005L, "NtFlushBuffersFile(NULL) st=0x%lx", (unsigned long)fnull);
    CHECK(fex == 0, "NtFlushBuffersFileEx st=0x%lx", (unsigned long)fex);
    CHECK(ist == (LONG)0xC0000010L && fsst == (LONG)0xC0000010L, "NtDeviceIoControl/NtFsControl fallback st=0x%lx/0x%lx", (unsigned long)ist, (unsigned long)fsst);

    CloseHandle(hf);
    DeleteFileW(tmp_file);
}

/* ================================================================== H82-PRF-05 + H82-DLK-06 #6: registry.cpp */
static void test_prf05_dlk06_registry(const wchar_t *self_exe)
{
    const WCHAR *sub = L"Software\\TitaniaTest_H82_PRF05";
    HKEY hk = NULL;
    DWORD disp = 0;
    XMM_BEGIN();
    LSTATUS rc = RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, &disp);
    XMM_END("RegCreateKeyExW");
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW rc=%ld", (long)rc);
    if (hk) {
        DWORD v1 = 0x11223344u, v2 = 0x55667788u, got = 0, ty = 0, cb = sizeof got;
        XMM_BEGIN();
        rc = RegSetValueExW(hk, L"ValA", 0, REG_DWORD, (const BYTE *)&v1, sizeof v1);
        LSTATUS rc2 = RegSetValueExW(hk, L"ValB", 0, REG_DWORD, (const BYTE *)&v2, sizeof v2);
        LSTATUS rcq = RegQueryValueExW(hk, L"ValA", NULL, &ty, (BYTE *)&got, &cb);
        LSTATUS rcf = RegFlushKey(hk);
        XMM_END("RegSet/Query/Flush");
        CHECK(rc == ERROR_SUCCESS && rc2 == ERROR_SUCCESS, "RegSetValueExW");
        CHECK(rcq == ERROR_SUCCESS && ty == REG_DWORD && got == v1, "RegQueryValueExW got=0x%lx", (unsigned long)got);
        CHECK(rcf == ERROR_SUCCESS, "RegFlushKey");

        VALENTW vals[2];
        memset(vals, 0, sizeof vals);
        vals[0].ve_valuename = (LPWSTR)L"ValA";
        vals[1].ve_valuename = (LPWSTR)L"ValB";
        BYTE mbuf[64];
        DWORD msz = sizeof mbuf;
        XMM_BEGIN();
        LSTATUS rcm = RegQueryMultipleValuesW(hk, vals, 2, (LPWSTR)mbuf, &msz);
        LSTATUS rcd = RegDeleteValueW(hk, L"ValB");
        XMM_END("RegQueryMultipleValues/DeleteValue");
        CHECK(rcm == ERROR_SUCCESS && vals[0].ve_valuelen == 4 && *(DWORD *)vals[0].ve_valueptr == v1 && *(DWORD *)vals[1].ve_valueptr == v2, "RegQueryMultipleValuesW");
        CHECK(rcd == ERROR_SUCCESS, "RegDeleteValueW");
        RegCloseKey(hk);
    }

    /* H82-DLK-06 #6: spawn child that writes registry (maps registry.gen via un-flocked OFD) and exits */
    if (self_exe) {
        WCHAR cmd[MAX_PATH + 64];
        _snwprintf(cmd, MAX_PATH + 64, L"\"%ls\" --reg-child", self_exe);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessW --reg-child");
        if (ok) {
            CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "reg-child exit");
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0, "reg-child exit code=%lu", (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        /* Verify parent sees child's write via shared registry.gen bump */
        HKEY hchk = NULL;
        DWORD val = 0, cb = sizeof val;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, sub, 0, KEY_READ, &hchk) == ERROR_SUCCESS) {
            LSTATUS r = RegQueryValueExW(hchk, L"FromChild", NULL, NULL, (BYTE *)&val, &cb);
            CHECK(r == ERROR_SUCCESS && val == 0xCAFEBABEu, "parent observed child write r=%ld val=0x%lx", (long)r, (unsigned long)val);
            RegCloseKey(hchk);
        } else {
            CHECK(0, "RegOpenKeyExW after child");
        }
    }
    RegDeleteKeyW(HKEY_CURRENT_USER, sub);
}

/* ================================================================== H82-PRF-06: etw.cpp */
typedef ULONG (WINAPI *EventActivityIdControl_fn)(ULONG ControlCode, LPGUID ActivityId);
static void test_prf06_etw(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    EventActivityIdControl_fn pAct = adv ? (EventActivityIdControl_fn)GetProcAddress(adv, "EventActivityIdControl") : NULL;
    CHECK(pAct != NULL, "EventActivityIdControl export");
    if (!pAct) return;

    GUID orig = { 0 }, g1 = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    GUID got = { 0 }, gnew = { 0 }, gswap = { 0 };
    void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);

    XMM_BEGIN();
    ULONG r0 = pAct(0, &orig);
    ULONG r6 = pAct(6, &orig);
    ULONG rn = pAct(1, NULL);
    ULONG rna = pAct(1, (LPGUID)noacc);
    ULONG r_get0 = pAct(1 /* GET_ID */, &orig);
    ULONG r_set = pAct(2 /* SET_ID */, &g1);
    ULONG r_get1 = pAct(1 /* GET_ID */, &got);
    ULONG r_cre = pAct(3 /* CREATE_ID */, &gnew);
    gswap = gnew;
    ULONG r_gs = pAct(4 /* GET_SET_ID */, &gswap);
    GUID gcs = { 0 };
    ULONG r_cs = pAct(5 /* CREATE_SET_ID */, &gcs);
    GUID gafter = { 0 };
    ULONG r_get2 = pAct(1 /* GET_ID */, &gafter);
    ULONG r_rest = pAct(2 /* SET_ID */, &orig);
    XMM_END("EventActivityIdControl");

    CHECK(r0 == ERROR_INVALID_PARAMETER && r6 == ERROR_INVALID_PARAMETER && rn == ERROR_INVALID_PARAMETER, "invalid params %lu/%lu/%lu", r0, r6, rn);
    CHECK(rna == ERROR_NOACCESS, "noaccess %lu", rna);
    CHECK(r_get0 == 0 && r_set == 0 && r_get1 == 0 && memcmp(&got, &g1, sizeof g1) == 0, "GET/SET roundtrip");
    CHECK(r_cre == 0 && memcmp(&gnew, &g1, sizeof g1) != 0, "CREATE_ID");
    CHECK(r_gs == 0 && memcmp(&gswap, &g1, sizeof g1) == 0, "GET_SET_ID returned previous");
    CHECK(r_cs == 0 && memcmp(&gcs, &gnew, sizeof gnew) == 0, "CREATE_SET_ID returned previous");
    CHECK(r_get2 == 0 && memcmp(&gafter, &gnew, sizeof gnew) != 0, "CREATE_SET_ID installed new");
    CHECK(r_rest == 0, "restore orig");
    VirtualFree(noacc, 0, MEM_RELEASE);
}

/* ================================================================== H82-PRF-07: dsound_fx.cpp */
static const GUID kIID_IMediaParams = { 0x6d6cbb61, 0xa223, 0x44aa, { 0x84, 0x2f, 0xa2, 0xf0, 0x67, 0x50, 0xbe, 0x6e } };
static const GUID kCLSID_DSFX_ECHO = { 0xef3e932c, 0xd40b, 0x4f51, { 0x8c, 0xcf, 0x3f, 0x98, 0xf1, 0xb2, 0x9d, 0x5d } };
static const GUID kCLSID_DSFX_COMP = { 0xef011f79, 0x4000, 0x406d, { 0x87, 0xaf, 0xbf, 0xfb, 0x3f, 0xc3, 0x9d, 0x57 } };
static const GUID kCLSID_DSFX_I3DL2 = { 0xef985e71, 0xd5c7, 0x42d4, { 0xba, 0x4d, 0x2d, 0x07, 0x3e, 0x2e, 0x96, 0xf4 } };

typedef struct sdk_mp_vtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetParam)(void *, DWORD, float *);
    HRESULT (WINAPI *SetParam)(void *, DWORD, float);
} sdk_mp_vtbl;

static __attribute__((noinline)) void call_mp_set_get_checked(void *mp, DWORD pidx, volatile float *pbad, volatile float *pgood,
                                                              HRESULT *hbad_out, HRESULT *hok_out, HRESULT *hget_out, float *got_out)
{
    const sdk_mp_vtbl *vt = *(const sdk_mp_vtbl **)mp;
    XMM_BEGIN();
    *hbad_out = vt->SetParam(mp, pidx, *pbad);
    *hok_out = vt->SetParam(mp, pidx, *pgood);
    *hget_out = vt->GetParam(mp, pidx, got_out);
    XMM_END("IMediaParams::SetParam");
}

static void test_prf07_dsound_fx(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);
    const GUID *cls[3] = { &kCLSID_DSFX_ECHO, &kCLSID_DSFX_COMP, &kCLSID_DSFX_I3DL2 };
    const DWORD pidx[3] = { 2 /* fLeftDelay */, 0 /* fGain */, 0 /* lRoom */ };
    const float good[3] = { 250.0f, 10.0f, -500.0f };
    const float bad[3] = { 5000.0f, 999.0f, 5000.0f };
    for (int i = 0; i < 3; i++) {
        void *mp = NULL;
        hr = CoCreateInstance(cls[i], NULL, CLSCTX_INPROC_SERVER, &kIID_IMediaParams, &mp);
        CHECK(hr == S_OK && mp != NULL, "CoCreateInstance FX[%d] hr=0x%lx", i, (unsigned long)hr);
        if (!mp) continue;
        const sdk_mp_vtbl *vt = *(const sdk_mp_vtbl **)mp;
        volatile float vbad = bad[i], vgood = good[i];
        float got = 0.0f;
        HRESULT hbad = E_FAIL, hok = E_FAIL, hget = E_FAIL;
        call_mp_set_get_checked(mp, pidx[i], &vbad, &vgood, &hbad, &hok, &hget, &got);
        CHECK(hbad == E_INVALIDARG, "FX[%d] SetParam invalid hr=0x%lx", i, (unsigned long)hbad);
        CHECK(hok == S_OK && hget == S_OK && got == good[i], "FX[%d] SetParam/GetParam got=%f want=%f", i, got, good[i]);
        vt->Release(mp);
    }
    CoUninitialize();
}

/* ================================================================== H82-PRF-08: vcruntime.cpp */
typedef struct { void *undecorated; char decorated[16]; } rtti_ti_data_t;
typedef struct { void *vtable; rtti_ti_data_t data; } rtti_ti_t;
typedef struct { int this_offset, vbase_descr, vbase_offset; } rtti_pmd_t;
#ifdef _WIN64
typedef struct { UINT sig; int off; UINT cd_off, td, hier, self; } rtti_col_t;
typedef struct { UINT sig, attr, cnt, bases; } rtti_hier_t;
typedef struct { UINT td, num; rtti_pmd_t where; UINT attr, hier; } rtti_bd_t;
#else
typedef struct { UINT sig; int off; UINT cd_off; const rtti_ti_t *td; const void *hier; } rtti_col_t;
typedef struct { UINT sig, attr, cnt; const void *const *bases; } rtti_hier_t;
typedef struct { const rtti_ti_t *td; UINT num; rtti_pmd_t where; UINT attr; } rtti_bd_t;
#endif
typedef void *(__cdecl *rt_dyncast_fn)(void *, int, const void *, const void *, BOOL);

static void test_prf08_vcruntime_vbase(void)
{
    HMODULE m = GetModuleHandleA("msvcrt.dll");
    rt_dyncast_fn p_dyncast = m ? (rt_dyncast_fn)GetProcAddress(m, "__RTDynamicCast") : NULL;
    CHECK(p_dyncast != NULL, "msvcrt!__RTDynamicCast");
    if (!p_dyncast) return;

    char *mem = (char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc RTTI");
    if (!mem) return;

    void **vft = (void **)mem;
    rtti_col_t *col = (rtti_col_t *)(mem + 64);
    rtti_hier_t *hier = (rtti_hier_t *)(mem + 128);
    rtti_bd_t *bd = (rtti_bd_t *)(mem + 192);
    rtti_ti_t *td = (rtti_ti_t *)(mem + 256);
    int *vbt = (int *)(mem + 320);
    struct { void *vfptr; void *vbptr; char pad[64]; } *obj = (void *)(mem + 384);

    td->vtable = mem;
    td->data.undecorated = NULL;
    memcpy(td->data.decorated, ".?AVVB@@", 9);
    vbt[0] = 0;
    vbt[1] = 24;
    vft[0] = col;
    vft[1] = (void *)test_prf08_vcruntime_vbase;
    obj->vfptr = &vft[1];
    obj->vbptr = vbt;
    bd->num = 0;
    bd->where.this_offset = 4;
    bd->where.vbase_descr = (int)sizeof(void *);
    bd->where.vbase_offset = 4;
    bd->attr = 0;
    hier->sig = 0; hier->attr = 0; hier->cnt = 1;
    col->off = 0; col->cd_off = 0;
#ifdef _WIN64
    col->sig = 1;
    col->td = (UINT)((char *)td - mem);
    col->hier = (UINT)((char *)hier - mem);
    col->self = (UINT)((char *)col - mem);
    *(UINT *)(mem + 512) = (UINT)((char *)bd - mem);
    hier->bases = 512;
    bd->td = (UINT)((char *)td - mem);
    bd->hier = (UINT)((char *)hier - mem);
#else
    col->sig = 0;
    col->td = td;
    col->hier = hier;
    *(const void **)(mem + 512) = bd;
    hier->bases = (const void *const *)(mem + 512);
    bd->td = td;
#endif

    XMM_BEGIN();
    void *casted = p_dyncast(obj, 0, td, td, 0);
    XMM_END("__RTDynamicCast vbase");
    void *expect = (char *)obj + sizeof(void *) + 24 + 4;
    CHECK(casted == expect, "__RTDynamicCast vbase got=%p want=%p", casted, expect);
    VirtualFree(mem, 0, MEM_RELEASE);
}

/* ================================================================== H82-PRF-09: d3dkmt.cpp + gdi_dc.cpp */
typedef struct { HDC hDc; UINT hAdapter; LUID AdapterLuid; UINT VidPnSourceId; } KMT_OPEN_HDC_T;
typedef struct { UINT hAdapter; } KMT_CLOSE_ADAPTER_T;
typedef struct { UINT hAdapter; UINT VidPnSourceId; } KMT_CHECK_VIDPN_T;
typedef LONG (WINAPI *kmt_fn)(void *);
typedef BOOL (WINAPI *GetTransform_fn)(HDC, DWORD, XFORM *);

static void test_prf09_d3dkmt_gdi_dc(void)
{
    HMODULE g = GetModuleHandleA("gdi32.dll");
    kmt_fn pOpen = (kmt_fn)GetProcAddress(g, "D3DKMTOpenAdapterFromHdc");
    kmt_fn pClose = (kmt_fn)GetProcAddress(g, "D3DKMTCloseAdapter");
    kmt_fn pCheck = (kmt_fn)GetProcAddress(g, "D3DKMTCheckVidPnExclusiveOwnership");
    GetTransform_fn pGetXf = (GetTransform_fn)GetProcAddress(g, "GetTransform");
    CHECK(pOpen && pClose && pCheck && pGetXf, "gdi32 D3DKMT/GetTransform exports");

    if (pCheck) {
        KMT_CHECK_VIDPN_T bad = { 0, 0 };
        XMM_BEGIN();
        LONG st_null = pCheck(NULL);
        LONG st_bad = pCheck(&bad);
        XMM_END("D3DKMTCheckVidPnExclusiveOwnership invalid");
        CHECK(st_null == (LONG)0xC000000DL && st_bad == (LONG)0xC000000DL, "D3DKMT invalid 0x%lx/0x%lx", (unsigned long)st_null, (unsigned long)st_bad);

        HDC sdc = CreateCompatibleDC(NULL);
        KMT_OPEN_HDC_T oa = { sdc, 0, { 0, 0 }, 0 };
        if (pOpen(&oa) == 0 && oa.hAdapter) {
            KMT_CHECK_VIDPN_T chk = { oa.hAdapter, oa.VidPnSourceId };
            XMM_BEGIN();
            LONG st_ok = pCheck(&chk);
            XMM_END("D3DKMTCheckVidPnExclusiveOwnership valid");
            CHECK(st_ok == 0, "D3DKMTCheckVidPnExclusiveOwnership st=0x%lx", (unsigned long)st_ok);
            KMT_CLOSE_ADAPTER_T ca = { oa.hAdapter };
            pClose(&ca);
        }
        DeleteDC(sdc);
    }

    if (pGetXf) {
        HDC dc = CreateCompatibleDC(NULL);
        SetGraphicsMode(dc, GM_ADVANCED);
        XFORM wf = { 2.0f, 0.0f, 0.0f, 4.0f, 10.0f, 20.0f };
        CHECK(SetWorldTransform(dc, &wf), "SetWorldTransform");
        XFORM inv = { 0 }, fwd = { 0 };
        XMM_BEGIN();
        BOOL ok_fwd = pGetXf(dc, 0x204, &fwd);
        BOOL ok_inv = pGetXf(dc, 0x402, &inv);
        XMM_END("GetTransform 0x204/0x402");
        CHECK(ok_fwd && ok_inv, "GetTransform 0x204/0x402");
        CHECK(fabsf(inv.eM11 - 0.5f) < 1e-4f && fabsf(inv.eM22 - 0.25f) < 1e-4f &&
              fabsf(inv.eDx + 5.0f) < 1e-3f && fabsf(inv.eDy + 5.0f) < 1e-3f,
              "GetTransform(0x402) inv=(%f,%f,%f,%f)", inv.eM11, inv.eM22, inv.eDx, inv.eDy);
        DeleteDC(dc);
    }
}

/* ================================================================== H82-PRF-10: iocp.cpp + rtworkq.cpp */
typedef LONG (NTAPI *NtCancelSynchronousIoFile_fn)(HANDLE, PVOID, IO_STATUS_BLOCK_T *);
typedef HRESULT (WINAPI *RtwqStartup_fn)(void);
typedef HRESULT (WINAPI *RtwqShutdown_fn)(void);
typedef HRESULT (WINAPI *RtwqRegisterPlatformWithMMCSS_fn)(PCWSTR, DWORD *, LONG);
typedef HRESULT (WINAPI *RtwqUnregisterPlatformFromMMCSS_fn)(void);

typedef struct { HANDLE rd; HANDLE ready; DWORD err; BOOL ok; } pipe_read_ctx_t;
static DWORD WINAPI blocking_pipe_reader(void *p)
{
    pipe_read_ctx_t *c = (pipe_read_ctx_t *)p;
    char buf[16];
    DWORD got = 0;
    SetEvent(c->ready);
    c->ok = ReadFile(c->rd, buf, sizeof buf, &got, NULL);
    c->err = c->ok ? 0 : GetLastError();
    return 0;
}

static void test_prf10_iocp_rtworkq(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NtCancelSynchronousIoFile_fn pNtCancel = (NtCancelSynchronousIoFile_fn)GetProcAddress(nt, "NtCancelSynchronousIoFile");
    CHECK(pNtCancel != NULL, "NtCancelSynchronousIoFile export");

    IO_STATUS_BLOCK_T st_out = { { 0 }, 0 };
    XMM_BEGIN();
    BOOL c_self = CancelSynchronousIo(GetCurrentThread());
    DWORD c_self_err = GetLastError();
    LONG nt_self = pNtCancel ? pNtCancel(GetCurrentThread(), NULL, &st_out) : 0;
    LONG nt_bad = pNtCancel ? pNtCancel(NULL, NULL, &st_out) : 0;
    XMM_END("CancelSynchronousIo/NtCancelSynchronousIoFile");
    CHECK(!c_self && c_self_err == ERROR_NOT_FOUND, "CancelSynchronousIo(self) ok=%d err=%lu", c_self, (unsigned long)c_self_err);
    CHECK(nt_self == (LONG)0xC0000225L, "NtCancelSynchronousIoFile(self) st=0x%lx", (unsigned long)nt_self);
    CHECK(nt_bad == (LONG)0xC0000008L, "NtCancelSynchronousIoFile(NULL) st=0x%lx", (unsigned long)nt_bad);

    /* Real blocking synchronous pipe read cancelled via NtCancelSynchronousIoFile */
    HANDLE pr = NULL, pw = NULL;
    CHECK(CreatePipe(&pr, &pw, NULL, 0), "CreatePipe");
    pipe_read_ctx_t ctx = { pr, CreateEventW(NULL, TRUE, FALSE, NULL), 0, TRUE };
    HANDLE th = CreateThread(NULL, 0, blocking_pipe_reader, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread reader");
    WaitForSingleObject(ctx.ready, 5000);
    LONG cancel_st = (LONG)0xC0000225L;
    for (int i = 0; i < 100 && cancel_st == (LONG)0xC0000225L; i++) {
        Sleep(10);
        XMM_BEGIN();
        cancel_st = pNtCancel(th, NULL, &st_out);
        XMM_END("NtCancelSynchronousIoFile(worker)");
    }
    CHECK(cancel_st == 0, "NtCancelSynchronousIoFile(worker) st=0x%lx", (unsigned long)cancel_st);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "reader exited after cancel");
    CHECK(!ctx.ok && ctx.err == ERROR_OPERATION_ABORTED, "reader aborted ok=%d err=%lu", ctx.ok, (unsigned long)ctx.err);
    CloseHandle(th);
    CloseHandle(ctx.ready);
    CloseHandle(pr);
    CloseHandle(pw);

    /* rtworkq: RtwqRegisterPlatformWithMMCSS (TT_NOSP 0-spill) */
    HMODULE rtwq = LoadLibraryA("rtworkq.dll");
    CHECK(rtwq != NULL, "LoadLibraryA(rtworkq.dll)");
    if (rtwq) {
        RtwqStartup_fn pStart = (RtwqStartup_fn)GetProcAddress(rtwq, "RtwqStartup");
        RtwqShutdown_fn pStop = (RtwqShutdown_fn)GetProcAddress(rtwq, "RtwqShutdown");
        RtwqRegisterPlatformWithMMCSS_fn pReg = (RtwqRegisterPlatformWithMMCSS_fn)GetProcAddress(rtwq, "RtwqRegisterPlatformWithMMCSS");
        RtwqUnregisterPlatformFromMMCSS_fn pUnreg = (RtwqUnregisterPlatformFromMMCSS_fn)GetProcAddress(rtwq, "RtwqUnregisterPlatformFromMMCSS");
        CHECK(pStart && pStop && pReg && pUnreg, "rtworkq exports");
        if (pStart && pStop && pReg && pUnreg) {
            CHECK(pStart() == S_OK, "RtwqStartup");
            DWORD tid = 0;
            XMM_BEGIN();
            HRESULT hbad = pReg(NULL, &tid, 0);
            HRESULT hok = pReg(L"Audio", &tid, 0);
            XMM_END("RtwqRegisterPlatformWithMMCSS");
            CHECK(hbad == E_INVALIDARG, "RtwqRegisterPlatformWithMMCSS(NULL) hr=0x%lx", (unsigned long)hbad);
            CHECK(hok == S_OK && tid != 0, "RtwqRegisterPlatformWithMMCSS hr=0x%lx tid=%lu", (unsigned long)hok, (unsigned long)tid);
            CHECK(pUnreg() == S_OK, "RtwqUnregisterPlatformFromMMCSS");
            CHECK(pStop() == S_OK, "RtwqShutdown");
        }
        FreeLibrary(rtwq);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--reg-child") == 0) {
        HKEY hk = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H82_PRF05", 0, NULL, 0,
                            KEY_SET_VALUE, NULL, &hk, NULL) != ERROR_SUCCESS)
            return 2;
        DWORD v = 0xCAFEBABEu;
        LSTATUS rc = RegSetValueExW(hk, L"FromChild", 0, REG_DWORD, (const BYTE *)&v, sizeof v);
        RegFlushKey(hk);
        RegCloseKey(hk);
        return rc == ERROR_SUCCESS ? 0 : 3;
    }

    WCHAR self_exe[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self_exe, MAX_PATH);

    test_prf01_gdi_blit();
    test_prf02_dlk02_heap();
    test_prf03_dlk02_threadpool();
    test_prf04_ntdll_file();
    test_prf05_dlk06_registry(self_exe[0] ? self_exe : NULL);
    test_prf06_etw();
    test_prf07_dsound_fx();
    test_prf08_vcruntime_vbase();
    test_prf09_d3dkmt_gdi_dc();
    test_prf10_iocp_rtworkq();

    if (g_fails == 0) {
        printf("TEST_H82_P1_PERF1_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H82_P1_PERF1_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
    return 1;
}
