/*
 * Focused dual-arch regression test for Bug Hunt 80 Domain 3 Part A:
 *   - H80-PRF-01 (src/iocp.cpp): single-spill IOCP limited/regular wait, sink post, ring growth, abandon
 *   - H80-PRF-02 (src/xaudio2_fx.cpp): Reverb::Process -> single-spill render_buf (stereo/5.1/7.1, 0-frame, bypass, silent)
 *   - H80-PRF-03 (src/vulkan.cpp): rswap_of/rswap_unref & remote/local wait/status/timing helpers via TitaniaXpTest
 *   - H80-PRF-04 (src/gdi_dc.cpp): SetMapMode (MM_TEXT/MM_ANISOTROPIC/repeat MM_ISOTROPIC 0-spill + metric modes 1-spill),
 *                                  SelectObject slow path + GetDeviceCaps
 *   - H80-PRF-06 (src/clipboard.cpp): safe_read_guest zero-syscall tt_peek_copy (multi-page text, synthesis, METAFILEPICT)
 *   - H80-PRF-09 (src/audio.cpp): SpatialAudioClient::IsAudioObjectFormatSupported & GetMaxFrameCount
 *                                 scalar tt_peek_u16/u32 path (0 canary, 0 BB0 spills, page-boundary fault parity)
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <spatialaudioclient.h>
#include <xaudio2.h>
#include <xapo.h>
#include <math.h>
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
 * 1. H80-PRF-01: src/iocp.cpp — limited/regular IOCP waits, ring grow, sink
 * ========================================================================= */
typedef struct {
    HANDLE port;
    HANDLE started;
    DWORD delay_ms;
    ULONG_PTR key;
    DWORD bytes;
} post_arg_t;

static DWORD WINAPI delayed_post_thread(void *arg)
{
    post_arg_t *a = (post_arg_t *)arg;
    if (a->started) SetEvent(a->started);
    if (a->delay_ms) Sleep(a->delay_ms);
    PostQueuedCompletionStatus(a->port, a->bytes, a->key, (LPOVERLAPPED)(uintptr_t)0x1230);
    return 0;
}

static volatile LONG g_apc_ran = 0;
static void CALLBACK dummy_apc(ULONG_PTR p) { InterlockedExchange(&g_apc_ran, (LONG)p); }

typedef struct {
    HANDLE port;
    DWORD rc;
    DWORD gle;
} abandon_arg_t;

static DWORD WINAPI abandon_waiter_thread(void *arg)
{
    abandon_arg_t *a = (abandon_arg_t *)arg;
    DWORD bytes = 0;
    ULONG_PTR key = 0;
    LPOVERLAPPED ov = NULL;
    BOOL ok = GetQueuedCompletionStatus(a->port, &bytes, &key, &ov, 5000);
    a->rc = ok ? 1 : 0;
    a->gle = GetLastError();
    return 0;
}

static void test_h80_prf01_iocp(void)
{
    /* Limited-concurrency port (concurrency == 1 -> PF_LIMITED -> port_remove_limited_wait & ms_post_special) */
    HANDLE p1 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(p1 != NULL, "CreateIoCompletionPort(lim=1)");
    if (p1) {
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED ov = NULL;

        /* Timed timeout in port_remove_limited_wait */
        XMM_BEGIN();
        SetLastError(0);
        BOOL ok = GetQueuedCompletionStatus(p1, &bytes, &key, &ov, 25);
        DWORD gle = GetLastError();
        XMM_END("GQCS limited timeout");
        CHECK(!ok && gle == WAIT_TIMEOUT, "limited GQCS timeout ok=%d gle=%lu", ok, (unsigned long)gle);

        /* Cross-thread post waking port_remove_limited_wait via ms_post_special */
        post_arg_t pa = { p1, NULL, 20, 0xCAFE, 77 };
        HANDLE th = CreateThread(NULL, 0, delayed_post_thread, &pa, 0, NULL);
        CHECK(th != NULL, "CreateThread delayed_post");
        XMM_BEGIN();
        ok = GetQueuedCompletionStatus(p1, &bytes, &key, &ov, 2000);
        XMM_END("GQCS limited wake");
        CHECK(ok && bytes == 77 && key == 0xCAFE && ov == (LPOVERLAPPED)(uintptr_t)0x1230,
              "limited GQCS wake ok=%d bytes=%lu key=%Ix", ok, (unsigned long)bytes, (size_t)key);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }

        /* Ring growth (> 64 packets) through ms_post_special -> ring_push<false, false> -> ring_grow_sysv */
        XMM_BEGIN();
        for (int i = 0; i < 96; i++) {
            BOOL pok = PostQueuedCompletionStatus(p1, (DWORD)i, (ULONG_PTR)(0x100 + i), NULL);
            if (!pok) { CHECK(0, "limited PQCS %d failed", i); break; }
        }
        XMM_END("PQCS limited ring_grow");

        OVERLAPPED_ENTRY ents[32];
        int total = 0;
        while (total < 96) {
            ULONG got = 0;
            XMM_BEGIN();
            ok = GetQueuedCompletionStatusEx(p1, ents, 32, &got, 1000, FALSE);
            XMM_END("GQCSEx limited");
            if (!ok || got == 0) break;
            for (ULONG i = 0; i < got; i++) {
                CHECK(ents[i].dwNumberOfBytesTransferred == (DWORD)(total + (int)i) &&
                      ents[i].lpCompletionKey == (ULONG_PTR)(0x100 + total + (int)i),
                      "limited FIFO mismatch at %d", total + (int)i);
            }
            total += (int)got;
        }
        CHECK(total == 96, "limited GQCSEx drained %d/96", total);

        /* Alertable wait in port_remove_limited_wait */
        InterlockedExchange(&g_apc_ran, 0);
        QueueUserAPC(dummy_apc, GetCurrentThread(), 42);
        ULONG got = 0;
        XMM_BEGIN();
        SetLastError(0);
        ok = GetQueuedCompletionStatusEx(p1, ents, 4, &got, 500, TRUE);
        gle = GetLastError();
        XMM_END("GQCSEx limited alertable");
        CHECK(!ok && gle == WAIT_IO_COMPLETION && InterlockedCompareExchange(&g_apc_ran, 0, 0) == 42,
              "limited alertable ok=%d gle=%lu apc=%ld", ok, (unsigned long)gle, (long)g_apc_ran);

        CloseHandle(p1);
    }

    /* Regular port (concurrency == 0 -> port_remove_wait, ring grow, CloseHandle abandon) */
    HANDLE p0 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(p0 != NULL, "CreateIoCompletionPort(lim=0)");
    if (p0) {
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED ov = NULL;

        XMM_BEGIN();
        SetLastError(0);
        BOOL ok = GetQueuedCompletionStatus(p0, &bytes, &key, &ov, 25);
        DWORD gle = GetLastError();
        XMM_END("GQCS regular timeout");
        CHECK(!ok && gle == WAIT_TIMEOUT, "regular GQCS timeout ok=%d gle=%lu", ok, (unsigned long)gle);

        post_arg_t pa = { p0, NULL, 20, 0xBEEF, 88 };
        HANDLE th = CreateThread(NULL, 0, delayed_post_thread, &pa, 0, NULL);
        XMM_BEGIN();
        ok = GetQueuedCompletionStatus(p0, &bytes, &key, &ov, 2000);
        XMM_END("GQCS regular wake");
        CHECK(ok && bytes == 88 && key == 0xBEEF, "regular GQCS wake ok=%d", ok);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }

        /* Abandonment on CloseHandle -> tt_iocp_last_close */
        abandon_arg_t ab = { p0, 99, 0 };
        HANDLE tw = CreateThread(NULL, 0, abandon_waiter_thread, &ab, 0, NULL);
        Sleep(30);
        CloseHandle(p0);
        if (tw) {
            WaitForSingleObject(tw, 2000);
            CloseHandle(tw);
            CHECK(ab.rc == 0 && ab.gle == ERROR_ABANDONED_WAIT_0,
                  "abandon rc=%lu gle=%lu", (unsigned long)ab.rc, (unsigned long)ab.gle);
        }
    }
}

/* =========================================================================
 * 2. H80-PRF-02: src/xaudio2_fx.cpp — Reverb::Process -> single-spill render_buf
 * ========================================================================= */
typedef HRESULT (WINAPI *xa2_create_reverb_t)(IUnknown **);

static void run_reverb_layout(xa2_create_reverb_t create_reverb, WORD ch, const char *label)
{
    IUnknown *unk = NULL;
    HRESULT hr = create_reverb(&unk);
    CHECK(hr == S_OK && unk, "XAudio2CreateReverb(%s) hr=0x%08lx", label, (unsigned long)hr);
    if (hr != S_OK || !unk) return;

    IXAPO *xapo = NULL;
    IXAPOParameters *params = NULL;
    hr = IUnknown_QueryInterface(unk, &IID_IXAPO, (void **)&xapo);
    CHECK(hr == S_OK && xapo, "QI IXAPO(%s)", label);
    hr = IUnknown_QueryInterface(unk, &IID_IXAPOParameters, (void **)&params);
    CHECK(hr == S_OK && params, "QI IXAPOParameters(%s)", label);

    if (xapo && params) {
        WAVEFORMATEX wf;
        memset(&wf, 0, sizeof wf);
        wf.wFormatTag = WAVE_FORMAT_IEEE_FLOAT;
        wf.nChannels = ch;
        wf.nSamplesPerSec = 48000;
        wf.wBitsPerSample = 32;
        wf.nBlockAlign = ch * 4;
        wf.nAvgBytesPerSec = wf.nSamplesPerSec * wf.nBlockAlign;

        XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &wf, 480 };
        hr = IXAPO_LockForProcess(xapo, 1, &lp, 1, &lp);
        CHECK(hr == S_OK, "LockForProcess(%s) hr=0x%08lx", label, (unsigned long)hr);
        if (hr == S_OK) {
            const UINT32 N = 480;
            float *in_buf = (float *)calloc((size_t)N * ch, sizeof(float));
            float *out_buf = (float *)calloc((size_t)N * ch, sizeof(float));
            CHECK(in_buf && out_buf, "calloc(%s)", label);
            if (in_buf && out_buf) {
                /* Impulse + tone across all channels */
                for (UINT32 i = 0; i < N; i++) {
                    float v = (i < 64) ? 0.5f * sinf((float)i * 0.25f) : 0.0f;
                    for (WORD c = 0; c < ch; c++) in_buf[i * ch + c] = v;
                }

                /* 0-frame fast path (0 spills, does not enter render_buf) */
                XAPO_PROCESS_BUFFER_PARAMETERS ip0 = { in_buf, XAPO_BUFFER_VALID, 0 };
                XAPO_PROCESS_BUFFER_PARAMETERS op0 = { out_buf, XAPO_BUFFER_SILENT, 0 };
                XMM_BEGIN();
                IXAPO_Process(xapo, 1, &ip0, 1, &op0, TRUE);
                XMM_END("Reverb::Process 0-frame");
                CHECK(op0.ValidFrameCount == 0 && op0.BufferFlags == XAPO_BUFFER_VALID,
                      "0-frame flags(%s)", label);

                /* Enabled multi-chunk quantum (4x stereo / 12x 5.1 / 15x 7.1 chunks, 1x spill) */
                XAPO_PROCESS_BUFFER_PARAMETERS ip = { in_buf, XAPO_BUFFER_VALID, N };
                XAPO_PROCESS_BUFFER_PARAMETERS op = { out_buf, XAPO_BUFFER_SILENT, 0 };
                XMM_BEGIN();
                IXAPO_Process(xapo, 1, &ip, 1, &op, TRUE);
                XMM_END("Reverb::Process enabled");
                CHECK(op.ValidFrameCount == N && op.BufferFlags == XAPO_BUFFER_VALID,
                      "enabled out flags(%s)", label);

                /* Run a second quantum with SILENT input to verify wet reverb tail persists and stays finite */
                XAPO_PROCESS_BUFFER_PARAMETERS ip_sil = { NULL, XAPO_BUFFER_SILENT, N };
                XAPO_PROCESS_BUFFER_PARAMETERS op_sil = { out_buf, XAPO_BUFFER_SILENT, 0 };
                XMM_BEGIN();
                IXAPO_Process(xapo, 1, &ip_sil, 1, &op_sil, TRUE);
                XMM_END("Reverb::Process silent tail");
                int bad = 0;
                double energy = 0.0;
                for (UINT32 i = 0; i < N * ch; i++) {
                    if (!isfinite(out_buf[i])) { bad++; break; }
                    energy += (double)out_buf[i] * (double)out_buf[i];
                }
                CHECK(bad == 0 && energy > 1e-6, "reverb wet tail(%s) bad=%d energy=%g", label, bad, energy);

                /* Disabled bypass path: exact dry copy */
                for (UINT32 i = 0; i < N * ch; i++) in_buf[i] = 0.125f * (float)((i % 17) - 8);
                memset(out_buf, 0, (size_t)N * ch * sizeof(float));
                XAPO_PROCESS_BUFFER_PARAMETERS ip_b = { in_buf, XAPO_BUFFER_VALID, N };
                XAPO_PROCESS_BUFFER_PARAMETERS op_b = { out_buf, XAPO_BUFFER_SILENT, 0 };
                XMM_BEGIN();
                IXAPO_Process(xapo, 1, &ip_b, 1, &op_b, FALSE);
                XMM_END("Reverb::Process bypass");
                int diff = 0;
                for (UINT32 i = 0; i < N * ch; i++) {
                    if (out_buf[i] != in_buf[i]) { diff++; break; }
                }
                CHECK(diff == 0 && op_b.BufferFlags == XAPO_BUFFER_VALID,
                      "reverb bypass(%s) diff=%d", label, diff);
            }
            free(in_buf);
            free(out_buf);
            IXAPO_UnlockForProcess(xapo);
        }
    }
    if (params) IXAPOParameters_Release(params);
    if (xapo) IXAPO_Release(xapo);
    IUnknown_Release(unk);
}

static void test_h80_prf02_reverb(void)
{
    HMODULE mod = LoadLibraryA("xaudio2_9.dll");
    CHECK(mod != NULL, "LoadLibraryA(xaudio2_9.dll)");
    if (!mod) return;
    xa2_create_reverb_t fn = (xa2_create_reverb_t)GetProcAddress(mod, "CreateAudioReverb");
    CHECK(fn != NULL, "GetProcAddress(CreateAudioReverb)");
    if (fn) {
        run_reverb_layout(fn, 2, "2ch");
        run_reverb_layout(fn, 6, "5.1");
        run_reverb_layout(fn, 8, "7.1");
    }
    FreeLibrary(mod);
}

/* =========================================================================
 * 3. H80-PRF-03: src/vulkan.cpp — rswap_of/unref & remote/local wait/status/timing
 * ========================================================================= */
static void test_h80_prf03_vulkan(void)
{
    HMODULE u32 = LoadLibraryA("user32.dll");
    CHECK(u32 != NULL, "LoadLibraryA(user32.dll)");
    if (!u32) return;
    typedef int (WINAPI *xp_test_t)(HWND, int);
    xp_test_t xp = (xp_test_t)(void *)GetProcAddress(u32, "TitaniaXpTest");
    CHECK(xp != NULL, "GetProcAddress(user32!TitaniaXpTest)");
    if (xp) {
        XMM_BEGIN();
        int r6 = xp(NULL, 6);
        XMM_END("TitaniaXpTest(6)");
        CHECK(r6 == 0x7FF, "TitaniaXpTest(NULL, 6) == 0x%x, want 0x7FF", r6);

        XMM_BEGIN();
        int r7 = xp(NULL, 7);
        XMM_END("TitaniaXpTest(7)");
        CHECK(r7 == 1, "TitaniaXpTest(NULL, 7) == %d, want 1", r7);
    }
    FreeLibrary(u32);
}

/* =========================================================================
 * 4. H80-PRF-04: src/gdi_dc.cpp — SetMapMode & SelectObject slow path
 * ========================================================================= */
static void test_h80_prf04_gdi(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    /* Invalid modes fail without changing mode */
    XMM_BEGIN();
    int bad0 = SetMapMode(dc, 0);
    int bad9 = SetMapMode(dc, 9);
    int badn = SetMapMode(dc, -1);
    XMM_END("SetMapMode invalid");
    CHECK(bad0 == 0 && bad9 == 0 && badn == 0 && GetMapMode(dc) == MM_TEXT,
          "invalid SetMapMode bad0=%d bad9=%d badn=%d cur=%d", bad0, bad9, badn, GetMapMode(dc));

    /* Metric modes MM_LOMETRIC..MM_TWIPS (single-spill set_map_mode_metric) */
    const int metric_modes[] = { MM_LOMETRIC, MM_HIMETRIC, MM_LOENGLISH, MM_HIENGLISH, MM_TWIPS };
    int prev_expected = MM_TEXT;
    for (int i = 0; i < 5; i++) {
        int m = metric_modes[i];
        SIZE we = {0, 0}, ve = {0, 0};
        XMM_BEGIN();
        int prev = SetMapMode(dc, m);
        XMM_END("SetMapMode metric");
        CHECK(prev == prev_expected && GetMapMode(dc) == m,
              "SetMapMode(%d) prev=%d want=%d cur=%d", m, prev, prev_expected, GetMapMode(dc));
        CHECK(GetWindowExtEx(dc, &we) && GetViewportExtEx(dc, &ve), "GetExtEx(%d)", m);
        CHECK(we.cx > 0 && we.cy > 0 && ve.cx > 0 && ve.cy < 0,
              "metric extents(%d) w=(%ld,%ld) v=(%ld,%ld)", m, we.cx, we.cy, ve.cx, ve.cy);
        prev_expected = m;
    }

    /* MM_TEXT fast path (0 spills): resets extents to (1,1) */
    XMM_BEGIN();
    int prev_t = SetMapMode(dc, MM_TEXT);
    XMM_END("SetMapMode MM_TEXT");
    SIZE we = {0, 0}, ve = {0, 0};
    CHECK(prev_t == MM_TWIPS && GetMapMode(dc) == MM_TEXT, "SetMapMode(MM_TEXT) prev=%d", prev_t);
    CHECK(GetWindowExtEx(dc, &we) && GetViewportExtEx(dc, &ve) &&
          we.cx == 1 && we.cy == 1 && ve.cx == 1 && ve.cy == 1,
          "MM_TEXT extents w=(%ld,%ld) v=(%ld,%ld)", we.cx, we.cy, ve.cx, ve.cy);

    /* MM_ISOTROPIC from MM_TEXT initializes to MM_LOMETRIC, then repeat MM_ISOTROPIC preserves custom extents (0 spills) */
    XMM_BEGIN();
    int prev_iso1 = SetMapMode(dc, MM_ISOTROPIC);
    XMM_END("SetMapMode MM_ISOTROPIC enter");
    CHECK(prev_iso1 == MM_TEXT && GetMapMode(dc) == MM_ISOTROPIC, "enter MM_ISOTROPIC");
    CHECK(SetWindowExtEx(dc, 400, 400, NULL) && SetViewportExtEx(dc, 200, 200, NULL), "SetExtEx iso");
    XMM_BEGIN();
    int prev_iso2 = SetMapMode(dc, MM_ISOTROPIC);
    XMM_END("SetMapMode MM_ISOTROPIC repeat");
    CHECK(prev_iso2 == MM_ISOTROPIC && GetWindowExtEx(dc, &we) && GetViewportExtEx(dc, &ve) &&
          we.cx == 400 && we.cy == 400 && ve.cx == 200 && ve.cy == 200,
          "repeat MM_ISOTROPIC preserved w=(%ld,%ld) v=(%ld,%ld)", we.cx, we.cy, ve.cx, ve.cy);

    /* MM_ANISOTROPIC fast path (0 spills): preserves custom extents */
    XMM_BEGIN();
    int prev_aniso = SetMapMode(dc, MM_ANISOTROPIC);
    XMM_END("SetMapMode MM_ANISOTROPIC");
    CHECK(prev_aniso == MM_ISOTROPIC && GetMapMode(dc) == MM_ANISOTROPIC &&
          GetWindowExtEx(dc, &we) && GetViewportExtEx(dc, &ve) &&
          we.cx == 400 && we.cy == 400 && ve.cx == 200 && ve.cy == 200,
          "MM_ANISOTROPIC preserved w=(%ld,%ld) v=(%ld,%ld)", we.cx, we.cy, ve.cx, ve.cy);

    /* SelectObject slow path (DDB bitmap checking caps(dc, BITSPIXEL)) + GetDeviceCaps */
    HBITMAP bm1 = CreateBitmap(16, 16, 1, 1, NULL);
    HBITMAP bm32 = CreateBitmap(16, 16, 1, 32, NULL);
    HBITMAP bm24 = CreateBitmap(16, 16, 1, 24, NULL);
    CHECK(bm1 && bm32 && bm24, "CreateBitmap");
    if (bm1 && bm32 && bm24) {
        XMM_BEGIN();
        int bpp = GetDeviceCaps(dc, BITSPIXEL);
        HGDIOBJ old1 = SelectObject(dc, bm1);
        HGDIOBJ old2 = SelectObject(dc, bm32);
        HGDIOBJ bad_sel = (bpp != 24) ? SelectObject(dc, bm24) : (HGDIOBJ)1;
        SelectObject(dc, old1);
        XMM_END("SelectObject & GetDeviceCaps");
        CHECK(bpp > 0 && old1 != NULL && old2 == bm1 && (bpp == 24 || bad_sel == NULL),
              "SelectObject bpp=%d old1=%p old2=%p bad=%p", bpp, old1, old2, bad_sel);
    }
    if (bm1) DeleteObject(bm1);
    if (bm32) DeleteObject(bm32);
    if (bm24) DeleteObject(bm24);
    DeleteDC(dc);
}

/* =========================================================================
 * 5. H80-PRF-06: src/clipboard.cpp — safe_read_guest via tt_peek_copy
 * ========================================================================= */
static void test_h80_prf06_clipboard(void)
{
    CHECK(OpenClipboard(NULL), "OpenClipboard");
    CHECK(EmptyClipboard(), "EmptyClipboard");

    /* Large multi-page Unicode payload (128 KiB) -> exercises safe_read_guest across 32 pages */
    const size_t nchars = 65536;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, (nchars + 1) * sizeof(WCHAR));
    CHECK(hg != NULL, "GlobalAlloc 128KiB");
    if (hg) {
        WCHAR *p = (WCHAR *)GlobalLock(hg);
        if (p) {
            for (size_t i = 0; i < nchars; i++) p[i] = (WCHAR)('A' + (i % 26));
            p[nchars] = 0;
            GlobalUnlock(hg);
        }
        XMM_BEGIN();
        HANDLE set_r = SetClipboardData(CF_UNICODETEXT, hg);
        XMM_END("SetClipboardData 128KiB");
        CHECK(set_r == hg, "SetClipboardData(CF_UNICODETEXT)");
        CHECK(CloseClipboard(), "CloseClipboard after set");
        CHECK(OpenClipboard(NULL), "OpenClipboard for readback");

        /* Read back CF_UNICODETEXT and synthesized CF_TEXT */
        HANDLE got_u = GetClipboardData(CF_UNICODETEXT);
        CHECK(got_u != NULL, "GetClipboardData(CF_UNICODETEXT)");
        if (got_u) {
            const WCHAR *q = (const WCHAR *)GlobalLock(got_u);
            int mismatch = 0;
            if (q) {
                for (size_t i = 0; i < nchars; i++) {
                    if (q[i] != (WCHAR)('A' + (i % 26))) { mismatch = 1; break; }
                }
                if (q[nchars] != 0) mismatch = 1;
                GlobalUnlock(got_u);
            } else mismatch = 1;
            CHECK(!mismatch, "CF_UNICODETEXT 128KiB roundtrip");
        }

        HANDLE got_a = GetClipboardData(CF_TEXT);
        CHECK(got_a != NULL, "GetClipboardData(CF_TEXT synth)");
        if (got_a) {
            const char *q = (const char *)GlobalLock(got_a);
            CHECK(q && q[0] == 'A' && q[25] == 'Z' && q[nchars - 1] == (char)('A' + ((nchars - 1) % 26)) && q[nchars] == 0,
                  "CF_TEXT synth content");
            if (q) GlobalUnlock(got_a);
        }
    }

    /* CF_METAFILEPICT cleanup exercises safe_read_guest in free_entry */
    HGLOBAL hmfp = GlobalAlloc(GMEM_MOVEABLE, sizeof(METAFILEPICT));
    if (hmfp) {
        METAFILEPICT *mp = (METAFILEPICT *)GlobalLock(hmfp);
        if (mp) {
            mp->mm = MM_ANISOTROPIC;
            mp->xExt = 100;
            mp->yExt = 100;
            mp->hMF = NULL;
            GlobalUnlock(hmfp);
        }
        CHECK(SetClipboardData(CF_METAFILEPICT, hmfp) == hmfp, "SetClipboardData(CF_METAFILEPICT)");
    }

    CHECK(EmptyClipboard(), "EmptyClipboard cleanup");
    CHECK(CloseClipboard(), "CloseClipboard");
}

/* =========================================================================
 * 6. H80-PRF-09: src/audio.cpp — SpatialAudioClient::IsAudioObjectFormatSupported
 * ========================================================================= */
static const GUID kSubFormatFloat = { 0x00000003, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
static const GUID kSubFormatPcm   = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };

static void test_h80_prf09_spatial_audio(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    IMMDeviceEnumerator *en = NULL;
    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en, "CoCreateInstance(IMMDeviceEnumerator) hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !en) { CoUninitialize(); return; }

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(hr == S_OK && dev, "GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && dev) {
        ISpatialAudioClient *sac = NULL;
        hr = IMMDevice_Activate(dev, &IID_ISpatialAudioClient, CLSCTX_ALL, NULL, (void **)&sac);
        CHECK(hr == S_OK && sac, "Activate(ISpatialAudioClient) hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && sac) {
            /* Reserve 2 adjacent pages: page 0 RW, page 1 NOACCESS */
            BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(pages != NULL, "VirtualAlloc 2 pages");
            if (pages) {
                DWORD oldp = 0;
                CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");
                const WAVEFORMATEX *bad_ptr = (const WAVEFORMATEX *)(pages + 4096);

                /* NULL & unmapped -> E_POINTER */
                XMM_BEGIN();
                HRESULT hr_null = ISpatialAudioClient_IsAudioObjectFormatSupported(sac, NULL);
                HRESULT hr_unmap = ISpatialAudioClient_IsAudioObjectFormatSupported(sac, bad_ptr);
                XMM_END("IsAudioObjectFormatSupported NULL/unmap");
                CHECK(hr_null == E_POINTER, "NULL -> 0x%08lx", (unsigned long)hr_null);
                CHECK(hr_unmap == E_POINTER, "NOACCESS -> 0x%08lx", (unsigned long)hr_unmap);

                /* Exact end-of-page valid WAVEFORMATEX (18 bytes right before NOACCESS page) */
                WAVEFORMATEX wf_ok;
                memset(&wf_ok, 0, sizeof wf_ok);
                wf_ok.wFormatTag = WAVE_FORMAT_IEEE_FLOAT;
                wf_ok.nChannels = 1;
                wf_ok.nSamplesPerSec = 48000;
                wf_ok.wBitsPerSample = 32;
                wf_ok.nBlockAlign = 4;
                wf_ok.nAvgBytesPerSec = 192000;
                wf_ok.cbSize = 0;

                BYTE *wf_edge = pages + 4096 - sizeof(WAVEFORMATEX);
                memcpy(wf_edge, &wf_ok, sizeof wf_ok);
                XMM_BEGIN();
                HRESULT hr_edge = ISpatialAudioClient_IsAudioObjectFormatSupported(sac, (const WAVEFORMATEX *)wf_edge);
                XMM_END("IsAudioObjectFormatSupported edge WFEX");
                CHECK(hr_edge == S_OK, "page-edge WFEX -> 0x%08lx", (unsigned long)hr_edge);

                /* Truncated WAVEFORMATEX straddling into NOACCESS (tail bytes 10..17 fault -> E_POINTER) */
                BYTE *wf_trunc = pages + 4096 - 10;
                memcpy(wf_trunc, &wf_ok, 10);
                XMM_BEGIN();
                HRESULT hr_trunc = ISpatialAudioClient_IsAudioObjectFormatSupported(sac, (const WAVEFORMATEX *)wf_trunc);
                XMM_END("IsAudioObjectFormatSupported trunc WFEX");
                CHECK(hr_trunc == E_POINTER, "straddling WFEX -> 0x%08lx", (unsigned long)hr_trunc);

                /* Exact end-of-page valid WAVEFORMATEXTENSIBLE (40 bytes right before NOACCESS page) */
                WAVEFORMATEXTENSIBLE wfx;
                memset(&wfx, 0, sizeof wfx);
                wfx.Format = wf_ok;
                wfx.Format.wFormatTag = WAVE_FORMAT_EXTENSIBLE;
                wfx.Format.cbSize = 22;
                wfx.Samples.wValidBitsPerSample = 32;
                wfx.dwChannelMask = 0;
                wfx.SubFormat = kSubFormatFloat;

                BYTE *wfx_edge = pages + 4096 - sizeof(WAVEFORMATEXTENSIBLE);
                memcpy(wfx_edge, &wfx, sizeof wfx);
                XMM_BEGIN();
                HRESULT hr_wfx = ISpatialAudioClient_IsAudioObjectFormatSupported(sac, (const WAVEFORMATEX *)wfx_edge);
                XMM_END("IsAudioObjectFormatSupported edge WFX");
                CHECK(hr_wfx == S_OK, "page-edge WFX -> 0x%08lx", (unsigned long)hr_wfx);

                /* Truncated WAVEFORMATEXTENSIBLE (header readable, SubFormat straddles NOACCESS -> E_POINTER) */
                BYTE *wfx_trunc = pages + 4096 - 28;
                memcpy(wfx_trunc, &wfx, 28);
                XMM_BEGIN();
                HRESULT hr_wfxt = ISpatialAudioClient_IsAudioObjectFormatSupported(sac, (const WAVEFORMATEX *)wfx_trunc);
                XMM_END("IsAudioObjectFormatSupported trunc WFX");
                CHECK(hr_wfxt == E_POINTER, "straddling WFX -> 0x%08lx", (unsigned long)hr_wfxt);

                /* Format validation matrix */
                WAVEFORMATEXTENSIBLE wfx_bad = wfx;
                wfx_bad.Format.cbSize = 20;
                CHECK(ISpatialAudioClient_IsAudioObjectFormatSupported(sac, (const WAVEFORMATEX *)&wfx_bad) == E_INVALIDARG,
                      "WFX cbSize<22 -> E_INVALIDARG");

                wfx_bad = wfx;
                wfx_bad.SubFormat = kSubFormatPcm;
                CHECK(ISpatialAudioClient_IsAudioObjectFormatSupported(sac, (const WAVEFORMATEX *)&wfx_bad) == AUDCLNT_E_UNSUPPORTED_FORMAT,
                      "WFX PCM SubFormat -> UNSUPPORTED");

                WAVEFORMATEX wf_bad = wf_ok;
                wf_bad.wFormatTag = WAVE_FORMAT_PCM;
                CHECK(ISpatialAudioClient_IsAudioObjectFormatSupported(sac, &wf_bad) == AUDCLNT_E_UNSUPPORTED_FORMAT,
                      "PCM tag -> UNSUPPORTED");

                wf_bad = wf_ok; wf_bad.nChannels = 2;
                CHECK(ISpatialAudioClient_IsAudioObjectFormatSupported(sac, &wf_bad) == E_INVALIDARG,
                      "2ch -> E_INVALIDARG");

                wf_bad = wf_ok; wf_bad.wBitsPerSample = 16;
                CHECK(ISpatialAudioClient_IsAudioObjectFormatSupported(sac, &wf_bad) == E_INVALIDARG,
                      "16-bit -> E_INVALIDARG");

                wf_bad = wf_ok; wf_bad.nSamplesPerSec = 96000;
                CHECK(ISpatialAudioClient_IsAudioObjectFormatSupported(sac, &wf_bad) == AUDCLNT_E_UNSUPPORTED_FORMAT,
                      "96kHz -> UNSUPPORTED");

                /* GetMaxFrameCount (restore wfx_edge after wfx_trunc overlap) */
                memcpy(wfx_edge, &wfx, sizeof wfx);
                UINT32 frames = 0;
                XMM_BEGIN();
                HRESULT hr_fc = ISpatialAudioClient_GetMaxFrameCount(sac, (const WAVEFORMATEX *)wfx_edge, &frames);
                HRESULT hr_fc_bad = ISpatialAudioClient_GetMaxFrameCount(sac, &wf_bad, (UINT32 *)(pages + 4096));
                XMM_END("GetMaxFrameCount");
                CHECK(hr_fc == S_OK && frames == 480, "GetMaxFrameCount hr=0x%08lx frames=%u", (unsigned long)hr_fc, frames);
                CHECK(hr_fc_bad == E_POINTER, "GetMaxFrameCount bad out ptr -> 0x%08lx", (unsigned long)hr_fc_bad);

                VirtualFree(pages, 0, MEM_RELEASE);
            }
            ISpatialAudioClient_Release(sac);
        }
        IMMDevice_Release(dev);
    }
    IMMDeviceEnumerator_Release(en);
    CoUninitialize();
}

int main(void)
{
    test_h80_prf01_iocp();
    test_h80_prf02_reverb();
    test_h80_prf03_vulkan();
    test_h80_prf04_gdi();
    test_h80_prf06_clipboard();
    test_h80_prf09_spatial_audio();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H80_P1_PERF1_1440 FAILED (%ld/%ld checks failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H80_P1_PERF1_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
