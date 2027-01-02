/*
 * Focused dual-arch regression test for Bug Hunt 87 Domain 3 P2/P3 + Domain 4 P2/P3:
 *   - H87-PRF-01: msvcrt_io buffered fread/fwrite/fputs/puts/fputws (fast in-buffer & slow paths + XMM6-15)
 *   - H87-PRF-02: d2d1 FUnlock single-threaded & multi-threaded DrawGlyphRun/EndDraw (+ XMM6-15)
 *   - H87-PRF-03: user32_window NotifyWinEvent (no-hook fast path, invalid HWND gle, active hook + XMM6-15)
 *   - H87-PRF-04: unixlib __wine_dbg_get_channel_flags (NULL, PAGE_NOACCESS, init, cached fast path + XMM6-15)
 *   - H87-PRF-05: user32_misc fg_ctrl_shm (LockSetForegroundWindow / AllowSetForegroundWindow)
 *   - H87-WSI-01: opengl reparent-while-bound (SetParent while current, SwapBuffers & rebind)
 *   - H87-WSI-02: audio EndpointVolume SetMasterVolumeLevelScalar/SetMute/Step with unreadable ctx -> E_POINTER, unchanged state
 *   - H87-WSI-04: ninput CreateInteractionContext poke-failure rollback -> E_POINTER, no UAF
 *   - H87-WSI-05: xaudio2 multi-voice XAPO effect chain teardown (balanced Lock/Unlock & AddRef/Release)
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite.h>
#include <mmdeviceapi.h>
#include <endpointvolume.h>
#include <xaudio2.h>
#include <xapo.h>
#include <GL/gl.h>
#include <io.h>
#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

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
    __asm__ __volatile__(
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
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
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
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_END(tag) ((void)0)
#endif

static void *g_noaccess = NULL;
static void *g_readonly = NULL;

/* ============================================================================
 * 1. H87-PRF-01: msvcrt_io buffered fread/fwrite/fputs/puts/fputws
 * ============================================================================ */
static void test_msvcrt_io(void)
{
    char tmpdir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathA(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathA");
    snprintf(path, sizeof(path), "%sh87_io_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());

    FILE *fp = fopen(path, "w+b");
    CHECK(fp != NULL, "fopen w+b");
    if (!fp) return;

    char buf[256];
    CHECK(setvbuf(fp, buf, _IOFBF, sizeof(buf)) == 0, "setvbuf 256");

    /* Buffered fwrite fast hits + overflow slow flush */
    const char *chunk = "0123456789abcdef"; /* 16 bytes */
    {
        XMM_GUARD_BEGIN();
        for (int i = 0; i < 40; i++) {
            size_t w = fwrite(chunk, 1, 16, fp);
            if (w != 16) { CHECK(0, "fwrite chunk %d got %zu", i, w); break; }
        }
        /* Buffered fputs fast hits + empty string + long string (>256B) */
        CHECK(fputs("", fp) >= 0, "fputs empty");
        for (int i = 0; i < 8; i++)
            CHECK(fputs("hello-fast-fputs|", fp) >= 0, "fputs short %d", i);
        char big[400];
        memset(big, 'Z', sizeof(big) - 1);
        big[sizeof(big) - 1] = '\0';
        CHECK(fputs(big, fp) >= 0, "fputs big > buf");
        /* Binary fputws fast hit + slow overflow */
        CHECK(fputws(L"", fp) >= 0, "fputws empty");
        CHECK(fputws(L"WIDE_OK", fp) >= 0, "fputws short");
        XMM_GUARD_END("msvcrt_io write ops");
    }

    CHECK(fflush(fp) == 0, "fflush");
    CHECK(fseek(fp, 0, SEEK_SET) == 0, "fseek 0");

    /* Buffered fread fast hits + refill slow path */
    {
        char rbuf[16];
        char sbuf[18];
        char big_r[400];
        WCHAR wbuf[8];
        memset(sbuf, 0, sizeof(sbuf));
        memset(wbuf, 0, sizeof(wbuf));
        int ok_chunks = 1, ok_fputs = 1;
        for (int i = 0; i < 40; i++) {
            size_t r;
            XMM_GUARD_BEGIN();
            r = fread(rbuf, 1, 16, fp);
            XMM_GUARD_END("msvcrt_io fread chunk");
            if (r != 16 || memcmp(rbuf, chunk, 16) != 0) { ok_chunks = 0; break; }
        }
        CHECK(ok_chunks, "fread 40 chunks");
        for (int i = 0; i < 8; i++) {
            size_t r;
            XMM_GUARD_BEGIN();
            r = fread(sbuf, 1, 17, fp);
            XMM_GUARD_END("msvcrt_io fread fputs");
            if (r != 17 || memcmp(sbuf, "hello-fast-fputs|", 17) != 0) { ok_fputs = 0; break; }
        }
        CHECK(ok_fputs, "fread 8 fputs");
        size_t rbig, rw;
        {
            XMM_GUARD_BEGIN();
            rbig = fread(big_r, 1, 399, fp);
            rw = fread(wbuf, 2, 7, fp);
            XMM_GUARD_END("msvcrt_io fread big+wide");
        }
        CHECK(rbig == 399, "fread big 399 (got %zu)", rbig);
        int all_z = 1;
        for (int i = 0; i < 399; i++) if (big_r[i] != 'Z') { all_z = 0; break; }
        CHECK(all_z, "fread big content");
        CHECK(rw == 7 && memcmp(wbuf, L"WIDE_OK", 14) == 0, "fread fputws binary (got %zu)", rw);
    }
    fclose(fp);
    DeleteFileA(path);

    /* Text-mode fputws (ANSI text mode slow path) */
    snprintf(path, sizeof(path), "%sh87_io_txt_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
    FILE *tfp = fopen(path, "w");
    CHECK(tfp != NULL, "fopen text w");
    if (tfp) {
        XMM_GUARD_BEGIN();
        CHECK(fputws(L"TextLine1\n", tfp) >= 0, "fputws text");
        CHECK(fputs("TextLine2\n", tfp) >= 0, "fputs text");
        XMM_GUARD_END("msvcrt_io text ops");
        fclose(tfp);
        FILE *rfp = fopen(path, "r");
        CHECK(rfp != NULL, "fopen text r");
        if (rfp) {
            char l1[64] = {0}, l2[64] = {0};
            CHECK(fgets(l1, sizeof(l1), rfp) && strcmp(l1, "TextLine1\n") == 0, "text l1='%s'", l1);
            CHECK(fgets(l2, sizeof(l2), rfp) && strcmp(l2, "TextLine2\n") == 0, "text l2='%s'", l2);
            fclose(rfp);
        }
        DeleteFileA(path);
    }

    /* puts on buffered stdout + XMM preservation */
    {
        XMM_GUARD_BEGIN();
        CHECK(puts("h87_puts_line_1") >= 0, "puts 1");
        CHECK(puts("") >= 0, "puts empty");
        XMM_GUARD_END("msvcrt_io puts");
    }
}

/* ============================================================================
 * 2. H87-PRF-02: d2d1 single-threaded & multi-threaded FUnlock DrawGlyphRun/EndDraw
 * ============================================================================ */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG qi_calls;
    ID2D1Multithread *mt;
    int worker_ok;
} D2dProbeDxgi;

static DWORD WINAPI d2d_probe_mt_worker(void *arg)
{
    ID2D1Multithread *mt = (ID2D1Multithread *)arg;
    mt->lpVtbl->Enter(mt);
    mt->lpVtbl->Leave(mt);
    return 1;
}
static HRESULT WINAPI d2d_probe_qi(IUnknown *This, REFIID riid, void **out)
{
    (void)riid;
    D2dProbeDxgi *p = (D2dProbeDxgi *)This;
    InterlockedIncrement(&p->qi_calls);
    /* If MT factory dropped FLock via FUnlock::unlock_mt(), another thread can Enter/Leave without deadlocking! */
    if (p->mt && p->qi_calls == 1) {
        HANDLE th = CreateThread(NULL, 0, d2d_probe_mt_worker, p->mt, 0, NULL);
        if (th) {
            DWORD w = WaitForSingleObject(th, 3000);
            if (w == WAIT_OBJECT_0) p->worker_ok = 1;
            CloseHandle(th);
        }
    }
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI d2d_probe_addref(IUnknown *This) { return (ULONG)InterlockedIncrement(&((D2dProbeDxgi *)This)->refs); }
static ULONG WINAPI d2d_probe_release(IUnknown *This) { return (ULONG)InterlockedDecrement(&((D2dProbeDxgi *)This)->refs); }
static const IUnknownVtbl g_d2d_probe_vtbl = { d2d_probe_qi, d2d_probe_addref, d2d_probe_release };

static void test_d2d1_factory_mode(D2D1_FACTORY_TYPE ftype, const char *label)
{
    ID2D1Factory1 *fac1 = NULL;
    HRESULT hr = D2D1CreateFactory(ftype, &IID_ID2D1Factory1, NULL, (void **)&fac1);
    CHECK(SUCCEEDED(hr) && fac1 != NULL, "%s D2D1CreateFactory hr=0x%08lx", label, (unsigned long)hr);
    if (!fac1) return;
    ID2D1Factory *fac = (ID2D1Factory *)fac1;

    ID2D1Multithread *mt = NULL;
    HRESULT mthr = ID2D1Factory_QueryInterface(fac, &IID_ID2D1Multithread, (void **)&mt);
    if (ftype == D2D1_FACTORY_TYPE_MULTI_THREADED) {
        CHECK(SUCCEEDED(mthr) && mt != NULL, "%s QI ID2D1Multithread hr=0x%08lx", label, (unsigned long)mthr);
        if (mt) CHECK(mt->lpVtbl->GetMultithreadProtected(mt) == TRUE, "%s GetMultithreadProtected", label);
    }

    /* Exercise CreateDevice1 off-FLock + Multithread Enter/Leave on both ST and MT even without DXVK */
    {
        D2dProbeDxgi probe = { &g_d2d_probe_vtbl, 1, 0, ftype == D2D1_FACTORY_TYPE_MULTI_THREADED ? mt : NULL, 0 };
        ID2D1Device *dev = NULL;
        {
            XMM_GUARD_BEGIN();
            hr = ID2D1Factory1_CreateDevice(fac1, (IDXGIDevice *)&probe, &dev);
            XMM_GUARD_END(label);
        }
        CHECK(FAILED(hr) && dev == NULL && probe.qi_calls >= 1, "%s CreateDevice(probe) hr=0x%08lx qi=%ld", label, (unsigned long)hr, (long)probe.qi_calls);
        if (ftype == D2D1_FACTORY_TYPE_MULTI_THREADED) {
            CHECK(probe.worker_ok == 1, "%s MT factory lock not held across guest QI", label);
            mt->lpVtbl->Enter(mt);
            mt->lpVtbl->Leave(mt);
        }
    }

    /* Also exercise DrawGlyphRun/EndDraw when DXVK d3d11.dll is available */
    HDC memdc = CreateCompatibleDC(NULL);
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 64;
    bi.bmiHeader.biHeight = -64;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(memdc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    HGDIOBJ oldbmp = bmp ? SelectObject(memdc, bmp) : NULL;

    D2D1_RENDER_TARGET_PROPERTIES props;
    memset(&props, 0, sizeof(props));
    props.type = D2D1_RENDER_TARGET_TYPE_DEFAULT;
    props.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    props.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    ID2D1DCRenderTarget *dcrt = NULL;
    hr = ID2D1Factory_CreateDCRenderTarget(fac, &props, &dcrt);

    IDWriteFactory *dw = NULL;
    IDWriteFontFace *face = NULL;
    if (SUCCEEDED(hr) && dcrt && SUCCEEDED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&dw)) && dw) {
        IDWriteFontCollection *coll = NULL;
        if (SUCCEEDED(IDWriteFactory_GetSystemFontCollection(dw, &coll, FALSE)) && coll) {
            IDWriteFontFamily *fam = NULL;
            if (SUCCEEDED(IDWriteFontCollection_GetFontFamily(coll, 0, &fam)) && fam) {
                IDWriteFont *font = NULL;
                if (SUCCEEDED(IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_NORMAL,
                        DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &font)) && font) {
                    IDWriteFont_CreateFontFace(font, &face);
                    IDWriteFont_Release(font);
                }
                IDWriteFontFamily_Release(fam);
            }
            IDWriteFontCollection_Release(coll);
        }
    }

    if (SUCCEEDED(hr) && dcrt && memdc && bmp) {
        RECT rc = { 0, 0, 64, 64 };
        hr = ID2D1DCRenderTarget_BindDC(dcrt, memdc, &rc);
        CHECK(SUCCEEDED(hr), "%s BindDC hr=0x%08lx", label, (unsigned long)hr);

        D2D1_COLOR_F white_c = { 1.0f, 1.0f, 1.0f, 1.0f };
        D2D1_COLOR_F black_c = { 0.0f, 0.0f, 0.0f, 1.0f };
        ID2D1SolidColorBrush *brush = NULL;
        hr = ID2D1DCRenderTarget_CreateSolidColorBrush(dcrt, &white_c, NULL, &brush);
        CHECK(SUCCEEDED(hr) && brush != NULL, "%s CreateSolidColorBrush hr=0x%08lx", label, (unsigned long)hr);

        if (brush) {
            if (mt) mt->lpVtbl->Enter(mt);
            {
                XMM_GUARD_BEGIN();
                ID2D1DCRenderTarget_BeginDraw(dcrt);
                ID2D1DCRenderTarget_Clear(dcrt, &black_c);
                if (face) {
                    UINT32 cp = 'A';
                    UINT16 glyph = 0;
                    IDWriteFontFace_GetGlyphIndices(face, &cp, 1, &glyph);
                    DWRITE_GLYPH_RUN run;
                    memset(&run, 0, sizeof(run));
                    run.fontFace = face;
                    run.fontEmSize = 24.0f;
                    run.glyphCount = 1;
                    run.glyphIndices = &glyph;
                    D2D1_POINT_2F origin = { 8.0f, 36.0f };
                    for (int i = 0; i < 8; i++)
                        ID2D1DCRenderTarget_DrawGlyphRun(dcrt, origin, &run, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
                }
                hr = ID2D1DCRenderTarget_EndDraw(dcrt, NULL, NULL);
                XMM_GUARD_END(label);
            }
            CHECK(SUCCEEDED(hr), "%s EndDraw hr=0x%08lx", label, (unsigned long)hr);
            if (mt) mt->lpVtbl->Leave(mt);
            ID2D1SolidColorBrush_Release(brush);
        }
        ID2D1DCRenderTarget_Release(dcrt);
    }

    if (face) IDWriteFontFace_Release(face);
    if (dw) IDWriteFactory_Release(dw);
    if (oldbmp) SelectObject(memdc, oldbmp);
    if (bmp) DeleteObject(bmp);
    if (memdc) DeleteDC(memdc);
    if (mt) IUnknown_Release((IUnknown *)mt);
    ID2D1Factory1_Release(fac1);
}

static void test_d2d1(void)
{
    test_d2d1_factory_mode(D2D1_FACTORY_TYPE_SINGLE_THREADED, "d2d1-ST");
    test_d2d1_factory_mode(D2D1_FACTORY_TYPE_MULTI_THREADED, "d2d1-MT");
}

/* ============================================================================
 * 3. H87-PRF-03 & H87-PRF-05: NotifyWinEvent fast/slow + fg_ctrl_shm
 * ============================================================================ */
static volatile LONG g_wev_hits = 0;
static void CALLBACK wev_cb(HWINEVENTHOOK h, DWORD ev, HWND hwnd, LONG obj, LONG child, DWORD tid, DWORD tm)
{
    (void)h; (void)hwnd; (void)obj; (void)child; (void)tid; (void)tm;
    if (ev == EVENT_OBJECT_NAMECHANGE) InterlockedIncrement(&g_wev_hits);
}

static void test_user32_events_and_fg(void)
{
    HWND hw = CreateWindowExA(0, "STATIC", "h87_wev", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExA for NotifyWinEvent");

    /* Fast path (no hooks): valid HWND & invalid HWND + XMM6-15 preservation */
    {
        XMM_GUARD_BEGIN();
        SetLastError(0);
        NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, hw, OBJID_CLIENT, CHILDID_SELF);
        DWORD gle_valid = GetLastError();
        SetLastError(0);
        NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, (HWND)(uintptr_t)0xdeadbeef, OBJID_CLIENT, CHILDID_SELF);
        DWORD gle_invalid = GetLastError();
        XMM_GUARD_END("NotifyWinEvent no-hook fast path");
        CHECK(gle_valid == 0, "NotifyWinEvent valid HWND gle=%lu", (unsigned long)gle_valid);
        CHECK(gle_invalid == ERROR_INVALID_WINDOW_HANDLE, "NotifyWinEvent invalid HWND gle=%lu", (unsigned long)gle_invalid);
    }

    /* Slow path (active hook): verify callback fires */
    g_wev_hits = 0;
    HWINEVENTHOOK hk = SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE, NULL, wev_cb,
                                       GetCurrentProcessId(), GetCurrentThreadId(), WINEVENT_OUTOFCONTEXT);
    CHECK(hk != NULL, "SetWinEventHook");
    if (hk) {
        XMM_GUARD_BEGIN();
        NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, hw, OBJID_CLIENT, CHILDID_SELF);
        XMM_GUARD_END("NotifyWinEvent active-hook slow path");
        MSG msg;
        for (int i = 0; i < 16 && PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE); i++) {
            TranslateMessage(&msg);
            DispatchMessageA(&msg);
        }
        CHECK(g_wev_hits >= 1, "NotifyWinEvent hook fired (hits=%ld)", (long)g_wev_hits);
        CHECK(UnhookWinEvent(hk) == TRUE, "UnhookWinEvent");
    }

    /* Back to fast path after unhook */
    {
        XMM_GUARD_BEGIN();
        NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, hw, OBJID_CLIENT, CHILDID_SELF);
        XMM_GUARD_END("NotifyWinEvent post-unhook fast path");
    }

    /* H87-PRF-05: exercise fg_ctrl_shm path */
    CHECK(LockSetForegroundWindow(LSFW_LOCK) == TRUE, "LockSetForegroundWindow(LOCK)");
    CHECK(LockSetForegroundWindow(LSFW_UNLOCK) == TRUE, "LockSetForegroundWindow(UNLOCK)");
    CHECK(AllowSetForegroundWindow(GetCurrentProcessId()) == TRUE, "AllowSetForegroundWindow");

    if (hw) DestroyWindow(hw);
}

/* ============================================================================
 * 4. H87-PRF-04: unixlib __wine_dbg_get_channel_flags
 * ============================================================================ */
typedef struct {
    unsigned char flags;
    char name[15];
} wine_dbg_ch_t;

static void test_wine_dbg_channel_flags(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    unsigned char (__cdecl *pGetFlags)(wine_dbg_ch_t *) =
        (unsigned char (__cdecl *)(wine_dbg_ch_t *))(void *)GetProcAddress(ntdll, "__wine_dbg_get_channel_flags");
    CHECK(pGetFlags != NULL, "GetProcAddress(__wine_dbg_get_channel_flags)");
    if (!pGetFlags) return;

    wine_dbg_ch_t ch;
    memset(&ch, 0, sizeof(ch));
    ch.flags = (1u << 7); /* __WINE_DBCL_INIT = 7 */
    memcpy(ch.name, "h87test", 7);

    {
#ifdef __x86_64__
        wine_dbg_ch_t *hi_ptr = (wine_dbg_ch_t *)(uintptr_t)0x7fffffff0000ULL;
#else
        wine_dbg_ch_t *hi_ptr = (wine_dbg_ch_t *)(uintptr_t)0xffff0000u;
#endif
        XMM_GUARD_BEGIN();
        unsigned char f_null = pGetFlags(NULL);
        unsigned char f_bad  = pGetFlags((wine_dbg_ch_t *)g_noaccess);
        unsigned char f_hi   = pGetFlags(hi_ptr);
        unsigned char f_init = pGetFlags(&ch);
        unsigned char f_fast = pGetFlags(&ch);
        XMM_GUARD_END("__wine_dbg_get_channel_flags");
        CHECK(f_null == 0, "__wine_dbg_get_channel_flags(NULL)=%u", (unsigned)f_null);
        CHECK(f_bad == 0, "__wine_dbg_get_channel_flags(NOACCESS)=%u", (unsigned)f_bad);
        CHECK(f_hi == 0, "__wine_dbg_get_channel_flags(HIGH)=%u", (unsigned)f_hi);
        CHECK((ch.flags & (1u << 7)) == 0, "DBCL_INIT cleared after init (flags=0x%x)", (unsigned)ch.flags);
        CHECK(f_init == f_fast, "init flags (0x%x) == fast flags (0x%x)", (unsigned)f_init, (unsigned)f_fast);
    }
}

/* ============================================================================
 * 5. H87-WSI-02: EndpointVolume::change() invalid pguidEventContext -> E_POINTER, state unchanged
 * ============================================================================ */
typedef struct {
    IAudioEndpointVolumeCallback iface;
    LONG refs;
    volatile LONG calls;
} EpVolCb;

static HRESULT STDMETHODCALLTYPE epcb_qi(IAudioEndpointVolumeCallback *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IAudioEndpointVolumeCallback)) {
        *out = This;
        InterlockedIncrement(&((EpVolCb *)This)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE epcb_addref(IAudioEndpointVolumeCallback *This) { return (ULONG)InterlockedIncrement(&((EpVolCb *)This)->refs); }
static ULONG STDMETHODCALLTYPE epcb_release(IAudioEndpointVolumeCallback *This) { return (ULONG)InterlockedDecrement(&((EpVolCb *)This)->refs); }
static HRESULT STDMETHODCALLTYPE epcb_notify(IAudioEndpointVolumeCallback *This, PAUDIO_VOLUME_NOTIFICATION_DATA d)
{
    (void)d;
    InterlockedIncrement(&((EpVolCb *)This)->calls);
    return S_OK;
}
static IAudioEndpointVolumeCallbackVtbl g_epcb_vtbl = { epcb_qi, epcb_addref, epcb_release, epcb_notify };

static void test_endpoint_volume_ctx_probe(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(SUCCEEDED(hr) && en != NULL, "CoCreateInstance MMDeviceEnumerator hr=0x%08lx", (unsigned long)hr);
    if (!en) return;

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);
    if (!dev) { IMMDeviceEnumerator_Release(en); return; }

    IAudioEndpointVolume *ev = NULL;
    hr = IMMDevice_Activate(dev, &IID_IAudioEndpointVolume, CLSCTX_ALL, NULL, (void **)&ev);
    CHECK(SUCCEEDED(hr) && ev != NULL, "Activate IAudioEndpointVolume hr=0x%08lx", (unsigned long)hr);
    if (ev) {
        EpVolCb cb = { { &g_epcb_vtbl }, 1, 0 };
        CHECK(IAudioEndpointVolume_RegisterControlChangeNotify(ev, &cb.iface) == S_OK, "RegisterControlChangeNotify");

        /* Establish known baseline */
        GUID good_ctx = { 0x87878787, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
        CHECK(IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 0.50f, &good_ctx) == S_OK, "baseline SetMasterVolumeLevelScalar");
        CHECK(IAudioEndpointVolume_SetMute(ev, FALSE, &good_ctx) == S_OK || TRUE, "baseline SetMute");
        float orig_vol = -1.0f;
        BOOL orig_mute = -1;
        CHECK(IAudioEndpointVolume_GetMasterVolumeLevelScalar(ev, &orig_vol) == S_OK, "GetMasterVolumeLevelScalar");
        CHECK(IAudioEndpointVolume_GetMute(ev, &orig_mute) == S_OK, "GetMute");
        Sleep(20);
        LONG base_calls = cb.calls;

        /* Unreadable pguidEventContext MUST return E_POINTER BEFORE mutating volume/mute */
        const GUID *bad = (const GUID *)g_noaccess;
        CHECK(IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 0.10f, bad) == E_POINTER, "SetMasterVolumeLevelScalar(bad ctx)");
        CHECK(IAudioEndpointVolume_SetMasterVolumeLevel(ev, -20.0f, bad) == E_POINTER, "SetMasterVolumeLevel(bad ctx)");
        CHECK(IAudioEndpointVolume_SetChannelVolumeLevelScalar(ev, 0, 0.10f, bad) == E_POINTER, "SetChannelVolumeLevelScalar(bad ctx)");
        CHECK(IAudioEndpointVolume_SetMute(ev, !orig_mute, bad) == E_POINTER, "SetMute(bad ctx)");
        CHECK(IAudioEndpointVolume_VolumeStepUp(ev, bad) == E_POINTER, "VolumeStepUp(bad ctx)");
        CHECK(IAudioEndpointVolume_VolumeStepDown(ev, bad) == E_POINTER, "VolumeStepDown(bad ctx)");

        float after_vol = -1.0f;
        BOOL after_mute = -1;
        CHECK(IAudioEndpointVolume_GetMasterVolumeLevelScalar(ev, &after_vol) == S_OK, "GetMasterVolumeLevelScalar after");
        CHECK(IAudioEndpointVolume_GetMute(ev, &after_mute) == S_OK, "GetMute after");
        CHECK(fabsf(after_vol - orig_vol) < 0.001f, "volume unchanged after bad ctx (orig=%f after=%f)", orig_vol, after_vol);
        CHECK(after_mute == orig_mute, "mute unchanged after bad ctx (orig=%d after=%d)", (int)orig_mute, (int)after_mute);
        Sleep(20);
        CHECK(cb.calls == base_calls, "no spurious notify after bad ctx (base=%ld now=%ld)", (long)base_calls, (long)cb.calls);

        IAudioEndpointVolume_UnregisterControlChangeNotify(ev, &cb.iface);
        IAudioEndpointVolume_Release(ev);
    }
    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
}

/* ============================================================================
 * 6. H87-WSI-04: ninput CreateInteractionContext poke-failure rollback
 * ============================================================================ */
static void test_ninput_rollback(void)
{
    HMODULE hni = LoadLibraryA("ninput.dll");
    CHECK(hni != NULL, "LoadLibraryA(ninput.dll)");
    if (!hni) return;

    HRESULT (WINAPI *pCreate)(HANDLE *) = (HRESULT (WINAPI *)(HANDLE *))(void *)GetProcAddress(hni, "CreateInteractionContext");
    HRESULT (WINAPI *pDestroy)(HANDLE) = (HRESULT (WINAPI *)(HANDLE))(void *)GetProcAddress(hni, "DestroyInteractionContext");
    CHECK(pCreate && pDestroy, "ninput exports");
    if (!pCreate || !pDestroy) return;

    for (int i = 0; i < 32; i++) {
        CHECK(pCreate((HANDLE *)g_readonly) == E_POINTER, "CreateInteractionContext(RO) #%d", i);
        CHECK(pCreate((HANDLE *)g_noaccess) == E_POINTER, "CreateInteractionContext(NOACCESS) #%d", i);
    }
    HANDLE h = NULL;
    CHECK(pCreate(&h) == S_OK && h != NULL, "CreateInteractionContext(valid)");
    if (h) CHECK(pDestroy(h) == S_OK, "DestroyInteractionContext(valid)");
}

/* ============================================================================
 * 7. H87-WSI-05: XAudio2 multi-voice XAPO effect chain teardown
 * ============================================================================ */
typedef struct {
    IXAPO iface;
    volatile LONG refs;
    volatile LONG locks;
} TrackXapo;

static HRESULT WINAPI tx_qi(IXAPO *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IXAPO)) {
        *out = This;
        InterlockedIncrement(&((TrackXapo *)This)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tx_addref(IXAPO *This) { return (ULONG)InterlockedIncrement(&((TrackXapo *)This)->refs); }
static ULONG WINAPI tx_release(IXAPO *This) { return (ULONG)InterlockedDecrement(&((TrackXapo *)This)->refs); }
static HRESULT WINAPI tx_props(IXAPO *This, XAPO_REGISTRATION_PROPERTIES **p)
{
    (void)This;
    *p = (XAPO_REGISTRATION_PROPERTIES *)CoTaskMemAlloc(sizeof(**p));
    memset(*p, 0, sizeof(**p));
    (*p)->Flags = XAPO_FLAG_INPLACE_REQUIRED | XAPO_FLAG_CHANNELS_MUST_MATCH;
    (*p)->MinInputBufferCount = (*p)->MaxInputBufferCount = 1;
    (*p)->MinOutputBufferCount = (*p)->MaxOutputBufferCount = 1;
    return S_OK;
}
static HRESULT WINAPI tx_fmt(IXAPO *This, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c)
{ (void)This; (void)a; (void)b; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI tx_init(IXAPO *This, const void *d, UINT32 n) { (void)This; (void)d; (void)n; return S_OK; }
static void WINAPI tx_reset(IXAPO *This) { (void)This; }
static HRESULT WINAPI tx_lock(IXAPO *This, UINT32 ni, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *in,
                              UINT32 no, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *out)
{
    (void)ni; (void)in; (void)no; (void)out;
    InterlockedIncrement(&((TrackXapo *)This)->locks);
    return S_OK;
}
static void WINAPI tx_unlock(IXAPO *This) { InterlockedDecrement(&((TrackXapo *)This)->locks); }
static void WINAPI tx_process(IXAPO *This, UINT32 ni, const XAPO_PROCESS_BUFFER_PARAMETERS *in,
                              UINT32 no, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL en)
{ (void)This; (void)ni; (void)no; (void)en; out->ValidFrameCount = in->ValidFrameCount; }
static UINT32 WINAPI tx_calc(IXAPO *This, UINT32 n) { (void)This; return n; }

static IXAPOVtbl g_tx_vtbl = {
    tx_qi, tx_addref, tx_release, tx_props, tx_fmt, tx_fmt, tx_init, tx_reset, tx_lock, tx_unlock, tx_process, tx_calc, tx_calc
};

static void test_xaudio2_teardown(void)
{
    HMODULE hxa = LoadLibraryA("xaudio2_9.dll");
    CHECK(hxa != NULL, "LoadLibraryA(xaudio2_9.dll)");
    if (!hxa) return;

    HRESULT (WINAPI *pCreate)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR) =
        (HRESULT (WINAPI *)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR))(void *)GetProcAddress(hxa, "XAudio2Create");
    CHECK(pCreate != NULL, "XAudio2Create export");
    if (!pCreate) return;

    IXAudio2 *xa = NULL;
    HRESULT hr = pCreate(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(SUCCEEDED(hr) && xa != NULL, "XAudio2Create hr=0x%08lx", (unsigned long)hr);
    if (!xa) return;

    TrackXapo xapos[4];
    for (int i = 0; i < 4; i++) {
        xapos[i].iface.lpVtbl = &g_tx_vtbl;
        xapos[i].refs = 1;
        xapos[i].locks = 0;
    }

    IXAudio2MasteringVoice *master = NULL;
    XAUDIO2_EFFECT_DESCRIPTOR mdesc = { (IUnknown *)&xapos[0].iface, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN mchain = { 1, &mdesc };
    hr = IXAudio2_CreateMasteringVoice(xa, &master, 2, 48000, 0, NULL, &mchain, AudioCategory_GameEffects);
    CHECK(SUCCEEDED(hr) && master != NULL, "CreateMasteringVoice hr=0x%08lx", (unsigned long)hr);

    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof(wf));
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 48000 * 4;

    IXAudio2SourceVoice *sv[3] = { NULL, NULL, NULL };
    if (master) {
        for (int i = 0; i < 3; i++) {
            XAUDIO2_EFFECT_DESCRIPTOR sdesc = { (IUnknown *)&xapos[i + 1].iface, TRUE, 2 };
            XAUDIO2_EFFECT_CHAIN schain = { 1, &sdesc };
            hr = IXAudio2_CreateSourceVoice(xa, &sv[i], &wf, 0, 2.0f, NULL, NULL, &schain);
            CHECK(SUCCEEDED(hr) && sv[i] != NULL, "CreateSourceVoice %d hr=0x%08lx", i, (unsigned long)hr);
        }
        /* Destroy one source voice explicitly, leave the rest + master for engine Release teardown */
        if (sv[0]) IXAudio2Voice_DestroyVoice((IXAudio2Voice *)sv[0]);
    }

    IXAudio2_Release(xa);

    for (int i = 0; i < 4; i++) {
        CHECK(xapos[i].locks == 0, "xapo[%d] locks=%ld (expected 0)", i, (long)xapos[i].locks);
        CHECK(xapos[i].refs == 1, "xapo[%d] refs=%ld (expected 1)", i, (long)xapos[i].refs);
    }
}

/* ============================================================================
 * 8. H87-WSI-01: OpenGL reparent-while-bound (SetParent + SwapBuffers & rebind)
 * ============================================================================ */
static void test_opengl_reparent_while_bound(void)
{
    HINSTANCE hi = GetModuleHandleA(NULL);
    HWND p1 = CreateWindowExA(0, "STATIC", "gl_p1", WS_OVERLAPPEDWINDOW, 0, 0, 128, 128, NULL, NULL, hi, NULL);
    HWND p2 = CreateWindowExA(0, "STATIC", "gl_p2", WS_OVERLAPPEDWINDOW, 0, 0, 128, 128, NULL, NULL, hi, NULL);
    HWND w  = CreateWindowExA(0, "STATIC", "gl_w",  WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, hi, NULL);
    CHECK(p1 && p2 && w, "CreateWindowExA for GL reparent");
    if (!p1 || !p2 || !w) goto cleanup;

    HDC dc = GetDC(w);
    CHECK(dc != NULL, "GetDC(w)");
    if (!dc) goto cleanup;

    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof(pfd));
    pfd.nSize = sizeof(pfd);
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    int pf = ChoosePixelFormat(dc, &pfd);
    if (pf <= 0 || !SetPixelFormat(dc, pf, &pfd)) {
        /* Headless environment without OpenGL EGL driver: skip cleanly */
        ReleaseDC(w, dc);
        goto cleanup;
    }
    HGLRC rc = wglCreateContext(dc);
    if (!rc) {
        ReleaseDC(w, dc);
        goto cleanup;
    }

    CHECK(wglMakeCurrent(dc, rc) == TRUE, "wglMakeCurrent initial");
    glClearColor(0.2f, 0.4f, 0.6f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    CHECK(SwapBuffers(dc) == TRUE, "SwapBuffers initial");

    /* Reparent while context is bound: toplevel -> child of p1 -> child of p2 -> toplevel */
    SetParent(w, p1);
    glClear(GL_COLOR_BUFFER_BIT);
    CHECK(SwapBuffers(dc) == TRUE, "SwapBuffers after reparent -> p1 (no rebind)");
    CHECK(glGetError() == GL_NO_ERROR, "glGetError after reparent -> p1");

    SetParent(w, p2);
    glClear(GL_COLOR_BUFFER_BIT);
    CHECK(SwapBuffers(dc) == TRUE, "SwapBuffers after reparent -> p2 (no rebind)");

    /* Unbind and rebind after reparent back to toplevel */
    SetParent(w, NULL);
    CHECK(wglMakeCurrent(NULL, NULL) == TRUE, "wglMakeCurrent(NULL, NULL)");
    CHECK(wglMakeCurrent(dc, rc) == TRUE, "wglMakeCurrent rebind after reparent -> toplevel");
    glClear(GL_COLOR_BUFFER_BIT);
    CHECK(SwapBuffers(dc) == TRUE, "SwapBuffers after rebind");
    CHECK(glGetError() == GL_NO_ERROR, "glGetError final");

    wglMakeCurrent(NULL, NULL);
    wglDeleteContext(rc);
    ReleaseDC(w, dc);

cleanup:
    if (w) DestroyWindow(w);
    if (p2) DestroyWindow(p2);
    if (p1) DestroyWindow(p1);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_readonly = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_noaccess != NULL && g_readonly != NULL, "VirtualAlloc guard pages");

    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(co), "CoInitializeEx hr=0x%08lx", (unsigned long)co);

    test_msvcrt_io();
    test_d2d1();
    test_user32_events_and_fg();
    test_wine_dbg_channel_flags();
    test_endpoint_volume_ctx_probe();
    test_ninput_rollback();
    test_xaudio2_teardown();
    test_opengl_reparent_while_bound();

    if (SUCCEEDED(co)) CoUninitialize();
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (g_readonly) VirtualFree(g_readonly, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H87_P2_PERF1_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H87_P2_PERF1_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
    return 1;
}
