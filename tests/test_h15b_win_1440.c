/*
 * Regression test for Hunt-15 P1B Windowing/GDI/GL/D3D10/DComp/DDraw findings:
 *   H15B-1  (user32_msg.cpp):     tt_PeekMessageW fast path omits QS_SENDMESSAGE_
 *   H15B-4  (user32_events.cpp):  atomic drag_capture published before tt_wl_begin_grab
 *   H15B-5  (opengl.cpp):         tt_wglShareLists retry path leaks b->owner = me
 *   H15B-6  (d3d10.cpp):          ID3D10EffectTechnique::ComputeStateBlockMask pass accumulation & NULL check
 *   H15B-10 (gdi_region.cpp):     Win11 CS_CLASSDC GetDCEx preserves HRGN on switch (wave_890 parity); cache DC deletes it
 *   H15B-11 (dcomp.cpp):          SwapChain::SetMaximumFrameLatency permit leak on decrease + CheckColorSpaceSupport lock
 *   H15B-12 (ddraw.cpp):          Win11 SetSurfaceDesc accepts positive 4B-aligned lPitch (wave_996/wave_1308 parity) & bounds-checks Blt
 *   H15B-13 (gdi_opm_icm_dpi.cpp): ClearBrushAttributes / ClearBitmapAttributes on sys_brushes / builtin stock
 *   H15B-14 (gdi_region.cpp):     CreateEllipticRgn/CreateRoundRectRgn/CreatePolyPolygonRgn gdi_region_from_spans OOM
 *   H15B-15 (user32_display.cpp): QueryDisplayConfig hSyncFreq 32-bit pixelRate truncation
 *   H15B-16 (gdi_opm_icm_dpi.cpp): g_spool_dc_map stale HDC ABA after DeleteDC
 *   H15B-17 (gdi.cpp):            lut16 NULL check + expand16 fallback on OOM
 *   Tier3-9 (opengl.cpp):         wglWineExportDmaBufWINE preserves padding bytes 12..15 under DRI=1
 *   SIB-H15-8 (dcomp.cpp):        install_factory_hook tt_code_callable + tt::AppCall + GuestScratch
 *   SIB-H15P5-12 (dcomp.cpp):     snapshot() IEEE-754 identity compare (-0.0f vs +0.0f)
 *   SIB-H15P4-14 (gdi_opm_icm_dpi.cpp): GetCurrentDpiInfo GuestScratch for clamped DPI exports on non-LAA i386
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <d3d10_1.h>
#include <d3d10effect.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails = 0;
static const char *volatile g_step = "init";

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d %s]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, g_step, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#define VT(o) (*(void ***)(o))

/* =========================================================================
 * H15B-1: tt_PeekMessageW fast path must check QS_SENDMESSAGE_
 * ========================================================================= */
static HWND g_h15b1_winA = NULL, g_h15b1_winB = NULL;
static HANDLE g_h15b1_ready = NULL, g_h15b1_stop = NULL;
static volatile LONG g_h15b1_a_got = 0;

static LRESULT CALLBACK h15b1_procA(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 2) {
        InterlockedIncrement(&g_h15b1_a_got);
        return 77;
    }
    return DefWindowProcW(h, m, w, l);
}

static LRESULT CALLBACK h15b1_procB(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 1) {
        /* Cross-thread send back to Thread A while Thread A is blocked in SendMessageW:
         * Thread A dispatches via process_sent(mq) (draining mq->sent to NULL) while leaving
         * QS_SENDMESSAGE_ set in mq->changed! */
        return SendMessageW(g_h15b1_winA, WM_APP + 2, 0, 0);
    }
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI h15b1_threadB(void *arg)
{
    (void)arg;
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = h15b1_procB;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15B1_B";
    RegisterClassW(&wc);
    g_h15b1_winB = CreateWindowExW(0, L"H15B1_B", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    SetEvent(g_h15b1_ready);
    MSG msg;
    while (WaitForSingleObject(g_h15b1_stop, 0) != WAIT_OBJECT_0) {
        DWORD wr = MsgWaitForMultipleObjects(1, &g_h15b1_stop, FALSE, 200, QS_ALLINPUT);
        if (wr == WAIT_OBJECT_0) break;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    if (g_h15b1_winB) DestroyWindow(g_h15b1_winB);
    return 0;
}

static void test_h15b1_peek_sendmessage(void)
{
    g_step = "H15B-1";
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = h15b1_procA;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15B1_A";
    RegisterClassW(&wc);
    g_h15b1_winA = CreateWindowExW(0, L"H15B1_A", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    g_h15b1_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_h15b1_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(g_h15b1_winA && g_h15b1_ready && g_h15b1_stop, "H15B-1 setup");
    if (!g_h15b1_winA || !g_h15b1_ready || !g_h15b1_stop) return;

    HANDLE th = CreateThread(NULL, 0, h15b1_threadB, NULL, 0, NULL);
    CHECK(th != NULL, "H15B-1 CreateThread");
    if (th) {
        WaitForSingleObject(g_h15b1_ready, 2000);
        CHECK(g_h15b1_winB != NULL, "H15B-1 winB");
        /* Drain any initial queue state on Thread A */
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {}
        GetQueueStatus(QS_ALLINPUT);

        LRESULT lr = SendMessageW(g_h15b1_winB, WM_APP + 1, 0, 0);
        CHECK(lr == 77 && g_h15b1_a_got == 1, "H15B-1 round-trip lr=%ld got=%ld", (long)lr, (long)g_h15b1_a_got);

        /* Now q->sent == NULL, while QS_SENDMESSAGE_ is set in q->changed.
         * PeekMessageW with PM_QS_POSTMESSAGE must NOT skip clearing QS_SENDMESSAGE_! */
        BOOL got = PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE | PM_QS_POSTMESSAGE);
        CHECK(!got, "H15B-1 PeekMessageW(PM_QS_POSTMESSAGE) should be FALSE");
        DWORD qs = GetQueueStatus(QS_SENDMESSAGE);
        CHECK(LOWORD(qs) == 0, "H15B-1 stale QS_SENDMESSAGE remained in q->changed (qs=0x%08lx)", (unsigned long)qs);

        /* Repeat round-trip and directly verify MsgWaitForMultipleObjects does not spin immediately */
        lr = SendMessageW(g_h15b1_winB, WM_APP + 1, 0, 0);
        CHECK(lr == 77, "H15B-1 second round-trip");
        PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE | PM_QS_POSTMESSAGE);
        DWORD mw = MsgWaitForMultipleObjects(0, NULL, FALSE, 25, QS_ALLINPUT);
        CHECK(mw == WAIT_TIMEOUT, "H15B-1 MsgWaitForMultipleObjects spun instead of timing out (mw=%lu)", (unsigned long)mw);

        SetEvent(g_h15b1_stop);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
    }
    DestroyWindow(g_h15b1_winA);
    CloseHandle(g_h15b1_ready);
    CloseHandle(g_h15b1_stop);
}

/* =========================================================================
 * H15B-6: ID3D10EffectTechnique::ComputeStateBlockMask
 * ========================================================================= */
static void wr32_le(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v & 0xffu);
    p[1] = (unsigned char)((v >> 8) & 0xffu);
    p[2] = (unsigned char)((v >> 16) & 0xffu);
    p[3] = (unsigned char)((v >> 24) & 0xffu);
}
static uint32_t rd32_le(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void dxbc_md5(const unsigned char *d, size_t n, uint32_t out[4])
{
    static const uint32_t K[64] = {
        0xd76aa478u,0xe8c7b756u,0x242070dbu,0xc1bdceeeu,0xf57c0fafu,0x4787c62au,0xa8304613u,0xfd469501u,
        0x698098d8u,0x8b44f7afu,0xffff5bb1u,0x895cd7beu,0x6b901122u,0xfd987193u,0xa679438eu,0x49b40821u,
        0xf61e2562u,0xc040b340u,0x265e5a51u,0xe9b6c7aau,0xd62f105du,0x02441453u,0xd8a1e681u,0xe7d3fbc8u,
        0x21e1cde6u,0xc33707d6u,0xf4d50d87u,0x455a14edu,0xa9e3e905u,0xfcefa3f8u,0x676f02d9u,0x8d2a4c8au,
        0xfffa3942u,0x8771f681u,0x6d9d6122u,0xfde5380cu,0xa4beea44u,0x4bdecfa9u,0xf6bb4b60u,0xbebfbc70u,
        0x289b7ec6u,0xeaa127fau,0xd4ef3085u,0x04881d05u,0xd9d4d039u,0xe6db99e5u,0x1fa27cf8u,0xc4ac5665u,
        0xf4292244u,0x432aff97u,0xab9423a7u,0xfc93a039u,0x655b59c3u,0x8f0ccc92u,0xffeff47du,0x85845dd1u,
        0x6fa87e4fu,0xfe2ce6e0u,0xa3014314u,0x4e0811a1u,0xf7537e82u,0xbd3af235u,0x2ad7d2bbu,0xeb86d391u
    };
    static const unsigned char R[16] = { 7,12,17,22, 5,9,14,20, 4,11,16,23, 6,10,15,21 };
    uint32_t s[4] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u };
    const unsigned char *p = d + 20;
    size_t len = n - 20, full = len & ~(size_t)63, left = len - full;
    for (size_t off = 0; off < full; off += 64) {
        uint32_t x[16], a = s[0], b = s[1], c = s[2], e = s[3];
        for (int i = 0; i < 16; i++) x[i] = rd32_le(p + off + 4 * i);
        for (int i = 0; i < 64; i++) {
            uint32_t f, g;
            if (i < 16) { f = (b & c) | (~b & e); g = (uint32_t)i; }
            else if (i < 32) { f = (e & b) | (~e & c); g = (5u * (uint32_t)i + 1u) & 15u; }
            else if (i < 48) { f = b ^ c ^ e; g = (3u * (uint32_t)i + 5u) & 15u; }
            else { f = c ^ (b | ~e); g = (7u * (uint32_t)i) & 15u; }
            f += a + K[i] + x[g];
            unsigned r = R[(i >> 4) * 4 + (i & 3)];
            a = e; e = c; c = b; b += (f << r) | (f >> (32 - r));
        }
        s[0] += a; s[1] += b; s[2] += c; s[3] += e;
    }
    uint32_t bits = (uint32_t)(len * 8u);
    unsigned char blk[64];
    memset(blk, 0, sizeof blk);
    int passes = 1;
    if (left >= 56) { memcpy(blk, p + full, left); blk[left] = 0x80; passes = 2; }
    else { wr32_le(blk, bits); memcpy(blk + 4, p + full, left); blk[4 + left] = 0x80; wr32_le(blk + 60, (bits >> 2) | 1u); }
    for (int pass = 0; pass < passes; pass++) {
        if (pass == 1) { memset(blk, 0, sizeof blk); wr32_le(blk, bits); wr32_le(blk + 60, (bits >> 2) | 1u); }
        uint32_t x[16], a = s[0], b = s[1], c = s[2], e = s[3];
        for (int i = 0; i < 16; i++) x[i] = rd32_le(blk + 4 * i);
        for (int i = 0; i < 64; i++) {
            uint32_t f, g;
            if (i < 16) { f = (b & c) | (~b & e); g = (uint32_t)i; }
            else if (i < 32) { f = (e & b) | (~e & c); g = (5u * (uint32_t)i + 1u) & 15u; }
            else if (i < 48) { f = b ^ c ^ e; g = (3u * (uint32_t)i + 5u) & 15u; }
            else { f = c ^ (b | ~e); g = (7u * (uint32_t)i) & 15u; }
            f += a + K[i] + x[g];
            unsigned r = R[(i >> 4) * 4 + (i & 3)];
            a = e; e = c; c = b; b += (f << r) | (f >> (32 - r));
        }
        s[0] += a; s[1] += b; s[2] += c; s[3] += e;
    }
    for (int i = 0; i < 4; i++) out[i] = s[i];
}

typedef struct { unsigned char buf[4096]; UINT len; } FxBuf;
static void fxb_bytes(FxBuf *b, const void *p, UINT n) { memcpy(b->buf + b->len, p, n); b->len += n; }
static void fxb_u32(FxBuf *b, UINT v) { unsigned char t[4]; wr32_le(t, v); fxb_bytes(b, t, 4); }
static UINT fxb_str(FxBuf *b, const char *s)
{
    UINT off = b->len, n = (UINT)strlen(s) + 1;
    fxb_bytes(b, s, n);
    while (b->len & 3u) b->buf[b->len++] = 0;
    return off;
}

typedef struct { void **vtbl; LONG refs; } MockD3D10Obj;
static void *g_d10_obj_vtbl[4], *g_d10_dev_vtbl[102];
static HRESULT WINAPI d10_qi(void *o, REFIID r, void **p) { (void)o; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI d10_ar(void *o) { return (ULONG)InterlockedIncrement(&((MockD3D10Obj *)o)->refs); }
static ULONG WINAPI d10_rl(void *o) { return (ULONG)InterlockedDecrement(&((MockD3D10Obj *)o)->refs); }
static void WINAPI d10_noop(void *o) { (void)o; }
static MockD3D10Obj g_d10_bs = { g_d10_obj_vtbl, 1 }, g_d10_rs = { g_d10_obj_vtbl, 1 };
static HRESULT WINAPI d10_create_bs(void *d, const void *desc, void **out) { (void)d; (void)desc; g_d10_bs.refs++; *out = &g_d10_bs; return S_OK; }
static HRESULT WINAPI d10_create_rs(void *d, const void *desc, void **out) { (void)d; (void)desc; g_d10_rs.refs++; *out = &g_d10_rs; return S_OK; }

static size_t build_2pass_fx10(unsigned char *out)
{
    FxBuf u = {{0}, 0}, s = {{0}, 0}, fx10 = {{0}, 0};
    fxb_u32(&u, 0);
    UINT n_bs = fxb_str(&u, "BlendState"), n_bs0 = fxb_str(&u, "bs0");
    UINT n_rs = fxb_str(&u, "RasterizerState"), n_rs0 = fxb_str(&u, "rs0");
    UINT n_t0 = fxb_str(&u, "t0"), n_p0 = fxb_str(&u, "p0"), n_p1 = fxb_str(&u, "p1");

    UINT ty_bs = u.len;
    fxb_u32(&u, n_bs); fxb_u32(&u, 2); fxb_u32(&u, 0); fxb_u32(&u, 0); fxb_u32(&u, 0); fxb_u32(&u, 0); fxb_u32(&u, 2);
    UINT ty_rs = u.len;
    fxb_u32(&u, n_rs); fxb_u32(&u, 2); fxb_u32(&u, 0); fxb_u32(&u, 0); fxb_u32(&u, 0); fxb_u32(&u, 0); fxb_u32(&u, 1);

    /* Global objects: bs0, rs0 (0 assignments, 0 annotations each) */
    fxb_u32(&s, n_bs0); fxb_u32(&s, ty_bs); fxb_u32(&s, 0); fxb_u32(&s, 0xffffffffu); fxb_u32(&s, 0); fxb_u32(&s, 0);
    fxb_u32(&s, n_rs0); fxb_u32(&s, ty_rs); fxb_u32(&s, 0); fxb_u32(&s, 0xffffffffu); fxb_u32(&s, 0); fxb_u32(&s, 0);

    /* Technique t0: 2 passes (p0 sets BlendState prop=2, p1 sets RasterizerState prop=0) */
    fxb_u32(&s, n_t0); fxb_u32(&s, 2); fxb_u32(&s, 0);
    fxb_u32(&s, n_p0); fxb_u32(&s, 1); fxb_u32(&s, 0);
    fxb_u32(&s, 2); fxb_u32(&s, 0); fxb_u32(&s, 2); fxb_u32(&s, n_bs0);
    fxb_u32(&s, n_p1); fxb_u32(&s, 1); fxb_u32(&s, 0);
    fxb_u32(&s, 0); fxb_u32(&s, 0); fxb_u32(&s, 2); fxb_u32(&s, n_rs0);

    UINT hdr[19];
    memset(hdr, 0, sizeof hdr);
    hdr[0] = 0xfeff1001u;
    hdr[3] = 2; /* obj_count */
    hdr[7] = 1; /* tech_count */
    hdr[8] = u.len;
    fxb_bytes(&fx10, hdr, sizeof hdr);
    fxb_bytes(&fx10, u.buf, u.len);
    fxb_bytes(&fx10, s.buf, s.len);

    size_t off = 36;
    wr32_le(out + 32, (uint32_t)off);
    wr32_le(out + off, 0x30315846u); /* FX10 */
    wr32_le(out + off + 4, fx10.len);
    memcpy(out + off + 8, fx10.buf, fx10.len);
    off += 8u + fx10.len;
    memcpy(out, "DXBC", 4);
    memset(out + 4, 0, 16);
    wr32_le(out + 20, 1);
    wr32_le(out + 24, (uint32_t)off);
    wr32_le(out + 28, 1);
    uint32_t md[4];
    dxbc_md5(out, off, md);
    for (int i = 0; i < 4; i++) wr32_le(out + 4 + 4 * i, md[i]);
    return off;
}

static void test_h15b6_d3d10_mask(void *ro_page)
{
    g_step = "H15B-6";
    HMODULE h10 = LoadLibraryA("d3d10.dll");
    CHECK(h10 != NULL, "H15B-6 LoadLibrary d3d10");
    if (!h10) return;
    typedef HRESULT (WINAPI *pfn_CreateFx)(void *, SIZE_T, UINT, void *, void *, void **);
    pfn_CreateFx pCreateFx = (pfn_CreateFx)(void *)GetProcAddress(h10, "D3D10CreateEffectFromMemory");
    CHECK(pCreateFx != NULL, "H15B-6 D3D10CreateEffectFromMemory");
    if (!pCreateFx) return;

    g_d10_obj_vtbl[0] = (void *)d10_qi; g_d10_obj_vtbl[1] = (void *)d10_ar; g_d10_obj_vtbl[2] = (void *)d10_rl;
    for (int i = 0; i < 102; i++) g_d10_dev_vtbl[i] = (void *)d10_noop;
    g_d10_dev_vtbl[0] = (void *)d10_qi; g_d10_dev_vtbl[1] = (void *)d10_ar; g_d10_dev_vtbl[2] = (void *)d10_rl;
    g_d10_dev_vtbl[83] = (void *)d10_create_bs;
    g_d10_dev_vtbl[85] = (void *)d10_create_rs;
    MockD3D10Obj dev = { g_d10_dev_vtbl, 1 };

    unsigned char fx_buf[4096];
    size_t fx_len = build_2pass_fx10(fx_buf);
    ID3D10Effect *fx = NULL;
    HRESULT hr = pCreateFx(fx_buf, fx_len, 0, &dev, NULL, (void **)&fx);
    CHECK(hr == S_OK && fx != NULL, "H15B-6 CreateEffectFromMemory hr=0x%08lx", (unsigned long)hr);
    if (!fx) return;

    ID3D10EffectTechnique *tech = fx->lpVtbl->GetTechniqueByIndex(fx, 0);
    CHECK(tech && tech->lpVtbl->IsValid(tech), "H15B-6 GetTechniqueByIndex(0)");
    if (tech) {
        CHECK(tech->lpVtbl->ComputeStateBlockMask(tech, NULL) == E_INVALIDARG, "H15B-6 NULL mask -> E_INVALIDARG");
        CHECK(tech->lpVtbl->ComputeStateBlockMask(tech, (D3D10_STATE_BLOCK_MASK *)ro_page) == E_INVALIDARG, "H15B-6 ro mask -> E_INVALIDARG");

        D3D10_STATE_BLOCK_MASK mask;
        memset(&mask, 0, sizeof mask);
        mask.VS = 1; /* must be preserved (bitwise-OR accumulation) */
        hr = tech->lpVtbl->ComputeStateBlockMask(tech, &mask);
        CHECK(hr == S_OK, "H15B-6 ComputeStateBlockMask hr=0x%08lx", (unsigned long)hr);
        CHECK(mask.VS == 1, "H15B-6 preserved existing VS=1");
        CHECK(mask.OMBlendState == 1, "H15B-6 accumulated pass0 OMBlendState=1");
        CHECK(mask.RSRasterizerState == 1, "H15B-6 accumulated pass1 RSRasterizerState=1");
        CHECK(mask.PS == 0 && mask.OMDepthStencilState == 0, "H15B-6 untouched fields stay 0");
    }
    fx->lpVtbl->Release(fx);
}

#ifndef DCX_USESTYLE
#define DCX_USESTYLE 0x00010000
#endif

/* =========================================================================
 * H15B-10 (Win11 26100 parity): CS_CLASSDC GetDCEx preserves HRGN on switch/destroy (wave_890)
 * while cache DCs destroy owned dcex_rgn on ReleaseDC
 * ========================================================================= */
static void test_h15b10_classdc_dcex_leak(void)
{
    g_step = "H15B-10";
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.style = CS_CLASSDC;
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15B10_ClassDC";
    ATOM a = RegisterClassW(&wc);
    CHECK(a != 0, "H15B-10 RegisterClassW");
    if (!a) return;

    HWND w1 = CreateWindowExW(0, L"H15B10_ClassDC", L"w1", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExW(0, L"H15B10_ClassDC", L"w2", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(w1 && w2, "H15B-10 windows");
    if (!w1 || !w2) return;

    /* Win11 26100 parity (wave_890.c:231,234): switching CS_CLASSDC to w2 preserves r */
    HRGN r = CreateRectRgn(0, 0, 16, 16);
    HDC d = GetDCEx(w1, r, DCX_INTERSECTRGN | DCX_USESTYLE);
    CHECK(d != NULL, "H15B-10 GetDCEx w1");
    HDC d2 = GetDCEx(w2, NULL, DCX_USESTYLE);
    CHECK(d2 == d, "H15B-10 CS_CLASSDC shared HDC");
    RECT rb;
    CHECK(GetRgnBox(r, &rb) != ERROR, "H15B-10 r must remain valid after CS_CLASSDC switch");
    ReleaseDC(w2, d2);
    CHECK(DeleteObject(r) != 0, "H15B-10 caller DeleteObject(r) succeeds");

    /* Cache DC: ReleaseDC destroys owned dcex_rgn (no handle leak) */
    HWND wcw = CreateWindowExW(0, L"STATIC", L"cache", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    if (wcw) {
        HDC wdc = GetDC(wcw);
        ReleaseDC(wcw, wdc);
        DWORD base = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
        for (int i = 0; i < 20; i++) {
            HRGN rc = CreateRectRgn(0, 0, 12, 12);
            HDC cd = GetDCEx(wcw, rc, DCX_INTERSECTRGN | DCX_CACHE);
            CHECK(cd != NULL, "H15B-10 cache GetDCEx");
            ReleaseDC(wcw, cd);
        }
        DWORD after = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
        CHECK(after <= base + 2, "H15B-10 cache DC leaked HRGNs: base=%lu after=%lu", (unsigned long)base, (unsigned long)after);
        DestroyWindow(wcw);
    }

    DestroyWindow(w1);
    DestroyWindow(w2);
    UnregisterClassW(L"H15B10_ClassDC", wc.hInstance);
}

/* =========================================================================
 * H15B-11: DComp SwapChain::SetMaximumFrameLatency permit leak + CheckColorSpaceSupport lock
 * ========================================================================= */
static const GUID G_IUnknown      = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_ID3D11Device  = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID G_IDXGIFactory2 = { 0x50c83a1c, 0xe072, 0x4c48, { 0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0 } };
static const GUID G_IDCompDev1    = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };

typedef struct { UINT w, h, format; BOOL stereo; UINT count_s, quality_s, usage, buffers, scaling, effect, alpha, flags; } SwapDesc1_;
typedef struct { UINT w, h, mips, array, format, count_s, quality_s, usage, bind, cpu, misc; } MockTexDesc_;
typedef struct { void **vtbl; LONG refs; UINT w, h, fmt; } MockTex_;
typedef struct { void **vtbl; LONG refs; } MockSimple_;

static void *g_mtex_vt[16], *g_mctx_vt[64], *g_mdev_vt[64];
static MockSimple_ g_mctx = { g_mctx_vt, 1 };
static HRESULT WINAPI mt_qi(void *s, const GUID *g, void **o)
{
    if (!o) return E_POINTER;
    if (!memcmp(g, &G_IUnknown, sizeof(GUID))) { InterlockedIncrement(&((MockTex_ *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mt_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockTex_ *)s)->refs); }
static ULONG WINAPI mt_rl(void *s) { LONG r = InterlockedDecrement(&((MockTex_ *)s)->refs); if (!r) HeapFree(GetProcessHeap(), 0, s); return (ULONG)r; }
static void WINAPI mt_gd(void *s, MockTexDesc_ *d) { MockTex_ *t = (MockTex_ *)s; memset(d, 0, sizeof *d); d->w = t->w; d->h = t->h; d->format = t->fmt; d->mips = 1; d->array = 1; d->count_s = 1; }
static HRESULT WINAPI mc_qi(void *s, const GUID *g, void **o) { (void)s; (void)g; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mc_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockSimple_ *)s)->refs); }
static ULONG WINAPI mc_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockSimple_ *)s)->refs); }
static void WINAPI mc_copy_sub(void *s, void *a, UINT b, UINT c, UINT d, UINT e, void *f, UINT g, const void *h) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h; }
static void WINAPI mc_copy_res(void *s, void *dst, void *src) { (void)s; (void)dst; (void)src; }
static HRESULT WINAPI md_qi(void *s, const GUID *g, void **o)
{
    if (!o) return E_POINTER;
    if (!memcmp(g, &G_ID3D11Device, sizeof(GUID)) || !memcmp(g, &G_IUnknown, sizeof(GUID))) {
        InterlockedIncrement(&((MockSimple_ *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI md_ctex(void *s, const MockTexDesc_ *d, const void *init, void **o)
{
    (void)s; (void)init;
    MockTex_ *t = (MockTex_ *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *t);
    if (!t) return E_OUTOFMEMORY;
    t->vtbl = g_mtex_vt; t->refs = 1; t->w = d->w; t->h = d->h; t->fmt = d->format;
    *o = t; return S_OK;
}
static void WINAPI md_gctx(void *s, void **o) { (void)s; InterlockedIncrement(&g_mctx.refs); *o = &g_mctx; }

static int drain_sem(HANDLE sem)
{
    int n = 0;
    while (n < 32 && WaitForSingleObject(sem, 0) == WAIT_OBJECT_0) n++;
    return n;
}

typedef struct { void *sc; volatile LONG stop; volatile LONG bad; } CsRaceArg;
static DWORD WINAPI cs_race_thread(void *p)
{
    CsRaceArg *a = (CsRaceArg *)p;
    typedef HRESULT (WINAPI *pfn_CheckCS)(void *, UINT, UINT *);
    pfn_CheckCS pCS = (pfn_CheckCS)VT(a->sc)[37];
    while (!a->stop) {
        UINT sup = 0xdeadbeefu;
        if (pCS(a->sc, 1 /* scRGB */, &sup) != S_OK || (sup & ~3u) != 0)
            InterlockedIncrement(&a->bad);
    }
    return 0;
}

static void test_h15b11_dcomp_latency(void)
{
    g_step = "H15B-11";
    HMODULE hDcomp = LoadLibraryA("dcomp.dll");
    HMODULE hDxgi = LoadLibraryA("dxgi.dll");
    CHECK(hDcomp && hDxgi, "H15B-11 load dcomp/dxgi");
    if (!hDcomp || !hDxgi) return;

    typedef HRESULT (WINAPI *pfn_DCompCreate)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *pfn_CreateFac1)(const GUID *, void **);
    pfn_DCompCreate pDComp = (pfn_DCompCreate)(void *)GetProcAddress(hDcomp, "DCompositionCreateDevice");
    pfn_CreateFac1 pFac1 = (pfn_CreateFac1)(void *)GetProcAddress(hDxgi, "CreateDXGIFactory1");
    CHECK(pDComp && pFac1, "H15B-11 entrypoints");
    if (!pDComp || !pFac1) return;

    g_mtex_vt[0] = (void *)mt_qi; g_mtex_vt[1] = (void *)mt_ar; g_mtex_vt[2] = (void *)mt_rl; g_mtex_vt[10] = (void *)mt_gd;
    g_mctx_vt[0] = (void *)mc_qi; g_mctx_vt[1] = (void *)mc_ar; g_mctx_vt[2] = (void *)mc_rl;
    g_mctx_vt[46] = (void *)mc_copy_sub; g_mctx_vt[47] = (void *)mc_copy_res;
    g_mdev_vt[0] = (void *)md_qi; g_mdev_vt[1] = (void *)mc_ar; g_mdev_vt[2] = (void *)mc_rl;
    g_mdev_vt[5] = (void *)md_ctex; g_mdev_vt[40] = (void *)md_gctx;
    MockSimple_ mdev = { g_mdev_vt, 1 };

    /* Creating a DComp device installs the DXGI CreateSwapChainForComposition hook */
    void *ddev = NULL;
    CHECK(pDComp(NULL, &G_IDCompDev1, &ddev) == S_OK && ddev != NULL, "H15B-11 DCompositionCreateDevice");

    void *fac = NULL;
    CHECK(pFac1(&G_IDXGIFactory2, &fac) == S_OK && fac != NULL, "H15B-11 CreateDXGIFactory1");
    if (fac) {
        typedef HRESULT (WINAPI *pfn_CreateComp)(void *, void *, const SwapDesc1_ *, void *, void **);
        pfn_CreateComp pComp = (pfn_CreateComp)VT(fac)[24];
        SwapDesc1_ sd = { 32, 32, 87 /* B8G8R8A8 */, FALSE, 1, 0, 0x20, 2, 0, 4 /* FLIP_DISCARD */, 1, 0x40 /* WAITABLE */ };
        void *sc = NULL;
        HRESULT hr = pComp(fac, &mdev, &sd, NULL, &sc);
        CHECK(hr == S_OK && sc != NULL, "H15B-11 CreateSwapChainForComposition hr=0x%08lx", (unsigned long)hr);
        if (sc) {
            typedef HRESULT (WINAPI *pfn_Present)(void *, UINT, UINT);
            typedef HRESULT (WINAPI *pfn_Resize)(void *, UINT, UINT, UINT, UINT, UINT);
            typedef HRESULT (WINAPI *pfn_SetLat)(void *, UINT);
            typedef HRESULT (WINAPI *pfn_GetLat)(void *, UINT *);
            typedef HANDLE  (WINAPI *pfn_GetWait)(void *);
            pfn_Present pPres = (pfn_Present)VT(sc)[8];
            pfn_Resize  pResz = (pfn_Resize)VT(sc)[13];
            pfn_SetLat  pSetL = (pfn_SetLat)VT(sc)[31];
            pfn_GetLat  pGetL = (pfn_GetLat)VT(sc)[32];
            pfn_GetWait pWait = (pfn_GetWait)VT(sc)[33];

            HANDLE hsem = pWait(sc);
            CHECK(hsem != NULL, "H15B-11 GetFrameLatencyWaitableObject");
            if (hsem) {
                /* 1. Toggle 1 -> 3 -> 1 -> 3: must leave 3 permits, NOT 5! */
                CHECK(pSetL(sc, 3) == S_OK, "H15B-11 SetLat(3)");
                CHECK(pSetL(sc, 1) == S_OK, "H15B-11 SetLat(1)");
                CHECK(pSetL(sc, 3) == S_OK, "H15B-11 SetLat(3) again");
                UINT cur = 0;
                CHECK(pGetL(sc, &cur) == S_OK && cur == 3, "H15B-11 GetLat == 3");
                int permits = drain_sem(hsem);
                CHECK(permits == 3, "H15B-11 permit leak on toggle: got %d want 3", permits);

                /* 2. Decrease while all 3 permits are checked out (debt = 2):
                 *    2 Presents must be absorbed by debt, 3rd Present releases 1 permit! */
                CHECK(pSetL(sc, 1) == S_OK, "H15B-11 SetLat(1) while drained");
                CHECK(pPres(sc, 0, 0) == S_OK, "H15B-11 Present #1 (debt 2->1)");
                CHECK(WaitForSingleObject(hsem, 0) == WAIT_TIMEOUT, "H15B-11 sem still empty after Present #1");
                CHECK(pPres(sc, 0, 0) == S_OK, "H15B-11 Present #2 (debt 1->0)");
                CHECK(WaitForSingleObject(hsem, 0) == WAIT_TIMEOUT, "H15B-11 sem still empty after Present #2");
                CHECK(pPres(sc, 0, 0) == S_OK, "H15B-11 Present #3 (releases 1)");
                CHECK(drain_sem(hsem) == 1, "H15B-11 exactly 1 permit after Present #3");

                /* 3. Increase while debt > 0 absorbs debt instead of over-releasing */
                CHECK(pSetL(sc, 3) == S_OK, "H15B-11 SetLat(3)");
                CHECK(drain_sem(hsem) == 2, "H15B-11 drain 2 new permits");
                CHECK(pSetL(sc, 1) == S_OK, "H15B-11 SetLat(1) -> debt=2");
                CHECK(pSetL(sc, 2) == S_OK, "H15B-11 SetLat(2) -> absorb 1, debt=1");
                CHECK(WaitForSingleObject(hsem, 0) == WAIT_TIMEOUT, "H15B-11 no spurious release on debt absorb");
                CHECK(pPres(sc, 0, 0) == S_OK && WaitForSingleObject(hsem, 0) == WAIT_TIMEOUT, "H15B-11 remaining debt=1 absorbed");
                CHECK(pPres(sc, 0, 0) == S_OK && drain_sem(hsem) == 1, "H15B-11 next Present releases 1");

                CloseHandle(hsem);
            }

            /* 4. Concurrent CheckColorSpaceSupport + ResizeBuffers format toggle */
            CsRaceArg ra = { sc, 0, 0 };
            HANDLE rth = CreateThread(NULL, 0, cs_race_thread, &ra, 0, NULL);
            for (int i = 0; i < 40; i++)
                pResz(sc, 2, 32, 32, (i & 1) ? 10 /* RGBA16F */ : 87 /* BGRA8 */, 0x40);
            InterlockedExchange(&ra.stop, 1);
            if (rth) { WaitForSingleObject(rth, 2000); CloseHandle(rth); }
            CHECK(ra.bad == 0, "H15B-11 CheckColorSpaceSupport race bad=%ld", (long)ra.bad);

            ((ULONG (WINAPI *)(void *))VT(sc)[2])(sc);
        }
        ((ULONG (WINAPI *)(void *))VT(fac)[2])(fac);
    }
    if (ddev) ((ULONG (WINAPI *)(void *))VT(ddev)[2])(ddev);
}

/* =========================================================================
 * H15B-12: DirectDraw SurfIface::SetSurfaceDesc pitch >= fmt_pitch(f, w)
 * ========================================================================= */
#define DDERR_INVALIDPARAMS_ ((HRESULT)0x80070057L)
typedef struct { DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount, dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask; } DDPF_;
typedef struct { DWORD dwCaps, dwCaps2, dwCaps3, dwCaps4; } DDCAPS2_;
typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG  lPitch;
    DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DWORD c1, c2, c3, c4, c5, c6, c7, c8;
    DDPF_ pf;
    DDCAPS2_ caps;
    DWORD dwTextureStage;
} DDSD2_;
static const GUID G_IDirectDraw7 = { 0x15e65ec0, 0x3b9c, 0x11d2, { 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b } };

static void test_h15b12_ddraw_pitch(void)
{
    g_step = "H15B-12";
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL, "H15B-12 LoadLibrary ddraw");
    if (!hdd) return;
    typedef HRESULT (WINAPI *pfn_DDCreateEx)(GUID *, void **, const GUID *, void *);
    pfn_DDCreateEx pCreate = (pfn_DDCreateEx)(void *)GetProcAddress(hdd, "DirectDrawCreateEx");
    CHECK(pCreate != NULL, "H15B-12 DirectDrawCreateEx");
    if (!pCreate) return;

    void *dd = NULL;
    HRESULT hr = pCreate(NULL, &dd, &G_IDirectDraw7, NULL);
    CHECK(hr == S_OK && dd != NULL, "H15B-12 DirectDrawCreateEx hr=0x%08lx", (unsigned long)hr);
    if (!dd) return;

    /* IDirectDraw7::SetCooperativeLevel (slot 20) + CreateSurface (slot 6) */
    ((HRESULT (WINAPI *)(void *, HWND, DWORD))VT(dd)[20])(dd, NULL, 8 /* DDSCL_NORMAL */);

    DDSD2_ sd;
    memset(&sd, 0, sizeof sd);
    sd.dwSize = sizeof sd;
    sd.dwFlags = 0x1 | 0x2 | 0x4 | 0x1000; /* CAPS | HEIGHT | WIDTH | PIXELFORMAT */
    sd.dwWidth = 100;
    sd.dwHeight = 8;
    sd.caps.dwCaps = 0x40 | 0x800; /* OFFSCREENPLAIN | SYSTEMMEMORY */
    sd.pf.dwSize = sizeof sd.pf;
    sd.pf.dwFlags = 0x40; /* DDPF_RGB */
    sd.pf.dwRGBBitCount = 32;
    sd.pf.dwRBitMask = 0x00FF0000;
    sd.pf.dwGBitMask = 0x0000FF00;
    sd.pf.dwBBitMask = 0x000000FF;

    void *surf = NULL;
    hr = ((HRESULT (WINAPI *)(void *, DDSD2_ *, void **, void *))VT(dd)[6])(dd, &sd, &surf, NULL);
    CHECK(hr == S_OK && surf != NULL, "H15B-12 CreateSurface hr=0x%08lx", (unsigned long)hr);
    if (surf) {
        /* IDirectDrawSurface7::SetSurfaceDesc is vtable slot 39 */
        typedef HRESULT (WINAPI *pfn_SetSD)(void *, DDSD2_ *, DWORD);
        pfn_SetSD pSetSD = (pfn_SetSD)VT(surf)[39];
        static unsigned char mem[4096];

        /* 1. Win11 26100 parity (wave_996/wave_1308): positive 4B-aligned lPitch=4 accepted, unaligned/negative rejected */
        DDSD2_ req;
        memset(&req, 0, sizeof req);
        req.dwSize = sizeof req;
        req.dwFlags = 0x800 /* LPSURFACE */ | 0x4 /* WIDTH */ | 0x8 /* PITCH */;
        req.dwWidth = 100;
        req.lPitch = 4;
        req.lpSurface = mem;
        hr = pSetSD(surf, &req, 0);
        CHECK(hr == S_OK, "H15B-12 Win11 small pitch=4 accepted hr=0x%08lx", (unsigned long)hr);

        req.lPitch = 5;
        hr = pSetSD(surf, &req, 0);
        CHECK(hr == DDERR_INVALIDPARAMS_, "H15B-12 unaligned pitch=5 rejected hr=0x%08lx", (unsigned long)hr);

        /* 2. Valid pitch=400 succeeds */
        req.lPitch = 400;
        hr = pSetSD(surf, &req, 0);
        CHECK(hr == S_OK, "H15B-12 valid pitch=400 hr=0x%08lx", (unsigned long)hr);

        /* 3. Format upgrade (8bpp -> 32bpp without DDSD_PITCH) succeeds per Win11 26100 */
        DDSD2_ sd8 = sd;
        sd8.pf.dwFlags = 0x40 | 0x20; /* RGB | PALETTEINDEXED8 */
        sd8.pf.dwRGBBitCount = 8;
        sd8.pf.dwRBitMask = sd8.pf.dwGBitMask = sd8.pf.dwBBitMask = 0;
        void *surf8 = NULL;
        hr = ((HRESULT (WINAPI *)(void *, DDSD2_ *, void **, void *))VT(dd)[6])(dd, &sd8, &surf8, NULL);
        CHECK(hr == S_OK && surf8 != NULL, "H15B-12 CreateSurface 8bpp");
        if (surf8) {
            DDSD2_ up;
            memset(&up, 0, sizeof up);
            up.dwSize = sizeof up;
            up.dwFlags = 0x800 /* LPSURFACE */ | 0x1000 /* PIXELFORMAT */;
            up.lpSurface = mem;
            up.pf = sd.pf;
            hr = pSetSD(surf8, &up, 0);
            CHECK(hr == S_OK, "H15B-12 8->32bpp Win11 parity hr=0x%08lx", (unsigned long)hr);
            ((ULONG (WINAPI *)(void *))VT(surf8)[2])(surf8);
        }

        ((ULONG (WINAPI *)(void *))VT(surf)[2])(surf);
    }
    ((ULONG (WINAPI *)(void *))VT(dd)[2])(dd);
}

/* =========================================================================
 * H15B-13 & H15B-16: ClearBrushAttributes/ClearBitmapAttributes & GdiGetDC ABA
 * ========================================================================= */
static void test_h15b13_h15b16_gdi_opm(void)
{
    g_step = "H15B-13";
    HMODULE hgdi = GetModuleHandleA("gdi32.dll");
    typedef HGDIOBJ (WINAPI *pfn_Attr)(HGDIOBJ, DWORD);
    typedef DWORD   (WINAPI *pfn_GetAttr)(HGDIOBJ);
    typedef HANDLE  (WINAPI *pfn_GetSpool)(LPCWSTR, LPDEVMODEW, LPCWSTR);
    typedef BOOL    (WINAPI *pfn_DelSpool)(HANDLE);
    typedef HDC     (WINAPI *pfn_GdiGetDC)(HANDLE);
    typedef BOOL    (WINAPI *pfn_GdiRelDC)(HDC);

    pfn_Attr    pSetBr = (pfn_Attr)(void *)GetProcAddress(hgdi, "SetBrushAttributes");
    pfn_Attr    pClrBr = (pfn_Attr)(void *)GetProcAddress(hgdi, "ClearBrushAttributes");
    pfn_GetAttr pGetBr = (pfn_GetAttr)(void *)GetProcAddress(hgdi, "GetBrushAttributes");
    pfn_Attr    pSetBm = (pfn_Attr)(void *)GetProcAddress(hgdi, "SetBitmapAttributes");
    pfn_Attr    pClrBm = (pfn_Attr)(void *)GetProcAddress(hgdi, "ClearBitmapAttributes");
    pfn_GetAttr pGetBm = (pfn_GetAttr)(void *)GetProcAddress(hgdi, "GetBitmapAttributes");
    pfn_GetSpool pGetSpool = (pfn_GetSpool)(void *)GetProcAddress(hgdi, "GdiGetSpoolFileHandle");
    pfn_DelSpool pDelSpool = (pfn_DelSpool)(void *)GetProcAddress(hgdi, "GdiDeleteSpoolFileHandle");
    pfn_GdiGetDC pGdiGetDC = (pfn_GdiGetDC)(void *)GetProcAddress(hgdi, "GdiGetDC");
    pfn_GdiRelDC pGdiRelDC = (pfn_GdiRelDC)(void *)GetProcAddress(hgdi, "GdiReleaseDC");
    CHECK(pSetBr && pClrBr && pGetBr && pSetBm && pClrBm && pGetBm && pGetSpool && pDelSpool && pGdiGetDC && pGdiRelDC, "H15B-13/16 exports");
    if (!pSetBr || !pClrBr || !pGetBr || !pSetBm || !pClrBm || !pGetBm) return;

    /* H15B-13: sys_brushes[0..30] must be protected against ClearBrushAttributes */
    HBRUSH sys0 = GetSysColorBrush(0);
    CHECK(sys0 != NULL && pGetBr(sys0) == 1u, "H15B-13 sys0 initially stock");
    SetLastError(0);
    CHECK(pClrBr(sys0, 1u) == NULL && GetLastError() == ERROR_ACCESS_DENIED, "H15B-13 ClearBrushAttributes(sys0) refused");
    CHECK(pGetBr(sys0) == 1u, "H15B-13 sys0 still stock");
    /* Calling SetBrushAttributes on sys0 first must NOT let ClearBrushAttributes bypass protection */
    CHECK(pSetBr(sys0, 1u) == sys0, "H15B-13 SetBrushAttributes(sys0)");
    SetLastError(0);
    CHECK(pClrBr(sys0, 1u) == NULL && GetLastError() == ERROR_ACCESS_DENIED, "H15B-13 ClearBrushAttributes(sys0) still refused after Set");
    DeleteObject(sys0);
    CHECK(GetObjectType(sys0) == OBJ_BRUSH, "H15B-13 sys0 survives DeleteObject");

    /* Builtin stock bitmap (DEFAULT_BITMAP = 21) also protected */
    HGDIOBJ defbm = GetStockObject(21);
    CHECK(defbm != NULL, "H15B-13 GetStockObject(DEFAULT_BITMAP)");
    if (defbm) {
        SetLastError(0);
        CHECK(pClrBm(defbm, 1u) == NULL && GetLastError() == ERROR_ACCESS_DENIED, "H15B-13 ClearBitmapAttributes(DEFAULT_BITMAP) refused");
    }

    /* Normal user brush & bitmap still allow Set -> Clear -> DeleteObject */
    HBRUSH ubr = CreateSolidBrush(RGB(10, 20, 30));
    CHECK(ubr && pGetBr(ubr) == 0u, "H15B-13 user brush initial");
    CHECK(pSetBr(ubr, 1u) == ubr && pGetBr(ubr) == 1u, "H15B-13 user brush Set");
    DeleteObject(ubr);
    CHECK(GetObjectType(ubr) == OBJ_BRUSH, "H15B-13 user brush protected while stock");
    CHECK(pClrBr(ubr, 1u) == ubr && pGetBr(ubr) == 0u, "H15B-13 user brush Clear");
    CHECK(DeleteObject(ubr) && GetObjectType(ubr) == 0, "H15B-13 user brush deleted after Clear");

    HBITMAP ubm = CreateBitmap(4, 4, 1, 32, NULL);
    CHECK(ubm && pGetBm(ubm) == 0u, "H15B-13 user bmp initial");
    CHECK(pSetBm(ubm, 1u) == ubm && pGetBm(ubm) == 1u, "H15B-13 user bmp Set");
    CHECK(pClrBm(ubm, 1u) == ubm && pGetBm(ubm) == 0u, "H15B-13 user bmp Clear");
    CHECK(DeleteObject(ubm) && GetObjectType(ubm) == 0, "H15B-13 user bmp deleted after Clear");

#ifdef _WIN64
    /* Non-canonical x64 upper-32-bit GDI handles must match canonical o->handle in g_user_stock_objs */
    {
        HBRUSH hbr2 = CreateSolidBrush(RGB(1, 2, 3));
        HGDIOBJ dirty_br = (HGDIOBJ)((uintptr_t)hbr2 | 0xDEADBEEF00000000ULL);
        CHECK(hbr2 && pSetBr(dirty_br, 1u) == dirty_br && pGetBr(hbr2) == 1u, "H15B-13 x64 dirty-upper brush Set");
        CHECK(pClrBr(hbr2, 1u) == hbr2 && pGetBr(hbr2) == 0u, "H15B-13 x64 canonical brush Clear after dirty Set");
        CHECK(pSetBr(hbr2, 1u) == hbr2 && pClrBr(dirty_br, 1u) == dirty_br && pGetBr(hbr2) == 0u, "H15B-13 x64 dirty brush Clear after canonical Set");
        CHECK(DeleteObject(hbr2) && GetObjectType(hbr2) == 0, "H15B-13 x64 brush deleted");

        HBITMAP hbm2 = CreateBitmap(4, 4, 1, 32, NULL);
        HGDIOBJ dirty_bm = (HGDIOBJ)((uintptr_t)hbm2 | 0xCAFEBABE00000000ULL);
        CHECK(hbm2 && pSetBm(dirty_bm, 1u) == dirty_bm && pGetBm(hbm2) == 1u, "H15B-13 x64 dirty-upper bmp Set");
        CHECK(pClrBm(hbm2, 1u) == hbm2 && pGetBm(hbm2) == 0u, "H15B-13 x64 canonical bmp Clear after dirty Set");
        CHECK(pSetBm(hbm2, 1u) == hbm2 && pClrBm(dirty_bm, 1u) == dirty_bm && pGetBm(hbm2) == 0u, "H15B-13 x64 dirty bmp Clear after canonical Set");
        CHECK(DeleteObject(hbm2) && GetObjectType(hbm2) == 0, "H15B-13 x64 bmp deleted");
    }
#endif

    /* H15B-16: g_spool_dc_map must be pruned on DeleteDC to prevent HDC ABA reuse */
    g_step = "H15B-16";
    if (pGetSpool && pDelSpool && pGdiGetDC && pGdiRelDC) {
        HANDLE hsp = pGetSpool(L"TestPrinter", NULL, L"Doc");
        CHECK(hsp != NULL, "H15B-16 GdiGetSpoolFileHandle");
        if (hsp) {
            HDC sdc = pGdiGetDC(hsp);
            CHECK(sdc != NULL, "H15B-16 GdiGetDC");
            CHECK(DeleteDC(sdc) == TRUE, "H15B-16 DeleteDC(sdc)");

            /* Force exact handle-value ABA reuse (slot is LIFO, gen is 8-bit -> 256 cycles hits exact HDC) */
            HDC reused = NULL;
            for (int i = 0; i < 512; i++) {
                HDC d = CreateCompatibleDC(NULL);
                if (d == sdc) { reused = d; break; }
                DeleteDC(d);
            }
            CHECK(reused == sdc, "H15B-16 reproduced exact HDC ABA slot reuse");
            if (reused) {
                HDC sdc2 = pGdiGetDC(hsp);
                CHECK(sdc2 != NULL && sdc2 != reused, "H15B-16 GdiGetDC returned unrelated reused HDC (%p == %p)", (void *)sdc2, (void *)reused);
                if (sdc2 && sdc2 != reused) pGdiRelDC(sdc2);
                DeleteDC(reused);
            }
            pDelSpool(hsp);
        }
    }
}

/* =========================================================================
 * H15B-14: CreateEllipticRgn / CreateRoundRectRgn / CreatePolyPolygonRgn OOM
 * ========================================================================= */
static int run_child_rgn_oom(void)
{
    g_step = "H15B-14-child";
    DWORD base = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    SetLastError(0);
    HRGN e = CreateEllipticRgn(0, 0, 20, 20);
    CHECK(e == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "H15B-14 CreateEllipticRgn OOM r=%p", (void *)e);
    if (e) DeleteObject(e);

    SetLastError(0);
    HRGN rr = CreateRoundRectRgn(0, 0, 20, 20, 6, 6);
    CHECK(rr == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "H15B-14 CreateRoundRectRgn OOM r=%p", (void *)rr);
    if (rr) DeleteObject(rr);

    POINT pts[3] = { {0, 0}, {20, 0}, {10, 20} };
    INT cnt = 3;
    SetLastError(0);
    HRGN pp = CreatePolyPolygonRgn(pts, &cnt, 1, ALTERNATE);
    CHECK(pp == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "H15B-14 CreatePolyPolygonRgn OOM r=%p", (void *)pp);
    if (pp) DeleteObject(pp);

    DWORD after = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    CHECK(after == base, "H15B-14 OOM leaked handles: base=%lu after=%lu", (unsigned long)base, (unsigned long)after);
    return g_fails ? 1 : 0;
}

/* =========================================================================
 * H15B-17: lut16 OOM fallback to expand16 (5-5-5 and 5-6-5)
 * ========================================================================= */
static int test_16bpp_readback(const char *tag)
{
    g_step = tag;
    HDC src_dc = CreateCompatibleDC(NULL);
    HDC dst_dc = CreateCompatibleDC(NULL);

    /* 32-bpp destination DIB */
    BITMAPINFO bi32;
    memset(&bi32, 0, sizeof bi32);
    bi32.bmiHeader.biSize = sizeof bi32.bmiHeader;
    bi32.bmiHeader.biWidth = 4;
    bi32.bmiHeader.biHeight = -2;
    bi32.bmiHeader.biPlanes = 1;
    bi32.bmiHeader.biBitCount = 32;
    bi32.bmiHeader.biCompression = BI_RGB;
    uint32_t *dst_px = NULL;
    HBITMAP hdst = CreateDIBSection(dst_dc, &bi32, DIB_RGB_COLORS, (void **)&dst_px, NULL, 0);
    CHECK(hdst && dst_px, "%s 32bpp dst DIB", tag);
    if (!hdst || !dst_px) return 1;
    HGDIOBJ old_dst = SelectObject(dst_dc, hdst);

    /* 1. 16-bpp 5-5-5 (BI_RGB): pure red (0x7C00), pure green (0x03E0), pure blue (0x001F), white (0x7FFF) */
    BITMAPINFO bi555;
    memset(&bi555, 0, sizeof bi555);
    bi555.bmiHeader.biSize = sizeof bi555.bmiHeader;
    bi555.bmiHeader.biWidth = 4;
    bi555.bmiHeader.biHeight = -2;
    bi555.bmiHeader.biPlanes = 1;
    bi555.bmiHeader.biBitCount = 16;
    bi555.bmiHeader.biCompression = BI_RGB;
    uint16_t *p555 = NULL;
    HBITMAP h555 = CreateDIBSection(src_dc, &bi555, DIB_RGB_COLORS, (void **)&p555, NULL, 0);
    CHECK(h555 && p555, "%s 555 DIB", tag);
    if (h555 && p555) {
        p555[0] = 0x7C00; p555[1] = 0x03E0; p555[2] = 0x001F; p555[3] = 0x7FFF;
        HGDIOBJ old_src = SelectObject(src_dc, h555);
        memset(dst_px, 0x55, 4 * 2 * 4);
        CHECK(BitBlt(dst_dc, 0, 0, 4, 1, src_dc, 0, 0, SRCCOPY), "%s BitBlt 555", tag);
        CHECK((dst_px[0] & 0xFFFFFFu) == 0xFF0000u, "%s 555 red got=0x%06x", tag, dst_px[0] & 0xFFFFFFu);
        CHECK((dst_px[1] & 0xFFFFFFu) == 0x00FF00u, "%s 555 green got=0x%06x", tag, dst_px[1] & 0xFFFFFFu);
        CHECK((dst_px[2] & 0xFFFFFFu) == 0x0000FFu, "%s 555 blue got=0x%06x", tag, dst_px[2] & 0xFFFFFFu);
        CHECK((dst_px[3] & 0xFFFFFFu) == 0xFFFFFFu, "%s 555 white got=0x%06x", tag, dst_px[3] & 0xFFFFFFu);
        SelectObject(src_dc, old_src);
        DeleteObject(h555);
    }

    /* 2. 16-bpp 5-6-5 (BI_BITFIELDS) */
    struct { BITMAPINFOHEADER h; DWORD masks[3]; } bi565;
    memset(&bi565, 0, sizeof bi565);
    bi565.h.biSize = sizeof bi565.h;
    bi565.h.biWidth = 4;
    bi565.h.biHeight = -2;
    bi565.h.biPlanes = 1;
    bi565.h.biBitCount = 16;
    bi565.h.biCompression = BI_BITFIELDS;
    bi565.masks[0] = 0xF800; bi565.masks[1] = 0x07E0; bi565.masks[2] = 0x001F;
    uint16_t *p565 = NULL;
    HBITMAP h565 = CreateDIBSection(src_dc, (BITMAPINFO *)&bi565, DIB_RGB_COLORS, (void **)&p565, NULL, 0);
    CHECK(h565 && p565, "%s 565 DIB", tag);
    if (h565 && p565) {
        p565[0] = 0xF800; p565[1] = 0x07E0; p565[2] = 0x001F; p565[3] = 0xFFFF;
        HGDIOBJ old_src = SelectObject(src_dc, h565);
        memset(dst_px, 0x55, 4 * 2 * 4);
        CHECK(BitBlt(dst_dc, 0, 0, 4, 1, src_dc, 0, 0, SRCCOPY), "%s BitBlt 565", tag);
        CHECK((dst_px[0] & 0xFFFFFFu) == 0xFF0000u, "%s 565 red got=0x%06x", tag, dst_px[0] & 0xFFFFFFu);
        CHECK((dst_px[1] & 0xFFFFFFu) == 0x00FF00u, "%s 565 green got=0x%06x", tag, dst_px[1] & 0xFFFFFFu);
        CHECK((dst_px[2] & 0xFFFFFFu) == 0x0000FFu, "%s 565 blue got=0x%06x", tag, dst_px[2] & 0xFFFFFFu);
        CHECK((dst_px[3] & 0xFFFFFFu) == 0xFFFFFFu, "%s 565 white got=0x%06x", tag, dst_px[3] & 0xFFFFFFu);
        SelectObject(src_dc, old_src);
        DeleteObject(h565);
    }

    SelectObject(dst_dc, old_dst);
    DeleteObject(hdst);
    DeleteDC(src_dc);
    DeleteDC(dst_dc);
    return g_fails ? 1 : 0;
}

/* =========================================================================
 * H15B-15: QueryDisplayConfig hSyncFreq 64-bit pixelRate > 4.295 GHz
 * ========================================================================= */
static int run_child_qdc_hi(void)
{
    g_step = "H15B-15-child";
    UINT32 np = 0, nm = 0;
    LONG r = GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm);
    CHECK(r == ERROR_SUCCESS && np >= 1 && nm >= 2, "H15B-15 GetDisplayConfigBufferSizes r=%ld np=%u nm=%u", (long)r, np, nm);
    if (r != ERROR_SUCCESS || !np || !nm) return 1;

    DISPLAYCONFIG_PATH_INFO *pi = (DISPLAYCONFIG_PATH_INFO *)calloc(np, sizeof *pi);
    DISPLAYCONFIG_MODE_INFO *mi = (DISPLAYCONFIG_MODE_INFO *)calloc(nm, sizeof *mi);
    r = QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, pi, &nm, mi, NULL);
    CHECK(r == ERROR_SUCCESS, "H15B-15 QueryDisplayConfig r=%ld", (long)r);
    int found_target = 0;
    if (r == ERROR_SUCCESS) {
        for (UINT32 i = 0; i < nm; i++) {
            if (mi[i].infoType == DISPLAYCONFIG_MODE_INFO_TYPE_TARGET) {
                found_target = 1;
                const DISPLAYCONFIG_VIDEO_SIGNAL_INFO *vs = &mi[i].targetMode.targetVideoSignalInfo;
                uint64_t pr = vs->pixelRate;
                uint32_t num = vs->hSyncFreq.Numerator;
                uint32_t den = vs->hSyncFreq.Denominator;
                CHECK(pr == 4536000000ULL, "H15B-15 expected hooked pixelRate=4536000000 got=%llu", (unsigned long long)pr);
                CHECK(den > 0, "H15B-15 den > 0");
                uint64_t hz = den ? ((uint64_t)num + den / 2u) / den : 0;
                uint64_t want_hz = vs->totalSize.cx ? pr / vs->totalSize.cx : 0;
                /* Without fix, (UINT)4536000000 = 241032704 -> ~28694 Hz instead of 540000 Hz! */
                CHECK(hz >= want_hz - 2 && hz <= want_hz + 2,
                      "H15B-15 hSyncFreq wrapped: num=%u den=%u hz=%llu want=%llu",
                      num, den, (unsigned long long)hz, (unsigned long long)want_hz);
                break;
            }
        }
    }
    CHECK(found_target, "H15B-15 found target mode");
    free(pi);
    free(mi);
    return g_fails ? 1 : 0;
}

/* =========================================================================
 * H15B-5: tt_wglShareLists retry rollback (must not leak b->owner = me)
 * ========================================================================= */
typedef struct { HDC dc; HGLRC ctx; BOOL ok; DWORD gle; } WglMakeArg;
static DWORD WINAPI wgl_make_worker(void *p)
{
    WglMakeArg *a = (WglMakeArg *)p;
    typedef BOOL (WINAPI *pfn_MakeCur)(HDC, HGLRC);
    HMODULE hgl = GetModuleHandleA("opengl32.dll");
    pfn_MakeCur pMC = (pfn_MakeCur)(void *)GetProcAddress(hgl, "wglMakeCurrent");
    SetLastError(0);
    a->ok = pMC(a->dc, a->ctx);
    a->gle = GetLastError();
    if (a->ok) pMC(NULL, NULL);
    return 0;
}

static int run_child_wgl_retry(void)
{
    g_step = "H15B-5-child";
    HMODULE hgl = LoadLibraryA("opengl32.dll");
    CHECK(hgl != NULL, "H15B-5 LoadLibrary opengl32");
    if (!hgl) return 1;
    typedef HGLRC (WINAPI *pfn_Create)(HDC);
    typedef BOOL  (WINAPI *pfn_Del)(HGLRC);
    typedef BOOL  (WINAPI *pfn_MakeCur)(HDC, HGLRC);
    typedef BOOL  (WINAPI *pfn_Share)(HGLRC, HGLRC);
    pfn_Create  pCreate = (pfn_Create)(void *)GetProcAddress(hgl, "wglCreateContext");
    pfn_Del     pDel    = (pfn_Del)(void *)GetProcAddress(hgl, "wglDeleteContext");
    pfn_MakeCur pMC     = (pfn_MakeCur)(void *)GetProcAddress(hgl, "wglMakeCurrent");
    pfn_Share   pShare  = (pfn_Share)(void *)GetProcAddress(hgl, "wglShareLists");
    CHECK(pCreate && pDel && pMC && pShare, "H15B-5 wgl exports");
    if (!pCreate || !pDel || !pMC || !pShare) return 1;

    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H15B5_GL";
    RegisterClassA(&wc);
    HWND w1 = CreateWindowExA(0, "H15B5_GL", "g1", WS_OVERLAPPEDWINDOW, 0, 0, 32, 32, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExA(0, "H15B5_GL", "g2", WS_OVERLAPPEDWINDOW, 0, 0, 32, 32, NULL, NULL, wc.hInstance, NULL);
    HDC dc1 = GetDC(w1), dc2 = GetDC(w2);
    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof pfd);
    pfd.nSize = sizeof pfd; pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA; pfd.cColorBits = 32; pfd.cDepthBits = 24;
    int pf = ChoosePixelFormat(dc1, &pfd);
    BOOL pf_ok = pf > 0 && SetPixelFormat(dc1, pf, &pfd) && SetPixelFormat(dc2, pf, &pfd);
    CHECK(pf_ok, "H15B-5 ChoosePixelFormat/SetPixelFormat pf=%d", pf);
    if (pf_ok) {
        HGLRC ca = pCreate(dc1);
        HGLRC cb = pCreate(dc2);
        CHECK(ca && cb, "H15B-5 wglCreateContext");
        if (ca && cb) {
            /* Mark cb as used (b_used = true), then unbind so b_prev_owner == 0 */
            CHECK(pMC(dc2, cb), "H15B-5 bind cb");
            CHECK(pMC(NULL, NULL), "H15B-5 unbind cb");

            /* Trigger wglShareLists(ca, cb) with retry hook armed: must restore b->owner = 0! */
            CHECK(pShare(ca, cb), "H15B-5 wglShareLists(ca, cb)");

            /* Another thread must be able to bind cb without ERROR_BUSY (170)! */
            WglMakeArg wa = { dc2, cb, FALSE, 0 };
            HANDLE th = CreateThread(NULL, 0, wgl_make_worker, &wa, 0, NULL);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            CHECK(wa.ok && wa.gle != ERROR_BUSY, "H15B-5 worker wglMakeCurrent failed: ok=%d gle=%lu", wa.ok, (unsigned long)wa.gle);

            pDel(cb);
            pDel(ca);
        }
    }
    ReleaseDC(w1, dc1); ReleaseDC(w2, dc2);
    DestroyWindow(w1); DestroyWindow(w2);
    return g_fails ? 1 : 0;
}

/* =========================================================================
 * H15B-4: drag_by_setwindowpos atomic drag_capture rollback & grab-end race
 * ========================================================================= */
static volatile LONG g_h15b4_lbuttonup = 0;
static LRESULT CALLBACK h15b4_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_LBUTTONUP) InterlockedIncrement(&g_h15b4_lbuttonup);
    return DefWindowProcW(h, m, w, l);
}

static int run_child_drag_race(void)
{
    g_step = "H15B-4-child";
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = h15b4_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15B4_Drag";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, L"H15B4_Drag", L"drag", WS_POPUP | WS_VISIBLE, 10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "H15B-4 CreateWindowExW");
    if (!hwnd) return 1;

    SetCapture(hwnd);
    CHECK(GetCapture() == hwnd, "H15B-4 SetCapture");

    /* Step 0: failed grab must roll back drag_capture to NULL (window moves to 20,20; no WM_LBUTTONUP) */
    SetWindowPos(hwnd, NULL, 20, 20, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    RECT rc;
    GetWindowRect(hwnd, &rc);
    CHECK(rc.left == 20 && rc.top == 20, "H15B-4 step0 failed grab moved window (%ld,%ld)", (long)rc.left, (long)rc.top);
    CHECK(g_h15b4_lbuttonup == 0, "H15B-4 step0 no spurious WM_LBUTTONUP (got %ld)", (long)g_h15b4_lbuttonup);

    /* Step 1: immediate tt_user_on_grab_end during begin_grab must see drag_capture, queue WM_LBUTTONUP, and clear it */
    SetWindowPos(hwnd, NULL, 40, 40, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    GetWindowRect(hwnd, &rc);
    CHECK(rc.left == 20 && rc.top == 20, "H15B-4 step1 compositor drag kept SWP_NOMOVE (%ld,%ld)", (long)rc.left, (long)rc.top);
    CHECK(g_h15b4_lbuttonup == 1, "H15B-4 step1 grab-end synthesized WM_LBUTTONUP (got %ld)", (long)g_h15b4_lbuttonup);

    /* Step 2: subsequent drag must NOT be permanently wedged (drag_capture was cleared, not overwritten) */
    SetWindowPos(hwnd, NULL, 60, 60, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    GetWindowRect(hwnd, &rc);
    CHECK(rc.left == 20 && rc.top == 20, "H15B-4 step2 second drag engaged SWP_NOMOVE (%ld,%ld)", (long)rc.left, (long)rc.top);
    CHECK(g_h15b4_lbuttonup == 2, "H15B-4 step2 second drag synthesized WM_LBUTTONUP (got %ld)", (long)g_h15b4_lbuttonup);

    ReleaseCapture();
    DestroyWindow(hwnd);
    return g_fails ? 1 : 0;
}

/* =========================================================================
 * SIB-H15P4-14: GetCurrentDpiInfo uses GuestScratch for clamped user32 DPI exports
 * ========================================================================= */
typedef struct {
    INT  relative_scale;
    INT  min_relative_scale;
    INT  max_relative_scale;
    UINT cur_dpi;
    UINT scale_factor;
    UINT min_scale_factor;
    UINT max_scale_factor;
    UINT reserved;
} GDI_DPI_INFO_TEST_;

static void test_sib_h15p4_14_dpi_info(void)
{
    g_step = "SIB-H15P4-14";
    HMODULE hgdi = GetModuleHandleA("gdi32.dll");
    typedef LONG (WINAPI *pfn_GetCurrentDpiInfo)(HMONITOR, void *);
    pfn_GetCurrentDpiInfo pGcdi = (pfn_GetCurrentDpiInfo)(void *)GetProcAddress(hgdi, "GetCurrentDpiInfo");
    CHECK(pGcdi != NULL, "SIB-H15P4-14 GetCurrentDpiInfo export");
    if (!pGcdi) return;
    POINT pt = { 0, 0 };
    HMONITOR mon = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    CHECK(mon != NULL, "SIB-H15P4-14 MonitorFromPoint");
    if (!mon) return;
    GDI_DPI_INFO_TEST_ info;
    memset(&info, 0xCC, sizeof info);
    LONG st = pGcdi(mon, &info);
    CHECK(st == 0, "SIB-H15P4-14 GetCurrentDpiInfo st=0x%08lx (want 0)", (unsigned long)st);
    if (st == 0) {
        CHECK(info.cur_dpi >= 96 && info.scale_factor >= 100,
              "SIB-H15P4-14 dpi=%u scale=%u", info.cur_dpi, info.scale_factor);
    }
    /* Also test via win32u!NtGdiGetCurrentDpiInfo (runs on host syscall stack > 0x7FFEFFFF on non-LAA i386) */
    HMODULE hw32u = LoadLibraryA("win32u.dll");
    if (hw32u) {
        pfn_GetCurrentDpiInfo pNtGcdi = (pfn_GetCurrentDpiInfo)(void *)GetProcAddress(hw32u, "NtGdiGetCurrentDpiInfo");
        if (pNtGcdi) {
            memset(&info, 0xCC, sizeof info);
            st = pNtGcdi(mon, &info);
            CHECK(st == 0, "SIB-H15P4-14 NtGdiGetCurrentDpiInfo st=0x%08lx (want 0)", (unsigned long)st);
            if (st == 0) {
                CHECK(info.cur_dpi >= 96 && info.scale_factor >= 100,
                      "SIB-H15P4-14 NtGdi dpi=%u scale=%u", info.cur_dpi, info.scale_factor);
            }
        }
    }
}

/* =========================================================================
 * SIB-H15P5-12: DComp snapshot() IEEE-754 identity check (-0.0f matrix)
 * ========================================================================= */
static void test_sib_h15p5_12_dcomp_negzero(void)
{
    g_step = "SIB-H15P5-12";
    HMODULE hdc = LoadLibraryA("dcomp.dll");
    if (!hdc) return;
    typedef HRESULT (WINAPI *pfn_DCompCreate)(void *, const GUID *, void **);
    pfn_DCompCreate pCreate = (pfn_DCompCreate)(void *)GetProcAddress(hdc, "DCompositionCreateDevice");
    if (!pCreate) return;
    static const GUID G_IDCompDev = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
    void *dev = NULL;
    HRESULT hr = pCreate(NULL, &G_IDCompDev, &dev);
    CHECK(hr == S_OK && dev != NULL, "SIB-H15P5-12 DCompositionCreateDevice hr=0x%08lx", (unsigned long)hr);
    if (!dev) return;
    /* IDCompositionDevice::CreateVisual = slot 7, Commit = slot 3 */
    void *vis = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void **))VT(dev)[7])(dev, &vis);
    CHECK(hr == S_OK && vis != NULL, "SIB-H15P5-12 CreateVisual hr=0x%08lx", (unsigned long)hr);
    if (vis) {
        /* IDCompositionVisual::SetTransform(const D2D_MATRIX_3X2_F&) = slot 8 */
        float m[6] = { 1.0f, -0.0f, -0.0f, 1.0f, -0.0f, -0.0f };
        hr = ((HRESULT (WINAPI *)(void *, const float *))VT(vis)[8])(vis, m);
        CHECK(hr == S_OK, "SIB-H15P5-12 SetTransform(-0.0f identity) hr=0x%08lx", (unsigned long)hr);
        hr = ((HRESULT (WINAPI *)(void *))VT(dev)[3])(dev);
        CHECK(hr == S_OK, "SIB-H15P5-12 Commit hr=0x%08lx", (unsigned long)hr);
        ((ULONG (WINAPI *)(void *))VT(vis)[2])(vis);
    }
    ((ULONG (WINAPI *)(void *))VT(dev)[2])(dev);
}

/* =========================================================================
 * Tier 3 #9: wglWineExportDmaBufWINE preserves padding bytes 12..15
 * ========================================================================= */
static void test_tier3_wgl_dmabuf_padding(void *ro_page)
{
    g_step = "Tier3-9-wgl";
    HMODULE hgl = LoadLibraryA("opengl32.dll");
    if (!hgl) return;
    typedef BOOL (WINAPI *pfn_Supp)(void);
    typedef BOOL (WINAPI *pfn_Exp)(unsigned, unsigned, void *, int *);
    typedef void (WINAPI *pfn_Cls)(int);
    pfn_Supp pSupp = (pfn_Supp)(void *)GetProcAddress(hgl, "wglWineDmaBufExportSupportedWINE");
    pfn_Exp  pExp  = (pfn_Exp)(void *)GetProcAddress(hgl, "wglWineExportDmaBufWINE");
    pfn_Cls  pCls  = (pfn_Cls)(void *)GetProcAddress(hgl, "wglWineCloseDmaBufWINE");
    if (!pSupp || !pExp || !pCls) return; /* only exposed when TITANIA_WINE_DLLS includes exe */

    /* RO output pointer must fail cleanly without faulting */
    int fd = -1;
    CHECK(!pExp(1, 0x0DE1, ro_page, &fd), "Tier3-9 ro desc rejected");
    CHECK(!pExp(1, 0x0DE1, &fd, (int *)ro_page), "Tier3-9 ro fd rejected");

    if (!pSupp()) return;
    HWND w = CreateWindowExW(0, L"STATIC", L"glpad", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    if (!w) return;
    HDC dc = GetDC(w);
    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof pfd);
    pfd.nSize = sizeof pfd; pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA; pfd.cColorBits = 32;
    int fmt = ChoosePixelFormat(dc, &pfd);
    HGLRC rc = NULL;
    typedef HGLRC (WINAPI *pfn_C)(HDC);
    typedef BOOL  (WINAPI *pfn_M)(HDC, HGLRC);
    typedef BOOL  (WINAPI *pfn_D)(HGLRC);
    typedef void  (WINAPI *pfn_Gen)(int, unsigned *);
    typedef void  (WINAPI *pfn_Bind)(unsigned, unsigned);
    typedef void  (WINAPI *pfn_Tex)(unsigned, int, int, int, int, int, unsigned, unsigned, const void *);
    typedef void  (WINAPI *pfn_Del)(int, const unsigned *);
    pfn_C pC = (pfn_C)(void *)GetProcAddress(hgl, "wglCreateContext");
    pfn_M pM = (pfn_M)(void *)GetProcAddress(hgl, "wglMakeCurrent");
    pfn_D pD = (pfn_D)(void *)GetProcAddress(hgl, "wglDeleteContext");
    pfn_Gen pGen = (pfn_Gen)(void *)GetProcAddress(hgl, "glGenTextures");
    pfn_Bind pBind = (pfn_Bind)(void *)GetProcAddress(hgl, "glBindTexture");
    pfn_Tex pTex = (pfn_Tex)(void *)GetProcAddress(hgl, "glTexImage2D");
    pfn_Del pDel = (pfn_Del)(void *)GetProcAddress(hgl, "glDeleteTextures");
    if (fmt > 0 && SetPixelFormat(dc, fmt, &pfd) && pC && pM && pD && (rc = pC(dc)) != NULL && pM(dc, rc)) {
        struct { UINT fourcc, stride, offset; unsigned long long modifier; } d;
        memset(&d, 0xA5, sizeof d);
        unsigned tex = 0;
        pGen(1, &tex);
        pBind(0x0DE1, tex);
        pTex(0x0DE1, 0, 0x8058 /* GL_RGBA8 */, 64, 32, 0, 0x1908 /* GL_RGBA */, 0x1401 /* GL_UNSIGNED_BYTE */, NULL);
        fd = -1;
        BOOL ok = pExp(tex, 0x0DE1, &d, &fd);
        CHECK(ok && fd >= 0 && d.fourcc != 0 && d.stride >= 64 * 4, "Tier3-9 dmabuf export ok=%d fd=%d", ok, fd);
        const unsigned char *p = (const unsigned char *)&d;
        CHECK(p[12] == 0xA5 && p[13] == 0xA5 && p[14] == 0xA5 && p[15] == 0xA5,
              "Tier3-9 padding clobbered: %02x %02x %02x %02x", p[12], p[13], p[14], p[15]);
        if (fd >= 0) pCls(fd);
        pDel(1, &tex);
        pM(NULL, NULL);
    }
    if (rc && pD) pD(rc);
    ReleaseDC(w, dc);
    DestroyWindow(w);
}

/* =========================================================================
 * SIB-H15-8: dcomp install_factory_hook validates tt_code_callable + AppCall + GuestScratch
 * ========================================================================= */
static BOOL write_synth_dxgi_dll(const WCHAR *path, BOOL nx_export)
{
    unsigned char buf[0x600];
    memset(buf, 0, sizeof buf);
    /* DOS header */
    buf[0] = 'M'; buf[1] = 'Z';
    *(DWORD *)(buf + 0x3C) = 0x80;
    /* PE signature */
    memcpy(buf + 0x80, "PE\0\0", 4);
    IMAGE_FILE_HEADER *fh = (IMAGE_FILE_HEADER *)(buf + 0x84);
#ifdef _WIN64
    fh->Machine = 0x8664;
    fh->SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    fh->Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    IMAGE_OPTIONAL_HEADER64 *oh = (IMAGE_OPTIONAL_HEADER64 *)(fh + 1);
    oh->Magic = 0x020B;
    oh->ImageBase = 0x180000000ULL;
#else
    fh->Machine = 0x014C;
    fh->SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32);
    fh->Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_32BIT_MACHINE;
    IMAGE_OPTIONAL_HEADER32 *oh = (IMAGE_OPTIONAL_HEADER32 *)(fh + 1);
    oh->Magic = 0x010B;
    oh->ImageBase = 0x10000000u;
#endif
    fh->NumberOfSections = 2;
    oh->AddressOfEntryPoint = 0x1000;
    oh->SectionAlignment = 0x1000;
    oh->FileAlignment = 0x200;
    oh->MajorOperatingSystemVersion = 6;
    oh->MajorSubsystemVersion = 6;
    oh->SizeOfImage = 0x3000;
    oh->SizeOfHeaders = 0x200;
    oh->Subsystem = 3;
    oh->DllCharacteristics = 0x0140; /* DYNAMIC_BASE | NX_COMPAT */
    oh->NumberOfRvaAndSizes = 16;
    oh->DataDirectory[0].VirtualAddress = 0x2000;
    oh->DataDirectory[0].Size = 0x98;

    IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)((unsigned char *)oh + fh->SizeOfOptionalHeader);
    memcpy(sec[0].Name, ".text", 5);
    sec[0].Misc.VirtualSize = 0x100;
    sec[0].VirtualAddress = 0x1000;
    sec[0].SizeOfRawData = 0x200;
    sec[0].PointerToRawData = 0x200;
    sec[0].Characteristics = 0x60000020u; /* CODE | EXEC | READ */

    memcpy(sec[1].Name, ".data", 5);
    sec[1].Misc.VirtualSize = 0x200;
    sec[1].VirtualAddress = 0x2000;
    sec[1].SizeOfRawData = 0x200;
    sec[1].PointerToRawData = 0x400;
    sec[1].Characteristics = 0xC0000040u; /* INITIALIZED_DATA | READ | WRITE (NO EXEC!) */

    /* .text @ file offset 0x200: DllMain (0x1000) + CreateDXGIFactory1 stub (0x1020) */
#ifdef _WIN64
    static const unsigned char dm[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
    static const unsigned char fn[] = {
        0x48, 0x89, 0x0D, 0xD9, 0x10, 0x00, 0x00, /* mov [rip+0x10d9], rcx (0x2100) */
        0x48, 0x89, 0x15, 0xDA, 0x10, 0x00, 0x00, /* mov [rip+0x10da], rdx (0x2108) */
        0xB8, 0x05, 0x40, 0x00, 0x80, 0xC3        /* mov eax, E_FAIL; ret */
    };
#else
    static const unsigned char dm[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC2, 0x0C, 0x00 };
    static const unsigned char fn[] = {
        0xE8, 0x00, 0x00, 0x00, 0x00,             /* call +0 -> base+0x1025 */
        0x59,                                     /* pop ecx */
        0x8B, 0x44, 0x24, 0x04,                   /* mov eax, [esp+4] */
        0x89, 0x81, 0xDB, 0x10, 0x00, 0x00,       /* mov [ecx+0x10db], eax (0x2100) */
        0x8B, 0x44, 0x24, 0x08,                   /* mov eax, [esp+8] */
        0x89, 0x81, 0xDF, 0x10, 0x00, 0x00,       /* mov [ecx+0x10df], eax (0x2104) */
        0xB8, 0x05, 0x40, 0x00, 0x80,             /* mov eax, E_FAIL */
        0xC2, 0x08, 0x00                          /* ret 8 */
    };
#endif
    memcpy(buf + 0x200, dm, sizeof dm);
    memcpy(buf + 0x220, fn, sizeof fn);

    /* .data @ file offset 0x400 (RVA 0x2000): Export Directory + NX stub @ 0x2080 + g_seen @ 0x2100 */
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(buf + 0x400);
    ed->Name = 0x2060;
    ed->Base = 1;
    ed->NumberOfFunctions = 2;
    ed->NumberOfNames = 2;
    ed->AddressOfFunctions = 0x2040;
    ed->AddressOfNames = 0x2048;
    ed->AddressOfNameOrdinals = 0x2050;
    DWORD *eats = (DWORD *)(buf + 0x440);
    eats[0] = nx_export ? 0x20B0u : 0x1020u;
    eats[1] = 0x2100u;
    DWORD *names = (DWORD *)(buf + 0x448);
    names[0] = 0x2070u;
    names[1] = 0x2090u;
    WORD *ords = (WORD *)(buf + 0x450);
    ords[0] = 0;
    ords[1] = 1;
    memcpy(buf + 0x460, "dxgi.dll", 9);
    memcpy(buf + 0x470, "CreateDXGIFactory1", 19);
    memcpy(buf + 0x490, "g_seen", 7);
    buf[0x4B0] = 0xC3; /* ret inside RW non-exec .data! */

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, buf, sizeof buf, &wr, NULL) && wr == sizeof buf;
    CloseHandle(hf);
    return ok;
}

static int run_child_dcomp_dxgi(BOOL nx_export)
{
    g_step = nx_export ? "SIB-H15-8-nx" : "SIB-H15-8-scratch";
    WCHAR tmpdir[MAX_PATH], dir[MAX_PATH], path[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tmpdir)) return 1;
    wsprintfW(dir, L"%sh15b_dxgi_%lu_%d", tmpdir, (unsigned long)GetCurrentProcessId(), nx_export ? 1 : 0);
    CreateDirectoryW(dir, NULL);
    wsprintfW(path, L"%s\\dxgi.dll", dir);
    CHECK(write_synth_dxgi_dll(path, nx_export), "SIB-H15-8 write synth dxgi.dll");
    HMODULE hdx = LoadLibraryW(path);
    CHECK(hdx != NULL, "SIB-H15-8 LoadLibraryW synth dxgi.dll");
    if (hdx) {
        HMODULE hdc = LoadLibraryA("dcomp.dll");
        CHECK(hdc != NULL, "SIB-H15-8 LoadLibrary dcomp.dll");
        if (hdc) {
            typedef HRESULT (WINAPI *pfn_DCompCreate)(void *, const GUID *, void **);
            pfn_DCompCreate pCreate = (pfn_DCompCreate)(void *)GetProcAddress(hdc, "DCompositionCreateDevice");
            CHECK(pCreate != NULL, "SIB-H15-8 DCompositionCreateDevice");
            if (pCreate) {
                static const GUID G_IDCompDev = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
                void *dev = NULL;
                HRESULT hr = pCreate(NULL, &G_IDCompDev, &dev);
                CHECK(hr == S_OK && dev != NULL, "SIB-H15-8 DCompositionCreateDevice hr=0x%08lx", (unsigned long)hr);
                if (dev) ((ULONG (WINAPI *)(void *))VT(dev)[2])(dev);
                if (!nx_export) {
                    uintptr_t *seen = (uintptr_t *)(void *)GetProcAddress(hdx, "g_seen");
                    CHECK(seen && seen[0] != 0 && seen[1] != 0, "SIB-H15-8 CreateDXGIFactory1 invoked");
#ifdef __i386__
                    if (seen) {
                        CHECK(seen[0] <= 0x7FFEFFFFu && seen[1] <= 0x7FFEFFFFu,
                              "SIB-H15-8 non-LAA i386 args must be <= 0x7FFEFFFF: riid=0x%lx ppf=0x%lx",
                              (unsigned long)seen[0], (unsigned long)seen[1]);
                    }
#endif
                }
            }
        }
        FreeLibrary(hdx);
    }
    DeleteFileW(path);
    RemoveDirectoryW(dir);
    return g_fails ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        if (!strcmp(argv[1], "--child-rgn-oom")) return run_child_rgn_oom();
        if (!strcmp(argv[1], "--child-lut16-oom")) return test_16bpp_readback("H15B-17-oom");
        if (!strcmp(argv[1], "--child-qdc-hi")) return run_child_qdc_hi();
        if (!strcmp(argv[1], "--child-wgl-retry")) return run_child_wgl_retry();
        if (!strcmp(argv[1], "--child-drag-race")) return run_child_drag_race();
        if (!strcmp(argv[1], "--child-dcomp-dxgi-nx")) return run_child_dcomp_dxgi(TRUE);
        if (!strcmp(argv[1], "--child-dcomp-dxgi-scratch")) return run_child_dcomp_dxgi(FALSE);
    }

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "ro_page");

    test_h15b1_peek_sendmessage();
    test_h15b6_d3d10_mask(ro_page);
    test_h15b10_classdc_dcex_leak();
    test_h15b11_dcomp_latency();
    test_h15b12_ddraw_pitch();
    test_h15b13_h15b16_gdi_opm();
    test_sib_h15p4_14_dpi_info();
    test_sib_h15p5_12_dcomp_negzero();
    test_tier3_wgl_dmabuf_padding(ro_page);

    /* Normal-path checks for H15B-14 and H15B-17 */
    g_step = "H15B-14-normal";
    HRGN re = CreateEllipticRgn(0, 0, 20, 20);
    HRGN rr = CreateRoundRectRgn(0, 0, 20, 20, 6, 6);
    POINT pts[3] = { {0, 0}, {20, 0}, {10, 20} };
    INT cnt = 3;
    HRGN rp = CreatePolyPolygonRgn(pts, &cnt, 1, ALTERNATE);
    CHECK(re && rr && rp, "H15B-14 normal region creation");
    if (re) DeleteObject(re);
    if (rr) DeleteObject(rr);
    if (rp) DeleteObject(rp);

    test_16bpp_readback("H15B-17-normal");

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H15B_WIN_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H15B_WIN_1440 OK\n");
    return 0;
}
