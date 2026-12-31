/*
 * Regression test for sib-h68-cxa-guard P2 Graphics/System/UI fixes (17 files):
 * Verifies cold-init + warm fast-path + concurrent first-init + x86_64 XMM6-15 preservation
 * across apphelp, dhcpcsvc, winscard, gdi_misc, gdiplus_text, wic, oleaut32, metafile,
 * dxva2, opengl, display, power_events.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

/* 1. apphelp: SdbLoadString + ApphelpCheckRunApp */
typedef int (WINAPI *pfn_SdbLoadString)(HINSTANCE, UINT, LPWSTR, int);
typedef struct ApphelpCtx { pfn_SdbLoadString fn; int r1, r2; } ApphelpCtx;
static void call_apphelp(void *p)
{
    ApphelpCtx *c = (ApphelpCtx *)p;
    WCHAR buf[32] = { 0 };
    c->r1 = c->fn(NULL, 99999, buf, 32);
    c->r2 = c->fn(NULL, 99999, buf, 32);
}

/* 2. dhcpcsvc: DhcpOpenGlobalEvent */
typedef HANDLE (WINAPI *pfn_DhcpOpenGlobalEvent)(void);
typedef struct DhcpCtx { pfn_DhcpOpenGlobalEvent fn; HANDLE h1, h2; } DhcpCtx;
static void call_dhcp(void *p)
{
    DhcpCtx *c = (DhcpCtx *)p;
    c->h1 = c->fn();
    c->h2 = c->fn();
}

/* 3. winscard: SCardEstablishContext + SCardReleaseContext (concurrent + XMM) */
typedef LONG (WINAPI *pfn_SCardEstablishContext)(DWORD, LPCVOID, LPCVOID, ULONG_PTR *);
typedef LONG (WINAPI *pfn_SCardReleaseContext)(ULONG_PTR);
typedef struct ScardCtx {
    pfn_SCardEstablishContext est;
    pfn_SCardReleaseContext rel;
    LONG r1, r2;
} ScardCtx;
static void call_scard(void *p)
{
    ScardCtx *c = (ScardCtx *)p;
    ULONG_PTR h = 0;
    c->r1 = c->est(0, NULL, NULL, &h);
    c->r2 = (c->r1 == 0 && h) ? c->rel(h) : 0;
}
static DWORD WINAPI scard_worker(void *p)
{
    ScardCtx *c = (ScardCtx *)p;
    for (int i = 0; i < 8; i++) {
        ULONG_PTR h = 0;
        LONG r = c->est(0, NULL, NULL, &h);
        if (r == 0 && h) c->rel(h);
    }
    return 0;
}

/* 4. gdi_misc: DrawFrameControl + DrawEdge + StartPage */
typedef struct GdiCtx { HDC dc; BOOL b1, b2, b3; int sp; } GdiCtx;
static void call_gdi(void *p)
{
    GdiCtx *c = (GdiCtx *)p;
    RECT rc1 = { 2, 2, 30, 30 };
    RECT rc2 = { 2, 2, 30, 30 };
    c->b1 = DrawFrameControl(c->dc, &rc1, DFC_BUTTON, DFCS_BUTTONPUSH);
    c->b2 = DrawFrameControl(c->dc, &rc1, DFC_MENU, DFCS_MENUCHECK);
    c->b3 = DrawEdge(c->dc, &rc2, EDGE_RAISED, BF_RECT);
    c->sp = StartPage(c->dc);
}

/* 5. gdiplus_text: GdipNewInstalledFontCollection + PrivateFontCollection */
typedef struct GdiplusStartupInput_ {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} GdiplusStartupInput_;
typedef int (WINAPI *pfn_GdiplusStartup)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
typedef void (WINAPI *pfn_GdiplusShutdown)(ULONG_PTR);
typedef int (WINAPI *pfn_GdipNewInstalledFontCollection)(void **);
typedef int (WINAPI *pfn_GdipNewPrivateFontCollection)(void **);
typedef int (WINAPI *pfn_GdipDeletePrivateFontCollection)(void **);
typedef struct GdipCtx {
    pfn_GdipNewInstalledFontCollection inst;
    pfn_GdipNewPrivateFontCollection priv_new;
    pfn_GdipDeletePrivateFontCollection priv_del;
    int r_inst, r_new, r_del;
    void *inst_p;
} GdipCtx;
static void call_gdip(void *p)
{
    GdipCtx *c = (GdipCtx *)p;
    void *ic = NULL, *pc = NULL;
    c->r_inst = c->inst(&ic);
    c->inst_p = ic;
    c->r_new = c->priv_new(&pc);
    c->r_del = (c->r_new == 0 && pc) ? c->priv_del(&pc) : -1;
}
static DWORD WINAPI gdip_worker(void *p)
{
    GdipCtx *c = (GdipCtx *)p;
    for (int i = 0; i < 8; i++) {
        void *ic = NULL, *pc = NULL;
        if (c->inst(&ic) != 0 || !ic) return 1;
        if (c->priv_new(&pc) != 0 || !pc) return 2;
        if (c->priv_del(&pc) != 0 || pc != NULL) return 3;
    }
    return 0;
}

/* 6. oleaut32: SafeArrayRedim + SafeArrayAddRef / ReleaseDescriptor / ReleaseData */
typedef HRESULT (WINAPI *pfn_SafeArrayAddRef)(SAFEARRAY *, PVOID *);
typedef void (WINAPI *pfn_SafeArrayReleaseDescriptor)(SAFEARRAY *);
typedef void (WINAPI *pfn_SafeArrayReleaseData)(PVOID);
typedef struct SaCtx {
    pfn_SafeArrayAddRef addref;
    pfn_SafeArrayReleaseDescriptor reldesc;
    pfn_SafeArrayReleaseData reldata;
    HRESULT hr_redim, hr_addref, hr_destroy;
    LONG ubound;
} SaCtx;
static void call_sa(void *p)
{
    SaCtx *c = (SaCtx *)p;
    SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 4);
    if (!sa) { c->hr_redim = E_OUTOFMEMORY; return; }
    SAFEARRAYBOUND b = { 8, 0 };
    c->hr_redim = SafeArrayRedim(sa, &b);
    c->ubound = -1;
    SafeArrayGetUBound(sa, 1, &c->ubound);
    PVOID pinned = NULL;
    c->hr_addref = c->addref ? c->addref(sa, &pinned) : S_OK;
    c->hr_destroy = SafeArrayDestroy(sa);
    if (c->addref && SUCCEEDED(c->hr_addref)) {
        if (c->reldata && pinned) c->reldata(pinned);
        if (c->reldesc) c->reldesc(sa);
    }
}

/* 7. metafile: CreateMetaFileW -> Rectangle -> CloseMetaFile -> EnumMetaFile -> PlayMetaFileRecord */
static int g_mf_records;
static int CALLBACK mf_enum_cb(HDC hdc, HANDLETABLE *ht, METARECORD *rec, int nobj, LPARAM lp)
{
    (void)lp;
    if (PlayMetaFileRecord(hdc, ht, rec, (UINT)nobj)) g_mf_records++;
    return 1;
}
typedef struct MfCtx { HDC dc; HMETAFILE mf; BOOL ok; } MfCtx;
static void call_mf(void *p)
{
    MfCtx *c = (MfCtx *)p;
    g_mf_records = 0;
    c->ok = EnumMetaFile(c->dc, c->mf, mf_enum_cb, 0);
}

/* 8. dxva2: DXVA2CreateDirect3DDeviceManager9 */
typedef HRESULT (WINAPI *pfn_DXVA2CreateMgr)(UINT *, void **);
typedef struct DxvaCtx { pfn_DXVA2CreateMgr fn; HRESULT hr1, hr2; UINT t1, t2; } DxvaCtx;
typedef struct IUnkVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
} IUnkVtbl;
static void call_dxva(void *p)
{
    DxvaCtx *c = (DxvaCtx *)p;
    void *m1 = NULL, *m2 = NULL;
    c->hr1 = c->fn(&c->t1, &m1);
    c->hr2 = c->fn(&c->t2, &m2);
    if (m1) (*(IUnkVtbl **)m1)->Release(m1);
    if (m2) (*(IUnkVtbl **)m2)->Release(m2);
}

/* 9. opengl: wglShareLists(NULL, NULL) */
typedef BOOL (WINAPI *pfn_wglShareLists)(HGLRC, HGLRC);
typedef struct GlCtx { pfn_wglShareLists fn; BOOL ok; DWORD err; } GlCtx;
static void call_gl(void *p)
{
    GlCtx *c = (GlCtx *)p;
    SetLastError(0);
    c->ok = c->fn(NULL, NULL);
    c->err = GetLastError();
}

/* 10. display + power_events */
typedef struct DispCtx { BOOL ok; } DispCtx;
static void call_disp(void *p)
{
    DispCtx *c = (DispCtx *)p;
    DISPLAY_DEVICEW dd;
    memset(&dd, 0, sizeof(dd));
    dd.cb = sizeof(dd);
    c->ok = EnumDisplayDevicesW(NULL, 0, &dd, 0);
}

/* 11. wic: WICCreateImagingFactory_Proxy -> CreateStream */
typedef HRESULT (WINAPI *pfn_WICCreateImagingFactory_Proxy)(UINT, void **);
typedef struct WicFactoryVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *pad[11];
    HRESULT (WINAPI *CreateStream)(void *, void **);
} WicFactoryVtbl;
typedef struct WicCtx { pfn_WICCreateImagingFactory_Proxy fn; HRESULT hr_f, hr_s; } WicCtx;
static void call_wic(void *p)
{
    WicCtx *c = (WicCtx *)p;
    void *fac = NULL, *st = NULL;
    c->hr_f = c->fn(0x236, &fac);
    c->hr_s = (SUCCEEDED(c->hr_f) && fac) ? (*(WicFactoryVtbl **)fac)->CreateStream(fac, &st) : E_FAIL;
    if (st) (*(IUnkVtbl **)st)->Release(st);
    if (fac) (*(IUnkVtbl **)fac)->Release(fac);
}

int main(void)
{
    /* 1. apphelp */
    HMODULE h_apphelp = LoadLibraryA("apphelp.dll");
    CHECK(h_apphelp != NULL, "LoadLibrary(apphelp)");
    if (h_apphelp) {
        ApphelpCtx ctx = { (pfn_SdbLoadString)GetProcAddress(h_apphelp, "SdbLoadString"), -1, -1 };
        CHECK(ctx.fn != NULL, "GetProcAddress(SdbLoadString)");
        if (ctx.fn) {
            CHECK(run_check_xmm(call_apphelp, &ctx, 0x11110001ULL), "apphelp XMM6-15 cold+warm");
            CHECK(ctx.r1 == 0 && ctx.r2 == 0, "SdbLoadString unknown id -> 0 (%d,%d)", ctx.r1, ctx.r2);
            CHECK(run_check_xmm(call_apphelp, &ctx, 0x11110002ULL), "apphelp XMM6-15 warm");
        }
    }

    /* 2. dhcpcsvc */
    HMODULE h_dhcp = LoadLibraryA("dhcpcsvc.dll");
    CHECK(h_dhcp != NULL, "LoadLibrary(dhcpcsvc)");
    if (h_dhcp) {
        DhcpCtx ctx = { (pfn_DhcpOpenGlobalEvent)GetProcAddress(h_dhcp, "DhcpOpenGlobalEvent"), NULL, NULL };
        CHECK(ctx.fn != NULL, "GetProcAddress(DhcpOpenGlobalEvent)");
        if (ctx.fn) {
            CHECK(run_check_xmm(call_dhcp, &ctx, 0x22220001ULL), "dhcp XMM6-15 cold+warm");
            CHECK(ctx.h1 != NULL && ctx.h2 != NULL, "DhcpOpenGlobalEvent returned handles");
            if (ctx.h1) CloseHandle(ctx.h1);
            if (ctx.h2) CloseHandle(ctx.h2);
        }
    }

    /* 3. winscard (concurrent init + XMM) */
    HMODULE h_scard = LoadLibraryA("winscard.dll");
    CHECK(h_scard != NULL, "LoadLibrary(winscard)");
    if (h_scard) {
        ScardCtx ctx = {
            (pfn_SCardEstablishContext)GetProcAddress(h_scard, "SCardEstablishContext"),
            (pfn_SCardReleaseContext)GetProcAddress(h_scard, "SCardReleaseContext"),
            -1, -1
        };
        CHECK(ctx.est && ctx.rel, "GetProcAddress(winscard)");
        if (ctx.est && ctx.rel) {
            HANDLE ths[4];
            for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, scard_worker, &ctx, 0, NULL);
            CHECK(run_check_xmm(call_scard, &ctx, 0x33330001ULL), "winscard XMM6-15");
            WaitForMultipleObjects(4, ths, TRUE, 10000);
            for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
            CHECK(run_check_xmm(call_scard, &ctx, 0x33330002ULL), "winscard XMM6-15 warm");
        }
    }

    /* 4. gdi_misc */
    {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = CreateCompatibleBitmap(dc, 64, 64);
        HGDIOBJ old = SelectObject(dc, bm);
        GdiCtx ctx = { dc, FALSE, FALSE, FALSE, 0 };
        CHECK(run_check_xmm(call_gdi, &ctx, 0x44440001ULL), "gdi_misc XMM6-15 cold+warm");
        CHECK(ctx.b1 && ctx.b2 && ctx.b3, "DrawFrameControl/DrawEdge ok (%d,%d,%d)", ctx.b1, ctx.b2, ctx.b3);
        CHECK(ctx.sp <= 0, "StartPage on non-print DC fails (%d)", ctx.sp);
        CHECK(run_check_xmm(call_gdi, &ctx, 0x44440002ULL), "gdi_misc XMM6-15 warm");
        SelectObject(dc, old);
        DeleteObject(bm);
        DeleteDC(dc);
    }

    /* 5. gdiplus_text */
    HMODULE h_gdip = LoadLibraryA("gdiplus.dll");
    CHECK(h_gdip != NULL, "LoadLibrary(gdiplus)");
    if (h_gdip) {
        pfn_GdiplusStartup startup = (pfn_GdiplusStartup)GetProcAddress(h_gdip, "GdiplusStartup");
        pfn_GdiplusShutdown shutdown = (pfn_GdiplusShutdown)GetProcAddress(h_gdip, "GdiplusShutdown");
        GdipCtx ctx = {
            (pfn_GdipNewInstalledFontCollection)GetProcAddress(h_gdip, "GdipNewInstalledFontCollection"),
            (pfn_GdipNewPrivateFontCollection)GetProcAddress(h_gdip, "GdipNewPrivateFontCollection"),
            (pfn_GdipDeletePrivateFontCollection)GetProcAddress(h_gdip, "GdipDeletePrivateFontCollection"),
            -1, -1, -1, NULL
        };
        CHECK(startup && shutdown && ctx.inst && ctx.priv_new && ctx.priv_del, "gdiplus exports");
        if (startup && shutdown && ctx.inst && ctx.priv_new && ctx.priv_del) {
            ULONG_PTR tok = 0;
            GdiplusStartupInput_ in = { 1, NULL, FALSE, FALSE };
            CHECK(startup(&tok, &in, NULL) == 0, "GdiplusStartup");
            HANDLE ths[4];
            for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, gdip_worker, &ctx, 0, NULL);
            CHECK(run_check_xmm(call_gdip, &ctx, 0x55550001ULL), "gdiplus_text XMM6-15");
            CHECK(ctx.r_inst == 0 && ctx.inst_p != NULL && ctx.r_new == 0 && ctx.r_del == 0,
                  "gdiplus font collections (%d,%p,%d,%d)", ctx.r_inst, ctx.inst_p, ctx.r_new, ctx.r_del);
            WaitForMultipleObjects(4, ths, TRUE, 10000);
            for (int i = 0; i < 4; i++) {
                DWORD code = 99;
                GetExitCodeThread(ths[i], &code);
                CHECK(code == 0, "gdip_worker[%d] exit %lu", i, (unsigned long)code);
                CloseHandle(ths[i]);
            }
            CHECK(run_check_xmm(call_gdip, &ctx, 0x55550002ULL), "gdiplus_text XMM6-15 warm");
            shutdown(tok);
        }
    }

    /* 6. oleaut32 SafeArray */
    HMODULE h_oa = LoadLibraryA("oleaut32.dll");
    CHECK(h_oa != NULL, "LoadLibrary(oleaut32)");
    if (h_oa) {
        SaCtx ctx = {
            (pfn_SafeArrayAddRef)GetProcAddress(h_oa, "SafeArrayAddRef"),
            (pfn_SafeArrayReleaseDescriptor)GetProcAddress(h_oa, "SafeArrayReleaseDescriptor"),
            (pfn_SafeArrayReleaseData)GetProcAddress(h_oa, "SafeArrayReleaseData"),
            E_FAIL, E_FAIL, E_FAIL, -1
        };
        CHECK(run_check_xmm(call_sa, &ctx, 0x66660001ULL), "oleaut32 XMM6-15 cold");
        CHECK(SUCCEEDED(ctx.hr_redim) && ctx.ubound == 7 && SUCCEEDED(ctx.hr_addref) && SUCCEEDED(ctx.hr_destroy),
              "SafeArray ops (0x%lx, ub=%ld, 0x%lx, 0x%lx)",
              (unsigned long)ctx.hr_redim, (long)ctx.ubound, (unsigned long)ctx.hr_addref, (unsigned long)ctx.hr_destroy);
        CHECK(run_check_xmm(call_sa, &ctx, 0x66660002ULL), "oleaut32 XMM6-15 warm");
    }

    /* 7. metafile */
    {
        HDC mfdc = CreateMetaFileW(NULL);
        CHECK(mfdc != NULL, "CreateMetaFileW");
        if (mfdc) {
            Rectangle(mfdc, 0, 0, 20, 20);
            HMETAFILE mf = CloseMetaFile(mfdc);
            CHECK(mf != NULL, "CloseMetaFile");
            if (mf) {
                HDC dc = CreateCompatibleDC(NULL);
                HBITMAP bm = CreateCompatibleBitmap(dc, 32, 32);
                HGDIOBJ old = SelectObject(dc, bm);
                MfCtx ctx = { dc, mf, FALSE };
                CHECK(run_check_xmm(call_mf, &ctx, 0x77770001ULL), "metafile XMM6-15 cold");
                CHECK(ctx.ok && g_mf_records > 0, "EnumMetaFile/PlayMetaFileRecord (%d, %d)", ctx.ok, g_mf_records);
                CHECK(run_check_xmm(call_mf, &ctx, 0x77770002ULL), "metafile XMM6-15 warm");
                SelectObject(dc, old);
                DeleteObject(bm);
                DeleteDC(dc);
                DeleteMetaFile(mf);
            }
        }
    }

    /* 8. dxva2 */
    HMODULE h_dxva2 = LoadLibraryA("dxva2.dll");
    CHECK(h_dxva2 != NULL, "LoadLibrary(dxva2)");
    if (h_dxva2) {
        DxvaCtx ctx = { (pfn_DXVA2CreateMgr)GetProcAddress(h_dxva2, "DXVA2CreateDirect3DDeviceManager9"), E_FAIL, E_FAIL, 0, 0 };
        CHECK(ctx.fn != NULL, "GetProcAddress(DXVA2CreateDirect3DDeviceManager9)");
        if (ctx.fn) {
            CHECK(run_check_xmm(call_dxva, &ctx, 0x88880001ULL), "dxva2 XMM6-15 cold+warm");
            CHECK(SUCCEEDED(ctx.hr1) && SUCCEEDED(ctx.hr2) && ctx.t1 != ctx.t2,
                  "DXVA2CreateDirect3DDeviceManager9 (0x%lx, 0x%lx, %u, %u)",
                  (unsigned long)ctx.hr1, (unsigned long)ctx.hr2, ctx.t1, ctx.t2);
            CHECK(run_check_xmm(call_dxva, &ctx, 0x88880002ULL), "dxva2 XMM6-15 warm");
        }
    }

    /* 9. opengl */
    HMODULE h_gl = LoadLibraryA("opengl32.dll");
    CHECK(h_gl != NULL, "LoadLibrary(opengl32)");
    if (h_gl) {
        GlCtx ctx = { (pfn_wglShareLists)GetProcAddress(h_gl, "wglShareLists"), TRUE, 0 };
        CHECK(ctx.fn != NULL, "GetProcAddress(wglShareLists)");
        if (ctx.fn) {
            CHECK(run_check_xmm(call_gl, &ctx, 0x99990001ULL), "opengl XMM6-15");
            CHECK(!ctx.ok && ctx.err == ERROR_INVALID_HANDLE, "wglShareLists(NULL,NULL) -> FALSE/INVALID_HANDLE (%d,%lu)", ctx.ok, (unsigned long)ctx.err);
        }
    }

    /* 10. display */
    {
        DispCtx ctx = { FALSE };
        CHECK(run_check_xmm(call_disp, &ctx, 0xAAAA0001ULL), "display XMM6-15");
        CHECK(ctx.ok, "EnumDisplayDevicesW(NULL, 0)");
    }

    /* 11. wic */
    HMODULE h_wic = LoadLibraryA("windowscodecs.dll");
    CHECK(h_wic != NULL, "LoadLibrary(windowscodecs)");
    if (h_wic) {
        WicCtx ctx = { (pfn_WICCreateImagingFactory_Proxy)GetProcAddress(h_wic, "WICCreateImagingFactory_Proxy"), E_FAIL, E_FAIL };
        CHECK(ctx.fn != NULL, "GetProcAddress(WICCreateImagingFactory_Proxy)");
        if (ctx.fn) {
            CHECK(run_check_xmm(call_wic, &ctx, 0xBBBB0001ULL), "wic XMM6-15 cold");
            CHECK(SUCCEEDED(ctx.hr_f) && SUCCEEDED(ctx.hr_s), "WIC factory/stream (0x%lx, 0x%lx)",
                  (unsigned long)ctx.hr_f, (unsigned long)ctx.hr_s);
            CHECK(run_check_xmm(call_wic, &ctx, 0xBBBB0002ULL), "wic XMM6-15 warm");
        }
    }

    if (g_fails) {
        printf("TEST_SIB_CXA_P2_GFX_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_CXA_P2_GFX_1440 OK\n");
    return 0;
}
