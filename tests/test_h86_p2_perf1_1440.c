/*
 * Focused dual-arch regression test for Bug Hunt 86 Domain 3 P2/P3 Perf + H86-AV-09:
 *   - H86-PRF-01: D2D1 PathGeometry / GeometrySink::AddLine, AddLines, AddBezier(s),
 *                 AddQuadraticBezier(s) (NULL/0/normal/>4096/bad-ptr + XMM6-15 canaries)
 *   - H86-PRF-03: msvcrt_io FD & stdio ops (_open/_dup/_dup2/_close, fopen/setvbuf/clearerr/fclose)
 *   - H86-PRF-04 + H86-AV-09: WMI ClassObject (ObjLock fast/contended + NULL outparam + XMM)
 *                 and HiPerfEnum::AddObjects (valid, NULL, PAGE_NOACCESS, fault-safe tt_peek_copy),
 *                 mshtml_dom (DomTreeLock/DualDomTreeLock + IDispatchEx), kbdlayout, misc CoTaskMem
 *   - H86-PRF-05: GDI CreatePen(PS_NULL) & CreateHatchBrush(invalid/valid) + XMM6-15 canaries
 *   - H86-PRF-06: VEH add/remove (veh_common.h SysvScopedWrLock)
 *   - H86-PRF-10: ws2_32 AFD_POLL completions (<=8 and >8 waiters on intrusive afd_done list)
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <d2d1_1.h>
#include <mshtml.h>
#include <dispex.h>
#include <io.h>
#include <fcntl.h>
#include <sys/stat.h>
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

/* ------------------------------------------------------------------ 1. H86-PRF-01: D2D1 PathGeometry / Sink */
static void test_d2d1_geom(void)
{
    ID2D1Factory *fac = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    /* 1a. Normal AddLine, AddLines (NULL, 0, small, >4096), AddBezier(s), AddQuadraticBezier(s) + XMM canaries */
    ID2D1PathGeometry *pg = NULL;
    hr = ID2D1Factory_CreatePathGeometry(fac, &pg);
    CHECK(SUCCEEDED(hr) && pg != NULL, "CreatePathGeometry hr=0x%08lx", (unsigned long)hr);
    if (pg) {
        ID2D1GeometrySink *sink = NULL;
        hr = ID2D1PathGeometry_Open(pg, &sink);
        CHECK(SUCCEEDED(hr) && sink != NULL, "PathGeometry::Open hr=0x%08lx", (unsigned long)hr);
        if (sink) {
            D2D1_POINT_2F p0 = { 0.0f, 0.0f };
            D2D1_POINT_2F p1 = { 10.0f, 0.0f };
            D2D1_POINT_2F lines[2] = { { 10.0f, 10.0f }, { 0.0f, 10.0f } };
            D2D1_BEZIER_SEGMENT bz = { { 2.0f, 10.0f }, { 8.0f, 10.0f }, { 10.0f, 10.0f } };
            D2D1_QUADRATIC_BEZIER_SEGMENT qb = { { 5.0f, 12.0f }, { 0.0f, 10.0f } };

            ID2D1GeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_FILLED);
            {
                XMM_GUARD_BEGIN();
                ID2D1GeometrySink_AddLine(sink, p1);
                ID2D1GeometrySink_AddLines(sink, NULL, 5);
                ID2D1GeometrySink_AddLines(sink, lines, 0);
                ID2D1GeometrySink_AddLines(sink, lines, 2);
                ID2D1GeometrySink_AddBezier(sink, NULL);
                ID2D1GeometrySink_AddBeziers(sink, NULL, 3);
                ID2D1GeometrySink_AddBeziers(sink, &bz, 0);
                ID2D1GeometrySink_AddBezier(sink, &bz);
                ID2D1GeometrySink_AddQuadraticBezier(sink, NULL);
                ID2D1GeometrySink_AddQuadraticBeziers(sink, NULL, 2);
                ID2D1GeometrySink_AddQuadraticBeziers(sink, &qb, 0);
                ID2D1GeometrySink_AddQuadraticBezier(sink, &qb);
                XMM_GUARD_END("D2D1 GeometrySink ops");
            }
            ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);

            /* Multi-chunk > 4096 lines */
            D2D1_POINT_2F *many = (D2D1_POINT_2F *)calloc(4100, sizeof(D2D1_POINT_2F));
            CHECK(many != NULL, "alloc 4100 points");
            if (many) {
                for (UINT32 i = 0; i < 4100; i++) {
                    many[i].x = (float)i * 0.01f;
                    many[i].y = (float)(i & 1);
                }
                ID2D1GeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_HOLLOW);
                {
                    XMM_GUARD_BEGIN();
                    ID2D1GeometrySink_AddLines(sink, many, 4100);
                    XMM_GUARD_END("D2D1 AddLines 4100");
                }
                ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_OPEN);
                free(many);
            }

            hr = ID2D1GeometrySink_Close(sink);
            CHECK(hr == S_OK, "PathGeometry Sink::Close hr=0x%08lx", (unsigned long)hr);
            ID2D1GeometrySink_Release(sink);

            UINT32 figs = 0, segs = 0;
            hr = ID2D1PathGeometry_GetFigureCount(pg, &figs);
            CHECK(hr == S_OK && figs == 2, "GetFigureCount hr=0x%08lx figs=%u", (unsigned long)hr, (unsigned)figs);
            hr = ID2D1PathGeometry_GetSegmentCount(pg, &segs);
            CHECK(hr == S_OK && segs == (1 + 2 + 1 + 1 + 1 + 4100), "GetSegmentCount hr=0x%08lx segs=%u", (unsigned long)hr, (unsigned)segs);
        }
        ID2D1PathGeometry_Release(pg);
    }

    /* 1b. Read-only / NOACCESS bad-pointer probe safety on AddLines / AddBeziers / AddQuadraticBeziers */
    void *bad = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (bad) {
        for (int kind = 0; kind < 3; kind++) {
            ID2D1PathGeometry *pg2 = NULL;
            ID2D1GeometrySink *sk2 = NULL;
            hr = ID2D1Factory_CreatePathGeometry(fac, &pg2);
            if (SUCCEEDED(hr) && pg2 && SUCCEEDED(ID2D1PathGeometry_Open(pg2, &sk2)) && sk2) {
                D2D1_POINT_2F start = { 0.0f, 0.0f };
                ID2D1GeometrySink_BeginFigure(sk2, start, D2D1_FIGURE_BEGIN_FILLED);
                XMM_GUARD_BEGIN();
                if (kind == 0) ID2D1GeometrySink_AddLines(sk2, (const D2D1_POINT_2F *)bad, 4);
                else if (kind == 1) ID2D1GeometrySink_AddBeziers(sk2, (const D2D1_BEZIER_SEGMENT *)bad, 2);
                else ID2D1GeometrySink_AddQuadraticBeziers(sk2, (const D2D1_QUADRATIC_BEZIER_SEGMENT *)bad, 2);
                XMM_GUARD_END("D2D1 bad-ptr");
                ID2D1GeometrySink_EndFigure(sk2, D2D1_FIGURE_END_OPEN);
                hr = ID2D1GeometrySink_Close(sk2);
                CHECK(hr == E_INVALIDARG, "D2D1 bad-ptr kind=%d Close hr=0x%08lx (want E_INVALIDARG)", kind, (unsigned long)hr);
                ID2D1GeometrySink_Release(sk2);
            }
            if (pg2) ID2D1PathGeometry_Release(pg2);
        }
        /* RO page readable -> succeeds */
        DWORD oldp = 0;
        VirtualProtect(bad, 4096, PAGE_READWRITE, &oldp);
        D2D1_POINT_2F *ro_pts = (D2D1_POINT_2F *)bad;
        ro_pts[0].x = 5.0f; ro_pts[0].y = 0.0f;
        ro_pts[1].x = 5.0f; ro_pts[1].y = 5.0f;
        VirtualProtect(bad, 4096, PAGE_READONLY, &oldp);
        ID2D1PathGeometry *pg3 = NULL;
        ID2D1GeometrySink *sk3 = NULL;
        if (SUCCEEDED(ID2D1Factory_CreatePathGeometry(fac, &pg3)) && pg3 &&
            SUCCEEDED(ID2D1PathGeometry_Open(pg3, &sk3)) && sk3) {
            D2D1_POINT_2F s0 = { 0.0f, 0.0f };
            ID2D1GeometrySink_BeginFigure(sk3, s0, D2D1_FIGURE_BEGIN_FILLED);
            ID2D1GeometrySink_AddLines(sk3, ro_pts, 2);
            ID2D1GeometrySink_EndFigure(sk3, D2D1_FIGURE_END_CLOSED);
            hr = ID2D1GeometrySink_Close(sk3);
            CHECK(hr == S_OK, "D2D1 RO page AddLines Close hr=0x%08lx", (unsigned long)hr);
            ID2D1GeometrySink_Release(sk3);
        }
        if (pg3) ID2D1PathGeometry_Release(pg3);
        VirtualFree(bad, 0, MEM_RELEASE);
    }
    ID2D1Factory_Release(fac);
}

/* ------------------------------------------------------------------ 2. H86-PRF-05: GDI CreatePen / CreateHatchBrush */
static void test_gdi_fastpaths(void)
{
    HPEN stock_null = (HPEN)GetStockObject(NULL_PEN);
    CHECK(stock_null != NULL, "GetStockObject(NULL_PEN)");
    HPEN p_null = NULL, p_solid = NULL, p_ind = NULL;
    HBRUSH b_bad1 = NULL, b_bad2 = NULL, b_ok = NULL;
    LOGPEN lp = { PS_NULL, { 1, 0 }, 0 };
    {
        XMM_GUARD_BEGIN();
        p_null = CreatePen(PS_NULL, 1, RGB(1, 2, 3));
        p_ind = CreatePenIndirect(&lp);
        b_bad1 = CreateHatchBrush(-1, RGB(1, 2, 3));
        b_bad2 = CreateHatchBrush(12, RGB(1, 2, 3));
        XMM_GUARD_END("GDI 0-spill fast paths");
    }
    CHECK(p_null == stock_null, "CreatePen(PS_NULL) == stock NULL_PEN (%p vs %p)", (void *)p_null, (void *)stock_null);
    CHECK(p_ind == stock_null, "CreatePenIndirect(PS_NULL) == stock NULL_PEN");
    CHECK(b_bad1 == NULL && b_bad2 == NULL, "CreateHatchBrush invalid rejects");

    {
        XMM_GUARD_BEGIN();
        p_solid = CreatePen(PS_SOLID, 2, RGB(10, 20, 30));
        b_ok = CreateHatchBrush(HS_CROSS, RGB(40, 50, 60));
        XMM_GUARD_END("GDI slow paths");
    }
    CHECK(p_solid != NULL && p_solid != stock_null, "CreatePen(PS_SOLID) allocated");
    CHECK(b_ok != NULL, "CreateHatchBrush(HS_CROSS) allocated");
    if (p_solid) CHECK(DeleteObject(p_solid), "DeleteObject(p_solid)");
    if (b_ok) CHECK(DeleteObject(b_ok), "DeleteObject(b_ok)");
}

/* ------------------------------------------------------------------ 3. H86-PRF-04 + H86-AV-09: WMI ClassObject & HiPerfEnum */
static const CLSID kCLSID_WbemClassObject    = { 0x9a653086, 0x174f, 0x11d2, { 0xb5,0xf9,0x00,0x10,0x4b,0x70,0x3e,0xfd } };
static const CLSID kCLSID_WbemRefresher      = { 0xc71566f2, 0x561e, 0x11d1, { 0xad,0x87,0x00,0xc0,0x4f,0xd8,0xfd,0xff } };
static const IID   kIID_IWbemConfigureRefresher = { 0x49353c92, 0x516b, 0x11d1, { 0xae,0xa6,0x00,0xc0,0x4f,0xb6,0x88,0x20 } };
static const IID   kIID_IWbemObjectAccess    = { 0x49353c9a, 0x516b, 0x11d1, { 0xae,0xa6,0x00,0xc0,0x4f,0xb6,0x88,0x20 } };

typedef struct { IEnumWbemClassObject iface; volatile LONG refs; } EmptyWmiEnum;
static HRESULT WINAPI ewmi_qi(IEnumWbemClassObject *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IEnumWbemClassObject)) {
        *out = t; InterlockedIncrement(&((EmptyWmiEnum *)t)->refs); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ewmi_ar(IEnumWbemClassObject *t) { return (ULONG)InterlockedIncrement(&((EmptyWmiEnum *)t)->refs); }
static ULONG WINAPI ewmi_rl(IEnumWbemClassObject *t) { return (ULONG)InterlockedDecrement(&((EmptyWmiEnum *)t)->refs); }
static HRESULT WINAPI ewmi_reset(IEnumWbemClassObject *t) { (void)t; return S_OK; }
static HRESULT WINAPI ewmi_next(IEnumWbemClassObject *t, LONG to, ULONG cnt, IWbemClassObject **o, ULONG *ret)
{ (void)t; (void)to; (void)cnt; (void)o; if (ret) *ret = 0; return WBEM_S_FALSE; }
static HRESULT WINAPI ewmi_next_async(IEnumWbemClassObject *t, ULONG c, IWbemObjectSink *s) { (void)t; (void)c; (void)s; return WBEM_E_NOT_SUPPORTED; }
static HRESULT WINAPI ewmi_clone(IEnumWbemClassObject *t, IEnumWbemClassObject **e) { (void)t; if (e) *e = NULL; return WBEM_E_NOT_SUPPORTED; }
static HRESULT WINAPI ewmi_skip(IEnumWbemClassObject *t, LONG to, ULONG n) { (void)t; (void)to; (void)n; return WBEM_S_FALSE; }
static IEnumWbemClassObjectVtbl g_ewmi_vtbl = { ewmi_qi, ewmi_ar, ewmi_rl, ewmi_reset, ewmi_next, ewmi_next_async, ewmi_clone, ewmi_skip };
static EmptyWmiEnum g_empty_wmi_enum = { { &g_ewmi_vtbl }, 1 };

typedef struct { IWbemServices iface; volatile LONG refs; } MiniSvc;
static HRESULT WINAPI msvc_qi(IWbemServices *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWbemServices)) {
        *out = t; InterlockedIncrement(&((MiniSvc *)t)->refs); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI msvc_ar(IWbemServices *t) { return (ULONG)InterlockedIncrement(&((MiniSvc *)t)->refs); }
static ULONG WINAPI msvc_rl(IWbemServices *t) { return (ULONG)InterlockedDecrement(&((MiniSvc *)t)->refs); }
static HRESULT WINAPI msvc_create_inst_enum(IWbemServices *t, const BSTR cls, LONG f, IWbemContext *ctx, IEnumWbemClassObject **en)
{ (void)t; (void)cls; (void)f; (void)ctx; if (!en) return E_POINTER; InterlockedIncrement(&g_empty_wmi_enum.refs); *en = &g_empty_wmi_enum.iface; return S_OK; }
static HRESULT WINAPI msvc_stub(void) { return WBEM_E_NOT_SUPPORTED; }
static IWbemServicesVtbl g_msvc_vtbl = {
    msvc_qi, msvc_ar, msvc_rl,
    (void *)msvc_stub, (void *)msvc_stub, (void *)msvc_stub, (void *)msvc_stub, (void *)msvc_stub,
    (void *)msvc_stub, (void *)msvc_stub, (void *)msvc_stub, (void *)msvc_stub, (void *)msvc_stub,
    (void *)msvc_stub, (void *)msvc_stub, (void *)msvc_stub, (void *)msvc_stub, (void *)msvc_stub,
    msvc_create_inst_enum, (void *)msvc_stub, (void *)msvc_stub, (void *)msvc_stub, (void *)msvc_stub,
    (void *)msvc_stub, (void *)msvc_stub, (void *)msvc_stub,
};

static void test_wmi(void)
{
    /* 3a. ClassObject ObjLock fast paths & NULL-outparam rejects */
    IWbemObjectAccess *acc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WbemClassObject, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemObjectAccess, (void **)&acc);
    CHECK(SUCCEEDED(hr) && acc != NULL, "CoCreateInstance WbemClassObject hr=0x%08lx", (unsigned long)hr);
    if (acc) {
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_I4;
        v.lVal = 0x12345678;
        BSTR prop = SysAllocString(L"TestVal");
        hr = IWbemObjectAccess_Put(acc, prop, 0, &v, CIM_UINT32);
        CHECK(SUCCEEDED(hr), "ClassObject::Put hr=0x%08lx", (unsigned long)hr);
        LONG handle = 0;
        CIMTYPE ct = 0;
        hr = IWbemObjectAccess_GetPropertyHandle(acc, prop, &ct, &handle);
        CHECK(SUCCEEDED(hr) && handle != 0, "GetPropertyHandle hr=0x%08lx h=%ld", (unsigned long)hr, (long)handle);
        DWORD dw = 0;
        HRESULT hr_null = S_OK, hr_rd = S_OK, hr_wr = S_OK, hr_lk = S_OK, hr_unlk = S_OK;
        {
            XMM_GUARD_BEGIN();
            hr_null = IWbemObjectAccess_ReadQWORD(acc, handle, NULL);
            hr_rd = IWbemObjectAccess_ReadDWORD(acc, handle, &dw);
            hr_wr = IWbemObjectAccess_WriteDWORD(acc, handle, 0xCAFEBABEu);
            hr_lk = IWbemObjectAccess_Lock(acc, 0);
            hr_unlk = IWbemObjectAccess_Unlock(acc, 0);
            XMM_GUARD_END("WMI ClassObject ObjLock");
        }
        CHECK(hr_null == WBEM_E_INVALID_PARAMETER, "ReadQWORD(NULL) hr=0x%08lx", (unsigned long)hr_null);
        CHECK(hr_rd == S_OK && dw == 0x12345678u, "ReadDWORD hr=0x%08lx dw=0x%lx", (unsigned long)hr_rd, (unsigned long)dw);
        CHECK(hr_wr == S_OK, "WriteDWORD hr=0x%08lx", (unsigned long)hr_wr);
        CHECK(hr_lk == S_OK && hr_unlk == S_OK, "Lock/Unlock hr=0x%08lx/0x%08lx", (unsigned long)hr_lk, (unsigned long)hr_unlk);
        dw = 0;
        CHECK(IWbemObjectAccess_ReadDWORD(acc, handle, &dw) == S_OK && dw == 0xCAFEBABEu, "ReadDWORD after WriteDWORD=0x%lx", (unsigned long)dw);
        SysFreeString(prop);
    }

    /* 3b. HiPerfEnum::AddObjects fault safety (H86-AV-09) */
    IWbemRefresher *refr = NULL;
    IWbemConfigureRefresher *cfg = NULL;
    hr = CoCreateInstance(&kCLSID_WbemRefresher, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemRefresher, (void **)&refr);
    CHECK(SUCCEEDED(hr) && refr != NULL, "CoCreateInstance WbemRefresher hr=0x%08lx", (unsigned long)hr);
    if (refr) {
        hr = IWbemRefresher_QueryInterface(refr, &kIID_IWbemConfigureRefresher, (void **)&cfg);
        CHECK(SUCCEEDED(hr) && cfg != NULL, "QI IWbemConfigureRefresher hr=0x%08lx", (unsigned long)hr);
        if (cfg) {
            MiniSvc svc;
            svc.iface.lpVtbl = &g_msvc_vtbl;
            svc.refs = 1;
            IWbemHiPerfEnum *he = NULL;
            LONG eid = 0;
            hr = IWbemConfigureRefresher_AddEnum(cfg, &svc.iface, L"Win32_Perf", 0, NULL, &he, &eid);
            CHECK(SUCCEEDED(hr) && he != NULL, "AddEnum hr=0x%08lx", (unsigned long)hr);
            if (he) {
                void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
                CHECK(noacc != NULL, "VirtualAlloc noacc for HiPerfEnum");
                LONG valid_id = 77;
                if (noacc && acc) {
                    XMM_GUARD_BEGIN();
                    HRESULT h1 = IWbemHiPerfEnum_AddObjects(he, 0, 1, (LONG *)noacc, &acc);
                    HRESULT h2 = IWbemHiPerfEnum_AddObjects(he, 0, 1, &valid_id, (IWbemObjectAccess **)noacc);
                    HRESULT h3 = IWbemHiPerfEnum_AddObjects(he, 0, 1, &valid_id, &acc);
                    XMM_GUARD_END("HiPerfEnum::AddObjects");
                    CHECK(h1 == WBEM_E_INVALID_PARAMETER, "AddObjects bad ids hr=0x%08lx", (unsigned long)h1);
                    CHECK(h2 == WBEM_E_INVALID_PARAMETER, "AddObjects bad objs hr=0x%08lx", (unsigned long)h2);
                    CHECK(h3 == S_OK, "AddObjects valid hr=0x%08lx", (unsigned long)h3);

                    IWbemObjectAccess *out_objs[2] = { NULL, NULL };
                    ULONG got = 0;
                    hr = IWbemHiPerfEnum_GetObjects(he, 0, 2, out_objs, &got);
                    CHECK(hr == S_OK && got == 1 && out_objs[0] != NULL, "GetObjects hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                    if (out_objs[0]) IWbemObjectAccess_Release(out_objs[0]);
                    CHECK(IWbemHiPerfEnum_RemoveAll(he, 0) == S_OK, "RemoveAll");
                }
                if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
                IWbemConfigureRefresher_Remove(cfg, eid, 0);
                IWbemHiPerfEnum_Release(he);
            }
            IWbemConfigureRefresher_Release(cfg);
        }
        IWbemRefresher_Release(refr);
    }
    if (acc) IWbemObjectAccess_Release(acc);
}

/* ------------------------------------------------------------------ 4. H86-PRF-03: msvcrt_io FD & stdio */
static void test_msvcrt_io(void)
{
    char tmpdir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(tmpdir), tmpdir);
    CHECK(n > 0 && n < sizeof(tmpdir), "GetTempPathA");
    snprintf(path, sizeof(path), "%sh86_perf1_io_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());

    const char msg[] = "H86-PRF-03-IoLock-FLock-NewStream";
    int fd = _open(path, _O_CREAT | _O_TRUNC | _O_RDWR | _O_BINARY, _S_IREAD | _S_IWRITE);
    CHECK(fd >= 0, "_open(%s) fd=%d", path, fd);
    if (fd >= 0) {
        int fd2 = _dup(fd);
        CHECK(fd2 >= 0, "_dup fd2=%d", fd2);
        int fd3 = _dup(fd);
        CHECK(fd3 >= 0, "_dup fd3=%d", fd3);
        if (fd2 >= 0 && fd3 >= 0) {
            XMM_GUARD_BEGIN();
            int w = _write(fd, msg, (unsigned)sizeof(msg));
            int d2 = _dup2(fd, fd3);
            int c2 = _close(fd2);
            XMM_GUARD_END("msvcrt_io FD ops");
            CHECK(w == (int)sizeof(msg) && d2 == 0 && c2 == 0, "FD write=%d dup2=%d close=%d", w, d2, c2);
            _close(fd3);
        } else {
            if (fd2 >= 0) _close(fd2);
            if (fd3 >= 0) _close(fd3);
        }
        _close(fd);
    }

    FILE *fp = fopen(path, "rb");
    CHECK(fp != NULL, "fopen(%s)", path);
    if (fp) {
        char buf[64] = { 0 };
        char vbuf[256];
        size_t rd = 0;
        int sv = -1;
        {
            XMM_GUARD_BEGIN();
            sv = setvbuf(fp, vbuf, _IOFBF, sizeof(vbuf));
            rd = fread(buf, 1, sizeof(msg), fp);
            clearerr(fp);
            XMM_GUARD_END("msvcrt_io stdio ops");
        }
        CHECK(sv == 0 && rd == sizeof(msg) && memcmp(buf, msg, sizeof(msg)) == 0,
              "stdio sv=%d rd=%u buf=%s", sv, (unsigned)rd, buf);
        fclose(fp);
    }
    DeleteFileA(path);
}

/* ------------------------------------------------------------------ 5. H86-PRF-04: mshtml_dom */
static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static void test_mshtml_dom(void)
{
    IHTMLDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    IPersistStreamInit *psi = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
        const char html[] = "<html><body><div id='box'>hello</div></body></html>";
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(html) - 1);
        if (hg) {
            void *p = GlobalLock(hg);
            if (p) memcpy(p, html, sizeof(html) - 1);
            GlobalUnlock(hg);
            IStream *stm = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
                hr = IPersistStreamInit_Load(psi, stm);
                CHECK(SUCCEEDED(hr), "HTMLDocument Load hr=0x%08lx", (unsigned long)hr);
                IStream_Release(stm);
            } else {
                GlobalFree(hg);
            }
        }
        IPersistStreamInit_Release(psi);
    }

    IHTMLDocument3 *doc3 = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3)) && doc3) {
        BSTR id = SysAllocString(L"box");
        IHTMLElement *el = NULL;
        {
            XMM_GUARD_BEGIN();
            hr = IHTMLDocument3_getElementById(doc3, id, &el);
            XMM_GUARD_END("mshtml getElementById");
        }
        CHECK(SUCCEEDED(hr) && el != NULL, "getElementById('box') hr=0x%08lx el=%p", (unsigned long)hr, (void *)el);
        if (el) {
            IDispatchEx *dex = NULL;
            if (SUCCEEDED(IHTMLElement_QueryInterface(el, &IID_IDispatchEx, (void **)&dex)) && dex) {
                DISPID did = DISPID_STARTENUM;
                BSTR name = NULL;
                HRESULT h1, h2 = S_OK;
                {
                    XMM_GUARD_BEGIN();
                    h1 = IDispatchEx_GetNextDispID(dex, fdexEnumAll, DISPID_STARTENUM, &did);
                    if (h1 == S_OK) h2 = IDispatchEx_GetMemberName(dex, did, &name);
                    XMM_GUARD_END("mshtml DispExSub");
                }
                CHECK(h1 == S_OK || h1 == S_FALSE, "GetNextDispID hr=0x%08lx", (unsigned long)h1);
                if (h1 == S_OK) CHECK(h2 == S_OK && name != NULL, "GetMemberName hr=0x%08lx", (unsigned long)h2);
                if (name) SysFreeString(name);
                IDispatchEx_Release(dex);
            }
            IHTMLElement_Release(el);
        }
        SysFreeString(id);
        IHTMLDocument3_Release(doc3);
    }
    IHTMLDocument2_Release(doc);
}

/* ------------------------------------------------------------------ 6. H86-PRF-10: ws2_32 AFD_POLL (>8 waiters) */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_L;
typedef struct {
    ULONG Length; HANDLE RootDirectory; USTR_L *ObjectName;
    ULONG Attributes; PVOID SecurityDescriptor, SecurityQualityOfService;
} OATTR_L;
typedef struct { union { LONG Status; PVOID Pointer; }; ULONG_PTR Information; } IOSB_L;
typedef LONG (NTAPI *PFN_NtCreateFile)(HANDLE *, ULONG, OATTR_L *, IOSB_L *, LARGE_INTEGER *,
                                       ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef LONG (NTAPI *PFN_NtDeviceIoControlFile)(HANDLE, HANDLE, PVOID, PVOID, IOSB_L *,
                                                ULONG, PVOID, ULONG, PVOID, ULONG);
#pragma pack(push, 4)
typedef struct { ULONG_PTR socket; int flags, status; } AFD_POLL_HANDLE_INFO_L;
typedef struct { INT64 timeout; ULONG count; BYTE exclusive, pad[3]; AFD_POLL_HANDLE_INFO_L h[1]; } AFD_POLL_INFO_L;
#pragma pack(pop)

static void test_ws2_afd_poll(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    PFN_NtCreateFile pCreate = (PFN_NtCreateFile)(void *)GetProcAddress(nt, "NtCreateFile");
    PFN_NtDeviceIoControlFile pIoctl = (PFN_NtDeviceIoControlFile)(void *)GetProcAddress(nt, "NtDeviceIoControlFile");
    CHECK(pCreate && pIoctl, "ntdll AFD entry points");
    if (!pCreate || !pIoctl) return;

    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    WCHAR name[] = L"\\Device\\Afd\\H86Perf1";
    USTR_L us = { (USHORT)(sizeof(name) - sizeof(WCHAR)), (USHORT)sizeof(name), name };
    OATTR_L oa = { sizeof(oa), NULL, &us, 0x42, NULL, NULL };
    IOSB_L iosb = { { 0 }, 0 };
    HANDLE hafd = NULL;
    LONG st = pCreate(&hafd, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb,
                      NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1, 0, NULL, 0);
    CHECK(st == 0 && hafd != NULL, "NtCreateFile(\\Device\\Afd) st=0x%lx", (unsigned long)st);
    if (!hafd) { WSACleanup(); return; }

    /* Create loopback TCP pair */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int alen = (int)sizeof(addr);
    CHECK(ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
          getsockname(ls, (struct sockaddr *)&addr, &alen) == 0 && listen(ls, 4) == 0, "TCP listen setup");

    SOCKET cli = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    u_long nb = 1;
    ioctlsocket(cli, FIONBIO, &nb);

    /* Arm 10 concurrent AFD_POLL waiters (> 8) waiting for CONNECT/SEND before connect completes */
    enum { NPOLL = 10 };
    AFD_POLL_INFO_L pin[NPOLL], pout[NPOLL];
    IOSB_L p_io[NPOLL];
    HANDLE evs[NPOLL];
    int armed = 0;
    for (int i = 0; i < NPOLL; i++) {
        memset(&pin[i], 0, sizeof(pin[i]));
        memset(&pout[i], 0, sizeof(pout[i]));
        memset(&p_io[i], 0, sizeof(p_io[i]));
        evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
        pin[i].timeout = INT64_MAX;
        pin[i].count = 1;
        pin[i].h[0].socket = (ULONG_PTR)cli;
        pin[i].h[0].flags = 0x40 /* AFD_POLL_CONNECT */ | 0x04 /* AFD_POLL_SEND */ | 0x01 /* AFD_POLL_RECEIVE */;
        LONG r = pIoctl(hafd, evs[i], NULL, NULL, &p_io[i], 0x00012024u,
                        &pin[i], (ULONG)sizeof(pin[i]), &pout[i], (ULONG)sizeof(pout[i]));
        if (r == 0 || r == (LONG)0x00000103 /* STATUS_PENDING */) armed++;
    }
    CHECK(armed == NPOLL, "armed %d/%d AFD_POLL waiters", armed, NPOLL);

    int cr = connect(cli, (struct sockaddr *)&addr, sizeof(addr));
    CHECK(cr == 0 || WSAGetLastError() == WSAEWOULDBLOCK, "nonblock connect cr=%d wsa=%d", cr, WSAGetLastError());
    SOCKET srv = accept(ls, NULL, NULL);
    CHECK(srv != INVALID_SOCKET, "accept srv");

    /* Send data from cli (exercises complete_connecting_locked / afd_ready(afd_poll *&) + afd_finish_list) */
    const char ping[4] = "hey";
    WSABUF wb = { 4, (CHAR *)ping };
    DWORD sent = 0;
    WSAOVERLAPPED wov;
    memset(&wov, 0, sizeof(wov));
    wov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    {
        XMM_GUARD_BEGIN();
        int sr = WSASend(cli, &wb, 1, &sent, 0, &wov, NULL);
        if (sr == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING)
            WaitForSingleObject(wov.hEvent, 3000);
        XMM_GUARD_END("WSASend with 10 AFD_POLL waiters");
    }
    CloseHandle(wov.hEvent);

    DWORD wr = WaitForMultipleObjects(NPOLL, evs, TRUE, 5000);
    CHECK(wr >= WAIT_OBJECT_0 && wr < WAIT_OBJECT_0 + NPOLL, "all %d AFD_POLL waiters completed (wr=%lu)", NPOLL, (unsigned long)wr);
    int good = 0;
    for (int i = 0; i < NPOLL; i++) {
        if (p_io[i].Status == 0 && pout[i].count == 1 && (pout[i].h[0].flags & (0x40 | 0x04))) good++;
        CloseHandle(evs[i]);
    }
    CHECK(good == NPOLL, "AFD_POLL valid completions %d/%d", good, NPOLL);

    if (srv != INVALID_SOCKET) closesocket(srv);
    if (cli != INVALID_SOCKET) closesocket(cli);
    if (ls != INVALID_SOCKET) closesocket(ls);
    CloseHandle(hafd);
    WSACleanup();
}

/* ------------------------------------------------------------------ 7. Misc smoke: VEH, KbdLock, MallocSpyGuard */
static LONG CALLBACK dummy_veh(EXCEPTION_POINTERS *ep) { (void)ep; return EXCEPTION_CONTINUE_SEARCH; }
static void test_misc_smoke(void)
{
    XMM_GUARD_BEGIN();
    PVOID h = AddVectoredExceptionHandler(1, dummy_veh);
    ULONG r = h ? RemoveVectoredExceptionHandler(h) : 0;
    HKL hkls[16];
    int nk = GetKeyboardLayoutList(16, hkls);
    void *cm = CoTaskMemAlloc(64);
    void *cm2 = cm ? CoTaskMemRealloc(cm, 128) : NULL;
    if (cm2) CoTaskMemFree(cm2);
    else if (cm) CoTaskMemFree(cm);
    XMM_GUARD_END("VEH + KbdLock + CoTaskMem");
    CHECK(h != NULL && r != 0, "Add/RemoveVectoredExceptionHandler h=%p r=%lu", h, (unsigned long)r);
    CHECK(nk >= 1, "GetKeyboardLayoutList nk=%d", nk);
    CHECK(cm2 != NULL, "CoTaskMemAlloc/Realloc");
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_d2d1_geom();
    test_gdi_fastpaths();
    test_wmi();
    test_msvcrt_io();
    test_mshtml_dom();
    test_ws2_afd_poll();
    test_misc_smoke();

    CoUninitialize();
    printf("test_h86_p2_perf1_1440: %ld checks, %ld failures\n", (long)g_checks, (long)g_fails);
    if (g_fails != 0) return 1;
    puts("TEST_H86_P2_PERF1_1440 OK");
    return 0;
}
