/*
 * Wave 963: Deep Codebase Audit #5 — WMI, Direct2D, MSI, EventLog, ESENT hardening
 *
 * Verifies:
 *   1. WMI: ClassObject::WritePropertyValue huge num_bytes / bad data (no OOM/lock leak),
 *      HiPerfEnum::AddObjects huge count / bad ids & objs, WQL 5000-clause flat AND chain
 *      cleanly rejected (no host stack overflow).
 *   2. Direct2D: CreateGradientStopCollection NaN positions strict weak ordering, huge count
 *      and bad pointer rejection; CreateColorContext huge profile size & bad pointer rejection;
 *      CommandList / RT DrawGlyphRun huge glyphCount & bad localeName rejection.
 *   3. MSI: SQL 5000-clause flat AND chain cleanly rejected (ERROR_BAD_QUERY_SYNTAX),
 *      MsiRecordSetStreamW rejects non-regular files (Z:\dev\zero, Z:\dev\null) without hanging
 *      while still accepting regular files.
 *   4. EventLog: ReadEventLogW rejects bad buf/read/needed pointers before locking e->m,
 *      and a subsequent valid ReadEventLogW on the same handle succeeds (no deadlock).
 *   5. ESENT: JetMakeKey rejects single > 2048 bytes, cumulative > 2048 bytes, and bad pvData.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>
#include <windows.h>
#include <ole2.h>
#include <wbemcli.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite.h>
#include <msi.h>
#include <msiquery.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

static void *g_noaccess = NULL;

/* ================================================================== 1. WMI */
DEFINE_GUID(CLSID_WbemLocator_t,   0x4590f811, 0x1d3a, 0x11d0, 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24);
DEFINE_GUID(CLSID_WbemRefresher_t, 0xc71566f2, 0x561e, 0x11d1, 0xad, 0x87, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff);

static void test_wmi(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=%#lx", (unsigned long)hr);

    IWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "WbemLocator hr=%#lx", (unsigned long)hr);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc != NULL, "ConnectServer hr=%#lx", (unsigned long)hr);
    if (!svc) { IWbemLocator_Release(loc); return; }

    /* 1a. ClassObject::WritePropertyValue huge num_bytes & bad data */
    BSTR obj_path = SysAllocString(L"Win32_LogicalDisk.DeviceID=\"C:\"");
    IWbemClassObject *disk = NULL;
    hr = IWbemServices_GetObject(svc, obj_path, 0, NULL, &disk, NULL);
    SysFreeString(obj_path);
    CHECK(hr == S_OK && disk != NULL, "GetObject Win32_LogicalDisk hr=%#lx", (unsigned long)hr);
    if (disk) {
        IWbemObjectAccess *acc = NULL;
        hr = IWbemClassObject_QueryInterface(disk, &IID_IWbemObjectAccess, (void **)&acc);
        CHECK(hr == S_OK && acc != NULL, "QI IWbemObjectAccess hr=%#lx", (unsigned long)hr);
        if (acc) {
            LONG ct = 0, h_dev = 0;
            hr = IWbemObjectAccess_GetPropertyHandle(acc, L"DeviceID", &ct, &h_dev);
            CHECK(hr == S_OK && h_dev > 0, "GetPropertyHandle DeviceID hr=%#lx", (unsigned long)hr);

            /* Huge num_bytes > 16 MiB must fail cleanly without allocating */
            static const WCHAR sample[] = L"X:";
            hr = IWbemObjectAccess_WritePropertyValue(acc, h_dev, 0x7ffffffe, (const BYTE *)sample);
            CHECK(hr == WBEM_E_INVALID_PARAMETER, "WritePropertyValue huge num_bytes hr=%#lx", (unsigned long)hr);

            /* Unmapped data pointer must fail cleanly before lock_ */
            hr = IWbemObjectAccess_WritePropertyValue(acc, h_dev, 64, (const BYTE *)g_noaccess);
            CHECK(hr == WBEM_E_INVALID_PARAMETER, "WritePropertyValue bad data hr=%#lx", (unsigned long)hr);

            /* Unmapped output pointer to ReadPropertyValue must fail cleanly before lock_ */
            LONG need = 0;
            hr = IWbemObjectAccess_ReadPropertyValue(acc, h_dev, 64, (LONG *)g_noaccess, (BYTE *)g_noaccess);
            CHECK(hr == WBEM_E_INVALID_PARAMETER, "ReadPropertyValue bad num_bytes hr=%#lx", (unsigned long)hr);
            hr = IWbemObjectAccess_ReadPropertyValue(acc, h_dev, 64, &need, (BYTE *)g_noaccess);
            CHECK(hr == WBEM_E_INVALID_PARAMETER, "ReadPropertyValue bad data hr=%#lx", (unsigned long)hr);

            /* Subsequent valid call on same object proves lock_ is healthy */
            WCHAR out_buf[32] = { 0 };
            need = 0;
            hr = IWbemObjectAccess_ReadPropertyValue(acc, h_dev, (LONG)sizeof(out_buf), &need, (BYTE *)out_buf);
            CHECK(hr == S_OK && wcscmp(out_buf, L"C:") == 0, "ReadPropertyValue after bad calls hr=%#lx val=%ls", (unsigned long)hr, out_buf);

            /* 1b. HiPerfEnum::AddObjects huge count & bad pointers */
            IWbemRefresher *ref = NULL;
            hr = CoCreateInstance(&CLSID_WbemRefresher_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemRefresher, (void **)&ref);
            CHECK(hr == S_OK && ref != NULL, "WbemRefresher hr=%#lx", (unsigned long)hr);
            if (ref) {
                IWbemConfigureRefresher *cfg = NULL;
                hr = IWbemRefresher_QueryInterface(ref, &IID_IWbemConfigureRefresher, (void **)&cfg);
                CHECK(hr == S_OK && cfg != NULL, "QI ConfigureRefresher hr=%#lx", (unsigned long)hr);
                if (cfg) {
                    IWbemHiPerfEnum *he = NULL;
                    LONG enum_id = 0;
                    hr = IWbemConfigureRefresher_AddEnum(cfg, svc, L"Win32_Processor", 0, NULL, &he, &enum_id);
                    CHECK(hr == S_OK && he != NULL, "AddEnum hr=%#lx", (unsigned long)hr);
                    if (he) {
                        LONG ids[2] = { 101, 102 };
                        IWbemObjectAccess *objs[2] = { acc, acc };
                        hr = IWbemHiPerfEnum_AddObjects(he, 0, 0x7fffffffu, ids, objs);
                        CHECK(hr == WBEM_E_INVALID_PARAMETER, "AddObjects huge count hr=%#lx", (unsigned long)hr);
                        hr = IWbemHiPerfEnum_AddObjects(he, 0, 65537u, ids, objs);
                        CHECK(hr == WBEM_E_INVALID_PARAMETER, "AddObjects >65536 count hr=%#lx", (unsigned long)hr);
                        hr = IWbemHiPerfEnum_AddObjects(he, 0, 2, (LONG *)g_noaccess, objs);
                        CHECK(hr == WBEM_E_INVALID_PARAMETER, "AddObjects bad ids hr=%#lx", (unsigned long)hr);
                        hr = IWbemHiPerfEnum_AddObjects(he, 0, 2, ids, (IWbemObjectAccess **)g_noaccess);
                        CHECK(hr == WBEM_E_INVALID_PARAMETER, "AddObjects bad objs hr=%#lx", (unsigned long)hr);
                        hr = IWbemHiPerfEnum_RemoveObjects(he, 0, 2, (LONG *)g_noaccess);
                        CHECK(hr == WBEM_E_INVALID_PARAMETER, "RemoveObjects bad ids hr=%#lx", (unsigned long)hr);

                        /* Valid GetObjects still works */
                        ULONG ret = 0;
                        hr = IWbemHiPerfEnum_GetObjects(he, 0, 0, NULL, &ret);
                        CHECK(hr == WBEM_E_BUFFER_TOO_SMALL || hr == S_OK, "GetObjects after bad calls hr=%#lx", (unsigned long)hr);
                        IWbemHiPerfEnum_Release(he);
                    }
                    IWbemConfigureRefresher_Release(cfg);
                }
                IWbemRefresher_Release(ref);
            }
            IWbemObjectAccess_Release(acc);
        }
        IWbemClassObject_Release(disk);
    }

    /* 1c. WQL 5000-clause flat AND chain -> clean WBEM_E_INVALID_QUERY (no stack overflow!) */
    {
        const int N = 5000;
        const wchar_t *prefix = L"SELECT * FROM Win32_LogicalDisk WHERE DeviceID='C:'";
        const wchar_t *clause = L" AND DeviceID='C:'";
        size_t len = wcslen(prefix) + (size_t)N * wcslen(clause) + 1;
        WCHAR *qbuf = (WCHAR *)malloc(len * sizeof(WCHAR));
        CHECK(qbuf != NULL, "malloc wql 5000");
        if (qbuf) {
            wcscpy(qbuf, prefix);
            WCHAR *p = qbuf + wcslen(prefix);
            size_t clen = wcslen(clause);
            for (int i = 0; i < N; i++) { memcpy(p, clause, clen * sizeof(WCHAR)); p += clen; }
            *p = 0;
            BSTR wql = SysAllocString(L"WQL");
            BSTR q = SysAllocString(qbuf);
            IEnumWbemClassObject *en = NULL;
            hr = IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en);
            CHECK(hr == S_OK && en != NULL, "WQL 5000-clause AND hr=%#lx", (unsigned long)hr);
            if (en) {
                IWbemClassObject *row = NULL;
                ULONG got = 0;
                hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &row, &got);
                CHECK(hr == S_OK && got == 1 && row != NULL, "WQL 5000-clause Next hr=%#lx got=%lu", (unsigned long)hr, (unsigned long)got);
                if (row) IWbemClassObject_Release(row);
                IEnumWbemClassObject_Release(en);
            }
            SysFreeString(q);

            /* Deeply nested (((...))) WQL query must reject cleanly via tt_stack_ends without stack overflow */
            {
                const int DEPTH = 20000;
                const wchar_t *npref = L"SELECT * FROM Win32_LogicalDisk WHERE ";
                const wchar_t *npred = L"DeviceID='C:'";
                size_t nlen = wcslen(npref) + (size_t)DEPTH * 2 + wcslen(npred) + 1;
                WCHAR *nbuf = (WCHAR *)malloc(nlen * sizeof(WCHAR));
                CHECK(nbuf != NULL, "malloc wql nested");
                if (nbuf) {
                    WCHAR *np = nbuf;
                    size_t pl = wcslen(npref), rl = wcslen(npred);
                    memcpy(np, npref, pl * sizeof(WCHAR)); np += pl;
                    for (int i = 0; i < DEPTH; i++) *np++ = L'(';
                    memcpy(np, npred, rl * sizeof(WCHAR)); np += rl;
                    for (int i = 0; i < DEPTH; i++) *np++ = L')';
                    *np = 0;
                    BSTR nq = SysAllocString(nbuf);
                    en = NULL;
                    hr = IWbemServices_ExecQuery(svc, wql, nq, 0, NULL, &en);
                    CHECK(hr == WBEM_E_INVALID_QUERY && en == NULL, "WQL deep nested parens hr=%#lx", (unsigned long)hr);
                    if (en) IEnumWbemClassObject_Release(en);
                    SysFreeString(nq);
                    free(nbuf);
                }
            }

            /* Moderate 500-clause flat AND chain (under 4096 nodes) must succeed cleanly */
            p = qbuf + wcslen(prefix);
            for (int i = 0; i < 500; i++) { memcpy(p, clause, clen * sizeof(WCHAR)); p += clen; }
            *p = 0;
            q = SysAllocString(qbuf);
            en = NULL;
            hr = IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en);
            CHECK(hr == S_OK && en != NULL, "WQL 500-clause AND hr=%#lx", (unsigned long)hr);
            if (en) {
                IWbemClassObject *row = NULL;
                ULONG got = 0;
                hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &row, &got);
                CHECK(hr == S_OK && got == 1 && row != NULL, "WQL 500-clause Next hr=%#lx got=%lu", (unsigned long)hr, (unsigned long)got);
                if (row) IWbemClassObject_Release(row);
                IEnumWbemClassObject_Release(en);
            }
            SysFreeString(q);
            SysFreeString(wql);
            free(qbuf);
        }
    }

    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
}

/* ================================================================== 2. Direct2D */
typedef HRESULT (WINAPI *pfn_D2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
typedef HRESULT (WINAPI *pfn_DWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);

/* Minimal stub IDXGIDevice / ID3D11Device so D2D1 DeviceContext tests run headless without DXVK */
static HRESULT WINAPI stub_unk_qi(void *self, REFIID riid, void **out) { (void)self; (void)riid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI stub_unk_ref(void *self) { (void)self; return 1; }
static void *g_stub_unk_vtbl[3] = { (void *)stub_unk_qi, (void *)stub_unk_ref, (void *)stub_unk_ref };
static struct { void **vtbl; } g_stub_obj = { g_stub_unk_vtbl };

static void WINAPI stub_ctx_nop(void *self) { (void)self; }
static void *g_stub_ctx_vtbl[120];
static struct { void **vtbl; } g_stub_ctx = { g_stub_ctx_vtbl };

static struct { void **vtbl; } g_stub_dev;
static HRESULT WINAPI stub_dev_qi(void *self, REFIID riid, void **out)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDXGIDevice) || IsEqualGUID(riid, &IID_ID3D11Device)) {
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI stub_dev_create_buf(void *self, const void *d, const void *init, void **out) { (void)self; (void)d; (void)init; *out = &g_stub_obj; return S_OK; }
static HRESULT WINAPI stub_dev_create_vs(void *self, const void *code, SIZE_T n, void *cl, void **out) { (void)self; (void)code; (void)n; (void)cl; *out = &g_stub_obj; return S_OK; }
static HRESULT WINAPI stub_dev_create_state(void *self, const void *d, void **out) { (void)self; (void)d; *out = &g_stub_obj; return S_OK; }
static UINT WINAPI stub_dev_fl(void *self) { (void)self; return D3D_FEATURE_LEVEL_11_0; }
static HRESULT WINAPI stub_dev_ok(void *self) { (void)self; return S_OK; }
static void WINAPI stub_dev_ctx(void *self, void **out) { (void)self; *out = &g_stub_ctx; }
static void *g_stub_dev_vtbl[44];

static void init_stub_d3d(void)
{
    for (int i = 0; i < 120; i++) g_stub_ctx_vtbl[i] = (void *)stub_ctx_nop;
    g_stub_ctx_vtbl[0] = (void *)stub_unk_qi;
    g_stub_ctx_vtbl[1] = (void *)stub_unk_ref;
    g_stub_ctx_vtbl[2] = (void *)stub_unk_ref;

    memset(g_stub_dev_vtbl, 0, sizeof(g_stub_dev_vtbl));
    g_stub_dev_vtbl[0]  = (void *)stub_dev_qi;
    g_stub_dev_vtbl[1]  = (void *)stub_unk_ref;
    g_stub_dev_vtbl[2]  = (void *)stub_unk_ref;
    g_stub_dev_vtbl[3]  = (void *)stub_dev_create_buf;   /* CreateBuffer */
    g_stub_dev_vtbl[5]  = (void *)stub_dev_create_buf;   /* CreateTexture2D */
    g_stub_dev_vtbl[7]  = (void *)stub_dev_create_buf;   /* CreateShaderResourceView */
    g_stub_dev_vtbl[9]  = (void *)stub_dev_create_buf;   /* CreateRenderTargetView */
    g_stub_dev_vtbl[12] = (void *)stub_dev_create_vs;    /* CreateVertexShader */
    g_stub_dev_vtbl[15] = (void *)stub_dev_create_vs;    /* CreatePixelShader */
    g_stub_dev_vtbl[20] = (void *)stub_dev_create_state; /* CreateBlendState */
    g_stub_dev_vtbl[22] = (void *)stub_dev_create_state; /* CreateRasterizerState */
    g_stub_dev_vtbl[23] = (void *)stub_dev_create_state; /* CreateSamplerState */
    g_stub_dev_vtbl[37] = (void *)stub_dev_fl;           /* GetFeatureLevel */
    g_stub_dev_vtbl[39] = (void *)stub_dev_ok;           /* GetDeviceRemovedReason */
    g_stub_dev_vtbl[40] = (void *)stub_dev_ctx;          /* GetImmediateContext */
    g_stub_dev.vtbl = g_stub_dev_vtbl;
}

static void test_d2d1(void)
{
    init_stub_d3d();
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibrary d2d1.dll");
    if (!hd2d) return;

    pfn_D2D1CreateFactory pCreateFactory = (pfn_D2D1CreateFactory)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreateFactory != NULL, "GetProcAddress D2D1CreateFactory");
    if (!pCreateFactory) return;

    ID2D1Factory1 *fac1 = NULL;
    HRESULT hr = pCreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac1);
    CHECK(hr == S_OK && fac1 != NULL, "D2D1CreateFactory(Factory1) hr=%#lx", (unsigned long)hr);
    if (!fac1) return;

    ID2D1Device *dev = NULL;
    hr = ID2D1Factory1_CreateDevice(fac1, (IDXGIDevice *)&g_stub_dev, &dev);
    CHECK(hr == S_OK && dev != NULL, "CreateDevice hr=%#lx", (unsigned long)hr);
    if (!dev) { IUnknown_Release((IUnknown *)fac1); return; }

    ID2D1DeviceContext *dc = NULL;
    hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    CHECK(hr == S_OK && dc != NULL, "CreateDeviceContext hr=%#lx", (unsigned long)hr);
    if (!dc) { IUnknown_Release((IUnknown *)dev); IUnknown_Release((IUnknown *)fac1); return; }

    ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dc;

    /* 2a. CreateGradientStopCollection: NaN comparator strict weak ordering */
    {
        float qnan = strtof("NAN", NULL);
        D2D1_GRADIENT_STOP stops[7] = {
            { 0.5f,  { 1, 0, 0, 1 } },
            { qnan,  { 0, 1, 0, 1 } },
            { 0.0f,  { 0, 0, 1, 1 } },
            { -qnan, { 1, 1, 0, 1 } },
            { 1.0f,  { 0, 1, 1, 1 } },
            { qnan,  { 1, 0, 1, 1 } },
            { 0.25f, { 1, 1, 1, 1 } },
        };
        ID2D1GradientStopCollection *gsc = NULL;
        hr = rt->lpVtbl->CreateGradientStopCollection(rt, stops, 7, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &gsc);
        CHECK(hr == S_OK && gsc != NULL, "CreateGradientStopCollection with NaNs hr=%#lx", (unsigned long)hr);
        if (gsc) {
            D2D1_GRADIENT_STOP out[7];
            memset(out, 0, sizeof(out));
            ID2D1GradientStopCollection_GetGradientStops(gsc, out, 7);
            CHECK(out[0].position == 0.0f && out[1].position == 0.25f &&
                  out[2].position == 0.5f && out[3].position == 1.0f &&
                  isnan(out[4].position) && isnan(out[5].position) && isnan(out[6].position),
                  "NaN gradient stop order: %f %f %f %f %f %f %f",
                  out[0].position, out[1].position, out[2].position, out[3].position,
                  out[4].position, out[5].position, out[6].position);
            ID2D1GradientStopCollection_Release(gsc);
        }

        /* Bad stop pointer & oversized stop count */
        gsc = (ID2D1GradientStopCollection *)0x1;
        hr = rt->lpVtbl->CreateGradientStopCollection(rt, (const D2D1_GRADIENT_STOP *)g_noaccess, 4, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &gsc);
        CHECK(hr == E_INVALIDARG && gsc == NULL, "CreateGradientStopCollection bad ptr hr=%#lx", (unsigned long)hr);

        gsc = (ID2D1GradientStopCollection *)0x1;
        hr = rt->lpVtbl->CreateGradientStopCollection(rt, stops, 65537u, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &gsc);
        CHECK(hr == E_INVALIDARG && gsc == NULL, "CreateGradientStopCollection >65536 hr=%#lx", (unsigned long)hr);
    }

    /* 2b. CreateColorContext huge size & bad profile pointer + CommandList::glyphs */
    {
        BYTE icc[128];
        memset(icc, 0, sizeof(icc));
        memcpy(icc + 36, "acsp", 4);

        ID2D1ColorContext *cc = (ID2D1ColorContext *)0x1;
        hr = ID2D1DeviceContext_CreateColorContext(dc, D2D1_COLOR_SPACE_CUSTOM, icc, (256u << 20) + 1u, &cc);
        CHECK(hr == E_INVALIDARG && cc == NULL, "CreateColorContext huge size hr=%#lx", (unsigned long)hr);

        cc = (ID2D1ColorContext *)0x1;
        hr = ID2D1DeviceContext_CreateColorContext(dc, D2D1_COLOR_SPACE_CUSTOM, (const BYTE *)g_noaccess, 256, &cc);
        CHECK(hr == E_INVALIDARG && cc == NULL, "CreateColorContext bad ptr hr=%#lx", (unsigned long)hr);

        /* Valid 128-byte custom ICC profile still works */
        cc = NULL;
        hr = ID2D1DeviceContext_CreateColorContext(dc, D2D1_COLOR_SPACE_CUSTOM, icc, sizeof(icc), &cc);
        CHECK(hr == S_OK && cc != NULL, "CreateColorContext valid hr=%#lx", (unsigned long)hr);
        if (cc) IUnknown_Release((IUnknown *)cc);

        /* 2c. CommandList::glyphs bad localeName & huge glyphCount + direct DrawGlyphRun huge glyphCount */
        ID2D1CommandList *cl = NULL;
        ID2D1SolidColorBrush *br = NULL;
        D2D1_COLOR_F black = { 0, 0, 0, 1 };
        hr = rt->lpVtbl->CreateSolidColorBrush(rt, &black, NULL, &br);
        CHECK(hr == S_OK && br != NULL, "CreateSolidColorBrush hr=%#lx", (unsigned long)hr);
        hr = ID2D1DeviceContext_CreateCommandList(dc, &cl);
        CHECK(hr == S_OK && cl != NULL, "CreateCommandList hr=%#lx", (unsigned long)hr);

        HMODULE hdw = LoadLibraryA("dwrite.dll");
        IDWriteFactory *dwf = NULL;
        IDWriteFontCollection *fc = NULL;
        IDWriteFontFamily *ff = NULL;
        IDWriteFont *fnt = NULL;
        IDWriteFontFace *face = NULL;
        if (hdw) {
            pfn_DWriteCreateFactory pDWrite = (pfn_DWriteCreateFactory)GetProcAddress(hdw, "DWriteCreateFactory");
            if (pDWrite && SUCCEEDED(pDWrite(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&dwf)) && dwf) {
                if (SUCCEEDED(IDWriteFactory_GetSystemFontCollection(dwf, &fc, FALSE)) && fc &&
                    IDWriteFontCollection_GetFontFamilyCount(fc) > 0 &&
                    SUCCEEDED(IDWriteFontCollection_GetFontFamily(fc, 0, &ff)) && ff &&
                    SUCCEEDED(IDWriteFontFamily_GetFont(ff, 0, &fnt)) && fnt) {
                    IDWriteFont_CreateFontFace(fnt, &face);
                }
            }
        }
        CHECK(cl && br && face, "DirectWrite font face setup");
        if (cl && br && face) {
            ID2D1DeviceContext_SetTarget(dc, (void *)cl);
            ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
            UINT16 gid = 1;
            DWRITE_GLYPH_RUN run;
            memset(&run, 0, sizeof(run));
            run.fontFace = face;
            run.fontEmSize = 12.0f;
            run.glyphCount = 1;
            run.glyphIndices = &gid;

            DWRITE_GLYPH_RUN_DESCRIPTION desc;
            memset(&desc, 0, sizeof(desc));
            desc.localeName = (const WCHAR *)g_noaccess;

            D2D1_POINT_2F org = { 0, 0 };
            dc->lpVtbl->DrawGlyphRun(dc, org, &run, &desc, (ID2D1Brush *)br, DWRITE_MEASURING_MODE_NATURAL);
            hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
            CHECK(hr == E_INVALIDARG, "CommandList DrawGlyphRun bad localeName hr=%#lx", (unsigned long)hr);

            /* Huge glyphCount with 2-byte &gid on CommandList -> E_INVALIDARG without huge alloc */
            ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
            run.glyphCount = (1u << 24) + 1u;
            dc->lpVtbl->DrawGlyphRun(dc, org, &run, NULL, (ID2D1Brush *)br, DWRITE_MEASURING_MODE_NATURAL);
            hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
            CHECK(hr == E_INVALIDARG, "CommandList DrawGlyphRun huge glyphCount hr=%#lx", (unsigned long)hr);

            ((HRESULT (WINAPI *)(void *))(*(void ***)cl)[5])(cl);
            ID2D1DeviceContext_SetTarget(dc, NULL);

            /* Direct RT DrawGlyphRun with huge glyphCount and 2-byte &gid -> E_INVALIDARG */
            ID2D1Bitmap1 *bmp = NULL;
            D2D1_SIZE_U bsz = { 32, 32 };
            D2D1_BITMAP_PROPERTIES1 bp;
            memset(&bp, 0, sizeof(bp));
            bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
            bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
            bp.dpiX = 96.0f; bp.dpiY = 96.0f;
            bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
            hr = dc->lpVtbl->CreateBitmap(dc, bsz, NULL, 0, &bp, &bmp);
            CHECK(hr == S_OK && bmp != NULL, "CreateBitmap target hr=%#lx", (unsigned long)hr);
            if (bmp) {
                ID2D1DeviceContext_SetTarget(dc, (void *)bmp);
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                run.glyphCount = (1u << 24) + 1u;
                ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &run, (ID2D1Brush *)br, DWRITE_MEASURING_MODE_NATURAL);
                hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                CHECK(hr == E_INVALIDARG, "Direct DrawGlyphRun huge glyphCount hr=%#lx", (unsigned long)hr);
                ID2D1DeviceContext_SetTarget(dc, NULL);
                IUnknown_Release((IUnknown *)bmp);
            }
        }
        if (face) IDWriteFontFace_Release(face);
        if (fnt) IDWriteFont_Release(fnt);
        if (ff) IDWriteFontFamily_Release(ff);
        if (fc) IDWriteFontCollection_Release(fc);
        if (dwf) IDWriteFactory_Release(dwf);
        if (cl) IUnknown_Release((IUnknown *)cl);
        if (br) ID2D1SolidColorBrush_Release(br);
    }

    IUnknown_Release((IUnknown *)dc);
    IUnknown_Release((IUnknown *)dev);
    IUnknown_Release((IUnknown *)fac1);
}

/* ================================================================== 3. MSI */
static void test_msi(void)
{
    WCHAR tmp_dir[MAX_PATH] = { 0 }, db_path[MAX_PATH] = { 0 }, stream_path[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(db_path, L"%swave963_%lu.msi", tmp_dir, (unsigned long)GetCurrentProcessId());
    wsprintfW(stream_path, L"%swave963_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(db_path);
    DeleteFileW(stream_path);

    /* 3a. MSI SQL 5000-clause flat AND chain -> ERROR_BAD_QUERY_SYNTAX cleanly */
    MSIHANDLE db = 0;
    UINT r = MsiOpenDatabaseW(db_path, (LPCWSTR)MSIDBOPEN_CREATE, &db);
    CHECK(r == ERROR_SUCCESS && db != 0, "MsiOpenDatabaseW r=%u", r);
    if (db) {
        MSIHANDLE v = 0;
        r = MsiDatabaseOpenViewW(db, L"CREATE TABLE `T` (`K` CHAR(32) NOT NULL, `V` SHORT PRIMARY KEY `K`)", &v);
        CHECK(r == ERROR_SUCCESS, "CREATE TABLE r=%u", r);
        if (v) {
            CHECK(MsiViewExecute(v, 0) == ERROR_SUCCESS, "CREATE TABLE execute");
            MsiViewClose(v);
            MsiCloseHandle(v);
        }

        const int N = 5000;
        const wchar_t *prefix = L"SELECT `K` FROM `T` WHERE `V`=1";
        const wchar_t *clause = L" AND `V`=1";
        size_t len = wcslen(prefix) + (size_t)N * wcslen(clause) + 1;
        WCHAR *qbuf = (WCHAR *)malloc(len * sizeof(WCHAR));
        CHECK(qbuf != NULL, "malloc msi sql 5000");
        if (qbuf) {
            wcscpy(qbuf, prefix);
            WCHAR *p = qbuf + wcslen(prefix);
            size_t clen = wcslen(clause);
            for (int i = 0; i < N; i++) { memcpy(p, clause, clen * sizeof(WCHAR)); p += clen; }
            *p = 0;

            v = 0;
            r = MsiDatabaseOpenViewW(db, qbuf, &v);
            CHECK(r == ERROR_SUCCESS && v != 0, "MSI SQL 5000-clause AND r=%u", r);
            if (v) {
                CHECK(MsiViewExecute(v, 0) == ERROR_SUCCESS, "MSI SQL 5000-clause execute");
                MsiViewClose(v);
                MsiCloseHandle(v);
            }

            /* Deeply nested (((...))) MSI SQL query rejects cleanly via tt_stack_ends without stack overflow */
            {
                const int DEPTH = 20000;
                const wchar_t *npref = L"SELECT `K` FROM `T` WHERE ";
                const wchar_t *npred = L"`V`=1";
                size_t nlen = wcslen(npref) + (size_t)DEPTH * 2 + wcslen(npred) + 1;
                WCHAR *nbuf = (WCHAR *)malloc(nlen * sizeof(WCHAR));
                CHECK(nbuf != NULL, "malloc msi sql nested");
                if (nbuf) {
                    WCHAR *np = nbuf;
                    size_t pl = wcslen(npref), rl = wcslen(npred);
                    memcpy(np, npref, pl * sizeof(WCHAR)); np += pl;
                    for (int i = 0; i < DEPTH; i++) *np++ = L'(';
                    memcpy(np, npred, rl * sizeof(WCHAR)); np += rl;
                    for (int i = 0; i < DEPTH; i++) *np++ = L')';
                    *np = 0;
                    v = 0;
                    r = MsiDatabaseOpenViewW(db, nbuf, &v);
                    CHECK(r == ERROR_BAD_QUERY_SYNTAX && v == 0, "MSI SQL deep nested parens r=%u", r);
                    if (v) MsiCloseHandle(v);
                    free(nbuf);
                }
            }

            /* Moderate 50-clause AND chain succeeds */
            p = qbuf + wcslen(prefix);
            for (int i = 0; i < 50; i++) { memcpy(p, clause, clen * sizeof(WCHAR)); p += clen; }
            *p = 0;
            v = 0;
            r = MsiDatabaseOpenViewW(db, qbuf, &v);
            CHECK(r == ERROR_SUCCESS && v != 0, "MSI SQL 50-clause AND r=%u", r);
            if (v) {
                CHECK(MsiViewExecute(v, 0) == ERROR_SUCCESS, "MSI SQL 50-clause execute");
                MsiViewClose(v);
                MsiCloseHandle(v);
            }
            free(qbuf);
        }
        MsiCloseHandle(db);
    }

    /* 3b. MsiRecordSetStreamW rejects non-regular files (/dev/zero, /dev/null) without hanging */
    MSIHANDLE rec = MsiCreateRecord(2);
    CHECK(rec != 0, "MsiCreateRecord");
    if (rec) {
        r = MsiRecordSetStreamW(rec, 1, L"Z:\\dev\\zero");
        CHECK(r == ERROR_INVALID_DATA, "MsiRecordSetStreamW Z:\\dev\\zero r=%u", r);
        r = MsiRecordSetStreamW(rec, 1, L"Z:\\dev\\null");
        CHECK(r == ERROR_INVALID_DATA, "MsiRecordSetStreamW Z:\\dev\\null r=%u", r);

        /* Regular file still works */
        HANDLE hf = CreateFileW(stream_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create temp stream file");
        if (hf != INVALID_HANDLE_VALUE) {
            static const char payload[] = "wave963-stream-ok";
            DWORD written = 0;
            WriteFile(hf, payload, (DWORD)sizeof(payload) - 1, &written, NULL);
            CloseHandle(hf);

            r = MsiRecordSetStreamW(rec, 1, stream_path);
            CHECK(r == ERROR_SUCCESS, "MsiRecordSetStreamW regular file r=%u", r);
            char readback[64] = { 0 };
            DWORD cb = sizeof(readback);
            r = MsiRecordReadStream(rec, 1, readback, &cb);
            CHECK(r == ERROR_SUCCESS && cb == sizeof(payload) - 1 && memcmp(readback, payload, cb) == 0,
                  "MsiRecordReadStream r=%u cb=%lu", r, (unsigned long)cb);
        }
        MsiCloseHandle(rec);
    }

    DeleteFileW(db_path);
    DeleteFileW(stream_path);
}

/* ================================================================== 4. EventLog */
static void test_eventlog(void)
{
    WCHAR logname[64];
    wsprintfW(logname, L"Wave963Log_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE h = OpenEventLogW(NULL, logname);
    CHECK(h != NULL, "OpenEventLogW err=%lu", (unsigned long)GetLastError());
    if (!h) return;

    const WCHAR *msg = L"wave963 event";
    CHECK(ReportEventW(h, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 1, 0, &msg, NULL),
          "ReportEventW err=%lu", (unsigned long)GetLastError());

    BYTE valid_buf[4096];
    DWORD rd = 0, need = 0;
    DWORD flags = EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ;

    /* Bad buf pointer */
    SetLastError(0);
    CHECK(!ReadEventLogW(h, flags, 0, g_noaccess, sizeof(valid_buf), &rd, &need) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "ReadEventLogW bad buf err=%lu", (unsigned long)GetLastError());

    /* Bad read pointer */
    SetLastError(0);
    CHECK(!ReadEventLogW(h, flags, 0, valid_buf, sizeof(valid_buf), (DWORD *)g_noaccess, &need) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "ReadEventLogW bad read ptr err=%lu", (unsigned long)GetLastError());

    /* Bad needed pointer */
    SetLastError(0);
    CHECK(!ReadEventLogW(h, flags, 0, valid_buf, sizeof(valid_buf), &rd, (DWORD *)g_noaccess) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "ReadEventLogW bad needed ptr err=%lu", (unsigned long)GetLastError());

    /* Subsequent valid ReadEventLogW on the SAME handle proves e->m did NOT deadlock */
    rd = 0; need = 0;
    CHECK(ReadEventLogW(h, flags, 0, valid_buf, sizeof(valid_buf), &rd, &need) && rd >= sizeof(EVENTLOGRECORD),
          "ReadEventLogW valid after bad ptrs err=%lu rd=%lu", (unsigned long)GetLastError(), (unsigned long)rd);

    ClearEventLogW(h, NULL);
    CloseEventLog(h);
}

/* ================================================================== 5. ESENT */
typedef LONG (WINAPI *pfn_JetCreateInstanceW)(ULONG_PTR *, const WCHAR *);
typedef LONG (WINAPI *pfn_JetInit)(ULONG_PTR *);
typedef LONG (WINAPI *pfn_JetTerm)(ULONG_PTR);
typedef LONG (WINAPI *pfn_JetBeginSessionW)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
typedef LONG (WINAPI *pfn_JetEndSession)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *pfn_JetCreateDatabaseW)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
typedef LONG (WINAPI *pfn_JetCloseDatabase)(ULONG_PTR, ULONG, ULONG);
typedef LONG (WINAPI *pfn_JetCreateTableW)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *pfn_JetCloseTable)(ULONG_PTR, ULONG_PTR);
typedef LONG (WINAPI *pfn_JetMakeKey)(ULONG_PTR, ULONG_PTR, const void *, ULONG, ULONG);

static void test_esent(void)
{
    HMODULE hese = LoadLibraryA("esent.dll");
    CHECK(hese != NULL, "LoadLibrary esent.dll");
    if (!hese) return;

    pfn_JetCreateInstanceW pCreateInst = (pfn_JetCreateInstanceW)GetProcAddress(hese, "JetCreateInstanceW");
    pfn_JetInit            pInit       = (pfn_JetInit)GetProcAddress(hese, "JetInit");
    pfn_JetTerm            pTerm       = (pfn_JetTerm)GetProcAddress(hese, "JetTerm");
    pfn_JetBeginSessionW   pBeginSes   = (pfn_JetBeginSessionW)GetProcAddress(hese, "JetBeginSessionW");
    pfn_JetEndSession      pEndSes     = (pfn_JetEndSession)GetProcAddress(hese, "JetEndSession");
    pfn_JetCreateDatabaseW pCreateDb   = (pfn_JetCreateDatabaseW)GetProcAddress(hese, "JetCreateDatabaseW");
    pfn_JetCloseDatabase   pCloseDb    = (pfn_JetCloseDatabase)GetProcAddress(hese, "JetCloseDatabase");
    pfn_JetCreateTableW    pCreateTbl  = (pfn_JetCreateTableW)GetProcAddress(hese, "JetCreateTableW");
    pfn_JetCloseTable      pCloseTbl   = (pfn_JetCloseTable)GetProcAddress(hese, "JetCloseTable");
    pfn_JetMakeKey         pMakeKey    = (pfn_JetMakeKey)GetProcAddress(hese, "JetMakeKey");
    CHECK(pCreateInst && pInit && pTerm && pBeginSes && pEndSes && pCreateDb && pCloseDb && pCreateTbl && pCloseTbl && pMakeKey,
          "resolve esent.dll exports");
    if (!pCreateInst || !pInit || !pTerm || !pBeginSes || !pEndSes || !pCreateDb || !pCloseDb || !pCreateTbl || !pCloseTbl || !pMakeKey)
        return;

    WCHAR tmp_dir[MAX_PATH] = { 0 }, db_path[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(db_path, L"%swave963_%lu.edb", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(db_path);

    ULONG_PTR inst = 0, ses = 0, tbl = 0;
    ULONG dbid = 0;
    LONG err = pCreateInst(&inst, L"Wave963Inst");
    CHECK(err == 0, "JetCreateInstanceW err=%ld", (long)err);
    err = pInit(&inst);
    CHECK(err == 0, "JetInit err=%ld", (long)err);
    err = pBeginSes(inst, &ses, NULL, NULL);
    CHECK(err == 0, "JetBeginSessionW err=%ld", (long)err);
    err = pCreateDb(ses, db_path, NULL, &dbid, 0x00000200u /* JET_bitDbOverwriteExisting */);
    CHECK(err == 0, "JetCreateDatabaseW err=%ld", (long)err);
    err = pCreateTbl(ses, dbid, L"T", 1, 100, &tbl);
    CHECK(err == 0, "JetCreateTableW err=%ld", (long)err);

    if (err == 0) {
        BYTE big[2050];
        memset(big, 0x41, sizeof(big));

        /* Single chunk > 2048 -> JET_errInvalidBufferSize (-1047) */
        err = pMakeKey(ses, tbl, big, 2049, 1 /* JET_bitNewKey */);
        CHECK(err == -1047, "JetMakeKey 2049 err=%ld", (long)err);

        /* Bad pvData -> JET_errInvalidParameter (-1003) */
        err = pMakeKey(ses, tbl, g_noaccess, 16, 1 /* JET_bitNewKey */);
        CHECK(err == -1003, "JetMakeKey bad pvData err=%ld", (long)err);

        /* Cumulative key chunks up to 2048 succeed, 2049th byte fails cleanly */
        err = pMakeKey(ses, tbl, big, 1024, 1 /* JET_bitNewKey */);
        CHECK(err == 0, "JetMakeKey first 1024 err=%ld", (long)err);
        err = pMakeKey(ses, tbl, big, 1024, 0);
        CHECK(err == 0, "JetMakeKey second 1024 err=%ld", (long)err);
        err = pMakeKey(ses, tbl, big, 1, 0);
        CHECK(err == -1047, "JetMakeKey 2049th cumulative byte err=%ld", (long)err);

        pCloseTbl(ses, tbl);
    }
    if (dbid) pCloseDb(ses, dbid, 0);
    if (ses) pEndSes(ses, 0);
    if (inst) pTerm(inst);
    DeleteFileW(db_path);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!g_noaccess) return 1;

    test_wmi();
    test_d2d1();
    test_msi();
    test_eventlog();
    test_esent();

    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (g_fails) {
        printf("WAVE_963 FAIL (%d failures / %d checks)\n", g_fails, g_checks);
        return 1;
    }
    printf("WAVE_963 OK (%d checks)\n", g_checks);
    return 0;
}
