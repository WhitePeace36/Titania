/*
 * H44-PRF-03: the WinRT/IDispatch/FTM/MF/D2D1/DShow/WebServices helpers behind hot COM methods are WINAPI now
 * (tt_hstring_create/buffer/delete, tt_winrt_iids, tt::disp_get_ids/disp_invoke, tt_com_qi_ftm,
 * tt_mfattr::UnkBox::unpin, ws_obj_acquire/release, d2d::pin_release, ds::BaseFilter::inner_release,
 * mfperf_emit_etw). Pins every converted path's results and refcounts on both architectures (i386 __stdcall parity).
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <string.h>

#ifndef MF_E_ATTRIBUTENOTFOUND
#define MF_E_ATTRIBUTENOTFOUND ((HRESULT)0xC00D36E6L)
#endif

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define VT(o, i, T) ((T)((*(void ***)(o))[i]))

static const GUID G_IID_IInspectable = { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C, 0x5A, 0xD7, 0xAA, 0x65, 0x10, 0x1E, 0x90 } };
static const GUID G_IID_IAgileObject = { 0x94EA2B94, 0xE9CC, 0x49E0, { 0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90 } };
static const GUID G_CLSID_DOMDocument60 = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID G_IID_IMFAttributes = { 0x2cd2d921, 0xc447, 0x44a7, { 0xa1, 0x3c, 0x4a, 0xda, 0xbf, 0xc2, 0x47, 0xe3 } };
static const GUID G_IID_ID2D1Factory = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
static const GUID G_CLSID_NullRenderer = { 0xc1f400a4, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static const GUID G_IID_IBaseFilter = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID G_KEY = { 0x14401440, 0x0003, 0x4444, { 1, 2, 3, 4, 5, 6, 7, 8 } };

/* A counted IUnknown that guest code owns */
typedef struct { IUnknownVtbl *vt; LONG refs; } Unk;
static HRESULT WINAPI unk_qi(IUnknown *u, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown)) { *out = u; IUnknown_AddRef(u); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI unk_addref(IUnknown *u) { return InterlockedIncrement(&((Unk *)u)->refs); }
static ULONG WINAPI unk_release(IUnknown *u) { return InterlockedDecrement(&((Unk *)u)->refs); }
static IUnknownVtbl unk_vtbl = { unk_qi, unk_addref, unk_release };

typedef HRESULT (WINAPI *QI_t)(void *, REFIID, void **);
typedef ULONG (WINAPI *Ref_t)(void *);

static void test_winrt(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    HRESULT (WINAPI *create)(const WCHAR *, UINT32, void **) = (void *)GetProcAddress(cb, "WindowsCreateString");
    const WCHAR *(WINAPI *raw)(void *, UINT32 *) = (void *)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    HRESULT (WINAPI *del)(void *) = (void *)GetProcAddress(cb, "WindowsDeleteString");
    HRESULT (WINAPI *activate)(void *, void **) = (void *)GetProcAddress(cb, "RoActivateInstance");
    HRESULT (WINAPI *factory)(void *, REFIID, void **) = (void *)GetProcAddress(cb, "RoGetActivationFactory");
    CHECK(create && raw && del && activate && factory, "combase exports");
    if (!create || !raw || !del || !activate || !factory) return;
    static const WCHAR cls_name[] = L"Windows.Foundation.Collections.PropertySet";
    void *cls = NULL, *obj = NULL, *fac = NULL, *name = NULL;
    CHECK(create(cls_name, (UINT32)wcslen(cls_name), &cls) == S_OK, "WindowsCreateString");
    HRESULT hr = activate(cls, &obj);   /* the class name goes through tt_hstring_buffer */
    CHECK(hr == S_OK && obj, "RoActivateInstance hr=0x%lx", (unsigned long)hr);
    if (obj) {
        void *insp = NULL;
        CHECK(VT(obj, 0, QI_t)(obj, &G_IID_IInspectable, &insp) == S_OK && insp, "QI IInspectable");
        if (insp) VT(insp, 2, Ref_t)(insp);
        /* GetIids: tt_winrt_iids (CoTaskMemAlloc'd list) */
        ULONG n = 0xdead; GUID *iids = NULL;
        hr = VT(obj, 3, HRESULT (WINAPI *)(void *, ULONG *, GUID **))(obj, &n, &iids);
        CHECK(hr == S_OK && n >= 1 && iids, "GetIids hr=0x%lx n=%lu", (unsigned long)hr, n);
        CoTaskMemFree(iids);
        CHECK(VT(obj, 3, HRESULT (WINAPI *)(void *, ULONG *, GUID **))(obj, NULL, &iids) == E_POINTER, "GetIids(NULL count)");
        /* GetRuntimeClassName: tt_hstring_create */
        hr = VT(obj, 4, HRESULT (WINAPI *)(void *, void **))(obj, &name);
        UINT32 len = 0;
        const WCHAR *s = name ? raw(name, &len) : NULL;
        CHECK(hr == S_OK && s && len == wcslen(cls_name) && !wcscmp(s, cls_name), "GetRuntimeClassName hr=0x%lx", (unsigned long)hr);
        del(name);
        CHECK(VT(obj, 4, HRESULT (WINAPI *)(void *, void **))(obj, NULL) == E_POINTER, "GetRuntimeClassName(NULL)");
        CHECK(VT(obj, 2, Ref_t)(obj) == 0, "PropertySet last Release");
    }
    hr = factory(cls, &G_IID_IInspectable, &fac);
    CHECK(hr == S_OK && fac, "RoGetActivationFactory hr=0x%lx", (unsigned long)hr);
    if (fac) {
        ULONG n = 0; GUID *iids = NULL;
        CHECK(VT(fac, 3, HRESULT (WINAPI *)(void *, ULONG *, GUID **))(fac, &n, &iids) == S_OK && n >= 1 && iids, "factory GetIids");
        CoTaskMemFree(iids);
        VT(fac, 2, Ref_t)(fac);
    }
    del(cls);
}

static void test_dispatch_ftm(void)
{
    IDispatch *d = NULL;
    HRESULT hr = CoCreateInstance(&G_CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&d);
    CHECK(hr == S_OK && d, "DOMDocument60 hr=0x%lx", (unsigned long)hr);
    if (!d) return;
    /* tt::disp_get_ids */
    WCHAR async_w[] = L"ASYNC", bogus_w[] = L"noSuchMember";
    LPOLESTR names[1] = { async_w };
    DISPID id = 0;
    CHECK(IDispatch_GetIDsOfNames(d, &IID_NULL, names, 1, 0, &id) == S_OK && id == 61, "GetIDsOfNames(async) id=%ld", (long)id);
    names[0] = bogus_w;
    DISPID bad = 0;
    CHECK(IDispatch_GetIDsOfNames(d, &IID_NULL, names, 1, 0, &bad) == DISP_E_UNKNOWNNAME && bad == DISPID_UNKNOWN, "GetIDsOfNames(unknown)");
    CHECK(IDispatch_GetIDsOfNames(d, &IID_NULL, names, 0, 0, NULL) == S_OK, "GetIDsOfNames(0 names)");
    CHECK(IDispatch_GetIDsOfNames(d, &IID_NULL, names, 1, 0, NULL) == E_POINTER, "GetIDsOfNames(NULL ids)");
    /* tt::disp_invoke */
    DISPPARAMS none = { NULL, NULL, 0, 0 };
    VARIANT v; VariantInit(&v);
    hr = IDispatch_Invoke(d, 61, &IID_NULL, 0, DISPATCH_PROPERTYGET, &none, &v, NULL, NULL);
    CHECK(hr == S_OK && V_VT(&v) == VT_BOOL && V_BOOL(&v) == VARIANT_TRUE, "Invoke(get async) hr=0x%lx vt=%d", (unsigned long)hr, V_VT(&v));
    VARIANT arg; VariantInit(&arg); V_VT(&arg) = VT_BOOL; V_BOOL(&arg) = VARIANT_FALSE;
    DISPID put = DISPID_PROPERTYPUT;
    DISPPARAMS dp = { &arg, &put, 1, 1 };
    CHECK(IDispatch_Invoke(d, 61, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL) == S_OK, "Invoke(put async)");
    VariantInit(&v);
    CHECK(IDispatch_Invoke(d, 61, &IID_NULL, 0, DISPATCH_PROPERTYGET, &none, &v, NULL, NULL) == S_OK && V_BOOL(&v) == VARIANT_FALSE, "async now false");
    CHECK(IDispatch_Invoke(d, 0x7fff1440, &IID_NULL, 0, DISPATCH_METHOD, &none, NULL, NULL, NULL) == DISP_E_MEMBERNOTFOUND, "Invoke(unknown id)");
    /* tt_com_qi_ftm: msxml6 objects aggregate the free-threaded marshaler and are agile */
    IUnknown *m = NULL, *ag = NULL, *u1 = NULL, *u2 = NULL;
    CHECK(IDispatch_QueryInterface(d, &IID_IMarshal, (void **)&m) == S_OK && m, "QI IMarshal");
    CHECK(IDispatch_QueryInterface(d, &G_IID_IAgileObject, (void **)&ag) == S_OK && ag, "QI IAgileObject");
    if (m) {
        IUnknown_QueryInterface(m, &IID_IUnknown, (void **)&u1);
        IDispatch_QueryInterface(d, &IID_IUnknown, (void **)&u2);
        CHECK(u1 && u1 == u2, "FTM tear-off keeps the outer identity");
        if (u1) IUnknown_Release(u1);
        if (u2) IUnknown_Release(u2);
        IUnknown_Release(m);
    }
    if (ag) IUnknown_Release(ag);
    CHECK(IDispatch_QueryInterface(d, &IID_IMarshal, NULL) == E_POINTER, "QI IMarshal NULL out");
    CHECK(IDispatch_Release(d) == 0, "DOMDocument60 last Release");
}

static void test_mfattr(void)
{
    HMODULE h = LoadLibraryA("mfplat.dll");
    HRESULT (WINAPI *create)(void **, UINT32) = h ? (void *)GetProcAddress(h, "MFCreateAttributes") : NULL;
    CHECK(create != NULL, "MFCreateAttributes");
    if (!create) return;
    void *a = NULL;
    CHECK(create(&a, 1) == S_OK && a, "MFCreateAttributes ok");
    if (!a) return;
    typedef HRESULT (WINAPI *GetUnk_t)(void *, REFGUID, REFIID, void **);
    typedef HRESULT (WINAPI *Del_t)(void *, REFGUID);
    typedef HRESULT (WINAPI *SetUnk_t)(void *, REFGUID, IUnknown *);
    Unk u1 = { &unk_vtbl, 1 }, u2 = { &unk_vtbl, 1 };
    CHECK(VT(a, 27, SetUnk_t)(a, &G_KEY, (IUnknown *)&u1) == S_OK && u1.refs == 2, "SetUnknown refs=%ld", u1.refs);
    IUnknown *got = NULL;
    CHECK(VT(a, 17, GetUnk_t)(a, &G_KEY, &IID_IUnknown, (void **)&got) == S_OK && got == (IUnknown *)&u1 && u1.refs == 3, "GetUnknown refs=%ld", u1.refs);
    if (got) IUnknown_Release(got);
    /* replacing the value unpins the old box: its only pin drops the reference */
    CHECK(VT(a, 27, SetUnk_t)(a, &G_KEY, (IUnknown *)&u2) == S_OK && u1.refs == 1 && u2.refs == 2, "replace refs=%ld/%ld", u1.refs, u2.refs);
    CHECK(VT(a, 19, Del_t)(a, &G_KEY) == S_OK && u2.refs == 1, "DeleteItem refs=%ld", u2.refs);
    CHECK(VT(a, 17, GetUnk_t)(a, &G_KEY, &IID_IUnknown, (void **)&got) == MF_E_ATTRIBUTENOTFOUND, "GetUnknown after delete");
    CHECK(VT(a, 27, SetUnk_t)(a, &G_KEY, (IUnknown *)&u1) == S_OK && u1.refs == 2, "SetUnknown again");
    CHECK(VT(a, 2, Ref_t)(a) == 0 && u1.refs == 1, "attributes Release drops value refs=%ld", u1.refs);
}

typedef struct { float l, t, r, b; } RectF;
static void test_d2d1(void)
{
    HMODULE h = LoadLibraryA("d2d1.dll");
    HRESULT (WINAPI *create)(int, REFIID, const void *, void **) = h ? (void *)GetProcAddress(h, "D2D1CreateFactory") : NULL;
    CHECK(create != NULL, "D2D1CreateFactory");
    if (!create) return;
    void *f = NULL, *g = NULL, *f2 = NULL;
    CHECK(create(0, &G_IID_ID2D1Factory, NULL, &f) == S_OK && f, "D2D1CreateFactory ok");
    if (!f) return;
    RectF r = { 1, 2, 11, 22 }, b = { 0 }, gr = { 0 };
    CHECK(VT(f, 5, HRESULT (WINAPI *)(void *, const RectF *, void **))(f, &r, &g) == S_OK && g, "CreateRectangleGeometry");
    if (g) {
        CHECK(VT(g, 4, HRESULT (WINAPI *)(void *, const void *, RectF *))(g, NULL, &b) == S_OK &&
              b.l == 1 && b.t == 2 && b.r == 11 && b.b == 22, "GetBounds");
        VT(g, 17, void (WINAPI *)(void *, RectF *))(g, &gr);
        CHECK(!memcmp(&gr, &r, sizeof r), "GetRect");
        VT(g, 3, void (WINAPI *)(void *, void **))(g, &f2);
        CHECK(f2 == f, "GetFactory");
        if (f2) VT(f2, 2, Ref_t)(f2);
        CHECK(VT(g, 2, Ref_t)(g) == 0, "geometry last Release");
    }
    CHECK(VT(f, 2, Ref_t)(f) == 0, "factory last Release");
}

static void test_dshow(void)
{
    IUnknown *f = NULL;
    HRESULT hr = CoCreateInstance(&G_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &G_IID_IBaseFilter, (void **)&f);
    CHECK(hr == S_OK && f, "NullRenderer hr=0x%lx", (unsigned long)hr);
    if (f) {
        CHECK(IUnknown_AddRef(f) == 2, "AddRef");
        CHECK(IUnknown_Release(f) == 1, "Release");
        GUID c;
        CHECK(VT(f, 3, HRESULT (WINAPI *)(void *, GUID *))(f, &c) == S_OK && IsEqualGUID(&c, &G_CLSID_NullRenderer), "GetClassID");
        CHECK(IUnknown_Release(f) == 0, "last Release (inner_release)");
    }
    /* aggregated: the inner IUnknown's Release is inner_release itself */
    Unk outer = { &unk_vtbl, 1 };
    IUnknown *inner = NULL;
    hr = CoCreateInstance(&G_CLSID_NullRenderer, (IUnknown *)&outer, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&inner);
    CHECK(hr == S_OK || hr == CLASS_E_NOAGGREGATION, "aggregated NullRenderer hr=0x%lx", (unsigned long)hr);
    if (hr == S_OK && inner) {
        CHECK(IUnknown_AddRef(inner) == 2 && IUnknown_Release(inner) == 1, "inner AddRef/Release");
        CHECK(IUnknown_Release(inner) == 0 && outer.refs == 1, "inner last Release outer=%ld", outer.refs);
    }
}

static void test_webservices(void)
{
    HMODULE h = LoadLibraryA("webservices.dll");
    CHECK(h != NULL, "webservices.dll");
    if (!h) return;
    HRESULT (WINAPI *create_heap)(SIZE_T, SIZE_T, const void *, ULONG, void **, void *) = (void *)GetProcAddress(h, "WsCreateHeap");
    HRESULT (WINAPI *reset_heap)(void *, void *) = (void *)GetProcAddress(h, "WsResetHeap");
    void (WINAPI *free_heap)(void *) = (void *)GetProcAddress(h, "WsFreeHeap");
    HRESULT (WINAPI *create_buf)(void *, const void *, ULONG, void **, void *) = (void *)GetProcAddress(h, "WsCreateXmlBuffer");
    HRESULT (WINAPI *create_writer)(const void *, ULONG, void **, void *) = (void *)GetProcAddress(h, "WsCreateWriter");
    HRESULT (WINAPI *set_out)(void *, void *, const void *, ULONG, void *) = (void *)GetProcAddress(h, "WsSetOutputToBuffer");
    void (WINAPI *free_writer)(void *) = (void *)GetProcAddress(h, "WsFreeWriter");
    CHECK(create_heap && reset_heap && free_heap && create_buf && create_writer && set_out && free_writer, "webservices exports");
    if (!create_heap || !reset_heap || !free_heap || !create_buf || !create_writer || !set_out || !free_writer) return;
    void *heap = NULL, *buf = NULL, *w = NULL;
    CHECK(create_heap(1 << 16, 0, NULL, 0, &heap, NULL) == S_OK && heap, "WsCreateHeap");
    CHECK(create_buf(heap, NULL, 0, &buf, NULL) == S_OK && buf, "WsCreateXmlBuffer");
    CHECK(create_writer(NULL, 0, &w, NULL) == S_OK && w, "WsCreateWriter");
    CHECK(set_out(w, buf, NULL, 0, NULL) == S_OK, "WsSetOutputToBuffer (acquires the buffer)");
    CHECK(set_out(w, buf, NULL, 0, NULL) == S_OK, "WsSetOutputToBuffer again (releases the old pin)");
    CHECK(set_out(w, (void *)heap, NULL, 0, NULL) == E_INVALIDARG, "WsSetOutputToBuffer(a heap) rejected by magic");
    free_writer(w);
    CHECK(reset_heap(heap, NULL) == S_OK, "WsResetHeap");
    free_heap(heap);
}

static void test_mfperf(void)
{
    HMODULE h = LoadLibraryA("mfperfhelper.dll");
    CHECK(h != NULL, "mfperfhelper.dll");
    if (!h) return;
    HRESULT (WINAPI *ord)(void) = (void *)GetProcAddress(h, (LPCSTR)(ULONG_PTR)10);
    CHECK(ord != NULL, "mfperfhelper #10");
    if (ord) for (int i = 0; i < 3; i++) CHECK(ord() == S_OK, "mfperfhelper #10 call %d", i);
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");
    test_winrt();
    test_dispatch_ftm();
    test_mfattr();
    test_d2d1();
    test_dshow();
    test_webservices();
    test_mfperf();
    CoUninitialize();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("TEST_H44_P1_PRF03_WINRT_1440 OK\n");
    return 0;
}
