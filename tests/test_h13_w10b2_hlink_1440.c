/*
 * Regression tests for Hunt-13 Wave 10B-2:
 *   - H13Q-2:  src/hlink.cpp COM slot probes, tt::AppCall, SEH unwind cleanup & async_nav_ unwedge
 *   - H13Q-3:  src/xmllite.cpp SetProperty swap-before-Release (re-entrant & SEH double-Release UAF)
 *   - H13Q-8:  src/p2_web_ext.cpp PipeTextStreamObj off-lock ReadFile/WriteFile (Close no deadlock) + BSTR probe/cap
 *   - H13Q-14: src/webservices_channel.cpp tt_code_callable validation on guest callbacks
 *   - H13Q-15: nothrow allocations in hlink.cpp, xmllite.cpp, webservices_channel.cpp (smoke + code audit)
 *   - H13Q-17: src/webservices_xml.cpp WsWriteNode/WsCopyNode top-level WS_XML_NODE_TYPE_COMMENT
 *   - H13Q-18: src/xmllite.cpp WriteChars/WriteRawChars cap + snapshot
 *   - H13Q-19: src/xmllite.cpp sparse write-only ISequentialStream & sparse IXmlReader slot probes
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <urlmon.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static volatile LONG g_veh_armed = 0;
static volatile LONG g_veh_hits = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed && ep && ep->ExceptionRecord) {
        DWORD code = ep->ExceptionRecord->ExceptionCode;
        if (code == EXCEPTION_ACCESS_VIOLATION || code == 0xE0130001u) {
            g_veh_armed = 0;
            g_veh_code = code;
            InterlockedIncrement(&g_veh_hits);
            longjmp(g_veh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * 1. H13Q-2: hlink.cpp COM slot probes, tt::AppCall, SEH unwind & async_nav_
 * ========================================================================= */

static const GUID T_IID_IHlink =
    { 0x79EAC9C3, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };
static const GUID T_IID_IPersistStream =
    { 0x00000109, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef struct T_IHlinkVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetHlinkSite)(void *, void *, DWORD);
    HRESULT (WINAPI *GetHlinkSite)(void *, void **, DWORD *);
    HRESULT (WINAPI *SetMonikerReference)(void *, DWORD, void *, LPCWSTR);
    HRESULT (WINAPI *GetMonikerReference)(void *, DWORD, void **, LPWSTR *);
    HRESULT (WINAPI *SetStringReference)(void *, DWORD, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *GetStringReference)(void *, DWORD, LPWSTR *, LPWSTR *);
    HRESULT (WINAPI *SetFriendlyName)(void *, LPCWSTR);
    HRESULT (WINAPI *GetFriendlyName)(void *, DWORD, LPWSTR *);
    HRESULT (WINAPI *SetTargetFrameName)(void *, LPCWSTR);
    HRESULT (WINAPI *GetTargetFrameName)(void *, LPWSTR *);
    HRESULT (WINAPI *GetMiscStatus)(void *, DWORD *);
    HRESULT (WINAPI *Navigate)(void *, DWORD, IBindCtx *, IBindStatusCallback *, void *);
    HRESULT (WINAPI *SetAdditionalParams)(void *, LPCWSTR);
    HRESULT (WINAPI *GetAdditionalParams)(void *, LPWSTR *);
} T_IHlinkVtbl;
typedef struct { const T_IHlinkVtbl *lpVtbl; } T_IHlink;

typedef HRESULT (WINAPI *pfn_HlinkCreateFromMoniker)(void *, LPCWSTR, LPCWSTR, void *, DWORD, IUnknown *, REFIID, void **);
typedef HRESULT (WINAPI *pfn_OleSaveToStreamEx)(IUnknown *, void *, BOOL);

/* Mock IMoniker: can be sparse (NULL BindToObject/BindToStorage) or raise SEH in BindToObject */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    int mode; /* 0 = ok, 1 = raise SEH in BindToObject */
    int bind_calls;
} MockMoniker;

static HRESULT WINAPI mm_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mm_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockMoniker *)s)->refs); }
static ULONG WINAPI mm_release(void *s) { return (ULONG)InterlockedDecrement(&((MockMoniker *)s)->refs); }
static HRESULT WINAPI mm_is_sys(void *s, DWORD *out) { (void)s; if (out) *out = 0; return S_FALSE; }
static HRESULT WINAPI mm_reduce(void *s, IBindCtx *bc, DWORD how, IMoniker **to, IMoniker **out)
{ (void)s; (void)bc; (void)how; (void)to; if (out) *out = NULL; return MK_S_REDUCED_TO_SELF; }
static HRESULT WINAPI mm_enum(void *s, BOOL fwd, IEnumMoniker **out) { (void)s; (void)fwd; if (out) *out = NULL; return S_OK; }
static HRESULT WINAPI mm_bind_obj(void *s, IBindCtx *bc, IMoniker *to, REFIID riid, void **out)
{
    MockMoniker *m = (MockMoniker *)s;
    (void)bc; (void)to; (void)riid;
    m->bind_calls++;
    if (out) *out = NULL;
    if (m->mode == 1) {
        RaiseException(0xE0130001u, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI mm_bind_stg(void *s, IBindCtx *bc, IMoniker *to, REFIID riid, void **out)
{ (void)s; (void)bc; (void)to; (void)riid; if (out) *out = NULL; return E_NOTIMPL; }

static void *g_sparse_mk_vtbl[23] = {
    (void *)mm_qi, (void *)mm_addref, (void *)mm_release,
    NULL, NULL, NULL, NULL, NULL,
    NULL, /* BindToObject = NULL */
    NULL, /* BindToStorage = NULL */
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    (void *)mm_is_sys
};
static void *g_full_mk_vtbl[23] = {
    (void *)mm_qi, (void *)mm_addref, (void *)mm_release,
    NULL, NULL, NULL, NULL, NULL,
    (void *)mm_bind_obj, (void *)mm_bind_stg, (void *)mm_reduce, NULL, (void *)mm_enum,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, (void *)mm_is_sys
};

/* Mock IHlinkSite */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    int complete_calls;
} MockSite;

static HRESULT WINAPI ms_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ms_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockSite *)s)->refs); }
static ULONG WINAPI ms_release(void *s) { return (ULONG)InterlockedDecrement(&((MockSite *)s)->refs); }
static HRESULT WINAPI ms_get_mk(void *s, DWORD d, DWORD a, DWORD w, IMoniker **o)
{ (void)s; (void)d; (void)a; (void)w; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ms_on_complete(void *s, DWORD d, DWORD r, HRESULT hr, LPCWSTR err)
{ (void)d; (void)r; (void)hr; (void)err; ((MockSite *)s)->complete_calls++; return S_OK; }

static void *g_sparse_site_vtbl[7] = {
    (void *)ms_qi, (void *)ms_addref, (void *)ms_release, NULL, (void *)ms_get_mk, NULL, NULL /* OnNavigationComplete = NULL */
};
static void *g_good_site_vtbl[7] = {
    (void *)ms_qi, (void *)ms_addref, (void *)ms_release, NULL, (void *)ms_get_mk, NULL, (void *)ms_on_complete
};

/* Write-only IStream + sparse IPersistStream for OleSaveToStreamEx */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    ULONG written;
} WriteOnlyStm;

static HRESULT WINAPI wos_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        InterlockedIncrement(&((WriteOnlyStm *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wos_addref(void *s) { return (ULONG)InterlockedIncrement(&((WriteOnlyStm *)s)->refs); }
static ULONG WINAPI wos_release(void *s) { return (ULONG)InterlockedDecrement(&((WriteOnlyStm *)s)->refs); }
static HRESULT WINAPI wos_write(void *s, const void *pv, ULONG cb, ULONG *pw)
{ (void)pv; ((WriteOnlyStm *)s)->written += cb; if (pw) *pw = cb; return S_OK; }

static void *g_write_only_stm_vtbl[5] = {
    (void *)wos_qi, (void *)wos_addref, (void *)wos_release,
    NULL, /* Read = NULL! */
    (void *)wos_write
};

typedef struct {
    const void *lpVtbl;
    LONG refs;
    int throw_in_save;
} SparsePersist;

static HRESULT WINAPI sp_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IPersistStream)) {
        InterlockedIncrement(&((SparsePersist *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sp_addref(void *s) { return (ULONG)InterlockedIncrement(&((SparsePersist *)s)->refs); }
static ULONG WINAPI sp_release(void *s) { return (ULONG)InterlockedDecrement(&((SparsePersist *)s)->refs); }
static HRESULT WINAPI sp_get_clsid(void *s, CLSID *c) { (void)s; memset(c, 0x42, sizeof(*c)); return S_OK; }
static HRESULT WINAPI sp_save(void *s, void *stm, BOOL clr)
{
    SparsePersist *p = (SparsePersist *)s;
    (void)stm; (void)clr;
    if (p->throw_in_save) RaiseException(0xE0130001u, 0, 0, NULL);
    return S_OK;
}

static void *g_sparse_persist_vtbl[8] = {
    (void *)sp_qi, (void *)sp_addref, (void *)sp_release,
    (void *)sp_get_clsid, NULL, NULL, (void *)sp_save, NULL
};

/* Review-pinned mocks for H13Q-2 Findings #1, #2, #3 */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    int throw_on_addref;
    int throw_on_release;
    T_IHlink *release_hlink_in_getbindinfo;
    int getbindinfo_calls;
} MockBSC;

static HRESULT WINAPI mbsc_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mbsc_addref(void *s)
{
    MockBSC *b = (MockBSC *)s;
    if (b->throw_on_addref) RaiseException(0xE0130001u, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&b->refs);
}
static ULONG WINAPI mbsc_release(void *s)
{
    MockBSC *b = (MockBSC *)s;
    LONG r = InterlockedDecrement(&b->refs);
    if (b->throw_on_release) RaiseException(0xE0130001u, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI mbsc_ok0(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mbsc_ok1(void *s, DWORD a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI mbsc_ok2(void *s, DWORD a, void *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI mbsc_prog(void *s, ULONG a, ULONG b, ULONG c, LPCWSTR d)
{ (void)s; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static HRESULT WINAPI mbsc_getbindinfo(void *s, DWORD *bf, void *bi)
{
    MockBSC *b = (MockBSC *)s;
    (void)bi;
    b->getbindinfo_calls++;
    if (bf) *bf = 0;
    if (b->release_hlink_in_getbindinfo) {
        T_IHlink *h = b->release_hlink_in_getbindinfo;
        b->release_hlink_in_getbindinfo = NULL;
        h->lpVtbl->Release(h);
    }
    return S_OK;
}
static HRESULT WINAPI mbsc_data(void *s, DWORD a, DWORD b, void *c, void *d)
{ (void)s; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static HRESULT WINAPI mbsc_obj(void *s, REFIID r, IUnknown *u) { (void)s; (void)r; (void)u; return S_OK; }

static void *g_mock_bsc_vtbl[11] = {
    (void *)mbsc_qi, (void *)mbsc_addref, (void *)mbsc_release,
    (void *)mbsc_ok2, (void *)mbsc_ok1, (void *)mbsc_ok1, (void *)mbsc_prog,
    (void *)mbsc_ok2, (void *)mbsc_getbindinfo, (void *)mbsc_data, (void *)mbsc_obj
};

typedef struct {
    const void *lpVtbl;
    LONG refs;
} MockBrowseCtx;

static HRESULT WINAPI mbc_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mbc_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockBrowseCtx *)s)->refs); }
static ULONG WINAPI mbc_release(void *s) { return (ULONG)InterlockedDecrement(&((MockBrowseCtx *)s)->refs); }
static HRESULT WINAPI mbc_getobj(void *s, void *mk, BOOL b, IUnknown **out)
{ (void)s; (void)mk; (void)b; if (out) *out = NULL; return MK_E_UNAVAILABLE; }

static void *g_mock_bc_vtbl[5] = {
    (void *)mbc_qi, (void *)mbc_addref, (void *)mbc_release, NULL, (void *)mbc_getobj
};

static void test_h13q2_hlink(void)
{
    HMODULE hmod = LoadLibraryA("hlink.dll");
    CHECK(hmod != NULL, "LoadLibraryA(hlink.dll) failed");
    if (!hmod) return;
    pfn_HlinkCreateFromMoniker fnCreate = (pfn_HlinkCreateFromMoniker)(void *)GetProcAddress(hmod, "HlinkCreateFromMoniker");
    pfn_OleSaveToStreamEx fnSaveEx = (pfn_OleSaveToStreamEx)(void *)GetProcAddress(hmod, "OleSaveToStreamEx");
    CHECK(fnCreate != NULL && fnSaveEx != NULL, "hlink exports missing");
    if (!fnCreate || !fnSaveEx) return;

    /* (a) Sparse moniker (NULL BindToObject & BindToStorage) + sparse site (NULL OnNavigationComplete) */
    MockMoniker sparse_mk = { g_sparse_mk_vtbl, 1, 0, 0 };
    MockSite sparse_site = { g_sparse_site_vtbl, 1, 0 };
    T_IHlink *hl = NULL;
    HRESULT hr = fnCreate(&sparse_mk, NULL, NULL, &sparse_site, 1, NULL, &T_IID_IHlink, (void **)&hl);
    CHECK(SUCCEEDED(hr) && hl != NULL, "HlinkCreateFromMoniker sparse hr=0x%08lx", (unsigned long)hr);
    if (hl) {
        int faulted = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            hr = hl->lpVtbl->Navigate(hl, 0, NULL, NULL, NULL);
            g_veh_armed = 0;
        } else {
            faulted = 1;
        }
        CHECK(!faulted && FAILED(hr), "Navigate sparse moniker: faulted=%d hr=0x%08lx (want FAILED, no AV)",
              faulted, (unsigned long)hr);
        hl->lpVtbl->Release(hl);
    }
    CHECK(sparse_mk.refs == 1, "sparse_mk ref leak: %ld", sparse_mk.refs);
    CHECK(sparse_site.refs == 1, "sparse_site ref leak: %ld", sparse_site.refs);

    /* (b) SEH inside BindToObject must unwedge async_nav_ and leak 0 refs */
    MockMoniker seh_mk = { g_full_mk_vtbl, 1, 1, 0 };
    MockSite good_site = { g_good_site_vtbl, 1, 0 };
    hl = NULL;
    hr = fnCreate(&seh_mk, NULL, NULL, &good_site, 7, NULL, &T_IID_IHlink, (void **)&hl);
    CHECK(SUCCEEDED(hr) && hl != NULL, "HlinkCreateFromMoniker seh hr=0x%08lx", (unsigned long)hr);
    if (hl) {
        int caught = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            (void)hl->lpVtbl->Navigate(hl, 0, NULL, NULL, NULL);
            g_veh_armed = 0;
        } else {
            caught = 1;
        }
        CHECK(caught == 1 && g_veh_code == 0xE0130001u,
              "BindToObject SEH caught=%d code=0x%08lx", caught, (unsigned long)g_veh_code);

        /* Now switch to normal mode and navigate again: must NOT return E_UNEXPECTED! */
        seh_mk.mode = 0;
        hr = hl->lpVtbl->Navigate(hl, 0, NULL, NULL, NULL);
        CHECK(hr == S_OK, "second Navigate after SEH unwedge hr=0x%08lx (want S_OK, not E_UNEXPECTED)", (unsigned long)hr);
        CHECK(good_site.complete_calls == 1, "OnNavigationComplete calls=%d (want 1)", good_site.complete_calls);
        hl->lpVtbl->Release(hl);
    }
    CHECK(seh_mk.refs == 1, "seh_mk ref leak after SEH unwind: refs=%ld (want 1)", seh_mk.refs);
    CHECK(good_site.refs == 1, "good_site ref leak after SEH unwind: refs=%ld (want 1)", good_site.refs);

    /* (c) OleSaveToStreamEx with write-only stream + sparse IPersistStream + SEH unwind */
    WriteOnlyStm wos = { g_write_only_stm_vtbl, 1, 0 };
    SparsePersist sp = { g_sparse_persist_vtbl, 1, 0 };
    hr = fnSaveEx((IUnknown *)&sp, &wos, FALSE);
    CHECK(hr == S_OK && wos.written == sizeof(CLSID),
          "OleSaveToStreamEx sparse hr=0x%08lx written=%lu", (unsigned long)hr, (unsigned long)wos.written);
    CHECK(sp.refs == 1, "SparsePersist refs=%ld (want 1)", sp.refs);

    sp.throw_in_save = 1;
    int caught_save = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        (void)fnSaveEx((IUnknown *)&sp, &wos, FALSE);
        g_veh_armed = 0;
    } else {
        caught_save = 1;
    }
    CHECK(caught_save == 1, "OleSaveToStreamEx SEH caught=%d", caught_save);
    CHECK(sp.refs == 1, "OleSaveToStreamEx SEH unwind leaked ps: refs=%ld (want 1)", sp.refs);

    /* (d) Review Finding #1: callback releases caller's last ref to StdHlink during Navigate (no UAF) */
    {
        MockMoniker ok_mk = { g_full_mk_vtbl, 1, 0, 0 };
        MockSite s = { g_good_site_vtbl, 1, 0 };
        T_IHlink *hl2 = NULL;
        hr = fnCreate(&ok_mk, NULL, NULL, &s, 9, NULL, &T_IID_IHlink, (void **)&hl2);
        CHECK(SUCCEEDED(hr) && hl2 != NULL, "HlinkCreateFromMoniker self-pin hr=0x%08lx", (unsigned long)hr);
        if (hl2) {
            MockBSC bsc = { g_mock_bsc_vtbl, 1, 0, 0, hl2, 0 };
            hr = hl2->lpVtbl->Navigate(hl2, 0, NULL, (IBindStatusCallback *)&bsc, NULL);
            CHECK(hr == S_OK && bsc.getbindinfo_calls == 1 && s.complete_calls == 1,
                  "Navigate self-release-in-callback hr=0x%08lx gbi=%d comp=%d",
                  (unsigned long)hr, bsc.getbindinfo_calls, s.complete_calls);
            CHECK(bsc.refs == 1 && ok_mk.refs == 1 && s.refs == 1,
                  "Navigate self-release refs: bsc=%ld mk=%ld site=%ld (want 1,1,1)",
                  bsc.refs, ok_mk.refs, s.refs);
        }
    }

    /* (e) Review Finding #2: SEH in pibsc->Release() during HlinkAsyncBSC::detach() leaks 0 refs on bc/site/mk */
    {
        MockMoniker ok_mk = { g_full_mk_vtbl, 1, 0, 0 };
        MockSite s = { g_good_site_vtbl, 1, 0 };
        MockBrowseCtx bc = { g_mock_bc_vtbl, 1 };
        MockBSC bsc = { g_mock_bsc_vtbl, 1, 0, 1, NULL, 0 };
        T_IHlink *hl2 = NULL;
        hr = fnCreate(&ok_mk, NULL, NULL, &s, 11, NULL, &T_IID_IHlink, (void **)&hl2);
        CHECK(SUCCEEDED(hr) && hl2 != NULL, "HlinkCreateFromMoniker detach-SEH");
        if (hl2) {
            int caught = 0;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                (void)hl2->lpVtbl->Navigate(hl2, 0, NULL, (IBindStatusCallback *)&bsc, &bc);
                g_veh_armed = 0;
            } else {
                caught = 1;
            }
            CHECK(caught == 1, "detach Release SEH caught=%d", caught);
            /* Second Navigate without throwing must succeed (async_nav_ not wedged) */
            bsc.throw_on_release = 0;
            hr = hl2->lpVtbl->Navigate(hl2, 0, NULL, (IBindStatusCallback *)&bsc, &bc);
            CHECK(hr == S_OK, "second Navigate after detach SEH hr=0x%08lx", (unsigned long)hr);
            hl2->lpVtbl->Release(hl2);
        }
        CHECK(bc.refs == 1 && bsc.refs == 1 && ok_mk.refs == 1 && s.refs == 1,
              "detach SEH ref leaks: bc=%ld bsc=%ld mk=%ld site=%ld (want 1,1,1,1)",
              bc.refs, bsc.refs, ok_mk.refs, s.refs);
    }

    /* (f) Review Finding #3: SEH in pibsc->AddRef() when retaining HlinkAsyncBSC inputs leaks 0 refs on bc */
    {
        MockMoniker ok_mk = { g_full_mk_vtbl, 1, 0, 0 };
        MockSite s = { g_good_site_vtbl, 1, 0 };
        MockBrowseCtx bc = { g_mock_bc_vtbl, 1 };
        MockBSC bsc = { g_mock_bsc_vtbl, 1, 1, 0, NULL, 0 };
        T_IHlink *hl2 = NULL;
        hr = fnCreate(&ok_mk, NULL, NULL, &s, 12, NULL, &T_IID_IHlink, (void **)&hl2);
        CHECK(SUCCEEDED(hr) && hl2 != NULL, "HlinkCreateFromMoniker retain-SEH");
        if (hl2) {
            int caught = 0;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                (void)hl2->lpVtbl->Navigate(hl2, 0, NULL, (IBindStatusCallback *)&bsc, &bc);
                g_veh_armed = 0;
            } else {
                caught = 1;
            }
            CHECK(caught == 1, "AddRef SEH caught=%d", caught);
            bsc.throw_on_addref = 0;
            hr = hl2->lpVtbl->Navigate(hl2, 0, NULL, (IBindStatusCallback *)&bsc, &bc);
            CHECK(hr == S_OK, "second Navigate after AddRef SEH hr=0x%08lx", (unsigned long)hr);
            hl2->lpVtbl->Release(hl2);
        }
        CHECK(bc.refs == 1 && bsc.refs == 1 && ok_mk.refs == 1 && s.refs == 1,
              "AddRef SEH ref leaks: bc=%ld bsc=%ld mk=%ld site=%ld (want 1,1,1,1)",
              bc.refs, bsc.refs, ok_mk.refs, s.refs);
    }
}

/* =========================================================================
 * 2. H13Q-3, H13Q-18, H13Q-19: xmllite.cpp
 * ========================================================================= */

static const GUID T_IID_IXmlReader =
    { 0x7279FC81, 0x709D, 0x4095, { 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30 } };
static const GUID T_IID_IXmlWriter =
    { 0x7279FC88, 0x709D, 0x4095, { 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30 } };

typedef struct T_IXmlReaderVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetInput)(void *, IUnknown *);
    HRESULT (WINAPI *GetProperty)(void *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(void *, UINT, LONG_PTR);
    HRESULT (WINAPI *Read)(void *, UINT *);
    HRESULT (WINAPI *GetNodeType)(void *, UINT *);
    void *pad[18];
} T_IXmlReaderVtbl;
typedef struct { const T_IXmlReaderVtbl *lpVtbl; } T_IXmlReader;

typedef struct T_IXmlWriterVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetOutput)(void *, IUnknown *);
    HRESULT (WINAPI *GetProperty)(void *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(void *, UINT, LONG_PTR);
    HRESULT (WINAPI *WriteAttributes)(void *, void *, BOOL);
    HRESULT (WINAPI *WriteAttributeString)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteCData)(void *, LPCWSTR);
    HRESULT (WINAPI *WriteCharEntity)(void *, WCHAR);
    HRESULT (WINAPI *WriteChars)(void *, const WCHAR *, UINT);
    HRESULT (WINAPI *WriteComment)(void *, LPCWSTR);
    HRESULT (WINAPI *WriteDocType)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteElementString)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteEndDocument)(void *);
    HRESULT (WINAPI *WriteEndElement)(void *);
    HRESULT (WINAPI *WriteEntityRef)(void *, LPCWSTR);
    HRESULT (WINAPI *WriteFullEndElement)(void *);
    HRESULT (WINAPI *WriteName)(void *, LPCWSTR);
    HRESULT (WINAPI *WriteNmToken)(void *, LPCWSTR);
    HRESULT (WINAPI *WriteNode)(void *, void *, BOOL);
    HRESULT (WINAPI *WriteNodeShallow)(void *, void *, BOOL);
    HRESULT (WINAPI *WriteProcessingInstruction)(void *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteQualifiedName)(void *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteRaw)(void *, LPCWSTR);
    HRESULT (WINAPI *WriteRawChars)(void *, const WCHAR *, UINT);
    HRESULT (WINAPI *WriteStartDocument)(void *, UINT);
    HRESULT (WINAPI *WriteStartElement)(void *, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteString)(void *, LPCWSTR);
    HRESULT (WINAPI *WriteSurrogateCharEntity)(void *, WCHAR, WCHAR);
    HRESULT (WINAPI *WriteWhitespace)(void *, LPCWSTR);
    HRESULT (WINAPI *Flush)(void *);
} T_IXmlWriterVtbl;
typedef struct { const T_IXmlWriterVtbl *lpVtbl; } T_IXmlWriter;

typedef HRESULT (WINAPI *pfn_CreateXmlReader)(REFIID, void **, void *);
typedef HRESULT (WINAPI *pfn_CreateXmlWriter)(REFIID, void **, void *);

/* Re-entrant / SEH-raising mock COM object for H13Q-3 */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    LONG rel_calls;
    int action; /* 0 = normal, 1 = re-entrant reader SetProperty(prop, 0), 2 = re-entrant writer SetProperty(0, 0), 3 = raise SEH */
    void *target;
    UINT prop;
} ReentObj;

static HRESULT WINAPI ro_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ro_addref(void *s) { return (ULONG)InterlockedIncrement(&((ReentObj *)s)->refs); }
static ULONG WINAPI ro_release(void *s)
{
    ReentObj *o = (ReentObj *)s;
    LONG c = InterlockedIncrement(&o->rel_calls);
    LONG r = InterlockedDecrement(&o->refs);
    if (c == 1) {
        if (o->action == 1 && o->target) {
            T_IXmlReader *rd = (T_IXmlReader *)o->target;
            rd->lpVtbl->SetProperty(rd, o->prop, 0);
        } else if (o->action == 2 && o->target) {
            T_IXmlWriter *wr = (T_IXmlWriter *)o->target;
            wr->lpVtbl->SetProperty(wr, o->prop, 0);
        } else if (o->action == 3) {
            RaiseException(0xE0130001u, 0, 0, NULL);
        }
    }
    return (ULONG)r;
}
static void *g_reent_vtbl[3] = { (void *)ro_qi, (void *)ro_addref, (void *)ro_release };

/* Write-only ISequentialStream capturing bytes for H13Q-19 / H13Q-18 */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    char buf[1024];
    size_t len;
} MemWriteOnlyStm;

static HRESULT WINAPI mwos_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream)) {
        InterlockedIncrement(&((MemWriteOnlyStm *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mwos_addref(void *s) { return (ULONG)InterlockedIncrement(&((MemWriteOnlyStm *)s)->refs); }
static ULONG WINAPI mwos_release(void *s) { return (ULONG)InterlockedDecrement(&((MemWriteOnlyStm *)s)->refs); }
static HRESULT WINAPI mwos_write(void *s, const void *pv, ULONG cb, ULONG *pw)
{
    MemWriteOnlyStm *m = (MemWriteOnlyStm *)s;
    size_t copy = cb;
    if (m->len + copy >= sizeof(m->buf)) copy = sizeof(m->buf) - 1 - m->len;
    if (copy) { memcpy(m->buf + m->len, pv, copy); m->len += copy; m->buf[m->len] = '\0'; }
    if (pw) *pw = cb;
    return S_OK;
}
static void *g_mem_writeonly_vtbl[5] = {
    (void *)mwos_qi, (void *)mwos_addref, (void *)mwos_release,
    NULL, /* Read == NULL */
    (void *)mwos_write
};

/* Sparse IXmlReader mock: only GetNodeType (slot 7) and GetValue (slot 16) populated */
typedef struct {
    const void *lpVtbl;
    LONG refs;
} SparseXmlReader;

static HRESULT WINAPI sxr_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI sxr_addref(void *s) { return (ULONG)InterlockedIncrement(&((SparseXmlReader *)s)->refs); }
static ULONG WINAPI sxr_release(void *s) { return (ULONG)InterlockedDecrement(&((SparseXmlReader *)s)->refs); }
static HRESULT WINAPI sxr_get_nt(void *s, UINT *nt) { (void)s; *nt = 8 /* Comment */; return S_OK; }
static HRESULT WINAPI sxr_get_val(void *s, const WCHAR **val, UINT *len)
{ (void)s; *val = L"sparse-ok"; if (len) *len = 9; return S_OK; }

static void *g_sparse_xr_vtbl[26] = {
    (void *)sxr_qi, (void *)sxr_addref, (void *)sxr_release,
    NULL, NULL, NULL, NULL,
    (void *)sxr_get_nt, /* slot 7 */
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    (void *)sxr_get_val, /* slot 16 */
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};
static void *g_bad_xr_vtbl[26] = {
    (void *)sxr_qi, (void *)sxr_addref, (void *)sxr_release
    /* all slots 3..25 NULL */
};

static void test_h13q3_18_19_xmllite(void)
{
    HMODULE hmod = LoadLibraryA("xmllite.dll");
    CHECK(hmod != NULL, "LoadLibraryA(xmllite.dll) failed");
    if (!hmod) return;
    pfn_CreateXmlReader fnRd = (pfn_CreateXmlReader)(void *)GetProcAddress(hmod, "CreateXmlReader");
    pfn_CreateXmlWriter fnWr = (pfn_CreateXmlWriter)(void *)GetProcAddress(hmod, "CreateXmlWriter");
    CHECK(fnRd != NULL && fnWr != NULL, "xmllite exports missing");
    if (!fnRd || !fnWr) return;

    /* H13Q-3 (a): XmlReader MultiLanguage (prop 0) & XmlResolver (prop 3) re-entrant Release */
    for (int p = 0; p < 2; p++) {
        UINT prop = (p == 0) ? 0u : 3u;
        T_IXmlReader *rd = NULL;
        CHECK(fnRd(&T_IID_IXmlReader, (void **)&rd, NULL) == S_OK && rd, "CreateXmlReader failed");
        ReentObj oldObj = { g_reent_vtbl, 1, 0, 1, rd, prop };
        ReentObj newObj = { g_reent_vtbl, 1, 0, 0, NULL, 0 };
        CHECK(rd->lpVtbl->SetProperty(rd, prop, (LONG_PTR)&oldObj) == S_OK, "SetProperty old");
        CHECK(rd->lpVtbl->SetProperty(rd, prop, (LONG_PTR)&newObj) == S_OK, "SetProperty swap");
        CHECK(oldObj.rel_calls == 1 && oldObj.refs == 1,
              "XmlReader prop=%u re-entrant double-Release: rel_calls=%ld refs=%ld",
              prop, oldObj.rel_calls, oldObj.refs);
        rd->lpVtbl->Release(rd);
        CHECK(newObj.refs == 1, "XmlReader prop=%u newObj ref balance: refs=%ld", prop, newObj.refs);
    }

    /* H13Q-3 (b): XmlReader XmlResolver SEH in old->Release() */
    {
        T_IXmlReader *rd = NULL;
        CHECK(fnRd(&T_IID_IXmlReader, (void **)&rd, NULL) == S_OK && rd, "CreateXmlReader SEH");
        ReentObj oldObj = { g_reent_vtbl, 1, 0, 3, NULL, 0 };
        ReentObj newObj = { g_reent_vtbl, 1, 0, 0, NULL, 0 };
        CHECK(rd->lpVtbl->SetProperty(rd, 3u, (LONG_PTR)&oldObj) == S_OK, "SetProperty old SEH");
        int caught = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            (void)rd->lpVtbl->SetProperty(rd, 3u, (LONG_PTR)&newObj);
            g_veh_armed = 0;
        } else {
            caught = 1;
        }
        CHECK(caught == 1, "XmlReader SetProperty SEH caught=%d", caught);
        rd->lpVtbl->Release(rd);
        CHECK(oldObj.rel_calls == 1 && oldObj.refs == 1,
              "XmlReader SEH double-Release: rel_calls=%ld refs=%ld", oldObj.rel_calls, oldObj.refs);
        CHECK(newObj.refs == 1, "XmlReader SEH leaked newObj: refs=%ld", newObj.refs);
    }

    /* H13Q-3 (c): XmlWriter MultiLanguage (prop 0) re-entrant Release + SEH */
    {
        T_IXmlWriter *wr = NULL;
        CHECK(fnWr(&T_IID_IXmlWriter, (void **)&wr, NULL) == S_OK && wr, "CreateXmlWriter");
        ReentObj oldObj = { g_reent_vtbl, 1, 0, 2, wr, 0u };
        ReentObj newObj = { g_reent_vtbl, 1, 0, 0, NULL, 0 };
        CHECK(wr->lpVtbl->SetProperty(wr, 0u, (LONG_PTR)&oldObj) == S_OK, "Writer SetProperty old");
        CHECK(wr->lpVtbl->SetProperty(wr, 0u, (LONG_PTR)&newObj) == S_OK, "Writer SetProperty swap");
        CHECK(oldObj.rel_calls == 1 && oldObj.refs == 1,
              "XmlWriter re-entrant double-Release: rel_calls=%ld refs=%ld", oldObj.rel_calls, oldObj.refs);
        wr->lpVtbl->Release(wr);
        CHECK(newObj.refs == 1, "XmlWriter newObj ref balance: refs=%ld", newObj.refs);
    }

    /* H13Q-19 + H13Q-18: write-only ISequentialStream, sparse IXmlReader, oversized WriteChars/WriteRawChars */
    {
        T_IXmlWriter *wr = NULL;
        CHECK(fnWr(&T_IID_IXmlWriter, (void **)&wr, NULL) == S_OK && wr, "CreateXmlWriter H13Q-19");
        MemWriteOnlyStm stm = { g_mem_writeonly_vtbl, 1, "", 0 };
        HRESULT hr = wr->lpVtbl->SetOutput(wr, (IUnknown *)&stm);
        CHECK(hr == S_OK, "SetOutput write-only ISequentialStream hr=0x%08lx (want S_OK)", (unsigned long)hr);
        if (hr == S_OK) {
            CHECK(wr->lpVtbl->WriteStartElement(wr, NULL, L"r", NULL) == S_OK, "WriteStartElement");

            /* H13Q-19: sparse IXmlReader with only GetNodeType + GetValue */
            SparseXmlReader sxr = { g_sparse_xr_vtbl, 1 };
            hr = wr->lpVtbl->WriteNodeShallow(wr, &sxr, FALSE);
            CHECK(hr == S_OK, "WriteNodeShallow sparse IXmlReader hr=0x%08lx (want S_OK)", (unsigned long)hr);

            SparseXmlReader bad_xr = { g_bad_xr_vtbl, 1 };
            hr = wr->lpVtbl->WriteNodeShallow(wr, &bad_xr, FALSE);
            CHECK(hr == E_INVALIDARG, "WriteNodeShallow NULL slots hr=0x%08lx (want E_INVALIDARG)", (unsigned long)hr);
            hr = wr->lpVtbl->WriteAttributes(wr, &bad_xr, FALSE);
            CHECK(hr == E_INVALIDARG, "WriteAttributes NULL slots hr=0x%08lx (want E_INVALIDARG)", (unsigned long)hr);
            hr = wr->lpVtbl->WriteNode(wr, &bad_xr, FALSE);
            CHECK(hr == E_INVALIDARG, "WriteNode NULL slots hr=0x%08lx (want E_INVALIDARG)", (unsigned long)hr);

            /* H13Q-18: oversized WriteChars / WriteRawChars capped cleanly + valid calls still work */
            WCHAR tiny[8] = L"hello";
            hr = wr->lpVtbl->WriteChars(wr, tiny, 0x200000u);
            CHECK(hr == E_OUTOFMEMORY || hr == E_INVALIDARG, "WriteChars oversized hr=0x%08lx", (unsigned long)hr);
            hr = wr->lpVtbl->WriteRawChars(wr, tiny, 0x200000u);
            CHECK(hr == E_OUTOFMEMORY || hr == E_INVALIDARG, "WriteRawChars oversized hr=0x%08lx", (unsigned long)hr);
            /* Large allocated buffer containing NUL at index 1 fails validation cleanly without partial 'a' leakage */
            WCHAR *big = (WCHAR *)VirtualAlloc(NULL, 0x100010 * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (big) {
                big[0] = L'a';
                hr = wr->lpVtbl->WriteChars(wr, big, 0x100001u);
                CHECK(hr == (HRESULT)0xC00CEE2Bu /* WC_E_XMLCHARACTER */,
                      "WriteChars large NUL-bearing hr=0x%08lx (want WC_E_XMLCHARACTER)", (unsigned long)hr);
                hr = wr->lpVtbl->WriteRawChars(wr, big, 0x100001u);
                CHECK(hr == (HRESULT)0xC00CEE2Bu /* WC_E_XMLCHARACTER */,
                      "WriteRawChars large NUL-bearing hr=0x%08lx (want WC_E_XMLCHARACTER)", (unsigned long)hr);
                VirtualFree(big, 0, MEM_RELEASE);
            }
            CHECK(wr->lpVtbl->WriteChars(wr, tiny, 5) == S_OK, "WriteChars valid");
            CHECK(wr->lpVtbl->WriteRawChars(wr, L"<x/>", 4) == S_OK, "WriteRawChars valid");
            CHECK(wr->lpVtbl->WriteEndElement(wr) == S_OK, "WriteEndElement");
            CHECK(wr->lpVtbl->Flush(wr) == S_OK, "Flush");
            CHECK(strstr(stm.buf, "<!--sparse-ok-->hello<x/>") != NULL,
                  "unexpected XML output: '%s'", stm.buf);
        }
        wr->lpVtbl->Release(wr);
        CHECK(stm.refs == 1, "MemWriteOnlyStm refs=%ld (want 1)", stm.refs);
    }
}

/* =========================================================================
 * 3. H13Q-8: p2_web_ext.cpp PipeTextStreamObj deadlock + BSTR probe/cap
 * ========================================================================= */

typedef struct T_ITextStreamVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, void *, void *, void *, UINT *);
    HRESULT (WINAPI *get_Line)(void *, LONG *);
    HRESULT (WINAPI *get_Column)(void *, LONG *);
    HRESULT (WINAPI *get_AtEndOfStream)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_AtEndOfLine)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *Read)(void *, LONG, BSTR *);
    HRESULT (WINAPI *ReadLine)(void *, BSTR *);
    HRESULT (WINAPI *ReadAll)(void *, BSTR *);
    HRESULT (WINAPI *Write)(void *, BSTR);
    HRESULT (WINAPI *WriteLine)(void *, BSTR);
    HRESULT (WINAPI *WriteBlankLines)(void *, LONG);
    HRESULT (WINAPI *Skip)(void *, LONG);
    HRESULT (WINAPI *SkipLine)(void *);
    HRESULT (WINAPI *Close)(void *);
} T_ITextStreamVtbl;
typedef struct { const T_ITextStreamVtbl *lpVtbl; } T_ITextStream;

typedef HRESULT (WINAPI *pfn_DoOpenPipeStream)(HANDLE, LONG, T_ITextStream **);

typedef struct {
    T_ITextStream *ts;
    HANDLE ev_started;
    HRESULT hr;
} PipeReaderCtx;

static DWORD WINAPI pipe_reader_thread(LPVOID arg)
{
    PipeReaderCtx *ctx = (PipeReaderCtx *)arg;
    SetEvent(ctx->ev_started);
    BSTR out = NULL;
    ctx->hr = ctx->ts->lpVtbl->ReadLine(ctx->ts, &out);
    if (out) SysFreeString(out);
    return 0;
}

static void test_h13q8_pipe_text_stream(void)
{
    HMODULE hmod = LoadLibraryA("scrrun.dll");
    CHECK(hmod != NULL, "LoadLibraryA(scrrun.dll) failed");
    if (!hmod) return;
    pfn_DoOpenPipeStream fnOpen = (pfn_DoOpenPipeStream)(void *)GetProcAddress(hmod, "DoOpenPipeStream");
    CHECK(fnOpen != NULL, "DoOpenPipeStream missing");
    if (!fnOpen) return;

    /* (a) Concurrent Close() while ReadLine() is blocked on an empty open anonymous pipe */
    HANDLE hRead = NULL, hWrite = NULL;
    CHECK(CreatePipe(&hRead, &hWrite, NULL, 0), "CreatePipe failed");
    if (hRead && hWrite) {
        T_ITextStream *ts = NULL;
        HRESULT hr = fnOpen(hRead, 1 /* ForReading */, &ts);
        CHECK(hr == S_OK && ts != NULL, "DoOpenPipeStream(read) hr=0x%08lx", (unsigned long)hr);
        if (ts) {
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            PipeReaderCtx ctx = { ts, ev, S_OK };
            HANDLE th = CreateThread(NULL, 0, pipe_reader_thread, &ctx, 0, NULL);
            CHECK(th != NULL, "CreateThread failed");
            if (th) {
                WaitForSingleObject(ev, 2000);
                Sleep(60); /* let worker enter ReadFile */
                /* Close() must NOT deadlock on lock_ held by blocked ReadFile! */
                hr = ts->lpVtbl->Close(ts);
                CHECK(hr == S_OK, "PipeTextStream::Close hr=0x%08lx", (unsigned long)hr);
                DWORD w = WaitForSingleObject(th, 2000);
                CHECK(w == WAIT_OBJECT_0, "PipeTextStream ReadLine blocked after Close (wait=%lu)", (unsigned long)w);
                CloseHandle(th);
            }
            CloseHandle(ev);
            ts->lpVtbl->Release(ts);
        } else {
            CloseHandle(hRead);
        }
        CloseHandle(hWrite);
    }

    /* (b) Unprobed / huge BSTR passed to Write / WriteLine + normal round-trip */
    hRead = NULL; hWrite = NULL;
    CHECK(CreatePipe(&hRead, &hWrite, NULL, 0), "CreatePipe 2 failed");
    if (hRead && hWrite) {
        T_ITextStream *tsR = NULL, *tsW = NULL;
        CHECK(fnOpen(hRead, 1, &tsR) == S_OK && tsR, "DoOpenPipeStream R2");
        CHECK(fnOpen(hWrite, 2, &tsW) == S_OK && tsW, "DoOpenPipeStream W2");
        if (tsR && tsW) {
            int faulted = 0;
            HRESULT hr = S_OK;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                hr = tsW->lpVtbl->Write(tsW, (BSTR)(uintptr_t)0x1000);
                g_veh_armed = 0;
            } else {
                faulted = 1;
            }
            CHECK(!faulted && hr == E_INVALIDARG,
                  "Write unmapped BSTR: faulted=%d hr=0x%08lx (want E_INVALIDARG)", faulted, (unsigned long)hr);

            hr = tsW->lpVtbl->Write(tsW, (BSTR)(uintptr_t)0x2);
            CHECK(hr == E_INVALIDARG, "Write tiny-addr BSTR hr=0x%08lx (want E_INVALIDARG)", (unsigned long)hr);

            /* Forged BSTR with huge byte length header (0x20000000 bytes = 0x10000000 WCHARs) */
            UINT forged[4] = { 0x20000000u, 0x00410041u, 0, 0 };
            hr = tsW->lpVtbl->Write(tsW, (BSTR)(&forged[1]));
            CHECK(hr == E_OUTOFMEMORY || hr == E_INVALIDARG,
                  "Write forged huge BSTR hr=0x%08lx", (unsigned long)hr);

            /* Normal WriteLine + ReadLine round-trip */
            BSTR msg = SysAllocString(L"pipe-ok");
            CHECK(tsW->lpVtbl->WriteLine(tsW, msg) == S_OK, "WriteLine valid");
            SysFreeString(msg);
            BSTR got = NULL;
            CHECK(tsR->lpVtbl->ReadLine(tsR, &got) == S_OK && got && wcscmp(got, L"pipe-ok") == 0,
                  "ReadLine round-trip failed");
            if (got) SysFreeString(got);
        }
        if (tsW) tsW->lpVtbl->Release(tsW);
        if (tsR) tsR->lpVtbl->Release(tsR);
    }
}

/* =========================================================================
 * 4. H13Q-14 & H13Q-17: webservices_channel.cpp + webservices_xml.cpp
 * ========================================================================= */

typedef struct { ULONG length; BYTE *bytes; void *dictionary; ULONG id; } T_WS_XML_STRING;
typedef struct { ULONG length; WCHAR *chars; } T_WS_STRING;
typedef struct { UINT nodeType; } T_WS_XML_NODE;
typedef struct { T_WS_XML_NODE node; T_WS_XML_STRING value; } T_WS_XML_COMMENT_NODE;
typedef struct { ULONG id; void *value; ULONG valueSize; } T_WS_PROP;
typedef struct { UINT encodingType; } T_WS_XML_READER_TEXT_ENCODING;
typedef struct { UINT inputType; void *encodedData; ULONG encodedDataSize; } T_WS_XML_READER_BUFFER_INPUT;
typedef struct { UINT encodingType; UINT charSet; } T_WS_XML_WRITER_TEXT_ENCODING;
typedef struct { UINT outputType; } T_WS_XML_WRITER_BUFFER_OUTPUT;
typedef struct { ULONG length; BYTE *bytes; } T_WS_BYTES;
typedef struct { UINT bindingType; T_WS_PROP *properties; ULONG propertyCount; } T_WS_SEC_BINDING;
typedef struct { T_WS_SEC_BINDING binding; void *localCertCredential; } T_WS_SSL_BINDING;
typedef struct { UINT credentialType; void *getCertCallback; void *state; } T_WS_CUSTOM_CERT_CRED;
typedef struct { void *callback; void *state; } T_WS_CB_CTX;
typedef struct { T_WS_SEC_BINDING **securityBindings; ULONG securityBindingCount; T_WS_PROP *properties; ULONG propertyCount; } T_WS_SEC_DESC;
typedef struct { void *contractDescription; void *defaultMessageHandlerCallback; const void *methodTable; } T_WS_SERVICE_CONTRACT;
typedef struct { T_WS_STRING url; void *headers; void *extensions; void *identity; } T_WS_EP_ADDR;
typedef struct {
    T_WS_EP_ADDR address;
    UINT channelBinding;
    UINT channelType;
    const T_WS_SEC_DESC *securityDescription;
    const T_WS_PROP *properties;
    ULONG propertyCount;
    struct { T_WS_PROP *properties; ULONG propertyCount; } channelProperties;
    const T_WS_SERVICE_CONTRACT *contract;
    void *authorizationCallback;
} T_WS_SERVICE_ENDPOINT;
typedef struct { void *internal0, *internal1, *internal2, *internal3, *internal4; } T_WS_ASYNC_STATE;

static void test_h13q14_17_webservices(void)
{
    HMODULE hws = LoadLibraryA("webservices.dll");
    CHECK(hws != NULL, "LoadLibraryA(webservices.dll) failed");
    if (!hws) return;

    /* ---- H13Q-14: non-executable (PAGE_READWRITE) callback pointers rejected ---- */
    BYTE *nx_buf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx_buf != NULL, "VirtualAlloc NX failed");
    if (nx_buf) {
        nx_buf[0] = 0xC3; /* ret, but PAGE_READWRITE (NX) */
        typedef HRESULT (WINAPI *pCreateCh)(UINT, UINT, const void *, ULONG, const T_WS_SEC_DESC *, void **, void *);
        typedef void    (WINAPI *pFreeCh)(void *);
        typedef HRESULT (WINAPI *pCreateHost)(const T_WS_SERVICE_ENDPOINT **, USHORT, const void *, ULONG, void **, void *);
        typedef void    (WINAPI *pFreeHost)(void *);
        typedef HRESULT (WINAPI *pAsyncExec)(T_WS_ASYNC_STATE *, void *, UINT, void *, const void *, void *);

        pCreateCh fnCreateCh = (pCreateCh)(void *)GetProcAddress(hws, "WsCreateChannel");
        pFreeCh fnFreeCh = (pFreeCh)(void *)GetProcAddress(hws, "WsFreeChannel");
        pCreateHost fnCreateHost = (pCreateHost)(void *)GetProcAddress(hws, "WsCreateServiceHost");
        pFreeHost fnFreeHost = (pFreeHost)(void *)GetProcAddress(hws, "WsFreeServiceHost");
        pAsyncExec fnAsyncExec = (pAsyncExec)(void *)GetProcAddress(hws, "WsAsyncExecute");

        if (fnCreateCh) {
            /* (a) NX certValCb */
            T_WS_CB_CTX cb = { nx_buf, NULL };
            T_WS_PROP pr = { 23 /* WS_SECURITY_BINDING_PROPERTY_CERTIFICATE_VALIDATION_CALLBACK_CONTEXT */, &cb, sizeof(cb) };
            T_WS_SSL_BINDING ssl = { { 1 /* WS_SSL_TRANSPORT_SECURITY_BINDING_TYPE */, &pr, 1 }, NULL };
            T_WS_SEC_BINDING *blist[1] = { &ssl.binding };
            T_WS_SEC_DESC sd = { blist, 1, NULL, 0 };
            void *ch = NULL;
            HRESULT hr = fnCreateCh(0x2 /* WS_CHANNEL_TYPE_REQUEST */, 0 /* WS_HTTP_CHANNEL_BINDING */, NULL, 0, &sd, &ch, NULL);
            CHECK(hr == E_INVALIDARG && ch == NULL,
                  "H13Q-14 NX certValCb hr=0x%08lx (want E_INVALIDARG)", (unsigned long)hr);
            if (ch && fnFreeCh) fnFreeCh(ch);

            /* (b) NX getCertCb */
            T_WS_CUSTOM_CERT_CRED cust = { 3 /* CUSTOM */, nx_buf, NULL };
            T_WS_SSL_BINDING ssl2 = { { 1, NULL, 0 }, &cust };
            T_WS_SEC_BINDING *blist2[1] = { &ssl2.binding };
            T_WS_SEC_DESC sd2 = { blist2, 1, NULL, 0 };
            ch = NULL;
            hr = fnCreateCh(0x2, 0, NULL, 0, &sd2, &ch, NULL);
            CHECK(hr == E_INVALIDARG && ch == NULL,
                  "H13Q-14 NX getCertCb hr=0x%08lx (want E_INVALIDARG)", (unsigned long)hr);
            if (ch && fnFreeCh) fnFreeCh(ch);
        }

        if (fnCreateHost) {
            /* (c) NX authorizationCallback */
            WCHAR url[] = L"http://127.0.0.1:0/test";
            T_WS_SERVICE_ENDPOINT ep;
            memset(&ep, 0, sizeof(ep));
            ep.address.url.length = (ULONG)wcslen(url);
            ep.address.url.chars = url;
            ep.channelBinding = 0 /* HTTP */;
            ep.channelType = 0x4 /* REPLY */;
            ep.authorizationCallback = nx_buf;
            const T_WS_SERVICE_ENDPOINT *eps[1] = { &ep };
            void *host = NULL;
            HRESULT hr = fnCreateHost(eps, 1, NULL, 0, &host, NULL);
            CHECK(hr == E_INVALIDARG && host == NULL,
                  "H13Q-14 NX authorizationCallback hr=0x%08lx (want E_INVALIDARG)", (unsigned long)hr);
            if (host && fnFreeHost) fnFreeHost(host);

            /* (d) NX defaultMessageHandlerCallback */
            T_WS_SERVICE_CONTRACT con = { NULL, nx_buf, NULL };
            ep.authorizationCallback = NULL;
            ep.contract = &con;
            host = NULL;
            hr = fnCreateHost(eps, 1, NULL, 0, &host, NULL);
            CHECK(hr == E_INVALIDARG && host == NULL,
                  "H13Q-14 NX defaultMessageHandlerCallback hr=0x%08lx (want E_INVALIDARG)", (unsigned long)hr);
            if (host && fnFreeHost) fnFreeHost(host);
        }

        if (fnAsyncExec) {
            /* (e) NX WsAsyncExecute operation */
            T_WS_ASYNC_STATE st;
            memset(&st, 0, sizeof(st));
            int faulted = 0;
            HRESULT hr = S_OK;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                hr = fnAsyncExec(&st, nx_buf, 0, NULL, NULL, NULL);
                g_veh_armed = 0;
            } else {
                faulted = 1;
            }
            CHECK(!faulted && hr == E_INVALIDARG,
                  "H13Q-14 NX WsAsyncExecute faulted=%d hr=0x%08lx (want E_INVALIDARG)", faulted, (unsigned long)hr);
        }
        VirtualFree(nx_buf, 0, MEM_RELEASE);
    }

    /* ---- H13Q-17: WsWriteNode / WsCopyNode top-level comment ---- */
    typedef HRESULT (WINAPI *pCreateRd)(const void *, ULONG, void **, void *);
    typedef void    (WINAPI *pFreeRd)(void *);
    typedef HRESULT (WINAPI *pSetInput)(void *, const void *, const void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *pCreateWr)(const void *, ULONG, void **, void *);
    typedef void    (WINAPI *pFreeWr)(void *);
    typedef HRESULT (WINAPI *pSetOutput)(void *, const void *, const void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *pCopyNode)(void *, void *, void *);
    typedef HRESULT (WINAPI *pWriteNode)(void *, const T_WS_XML_NODE *, void *);
    typedef HRESULT (WINAPI *pWriteStartElem)(void *, const T_WS_XML_STRING *, const T_WS_XML_STRING *, const T_WS_XML_STRING *, void *);
    typedef HRESULT (WINAPI *pWriteEndElem)(void *, void *);
    typedef HRESULT (WINAPI *pGetWrProp)(void *, UINT, void *, ULONG, void *);

    pCreateRd fnCreateRd = (pCreateRd)(void *)GetProcAddress(hws, "WsCreateReader");
    pFreeRd fnFreeRd = (pFreeRd)(void *)GetProcAddress(hws, "WsFreeReader");
    pSetInput fnSetIn = (pSetInput)(void *)GetProcAddress(hws, "WsSetInput");
    pCreateWr fnCreateWr = (pCreateWr)(void *)GetProcAddress(hws, "WsCreateWriter");
    pFreeWr fnFreeWr = (pFreeWr)(void *)GetProcAddress(hws, "WsFreeWriter");
    pSetOutput fnSetOut = (pSetOutput)(void *)GetProcAddress(hws, "WsSetOutput");
    pCopyNode fnCopyNode = (pCopyNode)(void *)GetProcAddress(hws, "WsCopyNode");
    pWriteNode fnWriteNode = (pWriteNode)(void *)GetProcAddress(hws, "WsWriteNode");
    pWriteStartElem fnStartElem = (pWriteStartElem)(void *)GetProcAddress(hws, "WsWriteStartElement");
    pWriteEndElem fnEndElem = (pWriteEndElem)(void *)GetProcAddress(hws, "WsWriteEndElement");
    pGetWrProp fnGetWrProp = (pGetWrProp)(void *)GetProcAddress(hws, "WsGetWriterProperty");

    if (fnCreateRd && fnSetIn && fnCreateWr && fnSetOut && fnCopyNode && fnWriteNode && fnGetWrProp) {
        /* (a) WsCopyNode preserving top-level comment before and after root element */
        const char *xml = "<!-- top --><root>ok</root><!-- tail -->";
        void *rd = NULL, *wr = NULL;
        CHECK(fnCreateRd(NULL, 0, &rd, NULL) == S_OK && rd, "WsCreateReader");
        CHECK(fnCreateWr(NULL, 0, &wr, NULL) == S_OK && wr, "WsCreateWriter");
        if (rd && wr) {
            T_WS_XML_READER_TEXT_ENCODING renc = { 1 /* WS_XML_READER_ENCODING_TYPE_TEXT */ };
            T_WS_XML_READER_BUFFER_INPUT rin = { 1 /* WS_XML_READER_INPUT_TYPE_BUFFER */, (void *)xml, (ULONG)strlen(xml) };
            T_WS_XML_WRITER_TEXT_ENCODING wenc = { 1 /* WS_XML_WRITER_ENCODING_TYPE_TEXT */, 0 /* UTF8 */ };
            T_WS_XML_WRITER_BUFFER_OUTPUT wout = { 1 /* WS_XML_WRITER_OUTPUT_TYPE_BUFFER */ };
            CHECK(fnSetIn(rd, &renc, &rin, NULL, 0, NULL) == S_OK, "WsSetInput");
            CHECK(fnSetOut(wr, &wenc, &wout, NULL, 0, NULL) == S_OK, "WsSetOutput");
            CHECK(fnCopyNode(wr, rd, NULL) == S_OK, "WsCopyNode");
            T_WS_BYTES bytes = { 0, NULL };
            CHECK(fnGetWrProp(wr, 9 /* WS_XML_WRITER_PROPERTY_BYTES */, &bytes, sizeof(bytes), NULL) == S_OK,
                  "WsGetWriterProperty(BYTES)");
            char out[256] = { 0 };
            if (bytes.bytes && bytes.length < sizeof(out)) {
                memcpy(out, bytes.bytes, bytes.length);
                out[bytes.length] = '\0';
            }
            CHECK(strstr(out, "<!-- top -->") != NULL && strstr(out, "<root>ok</root>") != NULL &&
                  strstr(out, "<!-- tail -->") != NULL,
                  "H13Q-17 WsCopyNode dropped top-level comment: got '%s'", out);
        }
        if (wr) fnFreeWr(wr);
        if (rd) fnFreeRd(rd);

        /* (b) Direct WsWriteNode(WS_XML_NODE_TYPE_COMMENT) before WsWriteStartElement */
        wr = NULL;
        CHECK(fnCreateWr(NULL, 0, &wr, NULL) == S_OK && wr, "WsCreateWriter direct");
        if (wr) {
            T_WS_XML_WRITER_TEXT_ENCODING wenc = { 1, 0 };
            T_WS_XML_WRITER_BUFFER_OUTPUT wout = { 1 };
            CHECK(fnSetOut(wr, &wenc, &wout, NULL, 0, NULL) == S_OK, "WsSetOutput direct");
            static BYTE kComment[] = " direct ";
            static BYTE kRoot[] = "doc";
            static BYTE kEmpty[] = "";
            T_WS_XML_COMMENT_NODE cn = { { 4 /* WS_XML_NODE_TYPE_COMMENT */ }, { sizeof(kComment) - 1, kComment, NULL, 0 } };
            T_WS_XML_STRING sRoot = { sizeof(kRoot) - 1, kRoot, NULL, 0 };
            T_WS_XML_STRING sNs = { 0, kEmpty, NULL, 0 };
            CHECK(fnWriteNode(wr, &cn.node, NULL) == S_OK, "WsWriteNode(COMMENT) at root");
            CHECK(fnStartElem(wr, NULL, &sRoot, &sNs, NULL) == S_OK, "WsWriteStartElement");
            CHECK(fnEndElem(wr, NULL) == S_OK, "WsWriteEndElement");
            T_WS_BYTES bytes = { 0, NULL };
            CHECK(fnGetWrProp(wr, 9, &bytes, sizeof(bytes), NULL) == S_OK, "WsGetWriterProperty direct");
            char out[256] = { 0 };
            if (bytes.bytes && bytes.length < sizeof(out)) {
                memcpy(out, bytes.bytes, bytes.length);
                out[bytes.length] = '\0';
            }
            CHECK(strstr(out, "<!-- direct -->") != NULL && strstr(out, "<doc/>") != NULL,
                  "H13Q-17 WsWriteNode direct top-level comment lost: got '%s'", out);
            fnFreeWr(wr);
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);

    test_h13q2_hlink();
    test_h13q3_18_19_xmllite();
    test_h13q8_pipe_text_stream();
    test_h13q14_17_webservices();

    if (vh) RemoveVectoredExceptionHandler(vh);
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H13_W10B2_HLINK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W10B2_HLINK_1440 OK\n");
    return 0;
}
