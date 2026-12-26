/*
 * Regression test for Bug Hunt 18 Slice 6 (H18F-11, H18F-12, H18F-14):
 *   Mode "core":
 *     1. H18F-12 (shlwapi_com.cpp): stack-local IID/SID copies before guest COM
 *        QueryInterface/QueryService/Invoke/GetUIObjectOf (never host .rodata).
 *     2. H18F-12 + H18F-14 (comdlg.cpp): stack-local IID_IShellItemFilter in
 *        IFileOpenDialog::SetFilter, and SetFileTypes > 4096 entries.
 *     3. H18F-14 (shell32_ui.cpp): IFolderView2::SetSortColumns > 64 columns,
 *        SHUpdateImageW > 4096-char hash string.
 *     4. H18F-14 (gdi_ddi_local_ext.cpp): EngCreateBitmap & GdiConvertBitmapV5
 *        > 32768px width.
 *     5. H18F-11 + H18F-14 (metafile.cpp, gdi_text.cpp): PlayMetaFileRecord
 *        META_STRETCHDIB with > 16 MiB bmi_sz, WMF Polygon/Polyline/PolyPolygon/
 *        CreatePalette, and GetKerningPairsA / GetFontUnicodeRanges parity.
 *   Mode "oom" (under prlimit --as):
 *     Real host OOM (VirtualAlloc VA drain leaving ~8 MiB cushion):
 *     - mshtml_dom read_bstr_d (put_title 32 MiB BSTR) returns FAILED, no SIGABRT.
 *     - mshtml_xhr read_bstr_x (getResponseHeader / open 32 MiB BSTR) returns FAILED, no SIGABRT.
 *     - gdi_ddi_local_ext GdiConvertBitmapV5 (32 MiB DIB) returns NULL + ENOMEM, no SIGABRT.
 *     - metafile wmf_dib_bmi (20 MiB bmi_sz) returns FALSE, no SIGABRT.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <shobjidl.h>
#include <shlobj.h>
#include <ocidl.h>
#include <mshtml.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static int ptr_is_guest_stack_or_low(const void *p)
{
    volatile int anchor = 0;
    uintptr_t a = (uintptr_t)&anchor;
    uintptr_t u = (uintptr_t)p;
    uintptr_t diff = (u > a) ? (u - a) : (a - u);
#if defined(_WIN64)
    return diff < (256u * 1024u);
#else
    return u < 0x80000000u && diff < (256u * 1024u);
#endif
}

/* =========================================================================
 * 1. H18F-12: shlwapi_com.cpp .rodata IID checks
 * ========================================================================= */

static const GUID kIID_IPersist        = { 0x0000010c, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IPersistFolder  = { 0x000214ea, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IOleWindow      = { 0x00000114, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IOleInPlaceAct  = { 0x00000117, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IObjectWithSite = { 0xfc4801a3, 0x2ba9, 0x11cf, { 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52 } };
static const GUID kIID_IServiceProv    = { 0x6d5140c1, 0x7436, 0x11ce, { 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa } };
static const GUID kIID_IWebBrowserApp  = { 0x0002df05, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IOleCmdTarget   = { 0xb722bccb, 0x4e68, 0x101b, { 0xa2, 0xbc, 0x00, 0xaa, 0x00, 0x40, 0x47, 0x70 } };
static const GUID kSID_SRestrictHdl    = { 0xd12f26b2, 0xd90a, 0x11d0, { 0x83, 0x0d, 0x00, 0xaa, 0x00, 0x5b, 0x43, 0x83 } };
static const GUID kIID_IRestrict       = { 0xd12f26b1, 0xd90a, 0x11d0, { 0x83, 0x0d, 0x00, 0xaa, 0x00, 0x5b, 0x43, 0x83 } };
static const GUID kIID_IQueryInfo      = { 0x00021500, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IPropertyBag    = { 0x55272a00, 0x42cb, 0x11ce, { 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51 } };
static const GUID kIID_IStream         = { 0x0000000c, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IDispatch       = { 0x00020400, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_Null            = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
static const GUID kTestClsid           = { 0x12345678, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa } };

typedef struct {
    void **lpVtbl;
    LONG refs;
    int qi_calls;
    int bad_guid_ptrs;
    int method_calls;
    int reject_persist; /* force fallback to IPersistFolder */
    int want_stream_bag;
    void *sub_obj;
} MockShlwObj;

static HRESULT WINAPI mock_qi(void *self, const GUID *riid, void **ppv)
{
    MockShlwObj *m = (MockShlwObj *)self;
    m->qi_calls++;
    if (!ptr_is_guest_stack_or_low(riid)) {
        m->bad_guid_ptrs++;
        if (ppv) *ppv = NULL;
        return E_POINTER;
    }
    if (!ppv) return E_POINTER;
    if (m->reject_persist && IsEqualGUID(riid, &kIID_IPersist)) {
        *ppv = NULL;
        return E_NOINTERFACE;
    }
    if (IsEqualGUID(riid, &IID_IUnknown) ||
        IsEqualGUID(riid, &kIID_IPersist) ||
        IsEqualGUID(riid, &kIID_IPersistFolder) ||
        IsEqualGUID(riid, &kIID_IOleWindow) ||
        IsEqualGUID(riid, &kIID_IOleInPlaceAct) ||
        IsEqualGUID(riid, &kIID_IObjectWithSite) ||
        IsEqualGUID(riid, &kIID_IServiceProv) ||
        IsEqualGUID(riid, &kIID_IOleCmdTarget) ||
        IsEqualGUID(riid, &kIID_IRestrict) ||
        IsEqualGUID(riid, &kIID_IPropertyBag) ||
        IsEqualGUID(riid, &kIID_IStream) ||
        IsEqualGUID(riid, &kIID_IDispatch)) {
        m->refs++;
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockShlwObj *)self)->refs); }
static ULONG WINAPI mock_release(void *self) { return (ULONG)InterlockedDecrement(&((MockShlwObj *)self)->refs); }

/* Slot 3 variants */
static HRESULT WINAPI mock_slot3_clsid(void *self, GUID *out)
{
    ((MockShlwObj *)self)->method_calls++;
    *out = kTestClsid;
    return S_OK;
}
static HRESULT WINAPI mock_slot3_getwin(void *self, HWND *out)
{
    ((MockShlwObj *)self)->method_calls++;
    *out = (HWND)(uintptr_t)0x1234;
    return S_OK;
}
static HRESULT WINAPI mock_slot3_setsite(void *self, IUnknown *site)
{
    (void)site;
    ((MockShlwObj *)self)->method_calls++;
    return S_OK;
}
static HRESULT WINAPI mock_slot3_qs(void *self, const GUID *sid, const GUID *iid, void **out)
{
    MockShlwObj *m = (MockShlwObj *)self;
    m->method_calls++;
    if (!ptr_is_guest_stack_or_low(sid) || !ptr_is_guest_stack_or_low(iid)) {
        m->bad_guid_ptrs++;
        *out = NULL;
        return E_POINTER;
    }
    if (IsEqualGUID(sid, &kIID_IWebBrowserApp) ||
        IsEqualGUID(iid, &kIID_IOleCmdTarget) ||
        (IsEqualGUID(sid, &kSID_SRestrictHdl) && IsEqualGUID(iid, &kIID_IRestrict))) {
        m->refs++;
        *out = m->sub_obj ? m->sub_obj : self;
        if (m->sub_obj) mock_addref(m->sub_obj);
        else m->refs++;
        m->refs--;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI mock_slot3_restrict(void *self, const GUID *id, DWORD act, VARIANT *args, DWORD *res)
{
    (void)id; (void)act; (void)args;
    ((MockShlwObj *)self)->method_calls++;
    *res = 7;
    return S_OK;
}
static HRESULT WINAPI mock_slot4_exec(void *self, const GUID *g, DWORD id, DWORD opt, VARIANT *in, VARIANT *out)
{
    (void)g; (void)id; (void)opt; (void)in; (void)out;
    ((MockShlwObj *)self)->method_calls++;
    return S_OK;
}
static HRESULT WINAPI mock_slot9_modeless(void *self, BOOL en)
{
    (void)en;
    ((MockShlwObj *)self)->method_calls++;
    return S_OK;
}
static HRESULT WINAPI mock_bag_read(void *self, LPCOLESTR name, VARIANT *v, void *errlog)
{
    (void)name; (void)errlog;
    MockShlwObj *m = (MockShlwObj *)self;
    m->method_calls++;
    v->vt = VT_UNKNOWN;
    v->punkVal = (IUnknown *)m->sub_obj;
    mock_addref(m->sub_obj);
    return S_OK;
}
static HRESULT WINAPI mock_sf_getui(void *self, HWND hw, UINT n, const void **apidl, const GUID *riid, UINT *res, void **ppv)
{
    (void)hw; (void)n; (void)apidl; (void)res;
    MockShlwObj *m = (MockShlwObj *)self;
    m->method_calls++;
    if (!ptr_is_guest_stack_or_low(riid)) {
        m->bad_guid_ptrs++;
        *ppv = NULL;
        return E_POINTER;
    }
    if (IsEqualGUID(riid, &kIID_IQueryInfo)) {
        mock_addref(m->sub_obj);
        *ppv = m->sub_obj;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI mock_qi_flags(void *self, DWORD *flags)
{
    ((MockShlwObj *)self)->method_calls++;
    *flags = 2; /* expandable */
    return S_OK;
}
static HRESULT WINAPI mock_disp_invoke(void *self, DISPID id, const GUID *riid, LCID lcid, WORD fl,
                                       DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)id; (void)lcid; (void)fl; (void)dp; (void)res; (void)ei; (void)ae;
    MockShlwObj *m = (MockShlwObj *)self;
    m->method_calls++;
    if (!ptr_is_guest_stack_or_low(riid) || !IsEqualGUID(riid, &kIID_Null)) {
        m->bad_guid_ptrs++;
        return E_POINTER;
    }
    return S_OK;
}
static HRESULT WINAPI mock_enum_next(void *self, ULONG celt, CONNECTDATA *rgcd, ULONG *fetched)
{
    MockShlwObj *m = (MockShlwObj *)self;
    if (m->method_calls++ == 0 && celt >= 1) {
        rgcd[0].pUnk = (IUnknown *)m->sub_obj;
        rgcd[0].dwCookie = 1;
        mock_addref(m->sub_obj);
        if (fetched) *fetched = 1;
        return S_OK;
    }
    if (fetched) *fetched = 0;
    return S_FALSE;
}
static HRESULT WINAPI mock_cp_getiid(void *self, GUID *out)
{
    (void)self;
    *out = kTestClsid; /* force fallback to IID_IDispatch_ */
    return S_OK;
}
static HRESULT WINAPI mock_cp_enum(void *self, void **ppEnum)
{
    MockShlwObj *m = (MockShlwObj *)self;
    mock_addref(m->sub_obj);
    *ppEnum = m->sub_obj;
    return S_OK;
}
static HRESULT WINAPI mock_stub(void *self) { (void)self; return E_NOTIMPL; }

static void test_h18f12_shlwapi(void)
{
    HMODULE sh = LoadLibraryA("shlwapi.dll");
    CHECK(sh != NULL, "LoadLibrary shlwapi");
    if (!sh) return;

    typedef HRESULT (WINAPI *fn_getclsid)(IUnknown *, GUID *);
    typedef HRESULT (WINAPI *fn_getwin)(IUnknown *, HWND *);
    typedef HRESULT (WINAPI *fn_modeless)(IUnknown *, BOOL);
    typedef HRESULT (WINAPI *fn_setsite)(IUnknown *, IUnknown *);
    typedef HRESULT (WINAPI *fn_qswb)(IUnknown *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_qsexec)(IUnknown *, const GUID *, const GUID *, DWORD, DWORD, VARIANT *, VARIANT *);
    typedef BOOL    (WINAPI *fn_issame)(IUnknown *, IUnknown *);
    typedef HRESULT (WINAPI *fn_readstm)(IUnknown *, LPCWSTR, void **);
    typedef HRESULT (WINAPI *fn_restrict)(IUnknown *, const GUID *, DWORD, VARIANT *, DWORD *);
    typedef HRESULT (WINAPI *fn_expfolder)(void *, const void *);
    typedef HRESULT (WINAPI *fn_cpinvoke)(void *, DISPID, DISPPARAMS *);

    fn_getclsid  pGetClsid  = (fn_getclsid)GetProcAddress(sh, "IUnknown_GetClassID");
    fn_getwin    pGetWin    = (fn_getwin)GetProcAddress(sh, "IUnknown_GetWindow");
    fn_modeless  pModeless  = (fn_modeless)GetProcAddress(sh, "IUnknown_EnableModeless");
    fn_setsite   pSetSite   = (fn_setsite)GetProcAddress(sh, "IUnknown_SetSite");
    fn_qswb      pQsWb      = (fn_qswb)GetProcAddress(sh, "IUnknown_QueryServiceForWebBrowserApp");
    fn_qsexec    pQsExec    = (fn_qsexec)GetProcAddress(sh, "IUnknown_QueryServiceExec");
    fn_issame    pIsSame    = (fn_issame)GetProcAddress(sh, "SHIsSameObject");
    fn_readstm   pReadStm   = (fn_readstm)GetProcAddress(sh, (LPCSTR)(uintptr_t)531);
    fn_restrict  pRestrict  = (fn_restrict)GetProcAddress(sh, "IUnknown_HandleIRestrict");
    fn_expfolder pExpFolder = (fn_expfolder)GetProcAddress(sh, "SHIsExpandableFolder");
    fn_cpinvoke  pCpInvoke  = (fn_cpinvoke)GetProcAddress(sh, "IConnectionPoint_SimpleInvoke");
    CHECK(pGetClsid && pGetWin && pModeless && pSetSite && pQsWb && pQsExec &&
          pIsSame && pReadStm && pRestrict && pExpFolder && pCpInvoke, "resolve shlwapi_com exports");

    /* 1a: IUnknown_GetClassID (IPersist + fallback IPersistFolder) */
    {
        void *vt[4] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release, (void *)mock_slot3_clsid };
        MockShlwObj m = { vt, 1, 0, 0, 0, 1, 0, NULL };
        GUID g = { 0 };
        HRESULT hr = pGetClsid((IUnknown *)&m, &g);
        CHECK(hr == S_OK && IsEqualGUID(&g, &kTestClsid) && m.bad_guid_ptrs == 0 && m.qi_calls >= 2,
              "IUnknown_GetClassID hr=0x%08lx bad=%d qi=%d", (unsigned long)hr, m.bad_guid_ptrs, m.qi_calls);
    }
    /* 1b: IUnknown_GetWindow */
    {
        void *vt[4] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release, (void *)mock_slot3_getwin };
        MockShlwObj m = { vt, 1, 0, 0, 0, 0, 0, NULL };
        HWND hw = NULL;
        HRESULT hr = pGetWin((IUnknown *)&m, &hw);
        CHECK(hr == S_OK && hw == (HWND)(uintptr_t)0x1234 && m.bad_guid_ptrs == 0,
              "IUnknown_GetWindow hr=0x%08lx bad=%d", (unsigned long)hr, m.bad_guid_ptrs);
    }
    /* 1c: IUnknown_EnableModeless */
    {
        void *vt[10] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release,
                         (void *)mock_stub, (void *)mock_stub, (void *)mock_stub,
                         (void *)mock_stub, (void *)mock_stub, (void *)mock_stub, (void *)mock_slot9_modeless };
        MockShlwObj m = { vt, 1, 0, 0, 0, 0, 0, NULL };
        HRESULT hr = pModeless((IUnknown *)&m, TRUE);
        CHECK(hr == S_OK && m.bad_guid_ptrs == 0 && m.method_calls == 1,
              "IUnknown_EnableModeless hr=0x%08lx bad=%d", (unsigned long)hr, m.bad_guid_ptrs);
    }
    /* 1d: IUnknown_SetSite (qi_call) */
    {
        void *vt[4] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release, (void *)mock_slot3_setsite };
        MockShlwObj m = { vt, 1, 0, 0, 0, 0, 0, NULL };
        HRESULT hr = pSetSite((IUnknown *)&m, NULL);
        CHECK(hr == S_OK && m.bad_guid_ptrs == 0 && m.method_calls == 1,
              "IUnknown_SetSite hr=0x%08lx bad=%d", (unsigned long)hr, m.bad_guid_ptrs);
    }
    /* 1e: IUnknown_QueryServiceForWebBrowserApp & IUnknown_QueryServiceExec */
    if (pQsWb && pQsExec) {
        void *vt_ct[5] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release, (void *)mock_stub, (void *)mock_slot4_exec };
        MockShlwObj ct = { vt_ct, 1, 0, 0, 0, 0, 0, NULL };
        void *vt_sp[4] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release, (void *)mock_slot3_qs };
        MockShlwObj sp = { vt_sp, 1, 0, 0, 0, 0, 0, &ct };
        void *out = NULL;
        GUID want = kIID_IOleCmdTarget;
        HRESULT hr = pQsWb((IUnknown *)&sp, &want, &out);
        CHECK(hr == S_OK && out == &ct && sp.bad_guid_ptrs == 0,
              "QueryServiceForWebBrowserApp hr=0x%08lx bad=%d", (unsigned long)hr, sp.bad_guid_ptrs);
        if (out) mock_release(out);
        GUID sid = kIID_IWebBrowserApp;
        hr = pQsExec((IUnknown *)&sp, &sid, NULL, 1, 0, NULL, NULL);
        CHECK(hr == S_OK && sp.bad_guid_ptrs == 0 && ct.method_calls == 1,
              "QueryServiceExec hr=0x%08lx bad=%d calls=%d", (unsigned long)hr, sp.bad_guid_ptrs, ct.method_calls);
    }
    /* 1f: SHIsSameObject */
    if (pIsSame) {
        void *vt[4] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release, (void *)mock_stub };
        MockShlwObj a = { vt, 1, 0, 0, 0, 0, 0, NULL };
        MockShlwObj b = { vt, 1, 0, 0, 0, 0, 0, NULL };
        BOOL same = pIsSame((IUnknown *)&a, (IUnknown *)&b);
        CHECK(!same && a.bad_guid_ptrs == 0 && b.bad_guid_ptrs == 0 && a.qi_calls == 1 && b.qi_calls == 1,
              "SHIsSameObject same=%d bad_a=%d bad_b=%d", same, a.bad_guid_ptrs, b.bad_guid_ptrs);
    }
    /* 1g: SHPropertyBag_ReadStream (#531) */
    if (pReadStm) {
        void *vt_stm[4] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release, (void *)mock_stub };
        MockShlwObj stm = { vt_stm, 1, 0, 0, 0, 0, 0, NULL };
        void *vt_bag[5] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release, (void *)mock_bag_read, (void *)mock_stub };
        MockShlwObj bag = { vt_bag, 1, 0, 0, 0, 0, 1, &stm };
        void *out = NULL;
        HRESULT hr = pReadStm((IUnknown *)&bag, L"s", &out);
        CHECK(hr == S_OK && out == &stm && stm.bad_guid_ptrs == 0,
              "SHPropertyBag_ReadStream hr=0x%08lx bad=%d", (unsigned long)hr, stm.bad_guid_ptrs);
        if (out) mock_release(out);
    }
    /* 1h: IUnknown_HandleIRestrict (#190) */
    if (pRestrict) {
        void *vt_r[4] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release, (void *)mock_slot3_restrict };
        MockShlwObj r = { vt_r, 1, 0, 0, 0, 0, 0, NULL };
        void *vt_sp[4] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release, (void *)mock_slot3_qs };
        MockShlwObj sp = { vt_sp, 1, 0, 0, 0, 0, 0, &r };
        DWORD res = 0;
        HRESULT hr = pRestrict((IUnknown *)&sp, &kTestClsid, 1, NULL, &res);
        CHECK(hr == S_OK && res == 7 && sp.bad_guid_ptrs == 0,
              "IUnknown_HandleIRestrict hr=0x%08lx res=%lu bad=%d", (unsigned long)hr, (unsigned long)res, sp.bad_guid_ptrs);
    }
    /* 1i: SHIsExpandableFolder (#195) */
    if (pExpFolder) {
        void *vt_qi[5] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release, (void *)mock_stub, (void *)mock_qi_flags };
        MockShlwObj qi = { vt_qi, 1, 0, 0, 0, 0, 0, NULL };
        void *vt_sf[11] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release,
                            (void *)mock_stub, (void *)mock_stub, (void *)mock_stub, (void *)mock_stub,
                            (void *)mock_stub, (void *)mock_stub, (void *)mock_stub, (void *)mock_sf_getui };
        MockShlwObj sf = { vt_sf, 1, 0, 0, 0, 0, 0, &qi };
        WORD dummy_pidl = 0;
        HRESULT hr = pExpFolder(&sf, &dummy_pidl);
        CHECK(hr == S_OK && sf.bad_guid_ptrs == 0,
              "SHIsExpandableFolder hr=0x%08lx bad=%d", (unsigned long)hr, sf.bad_guid_ptrs);
    }
    /* 1j: IConnectionPoint_SimpleInvoke (#280: for_each_sink fallback + IDispatch::Invoke IID_NULL_) */
    if (pCpInvoke) {
        void *vt_disp[7] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release,
                             (void *)mock_stub, (void *)mock_stub, (void *)mock_stub, (void *)mock_disp_invoke };
        MockShlwObj sink = { vt_disp, 1, 0, 0, 0, 0, 0, NULL };
        void *vt_en[4] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release, (void *)mock_enum_next };
        MockShlwObj en = { vt_en, 1, 0, 0, 0, 0, 0, &sink };
        void *vt_cp[8] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release,
                           (void *)mock_cp_getiid, (void *)mock_stub, (void *)mock_stub, (void *)mock_stub, (void *)mock_cp_enum };
        MockShlwObj cp = { vt_cp, 1, 0, 0, 0, 0, 0, &en };
        HRESULT hr = pCpInvoke(&cp, 1, NULL);
        CHECK(hr == S_OK && sink.bad_guid_ptrs == 0 && sink.method_calls == 1,
              "IConnectionPoint_SimpleInvoke hr=0x%08lx bad=%d calls=%d", (unsigned long)hr, sink.bad_guid_ptrs, sink.method_calls);
    }
}

/* =========================================================================
 * 2. H18F-12 + H18F-14: comdlg.cpp SetFilter IID & SetFileTypes > 4096
 * ========================================================================= */
static const GUID kIID_IShellItemFilter = { 0x2659b475, 0xeeb8, 0x48b7, { 0x8f, 0x07, 0xb3, 0x78, 0x81, 0x0f, 0x48, 0xcf } };

static HRESULT WINAPI flt_qi(void *self, const GUID *riid, void **ppv)
{
    MockShlwObj *m = (MockShlwObj *)self;
    m->qi_calls++;
    if (!ptr_is_guest_stack_or_low(riid)) {
        m->bad_guid_ptrs++;
        if (ppv) *ppv = NULL;
        return E_POINTER;
    }
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IShellItemFilter)) {
        m->refs++;
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static void test_h18_comdlg(void)
{
    IFileOpenDialog *fd = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&fd);
    CHECK(hr == S_OK && fd != NULL, "CoCreateInstance FileOpenDialog hr=0x%08lx", (unsigned long)hr);
    if (!fd) return;

    /* 2a: SetFilter passes stack-local IID_IShellItemFilter */
    void *vt[5] = { (void *)flt_qi, (void *)mock_addref, (void *)mock_release, (void *)mock_stub, (void *)mock_stub };
    MockShlwObj flt = { vt, 1, 0, 0, 0, 0, 0, NULL };
    hr = IFileOpenDialog_SetFilter(fd, (IShellItemFilter *)&flt);
    CHECK(hr == S_OK && flt.bad_guid_ptrs == 0 && flt.qi_calls >= 1,
          "SetFilter hr=0x%08lx bad=%d qi=%d", (unsigned long)hr, flt.bad_guid_ptrs, flt.qi_calls);
    IFileOpenDialog_SetFilter(fd, NULL);

    /* 2b: SetFileTypes > 4096 entries (5000) */
    const UINT n = 5000;
    COMDLG_FILTERSPEC *specs = (COMDLG_FILTERSPEC *)calloc(n, sizeof(COMDLG_FILTERSPEC));
    CHECK(specs != NULL, "alloc specs");
    if (specs) {
        for (UINT i = 0; i < n; i++) {
            specs[i].pszName = L"Files";
            specs[i].pszSpec = L"*.txt";
        }
        hr = IFileOpenDialog_SetFileTypes(fd, n, specs);
        CHECK(hr == S_OK, "SetFileTypes(5000) hr=0x%08lx", (unsigned long)hr);
        UINT idx = 0;
        CHECK(IFileOpenDialog_SetFileTypeIndex(fd, 5000) == S_OK, "SetFileTypeIndex(5000)");
        CHECK(IFileOpenDialog_GetFileTypeIndex(fd, &idx) == S_OK && idx == 5000,
              "GetFileTypeIndex got=%u", idx);
        free(specs);
    }

    IFileOpenDialog_Release(fd);
}

/* =========================================================================
 * 3. H18F-14: shell32_ui.cpp SetSortColumns > 64 & SHUpdateImageW > 4096
 * ========================================================================= */
typedef struct { GUID fmtid; DWORD pid; int direction; } TT_SORTCOL;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *fv_pad[14];
    void   *fv2_pad[9];
    HRESULT (WINAPI *GetSortColumnCount)(void *, int *);
    HRESULT (WINAPI *SetSortColumns)(void *, const TT_SORTCOL *, int);
    HRESULT (WINAPI *GetSortColumns)(void *, TT_SORTCOL *, int);
} FV2_MiniVtbl;
typedef struct { FV2_MiniVtbl *lpVtbl; } FV2_Mini;

static const GUID kIID_IFolderView2 = { 0x1af3a467, 0x214f, 0x4298, { 0x90, 0x8e, 0x06, 0xb0, 0x3e, 0x0b, 0x39, 0xf9 } };

static void test_h18_shell32_ui(void)
{
    IShellFolder *desk = NULL;
    CHECK(SHGetDesktopFolder(&desk) == S_OK && desk, "SHGetDesktopFolder");
    if (desk) {
        IShellView *sv = NULL;
        HRESULT hr = IShellFolder_CreateViewObject(desk, NULL, &IID_IShellView, (void **)&sv);
        CHECK(hr == S_OK && sv, "CreateViewObject hr=0x%08lx", (unsigned long)hr);
        if (sv) {
            FV2_Mini *fv2 = NULL;
            hr = IShellView_QueryInterface(sv, &kIID_IFolderView2, (void **)&fv2);
            CHECK(hr == S_OK && fv2, "QI IFolderView2 hr=0x%08lx", (unsigned long)hr);
            if (fv2) {
                TT_SORTCOL in[70], out[70];
                for (int i = 0; i < 70; i++) {
                    in[i].fmtid = kIID_IFolderView2;
                    in[i].pid = (DWORD)(100 + i);
                    in[i].direction = (i & 1) ? -1 : 1;
                }
                hr = fv2->lpVtbl->SetSortColumns(fv2, in, 70);
                CHECK(hr == S_OK, "SetSortColumns(70) hr=0x%08lx", (unsigned long)hr);
                int cnt = -1;
                hr = fv2->lpVtbl->GetSortColumnCount(fv2, &cnt);
                CHECK(hr == S_OK && cnt == 70, "GetSortColumnCount=%d hr=0x%08lx", cnt, (unsigned long)hr);
                memset(out, 0, sizeof out);
                hr = fv2->lpVtbl->GetSortColumns(fv2, out, 70);
                CHECK(hr == S_OK && out[69].pid == 169 && out[69].direction == -1,
                      "GetSortColumns(70) hr=0x%08lx pid69=%lu", (unsigned long)hr, (unsigned long)out[69].pid);
                fv2->lpVtbl->Release(fv2);
            }
            IShellView_Release(sv);
        }
        IShellFolder_Release(desk);
    }

    HMODULE sh32 = LoadLibraryA("shell32.dll");
    typedef void (WINAPI *fn_shupd)(LPCWSTR, int, UINT, int);
    fn_shupd pUpd = sh32 ? (fn_shupd)GetProcAddress(sh32, "SHUpdateImageW") : NULL;
    if (pUpd) {
        WCHAR *long_hash = (WCHAR *)malloc(5002 * sizeof(WCHAR));
        for (int i = 0; i < 5000; i++) long_hash[i] = L'x';
        long_hash[5000] = 0;
        pUpd(long_hash, 0, 0, 1);
        free(long_hash);
    }
}

/* =========================================================================
 * 4. H18F-14: gdi_ddi_local_ext.cpp (>32768px EngCreateBitmap & GdiConvertBitmapV5)
 * ========================================================================= */
static void test_h18_gdi_ddi(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    typedef HANDLE (WINAPI *fn_engbmp)(SIZE, LONG, ULONG, DWORD, void *);
    typedef BOOL   (WINAPI *fn_engdel)(HANDLE);
    typedef HANDLE (WINAPI *fn_convv5)(const void *, DWORD, HPALETTE, UINT);
    fn_engbmp pEngBmp = (fn_engbmp)GetProcAddress(gdi, "EngCreateBitmap");
    fn_engdel pEngDel = (fn_engdel)GetProcAddress(gdi, "EngDeleteSurface");
    fn_convv5 pConvV5 = (fn_convv5)GetProcAddress(gdi, "GdiConvertBitmapV5");
    CHECK(pEngBmp && pEngDel && pConvV5, "resolve GDI DDI exports");
    if (!pEngBmp || !pEngDel || !pConvV5) return;

    SIZE sz = { 40000, 1 };
    HANDLE hsurf = pEngBmp(sz, 0, 1 /* BMF_1BPP */, 0, NULL);
    CHECK(hsurf != NULL, "EngCreateBitmap(40000x1 1bpp) failed");
    if (hsurf) pEngDel(hsurf);

    /* 40000x1 1bpp DIB: stride = ((40000 + 31)/32)*4 = 5000 bytes */
    DWORD cb = sizeof(BITMAPINFOHEADER) + 2 * sizeof(RGBQUAD) + 5000;
    BYTE *buf = (BYTE *)calloc(1, cb);
    CHECK(buf != NULL, "alloc wide DIB");
    if (buf) {
        BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)buf;
        bih->biSize = sizeof(BITMAPINFOHEADER);
        bih->biWidth = 40000;
        bih->biHeight = 1;
        bih->biPlanes = 1;
        bih->biBitCount = 1;
        bih->biCompression = BI_RGB;
        HANDLE hDib = pConvV5(buf, cb, NULL, CF_DIB);
        CHECK(hDib != NULL, "GdiConvertBitmapV5(40000x1 CF_DIB) gle=%lu", GetLastError());
        if (hDib) GlobalFree(hDib);
        HANDLE hV5 = pConvV5(buf, cb, NULL, CF_DIBV5);
        CHECK(hV5 != NULL, "GdiConvertBitmapV5(40000x1 CF_DIBV5) gle=%lu", GetLastError());
        if (hV5) GlobalFree(hV5);
        free(buf);
    }
}

/* =========================================================================
 * 5. H18F-11 + H18F-14: metafile.cpp & gdi_text.cpp functional checks
 * ========================================================================= */
static BYTE *build_stretchdib_wmf_rec(DWORD biSize, DWORD *out_bytes)
{
    /* META_STRETCHDIB (0x0F43): header(6) + params(22) + bmi(biSize) + bits(4) */
    DWORD total = 6u + 22u + biSize + 4u;
    total = (total + 1u) & ~1u;
    BYTE *rec = (BYTE *)VirtualAlloc(NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!rec) return NULL;
    DWORD words = total / 2u;
    WORD fn = 0x0F43;
    memcpy(rec, &words, 4);
    memcpy(rec + 4, &fn, 2);
    /* params: D(0)=SRCCOPY (words 0,1), P(2)=usage=0, sh=1, sw=1, sy=0, sx=0, h=1, w=1, y=0, x=0 */
    DWORD rop = SRCCOPY;
    memcpy(rec + 6, &rop, 4);
    int16_t params[9] = { 0, 1, 1, 0, 0, 1, 1, 0, 0 };
    memcpy(rec + 10, params, sizeof params);
    BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)(rec + 28);
    bih->biSize = biSize;
    bih->biWidth = 1;
    bih->biHeight = 1;
    bih->biPlanes = 1;
    bih->biBitCount = 32;
    bih->biCompression = BI_RGB;
    if (out_bytes) *out_bytes = total;
    return rec;
}

static void test_h18_metafile_gditext(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 8, 8);
    HGDIOBJ old = SelectObject(dc, bm);

    /* 5a: META_STRETCHDIB with bmi_sz = 17 MiB (> old 16 MiB cap in wmf_dib_bmi) */
    DWORD rlen = 0;
    BYTE *rec = build_stretchdib_wmf_rec(17u * 1024u * 1024u, &rlen);
    CHECK(rec != NULL, "alloc 17 MiB META_STRETCHDIB");
    if (rec) {
        BOOL ok = PlayMetaFileRecord(dc, NULL, (LPMETARECORD)rec, 0);
        CHECK(ok, "PlayMetaFileRecord(META_STRETCHDIB 17MiB bmi_sz) failed");
        VirtualFree(rec, 0, MEM_RELEASE);
    }

    /* 5b: WMF Polygon (0x0324), Polyline (0x0325), PolyPolygon (0x0538), CreatePalette (0x00F7) */
    {
        WORD poly_rec[3 + 1 + 6] = { 10, 0, 0x0324, 3, 0, 0, 4, 0, 4, 4 };
        CHECK(PlayMetaFileRecord(dc, NULL, (LPMETARECORD)poly_rec, 0), "WMF Polygon");
        poly_rec[2] = 0x0325;
        CHECK(PlayMetaFileRecord(dc, NULL, (LPMETARECORD)poly_rec, 0), "WMF Polyline");
        WORD ppoly_rec[3 + 1 + 1 + 6] = { 11, 0, 0x0538, 1, 3, 0, 0, 4, 0, 4, 4 };
        CHECK(PlayMetaFileRecord(dc, NULL, (LPMETARECORD)ppoly_rec, 0), "WMF PolyPolygon");
        WORD pal_rec[3 + 2 + 2] = { 7, 0, 0x00F7, 0x0300, 1, 0x1122, 0x0033 };
        HGDIOBJ tbl[1] = { NULL };
        CHECK(PlayMetaFileRecord(dc, (LPHANDLETABLE)tbl, (LPMETARECORD)pal_rec, 1) && tbl[0] != NULL, "WMF CreatePalette");
        if (tbl[0]) DeleteObject(tbl[0]);
    }

    /* 5c: GetKerningPairsA and GetFontUnicodeRanges functional parity */
    {
        DWORD kp = GetKerningPairsA(dc, 0, NULL);
        if (kp > 0) {
            KERNINGPAIR *arr = (KERNINGPAIR *)calloc(kp, sizeof(KERNINGPAIR));
            DWORD got = GetKerningPairsA(dc, kp, arr);
            CHECK(got == kp, "GetKerningPairsA got=%lu kp=%lu", (unsigned long)got, (unsigned long)kp);
            free(arr);
        }
        DWORD gs_sz = GetFontUnicodeRanges(dc, NULL);
        CHECK(gs_sz >= 16, "GetFontUnicodeRanges size=%lu", (unsigned long)gs_sz);
        if (gs_sz >= 16) {
            GLYPHSET *gs = (GLYPHSET *)calloc(1, gs_sz);
            DWORD got = GetFontUnicodeRanges(dc, gs);
            CHECK(got == gs_sz && gs->cbThis == gs_sz, "GetFontUnicodeRanges fill got=%lu", (unsigned long)got);
            free(gs);
        }
    }

    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);
}

/* =========================================================================
 * 6. H18F-11: Real OOM non-abort under prlimit --as
 * ========================================================================= */
static IHTMLXMLHttpRequest *create_xhr(IHTMLDocument2 *doc)
{
    IHTMLWindow2 *win = NULL;
    IHTMLWindow5 *win5 = NULL;
    IHTMLXMLHttpRequestFactory *xfac = NULL;
    IHTMLXMLHttpRequest *xhr = NULL;
    if (IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win) {
        if (IHTMLWindow2_QueryInterface(win, &IID_IHTMLWindow5, (void **)&win5) == S_OK && win5) {
            VARIANT v; VariantInit(&v);
            if (IHTMLWindow5_get_XMLHttpRequest(win5, &v) == S_OK && v.vt == VT_DISPATCH && v.pdispVal)
                IDispatch_QueryInterface(v.pdispVal, &IID_IHTMLXMLHttpRequestFactory, (void **)&xfac);
            VariantClear(&v);
            IHTMLWindow5_Release(win5);
        }
        IHTMLWindow2_Release(win);
    }
    if (xfac) {
        IHTMLXMLHttpRequestFactory_create(xfac, &xhr);
        IHTMLXMLHttpRequestFactory_Release(xfac);
    }
    return xhr;
}

static void test_h18f11_oom(void)
{
    /* Pre-allocate 80 MiB BSTR (UTF-8 = 120 MiB via 3-byte BMP char), 80 MiB DIB,
     * 80 MiB META_STRETCHDIB (> 64 MiB x64 VM_HEADROOM), DOM & XHR before VA drain. */
    const UINT big_chars = 40u * 1024u * 1024u; /* 80 MiB UTF-16, 120 MiB UTF-8 */
    BSTR big_bstr = SysAllocStringLen(NULL, big_chars);
    CHECK(big_bstr != NULL, "SysAllocStringLen 80MiB");
    if (!big_bstr) return;
    for (UINT i = 0; i < big_chars; i++) big_bstr[i] = 0x3042;
    big_bstr[big_chars] = 0;

    const DWORD big_dib_cb = 80u * 1024u * 1024u;
    BYTE *big_dib = (BYTE *)VirtualAlloc(NULL, big_dib_cb, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_dib != NULL, "VirtualAlloc 80MiB DIB");
    if (!big_dib) { SysFreeString(big_bstr); return; }
    BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)big_dib;
    bih->biSize = sizeof(BITMAPINFOHEADER);
    bih->biWidth = 1024;
    bih->biHeight = 1024;
    bih->biPlanes = 1;
    bih->biBitCount = 32;
    bih->biCompression = BI_RGB;

    DWORD big_wmf_len = 0;
    BYTE *big_wmf = build_stretchdib_wmf_rec(80u * 1024u * 1024u, &big_wmf_len);
    CHECK(big_wmf != NULL, "alloc 80MiB META_STRETCHDIB");
    if (!big_wmf) { VirtualFree(big_dib, 0, MEM_RELEASE); SysFreeString(big_bstr); return; }

    IHTMLDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance HTMLDocument");
    IHTMLXMLHttpRequest *xhr = doc ? create_xhr(doc) : NULL;
    CHECK(xhr != NULL, "create_xhr");
    IFileOpenDialog *fd = NULL;
    hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&fd);
    CHECK(hr == S_OK && fd != NULL, "CoCreateInstance FileOpenDialog (oom)");

    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    typedef HANDLE (WINAPI *fn_convv5)(const void *, DWORD, HPALETTE, UINT);
    typedef void   (WINAPI *fn_shupd)(LPCWSTR, int, UINT, int);
    fn_convv5 pConvV5 = (fn_convv5)GetProcAddress(gdi, "GdiConvertBitmapV5");
    fn_shupd pUpd = sh32 ? (fn_shupd)GetProcAddress(sh32, "SHUpdateImageW") : NULL;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 4, 4);
    HGDIOBJ old = SelectObject(dc, bm);
    HDC emfdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(emfdc != NULL, "CreateEnhMetaFileW (oom)");
    BSTR get_bstr = SysAllocString(L"GET");
    BSTR url_bstr = SysAllocString(L"http://127.0.0.1/");

    /* Reserve 4 MiB cushion, then drain remaining address space under prlimit --as */
    void *cushion = VirtualAlloc(NULL, 4u << 20, MEM_RESERVE, PAGE_NOACCESS);
    static void *held[1 << 16];
    size_t nheld = 0;
    for (size_t mb = 64; mb; mb /= 2) {
        while (nheld < sizeof(held) / sizeof(held[0]) &&
               (held[nheld] = VirtualAlloc(NULL, mb << 20, MEM_RESERVE, PAGE_NOACCESS))) {
            nheld++;
        }
    }
    CHECK(cushion != NULL && nheld > 0 && nheld < sizeof(held) / sizeof(held[0]),
          "VA drain nheld=%u", (unsigned)nheld);
    if (cushion) VirtualFree(cushion, 0, MEM_RELEASE);

    /* 6a: gdi_ddi_local_ext GdiConvertBitmapV5 OOM -> NULL + ERROR_NOT_ENOUGH_MEMORY, no SIGABRT */
    if (pConvV5) {
        SetLastError(0);
        HANDLE h = pConvV5(big_dib, big_dib_cb, NULL, CF_DIB);
        DWORD gle = GetLastError();
        CHECK(h == NULL && gle == ERROR_NOT_ENOUGH_MEMORY,
              "GdiConvertBitmapV5 OOM h=%p gle=%lu", h, (unsigned long)gle);
    }

    /* 6b: metafile wmf_dib_bmi OOM (80 MiB bmi_sz) & EMF tt_mf_dib_checked OOM (R1 #3) -> no SIGABRT */
    {
        BOOL ok = PlayMetaFileRecord(dc, NULL, (LPMETARECORD)big_wmf, 0);
        CHECK(!ok, "PlayMetaFileRecord OOM must return FALSE");
        if (emfdc) {
            /* big_wmf + 28 holds BITMAPINFOHEADER with biSize = 80 MiB */
            int r = StretchDIBits(emfdc, 0, 0, 1, 1, 0, 0, 1, 1, big_wmf + 28 + 80u * 1024u * 1024u,
                                  (const BITMAPINFO *)(big_wmf + 28), DIB_RGB_COLORS, SRCCOPY);
            (void)r;
        }
    }

    /* 6c: mshtml_dom read_bstr_d OOM (80 MiB BSTR) -> FAILED, no SIGABRT */
    if (doc) {
        hr = IHTMLDocument2_put_title(doc, big_bstr);
        CHECK(FAILED(hr), "mshtml_dom put_title OOM hr=0x%08lx", (unsigned long)hr);
    }

    /* 6d: mshtml_xhr read_bstr_x OOM (80 MiB BSTR) + varUser/varPassword OOM (R1 #5) -> E_OUTOFMEMORY, no SIGABRT */
    if (xhr) {
        BSTR out = NULL;
        hr = IHTMLXMLHttpRequest_getResponseHeader(xhr, big_bstr, &out);
        CHECK(hr == E_OUTOFMEMORY && out == NULL, "mshtml_xhr getResponseHeader OOM hr=0x%08lx", (unsigned long)hr);
        VARIANT ve, vbig;
        VariantInit(&ve);
        VariantInit(&vbig);
        vbig.vt = VT_BSTR;
        vbig.bstrVal = big_bstr;
        hr = IHTMLXMLHttpRequest_open(xhr, big_bstr, big_bstr, ve, ve, ve);
        CHECK(hr == E_OUTOFMEMORY, "mshtml_xhr open(big) OOM hr=0x%08lx", (unsigned long)hr);
        hr = IHTMLXMLHttpRequest_open(xhr, get_bstr, url_bstr, ve, vbig, ve);
        CHECK(hr == E_OUTOFMEMORY, "mshtml_xhr open(varUser=big) OOM hr=0x%08lx", (unsigned long)hr);
        hr = IHTMLXMLHttpRequest_open(xhr, get_bstr, url_bstr, ve, ve, vbig);
        CHECK(hr == E_OUTOFMEMORY, "mshtml_xhr open(varPassword=big) OOM hr=0x%08lx", (unsigned long)hr);
    }

    /* 6e: shell32_ui SHUpdateImageW OOM (R1 #2: 80 MiB hash + suffix) -> returns cleanly, no SIGABRT */
    if (pUpd) {
        pUpd(big_bstr, 0, 0, 1);
    }

    /* 6f: comdlg SetFileTypes OOM (R1 #4: try_peek_wstr_c 80 MiB spec) -> E_OUTOFMEMORY, no SIGABRT */
    if (fd) {
        COMDLG_FILTERSPEC big_spec = { big_bstr, L"*.*" };
        hr = IFileOpenDialog_SetFileTypes(fd, 1, &big_spec);
        CHECK(hr == E_OUTOFMEMORY, "comdlg SetFileTypes OOM hr=0x%08lx", (unsigned long)hr);
    }

    /* Release drained VA and confirm clean recovery */
    while (nheld) VirtualFree(held[--nheld], 0, MEM_RELEASE);
    if (doc) {
        BSTR ok_s = SysAllocString(L"recovered");
        CHECK(IHTMLDocument2_put_title(doc, ok_s) == S_OK, "mshtml_dom recovery");
        SysFreeString(ok_s);
    }

    if (emfdc) {
        HENHMETAFILE hemf = CloseEnhMetaFile(emfdc);
        if (hemf) DeleteEnhMetaFile(hemf);
    }
    SysFreeString(get_bstr);
    SysFreeString(url_bstr);
    if (fd) IFileOpenDialog_Release(fd);
    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);
    if (xhr) IHTMLXMLHttpRequest_Release(xhr);
    if (doc) IHTMLDocument2_Release(doc);
    VirtualFree(big_wmf, 0, MEM_RELEASE);
    VirtualFree(big_dib, 0, MEM_RELEASE);
    SysFreeString(big_bstr);
}

int main(int argc, char **argv)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    const char *mode = (argc > 1) ? argv[1] : "core";
    if (strcmp(mode, "core") == 0) {
        test_h18f12_shlwapi();
        test_h18_comdlg();
        test_h18_shell32_ui();
        test_h18_gdi_ddi();
        test_h18_metafile_gditext();
        if (!fails) printf("TEST_H18_OOMGDI_1440 CORE OK\n");
    } else if (strcmp(mode, "oom") == 0) {
        test_h18f11_oom();
        if (!fails) printf("TEST_H18_OOMGDI_1440 OOM OK\n");
    } else {
        printf("unknown mode: %s\n", mode);
        fails++;
    }
    CoUninitialize();
    return fails ? 1 : 0;
}
