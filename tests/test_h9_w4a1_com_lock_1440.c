#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <olectl.h>
#include <ocidl.h>
#include <docobj.h>
#include <urlmon.h>
#include <mshtml.h>
#include <shobjidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static int g_fails = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%d]: %s\n", __LINE__, (msg)); \
        g_fails++; \
    } \
} while (0)

/* ---- VEH for concurrent VirtualProtect stress (catches off-lock guest AVs only;
 *      an in-lock fault triggers tt_host_fault_fatal and terminates immediately) ---- */
static void *g_stress_page = NULL;
static volatile LONG g_veh_hits = 0;

static LONG CALLBACK stress_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2 &&
        g_stress_page) {
        uintptr_t addr = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
        uintptr_t base = (uintptr_t)g_stress_page;
        if (addr >= base && addr < base + 4096) {
            DWORD old = 0;
            VirtualProtect(g_stress_page, 4096, PAGE_READWRITE, &old);
            InterlockedIncrement(&g_veh_hits);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- 1. H9C-13: HtmlTxtRangeObj::CmdTargetSub::QueryStatus ---- */
static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IHTMLDocument4 = { 0x3050F69A, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

static void test_h9c13_txtrange_querystatus(void *ro_page)
{
    IHTMLDocument2 *doc2 = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IHTMLDocument2, (void **)&doc2);
    CHECK(hr == S_OK && doc2 != NULL, "H9C-13: CoCreateInstance HTMLDocument");
    if (!doc2) return;

    /* Load minimal HTML via IPersistStreamInit so body exists */
    IPersistStreamInit *psi = NULL;
    hr = IHTMLDocument2_QueryInterface(doc2, &IID_IPersistStreamInit, (void **)&psi);
    CHECK(hr == S_OK && psi != NULL, "H9C-13: QI IPersistStreamInit");
    if (psi) {
        static const char html[] = "<html><body>Hello H9C-13</body></html>";
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(html) - 1);
        CHECK(hg != NULL, "H9C-13: GlobalAlloc");
        if (hg) {
            void *p = GlobalLock(hg);
            memcpy(p, html, sizeof(html) - 1);
            GlobalUnlock(hg);
            IStream *stm = NULL;
            if (CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK && stm) {
                hr = IPersistStreamInit_Load(psi, stm);
                CHECK(SUCCEEDED(hr), "H9C-13: IPersistStreamInit::Load");
                IStream_Release(stm);
            } else {
                GlobalFree(hg);
            }
        }
        IPersistStreamInit_Release(psi);
    }

    IHTMLElement *body = NULL;
    hr = IHTMLDocument2_get_body(doc2, &body);
    CHECK(hr == S_OK && body != NULL, "H9C-13: get_body");
    if (body) {
        IHTMLBodyElement *be = NULL;
        hr = IHTMLElement_QueryInterface(body, &IID_IHTMLBodyElement, (void **)&be);
        CHECK(hr == S_OK && be != NULL, "H9C-13: QI IHTMLBodyElement");
        if (be) {
            IHTMLTxtRange *tr = NULL;
            hr = IHTMLBodyElement_createTextRange(be, &tr);
            CHECK(hr == S_OK && tr != NULL, "H9C-13: createTextRange");
            if (tr) {
                IOleCommandTarget *ct = NULL;
                hr = IHTMLTxtRange_QueryInterface(tr, &IID_IOleCommandTarget, (void **)&ct);
                CHECK(hr == S_OK && ct != NULL, "H9C-13: TxtRange QI IOleCommandTarget");
                if (ct) {
                    OLECMD cmds[3];
                    for (int i = 0; i < 3; i++) {
                        cmds[i].cmdID = (ULONG)(i + 10);
                        cmds[i].cmdf = 0xDEADBEEFu;
                    }
                    hr = IOleCommandTarget_QueryStatus(ct, NULL, 3, cmds, NULL);
                    CHECK(hr == S_OK, "H9C-13: TxtRange QueryStatus S_OK");
                    for (int i = 0; i < 3; i++) {
                        CHECK(cmds[i].cmdID == (ULONG)(i + 10), "H9C-13: QueryStatus preserves cmdID");
                        CHECK(cmds[i].cmdf == 0, "H9C-13: QueryStatus zeroes cmdf (no 0xDEADBEEF)");
                    }
                    /* Bad pointers / overflow */
                    CHECK(IOleCommandTarget_QueryStatus(ct, NULL, 1, NULL, NULL) == E_POINTER,
                          "H9C-13: QueryStatus NULL prgCmds -> E_POINTER");
                    CHECK(IOleCommandTarget_QueryStatus(ct, NULL, 1, (OLECMD *)ro_page, NULL) == E_POINTER,
                          "H9C-13: QueryStatus RO prgCmds -> E_POINTER");
                    CHECK(IOleCommandTarget_QueryStatus(ct, NULL, 0x20000001u, cmds, NULL) == E_POINTER,
                          "H9C-13: QueryStatus overflow cCmds -> E_POINTER");
                    IOleCommandTarget_Release(ct);
                }
                IHTMLTxtRange_Release(tr);
            }
            IHTMLBodyElement_Release(be);
        }
        IHTMLElement_Release(body);
    }
    IHTMLDocument2_Release(doc2);
}

/* ---- 2. H9C-13: StdProgressIndicatorObj::GetBindInfo ---- */
typedef HRESULT (WINAPI *PFN_CreateStdProgressIndicator)(HWND, LPCOLESTR, IBindStatusCallback *, IBindStatusCallback **);

static void test_h9c13_stdprogress_getbindinfo(void *ro_page)
{
    HMODULE ole32 = GetModuleHandleA("ole32.dll");
    if (!ole32) ole32 = LoadLibraryA("ole32.dll");
    PFN_CreateStdProgressIndicator pCreate = ole32
        ? (PFN_CreateStdProgressIndicator)(void *)GetProcAddress(ole32, "CreateStdProgressIndicator")
        : NULL;
    CHECK(pCreate != NULL, "H9C-13: GetProcAddress(CreateStdProgressIndicator)");
    if (!pCreate) return;

    IBindStatusCallback *bsc = NULL;
    HRESULT hr = pCreate(NULL, L"", NULL, &bsc);
    CHECK(hr == S_OK && bsc != NULL, "H9C-13: CreateStdProgressIndicator");
    if (!bsc) return;

    BINDINFO bi;
    memset(&bi, 0xA5, sizeof(bi));
    bi.cbSize = sizeof(bi);
    DWORD bindf = 0xCAFEBABEu;
    hr = IBindStatusCallback_GetBindInfo(bsc, &bindf, &bi);
    CHECK(hr == S_OK, "H9C-13: StdProgressIndicator::GetBindInfo S_OK");
    CHECK(bindf == 0, "H9C-13: GetBindInfo zeroes grfBINDF");
    CHECK(bi.cbSize == sizeof(bi), "H9C-13: GetBindInfo preserves cbSize");
    const uint8_t *tail = (const uint8_t *)&bi + sizeof(ULONG);
    int nonzero = 0;
    for (size_t i = 0; i < sizeof(bi) - sizeof(ULONG); i++) {
        if (tail[i] != 0) nonzero++;
    }
    CHECK(nonzero == 0, "H9C-13: GetBindInfo zeroes all BINDINFO fields after cbSize");

    /* Small cbSize rejected */
    BINDINFO bi_small;
    memset(&bi_small, 0x5A, sizeof(bi_small));
    bi_small.cbSize = 2;
    hr = IBindStatusCallback_GetBindInfo(bsc, &bindf, &bi_small);
    CHECK(hr == E_INVALIDARG, "H9C-13: GetBindInfo cbSize<4 -> E_INVALIDARG");

    /* Read-only pbindinfo and grfBINDF rejected */
    CHECK(IBindStatusCallback_GetBindInfo(bsc, (DWORD *)ro_page, &bi) == E_POINTER,
          "H9C-13: GetBindInfo RO grfBINDF -> E_POINTER");
    /* Put a valid cbSize at start of a RO page copy */
    void *ro_bi = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ro_bi) {
        ULONG cb = sizeof(BINDINFO);
        memcpy(ro_bi, &cb, sizeof(cb));
        DWORD old = 0;
        VirtualProtect(ro_bi, 4096, PAGE_READONLY, &old);
        hr = IBindStatusCallback_GetBindInfo(bsc, &bindf, (BINDINFO *)ro_bi);
        CHECK(hr == E_POINTER || hr == E_INVALIDARG, "H9C-13: GetBindInfo RO pbindinfo fails cleanly");
        VirtualFree(ro_bi, 0, MEM_RELEASE);
    }

    IBindStatusCallback_Release(bsc);
}

/* ---- 3. H9C-9 priority: FontPoint::Advise (oleaut32_ext.cpp:1759) ---- */
typedef struct FlipSink {
    IPropertyNotifySinkVtbl *lpVtbl;
    LONG refs;
    void *flip_page;
    int do_flip;
} FlipSink;

static HRESULT WINAPI FlipSink_QI(IPropertyNotifySink *iface, REFIID riid, void **ppv)
{
    FlipSink *s = (FlipSink *)iface;
    if (s->do_flip && s->flip_page) {
        DWORD old = 0;
        VirtualProtect(s->flip_page, 4096, PAGE_READONLY, &old);
    }
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPropertyNotifySink)) {
        InterlockedIncrement(&s->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI FlipSink_AddRef(IPropertyNotifySink *iface)
{
    return (ULONG)InterlockedIncrement(&((FlipSink *)iface)->refs);
}
static ULONG WINAPI FlipSink_Release(IPropertyNotifySink *iface)
{
    return (ULONG)InterlockedDecrement(&((FlipSink *)iface)->refs);
}
static HRESULT WINAPI FlipSink_OnChanged(IPropertyNotifySink *iface, DISPID id) { (void)iface; (void)id; return S_OK; }
static HRESULT WINAPI FlipSink_OnRequestEdit(IPropertyNotifySink *iface, DISPID id) { (void)iface; (void)id; return S_OK; }

static IPropertyNotifySinkVtbl g_flip_sink_vtbl = {
    FlipSink_QI, FlipSink_AddRef, FlipSink_Release, FlipSink_OnChanged, FlipSink_OnRequestEdit
};

static void test_h9c9_fontpoint_advise(void *ro_page, void *noacc_page, int run_midcall_trap)
{
    IFont *font = NULL;
    HRESULT hr = OleCreateFontIndirect(NULL, &IID_IFont, (void **)&font);
    CHECK(hr == S_OK && font != NULL, "H9C-9: OleCreateFontIndirect");
    if (!font) return;

    IConnectionPointContainer *cpc = NULL;
    hr = IFont_QueryInterface(font, &IID_IConnectionPointContainer, (void **)&cpc);
    CHECK(hr == S_OK && cpc != NULL, "H9C-9: Font QI IConnectionPointContainer");
    if (cpc) {
        IConnectionPoint *cp = NULL;
        hr = IConnectionPointContainer_FindConnectionPoint(cpc, &IID_IPropertyNotifySink, &cp);
        CHECK(hr == S_OK && cp != NULL, "H9C-9: FindConnectionPoint(IPropertyNotifySink)");
        if (cp) {
            FlipSink sink = { &g_flip_sink_vtbl, 1, NULL, 0 };

            /* A) Read-only and PAGE_NOACCESS out-pointers */
            hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink, (DWORD *)ro_page);
            CHECK(hr == E_POINTER, "H9C-9: FontPoint::Advise RO cookie -> E_POINTER");
            hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink, (DWORD *)noacc_page);
            CHECK(hr == E_POINTER, "H9C-9: FontPoint::Advise NOACCESS cookie -> E_POINTER");
            CHECK(sink.refs == 1, "H9C-9: FontPoint::Advise bad cookie leaked no sink ref");

            /* B) Mid-call VirtualProtect flip inside sink->QueryInterface:
             *    On golden 851ea6ecd, *cookie = 0 succeeds before QI, then *cookie = next
             *    runs INSIDE ScopedLock l(o->lock) -> instant tt_host_fault_fatal! */
            if (run_midcall_trap) {
                void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(pg != NULL, "H9C-9: VirtualAlloc flip page");
                if (pg) {
                    sink.flip_page = pg;
                    sink.do_flip = 1;
                    hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink, (DWORD *)pg);
                    CHECK(hr == E_POINTER, "H9C-9: FontPoint::Advise mid-call RO -> E_POINTER (no fatal)");
                    CHECK(sink.refs == 1, "H9C-9: FontPoint::Advise mid-call rollback leaked no sink ref");
                    sink.do_flip = 0;
                    sink.flip_page = NULL;
                    VirtualFree(pg, 0, MEM_RELEASE);
                }
            }

            /* C) Subsequent valid Advise + Unadvise proves lock was not leaked */
            DWORD cookie = 0;
            hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink, &cookie);
            CHECK(hr == S_OK && cookie != 0, "H9C-9: FontPoint::Advise valid after bad calls");
            CHECK(sink.refs == 2, "H9C-9: FontPoint::Advise holds sink ref");
            hr = IConnectionPoint_Unadvise(cp, cookie);
            CHECK(hr == S_OK, "H9C-9: FontPoint::Unadvise");
            CHECK(sink.refs == 1, "H9C-9: FontPoint::Unadvise released sink ref");

            IConnectionPoint_Release(cp);
        }
        IConnectionPointContainer_Release(cpc);
    }
    IFont_Release(font);
}

/* ---- 4. H9C-9 priority: CreateTypeInfo2::AddRefTypeInfo (oleaut32_ext.cpp:5679,5710,5727) ---- */
typedef HRESULT (WINAPI *PFN_OACreateTypeLib2)(SYSKIND, LPCOLESTR, ICreateTypeLib2 **);

typedef struct FlipTypeInfo {
    ITypeInfoVtbl *lpVtbl;
    LONG refs;
    void *flip_page;
    int do_flip;
    TYPEATTR attr;
} FlipTypeInfo;

static HRESULT WINAPI FlipTI_QI(ITypeInfo *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITypeInfo)) {
        InterlockedIncrement(&((FlipTypeInfo *)iface)->refs);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI FlipTI_AddRef(ITypeInfo *iface)
{
    return (ULONG)InterlockedIncrement(&((FlipTypeInfo *)iface)->refs);
}
static ULONG WINAPI FlipTI_Release(ITypeInfo *iface)
{
    return (ULONG)InterlockedDecrement(&((FlipTypeInfo *)iface)->refs);
}
static HRESULT WINAPI FlipTI_GetTypeAttr(ITypeInfo *iface, TYPEATTR **ppTypeAttr)
{
    FlipTypeInfo *t = (FlipTypeInfo *)iface;
    if (t->do_flip && t->flip_page) {
        DWORD old = 0;
        VirtualProtect(t->flip_page, 4096, PAGE_READONLY, &old);
    }
    *ppTypeAttr = &t->attr;
    return S_OK;
}
static HRESULT WINAPI FlipTI_GetContainingTypeLib(ITypeInfo *iface, ITypeLib **ppTLib, UINT *pIndex)
{
    (void)iface;
    if (ppTLib) *ppTLib = NULL;
    if (pIndex) *pIndex = 0;
    return E_NOTIMPL;
}
static void WINAPI FlipTI_ReleaseTypeAttr(ITypeInfo *iface, TYPEATTR *pTypeAttr) { (void)iface; (void)pTypeAttr; }
static HRESULT WINAPI FlipTI_Stub(ITypeInfo *iface) { (void)iface; return E_NOTIMPL; }

static ITypeInfoVtbl g_flip_ti_vtbl = {
    FlipTI_QI, FlipTI_AddRef, FlipTI_Release,
    FlipTI_GetTypeAttr,
    (void *)FlipTI_Stub, (void *)FlipTI_Stub, (void *)FlipTI_Stub, (void *)FlipTI_Stub,
    (void *)FlipTI_Stub, (void *)FlipTI_Stub, (void *)FlipTI_Stub, (void *)FlipTI_Stub,
    (void *)FlipTI_Stub, (void *)FlipTI_Stub, (void *)FlipTI_Stub, (void *)FlipTI_Stub,
    (void *)FlipTI_Stub, (void *)FlipTI_Stub,
    FlipTI_GetContainingTypeLib,
    FlipTI_ReleaseTypeAttr,
    (void *)FlipTI_Stub, (void *)FlipTI_Stub
};

static void test_h9c9_addreftypeinfo(void *ro_page, void *noacc_page, int run_midcall_trap)
{
    HMODULE oa = GetModuleHandleA("oleaut32.dll");
    if (!oa) oa = LoadLibraryA("oleaut32.dll");
    PFN_OACreateTypeLib2 pCreate = oa
        ? (PFN_OACreateTypeLib2)(void *)GetProcAddress(oa, "OACreateTypeLib2")
        : NULL;
    CHECK(pCreate != NULL, "H9C-9: GetProcAddress(OACreateTypeLib2)");
    if (!pCreate) return;

    FlipTypeInfo fti;
    memset(&fti, 0, sizeof(fti));
    fti.lpVtbl = &g_flip_ti_vtbl;
    fti.refs = 1;

    ICreateTypeLib2 *lib = NULL;
    HRESULT hr = pCreate(SYS_WIN32, L"h9_w4a1_test.tlb", &lib);
    CHECK(hr == S_OK && lib != NULL, "H9C-9: OACreateTypeLib2");
    if (!lib) return;

    ICreateTypeInfo *tiA = NULL, *tiB = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(lib, (LPOLESTR)L"IfaceA", TKIND_INTERFACE, &tiA);
    CHECK(hr == S_OK && tiA != NULL, "H9C-9: CreateTypeInfo IfaceA");
    hr = ICreateTypeLib2_CreateTypeInfo(lib, (LPOLESTR)L"IfaceB", TKIND_INTERFACE, &tiB);
    CHECK(hr == S_OK && tiB != NULL, "H9C-9: CreateTypeInfo IfaceB");

    if (tiA && tiB) {
        ITypeInfo *tB = NULL;
        hr = ICreateTypeInfo_QueryInterface(tiB, &IID_ITypeInfo, (void **)&tB);
        CHECK(hr == S_OK && tB != NULL, "H9C-9: tiB QI ITypeInfo");

        if (tB) {
            /* A) Read-only and PAGE_NOACCESS phRefType */
            hr = ICreateTypeInfo_AddRefTypeInfo(tiA, tB, (HREFTYPE *)ro_page);
            CHECK(hr == E_POINTER || hr == E_INVALIDARG, "H9C-9: AddRefTypeInfo RO phRefType fails cleanly");
            hr = ICreateTypeInfo_AddRefTypeInfo(tiA, tB, (HREFTYPE *)noacc_page);
            CHECK(hr == E_POINTER || hr == E_INVALIDARG, "H9C-9: AddRefTypeInfo NOACCESS phRefType fails cleanly");

            /* B) Mid-call VirtualProtect flip inside guest ITypeInfo::GetTypeAttr:
             *    On golden 851ea6ecd, *phRefType = 0 succeeds before GetTypeAttr,
             *    then *phRefType = ... faults INSIDE ScopedLock ll(lib->lock) -> fatal! */
            if (run_midcall_trap) {
                void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(pg != NULL, "H9C-9: VirtualAlloc AddRefTypeInfo flip page");
                if (pg) {
                    fti.flip_page = pg;
                    fti.do_flip = 1;
                    hr = ICreateTypeInfo_AddRefTypeInfo(tiA, (ITypeInfo *)&fti, (HREFTYPE *)pg);
                    CHECK(hr == E_POINTER, "H9C-9: AddRefTypeInfo mid-call RO -> E_POINTER (no fatal)");
                    /* Second call tests existing imp_entries hit path (L5710) too */
                    DWORD old = 0;
                    VirtualProtect(pg, 4096, PAGE_READWRITE, &old);
                    fti.do_flip = 0;
                    HREFTYPE ext_hr = 0;
                    hr = ICreateTypeInfo_AddRefTypeInfo(tiA, (ITypeInfo *)&fti, &ext_hr);
                    CHECK(hr == S_OK && (ext_hr & 1u) != 0, "H9C-9: AddRefTypeInfo external valid succeeds");
                    fti.do_flip = 1;
                    hr = ICreateTypeInfo_AddRefTypeInfo(tiA, (ITypeInfo *)&fti, (HREFTYPE *)pg);
                    CHECK(hr == E_POINTER, "H9C-9: AddRefTypeInfo existing imp mid-call RO -> E_POINTER");
                    fti.do_flip = 0;
                    fti.flip_page = NULL;
                    VirtualFree(pg, 0, MEM_RELEASE);
                }
            }

            /* C) Subsequent valid same-lib AddRefTypeInfo succeeds (no leaked lock) */
            HREFTYPE href = 0x12345678u;
            hr = ICreateTypeInfo_AddRefTypeInfo(tiA, tB, &href);
            CHECK(hr == S_OK && href == 0x64u, "H9C-9: AddRefTypeInfo same-lib valid succeeds");

            ITypeInfo_Release(tB);
        }
    }
    if (tiA) ICreateTypeInfo_Release(tiA);
    if (tiB) ICreateTypeInfo_Release(tiB);
    ICreateTypeLib2_Release(lib);
    CHECK(fti.refs == 1, "H9C-9: AddRefTypeInfo released FlipTypeInfo ref on lib teardown");
}

/* ---- 5. Representative H9C-9 across p4_com_classes, mshtml, p123_com_classes,
 *         comdlg, oleaut32, combase, winrt_classes_ext + concurrent RO/RW stress ---- */
static const GUID CLSID_ADOStream_      = { 0x00000566, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID IID__Stream_          = { 0x00000565, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID CLSID_WinHttpRequest_ = { 0x2087C2F4, 0x2CEF, 0x4953, { 0xA8,0xAB,0x66,0x77,0x9B,0x67,0x04,0x95 } };
static const GUID IID_IWinHttpRequest_  = { 0x016FE2EC, 0xB2C8, 0x45F8, { 0xB2,0x3B,0x39,0xE5,0x3A,0x75,0x39,0x6B } };
static const GUID kCLSID_FileOpenDialog = { 0xdc1c5a9c, 0xe88a, 0x4dde, { 0xa5,0xa1,0x60,0xf8,0x2a,0x20,0xae,0xf7 } };
static const GUID IID_ISpeechRecog_t    = { 0x0bc3c9cb, 0xc26a, 0x40f2, { 0xae,0xb5,0x80,0x96,0xb2,0xe4,0x80,0x73 } };
static const GUID IID_ISpeechTimeouts_t = { 0x2ef76fca, 0x6a3c, 0x4dca, { 0xa1,0x53,0xdf,0x1b,0xc8,0x8a,0x79,0xaf } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    /* _Stream methods after IDispatch: get_Size, get_EOS, get_Position, put_Position, get_Type, put_Type... */
    HRESULT (WINAPI *get_Size)(void *, LONG_PTR *);
    HRESULT (WINAPI *get_EOS)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_Position)(void *, LONG_PTR *);
    HRESULT (WINAPI *put_Position)(void *, LONG_PTR);
    HRESULT (WINAPI *get_Type)(void *, LONG *);
    HRESULT (WINAPI *put_Type)(void *, LONG);
    HRESULT (WINAPI *get_LineSeparator)(void *, LONG *);
    HRESULT (WINAPI *put_LineSeparator)(void *, LONG);
    HRESULT (WINAPI *get_State)(void *, LONG *);
    HRESULT (WINAPI *get_Mode)(void *, LONG *);
    HRESULT (WINAPI *put_Mode)(void *, LONG);
    HRESULT (WINAPI *get_Charset)(void *, BSTR *);
    HRESULT (WINAPI *put_Charset)(void *, BSTR);
    HRESULT (WINAPI *Read)(void *, LONG, VARIANT *);
    HRESULT (WINAPI *Open)(void *, VARIANT, LONG, LONG, BSTR, BSTR);
    HRESULT (WINAPI *Close)(void *);
    HRESULT (WINAPI *SkipLine)(void *);
    HRESULT (WINAPI *Write)(void *, VARIANT);
} ADOStreamVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *SetProxy)(void *, LONG, VARIANT, VARIANT);
    HRESULT (WINAPI *SetCredentials)(void *, BSTR, BSTR, LONG);
    HRESULT (WINAPI *Open)(void *, BSTR, BSTR, VARIANT);
    HRESULT (WINAPI *SetRequestHeader)(void *, BSTR, BSTR);
    HRESULT (WINAPI *GetResponseHeader)(void *, BSTR, BSTR *);
    HRESULT (WINAPI *GetAllResponseHeaders)(void *, BSTR *);
    HRESULT (WINAPI *Send)(void *, VARIANT);
    HRESULT (WINAPI *get_Status)(void *, LONG *);
    HRESULT (WINAPI *get_StatusText)(void *, BSTR *);
    HRESULT (WINAPI *get_ResponseText)(void *, BSTR *);
    HRESULT (WINAPI *get_ResponseBody)(void *, VARIANT *);
    HRESULT (WINAPI *get_ResponseStream)(void *, VARIANT *);
    HRESULT (WINAPI *get_Option)(void *, LONG, VARIANT *);
} WinHttpReqVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_CurrentLanguage)(void *, void **);
    HRESULT (WINAPI *get_Constraints)(void *, void **);
    HRESULT (WINAPI *get_Timeouts)(void *, void **);
} SpeechRecogVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_InitialSilenceTimeout)(void *, INT64 *);
} SpeechTimeoutsVtbl;

static volatile LONG g_stop_flip = 0;

static DWORD WINAPI flipper_thread(void *arg)
{
    void *page = arg;
    DWORD old = 0;
    int iter = 0;
    while (!InterlockedCompareExchange(&g_stop_flip, 0, 0)) {
        VirtualProtect(page, 4096, (iter & 1) ? PAGE_READONLY : PAGE_READWRITE, &old);
        iter++;
    }
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
    return 0;
}

typedef HRESULT (WINAPI *PFN_SafeArrayAddRef)(SAFEARRAY *, PVOID *);
typedef HRESULT (WINAPI *PFN_SafeArrayReleaseData)(PVOID);
typedef HRESULT (WINAPI *PFN_RoActivateInstance)(void *, IUnknown **);
typedef HRESULT (WINAPI *PFN_WindowsCreateString)(LPCWSTR, UINT32, void **);
typedef HRESULT (WINAPI *PFN_WindowsDeleteString)(void *);

static void test_h9c9_representative_and_stress(void *ro_page)
{
    /* Acquire objects from p4_com_classes (ADOStream), p123_com_classes (WinHttpRequest),
     * mshtml_dom/doc (HTMLDocument + body), comdlg (FileOpenDialog -> IOleWindow),
     * oleaut32 (SafeArrayAddRef), winrt_classes_ext (SpeechRecognizerTimeouts). */
    void *ado = NULL;
    CHECK(CoCreateInstance(&CLSID_ADOStream_, NULL, CLSCTX_INPROC_SERVER, &IID__Stream_, &ado) == S_OK && ado,
          "H9C-9: CoCreateInstance ADOStream");

    void *whr = NULL;
    CHECK(CoCreateInstance(&CLSID_WinHttpRequest_, NULL, CLSCTX_INPROC_SERVER, &IID_IWinHttpRequest_, &whr) == S_OK && whr,
          "H9C-9: CoCreateInstance WinHttpRequest");

    IHTMLDocument2 *doc2 = NULL;
    IHTMLDocument4 *doc4 = NULL;
    CHECK(CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc2) == S_OK && doc2,
          "H9C-9: CoCreateInstance HTMLDocument (stress)");
    if (doc2) IHTMLDocument2_QueryInterface(doc2, &kIID_IHTMLDocument4, (void **)&doc4);

    IFileOpenDialog *fod = NULL;
    IOleWindow *fod_win = NULL;
    if (CoCreateInstance(&kCLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&fod) == S_OK && fod) {
        IFileOpenDialog_QueryInterface(fod, &IID_IOleWindow, (void **)&fod_win);
    }

    /* WinRT SpeechRecognizerTimeouts */
    void *sr_timeouts = NULL;
    HMODULE combase = LoadLibraryA("combase.dll");
    if (combase) {
        PFN_RoActivateInstance pRoAct = (PFN_RoActivateInstance)(void *)GetProcAddress(combase, "RoActivateInstance");
        PFN_WindowsCreateString pWCS = (PFN_WindowsCreateString)(void *)GetProcAddress(combase, "WindowsCreateString");
        PFN_WindowsDeleteString pWDS = (PFN_WindowsDeleteString)(void *)GetProcAddress(combase, "WindowsDeleteString");
        if (pRoAct && pWCS && pWDS) {
            void *hs = NULL;
            static const WCHAR cls[] = L"Windows.Media.SpeechRecognition.SpeechRecognizer";
            if (pWCS(cls, (UINT32)(sizeof(cls)/sizeof(WCHAR) - 1), &hs) == S_OK && hs) {
                IUnknown *sr0 = NULL;
                if (SUCCEEDED(pRoAct(hs, &sr0)) && sr0) {
                    void *sr = NULL;
                    if (SUCCEEDED(IUnknown_QueryInterface(sr0, &IID_ISpeechRecog_t, &sr)) && sr) {
                        void *to = NULL;
                        if (SUCCEEDED((*(SpeechRecogVtbl **)sr)->get_Timeouts(sr, &to)) && to) {
                            IUnknown_QueryInterface((IUnknown *)to, &IID_ISpeechTimeouts_t, &sr_timeouts);
                            IUnknown_Release((IUnknown *)to);
                        }
                        IUnknown_Release((IUnknown *)sr);
                    }
                    IUnknown_Release(sr0);
                }
                pWDS(hs);
            }
        }
    }
    CHECK(sr_timeouts != NULL, "H9C-9: WinRT SpeechRecognizerTimeouts created");

    /* SafeArray for oleaut32!SafeArrayAddRef */
    SAFEARRAYBOUND sab = { 4, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_I4, 1, &sab);
    HMODULE oa = GetModuleHandleA("oleaut32.dll");
    PFN_SafeArrayAddRef pSAAddRef = oa ? (PFN_SafeArrayAddRef)(void *)GetProcAddress(oa, "SafeArrayAddRef") : NULL;
    PFN_SafeArrayReleaseData pSARelData = oa ? (PFN_SafeArrayReleaseData)(void *)GetProcAddress(oa, "SafeArrayReleaseData") : NULL;

    /* Basic RO pointer checks (must fail cleanly without crash) */
    if (ado) {
        CHECK((*(ADOStreamVtbl **)ado)->get_Type(ado, (LONG *)ro_page) == E_POINTER, "H9C-9: ADO get_Type RO -> E_POINTER");
        LONG ty = 0;
        CHECK((*(ADOStreamVtbl **)ado)->get_Type(ado, &ty) == S_OK && ty != 0, "H9C-9: ADO get_Type valid");
    }
    if (whr) {
        CHECK((*(WinHttpReqVtbl **)whr)->get_Option(whr, 2 /* UrlCodePage */, (VARIANT *)ro_page) == E_POINTER,
              "H9C-9: WinHttpRequest get_Option RO -> E_POINTER");
        VARIANT v;
        VariantInit(&v);
        CHECK((*(WinHttpReqVtbl **)whr)->get_Option(whr, 2, &v) == S_OK && v.vt == VT_I4,
              "H9C-9: WinHttpRequest get_Option valid");
        VariantClear(&v);
    }
    if (doc4) {
        CHECK(IHTMLDocument4_hasFocus(doc4, (VARIANT_BOOL *)ro_page) == E_POINTER, "H9C-9: mshtml_doc hasFocus RO -> E_POINTER");
        VARIANT_BOOL hf = VARIANT_TRUE;
        CHECK(IHTMLDocument4_hasFocus(doc4, &hf) == S_OK, "H9C-9: mshtml_doc hasFocus valid");
    }
    if (fod_win) {
        HWND hw = (HWND)(uintptr_t)0x1234;
        CHECK(IOleWindow_GetWindow(fod_win, &hw) == S_OK, "H9C-9: comdlg GetWindow valid");
    }
    if (sr_timeouts) {
        CHECK((*(SpeechTimeoutsVtbl **)sr_timeouts)->get_InitialSilenceTimeout(sr_timeouts, (INT64 *)ro_page) == E_POINTER,
              "H9C-9: WinRT get_InitialSilenceTimeout RO -> E_POINTER");
        INT64 ts = 0;
        CHECK((*(SpeechTimeoutsVtbl **)sr_timeouts)->get_InitialSilenceTimeout(sr_timeouts, &ts) == S_OK && ts > 0,
              "H9C-9: WinRT get_InitialSilenceTimeout valid");
    }
    if (sa && pSAAddRef && pSARelData) {
        CHECK(pSAAddRef(sa, (PVOID *)ro_page) == E_POINTER || FAILED(pSAAddRef(sa, (PVOID *)ro_page)),
              "H9C-9: SafeArrayAddRef RO fails cleanly");
        PVOID data = NULL;
        CHECK(pSAAddRef(sa, &data) == S_OK && data != NULL, "H9C-9: SafeArrayAddRef valid");
        if (data) pSARelData(data);
    }

    /* Concurrent VirtualProtect RO<->RW stress (~150 ms) with VEH catching off-lock AVs */
    g_stress_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_stress_page != NULL, "H9C-9: VirtualAlloc stress page");
    if (g_stress_page) {
        PVOID veh = AddVectoredExceptionHandler(1, stress_veh);
        InterlockedExchange(&g_stop_flip, 0);
        HANDLE th = CreateThread(NULL, 0, flipper_thread, g_stress_page, 0, NULL);
        CHECK(th != NULL, "H9C-9: CreateThread flipper");
        if (th) {
            for (int i = 0; i < 600; i++) {
                if (ado) (*(ADOStreamVtbl **)ado)->get_Type(ado, (LONG *)g_stress_page);
                if (whr) {
                    VARIANT *vp = (VARIANT *)((char *)g_stress_page + 64);
                    (*(WinHttpReqVtbl **)whr)->get_Option(whr, 2 /* VT_I4 */, vp);
                }
                if (doc4) IHTMLDocument4_hasFocus(doc4, (VARIANT_BOOL *)((char *)g_stress_page + 128));
                if (sr_timeouts) (*(SpeechTimeoutsVtbl **)sr_timeouts)->get_InitialSilenceTimeout(sr_timeouts, (INT64 *)((char *)g_stress_page + 192));
                if (fod_win) IOleWindow_GetWindow(fod_win, (HWND *)((char *)g_stress_page + 256));
            }
            InterlockedExchange(&g_stop_flip, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        if (veh) RemoveVectoredExceptionHandler(veh);
        VirtualFree(g_stress_page, 0, MEM_RELEASE);
        g_stress_page = NULL;
    }

    if (sa) SafeArrayDestroy(sa);
    if (sr_timeouts) IUnknown_Release((IUnknown *)sr_timeouts);
    if (fod_win) IOleWindow_Release(fod_win);
    if (fod) IFileOpenDialog_Release(fod);
    if (doc4) IHTMLDocument4_Release(doc4);
    if (doc2) IHTMLDocument2_Release(doc2);
    if (whr) IUnknown_Release((IUnknown *)whr);
    if (ado) IUnknown_Release((IUnknown *)ado);
}

/* ---- 6. Review follow-up regression tests (Findings #1-#4):
 *      - OleFontImpl::IsEqual with bad/NOACCESS BSTR from guest IFont::get_Name
 *      - ICreateTypeInfo2::SetCustData with NOACCESS GUID*
 *      - ITypeInfo2::GetCustData & ITypeLib2::GetCustData with re-entrant VT_UNKNOWN AddRef
 *        and read-only VARIANT* (no deadlock, no ref leak)
 *      - ADOStream::Write with binary SAFEARRAY ---- */
typedef struct BadNameFont {
    IFontVtbl *lpVtbl;
    LONG refs;
    BSTR bad_bstr;
} BadNameFont;

static HRESULT WINAPI BNF_QI(IFont *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IFont)) {
        InterlockedIncrement(&((BadNameFont *)iface)->refs);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI BNF_AddRef(IFont *iface) { return (ULONG)InterlockedIncrement(&((BadNameFont *)iface)->refs); }
static ULONG WINAPI BNF_Release(IFont *iface) { return (ULONG)InterlockedDecrement(&((BadNameFont *)iface)->refs); }
static HRESULT WINAPI BNF_get_Name(IFont *iface, BSTR *p) { *p = ((BadNameFont *)iface)->bad_bstr; return S_OK; }
static HRESULT WINAPI BNF_get_Size(IFont *iface, CY *p) { (void)iface; p->int64 = 100000; return S_OK; }
static HRESULT WINAPI BNF_get_BOOL(IFont *iface, BOOL *p) { (void)iface; *p = FALSE; return S_OK; }
static HRESULT WINAPI BNF_get_SHORT(IFont *iface, SHORT *p) { (void)iface; *p = 400; return S_OK; }
static HRESULT WINAPI BNF_Stub(IFont *iface) { (void)iface; return E_NOTIMPL; }

static IFontVtbl g_bnf_vtbl = {
    BNF_QI, BNF_AddRef, BNF_Release,
    BNF_get_Name, (void *)BNF_Stub,
    BNF_get_Size, (void *)BNF_Stub,
    BNF_get_BOOL, (void *)BNF_Stub,
    BNF_get_BOOL, (void *)BNF_Stub,
    BNF_get_BOOL, (void *)BNF_Stub,
    BNF_get_BOOL, (void *)BNF_Stub,
    BNF_get_SHORT, (void *)BNF_Stub,
    BNF_get_SHORT, (void *)BNF_Stub,
    (void *)BNF_Stub, (void *)BNF_Stub, (void *)BNF_Stub,
    (void *)BNF_Stub, (void *)BNF_Stub, (void *)BNF_Stub,
    (void *)BNF_Stub, (void *)BNF_Stub
};

typedef struct ReentCustUnk {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    ITypeInfo2 *reenter_ti;
    ITypeLib2 *reenter_tl;
    const GUID *reenter_guid;
    int reentered;
    HRESULT reenter_hr;
    void *flip_ro_page;
} ReentCustUnk;

static jmp_buf g_rev_jmp;
static volatile LONG g_rev_armed = 0;
static volatile DWORD g_rev_code = 0;
static LONG CALLBACK rev_av_veh(EXCEPTION_POINTERS *ep)
{
    if (g_rev_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        g_rev_code = ep->ExceptionRecord->ExceptionCode;
        g_rev_armed = 0;
        longjmp(g_rev_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static HRESULT WINAPI RCU_QI(IUnknown *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&((ReentCustUnk *)iface)->refs);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI RCU_AddRef(IUnknown *iface)
{
    ReentCustUnk *u = (ReentCustUnk *)iface;
    ULONG r = (ULONG)InterlockedIncrement(&u->refs);
    if (!u->reentered) {
        if (u->reenter_ti && u->reenter_guid) {
            u->reentered = 1;
            VARIANT v2;
            VariantInit(&v2);
            u->reenter_hr = ITypeInfo2_GetCustData(u->reenter_ti, u->reenter_guid, &v2);
            VariantClear(&v2);
        } else if (u->reenter_tl && u->reenter_guid) {
            u->reentered = 1;
            VARIANT v2;
            VariantInit(&v2);
            u->reenter_hr = ITypeLib2_GetCustData(u->reenter_tl, u->reenter_guid, &v2);
            VariantClear(&v2);
        }
    }
    if (u->flip_ro_page) {
        DWORD old = 0;
        VirtualProtect(u->flip_ro_page, 4096, PAGE_READONLY, &old);
    }
    return r;
}
static ULONG WINAPI RCU_Release(IUnknown *iface)
{
    return (ULONG)InterlockedDecrement(&((ReentCustUnk *)iface)->refs);
}
static IUnknownVtbl g_rcu_vtbl = { RCU_QI, RCU_AddRef, RCU_Release };

static void test_review_findings(void *ro_page, void *noacc_page)
{
    (void)ro_page;
    /* Finding #2: OleFontImpl::IsEqual with NOACCESS BSTR returned by guest IFont::get_Name */
    IFont *f1 = NULL, *f2 = NULL;
    CHECK(OleCreateFontIndirect(NULL, &IID_IFont, (void **)&f1) == S_OK && f1, "Rev#2: OleCreateFontIndirect f1");
    CHECK(OleCreateFontIndirect(NULL, &IID_IFont, (void **)&f2) == S_OK && f2, "Rev#2: OleCreateFontIndirect f2");
    if (f1 && f2) {
        BadNameFont bnf = { &g_bnf_vtbl, 1, (BSTR)noacc_page };
        HRESULT hr = IFont_IsEqual(f1, (IFont *)&bnf);
        CHECK(hr == S_FALSE, "Rev#2: OleFontImpl::IsEqual NOACCESS guest BSTR returns S_FALSE (no fatal)");
        CHECK(IFont_IsEqual(f1, f2) == S_OK, "Rev#2: OleFontImpl::IsEqual valid succeeds after bad BSTR");
    }
    if (f2) IFont_Release(f2);
    if (f1) IFont_Release(f1);

    /* Findings #3 & #4: CreateTypeInfo2::SetCustData NOACCESS GUID* +
     *                   CreateTypeInfoView/CreateTypeLibView::GetCustData re-entrant AddRef + RO VARIANT* */
    HMODULE oa = GetModuleHandleA("oleaut32.dll");
    PFN_OACreateTypeLib2 pCreate = oa ? (PFN_OACreateTypeLib2)(void *)GetProcAddress(oa, "OACreateTypeLib2") : NULL;
    if (pCreate) {
        ICreateTypeLib2 *lib = NULL;
        if (pCreate(SYS_WIN32, L"h9_w4a1_cust.tlb", &lib) == S_OK && lib) {
            ICreateTypeInfo *ti1 = NULL;
            ICreateTypeInfo2 *ti2 = NULL;
            ITypeInfo2 *tiv2 = NULL;
            ITypeLib2 *tlv2 = NULL;
            ICreateTypeLib2_QueryInterface(lib, &IID_ITypeLib2, (void **)&tlv2);
            if (ICreateTypeLib2_CreateTypeInfo(lib, (LPOLESTR)L"CustIface", TKIND_INTERFACE, &ti1) == S_OK && ti1) {
                ICreateTypeInfo_QueryInterface(ti1, &IID_ICreateTypeInfo2, (void **)&ti2);
                ICreateTypeInfo_QueryInterface(ti1, &IID_ITypeInfo2, (void **)&tiv2);
            }

            static const GUID kCustGuid1 = { 0x11223344, 0x5566, 0x7788, { 0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01 } };
            static const GUID kCustGuid2 = { 0x11223344, 0x5566, 0x7788, { 0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x02 } };

            if (ti2 && tiv2) {
                VARIANT vi;
                VariantInit(&vi);
                vi.vt = VT_I4;
                vi.lVal = 42;
                /* Finding #3: NOACCESS GUID* to ICreateTypeInfo2::SetCustData */
                HRESULT hr = ICreateTypeInfo2_SetCustData(ti2, (const GUID *)noacc_page, &vi);
                CHECK(hr == E_INVALIDARG, "Rev#3: CreateTypeInfo2::SetCustData NOACCESS GUID -> E_INVALIDARG");

                /* Finding #4 (TypeInfo): re-entrant VT_UNKNOWN AddRef + mid-call RO flip rollback */
                ReentCustUnk rcu = { &g_rcu_vtbl, 1, NULL, NULL, NULL, 0, E_FAIL, NULL };
                VARIANT vu;
                VariantInit(&vu);
                vu.vt = VT_UNKNOWN;
                vu.punkVal = (IUnknown *)&rcu;
                CHECK(ICreateTypeInfo2_SetCustData(ti2, &kCustGuid1, &vu) == S_OK, "Rev#4: TI SetCustData VT_UNKNOWN");
                CHECK(rcu.refs == 2, "Rev#4: TI SetCustData holds ref");

                rcu.reenter_ti = tiv2;
                rcu.reenter_guid = &kCustGuid1;
                VARIANT out_v;
                VariantInit(&out_v);
                hr = ITypeInfo2_GetCustData(tiv2, &kCustGuid1, &out_v);
                CHECK(hr == S_OK && out_v.vt == VT_UNKNOWN && out_v.punkVal == (IUnknown *)&rcu,
                      "Rev#4: TI GetCustData re-entrant AddRef succeeds without deadlock");
                CHECK(rcu.reentered == 1 && rcu.reenter_hr == S_OK, "Rev#4: TI GetCustData nested call succeeded");
                VariantClear(&out_v);

                /* Mid-call flip of out VARIANT* to RO inside AddRef must roll back tmp ref & raise clean AV */
                void *flip_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (flip_pg) {
                    PVOID veh = AddVectoredExceptionHandler(1, rev_av_veh);
                    rcu.reenter_ti = NULL;
                    rcu.flip_ro_page = flip_pg;
                    int faulted = 0;
                    g_rev_code = 0;
                    if (setjmp(g_rev_jmp) == 0) {
                        g_rev_armed = 1;
                        ITypeInfo2_GetCustData(tiv2, &kCustGuid1, (VARIANT *)flip_pg);
                        g_rev_armed = 0;
                    } else {
                        faulted = 1;
                    }
                    if (veh) RemoveVectoredExceptionHandler(veh);
                    rcu.flip_ro_page = NULL;
                    VirtualFree(flip_pg, 0, MEM_RELEASE);
                    CHECK(faulted == 1 && g_rev_code == STATUS_ACCESS_VIOLATION,
                          "Rev#4: TI GetCustData mid-call RO flip raises clean AV");
                    CHECK(rcu.refs == 2, "Rev#4: TI GetCustData mid-call RO flip leaked no ref");
                }

                /* Replace custom datum to release rcu before stack unwind */
                CHECK(ICreateTypeInfo2_SetCustData(ti2, &kCustGuid1, &vi) == S_OK, "Rev#4: TI SetCustData replace");
                CHECK(rcu.refs == 1, "Rev#4: TI SetCustData replace released old VT_UNKNOWN");
            }

            if (tlv2) {
                VARIANT vi;
                VariantInit(&vi);
                vi.vt = VT_I4;
                vi.lVal = 99;
                HRESULT hr = ICreateTypeLib2_SetCustData(lib, (const GUID *)noacc_page, &vi);
                CHECK(hr == E_INVALIDARG, "Rev#3: CreateTypeLib2::SetCustData NOACCESS GUID -> E_INVALIDARG");

                /* Finding #4 (TypeLib): re-entrant VT_UNKNOWN AddRef + mid-call RO flip rollback */
                ReentCustUnk rcu = { &g_rcu_vtbl, 1, NULL, NULL, NULL, 0, E_FAIL, NULL };
                VARIANT vu;
                VariantInit(&vu);
                vu.vt = VT_UNKNOWN;
                vu.punkVal = (IUnknown *)&rcu;
                CHECK(ICreateTypeLib2_SetCustData(lib, &kCustGuid2, &vu) == S_OK, "Rev#4: TL SetCustData VT_UNKNOWN");
                CHECK(rcu.refs == 2, "Rev#4: TL SetCustData holds ref");

                rcu.reenter_tl = tlv2;
                rcu.reenter_guid = &kCustGuid2;
                VARIANT out_v;
                VariantInit(&out_v);
                hr = ITypeLib2_GetCustData(tlv2, &kCustGuid2, &out_v);
                CHECK(hr == S_OK && out_v.vt == VT_UNKNOWN && out_v.punkVal == (IUnknown *)&rcu,
                      "Rev#4: TL GetCustData re-entrant AddRef succeeds without deadlock");
                CHECK(rcu.reentered == 1 && rcu.reenter_hr == S_OK, "Rev#4: TL GetCustData nested call succeeded");
                VariantClear(&out_v);

                void *flip_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (flip_pg) {
                    PVOID veh = AddVectoredExceptionHandler(1, rev_av_veh);
                    rcu.reenter_tl = NULL;
                    rcu.flip_ro_page = flip_pg;
                    int faulted = 0;
                    g_rev_code = 0;
                    if (setjmp(g_rev_jmp) == 0) {
                        g_rev_armed = 1;
                        ITypeLib2_GetCustData(tlv2, &kCustGuid2, (VARIANT *)flip_pg);
                        g_rev_armed = 0;
                    } else {
                        faulted = 1;
                    }
                    if (veh) RemoveVectoredExceptionHandler(veh);
                    rcu.flip_ro_page = NULL;
                    VirtualFree(flip_pg, 0, MEM_RELEASE);
                    CHECK(faulted == 1 && g_rev_code == STATUS_ACCESS_VIOLATION,
                          "Rev#4: TL GetCustData mid-call RO flip raises clean AV");
                    CHECK(rcu.refs == 2, "Rev#4: TL GetCustData mid-call RO flip leaked no ref");
                }

                CHECK(ICreateTypeLib2_SetCustData(lib, &kCustGuid2, &vi) == S_OK, "Rev#4: TL SetCustData replace");
                CHECK(rcu.refs == 1, "Rev#4: TL SetCustData replace released old VT_UNKNOWN");
            }

            if (tiv2) ITypeInfo2_Release(tiv2);
            if (ti2) ICreateTypeInfo2_Release(ti2);
            if (ti1) ICreateTypeInfo_Release(ti1);
            if (tlv2) ITypeLib2_Release(tlv2);
            ICreateTypeLib2_Release(lib);
        }
    }

    /* Finding #1: ADOStreamObj::Write with binary SAFEARRAY (off-lock snapshot) */
    void *ado = NULL;
    if (CoCreateInstance(&CLSID_ADOStream_, NULL, CLSCTX_INPROC_SERVER, &IID__Stream_, &ado) == S_OK && ado) {
        ADOStreamVtbl *vt = *(ADOStreamVtbl **)ado;
        VARIANT vempty;
        VariantInit(&vempty);
        CHECK(vt->put_Type(ado, 1 /* adTypeBinary */) == S_OK, "Rev#1: ADOStream put_Type binary");
        CHECK(vt->Open(ado, vempty, 0, -1, NULL, NULL) == S_OK, "Rev#1: ADOStream Open");
        SAFEARRAYBOUND b = { 16, 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_UI1, 1, &b);
        CHECK(sa != NULL, "Rev#1: SafeArrayCreate VT_UI1");
        if (sa) {
            uint8_t *raw = NULL;
            if (SafeArrayAccessData(sa, (void **)&raw) == S_OK && raw) {
                for (int i = 0; i < 16; i++) raw[i] = (uint8_t)(0x40 + i);
                SafeArrayUnaccessData(sa);
            }
            VARIANT vbuf;
            VariantInit(&vbuf);
            vbuf.vt = VT_ARRAY | VT_UI1;
            vbuf.parray = sa;
            CHECK(vt->Write(ado, vbuf) == S_OK, "Rev#1: ADOStream Write binary SAFEARRAY");
            CHECK(vt->put_Position(ado, 0) == S_OK, "Rev#1: ADOStream rewind");
            VARIANT vrd;
            VariantInit(&vrd);
            CHECK(vt->Read(ado, 16, &vrd) == S_OK && vrd.vt == (VT_ARRAY | VT_UI1) && vrd.parray,
                  "Rev#1: ADOStream Read back");
            if (vrd.vt == (VT_ARRAY | VT_UI1) && vrd.parray) {
                uint8_t *got = NULL;
                if (SafeArrayAccessData(vrd.parray, (void **)&got) == S_OK && got) {
                    int mismatch = 0;
                    for (int i = 0; i < 16; i++) if (got[i] != (uint8_t)(0x40 + i)) mismatch++;
                    CHECK(mismatch == 0, "Rev#1: ADOStream Write->Read data matches");
                    SafeArrayUnaccessData(vrd.parray);
                }
            }
            VariantClear(&vrd);
            SafeArrayDestroy(sa);
        }
        IUnknown_Release((IUnknown *)ado);
    }
}

int main(int argc, char **argv)
{
    int only_h9c13 = (argc > 1 && strcmp(argv[1], "h9c13") == 0);
    int only_font  = (argc > 1 && strcmp(argv[1], "font") == 0);
    int only_tlib  = (argc > 1 && strcmp(argv[1], "tlib") == 0);

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && noacc_page != NULL, "VirtualAlloc RO/NOACCESS pages");

    if (only_h9c13) {
        test_h9c13_txtrange_querystatus(ro_page);
        test_h9c13_stdprogress_getbindinfo(ro_page);
    } else if (only_font) {
        test_h9c9_fontpoint_advise(ro_page, noacc_page, 1);
    } else if (only_tlib) {
        test_h9c9_addreftypeinfo(ro_page, noacc_page, 1);
    } else {
        test_h9c13_txtrange_querystatus(ro_page);
        test_h9c13_stdprogress_getbindinfo(ro_page);
        test_h9c9_fontpoint_advise(ro_page, noacc_page, 1);
        test_h9c9_addreftypeinfo(ro_page, noacc_page, 1);
        test_h9c9_representative_and_stress(ro_page);
        test_review_findings(ro_page, noacc_page);
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (noacc_page) VirtualFree(noacc_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H9_W4A1_COM_LOCK_1440 OK (veh_hits=%ld)\n", (long)g_veh_hits);
        return 0;
    }
    fprintf(stderr, "TEST_H9_W4A1_COM_LOCK_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
