/*
 * Regression tests for Hunt-15 P4A UI / ComDlg / ComCtl / ComboBox / OLEAut-TypeLib / WinRT:
 *   - H15G-2:  Stack-allocated modal dialog state UAF across SEH unwind (PrintDlg/PageSetupDlg/ChooseColor/ChooseFont)
 *   - H15G-9:  RegisterClassNameW unprobed lpClassName & integer atom
 *   - H15G-10: il_write_stream (ImageList_WriteEx) retain handle at entry + null check
 *   - H15G-14: comdlg_print unprobed PRINTDLG/PRINTDLGEX/PAGESETUPDLG, post-modal writeback probe, NULL lp in WM_INITDIALOG
 *   - H15G-15: comdlg_extra modeless FindText unprobed s->fr + ChooseFont post-modal writeback probe
 *   - H15G-21: TypeInfo::Invoke / DispTypeInfoImpl::Invoke SEH cleanup + MSFT .tlb default name embedded NUL
 *   - H15G-27: WinRT RoOriginateLanguageException / SetRestrictedErrorInfo & EndpointPair::get_*HostName SEH leaks
 *   - H15G-28: ComboBox EN_CHANGE missing c->dead check after CBN_EDITCHANGE + buf SEH leak
 *   - H15G-29: ImageList_ReplaceIcon CopyIcon failure, TDM_NAVIGATE_PAGE cbSize, DoReaderMode snapshot
 *   - H15G-30: ILCreateFromPathW/A & GetFileTitleA bounded snapshot (no TOCTOU OOB)
 *   - H15G-31: ComDlg hooks validate tt_code_callable (builtin hooks invoked, not silently skipped)
 */
#define COBJMACROS
#include <windows.h>
#include <commdlg.h>
#include <commctrl.h>
#include <oaidl.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

/* Dynamically loaded comdlg32.dll exports (default test link omits -lcomdlg32) */
static BOOL    (WINAPI *g_PrintDlgW)(LPPRINTDLGW);
static HRESULT (WINAPI *g_PrintDlgExW)(LPPRINTDLGEXW);
static BOOL    (WINAPI *g_PageSetupDlgW)(LPPAGESETUPDLGW);
static BOOL    (WINAPI *g_ChooseColorW)(LPCHOOSECOLORW);
static BOOL    (WINAPI *g_ChooseFontW)(LPCHOOSEFONTW);
static HWND    (WINAPI *g_FindTextW)(LPFINDREPLACEW);
static DWORD   (WINAPI *g_CommDlgExtendedError)(void);

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

/* Shared SEH catch helper via VEH + setjmp/longjmp */
static jmp_buf g_seh_jb;
static volatile DWORD g_seh_want = 0;
static volatile DWORD g_seh_got = 0;

static LONG WINAPI h15g_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord && g_seh_want &&
        ep->ExceptionRecord->ExceptionCode == g_seh_want) {
        g_seh_got = ep->ExceptionRecord->ExceptionCode;
        g_seh_want = 0;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

__attribute__((noinline))
static void clobber_stack(void)
{
    volatile unsigned char buf[8192];
    memset((void *)buf, 0xDD, sizeof(buf));
    (void)buf[0];
}

/* ================================================================== Tracking COM objects */

typedef struct {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG throw_on_addref;
    DWORD throw_code;
} TrackUnk;

static HRESULT WINAPI tu_qi(IUnknown *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        self->lpVtbl->AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tu_addref(IUnknown *self)
{
    TrackUnk *t = (TrackUnk *)self;
    if (InterlockedExchange(&t->throw_on_addref, 0)) {
        RaiseException(t->throw_code, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&t->refs);
}
static ULONG WINAPI tu_release(IUnknown *self)
{
    TrackUnk *t = (TrackUnk *)self;
    return (ULONG)InterlockedDecrement(&t->refs);
}
static const IUnknownVtbl g_tu_vtbl = { tu_qi, tu_addref, tu_release };

/* ================================================================== H15G-21: TypeLib & Invoke SEH */

typedef struct {
    void *vtbl;
} ThrowCallee;

static HRESULT WINAPI tc_qi(void *self, REFIID riid, void **out)
{
    (void)self; (void)riid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tc_addref(void *self) { (void)self; return 1; }
static ULONG WINAPI tc_release(void *self) { (void)self; return 1; }
static HRESULT WINAPI tc_method_var(void *self, VARIANT v)
{
    (void)self; (void)v;
    RaiseException(0xE0150021u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI tc_method_unk(void *self, IUnknown *u)
{
    (void)self; (void)u;
    RaiseException(0xE0150021u, 0, 0, NULL);
    return S_OK;
}

static void *g_tc_var_vtbl[] = {
    (void *)tc_qi, (void *)tc_addref, (void *)tc_release, (void *)tc_method_var
};
static void *g_tc_unk_vtbl[] = {
    (void *)tc_qi, (void *)tc_addref, (void *)tc_release, (void *)tc_method_unk
};

typedef HRESULT (WINAPI *pCreateDispTypeInfo)(INTERFACEDATA *, LCID, ITypeInfo **);
typedef HRESULT (WINAPI *pCreateTypeLib2)(SYSKIND, LPCOLESTR, ICreateTypeLib2 **);
typedef HRESULT (WINAPI *pLoadTypeLibEx)(LPCOLESTR, REGKIND, ITypeLib **);

static void test_h15g_21_typelib(void)
{
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    CHECK(oa != NULL, "H15G-21 load oleaut32.dll");
    if (!oa) return;

    pCreateDispTypeInfo fnCDTI = (pCreateDispTypeInfo)(void *)GetProcAddress(oa, "CreateDispTypeInfo");
    pCreateTypeLib2 fnCTL2 = (pCreateTypeLib2)(void *)GetProcAddress(oa, "CreateTypeLib2");
    pLoadTypeLibEx fnLTLE = (pLoadTypeLibEx)(void *)GetProcAddress(oa, "LoadTypeLibEx");
    CHECK(fnCDTI && fnCTL2 && fnLTLE, "H15G-21 oleaut32 exports");
    if (!fnCDTI || !fnCTL2 || !fnLTLE) return;

    /* Part A: DispTypeInfoImpl::Invoke SEH cleanup of coerced VARIANT */
    {
        PARAMDATA pd = { (OLECHAR *)L"v", VT_VARIANT };
        METHODDATA md = { (OLECHAR *)L"Boom", &pd, 1, 3, CC_STDCALL, 1, DISPATCH_METHOD, VT_I4 };
        INTERFACEDATA id = { &md, 1 };
        ITypeInfo *ti = NULL;
        HRESULT hr = fnCDTI(&id, LOCALE_NEUTRAL, &ti);
        CHECK(hr == S_OK && ti != NULL, "H15G-21a CreateDispTypeInfo hr=0x%lx", (unsigned long)hr);
        if (ti) {
            TrackUnk tu = { &g_tu_vtbl, 1, 0, 0 };
            VARIANT arg;
            VariantInit(&arg);
            arg.vt = VT_UNKNOWN;
            arg.punkVal = (IUnknown *)&tu;
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            ThrowCallee obj = { g_tc_var_vtbl };

            g_seh_got = 0;
            g_seh_want = 0xE0150021u;
            if (setjmp(g_seh_jb) == 0) {
                ti->lpVtbl->Invoke(ti, &obj, 1, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
            }
            g_seh_want = 0;
            CHECK(g_seh_got == 0xE0150021u, "H15G-21a DispTypeInfoImpl::Invoke SEH caught (got=0x%lx)", (unsigned long)g_seh_got);
            CHECK(tu.refs == 1, "H15G-21a DispTypeInfoImpl::Invoke coerced VARIANT cleaned on SEH (refs=%ld)", (long)tu.refs);
            ti->lpVtbl->Release(ti);
        }
    }

    /* Part B + C: MSFT .tlb default names have NO embedded NUL, and TypeInfoImpl::Invoke cleans up on SEH */
    {
        WCHAR tmpdir[MAX_PATH], tlb1[MAX_PATH], tlb2[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(tlb1, L"%sh15g21_noname_%lu.tlb", tmpdir, (unsigned long)GetCurrentProcessId());
        wsprintfW(tlb2, L"%sh15g21_invoke_%lu.tlb", tmpdir, (unsigned long)GetCurrentProcessId());

        /* Part C: default library & type names without embedded trailing NUL */
        ICreateTypeLib2 *ctl = NULL;
        HRESULT hr = fnCTL2(SYS_WIN32, tlb1, &ctl);
        CHECK(hr == S_OK && ctl != NULL, "H15G-21c CreateTypeLib2 hr=0x%lx", (unsigned long)hr);
        if (ctl) {
            ICreateTypeInfo *cti = NULL;
            hr = ctl->lpVtbl->CreateTypeInfo(ctl, (LPOLESTR)L"", TKIND_INTERFACE, &cti);
            CHECK(hr == S_OK && cti != NULL, "H15G-21c CreateTypeInfo empty name hr=0x%lx", (unsigned long)hr);
            if (cti) {
                cti->lpVtbl->LayOut(cti);
                cti->lpVtbl->Release(cti);
            }
            hr = ctl->lpVtbl->SaveAllChanges(ctl);
            CHECK(hr == S_OK, "H15G-21c SaveAllChanges hr=0x%lx", (unsigned long)hr);
            ctl->lpVtbl->Release(ctl);

            ITypeLib *tl = NULL;
            hr = fnLTLE(tlb1, REGKIND_NONE, &tl);
            CHECK(hr == S_OK && tl != NULL, "H15G-21c LoadTypeLibEx hr=0x%lx", (unsigned long)hr);
            if (tl) {
                BSTR lname = NULL;
                hr = tl->lpVtbl->GetDocumentation(tl, -1, &lname, NULL, NULL, NULL);
                CHECK(hr == S_OK && lname != NULL && SysStringLen(lname) == 3 && wcscmp(lname, L"Lib") == 0,
                      "H15G-21c default lib name len=%u (want 3 'Lib')", lname ? (unsigned)SysStringLen(lname) : 999u);
                if (lname) SysFreeString(lname);

                ITypeInfo *ti = NULL;
                hr = tl->lpVtbl->GetTypeInfo(tl, 0, &ti);
                if (hr == S_OK && ti) {
                    BSTR tname = NULL;
                    hr = ti->lpVtbl->GetDocumentation(ti, -1, &tname, NULL, NULL, NULL);
                    CHECK(hr == S_OK && tname != NULL && SysStringLen(tname) == 1 && wcscmp(tname, L"T") == 0,
                          "H15G-21c default type name len=%u (want 1 'T')", tname ? (unsigned)SysStringLen(tname) : 999u);
                    if (tname) SysFreeString(tname);
                    ti->lpVtbl->Release(ti);
                } else {
                    CHECK(0, "H15G-21c GetTypeInfo(0) failed hr=0x%lx", (unsigned long)hr);
                }
                tl->lpVtbl->Release(tl);
            }
            /* Check raw MSFT name-table entry lengths in tlb1 (no embedded NUL in "Lib" or "T") */
            {
                HANDLE hf = CreateFileW(tlb1, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    DWORD sz = GetFileSize(hf, NULL), rd = 0;
                    BYTE *raw = (sz > 64 && sz < 65536) ? (BYTE *)malloc(sz) : NULL;
                    if (raw && ReadFile(hf, raw, sz, &rd, NULL) && rd == sz && memcmp(raw, "MSFT", 4) == 0) {
                        /* Find MSFT name table entry: 0xFF 0xFF 0xFF 0xFF 0xFF 0xFF 0xFF 0xFF <len> 0x00 <hash16> "Lib" */
                        int lib_len = -1, t_len = -1;
                        for (DWORD off = 0; off + 16 <= rd; off++) {
                            if (memcmp(raw + off, "\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF", 8) == 0 && raw[off + 9] == 0) {
                                int nlen = raw[off + 8];
                                if (off + 12 + 3 <= rd && memcmp(raw + off + 12, "Lib", 3) == 0) lib_len = nlen;
                                else if (off + 12 + 1 <= rd && raw[off + 12] == 'T' && nlen <= 2) t_len = nlen;
                            }
                        }
                        CHECK(lib_len == 3, "H15G-21c MSFT name table 'Lib' length byte == 3 (got %d)", lib_len);
                        CHECK(t_len == 1, "H15G-21c MSFT name table 'T' length byte == 1 (got %d)", t_len);
                    }
                    free(raw);
                    CloseHandle(hf);
                }
            }
            DeleteFileW(tlb1);
        }

        /* Part B: TypeInfoImpl::Invoke SEH cleanup (QI'd IDispatch held in sl[0].qi) */
        ICreateTypeLib2 *ctl2 = NULL;
        hr = fnCTL2(SYS_WIN32, tlb2, &ctl2);
        CHECK(hr == S_OK && ctl2 != NULL, "H15G-21b CreateTypeLib2 hr=0x%lx", (unsigned long)hr);
        if (ctl2) {
            ctl2->lpVtbl->SetName(ctl2, (LPOLESTR)L"H15G21Lib");
            ICreateTypeInfo *cti = NULL;
            hr = ctl2->lpVtbl->CreateTypeInfo(ctl2, (LPOLESTR)L"IH15G21", TKIND_INTERFACE, &cti);
            if (hr == S_OK && cti) {
                ELEMDESC param;
                memset(&param, 0, sizeof(param));
                param.tdesc.vt = VT_DISPATCH;
                param.paramdesc.wParamFlags = PARAMFLAG_FIN;

                FUNCDESC fd;
                memset(&fd, 0, sizeof(fd));
                fd.memid = 1;
                fd.funckind = FUNC_PUREVIRTUAL;
                fd.invkind = INVOKE_FUNC;
                fd.callconv = CC_STDCALL;
                fd.cParams = 1;
                fd.lprgelemdescParam = &param;
                fd.oVft = (SHORT)(3 * sizeof(void *));
                fd.elemdescFunc.tdesc.vt = VT_HRESULT;

                hr = cti->lpVtbl->AddFuncDesc(cti, 0, &fd);
                LPOLESTR names[2] = { (LPOLESTR)L"Boom", (LPOLESTR)L"u" };
                if (hr == S_OK) cti->lpVtbl->SetFuncAndParamNames(cti, 0, names, 2);
                cti->lpVtbl->LayOut(cti);
                cti->lpVtbl->Release(cti);
            }
            hr = ctl2->lpVtbl->SaveAllChanges(ctl2);
            ctl2->lpVtbl->Release(ctl2);

            ITypeLib *tl = NULL;
            hr = fnLTLE(tlb2, REGKIND_NONE, &tl);
            CHECK(hr == S_OK && tl != NULL, "H15G-21b LoadTypeLibEx hr=0x%lx", (unsigned long)hr);
            if (tl) {
                ITypeInfo *ti = NULL;
                hr = tl->lpVtbl->GetTypeInfo(tl, 0, &ti);
                CHECK(hr == S_OK && ti != NULL, "H15G-21b GetTypeInfo hr=0x%lx", (unsigned long)hr);
                if (ti) {
                    /* Pass VT_UNKNOWN; coerce() QIs or copies into sl[0].tmp/qi */
                    TrackUnk tu = { &g_tu_vtbl, 1, 0, 0 };
                    VARIANT arg;
                    VariantInit(&arg);
                    arg.vt = VT_UNKNOWN;
                    arg.punkVal = (IUnknown *)&tu;
                    DISPPARAMS dp = { &arg, NULL, 1, 0 };
                    ThrowCallee obj = { g_tc_unk_vtbl };

                    g_seh_got = 0;
                    g_seh_want = 0xE0150021u;
                    if (setjmp(g_seh_jb) == 0) {
                        ti->lpVtbl->Invoke(ti, &obj, 1, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
                    }
                    g_seh_want = 0;
                    CHECK(g_seh_got == 0xE0150021u, "H15G-21b TypeInfoImpl::Invoke SEH caught (got=0x%lx)", (unsigned long)g_seh_got);
                    CHECK(tu.refs == 1, "H15G-21b TypeInfoImpl::Invoke slot cleaned on SEH (refs=%ld)", (long)tu.refs);
                    ti->lpVtbl->Release(ti);
                }
                tl->lpVtbl->Release(tl);
            }
            DeleteFileW(tlb2);
        }
    }
}

/* ================================================================== H15G-27: WinRT SEH leaks */

static const GUID IID_IRestrictedErrorInfo_t = { 0x82BA7092, 0x4C88, 0x427D, { 0xA7, 0xBC, 0x16, 0xDD, 0x93, 0xFE, 0xB6, 0x7E } };
static const GUID IID_IErrorInfo_t           = { 0x1CF2B120, 0x547D, 0x101B, { 0x8E, 0x65, 0x08, 0x00, 0x2B, 0x2B, 0xD1, 0x19 } };
static const GUID IID_IEndpointPairFactory_t = { 0xb609d971, 0x64e0, 0x442b, { 0xaa, 0x6f, 0xcc, 0x8c, 0x8f, 0x18, 0x1f, 0x78 } };
static const GUID IID_IHostName_t            = { 0xbf8ecaad, 0xed96, 0x49a7, { 0x90, 0x84, 0xd4, 0x16, 0xca, 0xe8, 0x8d, 0xcb } };

typedef struct {
    void **vtbl;
    volatile LONG refs;
    volatile LONG arm_throw;
} ThrowErrorInfo;

static HRESULT WINAPI tei_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IErrorInfo_t)) {
        ThrowErrorInfo *t = (ThrowErrorInfo *)self;
        InterlockedIncrement(&t->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tei_addref(void *self) { return (ULONG)InterlockedIncrement(&((ThrowErrorInfo *)self)->refs); }
static ULONG WINAPI tei_release(void *self)
{
    ThrowErrorInfo *t = (ThrowErrorInfo *)self;
    LONG r = InterlockedDecrement(&t->refs);
    if (InterlockedExchange(&t->arm_throw, 0)) {
        RaiseException(0xE0150027u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI tei_stub(void *self, void *p) { (void)self; (void)p; return E_NOTIMPL; }
static void *g_tei_vtbl[] = {
    (void *)tei_qi, (void *)tei_addref, (void *)tei_release,
    (void *)tei_stub, (void *)tei_stub, (void *)tei_stub, (void *)tei_stub, (void *)tei_stub
};

typedef struct {
    void **vtbl;
    volatile LONG refs;
    int support_ei;
} MockREI;

static HRESULT WINAPI mrei_qi(void *self, REFIID riid, void **out)
{
    MockREI *m = (MockREI *)self;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRestrictedErrorInfo_t) ||
        (m->support_ei && IsEqualIID(riid, &IID_IErrorInfo_t))) {
        InterlockedIncrement(&m->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mrei_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockREI *)self)->refs); }
static ULONG WINAPI mrei_release(void *self) { return (ULONG)InterlockedDecrement(&((MockREI *)self)->refs); }
static HRESULT WINAPI mrei_details(void *self, BSTR *d, HRESULT *e, BSTR *r, BSTR *s)
{
    (void)self;
    if (d) *d = NULL;
    if (e) *e = E_FAIL;
    if (r) *r = NULL;
    if (s) *s = NULL;
    return S_OK;
}
static HRESULT WINAPI mrei_ref(void *self, BSTR *r) { (void)self; if (r) *r = NULL; return S_OK; }
static void *g_mrei_vtbl[] = {
    (void *)mrei_qi, (void *)mrei_addref, (void *)mrei_release,
    (void *)mrei_details, (void *)mrei_ref, (void *)tei_stub, (void *)tei_stub, (void *)tei_stub
};

/* Mock IHostName for EndpointPairObj */
typedef struct {
    void **vtbl;
    volatile LONG refs;
    volatile LONG throw_on_addref;
} MockHostName;

static HRESULT WINAPI mhn_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IHostName_t)) {
        InterlockedIncrement(&((MockHostName *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mhn_addref(void *self)
{
    MockHostName *m = (MockHostName *)self;
    if (InterlockedExchange(&m->throw_on_addref, 0)) {
        RaiseException(0xE0150027u, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mhn_release(void *self) { return (ULONG)InterlockedDecrement(&((MockHostName *)self)->refs); }
static HRESULT WINAPI mhn_stub(void *self) { (void)self; return E_NOTIMPL; }
static void *g_mhn_vtbl[] = {
    (void *)mhn_qi, (void *)mhn_addref, (void *)mhn_release,
    (void *)mhn_stub, (void *)mhn_stub, (void *)mhn_stub, /* IInspectable */
    (void *)mhn_stub, (void *)mhn_stub, (void *)mhn_stub, (void *)mhn_stub, (void *)mhn_stub, (void *)mhn_stub
};

typedef void *HSTRING_t;
typedef HRESULT (WINAPI *pWindowsCreateString)(LPCWSTR, UINT32, HSTRING_t *);
typedef HRESULT (WINAPI *pWindowsDeleteString)(HSTRING_t);
typedef HRESULT (WINAPI *pRoGetActivationFactory)(HSTRING_t, REFIID, void **);
typedef BOOL    (WINAPI *pRoOriginateLanguageException)(HRESULT, HSTRING_t, IUnknown *);
typedef HRESULT (WINAPI *pSetRestrictedErrorInfo)(void *);
typedef HRESULT (WINAPI *pSetErrorInfo)(ULONG, void *);

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *CreateEndpointPair)(void *, void *, HSTRING_t, void *, HSTRING_t, void **);
} IEndpointPairFactoryVtbl_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_LocalHostName)(void *, void **);
    HRESULT (WINAPI *put_LocalHostName)(void *, void *);
    HRESULT (WINAPI *get_LocalServiceName)(void *, HSTRING_t *);
    HRESULT (WINAPI *put_LocalServiceName)(void *, HSTRING_t);
    HRESULT (WINAPI *get_RemoteHostName)(void *, void **);
    HRESULT (WINAPI *put_RemoteHostName)(void *, void *);
} IEndpointPairVtbl_t;

static void test_h15g_27_winrt_seh(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(cb != NULL && ole != NULL, "H15G-27 load combase/ole32");
    if (!cb || !ole) return;

    pWindowsCreateString fnWCS = (pWindowsCreateString)(void *)GetProcAddress(cb, "WindowsCreateString");
    pWindowsDeleteString fnWDS = (pWindowsDeleteString)(void *)GetProcAddress(cb, "WindowsDeleteString");
    pRoGetActivationFactory fnRGAF = (pRoGetActivationFactory)(void *)GetProcAddress(cb, "RoGetActivationFactory");
    pRoOriginateLanguageException fnROLE = (pRoOriginateLanguageException)(void *)GetProcAddress(cb, "RoOriginateLanguageException");
    pSetRestrictedErrorInfo fnSREI = (pSetRestrictedErrorInfo)(void *)GetProcAddress(cb, "SetRestrictedErrorInfo");
    pSetErrorInfo fnSEI = (pSetErrorInfo)(void *)GetProcAddress(ole, "SetErrorInfo");
    CHECK(fnWCS && fnWDS && fnRGAF && fnROLE && fnSREI && fnSEI, "H15G-27 exports");
    if (!fnWCS || !fnWDS || !fnRGAF || !fnROLE || !fnSREI || !fnSEI) return;

    /* Part A1: originate() leaks RestrictedError*e (holding language ref) if SetErrorInfo unwinds via SEH */
    {
        ThrowErrorInfo prev = { g_tei_vtbl, 1, 0 };
        TrackUnk lang = { &g_tu_vtbl, 1, 0, 0 };
        fnSEI(0, &prev);
        prev.arm_throw = 1;

        g_seh_got = 0;
        g_seh_want = 0xE0150027u;
        if (setjmp(g_seh_jb) == 0) {
            fnROLE(E_FAIL, NULL, (IUnknown *)&lang);
        }
        g_seh_want = 0;
        fnSEI(0, NULL);
        CHECK(g_seh_got == 0xE0150027u, "H15G-27a1 RoOriginateLanguageException SEH caught");
        CHECK(lang.refs == 1, "H15G-27a1 originate() released e/language on SEH (refs=%ld)", (long)lang.refs);
    }

    /* Part A2: SetRestrictedErrorInfo wrapper path leaks w/e on SEH */
    {
        ThrowErrorInfo prev = { g_tei_vtbl, 1, 0 };
        MockREI rei = { g_mrei_vtbl, 1, 0 };
        fnSEI(0, &prev);
        prev.arm_throw = 1;

        g_seh_got = 0;
        g_seh_want = 0xE0150027u;
        if (setjmp(g_seh_jb) == 0) {
            fnSREI(&rei);
        }
        g_seh_want = 0;
        fnSEI(0, NULL);
        CHECK(g_seh_got == 0xE0150027u, "H15G-27a2 SetRestrictedErrorInfo wrapper SEH caught");
        CHECK(rei.refs == 1, "H15G-27a2 SetRestrictedErrorInfo released w/e on SEH (refs=%ld)", (long)rei.refs);
    }

    /* Part A3: SetRestrictedErrorInfo direct IErrorInfo path leaks ei on SEH */
    {
        ThrowErrorInfo prev = { g_tei_vtbl, 1, 0 };
        MockREI rei = { g_mrei_vtbl, 1, 1 };
        fnSEI(0, &prev);
        prev.arm_throw = 1;

        g_seh_got = 0;
        g_seh_want = 0xE0150027u;
        if (setjmp(g_seh_jb) == 0) {
            fnSREI(&rei);
        }
        g_seh_want = 0;
        fnSEI(0, NULL);
        CHECK(g_seh_got == 0xE0150027u, "H15G-27a3 SetRestrictedErrorInfo direct EI SEH caught");
        CHECK(rei.refs == 1, "H15G-27a3 SetRestrictedErrorInfo released ei on SEH (refs=%ld)", (long)rei.refs);
    }

    /* Part B: EndpointPairObj::get_LocalHostName / get_RemoteHostName ComBox SEH leak */
    {
        HSTRING_t cls = NULL;
        fnWCS(L"Windows.Networking.EndpointPair", 31, &cls);
        void *fac_raw = NULL;
        HRESULT hr = fnRGAF(cls, &IID_IEndpointPairFactory_t, &fac_raw);
        fnWDS(cls);
        CHECK(hr == S_OK && fac_raw != NULL, "H15G-27b RoGetActivationFactory EndpointPair hr=0x%lx", (unsigned long)hr);
        if (fac_raw) {
            IEndpointPairFactoryVtbl_t *fvt = *(IEndpointPairFactoryVtbl_t **)fac_raw;
            MockHostName lh = { g_mhn_vtbl, 1, 0 };
            MockHostName rh = { g_mhn_vtbl, 1, 0 };
            HSTRING_t svc = NULL;
            fnWCS(L"80", 2, &svc);
            void *ep_raw = NULL;
            hr = fvt->CreateEndpointPair(fac_raw, &lh, svc, &rh, svc, &ep_raw);
            fnWDS(svc);
            CHECK(hr == S_OK && ep_raw != NULL, "H15G-27b CreateEndpointPair hr=0x%lx", (unsigned long)hr);
            if (ep_raw) {
                IEndpointPairVtbl_t *evt = *(IEndpointPairVtbl_t **)ep_raw;
                void *out = NULL;

                lh.throw_on_addref = 1;
                g_seh_got = 0;
                g_seh_want = 0xE0150027u;
                if (setjmp(g_seh_jb) == 0) {
                    evt->get_LocalHostName(ep_raw, &out);
                }
                g_seh_want = 0;
                CHECK(g_seh_got == 0xE0150027u, "H15G-27b get_LocalHostName SEH caught");

                rh.throw_on_addref = 1;
                g_seh_got = 0;
                g_seh_want = 0xE0150027u;
                if (setjmp(g_seh_jb) == 0) {
                    evt->get_RemoteHostName(ep_raw, &out);
                }
                g_seh_want = 0;
                CHECK(g_seh_got == 0xE0150027u, "H15G-27b get_RemoteHostName SEH caught");

                evt->Release(ep_raw);
                CHECK(lh.refs == 1, "H15G-27b get_LocalHostName ComBox cleaned on SEH (lh.refs=%ld)", (long)lh.refs);
                CHECK(rh.refs == 1, "H15G-27b get_RemoteHostName ComBox cleaned on SEH (rh.refs=%ld)", (long)rh.refs);
            }
            fvt->Release(fac_raw);
        }
    }
}

/* ================================================================== H15G-29 & H15G-10 & H15G-9: ComCtl32 */

typedef struct {
    const IStreamVtbl *lpVtbl;
    volatile LONG refs;
    HIMAGELIST himl_to_destroy;
    int destroyed;
    ULONG total_written;
} DestroyOnWriteStream;

static HRESULT WINAPI dws_qi(IStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IStream)) { InterlockedIncrement(&((DestroyOnWriteStream *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dws_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((DestroyOnWriteStream *)s)->refs); }
static ULONG WINAPI dws_release(IStream *s) { return (ULONG)InterlockedDecrement(&((DestroyOnWriteStream *)s)->refs); }
static HRESULT WINAPI dws_read(IStream *s, void *pv, ULONG cb, ULONG *pcb) { (void)s; (void)pv; (void)cb; if (pcb) *pcb = 0; return S_FALSE; }
static HRESULT WINAPI dws_write(IStream *s, const void *pv, ULONG cb, ULONG *pcb)
{
    DestroyOnWriteStream *d = (DestroyOnWriteStream *)s;
    (void)pv;
    if (d->himl_to_destroy && !d->destroyed) {
        d->destroyed = 1;
        ImageList_Destroy(d->himl_to_destroy);
    }
    d->total_written += cb;
    if (pcb) *pcb = cb;
    return S_OK;
}
static const IStreamVtbl g_dws_vtbl = {
    dws_qi, dws_addref, dws_release, dws_read, dws_write,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

static volatile int g_td_navigated = 0;
static HRESULT CALLBACK td_bad_nav_cb(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, LONG_PTR ref)
{
    (void)wp; (void)lp; (void)ref;
    if (msg == TDN_CREATED) {
        TASKDIALOGCONFIG nc;
        memset(&nc, 0, sizeof(nc));
        nc.cbSize = sizeof(nc) - 4; /* invalid cbSize! */
        nc.pszWindowTitle = L"BAD_NAV";
        nc.pszMainInstruction = L"Should be rejected";
        SendMessageW(hwnd, TDM_NAVIGATE_PAGE, 0, (LPARAM)&nc);
        SendMessageW(hwnd, TDM_CLICK_BUTTON, IDOK, 0);
    } else if (msg == TDN_NAVIGATED) {
        g_td_navigated = 1;
    }
    return S_OK;
}

typedef struct {
    UINT cbSize;
    HWND hwnd;
    DWORD fFlags;
    LPRECT prc;
    void *pfnScroll;
    void *pfnTranslateDispatch;
    LPARAM lParam;
} READERMODEINFO_t;

static BOOL CALLBACK dummy_scroll_cb(READERMODEINFO_t *prmi, int dx, int dy)
{
    (void)prmi; (void)dx; (void)dy;
    return TRUE;
}

static HANDLE activate_cc6_ctx(char *mpath, size_t msz, ULONG_PTR *cookie)
{
    static const char xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "<assemblyIdentity type=\"win32\" name=\"Titania.H15G.UI\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
        "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>\n";
    char td[MAX_PATH];
    GetTempPathA(MAX_PATH, td);
    snprintf(mpath, msz, "%sh15g_cc6_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, xml, (DWORD)(sizeof(xml) - 1), &wr, NULL); CloseHandle(hf); }
    ACTCTXA act = { sizeof(act) }; act.lpSource = mpath;
    HANDLE h = CreateActCtxA(&act);
    if (h != INVALID_HANDLE_VALUE && !ActivateActCtx(h, cookie)) { ReleaseActCtx(h); h = INVALID_HANDLE_VALUE; }
    return h;
}

static void test_h15g_comctl32(void *noaccess)
{
    char mpath[MAX_PATH] = { 0 };
    ULONG_PTR cookie = 0;
    HANDLE hact = activate_cc6_ctx(mpath, sizeof(mpath), &cookie);
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "comctl32 v6 loaded");
    if (!cc) {
        if (hact != INVALID_HANDLE_VALUE) { DeactivateActCtx(0, cookie); ReleaseActCtx(hact); }
        if (mpath[0]) DeleteFileA(mpath);
        return;
    }

    /* H15G-29a: ImageList_ReplaceIcon rejects invalid icon (CopyIcon failure) */
    {
        HIMAGELIST himl = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 1, 1);
        CHECK(himl != NULL, "H15G-29a ImageList_Create");
        if (himl) {
            int idx = ImageList_ReplaceIcon(himl, -1, (HICON)(uintptr_t)0xDEADBEEFu);
            int cnt = ImageList_GetImageCount(himl);
            CHECK(idx == -1 && cnt == 0, "H15G-29a ImageList_ReplaceIcon invalid icon -> -1, count=0 (got idx=%d cnt=%d)", idx, cnt);
            ImageList_Destroy(himl);
        }
    }

    /* H15G-29b: TDM_NAVIGATE_PAGE validates cbSize */
    {
        typedef HRESULT (WINAPI *pTDI)(const TASKDIALOGCONFIG *, int *, int *, BOOL *);
        pTDI fnTDI = (pTDI)(void *)GetProcAddress(cc, "TaskDialogIndirect");
        CHECK(fnTDI != NULL, "H15G-29b TaskDialogIndirect export");
        if (fnTDI) {
            TASKDIALOGCONFIG cfg;
            memset(&cfg, 0, sizeof(cfg));
            cfg.cbSize = sizeof(cfg);
            cfg.pszWindowTitle = L"H15G29_TD";
            cfg.pszMainInstruction = L"Initial";
            cfg.dwCommonButtons = TDCBF_OK_BUTTON;
            cfg.pfCallback = td_bad_nav_cb;
            int btn = 0;
            g_td_navigated = 0;
            HRESULT hr = fnTDI(&cfg, &btn, NULL, NULL);
            CHECK(hr == S_OK && btn == IDOK && g_td_navigated == 0,
                  "H15G-29b TDM_NAVIGATE_PAGE rejects bad cbSize (hr=0x%lx btn=%d nav=%d)",
                  (unsigned long)hr, btn, g_td_navigated);
        }
    }

    /* H15G-29c: DoReaderMode snapshot */
    {
        typedef void (WINAPI *pDRM)(READERMODEINFO_t *);
        pDRM fnDRM = (pDRM)(void *)GetProcAddress(cc, "DoReaderMode");
        if (!fnDRM) fnDRM = (pDRM)(void *)GetProcAddress(cc, (LPCSTR)(uintptr_t)383);
        CHECK(fnDRM != NULL, "H15G-29c DoReaderMode export");
        if (fnDRM) {
            HWND w = CreateWindowW(L"STATIC", L"rm", WS_POPUP, 0, 0, 40, 40, NULL, NULL, NULL, NULL);
            RECT rc = { 0, 0, 40, 40 };
            READERMODEINFO_t rmi;
            memset(&rmi, 0, sizeof(rmi));
            rmi.cbSize = sizeof(rmi);
            rmi.hwnd = w;
            rmi.prc = &rc;
            rmi.pfnScroll = (void *)dummy_scroll_cb;
            SetLastError(12345);
            fnDRM(&rmi);
            CHECK(GetLastError() == 0, "H15G-29c DoReaderMode valid call sets LastError=0 (got %lu)", (unsigned long)GetLastError());

            g_seh_got = 0;
            g_seh_want = STATUS_ACCESS_VIOLATION;
            if (setjmp(g_seh_jb) == 0) {
                fnDRM((READERMODEINFO_t *)noaccess);
            }
            g_seh_want = 0;
            CHECK(g_seh_got == STATUS_ACCESS_VIOLATION, "H15G-29c DoReaderMode(noaccess) raises AV");
            if (w) DestroyWindow(w);
        }
    }

    /* H15G-10: ImageList_WriteEx retains handle at entry; survives destroy during Write + rejects destroyed handle */
    {
        typedef HRESULT (WINAPI *pILWEx)(HIMAGELIST, DWORD, IStream *);
        pILWEx fnILWEx = (pILWEx)(void *)GetProcAddress(cc, "ImageList_WriteEx");
        CHECK(fnILWEx != NULL, "H15G-10 ImageList_WriteEx export");
        if (fnILWEx) {
            HIMAGELIST himl = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 1, 1);
            HBITMAP bmp = CreateBitmap(16, 16, 1, 32, NULL);
            HBITMAP msk = CreateBitmap(16, 16, 1, 1, NULL);
            if (himl && bmp && msk) ImageList_Add(himl, bmp, msk);
            if (bmp) DeleteObject(bmp);
            if (msk) DeleteObject(msk);

            DestroyOnWriteStream stm = { &g_dws_vtbl, 1, himl, 0, 0 };
            HRESULT hr = fnILWEx(himl, ILP_NORMAL, (IStream *)&stm);
            CHECK(hr == S_OK && stm.destroyed == 1 && stm.total_written > 0,
                  "H15G-10 ImageList_WriteEx survives ImageList_Destroy during Write (hr=0x%lx wr=%lu)",
                  (unsigned long)hr, (unsigned long)stm.total_written);

            /* Destroyed handle now returns E_INVALIDARG cleanly */
            stm.himl_to_destroy = NULL;
            hr = fnILWEx(himl, ILP_NORMAL, (IStream *)&stm);
            CHECK(hr == E_INVALIDARG, "H15G-10 ImageList_WriteEx on destroyed handle -> E_INVALIDARG (got 0x%lx)", (unsigned long)hr);
        }
    }

    /* H15G-9: RegisterClassNameW rejects atom and unmapped pointer */
    {
        typedef BOOL (WINAPI *pRCN)(LPCWSTR);
        pRCN fnRCN = (pRCN)(void *)GetProcAddress(cc, "RegisterClassNameW");
        CHECK(fnRCN != NULL, "H15G-9 RegisterClassNameW export");
        if (fnRCN) {
            BOOL r1 = fnRCN((LPCWSTR)(uintptr_t)0x1234);
            BOOL r2 = fnRCN((LPCWSTR)noaccess);
            BOOL r3 = fnRCN(L"SysListView32");
            CHECK(!r1 && !r2 && r3, "H15G-9 RegisterClassNameW atom=%d noaccess=%d valid=%d", r1, r2, r3);
        }
    }

    if (hact != INVALID_HANDLE_VALUE) { DeactivateActCtx(0, cookie); ReleaseActCtx(hact); }
    if (mpath[0]) DeleteFileA(mpath);
}

/* ================================================================== H15G-31: ComDlg hooks tt_code_callable */

typedef struct {
    const wchar_t *title;
    int got_scroll;
} H31DriverArg;

static DWORD WINAPI h31_modal_driver(LPVOID arg)
{
    H31DriverArg *a = (H31DriverArg *)arg;
    HWND d = NULL;
    for (int i = 0; i < 200; i++) {
        d = FindWindowW(L"#32770", a->title);
        if (d) break;
        Sleep(5);
    }
    if (d) {
        SetScrollRange(d, SB_HORZ, 0, 100, FALSE);
        SendMessageW(d, WM_NULL, 42, 0);
        a->got_scroll = GetScrollPos(d, SB_HORZ);
        PostMessageW(d, WM_COMMAND, IDCANCEL, 0);
    }
    return 0;
}

static void test_h15g_31_hook_callable(HWND owner)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    void *fnSetScrollPos = (void *)GetProcAddress(u32, "SetScrollPos");
    void *fnPostMessageW = (void *)GetProcAddress(u32, "PostMessageW");
    CHECK(fnSetScrollPos != NULL && fnPostMessageW != NULL, "H15G-31 builtin user32 hooks");
    if (!fnSetScrollPos || !fnPostMessageW) return;

    /* comdlg_extra.cpp: FindTextW with builtin PostMessageW hook (modeless, instant) */
    {
        WCHAR buf[64] = L"abc";
        FINDREPLACEW fr;
        memset(&fr, 0, sizeof(fr));
        fr.lStructSize = sizeof(fr);
        fr.hwndOwner = owner;
        fr.Flags = FR_ENABLEHOOK;
        fr.lpstrFindWhat = buf;
        fr.wFindWhatLen = 64;
        fr.lpfnHook = (LPFRHOOKPROC)fnPostMessageW;
        HWND hdlg = g_FindTextW(&fr);
        CHECK(hdlg != NULL, "H15G-31 FindTextW created");
        if (hdlg) {
            MSG m;
            BOOL posted = PeekMessageW(&m, hdlg, WM_INITDIALOG, WM_INITDIALOG, PM_REMOVE);
            CHECK(posted, "H15G-31 FindTextW invoked builtin PostMessageW hook via tt_code_callable");
            DestroyWindow(hdlg);
            while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}
        }
    }

    /* comdlg_print.cpp: PrintDlgW with builtin SetScrollPos hook */
    {
        PRINTDLGW pd;
        memset(&pd, 0, sizeof(pd));
        pd.lStructSize = sizeof(pd);
        pd.hwndOwner = owner;
        pd.Flags = PD_ENABLEPRINTHOOK;
        pd.lpfnPrintHook = (LPPRINTHOOKPROC)fnSetScrollPos;
        pd.nMinPage = 1; pd.nMaxPage = 5; pd.nFromPage = 1; pd.nToPage = 5; pd.nCopies = 1;
        H31DriverArg da = { L"Print", -1 };
        HANDLE th = CreateThread(NULL, 0, h31_modal_driver, &da, 0, NULL);
        g_PrintDlgW(&pd);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(da.got_scroll == 42, "H15G-31 PrintDlgW invoked builtin SetScrollPos hook (pos=%d)", da.got_scroll);
    }

    /* comdlg_extra.cpp: ChooseColorW with builtin SetScrollPos hook */
    {
        DWORD cust[16] = { 0 };
        CHOOSECOLORW cc;
        memset(&cc, 0, sizeof(cc));
        cc.lStructSize = sizeof(cc);
        cc.hwndOwner = owner;
        cc.lpCustColors = cust;
        cc.Flags = CC_ENABLEHOOK;
        cc.lpfnHook = (LPCCHOOKPROC)fnSetScrollPos;
        H31DriverArg da = { L"Color", -1 };
        HANDLE th = CreateThread(NULL, 0, h31_modal_driver, &da, 0, NULL);
        g_ChooseColorW(&cc);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(da.got_scroll == 42, "H15G-31 ChooseColorW invoked builtin SetScrollPos hook (pos=%d)", da.got_scroll);
    }
}

/* ================================================================== H15G-28: ComboBox CBN_EDITCHANGE + SEH */

static HWND g_cb_destroy_target = NULL;
static int g_cb_editchange_fired = 0;
static WNDPROC g_cb_orig_edit_proc = NULL;

static LRESULT CALLBACK cb_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_COMMAND && HIWORD(w) == CBN_EDITCHANGE && g_cb_destroy_target) {
        g_cb_editchange_fired = 1;
        HWND tgt = g_cb_destroy_target;
        g_cb_destroy_target = NULL;
        DestroyWindow(tgt);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static LRESULT CALLBACK cb_throw_edit_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_GETTEXT) {
        RaiseException(0xE0150028u, 0, 0, NULL);
    }
    return CallWindowProcW(g_cb_orig_edit_proc, h, m, w, l);
}

static void test_h15g_28_combobox(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = cb_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15G28Parent";
    RegisterClassW(&wc);

    HWND parent = CreateWindowW(L"H15G28Parent", L"p", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "H15G-28 parent window");
    if (!parent) return;

    /* Part A: DestroyWindow(combo) inside CBN_EDITCHANGE while dropped */
    {
        HWND cb = CreateWindowW(L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN, 10, 10, 120, 100, parent, (HMENU)101, wc.hInstance, NULL);
        CHECK(cb != NULL, "H15G-28a combo created");
        if (cb) {
            SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"alpha");
            SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"beta");
            SendMessageW(cb, CB_SHOWDROPDOWN, TRUE, 0);
            HWND edit = FindWindowExW(cb, NULL, L"EDIT", NULL);
            g_cb_destroy_target = cb;
            g_cb_editchange_fired = 0;
            if (edit) SetWindowTextW(edit, L"al");
            CHECK(g_cb_editchange_fired == 1 && !IsWindow(cb), "H15G-28a DestroyWindow in CBN_EDITCHANGE safe");
        }
    }

    /* Part B: SEH raised inside subclassed edit WM_GETTEXT while dropped */
    {
        HWND cb = CreateWindowW(L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN, 10, 10, 120, 100, parent, (HMENU)102, wc.hInstance, NULL);
        CHECK(cb != NULL, "H15G-28b combo created");
        if (cb) {
            SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"alpha");
            SendMessageW(cb, CB_SHOWDROPDOWN, TRUE, 0);
            HWND edit = FindWindowExW(cb, NULL, L"EDIT", NULL);
            if (edit) {
                g_cb_orig_edit_proc = (WNDPROC)(ULONG_PTR)SetWindowLongPtrW(edit, GWLP_WNDPROC, (LONG_PTR)cb_throw_edit_proc);
                g_seh_got = 0;
                g_seh_want = 0xE0150028u;
                if (setjmp(g_seh_jb) == 0) {
                    SetWindowTextW(edit, L"a");
                }
                g_seh_want = 0;
                CHECK(g_seh_got == 0xE0150028u, "H15G-28b SEH in edit WM_GETTEXT caught cleanly");
                SetWindowLongPtrW(edit, GWLP_WNDPROC, (LONG_PTR)g_cb_orig_edit_proc);
            }
            DestroyWindow(cb);
        }
    }

    DestroyWindow(parent);
}

/* ================================================================== H15G-30: comdlg.cpp TOCTOU */

typedef struct {
    volatile char *buf;
    volatile int stop;
    int wide;
} FlipArg;

static DWORD WINAPI nul_flipper(LPVOID p)
{
    FlipArg *a = (FlipArg *)p;
    while (!a->stop) {
        if (a->wide) {
            volatile WCHAR *w = (volatile WCHAR *)a->buf;
            w[4] = L'x';
            w[4] = 0;
        } else {
            a->buf[4] = 'x';
            a->buf[4] = 0;
        }
    }
    return 0;
}

static void test_h15g_30_comdlg_toctou(void *noaccess)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    HMODULE cd = LoadLibraryA("comdlg32.dll");
    typedef void *(WINAPI *pILW)(LPCWSTR);
    typedef void *(WINAPI *pILA)(LPCSTR);
    typedef short (WINAPI *pGFTA)(LPCSTR, LPSTR, WORD);
    pILW fnILW = sh ? (pILW)(void *)GetProcAddress(sh, "ILCreateFromPathW") : NULL;
    pILA fnILA = sh ? (pILA)(void *)GetProcAddress(sh, "ILCreateFromPathA") : NULL;
    pGFTA fnGFTA = cd ? (pGFTA)(void *)GetProcAddress(cd, "GetFileTitleA") : NULL;
    CHECK(fnILW && fnILA && fnGFTA, "H15G-30 exports");
    if (!fnILW || !fnILA || !fnGFTA) return;

    CHECK(fnILW((LPCWSTR)noaccess) == NULL, "H15G-30 ILCreateFromPathW(noaccess) == NULL");
    CHECK(fnILA((LPCSTR)noaccess) == NULL, "H15G-30 ILCreateFromPathA(noaccess) == NULL");
    char title[64] = { 0 };
    CHECK(fnGFTA((LPCSTR)noaccess, title, sizeof(title)) < 0, "H15G-30 GetFileTitleA(noaccess) < 0");
    CHECK(fnGFTA("C:\\Windows\\notepad.exe", title, sizeof(title)) == 0 && title[0] != 0,
          "H15G-30 GetFileTitleA valid ('%s')", title);

    /* Guard-page adjacent concurrent NUL flip: must never SIGSEGV */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (pages) {
        DWORD oldp = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);

        /* ANSI at page end */
        char *abuf = (char *)(pages + 4096 - 6);
        memcpy(abuf, "a.tx\0y", 6);
        FlipArg fa = { abuf, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, nul_flipper, &fa, 0, NULL);
        for (int i = 0; i < 400; i++) {
            void *p = fnILA(abuf);
            if (p) CoTaskMemFree(p);
            fnGFTA(abuf, title, sizeof(title));
        }
        fa.stop = 1;
        WaitForSingleObject(th, 5000);
        CloseHandle(th);

        /* Wide at page end */
        WCHAR *wbuf = (WCHAR *)(pages + 4096 - 12);
        wbuf[0] = L'a'; wbuf[1] = L'.'; wbuf[2] = L't'; wbuf[3] = L'x'; wbuf[4] = 0; wbuf[5] = L'y';
        FlipArg fw = { (char *)wbuf, 0, 1 };
        th = CreateThread(NULL, 0, nul_flipper, &fw, 0, NULL);
        for (int i = 0; i < 400; i++) {
            void *p = fnILW(wbuf);
            if (p) CoTaskMemFree(p);
        }
        fw.stop = 1;
        WaitForSingleObject(th, 5000);
        CloseHandle(th);

        VirtualFree(pages, 0, MEM_RELEASE);
        CHECK(1, "H15G-30 concurrent NUL-flip survived without OOB/SIGSEGV");
    }
}

/* ================================================================== H15G-14 & H15G-15: ComDlg Probes */

static void *g_protect_page = NULL;
static UINT_PTR CALLBACK h14_protect_and_ok_hook(HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        /* Synthetic WM_INITDIALOG with lp == 0 must not crash or clobber state! */
        SendMessageW(d, WM_INITDIALOG, 0, 0);
        if (g_protect_page) {
            DWORD oldp = 0;
            VirtualProtect(g_protect_page, 4096, PAGE_NOACCESS, &oldp);
        }
        PostMessageW(d, WM_COMMAND, IDOK, 0);
        return TRUE;
    }
    return 0;
}

static void test_h15g_14_15_probes(HWND owner, void *noaccess)
{
    /* H15G-14: unprobed PRINTDLG / PAGESETUPDLG / PRINTDLGEX */
    CHECK(g_PrintDlgW((LPPRINTDLGW)noaccess) == FALSE && g_CommDlgExtendedError() == CDERR_INITIALIZATION,
          "H15G-14 PrintDlgW(noaccess) -> FALSE / CDERR_INITIALIZATION");
    CHECK(g_PageSetupDlgW((LPPAGESETUPDLGW)noaccess) == FALSE && g_CommDlgExtendedError() == CDERR_INITIALIZATION,
          "H15G-14 PageSetupDlgW(noaccess) -> FALSE / CDERR_INITIALIZATION");
    CHECK(g_PrintDlgExW((LPPRINTDLGEXW)noaccess) == E_INVALIDARG,
          "H15G-14 PrintDlgExW(noaccess) -> E_INVALIDARG");

    /* H15G-14: synthetic WM_INITDIALOG(0, 0) + post-modal writeback probe on PrintDlgW */
    {
        PRINTDLGW *pd = (PRINTDLGW *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (pd) {
            memset(pd, 0, sizeof(*pd));
            pd->lStructSize = sizeof(*pd);
            pd->hwndOwner = owner;
            pd->Flags = PD_ENABLEPRINTHOOK;
            pd->lpfnPrintHook = h14_protect_and_ok_hook;
            pd->nMinPage = 1; pd->nMaxPage = 5; pd->nFromPage = 1; pd->nToPage = 5; pd->nCopies = 1;
            g_protect_page = pd;
            BOOL r = g_PrintDlgW(pd);
            g_protect_page = NULL;
            DWORD oldp = 0;
            VirtualProtect(pd, 4096, PAGE_READWRITE, &oldp);
            CHECK(r == FALSE, "H15G-14 PrintDlgW post-modal unmapped pd returns FALSE safely (r=%d)", r);
            VirtualFree(pd, 0, MEM_RELEASE);
        }
    }

    /* H15G-15a: modeless FindTextW with caller FINDREPLACEW unmapped before destroy */
    {
        FINDREPLACEW *fr = (FINDREPLACEW *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        WCHAR buf[32] = L"find";
        if (fr) {
            memset(fr, 0, sizeof(*fr));
            fr->lStructSize = sizeof(*fr);
            fr->hwndOwner = owner;
            fr->lpstrFindWhat = buf;
            fr->wFindWhatLen = 32;
            HWND hdlg = g_FindTextW(fr);
            CHECK(hdlg != NULL, "H15G-15a FindTextW created");
            if (hdlg) {
                DWORD oldp = 0;
                VirtualProtect(fr, 4096, PAGE_NOACCESS, &oldp);
                SendMessageW(hdlg, WM_USER + 1, 0, 0);
                SendMessageW(hdlg, WM_COMMAND, IDOK, 0);
                SendMessageW(hdlg, WM_CLOSE, 0, 0);
                if (IsWindow(hdlg)) DestroyWindow(hdlg);
                CHECK(!IsWindow(hdlg), "H15G-15a modeless FindText survived unmapped FINDREPLACEW");
                VirtualProtect(fr, 4096, PAGE_READWRITE, &oldp);
            }
            VirtualFree(fr, 0, MEM_RELEASE);
        }
    }

    /* H15G-15b: ChooseFontW post-modal writeback with unmapped lpLogFont */
    {
        LOGFONTW *lf = (LOGFONTW *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (lf) {
            CHOOSEFONTW cf;
            memset(&cf, 0, sizeof(cf));
            cf.lStructSize = sizeof(cf);
            cf.hwndOwner = owner;
            cf.lpLogFont = lf;
            cf.Flags = CF_SCREENFONTS | CF_ENABLEHOOK;
            cf.lpfnHook = h14_protect_and_ok_hook;
            g_protect_page = lf;
            BOOL r = g_ChooseFontW(&cf);
            g_protect_page = NULL;
            DWORD oldp = 0;
            VirtualProtect(lf, 4096, PAGE_READWRITE, &oldp);
            CHECK(r == FALSE, "H15G-15b ChooseFontW post-modal unmapped lpLogFont returns FALSE safely (r=%d)", r);
            VirtualFree(lf, 0, MEM_RELEASE);
        }
    }
}

/* ================================================================== H15G-2: Modal Dialog Stack State UAF across SEH */

static HWND g_h2_orphaned = NULL;
static volatile int g_h2_ncdestroy_seen = 0;

static UINT_PTR CALLBACK h2_throw_hook(HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        g_h2_orphaned = d;
        RaiseException(0xE0150002u, 0, 0, NULL);
    } else if (msg == WM_NCDESTROY) {
        g_h2_ncdestroy_seen++;
    }
    return 0;
}

__attribute__((noinline))
static void invoke_choose_color_seh(HWND owner)
{
    DWORD cust[16] = { 0 };
    CHOOSECOLORW cc;
    memset(&cc, 0, sizeof(cc));
    cc.lStructSize = sizeof(cc);
    cc.hwndOwner = owner;
    cc.lpCustColors = cust;
    cc.Flags = CC_ENABLEHOOK;
    cc.lpfnHook = h2_throw_hook;
    g_ChooseColorW(&cc);
}

__attribute__((noinline))
static void invoke_choose_font_seh(HWND owner)
{
    LOGFONTW lf;
    memset(&lf, 0, sizeof(lf));
    CHOOSEFONTW cf;
    memset(&cf, 0, sizeof(cf));
    cf.lStructSize = sizeof(cf);
    cf.hwndOwner = owner;
    cf.lpLogFont = &lf;
    cf.Flags = CF_SCREENFONTS | CF_ENABLEHOOK;
    cf.lpfnHook = h2_throw_hook;
    g_ChooseFontW(&cf);
}

__attribute__((noinline))
static void invoke_print_dlg_seh(HWND owner)
{
    PRINTDLGW pd;
    memset(&pd, 0, sizeof(pd));
    pd.lStructSize = sizeof(pd);
    pd.hwndOwner = owner;
    pd.Flags = PD_ENABLEPRINTHOOK;
    pd.lpfnPrintHook = h2_throw_hook;
    pd.nMinPage = 1; pd.nMaxPage = 5; pd.nFromPage = 1; pd.nToPage = 5; pd.nCopies = 1;
    g_PrintDlgW(&pd);
}

__attribute__((noinline))
static void invoke_page_setup_seh(HWND owner)
{
    PAGESETUPDLGW ps;
    memset(&ps, 0, sizeof(ps));
    ps.lStructSize = sizeof(ps);
    ps.hwndOwner = owner;
    ps.Flags = PSD_ENABLEPAGESETUPHOOK | PSD_INHUNDREDTHSOFMILLIMETERS;
    ps.lpfnPageSetupHook = h2_throw_hook;
    g_PageSetupDlgW(&ps);
}

static void run_h2_case(const char *name, void (*fn)(HWND), HWND owner)
{
    g_h2_orphaned = NULL;
    g_h2_ncdestroy_seen = 0;
    g_seh_got = 0;
    g_seh_want = 0xE0150002u;
    if (setjmp(g_seh_jb) == 0) {
        fn(owner);
    }
    g_seh_want = 0;
    CHECK(g_seh_got == 0xE0150002u && g_h2_orphaned != NULL, "H15G-2 %s SEH caught (dlg=%p)", name, (void *)g_h2_orphaned);
    clobber_stack();
    if (g_h2_orphaned && IsWindow(g_h2_orphaned)) {
        SendMessageW(g_h2_orphaned, WM_USER + 7, 0, 0);
        DestroyWindow(g_h2_orphaned);
    }
    CHECK(g_h2_ncdestroy_seen >= 1, "H15G-2 %s orphaned dialog destroyed cleanly without stack UAF (ncd=%d)",
          name, (int)g_h2_ncdestroy_seen);
}

static void test_h15g_2_modal_seh_uaf(HWND owner)
{
    run_h2_case("ChooseColorW", invoke_choose_color_seh, owner);
    run_h2_case("ChooseFontW", invoke_choose_font_seh, owner);
    run_h2_case("PrintDlgW", invoke_print_dlg_seh, owner);
    run_h2_case("PageSetupDlgW", invoke_page_setup_seh, owner);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    PVOID veh = AddVectoredExceptionHandler(1, h15g_veh);
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    HWND owner = CreateWindowW(L"STATIC", L"h15g_owner", WS_OVERLAPPEDWINDOW, 0, 0, 120, 80, NULL, NULL, NULL, NULL);
    HMODULE hcd = LoadLibraryA("comdlg32.dll");
    if (hcd) {
        g_PrintDlgW = (BOOL (WINAPI *)(LPPRINTDLGW))(void *)GetProcAddress(hcd, "PrintDlgW");
        g_PrintDlgExW = (HRESULT (WINAPI *)(LPPRINTDLGEXW))(void *)GetProcAddress(hcd, "PrintDlgExW");
        g_PageSetupDlgW = (BOOL (WINAPI *)(LPPAGESETUPDLGW))(void *)GetProcAddress(hcd, "PageSetupDlgW");
        g_ChooseColorW = (BOOL (WINAPI *)(LPCHOOSECOLORW))(void *)GetProcAddress(hcd, "ChooseColorW");
        g_ChooseFontW = (BOOL (WINAPI *)(LPCHOOSEFONTW))(void *)GetProcAddress(hcd, "ChooseFontW");
        g_FindTextW = (HWND (WINAPI *)(LPFINDREPLACEW))(void *)GetProcAddress(hcd, "FindTextW");
        g_CommDlgExtendedError = (DWORD (WINAPI *)(void))(void *)GetProcAddress(hcd, "CommDlgExtendedError");
    }
    CHECK(veh != NULL && noaccess != NULL && owner != NULL && g_PrintDlgW && g_PrintDlgExW &&
          g_PageSetupDlgW && g_ChooseColorW && g_ChooseFontW && g_FindTextW && g_CommDlgExtendedError, "test setup");

    if (veh && noaccess && owner && g_PrintDlgW && g_PrintDlgExW &&
        g_PageSetupDlgW && g_ChooseColorW && g_ChooseFontW && g_FindTextW && g_CommDlgExtendedError) {
        test_h15g_21_typelib();
        test_h15g_27_winrt_seh();
        test_h15g_31_hook_callable(owner);
        test_h15g_28_combobox();
        test_h15g_30_comdlg_toctou(noaccess);
        test_h15g_comctl32(noaccess);
        test_h15g_14_15_probes(owner, noaccess);
        test_h15g_2_modal_seh_uaf(owner);
    }

    if (owner) DestroyWindow(owner);
    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    printf("TEST_H15G_UI_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_H15G_UI_1440 OK\n");
        return 0;
    }
    return 1;
}
