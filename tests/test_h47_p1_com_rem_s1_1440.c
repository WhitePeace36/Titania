/*
 * Regression test for Hunt 47 P1 remaining COM/SEH/ABA/unification fixes:
 *  - H47-COM-01: ws2_32_sock WSASocketW ABA-safe tt_handle_close_if + fault-safe dwProviderReserved poke
 *  - H47-COM-02 / H47-COM-08: uiautomation guarded freshly-acquired COM outputs across parent Release() SEH
 *                             and var_drop deleting VARIANT box before VariantClear
 *  - H47-SIB-01: ~CompositeMoniker, ~MonikerEnum, ~StdHlinkBrowseContext, Build::destroy chained-SEH drainers
 *  - H47-UNI-01: mfsource / mfsinks tt::ComBox migration (re-entrant Release during assignment: zero UAF/double-Release)
 *  - H47-UNI-02: marshal.cpp read_all/write_all guest-staged IStream helpers with partial reads/writes
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL %s:%d: %s (gle=%lu)\n", __FILE__, __LINE__, #c, GetLastError()); \
        g_fails++; \
    } \
} while (0)

#define TEST_SEH_CODE 0xE0470002u

static jmp_buf g_jmp;
static volatile LONG g_armed = 0;
static volatile LONG g_seh_hits = 0;
static DWORD g_armed_tid = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_armed || GetCurrentThreadId() != g_armed_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!ep || !ep->ExceptionRecord || ep->ExceptionRecord->ExceptionCode != TEST_SEH_CODE)
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_seh_hits);
    longjmp(g_jmp, 1);
}

#define CAUGHT_CHAINED_SEH(expr) __extension__({ \
    int caught_ = 0; \
    g_seh_hits = 0; \
    g_armed_tid = GetCurrentThreadId(); \
    if (!setjmp(g_jmp)) { g_armed = 1; (void)(expr); } else { caught_ = 1; } \
    g_armed = 0; \
    caught_; \
})

/* =========================================================================
 * Common mock IUnknown / IMoniker
 * ========================================================================= */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    LONG rel_calls;
    int throw_on_release;
} ThrowUnk;

static HRESULT WINAPI tu_qi(IUnknown *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&((ThrowUnk *)s)->refs); *o = s; return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tu_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((ThrowUnk *)s)->refs); }
static ULONG WINAPI tu_release(IUnknown *s)
{
    ThrowUnk *u = (ThrowUnk *)s;
    InterlockedIncrement(&u->rel_calls);
    ULONG r = (ULONG)InterlockedDecrement(&u->refs);
    if (u->throw_on_release) {
        u->throw_on_release = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static const IUnknownVtbl g_tu_vtbl = { tu_qi, tu_addref, tu_release };

typedef struct {
    const IMonikerVtbl *lpVtbl;
    LONG refs;
    LONG rel_calls;
    int throw_on_release;
} ThrowMoniker;

static HRESULT WINAPI tm_qi(IMoniker *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPersist) ||
        IsEqualIID(r, &IID_IPersistStream) || IsEqualIID(r, &IID_IMoniker)) {
        InterlockedIncrement(&((ThrowMoniker *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tm_addref(IMoniker *s) { return (ULONG)InterlockedIncrement(&((ThrowMoniker *)s)->refs); }
static ULONG WINAPI tm_release(IMoniker *s)
{
    ThrowMoniker *m = (ThrowMoniker *)s;
    InterlockedIncrement(&m->rel_calls);
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_on_release) {
        m->throw_on_release = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI tm_getclsid(IMoniker *s, CLSID *c) { (void)s; memset(c, 0, sizeof *c); return S_OK; }
static HRESULT WINAPI tm_isdirty(IMoniker *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI tm_load(IMoniker *s, IStream *p) { (void)s; (void)p; return S_OK; }
static HRESULT WINAPI tm_save(IMoniker *s, IStream *p, BOOL f) { (void)s; (void)p; (void)f; return S_OK; }
static HRESULT WINAPI tm_sizemax(IMoniker *s, ULARGE_INTEGER *u) { (void)s; u->QuadPart = 0; return S_OK; }
static HRESULT WINAPI tm_bind_obj(IMoniker *s, IBindCtx *b, IMoniker *t, REFIID r, void **o) { (void)s; (void)b; (void)t; (void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tm_bind_stg(IMoniker *s, IBindCtx *b, IMoniker *t, REFIID r, void **o) { (void)s; (void)b; (void)t; (void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tm_reduce(IMoniker *s, IBindCtx *b, DWORD h, IMoniker **t, IMoniker **o) { (void)b; (void)h; (void)t; tm_addref(s); *o = s; return MK_S_REDUCED_TO_SELF; }
static HRESULT WINAPI tm_compose(IMoniker *s, IMoniker *r, BOOL only, IMoniker **o) { (void)s; (void)r; (void)only; *o = NULL; return MK_E_NEEDGENERIC; }
static HRESULT WINAPI tm_enum(IMoniker *s, BOOL f, IEnumMoniker **o) { (void)s; (void)f; *o = NULL; return S_OK; }
static HRESULT WINAPI tm_isequal(IMoniker *s, IMoniker *other) { return (s == other) ? S_OK : S_FALSE; }
static HRESULT WINAPI tm_hash(IMoniker *s, DWORD *d) { (void)s; *d = 0x47u; return S_OK; }
static HRESULT WINAPI tm_isrunning(IMoniker *s, IBindCtx *b, IMoniker *t, IMoniker *n) { (void)s; (void)b; (void)t; (void)n; return S_FALSE; }
static HRESULT WINAPI tm_gettime(IMoniker *s, IBindCtx *b, IMoniker *t, FILETIME *f) { (void)s; (void)b; (void)t; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI tm_inverse(IMoniker *s, IMoniker **o) { (void)s; *o = NULL; return MK_E_NOINVERSE; }
static HRESULT WINAPI tm_common(IMoniker *s, IMoniker *other, IMoniker **o) { (void)s; (void)other; *o = NULL; return MK_E_NOPREFIX; }
static HRESULT WINAPI tm_relpath(IMoniker *s, IMoniker *other, IMoniker **o) { (void)s; (void)other; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tm_getdisp(IMoniker *s, IBindCtx *b, IMoniker *t, LPOLESTR *o) { (void)s; (void)b; (void)t; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tm_parsedisp(IMoniker *s, IBindCtx *b, IMoniker *t, LPOLESTR d, ULONG *e, IMoniker **o) { (void)s; (void)b; (void)t; (void)d; (void)e; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tm_issys(IMoniker *s, DWORD *m) { (void)s; *m = MKSYS_NONE; return S_FALSE; }

static const IMonikerVtbl g_tm_vtbl = {
    tm_qi, tm_addref, tm_release,
    tm_getclsid, tm_isdirty, tm_load, tm_save, tm_sizemax,
    tm_bind_obj, tm_bind_stg, tm_reduce, tm_compose, tm_enum,
    tm_isequal, tm_hash, tm_isrunning, tm_gettime, tm_inverse,
    tm_common, tm_relpath, tm_getdisp, tm_parsedisp, tm_issys
};

/* =========================================================================
 * 1. H47-COM-01: WSASocketW duplicate-replace + read-only WSAPROTOCOL_INFOW
 * ========================================================================= */
static void test_h47_com_01_wsasocket(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);

    SOCKET s1 = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(s1 != INVALID_SOCKET);
    if (s1 == INVALID_SOCKET) { WSACleanup(); return; }

    /* 1a. Duplicate into same process and adopt with different WSA_FLAG_OVERLAPPED (0) */
    WSAPROTOCOL_INFOW pi;
    memset(&pi, 0, sizeof pi);
    CHECK(WSADuplicateSocketW(s1, GetCurrentProcessId(), &pi) == 0);
    CHECK(pi.dwProviderReserved != 0);

    SOCKET s2 = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &pi, 0, 0);
    CHECK(s2 != INVALID_SOCKET);
    CHECK(pi.dwProviderReserved == 0);
    if (s2 != INVALID_SOCKET) CHECK(closesocket(s2) == 0);

    /* 1b. Read-only WSAPROTOCOL_INFOW page: dwProviderReserved zeroing must not fault */
    WSAPROTOCOL_INFOW *ro_pi = (WSAPROTOCOL_INFOW *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_pi != NULL);
    if (ro_pi) {
        memset(ro_pi, 0, sizeof *ro_pi);
        CHECK(WSADuplicateSocketW(s1, GetCurrentProcessId(), ro_pi) == 0);
        DWORD oldp = 0;
        CHECK(VirtualProtect(ro_pi, 4096, PAGE_READONLY, &oldp));

        SOCKET s3 = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, ro_pi, 0, 0);
        CHECK(s3 != INVALID_SOCKET);
        if (s3 != INVALID_SOCKET) CHECK(closesocket(s3) == 0);

        VirtualFree(ro_pi, 0, MEM_RELEASE);
    }

    CHECK(closesocket(s1) == 0);
    WSACleanup();
}

/* =========================================================================
 * 2. H47-COM-02 + H47-COM-08: UIAutomation guarded COM outputs & var_drop
 * ========================================================================= */
static const GUID kIID_IRawElementProviderSimple =
    { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86, 0x66, 0x9a, 0xbe, 0xde, 0xa2, 0xd2, 0x4c } };
static const GUID kIID_ITextProvider =
    { 0x3589c92c, 0x63f3, 0x4367, { 0x99, 0xbb, 0xad, 0xa6, 0x53, 0xb7, 0x7c, 0xf2 } };
static const GUID kIID_ITextRangeProvider =
    { 0x5347ad7b, 0xc355, 0x46f8, { 0xaf, 0xf5, 0x90, 0x90, 0x33, 0x58, 0x2f, 0x63 } };

typedef struct MockTextRange MockTextRange;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
} MockTextRangeVtbl;

struct MockTextRange {
    const MockTextRangeVtbl *lpVtbl;
    LONG refs;
    LONG rel_calls;
};

static HRESULT WINAPI mtr_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ITextRangeProvider)) {
        InterlockedIncrement(&((MockTextRange *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mtr_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockTextRange *)s)->refs); }
static ULONG WINAPI mtr_release(void *s)
{
    MockTextRange *m = (MockTextRange *)s;
    InterlockedIncrement(&m->rel_calls);
    return (ULONG)InterlockedDecrement(&m->refs);
}
static HRESULT WINAPI mtr_clone(void *s, void **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static const MockTextRangeVtbl g_mtr_vtbl = { mtr_qi, mtr_addref, mtr_release, mtr_clone };

typedef struct MockTextProv MockTextProv;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetSelection)(void *, SAFEARRAY **);
    HRESULT (WINAPI *GetVisibleRanges)(void *, SAFEARRAY **);
    HRESULT (WINAPI *RangeFromChild)(void *, void *, void **);
    HRESULT (WINAPI *RangeFromPoint)(void *, double, double, void **);
    HRESULT (WINAPI *get_DocumentRange)(void *, void **);
    HRESULT (WINAPI *get_SupportedTextSelection)(void *, int *);
} MockTextProvVtbl;

struct MockTextProv {
    const MockTextProvVtbl *lpVtbl;
    LONG refs;
    LONG rel_calls;
    int throw_on_release;
    MockTextRange *doc_range;
};

static HRESULT WINAPI mtp_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ITextProvider)) {
        InterlockedIncrement(&((MockTextProv *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mtp_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockTextProv *)s)->refs); }
static ULONG WINAPI mtp_release(void *s)
{
    MockTextProv *m = (MockTextProv *)s;
    InterlockedIncrement(&m->rel_calls);
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_on_release) {
        m->throw_on_release = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI mtp_get_sel(void *s, SAFEARRAY **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mtp_get_vis(void *s, SAFEARRAY **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mtp_rf_child(void *s, void *c, void **o) { (void)s; (void)c; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mtp_rf_pt(void *s, double x, double y, void **o) { (void)s; (void)x; (void)y; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mtp_doc_range(void *s, void **o)
{
    MockTextProv *m = (MockTextProv *)s;
    if (!o) return E_POINTER;
    mtr_addref(m->doc_range);
    *o = m->doc_range;
    m->throw_on_release = 1; /* arm SEH on the immediately following p->Release()! */
    return S_OK;
}
static HRESULT WINAPI mtp_sup(void *s, int *o) { (void)s; if (o) *o = 0; return S_OK; }

static const MockTextProvVtbl g_mtp_vtbl = {
    mtp_qi, mtp_addref, mtp_release,
    mtp_get_sel, mtp_get_vis, mtp_rf_child, mtp_rf_pt, mtp_doc_range, mtp_sup
};

typedef struct MockUiaSimple MockUiaSimple;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *get_ProviderOptions)(void *, int *);
    HRESULT (WINAPI *GetPatternProvider)(void *, int, IUnknown **);
    HRESULT (WINAPI *GetPropertyValue)(void *, int, VARIANT *);
    HRESULT (WINAPI *get_HostRawElementProvider)(void *, void **);
} MockUiaSimpleVtbl;

struct MockUiaSimple {
    const MockUiaSimpleVtbl *lpVtbl;
    LONG refs;
    MockTextProv *text_prov;
    ThrowUnk *prop_unk;
    int prop_throw_second;
};

static HRESULT WINAPI mus_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IRawElementProviderSimple)) {
        InterlockedIncrement(&((MockUiaSimple *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mus_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockUiaSimple *)s)->refs); }
static ULONG WINAPI mus_release(void *s) { return (ULONG)InterlockedDecrement(&((MockUiaSimple *)s)->refs); }
static HRESULT WINAPI mus_opts(void *s, int *o) { (void)s; *o = 2 /* ServerSideProvider */; return S_OK; }
static HRESULT WINAPI mus_pat(void *s, int pid, IUnknown **o)
{
    MockUiaSimple *m = (MockUiaSimple *)s;
    if (pid == 10014 /* UIA_TextPatternId */ && m->text_prov) {
        mtp_addref(m->text_prov);
        *o = (IUnknown *)m->text_prov;
        return S_OK;
    }
    *o = NULL;
    return S_OK;
}
static HRESULT WINAPI mus_prop(void *s, int pid, VARIANT *v)
{
    MockUiaSimple *m = (MockUiaSimple *)s;
    VariantInit(v);
    if (pid == 30107 /* PROP_ProviderDescription */ && m->prop_unk) {
        V_VT(v) = VT_UNKNOWN;
        V_UNKNOWN(v) = (IUnknown *)m->prop_unk;
        tu_addref((IUnknown *)m->prop_unk);
        m->prop_unk->throw_on_release = 1;
        return S_OK;
    }
    return S_OK;
}
static HRESULT WINAPI mus_host(void *s, void **o) { (void)s; *o = NULL; return S_OK; }
static const MockUiaSimpleVtbl g_mus_vtbl = { mus_qi, mus_addref, mus_release, mus_opts, mus_pat, mus_prop, mus_host };

static void test_h47_com_02_08_uia(void)
{
    HMODULE hUia = LoadLibraryA("uiautomationcore.dll");
    CHECK(hUia != NULL);
    if (!hUia) return;

    typedef HRESULT (WINAPI *pfn_NodeFromProv)(void *, void **);
    typedef BOOL    (WINAPI *pfn_NodeRelease)(void *);
    typedef HRESULT (WINAPI *pfn_GetPat)(void *, int, void **);
    typedef BOOL    (WINAPI *pfn_PatRelease)(void *);
    typedef HRESULT (WINAPI *pfn_DocRange)(void *, void **);
    typedef HRESULT (WINAPI *pfn_GetProp)(void *, int, VARIANT *);

    pfn_NodeFromProv pNFP = (pfn_NodeFromProv)GetProcAddress(hUia, "UiaNodeFromProvider");
    pfn_NodeRelease  pNR  = (pfn_NodeRelease)GetProcAddress(hUia, "UiaNodeRelease");
    pfn_GetPat       pGP  = (pfn_GetPat)GetProcAddress(hUia, "UiaGetPatternProvider");
    pfn_PatRelease   pPR  = (pfn_PatRelease)GetProcAddress(hUia, "UiaPatternRelease");
    pfn_DocRange     pDR  = (pfn_DocRange)GetProcAddress(hUia, "TextPattern_get_DocumentRange");
    pfn_GetProp      pGV  = (pfn_GetProp)GetProcAddress(hUia, "UiaGetPropertyValue");
    CHECK(pNFP && pNR && pGP && pDR && pGV);
    if (!pNFP || !pNR || !pGP || !pDR || !pGV) return;

    MockTextRange tr = { &g_mtr_vtbl, 1, 0 };
    MockTextProv  tp = { &g_mtp_vtbl, 1, 0, 0, &tr };
    ThrowUnk      pu = { &g_tu_vtbl, 1, 0, 0 };
    MockUiaSimple sp = { &g_mus_vtbl, 1, &tp, &pu, 0 };

    void *hnode = NULL;
    CHECK(pNFP(&sp, &hnode) == S_OK && hnode != NULL);
    if (!hnode) return;

    /* 2a. H47-COM-02: TextPattern_get_DocumentRange must release `trp` when parent `p->Release()` raises SEH */
    void *hpat = NULL;
    CHECK(pGP(hnode, 10014, &hpat) == S_OK && hpat != NULL);
    if (hpat) {
        void *htr = NULL;
        tr.rel_calls = 0;
        tp.rel_calls = 0;
        int caught = CAUGHT_CHAINED_SEH(pDR(hpat, &htr));
        CHECK(caught == 1);
        CHECK(htr == NULL);
        /* trp was acquired by get_DocumentRange and MUST be released by trp_u when tp->Release() threw SEH! */
        CHECK(tr.rel_calls == 1);
        CHECK(tr.refs == 1);
        if (pPR) pPR(hpat);
    }

    /* 2b. H47-COM-08: UiaGetPropertyValue var_drop frees VARIANT box before VariantClear */
    VARIANT out_v;
    VariantInit(&out_v);
    pu.rel_calls = 0;
    int caught_v = CAUGHT_CHAINED_SEH(pGV(hnode, 30107, &out_v));
    /* If VariantClear threw inside var_drop on exit/cleanup, caught_v==1 and pu.rel_calls==1;
     * if res_p was transferred cleanly to out_v, release out_v now. */
    if (!caught_v && V_VT(&out_v) == VT_UNKNOWN && V_UNKNOWN(&out_v)) {
        pu.throw_on_release = 0;
        VariantClear(&out_v);
    }
    CHECK(pu.refs == 1);

    pNR(hnode);
}

/* =========================================================================
 * 3. H47-SIB-01: ~CompositeMoniker, ~MonikerEnum, ~StdHlinkBrowseContext, Build::destroy
 * ========================================================================= */
typedef struct MockTI MockTI;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITypeInfo *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITypeInfo *);
    ULONG   (WINAPI *Release)(ITypeInfo *);
    HRESULT (WINAPI *GetTypeAttr)(ITypeInfo *, TYPEATTR **);
    HRESULT (WINAPI *GetTypeComp)(ITypeInfo *, ITypeComp **);
    HRESULT (WINAPI *GetFuncDesc)(ITypeInfo *, UINT, FUNCDESC **);
    HRESULT (WINAPI *GetVarDesc)(ITypeInfo *, UINT, VARDESC **);
    HRESULT (WINAPI *GetNames)(ITypeInfo *, MEMBERID, BSTR *, UINT, UINT *);
    HRESULT (WINAPI *GetRefTypeOfImplType)(ITypeInfo *, UINT, HREFTYPE *);
    HRESULT (WINAPI *GetImplTypeFlags)(ITypeInfo *, UINT, INT *);
    HRESULT (WINAPI *GetIDsOfNames)(ITypeInfo *, LPOLESTR *, UINT, MEMBERID *);
    HRESULT (WINAPI *Invoke)(ITypeInfo *, PVOID, MEMBERID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetDocumentation)(ITypeInfo *, MEMBERID, BSTR *, BSTR *, DWORD *, BSTR *);
    HRESULT (WINAPI *GetDllEntry)(ITypeInfo *, MEMBERID, INVOKEKIND, BSTR *, BSTR *, WORD *);
    HRESULT (WINAPI *GetRefTypeInfo)(ITypeInfo *, HREFTYPE, ITypeInfo **);
    HRESULT (WINAPI *AddressOfMember)(ITypeInfo *, MEMBERID, INVOKEKIND, PVOID *);
    HRESULT (WINAPI *CreateInstance)(ITypeInfo *, IUnknown *, REFIID, PVOID *);
    HRESULT (WINAPI *GetMops)(ITypeInfo *, MEMBERID, BSTR *);
    HRESULT (WINAPI *GetContainingTypeLib)(ITypeInfo *, ITypeLib **, UINT *);
    void    (WINAPI *ReleaseTypeAttr)(ITypeInfo *, TYPEATTR *);
    void    (WINAPI *ReleaseFuncDesc)(ITypeInfo *, FUNCDESC *);
    void    (WINAPI *ReleaseVarDesc)(ITypeInfo *, VARDESC *);
} MockTIVtbl;

struct MockTI {
    const MockTIVtbl *lpVtbl;
    LONG refs;
    LONG rel_calls;
    LONG rel_attr_calls;
    LONG rel_var_calls;
    int throw_on_release;
    int throw_on_rel_attr;
    int throw_on_rel_var;
    int throw_on_names_memid;
    TYPEATTR attr;
    VARDESC vds[2];
    MockTI *subs[2];
};

static HRESULT WINAPI mti_qi(ITypeInfo *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ITypeInfo)) {
        InterlockedIncrement(&((MockTI *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mti_addref(ITypeInfo *s) { return (ULONG)InterlockedIncrement(&((MockTI *)s)->refs); }
static ULONG WINAPI mti_release(ITypeInfo *s)
{
    MockTI *m = (MockTI *)s;
    InterlockedIncrement(&m->rel_calls);
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_on_release) {
        m->throw_on_release = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI mti_get_attr(ITypeInfo *s, TYPEATTR **o) { *o = &((MockTI *)s)->attr; return S_OK; }
static HRESULT WINAPI mti_get_tc(ITypeInfo *s, ITypeComp **o) { (void)s; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_fd(ITypeInfo *s, UINT i, FUNCDESC **o) { (void)s; (void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_vd(ITypeInfo *s, UINT i, VARDESC **o)
{
    MockTI *m = (MockTI *)s;
    if (i >= 2) return TYPE_E_ELEMENTNOTFOUND;
    *o = &m->vds[i];
    return S_OK;
}
static HRESULT WINAPI mti_get_names(ITypeInfo *s, MEMBERID id, BSTR *out, UINT max, UINT *got)
{
    MockTI *m = (MockTI *)s;
    if ((int)id == m->throw_on_names_memid) {
        m->throw_on_names_memid = -1;
        /* Arm chained SEH on ReleaseVarDesc, outer Release, and sub0 Release now that b.vars, b.recs, b.done are populated! */
        m->throw_on_rel_var = 1;
        m->throw_on_release = 1;
        if (m->subs[0]) m->subs[0]->throw_on_release = 1;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    if (max >= 1) { out[0] = SysAllocString(L"f"); *got = 1; } else *got = 0;
    return S_OK;
}
static HRESULT WINAPI mti_rtoit(ITypeInfo *s, UINT i, HREFTYPE *o) { (void)s; (void)i; *o = 0; return E_NOTIMPL; }
static HRESULT WINAPI mti_itf(ITypeInfo *s, UINT i, INT *o) { (void)s; (void)i; *o = 0; return E_NOTIMPL; }
static HRESULT WINAPI mti_idson(ITypeInfo *s, LPOLESTR *n, UINT c, MEMBERID *o) { (void)s; (void)n; (void)c; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI mti_inv(ITypeInfo *s, PVOID p, MEMBERID m, WORD w, DISPPARAMS *d, VARIANT *v, EXCEPINFO *e, UINT *u) { (void)s;(void)p;(void)m;(void)w;(void)d;(void)v;(void)e;(void)u; return E_NOTIMPL; }
static HRESULT WINAPI mti_doc(ITypeInfo *s, MEMBERID id, BSTR *n, BSTR *d, DWORD *h, BSTR *hf)
{
    (void)s; (void)id;
    if (n) *n = SysAllocString(L"Rec");
    if (d) *d = NULL;
    if (h) *h = 0;
    if (hf) *hf = NULL;
    return S_OK;
}
static HRESULT WINAPI mti_dll(ITypeInfo *s, MEMBERID m, INVOKEKIND k, BSTR *a, BSTR *b, WORD *c) { (void)s;(void)m;(void)k;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_ref(ITypeInfo *s, HREFTYPE hr, ITypeInfo **o)
{
    MockTI *m = (MockTI *)s;
    if (hr >= 1 && hr <= 2 && m->subs[hr - 1]) {
        mti_addref((ITypeInfo *)m->subs[hr - 1]);
        *o = (ITypeInfo *)m->subs[hr - 1];
        return S_OK;
    }
    *o = NULL;
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI mti_addr(ITypeInfo *s, MEMBERID m, INVOKEKIND k, PVOID *o) { (void)s;(void)m;(void)k;*o=NULL; return E_NOTIMPL; }
static HRESULT WINAPI mti_ci(ITypeInfo *s, IUnknown *u, REFIID r, PVOID *o) { (void)s;(void)u;(void)r;*o=NULL; return E_NOTIMPL; }
static HRESULT WINAPI mti_mops(ITypeInfo *s, MEMBERID m, BSTR *o) { (void)s;(void)m;*o=NULL; return E_NOTIMPL; }
static HRESULT WINAPI mti_ctl(ITypeInfo *s, ITypeLib **tl, UINT *i) { (void)s;*tl=NULL;*i=0; return E_NOTIMPL; }
static void WINAPI mti_rel_attr(ITypeInfo *s, TYPEATTR *a)
{
    MockTI *m = (MockTI *)s;
    (void)a;
    InterlockedIncrement(&m->rel_attr_calls);
    if (m->throw_on_rel_attr) {
        m->throw_on_rel_attr = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
}
static void WINAPI mti_rel_fd(ITypeInfo *s, FUNCDESC *f) { (void)s; (void)f; }
static void WINAPI mti_rel_vd(ITypeInfo *s, VARDESC *v)
{
    MockTI *m = (MockTI *)s;
    (void)v;
    InterlockedIncrement(&m->rel_var_calls);
    if (m->throw_on_rel_var) {
        m->throw_on_rel_var = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
}

static const MockTIVtbl g_mti_vtbl = {
    mti_qi, mti_addref, mti_release,
    mti_get_attr, mti_get_tc, mti_get_fd, mti_get_vd, mti_get_names,
    mti_rtoit, mti_itf, mti_idson, mti_inv, mti_doc, mti_dll, mti_get_ref,
    mti_addr, mti_ci, mti_mops, mti_ctl, mti_rel_attr, mti_rel_fd, mti_rel_vd
};

static void init_ti(MockTI *m, DWORD d1, ULONG sz)
{
    memset(m, 0, sizeof *m);
    m->lpVtbl = &g_mti_vtbl;
    m->refs = 1;
    m->throw_on_names_memid = -1;
    m->attr.guid.Data1 = d1;
    m->attr.typekind = TKIND_RECORD;
    m->attr.cbSizeInstance = sz;
    m->attr.cbAlignment = 4;
}

static void test_h47_sib_01_destructors(void)
{
    /* 3a. CompositeMoniker::destroy & MonikerEnum::destroy chained-SEH drainers */
    ThrowMoniker mk[2];
    for (int i = 0; i < 2; i++) {
        memset(&mk[i], 0, sizeof mk[i]);
        mk[i].lpVtbl = &g_tm_vtbl;
        mk[i].refs = 1;
    }
    IMoniker *comp = NULL;
    CHECK(CreateGenericComposite((IMoniker *)&mk[0], (IMoniker *)&mk[1], &comp) == S_OK && comp != NULL);
    if (comp) {
        IEnumMoniker *en = NULL;
        CHECK(IMoniker_Enum(comp, TRUE, &en) == S_OK && en != NULL);
        if (en) {
            mk[0].rel_calls = 0;
            mk[1].rel_calls = 0;
            mk[0].throw_on_release = 1;
            mk[1].throw_on_release = 1;
            int caught = CAUGHT_CHAINED_SEH(IEnumMoniker_Release(en));
            CHECK(caught == 1);
            CHECK(mk[1].rel_calls == 1);
            CHECK(mk[0].rel_calls == 1);
            CHECK(g_seh_hits == 2);
        }
        mk[0].rel_calls = 0;
        mk[1].rel_calls = 0;
        mk[0].throw_on_release = 1;
        mk[1].throw_on_release = 1;
        int caught = CAUGHT_CHAINED_SEH(IMoniker_Release(comp));
        CHECK(caught == 1);
        CHECK(mk[1].rel_calls == 1);
        CHECK(mk[0].rel_calls == 1);
        CHECK(g_seh_hits == 2);
        CHECK(mk[0].refs == 1 && mk[1].refs == 1);
    }

    /* 3b. StdHlinkBrowseContext::destroy chained-SEH drainer (regs_ + stack_) */
    HMODULE hHl = LoadLibraryA("hlink.dll");
    CHECK(hHl != NULL);
    if (hHl) {
        typedef HRESULT (WINAPI *pfn_HlinkCreateBC)(IUnknown *, REFIID, void **);
        pfn_HlinkCreateBC pCreateBC = (pfn_HlinkCreateBC)GetProcAddress(hHl, "HlinkCreateBrowseContext");
        if (pCreateBC) {
            static const GUID kIID_IHBC =
                { 0x79EAC9C7, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };
            typedef struct {
                HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
                ULONG   (WINAPI *AddRef)(void *);
                ULONG   (WINAPI *Release)(void *);
                HRESULT (WINAPI *Register)(void *, DWORD, IUnknown *, IMoniker *, DWORD *);
                HRESULT (WINAPI *GetObject)(void *, IMoniker *, BOOL, IUnknown **);
                HRESULT (WINAPI *Revoke)(void *, DWORD);
                HRESULT (WINAPI *SetBrowseWindowInfo)(void *, void *);
                HRESULT (WINAPI *GetBrowseWindowInfo)(void *, void *);
                HRESULT (WINAPI *SetInitialHlink)(void *, IMoniker *, LPCWSTR, LPCWSTR);
                HRESULT (WINAPI *OnNavigateHlink)(void *, DWORD, IMoniker *, LPCWSTR, LPCWSTR, ULONG *);
            } IHBCVtbl;
            typedef struct { const IHBCVtbl *lpVtbl; } IHBC;

            IHBC *bc = NULL;
            CHECK(pCreateBC(NULL, &kIID_IHBC, (void **)&bc) == S_OK && bc != NULL);
            if (bc) {
                ThrowUnk reg_u = { &g_tu_vtbl, 1, 0, 0 };
                ThrowMoniker reg_m, st_m[2];
                memset(&reg_m, 0, sizeof reg_m); reg_m.lpVtbl = &g_tm_vtbl; reg_m.refs = 1;
                for (int i = 0; i < 2; i++) {
                    memset(&st_m[i], 0, sizeof st_m[i]);
                    st_m[i].lpVtbl = &g_tm_vtbl;
                    st_m[i].refs = 1;
                }
                DWORD cookie = 0;
                CHECK(bc->lpVtbl->Register(bc, 0, (IUnknown *)&reg_u, (IMoniker *)&reg_m, &cookie) == S_OK);
                CHECK(bc->lpVtbl->SetInitialHlink(bc, (IMoniker *)&st_m[0], L"l0", L"f0") == S_OK);
                ULONG hlid = 0;
                CHECK(bc->lpVtbl->OnNavigateHlink(bc, 0, (IMoniker *)&st_m[1], L"l1", L"f1", &hlid) == S_OK);

                reg_u.rel_calls = 0; reg_m.rel_calls = 0; st_m[0].rel_calls = 0; st_m[1].rel_calls = 0;
                reg_u.throw_on_release = 1;
                reg_m.throw_on_release = 1;
                st_m[0].throw_on_release = 1;
                st_m[1].throw_on_release = 1;

                int caught = CAUGHT_CHAINED_SEH(bc->lpVtbl->Release(bc));
                CHECK(caught == 1);
                CHECK(reg_u.rel_calls == 1 && reg_u.refs == 1);
                CHECK(reg_m.rel_calls == 1 && reg_m.refs == 1);
                CHECK(st_m[0].rel_calls == 1 && st_m[0].refs == 1);
                CHECK(st_m[1].rel_calls == 1 && st_m[1].refs == 1);
                CHECK(g_seh_hits == 4);
            }
        }
    }

    /* 3c. oleaut32_record Build::destroy chained-SEH drainer during GetRecordInfoFromTypeInfo */
    MockTI sub0, outer;
    init_ti(&sub0, 0x47510001u, 16);
    init_ti(&outer, 0x47510002u, 32);
    outer.attr.cVars = 2;
    outer.subs[0] = &sub0;
    outer.vds[0].memid = 1;
    outer.vds[0].varkind = VAR_PERINSTANCE;
    outer.vds[0].oInst = 0;
    outer.vds[0].elemdescVar.tdesc.vt = VT_USERDEFINED;
    outer.vds[0].elemdescVar.tdesc.hreftype = 1;
    outer.vds[1].memid = 2;
    outer.vds[1].varkind = VAR_PERINSTANCE;
    outer.vds[1].oInst = 16;
    outer.vds[1].elemdescVar.tdesc.vt = VT_I4;
    outer.throw_on_names_memid = 2; /* raise SEH on 2nd field's GetNames while b.vars, b.recs, b.done are populated! */

    IRecordInfo *ri = NULL;
    int caught = CAUGHT_CHAINED_SEH(GetRecordInfoFromTypeInfo((ITypeInfo *)&outer, &ri));
    CHECK(caught == 1);
    CHECK(ri == NULL);
    /* b.vars (ReleaseVarDesc), b.recs (outer RecordInfo -> outer Release), and b.done (sub0 RecordInfo -> sub0 Release)
     * MUST ALL drain across 4 chained SEHs! */
    CHECK(outer.rel_var_calls == 2);
    CHECK(outer.rel_calls == 1);
    CHECK(sub0.rel_calls >= 1);
    CHECK(sub0.refs == 1);
    CHECK(outer.refs == 1);
    CHECK(g_seh_hits == 4);
}

/* =========================================================================
 * 4. H47-UNI-01: mfsource / mfsinks tt::ComBox re-entrant Release safety
 * ========================================================================= */
static const GUID kIID_IMFAttributes =
    { 0x2cd2d921, 0xc447, 0x44a7, { 0xa1, 0x3c, 0x4a, 0xda, 0xbf, 0xc2, 0x47, 0xe3 } };
static const GUID kIID_IMFMediaType =
    { 0x44ae0fa8, 0xea31, 0x4109, { 0x8d, 0x2e, 0x4c, 0xae, 0x49, 0x97, 0xc5, 0x55 } };
static const GUID kMF_MT_MAJOR_TYPE =
    { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID kMFMediaType_Audio =
    { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *IsMediaTypeSupported)(void *, void *, void **);
    HRESULT (WINAPI *GetMediaTypeCount)(void *, DWORD *);
    HRESULT (WINAPI *GetMediaTypeByIndex)(void *, DWORD, void **);
    HRESULT (WINAPI *SetCurrentMediaType)(void *, void *);
    HRESULT (WINAPI *GetCurrentMediaType)(void *, void **);
    HRESULT (WINAPI *GetMajorType)(void *, GUID *);
} IMFMediaTypeHandlerVtbl_;
typedef struct { const IMFMediaTypeHandlerVtbl_ *lpVtbl; } IMFMediaTypeHandler_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad_attrs[30];
    HRESULT (WINAPI *GetStreamIdentifier)(void *, DWORD *);
    HRESULT (WINAPI *GetMediaTypeHandler)(void *, IMFMediaTypeHandler_ **);
} IMFStreamDescriptorVtbl_;
typedef struct { const IMFStreamDescriptorVtbl_ *lpVtbl; } IMFStreamDescriptor_;

typedef struct MockMT MockMT;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    /* IMFAttributes (30 methods) */
    HRESULT (WINAPI *GetItem)(void *, REFGUID, void *);
    HRESULT (WINAPI *GetItemType)(void *, REFGUID, DWORD *);
    HRESULT (WINAPI *CompareItem)(void *, REFGUID, void *, BOOL *);
    HRESULT (WINAPI *Compare)(void *, void *, DWORD, BOOL *);
    HRESULT (WINAPI *GetUINT32)(void *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetUINT64)(void *, REFGUID, UINT64 *);
    HRESULT (WINAPI *GetDouble)(void *, REFGUID, double *);
    HRESULT (WINAPI *GetGUID)(void *, REFGUID, GUID *);
    HRESULT (WINAPI *GetStringLength)(void *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetString)(void *, REFGUID, LPWSTR, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedString)(void *, REFGUID, LPWSTR *, UINT32 *);
    HRESULT (WINAPI *GetBlobSize)(void *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetBlob)(void *, REFGUID, UINT8 *, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedBlob)(void *, REFGUID, UINT8 **, UINT32 *);
    HRESULT (WINAPI *GetUnknown)(void *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *SetItem)(void *, REFGUID, void *);
    HRESULT (WINAPI *DeleteItem)(void *, REFGUID);
    HRESULT (WINAPI *DeleteAllItems)(void *);
    HRESULT (WINAPI *SetUINT32)(void *, REFGUID, UINT32);
    HRESULT (WINAPI *SetUINT64)(void *, REFGUID, UINT64);
    HRESULT (WINAPI *SetDouble)(void *, REFGUID, double);
    HRESULT (WINAPI *SetGUID)(void *, REFGUID, REFGUID);
    HRESULT (WINAPI *SetString)(void *, REFGUID, LPCWSTR);
    HRESULT (WINAPI *SetBlob)(void *, REFGUID, const UINT8 *, UINT32);
    HRESULT (WINAPI *SetUnknown)(void *, REFGUID, IUnknown *);
    HRESULT (WINAPI *LockStore)(void *);
    HRESULT (WINAPI *UnlockStore)(void *);
    HRESULT (WINAPI *GetCount)(void *, UINT32 *);
    HRESULT (WINAPI *GetItemByIndex)(void *, UINT32, GUID *, void *);
    HRESULT (WINAPI *CopyAllItems)(void *, void *);
    /* IMFMediaType (5 methods) */
    HRESULT (WINAPI *GetMajorType)(void *, GUID *);
    HRESULT (WINAPI *IsCompressedFormat)(void *, BOOL *);
    HRESULT (WINAPI *IsEqual)(void *, void *, DWORD *);
    HRESULT (WINAPI *GetRepresentation)(void *, GUID, void **);
    HRESULT (WINAPI *FreeRepresentation)(void *, GUID, void *);
} MockMTVtbl;

struct MockMT {
    const MockMTVtbl *lpVtbl;
    LONG refs;
    LONG rel_calls;
    IMFMediaTypeHandler_ *reenter_mth;
    void *reenter_seen;
};

static HRESULT WINAPI mmt_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IMFAttributes) || IsEqualIID(r, &kIID_IMFMediaType)) {
        InterlockedIncrement(&((MockMT *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mmt_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockMT *)s)->refs); }
static ULONG WINAPI mmt_release(void *s)
{
    MockMT *m = (MockMT *)s;
    InterlockedIncrement(&m->rel_calls);
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->reenter_mth) {
        IMFMediaTypeHandler_ *mth = m->reenter_mth;
        m->reenter_mth = NULL;
        void *cur = NULL;
        if (mth->lpVtbl->GetCurrentMediaType(mth, &cur) == S_OK && cur) {
            m->reenter_seen = cur;
            ((IUnknown *)cur)->lpVtbl->Release((IUnknown *)cur);
        }
    }
    return r;
}
static HRESULT WINAPI mmt_stub_hr(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mmt_get_guid(void *s, REFGUID k, GUID *out)
{
    (void)s;
    if (IsEqualGUID(k, &kMF_MT_MAJOR_TYPE)) { *out = kMFMediaType_Audio; return S_OK; }
    return (HRESULT)0xC00D36E6;
}
static HRESULT WINAPI mmt_get_major(void *s, GUID *out) { (void)s; *out = kMFMediaType_Audio; return S_OK; }
static HRESULT WINAPI mmt_get_cnt(void *s, UINT32 *c) { (void)s; *c = 0; return S_OK; }
static HRESULT WINAPI mmt_copy_all(void *s, void *dst) { (void)s; (void)dst; return S_OK; }

static const MockMTVtbl g_mmt_vtbl = {
    mmt_qi, mmt_addref, mmt_release,
    (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr,
    (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr, mmt_get_guid,
    (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr,
    (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr,
    (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr,
    (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr,
    (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr, mmt_get_cnt,
    (void *)mmt_stub_hr, mmt_copy_all,
    mmt_get_major, (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr
};

static void test_h47_uni_01_mf_combox(void)
{
    HMODULE hMfplat = LoadLibraryA("mfplat.dll");
    CHECK(hMfplat != NULL);
    if (!hMfplat) return;

    typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
    typedef HRESULT (WINAPI *pfn_CreateSD)(DWORD, DWORD, void **, IMFStreamDescriptor_ **);
    pfn_MFStartup pStart = (pfn_MFStartup)GetProcAddress(hMfplat, "MFStartup");
    pfn_MFShutdown pShut = (pfn_MFShutdown)GetProcAddress(hMfplat, "MFShutdown");
    pfn_CreateSD pCSD = (pfn_CreateSD)GetProcAddress(hMfplat, "MFCreateStreamDescriptor");
    CHECK(pStart && pShut && pCSD);
    if (!pStart || !pShut || !pCSD) return;

    CHECK(pStart(0x00020070, 0) == S_OK);

    /* mfsource TypeHandler: re-entrant Release during SetCurrentMediaType replacement */
    MockMT mt1 = { &g_mmt_vtbl, 1, 0, NULL, NULL };
    MockMT mt2 = { &g_mmt_vtbl, 1, 0, NULL, NULL };
    void *arr[2] = { &mt1, &mt2 };
    IMFStreamDescriptor_ *sd = NULL;
    CHECK(pCSD(0, 2, arr, &sd) == S_OK && sd != NULL);
    if (sd) {
        IMFMediaTypeHandler_ *mth = NULL;
        CHECK(sd->lpVtbl->GetMediaTypeHandler(sd, &mth) == S_OK && mth != NULL);
        if (mth) {
            CHECK(mth->lpVtbl->SetCurrentMediaType(mth, &mt1) == S_OK);
            mt1.rel_calls = 0;
            mt1.reenter_mth = mth;
            mt1.reenter_seen = NULL;
            /* Replaces current_ with mt2, then releases mt1; mt1's Release re-enters GetCurrentMediaType! */
            CHECK(mth->lpVtbl->SetCurrentMediaType(mth, &mt2) == S_OK);
            CHECK(mt1.rel_calls == 1);
            CHECK(mt1.reenter_seen == &mt2);
            mth->lpVtbl->Release(mth);
        }
        sd->lpVtbl->Release(sd);
    }
    CHECK(mt1.refs == 1 && mt2.refs == 1);

    /* mfsinks: MFCreateSampleGrabberSinkActivate with 11-slot IMFSampleGrabberSinkCallback */
    HMODULE hMf = LoadLibraryA("mf.dll");
    if (hMf) {
        typedef HRESULT (WINAPI *pfn_CreateGrabberAct)(void *, void *, void **);
        pfn_CreateGrabberAct pCGA = (pfn_CreateGrabberAct)GetProcAddress(hMf, "MFCreateSampleGrabberSinkActivate");
        if (pCGA) {
            typedef struct {
                HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
                ULONG   (WINAPI *AddRef)(void *);
                ULONG   (WINAPI *Release)(void *);
                void *slots[8];
            } GrabCbVtbl;
            static const GrabCbVtbl g_cb_vtbl = {
                (void *)tu_qi, (void *)tu_addref, (void *)tu_release,
                { (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr,
                  (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr, (void *)mmt_stub_hr }
            };
            typedef struct { const GrabCbVtbl *lpVtbl; LONG refs; LONG rel_calls; int throw_on_release; } GrabCb;
            GrabCb cb = { &g_cb_vtbl, 1, 0, 0 };
            IUnknown *act = NULL;
            HRESULT hr = pCGA(&mt1, &cb, (void **)&act);
            CHECK(hr == S_OK && act != NULL);
            if (act) {
                act->lpVtbl->Release(act);
            }
            CHECK(cb.refs == 1);
            CHECK(mt1.refs == 1);
        }
    }

    pShut();
}

/* =========================================================================
 * 5. H47-UNI-02: marshal.cpp guest-staged partial-I/O IStream round-trip
 * ========================================================================= */
typedef struct {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    BYTE data[4096];
    ULONG len;
    ULONG pos;
    ULONG read_calls;
    ULONG write_calls;
    ULONG bad_ptr_calls;
} PartialStream;

static int ptr_is_guest_ok(const void *p)
{
    if (!p) return 0;
#if !defined(_WIN64)
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    return 1;
}

static HRESULT WINAPI ps_qi(IStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        InterlockedIncrement(&((PartialStream *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ps_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((PartialStream *)s)->refs); }
static ULONG WINAPI ps_release(IStream *s) { return (ULONG)InterlockedDecrement(&((PartialStream *)s)->refs); }
static HRESULT WINAPI ps_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    PartialStream *ps = (PartialStream *)s;
    ps->read_calls++;
    if ((cb && !ptr_is_guest_ok(pv)) || (pcbRead && !ptr_is_guest_ok(pcbRead))) {
        ps->bad_ptr_calls++;
        return E_POINTER;
    }
    ULONG avail = ps->pos < ps->len ? ps->len - ps->pos : 0;
    ULONG take = cb < avail ? cb : avail;
    if (take > 3) take = 3; /* force short partial reads! */
    if (take) memcpy(pv, ps->data + ps->pos, take);
    ps->pos += take;
    if (pcbRead) *pcbRead = take;
    return (take == 0 && cb > 0) ? S_FALSE : S_OK;
}
static HRESULT WINAPI ps_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    PartialStream *ps = (PartialStream *)s;
    ps->write_calls++;
    if ((cb && !ptr_is_guest_ok(pv)) || (pcbWritten && !ptr_is_guest_ok(pcbWritten))) {
        ps->bad_ptr_calls++;
        return E_POINTER;
    }
    ULONG space = ps->pos < sizeof(ps->data) ? (ULONG)sizeof(ps->data) - ps->pos : 0;
    ULONG put = cb < space ? cb : space;
    if (put > 3) put = 3; /* force short partial writes! */
    if (put) memcpy(ps->data + ps->pos, pv, put);
    ps->pos += put;
    if (ps->pos > ps->len) ps->len = ps->pos;
    if (pcbWritten) *pcbWritten = put;
    return S_OK;
}
static HRESULT WINAPI ps_seek(IStream *s, LARGE_INTEGER dlibMove, DWORD dwOrigin, ULARGE_INTEGER *plibNewPosition)
{
    PartialStream *ps = (PartialStream *)s;
    LONGLONG base = (dwOrigin == STREAM_SEEK_SET) ? 0 : (dwOrigin == STREAM_SEEK_CUR) ? ps->pos : ps->len;
    LONGLONG np = base + dlibMove.QuadPart;
    if (np < 0 || np > (LONGLONG)sizeof(ps->data)) return STG_E_INVALIDFUNCTION;
    ps->pos = (ULONG)np;
    if (plibNewPosition) plibNewPosition->QuadPart = ps->pos;
    return S_OK;
}
static HRESULT WINAPI ps_setsize(IStream *s, ULARGE_INTEGER u) { (void)s; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI ps_copyto(IStream *s, IStream *p, ULARGE_INTEGER u, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s;(void)p;(void)u;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI ps_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI ps_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ps_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI ps_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI ps_stat(IStream *s, STATSTG *st, DWORD f)
{
    PartialStream *ps = (PartialStream *)s;
    (void)f;
    if (!ptr_is_guest_ok(st)) { ps->bad_ptr_calls++; return E_POINTER; }
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = ps->len;
    return S_OK;
}
static HRESULT WINAPI ps_clone(IStream *s, IStream **o) { (void)s; *o = NULL; return E_NOTIMPL; }

static const IStreamVtbl g_ps_vtbl = {
    ps_qi, ps_addref, ps_release,
    ps_read, ps_write, ps_seek, ps_setsize, ps_copyto,
    ps_commit, ps_revert, ps_lock, ps_unlock, ps_stat, ps_clone
};

static void test_h47_uni_02_marshal_partial_stream(void)
{
    PartialStream ps;
    memset(&ps, 0, sizeof ps);
    ps.lpVtbl = &g_ps_vtbl;
    ps.refs = 1;

    ThrowUnk target = { &g_tu_vtbl, 1, 0, 0 };

    HRESULT hr = CoMarshalInterface((IStream *)&ps, &IID_IUnknown, (IUnknown *)&target,
                                    MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(hr == S_OK);
    CHECK(ps.len >= 68);
    CHECK(ps.write_calls > 10);
    CHECK(ps.bad_ptr_calls == 0);

    ps.pos = 0;
    IUnknown *out = NULL;
    hr = CoUnmarshalInterface((IStream *)&ps, &IID_IUnknown, (void **)&out);
    CHECK(hr == S_OK);
    CHECK(out == (IUnknown *)&target);
    CHECK(ps.read_calls > 10);
    CHECK(ps.bad_ptr_calls == 0);
    if (out) IUnknown_Release(out);
    CHECK(target.refs == 1);
}

int main(void)
{
    void *vh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(vh != NULL);
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)));

    test_h47_com_01_wsasocket();
    test_h47_com_02_08_uia();
    test_h47_sib_01_destructors();
    test_h47_uni_01_mf_combox();
    test_h47_uni_02_marshal_partial_stream();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        fprintf(stderr, "TEST_H47_P1_COM_REM_S1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H47_P1_COM_REM_S1_1440 OK\n");
    return 0;
}
