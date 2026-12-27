/* Regression test for Hunt-11 Wave 2B (P2 satellites):
 *   - H11O-4 (p2_inst_ext.cpp): SxsNameImpl::IsEqual COM slot probe + sparse mock + AppCall
 *   - H11O-4 (p2_web_ext.cpp): ShowHTMLDialog IMoniker slot probe + sparse mock + AppCall
 *   - H11O-4 (p2_web_ifaces.cpp): BindHostObj::MonikerBindToStorage/Object sparse-mock slot probe + AppCall
 *   - H11O-4 (p2_web_mshtml_classes.cpp): DwnBindInfoObj/GenericWebObj/HtmlDocumentObj/HtmlPopupObj GetSite + GetClientSite AppCall
 *   - H11O-5 (p2_security_ext.cpp): DsQuoteRdnValueW/A & DsUnquoteRdnValueW/A cap + fallible alloc + overlap + round-trip
 *   - H11O-8 (p2_inst_ext.cpp, p2_web_ifaces.cpp): nothrow COM class / tear-off creation smoke */
#define _WIN32_WINNT 0x0602
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define TEST_SEH_CODE 0xE0144011u

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void *g_noaccess;

typedef HRESULT (WINAPI *pfn_CoInitializeEx)(void *, DWORD);
typedef void    (WINAPI *pfn_CoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
typedef void   *(WINAPI *pfn_CoTaskMemAlloc)(SIZE_T);

static pfn_CoInitializeEx   pCoInitializeEx;
static pfn_CoUninitialize   pCoUninitialize;
static pfn_CoCreateInstance pCoCreateInstance;
static pfn_CoTaskMemAlloc   pCoTaskMemAlloc;

/* Minimal raw COM vtables */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} IUnkVtbl_t;

typedef struct { const IUnkVtbl_t *vt; } IUnk_t;

static void com_rel(void *p)
{
    if (p) ((IUnk_t *)p)->vt->Release(p);
}

static const GUID MY_IID_IUnknown        = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID MY_IID_IBindHost       = { 0xFC4801A1, 0x2BA9, 0x11CF, { 0xA2,0x29,0x00,0xAA,0x00,0x3D,0x73,0x52 } };
static const GUID MY_IID_IObjectWithSite = { 0xFC4801A3, 0x2BA9, 0x11CF, { 0xA2,0x29,0x00,0xAA,0x00,0x3D,0x73,0x52 } };
static const GUID MY_IID_IOleObject      = { 0x00000112, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID MY_IID_IStream         = { 0x0000000C, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID MY_CLSID_CDwnBindInfo  = { 0x3050F3C2, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_TridentAPI    = { 0x429AF92C, 0xA51F, 0x11D2, { 0x86,0x1E,0x00,0xC0,0x4F,0xA3,0x5C,0x89 } };
static const GUID MY_CLSID_HTMLDocument  = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID MY_CLSID_HTMLPopup     = { 0x3050F667, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_CTaskSched    = { 0x148BD52A, 0xA2AB, 0x11CE, { 0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03 } };
static const GUID MY_IID_ITaskSched      = { 0x148BD527, 0xA2AB, 0x11CE, { 0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03 } };
static const GUID MY_CLSID_SoftDistExt   = { 0xB15B8DC0, 0xC7E1, 0x11D0, { 0x86,0x80,0x00,0xAA,0x00,0xBD,0xCB,0x71 } };
static const GUID MY_CLSID_XMLDSOControl = { 0x550DDA30, 0x0541, 0x11D2, { 0x9C,0xA9,0x00,0x60,0xB0,0xEC,0x3D,0x39 } };
static const GUID MY_IID_IMonikerProp    = { 0xA5CA5F7F, 0x1847, 0x4D87, { 0x9C,0x5B,0x91,0x85,0x09,0xF7,0x51,0x1D } };
static const GUID MY_IID_IBindProtocol   = { 0x79EAC9CD, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };

/* ==================================================================
 * 1. H11O-4: p2_inst_ext.cpp — SxsNameImpl::IsEqual
 * ================================================================== */
typedef struct {
    void *slots[12];
} IAsmNameVtbl_t;

typedef struct {
    const IAsmNameVtbl_t *vt;
    const WCHAR *disp;
    int throw_seh;
    int calls;
} MockAsmName;

static HRESULT WINAPI mock_asm_get_disp(void *self, WCHAR *buf, DWORD *pcc, DWORD flags)
{
    MockAsmName *m = (MockAsmName *)self;
    (void)flags;
    m->calls++;
    if (m->throw_seh) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (!pcc || !buf) return E_INVALIDARG;
    DWORD n = (DWORD)wcslen(m->disp) + 1;
    if (*pcc < n) { *pcc = n; return (HRESULT)0x8007007Au; }
    memcpy(buf, m->disp, n * sizeof(WCHAR));
    *pcc = n;
    return S_OK;
}

typedef HRESULT (WINAPI *pfn_IsEqual)(void *, void *, DWORD);
typedef HRESULT (WINAPI *pfn_GetDisplayName_Asm)(void *, WCHAR *, DWORD *, DWORD);
typedef HRESULT (WINAPI *pfn_CreateAssemblyNameObject)(void **, LPCWSTR, DWORD, void *);

struct isequal_ctx { void *nm; void *other; HRESULT hr; };
static void call_isequal(void *arg)
{
    struct isequal_ctx *c = (struct isequal_ctx *)arg;
    pfn_IsEqual fn = (pfn_IsEqual)((const IAsmNameVtbl_t *)((IUnk_t *)c->nm)->vt)->slots[10];
    c->hr = fn(c->nm, c->other, 0);
}

static void test_sxs_isequal(void)
{
    HMODULE hs = LoadLibraryA("sxs.dll");
    CHECK(hs != NULL, "LoadLibraryA(sxs.dll) failed");
    if (!hs) return;
    pfn_CreateAssemblyNameObject pCreate = (pfn_CreateAssemblyNameObject)(void *)GetProcAddress(hs, "CreateAssemblyNameObject");
    CHECK(pCreate != NULL, "GetProcAddress(CreateAssemblyNameObject) failed");
    if (!pCreate) return;

    void *nm = NULL;
    HRESULT hr = pCreate(&nm, L"TestAsm1440,version=\"1.2.3.4\"", 1 /* CANOF_PARSE_DISPLAY_NAME */, NULL);
    CHECK(hr == S_OK && nm != NULL, "CreateAssemblyNameObject failed: 0x%08lx", (unsigned long)hr);
    if (!nm) return;

    WCHAR canon[256] = {0};
    DWORD csz = 256;
    pfn_GetDisplayName_Asm pGetDisp = (pfn_GetDisplayName_Asm)((const IAsmNameVtbl_t *)((IUnk_t *)nm)->vt)->slots[6];
    CHECK(pGetDisp(nm, canon, &csz, 0) == S_OK, "SxsNameImpl::GetDisplayName failed");

    pfn_IsEqual pEq = (pfn_IsEqual)((const IAsmNameVtbl_t *)((IUnk_t *)nm)->vt)->slots[10];

    /* Bad pointers: unmapped object, bad vtable, NULL slot 6 */
    CHECK(pEq(nm, g_noaccess, 0) == E_INVALIDARG, "IsEqual(noaccess) expected E_INVALIDARG");
    struct { const void *vt; } bad_vt_obj = { g_noaccess };
    CHECK(pEq(nm, &bad_vt_obj, 0) == E_INVALIDARG, "IsEqual(bad vtbl) expected E_INVALIDARG");
    IAsmNameVtbl_t null_slot_vt;
    memset(&null_slot_vt, 0, sizeof(null_slot_vt));
    struct { const IAsmNameVtbl_t *vt; } null_slot_obj = { &null_slot_vt };
    CHECK(pEq(nm, &null_slot_obj, 0) == E_INVALIDARG, "IsEqual(NULL slot 6) expected E_INVALIDARG");

    /* Sparse mock: ONLY slot 6 populated (IUnknown 0..2 NULL) */
    IAsmNameVtbl_t sparse_vt;
    memset(&sparse_vt, 0, sizeof(sparse_vt));
    sparse_vt.slots[6] = (void *)mock_asm_get_disp;
    MockAsmName mock = { &sparse_vt, canon, 0, 0 };
    CHECK(pEq(nm, &mock, 0) == S_OK && mock.calls == 1, "IsEqual(sparse match) failed");
    mock.disp = L"OtherAsm1440,version=\"9.9.9.9\"";
    CHECK(pEq(nm, &mock, 0) == S_FALSE && mock.calls == 2, "IsEqual(sparse mismatch) failed");

    /* AppCall SEH propagation */
    mock.throw_seh = 1;
    struct seh_node sn = { 0, 0 };
    struct isequal_ctx ctx = { nm, &mock, S_OK };
    int caught = seh_call(call_isequal, &ctx, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "IsEqual SEH via AppCall failed (caught=%d code=0x%lx)", caught, (unsigned long)sn.code);

    com_rel(nm);
    FreeLibrary(hs);
}

/* ==================================================================
 * 2. H11O-4: p2_web_ext.cpp — mshtml!ShowHTMLDialog
 * ================================================================== */
typedef struct {
    void *slots[23];
} IMonikerVtbl_t;

typedef struct {
    const IMonikerVtbl_t *vt;
    int throw_seh;
    HRESULT ret_hr;
    int calls;
} MockMoniker;

static HRESULT WINAPI mock_mk_get_disp(void *self, void *pbc, void *pmkToLeft, WCHAR **ppwz)
{
    MockMoniker *m = (MockMoniker *)self;
    (void)pbc; (void)pmkToLeft;
    m->calls++;
    if (m->throw_seh) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (m->ret_hr < 0) return m->ret_hr;
    if (ppwz) {
        const WCHAR *url = L"http://example.invalid/1440";
        SIZE_T bytes = (wcslen(url) + 1) * sizeof(WCHAR);
        WCHAR *p = (WCHAR *)pCoTaskMemAlloc(bytes);
        if (p) memcpy(p, url, bytes);
        *ppwz = p;
    }
    return S_OK;
}

typedef HRESULT (WINAPI *pfn_ShowHTMLDialog)(HWND, void *, void *, WCHAR *, void *);

struct show_ctx { pfn_ShowHTMLDialog fn; void *mk; HRESULT hr; };
static void call_show_html(void *arg)
{
    struct show_ctx *c = (struct show_ctx *)arg;
    c->hr = c->fn(NULL, c->mk, NULL, NULL, NULL);
}

static void test_show_html_dialog(void)
{
    HMODULE hm = LoadLibraryA("mshtml.dll");
    CHECK(hm != NULL, "LoadLibraryA(mshtml.dll) failed");
    if (!hm) return;
    pfn_ShowHTMLDialog pShow = (pfn_ShowHTMLDialog)(void *)GetProcAddress(hm, "ShowHTMLDialog");
    CHECK(pShow != NULL, "GetProcAddress(ShowHTMLDialog) failed");
    if (!pShow) return;

    /* Bad pointers: unmapped pMk, bad vtbl, NULL slot 20 */
    CHECK(pShow(NULL, g_noaccess, NULL, NULL, NULL) == E_INVALIDARG, "ShowHTMLDialog(noaccess) expected E_INVALIDARG");
    struct { const void *vt; } bad_vt = { g_noaccess };
    CHECK(pShow(NULL, &bad_vt, NULL, NULL, NULL) == E_INVALIDARG, "ShowHTMLDialog(bad vtbl) expected E_INVALIDARG");
    IMonikerVtbl_t null_vt;
    memset(&null_vt, 0, sizeof(null_vt));
    struct { const IMonikerVtbl_t *vt; } null_obj = { &null_vt };
    CHECK(pShow(NULL, &null_obj, NULL, NULL, NULL) == E_INVALIDARG, "ShowHTMLDialog(NULL slot 20) expected E_INVALIDARG");

    /* Sparse mock IMoniker: ONLY slot 20 populated */
    IMonikerVtbl_t sparse_vt;
    memset(&sparse_vt, 0, sizeof(sparse_vt));
    sparse_vt.slots[20] = (void *)mock_mk_get_disp;
    MockMoniker mk = { &sparse_vt, 0, S_OK, 0 };
    CHECK(pShow(NULL, &mk, NULL, NULL, NULL) == E_NOTIMPL && mk.calls == 1, "ShowHTMLDialog(sparse ok) failed");
    mk.ret_hr = E_ACCESSDENIED;
    CHECK(pShow(NULL, &mk, NULL, NULL, NULL) == E_ACCESSDENIED && mk.calls == 2, "ShowHTMLDialog(sparse err) failed");

    /* AppCall SEH propagation */
    mk.throw_seh = 1;
    struct seh_node sn = { 0, 0 };
    struct show_ctx ctx = { pShow, &mk, S_OK };
    int caught = seh_call(call_show_html, &ctx, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "ShowHTMLDialog SEH via AppCall failed (caught=%d code=0x%lx)", caught, (unsigned long)sn.code);

    FreeLibrary(hm);
}

/* ==================================================================
 * 3. H11O-4: p2_web_ifaces.cpp — BindHostObj::MonikerBindToStorage/Object
 * ================================================================== */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateMoniker)(void *, LPOLESTR, void *, void **, DWORD);
    HRESULT (WINAPI *MonikerBindToStorage)(void *, void *, void *, void *, const GUID *, void **);
    HRESULT (WINAPI *MonikerBindToObject)(void *, void *, void *, void *, const GUID *, void **);
} IBindHostVtbl_t;

typedef struct { const IBindHostVtbl_t *vt; } IBindHost_t;

static HRESULT WINAPI mock_mk_bind_storage(void *self, void *pbc, void *pmkLeft, const GUID *riid, void **ppv)
{
    MockMoniker *m = (MockMoniker *)self;
    (void)pbc; (void)pmkLeft; (void)riid;
    m->calls++;
    if (m->throw_seh) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (ppv) *ppv = NULL;
    return m->ret_hr;
}

static HRESULT WINAPI mock_mk_bind_object(void *self, void *pbc, void *pmkLeft, const GUID *riid, void **ppv)
{
    MockMoniker *m = (MockMoniker *)self;
    (void)pbc; (void)pmkLeft; (void)riid;
    m->calls++;
    if (m->throw_seh) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (ppv) *ppv = NULL;
    return m->ret_hr;
}

struct bh_ctx { IBindHost_t *bh; void *mk; int is_obj; HRESULT hr; };
static void call_bh_bind(void *arg)
{
    struct bh_ctx *c = (struct bh_ctx *)arg;
    void *out = NULL;
    if (c->is_obj)
        c->hr = c->bh->vt->MonikerBindToObject(c->bh, c->mk, NULL, NULL, &MY_IID_IUnknown, &out);
    else
        c->hr = c->bh->vt->MonikerBindToStorage(c->bh, c->mk, NULL, NULL, &MY_IID_IStream, &out);
}

typedef HRESULT (WINAPI *pfn_CreateURLMoniker)(void *, LPCWSTR, void **);

static void test_bindhost(void)
{
    HMODULE hu = LoadLibraryA("urlmon.dll");
    CHECK(hu != NULL, "LoadLibraryA(urlmon.dll) failed");
    if (!hu) return;
    pfn_CreateURLMoniker pCUM = (pfn_CreateURLMoniker)(void *)GetProcAddress(hu, "CreateURLMoniker");
    CHECK(pCUM != NULL, "GetProcAddress(CreateURLMoniker) failed");
    if (!pCUM) return;

    void *umk = NULL;
    CHECK(pCUM(NULL, L"http://example.invalid/test", &umk) == S_OK && umk != NULL, "CreateURLMoniker failed");
    if (!umk) return;

    IBindHost_t *bh = NULL;
    HRESULT hr = ((IUnk_t *)umk)->vt->QueryInterface(umk, &MY_IID_IBindHost, (void **)&bh);
    CHECK(hr == S_OK && bh != NULL, "QI(IBindHost) failed: 0x%08lx", (unsigned long)hr);
    if (bh) {
        void *out = NULL;
        /* Bad pointers */
        CHECK(bh->vt->MonikerBindToStorage(bh, g_noaccess, NULL, NULL, &MY_IID_IStream, &out) == E_INVALIDARG, "BindToStorage(noaccess)");
        CHECK(bh->vt->MonikerBindToObject(bh, g_noaccess, NULL, NULL, &MY_IID_IUnknown, &out) == E_INVALIDARG, "BindToObject(noaccess)");

        /* Sparse mock IMoniker: ONLY slot 9 (BindToStorage) populated */
        IMonikerVtbl_t vt_s;
        memset(&vt_s, 0, sizeof(vt_s));
        vt_s.slots[9] = (void *)mock_mk_bind_storage;
        MockMoniker mk_s = { &vt_s, 0, (HRESULT)0x000401E8u /* MK_S_ASYNCHRONOUS */, 0 };
        hr = bh->vt->MonikerBindToStorage(bh, &mk_s, NULL, NULL, &MY_IID_IStream, &out);
        CHECK(hr == (HRESULT)0x000401E8u && mk_s.calls == 1, "BindToStorage(sparse mock) failed: hr=0x%08lx calls=%d", (unsigned long)hr, mk_s.calls);

        /* Sparse mock IMoniker: ONLY slot 8 (BindToObject) populated */
        IMonikerVtbl_t vt_o;
        memset(&vt_o, 0, sizeof(vt_o));
        vt_o.slots[8] = (void *)mock_mk_bind_object;
        MockMoniker mk_o = { &vt_o, 0, E_ACCESSDENIED, 0 };
        hr = bh->vt->MonikerBindToObject(bh, &mk_o, NULL, NULL, &MY_IID_IUnknown, &out);
        CHECK(hr == E_ACCESSDENIED && mk_o.calls == 1, "BindToObject(sparse mock) failed: hr=0x%08lx calls=%d", (unsigned long)hr, mk_o.calls);

        /* AppCall SEH propagation for both BindToStorage and BindToObject */
        mk_s.throw_seh = 1;
        struct seh_node sn1 = { 0, 0 };
        struct bh_ctx c1 = { bh, &mk_s, 0, S_OK };
        int caught1 = seh_call(call_bh_bind, &c1, &sn1);
        CHECK(caught1 == 1 && sn1.code == TEST_SEH_CODE, "BindToStorage SEH via AppCall failed");

        mk_o.throw_seh = 1;
        struct seh_node sn2 = { 0, 0 };
        struct bh_ctx c2 = { bh, &mk_o, 1, S_OK };
        int caught2 = seh_call(call_bh_bind, &c2, &sn2);
        CHECK(caught2 == 1 && sn2.code == TEST_SEH_CODE, "BindToObject SEH via AppCall failed");

        bh->vt->Release(bh);
    }
    com_rel(umk);
    FreeLibrary(hu);
}

/* ==================================================================
 * 4. H11O-4: p2_web_mshtml_classes.cpp — SiteSub::GetSite + GetClientSite
 * ================================================================== */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetSite)(void *, void *);
    HRESULT (WINAPI *GetSite)(void *, const GUID *, void **);
} IObjSiteVtbl_t;

typedef struct { const IObjSiteVtbl_t *vt; } IObjSite_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetClientSite)(void *, void *);
    HRESULT (WINAPI *GetClientSite)(void *, void **);
} IOleObjVtbl_t;

typedef struct { const IOleObjVtbl_t *vt; } IOleObj_t;

typedef struct {
    const IUnkVtbl_t *vt;
    LONG refs;
    int throw_qi;
    int throw_addref_after;
    int addref_calls;
} MockSite;

static HRESULT WINAPI mock_site_qi(void *self, const GUID *riid, void **ppv)
{
    MockSite *m = (MockSite *)self;
    if (m->throw_qi) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (!ppv) return E_POINTER;
    if (memcmp(riid, &MY_IID_IUnknown, sizeof(GUID)) == 0) {
        InterlockedIncrement(&m->refs);
        *ppv = m;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI mock_site_addref(void *self)
{
    MockSite *m = (MockSite *)self;
    m->addref_calls++;
    if (m->throw_addref_after && m->addref_calls > m->throw_addref_after)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}

static ULONG WINAPI mock_site_release(void *self)
{
    MockSite *m = (MockSite *)self;
    return (ULONG)InterlockedDecrement(&m->refs);
}

static const IUnkVtbl_t g_mock_site_vt = { mock_site_qi, mock_site_addref, mock_site_release };

struct getsite_ctx { IObjSite_t *ows; HRESULT hr; };
static void call_getsite(void *arg)
{
    struct getsite_ctx *c = (struct getsite_ctx *)arg;
    void *out = NULL;
    c->hr = c->ows->vt->GetSite(c->ows, &MY_IID_IUnknown, &out);
    if (out) com_rel(out);
}

struct getcs_ctx { IOleObj_t *oo; HRESULT hr; };
static void call_getcs(void *arg)
{
    struct getcs_ctx *c = (struct getcs_ctx *)arg;
    void *out = NULL;
    c->hr = c->oo->vt->GetClientSite(c->oo, &out);
    if (out) com_rel(out);
}

static void check_ows_clsid(const GUID *clsid, const char *label)
{
    IObjSite_t *ows = NULL;
    HRESULT hr = pCoCreateInstance(clsid, NULL, 1 /* CLSCTX_INPROC_SERVER */, &MY_IID_IObjectWithSite, (void **)&ows);
    CHECK(hr == S_OK && ows != NULL, "%s CoCreateInstance(IObjectWithSite) failed: 0x%08lx", label, (unsigned long)hr);
    if (!ows) return;

    MockSite site = { &g_mock_site_vt, 1, 0, 0, 0 };
    CHECK(ows->vt->SetSite(ows, &site) == S_OK, "%s SetSite failed", label);

    void *got = NULL;
    CHECK(ows->vt->GetSite(ows, &MY_IID_IUnknown, &got) == S_OK && got == &site, "%s GetSite normal failed", label);
    if (got) com_rel(got);

    site.throw_qi = 1;
    struct seh_node sn = { 0, 0 };
    struct getsite_ctx ctx = { ows, S_OK };
    int caught = seh_call(call_getsite, &ctx, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "%s GetSite SEH via AppCall failed (caught=%d code=0x%lx)", label, caught, (unsigned long)sn.code);

    site.throw_qi = 0;
    CHECK(ows->vt->SetSite(ows, NULL) == S_OK, "%s SetSite(NULL) failed", label);
    ows->vt->Release(ows);
}

static void test_mshtml_sites(void)
{
    check_ows_clsid(&MY_CLSID_CDwnBindInfo, "CDwnBindInfo");
    check_ows_clsid(&MY_CLSID_TridentAPI,   "GenericWebObj(TridentAPI)");
    check_ows_clsid(&MY_CLSID_HTMLDocument, "HtmlDocumentObj");
    check_ows_clsid(&MY_CLSID_HTMLPopup,    "HtmlPopupObj");

    /* Sibling: HtmlDocumentObj::OleObjectSub::GetClientSite AddRef AppCall */
    IOleObj_t *oo = NULL;
    HRESULT hr = pCoCreateInstance(&MY_CLSID_HTMLDocument, NULL, 1, &MY_IID_IOleObject, (void **)&oo);
    CHECK(hr == S_OK && oo != NULL, "HTMLDocument QI(IOleObject) failed: 0x%08lx", (unsigned long)hr);
    if (oo) {
        MockSite cs = { &g_mock_site_vt, 1, 0, 1, 0 }; /* 1st AddRef in SetClientSite succeeds; 2nd in GetClientSite throws */
        CHECK(oo->vt->SetClientSite(oo, &cs) == S_OK, "SetClientSite failed");
        struct seh_node sn = { 0, 0 };
        struct getcs_ctx ctx = { oo, S_OK };
        int caught = seh_call(call_getcs, &ctx, &sn);
        CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "GetClientSite SEH via AppCall failed");
        cs.throw_addref_after = 0;
        oo->vt->SetClientSite(oo, NULL);
        oo->vt->Release(oo);
    }
}

/* ==================================================================
 * 5. H11O-5: p2_security_ext.cpp — DsQuoteRdnValueW/A & DsUnquoteRdnValueW/A
 * ================================================================== */
typedef DWORD (WINAPI *pfn_DsQuoteW)(DWORD, const WCHAR *, DWORD *, WCHAR *);
typedef DWORD (WINAPI *pfn_DsQuoteA)(DWORD, const char *, DWORD *, char *);
typedef DWORD (WINAPI *pfn_DsUnquoteW)(DWORD, const WCHAR *, DWORD *, WCHAR *);
typedef DWORD (WINAPI *pfn_DsUnquoteA)(DWORD, const char *, DWORD *, char *);

static void test_ds_quote_rdn(void)
{
    HMODULE hn = LoadLibraryA("ntdsapi.dll");
    CHECK(hn != NULL, "LoadLibraryA(ntdsapi.dll) failed");
    if (!hn) return;

    pfn_DsQuoteW   pQW = (pfn_DsQuoteW)(void *)GetProcAddress(hn, "DsQuoteRdnValueW");
    pfn_DsQuoteA   pQA = (pfn_DsQuoteA)(void *)GetProcAddress(hn, "DsQuoteRdnValueA");
    pfn_DsUnquoteW pUW = (pfn_DsUnquoteW)(void *)GetProcAddress(hn, "DsUnquoteRdnValueW");
    pfn_DsUnquoteA pUA = (pfn_DsUnquoteA)(void *)GetProcAddress(hn, "DsUnquoteRdnValueA");
    CHECK(pQW && pQA && pUW && pUA, "ntdsapi exports missing");
    if (!pQW || !pQA || !pUW || !pUA) return;

    /* Empty input parity */
    DWORD qlen = 99;
    WCHAR wbuf[128] = {0};
    char  abuf[128] = {0};
    CHECK(pQW(0, NULL, &qlen, NULL) == ERROR_BUFFER_OVERFLOW && qlen == 0, "DsQuoteRdnValueW(0, NULL, NULL)");
    CHECK(pQW(0, NULL, &qlen, wbuf) == ERROR_SUCCESS && qlen == 0, "DsQuoteRdnValueW(0, NULL, buf)");
    qlen = 99;
    CHECK(pQA(0, NULL, &qlen, NULL) == ERROR_BUFFER_OVERFLOW && qlen == 0, "DsQuoteRdnValueA(0, NULL, NULL)");
    CHECK(pQA(0, NULL, &qlen, abuf) == ERROR_SUCCESS && qlen == 0, "DsQuoteRdnValueA(0, NULL, buf)");

    /* Round-trip W + A with quotes, backslashes, leading/trailing spaces, commas */
    const WCHAR *rawW = L" #Bob, \"A\\B\" ";
    qlen = 0;
    CHECK(pQW((DWORD)wcslen(rawW), rawW, &qlen, NULL) == ERROR_BUFFER_OVERFLOW && qlen == wcslen(rawW) + 5,
          "DsQuoteRdnValueW size query (got %lu)", (unsigned long)qlen);
    CHECK(pQW((DWORD)wcslen(rawW), rawW, &qlen, wbuf) == ERROR_SUCCESS, "DsQuoteRdnValueW write");
    CHECK(qlen == 18 && wcsncmp(wbuf, L"\" #Bob, \\\"A\\\\B\\\" \"", 18) == 0, "DsQuoteRdnValueW output mismatch");
    DWORD ulen = 128;
    WCHAR ubufW[128] = {0};
    CHECK(pUW(qlen, wbuf, &ulen, ubufW) == ERROR_SUCCESS && ulen == wcslen(rawW) && wcsncmp(ubufW, rawW, ulen) == 0,
          "DsUnquoteRdnValueW round-trip");

    /* Overlapping in-place W buffer */
    WCHAR ovW[64];
    wcscpy(ovW, L"a,b\"c");
    DWORD ovLen = 64;
    CHECK(pQW(5, ovW, &ovLen, ovW) == ERROR_SUCCESS && ovLen == 8 && wcsncmp(ovW, L"\"a,b\\\"c\"", 8) == 0,
          "DsQuoteRdnValueW overlapping in-place");
    DWORD ovULen = 64;
    CHECK(pUW(ovLen, ovW, &ovULen, ovW) == ERROR_SUCCESS && ovULen == 5 && wcsncmp(ovW, L"a,b\"c", 5) == 0,
          "DsUnquoteRdnValueW overlapping in-place");

    /* Round-trip A */
    const char *rawA = "Smith, \"X\\Y\"";
    qlen = 0;
    CHECK(pQA((DWORD)strlen(rawA), rawA, &qlen, NULL) == ERROR_BUFFER_OVERFLOW && qlen == strlen(rawA) + 5,
          "DsQuoteRdnValueA size query");
    CHECK(pQA((DWORD)strlen(rawA), rawA, &qlen, abuf) == ERROR_SUCCESS, "DsQuoteRdnValueA write");
    ulen = 128;
    char ubufA[128] = {0};
    CHECK(pUA(qlen, abuf, &ulen, ubufA) == ERROR_SUCCESS && ulen == strlen(rawA) && memcmp(ubufA, rawA, ulen) == 0,
          "DsUnquoteRdnValueA round-trip");

    /* Uncapped length (> 65536) succeeds (size query + full round-trip), while overflow/unreadable fail cleanly */
    const DWORD over = 65537u;
    WCHAR *bigW = (WCHAR *)VirtualAlloc(NULL, (SIZE_T)(over + 4u) * sizeof(WCHAR), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    char  *bigA = (char *)VirtualAlloc(NULL, (SIZE_T)(over + 4u), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    WCHAR *qbigW = (WCHAR *)VirtualAlloc(NULL, (SIZE_T)(over + 4u) * sizeof(WCHAR), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    WCHAR *ubigW = (WCHAR *)VirtualAlloc(NULL, (SIZE_T)(over + 4u) * sizeof(WCHAR), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    char  *qbigA = (char *)VirtualAlloc(NULL, (SIZE_T)(over + 4u), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    char  *ubigA = (char *)VirtualAlloc(NULL, (SIZE_T)(over + 4u), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(bigW && bigA && qbigW && ubigW && qbigA && ubigA, "VirtualAlloc(65537) failed");
    if (bigW && bigA && qbigW && ubigW && qbigA && ubigA) {
        for (DWORD i = 0; i < over; i++) { bigW[i] = L'A'; bigA[i] = 'A'; }
        bigW[100] = L','; bigA[100] = ','; /* triggers outer quoting (+2 chars) */
        DWORD out_len = 0;
        CHECK(pQW(over, bigW, &out_len, NULL) == ERROR_BUFFER_OVERFLOW && out_len == over + 2u,
              "DsQuoteRdnValueW(65537) uncapped size query");
        CHECK(pQW(over, bigW, &out_len, qbigW) == ERROR_SUCCESS && out_len == over + 2u &&
              qbigW[0] == L'"' && qbigW[out_len - 1] == L'"',
              "DsQuoteRdnValueW(65537) uncapped write");
        DWORD uout_len = 0;
        CHECK(pUW(out_len, qbigW, &uout_len, NULL) == ERROR_BUFFER_OVERFLOW && uout_len == over,
              "DsUnquoteRdnValueW(65539) uncapped size query");
        CHECK(pUW(out_len, qbigW, &uout_len, ubigW) == ERROR_SUCCESS && uout_len == over &&
              memcmp(ubigW, bigW, (SIZE_T)over * sizeof(WCHAR)) == 0,
              "DsUnquoteRdnValueW(65539) uncapped round-trip");

        out_len = 0;
        CHECK(pQA(over, bigA, &out_len, NULL) == ERROR_BUFFER_OVERFLOW && out_len == over + 2u,
              "DsQuoteRdnValueA(65537) uncapped size query");
        CHECK(pQA(over, bigA, &out_len, qbigA) == ERROR_SUCCESS && out_len == over + 2u &&
              qbigA[0] == '"' && qbigA[out_len - 1] == '"',
              "DsQuoteRdnValueA(65537) uncapped write");
        uout_len = 0;
        CHECK(pUA(out_len, qbigA, &uout_len, NULL) == ERROR_BUFFER_OVERFLOW && uout_len == over,
              "DsUnquoteRdnValueA(65539) uncapped size query");
        CHECK(pUA(out_len, qbigA, &uout_len, ubigA) == ERROR_SUCCESS && uout_len == over &&
              memcmp(ubigA, bigA, (SIZE_T)over) == 0,
              "DsUnquoteRdnValueA(65539) uncapped round-trip");

        /* Overflow lengths and unreadable pointers must still fail cleanly */
        out_len = 0;
        CHECK(pQW(0xFFFFFFFFu, bigW, &out_len, NULL) == ERROR_INVALID_PARAMETER,
              "DsQuoteRdnValueW overflow length rejection");
        CHECK(pQA(0x80000001u, bigA, &out_len, NULL) == ERROR_INVALID_PARAMETER,
              "DsQuoteRdnValueA overflow length rejection");
        CHECK(pUW(0xFFFFFFFFu, bigW, &out_len, NULL) == ERROR_INVALID_PARAMETER,
              "DsUnquoteRdnValueW overflow length rejection");
        CHECK(pUA(0x80000001u, bigA, &out_len, NULL) == ERROR_INVALID_PARAMETER,
              "DsUnquoteRdnValueA overflow length rejection");
        CHECK(pQW(over, (const WCHAR *)(uintptr_t)0x1000, &out_len, NULL) == ERROR_INVALID_PARAMETER,
              "DsQuoteRdnValueW unreadable pointer rejection");
        CHECK(pQA(over, (const char *)(uintptr_t)0x1000, &out_len, NULL) == ERROR_INVALID_PARAMETER,
              "DsQuoteRdnValueA unreadable pointer rejection");
    }
    if (bigW) VirtualFree(bigW, 0, MEM_RELEASE);
    if (bigA) VirtualFree(bigA, 0, MEM_RELEASE);
    if (qbigW) VirtualFree(qbigW, 0, MEM_RELEASE);
    if (ubigW) VirtualFree(ubigW, 0, MEM_RELEASE);
    if (qbigA) VirtualFree(qbigA, 0, MEM_RELEASE);
    if (ubigA) VirtualFree(ubigA, 0, MEM_RELEASE);

    FreeLibrary(hn);
}

/* ==================================================================
 * 6. H11O-8: nothrow COM class / tear-off creation smoke
 * ================================================================== */
static void test_nothrow_factories(void)
{
    void *p = NULL;
    CHECK(pCoCreateInstance(&MY_CLSID_CTaskSched, NULL, 1, &MY_IID_ITaskSched, &p) == S_OK && p != NULL, "CTaskScheduler create");
    com_rel(p); p = NULL;
    CHECK(pCoCreateInstance(&MY_CLSID_SoftDistExt, NULL, 1, &MY_IID_IUnknown, &p) == S_OK && p != NULL, "SoftDistExt create");
    com_rel(p); p = NULL;
    CHECK(pCoCreateInstance(&MY_CLSID_XMLDSOControl, NULL, 1, &MY_IID_IUnknown, &p) == S_OK && p != NULL, "XMLDSOControl create");
    com_rel(p); p = NULL;

    /* Tear-offs on URL moniker (IMonikerProp, IBindProtocol) */
    HMODULE hu = LoadLibraryA("urlmon.dll");
    if (hu) {
        pfn_CreateURLMoniker pCUM = (pfn_CreateURLMoniker)(void *)GetProcAddress(hu, "CreateURLMoniker");
        void *mk = NULL;
        if (pCUM && pCUM(NULL, L"http://example.invalid/", &mk) == S_OK && mk) {
            void *mp = NULL, *bp = NULL;
            CHECK(((IUnk_t *)mk)->vt->QueryInterface(mk, &MY_IID_IMonikerProp, &mp) == S_OK && mp, "QI(IMonikerProp)");
            CHECK(((IUnk_t *)mk)->vt->QueryInterface(mk, &MY_IID_IBindProtocol, &bp) == S_OK && bp, "QI(IBindProtocol)");
            com_rel(mp);
            com_rel(bp);
            com_rel(mk);
        }
        FreeLibrary(hu);
    }
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc(NOACCESS) failed");

    HMODULE hole = LoadLibraryA("ole32.dll");
    CHECK(hole != NULL, "LoadLibraryA(ole32.dll) failed");
    if (!hole) return 1;
    pCoInitializeEx   = (pfn_CoInitializeEx)(void *)GetProcAddress(hole, "CoInitializeEx");
    pCoUninitialize   = (pfn_CoUninitialize)(void *)GetProcAddress(hole, "CoUninitialize");
    pCoCreateInstance = (pfn_CoCreateInstance)(void *)GetProcAddress(hole, "CoCreateInstance");
    pCoTaskMemAlloc   = (pfn_CoTaskMemAlloc)(void *)GetProcAddress(hole, "CoTaskMemAlloc");
    CHECK(pCoInitializeEx && pCoUninitialize && pCoCreateInstance && pCoTaskMemAlloc, "ole32 exports missing");
    if (!pCoInitializeEx || !pCoUninitialize || !pCoCreateInstance || !pCoTaskMemAlloc) return 1;

    pCoInitializeEx(NULL, 0 /* COINIT_MULTITHREADED */);

    test_sxs_isequal();
    test_show_html_dialog();
    test_bindhost();
    test_mshtml_sites();
    test_ds_quote_rdn();
    test_nothrow_factories();

    pCoUninitialize();
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    FreeLibrary(hole);

    if (g_fails) {
        fprintf(stderr, "TEST_H11_W2B_P2_SATS_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H11_W2B_P2_SATS_1440 OK\n");
    return 0;
}
