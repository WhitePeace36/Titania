/*
 * Bug Hunt 21 Slice 4 P1 regression tests (H21-S4-06..15, H21-S4-19, H21-S4-20):
 *   - H21-S4-06 (p2_web_mshtml_classes.cpp): StackGuid staging + <4KiB stack frame
 *   - H21-S4-07 (p2_web_script_classes.cpp): FileTextStream 64 KiB stack + StackGuid + SAX unwind
 *   - H21-S4-08 (hlink.cpp): StackGuid staging + IStream SEH-unwind safety
 *   - H21-S4-09 (propsys.cpp): StackGuid staging + probed TT_EXPORTS + PSPropertyKeyFromString guard-page OOB
 *   - H21-S4-10 (p2_web_ifaces.cpp): StackGuid staging on SAX/DOM/XHR2 QI
 *   - H21-S4-11 (ieframe_webbrowser.cpp): StackGuid staging on WebBrowser CP/Invoke/Exec
 *   - H21-S4-12 (atl.cpp): StackGuid staging on AtlAdvise/AtlGetObjectSourceInterface/AtlModuleGetClassObject
 *   - H21-S4-13 (wbemdisp.cpp): StackGuid staging on TypeInfo::Invoke + probed DllGetClassObject
 *   - H21-S4-14 (combase_internal_ext.cpp): StackGuid staging on InternalCoRegisterSurrogatedObject
 *   - H21-S4-15 (msxml_http.cpp): StackGuid staging on XMLHTTP onreadystatechange Invoke
 *   - H21-S4-19 (odbc32.cpp): OOM-safe guest string lengths in ODBC32
 *   - H21-S4-20 (oleaut32.cpp): SafeArrayCreateEx(VT_RECORD) SEH unwind leak guard
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static int ptr_on_current_stack(const void *p)
{
    volatile char anchor = 0;
    uintptr_t a = (uintptr_t)&anchor;
    uintptr_t x = (uintptr_t)p;
    uintptr_t diff = (x > a) ? (x - a) : (a - x);
    return diff < (1u << 20);
}

/* Dual-arch SEH try/except helper (matches callback_exceptions_1440.c) */
struct seh_node {
    volatile DWORD code;
};
#ifdef __x86_64__
int h21_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char h21_seh_land[];
__asm__(
    ".text\n.globl h21_seh_call\n.def h21_seh_call; .scl 2; .type 32; .endef\n.seh_proc h21_seh_call\nh21_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler h21_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl h21_seh_land\nh21_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION h21_seh_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, h21_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct h21_seh_frame { struct h21_seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl h21_seh_handler(EXCEPTION_RECORD *r, struct h21_seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int h21_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct h21_seh_frame f;
    f.prev = (struct h21_seh_frame *)__readfsdword(0);
    f.handler = h21_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static const GUID G_IID_IUnknown =
    { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_IID_IDispatch =
    { 0x00020400, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_IID_IPropertyStore =
    { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99 } };
static const GUID G_IID_IPropertyDescription =
    { 0x6F79D558, 0x3E96, 0x4549, { 0xA1, 0xD1, 0x7D, 0x75, 0xD2, 0x28, 0x88, 0x14 } };
static const GUID G_IID_IPropertyDescriptionList =
    { 0x1F9FC1D0, 0xC39B, 0x4B26, { 0x81, 0x7F, 0x01, 0x19, 0x67, 0xD3, 0x44, 0x0E } };
static const GUID G_IID_IPropertySystem =
    { 0xCA724E8A, 0xC3E6, 0x442B, { 0x88, 0xA4, 0x6F, 0xB0, 0xDB, 0x80, 0x35, 0xA3 } };
static const GUID G_IID_IPersistStream =
    { 0x00000109, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_CLSID_XMLHTTP60 =
    { 0x88D96A0A, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
static const GUID G_IID_IXMLHTTPRequest =
    { 0xED8C108D, 0x4349, 0x11D2, { 0x91, 0xA4, 0x00, 0xC0, 0x4F, 0x79, 0x69, 0xE8 } };
static const GUID G_CLSID_WebBrowser =
    { 0x8856F961, 0x340A, 0x11D0, { 0xA9, 0x6B, 0x00, 0xC0, 0x4F, 0xD7, 0x05, 0xA2 } };
static const GUID G_IID_IConnectionPointContainer =
    { 0xB196B284, 0xBAB4, 0x101A, { 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07 } };
static const GUID G_DIID_DWebBrowserEvents2 =
    { 0x34A715A0, 0x6587, 0x11D0, { 0x92, 0x4A, 0x00, 0x20, 0xAF, 0xC7, 0xAC, 0x4D } };
static const GUID G_CLSID_SAXXMLReader60 =
    { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
static const GUID G_IID_IMXXMLFilter =
    { 0xC90352F7, 0x643C, 0x4FBC, { 0xBB, 0x23, 0xE9, 0x96, 0xEB, 0x2D, 0x51, 0xFD } };
static const GUID G_CLSID_XMLDSOControl =
    { 0x550DDA30, 0x0541, 0x11D2, { 0x9C, 0xA9, 0x00, 0x60, 0xB0, 0xEC, 0x3D, 0x39 } };
static const GUID G_IID_IDSOControl =
    { 0x310AFA62, 0x0575, 0x11D2, { 0x9C, 0xA9, 0x00, 0x60, 0xB0, 0xEC, 0x3D, 0x39 } };
static const GUID G_IID_IXMLDOMDocument =
    { 0x2933BF81, 0x7B36, 0x11D2, { 0xB2, 0x0E, 0x00, 0xC0, 0x4F, 0x98, 0x3E, 0x60 } };
static const GUID G_CLSID_SAXAttributes60 =
    { 0x88D96A0E, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
static const GUID G_IID_IMXAttributes =
    { 0xF10D27CC, 0x3EC0, 0x415C, { 0x8E, 0xD8, 0x77, 0xAB, 0x1C, 0x5E, 0x72, 0x62 } };
static const GUID G_CLSID_SWbemNamedValueSet =
    { 0x9AED384E, 0xCE8B, 0x11D1, { 0x8B, 0x05, 0x00, 0x60, 0x08, 0x06, 0xD9, 0xB6 } };
static const GUID G_CLSID_FileSystemObject =
    { 0x0D43FE01, 0xF093, 0x11CF, { 0x89, 0x40, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28 } };
static const GUID G_GUID_NULL =
    { 0x00000000, 0x0000, 0x0000, { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } };

/* Generic guest IUnknown + IDispatch probe recording whether every incoming REFIID is on stack */
typedef struct {
    void **vtbl;
    LONG refs;
    int qi_calls;
    int qi_on_stack;
    int inv_calls;
    int inv_on_stack;
    int accept_disp;
    GUID last_qi;
    GUID last_inv;
} ProbeDisp;

static HRESULT WINAPI probe_qi(ProbeDisp *self, const GUID *riid, void **ppv)
{
    self->qi_calls++;
    if (riid && ptr_on_current_stack(riid)) self->qi_on_stack++;
    if (riid) self->last_qi = *riid;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (riid && (IsEqualGUID(riid, &G_IID_IUnknown) ||
                 (self->accept_disp && IsEqualGUID(riid, &G_IID_IDispatch)) ||
                 (self->accept_disp == 2 && IsEqualGUID(riid, &G_IID_IXMLDOMDocument)))) {
        InterlockedIncrement(&self->refs);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI probe_addref(ProbeDisp *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI probe_release(ProbeDisp *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI probe_gtic(ProbeDisp *self, UINT *n) { (void)self; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI probe_gti(ProbeDisp *self, UINT i, LCID l, void **p) { (void)self; (void)i; (void)l; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI probe_gids(ProbeDisp *self, const GUID *r, WCHAR **n, UINT c, LCID l, DISPID *id)
{
    (void)self; (void)r; (void)n; (void)c; (void)l; (void)id;
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI probe_invoke(ProbeDisp *self, DISPID dispid, const GUID *riid, LCID lcid,
                                   WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)dispid; (void)lcid; (void)flags; (void)dp; (void)res; (void)ei; (void)ae;
    self->inv_calls++;
    if (riid && ptr_on_current_stack(riid)) self->inv_on_stack++;
    if (riid) self->last_inv = *riid;
    return S_OK;
}
static void *g_probe_vtbl[7] = {
    (void *)probe_qi, (void *)probe_addref, (void *)probe_release,
    (void *)probe_gtic, (void *)probe_gti, (void *)probe_gids, (void *)probe_invoke
};
static void probe_init(ProbeDisp *p, int accept_disp)
{
    memset(p, 0, sizeof(*p));
    p->vtbl = g_probe_vtbl;
    p->refs = 1;
    p->accept_disp = accept_disp;
}

/* ------------------------------------------------------------------ 1. H21-S4-14 (combase_internal_ext.cpp) */
static void test_combase_rodata(void)
{
    HMODULE h = LoadLibraryA("combase.dll");
    if (!h) { CHECK(0, "load combase.dll"); return; }
    typedef HRESULT (WINAPI *reg_t)(IUnknown *);
    reg_t fn = (reg_t)GetProcAddress(h, "InternalCoRegisterSurrogatedObject");
    if (!fn) { CHECK(0, "InternalCoRegisterSurrogatedObject missing"); return; }
    ProbeDisp obj;
    probe_init(&obj, 0);
    HRESULT hr = fn((IUnknown *)&obj);
    CHECK(SUCCEEDED(hr), "InternalCoRegisterSurrogatedObject hr=0x%lx", (unsigned long)hr);
    CHECK(obj.qi_calls >= 1 && obj.qi_on_stack == obj.qi_calls,
          "H21-S4-14 combase QI riid on stack: calls=%d on_stack=%d", obj.qi_calls, obj.qi_on_stack);
}

/* ------------------------------------------------------------------ 2. H21-S4-12 (atl.cpp) */
static int g_atl_creator_calls = 0;
static int g_atl_creator_on_stack = 0;
static HRESULT WINAPI fake_atl_creator(void *pv, const GUID *riid, void **ppv)
{
    (void)pv;
    g_atl_creator_calls++;
    if (riid && ptr_on_current_stack(riid)) g_atl_creator_on_stack++;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}

static void test_atl_rodata(void)
{
    HMODULE h = LoadLibraryA("atl.dll");
    if (!h) { CHECK(0, "load atl.dll"); return; }
    typedef HRESULT (WINAPI *adv_t)(IUnknown *, IUnknown *, const GUID *, DWORD *);
    typedef HRESULT (WINAPI *gosi_t)(IUnknown *, GUID *, GUID *, USHORT *, USHORT *);
    adv_t fn_adv = (adv_t)GetProcAddress(h, "AtlAdvise");
    gosi_t fn_gosi = (gosi_t)GetProcAddress(h, "AtlGetObjectSourceInterface");
    CHECK(fn_adv != NULL && fn_gosi != NULL, "atl exports missing");
    if (fn_adv) {
        ProbeDisp cp, sink;
        probe_init(&cp, 0);
        probe_init(&sink, 0);
        DWORD cookie = 0;
        (void)fn_adv((IUnknown *)&cp, (IUnknown *)&sink, &G_IID_IDispatch, &cookie);
        CHECK(cp.qi_calls >= 1 && cp.qi_on_stack == cp.qi_calls,
              "H21-S4-12 AtlAdvise QI on stack: calls=%d on_stack=%d", cp.qi_calls, cp.qi_on_stack);
    }
    if (fn_gosi) {
        ProbeDisp obj;
        probe_init(&obj, 0);
        GUID libid = {}, iid = {};
        USHORT maj = 0, min = 0;
        (void)fn_gosi((IUnknown *)&obj, &libid, &iid, &maj, &min);
        CHECK(obj.qi_calls >= 1 && obj.qi_on_stack == obj.qi_calls,
              "H21-S4-12 AtlGetObjectSourceInterface QI on stack: calls=%d on_stack=%d", obj.qi_calls, obj.qi_on_stack);
    }
    /* AtlModuleGetClassObject creator callback (matches ATL_OBJMAP_ENTRYW_ / ATL_MODULEW_) */
    typedef struct {
        const GUID *pclsid;
        HRESULT (WINAPI *pfnUpdateRegistry)(BOOL);
        HRESULT (WINAPI *pfnGetClassObject)(void *, const GUID *, void **);
        HRESULT (WINAPI *pfnCreateInstance)(void *, const GUID *, void **);
        IUnknown *pCF;
        DWORD dwRegister;
        const WCHAR *(WINAPI *pfnGetObjectDescription)(void);
        void *pfnGetCategoryMap;
        void (WINAPI *pfnObjectMain)(BOOL);
    } ATL_OBJMAP_ENTRY_T;
    typedef struct {
        UINT cbSize;
        HINSTANCE m_hInst;
        HINSTANCE m_hInstResource;
        HINSTANCE m_hInstTypeLib;
        ATL_OBJMAP_ENTRY_T *m_pObjMap;
        LONG m_nLockCnt;
        HANDLE m_hHeap;
        CRITICAL_SECTION m_csStaticDataInit;
        CRITICAL_SECTION m_csWindowCreate;
        CRITICAL_SECTION m_csObjMap;
        DWORD dwAtlBuildVer;
    } ATL_MODULE_T;
    typedef HRESULT (WINAPI *gco_t)(ATL_MODULE_T *, const GUID *, const GUID *, void **);
    gco_t fn_gco = (gco_t)GetProcAddress(h, "AtlModuleGetClassObject");
    if (fn_gco) {
        static const GUID kCls = { 0x11223344, 0x5566, 0x7788, { 0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01 } };
        ATL_OBJMAP_ENTRY_T map[2];
        memset(map, 0, sizeof(map));
        map[0].pclsid = &kCls;
        map[0].pfnGetClassObject = fake_atl_creator;
        ATL_MODULE_T mod;
        memset(&mod, 0, sizeof(mod));
        mod.cbSize = sizeof(mod);
        mod.m_pObjMap = map;
        InitializeCriticalSection(&mod.m_csObjMap);
        void *out = NULL;
        (void)fn_gco(&mod, &kCls, &G_IID_IUnknown, &out);
        DeleteCriticalSection(&mod.m_csObjMap);
        CHECK(g_atl_creator_calls >= 1 && g_atl_creator_on_stack == g_atl_creator_calls,
              "H21-S4-12 AtlModuleGetClassObject creator riid on stack: calls=%d on_stack=%d",
              g_atl_creator_calls, g_atl_creator_on_stack);
    }
}

/* ------------------------------------------------------------------ 3. H21-S4-09 (propsys.cpp) */
typedef struct { GUID fmtid; DWORD pid; } PKEY_T;

static void test_propsys(void)
{
    HMODULE h = LoadLibraryA("propsys.dll");
    if (!h) { CHECK(0, "load propsys.dll"); return; }

    typedef HRESULT (WINAPI *from_obj_t)(IUnknown *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *pk_from_str_t)(const WCHAR *, PKEY_T *);
    typedef HRESULT (WINAPI *str_from_pk_t)(const PKEY_T *, WCHAR *, UINT);
    typedef HRESULT (WINAPI *name_from_pk_t)(const PKEY_T *, WCHAR **);
    typedef HRESULT (WINAPI *get_ps_t)(const GUID *, void **);
    typedef HRESULT (WINAPI *get_pd_t)(const PKEY_T *, const GUID *, void **);
    typedef HRESULT (WINAPI *get_pdbn_t)(const WCHAR *, const GUID *, void **);
    typedef HRESULT (WINAPI *get_pdl_t)(const WCHAR *, const GUID *, void **);

    from_obj_t fn_from_obj = (from_obj_t)GetProcAddress(h, "PSCreatePropertyStoreFromObject");
    pk_from_str_t fn_pk_from_str = (pk_from_str_t)GetProcAddress(h, "PSPropertyKeyFromString");
    str_from_pk_t fn_str_from_pk = (str_from_pk_t)GetProcAddress(h, "PSStringFromPropertyKey");
    name_from_pk_t fn_name_from_pk = (name_from_pk_t)GetProcAddress(h, "PSGetNameFromPropertyKey");
    get_ps_t fn_get_ps = (get_ps_t)GetProcAddress(h, "PSGetPropertySystem");
    get_pd_t fn_get_pd = (get_pd_t)GetProcAddress(h, "PSGetPropertyDescription");
    get_pdbn_t fn_get_pdbn = (get_pdbn_t)GetProcAddress(h, "PSGetPropertyDescriptionByName");
    get_pdl_t fn_get_pdl = (get_pdl_t)GetProcAddress(h, "PSGetPropertyDescriptionListFromString");

    if (fn_from_obj) {
        ProbeDisp obj;
        probe_init(&obj, 0);
        void *ppv = NULL;
        (void)fn_from_obj((IUnknown *)&obj, 0, &G_IID_IPropertyStore, &ppv);
        CHECK(obj.qi_calls >= 2 && obj.qi_on_stack == obj.qi_calls,
              "H21-S4-09 PSCreatePropertyStoreFromObject QI on stack: calls=%d on_stack=%d",
              obj.qi_calls, obj.qi_on_stack);
    }

    /* Two-page guard allocation: page 0 RW, page 1 NOACCESS */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc guard pages");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");
        void *bad = pages + 4096;

        if (fn_pk_from_str) {
            /* Short L"{" placed right before NOACCESS page (2 WCHARs = 4 bytes) */
            WCHAR *s1 = (WCHAR *)(pages + 4096 - 4);
            s1[0] = L'{'; s1[1] = 0;
            PKEY_T pk;
            memset(&pk, 0xCC, sizeof(pk));
            HRESULT hr = fn_pk_from_str(s1, &pk);
            CHECK(hr == E_INVALIDARG, "H21-S4-09 PSPropertyKeyFromString(L\"{\") hr=0x%lx", (unsigned long)hr);

            /* Partial GUID L"{12345678-1234-" right before NOACCESS page: must parse Data1/Data2 without OOB */
            const WCHAR part[] = L"{12345678-1234-";
            size_t part_chars = sizeof(part) / sizeof(part[0]);
            WCHAR *s2 = (WCHAR *)(pages + 4096 - part_chars * sizeof(WCHAR));
            memcpy(s2, part, sizeof(part));
            memset(&pk, 0xCC, sizeof(pk));
            hr = fn_pk_from_str(s2, &pk);
            CHECK(hr == E_INVALIDARG && pk.fmtid.Data1 == 0x12345678u && pk.fmtid.Data2 == 0x1234u,
                  "H21-S4-09 partial GUID hr=0x%lx d1=0x%lx d2=0x%x",
                  (unsigned long)hr, (unsigned long)pk.fmtid.Data1, (unsigned)pk.fmtid.Data2);

            /* Bad output pointer */
            hr = fn_pk_from_str(L"{00000000-0000-0000-0000-000000000000} 2", (PKEY_T *)bad);
            CHECK(FAILED(hr), "H21-S4-09 PSPropertyKeyFromString bad pkey hr=0x%lx", (unsigned long)hr);
        }
        if (fn_str_from_pk) {
            PKEY_T pk = { G_IID_IUnknown, 2 };
            WCHAR buf[64];
            CHECK(FAILED(fn_str_from_pk((const PKEY_T *)bad, buf, 64)), "H21-S4-09 PSStringFromPropertyKey bad pkey");
            CHECK(FAILED(fn_str_from_pk(&pk, (WCHAR *)bad, 64)), "H21-S4-09 PSStringFromPropertyKey bad psz");
        }
        if (fn_name_from_pk) {
            PKEY_T pk = { G_IID_IUnknown, 2 };
            WCHAR *nm = NULL;
            CHECK(FAILED(fn_name_from_pk((const PKEY_T *)bad, &nm)), "H21-S4-09 PSGetNameFromPropertyKey bad pkey");
            CHECK(FAILED(fn_name_from_pk(&pk, (WCHAR **)bad)), "H21-S4-09 PSGetNameFromPropertyKey bad out");
        }
        if (fn_get_ps) {
            void *ppv = NULL;
            CHECK(FAILED(fn_get_ps(&G_IID_IPropertySystem, (void **)bad)), "H21-S4-09 PSGetPropertySystem bad ppv");
            CHECK(FAILED(fn_get_ps((const GUID *)bad, &ppv)), "H21-S4-09 PSGetPropertySystem bad riid");
        }
        if (fn_get_pd) {
            PKEY_T pk = { G_IID_IUnknown, 2 };
            void *ppv = NULL;
            CHECK(FAILED(fn_get_pd((const PKEY_T *)bad, &G_IID_IPropertyDescription, &ppv)), "H21-S4-09 PSGetPropertyDescription bad pk");
            CHECK(FAILED(fn_get_pd(&pk, &G_IID_IPropertyDescription, (void **)bad)), "H21-S4-09 PSGetPropertyDescription bad ppv");
        }
        if (fn_get_pdbn) {
            void *ppv = NULL;
            CHECK(FAILED(fn_get_pdbn((const WCHAR *)bad, &G_IID_IPropertyDescription, &ppv)), "H21-S4-09 PSGetPropertyDescriptionByName bad name");
            CHECK(FAILED(fn_get_pdbn(L"System.Title", &G_IID_IPropertyDescription, (void **)bad)), "H21-S4-09 PSGetPropertyDescriptionByName bad ppv");
        }
        if (fn_get_pdl) {
            void *ppv = NULL;
            CHECK(FAILED(fn_get_pdl((const WCHAR *)bad, &G_IID_IPropertyDescriptionList, &ppv)), "H21-S4-09 PSGetPropertyDescriptionListFromString bad str");
            CHECK(FAILED(fn_get_pdl(L"prop:System.Title", &G_IID_IPropertyDescriptionList, (void **)bad)), "H21-S4-09 PSGetPropertyDescriptionListFromString bad ppv");
        }
        VirtualFree(pages, 0, MEM_RELEASE);
    }
}

/* ------------------------------------------------------------------ 4. H21-S4-08 (hlink.cpp) */
typedef struct {
    void **vtbl;
    LONG refs;
    int calls;
    int throw_on_call;
} ThrowStream;

static HRESULT WINAPI tstm_qi(ThrowStream *s, const GUID *riid, void **ppv)
{
    (void)riid;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tstm_addref(ThrowStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI tstm_release(ThrowStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI tstm_read(ThrowStream *s, void *pv, ULONG cb, ULONG *pcb)
{
    s->calls++;
    if (s->calls == s->throw_on_call) RaiseException(0xE0001441u, 0, 0, NULL);
    if (s->calls == 1 && cb >= 4) { DWORD v = 2; memcpy(pv, &v, 4); if (pcb) *pcb = 4; return S_OK; }
    if (s->calls == 2 && cb >= 4) { DWORD f = 0x10; memcpy(pv, &f, 4); if (pcb) *pcb = 4; return S_OK; }
    if (s->calls == 3 && cb >= 4) { DWORD len = 16384; memcpy(pv, &len, 4); if (pcb) *pcb = 4; return S_OK; }
    memset(pv, 'A', cb);
    if (pcb) *pcb = cb;
    return S_OK;
}
static HRESULT WINAPI tstm_write(ThrowStream *s, const void *pv, ULONG cb, ULONG *pcb)
{
    (void)pv;
    s->calls++;
    if (s->calls == s->throw_on_call) RaiseException(0xE0001442u, 0, 0, NULL);
    if (pcb) *pcb = cb;
    return S_OK;
}
static void *g_tstm_vtbl[5] = {
    (void *)tstm_qi, (void *)tstm_addref, (void *)tstm_release, (void *)tstm_read, (void *)tstm_write
};

typedef struct { IPersistStream *ps; IStream *stm; int do_load; } HlinkSehArg;
static void hlink_seh_fn(void *p)
{
    HlinkSehArg *a = (HlinkSehArg *)p;
    if (a->do_load) IPersistStream_Load(a->ps, a->stm);
    else IPersistStream_Save(a->ps, a->stm, FALSE);
}

static void test_hlink(void)
{
    HMODULE h = LoadLibraryA("hlink.dll");
    if (!h) { CHECK(0, "load hlink.dll"); return; }
    typedef HRESULT (WINAPI *ostse_t)(IUnknown *, IStream *, BOOL);
    typedef HRESULT (WINAPI *hcfs_t)(const WCHAR *, const WCHAR *, const WCHAR *, IUnknown *, DWORD, IUnknown *, const GUID *, void **);
    ostse_t fn_save_ex = (ostse_t)GetProcAddress(h, "OleSaveToStreamEx");
    hcfs_t fn_create = (hcfs_t)GetProcAddress(h, "HlinkCreateFromString");
    if (fn_save_ex) {
        ProbeDisp obj;
        probe_init(&obj, 0);
        ThrowStream stm = { g_tstm_vtbl, 1, 0, 999 };
        (void)fn_save_ex((IUnknown *)&obj, (IStream *)&stm, FALSE);
        CHECK(obj.qi_calls >= 1 && obj.qi_on_stack == obj.qi_calls,
              "H21-S4-08 OleSaveToStreamEx QI on stack: calls=%d on_stack=%d", obj.qi_calls, obj.qi_on_stack);
    }
    if (fn_create) {
        IPersistStream *ps = NULL;
        HRESULT hr = fn_create(L"http://example.invalid/", L"loc", L"friendly_name_long_string_to_bypass_sso_buffer",
                               NULL, 0, NULL, &G_IID_IPersistStream, (void **)&ps);
        CHECK(SUCCEEDED(hr) && ps != NULL, "HlinkCreateFromString hr=0x%lx", (unsigned long)hr);
        if (ps) {
            /* Save throwing on Write #4 (inside write_len_str payload) */
            ThrowStream wstm = { g_tstm_vtbl, 1, 0, 4 };
            HlinkSehArg wa = { ps, (IStream *)&wstm, 0 };
            struct seh_node n = { 0 };
            int caught = h21_seh_call(hlink_seh_fn, &wa, &n);
            CHECK(caught && n.code == 0xE0001442u, "H21-S4-08 PersistStream::Save SEH unwind caught=%d code=0x%lx", caught, (unsigned long)n.code);

            /* Load throwing on Read #5 (inside read_len_str chunk loop after TryBuf heap alloc) */
            ThrowStream rstm = { g_tstm_vtbl, 1, 0, 5 };
            HlinkSehArg ra = { ps, (IStream *)&rstm, 1 };
            n.code = 0;
            caught = h21_seh_call(hlink_seh_fn, &ra, &n);
            CHECK(caught && n.code == 0xE0001441u, "H21-S4-08 PersistStream::Load SEH unwind caught=%d code=0x%lx", caught, (unsigned long)n.code);

            IPersistStream_Release(ps);
        }
    }
}

/* ------------------------------------------------------------------ 5. H21-S4-15 (msxml_http.cpp) */
static void test_msxml_http_rodata(void)
{
    IUnknown *unk = NULL;
    HRESULT hr = CoCreateInstance(&G_CLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &G_IID_IXMLHTTPRequest, (void **)&unk);
    CHECK(SUCCEEDED(hr) && unk != NULL, "CoCreateInstance XMLHTTP60 hr=0x%lx", (unsigned long)hr);
    if (!unk) return;
    /* IXMLHTTPRequest vtable: 0..6 IDispatch, 7 open, ..., 20 put_onreadystatechange */
    typedef HRESULT (WINAPI *open_t)(IUnknown *, BSTR, BSTR, VARIANT, VARIANT, VARIANT);
    typedef HRESULT (WINAPI *put_cb_t)(IUnknown *, IDispatch *);
    void **vt = *(void ***)unk;
    open_t fn_open = (open_t)vt[7];
    put_cb_t fn_put_cb = (put_cb_t)vt[20];

    ProbeDisp sink;
    probe_init(&sink, 1);
    hr = fn_put_cb(unk, (IDispatch *)&sink);
    CHECK(SUCCEEDED(hr), "put_onreadystatechange hr=0x%lx", (unsigned long)hr);
    VARIANT v_async, v_empty;
    VariantInit(&v_async); v_async.vt = VT_BOOL; v_async.boolVal = VARIANT_FALSE;
    VariantInit(&v_empty);
    BSTR m = SysAllocString(L"GET");
    BSTR u = SysAllocString(L"http://127.0.0.1:1/");
    hr = fn_open(unk, m, u, v_async, v_empty, v_empty);
    SysFreeString(m);
    SysFreeString(u);
    CHECK(SUCCEEDED(hr), "XMLHTTP open hr=0x%lx", (unsigned long)hr);
    CHECK(sink.inv_calls >= 1 && sink.inv_on_stack == sink.inv_calls,
          "H21-S4-15 XMLHTTP onreadystatechange Invoke riid on stack: calls=%d on_stack=%d",
          sink.inv_calls, sink.inv_on_stack);
    IUnknown_Release(unk);
}

/* ------------------------------------------------------------------ 6. H21-S4-11 (ieframe_webbrowser.cpp) */
static void test_ieframe_rodata(void)
{
    IUnknown *cpc = NULL;
    HRESULT hr = CoCreateInstance(&G_CLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &G_IID_IConnectionPointContainer, (void **)&cpc);
    CHECK(SUCCEEDED(hr) && cpc != NULL, "CoCreateInstance WebBrowser CPC hr=0x%lx", (unsigned long)hr);
    if (!cpc) return;
    typedef HRESULT (WINAPI *find_cp_t)(IUnknown *, const GUID *, IUnknown **);
    typedef HRESULT (WINAPI *advise_t)(IUnknown *, IUnknown *, DWORD *);
    typedef HRESULT (WINAPI *unadvise_t)(IUnknown *, DWORD);
    void **vt = *(void ***)cpc;
    IUnknown *cp = NULL;
    hr = ((find_cp_t)vt[4])(cpc, &G_DIID_DWebBrowserEvents2, &cp);
    CHECK(SUCCEEDED(hr) && cp != NULL, "FindConnectionPoint hr=0x%lx", (unsigned long)hr);
    if (cp) {
        void **cpvt = *(void ***)cp;
        ProbeDisp sink;
        probe_init(&sink, 1);
        DWORD cookie = 0;
        hr = ((advise_t)cpvt[5])(cp, (IUnknown *)&sink, &cookie);
        CHECK(SUCCEEDED(hr), "WebBrowser CP::Advise hr=0x%lx", (unsigned long)hr);
        CHECK(sink.qi_calls >= 1 && sink.qi_on_stack == sink.qi_calls,
              "H21-S4-11 WebBrowser Advise QI on stack: calls=%d on_stack=%d",
              sink.qi_calls, sink.qi_on_stack);
        if (SUCCEEDED(hr)) ((unadvise_t)cpvt[6])(cp, cookie);
        IUnknown_Release(cp);
    }
    IUnknown_Release(cpc);
}

/* ------------------------------------------------------------------ 7. H21-S4-10 (p2_web_ifaces.cpp) */
static void test_web_ifaces_rodata(void)
{
    IUnknown *flt = NULL;
    HRESULT hr = CoCreateInstance(&G_CLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &G_IID_IMXXMLFilter, (void **)&flt);
    CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreateInstance IMXXMLFilter hr=0x%lx", (unsigned long)hr);
    if (!flt) return;
    /* IMXXMLFilter vtable: 0..6 IDispatch, 7..12 features/props/entityResolver, 13 get_contentHandler, 14 putref_contentHandler */
    typedef HRESULT (WINAPI *put_ch_t)(IUnknown *, IUnknown *);
    void **vt = *(void ***)flt;
    ProbeDisp h;
    probe_init(&h, 0);
    (void)((put_ch_t)vt[14])(flt, (IUnknown *)&h);
    CHECK(h.qi_calls >= 2 && h.qi_on_stack == h.qi_calls,
          "H21-S4-10 IMXXMLFilter putref_contentHandler QI on stack: calls=%d on_stack=%d",
          h.qi_calls, h.qi_on_stack);
    IUnknown_Release(flt);

    /* DSOControlObj::put_XMLDocument + get_XMLDocument (IID_IXMLDOMDocument stack-staged) */
    IUnknown *dso = NULL;
    hr = CoCreateInstance(&G_CLSID_XMLDSOControl, NULL, CLSCTX_INPROC_SERVER, &G_IID_IDSOControl, (void **)&dso);
    CHECK(SUCCEEDED(hr) && dso != NULL, "CoCreateInstance IDSOControl hr=0x%lx", (unsigned long)hr);
    if (dso) {
        /* IDSOControl vtable: 0..6 IDispatch, 7 get_XMLDocument, 8 put_XMLDocument */
        typedef HRESULT (WINAPI *get_doc_t)(IUnknown *, IUnknown **);
        typedef HRESULT (WINAPI *put_doc_t)(IUnknown *, IUnknown *);
        void **dvt = *(void ***)dso;
        ProbeDisp doc;
        probe_init(&doc, 2);
        hr = ((put_doc_t)dvt[8])(dso, (IUnknown *)&doc);
        CHECK(SUCCEEDED(hr), "IDSOControl::put_XMLDocument hr=0x%lx", (unsigned long)hr);
        IUnknown *got = NULL;
        hr = ((get_doc_t)dvt[7])(dso, &got);
        CHECK(SUCCEEDED(hr) && got == (IUnknown *)&doc, "IDSOControl::get_XMLDocument hr=0x%lx got=%p", (unsigned long)hr, (void *)got);
        if (got) IUnknown_Release(got);
        CHECK(doc.qi_calls >= 2 && doc.qi_on_stack == doc.qi_calls,
              "H21-S4-10 DSOControlObj put/get_XMLDocument QI on stack: calls=%d on_stack=%d",
              doc.qi_calls, doc.qi_on_stack);
        /* Also exercise lazy CoCreateInstance path on a fresh XMLDSOControl */
        IUnknown *dso2 = NULL;
        if (SUCCEEDED(CoCreateInstance(&G_CLSID_XMLDSOControl, NULL, CLSCTX_INPROC_SERVER, &G_IID_IDSOControl, (void **)&dso2)) && dso2) {
            void **dvt2 = *(void ***)dso2;
            IUnknown *lazy_doc = NULL;
            hr = ((get_doc_t)dvt2[7])(dso2, &lazy_doc);
            CHECK(SUCCEEDED(hr) && lazy_doc != NULL, "IDSOControl lazy get_XMLDocument hr=0x%lx", (unsigned long)hr);
            if (lazy_doc) IUnknown_Release(lazy_doc);
            IUnknown_Release(dso2);
        }
        IUnknown_Release(dso);
    }
}

/* ------------------------------------------------------------------ 8. H21-S4-13 (wbemdisp.cpp) */
static void test_wbemdisp(void)
{
    HMODULE h = LoadLibraryA("wbemdisp.dll");
    if (!h) { CHECK(0, "load wbemdisp.dll"); return; }
    typedef HRESULT (WINAPI *dgco_t)(const GUID *, const GUID *, void **);
    dgco_t fn = (dgco_t)GetProcAddress(h, "DllGetClassObject");
    CHECK(fn != NULL, "wbemdisp DllGetClassObject missing");
    if (fn) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        if (p) {
            void *out = NULL;
            CHECK(FAILED(fn(&G_CLSID_SWbemNamedValueSet, &G_IID_IUnknown, (void **)p)), "H21-S4-13 wbemdisp bad out");
            CHECK(FAILED(fn((const GUID *)p, &G_IID_IUnknown, &out)), "H21-S4-13 wbemdisp bad clsid");
            CHECK(FAILED(fn(&G_CLSID_SWbemNamedValueSet, (const GUID *)p, &out)), "H21-S4-13 wbemdisp bad iid");
            VirtualFree(p, 0, MEM_RELEASE);
        }
    }
    IDispatch *nvs = NULL;
    HRESULT hr = CoCreateInstance(&G_CLSID_SWbemNamedValueSet, NULL, CLSCTX_INPROC_SERVER, &G_IID_IDispatch, (void **)&nvs);
    CHECK(SUCCEEDED(hr) && nvs != NULL, "CoCreateInstance SWbemNamedValueSet hr=0x%lx", (unsigned long)hr);
    if (nvs) {
        ITypeInfo *ti = NULL;
        hr = IDispatch_GetTypeInfo(nvs, 0, 0, &ti);
        if (SUCCEEDED(hr) && ti) {
            ProbeDisp inst;
            probe_init(&inst, 1);
            DISPPARAMS dp = { 0 };
            VARIANT res; VariantInit(&res);
            hr = ITypeInfo_Invoke(ti, &inst, 1, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(SUCCEEDED(hr), "wbemdisp TypeInfo::Invoke hr=0x%lx", (unsigned long)hr);
            CHECK(inst.inv_calls >= 1 && inst.inv_on_stack == inst.inv_calls,
                  "H21-S4-13 wbemdisp TypeInfo::Invoke riid on stack: calls=%d on_stack=%d",
                  inst.inv_calls, inst.inv_on_stack);
            ITypeInfo_Release(ti);
        }
        IDispatch_Release(nvs);
    }
}

/* ------------------------------------------------------------------ 9. H21-S4-07 (p2_web_script_classes.cpp) */
static DWORD WINAPI textstream_small_stack_thread(void *arg)
{
    const WCHAR *path = (const WCHAR *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IDispatch *fso = NULL;
    HRESULT hr = CoCreateInstance(&G_CLSID_FileSystemObject, NULL, CLSCTX_INPROC_SERVER, &G_IID_IDispatch, (void **)&fso);
    if (FAILED(hr) || !fso) { CoUninitialize(); return 1; }
    WCHAR *nm_open = L"OpenTextFile";
    DISPID id_open = 0;
    hr = IDispatch_GetIDsOfNames(fso, &G_GUID_NULL, &nm_open, 1, 0, &id_open);
    if (FAILED(hr)) { IDispatch_Release(fso); CoUninitialize(); return 2; }
    VARIANT args[2], res;
    VariantInit(&args[0]); args[0].vt = VT_I4; args[0].lVal = 1; /* ForReading */
    VariantInit(&args[1]); args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(path);
    DISPPARAMS dp = { args, NULL, 2, 0 };
    VariantInit(&res);
    hr = IDispatch_Invoke(fso, id_open, &G_GUID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
    SysFreeString(args[1].bstrVal);
    if (FAILED(hr) || res.vt != VT_DISPATCH || !res.pdispVal) {
        VariantClear(&res); IDispatch_Release(fso); CoUninitialize(); return 3;
    }
    IDispatch *ts = res.pdispVal;
    WCHAR *nm_rl = L"ReadLine", *nm_ra = L"ReadAll";
    DISPID id_rl = 0, id_ra = 0;
    IDispatch_GetIDsOfNames(ts, &G_GUID_NULL, &nm_rl, 1, 0, &id_rl);
    IDispatch_GetIDsOfNames(ts, &G_GUID_NULL, &nm_ra, 1, 0, &id_ra);
    DISPPARAMS empty = { 0 };
    VARIANT r1, r2; VariantInit(&r1); VariantInit(&r2);
    HRESULT hr1 = IDispatch_Invoke(ts, id_rl, &G_GUID_NULL, 0, DISPATCH_METHOD, &empty, &r1, NULL, NULL);
    HRESULT hr2 = IDispatch_Invoke(ts, id_ra, &G_GUID_NULL, 0, DISPATCH_METHOD, &empty, &r2, NULL, NULL);
    int ok = SUCCEEDED(hr1) && r1.vt == VT_BSTR && wcscmp(r1.bstrVal, L"line1") == 0 &&
             SUCCEEDED(hr2) && r2.vt == VT_BSTR && wcscmp(r2.bstrVal, L"line2\r\n") == 0;
    VariantClear(&r1); VariantClear(&r2);
    VariantClear(&res);
    IDispatch_Release(fso);
    CoUninitialize();
    return ok ? 0 : 4;
}

static void test_script_classes(void)
{
    /* StackGuid on IMXAttributes::addAttributeFromIndex (IID_ISAXAttributes) */
    IUnknown *mxa = NULL;
    HRESULT hr = CoCreateInstance(&G_CLSID_SAXAttributes60, NULL, CLSCTX_INPROC_SERVER, &G_IID_IMXAttributes, (void **)&mxa);
    CHECK(SUCCEEDED(hr) && mxa != NULL, "CoCreateInstance IMXAttributes hr=0x%lx", (unsigned long)hr);
    if (mxa) {
        /* IMXAttributes vtable: 0..6 IDispatch, 7 addAttribute, 8 addAttributeFromIndex */
        typedef HRESULT (WINAPI *aafi_t)(IUnknown *, VARIANT, int);
        void **vt = *(void ***)mxa;
        ProbeDisp obj;
        probe_init(&obj, 0);
        VARIANT v; VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&obj;
        (void)((aafi_t)vt[8])(mxa, v, 0);
        CHECK(obj.qi_calls >= 1 && obj.qi_on_stack == obj.qi_calls,
              "H21-S4-07 IMXAttributes addAttributeFromIndex QI on stack: calls=%d on_stack=%d",
              obj.qi_calls, obj.qi_on_stack);
        IUnknown_Release(mxa);
    }

    /* FileTextStream ReadLine/ReadAll on a 64 KiB thread stack */
    WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tdir) && GetTempFileNameW(tdir, L"h21", 0, tfile)) {
        HANDLE hf = CreateFileW(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            const char *txt = "line1\r\nline2\r\n";
            DWORD wr = 0;
            WriteFile(hf, txt, (DWORD)strlen(txt), &wr, NULL);
            CloseHandle(hf);
        }
        HANDLE th = CreateThread(NULL, 65536, textstream_small_stack_thread, tfile, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        CHECK(th != NULL, "CreateThread 64KiB for FileTextStream");
        if (th) {
            WaitForSingleObject(th, 5000);
            DWORD ec = 99;
            GetExitCodeThread(th, &ec);
            CloseHandle(th);
            CHECK(ec == 0, "H21-S4-07 FileTextStream on 64KiB stack ec=%lu", (unsigned long)ec);
        }
        DeleteFileW(tfile);
    }
}

/* ------------------------------------------------------------------ 10. H21-S4-20 (oleaut32.cpp) */
typedef struct {
    void **vtbl;
    LONG refs;
    int addref_calls;
    int release_calls;
} ThrowRecInfo;

static HRESULT WINAPI tri_qi(ThrowRecInfo *s, const GUID *r, void **p) { (void)s; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tri_addref(ThrowRecInfo *s)
{
    s->addref_calls++;
    RaiseException(0xE0001440u, 0, 0, NULL);
    return 1;
}
static ULONG WINAPI tri_release(ThrowRecInfo *s) { s->release_calls++; return 0; }
static HRESULT WINAPI tri_stub(void) { return E_NOTIMPL; }
static HRESULT WINAPI tri_getsize(ThrowRecInfo *s, ULONG *cb) { (void)s; *cb = 16; return S_OK; }
static void *g_tri_vtbl[10] = {
    (void *)tri_qi, (void *)tri_addref, (void *)tri_release,
    (void *)tri_stub, (void *)tri_stub, (void *)tri_stub,
    (void *)tri_stub, (void *)tri_stub, (void *)tri_getsize, (void *)tri_stub
};

static void sa_create_throw_fn(void *arg)
{
    SAFEARRAYBOUND b = { 4, 0 };
    (void)SafeArrayCreateEx(VT_RECORD, 1, &b, arg);
}

static void test_oleaut_sa_unwind(void)
{
    ThrowRecInfo ri = { g_tri_vtbl, 1, 0, 0 };
    for (int i = 0; i < 64; i++) {
        struct seh_node n = { 0 };
        int caught = h21_seh_call(sa_create_throw_fn, &ri, &n);
        if (!caught || n.code != 0xE0001440u) {
            CHECK(0, "H21-S4-20 SafeArrayCreateEx SEH iter=%d caught=%d code=0x%lx", i, caught, (unsigned long)n.code);
            break;
        }
    }
    CHECK(ri.addref_calls == 64 && ri.release_calls == 0,
          "H21-S4-20 SafeArrayCreateEx unwind addref=%d release=%d", ri.addref_calls, ri.release_calls);
}

/* ------------------------------------------------------------------ 11. H21-S4-19 (odbc32.cpp) */
static void test_odbc_string_oom(void)
{
    HMODULE h = LoadLibraryA("odbc32.dll");
    if (!h) return;
    typedef short (WINAPI *alloc_h_t)(short, void *, void **);
    typedef short (WINAPI *free_h_t)(short, void *);
    typedef short (WINAPI *set_env_t)(void *, int, void *, int);
    typedef short (WINAPI *dconn_w_t)(void *, HWND, const WCHAR *, short, WCHAR *, short, short *, unsigned short);
    alloc_h_t fn_alloc = (alloc_h_t)GetProcAddress(h, "SQLAllocHandle");
    free_h_t fn_free = (free_h_t)GetProcAddress(h, "SQLFreeHandle");
    set_env_t fn_setenv = (set_env_t)GetProcAddress(h, "SQLSetEnvAttr");
    dconn_w_t fn_dconn = (dconn_w_t)GetProcAddress(h, "SQLDriverConnectW");
    if (!fn_alloc || !fn_free || !fn_setenv || !fn_dconn) return;
    void *henv = NULL, *hdbc = NULL;
    if (fn_alloc(1 /* SQL_HANDLE_ENV */, NULL, &henv) >= 0 && henv) {
        fn_setenv(henv, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)(uintptr_t)3, 0);
        if (fn_alloc(2 /* SQL_HANDLE_DBC */, henv, &hdbc) >= 0 && hdbc) {
            /* Unmapped pointer with large positive length must return SQL_ERROR cleanly */
            BYTE *bad = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
            if (bad) {
                short rc = fn_dconn(hdbc, NULL, (const WCHAR *)bad, 0x7FFF, NULL, 0, NULL, 0);
                CHECK(rc == -1 /* SQL_ERROR */, "H21-S4-19 SQLDriverConnectW bad buf rc=%d", (int)rc);
                VirtualFree(bad, 0, MEM_RELEASE);
            }
            fn_free(2, hdbc);
        }
        fn_free(1, henv);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_combase_rodata();
    test_atl_rodata();
    test_propsys();
    test_hlink();
    test_msxml_http_rodata();
    test_ieframe_rodata();
    test_web_ifaces_rodata();
    test_wbemdisp();
    test_script_classes();
    test_oleaut_sa_unwind();
    test_odbc_string_oom();
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H21_S4_P1_RODATA_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H21_S4_P1_RODATA_1440 OK\n");
    return 0;
}
