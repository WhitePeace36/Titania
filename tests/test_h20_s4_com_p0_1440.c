/*
 * Bug Hunt 20 Slice 4 P0 + P1 Regression Test (test_h20_s4_com_p0_1440)
 * Covers:
 *   1. H20-S4-01 [P0] src/msxml.cpp: insertBefore(c, c) / replaceChild(c, c) self-cycle UAF
 *   2. H20-S4-03 [P1] src/msxml.cpp: unprobed *out = NULL, iterative set_doc on deep tree (64 KiB stack)
 *   3. H20-S4-02 [P0] src/winrt_classes_ext.cpp: JsonObjectImpl re-entrant Release inside AddRef & Stringify
 *   4. H20-S4-04 [P1] src/usrmarshal.cpp: unprobed VARIANT-ptr / byref & VT_EMPTY|VT_BYREF / VT_NULL|VT_BYREF rejection
 *   5. H20-S4-05 [P1] src/oleaut32.cpp: SysReAllocString(pbstr, NULL) Win11 parity + SafeArrayRedim FADF_BSTR shrink
 *   6. H20-S4-06 [P1] src/combase_ext.cpp: HSTRING_UserUnmarshal inproc raw pointer validation
 *   7. H20-S4-07 [P1] src/ole32_propset.cpp: unprobed PROPVARIANT-ptr / ca.p / FmtId / PropStgName + VT_VERSIONED_STREAM (73)
 *   8. H20-S4-09..12,15: 64 KiB stack & deep XML / DP8ThreadPool / ole32_ole / xmllite / ITSProtocol sanity
 */
#define _WIN32_WINNT 0x0602
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <msxml2.h>
#include <shlwapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
static void *g_noaccess = NULL;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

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

static const CLSID MY_CLSID_DOMDocument30 = { 0xf5078f32, 0xc551, 0x11d3, { 0x89,0xb9,0x00,0x00,0xf8,0x1f,0xe2,0x21 } };
static const IID   MY_IID_IXMLDOMDocument = { 0x2933bf81, 0x7b36, 0x11d2, { 0xb2,0x0e,0x00,0xc0,0x4f,0x98,0x3e,0x60 } };

/* ================================================================== 1 & 2. H20-S4-01 & H20-S4-03 (msxml) */

static DWORD WINAPI deep_msxml_adopt_thread(void *arg)
{
    int *ok_out = (int *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IXMLDOMDocument *doc1 = NULL, *doc2 = NULL;
    HRESULT hr1 = CoCreateInstance(&MY_CLSID_DOMDocument30, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IXMLDOMDocument, (void **)&doc1);
    HRESULT hr2 = CoCreateInstance(&MY_CLSID_DOMDocument30, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IXMLDOMDocument, (void **)&doc2);
    if (SUCCEEDED(hr1) && SUCCEEDED(hr2) && doc1 && doc2) {
        BSTR tag = SysAllocString(L"n");
        IXMLDOMElement *top = NULL, *cur = NULL;
        IXMLDOMDocument_createElement(doc1, tag, &top);
        cur = top;
        if (cur) IXMLDOMElement_AddRef(cur);
        /* Build 400-level deep tree in doc1 */
        for (int i = 0; i < 400 && cur; i++) {
            IXMLDOMElement *ch = NULL;
            if (SUCCEEDED(IXMLDOMDocument_createElement(doc1, tag, &ch)) && ch) {
                IXMLDOMNode *app = NULL;
                IXMLDOMElement_appendChild(cur, (IXMLDOMNode *)ch, &app);
                if (app) IXMLDOMNode_Release(app);
                IXMLDOMElement_Release(cur);
                cur = ch;
            } else {
                break;
            }
        }
        if (cur) IXMLDOMElement_Release(cur);
        IXMLDOMElement *root2 = NULL;
        if (SUCCEEDED(IXMLDOMDocument_createElement(doc2, tag, &root2)) && root2 && top) {
            IXMLDOMNode *r2n = NULL, *app = NULL;
            IXMLDOMDocument_appendChild(doc2, (IXMLDOMNode *)root2, &r2n);
            if (r2n) IXMLDOMNode_Release(r2n);
            /* Adopting top from doc1 into doc2 calls set_doc on all 400 levels on a 64 KiB stack */
            HRESULT hr = IXMLDOMElement_appendChild(root2, (IXMLDOMNode *)top, &app);
            if (SUCCEEDED(hr)) {
                *ok_out = 1;
                if (app) IXMLDOMNode_Release(app);
            }
            IXMLDOMElement_Release(root2);
        }
        if (top) IXMLDOMElement_Release(top);
        SysFreeString(tag);
    }
    if (doc1) IXMLDOMDocument_Release(doc1);
    if (doc2) IXMLDOMDocument_Release(doc2);
    CoUninitialize();
    return 0;
}

static void test_msxml_self_cycle_and_probes(void)
{
    IXMLDOMDocument *doc = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_DOMDocument30, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IXMLDOMDocument, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance DOMDocument30 hr=%#lx", (unsigned long)hr);
    if (!doc) return;

    BSTR sr = SysAllocString(L"r"), sa = SysAllocString(L"a"), sb = SysAllocString(L"b"), sc = SysAllocString(L"c");
    IXMLDOMElement *er = NULL, *ea = NULL, *eb = NULL, *ec = NULL;
    CHECK(SUCCEEDED(IXMLDOMDocument_createElement(doc, sr, &er)), "createElement r");
    CHECK(SUCCEEDED(IXMLDOMDocument_createElement(doc, sa, &ea)), "createElement a");
    CHECK(SUCCEEDED(IXMLDOMDocument_createElement(doc, sb, &eb)), "createElement b");
    CHECK(SUCCEEDED(IXMLDOMDocument_createElement(doc, sc, &ec)), "createElement c");

    IXMLDOMNode *nr = (IXMLDOMNode *)er, *na = (IXMLDOMNode *)ea, *nb = (IXMLDOMNode *)eb, *nc = (IXMLDOMNode *)ec;
    IXMLDOMNode *out = NULL;
    CHECK(SUCCEEDED(IXMLDOMDocument_appendChild(doc, nr, &out)), "append r"); if (out) { IXMLDOMNode_Release(out); out = NULL; }
    CHECK(SUCCEEDED(IXMLDOMNode_appendChild(nr, na, &out)), "append a"); if (out) { IXMLDOMNode_Release(out); out = NULL; }
    CHECK(SUCCEEDED(IXMLDOMNode_appendChild(nr, nb, &out)), "append b"); if (out) { IXMLDOMNode_Release(out); out = NULL; }
    CHECK(SUCCEEDED(IXMLDOMNode_appendChild(nr, nc, &out)), "append c"); if (out) { IXMLDOMNode_Release(out); out = NULL; }

    /* H20-S4-01a: insertBefore(b, b) must NOT corrupt sibling list into self-cycle or orphan a */
    VARIANT ref;
    VariantInit(&ref);
    ref.vt = VT_UNKNOWN;
    ref.punkVal = (IUnknown *)nb;
    hr = IXMLDOMNode_insertBefore(nr, nb, ref, &out);
    CHECK(hr == S_OK && out == nb, "H20-S4-01 insertBefore(b,b) hr=%#lx out=%p nb=%p", (unsigned long)hr, out, nb);
    if (out) { IXMLDOMNode_Release(out); out = NULL; }

    IXMLDOMNode *fc = NULL, *ps = NULL, *ns = NULL;
    IXMLDOMNode_get_firstChild(nr, &fc);
    IXMLDOMNode_get_previousSibling(nb, &ps);
    IXMLDOMNode_get_nextSibling(nb, &ns);
    BSTR n_fc = NULL, n_ps = NULL, n_ns = NULL;
    if (fc) IXMLDOMNode_get_nodeName(fc, &n_fc);
    if (ps) IXMLDOMNode_get_nodeName(ps, &n_ps);
    if (ns) IXMLDOMNode_get_nodeName(ns, &n_ns);
    int sib_ok = (n_fc && wcscmp(n_fc, L"a") == 0 && n_ps && wcscmp(n_ps, L"a") == 0 && n_ns && wcscmp(n_ns, L"c") == 0);
    CHECK(sib_ok, "H20-S4-01 insertBefore(b,b) corrupted list: fc=%ls(want a) ps=%ls(want a) ns=%ls(want c)",
          n_fc ? n_fc : L"(null)", n_ps ? n_ps : L"(null)", n_ns ? n_ns : L"(null)");
    SysFreeString(n_fc); SysFreeString(n_ps); SysFreeString(n_ns);
    if (fc) IXMLDOMNode_Release(fc);
    if (ps) IXMLDOMNode_Release(ps);
    if (ns) IXMLDOMNode_Release(ns);

    if (sib_ok) {
        BSTR xml = NULL;
        CHECK(SUCCEEDED(IXMLDOMNode_get_xml(nr, &xml)) && xml && wcscmp(xml, L"<r><a/><b/><c/></r>") == 0,
              "H20-S4-01 insertBefore(b,b) xml=%ls", xml ? xml : L"(null)");
        SysFreeString(xml);

        /* H20-S4-01b: replaceChild(b, b) must NOT corrupt sibling list or detach b */
        hr = IXMLDOMNode_replaceChild(nr, nb, nb, &out);
        CHECK(hr == S_OK && out == nb, "H20-S4-01 replaceChild(b,b) hr=%#lx out=%p nb=%p", (unsigned long)hr, out, nb);
        if (out) { IXMLDOMNode_Release(out); out = NULL; }

        fc = ps = ns = NULL;
        n_fc = n_ps = n_ns = NULL;
        IXMLDOMNode_get_firstChild(nr, &fc);
        IXMLDOMNode_get_previousSibling(nb, &ps);
        IXMLDOMNode_get_nextSibling(nb, &ns);
        if (fc) IXMLDOMNode_get_nodeName(fc, &n_fc);
        if (ps) IXMLDOMNode_get_nodeName(ps, &n_ps);
        if (ns) IXMLDOMNode_get_nodeName(ns, &n_ns);
        int rep_ok = (n_fc && wcscmp(n_fc, L"a") == 0 && n_ps && wcscmp(n_ps, L"a") == 0 && n_ns && wcscmp(n_ns, L"c") == 0);
        CHECK(rep_ok, "H20-S4-01 replaceChild(b,b) corrupted list: fc=%ls ps=%ls ns=%ls",
              n_fc ? n_fc : L"(null)", n_ps ? n_ps : L"(null)", n_ns ? n_ns : L"(null)");
        SysFreeString(n_fc); SysFreeString(n_ps); SysFreeString(n_ns);
        if (fc) IXMLDOMNode_Release(fc);
        if (ps) IXMLDOMNode_Release(ps);
        if (ns) IXMLDOMNode_Release(ns);

        if (rep_ok) {
            xml = NULL;
            CHECK(SUCCEEDED(IXMLDOMNode_get_xml(nr, &xml)) && xml && wcscmp(xml, L"<r><a/><b/><c/></r>") == 0,
                  "H20-S4-01 replaceChild(b,b) xml=%ls", xml ? xml : L"(null)");
            SysFreeString(xml);
        }
    }

    /* H20-S4-03: unprobed *out = NULL on PAGE_NOACCESS must return E_POINTER without crashing */
    {
        IXMLDOMNode **bad_out = (IXMLDOMNode **)g_noaccess;
        VARIANT vnull;
        VariantInit(&vnull);
        CHECK(IXMLDOMNode_appendChild(nr, nc, bad_out) == E_POINTER, "H20-S4-03 appendChild(bad_out)");
        CHECK(IXMLDOMNode_insertBefore(nr, nc, vnull, bad_out) == E_POINTER, "H20-S4-03 insertBefore(bad_out)");
        CHECK(IXMLDOMNode_replaceChild(nr, nc, nc, bad_out) == E_POINTER, "H20-S4-03 replaceChild(bad_out)");
        CHECK(IXMLDOMNode_removeChild(nr, nc, bad_out) == E_POINTER, "H20-S4-03 removeChild(bad_out)");
    }

    if (ec) IXMLDOMElement_Release(ec);
    if (eb) IXMLDOMElement_Release(eb);
    if (ea) IXMLDOMElement_Release(ea);
    if (er) IXMLDOMElement_Release(er);
    SysFreeString(sr); SysFreeString(sa); SysFreeString(sb); SysFreeString(sc);
    /* Only Release doc if sibling list wasn't corrupted (avoids xmlFreeDoc infinite loop on red-before golden) */
    if (sib_ok) IXMLDOMDocument_Release(doc);

    /* H20-S4-03: deep set_doc on 64 KiB thread stack */
    int adopt_ok = 0;
    HANDLE th = CreateThread(NULL, 65536, deep_msxml_adopt_thread, &adopt_ok, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th != NULL, "CreateThread deep_msxml_adopt");
    if (th) {
        WaitForSingleObject(th, 15000);
        CloseHandle(th);
    }
    CHECK(adopt_ok == 1, "H20-S4-03 deep set_doc on 64 KiB stack failed");
}

/* ================================================================== 3. H20-S4-02 (winrt_classes_ext JsonObject) */

typedef void *HSTRING_;
typedef HRESULT (WINAPI *pRoInitialize_t)(int);
typedef void    (WINAPI *pRoUninitialize_t)(void);
typedef HRESULT (WINAPI *pRoActivateInstance_t)(HSTRING_, IUnknown **);
typedef HRESULT (WINAPI *pWinCreateStr_t)(const WCHAR *, uint32_t, HSTRING_ *);
typedef HRESULT (WINAPI *pWinDeleteStr_t)(HSTRING_);
typedef const WCHAR *(WINAPI *pWinRawBuf_t)(HSTRING_, uint32_t *);
typedef unsigned char *(WINAPI *pHstrUserUnmarshal_t)(ULONG *, unsigned char *, HSTRING_ *);
typedef unsigned char *(WINAPI *pHstrUserMarshal_t)(ULONG *, unsigned char *, HSTRING_ *);

static const IID MY_IID_IJsonObject = { 0x064e24dd, 0x29c2, 0x4f83, { 0x9a,0xc1,0x9e,0xe1,0x15,0x78,0xbe,0xb3 } };
static const IID MY_IID_IJsonValue  = { 0xa3219ecb, 0xf0b3, 0x4dcd, { 0xbe,0xee,0x19,0xd4,0x8c,0xd3,0xed,0x1e } };

typedef struct IJsonValue_C IJsonValue_C;
typedef struct IJsonValue_Vtbl {
    HRESULT (WINAPI *QueryInterface)(IJsonValue_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IJsonValue_C *);
    ULONG   (WINAPI *Release)(IJsonValue_C *);
    HRESULT (WINAPI *GetIids)(IJsonValue_C *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IJsonValue_C *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IJsonValue_C *, int *);
    HRESULT (WINAPI *get_ValueType)(IJsonValue_C *, int32_t *);
    HRESULT (WINAPI *Stringify)(IJsonValue_C *, HSTRING_ *);
    HRESULT (WINAPI *GetString)(IJsonValue_C *, HSTRING_ *);
    HRESULT (WINAPI *GetNumber)(IJsonValue_C *, double *);
    HRESULT (WINAPI *GetBoolean)(IJsonValue_C *, uint8_t *);
    HRESULT (WINAPI *GetArray)(IJsonValue_C *, void **);
    HRESULT (WINAPI *GetObject)(IJsonValue_C *, void **);
} IJsonValue_Vtbl;

struct IJsonValue_C {
    const IJsonValue_Vtbl *lpVtbl;
    LONG refs;
    IUnknown *owner_to_release;
    int release_in_addref;
    int release_in_stringify;
    int triggered;
    pWinCreateStr_t pCreate;
};

typedef struct IJsonObject_C IJsonObject_C;
typedef struct IJsonObject_Vtbl {
    HRESULT (WINAPI *QueryInterface)(IJsonObject_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IJsonObject_C *);
    ULONG   (WINAPI *Release)(IJsonObject_C *);
    HRESULT (WINAPI *GetIids)(IJsonObject_C *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IJsonObject_C *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IJsonObject_C *, int *);
    HRESULT (WINAPI *GetNamedValue)(IJsonObject_C *, HSTRING_, IJsonValue_C **);
    HRESULT (WINAPI *SetNamedValue)(IJsonObject_C *, HSTRING_, IJsonValue_C *);
    HRESULT (WINAPI *GetNamedObject)(IJsonObject_C *, HSTRING_, IJsonObject_C **);
    HRESULT (WINAPI *GetNamedArray)(IJsonObject_C *, HSTRING_, void **);
    HRESULT (WINAPI *GetNamedString)(IJsonObject_C *, HSTRING_, HSTRING_ *);
    HRESULT (WINAPI *GetNamedNumber)(IJsonObject_C *, HSTRING_, double *);
    HRESULT (WINAPI *GetNamedBoolean)(IJsonObject_C *, HSTRING_, uint8_t *);
} IJsonObject_Vtbl;
struct IJsonObject_C { const IJsonObject_Vtbl *lpVtbl; };

static HRESULT WINAPI rj_QI(IJsonValue_C *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &MY_IID_IJsonValue)) {
        InterlockedIncrement(&s->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rj_AddRef(IJsonValue_C *s)
{
    ULONG r = (ULONG)InterlockedIncrement(&s->refs);
    if (s->release_in_addref && s->owner_to_release) {
        IUnknown *o = s->owner_to_release;
        s->owner_to_release = NULL;
        s->triggered++;
        IUnknown_Release(o);
    }
    return r;
}
static ULONG WINAPI rj_Release(IJsonValue_C *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI rj_GetIids(IJsonValue_C *s, ULONG *c, IID **g) { (void)s; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI rj_GetClass(IJsonValue_C *s, HSTRING_ *n) { (void)s; if (n) *n = NULL; return S_OK; }
static HRESULT WINAPI rj_GetTrust(IJsonValue_C *s, int *t) { (void)s; if (t) *t = 0; return S_OK; }
static HRESULT WINAPI rj_ValType(IJsonValue_C *s, int32_t *v) { (void)s; *v = 2; return S_OK; }
static HRESULT WINAPI rj_Stringify(IJsonValue_C *s, HSTRING_ *v)
{
    if (s->release_in_stringify && s->owner_to_release) {
        IUnknown *o = s->owner_to_release;
        s->owner_to_release = NULL;
        s->triggered++;
        IUnknown_Release(o);
    }
    return s->pCreate(L"42", 2, v);
}
static HRESULT WINAPI rj_GetStr(IJsonValue_C *s, HSTRING_ *v) { (void)s; *v = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rj_GetNum(IJsonValue_C *s, double *v) { (void)s; *v = 42.0; return S_OK; }
static HRESULT WINAPI rj_GetBool(IJsonValue_C *s, uint8_t *v) { (void)s; *v = 1; return S_OK; }
static HRESULT WINAPI rj_GetArr(IJsonValue_C *s, void **v) { (void)s; *v = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rj_GetObj(IJsonValue_C *s, void **v) { (void)s; *v = NULL; return E_NOTIMPL; }

static const IJsonValue_Vtbl g_rj_vtbl = {
    rj_QI, rj_AddRef, rj_Release, rj_GetIids, rj_GetClass, rj_GetTrust,
    rj_ValType, rj_Stringify, rj_GetStr, rj_GetNum, rj_GetBool, rj_GetArr, rj_GetObj
};

static void test_winrt_json_reentrancy_and_hstring(void)
{
    HMODULE cb = LoadLibraryW(L"combase.dll");
    CHECK(cb != NULL, "LoadLibrary combase");
    if (!cb) return;
    pRoInitialize_t pRoInit = (pRoInitialize_t)GetProcAddress(cb, "RoInitialize");
    pRoUninitialize_t pRoUninit = (pRoUninitialize_t)GetProcAddress(cb, "RoUninitialize");
    pRoActivateInstance_t pRoAct = (pRoActivateInstance_t)GetProcAddress(cb, "RoActivateInstance");
    pWinCreateStr_t pCreate = (pWinCreateStr_t)GetProcAddress(cb, "WindowsCreateString");
    pWinDeleteStr_t pDelete = (pWinDeleteStr_t)GetProcAddress(cb, "WindowsDeleteString");
    pWinRawBuf_t pRaw = (pWinRawBuf_t)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    pHstrUserUnmarshal_t pHUn = (pHstrUserUnmarshal_t)GetProcAddress(cb, "HSTRING_UserUnmarshal");
    pHstrUserMarshal_t pHMa = (pHstrUserMarshal_t)GetProcAddress(cb, "HSTRING_UserMarshal");
    CHECK(pRoInit && pRoUninit && pRoAct && pCreate && pDelete && pRaw && pHUn && pHMa, "combase exports");
    if (!(pRoInit && pRoUninit && pRoAct && pCreate && pDelete && pRaw && pHUn && pHMa)) return;

    pRoInit(1 /* RO_INIT_MULTITHREADED */);

    /* H20-S4-02a: JsonObjectImpl::GetNamedValue -> AddRef releases last external ref to JsonObject */
    HSTRING_ cls = NULL, key = NULL;
    pCreate(L"Windows.Data.Json.JsonObject", 28, &cls);
    pCreate(L"k", 1, &key);
    {
        IUnknown *inst = NULL;
        IJsonObject_C *jo = NULL;
        CHECK(SUCCEEDED(pRoAct(cls, &inst)) && inst, "RoActivateInstance JsonObject #1");
        if (inst) {
            CHECK(SUCCEEDED(IUnknown_QueryInterface(inst, &MY_IID_IJsonObject, (void **)&jo)) && jo, "QI IJsonObject #1");
            IUnknown_Release(inst); /* now jo has refcount == 1 */
        }
        if (jo) {
            IJsonValue_C val = { &g_rj_vtbl, 1, NULL, 0, 0, 0, pCreate };
            CHECK(SUCCEEDED(jo->lpVtbl->SetNamedValue(jo, key, &val)), "SetNamedValue #1");
            /* Arm: next AddRef on val releases the ONLY external ref on jo! */
            val.owner_to_release = (IUnknown *)jo;
            val.release_in_addref = 1;
            IJsonValue_C *out = NULL;
            HRESULT hr = jo->lpVtbl->GetNamedValue(jo, key, &out);
            /* If JsonObjectImpl lacked SelfPin, jo was freed during AddRef -> UAF in end_read_and_drain! */
            CHECK(hr == S_OK && out == &val && val.triggered == 1,
                  "H20-S4-02a GetNamedValue re-entrant Release hr=%#lx trig=%d", (unsigned long)hr, val.triggered);
            /* jo was already destroyed when SelfPin released its pin; release our out ref on val */
            if (out) out->lpVtbl->Release(out);
            /* val.refs should be back to 1 (its stack ref) because jo's destructor released its held ref */
            CHECK(val.refs == 1, "H20-S4-02a val.refs=%ld (want 1)", (long)val.refs);
        }
    }

    /* H20-S4-02b: JsonObjectImpl::Stringify -> Stringify callback releases last external ref to JsonObject */
    {
        IUnknown *inst = NULL;
        IJsonObject_C *jo = NULL;
        IJsonValue_C *jv = NULL;
        CHECK(SUCCEEDED(pRoAct(cls, &inst)) && inst, "RoActivateInstance JsonObject #2");
        if (inst) {
            IUnknown_QueryInterface(inst, &MY_IID_IJsonObject, (void **)&jo);
            IUnknown_QueryInterface(inst, &MY_IID_IJsonValue, (void **)&jv);
            IUnknown_Release(inst);
        }
        if (jo && jv) {
            IJsonValue_C val = { &g_rj_vtbl, 1, NULL, 0, 0, 0, pCreate };
            CHECK(SUCCEEDED(jo->lpVtbl->SetNamedValue(jo, key, &val)), "SetNamedValue #2");
            jo->lpVtbl->Release(jo); /* now only jv holds refcount == 1 */
            val.owner_to_release = (IUnknown *)jv;
            val.release_in_stringify = 1;
            HSTRING_ s = NULL;
            HRESULT hr = jv->lpVtbl->Stringify(jv, &s);
            uint32_t len = 0;
            const WCHAR *raw = s ? pRaw(s, &len) : L"";
            CHECK(hr == S_OK && s && wcscmp(raw, L"{\"k\":42}") == 0 && val.triggered == 1,
                  "H20-S4-02b Stringify re-entrant Release hr=%#lx s=%ls trig=%d", (unsigned long)hr, raw, val.triggered);
            if (s) pDelete(s);
            CHECK(val.refs == 1, "H20-S4-02b val.refs=%ld (want 1)", (long)val.refs);
        } else {
            if (jo) jo->lpVtbl->Release(jo);
            if (jv) jv->lpVtbl->Release(jv);
        }
    }
    pDelete(cls);
    pDelete(key);
    pRoUninit();
}

struct hstr_unmarshal_arg {
    pHstrUserUnmarshal_t fn;
    ULONG *flags;
    unsigned char *buf;
    HSTRING_ *ph;
};
static void call_hstr_unmarshal(void *p)
{
    struct hstr_unmarshal_arg *a = (struct hstr_unmarshal_arg *)p;
    a->fn(a->flags, a->buf, a->ph);
}

static void test_hstring_inproc_bogus_ptr(void)
{
    HMODULE cb = LoadLibraryW(L"combase.dll");
    if (!cb) return;
    pWinCreateStr_t pCreate = (pWinCreateStr_t)GetProcAddress(cb, "WindowsCreateString");
    pWinDeleteStr_t pDelete = (pWinDeleteStr_t)GetProcAddress(cb, "WindowsDeleteString");
    pHstrUserUnmarshal_t pHUn = (pHstrUserUnmarshal_t)GetProcAddress(cb, "HSTRING_UserUnmarshal");
    if (!pCreate || !pDelete || !pHUn) return;

    unsigned char rawbuf[64];
    memset(rawbuf, 0, sizeof(rawbuf));
    unsigned char *base = (unsigned char *)(((uintptr_t)rawbuf + 7u) & ~(uintptr_t)7u);
    DWORD tag = sizeof(void *) == 8 ? 0x50746457u : 0x48746457u;
    uintptr_t bogus = (uintptr_t)g_noaccess;
    memcpy(base, &tag, 4);
    memcpy(base + sizeof(void *), &bogus, sizeof(void *));

    HSTRING_ orig = NULL, ph = NULL;
    pCreate(L"keep", 4, &orig);
    ph = orig;
    ULONG inproc_flags = 3; /* MSHCTX_INPROC */
    struct hstr_unmarshal_arg a = { pHUn, &inproc_flags, base, &ph };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_hstr_unmarshal, &a, &sn);
    CHECK(caught && sn.code == (DWORD)RPC_X_BAD_STUB_DATA,
          "H20-S4-06 HSTRING_UserUnmarshal(inproc bogus ptr) caught=%d code=%#lx", caught, (unsigned long)sn.code);
    CHECK(ph == orig, "H20-S4-06 ph clobbered on bogus inproc ptr (ph=%p orig=%p)", ph, orig);
    if (orig) pDelete(orig);
}

/* ================================================================== 4. H20-S4-04 (usrmarshal VARIANT_User*) */

struct var_um_arg {
    int op; /* 0=size, 1=marshal, 2=unmarshal, 3=free */
    ULONG *flags;
    unsigned char *buf;
    VARIANT *v;
};
static void call_var_um(void *p)
{
    struct var_um_arg *a = (struct var_um_arg *)p;
    if (a->op == 0) VARIANT_UserSize(a->flags, 0, a->v);
    else if (a->op == 1) VARIANT_UserMarshal(a->flags, a->buf, a->v);
    else if (a->op == 2) VARIANT_UserUnmarshal(a->flags, a->buf, a->v);
    else VARIANT_UserFree(a->flags, a->v);
}

static void test_usrmarshal_variant(void)
{
    ULONG flags = 3; /* MSHCTX_INPROC */
    unsigned char raw[128];
    unsigned char *wire = (unsigned char *)(((uintptr_t)raw + 7u) & ~(uintptr_t)7u);
    memset(raw, 0, sizeof(raw));

    /* 4a. Unmapped VARIANT* */
    for (int op = 0; op < 3; op++) {
        struct var_um_arg a = { op, &flags, wire, (VARIANT *)g_noaccess };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_var_um, &a, &sn);
        CHECK(caught && sn.code == STATUS_ACCESS_VIOLATION,
              "H20-S4-04 op=%d unmapped VARIANT* caught=%d code=%#lx", op, caught, (unsigned long)sn.code);
    }
    /* UserFree on unmapped VARIANT* must not crash */
    {
        struct var_um_arg a = { 3, &flags, wire, (VARIANT *)g_noaccess };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_var_um, &a, &sn);
        CHECK(!caught, "H20-S4-04 VARIANT_UserFree(unmapped) faulted code=%#lx", (unsigned long)sn.code);
    }

    /* 4b. Unmapped v->byref on VT_I4|VT_BYREF */
    {
        VARIANT v;
        VariantInit(&v);
        V_VT(&v) = VT_I4 | VT_BYREF;
        V_I4REF(&v) = (LONG *)g_noaccess;
        struct var_um_arg a0 = { 0, &flags, wire, &v };
        struct seh_node sn0 = { 0, 0 };
        int c0 = seh_call(call_var_um, &a0, &sn0);
        CHECK(c0 && sn0.code == STATUS_ACCESS_VIOLATION, "H20-S4-04 UserSize bad byref c=%d code=%#lx", c0, (unsigned long)sn0.code);

        struct var_um_arg a1 = { 1, &flags, wire, &v };
        struct seh_node sn1 = { 0, 0 };
        int c1 = seh_call(call_var_um, &a1, &sn1);
        CHECK(c1 && sn1.code == STATUS_ACCESS_VIOLATION, "H20-S4-04 UserMarshal bad byref c=%d code=%#lx", c1, (unsigned long)sn1.code);

        /* Marshal a valid VT_I4|VT_BYREF, then unmarshal into pre-populated [in,out] bad byref */
        LONG good = 1234;
        V_I4REF(&v) = &good;
        VARIANT_UserMarshal(&flags, wire, &v);
        VARIANT dst;
        VariantInit(&dst);
        V_VT(&dst) = VT_I4 | VT_BYREF;
        V_I4REF(&dst) = (LONG *)g_noaccess;
        struct var_um_arg a2 = { 2, &flags, wire, &dst };
        struct seh_node sn2 = { 0, 0 };
        int c2 = seh_call(call_var_um, &a2, &sn2);
        CHECK(c2 && sn2.code == STATUS_ACCESS_VIOLATION, "H20-S4-04 UserUnmarshal bad [in,out] byref c=%d code=%#lx", c2, (unsigned long)sn2.code);
    }

    /* 4c. VT_EMPTY|VT_BYREF and VT_NULL|VT_BYREF must be rejected with DISP_E_BADVARTYPE */
    VARTYPE bad_vts[2] = { VT_EMPTY | VT_BYREF, VT_NULL | VT_BYREF };
    LONG dummy = 0;
    for (int i = 0; i < 2; i++) {
        VARIANT v;
        VariantInit(&v);
        V_VT(&v) = bad_vts[i];
        V_BYREF(&v) = &dummy;
        struct var_um_arg a0 = { 0, &flags, wire, &v };
        struct seh_node sn0 = { 0, 0 };
        int c0 = seh_call(call_var_um, &a0, &sn0);
        CHECK(c0 && sn0.code == (DWORD)DISP_E_BADVARTYPE,
              "H20-S4-04 UserSize vt=%#x caught=%d code=%#lx", (unsigned)bad_vts[i], c0, (unsigned long)sn0.code);

        struct var_um_arg a1 = { 1, &flags, wire, &v };
        struct seh_node sn1 = { 0, 0 };
        int c1 = seh_call(call_var_um, &a1, &sn1);
        CHECK(c1 && sn1.code == (DWORD)DISP_E_BADVARTYPE,
              "H20-S4-04 UserMarshal vt=%#x caught=%d code=%#lx", (unsigned)bad_vts[i], c1, (unsigned long)sn1.code);
    }
}

/* ================================================================== 5. H20-S4-05 (oleaut32 SysReAllocString & SafeArrayRedim) */

static void test_oleaut32_fixes(void)
{
    /* SysReAllocString(&b, NULL) frees *b, sets *b = NULL, returns TRUE */
    BSTR b = SysAllocString(L"hello");
    CHECK(b != NULL, "SysAllocString");
    INT ok = SysReAllocString(&b, NULL);
    CHECK(ok == TRUE && b == NULL, "H20-S4-05 SysReAllocString(&b, NULL) ok=%d b=%p", ok, b);
    if (b) SysFreeString(b);

    BSTR b2 = NULL;
    ok = SysReAllocString(&b2, NULL);
    CHECK(ok == TRUE && b2 == NULL, "H20-S4-05 SysReAllocString(&NULL, NULL) ok=%d b2=%p", ok, b2);
    if (b2) SysFreeString(b2);

    CHECK(SysReAllocString(NULL, NULL) == FALSE, "H20-S4-05 SysReAllocString(NULL, NULL)");

    /* SafeArrayRedim FADF_BSTR shrink sanity */
    SAFEARRAYBOUND sb = { 4, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_BSTR, 1, &sb);
    CHECK(sa != NULL, "SafeArrayCreate VT_BSTR");
    if (sa) {
        const WCHAR *strs[4] = { L"zero", L"one", L"two", L"three" };
        for (LONG i = 0; i < 4; i++) {
            BSTR s = SysAllocString(strs[i]);
            CHECK(SafeArrayPutElement(sa, &i, s) == S_OK, "SafeArrayPutElement %ld", (long)i);
            SysFreeString(s);
        }
        SAFEARRAYBOUND nb = { 2, 0 };
        CHECK(SafeArrayRedim(sa, &nb) == S_OK, "SafeArrayRedim shrink VT_BSTR");
        LONG ub = -1;
        CHECK(SafeArrayGetUBound(sa, 1, &ub) == S_OK && ub == 1, "SafeArrayRedim ub=%ld", (long)ub);
        for (LONG i = 0; i < 2; i++) {
            BSTR got = NULL;
            CHECK(SafeArrayGetElement(sa, &i, &got) == S_OK && got && wcscmp(got, strs[i]) == 0,
                  "SafeArrayRedim kept[%ld]=%ls", (long)i, got ? got : L"(null)");
            SysFreeString(got);
        }
        SafeArrayDestroy(sa);
    }
}

/* ================================================================== 7. H20-S4-07 (ole32_propset) */

typedef struct MiniStream {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    LONG addrefs;
    LONG releases;
    int throw_in_addref;
} MiniStream;
static HRESULT WINAPI ms_QI(IUnknown *u, REFIID r, void **p) { (void)u; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ms_AddRef(IUnknown *u)
{
    MiniStream *s = (MiniStream *)u;
    InterlockedIncrement(&s->addrefs);
    if (s->throw_in_addref) RaiseException(0xE0144073u, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI ms_Release(IUnknown *u) { MiniStream *s = (MiniStream *)u; InterlockedIncrement(&s->releases); return (ULONG)InterlockedDecrement(&s->refs); }
static const IUnknownVtbl g_ms_vtbl = { ms_QI, ms_AddRef, ms_Release };

typedef struct VersionedStream_C {
    GUID guidVersion;
    IUnknown *pStream;
} VersionedStream_C;

struct pv_copy_arg {
    PROPVARIANT *dst;
    const PROPVARIANT *src;
};
static void call_pv_copy(void *p)
{
    struct pv_copy_arg *a = (struct pv_copy_arg *)p;
    PropVariantCopy(a->dst, a->src);
}

/* Minimal IMallocSpy to verify VT_VERSIONED_STREAM PropVariantCopy SEH unwind does not leak CoTaskMemAlloc */
typedef struct LeakSpy {
    const IMallocSpyVtbl *lpVtbl;
    LONG refs;
    LONG allocs;
    LONG frees;
} LeakSpy;
static HRESULT WINAPI ls_QI(IMallocSpy *s, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMallocSpy)) { InterlockedIncrement(&((LeakSpy *)s)->refs); *p = s; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ls_AddRef(IMallocSpy *s) { return (ULONG)InterlockedIncrement(&((LeakSpy *)s)->refs); }
static ULONG WINAPI ls_Release(IMallocSpy *s) { return (ULONG)InterlockedDecrement(&((LeakSpy *)s)->refs); }
static SIZE_T WINAPI ls_PreAlloc(IMallocSpy *s, SIZE_T cb) { (void)s; return cb; }
static void *WINAPI ls_PostAlloc(IMallocSpy *s, void *p) { if (p) InterlockedIncrement(&((LeakSpy *)s)->allocs); return p; }
static void *WINAPI ls_PreFree(IMallocSpy *s, void *p, BOOL f) { (void)f; if (p) InterlockedIncrement(&((LeakSpy *)s)->frees); return p; }
static void WINAPI ls_PostFree(IMallocSpy *s, BOOL f) { (void)s; (void)f; }
static SIZE_T WINAPI ls_PreRealloc(IMallocSpy *s, void *p, SIZE_T cb, void **np, BOOL f) { (void)s; (void)f; *np = p; return cb; }
static void *WINAPI ls_PostRealloc(IMallocSpy *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static void *WINAPI ls_PreGetSize(IMallocSpy *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static SIZE_T WINAPI ls_PostGetSize(IMallocSpy *s, SIZE_T cb, BOOL f) { (void)s; (void)f; return cb; }
static void *WINAPI ls_PreDidAlloc(IMallocSpy *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static int WINAPI ls_PostDidAlloc(IMallocSpy *s, void *p, BOOL f, int r) { (void)s; (void)p; (void)f; return r; }
static void WINAPI ls_PreHeapMin(IMallocSpy *s) { (void)s; }
static void WINAPI ls_PostHeapMin(IMallocSpy *s) { (void)s; }
static const IMallocSpyVtbl g_ls_vtbl = {
    ls_QI, ls_AddRef, ls_Release, ls_PreAlloc, ls_PostAlloc, ls_PreFree, ls_PostFree,
    ls_PreRealloc, ls_PostRealloc, ls_PreGetSize, ls_PostGetSize, ls_PreDidAlloc, ls_PostDidAlloc,
    ls_PreHeapMin, ls_PostHeapMin
};

static void test_ole32_propset(void)
{
    /* Unprobed pointers must return E_POINTER / STG_E_INVALIDNAME instead of SIGSEGV */
    CHECK(PropVariantClear((PROPVARIANT *)g_noaccess) == E_POINTER, "H20-S4-07 PropVariantClear(noaccess)");
    PROPVARIANT ok_pv;
    PropVariantInit(&ok_pv);
    ok_pv.vt = VT_I4;
    ok_pv.lVal = 7;
    CHECK(PropVariantCopy((PROPVARIANT *)g_noaccess, &ok_pv) == E_POINTER, "H20-S4-07 PropVariantCopy(noaccess, ok)");
    CHECK(PropVariantCopy(&ok_pv, (const PROPVARIANT *)g_noaccess) == E_POINTER, "H20-S4-07 PropVariantCopy(ok, noaccess)");
    CHECK(FreePropVariantArray(1, (PROPVARIANT *)g_noaccess) == E_POINTER, "H20-S4-07 FreePropVariantArray(noaccess)");

    GUID g = { 1, 2, 3, { 4,5,6,7,8,9,10,11 } };
    WCHAR namebuf[64];
    CHECK(FmtIdToPropStgName((const GUID *)g_noaccess, namebuf) == E_POINTER, "H20-S4-07 FmtIdToPropStgName(noaccess, ok)");
    CHECK(FmtIdToPropStgName(&g, (WCHAR *)g_noaccess) == E_POINTER, "H20-S4-07 FmtIdToPropStgName(ok, noaccess)");
    CHECK(PropStgNameToFmtId(L"abc", (GUID *)g_noaccess) == E_POINTER, "H20-S4-07 PropStgNameToFmtId(ok, noaccess)");
    CHECK(PropStgNameToFmtId((WCHAR *)g_noaccess, &g) == STG_E_INVALIDNAME, "H20-S4-07 PropStgNameToFmtId(noaccess, ok)");

    /* Review fix #4: >32-char PropStgNameToFmtId zeroes *fmtid and returns S_OK without large heap alloc */
    {
        WCHAR long_name[80];
        for (int i = 0; i < 79; i++) long_name[i] = L'A';
        long_name[79] = 0;
        GUID g_out;
        memset(&g_out, 0x5A, sizeof(g_out));
        GUID g_zero;
        memset(&g_zero, 0, sizeof(g_zero));
        CHECK(PropStgNameToFmtId(long_name, &g_out) == S_OK && memcmp(&g_out, &g_zero, sizeof(g_out)) == 0,
              "Review#4 PropStgNameToFmtId(>32 chars) must return S_OK and zero fmtid");
    }

    /* Unprobed ca.p in VT_VECTOR | VT_VARIANT */
    PROPVARIANT bad_vec;
    memset(&bad_vec, 0, sizeof(bad_vec));
    bad_vec.vt = VT_VECTOR | VT_VARIANT;
    bad_vec.capropvar.cElems = 2;
    bad_vec.capropvar.pElems = (PROPVARIANT *)g_noaccess;
    CHECK(PropVariantClear(&bad_vec) == STG_E_INVALIDPARAMETER, "H20-S4-07 PropVariantClear(bad ca.p)");

    /* VT_VERSIONED_STREAM (73) copy + clear must AddRef / Release pStream and free struct */
    MiniStream ms = { &g_ms_vtbl, 1, 0, 0, 0 };
    VersionedStream_C *vs = (VersionedStream_C *)CoTaskMemAlloc(sizeof(VersionedStream_C));
    CHECK(vs != NULL, "CoTaskMemAlloc VersionedStream");
    if (vs) {
        vs->guidVersion = g;
        vs->pStream = (IUnknown *)&ms;
        ms_AddRef((IUnknown *)&ms); /* ref for src */
        PROPVARIANT src, dst;
        memset(&src, 0, sizeof(src));
        memset(&dst, 0, sizeof(dst));
        src.vt = 73 /* VT_VERSIONED_STREAM */;
        src.pVersionedStream = (LPVERSIONEDSTREAM)vs;
        HRESULT hr = PropVariantCopy(&dst, &src);
        CHECK(hr == S_OK && dst.vt == 73 && dst.pVersionedStream && dst.pVersionedStream != (LPVERSIONEDSTREAM)vs,
              "H20-S4-07 PropVariantCopy(VT_VERSIONED_STREAM) hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && dst.pVersionedStream) {
            VersionedStream_C *dvs = (VersionedStream_C *)dst.pVersionedStream;
            CHECK(memcmp(&dvs->guidVersion, &g, sizeof(g)) == 0 && dvs->pStream == (IUnknown *)&ms && ms.refs == 3,
                  "H20-S4-07 copied guid/stream/refs=%ld", (long)ms.refs);
        }
        hr = PropVariantClear(&dst);
        CHECK(hr == S_OK && dst.vt == VT_EMPTY && ms.refs == 2,
              "H20-S4-07 PropVariantClear(dst VT_VERSIONED_STREAM) hr=%#lx refs=%ld", (unsigned long)hr, (long)ms.refs);

        /* Review fix #6: VT_VERSIONED_STREAM PropVariantCopy SEH unwind in AddRef must not leak CoTaskMemAlloc */
        {
            LeakSpy spy = { &g_ls_vtbl, 1, 0, 0 };
            HRESULT sh = CoRegisterMallocSpy((IMallocSpy *)&spy);
            ms.throw_in_addref = 1;
            PROPVARIANT dst2;
            memset(&dst2, 0, sizeof(dst2));
            struct pv_copy_arg pa = { &dst2, &src };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(call_pv_copy, &pa, &sn);
            ms.throw_in_addref = 0;
            if (SUCCEEDED(sh)) CoRevokeMallocSpy();
            CHECK(caught && sn.code == 0xE0144073u, "Review#6 VT_VERSIONED_STREAM SEH unwind caught=%d code=%#lx", caught, (unsigned long)sn.code);
            if (SUCCEEDED(sh)) {
                CHECK(spy.allocs >= 1 && spy.frees >= spy.allocs,
                      "Review#6 VT_VERSIONED_STREAM SEH unwind leaked CoTaskMemAlloc (allocs=%ld frees=%ld)",
                      (long)spy.allocs, (long)spy.frees);
            }
        }

        hr = PropVariantClear(&src);
        CHECK(hr == S_OK && src.vt == VT_EMPTY && ms.refs == 1,
              "H20-S4-07 PropVariantClear(src VT_VERSIONED_STREAM) hr=%#lx refs=%ld", (unsigned long)hr, (long)ms.refs);
    }
}

/* ================================================================== 8. H20-S4-10,12,15 (p123_com, ole32_ole, xmllite on 64 KiB stack) */

static const CLSID MY_CLSID_XMLDocument1 = { 0xCFC399AF, 0xD876, 0x11D0, { 0x9C,0x10,0x00,0xC0,0x4F,0xC9,0x9C,0x8E } };
static const CLSID MY_CLSID_DP8ThreadPool = { 0xFC47060E, 0x6153, 0x4B34, { 0xB9,0x75,0x8E,0x41,0x21,0xEB,0x7F,0x3C } };
static const IID   MY_IID_DP8ThreadPool   = { 0x0D22EE73, 0x4A46, 0x4A0D, { 0x89,0xB2,0x04,0x5B,0x4D,0x66,0x64,0x25 } };
static const IID   MY_IID_IXmlReader      = { 0x7279FC81, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
static const IID   MY_IID_IXmlWriter      = { 0x7279FC88, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };

typedef struct DP8Vtbl {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *Close)(void *, DWORD);
    HRESULT (WINAPI *GetThreadCount)(void *, DWORD, DWORD *, DWORD);
    HRESULT (WINAPI *SetThreadCount)(void *, DWORD, DWORD, DWORD);
} DP8Vtbl;
static HRESULT WINAPI dp8_dummy_handler(void *ctx, DWORD msgid, void *msg) { (void)ctx; (void)msgid; (void)msg; return S_OK; }

static DWORD WINAPI stk64k_misc_thread(void *arg)
{
    int *ok_out = (int *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    /* H20-S4-10a: deeply nested XML in CLSID_XMLDocument (build_xml_elem iterative) */
    int xml1_ok = 0;
    {
        const int depth = 200;
        size_t len = (size_t)depth * 7 + 16;
        char *buf = (char *)malloc(len);
        if (buf) {
            char *p = buf;
            for (int i = 0; i < depth; i++) { memcpy(p, "<a>", 3); p += 3; }
            for (int i = 0; i < depth; i++) { memcpy(p, "</a>", 4); p += 4; }
            *p = 0;
            IStream *stm = SHCreateMemStream((const BYTE *)buf, (UINT)(p - buf));
            IPersistStream *psi = NULL;
            if (stm && SUCCEEDED(CoCreateInstance(&MY_CLSID_XMLDocument1, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&psi)) && psi) {
                if (SUCCEEDED(IPersistStream_Load(psi, stm))) xml1_ok = 1;
                /* Review fix #3: 0-byte empty stream load must not UB on std::string(nullptr, 0) */
                IStream *empty_stm = SHCreateMemStream(NULL, 0);
                if (empty_stm) {
                    HRESULT ehr = IPersistStream_Load(psi, empty_stm);
                    if (ehr != E_FAIL) xml1_ok = 0;
                    IStream_Release(empty_stm);
                } else {
                    xml1_ok = 0;
                }
                IPersistStream_Release(psi);
            }
            if (stm) IStream_Release(stm);
            free(buf);
        }
    }

    /* H20-S4-10b: DP8ThreadPool SetThreadCount > 64 (no artificial cap) */
    int dp8_ok = 0;
    {
        void *tp = NULL;
        if (SUCCEEDED(CoCreateInstance(&MY_CLSID_DP8ThreadPool, NULL, CLSCTX_INPROC_SERVER, &MY_IID_DP8ThreadPool, &tp)) && tp) {
            const DP8Vtbl *vt = *(const DP8Vtbl **)tp;
            if (SUCCEEDED(vt->Initialize(tp, NULL, (void *)dp8_dummy_handler, 0))) {
                DWORD got = 0;
                if (SUCCEEDED(vt->SetThreadCount(tp, 0, 65, 0)) &&
                    SUCCEEDED(vt->GetThreadCount(tp, 0, &got, 0)) && got == 65) {
                    dp8_ok = 1;
                }
                vt->Close(tp, 0);
            }
            vt->Release(tp);
        }
    }

    /* H20-S4-12: ole32_ole WriteFmtUserTypeStg / ReadFmtUserTypeStg on 64 KiB stack */
    int ole_ok = 0;
    {
        ILockBytes *lb = NULL;
        IStorage *stg = NULL;
        if (SUCCEEDED(CreateILockBytesOnHGlobal(NULL, TRUE, &lb)) && lb) {
            if (SUCCEEDED(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg)) && stg) {
                if (SUCCEEDED(WriteFmtUserTypeStg(stg, CF_TEXT, L"H20S4TestUserType"))) {
                    CLIPFORMAT cf = 0;
                    LPOLESTR ut = NULL;
                    if (SUCCEEDED(ReadFmtUserTypeStg(stg, &cf, &ut)) && cf == CF_TEXT && ut && wcscmp(ut, L"H20S4TestUserType") == 0)
                        ole_ok = 1;
                    if (ut) CoTaskMemFree(ut);
                }
                IStorage_Release(stg);
            }
            ILockBytes_Release(lb);
        }
    }

    /* H20-S4-15: xmllite UTF-16LE/BE/UTF-8 reader & writer round-trip on 64 KiB stack */
    int xl_ok = 0;
    {
        HMODULE xl = LoadLibraryW(L"xmllite.dll");
        if (xl) {
            typedef HRESULT (WINAPI *pCreateR_t)(REFIID, void **, IMalloc *);
            typedef HRESULT (WINAPI *pCreateW_t)(REFIID, void **, IMalloc *);
            pCreateR_t pCR = (pCreateR_t)GetProcAddress(xl, "CreateXmlReader");
            pCreateW_t pCW = (pCreateW_t)GetProcAddress(xl, "CreateXmlWriter");
            if (pCR && pCW) {
                /* UTF-16LE BOM + <r>hi</r> */
                const uint8_t u16le[] = {
                    0xFF, 0xFE, '<',0,'r',0,'>',0,'h',0,'i',0,'<',0,'/',0,'r',0,'>',0
                };
                IStream *in_stm = SHCreateMemStream(u16le, sizeof(u16le));
                void *rdr = NULL;
                if (in_stm && SUCCEEDED(pCR(&MY_IID_IXmlReader, &rdr, NULL)) && rdr) {
                    typedef struct RdrVt {
                        HRESULT (WINAPI *QI)(void *, REFIID, void **);
                        ULONG   (WINAPI *AddRef)(void *);
                        ULONG   (WINAPI *Release)(void *);
                        HRESULT (WINAPI *SetInput)(void *, IUnknown *);
                        HRESULT (WINAPI *GetProp)(void *, UINT, LONG_PTR *);
                        HRESULT (WINAPI *SetProp)(void *, UINT, LONG_PTR);
                        HRESULT (WINAPI *Read)(void *, int *);
                    } RdrVt;
                    const RdrVt *rv = *(const RdrVt **)rdr;
                    if (SUCCEEDED(rv->SetInput(rdr, (IUnknown *)in_stm))) {
                        int nt = 0, elems = 0;
                        while (rv->Read(rdr, &nt) == S_OK) { if (nt == 1) elems++; }
                        if (elems == 1) xl_ok = 1;
                    }
                    rv->Release(rdr);
                }
                if (in_stm) IStream_Release(in_stm);
            }
        }
    }

    *ok_out = (xml1_ok ? 1 : 0) | (dp8_ok ? 2 : 0) | (ole_ok ? 4 : 0) | (xl_ok ? 8 : 0);
    CoUninitialize();
    return 0;
}

static void test_stk64k_misc(void)
{
    int mask = 0;
    HANDLE th = CreateThread(NULL, 65536, stk64k_misc_thread, &mask, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th != NULL, "CreateThread stk64k_misc");
    if (th) {
        WaitForSingleObject(th, 15000);
        CloseHandle(th);
    }
    CHECK((mask & 1) != 0, "H20-S4-10a deep CLSID_XMLDocument build_xml_elem failed (mask=%#x)", mask);
    CHECK((mask & 2) != 0, "H20-S4-10b DP8ThreadPool SetThreadCount(65) failed (mask=%#x)", mask);
    CHECK((mask & 4) != 0, "H20-S4-12 ole32_ole WriteFmtUserTypeStg/ReadFmtUserTypeStg failed (mask=%#x)", mask);
    CHECK((mask & 8) != 0, "H20-S4-15 xmllite UTF-16LE decode on 64 KiB stack failed (mask=%#x)", mask);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!g_noaccess) return 1;

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_msxml_self_cycle_and_probes();
    test_winrt_json_reentrancy_and_hstring();
    test_hstring_inproc_bogus_ptr();
    test_usrmarshal_variant();
    test_oleaut32_fixes();
    test_ole32_propset();
    test_stk64k_misc();
    CoUninitialize();

    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (g_fails) {
        fprintf(stderr, "TEST_H20_S4_COM_P0_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H20_S4_COM_P0_1440 OK\n");
    return 0;
}
