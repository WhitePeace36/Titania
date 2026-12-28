/*
 * Hunt 23 Recent Diff Slice B+C regression test (test_h23_rec_b_1440), dual-arch:
 *   1. P0-1 src/cryptxml.cpp: CryptXmlDigestReference multi-chunk XML realloc, SEH unwind in
 *      pfnRead/pfnClose, and async TerminateThread while reallocating acc->data (no malloc-lock
 *      deadlock or double-free).
 *   2. P0-4 src/wmi.cpp: ClassObject::PutMethod / snapshot_param_sig normal registration, SEH
 *      unwind in in/out Next() (including VT_UNKNOWN cleanup), and longjmp unwind (no dead stack
 *      address &val in tt_undos).
 *   3. P1-1 src/rasapi32.cpp: RasRegisterEntryChangeNotification re-entrant
 *      RasUnregisterEntryChangeNotification from inside callback (no self-deadlock), plus
 *      handle-slot ABA protection on ctx->h_event (no spurious re-arm or unrelated handle close).
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

#define EXC_CODE 0xE000230Bu
static void raise_it(void) { RaiseException(EXC_CODE, 0, 0, NULL); }

/* ---- Dual-arch SEH helper ---- */
struct seh_node { volatile LONG asked; volatile DWORD code; };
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
static int unwinds(void (*fn)(void *), void *arg)
{
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(fn, arg, &sn);
    return caught == 1 && sn.code == EXC_CODE;
}

/* ============================================================================
 * 1. P0-1: cryptxml.cpp — CryptXmlDigestReference realloc + SEH + TerminateThread
 * ============================================================================ */
typedef struct { DWORD dwCharset; ULONG cbData; BYTE *pbData; } H23_CXML_BLOB;
typedef struct { ULONG cbSize; const WCHAR *wszAlgorithm; H23_CXML_BLOB Encoded; } H23_CXML_ALG;
typedef HRESULT (WINAPI *H23_CXML_READ)(void *, BYTE *, ULONG, ULONG *);
typedef HRESULT (WINAPI *H23_CXML_CLOSE)(void *);
typedef struct { void *pvCallbackState; ULONG cbBufferSize; H23_CXML_READ pfnRead; H23_CXML_CLOSE pfnClose; } H23_CXML_DP;

typedef HRESULT (WINAPI *fn_cxml_open_enc)(const void *, DWORD, const WCHAR *, const void *, ULONG, const void *, void **);
typedef HRESULT (WINAPI *fn_cxml_create_ref)(void *, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, const H23_CXML_ALG *, ULONG, const H23_CXML_ALG *, void **);
typedef HRESULT (WINAPI *fn_cxml_digest_ref)(void *, DWORD, const H23_CXML_DP *);
typedef HRESULT (WINAPI *fn_cxml_close)(void *);

typedef struct {
    const BYTE *data;
    ULONG len;
    ULONG pos;
    int throw_after;
    int throw_on_close;
    int calls;
    int closed;
    HANDLE ev_started;
    int infinite_stream;
} CxmlReadSt;

static HRESULT WINAPI cxml_read_cb(void *st, BYTE *buf, ULONG cb, ULONG *pcbRead)
{
    CxmlReadSt *s = (CxmlReadSt *)st;
    s->calls++;
    if (s->ev_started && s->calls == 4) SetEvent(s->ev_started);
    if (s->throw_after > 0 && s->calls >= s->throw_after) raise_it();
    if (s->infinite_stream) {
        ULONG take = cb > 128 ? 128 : cb;
        memset(buf, 'a', take);
        if (s->calls == 1 && take >= 12) memcpy(buf, "<Data>aaaaaa", 12);
        *pcbRead = take;
        return S_OK;
    }
    ULONG rem = (s->pos < s->len) ? (s->len - s->pos) : 0;
    ULONG take = (cb < rem) ? cb : rem;
    if (take) { memcpy(buf, s->data + s->pos, take); s->pos += take; }
    *pcbRead = take;
    return S_OK;
}

static HRESULT WINAPI cxml_close_cb(void *st)
{
    CxmlReadSt *s = (CxmlReadSt *)st;
    s->closed++;
    if (s->throw_on_close) raise_it();
    return S_OK;
}

typedef struct {
    fn_cxml_digest_ref pDigRef;
    void *hRef;
    H23_CXML_DP dp;
} CxmlCallArg;

static void call_cxml_digest(void *p)
{
    CxmlCallArg *a = (CxmlCallArg *)p;
    a->pDigRef(a->hRef, 0, &a->dp);
}

static DWORD WINAPI cxml_term_worker(void *p)
{
    CxmlCallArg *a = (CxmlCallArg *)p;
    a->pDigRef(a->hRef, 0, &a->dp);
    return 0;
}

static void test_p0_1_cryptxml(void)
{
    HMODULE hm = LoadLibraryW(L"cryptxml.dll");
    CHECK(hm != NULL, "LoadLibrary(cryptxml.dll)");
    if (!hm) return;
    fn_cxml_open_enc pOpenEnc = (fn_cxml_open_enc)(void *)GetProcAddress(hm, "CryptXmlOpenToEncode");
    fn_cxml_create_ref pCrRef = (fn_cxml_create_ref)(void *)GetProcAddress(hm, "CryptXmlCreateReference");
    fn_cxml_digest_ref pDigRef = (fn_cxml_digest_ref)(void *)GetProcAddress(hm, "CryptXmlDigestReference");
    fn_cxml_close pClose = (fn_cxml_close)(void *)GetProcAddress(hm, "CryptXmlClose");
    CHECK(pOpenEnc && pCrRef && pDigRef && pClose, "cryptxml exports");
    if (!pOpenEnc || !pCrRef || !pDigRef || !pClose) { FreeLibrary(hm); return; }

    void *hEnc = NULL, *hRef = NULL;
    CHECK(pOpenEnc(NULL, 0, L"s1", NULL, 0, NULL, &hEnc) == S_OK && hEnc, "CryptXmlOpenToEncode");
    H23_CXML_ALG dalg;
    memset(&dalg, 0, sizeof(dalg));
    dalg.cbSize = sizeof(dalg);
    dalg.wszAlgorithm = L"http://www.w3.org/2001/04/xmlenc#sha256";
    CHECK(pCrRef(hEnc, 0, L"r1", L"#d1", NULL, &dalg, 0, NULL, &hRef) == S_OK && hRef, "CryptXmlCreateReference #d1");

    /* Build ~12 KiB XML payload so 64-byte reads force multiple acc->data reallocs */
    size_t xml_cap = 12352;
    BYTE *xml = (BYTE *)malloc(xml_cap);
    CHECK(xml != NULL, "alloc xml payload");
    if (!xml) { pClose(hEnc); FreeLibrary(hm); return; }
    memcpy(xml, "<Data Id=\"d1\">", 14);
    memset(xml + 14, 'x', 12288);
    memcpy(xml + 14 + 12288, "</Data>", 7);
    ULONG xml_len = 14 + 12288 + 7;

    /* 1a. Normal multi-realloc XML digest */
    CxmlReadSt rs;
    memset(&rs, 0, sizeof(rs));
    rs.data = xml; rs.len = xml_len;
    H23_CXML_DP dp = { &rs, 64, cxml_read_cb, cxml_close_cb };
    HRESULT hr = pDigRef(hRef, 0, &dp);
    CHECK(hr == S_OK && rs.closed == 1 && rs.calls > 100,
          "CryptXmlDigestReference multi-realloc hr=0x%08lx closed=%d calls=%d", (unsigned long)hr, rs.closed, rs.calls);

    /* 1b. SEH unwind mid-stream after multiple reallocs and in pfnClose */
    for (int i = 0; i < 16; i++) {
        CxmlReadSt s_r;
        memset(&s_r, 0, sizeof(s_r));
        s_r.data = xml; s_r.len = xml_len; s_r.throw_after = 140; /* > 8 KiB -> 2+ reallocs */
        CxmlCallArg arg = { pDigRef, hRef, { &s_r, 64, cxml_read_cb, cxml_close_cb } };
        CHECK(unwinds(call_cxml_digest, &arg), "CryptXmlDigestReference SEH in pfnRead iter=%d", i);
    }
    {
        CxmlReadSt s_c;
        memset(&s_c, 0, sizeof(s_c));
        s_c.data = xml; s_c.len = xml_len; s_c.throw_on_close = 1;
        CxmlCallArg arg = { pDigRef, hRef, { &s_c, 256, cxml_read_cb, cxml_close_cb } };
        CHECK(unwinds(call_cxml_digest, &arg) && s_c.closed == 1, "CryptXmlDigestReference SEH in pfnClose");
    }

    /* 1c. Async TerminateThread while streaming & reallocating acc->data */
    for (int i = 0; i < 16; i++) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CxmlReadSt ts;
        memset(&ts, 0, sizeof(ts));
        ts.ev_started = ev;
        ts.infinite_stream = 1;
        CxmlCallArg arg = { pDigRef, hRef, { &ts, 128, cxml_read_cb, cxml_close_cb } };
        HANDLE th = CreateThread(NULL, 0, cxml_term_worker, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread cxml_term_worker iter=%d", i);
        if (th) {
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "cxml_term_worker started iter=%d", i);
            if (i & 1) Sleep(1); /* vary timing across realloc cycles */
            CHECK(TerminateThread(th, 0), "TerminateThread cxml_term_worker iter=%d", i);
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "WaitForSingleObject after TerminateThread iter=%d", i);
            CloseHandle(th);
        }
        CloseHandle(ev);
    }

    /* 1d. Post-stress sanity: CryptXmlDigestReference still succeeds cleanly */
    memset(&rs, 0, sizeof(rs));
    rs.data = xml; rs.len = xml_len;
    hr = pDigRef(hRef, 0, &dp);
    CHECK(hr == S_OK && rs.closed == 1, "CryptXmlDigestReference post-stress hr=0x%08lx", (unsigned long)hr);

    free(xml);
    CHECK(pClose(hEnc) == S_OK, "CryptXmlClose");
    FreeLibrary(hm);
}

/* ============================================================================
 * 2. P0-4: wmi.cpp — PutMethod / snapshot_param_sig stack-UAF / SEH / longjmp
 * ============================================================================ */
static const CLSID CLSID_WbemLocator_H23 = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const IID   IID_IWbemLocator_H23  = { 0xdc12a687, 0x737f, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
#define VSLOT(obj, idx, fn_t) ((fn_t)((*(void ***)(obj))[(idx)]))
#define WBEM_S_NO_MORE_DATA_H23  ((HRESULT)0x00040005u)
#define WBEM_E_NOT_FOUND_H23     ((HRESULT)0x80041002u)

typedef struct {
    void **vtbl;
    volatile LONG refs;
    volatile LONG *release_counter;
} TrackedUnk;

static HRESULT WINAPI tu_qi(void *self, const IID *iid, void **out) { (void)self; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI tu_addref(void *self) { return (ULONG)InterlockedIncrement(&((TrackedUnk *)self)->refs); }
static ULONG   WINAPI tu_release(void *self)
{
    TrackedUnk *u = (TrackedUnk *)self;
    LONG r = InterlockedDecrement(&u->refs);
    if (r == 0 && u->release_counter) InterlockedIncrement(u->release_counter);
    return (ULONG)r;
}
static void *g_tu_vtbl[3] = { (void *)tu_qi, (void *)tu_addref, (void *)tu_release };

typedef struct {
    void **vtbl;
    LONG refs;
    int idx;
    int mode; /* 0=normal(3 props), 1=SEH on 3rd Next after writing BSTR+VT_UNKNOWN, 2=SEH on 1st Next, 3=longjmp on 2nd Next */
    TrackedUnk *unk;
    jmp_buf *lj_buf;
    int begin_calls;
    int next_calls;
    int end_calls;
} FakeSigObj;

static HRESULT WINAPI fs_qi(void *s, const IID *iid, void **out) { (void)s; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI fs_addref(void *s) { return (ULONG)++((FakeSigObj *)s)->refs; }
static ULONG   WINAPI fs_release(void *s) { return (ULONG)--((FakeSigObj *)s)->refs; }
static HRESULT WINAPI fs_notimpl(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fs_begin(void *s, LONG flags)
{
    (void)flags;
    FakeSigObj *o = (FakeSigObj *)s;
    o->begin_calls++;
    o->idx = 0;
    return S_OK;
}
static HRESULT WINAPI fs_next(void *s, LONG flags, BSTR *pName, VARIANT *pVal, LONG *pType, LONG *pFlavor)
{
    (void)flags; (void)pFlavor;
    FakeSigObj *o = (FakeSigObj *)s;
    o->next_calls++;
    if (o->mode == 2) raise_it();
    if (o->mode == 3 && o->idx == 1 && o->lj_buf) {
        if (pName) *pName = SysAllocString(L"LJProp");
        if (pVal && o->unk) {
            tu_addref(o->unk);
            pVal->vt = VT_UNKNOWN;
            pVal->punkVal = (IUnknown *)o->unk;
        }
        longjmp(*o->lj_buf, 1);
    }
    if (o->mode == 1 && o->idx == 2) {
        if (pName) *pName = SysAllocString(L"ThrowProp");
        if (pVal && o->unk) {
            tu_addref(o->unk);
            pVal->vt = VT_UNKNOWN;
            pVal->punkVal = (IUnknown *)o->unk;
        }
        raise_it();
    }
    if (o->idx >= 3) return WBEM_S_NO_MORE_DATA_H23;
    static const WCHAR *kNames[3] = { L"ArgAlpha", L"ArgBeta", L"ArgGamma" };
    static const LONG kTypes[3] = { 8 /* CIM_STRING */, 19 /* CIM_UINT32 */, 11 /* CIM_BOOLEAN */ };
    if (pName) *pName = SysAllocString(kNames[o->idx]);
    if (pType) *pType = kTypes[o->idx];
    if (pVal) {
        if (o->idx == 0) {
            pVal->vt = VT_BSTR;
            pVal->bstrVal = SysAllocString(L"hello_val");
        } else if (o->idx == 1 && o->unk) {
            tu_addref(o->unk);
            pVal->vt = VT_UNKNOWN;
            pVal->punkVal = (IUnknown *)o->unk;
        } else {
            pVal->vt = VT_I4;
            pVal->lVal = 42;
        }
    }
    o->idx++;
    return S_OK;
}
static HRESULT WINAPI fs_end(void *s)
{
    ((FakeSigObj *)s)->end_calls++;
    return S_OK;
}

static void *g_fs_vtbl[12] = {
    (void *)fs_qi, (void *)fs_addref, (void *)fs_release,
    (void *)fs_notimpl, (void *)fs_notimpl, (void *)fs_notimpl, (void *)fs_notimpl, (void *)fs_notimpl,
    (void *)fs_begin, (void *)fs_next, (void *)fs_end, (void *)fs_notimpl
};

typedef struct {
    void *cls;
    LPCWSTR name;
    void *in_sig;
    void *out_sig;
} WmiPutArg;

static void call_wmi_putmethod(void *p)
{
    WmiPutArg *a = (WmiPutArg *)p;
    VSLOT(a->cls, 20, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void *, void *))(a->cls, a->name, 0, a->in_sig, a->out_sig);
}

static __attribute__((noinline)) void run_wmi_longjmp_in_subframe(void *cls, FakeSigObj *sig, jmp_buf *jb)
{
    sig->lj_buf = jb;
    VSLOT(cls, 20, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void *, void *))(cls, L"H23LJMethod", 0, sig, NULL);
}

static __attribute__((noinline)) void clobber_stack_frame(void)
{
    volatile unsigned char junk[2048];
    for (size_t i = 0; i < sizeof(junk); i++) junk[i] = 0xCC;
}

static void test_p0_4_wmi_putmethod(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    void *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator_H23, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_H23, &loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreate WbemLocator hr=0x%08lx", (unsigned long)hr);
    if (!loc) { CoUninitialize(); return; }

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    void *svc = NULL;
    hr = VSLOT(loc, 3, HRESULT (WINAPI *)(void *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, void **))(
        loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc != NULL, "ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (!svc) { ((IUnknown *)loc)->lpVtbl->Release((IUnknown *)loc); CoUninitialize(); return; }

    BSTR bcls = SysAllocString(L"Win32_Process");
    void *cls = NULL;
    hr = VSLOT(svc, 6, HRESULT (WINAPI *)(void *, BSTR, LONG, void *, void **, void **))(svc, bcls, 0, NULL, &cls, NULL);
    SysFreeString(bcls);
    CHECK(hr == S_OK && cls != NULL, "GetObject(Win32_Process) hr=0x%08lx", (unsigned long)hr);
    if (cls) {
        /* 2a. Normal PutMethod with custom in & out signatures + VT_UNKNOWN release check */
        volatile LONG rel_cnt = 0;
        TrackedUnk tu_in  = { g_tu_vtbl, 1, &rel_cnt };
        TrackedUnk tu_out = { g_tu_vtbl, 1, &rel_cnt };
        FakeSigObj in_ok  = { g_fs_vtbl, 1, 0, 0, &tu_in,  NULL, 0, 0, 0 };
        FakeSigObj out_ok = { g_fs_vtbl, 1, 0, 0, &tu_out, NULL, 0, 0, 0 };
        hr = VSLOT(cls, 20, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void *, void *))(cls, L"H23NormMethod", 0, &in_ok, &out_ok);
        CHECK(hr == S_OK && in_ok.end_calls == 1 && out_ok.end_calls == 1,
              "PutMethod normal hr=0x%08lx end=%d/%d", (unsigned long)hr, in_ok.end_calls, out_ok.end_calls);
        CHECK(tu_in.refs == 1 && tu_out.refs == 1, "PutMethod normal released VT_UNKNOWN refs=%ld/%ld",
              (long)tu_in.refs, (long)tu_out.refs);

        void *got_in = NULL, *got_out = NULL;
        hr = VSLOT(cls, 19, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void **, void **))(cls, L"H23NormMethod", 0, &got_in, &got_out);
        CHECK(hr == S_OK && got_in != NULL && got_out != NULL, "GetMethod(H23NormMethod) hr=0x%08lx", (unsigned long)hr);
        if (got_in) {
            VARIANT v; VariantInit(&v); LONG cim = 0;
            hr = VSLOT(got_in, 4, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, VARIANT *, LONG *, LONG *))(
                got_in, L"ArgBeta", 0, &v, &cim, NULL);
            CHECK(hr == S_OK && cim == 19, "GetMethod in ArgBeta hr=0x%08lx cim=%ld", (unsigned long)hr, (long)cim);
            VariantClear(&v);
            ((IUnknown *)got_in)->lpVtbl->Release((IUnknown *)got_in);
        }
        if (got_out) {
            VARIANT v; VariantInit(&v); LONG cim = 0;
            hr = VSLOT(got_out, 4, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, VARIANT *, LONG *, LONG *))(
                got_out, L"ArgGamma", 0, &v, &cim, NULL);
            CHECK(hr == S_OK && cim == 11, "GetMethod out ArgGamma hr=0x%08lx cim=%ld", (unsigned long)hr, (long)cim);
            VariantClear(&v);
            ((IUnknown *)got_out)->lpVtbl->Release((IUnknown *)got_out);
        }

        /* 2b. SEH unwind inside in->Next after writing BSTR + VT_UNKNOWN (must clean up and not commit) */
        for (int i = 0; i < 8; i++) {
            TrackedUnk tu_th = { g_tu_vtbl, 1, &rel_cnt };
            FakeSigObj in_th = { g_fs_vtbl, 1, 0, 1, &tu_th, NULL, 0, 0, 0 };
            WmiPutArg pa = { cls, L"H23ThrowIn", &in_th, NULL };
            CHECK(unwinds(call_wmi_putmethod, &pa), "PutMethod SEH in in->Next iter=%d", i);
            CHECK(tu_th.refs == 1, "PutMethod SEH cleaned up VT_UNKNOWN refs=%ld iter=%d", (long)tu_th.refs, i);
        }
        CHECK(VSLOT(cls, 19, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void **, void **))(cls, L"H23ThrowIn", 0, NULL, NULL) == WBEM_E_NOT_FOUND_H23,
              "Throwing PutMethod(in) must not commit");

        /* 2c. SEH unwind inside out->Next after in succeeded (must free mname + in_props) */
        {
            TrackedUnk tu1 = { g_tu_vtbl, 1, &rel_cnt };
            FakeSigObj in_ok2  = { g_fs_vtbl, 1, 0, 0, &tu1, NULL, 0, 0, 0 };
            FakeSigObj out_th  = { g_fs_vtbl, 1, 0, 2, NULL, NULL, 0, 0, 0 };
            WmiPutArg pa = { cls, L"H23ThrowOut", &in_ok2, &out_th };
            CHECK(unwinds(call_wmi_putmethod, &pa), "PutMethod SEH in out->Next");
            CHECK(tu1.refs == 1, "PutMethod SEH(out) cleaned up in VT_UNKNOWN refs=%ld", (long)tu1.refs);
            CHECK(VSLOT(cls, 19, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void **, void **))(cls, L"H23ThrowOut", 0, NULL, NULL) == WBEM_E_NOT_FOUND_H23,
                  "Throwing PutMethod(out) must not commit");
        }

        /* 2d. longjmp out of Next() + stack clobber + subsequent PutMethod (P0-4 stack-pointer UAF regression) */
        {
            TrackedUnk tu_lj = { g_tu_vtbl, 1, &rel_cnt };
            FakeSigObj in_lj = { g_fs_vtbl, 1, 0, 3, &tu_lj, NULL, 0, 0, 0 };
            jmp_buf jb;
            volatile int jumped = 0;
            if (!setjmp(jb)) {
                run_wmi_longjmp_in_subframe(cls, &in_lj, &jb);
            } else {
                jumped = 1;
            }
            CHECK(jumped == 1, "PutMethod longjmp escaped cleanly");
            clobber_stack_frame();
            /* Trigger tt_undo_left / CallRefs drain with another PutMethod after clobbering dead stack */
            FakeSigObj in_after = { g_fs_vtbl, 1, 0, 0, &tu_in, NULL, 0, 0, 0 };
            hr = VSLOT(cls, 20, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void *, void *))(cls, L"H23AfterLJ", 0, &in_after, NULL);
            CHECK(hr == S_OK, "PutMethod after longjmp+stack-clobber hr=0x%08lx", (unsigned long)hr);
            CHECK(tu_lj.refs == 1, "PutMethod longjmp cleaned up VT_UNKNOWN refs=%ld", (long)tu_lj.refs);
        }

        ((IUnknown *)cls)->lpVtbl->Release((IUnknown *)cls);
    }

    ((IUnknown *)svc)->lpVtbl->Release((IUnknown *)svc);
    ((IUnknown *)loc)->lpVtbl->Release((IUnknown *)loc);
    CoUninitialize();
}

/* ============================================================================
 * 3. P1-1: rasapi32.cpp — re-entrant unregister from callback + handle-slot ABA
 * ============================================================================ */
#pragma pack(push, 4)
typedef struct {
    DWORD dwSize;
    DWORD dwfOptions;
    DWORD dwCountryID;
    DWORD dwCountryCode;
    WCHAR szAreaCode[11];
    WCHAR szLocalPhoneNumber[129];
    DWORD dwAlternateOffset;
    BYTE  ipaddr[4];
    BYTE  ipaddrDns[4];
    BYTE  ipaddrDnsAlt[4];
    BYTE  ipaddrWins[4];
    BYTE  ipaddrWinsAlt[4];
    DWORD dwFrameSize;
    DWORD dwfNetProtocols;
    DWORD dwFramingProtocol;
    WCHAR szScript[MAX_PATH];
    WCHAR szAutodialDll[MAX_PATH];
    WCHAR szAutodialFunc[MAX_PATH];
    WCHAR szDeviceType[17];
    WCHAR szDeviceName[129];
    WCHAR szX25PadType[33];
    WCHAR szX25Address[201];
    WCHAR szX25Facilities[201];
    WCHAR szX25UserData[201];
    DWORD dwChannels;
    DWORD dwReserved1;
    DWORD dwReserved2;
} RASENTRYW_V4_;
#pragma pack(pop)

typedef DWORD (WINAPI *fn_ras_set_props)(const WCHAR *, const WCHAR *, RASENTRYW_V4_ *, DWORD, LPBYTE, DWORD);
typedef DWORD (WINAPI *fn_ras_reg_notif)(const WCHAR *, const WCHAR *, DWORD, void *, void *, HANDLE *);
typedef DWORD (WINAPI *fn_ras_unreg_notif)(HANDLE);

typedef struct {
    fn_ras_unreg_notif pUnreg;
    HANDLE hNotif;
    HANDLE evDone;
    volatile LONG calls;
    volatile DWORD unreg_rc;
} RasReentCtx;

static void WINAPI ras_reent_cb(void *pv)
{
    RasReentCtx *c = (RasReentCtx *)pv;
    InterlockedIncrement(&c->calls);
    c->unreg_rc = c->pUnreg(c->hNotif);
    SetEvent(c->evDone);
}

typedef struct {
    HANDLE evFired;
    volatile LONG calls;
} RasCountCtx;

static void WINAPI ras_count_cb(void *pv)
{
    RasCountCtx *c = (RasCountCtx *)pv;
    InterlockedIncrement(&c->calls);
    SetEvent(c->evFired);
}

static void test_p1_1_rasapi32(void)
{
    HMODULE hr = LoadLibraryW(L"rasapi32.dll");
    CHECK(hr != NULL, "LoadLibraryW(rasapi32.dll)");
    if (!hr) return;
    fn_ras_set_props pSet = (fn_ras_set_props)(void *)GetProcAddress(hr, "RasSetEntryPropertiesW");
    fn_ras_reg_notif pReg = (fn_ras_reg_notif)(void *)GetProcAddress(hr, "RasRegisterEntryChangeNotification");
    fn_ras_unreg_notif pUnreg = (fn_ras_unreg_notif)(void *)GetProcAddress(hr, "RasUnregisterEntryChangeNotification");
    CHECK(pSet && pReg && pUnreg, "rasapi32 exports");
    if (!pSet || !pReg || !pUnreg) { FreeLibrary(hr); return; }

    WCHAR tdir[MAX_PATH], pbk[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    _snwprintf(pbk, MAX_PATH, L"%ls\\h23_rec_b_%lu.pbk", tdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(pbk);

    RASENTRYW_V4_ e;
    memset(&e, 0, sizeof(e));
    e.dwSize = sizeof(e);
    wcscpy(e.szLocalPhoneNumber, L"5550001");
    wcscpy(e.szDeviceType, L"vpn");
    wcscpy(e.szDeviceName, L"WAN Miniport (IKEv2)");
    CHECK(pSet(pbk, L"Entry0", &e, sizeof(e), NULL, 0) == 0, "seed phonebook");

    /* 3a. Re-entrant RasUnregisterEntryChangeNotification called FROM INSIDE callback (5 rounds) */
    for (int i = 0; i < 5; i++) {
        RasReentCtx rctx;
        memset(&rctx, 0, sizeof(rctx));
        rctx.pUnreg = pUnreg;
        rctx.evDone = CreateEventW(NULL, TRUE, FALSE, NULL);
        rctx.unreg_rc = 0xFFFFFFFFu;
        CHECK(pReg(pbk, NULL, 0, (void *)ras_reent_cb, &rctx, &rctx.hNotif) == 0 && rctx.hNotif != NULL,
              "RasRegisterEntryChangeNotification reent round=%d", i);
        _snwprintf(e.szLocalPhoneNumber, 32, L"55510%02d", i);
        CHECK(pSet(pbk, L"Entry0", &e, sizeof(e), NULL, 0) == 0, "trigger reent change round=%d", i);
        CHECK(WaitForSingleObject(rctx.evDone, 3000) == WAIT_OBJECT_0,
              "re-entrant unregister callback completed without self-deadlock round=%d", i);
        CHECK(rctx.calls == 1 && rctx.unreg_rc == 0,
              "re-entrant unregister calls=%ld rc=%lu round=%d", (long)rctx.calls, (unsigned long)rctx.unreg_rc, i);
        /* Already unregistered inside callback -> second unregister must return ERROR_INVALID_HANDLE */
        DWORD rc2 = pUnreg(rctx.hNotif);
        CHECK(rc2 == ERROR_INVALID_HANDLE, "double unregister after re-entrant rc=%lu (want 6)", (unsigned long)rc2);
        CloseHandle(rctx.evDone);
    }

    /* 3b. Handle-slot ABA protection on ctx->h_event (both re-arm check and tt_handle_close_if).
     * Drain the handle stripe's FIFO quarantine ring down to <=64 so allocations advance monotonically
     * with fixed stride S, then ctx->h_event is deterministically drain[n-1] + S. */
    int aba_verified = 0;
    {
        HANDLE drain[512];
        int nd = 0;
        uintptr_t stride = 0;
        while (nd < 512) {
            drain[nd++] = CreateEventW(NULL, TRUE, FALSE, NULL);
            if (nd >= 72) {
                uintptr_t a = (uintptr_t)drain[nd - 3];
                uintptr_t b = (uintptr_t)drain[nd - 2];
                uintptr_t c = (uintptr_t)drain[nd - 1];
                if (b > a && c > b && (b - a) == (c - b) && (b - a) <= 256) {
                    stride = b - a;
                    break;
                }
            }
        }
        RasCountCtx cctx;
        cctx.evFired = CreateEventW(NULL, TRUE, FALSE, NULL);
        cctx.calls = 0;
        HANDLE hNotif = NULL;
        DWORD rreg = pReg(pbk, NULL, 0, (void *)ras_count_cb, &cctx, &hNotif);
        CHECK(rreg == 0 && hNotif != NULL, "RasRegisterEntryChangeNotification ABA");

        /* cctx.evFired took drain[nd-1]+stride, so pReg's CreateEventW took cctx.evFired+stride */
        HANDLE hEvSlot = stride ? (HANDLE)((uintptr_t)cctx.evFired + stride) : NULL;
        if (hEvSlot && WaitForSingleObject(hEvSlot, 0) == WAIT_TIMEOUT) {
            CHECK(CloseHandle(hEvSlot), "CloseHandle(hEvSlot) ABA");
            /* Push >=70 more closed slots onto the same stripe so FIFO reuse (>64) activates */
            int closed_n = nd < 72 ? nd : 72;
            for (int i = 0; i < closed_n; i++) { CloseHandle(drain[i]); drain[i] = NULL; }
            HANDLE hGuard = NULL;
            for (int i = 0; i < 256; i++) {
                HANDLE h = CreateEventW(NULL, TRUE, TRUE, NULL);
                if (h == hEvSlot) { hGuard = h; break; }
                if (h) CloseHandle(h);
            }
            if (hGuard == hEvSlot) {
                aba_verified = 1;
                /* Trigger change: ev_obj fires callback once; ras_notif_tp_cb must NOT re-arm on signaled hGuard! */
                _snwprintf(e.szLocalPhoneNumber, 32, L"5552099");
                CHECK(pSet(pbk, L"Entry0", &e, sizeof(e), NULL, 0) == 0, "trigger ABA change");
                CHECK(WaitForSingleObject(cctx.evFired, 3000) == WAIT_OBJECT_0, "ABA callback fired");
                Sleep(60);
                CHECK(cctx.calls == 1, "ABA must not re-arm signaled hGuard (calls=%ld)", (long)cctx.calls);

                /* Unregister must use tt_handle_close_if and leave unrelated hGuard intact and signaled! */
                CHECK(pUnreg(hNotif) == 0, "RasUnregisterEntryChangeNotification ABA");
                CHECK(WaitForSingleObject(hGuard, 0) == WAIT_OBJECT_0, "hGuard survived unregister (no handle-slot ABA close)");
                CHECK(CloseHandle(hGuard), "CloseHandle(hGuard) succeeded");
                hNotif = NULL;
            }
        }
        if (hNotif) pUnreg(hNotif);
        CloseHandle(cctx.evFired);
        for (int i = 0; i < nd; i++) if (drain[i]) CloseHandle(drain[i]);
    }
    CHECK(aba_verified == 1, "handle-slot ABA test exercised ctx->h_event slot reuse");

    DeleteFileW(pbk);
    FreeLibrary(hr);
}

int main(void)
{
    test_p0_1_cryptxml();
    test_p0_4_wmi_putmethod();
    test_p1_1_rasapi32();
    if (g_fails) {
        fprintf(stderr, "TEST_H23_REC_B_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H23_REC_B_1440 OK\n");
    return 0;
}
