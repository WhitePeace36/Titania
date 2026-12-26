/*
 * Regression tests for Push 128 Web/UI/Services batch:
 *   - shcore_ext.cpp:   SIB-H16CB-11 (5 Completed*Op::{put_Progress,put_Completed} SelfPin before retain + get_* poke)
 *   - services.cpp:     H16O-10 (RegisterServiceCtrlHandler* tt_code_callable NX rejection) + SIB-H16IO-11 (watch/close exit)
 *   - uiautomation.cpp: SIB-H16CB-17 (4 UIA COM getters SelfPin + SEH unwind) + SIB-H16CB-29 (ComCacheRequest SEH unwind)
 *                       + SIB-H16CB2-9 (UiaAddEvent + pre-call dispatch + provider callback tt_code_callable)
 *   - msctf.cpp:        H16K-8 (5 residual CtfSelfPin UAFs + SetSelection pSelection snapshot)
 *                       + SIB-H16CB-19/29 (PropertyImpl SelfPin + PropVarRef SEH unwind)
 *                       + SIB-H16CB2-20 (RangeBackup::Restore & Serialize guest-heap staging)
 *   - urlmon.cpp:       SIB-H16P-2 (CreateIUriBuilder AppCall + 27-slot probe + poke)
 *                       + SIB-H16CB2-16 (guest-heap staging across PersistStream, ProtocolInfo, MediaTypeClass, BindToStorage)
 *                       + SIB-H16IO-23 (combine_uris_impl, CoInternetParseUrl, CreateURLMonikerEx2 post-AppCall poke)
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <urlmon.h>
#include <msctf.h>
#include <textstor.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define TEST_EXC 0xE0001440u

/* ---- Portable SEH wrapper (x64 & i386 mingw-gcc) ---- */
struct seh_node { volatile DWORD code; };

#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = (void *)seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static int is_guest_heap_ptr(const void *p)
{
    if (!p) return 0;
#ifndef __x86_64__
    if ((uintptr_t)p > 0x7FFEFFFFu) return 0;
#endif
    return HeapValidate(GetProcessHeap(), 0, p) != 0;
}

static ULONG probe_com_refcount(IUnknown *u)
{
    ULONG r = IUnknown_AddRef(u);
    IUnknown_Release(u);
    return r - 1;
}

/* =========================================================================
 * 1. shcore_ext.cpp — SIB-H16CB-11 (5 Completed*Op SelfPin before retain)
 * ========================================================================= */
static const GUID kIID_IRandomAccessStream = { 0x905a0fe1,0xbc53,0x11df,{0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda} };
static const GUID kIID_IInputStream        = { 0x905a0fe2,0xbc53,0x11df,{0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda} };
static const GUID kIID_IOutputStream       = { 0x905a0fe6,0xbc53,0x11df,{0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda} };
static const GUID kIID_IBuffer             = { 0x905a0fe0,0xbc53,0x11df,{0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda} };
static const GUID kIID_IBufferByteAccess   = { 0x905a0fef,0xbc53,0x11df,{0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda} };

typedef struct MockBuf MockBuf;
struct MockBuf {
    void **vtbl;
    void **bba_vtbl;
    LONG ref;
    BYTE data[64];
    uint32_t len;
};

static HRESULT WINAPI mb_qi(void *self, REFIID iid, void **out)
{
    MockBuf *b = (MockBuf *)self;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_IBuffer)) {
        InterlockedIncrement(&b->ref); *out = b; return S_OK;
    }
    if (IsEqualIID(iid, &kIID_IBufferByteAccess)) {
        InterlockedIncrement(&b->ref); *out = &b->bba_vtbl; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mb_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockBuf *)self)->ref); }
static ULONG WINAPI mb_release(void *self) { return (ULONG)InterlockedDecrement(&((MockBuf *)self)->ref); }
static HRESULT WINAPI mb_getiids(void *s, ULONG *c, GUID **g) { (void)s; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI mb_getrcn(void *s, void **n) { (void)s; if (n) *n = NULL; return S_OK; }
static HRESULT WINAPI mb_gettl(void *s, int *l) { (void)s; if (l) *l = 0; return S_OK; }
static HRESULT WINAPI mb_cap(void *s, uint32_t *v) { (void)s; *v = 64; return S_OK; }
static HRESULT WINAPI mb_len(void *s, uint32_t *v) { *v = ((MockBuf *)s)->len; return S_OK; }
static HRESULT WINAPI mb_putlen(void *s, uint32_t v) { ((MockBuf *)s)->len = v; return S_OK; }

static HRESULT WINAPI bba_qi(void *self, REFIID iid, void **out)
{
    MockBuf *b = (MockBuf *)((char *)self - offsetof(MockBuf, bba_vtbl));
    return mb_qi(b, iid, out);
}
static ULONG WINAPI bba_addref(void *self) { MockBuf *b = (MockBuf *)((char *)self - offsetof(MockBuf, bba_vtbl)); return mb_addref(b); }
static ULONG WINAPI bba_release(void *self) { MockBuf *b = (MockBuf *)((char *)self - offsetof(MockBuf, bba_vtbl)); return mb_release(b); }
static HRESULT WINAPI bba_buf(void *self, BYTE **out) { MockBuf *b = (MockBuf *)((char *)self - offsetof(MockBuf, bba_vtbl)); *out = b->data; return S_OK; }

static void *g_mb_vtbl[] = { (void*)mb_qi, (void*)mb_addref, (void*)mb_release, (void*)mb_getiids, (void*)mb_getrcn, (void*)mb_gettl, (void*)mb_cap, (void*)mb_len, (void*)mb_putlen };
static void *g_bba_vtbl[] = { (void*)bba_qi, (void*)bba_addref, (void*)bba_release, (void*)bba_buf };

typedef struct {
    void **vtbl;
    LONG ref;
    IUnknown *target_op;
    ULONG observed_rc;
    int drop_last_ref;
    int invoked;
    void *unmap_ptr;
} PinProbeHandler;

static HRESULT WINAPI pph_qi(void *self, REFIID iid, void **out)
{
    PinProbeHandler *h = (PinProbeHandler *)self;
    (void)iid;
    InterlockedIncrement(&h->ref);
    *out = h;
    return S_OK;
}
static ULONG WINAPI pph_addref(void *self)
{
    PinProbeHandler *h = (PinProbeHandler *)self;
    if (h->target_op && h->observed_rc == 0) {
        h->observed_rc = probe_com_refcount(h->target_op);
        if (h->drop_last_ref && h->observed_rc >= 2) {
            IUnknown_Release(h->target_op);
            h->target_op = NULL;
        }
    }
    if (h->unmap_ptr) {
        VirtualFree(h->unmap_ptr, 0, MEM_RELEASE);
        h->unmap_ptr = NULL;
    }
    return (ULONG)InterlockedIncrement(&h->ref);
}
static ULONG WINAPI pph_release(void *self) { return (ULONG)InterlockedDecrement(&((PinProbeHandler *)self)->ref); }
static HRESULT WINAPI pph_invoke(void *self, void *info, int st)
{
    PinProbeHandler *h = (PinProbeHandler *)self;
    (void)info; (void)st;
    h->invoked++;
    return S_OK;
}
static void *g_pph_vtbl[] = { (void*)pph_qi, (void*)pph_addref, (void*)pph_release, (void*)pph_invoke };

static void test_shcore_selfpin(void)
{
    HMODULE hSh = LoadLibraryA("shcore.dll");
    HMODULE hOle = LoadLibraryA("ole32.dll");
    typedef HRESULT (WINAPI *fn_cras)(IStream *, int, REFIID, void **);
    typedef HRESULT (WINAPI *fn_csog)(HGLOBAL, BOOL, IStream **);
    fn_cras pCRAS = hSh ? (fn_cras)GetProcAddress(hSh, "CreateRandomAccessStreamOverStream") : NULL;
    fn_csog pCSOG = hOle ? (fn_csog)GetProcAddress(hOle, "CreateStreamOnHGlobal") : NULL;
    CHECK(pCRAS && pCSOG, "shcore/ole32 exports loaded");
    if (!pCRAS || !pCSOG) return;

    IStream *stm = NULL;
    CHECK(SUCCEEDED(pCSOG(NULL, TRUE, &stm)) && stm, "CreateStreamOnHGlobal");
    if (!stm) return;

    IUnknown *ras = NULL;
    CHECK(SUCCEEDED(pCRAS(stm, 1, &kIID_IRandomAccessStream, (void **)&ras)) && ras, "CreateRandomAccessStreamOverStream");
    IStream_Release(stm);
    if (!ras) return;

    void **in_s = NULL, **out_s = NULL;
    CHECK(SUCCEEDED(IUnknown_QueryInterface(ras, &kIID_IInputStream, (void **)&in_s)) && in_s, "QI IInputStream");
    CHECK(SUCCEEDED(IUnknown_QueryInterface(ras, &kIID_IOutputStream, (void **)&out_s)) && out_s, "QI IOutputStream");
    IUnknown_Release(ras);
    if (!in_s || !out_s) return;

    MockBuf mb = { g_mb_vtbl, g_bba_vtbl, 1, "abcd", 4 };

    /* 1. CompletedBoolOp::put_Completed (FlushAsync) */
    typedef HRESULT (WINAPI *fn_flush)(void *, void **);
    typedef HRESULT (WINAPI *fn_put_cb)(void *, void *);
    typedef HRESULT (WINAPI *fn_get_cb)(void *, void **);
    void **op_bool = NULL;
    CHECK(SUCCEEDED(((fn_flush)(*(void ***)out_s)[7])(out_s, (void **)&op_bool)) && op_bool, "FlushAsync");
    if (op_bool) {
        PinProbeHandler h = { g_pph_vtbl, 1, (IUnknown *)op_bool, 0, 1, 0, NULL };
        HRESULT hr = ((fn_put_cb)(*(void ***)op_bool)[6])(op_bool, &h);
        CHECK(hr == S_OK, "CompletedBoolOp::put_Completed hr=0x%lx", (unsigned long)hr);
        CHECK(h.observed_rc >= 2, "SIB-H16CB-11 CompletedBoolOp::put_Completed pinned this (rc=%lu)", (unsigned long)h.observed_rc);
        CHECK(h.invoked == 1, "CompletedBoolOp::put_Completed invoked handler");
        if (h.target_op) IUnknown_Release(h.target_op);
    }

    /* 2-3. CompletedBufOp::put_Progress & put_Completed (ReadAsync) */
    typedef HRESULT (WINAPI *fn_read_async)(void *, void *, uint32_t, uint32_t, void **);
    void **op_buf = NULL;
    CHECK(SUCCEEDED(((fn_read_async)(*(void ***)in_s)[6])(in_s, &mb, 4, 0, (void **)&op_buf)) && op_buf, "ReadAsync");
    if (op_buf) {
        PinProbeHandler hp = { g_pph_vtbl, 1, (IUnknown *)op_buf, 0, 0, 0, NULL };
        HRESULT hr = ((fn_put_cb)(*(void ***)op_buf)[6])(op_buf, &hp);
        CHECK(hr == S_OK, "CompletedBufOp::put_Progress hr=0x%lx", (unsigned long)hr);
        CHECK(hp.observed_rc >= 2, "SIB-H16CB-11 CompletedBufOp::put_Progress pinned this (rc=%lu)", (unsigned long)hp.observed_rc);

        /* Also verify get_Progress handles unmapped out-ptr after AddRef without crash/leak */
        void **unmap_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        hp.unmap_ptr = unmap_page;
        LONG ref_before = hp.ref;
        hr = ((fn_get_cb)(*(void ***)op_buf)[7])(op_buf, unmap_page);
        CHECK(hr == E_POINTER && hp.ref == ref_before, "CompletedBufOp::get_Progress poke fail rollback (hr=0x%lx ref=%ld/%ld)", (unsigned long)hr, (long)hp.ref, (long)ref_before);

        PinProbeHandler hc = { g_pph_vtbl, 1, (IUnknown *)op_buf, 0, 1, 0, NULL };
        hr = ((fn_put_cb)(*(void ***)op_buf)[8])(op_buf, &hc);
        CHECK(hr == S_OK, "CompletedBufOp::put_Completed hr=0x%lx", (unsigned long)hr);
        CHECK(hc.observed_rc >= 2, "SIB-H16CB-11 CompletedBufOp::put_Completed pinned this (rc=%lu)", (unsigned long)hc.observed_rc);
        if (hc.target_op) IUnknown_Release(hc.target_op);
    }

    /* 4-5. CompletedU32Op::put_Progress & put_Completed (WriteAsync) */
    typedef HRESULT (WINAPI *fn_write_async)(void *, void *, void **);
    void **op_u32 = NULL;
    CHECK(SUCCEEDED(((fn_write_async)(*(void ***)out_s)[6])(out_s, &mb, (void **)&op_u32)) && op_u32, "WriteAsync");
    if (op_u32) {
        PinProbeHandler hp = { g_pph_vtbl, 1, (IUnknown *)op_u32, 0, 0, 0, NULL };
        HRESULT hr = ((fn_put_cb)(*(void ***)op_u32)[6])(op_u32, &hp);
        CHECK(hr == S_OK, "CompletedU32Op::put_Progress hr=0x%lx", (unsigned long)hr);
        CHECK(hp.observed_rc >= 2, "SIB-H16CB-11 CompletedU32Op::put_Progress pinned this (rc=%lu)", (unsigned long)hp.observed_rc);

        PinProbeHandler hc = { g_pph_vtbl, 1, (IUnknown *)op_u32, 0, 1, 0, NULL };
        hr = ((fn_put_cb)(*(void ***)op_u32)[8])(op_u32, &hc);
        CHECK(hr == S_OK, "CompletedU32Op::put_Completed hr=0x%lx", (unsigned long)hr);
        CHECK(hc.observed_rc >= 2, "SIB-H16CB-11 CompletedU32Op::put_Completed pinned this (rc=%lu)", (unsigned long)hc.observed_rc);
        if (hc.target_op) IUnknown_Release(hc.target_op);
    }

    IUnknown_Release((IUnknown *)in_s);
    IUnknown_Release((IUnknown *)out_s);
}

/* =========================================================================
 * 2. services.cpp — H16O-10 (tt_code_callable) & SIB-H16IO-11
 * ========================================================================= */
static VOID WINAPI dummy_svc_handler(DWORD c) { (void)c; }
static DWORD WINAPI dummy_svc_handler_ex(DWORD c, DWORD ev, LPVOID ed, LPVOID ctx)
{ (void)c; (void)ev; (void)ed; (void)ctx; return NO_ERROR; }

static void test_services(void)
{
    void *nx = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL, "VirtualAlloc NX page for services");
    if (!nx) return;

    SetLastError(0);
    SERVICE_STATUS_HANDLE sh = RegisterServiceCtrlHandlerW(L"tt_nx_svc", (LPHANDLER_FUNCTION)nx);
    DWORD gle = GetLastError();
    CHECK(sh == NULL && gle == ERROR_INVALID_PARAMETER, "H16O-10 RegisterServiceCtrlHandlerW NX -> ERROR_INVALID_PARAMETER (got %lu)", (unsigned long)gle);

    SetLastError(0);
    sh = RegisterServiceCtrlHandlerA("tt_nx_svc", (LPHANDLER_FUNCTION)nx);
    gle = GetLastError();
    CHECK(sh == NULL && gle == ERROR_INVALID_PARAMETER, "H16O-10 RegisterServiceCtrlHandlerA NX -> ERROR_INVALID_PARAMETER (got %lu)", (unsigned long)gle);

    SetLastError(0);
    sh = RegisterServiceCtrlHandlerExW(L"tt_nx_svc", (LPHANDLER_FUNCTION_EX)nx, NULL);
    gle = GetLastError();
    CHECK(sh == NULL && gle == ERROR_INVALID_PARAMETER, "H16O-10 RegisterServiceCtrlHandlerExW NX -> ERROR_INVALID_PARAMETER (got %lu)", (unsigned long)gle);

    SetLastError(0);
    sh = RegisterServiceCtrlHandlerExA("tt_nx_svc", (LPHANDLER_FUNCTION_EX)nx, NULL);
    gle = GetLastError();
    CHECK(sh == NULL && gle == ERROR_INVALID_PARAMETER, "H16O-10 RegisterServiceCtrlHandlerExA NX -> ERROR_INVALID_PARAMETER (got %lu)", (unsigned long)gle);

    /* Positive control: valid callable handler outside SCM still returns ERROR_SERVICE_DOES_NOT_EXIST */
    SetLastError(0);
    sh = RegisterServiceCtrlHandlerW(L"tt_nx_svc", dummy_svc_handler);
    gle = GetLastError();
    CHECK(sh == NULL && gle == ERROR_SERVICE_DOES_NOT_EXIST, "RegisterServiceCtrlHandlerW valid outside SCM -> 1060 (got %lu)", (unsigned long)gle);

    SetLastError(0);
    sh = RegisterServiceCtrlHandlerExW(L"tt_nx_svc", dummy_svc_handler_ex, NULL);
    gle = GetLastError();
    CHECK(sh == NULL && gle == ERROR_SERVICE_DOES_NOT_EXIST, "RegisterServiceCtrlHandlerExW valid outside SCM -> 1060 (got %lu)", (unsigned long)gle);

    VirtualFree(nx, 0, MEM_RELEASE);
}

/* =========================================================================
 * 3. uiautomation.cpp — SIB-H16CB-17, SIB-H16CB-29, SIB-H16CB2-9
 * ========================================================================= */
static const GUID kCLSID_CUIAutomation            = { 0xff48dba4,0x60ef,0x4201,{0xaa,0x87,0x54,0x10,0x3e,0xef,0x59,0x4e} };
static const GUID kIID_IUIAutomation              = { 0x30cbe57d,0xd9d0,0x452a,{0xab,0x13,0x7a,0xc5,0xac,0x48,0x25,0xee} };
static const GUID kIID_IUIAutomationCondition     = { 0x352ffba8,0x0973,0x437c,{0xa6,0x1f,0xf6,0x4c,0xaf,0xd8,0x1d,0xf9} };
static const GUID kIID_IRawElementProviderSimple  = { 0xd6dd68d1,0x86fd,0x4332,{0x86,0x66,0x9a,0xbe,0xde,0xa2,0xd2,0x4c} };
static const GUID kIID_ILegacyIAccessibleProvider = { 0xe44c3566,0x915d,0x4070,{0x99,0xc6,0x04,0x7b,0xff,0x5a,0x08,0xf5} };

typedef struct {
    void **vtbl;
    LONG ref;
    IUnknown *outer;
    ULONG observed_rc;
    int raise_on_addref;
    int arm_probe;
    void *reentrant_creq;
    void *reentrant_alt;
    int raise_on_release;
} MockUiaCond;

static HRESULT WINAPI muc_qi(void *self, REFIID iid, void **out)
{
    MockUiaCond *c = (MockUiaCond *)self;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_IUIAutomationCondition)) {
        InterlockedIncrement(&c->ref);
        *out = c;
        return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI muc_addref(void *self)
{
    MockUiaCond *c = (MockUiaCond *)self;
    if (c->arm_probe && c->outer) {
        c->observed_rc = probe_com_refcount(c->outer);
    }
    if (c->reentrant_creq) {
        typedef HRESULT (WINAPI *fn_put_tf)(void *, void *);
        void *cr = c->reentrant_creq;
        void *alt = c->reentrant_alt;
        c->reentrant_creq = NULL;
        ((fn_put_tf)(*(void ***)cr)[9])(cr, alt);
    }
    if (c->raise_on_addref) {
        RaiseException(TEST_EXC, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&c->ref);
}
static ULONG WINAPI muc_release(void *self)
{
    MockUiaCond *c = (MockUiaCond *)self;
    ULONG r = (ULONG)InterlockedDecrement(&c->ref);
    if (c->raise_on_release) {
        c->raise_on_release = 0;
        RaiseException(TEST_EXC, 0, 0, NULL);
    }
    return r;
}
static void *g_muc_vtbl[] = { (void*)muc_qi, (void*)muc_addref, (void*)muc_release };

/* Minimal IRawElementProviderSimple mock */
typedef struct {
    void **vtbl;
    LONG ref;
} MockRawProv;

static HRESULT WINAPI mrp_qi(void *self, REFIID iid, void **out)
{
    MockRawProv *p = (MockRawProv *)self;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_IRawElementProviderSimple)) {
        InterlockedIncrement(&p->ref); *out = p; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mrp_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockRawProv *)self)->ref); }
static ULONG WINAPI mrp_release(void *self) { return (ULONG)InterlockedDecrement(&((MockRawProv *)self)->ref); }
static HRESULT WINAPI mrp_opts(void *s, int *v) { (void)s; *v = 2; return S_OK; }
static HRESULT WINAPI mrp_pat(void *s, int id, IUnknown **o) { (void)s; (void)id; *o = NULL; return S_OK; }
static HRESULT WINAPI mrp_prop(void *s, int id, VARIANT *v) { (void)s; (void)id; VariantInit(v); return S_OK; }
static HRESULT WINAPI mrp_host(void *s, void **o) { (void)s; *o = NULL; return S_OK; }
static void *g_mrp_vtbl[] = { (void*)mrp_qi, (void*)mrp_addref, (void*)mrp_release, (void*)mrp_opts, (void*)mrp_pat, (void*)mrp_prop, (void*)mrp_host };

/* Minimal IAccessible mock for UiaProviderFromIAccessible -> LegacyAccTearOff::GetIAccessible */
typedef struct {
    void **vtbl;
    LONG ref;
    IUnknown *outer;
    ULONG observed_rc;
    int arm_probe;
} MockAcc;
static HRESULT WINAPI macc_qi(void *s, REFIID iid, void **o) { (void)iid; InterlockedIncrement(&((MockAcc *)s)->ref); *o = s; return S_OK; }
static ULONG WINAPI macc_addref(void *s)
{
    MockAcc *a = (MockAcc *)s;
    if (a->arm_probe && a->outer) a->observed_rc = probe_com_refcount(a->outer);
    return (ULONG)InterlockedIncrement(&a->ref);
}
static ULONG WINAPI macc_release(void *s) { return (ULONG)InterlockedDecrement(&((MockAcc *)s)->ref); }
static HRESULT WINAPI macc_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_macc_vtbl[28] = {
    (void*)macc_qi, (void*)macc_addref, (void*)macc_release,
    (void*)macc_stub, (void*)macc_stub, (void*)macc_stub, (void*)macc_stub,
    (void*)macc_stub, (void*)macc_stub, (void*)macc_stub, (void*)macc_stub,
    (void*)macc_stub, (void*)macc_stub, (void*)macc_stub, (void*)macc_stub,
    (void*)macc_stub, (void*)macc_stub, (void*)macc_stub, (void*)macc_stub,
    (void*)macc_stub, (void*)macc_stub, (void*)macc_stub, (void*)macc_stub,
    (void*)macc_stub, (void*)macc_stub, (void*)macc_stub, (void*)macc_stub, (void*)macc_stub
};

struct uia_seh_ctx { void *obj; int mode; };
static void uia_seh_runner(void *p)
{
    struct uia_seh_ctx *c = (struct uia_seh_ctx *)p;
    if (c->mode == 0) {
        typedef HRESULT (WINAPI *fn_get_native)(void *, void ***, int *);
        void **arr = NULL; int cnt = 0;
        ((fn_get_native)(*(void ***)c->obj)[4])(c->obj, &arr, &cnt);
    } else if (c->mode == 1) {
        typedef HRESULT (WINAPI *fn_get_tf)(void *, void **);
        void *f = NULL;
        ((fn_get_tf)(*(void ***)c->obj)[8])(c->obj, &f);
    } else if (c->mode == 2) {
        typedef HRESULT (WINAPI *fn_clone)(void *, void **);
        void *cl = NULL;
        ((fn_clone)(*(void ***)c->obj)[5])(c->obj, &cl);
    }
}

typedef struct {
    void *pCondition;
    int Scope;
    int *pProperties;
    int cProperties;
    int *pPatterns;
    int cPatterns;
    int automationElementMode;
} UiaCR;

static void test_uiautomation(void)
{
    HMODULE hUia = LoadLibraryA("uiautomationcore.dll");
    CHECK(hUia != NULL, "load uiautomationcore.dll");
    if (!hUia) return;

    typedef HRESULT (WINAPI *fn_nfp)(void *, void **);
    typedef BOOL    (WINAPI *fn_nrel)(void *);
    typedef HRESULT (WINAPI *fn_adde)(void *, int, void *, int, int *, int, UiaCR *, void **);
    typedef HRESULT (WINAPI *fn_reme)(void *);
    typedef HRESULT (WINAPI *fn_raise)(void *, int);
    typedef HRESULT (WINAPI *fn_pfia)(void *, long, DWORD, void **);
    typedef void    (WINAPI *fn_regpcb)(void *);

    fn_nfp pNFP = (fn_nfp)GetProcAddress(hUia, "UiaNodeFromProvider");
    fn_nrel pNRel = (fn_nrel)GetProcAddress(hUia, "UiaNodeRelease");
    fn_adde pAddE = (fn_adde)GetProcAddress(hUia, "UiaAddEvent");
    fn_reme pRemE = (fn_reme)GetProcAddress(hUia, "UiaRemoveEvent");
    fn_raise pRaise = (fn_raise)GetProcAddress(hUia, "UiaRaiseAutomationEvent");
    fn_pfia pPFIA = (fn_pfia)GetProcAddress(hUia, "UiaProviderFromIAccessible");
    fn_regpcb pRegPCB = (fn_regpcb)GetProcAddress(hUia, "UiaRegisterProviderCallback");

    /* SIB-H16CB2-9: UiaAddEvent rejects NX callback + pre-call re-check when flipped NX */
    if (pNFP && pNRel && pAddE && pRemE && pRaise) {
        MockRawProv prov = { g_mrp_vtbl, 1 };
        void *hnode = NULL;
        CHECK(SUCCEEDED(pNFP(&prov, &hnode)) && hnode, "UiaNodeFromProvider");
        if (hnode) {
            void *nx = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            UiaCR cr = { NULL, 1, NULL, 0, NULL, 0, 1 };
            void *hev = NULL;
            HRESULT hr = pAddE(hnode, 20005, nx, 1, NULL, 0, &cr, &hev);
            CHECK(hr == E_INVALIDARG && hev == NULL, "SIB-H16CB2-9 UiaAddEvent NX -> E_INVALIDARG (hr=0x%lx)", (unsigned long)hr);
            VirtualFree(nx, 0, MEM_RELEASE);

            /* Register a callable RWX stub, flip it to NX, then raise event -> must not crash */
            BYTE *stub = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (stub) {
#ifdef __x86_64__
                stub[0] = 0xC3; /* ret */
#else
                stub[0] = 0xC2; stub[1] = 0x0C; stub[2] = 0x00; /* ret 12 (stdcall 3 args) */
#endif
                hr = pAddE(hnode, 20005, stub, 1, NULL, 0, &cr, &hev);
                CHECK(hr == S_OK && hev != NULL, "UiaAddEvent valid RWX stub");
                DWORD oldp = 0;
                VirtualProtect(stub, 4096, PAGE_READWRITE, &oldp);
                hr = pRaise(&prov, 20005);
                CHECK(hr == S_OK, "SIB-H16CB2-9 UiaRaiseAutomationEvent skips demoted NX callback");
                if (hev) pRemE(hev);
                VirtualFree(stub, 0, MEM_RELEASE);
            }
            pNRel(hnode);
        }
    }

    if (pRegPCB) {
        void *nx = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        pRegPCB(nx);
        pRegPCB(NULL);
        VirtualFree(nx, 0, MEM_RELEASE);
    }

    /* SIB-H16CB-17: AccProviderObj / LegacyAccTearOff::GetIAccessible SelfPin */
    if (pPFIA) {
        MockAcc macc = { g_macc_vtbl, 1, NULL, 0, 0 };
        IUnknown *acc_prov = NULL;
        HRESULT hr = pPFIA(&macc, 0, 0, (void **)&acc_prov);
        CHECK(hr == S_OK && acc_prov != NULL, "UiaProviderFromIAccessible hr=0x%lx", (unsigned long)hr);
        if (acc_prov) {
            void **leg = NULL;
            hr = IUnknown_QueryInterface(acc_prov, &kIID_ILegacyIAccessibleProvider, (void **)&leg);
            CHECK(hr == S_OK && leg != NULL, "QI ILegacyIAccessibleProvider");
            if (leg) {
                typedef HRESULT (WINAPI *fn_get_iacc)(void *, void **);
                macc.outer = acc_prov;
                macc.observed_rc = 0;
                macc.arm_probe = 1;
                IUnknown *got = NULL;
                hr = ((fn_get_iacc)(*(void ***)leg)[6])(leg, (void **)&got);
                macc.arm_probe = 0;
                CHECK(hr == S_OK && got == (IUnknown *)&macc, "GetIAccessible S_OK");
                /* acc_prov has 2 caller refs (acc_prov + leg), so pinned must be >= 3 */
                CHECK(macc.observed_rc >= 3, "SIB-H16CB-17 LegacyAccTearOff::GetIAccessible pinned owner (rc=%lu)", (unsigned long)macc.observed_rc);
                if (got) IUnknown_Release(got);
                IUnknown_Release((IUnknown *)leg);
            }
            IUnknown_Release(acc_prov);
        }
    }

    /* SIB-H16CB-17 & SIB-H16CB-29: ComNotCondition, ComAndCondition, ComCacheRequest */
    void **uia = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation, (void **)&uia);
    CHECK(SUCCEEDED(hr) && uia != NULL, "CoCreateInstance CUIAutomation hr=0x%lx", (unsigned long)hr);
    if (!uia) return;

    /* ComNotCondition::GetChild SelfPin */
    typedef HRESULT (WINAPI *fn_create_not)(void *, void *, void **);
    typedef HRESULT (WINAPI *fn_get_child)(void *, void **);
    MockUiaCond c1 = { g_muc_vtbl, 1, NULL, 0, 0, 0 };
    void **not_cond = NULL;
    hr = ((fn_create_not)(*(void ***)uia)[31])(uia, &c1, (void **)&not_cond);
    CHECK(hr == S_OK && not_cond != NULL, "CreateNotCondition");
    if (not_cond) {
        c1.outer = (IUnknown *)not_cond;
        c1.observed_rc = 0;
        c1.arm_probe = 1;
        IUnknown *ch = NULL;
        hr = ((fn_get_child)(*(void ***)not_cond)[3])(not_cond, (void **)&ch);
        c1.arm_probe = 0;
        CHECK(hr == S_OK && ch == (IUnknown *)&c1, "ComNotCondition::GetChild S_OK");
        CHECK(c1.observed_rc >= 2, "SIB-H16CB-17 ComNotCondition::GetChild pinned this (rc=%lu)", (unsigned long)c1.observed_rc);
        if (ch) IUnknown_Release(ch);
        IUnknown_Release((IUnknown *)not_cond);
    }

    /* ComAndCondition::GetChildrenAsNativeArray SelfPin + SEH unwind leak check */
    typedef HRESULT (WINAPI *fn_create_and)(void *, void *, void *, void **);
    typedef HRESULT (WINAPI *fn_get_nat)(void *, void ***, int *);
    MockUiaCond ca1 = { g_muc_vtbl, 1, NULL, 0, 0, 0 };
    MockUiaCond ca2 = { g_muc_vtbl, 1, NULL, 0, 0, 0 };
    void **and_cond = NULL;
    hr = ((fn_create_and)(*(void ***)uia)[25])(uia, &ca1, &ca2, (void **)&and_cond);
    CHECK(hr == S_OK && and_cond != NULL, "CreateAndCondition");
    if (and_cond) {
        ca1.outer = (IUnknown *)and_cond;
        ca1.observed_rc = 0;
        ca1.arm_probe = 1;
        void **arr = NULL; int cnt = 0;
        hr = ((fn_get_nat)(*(void ***)and_cond)[4])(and_cond, &arr, &cnt);
        ca1.arm_probe = 0;
        CHECK(hr == S_OK && cnt == 2 && arr != NULL, "ComAndCondition::GetChildrenAsNativeArray");
        CHECK(ca1.observed_rc >= 2, "SIB-H16CB-17 ComAndCondition::GetChildrenAsNativeArray pinned this (rc=%lu)", (unsigned long)ca1.observed_rc);
        if (arr) {
            for (int i = 0; i < cnt; i++) if (arr[i]) IUnknown_Release((IUnknown *)arr[i]);
            CoTaskMemFree(arr);
        }

        /* SEH unwind on child[1]->AddRef must release child[0] ref & not leak */
        LONG ref1_before = ca1.ref;
        ca2.raise_on_addref = 1;
        struct seh_node sn = {0};
        struct uia_seh_ctx ctx = { and_cond, 0 };
        int caught = seh_call(uia_seh_runner, &ctx, &sn);
        ca2.raise_on_addref = 0;
        CHECK(caught && sn.code == TEST_EXC, "ComAndCondition SEH caught");
        CHECK(ca1.ref == ref1_before, "SIB-H16CB-17 ComAndCondition SEH unwind released child[0] (ref=%ld vs %ld)", (long)ca1.ref, (long)ref1_before);
        IUnknown_Release((IUnknown *)and_cond);
    }

    /* SIB-H16CB-29: ComCacheRequest::get_TreeFilter & Clone SEH unwind refcount leak check */
    typedef HRESULT (WINAPI *fn_create_cr)(void *, void **);
    typedef HRESULT (WINAPI *fn_put_tf)(void *, void *);
    void **creq = NULL;
    hr = ((fn_create_cr)(*(void ***)uia)[20])(uia, (void **)&creq);
    CHECK(hr == S_OK && creq != NULL, "CreateCacheRequest");
    if (creq) {
        MockUiaCond cf = { g_muc_vtbl, 1, NULL, 0, 0, 0, NULL, NULL, 0 };
        MockUiaCond alt = { g_muc_vtbl, 1, NULL, 0, 0, 0, NULL, NULL, 0 };
        hr = ((fn_put_tf)(*(void ***)creq)[9])(creq, &cf);
        CHECK(hr == S_OK, "put_TreeFilter");
        LONG cf_before = cf.ref;
        cf.raise_on_addref = 1;
        struct seh_node sn = {0};
        struct uia_seh_ctx c_get = { creq, 1 };
        int caught = seh_call(uia_seh_runner, &c_get, &sn);
        CHECK(caught && sn.code == TEST_EXC, "get_TreeFilter SEH caught");
        struct uia_seh_ctx c_clone = { creq, 2 };
        sn.code = 0;
        caught = seh_call(uia_seh_runner, &c_clone, &sn);
        CHECK(caught && sn.code == TEST_EXC, "Clone SEH caught");
        cf.raise_on_addref = 0;

        /* Re-entrant put_TreeFilter during AddRef + SEH unwind inside fnode->release(): must release fp/fclone */
        cf.reentrant_creq = creq; cf.reentrant_alt = &alt; cf.raise_on_release = 1;
        sn.code = 0;
        caught = seh_call(uia_seh_runner, &c_get, &sn);
        CHECK(caught && sn.code == TEST_EXC, "get_TreeFilter fnode->release SEH caught");
        CHECK(cf.ref == 1, "ComCacheRequest::get_TreeFilter fnode->release SEH zero ref leak (ref=%ld)", (long)cf.ref);

        hr = ((fn_put_tf)(*(void ***)creq)[9])(creq, &cf);
        CHECK(hr == S_OK, "re-install put_TreeFilter");
        cf.reentrant_creq = creq; cf.reentrant_alt = &alt; cf.raise_on_release = 1;
        sn.code = 0;
        caught = seh_call(uia_seh_runner, &c_clone, &sn);
        CHECK(caught && sn.code == TEST_EXC, "Clone fnode->release SEH caught");
        CHECK(cf.ref == 1, "ComCacheRequest::Clone fnode->release SEH zero ref leak (ref=%ld)", (long)cf.ref);

        IUnknown_Release((IUnknown *)creq);
        CHECK(cf.ref == cf_before - 1 && alt.ref == 1,
              "SIB-H16CB-29 ComCacheRequest SEH unwind zero ref leak (cf=%ld alt=%ld)", (long)cf.ref, (long)alt.ref);
    }

    IUnknown_Release((IUnknown *)uia);
}

/* =========================================================================
 * 4. msctf.cpp — H16K-8, SIB-H16CB-19, SIB-H16CB-29, SIB-H16CB2-20
 * ========================================================================= */
typedef struct {
    ITextStoreACPVtbl *lpVtbl;
    LONG ref;
    ITextStoreACPSink *sink;
    IUnknown *ctx_unk;
    ULONG rc_insert_text;
    ULONG rc_insert_emb;
    ULONG rc_get_sel;
    ULONG rc_set_sel;
} MockAcp;

static HRESULT WINAPI ma_qi(ITextStoreACP *s, REFIID iid, void **o)
{
    MockAcp *a = (MockAcp *)s;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITextStoreACP)) {
        InterlockedIncrement(&a->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ma_ar(ITextStoreACP *s) { return (ULONG)InterlockedIncrement(&((MockAcp *)s)->ref); }
static ULONG WINAPI ma_rel(ITextStoreACP *s) { return (ULONG)InterlockedDecrement(&((MockAcp *)s)->ref); }
static HRESULT WINAPI ma_advise(ITextStoreACP *s, REFIID iid, IUnknown *u, DWORD m)
{
    MockAcp *a = (MockAcp *)s; (void)iid; (void)m;
    if (a->sink) IUnknown_Release((IUnknown *)a->sink);
    a->sink = (ITextStoreACPSink *)u;
    if (a->sink) IUnknown_AddRef((IUnknown *)a->sink);
    return S_OK;
}
static HRESULT WINAPI ma_unadvise(ITextStoreACP *s, IUnknown *u)
{
    MockAcp *a = (MockAcp *)s; (void)u;
    if (a->sink) { IUnknown_Release((IUnknown *)a->sink); a->sink = NULL; }
    return S_OK;
}
static HRESULT WINAPI ma_reqlock(ITextStoreACP *s, DWORD f, HRESULT *phr)
{
    MockAcp *a = (MockAcp *)s;
    if (a->sink) *phr = a->sink->lpVtbl->OnLockGranted(a->sink, f);
    else *phr = S_OK;
    return S_OK;
}
static HRESULT WINAPI ma_getstatus(ITextStoreACP *s, TS_STATUS *st)
{ (void)s; memset(st, 0, sizeof *st); return S_OK; }
static HRESULT WINAPI ma_qins(ITextStoreACP *s, LONG a, LONG b, ULONG c, LONG *pa, LONG *pb)
{ (void)s; (void)c; *pa = a; *pb = b; return S_OK; }
static HRESULT WINAPI ma_getsel(ITextStoreACP *s, ULONG idx, ULONG cnt, TS_SELECTION_ACP *sel, ULONG *got)
{
    MockAcp *a = (MockAcp *)s; (void)idx;
    if (a->ctx_unk) a->rc_get_sel = probe_com_refcount(a->ctx_unk);
    if (cnt > 0 && sel) { memset(&sel[0], 0, sizeof sel[0]); sel[0].acpEnd = 3; *got = 1; }
    else *got = 0;
    return S_OK;
}
static HRESULT WINAPI ma_setsel(ITextStoreACP *s, ULONG cnt, const TS_SELECTION_ACP *sel)
{
    MockAcp *a = (MockAcp *)s; (void)cnt; (void)sel;
    if (a->ctx_unk) a->rc_set_sel = probe_com_refcount(a->ctx_unk);
    return S_OK;
}
static HRESULT WINAPI ma_gettext(ITextStoreACP *s, LONG a0, LONG a1, WCHAR *buf, ULONG cb, ULONG *got, TS_RUNINFO *ri, ULONG cri, ULONG *gri, LONG *next)
{
    (void)s; (void)a0; (void)a1; (void)ri; (void)cri;
    const WCHAR txt[] = L"backup_text";
    ULONG n = 11;
    if (buf && cb >= n) memcpy(buf, txt, n * sizeof(WCHAR));
    if (got) *got = (buf && cb >= n) ? n : 0;
    if (gri) *gri = 0;
    if (next) *next = n;
    return S_OK;
}
static HRESULT WINAPI ma_settext(ITextStoreACP *s, DWORD f, LONG a0, LONG a1, const WCHAR *t, ULONG c, TS_TEXTCHANGE *tc)
{ (void)s; (void)f; (void)a0; (void)a1; (void)t; (void)c; if (tc) memset(tc, 0, sizeof *tc); return S_OK; }
static HRESULT WINAPI ma_getft(ITextStoreACP *s, LONG a0, LONG a1, IDataObject **o) { (void)s; (void)a0; (void)a1; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ma_getemb(ITextStoreACP *s, LONG p, REFGUID g, REFIID i, IUnknown **o) { (void)s; (void)p; (void)g; (void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ma_qie(ITextStoreACP *s, const GUID *g, const FORMATETC *f, BOOL *ok) { (void)s; (void)g; (void)f; *ok = TRUE; return S_OK; }
static HRESULT WINAPI ma_insemb(ITextStoreACP *s, DWORD f, LONG a0, LONG a1, IDataObject *d, TS_TEXTCHANGE *tc) { (void)s; (void)f; (void)a0; (void)a1; (void)d; if (tc) memset(tc, 0, sizeof *tc); return S_OK; }
static HRESULT WINAPI ma_instextsel(ITextStoreACP *s, DWORD f, const WCHAR *t, ULONG c, LONG *a0, LONG *a1, TS_TEXTCHANGE *tc)
{
    MockAcp *a = (MockAcp *)s; (void)f; (void)t; (void)c;
    if (a->ctx_unk) a->rc_insert_text = probe_com_refcount(a->ctx_unk);
    *a0 = 0; *a1 = 2; if (tc) memset(tc, 0, sizeof *tc);
    return S_OK;
}
static HRESULT WINAPI ma_insembsel(ITextStoreACP *s, DWORD f, IDataObject *d, LONG *a0, LONG *a1, TS_TEXTCHANGE *tc)
{
    MockAcp *a = (MockAcp *)s; (void)f; (void)d;
    if (a->ctx_unk) a->rc_insert_emb = probe_com_refcount(a->ctx_unk);
    *a0 = 0; *a1 = 1; if (tc) memset(tc, 0, sizeof *tc);
    return S_OK;
}
static HRESULT WINAPI ma_reqsa(ITextStoreACP *s, DWORD f, ULONG c, const TS_ATTRID *a) { (void)s; (void)f; (void)c; (void)a; return S_OK; }
static HRESULT WINAPI ma_reqab(ITextStoreACP *s, LONG p, ULONG c, const TS_ATTRID *a, DWORD f) { (void)s; (void)f; (void)p; (void)c; (void)a; return S_OK; }
static HRESULT WINAPI ma_reqaa(ITextStoreACP *s, LONG p, ULONG c, const TS_ATTRID *a, DWORD f) { (void)s; (void)f; (void)p; (void)c; (void)a; return S_OK; }
static HRESULT WINAPI ma_fnd(ITextStoreACP *s, LONG a0, LONG a1, ULONG c, const TS_ATTRID *a, DWORD f, LONG *o, BOOL *found, LONG *next)
{ (void)s; (void)a0; (void)a1; (void)c; (void)a; (void)f; if (o) *o = a1; if (found) *found = FALSE; if (next) *next = a1; return S_OK; }
static HRESULT WINAPI ma_retva(ITextStoreACP *s, ULONG c, TS_ATTRVAL *v, ULONG *g) { (void)s; (void)c; (void)v; if (g) *g = 0; return S_OK; }
static HRESULT WINAPI ma_getend(ITextStoreACP *s, LONG *p) { (void)s; *p = 11; return S_OK; }
static HRESULT WINAPI ma_getav(ITextStoreACP *s, TsViewCookie *v) { (void)s; *v = 1; return S_OK; }
static HRESULT WINAPI ma_getacp(ITextStoreACP *s, TsViewCookie v, const POINT *p, DWORD f, LONG *a) { (void)s; (void)v; (void)p; (void)f; *a = 0; return S_OK; }
static HRESULT WINAPI ma_gettextext(ITextStoreACP *s, TsViewCookie v, LONG a0, LONG a1, RECT *r, BOOL *c) { (void)s; (void)v; (void)a0; (void)a1; memset(r, 0, sizeof *r); *c = FALSE; return S_OK; }
static HRESULT WINAPI ma_getsext(ITextStoreACP *s, TsViewCookie v, RECT *r) { (void)s; (void)v; memset(r, 0, sizeof *r); return S_OK; }
static HRESULT WINAPI ma_getwnd(ITextStoreACP *s, TsViewCookie v, HWND *h) { (void)s; (void)v; *h = NULL; return S_OK; }

static ITextStoreACPVtbl g_ma_vtbl = {
    ma_qi, ma_ar, ma_rel, ma_advise, ma_unadvise, ma_reqlock, ma_getstatus, ma_qins,
    ma_getsel, ma_setsel, ma_gettext, ma_settext, ma_getft, ma_getemb, ma_qie, ma_insemb,
    ma_instextsel, ma_insembsel, ma_reqsa, ma_reqab, ma_reqaa, ma_fnd, ma_retva, ma_getend,
    ma_getav, ma_getacp, ma_gettextext, ma_getsext, ma_getwnd
};

/* Mock range for SetSelection unmap test & RangeBackup::Restore guest-heap check */
typedef struct {
    void **vtbl;
    LONG ref;
    void *unmap_sel;
    IUnknown *ctx_unk;
    ULONG rc_in_qi;
    const void *seen_text_ptr;
    int text_is_guest_heap;
} MockRange;

static HRESULT WINAPI mr_qi(void *s, REFIID iid, void **o)
{
    MockRange *r = (MockRange *)s; (void)iid;
    if (r->ctx_unk && r->rc_in_qi == 0) r->rc_in_qi = probe_com_refcount(r->ctx_unk);
    if (r->unmap_sel) { VirtualFree(r->unmap_sel, 0, MEM_RELEASE); r->unmap_sel = NULL; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mr_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockRange *)s)->ref); }
static ULONG WINAPI mr_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockRange *)s)->ref); }
static HRESULT WINAPI mr_gettext(void *s, TfEditCookie ec, DWORD f, WCHAR *b, ULONG c, ULONG *g)
{ (void)s; (void)ec; (void)f; (void)b; (void)c; if (g) *g = 0; return S_OK; }
static HRESULT WINAPI mr_settext(void *s, TfEditCookie ec, DWORD f, const WCHAR *t, LONG c)
{
    MockRange *r = (MockRange *)s; (void)ec; (void)f; (void)c;
    r->seen_text_ptr = t;
    r->text_is_guest_heap = is_guest_heap_ptr(t);
    return S_OK;
}
static void *g_mr_vtbl[] = { (void*)mr_qi, (void*)mr_ar, (void*)mr_rel, (void*)mr_gettext, (void*)mr_settext };

/* Mock stream checking Write pv is guest heap */
typedef struct {
    ISequentialStreamVtbl *lpVtbl;
    LONG ref;
    int writes;
    int all_guest_heap;
} CheckWriteStream;

static HRESULT WINAPI cws_qi(ISequentialStream *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        InterlockedIncrement(&((CheckWriteStream *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cws_ar(ISequentialStream *s) { return (ULONG)InterlockedIncrement(&((CheckWriteStream *)s)->ref); }
static ULONG WINAPI cws_rel(ISequentialStream *s) { return (ULONG)InterlockedDecrement(&((CheckWriteStream *)s)->ref); }
static HRESULT WINAPI cws_read(ISequentialStream *s, void *pv, ULONG cb, ULONG *g) { (void)s; (void)pv; (void)cb; if (g) *g = 0; return S_FALSE; }
static HRESULT WINAPI cws_write(ISequentialStream *s, const void *pv, ULONG cb, ULONG *w)
{
    CheckWriteStream *st = (CheckWriteStream *)s;
    st->writes++;
    if (!is_guest_heap_ptr(pv)) st->all_guest_heap = 0;
    if (w) *w = cb;
    return S_OK;
}
static ISequentialStreamVtbl g_cws_vtbl = { cws_qi, cws_ar, cws_rel, cws_read, cws_write };

/* Mock IUnknown for PropertyImpl SetValue/GetValue SelfPin + SEH unwind */
typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG ref;
    IUnknown *prop_unk;
    ULONG observed_rc;
    int raise_on_addref;
    int raise_on_release;
} MockPropUnk;
static HRESULT WINAPI mpu_qi(IUnknown *s, REFIID i, void **o) { (void)i; InterlockedIncrement(&((MockPropUnk *)s)->ref); *o = s; return S_OK; }
static ULONG WINAPI mpu_ar(IUnknown *s)
{
    MockPropUnk *m = (MockPropUnk *)s;
    if (m->prop_unk && m->observed_rc == 0) m->observed_rc = probe_com_refcount(m->prop_unk);
    if (m->raise_on_addref) RaiseException(TEST_EXC, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->ref);
}
static ULONG WINAPI mpu_rel(IUnknown *s)
{
    MockPropUnk *m = (MockPropUnk *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->ref);
    if (m->raise_on_release) {
        m->raise_on_release = 0;
        RaiseException(TEST_EXC, 0, 0, NULL);
    }
    return r;
}
static IUnknownVtbl g_mpu_vtbl = { mpu_qi, mpu_ar, mpu_rel };

/* Mock ITfThreadMgrEventSink to check ThreadMgrImpl::Deactivate SelfPin */
typedef struct {
    ITfThreadMgrEventSinkVtbl *lpVtbl;
    LONG ref;
    IUnknown *tm_unk;
    ULONG rc_on_setfocus;
} MockTmSink;
static HRESULT WINAPI mts_qi(ITfThreadMgrEventSink *s, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_ITfThreadMgrEventSink)) {
        InterlockedIncrement(&((MockTmSink *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mts_ar(ITfThreadMgrEventSink *s) { return (ULONG)InterlockedIncrement(&((MockTmSink *)s)->ref); }
static ULONG WINAPI mts_rel(ITfThreadMgrEventSink *s) { return (ULONG)InterlockedDecrement(&((MockTmSink *)s)->ref); }
static HRESULT WINAPI mts_initdm(ITfThreadMgrEventSink *s, ITfDocumentMgr *d) { (void)s; (void)d; return S_OK; }
static HRESULT WINAPI mts_uninitdm(ITfThreadMgrEventSink *s, ITfDocumentMgr *d) { (void)s; (void)d; return S_OK; }
static HRESULT WINAPI mts_setfocus(ITfThreadMgrEventSink *s, ITfDocumentMgr *nf, ITfDocumentMgr *pf)
{
    MockTmSink *m = (MockTmSink *)s; (void)pf;
    if (!nf && m->tm_unk) m->rc_on_setfocus = probe_com_refcount(m->tm_unk);
    return S_OK;
}
static HRESULT WINAPI mts_push(ITfThreadMgrEventSink *s, ITfContext *c) { (void)s; (void)c; return S_OK; }
static HRESULT WINAPI mts_pop(ITfThreadMgrEventSink *s, ITfContext *c) { (void)s; (void)c; return S_OK; }
static ITfThreadMgrEventSinkVtbl g_mts_vtbl = { mts_qi, mts_ar, mts_rel, mts_initdm, mts_uninitdm, mts_setfocus, mts_push, mts_pop };

/* Mock ITfEditSession running all msctf tests inside a valid edit cookie */
struct msctf_es_state {
    ITfEditSessionVtbl *lpVtbl;
    LONG ref;
    ITfContext *ctx;
    MockAcp *acp;
    ULONG ctx_base_rc;
};

struct prop_seh_ctx { ITfProperty *prop; TfEditCookie ec; ITfRange *rng; VARIANT *v; int is_get; ITfContextOwnerServices *cos; IStream *stm; };
static void prop_seh_runner(void *p)
{
    struct prop_seh_ctx *c = (struct prop_seh_ctx *)p;
    if (c->is_get == 1) {
        VARIANT out; VariantInit(&out);
        c->prop->lpVtbl->GetValue(c->prop, c->ec, c->rng, &out);
    } else if (c->is_get == 2) {
        TF_PERSISTENT_PROPERTY_HEADER_ACP hdr = {0};
        c->cos->lpVtbl->Serialize(c->cos, c->prop, c->rng, &hdr, c->stm);
    } else {
        c->prop->lpVtbl->SetValue(c->prop, c->ec, c->rng, c->v);
    }
}

static HRESULT WINAPI mes_qi(ITfEditSession *s, REFIID i, void **o) { (void)i; InterlockedIncrement(&((struct msctf_es_state *)s)->ref); *o = s; return S_OK; }
static ULONG WINAPI mes_ar(ITfEditSession *s) { return (ULONG)InterlockedIncrement(&((struct msctf_es_state *)s)->ref); }
static ULONG WINAPI mes_rel(ITfEditSession *s) { return (ULONG)InterlockedDecrement(&((struct msctf_es_state *)s)->ref); }
static HRESULT WINAPI mes_do(ITfEditSession *s, TfEditCookie ec)
{
    struct msctf_es_state *st = (struct msctf_es_state *)s;
    ITfContext *ctx = st->ctx;
    MockAcp *acp = st->acp;
    ULONG base_rc = probe_com_refcount((IUnknown *)ctx);
    st->ctx_base_rc = base_rc;

    /* 1. H16K-8: InsertTextAtSelection & InsertEmbeddedAtSelection */
    ITfInsertAtSelection *ias = NULL;
    CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)ctx, &IID_ITfInsertAtSelection, (void **)&ias)) && ias, "QI ITfInsertAtSelection");
    if (ias) {
        ULONG base_ias = probe_com_refcount((IUnknown *)ctx);
        ITfRange *r1 = NULL, *r2 = NULL;
        HRESULT hr = ias->lpVtbl->InsertTextAtSelection(ias, ec, 0, L"ab", 2, &r1);
        CHECK(hr == S_OK && r1 != NULL, "InsertTextAtSelection S_OK");
        CHECK(acp->rc_insert_text > base_ias, "H16K-8 InsertTextAtSelection pinned ContextImpl (%lu > %lu)", (unsigned long)acp->rc_insert_text, (unsigned long)base_ias);
        if (r1) IUnknown_Release((IUnknown *)r1);

        MockPropUnk fake_do = { &g_mpu_vtbl, 1, NULL, 0, 0 };
        hr = ias->lpVtbl->InsertEmbeddedAtSelection(ias, ec, 0, (IDataObject *)&fake_do, &r2);
        CHECK(hr == S_OK && r2 != NULL, "InsertEmbeddedAtSelection S_OK");
        CHECK(acp->rc_insert_emb > base_ias, "H16K-8 InsertEmbeddedAtSelection pinned ContextImpl (%lu > %lu)", (unsigned long)acp->rc_insert_emb, (unsigned long)base_ias);
        if (r2) IUnknown_Release((IUnknown *)r2);
        IUnknown_Release((IUnknown *)ias);
    }

    /* 2. H16K-8: GetSelection */
    TF_SELECTION sel = {0}; ULONG fetched = 0;
    base_rc = probe_com_refcount((IUnknown *)ctx);
    HRESULT hr = ctx->lpVtbl->GetSelection(ctx, ec, TF_DEFAULT_SELECTION, 1, &sel, &fetched);
    CHECK(hr == S_OK && fetched == 1 && sel.range != NULL, "GetSelection S_OK");
    CHECK(acp->rc_get_sel > base_rc, "H16K-8 GetSelection pinned ContextImpl (%lu > %lu)", (unsigned long)acp->rc_get_sel, (unsigned long)base_rc);
    if (sel.range) IUnknown_Release((IUnknown *)sel.range);

    /* 3. H16K-8: SetSelection SelfPin + pSelection snapshot when unmapped mid-loop */
    TF_SELECTION *sel_page = (TF_SELECTION *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (sel_page) {
        MockRange r_unmap = { g_mr_vtbl, 1, sel_page, (IUnknown *)ctx, 0, NULL, 0 };
        MockRange r_two   = { g_mr_vtbl, 1, NULL, NULL, 0, NULL, 0 };
        memset(sel_page, 0, 2 * sizeof(TF_SELECTION));
        sel_page[0].range = (ITfRange *)&r_unmap;
        sel_page[1].range = (ITfRange *)&r_two;
        base_rc = probe_com_refcount((IUnknown *)ctx);
        hr = ctx->lpVtbl->SetSelection(ctx, ec, 2, sel_page);
        CHECK(hr == S_OK, "H16K-8 SetSelection survived unmapped pSelection[1] (hr=0x%lx)", (unsigned long)hr);
        CHECK(r_unmap.rc_in_qi > base_rc && acp->rc_set_sel > base_rc,
              "H16K-8 SetSelection pinned ContextImpl (qi=%lu acp=%lu base=%lu)",
              (unsigned long)r_unmap.rc_in_qi, (unsigned long)acp->rc_set_sel, (unsigned long)base_rc);
    }

    /* 4. SIB-H16CB-19 & SIB-H16CB-29: PropertyImpl::SetValue SelfPin + PropVarRef SEH unwind */
    ITfRange *rng = NULL;
    CHECK(SUCCEEDED(ctx->lpVtbl->GetStart(ctx, ec, &rng)) && rng, "GetStart");
    static const GUID kTestProp = { 0x12345678,0x1111,0x2222,{0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa} };
    ITfProperty *prop = NULL;
    CHECK(SUCCEEDED(ctx->lpVtbl->GetProperty(ctx, &kTestProp, &prop)) && prop, "GetProperty");
    if (prop && rng) {
        MockPropUnk mpu = { &g_mpu_vtbl, 1, (IUnknown *)prop, 0, 0 };
        VARIANT v; VariantInit(&v);
        v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&mpu;
        ULONG prop_base = probe_com_refcount((IUnknown *)prop);
        hr = prop->lpVtbl->SetValue(prop, ec, rng, &v);
        CHECK(hr == S_OK, "PropertyImpl::SetValue S_OK");
        CHECK(mpu.observed_rc > prop_base, "SIB-H16CB-19 PropertyImpl::SetValue pinned this (%lu > %lu)", (unsigned long)mpu.observed_rc, (unsigned long)prop_base);

        /* SEH unwind in GetValue and SetValue must not leak PropVarBox / mpu ref */
        LONG ref_before = mpu.ref;
        mpu.raise_on_addref = 1;
        struct seh_node sn = {0};
        struct prop_seh_ctx pget = { prop, ec, rng, NULL, 1 };
        int caught = seh_call(prop_seh_runner, &pget, &sn);
        CHECK(caught && sn.code == TEST_EXC, "PropertyImpl::GetValue SEH caught");

        struct prop_seh_ctx pset = { prop, ec, rng, &v, 0 };
        sn.code = 0;
        caught = seh_call(prop_seh_runner, &pset, &sn);
        CHECK(caught && sn.code == TEST_EXC, "PropertyImpl::SetValue SEH caught");
        mpu.raise_on_addref = 0;

        /* Overwrite with VT_BSTR so old PropVarBox is dropped cleanly, then verify mpu ref == 1 */
        VARIANT vb; VariantInit(&vb);
        vb.vt = VT_BSTR; vb.bstrVal = SysAllocString(L"serialize_payload_test");
        hr = prop->lpVtbl->SetValue(prop, ec, rng, &vb);
        CHECK(hr == S_OK, "PropertyImpl::SetValue VT_BSTR S_OK");
        CHECK(mpu.ref == ref_before - 1, "SIB-H16CB-29 PropertyImpl SEH unwind zero PropVarBox leak (ref=%ld vs %ld)", (long)mpu.ref, (long)(ref_before - 1));
        VariantClear(&vb);

        /* 5. SIB-H16CB2-20: context_serialize_property guest-heap wire_buf + VariantClear unwind guard */
        ITfContextOwnerServices *cos = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)ctx, &IID_ITfContextOwnerServices, (void **)&cos)) && cos) {
            TF_PERSISTENT_PROPERTY_HEADER_ACP hdr = {0};
            CheckWriteStream cws = { &g_cws_vtbl, 1, 0, 1 };
            hr = cos->lpVtbl->Serialize(cos, prop, rng, &hdr, (IStream *)&cws);
            CHECK(hr == S_OK && cws.writes > 0 && cws.all_guest_heap, "SIB-H16CB2-20 msctf Serialize staged wire_buf in guest heap (hr=0x%lx w=%d ok=%d)", (unsigned long)hr, cws.writes, cws.all_guest_heap);

            /* VT_UNKNOWN whose Release unwinds during tt_VariantClear(&val) must free wire_buf via wire_guard */
            MockPropUnk ser_u = { &g_mpu_vtbl, 1, NULL, 0, 0, 0 };
            VARIANT vu; VariantInit(&vu);
            vu.vt = VT_UNKNOWN; vu.punkVal = (IUnknown *)&ser_u;
            hr = prop->lpVtbl->SetValue(prop, ec, rng, &vu);
            CHECK(hr == S_OK, "SetValue VT_UNKNOWN for Serialize unwind");
            ser_u.raise_on_release = 1;
            struct prop_seh_ctx pser = { prop, ec, rng, NULL, 2, cos, (IStream *)&cws };
            sn.code = 0;
            caught = seh_call(prop_seh_runner, &pser, &sn);
            CHECK(caught && sn.code == TEST_EXC, "SIB-H16CB2-20 Serialize VariantClear SEH caught");
            CHECK(HeapValidate(GetProcessHeap(), 0, NULL), "ProcessHeap valid after Serialize VariantClear SEH");
            prop->lpVtbl->Clear(prop, ec, rng);
            CHECK(ser_u.ref == 1, "Serialize VariantClear SEH zero COM ref leak (ref=%ld)", (long)ser_u.ref);
            IUnknown_Release((IUnknown *)cos);
        }
        IUnknown_Release((IUnknown *)prop);
    }

    /* 6. SIB-H16CB2-20: RangeBackupImpl::Restore guest-heap text staging */
    if (rng) {
        ITfRangeBackup *bkp = NULL;
        hr = ctx->lpVtbl->CreateRangeBackup(ctx, ec, rng, &bkp);
        CHECK(hr == S_OK && bkp != NULL, "CreateRangeBackup");
        if (bkp) {
            MockRange mr = { g_mr_vtbl, 1, NULL, NULL, 0, NULL, 0 };
            hr = bkp->lpVtbl->Restore(bkp, ec, (ITfRange *)&mr);
            CHECK(hr == S_OK && mr.seen_text_ptr != NULL && mr.text_is_guest_heap,
                  "SIB-H16CB2-20 RangeBackup::Restore staged text in guest heap (hr=0x%lx ptr=%p ok=%d)",
                  (unsigned long)hr, mr.seen_text_ptr, mr.text_is_guest_heap);
            IUnknown_Release((IUnknown *)bkp);
        }
        IUnknown_Release((IUnknown *)rng);
    }
    return S_OK;
}
static ITfEditSessionVtbl g_mes_vtbl = { mes_qi, mes_ar, mes_rel, mes_do };

static void test_msctf(void)
{
    HMODULE hCtf = LoadLibraryA("msctf.dll");
    typedef HRESULT (WINAPI *fn_ctm)(ITfThreadMgr **);
    fn_ctm pCTM = hCtf ? (fn_ctm)GetProcAddress(hCtf, "TF_CreateThreadMgr") : NULL;
    CHECK(pCTM != NULL, "TF_CreateThreadMgr loaded");
    if (!pCTM) return;

    ITfThreadMgr *tm = NULL;
    CHECK(SUCCEEDED(pCTM(&tm)) && tm, "TF_CreateThreadMgr");
    if (!tm) return;

    TfClientId cid = 0;
    CHECK(SUCCEEDED(tm->lpVtbl->Activate(tm, &cid)), "ThreadMgr::Activate");

    ITfDocumentMgr *dm = NULL;
    CHECK(SUCCEEDED(tm->lpVtbl->CreateDocumentMgr(tm, &dm)) && dm, "CreateDocumentMgr");
    if (dm) {
        MockAcp acp = { &g_ma_vtbl, 1, NULL, NULL, 0, 0, 0, 0 };
        ITfContext *ctx = NULL;
        TfEditCookie dummy_ec = 0;
        CHECK(SUCCEEDED(dm->lpVtbl->CreateContext(dm, cid, 0, (IUnknown *)&acp, &ctx, &dummy_ec)) && ctx, "CreateContext");
        if (ctx) {
            acp.ctx_unk = (IUnknown *)ctx;
            CHECK(SUCCEEDED(dm->lpVtbl->Push(dm, ctx)), "DocumentMgr::Push");
            struct msctf_es_state es = { &g_mes_vtbl, 1, ctx, &acp, 0 };
            HRESULT es_hr = E_FAIL;
            HRESULT rhr = ctx->lpVtbl->RequestEditSession(ctx, cid, (ITfEditSession *)&es, TF_ES_SYNC | TF_ES_READWRITE, &es_hr);
            CHECK(SUCCEEDED(rhr) && SUCCEEDED(es_hr), "RequestEditSession (rhr=0x%lx es_hr=0x%lx)", (unsigned long)rhr, (unsigned long)es_hr);
            dm->lpVtbl->Pop(dm, TF_POPF_ALL);
            IUnknown_Release((IUnknown *)ctx);
        }

        /* H16K-8: ThreadMgrImpl::Deactivate SelfPin during OnSetFocus */
        ITfSource *src = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)tm, &IID_ITfSource, (void **)&src)) && src) {
            MockTmSink msink = { &g_mts_vtbl, 1, (IUnknown *)tm, 0 };
            DWORD cookie = 0;
            if (SUCCEEDED(src->lpVtbl->AdviseSink(src, &IID_ITfThreadMgrEventSink, (IUnknown *)&msink, &cookie))) {
                tm->lpVtbl->SetFocus(tm, dm);
                ULONG tm_base = probe_com_refcount((IUnknown *)tm);
                CHECK(SUCCEEDED(tm->lpVtbl->Deactivate(tm)), "ThreadMgr::Deactivate");
                CHECK(msink.rc_on_setfocus > tm_base, "H16K-8 ThreadMgrImpl::Deactivate pinned this (%lu > %lu)",
                      (unsigned long)msink.rc_on_setfocus, (unsigned long)tm_base);
                src->lpVtbl->UnadviseSink(src, cookie);
            }
            IUnknown_Release((IUnknown *)src);
        }
        IUnknown_Release((IUnknown *)dm);
    }
    IUnknown_Release((IUnknown *)tm);
}

/* =========================================================================
 * 5. urlmon.cpp — SIB-H16P-2, SIB-H16CB2-16, SIB-H16IO-23
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG ref;
    void *unmap_on_getprops;
    void *unmap_on_getpropbstr;
    void *unmap_on_addref;
} MockUri;

static HRESULT WINAPI muri_qi(void *s, REFIID i, void **o) { (void)i; InterlockedIncrement(&((MockUri *)s)->ref); *o = s; return S_OK; }
static ULONG WINAPI muri_ar(void *s)
{
    MockUri *u = (MockUri *)s;
    if (u->unmap_on_addref) { VirtualFree(u->unmap_on_addref, 0, MEM_RELEASE); u->unmap_on_addref = NULL; }
    return (ULONG)InterlockedIncrement(&u->ref);
}
static ULONG WINAPI muri_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockUri *)s)->ref); }
static HRESULT WINAPI muri_getpropbstr(void *s, DWORD prop, BSTR *out, DWORD f)
{
    MockUri *u = (MockUri *)s; (void)f;
    if (u->unmap_on_getpropbstr) { VirtualFree(u->unmap_on_getpropbstr, 0, MEM_RELEASE); u->unmap_on_getpropbstr = NULL; }
    if (prop == 12 /* SCHEME_NAME */) { *out = SysAllocString(L"http"); return S_OK; }
    if (prop == 0 /* ABSOLUTE_URI */ || prop == 11 /* RAW_URI */) { *out = SysAllocString(L"http://example.com/a"); return S_OK; }
    *out = NULL; return S_FALSE;
}
static HRESULT WINAPI muri_getproplen(void *s, DWORD p, DWORD *l, DWORD f) { (void)s; (void)p; (void)f; *l = 0; return S_FALSE; }
static HRESULT WINAPI muri_getpropdw(void *s, DWORD p, DWORD *d, DWORD f) { (void)s; (void)p; (void)f; *d = 0; return S_FALSE; }
static HRESULT WINAPI muri_hasprop(void *s, DWORD p, BOOL *b) { (void)s; (void)p; *b = FALSE; return S_OK; }
static HRESULT WINAPI muri_bstr_s(void *s, BSTR *o) { (void)s; *o = NULL; return S_FALSE; }
static HRESULT WINAPI muri_dw_s(void *s, DWORD *d) { (void)s; *d = 0; return S_FALSE; }
static HRESULT WINAPI muri_getprops(void *s, DWORD *p)
{
    MockUri *u = (MockUri *)s;
    if (u->unmap_on_getprops) { VirtualFree(u->unmap_on_getprops, 0, MEM_RELEASE); u->unmap_on_getprops = NULL; }
    *p = 0;
    return S_OK;
}
static HRESULT WINAPI muri_iseq(void *s, void *o, BOOL *eq) { (void)s; (void)o; *eq = FALSE; return S_OK; }

static void *g_muri_vtbl[28] = {
    (void*)muri_qi, (void*)muri_ar, (void*)muri_rel,
    (void*)muri_getpropbstr, (void*)muri_getproplen, (void*)muri_getpropdw, (void*)muri_hasprop,
    (void*)muri_bstr_s, (void*)muri_bstr_s, (void*)muri_bstr_s, (void*)muri_bstr_s,
    (void*)muri_bstr_s, (void*)muri_bstr_s, (void*)muri_bstr_s, (void*)muri_bstr_s,
    (void*)muri_bstr_s, (void*)muri_bstr_s, (void*)muri_bstr_s, (void*)muri_bstr_s,
    (void*)muri_bstr_s, (void*)muri_bstr_s, (void*)muri_bstr_s,
    (void*)muri_dw_s, (void*)muri_dw_s, (void*)muri_dw_s, (void*)muri_dw_s,
    (void*)muri_getprops, (void*)muri_iseq
};

/* Guest IStream recording Write/Read pointers and storing bytes for roundtrip */
typedef struct {
    IStreamVtbl *lpVtbl;
    LONG ref;
    BYTE buf[4096];
    ULONG len;
    ULONG pos;
    int write_calls;
    int read_calls;
    int all_guest_heap;
} RecordStream;

static HRESULT WINAPI rs_qi(IStream *s, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_ISequentialStream) || IsEqualIID(i, &IID_IStream)) {
        InterlockedIncrement(&((RecordStream *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rs_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((RecordStream *)s)->ref); }
static ULONG WINAPI rs_rel(IStream *s) { return (ULONG)InterlockedDecrement(&((RecordStream *)s)->ref); }
static HRESULT WINAPI rs_read(IStream *s, void *pv, ULONG cb, ULONG *g)
{
    RecordStream *r = (RecordStream *)s;
    r->read_calls++;
    /* Skip checking small stack scalars (<= 28B); check payload buffer reads (> 28B or large string) */
    if (cb > 28 && !is_guest_heap_ptr(pv)) r->all_guest_heap = 0;
    ULONG avail = r->pos < r->len ? r->len - r->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) { memcpy(pv, r->buf + r->pos, n); r->pos += n; }
    if (g) *g = n;
    return n == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI rs_write(IStream *s, const void *pv, ULONG cb, ULONG *w)
{
    RecordStream *r = (RecordStream *)s;
    r->write_calls++;
    /* Check all string/kSlash writes (including 4-byte kSlash and longer strings) */
    if (!is_guest_heap_ptr(pv)) r->all_guest_heap = 0;
    if (r->len + cb <= sizeof(r->buf)) { memcpy(r->buf + r->len, pv, cb); r->len += cb; }
    if (w) *w = cb;
    return S_OK;
}
static HRESULT WINAPI rs_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *np) { (void)s; (void)d; (void)o; if (np) np->QuadPart = 0; return S_OK; }
static HRESULT WINAPI rs_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI rs_copyto(IStream *s, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)p; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI rs_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI rs_revert(IStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI rs_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI rs_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI rs_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)f; memset(st, 0, sizeof *st); return S_OK; }
static HRESULT WINAPI rs_clone(IStream *s, IStream **o) { (void)s; *o = NULL; return E_NOTIMPL; }
static IStreamVtbl g_rs_vtbl = { rs_qi, rs_ar, rs_rel, rs_read, rs_write, rs_seek, rs_setsize, rs_copyto, rs_commit, rs_revert, rs_lock, rs_unlock, rs_stat, rs_clone };

/* Guest IBindCtx checking GetObjectParam / RegisterObjectParam pszKey is guest heap */
typedef struct {
    IBindCtxVtbl *lpVtbl;
    LONG ref;
    int calls;
    int all_keys_guest_heap;
    IUnknown *stored;
} CheckBindCtx;

static HRESULT WINAPI cbc_qi(IBindCtx *s, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IBindCtx)) {
        InterlockedIncrement(&((CheckBindCtx *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cbc_ar(IBindCtx *s) { return (ULONG)InterlockedIncrement(&((CheckBindCtx *)s)->ref); }
static ULONG WINAPI cbc_rel(IBindCtx *s) { return (ULONG)InterlockedDecrement(&((CheckBindCtx *)s)->ref); }
static HRESULT WINAPI cbc_regobj(IBindCtx *s, IUnknown *u) { (void)s; (void)u; return S_OK; }
static HRESULT WINAPI cbc_revobj(IBindCtx *s, IUnknown *u) { (void)s; (void)u; return S_OK; }
static HRESULT WINAPI cbc_relb(IBindCtx *s) { (void)s; return S_OK; }
static HRESULT WINAPI cbc_setbo(IBindCtx *s, BIND_OPTS *b) { (void)s; (void)b; return S_OK; }
static HRESULT WINAPI cbc_getbo(IBindCtx *s, BIND_OPTS *b) { (void)s; (void)b; return S_OK; }
static HRESULT WINAPI cbc_getrot(IBindCtx *s, IRunningObjectTable **r) { (void)s; *r = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cbc_regparam(IBindCtx *s, LPOLESTR key, IUnknown *u)
{
    CheckBindCtx *c = (CheckBindCtx *)s;
    c->calls++;
    if (!is_guest_heap_ptr(key)) c->all_keys_guest_heap = 0;
    if (c->stored) IUnknown_Release(c->stored);
    c->stored = u;
    if (u) IUnknown_AddRef(u);
    return S_OK;
}
static HRESULT WINAPI cbc_getparam(IBindCtx *s, LPOLESTR key, IUnknown **o)
{
    CheckBindCtx *c = (CheckBindCtx *)s;
    c->calls++;
    if (!is_guest_heap_ptr(key)) c->all_keys_guest_heap = 0;
    if (c->stored) { IUnknown_AddRef(c->stored); *o = c->stored; return S_OK; }
    *o = NULL;
    return E_FAIL;
}
static HRESULT WINAPI cbc_enumparam(IBindCtx *s, IEnumString **e) { (void)s; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cbc_revparam(IBindCtx *s, LPOLESTR key) { (void)s; (void)key; return S_OK; }
static IBindCtxVtbl g_cbc_vtbl = { cbc_qi, cbc_ar, cbc_rel, cbc_regobj, cbc_revobj, cbc_relb, cbc_setbo, cbc_getbo, cbc_getrot, cbc_regparam, cbc_getparam, cbc_enumparam, cbc_revparam };

/* Guest IBindStatusCallback checking OnProgress szStatusText is guest heap */
typedef struct {
    IBindStatusCallbackVtbl *lpVtbl;
    LONG ref;
    int progress_calls;
    int all_guest_heap;
} CheckBsc;
static HRESULT WINAPI cbsc_qi(IBindStatusCallback *s, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IBindStatusCallback)) {
        InterlockedIncrement(&((CheckBsc *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cbsc_ar(IBindStatusCallback *s) { return (ULONG)InterlockedIncrement(&((CheckBsc *)s)->ref); }
static ULONG WINAPI cbsc_rel(IBindStatusCallback *s) { return (ULONG)InterlockedDecrement(&((CheckBsc *)s)->ref); }
static HRESULT WINAPI cbsc_start(IBindStatusCallback *s, DWORD r, IBinding *b) { (void)s; (void)r; (void)b; return S_OK; }
static HRESULT WINAPI cbsc_prio(IBindStatusCallback *s, LONG *p) { (void)s; *p = 0; return S_OK; }
static HRESULT WINAPI cbsc_low(IBindStatusCallback *s, DWORD r) { (void)s; (void)r; return S_OK; }
static HRESULT WINAPI cbsc_prog(IBindStatusCallback *s, ULONG p, ULONG pm, ULONG code, LPCWSTR txt)
{
    CheckBsc *b = (CheckBsc *)s; (void)p; (void)pm; (void)code;
    if (txt) {
        b->progress_calls++;
        if (!is_guest_heap_ptr(txt)) b->all_guest_heap = 0;
    }
    return S_OK;
}
static HRESULT WINAPI cbsc_stop(IBindStatusCallback *s, HRESULT hr, LPCWSTR err)
{
    CheckBsc *b = (CheckBsc *)s; (void)hr;
    if (err && !is_guest_heap_ptr(err)) b->all_guest_heap = 0;
    return S_OK;
}
static HRESULT WINAPI cbsc_getbi(IBindStatusCallback *s, DWORD *f, BINDINFO *bi) { (void)s; *f = 0; (void)bi; return S_OK; }
static HRESULT WINAPI cbsc_data(IBindStatusCallback *s, DWORD f, DWORD sz, FORMATETC *fe, STGMEDIUM *m) { (void)s; (void)f; (void)sz; (void)fe; (void)m; return S_OK; }
static HRESULT WINAPI cbsc_obj(IBindStatusCallback *s, REFIID i, IUnknown *u) { (void)s; (void)i; (void)u; return S_OK; }
static IBindStatusCallbackVtbl g_cbsc_vtbl = { cbsc_qi, cbsc_ar, cbsc_rel, cbsc_start, cbsc_prio, cbsc_low, cbsc_prog, cbsc_stop, cbsc_getbi, cbsc_data, cbsc_obj };

/* Guest IClassFactory + IInternetProtocolInfo checking ParseUrl/CombineUrl pointers & unmap pcchResult */
static const GUID kIID_IInternetProtocolInfo = { 0x79eac9ec,0xbaf9,0x11ce,{0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b} };
typedef struct {
    void **vtbl;
    LONG ref;
    int parse_calls;
    int combine_calls;
    int all_guest_heap;
    void *unmap_pcch;
} MockProtoInfo;

static HRESULT WINAPI mpi_qi(void *s, REFIID i, void **o)
{
    MockProtoInfo *m = (MockProtoInfo *)s;
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IClassFactory) || IsEqualIID(i, &kIID_IInternetProtocolInfo)) {
        InterlockedIncrement(&m->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mpi_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockProtoInfo *)s)->ref); }
static ULONG WINAPI mpi_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockProtoInfo *)s)->ref); }
static HRESULT WINAPI mpi_parse(void *s, LPCWSTR url, DWORD act, DWORD f, LPWSTR res, DWORD cch, DWORD *pcch, DWORD rsv)
{
    MockProtoInfo *m = (MockProtoInfo *)s; (void)act; (void)f; (void)res; (void)cch; (void)pcch; (void)rsv;
    m->parse_calls++;
    if (!is_guest_heap_ptr(url)) m->all_guest_heap = 0;
    if (m->unmap_pcch) { VirtualFree(m->unmap_pcch, 0, MEM_RELEASE); m->unmap_pcch = NULL; }
    return (HRESULT)0x800C0011u; /* INET_E_DEFAULT_ACTION */
}
static HRESULT WINAPI mpi_combine(void *s, LPCWSTR base, LPCWSTR rel, DWORD f, LPWSTR res, DWORD cch, DWORD *pcch, DWORD rsv)
{
    MockProtoInfo *m = (MockProtoInfo *)s; (void)f; (void)cch; (void)pcch; (void)rsv;
    m->combine_calls++;
    if (!is_guest_heap_ptr(base) || !is_guest_heap_ptr(rel) || !is_guest_heap_ptr(res))
        m->all_guest_heap = 0;
    return (HRESULT)0x800C0011u; /* INET_E_DEFAULT_ACTION */
}
static HRESULT WINAPI mpi_cmp(void *s, LPCWSTR a, LPCWSTR b, DWORD f) { (void)s; (void)a; (void)b; (void)f; return (HRESULT)0x800C0011u; }
static HRESULT WINAPI mpi_qinfo(void *s, LPCWSTR u, DWORD o, DWORD f, void *b, DWORD cb, DWORD *pcb, DWORD r) { (void)s; (void)u; (void)o; (void)f; (void)b; (void)cb; (void)pcb; (void)r; return (HRESULT)0x800C0011u; }
static void *g_mpi_vtbl[] = { (void*)mpi_qi, (void*)mpi_ar, (void*)mpi_rel, (void*)mpi_parse, (void*)mpi_combine, (void*)mpi_cmp, (void*)mpi_qinfo };

static void test_urlmon(void)
{
    HMODULE hUrl = LoadLibraryA("urlmon.dll");
    CHECK(hUrl != NULL, "load urlmon.dll");
    if (!hUrl) return;

    typedef HRESULT (WINAPI *fn_ciub)(IUri *, DWORD, DWORD_PTR, IUriBuilder **);
    typedef HRESULT (WINAPI *fn_curi)(LPCWSTR, DWORD, DWORD_PTR, IUri **);
    typedef HRESULT (WINAPI *fn_ccomb)(IUri *, IUri *, DWORD, IUri **, DWORD_PTR);
    typedef HRESULT (WINAPI *fn_cparse)(LPCWSTR, PARSEACTION, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
    typedef HRESULT (WINAPI *fn_cparsei)(IUri *, PARSEACTION, DWORD, LPWSTR, DWORD, DWORD *, DWORD_PTR);
    typedef HRESULT (WINAPI *fn_gsess)(DWORD, IInternetSession **, DWORD);
    typedef HRESULT (WINAPI *fn_cumx2)(IMoniker *, IUri *, IMoniker **, DWORD);
    typedef HRESULT (WINAPI *fn_cumx)(IMoniker *, LPCWSTR, IMoniker **, DWORD);
    typedef HRESULT (WINAPI *fn_rmtc)(IBindCtx *, UINT, LPCSTR *, CLSID *, DWORD);
    typedef HRESULT (WINAPI *fn_fmtc)(IBindCtx *, LPCSTR, CLSID *, DWORD);
    typedef HRESULT (WINAPI *fn_rbsc)(IBindCtx *, IBindStatusCallback *, IBindStatusCallback **, DWORD);

    fn_ciub pCIUB = (fn_ciub)GetProcAddress(hUrl, "CreateIUriBuilder");
    fn_curi pCUri = (fn_curi)GetProcAddress(hUrl, "CreateUri");
    fn_ccomb pCComb = (fn_ccomb)GetProcAddress(hUrl, "CoInternetCombineIUri");
    fn_cparse pCParse = (fn_cparse)GetProcAddress(hUrl, "CoInternetParseUrl");
    fn_cparsei pCParseI = (fn_cparsei)GetProcAddress(hUrl, "CoInternetParseIUri");
    fn_gsess pGSess = (fn_gsess)GetProcAddress(hUrl, "CoInternetGetSession");
    fn_cumx2 pCUMX2 = (fn_cumx2)GetProcAddress(hUrl, "CreateURLMonikerEx2");
    fn_cumx pCUMX = (fn_cumx)GetProcAddress(hUrl, "CreateURLMonikerEx");
    fn_rmtc pRMTC = (fn_rmtc)GetProcAddress(hUrl, "RegisterMediaTypeClass");
    fn_fmtc pFMTC = (fn_fmtc)GetProcAddress(hUrl, "FindMediaTypeClass");
    fn_rbsc pRBSC = (fn_rbsc)GetProcAddress(hUrl, "RegisterBindStatusCallback");

    /* 1. SIB-H16P-2: truncated 25-slot IUri vtable at page boundary -> E_INVALIDARG (no SIGSEGV) */
    if (pCIUB) {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pages != NULL, "VirtualAlloc 2 pages for SIB-H16P-2");
        if (pages) {
            DWORD oldp = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            void **trunc_vtbl = (void **)(pages + 4096 - 25 * sizeof(void *));
            memcpy(trunc_vtbl, g_muri_vtbl, 25 * sizeof(void *));
            MockUri bad_uri = { trunc_vtbl, 1, NULL, NULL, NULL };
            IUriBuilder *b = NULL;
            HRESULT hr = pCIUB((IUri *)&bad_uri, 0, 0, &b);
            CHECK(hr == E_INVALIDARG && b == NULL, "SIB-H16P-2 CreateIUriBuilder 25-slot vtable -> E_INVALIDARG (hr=0x%lx)", (unsigned long)hr);
            VirtualFree(pages, 0, MEM_RELEASE);
        }

        /* SIB-H16P-2: valid IUri whose GetProperties unmaps ppIUriBuilder -> E_POINTER */
        IUriBuilder **out_page = (IUriBuilder **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (out_page) {
            MockUri unmap_uri = { g_muri_vtbl, 1, out_page, NULL, NULL };
            HRESULT hr = pCIUB((IUri *)&unmap_uri, 0, 0, out_page);
            CHECK(hr == E_POINTER, "SIB-H16P-2 CreateIUriBuilder unmapped out -> E_POINTER (hr=0x%lx)", (unsigned long)hr);
        }
    }

    /* 2. SIB-H16CB2-16: IUri PersistStream Save/Load guest-heap staging (incl. kSlash via IMarshal) */
    if (pCUri) {
        IUri *uri = NULL;
        CHECK(SUCCEEDED(pCUri(L"http://example.com", Uri_CREATE_CANONICALIZE, 0, &uri)) && uri, "CreateUri");
        if (uri) {
            IMarshal *im = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)uri, &IID_IMarshal, (void **)&im)) && im) {
                RecordStream rs = { &g_rs_vtbl, 1, {0}, 0, 0, 0, 0, 1 };
                HRESULT hr = im->lpVtbl->MarshalInterface(im, (IStream *)&rs, &IID_IUri, uri, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
                CHECK(hr == S_OK && rs.write_calls > 0 && rs.all_guest_heap,
                      "SIB-H16CB2-16 IUri Marshal/Save staged all writes in guest heap (hr=0x%lx w=%d ok=%d)",
                      (unsigned long)hr, rs.write_calls, rs.all_guest_heap);

                /* Roundtrip Unmarshal/Load */
                void *unm = NULL;
                hr = im->lpVtbl->UnmarshalInterface(im, (IStream *)&rs, &IID_IUri, &unm);
                CHECK(hr == S_OK && unm != NULL && rs.read_calls > 0 && rs.all_guest_heap,
                      "SIB-H16CB2-16 IUri Unmarshal/Load staged raw buffer in guest heap (hr=0x%lx r=%d ok=%d)",
                      (unsigned long)hr, rs.read_calls, rs.all_guest_heap);
                if (unm) IUnknown_Release((IUnknown *)unm);
                IUnknown_Release((IUnknown *)im);
            }
            IUnknown_Release((IUnknown *)uri);
        }
    }

    /* 3. SIB-H16CB2-16: RegisterMediaTypeClass / FindMediaTypeClass guest-heap kBagKey */
    if (pRMTC && pFMTC) {
        CheckBindCtx cbc = { &g_cbc_vtbl, 1, 0, 1, NULL };
        LPCSTR types[1] = { "text/x-tt-test" };
        CLSID clsid = { 0xabcdef01,0x2222,0x3333,{0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb} };
        HRESULT hr = pRMTC((IBindCtx *)&cbc, 1, types, &clsid, 0);
        CHECK(hr == S_OK && cbc.calls >= 2 && cbc.all_keys_guest_heap,
              "SIB-H16CB2-16 RegisterMediaTypeClass staged kBagKey in guest heap (hr=0x%lx calls=%d ok=%d)",
              (unsigned long)hr, cbc.calls, cbc.all_keys_guest_heap);
        CLSID got = {0};
        hr = pFMTC((IBindCtx *)&cbc, "text/x-tt-test", &got, 0);
        CHECK(hr == S_OK && IsEqualGUID(&got, &clsid) && cbc.all_keys_guest_heap,
              "SIB-H16CB2-16 FindMediaTypeClass staged kBagKey in guest heap (hr=0x%lx ok=%d)",
              (unsigned long)hr, cbc.all_keys_guest_heap);
        /* Non-bag fallback must still resolve built-in MIME type via GetClassFileOrMime */
        CLSID got_html = {0}, ref_html = {0};
        HRESULT hr_ref = pFMTC(NULL, "text/html", &ref_html, 0);
        hr = pFMTC((IBindCtx *)&cbc, "text/html", &got_html, 0);
        CHECK(hr == hr_ref && IsEqualGUID(&got_html, &ref_html),
              "FindMediaTypeClass(pBC, text/html) matches non-pBC fallback (hr=0x%lx ref=0x%lx)",
              (unsigned long)hr, (unsigned long)hr_ref);
        if (cbc.stored) IUnknown_Release(cbc.stored);
    }

    /* 4. SIB-H16CB2-16 + SIB-H16IO-23: IInternetProtocolInfo ParseUrl / CombineUrl guest staging & unmap pcchResult */
    if (pGSess && pCParse && pCParseI && pCComb && pCUri) {
        IInternetSession *sess = NULL;
        CHECK(SUCCEEDED(pGSess(0, &sess, 0)) && sess, "CoInternetGetSession");
        if (sess) {
            MockProtoInfo mpi = { g_mpi_vtbl, 1, 0, 0, 1, NULL };
            static const GUID kNsClsid = { 0x77771440,0x1111,0x2222,{0x33,0x44,0x55,0x66,0x77,0x88,0x99,0x00} };
            HRESULT hr = sess->lpVtbl->RegisterNameSpace(sess, (IClassFactory *)&mpi, &kNsClsid, L"ttp128", 0, NULL, 0);
            CHECK(hr == S_OK, "RegisterNameSpace ttp128");
            if (hr == S_OK) {
                WCHAR out[256] = {0}; DWORD got = 0;
                hr = pCParse(L"ttp128://host/path", PARSE_CANONICALIZE, 0, out, 256, &got, 0);
                CHECK(mpi.parse_calls >= 1 && mpi.all_guest_heap,
                      "SIB-H16CB2-16 CoInternetParseUrl staged url in guest heap (calls=%d ok=%d)", mpi.parse_calls, mpi.all_guest_heap);

                IUri *u1 = NULL, *u2 = NULL, *uc = NULL;
                if (SUCCEEDED(pCUri(L"ttp128://host/dir/a", Uri_CREATE_CANONICALIZE, 0, &u1)) &&
                    SUCCEEDED(pCUri(L"b", Uri_CREATE_ALLOW_RELATIVE, 0, &u2))) {
                    hr = pCParseI(u1, PARSE_CANONICALIZE, 0, out, 256, &got, 0);
                    CHECK(mpi.parse_calls >= 2 && mpi.all_guest_heap,
                          "SIB-H16CB2-16 CoInternetParseIUri staged url in guest heap (calls=%d ok=%d)", mpi.parse_calls, mpi.all_guest_heap);

                    hr = pCComb(u1, u2, 0, &uc, 0);
                    CHECK(mpi.combine_calls >= 1 && mpi.all_guest_heap,
                          "SIB-H16CB2-16 CoInternetCombineIUri staged base/rel/cbuf in guest heap (calls=%d ok=%d)", mpi.combine_calls, mpi.all_guest_heap);
                    if (uc) IUnknown_Release((IUnknown *)uc);
                    IUnknown_Release((IUnknown *)u1);
                    IUnknown_Release((IUnknown *)u2);
                }

                /* SIB-H16IO-23: CoInternetParseUrl post-AppCall *pcchResult = 0 after ParseUrl unmaps pcchResult */
                DWORD *pcch_page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (pcch_page) {
                    mpi.unmap_pcch = pcch_page;
                    hr = pCParse(L"ttp128://host/path", (PARSEACTION)2 /* PARSE_FRIENDLY */, 0, out, 256, pcch_page, 0);
                    CHECK(hr == E_POINTER, "SIB-H16IO-23 CoInternetParseUrl unmapped pcchResult -> E_POINTER (hr=0x%lx)", (unsigned long)hr);
                }

                sess->lpVtbl->UnregisterNameSpace(sess, (IClassFactory *)&mpi, L"ttp128");
            }
            IUnknown_Release((IUnknown *)sess);
        }
    }

    /* 5. SIB-H16CB2-16: URLMoniker::BindToStorage (about:blank) OnProgress guest-heap strings */
    if (pCUMX && pRBSC) {
        IMoniker *mk = NULL;
        if (SUCCEEDED(pCUMX(NULL, L"about:blank", &mk, 1 /* URL_MK_UNIFORM */)) && mk) {
            IBindCtx *bc = NULL;
            if (SUCCEEDED(CreateBindCtx(0, &bc)) && bc) {
                CheckBsc bsc = { &g_cbsc_vtbl, 1, 0, 1 };
                pRBSC(bc, (IBindStatusCallback *)&bsc, NULL, 0);
                IStream *stm = NULL;
                HRESULT hr = mk->lpVtbl->BindToStorage(mk, bc, NULL, &IID_IStream, (void **)&stm);
                CHECK(SUCCEEDED(hr) && stm != NULL, "URLMoniker about:blank BindToStorage hr=0x%lx", (unsigned long)hr);
                CHECK(bsc.progress_calls >= 3 && bsc.all_guest_heap,
                      "SIB-H16CB2-16 BindToStorage about:blank staged OnProgress text in guest heap (calls=%d ok=%d)",
                      bsc.progress_calls, bsc.all_guest_heap);
                if (stm) IStream_Release(stm);
                IUnknown_Release((IUnknown *)bc);
            }
            IUnknown_Release((IUnknown *)mk);
        }
    }

    /* 6. SIB-H16IO-23: combine_uris_impl & CreateURLMonikerEx2 post-AppCall raw *ppOut / *ppmk */
    if (pCComb && pCUri) {
        IUri *base = NULL;
        if (SUCCEEDED(pCUri(L"http://example.com/", Uri_CREATE_CANONICALIZE, 0, &base)) && base) {
            IUri **out_page = (IUri **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (out_page) {
                MockUri unmap_rel = { g_muri_vtbl, 1, NULL, out_page, NULL };
                HRESULT hr = pCComb(base, (IUri *)&unmap_rel, 0, out_page, 0);
                CHECK(hr == E_POINTER, "SIB-H16IO-23 combine_uris_impl unmapped ppOut -> E_POINTER (hr=0x%lx)", (unsigned long)hr);
            }
            IUnknown_Release((IUnknown *)base);
        }
    }
    if (pCUMX2) {
        IMoniker **mk_page = (IMoniker **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (mk_page) {
            MockUri unmap_u = { g_muri_vtbl, 1, NULL, NULL, mk_page };
            HRESULT hr = pCUMX2(NULL, (IUri *)&unmap_u, mk_page, 1 /* URL_MK_UNIFORM */);
            CHECK(hr == E_POINTER, "SIB-H16IO-23 CreateURLMonikerEx2 unmapped ppmk -> E_POINTER (hr=0x%lx)", (unsigned long)hr);
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_shcore_selfpin();
    test_services();
    test_uiautomation();
    test_msctf();
    test_urlmon();
    CoUninitialize();
    printf("test_p128_webui_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) puts("TEST_P128_WEBUI_1440 OK");
    return g_fail ? 1 : 0;
}
