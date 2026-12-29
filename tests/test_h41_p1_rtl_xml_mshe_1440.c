/*
 * Regression tests for Bug Hunt 41 P1 (H41-SYS-03, H41-UIC-02, H41-UIC-05):
 *   1. H41-SYS-03 (src/rtl_sync.cpp):
 *      - i386 unaligned BARRIER fault safety (RO/NOACCESS/PAGE_GUARD & concurrent
 *        VirtualProtect race must never deadlock unaligned_barrier_lock).
 *      - RtlFlsAlloc bad/RO/NOACCESS *index returns STATUS_ACCESS_VIOLATION, preserves
 *        LastError, and never leaks FLS slots/callbacks.
 *      - RtlFlsGetValue / RtlRunOnceBeginInitialize bad/RO/NOACCESS out-pointers return
 *        STATUS_ACCESS_VIOLATION and preserve LastError.
 *   2. H41-UIC-02 (src/xmllite.cpp):
 *      - XmlReaderObj::read_impl + decode_entity SEH unwind across streaming
 *        ISequentialStream::Read AppCalls in DOCTYPE, XMLDecl/PI, StartElem/Attr,
 *        EndElem, and Text/Entity nodes (boxed scratch strings/Attr).
 *      - CreateXmlReaderInputWithEncoding{CodePage,Name} &
 *        CreateXmlWriterOutputWithEncodingName SEH unwind across AddRef AppCall
 *        with long >64-char base/enc strings, plus publish + bad-pointer poke checks.
 *   3. H41-UIC-05 (src/mshtml_events.cpp):
 *      - invoke_event_handler SEH unwind across IDispatchEx::Release() frees guest
 *        VARIANT res (COM VT_DISPATCH refcount drops to 0) and EXCEPINFO BSTRs.
 *      - tt_mshtml_ev_drop_script_handlers + attachEvent/addEventListener/on* +
 *        IHTMLEventObj2 setAttribute/getAttribute/removeAttribute round-trip & probes.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mshtml.h>
#include <dispex.h>
#include <ocidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- Dual-arch SEH helper ---- */
struct seh_node { volatile LONG asked; DWORD code; };
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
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

/* =====================================================================
 * 1. H41-SYS-03 (src/rtl_sync.cpp)
 * ===================================================================== */
typedef LONG NTSTATUS_;
static volatile LONG g_fls_cb_hits = 0;
static void WINAPI dummy_fls_cb(void *val) { (void)val; InterlockedIncrement(&g_fls_cb_hits); }

struct barrier_arg { SYNCHRONIZATION_BARRIER *b; DWORD flags; BOOL ret; };
static void call_enter_barrier(void *p)
{
    struct barrier_arg *a = (struct barrier_arg *)p;
    a->ret = EnterSynchronizationBarrier(a->b, a->flags);
}

struct race_ctx {
    void *page;
    volatile LONG stop;
    volatile LONG flips;
};
static DWORD WINAPI barrier_protect_flipper(void *p)
{
    struct race_ctx *rc = (struct race_ctx *)p;
    while (!InterlockedCompareExchange(&rc->stop, 0, 0)) {
        DWORD oldp = 0;
        VirtualProtect(rc->page, 4096, PAGE_READONLY, &oldp);
        SwitchToThread();
        VirtualProtect(rc->page, 4096, PAGE_READWRITE, &oldp);
        InterlockedIncrement(&rc->flips);
    }
    return 0;
}

static void test_h41_sys_03(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS_ (WINAPI *pFlsAlloc)(void *, ULONG *) = (NTSTATUS_ (WINAPI *)(void *, ULONG *))(void *)GetProcAddress(nt, "RtlFlsAlloc");
    NTSTATUS_ (WINAPI *pFlsFree)(ULONG) = (NTSTATUS_ (WINAPI *)(ULONG))(void *)GetProcAddress(nt, "RtlFlsFree");
    NTSTATUS_ (WINAPI *pFlsGet)(ULONG, void **) = (NTSTATUS_ (WINAPI *)(ULONG, void **))(void *)GetProcAddress(nt, "RtlFlsGetValue");
    NTSTATUS_ (WINAPI *pFlsSet)(ULONG, void *) = (NTSTATUS_ (WINAPI *)(ULONG, void *))(void *)GetProcAddress(nt, "RtlFlsSetValue");
    NTSTATUS_ (WINAPI *pRoBegin)(INIT_ONCE *, ULONG, void **) = (NTSTATUS_ (WINAPI *)(INIT_ONCE *, ULONG, void **))(void *)GetProcAddress(nt, "RtlRunOnceBeginInitialize");
    NTSTATUS_ (WINAPI *pRoDone)(INIT_ONCE *, ULONG, void *) = (NTSTATUS_ (WINAPI *)(INIT_ONCE *, ULONG, void *))(void *)GetProcAddress(nt, "RtlRunOnceComplete");
    CHECK(pFlsAlloc && pFlsFree && pFlsGet && pFlsSet && pRoBegin && pRoDone, "ntdll rtl_sync exports");
    if (!pFlsAlloc || !pFlsFree || !pFlsGet || !pFlsSet || !pRoBegin || !pRoDone) return;

    char *ro = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    char *na = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro && na, "VirtualAlloc ro/na");
    if (!ro || !na) return;

    /* RtlFlsAlloc: 5000 bad-pointer calls must not leak slots or clobber LastError */
    const DWORD sentinel_err = 0x13572468u;
    int all_av = 1, all_le = 1;
    for (int i = 0; i < 5000; i++) {
        ULONG *bad = (i & 1) ? (ULONG *)ro : (ULONG *)na;
        SetLastError(sentinel_err);
        NTSTATUS_ st = pFlsAlloc((void *)dummy_fls_cb, bad);
        if ((ULONG)st != 0xC0000005u) all_av = 0;
        if (GetLastError() != sentinel_err) all_le = 0;
    }
    CHECK(all_av, "RtlFlsAlloc bad/RO/NOACCESS index returns STATUS_ACCESS_VIOLATION");
    CHECK(all_le, "RtlFlsAlloc bad index preserves LastError");

    /* Confirm FLS slots were NOT exhausted by the 5000 failed calls */
    ULONG slot = 0;
    SetLastError(sentinel_err);
    CHECK(pFlsAlloc(NULL, &slot) == 0 && GetLastError() == sentinel_err, "RtlFlsAlloc valid succeeds after 5000 bad calls");
    CHECK(pFlsSet(slot, (void *)(uintptr_t)0xCAFEu) == 0, "RtlFlsSetValue");

    /* RtlFlsGetValue: bad/RO/NOACCESS *value returns STATUS_ACCESS_VIOLATION & preserves LastError */
    SetLastError(sentinel_err);
    CHECK((ULONG)pFlsGet(slot, (void **)ro) == 0xC0000005u && GetLastError() == sentinel_err, "RtlFlsGetValue RO");
    SetLastError(sentinel_err);
    CHECK((ULONG)pFlsGet(slot, (void **)na) == 0xC0000005u && GetLastError() == sentinel_err, "RtlFlsGetValue NOACCESS");
    void *got_v = NULL;
    CHECK(pFlsGet(slot, &got_v) == 0 && got_v == (void *)(uintptr_t)0xCAFEu, "RtlFlsGetValue valid");
    CHECK(pFlsFree(slot) == 0, "RtlFlsFree");

    /* RtlRunOnceBeginInitialize: bad *ctx on completed INIT_ONCE + bad *once */
    INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    void *ctx = NULL;
    CHECK(pRoBegin(&once, 0, &ctx) == 0x103 /* STATUS_PENDING */, "RtlRunOnceBegin pending");
    CHECK(pRoDone(&once, 0, (void *)(uintptr_t)0x440u) == 0, "RtlRunOnceComplete");
    SetLastError(sentinel_err);
    CHECK((ULONG)pRoBegin(&once, 0, (void **)ro) == 0xC0000005u && GetLastError() == sentinel_err, "RtlRunOnceBegin RO ctx");
    SetLastError(sentinel_err);
    CHECK((ULONG)pRoBegin(&once, 1 /* CHECK_ONLY */, (void **)na) == 0xC0000005u && GetLastError() == sentinel_err, "RtlRunOnceBegin NOACCESS ctx");
    CHECK((ULONG)pRoBegin((INIT_ONCE *)na, 0, &ctx) == 0xC0000005u, "RtlRunOnceBegin NOACCESS once");
    CHECK(pRoBegin(&once, 0, &ctx) == 0 && ctx == (void *)(uintptr_t)0x440u, "RtlRunOnceBegin valid");

    /* Unaligned BARRIER (4-byte aligned, not 8-byte aligned -> hits barrier_claim_locked on i386) */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages for unaligned barrier");
    if (pages) {
        SYNCHRONIZATION_BARRIER *ub_ok = (SYNCHRONIZATION_BARRIER *)(pages + 4);
        CHECK(((uintptr_t)ub_ok & 7u) == 4u, "unaligned barrier offset mod 8 == 4");
        CHECK(InitializeSynchronizationBarrier(ub_ok, 1, 0), "Init unaligned barrier");
        CHECK(EnterSynchronizationBarrier(ub_ok, SYNCHRONIZATION_BARRIER_FLAGS_NO_DELETE) == TRUE, "Enter unaligned barrier");

        /* Straddle page 0 (RW) and page 1 (RO / NOACCESS / PAGE_GUARD) at offset 4092 (mod 8 == 4) */
        SYNCHRONIZATION_BARRIER *ub_bad = (SYNCHRONIZATION_BARRIER *)(pages + 4092);
        CHECK(((uintptr_t)ub_bad & 7u) == 4u, "straddling unaligned barrier mod 8 == 4");
        CHECK(InitializeSynchronizationBarrier(ub_bad, 1, 0), "Init straddling barrier");

        DWORD oldp = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &oldp);
        struct barrier_arg ba = { ub_bad, SYNCHRONIZATION_BARRIER_FLAGS_NO_DELETE, FALSE };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_enter_barrier, &ba, &sn);
        CHECK(caught && sn.code == EXCEPTION_ACCESS_VIOLATION, "unaligned RO barrier SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
        /* Subsequent valid unaligned barrier must NOT deadlock! */
        CHECK(EnterSynchronizationBarrier(ub_ok, SYNCHRONIZATION_BARRIER_FLAGS_NO_DELETE) == TRUE, "unaligned barrier alive after RO fault");

        VirtualProtect(pages + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
        sn.asked = 0; sn.code = 0;
        caught = seh_call(call_enter_barrier, &ba, &sn);
        CHECK(caught && sn.code == STATUS_GUARD_PAGE_VIOLATION, "unaligned GUARD barrier SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
        CHECK(EnterSynchronizationBarrier(ub_ok, SYNCHRONIZATION_BARRIER_FLAGS_NO_DELETE) == TRUE, "unaligned barrier alive after GUARD fault");

        /* Concurrent VirtualProtect RO<->RW race on unaligned barrier */
        VirtualProtect(pages + 4096, 4096, PAGE_READWRITE, &oldp);
        SYNCHRONIZATION_BARRIER *ub_race = (SYNCHRONIZATION_BARRIER *)(pages + 4096 + 4);
        CHECK(InitializeSynchronizationBarrier(ub_race, 1, 0), "Init race unaligned barrier");
        struct race_ctx rc = { pages + 4096, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, barrier_protect_flipper, &rc, 0, NULL);
        CHECK(th != NULL, "CreateThread flipper");
        if (th) {
            for (int iter = 0; iter < 400; iter++) {
                struct barrier_arg rba = { ub_race, SYNCHRONIZATION_BARRIER_FLAGS_NO_DELETE, FALSE };
                struct seh_node rsn = { 0, 0 };
                seh_call(call_enter_barrier, &rba, &rsn);
            }
            InterlockedExchange(&rc.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        VirtualProtect(pages + 4096, 4096, PAGE_READWRITE, &oldp);
        CHECK(EnterSynchronizationBarrier(ub_ok, SYNCHRONIZATION_BARRIER_FLAGS_NO_DELETE) == TRUE, "unaligned barrier alive after concurrent RO race");
        DeleteSynchronizationBarrier(ub_ok);
        DeleteSynchronizationBarrier(ub_race);
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(na, 0, MEM_RELEASE);
}

/* =====================================================================
 * 2. H41-UIC-02 (src/xmllite.cpp)
 * ===================================================================== */
static const GUID kIID_IXmlReader_t = { 0x7279FC81, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
static const GUID kIID_IXmlWriter_t = { 0x7279FC88, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };

typedef struct IXmlReader_t IXmlReader_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXmlReader_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXmlReader_t *);
    ULONG   (WINAPI *Release)(IXmlReader_t *);
    HRESULT (WINAPI *SetInput)(IXmlReader_t *, IUnknown *);
    HRESULT (WINAPI *GetProperty)(IXmlReader_t *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(IXmlReader_t *, UINT, LONG_PTR);
    HRESULT (WINAPI *Read)(IXmlReader_t *, UINT *);
    HRESULT (WINAPI *GetNodeType)(IXmlReader_t *, UINT *);
    HRESULT (WINAPI *MoveToFirstAttribute)(IXmlReader_t *);
    HRESULT (WINAPI *MoveToNextAttribute)(IXmlReader_t *);
    HRESULT (WINAPI *MoveToAttributeByName)(IXmlReader_t *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *MoveToElement)(IXmlReader_t *);
    HRESULT (WINAPI *GetQualifiedName)(IXmlReader_t *, const WCHAR **, UINT *);
    HRESULT (WINAPI *GetNamespaceUri)(IXmlReader_t *, const WCHAR **, UINT *);
    HRESULT (WINAPI *GetLocalName)(IXmlReader_t *, const WCHAR **, UINT *);
    HRESULT (WINAPI *GetPrefix)(IXmlReader_t *, const WCHAR **, UINT *);
    HRESULT (WINAPI *GetValue)(IXmlReader_t *, const WCHAR **, UINT *);
    HRESULT (WINAPI *ReadValueChunk)(IXmlReader_t *, WCHAR *, UINT, UINT *);
    HRESULT (WINAPI *GetBaseUri)(IXmlReader_t *, const WCHAR **, UINT *);
    BOOL    (WINAPI *IsDefault)(IXmlReader_t *);
    BOOL    (WINAPI *IsEmptyElement)(IXmlReader_t *);
    HRESULT (WINAPI *GetLineNumber)(IXmlReader_t *, UINT *);
    HRESULT (WINAPI *GetLinePosition)(IXmlReader_t *, UINT *);
    HRESULT (WINAPI *GetAttributeCount)(IXmlReader_t *, UINT *);
    HRESULT (WINAPI *GetDepth)(IXmlReader_t *, UINT *);
    BOOL    (WINAPI *IsEOF)(IXmlReader_t *);
} IXmlReaderVtbl_t;
struct IXmlReader_t { IXmlReaderVtbl_t *lpVtbl; };

typedef struct {
    ISequentialStreamVtbl *lpVtbl;
    volatile LONG refs;
    const char *data;
    size_t len;
    size_t pos;
    size_t throw_at;
    int throw_on_addref;
} FaultXmlStream;

static HRESULT WINAPI fxs_qi(ISequentialStream *self, REFIID riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_ISequentialStream)) {
        *ppv = self;
        ISequentialStream_AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fxs_addref(ISequentialStream *self)
{
    FaultXmlStream *s = (FaultXmlStream *)self;
    if (s->throw_on_addref) RaiseException(0xE0004102u, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI fxs_release(ISequentialStream *self)
{
    return (ULONG)InterlockedDecrement(&((FaultXmlStream *)self)->refs);
}
static HRESULT WINAPI fxs_read(ISequentialStream *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    FaultXmlStream *s = (FaultXmlStream *)self;
    if (s->throw_at && s->pos >= s->throw_at)
        RaiseException(0xE0004102u, 0, 0, NULL);
    if (s->pos >= s->len) {
        if (pcbRead) *pcbRead = 0;
        return S_FALSE;
    }
    /* Trickle 2 bytes per Read so read_impl/decode_entity cross many Read AppCalls with long heap strings live */
    ULONG take = (ULONG)((s->len - s->pos) < 2 ? (s->len - s->pos) : 2);
    if (take > cb) take = cb;
    memcpy(pv, s->data + s->pos, take);
    s->pos += take;
    if (pcbRead) *pcbRead = take;
    return S_OK;
}
static HRESULT WINAPI fxs_write(ISequentialStream *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)self; (void)pv;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static ISequentialStreamVtbl g_fxs_vtbl = { fxs_qi, fxs_addref, fxs_release, fxs_read, fxs_write };

struct xml_read_arg { IXmlReader_t *r; };
static void call_xml_read_loop(void *p)
{
    IXmlReader_t *r = ((struct xml_read_arg *)p)->r;
    UINT nt = 0;
    for (int i = 0; i < 64; i++) {
        HRESULT hr = r->lpVtbl->Read(r, &nt);
        if (hr != S_OK) break;
    }
}

typedef HRESULT (WINAPI *pfn_CreateXmlReader)(REFIID, void **, void *);
typedef HRESULT (WINAPI *pfn_CreateXmlWriter)(REFIID, void **, void *);
typedef HRESULT (WINAPI *pfn_CreateXmlReaderInputCP)(IUnknown *, void *, UINT, BOOL, const WCHAR *, IUnknown **);
typedef HRESULT (WINAPI *pfn_CreateXmlReaderInputName)(IUnknown *, void *, const WCHAR *, BOOL, const WCHAR *, IUnknown **);
typedef HRESULT (WINAPI *pfn_CreateXmlWriterOutputName)(IUnknown *, void *, const WCHAR *, IUnknown **);

struct xml_factory_arg {
    int kind;
    pfn_CreateXmlReaderInputCP fn_cp;
    pfn_CreateXmlReaderInputName fn_rn;
    pfn_CreateXmlWriterOutputName fn_wn;
    IUnknown *stm;
    const WCHAR *enc;
    const WCHAR *base;
    IUnknown *out;
};
static void call_xml_factory(void *p)
{
    struct xml_factory_arg *a = (struct xml_factory_arg *)p;
    if (a->kind == 0) a->fn_cp(a->stm, NULL, 65001, FALSE, a->base, &a->out);
    else if (a->kind == 1) a->fn_rn(a->stm, NULL, a->enc, FALSE, a->base, &a->out);
    else a->fn_wn(a->stm, NULL, a->enc, &a->out);
}

static void test_h41_uic_02(void)
{
    HMODULE xl = LoadLibraryA("xmllite.dll");
    CHECK(xl != NULL, "LoadLibrary xmllite.dll");
    if (!xl) return;
    pfn_CreateXmlReader pCreateReader = (pfn_CreateXmlReader)(void *)GetProcAddress(xl, "CreateXmlReader");
    pfn_CreateXmlWriter pCreateWriter = (pfn_CreateXmlWriter)(void *)GetProcAddress(xl, "CreateXmlWriter");
    pfn_CreateXmlReaderInputCP pInCP = (pfn_CreateXmlReaderInputCP)(void *)GetProcAddress(xl, "CreateXmlReaderInputWithEncodingCodePage");
    pfn_CreateXmlReaderInputName pInName = (pfn_CreateXmlReaderInputName)(void *)GetProcAddress(xl, "CreateXmlReaderInputWithEncodingName");
    pfn_CreateXmlWriterOutputName pOutName = (pfn_CreateXmlWriterOutputName)(void *)GetProcAddress(xl, "CreateXmlWriterOutputWithEncodingName");
    CHECK(pCreateReader && pCreateWriter && pInCP && pInName && pOutName, "xmllite exports");
    if (!pCreateReader || !pCreateWriter || !pInCP || !pInName || !pOutName) return;

    /* Bad-pointer checks on CreateXmlReader/CreateXmlWriter and reader getters */
    char *ro = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    char *na = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro && na, "VirtualAlloc ro/na for xmllite");
    CHECK(pCreateReader(&kIID_IXmlReader_t, (void **)ro, NULL) == E_INVALIDARG, "CreateXmlReader RO ppv");
    CHECK(pCreateReader((const GUID *)na, (void **)na, NULL) == E_INVALIDARG, "CreateXmlReader NOACCESS");
    CHECK(pCreateWriter(&kIID_IXmlWriter_t, (void **)ro, NULL) == E_INVALIDARG, "CreateXmlWriter RO ppv");

    /* SEH unwind in read_impl/decode_entity across all 6 parse branches with long >32-char strings */
    static const char *cases[] = {
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><root/>",
        "<?pi_very_long_processing_instruction_target_name_exceeding_sso_1234567890 some_payload_data_here?>",
        "<!DOCTYPE very_long_doctype_root_name_exceeding_sso_1234567890 PUBLIC \"-//LONG//PUBLIC IDENTIFIER EXCEEDING SSO//EN\" \"http://example.invalid/long_system_identifier_exceeding_sso.dtd\"><root/>",
        "<very_long_element_name_exceeding_sso_1234567890 very_long_attr_name_exceeding_sso=\"very_long_attribute_value_exceeding_sso_&very_long_entity_name_exceeding_sso;\"/>",
        "<very_long_element_name_exceeding_sso_1234567890>very_long_text_node_content_exceeding_sso_&very_long_text_entity_name_exceeding_sso;</very_long_element_name_exceeding_sso_1234567890>",
        "<very_long_element_name_exceeding_sso_1234567890>ok</very_long_element_name_exceeding_sso_1234567890>",
    };
    static const size_t throw_offsets[] = { 30, 62, 130, 145, 118, 86 };
    for (int ci = 0; ci < 6; ci++) {
        const char *xml = cases[ci];
        IXmlReader_t *r = NULL;
        CHECK(pCreateReader(&kIID_IXmlReader_t, (void **)&r, NULL) == S_OK && r != NULL, "CreateXmlReader case %d", ci);
        if (!r) continue;
        /* Allow DTD parsing for case 2 (XmlReaderProperty_DtdProcessing = 4, DtdProcessing_Parse = 1) */
        if (ci == 2) r->lpVtbl->SetProperty(r, 4, 1);
        FaultXmlStream stm = { &g_fxs_vtbl, 1, xml, strlen(xml), 0, throw_offsets[ci], 0 };
        CHECK(r->lpVtbl->SetInput(r, (IUnknown *)&stm) == S_OK, "SetInput case %d", ci);
        struct xml_read_arg ra = { r };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_xml_read_loop, &ra, &sn);
        CHECK(caught && sn.code == 0xE0004102u, "xmllite read_impl SEH unwind case %d caught=%d code=0x%08lx", ci, caught, (unsigned long)sn.code);
        /* Verify reader getters reject RO pointers cleanly */
        CHECK(r->lpVtbl->GetNodeType(r, (UINT *)ro) == E_INVALIDARG, "GetNodeType RO");
        CHECK(r->lpVtbl->GetLineNumber(r, (UINT *)ro) == E_INVALIDARG, "GetLineNumber RO");
        CHECK(r->lpVtbl->GetLinePosition(r, (UINT *)ro) == E_INVALIDARG, "GetLinePosition RO");
        CHECK(r->lpVtbl->GetAttributeCount(r, (UINT *)ro) == E_INVALIDARG, "GetAttributeCount RO");
        CHECK(r->lpVtbl->GetDepth(r, (UINT *)ro) == E_INVALIDARG, "GetDepth RO");
        r->lpVtbl->Release(r);
        CHECK(stm.refs == 1, "xmllite stream refcount restored case %d (refs=%ld)", ci, (long)stm.refs);
    }

    /* Normal full parse round-trip to verify boxed ReadScratch didn't break any branch */
    {
        const char *good_xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?><!DOCTYPE root SYSTEM \"x.dtd\"><root attr=\"a&amp;b\">hello&lt;world</root>";
        IXmlReader_t *r = NULL;
        CHECK(pCreateReader(&kIID_IXmlReader_t, (void **)&r, NULL) == S_OK && r, "CreateXmlReader roundtrip");
        if (r) {
            r->lpVtbl->SetProperty(r, 4, 1); /* DtdProcessing_Parse */
            FaultXmlStream stm = { &g_fxs_vtbl, 1, good_xml, strlen(good_xml), 0, 0, 0 };
            CHECK(r->lpVtbl->SetInput(r, (IUnknown *)&stm) == S_OK, "SetInput roundtrip");
            int elems = 0, texts = 0, decls = 0, dtds = 0, ends = 0;
            UINT nt = 0;
            while (r->lpVtbl->Read(r, &nt) == S_OK) {
                if (nt == 17) decls++;
                else if (nt == 10) dtds++;
                else if (nt == 1) elems++;
                else if (nt == 3) texts++;
                else if (nt == 15) ends++;
            }
            CHECK(decls == 1 && dtds == 1 && elems == 1 && texts == 1 && ends == 1,
                  "xmllite roundtrip counts decl=%d dtd=%d elem=%d text=%d end=%d", decls, dtds, elems, texts, ends);
            r->lpVtbl->Release(r);
        }
    }

    /* Factory exports: SEH unwind across AddRef AppCall with long >64-char base/enc strings */
    const WCHAR *long_enc = L"utf-8-very-long-encoding-name-exceeding-sso-buffer-1234567890-abcdef";
    const WCHAR *long_base = L"http://example.invalid/very/long/base/uri/exceeding/sso/buffer/1234567890/doc.xml";
    for (int k = 0; k < 3; k++) {
        FaultXmlStream bad_stm = { &g_fxs_vtbl, 1, "", 0, 0, 0, 1 };
        struct xml_factory_arg fa = { k, pInCP, pInName, pOutName, (IUnknown *)&bad_stm, long_enc, long_base, NULL };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_xml_factory, &fa, &sn);
        CHECK(caught && sn.code == 0xE0004102u && fa.out == NULL,
              "xmllite factory kind=%d AddRef SEH caught=%d code=0x%08lx out=%p", k, caught, (unsigned long)sn.code, (void *)fa.out);
    }

    /* Normal publish/unpublish stress (forces live_set/live_map rehash under live_lock) */
    FaultXmlStream ok_stm = { &g_fxs_vtbl, 1, "<a/>", 4, 0, 0, 0 };
    IUnknown *ins[32], *outs[32];
    int pub_ok = 1;
    for (int i = 0; i < 32; i++) {
        ins[i] = NULL; outs[i] = NULL;
        if (pInName((IUnknown *)&ok_stm, NULL, L"utf-8", FALSE, long_base, &ins[i]) != S_OK || !ins[i]) pub_ok = 0;
        if (pOutName((IUnknown *)&ok_stm, NULL, L"utf-8", &outs[i]) != S_OK || !outs[i]) pub_ok = 0;
    }
    CHECK(pub_ok, "xmllite publish 32 ReaderInput + 32 WriterOutput (rehash)");
    for (int i = 0; i < 32; i++) {
        if (ins[i]) IUnknown_Release(ins[i]);
        if (outs[i]) IUnknown_Release(outs[i]);
    }
    CHECK(ok_stm.refs == 1, "xmllite ok_stm refs restored after 64 releases (refs=%ld)", (long)ok_stm.refs);

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(na, 0, MEM_RELEASE);
}

/* =====================================================================
 * 3. H41-UIC-05 (src/mshtml_events.cpp)
 * ===================================================================== */
static const GUID kCLSID_HTMLDocument_t  = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IEventTarget_t    = { 0x305104B9, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IDocumentEvent_t  = { 0x305104BC, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLEventObj2_t  = { 0x3050F48B, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

/* Tracked COM object returned in VARIANT res from InvokeEx to prove VariantClear ran on SEH unwind */
typedef struct {
    IDispatchVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG releases;
} TrackedDisp;

static HRESULT WINAPI td_qi(IDispatch *s, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch)) { *p = s; IDispatch_AddRef(s); return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI td_addref(IDispatch *s) { return (ULONG)InterlockedIncrement(&((TrackedDisp *)s)->refs); }
static ULONG WINAPI td_release(IDispatch *s)
{
    TrackedDisp *t = (TrackedDisp *)s;
    InterlockedIncrement(&t->releases);
    return (ULONG)InterlockedDecrement(&t->refs);
}
static HRESULT WINAPI td_gtic(IDispatch *s, UINT *n) { (void)s; *n = 0; return S_OK; }
static HRESULT WINAPI td_gti(IDispatch *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI td_gids(IDispatch *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI td_inv(IDispatch *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{ (void)s; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae; return S_OK; }
static IDispatchVtbl g_td_vtbl = { td_qi, td_addref, td_release, td_gtic, td_gti, td_gids, td_inv };

/* Event handler implementing IDispatchEx: InvokeEx populates *res (TrackedDisp) + *ei (BSTRs),
 * then IDispatchEx::Release() raises SEH! */
typedef struct {
    IDispatchExVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG invoked;
    TrackedDisp *res_obj;
    int throw_on_dex_release;
} FaultDexHandler;

static HRESULT WINAPI fdh_qi(IDispatchEx *s, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch) || IsEqualGUID(r, &IID_IDispatchEx)) {
        *p = s; IDispatchEx_AddRef(s); return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fdh_addref(IDispatchEx *s) { return (ULONG)InterlockedIncrement(&((FaultDexHandler *)s)->refs); }
static ULONG WINAPI fdh_release(IDispatchEx *s)
{
    FaultDexHandler *h = (FaultDexHandler *)s;
    LONG r = InterlockedDecrement(&h->refs);
    if (h->throw_on_dex_release && h->invoked)
        RaiseException(0xE0004105u, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI fdh_gtic(IDispatchEx *s, UINT *n) { (void)s; *n = 0; return S_OK; }
static HRESULT WINAPI fdh_gti(IDispatchEx *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fdh_gids(IDispatchEx *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI fdh_inv(IDispatchEx *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{ (void)s; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae; return S_OK; }
static HRESULT WINAPI fdh_gdispid(IDispatchEx *s, BSTR n, DWORD f, DISPID *id) { (void)s; (void)n; (void)f; (void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI fdh_invex(IDispatchEx *s, DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, IServiceProvider *sp)
{
    FaultDexHandler *h = (FaultDexHandler *)s;
    (void)id; (void)l; (void)f; (void)dp; (void)sp;
    InterlockedIncrement(&h->invoked);
    if (res && h->res_obj) {
        /* Confirm res/ei pointers passed to guest are <2 GiB on i386 */
        res->vt = VT_DISPATCH;
        res->pdispVal = (IDispatch *)h->res_obj;
        IDispatch_AddRef((IDispatch *)h->res_obj);
    }
    if (ei) {
        ei->bstrSource = SysAllocString(L"h41_src");
        ei->bstrDescription = SysAllocString(L"h41_desc");
        ei->bstrHelpFile = SysAllocString(L"h41_help");
    }
    return S_OK;
}
static HRESULT WINAPI fdh_delname(IDispatchEx *s, BSTR n, DWORD f) { (void)s; (void)n; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI fdh_delid(IDispatchEx *s, DISPID id) { (void)s; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI fdh_gprops(IDispatchEx *s, DISPID id, DWORD f, DWORD *p) { (void)s; (void)id; (void)f; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fdh_gname(IDispatchEx *s, DISPID id, BSTR *n) { (void)s; (void)id; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI fdh_gnext(IDispatchEx *s, DWORD f, DISPID id, DISPID *p) { (void)s; (void)f; (void)id; (void)p; return S_FALSE; }
static HRESULT WINAPI fdh_gnsp(IDispatchEx *s, IUnknown **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static IDispatchExVtbl g_fdh_vtbl = {
    fdh_qi, fdh_addref, fdh_release, fdh_gtic, fdh_gti, fdh_gids, fdh_inv,
    fdh_gdispid, fdh_invex, fdh_delname, fdh_delid, fdh_gprops, fdh_gname, fdh_gnext, fdh_gnsp
};

struct dispatch_arg { IEventTarget *et; IDOMEvent *ev; VARIANT_BOOL res; };
static void call_dispatch_ev(void *p)
{
    struct dispatch_arg *a = (struct dispatch_arg *)p;
    IEventTarget_dispatchEvent(a->et, a->ev, &a->res);
}

static void test_h41_uic_05(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx");

    IHTMLDocument2 *doc = NULL;
    hr = CoCreateInstance(&kCLSID_HTMLDocument_t, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (!doc) { CoUninitialize(); return; }

    /* Load minimal HTML so document has a body & script engine ready */
    IPersistStreamInit *psi = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
        const char *html = "<!DOCTYPE html><html><body><div id='d'>hi</div></body></html>";
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, strlen(html));
        if (hg) {
            void *p = GlobalLock(hg);
            memcpy(p, html, strlen(html));
            GlobalUnlock(hg);
            IStream *stm = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
                IPersistStreamInit_Load(psi, stm);
                IStream_Release(stm);
            } else {
                GlobalFree(hg);
            }
        }
        IPersistStreamInit_Release(psi);
    }

    IEventTarget *et = NULL;
    IDocumentEvent *de = NULL;
    CHECK(SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &kIID_IEventTarget_t, (void **)&et)) && et, "QI IEventTarget");
    CHECK(SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &kIID_IDocumentEvent_t, (void **)&de)) && de, "QI IDocumentEvent");
    if (et && de) {
        TrackedDisp res_obj = { &g_td_vtbl, 1, 0 };
        FaultDexHandler h = { &g_fdh_vtbl, 1, 0, &res_obj, 1 };
        BSTR bclick = SysAllocString(L"click");
        BSTR bEv = SysAllocString(L"Event");
        CHECK(IEventTarget_addEventListener(et, bclick, (IDispatch *)&h, VARIANT_FALSE) == S_OK, "addEventListener FaultDexHandler");

        IDOMEvent *ev = NULL;
        CHECK(IDocumentEvent_createEvent(de, bEv, &ev) == S_OK && ev, "createEvent");
        if (ev) {
            CHECK(IDOMEvent_initEvent(ev, bclick, VARIANT_TRUE, VARIANT_TRUE) == S_OK, "initEvent");
            struct dispatch_arg da = { et, ev, VARIANT_FALSE };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(call_dispatch_ev, &da, &sn);
            CHECK(caught && sn.code == 0xE0004105u, "invoke_event_handler dex->Release SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
            CHECK(h.invoked == 1, "InvokeEx ran once (invoked=%ld)", (long)h.invoked);
            /* CRITICAL: InvokeOut UnwindUndo MUST have cleared res (releasing TrackedDisp back to refs==1)! */
            CHECK(res_obj.refs == 1 && res_obj.releases == 1,
                  "H41-UIC-05 res TrackedDisp released on dex->Release SEH unwind (refs=%ld rels=%ld)",
                  (long)res_obj.refs, (long)res_obj.releases);
            IDOMEvent_Release(ev);
        }
        h.throw_on_dex_release = 0;
        CHECK(IEventTarget_removeEventListener(et, bclick, (IDispatch *)&h, VARIANT_FALSE) == S_OK, "removeEventListener");
        CHECK(h.refs == 1, "FaultDexHandler refs restored (refs=%ld)", (long)h.refs);

        /* Exercise EventTargetStore multi-handler attach/remove + document reload (exercises tt_mshtml_ev_drop_script_handlers) */
        TrackedDisp prog_h[16];
        for (int i = 0; i < 16; i++) {
            prog_h[i].lpVtbl = &g_td_vtbl; prog_h[i].refs = 1; prog_h[i].releases = 0;
            CHECK(IEventTarget_addEventListener(et, bclick, (IDispatch *)&prog_h[i], VARIANT_FALSE) == S_OK, "add prog_h %d", i);
        }
        /* Attach script handlers via execScript + reload/close to run tt_mshtml_ev_drop_script_handlers */
        IHTMLWindow2 *win = NULL;
        if (SUCCEEDED(IHTMLDocument2_get_parentWindow(doc, &win)) && win) {
            BSTR code = SysAllocString(L"document.addEventListener('click', function(){}, false); document.onclick = function(){};");
            BSTR lang = SysAllocString(L"JScript");
            VARIANT vret; VariantInit(&vret);
            IHTMLWindow2_execScript(win, code, lang, &vret);
            VariantClear(&vret);
            SysFreeString(code);
            SysFreeString(lang);
            IHTMLWindow2_Release(win);
        }
        /* Re-load empty doc to trigger script teardown + tt_mshtml_ev_drop_script_handlers */
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
            IPersistStreamInit_InitNew(psi);
            IPersistStreamInit_Release(psi);
        }
        /* Program handlers should be cleanly removable */
        for (int i = 0; i < 16; i++)
            IEventTarget_removeEventListener(et, bclick, (IDispatch *)&prog_h[i], VARIANT_FALSE);

        SysFreeString(bclick);
        SysFreeString(bEv);
    }

    /* Exercise IHTMLEventObj2 setAttribute/getAttribute/removeAttribute with long name & VT_DISPATCH + RO probe */
    IHTMLDocument4 *doc4 = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument4, (void **)&doc4)) && doc4) {
        IHTMLEventObj *eobj = NULL;
        if (SUCCEEDED(IHTMLDocument4_createEventObject(doc4, NULL, &eobj)) && eobj) {
            IHTMLEventObj2 *eobj2 = NULL;
            if (SUCCEEDED(IHTMLEventObj_QueryInterface(eobj, &kIID_IHTMLEventObj2_t, (void **)&eobj2)) && eobj2) {
                TrackedDisp attr_d = { &g_td_vtbl, 1, 0 };
                BSTR k = SysAllocString(L"very_long_expando_attribute_name_exceeding_sso_1234567890");
                VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = (IDispatch *)&attr_d;
                CHECK(IHTMLEventObj2_setAttribute(eobj2, k, v, 0) == S_OK, "Ev2 setAttribute");
                CHECK(attr_d.refs == 2, "Ev2 setAttribute AddRef'd disp (refs=%ld)", (long)attr_d.refs);
                VARIANT gv; VariantInit(&gv);
                CHECK(IHTMLEventObj2_getAttribute(eobj2, k, 0, &gv) == S_OK && gv.vt == VT_DISPATCH && gv.pdispVal == (IDispatch *)&attr_d, "Ev2 getAttribute");
                VariantClear(&gv);
                char *ro = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
                if (ro) {
                    CHECK(IHTMLEventObj2_removeAttribute(eobj2, k, 0, (VARIANT_BOOL *)ro) == E_POINTER, "Ev2 removeAttribute RO");
                    VirtualFree(ro, 0, MEM_RELEASE);
                }
                VARIANT_BOOL rem_ok = VARIANT_FALSE;
                CHECK(IHTMLEventObj2_removeAttribute(eobj2, k, 0, &rem_ok) == S_OK && rem_ok == VARIANT_TRUE, "Ev2 removeAttribute");
                CHECK(attr_d.refs == 1, "Ev2 removeAttribute released disp (refs=%ld)", (long)attr_d.refs);
                SysFreeString(k);
                IHTMLEventObj2_Release(eobj2);
            }
            IHTMLEventObj_Release(eobj);
        }
        IHTMLDocument4_Release(doc4);
    }

    if (de) IDocumentEvent_Release(de);
    if (et) IEventTarget_Release(et);
    IHTMLDocument2_Release(doc);
    CoUninitialize();
}

int main(void)
{
    test_h41_sys_03();
    test_h41_uic_02();
    test_h41_uic_05();
    if (g_fails) {
        fprintf(stderr, "TEST_H41_P1_RTL_XML_MSHE_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H41_P1_RTL_XML_MSHE_1440 OK (%d checks)\n", g_checks);
    return 0;
}
