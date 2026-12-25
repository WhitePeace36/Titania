/*
 * Hunt-13 Wave 11C-2 regression test — P4 Satellites & Tail W1/W2/W4 (15 findings):
 *   - H13Z-3  (p4_satellites): wminet_utils (19) & aclui (2) COM slot probing + AppCall SEH
 *   - H13Z-4  (p4_satellites, p4_tail_w4): CallRefs self-pin across guest AppCall re-entry
 *   - H13Z-5  (p4_satellites): FreeParamInfoArray, PropVariantClear, and out-ptr probes
 *   - H13Z-6  (p4_satellites): DSM_Entry DAT_STATUS/MSG_GET fault-safe guest write under lock
 *   - H13Z-7  (p4_satellites, p4_tail_w4): MimeMessageParts safe AddRef/Release + sparse COM mocks
 *   - H13Z-8  (p4_tail_w1):    rtutils CreateWaitEventBinding list links + under-lock UAF safety
 *   - H13Z-9  (p4_tail_w4):    wiasFormatArgs/wiasDebug* va_list stack read probe
 *   - H13Z-33 (p4_satellites, p4_tail_w4, p4_tail_w2): SEH unwind & error-path ref/heap/HPSP leaks
 *   - H13Z-34 (p4_satellites, p4_tail_w4): stream/file I/O error propagation & dirty_ preservation
 *   - H13Z-35 (p4_tail_w4):    wiasGetImageInformation 32-bit overflow rejection
 *   - H13Z-36 (p4_tail_w4, p4_tail_w2): wiaservc & ntprint OOM rollback
 *   - H13Z-37 (p4_satellites): SetTextBody read-only IStream, orphan body cleanup, SetData/SetProp
 *   - H13Z-38 (p4_satellites, p4_tail_w4): unified MimeMessageParts (SetMaxParts + EnumParts)
 *   - H13Z-62 (p4_satellites): EnumPStoreProviders mutex destroy + atomic globals
 *   - H13Z-63 (p4_tail_w4):    ACP decoding in wiasFormatArgs, HrAttachDataFromBodyPart, HrSaveAttachToFile
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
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

#define TEST_SEH_CODE 0xE01311C2u
#define BAD_PTR ((void *)(uintptr_t)0x1000)

/* ---- Dual-arch real SEH helper (triggers RtlUnwind/RtlUnwindEx) ---- */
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

/* ---- Common GUIDs ---- */
static const GUID kIID_IUnknown_L         = { 0x00000000,0x0000,0x0000,{0xC0,0,0,0,0,0,0,0x46} };
static const GUID kIID_IStream_L          = { 0x0000000C,0x0000,0x0000,{0xC0,0,0,0,0,0,0,0x46} };
static const GUID kIID_Bogus_L            = { 0x11223344,0x5566,0x7788,{0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01} };
static const GUID kCLSID_IMimeAllocator_L = { 0xfd853cdd,0x7f86,0x11d0,{0x82,0x52,0x00,0xc0,0x4f,0xd8,0x5a,0xb4} };
static const GUID kIID_IMimeAllocator_L   = { 0xc558834d,0x7f86,0x11d0,{0x82,0x52,0x00,0xc0,0x4f,0xd8,0x5a,0xb4} };
static const GUID kCLSID_IMimeBody_L      = { 0xfd853cdb,0x7f86,0x11d0,{0x82,0x52,0x00,0xc0,0x4f,0xd8,0x5a,0xb4} };
static const GUID kIID_IMimeBody_L        = { 0xc558834c,0x7f86,0x11d0,{0x82,0x52,0x00,0xc0,0x4f,0xd8,0x5a,0xb4} };
static const GUID kCLSID_IMimeMessage_L   = { 0xfd853ce3,0x7f86,0x11d0,{0x82,0x52,0x00,0xc0,0x4f,0xd8,0x5a,0xb4} };
static const GUID kIID_IMimeMessage_L     = { 0xfd853cd5,0x7f86,0x11d0,{0x82,0x52,0x00,0xc0,0x4f,0xd8,0x5a,0xb4} };
static const GUID kCLSID_MimeHtmlProto_L  = { 0x05300401,0xbcbc,0x11d0,{0x85,0xe3,0x00,0xc0,0x4f,0xd8,0x5a,0xb4} };
static const GUID kIID_IInternetProto_L   = { 0x79eac9e4,0xbaf9,0x11ce,{0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b} };
static const GUID kIID_IStillImageW_L     = { 0x641bd880,0x2dc8,0x11d0,{0x90,0xea,0x00,0xaa,0x00,0x60,0xf8,0x6c} };
static const GUID kIID_IWbemObjAccess_L   = { 0x49353c9a,0x516b,0x11d1,{0xae,0xa6,0x00,0xc0,0x4f,0xb6,0x88,0x20} };

/* Non-executable data byte for NX slot tests */
static unsigned char g_nx_data[16] = { 0xC3 };

/* Helper to allocate a read-only page */
static void *alloc_ro_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    memset(p, 0, 4096);
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READONLY, &old);
    return p;
}

/* Helper to allocate a truncated vtable with only `n_slots` readable slots before PAGE_NOACCESS */
static void **alloc_trunc_vtbl(size_t n_slots, void **base_out)
{
    char *p = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD old = 0;
    VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &old);
    *base_out = p;
    return (void **)(p + 4096 - n_slots * sizeof(void *));
}

/* ---- Generic tracked IUnknown mock ---- */
typedef struct TrackUnk {
    void **vtbl;
    volatile LONG refs;
    int throw_on_addref;
    IUnknown *release_target_on_addref;
} TrackUnk;

static HRESULT WINAPI tu_qi(void *s, REFIID r, void **ppv)
{
    (void)r;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tu_addref(void *s)
{
    TrackUnk *u = (TrackUnk *)s;
    if (u->release_target_on_addref) {
        IUnknown *t = u->release_target_on_addref;
        u->release_target_on_addref = NULL;
        IUnknown_Release(t);
    }
    if (u->throw_on_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI tu_release(void *s)
{
    TrackUnk *u = (TrackUnk *)s;
    return (ULONG)InterlockedDecrement(&u->refs);
}
static void *g_tu_vtbl[3] = { (void *)tu_qi, (void *)tu_addref, (void *)tu_release };

/* ---- Flexible mock IStream ---- */
typedef struct MockStm {
    void **vtbl;
    volatile LONG refs;
    const char *data;
    ULONG len;
    ULONG pos;
    int fail_after_chunk;   /* return E_FAIL on Read after 1st chunk */
    int fail_on_write;      /* return E_FAIL on Write */
    int throw_on_addref;
    int throw_on_read;
    int throw_on_write;
    IUnknown *release_on_read;
    IUnknown *release_on_write;
} MockStm;

static HRESULT WINAPI ms_qi(void *s, REFIID r, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(r, &kIID_IUnknown_L) || IsEqualGUID(r, &kIID_IStream_L)) {
        InterlockedIncrement(&((MockStm *)s)->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(void *s)
{
    MockStm *m = (MockStm *)s;
    if (m->throw_on_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI ms_release(void *s) { return (ULONG)InterlockedDecrement(&((MockStm *)s)->refs); }
static HRESULT WINAPI ms_read(void *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockStm *m = (MockStm *)s;
    if (m->release_on_read) {
        IUnknown *t = m->release_on_read;
        m->release_on_read = NULL;
        IUnknown_Release(t);
    }
    if (m->throw_on_read) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (m->fail_after_chunk && m->pos > 0) {
        if (pcbRead) *pcbRead = 0;
        return E_FAIL;
    }
    ULONG avail = m->pos < m->len ? (m->len - m->pos) : 0;
    ULONG take = cb < avail ? cb : avail;
    if (m->fail_after_chunk && take > 4) take = 4;
    if (take > 0) memcpy(pv, m->data + m->pos, take);
    m->pos += take;
    if (pcbRead) *pcbRead = take;
    return take > 0 ? S_OK : S_FALSE;
}
static HRESULT WINAPI ms_write(void *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MockStm *m = (MockStm *)s;
    (void)pv;
    if (m->release_on_write) {
        IUnknown *t = m->release_on_write;
        m->release_on_write = NULL;
        IUnknown_Release(t);
    }
    if (m->throw_on_write) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (m->fail_on_write) {
        if (pcbWritten) *pcbWritten = 0;
        return E_FAIL;
    }
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI ms_seek(void *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    MockStm *m = (MockStm *)s;
    int64_t base = origin == 0 ? 0 : (origin == 1 ? (int64_t)m->pos : (int64_t)m->len);
    int64_t nxt = base + move.QuadPart;
    if (nxt < 0) nxt = 0;
    if (nxt > (int64_t)m->len) nxt = (int64_t)m->len;
    m->pos = (ULONG)nxt;
    if (newpos) newpos->QuadPart = m->pos;
    return S_OK;
}
static HRESULT WINAPI ms_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ms_stat(void *s, STATSTG *st, DWORD flags)
{
    MockStm *m = (MockStm *)s;
    (void)flags;
    if (!st) return E_POINTER;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = m->len;
    return S_OK;
}
static void *g_ms_vtbl[14] = {
    (void *)ms_qi, (void *)ms_addref, (void *)ms_release,
    (void *)ms_read, (void *)ms_write, (void *)ms_seek,
    (void *)ms_stub, (void *)ms_stub, (void *)ms_stub,
    (void *)ms_stub, (void *)ms_stub, (void *)ms_stub,
    (void *)ms_stat, (void *)ms_stub
};
/* Read-only IStream vtable with Write == NULL (slot 4) */
static void *g_ms_ro_vtbl[14] = {
    (void *)ms_qi, (void *)ms_addref, (void *)ms_release,
    (void *)ms_read, NULL, (void *)ms_seek,
    (void *)ms_stub, (void *)ms_stub, (void *)ms_stub,
    (void *)ms_stub, (void *)ms_stub, (void *)ms_stub,
    (void *)ms_stat, (void *)ms_stub
};

/* =========================================================================
 * TEST 1: H13Z-3 — wminet_utils & aclui COM slot probing & AppCall SEH
 * ========================================================================= */
typedef HRESULT (WINAPI *fn_wmi_gmqs)(int, void *, LPCWSTR, void **);
typedef HRESULT (WINAPI *fn_wmi_cie)(BSTR, LONG, void *, void **, DWORD, DWORD, void *, BSTR, BSTR, BSTR);
typedef HANDLE  (WINAPI *fn_create_sec_page)(void *);
typedef BOOL    (WINAPI *fn_edit_sec)(HWND, void *);

static HRESULT WINAPI throw_com_method(void *s, ...)
{
    (void)s;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}

struct h13z3_ctx {
    fn_wmi_gmqs gmqs;
    fn_edit_sec edit;
    void *obj;
    int which;
};
static void h13z3_run(void *p)
{
    struct h13z3_ctx *c = (struct h13z3_ctx *)p;
    if (c->which == 0) {
        void *out = NULL;
        c->gmqs(0, c->obj, L"M", &out);
    } else {
        c->edit(NULL, c->obj);
    }
}

static void test_h13z3(void)
{
    HMODULE hw = LoadLibraryA("wminet_utils.dll");
    HMODULE ha = LoadLibraryA("aclui.dll");
    CHECK(hw && ha, "H13Z-3 load wminet_utils/aclui");
    if (!hw || !ha) return;

    fn_wmi_gmqs pGmqs = (fn_wmi_gmqs)(void *)GetProcAddress(hw, "GetMethodQualifierSet");
    fn_wmi_cie  pCie  = (fn_wmi_cie)(void *)GetProcAddress(hw, "CreateInstanceEnumWmi");
    fn_create_sec_page pCsp = (fn_create_sec_page)(void *)GetProcAddress(ha, "CreateSecurityPage");
    fn_edit_sec pEdit = (fn_edit_sec)(void *)GetProcAddress(ha, "EditSecurity");
    CHECK(pGmqs && pCie && pCsp && pEdit, "H13Z-3 GetProcAddress");
    if (!pGmqs || !pCie || !pCsp || !pEdit) return;

    /* 1-slot truncated vtable before PAGE_NOACCESS (passes old com_ptr_valid!) */
    void *tbase = NULL;
    void **tvt = alloc_trunc_vtbl(1, &tbase);
    tvt[0] = (void *)tu_qi;
    struct { void **vt; } truncObj = { tvt };

    void *out = NULL;
    CHECK(pGmqs(0, &truncObj, L"M", &out) == E_INVALIDARG, "H13Z-3 GetMethodQualifierSet truncated vtbl");
    CHECK(pCie(NULL, 0, NULL, &out, 0, 0, &truncObj, NULL, NULL, NULL) == E_INVALIDARG, "H13Z-3 CreateInstanceEnumWmi truncated vtbl");
    CHECK(pCsp(&truncObj) == NULL, "H13Z-3 CreateSecurityPage truncated vtbl");
    CHECK(pEdit(NULL, &truncObj) == FALSE, "H13Z-3 EditSecurity truncated vtbl");

    /* Sparse vtable: NULL slot & non-exec slot */
    void *sparse_vt[27] = {0};
    sparse_vt[0] = (void *)tu_qi;
    sparse_vt[1] = (void *)tu_addref;
    sparse_vt[2] = (void *)tu_release;
    struct { void **vt; } sparseObj = { sparse_vt };
    CHECK(pGmqs(0, &sparseObj, L"M", &out) == E_INVALIDARG, "H13Z-3 GetMethodQualifierSet NULL slot 25");
    CHECK(pEdit(NULL, &sparseObj) == FALSE, "H13Z-3 EditSecurity NULL slot 3");
    sparse_vt[25] = g_nx_data;
    sparse_vt[3]  = g_nx_data;
    CHECK(pGmqs(0, &sparseObj, L"M", &out) == E_INVALIDARG, "H13Z-3 GetMethodQualifierSet NX slot 25");
    CHECK(pEdit(NULL, &sparseObj) == FALSE, "H13Z-3 EditSecurity NX slot 3");

    /* AppCall SEH catch */
    sparse_vt[25] = (void *)throw_com_method;
    sparse_vt[3]  = (void *)throw_com_method;
    struct seh_node n1 = {0, 0}, n2 = {0, 0};
    struct h13z3_ctx c1 = { pGmqs, pEdit, &sparseObj, 0 };
    struct h13z3_ctx c2 = { pGmqs, pEdit, &sparseObj, 1 };
    int caught1 = seh_call(h13z3_run, &c1, &n1);
    int caught2 = seh_call(h13z3_run, &c2, &n2);
    CHECK(caught1 && n1.code == TEST_SEH_CODE, "H13Z-3 GetMethodQualifierSet AppCall SEH caught=%d code=%#lx", caught1, (unsigned long)n1.code);
    CHECK(caught2 && n2.code == TEST_SEH_CODE, "H13Z-3 EditSecurity AppCall SEH caught=%d code=%#lx", caught2, (unsigned long)n2.code);

    VirtualFree(tbase, 0, MEM_RELEASE);
}

/* =========================================================================
 * TEST 2: H13Z-4 & H13Z-33 & H13Z-34 & H13Z-37 & H13Z-38 (inetcomm + sti)
 * ========================================================================= */
/* Mock IMimePropertySet whose SetProp releases target (for MoveProps/CopyTo self-pin) */
typedef struct DropPropSet {
    void **vtbl;
    volatile LONG refs;
    IUnknown *drop_target;
    int throw_on_setdata;
} DropPropSet;
static HRESULT WINAPI dps_setprop(void *s, LPCSTR n, DWORD f, const void *pv)
{
    (void)n; (void)f; (void)pv;
    DropPropSet *d = (DropPropSet *)s;
    if (d->drop_target) {
        IUnknown *t = d->drop_target;
        d->drop_target = NULL;
        IUnknown_Release(t);
    }
    return S_OK;
}
static HRESULT WINAPI dps_setdata(void *s, DWORD enc, LPCSTR p, LPCSTR sub, REFIID riid, void *pv)
{
    (void)enc; (void)p; (void)sub; (void)riid; (void)pv;
    DropPropSet *d = (DropPropSet *)s;
    if (d->throw_on_setdata) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI dps_empty(void *s) { (void)s; return S_OK; }

/* Mock IRangeList for self-pin + 7-byte CoTaskMem leak test */
typedef struct MockRL {
    void **vtbl;
    volatile LONG refs;
    IUnknown *drop_target;
    int bad_7byte;
} MockRL;
static HRESULT WINAPI mrl_save(void *s, BYTE **ppb, ULONG *psz)
{
    MockRL *m = (MockRL *)s;
    if (m->drop_target) {
        IUnknown *t = m->drop_target;
        m->drop_target = NULL;
        IUnknown_Release(t);
    }
    if (m->bad_7byte) {
        BYTE *b = (BYTE *)CoTaskMemAlloc(7);
        if (!b) return E_OUTOFMEMORY;
        memset(b, 0xAA, 7);
        *ppb = b;
        *psz = 7;
        return S_OK;
    }
    BYTE *b = (BYTE *)CoTaskMemAlloc(8);
    if (!b) return E_OUTOFMEMORY;
    ULONG pair[2] = { 10, 20 };
    memcpy(b, pair, 8);
    *ppb = b;
    *psz = 8;
    return S_OK;
}

/* IMallocSpy to count CoTaskMemAlloc / CoTaskMemFree and inject OOM on Nth alloc */
typedef struct TestSpy {
    IMallocSpy iface;
    volatile LONG refs;
    volatile LONG live_allocs;
    volatile LONG fail_on_nth; /* >0: return 0 from PreAlloc when call_idx == fail_on_nth */
    volatile LONG call_idx;
} TestSpy;
static HRESULT WINAPI spy_qi(IMallocSpy *s, REFIID r, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IMallocSpy)) {
        InterlockedIncrement(&((TestSpy *)s)->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(IMallocSpy *s) { return (ULONG)InterlockedIncrement(&((TestSpy *)s)->refs); }
static ULONG WINAPI spy_release(IMallocSpy *s) { return (ULONG)InterlockedDecrement(&((TestSpy *)s)->refs); }
static SIZE_T WINAPI spy_pre_alloc(IMallocSpy *s, SIZE_T cb)
{
    TestSpy *t = (TestSpy *)s;
    LONG idx = InterlockedIncrement(&t->call_idx);
    if (t->fail_on_nth > 0 && idx == t->fail_on_nth) return 0;
    return cb;
}
static void *WINAPI spy_post_alloc(IMallocSpy *s, void *p)
{
    if (p) InterlockedIncrement(&((TestSpy *)s)->live_allocs);
    return p;
}
static void *WINAPI spy_pre_free(IMallocSpy *s, void *p, BOOL f)
{
    (void)f;
    if (p) InterlockedDecrement(&((TestSpy *)s)->live_allocs);
    return p;
}
static void WINAPI spy_post_free(IMallocSpy *s, BOOL f) { (void)s; (void)f; }
static SIZE_T WINAPI spy_pre_realloc(IMallocSpy *s, void *p, SIZE_T cb, void **np, BOOL f)
{
    (void)s; (void)f; *np = p; return cb;
}
static void *WINAPI spy_post_realloc(IMallocSpy *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static void *WINAPI spy_pre_getsize(IMallocSpy *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static SIZE_T WINAPI spy_post_getsize(IMallocSpy *s, SIZE_T cb, BOOL f) { (void)s; (void)f; return cb; }
static void *WINAPI spy_pre_didalloc(IMallocSpy *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static int WINAPI spy_post_didalloc(IMallocSpy *s, void *p, BOOL f, int r) { (void)s; (void)p; (void)f; return r; }
static void WINAPI spy_pre_min(IMallocSpy *s) { (void)s; }
static void WINAPI spy_post_min(IMallocSpy *s) { (void)s; }
static IMallocSpyVtbl g_spy_vtbl = {
    spy_qi, spy_addref, spy_release,
    spy_pre_alloc, spy_post_alloc, spy_pre_free, spy_post_free,
    spy_pre_realloc, spy_post_realloc, spy_pre_getsize, spy_post_getsize,
    spy_pre_didalloc, spy_post_didalloc, spy_pre_min, spy_post_min
};

/* Helpers for calling COM methods by vtable slot */
#define VCALL(o, idx, ty, ...) (((ty)((*(void ***)(o))[idx]))((o), ##__VA_ARGS__))

struct seh_call_obj {
    void *obj;
    void *arg1;
    void *arg2;
    int kind;
};
static void seh_invoke_cb(void *p)
{
    struct seh_call_obj *c = (struct seh_call_obj *)p;
    if (c->kind == 0) {
        /* IMimeBody::GetData(1, &stm) (slot 36) */
        void *stm = NULL;
        VCALL(c->obj, 36, HRESULT (WINAPI *)(void *, DWORD, void **), 1, &stm);
    } else if (c->kind == 1) {
        /* IMimeBody::CopyTo(dst) (slot 39) */
        VCALL(c->obj, 39, HRESULT (WINAPI *)(void *, void *), c->arg1);
    } else if (c->kind == 2) {
        /* IMimeMessageParts::EnumParts(&en) (slot 7) */
        void *en = NULL;
        VCALL(c->obj, 7, HRESULT (WINAPI *)(void *, void **), &en);
    } else if (c->kind == 3) {
        /* IMimeEnumMessageParts::Clone(&en) (slot 6) */
        void *en = NULL;
        VCALL(c->obj, 6, HRESULT (WINAPI *)(void *, void **), &en);
    } else if (c->kind == 4) {
        /* IInternetProtocol::Start(url, sink, binfo, 0, 0) (slot 3) */
        VCALL(c->obj, 3, HRESULT (WINAPI *)(void *, LPCWSTR, void *, void *, DWORD, ULONG_PTR),
              L"mhtml:file:///C:/nonexistent.mht", c->arg1, c->arg2, 0, 0);
    } else if (c->kind == 5) {
        /* wminet_utils!ReadDWORD(0, ptr, 1, &val) */
        DWORD v = 0;
        typedef HRESULT (WINAPI *rd_t)(int, void *, LONG, DWORD *);
        ((rd_t)c->obj)(0, c->arg1, 1, &v);
    } else if (c->kind == 6) {
        /* inetcomm!MimeOleStripHeaders(msg, (HANDLE)1, NULL, NULL, &stm) */
        void *stm = NULL;
        typedef HRESULT (WINAPI *sh_t)(void *, HANDLE, LPCSTR, LPCSTR, void **);
        ((sh_t)c->obj)(c->arg1, (HANDLE)(uintptr_t)1, NULL, NULL, &stm);
    } else if (c->kind == 7) {
        /* inetcomm!MimeEditDocumentFromStream(stm, &IID_IUnknown, &out) */
        void *out = NULL;
        typedef HRESULT (WINAPI *dfs_t)(void *, const GUID *, void **);
        ((dfs_t)c->obj)(c->arg1, &kIID_IUnknown_L, &out);
    } else if (c->kind == 8) {
        /* inetcpl!AddInternetPropertySheetsEx(cb, 0, 0) */
        typedef BOOL (WINAPI *aips_t)(void *, LPARAM, DWORD);
        ((aips_t)c->obj)(c->arg1, 0, 0);
    } else if (c->kind == 9) {
        /* IMimeBody::GetData(10 = IET_CURRENT, &stm) (slot 36) */
        void *stm = NULL;
        VCALL(c->obj, 36, HRESULT (WINAPI *)(void *, DWORD, void **), 10, &stm);
    }
}

/* R1 #2: Mocks for NX Release slot & failing QI leaving non-null *ppv */
static void *g_nx_rel_vtbl[37];
static struct { void **vt; } g_nx_rel_obj = { g_nx_rel_vtbl };
static TrackUnk g_bogus_qi_out;
static HRESULT WINAPI qi_ret_nx_rel(void *s, REFIID r, void **ppv)
{
    (void)s; (void)r;
    *ppv = &g_nx_rel_obj;
    return S_OK;
}
static HRESULT WINAPI qi_fail_dirty_ppv(void *s, REFIID r, void **ppv)
{
    (void)s; (void)r;
    *ppv = &g_bogus_qi_out;
    return E_NOINTERFACE;
}
static HRESULT WINAPI msg_bind_nx_rel(void *s, HANDLE h, REFIID r, void **ppv)
{
    (void)s; (void)h; (void)r;
    *ppv = &g_nx_rel_obj;
    return S_OK;
}

/* Mock IInternetProtocolSink / IInternetBindInfo for MimeHtmlProtocol::Start */
static HRESULT WINAPI binfo_throw(void *s, DWORD *f, void *bi)
{
    (void)s; (void)f; (void)bi;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI sink_noop(void *s, ...) { (void)s; return S_OK; }

/* Mock IWbemObjectAccess QI returning throwing oa */
typedef struct ThrowOA {
    void **vtbl;
    volatile LONG refs;
} ThrowOA;
static ThrowOA g_throw_oa;
static HRESULT WINAPI oa_qi(void *s, REFIID r, void **ppv)
{
    (void)s;
    if (IsEqualGUID(r, &kIID_IWbemObjAccess_L)) {
        InterlockedIncrement(&g_throw_oa.refs);
        *ppv = &g_throw_oa;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI oa_addref(void *s) { return (ULONG)InterlockedIncrement(&((ThrowOA *)s)->refs); }
static ULONG WINAPI oa_release(void *s) { return (ULONG)InterlockedDecrement(&((ThrowOA *)s)->refs); }
static HRESULT WINAPI oa_read_dw_throw(void *s, LONG h, DWORD *p)
{
    (void)s; (void)h; (void)p;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}

/* Mock IMimeBody returning throwing GetData / long ACP display name */
typedef struct MockBody2 {
    void **vtbl;
    volatile LONG refs;
    int throw_on_getdata;
    int long_disp;
    int acp_disp;
    MockStm *data_stm;
} MockBody2;
static HRESULT WINAPI mb2_get_disp(void *s, LPSTR *ppsz)
{
    MockBody2 *b = (MockBody2 *)s;
    if (b->long_disp) {
        char *p = (char *)CoTaskMemAlloc(1200);
        if (!p) return E_OUTOFMEMORY;
        memset(p, 'A', 1199);
        p[1199] = 0;
        *ppsz = p;
        return S_OK;
    }
    if (b->acp_disp) {
        const char nm[] = "caf\xE9.txt";
        char *p = (char *)CoTaskMemAlloc(sizeof(nm));
        if (!p) return E_OUTOFMEMORY;
        memcpy(p, nm, sizeof(nm));
        *ppsz = p;
        return S_OK;
    }
    *ppsz = NULL;
    return E_FAIL;
}
static HRESULT WINAPI mb2_get_data(void *s, DWORD enc, void **pp)
{
    (void)enc;
    MockBody2 *b = (MockBody2 *)s;
    if (b->throw_on_getdata) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (b->data_stm) {
        InterlockedIncrement(&b->data_stm->refs);
        *pp = b->data_stm;
        return S_OK;
    }
    *pp = NULL;
    return E_FAIL;
}
static MockBody2 *g_mb2_ptr = NULL;
static HRESULT WINAPI msg2_bind(void *s, HANDLE h, REFIID r, void **pp)
{
    (void)s; (void)h; (void)r;
    InterlockedIncrement(&g_mb2_ptr->refs);
    *pp = g_mb2_ptr;
    return S_OK;
}

static BOOL WINAPI throw_add_page(HANDLE hPage, LPARAM lp)
{
    (void)hPage; (void)lp;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return FALSE;
}

static void test_inetcomm_and_sti(void)
{
    HMODULE hic = LoadLibraryA("inetcomm.dll");
    HMODULE hsti = LoadLibraryA("sti.dll");
    HMODULE hwmi = LoadLibraryA("wminet_utils.dll");
    HMODULE hicpl = LoadLibraryA("inetcpl.cpl");
    CHECK(hic && hsti && hwmi && hicpl, "load inetcomm/sti/wminet_utils/inetcpl");
    if (!hic || !hsti || !hwmi || !hicpl) return;

    void *ro = alloc_ro_page();
    CHECK(ro != NULL, "alloc_ro_page");

    /* --- H13Z-5: MimeAllocator, MimePropertySchema, MimeBody, MimeMessage, StillImage --- */
    typedef HRESULT (WINAPI *fn_get1)(void **);
    fn_get1 pGetAlloc = (fn_get1)(void *)GetProcAddress(hic, "MimeOleGetAllocator");
    fn_get1 pGetSchema = (fn_get1)(void *)GetProcAddress(hic, "MimeOleGetPropertySchema");
    typedef HRESULT (WINAPI *fn_cmsg)(void *, void **);
    fn_cmsg pCreateMsg = (fn_cmsg)(void *)GetProcAddress(hic, "MimeOleCreateMessage");

    void *alloc = NULL;
    if (pGetAlloc && pGetAlloc(&alloc) == S_OK && alloc) {
        /* IMimeAllocator: FreeParamInfoArray = slot 9, PropVariantClear = slot 16 */
        HRESULT hr1 = VCALL(alloc, 9, HRESULT (WINAPI *)(void *, ULONG, void *, BYTE), 2, BAD_PTR, 0);
        HRESULT hr2 = VCALL(alloc, 16, HRESULT (WINAPI *)(void *, void *), ro);
        CHECK(hr1 == E_POINTER, "H13Z-5 FreeParamInfoArray bad ptr hr=%#lx", (unsigned long)hr1);
        CHECK(hr2 == E_POINTER, "H13Z-5 PropVariantClear ro ptr hr=%#lx", (unsigned long)hr2);
        IUnknown_Release((IUnknown *)alloc);
    }

    void *schema = NULL;
    if (pGetSchema && pGetSchema(&schema) == S_OK && schema) {
        /* RegisterProperty=3, GetPropertyId=5, GetPropertyName=6, RegisterAddressType=7 */
        CHECK(VCALL(schema, 3, HRESULT (WINAPI *)(void *, LPCSTR, DWORD, DWORD, WORD, DWORD *), "x", 0, 0, 30, (DWORD *)ro) == E_POINTER, "H13Z-5 RegisterProperty ro");
        CHECK(VCALL(schema, 5, HRESULT (WINAPI *)(void *, LPCSTR, DWORD *), "x", (DWORD *)ro) == E_POINTER, "H13Z-5 GetPropertyId ro");
        CHECK(VCALL(schema, 6, HRESULT (WINAPI *)(void *, DWORD, char **), 1, (char **)ro) == E_POINTER, "H13Z-5 GetPropertyName ro");
        CHECK(VCALL(schema, 7, HRESULT (WINAPI *)(void *, LPCSTR, DWORD *), "x", (DWORD *)ro) == E_POINTER, "H13Z-5 RegisterAddressType ro");
        IUnknown_Release((IUnknown *)schema);
    }

    void *msg = NULL;
    if (pCreateMsg && pCreateMsg(NULL, &msg) == S_OK && msg) {
        /* GetMessageSource=9, GetFlags=13, ResolveURL=25, GetAddressFormat=52 */
        CHECK(VCALL(msg, 9, HRESULT (WINAPI *)(void *, void **, DWORD), (void **)ro, 0) == E_POINTER, "H13Z-5 GetMessageSource ro");
        CHECK(VCALL(msg, 13, HRESULT (WINAPI *)(void *, DWORD *), (DWORD *)ro) == E_POINTER, "H13Z-5 GetFlags ro");
        CHECK(VCALL(msg, 25, HRESULT (WINAPI *)(void *, HANDLE, LPCSTR, LPCSTR, DWORD, HANDLE *), NULL, NULL, NULL, 0, (HANDLE *)ro) == E_POINTER, "H13Z-5 ResolveURL ro");
        CHECK(VCALL(msg, 52, HRESULT (WINAPI *)(void *, DWORD, DWORD, LPSTR *), 0, 0, (LPSTR *)ro) == E_POINTER, "H13Z-5 GetAddressFormat ro");

        /* H13Z-37: SetTextBody with read-only IStream (Write == NULL) */
        MockStm roStm = { g_ms_ro_vtbl, 1, "hello", 5, 0, 0, 0, 0, 0, 0, NULL, NULL };
        HANDLE bh = NULL;
        /* SetTextBody = slot 44 */
        HRESULT hr_tb = VCALL(msg, 44, HRESULT (WINAPI *)(void *, DWORD, DWORD, HANDLE, void *, HANDLE *), 0, 4, NULL, &roStm, &bh);
        CHECK(hr_tb == S_OK && bh != NULL, "H13Z-37 SetTextBody read-only IStream hr=%#lx", (unsigned long)hr_tb);

        /* H13Z-37: SetTextBody/AttachObject/AttachURL with failing IStream must not leak orphan body */
        ULONG cnt_before = 0, cnt_after = 0;
        /* CountBodies = slot 22 */
        VCALL(msg, 22, HRESULT (WINAPI *)(void *, HANDLE, BYTE, ULONG *), NULL, 1, &cnt_before);
        void *bad_stm_vt[14] = { (void *)ms_qi, (void *)ms_addref, (void *)ms_release, (void *)ms_read, (void *)ms_write, (void *)ms_seek, 0 };
        struct { void **vt; } badStm = { bad_stm_vt }; /* Stat (slot 12) is NULL */
        HANDLE bh2 = NULL;
        HRESULT hr_bad1 = VCALL(msg, 44, HRESULT (WINAPI *)(void *, DWORD, DWORD, HANDLE, void *, HANDLE *), 0, 4, NULL, &badStm, &bh2);
        /* AttachObject = slot 45, AttachURL = slot 47 */
        HRESULT hr_bad2 = VCALL(msg, 45, HRESULT (WINAPI *)(void *, REFIID, void *, HANDLE *), &kIID_Bogus_L, &roStm, &bh2);
        HRESULT hr_bad3 = VCALL(msg, 47, HRESULT (WINAPI *)(void *, LPCSTR, LPCSTR, DWORD, void *, LPSTR *, HANDLE *), NULL, "http://a", 0, &badStm, NULL, &bh2);
        VCALL(msg, 22, HRESULT (WINAPI *)(void *, HANDLE, BYTE, ULONG *), NULL, 1, &cnt_after);
        CHECK(FAILED(hr_bad1) && FAILED(hr_bad2) && FAILED(hr_bad3) && cnt_after == cnt_before,
              "H13Z-37 no orphan body leak: hrs=%#lx/%#lx/%#lx cnt=%lu->%lu",
              (unsigned long)hr_bad1, (unsigned long)hr_bad2, (unsigned long)hr_bad3,
              (unsigned long)cnt_before, (unsigned long)cnt_after);

        /* H13Z-38: SplitMessage + SetMaxParts(1) rejects 2nd AddPart */
        void *spParts = NULL;
        /* SplitMessage = slot 54 */
        HRESULT hr_sp = VCALL(msg, 54, HRESULT (WINAPI *)(void *, ULONG, void **), 1024, &spParts);
        CHECK(hr_sp == S_OK && spParts != NULL, "H13Z-38 SplitMessage");
        if (spParts) {
            /* SetMaxParts = slot 5, AddPart = slot 4 */
            CHECK(VCALL(spParts, 5, HRESULT (WINAPI *)(void *, ULONG), 1) == S_OK, "H13Z-38 SplitMessage SetMaxParts(1)");
            TrackUnk extra = { g_tu_vtbl, 1, 0, NULL };
            HRESULT hr_add = VCALL(spParts, 4, HRESULT (WINAPI *)(void *, void *), &extra);
            CHECK(FAILED(hr_add) && extra.refs == 1, "H13Z-38 SplitMessage AddPart past max_parts rejected hr=%#lx refs=%ld",
                  (unsigned long)hr_add, (long)extra.refs);
            IUnknown_Release((IUnknown *)spParts);
        }

        IUnknown_Release((IUnknown *)msg);
    }

    /* H13Z-5: StillImage out-pointer probes */
    typedef HRESULT (WINAPI *sti_create_t)(HINSTANCE, DWORD, void **, void *);
    sti_create_t pStiCreate = (sti_create_t)(void *)GetProcAddress(hsti, "StiCreateInstanceW");
    void *sti = NULL;
    if (pStiCreate && pStiCreate(GetModuleHandleA(NULL), 2, &sti, NULL) == S_OK && sti) {
        /* GetDeviceList=4, GetDeviceInfo=5, CreateDevice=6, GetHwNotificationState=13 */
        CHECK(VCALL(sti, 4, HRESULT (WINAPI *)(void *, DWORD, DWORD, DWORD *, void **), 0, 0, (DWORD *)ro, NULL) == E_POINTER, "H13Z-5 StillImage::GetDeviceList ro");
        CHECK(VCALL(sti, 5, HRESULT (WINAPI *)(void *, void *, void **), NULL, (void **)ro) == E_POINTER, "H13Z-5 StillImage::GetDeviceInfo ro");
        CHECK(VCALL(sti, 6, HRESULT (WINAPI *)(void *, void *, DWORD, void **, void *), NULL, 0, (void **)ro, NULL) == E_POINTER, "H13Z-5 StillImage::CreateDevice ro");
        CHECK(VCALL(sti, 13, HRESULT (WINAPI *)(void *, const void *, BOOL *), NULL, (BOOL *)ro) == E_POINTER, "H13Z-5 StillImage::GetHwNotificationState ro");
        IUnknown_Release((IUnknown *)sti);
    }

    /* H13Z-5 + H13Z-37: MimeBody GetDisplayName ro, SetData bogus IID, SetProp bad pszVal */
    void *body = NULL;
    if (CoCreateInstance(&kCLSID_IMimeBody_L, NULL, CLSCTX_INPROC_SERVER, &kIID_IMimeBody_L, &body) == S_OK && body) {
        CHECK(VCALL(body, 30, HRESULT (WINAPI *)(void *, LPSTR *), (LPSTR *)ro) == E_POINTER, "H13Z-5 MimeBody::GetDisplayName ro");
        MockStm okStm = { g_ms_vtbl, 1, "abc", 3, 0, 0, 0, 0, 0, 0, NULL, NULL };
        /* SetData = slot 37 */
        HRESULT hr_sd = VCALL(body, 37, HRESULT (WINAPI *)(void *, DWORD, LPCSTR, LPCSTR, REFIID, void *),
                              4, "text", "plain", &kIID_Bogus_L, &okStm);
        CHECK(hr_sd == E_NOINTERFACE, "H13Z-37 MimeBody::SetData unknown IID hr=%#lx", (unsigned long)hr_sd);
        struct { WORD vt, r1, r2, r3; LPSTR psz; void *pad; } pv = { 30, 0, 0, 0, (LPSTR)BAD_PTR, NULL };
        /* SetProp = slot 12 */
        HRESULT hr_sp = VCALL(body, 12, HRESULT (WINAPI *)(void *, LPCSTR, DWORD, const void *), "Subject", 0, &pv);
        CHECK(hr_sp == E_INVALIDARG, "H13Z-37 MimeBody::SetProp bad VT_LPSTR hr=%#lx", (unsigned long)hr_sp);

        /* H13Z-34: MimeBody::Load error propagation */
        MockStm failStm = { g_ms_vtbl, 1, "Subject: hi\r\n\r\n", 15, 0, 1, 0, 0, 0, 0, NULL, NULL };
        /* Load = slot 5 */
        HRESULT hr_ld = VCALL(body, 5, HRESULT (WINAPI *)(void *, void *), &failStm);
        CHECK(hr_ld == E_FAIL, "H13Z-34 MimeBody::Load propagates E_FAIL hr=%#lx", (unsigned long)hr_ld);

        /* H13Z-34: MimeBody::GetData error propagation + H13Z-33 SEH unwind ComBox refcount */
        failStm.pos = 0;
        CHECK(VCALL(body, 37, HRESULT (WINAPI *)(void *, DWORD, LPCSTR, LPCSTR, REFIID, void *),
                    4, "text", "plain", &kIID_IStream_L, &failStm) == S_OK, "SetData failStm");
        void *outStm = NULL;
        /* Request IET_BASE64 (1) so GetData reads failStm */
        HRESULT hr_gd = VCALL(body, 36, HRESULT (WINAPI *)(void *, DWORD, void **), 1, &outStm);
        CHECK(hr_gd == E_FAIL && outStm == NULL, "H13Z-34 MimeBody::GetData propagates E_FAIL hr=%#lx", (unsigned long)hr_gd);

        /* H13Z-33: SEH unwind in MimeBody::GetData must not leak src_hold ref on failStm */
        failStm.pos = 0;
        failStm.fail_after_chunk = 0;
        failStm.throw_on_read = 1;
        LONG refs_before = failStm.refs; /* 2: local + body->src_stream_ */
        struct seh_node sn = {0, 0};
        struct seh_call_obj sco = { body, NULL, NULL, 0 };
        int caught = seh_call(seh_invoke_cb, &sco, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE && failStm.refs == refs_before,
              "H13Z-33 MimeBody::GetData SEH unwind no ComBox leak: caught=%d refs=%ld (want %ld)",
              caught, (long)failStm.refs, (long)refs_before);

        /* H13Z-33 R1 #3: MimeBody::GetData heap ComBox — no extra AddRef on convert path & no ComBox leak on AddRef SEH unwind */
        failStm.throw_on_read = 0;
        failStm.pos = 0;
        failStm.throw_on_addref = 1;
        void *b64Stm = NULL;
        HRESULT hr_b64 = VCALL(body, 36, HRESULT (WINAPI *)(void *, DWORD, void **), 1, &b64Stm);
        CHECK(hr_b64 == S_OK && b64Stm != NULL, "R1#3 MimeBody::GetData(IET_BASE64) skips extra guest AddRef hr=%#lx", (unsigned long)hr_b64);
        if (b64Stm) IUnknown_Release((IUnknown *)b64Stm);
        LONG refs_before_ar = failStm.refs;
        sn.asked = 0; sn.code = 0;
        struct seh_call_obj sco_ar = { body, NULL, NULL, 9 };
        caught = seh_call(seh_invoke_cb, &sco_ar, &sn);
        CHECK(caught && failStm.refs == refs_before_ar,
              "R1#3 MimeBody::GetData(IET_CURRENT) AddRef SEH unwind no ComBox leak: caught=%d refs=%ld (want %ld)",
              caught, (long)failStm.refs, (long)refs_before_ar);
        failStm.throw_on_addref = 0;

        /* H13Z-33: SEH unwind in MimeBody::CopyTo must release temporary stm */
        failStm.throw_on_read = 0;
        void *dps_vt[40];
        for (int i = 0; i < 40; i++) dps_vt[i] = (void *)ms_stub;
        dps_vt[0] = (void *)tu_qi; dps_vt[1] = (void *)tu_addref; dps_vt[2] = (void *)tu_release;
        dps_vt[12] = (void *)dps_setprop; dps_vt[37] = (void *)dps_setdata; dps_vt[38] = (void *)dps_empty;
        DropPropSet dps = { dps_vt, 1, NULL, 1 };
        LONG refs_before_ct = failStm.refs;
        sn.asked = 0; sn.code = 0;
        struct seh_call_obj sco2 = { body, &dps, NULL, 1 };
        caught = seh_call(seh_invoke_cb, &sco2, &sn);
        CHECK(caught && failStm.refs == refs_before_ct,
              "H13Z-33 MimeBody::CopyTo SEH unwind releases stm: caught=%d refs=%ld (want %ld)",
              caught, (long)failStm.refs, (long)refs_before_ct);

        IUnknown_Release((IUnknown *)body);
        CHECK(failStm.refs == 1, "failStm refs back to 1 after body release (got %ld)", (long)failStm.refs);
    }

    /* --- H13Z-4: Self-pin across guest AppCall releasing caller's last ref --- */
    /* 1. MimeSubStreamImpl::Read */
    void *body_sp = NULL;
    if (CoCreateInstance(&kCLSID_IMimeBody_L, NULL, CLSCTX_INPROC_SERVER, &kIID_IMimeBody_L, &body_sp) == S_OK && body_sp) {
        MockStm subBase = { g_ms_vtbl, 1, "abcdef", 6, 0, 0, 0, 0, 0, 0, NULL, NULL };
        VCALL(body_sp, 37, HRESULT (WINAPI *)(void *, DWORD, LPCSTR, LPCSTR, REFIID, void *),
              4, "text", "plain", &kIID_IStream_L, &subBase);
        IUnknown *subStm = NULL;
        if (VCALL(body_sp, 36, HRESULT (WINAPI *)(void *, DWORD, void **), 4, (void **)&subStm) == S_OK && subStm) {
            subBase.release_on_read = subStm; /* drops caller's last ref to subStm inside base_->Read! */
            char b4[4] = {0}; ULONG got = 0;
            HRESULT hr = VCALL(subStm, 3, HRESULT (WINAPI *)(void *, void *, ULONG, ULONG *), b4, 4, &got);
            CHECK(hr == S_OK && got == 4 && subBase.release_on_read == NULL, "H13Z-4 MimeSubStream::Read self-pin");
        }
        IUnknown_Release((IUnknown *)body_sp);
    }
    /* 2. MimeBodyImpl::Load & MoveProps */
    if (CoCreateInstance(&kCLSID_IMimeBody_L, NULL, CLSCTX_INPROC_SERVER, &kIID_IMimeBody_L, &body_sp) == S_OK && body_sp) {
        MockStm dropLoad = { g_ms_vtbl, 1, "From: a\r\n\r\n", 11, 0, 0, 0, 0, 0, 0, (IUnknown *)body_sp, NULL };
        HRESULT hr = VCALL(body_sp, 5, HRESULT (WINAPI *)(void *, void *), &dropLoad);
        CHECK(hr == S_OK && dropLoad.release_on_read == NULL, "H13Z-4 MimeBody::Load self-pin");
    }
    if (CoCreateInstance(&kCLSID_IMimeBody_L, NULL, CLSCTX_INPROC_SERVER, &kIID_IMimeBody_L, &body_sp) == S_OK && body_sp) {
        struct { WORD vt, r1, r2, r3; LPSTR psz; void *pad; } pv = { 30, 0, 0, 0, (LPSTR)"v", NULL };
        VCALL(body_sp, 12, HRESULT (WINAPI *)(void *, LPCSTR, DWORD, const void *), "Subject", 0, &pv);
        void *dps_vt[40];
        for (int i = 0; i < 40; i++) dps_vt[i] = (void *)ms_stub;
        dps_vt[0] = (void *)tu_qi; dps_vt[1] = (void *)tu_addref; dps_vt[2] = (void *)tu_release;
        dps_vt[12] = (void *)dps_setprop;
        DropPropSet dps = { dps_vt, 1, (IUnknown *)body_sp, 0 };
        /* MoveProps = slot 16 */
        HRESULT hr = VCALL(body_sp, 16, HRESULT (WINAPI *)(void *, ULONG, LPCSTR *, void *), 0, NULL, &dps);
        CHECK(hr == S_OK && dps.drop_target == NULL, "H13Z-4 MimeBody::MoveProps self-pin");
    }
    /* 3. MimeMessageImpl::Load & Save */
    void *msg_sp = NULL;
    if (pCreateMsg && pCreateMsg(NULL, &msg_sp) == S_OK && msg_sp) {
        MockStm dropLoad = { g_ms_vtbl, 1, "Subject: x\r\n\r\nbody", 18, 0, 0, 0, 0, 0, 0, (IUnknown *)msg_sp, NULL };
        HRESULT hr = VCALL(msg_sp, 5, HRESULT (WINAPI *)(void *, void *), &dropLoad);
        CHECK(hr == S_OK && dropLoad.release_on_read == NULL, "H13Z-4 MimeMessage::Load self-pin");
    }
    if (pCreateMsg && pCreateMsg(NULL, &msg_sp) == S_OK && msg_sp) {
        MockStm ldStm = { g_ms_vtbl, 1, "Subject: x\r\n\r\nbody", 18, 0, 0, 0, 0, 0, 0, NULL, NULL };
        VCALL(msg_sp, 5, HRESULT (WINAPI *)(void *, void *), &ldStm);
        MockStm dropSave = { g_ms_vtbl, 1, "", 0, 0, 0, 0, 0, 0, 0, NULL, (IUnknown *)msg_sp };
        HRESULT hr = VCALL(msg_sp, 6, HRESULT (WINAPI *)(void *, void *, BOOL), &dropSave, TRUE);
        CHECK(hr == S_OK && dropSave.release_on_write == NULL, "H13Z-4 MimeMessage::Save self-pin");
    }
    /* 4. MimeMessageParts::AddPart + H13Z-38 unified SetMaxParts/EnumParts + H13Z-7 SEH unwind */
    fn_get1 pCreateParts = (fn_get1)(void *)GetProcAddress(hic, "MimeOleCreateMessageParts");
    void *parts = NULL;
    if (pCreateParts && pCreateParts(&parts) == S_OK && parts) {
        TrackUnk dropU = { g_tu_vtbl, 1, 0, (IUnknown *)parts };
        HRESULT hr = VCALL(parts, 4, HRESULT (WINAPI *)(void *, void *), &dropU);
        CHECK(hr == S_OK && dropU.release_target_on_addref == NULL && dropU.refs == 1,
              "H13Z-4 MimeMessageParts::AddPart self-pin (refs=%ld)", (long)dropU.refs);
    }
    if (pCreateParts && pCreateParts(&parts) == S_OK && parts) {
        TrackUnk p1 = { g_tu_vtbl, 1, 0, NULL }, p2 = { g_tu_vtbl, 1, 0, NULL };
        CHECK(VCALL(parts, 5, HRESULT (WINAPI *)(void *, ULONG), 1) == S_OK, "H13Z-38 SetMaxParts(1)");
        CHECK(VCALL(parts, 4, HRESULT (WINAPI *)(void *, void *), &p1) == S_OK, "H13Z-38 AddPart #1");
        CHECK(FAILED(VCALL(parts, 4, HRESULT (WINAPI *)(void *, void *), &p2)) && p2.refs == 1, "H13Z-38 AddPart #2 rejected");
        void *en = NULL;
        HRESULT hr_e = VCALL(parts, 7, HRESULT (WINAPI *)(void *, void **), &en);
        CHECK(hr_e == S_OK && en != NULL, "H13Z-38 MimeOleCreateMessageParts::EnumParts returns S_OK");
        if (en) {
            IUnknown *got = NULL; ULONG fetched = 0;
            HRESULT hr_n = VCALL(en, 3, HRESULT (WINAPI *)(void *, ULONG, IUnknown **, ULONG *), 1, &got, &fetched);
            CHECK(hr_n == S_OK && fetched == 1 && got == (IUnknown *)&p1, "H13Z-38 EnumParts::Next returns p1");
            if (got) IUnknown_Release(got);
            IUnknown_Release((IUnknown *)en);
        }
        /* H13Z-7: SEH unwind mid-loop in EnumParts must not leak p1's AddRef */
        VCALL(parts, 5, HRESULT (WINAPI *)(void *, ULONG), 0);
        CHECK(VCALL(parts, 4, HRESULT (WINAPI *)(void *, void *), &p2) == S_OK, "AddPart #2 after max=0");
        p2.throw_on_addref = 1;
        LONG p1_before = p1.refs;
        struct seh_node sn = {0, 0};
        struct seh_call_obj sco = { parts, NULL, NULL, 2 };
        int caught = seh_call(seh_invoke_cb, &sco, &sn);
        CHECK(caught && p1.refs == p1_before, "H13Z-7 EnumParts SEH unwind no ref leak (p1 refs=%ld want %ld)",
              (long)p1.refs, (long)p1_before);
        p2.throw_on_addref = 0;
        IUnknown_Release((IUnknown *)parts);
        CHECK(p1.refs == 1 && p2.refs == 1, "H13Z-7 parts release drops p1/p2 back to 1");
    }

    /* R1 #1: Self-pin across multi-item guest AddRef() loops in EnumParts / Next / Clone */
    if (pCreateParts && pCreateParts(&parts) == S_OK && parts) {
        TrackUnk a = { g_tu_vtbl, 0, 0, NULL }, b = { g_tu_vtbl, 0, 0, NULL };
        VCALL(parts, 4, HRESULT (WINAPI *)(void *, void *), &a);
        VCALL(parts, 4, HRESULT (WINAPI *)(void *, void *), &b);
        /* EnumParts: a->AddRef drops caller's last ref to parts; parts must stay alive until b->AddRef completes */
        a.release_target_on_addref = (IUnknown *)parts;
        void *en = NULL;
        HRESULT hr_ep = VCALL(parts, 7, HRESULT (WINAPI *)(void *, void **), &en);
        CHECK(hr_ep == S_OK && en != NULL && a.refs == 1 && b.refs == 1,
              "R1#1 EnumParts self-pin keeps B alive: hr=%#lx refs=%ld/%ld", (unsigned long)hr_ep, (long)a.refs, (long)b.refs);
        if (en) {
            /* Clone: a->AddRef drops caller's last ref to en */
            a.release_target_on_addref = (IUnknown *)en;
            void *en2 = NULL;
            HRESULT hr_cl = VCALL(en, 6, HRESULT (WINAPI *)(void *, void **), &en2);
            CHECK(hr_cl == S_OK && en2 != NULL && a.refs == 1 && b.refs == 1,
                  "R1#1 Enum::Clone self-pin keeps B alive: hr=%#lx refs=%ld/%ld", (unsigned long)hr_cl, (long)a.refs, (long)b.refs);
            if (en2) {
                /* Next(2): a->AddRef drops caller's last ref to en2 */
                a.release_target_on_addref = (IUnknown *)en2;
                IUnknown *got[2] = { NULL, NULL }; ULONG fetched = 0;
                HRESULT hr_nx = VCALL(en2, 3, HRESULT (WINAPI *)(void *, ULONG, IUnknown **, ULONG *), 2, got, &fetched);
                CHECK(hr_nx == S_OK && fetched == 2 && got[0] == (IUnknown *)&a && got[1] == (IUnknown *)&b &&
                      a.refs == 1 && b.refs == 1,
                      "R1#1 Enum::Next self-pin keeps B alive: hr=%#lx n=%lu refs=%ld/%ld",
                      (unsigned long)hr_nx, (unsigned long)fetched, (long)a.refs, (long)b.refs);
                if (got[0]) IUnknown_Release(got[0]);
                if (got[1]) IUnknown_Release(got[1]);
            }
        }
        CHECK(a.refs == 0 && b.refs == 0, "R1#1 EnumParts/Clone/Next zero leaks (refs=%ld/%ld)", (long)a.refs, (long)b.refs);
    }

    /* 5. RangeList::AddRangeList/DeleteRangeList self-pin + H13Z-33 7-byte leak + H13Z-7 sparse mock */
    fn_get1 pCreateRL = (fn_get1)(void *)GetProcAddress(hic, "MimeOleCreateRangeList");
    if (!pCreateRL) pCreateRL = (fn_get1)(void *)GetProcAddress(hic, "CreateRangeList");
    void *rl = NULL;
    void *rl_vt[8] = { (void *)tu_qi, (void *)tu_addref, (void *)tu_release,
                       (void *)ms_stub, (void *)ms_stub, (void *)ms_stub, (void *)ms_stub, (void *)mrl_save };
    if (pCreateRL && pCreateRL(&rl) == S_OK && rl) {
        MockRL mrl = { rl_vt, 1, (IUnknown *)rl, 0 };
        /* AddRangeList = slot 11 */
        HRESULT hr = VCALL(rl, 11, HRESULT (WINAPI *)(void *, void *), &mrl);
        CHECK(hr == S_OK && mrl.drop_target == NULL, "H13Z-4 RangeList::AddRangeList self-pin");
    }
    if (pCreateRL && pCreateRL(&rl) == S_OK && rl) {
        MockRL mrl = { rl_vt, 1, (IUnknown *)rl, 0 };
        /* DeleteRangeList = slot 14 */
        HRESULT hr = VCALL(rl, 14, HRESULT (WINAPI *)(void *, void *), &mrl);
        CHECK(hr == S_OK && mrl.drop_target == NULL, "H13Z-4 RangeList::DeleteRangeList self-pin");
    }
    if (pCreateRL && pCreateRL(&rl) == S_OK && rl) {
        /* Sparse IRangeList mock with NULL slot 7 */
        void *sp_rl_vt[8] = { (void *)tu_qi, (void *)tu_addref, (void *)tu_release, NULL, NULL, NULL, NULL, NULL };
        struct { void **vt; } spRl = { sp_rl_vt };
        CHECK(VCALL(rl, 11, HRESULT (WINAPI *)(void *, void *), &spRl) == E_INVALIDARG, "H13Z-7 RangeList sparse NULL slot 7");

        /* H13Z-33: 7-byte Save buffer must be freed via CoTaskMemFree */
        TestSpy spy = { { &g_spy_vtbl }, 1, 0, 0, 0 };
        HRESULT spy_hr = CoRegisterMallocSpy(&spy.iface);
        MockRL mrl7 = { rl_vt, 1, NULL, 1 };
        spy.live_allocs = 0;
        HRESULT hr7 = VCALL(rl, 11, HRESULT (WINAPI *)(void *, void *), &mrl7);
        if (SUCCEEDED(spy_hr)) CoRevokeMallocSpy();
        CHECK(hr7 == E_INVALIDARG && (!SUCCEEDED(spy_hr) || spy.live_allocs == 0),
              "H13Z-33 RangeList 7-byte blob freed: hr=%#lx live=%ld", (unsigned long)hr7, (long)spy.live_allocs);
        IUnknown_Release((IUnknown *)rl);
    }

    /* 6. MimeHeaderTable::Load/Save self-pin + H13Z-34 error & dirty_ preservation */
    fn_get1 pCreateHT = (fn_get1)(void *)GetProcAddress(hic, "MimeOleCreateHeaderTable");
    void *ht = NULL;
    if (pCreateHT && pCreateHT(&ht) == S_OK && ht) {
        MockStm dropHT = { g_ms_vtbl, 1, "A: 1\r\n\r\n", 8, 0, 0, 0, 0, 0, 0, (IUnknown *)ht, NULL };
        CHECK(VCALL(ht, 5, HRESULT (WINAPI *)(void *, void *), &dropHT) == S_OK && dropHT.release_on_read == NULL,
              "H13Z-4 MimeHeaderTable::Load self-pin");
    }
    if (pCreateHT && pCreateHT(&ht) == S_OK && ht) {
        /* Make dirty by appending a row (AppendRow = slot 11) */
        HANDLE row = NULL;
        VCALL(ht, 11, HRESULT (WINAPI *)(void *, LPCSTR, DWORD, LPCSTR, ULONG, HANDLE *), "X-T", 0, "1", 1, &row);
        CHECK(VCALL(ht, 4, HRESULT (WINAPI *)(void *)) == S_OK, "MimeHeaderTable IsDirty == S_OK");
        MockStm failW = { g_ms_vtbl, 1, "", 0, 0, 0, 1, 0, 0, 0, NULL, NULL };
        HRESULT hr_sw = VCALL(ht, 6, HRESULT (WINAPI *)(void *, void *, BOOL), &failW, TRUE);
        HRESULT hr_d  = VCALL(ht, 4, HRESULT (WINAPI *)(void *));
        CHECK(hr_sw == E_FAIL && hr_d == S_OK, "H13Z-34 MimeHeaderTable::Save preserves dirty_ on Write failure (hr=%#lx dirty=%#lx)",
              (unsigned long)hr_sw, (unsigned long)hr_d);
        MockStm failR = { g_ms_vtbl, 1, "A: 1\r\n\r\n", 8, 0, 1, 0, 0, 0, 0, NULL, NULL };
        CHECK(VCALL(ht, 5, HRESULT (WINAPI *)(void *, void *), &failR) == E_FAIL, "H13Z-34 MimeHeaderTable::Load propagates E_FAIL");
        IUnknown_Release((IUnknown *)ht);
    }

    /* H13Z-34: MimeOleConvertEnrichedToHTML propagates Read error */
    typedef HRESULT (WINAPI *conv_t)(UINT, void *, void *);
    conv_t pConv = (conv_t)(void *)GetProcAddress(hic, "MimeOleConvertEnrichedToHTML");
    if (pConv) {
        MockStm failIn = { g_ms_vtbl, 1, "hello world", 11, 0, 1, 0, 0, 0, 0, NULL, NULL };
        MockStm okOut  = { g_ms_vtbl, 1, "", 0, 0, 0, 0, 0, 0, 0, NULL, NULL };
        CHECK(pConv(65001, &failIn, &okOut) == E_FAIL, "H13Z-34 MimeOleConvertEnrichedToHTML propagates E_FAIL");
    }

    /* H13Z-33: MimeHtmlProtocol::Start SEH unwind releases sink + self */
    void *proto = NULL;
    if (CoCreateInstance(&kCLSID_MimeHtmlProto_L, NULL, CLSCTX_INPROC_SERVER, &kIID_IInternetProto_L, &proto) == S_OK && proto) {
        void *sink_vt[7] = { (void *)tu_qi, (void *)tu_addref, (void *)tu_release,
                             (void *)sink_noop, (void *)sink_noop, (void *)sink_noop, (void *)sink_noop };
        void *binfo_vt[4] = { (void *)tu_qi, (void *)tu_addref, (void *)tu_release, (void *)binfo_throw };
        TrackUnk sink = { sink_vt, 1, 0, NULL };
        TrackUnk binfo = { binfo_vt, 1, 0, NULL };
        struct seh_node sn = {0, 0};
        struct seh_call_obj sco = { proto, &sink, &binfo, 4 };
        int caught = seh_call(seh_invoke_cb, &sco, &sn);
        CHECK(caught && sink.refs == 1, "H13Z-33 MimeHtmlProtocol::Start SEH unwind releases sink (caught=%d refs=%ld)",
              caught, (long)sink.refs);
        IUnknown_Release((IUnknown *)proto);
    }

    /* H13Z-7 + H13Z-33: p4_tail_w4 sparse mocks & SEH unwind leaks (wminet_utils, StripHeaders, MimeEditDocumentFromStream, inetcpl) */
    typedef HRESULT (WINAPI *spw_t)(int, void *, LONG, void **);
    typedef HRESULT (WINAPI *rdw_t)(int, void *, LONG, DWORD *);
    typedef HRESULT (WINAPI *sh_t)(void *, HANDLE, LPCSTR, LPCSTR, void **);
    typedef HRESULT (WINAPI *dfs_t)(void *, const GUID *, void **);
    spw_t pSpw = (spw_t)(void *)GetProcAddress(hwmi, "SpawnInstance");
    rdw_t pRdw = (rdw_t)(void *)GetProcAddress(hwmi, "ReadDWORD");
    sh_t  pSh  = (sh_t)(void *)GetProcAddress(hic, "MimeOleStripHeaders");
    dfs_t pDfs = (dfs_t)(void *)GetProcAddress(hic, "MimeEditDocumentFromStream");

    void *sp_wmi_vt[37] = { (void *)tu_qi, (void *)tu_addref, (void *)tu_release, NULL };
    struct { void **vt; } spWmi = { sp_wmi_vt };
    void *tmp_out = NULL; DWORD dw_out = 0;
    if (pSpw) CHECK(pSpw(0, &spWmi, 0, &tmp_out) == E_INVALIDARG, "H13Z-7 wminet SpawnInstance NULL slot 15");
    if (pRdw) CHECK(pRdw(0, &spWmi, 1, &dw_out) == E_INVALIDARG, "H13Z-7 wminet ReadDWORD NULL slot 30");
    if (pSh)  CHECK(pSh(&spWmi, (HANDLE)(uintptr_t)1, NULL, NULL, &tmp_out) == E_INVALIDARG, "H13Z-7 MimeOleStripHeaders NULL slot 16");

    if (pRdw) {
        void *oa_vt[37];
        for (int i = 0; i < 37; i++) oa_vt[i] = (void *)ms_stub;
        oa_vt[0] = (void *)oa_qi; oa_vt[1] = (void *)oa_addref; oa_vt[2] = (void *)oa_release;
        oa_vt[30] = (void *)oa_read_dw_throw;
        g_throw_oa.vtbl = oa_vt;
        g_throw_oa.refs = 1;
        struct seh_node sn = {0, 0};
        struct seh_call_obj sco = { (void *)pRdw, &g_throw_oa, NULL, 5 };
        int caught = seh_call(seh_invoke_cb, &sco, &sn);
        CHECK(caught && g_throw_oa.refs == 1, "H13Z-33 wminet ReadDWORD SEH unwind releases oa (caught=%d refs=%ld)",
              caught, (long)g_throw_oa.refs);

        /* R1 #2: NX Release slot in wminet_acquire_obj_access & w4_hold_com + dirty *ppv on FAILED(QI) */
        for (int i = 0; i < 37; i++) g_nx_rel_vtbl[i] = (void *)ms_stub;
        g_nx_rel_vtbl[0] = (void *)tu_qi; g_nx_rel_vtbl[1] = (void *)tu_addref;
        g_nx_rel_vtbl[2] = (void *)g_nx_data; /* readable NX Release slot! */
        void *qi_nx_vt[37] = { (void *)qi_ret_nx_rel, (void *)tu_addref, (void *)tu_release, NULL };
        struct { void **vt; } qiNxObj = { qi_nx_vt };
        CHECK(pRdw(0, &qiNxObj, 1, &dw_out) == E_INVALIDARG, "R1#2 wminet ReadDWORD rejects NX Release on qi_out without jump");

        g_bogus_qi_out.vtbl = g_tu_vtbl; g_bogus_qi_out.refs = 5;
        g_bogus_qi_out.throw_on_addref = 0; g_bogus_qi_out.release_target_on_addref = NULL;
        void *qi_fail_vt[37] = { (void *)qi_fail_dirty_ppv, (void *)tu_addref, (void *)tu_release, NULL };
        struct { void **vt; } qiFailObj = { qi_fail_vt };
        CHECK(pRdw(0, &qiFailObj, 1, &dw_out) == E_INVALIDARG && g_bogus_qi_out.refs == 5,
              "R1#2 wminet ReadDWORD does not Release dirty *ppv on FAILED(QI) (refs=%ld)", (long)g_bogus_qi_out.refs);

        if (pSh) {
            void *msg_nx_vt[20];
            for (int i = 0; i < 20; i++) msg_nx_vt[i] = (void *)ms_stub;
            msg_nx_vt[0] = (void *)tu_qi; msg_nx_vt[1] = (void *)tu_addref; msg_nx_vt[2] = (void *)tu_release;
            msg_nx_vt[16] = (void *)msg_bind_nx_rel;
            struct { void **vt; } msgNx = { msg_nx_vt };
            void *shStm = NULL;
            HRESULT hr_nx = pSh(&msgNx, (HANDLE)(uintptr_t)1, NULL, NULL, &shStm);
            CHECK(SUCCEEDED(hr_nx) && shStm != NULL, "R1#2 w4_hold_com skips NX Release slot without jump");
            if (shStm) IUnknown_Release((IUnknown *)shStm);
        }
    }

    /* MimeOleStripHeaders SEH unwind releases body + HrAttachDataFromBodyPart / HrSaveAttachToFile ACP & long disp */
    void *mb2_vt[37];
    for (int i = 0; i < 37; i++) mb2_vt[i] = (void *)ms_stub;
    mb2_vt[0] = (void *)tu_qi; mb2_vt[1] = (void *)tu_addref; mb2_vt[2] = (void *)tu_release;
    mb2_vt[30] = (void *)mb2_get_disp; mb2_vt[36] = (void *)mb2_get_data;
    void *msg2_vt[20];
    for (int i = 0; i < 20; i++) msg2_vt[i] = (void *)ms_stub;
    msg2_vt[0] = (void *)tu_qi; msg2_vt[1] = (void *)tu_addref; msg2_vt[2] = (void *)tu_release;
    msg2_vt[16] = (void *)msg2_bind;
    struct { void **vt; } msg2 = { msg2_vt };

    if (pSh) {
        MockBody2 mb = { mb2_vt, 1, 1, 0, 0, NULL };
        g_mb2_ptr = &mb;
        struct seh_node sn = {0, 0};
        struct seh_call_obj sco = { (void *)pSh, &msg2, NULL, 6 };
        int caught = seh_call(seh_invoke_cb, &sco, &sn);
        CHECK(caught && mb.refs == 1, "H13Z-33 MimeOleStripHeaders SEH unwind releases body (caught=%d refs=%ld)",
              caught, (long)mb.refs);
    }

    if (pDfs) {
        MockStm throwStm = { g_ms_vtbl, 1, "x", 1, 0, 0, 0, 0, 1, 0, NULL, NULL };
        struct seh_node sn = {0, 0};
        struct seh_call_obj sco = { (void *)pDfs, &throwStm, NULL, 7 };
        int caught = seh_call(seh_invoke_cb, &sco, &sn);
        CHECK(caught, "H13Z-33 MimeEditDocumentFromStream SEH unwind caught");
    }

    /* H13Z-33: inetcpl AddInternetPropertySheetsEx SEH unwind */
    void *pAips = (void *)GetProcAddress(hicpl, "AddInternetPropertySheetsEx");
    if (pAips) {
        struct seh_node sn = {0, 0};
        struct seh_call_obj sco = { pAips, (void *)throw_add_page, NULL, 8 };
        int caught = seh_call(seh_invoke_cb, &sco, &sn);
        CHECK(caught, "H13Z-33 AddInternetPropertySheetsEx SEH unwind caught");
    }

    /* H13Z-33 (long disp free) + H13Z-34 (HrSaveAttachToFile read error) + H13Z-63 (ACP 0xE9) */
    typedef HRESULT (WINAPI *att_bp_t)(void *, HANDLE, void **);
    typedef HRESULT (WINAPI *att_fr_t)(void *);
    typedef HRESULT (WINAPI *save_att_t)(void *, HANDLE, LPWSTR *);
    att_bp_t pAttBp = (att_bp_t)(void *)GetProcAddress(hic, "HrAttachDataFromBodyPart");
    att_fr_t pAttFr = (att_fr_t)(void *)GetProcAddress(hic, "HrFreeAttachData");
    save_att_t pSavAtt = (save_att_t)(void *)GetProcAddress(hic, "HrSaveAttachToFile");

    if (pAttBp && pAttFr && pSavAtt) {
        /* H13Z-34: HrSaveAttachToFile propagates stm->Read E_FAIL */
        MockStm failStm = { g_ms_vtbl, 1, "12345678", 8, 0, 1, 0, 0, 0, 0, NULL, NULL };
        MockBody2 mbFail = { mb2_vt, 1, 0, 0, 1, &failStm };
        g_mb2_ptr = &mbFail;
        LPWSTR outp = NULL;
        HRESULT hr_sf = pSavAtt(&msg2, (HANDLE)(uintptr_t)1, &outp);
        CHECK(hr_sf == E_FAIL && outp == NULL && mbFail.refs == 1 && failStm.refs == 1,
              "H13Z-34 HrSaveAttachToFile propagates E_FAIL hr=%#lx refs=%ld/%ld",
              (unsigned long)hr_sf, (long)mbFail.refs, (long)failStm.refs);

        /* H13Z-63: ACP "caf\xE9.txt" -> U+00E9 (not U+FFFD) */
        MockStm okStm = { g_ms_vtbl, 1, "DATA", 4, 0, 0, 0, 0, 0, 0, NULL, NULL };
        MockBody2 mbAcp = { mb2_vt, 1, 0, 0, 1, &okStm };
        g_mb2_ptr = &mbAcp;
        LPWSTR acpPath = NULL;
        HRESULT hr_acp = pSavAtt(&msg2, (HANDLE)(uintptr_t)1, &acpPath);
        CHECK(hr_acp == S_OK && acpPath != NULL && wcschr(acpPath, 0x00E9) != NULL && wcschr(acpPath, 0xFFFD) == NULL,
              "H13Z-63 HrSaveAttachToFile ACP 0xE9 -> U+00E9 hr=%#lx", (unsigned long)hr_acp);
        if (acpPath) { DeleteFileW(acpPath); CoTaskMemFree(acpPath); }

        /* H13Z-33: long >1024-byte disp is freed via CoTaskMemFree */
        TestSpy spy = { { &g_spy_vtbl }, 1, 0, 0, 0 };
        HRESULT spy_hr = CoRegisterMallocSpy(&spy.iface);
        MockBody2 mbLong = { mb2_vt, 1, 0, 1, 0, NULL };
        g_mb2_ptr = &mbLong;
        void *ad = NULL;
        spy.live_allocs = 0;
        HRESULT hr_bp = pAttBp(&msg2, (HANDLE)(uintptr_t)1, &ad);
        if (SUCCEEDED(spy_hr)) CoRevokeMallocSpy();
        CHECK(hr_bp == S_OK && ad != NULL && (!SUCCEEDED(spy_hr) || spy.live_allocs == 0),
              "H13Z-33 HrAttachDataFromBodyPart frees >1024B disp (live=%ld)", (long)spy.live_allocs);
        if (ad) pAttFr(ad);
    }

    VirtualFree(ro, 0, MEM_RELEASE);
}

/* =========================================================================
 * TEST 3: H13Z-6 — twaindsm DSM_Entry DAT_STATUS/MSG_GET fault-safe write
 * ========================================================================= */
typedef struct {
    uint32_t Id;
    uint16_t MajorNum, MinorNum, Language, Country;
    char Info[34];
    uint16_t ProtocolMajor, ProtocolMinor;
    uint32_t SupportedGroups;
    char Manufacturer[34], ProductFamily[34], ProductName[34];
} TW_ID_T;
typedef struct { uint16_t ConditionCode, Reserved; } TW_ST_T;
typedef uint16_t (WINAPI *dsm_entry_t)(TW_ID_T *, TW_ID_T *, uint32_t, uint16_t, uint16_t, void *);

struct twain_race_ctx {
    void *page;
    volatile LONG stop;
};
static DWORD WINAPI twain_prot_thr(LPVOID p)
{
    struct twain_race_ctx *c = (struct twain_race_ctx *)p;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_READONLY, &old);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    }
    return 0;
}

static void test_h13z6(void)
{
    HMODULE h = LoadLibraryA("twaindsm.dll");
    CHECK(h != NULL, "H13Z-6 load twaindsm.dll");
    if (!h) return;
    dsm_entry_t pDsm = (dsm_entry_t)(void *)GetProcAddress(h, "DSM_Entry");
    CHECK(pDsm != NULL, "H13Z-6 DSM_Entry");
    if (!pDsm) return;

    TW_ID_T orig;
    memset(&orig, 0, sizeof(orig));
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "H13Z-6 VirtualAlloc");
    if (!page) return;

    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READONLY, &old);
    uint16_t rc_ro = pDsm(&orig, NULL, 1, 8, 1, page);
    CHECK(rc_ro == 1, "H13Z-6 DSM_Entry DAT_STATUS RO returns TWRC_FAILURE (got %u)", rc_ro);

    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
    TW_ST_T st = { 0xFFFF, 0xFFFF };
    uint16_t rc_ok = pDsm(&orig, NULL, 1, 8, 1, &st);
    CHECK(rc_ok == 0 && st.ConditionCode == 9 && st.Reserved == 0,
          "H13Z-6 DSM_Entry DAT_STATUS RW returns TWCC_BADVALUE=9 (rc=%u cc=%u)", rc_ok, st.ConditionCode);

    /* Brief VirtualProtect race against DSM_Entry DAT_STATUS/MSG_GET */
    struct twain_race_ctx rctx = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, twain_prot_thr, &rctx, 0, NULL);
    for (int i = 0; i < 400; i++) {
        uint16_t r = pDsm(&orig, NULL, 1, 8, 1, page);
        if (r != 0 && r != 1) { CHECK(0, "H13Z-6 race unexpected rc=%u", r); break; }
    }
    InterlockedExchange(&rctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(1, "H13Z-6 DSM_Entry VirtualProtect race survived");
    VirtualFree(page, 0, MEM_RELEASE);
}

/* =========================================================================
 * TEST 4: H13Z-8 — rtutils CreateWaitEventBinding list links & UAF race
 * ========================================================================= */
typedef struct RT_LE { struct RT_LE *Flink, *Blink; } RT_LE;
typedef struct {
    HANDLE ee_Event;
    BOOL ee_bManualReset, ee_bInitialState, ee_bDeleteEvent;
    DWORD ee_Status;
    BOOL ee_bHighPriority;
    RT_LE eeL_wi;
    BOOL ee_bSignalSingle, ee_bOwnerSelf;
    INT ee_ArrayIndex;
    DWORD ee_ServerId;
    void *eeP_wte;
    RT_LE ee_ServerLinks, ee_Links;
    DWORD ee_RefCount; BOOL ee_bFlag; DWORD ee_EventId;
} WT_EE_T;
typedef struct {
    void (WINAPI *wi_Function)(void *);
    void *wi_Context;
    DWORD wi_ContextSz;
    BOOL wi_RunInServer;
    WT_EE_T *wiP_ee;
    RT_LE wi_ServerLinks, wi_Links;
} WT_WI_T;
typedef struct {
    void (WINAPI *te_Function)(void *);
    void *te_Context;
    DWORD te_ContextSz;
    BOOL te_RunInServer;
    int64_t te_Timeout;
    DWORD te_Status;
    RT_LE te_ServerLinks, te_Links;
    DWORD te_TimerId;
} WT_TE_T;

static void WINAPI dummy_wt_fn(void *ctx) { (void)ctx; }

typedef WT_EE_T *(WINAPI *cwe_t)(HANDLE, void *, BOOL, BOOL, LPCWSTR, BOOL, void *, void *, DWORD, BOOL);
typedef WT_WI_T *(WINAPI *cweb_t)(WT_EE_T *, void *, void *, DWORD, BOOL);
typedef DWORD    (WINAPI *dweb_t)(WT_WI_T *);
typedef void     (WINAPI *wtfe_t)(WT_EE_T *);
typedef WT_TE_T *(WINAPI *cwt_t)(void *, void *, DWORD, BOOL);
typedef DWORD    (WINAPI *uwt_t)(WT_TE_T *, int64_t *);
typedef void     (WINAPI *wtft_t)(WT_TE_T *);

struct rt_race_ctx {
    uwt_t pUwt;
    wtft_t pWtft;
    WT_TE_T * volatile cur;
    volatile LONG stop;
};
static DWORD WINAPI rt_upd_thr(LPVOID p)
{
    struct rt_race_ctx *c = (struct rt_race_ctx *)p;
    int64_t t = 1000;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        WT_TE_T *te = c->cur;
        if (te) c->pUwt(te, &t);
    }
    return 0;
}

static void test_h13z8(void)
{
    HMODULE h = LoadLibraryA("rtutils.dll");
    CHECK(h != NULL, "H13Z-8 load rtutils.dll");
    if (!h) return;
    cwe_t  pCwe  = (cwe_t)(void *)GetProcAddress(h, "CreateWaitEvent");
    cweb_t pCweb = (cweb_t)(void *)GetProcAddress(h, "CreateWaitEventBinding");
    dweb_t pDweb = (dweb_t)(void *)GetProcAddress(h, "DeRegisterWaitEventBinding");
    wtfe_t pWtfe = (wtfe_t)(void *)GetProcAddress(h, "WTFreeEvent");
    cwt_t  pCwt  = (cwt_t)(void *)GetProcAddress(h, "CreateWaitTimer");
    uwt_t  pUwt  = (uwt_t)(void *)GetProcAddress(h, "UpdateWaitTimer");
    wtft_t pWtft = (wtft_t)(void *)GetProcAddress(h, "WTFreeTimer");
    CHECK(pCwe && pCweb && pDweb && pWtfe && pCwt && pUwt && pWtft, "H13Z-8 GetProcAddress");
    if (!pCwe || !pCweb || !pDweb || !pWtfe || !pCwt || !pUwt || !pWtft) return;

    WT_EE_T *ee = pCwe(NULL, NULL, TRUE, FALSE, NULL, FALSE, NULL, NULL, 0, FALSE);
    CHECK(ee != NULL, "H13Z-8 CreateWaitEvent");
    if (ee) {
        WT_WI_T *wi = pCweb(ee, (void *)dummy_wt_fn, NULL, 0, FALSE);
        CHECK(wi != NULL, "H13Z-8 CreateWaitEventBinding");
        if (wi) {
            CHECK(ee->eeL_wi.Flink == &wi->wi_Links && wi->wi_Links.Blink == &ee->eeL_wi &&
                  wi->wi_Links.Flink == &ee->eeL_wi && ee->eeL_wi.Blink == &wi->wi_Links,
                  "H13Z-8 CreateWaitEventBinding links wi_Links into pee->eeL_wi");
            CHECK(pDweb(wi) == 0, "H13Z-8 DeRegisterWaitEventBinding");
            CHECK(ee->eeL_wi.Flink == &ee->eeL_wi && ee->eeL_wi.Blink == &ee->eeL_wi,
                  "H13Z-8 DeRegisterWaitEventBinding unlinks wi_Links");
        }
        pWtfe(ee);
    }

    /* Short concurrent UpdateWaitTimer vs WTFreeTimer stress */
    struct rt_race_ctx rctx = { pUwt, pWtft, NULL, 0 };
    HANDLE th = CreateThread(NULL, 0, rt_upd_thr, &rctx, 0, NULL);
    for (int i = 0; i < 300; i++) {
        WT_TE_T *te = pCwt((void *)dummy_wt_fn, NULL, 0, FALSE);
        if (!te) continue;
        rctx.cur = te;
        if ((i & 7) == 0) SwitchToThread();
        rctx.cur = NULL;
        pWtft(te);
    }
    InterlockedExchange(&rctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(1, "H13Z-8 UpdateWaitTimer vs WTFreeTimer race survived");
}

/* =========================================================================
 * TEST 5: H13Z-9, H13Z-35, H13Z-36, H13Z-63 — wiaservc & ntprint
 * ========================================================================= */
typedef BSTR (__cdecl *wias_fmt_t)(LPCSTR, ...);
static wias_fmt_t g_pWiasFmt = NULL;
static BSTR g_wias_fmt_res = (BSTR)(uintptr_t)1;

static DWORD WINAPI wias_stack_thr(LPVOID p)
{
    /* Fresh thread: ~200-1000 bytes below StackBase; 900x "%f" requires 7200 bytes > stack top! */
    const char *fmt = (const char *)p;
    g_wias_fmt_res = g_pWiasFmt(fmt);
    return 0;
}

static void test_wiaservc_and_ntprint(void)
{
    HMODULE hn = LoadLibraryA("ntprint.dll");
    CHECK(hn != NULL, "load ntprint");
    if (hn) {
        typedef HANDLE (WINAPI *cdil_t)(HWND);
        typedef BOOL   (WINAPI *ddil_t)(HANDLE);
        typedef BOOL   (WINAPI *bdi_t)(HANDLE, void *, DWORD);
        typedef BOOL   (WINAPI *sel_t)(HANDLE);
        typedef void  *(WINAPI *gsdi_t)(HANDLE);
        typedef void  *(WINAPI *gdi3_t)(void *);
        typedef void   (WINAPI *ddi3_t)(void *);
        typedef void   (WINAPI *dsdi_t)(void *);
        cdil_t pCdil = (cdil_t)(void *)GetProcAddress(hn, "PSetupCreatePrinterDeviceInfoList");
        ddil_t pDdil = (ddil_t)(void *)GetProcAddress(hn, "PSetupDestroyPrinterDeviceInfoList");
        bdi_t  pBdi  = (bdi_t)(void *)GetProcAddress(hn, "PSetupBuildDriversFromPath");
        sel_t  pSel  = (sel_t)(void *)GetProcAddress(hn, "PSetupSelectDriver");
        gsdi_t pGsdi = (gsdi_t)(void *)GetProcAddress(hn, "PSetupGetSelectedDriverInfo");
        gdi3_t pGdi3 = (gdi3_t)(void *)GetProcAddress(hn, "PSetupGetDriverInfo3");
        ddi3_t pDdi3 = (ddi3_t)(void *)GetProcAddress(hn, "PSetupDestroyDriverInfo3");
        dsdi_t pDsdi = (dsdi_t)(void *)GetProcAddress(hn, "PSetupDestroySelectedDriverInfo");
        if (pCdil && pDdil && pBdi && pSel && pGsdi && pGdi3 && pDdi3 && pDsdi) {
            HANDLE hdl = pCdil(NULL);
            if (hdl) {
                pBdi(hdl, NULL, 0);
                if (pSel(hdl)) {
                    void *si = pGsdi(hdl);
                    if (si) {
                        void *di3 = pGdi3(si);
                        CHECK(di3 != NULL, "H13Z-36 PSetupGetDriverInfo3 normal path");
                        if (di3) pDdi3(di3);
                        pDsdi(si);
                    }
                }
                pDdil(hdl);
            }
        }
    }

    HMODULE hw = LoadLibraryA("wiaservc.dll");
#ifndef __x86_64__
    CHECK(hw == NULL, "wiaservc.dll absent on i386 (Win11 x64-only)");
    return;
#else
    CHECK(hw != NULL, "load wiaservc");
    if (!hw) return;
#endif

    g_pWiasFmt = (wias_fmt_t)(void *)GetProcAddress(hw, "wiasFormatArgs");
    CHECK(g_pWiasFmt != NULL, "wiasFormatArgs");
    if (g_pWiasFmt) {
        /* H13Z-63: ACP 0xE9 -> U+00E9 */
        BSTR b = g_pWiasFmt("caf\xE9.txt");
        CHECK(b != NULL && wcschr(b, 0x00E9) != NULL && wcschr(b, 0xFFFD) == NULL,
              "H13Z-63 wiasFormatArgs ACP 0xE9 -> U+00E9");
        if (b) SysFreeString(b);

        /* H13Z-9: huge specifier list exceeding thread stack top returns NULL cleanly */
        static char big_fmt[1804];
        for (int i = 0; i < 900; i++) { big_fmt[i * 2] = '%'; big_fmt[i * 2 + 1] = 'f'; }
        big_fmt[1800] = 0;
        g_wias_fmt_res = (BSTR)(uintptr_t)1;
        HANDLE th = CreateThread(NULL, 0, wias_stack_thr, big_fmt, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(g_wias_fmt_res == NULL, "H13Z-9 wiasFormatArgs over-stack va_list returns NULL (got %p)", (void *)g_wias_fmt_res);
        if (g_wias_fmt_res && g_wias_fmt_res != (BSTR)(uintptr_t)1) SysFreeString(g_wias_fmt_res);
    }

    /* H13Z-35: wiasGetImageInformation signed 32-bit overflow */
    typedef HRESULT (WINAPI *citem_t)(LONG, BSTR, BSTR, void *, LONG, BYTE **, void **);
    typedef HRESULT (WINAPI *wpl_t)(BYTE *, ULONG, LONG);
    typedef HRESULT (WINAPI *wpg_t)(BYTE *, ULONG, const GUID *);
    typedef HRESULT (WINAPI *gii_t)(BYTE *, LONG, void *);
    typedef HRESULT (WINAPI *rmul_t)(BYTE *, ULONG, const void *, void *, void *);
    typedef HRESULT (WINAPI *gpa_t)(BYTE *, LONG, const void *, ULONG *, void *);
    typedef HRESULT (WINAPI *fctx_t)(BYTE *);
    citem_t pCitem = (citem_t)(void *)GetProcAddress(hw, "wiasCreateDrvItem");
    wpl_t   pWpl   = (wpl_t)(void *)GetProcAddress(hw, "wiasWritePropLong");
    wpg_t   pWpg   = (wpg_t)(void *)GetProcAddress(hw, "wiasWritePropGuid");
    gii_t   pGii   = (gii_t)(void *)GetProcAddress(hw, "wiasGetImageInformation");
    rmul_t  pRmul  = (rmul_t)(void *)GetProcAddress(hw, "wiasReadMultiple");
    gpa_t   pGpa   = (gpa_t)(void *)GetProcAddress(hw, "wiasGetPropertyAttributes");
    fctx_t  pFctx  = (fctx_t)(void *)GetProcAddress(hw, "wiasFreeContext");

    /* Also create an app item context via wiasCreateChildAppItem or wiasGetDrvItem? Let's check wiasCreateChildAppItem */
    typedef HRESULT (WINAPI *ccai_t)(BYTE *, LONG, BSTR, BSTR, BYTE **);
    ccai_t pCcai = (ccai_t)(void *)GetProcAddress(hw, "wiasCreateChildAppItem");
    BYTE *ctx = NULL;
    if (pCcai) {
        BSTR n1 = SysAllocString(L"Root"), n2 = SysAllocString(L"0000\\Root");
        pCcai(NULL, 0, n1, n2, &ctx);
        SysFreeString(n1); SysFreeString(n2);
    }
    CHECK(ctx != NULL, "H13Z-35/36 wiasCreateChildAppItem");
    if (ctx && pWpl && pGii) {
        /* WIA_IPA_PIXELS_PER_LINE=4103, WIA_IPA_NUMBER_OF_LINES=4104, WIA_IPA_DEPTH=4105 */
        pWpl(ctx, 4103, 0x7FFFFFFF);
        pWpl(ctx, 4105, 32);
        pWpl(ctx, 4104, 1);
        unsigned char tc[160];
        memset(tc, 0, sizeof(tc));
        HRESULT hr_ov = pGii(ctx, 0, tc);
        CHECK(hr_ov == E_INVALIDARG, "H13Z-35 wiasGetImageInformation rejects 32-bit bpl overflow hr=%#lx", (unsigned long)hr_ov);

        /* H13Z-36: wiasReadMultiple & wiasGetPropertyAttributes OOM rollback via IMallocSpy */
        if (pWpg && pRmul && pGpa) {
            pWpg(ctx, 6001, &kIID_IUnknown_L);
            pWpg(ctx, 6002, &kIID_IStream_L);
            struct { ULONG ulKind; union { ULONG propid; LPOLESTR lpwstr; } u; } ps[2] = {
                { 1, { 6001 } }, { 1, { 6002 } }
            };
            PROPVARIANT pv[2], pvOld[2];
            memset(pv, 0, sizeof(pv)); memset(pvOld, 0, sizeof(pvOld));
            ULONG fl[2] = {0, 0};

            TestSpy spy = { { &g_spy_vtbl }, 1, 0, 2, 0 }; /* fail 2nd CoTaskMemAlloc! */
            HRESULT spy_hr = CoRegisterMallocSpy(&spy.iface);
            HRESULT hr_rm = pRmul(ctx, 2, ps, pv, pvOld);
            if (SUCCEEDED(spy_hr)) CoRevokeMallocSpy();
            CHECK(!SUCCEEDED(spy_hr) || (hr_rm == E_OUTOFMEMORY && spy.live_allocs == 0 && pv[0].vt == 0),
                  "H13Z-36 wiasReadMultiple OOM rollback hr=%#lx live=%ld vt0=%u",
                  (unsigned long)hr_rm, (long)spy.live_allocs, (unsigned)pv[0].vt);

            spy.live_allocs = 0; spy.call_idx = 0; spy.fail_on_nth = 2;
            spy_hr = CoRegisterMallocSpy(&spy.iface);
            HRESULT hr_ga = pGpa(ctx, 2, ps, fl, pv);
            if (SUCCEEDED(spy_hr)) CoRevokeMallocSpy();
            CHECK(!SUCCEEDED(spy_hr) || (hr_ga == E_OUTOFMEMORY && spy.live_allocs == 0 && pv[0].vt == 0),
                  "H13Z-36 wiasGetPropertyAttributes OOM rollback hr=%#lx live=%ld vt0=%u",
                  (unsigned long)hr_ga, (long)spy.live_allocs, (unsigned)pv[0].vt);
        }
        if (pFctx) pFctx(ctx);
    }
    (void)pCitem;
}

/* =========================================================================
 * TEST 6: H13Z-62 — EnumPStoreProviders mutex destroy + atomic globals
 * ========================================================================= */
static void test_h13z62(void)
{
    HMODULE hp = LoadLibraryA("pstorec.dll");
    HMODULE hc = LoadLibraryA("cards.dll");
    HMODULE ha = LoadLibraryA("atmlib.dll");
    HMODULE hi = LoadLibraryA("inetcomm.dll");
    CHECK(hp && hc && ha && hi, "H13Z-62 load pstorec/cards/atmlib/inetcomm");
    if (!hp || !hc || !ha || !hi) return;

    typedef HRESULT (WINAPI *ep_t)(DWORD, void **);
    ep_t pEp = (ep_t)(void *)GetProcAddress(hp, "PStoreEnumProviders");
    if (pEp) {
        for (int i = 0; i < 32; i++) {
            void *en = NULL;
            if (pEp(0, &en) == S_OK && en) IUnknown_Release((IUnknown *)en);
        }
        CHECK(1, "H13Z-62 PStoreEnumProviders create/release loop");
    }

    typedef HRESULT (WINAPI *cm_t)(DWORD);
    typedef BOOL (WINAPI *ci_t)(INT *, INT *);
    typedef void (WINAPI *ct_t)(void);
    typedef BOOL (WINAPI *al_t)(void);
    cm_t pCm = (cm_t)(void *)GetProcAddress(hi, "MimeOleSetCompatMode");
    ci_t pCi = (ci_t)(void *)GetProcAddress(hc, "cdtInit");
    ct_t pCt = (ct_t)(void *)GetProcAddress(hc, "cdtTerm");
    al_t pAl = (al_t)(void *)GetProcAddress(ha, "ATMProperlyLoaded");
    if (pCm) CHECK(pCm(1) == S_OK && pCm(0) == S_OK, "H13Z-62 MimeOleSetCompatMode");
    if (pCi && pCt) { INT x = 0, y = 0; CHECK(pCi(&x, &y) == TRUE && x == 71 && y == 96, "H13Z-62 cdtInit"); pCt(); }
    if (pAl) CHECK(pAl() == TRUE, "H13Z-62 ATMProperlyLoaded");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_h13z3();
    test_inetcomm_and_sti();
    test_h13z6();
    test_h13z8();
    test_wiaservc_and_ntprint();
    test_h13z62();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H13_W11C2_P4_SAT_1440 FAILED (%d failed, %d passed)\n", g_fail, g_pass);
        return 1;
    }
    printf("TEST_H13_W11C2_P4_SAT_1440 OK (%d checks)\n", g_pass);
    return 0;
}
