/*
 * Bug Hunt 46 P1 regression test (H46-UNI-02 + H46-UNI-11):
 *   - Unified COM IStream reader/writer in src/util/istream_read.h across all 6 callers:
 *       1. src/ole32_ole.cpp      (ReadFmtUserTypeStg / WriteFmtUserTypeStg)
 *       2. src/prntvpt.cpp        (PTConvertDevModeToPrintTicket / PTConvertPrintTicketToDevMode)
 *       3. src/opcservices.cpp    (IOpcFactory::WritePackageToStream / ReadPackageFromStream + zlib deflate/inflate)
 *       4. src/gdiplus_metafile.cpp (GdipCreateMetafileFromStream)
 *       5. src/p123_com_classes.cpp (CLSID_XMLDocument IPersistStreamInit::Load)
 *       6. src/d2d1_svg.cpp       (ID2D1DeviceContext5::CreateSvgDocument + ID2D1SvgDocument::Serialize)
 *   - Verifies:
 *       * < 2 GiB guest-heap staging for buffer + ULONG got/put + STATSTG + QI/OpenStream args on i386
 *       * Multi-chunk streaming (> 16 KiB) with small partial chunks + S_FALSE short-read termination
 *       * Exact HRESULT error propagation on IStream::Read failure (never silent S_OK with truncated data)
 *       * Clean SEH unwind inside guest IStream::Read (no ref leak, no crash/memory leak)
 */
#define CINTERFACE
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <wincodec.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

#define SLOT(o, i) ((*(void ***)(o))[i])

static int ptr_guest_ok(const void *p)
{
    if (!p) return 0;
#if !defined(__x86_64__)
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    return 1;
}

/* ---- Cross-arch SEH helper ---- */
struct seh_node {
    DWORD expect_code;
    volatile DWORD got_code;
};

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
    if (n->expect_code && r->ExceptionCode != n->expect_code) return ExceptionContinueSearch;
    n->got_code = r->ExceptionCode;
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
    if (f->n->expect_code && r->ExceptionCode != f->n->expect_code) return ExceptionContinueSearch;
    f->n->got_code = r->ExceptionCode;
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

static const GUID kIID_IUnknown          = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_ISeqStream        = { 0x0C733A30, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const GUID kIID_IStream           = { 0x0000000C, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IStorage          = { 0x0000000B, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_OpcFactory      = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID kIID_IOpcFactory       = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };
static const GUID kCLSID_XMLDocument     = { 0xCFC399AF, 0xD876, 0x11D0, { 0x9C,0x10,0x00,0xC0,0x4F,0xC9,0x9C,0x8E } };
static const GUID kIID_IPersistStreamInit= { 0x7FD52380, 0x4E07, 0x101B, { 0xAE,0x2D,0x08,0x00,0x2B,0x2E,0xC7,0x13 } };
static const GUID kCLSID_WICFactory      = { 0xCACAF262, 0x9370, 0x4615, { 0xA1,0x3B,0x9F,0x55,0x39,0xDA,0x4C,0x0A } };
static const GUID kIID_IWICFactory       = { 0xEC5EC8A9, 0xC395, 0x4314, { 0x9C,0x77,0x54,0xD7,0xA9,0x35,0xFF,0x70 } };
static const GUID kGUID_WIC32PBGRA       = { 0x6FDDC324, 0x4E03, 0x4BFE, { 0xB1,0x85,0x3D,0x77,0x76,0x8D,0xC9,0x10 } };
static const GUID kIID_ID2D1Factory1     = { 0xBB12D362, 0xDAEE, 0x4B9A, { 0xAA,0x1D,0x14,0xBA,0x40,0x1C,0xFA,0x1F } };
static const GUID kIID_ID2D1DeviceCtx5   = { 0x7836D248, 0x68CC, 0x4DF6, { 0xB9,0xE8,0xDE,0x99,0x1B,0xF6,0x2E,0xB7 } };

/* ---- Instrumented guest IStream ---- */
typedef struct ProbeStream {
    IStream iface;
    LONG ref;
    BYTE *data;
    size_t len;
    size_t cap;
    size_t pos;
    ULONG max_chunk;
    int s_false_on_eof;
    HRESULT fail_hr;
    int fail_on_read;       /* 1-based Read call index returning fail_hr */
    int seh_on_read;        /* 1-based Read call index raising SEH 0xE0460201 */
    int read_calls;
    int write_calls;
    int read_after_s_false;
    int s_false_returned;
    int bad_ptrs;
} ProbeStream;

static void ps_init(ProbeStream *s, const void *buf, size_t len, ULONG max_chunk)
{
    memset(s, 0, sizeof *s);
    s->ref = 1;
    s->max_chunk = max_chunk ? max_chunk : 512;
    if (len) {
        s->data = (BYTE *)malloc(len);
        if (s->data) {
            memcpy(s->data, buf, len);
            s->len = s->cap = len;
        }
    }
}

static void ps_free(ProbeStream *s)
{
    free(s->data);
    s->data = NULL;
    s->len = s->cap = s->pos = 0;
}

static HRESULT STDMETHODCALLTYPE ps_qi(IStream *me, REFIID iid, void **out)
{
    ProbeStream *s = (ProbeStream *)me;
    if (!ptr_guest_ok(iid) || !ptr_guest_ok(out)) s->bad_ptrs++;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &kIID_IUnknown) || IsEqualIID(iid, &kIID_ISeqStream) || IsEqualIID(iid, &kIID_IStream)) {
        *out = me;
        InterlockedIncrement(&s->ref);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ps_addref(IStream *me) { return (ULONG)InterlockedIncrement(&((ProbeStream *)me)->ref); }
static ULONG STDMETHODCALLTYPE ps_release(IStream *me) { return (ULONG)InterlockedDecrement(&((ProbeStream *)me)->ref); }

static HRESULT STDMETHODCALLTYPE ps_read(IStream *me, void *pv, ULONG cb, ULONG *pcbRead)
{
    ProbeStream *s = (ProbeStream *)me;
    s->read_calls++;
    if (!ptr_guest_ok(pv) || (pcbRead && !ptr_guest_ok(pcbRead))) s->bad_ptrs++;
    if (s->s_false_returned) s->read_after_s_false++;
    if (s->seh_on_read && s->read_calls == s->seh_on_read)
        RaiseException(0xE0460201u, 0, 0, NULL);
    if (s->fail_on_read && s->read_calls == s->fail_on_read) {
        if (pcbRead) *pcbRead = 0;
        return s->fail_hr ? s->fail_hr : E_FAIL;
    }
    size_t rem = s->pos < s->len ? s->len - s->pos : 0;
    ULONG take = cb;
    if (take > s->max_chunk) take = s->max_chunk;
    if (take > rem) take = (ULONG)rem;
    if (take) {
        memcpy(pv, s->data + s->pos, take);
        s->pos += take;
    }
    if (pcbRead) *pcbRead = take;
    if (s->s_false_on_eof && s->pos == s->len) {
        s->s_false_returned = 1;
        return S_FALSE;
    }
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE ps_write(IStream *me, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    ProbeStream *s = (ProbeStream *)me;
    s->write_calls++;
    if ((cb && !ptr_guest_ok(pv)) || (pcbWritten && !ptr_guest_ok(pcbWritten))) s->bad_ptrs++;
    ULONG take = cb > s->max_chunk ? s->max_chunk : cb;
    if (s->pos + take > s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 4096;
        while (nc < s->pos + take) nc *= 2;
        BYTE *nb = (BYTE *)realloc(s->data, nc);
        if (!nb) return E_OUTOFMEMORY;
        s->data = nb;
        s->cap = nc;
    }
    if (take) {
        memcpy(s->data + s->pos, pv, take);
        s->pos += take;
        if (s->pos > s->len) s->len = s->pos;
    }
    if (pcbWritten) *pcbWritten = take;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE ps_seek(IStream *me, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newPos)
{
    ProbeStream *s = (ProbeStream *)me;
    if (newPos && !ptr_guest_ok(newPos)) s->bad_ptrs++;
    LONGLONG base = origin == STREAM_SEEK_SET ? 0 : (origin == STREAM_SEEK_CUR ? (LONGLONG)s->pos : (LONGLONG)s->len);
    LONGLONG np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    s->pos = (size_t)np;
    if (newPos) newPos->QuadPart = (ULONGLONG)s->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ps_setsize(IStream *me, ULARGE_INTEGER sz) { (void)me; (void)sz; return S_OK; }
static HRESULT STDMETHODCALLTYPE ps_copyto(IStream *me, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)me;(void)p;(void)cb;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ps_commit(IStream *me, DWORD f) { (void)me;(void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE ps_revert(IStream *me) { (void)me; return S_OK; }
static HRESULT STDMETHODCALLTYPE ps_lock(IStream *me, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)me;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ps_unlock(IStream *me, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)me;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ps_stat(IStream *me, STATSTG *st, DWORD flags)
{
    ProbeStream *s = (ProbeStream *)me;
    (void)flags;
    if (!ptr_guest_ok(st)) s->bad_ptrs++;
    if (!st) return STG_E_INVALIDPOINTER;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = (ULONGLONG)s->len;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ps_clone(IStream *me, IStream **out) { (void)me;(void)out; return E_NOTIMPL; }

static IStreamVtbl g_ps_vtbl = {
    ps_qi, ps_addref, ps_release, ps_read, ps_write, ps_seek, ps_setsize,
    ps_copyto, ps_commit, ps_revert, ps_lock, ps_unlock, ps_stat, ps_clone
};

/* ---- Custom guest IStorage for ole32_ole.cpp ---- */
typedef struct ProbeStorage {
    IStorage iface;
    LONG ref;
    ProbeStream *stm;
    int bad_ptrs;
} ProbeStorage;

static HRESULT STDMETHODCALLTYPE pstg_qi(IStorage *me, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &kIID_IUnknown) || IsEqualIID(iid, &kIID_IStorage)) { *out = me; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE pstg_addref(IStorage *me) { return (ULONG)InterlockedIncrement(&((ProbeStorage *)me)->ref); }
static ULONG STDMETHODCALLTYPE pstg_release(IStorage *me) { return (ULONG)InterlockedDecrement(&((ProbeStorage *)me)->ref); }
static HRESULT STDMETHODCALLTYPE pstg_create(IStorage *me, const OLECHAR *name, DWORD m, DWORD r1, DWORD r2, IStream **out)
{
    ProbeStorage *ps = (ProbeStorage *)me;
    (void)m; (void)r1; (void)r2;
    if (!ptr_guest_ok(name) || !ptr_guest_ok(out)) ps->bad_ptrs++;
    ps->stm->pos = 0; ps->stm->len = 0;
    *out = &ps->stm->iface;
    IStream_AddRef(*out);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE pstg_open(IStorage *me, const OLECHAR *name, void *r1, DWORD m, DWORD r2, IStream **out)
{
    ProbeStorage *ps = (ProbeStorage *)me;
    (void)r1; (void)m; (void)r2;
    if (!ptr_guest_ok(name) || !ptr_guest_ok(out)) ps->bad_ptrs++;
    ps->stm->pos = 0;
    *out = &ps->stm->iface;
    IStream_AddRef(*out);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE pstg_cs(IStorage *me, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStorage **o) { (void)me;(void)n;(void)m;(void)r1;(void)r2;(void)o; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstg_os(IStorage *me, const OLECHAR *n, IStorage *p, DWORD m, SNB s, DWORD r, IStorage **o) { (void)me;(void)n;(void)p;(void)m;(void)s;(void)r;(void)o; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstg_ct(IStorage *me, DWORD c, const IID *e, SNB s, IStorage *d) { (void)me;(void)c;(void)e;(void)s;(void)d; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstg_mv(IStorage *me, const OLECHAR *n, IStorage *d, const OLECHAR *nn, DWORD f) { (void)me;(void)n;(void)d;(void)nn;(void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstg_cm(IStorage *me, DWORD f) { (void)me;(void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE pstg_rv(IStorage *me) { (void)me; return S_OK; }
static HRESULT STDMETHODCALLTYPE pstg_en(IStorage *me, DWORD a, void *b, DWORD c, IEnumSTATSTG **o) { (void)me;(void)a;(void)b;(void)c;(void)o; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstg_de(IStorage *me, const OLECHAR *n) { (void)me;(void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstg_rn(IStorage *me, const OLECHAR *a, const OLECHAR *b) { (void)me;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstg_tm(IStorage *me, const OLECHAR *n, const FILETIME *a, const FILETIME *b, const FILETIME *c) { (void)me;(void)n;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstg_sc(IStorage *me, REFCLSID c) { (void)me;(void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE pstg_sb(IStorage *me, DWORD a, DWORD b) { (void)me;(void)a;(void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE pstg_stat(IStorage *me, STATSTG *st, DWORD f) { (void)me;(void)f; memset(st, 0, sizeof *st); st->type = STGTY_STORAGE; return S_OK; }

static IStorageVtbl g_pstg_vtbl = {
    pstg_qi, pstg_addref, pstg_release, pstg_create, pstg_open, pstg_cs, pstg_os, pstg_ct,
    pstg_mv, pstg_cm, pstg_rv, pstg_en, pstg_de, pstg_rn, pstg_tm, pstg_sc, pstg_sb, pstg_stat
};

/* ---- 1. ole32_ole.cpp ---- */
static HRESULT (WINAPI *pCoInitEx)(LPVOID, DWORD);
static void    (WINAPI *pCoUninit)(void);
static HRESULT (WINAPI *pCoCreateInst)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
static void    (WINAPI *pCoTaskFree)(LPVOID);
static HRESULT (WINAPI *pWriteFmt)(IStorage *, CLIPFORMAT, LPOLESTR);
static HRESULT (WINAPI *pReadFmt)(IStorage *, CLIPFORMAT *, LPOLESTR *);

static void call_readfmt(void *arg)
{
    ProbeStorage *stg = (ProbeStorage *)arg;
    CLIPFORMAT cf = 0; LPOLESTR ut = NULL;
    (void)pReadFmt(&stg->iface, &cf, &ut);
    if (ut) pCoTaskFree(ut);
}

static void test_ole32_ole(void)
{
    ProbeStream stm;
    ps_init(&stm, NULL, 0, 512);
    stm.iface.lpVtbl = &g_ps_vtbl;
    ProbeStorage stg = { { &g_pstg_vtbl }, 1, &stm, 0 };

    /* Write >20 KiB user type (multi-chunk) and read back */
    size_t ulen = 11000;
    WCHAR *big_ut = (WCHAR *)malloc((ulen + 1) * sizeof(WCHAR));
    CHECK(big_ut != NULL, "alloc big_ut");
    if (!big_ut) return;
    for (size_t i = 0; i < ulen; i++) big_ut[i] = (WCHAR)('A' + (i % 26));
    big_ut[ulen] = 0;

    HRESULT hr = pWriteFmt(&stg.iface, CF_TEXT, big_ut);
    CHECK(hr == S_OK && stm.len > 22000 && stm.write_calls > 1 && stm.bad_ptrs == 0 && stg.bad_ptrs == 0 && stm.ref == 1,
          "ole32 WriteFmtUserTypeStg hr=%#lx len=%lu wc=%d bad=%d/%d ref=%ld",
          (unsigned long)hr, (unsigned long)stm.len, stm.write_calls, stm.bad_ptrs, stg.bad_ptrs, stm.ref);

    CLIPFORMAT cf = 0; LPOLESTR got_ut = NULL;
    stm.read_calls = 0;
    hr = pReadFmt(&stg.iface, &cf, &got_ut);
    CHECK(hr == S_OK && cf == CF_TEXT && got_ut && wcscmp(got_ut, big_ut) == 0 &&
          stm.read_calls > 1 && stm.bad_ptrs == 0 && stg.bad_ptrs == 0 && stm.ref == 1,
          "ole32 ReadFmtUserTypeStg multi-chunk hr=%#lx cf=%u rc=%d bad=%d/%d ref=%ld",
          (unsigned long)hr, (unsigned)cf, stm.read_calls, stm.bad_ptrs, stg.bad_ptrs, stm.ref);
    if (got_ut) pCoTaskFree(got_ut);

    /* H46-UNI-02 core bug: Read() returning STG_E_READFAULT mid-stream MUST NOT return S_OK */
    stm.read_calls = 0;
    stm.fail_on_read = 2;
    stm.fail_hr = STG_E_READFAULT;
    cf = 0; got_ut = NULL;
    hr = pReadFmt(&stg.iface, &cf, &got_ut);
    CHECK(hr == STG_E_READFAULT && got_ut == NULL && stm.ref == 1,
          "ole32 ReadFmtUserTypeStg error propagation hr=%#lx ut=%p ref=%ld",
          (unsigned long)hr, (void *)got_ut, stm.ref);
    stm.fail_on_read = 0;

    /* SEH unwind mid-stream drops IStream ref cleanly */
    stm.read_calls = 0;
    stm.seh_on_read = 2;
    struct seh_node sn = { 0xE0460201u, 0 };
    CHECK(seh_call(call_readfmt, &stg, &sn) == 1 && sn.got_code == 0xE0460201u && stm.ref == 1,
          "ole32 ReadFmtUserTypeStg SEH unwind code=%#lx ref=%ld", (unsigned long)sn.got_code, stm.ref);

    free(big_ut);
    ps_free(&stm);
}

/* ---- 2. prntvpt.cpp ---- */
typedef HRESULT (WINAPI *pt_open_t)(PCWSTR, DWORD, HANDLE *);
typedef HRESULT (WINAPI *pt_close_t)(HANDLE);
typedef HRESULT (WINAPI *pt_rel_t)(PVOID);
typedef HRESULT (WINAPI *pt_dm2pt_t)(HANDLE, ULONG, DEVMODEW *, DWORD, IStream *);
typedef HRESULT (WINAPI *pt_pt2dm_t)(HANDLE, IStream *, DWORD, DWORD, ULONG *, DEVMODEW **, BSTR *);

struct pt_seh_ctx { pt_pt2dm_t fn; HANDLE hpt; IStream *stm; };
static void call_pt2dm(void *arg)
{
    struct pt_seh_ctx *c = (struct pt_seh_ctx *)arg;
    ULONG cb = 0; DEVMODEW *dm = NULL;
    (void)c->fn(c->hpt, c->stm, 0, 2, &cb, &dm, NULL);
}

static void test_prntvpt(void)
{
    HMODULE hm = LoadLibraryA("prntvpt.dll");
    CHECK(hm != NULL, "load prntvpt.dll");
    if (!hm) return;
    pt_open_t pOpen = (pt_open_t)(void *)GetProcAddress(hm, "PTOpenProvider");
    pt_close_t pClose = (pt_close_t)(void *)GetProcAddress(hm, "PTCloseProvider");
    pt_rel_t pRel = (pt_rel_t)(void *)GetProcAddress(hm, "PTReleaseMemory");
    pt_dm2pt_t pDM2PT = (pt_dm2pt_t)(void *)GetProcAddress(hm, "PTConvertDevModeToPrintTicket");
    pt_pt2dm_t pPT2DM = (pt_pt2dm_t)(void *)GetProcAddress(hm, "PTConvertPrintTicketToDevMode");
    CHECK(pOpen && pClose && pRel && pDM2PT && pPT2DM, "prntvpt exports");
    if (!pOpen || !pClose || !pRel || !pDM2PT || !pPT2DM) return;

    HANDLE hpt = NULL;
    HRESULT hr = pOpen(L"Microsoft Print to PDF", 1, &hpt);
    CHECK(hr == S_OK && hpt, "PTOpenProvider hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !hpt) return;

    ProbeStream wstm;
    ps_init(&wstm, NULL, 0, 512);
    wstm.iface.lpVtbl = &g_ps_vtbl;
    DEVMODEW dm;
    memset(&dm, 0, sizeof dm);
    dm.dmSize = sizeof dm;
    dm.dmFields = DM_ORIENTATION | DM_COPIES;
    dm.dmOrientation = DMORIENT_LANDSCAPE;
    dm.dmCopies = 2;
    hr = pDM2PT(hpt, sizeof dm, &dm, 2, &wstm.iface);
    CHECK(hr == S_OK && wstm.len > 100 && wstm.write_calls > 0 && wstm.bad_ptrs == 0,
          "prntvpt DM2PT hr=%#lx len=%lu wc=%d bad=%d",
          (unsigned long)hr, (unsigned long)wstm.len, wstm.write_calls, wstm.bad_ptrs);

    /* Pad XML to >20 KiB with an XML comment to verify multi-chunk Read + S_FALSE stop */
    size_t pad = 20000;
    size_t total = wstm.len + pad + 16;
    char *big_xml = (char *)malloc(total);
    CHECK(big_xml != NULL, "alloc big_xml");
    if (big_xml) {
        size_t pos = wstm.len;
        memcpy(big_xml, wstm.data, pos);
        memcpy(big_xml + pos, "<!--", 4); pos += 4;
        memset(big_xml + pos, 'x', pad); pos += pad;
        memcpy(big_xml + pos, "-->", 3); pos += 3;

        ProbeStream rstm;
        ps_init(&rstm, big_xml, pos, 512);
        rstm.iface.lpVtbl = &g_ps_vtbl;
        rstm.s_false_on_eof = 1;
        ULONG cbdm = 0; DEVMODEW *out_dm = NULL;
        hr = pPT2DM(hpt, &rstm.iface, 0, 2, &cbdm, &out_dm, NULL);
        CHECK(hr == S_OK && out_dm && out_dm->dmOrientation == DMORIENT_LANDSCAPE &&
              rstm.read_calls > 10 && rstm.bad_ptrs == 0 && rstm.read_after_s_false == 0,
              "prntvpt PT2DM multi-chunk hr=%#lx rc=%d bad=%d after_sf=%d",
              (unsigned long)hr, rstm.read_calls, rstm.bad_ptrs, rstm.read_after_s_false);
        if (out_dm) pRel(out_dm);

        /* Error propagation */
        rstm.pos = 0; rstm.read_calls = 0; rstm.s_false_returned = 0;
        rstm.fail_on_read = 2; rstm.fail_hr = E_ACCESSDENIED;
        cbdm = 0; out_dm = NULL;
        hr = pPT2DM(hpt, &rstm.iface, 0, 2, &cbdm, &out_dm, NULL);
        CHECK(FAILED(hr) && out_dm == NULL, "prntvpt PT2DM Read failure hr=%#lx", (unsigned long)hr);
        rstm.fail_on_read = 0;

        /* SEH unwind */
        rstm.pos = 0; rstm.read_calls = 0; rstm.s_false_returned = 0;
        rstm.seh_on_read = 2;
        struct pt_seh_ctx ctx = { pPT2DM, hpt, &rstm.iface };
        struct seh_node sn = { 0xE0460201u, 0 };
        CHECK(seh_call(call_pt2dm, &ctx, &sn) == 1 && sn.got_code == 0xE0460201u,
              "prntvpt PT2DM SEH unwind code=%#lx", (unsigned long)sn.got_code);

        ps_free(&rstm);
        free(big_xml);
    }
    ps_free(&wstm);
    pClose(hpt);
}

/* ---- 3. opcservices.cpp (IStream read/write + S_FALSE + H46-UNI-11 deflate/inflate) ---- */
typedef struct OpcFac OpcFac;
typedef struct OpcPkg OpcPkg;
typedef struct OpcPartSet OpcPartSet;
typedef struct OpcPart OpcPart;
struct OpcFac {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(OpcFac *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(OpcFac *);
        ULONG   (STDMETHODCALLTYPE *Release)(OpcFac *);
        HRESULT (STDMETHODCALLTYPE *CreatePackageRootUri)(OpcFac *, void **);
        HRESULT (STDMETHODCALLTYPE *CreatePartUri)(OpcFac *, LPCWSTR, IUnknown **);
        HRESULT (STDMETHODCALLTYPE *CreateStreamOnFile)(OpcFac *, LPCWSTR, DWORD, void *, DWORD, IStream **);
        HRESULT (STDMETHODCALLTYPE *CreatePackage)(OpcFac *, OpcPkg **);
        HRESULT (STDMETHODCALLTYPE *ReadPackageFromStream)(OpcFac *, IStream *, DWORD, OpcPkg **);
        HRESULT (STDMETHODCALLTYPE *WritePackageToStream)(OpcFac *, OpcPkg *, DWORD, IStream *);
    } *lpVtbl;
};
struct OpcPkg {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(OpcPkg *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(OpcPkg *);
        ULONG   (STDMETHODCALLTYPE *Release)(OpcPkg *);
        HRESULT (STDMETHODCALLTYPE *GetPartSet)(OpcPkg *, OpcPartSet **);
    } *lpVtbl;
};
struct OpcPartSet {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(OpcPartSet *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(OpcPartSet *);
        ULONG   (STDMETHODCALLTYPE *Release)(OpcPartSet *);
        HRESULT (STDMETHODCALLTYPE *GetPart)(OpcPartSet *, IUnknown *, OpcPart **);
        HRESULT (STDMETHODCALLTYPE *CreatePart)(OpcPartSet *, IUnknown *, LPCWSTR, int32_t, OpcPart **);
    } *lpVtbl;
};
struct OpcPart {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(OpcPart *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(OpcPart *);
        ULONG   (STDMETHODCALLTYPE *Release)(OpcPart *);
        HRESULT (STDMETHODCALLTYPE *GetRelationshipSet)(OpcPart *, IUnknown **);
        HRESULT (STDMETHODCALLTYPE *GetContentStream)(OpcPart *, IStream **);
    } *lpVtbl;
};

static void test_opcservices(void)
{
    OpcFac *fac = NULL;
    HRESULT hr = pCoCreateInst(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IOpcFactory, (void **)&fac);
    CHECK(hr == S_OK && fac, "CoCreateInstance OpcFactory hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !fac) return;

    OpcPkg *pkg = NULL;
    hr = fac->lpVtbl->CreatePackage(fac, &pkg);
    CHECK(hr == S_OK && pkg, "Opc CreatePackage hr=%#lx", (unsigned long)hr);
    if (pkg) {
        OpcPartSet *ps = NULL;
        IUnknown *uri = NULL;
        OpcPart *part = NULL;
        IStream *pst = NULL;
        CHECK(pkg->lpVtbl->GetPartSet(pkg, &ps) == S_OK && ps, "Opc GetPartSet");
        CHECK(fac->lpVtbl->CreatePartUri(fac, L"/data/blob.bin", &uri) == S_OK && uri, "Opc CreatePartUri");
        if (ps && uri) {
            hr = ps->lpVtbl->CreatePart(ps, uri, L"application/octet-stream", 0 /* OPC_COMPRESSION_NORMAL */, &part);
            CHECK(hr == S_OK && part, "Opc CreatePart hr=%#lx", (unsigned long)hr);
        }
        size_t payload_sz = 40000;
        BYTE *payload = (BYTE *)malloc(payload_sz);
        if (part && payload) {
            for (size_t i = 0; i < payload_sz; i++) payload[i] = (BYTE)((i * 73u + (i >> 8)) & 0xFFu);
            if (part->lpVtbl->GetContentStream(part, &pst) == S_OK && pst) {
                ULONG wr = 0;
                IStream_Write(pst, payload, (ULONG)payload_sz, &wr);
                IStream_Release(pst);
            }
            ProbeStream zip_stm;
            ps_init(&zip_stm, NULL, 0, 512);
            zip_stm.iface.lpVtbl = &g_ps_vtbl;
            hr = fac->lpVtbl->WritePackageToStream(fac, pkg, 0, &zip_stm.iface);
            CHECK(hr == S_OK && zip_stm.len > 100 && zip_stm.bad_ptrs == 0,
                  "Opc WritePackageToStream hr=%#lx len=%lu bad=%d",
                  (unsigned long)hr, (unsigned long)zip_stm.len, zip_stm.bad_ptrs);

            /* Read back via multi-chunk ProbeStream returning S_FALSE at EOF */
            zip_stm.pos = 0;
            zip_stm.s_false_on_eof = 1;
            OpcPkg *pkg2 = NULL;
            hr = fac->lpVtbl->ReadPackageFromStream(fac, &zip_stm.iface, 1 /* OPC_VALIDATE_ON_LOAD */, &pkg2);
            CHECK(hr == S_OK && pkg2 && zip_stm.read_calls > 1 && zip_stm.bad_ptrs == 0 && zip_stm.read_after_s_false == 0,
                  "Opc ReadPackageFromStream hr=%#lx rc=%d bad=%d after_sf=%d",
                  (unsigned long)hr, zip_stm.read_calls, zip_stm.bad_ptrs, zip_stm.read_after_s_false);
            if (pkg2) {
                OpcPartSet *ps2 = NULL; OpcPart *part2 = NULL; IStream *pst2 = NULL;
                if (pkg2->lpVtbl->GetPartSet(pkg2, &ps2) == S_OK && ps2) {
                    if (ps2->lpVtbl->GetPart(ps2, uri, &part2) == S_OK && part2) {
                        if (part2->lpVtbl->GetContentStream(part2, &pst2) == S_OK && pst2) {
                            BYTE *rb = (BYTE *)malloc(payload_sz);
                            ULONG got = 0;
                            if (rb) {
                                hr = IStream_Read(pst2, rb, (ULONG)payload_sz, &got);
                                CHECK(SUCCEEDED(hr) && got == payload_sz && memcmp(rb, payload, payload_sz) == 0,
                                      "Opc deflate/inflate roundtrip hr=%#lx got=%lu", (unsigned long)hr, (unsigned long)got);
                                free(rb);
                            }
                            IStream_Release(pst2);
                        }
                        part2->lpVtbl->Release(part2);
                    }
                    ps2->lpVtbl->Release(ps2);
                }
                pkg2->lpVtbl->Release(pkg2);
            }

            /* Error propagation (incl. E_POINTER from guest Read must not be rewritten to E_INVALIDARG) */
            zip_stm.pos = 0; zip_stm.read_calls = 0; zip_stm.s_false_returned = 0;
            zip_stm.fail_on_read = 2; zip_stm.fail_hr = E_ACCESSDENIED;
            pkg2 = NULL;
            hr = fac->lpVtbl->ReadPackageFromStream(fac, &zip_stm.iface, 1, &pkg2);
            CHECK(hr == E_ACCESSDENIED && pkg2 == NULL, "Opc ReadPackageFromStream error hr=%#lx", (unsigned long)hr);

            zip_stm.pos = 0; zip_stm.read_calls = 0; zip_stm.s_false_returned = 0;
            zip_stm.fail_on_read = 2; zip_stm.fail_hr = E_POINTER;
            pkg2 = NULL;
            hr = fac->lpVtbl->ReadPackageFromStream(fac, &zip_stm.iface, 1, &pkg2);
            CHECK(hr == E_POINTER && pkg2 == NULL, "Opc ReadPackageFromStream E_POINTER propagation hr=%#lx", (unsigned long)hr);

            ps_free(&zip_stm);
        }
        free(payload);
        if (part) part->lpVtbl->Release(part);
        if (uri) IUnknown_Release(uri);
        if (ps) ps->lpVtbl->Release(ps);
        pkg->lpVtbl->Release(pkg);
    }
    fac->lpVtbl->Release(fac);
}

/* ---- 4. gdiplus_metafile.cpp ---- */
struct gp_startup_in { UINT32 ver; void *cb; BOOL no_bg; BOOL no_codecs; };
typedef int (WINAPI *gp_start_t)(ULONG_PTR *, const struct gp_startup_in *, void *);
typedef void (WINAPI *gp_stop_t)(ULONG_PTR);
typedef int (WINAPI *gp_mf_stm_t)(IStream *, void **);
typedef int (WINAPI *gp_disp_t)(void *);

struct gp_seh_ctx { gp_mf_stm_t fn; IStream *stm; };
static void call_gp_mf(void *arg)
{
    struct gp_seh_ctx *c = (struct gp_seh_ctx *)arg;
    void *mf = NULL;
    (void)c->fn(c->stm, &mf);
}

static void test_gdiplus_metafile(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    HMODULE hgdi = LoadLibraryA("gdi32.dll");
    CHECK(hgp && hgdi, "load gdiplus/gdi32");
    if (!hgp || !hgdi) return;
    gp_start_t pStart = (gp_start_t)(void *)GetProcAddress(hgp, "GdiplusStartup");
    gp_stop_t pStop = (gp_stop_t)(void *)GetProcAddress(hgp, "GdiplusShutdown");
    gp_mf_stm_t pFromStm = (gp_mf_stm_t)(void *)GetProcAddress(hgp, "GdipCreateMetafileFromStream");
    gp_disp_t pDispose = (gp_disp_t)(void *)GetProcAddress(hgp, "GdipDisposeImage");
    HDC (WINAPI *pCreateEmf)(HDC, LPCWSTR, const RECT *, LPCWSTR) = (void *)GetProcAddress(hgdi, "CreateEnhMetaFileW");
    HENHMETAFILE (WINAPI *pCloseEmf)(HDC) = (void *)GetProcAddress(hgdi, "CloseEnhMetaFile");
    UINT (WINAPI *pGetBits)(HENHMETAFILE, UINT, LPBYTE) = (void *)GetProcAddress(hgdi, "GetEnhMetaFileBits");
    BOOL (WINAPI *pDelEmf)(HENHMETAFILE) = (void *)GetProcAddress(hgdi, "DeleteEnhMetaFile");
    BOOL (WINAPI *pGdiComment)(HDC, UINT, const BYTE *) = (void *)GetProcAddress(hgdi, "GdiComment");
    CHECK(pStart && pStop && pFromStm && pDispose && pCreateEmf && pCloseEmf && pGetBits && pDelEmf && pGdiComment, "gdiplus/gdi32 exports");
    if (!pStart || !pStop || !pFromStm || !pDispose || !pCreateEmf || !pCloseEmf || !pGetBits || !pDelEmf || !pGdiComment) return;

    ULONG_PTR tok = 0;
    struct gp_startup_in si = { 1, NULL, FALSE, FALSE };
    if (pStart(&tok, &si, NULL) != 0) return;

    /* Create >20 KiB EMF so Read() runs multi-chunk */
    RECT rc = { 0, 0, 1000, 1000 };
    HDC dc = pCreateEmf(NULL, NULL, &rc, NULL);
    BYTE pad[20000];
    memset(pad, 0x5A, sizeof pad);
    if (dc) pGdiComment(dc, sizeof pad, pad);
    HENHMETAFILE hemf = dc ? pCloseEmf(dc) : NULL;
    UINT bsz = hemf ? pGetBits(hemf, 0, NULL) : 0;
    BYTE *bits = bsz ? (BYTE *)malloc(bsz) : NULL;
    if (bits) pGetBits(hemf, bsz, bits);
    if (hemf) pDelEmf(hemf);

    CHECK(bits && bsz > 20000, "recorded EMF bytes=%u", bsz);
    if (bits && bsz > 20000) {
        ProbeStream stm;
        ps_init(&stm, bits, bsz, 1024);
        stm.iface.lpVtbl = &g_ps_vtbl;
        void *mf = NULL;
        int st = pFromStm(&stm.iface, &mf);
        CHECK(st == 0 && mf && stm.read_calls > 5 && stm.bad_ptrs == 0,
              "gdiplus GdipCreateMetafileFromStream st=%d rc=%d bad=%d", st, stm.read_calls, stm.bad_ptrs);
        if (mf) pDispose(mf);

        /* Mid-read failure */
        stm.pos = 0; stm.read_calls = 0; stm.fail_on_read = 3; stm.fail_hr = E_FAIL;
        mf = NULL;
        st = pFromStm(&stm.iface, &mf);
        CHECK(st != 0 && mf == NULL, "gdiplus Read failure st=%d", st);
        stm.fail_on_read = 0;

        /* Mid-read SEH unwind */
        stm.pos = 0; stm.read_calls = 0; stm.seh_on_read = 3;
        struct gp_seh_ctx ctx = { pFromStm, &stm.iface };
        struct seh_node sn = { 0xE0460201u, 0 };
        CHECK(seh_call(call_gp_mf, &ctx, &sn) == 1 && sn.got_code == 0xE0460201u,
              "gdiplus SEH unwind code=%#lx", (unsigned long)sn.got_code);
        ps_free(&stm);
    }
    free(bits);
    pStop(tok);
}

/* ---- 5. p123_com_classes.cpp (CLSID_XMLDocument IPersistStreamInit::Load) ---- */
typedef struct PsiVtbl {
    HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *GetClassID)(void *, CLSID *);
    HRESULT (STDMETHODCALLTYPE *IsDirty)(void *);
    HRESULT (STDMETHODCALLTYPE *Load)(void *, IStream *);
} PsiVtbl;
typedef struct PsiObj { const PsiVtbl *lpVtbl; } PsiObj;

struct psi_seh_ctx { PsiObj *psi; IStream *stm; };
static void call_psi_load(void *arg)
{
    struct psi_seh_ctx *c = (struct psi_seh_ctx *)arg;
    (void)c->psi->lpVtbl->Load(c->psi, c->stm);
}

static void test_p123_xmldoc(void)
{
    PsiObj *psi = NULL;
    HRESULT hr = pCoCreateInst(&kCLSID_XMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IPersistStreamInit, (void **)&psi);
    CHECK(hr == S_OK && psi, "CoCreateInstance XMLDocument IPersistStreamInit hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !psi) return;

    size_t pad = 20000;
    char *xml = (char *)malloc(pad + 64);
    if (xml) {
        size_t n = 0;
        memcpy(xml + n, "<root><!--", 10); n += 10;
        memset(xml + n, 'a', pad); n += pad;
        memcpy(xml + n, "--><a/></root>", 14); n += 14;

        ProbeStream stm;
        ps_init(&stm, xml, n, 512);
        stm.iface.lpVtbl = &g_ps_vtbl;
        stm.s_false_on_eof = 1;
        hr = psi->lpVtbl->Load(psi, &stm.iface);
        CHECK(hr == S_OK && stm.read_calls > 10 && stm.bad_ptrs == 0 && stm.ref == 1 && stm.read_after_s_false == 0,
              "p123 XMLDocument::Load hr=%#lx rc=%d bad=%d ref=%ld after_sf=%d",
              (unsigned long)hr, stm.read_calls, stm.bad_ptrs, stm.ref, stm.read_after_s_false);

        stm.pos = 0; stm.read_calls = 0; stm.s_false_returned = 0;
        stm.fail_on_read = 2; stm.fail_hr = E_ACCESSDENIED;
        hr = psi->lpVtbl->Load(psi, &stm.iface);
        CHECK(hr == E_ACCESSDENIED && stm.ref == 1, "p123 XMLDocument::Load error hr=%#lx ref=%ld", (unsigned long)hr, stm.ref);
        stm.fail_on_read = 0;

        stm.pos = 0; stm.read_calls = 0; stm.s_false_returned = 0;
        stm.seh_on_read = 2;
        struct psi_seh_ctx ctx = { psi, &stm.iface };
        struct seh_node sn = { 0xE0460201u, 0 };
        CHECK(seh_call(call_psi_load, &ctx, &sn) == 1 && sn.got_code == 0xE0460201u && stm.ref == 1,
              "p123 XMLDocument::Load SEH unwind code=%#lx ref=%ld", (unsigned long)sn.got_code, stm.ref);

        ps_free(&stm);
        free(xml);
    }
    psi->lpVtbl->Release(psi);
}

/* ---- 6. d2d1_svg.cpp (CreateSvgDocument + Serialize) ---- */
#define DC1_BASE ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)))
enum { DC5_CREATE_SVG_SLOT = DC1_BASE + 23, DOC_SERIALIZE_SLOT = 9 };
typedef HRESULT (WINAPI *pCreateSvg_t)(void *, IStream *, D2D1_SIZE_F, void **);
typedef HRESULT (WINAPI *pSerialize_t)(void *, IStream *, void *);

struct svg_seh_ctx { void *dc5; IStream *stm; };
static void call_svg_create(void *arg)
{
    struct svg_seh_ctx *c = (struct svg_seh_ctx *)arg;
    D2D1_SIZE_F vp = { 32.0f, 32.0f };
    void *doc = NULL;
    (void)((pCreateSvg_t)SLOT(c->dc5, DC5_CREATE_SVG_SLOT))(c->dc5, c->stm, vp, &doc);
    if (doc) IUnknown_Release((IUnknown *)doc);
}

static void test_d2d1_svg(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "load d2d1.dll");
    if (!hd2d) return;
    HRESULT (WINAPI *pD2DCreate)(DWORD, REFIID, const void *, void **) =
        (void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pD2DCreate != NULL, "D2D1CreateFactory export");
    if (!pD2DCreate) return;

    IWICImagingFactory *wic = NULL;
    IWICBitmap *wbmp = NULL;
    ID2D1Factory1 *d2f = NULL;
    ID2D1RenderTarget *rt = NULL;
    void *dc5 = NULL;
    HRESULT hr = pCoCreateInst(&kCLSID_WICFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IWICFactory, (void **)&wic);
    if (hr == S_OK && wic)
        hr = IWICImagingFactory_CreateBitmap(wic, 32, 32, &kGUID_WIC32PBGRA, WICBitmapCacheOnLoad, &wbmp);
    if (hr == S_OK && wbmp)
        hr = pD2DCreate(D2D1_FACTORY_TYPE_SINGLE_THREADED, &kIID_ID2D1Factory1, NULL, (void **)&d2f);
    if (hr == S_OK && d2f) {
        D2D1_RENDER_TARGET_PROPERTIES rtp;
        memset(&rtp, 0, sizeof rtp);
        rtp.type = D2D1_RENDER_TARGET_TYPE_DEFAULT;
        rtp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
        rtp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
        hr = ID2D1Factory_CreateWicBitmapRenderTarget((ID2D1Factory *)d2f, wbmp, &rtp, &rt);
    }
    if (hr == S_OK && rt)
        hr = IUnknown_QueryInterface((IUnknown *)rt, &kIID_ID2D1DeviceCtx5, &dc5);
    CHECK(hr == S_OK && dc5 != NULL, "d2d1 setup dc5 hr=%#lx", (unsigned long)hr);

    if (dc5) {
        size_t pad = 20000;
        char *svg = (char *)malloc(pad + 128);
        if (svg) {
            size_t n = 0;
            const char *hdr = "<svg xmlns=\"http://www.w3.org/2000/svg\"><!--";
            const char *ftr = "--><rect width=\"10\" height=\"10\"/></svg>";
            memcpy(svg + n, hdr, strlen(hdr)); n += strlen(hdr);
            memset(svg + n, 's', pad); n += pad;
            memcpy(svg + n, ftr, strlen(ftr)); n += strlen(ftr);

            ProbeStream stm;
            ps_init(&stm, svg, n, 512);
            stm.iface.lpVtbl = &g_ps_vtbl;
            stm.s_false_on_eof = 1;
            D2D1_SIZE_F vp = { 32.0f, 32.0f };
            void *doc = NULL;
            hr = ((pCreateSvg_t)SLOT(dc5, DC5_CREATE_SVG_SLOT))(dc5, &stm.iface, vp, &doc);
            CHECK(hr == S_OK && doc && stm.read_calls > 10 && stm.bad_ptrs == 0 && stm.ref == 1 && stm.read_after_s_false == 0,
                  "d2d1 CreateSvgDocument hr=%#lx rc=%d bad=%d ref=%ld after_sf=%d",
                  (unsigned long)hr, stm.read_calls, stm.bad_ptrs, stm.ref, stm.read_after_s_false);

            if (doc) {
                ProbeStream out_stm;
                ps_init(&out_stm, NULL, 0, 64);
                out_stm.iface.lpVtbl = &g_ps_vtbl;
                hr = ((pSerialize_t)SLOT(doc, DOC_SERIALIZE_SLOT))(doc, &out_stm.iface, NULL);
                CHECK(hr == S_OK && out_stm.len > 20 && out_stm.bad_ptrs == 0 && out_stm.ref == 1,
                      "d2d1 Doc::Serialize hr=%#lx len=%lu bad=%d ref=%ld",
                      (unsigned long)hr, (unsigned long)out_stm.len, out_stm.bad_ptrs, out_stm.ref);
                ps_free(&out_stm);
                IUnknown_Release((IUnknown *)doc);
            }

            /* Error propagation */
            stm.pos = 0; stm.read_calls = 0; stm.s_false_returned = 0;
            stm.fail_on_read = 2; stm.fail_hr = E_ACCESSDENIED;
            doc = NULL;
            hr = ((pCreateSvg_t)SLOT(dc5, DC5_CREATE_SVG_SLOT))(dc5, &stm.iface, vp, &doc);
            CHECK(hr == E_ACCESSDENIED && doc == NULL && stm.ref == 1,
                  "d2d1 CreateSvgDocument error hr=%#lx ref=%ld", (unsigned long)hr, stm.ref);
            stm.fail_on_read = 0;

            /* SEH unwind */
            stm.pos = 0; stm.read_calls = 0; stm.s_false_returned = 0;
            stm.seh_on_read = 2;
            struct svg_seh_ctx ctx = { dc5, &stm.iface };
            struct seh_node sn = { 0xE0460201u, 0 };
            CHECK(seh_call(call_svg_create, &ctx, &sn) == 1 && sn.got_code == 0xE0460201u && stm.ref == 1,
                  "d2d1 CreateSvgDocument SEH unwind code=%#lx ref=%ld", (unsigned long)sn.got_code, stm.ref);

            ps_free(&stm);
            free(svg);
        }
    }
    if (dc5) IUnknown_Release((IUnknown *)dc5);
    if (rt) IUnknown_Release((IUnknown *)rt);
    if (d2f) IUnknown_Release((IUnknown *)d2f);
    if (wbmp) IUnknown_Release((IUnknown *)wbmp);
    if (wic) IUnknown_Release((IUnknown *)wic);
}

int main(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    if (!hole) { fprintf(stderr, "FAIL: load ole32.dll\n"); return 1; }
    pCoInitEx = (void *)GetProcAddress(hole, "CoInitializeEx");
    pCoUninit = (void *)GetProcAddress(hole, "CoUninitialize");
    pCoCreateInst = (void *)GetProcAddress(hole, "CoCreateInstance");
    pCoTaskFree = (void *)GetProcAddress(hole, "CoTaskMemFree");
    pWriteFmt = (void *)GetProcAddress(hole, "WriteFmtUserTypeStg");
    pReadFmt = (void *)GetProcAddress(hole, "ReadFmtUserTypeStg");
    CHECK(pCoInitEx && pCoUninit && pCoCreateInst && pCoTaskFree && pWriteFmt && pReadFmt, "ole32 exports");
    if (!pCoInitEx || !pCoUninit || !pCoCreateInst || !pCoTaskFree || !pWriteFmt || !pReadFmt) return 1;

    pCoInitEx(NULL, COINIT_APARTMENTTHREADED);
    test_ole32_ole();
    test_prntvpt();
    test_opcservices();
    test_gdiplus_metafile();
    test_p123_xmldoc();
    test_d2d1_svg();
    pCoUninit();

    if (g_fail) {
        fprintf(stderr, "TEST_H46_P1_UNI02_ISTRM_1440 FAILED (%d failed, %d passed)\n", g_fail, g_pass);
        return 1;
    }
    printf("TEST_H46_P1_UNI02_ISTRM_1440 OK (%d checks)\n", g_pass);
    return 0;
}
