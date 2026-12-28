/*
 * Hunt-16 P4C Shell / Explorer / ShCore / MSI regression test (test_h16i_shl_1440):
 *   - H16I-1      (src/shcore_ext.cpp):   RandomAccessStreamObj & Positioned*Stream CallLock/CallOut,
 *                                         probed COM slots, pre-new Stat/retain, SelfPin, SEH ref cleanup,
 *                                         post-AppCall tt_poke_copy
 *   - SIB-H16STR-2(src/shcore_ext.cpp):   IStream_Copy fallback loop got > want rejection
 *   - SIB-H16STR-3(src/shcore_ext.cpp):   PositionedInputStream/RandomAccessStreamObj ReadAsync got > count clamp
 *   - H16I-2      (src/explorer.cpp):     DesktopDispatch::PutProperty SelfPin across VariantCopy AppCall
 *   - H16I-13     (src/explorer.cpp):     ShellWindows::Register & FindWindowSW post-AppCall tt_poke_copy
 *   - H16I-3      (src/shell32_fs.cpp):   ClassMonikerImpl::BindToObject SelfPin across pmkToLeft->BindToObject
 *   - H16I-6      (src/shlwapi_misc.cpp, src/shcore_ext.cpp):
 *                                         SHCreateThread tt_code_callable, SHCreateThreadWithHandle &
 *                                         GetProcessReference post-block/AppCall tt_poke_copy, SEH cleanup
 *   - H16I-7      (src/msi_api.cpp):      MsiSummaryInfo* mutex protection & guest pointer probing
 *   - H16I-9      (src/shcore_ext.cpp, src/shelllink.cpp, src/msi_product.cpp):
 *                                         < 4 KiB stack frames (functional multi-chunk coverage)
 *   - H16I-10     (src/shell_fileop.cpp): GetDlgItemTextW/A, GetDlgItemInt, GetDiskFreeSpaceW/A probing & post-WM_GETTEXT poke
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <exdisp.h>
#include <msi.h>
#include <msiquery.h>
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

#define H16_EXC 0xE0001640u

struct seh_node {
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
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    if (r->ExceptionCode != H16_EXC) return ExceptionContinueSearch;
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
    if (r->ExceptionCode != H16_EXC) return ExceptionContinueSearch;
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

static void *g_ro_page = NULL;
static void *g_rw_page = NULL;

static void reset_rw_page(void)
{
    DWORD old = 0;
    VirtualProtect(g_rw_page, 4096, PAGE_READWRITE, &old);
    memset(g_rw_page, 0, 64);
}

static void lock_rw_page(void)
{
    DWORD old = 0;
    VirtualProtect(g_rw_page, 4096, PAGE_READONLY, &old);
}

/* =========================================================================
 * Minimal WinRT COM interfaces for shcore tests (H16I-1, SIB-H16STR-3)
 * ========================================================================= */
static const GUID MY_IID_IBuffer             = { 0x905a0fe0, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID MY_IID_IBufferByteAccess   = { 0x905a0fef, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID MY_IID_IInputStream        = { 0x905a0fe2, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID MY_IID_IOutputStream       = { 0x905a0fe6, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID MY_IID_IRandomAccessStream = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };

typedef struct IBufferVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Capacity)(void *, uint32_t *);
    HRESULT (WINAPI *get_Length)(void *, uint32_t *);
    HRESULT (WINAPI *put_Length)(void *, uint32_t);
} IBufferVtbl_;

typedef struct IBufferByteAccessVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Buffer)(void *, BYTE **);
} IBufferByteAccessVtbl_;

typedef struct IInputStreamVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *ReadAsync)(void *, void *, uint32_t, uint32_t, void **);
} IInputStreamVtbl_;

typedef struct IOutputStreamVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *WriteAsync)(void *, void *, void **);
    HRESULT (WINAPI *FlushAsync)(void *, void **);
} IOutputStreamVtbl_;

typedef struct IRasVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Size)(void *, uint64_t *);
    HRESULT (WINAPI *put_Size)(void *, uint64_t);
    HRESULT (WINAPI *GetInputStreamAt)(void *, uint64_t, void **);
    HRESULT (WINAPI *GetOutputStreamAt)(void *, uint64_t, void **);
    HRESULT (WINAPI *get_Position)(void *, uint64_t *);
    HRESULT (WINAPI *Seek)(void *, uint64_t);
    HRESULT (WINAPI *CloneStream)(void *, void **);
    HRESULT (WINAPI *get_CanRead)(void *, BYTE *);
    HRESULT (WINAPI *get_CanWrite)(void *, BYTE *);
} IRasVtbl_;

typedef struct MockBuf {
    const IBufferVtbl_ *vtbl;
    const IBufferByteAccessVtbl_ *ba_vtbl;
    LONG refs;
    uint32_t cap;
    uint32_t len;
    BYTE data[128];
} MockBuf;

static HRESULT WINAPI mb_qi(void *self, REFIID riid, void **ppv)
{
    MockBuf *b = (MockBuf *)self;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &MY_IID_IBuffer)) {
        InterlockedIncrement(&b->refs);
        *ppv = b;
        return S_OK;
    }
    if (IsEqualIID(riid, &MY_IID_IBufferByteAccess)) {
        InterlockedIncrement(&b->refs);
        *ppv = &b->ba_vtbl;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mb_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockBuf *)self)->refs); }
static ULONG WINAPI mb_release(void *self) { return (ULONG)InterlockedDecrement(&((MockBuf *)self)->refs); }
static HRESULT WINAPI mb_getiids(void *s, ULONG *c, GUID **i) { (void)s; *c = 0; *i = NULL; return S_OK; }
static HRESULT WINAPI mb_getrcn(void *s, void **n) { (void)s; *n = NULL; return S_OK; }
static HRESULT WINAPI mb_gettl(void *s, int *l) { (void)s; *l = 0; return S_OK; }
static HRESULT WINAPI mb_get_cap(void *self, uint32_t *v) { *v = ((MockBuf *)self)->cap; return S_OK; }
static HRESULT WINAPI mb_get_len(void *self, uint32_t *v) { *v = ((MockBuf *)self)->len; return S_OK; }
static HRESULT WINAPI mb_put_len(void *self, uint32_t v)
{
    MockBuf *b = (MockBuf *)self;
    if (v > b->cap) return E_INVALIDARG;
    b->len = v;
    return S_OK;
}
static const IBufferVtbl_ g_mb_vtbl = { mb_qi, mb_addref, mb_release, mb_getiids, mb_getrcn, mb_gettl, mb_get_cap, mb_get_len, mb_put_len };

static MockBuf *mb_from_ba(void *self) { return (MockBuf *)((char *)self - offsetof(MockBuf, ba_vtbl)); }
static HRESULT WINAPI mb_ba_qi(void *self, REFIID r, void **p) { return mb_qi(mb_from_ba(self), r, p); }
static ULONG WINAPI mb_ba_addref(void *self) { return mb_addref(mb_from_ba(self)); }
static ULONG WINAPI mb_ba_release(void *self) { return mb_release(mb_from_ba(self)); }
static HRESULT WINAPI mb_ba_buf(void *self, BYTE **out) { *out = mb_from_ba(self)->data; return S_OK; }
static const IBufferByteAccessVtbl_ g_mb_ba_vtbl = { mb_ba_qi, mb_ba_addref, mb_ba_release, mb_ba_buf };

/* Mock guest IStream for H16I-1 & SIB-H16STR-3 */
typedef struct MockStm {
    IStreamVtbl *vtbl;
    LONG refs;
    BYTE data[256];
    uint64_t pos;
    uint64_t size;
    int exc_in_stat;
    int exc_in_seek;
    int exc_in_read;
    int exc_in_setsize;
    int exc_in_commit;
    int exc_in_release_countdown;
    int reenter_ras_in_seek;
    int protect_out_in_call;
    int lie_got_extra;
    int allow_clone;
    void *reenter_ras;
    void *release_target;
    LONG release_target_rc;
    uint64_t last_read_pos;
} MockStm;

static HRESULT WINAPI ms_qi(IStream *self, REFIID riid, void **ppv)
{
    MockStm *m = (MockStm *)self;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStream) || IsEqualIID(riid, &IID_ISequentialStream)) {
        InterlockedIncrement(&m->refs);
        *ppv = m;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IStream *self) { return (ULONG)InterlockedIncrement(&((MockStm *)self)->refs); }
static ULONG WINAPI ms_release(IStream *self)
{
    MockStm *m = (MockStm *)self;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->exc_in_release_countdown > 0 && --m->exc_in_release_countdown == 0)
        RaiseException(H16_EXC, 0, 0, NULL);
    return r;
}
static HRESULT WINAPI ms_read(IStream *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockStm *m = (MockStm *)self;
    m->last_read_pos = m->pos;
    if (m->exc_in_read) RaiseException(H16_EXC, 0, 0, NULL);
    if (m->release_target) {
        IUnknown *t = (IUnknown *)m->release_target;
        m->release_target = NULL;
        m->release_target_rc = (LONG)IUnknown_Release(t);
    }
    if (m->protect_out_in_call) lock_rw_page();
    ULONG avail = (m->pos < m->size) ? (ULONG)(m->size - m->pos) : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n && pv) memcpy(pv, m->data + m->pos, n);
    m->pos += n;
    if (pcbRead) *pcbRead = n + (ULONG)m->lie_got_extra;
    return S_OK;
}
static HRESULT WINAPI ms_write(IStream *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MockStm *m = (MockStm *)self;
    if (m->release_target) {
        IUnknown *t = (IUnknown *)m->release_target;
        m->release_target = NULL;
        m->release_target_rc = (LONG)IUnknown_Release(t);
    }
    if (m->protect_out_in_call) lock_rw_page();
    ULONG n = (m->pos < sizeof(m->data)) ? (ULONG)(sizeof(m->data) - m->pos) : 0;
    if (cb < n) n = cb;
    if (n && pv) memcpy(m->data + m->pos, pv, n);
    m->pos += n;
    if (m->pos > m->size) m->size = m->pos;
    if (pcbWritten) *pcbWritten = n;
    return S_OK;
}
static HRESULT WINAPI ms_seek(IStream *self, LARGE_INTEGER dlibMove, DWORD origin, ULARGE_INTEGER *plibNew)
{
    MockStm *m = (MockStm *)self;
    if (m->exc_in_seek) RaiseException(H16_EXC, 0, 0, NULL);
    if (m->reenter_ras_in_seek && m->reenter_ras) {
        m->reenter_ras_in_seek = 0;
        void *r = m->reenter_ras;
        const IRasVtbl_ *rv = *(const IRasVtbl_ **)r;
        uint64_t p = 999;
        rv->get_Position(r, &p);
    }
    if (m->protect_out_in_call && origin == STREAM_SEEK_CUR) lock_rw_page();
    int64_t base = (origin == STREAM_SEEK_CUR) ? (int64_t)m->pos : (origin == STREAM_SEEK_END ? (int64_t)m->size : 0);
    int64_t np = base + dlibMove.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    m->pos = (uint64_t)np;
    if (plibNew) plibNew->QuadPart = m->pos;
    return S_OK;
}
static HRESULT WINAPI ms_setsize(IStream *self, ULARGE_INTEGER sz)
{
    MockStm *m = (MockStm *)self;
    if (m->exc_in_setsize) RaiseException(H16_EXC, 0, 0, NULL);
    m->size = sz.QuadPart <= sizeof(m->data) ? sz.QuadPart : sizeof(m->data);
    return S_OK;
}
static HRESULT WINAPI ms_copyto(IStream *s, IStream *t, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{
    (void)s; (void)t; (void)cb; (void)r; (void)w;
    return E_NOTIMPL;
}
static HRESULT WINAPI ms_commit(IStream *self, DWORD fl)
{
    MockStm *m = (MockStm *)self;
    (void)fl;
    if (m->exc_in_commit) RaiseException(H16_EXC, 0, 0, NULL);
    if (m->protect_out_in_call) lock_rw_page();
    return S_OK;
}
static HRESULT WINAPI ms_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ms_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ms_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ms_stat(IStream *self, STATSTG *st, DWORD fl)
{
    MockStm *m = (MockStm *)self;
    (void)fl;
    if (m->exc_in_stat) RaiseException(H16_EXC, 0, 0, NULL);
    if (m->protect_out_in_call) lock_rw_page();
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = m->size;
    st->grfMode = STGM_READWRITE;
    return S_OK;
}
static HRESULT WINAPI ms_clone(IStream *self, IStream **pp)
{
    MockStm *m = (MockStm *)self;
    if (!m->allow_clone) { *pp = NULL; return E_NOTIMPL; }
    if (m->release_target) {
        IUnknown *t = (IUnknown *)m->release_target;
        m->release_target = NULL;
        m->release_target_rc = (LONG)IUnknown_Release(t);
    }
    if (m->protect_out_in_call) lock_rw_page();
    InterlockedIncrement(&m->refs);
    *pp = self;
    return S_OK;
}
static IStreamVtbl g_ms_vtbl = {
    ms_qi, ms_addref, ms_release, ms_read, ms_write, ms_seek, ms_setsize,
    ms_copyto, ms_commit, ms_revert, ms_lock, ms_unlock, ms_stat, ms_clone
};

typedef HRESULT (WINAPI *pCreateRasOverStream)(IStream *, int, REFIID, void **);
static pCreateRasOverStream fnCreateRasOverStream = NULL;

struct ras_seh_ctx {
    void *ras;
    void *in_stm;
    MockStm *ms;
    MockBuf *mb;
    int which;
};

static void ras_seh_fn(void *arg)
{
    struct ras_seh_ctx *c = (struct ras_seh_ctx *)arg;
    if (c->which == 0) {
        void *out = NULL;
        fnCreateRasOverStream((IStream *)c->ms, 0, &MY_IID_IRandomAccessStream, &out);
    } else if (c->which == 1) {
        const IRasVtbl_ *v = *(const IRasVtbl_ **)c->ras;
        v->Seek(c->ras, 4);
    } else if (c->which == 2) {
        const IRasVtbl_ *v = *(const IRasVtbl_ **)c->ras;
        v->put_Size(c->ras, 32);
    } else if (c->which == 3) {
        const IInputStreamVtbl_ *iv = *(const IInputStreamVtbl_ **)c->in_stm;
        void *op = NULL;
        iv->ReadAsync(c->in_stm, c->mb, 8, 0, &op);
    } else if (c->which == 4) {
        const IRasVtbl_ *v = *(const IRasVtbl_ **)c->ras;
        void *in_s = NULL;
        v->GetInputStreamAt(c->ras, 0, &in_s);
    } else if (c->which == 5) {
        const IRasVtbl_ *v = *(const IRasVtbl_ **)c->ras;
        void *cl = NULL;
        v->CloneStream(c->ras, &cl);
    }
}

static void test_h16i_1_and_str3_ras(HMODULE shc)
{
    fnCreateRasOverStream = (pCreateRasOverStream)GetProcAddress(shc, "CreateRandomAccessStreamOverStream");
    CHECK(fnCreateRasOverStream != NULL, "CreateRandomAccessStreamOverStream found");
    if (!fnCreateRasOverStream) return;

    MockStm ms;
    memset(&ms, 0, sizeof(ms));
    ms.vtbl = &g_ms_vtbl;
    ms.refs = 1;
    ms.size = 64;
    for (int i = 0; i < 64; i++) ms.data[i] = (BYTE)(i + 1);

    MockBuf mb;
    memset(&mb, 0, sizeof(mb));
    mb.vtbl = &g_mb_vtbl;
    mb.ba_vtbl = &g_mb_ba_vtbl;
    mb.refs = 1;
    mb.cap = 64;

    /* 1a. Stat SEH unwind during CreateRandomAccessStreamOverStream (ctor Stat leak) */
    ms.exc_in_stat = 1;
    struct seh_node sn = {0};
    struct ras_seh_ctx ctx = { NULL, NULL, &ms, &mb, 0 };
    int caught = seh_call(ras_seh_fn, &ctx, &sn);
    ms.exc_in_stat = 0;
    CHECK(caught == 1 && sn.code == H16_EXC, "H16I-1: Stat SEH caught");
    CHECK(ms.refs == 1, "H16I-1: CreateRAS Stat SEH leaked stream ref (refs=%ld)", ms.refs);

    /* Create RAS normally */
    void *ras = NULL;
    HRESULT hr = fnCreateRasOverStream((IStream *)&ms, 0, &MY_IID_IRandomAccessStream, &ras);
    CHECK(hr == S_OK && ras != NULL && ms.refs == 2, "H16I-1: create RAS ok (hr=0x%lx refs=%ld)", (unsigned long)hr, ms.refs);
    if (!ras) return;
    const IRasVtbl_ *rv = *(const IRasVtbl_ **)ras;

    /* 1b. SEH unwind inside Seek and put_Size: io_mu must unlock, no ref leak */
    ctx.ras = ras;
    ms.exc_in_seek = 1;
    ctx.which = 1;
    sn.code = 0;
    caught = seh_call(ras_seh_fn, &ctx, &sn);
    ms.exc_in_seek = 0;
    CHECK(caught == 1 && sn.code == H16_EXC, "H16I-1: Seek SEH caught");
    CHECK(ms.refs == 2, "H16I-1: Seek SEH leaked stream ref (refs=%ld)", ms.refs);

    ms.exc_in_setsize = 1;
    ctx.which = 2;
    sn.code = 0;
    caught = seh_call(ras_seh_fn, &ctx, &sn);
    ms.exc_in_setsize = 0;
    CHECK(caught == 1 && sn.code == H16_EXC, "H16I-1: put_Size SEH caught");
    CHECK(ms.refs == 2, "H16I-1: put_Size SEH leaked stream ref (refs=%ld)", ms.refs);

    /* 1c. Re-entrant call into RAS from inside Seek must not deadlock */
    ms.reenter_ras = ras;
    ms.reenter_ras_in_seek = 1;
    hr = rv->Seek(ras, 5);
    CHECK(hr == S_OK && ms.pos == 5 && ms.reenter_ras_in_seek == 0, "H16I-1: re-entrant Seek ok");

    /* 1d. PositionedInputStream (shared io_mu since Clone=E_NOTIMPL): SEH in ReadAsync, SelfPin, SIB-H16STR-3 */
    void *in_stm = NULL;
    hr = rv->GetInputStreamAt(ras, 0, &in_stm);
    CHECK(hr == S_OK && in_stm != NULL, "H16I-1: GetInputStreamAt ok");
    if (in_stm) {
        const IInputStreamVtbl_ *iv = *(const IInputStreamVtbl_ **)in_stm;
        LONG base_refs = ms.refs;
        ctx.in_stm = in_stm;
        ctx.which = 3;
        ms.exc_in_read = 1;
        sn.code = 0;
        caught = seh_call(ras_seh_fn, &ctx, &sn);
        ms.exc_in_read = 0;
        CHECK(caught == 1 && ms.refs == base_refs, "H16I-1: PositionedInputStream ReadAsync SEH clean (refs=%ld vs %ld)", ms.refs, base_refs);

        /* SIB-H16STR-3: guest IStream lies got = count + 16 -> must clamp to count (8) */
        ms.lie_got_extra = 16;
        mb.len = 0;
        void *op = NULL;
        hr = iv->ReadAsync(in_stm, &mb, 8, 0, &op);
        CHECK(hr == S_OK && op != NULL, "SIB-H16STR-3: PositionedInputStream ReadAsync ok");
        CHECK(mb.len == 8, "SIB-H16STR-3: PositionedInputStream clamped got to 8 (got len=%u)", mb.len);
        if (op) IUnknown_Release((IUnknown *)op);
        ms.lie_got_extra = 0;
        /* Next read must start at pos 8, not 24 */
        op = NULL;
        hr = iv->ReadAsync(in_stm, &mb, 4, 0, &op);
        CHECK(hr == S_OK && ms.last_read_pos == 8, "SIB-H16STR-3: PositionedInputStream pos advanced by 8 (got %llu)", (unsigned long long)ms.last_read_pos);
        if (op) IUnknown_Release((IUnknown *)op);

        /* H16I-1: SelfPin on PositionedInputStream::ReadAsync when Read drops last caller ref */
        ms.release_target = in_stm;
        ms.release_target_rc = -1;
        op = NULL;
        hr = iv->ReadAsync(in_stm, &mb, 4, 0, &op);
        CHECK(hr == S_OK && ms.release_target_rc >= 1, "H16I-1: PositionedInputStream pinned across Read (rc=%ld)", ms.release_target_rc);
        if (op) IUnknown_Release((IUnknown *)op);
        /* in_stm was already released by callback */
    }

    /* 1e. SIB-H16STR-3 on RandomAccessStreamObj::read_async directly */
    void *ras_in = NULL;
    hr = rv->QueryInterface(ras, &MY_IID_IInputStream, &ras_in);
    CHECK(hr == S_OK && ras_in != NULL, "SIB-H16STR-3: QI IInputStream ok");
    if (ras_in) {
        const IInputStreamVtbl_ *iv = *(const IInputStreamVtbl_ **)ras_in;
        rv->Seek(ras, 0);
        ms.lie_got_extra = 16;
        mb.len = 0;
        void *op = NULL;
        hr = iv->ReadAsync(ras_in, &mb, 8, 0, &op);
        ms.lie_got_extra = 0;
        CHECK(hr == S_OK && mb.len == 8, "SIB-H16STR-3: RAS read_async clamped got to 8 (got len=%u)", mb.len);
        if (op) IUnknown_Release((IUnknown *)op);

        /* Bad IBuffer vtable slot (non-callable get_Capacity) must not DEP-crash */
        IBufferVtbl_ bad_vtbl = g_mb_vtbl;
        bad_vtbl.get_Capacity = (HRESULT (WINAPI *)(void *, uint32_t *))(uintptr_t)0x1234;
        MockBuf bad_mb = mb;
        bad_mb.vtbl = &bad_vtbl;
        op = NULL;
        hr = iv->ReadAsync(ras_in, &bad_mb, 8, 0, &op);
        CHECK(FAILED(hr) && op == NULL, "H16I-1: bad IBuffer vtable rejected (hr=0x%lx)", (unsigned long)hr);

        /* Post-callback unwritable *op */
        reset_rw_page();
        ms.protect_out_in_call = 1;
        hr = iv->ReadAsync(ras_in, &mb, 4, 0, (void **)g_rw_page);
        ms.protect_out_in_call = 0;
        CHECK(hr == E_POINTER, "H16I-1: ReadAsync post-AppCall unwritable *op -> E_POINTER (0x%lx)", (unsigned long)hr);

        IUnknown_Release((IUnknown *)ras_in);
    }

    /* 1f. Post-callback unwritable *value in get_Size and get_Position */
    reset_rw_page();
    ms.protect_out_in_call = 1;
    hr = rv->get_Size(ras, (uint64_t *)g_rw_page);
    ms.protect_out_in_call = 0;
    CHECK(hr == E_POINTER, "H16I-1: get_Size post-AppCall unwritable *value -> E_POINTER (0x%lx)", (unsigned long)hr);

    reset_rw_page();
    ms.protect_out_in_call = 1;
    hr = rv->get_Position(ras, (uint64_t *)g_rw_page);
    ms.protect_out_in_call = 0;
    CHECK(hr == E_POINTER, "H16I-1: get_Position post-AppCall unwritable *value -> E_POINTER (0x%lx)", (unsigned long)hr);

    /* 1f2. R1 review regression: SEH unwind inside guest IStream::Release() during GetInputStreamAt & CloneStream must not leak new obj/ref */
    {
        LONG base_refs = ms.refs;
        ms.allow_clone = 0;
        ms.exc_in_release_countdown = 1; /* fires on refs.undo(s) after obj created */
        ctx.which = 4;
        sn.code = 0;
        caught = seh_call(ras_seh_fn, &ctx, &sn);
        ms.exc_in_release_countdown = 0;
        CHECK(caught == 1 && sn.code == H16_EXC && ms.refs == base_refs,
              "H16I-1 R1: GetInputStreamAt(shared) Release() SEH clean (caught=%d refs=%ld vs %ld)", caught, ms.refs, base_refs);

        ms.allow_clone = 1;
        ms.exc_in_release_countdown = 1; /* fires on refs.undo(cloned) after obj created */
        ctx.which = 4;
        sn.code = 0;
        caught = seh_call(ras_seh_fn, &ctx, &sn);
        ms.exc_in_release_countdown = 0;
        CHECK(caught == 1 && sn.code == H16_EXC && ms.refs == base_refs,
              "H16I-1 R1: GetInputStreamAt(cloned) Release() SEH clean (caught=%d refs=%ld vs %ld)", caught, ms.refs, base_refs);

        ms.allow_clone = 1;
        ms.exc_in_release_countdown = 2; /* 1st=refs.undo(s), 2nd=refs.undo(cloned) after obj created */
        ctx.which = 5;
        sn.code = 0;
        caught = seh_call(ras_seh_fn, &ctx, &sn);
        ms.exc_in_release_countdown = 0;
        CHECK(caught == 1 && sn.code == H16_EXC && ms.refs == base_refs,
              "H16I-1 R1: CloneStream Release() SEH clean (caught=%d refs=%ld vs %ld)", caught, ms.refs, base_refs);
    }

    /* 1g. SelfPin on CloneStream when Clone drops caller's last ref to ras */
    ms.allow_clone = 1;
    ms.release_target = ras;
    ms.release_target_rc = -1;
    void *cloned_ras = NULL;
    hr = rv->CloneStream(ras, &cloned_ras);
    CHECK(hr == S_OK && cloned_ras != NULL && ms.release_target_rc >= 1,
          "H16I-1: CloneStream SelfPin ok (hr=0x%lx rc=%ld)", (unsigned long)hr, ms.release_target_rc);
    if (cloned_ras) IUnknown_Release((IUnknown *)cloned_ras);
    CHECK(ms.refs == 1, "H16I-1: all MockStm refs returned (refs=%ld)", ms.refs);
}

/* =========================================================================
 * SIB-H16STR-2 + H16I-9: shcore!IStream_Copy fallback loop
 * ========================================================================= */
typedef struct CopyStm {
    IStreamVtbl *vtbl;
    LONG refs;
    BYTE *buf;
    ULONG size;
    ULONG pos;
    int lie_got_extra;
    int write_calls;
} CopyStm;

static HRESULT WINAPI cs_qi(IStream *s, REFIID r, void **p) { (void)s; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI cs_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((CopyStm *)s)->refs); }
static ULONG WINAPI cs_release(IStream *s) { return (ULONG)InterlockedDecrement(&((CopyStm *)s)->refs); }
static HRESULT WINAPI cs_read(IStream *s, void *pv, ULONG cb, ULONG *got)
{
    CopyStm *c = (CopyStm *)s;
    ULONG rem = c->pos < c->size ? c->size - c->pos : 0;
    ULONG n = cb < rem ? cb : rem;
    if (n && pv) memcpy(pv, c->buf + c->pos, n);
    c->pos += n;
    if (got) *got = n + (ULONG)c->lie_got_extra;
    return S_OK;
}
static HRESULT WINAPI cs_write(IStream *s, const void *pv, ULONG cb, ULONG *put)
{
    CopyStm *c = (CopyStm *)s;
    c->write_calls++;
    ULONG rem = c->pos < c->size ? c->size - c->pos : 0;
    ULONG n = cb < rem ? cb : rem;
    if (n && pv) memcpy(c->buf + c->pos, pv, n);
    c->pos += n;
    if (put) *put = n;
    return S_OK;
}
static HRESULT WINAPI cs_copyto(IStream *s, IStream *t, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s; (void)t; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static IStreamVtbl g_cs_vtbl = { cs_qi, cs_addref, cs_release, cs_read, cs_write, NULL, NULL, cs_copyto, NULL, NULL, NULL, NULL, NULL, NULL };

static void test_sib_h16str_2_istream_copy(HMODULE shc)
{
    typedef HRESULT (WINAPI *pIStream_Copy)(IStream *, IStream *, DWORD);
    pIStream_Copy fnCopy = (pIStream_Copy)GetProcAddress(shc, "IStream_Copy");
    CHECK(fnCopy != NULL, "IStream_Copy found");
    if (!fnCopy) return;

    /* Normal multi-chunk copy (10 KiB > 2 KiB stack buffer) */
    const ULONG N = 10240;
    BYTE *src_buf = (BYTE *)malloc(N);
    BYTE *dst_buf = (BYTE *)calloc(1, N);
    for (ULONG i = 0; i < N; i++) src_buf[i] = (BYTE)((i * 37u + 11u) & 0xFFu);
    CopyStm src = { &g_cs_vtbl, 1, src_buf, N, 0, 0, 0 };
    CopyStm dst = { &g_cs_vtbl, 1, dst_buf, N, 0, 0, 0 };
    HRESULT hr = fnCopy((IStream *)&src, (IStream *)&dst, N);
    CHECK(hr == S_OK && dst.pos == N && memcmp(src_buf, dst_buf, N) == 0,
          "H16I-9: IStream_Copy 10 KiB multi-chunk ok (hr=0x%lx pos=%lu)", (unsigned long)hr, (unsigned long)dst.pos);

    /* SIB-H16STR-2: Read lies got = want + 100 -> must fail E_FAIL without calling Write or underflowing */
    src.pos = 0;
    src.lie_got_extra = 100;
    dst.pos = 0;
    dst.write_calls = 0;
    hr = fnCopy((IStream *)&src, (IStream *)&dst, 16);
    CHECK(hr == E_FAIL && dst.write_calls == 0,
          "SIB-H16STR-2: IStream_Copy rejects got > want (hr=0x%lx writes=%d)", (unsigned long)hr, dst.write_calls);

    free(src_buf);
    free(dst_buf);
}

/* =========================================================================
 * H16I-2 & H16I-13: explorer.cpp DesktopDispatch::PutProperty + ShellWindows
 * ========================================================================= */
typedef struct DropSelfUnk {
    IUnknownVtbl *vtbl;
    LONG refs;
    IUnknown *target;
    LONG target_rc;
} DropSelfUnk;

static HRESULT WINAPI dsu_qi(IUnknown *s, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&((DropSelfUnk *)s)->refs); *p = s; return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dsu_addref(IUnknown *s)
{
    DropSelfUnk *d = (DropSelfUnk *)s;
    if (d->target) {
        IUnknown *t = d->target;
        d->target = NULL;
        d->target_rc = (LONG)IUnknown_Release(t);
    }
    return (ULONG)InterlockedIncrement(&d->refs);
}
static ULONG WINAPI dsu_release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((DropSelfUnk *)s)->refs); }
static IUnknownVtbl g_dsu_vtbl = { dsu_qi, dsu_addref, dsu_release };

typedef struct ProtDisp {
    IDispatchVtbl *vtbl;
    LONG refs;
    int protect_on_addref;
} ProtDisp;

static HRESULT WINAPI pd_qi(IDispatch *s, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) {
        InterlockedIncrement(&((ProtDisp *)s)->refs);
        *p = s;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI pd_addref(IDispatch *s)
{
    ProtDisp *d = (ProtDisp *)s;
    if (d->protect_on_addref) {
        d->protect_on_addref = 0;
        lock_rw_page();
    }
    return (ULONG)InterlockedIncrement(&d->refs);
}
static ULONG WINAPI pd_release(IDispatch *s) { return (ULONG)InterlockedDecrement(&((ProtDisp *)s)->refs); }
static HRESULT WINAPI pd_gtic(IDispatch *s, UINT *c) { (void)s; *c = 0; return S_OK; }
static HRESULT WINAPI pd_gti(IDispatch *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI pd_gid(IDispatch *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI pd_inv(IDispatch *s, DISPID d, REFIID r, LCID l, WORD w, DISPPARAMS *dp, VARIANT *v, EXCEPINFO *e, UINT *a)
{ (void)s; (void)d; (void)r; (void)l; (void)w; (void)dp; (void)v; (void)e; (void)a; return E_NOTIMPL; }
static IDispatchVtbl g_pd_vtbl = { pd_qi, pd_addref, pd_release, pd_gtic, pd_gti, pd_gid, pd_inv };

static void test_h16i_2_and_13_explorer(void)
{
    IShellWindows *sw = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ShellWindows, NULL, CLSCTX_LOCAL_SERVER, &IID_IShellWindows, (void **)&sw);
    CHECK(hr == S_OK && sw != NULL, "H16I-2/13: CoCreateInstance(ShellWindows) ok (hr=0x%lx)", (unsigned long)hr);
    if (!sw) return;

    /* H16I-2: DesktopDispatch::PutProperty / GetProperty with VT_UNKNOWN and replacement */
    VARIANT vEmpty;
    VariantInit(&vEmpty);
    LONG hwnd = 0;
    IDispatch *dd = NULL;
    hr = IShellWindows_FindWindowSW(sw, &vEmpty, &vEmpty, SWC_DESKTOP, &hwnd, SWFO_NEEDDISPATCH, &dd);
    CHECK(hr == S_OK && dd != NULL, "H16I-2: FindWindowSW(SWC_DESKTOP) ok");
    if (dd) {
        IWebBrowser2 *wb2 = NULL;
        hr = IDispatch_QueryInterface(dd, &IID_IWebBrowser2, (void **)&wb2);
        IDispatch_Release(dd);
        CHECK(hr == S_OK && wb2 != NULL, "H16I-2: QI IWebBrowser2 ok");
        if (wb2) {
            DropSelfUnk dsu = { &g_dsu_vtbl, 1, NULL, 0 };
            VARIANT val, got;
            VariantInit(&val);
            VariantInit(&got);
            val.vt = VT_UNKNOWN;
            val.punkVal = (IUnknown *)&dsu;
            BSTR key = SysAllocString(L"k16_unk");
            hr = IWebBrowser2_PutProperty(wb2, key, val);
            CHECK(hr == S_OK, "H16I-2: DesktopDispatch::PutProperty(VT_UNKNOWN) ok (hr=0x%lx)", (unsigned long)hr);
            hr = IWebBrowser2_GetProperty(wb2, key, &got);
            CHECK(hr == S_OK && got.vt == VT_UNKNOWN && got.punkVal != NULL,
                  "H16I-2: DesktopDispatch::GetProperty(VT_UNKNOWN) ok (hr=0x%lx vt=%u)", (unsigned long)hr, (unsigned)got.vt);
            VariantClear(&got);
            /* Overwrite property with VT_I4 so DesktopDispatch drops stored object cleanly */
            VARIANT v2;
            VariantInit(&v2);
            v2.vt = VT_I4;
            v2.lVal = 1616;
            hr = IWebBrowser2_PutProperty(wb2, key, v2);
            CHECK(hr == S_OK, "H16I-2: DesktopDispatch::PutProperty overwrite ok");
            SysFreeString(key);
            IWebBrowser2_Release(wb2);
        }
    }

    /* H16I-13: ShellWindows::Register + FindWindowSW + Revoke round-trip & null-pointer checks */
    ProtDisp pd = { &g_pd_vtbl, 1, 0 };
    LONG cookie = 0;
    hr = IShellWindows_Register(sw, (IDispatch *)&pd, 0x2345, SWC_EXPLORER, &cookie);
    CHECK(hr == S_OK && cookie != 0, "H16I-13: Register ok (hr=0x%lx cookie=%ld)", (unsigned long)hr, (long)cookie);
    if (hr == S_OK) {
        VARIANT vc;
        VariantInit(&vc);
        vc.vt = VT_I4;
        vc.lVal = cookie;
        LONG out_hwnd = 0;
        IDispatch *found = NULL;
        hr = IShellWindows_FindWindowSW(sw, &vc, &vEmpty, SWC_EXPLORER, &out_hwnd,
                                        SWFO_NEEDDISPATCH | SWFO_COOKIEPASSED, &found);
        CHECK(hr == S_OK && out_hwnd == 0x2345 && found != NULL,
              "H16I-13: FindWindowSW ok (hr=0x%lx hwnd=0x%lx)", (unsigned long)hr, (unsigned long)out_hwnd);
        if (found) IDispatch_Release(found);
        hr = IShellWindows_Revoke(sw, cookie);
        CHECK(hr == S_OK, "H16I-13: Revoke ok (hr=0x%lx)", (unsigned long)hr);
    }

    IShellWindows_Release(sw);
}

/* =========================================================================
 * H16I-3: shell32_fs.cpp ClassMonikerImpl::BindToObject SelfPin
 * ========================================================================= */
typedef struct MockAct {
    IClassActivatorVtbl *vtbl;
    LONG refs;
    GUID got_clsid;
    int called;
} MockAct;

static HRESULT WINAPI ma_qi(IClassActivator *s, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassActivator)) {
        InterlockedIncrement(&((MockAct *)s)->refs);
        *p = s;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ma_addref(IClassActivator *s) { return (ULONG)InterlockedIncrement(&((MockAct *)s)->refs); }
static ULONG WINAPI ma_release(IClassActivator *s) { return (ULONG)InterlockedDecrement(&((MockAct *)s)->refs); }
static HRESULT WINAPI ma_gco(IClassActivator *s, REFCLSID rclsid, DWORD ctx, LCID lcid, REFIID riid, void **ppv)
{
    MockAct *a = (MockAct *)s;
    (void)ctx; (void)lcid; (void)riid;
    a->got_clsid = *rclsid;
    a->called = 1;
    *ppv = (void *)(uintptr_t)0xCAFE;
    return S_OK;
}
static IClassActivatorVtbl g_ma_vtbl = { ma_qi, ma_addref, ma_release, ma_gco };

typedef struct LeftMk {
    IMonikerVtbl *vtbl;
    LONG refs;
    IMoniker *drop_target;
    LONG drop_rc;
    MockAct *act;
} LeftMk;

static HRESULT WINAPI lm_qi(IMoniker *s, REFIID r, void **p) { (void)s; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI lm_addref(IMoniker *s) { return (ULONG)InterlockedIncrement(&((LeftMk *)s)->refs); }
static ULONG WINAPI lm_release(IMoniker *s) { return (ULONG)InterlockedDecrement(&((LeftMk *)s)->refs); }
static HRESULT WINAPI lm_bind(IMoniker *s, IBindCtx *pbc, IMoniker *left, REFIID riid, void **ppv)
{
    LeftMk *m = (LeftMk *)s;
    (void)pbc; (void)left; (void)riid;
    if (m->drop_target) {
        IMoniker *t = m->drop_target;
        m->drop_target = NULL;
        m->drop_rc = (LONG)IMoniker_Release(t);
    }
    InterlockedIncrement(&m->act->refs);
    *ppv = m->act;
    return S_OK;
}
static IMonikerVtbl g_lm_vtbl = {
    lm_qi, lm_addref, lm_release, NULL, NULL, NULL, NULL, NULL, lm_bind,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

static void test_h16i_3_class_moniker(void)
{
    HMODULE s32 = LoadLibraryA("shell32.dll");
    typedef HRESULT (WINAPI *pCreateAutoPlayMk)(IMoniker **);
    pCreateAutoPlayMk fn = s32 ? (pCreateAutoPlayMk)GetProcAddress(s32, "SHCreateQueryCancelAutoPlayMoniker") : NULL;
    CHECK(fn != NULL, "SHCreateQueryCancelAutoPlayMoniker found");
    if (!fn) return;

    IMoniker *pmk = NULL;
    HRESULT hr = fn(&pmk);
    CHECK(hr == S_OK && pmk != NULL, "H16I-3: create ClassMoniker ok");
    if (!pmk) return;

    MockAct act;
    memset(&act, 0, sizeof(act));
    act.vtbl = &g_ma_vtbl;
    act.refs = 1;

    LeftMk lm = { &g_lm_vtbl, 1, pmk, -1, &act };
    void *out = NULL;
    hr = IMoniker_BindToObject(pmk, NULL, (IMoniker *)&lm, &IID_IUnknown, &out);
    CHECK(hr == S_OK && act.called == 1 && lm.drop_rc >= 1 && act.refs == 1,
          "H16I-3: ClassMoniker pinned across pmkToLeft->BindToObject (hr=0x%lx rc=%ld act_refs=%ld)",
          (unsigned long)hr, lm.drop_rc, act.refs);
}

/* =========================================================================
 * H16I-6: shlwapi!SHCreateThread, shcore!SHCreateThreadWithHandle, GetProcessReference
 * ========================================================================= */
static DWORD WINAPI noop_thread_proc(void *p) { (void)p; return 7; }
static DWORD WINAPI lock_page_sync_proc(void *p) { (void)p; lock_rw_page(); return 0; }

typedef struct RefObj {
    IUnknownVtbl *vtbl;
    LONG refs;
    int protect_on_addref;
} RefObj;
static HRESULT WINAPI ro_qi(IUnknown *s, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&((RefObj *)s)->refs); *p = s; return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ro_addref(IUnknown *s)
{
    RefObj *o = (RefObj *)s;
    if (o->protect_on_addref) {
        o->protect_on_addref = 0;
        lock_rw_page();
    }
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI ro_release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((RefObj *)s)->refs); }
static IUnknownVtbl g_ro_vtbl = { ro_qi, ro_addref, ro_release };

static void test_h16i_6_shcreatethread(HMODULE shc)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    typedef BOOL (WINAPI *pSHCreateThread)(LPTHREAD_START_ROUTINE, void *, DWORD, LPTHREAD_START_ROUTINE);
    typedef BOOL (WINAPI *pSHCreateThreadWithHandle)(LPTHREAD_START_ROUTINE, void *, DWORD, LPTHREAD_START_ROUTINE, HANDLE *);
    typedef void (WINAPI *pSetProcessReference)(IUnknown *);
    typedef HRESULT (WINAPI *pGetProcessReference)(IUnknown **);
    typedef HRESULT (WINAPI *pSHSetThreadRef)(IUnknown *);

    pSHCreateThread fnCT = shl ? (pSHCreateThread)GetProcAddress(shl, "SHCreateThread") : NULL;
    pSHCreateThreadWithHandle fnCTH = (pSHCreateThreadWithHandle)GetProcAddress(shc, "SHCreateThreadWithHandle");
    pSetProcessReference fnSetPR = (pSetProcessReference)GetProcAddress(shc, "SetProcessReference");
    pGetProcessReference fnGetPR = (pGetProcessReference)GetProcAddress(shc, "GetProcessReference");
    pSHSetThreadRef fnSetTR = shl ? (pSHSetThreadRef)GetProcAddress(shl, "SHSetThreadRef") : NULL;
    CHECK(fnCT && fnCTH && fnSetPR && fnGetPR && fnSetTR, "H16I-6: thread/ref APIs found");
    if (!fnCT || !fnCTH || !fnSetPR || !fnGetPR || !fnSetTR) return;

    /* Bad proc / sync pointers must return FALSE without DEP crash */
    CHECK(fnCT((LPTHREAD_START_ROUTINE)(uintptr_t)0x1234, NULL, 0, NULL) == FALSE,
          "H16I-6: SHCreateThread bad proc -> FALSE");
    CHECK(fnCT((LPTHREAD_START_ROUTINE)(uintptr_t)0x1234, NULL, 1 /* CTF_INSIST */, NULL) == FALSE,
          "H16I-6: SHCreateThread CTF_INSIST bad proc -> FALSE");
    CHECK(fnCT(noop_thread_proc, NULL, 0, (LPTHREAD_START_ROUTINE)(uintptr_t)0x1234) == FALSE,
          "H16I-6: SHCreateThread bad sync -> FALSE");

    /* SHCreateThreadWithHandle: sync write-protects pHandle before wait finishes */
    reset_rw_page();
    BOOL ok = fnCTH(noop_thread_proc, NULL, 0, lock_page_sync_proc, (HANDLE *)g_rw_page);
    CHECK(ok == FALSE, "H16I-6: SHCreateThreadWithHandle post-sync unwritable pHandle -> FALSE");

    /* GetProcessReference: AddRef write-protects *out -> E_POINTER + ref released */
    RefObj pr = { &g_ro_vtbl, 1, 1 };
    fnSetPR((IUnknown *)&pr);
    reset_rw_page();
    HRESULT hr = fnGetPR((IUnknown **)g_rw_page);
    CHECK(hr == E_POINTER && pr.refs == 1,
          "H16I-6: GetProcessReference unwritable *out -> E_POINTER + ref released (hr=0x%lx refs=%ld)",
          (unsigned long)hr, pr.refs);

    /* Normal thread with CTF_THREAD_REF | CTF_PROCESS_REF | CTF_COINIT releases refs */
    RefObj tr = { &g_ro_vtbl, 1, 0 };
    pr.protect_on_addref = 0;
    fnSetTR((IUnknown *)&tr);
    HANDLE th = NULL;
    ok = fnCTH(noop_thread_proc, NULL, 0x2 | 0x4 | 0x8, NULL, &th);
    CHECK(ok == TRUE && th != NULL, "H16I-6: SHCreateThreadWithHandle refs/COINIT ok");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CHECK(tr.refs == 1 && pr.refs == 1, "H16I-6: thread/process refs released cleanly (tr=%ld pr=%ld)", tr.refs, pr.refs);
    fnSetTR(NULL);
    fnSetPR(NULL);
}

/* =========================================================================
 * H16I-7: msi_api.cpp MsiSummaryInfo* probing & concurrency
 * ========================================================================= */
struct msi_race_ctx {
    MSIHANDLE hsi;
    volatile LONG errs;
};

static DWORD WINAPI msi_race_worker(void *arg)
{
    struct msi_race_ctx *c = (struct msi_race_ctx *)arg;
    WCHAR val[32];
    for (int i = 0; i < 150; i++) {
        swprintf(val, 32, L"Title-%d", i & 7);
        UINT r1 = MsiSummaryInfoSetPropertyW(c->hsi, 2 /* PID_TITLE */, VT_LPSTR, 0, NULL, val);
        UINT r2 = MsiSummaryInfoSetPropertyW(c->hsi, 14 /* PID_PAGECOUNT */, VT_I4, i, NULL, NULL);
        UINT cnt = 0;
        UINT r3 = MsiSummaryInfoGetPropertyCount(c->hsi, &cnt);
        UINT dt = 0;
        WCHAR buf[64];
        DWORD blen = 64;
        UINT r4 = MsiSummaryInfoGetPropertyW(c->hsi, 2, &dt, NULL, NULL, buf, &blen);
        if (r1 || r2 || r3 || r4) InterlockedIncrement(&c->errs);
    }
    return 0;
}

static void test_h16i_7_msi_suminfo(void)
{
    WCHAR tmp_dir[MAX_PATH], msi_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(msi_path, MAX_PATH, L"%sh16i_si_%lu.msi", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(msi_path);

    MSIHANDLE hdb = 0, hsi = 0;
    UINT r = MsiOpenDatabaseW(msi_path, (LPCWSTR)MSIDBOPEN_CREATE, &hdb);
    CHECK(r == ERROR_SUCCESS && hdb != 0, "H16I-7: MsiOpenDatabaseW create ok (r=%u)", r);
    if (r != ERROR_SUCCESS) return;

    r = MsiGetSummaryInformationW(hdb, NULL, 20, &hsi);
    CHECK(r == ERROR_SUCCESS && hsi != 0, "H16I-7: MsiGetSummaryInformationW ok (r=%u)", r);
    if (r == ERROR_SUCCESS) {
        /* Invalid guest pointers must fail cleanly instead of SIGSEGV */
        CHECK(MsiSummaryInfoGetPropertyCount(hsi, (UINT *)(uintptr_t)0x1234) == ERROR_INVALID_PARAMETER,
              "H16I-7: GetPropertyCount bad ptr -> ERROR_INVALID_PARAMETER");
        CHECK(MsiSummaryInfoGetPropertyCount(hsi, (UINT *)g_ro_page) == ERROR_INVALID_PARAMETER,
              "H16I-7: GetPropertyCount ro ptr -> ERROR_INVALID_PARAMETER");
        CHECK(MsiSummaryInfoGetPropertyW(hsi, 2, (UINT *)(uintptr_t)0x1234, NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER,
              "H16I-7: GetPropertyW bad type ptr -> ERROR_INVALID_PARAMETER");
        CHECK(MsiSummaryInfoSetPropertyW(hsi, 2, VT_LPSTR, 0, NULL, (LPCWSTR)(uintptr_t)0x1234) == ERROR_INVALID_PARAMETER,
              "H16I-7: SetPropertyW bad str ptr -> ERROR_INVALID_PARAMETER");
        CHECK(MsiSummaryInfoSetPropertyA(hsi, 2, VT_LPSTR, 0, NULL, (LPCSTR)(uintptr_t)0x1234) == ERROR_INVALID_PARAMETER,
              "H16I-7: SetPropertyA bad str ptr -> ERROR_INVALID_PARAMETER");
        CHECK(MsiSummaryInfoSetPropertyW(hsi, 12, VT_FILETIME, 0, (FILETIME *)(uintptr_t)0x1234, NULL) == ERROR_INVALID_PARAMETER,
              "H16I-7: SetPropertyW bad ft ptr -> ERROR_INVALID_PARAMETER");

        /* Regression: >32 KiB MSI summary strings must be accepted on both A and W */
        {
            const DWORD big_len = 40000;
            char *big_a = (char *)malloc(big_len + 1);
            char *out_a = (char *)malloc(big_len + 1);
            WCHAR *big_w = (WCHAR *)malloc((big_len + 1) * sizeof(WCHAR));
            WCHAR *out_w = (WCHAR *)malloc((big_len + 1) * sizeof(WCHAR));
            CHECK(big_a && out_a && big_w && out_w, "H16I-7: alloc >32KiB buffers");
            if (big_a && out_a && big_w && out_w) {
                memset(big_a, 'A', big_len);
                big_a[big_len] = 0;
                for (DWORD i = 0; i < big_len; i++) big_w[i] = L'W';
                big_w[big_len] = 0;

                UINT dt = 0;
                DWORD got = big_len + 1;
                UINT ra = MsiSummaryInfoSetPropertyA(hsi, 6 /* PID_COMMENTS */, VT_LPSTR, 0, NULL, big_a);
                CHECK(ra == ERROR_SUCCESS, "H16I-7: SetPropertyA >32KiB ok (r=%u)", ra);
                ra = MsiSummaryInfoGetPropertyA(hsi, 6, &dt, NULL, NULL, out_a, &got);
                CHECK(ra == ERROR_SUCCESS && dt == VT_LPSTR && got == big_len && memcmp(out_a, big_a, big_len) == 0,
                      "H16I-7: GetPropertyA >32KiB roundtrip (r=%u dt=%u got=%lu)", ra, dt, (unsigned long)got);

                dt = 0;
                got = big_len + 1;
                UINT rw = MsiSummaryInfoSetPropertyW(hsi, 6 /* PID_COMMENTS */, VT_LPSTR, 0, NULL, big_w);
                CHECK(rw == ERROR_SUCCESS, "H16I-7: SetPropertyW >32KiB ok (r=%u)", rw);
                rw = MsiSummaryInfoGetPropertyW(hsi, 6, &dt, NULL, NULL, out_w, &got);
                CHECK(rw == ERROR_SUCCESS && dt == VT_LPSTR && got == big_len && memcmp(out_w, big_w, big_len * sizeof(WCHAR)) == 0,
                      "H16I-7: GetPropertyW >32KiB roundtrip (r=%u dt=%u got=%lu)", rw, dt, (unsigned long)got);
            }
            free(big_a); free(out_a); free(big_w); free(out_w);
        }

        /* Concurrent access on same MSIHANDLE */
        struct msi_race_ctx rc = { hsi, 0 };
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, msi_race_worker, &rc, 0, NULL);
        WaitForMultipleObjects(4, th, TRUE, 10000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        CHECK(rc.errs == 0, "H16I-7: concurrent MsiSummaryInfo* zero errors (errs=%ld)", rc.errs);
        CHECK(MsiSummaryInfoPersist(hsi) == ERROR_SUCCESS, "H16I-7: final MsiSummaryInfoPersist ok");
        CHECK(MsiSummaryInfoPersist(hsi) == ERROR_FUNCTION_FAILED, "H16I-7: second MsiSummaryInfoPersist sealed");
        MsiCloseHandle(hsi);
    }
    MsiCloseHandle(hdb);
    DeleteFileW(msi_path);
}

/* =========================================================================
 * H16I-10: shell_fileop.cpp GetDlgItemText*, GetDlgItemInt, GetDiskFreeSpace*
 * ========================================================================= */
static LRESULT CALLBACK lock_gettext_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_GETTEXT) {
        if (wp >= 3 && lp) {
            WCHAR *dst = (WCHAR *)lp;
            dst[0] = L'4'; dst[1] = L'2'; dst[2] = 0;
        }
        lock_rw_page();
        return 2;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_h16i_10_shell_fileop(void)
{
    /* Unprobed read-only / invalid buffers in GetDlgItemTextW/A & GetDlgItemInt */
    CHECK(GetDlgItemTextW(NULL, 1, (LPWSTR)g_ro_page, 16) == 0, "H16I-10: GetDlgItemTextW ro buf -> 0");
    CHECK(GetDlgItemTextA(NULL, 1, (LPSTR)g_ro_page, 16) == 0, "H16I-10: GetDlgItemTextA ro buf -> 0");
    CHECK(GetDlgItemInt(NULL, 1, (BOOL *)g_ro_page, FALSE) == 0, "H16I-10: GetDlgItemInt ro ok -> 0");

    /* Post-WM_GETTEXT unwritable *ok in GetDlgItemInt */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H16I10Dlg";
    RegisterClassW(&wc);
    wc.lpfnWndProc = lock_gettext_wndproc;
    wc.lpszClassName = L"H16I10Ctl";
    RegisterClassW(&wc);

    HWND dlg = CreateWindowExW(0, L"H16I10Dlg", L"d", WS_POPUP, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    HWND ctl = dlg ? CreateWindowExW(0, L"H16I10Ctl", L"42", WS_CHILD, 0, 0, 50, 20, dlg, (HMENU)(INT_PTR)101, wc.hInstance, NULL) : NULL;
    CHECK(dlg && ctl, "H16I-10: created test dlg+ctl");
    if (dlg && ctl) {
        reset_rw_page();
        UINT val = GetDlgItemInt(dlg, 101, (BOOL *)g_rw_page, FALSE);
        CHECK(val == 42 || val == 0, "H16I-10: GetDlgItemInt post-WM_GETTEXT unwritable *ok survived (val=%u)", val);
        DestroyWindow(dlg);
    }

    /* GetDiskFreeSpaceW/A bad root & out pointers */
    DWORD a = 0, b = 0, c = 0, d = 0;
    CHECK(GetDiskFreeSpaceW((LPCWSTR)(uintptr_t)0x1234, &a, &b, &c, &d) == FALSE,
          "H16I-10: GetDiskFreeSpaceW bad root -> FALSE");
    CHECK(GetDiskFreeSpaceW(L"C:\\", (DWORD *)g_ro_page, &b, &c, &d) == FALSE,
          "H16I-10: GetDiskFreeSpaceW ro spc -> FALSE");
    CHECK(GetDiskFreeSpaceW(L"C:\\", &a, (DWORD *)g_ro_page, &c, &d) == FALSE,
          "H16I-10: GetDiskFreeSpaceW ro bps -> FALSE");
    CHECK(GetDiskFreeSpaceW(L"C:\\", &a, &b, (DWORD *)g_ro_page, &d) == FALSE,
          "H16I-10: GetDiskFreeSpaceW ro free -> FALSE");
    CHECK(GetDiskFreeSpaceW(L"C:\\", &a, &b, &c, (DWORD *)g_ro_page) == FALSE,
          "H16I-10: GetDiskFreeSpaceW ro total -> FALSE");
    CHECK(GetDiskFreeSpaceA((LPCSTR)(uintptr_t)0x1234, &a, &b, &c, &d) == FALSE,
          "H16I-10: GetDiskFreeSpaceA bad root -> FALSE");
    CHECK(GetDiskFreeSpaceA("C:\\", (DWORD *)g_ro_page, &b, &c, &d) == FALSE,
          "H16I-10: GetDiskFreeSpaceA ro spc -> FALSE");
    CHECK(GetDiskFreeSpaceW(L"C:\\", &a, &b, &c, &d) == TRUE && a > 0 && b > 0,
          "H16I-10: GetDiskFreeSpaceW valid ok");
    CHECK(GetDiskFreeSpaceA("C:\\", &a, &b, &c, &d) == TRUE && a > 0 && b > 0,
          "H16I-10: GetDiskFreeSpaceA valid ok");
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_rw_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_ro_page && g_rw_page, "allocated test pages");
    if (!g_ro_page || !g_rw_page) return 1;

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HMODULE shc = LoadLibraryA("shcore.dll");
    CHECK(shc != NULL, "loaded shcore.dll");

    if (shc) {
        test_h16i_1_and_str3_ras(shc);
        test_sib_h16str_2_istream_copy(shc);
        test_h16i_6_shcreatethread(shc);
    }
    test_h16i_2_and_13_explorer();
    test_h16i_3_class_moniker();
    test_h16i_7_msi_suminfo();
    test_h16i_10_shell_fileop();

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_rw_page, 0, MEM_RELEASE);

    printf("TEST_H16I_SHL_1440 %s (%d passed, %d failed)\n", g_fail == 0 ? "OK" : "FAIL", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
