/* Hunt-16 P4A COM/OLE/OLEAut32/TypeLib Worker 1 regression test
 * Pins H16G-1, H16G-3, H16G-5, H16G-6, H16G-7, H16G-8, H16G-9, H16G-10, H16G-11, H16G-13, H16G-22, H16G-23. */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <oaidl.h>
#include <propsys.h>
#include <propidl.h>
#include <rpcproxy.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH helper (real RtlUnwindEx / RtlUnwind so UnwindUndo runs) ---- */
struct seh_node {
    volatile DWORD code;
    volatile ULONG_PTR info0;
    volatile ULONG_PTR info1;
};

#ifdef __x86_64__
int h16g_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char h16g_seh_land[];
__asm__(
    ".text\n"
    ".globl h16g_seh_call\n"
    ".def h16g_seh_call; .scl 2; .type 32; .endef\n"
    ".seh_proc h16g_seh_call\n"
    "h16g_seh_call:\n"
    "\tsubq $56, %rsp\n"
    "\t.seh_stackalloc 56\n"
    "\t.seh_endprologue\n"
    "\t.seh_handler h16g_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n"
    "\tmovq %rcx, %rax\n"
    "\tmovq %rdx, %rcx\n"
    "\tcall *%rax\n"
    "\txorl %eax, %eax\n"
    ".globl h16g_seh_land\n"
    "h16g_seh_land:\n"
    "\taddq $56, %rsp\n"
    "\tretq\n"
    ".seh_endproc\n");

__attribute__((used))
EXCEPTION_DISPOSITION h16g_seh_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    n->info0 = r->NumberParameters >= 1 ? r->ExceptionInformation[0] : 0;
    n->info1 = r->NumberParameters >= 2 ? r->ExceptionInformation[1] : 0;
    RtlUnwindEx(frame, h16g_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_node *n;
    jmp_buf jb;
};

static EXCEPTION_DISPOSITION __cdecl h16g_seh_handler(EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    f->n->info0 = r->NumberParameters >= 1 ? r->ExceptionInformation[0] : 0;
    f->n->info1 = r->NumberParameters >= 2 ? r->ExceptionInformation[1] : 0;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}

static __attribute__((noinline)) int h16g_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame32 f;
    f.prev = (struct seh_frame32 *)(uintptr_t)__readfsdword(0);
    f.handler = (void *)h16g_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)(uintptr_t)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)(uintptr_t)f.prev);
    return caught;
}
#endif

#define TEST_SEH_CODE 0xE0016144u

static const GUID CLSID_H16_Test = { 0x16160001, 0x1440, 0x4000, { 0x80, 0x01, 0, 0, 0, 0, 0, 1 } };
static const GUID CLSID_PSOAInterface_t = { 0x00020424, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_H16_Rec = { 0x16160002, 0x1440, 0x4000, { 0x80, 0x02, 0, 0, 0, 0, 0, 2 } };
static const GUID IID_H16_Lib = { 0x16160003, 0x1440, 0x4000, { 0x80, 0x03, 0, 0, 0, 0, 0, 3 } };

/* ================================================================== H16G-1: ole32_ext read_stream_all got > sizeof chunk */
typedef struct {
    IStream iface;
    ULONG refs;
    ULONG fake_got;
} EvilReadStream;

static HRESULT WINAPI ers_qi(IStream *s, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStream)) {
        *out = s;
        ((EvilReadStream *)s)->refs++;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ers_addref(IStream *s) { return ++((EvilReadStream *)s)->refs; }
static ULONG WINAPI ers_release(IStream *s) { return --((EvilReadStream *)s)->refs; }
static HRESULT WINAPI ers_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    EvilReadStream *e = (EvilReadStream *)s;
    if (pv && cb >= 4) memset(pv, 0, cb < 64 ? cb : 64);
    if (pcbRead) *pcbRead = e->fake_got;
    return S_OK;
}
static HRESULT WINAPI ers_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbW) { (void)s; (void)pv; (void)cb; (void)pcbW; return E_NOTIMPL; }
static HRESULT WINAPI ers_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)s; (void)d; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI ers_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI ers_copyto(IStream *s, IStream *d, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ers_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI ers_revert(IStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI ers_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ers_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ers_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)f; memset(st, 0, sizeof(*st)); return S_OK; }
static HRESULT WINAPI ers_clone(IStream *s, IStream **o) { (void)s; *o = NULL; return E_NOTIMPL; }

static IStreamVtbl g_ers_vtbl = {
    ers_qi, ers_addref, ers_release, ers_read, ers_write, ers_seek, ers_setsize,
    ers_copyto, ers_commit, ers_revert, ers_lock, ers_unlock, ers_stat, ers_clone
};

typedef struct {
    IEnumSTATSTG iface;
    ULONG refs;
    int done;
} FakeStgEnum;

static HRESULT WINAPI fse_qi(IEnumSTATSTG *e, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IEnumSTATSTG)) { *o = e; ((FakeStgEnum *)e)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fse_ar(IEnumSTATSTG *e) { return ++((FakeStgEnum *)e)->refs; }
static ULONG WINAPI fse_rel(IEnumSTATSTG *e) { return --((FakeStgEnum *)e)->refs; }
static HRESULT WINAPI fse_next(IEnumSTATSTG *e, ULONG celt, STATSTG *rgelt, ULONG *fetched)
{
    FakeStgEnum *f = (FakeStgEnum *)e;
    if (f->done || celt == 0) { if (fetched) *fetched = 0; return S_FALSE; }
    f->done = 1;
    memset(rgelt, 0, sizeof(*rgelt));
    static const WCHAR nm[] = { 2, 'O', 'l', 'e', 'P', 'r', 'e', 's', '0', '0', '0', 0 };
    rgelt->pwcsName = (LPOLESTR)CoTaskMemAlloc(sizeof(nm));
    memcpy(rgelt->pwcsName, nm, sizeof(nm));
    rgelt->type = STGTY_STREAM;
    if (fetched) *fetched = 1;
    return celt == 1 ? S_OK : S_FALSE;
}
static HRESULT WINAPI fse_skip(IEnumSTATSTG *e, ULONG c) { (void)e; (void)c; return S_OK; }
static HRESULT WINAPI fse_reset(IEnumSTATSTG *e) { ((FakeStgEnum *)e)->done = 0; return S_OK; }
static HRESULT WINAPI fse_clone(IEnumSTATSTG *e, IEnumSTATSTG **o) { (void)e; *o = NULL; return E_NOTIMPL; }

static IEnumSTATSTGVtbl g_fse_vtbl = { fse_qi, fse_ar, fse_rel, fse_next, fse_skip, fse_reset, fse_clone };

typedef struct {
    IStorage iface;
    ULONG refs;
    FakeStgEnum en;
    EvilReadStream stm;
    IUnknown *release_on_addref;
    int throw_on_addref;
} FakeStorage;

static HRESULT WINAPI fst_qi(IStorage *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IStorage)) { *o = s; ((FakeStorage *)s)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fst_ar(IStorage *s)
{
    FakeStorage *f = (FakeStorage *)s;
    if (f->release_on_addref) {
        IUnknown *t = f->release_on_addref;
        f->release_on_addref = NULL;
        IUnknown_Release(t);
    }
    if (f->throw_on_addref) {
        f->throw_on_addref = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return ++f->refs;
}
static ULONG WINAPI fst_rel(IStorage *s) { return --((FakeStorage *)s)->refs; }
static HRESULT WINAPI fst_cs(IStorage *s, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStream **o) { (void)s; (void)n; (void)m; (void)r1; (void)r2; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fst_os(IStorage *s, const OLECHAR *n, void *r1, DWORD m, DWORD r2, IStream **o)
{
    (void)n; (void)r1; (void)m; (void)r2;
    FakeStorage *f = (FakeStorage *)s;
    f->stm.refs++;
    *o = &f->stm.iface;
    return S_OK;
}
static HRESULT WINAPI fst_cstg(IStorage *s, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStorage **o) { (void)s; (void)n; (void)m; (void)r1; (void)r2; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fst_ostg(IStorage *s, const OLECHAR *n, IStorage *p, DWORD m, SNB snb, DWORD r, IStorage **o) { (void)s; (void)n; (void)p; (void)m; (void)snb; (void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fst_copyto(IStorage *s, DWORD c, const IID *r, SNB snb, IStorage *d) { (void)s; (void)c; (void)r; (void)snb; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI fst_move(IStorage *s, const OLECHAR *n, IStorage *d, const OLECHAR *dn, DWORD f) { (void)s; (void)n; (void)d; (void)dn; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI fst_commit(IStorage *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI fst_revert(IStorage *s) { (void)s; return S_OK; }
static HRESULT WINAPI fst_enum(IStorage *s, DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **o)
{
    (void)r1; (void)r2; (void)r3;
    FakeStorage *f = (FakeStorage *)s;
    f->en.done = 0;
    f->en.refs++;
    *o = &f->en.iface;
    return S_OK;
}
static HRESULT WINAPI fst_dest(IStorage *s, const OLECHAR *n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI fst_ren(IStorage *s, const OLECHAR *o, const OLECHAR *n) { (void)s; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI fst_times(IStorage *s, const OLECHAR *n, const FILETIME *c, const FILETIME *a, const FILETIME *m) { (void)s; (void)n; (void)c; (void)a; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI fst_setcls(IStorage *s, REFCLSID c) { (void)s; (void)c; return S_OK; }
static HRESULT WINAPI fst_setst(IStorage *s, DWORD a, DWORD b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI fst_stat(IStorage *s, STATSTG *st, DWORD f) { (void)s; (void)f; memset(st, 0, sizeof(*st)); st->type = STGTY_STORAGE; return S_OK; }

static IStorageVtbl g_fst_vtbl = {
    fst_qi, fst_ar, fst_rel, fst_cs, fst_os, fst_cstg, fst_ostg, fst_copyto,
    fst_move, fst_commit, fst_revert, fst_enum, fst_dest, fst_ren, fst_times,
    fst_setcls, fst_setst, fst_stat
};

struct h16g1_ctx {
    IPersistStorage *ps;
    IStorage *stg;
    HRESULT hr;
};
static void h16g1_load_fn(void *p)
{
    struct h16g1_ctx *c = (struct h16g1_ctx *)p;
    c->hr = IPersistStorage_Load(c->ps, c->stg);
}

static void test_h16g_1_read_stream_all(void)
{
    IPersistStorage *ps = NULL;
    HRESULT hr = CreateDataCache(NULL, &CLSID_NULL, &IID_IPersistStorage, (void **)&ps);
    CHECK(hr == S_OK && ps != NULL, "H16G-1: CreateDataCache hr=0x%lx", (unsigned long)hr);
    if (!ps) return;

    FakeStorage stg;
    memset(&stg, 0, sizeof(stg));
    stg.iface.lpVtbl = &g_fst_vtbl;
    stg.refs = 1;
    stg.en.iface.lpVtbl = &g_fse_vtbl;
    stg.en.refs = 1;
    stg.stm.iface.lpVtbl = &g_ers_vtbl;
    stg.stm.refs = 1;
    stg.stm.fake_got = 4u * 1024u * 1024u; /* 4 MiB >> 8 KiB stack chunk */

    struct h16g1_ctx ctx = { ps, &stg.iface, E_UNEXPECTED };
    struct seh_node sn = { 0 };
    int caught = h16g_seh_call(h16g1_load_fn, &ctx, &sn);
    CHECK(!caught, "H16G-1: read_stream_all with got=4MiB faulted (code=0x%lx)", (unsigned long)sn.code);
    CHECK(ctx.hr == S_OK, "H16G-1: Load hr=0x%lx", (unsigned long)ctx.hr);
    IPersistStorage_Release(ps);
}

/* ================================================================== H16G-13 & H16G-23: ole32_ext SelfPin + SEH */
typedef struct {
    IStream iface;
    ULONG refs;
    IUnknown *release_target;
    int read_count;
    int throw_on_second_read;
    int release_on_seek;
} HookStream;

static HRESULT WINAPI hs_qi(IStream *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IStream)) { *o = s; ((HookStream *)s)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hs_ar(IStream *s) { return ++((HookStream *)s)->refs; }
static ULONG WINAPI hs_rel(IStream *s) { return --((HookStream *)s)->refs; }
static HRESULT WINAPI hs_read(IStream *s, void *pv, ULONG cb, ULONG *got)
{
    HookStream *h = (HookStream *)s;
    h->read_count++;
    if (h->read_count == 1) {
        if (cb >= 20) {
            memcpy(pv, &CLSID_H16_Test, 16);
            ULONG bytes = 64;
            memcpy((char *)pv + 16, &bytes, 4);
            if (got) *got = 20;
            return S_OK;
        }
        return E_FAIL;
    }
    if (h->release_target) {
        IUnknown *t = h->release_target;
        h->release_target = NULL;
        IUnknown_Release(t);
    }
    if (h->throw_on_second_read) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    memset(pv, 0, cb);
    if (got) *got = cb;
    return S_OK;
}
static HRESULT WINAPI hs_write(IStream *s, const void *pv, ULONG cb, ULONG *put)
{
    (void)pv;
    HookStream *h = (HookStream *)s;
    if (h->release_target) {
        IUnknown *t = h->release_target;
        h->release_target = NULL;
        IUnknown_Release(t);
    }
    if (put) *put = cb;
    return S_OK;
}
static HRESULT WINAPI hs_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n)
{
    (void)d; (void)o;
    HookStream *h = (HookStream *)s;
    if (h->release_on_seek && h->release_target) {
        IUnknown *t = h->release_target;
        h->release_target = NULL;
        IUnknown_Release(t);
    }
    if (n) n->QuadPart = 0;
    return S_OK;
}
static IStreamVtbl g_hs_vtbl = {
    hs_qi, hs_ar, hs_rel, hs_read, hs_write, hs_seek, ers_setsize,
    ers_copyto, ers_commit, ers_revert, ers_lock, ers_unlock, ers_stat, ers_clone
};

struct cm_load_ctx { IMoniker *mk; IStream *stm; };
static void cm_load_fn(void *p)
{
    struct cm_load_ctx *c = (struct cm_load_ctx *)p;
    IMoniker_Load(c->mk, c->stm);
}

typedef struct {
    IUnknown iface;
    ULONG refs;
    IUnknown *release_on_addref;
    IUnknown *release_on_release;
    int throw_on_release;
    int release_calls;
    void *protect_page;
} HookUnk;

static HRESULT WINAPI hu_qi(IUnknown *u, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown)) { *o = u; ((HookUnk *)u)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hu_ar(IUnknown *u)
{
    HookUnk *h = (HookUnk *)u;
    if (h->protect_page) {
        DWORD old = 0;
        VirtualProtect(h->protect_page, 4096, PAGE_NOACCESS, &old);
        h->protect_page = NULL;
    }
    if (h->release_on_addref) {
        IUnknown *t = h->release_on_addref;
        h->release_on_addref = NULL;
        IUnknown_Release(t);
    }
    return ++h->refs;
}
static ULONG WINAPI hu_rel(IUnknown *u)
{
    HookUnk *h = (HookUnk *)u;
    h->release_calls++;
    if (h->release_on_release) {
        IUnknown *t = h->release_on_release;
        h->release_on_release = NULL;
        IUnknown_Release(t);
    }
    if (h->throw_on_release) {
        h->throw_on_release = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return --h->refs;
}
static IUnknownVtbl g_hu_vtbl = { hu_qi, hu_ar, hu_rel };

/* Fake IAdviseSink / IDataObject with 12 vtable slots */
typedef struct {
    void **lpVtbl;
    ULONG refs;
    IUnknown *release_on_addref;
    void *protect_page;
    void *corrupt_slot_ptr;
    int release_calls;
} FakeSink;

static HRESULT WINAPI fs_qi(void *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IAdviseSink) || IsEqualIID(r, &IID_IDataObject)) {
        *o = s; ((FakeSink *)s)->refs++; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fs_ar(void *s)
{
    FakeSink *f = (FakeSink *)s;
    if (f->protect_page) {
        DWORD old = 0;
        VirtualProtect(f->protect_page, 4096, PAGE_NOACCESS, &old);
        f->protect_page = NULL;
    }
    if (f->corrupt_slot_ptr) {
        *(void **)f->corrupt_slot_ptr = (void *)(uintptr_t)0x1234;
        f->corrupt_slot_ptr = NULL;
    }
    if (f->release_on_addref) {
        IUnknown *t = f->release_on_addref;
        f->release_on_addref = NULL;
        IUnknown_Release(t);
    }
    return ++f->refs;
}
static ULONG WINAPI fs_rel(void *s) { FakeSink *f = (FakeSink *)s; f->release_calls++; return --f->refs; }
static void WINAPI fs_dummy0(void *s) { (void)s; }
static HRESULT WINAPI fs_dummy_hr(void *s, void *a, void *b, void *c, void *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }

static void *g_fs_vtbl[12] = {
    (void *)fs_qi, (void *)fs_ar, (void *)fs_rel,
    (void *)fs_dummy0, (void *)fs_dummy0, (void *)fs_dummy0, (void *)fs_dummy0, (void *)fs_dummy0,
    (void *)fs_dummy_hr, (void *)fs_dummy_hr, (void *)fs_dummy_hr, (void *)fs_dummy_hr
};

struct sc_ctx { IPersistStorage *ps; IStorage *stg; };
static void sc_fn(void *p)
{
    struct sc_ctx *c = (struct sc_ctx *)p;
    IPersistStorage_SaveCompleted(c->ps, c->stg);
}

static void test_h16g_13_23_ole32_ext(void)
{
    /* ClassMoniker::Save SelfPin */
    IMoniker *mk = NULL;
    HRESULT hr = CreateClassMoniker(&CLSID_H16_Test, &mk);
    CHECK(hr == S_OK && mk != NULL, "H16G-13: CreateClassMoniker hr=0x%lx", (unsigned long)hr);
    if (mk) {
        HookStream hs;
        memset(&hs, 0, sizeof(hs));
        hs.iface.lpVtbl = &g_hs_vtbl;
        hs.refs = 1;
        hs.release_target = (IUnknown *)mk;
        hr = IMoniker_Save(mk, &hs.iface, TRUE);
        CHECK(hr == S_OK, "H16G-13: ClassMoniker::Save SelfPin hr=0x%lx", (unsigned long)hr);
    }

    /* ClassMoniker::Load SelfPin + SEH unwind (H16G-23) */
    mk = NULL;
    hr = CreateClassMoniker(&CLSID_H16_Test, &mk);
    if (mk) {
        HookStream hs;
        memset(&hs, 0, sizeof(hs));
        hs.iface.lpVtbl = &g_hs_vtbl;
        hs.refs = 1;
        hs.release_target = (IUnknown *)mk;
        hs.throw_on_second_read = 1;
        struct cm_load_ctx lc = { mk, &hs.iface };
        struct seh_node sn = { 0 };
        int caught = h16g_seh_call(cm_load_fn, &lc, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE, "H16G-23: ClassMoniker::Load SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
    }

    /* ObjrefMoniker::Save SelfPin */
    HMODULE ole32 = GetModuleHandleW(L"ole32.dll");
    typedef HRESULT (WINAPI *pfn_CreateObjrefMoniker)(IUnknown *, IMoniker **);
    pfn_CreateObjrefMoniker pCreateObjref = (pfn_CreateObjrefMoniker)GetProcAddress(ole32, "CreateObjrefMoniker");
    if (pCreateObjref) {
        HookUnk hu = { { &g_hu_vtbl }, 1, NULL, NULL, 0, 0, NULL };
        IMoniker *omk = NULL;
        hr = pCreateObjref(&hu.iface, &omk);
        CHECK(hr == S_OK && omk != NULL, "H16G-13: CreateObjrefMoniker hr=0x%lx", (unsigned long)hr);
        if (omk) {
            HookStream hs;
            memset(&hs, 0, sizeof(hs));
            hs.iface.lpVtbl = &g_hs_vtbl;
            hs.refs = 1;
            hs.release_target = (IUnknown *)omk;
            hs.release_on_seek = 1;
            /* Save returns whatever CoMarshalInterface returns, just must not UAF */
            (void)IMoniker_Save(omk, &hs.iface, FALSE);
            CHECK(hs.release_target == NULL, "H16G-13: ObjrefMoniker::Save triggered SelfPin release");
            CoDisconnectObject(&hu.iface, 0);
        }
    }

    /* DataCache::SetAdvise SelfPin */
    IViewObject *vo = NULL;
    hr = CreateDataCache(NULL, &CLSID_NULL, &IID_IViewObject, (void **)&vo);
    if (vo) {
        FakeSink sink = { g_fs_vtbl, 1, (IUnknown *)vo, NULL, NULL, 0 };
        hr = IViewObject_SetAdvise(vo, DVASPECT_CONTENT, 0, (IAdviseSink *)&sink);
        CHECK(hr == S_OK && sink.release_on_addref == NULL, "H16G-13: DataCache::SetAdvise SelfPin hr=0x%lx", (unsigned long)hr);
    }

    /* DataCache::SaveCompleted SelfPin + SEH */
    IPersistStorage *ps = NULL;
    hr = CreateDataCache(NULL, &CLSID_NULL, &IID_IPersistStorage, (void **)&ps);
    if (ps) {
        FakeStorage stg;
        memset(&stg, 0, sizeof(stg));
        stg.iface.lpVtbl = &g_fst_vtbl;
        stg.refs = 1;
        stg.release_on_addref = (IUnknown *)ps;
        hr = IPersistStorage_SaveCompleted(ps, &stg.iface);
        CHECK(hr == S_OK && stg.release_on_addref == NULL, "H16G-13: DataCache::SaveCompleted SelfPin hr=0x%lx", (unsigned long)hr);
    }
    ps = NULL;
    hr = CreateDataCache(NULL, &CLSID_NULL, &IID_IPersistStorage, (void **)&ps);
    if (ps) {
        FakeStorage stg;
        memset(&stg, 0, sizeof(stg));
        stg.iface.lpVtbl = &g_fst_vtbl;
        stg.refs = 1;
        stg.throw_on_addref = 1;
        struct sc_ctx ctx = { ps, &stg.iface };
        struct seh_node sn = { 0 };
        int caught = h16g_seh_call(sc_fn, &ctx, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE, "H16G-13: DataCache::SaveCompleted SEH caught=%d", caught);
        IPersistStorage_Release(ps);
    }

    /* DataCache::OnRun SelfPin */
    IOleCacheControl *occ = NULL;
    hr = CreateDataCache(NULL, &CLSID_NULL, &IID_IOleCacheControl, (void **)&occ);
    if (occ) {
        FakeSink dobj = { g_fs_vtbl, 1, (IUnknown *)occ, NULL, NULL, 0 };
        hr = IOleCacheControl_OnRun(occ, (IDataObject *)&dobj);
        CHECK(hr == S_OK && dobj.release_on_addref == NULL, "H16G-13: DataCache::OnRun SelfPin hr=0x%lx", (unsigned long)hr);
    }

    /* DefaultHandler::SetClientSite SelfPin */
    IOleObject *oo = NULL;
    hr = OleCreateDefaultHandler(&CLSID_H16_Test, NULL, &IID_IOleObject, (void **)&oo);
    if (oo) {
        HookUnk site = { { &g_hu_vtbl }, 1, (IUnknown *)oo, NULL, 0, 0, NULL };
        hr = IOleObject_SetClientSite(oo, (IOleClientSite *)&site.iface);
        CHECK(hr == S_OK && site.release_on_addref == NULL, "H16G-13: DefaultHandler::SetClientSite SelfPin hr=0x%lx", (unsigned long)hr);
    }
}

/* ================================================================== H16G-3: oleaut32 sa_tail 8B peek on i386 */
static void test_h16g_3_sa_tail(void)
{
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "H16G-3: VirtualAlloc");
    if (!pages) return;
    DWORD old = 0;
    VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old);

    /* Place a guest SAFEARRAY at page boundary offsets 0, -4, -8 so sa->rgsabound+1 touches the guard edge */
    size_t offsets[3] = { 0, 4, 8 };
    for (int i = 0; i < 3; i++) {
        SAFEARRAY *sa = (SAFEARRAY *)(pages + 4096 - sizeof(SAFEARRAY) - offsets[i]);
        memset(sa, 0, sizeof(*sa));
        sa->cDims = 1;
        sa->fFeatures = FADF_UNKNOWN | FADF_STATIC;
        sa->cbElements = sizeof(IUnknown *);
        sa->rgsabound[0].cElements = 0;
        sa->rgsabound[0].lLbound = 0;
        HRESULT hr = SafeArrayDestroyData(sa);
        CHECK(hr == S_OK, "H16G-3: SafeArrayDestroyData edge[%d] hr=0x%lx", i, (unsigned long)hr);
    }
    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ================================================================== H16G-5: PSOAFactoryBuffer::CreateStub SEH + post-AppCall *stub */
typedef struct {
    IUnknown iface;
    ULONG refs;
    int throw_on_qi;
    void *protect_page;
    int release_calls;
} PsoaServer;

static HRESULT WINAPI ps_qi(IUnknown *u, REFIID r, void **o)
{
    PsoaServer *p = (PsoaServer *)u;
    if (p->throw_on_qi) {
        p->throw_on_qi = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    if (p->protect_page) {
        DWORD old = 0;
        VirtualProtect(p->protect_page, 4096, PAGE_NOACCESS, &old);
        p->protect_page = NULL;
    }
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) {
        *o = u;
        p->refs++;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ps_ar(IUnknown *u) { return ++((PsoaServer *)u)->refs; }
static ULONG WINAPI ps_rel(IUnknown *u) { PsoaServer *p = (PsoaServer *)u; p->release_calls++; return --p->refs; }
static IUnknownVtbl g_ps_vtbl = { ps_qi, ps_ar, ps_rel };

struct psoa_ctx { IPSFactoryBuffer *psf; IUnknown *srv; IRpcStubBuffer **out; HRESULT hr; };
static void psoa_fn(void *p)
{
    struct psoa_ctx *c = (struct psoa_ctx *)p;
    c->hr = IPSFactoryBuffer_CreateStub(c->psf, &IID_IDispatch, c->srv, c->out);
}

static void test_h16g_5_psoa_createstub(void)
{
    IPSFactoryBuffer *psf = NULL;
    HRESULT hr = CoGetClassObject(&CLSID_PSOAInterface_t, CLSCTX_INPROC_SERVER, NULL, &IID_IPSFactoryBuffer, (void **)&psf);
    CHECK(hr == S_OK && psf != NULL, "H16G-5: CoGetClassObject PSOAInterface hr=0x%lx", (unsigned long)hr);
    if (!psf) return;

    /* (a) SEH unwind during Connect must not crash */
    PsoaServer srv1 = { { &g_ps_vtbl }, 1, 1, NULL, 0 };
    IRpcStubBuffer *sb = NULL;
    struct psoa_ctx c1 = { psf, &srv1.iface, &sb, E_UNEXPECTED };
    struct seh_node sn = { 0 };
    int caught = h16g_seh_call(psoa_fn, &c1, &sn);
    CHECK(caught && sn.code == TEST_SEH_CODE, "H16G-5: CreateStub SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);

    /* (b) Post-AppCall *stub unmapped -> E_POINTER, no SIGSEGV, releases server */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "H16G-5: VirtualAlloc");
    if (page) {
        PsoaServer srv2 = { { &g_ps_vtbl }, 1, 0, page, 0 };
        struct psoa_ctx c2 = { psf, &srv2.iface, (IRpcStubBuffer **)page, E_UNEXPECTED };
        memset(&sn, 0, sizeof(sn));
        caught = h16g_seh_call(psoa_fn, &c2, &sn);
        CHECK(!caught && c2.hr == E_POINTER, "H16G-5: CreateStub post-AppCall fault caught=%d hr=0x%lx", caught, (unsigned long)c2.hr);
        CHECK(srv2.refs == 1 && srv2.release_calls >= 1, "H16G-5: CreateStub rollback released server (refs=%lu rels=%d)", (unsigned long)srv2.refs, srv2.release_calls);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    IPSFactoryBuffer_Release(psf);
}

/* ================================================================== H16G-6: rpcproxy SelfPin + post-AppCall *out */
typedef struct {
    IUnknown iface;
    ULONG refs;
    IRpcStubBuffer *release_stub;
} StubRelServer;

static HRESULT WINAPI srs_qi(IUnknown *u, REFIID r, void **o)
{
    (void)r;
    StubRelServer *s = (StubRelServer *)u;
    if (s->release_stub) {
        IRpcStubBuffer *sb = s->release_stub;
        s->release_stub = NULL;
        sb->lpVtbl->Release(sb);
    }
    *o = u;
    s->refs++;
    return S_OK;
}
static ULONG WINAPI srs_ar(IUnknown *u) { return ++((StubRelServer *)u)->refs; }
static ULONG WINAPI srs_rel(IUnknown *u) { return --((StubRelServer *)u)->refs; }
static IUnknownVtbl g_srs_vtbl = { srs_qi, srs_ar, srs_rel };

static int g_stub_released = 0;
static ULONG WINAPI custom_stub_rel(IRpcStubBuffer *This)
{
    CStdStubBuffer *s = (CStdStubBuffer *)This;
    LONG r = InterlockedDecrement(&s->RefCount);
    if (r == 0) {
        g_stub_released = 1;
        free(s);
    }
    return (ULONG)r;
}

static void test_h16g_6_rpcproxy(void)
{
    HMODULE rpc = LoadLibraryW(L"rpcrt4.dll");
    CHECK(rpc != NULL, "H16G-6: LoadLibrary rpcrt4");
    if (!rpc) return;
    typedef HRESULT (WINAPI *pfn_Connect)(IRpcStubBuffer *, IUnknown *);
    typedef ULONG (WINAPI *pfn_AddRef)(IRpcStubBuffer *);
    pfn_Connect pConnect = (pfn_Connect)GetProcAddress(rpc, "CStdStubBuffer_Connect");
    pfn_AddRef pAddRef = (pfn_AddRef)GetProcAddress(rpc, "CStdStubBuffer_AddRef");
    CHECK(pConnect && pAddRef, "H16G-6: GetProcAddress CStdStubBuffer_Connect");
    if (!pConnect || !pAddRef) return;

    static CInterfaceStubVtbl stub_vtbl;
    memset(&stub_vtbl, 0, sizeof(stub_vtbl));
    stub_vtbl.header.piid = &IID_IUnknown;
    stub_vtbl.header.DispatchTableCount = 3;
    stub_vtbl.Vtbl.AddRef = pAddRef;
    stub_vtbl.Vtbl.Release = custom_stub_rel;
    stub_vtbl.Vtbl.Connect = pConnect;

    CStdStubBuffer *sb = (CStdStubBuffer *)calloc(1, sizeof(*sb));
    sb->lpVtbl = &stub_vtbl.Vtbl;
    sb->RefCount = 1;
    g_stub_released = 0;

    StubRelServer srv = { { &g_srs_vtbl }, 1, (IRpcStubBuffer *)sb };
    HRESULT hr = pConnect((IRpcStubBuffer *)sb, &srv.iface);
    CHECK(hr == S_OK, "H16G-6: CStdStubBuffer_Connect SelfPin hr=0x%lx", (unsigned long)hr);
    CHECK(g_stub_released == 1, "H16G-6: stub freed cleanly after Connect finished (released=%d)", g_stub_released);

    /* R1 #2: CreateProxy tt_poke rollback (aggregated outer protects itf page -> E_POINTER, releases outer & factory ref) */
    typedef HRESULT (WINAPI *pfn_NdrDllGetClassObject)(REFCLSID, REFIID, void **, const ProxyFileInfo **, const CLSID *, CStdPSFactoryBuffer *);
    pfn_NdrDllGetClassObject pGco = (pfn_NdrDllGetClassObject)GetProcAddress(rpc, "NdrDllGetClassObject");
    if (pGco) {
        static const GUID IID_H16_Proxy = { 0x16160004, 0x1440, 0x4000, { 0x80, 0x04, 0, 0, 0, 0, 0, 4 } };
        struct { void *info; const GUID *piid; void *v[3]; } pvtbl = { NULL, &IID_H16_Proxy, { NULL, NULL, NULL } };
        CInterfaceStubVtbl svtbl;
        memset(&svtbl, 0, sizeof(svtbl));
        svtbl.header.piid = &IID_H16_Proxy;
        svtbl.header.DispatchTableCount = 3;
        svtbl.Vtbl.Release = custom_stub_rel;
        void *pvl[1] = { &pvtbl };
        CInterfaceStubVtbl *svl[1] = { &svtbl };
        const char *names[1] = { "IH16Proxy" };
        ProxyFileInfo pfi;
        memset(&pfi, 0, sizeof(pfi));
        pfi.pProxyVtblList = (const PCInterfaceProxyVtblList *)pvl;
        pfi.pStubVtblList = (const PCInterfaceStubVtblList *)svl;
        pfi.pNamesArray = names;
        pfi.TableSize = 1;
        pfi.TableVersion = 2;
        const ProxyFileInfo *pfl[2] = { &pfi, NULL };
        CStdPSFactoryBuffer psf_buf;
        memset(&psf_buf, 0, sizeof(psf_buf));
        IPSFactoryBuffer *psf = NULL;
        hr = pGco(&IID_H16_Proxy, &IID_IPSFactoryBuffer, (void **)&psf, pfl, &IID_H16_Proxy, &psf_buf);
        CHECK(hr == S_OK && psf != NULL, "H16G-6: NdrDllGetClassObject hr=0x%lx", (unsigned long)hr);
        if (psf) {
            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (page) {
                HookUnk outer = { { &g_hu_vtbl }, 1, NULL, NULL, 0, 0, page };
                IRpcProxyBuffer *pbuf = (IRpcProxyBuffer *)(uintptr_t)0x5555;
                LONG refs_before = psf_buf.RefCount;
                hr = IPSFactoryBuffer_CreateProxy(psf, &outer.iface, &IID_H16_Proxy, &pbuf, (void **)page);
                CHECK(hr == E_POINTER && pbuf == NULL, "H16G-6: CreateProxy tt_poke rollback hr=0x%lx pbuf=%p", (unsigned long)hr, (void *)pbuf);
                CHECK(outer.refs == 1 && outer.release_calls == 1, "H16G-6: CreateProxy rollback released outer (refs=%lu rels=%d)", (unsigned long)outer.refs, outer.release_calls);
                CHECK(psf_buf.RefCount == refs_before, "H16G-6: CreateProxy rollback released factory ref (%ld vs %ld)", (long)psf_buf.RefCount, (long)refs_before);
                VirtualFree(page, 0, MEM_RELEASE);
            }
            IPSFactoryBuffer_Release(psf);
        }
    }
}

/* ================================================================== H16G-7: oleaut32_record SelfPin + probes + SEH */
struct rec_call_ctx {
    IRecordInfo *ri;
    void *rec;
    void **out;
    HRESULT hr;
    int op;
};
static void rec_call_fn(void *p)
{
    struct rec_call_ctx *c = (struct rec_call_ctx *)p;
    if (c->op == 0) c->hr = IRecordInfo_RecordInit(c->ri, (void *)(uintptr_t)0x1234);
    else if (c->op == 1) c->hr = IRecordInfo_RecordClear(c->ri, (void *)(uintptr_t)0x1234);
    else if (c->op == 2) c->hr = IRecordInfo_GetGuid(c->ri, (GUID *)(uintptr_t)0x1234);
    else if (c->op == 3) c->hr = IRecordInfo_GetSize(c->ri, (ULONG *)(uintptr_t)0x1234);
    else if (c->op == 4) { VARIANT v; VariantInit(&v); c->hr = IRecordInfo_GetField(c->ri, c->rec, (LPCOLESTR)(uintptr_t)0x1234, &v); }
    else if (c->op == 5) c->hr = IRecordInfo_GetFieldNames(c->ri, (ULONG *)(uintptr_t)0x1234, NULL);
    else if (c->op == 6) c->hr = IRecordInfo_RecordCreateCopy(c->ri, c->rec, c->out);
    else if (c->op == 7) {
        VARIANT v; VariantInit(&v);
        v.vt = VT_UNKNOWN; v.punkVal = NULL;
        c->hr = IRecordInfo_PutField(c->ri, INVOKE_PROPERTYPUT, c->rec, L"u", &v);
    } else if (c->op == 8) {
        VARIANT v; VariantInit(&v);
        v.vt = VT_UNKNOWN; v.punkVal = NULL;
        c->hr = IRecordInfo_PutFieldNoCopy(c->ri, INVOKE_PROPERTYPUT, c->rec, L"u", &v);
    }
}

typedef struct {
    void **lpVtbl;
    ULONG refs;
    TYPEATTR ta;
    VARDESC vd[2];
} FakeRecTI;

static HRESULT WINAPI frti_qi(void *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ITypeInfo)) { *o = s; ((FakeRecTI *)s)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI frti_ar(void *s) { return ++((FakeRecTI *)s)->refs; }
static ULONG WINAPI frti_rel(void *s)
{
    FakeRecTI *f = (FakeRecTI *)s;
    ULONG r = --f->refs;
    if (!r) free(f);
    return r;
}
static HRESULT WINAPI frti_get_ta(void *s, TYPEATTR **out) { *out = &((FakeRecTI *)s)->ta; return S_OK; }
static HRESULT WINAPI frti_get_vd(void *s, UINT i, VARDESC **out)
{
    if (i >= 2) return TYPE_E_ELEMENTNOTFOUND;
    *out = &((FakeRecTI *)s)->vd[i];
    return S_OK;
}
static HRESULT WINAPI frti_get_names(void *s, MEMBERID id, BSTR *names, UINT maxn, UINT *got)
{
    (void)s;
    if (!names || !maxn || !got) return E_INVALIDARG;
    *names = SysAllocString(id == 1 ? L"x" : L"u");
    *got = 1;
    return S_OK;
}
static HRESULT WINAPI frti_get_doc(void *s, MEMBERID id, BSTR *name, BSTR *doc, DWORD *ctx, BSTR *help)
{
    (void)s; (void)id;
    if (name) *name = SysAllocString(L"H16Rec");
    if (doc) *doc = NULL;
    if (ctx) *ctx = 0;
    if (help) *help = NULL;
    return S_OK;
}
static void WINAPI frti_rel_ta(void *s, TYPEATTR *a) { (void)s; (void)a; }
static void WINAPI frti_rel_vd(void *s, VARDESC *v) { (void)s; (void)v; }
static HRESULT WINAPI frti_stub(void *s) { (void)s; return E_NOTIMPL; }

static void *g_frti_vtbl[22] = {
    (void *)frti_qi, (void *)frti_ar, (void *)frti_rel,
    (void *)frti_get_ta, (void *)frti_stub, (void *)frti_stub, (void *)frti_get_vd,
    (void *)frti_get_names, (void *)frti_stub, (void *)frti_stub, (void *)frti_stub,
    (void *)frti_stub, (void *)frti_get_doc, (void *)frti_stub, (void *)frti_stub,
    (void *)frti_stub, (void *)frti_stub, (void *)frti_stub, (void *)frti_stub,
    (void *)frti_rel_ta, (void *)frti_stub, (void *)frti_rel_vd
};

static IRecordInfo *make_test_record_info(void)
{
    FakeRecTI *f = (FakeRecTI *)calloc(1, sizeof(*f));
    if (!f) return NULL;
    f->lpVtbl = g_frti_vtbl;
    f->refs = 1;
    f->ta.guid = IID_H16_Rec;
    f->ta.typekind = TKIND_RECORD;
    f->ta.cVars = 2;
    f->ta.cbSizeInstance = (ULONG)(2 * sizeof(void *));
    f->ta.cbAlignment = (WORD)sizeof(void *);
    f->vd[0].memid = 1;
    f->vd[0].varkind = VAR_PERINSTANCE;
    f->vd[0].oInst = 0;
    f->vd[0].elemdescVar.tdesc.vt = VT_I4;
    f->vd[1].memid = 2;
    f->vd[1].varkind = VAR_PERINSTANCE;
    f->vd[1].oInst = (ULONG)sizeof(void *);
    f->vd[1].elemdescVar.tdesc.vt = VT_UNKNOWN;
    IRecordInfo *ri = NULL;
    GetRecordInfoFromTypeInfo((ITypeInfo *)f, &ri);
    frti_rel(f);
    return ri;
}

static void test_h16g_7_recordinfo(void)
{
    IRecordInfo *ri = make_test_record_info();
    CHECK(ri != NULL, "H16G-7: make_test_record_info");
    if (!ri) return;

    void *rec = IRecordInfo_RecordCreate(ri);
    CHECK(rec != NULL, "H16G-7: RecordCreate");
    if (!rec) { IRecordInfo_Release(ri); return; }

    /* (a) Unprobed bad guest pointers -> E_POINTER, NOT SIGSEGV */
    for (int op = 0; op <= 5; op++) {
        struct rec_call_ctx c = { ri, rec, NULL, E_UNEXPECTED, op };
        struct seh_node sn = { 0 };
        int caught = h16g_seh_call(rec_call_fn, &c, &sn);
        CHECK(!caught && FAILED(c.hr), "H16G-7: bad ptr op=%d caught=%d hr=0x%lx", op, caught, (unsigned long)c.hr);
    }

    /* (b) Post-AppCall *out fault in RecordCreateCopy */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (page) {
        HookUnk hu = { { &g_hu_vtbl }, 1, NULL, NULL, 0, 0, page };
        VARIANT v; VariantInit(&v);
        v.vt = VT_UNKNOWN; v.punkVal = &hu.iface;
        HRESULT hr = IRecordInfo_PutField(ri, INVOKE_PROPERTYPUT, rec, L"u", &v);
        CHECK(hr == S_OK, "H16G-7: PutField u hr=0x%lx", (unsigned long)hr);
        struct rec_call_ctx c = { ri, rec, (void **)page, E_UNEXPECTED, 6 };
        struct seh_node sn = { 0 };
        int caught = h16g_seh_call(rec_call_fn, &c, &sn);
        CHECK(!caught && c.hr == E_POINTER, "H16G-7: RecordCreateCopy post-AppCall fault caught=%d hr=0x%lx", caught, (unsigned long)c.hr);
        CHECK(hu.refs == 2, "H16G-7: RecordCreateCopy rollback kept refcount=2 (got %lu)", (unsigned long)hu.refs);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* (c) SEH unwind inside PutField and PutFieldNoCopy (R1 #1) clear_field */
    {
        HookUnk hu_throw = { { &g_hu_vtbl }, 1, NULL, NULL, 0, 0, NULL };
        VARIANT v; VariantInit(&v);
        v.vt = VT_UNKNOWN; v.punkVal = &hu_throw.iface;
        IRecordInfo_PutField(ri, INVOKE_PROPERTYPUT, rec, L"u", &v);
        hu_throw.throw_on_release = 1;
        struct rec_call_ctx c = { ri, rec, NULL, E_UNEXPECTED, 7 };
        struct seh_node sn = { 0 };
        int caught = h16g_seh_call(rec_call_fn, &c, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE, "H16G-7: PutField SEH unwind caught=%d", caught);

        /* PutFieldNoCopy moved==true SEH unwind must not NULL-deref free_var_undo(nullptr) */
        IRecordInfo_PutField(ri, INVOKE_PROPERTYPUT, rec, L"u", &v);
        hu_throw.throw_on_release = 1;
        c.op = 8;
        memset(&sn, 0, sizeof(sn));
        caught = h16g_seh_call(rec_call_fn, &c, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE, "H16G-7: PutFieldNoCopy SEH unwind caught=%d code=0x%lx", caught, (unsigned long)sn.code);
    }

    /* (d) RecordClear SelfPin: guest Release drops last external ref on IRecordInfo */
    {
        HookUnk hu_pin = { { &g_hu_vtbl }, 1, NULL, (IUnknown *)ri, 0, 0, NULL };
        VARIANT v; VariantInit(&v);
        v.vt = VT_UNKNOWN; v.punkVal = &hu_pin.iface;
        IRecordInfo_PutField(ri, INVOKE_PROPERTYPUT, rec, L"u", &v);
        /* Transfer last external ref to hu_pin.release_on_release */
        HRESULT hr = IRecordInfo_RecordDestroy(ri, rec);
        CHECK(hr == S_OK && hu_pin.release_on_release == NULL, "H16G-7: RecordDestroy SelfPin hr=0x%lx", (unsigned long)hr);
    }
}

/* ================================================================== H16G-8: propsys probes + VariantToGUID !data + SetValue SelfPin */
typedef const WCHAR *(WINAPI *pfn_VarToStrDef)(const VARIANT *, const WCHAR *);
typedef HRESULT (WINAPI *pfn_VarToGUID)(const VARIANT *, GUID *);
typedef HRESULT (WINAPI *pfn_PVToGUID)(const PROPVARIANT *, GUID *);
typedef HRESULT (WINAPI *pfn_InitPVCLSID)(const GUID *, PROPVARIANT *);
typedef HRESULT (WINAPI *pfn_PVToStrAlloc)(const PROPVARIANT *, WCHAR **);
typedef HRESULT (WINAPI *pfn_PSCreateFromObj)(IUnknown *, DWORD, REFIID, void **);

struct ps8_ctx {
    pfn_VarToStrDef v2sd;
    pfn_VarToGUID v2g;
    pfn_PVToGUID pv2g;
    pfn_InitPVCLSID init_clsid;
    pfn_PVToStrAlloc pv2sa;
    const WCHAR *res_str;
    HRESULT hr;
    int op;
};
static void ps8_fn(void *p)
{
    struct ps8_ctx *c = (struct ps8_ctx *)p;
    static const WCHAR def[] = L"DEF";
    GUID g;
    WCHAR *out_s = NULL;
    if (c->op == 0) {
        c->res_str = c->v2sd((const VARIANT *)(uintptr_t)0x1234, def);
    } else if (c->op == 1) {
        VARIANT v; VariantInit(&v);
        v.vt = VT_BYREF | VT_VARIANT;
        v.pvarVal = (VARIANT *)(uintptr_t)0x1234;
        c->res_str = c->v2sd(&v, def);
    } else if (c->op == 2) {
        VARIANT v; VariantInit(&v);
        v.vt = VT_BYREF | VT_BSTR;
        v.pbstrVal = (BSTR *)(uintptr_t)0x1234;
        c->res_str = c->v2sd(&v, def);
    } else if (c->op == 3) {
        SAFEARRAY sa;
        memset(&sa, 0, sizeof(sa));
        sa.cDims = 1; sa.cbElements = 1; sa.pvData = NULL;
        sa.rgsabound[0].cElements = 16; sa.rgsabound[0].lLbound = 0;
        VARIANT v; VariantInit(&v);
        v.vt = VT_ARRAY | VT_UI1;
        v.parray = &sa;
        c->hr = c->v2g(&v, &g);
    } else if (c->op == 4) {
        c->hr = c->pv2g((const PROPVARIANT *)(uintptr_t)0x1234, &g);
    } else if (c->op == 5) {
        c->hr = c->init_clsid(&CLSID_H16_Test, (PROPVARIANT *)(uintptr_t)0x1234);
    } else if (c->op == 6) {
        c->hr = c->pv2sa((const PROPVARIANT *)(uintptr_t)0x1234, &out_s);
    }
}

/* Fake IPropertyStorage + IPropertySetStorage for PropSetPropertyStore::SetValue SelfPin + post-AppCall pv */
typedef struct {
    void **lpVtbl;
    ULONG refs;
    int wrote;
} FakePropStg;

static HRESULT WINAPI fps_qi(void *s, REFIID r, void **o) { (void)r; *o = s; ((FakePropStg *)s)->refs++; return S_OK; }
static ULONG WINAPI fps_ar(void *s) { return ++((FakePropStg *)s)->refs; }
static ULONG WINAPI fps_rel(void *s) { return --((FakePropStg *)s)->refs; }
static HRESULT WINAPI fps_read(void *s, ULONG c, const PROPSPEC *ps, PROPVARIANT *pv) { (void)s; (void)c; (void)ps; (void)pv; return S_FALSE; }
static HRESULT WINAPI fps_write(void *s, ULONG c, const PROPSPEC *ps, const PROPVARIANT *pv, PROPID m)
{
    (void)c; (void)ps; (void)m;
    FakePropStg *f = (FakePropStg *)s;
    if (pv && pv->vt == VT_UI4 && pv->ulVal == 42) f->wrote = 1;
    return S_OK;
}
static HRESULT WINAPI fps_del(void *s, ULONG c, const PROPSPEC *ps) { (void)s; (void)c; (void)ps; return S_OK; }
static HRESULT WINAPI fps_commit(void *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI fps_stub(void *s) { (void)s; return E_NOTIMPL; }

static void *g_fps_vtbl[14] = {
    (void *)fps_qi, (void *)fps_ar, (void *)fps_rel,
    (void *)fps_read, (void *)fps_write, (void *)fps_del,
    (void *)fps_stub, (void *)fps_stub, (void *)fps_stub,
    (void *)fps_commit, (void *)fps_stub, (void *)fps_stub, (void *)fps_stub, (void *)fps_stub
};

typedef struct {
    void **lpVtbl;
    ULONG refs;
    IUnknown *release_on_open;
    void *protect_pv_page;
    FakePropStg pstg;
} FakePropSetStg;

static HRESULT WINAPI fpss_qi(void *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPropertySetStorage)) { *o = s; ((FakePropSetStg *)s)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fpss_ar(void *s) { return ++((FakePropSetStg *)s)->refs; }
static ULONG WINAPI fpss_rel(void *s) { return --((FakePropSetStg *)s)->refs; }
static HRESULT WINAPI fpss_create(void *s, REFFMTID f, const CLSID *c, DWORD fl, DWORD m, IPropertyStorage **out)
{
    (void)f; (void)c; (void)fl; (void)m;
    FakePropSetStg *p = (FakePropSetStg *)s;
    p->pstg.refs++;
    *out = (IPropertyStorage *)&p->pstg;
    return S_OK;
}
static HRESULT WINAPI fpss_open(void *s, REFFMTID f, DWORD m, IPropertyStorage **out)
{
    (void)f; (void)m;
    FakePropSetStg *p = (FakePropSetStg *)s;
    *out = NULL;
    if (p->protect_pv_page) {
        DWORD old = 0;
        VirtualProtect(p->protect_pv_page, 4096, PAGE_NOACCESS, &old);
        p->protect_pv_page = NULL;
    }
    if (p->release_on_open) {
        IUnknown *t = p->release_on_open;
        p->release_on_open = NULL;
        IUnknown_Release(t);
    }
    return STG_E_FILENOTFOUND;
}
static HRESULT WINAPI fpss_del(void *s, REFFMTID f) { (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI fpss_enum(void *s, IEnumSTATPROPSETSTG **o) { (void)s; *o = NULL; return E_NOTIMPL; }

static void *g_fpss_vtbl[7] = {
    (void *)fpss_qi, (void *)fpss_ar, (void *)fpss_rel,
    (void *)fpss_create, (void *)fpss_open, (void *)fpss_del, (void *)fpss_enum
};

struct ps_sv_ctx { IPropertyStore *store; PROPERTYKEY key; PROPVARIANT *pv; HRESULT hr; };
static void ps_sv_fn(void *p)
{
    struct ps_sv_ctx *c = (struct ps_sv_ctx *)p;
    c->hr = IPropertyStore_SetValue(c->store, &c->key, c->pv);
}

static void test_h16g_8_propsys(void)
{
    HMODULE ps = LoadLibraryW(L"propsys.dll");
    CHECK(ps != NULL, "H16G-8: LoadLibrary propsys");
    if (!ps) return;
    struct ps8_ctx c = {
        (pfn_VarToStrDef)GetProcAddress(ps, "VariantToStringWithDefault"),
        (pfn_VarToGUID)GetProcAddress(ps, "VariantToGUID"),
        (pfn_PVToGUID)GetProcAddress(ps, "PropVariantToGUID"),
        (pfn_InitPVCLSID)GetProcAddress(ps, "InitPropVariantFromCLSID"),
        (pfn_PVToStrAlloc)GetProcAddress(ps, "PropVariantToStringAlloc"),
        NULL, E_UNEXPECTED, 0
    };
    CHECK(c.v2sd && c.v2g && c.pv2g && c.init_clsid && c.pv2sa, "H16G-8: propsys exports");
    if (!(c.v2sd && c.v2g && c.pv2g && c.init_clsid && c.pv2sa)) return;

    for (int op = 0; op <= 6; op++) {
        c.op = op; c.res_str = NULL; c.hr = S_OK;
        struct seh_node sn = { 0 };
        int caught = h16g_seh_call(ps8_fn, &c, &sn);
        CHECK(!caught, "H16G-8: propsys op=%d faulted (code=0x%lx)", op, (unsigned long)sn.code);
        if (op <= 2) CHECK(c.res_str != NULL && wcscmp(c.res_str, L"DEF") == 0, "H16G-8: op=%d returned def", op);
        else CHECK(FAILED(c.hr), "H16G-8: op=%d returned failure hr=0x%lx", op, (unsigned long)c.hr);
    }

    pfn_PSCreateFromObj pCreateFromObj = (pfn_PSCreateFromObj)GetProcAddress(ps, "PSCreatePropertyStoreFromObject");
    if (pCreateFromObj) {
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (page) {
            PROPVARIANT *pv = (PROPVARIANT *)page;
            memset(pv, 0, sizeof(*pv));
            pv->vt = VT_UI4; pv->ulVal = 42;
            FakePropSetStg pss;
            memset(&pss, 0, sizeof(pss));
            pss.lpVtbl = g_fpss_vtbl; pss.refs = 1;
            pss.pstg.lpVtbl = g_fps_vtbl; pss.pstg.refs = 1;
            IPropertyStore *store = NULL;
            HRESULT hr = pCreateFromObj((IUnknown *)&pss, STGM_READWRITE, &IID_IPropertyStore, (void **)&store);
            CHECK(hr == S_OK && store != NULL, "H16G-8: PSCreatePropertyStoreFromObject hr=0x%lx", (unsigned long)hr);
            if (store) {
                pss.release_on_open = (IUnknown *)store;
                pss.protect_pv_page = page;
                struct ps_sv_ctx svc = { store, { CLSID_H16_Test, 2 }, pv, E_UNEXPECTED };
                struct seh_node sn = { 0 };
                int caught = h16g_seh_call(ps_sv_fn, &svc, &sn);
                CHECK(!caught && svc.hr == S_OK && pss.pstg.wrote == 1,
                      "H16G-8: PropSetPropertyStore::SetValue SelfPin+pv snap caught=%d hr=0x%lx wrote=%d",
                      caught, (unsigned long)svc.hr, pss.pstg.wrote);
            }
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }
}

/* ================================================================== H16G-9: ole32_ole AdviseHolders + StatEnum */
struct h16g9_ctx {
    IDataAdviseHolder *dah;
    IOleAdviseHolder *oah;
    IEnumSTATDATA *en;
    FakeSink *sink;
    DWORD *conn;
    STATDATA *sd_out;
    ULONG *fetched;
    HRESULT hr;
    int op;
};
static void h16g9_fn(void *p)
{
    struct h16g9_ctx *c = (struct h16g9_ctx *)p;
    FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    if (c->op == 0) c->hr = IDataAdviseHolder_Advise(c->dah, NULL, &fe, 0, (IAdviseSink *)c->sink, c->conn);
    else if (c->op == 1) c->hr = IOleAdviseHolder_Advise(c->oah, (IAdviseSink *)c->sink, c->conn);
    else if (c->op == 2) c->hr = IEnumSTATDATA_Next(c->en, 1, c->sd_out, c->fetched);
}

static void test_h16g_9_advise_holders(void)
{
    /* DataAdviseHolder::Advise SelfPin + post-AppCall *conn fault */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (page) {
        IDataAdviseHolder *dah = NULL;
        HRESULT hr = CreateDataAdviseHolder(&dah);
        CHECK(hr == S_OK && dah != NULL, "H16G-9: CreateDataAdviseHolder");
        if (dah) {
            FakeSink sink = { g_fs_vtbl, 1, (IUnknown *)dah, page, NULL, 0 };
            struct h16g9_ctx c = { dah, NULL, NULL, &sink, (DWORD *)page, NULL, NULL, E_UNEXPECTED, 0 };
            struct seh_node sn = { 0 };
            int caught = h16g_seh_call(h16g9_fn, &c, &sn);
            CHECK(!caught && c.hr == E_POINTER, "H16G-9: DataAdviseHolder::Advise fault caught=%d hr=0x%lx", caught, (unsigned long)c.hr);
            CHECK(sink.refs == 1 && sink.release_on_addref == NULL, "H16G-9: DataAdviseHolder rollback refs=%lu", (unsigned long)sink.refs);
        }
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* OleAdviseHolder::Advise SelfPin + post-AppCall *conn fault */
    page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (page) {
        IOleAdviseHolder *oah = NULL;
        HRESULT hr = CreateOleAdviseHolder(&oah);
        CHECK(hr == S_OK && oah != NULL, "H16G-9: CreateOleAdviseHolder");
        if (oah) {
            FakeSink sink = { g_fs_vtbl, 1, (IUnknown *)oah, page, NULL, 0 };
            struct h16g9_ctx c = { NULL, oah, NULL, &sink, (DWORD *)page, NULL, NULL, E_UNEXPECTED, 1 };
            struct seh_node sn = { 0 };
            int caught = h16g_seh_call(h16g9_fn, &c, &sn);
            CHECK(!caught && c.hr == E_POINTER, "H16G-9: OleAdviseHolder::Advise fault caught=%d hr=0x%lx", caught, (unsigned long)c.hr);
            CHECK(sink.refs == 1 && sink.release_on_addref == NULL, "H16G-9: OleAdviseHolder rollback refs=%lu", (unsigned long)sink.refs);
        }
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* StatEnum::Next bad out ptr + SelfPin + TOCTOU */
    IOleAdviseHolder *oah = NULL;
    if (CreateOleAdviseHolder(&oah) == S_OK && oah) {
        FakeSink sink = { g_fs_vtbl, 1, NULL, NULL, NULL, 0 };
        DWORD conn = 0;
        IOleAdviseHolder_Advise(oah, (IAdviseSink *)&sink, &conn);
        IEnumSTATDATA *en = NULL;
        IOleAdviseHolder_EnumAdvise(oah, &en);
        if (en) {
            ULONG f = 0;
            struct h16g9_ctx c = { NULL, NULL, en, NULL, NULL, (STATDATA *)(uintptr_t)0x1234, &f, E_UNEXPECTED, 2 };
            struct seh_node sn = { 0 };
            int caught = h16g_seh_call(h16g9_fn, &c, &sn);
            CHECK(!caught && c.hr == E_POINTER, "H16G-9: StatEnum::Next bad out caught=%d hr=0x%lx", caught, (unsigned long)c.hr);

            /* SelfPin + TOCTOU: sink->AddRef releases en AND corrupts out[0].pAdvSink */
            STATDATA sd;
            memset(&sd, 0, sizeof(sd));
            sink.release_on_addref = (IUnknown *)en;
            sink.corrupt_slot_ptr = &sd.pAdvSink;
            c.sd_out = &sd;
            c.hr = E_UNEXPECTED;
            memset(&sn, 0, sizeof(sn));
            caught = h16g_seh_call(h16g9_fn, &c, &sn);
            CHECK(!caught && c.hr == S_OK && sd.pAdvSink == (IAdviseSink *)&sink,
                  "H16G-9: StatEnum::Next SelfPin+TOCTOU caught=%d hr=0x%lx", caught, (unsigned long)c.hr);
            if (sd.pAdvSink) IAdviseSink_Release(sd.pAdvSink);
        }
        IOleAdviseHolder_Release(oah);
    }
}

/* ================================================================== H16G-10: BindCtx SelfPin + ReleaseBoundObjects SEH */
struct bc_rel_ctx { IBindCtx *bc; };
static void bc_rel_fn(void *p) { IBindCtx_ReleaseBoundObjects(((struct bc_rel_ctx *)p)->bc); }

static void test_h16g_10_bindctx(void)
{
    /* (a) RegisterObjectBound SelfPin */
    IBindCtx *bc = NULL;
    HRESULT hr = CreateBindCtx(0, &bc);
    CHECK(hr == S_OK && bc != NULL, "H16G-10: CreateBindCtx");
    if (bc) {
        HookUnk u = { { &g_hu_vtbl }, 1, (IUnknown *)bc, NULL, 0, 0, NULL };
        hr = IBindCtx_RegisterObjectBound(bc, &u.iface);
        CHECK(hr == S_OK && u.release_on_addref == NULL, "H16G-10: RegisterObjectBound SelfPin hr=0x%lx", (unsigned long)hr);
    }

    /* (b) RegisterObjectParam SelfPin */
    bc = NULL;
    if (CreateBindCtx(0, &bc) == S_OK && bc) {
        HookUnk u = { { &g_hu_vtbl }, 1, (IUnknown *)bc, NULL, 0, 0, NULL };
        hr = IBindCtx_RegisterObjectParam(bc, (LPOLESTR)L"k", &u.iface);
        CHECK(hr == S_OK && u.release_on_addref == NULL, "H16G-10: RegisterObjectParam SelfPin hr=0x%lx", (unsigned long)hr);
    }

    /* (c) ReleaseBoundObjects SEH unwind must still release remaining bound objects */
    bc = NULL;
    if (CreateBindCtx(0, &bc) == S_OK && bc) {
        HookUnk o1 = { { &g_hu_vtbl }, 1, NULL, NULL, 1, 0, NULL };
        HookUnk o2 = { { &g_hu_vtbl }, 1, NULL, NULL, 0, 0, NULL };
        HookUnk o3 = { { &g_hu_vtbl }, 1, NULL, NULL, 0, 0, NULL };
        IBindCtx_RegisterObjectBound(bc, &o1.iface);
        IBindCtx_RegisterObjectBound(bc, &o2.iface);
        IBindCtx_RegisterObjectBound(bc, &o3.iface);
        struct bc_rel_ctx c = { bc };
        struct seh_node sn = { 0 };
        int caught = h16g_seh_call(bc_rel_fn, &c, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE, "H16G-10: ReleaseBoundObjects SEH caught=%d", caught);
        CHECK(o2.release_calls == 1 && o3.release_calls == 1,
              "H16G-10: remaining bound objects released on SEH unwind (o2=%d o3=%d)", o2.release_calls, o3.release_calls);
        IBindCtx_Release(bc);
    }
}

/* ================================================================== H16G-11: coremessaging SelfPin + post-AppCall writes */
typedef struct {
    DWORD dwSize;
    int32_t threadType;
    int32_t apartmentType;
} DQOpts;

typedef struct { int64_t value; } EvTok;

typedef struct IDQCtrlVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_DispatcherQueue)(void *, void **);
    HRESULT (WINAPI *ShutdownQueueAsync)(void *, void **);
} IDQCtrlVtbl;

typedef struct IDQVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *CreateTimer)(void *, void **);
    HRESULT (WINAPI *TryEnqueue)(void *, void *, BYTE *);
    HRESULT (WINAPI *TryEnqueueWithPriority)(void *, int32_t, void *, BYTE *);
    HRESULT (WINAPI *add_ShutdownStarting)(void *, void *, EvTok *);
    HRESULT (WINAPI *remove_ShutdownStarting)(void *, EvTok);
    HRESULT (WINAPI *add_ShutdownCompleted)(void *, void *, EvTok *);
    HRESULT (WINAPI *remove_ShutdownCompleted)(void *, EvTok);
} IDQVtbl;

typedef struct IDQTimerVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Interval)(void *, int64_t *);
    HRESULT (WINAPI *put_Interval)(void *, int64_t);
    HRESULT (WINAPI *get_IsRunning)(void *, BYTE *);
    HRESULT (WINAPI *get_IsRepeating)(void *, BYTE *);
    HRESULT (WINAPI *put_IsRepeating)(void *, BYTE);
    HRESULT (WINAPI *Start)(void *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *add_Tick)(void *, void *, EvTok *);
    HRESULT (WINAPI *remove_Tick)(void *, EvTok);
} IDQTimerVtbl;

struct cm11_ctx {
    void *dq;
    void *tmr;
    FakeSink *cb;
    void *out_page;
    HRESULT hr;
    int op;
};
static void cm11_fn(void *p)
{
    struct cm11_ctx *c = (struct cm11_ctx *)p;
    if (c->op == 0) c->hr = (*(IDQVtbl **)c->dq)->TryEnqueueWithPriority(c->dq, 0, c->cb, (BYTE *)c->out_page);
    else if (c->op == 1) c->hr = (*(IDQVtbl **)c->dq)->add_ShutdownStarting(c->dq, c->cb, (EvTok *)c->out_page);
    else if (c->op == 2) c->hr = (*(IDQVtbl **)c->dq)->add_ShutdownCompleted(c->dq, c->cb, (EvTok *)c->out_page);
    else if (c->op == 3) c->hr = (*(IDQTimerVtbl **)c->tmr)->add_Tick(c->tmr, c->cb, (EvTok *)c->out_page);
}

static void test_h16g_11_coremessaging(void)
{
    HMODULE cm = LoadLibraryW(L"coremessaging.dll");
    CHECK(cm != NULL, "H16G-11: LoadLibrary coremessaging");
    if (!cm) return;
    typedef HRESULT (WINAPI *pfn_CreateDQC)(DQOpts, void **);
    pfn_CreateDQC pCreate = (pfn_CreateDQC)GetProcAddress(cm, "CreateDispatcherQueueController");
    CHECK(pCreate != NULL, "H16G-11: CreateDispatcherQueueController");
    if (!pCreate) return;

    DQOpts opts = { sizeof(DQOpts), 2 /* DQTYPE_THREAD_CURRENT */, 2 /* DQTAT_COM_STA */ };
    void *ctrl = NULL;
    HRESULT hr = pCreate(opts, &ctrl);
    CHECK(hr == S_OK && ctrl != NULL, "H16G-11: CreateDispatcherQueueController hr=0x%lx", (unsigned long)hr);
    if (!ctrl) return;

    for (int op = 0; op < 4; op++) {
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!page) continue;
        void *dq = NULL;
        (*(IDQCtrlVtbl **)ctrl)->get_DispatcherQueue(ctrl, &dq);
        if (!dq) { VirtualFree(page, 0, MEM_RELEASE); continue; }
        void *tmr = NULL;
        IUnknown *pin_target = (IUnknown *)dq;
        if (op == 3) {
            (*(IDQVtbl **)dq)->CreateTimer(dq, &tmr);
            pin_target = (IUnknown *)tmr;
        }
        FakeSink cb = { g_fs_vtbl, 1, pin_target, page, NULL, 0 };
        struct cm11_ctx c = { dq, tmr, &cb, page, E_UNEXPECTED, op };
        struct seh_node sn = { 0 };
        int caught = h16g_seh_call(cm11_fn, &c, &sn);
        CHECK(!caught && c.hr == E_POINTER, "H16G-11: op=%d caught=%d hr=0x%lx", op, caught, (unsigned long)c.hr);
        CHECK(cb.release_on_addref == NULL, "H16G-11: op=%d triggered SelfPin release", op);
        if (op == 1 || op == 2 || op == 3) CHECK(cb.refs == 1, "H16G-11: op=%d rolled back handler ref (refs=%lu)", op, (unsigned long)cb.refs);
        if (op == 3) (*(IDQVtbl **)dq)->Release(dq);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    (*(IDQCtrlVtbl **)ctrl)->Release(ctrl);
}

/* ================================================================== H16G-22 & H16G-23: ole32_storage CopyTo */
typedef struct {
    IStream iface;
    ULONG refs;
} ThrowWriteStream;

static HRESULT WINAPI tws_qi(IStream *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IStream)) { *o = s; ((ThrowWriteStream *)s)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tws_ar(IStream *s) { return ++((ThrowWriteStream *)s)->refs; }
static ULONG WINAPI tws_rel(IStream *s) { return --((ThrowWriteStream *)s)->refs; }
static HRESULT WINAPI tws_write(IStream *s, const void *pv, ULONG cb, ULONG *put)
{
    (void)s; (void)pv; (void)cb; (void)put;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI tws_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n)
{
    (void)s; (void)d; (void)o;
    if (n) n->QuadPart = 0;
    return S_OK;
}
static IStreamVtbl g_tws_vtbl = {
    tws_qi, tws_ar, tws_rel, ers_read, tws_write, tws_seek, ers_setsize,
    ers_copyto, ers_commit, ers_revert, ers_lock, ers_unlock, ers_stat, ers_clone
};

struct stg_cp_ctx { IStream *src; IStream *dst; };
static void stg_cp_fn(void *p)
{
    struct stg_cp_ctx *c = (struct stg_cp_ctx *)p;
    ULARGE_INTEGER cb = { { 65536, 0 } }, rd = { { 0, 0 } }, wr = { { 0, 0 } };
    IStream_CopyTo(c->src, c->dst, cb, &rd, &wr);
}

static void test_h16g_22_23_storage(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(path, L"%sh16g_stg_%lu.stg", tmpdir, (unsigned long)GetCurrentProcessId());
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "H16G-22/23: StgCreateDocfile hr=0x%lx", (unsigned long)hr);
    if (!stg) return;

    IStream *stm = NULL;
    hr = IStorage_CreateStream(stg, L"S", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
    CHECK(hr == S_OK && stm != NULL, "H16G-22/23: CreateStream hr=0x%lx", (unsigned long)hr);
    if (stm) {
        BYTE *buf = (BYTE *)malloc(16384);
        for (int i = 0; i < 16384; i++) buf[i] = (BYTE)(i & 0xFF);
        ULONG wr = 0;
        IStream_Write(stm, buf, 16384, &wr);
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);

        /* H16G-22: self-copy uses 8192-byte chunks (Win11 26100 parity) without 8 KiB stack frame:
         * 16384-byte stream from 0 copies 8192 bytes, advances to EOF (16384), then hits STG_E_READFAULT */
        ULARGE_INTEGER cb = { { 16384, 0 } }, cr = { { 0, 0 } }, cw = { { 0, 0 } };
        hr = IStream_CopyTo(stm, stm, cb, &cr, &cw);
        CHECK(hr == STG_E_READFAULT && cr.QuadPart == 8192 && cw.QuadPart == 8192,
              "H16G-22: CopyTo(self, 16384) hr=0x%lx rd=%llu wr=%llu", (unsigned long)hr,
              (unsigned long long)cr.QuadPart, (unsigned long long)cw.QuadPart);
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
        cb.QuadPart = 8192;
        hr = IStream_CopyTo(stm, stm, cb, &cr, &cw);
        CHECK(hr == S_OK && cr.QuadPart == 8192 && cw.QuadPart == 8192,
              "H16G-22: CopyTo(self, 8192) hr=0x%lx rd=%llu wr=%llu", (unsigned long)hr,
              (unsigned long long)cr.QuadPart, (unsigned long long)cw.QuadPart);

        /* H16G-23: CopyTo(dst) SEH unwind must not leak buffer or crash */
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
        ThrowWriteStream tws = { { &g_tws_vtbl }, 1 };
        struct stg_cp_ctx ctx = { stm, &tws.iface };
        struct seh_node sn = { 0 };
        int caught = h16g_seh_call(stg_cp_fn, &ctx, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE, "H16G-23: CopyTo SEH caught=%d", caught);

        free(buf);
        IStream_Release(stm);
    }
    IStorage_Release(stg);
    DeleteFileW(path);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_h16g_1_read_stream_all();
    test_h16g_13_23_ole32_ext();
    test_h16g_3_sa_tail();
    test_h16g_5_psoa_createstub();
    test_h16g_6_rpcproxy();
    test_h16g_7_recordinfo();
    test_h16g_8_propsys();
    test_h16g_9_advise_holders();
    test_h16g_10_bindctx();
    test_h16g_11_coremessaging();
    test_h16g_22_23_storage();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H16G_COM1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16G_COM1_1440 OK\n");
    return 0;
}
