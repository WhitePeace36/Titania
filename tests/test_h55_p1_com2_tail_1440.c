/*
 * Focused regression tests for Hunt 55 P1 H55-COM-02 tail + opcservices H55-AV-05:
 *   1. ole32_moniker.cpp (PointerMoniker) & ole32_ext.cpp (ObjrefMoniker):
 *      - Chained-SEH destroy(void *) detaches obj_ before guest Release().
 *   2. wic.cpp (WicStream):
 *      - InitializeFromIStream(guest_stream) with SEH-throwing Release() detaches
 *        inner and unregisters live stream cleanly.
 *   3. comdlg.cpp (DialogBase + SaveDialog):
 *      - Chained-SEH destroy(void *) releases props_, both advised events_, and
 *        item_filter_ even when multiple guest Release() calls raise SEH.
 *   4. ole32_storage.cpp (LockBytesBacking + Storage + Doc):
 *      - StgCreateDocfileOnILockBytes with guest ILockBytes throwing SEH in
 *        UnlockRegion still calls ILockBytes::Release() via chained-SEH destroy.
 *   5. opcservices.cpp (OpcRelationshipObj + OpcPackageObj + H55-AV-05):
 *      - Guest IUri target throwing SEH on Release() unwinds cleanly.
 *      - PAGE_READONLY *out on IOpcRelationship::GetId/GetRelationshipType and
 *        IOpcPart::GetContentType returns E_POINTER without post-writeback re-read.
 *   6. snmp_net_ext.cpp (WsdDiscoveryPublisherImpl):
 *      - Chained-SEH destroy releases all notification sinks and ctx_ even when
 *        earlier sink->Release() raises SEH.
 *   7. mm_drivers.cpp (EmulatedDMusicPort):
 *      - SetDirectSound(ds, dsbuf) where dsbuf->Release() raises SEH still releases ds.
 *   8. avifil32.cpp (AviGetFrameImpl):
 *      - AVIStreamGetFrameOpen(guest_stream) + AVIStreamGetFrameClose with
 *        SEH-throwing stream->Release() unwinds cleanly.
 *   9. mf_dxva_ifaces.cpp (MediaSourceExtension + SourceBuffer):
 *      - CreateMediaSourceExtension + AddSourceBuffer where both notify objects
 *        raise SEH on Release() releases both cleanly.
 *  10. msctf.cpp (ContextImpl + DocumentMgrImpl + ThreadMgrImpl + InputProcessorProfilesImpl):
 *      - Chained-SEH destroy releases multiple advised ITfSource sinks and
 *        ITextStoreACP cleanly across throwing Release().
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shobjidl.h>
#include <initguid.h>
#include <setjmp.h>
#include <stddef.h>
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

#define EXC_H55_COM2 0xE0005502u

/* ---- Dual-arch real SEH unwind helper ---- */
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

static void release_unk_fn(void *arg)
{
    IUnknown *u = (IUnknown *)arg;
    u->lpVtbl->Release(u);
}

/* ---- Generic guest COM mock with SEH-on-Release ---- */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int raise_on_rel;
    int rel_calls;
    int add_calls;
} SehMock;

static HRESULT WINAPI sm_qi(void *s, REFIID riid, void **out)
{
    (void)riid;
    SehMock *m = (SehMock *)s;
    if (!out) return E_POINTER;
    InterlockedIncrement(&m->refs);
    m->add_calls++;
    *out = s;
    return S_OK;
}
static ULONG WINAPI sm_add(void *s)
{
    SehMock *m = (SehMock *)s;
    m->add_calls++;
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI sm_rel(void *s)
{
    SehMock *m = (SehMock *)s;
    m->rel_calls++;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->raise_on_rel) RaiseException(EXC_H55_COM2, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI sm_stub_ok(void *s) { (void)s; return S_OK; }

static void *g_mock_vtbl[32] = {
    (void *)sm_qi, (void *)sm_add, (void *)sm_rel,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok,
    (void *)sm_stub_ok,
};

/* ============================================================================
 * 1. PointerMoniker & ObjrefMoniker (ole32_moniker.cpp, ole32_ext.cpp)
 * ============================================================================ */
static void test_monikers(void)
{
    HMODULE ole = GetModuleHandleA("ole32.dll");
    if (!ole) ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "ole32.dll loaded");
    if (!ole) return;

    typedef HRESULT (WINAPI *pCreatePointerMoniker_t)(IUnknown *, IMoniker **);
    typedef HRESULT (WINAPI *pCreateObjrefMoniker_t)(IUnknown *, IMoniker **);
    pCreatePointerMoniker_t pCPM = (pCreatePointerMoniker_t)(void *)GetProcAddress(ole, "CreatePointerMoniker");
    pCreateObjrefMoniker_t pCOM = (pCreateObjrefMoniker_t)(void *)GetProcAddress(ole, "CreateObjrefMoniker");

    if (pCPM) {
        SehMock m = { g_mock_vtbl, 1, 1, 0, 0 };
        IMoniker *mk = NULL;
        HRESULT hr = pCPM((IUnknown *)&m, &mk);
        CHECK(hr == S_OK && mk != NULL, "CreatePointerMoniker hr=%#lx", (unsigned long)hr);
        if (mk) {
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(release_unk_fn, mk, &sn);
            CHECK(caught == 1 && sn.code == EXC_H55_COM2, "PointerMoniker SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
            CHECK(m.rel_calls == 1 && m.refs == 1, "PointerMoniker mock rel=%d refs=%ld", m.rel_calls, m.refs);
        }
    }
    if (pCOM) {
        SehMock m = { g_mock_vtbl, 1, 1, 0, 0 };
        IMoniker *mk = NULL;
        HRESULT hr = pCOM((IUnknown *)&m, &mk);
        CHECK(hr == S_OK && mk != NULL, "CreateObjrefMoniker hr=%#lx", (unsigned long)hr);
        if (mk) {
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(release_unk_fn, mk, &sn);
            CHECK(caught == 1 && sn.code == EXC_H55_COM2, "ObjrefMoniker SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
            CHECK(m.rel_calls == 1 && m.refs == 1, "ObjrefMoniker mock rel=%d refs=%ld", m.rel_calls, m.refs);
        }
    }
}

/* ============================================================================
 * 2. WicStream (wic.cpp)
 * ============================================================================ */
static const GUID MY_CLSID_WICImagingFactory = { 0xcacaf262, 0x9370, 0x4615, { 0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a } };
static const GUID MY_IID_IWICImagingFactory  = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70 } };

static void test_wic_stream(void)
{
    IUnknown *fac = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "WIC CreateImagingFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    void **fvt = *(void ***)fac;
    typedef HRESULT (WINAPI *pCreateStream_t)(void *, void **);
    IUnknown *ws = NULL;
    hr = ((pCreateStream_t)fvt[14])(fac, (void **)&ws);
    CHECK(hr == S_OK && ws != NULL, "WIC CreateStream hr=%#lx", (unsigned long)hr);
    if (ws) {
        SehMock stm = { g_mock_vtbl, 1, 1, 0, 0 };
        void **wvt = *(void ***)ws;
        /* IWICStream: 0..13 IStream, 14 InitializeFromIStream */
        typedef HRESULT (WINAPI *pInitFromIStream_t)(void *, void *);
        hr = ((pInitFromIStream_t)wvt[14])(ws, &stm);
        CHECK(hr == S_OK, "WicStream::InitializeFromIStream hr=%#lx", (unsigned long)hr);
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(release_unk_fn, ws, &sn);
        CHECK(caught == 1 && sn.code == EXC_H55_COM2, "WicStream SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
        CHECK(stm.rel_calls == 1 && stm.refs == 1, "WicStream mock rel=%d refs=%ld", stm.rel_calls, stm.refs);
    }
    IUnknown_Release(fac);
}

/* ============================================================================
 * 3. DialogBase + SaveDialog chained SEH (comdlg.cpp)
 * ============================================================================ */
static void test_comdlg_save_dialog(void)
{
    IFileSaveDialog *sd = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileSaveDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileSaveDialog, (void **)&sd);
    CHECK(hr == S_OK && sd != NULL, "CoCreateInstance(FileSaveDialog) hr=%#lx", (unsigned long)hr);
    if (!sd) return;

    SehMock ev1 = { g_mock_vtbl, 1, 1, 0, 0 };
    SehMock ev2 = { g_mock_vtbl, 1, 1, 0, 0 };
    SehMock flt = { g_mock_vtbl, 1, 1, 0, 0 };
    SehMock prs = { g_mock_vtbl, 1, 1, 0, 0 };
    DWORD c1 = 0, c2 = 0;

    CHECK(IFileSaveDialog_Advise(sd, (IFileDialogEvents *)&ev1, &c1) == S_OK, "Advise ev1");
    CHECK(IFileSaveDialog_Advise(sd, (IFileDialogEvents *)&ev2, &c2) == S_OK, "Advise ev2");
    CHECK(IFileSaveDialog_SetFilter(sd, (IShellItemFilter *)&flt) == S_OK, "SetFilter");
    CHECK(IFileSaveDialog_SetProperties(sd, (IPropertyStore *)&prs) == S_OK, "SetProperties");

    struct seh_node sn = { 0, 0 };
    int caught = seh_call(release_unk_fn, sd, &sn);
    CHECK(caught == 1 && sn.code == EXC_H55_COM2, "SaveDialog chained SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
    CHECK(prs.rel_calls == 1 && prs.refs == 1, "SaveDialog props rel=%d refs=%ld", prs.rel_calls, prs.refs);
    CHECK(ev1.rel_calls == 1 && ev1.refs == 1, "SaveDialog ev1 rel=%d refs=%ld", ev1.rel_calls, ev1.refs);
    CHECK(ev2.rel_calls == 1 && ev2.refs == 1, "SaveDialog ev2 rel=%d refs=%ld", ev2.rel_calls, ev2.refs);
    CHECK(flt.rel_calls == 1 && flt.refs == 1, "SaveDialog filter rel=%d refs=%ld", flt.rel_calls, flt.refs);
}

/* ============================================================================
 * 4. LockBytesBacking + Storage + Doc (ole32_storage.cpp)
 * ============================================================================ */
typedef struct {
    void **lpVtbl;
    LONG refs;
    BYTE *buf;
    size_t len;
    size_t cap;
    int unlock_calls;
    int rel_calls;
    int raise_on_unlock;
    int raise_on_rel;
} MockLockBytes;

static HRESULT WINAPI mlb_qi(void *s, REFIID riid, void **out)
{
    (void)riid;
    MockLockBytes *m = (MockLockBytes *)s;
    if (!out) return E_POINTER;
    InterlockedIncrement(&m->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI mlb_add(void *s) { return (ULONG)InterlockedIncrement(&((MockLockBytes *)s)->refs); }
static ULONG WINAPI mlb_rel(void *s)
{
    MockLockBytes *m = (MockLockBytes *)s;
    m->rel_calls++;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->raise_on_rel) RaiseException(EXC_H55_COM2, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI mlb_read_at(void *s, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockLockBytes *m = (MockLockBytes *)s;
    size_t o = (size_t)off.QuadPart;
    ULONG n = 0;
    if (o < m->len) {
        size_t avail = m->len - o;
        n = cb < avail ? cb : (ULONG)avail;
        memcpy(pv, m->buf + o, n);
    }
    if (pcbRead) *pcbRead = n;
    return S_OK;
}
static HRESULT WINAPI mlb_write_at(void *s, ULARGE_INTEGER off, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MockLockBytes *m = (MockLockBytes *)s;
    size_t end = (size_t)off.QuadPart + cb;
    if (end > m->cap) {
        size_t ncap = end < 4096 ? 4096 : end * 2;
        BYTE *nb = (BYTE *)realloc(m->buf, ncap);
        if (!nb) return E_OUTOFMEMORY;
        memset(nb + m->cap, 0, ncap - m->cap);
        m->buf = nb;
        m->cap = ncap;
    }
    memcpy(m->buf + (size_t)off.QuadPart, pv, cb);
    if (end > m->len) m->len = end;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI mlb_flush(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mlb_set_size(void *s, ULARGE_INTEGER cb)
{
    MockLockBytes *m = (MockLockBytes *)s;
    size_t n = (size_t)cb.QuadPart;
    if (n > m->cap) {
        BYTE *nb = (BYTE *)realloc(m->buf, n);
        if (!nb) return E_OUTOFMEMORY;
        memset(nb + m->cap, 0, n - m->cap);
        m->buf = nb;
        m->cap = n;
    }
    m->len = n;
    return S_OK;
}
static HRESULT WINAPI mlb_lock(void *s, ULARGE_INTEGER off, ULARGE_INTEGER cb, DWORD lt) { (void)s; (void)off; (void)cb; (void)lt; return S_OK; }
static HRESULT WINAPI mlb_unlock(void *s, ULARGE_INTEGER off, ULARGE_INTEGER cb, DWORD lt)
{
    (void)off; (void)cb; (void)lt;
    MockLockBytes *m = (MockLockBytes *)s;
    m->unlock_calls++;
    if (m->raise_on_unlock) RaiseException(EXC_H55_COM2, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mlb_stat(void *s, STATSTG *st, DWORD flags)
{
    (void)flags;
    MockLockBytes *m = (MockLockBytes *)s;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_LOCKBYTES;
    st->cbSize.QuadPart = m->len;
    st->grfLocksSupported = LOCK_EXCLUSIVE;
    return S_OK;
}
static void *g_mlb_vtbl[10] = {
    (void *)mlb_qi, (void *)mlb_add, (void *)mlb_rel,
    (void *)mlb_read_at, (void *)mlb_write_at, (void *)mlb_flush,
    (void *)mlb_set_size, (void *)mlb_lock, (void *)mlb_unlock, (void *)mlb_stat
};

static void test_lockbytes_backing(void)
{
    MockLockBytes lb = { g_mlb_vtbl, 1, NULL, 0, 0, 0, 0, 1, 1 };
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfileOnILockBytes((ILockBytes *)&lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfileOnILockBytes hr=%#lx", (unsigned long)hr);
    if (stg) {
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(release_unk_fn, stg, &sn);
        CHECK(caught == 1 && sn.code == EXC_H55_COM2, "LockBytesBacking SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
        CHECK(lb.unlock_calls == 1, "LockBytesBacking UnlockRegion called=%d", lb.unlock_calls);
        CHECK(lb.rel_calls == 1 && lb.refs == 1, "LockBytesBacking chained Release rel=%d refs=%ld", lb.rel_calls, lb.refs);
    }
    free(lb.buf);

    /* StatEnum holding last ref to Storage over throwing ILockBytes */
    MockLockBytes lb2 = { g_mlb_vtbl, 1, NULL, 0, 0, 0, 0, 1, 1 };
    IStorage *stg2 = NULL;
    hr = StgCreateDocfileOnILockBytes((ILockBytes *)&lb2, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg2);
    CHECK(hr == S_OK && stg2 != NULL, "StgCreateDocfileOnILockBytes(StatEnum) hr=%#lx", (unsigned long)hr);
    if (stg2) {
        IEnumSTATSTG *en = NULL;
        hr = IStorage_EnumElements(stg2, 0, NULL, 0, &en);
        CHECK(hr == S_OK && en != NULL, "IStorage::EnumElements hr=%#lx", (unsigned long)hr);
        IStorage_Release(stg2); /* StatEnum holds last ref to Storage */
        if (en) {
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(release_unk_fn, en, &sn);
            CHECK(caught == 1 && sn.code == EXC_H55_COM2, "StatEnum->Storage SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
            CHECK(lb2.unlock_calls == 1 && lb2.rel_calls == 1 && lb2.refs == 1,
                  "StatEnum->LockBytesBacking unlock=%d rel=%d refs=%ld", lb2.unlock_calls, lb2.rel_calls, lb2.refs);
        }
    }
    free(lb2.buf);
}

/* ============================================================================
 * 5. OpcRelationshipObj + OpcPackageObj + H55-AV-05 (opcservices.cpp)
 * ============================================================================ */
static const GUID MY_CLSID_OpcFactory = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID MY_IID_IOpcFactory  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };

static HRESULT WINAPI mock_uri_get_raw(void *s, BSTR *out)
{
    (void)s;
    if (!out) return E_POINTER;
    *out = SysAllocString(L"https://example.com/target");
    return *out ? S_OK : E_OUTOFMEMORY;
}
static void *g_uri_vtbl[24] = {
    (void *)sm_qi, (void *)sm_add, (void *)sm_rel,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)mock_uri_get_raw,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok,
    (void *)sm_stub_ok
};

static void test_opcservices(void)
{
    IUnknown *fac = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IOpcFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(OpcFactory) hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    void **fvt = *(void ***)fac;
    /* IOpcFactory: 4=CreatePartUri, 6=CreatePackage */
    typedef HRESULT (WINAPI *pCreatePkg_t)(void *, void **);
    typedef HRESULT (WINAPI *pCreatePartUri_t)(void *, LPCWSTR, void **);
    IUnknown *pkg = NULL;
    hr = ((pCreatePkg_t)fvt[6])(fac, (void **)&pkg);
    CHECK(hr == S_OK && pkg != NULL, "OPC CreatePackage hr=%#lx", (unsigned long)hr);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY");

    if (pkg && ro_page) {
        void **pvt = *(void ***)pkg;
        /* IOpcPackage: 3=GetPartSet, 4=GetRelationshipSet */
        typedef HRESULT (WINAPI *pGetSet_t)(void *, void **);
        IUnknown *pset = NULL, *rset = NULL;
        CHECK(((pGetSet_t)pvt[3])(pkg, (void **)&pset) == S_OK && pset != NULL, "OPC GetPartSet");
        CHECK(((pGetSet_t)pvt[4])(pkg, (void **)&rset) == S_OK && rset != NULL, "OPC GetRelationshipSet");

        /* H55-AV-05: IOpcPart::GetContentType with PAGE_READONLY *out */
        if (pset) {
            IUnknown *puri = NULL;
            hr = ((pCreatePartUri_t)fvt[4])(fac, L"/doc.xml", (void **)&puri);
            CHECK(hr == S_OK && puri != NULL, "OPC CreatePartUri hr=%#lx", (unsigned long)hr);
            if (puri) {
                void **psvt = *(void ***)pset;
                /* IOpcPartSet: 4=CreatePart(name, ctype, comp, **part) */
                typedef HRESULT (WINAPI *pCreatePart_t)(void *, void *, LPCWSTR, int, void **);
                IUnknown *part = NULL;
                hr = ((pCreatePart_t)psvt[4])(pset, puri, L"application/xml", 0, (void **)&part);
                CHECK(hr == S_OK && part != NULL, "OPC CreatePart hr=%#lx", (unsigned long)hr);
                if (part) {
                    void **partvt = *(void ***)part;
                    /* IOpcPart: 6=GetContentType */
                    typedef HRESULT (WINAPI *pGetWstr_t)(void *, WCHAR **);
                    hr = ((pGetWstr_t)partvt[6])(part, (WCHAR **)ro_page);
                    CHECK(hr == E_POINTER, "IOpcPart::GetContentType(RO) hr=%#lx (expected E_POINTER)", (unsigned long)hr);
                    WCHAR *ct = NULL;
                    hr = ((pGetWstr_t)partvt[6])(part, &ct);
                    CHECK(hr == S_OK && ct != NULL && wcscmp(ct, L"application/xml") == 0, "IOpcPart::GetContentType ok");
                    if (ct) CoTaskMemFree(ct);
                    IUnknown_Release(part);
                }
                IUnknown_Release(puri);
            }
            IUnknown_Release(pset);
        }

        /* H55-COM-02 + H55-AV-05: IOpcRelationship */
        if (rset) {
            SehMock uri = { g_uri_vtbl, 1, 1, 0, 0 };
            void **rsvt = *(void ***)rset;
            /* IOpcRelationshipSet: 4=CreateRelationship(id, type, target_uri, mode, **rel) */
            typedef HRESULT (WINAPI *pCreateRel_t)(void *, LPCWSTR, LPCWSTR, void *, DWORD, void **);
            IUnknown *rel = NULL;
            hr = ((pCreateRel_t)rsvt[4])(rset, L"rId1", L"http://example.com/rel", &uri, 1 /* EXTERNAL */, (void **)&rel);
            CHECK(hr == S_OK && rel != NULL, "OPC CreateRelationship hr=%#lx", (unsigned long)hr);
            if (rel) {
                void **rvt = *(void ***)rel;
                typedef HRESULT (WINAPI *pGetWstr_t)(void *, WCHAR **);
                CHECK(((pGetWstr_t)rvt[3])(rel, (WCHAR **)ro_page) == E_POINTER, "IOpcRelationship::GetId(RO) -> E_POINTER");
                CHECK(((pGetWstr_t)rvt[4])(rel, (WCHAR **)ro_page) == E_POINTER, "IOpcRelationship::GetRelationshipType(RO) -> E_POINTER");
                WCHAR *id = NULL, *tp = NULL;
                CHECK(((pGetWstr_t)rvt[3])(rel, &id) == S_OK && id && wcscmp(id, L"rId1") == 0, "IOpcRelationship::GetId ok");
                CHECK(((pGetWstr_t)rvt[4])(rel, &tp) == S_OK && tp && wcscmp(tp, L"http://example.com/rel") == 0, "IOpcRelationship::GetRelationshipType ok");
                if (id) CoTaskMemFree(id);
                if (tp) CoTaskMemFree(tp);
                IUnknown_Release(rel); /* still held by rset */
            }
            IUnknown_Release(rset); /* still held by pkg */
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(release_unk_fn, pkg, &sn);
            CHECK(caught == 1 && sn.code == EXC_H55_COM2, "OpcPackageObj->OpcRelationshipObj SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
            CHECK(uri.rel_calls == 1 && uri.refs == 1, "OpcRelationshipObj mock uri rel=%d refs=%ld", uri.rel_calls, uri.refs);
            pkg = NULL;
        }
    }
    if (pkg) IUnknown_Release(pkg);

    /* Multi-part chained SEH: OpcPackageObj -> OpcPartSetObj -> OpcPartObj x2 -> IUri x2 */
    IUnknown *pkg2 = NULL;
    if (((pCreatePkg_t)fvt[6])(fac, (void **)&pkg2) == S_OK && pkg2) {
        void **pvt2 = *(void ***)pkg2;
        typedef HRESULT (WINAPI *pGetSet_t)(void *, void **);
        typedef HRESULT (WINAPI *pCreatePart_t)(void *, void *, LPCWSTR, int, void **);
        typedef HRESULT (WINAPI *pCreateRel_t)(void *, LPCWSTR, LPCWSTR, void *, DWORD, void **);
        IUnknown *pset2 = NULL;
        if (((pGetSet_t)pvt2[3])(pkg2, (void **)&pset2) == S_OK && pset2) {
            void **psvt2 = *(void ***)pset2;
            SehMock u1 = { g_uri_vtbl, 1, 1, 0, 0 };
            SehMock u2 = { g_uri_vtbl, 1, 1, 0, 0 };
            const WCHAR *paths[2] = { L"/p1.xml", L"/p2.xml" };
            SehMock *uris[2] = { &u1, &u2 };
            for (int i = 0; i < 2; i++) {
                IUnknown *pu = NULL, *pt = NULL, *prs = NULL, *rel = NULL;
                if (((pCreatePartUri_t)fvt[4])(fac, paths[i], (void **)&pu) == S_OK && pu) {
                    if (((pCreatePart_t)psvt2[4])(pset2, pu, L"application/xml", 0, (void **)&pt) == S_OK && pt) {
                        void **ptvt = *(void ***)pt;
                        if (((pGetSet_t)ptvt[3])(pt, (void **)&prs) == S_OK && prs) {
                            void **prsvt = *(void ***)prs;
                            if (((pCreateRel_t)prsvt[4])(prs, L"r1", L"http://example.com/r", uris[i], 1, (void **)&rel) == S_OK && rel)
                                IUnknown_Release(rel);
                            IUnknown_Release(prs);
                        }
                        IUnknown_Release(pt);
                    }
                    IUnknown_Release(pu);
                }
            }
            IUnknown_Release(pset2);
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(release_unk_fn, pkg2, &sn);
            CHECK(caught == 1 && sn.code == EXC_H55_COM2, "OpcPartSetObj multi-part SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
            CHECK(u1.rel_calls == 1 && u1.refs == 1, "OpcPart1 uri rel=%d refs=%ld", u1.rel_calls, u1.refs);
            CHECK(u2.rel_calls == 1 && u2.refs == 1, "OpcPart2 uri rel=%d refs=%ld", u2.rel_calls, u2.refs);
            pkg2 = NULL;
        }
        if (pkg2) IUnknown_Release(pkg2);
    }
    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    IUnknown_Release(fac);
}

/* ============================================================================
 * 6. WsdDiscoveryPublisherImpl chained SEH (snmp_net_ext.cpp)
 * ============================================================================ */
static void test_wsd_publisher(void)
{
    HMODULE m = LoadLibraryA("wsdapi.dll");
    CHECK(m != NULL, "LoadLibrary(wsdapi.dll)");
    if (!m) return;
    typedef HRESULT (WINAPI *pCreatePub_t)(void *, void **);
    pCreatePub_t pCreate = (pCreatePub_t)(void *)GetProcAddress(m, "WSDCreateDiscoveryPublisher");
    CHECK(pCreate != NULL, "GetProcAddress(WSDCreateDiscoveryPublisher)");
    if (!pCreate) { FreeLibrary(m); return; }

    SehMock ctx = { g_mock_vtbl, 1, 1, 0, 0 };
    SehMock s1  = { g_mock_vtbl, 1, 1, 0, 0 };
    SehMock s2  = { g_mock_vtbl, 1, 1, 0, 0 };
    IUnknown *pub = NULL;
    HRESULT hr = pCreate(&ctx, (void **)&pub);
    CHECK(hr == S_OK && pub != NULL, "WSDCreateDiscoveryPublisher hr=%#lx", (unsigned long)hr);
    if (pub) {
        void **vt = *(void ***)pub;
        /* IWSDiscoveryPublisher: 4=RegisterNotificationSink */
        typedef HRESULT (WINAPI *pReg_t)(void *, void *);
        CHECK(((pReg_t)vt[4])(pub, &s1) == S_OK, "WSD RegisterNotificationSink s1");
        CHECK(((pReg_t)vt[4])(pub, &s2) == S_OK, "WSD RegisterNotificationSink s2");
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(release_unk_fn, pub, &sn);
        CHECK(caught == 1 && sn.code == EXC_H55_COM2, "WsdDiscoveryPublisherImpl SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
        CHECK(s1.rel_calls == 1 && s1.refs == 1, "WSD s1 rel=%d refs=%ld", s1.rel_calls, s1.refs);
        CHECK(s2.rel_calls == 1 && s2.refs == 1, "WSD s2 rel=%d refs=%ld", s2.rel_calls, s2.refs);
        CHECK(ctx.rel_calls == 1 && ctx.refs == 1, "WSD ctx rel=%d refs=%ld", ctx.rel_calls, ctx.refs);
    }
    FreeLibrary(m);
}

/* ============================================================================
 * 7. EmulatedDMusicPort chained SEH (mm_drivers.cpp)
 * ============================================================================ */
static void test_dmusic_port(void)
{
    HMODULE m = LoadLibraryA("dmusic32.dll");
    if (!m) return;
    typedef HRESULT (WINAPI *pCreatePort_t)(void *, void *, void **);
    pCreatePort_t pCP = (pCreatePort_t)(void *)GetProcAddress(m, "CreateCDirectMusicEmulatePort");
    CHECK(pCP != NULL, "CreateCDirectMusicEmulatePort export");
    if (!pCP) { FreeLibrary(m); return; }

    DWORD dummy[16] = { sizeof(dummy) };
    IUnknown *port = NULL;
    HRESULT hr = pCP(dummy, dummy, (void **)&port);
    CHECK(hr == S_OK && port != NULL, "CreateCDirectMusicEmulatePort hr=%#lx", (unsigned long)hr);
    if (port) {
        SehMock ds  = { g_mock_vtbl, 1, 1, 0, 0 };
        SehMock dsb = { g_mock_vtbl, 1, 1, 0, 0 };
        void **vt = *(void ***)port;
        /* IDirectMusicPort: slot 18 = SetDirectSound */
        typedef HRESULT (WINAPI *pSetDS_t)(void *, void *, void *);
        hr = ((pSetDS_t)vt[18])(port, &ds, &dsb);
        CHECK(hr == S_OK, "EmulatedDMusicPort::SetDirectSound hr=%#lx", (unsigned long)hr);
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(release_unk_fn, port, &sn);
        CHECK(caught == 1 && sn.code == EXC_H55_COM2, "EmulatedDMusicPort SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
        CHECK(dsb.rel_calls == 1 && dsb.refs == 1, "EmulatedDMusicPort dsbuf rel=%d refs=%ld", dsb.rel_calls, dsb.refs);
        CHECK(ds.rel_calls == 1 && ds.refs == 1, "EmulatedDMusicPort dsound rel=%d refs=%ld", ds.rel_calls, ds.refs);
    }
    FreeLibrary(m);
}

/* ============================================================================
 * 8. AviGetFrameImpl SEH (avifil32.cpp)
 * ============================================================================ */
typedef struct {
    DWORD fccType, fccHandler, dwFlags, dwCaps;
    WORD  wPriority, wLanguage;
    DWORD dwScale, dwRate, dwStart, dwLength, dwInitialFrames;
    DWORD dwSuggestedBufferSize, dwQuality, dwSampleSize;
    RECT  rcFrame;
    DWORD dwEditCount, dwFormatChangeCount;
    WCHAR szName[64];
} MY_AVISTREAMINFOW;

static HRESULT WINAPI avi_info(void *s, MY_AVISTREAMINFOW *psi, LONG lSize)
{
    (void)s;
    if (!psi || lSize < (LONG)sizeof(*psi)) return E_INVALIDARG;
    memset(psi, 0, sizeof(*psi));
    psi->fccType = 0x73646976u; /* 'vids' */
    psi->fccHandler = 0;
    psi->dwScale = 1;
    psi->dwRate = 30;
    psi->dwLength = 1;
    psi->rcFrame.right = 16;
    psi->rcFrame.bottom = 16;
    return S_OK;
}
static HRESULT WINAPI avi_read_fmt(void *s, LONG lPos, void *lpFormat, LONG *lpcbFormat)
{
    (void)s; (void)lPos;
    BITMAPINFOHEADER bih;
    memset(&bih, 0, sizeof(bih));
    bih.biSize = sizeof(bih);
    bih.biWidth = 16;
    bih.biHeight = 16;
    bih.biPlanes = 1;
    bih.biBitCount = 24;
    bih.biCompression = BI_RGB;
    bih.biSizeImage = 16 * 16 * 3;
    if (!lpcbFormat) return E_POINTER;
    if (!lpFormat) { *lpcbFormat = sizeof(bih); return S_OK; }
    if (*lpcbFormat < (LONG)sizeof(bih)) return E_OUTOFMEMORY;
    memcpy(lpFormat, &bih, sizeof(bih));
    *lpcbFormat = sizeof(bih);
    return S_OK;
}
static void *g_avi_vtbl[16] = {
    (void *)sm_qi, (void *)sm_add, (void *)sm_rel,
    (void *)sm_stub_ok, (void *)avi_info, (void *)sm_stub_ok, (void *)avi_read_fmt,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok,
    (void *)sm_stub_ok
};

typedef HRESULT (WINAPI *pAVIStreamGetFrameClose_t)(void *);
struct avi_close_ctx { pAVIStreamGetFrameClose_t fn; void *gf; };
static void avi_close_fn(void *arg)
{
    struct avi_close_ctx *c = (struct avi_close_ctx *)arg;
    c->fn(c->gf);
}

static void test_avifil32_getframe(void)
{
    HMODULE m = LoadLibraryA("avifil32.dll");
    CHECK(m != NULL, "LoadLibrary(avifil32.dll)");
    if (!m) return;
    typedef void *(WINAPI *pOpen_t)(void *, void *);
    pOpen_t pOpen = (pOpen_t)(void *)GetProcAddress(m, "AVIStreamGetFrameOpen");
    pAVIStreamGetFrameClose_t pClose = (pAVIStreamGetFrameClose_t)(void *)GetProcAddress(m, "AVIStreamGetFrameClose");
    CHECK(pOpen && pClose, "AVIStreamGetFrameOpen/Close exports");
    if (pOpen && pClose) {
        SehMock avistm = { g_avi_vtbl, 1, 1, 0, 0 };
        void *gf = pOpen(&avistm, NULL);
        CHECK(gf != NULL, "AVIStreamGetFrameOpen returned non-NULL");
        if (gf) {
            struct avi_close_ctx ctx = { pClose, gf };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(avi_close_fn, &ctx, &sn);
            CHECK(caught == 1 && sn.code == EXC_H55_COM2, "AviGetFrameImpl SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
            CHECK(avistm.rel_calls == 1 && avistm.refs == 1, "AviGetFrameImpl mock rel=%d refs=%ld", avistm.rel_calls, avistm.refs);
        }
    }
    FreeLibrary(m);
}

/* ============================================================================
 * 9. MediaSourceExtension + SourceBuffer chained SEH (mf_dxva_ifaces.cpp)
 * ============================================================================ */
static const GUID MY_CLSID_MFMediaEngineClassFactory = { 0xb44392da, 0x499b, 0x446b, { 0xa4,0xcb,0x00,0x5f,0xea,0xd0,0xe6,0xd5 } };
static const GUID MY_IID_IMFMediaEngineClassFactoryEx = { 0xc56156c6, 0xea5b, 0x48a5, { 0x9d,0xf8,0xfb,0xe0,0x35,0xd0,0x92,0x9e } };
static const GUID MY_MF_MSE_CALLBACK = { 0xc60381b8, 0x83a4, 0x41f8, { 0xa3,0xd0,0xde,0x05,0x07,0x68,0x49,0xa9 } };

static void test_mse_destroy(void)
{
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    HMODULE mfme = LoadLibraryA("mfmediaengine.dll");
    if (!mfplat || !mfme) return;

    typedef HRESULT (WINAPI *pMFCreateAttributes_t)(void **, UINT32);
    typedef HRESULT (WINAPI *pDGCO_t)(REFCLSID, REFIID, void **);
    pMFCreateAttributes_t pCreateAttrs = (pMFCreateAttributes_t)(void *)GetProcAddress(mfplat, "MFCreateAttributes");
    pDGCO_t pDGCO = (pDGCO_t)(void *)GetProcAddress(mfme, "DllGetClassObject");
    if (!pCreateAttrs || !pDGCO) return;

    IClassFactory *cf = NULL;
    if (pDGCO(&MY_CLSID_MFMediaEngineClassFactory, &IID_IClassFactory, (void **)&cf) != S_OK || !cf) return;
    IUnknown *fac = NULL;
    if (IClassFactory_CreateInstance(cf, NULL, &MY_IID_IMFMediaEngineClassFactoryEx, (void **)&fac) == S_OK && fac) {
        IUnknown *attrs = NULL;
        if (pCreateAttrs((void **)&attrs, 2) == S_OK && attrs) {
            SehMock mse_cb = { g_mock_vtbl, 1, 0, 0, 0 };
            SehMock sb_cb  = { g_mock_vtbl, 1, 1, 0, 0 };
            void **avt = *(void ***)attrs;
            /* IMFAttributes slot 27 = SetUnknown(REFGUID, IUnknown*) */
            typedef HRESULT (WINAPI *pSetUnk_t)(void *, REFGUID, void *);
            HRESULT hr = ((pSetUnk_t)avt[27])(attrs, &MY_MF_MSE_CALLBACK, &mse_cb);
            CHECK(hr == S_OK, "IMFAttributes::SetUnknown(MF_MSE_CALLBACK) hr=%#lx", (unsigned long)hr);

            void **fvt = *(void ***)fac;
            typedef HRESULT (WINAPI *pCreateMSE_t)(void *, DWORD, void *, void **);
            IUnknown *mse = NULL;
            hr = ((pCreateMSE_t)fvt[6])(fac, 0, attrs, (void **)&mse);
            CHECK(hr == S_OK && mse != NULL, "CreateMediaSourceExtension hr=%#lx", (unsigned long)hr);
            /* Drop attrs first (mse holds its own ref to mse_cb) */
            IUnknown_Release(attrs);
            mse_cb.raise_on_rel = 1;
            mse_cb.rel_calls = 0;

            if (mse) {
                void **mvt = *(void ***)mse;
                /* IMFMediaSourceExtension: 3 GetSourceBuffers, 4 GetActiveSourceBuffers, 5 GetReadyState, 6 GetDuration, 7 SetDuration, 8 AddSourceBuffer */
                typedef HRESULT (WINAPI *pAddSB_t)(void *, BSTR, void *, void **);
                BSTR mime = SysAllocString(L"video/mp4");
                IUnknown *sb = NULL;
                hr = ((pAddSB_t)mvt[8])(mse, mime, &sb_cb, (void **)&sb);
                SysFreeString(mime);
                CHECK(hr == S_OK && sb != NULL, "MSE::AddSourceBuffer hr=%#lx", (unsigned long)hr);
                if (sb) IUnknown_Release(sb); /* mse still holds last ref to sb */

                struct seh_node sn = { 0, 0 };
                int caught = seh_call(release_unk_fn, mse, &sn);
                CHECK(caught == 1 && sn.code == EXC_H55_COM2, "MediaSourceExtension chained SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
                CHECK(sb_cb.rel_calls == 1 && sb_cb.refs == 1, "MSE SourceBuffer notify rel=%d refs=%ld", sb_cb.rel_calls, sb_cb.refs);
                CHECK(mse_cb.rel_calls == 1 && mse_cb.refs == 1, "MSE notify rel=%d refs=%ld", mse_cb.rel_calls, mse_cb.refs);
            }
        }
        IUnknown_Release(fac);
    }
    IClassFactory_Release(cf);
}

/* ============================================================================
 * 10. msctf.cpp (ContextImpl + DocumentMgrImpl + InputProcessorProfilesImpl)
 * ============================================================================ */
static const GUID MY_IID_ITfSource = { 0x4ea48a35, 0x60ae, 0x446f, { 0x8f,0xd6,0xe6,0xa8,0xd8,0x24,0x59,0xf7 } };
static const GUID MY_IID_ITfTextEditSink = { 0x8127d409, 0xccd3, 0x4683, { 0x96,0x7a,0xb4,0x3d,0x5b,0x48,0x2b,0xf7 } };

static void test_msctf_destroy(void)
{
    HMODULE m = LoadLibraryA("msctf.dll");
    CHECK(m != NULL, "LoadLibrary(msctf.dll)");
    if (!m) return;
    typedef HRESULT (WINAPI *pTFCreateTM_t)(void **);
    pTFCreateTM_t pTM = (pTFCreateTM_t)(void *)GetProcAddress(m, "TF_CreateThreadMgr");
    CHECK(pTM != NULL, "GetProcAddress(TF_CreateThreadMgr)");
    if (!pTM) { FreeLibrary(m); return; }

    IUnknown *tm = NULL;
    HRESULT hr = pTM((void **)&tm);
    CHECK(hr == S_OK && tm != NULL, "TF_CreateThreadMgr hr=%#lx", (unsigned long)hr);
    if (tm) {
        void **tmvt = *(void ***)tm;
        /* ITfThreadMgr: 3 Activate, 4 Deactivate, 5 CreateDocumentMgr */
        typedef HRESULT (WINAPI *pActivate_t)(void *, DWORD *);
        typedef HRESULT (WINAPI *pDeactivate_t)(void *);
        typedef HRESULT (WINAPI *pCreateDM_t)(void *, void **);
        DWORD tid = 0;
        hr = ((pActivate_t)tmvt[3])(tm, &tid);
        CHECK(hr == S_OK, "ITfThreadMgr::Activate hr=%#lx", (unsigned long)hr);

        IUnknown *dm = NULL;
        hr = ((pCreateDM_t)tmvt[5])(tm, (void **)&dm);
        CHECK(hr == S_OK && dm != NULL, "ITfThreadMgr::CreateDocumentMgr hr=%#lx", (unsigned long)hr);
        if (dm) {
            void **dmvt = *(void ***)dm;
            /* ITfDocumentMgr: 3 CreateContext(tid, flags, punk, **pic, *pec) */
            typedef HRESULT (WINAPI *pCreateCtx_t)(void *, DWORD, DWORD, void *, void **, DWORD *);
            SehMock acp = { g_mock_vtbl, 1, 1, 0, 0 };
            IUnknown *ctx = NULL;
            DWORD ec = 0;
            hr = ((pCreateCtx_t)dmvt[3])(dm, tid, 0, &acp, (void **)&ctx, &ec);
            CHECK(hr == S_OK && ctx != NULL, "ITfDocumentMgr::CreateContext hr=%#lx", (unsigned long)hr);
            if (ctx) {
                IUnknown *src = NULL;
                SehMock sk1 = { g_mock_vtbl, 1, 1, 0, 0 };
                SehMock sk2 = { g_mock_vtbl, 1, 1, 0, 0 };
                if (IUnknown_QueryInterface(ctx, &MY_IID_ITfSource, (void **)&src) == S_OK && src) {
                    void **svt = *(void ***)src;
                    typedef HRESULT (WINAPI *pAdv_t)(void *, REFIID, void *, DWORD *);
                    DWORD ck1 = 0, ck2 = 0;
                    CHECK(((pAdv_t)svt[3])(src, &MY_IID_ITfTextEditSink, &sk1, &ck1) == S_OK, "Context AdviseSink sk1");
                    CHECK(((pAdv_t)svt[3])(src, &MY_IID_ITfTextEditSink, &sk2, &ck2) == S_OK, "Context AdviseSink sk2");
                    IUnknown_Release(src);
                }
                struct seh_node sn = { 0, 0 };
                int caught = seh_call(release_unk_fn, ctx, &sn);
                CHECK(caught == 1 && sn.code == EXC_H55_COM2, "ContextImpl chained SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
                CHECK(sk1.rel_calls == 1 && sk1.refs == 1, "ContextImpl sk1 rel=%d refs=%ld", sk1.rel_calls, sk1.refs);
                CHECK(sk2.rel_calls == 1 && sk2.refs == 1, "ContextImpl sk2 rel=%d refs=%ld", sk2.rel_calls, sk2.refs);
                CHECK(acp.rel_calls >= 1 && acp.refs == 1, "ContextImpl acp rel=%d refs=%ld", acp.rel_calls, acp.refs);
            }
            IUnknown_Release(dm);
        }
        ((pDeactivate_t)tmvt[4])(tm);
        IUnknown_Release(tm);
    }
    FreeLibrary(m);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_monikers();
    test_wic_stream();
    test_comdlg_save_dialog();
    test_lockbytes_backing();
    test_opcservices();
    test_wsd_publisher();
    test_dmusic_port();
    test_avifil32_getframe();
    test_mse_destroy();
    test_msctf_destroy();

    CoUninitialize();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H55_P1_COM2_TAIL_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H55_P1_COM2_TAIL_1440 OK\n");
    return 0;
}
