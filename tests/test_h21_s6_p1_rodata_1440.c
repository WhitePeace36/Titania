/*
 * Bug Hunt 21 Slice 6 P1 (.rodata GUID staging, SEH unwind zero-leak, cmd_exe nothrow):
 *   - H21-S6-17 (src/mfbuffer.cpp): D3D12 CreateCommittedResource IID stack staging
 *   - H21-S6-18 (src/shcore_ext.cpp): 10 WinRT COM QueryInterface IID stack stagings
 *   - H21-S6-19 (src/hnetcfg.cpp): INetFwRule2/3 QueryInterface IID stack stagings
 *   - H21-S6-20 (src/upnp.cpp): IUPnPDeviceFinderCallback QueryInterface IID stack staging
 *   - H21-S6-21 (src/dplay.cpp): DirectPlayEnumerateA/W, EnumAddressTypes, EnumConnections GUID stack stagings
 *   - H21-S6-22 (src/mfsource.cpp): SourceResolver::begin/end SEH-unwind zero-leak
 *   - H21-S6-23 (src/mfsession.cpp): bind_sink CallRefs & stale-out safety
 *   - H21-S6-25 (src/cmd_exe.cpp): cmd.exe compound parser sanity (new (std::nothrow))
 *   - H21-S6-30 (src/dbghelp.cpp): SymEnumSymbols & FindDebugInfoFileEx SEH-unwind zero-leak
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

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define TEST_SEH_CODE 0xE0211440u

static int ptr_on_current_stack(const void *p)
{
    volatile char anchor = 0;
    uintptr_t a = (uintptr_t)&anchor;
    uintptr_t x = (uintptr_t)p;
    uintptr_t diff = (x > a) ? (x - a) : (a - x);
    return diff < (1u << 20);
}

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

/* ---- Shared GUIDs ---- */
static const GUID G_GUID_NULL = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };
static const GUID G_IID_IUnknown =
    { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IID_IStream =
    { 0x0000000c, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IID_IMFVideoSampleAllocatorEx =
    { 0x545b3a48, 0x3283, 0x4f62, { 0x86,0x6f,0xa6,0x2d,0x8f,0x59,0x8f,0x9f } };
static const GUID G_IID_IMFDXGIDeviceManager =
    { 0xeb533d5d, 0x2db6, 0x40f8, { 0x97,0xa9,0x49,0x46,0x92,0x01,0x4f,0x07 } };
static const GUID G_IID_ID3D12Device =
    { 0x189819f1, 0x1db6, 0x4b57, { 0xbe,0x54,0x18,0x21,0x33,0x9b,0x85,0xf7 } };
static const GUID G_IID_ID3D12Resource =
    { 0x696442be, 0xa72e, 0x4059, { 0xbc,0x79,0x5b,0x5c,0x98,0x04,0x0f,0xad } };
static const GUID G_MF_MT_MAJOR_TYPE =
    { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f } };
static const GUID G_MF_MT_SUBTYPE =
    { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7,0x4b,0xcb,0x29,0xd7,0x2c,0x35,0xe5 } };
static const GUID G_MF_MT_FRAME_SIZE =
    { 0x1652c33d, 0xd6b2, 0x4012, { 0xb8,0x34,0x72,0x03,0x08,0x49,0xa3,0x7d } };
static const GUID G_MF_MT_D3D_RESOURCE_VERSION =
    { 0x174f1e85, 0xfe26, 0x453d, { 0xb5,0x2e,0x5b,0xdd,0x4e,0x55,0xb9,0x44 } };
static const GUID G_MFMediaType_Video =
    { 0x73646976, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID G_MFVideoFormat_RGB32 =
    { 0x00000016, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID G_IID_IBufferByteAccess =
    { 0x905a0fef, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID G_IID_IInputStream =
    { 0x905a0fe2, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID G_IID_IOutputStream =
    { 0x905a0fe6, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID G_IID_IRandomAccessStream =
    { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID G_IID_IAsyncInfo =
    { 0x00000036, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_CLSID_NetFwPolicy2 =
    { 0xe2b3c97f, 0x6ae1, 0x41ac, { 0x81,0x7a,0xf6,0xf9,0x21,0x66,0xd7,0xdd } };
static const GUID G_IID_INetFwPolicy2 =
    { 0x98325047, 0xc671, 0x4174, { 0x8d,0x81,0xde,0xfc,0xd3,0xf0,0x31,0x86 } };
static const GUID G_IID_INetFwRule2 =
    { 0x9c27c8da, 0x189b, 0x4dde, { 0x89,0xf7,0x8b,0x39,0xa3,0x16,0x78,0x2c } };
static const GUID G_IID_INetFwRule3 =
    { 0xb21563ff, 0xd696, 0x4222, { 0xab,0x46,0x4e,0x89,0xb7,0x3a,0xb3,0x4a } };
static const GUID G_CLSID_UPnPDeviceFinder =
    { 0xe2085f28, 0xfeb7, 0x404a, { 0xb8,0xe7,0xe6,0x59,0xbd,0xea,0xaa,0x02 } };
static const GUID G_IID_IUPnPDeviceFinder =
    { 0xadda3d55, 0x6f72, 0x4319, { 0xbf,0xf9,0x18,0x60,0x0a,0x53,0x9b,0x10 } };
static const GUID G_IID_IUPnPDeviceFinderCallback =
    { 0x415a984a, 0x88b3, 0x49f3, { 0x92,0xaf,0x05,0x08,0xbe,0xdf,0x0d,0x6c } };
static const GUID G_IID_IDirectPlay4 =
    { 0x0ab1c530, 0x4745, 0x11d1, { 0xa7,0xa1,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID G_DPSPGUID_TCPIP =
    { 0x36e95ee0, 0x8577, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0x53,0x4e,0x82 } };
static const GUID G_DPAID_INet =
    { 0xc4a54da0, 0xe0af, 0x11cf, { 0x9c,0x4e,0x00,0xa0,0xc9,0x05,0x42,0x5e } };
static const GUID G_IID_IMFActivate =
    { 0x7fee9e9a, 0x4a89, 0x47a6, { 0x89,0x9c,0xb6,0xa5,0x3a,0x70,0xfb,0x67 } };
static const GUID G_IID_IMFMediaSink =
    { 0x6ef2a660, 0x47c0, 0x4666, { 0xb1,0x3d,0xcb,0xb7,0x17,0xf2,0xfa,0x2c } };

static int guid_eq(const GUID *a, const GUID *b)
{
    return a && b && memcmp(a, b, sizeof(GUID)) == 0;
}

/* ==================================================================
 * 1. H21-S6-17: src/mfbuffer.cpp (D3D12 CreateCommittedResource IID)
 * ================================================================== */
typedef struct {
    void **vtbl;
    LONG refs;
    int ccr_calls;
    int ccr_on_stack;
    int ccr_guid_ok;
} MockD3D12Dev;

static HRESULT WINAPI d12_qi(void *self, const GUID *riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    *out = self;
    InterlockedIncrement(&((MockD3D12Dev *)self)->refs);
    return S_OK;
}
static ULONG WINAPI d12_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD3D12Dev *)self)->refs); }
static ULONG WINAPI d12_rel(void *self) { return (ULONG)InterlockedDecrement(&((MockD3D12Dev *)self)->refs); }
static HRESULT WINAPI d12_dummy(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI d12_ccr(void *self, const void *hp, UINT hflags, const void *rd,
                              UINT state, const void *clear, const GUID *riid, void **ppv)
{
    MockD3D12Dev *d = (MockD3D12Dev *)self;
    (void)hp; (void)hflags; (void)rd; (void)state; (void)clear;
    d->ccr_calls++;
    if (riid && guid_eq(riid, &G_IID_ID3D12Resource)) d->ccr_guid_ok = 1;
    if (riid && ptr_on_current_stack(riid)) d->ccr_on_stack = 1;
    if (ppv) *ppv = NULL;
    return E_FAIL;
}

typedef struct {
    void **vtbl;
    LONG refs;
    MockD3D12Dev *dev;
} MockDxgiDM;

static HRESULT WINAPI dm_qi(void *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(riid, &G_IID_IMFDXGIDeviceManager) || guid_eq(riid, &G_IID_IUnknown)) {
        *out = self;
        InterlockedIncrement(&((MockDxgiDM *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dm_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockDxgiDM *)self)->refs); }
static ULONG WINAPI dm_rel(void *self) { return (ULONG)InterlockedDecrement(&((MockDxgiDM *)self)->refs); }
static HRESULT WINAPI dm_close(void *self, HANDLE h) { (void)self; (void)h; return S_OK; }
static HRESULT WINAPI dm_gvs(void *self, HANDLE h, const GUID *riid, void **out) { (void)self; (void)h; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI dm_lock(void *self, HANDLE h, const GUID *riid, void **out, BOOL block)
{
    MockDxgiDM *m = (MockDxgiDM *)self;
    (void)h; (void)block;
    if (guid_eq(riid, &G_IID_ID3D12Device) && out) {
        *out = m->dev;
        InterlockedIncrement(&m->dev->refs);
        return S_OK;
    }
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI dm_open(void *self, HANDLE *h) { (void)self; *h = (HANDLE)(uintptr_t)0x1234; return S_OK; }
static HRESULT WINAPI dm_reset(void *self, void *dev, UINT tok) { (void)self; (void)dev; (void)tok; return S_OK; }
static HRESULT WINAPI dm_test(void *self, HANDLE h) { (void)self; (void)h; return S_OK; }
static HRESULT WINAPI dm_unlock(void *self, HANDLE h, BOOL save) { (void)self; (void)h; (void)save; return S_OK; }

typedef struct {
    void **vtbl;
    LONG refs;
} MockD12MT;

static HRESULT WINAPI mt_qi(void *self, const GUID *riid, void **out) { (void)riid; *out = self; InterlockedIncrement(&((MockD12MT *)self)->refs); return S_OK; }
static ULONG WINAPI mt_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD12MT *)self)->refs); }
static ULONG WINAPI mt_rel(void *self) { return (ULONG)InterlockedDecrement(&((MockD12MT *)self)->refs); }
static HRESULT WINAPI mt_stub(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI mt_get_u32(void *self, const GUID *k, UINT32 *v)
{
    (void)self;
    if (guid_eq(k, &G_MF_MT_D3D_RESOURCE_VERSION)) { *v = 1; return S_OK; }
    return (HRESULT)0xC00D36E6;
}
static HRESULT WINAPI mt_get_u64(void *self, const GUID *k, UINT64 *v)
{
    (void)self;
    if (guid_eq(k, &G_MF_MT_FRAME_SIZE)) { *v = ((UINT64)64 << 32) | 64u; return S_OK; }
    return (HRESULT)0xC00D36E6;
}
static HRESULT WINAPI mt_get_guid(void *self, const GUID *k, GUID *v)
{
    (void)self;
    if (guid_eq(k, &G_MF_MT_MAJOR_TYPE)) { *v = G_MFMediaType_Video; return S_OK; }
    if (guid_eq(k, &G_MF_MT_SUBTYPE)) { *v = G_MFVideoFormat_RGB32; return S_OK; }
    return (HRESULT)0xC00D36E6;
}
static HRESULT WINAPI mt_get_major(void *self, GUID *v) { (void)self; *v = G_MFMediaType_Video; return S_OK; }

static void test_h21_s6_17_mfbuffer(HMODULE hmfplat)
{
    typedef HRESULT (WINAPI *fn_create_vsa)(const GUID *, void **);
    fn_create_vsa pCreate = (fn_create_vsa)GetProcAddress(hmfplat, "MFCreateVideoSampleAllocatorEx");
    CHECK(pCreate != NULL, "H21-S6-17 MFCreateVideoSampleAllocatorEx export");
    if (!pCreate) return;

    void *vsa = NULL;
    HRESULT hr = pCreate(&G_IID_IMFVideoSampleAllocatorEx, &vsa);
    CHECK(hr == S_OK && vsa != NULL, "H21-S6-17 create VSAEx hr=0x%08lx", (unsigned long)hr);
    if (!vsa) return;

    void *d12_vtbl[32];
    for (int i = 0; i < 32; i++) d12_vtbl[i] = (void *)d12_dummy;
    d12_vtbl[0] = (void *)d12_qi;
    d12_vtbl[1] = (void *)d12_addref;
    d12_vtbl[2] = (void *)d12_rel;
    d12_vtbl[27] = (void *)d12_ccr;
    MockD3D12Dev dev = { d12_vtbl, 1, 0, 0, 0 };

    void *dm_vtbl[10] = {
        (void *)dm_qi, (void *)dm_addref, (void *)dm_rel,
        (void *)dm_close, (void *)dm_gvs, (void *)dm_lock,
        (void *)dm_open, (void *)dm_reset, (void *)dm_test, (void *)dm_unlock
    };
    MockDxgiDM dm = { dm_vtbl, 1, &dev };

    void *mt_vtbl[40];
    for (int i = 0; i < 40; i++) mt_vtbl[i] = (void *)mt_stub;
    mt_vtbl[0] = (void *)mt_qi;
    mt_vtbl[1] = (void *)mt_addref;
    mt_vtbl[2] = (void *)mt_rel;
    mt_vtbl[7] = (void *)mt_get_u32;
    mt_vtbl[8] = (void *)mt_get_u64;
    mt_vtbl[10] = (void *)mt_get_guid;
    mt_vtbl[33] = (void *)mt_get_major;
    MockD12MT mt = { mt_vtbl, 1 };

    void **vt = *(void ***)vsa;
    typedef HRESULT (WINAPI *fn_set_dm)(void *, void *);
    typedef HRESULT (WINAPI *fn_init_ex)(void *, DWORD, DWORD, void *, void *);
    hr = ((fn_set_dm)vt[3])(vsa, &dm);
    CHECK(hr == S_OK, "H21-S6-17 SetDirectXManager hr=0x%08lx", (unsigned long)hr);
    hr = ((fn_init_ex)vt[7])(vsa, 1, 2, NULL, &mt);
    CHECK(dev.ccr_calls == 1 && dev.ccr_guid_ok, "H21-S6-17 CreateCommittedResource called (calls=%d guid_ok=%d hr=0x%08lx)",
          dev.ccr_calls, dev.ccr_guid_ok, (unsigned long)hr);
    CHECK(dev.ccr_on_stack == 1, "H21-S6-17 CreateCommittedResource IID_ID3D12Resource must be on guest stack");
    ((ULONG (WINAPI *)(void *))vt[2])(vsa);
}

/* ==================================================================
 * 2. H21-S6-18: src/shcore_ext.cpp (10 WinRT QI stack stagings)
 * ================================================================== */
typedef struct {
    void **vtbl;
    LONG refs;
    BYTE data[16];
    ULONG len;
    ULONG pos;
} MockMemStream;

static HRESULT WINAPI ms_qi(void *s, const GUID *r, void **o) { (void)r; *o = s; InterlockedIncrement(&((MockMemStream *)s)->refs); return S_OK; }
static ULONG WINAPI ms_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockMemStream *)s)->refs); }
static ULONG WINAPI ms_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockMemStream *)s)->refs); }
static HRESULT WINAPI ms_read(void *s, void *pv, ULONG cb, ULONG *got)
{
    MockMemStream *m = (MockMemStream *)s;
    ULONG avail = m->pos < m->len ? m->len - m->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(pv, m->data + m->pos, n);
    m->pos += n;
    if (got) *got = n;
    return S_OK;
}
static HRESULT WINAPI ms_write(void *s, const void *pv, ULONG cb, ULONG *wr)
{
    MockMemStream *m = (MockMemStream *)s;
    ULONG space = m->pos < sizeof(m->data) ? (ULONG)sizeof(m->data) - m->pos : 0;
    ULONG n = cb < space ? cb : space;
    if (n) memcpy(m->data + m->pos, pv, n);
    m->pos += n;
    if (m->pos > m->len) m->len = m->pos;
    if (wr) *wr = n;
    return S_OK;
}
static HRESULT WINAPI ms_seek(void *s, LARGE_INTEGER move, DWORD org, ULARGE_INTEGER *npos)
{
    MockMemStream *m = (MockMemStream *)s;
    INT64 p = (org == 0) ? move.QuadPart : (org == 1 ? (INT64)m->pos + move.QuadPart : (INT64)m->len + move.QuadPart);
    if (p < 0) p = 0;
    m->pos = (ULONG)p;
    if (npos) npos->QuadPart = m->pos;
    return S_OK;
}
static HRESULT WINAPI ms_setsize(void *s, ULARGE_INTEGER sz) { MockMemStream *m = (MockMemStream *)s; m->len = (ULONG)sz.QuadPart; return S_OK; }
static HRESULT WINAPI ms_copyto(void *s, void *dst, ULARGE_INTEGER cb, ULARGE_INTEGER *rd, ULARGE_INTEGER *wr) { (void)s; (void)dst; (void)cb; (void)rd; (void)wr; return E_NOTIMPL; }
static HRESULT WINAPI ms_commit(void *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI ms_revert(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ms_lock(void *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ms_unlock(void *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ms_stat(void *s, STATSTG *st, DWORD f)
{
    MockMemStream *m = (MockMemStream *)s;
    (void)f;
    memset(st, 0, sizeof(*st));
    st->cbSize.QuadPart = m->len;
    return S_OK;
}
static HRESULT WINAPI ms_clone(void *s, void **out) { *out = s; InterlockedIncrement(&((MockMemStream *)s)->refs); return S_OK; }

typedef struct {
    void **vtbl;
    void **ba_vtbl;
    LONG refs;
    BYTE bytes[16];
    uint32_t cap;
    uint32_t len;
    int qi_ba_calls;
    int qi_ba_on_stack;
} MockWinRtBuf;

static HRESULT WINAPI mb_qi(void *s, const GUID *riid, void **out)
{
    MockWinRtBuf *b = (MockWinRtBuf *)s;
    if (guid_eq(riid, &G_IID_IBufferByteAccess)) {
        b->qi_ba_calls++;
        if (ptr_on_current_stack(riid)) b->qi_ba_on_stack++;
        *out = &b->ba_vtbl;
        InterlockedIncrement(&b->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mb_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockWinRtBuf *)s)->refs); }
static ULONG WINAPI mb_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockWinRtBuf *)s)->refs); }
static HRESULT WINAPI mb_insp_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mb_get_cap(void *s, uint32_t *v) { *v = ((MockWinRtBuf *)s)->cap; return S_OK; }
static HRESULT WINAPI mb_get_len(void *s, uint32_t *v) { *v = ((MockWinRtBuf *)s)->len; return S_OK; }
static HRESULT WINAPI mb_put_len(void *s, uint32_t v) { ((MockWinRtBuf *)s)->len = v; return S_OK; }

static MockWinRtBuf *buf_from_ba(void *ba) { return (MockWinRtBuf *)((char *)ba - offsetof(MockWinRtBuf, ba_vtbl)); }
static HRESULT WINAPI ba_qi(void *s, const GUID *riid, void **out) { return mb_qi(buf_from_ba(s), riid, out); }
static ULONG WINAPI ba_addref(void *s) { return mb_addref(buf_from_ba(s)); }
static ULONG WINAPI ba_rel(void *s) { return mb_rel(buf_from_ba(s)); }
static HRESULT WINAPI ba_buffer(void *s, BYTE **out) { *out = buf_from_ba(s)->bytes; return S_OK; }

typedef struct {
    void **vtbl;
    void **ai_vtbl;
    LONG refs;
    MockWinRtBuf *res_buf;
    int qi_ai_calls;
    int qi_ai_on_stack;
} MockAsyncOp;

static HRESULT WINAPI op_qi(void *s, const GUID *riid, void **out)
{
    MockAsyncOp *o = (MockAsyncOp *)s;
    if (guid_eq(riid, &G_IID_IAsyncInfo)) {
        o->qi_ai_calls++;
        if (ptr_on_current_stack(riid)) o->qi_ai_on_stack++;
        *out = &o->ai_vtbl;
        InterlockedIncrement(&o->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI op_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockAsyncOp *)s)->refs); }
static ULONG WINAPI op_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockAsyncOp *)s)->refs); }
static HRESULT WINAPI op_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI op_get_results_buf(void *s, void **res)
{
    MockAsyncOp *o = (MockAsyncOp *)s;
    *res = o->res_buf;
    InterlockedIncrement(&o->res_buf->refs);
    return S_OK;
}
static MockAsyncOp *op_from_ai(void *ai) { return (MockAsyncOp *)((char *)ai - offsetof(MockAsyncOp, ai_vtbl)); }
static HRESULT WINAPI ai_qi(void *s, const GUID *riid, void **out) { return op_qi(op_from_ai(s), riid, out); }
static ULONG WINAPI ai_addref(void *s) { return op_addref(op_from_ai(s)); }
static ULONG WINAPI ai_rel(void *s) { return op_rel(op_from_ai(s)); }
static HRESULT WINAPI ai_get_status(void *s, int *st) { (void)s; *st = 1 /* Completed */; return S_OK; }
static HRESULT WINAPI ai_get_err(void *s, HRESULT *e) { (void)s; *e = S_OK; return S_OK; }

typedef struct {
    void **vtbl;
    void **in_vtbl;
    LONG refs;
    MockAsyncOp *read_op;
    int qi_ras_calls, qi_ras_on_stack;
    int qi_in_calls, qi_in_on_stack;
    int qi_out_calls, qi_out_on_stack;
} MockGuestRas;

static HRESULT WINAPI gr_qi(void *s, const GUID *riid, void **out)
{
    MockGuestRas *g = (MockGuestRas *)s;
    if (guid_eq(riid, &G_IID_IRandomAccessStream)) {
        g->qi_ras_calls++;
        if (ptr_on_current_stack(riid)) g->qi_ras_on_stack++;
        *out = g;
        InterlockedIncrement(&g->refs);
        return S_OK;
    }
    if (guid_eq(riid, &G_IID_IInputStream)) {
        g->qi_in_calls++;
        if (ptr_on_current_stack(riid)) g->qi_in_on_stack++;
        *out = &g->in_vtbl;
        InterlockedIncrement(&g->refs);
        return S_OK;
    }
    if (guid_eq(riid, &G_IID_IOutputStream)) {
        g->qi_out_calls++;
        if (ptr_on_current_stack(riid)) g->qi_out_on_stack++;
        *out = NULL;
        return E_NOINTERFACE;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gr_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockGuestRas *)s)->refs); }
static ULONG WINAPI gr_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockGuestRas *)s)->refs); }
static HRESULT WINAPI gr_stub(void *s) { (void)s; return E_NOTIMPL; }
static MockGuestRas *gr_from_in(void *p) { return (MockGuestRas *)((char *)p - offsetof(MockGuestRas, in_vtbl)); }
static HRESULT WINAPI grin_qi(void *s, const GUID *riid, void **out) { return gr_qi(gr_from_in(s), riid, out); }
static ULONG WINAPI grin_addref(void *s) { return gr_addref(gr_from_in(s)); }
static ULONG WINAPI grin_rel(void *s) { return gr_rel(gr_from_in(s)); }
static HRESULT WINAPI grin_read_async(void *s, void *buf, uint32_t count, uint32_t opt, void **op)
{
    MockGuestRas *g = gr_from_in(s);
    (void)buf; (void)count; (void)opt;
    *op = g->read_op;
    InterlockedIncrement(&g->read_op->refs);
    return S_OK;
}

static void test_h21_s6_18_shcore(void)
{
    HMODULE hsh = LoadLibraryA("shcore.dll");
    CHECK(hsh != NULL, "H21-S6-18 load shcore.dll");
    if (!hsh) return;
    typedef HRESULT (WINAPI *fn_ras_over_stm)(void *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_stm_over_ras)(void *, const GUID *, void **);
    fn_ras_over_stm pRasOverStm = (fn_ras_over_stm)GetProcAddress(hsh, "CreateRandomAccessStreamOverStream");
    fn_stm_over_ras pStmOverRas = (fn_stm_over_ras)GetProcAddress(hsh, "CreateStreamOverRandomAccessStream");
    CHECK(pRasOverStm && pStmOverRas, "H21-S6-18 shcore exports");
    if (!pRasOverStm || !pStmOverRas) return;

    void *ms_vtbl[14] = {
        (void *)ms_qi, (void *)ms_addref, (void *)ms_rel,
        (void *)ms_read, (void *)ms_write, (void *)ms_seek, (void *)ms_setsize,
        (void *)ms_copyto, (void *)ms_commit, (void *)ms_revert, (void *)ms_lock,
        (void *)ms_unlock, (void *)ms_stat, (void *)ms_clone
    };
    MockMemStream mstm = { ms_vtbl, 1, "ABCD1234", 8, 0 };

    void *mb_vtbl[9] = {
        (void *)mb_qi, (void *)mb_addref, (void *)mb_rel,
        (void *)mb_insp_stub, (void *)mb_insp_stub, (void *)mb_insp_stub,
        (void *)mb_get_cap, (void *)mb_get_len, (void *)mb_put_len
    };
    void *ba_vtbl[4] = { (void *)ba_qi, (void *)ba_addref, (void *)ba_rel, (void *)ba_buffer };
    MockWinRtBuf buf = { mb_vtbl, ba_vtbl, 1, "WXYZ", 16, 4, 0, 0 };

    /* Sites L881, L1020, L1497, L1551 */
    void *ras = NULL;
    HRESULT hr = pRasOverStm(&mstm, 0, &G_IID_IRandomAccessStream, &ras);
    CHECK(hr == S_OK && ras != NULL, "H21-S6-18 CreateRandomAccessStreamOverStream hr=0x%08lx", (unsigned long)hr);
    if (ras) {
        void **rvt = *(void ***)ras;
        typedef HRESULT (WINAPI *fn_qi)(void *, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_get_in)(void *, uint64_t, void **);
        typedef HRESULT (WINAPI *fn_get_out)(void *, uint64_t, void **);
        typedef HRESULT (WINAPI *fn_read_async)(void *, void *, uint32_t, uint32_t, void **);
        typedef HRESULT (WINAPI *fn_write_async)(void *, void *, void **);

        void *inp = NULL, *outp = NULL, *op = NULL;
        if (((fn_qi)rvt[0])(ras, &G_IID_IInputStream, &inp) == S_OK && inp) {
            void **ivt = *(void ***)inp;
            ((fn_read_async)ivt[6])(inp, &buf, 4, 0, &op); /* L1497 */
            if (op) { ((ULONG (WINAPI *)(void *))(*(void ***)op)[2])(op); op = NULL; }
            ((ULONG (WINAPI *)(void *))ivt[2])(inp);
        }
        buf.len = 4;
        if (((fn_qi)rvt[0])(ras, &G_IID_IOutputStream, &outp) == S_OK && outp) {
            void **ovt = *(void ***)outp;
            ((fn_write_async)ovt[6])(outp, &buf, &op); /* L1551 */
            if (op) { ((ULONG (WINAPI *)(void *))(*(void ***)op)[2])(op); op = NULL; }
            ((ULONG (WINAPI *)(void *))ovt[2])(outp);
        }
        if (((fn_get_in)rvt[8])(ras, 0, &inp) == S_OK && inp) {
            void **ivt = *(void ***)inp;
            ((fn_read_async)ivt[6])(inp, &buf, 4, 0, &op); /* L881 */
            if (op) { ((ULONG (WINAPI *)(void *))(*(void ***)op)[2])(op); op = NULL; }
            ((ULONG (WINAPI *)(void *))ivt[2])(inp);
        }
        buf.len = 4;
        if (((fn_get_out)rvt[9])(ras, 0, &outp) == S_OK && outp) {
            void **ovt = *(void ***)outp;
            ((fn_write_async)ovt[6])(outp, &buf, &op); /* L1020 */
            if (op) { ((ULONG (WINAPI *)(void *))(*(void ***)op)[2])(op); op = NULL; }
            ((ULONG (WINAPI *)(void *))ovt[2])(outp);
        }
        ((ULONG (WINAPI *)(void *))rvt[2])(ras);
    }
    CHECK(buf.qi_ba_calls == 4 && buf.qi_ba_on_stack == 4,
          "H21-S6-18 RASOverStream 4x QI(IBufferByteAccess) on stack (calls=%d ok=%d)",
          buf.qi_ba_calls, buf.qi_ba_on_stack);

    /* Sites L2328, L1786, L1705, L1823, L1866, L2013 */
    MockWinRtBuf res_buf = { mb_vtbl, ba_vtbl, 1, "HIJK", 16, 4, 0, 0 };
    void *op_vtbl[11] = {
        (void *)op_qi, (void *)op_addref, (void *)op_rel,
        (void *)op_stub, (void *)op_stub, (void *)op_stub,
        (void *)op_stub, (void *)op_stub, (void *)op_stub, (void *)op_stub,
        (void *)op_get_results_buf
    };
    void *ai_vtbl[11] = {
        (void *)ai_qi, (void *)ai_addref, (void *)ai_rel,
        (void *)op_stub, (void *)op_stub, (void *)op_stub,
        (void *)op_stub, (void *)ai_get_status, (void *)ai_get_err, (void *)op_stub, (void *)op_stub
    };
    MockAsyncOp aop = { op_vtbl, ai_vtbl, 1, &res_buf, 0, 0 };
    void *gr_vtbl[16];
    for (int i = 0; i < 16; i++) gr_vtbl[i] = (void *)gr_stub;
    gr_vtbl[0] = (void *)gr_qi; gr_vtbl[1] = (void *)gr_addref; gr_vtbl[2] = (void *)gr_rel;
    void *grin_vtbl[7] = {
        (void *)grin_qi, (void *)grin_addref, (void *)grin_rel,
        (void *)gr_stub, (void *)gr_stub, (void *)gr_stub, (void *)grin_read_async
    };
    MockGuestRas gras = { gr_vtbl, grin_vtbl, 1, &aop, 0, 0, 0, 0, 0, 0 };

    void *stm = NULL;
    hr = pStmOverRas(&gras, &G_IID_IStream, &stm); /* L2328 */
    CHECK(hr == S_OK && stm != NULL, "H21-S6-18 CreateStreamOverRandomAccessStream hr=0x%08lx", (unsigned long)hr);
    if (stm) {
        void **svt = *(void ***)stm;
        BYTE tmp[4] = {0};
        ULONG got = 0, wr = 0;
        ((HRESULT (WINAPI *)(void *, void *, ULONG, ULONG *))svt[3])(stm, tmp, 4, &got); /* L1786, L1705, L1823 */
        ((HRESULT (WINAPI *)(void *, const void *, ULONG, ULONG *))svt[4])(stm, tmp, 4, &wr); /* L1866 */
        ((HRESULT (WINAPI *)(void *, DWORD))svt[8])(stm, 0); /* L2013 */
        ((ULONG (WINAPI *)(void *))svt[2])(stm);
    }
    CHECK(gras.qi_ras_calls == 1 && gras.qi_ras_on_stack == 1,
          "H21-S6-18 CreateStreamOverRAS QI(IRandomAccessStream) on stack (calls=%d ok=%d)", gras.qi_ras_calls, gras.qi_ras_on_stack);
    CHECK(gras.qi_in_calls == 1 && gras.qi_in_on_stack == 1,
          "H21-S6-18 StreamOverRas::Read QI(IInputStream) on stack (calls=%d ok=%d)", gras.qi_in_calls, gras.qi_in_on_stack);
    CHECK(aop.qi_ai_calls == 1 && aop.qi_ai_on_stack == 1,
          "H21-S6-18 wait_winrt_op QI(IAsyncInfo) on stack (calls=%d ok=%d)", aop.qi_ai_calls, aop.qi_ai_on_stack);
    CHECK(res_buf.qi_ba_calls == 1 && res_buf.qi_ba_on_stack == 1,
          "H21-S6-18 StreamOverRas::Read QI(IBufferByteAccess) on stack (calls=%d ok=%d)", res_buf.qi_ba_calls, res_buf.qi_ba_on_stack);
    CHECK(gras.qi_out_calls == 2 && gras.qi_out_on_stack == 2,
          "H21-S6-18 StreamOverRas::Write+Commit 2x QI(IOutputStream) on stack (calls=%d ok=%d)", gras.qi_out_calls, gras.qi_out_on_stack);
}

/* ==================================================================
 * 3. H21-S6-19: src/hnetcfg.cpp (INetFwRule2/3 QI stack stagings)
 * ================================================================== */
typedef struct {
    void **vtbl;
    LONG refs;
    int qi_r2_calls, qi_r2_on_stack;
    int qi_r3_calls, qi_r3_on_stack;
} MockFwRule;

static HRESULT WINAPI fwr_qi(void *s, const GUID *riid, void **out)
{
    MockFwRule *r = (MockFwRule *)s;
    if (guid_eq(riid, &G_IID_INetFwRule2)) {
        r->qi_r2_calls++;
        if (ptr_on_current_stack(riid)) r->qi_r2_on_stack++;
    } else if (guid_eq(riid, &G_IID_INetFwRule3)) {
        r->qi_r3_calls++;
        if (ptr_on_current_stack(riid)) r->qi_r3_on_stack++;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fwr_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockFwRule *)s)->refs); }
static ULONG WINAPI fwr_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockFwRule *)s)->refs); }
static HRESULT WINAPI fwr_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fwr_get_name(void *s, BSTR *b) { (void)s; *b = SysAllocString(L"H21TestRule"); return S_OK; }
static HRESULT WINAPI fwr_get_bstr_empty(void *s, BSTR *b) { (void)s; *b = NULL; return S_OK; }
static HRESULT WINAPI fwr_get_proto(void *s, LONG *p) { (void)s; *p = -1; return S_OK; } /* invalid -> rejects cleanly after QI */
static HRESULT WINAPI fwr_get_dir(void *s, LONG *d) { (void)s; *d = 1; return S_OK; }
static HRESULT WINAPI fwr_get_ifaces(void *s, VARIANT *v) { (void)s; VariantInit(v); return S_FALSE; }
static HRESULT WINAPI fwr_get_bool(void *s, VARIANT_BOOL *vb) { (void)s; *vb = VARIANT_FALSE; return S_OK; }
static HRESULT WINAPI fwr_get_prof(void *s, LONG *p) { (void)s; *p = 1; return S_OK; }
static HRESULT WINAPI fwr_get_act(void *s, LONG *a) { (void)s; *a = 1; return S_OK; }

static void test_h21_s6_19_hnetcfg(void)
{
    void *pol = NULL;
    HRESULT hr = CoCreateInstance(&G_CLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &G_IID_INetFwPolicy2, &pol);
    CHECK(hr == S_OK && pol != NULL, "H21-S6-19 CoCreateInstance(NetFwPolicy2) hr=0x%08lx", (unsigned long)hr);
    if (!pol) return;

    void **pvt = *(void ***)pol;
    void *rules = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void **))pvt[18])(pol, &rules);
    CHECK(hr == S_OK && rules != NULL, "H21-S6-19 get_Rules hr=0x%08lx", (unsigned long)hr);
    if (rules) {
        void *fwr_vtbl[44];
        for (int i = 0; i < 44; i++) fwr_vtbl[i] = (void *)fwr_stub;
        fwr_vtbl[0] = (void *)fwr_qi;
        fwr_vtbl[1] = (void *)fwr_addref;
        fwr_vtbl[2] = (void *)fwr_rel;
        fwr_vtbl[7] = (void *)fwr_get_name;
        fwr_vtbl[9] = (void *)fwr_get_bstr_empty;
        fwr_vtbl[11] = (void *)fwr_get_bstr_empty;
        fwr_vtbl[13] = (void *)fwr_get_bstr_empty;
        fwr_vtbl[15] = (void *)fwr_get_proto;
        fwr_vtbl[17] = (void *)fwr_get_bstr_empty;
        fwr_vtbl[19] = (void *)fwr_get_bstr_empty;
        fwr_vtbl[21] = (void *)fwr_get_bstr_empty;
        fwr_vtbl[23] = (void *)fwr_get_bstr_empty;
        fwr_vtbl[25] = (void *)fwr_get_bstr_empty;
        fwr_vtbl[27] = (void *)fwr_get_dir;
        fwr_vtbl[29] = (void *)fwr_get_ifaces;
        fwr_vtbl[31] = (void *)fwr_get_bstr_empty;
        fwr_vtbl[33] = (void *)fwr_get_bool;
        fwr_vtbl[35] = (void *)fwr_get_bstr_empty;
        fwr_vtbl[37] = (void *)fwr_get_prof;
        fwr_vtbl[39] = (void *)fwr_get_bool;
        fwr_vtbl[41] = (void *)fwr_get_act;
        MockFwRule mr = { fwr_vtbl, 1, 0, 0, 0, 0 };

        void **rvt = *(void ***)rules;
        ((HRESULT (WINAPI *)(void *, void *))rvt[8])(rules, &mr);
        CHECK(mr.qi_r2_calls == 1 && mr.qi_r2_on_stack == 1,
              "H21-S6-19 INetFwRules::Add QI(INetFwRule2) on stack (calls=%d ok=%d)", mr.qi_r2_calls, mr.qi_r2_on_stack);
        CHECK(mr.qi_r3_calls == 1 && mr.qi_r3_on_stack == 1,
              "H21-S6-19 INetFwRules::Add QI(INetFwRule3) on stack (calls=%d ok=%d)", mr.qi_r3_calls, mr.qi_r3_on_stack);
        ((ULONG (WINAPI *)(void *))rvt[2])(rules);
    }
    ((ULONG (WINAPI *)(void *))pvt[2])(pol);
}

/* ==================================================================
 * 4. H21-S6-20: src/upnp.cpp (IUPnPDeviceFinderCallback QI)
 * ================================================================== */
typedef struct {
    void **vtbl;
    LONG refs;
    int qi_calls;
    int qi_on_stack;
    int qi_guid_ok;
} MockUpnpUnk;

static HRESULT WINAPI upnp_qi(void *s, const GUID *riid, void **out)
{
    MockUpnpUnk *u = (MockUpnpUnk *)s;
    u->qi_calls++;
    if (guid_eq(riid, &G_IID_IUPnPDeviceFinderCallback)) u->qi_guid_ok = 1;
    if (ptr_on_current_stack(riid)) u->qi_on_stack = 1;
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI upnp_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockUpnpUnk *)s)->refs); }
static ULONG WINAPI upnp_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockUpnpUnk *)s)->refs); }

static void test_h21_s6_20_upnp(void)
{
    void *finder = NULL;
    HRESULT hr = CoCreateInstance(&G_CLSID_UPnPDeviceFinder, NULL, CLSCTX_INPROC_SERVER, &G_IID_IUPnPDeviceFinder, &finder);
    CHECK(hr == S_OK && finder != NULL, "H21-S6-20 CoCreateInstance(UPnPDeviceFinder) hr=0x%08lx", (unsigned long)hr);
    if (!finder) return;

    void *vtbl[3] = { (void *)upnp_qi, (void *)upnp_addref, (void *)upnp_rel };
    MockUpnpUnk cb = { vtbl, 1, 0, 0, 0 };
    BSTR uri = SysAllocString(L"upnp:rootdevice");
    LONG find_data = 0;
    void **fvt = *(void ***)finder;
    hr = ((HRESULT (WINAPI *)(void *, BSTR, DWORD, void *, LONG *))fvt[8])(finder, uri, 0, &cb, &find_data);
    SysFreeString(uri);
    CHECK(hr == E_NOINTERFACE && cb.qi_calls == 1 && cb.qi_guid_ok,
          "H21-S6-20 CreateAsyncFind QI called (hr=0x%08lx calls=%d guid=%d)", (unsigned long)hr, cb.qi_calls, cb.qi_guid_ok);
    CHECK(cb.qi_on_stack == 1, "H21-S6-20 CreateAsyncFind QI(IUPnPDeviceFinderCallback) IID on stack");
    ((ULONG (WINAPI *)(void *))fvt[2])(finder);
}

/* ==================================================================
 * 5. H21-S6-21: src/dplay.cpp (DirectPlayEnumerateA/W, EnumAddressTypes, EnumConnections)
 * ================================================================== */
struct DpCtx { int calls; int on_stack; int guid_ok; };

static BOOL WINAPI dp_enum_a_cb(const GUID *g, char *name, DWORD maj, DWORD min, void *ctx)
{
    struct DpCtx *c = (struct DpCtx *)ctx;
    (void)name; (void)maj; (void)min;
    c->calls++;
    if (guid_eq(g, &G_DPSPGUID_TCPIP)) c->guid_ok++;
    if (ptr_on_current_stack(g)) c->on_stack++;
    return TRUE;
}
static BOOL WINAPI dp_enum_w_cb(const GUID *g, WCHAR *name, DWORD maj, DWORD min, void *ctx)
{
    struct DpCtx *c = (struct DpCtx *)ctx;
    (void)name; (void)maj; (void)min;
    c->calls++;
    if (guid_eq(g, &G_DPSPGUID_TCPIP)) c->guid_ok++;
    if (ptr_on_current_stack(g)) c->on_stack++;
    return TRUE;
}
static BOOL WINAPI dpl_addr_cb(const GUID *g, void *ctx, DWORD flags)
{
    struct DpCtx *c = (struct DpCtx *)ctx;
    (void)flags;
    c->calls++;
    if (guid_eq(g, &G_DPAID_INet)) c->guid_ok++;
    if (ptr_on_current_stack(g)) c->on_stack++;
    return TRUE;
}
static BOOL WINAPI dp4_conn_cb(const GUID *g, void *conn, DWORD sz, const void *nm, DWORD flags, void *ctx)
{
    struct DpCtx *c = (struct DpCtx *)ctx;
    (void)conn; (void)sz; (void)nm; (void)flags;
    c->calls++;
    if (g) c->guid_ok++;
    if (ptr_on_current_stack(g)) c->on_stack++;
    return TRUE;
}

static void test_h21_s6_21_dplay(void)
{
    HMODULE hdp = LoadLibraryA("dplayx.dll");
    CHECK(hdp != NULL, "H21-S6-21 load dplayx.dll");
    if (!hdp) return;

    typedef HRESULT (WINAPI *fn_enum_a)(void *, void *);
    typedef HRESULT (WINAPI *fn_enum_w)(void *, void *);
    typedef HRESULT (WINAPI *fn_lobby_w)(const GUID *, void **, void *, void *, DWORD);
    typedef HRESULT (WINAPI *fn_create)(const GUID *, void **, void *);
    fn_enum_a pEnumA = (fn_enum_a)GetProcAddress(hdp, "DirectPlayEnumerateA");
    fn_enum_w pEnumW = (fn_enum_w)GetProcAddress(hdp, "DirectPlayEnumerateW");
    fn_lobby_w pLobbyW = (fn_lobby_w)GetProcAddress(hdp, "DirectPlayLobbyCreateW");
    fn_create pCreate = (fn_create)GetProcAddress(hdp, "DirectPlayCreate");
    CHECK(pEnumA && pEnumW && pLobbyW && pCreate, "H21-S6-21 dplayx exports");

    if (pEnumA) {
        struct DpCtx c = {0, 0, 0};
        CHECK(pEnumA((void *)dp_enum_a_cb, &c) == S_OK, "H21-S6-21 DirectPlayEnumerateA");
        CHECK(c.calls >= 1 && c.guid_ok == c.calls && c.on_stack == c.calls,
              "H21-S6-21 DirectPlayEnumerateA GUID on stack (calls=%d ok=%d)", c.calls, c.on_stack);
    }
    if (pEnumW) {
        struct DpCtx c = {0, 0, 0};
        CHECK(pEnumW((void *)dp_enum_w_cb, &c) == S_OK, "H21-S6-21 DirectPlayEnumerateW");
        CHECK(c.calls >= 1 && c.guid_ok == c.calls && c.on_stack == c.calls,
              "H21-S6-21 DirectPlayEnumerateW GUID on stack (calls=%d ok=%d)", c.calls, c.on_stack);
    }
    if (pLobbyW) {
        void *lobby = NULL;
        if (pLobbyW(NULL, &lobby, NULL, NULL, 0) == S_OK && lobby) {
            void **lvt = *(void ***)lobby;
            struct DpCtx c = {0, 0, 0};
            ((HRESULT (WINAPI *)(void *, void *, const GUID *, void *, DWORD))lvt[6])(
                lobby, (void *)dpl_addr_cb, &G_DPSPGUID_TCPIP, &c, 0);
            CHECK(c.calls >= 1 && c.guid_ok == c.calls && c.on_stack == c.calls,
                  "H21-S6-21 IDirectPlayLobby::EnumAddressTypes GUID on stack (calls=%d ok=%d)", c.calls, c.on_stack);
            ((ULONG (WINAPI *)(void *))lvt[2])(lobby);
        }
    }
    if (pCreate) {
        void *dp = NULL;
        if (pCreate(&G_GUID_NULL, &dp, NULL) == S_OK && dp) {
            void **dvt = *(void ***)dp;
            void *dp4 = NULL;
            if (((HRESULT (WINAPI *)(void *, const GUID *, void **))dvt[0])(dp, &G_IID_IDirectPlay4, &dp4) == S_OK && dp4) {
                void **vt4 = *(void ***)dp4;
                struct DpCtx c = {0, 0, 0};
                ((HRESULT (WINAPI *)(void *, const GUID *, void *, void *, DWORD))vt4[35])(
                    dp4, NULL, (void *)dp4_conn_cb, &c, 0);
                CHECK(c.calls >= 1 && c.on_stack == c.calls,
                      "H21-S6-21 IDirectPlay4::EnumConnections GUIDs on stack (calls=%d ok=%d)", c.calls, c.on_stack);
                ((ULONG (WINAPI *)(void *))vt4[2])(dp4);
            }
            ((ULONG (WINAPI *)(void *))dvt[2])(dp);
        }
    }
}

/* ==================================================================
 * 6. H21-S6-22: src/mfsource.cpp (SourceResolver::begin/end SEH unwind)
 * ================================================================== */
typedef struct {
    void **vtbl;
    LONG refs;
    int throw_on_addref;
} MockSrUnk;

static HRESULT WINAPI sr_unk_qi(void *s, const GUID *r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI sr_unk_addref(void *s)
{
    MockSrUnk *u = (MockSrUnk *)s;
    if (u->throw_on_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI sr_unk_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockSrUnk *)s)->refs); }
static HRESULT WINAPI sr_cb_getparams(void *s, DWORD *f, DWORD *q) { (void)s; *f = 0; *q = 0; return S_OK; }
static HRESULT WINAPI sr_cb_invoke(void *s, void *ar) { (void)s; (void)ar; return S_OK; }

struct SrBeginArg { void *sr; void *cb; void *state; };
static void call_sr_begin(void *p)
{
    struct SrBeginArg *a = (struct SrBeginArg *)p;
    void **vt = *(void ***)a->sr;
    typedef HRESULT (WINAPI *fn_begin)(void *, const WCHAR *, DWORD, void *, void **, void *, void *);
    ((fn_begin)vt[5])(a->sr, L"file:///C:/h21_nonexistent.mp4", 1, NULL, NULL, a->cb, a->state);
}

typedef struct {
    void **vtbl;
    LONG refs;
    void *obj;
} MockThrowAsyncRes;

static HRESULT WINAPI tar_qi(void *s, const GUID *r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tar_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockThrowAsyncRes *)s)->refs); }
static ULONG WINAPI tar_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockThrowAsyncRes *)s)->refs); }
static HRESULT WINAPI tar_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI tar_get_status(void *s) { (void)s; RaiseException(TEST_SEH_CODE, 0, 0, NULL); return S_OK; }
static HRESULT WINAPI tar_get_obj(void *s, void **out)
{
    MockThrowAsyncRes *m = (MockThrowAsyncRes *)s;
    *out = m->obj;
    ((ULONG (WINAPI *)(void *))(*(void ***)m->obj)[1])(m->obj);
    return S_OK;
}

struct SrEndArg { void *sr; void *ar; };
static void call_sr_end(void *p)
{
    struct SrEndArg *a = (struct SrEndArg *)p;
    void **vt = *(void ***)a->sr;
    DWORD type = 0;
    void *obj = NULL;
    typedef HRESULT (WINAPI *fn_end)(void *, void *, DWORD *, void **);
    ((fn_end)vt[6])(a->sr, a->ar, &type, &obj);
}

static void test_h21_s6_22_mfsource(HMODULE hmfplat)
{
    typedef HRESULT (WINAPI *fn_create_sr)(void **);
    fn_create_sr pCreateSR = (fn_create_sr)GetProcAddress(hmfplat, "MFCreateSourceResolver");
    CHECK(pCreateSR != NULL, "H21-S6-22 MFCreateSourceResolver export");
    if (!pCreateSR) return;

    void *sr = NULL;
    CHECK(pCreateSR(&sr) == S_OK && sr != NULL, "H21-S6-22 MFCreateSourceResolver");
    if (!sr) return;

    void *cb_vtbl[5] = { (void *)sr_unk_qi, (void *)sr_unk_addref, (void *)sr_unk_rel, (void *)sr_cb_getparams, (void *)sr_cb_invoke };
    void *st_vtbl[3] = { (void *)sr_unk_qi, (void *)sr_unk_addref, (void *)sr_unk_rel };
    MockSrUnk cb = { cb_vtbl, 0, 0 };
    MockSrUnk state = { st_vtbl, 0, 1 };

    struct SrBeginArg arg = { sr, &cb, &state };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_sr_begin, &arg, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H21-S6-22 BeginCreateObjectFromURL caught SEH (caught=%d code=0x%lx)",
          caught, (unsigned long)sn.code);
    CHECK(cb.refs == 0, "H21-S6-22 cb refcount must unwind to 0 (got %ld)", (long)cb.refs);

    /* Sibling: EndCreateObjectFromURL unwind must release ResolverResult */
    MockSrUnk noop_cb = { cb_vtbl, 1, 0 };
    void *cancel = NULL;
    void **svt = *(void ***)sr;
    typedef HRESULT (WINAPI *fn_begin)(void *, const WCHAR *, DWORD, void *, void **, void *, void *);
    typedef HRESULT (WINAPI *fn_cancel)(void *, void *);
    if (((fn_begin)svt[5])(sr, L"file:///C:/h21_nonexistent2.mp4", 1, NULL, &cancel, &noop_cb, NULL) == S_OK && cancel) {
        ((fn_cancel)svt[9])(sr, cancel);
        /* Wait briefly until worker releases its own ref on noop_cb so cancel only holds our ref */
        for (int i = 0; i < 100 && noop_cb.refs > 1; i++) Sleep(10);
        void *ar_vtbl[8] = {
            (void *)tar_qi, (void *)tar_addref, (void *)tar_rel,
            (void *)tar_stub, (void *)tar_get_status, (void *)tar_stub, (void *)tar_get_obj, (void *)tar_stub
        };
        MockThrowAsyncRes ar = { ar_vtbl, 1, cancel };
        struct SrEndArg earg = { sr, &ar };
        struct seh_node esn = { 0, 0 };
        int ec = seh_call(call_sr_end, &earg, &esn);
        CHECK(ec == 1 && esn.code == TEST_SEH_CODE, "H21-S6-22 EndCreateObjectFromURL caught SEH");
        ULONG rem = ((ULONG (WINAPI *)(void *))(*(void ***)cancel)[2])(cancel);
        CHECK(rem == 0, "H21-S6-22 cancel/ResolverResult refcount must unwind to 0 (got %lu)", (unsigned long)rem);
    }

    ULONG sr_rem = ((ULONG (WINAPI *)(void *))svt[2])(sr);
    CHECK(sr_rem == 0, "H21-S6-22 SourceResolver refcount must unwind to 0 (got %lu)", (unsigned long)sr_rem);
}

/* ==================================================================
 * 7. H21-S6-23: src/mfsession.cpp (bind_sink refcount & stale-out safety)
 * ================================================================== */
typedef struct {
    void **vtbl;
    LONG refs;
    int gss_calls;
    int ass_calls;
} MockMediaSink;

static HRESULT WINAPI sink_qi(void *s, const GUID *r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI sink_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockMediaSink *)s)->refs); }
static ULONG WINAPI sink_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockMediaSink *)s)->refs); }
static HRESULT WINAPI sink_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI sink_get_ss_by_id(void *s, DWORD id, void **out)
{
    MockMediaSink *m = (MockMediaSink *)s;
    (void)id;
    m->gss_calls++;
    /* Leave stale non-null value on failure to verify bind_sink resets *out */
    *out = (void *)(uintptr_t)0xDEAD0001u;
    return E_FAIL;
}
static HRESULT WINAPI sink_add_ss(void *s, DWORD id, void *mt, void **out)
{
    MockMediaSink *m = (MockMediaSink *)s;
    (void)id; (void)mt; (void)out;
    m->ass_calls++;
    return E_FAIL;
}

typedef struct {
    void **vtbl;
    LONG refs;
    MockMediaSink *sink;
    int activate_calls;
} MockActivate;

static HRESULT WINAPI act_qi(void *s, const GUID *riid, void **out)
{
    if (guid_eq(riid, &G_IID_IMFActivate) || guid_eq(riid, &G_IID_IUnknown)) {
        *out = s;
        InterlockedIncrement(&((MockActivate *)s)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI act_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockActivate *)s)->refs); }
static ULONG WINAPI act_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockActivate *)s)->refs); }
static HRESULT WINAPI act_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI act_activate(void *s, const GUID *riid, void **out)
{
    MockActivate *a = (MockActivate *)s;
    a->activate_calls++;
    if (guid_eq(riid, &G_IID_IMFMediaSink)) {
        *out = a->sink;
        InterlockedIncrement(&a->sink->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI act_shutdown(void *s) { (void)s; return S_OK; }

typedef struct {
    void **vtbl;
    LONG refs;
    void *victim;
    int qi_calls;
} MockStaleQiObj;

static HRESULT WINAPI stale_qi(void *s, const GUID *riid, void **out)
{
    MockStaleQiObj *m = (MockStaleQiObj *)s;
    (void)riid;
    m->qi_calls++;
    /* Write non-null victim COM ptr while returning E_NOINTERFACE (review finding #1) */
    if (out) *out = m->victim;
    return E_NOINTERFACE;
}
static ULONG WINAPI stale_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockStaleQiObj *)s)->refs); }
static ULONG WINAPI stale_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockStaleQiObj *)s)->refs); }

static void test_h21_s6_23_mfsession(HMODULE hmf)
{
    typedef HRESULT (WINAPI *fn_create_sess)(void *, void **);
    typedef HRESULT (WINAPI *fn_create_topo)(void **);
    typedef HRESULT (WINAPI *fn_create_node)(DWORD, void **);
    fn_create_sess pSess = (fn_create_sess)GetProcAddress(hmf, "MFCreateMediaSession");
    fn_create_topo pTopo = (fn_create_topo)GetProcAddress(hmf, "MFCreateTopology");
    fn_create_node pNode = (fn_create_node)GetProcAddress(hmf, "MFCreateTopologyNode");
    CHECK(pSess && pTopo && pNode, "H21-S6-23 mf.dll exports");
    if (!pSess || !pTopo || !pNode) return;

    void *sess = NULL, *topo = NULL, *node = NULL;
    if (pSess(NULL, &sess) != S_OK || pTopo(&topo) != S_OK || pNode(0 /* MF_TOPOLOGY_OUTPUT_NODE */, &node) != S_OK) {
        CHECK(0, "H21-S6-23 session/topo/node create");
        return;
    }

    void *sink_vtbl[14];
    for (int i = 0; i < 14; i++) sink_vtbl[i] = (void *)sink_stub;
    sink_vtbl[0] = (void *)sink_qi; sink_vtbl[1] = (void *)sink_addref; sink_vtbl[2] = (void *)sink_rel;
    sink_vtbl[4] = (void *)sink_add_ss;
    sink_vtbl[8] = (void *)sink_get_ss_by_id;
    MockMediaSink sink = { sink_vtbl, 0, 0, 0 };

    void *act_vtbl[36];
    for (int i = 0; i < 36; i++) act_vtbl[i] = (void *)act_stub;
    act_vtbl[0] = (void *)act_qi; act_vtbl[1] = (void *)act_addref; act_vtbl[2] = (void *)act_rel;
    act_vtbl[33] = (void *)act_activate;
    act_vtbl[34] = (void *)act_shutdown;
    MockActivate act = { act_vtbl, 1, &sink, 0 };

    void **nvt = *(void ***)node;
    void **tvt = *(void ***)topo;
    void **svt = *(void ***)sess;
    /* IMFTopologyNode::SetObject is slot 33, IMFTopology::AddNode is slot 34, IMFMediaSession::SetTopology is slot 7 */
    CHECK(((HRESULT (WINAPI *)(void *, void *))nvt[33])(node, &act) == S_OK, "H21-S6-23 node SetObject");
    CHECK(((HRESULT (WINAPI *)(void *, void *))tvt[34])(topo, node) == S_OK, "H21-S6-23 topo AddNode");
    CHECK(((HRESULT (WINAPI *)(void *, DWORD, void *))svt[7])(sess, 0, topo) == S_OK, "H21-S6-23 SetTopology");

    /* Wait for MESessionTopologySet (101) */
    int got_ev = 0;
    for (int i = 0; i < 16; i++) {
        void *ev = NULL;
        if (((HRESULT (WINAPI *)(void *, DWORD, void **))svt[3])(sess, 0, &ev) != S_OK || !ev) break;
        void **evt = *(void ***)ev;
        DWORD met = 0;
        ((HRESULT (WINAPI *)(void *, DWORD *))evt[33])(ev, &met);
        ((ULONG (WINAPI *)(void *))evt[2])(ev);
        if (met == 101 /* MESessionTopologySet */) { got_ev = 1; break; }
    }
    CHECK(got_ev == 1, "H21-S6-23 received MESessionTopologySet");
    CHECK(act.activate_calls == 1 && sink.gss_calls == 1 && sink.ass_calls == 1,
          "H21-S6-23 bind_sink path exercised (act=%d gss=%d ass=%d)", act.activate_calls, sink.gss_calls, sink.ass_calls);

    /* Review finding #1: failing QI(IMFStreamSink) writing stale *out must NOT trigger spurious Release */
    void *stale_vtbl[3] = { (void *)stale_qi, (void *)stale_addref, (void *)stale_rel };
    MockMediaSink victim = { sink_vtbl, 5, 0, 0 };
    MockStaleQiObj stale_obj = { stale_vtbl, 1, &victim, 0 };
    void *topo2 = NULL, *node2 = NULL;
    if (pTopo(&topo2) == S_OK && pNode(0, &node2) == S_OK) {
        void **nvt2 = *(void ***)node2;
        void **tvt2 = *(void ***)topo2;
        CHECK(((HRESULT (WINAPI *)(void *, void *))nvt2[33])(node2, &stale_obj) == S_OK, "H21-S6-23 node2 SetObject");
        CHECK(((HRESULT (WINAPI *)(void *, void *))tvt2[34])(topo2, node2) == S_OK, "H21-S6-23 topo2 AddNode");
        CHECK(((HRESULT (WINAPI *)(void *, DWORD, void *))svt[7])(sess, 0, topo2) == S_OK, "H21-S6-23 SetTopology2");
        int got_ev2 = 0;
        for (int i = 0; i < 16; i++) {
            void *ev = NULL;
            if (((HRESULT (WINAPI *)(void *, DWORD, void **))svt[3])(sess, 0, &ev) != S_OK || !ev) break;
            void **evt = *(void ***)ev;
            DWORD met = 0;
            ((HRESULT (WINAPI *)(void *, DWORD *))evt[33])(ev, &met);
            ((ULONG (WINAPI *)(void *))evt[2])(ev);
            if (met == 101) { got_ev2 = 1; break; }
        }
        CHECK(got_ev2 == 1 && stale_obj.qi_calls >= 2, "H21-S6-23 stale QI test ran (ev=%d qi=%d)", got_ev2, stale_obj.qi_calls);
        CHECK(victim.refs == 5, "H21-S6-23 stale *out on failing QI must not be released (victim.refs=%ld)", (long)victim.refs);
        ((ULONG (WINAPI *)(void *))nvt2[2])(node2);
        ((ULONG (WINAPI *)(void *))tvt2[2])(topo2);
    }

    ((ULONG (WINAPI *)(void *))nvt[2])(node);
    ((ULONG (WINAPI *)(void *))tvt[2])(topo);
    ((HRESULT (WINAPI *)(void *))svt[13])(sess); /* Shutdown */
    ((ULONG (WINAPI *)(void *))svt[2])(sess);
    CHECK(sink.refs == 0, "H21-S6-23 sink refcount == 0 (got %ld)", (long)sink.refs);
    CHECK(act.refs == 1, "H21-S6-23 act refcount == 1 (got %ld)", (long)act.refs);
    CHECK(stale_obj.refs == 1, "H21-S6-23 stale_obj refcount == 1 (got %ld)", (long)stale_obj.refs);
}

/* ==================================================================
 * 8. H21-S6-25: src/cmd_exe.cpp (compound command parsing sanity)
 * ================================================================== */
static void test_h21_s6_25_cmd_exe(void)
{
    WCHAR cmdline[] = L"cmd.exe /c \"(echo h21_ok && echo h21_two) >nul & >nul\"";
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessW(NULL, cmdline, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CHECK(ok, "H21-S6-25 CreateProcessW(cmd.exe) gle=%lu", (unsigned long)GetLastError());
    if (ok) {
        DWORD w = WaitForSingleObject(pi.hProcess, 4000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "H21-S6-25 cmd.exe compound parse wait=%lu ec=%lu",
              (unsigned long)w, (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

/* ==================================================================
 * 9. H21-S6-30: src/dbghelp.cpp (SymEnumSymbols & FindDebugInfoFileEx SEH unwind)
 * ================================================================== */
typedef BOOL (WINAPI *fn_sym_init)(HANDLE, const char *, BOOL);
typedef BOOL (WINAPI *fn_sym_cleanup)(HANDLE);
typedef DWORD64 (WINAPI *fn_sym_load)(HANDLE, HANDLE, const char *, const char *, DWORD64, DWORD, void *, DWORD);
typedef BOOL (WINAPI *fn_sym_enum)(HANDLE, DWORD64, const char *, BOOL (WINAPI *)(void *, ULONG, void *), void *);
typedef HANDLE (WINAPI *fn_find_dbg_a)(const char *, const char *, char *, BOOL (WINAPI *)(HANDLE, const char *, void *), void *);

static BOOL WINAPI dbg_throw_sym_cb(void *si, ULONG sz, void *ctx)
{
    (void)si; (void)sz; (void)ctx;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return TRUE;
}
static BOOL WINAPI dbg_throw_find_cb(HANDLE h, const char *path, void *ctx)
{
    (void)h; (void)path; (void)ctx;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return TRUE;
}

struct DbgSymArg { fn_sym_enum fn; HANDLE proc; DWORD64 base; };
static void call_sym_enum(void *p)
{
    struct DbgSymArg *a = (struct DbgSymArg *)p;
    a->fn(a->proc, a->base, "*", dbg_throw_sym_cb, NULL);
}

struct DbgFindArg { fn_find_dbg_a fn; const char *name; const char *dir; char *out; };
static void call_find_dbg(void *p)
{
    struct DbgFindArg *a = (struct DbgFindArg *)p;
    a->fn(a->name, a->dir, a->out, dbg_throw_find_cb, NULL);
}

static void test_h21_s6_30_dbghelp(void)
{
    HMODULE hdbg = LoadLibraryA("dbghelp.dll");
    CHECK(hdbg != NULL, "H21-S6-30 load dbghelp.dll");
    if (!hdbg) return;

    fn_sym_init pInit = (fn_sym_init)GetProcAddress(hdbg, "SymInitialize");
    fn_sym_cleanup pClean = (fn_sym_cleanup)GetProcAddress(hdbg, "SymCleanup");
    fn_sym_load pLoad = (fn_sym_load)GetProcAddress(hdbg, "SymLoadModuleEx");
    fn_sym_enum pEnum = (fn_sym_enum)GetProcAddress(hdbg, "SymEnumSymbols");
    fn_find_dbg_a pFind = (fn_find_dbg_a)GetProcAddress(hdbg, "FindDebugInfoFileEx");
    typedef BOOL (WINAPI *fn_sym_add)(HANDLE, ULONG64, const char *, DWORD64, DWORD, DWORD);
    fn_sym_add pAdd = (fn_sym_add)GetProcAddress(hdbg, "SymAddSymbol");
    CHECK(pInit && pClean && pLoad && pEnum && pFind && pAdd, "H21-S6-30 dbghelp exports");
    if (!pInit || !pClean || !pLoad || !pEnum || !pFind || !pAdd) return;

    HANDLE proc = (HANDLE)(uintptr_t)0x21440u;
    CHECK(pInit(proc, NULL, FALSE), "H21-S6-30 SymInitialize");
    char mod_path[MAX_PATH] = {0};
    GetModuleFileNameA(NULL, mod_path, MAX_PATH);
    DWORD64 base = pLoad(proc, NULL, mod_path, NULL, 0x10000000ull, 0x10000u, NULL, 0);
    if (base) {
        CHECK(pAdd(proc, base, "H21TestSym", base + 0x100u, 16, 0), "H21-S6-30 SymAddSymbol");
        int caught_all = 0;
        for (int i = 0; i < 8; i++) {
            struct DbgSymArg arg = { pEnum, proc, base };
            struct seh_node sn = { 0, 0 };
            if (seh_call(call_sym_enum, &arg, &sn) && sn.code == TEST_SEH_CODE) caught_all++;
        }
        CHECK(caught_all == 8, "H21-S6-30 SymEnumSymbols SEH unwind 8/8 (got %d)", caught_all);
    }
    CHECK(pClean(proc), "H21-S6-30 SymCleanup");

    /* FindDebugInfoFileEx SEH unwind: verify zero handle leak across 16 unwinds */
    char dir[MAX_PATH] = {0};
    const char *bn = mod_path;
    const char *sep = strrchr(mod_path, '\\');
    if (sep) {
        size_t dlen = (size_t)(sep - mod_path);
        if (dlen >= sizeof(dir)) dlen = sizeof(dir) - 1;
        memcpy(dir, mod_path, dlen);
        dir[dlen] = '\0';
        bn = sep + 1;
    }
    DWORD hc_before = 0, hc_after = 0;
    GetProcessHandleCount(GetCurrentProcess(), &hc_before);
    int fcaught = 0;
    for (int i = 0; i < 16; i++) {
        char out[MAX_PATH] = {0};
        struct DbgFindArg arg = { pFind, bn, dir, out };
        struct seh_node sn = { 0, 0 };
        if (seh_call(call_find_dbg, &arg, &sn) && sn.code == TEST_SEH_CODE) fcaught++;
    }
    GetProcessHandleCount(GetCurrentProcess(), &hc_after);
    CHECK(fcaught == 16, "H21-S6-30 FindDebugInfoFileEx SEH unwind 16/16 (got %d)", fcaught);
    CHECK(hc_after <= hc_before + 1, "H21-S6-30 FindDebugInfoFileEx zero handle leak (before=%lu after=%lu)",
          (unsigned long)hc_before, (unsigned long)hc_after);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmfplat && hmf, "load mfplat.dll & mf.dll");
    if (hmfplat && hmf) {
        typedef HRESULT (WINAPI *fn_startup)(ULONG, DWORD);
        typedef HRESULT (WINAPI *fn_shutdown)(void);
        fn_startup pStart = (fn_startup)GetProcAddress(hmfplat, "MFStartup");
        fn_shutdown pShut = (fn_shutdown)GetProcAddress(hmfplat, "MFShutdown");
        if (pStart && pStart(0x00020070u, 1) == S_OK) {
            test_h21_s6_17_mfbuffer(hmfplat);
            test_h21_s6_22_mfsource(hmfplat);
            test_h21_s6_23_mfsession(hmf);
            if (pShut) pShut();
        } else {
            CHECK(0, "MFStartup failed");
        }
    }

    test_h21_s6_18_shcore();
    test_h21_s6_19_hnetcfg();
    test_h21_s6_20_upnp();
    test_h21_s6_21_dplay();
    test_h21_s6_25_cmd_exe();
    test_h21_s6_30_dbghelp();

    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_H21_S6_P1_RODATA_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H21_S6_P1_RODATA_1440 FAILED (%ld checks)\n", (long)g_fails);
    return 1;
}
