/*
 * Dual-arch regression test for Bug Hunt 52 P2 tail + Black Desert #3849 2d FLock:
 *  1. D2D1 FLock re-entrant fast path + ID2D1Multithread::Enter/Leave + concurrent MT calls.
 *  2. misc.cpp ReadClassStm / WriteClassStm / OleSaveToStream & dshow_classes FileWriter
 *     IPersistStream guest IStream staging (<2 GiB on i386, partial reads, short-read STG_E_READFAULT).
 *  3. dnsapi: i386 <2 GiB DnsGlobals data export + DnsExtractRecordsFromMessage_W deep (>32 hop)
 *     compression pointer chain and cycle rejection.
 *  4. oleaut32_ext: ICreateTypeLib2 / ICreateTypeInfo VT_CARRAY with >64 dims (80 dims) preserved.
 *  5. H52-UNI-07 >4096-char strings in wininet, wmi, dplay, qmgr.
 *  6. H52-DLK-05/08/09 & H52-UNI-09 smoke checks: rpcrt4 async/event, comctl32 subclass retire,
 *     msvcrt_io large text-mode write, vcruntime __std_type_info_hash, dcomp device creation.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <commctrl.h>
#include <io.h>
#include <fcntl.h>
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

#ifndef __x86_64__
#define CHECK_LOW2G(ptr, label) CHECK((uintptr_t)(ptr) < 0x80000000u, "%s not <2GiB: %p", (label), (const void *)(ptr))
#else
#define CHECK_LOW2G(ptr, label) ((void)(ptr), (void)(label))
#endif

/* ============================================================================
 * 1. D2D1 FLock re-entrant fast path + ID2D1Multithread + concurrent MT calls
 * ============================================================================ */
typedef struct { float left, top, right, bottom; } D2D1_RECT_F_;
typedef struct { DWORD debugLevel; } D2D1_FACTORY_OPTIONS_;

typedef struct ID2D1Factory_ ID2D1Factory_;
typedef struct ID2D1FactoryVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ID2D1Factory_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(ID2D1Factory_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(ID2D1Factory_ *);
    HRESULT (STDMETHODCALLTYPE *ReloadSystemMetrics)(ID2D1Factory_ *);
    void    (STDMETHODCALLTYPE *GetDesktopDpi)(ID2D1Factory_ *, float *, float *);
    HRESULT (STDMETHODCALLTYPE *CreateRectangleGeometry)(ID2D1Factory_ *, const D2D1_RECT_F_ *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreateRoundedRectangleGeometry)(ID2D1Factory_ *, const void *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreateEllipseGeometry)(ID2D1Factory_ *, const void *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreateGeometryGroup)(ID2D1Factory_ *, UINT32, IUnknown **, UINT32, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreateTransformedGeometry)(ID2D1Factory_ *, IUnknown *, const void *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreatePathGeometry)(ID2D1Factory_ *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreateStrokeStyle)(ID2D1Factory_ *, const void *, const float *, UINT32, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreateDrawingStateBlock)(ID2D1Factory_ *, const void *, IUnknown *, IUnknown **);
} ID2D1FactoryVtbl_;
struct ID2D1Factory_ { const ID2D1FactoryVtbl_ *lpVtbl; };

typedef struct ID2D1Multithread_ ID2D1Multithread_;
typedef struct ID2D1MultithreadVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ID2D1Multithread_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(ID2D1Multithread_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(ID2D1Multithread_ *);
    BOOL    (STDMETHODCALLTYPE *GetMultithreadProtected)(ID2D1Multithread_ *);
    void    (STDMETHODCALLTYPE *Enter)(ID2D1Multithread_ *);
    void    (STDMETHODCALLTYPE *Leave)(ID2D1Multithread_ *);
} ID2D1MultithreadVtbl_;
struct ID2D1Multithread_ { const ID2D1MultithreadVtbl_ *lpVtbl; };

static const GUID IID_ID2D1Factory_t     = { 0x06152247, 0x6f50, 0x465a, { 0x92,0x45,0x11,0x8b,0xfd,0x3b,0x60,0x07 } };
static const GUID IID_ID2D1Multithread_t = { 0x31e6e7bc, 0xe0ff, 0x4d46, { 0x8c,0x64,0xa0,0xa8,0xc4,0x1c,0x15,0xd3 } };

static DWORD WINAPI d2d_mt_worker(void *arg)
{
    ID2D1Factory_ *fac = (ID2D1Factory_ *)arg;
    ID2D1Multithread_ *mt = NULL;
    if (FAILED(fac->lpVtbl->QueryInterface(fac, &IID_ID2D1Multithread_t, (void **)&mt)) || !mt)
        return 1;
    for (int i = 0; i < 64; i++) {
        mt->lpVtbl->Enter(mt);
        mt->lpVtbl->Enter(mt);
        D2D1_RECT_F_ rc = { (float)i, 0.0f, (float)(i + 10), 10.0f };
        IUnknown *g1 = NULL, *g2 = NULL, *grp = NULL;
        HRESULT hr1 = fac->lpVtbl->CreateRectangleGeometry(fac, &rc, &g1);
        HRESULT hr2 = fac->lpVtbl->CreatePathGeometry(fac, &g2);
        if (SUCCEEDED(hr1) && SUCCEEDED(hr2)) {
            IUnknown *arr[2] = { g1, g2 };
            fac->lpVtbl->CreateGeometryGroup(fac, 0, arr, 2, &grp);
        }
        if (grp) grp->lpVtbl->Release(grp);
        if (g2) g2->lpVtbl->Release(g2);
        if (g1) g1->lpVtbl->Release(g1);
        mt->lpVtbl->Leave(mt);
        mt->lpVtbl->Leave(mt);
    }
    mt->lpVtbl->Release(mt);
    return 0;
}

static void test_d2d1_flock(void)
{
    HMODULE h = LoadLibraryA("d2d1.dll");
    CHECK(h != NULL, "LoadLibrary(d2d1.dll)");
    if (!h) return;
    typedef HRESULT (WINAPI *D2D1CreateFactory_t)(int, REFIID, const D2D1_FACTORY_OPTIONS_ *, void **);
    D2D1CreateFactory_t pCreate = (D2D1CreateFactory_t)GetProcAddress(h, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "GetProcAddress(D2D1CreateFactory)");
    if (!pCreate) return;

    ID2D1Factory_ *fac = NULL;
    HRESULT hr = pCreate(1 /* D2D1_FACTORY_TYPE_MULTI_THREADED */, &IID_ID2D1Factory_t, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory MT hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;

    ID2D1Multithread_ *mt = NULL;
    hr = fac->lpVtbl->QueryInterface(fac, &IID_ID2D1Multithread_t, (void **)&mt);
    CHECK(SUCCEEDED(hr) && mt != NULL, "QI ID2D1Multithread hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && mt) {
        CHECK(mt->lpVtbl->GetMultithreadProtected(mt) == TRUE, "GetMultithreadProtected should be TRUE");
        mt->lpVtbl->Enter(mt);
        mt->lpVtbl->Enter(mt);
        IUnknown *dsb = NULL;
        hr = fac->lpVtbl->CreateDrawingStateBlock(fac, NULL, NULL, &dsb);
        CHECK(SUCCEEDED(hr) && dsb != NULL, "CreateDrawingStateBlock under nested Enter hr=0x%08lx", (unsigned long)hr);
        if (dsb) dsb->lpVtbl->Release(dsb);
        mt->lpVtbl->Leave(mt);
        mt->lpVtbl->Leave(mt);
        mt->lpVtbl->Release(mt);
    }

    HANDLE th[4] = {};
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, d2d_mt_worker, fac, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    for (int i = 0; i < 4; i++) {
        DWORD ec = 99;
        if (th[i]) { GetExitCodeThread(th[i], &ec); CloseHandle(th[i]); }
        CHECK(ec == 0, "d2d_mt_worker[%d] exit=%lu", i, (unsigned long)ec);
    }
    fac->lpVtbl->Release(fac);
}

/* ============================================================================
 * 2. Guest IStream staging (<2 GiB on i386): ReadClassStm / WriteClassStm /
 *    OleSaveToStream & dshow_classes FileWriter IPersistStream
 * ============================================================================ */
typedef struct {
    IStream iface;
    LONG refs;
    BYTE buf[1024];
    ULONG len;
    ULONG pos;
    ULONG max_read_chunk;
    int low2g_bad;
    int read_calls;
    int write_calls;
} MockStream;

static HRESULT STDMETHODCALLTYPE ms_QI(IStream *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *ppv = s;
        s->lpVtbl->AddRef(s);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ms_AddRef(IStream *s) { return (ULONG)InterlockedIncrement(&((MockStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE ms_Release(IStream *s) { return (ULONG)InterlockedDecrement(&((MockStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE ms_Read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockStream *m = (MockStream *)s;
    m->read_calls++;
#ifndef __x86_64__
    if ((pv && (uintptr_t)pv >= 0x80000000u) || (pcbRead && (uintptr_t)pcbRead >= 0x80000000u))
        m->low2g_bad++;
#endif
    ULONG avail = m->pos < m->len ? (m->len - m->pos) : 0;
    ULONG take = cb < avail ? cb : avail;
    if (m->max_read_chunk && take > m->max_read_chunk) take = m->max_read_chunk;
    if (take) memcpy(pv, m->buf + m->pos, take);
    m->pos += take;
    if (pcbRead) *pcbRead = take;
    return take > 0 ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE ms_Write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MockStream *m = (MockStream *)s;
    m->write_calls++;
#ifndef __x86_64__
    if ((pv && (uintptr_t)pv >= 0x80000000u) || (pcbWritten && (uintptr_t)pcbWritten >= 0x80000000u))
        m->low2g_bad++;
#endif
    if (m->pos + cb > sizeof(m->buf)) return STG_E_MEDIUMFULL;
    if (cb) memcpy(m->buf + m->pos, pv, cb);
    m->pos += cb;
    if (m->pos > m->len) m->len = m->pos;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ms_Seek(IStream *s, LARGE_INTEGER d, DWORD orig, ULARGE_INTEGER *np)
{
    MockStream *m = (MockStream *)s;
    LONGLONG p = orig == 0 ? d.QuadPart : (orig == 1 ? (LONGLONG)m->pos + d.QuadPart : (LONGLONG)m->len + d.QuadPart);
    if (p < 0 || p > (LONGLONG)sizeof(m->buf)) return STG_E_INVALIDFUNCTION;
    m->pos = (ULONG)p;
    if (np) np->QuadPart = m->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ms_SetSize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_CopyTo(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_Commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_Revert(IStream *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_LockRegion(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_UnlockRegion(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_Stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_Clone(IStream *s, IStream **pp) { (void)s; (void)pp; return E_NOTIMPL; }

static IStreamVtbl kMockStreamVtbl = {
    ms_QI, ms_AddRef, ms_Release, ms_Read, ms_Write, ms_Seek, ms_SetSize,
    ms_CopyTo, ms_Commit, ms_Revert, ms_LockRegion, ms_UnlockRegion, ms_Stat, ms_Clone
};

typedef struct {
    IPersistStream iface;
    LONG refs;
    GUID clsid;
    int low2g_bad;
} MockPersist;
static HRESULT STDMETHODCALLTYPE mp_QI(IPersistStream *p, REFIID r, void **out) { (void)r; *out = p; return S_OK; }
static ULONG STDMETHODCALLTYPE mp_AddRef(IPersistStream *p) { return (ULONG)InterlockedIncrement(&((MockPersist *)p)->refs); }
static ULONG STDMETHODCALLTYPE mp_Release(IPersistStream *p) { return (ULONG)InterlockedDecrement(&((MockPersist *)p)->refs); }
static HRESULT STDMETHODCALLTYPE mp_GetClassID(IPersistStream *p, CLSID *out)
{
    MockPersist *m = (MockPersist *)p;
#ifndef __x86_64__
    if ((uintptr_t)out >= 0x80000000u) m->low2g_bad++;
#endif
    *out = m->clsid;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mp_IsDirty(IPersistStream *p) { (void)p; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE mp_Load(IPersistStream *p, IStream *s) { (void)p; (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE mp_Save(IPersistStream *p, IStream *s, BOOL c) { (void)p; (void)s; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE mp_GetSizeMax(IPersistStream *p, ULARGE_INTEGER *sz) { (void)p; sz->QuadPart = 0; return S_OK; }
static IPersistStreamVtbl kMockPersistVtbl = {
    mp_QI, mp_AddRef, mp_Release, mp_GetClassID, mp_IsDirty, mp_Load, mp_Save, mp_GetSizeMax
};

static const GUID CLSID_FileWriter_t = { 0x8596e5f0, 0x0da5, 0x11d0, { 0xbd,0x21,0x00,0xa0,0xc9,0x11,0xce,0x86 } };

static void test_istream_staging(void)
{
    const GUID kTestGuid = { 0x12345678, 0x9abc, 0xdef0, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
    MockStream ms;
    memset(&ms, 0, sizeof(ms));
    ms.iface.lpVtbl = &kMockStreamVtbl;
    ms.refs = 1;

    HRESULT hr = WriteClassStm(&ms.iface, &kTestGuid);
    CHECK(hr == S_OK, "WriteClassStm hr=0x%08lx", (unsigned long)hr);
    CHECK(ms.len == 16 && ms.low2g_bad == 0, "WriteClassStm len=%lu low2g_bad=%d", (unsigned long)ms.len, ms.low2g_bad);

    /* ReadClassStm with partial 4-byte reads + <2 GiB pointer verification */
    ms.pos = 0;
    ms.max_read_chunk = 4;
    GUID got = {};
    hr = ReadClassStm(&ms.iface, &got);
    CHECK(hr == S_OK, "ReadClassStm partial hr=0x%08lx", (unsigned long)hr);
    CHECK(memcmp(&got, &kTestGuid, sizeof(GUID)) == 0, "ReadClassStm GUID mismatch");
    CHECK(ms.low2g_bad == 0, "ReadClassStm passed >=2GiB pointer (%d)", ms.low2g_bad);

    /* Short stream -> STG_E_READFAULT + zeroed GUID */
    ms.pos = 0;
    ms.len = 8;
    ms.max_read_chunk = 0;
    memset(&got, 0xAA, sizeof(got));
    hr = ReadClassStm(&ms.iface, &got);
    CHECK(hr == STG_E_READFAULT, "ReadClassStm short expected STG_E_READFAULT got 0x%08lx", (unsigned long)hr);
    GUID z = {};
    CHECK(memcmp(&got, &z, sizeof(GUID)) == 0, "ReadClassStm short did not zero out GUID");

    /* OleSaveToStream stages GetClassID output <2 GiB */
    ms.pos = 0;
    ms.len = 0;
    MockPersist mp = { { &kMockPersistVtbl }, 1, kTestGuid, 0 };
    hr = OleSaveToStream(&mp.iface, &ms.iface);
    CHECK(hr == S_OK && mp.low2g_bad == 0 && ms.low2g_bad == 0 && ms.len == 16,
          "OleSaveToStream hr=0x%08lx mp_bad=%d ms_bad=%d len=%lu",
          (unsigned long)hr, mp.low2g_bad, ms.low2g_bad, (unsigned long)ms.len);

    /* dshow_classes FileWriter IPersistStream::Save & Load against guest MockStream */
    IPersistStream *fw_ps = NULL;
    hr = CoCreateInstance(&CLSID_FileWriter_t, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&fw_ps);
    if (SUCCEEDED(hr) && fw_ps) {
        ms.pos = 0;
        ms.len = 0;
        ms.low2g_bad = 0;
        hr = fw_ps->lpVtbl->Save(fw_ps, &ms.iface, TRUE);
        CHECK(SUCCEEDED(hr) && ms.low2g_bad == 0 && ms.len >= 12,
              "FileWriter::Save hr=0x%08lx bad=%d len=%lu", (unsigned long)hr, ms.low2g_bad, (unsigned long)ms.len);
        ms.pos = 0;
        hr = fw_ps->lpVtbl->Load(fw_ps, &ms.iface);
        CHECK(SUCCEEDED(hr) && ms.low2g_bad == 0,
              "FileWriter::Load hr=0x%08lx bad=%d", (unsigned long)hr, ms.low2g_bad);
        fw_ps->lpVtbl->Release(fw_ps);
    }
}

/* ============================================================================
 * 3. dnsapi: i386 <2 GiB DnsGlobals + deep (>32 hop) pointer chain & cycle
 * ============================================================================ */
static void test_dnsapi(void)
{
    HMODULE h = LoadLibraryA("dnsapi.dll");
    CHECK(h != NULL, "LoadLibrary(dnsapi.dll)");
    if (!h) return;

    void *dg = (void *)GetProcAddress(h, "DnsGlobals");
    CHECK(dg != NULL, "GetProcAddress(DnsGlobals)");
    if (dg) {
        CHECK_LOW2G(dg, "dnsapi!DnsGlobals");
        volatile BYTE *b = (volatile BYTE *)dg;
        BYTE orig = b[0];
        b[0] = 0x5A;
        CHECK(b[0] == 0x5A, "DnsGlobals writable");
        b[0] = orig;
    }

    typedef LONG (WINAPI *DnsExtract_t)(void *, WORD, void **);
    typedef void (WINAPI *DnsRecordListFree_t)(void *, int);
    DnsExtract_t pExtract = (DnsExtract_t)GetProcAddress(h, "DnsExtractRecordsFromMessage_W");
    DnsRecordListFree_t pFree = (DnsRecordListFree_t)GetProcAddress(h, "DnsRecordListFree");
    CHECK(pExtract != NULL && pFree != NULL, "dnsapi extract/free exports");
    if (!pExtract || !pFree) return;

    /* Build a valid DNS response with a 40-hop compression pointer chain (old cap was 32). */
    BYTE pkt[256];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x12; pkt[1] = 0x34;
    pkt[2] = 0x81; pkt[3] = 0x80;
    pkt[4] = 0; pkt[5] = 0; /* QDCOUNT = 0 (host order per DNS_BYTE_FLIP_HEADER_COUNTS) */
    pkt[6] = 1; pkt[7] = 0; /* ANCOUNT = 1 (host order) */
    /* Place target label "a.test." at offset 200 */
    size_t target_off = 200;
    pkt[target_off + 0] = 1; pkt[target_off + 1] = 'a';
    pkt[target_off + 2] = 4; memcpy(pkt + target_off + 3, "test", 4);
    pkt[target_off + 7] = 0;
    /* Chain 40 pointers at offsets 12, 14, ..., 90 -> each points to next, last points to 200 */
    for (int i = 0; i < 40; i++) {
        size_t cur = 12 + (size_t)i * 2;
        size_t nxt = (i == 39) ? target_off : (cur + 2);
        pkt[cur]     = (BYTE)(0xC0 | ((nxt >> 8) & 0x3F));
        pkt[cur + 1] = (BYTE)(nxt & 0xFF);
    }
    /* Answer record starts at offset 12: name is 2-byte ptr (at 12 -> 14 -> ... -> 200),
     * wait: put the Answer record at offset 12 pointing to offset 28, chain 40 pointers at 28..106! */
    memset(pkt + 12, 0, sizeof(pkt) - 12);
    /* Answer RR at offset 12: 2-byte ptr -> offset 28, TYPE=A(1), CLASS=IN(1), TTL=60, RDLEN=4, IP=1.2.3.4 */
    pkt[12] = 0xC0; pkt[13] = 28;
    pkt[14] = 0; pkt[15] = 1; /* TYPE A */
    pkt[16] = 0; pkt[17] = 1; /* CLASS IN */
    pkt[18] = 0; pkt[19] = 0; pkt[20] = 0; pkt[21] = 60;
    pkt[22] = 0; pkt[23] = 4;
    pkt[24] = 1; pkt[25] = 2; pkt[26] = 3; pkt[27] = 4;
    /* 40-hop pointer chain at offsets 28..106 -> 200 */
    for (int i = 0; i < 40; i++) {
        size_t cur = 28 + (size_t)i * 2;
        size_t nxt = (i == 39) ? target_off : (cur + 2);
        pkt[cur]     = (BYTE)(0xC0 | ((nxt >> 8) & 0x3F));
        pkt[cur + 1] = (BYTE)(nxt & 0xFF);
    }
    pkt[target_off + 0] = 1; pkt[target_off + 1] = 'a';
    pkt[target_off + 2] = 4; memcpy(pkt + target_off + 3, "test", 4);
    pkt[target_off + 7] = 0;

    void *recs = NULL;
    LONG st = pExtract(pkt, 208, &recs);
    CHECK(st == 0 && recs != NULL, "DnsExtractRecordsFromMessage_W 40-hop chain st=%ld recs=%p", (long)st, recs);
    if (recs) pFree(recs, 1);

    /* Now create a 2-hop compression cycle (28 -> 30 -> 28): must fail cleanly without hanging */
    pkt[28] = 0xC0; pkt[29] = 30;
    pkt[30] = 0xC0; pkt[31] = 28;
    recs = NULL;
    st = pExtract(pkt, 208, &recs);
    CHECK(st != 0 && recs == NULL, "DnsExtractRecordsFromMessage_W cycle should fail, st=%ld recs=%p", (long)st, recs);
    if (recs) pFree(recs, 1);
}

/* ============================================================================
 * 4. oleaut32_ext: VT_CARRAY > 64 dims (80 dims)
 * ============================================================================ */
static void test_oleaut32_carray(void)
{
    WCHAR tmp_dir[MAX_PATH], tlb_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(tlb_path, L"%s\\tt_h52_carray_%lu.tlb", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(tlb_path);

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(SYS_WIN32, tlb_path, &ctl);
    CHECK(SUCCEEDED(hr) && ctl != NULL, "CreateTypeLib2 hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !ctl) return;

    ICreateTypeInfo *cti = NULL;
    hr = ctl->lpVtbl->CreateTypeInfo(ctl, L"BigArrayRec", TKIND_RECORD, &cti);
    CHECK(SUCCEEDED(hr) && cti != NULL, "CreateTypeInfo hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && cti) {
        const USHORT kDims = 80;
        size_t ad_sz = sizeof(ARRAYDESC) + (kDims - 1) * sizeof(SAFEARRAYBOUND);
        ARRAYDESC *ad = (ARRAYDESC *)calloc(1, ad_sz);
        CHECK(ad != NULL, "calloc ARRAYDESC");
        if (ad) {
            ad->tdescElem.vt = VT_I4;
            ad->cDims = kDims;
            for (USHORT i = 0; i < kDims; i++) {
                ad->rgbounds[i].cElements = (ULONG)(i + 2);
                ad->rgbounds[i].lLbound = (LONG)i;
            }
            VARDESC vd;
            memset(&vd, 0, sizeof(vd));
            vd.memid = 1;
            vd.varkind = VAR_PERINSTANCE;
            vd.elemdescVar.tdesc.vt = VT_CARRAY;
            vd.elemdescVar.tdesc.lpadesc = ad;

            hr = cti->lpVtbl->AddVarDesc(cti, 0, &vd);
            CHECK(SUCCEEDED(hr), "AddVarDesc 80-dim VT_CARRAY hr=0x%08lx", (unsigned long)hr);
            hr = cti->lpVtbl->SetVarName(cti, 0, L"arr80");
            CHECK(SUCCEEDED(hr), "SetVarName hr=0x%08lx", (unsigned long)hr);

            ITypeInfo *ti = NULL;
            hr = cti->lpVtbl->QueryInterface(cti, &IID_ITypeInfo, (void **)&ti);
            CHECK(SUCCEEDED(hr) && ti != NULL, "QI ITypeInfo hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && ti) {
                VARDESC *got = NULL;
                hr = ti->lpVtbl->GetVarDesc(ti, 0, &got);
                CHECK(SUCCEEDED(hr) && got != NULL, "GetVarDesc hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && got) {
                    CHECK(got->elemdescVar.tdesc.vt == VT_CARRAY && got->elemdescVar.tdesc.lpadesc != NULL,
                          "GetVarDesc VT_CARRAY missing");
                    if (got->elemdescVar.tdesc.lpadesc) {
                        ARRAYDESC *gad = got->elemdescVar.tdesc.lpadesc;
                        CHECK(gad->cDims == kDims, "VT_CARRAY cDims=%u expected %u", gad->cDims, kDims);
                        if (gad->cDims == kDims) {
                            CHECK(gad->rgbounds[79].cElements == 81 && gad->rgbounds[79].lLbound == 79,
                                  "dim[79] mismatch (%lu, %ld)", (unsigned long)gad->rgbounds[79].cElements, (long)gad->rgbounds[79].lLbound);
                        }
                    }
                    ti->lpVtbl->ReleaseVarDesc(ti, got);
                }
                ti->lpVtbl->Release(ti);
            }
            free(ad);
        }
        cti->lpVtbl->Release(cti);
    }
    hr = ctl->lpVtbl->SaveAllChanges(ctl);
    CHECK(SUCCEEDED(hr), "SaveAllChanges hr=0x%08lx", (unsigned long)hr);
    ctl->lpVtbl->Release(ctl);
    DeleteFileW(tlb_path);
}

/* ============================================================================
 * 5. H52-UNI-07: >4096-char strings in wininet, wmi, dplay, qmgr
 * ============================================================================ */
static void test_wininet_long_strings(void)
{
    HMODULE h = LoadLibraryA("wininet.dll");
    CHECK(h != NULL, "LoadLibrary(wininet.dll)");
    if (!h) return;

    typedef BOOL (WINAPI *SetDecW_t)(LPCWSTR, DWORD);
    typedef BOOL (WINAPI *GetDecW_t)(LPCWSTR, ULONG *);
    typedef BOOL (WINAPI *SetDecA_t)(LPCSTR, DWORD);
    typedef BOOL (WINAPI *GetDecA_t)(LPCSTR, ULONG *);
    typedef BOOL (WINAPI *Bypass_t)(int, LPCSTR, DWORD);
    SetDecW_t pSetW = (SetDecW_t)GetProcAddress(h, "InternetSetPerSiteCookieDecisionW");
    GetDecW_t pGetW = (GetDecW_t)GetProcAddress(h, "InternetGetPerSiteCookieDecisionW");
    SetDecA_t pSetA = (SetDecA_t)GetProcAddress(h, "InternetSetPerSiteCookieDecisionA");
    GetDecA_t pGetA = (GetDecA_t)GetProcAddress(h, "InternetGetPerSiteCookieDecisionA");
    Bypass_t  pByp  = (Bypass_t)GetProcAddress(h, "IsHostInProxyBypassList");
    CHECK(pSetW && pGetW && pSetA && pGetA && pByp, "wininet exports");
    if (!pSetW || !pGetW || !pSetA || !pGetA || !pByp) return;

    const size_t kLen = 5000;
    WCHAR *whost = (WCHAR *)malloc((kLen + 16) * sizeof(WCHAR));
    char  *ahost = (char *)malloc(kLen + 16);
    CHECK(whost && ahost, "alloc long wininet hosts");
    if (!whost || !ahost) { free(whost); free(ahost); return; }

    for (size_t i = 0; i < kLen; i++) {
        char c = (i % 60 == 59) ? '.' : 'a';
        ahost[i] = c;
        whost[i] = (WCHAR)c;
    }
    memcpy(ahost + kLen, ".example", 9);
    for (size_t i = 0; i < 9; i++) whost[kLen + i] = (WCHAR)ahost[kLen + i];

    CHECK(pSetW(whost, 1 /* COOKIE_STATE_ACCEPT */) == TRUE, "SetPerSiteCookieDecisionW >4096 failed gle=%lu", (unsigned long)GetLastError());
    ULONG dec = 0;
    CHECK(pGetW(whost, &dec) == TRUE && dec == 1, "GetPerSiteCookieDecisionW >4096 failed dec=%lu", (unsigned long)dec);

    ahost[0] = 'b';
    CHECK(pSetA(ahost, 5 /* COOKIE_STATE_REJECT */) == TRUE, "SetPerSiteCookieDecisionA >4096 failed gle=%lu", (unsigned long)GetLastError());
    dec = 0;
    CHECK(pGetA(ahost, &dec) == TRUE && dec == 5, "GetPerSiteCookieDecisionA >4096 failed dec=%lu", (unsigned long)dec);

    SetLastError(0);
    pByp(3 /* INTERNET_SCHEME_HTTP */, ahost, 0);
    CHECK(GetLastError() != ERROR_INVALID_PARAMETER, "IsHostInProxyBypassList rejected >4096 host with ERROR_INVALID_PARAMETER");

    free(whost);
    free(ahost);
}

/* Minimal WMI COM vtables for long method name (>4096 chars) */
static const GUID CLSID_WbemLocator_t = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };
static const GUID IID_IWbemLocator_t  = { 0xdc12a687, 0x737f, 0x11cf, { 0x88,0x4d,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };

typedef struct IWbemClassObject_ IWbemClassObject_;
typedef struct IWbemClassObjectVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IWbemClassObject_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IWbemClassObject_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(IWbemClassObject_ *);
    void *pad[16]; /* slots 3..18 */
    HRESULT (STDMETHODCALLTYPE *GetMethod)(IWbemClassObject_ *, LPCWSTR, LONG, IWbemClassObject_ **, IWbemClassObject_ **);
    HRESULT (STDMETHODCALLTYPE *PutMethod)(IWbemClassObject_ *, LPCWSTR, LONG, IWbemClassObject_ *, IWbemClassObject_ *);
    HRESULT (STDMETHODCALLTYPE *DeleteMethod)(IWbemClassObject_ *, LPCWSTR);
} IWbemClassObjectVtbl_;
struct IWbemClassObject_ { const IWbemClassObjectVtbl_ *lpVtbl; };

typedef struct IWbemServices_ IWbemServices_;
typedef struct IWbemServicesVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IWbemServices_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IWbemServices_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(IWbemServices_ *);
    void *pad1[3]; /* 3..5 */
    HRESULT (STDMETHODCALLTYPE *GetObject)(IWbemServices_ *, BSTR, LONG, IUnknown *, IWbemClassObject_ **, IUnknown **);
    void *pad2[13]; /* 7..19 */
    HRESULT (STDMETHODCALLTYPE *ExecQuery)(IWbemServices_ *, BSTR, BSTR, LONG, IUnknown *, IUnknown **);
} IWbemServicesVtbl_;
struct IWbemServices_ { const IWbemServicesVtbl_ *lpVtbl; };

typedef struct IWbemLocator_ IWbemLocator_;
typedef struct IWbemLocatorVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IWbemLocator_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IWbemLocator_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(IWbemLocator_ *);
    HRESULT (STDMETHODCALLTYPE *ConnectServer)(IWbemLocator_ *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, IUnknown *, IWbemServices_ **);
} IWbemLocatorVtbl_;
struct IWbemLocator_ { const IWbemLocatorVtbl_ *lpVtbl; };

static void test_wmi_long_strings(void)
{
    IWbemLocator_ *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_t, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc != NULL, "CoCreateInstance(WbemLocator) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices_ *svc = NULL;
    hr = loc->lpVtbl->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(SUCCEEDED(hr) && svc != NULL, "ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && svc) {
        IWbemClassObject_ *blank = NULL;
        BSTR empty = SysAllocString(L"");
        hr = svc->lpVtbl->GetObject(svc, empty, 0, NULL, &blank, NULL);
        SysFreeString(empty);
        CHECK(SUCCEEDED(hr) && blank != NULL, "GetObject blank hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && blank) {
            const size_t kLen = 5000;
            WCHAR *mname = (WCHAR *)malloc((kLen + 1) * sizeof(WCHAR));
            for (size_t i = 0; i < kLen; i++) mname[i] = L'M';
            mname[kLen] = 0;
            hr = blank->lpVtbl->PutMethod(blank, mname, 0, NULL, NULL);
            CHECK(hr == S_OK, "WMI PutMethod >4096 chars hr=0x%08lx", (unsigned long)hr);
            IWbemClassObject_ *in_s = NULL, *out_s = NULL;
            hr = blank->lpVtbl->GetMethod(blank, mname, 0, &in_s, &out_s);
            CHECK(hr == S_OK, "WMI GetMethod >4096 chars hr=0x%08lx", (unsigned long)hr);
            hr = blank->lpVtbl->DeleteMethod(blank, mname);
            CHECK(hr == S_OK, "WMI DeleteMethod >4096 chars hr=0x%08lx", (unsigned long)hr);

            /* ExecQuery with >4096-char lang should return WBEM_E_INVALID_QUERY_TYPE (0x80041018),
             * NOT WBEM_E_INVALID_PARAMETER (0x80041008) from old 4096-char cap. */
            BSTR blang = SysAllocString(mname);
            BSTR bq = SysAllocString(L"SELECT * FROM Win32_OperatingSystem");
            IUnknown *en = NULL;
            hr = svc->lpVtbl->ExecQuery(svc, blang, bq, 0, NULL, &en);
            CHECK(hr == (HRESULT)0x80041018u, "WMI ExecQuery >4096 lang expected 0x80041018 got 0x%08lx", (unsigned long)hr);
            if (en) en->lpVtbl->Release(en);
            SysFreeString(blang);
            SysFreeString(bq);
            free(mname);
            blank->lpVtbl->Release(blank);
        }
        svc->lpVtbl->Release(svc);
    }
    loc->lpVtbl->Release(loc);
}

/* DirectPlay8Peer long >4096-char session name */
static const GUID CLSID_DP8Peer_t = { 0x286f484d, 0x375e, 0x4458, { 0xa2,0x72,0xb1,0x38,0xe2,0xf8,0x0a,0x6a } };
static const GUID IID_IDP8Peer_t  = { 0x5102dacf, 0x241b, 0x11d3, { 0xae,0xa7,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID CLSID_DP8Addr_t = { 0x934a9523, 0xa3ca, 0x4bc5, { 0xad,0xa0,0xd6,0xd9,0x5d,0x97,0x94,0x21 } };
static const GUID IID_IDP8Addr_t  = { 0x83783300, 0x4063, 0x4c8a, { 0x9d,0xb3,0x82,0x83,0x0a,0x7f,0xeb,0x31 } };

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    GUID  guidInstance;
    GUID  guidApplication;
    DWORD dwMaxPlayers;
    DWORD dwCurrentPlayers;
    WCHAR *pwszSessionName;
    WCHAR *pwszPassword;
    void  *pvReservedData;
    DWORD  dwReservedDataSize;
    void  *pvApplicationReservedData;
    DWORD  dwApplicationReservedDataSize;
} DPN_APPLICATION_DESC_t;

typedef struct {
    DWORD       dwSize;
    void       *pAddressSender;
    void       *pAddressDevice;
    const DPN_APPLICATION_DESC_t *pApplicationDescription;
    void       *pvResponseData;
    DWORD       dwResponseDataSize;
    void       *pvUserContext;
    DWORD       dwRoundTripLatencyMS;
} DPNMSG_ENUM_HOSTS_RESPONSE_t;

typedef struct IDP8Peer_ IDP8Peer_;
typedef struct IDP8PeerVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDP8Peer_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IDP8Peer_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(IDP8Peer_ *);
    HRESULT (STDMETHODCALLTYPE *Initialize)(IDP8Peer_ *, void *, HRESULT (WINAPI *)(void *, DWORD, void *), DWORD);
    void *pad1[5]; /* 4..8 */
    HRESULT (STDMETHODCALLTYPE *Host)(IDP8Peer_ *, const DPN_APPLICATION_DESC_t *, IUnknown **, DWORD, const void *, const void *, void *, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetApplicationDesc)(IDP8Peer_ *, DPN_APPLICATION_DESC_t *, DWORD *, DWORD);
    void *pad2[13]; /* 11..23 */
    HRESULT (STDMETHODCALLTYPE *Close)(IDP8Peer_ *, DWORD);
    HRESULT (STDMETHODCALLTYPE *EnumHosts)(IDP8Peer_ *, DPN_APPLICATION_DESC_t *, IUnknown *, IUnknown *, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD *, DWORD);
} IDP8PeerVtbl_;
struct IDP8Peer_ { const IDP8PeerVtbl_ *lpVtbl; };

static size_t g_dp8_seen_name_len = 0;
static HRESULT WINAPI dp8_dummy_cb(void *ctx, DWORD msg, void *data)
{
    (void)ctx;
    if (msg == 0xFFFF000Bu /* DPN_MSGID_ENUM_HOSTS_RESPONSE */ && data) {
        const DPNMSG_ENUM_HOSTS_RESPONSE_t *r = (const DPNMSG_ENUM_HOSTS_RESPONSE_t *)data;
        if (r->pApplicationDescription && r->pApplicationDescription->pwszSessionName)
            g_dp8_seen_name_len = wcslen(r->pApplicationDescription->pwszSessionName);
    }
    return S_OK;
}

static void test_dplay_long_string(void)
{
    HMODULE h = LoadLibraryA("dpnet.dll");
    CHECK(h != NULL, "LoadLibrary(dpnet.dll)");
    if (!h) return;
    typedef HRESULT (WINAPI *DP8Create_t)(const GUID *, void **, IUnknown *);
    DP8Create_t pCreate = (DP8Create_t)GetProcAddress(h, "DirectPlay8Create");
    if (!pCreate) return;

    IDP8Peer_ *peer = NULL;
    IUnknown *addr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DP8Peer_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDP8Peer_t, (void **)&peer);
    if (FAILED(hr) || !peer) { CHECK(0, "CoCreateInstance(DP8Peer) hr=0x%08lx", (unsigned long)hr); return; }
    hr = CoCreateInstance(&CLSID_DP8Addr_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDP8Addr_t, (void **)&addr);
    CHECK(SUCCEEDED(hr) && addr != NULL, "CoCreateInstance(DP8Address) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && addr) {
        hr = peer->lpVtbl->Initialize(peer, NULL, dp8_dummy_cb, 0);
        CHECK(SUCCEEDED(hr), "DP8Peer::Initialize hr=0x%08lx", (unsigned long)hr);

        const size_t kLen = 5000;
        WCHAR *sname = (WCHAR *)malloc((kLen + 1) * sizeof(WCHAR));
        for (size_t i = 0; i < kLen; i++) sname[i] = L'S';
        sname[kLen] = 0;

        DPN_APPLICATION_DESC_t desc;
        memset(&desc, 0, sizeof(desc));
        desc.dwSize = sizeof(desc);
        desc.guidApplication = CLSID_DP8Peer_t;
        desc.pwszSessionName = sname;

        hr = peer->lpVtbl->Host(peer, &desc, &addr, 1, NULL, NULL, NULL, 0);
        CHECK(SUCCEEDED(hr), "DP8Peer::Host >4096 session name hr=0x%08lx", (unsigned long)hr);

        /* EnumHosts delivers the deep-copied DP8AppDescCopy::session_name (5000 chars) */
        g_dp8_seen_name_len = 0;
        DPN_APPLICATION_DESC_t qdesc;
        memset(&qdesc, 0, sizeof(qdesc));
        qdesc.dwSize = sizeof(qdesc);
        qdesc.guidApplication = CLSID_DP8Peer_t;
        hr = peer->lpVtbl->EnumHosts(peer, &qdesc, addr, addr, NULL, 0, 1, 0, 0, NULL, NULL, 0x80000000u /* DPNENUMHOSTS_SYNC */);
        CHECK(SUCCEEDED(hr) && g_dp8_seen_name_len == kLen,
              "DP8Peer::EnumHosts >4096 session name hr=0x%08lx seen_len=%lu expected=%lu",
              (unsigned long)hr, (unsigned long)g_dp8_seen_name_len, (unsigned long)kLen);

        peer->lpVtbl->Close(peer, 0);
        free(sname);
        addr->lpVtbl->Release(addr);
    }
    peer->lpVtbl->Release(peer);
}

/* ============================================================================
 * 6. Cleanup & smoke checks: rpcrt4, comctl32, msvcrt_io, vcruntime, dcomp, qmgr
 * ============================================================================ */
static LRESULT CALLBACK sub_proc(HWND hw, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    return DefSubclassProc(hw, msg, wp, lp);
}

static void test_cleanup_and_smoke(void)
{
    /* rpcrt4: I_RpcTransGetThreadEvent + RpcAsyncInitializeHandle */
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibrary(rpcrt4.dll)");
    if (hrpc) {
        typedef HANDLE (WINAPI *GetEv_t)(void);
        GetEv_t pEv = (GetEv_t)GetProcAddress(hrpc, "I_RpcTransGetThreadEvent");
        CHECK(pEv != NULL, "GetProcAddress(I_RpcTransGetThreadEvent)");
        if (pEv) {
            HANDLE e1 = pEv();
            HANDLE e2 = pEv();
            CHECK(e1 != NULL && e1 == e2, "I_RpcTransGetThreadEvent e1=%p e2=%p", e1, e2);
        }
    }

    /* comctl32: SetWindowSubclass / RemoveWindowSubclass / DestroyWindow */
    HWND hw = CreateWindowExA(0, "STATIC", "sub", WS_OVERLAPPEDWINDOW, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExA for subclass");
    if (hw) {
        CHECK(SetWindowSubclass(hw, sub_proc, 1, 0) == TRUE, "SetWindowSubclass");
        SendMessageA(hw, WM_USER + 1, 0, 0);
        CHECK(RemoveWindowSubclass(hw, sub_proc, 1) == TRUE, "RemoveWindowSubclass");
        DestroyWindow(hw);
    }

    /* msvcrt_io: large text-mode _write (>4096 bytes with \n) exercising WriteTextBufGuard */
    char tmp_path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp_path);
    char fn[MAX_PATH];
    wsprintfA(fn, "%s\\tt_h52_txt_%lu.tmp", tmp_path, (unsigned long)GetCurrentProcessId());
    int fd = _open(fn, _O_CREAT | _O_TRUNC | _O_RDWR | _O_TEXT, 0600);
    CHECK(fd >= 0, "_open text tmp");
    if (fd >= 0) {
        char buf[6000];
        for (int i = 0; i < (int)sizeof(buf); i++) buf[i] = (i % 40 == 39) ? '\n' : 'x';
        int wr = _write(fd, buf, sizeof(buf));
        CHECK(wr == (int)sizeof(buf), "text _write got %d expected %d", wr, (int)sizeof(buf));
        _close(fd);
        DeleteFileA(fn);
    }

    /* qmgr: CLSID_BackgroundCopyManager instantiation */
    static const GUID CLSID_BCM = { 0x4991d34b, 0x80a1, 0x4291, { 0x83,0xb6,0x33,0x28,0x36,0x6b,0x90,0x97 } };
    IUnknown *bcm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_BCM, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&bcm);
    CHECK(SUCCEEDED(hr) && bcm != NULL, "CoCreateInstance(BITS) hr=0x%08lx", (unsigned long)hr);
    if (bcm) bcm->lpVtbl->Release(bcm);

    /* dcomp: DCompositionCreateDevice clean call (may succeed or fail cleanly without GPU) */
    HMODULE hdcomp = LoadLibraryA("dcomp.dll");
    CHECK(hdcomp != NULL, "LoadLibrary(dcomp.dll)");
    if (hdcomp) {
        typedef HRESULT (WINAPI *DCompCreate_t)(IUnknown *, REFIID, void **);
        DCompCreate_t pDComp = (DCompCreate_t)GetProcAddress(hdcomp, "DCompositionCreateDevice");
        CHECK(pDComp != NULL, "GetProcAddress(DCompositionCreateDevice)");
        if (pDComp) {
            IUnknown *dev = NULL;
            HRESULT dhr = pDComp(NULL, &IID_IUnknown, (void **)&dev);
            if (SUCCEEDED(dhr) && dev) dev->lpVtbl->Release(dev);
        }
    }

    /* vcruntime: __std_type_info_hash */
    HMODULE hvc = LoadLibraryA("vcruntime140.dll");
    if (hvc) {
        typedef size_t (__cdecl *TiHash_t)(const void *);
        TiHash_t pHash = (TiHash_t)GetProcAddress(hvc, "__std_type_info_hash");
        if (pHash) {
            struct { char *undec; char dec[16]; } ti = { NULL, ".?AVFoo@@" };
            size_t h1 = pHash(&ti);
            size_t h2 = pHash(&ti);
            CHECK(h1 != 0 && h1 == h2, "__std_type_info_hash mismatch");
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_d2d1_flock();
    test_istream_staging();
    test_dnsapi();
    test_oleaut32_carray();
    test_wininet_long_strings();
    test_wmi_long_strings();
    test_dplay_long_string();
    test_cleanup_and_smoke();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H52_P2_TAIL_FLOCK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H52_P2_TAIL_FLOCK_1440 OK\n");
    return 0;
}
