/*
 * Dual-arch regression test for Bug Hunt 51 P0s (H51-COM-01/02/03, H51-UNI-01, H51-AV-02/03):
 *   1. H51-AV-02 (gdi_ddi_local_ext.cpp): EngEraseSurface snapshot & fault-safe fill under
 *      bad/RO/racing pvBits & cjBits.
 *   2. H51-AV-02 (rpcrt4_ext.cpp): long_from_ndr / long_array_from_ndr / I_RpcReallocPipeBuffer
 *      snapshot & fault-safe copy on valid and bad/RO guest pointers.
 *   3. H51-COM-03 (mfplat.cpp, mfwriter.cpp): IMFCollection::GetElement RO *out & mid-AddRef
 *      VirtualProtect->PAGE_READONLY rollback + SEH unwind; MFCreateSinkWriterFromURL RO *out.
 *   4. H51-UNI-01 (shlwapi_ext.cpp, mshtml_script.cpp): PropertyBag::Write VariantBox SEH unwind
 *      without leaking val; MSHTML script host smoke teardown.
 *   5. H51-COM-02 (dplay.cpp): DirectPlay4 async EnumSessions + rapid Release() race.
 *   6. H51-AV-03 (util/com_slots.h, util/istream_read.h): IStream single-fetch vtable/slot
 *      under racing vtable pointer mutation (zero host SIGSEGV / unvalidated call).
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define EXC_H51_1 0xE0510001u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h51_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H51_1) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* ---- 1. EngEraseSurface (H51-AV-02) ---- */
typedef struct {
    void *dhsurf;
    HANDLE hsurf;
    void *dhpdev;
    void *hdev;
    LONG cx, cy;
    ULONG cjBits;
    void *pvBits;
    void *pvScan0;
    LONG lDelta;
    ULONG iUniq;
    ULONG iBitmapFormat;
    USHORT iType;
    USHORT fjBitmap;
} TestEngSurfObj;

typedef struct {
    volatile LONG stop;
    TestEngSurfObj *surf;
    void *good_buf;
    void *ro_buf;
} EraseRaceCtx;

static DWORD WINAPI erase_race_thread(void *arg)
{
    EraseRaceCtx *c = (EraseRaceCtx *)arg;
    unsigned n = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        n++;
        c->surf->pvBits = (n & 1u) ? c->ro_buf : c->good_buf;
        c->surf->cjBits = (n & 2u) ? 0x01000000u : 4096u;
    }
    return 0;
}

static void test_eng_erase_surface(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    typedef BOOL (WINAPI *pfn_EngEraseSurface)(void *, const RECT *, ULONG);
    pfn_EngEraseSurface fn = gdi ? (pfn_EngEraseSurface)GetProcAddress(gdi, "EngEraseSurface") : NULL;
    CHECK(fn != NULL, "EngEraseSurface export missing");
    if (!fn) return;

    BYTE *rw = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(rw && ro, "VirtualAlloc failed");
    if (!rw || !ro) return;

    RECT r = { 0, 0, 32, 32 };
    TestEngSurfObj s;
    memset(&s, 0, sizeof(s));
    memset(rw, 0xCC, 8192);
    s.pvBits = rw;
    s.cjBits = 4096;
    CHECK(fn(&s, &r, 0) != FALSE, "EngEraseSurface zero fill failed");
    CHECK(rw[0] == 0 && rw[4095] == 0 && rw[4096] == 0xCC, "EngEraseSurface zero fill mismatch");

    CHECK(fn(&s, &r, 0x5Au) != FALSE, "EngEraseSurface 0x5A fill failed");
    CHECK(rw[0] == 0x5A && rw[4095] == 0x5A && rw[4096] == 0xCC, "EngEraseSurface 0x5A fill mismatch");

    /* Read-only and unmapped pvBits must not crash */
    s.pvBits = ro;
    s.cjBits = 4096;
    fn(&s, &r, 0);
    fn(&s, &r, 0x33u);
    s.pvBits = (void *)(uintptr_t)0x1000u;
    s.cjBits = 4096;
    fn(&s, &r, 0);
    g_pass++;

    /* Racing double-fetch test */
    EraseRaceCtx ctx = { 0, &s, rw, ro };
    HANDLE th = CreateThread(NULL, 0, erase_race_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    if (th) {
        for (int i = 0; i < 400; i++) {
            fn(&s, &r, (i & 1) ? 0u : 0x77u);
        }
        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        g_pass++;
    }

    VirtualFree(rw, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ---- 2. rpcrt4 *_from_ndr & I_RpcReallocPipeBuffer (H51-AV-02) ---- */
typedef struct {
    void *Handle;
    unsigned long DataRepresentation;
    void *Buffer;
    unsigned int BufferLength;
    unsigned int ProcNum;
    void *TransferSyntax;
    void *RpcInterfaceInformation;
    void *ReservedForRuntime;
    void *ManagerEpv;
    void *ImportContext;
    unsigned long RpcFlags;
} TestRpcMsg;

static void test_rpc_from_ndr(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    typedef void (WINAPI *pfn_long_from_ndr)(TestRpcMsg *, ULONG *);
    typedef void (WINAPI *pfn_long_array_from_ndr)(TestRpcMsg *, ULONG, ULONG, ULONG *);
    typedef LONG (WINAPI *pfn_realloc_pipe)(TestRpcMsg *, unsigned int);
    pfn_long_from_ndr fn_long = rpc ? (pfn_long_from_ndr)GetProcAddress(rpc, "long_from_ndr") : NULL;
    pfn_long_array_from_ndr fn_arr = rpc ? (pfn_long_array_from_ndr)GetProcAddress(rpc, "long_array_from_ndr") : NULL;
    pfn_realloc_pipe fn_realloc = rpc ? (pfn_realloc_pipe)GetProcAddress(rpc, "I_RpcReallocPipeBuffer") : NULL;
    CHECK(fn_long && fn_arr && fn_realloc, "rpcrt4 exports missing");
    if (!fn_long || !fn_arr || !fn_realloc) return;

    ULONG wire[4] = { 0x11223344u, 0x55667788u, 0x99AABBCCu, 0xDDEEFF00u };
    ULONG out[4] = { 0, 0, 0, 0 };
    TestRpcMsg msg;
    memset(&msg, 0, sizeof(msg));
    msg.Buffer = wire;
    msg.BufferLength = sizeof(wire);
    fn_long(&msg, &out[0]);
    CHECK(out[0] == 0x11223344u && msg.Buffer == &wire[1], "long_from_ndr failed");

    fn_arr(&msg, 1, 4, out);
    CHECK(out[1] == 0x55667788u && out[2] == 0x99AABBCCu && out[3] == 0xDDEEFF00u, "long_array_from_ndr failed");

    /* Bad / RO targets & buffers must not crash */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc RO failed");
    if (ro) {
        msg.Buffer = (void *)(uintptr_t)0x1000u;
        fn_long(&msg, &out[0]);
        msg.Buffer = wire;
        fn_long(&msg, (ULONG *)ro);
        /* Read-only RPC_MESSAGE must not overwrite target */
        ULONG sentinel = 0xCAFEBABEu;
        fn_long((TestRpcMsg *)ro, &sentinel);
        CHECK(sentinel == 0xCAFEBABEu, "long_from_ndr mutated target on RO msg: 0x%lx", (unsigned long)sentinel);
        LONG st = fn_realloc((TestRpcMsg *)ro, 64);
        CHECK(st != 0, "I_RpcReallocPipeBuffer accepted RO msg: %ld", st);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
}

/* ---- 3. mfplat IMFCollection::GetElement & mfreadwrite MFCreateSinkWriterFromURL (H51-COM-03) ---- */
typedef struct ProtMock ProtMock;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ProtMock *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ProtMock *);
    ULONG   (WINAPI *Release)(ProtMock *);
} ProtMockVtbl;

struct ProtMock {
    const ProtMockVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG addref_calls;
    volatile LONG release_calls;
    void *flip_page_ro;
    int raise_on_addref;
};

static HRESULT WINAPI pm_qi(ProtMock *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI pm_addref(ProtMock *s)
{
    InterlockedIncrement(&s->addref_calls);
    if (s->raise_on_addref) RaiseException(EXC_H51_1, 0, 0, NULL);
    ULONG r = (ULONG)InterlockedIncrement(&s->refs);
    if (s->flip_page_ro) {
        DWORD oldp = 0;
        VirtualProtect(s->flip_page_ro, 4096, PAGE_READONLY, &oldp);
    }
    return r;
}
static ULONG WINAPI pm_release(ProtMock *s)
{
    InterlockedIncrement(&s->release_calls);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static const ProtMockVtbl g_pm_vtbl = { pm_qi, pm_addref, pm_release };

typedef struct FakeMFCollection FakeMFCollection;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeMFCollection *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeMFCollection *);
    ULONG   (WINAPI *Release)(FakeMFCollection *);
    HRESULT (WINAPI *GetElementCount)(FakeMFCollection *, DWORD *);
    HRESULT (WINAPI *GetElement)(FakeMFCollection *, DWORD, IUnknown **);
    HRESULT (WINAPI *AddElement)(FakeMFCollection *, IUnknown *);
} FakeMFCollectionVtbl;
struct FakeMFCollection { const FakeMFCollectionVtbl *lpVtbl; };

static void test_mfplat_and_mfwriter(void)
{
    HMODULE mf = LoadLibraryA("mfplat.dll");
    typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
    typedef HRESULT (WINAPI *pfn_MFCreateCollection)(FakeMFCollection **);
    pfn_MFStartup fn_start = mf ? (pfn_MFStartup)GetProcAddress(mf, "MFStartup") : NULL;
    pfn_MFShutdown fn_stop = mf ? (pfn_MFShutdown)GetProcAddress(mf, "MFShutdown") : NULL;
    pfn_MFCreateCollection fn_col = mf ? (pfn_MFCreateCollection)GetProcAddress(mf, "MFCreateCollection") : NULL;
    CHECK(fn_start && fn_stop && fn_col, "mfplat exports missing");
    if (fn_start && fn_stop && fn_col) {
        HRESULT hr = fn_start(0x00020070u, 0);
        CHECK(SUCCEEDED(hr), "MFStartup failed hr=0x%lx", (unsigned long)hr);
        FakeMFCollection *col = NULL;
        hr = fn_col(&col);
        CHECK(SUCCEEDED(hr) && col != NULL, "MFCreateCollection failed hr=0x%lx", (unsigned long)hr);
        if (col) {
            ProtMock m = { &g_pm_vtbl, 1, 0, 0, NULL, 0 };
            hr = col->lpVtbl->AddElement(col, (IUnknown *)&m);
            CHECK(SUCCEEDED(hr) && m.refs == 2, "AddElement failed hr=0x%lx refs=%ld", (unsigned long)hr, m.refs);

            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(page != NULL, "VirtualAlloc failed");
            if (page) {
                /* Pre-RO out pointer must fail upfront without calling AddRef */
                DWORD oldp = 0;
                VirtualProtect(page, 4096, PAGE_READONLY, &oldp);
                LONG before_ar = m.addref_calls;
                hr = col->lpVtbl->GetElement(col, 0, (IUnknown **)page);
                CHECK(hr == E_POINTER && m.addref_calls == before_ar,
                      "GetElement pre-RO hr=0x%lx ar=%ld/%ld", (unsigned long)hr, m.addref_calls, before_ar);

                /* Writable out pointer flipped to RO inside AddRef() must roll back ref and return E_POINTER */
                VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                m.flip_page_ro = page;
                LONG refs_before = m.refs;
                hr = col->lpVtbl->GetElement(col, 0, (IUnknown **)page);
                m.flip_page_ro = NULL;
                CHECK(hr == E_POINTER && m.refs == refs_before,
                      "GetElement post-AddRef RO hr=0x%lx refs=%ld/%ld", (unsigned long)hr, m.refs, refs_before);

                /* SEH inside AddRef() must unwind cleanly without leaking UnkBox */
                VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                m.raise_on_addref = 1;
                int caught = 0;
                RUN_CATCH(caught, { col->lpVtbl->GetElement(col, 0, (IUnknown **)page); });
                m.raise_on_addref = 0;
                CHECK(caught == 1 && m.refs == refs_before, "GetElement SEH caught=%d refs=%ld/%ld", caught, m.refs, refs_before);

                VirtualFree(page, 0, MEM_RELEASE);
            }
            col->lpVtbl->Release(col);
            CHECK(m.refs == 1, "Collection release leaked mock ref=%ld", m.refs);
        }
        fn_stop();
    }

    HMODULE mfrw = LoadLibraryA("mfreadwrite.dll");
    typedef HRESULT (WINAPI *pfn_CreateWriter)(const WCHAR *, void *, void *, void **);
    pfn_CreateWriter fn_w = mfrw ? (pfn_CreateWriter)GetProcAddress(mfrw, "MFCreateSinkWriterFromURL") : NULL;
    CHECK(fn_w != NULL, "MFCreateSinkWriterFromURL export missing");
    if (fn_w) {
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (ro) {
            HRESULT hr = fn_w(L"test.mp4", NULL, NULL, (void **)ro);
            CHECK(hr == E_POINTER, "MFCreateSinkWriterFromURL RO out hr=0x%lx", (unsigned long)hr);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }
}

/* ---- 4. shlwapi PropertyBag::Write SEH unwind & mshtml smoke (H51-UNI-01) ---- */
static const GUID IID_IPropertyBag_local = { 0x55272a00, 0x42cb, 0x11ce, { 0x81,0x35,0x00,0xaa,0x00,0x4b,0xb8,0x51 } };

typedef struct FakePropBag FakePropBag;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakePropBag *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakePropBag *);
    ULONG   (WINAPI *Release)(FakePropBag *);
    HRESULT (WINAPI *Read)(FakePropBag *, LPCOLESTR, VARIANT *, void *);
    HRESULT (WINAPI *Write)(FakePropBag *, LPCOLESTR, VARIANT *);
} FakePropBagVtbl;
struct FakePropBag { const FakePropBagVtbl *lpVtbl; };

static void test_shlwapi_and_mshtml(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    typedef HRESULT (WINAPI *pfn_SHCreatePropertyBagOnMemory)(DWORD, const GUID *, void **);
    pfn_SHCreatePropertyBagOnMemory fn_bag = shl ? (pfn_SHCreatePropertyBagOnMemory)GetProcAddress(shl, "SHCreatePropertyBagOnMemory") : NULL;
    CHECK(fn_bag != NULL, "SHCreatePropertyBagOnMemory missing");
    if (fn_bag) {
        FakePropBag *bag = NULL;
        HRESULT hr = fn_bag(2 /* STGM_READWRITE */, &IID_IPropertyBag_local, (void **)&bag);
        CHECK(SUCCEEDED(hr) && bag != NULL, "SHCreatePropertyBagOnMemory failed hr=0x%lx", (unsigned long)hr);
        if (bag) {
            ProtMock m = { &g_pm_vtbl, 1, 0, 0, NULL, 1 };
            VARIANT v;
            VariantInit(&v);
            v.vt = VT_UNKNOWN;
            v.punkVal = (IUnknown *)&m;
            int caught = 0;
            RUN_CATCH(caught, { bag->lpVtbl->Write(bag, L"k", &v); });
            CHECK(caught == 1 && m.refs == 1, "PropertyBag::Write SEH caught=%d refs=%ld", caught, m.refs);

            m.raise_on_addref = 0;
            hr = bag->lpVtbl->Write(bag, L"k", &v);
            CHECK(SUCCEEDED(hr) && m.refs == 2, "PropertyBag::Write ok hr=0x%lx refs=%ld", (unsigned long)hr, m.refs);
            bag->lpVtbl->Release(bag);
            CHECK(m.refs == 1, "PropertyBag::Release leaked mock refs=%ld", m.refs);
        }
    }

    /* Smoke-check mshtml HTMLDocument creation + teardown */
    static const GUID CLSID_HTMLDocument_local = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
    IUnknown *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument_local, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance(HTMLDocument) hr=0x%lx", (unsigned long)hr);
    if (doc) doc->lpVtbl->Release(doc);
}

/* ---- 5. dplay async EnumSessions + rapid Release race (H51-COM-02) ---- */
static const GUID IID_IDirectPlay4_local = { 0x0ab1c530, 0x4745, 0x11d1, { 0xa7,0xa1,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID DPSPGUID_TCPIP_local   = { 0x36E95EE0, 0x8577, 0x11cf, { 0x96,0x0C,0x00,0x80,0xC7,0x53,0x4E,0x82 } };

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    GUID guidInstance;
    GUID guidApplication;
    DWORD dwMaxPlayers;
    DWORD dwCurrentPlayers;
    const WCHAR *lpszSessionName;
    const WCHAR *lpszPassword;
    DWORD_PTR dwReserved1;
    DWORD_PTR dwReserved2;
    DWORD_PTR dwUser1;
    DWORD_PTR dwUser2;
    DWORD_PTR dwUser3;
    DWORD_PTR dwUser4;
} TestDpSessionDesc2;

typedef BOOL (WINAPI *pfn_EnumSessionsCb)(const TestDpSessionDesc2 *, DWORD *, DWORD, void *);
static BOOL WINAPI dummy_enum_cb(const TestDpSessionDesc2 *d, DWORD *to, DWORD flags, void *ctx)
{
    (void)d; (void)to; (void)flags; (void)ctx;
    return FALSE;
}

typedef struct FakeDP4 FakeDP4;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeDP4 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeDP4 *);
    ULONG   (WINAPI *Release)(FakeDP4 *);
    void *pad[10]; /* slots 3..12 */
    HRESULT (WINAPI *EnumSessions)(FakeDP4 *, TestDpSessionDesc2 *, DWORD, pfn_EnumSessionsCb, void *, DWORD); /* slot 13 */
} FakeDP4Vtbl;
struct FakeDP4 { const FakeDP4Vtbl *lpVtbl; };

static void test_dplay_async_release(void)
{
    HMODULE dp = LoadLibraryA("dplayx.dll");
    typedef HRESULT (WINAPI *pfn_DirectPlayCreate)(const GUID *, void **, void *);
    pfn_DirectPlayCreate fn_dp = dp ? (pfn_DirectPlayCreate)GetProcAddress(dp, "DirectPlayCreate") : NULL;
    CHECK(fn_dp != NULL, "DirectPlayCreate missing");
    if (!fn_dp) return;

    int ok_iters = 0;
    for (int i = 0; i < 6; i++) {
        IUnknown *dp1 = NULL;
        HRESULT hr = fn_dp(&DPSPGUID_TCPIP_local, (void **)&dp1, NULL);
        if (FAILED(hr) || !dp1) continue;
        FakeDP4 *dp4 = NULL;
        hr = dp1->lpVtbl->QueryInterface(dp1, &IID_IDirectPlay4_local, (void **)&dp4);
        dp1->lpVtbl->Release(dp1);
        if (FAILED(hr) || !dp4) continue;
        TestDpSessionDesc2 sd;
        memset(&sd, 0, sizeof(sd));
        sd.dwSize = sizeof(sd);
        /* DPENUMSESSIONS_ASYNC = 0x10 */
        dp4->lpVtbl->EnumSessions(dp4, &sd, 50, dummy_enum_cb, NULL, 0x10u);
        /* Immediately Release() while async_enum_worker is live */
        dp4->lpVtbl->Release(dp4);
        ok_iters++;
    }
    CHECK(ok_iters == 6, "dplay async enum/release completed %d/6", ok_iters);
}

/* ---- 6. IStream single-fetch vtable/slot under racing vtable swap (H51-AV-03) ---- */
typedef struct FakeStm FakeStm;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeStm *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeStm *);
    ULONG   (WINAPI *Release)(FakeStm *);
    HRESULT (WINAPI *Read)(FakeStm *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(FakeStm *, const void *, ULONG, ULONG *);
} FakeStmVtbl;
struct FakeStm {
    const FakeStmVtbl * volatile lpVtbl;
};

static HRESULT WINAPI fs_qi(FakeStm *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI fs_ar(FakeStm *s) { (void)s; return 2; }
static ULONG   WINAPI fs_rel(FakeStm *s) { (void)s; return 1; }
static HRESULT WINAPI fs_read(FakeStm *s, void *pv, ULONG cb, ULONG *pcb)
{
    (void)s; (void)pv; (void)cb;
    if (pcb) *pcb = 0;
    return S_FALSE;
}
static HRESULT WINAPI fs_write(FakeStm *s, const void *pv, ULONG cb, ULONG *pcb)
{
    (void)s; (void)pv; (void)cb;
    if (pcb) *pcb = 0;
    return E_FAIL;
}
static const FakeStmVtbl g_good_stm_vtbl = { fs_qi, fs_ar, fs_rel, fs_read, fs_write };
static const FakeStmVtbl g_null_read_vtbl = { fs_qi, fs_ar, fs_rel, NULL, fs_write };

typedef struct {
    volatile LONG stop;
    FakeStm *stm;
} StmRaceCtx;

static DWORD WINAPI stm_race_thread(void *arg)
{
    StmRaceCtx *c = (StmRaceCtx *)arg;
    unsigned n = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        n++;
        if ((n & 3u) == 0) c->stm->lpVtbl = &g_good_stm_vtbl;
        else if ((n & 3u) == 1) c->stm->lpVtbl = &g_null_read_vtbl;
        else if ((n & 3u) == 2) c->stm->lpVtbl = NULL;
        else c->stm->lpVtbl = (const FakeStmVtbl *)(uintptr_t)0x1000u;
    }
    return 0;
}

static void test_istream_single_fetch(void)
{
    FakeStm stm = { &g_null_read_vtbl };
    void *obj = NULL;
    HRESULT hr = CoUnmarshalInterface((IStream *)&stm, &IID_IUnknown, &obj);
    CHECK(FAILED(hr) && obj == NULL, "CoUnmarshalInterface with NULL Read slot succeeded? hr=0x%lx", (unsigned long)hr);

    stm.lpVtbl = &g_good_stm_vtbl;
    StmRaceCtx ctx = { 0, &stm };
    HANDLE th = CreateThread(NULL, 0, stm_race_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread stm_race failed");
    if (th) {
        for (int i = 0; i < 600; i++) {
            obj = NULL;
            hr = CoUnmarshalInterface((IStream *)&stm, &IID_IUnknown, &obj);
            if (obj) ((IUnknown *)obj)->lpVtbl->Release((IUnknown *)obj);
        }
        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        g_pass++;
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    PVOID veh = AddVectoredExceptionHandler(1, h51_veh);

    test_eng_erase_surface();
    test_rpc_from_ndr();
    test_mfplat_and_mfwriter();
    test_shlwapi_and_mshtml();
    test_dplay_async_release();
    test_istream_single_fetch();

    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    printf("test_h51_p0_com1_av2_1440: pass=%d fail=%d\n", g_pass, g_fail);
    if (g_fail != 0) return 1;
    printf("TEST_H51_P0_COM1_AV2_1440 OK\n");
    return 0;
}
