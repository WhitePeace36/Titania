/*
 * Regression tests for Hunt 52 Wave w-h52-p1-com4-uni3:
 *  1. H52-COM-04: chained-SEH destroy() for MF Attributes, Node, Topology, and EventGen.
 *  2. H52-COM-06/07: chained-SEH destroy() for SAPI (SpResourceManager, SpVoice/SpEventQueue)
 *     and ADO (ADOParameter, ADOCommand), plus SpEventQueue handle-slot ABA safety.
 *  3. H52-UNI-03: <2 GiB guest-staged IStream/IMFByteStream helpers:
 *     - shlwapi SHCreateMemStream::CopyTo partial-write loop (no tail-byte drop),
 *     - gdiplus GdipRecordMetafileStream / GdipConvertToEmfPlusToStream partial-write staging,
 *     - d3drm IDirect3DRMMeshBuilder::Load(FROMSTREAM) guest-staged Read,
 *     - mfreadwrite MFCreateSourceReaderFromByteStream guest-staged Read.
 *  4. H52-AV-07/09/10 + ole32_ext:702 + audio:3670:
 *     - msxml6 XMLHTTP60 getResponseHeader/getAllResponseHeaders RO BSTR*,
 *     - ole32 ClassMoniker::RelativePathTo RO pp + UtGetDvtd32Info boundary,
 *     - audio IAudioStreamVolume::GetChannelCount RO pp,
 *     - d3dcompiler D3DCompile ineg->itof/utof pass.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <propidl.h>
#include <setjmp.h>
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

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static const DWORD kTestSehCode = 0xE0521440u;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == kTestSehCode) {
        g_seh_armed = 0;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *alloc_ro_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    memset(p, 0xCC, 4096);
    DWORD oldp = 0;
    VirtualProtect(p, 4096, PAGE_READONLY, &oldp);
    return p;
}

/* ---- Guest COM object that raises SEH once on Release ---- */
typedef struct UnwindUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    LONG releases;
    volatile LONG *raise_budget;
} UnwindUnk;

static HRESULT WINAPI uu_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        iface->lpVtbl->AddRef(iface);
        *ppv = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI uu_addref(IUnknown *iface)
{
    UnwindUnk *self = (UnwindUnk *)iface;
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI uu_release(IUnknown *iface)
{
    UnwindUnk *self = (UnwindUnk *)iface;
    InterlockedIncrement(&self->releases);
    LONG r = InterlockedDecrement(&self->refs);
    if (self->raise_budget && InterlockedDecrement(self->raise_budget) == 0)
        RaiseException(kTestSehCode, 0, 0, NULL);
    return (ULONG)r;
}
static const IUnknownVtbl g_uu_vtbl = { uu_qi, uu_addref, uu_release };

static const GUID kAttr1 = { 0x52144001, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0x01 } };
static const GUID kAttr2 = { 0x52144002, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0x02 } };

/* =========================================================================
 * 1. H52-COM-04: Chained-SEH destroy on MF Attributes, Node, Topology
 * ========================================================================= */
static void test_mf_chained_seh_destroy(void)
{
    HMODULE mfp = LoadLibraryW(L"mfplat.dll");
    HMODULE mf = LoadLibraryW(L"mf.dll");
    CHECK(mfp && mf, "LoadLibrary mfplat/mf failed");
    if (!mfp || !mf) {
        if (mfp) FreeLibrary(mfp);
        if (mf) FreeLibrary(mf);
        return;
    }

    typedef HRESULT (WINAPI *pfn_CreateAttrs)(void **, UINT32);
    typedef HRESULT (WINAPI *pfn_CreateTopo)(void **);
    typedef HRESULT (WINAPI *pfn_CreateNode)(DWORD, void **);
    pfn_CreateAttrs fnAttrs = (pfn_CreateAttrs)GetProcAddress(mfp, "MFCreateAttributes");
    pfn_CreateTopo fnTopo = (pfn_CreateTopo)GetProcAddress(mf, "MFCreateTopology");
    pfn_CreateNode fnNode = (pfn_CreateNode)GetProcAddress(mf, "MFCreateTopologyNode");
    CHECK(fnAttrs && fnTopo && fnNode, "MF exports missing");
    if (!fnAttrs || !fnTopo || !fnNode) { FreeLibrary(mf); FreeLibrary(mfp); return; }

    /* 1a. Attributes::destroy: 2 guest IUnknowns; first Release raises SEH, retry must still release second */
    void *attrs = NULL;
    HRESULT hr = fnAttrs(&attrs, 4);
    CHECK(SUCCEEDED(hr) && attrs, "MFCreateAttributes failed: 0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && attrs) {
        typedef HRESULT (WINAPI *pfn_SetUnk)(void *, const GUID *, IUnknown *);
        typedef ULONG (WINAPI *pfn_Rel)(void *);
        void **vt = *(void ***)attrs;
        pfn_SetUnk set_unk = (pfn_SetUnk)vt[27]; /* IMFAttributes::SetUnknown */
        pfn_Rel rel = (pfn_Rel)vt[2];

        volatile LONG budget = 1;
        UnwindUnk u1 = { &g_uu_vtbl, 1, 0, &budget };
        UnwindUnk u2 = { &g_uu_vtbl, 1, 0, &budget };
        CHECK(SUCCEEDED(set_unk(attrs, &kAttr1, (IUnknown *)&u1)), "Attributes SetUnknown #1 failed");
        CHECK(SUCCEEDED(set_unk(attrs, &kAttr2, (IUnknown *)&u2)), "Attributes SetUnknown #2 failed");
        CHECK(u1.refs == 2 && u2.refs == 2, "Attributes refs expected 2,2 got %ld,%ld", (long)u1.refs, (long)u2.refs);

        int caught = 0;
        if (setjmp(g_seh_jb) == 0) {
            g_seh_armed = 1;
            rel(attrs);
            g_seh_armed = 0;
        } else {
            caught = 1;
        }
        CHECK(caught == 1, "Attributes::destroy did not propagate SEH");
        CHECK(u1.refs == 1 && u2.refs == 1,
              "Attributes::destroy leaked COM attr across SEH: u1=%ld u2=%ld", (long)u1.refs, (long)u2.refs);
    }

    /* 1b. Topology + Node::destroy: SetObject(u1) + attribute(u2) + Topology attribute(u3) */
    void *topo = NULL, *node = NULL;
    hr = fnTopo(&topo);
    CHECK(SUCCEEDED(hr) && topo, "MFCreateTopology failed: 0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && topo) {
        hr = fnNode(1 /* MF_TOPOLOGY_SOURCESTREAM_NODE */, &node);
        CHECK(SUCCEEDED(hr) && node, "MFCreateTopologyNode failed: 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && node) {
            typedef HRESULT (WINAPI *pfn_SetUnk)(void *, const GUID *, IUnknown *);
            typedef HRESULT (WINAPI *pfn_SetObj)(void *, IUnknown *);
            typedef HRESULT (WINAPI *pfn_AddNode)(void *, void *);
            typedef ULONG (WINAPI *pfn_Rel)(void *);
            void **nvt = *(void ***)node;
            void **tvt = *(void ***)topo;

            volatile LONG budget = 1;
            UnwindUnk u1 = { &g_uu_vtbl, 1, 0, &budget };
            UnwindUnk u2 = { &g_uu_vtbl, 1, 0, &budget };
            UnwindUnk u3 = { &g_uu_vtbl, 1, 0, &budget };
            CHECK(SUCCEEDED(((pfn_SetObj)nvt[33])(node, (IUnknown *)&u1)), "Node SetObject failed");
            CHECK(SUCCEEDED(((pfn_SetUnk)nvt[27])(node, &kAttr1, (IUnknown *)&u2)), "Node SetUnknown failed");
            CHECK(SUCCEEDED(((pfn_SetUnk)tvt[27])(topo, &kAttr2, (IUnknown *)&u3)), "Topo SetUnknown failed");
            CHECK(SUCCEEDED(((pfn_AddNode)tvt[34])(topo, node)), "Topo AddNode failed");
            ((pfn_Rel)nvt[2])(node); /* Topology holds sole ref to node */

            int caught = 0;
            if (setjmp(g_seh_jb) == 0) {
                g_seh_armed = 1;
                ((pfn_Rel)tvt[2])(topo);
                g_seh_armed = 0;
            } else {
                caught = 1;
            }
            CHECK(caught == 1, "Topology::destroy did not propagate SEH");
            CHECK(u1.refs == 1 && u2.refs == 1 && u3.refs == 1,
                  "Topology/Node::destroy leaked refs across SEH: u1=%ld u2=%ld u3=%ld",
                  (long)u1.refs, (long)u2.refs, (long)u3.refs);
        } else {
            typedef ULONG (WINAPI *pfn_Rel)(void *);
            ((pfn_Rel)(*(void ***)topo)[2])(topo);
        }
    }

    FreeLibrary(mf);
    FreeLibrary(mfp);
}

/* =========================================================================
 * 2. H52-COM-06/07: SAPI SpResourceManager/SpVoice/SpEventQueue & ADO
 * ========================================================================= */
static const GUID T_CLSID_SpResourceManager = { 0x96749373, 0x3391, 0x11D2, { 0x9E,0xE3,0x00,0xC0,0x4F,0x79,0x73,0x96 } };
static const GUID T_IID_ISpResourceManager  = { 0x93384E18, 0x5014, 0x43D5, { 0xAD,0xBB,0xA7,0x8E,0x05,0x59,0x26,0xBD } };
static const GUID T_CLSID_SpVoice           = { 0x96749377, 0x3391, 0x11D2, { 0x9E,0xE3,0x00,0xC0,0x4F,0x79,0x73,0x96 } };
static const GUID T_IID_ISpVoice            = { 0x6C44DF74, 0x72B9, 0x4992, { 0xA1,0xEC,0xEF,0x99,0x6E,0x04,0x22,0xD4 } };
static const GUID T_CLSID_ADOParameter      = { 0x0000050B, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID T_IID__Parameter          = { 0x0000050C, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };

static void test_sapi_ado_destroy_and_aba(void)
{
    /* 2a. SpResourceManagerObj: 2 guest objects; first Release raises SEH, retry drains second */
    void *rm = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_SpResourceManager, NULL, CLSCTX_INPROC_SERVER, &T_IID_ISpResourceManager, &rm);
    CHECK(SUCCEEDED(hr) && rm, "CoCreateInstance(SpResourceManager) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && rm) {
        typedef HRESULT (WINAPI *pfn_SetObject)(void *, const GUID *, IUnknown *);
        typedef ULONG (WINAPI *pfn_Rel)(void *);
        void **vt = *(void ***)rm;
        volatile LONG budget = 1;
        UnwindUnk u1 = { &g_uu_vtbl, 1, 0, &budget };
        UnwindUnk u2 = { &g_uu_vtbl, 1, 0, &budget };
        CHECK(SUCCEEDED(((pfn_SetObject)vt[4])(rm, &kAttr1, (IUnknown *)&u1)), "SpRM SetObject #1 failed");
        CHECK(SUCCEEDED(((pfn_SetObject)vt[4])(rm, &kAttr2, (IUnknown *)&u2)), "SpRM SetObject #2 failed");
        int caught = 0;
        if (setjmp(g_seh_jb) == 0) {
            g_seh_armed = 1;
            ((pfn_Rel)vt[2])(rm);
            g_seh_armed = 0;
        } else {
            caught = 1;
        }
        CHECK(caught == 1, "SpResourceManager::destroy did not propagate SEH");
        CHECK(u1.refs == 1 && u2.refs == 1,
              "SpResourceManager::destroy leaked ref across SEH: u1=%ld u2=%ld", (long)u1.refs, (long)u2.refs);
    }

    /* 2b. SpVoice + SpEventQueue: handle-slot ABA safety + SEH destroy */
    void *voice = NULL;
    hr = CoCreateInstance(&T_CLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &T_IID_ISpVoice, &voice);
    CHECK(SUCCEEDED(hr) && voice, "CoCreateInstance(SpVoice) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && voice) {
        typedef HRESULT (WINAPI *pfn_SetNotifyWin32Event)(void *);
        typedef HANDLE  (WINAPI *pfn_GetNotifyEventHandle)(void *);
        typedef ULONG   (WINAPI *pfn_Rel)(void *);
        void **vt = *(void ***)voice;
        CHECK(SUCCEEDED(((pfn_SetNotifyWin32Event)vt[7])(voice)), "SetNotifyWin32Event failed");
        HANDLE ev = ((pfn_GetNotifyEventHandle)vt[9])(voice);
        CHECK(ev != NULL && ev != INVALID_HANDLE_VALUE, "GetNotifyEventHandle returned NULL");
        if (ev) {
            /* Close guest handle and immediately create a new event to attempt handle-slot reuse (ABA). */
            CloseHandle(ev);
            HANDLE replacement = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(replacement != NULL, "CreateEventW replacement failed");
            ((pfn_Rel)vt[2])(voice);
            if (replacement) {
                CHECK(SetEvent(replacement) != 0, "SpEventQueue closed unrelated replacement event (ABA!)");
                CHECK(WaitForSingleObject(replacement, 0) == WAIT_OBJECT_0, "replacement event not signaled");
                CloseHandle(replacement);
            }
        } else {
            ((pfn_Rel)vt[2])(voice);
        }
    }

    /* 2c. ADOParameterObj: VT_UNKNOWN value raising SEH on Release */
    void *param = NULL;
    hr = CoCreateInstance(&T_CLSID_ADOParameter, NULL, CLSCTX_INPROC_SERVER, &T_IID__Parameter, &param);
    CHECK(SUCCEEDED(hr) && param, "CoCreateInstance(ADOParameter) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && param) {
        typedef HRESULT (WINAPI *pfn_put_Value)(void *, VARIANT);
        typedef ULONG (WINAPI *pfn_Rel)(void *);
        void **vt = *(void ***)param; /* IUnknown(0..2), IDispatch(3..6), _ADO::get_Properties(7), get/put_Name(8,9), get/put_Value(10,11) */
        volatile LONG budget = 1;
        UnwindUnk u = { &g_uu_vtbl, 1, 0, &budget };
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_UNKNOWN;
        v.punkVal = (IUnknown *)&u;
        hr = ((pfn_put_Value)vt[11])(param, v);
        CHECK(SUCCEEDED(hr) && u.refs == 2, "ADOParameter put_Value hr=0x%08lx refs=%ld", (unsigned long)hr, (long)u.refs);
        int caught = 0;
        if (setjmp(g_seh_jb) == 0) {
            g_seh_armed = 1;
            ((pfn_Rel)vt[2])(param);
            g_seh_armed = 0;
        } else {
            caught = 1;
        }
        CHECK(caught == 1, "ADOParameter::destroy did not propagate SEH");
        CHECK(u.refs == 1, "ADOParameter::destroy refcount mismatch: %ld", (long)u.refs);
    }
}

/* =========================================================================
 * 3. H52-UNI-03: Guest-staged IStream & IMFByteStream + CopyTo partial write
 * ========================================================================= */
typedef struct PartialWriteStream {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    BYTE *buf;
    size_t cap;
    size_t len;
    ULONG max_write;
    ULONG write_calls;
    int saw_high_ptr;
} PartialWriteStream;

static HRESULT WINAPI pws_qi(IStream *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        s->lpVtbl->AddRef(s);
        *ppv = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI pws_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((PartialWriteStream *)s)->refs); }
static ULONG WINAPI pws_release(IStream *s) { return (ULONG)InterlockedDecrement(&((PartialWriteStream *)s)->refs); }
static HRESULT WINAPI pws_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    (void)s; (void)pv; (void)cb;
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT WINAPI pws_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    PartialWriteStream *self = (PartialWriteStream *)s;
    self->write_calls++;
#if !defined(_WIN64)
    if ((uintptr_t)pv >= 0x80000000u || (pcbWritten && (uintptr_t)pcbWritten >= 0x80000000u))
        self->saw_high_ptr = 1;
#endif
    ULONG take = cb > self->max_write ? self->max_write : cb;
    if (self->len + take > self->cap) {
        size_t ncap = self->cap ? self->cap * 2 : 4096;
        while (ncap < self->len + take) ncap *= 2;
        BYTE *nb = (BYTE *)realloc(self->buf, ncap);
        if (!nb) return E_OUTOFMEMORY;
        self->buf = nb;
        self->cap = ncap;
    }
    if (take) memcpy(self->buf + self->len, pv, take);
    self->len += take;
    if (pcbWritten) *pcbWritten = take;
    return S_OK;
}
static HRESULT WINAPI pws_seek(IStream *s, LARGE_INTEGER dlibMove, DWORD dwOrigin, ULARGE_INTEGER *plibNewPosition)
{
    (void)s; (void)dlibMove; (void)dwOrigin;
    if (plibNewPosition) plibNewPosition->QuadPart = 0;
    return S_OK;
}
static HRESULT WINAPI pws_setsize(IStream *s, ULARGE_INTEGER libNewSize) { (void)s; (void)libNewSize; return S_OK; }
static HRESULT WINAPI pws_copyto(IStream *s, IStream *pstm, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s; (void)pstm; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI pws_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI pws_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI pws_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI pws_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI pws_stat(IStream *s, STATSTG *st, DWORD f)
{
    (void)f;
    if (!st) return E_POINTER;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = ((PartialWriteStream *)s)->len;
    return S_OK;
}
static HRESULT WINAPI pws_clone(IStream *s, IStream **pp) { (void)s; if (pp) *pp = NULL; return E_NOTIMPL; }

static const IStreamVtbl g_pws_vtbl = {
    pws_qi, pws_addref, pws_release, pws_read, pws_write,
    pws_seek, pws_setsize, pws_copyto, pws_commit, pws_revert,
    pws_lock, pws_unlock, pws_stat, pws_clone
};

/* Custom guest ISequentialStream for d3drm::Load(FROMSTREAM) */
typedef struct ChunkReadStream {
    const ISequentialStreamVtbl *lpVtbl;
    LONG refs;
    const BYTE *data;
    size_t len;
    size_t pos;
    ULONG max_read;
    ULONG read_calls;
    int saw_high_ptr;
} ChunkReadStream;

static HRESULT WINAPI crs_qi(ISequentialStream *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream)) {
        s->lpVtbl->AddRef(s);
        *ppv = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI crs_addref(ISequentialStream *s) { return (ULONG)InterlockedIncrement(&((ChunkReadStream *)s)->refs); }
static ULONG WINAPI crs_release(ISequentialStream *s) { return (ULONG)InterlockedDecrement(&((ChunkReadStream *)s)->refs); }
static HRESULT WINAPI crs_read(ISequentialStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    ChunkReadStream *self = (ChunkReadStream *)s;
    self->read_calls++;
#if !defined(_WIN64)
    if ((uintptr_t)pv >= 0x80000000u || (pcbRead && (uintptr_t)pcbRead >= 0x80000000u))
        self->saw_high_ptr = 1;
#endif
    size_t avail = self->pos < self->len ? self->len - self->pos : 0;
    ULONG take = (ULONG)(avail < cb ? avail : cb);
    if (take > self->max_read) take = self->max_read;
    if (take) {
        memcpy(pv, self->data + self->pos, take);
        self->pos += take;
    }
    if (pcbRead) *pcbRead = take;
    return take == 0 ? S_FALSE : S_OK;
}
static HRESULT WINAPI crs_write(ISequentialStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{ (void)s; (void)pv; (void)cb; (void)pcbWritten; return E_NOTIMPL; }
static const ISequentialStreamVtbl g_crs_vtbl = { crs_qi, crs_addref, crs_release, crs_read, crs_write };

/* Custom guest IMFByteStream for mfreader WavSourceReader */
typedef struct GuestByteStream {
    void **lpVtbl;
    LONG refs;
    const BYTE *data;
    size_t len;
    size_t pos;
    ULONG read_calls;
    int saw_high_ptr;
} GuestByteStream;

static HRESULT WINAPI gbs_qi(void *s, REFIID riid, void **ppv)
{
    static const GUID kIID_IMFByteStream = { 0xad4c1b00, 0x4bf7, 0x422f, { 0x91,0x75,0x75,0x66,0x93,0xd9,0x13,0x0e } };
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IMFByteStream)) {
        InterlockedIncrement(&((GuestByteStream *)s)->refs);
        *ppv = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI gbs_addref(void *s) { return (ULONG)InterlockedIncrement(&((GuestByteStream *)s)->refs); }
static ULONG WINAPI gbs_release(void *s) { return (ULONG)InterlockedDecrement(&((GuestByteStream *)s)->refs); }
static HRESULT WINAPI gbs_getcaps(void *s, DWORD *c) { (void)s; if (!c) return E_POINTER; *c = 7; return S_OK; }
static HRESULT WINAPI gbs_getlen(void *s, UINT64 *l) { if (!l) return E_POINTER; *l = ((GuestByteStream *)s)->len; return S_OK; }
static HRESULT WINAPI gbs_setlen(void *s, UINT64 l) { (void)s; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI gbs_getpos(void *s, UINT64 *p) { if (!p) return E_POINTER; *p = ((GuestByteStream *)s)->pos; return S_OK; }
static HRESULT WINAPI gbs_setpos(void *s, UINT64 p) { ((GuestByteStream *)s)->pos = (size_t)p; return S_OK; }
static HRESULT WINAPI gbs_iseos(void *s, BOOL *e) { if (!e) return E_POINTER; *e = ((GuestByteStream *)s)->pos >= ((GuestByteStream *)s)->len; return S_OK; }
static HRESULT WINAPI gbs_read(void *s, BYTE *pb, ULONG cb, ULONG *pcbRead)
{
    GuestByteStream *self = (GuestByteStream *)s;
    self->read_calls++;
#if !defined(_WIN64)
    if ((uintptr_t)pb >= 0x80000000u || (pcbRead && (uintptr_t)pcbRead >= 0x80000000u))
        self->saw_high_ptr = 1;
#endif
    size_t avail = self->pos < self->len ? self->len - self->pos : 0;
    ULONG take = (ULONG)(avail < cb ? avail : cb);
    if (take > 17u) take = 17u;
    if (take) { memcpy(pb, self->data + self->pos, take); self->pos += take; }
    if (pcbRead) *pcbRead = take;
    return S_OK;
}
static HRESULT WINAPI gbs_notimpl(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI gbs_seek(void *s, int orig, INT64 off, DWORD fl, UINT64 *np)
{
    (void)fl;
    GuestByteStream *self = (GuestByteStream *)s;
    INT64 base = orig == 0 ? 0 : (INT64)self->pos;
    INT64 target = base + off;
    if (target < 0) target = 0;
    if ((size_t)target > self->len) target = (INT64)self->len;
    self->pos = (size_t)target;
    if (np) *np = self->pos;
    return S_OK;
}
static HRESULT WINAPI gbs_ok(void *s) { (void)s; return S_OK; }
static void *g_gbs_vtbl[18] = {
    (void *)gbs_qi, (void *)gbs_addref, (void *)gbs_release,
    (void *)gbs_getcaps, (void *)gbs_getlen, (void *)gbs_setlen,
    (void *)gbs_getpos, (void *)gbs_setpos, (void *)gbs_iseos,
    (void *)gbs_read, (void *)gbs_notimpl, (void *)gbs_notimpl,
    (void *)gbs_notimpl, (void *)gbs_notimpl, (void *)gbs_notimpl,
    (void *)gbs_seek, (void *)gbs_ok, (void *)gbs_ok
};

static void test_istream_and_bytestream_staging(void)
{
    /* 3a. shlwapi SHCreateMemStream::CopyTo partial-write loop */
    HMODULE shlw = LoadLibraryW(L"shlwapi.dll");
    CHECK(shlw != NULL, "LoadLibrary shlwapi.dll failed");
    if (shlw) {
        typedef IStream *(WINAPI *pfn_SHCreateMemStream)(const BYTE *, UINT);
        pfn_SHCreateMemStream fnMem = (pfn_SHCreateMemStream)GetProcAddress(shlw, "SHCreateMemStream");
        CHECK(fnMem != NULL, "SHCreateMemStream missing");
        if (fnMem) {
            BYTE src[5000];
            for (size_t i = 0; i < sizeof(src); i++) src[i] = (BYTE)((i * 37u + 11u) & 0xFFu);
            IStream *ms = fnMem(src, (UINT)sizeof(src));
            CHECK(ms != NULL, "SHCreateMemStream returned NULL");
            if (ms) {
                PartialWriteStream dst = { &g_pws_vtbl, 1, NULL, 0, 0, 73, 0, 0 };
                ULARGE_INTEGER cb, rd, wr;
                cb.QuadPart = sizeof(src);
                rd.QuadPart = 0;
                wr.QuadPart = 0;
                HRESULT hr = ms->lpVtbl->CopyTo(ms, (IStream *)&dst, cb, &rd, &wr);
                CHECK(SUCCEEDED(hr), "CopyTo partial-write failed: 0x%08lx", (unsigned long)hr);
                CHECK(rd.QuadPart == sizeof(src) && wr.QuadPart == sizeof(src) && dst.len == sizeof(src),
                      "CopyTo partial-write truncated: rd=%llu wr=%llu len=%zu",
                      (unsigned long long)rd.QuadPart, (unsigned long long)wr.QuadPart, dst.len);
                CHECK(dst.write_calls >= 60u, "CopyTo did not loop partial writes: calls=%lu", (unsigned long)dst.write_calls);
                CHECK(dst.saw_high_ptr == 0, "CopyTo passed >=2GiB pointer to guest IStream::Write");
                CHECK(dst.len == sizeof(src) && memcmp(dst.buf, src, sizeof(src)) == 0,
                      "CopyTo partial-write data corrupted");
                free(dst.buf);
                ms->lpVtbl->Release(ms);
            }
        }
        FreeLibrary(shlw);
    }

    /* 3b. gdiplus GdipRecordMetafileStream / GdipConvertToEmfPlusToStream partial-write staging */
    HMODULE gp = LoadLibraryW(L"gdiplus.dll");
    if (gp) {
        typedef struct { UINT32 ver; void *cb; BOOL bg; BOOL codec; } GpStartupIn;
        typedef int (WINAPI *pfn_Startup)(ULONG_PTR *, const GpStartupIn *, void *);
        typedef void (WINAPI *pfn_Shutdown)(ULONG_PTR);
        typedef int (WINAPI *pfn_RecStream)(IStream *, HDC, int, const void *, int, const WCHAR *, void **);
        typedef int (WINAPI *pfn_FromImg)(void *, void **);
        typedef int (WINAPI *pfn_DelG)(void *);
        typedef int (WINAPI *pfn_DispImg)(void *);
        typedef int (WINAPI *pfn_ConvStream)(void *, void *, INT *, IStream *, INT, const WCHAR *, void **);
        pfn_Startup fnUp = (pfn_Startup)GetProcAddress(gp, "GdiplusStartup");
        pfn_Shutdown fnDn = (pfn_Shutdown)GetProcAddress(gp, "GdiplusShutdown");
        pfn_RecStream fnRec = (pfn_RecStream)GetProcAddress(gp, "GdipRecordMetafileStream");
        pfn_FromImg fnFrom = (pfn_FromImg)GetProcAddress(gp, "GdipGetImageGraphicsContext");
        pfn_DelG fnDelG = (pfn_DelG)GetProcAddress(gp, "GdipDeleteGraphics");
        pfn_DispImg fnDisp = (pfn_DispImg)GetProcAddress(gp, "GdipDisposeImage");
        pfn_ConvStream fnConv = (pfn_ConvStream)GetProcAddress(gp, "GdipConvertToEmfPlusToStream");
        if (fnUp && fnDn && fnRec && fnFrom && fnDelG && fnDisp) {
            ULONG_PTR tok = 0;
            GpStartupIn in = { 1, NULL, FALSE, FALSE };
            if (fnUp(&tok, &in, NULL) == 0) {
                HDC hdc = CreateCompatibleDC(NULL);
                PartialWriteStream rec_stm = { &g_pws_vtbl, 1, NULL, 0, 0, 41, 0, 0 };
                void *mf_img = NULL;
                int st = fnRec((IStream *)&rec_stm, hdc, 3 /* EmfTypeEmfOnly */, NULL, 2 /* UnitPixel */, NULL, &mf_img);
                CHECK(st == 0 && mf_img != NULL, "GdipRecordMetafileStream failed: %d", st);
                if (st == 0 && mf_img) {
                    void *gfx = NULL;
                    if (fnFrom(mf_img, &gfx) == 0 && gfx) fnDelG(gfx);
                    CHECK(rec_stm.len > 0 && rec_stm.write_calls > 1u && rec_stm.saw_high_ptr == 0,
                          "GdipRecordMetafileStream staging failed: len=%zu calls=%lu high=%d",
                          rec_stm.len, (unsigned long)rec_stm.write_calls, rec_stm.saw_high_ptr);
                    if (fnConv) {
                        void *gfx2 = NULL;
                        typedef int (WINAPI *pfn_FromHdc)(HDC, void **);
                        pfn_FromHdc fnFromHdc = (pfn_FromHdc)GetProcAddress(gp, "GdipCreateFromHDC");
                        if (fnFromHdc && fnFromHdc(hdc, &gfx2) == 0 && gfx2) {
                            PartialWriteStream conv_stm = { &g_pws_vtbl, 1, NULL, 0, 0, 37, 0, 0 };
                            void *out_mf = NULL;
                            INT failed = 0;
                            int cst = fnConv(gfx2, mf_img, &failed, (IStream *)&conv_stm, 5, NULL, &out_mf);
                            CHECK(cst == 0 && out_mf != NULL, "GdipConvertToEmfPlusToStream failed: %d", cst);
                            CHECK(conv_stm.len > 0 && conv_stm.write_calls > 1u && conv_stm.saw_high_ptr == 0,
                                  "GdipConvertToEmfPlusToStream staging failed: len=%zu calls=%lu high=%d",
                                  conv_stm.len, (unsigned long)conv_stm.write_calls, conv_stm.saw_high_ptr);
                            if (out_mf) fnDisp(out_mf);
                            free(conv_stm.buf);
                            fnDelG(gfx2);
                        }
                    }
                    fnDisp(mf_img);
                }
                free(rec_stm.buf);
                if (hdc) DeleteDC(hdc);
                fnDn(tok);
            }
        }
        FreeLibrary(gp);
    }

    /* 3c. d3drm IDirect3DRMMeshBuilder::Load(FROMSTREAM) guest-staged Read */
    HMODULE d3drm = LoadLibraryW(L"d3drm.dll");
    if (d3drm) {
        typedef HRESULT (WINAPI *pfn_Create)(void **);
        pfn_Create fnCreate = (pfn_Create)GetProcAddress(d3drm, "Direct3DRMCreate");
        if (fnCreate) {
            void *rm = NULL;
            if (SUCCEEDED(fnCreate(&rm)) && rm) {
                typedef HRESULT (WINAPI *pfn_CreateMB)(void *, void **);
                typedef ULONG (WINAPI *pfn_Rel)(void *);
                void **rvt = *(void ***)rm;
                void *mb = NULL;
                /* ID3DRM1: IUnknown(0..2), CreateObject(3), CreateFrame(4), CreateMesh(5), CreateMeshBuilder(6) */
                if (SUCCEEDED(((pfn_CreateMB)rvt[6])(rm, &mb)) && mb) {
                    static const char kMinX[] =
                        "xof 0302txt 0032\nMesh { 3; 0;0;0;, 1;0;0;, 0;1;0;; 1; 3;0,1,2;; }\n";
                    ChunkReadStream crs = { &g_crs_vtbl, 1, (const BYTE *)kMinX, sizeof(kMinX) - 1, 0, 11, 0, 0 };
                    typedef HRESULT (WINAPI *pfn_Load)(void *, void *, void *, DWORD, void *, void *);
                    void **mvt = *(void ***)mb;
                    /* ID3DRMObject has 11 methods (0..10); ID3DRMMeshBuilder2::Load is slot 11 */
                    HRESULT lhr = ((pfn_Load)mvt[11])(mb, &crs, NULL, 0x04 /* D3DRMLOAD_FROMSTREAM */, NULL, NULL);
                    CHECK(SUCCEEDED(lhr), "d3drm MeshBuilder::Load(FROMSTREAM) failed: 0x%08lx", (unsigned long)lhr);
                    CHECK(crs.read_calls > 1u && crs.saw_high_ptr == 0,
                          "d3drm FROMSTREAM staging failed: calls=%lu high=%d",
                          (unsigned long)crs.read_calls, crs.saw_high_ptr);
                    ((pfn_Rel)mvt[2])(mb);
                }
                ((pfn_Rel)rvt[2])(rm);
            }
        }
        FreeLibrary(d3drm);
    }

    /* 3d. mfreadwrite MFCreateSourceReaderFromByteStream guest-staged Read (WAV fallback) */
    HMODULE mfp = LoadLibraryW(L"mfplat.dll");
    HMODULE mfrw = LoadLibraryW(L"mfreadwrite.dll");
    if (mfp && mfrw) {
        typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
        typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
        typedef HRESULT (WINAPI *pfn_SRBS)(void *, void *, void **);
        pfn_MFStartup fnStart = (pfn_MFStartup)GetProcAddress(mfp, "MFStartup");
        pfn_MFShutdown fnStop = (pfn_MFShutdown)GetProcAddress(mfp, "MFShutdown");
        pfn_SRBS fnSR = (pfn_SRBS)GetProcAddress(mfrw, "MFCreateSourceReaderFromByteStream");
        if (fnStart && fnStop && fnSR && SUCCEEDED(fnStart(0x00020070u, 0))) {
            BYTE wav[60];
            memset(wav, 0, sizeof(wav));
            memcpy(wav + 0, "RIFF", 4);
            *(uint32_t *)(wav + 4) = 52;
            memcpy(wav + 8, "WAVEfmt ", 8);
            *(uint32_t *)(wav + 16) = 16;
            *(uint16_t *)(wav + 20) = 1;     /* PCM */
            *(uint16_t *)(wav + 22) = 1;     /* 1 ch */
            *(uint32_t *)(wav + 24) = 8000;  /* 8 kHz */
            *(uint32_t *)(wav + 28) = 16000; /* avg bps */
            *(uint16_t *)(wav + 32) = 2;     /* block align */
            *(uint16_t *)(wav + 34) = 16;    /* bits */
            memcpy(wav + 36, "data", 4);
            *(uint32_t *)(wav + 40) = 16;
            GuestByteStream gbs = { g_gbs_vtbl, 1, wav, sizeof(wav), 0, 0, 0 };
            void *sr = NULL;
            HRESULT hr = fnSR(&gbs, NULL, &sr);
            CHECK(gbs.read_calls > 0u && gbs.saw_high_ptr == 0,
                  "mfreader IMFByteStream Read staging failed: hr=0x%08lx calls=%lu high=%d",
                  (unsigned long)hr, (unsigned long)gbs.read_calls, gbs.saw_high_ptr);
            if (SUCCEEDED(hr) && sr) {
                typedef ULONG (WINAPI *pfn_Rel)(void *);
                ((pfn_Rel)(*(void ***)sr)[2])(sr);
            }
            fnStop();
        }
    }
    if (mfrw) FreeLibrary(mfrw);
    if (mfp) FreeLibrary(mfp);
}

/* =========================================================================
 * 4. H52-AV-07/09/10 + ole32_ext:702 + audio:3670 + d3dcompiler
 * ========================================================================= */
static void test_av_ole32_audio_d3dc(void *ro_page)
{
    /* 4a. ole32 ClassMoniker::RelativePathTo RO pp -> E_POINTER */
    HMODULE ole = GetModuleHandleW(L"ole32.dll");
    if (!ole) ole = LoadLibraryW(L"ole32.dll");
    if (ole) {
        typedef HRESULT (WINAPI *pfn_CreateClassMoniker)(REFCLSID, IMoniker **);
        pfn_CreateClassMoniker fnCM = (pfn_CreateClassMoniker)GetProcAddress(ole, "CreateClassMoniker");
        if (fnCM) {
            IMoniker *m1 = NULL, *m2 = NULL;
            HRESULT hr1 = fnCM(&kAttr1, &m1);
            HRESULT hr2 = fnCM(&kAttr2, &m2);
            CHECK(SUCCEEDED(hr1) && SUCCEEDED(hr2) && m1 && m2, "CreateClassMoniker failed");
            if (m1 && m2) {
                HRESULT rhr = m1->lpVtbl->RelativePathTo(m1, m2, (IMoniker **)ro_page);
                CHECK(rhr == E_POINTER, "ClassMoniker::RelativePathTo RO pp expected E_POINTER got 0x%08lx", (unsigned long)rhr);
            }
            if (m1) m1->lpVtbl->Release(m1);
            if (m2) m2->lpVtbl->Release(m2);
        }

        /* 4b. ole32 UtGetDvtd32Info valid + odd/boundary tdSize */
        typedef struct {
            UINT cbConvertSize, cchDrvName, cchDevName, cchPortName;
        } DVTDINFO_T;
        typedef HRESULT (WINAPI *pfn_UtGetDvtd32Info)(const void *, DVTDINFO_T *);
        pfn_UtGetDvtd32Info fnDvtd = (pfn_UtGetDvtd32Info)GetProcAddress(ole, "UtGetDvtd32Info");
        if (fnDvtd) {
            BYTE buf[64];
            memset(buf, 0, sizeof(buf));
            /* Header is 12 bytes: tdSize(4), drvOff(2), devOff(2), portOff(2), extOff(2) */
            *(DWORD *)(buf + 0) = 20;
            *(WORD *)(buf + 4) = 12; /* "AB\0" = 6 bytes at 12..17 */
            *(WORD *)(buf + 6) = 19; /* tdSize == off + 1 -> must return cchDevName == 0 without wrap! */
            *(WCHAR *)(buf + 12) = L'A';
            *(WCHAR *)(buf + 14) = L'B';
            *(WCHAR *)(buf + 16) = 0;
            DVTDINFO_T info;
            memset(&info, 0, sizeof(info));
            HRESULT dhr = fnDvtd(buf, &info);
            CHECK(SUCCEEDED(dhr) && info.cchDrvName == 3 && info.cchDevName == 0,
                  "UtGetDvtd32Info boundary mismatch: hr=0x%08lx drv=%u dev=%u",
                  (unsigned long)dhr, info.cchDrvName, info.cchDevName);
        }
    }

    /* 4c. msxml6 XMLHTTP60 getResponseHeader/getAllResponseHeaders RO BSTR* -> E_POINTER */
    static const GUID kCLSID_XMLHTTP60 = { 0x88d96a0a, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
    static const GUID kIID_IXMLHTTPReq = { 0xed8c108d, 0x4349, 0x11d2, { 0x91,0xa4,0x00,0xc0,0x4f,0x79,0x69,0xe8 } };
    void *xh = NULL;
    HRESULT xhr = CoCreateInstance(&kCLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLHTTPReq, &xh);
    CHECK(SUCCEEDED(xhr) && xh, "CoCreateInstance(XMLHTTP60) hr=0x%08lx", (unsigned long)xhr);
    if (SUCCEEDED(xhr) && xh) {
        typedef HRESULT (WINAPI *pfn_GetHdr)(void *, BSTR, BSTR *);
        typedef HRESULT (WINAPI *pfn_GetAll)(void *, BSTR *);
        typedef ULONG (WINAPI *pfn_Rel)(void *);
        void **vt = *(void ***)xh; /* IDispatch(0..6), open(7), setRequestHeader(8), getResponseHeader(9), getAllResponseHeaders(10) */
        BSTR k = SysAllocString(L"Content-Type");
        HRESULT h1 = ((pfn_GetHdr)vt[9])(xh, k, (BSTR *)ro_page);
        HRESULT h2 = ((pfn_GetAll)vt[10])(xh, (BSTR *)ro_page);
        CHECK(h1 == E_POINTER, "getResponseHeader RO BSTR* expected E_POINTER got 0x%08lx", (unsigned long)h1);
        CHECK(h2 == E_POINTER, "getAllResponseHeaders RO BSTR* expected E_POINTER got 0x%08lx", (unsigned long)h2);
        SysFreeString(k);
        ((pfn_Rel)vt[2])(xh);
    }

    /* 4d. audio IAudioStreamVolume::GetChannelCount RO pp -> E_POINTER */
    static const GUID kCLSID_MMDevEnum = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E,0x3D,0xC4,0x57,0x92,0x91,0x69,0x2E } };
    static const GUID kIID_IMMDevEnum  = { 0xA95664D2, 0x9614, 0x4F35, { 0xA7,0x46,0xDE,0x8D,0xB6,0x36,0x17,0xE6 } };
    static const GUID kIID_IAudioCli   = { 0x1CB9AD4C, 0xDBFA, 0x4C32, { 0xB1,0x78,0xC2,0xF5,0x68,0xA7,0x03,0xB2 } };
    static const GUID kIID_IStreamVol  = { 0x93014887, 0x242D, 0x4068, { 0x8A,0x15,0xCF,0x5E,0x93,0xB9,0x0F,0xE3 } };
    void *en = NULL;
    if (SUCCEEDED(CoCreateInstance(&kCLSID_MMDevEnum, NULL, CLSCTX_INPROC_SERVER, &kIID_IMMDevEnum, &en)) && en) {
        typedef HRESULT (WINAPI *pfn_GetDef)(void *, int, int, void **);
        typedef HRESULT (WINAPI *pfn_Act)(void *, REFIID, DWORD, void *, void **);
        typedef HRESULT (WINAPI *pfn_GetMix)(void *, void **);
        typedef HRESULT (WINAPI *pfn_Init)(void *, int, DWORD, INT64, INT64, const void *, const GUID *);
        typedef HRESULT (WINAPI *pfn_GetSvc)(void *, REFIID, void **);
        typedef HRESULT (WINAPI *pfn_GetCh)(void *, UINT32 *);
        typedef ULONG (WINAPI *pfn_Rel)(void *);
        void *dev = NULL;
        if (SUCCEEDED(((pfn_GetDef)(*(void ***)en)[4])(en, 0, 0, &dev)) && dev) {
            void *ac = NULL;
            if (SUCCEEDED(((pfn_Act)(*(void ***)dev)[3])(dev, &kIID_IAudioCli, CLSCTX_ALL, NULL, &ac)) && ac) {
                void *wfx = NULL;
                if (SUCCEEDED(((pfn_GetMix)(*(void ***)ac)[8])(ac, &wfx)) && wfx) {
                    if (SUCCEEDED(((pfn_Init)(*(void ***)ac)[3])(ac, 0, 0, 200000, 0, wfx, NULL))) {
                        void *sv = NULL;
                        if (SUCCEEDED(((pfn_GetSvc)(*(void ***)ac)[14])(ac, &kIID_IStreamVol, &sv)) && sv) {
                            HRESULT ro_hr = ((pfn_GetCh)(*(void ***)sv)[3])(sv, (UINT32 *)ro_page);
                            UINT32 ch = 0;
                            HRESULT ok_hr = ((pfn_GetCh)(*(void ***)sv)[3])(sv, &ch);
                            CHECK(ro_hr == E_POINTER, "StreamVolume::GetChannelCount RO expected E_POINTER got 0x%08lx", (unsigned long)ro_hr);
                            CHECK(SUCCEEDED(ok_hr) && ch > 0, "StreamVolume::GetChannelCount valid failed: hr=0x%08lx ch=%u", (unsigned long)ok_hr, ch);
                            ((pfn_Rel)(*(void ***)sv)[2])(sv);
                        }
                    }
                    CoTaskMemFree(wfx);
                }
                ((pfn_Rel)(*(void ***)ac)[2])(ac);
            }
            ((pfn_Rel)(*(void ***)dev)[2])(dev);
        }
        ((pfn_Rel)(*(void ***)en)[2])(en);
    }

    /* 4e. d3dcompiler D3DCompile exercising ineg->itof/utof pass */
    HMODULE d3dc = LoadLibraryW(L"d3dcompiler_47.dll");
    if (d3dc) {
        typedef HRESULT (WINAPI *pfn_D3DCompile)(const void *, SIZE_T, const char *, const void *, void *,
                                                 const char *, const char *, UINT, UINT, void **, void **);
        pfn_D3DCompile fnComp = (pfn_D3DCompile)GetProcAddress(d3dc, "D3DCompile");
        if (fnComp) {
            static const char kHlsl[] =
                "float4 main(int4 a : TEXCOORD0) : SV_Target { int4 b = -a; return float4(b); }\n";
            void *code = NULL, *errs = NULL;
            HRESULT chr = fnComp(kHlsl, sizeof(kHlsl) - 1, "test.hlsl", NULL, NULL, "main", "ps_4_0", 0, 0, &code, &errs);
            CHECK(SUCCEEDED(chr) && code != NULL, "D3DCompile ineg->itof shader failed: 0x%08lx", (unsigned long)chr);
            if (code) {
                typedef ULONG (WINAPI *pfn_Rel)(void *);
                ((pfn_Rel)(*(void ***)code)[2])(code);
            }
            if (errs) {
                typedef ULONG (WINAPI *pfn_Rel)(void *);
                ((pfn_Rel)(*(void ***)errs)[2])(errs);
            }
        }
        FreeLibrary(d3dc);
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: 0x%08lx", (unsigned long)hr);

    void *ro_page = alloc_ro_page();
    CHECK(ro_page != NULL, "alloc_ro_page failed");

    test_mf_chained_seh_destroy();
    test_sapi_ado_destroy_and_aba();
    test_istream_and_bytestream_staging();
    if (ro_page) test_av_ole32_audio_d3dc(ro_page);

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H52_P1_COM4_UNI3_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H52_P1_COM4_UNI3_1440 OK\n");
    return 0;
}
