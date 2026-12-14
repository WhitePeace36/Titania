/* Wave 995 — Deep Audit #15 Part 1: MediaFoundation Pipeline P0/P1 Hardening.
 * Covers:
 *  1. MFCreateAlignedMemoryBuffer(64, 0xFFFFFFFF / >1MiB) 4 GiB DoS rejection
 *  2. IMFPluginControl bad selector/clsid pointers (no fault/global plugin_lock deadlock) + post-fault liveness
 *  3. IMFD3D12SynchronizationObjectCommands re-entrant command queue (no self-deadlock)
 *  4. MFCreateMFByteStreamOnStream re-entrant IStream callbacks + bad buffer probes
 *  5. WavSourceReader lying got > 8192 byte stream (no stack over-read)
 *  6. VideoRenderer oversized frame rejection + resolution-change GetCurrentImage + bad probes
 *  7. MFCreateDXGISurfaceBuffer 16384x16384 RGBA32F wrap rejection, mip>=32 shift guard, Copy2DTo bounds/bottom-up
 *  8. IMFSinkWriter dropping last COM ref inside worker-thread ProcessSample / PlaceMarker (no worker UAF) */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <evr.h>

static int fails;
static const GUID null_guid = { 0 };
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static BYTE *noaccess_page;

/* ================================================================== 1. Aligned memory buffer */

static void test_aligned_buffer(void)
{
    IMFMediaBuffer *buf = (IMFMediaBuffer *)(uintptr_t)0x1234;
    CHECK(MFCreateAlignedMemoryBuffer(64, 0xFFFFFFFFu, &buf) == E_INVALIDARG && buf == NULL);
    buf = (IMFMediaBuffer *)(uintptr_t)0x1234;
    CHECK(MFCreateAlignedMemoryBuffer(64, 0x1FFFFFu, &buf) == E_INVALIDARG && buf == NULL);
    buf = (IMFMediaBuffer *)(uintptr_t)0x1234;
    CHECK(MFCreateAlignedMemoryBuffer(64, 0x100000u, &buf) == E_INVALIDARG && buf == NULL);
    CHECK(MFCreateAlignedMemoryBuffer(64, 15, (IMFMediaBuffer **)noaccess_page) == E_POINTER);

    buf = NULL;
    CHECK(MFCreateAlignedMemoryBuffer(64, 0xFFFFFu, &buf) == S_OK && buf != NULL);
    if (buf) IMFMediaBuffer_Release(buf);

    buf = NULL;
    CHECK(MFCreateAlignedMemoryBuffer(64, 15, &buf) == S_OK && buf != NULL);
    if (buf) IMFMediaBuffer_Release(buf);
}

/* ================================================================== 2. PluginControl */

static void test_plugin_control(void)
{
    typedef HRESULT (WINAPI *get_pc_t)(IMFPluginControl **);
    HMODULE mfplat = GetModuleHandleA("mfplat.dll");
    get_pc_t pGetPC = mfplat ? (get_pc_t)GetProcAddress(mfplat, "MFGetPluginControl") : NULL;
    CHECK(pGetPC != NULL);
    if (!pGetPC) return;

    CHECK(pGetPC((IMFPluginControl **)noaccess_page) == E_POINTER);

    IMFPluginControl *pc = NULL;
    CHECK(pGetPC(&pc) == S_OK && pc != NULL);
    if (!pc) return;

    static const GUID g1 = { 0x99500001, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
    GUID out = { 0 };
    WCHAR *sel_out = NULL;

    /* Bad guest pointers must return E_POINTER cleanly without leaking plugin_lock */
    CHECK(IMFPluginControl_SetPreferredClsid(pc, MF_Plugin_Type_MFT, (const WCHAR *)noaccess_page, &g1) == E_POINTER);
    CHECK(IMFPluginControl_SetPreferredClsid(pc, MF_Plugin_Type_MFT, L".w995", (const GUID *)noaccess_page) == E_POINTER);
    CHECK(IMFPluginControl_GetPreferredClsid(pc, MF_Plugin_Type_MFT, (const WCHAR *)noaccess_page, &out) == E_POINTER);
    CHECK(IMFPluginControl_GetPreferredClsid(pc, MF_Plugin_Type_MFT, L".w995", (GUID *)noaccess_page) == E_POINTER);
    CHECK(IMFPluginControl_GetPreferredClsidByIndex(pc, MF_Plugin_Type_MFT, 0, (WCHAR **)noaccess_page, &out) == E_POINTER);
    CHECK(IMFPluginControl_GetPreferredClsidByIndex(pc, MF_Plugin_Type_MFT, 0, &sel_out, (GUID *)noaccess_page) == E_POINTER);
    CHECK(IMFPluginControl_SetDisabled(pc, MF_Plugin_Type_MFT, (const GUID *)noaccess_page, TRUE) == E_POINTER);
    CHECK(IMFPluginControl_IsDisabled(pc, MF_Plugin_Type_MFT, (const GUID *)noaccess_page) == E_POINTER);
    CHECK(IMFPluginControl_GetDisabledByIndex(pc, MF_Plugin_Type_MFT, 0, (GUID *)noaccess_page) == E_POINTER);

    /* Post-fault liveness: plugin_lock must still be unlocked and fully usable */
    CHECK(IMFPluginControl_SetPreferredClsid(pc, MF_Plugin_Type_MFT, L".w995", &g1) == S_OK);
    CHECK(IMFPluginControl_GetPreferredClsid(pc, MF_Plugin_Type_MFT, L".W995", &out) == S_OK && IsEqualGUID(&out, &g1));
    CHECK(IMFPluginControl_SetPreferredClsid(pc, MF_Plugin_Type_MFT, L".w995", NULL) == S_OK);
    CHECK(IMFPluginControl_SetDisabled(pc, MF_Plugin_Type_MFT, &g1, TRUE) == S_OK);
    CHECK(IMFPluginControl_IsDisabled(pc, MF_Plugin_Type_MFT, &g1) == S_OK);
    CHECK(IMFPluginControl_SetDisabled(pc, MF_Plugin_Type_MFT, &g1, FALSE) == S_OK);
    CHECK(IMFPluginControl_IsDisabled(pc, MF_Plugin_Type_MFT, &g1) == MF_E_NOT_FOUND);

    IMFPluginControl_Release(pc);
}

/* ================================================================== 3. D3D12SyncCommands re-entrancy */

static const GUID W995_IID_ID3D12Device = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe,0x54,0x18,0x21,0x33,0x9b,0x85,0xf7 } };
static const GUID W995_IID_ID3D12Fence = { 0x0a753dcf, 0xc4d8, 0x4b91, { 0xad,0xf6,0xbe,0x5a,0x60,0xd9,0x5a,0x76 } };
static const GUID W995_IID_SyncObj = { 0x802302b0, 0x82de, 0x45e1, { 0xb4,0x21,0xf1,0x9e,0xe5,0xbd,0xaf,0x23 } };
static const GUID W995_IID_SyncCmds = { 0x09d0f835, 0x92ff, 0x4e53, { 0x8e,0xfa,0x40,0xfa,0xa5,0x51,0xf2,0x33 } };

typedef struct W995SyncObjVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *SignalEventOnFinalResourceRelease)(void *, HANDLE);
    HRESULT (WINAPI *Reset)(void *);
} W995SyncObjVtbl;
typedef struct { const W995SyncObjVtbl *lpVtbl; } W995SyncObj;

typedef struct W995SyncCmdsVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *EnqueueResourceReady)(void *, void *);
    HRESULT (WINAPI *EnqueueResourceReadyWait)(void *, void *);
    HRESULT (WINAPI *SignalEventOnResourceReady)(void *, HANDLE);
    HRESULT (WINAPI *EnqueueResourceRelease)(void *, void *);
} W995SyncCmdsVtbl;
typedef struct { const W995SyncCmdsVtbl *lpVtbl; } W995SyncCmds;

typedef struct {
    void **vtbl;
    LONG refs;
    UINT64 completed;
} MockFence;

static HRESULT WINAPI mfence_qi(void *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &W995_IID_ID3D12Fence)) {
        InterlockedIncrement(&((MockFence *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mfence_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockFence *)self)->refs); }
static ULONG WINAPI mfence_release(void *self)
{
    LONG r = InterlockedDecrement(&((MockFence *)self)->refs);
    if (!r) free(self);
    return (ULONG)r;
}
static UINT64 WINAPI mfence_completed(void *self) { return ((MockFence *)self)->completed; }
static HRESULT WINAPI mfence_setevent(void *self, UINT64 v, HANDLE ev) { (void)self; (void)v; if (ev) SetEvent(ev); return S_OK; }
static void *mfence_vtbl[16];

typedef struct {
    void **vtbl;
    LONG refs;
} MockD3D12Dev;
static HRESULT WINAPI mdev12_qi(void *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &W995_IID_ID3D12Device)) {
        InterlockedIncrement(&((MockD3D12Dev *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdev12_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD3D12Dev *)self)->refs); }
static ULONG WINAPI mdev12_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD3D12Dev *)self)->refs); }
static HRESULT WINAPI mdev12_create_fence(void *self, UINT64 init, UINT flags, REFIID riid, void **out)
{
    (void)self; (void)flags; (void)riid;
    MockFence *f = (MockFence *)calloc(1, sizeof *f);
    f->vtbl = mfence_vtbl;
    f->refs = 1;
    f->completed = init;
    *out = f;
    return S_OK;
}
static void *mdev12_vtbl[40];

typedef struct {
    void **vtbl;
    W995SyncObj *sync_obj;
    W995SyncCmds *sync_cmds;
    int depth;
    int reentered;
} MockQueue;
static HRESULT WINAPI mqueue_signal(void *self, void *fence, UINT64 val)
{
    MockQueue *q = (MockQueue *)self;
    ((MockFence *)fence)->completed = val;
    if (q->depth == 0) {
        q->depth++;
        q->reentered++;
        /* Re-entering sync_cmds and sync_obj from inside queue->Signal must NOT deadlock */
        CHECK(q->sync_cmds->lpVtbl->EnqueueResourceReadyWait(q->sync_cmds, q) == S_OK);
        CHECK(q->sync_obj->lpVtbl->Reset(q->sync_obj) == S_OK);
        q->depth--;
    }
    return S_OK;
}
static HRESULT WINAPI mqueue_wait(void *self, void *fence, UINT64 val)
{
    (void)self; (void)fence; (void)val;
    return S_OK;
}
static void *mqueue_vtbl[20];

static void test_d3d12_sync_reentrant(void)
{
    typedef HRESULT (WINAPI *create_sync_t)(IUnknown *, REFIID, void **);
    HMODULE mfplat = GetModuleHandleA("mfplat.dll");
    create_sync_t pCreate = mfplat ? (create_sync_t)GetProcAddress(mfplat, "MFCreateD3D12SynchronizationObject") : NULL;
    CHECK(pCreate != NULL);
    if (!pCreate) return;

    mfence_vtbl[0] = (void *)mfence_qi;
    mfence_vtbl[1] = (void *)mfence_addref;
    mfence_vtbl[2] = (void *)mfence_release;
    mfence_vtbl[8] = (void *)mfence_completed;
    mfence_vtbl[9] = (void *)mfence_setevent;

    mdev12_vtbl[0] = (void *)mdev12_qi;
    mdev12_vtbl[1] = (void *)mdev12_addref;
    mdev12_vtbl[2] = (void *)mdev12_release;
    mdev12_vtbl[36] = (void *)mdev12_create_fence;

    mqueue_vtbl[14] = (void *)mqueue_signal;
    mqueue_vtbl[15] = (void *)mqueue_wait;

    MockD3D12Dev dev = { mdev12_vtbl, 1 };
    W995SyncObj *obj = NULL;
    W995SyncCmds *cmds = NULL;
    CHECK(pCreate((IUnknown *)&dev, &W995_IID_SyncObj, (void **)&obj) == S_OK && obj != NULL);
    if (!obj) return;
    CHECK(obj->lpVtbl->QueryInterface(obj, &W995_IID_SyncCmds, (void **)&cmds) == S_OK && cmds != NULL);

    MockQueue q = { mqueue_vtbl, obj, cmds, 0, 0 };
    CHECK(cmds->lpVtbl->EnqueueResourceReady(cmds, &q) == S_OK);
    CHECK(cmds->lpVtbl->EnqueueResourceRelease(cmds, &q) == S_OK);
    CHECK(q.reentered == 2);

    cmds->lpVtbl->Release(cmds);
    obj->lpVtbl->Release(obj);
    CHECK(dev.refs == 1);
}

/* ================================================================== 4. StreamByteStream re-entrant IStream */

typedef struct {
    IStream iface;
    LONG refs;
    IMFByteStream *bs;
    BYTE data[64];
    ULONG size;
    ULONG pos;
    int reentrant_hits;
} ReentrantStream;

static HRESULT WINAPI rs_qi(IStream *iface, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStream) || IsEqualIID(riid, &IID_ISequentialStream)) {
        IStream_AddRef(iface);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rs_addref(IStream *iface) { return (ULONG)InterlockedIncrement(&((ReentrantStream *)iface)->refs); }
static ULONG WINAPI rs_release(IStream *iface) { return (ULONG)InterlockedDecrement(&((ReentrantStream *)iface)->refs); }
static void rs_reenter(ReentrantStream *s)
{
    if (!s->bs) return;
    QWORD pos = 999;
    BOOL eos = FALSE;
    CHECK(IMFByteStream_GetCurrentPosition(s->bs, &pos) == S_OK);
    CHECK(IMFByteStream_IsEndOfStream(s->bs, &eos) == S_OK);
    s->reentrant_hits++;
}
static HRESULT WINAPI rs_read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    ReentrantStream *s = (ReentrantStream *)iface;
    rs_reenter(s);
    ULONG avail = s->pos < s->size ? s->size - s->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(pv, s->data + s->pos, n);
    s->pos += n;
    if (pcbRead) *pcbRead = n;
    return S_OK;
}
static HRESULT WINAPI rs_write(IStream *iface, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    ReentrantStream *s = (ReentrantStream *)iface;
    rs_reenter(s);
    ULONG avail = s->pos < sizeof(s->data) ? (ULONG)sizeof(s->data) - s->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(s->data + s->pos, pv, n);
    s->pos += n;
    if (s->pos > s->size) s->size = s->pos;
    if (pcbWritten) *pcbWritten = n;
    return S_OK;
}
static HRESULT WINAPI rs_seek(IStream *iface, LARGE_INTEGER dlibMove, DWORD dwOrigin, ULARGE_INTEGER *plibNewPosition)
{
    ReentrantStream *s = (ReentrantStream *)iface;
    rs_reenter(s);
    LONGLONG base = dwOrigin == STREAM_SEEK_SET ? 0 : dwOrigin == STREAM_SEEK_CUR ? (LONGLONG)s->pos : (LONGLONG)s->size;
    LONGLONG np = base + dlibMove.QuadPart;
    if (np < 0 || np > (LONGLONG)sizeof(s->data)) return STG_E_INVALIDFUNCTION;
    s->pos = (ULONG)np;
    if (plibNewPosition) plibNewPosition->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI rs_setsize(IStream *iface, ULARGE_INTEGER libNewSize)
{
    ReentrantStream *s = (ReentrantStream *)iface;
    rs_reenter(s);
    if (libNewSize.QuadPart > sizeof(s->data)) return E_INVALIDARG;
    s->size = (ULONG)libNewSize.QuadPart;
    return S_OK;
}
static HRESULT WINAPI rs_copyto(IStream *i, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)i;(void)p;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI rs_commit(IStream *i, DWORD f) { (void)i;(void)f; return S_OK; }
static HRESULT WINAPI rs_revert(IStream *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI rs_lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)i;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI rs_unlock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)i;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI rs_stat(IStream *iface, STATSTG *pstatstg, DWORD grfStatFlag)
{
    (void)grfStatFlag;
    ReentrantStream *s = (ReentrantStream *)iface;
    memset(pstatstg, 0, sizeof *pstatstg);
    pstatstg->cbSize.QuadPart = s->size;
    pstatstg->grfMode = STGM_READWRITE;
    return S_OK;
}
static HRESULT WINAPI rs_clone(IStream *i, IStream **pp) { (void)i; *pp = NULL; return E_NOTIMPL; }

static IStreamVtbl rs_vtbl = {
    rs_qi, rs_addref, rs_release,
    rs_read, rs_write, rs_seek, rs_setsize, rs_copyto, rs_commit, rs_revert, rs_lock, rs_unlock, rs_stat, rs_clone
};

static void test_reentrant_stream_bytestream(void)
{
    typedef HRESULT (WINAPI *onstream_t)(IStream *, IMFByteStream **);
    HMODULE mfplat = GetModuleHandleA("mfplat.dll");
    onstream_t pOnStream = mfplat ? (onstream_t)GetProcAddress(mfplat, "MFCreateMFByteStreamOnStream") : NULL;
    CHECK(pOnStream != NULL);
    if (!pOnStream) return;

    ReentrantStream st;
    memset(&st, 0, sizeof st);
    st.iface.lpVtbl = &rs_vtbl;
    st.refs = 1;

    IMFByteStream *bs = NULL;
    CHECK(pOnStream(&st.iface, &bs) == S_OK && bs != NULL);
    if (!bs) return;
    st.bs = bs;

    const BYTE wdata[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    BYTE rdata[8] = { 0 };
    ULONG n = 0;
    CHECK(IMFByteStream_SetLength(bs, 16) == S_OK);
    CHECK(IMFByteStream_Write(bs, wdata, 8, &n) == S_OK && n == 8);
    CHECK(IMFByteStream_SetCurrentPosition(bs, 0) == S_OK);
    CHECK(IMFByteStream_Read(bs, rdata, 8, &n) == S_OK && n == 8 && memcmp(rdata, wdata, 8) == 0);
    CHECK(st.reentrant_hits >= 5);

    /* Probe bad buffers without faulting */
    CHECK(IMFByteStream_Read(bs, noaccess_page, 8, &n) == E_INVALIDARG);
    CHECK(IMFByteStream_Write(bs, noaccess_page, 8, &n) == E_INVALIDARG);

    st.bs = NULL;
    IMFByteStream_Release(bs);
    CHECK(st.refs == 1);
}

/* ================================================================== 5. WavSourceReader lying got > 8192 */

typedef struct {
    IMFByteStream iface;
    LONG refs;
    int reads;
} LyingWaveStream;

static HRESULT WINAPI lws_qi(IMFByteStream *iface, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFByteStream)) {
        IMFByteStream_AddRef(iface);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI lws_addref(IMFByteStream *iface) { return (ULONG)InterlockedIncrement(&((LyingWaveStream *)iface)->refs); }
static ULONG WINAPI lws_release(IMFByteStream *iface) { return (ULONG)InterlockedDecrement(&((LyingWaveStream *)iface)->refs); }
static HRESULT WINAPI lws_caps(IMFByteStream *i, DWORD *c) { (void)i; *c = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE; return S_OK; }
static HRESULT WINAPI lws_getlen(IMFByteStream *i, QWORD *l) { (void)i; *l = 65536; return S_OK; }
static HRESULT WINAPI lws_setlen(IMFByteStream *i, QWORD l) { (void)i; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI lws_getpos(IMFByteStream *i, QWORD *p) { (void)i; *p = 0; return S_OK; }
static HRESULT WINAPI lws_setpos(IMFByteStream *i, QWORD p) { (void)i; (void)p; return S_OK; }
static HRESULT WINAPI lws_iseos(IMFByteStream *i, BOOL *e) { (void)i; *e = FALSE; return S_OK; }
static HRESULT WINAPI lws_read(IMFByteStream *iface, BYTE *pb, ULONG cb, ULONG *pcbRead)
{
    LyingWaveStream *s = (LyingWaveStream *)iface;
    if (s->reads++ > 0) { *pcbRead = 0; return S_OK; }
    static const BYTE hdr[44] = {
        'R','I','F','F', 36,0,0,0, 'W','A','V','E',
        'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 0x40,0x1f,0,0, 0x80,0x3e,0,0, 2,0, 16,0,
        'd','a','t','a', 0,0,0,0
    };
    ULONG copy = cb < sizeof(hdr) ? cb : (ULONG)sizeof(hdr);
    memcpy(pb, hdr, copy);
    *pcbRead = cb + 65536;   /* deliberately lie: exceeds caller's 8192-byte stack buffer */
    return S_OK;
}
static HRESULT WINAPI lws_beginread(IMFByteStream *i, BYTE *b, ULONG c, IMFAsyncCallback *cb, IUnknown *u) { (void)i;(void)b;(void)c;(void)cb;(void)u; return E_NOTIMPL; }
static HRESULT WINAPI lws_endread(IMFByteStream *i, IMFAsyncResult *r, ULONG *c) { (void)i;(void)r;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI lws_write(IMFByteStream *i, const BYTE *b, ULONG c, ULONG *w) { (void)i;(void)b;(void)c;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI lws_beginwrite(IMFByteStream *i, const BYTE *b, ULONG c, IMFAsyncCallback *cb, IUnknown *u) { (void)i;(void)b;(void)c;(void)cb;(void)u; return E_NOTIMPL; }
static HRESULT WINAPI lws_endwrite(IMFByteStream *i, IMFAsyncResult *r, ULONG *w) { (void)i;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI lws_seek(IMFByteStream *i, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG off, DWORD f, QWORD *p) { (void)i;(void)o;(void)off;(void)f; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI lws_flush(IMFByteStream *i) { (void)i; return S_OK; }
static HRESULT WINAPI lws_close(IMFByteStream *i) { (void)i; return S_OK; }

static IMFByteStreamVtbl lws_vtbl = {
    lws_qi, lws_addref, lws_release,
    lws_caps, lws_getlen, lws_setlen, lws_getpos, lws_setpos, lws_iseos,
    lws_read, lws_beginread, lws_endread, lws_write, lws_beginwrite, lws_endwrite,
    lws_seek, lws_flush, lws_close
};

static void test_wav_reader_lying_got_direct(int require_fail)
{
    LyingWaveStream lws = { { &lws_vtbl }, 1, 0 };
    IMFSourceReader *sr = NULL;
    HRESULT hr = MFCreateSourceReaderFromByteStream(&lws.iface, NULL, &sr);
    if (require_fail) {
        CHECK(FAILED(hr) && sr == NULL);
    }
    if (sr) IMFSourceReader_Release(sr);
    CHECK(lws.refs == 1);
}

/* ================================================================== 6. VideoRenderer & GetCurrentImage */

static IMFMediaType *make_rgb32_type(UINT32 w, UINT32 h)
{
    IMFMediaType *t = NULL;
    if (MFCreateMediaType(&t) < 0) return NULL;
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    IMFMediaType_SetUINT64(t, &MF_MT_FRAME_SIZE, ((UINT64)w << 32) | h);
    return t;
}

static void test_video_renderer(void)
{
    IMFMediaSink *sink = NULL;
    CHECK(MFCreateVideoRenderer(&IID_IMFMediaSink, (void **)&sink) == S_OK && sink != NULL);
    if (!sink) return;

    IMFStreamSink *ss = NULL;
    IMFMediaTypeHandler *mth = NULL;
    CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK && ss != NULL);
    CHECK(ss && IMFStreamSink_GetMediaTypeHandler(ss, &mth) == S_OK && mth != NULL);

    /* Oversized types that previously wrapped 32-bit w*h*4 to 0 or exceeded 16384 must be rejected */
    IMFMediaType *t_wrap1 = make_rgb32_type(65536, 65536);
    IMFMediaType *t_wrap2 = make_rgb32_type(32768, 32768);
    IMFMediaType *t_huge  = make_rgb32_type(16385, 16385);
    CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(mth, t_wrap1, NULL) == MF_E_INVALIDMEDIATYPE);
    CHECK(IMFMediaTypeHandler_SetCurrentMediaType(mth, t_wrap1) == MF_E_INVALIDMEDIATYPE);
    CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(mth, t_wrap2, NULL) == MF_E_INVALIDMEDIATYPE);
    CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(mth, t_huge, NULL) == MF_E_INVALIDMEDIATYPE);
    IMFMediaType_Release(t_wrap1);
    IMFMediaType_Release(t_wrap2);
    IMFMediaType_Release(t_huge);

    /* Set valid 4x4 RGB32, start clock, feed a sample */
    IMFMediaType *t4 = make_rgb32_type(4, 4);
    CHECK(IMFMediaTypeHandler_SetCurrentMediaType(mth, t4) == S_OK);
    IMFMediaType_Release(t4);

    IMFPresentationClock *clock = NULL;
    IMFPresentationTimeSource *ts = NULL;
    CHECK(MFCreatePresentationClock(&clock) == S_OK);
    CHECK(MFCreateSystemTimeSource(&ts) == S_OK);
    CHECK(IMFPresentationClock_SetTimeSource(clock, ts) == S_OK);
    CHECK(IMFMediaSink_SetPresentationClock(sink, clock) == S_OK);
    CHECK(IMFPresentationClock_Start(clock, 0) == S_OK);

    IMFSample *smp = NULL;
    IMFMediaBuffer *mb = NULL;
    BYTE *ptr = NULL;
    CHECK(MFCreateSample(&smp) == S_OK && MFCreateMemoryBuffer(4 * 4 * 4, &mb) == S_OK);
    CHECK(IMFMediaBuffer_Lock(mb, &ptr, NULL, NULL) == S_OK);
    memset(ptr, 0x5A, 4 * 4 * 4);
    IMFMediaBuffer_Unlock(mb);
    IMFMediaBuffer_SetCurrentLength(mb, 4 * 4 * 4);
    IMFSample_AddBuffer(smp, mb);
    IMFSample_SetSampleTime(smp, 0);
    IMFSample_SetSampleDuration(smp, 333333);
    CHECK(IMFStreamSink_ProcessSample(ss, smp) == S_OK);
    IMFMediaBuffer_Release(mb);
    IMFSample_Release(smp);

    IMFGetService *gs = NULL;
    IMFVideoDisplayControl *dc = NULL;
    CHECK(IMFMediaSink_QueryInterface(sink, &IID_IMFGetService, (void **)&gs) == S_OK && gs != NULL);
    CHECK(gs && IMFGetService_GetService(gs, &MR_VIDEO_RENDER_SERVICE, &IID_IMFVideoDisplayControl, (void **)&dc) == S_OK && dc != NULL);

    /* Wait briefly for the renderer thread to consume the 4x4 frame */
    BITMAPINFOHEADER bih;
    BYTE *dib = NULL;
    DWORD dib_sz = 0;
    LONGLONG ts_out = -1;
    HRESULT hr = MF_E_NO_VIDEO_SAMPLE_AVAILABLE;
    for (int i = 0; i < 100; i++) {
        memset(&bih, 0, sizeof bih);
        bih.biSize = sizeof bih;
        hr = IMFVideoDisplayControl_GetCurrentImage(dc, &bih, &dib, &dib_sz, &ts_out);
        if (hr == S_OK) break;
        Sleep(10);
    }
    CHECK(hr == S_OK && dib != NULL && dib_sz == 64 && bih.biWidth == 4 && bih.biHeight == 4 && dib[0] == 0x5A);
    if (dib) CoTaskMemFree(dib);

    /* Probe bad pointers in GetCurrentImage */
    memset(&bih, 0, sizeof bih);
    bih.biSize = sizeof bih;
    CHECK(IMFVideoDisplayControl_GetCurrentImage(dc, (BITMAPINFOHEADER *)noaccess_page, &dib, &dib_sz, &ts_out) == E_POINTER);
    CHECK(IMFVideoDisplayControl_GetCurrentImage(dc, &bih, (BYTE **)noaccess_page, &dib_sz, &ts_out) == E_POINTER);
    CHECK(IMFVideoDisplayControl_GetCurrentImage(dc, &bih, &dib, (DWORD *)noaccess_page, &ts_out) == E_POINTER);
    CHECK(IMFVideoDisplayControl_GetCurrentImage(dc, &bih, &dib, &dib_sz, (LONGLONG *)noaccess_page) == E_POINTER);

    /* Change resolution to 128x128 without delivering a new sample: frame_ must be cleared so GetCurrentImage returns NO_VIDEO_SAMPLE */
    IMFMediaType *t128 = make_rgb32_type(128, 128);
    CHECK(IMFMediaTypeHandler_SetCurrentMediaType(mth, t128) == S_OK);
    IMFMediaType_Release(t128);

    memset(&bih, 0, sizeof bih);
    bih.biSize = sizeof bih;
    dib = NULL;
    dib_sz = 0;
    CHECK(IMFVideoDisplayControl_GetCurrentImage(dc, &bih, &dib, &dib_sz, &ts_out) == MF_E_NO_VIDEO_SAMPLE_AVAILABLE);
    CHECK(dib == NULL);

    IMFPresentationClock_Stop(clock);
    IMFVideoDisplayControl_Release(dc);
    IMFGetService_Release(gs);
    IMFMediaTypeHandler_Release(mth);
    IMFStreamSink_Release(ss);
    IMFMediaSink_Shutdown(sink);
    IMFMediaSink_Release(sink);
    IMFPresentationClock_Release(clock);
    IMFPresentationTimeSource_Release(ts);
}

/* ================================================================== 7. DxgiBuffer & Copy2DTo */

static const GUID W995_IID_ID3D11Texture2D = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a,0xb4,0x48,0x95,0x35,0xd3,0x4f,0x9c } };

typedef struct {
    UINT Width, Height, MipLevels, ArraySize, Format;
    UINT SampleCount, SampleQuality, Usage, BindFlags, CPUAccessFlags, MiscFlags;
} W995TexDesc;
typedef struct {
    void *pData;
    UINT RowPitch, DepthPitch;
} W995Mapped;

typedef struct {
    void **vtbl;
    LONG refs;
    W995Mapped map;
} MockCtx11;
static ULONG WINAPI mctx11_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockCtx11 *)s)->refs); }
static ULONG WINAPI mctx11_release(void *s) { return (ULONG)InterlockedDecrement(&((MockCtx11 *)s)->refs); }
static HRESULT WINAPI mctx11_map(void *s, void *res, UINT sub, UINT mt, UINT mf, W995Mapped *out)
{
    (void)res; (void)sub; (void)mt; (void)mf;
    *out = ((MockCtx11 *)s)->map;
    return S_OK;
}
static void WINAPI mctx11_unmap(void *s, void *res, UINT sub) { (void)s; (void)res; (void)sub; }
static void *mctx11_vtbl[20];

typedef struct {
    void **vtbl;
    LONG refs;
    MockCtx11 *ctx;
} MockDev11;
static ULONG WINAPI mdev11_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockDev11 *)s)->refs); }
static ULONG WINAPI mdev11_release(void *s) { return (ULONG)InterlockedDecrement(&((MockDev11 *)s)->refs); }
static void WINAPI mdev11_get_ctx(void *s, void **out)
{
    MockDev11 *d = (MockDev11 *)s;
    InterlockedIncrement(&d->ctx->refs);
    *out = d->ctx;
}
static void *mdev11_vtbl[44];

typedef struct {
    void **vtbl;
    LONG refs;
    MockDev11 *dev;
    W995TexDesc desc;
} MockTex11;
static HRESULT WINAPI mtex11_qi(void *s, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &W995_IID_ID3D11Texture2D)) {
        InterlockedIncrement(&((MockTex11 *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mtex11_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockTex11 *)s)->refs); }
static ULONG WINAPI mtex11_release(void *s) { return (ULONG)InterlockedDecrement(&((MockTex11 *)s)->refs); }
static void WINAPI mtex11_get_dev(void *s, void **out)
{
    MockTex11 *t = (MockTex11 *)s;
    InterlockedIncrement(&t->dev->refs);
    *out = t->dev;
}
static void WINAPI mtex11_get_desc(void *s, W995TexDesc *out) { *out = ((MockTex11 *)s)->desc; }
static void *mtex11_vtbl[16];

/* Custom IMF2DBuffer2 destination to test Copy2DTo pitch/bounds/bottom-up edge cases */
typedef struct {
    IMF2DBuffer2 iface;
    LONG refs;
    BYTE *scan0;
    BYTE *start;
    LONG pitch;
    DWORD len;
    int unlocked;
} Mock2DDst;
static HRESULT WINAPI m2d_qi(IMF2DBuffer2 *i, REFIID r, void **o) { (void)i;(void)r;*o=NULL; return E_NOINTERFACE; }
static ULONG WINAPI m2d_addref(IMF2DBuffer2 *i) { return (ULONG)InterlockedIncrement(&((Mock2DDst *)i)->refs); }
static ULONG WINAPI m2d_release(IMF2DBuffer2 *i) { return (ULONG)InterlockedDecrement(&((Mock2DDst *)i)->refs); }
static HRESULT WINAPI m2d_lock2d(IMF2DBuffer2 *i, BYTE **s, LONG *p) { (void)i;(void)s;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI m2d_unlock2d(IMF2DBuffer2 *i) { ((Mock2DDst *)i)->unlocked++; return S_OK; }
static HRESULT WINAPI m2d_getscan(IMF2DBuffer2 *i, BYTE **s, LONG *p) { (void)i;(void)s;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI m2d_iscontig(IMF2DBuffer2 *i, BOOL *b) { (void)i; *b = FALSE; return S_OK; }
static HRESULT WINAPI m2d_getclen(IMF2DBuffer2 *i, DWORD *l) { *l = ((Mock2DDst *)i)->len; return S_OK; }
static HRESULT WINAPI m2d_ccopyto(IMF2DBuffer2 *i, BYTE *d, DWORD l) { (void)i;(void)d;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI m2d_ccopyfrom(IMF2DBuffer2 *i, const BYTE *s, DWORD l) { (void)i;(void)s;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI m2d_lock2dsize(IMF2DBuffer2 *i, MF2DBuffer_LockFlags f, BYTE **s, LONG *p, BYTE **st, DWORD *l)
{
    (void)f;
    Mock2DDst *m = (Mock2DDst *)i;
    *s = m->scan0; *p = m->pitch; *st = m->start; *l = m->len;
    return S_OK;
}
static HRESULT WINAPI m2d_copy2dto(IMF2DBuffer2 *i, IMF2DBuffer2 *d) { (void)i;(void)d; return E_NOTIMPL; }
static IMF2DBuffer2Vtbl m2d_vtbl = {
    m2d_qi, m2d_addref, m2d_release,
    m2d_lock2d, m2d_unlock2d, m2d_getscan, m2d_iscontig, m2d_getclen, m2d_ccopyto, m2d_ccopyfrom, m2d_lock2dsize, m2d_copy2dto
};

static void test_dxgi_buffer_and_copy2d(void)
{
    typedef HRESULT (WINAPI *create_dxgi_t)(REFIID, IUnknown *, UINT, BOOL, IMFMediaBuffer **);
    HMODULE mfplat = GetModuleHandleA("mfplat.dll");
    create_dxgi_t pCreate = mfplat ? (create_dxgi_t)GetProcAddress(mfplat, "MFCreateDXGISurfaceBuffer") : NULL;
    CHECK(pCreate != NULL);
    if (!pCreate) return;

    mctx11_vtbl[1] = (void *)mctx11_addref;
    mctx11_vtbl[2] = (void *)mctx11_release;
    mctx11_vtbl[14] = (void *)mctx11_map;
    mctx11_vtbl[15] = (void *)mctx11_unmap;

    mdev11_vtbl[1] = (void *)mdev11_addref;
    mdev11_vtbl[2] = (void *)mdev11_release;
    mdev11_vtbl[40] = (void *)mdev11_get_ctx;

    mtex11_vtbl[0] = (void *)mtex11_qi;
    mtex11_vtbl[1] = (void *)mtex11_addref;
    mtex11_vtbl[2] = (void *)mtex11_release;
    mtex11_vtbl[3] = (void *)mtex11_get_dev;
    mtex11_vtbl[10] = (void *)mtex11_get_desc;

    BYTE src_pixels[64];
    for (int i = 0; i < 64; i++) src_pixels[i] = (BYTE)(0x10 + i);
    MockCtx11 ctx = { mctx11_vtbl, 1, { src_pixels, 16, 64 } };
    MockDev11 dev = { mdev11_vtbl, 1, &ctx };

    /* 16384x16384 R32G32B32A32_FLOAT (format=2) -> 4 GiB wraps 32-bit size() to 0: MUST be rejected */
    MockTex11 huge = { mtex11_vtbl, 1, &dev, { 16384, 16384, 1, 1, 2, 1, 0, 3, 0, 0x30000, 0 } };
    IMFMediaBuffer *buf = NULL;
    CHECK(pCreate(&W995_IID_ID3D11Texture2D, (IUnknown *)&huge, 0, FALSE, &buf) == MF_E_INVALIDMEDIATYPE && buf == NULL);
    CHECK(huge.refs == 1);

    /* sub=40 with MipLevels=64 exercises mip>=32 shift guard (clamps to 1x1 cleanly) */
    MockTex11 hi_mip = { mtex11_vtbl, 1, &dev, { 64, 64, 64, 1, 87 /* BGRA8 */, 1, 0, 3, 0, 0x30000, 0 } };
    CHECK(pCreate(&W995_IID_ID3D11Texture2D, (IUnknown *)&hi_mip, 40, FALSE, &buf) == S_OK && buf != NULL);
    if (buf) {
        DWORD maxl = 0;
        CHECK(IMFMediaBuffer_GetMaxLength(buf, &maxl) == S_OK && maxl == 4);
        IMFMediaBuffer_Release(buf);
    }
    CHECK(hi_mip.refs == 1);

    /* Valid 4x4 BGRA8 staging texture -> test TwoD::Copy2DTo edge cases */
    MockTex11 t4 = { mtex11_vtbl, 1, &dev, { 4, 4, 1, 1, 87 /* BGRA8 */, 1, 0, 3 /* STAGING */, 0, 0x30000, 0 } };
    buf = NULL;
    CHECK(pCreate(&W995_IID_ID3D11Texture2D, (IUnknown *)&t4, 0, FALSE, &buf) == S_OK && buf != NULL);
    IMF2DBuffer2 *b2 = NULL;
    CHECK(buf && IMFMediaBuffer_QueryInterface(buf, &IID_IMF2DBuffer2, (void **)&b2) == S_OK && b2 != NULL);

    BYTE dst_mem[64];
    memset(dst_mem, 0, sizeof dst_mem);

    /* 32-bit multiply wrap attack: dp = 0x40000001, rows = 4 -> (DWORD)(dp*4) == 4 <= dl(16)! Must reject! */
    Mock2DDst wrap_dst = { { &m2d_vtbl }, 1, dst_mem, dst_mem, 0x40000001L, 16, 0 };
    CHECK(IMF2DBuffer2_Copy2DTo(b2, &wrap_dst.iface) == E_INVALIDARG && wrap_dst.unlocked == 1);

    /* d < ds attack */
    Mock2DDst bad_off = { { &m2d_vtbl }, 1, dst_mem, dst_mem + 16, 16, 64, 0 };
    CHECK(IMF2DBuffer2_Copy2DTo(b2, &bad_off.iface) == E_INVALIDARG && bad_off.unlocked == 1);

    /* Negative bottom-up underflow (d == ds, rows == 4 -> writes before ds!) */
    Mock2DDst bad_neg = { { &m2d_vtbl }, 1, dst_mem, dst_mem, -16, 64, 0 };
    CHECK(IMF2DBuffer2_Copy2DTo(b2, &bad_neg.iface) == E_INVALIDARG && bad_neg.unlocked == 1);

    /* Valid negative bottom-up copy */
    Mock2DDst ok_neg = { { &m2d_vtbl }, 1, dst_mem + 48, dst_mem, -16, 64, 0 };
    CHECK(IMF2DBuffer2_Copy2DTo(b2, &ok_neg.iface) == S_OK && ok_neg.unlocked == 1);
    CHECK(memcmp(dst_mem + 48, src_pixels + 0, 16) == 0 && memcmp(dst_mem + 0, src_pixels + 48, 16) == 0);

    IMF2DBuffer2_Release(b2);
    IMFMediaBuffer_Release(buf);
    CHECK(t4.refs == 1 && dev.refs == 1 && ctx.refs == 1);
}

/* ================================================================== 8. IMFSinkWriter worker-thread last Release */

typedef struct {
    IMFMediaTypeHandler iface;
    LONG refs;
    IMFMediaType *type;
} MockMth;

static HRESULT WINAPI mmth_qi(IMFMediaTypeHandler *i, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaTypeHandler)) {
        IMFMediaTypeHandler_AddRef(i);
        *o = i;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mmth_addref(IMFMediaTypeHandler *i) { return (ULONG)InterlockedIncrement(&((MockMth *)i)->refs); }
static ULONG WINAPI mmth_release(IMFMediaTypeHandler *i)
{
    MockMth *m = (MockMth *)i;
    LONG r = InterlockedDecrement(&m->refs);
    if (!r) { if (m->type) IMFMediaType_Release(m->type); free(m); }
    return (ULONG)r;
}
static HRESULT WINAPI mmth_supp(IMFMediaTypeHandler *i, IMFMediaType *t, IMFMediaType **o) { (void)i;(void)t; if (o) *o = NULL; return S_OK; }
static HRESULT WINAPI mmth_cnt(IMFMediaTypeHandler *i, DWORD *c) { (void)i; *c = 1; return S_OK; }
static HRESULT WINAPI mmth_byidx(IMFMediaTypeHandler *i, DWORD idx, IMFMediaType **o)
{
    MockMth *m = (MockMth *)i;
    if (idx != 0 || !m->type) { *o = NULL; return MF_E_NO_MORE_TYPES; }
    IMFMediaType_AddRef(m->type);
    *o = m->type;
    return S_OK;
}
static HRESULT WINAPI mmth_setcur(IMFMediaTypeHandler *i, IMFMediaType *t) { (void)i;(void)t; return S_OK; }
static HRESULT WINAPI mmth_getcur(IMFMediaTypeHandler *i, IMFMediaType **o) { return mmth_byidx(i, 0, o); }
static HRESULT WINAPI mmth_major(IMFMediaTypeHandler *i, GUID *g) { (void)i; *g = MFMediaType_Video; return S_OK; }
static IMFMediaTypeHandlerVtbl mmth_vtbl = {
    mmth_qi, mmth_addref, mmth_release, mmth_supp, mmth_cnt, mmth_byidx, mmth_setcur, mmth_getcur, mmth_major
};

typedef struct MockSink MockSink;
typedef struct {
    IMFStreamSink iface;
    LONG refs;
    MockSink *parent;
    IMFMediaEventQueue *eq;
    IMFMediaType *cur_type;
    IMFSinkWriter *writer_to_drop;
    int drop_on_marker;
    int processed;
    int marker_seen;
} MockStreamSink;

struct MockSink {
    IMFMediaSink iface;
    LONG refs;
    MockStreamSink *stream;
    HANDLE destroyed_ev;
};

static HRESULT WINAPI mss_qi(IMFStreamSink *i, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFStreamSink) || IsEqualIID(r, &IID_IMFMediaEventGenerator)) {
        IMFStreamSink_AddRef(i);
        *o = i;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mss_addref(IMFStreamSink *i) { return (ULONG)InterlockedIncrement(&((MockStreamSink *)i)->refs); }
static ULONG WINAPI mss_release(IMFStreamSink *i)
{
    MockStreamSink *s = (MockStreamSink *)i;
    LONG r = InterlockedDecrement(&s->refs);
    if (!r) {
        if (s->eq) IMFMediaEventQueue_Release(s->eq);
        if (s->cur_type) IMFMediaType_Release(s->cur_type);
        free(s);
    }
    return (ULONG)r;
}
static HRESULT WINAPI mss_getev(IMFStreamSink *i, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockStreamSink *)i)->eq, f, e); }
static HRESULT WINAPI mss_bgetev(IMFStreamSink *i, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((MockStreamSink *)i)->eq, cb, st); }
static HRESULT WINAPI mss_egetev(IMFStreamSink *i, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MockStreamSink *)i)->eq, r, e); }
static HRESULT WINAPI mss_qev(IMFStreamSink *i, MediaEventType t, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockStreamSink *)i)->eq, t, g, hr, v); }
static HRESULT WINAPI mss_getsink(IMFStreamSink *i, IMFMediaSink **o) { *o = &((MockStreamSink *)i)->parent->iface; IMFMediaSink_AddRef(*o); return S_OK; }
static HRESULT WINAPI mss_getid(IMFStreamSink *i, DWORD *id) { (void)i; *id = 1; return S_OK; }
static HRESULT WINAPI mss_getmth(IMFStreamSink *i, IMFMediaTypeHandler **o)
{
    MockStreamSink *s = (MockStreamSink *)i;
    MockMth *m = (MockMth *)calloc(1, sizeof *m);
    m->iface.lpVtbl = &mmth_vtbl;
    m->refs = 1;
    m->type = s->cur_type;
    if (m->type) IMFMediaType_AddRef(m->type);
    *o = &m->iface;
    return S_OK;
}
static HRESULT WINAPI mss_process(IMFStreamSink *i, IMFSample *smp)
{
    (void)smp;
    MockStreamSink *s = (MockStreamSink *)i;
    s->processed++;
    if (!s->drop_on_marker && s->writer_to_drop) {
        IMFSinkWriter *w = s->writer_to_drop;
        s->writer_to_drop = NULL;
        /* Drop the LAST external IMFSinkWriter ref right here on the writer's worker thread! */
        IMFSinkWriter_Release(w);
    }
    return S_OK;
}
static HRESULT WINAPI mss_marker(IMFStreamSink *i, MFSTREAMSINK_MARKER_TYPE mt, const PROPVARIANT *mv, const PROPVARIANT *cv)
{
    (void)mt; (void)mv; (void)cv;
    MockStreamSink *s = (MockStreamSink *)i;
    s->marker_seen++;
    if (s->drop_on_marker && s->writer_to_drop) {
        IMFSinkWriter *w = s->writer_to_drop;
        s->writer_to_drop = NULL;
        IMFSinkWriter_Release(w);
    }
    return S_OK;
}
static HRESULT WINAPI mss_flush(IMFStreamSink *i) { (void)i; return S_OK; }

static IMFStreamSinkVtbl mss_vtbl = {
    mss_qi, mss_addref, mss_release,
    mss_getev, mss_bgetev, mss_egetev, mss_qev,
    mss_getsink, mss_getid, mss_getmth, mss_process, mss_marker, mss_flush
};

static HRESULT WINAPI msink_qi(IMFMediaSink *i, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaSink)) {
        IMFMediaSink_AddRef(i);
        *o = i;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msink_addref(IMFMediaSink *i) { return (ULONG)InterlockedIncrement(&((MockSink *)i)->refs); }
static ULONG WINAPI msink_release(IMFMediaSink *i)
{
    MockSink *m = (MockSink *)i;
    LONG r = InterlockedDecrement(&m->refs);
    if (r == 1 && m->destroyed_ev) SetEvent(m->destroyed_ev);   /* Writer dropped its ref in ~Writer() */
    return (ULONG)r;
}
static HRESULT WINAPI msink_caps(IMFMediaSink *i, DWORD *c) { (void)i; *c = MEDIASINK_FIXED_STREAMS | MEDIASINK_RATELESS; return S_OK; }
static HRESULT WINAPI msink_addss(IMFMediaSink *i, DWORD id, IMFMediaType *mt, IMFStreamSink **o) { (void)i;(void)id;(void)mt;*o=NULL; return MF_E_STREAMSINKS_FIXED; }
static HRESULT WINAPI msink_remss(IMFMediaSink *i, DWORD id) { (void)i;(void)id; return MF_E_STREAMSINKS_FIXED; }
static HRESULT WINAPI msink_count(IMFMediaSink *i, DWORD *c) { (void)i; *c = 1; return S_OK; }
static HRESULT WINAPI msink_byidx(IMFMediaSink *i, DWORD idx, IMFStreamSink **o)
{
    MockSink *m = (MockSink *)i;
    if (idx != 0) { *o = NULL; return MF_E_INVALIDINDEX; }
    IMFStreamSink_AddRef(&m->stream->iface);
    *o = &m->stream->iface;
    return S_OK;
}
static HRESULT WINAPI msink_byid(IMFMediaSink *i, DWORD id, IMFStreamSink **o) { return id == 1 ? msink_byidx(i, 0, o) : MF_E_INVALIDSTREAMNUMBER; }
static HRESULT WINAPI msink_setclk(IMFMediaSink *i, IMFPresentationClock *c) { (void)i;(void)c; return S_OK; }
static HRESULT WINAPI msink_getclk(IMFMediaSink *i, IMFPresentationClock **c) { (void)i;*c=NULL; return MF_E_NO_CLOCK; }
static HRESULT WINAPI msink_shutdown(IMFMediaSink *i) { (void)i; return S_OK; }

static IMFMediaSinkVtbl msink_vtbl = {
    msink_qi, msink_addref, msink_release,
    msink_caps, msink_addss, msink_remss, msink_count, msink_byidx, msink_byid, msink_setclk, msink_getclk, msink_shutdown
};

static void run_sink_writer_worker_drop(int drop_on_marker)
{
    MockStreamSink *ss = (MockStreamSink *)calloc(1, sizeof *ss);
    ss->iface.lpVtbl = &mss_vtbl;
    ss->refs = 1;
    ss->drop_on_marker = drop_on_marker;
    ss->cur_type = make_rgb32_type(4, 4);
    CHECK(MFCreateEventQueue(&ss->eq) == S_OK);

    MockSink ms;
    memset(&ms, 0, sizeof ms);
    ms.iface.lpVtbl = &msink_vtbl;
    ms.refs = 1;
    ms.stream = ss;
    ms.destroyed_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    ss->parent = &ms;

    IMFSinkWriter *writer = NULL;
    HRESULT hr = MFCreateSinkWriterFromMediaSink(&ms.iface, NULL, &writer);
#ifndef _WIN64
    if (hr == MF_E_TOPO_CODEC_NOT_FOUND) {
        IMFMediaEventQueue_Shutdown(ss->eq);
        CloseHandle(ms.destroyed_ev);
        IMFStreamSink_Release(&ss->iface);
        CHECK(ms.refs == 1);
        return;
    }
#endif
    CHECK(hr == S_OK && writer != NULL);
    if (!writer) {
        CloseHandle(ms.destroyed_ev);
        IMFStreamSink_Release(&ss->iface);
        return;
    }

    CHECK(IMFSinkWriter_BeginWriting(writer) == S_OK);
    ss->writer_to_drop = writer;

    /* Queue one sample request and wait until Writer::on_sink_event has registered it */
    CHECK(IMFMediaEventQueue_QueueEventParamUnk(ss->eq, MEStreamSinkRequestSample, &null_guid, S_OK, NULL) == S_OK);
    for (int i = 0; i < 200; i++) {
        MF_SINK_WRITER_STATISTICS st;
        memset(&st, 0, sizeof st);
        st.cb = sizeof st;
        if (IMFSinkWriter_GetStatistics(writer, 0, &st) == S_OK && st.dwNumOutstandingSinkSampleRequests >= 1)
            break;
        Sleep(5);
    }

    IMFSample *smp = NULL;
    IMFMediaBuffer *mb = NULL;
    BYTE *p = NULL;
    CHECK(MFCreateSample(&smp) == S_OK && MFCreateMemoryBuffer(16, &mb) == S_OK);
    IMFMediaBuffer_Lock(mb, &p, NULL, NULL);
    memset(p, 0x33, 16);
    IMFMediaBuffer_Unlock(mb);
    IMFMediaBuffer_SetCurrentLength(mb, 16);
    IMFSample_AddBuffer(smp, mb);
    IMFSample_SetSampleTime(smp, 0);
    IMFSample_SetSampleDuration(smp, 100000);

    if (drop_on_marker) {
        /* First send sample (does not drop), then SendStreamTick (drops inside PlaceMarker on worker!) */
        CHECK(IMFSinkWriter_WriteSample(writer, 0, smp) == S_OK);
        CHECK(IMFSinkWriter_SendStreamTick(writer, 0, 200000) == S_OK);
    } else {
        /* WriteSample triggers ProcessSample on worker, which calls IMFSinkWriter_Release(writer) */
        CHECK(IMFSinkWriter_WriteSample(writer, 0, smp) == S_OK);
    }
    IMFMediaBuffer_Release(mb);
    IMFSample_Release(smp);

    /* Wait for Writer's destructor to release MockSink (proving worker exited and ~Writer ran cleanly!) */
    CHECK(WaitForSingleObject(ms.destroyed_ev, 5000) == WAIT_OBJECT_0);
    CHECK(ss->processed == 1);
    if (drop_on_marker) CHECK(ss->marker_seen == 1);

    IMFMediaEventQueue_Shutdown(ss->eq);
    CloseHandle(ms.destroyed_ev);
    IMFStreamSink_Release(&ss->iface);
    CHECK(ms.refs == 1);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--wav-lying") == 0) {
        CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK);
        test_wav_reader_lying_got_direct(1);
        MFShutdown();
        if (fails) { printf("WAVE_995_WAV FAIL (%d)\n", fails); return 1; }
        printf("WAVE_995_WAV OK\n");
        return 0;
    }

    noaccess_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noaccess_page != NULL);
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK);

    test_aligned_buffer();
    test_plugin_control();
    test_d3d12_sync_reentrant();
    test_reentrant_stream_bytestream();
    test_wav_reader_lying_got_direct(0);
    test_video_renderer();
    test_dxgi_buffer_and_copy2d();
    run_sink_writer_worker_drop(0);
    run_sink_writer_worker_drop(1);

    MFShutdown();
    if (noaccess_page) VirtualFree(noaccess_page, 0, MEM_RELEASE);

    if (fails) {
        printf("WAVE_995 FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_995 OK\n");
    return 0;
}
