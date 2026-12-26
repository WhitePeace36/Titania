/*
 * Bug Hunt 19 Slice 4 — Media/DirectShow/DWrite/GDI/D3DRM/COM P1 & P2 regression tests:
 *   - H19D-1: mf_ext_asf / mfformat UnwindUndo(tt_heap_free, at_end=false)
 *   - H19D-2: shlwapi_ui (SHGetObjectCompatFlags) & p3_com_sat (RoCreatePropertySetSerializer)
 *             stack-local IIDs + p3_com_sat OpenScope > 4096-char path
 *   - H19D-3: stack-local GUIDs in mfformat, mfwriter, mf_ext_asf, dshow_classes, dwrite_tables
 *   - H19D-4: mfwriter (AddStream, SetInputMediaType, GetServiceForStream) &
 *             mf_ext_asf (ASFSplitter::ParseData, ASFIndexer::GetCompletedIndex) SelfPin/probe/SEH
 *   - H19D-5: dshow_classes (MediaDet::put_Filter, WmpPlayer::put_currentMedia/put_currentPlaylist) SelfPin
 *   - H19D-6: EXIT-COND-WAIT-HANG (IMFSinkWriter::DoFinalize blocked on custom sink + ExitProcess)
 *   - H19D-7 / H19D-10: uncapped & fallible OOM in dwrite_layout (>4096 axes), d3drm (>4096 name,
 *             huge BMP/ReserveSpace OOM), dshow_classes (>4096 BSTR, >256 WMP attrs),
 *             mfformat (>16 MiB VIH), gdi_blit (MaskBlt >16M pixels)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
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

static int ptr_on_current_stack(const void *p)
{
    volatile char anchor = 0;
    uintptr_t a = (uintptr_t)&anchor;
    uintptr_t x = (uintptr_t)p;
    uintptr_t diff = (x > a) ? (x - a) : (a - x);
    return diff < (1u << 20);
}

/* ==================================================================
 * 1. H19D-2: shlwapi_ui (SHGetObjectCompatFlags) & p3_com_sat
 * ================================================================== */
typedef struct StackQiMock StackQiMock;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(StackQiMock *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(StackQiMock *);
    ULONG   (WINAPI *Release)(StackQiMock *);
    HRESULT (WINAPI *Slot3)(StackQiMock *, GUID *);
} StackQiMockVtbl;
struct StackQiMock {
    const StackQiMockVtbl *vt;
    int qi_calls;
    int all_on_stack;
    IUnknown *release_target;
};
static HRESULT WINAPI sq_qi(StackQiMock *self, REFIID riid, void **ppv)
{
    self->qi_calls++;
    if (!ptr_on_current_stack(riid)) self->all_on_stack = 0;
    if (self->release_target) {
        IUnknown *t = self->release_target;
        self->release_target = NULL;
        t->lpVtbl->Release(t);
    }
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sq_addref(StackQiMock *self) { (void)self; return 2; }
static ULONG WINAPI sq_release(StackQiMock *self) { (void)self; return 1; }
static HRESULT WINAPI sq_slot3(StackQiMock *self, GUID *g) { (void)self; if (g) memset(g, 0, sizeof(*g)); return E_FAIL; }
static const StackQiMockVtbl kSqVtbl = { sq_qi, sq_addref, sq_release, sq_slot3 };

static void test_h19d2_shlwapi_and_p3_com_sat(void)
{
    /* shlwapi_ui: SHGetObjectCompatFlags(obj, NULL) */
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL, "LoadLibrary shlwapi");
    if (shl) {
        typedef DWORD (WINAPI *fn_t)(IUnknown *, const GUID *);
        fn_t pSHGetObjectCompatFlags = (fn_t)(void *)GetProcAddress(shl, "SHGetObjectCompatFlags");
        CHECK(pSHGetObjectCompatFlags != NULL, "GetProcAddress SHGetObjectCompatFlags");
        if (pSHGetObjectCompatFlags) {
            StackQiMock m = { &kSqVtbl, 0, 1, NULL };
            (void)pSHGetObjectCompatFlags((IUnknown *)&m, NULL);
            CHECK(m.qi_calls >= 1, "SHGetObjectCompatFlags called QI (%d)", m.qi_calls);
            CHECK(m.all_on_stack, "SHGetObjectCompatFlags passed stack-local IID_IPersist");
        }
    }

    /* p3_com_sat: RoCreatePropertySetSerializer Serialize/Deserialize */
    HMODULE combase = LoadLibraryA("combase.dll");
    if (combase) {
        typedef struct PropSer PropSer;
        typedef struct {
            HRESULT (WINAPI *QueryInterface)(PropSer *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(PropSer *);
            ULONG   (WINAPI *Release)(PropSer *);
            HRESULT (WINAPI *GetIids)(PropSer *, ULONG *, GUID **);
            HRESULT (WINAPI *GetRuntimeClassName)(PropSer *, void **);
            HRESULT (WINAPI *GetTrustLevel)(PropSer *, int *);
            HRESULT (WINAPI *Serialize)(PropSer *, IUnknown *, void **);
            HRESULT (WINAPI *Deserialize)(PropSer *, IUnknown *, void *);
        } PropSerVtbl;
        struct PropSer { const PropSerVtbl *vt; };
        typedef HRESULT (WINAPI *create_fn)(PropSer **);
        create_fn pCreate = (create_fn)(void *)GetProcAddress(combase, "RoCreatePropertySetSerializer");
        if (pCreate) {
            PropSer *ser = NULL;
            HRESULT hr = pCreate(&ser);
            CHECK(hr == S_OK && ser != NULL, "RoCreatePropertySetSerializer hr=0x%lx", (unsigned long)hr);
            if (ser) {
                StackQiMock m = { &kSqVtbl, 0, 1, NULL };
                void *buf = (void *)0x1234;
                (void)ser->vt->Serialize(ser, (IUnknown *)&m, &buf);
                CHECK(m.qi_calls == 1 && m.all_on_stack, "RoPropertySetSerializer::Serialize stack IID (calls=%d stack=%d)", m.qi_calls, m.all_on_stack);
                m.qi_calls = 0; m.all_on_stack = 1;
                (void)ser->vt->Deserialize(ser, (IUnknown *)&m, (void *)0x1234);
                CHECK(m.qi_calls == 1 && m.all_on_stack, "RoPropertySetSerializer::Deserialize stack IID (calls=%d stack=%d)", m.qi_calls, m.all_on_stack);
                ser->vt->Release(ser);
            }
        }
    }

    /* p3_com_sat: IMetaDataDispenser::OpenScope > 4096-char path must not fail with E_INVALIDARG length cap */
    HMODULE mscoree = LoadLibraryA("mscoree.dll");
    if (mscoree) {
        typedef HRESULT (WINAPI *mdd_fn)(REFCLSID, REFIID, void **);
        mdd_fn pGetMeta = (mdd_fn)(void *)GetProcAddress(mscoree, "MetaDataGetDispenser");
        static const GUID CLSID_CorMetaDataDispenser_t = { 0xe5cb7a31, 0x7512, 0x11d2, { 0x89,0xce,0x00,0x80,0xc7,0x92,0xe5,0xd8 } };
        static const GUID IID_IMetaDataDispenser_t     = { 0x809c652e, 0x7396, 0x11d2, { 0x97,0x71,0x00,0xa0,0xc9,0xb4,0xd5,0x0c } };
        static const GUID IID_IMetaDataImport_t        = { 0x7dac8207, 0xd3ae, 0x4c75, { 0x9b,0x67,0x92,0x80,0x1a,0x49,0x7d,0x44 } };
        if (pGetMeta) {
            typedef struct MDD MDD;
            typedef struct {
                HRESULT (WINAPI *QueryInterface)(MDD *, REFIID, void **);
                ULONG   (WINAPI *AddRef)(MDD *);
                ULONG   (WINAPI *Release)(MDD *);
                HRESULT (WINAPI *DefineScope)(MDD *, REFCLSID, DWORD, REFIID, IUnknown **);
                HRESULT (WINAPI *OpenScope)(MDD *, const WCHAR *, DWORD, REFIID, IUnknown **);
            } MDDVtbl;
            struct MDD { const MDDVtbl *vt; };
            MDD *disp = NULL;
            if (pGetMeta(&CLSID_CorMetaDataDispenser_t, &IID_IMetaDataDispenser_t, (void **)&disp) == S_OK && disp) {
                size_t n = 4500;
                WCHAR *longpath = (WCHAR *)calloc(n + 16, sizeof(WCHAR));
                if (longpath) {
                    memcpy(longpath, L"C:\\nonexistent_", 15 * sizeof(WCHAR));
                    for (size_t i = 15; i < n; i++) longpath[i] = L'a';
                    longpath[n] = 0;
                    IUnknown *unk = NULL;
                    HRESULT hr = disp->vt->OpenScope(disp, longpath, 0, &IID_IMetaDataImport_t, &unk);
                    CHECK(hr != E_INVALIDARG, "OpenScope(>4096 path) must not hit 4096 E_INVALIDARG cap (got 0x%lx)", (unsigned long)hr);
                    if (unk) unk->lpVtbl->Release(unk);
                    free(longpath);
                }
                disp->vt->Release(disp);
            }
        }
    }
}

/* ==================================================================
 * 2. H19D-3 / H19D-4 / H19D-6 / H19D-10: MF (mfformat, mfwriter, mf_ext_asf)
 * ================================================================== */
static const GUID kMFMediaType_Audio    = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kMFAudioFormat_PCM    = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kMF_MT_MAJOR_TYPE     = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f } };
static const GUID kMF_MT_SUBTYPE        = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7,0x4b,0xcb,0x29,0xd7,0x2c,0x35,0xe5 } };
static const GUID kIID_IMFGetService    = { 0xfa993888, 0x4383, 0x415a, { 0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7 } };
static const GUID kIID_IMFFinalizable   = { 0xeaecb74a, 0x9a50, 0x42ce, { 0x95,0x41,0x6a,0x7f,0x57,0xaa,0x4a,0xd7 } };
static const GUID kGUID_NULL            = { 0, 0, 0, { 0 } };

/* Minimal IMFAttributes / IMFMediaType mock (35 slots) */
typedef struct MockMT MockMT;
typedef struct {
    void *slots[35];
} MockMTVtbl;
struct MockMT {
    const MockMTVtbl *vt;
    int guid_calls;
    int all_on_stack;
    IUnknown *release_on_copy;
};
static HRESULT WINAPI mmt_qi(MockMT *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mmt_addref(MockMT *s) { (void)s; return 2; }
static ULONG   WINAPI mmt_release(MockMT *s) { (void)s; return 1; }
static HRESULT WINAPI mmt_stub(MockMT *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mmt_get_u32(MockMT *s, REFIID k, UINT32 *v)
{
    s->guid_calls++;
    if (!ptr_on_current_stack(k)) s->all_on_stack = 0;
    if (v) *v = 0;
    return (HRESULT)0xC00D36E6u; /* MF_E_ATTRIBUTENOTFOUND */
}
static HRESULT WINAPI mmt_get_u64(MockMT *s, REFIID k, UINT64 *v)
{
    s->guid_calls++;
    if (!ptr_on_current_stack(k)) s->all_on_stack = 0;
    if (v) *v = 0;
    return (HRESULT)0xC00D36E6u;
}
static HRESULT WINAPI mmt_get_guid(MockMT *s, REFIID k, GUID *v)
{
    s->guid_calls++;
    if (!ptr_on_current_stack(k)) s->all_on_stack = 0;
    if (v) {
        if (memcmp(k, &kMF_MT_MAJOR_TYPE, sizeof(GUID)) == 0) *v = kMFMediaType_Audio;
        else if (memcmp(k, &kMF_MT_SUBTYPE, sizeof(GUID)) == 0) *v = kMFAudioFormat_PCM;
        else *v = kGUID_NULL;
    }
    return S_OK;
}
static HRESULT WINAPI mmt_get_blob_size(MockMT *s, REFIID k, UINT32 *v)
{
    s->guid_calls++;
    if (!ptr_on_current_stack(k)) s->all_on_stack = 0;
    if (v) *v = 0;
    return (HRESULT)0xC00D36E6u;
}
static HRESULT WINAPI mmt_get_blob(MockMT *s, REFIID k, BYTE *b, UINT32 sz, UINT32 *out)
{
    (void)b; (void)sz; (void)out;
    s->guid_calls++;
    if (!ptr_on_current_stack(k)) s->all_on_stack = 0;
    return (HRESULT)0xC00D36E6u;
}
static HRESULT WINAPI mmt_get_unknown(MockMT *s, REFIID k, REFIID riid, void **out)
{
    s->guid_calls++;
    if (!ptr_on_current_stack(k) || !ptr_on_current_stack(riid)) s->all_on_stack = 0;
    if (out) *out = NULL;
    return (HRESULT)0xC00D36E6u;
}
static HRESULT WINAPI mmt_copy_all(MockMT *s, IUnknown *dest)
{
    (void)dest;
    if (s->release_on_copy) {
        IUnknown *t = s->release_on_copy;
        s->release_on_copy = NULL;
        t->lpVtbl->Release(t);
    }
    return S_OK;
}
static MockMTVtbl make_mock_mt_vtbl(void)
{
    MockMTVtbl v;
    for (int i = 0; i < 35; i++) v.slots[i] = (void *)mmt_stub;
    v.slots[0] = (void *)mmt_qi;
    v.slots[1] = (void *)mmt_addref;
    v.slots[2] = (void *)mmt_release;
    v.slots[7] = (void *)mmt_get_u32;
    v.slots[8] = (void *)mmt_get_u64;
    v.slots[10] = (void *)mmt_get_guid;
    v.slots[14] = (void *)mmt_get_blob_size;
    v.slots[15] = (void *)mmt_get_blob;
    v.slots[18] = (void *)mmt_get_unknown;
    v.slots[32] = (void *)mmt_copy_all;
    return v;
}

/* Minimal custom IMFMediaSink + IMFFinalizableMediaSink mock */
typedef struct MockSink MockSink;
typedef struct { void *slots[14]; } MockSinkVtbl;
struct MockSink {
    const MockSinkVtbl *vt;
    int qi_calls;
    int all_on_stack;
    IUnknown *release_on_qi;
    IUnknown *release_on_addstream;
    int hang_finalize;
    HANDLE finalize_entered;
};
static HRESULT WINAPI msink_qi(MockSink *s, REFIID r, void **o)
{
    s->qi_calls++;
    if (!ptr_on_current_stack(r)) s->all_on_stack = 0;
    if (s->release_on_qi) {
        IUnknown *t = s->release_on_qi;
        s->release_on_qi = NULL;
        t->lpVtbl->Release(t);
    }
    if (s->hang_finalize && memcmp(r, &kIID_IMFFinalizable, sizeof(GUID)) == 0) {
        *o = s;
        return S_OK;
    }
    if (o) *o = NULL;
    return E_NOINTERFACE;
}
static ULONG   WINAPI msink_addref(MockSink *s) { (void)s; return 2; }
static ULONG   WINAPI msink_release(MockSink *s) { (void)s; return 1; }
static HRESULT WINAPI msink_get_chars(MockSink *s, DWORD *c) { (void)s; if (c) *c = 0; return S_OK; }
/* Minimal IMFStreamSink mock for H19D-6 BeginWriting + DoFinalize child */
typedef struct MockStreamSink MockStreamSink;
typedef struct { void *slots[14]; } MockSSVtbl;
struct MockStreamSink { const MockSSVtbl *vt; };
static HRESULT WINAPI mss_qi(MockStreamSink *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mss_addref(MockStreamSink *s) { (void)s; return 2; }
static ULONG   WINAPI mss_release(MockStreamSink *s) { (void)s; return 1; }
static HRESULT WINAPI mss_ok(MockStreamSink *s) { (void)s; return S_OK; }
static HRESULT WINAPI mss_get_ev(MockStreamSink *s, DWORD fl, void **ev) { (void)s; (void)fl; if (ev) *ev = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mss_begin_ev(MockStreamSink *s, void *cb, void *st) { (void)s; (void)cb; (void)st; return S_OK; }
static HRESULT WINAPI mss_end_ev(MockStreamSink *s, void *r, void **ev) { (void)s; (void)r; if (ev) *ev = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mss_queue_ev(MockStreamSink *s, DWORD t, REFIID g, HRESULT h, const void *v) { (void)s; (void)t; (void)g; (void)h; (void)v; return S_OK; }
static HRESULT WINAPI mss_get_sink(MockStreamSink *s, void **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mss_get_id(MockStreamSink *s, DWORD *id) { (void)s; if (id) *id = 0; return S_OK; }
static HRESULT WINAPI mss_get_mth(MockStreamSink *s, void **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mss_proc(MockStreamSink *s, void *smp) { (void)s; (void)smp; return S_OK; }
static HRESULT WINAPI mss_marker(MockStreamSink *s, DWORD t, const void *v, const void *c) { (void)s; (void)t; (void)v; (void)c; return S_OK; }
static HRESULT WINAPI mss_flush(MockStreamSink *s) { (void)s; return S_OK; }
static const MockSSVtbl kMockSSVtbl = {{
    (void *)mss_qi, (void *)mss_addref, (void *)mss_release,
    (void *)mss_get_ev, (void *)mss_begin_ev, (void *)mss_end_ev, (void *)mss_queue_ev,
    (void *)mss_get_sink, (void *)mss_get_id, (void *)mss_get_mth,
    (void *)mss_proc, (void *)mss_marker, (void *)mss_flush, (void *)mss_ok
}};
static MockStreamSink g_mock_ss = { &kMockSSVtbl };

static HRESULT WINAPI msink_add_stream(MockSink *s, DWORD id, IUnknown *mt, IUnknown **out)
{
    (void)id; (void)mt;
    if (s->release_on_addstream) {
        IUnknown *t = s->release_on_addstream;
        s->release_on_addstream = NULL;
        t->lpVtbl->Release(t);
    }
    if (s->hang_finalize) {
        if (out) *out = (IUnknown *)&g_mock_ss;
        return S_OK;
    }
    if (out) *out = NULL;
    return E_FAIL;
}
static HRESULT WINAPI msink_rem_stream(MockSink *s, DWORD id) { (void)s; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI msink_get_count(MockSink *s, DWORD *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI msink_get_idx(MockSink *s, DWORD i, IUnknown **o) { (void)s; (void)i; if (o) *o = NULL; return E_INVALIDARG; }
static HRESULT WINAPI msink_get_id(MockSink *s, DWORD id, IUnknown **o) { (void)s; (void)id; if (o) *o = NULL; return E_INVALIDARG; }
static HRESULT WINAPI msink_set_clk(MockSink *s, IUnknown *c) { (void)s; (void)c; return S_OK; }
static HRESULT WINAPI msink_get_clk(MockSink *s, IUnknown **c) { (void)s; if (c) *c = NULL; return E_NOTIMPL; }
static HRESULT WINAPI msink_shutdown(MockSink *s) { (void)s; return S_OK; }
static HRESULT WINAPI msink_begin_finalize(MockSink *s, IUnknown *cb, IUnknown *st)
{
    (void)cb; (void)st;
    /* Intentionally never invoke cb so Writer::finish() blocks waiting for finalize */
    if (s->finalize_entered) SetEvent(s->finalize_entered);
    return S_OK;
}
static HRESULT WINAPI msink_end_finalize(MockSink *s, IUnknown *r) { (void)s; (void)r; return S_OK; }

static MockSinkVtbl make_mock_sink_vtbl(void)
{
    MockSinkVtbl v = {{
        (void *)msink_qi, (void *)msink_addref, (void *)msink_release,
        (void *)msink_get_chars, (void *)msink_add_stream, (void *)msink_rem_stream,
        (void *)msink_get_count, (void *)msink_get_idx, (void *)msink_get_id,
        (void *)msink_set_clk, (void *)msink_get_clk, (void *)msink_shutdown,
        (void *)msink_begin_finalize, (void *)msink_end_finalize
    }};
    return v;
}

/* Minimal IMFSinkWriter vtable */
typedef struct SW SW;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(SW *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(SW *);
    ULONG   (WINAPI *Release)(SW *);
    HRESULT (WINAPI *AddStream)(SW *, IUnknown *, DWORD *);
    HRESULT (WINAPI *SetInputMediaType)(SW *, DWORD, IUnknown *, IUnknown *);
    HRESULT (WINAPI *BeginWriting)(SW *);
    HRESULT (WINAPI *WriteSample)(SW *, DWORD, IUnknown *);
    HRESULT (WINAPI *SendStreamTick)(SW *, DWORD, LONGLONG);
    HRESULT (WINAPI *PlaceMarker)(SW *, DWORD, void *);
    HRESULT (WINAPI *NotifyEndOfSegment)(SW *, DWORD);
    HRESULT (WINAPI *Flush)(SW *, DWORD);
    HRESULT (WINAPI *DoFinalize)(SW *);
    HRESULT (WINAPI *GetServiceForStream)(SW *, DWORD, REFIID, REFIID, void **);
} SWVtbl;
struct SW { const SWVtbl *vt; };

/* Minimal IMFMediaBuffer mock for ASFSplitter/ASFIndexer SelfPin */
typedef struct MockBuf MockBuf;
typedef struct { void *slots[8]; } MockBufVtbl;
struct MockBuf {
    const MockBufVtbl *vt;
    IUnknown *release_on_lock;
    BYTE data[16];
};
static HRESULT WINAPI mbuf_qi(MockBuf *b, REFIID r, void **o) { (void)b; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mbuf_addref(MockBuf *b) { (void)b; return 2; }
static ULONG   WINAPI mbuf_release(MockBuf *b) { (void)b; return 1; }
static HRESULT WINAPI mbuf_lock(MockBuf *b, BYTE **p, DWORD *mx, DWORD *cur)
{
    if (b->release_on_lock) {
        IUnknown *t = b->release_on_lock;
        b->release_on_lock = NULL;
        t->lpVtbl->Release(t);
    }
    if (p) *p = b->data;
    if (mx) *mx = sizeof(b->data);
    if (cur) *cur = 0;
    return S_OK;
}
static HRESULT WINAPI mbuf_unlock(MockBuf *b) { (void)b; return S_OK; }
static HRESULT WINAPI mbuf_get_cur(MockBuf *b, DWORD *c) { (void)b; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI mbuf_set_cur(MockBuf *b, DWORD c) { (void)b; (void)c; return S_OK; }
static HRESULT WINAPI mbuf_get_max(MockBuf *b, DWORD *m)
{
    if (b->release_on_lock) {
        IUnknown *t = b->release_on_lock;
        b->release_on_lock = NULL;
        t->lpVtbl->Release(t);
    }
    if (m) *m = sizeof(b->data);
    return S_OK;
}

static void test_h19_mf(void)
{
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    HMODULE mfrw   = LoadLibraryA("mfreadwrite.dll");
    HMODULE mf     = LoadLibraryA("mf.dll");
    CHECK(mfplat != NULL && mfrw != NULL && mf != NULL, "LoadLibrary mfplat/mfreadwrite/mf");
    if (!mfplat || !mfrw || !mf) return;

    typedef HRESULT (WINAPI *startup_fn)(ULONG, DWORD);
    typedef HRESULT (WINAPI *shutdown_fn)(void);
    startup_fn pStartup = (startup_fn)(void *)GetProcAddress(mfplat, "MFStartup");
    shutdown_fn pShutdown = (shutdown_fn)(void *)GetProcAddress(mfplat, "MFShutdown");
    if (pStartup) pStartup(0x00020070, 0);

    MockMTVtbl mt_vt = make_mock_mt_vtbl();

    /* H19D-3: mfformat MFCreateMFVideoFormatFromMFMediaType passes stack-local GUIDs */
    {
        typedef HRESULT (WINAPI *vf_fn)(IUnknown *, void **, UINT32 *);
        vf_fn pCreateVF = (vf_fn)(void *)GetProcAddress(mfplat, "MFCreateMFVideoFormatFromMFMediaType");
        CHECK(pCreateVF != NULL, "GetProcAddress MFCreateMFVideoFormatFromMFMediaType");
        if (pCreateVF) {
            MockMT mt = { &mt_vt, 0, 1, NULL };
            void *vf = NULL;
            UINT32 sz = 0;
            HRESULT hr = pCreateVF((IUnknown *)&mt, &vf, &sz);
            CHECK(hr == S_OK && vf != NULL, "MFCreateMFVideoFormatFromMFMediaType hr=0x%lx", (unsigned long)hr);
            CHECK(mt.guid_calls >= 5 && mt.all_on_stack, "mfformat passed stack-local MF_MT_* GUIDs (calls=%d stack=%d)", mt.guid_calls, mt.all_on_stack);
            if (vf) CoTaskMemFree(vf);
        }
    }

    /* H19D-10: mfformat MFInitMediaTypeFromVideoInfoHeader > 16 MiB cap removed */
    {
        typedef HRESULT (WINAPI *cmt_fn)(IUnknown **);
        typedef HRESULT (WINAPI *init_vih_fn)(IUnknown *, const void *, UINT32, const GUID *);
        cmt_fn pCreateMT = (cmt_fn)(void *)GetProcAddress(mfplat, "MFCreateMediaType");
        init_vih_fn pInitVih = (init_vih_fn)(void *)GetProcAddress(mfplat, "MFInitMediaTypeFromVideoInfoHeader");
        if (pCreateMT && pInitVih) {
            IUnknown *mt = NULL;
            if (pCreateMT(&mt) == S_OK && mt) {
                UINT32 big_sz = (16u << 20) + 128u;
                BYTE *buf = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (buf) {
                    /* Minimal VIDEOINFOHEADER (88 bytes) with 32bpp 1x1 RGB */
                    BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)(buf + 48);
                    bih->biSize = sizeof(BITMAPINFOHEADER);
                    bih->biWidth = 1;
                    bih->biHeight = 1;
                    bih->biPlanes = 1;
                    bih->biBitCount = 32;
                    HRESULT hr = pInitVih(mt, buf, big_sz, NULL);
                    CHECK(hr == S_OK, "MFInitMediaTypeFromVideoInfoHeader(>16MiB) hr=0x%lx", (unsigned long)hr);
                    VirtualFree(buf, 0, MEM_RELEASE);
                }
                mt->lpVtbl->Release(mt);
            }
        }
    }

    /* H19D-3 & H19D-4: mfwriter stack IIDs, GetServiceForStream probe/staging, SelfPin UAF */
    {
        typedef HRESULT (WINAPI *csw_fn)(IUnknown *, IUnknown *, SW **);
        csw_fn pCreateSW = (csw_fn)(void *)GetProcAddress(mfrw, "MFCreateSinkWriterFromMediaSink");
        CHECK(pCreateSW != NULL, "GetProcAddress MFCreateSinkWriterFromMediaSink");
        if (pCreateSW) {
            MockSinkVtbl sk_vt = make_mock_sink_vtbl();
            MockSink sk = { &sk_vt, 0, 1, NULL, NULL, 0, NULL };
            MockMT attrs = { &mt_vt, 0, 1, NULL };
            SW *w = NULL;
            HRESULT hr = pCreateSW((IUnknown *)&sk, (IUnknown *)&attrs, &w);
            CHECK(hr == S_OK && w != NULL, "MFCreateSinkWriterFromMediaSink hr=0x%lx", (unsigned long)hr);
            CHECK(attrs.guid_calls >= 1 && attrs.all_on_stack, "mfwriter read_attributes stack GUIDs (calls=%d stack=%d)", attrs.guid_calls, attrs.all_on_stack);
            if (w) {
                /* Bad out pointer -> E_POINTER (no AV) */
                hr = w->vt->GetServiceForStream(w, 0xFFFFFFFFu, &kGUID_NULL, &kIID_IMFGetService, (void **)0x1);
                CHECK(hr == E_POINTER, "GetServiceForStream bad out -> E_POINTER (got 0x%lx)", (unsigned long)hr);

                /* Bad iid pointer -> E_POINTER or E_INVALIDARG (no AV) */
                void *out_p = (void *)0x1234;
                hr = w->vt->GetServiceForStream(w, 0xFFFFFFFFu, &kGUID_NULL, (REFIID)(uintptr_t)0x1, &out_p);
                CHECK(hr == E_POINTER || hr == E_INVALIDARG, "GetServiceForStream bad iid -> E_POINTER/E_INVALIDARG (got 0x%lx)", (unsigned long)hr);

                /* Stack-local IID_IMFGetService & SelfPin UAF on non-null service */
                static const GUID kDummySvc = { 0x11112222, 0x3333, 0x4444, { 1,2,3,4,5,6,7,8 } };
                sk.qi_calls = 0; sk.all_on_stack = 1;
                sk.release_on_qi = (IUnknown *)w;
                out_p = NULL;
                hr = w->vt->GetServiceForStream(w, 0xFFFFFFFFu, &kDummySvc, &kIID_IMFGetService, &out_p);
                CHECK(sk.qi_calls == 1 && sk.all_on_stack, "GetServiceForStream stack IID_IMFGetService (calls=%d stack=%d)", sk.qi_calls, sk.all_on_stack);
                CHECK(sk.release_on_qi == NULL, "GetServiceForStream SelfPin survived self-release");
            }

            /* AddStream SelfPin UAF */
            sk.qi_calls = 0; sk.all_on_stack = 1; sk.release_on_qi = NULL;
            w = NULL;
            if (pCreateSW((IUnknown *)&sk, NULL, &w) == S_OK && w) {
                MockMT mt = { &mt_vt, 0, 1, NULL };
                sk.release_on_addstream = (IUnknown *)w;
                DWORD idx = 99;
                (void)w->vt->AddStream(w, (IUnknown *)&mt, &idx);
                CHECK(mt.guid_calls >= 2 && mt.all_on_stack, "AddStream stack MF_MT_* GUIDs (calls=%d stack=%d)", mt.guid_calls, mt.all_on_stack);
                CHECK(sk.release_on_addstream == NULL, "AddStream SelfPin survived self-release");
            }

            /* SetInputMediaType SelfPin UAF */
            sk.release_on_addstream = NULL;
            w = NULL;
            if (pCreateSW((IUnknown *)&sk, NULL, &w) == S_OK && w) {
                MockMT mt = { &mt_vt, 0, 1, (IUnknown *)w };
                (void)w->vt->SetInputMediaType(w, 0, (IUnknown *)&mt, NULL);
                CHECK(mt.release_on_copy == NULL, "SetInputMediaType SelfPin survived self-release");
            }

            /* R1 #3: BeginWriting SelfPin UAF (release Writer inside sink->QI(IID_IMFPresentationTimeSource)) */
            sk.hang_finalize = 1;
            sk.release_on_addstream = NULL;
            sk.release_on_qi = NULL;
            sk.qi_calls = 0; sk.all_on_stack = 1;
            w = NULL;
            if (pCreateSW((IUnknown *)&sk, NULL, &w) == S_OK && w) {
                MockMT mt = { &mt_vt, 0, 1, NULL };
                DWORD idx = 0;
                if (w->vt->AddStream(w, (IUnknown *)&mt, &idx) == S_OK) {
                    sk.release_on_qi = (IUnknown *)w;
                    (void)w->vt->BeginWriting(w);
                    CHECK(sk.qi_calls >= 1 && sk.all_on_stack, "BeginWriting stack IID_IMFPresentationTimeSource (calls=%d stack=%d)", sk.qi_calls, sk.all_on_stack);
                    CHECK(sk.release_on_qi == NULL, "BeginWriting SelfPin survived self-release");
                } else {
                    w->vt->Release(w);
                }
            }
            sk.hang_finalize = 0;
        }
    }

    /* R1 #2: mfsource wrapper_qi_opt (MFCreateMFByteStreamWrapper) stack-local IIDs */
    {
        typedef HRESULT (WINAPI *wrap_fn)(IUnknown *, IUnknown **);
        wrap_fn pWrap = (wrap_fn)(void *)GetProcAddress(mfplat, "MFCreateMFByteStreamWrapper");
        if (pWrap) {
            typedef struct MockBS MockBS;
            typedef struct { void *slots[18]; } MockBSVtbl;
            struct MockBS { const MockBSVtbl *vt; int qi_calls; int all_on_stack; };
            /* Reuse StackQiMock-like layout with 18 non-null vtable slots */
            MockBSVtbl bsvt;
            for (int i = 0; i < 18; i++) bsvt.slots[i] = (void *)mmt_stub;
            bsvt.slots[0] = (void *)sq_qi;
            bsvt.slots[1] = (void *)sq_addref;
            bsvt.slots[2] = (void *)sq_release;
            StackQiMock mbs;
            mbs.vt = (const StackQiMockVtbl *)&bsvt;
            mbs.qi_calls = 0;
            mbs.all_on_stack = 1;
            mbs.release_target = NULL;
            IUnknown *wrapped = NULL;
            HRESULT hr = pWrap((IUnknown *)&mbs, &wrapped);
            CHECK(hr == S_OK && wrapped != NULL, "MFCreateMFByteStreamWrapper hr=0x%lx", (unsigned long)hr);
            CHECK(mbs.qi_calls >= 1 && mbs.all_on_stack, "wrapper_qi_opt passed stack-local IIDs (calls=%d stack=%d)", mbs.qi_calls, mbs.all_on_stack);
            if (wrapped) wrapped->lpVtbl->Release(wrapped);
        }
    }

    /* R1 #2: mfsinks archive_u32 stack-local MF_MT_* GUIDs via MP3 media sink IsMediaTypeSupported */
    {
        typedef HRESULT (WINAPI *mp3_fn)(IUnknown *, IUnknown **);
        typedef HRESULT (WINAPI *tfile_fn)(DWORD, DWORD, const WCHAR *, IUnknown **);
        mp3_fn pMp3 = (mp3_fn)(void *)GetProcAddress(mf, "MFCreateMP3MediaSink");
        tfile_fn pTmp = (tfile_fn)(void *)GetProcAddress(mfplat, "MFCreateTempFile");
        if (pMp3 && pTmp) {
            IUnknown *bs = NULL, *sink = NULL;
            if (pTmp(2, 0, L"h19", &bs) == S_OK && bs) {
                if (pMp3(bs, &sink) == S_OK && sink) {
                    typedef struct { void *s[16]; } V16;
                    typedef struct { const V16 *vt; } O16;
                    O16 *sk16 = (O16 *)sink, *ss = NULL, *mth = NULL;
                    /* GetStreamSinkByIndex is slot 6; GetMediaTypeHandler is slot 9; IsMediaTypeSupported is slot 3 */
                    if (((HRESULT (WINAPI *)(void *, DWORD, void **))sk16->vt->s[6])(sk16, 0, (void **)&ss) == S_OK && ss) {
                        if (((HRESULT (WINAPI *)(void *, void **))ss->vt->s[9])(ss, (void **)&mth) == S_OK && mth) {
                            MockMT mt = { &mt_vt, 0, 1, NULL };
                            (void)((HRESULT (WINAPI *)(void *, void *, void **))mth->vt->s[3])(mth, &mt, NULL);
                            CHECK(mt.guid_calls >= 2 && mt.all_on_stack, "mfsinks archive IsMediaTypeSupported/archive_u32 stack GUIDs (calls=%d stack=%d)", mt.guid_calls, mt.all_on_stack);
                            ((IUnknown *)mth)->lpVtbl->Release((IUnknown *)mth);
                        }
                        ((IUnknown *)ss)->lpVtbl->Release((IUnknown *)ss);
                    }
                    ((HRESULT (WINAPI *)(void *))sk16->vt->s[10])(sk16); /* Shutdown */
                    sink->lpVtbl->Release(sink);
                }
                bs->lpVtbl->Release(bs);
            }
        }
    }

    /* H19D-4: mf_ext_asf ASFSplitter::ParseData & ASFIndexer::GetCompletedIndex SelfPin */
    {
        typedef HRESULT (WINAPI *mk_sp_fn)(IUnknown **);
        typedef HRESULT (WINAPI *mk_ix_fn)(IUnknown **);
        typedef HRESULT (WINAPI *mk_ci_fn)(IUnknown **);
        typedef HRESULT (WINAPI *mk_pr_fn)(IUnknown **);
        mk_sp_fn pMkSp = (mk_sp_fn)(void *)GetProcAddress(mf, "MFCreateASFSplitter");
        mk_ix_fn pMkIx = (mk_ix_fn)(void *)GetProcAddress(mf, "MFCreateASFIndexer");
        mk_ci_fn pMkCi = (mk_ci_fn)(void *)GetProcAddress(mf, "MFCreateASFContentInfo");
        mk_pr_fn pMkPr = (mk_pr_fn)(void *)GetProcAddress(mf, "MFCreateASFProfile");
        if (pMkSp && pMkIx && pMkCi && pMkPr) {
            /* Create a minimal ContentInfo with 1 stream so Splitter/Indexer Initialize succeeds */
            typedef struct { void *s[50]; } AnyVtbl;
            typedef struct { const AnyVtbl *vt; } AnyObj;
            AnyObj *ci = NULL, *pr = NULL;
            if (pMkCi((IUnknown **)&ci) == S_OK && pMkPr((IUnknown **)&pr) == S_OK && ci && pr) {
                typedef HRESULT (WINAPI *cmt_fn)(IUnknown **);
                cmt_fn pCreateMT = (cmt_fn)(void *)GetProcAddress(mfplat, "MFCreateMediaType");
                AnyObj *mt = NULL, *sc = NULL;
                if (pCreateMT && pCreateMT((IUnknown **)&mt) == S_OK && mt) {
                    /* SetGUID(slot 24): major=Audio, subtype=PCM */
                    ((HRESULT (WINAPI *)(void *, REFIID, REFIID))mt->vt->s[24])(mt, &kMF_MT_MAJOR_TYPE, &kMFMediaType_Audio);
                    ((HRESULT (WINAPI *)(void *, REFIID, REFIID))mt->vt->s[24])(mt, &kMF_MT_SUBTYPE, &kMFAudioFormat_PCM);
                    /* IMFASFProfile::CreateStream (slot 38) & SetStream (slot 36) */
                    if (((HRESULT (WINAPI *)(void *, void *, void **))pr->vt->s[38])(pr, mt, (void **)&sc) == S_OK && sc) {
                        ((HRESULT (WINAPI *)(void *, WORD))sc->vt->s[35])(sc, 1); /* SetStreamNumber */
                        ((HRESULT (WINAPI *)(void *, void *))pr->vt->s[36])(pr, sc);
                        /* IMFASFContentInfo::SetProfile (slot 7) */
                        ((HRESULT (WINAPI *)(void *, void *))ci->vt->s[7])(ci, pr);
                        ((IUnknown *)sc)->lpVtbl->Release((IUnknown *)sc);
                    }
                    ((IUnknown *)mt)->lpVtbl->Release((IUnknown *)mt);
                }

                MockBufVtbl bvt = {{
                    (void *)mbuf_qi, (void *)mbuf_addref, (void *)mbuf_release,
                    (void *)mbuf_lock, (void *)mbuf_unlock, (void *)mbuf_get_cur,
                    (void *)mbuf_set_cur, (void *)mbuf_get_max
                }};

                AnyObj *sp = NULL;
                if (pMkSp((IUnknown **)&sp) == S_OK && sp) {
                    /* Initialize (slot 3), ParseData (slot 8) */
                    HRESULT ihr = ((HRESULT (WINAPI *)(void *, void *))sp->vt->s[3])(sp, ci);
                    CHECK(ihr == S_OK, "ASFSplitter::Initialize hr=0x%lx", (unsigned long)ihr);
                    if (ihr == S_OK) {
                        MockBuf mb = { &bvt, (IUnknown *)sp, {0} };
                        (void)((HRESULT (WINAPI *)(void *, void *, DWORD, DWORD))sp->vt->s[8])(sp, &mb, 0, 0);
                        CHECK(mb.release_on_lock == NULL, "ASFSplitter::ParseData SelfPin survived self-release");
                    } else {
                        ((IUnknown *)sp)->lpVtbl->Release((IUnknown *)sp);
                    }
                }

                AnyObj *ix = NULL;
                if (pMkIx((IUnknown **)&ix) == S_OK && ix) {
                    /* Initialize (slot 5), GetCompletedIndex (slot 15) */
                    HRESULT ihr = ((HRESULT (WINAPI *)(void *, void *))ix->vt->s[5])(ix, ci);
                    CHECK(ihr == S_OK, "ASFIndexer::Initialize hr=0x%lx", (unsigned long)ihr);
                    if (ihr == S_OK) {
                        MockBuf mb = { &bvt, (IUnknown *)ix, {0} };
                        (void)((HRESULT (WINAPI *)(void *, void *, UINT64))ix->vt->s[15])(ix, &mb, 0);
                        CHECK(mb.release_on_lock == NULL, "ASFIndexer::GetCompletedIndex SelfPin survived self-release");
                    } else {
                        ((IUnknown *)ix)->lpVtbl->Release((IUnknown *)ix);
                    }
                }
                ((IUnknown *)pr)->lpVtbl->Release((IUnknown *)pr);
                ((IUnknown *)ci)->lpVtbl->Release((IUnknown *)ci);
            }
        }
    }

    if (pShutdown) pShutdown();
}

/* ==================================================================
 * 3. H19D-3 / H19D-5 / H19D-10: dshow_classes (MediaDet & WMP)
 * ================================================================== */
static const GUID kCLSID_MediaDet           = { 0x65bd0711, 0x24d2, 0x4ff7, { 0x93,0x24,0xed,0x2e,0x5d,0x3a,0xba,0xfa } };
static const GUID kIID_IMediaDet            = { 0x65bd0710, 0x24d2, 0x4ff7, { 0x93,0x24,0xed,0x2e,0x5d,0x3a,0xba,0xfa } };
static const GUID kCLSID_WindowsMediaPlayer = { 0x6bf52a52, 0x394a, 0x11d3, { 0xb1,0x53,0x00,0xc0,0x4f,0x79,0xfa,0xa6 } };
static const GUID kIID_IWMPPlayer4          = { 0x6c497d62, 0x8919, 0x413c, { 0x82,0xdb,0xe9,0x35,0xff,0x3c,0xc5,0x88 } };
static const GUID kIID_IWMPMedia            = { 0x94d55e95, 0x3fac, 0x11d3, { 0xb1,0x55,0x00,0xc0,0x4f,0x79,0xfa,0xa6 } };

static void test_h19_dshow(void)
{
    typedef struct { void *s[32]; } AnyVtbl;
    typedef struct { const AnyVtbl *vt; } AnyObj;

    /* MediaDet::put_Filter: stack IID_IBaseFilter + SelfPin */
    AnyObj *md = NULL;
    if (CoCreateInstance(&kCLSID_MediaDet, NULL, CLSCTX_INPROC_SERVER, &kIID_IMediaDet, (void **)&md) == S_OK && md) {
        StackQiMock m = { &kSqVtbl, 0, 1, (IUnknown *)md };
        /* IMediaDet::put_Filter is slot 4 */
        (void)((HRESULT (WINAPI *)(void *, IUnknown *))md->vt->s[4])(md, (IUnknown *)&m);
        CHECK(m.qi_calls >= 1 && m.all_on_stack, "MediaDet::put_Filter stack IID_IBaseFilter (calls=%d stack=%d)", m.qi_calls, m.all_on_stack);
        CHECK(m.release_target == NULL, "MediaDet::put_Filter SelfPin survived self-release");
    }

    /* WmpPlayer::put_currentMedia & put_currentPlaylist: stack IIDs + SelfPin */
    AnyObj *wmp = NULL;
    if (CoCreateInstance(&kCLSID_WindowsMediaPlayer, NULL, CLSCTX_INPROC_SERVER, &kIID_IWMPPlayer4, (void **)&wmp) == S_OK && wmp) {
        StackQiMock m = { &kSqVtbl, 0, 1, (IUnknown *)wmp };
        /* IWMPPlayer4::put_currentMedia is slot 15 */
        (void)((HRESULT (WINAPI *)(void *, IUnknown *))wmp->vt->s[15])(wmp, (IUnknown *)&m);
        CHECK(m.qi_calls >= 1 && m.all_on_stack, "WMP::put_currentMedia stack IID (calls=%d stack=%d)", m.qi_calls, m.all_on_stack);
        CHECK(m.release_target == NULL, "WMP::put_currentMedia SelfPin survived self-release");
    }

    wmp = NULL;
    if (CoCreateInstance(&kCLSID_WindowsMediaPlayer, NULL, CLSCTX_INPROC_SERVER, &kIID_IWMPPlayer4, (void **)&wmp) == S_OK && wmp) {
        StackQiMock m = { &kSqVtbl, 0, 1, (IUnknown *)wmp };
        /* IWMPPlayer4::put_currentPlaylist is slot 22 */
        (void)((HRESULT (WINAPI *)(void *, IUnknown *))wmp->vt->s[22])(wmp, (IUnknown *)&m);
        CHECK(m.qi_calls >= 1 && m.all_on_stack, "WMP::put_currentPlaylist stack IID (calls=%d stack=%d)", m.qi_calls, m.all_on_stack);
        CHECK(m.release_target == NULL, "WMP::put_currentPlaylist SelfPin survived self-release");
    }

    /* H19D-10: WMP > 4096-char BSTR and > 256 attributes */
    wmp = NULL;
    if (CoCreateInstance(&kCLSID_WindowsMediaPlayer, NULL, CLSCTX_INPROC_SERVER, &kIID_IWMPPlayer4, (void **)&wmp) == S_OK && wmp) {
        WCHAR big[5000];
        for (int i = 0; i < 4999; i++) big[i] = L'x';
        big[4999] = 0;
        BSTR b = SysAllocStringLen(big, 4999);
        AnyObj *media = NULL;
        /* IWMPPlayer4::newMedia is slot 27 */
        HRESULT hr = ((HRESULT (WINAPI *)(void *, BSTR, void **))wmp->vt->s[27])(wmp, b, (void **)&media);
        CHECK(hr == S_OK && media != NULL, "WMP::newMedia(>4096 BSTR) hr=0x%lx", (unsigned long)hr);
        if (media) {
            /* Add 300 attributes via IWMPMedia::setItemInfo (slot 21) and put_currentMedia (slot 15) */
            for (int i = 0; i < 300; i++) {
                WCHAR kbuf[32], vbuf[32];
                wsprintfW(kbuf, L"k%d", i);
                wsprintfW(vbuf, L"v%d", i);
                BSTR bk = SysAllocString(kbuf), bv = SysAllocString(vbuf);
                ((HRESULT (WINAPI *)(void *, BSTR, BSTR))media->vt->s[21])(media, bk, bv);
                SysFreeString(bk); SysFreeString(bv);
            }
            hr = ((HRESULT (WINAPI *)(void *, void *))wmp->vt->s[15])(wmp, media);
            CHECK(hr == S_OK, "WMP::put_currentMedia(300 attrs, >4096 URL) hr=0x%lx", (unsigned long)hr);
            AnyObj *cur = NULL;
            /* get_currentMedia is slot 14 */
            hr = ((HRESULT (WINAPI *)(void *, void **))wmp->vt->s[14])(wmp, (void **)&cur);
            CHECK(hr == S_OK && cur != NULL, "WMP::get_currentMedia hr=0x%lx", (unsigned long)hr);
            if (cur) {
                LONG ac = 0;
                /* IWMPMedia::get_attributeCount is slot 18 */
                ((HRESULT (WINAPI *)(void *, LONG *))cur->vt->s[18])(cur, &ac);
                CHECK(ac == 300, "WMP::put_currentMedia preserved all 300 attrs (got %ld)", (long)ac);
                BSTR got_u = NULL;
                /* IWMPMedia::get_sourceURL is slot 8 */
                ((HRESULT (WINAPI *)(void *, BSTR *))cur->vt->s[8])(cur, &got_u);
                CHECK(got_u != NULL && SysStringLen(got_u) == 4999, "WMP preserved 4999-char URL (len=%u)", got_u ? (unsigned)SysStringLen(got_u) : 0u);
                if (got_u) SysFreeString(got_u);
                ((IUnknown *)cur)->lpVtbl->Release((IUnknown *)cur);
            }
            ((IUnknown *)media)->lpVtbl->Release((IUnknown *)media);
        }
        SysFreeString(b);
        ((IUnknown *)wmp)->lpVtbl->Release((IUnknown *)wmp);
    }

    /* R1 #2: WmpConnectionPoint::Advise stack-local IID */
    wmp = NULL;
    if (CoCreateInstance(&kCLSID_WindowsMediaPlayer, NULL, CLSCTX_INPROC_SERVER, &kIID_IWMPPlayer4, (void **)&wmp) == S_OK && wmp) {
        static const GUID kIID_ICPC = { 0xB196B284, 0xBAB4, 0x101A, { 0xB6,0x9C,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
        static const GUID kIID_WMPEv = { 0x6bf52a51, 0x394a, 0x11d3, { 0xb1,0x53,0x00,0xc0,0x4f,0x79,0xfa,0xa6 } };
        AnyObj *cpc = NULL, *cp = NULL;
        if (((IUnknown *)wmp)->lpVtbl->QueryInterface((IUnknown *)wmp, &kIID_ICPC, (void **)&cpc) == S_OK && cpc) {
            /* IConnectionPointContainer::FindConnectionPoint is slot 4 */
            if (((HRESULT (WINAPI *)(void *, REFIID, void **))cpc->vt->s[4])(cpc, &kIID_WMPEv, (void **)&cp) == S_OK && cp) {
                StackQiMock m = { &kSqVtbl, 0, 1, NULL };
                DWORD cookie = 0;
                /* IConnectionPoint::Advise is slot 5 */
                (void)((HRESULT (WINAPI *)(void *, IUnknown *, DWORD *))cp->vt->s[5])(cp, (IUnknown *)&m, &cookie);
                CHECK(m.qi_calls >= 1 && m.all_on_stack, "WmpConnectionPoint::Advise passed stack-local IID (calls=%d stack=%d)", m.qi_calls, m.all_on_stack);
                ((IUnknown *)cp)->lpVtbl->Release((IUnknown *)cp);
            }
            ((IUnknown *)cpc)->lpVtbl->Release((IUnknown *)cpc);
        }
        ((IUnknown *)wmp)->lpVtbl->Release((IUnknown *)wmp);
    }
}

/* ==================================================================
 * 4. H19D-7 / H19D-10: dwrite_layout (>4096 axes), d3drm, gdi_blit
 * ================================================================== */
static void test_h19_dwrite_d3drm_gdi(void)
{
    /* dwrite_layout: IDWriteTextFormat3::SetFontAxisValues > 4096 */
    HMODULE dw = LoadLibraryA("dwrite.dll");
    if (dw) {
        typedef HRESULT (WINAPI *dw_fn)(int, REFIID, IUnknown **);
        dw_fn pCreate = (dw_fn)(void *)GetProcAddress(dw, "DWriteCreateFactory");
        static const GUID IID_IDWriteFactory6_t = { 0xf3744d80, 0x21f7, 0x42eb, { 0xb3,0x5d,0x99,0x5b,0xc7,0x2f,0xc2,0x23 } };
        static const GUID IID_IDWriteTextFormat3_t = { 0x6d3b5641, 0xe550, 0x430d, { 0xa8,0x5b,0xb7,0xbf,0x48,0xa9,0x34,0x27 } };
        static const GUID IID_IDWriteTextLayout4_t = { 0x05a9bf42, 0x223f, 0x4441, { 0xb5,0xfb,0x82,0x63,0x68,0x5f,0x55,0xe9 } };
        typedef struct { void *s[96]; } DwVtbl;
        typedef struct { const DwVtbl *vt; } DwObj;
        typedef struct { UINT32 axisTag; float value; } AxisVal;
        DwObj *fac = NULL;
        if (pCreate && pCreate(0, &IID_IDWriteFactory6_t, (IUnknown **)&fac) == S_OK && fac) {
            DwObj *tf = NULL;
            /* IDWriteFactory::CreateTextFormat is slot 15 */
            HRESULT hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **))fac->vt->s[15])(
                fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-US", (void **)&tf);
            if (hr == S_OK && tf) {
                DwObj *tf3 = NULL;
                if (((IUnknown *)tf)->lpVtbl->QueryInterface((IUnknown *)tf, &IID_IDWriteTextFormat3_t, (void **)&tf3) == S_OK && tf3) {
                    AxisVal *axes = (AxisVal *)calloc(4500, sizeof(AxisVal));
                    if (axes) {
                        for (UINT32 i = 0; i < 4500; i++) { axes[i].axisTag = 0x74686777; axes[i].value = 400.0f; }
                        /* IDWriteTextFormat3::SetFontAxisValues is slot 38 */
                        hr = ((HRESULT (WINAPI *)(void *, const AxisVal *, UINT32))tf3->vt->s[38])(tf3, axes, 4500);
                        CHECK(hr == S_OK, "IDWriteTextFormat3::SetFontAxisValues(4500) hr=0x%lx", (unsigned long)hr);
                        free(axes);
                    }
                    ((IUnknown *)tf3)->lpVtbl->Release((IUnknown *)tf3);
                }
                DwObj *tl = NULL;
                /* IDWriteFactory::CreateTextLayout is slot 18 */
                hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, UINT32, void *, float, float, void **))fac->vt->s[18])(
                    fac, L"hello", 5, tf, 200.0f, 100.0f, (void **)&tl);
                if (hr == S_OK && tl) {
                    DwObj *tl4 = NULL;
                    if (((IUnknown *)tl)->lpVtbl->QueryInterface((IUnknown *)tl, &IID_IDWriteTextLayout4_t, (void **)&tl4) == S_OK && tl4) {
                        AxisVal *axes = (AxisVal *)calloc(4500, sizeof(AxisVal));
                        if (axes) {
                            typedef struct { UINT32 start; UINT32 len; } Range;
                            Range rng = { 0, 5 };
                            for (UINT32 i = 0; i < 4500; i++) { axes[i].axisTag = 0x74686777; axes[i].value = 400.0f; }
                            /* IDWriteTextLayout4::SetFontAxisValues is slot 84 */
                            hr = ((HRESULT (WINAPI *)(void *, const AxisVal *, UINT32, Range))tl4->vt->s[84])(tl4, axes, 4500, rng);
                            CHECK(hr == S_OK, "IDWriteTextLayout4::SetFontAxisValues(4500) hr=0x%lx", (unsigned long)hr);
                            free(axes);
                        }
                        ((IUnknown *)tl4)->lpVtbl->Release((IUnknown *)tl4);
                    }
                    ((IUnknown *)tl)->lpVtbl->Release((IUnknown *)tl);
                }
                ((IUnknown *)tf)->lpVtbl->Release((IUnknown *)tf);
            }
            ((IUnknown *)fac)->lpVtbl->Release((IUnknown *)fac);
        }
        /* R1 #2/#5: dwrite_run_advances stack-local IID_IDWriteFontFace1 + probe-before-alloc */
        {
            static const GUID IID_IDWriteFactory2_t = { 0x0439fc60, 0xca44, 0x4994, { 0x8d,0xee,0x3a,0x9a,0xf7,0xb7,0x32,0xec } };
            DwObj *fac2 = NULL;
            if (pCreate && pCreate(0, &IID_IDWriteFactory2_t, (IUnknown **)&fac2) == S_OK && fac2) {
                typedef struct { void *s[20]; } FfVtbl;
                FfVtbl ffvt;
                for (int i = 0; i < 20; i++) ffvt.s[i] = (void *)mmt_stub;
                ffvt.s[0] = (void *)sq_qi;
                ffvt.s[1] = (void *)sq_addref;
                ffvt.s[2] = (void *)sq_release;
                StackQiMock mff;
                mff.vt = (const StackQiMockVtbl *)&ffvt;
                mff.qi_calls = 0; mff.all_on_stack = 1; mff.release_target = NULL;
                typedef struct {
                    void *fontFace; float fontEmSize; UINT32 glyphCount;
                    const UINT16 *glyphIndices; const float *glyphAdvances;
                    const void *glyphOffsets; BOOL isSideways; UINT32 bidiLevel;
                } DwGlyphRun;
                UINT16 g1[2] = { 1, 2 };
                DwGlyphRun gr = { &mff, 16.0f, 2, g1, NULL, NULL, FALSE, 0 };
                IUnknown *ana = NULL;
                /* IDWriteFactory::CreateGlyphRunAnalysis is slot 23 */
                (void)((HRESULT (WINAPI *)(void *, const DwGlyphRun *, float, const void *, int, int, float, float, void **))fac2->vt->s[23])(
                    fac2, &gr, 1.0f, NULL, 0, 0, 0.0f, 0.0f, (void **)&ana);
                if (ana) ana->lpVtbl->Release(ana);
                if (mff.qi_calls > 0)
                    CHECK(mff.all_on_stack, "dwrite_run_advances passed stack-local IID_IDWriteFontFace1");
                ((IUnknown *)fac2)->lpVtbl->Release((IUnknown *)fac2);
            }
        }
    }

    /* d3drm: SetName > 4096 bytes & ReserveSpace OOM without abort */
    HMODULE d3drm = LoadLibraryA("d3drm.dll");
    if (d3drm) {
        typedef HRESULT (WINAPI *c_fn)(IUnknown **);
        c_fn pCreate = (c_fn)(void *)GetProcAddress(d3drm, "Direct3DRMCreate");
        typedef struct { void *s[40]; } RmVtbl;
        typedef struct { const RmVtbl *vt; } RmObj;
        RmObj *rm = NULL;
        if (pCreate && pCreate((IUnknown **)&rm) == S_OK && rm) {
            /* IDirect3DRM::CreateMeshBuilder is slot 6 */
            RmObj *mb = NULL;
            if (((HRESULT (WINAPI *)(void *, void **))rm->vt->s[6])(rm, (void **)&mb) == S_OK && mb) {
                /* IDirect3DRMObject::SetName is slot 8, GetName is slot 9 */
                char big_name[5000];
                memset(big_name, 'A', sizeof(big_name) - 1);
                big_name[sizeof(big_name) - 1] = 0;
                HRESULT hr = ((HRESULT (WINAPI *)(void *, const char *))mb->vt->s[8])(mb, big_name);
                CHECK(hr == S_OK, "D3DRM::SetName(4999 bytes) hr=0x%lx", (unsigned long)hr);
                DWORD sz = 0;
                hr = ((HRESULT (WINAPI *)(void *, DWORD *, char *))mb->vt->s[9])(mb, &sz, NULL);
                CHECK(hr == S_OK && sz == 5000, "D3DRM::GetName size=%lu (expected 5000)", (unsigned long)sz);

                /* IDirect3DRMMeshBuilder::ReserveSpace is slot 24: >0x1000000 artificial cap removed */
                hr = ((HRESULT (WINAPI *)(void *, DWORD, DWORD, DWORD))mb->vt->s[24])(mb, 0, 0, 0x01000001u);
                CHECK(hr == S_OK, "D3DRM::ReserveSpace(fc=0x01000001 > 0x1000000 cap) -> S_OK (got 0x%lx)", (unsigned long)hr);

                /* SIB-FIFO-OPEN-2: MeshBuilder::Load (slot 11) rejects non-regular files (Z:\dev\zero) without hanging */
                hr = ((HRESULT (WINAPI *)(void *, void *, void *, DWORD, void *, void *))mb->vt->s[11])(
                    mb, (void *)"Z:\\dev\\zero", NULL, 0 /* D3DRMLOAD_FROMFILE */, NULL, NULL);
                CHECK(hr == (HRESULT)0x88760314L, "SIB-FIFO-OPEN-2 MeshBuilder::Load(Z:\\dev\\zero) -> D3DRMERR_BADFILE (got 0x%lx)", (unsigned long)hr);
                ((IUnknown *)mb)->lpVtbl->Release((IUnknown *)mb);
            }
            /* SIB-FIFO-OPEN-1: IDirect3DRM::LoadTexture (slot 23) rejects non-regular files (Z:\dev\zero) without hanging */
            {
                void *tex = NULL;
                HRESULT hr = ((HRESULT (WINAPI *)(void *, const char *, void **))rm->vt->s[23])(rm, "Z:\\dev\\zero", &tex);
                CHECK(hr == (HRESULT)0x88760314L && tex == NULL, "SIB-FIFO-OPEN-1 LoadTexture(Z:\\dev\\zero) -> D3DRMERR_BADFILE (got 0x%lx)", (unsigned long)hr);
            }
            ((IUnknown *)rm)->lpVtbl->Release((IUnknown *)rm);
        }
    }

    /* gdi_blit: MaskBlt > 16M pixels (4100 x 4100 = 16,810,000 > 16,777,216) */
    {
        HDC hdc = CreateCompatibleDC(NULL);
        HDC hsrc = CreateCompatibleDC(NULL);
        if (hdc && hsrc) {
            BITMAPINFO bmi;
            memset(&bmi, 0, sizeof(bmi));
            bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bmi.bmiHeader.biWidth = 4100;
            bmi.bmiHeader.biHeight = -4100;
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            void *dp = NULL, *sp = NULL;
            HBITMAP hd = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &dp, NULL, 0);
            HBITMAP hs = CreateDIBSection(hsrc, &bmi, DIB_RGB_COLORS, &sp, NULL, 0);
            HBITMAP hm = CreateBitmap(4100, 4100, 1, 1, NULL);
            if (hd && hs && hm) {
                HGDIOBJ od = SelectObject(hdc, hd);
                HGDIOBJ os = SelectObject(hsrc, hs);
                BOOL ok = MaskBlt(hdc, 0, 0, 4100, 4100, hsrc, 0, 0, hm, 0, 0, MAKEROP4(SRCCOPY, BLACKNESS));
                CHECK(ok != FALSE, "MaskBlt(4100x4100 > 16M px) succeeded (err=%lu)", (unsigned long)GetLastError());
                SelectObject(hdc, od);
                SelectObject(hsrc, os);
            }
            if (hm) DeleteObject(hm);
            if (hs) DeleteObject(hs);
            if (hd) DeleteObject(hd);
        }
        if (hsrc) DeleteDC(hsrc);
        if (hdc) DeleteDC(hdc);
    }
}

/* ==================================================================
 * 5. H19D-6: EXIT-COND-WAIT-HANG child submode (IMFSinkWriter::DoFinalize)
 * ================================================================== */
static DWORD WINAPI finalize_thread_proc(void *arg)
{
    SW *w = (SW *)arg;
    (void)w->vt->DoFinalize(w);
    return 0;
}

static int run_exit_hang_child(void)
{
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    HMODULE mfrw   = LoadLibraryA("mfreadwrite.dll");
    if (!mfplat || !mfrw) return 2;
    typedef HRESULT (WINAPI *startup_fn)(ULONG, DWORD);
    startup_fn pStartup = (startup_fn)(void *)GetProcAddress(mfplat, "MFStartup");
    if (pStartup) pStartup(0x00020070, 0);
    typedef HRESULT (WINAPI *csw_fn)(IUnknown *, IUnknown *, SW **);
    csw_fn pCreateSW = (csw_fn)(void *)GetProcAddress(mfrw, "MFCreateSinkWriterFromMediaSink");
    if (!pCreateSW) return 3;

    static MockSinkVtbl sk_vt;
    sk_vt = make_mock_sink_vtbl();
    static MockSink sk;
    memset(&sk, 0, sizeof(sk));
    sk.vt = &sk_vt;
    sk.hang_finalize = 1;
    sk.finalize_entered = CreateEventA(NULL, TRUE, FALSE, NULL);

    SW *w = NULL;
    if (pCreateSW((IUnknown *)&sk, NULL, &w) != S_OK || !w) return 4;
    static MockMTVtbl mt_vt;
    mt_vt = make_mock_mt_vtbl();
    static MockMT mt;
    memset(&mt, 0, sizeof(mt));
    mt.vt = &mt_vt;
    DWORD sidx = 0;
    if (w->vt->AddStream(w, (IUnknown *)&mt, &sidx) != S_OK) return 41;
    if (w->vt->BeginWriting(w) != S_OK) return 5;

    HANDLE th = CreateThread(NULL, 0, finalize_thread_proc, w, 0, NULL);
    if (!th) return 6;
    /* Wait until writer worker is inside BeginFinalize -> blocked in wait->cond_ */
    WaitForSingleObject(sk.finalize_entered, 2000);
    Sleep(30);
    /* Now call ExitProcess while DoFinalize + worker are blocked in cond_wait */
    ExitProcess(0);
    return 7;
}

static void test_h19d6_exit_cond_wait(void)
{
    char exe[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameA");
    if (!n || n >= MAX_PATH) return;

    char cmd[MAX_PATH + 32];
    wsprintfA(cmd, "\"%s\" --exit-hang", exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok != FALSE, "CreateProcess --exit-hang (err=%lu)", (unsigned long)GetLastError());
    if (!ok) return;

    DWORD wr = WaitForSingleObject(pi.hProcess, 3000);
    DWORD code = 99;
    if (wr == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &code);
    } else {
        TerminateProcess(pi.hProcess, 1);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(wr == WAIT_OBJECT_0 && code == 0, "H19D-6 ExitProcess during blocked DoFinalize exited promptly (wr=%lu code=%lu)",
          (unsigned long)wr, (unsigned long)code);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--exit-hang") == 0)
        return run_exit_hang_child();

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_h19d2_shlwapi_and_p3_com_sat();
    test_h19_mf();
    test_h19_dshow();
    test_h19_dwrite_d3drm_gdi();
    test_h19d6_exit_cond_wait();

    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H19_MEDDW_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H19_MEDDW_1440 OK\n");
    return 0;
}
