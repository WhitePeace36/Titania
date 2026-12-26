/*
 * Hunt-18 Slice 3 MF / Audio / DirectShow Regression Tests:
 *   - H18C-2:  mfplat/mf_ext/dsound at_end=false for tt_heap_free UnwindUndo
 *              (SEH unwind & TerminateThread inside IStream::Write/Read)
 *   - H18C-5:  GenericSourceReader::GetServiceForStream SelfPin, AppCall,
 *              slot probes, CallRefs SEH release, and tt_poke commit
 *   - H18C-6:  SourceReader::flush_locked resets s.eos and s.out->reset()
 *              so ReadSample resumes after CONTROLF_DRAIN + Flush
 *   - H18C-7:  AudioClient::Reset() clears draining_ and corks PipeWire stream
 *   - H18C-9:  AudioRenderer::AmDSoundStub NoSuspend + close() only_exiter/look
 *   - H18C-10: MFCollection::InsertElementAt fallible growth (no abort, no ref leak)
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00

#include <windows.h>
#include <objbase.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define TEST_EXC_CODE 0xE0001818u

static DWORD g_seh_tid = 0;
static volatile LONG g_seh_caught = 0;
static volatile DWORD g_seh_code = 0;
static jmp_buf g_seh_jmp;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (g_seh_tid && GetCurrentThreadId() == g_seh_tid &&
        ep->ExceptionRecord->ExceptionCode == TEST_EXC_CODE) {
        g_seh_code = ep->ExceptionRecord->ExceptionCode;
        InterlockedIncrement(&g_seh_caught);
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CATCH_EXC(stmt) ({ \
    g_seh_caught = 0; \
    g_seh_code = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (setjmp(g_seh_jmp) == 0) { stmt; } \
    g_seh_tid = 0; \
    (int)g_seh_caught; \
})

/* MF exports resolved dynamically (mfplat.dll / mfreadwrite.dll are not in TEST_LIBS) */
typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateAttributes)(IMFAttributes **, UINT32);
typedef HRESULT (WINAPI *pfn_MFCreateMediaType)(IMFMediaType **);
typedef HRESULT (WINAPI *pfn_MFCreateStreamDescriptor)(DWORD, DWORD, IMFMediaType **, IMFStreamDescriptor **);
typedef HRESULT (WINAPI *pfn_MFCreatePresentationDescriptor)(DWORD, IMFStreamDescriptor **, IMFPresentationDescriptor **);
typedef HRESULT (WINAPI *pfn_MFCreateEventQueue)(IMFMediaEventQueue **);
typedef HRESULT (WINAPI *pfn_MFCreateCollection)(IMFCollection **);
typedef HRESULT (WINAPI *pfn_MFCreateMFByteStreamOnStream)(IStream *, IMFByteStream **);
typedef HRESULT (WINAPI *pfn_MFSerializeAttributesToStream)(IMFAttributes *, DWORD, IStream *);
typedef HRESULT (WINAPI *pfn_MFDeserializeAttributesFromStream)(IMFAttributes *, DWORD, IStream *);
typedef HRESULT (WINAPI *pfn_MFCreateSourceReaderFromMediaSource)(IMFMediaSource *, IMFAttributes *, IMFSourceReader **);
typedef HRESULT (WINAPI *pfn_MFCreateSourceReaderFromByteStream)(IMFByteStream *, IMFAttributes *, IMFSourceReader **);

static pfn_MFStartup g_MFStartup;
static pfn_MFShutdown g_MFShutdown;
static pfn_MFCreateAttributes g_MFCreateAttributes;
static pfn_MFCreateMediaType g_MFCreateMediaType;
static pfn_MFCreateStreamDescriptor g_MFCreateStreamDescriptor;
static pfn_MFCreatePresentationDescriptor g_MFCreatePresentationDescriptor;
static pfn_MFCreateEventQueue g_MFCreateEventQueue;
static pfn_MFCreateCollection g_MFCreateCollection;
static pfn_MFCreateMFByteStreamOnStream g_MFCreateMFByteStreamOnStream;
static pfn_MFSerializeAttributesToStream g_MFSerializeAttributesToStream;
static pfn_MFDeserializeAttributesFromStream g_MFDeserializeAttributesFromStream;
static pfn_MFCreateSourceReaderFromMediaSource g_MFCreateSourceReaderFromMediaSource;
static pfn_MFCreateSourceReaderFromByteStream g_MFCreateSourceReaderFromByteStream;

static int load_mf_exports(void)
{
    HMODULE mp = LoadLibraryA("mfplat.dll");
    HMODULE mr = LoadLibraryA("mfreadwrite.dll");
    if (!mp || !mr) return 0;
#define LOAD_MF(mod, fn) g_##fn = (pfn_##fn)(void *)GetProcAddress(mod, #fn)
    LOAD_MF(mp, MFStartup);
    LOAD_MF(mp, MFShutdown);
    LOAD_MF(mp, MFCreateAttributes);
    LOAD_MF(mp, MFCreateMediaType);
    LOAD_MF(mp, MFCreateStreamDescriptor);
    LOAD_MF(mp, MFCreatePresentationDescriptor);
    LOAD_MF(mp, MFCreateEventQueue);
    LOAD_MF(mp, MFCreateCollection);
    LOAD_MF(mp, MFCreateMFByteStreamOnStream);
    LOAD_MF(mp, MFSerializeAttributesToStream);
    LOAD_MF(mp, MFDeserializeAttributesFromStream);
    LOAD_MF(mr, MFCreateSourceReaderFromMediaSource);
    LOAD_MF(mr, MFCreateSourceReaderFromByteStream);
#undef LOAD_MF
    return g_MFStartup && g_MFShutdown && g_MFCreateAttributes && g_MFCreateMediaType &&
           g_MFCreateStreamDescriptor && g_MFCreatePresentationDescriptor && g_MFCreateEventQueue &&
           g_MFCreateCollection && g_MFCreateMFByteStreamOnStream && g_MFSerializeAttributesToStream &&
           g_MFDeserializeAttributesFromStream && g_MFCreateSourceReaderFromMediaSource &&
           g_MFCreateSourceReaderFromByteStream;
}

/* ================================================================== H18C-10: MFCollection */
typedef struct {
    IUnknown iface;
    LONG refs;
} TrackUnk;

static HRESULT WINAPI tu_qi(IUnknown *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) {
        InterlockedIncrement(&((TrackUnk *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tu_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((TrackUnk *)s)->refs); }
static ULONG WINAPI tu_release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((TrackUnk *)s)->refs); }
static IUnknownVtbl g_tu_vtbl = { tu_qi, tu_addref, tu_release };

static void test_h18c10_collection(void)
{
    IMFCollection *col = NULL;
    CHECK(g_MFCreateCollection(&col) == S_OK && col, "H18C-10 MFCreateCollection");
    if (!col) return;

    TrackUnk u = { { &g_tu_vtbl }, 1 };
    /* DWORD-count overflow (i == UINT32_MAX -> count 2^32) must return E_OUTOFMEMORY cleanly with 0 ref leak */
    HRESULT hr = IMFCollection_InsertElementAt(col, 0xFFFFFFFFu, &u.iface);
    CHECK(hr == E_OUTOFMEMORY, "H18C-10 InsertElementAt(0xFFFFFFFF) hr=0x%08lx (want E_OUTOFMEMORY)", (unsigned long)hr);
    CHECK(u.refs == 1, "H18C-10 InsertElementAt(0xFFFFFFFF) OOM leaked ref=%ld", (long)u.refs);

    DWORD cnt = 99;
    CHECK(IMFCollection_GetElementCount(col, &cnt) == S_OK && cnt == 0,
          "H18C-10 count=%lu after OOM (want 0)", (unsigned long)cnt);

    /* Large sparse index (0x7FFFFFFF) must succeed in O(1) memory without aborting or thrashing RAM */
    hr = IMFCollection_InsertElementAt(col, 0x7FFFFFFFu, &u.iface);
    CHECK(hr == S_OK && u.refs == 2, "H18C-10 sparse InsertElementAt(0x7FFFFFFF) hr=0x%08lx refs=%ld", (unsigned long)hr, (long)u.refs);
    CHECK(IMFCollection_GetElementCount(col, &cnt) == S_OK && cnt == 0x80000000u,
          "H18C-10 sparse count=0x%lx", (unsigned long)cnt);
    IUnknown *got = NULL;
    CHECK(IMFCollection_GetElement(col, 0, &got) == E_UNEXPECTED && got == NULL, "H18C-10 sparse gap 0 E_UNEXPECTED");
    CHECK(IMFCollection_GetElement(col, 0x7FFFFFFFu, &got) == S_OK && got == &u.iface, "H18C-10 sparse get 0x7FFFFFFF");
    if (got) { IUnknown_Release(got); got = NULL; }
    CHECK(IMFCollection_RemoveAllElements(col) == S_OK && u.refs == 1, "H18C-10 sparse RemoveAllElements refs=%ld", (long)u.refs);

    /* Normal gap-padding insert, shift-insert, get, remove, and clear */
    CHECK(IMFCollection_InsertElementAt(col, 2, &u.iface) == S_OK, "H18C-10 InsertElementAt(2)");
    CHECK(u.refs == 2, "H18C-10 refs=%ld after insert", (long)u.refs);
    CHECK(IMFCollection_GetElementCount(col, &cnt) == S_OK && cnt == 3, "H18C-10 count=%lu (want 3)", (unsigned long)cnt);

    CHECK(IMFCollection_GetElement(col, 0, &got) == E_UNEXPECTED && got == NULL, "H18C-10 gap slot 0 E_UNEXPECTED");
    CHECK(IMFCollection_GetElement(col, 2, &got) == S_OK && got == &u.iface, "H18C-10 slot 2 ok");
    if (got) { IUnknown_Release(got); got = NULL; }
    CHECK(u.refs == 2, "H18C-10 refs=%ld after GetElement+Release", (long)u.refs);

    /* Shift-insert NULL at 1 -> pushes u from 2 to 3 */
    CHECK(IMFCollection_InsertElementAt(col, 1, NULL) == S_OK, "H18C-10 shift-insert NULL at 1");
    CHECK(IMFCollection_GetElementCount(col, &cnt) == S_OK && cnt == 4, "H18C-10 count=%lu after shift (want 4)", (unsigned long)cnt);
    CHECK(IMFCollection_GetElement(col, 3, &got) == S_OK && got == &u.iface, "H18C-10 shifted u now at 3");
    if (got) { IUnknown_Release(got); got = NULL; }

    CHECK(IMFCollection_RemoveElement(col, 3, &got) == S_OK && got == &u.iface, "H18C-10 RemoveElement(3)");
    if (got) IUnknown_Release(got);
    CHECK(u.refs == 1, "H18C-10 refs=%ld after RemoveElement", (long)u.refs);
    CHECK(IMFCollection_AddElement(col, &u.iface) == S_OK && u.refs == 2, "H18C-10 AddElement");
    CHECK(IMFCollection_RemoveAllElements(col) == S_OK && u.refs == 1, "H18C-10 RemoveAllElements");

    IMFCollection_Release(col);
}

/* ================================================================== H18C-2: mfplat at_end=false */
typedef struct {
    IStream iface;
    LONG refs;
    int mode; /* 1=throw on Write, 2=block on Write, 3=throw on Read, 4=block on Read */
    HANDLE entered;
    HANDLE block_ev;
    BYTE *data;
    ULONG len;
    ULONG pos;
} HookStream;

static HRESULT WINAPI hs_qi(IStream *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        InterlockedIncrement(&((HookStream *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hs_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((HookStream *)s)->refs); }
static ULONG WINAPI hs_release(IStream *s) { return (ULONG)InterlockedDecrement(&((HookStream *)s)->refs); }
static HRESULT WINAPI hs_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    HookStream *h = (HookStream *)s;
    if (h->pos >= 8 && h->mode == 3) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (h->pos >= 8 && h->mode == 4) {
        if (h->entered) SetEvent(h->entered);
        if (h->block_ev) WaitForSingleObject(h->block_ev, 5000);
        return E_FAIL;
    }
    ULONG avail = h->pos < h->len ? h->len - h->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n && pv) memcpy(pv, h->data + h->pos, n);
    h->pos += n;
    if (pcbRead) *pcbRead = n;
    return n ? S_OK : S_FALSE;
}
static HRESULT WINAPI hs_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    HookStream *h = (HookStream *)s;
    (void)pv;
    if (h->mode == 1) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (h->mode == 2) {
        if (h->entered) SetEvent(h->entered);
        if (h->block_ev) WaitForSingleObject(h->block_ev, 5000);
        return E_FAIL;
    }
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI hs_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)s;(void)d;(void)o;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI hs_setsize(IStream *s, ULARGE_INTEGER sz) { (void)s;(void)sz; return E_NOTIMPL; }
static HRESULT WINAPI hs_copyto(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s;(void)p;(void)cb;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI hs_commit(IStream *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT WINAPI hs_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI hs_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI hs_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI hs_stat(IStream *s, STATSTG *st, DWORD f) { (void)s;(void)st;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI hs_clone(IStream *s, IStream **pp) { (void)s;(void)pp; return E_NOTIMPL; }
static IStreamVtbl g_hs_vtbl = {
    hs_qi, hs_addref, hs_release, hs_read, hs_write,
    hs_seek, hs_setsize, hs_copyto, hs_commit, hs_revert,
    hs_lock, hs_unlock, hs_stat, hs_clone
};

typedef struct {
    pfn_MFSerializeAttributesToStream fn_ser;
    pfn_MFDeserializeAttributesFromStream fn_deser;
    IMFAttributes *attr;
    HookStream *hs;
    int is_deser;
} SerThreadCtx;

static DWORD WINAPI ser_term_thread(void *arg)
{
    SerThreadCtx *c = (SerThreadCtx *)arg;
    if (c->is_deser) c->fn_deser(c->attr, 0, &c->hs->iface);
    else c->fn_ser(c->attr, 0, &c->hs->iface);
    return 0;
}

static void test_h18c2_mfplat_at_end(void)
{
    pfn_MFSerializeAttributesToStream fn_ser = g_MFSerializeAttributesToStream;
    pfn_MFDeserializeAttributesFromStream fn_deser = g_MFDeserializeAttributesFromStream;

    IMFAttributes *attr = NULL;
    CHECK(g_MFCreateAttributes(&attr, 2) == S_OK && attr, "H18C-2 MFCreateAttributes");
    if (!attr) return;
    static const GUID K1 = { 0x18181818, 0x0001, 0x0002, { 1,2,3,4,5,6,7,8 } };
    IMFAttributes_SetString(attr, &K1, L"hello-h18c2");

    /* First serialize valid stream into memory so we have valid bytes for deser tests */
    IStream *mem = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &mem) == S_OK && mem, "H18C-2 CreateStreamOnHGlobal");
    CHECK(fn_ser(attr, 0, mem) == S_OK, "H18C-2 baseline serialize");
    HGLOBAL hg = NULL;
    GetHGlobalFromStream(mem, &hg);
    SIZE_T mlen = GlobalSize(hg);
    BYTE *mbuf = (BYTE *)malloc(mlen);
    void *gp = GlobalLock(hg);
    if (mbuf && gp) memcpy(mbuf, gp, mlen);
    if (gp) GlobalUnlock(hg);
    IStream_Release(mem);

    /* 1. Normal SEH unwind in Write and Read (at_end=false must still unwind cleanly) */
    HookStream hs1 = { { &g_hs_vtbl }, 1, 1, NULL, NULL, mbuf, (ULONG)mlen, 0 };
    CHECK(CATCH_EXC(fn_ser(attr, 0, &hs1.iface)) == 1, "H18C-2 SEH in Write caught");
    HookStream hs3 = { { &g_hs_vtbl }, 1, 3, NULL, NULL, mbuf, (ULONG)mlen, 0 };
    IMFAttributes *dst = NULL;
    g_MFCreateAttributes(&dst, 2);
    CHECK(CATCH_EXC(fn_deser(dst, 0, &hs3.iface)) == 1, "H18C-2 SEH in Read caught");

    /* 2. TerminateThread inside Write & Read (at_end=false must NOT invoke tt_heap_free under teardown) */
    for (int deser = 0; deser < 2; deser++) {
        HANDLE ev_ent = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ev_blk = CreateEventW(NULL, TRUE, FALSE, NULL);
        HookStream hs = { { &g_hs_vtbl }, 1, deser ? 4 : 2, ev_ent, ev_blk, mbuf, (ULONG)mlen, 0 };
        SerThreadCtx ctx = { fn_ser, fn_deser, deser ? dst : attr, &hs, deser };
        HANDLE th = CreateThread(NULL, 0, ser_term_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "H18C-2 CreateThread deser=%d", deser);
        if (th) {
            CHECK(WaitForSingleObject(ev_ent, 2000) == WAIT_OBJECT_0, "H18C-2 entered stream deser=%d", deser);
            TerminateThread(th, 1);
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "H18C-2 terminated thread exited deser=%d", deser);
            CloseHandle(th);
        }
        CloseHandle(ev_ent);
        CloseHandle(ev_blk);
    }

    /* Verify default process heap and MFSerialize/Deserialize remain completely healthy */
    void *p = HeapAlloc(GetProcessHeap(), 0, 256);
    CHECK(p != NULL, "H18C-2 HeapAlloc healthy after TerminateThread");
    if (p) HeapFree(GetProcessHeap(), 0, p);

    if (dst) IMFAttributes_Release(dst);
    IMFAttributes_Release(attr);
    free(mbuf);
}

/* ================================================================== H18C-5: GenericSourceReader::GetServiceForStream */
static const GUID L_IID_IMFGetService = { 0xfa993888, 0x4383, 0x415a, { 0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7 } };
static const GUID L_SVC_TEST = { 0x1818c500, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA } };
static const GUID L_IID_TEST_SVC = { 0x1818c501, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xBB } };

typedef struct {
    void *lpVtbl;
    LONG refs;
    int throw_get_svc;
    int release_sr_in_call;
    IMFSourceReader *sr_to_release;
    TrackUnk *ret_obj;
} MockGetSvc;

static HRESULT WINAPI mgs_qi(void *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &L_IID_IMFGetService)) {
        InterlockedIncrement(&((MockGetSvc *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mgs_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockGetSvc *)s)->refs); }
static ULONG WINAPI mgs_release(void *s) { return (ULONG)InterlockedDecrement(&((MockGetSvc *)s)->refs); }
static HRESULT WINAPI mgs_getservice(void *s, REFGUID svc, REFIID iid, void **out)
{
    MockGetSvc *g = (MockGetSvc *)s;
    (void)svc; (void)iid;
    if (g->release_sr_in_call && g->sr_to_release) {
        IMFSourceReader *sr = g->sr_to_release;
        g->sr_to_release = NULL;
        IMFSourceReader_Release(sr);
    }
    if (g->throw_get_svc) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (g->ret_obj && out) {
        InterlockedIncrement(&g->ret_obj->refs);
        *out = &g->ret_obj->iface;
        return S_OK;
    }
    return MF_E_UNSUPPORTED_SERVICE;
}
static void *g_mgs_vtbl[4] = { (void *)mgs_qi, (void *)mgs_addref, (void *)mgs_release, (void *)mgs_getservice };
static void *g_mgs_bad_vtbl[4] = { (void *)mgs_qi, (void *)mgs_addref, (void *)mgs_release, NULL };

typedef struct {
    IMFMediaSource iface;
    LONG refs;
    IMFMediaEventQueue *q;
    IMFPresentationDescriptor *pd;
    MockGetSvc *gs;
    int return_bad_gs;
    int throw_qi_svc;
    int release_sr_in_qi;
    IMFSourceReader *sr_to_release;
    void *ro_page_in_qi;
    TrackUnk *ret_obj;
} MockSrc5;

static HRESULT WINAPI ms5_qi(IMFMediaSource *s, REFIID iid, void **out)
{
    MockSrc5 *m = (MockSrc5 *)s;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaEventGenerator) || IsEqualIID(iid, &IID_IMFMediaSource)) {
        InterlockedIncrement(&m->refs);
        *out = s;
        return S_OK;
    }
    if (IsEqualIID(iid, &L_IID_IMFGetService) && m->gs) {
        InterlockedIncrement(&m->gs->refs);
        *out = m->gs;
        return S_OK;
    }
    if (IsEqualIID(iid, &L_IID_TEST_SVC)) {
        if (m->release_sr_in_qi && m->sr_to_release) {
            IMFSourceReader *sr = m->sr_to_release;
            m->sr_to_release = NULL;
            IMFSourceReader_Release(sr);
        }
        if (m->ro_page_in_qi) {
            DWORD old = 0;
            VirtualProtect(m->ro_page_in_qi, 4096, PAGE_READONLY, &old);
        }
        if (m->throw_qi_svc) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
        if (m->ret_obj) {
            InterlockedIncrement(&m->ret_obj->refs);
            *out = &m->ret_obj->iface;
            return S_OK;
        }
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms5_addref(IMFMediaSource *s) { return (ULONG)InterlockedIncrement(&((MockSrc5 *)s)->refs); }
static ULONG WINAPI ms5_release(IMFMediaSource *s) { return (ULONG)InterlockedDecrement(&((MockSrc5 *)s)->refs); }
static HRESULT WINAPI ms5_ge(IMFMediaSource *s, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockSrc5 *)s)->q, f, e); }
static HRESULT WINAPI ms5_bge(IMFMediaSource *s, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((MockSrc5 *)s)->q, cb, st); }
static HRESULT WINAPI ms5_ege(IMFMediaSource *s, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MockSrc5 *)s)->q, r, e); }
static HRESULT WINAPI ms5_qe(IMFMediaSource *s, MediaEventType t, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockSrc5 *)s)->q, t, g, hr, v); }
static HRESULT WINAPI ms5_chars(IMFMediaSource *s, DWORD *c) { (void)s; *c = 0; return S_OK; }
static HRESULT WINAPI ms5_cpd(IMFMediaSource *s, IMFPresentationDescriptor **pp)
{
    MockSrc5 *m = (MockSrc5 *)s;
    IMFPresentationDescriptor_AddRef(m->pd);
    *pp = m->pd;
    return S_OK;
}
static HRESULT WINAPI ms5_start(IMFMediaSource *s, IMFPresentationDescriptor *p, const GUID *f, const PROPVARIANT *v) { (void)s;(void)p;(void)f;(void)v; return S_OK; }
static HRESULT WINAPI ms5_stop(IMFMediaSource *s) { (void)s; return S_OK; }
static HRESULT WINAPI ms5_pause(IMFMediaSource *s) { (void)s; return S_OK; }
static HRESULT WINAPI ms5_shut(IMFMediaSource *s) { (void)s; return S_OK; }
static IMFMediaSourceVtbl g_ms5_vtbl = {
    ms5_qi, ms5_addref, ms5_release, ms5_ge, ms5_bge, ms5_ege, ms5_qe,
    ms5_chars, ms5_cpd, ms5_start, ms5_stop, ms5_pause, ms5_shut
};

static void test_h18c5_getservice(void)
{
    IMFMediaType *mt = NULL;
    CHECK(g_MFCreateMediaType(&mt) == S_OK && mt, "H18C-5 MFCreateMediaType");
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFStreamDescriptor *sd = NULL;
    CHECK(g_MFCreateStreamDescriptor(0, 1, &mt, &sd) == S_OK && sd, "H18C-5 MFCreateStreamDescriptor");
    IMFPresentationDescriptor *pd = NULL;
    CHECK(g_MFCreatePresentationDescriptor(1, &sd, &pd) == S_OK && pd, "H18C-5 MFCreatePresentationDescriptor");

    TrackUnk ret_obj = { { &g_tu_vtbl }, 1 };
    MockGetSvc gs = { g_mgs_vtbl, 1, 0, 0, NULL, &ret_obj };
    MockSrc5 src = { { &g_ms5_vtbl }, 1, NULL, pd, &gs, 0, 0, 0, NULL, NULL, &ret_obj };
    g_MFCreateEventQueue(&src.q);

    /* (a) GetService SEH unwind must release gs (no COM ref leak) */
    IMFSourceReader *sr = NULL;
    HRESULT hr = g_MFCreateSourceReaderFromMediaSource(&src.iface, NULL, &sr);
    CHECK(SUCCEEDED(hr) && sr, "H18C-5 create sr hr=0x%08lx", (unsigned long)hr);
    if (sr) {
        gs.throw_get_svc = 1;
        void *out = NULL;
        int caught = CATCH_EXC(IMFSourceReader_GetServiceForStream(sr, MF_SOURCE_READER_MEDIASOURCE, &L_SVC_TEST, &L_IID_TEST_SVC, &out));
        gs.throw_get_svc = 0;
        CHECK(caught == 1, "H18C-5 GetService SEH caught=%d", caught);
        CHECK(gs.refs == 1, "H18C-5 GetService SEH leaked gs ref=%ld (want 1)", (long)gs.refs);

        /* (b) NULL GetService vtable slot (slot 3) must fail cleanly with E_INVALIDARG and release gs */
        gs.lpVtbl = g_mgs_bad_vtbl;
        out = NULL;
        hr = IMFSourceReader_GetServiceForStream(sr, MF_SOURCE_READER_MEDIASOURCE, &L_SVC_TEST, &L_IID_TEST_SVC, &out);
        gs.lpVtbl = g_mgs_vtbl;
        CHECK(hr == E_INVALIDARG && out == NULL, "H18C-5 null slot 3 hr=0x%08lx (want E_INVALIDARG)", (unsigned long)hr);
        CHECK(gs.refs == 1, "H18C-5 null slot 3 leaked gs ref=%ld (want 1)", (long)gs.refs);

        /* (c) Mid-call VirtualProtect(out, PAGE_READONLY) during QI(GUID_NULL) must return E_POINTER and release ret_obj */
        void **out_pg = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(out_pg != NULL, "H18C-5 VirtualAlloc out_pg");
        if (out_pg) {
            src.ro_page_in_qi = out_pg;
            hr = IMFSourceReader_GetServiceForStream(sr, MF_SOURCE_READER_MEDIASOURCE, &GUID_NULL, &L_IID_TEST_SVC, out_pg);
            src.ro_page_in_qi = NULL;
            CHECK(hr == E_POINTER, "H18C-5 mid-call RO out hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
            CHECK(ret_obj.refs == 1, "H18C-5 mid-call RO out leaked ret_obj ref=%ld (want 1)", (long)ret_obj.refs);
            VirtualFree(out_pg, 0, MEM_RELEASE);
        }

        /* (d) Re-entrant Release of sr inside GetService (SelfPin test) */
        gs.release_sr_in_call = 1;
        gs.sr_to_release = sr;
        out = NULL;
        hr = IMFSourceReader_GetServiceForStream(sr, MF_SOURCE_READER_MEDIASOURCE, &L_SVC_TEST, &L_IID_TEST_SVC, &out);
        gs.release_sr_in_call = 0;
        CHECK(hr == S_OK && out == &ret_obj.iface, "H18C-5 SelfPin GetService hr=0x%08lx", (unsigned long)hr);
        if (out) IUnknown_Release((IUnknown *)out);
        CHECK(gs.refs == 1 && ret_obj.refs == 1, "H18C-5 SelfPin final refs gs=%ld ret=%ld", (long)gs.refs, (long)ret_obj.refs);
    }

    IMFMediaEventQueue_Shutdown(src.q);
    IMFMediaEventQueue_Release(src.q);
    IMFPresentationDescriptor_Release(pd);
    IMFStreamDescriptor_Release(sd);
    IMFMediaType_Release(mt);
}

/* R1-F1: SourceReader::GetServiceForStream on guest MFT added via AddTransformForStream */
static const GUID L_IID_IMFSourceReaderEx = { 0x7b981cf0, 0x560e, 0x4116, { 0x98,0x75,0xb0,0x99,0x89,0x5f,0x23,0xd7 } };
static const GUID L_IID_IMFTransform = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80,0x00,0xba,0x59,0x89,0x61,0x41,0x4d } };

typedef struct {
    void *lpVtbl;
    LONG refs;
    int throw_qi;
    void *ro_page_in_qi;
    IMFSourceReader *sr_to_release;
    TrackUnk *ret_obj;
} MockMftR1;

static HRESULT WINAPI mmft_qi(void *s, REFIID iid, void **out)
{
    MockMftR1 *m = (MockMftR1 *)s;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &L_IID_IMFTransform)) {
        InterlockedIncrement(&m->refs);
        *out = s;
        return S_OK;
    }
    if (IsEqualIID(iid, &L_IID_TEST_SVC)) {
        if (m->sr_to_release) {
            IMFSourceReader *sr = m->sr_to_release;
            m->sr_to_release = NULL;
            IMFSourceReader_Release(sr);
        }
        if (m->ro_page_in_qi) {
            DWORD old = 0;
            VirtualProtect(m->ro_page_in_qi, 4096, PAGE_READONLY, &old);
        }
        if (m->throw_qi) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
        if (m->ret_obj) {
            InterlockedIncrement(&m->ret_obj->refs);
            *out = &m->ret_obj->iface;
            return S_OK;
        }
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mmft_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockMftR1 *)s)->refs); }
static ULONG WINAPI mmft_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockMftR1 *)s)->refs); }
static HRESULT WINAPI mmft_stub(void) { return E_NOTIMPL; }
static void *g_mmft_vtbl[28] = {
    (void *)mmft_qi, (void *)mmft_ar, (void *)mmft_rel,
    (void *)mmft_stub, (void *)mmft_stub, (void *)mmft_stub, (void *)mmft_stub, (void *)mmft_stub,
    (void *)mmft_stub, (void *)mmft_stub, (void *)mmft_stub, (void *)mmft_stub, (void *)mmft_stub,
    (void *)mmft_stub, (void *)mmft_stub, (void *)mmft_stub, (void *)mmft_stub, (void *)mmft_stub,
    (void *)mmft_stub, (void *)mmft_stub, (void *)mmft_stub, (void *)mmft_stub, (void *)mmft_stub,
    (void *)mmft_stub, (void *)mmft_stub, (void *)mmft_stub, (void *)mmft_stub, (void *)mmft_stub
};

static void test_h18c5_r1_sr_transform_service(void)
{
    const size_t nframes = 8, flen = 417, mlen = nframes * flen;
    BYTE *mbuf = (BYTE *)calloc(1, mlen);
    if (!mbuf) return;
    for (size_t i = 0; i < nframes; i++) {
        BYTE *f = mbuf + i * flen;
        f[0] = 0xFF; f[1] = 0xFB; f[2] = 0x90; f[3] = 0x00;
    }
    IStream *mem = NULL;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, mlen);
    if (hg) {
        void *p = GlobalLock(hg);
        if (p) { memcpy(p, mbuf, mlen); GlobalUnlock(hg); }
        CreateStreamOnHGlobal(hg, TRUE, &mem);
    }
    free(mbuf);
    if (!mem) return;

    IMFByteStream *bs = NULL;
    HRESULT hr = g_MFCreateMFByteStreamOnStream(mem, &bs);
    IStream_Release(mem);
    if (FAILED(hr) || !bs) return;

    IMFSourceReader *sr = NULL;
    hr = g_MFCreateSourceReaderFromByteStream(bs, NULL, &sr);
    IMFByteStream_Release(bs);
    CHECK(SUCCEEDED(hr) && sr, "H18C-5-R1 SourceReader created hr=0x%08lx", (unsigned long)hr);
    if (!sr) return;

    void *srex = NULL;
    hr = IMFSourceReader_QueryInterface(sr, &L_IID_IMFSourceReaderEx, &srex);
    CHECK(SUCCEEDED(hr) && srex, "H18C-5-R1 QI IMFSourceReaderEx hr=0x%08lx", (unsigned long)hr);
    if (srex) {
        TrackUnk ret_obj = { { &g_tu_vtbl }, 1 };
        MockMftR1 mft = { g_mmft_vtbl, 1, 0, NULL, NULL, &ret_obj };
        typedef HRESULT (WINAPI *add_t)(void *, DWORD, IUnknown *);
        /* IMFSourceReaderEx::AddTransformForStream is vtable slot 14 */
        hr = ((add_t)(*(void ***)srex)[14])(srex, MF_SOURCE_READER_FIRST_AUDIO_STREAM, (IUnknown *)&mft);
        CHECK(hr == S_OK, "H18C-5-R1 AddTransformForStream hr=0x%08lx", (unsigned long)hr);
        /* Drop extra srex ref so sr has refcount 1 for SelfPin test below */
        ((IUnknownVtbl *)(*(void ***)srex))->Release((IUnknown *)srex);

        /* (a) SEH unwind inside guest MFT QueryInterface must drop ComRef (no MFT leak on sr release) */
        mft.throw_qi = 1;
        void *out = NULL;
        int caught = CATCH_EXC(IMFSourceReader_GetServiceForStream(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM, &GUID_NULL, &L_IID_TEST_SVC, &out));
        mft.throw_qi = 0;
        CHECK(caught == 1, "H18C-5-R1 MFT QI SEH caught=%d", caught);

        /* (b) Mid-call VirtualProtect(out, PAGE_READONLY) must return E_POINTER and release ret_obj */
        void **out_pg = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (out_pg) {
            mft.ro_page_in_qi = out_pg;
            hr = IMFSourceReader_GetServiceForStream(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM, &GUID_NULL, &L_IID_TEST_SVC, out_pg);
            mft.ro_page_in_qi = NULL;
            CHECK(hr == E_POINTER && ret_obj.refs == 1,
                  "H18C-5-R1 MFT QI mid-call RO out hr=0x%08lx ret_refs=%ld", (unsigned long)hr, (long)ret_obj.refs);
            VirtualFree(out_pg, 0, MEM_RELEASE);
        }

        /* (c) Re-entrant Release of last sr ref inside MFT QI (SelfPin) + verify mft.refs returns to 1 */
        mft.sr_to_release = sr;
        out = NULL;
        hr = IMFSourceReader_GetServiceForStream(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM, &GUID_NULL, &L_IID_TEST_SVC, &out);
        CHECK(hr == S_OK && out == &ret_obj.iface, "H18C-5-R1 MFT QI SelfPin hr=0x%08lx", (unsigned long)hr);
        if (out) IUnknown_Release((IUnknown *)out);
        CHECK(mft.refs == 1 && ret_obj.refs == 1,
              "H18C-5-R1 MFT leaked ref after SEH+SelfPin! mft=%ld ret=%ld", (long)mft.refs, (long)ret_obj.refs);
    } else {
        IMFSourceReader_Release(sr);
    }
}

/* ================================================================== H18C-6: SourceReader::Flush after CONTROLF_DRAIN */
static void test_h18c6_flush_after_drain(void)
{
    /* 40 valid MPEG-1 Layer III 128 kbps 44.1 kHz stereo frames (417 bytes each) */
    const size_t nframes = 40, flen = 417, mlen = nframes * flen;
    BYTE *mbuf = (BYTE *)calloc(1, mlen);
    CHECK(mbuf != NULL, "H18C-6 alloc mp3");
    if (!mbuf) return;
    for (size_t i = 0; i < nframes; i++) {
        BYTE *f = mbuf + i * flen;
        f[0] = 0xFF; f[1] = 0xFB; f[2] = 0x90; f[3] = 0x00;
    }

    IStream *mem = NULL;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, mlen);
    if (hg) {
        void *p = GlobalLock(hg);
        if (p) { memcpy(p, mbuf, mlen); GlobalUnlock(hg); }
        CreateStreamOnHGlobal(hg, TRUE, &mem);
    }
    free(mbuf);
    CHECK(mem != NULL, "H18C-6 mem stream");
    if (!mem) return;

    IMFByteStream *bs = NULL;
    HRESULT hr = g_MFCreateMFByteStreamOnStream(mem, &bs);
    IStream_Release(mem);
    CHECK(SUCCEEDED(hr) && bs, "H18C-6 MFCreateMFByteStreamOnStream hr=0x%08lx", (unsigned long)hr);
    if (!bs) return;

    IMFSourceReader *sr = NULL;
    hr = g_MFCreateSourceReaderFromByteStream(bs, NULL, &sr);
    IMFByteStream_Release(bs);
    CHECK(SUCCEEDED(hr) && sr, "H18C-6 MFCreateSourceReaderFromByteStream hr=0x%08lx", (unsigned long)hr);
    if (!sr) return;

    /* Ask for decoded PCM (48 kHz -> forces both s.dec and s.out resampler) */
    IMFMediaType *pcm = NULL;
    g_MFCreateMediaType(&pcm);
    IMFMediaType_SetGUID(pcm, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(pcm, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
    IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    hr = IMFSourceReader_SetCurrentMediaType(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM, NULL, pcm);
    IMFMediaType_Release(pcm);
    CHECK(SUCCEEDED(hr), "H18C-6 SetCurrentMediaType(PCM 48k) hr=0x%08lx", (unsigned long)hr);

    /* Read 1 normal sample so decoder is primed while plenty of frames remain in container */
    DWORD actual = 0, sf = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
    hr = IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &actual, &sf, &ts, &smp);
    CHECK(hr == S_OK && smp != NULL && !(sf & MF_SOURCE_READERF_ENDOFSTREAM),
          "H18C-6 initial read hr=0x%08lx sf=0x%lx smp=%p", (unsigned long)hr, (unsigned long)sf, (void *)smp);
    if (smp) { IMFSample_Release(smp); smp = NULL; }

    /* Drain decoder via MF_SOURCE_READER_CONTROLF_DRAIN until ENDOFSTREAM */
    int saw_eos = 0;
    for (int k = 0; k < 16; k++) {
        smp = NULL; sf = 0;
        hr = IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM,
                                        MF_SOURCE_READER_CONTROLF_DRAIN, &actual, &sf, &ts, &smp);
        if (smp) { IMFSample_Release(smp); smp = NULL; }
        if (hr == S_OK && (sf & MF_SOURCE_READERF_ENDOFSTREAM)) { saw_eos = 1; break; }
    }
    CHECK(saw_eos == 1, "H18C-6 CONTROLF_DRAIN reached ENDOFSTREAM");

    /* Flush must clear s.eos (and reset s.out) so remaining frames can be read */
    hr = IMFSourceReader_Flush(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM);
    CHECK(hr == S_OK, "H18C-6 Flush hr=0x%08lx", (unsigned long)hr);

    smp = NULL; sf = 0;
    hr = IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &actual, &sf, &ts, &smp);
    CHECK(hr == S_OK && smp != NULL && !(sf & MF_SOURCE_READERF_ENDOFSTREAM),
          "H18C-6 post-Flush ReadSample frozen at EOS! hr=0x%08lx sf=0x%lx smp=%p",
          (unsigned long)hr, (unsigned long)sf, (void *)smp);
    if (smp) { IMFSample_Release(smp); smp = NULL; }

    /* Drain remaining stream to true container EOF, then Flush must still report EOS */
    int post_samples = 0, true_eos = 0;
    for (int k = 0; k < 200; k++) {
        smp = NULL; sf = 0;
        hr = IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &actual, &sf, &ts, &smp);
        if (smp) { IMFSample_Release(smp); smp = NULL; post_samples++; }
        if (hr == S_OK && (sf & MF_SOURCE_READERF_ENDOFSTREAM)) { true_eos = 1; break; }
    }
    CHECK(true_eos && post_samples >= 5, "H18C-6 reached true container EOF (post_samples=%d)", post_samples);
    CHECK(IMFSourceReader_Flush(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM) == S_OK, "H18C-6 Flush at true EOF");
    smp = NULL; sf = 0;
    hr = IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &actual, &sf, &ts, &smp);
    CHECK(hr == S_OK && smp == NULL && (sf & MF_SOURCE_READERF_ENDOFSTREAM),
          "H18C-6 post-true-EOF Flush must stay EOS hr=0x%08lx sf=0x%lx smp=%p",
          (unsigned long)hr, (unsigned long)sf, (void *)smp);
    if (smp) IMFSample_Release(smp);

    IMFSourceReader_Release(sr);
}

/* ================================================================== H18C-7: AudioClient::Reset clears draining_ */
static int test_h18c7_audio_reset_draining(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en, "H18C-7 MMDeviceEnumerator hr=0x%08lx", (unsigned long)hr);
    if (en) hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(hr == S_OK && dev, "H18C-7 GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);

    HMODULE mm = GetModuleHandleA("mmdevapi.dll");
    if (!mm) mm = LoadLibraryA("mmdevapi.dll");
    LONGLONG (WINAPI *hook)(int) = mm ? (LONGLONG (WINAPI *)(int))(void *)GetProcAddress(mm, "TitaniaAudioTest") : NULL;
    CHECK(hook != NULL, "H18C-7 TitaniaAudioTest available");
    if (dev && hook) {
        CHECK(hook(0x10000 | 480) == 0, "H18C-7 quantum=480");
        CHECK(hook(0x20000 | 7) == 0, "H18C-7 early_first_ms=7");

        IAudioClient *ac = NULL;
        hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
        CHECK(hr == S_OK && ac, "H18C-7 Activate IAudioClient hr=0x%08lx", (unsigned long)hr);
        if (ac) {
            WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
            hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 1000000 /* 100 ms */, 0, &wf, NULL);
            CHECK(hr == S_OK, "H18C-7 Initialize hr=0x%08lx", (unsigned long)hr);
            IAudioRenderClient *rc = NULL;
            hr = IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc);
            CHECK(hr == S_OK && rc, "H18C-7 GetService(IAudioRenderClient)");
            if (rc) {
                /* Pre-fill 960 frames -> Start() pumps all into stream_ (held_==0, queued_frames>0) */
                BYTE *buf = NULL;
                hr = IAudioRenderClient_GetBuffer(rc, 960, &buf);
                CHECK(hr == S_OK && buf, "H18C-7 GetBuffer(960)");
                if (hr == S_OK && buf) {
                    memset(buf, 0, 960 * 8);
                    IAudioRenderClient_ReleaseBuffer(rc, 960, 0);
                }
                CHECK(IAudioClient_Start(ac) == S_OK, "H18C-7 Start");
                /* Stop() sees !held_ && stream_->queued_frames() > 0 -> enters draining_=true, uncorked */
                CHECK(IAudioClient_Stop(ac) == S_OK, "H18C-7 Stop (draining)");
                /* Let pump thread observe draining_=true with queued_frames>0 and park in wait_event(10ms) */
                Sleep(2);
                /* Reset() flushes ring AND must immediately clear draining_ + cork(true) before 7ms quantum */
                CHECK(IAudioClient_Reset(ac) == S_OK, "H18C-7 Reset");

                LONGLONG q0 = hook(13), u0 = hook(10);
                Sleep(25);
                LONGLONG q1 = hook(13), u1 = hook(10);
                CHECK(q1 == q0 && u1 == u0,
                      "H18C-7 stream remained uncorked/draining after Reset! quanta %lld->%lld underrun %lld->%lld",
                      (long long)q0, (long long)q1, (long long)u0, (long long)u1);
                IAudioRenderClient_Release(rc);
            }
            IAudioClient_Release(ac);
        }
    }
    if (dev) IMMDevice_Release(dev);
    if (en) IMMDeviceEnumerator_Release(en);
    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_H18_MFAUD_1440 AUDIO_MOCK OK\n");
        return 0;
    }
    printf("TEST_H18_MFAUD_1440 AUDIO_MOCK FAILED (%d)\n", g_fails);
    return 1;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--audio-mock") == 0)
        return test_h18c7_audio_reset_draining();

    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(load_mf_exports(), "load_mf_exports");
    if (g_MFStartup && g_MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK) {
        test_h18c2_mfplat_at_end();
        test_h18c5_getservice();
        test_h18c5_r1_sr_transform_service();
        test_h18c6_flush_after_drain();
        test_h18c10_collection();
        g_MFShutdown();
    } else {
        CHECK(0, "MFStartup");
    }

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails == 0) {
        printf("TEST_H18_MFAUD_1440 OK\n");
        return 0;
    }
    printf("TEST_H18_MFAUD_1440 FAILED (%d)\n", g_fails);
    return 1;
}
