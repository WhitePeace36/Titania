/*
 * Hunt-9 Wave 4 Batch 4A-2 Regression Test (H9C-9 Part 2):
 *   Zero direct guest memory reads/writes inside no-suspend host locks
 *   (ScopedLock / pthread_mutex_lock) across all 7 MF & DirectShow files:
 *     - src/mfplat.cpp          (EventQueue::GetEvent/EndGetEvent unprobed + wait-TOCTOU, Sample::GetBufferCount/set_allocator, Collection::GetElementCount)
 *     - src/mfsession.cpp       (Topology::GetNodeByID, Session::GetClock/GetFullTopology unprobed + Topology/Node/SessionRate getters)
 *     - src/mf_dxva_ifaces.cpp  (MediaKeySession::Update bad/TOCTOU key read + GetError)
 *     - src/mfbuffer.cpp        (MFCreate2DMediaBuffer Lock/Lock2D/GetScanline0AndPitch + VideoSampleAllocatorCallback::GetFreeSampleCount)
 *     - src/mf_ext.cpp          (IMFNetCredential::LoggedOnUser)
 *     - src/mf_video_classes.cpp(CMSH264EncoderMFT GetInputStatus/GetOutputStatus)
 *     - src/dshow_classes.cpp   (AMTimeline/AMTimelineObj, CResizerDMO/IWMResizerProps, AMAudioData)
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <ddraw.h>
#include <amstream.h>
#include <dshow.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mftransform.h>
#include <mfmediaengine.h>
#include <mmreg.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

static const GUID kGUID_NULL = { 0 };

/* Dynamic MF loaders */
typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *fn_MFShutdown)(void);
typedef HRESULT (WINAPI *fn_MFCreateEventQueue)(IMFMediaEventQueue **);
typedef HRESULT (WINAPI *fn_MFCreateTopology)(IMFTopology **);
typedef HRESULT (WINAPI *fn_MFCreateTopologyNode)(MF_TOPOLOGY_TYPE, IMFTopologyNode **);
typedef HRESULT (WINAPI *fn_MFCreateMediaSession)(IMFAttributes *, IMFMediaSession **);
typedef struct IMinNetCred IMinNetCred;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMinNetCred *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMinNetCred *);
    ULONG   (WINAPI *Release)(IMinNetCred *);
    HRESULT (WINAPI *SetUser)(IMinNetCred *, BYTE *, DWORD, BOOL);
    HRESULT (WINAPI *SetPassword)(IMinNetCred *, BYTE *, DWORD, BOOL);
    HRESULT (WINAPI *GetUser)(IMinNetCred *, BYTE *, DWORD *, BOOL);
    HRESULT (WINAPI *GetPassword)(IMinNetCred *, BYTE *, DWORD *, BOOL);
    HRESULT (WINAPI *LoggedOnUser)(IMinNetCred *, BOOL *);
} IMinNetCredVtbl;
struct IMinNetCred { const IMinNetCredVtbl *lpVtbl; };

typedef struct IMinNetCredCache IMinNetCredCache;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMinNetCredCache *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMinNetCredCache *);
    ULONG   (WINAPI *Release)(IMinNetCredCache *);
    HRESULT (WINAPI *GetCredential)(IMinNetCredCache *, const WCHAR *, const WCHAR *, DWORD, IMinNetCred **, DWORD *);
    HRESULT (WINAPI *SetGood)(IMinNetCredCache *, IMinNetCred *, BOOL);
    HRESULT (WINAPI *SetUserOptions)(IMinNetCredCache *, IMinNetCred *, DWORD);
} IMinNetCredCacheVtbl;
struct IMinNetCredCache { const IMinNetCredCacheVtbl *lpVtbl; };

typedef HRESULT (WINAPI *fn_MFCreateSample)(IMFSample **);
typedef HRESULT (WINAPI *fn_MFCreateCollection)(IMFCollection **);
typedef HRESULT (WINAPI *fn_MFCreate2DMediaBuffer)(DWORD, DWORD, DWORD, BOOL, IMFMediaBuffer **);
typedef HRESULT (WINAPI *fn_MFCreateVideoSampleAllocatorEx)(REFIID, void **);
typedef HRESULT (WINAPI *fn_MFCreateCredentialCache)(IMinNetCredCache **);

static fn_MFStartup pMFStartup;
static fn_MFShutdown pMFShutdown;
static fn_MFCreateEventQueue pMFCreateEventQueue;
static fn_MFCreateTopology pMFCreateTopology;
static fn_MFCreateTopologyNode pMFCreateTopologyNode;
static fn_MFCreateMediaSession pMFCreateMediaSession;
static fn_MFCreateSample pMFCreateSample;
static fn_MFCreateCollection pMFCreateCollection;
static fn_MFCreate2DMediaBuffer pMFCreate2DMediaBuffer;
static fn_MFCreateVideoSampleAllocatorEx pMFCreateVideoSampleAllocatorEx;
static fn_MFCreateCredentialCache pMFCreateCredentialCache;

/* Guarded pages */
static BYTE *g_noaccess = NULL;
static BYTE *g_readonly = NULL;
static BYTE *g_half_rw  = NULL; /* page 0 = RW, page 1 = NOACCESS */

/* ================================================================ VirtualProtect TOCTOU poker */

typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG flips;
} ProtectPoker;

static DWORD WINAPI protect_poker_proc(void *arg)
{
    ProtectPoker *p = (ProtectPoker *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&p->stop, 0, 0)) {
        VirtualProtect(p->page, 4096, PAGE_NOACCESS, &old);
        InterlockedIncrement(&p->flips);
        SwitchToThread();
        VirtualProtect(p->page, 4096, PAGE_READWRITE, &old);
        InterlockedIncrement(&p->flips);
        SwitchToThread();
    }
    VirtualProtect(p->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static uint64_t now_ms(void) { return GetTickCount64(); }

static __thread volatile LONG t_av_armed;
static __thread jmp_buf t_av_jmp;
static LONG CALLBACK poker_veh(PEXCEPTION_POINTERS ep)
{
    if (t_av_armed && ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        t_av_armed = 0;
        longjmp(t_av_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ================================================================ 1. EventQueue (mfplat.cpp) */

typedef struct {
    IMFAsyncCallback iface;
    LONG refs;
    IMFMediaEventQueue *q;
    HANDLE done;
    HRESULT hr_noaccess;
    HRESULT hr_readonly;
    HRESULT hr_valid;
} EndEventCb;

static HRESULT WINAPI end_cb_qi(IMFAsyncCallback *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFAsyncCallback)) {
        *out = self;
        IMFAsyncCallback_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI end_cb_ar(IMFAsyncCallback *self) { return InterlockedIncrement(&((EndEventCb *)self)->refs); }
static ULONG WINAPI end_cb_rl(IMFAsyncCallback *self) { return InterlockedDecrement(&((EndEventCb *)self)->refs); }
static HRESULT WINAPI end_cb_params(IMFAsyncCallback *self, DWORD *f, DWORD *q)
{
    (void)self;
    if (f) *f = 0;
    if (q) *q = MFASYNC_CALLBACK_QUEUE_MULTITHREADED;
    return S_OK;
}
static HRESULT WINAPI end_cb_invoke(IMFAsyncCallback *self, IMFAsyncResult *res)
{
    EndEventCb *c = (EndEventCb *)self;
    c->hr_noaccess = IMFMediaEventQueue_EndGetEvent(c->q, res, (IMFMediaEvent **)g_noaccess);
    c->hr_readonly = IMFMediaEventQueue_EndGetEvent(c->q, res, (IMFMediaEvent **)g_readonly);
    IMFMediaEvent *ev = NULL;
    c->hr_valid = IMFMediaEventQueue_EndGetEvent(c->q, res, &ev);
    if (ev) IMFMediaEvent_Release(ev);
    SetEvent(c->done);
    return S_OK;
}
static IMFAsyncCallbackVtbl g_end_cb_vtbl = {
    end_cb_qi, end_cb_ar, end_cb_rl, end_cb_params, end_cb_invoke
};

typedef struct {
    IMFMediaEventQueue *q;
    IMFMediaEvent **slot;
    HANDLE entered;
    HRESULT hr;
} GetEventWaitCtx;

static DWORD WINAPI get_event_wait_thread(void *arg)
{
    GetEventWaitCtx *c = (GetEventWaitCtx *)arg;
    SetEvent(c->entered);
    c->hr = IMFMediaEventQueue_GetEvent(c->q, 0, c->slot);
    return 0;
}

static void test_event_queue_and_mfplat(void)
{
    IMFMediaEventQueue *q = NULL;
    HRESULT hr = pMFCreateEventQueue(&q);
    CHECK(hr == S_OK && q != NULL, "MFCreateEventQueue hr=0x%lx", (unsigned long)hr);
    if (!q) return;

    /* Priority unprobed site #1: EventQueue::GetEvent with NOACCESS / READONLY */
    hr = IMFMediaEventQueue_GetEvent(q, MF_EVENT_FLAG_NO_WAIT, (IMFMediaEvent **)g_noaccess);
    CHECK(hr == E_POINTER, "GetEvent(NOACCESS) hr=0x%lx (expected E_POINTER)", (unsigned long)hr);
    hr = IMFMediaEventQueue_GetEvent(q, MF_EVENT_FLAG_NO_WAIT, (IMFMediaEvent **)g_readonly);
    CHECK(hr == E_POINTER, "GetEvent(READONLY) hr=0x%lx (expected E_POINTER)", (unsigned long)hr);

    /* Queue an event; bad out-pointers must fail cleanly without dropping the event */
    hr = IMFMediaEventQueue_QueueEventParamUnk(q, MESessionStarted, &kGUID_NULL, S_OK, NULL);
    CHECK(hr == S_OK, "QueueEventParamUnk hr=0x%lx", (unsigned long)hr);
    hr = IMFMediaEventQueue_GetEvent(q, MF_EVENT_FLAG_NO_WAIT, (IMFMediaEvent **)g_noaccess);
    CHECK(hr == E_POINTER, "GetEvent(queued, NOACCESS) hr=0x%lx", (unsigned long)hr);
    hr = IMFMediaEventQueue_GetEvent(q, MF_EVENT_FLAG_NO_WAIT, (IMFMediaEvent **)g_readonly);
    CHECK(hr == E_POINTER, "GetEvent(queued, READONLY) hr=0x%lx", (unsigned long)hr);

    IMFMediaEvent *ev = NULL;
    hr = IMFMediaEventQueue_GetEvent(q, MF_EVENT_FLAG_NO_WAIT, &ev);
    CHECK(hr == S_OK && ev != NULL, "GetEvent(valid after bad) hr=0x%lx", (unsigned long)hr);
    if (ev) { IMFMediaEvent_Release(ev); ev = NULL; }

    /* Priority unprobed site #2: EventQueue::EndGetEvent with NOACCESS / READONLY */
    EndEventCb cb = { { &g_end_cb_vtbl }, 1, q, CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL, E_FAIL, E_FAIL };
    hr = IMFMediaEventQueue_BeginGetEvent(q, &cb.iface, NULL);
    CHECK(hr == S_OK, "BeginGetEvent hr=0x%lx", (unsigned long)hr);
    hr = IMFMediaEventQueue_QueueEventParamUnk(q, MESessionPaused, &kGUID_NULL, S_OK, NULL);
    CHECK(hr == S_OK, "QueueEventParamUnk(2) hr=0x%lx", (unsigned long)hr);
    CHECK(WaitForSingleObject(cb.done, 3000) == WAIT_OBJECT_0, "EndGetEvent callback timed out");
    CHECK(cb.hr_noaccess == E_POINTER, "EndGetEvent(NOACCESS) hr=0x%lx", (unsigned long)cb.hr_noaccess);
    CHECK(cb.hr_readonly == E_POINTER, "EndGetEvent(READONLY) hr=0x%lx", (unsigned long)cb.hr_readonly);
    CHECK(cb.hr_valid == S_OK, "EndGetEvent(valid after bad) hr=0x%lx", (unsigned long)cb.hr_valid);
    CloseHandle(cb.done);

    /* Deterministic TOCTOU: flip ev page to PAGE_NOACCESS while GetEvent is blocked waiting */
    BYTE *wait_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(wait_page != NULL, "VirtualAlloc wait_page failed");
    if (wait_page) {
        GetEventWaitCtx wctx = { q, (IMFMediaEvent **)wait_page, CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL };
        HANDLE th = CreateThread(NULL, 0, get_event_wait_thread, &wctx, 0, NULL);
        CHECK(th != NULL, "CreateThread wait_thread failed");
        if (th) {
            WaitForSingleObject(wctx.entered, 2000);
            Sleep(20);
            DWORD old = 0;
            VirtualProtect(wait_page, 4096, PAGE_NOACCESS, &old);
            IMFMediaEventQueue_QueueEventParamUnk(q, MESessionStopped, &kGUID_NULL, S_OK, NULL);
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "GetEvent wait TOCTOU thread hung");
            CHECK(wctx.hr == E_POINTER, "GetEvent wait TOCTOU hr=0x%lx (expected E_POINTER)", (unsigned long)wctx.hr);
            CloseHandle(th);
        }
        CloseHandle(wctx.entered);
        DWORD old = 0;
        VirtualProtect(wait_page, 4096, PAGE_READWRITE, &old);
        VirtualFree(wait_page, 0, MEM_RELEASE);

        /* Verify queue lock is NOT stuck and subsequent valid event works */
        hr = IMFMediaEventQueue_QueueEventParamUnk(q, MESessionEnded, &kGUID_NULL, S_OK, NULL);
        CHECK(hr == S_OK, "QueueEvent after wait TOCTOU hr=0x%lx", (unsigned long)hr);
        hr = IMFMediaEventQueue_GetEvent(q, MF_EVENT_FLAG_NO_WAIT, &ev);
        CHECK(hr == S_OK && ev != NULL, "GetEvent after wait TOCTOU hr=0x%lx", (unsigned long)hr);
        if (ev) IMFMediaEvent_Release(ev);
    }

    IMFMediaEventQueue_Shutdown(q);
    IMFMediaEventQueue_Release(q);

    /* mfplat.cpp Sample::GetBufferCount + Collection::GetElementCount */
    IMFSample *s = NULL;
    if (pMFCreateSample(&s) == S_OK && s) {
        CHECK(IMFSample_GetBufferCount(s, (DWORD *)g_noaccess) == E_POINTER, "Sample::GetBufferCount(NOACCESS)");
        DWORD cnt = 99;
        CHECK(IMFSample_GetBufferCount(s, &cnt) == S_OK && cnt == 0, "Sample::GetBufferCount(valid)");
        IMFSample_Release(s);
    }
    IMFCollection *col = NULL;
    if (pMFCreateCollection(&col) == S_OK && col) {
        CHECK(IMFCollection_GetElementCount(col, (DWORD *)g_noaccess) == E_POINTER, "Collection::GetElementCount(NOACCESS)");
        DWORD cnt = 99;
        CHECK(IMFCollection_GetElementCount(col, &cnt) == S_OK && cnt == 0, "Collection::GetElementCount(valid)");
        IMFCollection_Release(col);
    }
}

/* ================================================================ 2. Topology & MediaSession (mfsession.cpp) */

static void test_topology_and_session(void)
{
    IMFTopology *topo = NULL;
    IMFTopologyNode *node = NULL;
    HRESULT hr = pMFCreateTopology(&topo);
    CHECK(hr == S_OK && topo != NULL, "MFCreateTopology hr=0x%lx", (unsigned long)hr);
    hr = pMFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &node);
    CHECK(hr == S_OK && node != NULL, "MFCreateTopologyNode hr=0x%lx", (unsigned long)hr);
    if (topo && node) {
        TOPOID tid = 0x12345678ULL;
        CHECK(IMFTopologyNode_SetTopoNodeID(node, tid) == S_OK, "SetTopoNodeID");
        CHECK(IMFTopology_AddNode(topo, node) == S_OK, "AddNode");

        /* Priority unprobed site #3: Topology::GetNodeByID with NOACCESS / READONLY */
        hr = IMFTopology_GetNodeByID(topo, tid, (IMFTopologyNode **)g_noaccess);
        CHECK(hr == E_POINTER, "GetNodeByID(NOACCESS) hr=0x%lx", (unsigned long)hr);
        hr = IMFTopology_GetNodeByID(topo, tid, (IMFTopologyNode **)g_readonly);
        CHECK(hr == E_POINTER, "GetNodeByID(READONLY) hr=0x%lx", (unsigned long)hr);

        IMFTopologyNode *got = NULL;
        hr = IMFTopology_GetNodeByID(topo, tid, &got);
        CHECK(hr == S_OK && got == node, "GetNodeByID(valid after bad) hr=0x%lx", (unsigned long)hr);
        if (got) IMFTopologyNode_Release(got);

        /* Also check GetNode / GetNodeCount / GetTopoNodeID / GetInputCount / GetOutputCount */
        CHECK(IMFTopology_GetNode(topo, 0, (IMFTopologyNode **)g_noaccess) == E_POINTER, "Topology::GetNode(NOACCESS)");
        CHECK(IMFTopology_GetNodeCount(topo, (WORD *)g_noaccess) == E_POINTER, "Topology::GetNodeCount(NOACCESS)");
        CHECK(IMFTopologyNode_GetTopoNodeID(node, (TOPOID *)g_noaccess) == E_POINTER, "Node::GetTopoNodeID(NOACCESS)");
        CHECK(IMFTopologyNode_GetInputCount(node, (DWORD *)g_noaccess) == E_POINTER, "Node::GetInputCount(NOACCESS)");
        CHECK(IMFTopologyNode_GetOutputCount(node, (DWORD *)g_noaccess) == E_POINTER, "Node::GetOutputCount(NOACCESS)");

        /* Short TOCTOU poker on GetNodeByID */
        BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (p) {
            ProtectPoker pk = { p, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, protect_poker_proc, &pk, 0, NULL);
            uint64_t t0 = now_ms();
            LONG ok_refs = 0;
            while (now_ms() - t0 < 25) {
                IMFTopologyNode **slot = (IMFTopologyNode **)p;
                t_av_armed = 1;
                if (!setjmp(t_av_jmp)) {
                    HRESULT r = IMFTopology_GetNodeByID(topo, tid, slot);
                    t_av_armed = 0;
                    if (r == S_OK) ok_refs++;
                    else CHECK(r == E_POINTER, "GetNodeByID poker unexpected hr=0x%lx", (unsigned long)r);
                }
            }
            InterlockedExchange(&pk.stop, 1);
            if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
            while (ok_refs-- > 0) IMFTopologyNode_Release(node);
            VirtualFree(p, 0, MEM_RELEASE);
        }
    }
    if (node) IMFTopologyNode_Release(node);
    if (topo) IMFTopology_Release(topo);

    IMFMediaSession *sess = NULL;
    hr = pMFCreateMediaSession(NULL, &sess);
    CHECK(hr == S_OK && sess != NULL, "MFCreateMediaSession hr=0x%lx", (unsigned long)hr);
    if (sess) {
        /* Priority unprobed site #4: Session::GetClock */
        hr = IMFMediaSession_GetClock(sess, (IMFClock **)g_noaccess);
        CHECK(hr == E_POINTER, "Session::GetClock(NOACCESS) hr=0x%lx", (unsigned long)hr);
        hr = IMFMediaSession_GetClock(sess, (IMFClock **)g_readonly);
        CHECK(hr == E_POINTER, "Session::GetClock(READONLY) hr=0x%lx", (unsigned long)hr);
        IMFClock *clk = NULL;
        hr = IMFMediaSession_GetClock(sess, &clk);
        CHECK(hr == S_OK && clk != NULL, "Session::GetClock(valid) hr=0x%lx", (unsigned long)hr);
        if (clk) IMFClock_Release(clk);

        /* Priority unprobed site #5: Session::GetFullTopology */
        hr = IMFMediaSession_GetFullTopology(sess, MFSESSION_GETFULLTOPOLOGY_CURRENT, 0, (IMFTopology **)g_noaccess);
        CHECK(hr == E_POINTER, "Session::GetFullTopology(NOACCESS) hr=0x%lx", (unsigned long)hr);
        hr = IMFMediaSession_GetFullTopology(sess, MFSESSION_GETFULLTOPOLOGY_CURRENT, 0, (IMFTopology **)g_readonly);
        CHECK(hr == E_POINTER, "Session::GetFullTopology(READONLY) hr=0x%lx", (unsigned long)hr);
        IMFTopology *ft = NULL;
        hr = IMFMediaSession_GetFullTopology(sess, MFSESSION_GETFULLTOPOLOGY_CURRENT, 0, &ft);
        CHECK(hr == MF_E_NOT_FOUND, "Session::GetFullTopology(valid empty) hr=0x%lx", (unsigned long)hr);

        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
    }
}

/* ================================================================ 3. MediaKeySession::Update (mf_dxva_ifaces.cpp) */

typedef struct { IMFMediaKeySessionNotify iface; LONG refs; LONG added_c; } TestMksNotify;
static HRESULT WINAPI mksn_qi(IMFMediaKeySessionNotify *i, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFMediaKeySessionNotify)) {
        *o = i; IMFMediaKeySessionNotify_AddRef(i); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mksn_ar(IMFMediaKeySessionNotify *i) { return InterlockedIncrement(&((TestMksNotify *)i)->refs); }
static ULONG WINAPI mksn_rl(IMFMediaKeySessionNotify *i) { return InterlockedDecrement(&((TestMksNotify *)i)->refs); }
static void WINAPI mksn_msg(IMFMediaKeySessionNotify *i, BSTR u, const BYTE *m, DWORD n) { (void)i; (void)u; (void)m; (void)n; }
static void WINAPI mksn_added(IMFMediaKeySessionNotify *i) { InterlockedIncrement(&((TestMksNotify *)i)->added_c); }
static void WINAPI mksn_err(IMFMediaKeySessionNotify *i, USHORT c, DWORD s) { (void)i; (void)c; (void)s; }
static IMFMediaKeySessionNotifyVtbl g_mksn_vtbl = { mksn_qi, mksn_ar, mksn_rl, mksn_msg, mksn_added, mksn_err };

static void test_mf_dxva_ifaces(void)
{
    IMFMediaEngineClassFactory2 *cf2 = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IMFMediaEngineClassFactory2, (void **)&cf2);
    CHECK(hr == S_OK && cf2 != NULL, "CoCreateInstance(MFMediaEngineClassFactory2) hr=0x%lx", (unsigned long)hr);
    if (!cf2) return;

    BSTR ks = SysAllocString(L"org.w3.clearkey");
    IMFMediaKeys *mk = NULL;
    hr = IMFMediaEngineClassFactory2_CreateMediaKeys2(cf2, ks, NULL, NULL, &mk);
    SysFreeString(ks);
    CHECK(hr == S_OK && mk != NULL, "CreateMediaKeys2 hr=0x%lx", (unsigned long)hr);
    if (mk) {
        TestMksNotify notify = { { &g_mksn_vtbl }, 1, 0 };
        IMFMediaKeySession *mks = NULL;
        BSTR mtype = SysAllocString(L"video/mp4");
        BYTE initd[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        hr = IMFMediaKeys_CreateSession(mk, mtype, initd, sizeof(initd), NULL, 0, &notify.iface, &mks);
        SysFreeString(mtype);
        CHECK(hr == S_OK && mks != NULL, "CreateSession hr=0x%lx", (unsigned long)hr);
        if (mks) {
            /* Priority site #6: MediaKeySession::Update with bad / crossing / TOCTOU key buffer */
            CHECK(IMFMediaKeySession_Update(mks, g_noaccess, 16) == E_POINTER, "Update(NOACCESS)");
            CHECK(IMFMediaKeySession_Update(mks, g_half_rw + 4090, 16) == E_POINTER, "Update(page-boundary crossing NOACCESS)");
            CHECK(IMFMediaKeySession_GetError(mks, (USHORT *)g_noaccess, (DWORD *)g_noaccess) == E_POINTER, "GetError(NOACCESS)");

            /* TOCTOU VirtualProtect poker on Update(key) */
            BYTE *kpage = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (kpage) {
                memset(kpage, 0x42, 256);
                ProtectPoker pk = { kpage, 0, 0 };
                HANDLE th = CreateThread(NULL, 0, protect_poker_proc, &pk, 0, NULL);
                uint64_t t0 = now_ms();
                while (now_ms() - t0 < 25) {
                    HRESULT r = IMFMediaKeySession_Update(mks, kpage, 256);
                    CHECK(r == S_OK || r == E_POINTER, "Update poker unexpected hr=0x%lx", (unsigned long)r);
                }
                InterlockedExchange(&pk.stop, 1);
                if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
                VirtualFree(kpage, 0, MEM_RELEASE);
            }

            /* Valid call afterwards must succeed */
            BYTE valid_key[16] = { 0x11, 0x22, 0x33 };
            LONG before = notify.added_c;
            CHECK(IMFMediaKeySession_Update(mks, valid_key, sizeof(valid_key)) == S_OK, "Update(valid after bad)");
            CHECK(notify.added_c == before + 1, "Update(valid) KeyAdded not fired");
            USHORT ec = 99; DWORD sc = 99;
            CHECK(IMFMediaKeySession_GetError(mks, &ec, &sc) == S_OK && ec == 0 && sc == 0, "GetError(valid)");

            IMFMediaKeySession_Close(mks);
            IMFMediaKeySession_Release(mks);
        }
        IMFMediaKeys_Shutdown(mk);
        IMFMediaKeys_Release(mk);
    }
    IMFMediaEngineClassFactory2_Release(cf2);
}

/* ================================================================ 4. mfbuffer.cpp */

static void test_mfbuffer(void)
{
    IMFMediaBuffer *buf = NULL;
    HRESULT hr = pMFCreate2DMediaBuffer(16, 16, 0x3231564Eu /* NV12 */, FALSE, &buf);
    CHECK(hr == S_OK && buf != NULL, "MFCreate2DMediaBuffer hr=0x%lx", (unsigned long)hr);
    if (buf) {
        IMF2DBuffer *b2 = NULL;
        hr = IMFMediaBuffer_QueryInterface(buf, &IID_IMF2DBuffer, (void **)&b2);
        CHECK(hr == S_OK && b2 != NULL, "QI(IMF2DBuffer) hr=0x%lx", (unsigned long)hr);
        if (b2) {
            CHECK(IMF2DBuffer_Lock2D(b2, (BYTE **)g_noaccess, (LONG *)g_noaccess) == E_POINTER, "Lock2D(NOACCESS)");
            CHECK(IMF2DBuffer_GetScanline0AndPitch(b2, (BYTE **)g_noaccess, (LONG *)g_noaccess) == E_POINTER, "GetScanline0AndPitch(NOACCESS)");

            /* TOCTOU poker on GetScanline0AndPitch while locked */
            BYTE *s0 = NULL; LONG pitch = 0;
            CHECK(IMF2DBuffer_Lock2D(b2, &s0, &pitch) == S_OK && s0 != NULL, "Lock2D(valid)");
            BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (p) {
                ProtectPoker pk = { p, 0, 0 };
                HANDLE th = CreateThread(NULL, 0, protect_poker_proc, &pk, 0, NULL);
                uint64_t t0 = now_ms();
                while (now_ms() - t0 < 20) {
                    t_av_armed = 1;
                    if (!setjmp(t_av_jmp)) {
                        HRESULT r = IMF2DBuffer_GetScanline0AndPitch(b2, (BYTE **)p, (LONG *)(p + 16));
                        t_av_armed = 0;
                        CHECK(r == S_OK || r == E_POINTER, "GetScanline0AndPitch poker hr=0x%lx", (unsigned long)r);
                    }
                }
                InterlockedExchange(&pk.stop, 1);
                if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
                VirtualFree(p, 0, MEM_RELEASE);
            }
            CHECK(IMF2DBuffer_Unlock2D(b2) == S_OK, "Unlock2D");
            IMF2DBuffer_Release(b2);
        }

        CHECK(IMFMediaBuffer_Lock(buf, (BYTE **)g_noaccess, NULL, NULL) == E_POINTER, "Lock(NOACCESS)");
        BYTE *d = NULL; DWORD mx = 0, cur = 0;
        CHECK(IMFMediaBuffer_Lock(buf, &d, &mx, &cur) == S_OK && d != NULL, "Lock(valid)");
        CHECK(IMFMediaBuffer_Unlock(buf) == S_OK, "Unlock");
        IMFMediaBuffer_Release(buf);
    }

    IMFVideoSampleAllocatorCallback *cb_alloc = NULL;
    hr = pMFCreateVideoSampleAllocatorEx(&IID_IMFVideoSampleAllocatorCallback, (void **)&cb_alloc);
    CHECK(hr == S_OK && cb_alloc != NULL, "MFCreateVideoSampleAllocatorEx hr=0x%lx", (unsigned long)hr);
    if (cb_alloc) {
        CHECK(IMFVideoSampleAllocatorCallback_GetFreeSampleCount(cb_alloc, (LONG *)g_noaccess) == E_POINTER, "GetFreeSampleCount(NOACCESS)");
        LONG free_cnt = -1;
        CHECK(IMFVideoSampleAllocatorCallback_GetFreeSampleCount(cb_alloc, &free_cnt) == S_OK && free_cnt == 0, "GetFreeSampleCount(valid)");
        IMFVideoSampleAllocatorCallback_Release(cb_alloc);
    }
}

/* ================================================================ 5. mf_ext.cpp & mf_video_classes.cpp */

static const CLSID kCLSID_CMSH264EncoderMFT = { 0x6ca50344, 0x051a, 0x4ded, { 0x97, 0x79, 0xa4, 0x33, 0x05, 0x16, 0x5e, 0x35 } };

static void test_mf_ext_and_video_classes(void)
{
    if (pMFCreateCredentialCache) {
        IMinNetCredCache *cc = NULL;
        HRESULT hr = pMFCreateCredentialCache(&cc);
        CHECK(hr == S_OK && cc != NULL, "MFCreateCredentialCache hr=0x%lx", (unsigned long)hr);
        if (cc) {
            IMinNetCred *cred = NULL;
            DWORD req = 0;
            hr = cc->lpVtbl->GetCredential(cc, L"http://example.com/a", L"realm", 0, &cred, &req);
            CHECK(hr == S_OK && cred != NULL, "GetCredential hr=0x%lx", (unsigned long)hr);
            if (cred) {
                CHECK(cred->lpVtbl->LoggedOnUser(cred, (BOOL *)g_noaccess) == E_POINTER, "LoggedOnUser(NOACCESS)");
                BOOL lo = 99;
                CHECK(cred->lpVtbl->LoggedOnUser(cred, &lo) == S_OK, "LoggedOnUser(valid)");
                cred->lpVtbl->Release(cred);
            }
            cc->lpVtbl->Release(cc);
        }
    }

    IMFTransform *enc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&enc);
    CHECK(hr == S_OK && enc != NULL, "CoCreateInstance(CMSH264EncoderMFT) hr=0x%lx", (unsigned long)hr);
    if (enc) {
        CHECK(IMFTransform_GetInputStatus(enc, 0, (DWORD *)g_noaccess) == E_POINTER, "H264Enc::GetInputStatus(NOACCESS)");
        CHECK(IMFTransform_GetOutputStatus(enc, (DWORD *)g_noaccess) == E_POINTER, "H264Enc::GetOutputStatus(NOACCESS)");
        DWORD fl = 0;
        hr = IMFTransform_GetInputStatus(enc, 0, &fl);
        CHECK(hr == MF_E_TRANSFORM_TYPE_NOT_SET || hr == S_OK, "H264Enc::GetInputStatus(valid) hr=0x%lx", (unsigned long)hr);
        IMFTransform_Release(enc);
    }
}

/* ================================================================ 6. dshow_classes.cpp */

static const CLSID kCLSID_AMTimeline  = { 0x78530b75, 0x61f9, 0x11d2, { 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02 } };
static const IID   kIID_IAMTimeline   = { 0x78530b74, 0x61f9, 0x11d2, { 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02 } };
static const CLSID kCLSID_CResizerDMO = { 0x1ea1ea14, 0x48f4, 0x4054, { 0xad, 0x1a, 0xe8, 0xae, 0xe1, 0x0a, 0xc8, 0x05 } };
static const IID   kIID_IWMResizerProps = { 0x57665d4c, 0x0414, 0x4faa, { 0x90, 0x5b, 0x10, 0xe5, 0x46, 0xf8, 0x1c, 0x33 } };
static const CLSID kCLSID_AMAudioData = { 0xf2468580, 0xaf8a, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };
static const IID   kIID_IAudioData    = { 0x54c719c0, 0xaf60, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };

typedef struct IMinTimeline IMinTimeline;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMinTimeline *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMinTimeline *);
    ULONG   (WINAPI *Release)(IMinTimeline *);
    HRESULT (WINAPI *CreateEmptyNode)(IMinTimeline *, void **, DWORD);
    HRESULT (WINAPI *AddGroup)(IMinTimeline *, void *);
    HRESULT (WINAPI *RemGroupFromList)(IMinTimeline *, void *);
    HRESULT (WINAPI *GetGroup)(IMinTimeline *, void **, LONG);
    HRESULT (WINAPI *GetGroupCount)(IMinTimeline *, LONG *);
    HRESULT (WINAPI *ClearAllGroups)(IMinTimeline *);
    HRESULT (WINAPI *GetInsertMode)(IMinTimeline *, LONG *);
    HRESULT (WINAPI *SetInsertMode)(IMinTimeline *, LONG);
    HRESULT (WINAPI *EnableTransitions)(IMinTimeline *, BOOL);
    HRESULT (WINAPI *TransitionsEnabled)(IMinTimeline *, BOOL *);
    HRESULT (WINAPI *EnableEffects)(IMinTimeline *, BOOL);
    HRESULT (WINAPI *EffectsEnabled)(IMinTimeline *, BOOL *);
    HRESULT (WINAPI *SetInterestRange)(IMinTimeline *, LONGLONG, LONGLONG);
    HRESULT (WINAPI *GetDuration)(IMinTimeline *, LONGLONG *);
    HRESULT (WINAPI *GetDuration2)(IMinTimeline *, double *);
    HRESULT (WINAPI *SetDefaultFPS)(IMinTimeline *, double);
    HRESULT (WINAPI *GetDefaultFPS)(IMinTimeline *, double *);
} IMinTimelineVtbl;
struct IMinTimeline { const IMinTimelineVtbl *lpVtbl; };

typedef struct IMinResizerProps IMinResizerProps;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMinResizerProps *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMinResizerProps *);
    ULONG   (WINAPI *Release)(IMinResizerProps *);
    HRESULT (WINAPI *SetResizerQuality)(IMinResizerProps *, LONG);
    HRESULT (WINAPI *SetInterlaceMode)(IMinResizerProps *, LONG);
    HRESULT (WINAPI *SetClipRegion)(IMinResizerProps *, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *SetFullCropRegion)(IMinResizerProps *, LONG, LONG, LONG, LONG, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *GetFullCropRegion)(IMinResizerProps *, LONG *, LONG *, LONG *, LONG *, LONG *, LONG *, LONG *, LONG *);
} IMinResizerPropsVtbl;
struct IMinResizerProps { const IMinResizerPropsVtbl *lpVtbl; };

typedef struct IMinAudioData IMinAudioData;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMinAudioData *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMinAudioData *);
    ULONG   (WINAPI *Release)(IMinAudioData *);
    HRESULT (WINAPI *SetBuffer)(IMinAudioData *, DWORD, BYTE *, DWORD);
    HRESULT (WINAPI *GetInfo)(IMinAudioData *, DWORD *, BYTE **, DWORD *);
    HRESULT (WINAPI *SetActual)(IMinAudioData *, DWORD);
    HRESULT (WINAPI *GetFormat)(IMinAudioData *, WAVEFORMATEX *);
    HRESULT (WINAPI *SetFormat)(IMinAudioData *, const WAVEFORMATEX *);
} IMinAudioDataVtbl;
struct IMinAudioData { const IMinAudioDataVtbl *lpVtbl; };

static void test_dshow_classes(void)
{
    IMinTimeline *tl = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_AMTimeline, NULL, CLSCTX_INPROC_SERVER, &kIID_IAMTimeline, (void **)&tl);
    CHECK(hr == S_OK && tl != NULL, "CoCreateInstance(AMTimeline) hr=0x%lx", (unsigned long)hr);
    if (tl) {
        CHECK(tl->lpVtbl->GetGroupCount(tl, (LONG *)g_noaccess) == E_POINTER, "AMTimeline::GetGroupCount(NOACCESS)");
        CHECK(tl->lpVtbl->GetInsertMode(tl, (LONG *)g_noaccess) == E_POINTER, "AMTimeline::GetInsertMode(NOACCESS)");
        CHECK(tl->lpVtbl->GetDefaultFPS(tl, (double *)g_noaccess) == E_POINTER, "AMTimeline::GetDefaultFPS(NOACCESS)");

        BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (p) {
            ProtectPoker pk = { p, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, protect_poker_proc, &pk, 0, NULL);
            uint64_t t0 = now_ms();
            while (now_ms() - t0 < 25) {
                HRESULT r1 = tl->lpVtbl->GetGroupCount(tl, (LONG *)p);
                HRESULT r2 = tl->lpVtbl->GetDefaultFPS(tl, (double *)(p + 16));
                CHECK(r1 == S_OK || r1 == E_POINTER, "AMTimeline::GetGroupCount poker hr=0x%lx", (unsigned long)r1);
                CHECK(r2 == S_OK || r2 == E_POINTER, "AMTimeline::GetDefaultFPS poker hr=0x%lx", (unsigned long)r2);
            }
            InterlockedExchange(&pk.stop, 1);
            if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
            VirtualFree(p, 0, MEM_RELEASE);
        }

        LONG gc = -1; double fps = 0.0;
        CHECK(tl->lpVtbl->GetGroupCount(tl, &gc) == S_OK && gc == 0, "AMTimeline::GetGroupCount(valid)");
        CHECK(tl->lpVtbl->GetDefaultFPS(tl, &fps) == S_OK && fps > 0.0, "AMTimeline::GetDefaultFPS(valid)");
        tl->lpVtbl->Release(tl);
    }

    IMinResizerProps *rp = NULL;
    hr = CoCreateInstance(&kCLSID_CResizerDMO, NULL, CLSCTX_INPROC_SERVER, &kIID_IWMResizerProps, (void **)&rp);
    CHECK(hr == S_OK && rp != NULL, "CoCreateInstance(CResizerDMO/IWMResizerProps) hr=0x%lx", (unsigned long)hr);
    if (rp) {
        CHECK(rp->lpVtbl->SetFullCropRegion(rp, 1, 2, 100, 100, 3, 4, 200, 200) == S_OK, "SetFullCropRegion");
        LONG a = 0;
        CHECK(rp->lpVtbl->GetFullCropRegion(rp, &a, &a, &a, &a, &a, &a, &a, (LONG *)g_noaccess) == E_POINTER, "GetFullCropRegion(NOACCESS)");
        LONG sx = 0, sy = 0, sw = 0, sh = 0, dx = 0, dy = 0, dw = 0, dh = 0;
        CHECK(rp->lpVtbl->GetFullCropRegion(rp, &sx, &sy, &sw, &sh, &dx, &dy, &dw, &dh) == S_OK && sw == 100 && dh == 200, "GetFullCropRegion(valid)");
        rp->lpVtbl->Release(rp);
    }

    IMinAudioData *ad = NULL;
    hr = CoCreateInstance(&kCLSID_AMAudioData, NULL, CLSCTX_INPROC_SERVER, &kIID_IAudioData, (void **)&ad);
    CHECK(hr == S_OK && ad != NULL, "CoCreateInstance(AMAudioData) hr=0x%lx", (unsigned long)hr);
    if (ad) {
        CHECK(ad->lpVtbl->SetBuffer(ad, 256, NULL, 0) == S_OK, "AMAudioData::SetBuffer");
        CHECK(ad->lpVtbl->GetInfo(ad, (DWORD *)g_noaccess, NULL, NULL) == E_POINTER, "AMAudioData::GetInfo(NOACCESS)");
        CHECK(ad->lpVtbl->GetFormat(ad, (WAVEFORMATEX *)g_noaccess) == E_POINTER, "AMAudioData::GetFormat(NOACCESS)");
        CHECK(ad->lpVtbl->SetFormat(ad, (const WAVEFORMATEX *)g_noaccess) == E_POINTER, "AMAudioData::SetFormat(NOACCESS)");

        BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (p) {
            WAVEFORMATEX *wf = (WAVEFORMATEX *)p;
            memset(wf, 0, sizeof(*wf));
            wf->wFormatTag = 1; wf->nChannels = 2; wf->nSamplesPerSec = 44100; wf->wBitsPerSample = 16; wf->nBlockAlign = 4; wf->nAvgBytesPerSec = 176400;
            ProtectPoker pk = { p, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, protect_poker_proc, &pk, 0, NULL);
            uint64_t t0 = now_ms();
            while (now_ms() - t0 < 20) {
                HRESULT r1 = ad->lpVtbl->GetFormat(ad, wf);
                HRESULT r2 = ad->lpVtbl->SetFormat(ad, wf);
                CHECK(r1 == S_OK || r1 == E_POINTER, "AMAudioData::GetFormat poker hr=0x%lx", (unsigned long)r1);
                CHECK(r2 == S_OK || r2 == E_POINTER || r2 == E_INVALIDARG, "AMAudioData::SetFormat poker hr=0x%lx", (unsigned long)r2);
            }
            InterlockedExchange(&pk.stop, 1);
            if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
            VirtualFree(p, 0, MEM_RELEASE);
        }

        DWORD len = 0, act = 0; BYTE *ptr = NULL;
        CHECK(ad->lpVtbl->GetInfo(ad, &len, &ptr, &act) == S_OK && len == 256 && ptr != NULL, "AMAudioData::GetInfo(valid)");
        ad->lpVtbl->Release(ad);
    }
}

/* ================================================================ 7. Review #1365: AMDirectDrawStream::SetFormat & AMStreamPin::ConnectionMediaType */

typedef struct {
    IUnknown iface;
    LONG refs;
    IDirectDrawMediaStream *ddms;
    LONG in_reenter;
    LONG reenter_calls;
    LONG reenter_ok;
    HRESULT last_hr;
} ReentrantMtUnk;

static HRESULT WINAPI rmt_qi(IUnknown *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown)) { *out = self; IUnknown_AddRef(self); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rmt_ar(IUnknown *self)
{
    ReentrantMtUnk *u = (ReentrantMtUnk *)self;
    LONG r = InterlockedIncrement(&u->refs);
    if (u->ddms && InterlockedCompareExchange(&u->in_reenter, 1, 0) == 0) {
        DDSURFACEDESC cur;
        memset(&cur, 0, sizeof(cur));
        cur.dwSize = sizeof(cur);
        HRESULT hr = IDirectDrawMediaStream_GetFormat(u->ddms, &cur, NULL, NULL, NULL);
        u->last_hr = hr;
        InterlockedIncrement(&u->reenter_calls);
        if (hr == S_OK || hr == MS_E_NOSTREAM) InterlockedIncrement(&u->reenter_ok);
        InterlockedExchange(&u->in_reenter, 0);
    }
    return (ULONG)r;
}
static ULONG WINAPI rmt_rl(IUnknown *self) { return (ULONG)InterlockedDecrement(&((ReentrantMtUnk *)self)->refs); }
static IUnknownVtbl g_rmt_vtbl = { rmt_qi, rmt_ar, rmt_rl };

typedef struct {
    IPin iface;
    LONG refs;
    LONG connect_null_calls;
    LONG connect_restore_calls;
} DummyUpPin;

static HRESULT WINAPI dup_qi(IPin *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IPin)) { *out = self; IPin_AddRef(self); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dup_ar(IPin *self) { return (ULONG)InterlockedIncrement(&((DummyUpPin *)self)->refs); }
static ULONG WINAPI dup_rl(IPin *self) { return (ULONG)InterlockedDecrement(&((DummyUpPin *)self)->refs); }
static HRESULT WINAPI dup_connect(IPin *self, IPin *recv, const AM_MEDIA_TYPE *pmt)
{
    DummyUpPin *p = (DummyUpPin *)self;
    if (!pmt) {
        InterlockedIncrement(&p->connect_null_calls);
        return E_FAIL; /* force SetFormat rollback reconnect with old_mt */
    }
    InterlockedIncrement(&p->connect_restore_calls);
    return IPin_ReceiveConnection(recv, self, pmt);
}
static HRESULT WINAPI dup_recv_conn(IPin *s, IPin *c, const AM_MEDIA_TYPE *m) { (void)s; (void)c; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI dup_disc(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI dup_conn_to(IPin *s, IPin **p) { (void)s; if (p) *p = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI dup_conn_mt(IPin *s, AM_MEDIA_TYPE *m) { (void)s; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI dup_qpin(IPin *s, PIN_INFO *i) { (void)s; (void)i; return E_NOTIMPL; }
static HRESULT WINAPI dup_qdir(IPin *s, PIN_DIRECTION *d) { (void)s; if (d) *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI dup_qid(IPin *s, LPWSTR *id) { (void)s; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI dup_qacc(IPin *s, const AM_MEDIA_TYPE *m) { (void)s; (void)m; return S_OK; }
static HRESULT WINAPI dup_enum(IPin *s, IEnumMediaTypes **e) { (void)s; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI dup_qic(IPin *s, IPin **p, ULONG *n) { (void)s; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI dup_eos(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI dup_bflush(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI dup_eflush(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI dup_nseg(IPin *s, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }
static IPinVtbl g_dup_vtbl = {
    dup_qi, dup_ar, dup_rl, dup_connect, dup_recv_conn, dup_disc, dup_conn_to, dup_conn_mt,
    dup_qpin, dup_qdir, dup_qid, dup_qacc, dup_enum, dup_qic, dup_eos, dup_bflush, dup_eflush, dup_nseg
};

static void test_amddraw_stream_punk_and_setformat(void)
{
    IDirectDrawMediaStream *ddms = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_AMDirectDrawStream, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IDirectDrawMediaStream, (void **)&ddms);
    CHECK(hr == S_OK && ddms != NULL, "CoCreateInstance(AMDirectDrawStream) hr=0x%lx", (unsigned long)hr);
    if (!ddms) return;

    IPin *pin = NULL;
    hr = IDirectDrawMediaStream_QueryInterface(ddms, &IID_IPin, (void **)&pin);
    CHECK(hr == S_OK && pin != NULL, "QI(IPin) on AMDirectDrawStream hr=0x%lx", (unsigned long)hr);
    if (pin) {
        ReentrantMtUnk runk = { { &g_rmt_vtbl }, 1, ddms, 0, 0, 0, E_FAIL };
        DummyUpPin up = { { &g_dup_vtbl }, 1, 0, 0 };

        VIDEOINFOHEADER vih;
        memset(&vih, 0, sizeof(vih));
        vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        vih.bmiHeader.biWidth = 16;
        vih.bmiHeader.biHeight = -16;
        vih.bmiHeader.biPlanes = 1;
        vih.bmiHeader.biBitCount = 32;
        vih.bmiHeader.biSizeImage = 16 * 16 * 4;

        AM_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof(mt));
        mt.majortype = MEDIATYPE_Video;
        mt.subtype = MEDIASUBTYPE_RGB32;
        mt.bFixedSizeSamples = TRUE;
        mt.lSampleSize = vih.bmiHeader.biSizeImage;
        mt.formattype = FORMAT_VideoInfo;
        mt.pUnk = &runk.iface;
        mt.cbFormat = sizeof(vih);
        mt.pbFormat = (BYTE *)&vih;

        hr = IPin_ReceiveConnection(pin, &up.iface, &mt);
        CHECK(hr == S_OK, "AMStreamPin::ReceiveConnection hr=0x%lx", (unsigned long)hr);
        CHECK(runk.refs == 2, "ReceiveConnection pUnk refs=%ld (want 2)", (long)runk.refs);

        /* Review finding #2: ConnectionMediaType preserves pUnk & rejects bad mt off-lock */
        CHECK(IPin_ConnectionMediaType(pin, (AM_MEDIA_TYPE *)g_noaccess) == E_POINTER, "ConnectionMediaType(NOACCESS)");
        AM_MEDIA_TYPE got;
        memset(&got, 0, sizeof(got));
        LONG before_re = runk.reenter_ok;
        hr = IPin_ConnectionMediaType(pin, &got);
        CHECK(hr == S_OK, "ConnectionMediaType(valid) hr=0x%lx", (unsigned long)hr);
        CHECK(got.pUnk == &runk.iface, "ConnectionMediaType dropped pUnk (%p vs %p)", (void *)got.pUnk, (void *)&runk.iface);
        CHECK(runk.reenter_ok > before_re && runk.last_hr == S_OK,
              "ConnectionMediaType pUnk->AddRef did not re-enter off-lock (last_hr=0x%lx)", (unsigned long)runk.last_hr);
        if (got.pUnk) IUnknown_Release(got.pUnk);
        if (got.pbFormat) CoTaskMemFree(got.pbFormat);

        /* Review finding #1: SetFormat reconnect path must NOT call safe_mt_copy / pUnk->AddRef under lock_ */
        DDSURFACEDESC nsd;
        memset(&nsd, 0, sizeof(nsd));
        nsd.dwSize = sizeof(nsd);
        nsd.dwFlags = DDSD_WIDTH | DDSD_HEIGHT;
        nsd.dwWidth = 32;
        nsd.dwHeight = 32;
        LONG before_set_re = runk.reenter_ok;
        hr = IDirectDrawMediaStream_SetFormat(ddms, &nsd, NULL);
        CHECK(hr == (HRESULT)0x88760250u /* DDERR_INVALIDSURFACETYPE */, "SetFormat reconnect rollback hr=0x%lx", (unsigned long)hr);
        CHECK(up.connect_null_calls == 1 && up.connect_restore_calls == 1,
              "SetFormat reconnect calls null=%ld restore=%ld", (long)up.connect_null_calls, (long)up.connect_restore_calls);
        CHECK(runk.reenter_ok > before_set_re && runk.last_hr == MS_E_NOSTREAM,
              "SetFormat restore pUnk->AddRef did not re-enter cleanly off-lock (last_hr=0x%lx)", (unsigned long)runk.last_hr);

        /* Verify pUnk still preserved after reconnect rollback */
        memset(&got, 0, sizeof(got));
        hr = IPin_ConnectionMediaType(pin, &got);
        CHECK(hr == S_OK && got.pUnk == &runk.iface, "ConnectionMediaType after SetFormat rollback hr=0x%lx pUnk=%p",
              (unsigned long)hr, (void *)got.pUnk);
        if (got.pUnk) IUnknown_Release(got.pUnk);
        if (got.pbFormat) CoTaskMemFree(got.pbFormat);

        IPin_Disconnect(pin);
        CHECK(runk.refs == 1, "Disconnect leaked pUnk ref (refs=%ld)", (long)runk.refs);
        IPin_Release(pin);
    }
    IDirectDrawMediaStream_Release(ddms);
}

int main(void)
{
    g_noaccess = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    g_readonly = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    g_half_rw  = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old = 0;
    if (g_half_rw) VirtualProtect(g_half_rw + 4096, 4096, PAGE_NOACCESS, &old);
    CHECK(g_noaccess && g_readonly && g_half_rw, "guard page allocs failed");

    PVOID veh = AddVectoredExceptionHandler(1, poker_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    HMODULE hMfp = LoadLibraryW(L"mfplat.dll");
    HMODULE hMf  = LoadLibraryW(L"mf.dll");
    CHECK(hMfp && hMf, "LoadLibrary mfplat/mf failed");
    if (hMfp && hMf) {
        pMFStartup  = (fn_MFStartup)GetProcAddress(hMfp, "MFStartup");
        pMFShutdown = (fn_MFShutdown)GetProcAddress(hMfp, "MFShutdown");
        pMFCreateEventQueue = (fn_MFCreateEventQueue)GetProcAddress(hMfp, "MFCreateEventQueue");
        pMFCreateSample = (fn_MFCreateSample)GetProcAddress(hMfp, "MFCreateSample");
        pMFCreateCollection = (fn_MFCreateCollection)GetProcAddress(hMfp, "MFCreateCollection");
        pMFCreate2DMediaBuffer = (fn_MFCreate2DMediaBuffer)GetProcAddress(hMfp, "MFCreate2DMediaBuffer");
        pMFCreateVideoSampleAllocatorEx = (fn_MFCreateVideoSampleAllocatorEx)GetProcAddress(hMfp, "MFCreateVideoSampleAllocatorEx");
        pMFCreateTopology = (fn_MFCreateTopology)GetProcAddress(hMf, "MFCreateTopology");
        pMFCreateTopologyNode = (fn_MFCreateTopologyNode)GetProcAddress(hMf, "MFCreateTopologyNode");
        pMFCreateMediaSession = (fn_MFCreateMediaSession)GetProcAddress(hMf, "MFCreateMediaSession");
        pMFCreateCredentialCache = (fn_MFCreateCredentialCache)GetProcAddress(hMf, "MFCreateCredentialCache");

        CHECK(pMFStartup && pMFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK, "MFStartup failed");

        test_event_queue_and_mfplat();
        test_topology_and_session();
        test_mf_dxva_ifaces();
        test_mfbuffer();
        test_mf_ext_and_video_classes();
        test_dshow_classes();
        test_amddraw_stream_punk_and_setformat();

        if (pMFShutdown) pMFShutdown();
    }

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        printf("TEST_H9_W4A2_MF_COM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H9_W4A2_MF_COM_1440 OK\n");
    return 0;
}
