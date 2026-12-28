/*
 * test_h26_media_com_1440.c — Bug Hunt 26 Media / COM / Input / Net regression tests (dual-arch, <= 5 s):
 *   1. mfplat.cpp P0-3 + P1-1:
 *      - MediaEventQueue::BeginGetEvent reentrant Release() of queue inside callback AddRef (this pin)
 *      - MediaEventQueue::GetEvent under SuspendThread/ResumeThread (tt_cond_wait_look)
 *      - LegacyBuffer::SetLength/GetMaxLength/GetBufferAndLength reentrant Release() + E_POINTER probes
 *      - BufferWrapper::Lock reentrant Release() of wrapper inside inner->Lock()
 *   2. dshow_classes.cpp P0-3:
 *      - AMTimelineImpl::AddGroup reentrant Release() of timeline + SEH unwind grp ref cleanup
 *   3. ole32_moniker.cpp P2-3 + P2-1 + P1-2:
 *      - CompositeMoniker::GetTimeOfLastChange unwritable FILETIME* -> E_POINTER + left->ComposeWith reentrant Release()
 *      - CompositeMoniker::CommonPrefixWith >256 components (no silent 256 truncation)
 *   4. orpc.cpp P1-3:
 *      - WH_CBT hook SEH unwind during STA OleMainThreadWndClass creation cleans up Apt/eventfd & resets making
 *   5. winscard.cpp P0-1:
 *      - SCardGetStatusChangeW timeout + TerminateThread while blocked does not deadlock follow-up calls
 *   6. P2-1 cap removals:
 *      - ws2_32 WSAConnectByList connects past index 256 (index 259)
 *      - credman CredReadDomainCredentialsW accepts CredTypeCount > 64 (70)
 *      - ninput Set/GetInteractionConfigurationInteractionContext accepts configurationCount > 64 (70)
 *      - wintrust WTHelperCertFindIssuerCertificate accepts chStores > 256 (300)
 *      - dnsapi DnsFindAuthoritativeZone accepts aipQueryServers count > 64 (70)
 *      - winmm midiOutLongMsg accepts >= 65536-byte SysEx (65536 and 70000 bytes)
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <mmsystem.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

#define EXC_H26_UNWIND 0xE026BB01u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h26_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H26_UNWIND)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid || !InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedExchange(&g_seh_armed, 0);
    longjmp(g_seh_jb, 1);
}

typedef HRESULT (WINAPI *fn_QI)(void *self, REFIID riid, void **ppv);
typedef ULONG   (WINAPI *fn_AddRef)(void *self);
typedef ULONG   (WINAPI *fn_Release)(void *self);

/* =========================================================================
 * 1. mfplat.cpp: MediaEventQueue, LegacyBuffer, BufferWrapper
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    void *target_to_release;
    int released;
} ReentAsyncCb;

static HRESULT WINAPI rcb_qi(void *s, REFIID riid, void **ppv)
{
    (void)riid;
    ReentAsyncCb *c = (ReentAsyncCb *)s;
    InterlockedIncrement(&c->refs);
    *ppv = c;
    return S_OK;
}
static ULONG WINAPI rcb_addref(void *s)
{
    ReentAsyncCb *c = (ReentAsyncCb *)s;
    ULONG r = (ULONG)InterlockedIncrement(&c->refs);
    if (c->target_to_release && !c->released) {
        c->released = 1;
        void *t = c->target_to_release;
        c->target_to_release = NULL;
        ((fn_Release)(*(void ***)t)[2])(t);
    }
    return r;
}
static ULONG WINAPI rcb_release(void *s)
{
    ReentAsyncCb *c = (ReentAsyncCb *)s;
    return (ULONG)InterlockedDecrement(&c->refs);
}
static HRESULT WINAPI rcb_getparams(void *s, DWORD *flags, DWORD *queue)
{
    (void)s;
    if (flags) *flags = 0;
    if (queue) *queue = 0;
    return S_OK;
}
static HRESULT WINAPI rcb_invoke(void *s, void *ar) { (void)s; (void)ar; return S_OK; }
static void *g_rcb_vtbl[5] = {
    (void *)rcb_qi, (void *)rcb_addref, (void *)rcb_release,
    (void *)rcb_getparams, (void *)rcb_invoke
};

typedef struct {
    void **vtbl;
    LONG refs;
    BYTE data[128];
    DWORD cur_len;
    void *release_on_getmax;
    void *release_on_lock;
    int unlock_count;
} ReentMFBuffer;

static HRESULT WINAPI rmb_qi(void *s, REFIID riid, void **ppv)
{
    (void)riid;
    ReentMFBuffer *b = (ReentMFBuffer *)s;
    InterlockedIncrement(&b->refs);
    *ppv = b;
    return S_OK;
}
static ULONG WINAPI rmb_addref(void *s) { return (ULONG)InterlockedIncrement(&((ReentMFBuffer *)s)->refs); }
static ULONG WINAPI rmb_release(void *s) { return (ULONG)InterlockedDecrement(&((ReentMFBuffer *)s)->refs); }
static HRESULT WINAPI rmb_lock(void *s, BYTE **data, DWORD *max, DWORD *cur)
{
    ReentMFBuffer *b = (ReentMFBuffer *)s;
    if (b->release_on_lock) {
        void *t = b->release_on_lock;
        b->release_on_lock = NULL;
        ((fn_Release)(*(void ***)t)[2])(t);
    }
    if (data) *data = b->data;
    if (max) *max = sizeof(b->data);
    if (cur) *cur = b->cur_len;
    return S_OK;
}
static HRESULT WINAPI rmb_unlock(void *s)
{
    ((ReentMFBuffer *)s)->unlock_count++;
    return S_OK;
}
static HRESULT WINAPI rmb_getcur(void *s, DWORD *len)
{
    *len = ((ReentMFBuffer *)s)->cur_len;
    return S_OK;
}
static HRESULT WINAPI rmb_setcur(void *s, DWORD len)
{
    ((ReentMFBuffer *)s)->cur_len = len;
    return S_OK;
}
static HRESULT WINAPI rmb_getmax(void *s, DWORD *len)
{
    ReentMFBuffer *b = (ReentMFBuffer *)s;
    if (b->release_on_getmax) {
        void *t = b->release_on_getmax;
        b->release_on_getmax = NULL;
        ((fn_Release)(*(void ***)t)[2])(t);
    }
    *len = sizeof(b->data);
    return S_OK;
}
static void *g_rmb_vtbl[8] = {
    (void *)rmb_qi, (void *)rmb_addref, (void *)rmb_release,
    (void *)rmb_lock, (void *)rmb_unlock, (void *)rmb_getcur, (void *)rmb_setcur, (void *)rmb_getmax
};

typedef struct {
    void *q;
    HANDLE ready;
    HRESULT hr;
} GetEventArg;

static DWORD WINAPI get_event_thread(void *p)
{
    GetEventArg *a = (GetEventArg *)p;
    typedef HRESULT (WINAPI *fn_GetEvent)(void *, DWORD, void **);
    void *ev = NULL;
    SetEvent(a->ready);
    a->hr = ((fn_GetEvent)(*(void ***)a->q)[3])(a->q, 0, &ev);
    if (ev) ((fn_Release)(*(void ***)ev)[2])(ev);
    return 0;
}

static void test_mfplat_p0_p1(void)
{
    HMODULE mf = LoadLibraryA("mfplat.dll");
    CHECK(mf != NULL, "LoadLibrary(mfplat.dll) err=%lu", GetLastError());
    if (!mf) return;

    typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_MFShutdown)(void);
    typedef HRESULT (WINAPI *fn_MFCreateEventQueue)(void **);
    typedef HRESULT (WINAPI *fn_MFCreateLegacy)(void *, void *, DWORD, void **);
    typedef HRESULT (WINAPI *fn_MFCreateWrapper)(void *, DWORD, DWORD, void **);

    fn_MFStartup pStartup = (fn_MFStartup)GetProcAddress(mf, "MFStartup");
    fn_MFShutdown pShutdown = (fn_MFShutdown)GetProcAddress(mf, "MFShutdown");
    fn_MFCreateEventQueue pCreateQ = (fn_MFCreateEventQueue)GetProcAddress(mf, "MFCreateEventQueue");
    fn_MFCreateLegacy pCreateLegacy = (fn_MFCreateLegacy)GetProcAddress(mf, "MFCreateLegacyMediaBufferOnMFMediaBuffer");
    fn_MFCreateWrapper pCreateWrapper = (fn_MFCreateWrapper)GetProcAddress(mf, "MFCreateMediaBufferWrapper");

    if (pStartup) pStartup(0x00020070u, 0);

    /* 1a. MediaEventQueue::BeginGetEvent reentrant Release() of queue */
    if (pCreateQ) {
        void *q = NULL;
        HRESULT hr = pCreateQ(&q);
        CHECK(hr == S_OK && q != NULL, "MFCreateEventQueue hr=0x%lx", (unsigned long)hr);
        if (q) {
            ReentAsyncCb cb = { g_rcb_vtbl, 1, q, 0 };
            typedef HRESULT (WINAPI *fn_BeginGetEvent)(void *, void *, void *);
            hr = ((fn_BeginGetEvent)(*(void ***)q)[4])(q, &cb, NULL);
            CHECK(hr == S_OK && cb.released == 1, "BeginGetEvent reentrant Release hr=0x%lx rel=%d",
                  (unsigned long)hr, cb.released);
        }

        /* 1b. MediaEventQueue::GetEvent SuspendThread/ResumeThread (P1-1 tt_cond_wait_look) */
        void *q2 = NULL;
        hr = pCreateQ(&q2);
        CHECK(hr == S_OK && q2 != NULL, "MFCreateEventQueue(2) hr=0x%lx", (unsigned long)hr);
        if (q2) {
            GetEventArg arg = { q2, CreateEventA(NULL, TRUE, FALSE, NULL), S_OK };
            HANDLE th = CreateThread(NULL, 0, get_event_thread, &arg, 0, NULL);
            WaitForSingleObject(arg.ready, 2000);
            Sleep(20);
            DWORD sc = SuspendThread(th);
            CHECK(sc != (DWORD)-1, "SuspendThread on GetEvent waiter failed err=%lu", GetLastError());
            DWORD rc = ResumeThread(th);
            CHECK(rc != (DWORD)-1, "ResumeThread on GetEvent waiter failed err=%lu", GetLastError());
            typedef HRESULT (WINAPI *fn_Shutdown)(void *);
            ((fn_Shutdown)(*(void ***)q2)[9])(q2);
            DWORD wr = WaitForSingleObject(th, 3000);
            CHECK(wr == WAIT_OBJECT_0, "GetEvent waiter exit wr=%lu hr=0x%lx", wr, (unsigned long)arg.hr);
            CloseHandle(th);
            CloseHandle(arg.ready);
            ((fn_Release)(*(void ***)q2)[2])(q2);
        }
    }

    /* 1c. LegacyBuffer reentrant Release() + unwritable pointer probes */
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (pCreateLegacy && noaccess) {
        ReentMFBuffer inner = { g_rmb_vtbl, 1, {0}, 32, NULL, NULL, 0 };
        void *lb = NULL;
        HRESULT hr = pCreateLegacy(NULL, &inner, 8, &lb);
        CHECK(hr == S_OK && lb != NULL, "MFCreateLegacyMediaBuffer hr=0x%lx", (unsigned long)hr);
        if (lb) {
            typedef HRESULT (WINAPI *fn_SetLen)(void *, DWORD);
            typedef HRESULT (WINAPI *fn_GetMax)(void *, DWORD *);
            typedef HRESULT (WINAPI *fn_GetBufLen)(void *, BYTE **, DWORD *);
            /* Unwritable output pointer probes */
            hr = ((fn_QI)(*(void ***)lb)[0])(lb, &IID_IUnknown, (void **)noaccess);
            CHECK(hr == E_POINTER, "LegacyBuffer::QI bad out hr=0x%lx", (unsigned long)hr);
            hr = ((fn_GetMax)(*(void ***)lb)[4])(lb, (DWORD *)noaccess);
            CHECK(hr == E_POINTER, "LegacyBuffer::GetMaxLength bad out hr=0x%lx", (unsigned long)hr);
            hr = ((fn_GetBufLen)(*(void ***)lb)[5])(lb, (BYTE **)noaccess, NULL);
            CHECK(hr == E_POINTER, "LegacyBuffer::GetBufferAndLength bad data hr=0x%lx", (unsigned long)hr);
            /* Reentrant Release during SetLength (releases caller's last ref) */
            inner.release_on_getmax = lb;
            hr = ((fn_SetLen)(*(void ***)lb)[3])(lb, 16);
            CHECK(hr == S_OK && inner.release_on_getmax == NULL, "LegacyBuffer::SetLength reentrant Release hr=0x%lx", (unsigned long)hr);
            CHECK(inner.cur_len == 24, "LegacyBuffer::SetLength offset applied cur=%lu", inner.cur_len);
        }
    }

    /* 1d. BufferWrapper::Lock reentrant Release() of wrapper */
    if (pCreateWrapper) {
        ReentMFBuffer inner = { g_rmb_vtbl, 1, {0}, 64, NULL, NULL, 0 };
        void *bw = NULL;
        HRESULT hr = pCreateWrapper(&inner, 4, 32, &bw);
        CHECK(hr == S_OK && bw != NULL, "MFCreateMediaBufferWrapper hr=0x%lx", (unsigned long)hr);
        if (bw) {
            typedef HRESULT (WINAPI *fn_Lock)(void *, BYTE **, DWORD *, DWORD *);
            inner.release_on_lock = bw;
            BYTE *p = NULL;
            DWORD mx = 0, cur = 0;
            hr = ((fn_Lock)(*(void ***)bw)[3])(bw, &p, &mx, &cur);
            CHECK(hr == S_OK && p == inner.data + 4 && mx == 32 && cur == 32 && inner.release_on_lock == NULL,
                  "BufferWrapper::Lock reentrant Release hr=0x%lx mx=%lu cur=%lu", (unsigned long)hr, mx, cur);
        }
    }

    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);
    if (pShutdown) pShutdown();
    FreeLibrary(mf);
}

/* =========================================================================
 * 2. dshow_classes.cpp: AMTimelineImpl::AddGroup reentrant Release() + SEH unwind
 * ========================================================================= */
static const GUID kCLSID_AMTimeline =
    { 0x78530b75, 0x61f9, 0x11d2, { 0x8c,0xad,0x00,0xa0,0x24,0x58,0x09,0x02 } };
static const GUID kIID_IAMTimeline =
    { 0x78530b74, 0x61f9, 0x11d2, { 0x8c,0xad,0x00,0xa0,0x24,0x58,0x09,0x02 } };
static const GUID kIID_IAMTimelineGroup =
    { 0x9eed4f00, 0xb8a6, 0x11d2, { 0x80,0x23,0x00,0xc0,0xdf,0x10,0xd4,0x34 } };

typedef struct {
    void **vtbl;
    LONG refs;
    void *tl_to_release;
    int throw_in_set_tl;
} FakeTimelineGroup;

static HRESULT WINAPI ftg_qi(void *s, REFIID riid, void **ppv)
{
    FakeTimelineGroup *g = (FakeTimelineGroup *)s;
    if (IsEqualIID(riid, &kIID_IAMTimelineGroup) || IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&g->refs);
        *ppv = g;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ftg_addref(void *s) { return (ULONG)InterlockedIncrement(&((FakeTimelineGroup *)s)->refs); }
static ULONG WINAPI ftg_release(void *s) { return (ULONG)InterlockedDecrement(&((FakeTimelineGroup *)s)->refs); }
static HRESULT WINAPI ftg_set_timeline(void *s, void *tl)
{
    (void)tl;
    FakeTimelineGroup *g = (FakeTimelineGroup *)s;
    if (g->tl_to_release) {
        void *t = g->tl_to_release;
        g->tl_to_release = NULL;
        ((fn_Release)(*(void ***)t)[2])(t);
    }
    if (g->throw_in_set_tl) {
        RaiseException(EXC_H26_UNWIND, 0, 0, NULL);
    }
    return S_OK;
}
static void *g_ftg_vtbl[4] = {
    (void *)ftg_qi, (void *)ftg_addref, (void *)ftg_release, (void *)ftg_set_timeline
};

static void test_dshow_amtimeline_p0(void)
{
    void *tl = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_AMTimeline, NULL, CLSCTX_INPROC_SERVER, &kIID_IAMTimeline, &tl);
    CHECK(hr == S_OK && tl != NULL, "CoCreateInstance(AMTimeline) hr=0x%lx", (unsigned long)hr);
    if (!tl) return;

    typedef HRESULT (WINAPI *fn_AddGroup)(void *, void *);

    /* 2a. SEH unwind inside SetTimeline must release grp ref (no leak) */
    FakeTimelineGroup g_seh = { g_ftg_vtbl, 1, NULL, 1 };
    g_seh_tid = GetCurrentThreadId();
    InterlockedExchange(&g_seh_armed, 1);
    int caught = 0;
    if (setjmp(g_seh_jb) == 0) {
        ((fn_AddGroup)(*(void ***)tl)[4])(tl, &g_seh);
    } else {
        caught = 1;
    }
    InterlockedExchange(&g_seh_armed, 0);
    CHECK(caught == 1, "AMTimeline::AddGroup SEH unwind caught");
    CHECK(g_seh.refs == 1, "AMTimeline::AddGroup grp ref leaked on SEH unwind: refs=%ld", g_seh.refs);

    /* 2b. Reentrant Release() of timeline inside SetTimeline must not UAF */
    FakeTimelineGroup g_rel = { g_ftg_vtbl, 1, tl, 0 };
    hr = ((fn_AddGroup)(*(void ***)tl)[4])(tl, &g_rel);
    CHECK(hr == S_OK && g_rel.tl_to_release == NULL, "AMTimeline::AddGroup reentrant Release hr=0x%lx", (unsigned long)hr);
    CHECK(g_rel.refs == 1, "AMTimeline destroyed cleanly releasing group ref: refs=%ld", g_rel.refs);
}

/* =========================================================================
 * 3. ole32_moniker.cpp: GetTimeOfLastChange probe/pin + >256 CommonPrefixWith
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    IMoniker *release_target;
} ReentLeftMoniker;

static HRESULT WINAPI rlm_qi(void *s, REFIID riid, void **ppv)
{
    ReentLeftMoniker *m = (ReentLeftMoniker *)s;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMoniker)) {
        InterlockedIncrement(&m->refs);
        *ppv = m;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rlm_addref(void *s) { return (ULONG)InterlockedIncrement(&((ReentLeftMoniker *)s)->refs); }
static ULONG WINAPI rlm_release(void *s) { return (ULONG)InterlockedDecrement(&((ReentLeftMoniker *)s)->refs); }
static HRESULT WINAPI rlm_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI rlm_compose(void *s, IMoniker *right, BOOL only_not_gen, IMoniker **out)
{
    (void)right; (void)only_not_gen;
    ReentLeftMoniker *m = (ReentLeftMoniker *)s;
    if (out) *out = NULL;
    if (m->release_target) {
        IMoniker *t = m->release_target;
        m->release_target = NULL;
        IMoniker_Release(t);
    }
    return MK_E_NOTBINDABLE;
}
static void *g_rlm_vtbl[23] = {
    (void *)rlm_qi, (void *)rlm_addref, (void *)rlm_release,
    (void *)rlm_stub, (void *)rlm_stub, (void *)rlm_stub, (void *)rlm_stub, (void *)rlm_stub,
    (void *)rlm_stub, (void *)rlm_stub, (void *)rlm_stub,
    (void *)rlm_compose, /* slot 11: ComposeWith */
    (void *)rlm_stub, (void *)rlm_stub, (void *)rlm_stub, (void *)rlm_stub,
    (void *)rlm_stub, (void *)rlm_stub, (void *)rlm_stub, (void *)rlm_stub,
    (void *)rlm_stub, (void *)rlm_stub, (void *)rlm_stub
};

static void test_ole32_moniker(void)
{
    IBindCtx *bc = NULL;
    HRESULT hr = CreateBindCtx(0, &bc);
    CHECK(hr == S_OK && bc != NULL, "CreateBindCtx hr=0x%lx", (unsigned long)hr);
    if (!bc) return;

    /* 3a. GetTimeOfLastChange unwritable FILETIME* -> E_POINTER + reentrant Release in left->ComposeWith */
    IMoniker *m1 = NULL, *m2 = NULL, *comp = NULL;
    CreateItemMoniker(L"!", L"a", &m1);
    CreateItemMoniker(L"!", L"b", &m2);
    hr = CreateGenericComposite(m1, m2, &comp);
    CHECK(hr == S_OK && comp != NULL, "CreateGenericComposite hr=0x%lx", (unsigned long)hr);
    if (comp) {
        void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        hr = IMoniker_GetTimeOfLastChange(comp, bc, NULL, (FILETIME *)noaccess);
        CHECK(hr == E_POINTER, "CompositeMoniker::GetTimeOfLastChange bad t hr=0x%lx", (unsigned long)hr);
        if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);

        ReentLeftMoniker left = { g_rlm_vtbl, 1, comp };
        FILETIME ft = {0, 0};
        hr = IMoniker_GetTimeOfLastChange(comp, bc, (IMoniker *)&left, &ft);
        CHECK(hr == MK_E_NOTBINDABLE && left.release_target == NULL,
              "CompositeMoniker::GetTimeOfLastChange reentrant Release hr=0x%lx", (unsigned long)hr);
    }
    if (m1) IMoniker_Release(m1);
    if (m2) IMoniker_Release(m2);

    /* 3b. CommonPrefixWith >256 components (270 items) — no silent 256 cap */
    IMoniker *big = NULL;
    for (int i = 0; i < 270; i++) {
        WCHAR name[32];
        wsprintfW(name, L"item_%d", i);
        IMoniker *it = NULL;
        CreateItemMoniker(L"!", name, &it);
        if (!big) {
            big = it;
        } else {
            IMoniker *next = NULL;
            CreateGenericComposite(big, it, &next);
            IMoniker_Release(big);
            IMoniker_Release(it);
            big = next;
        }
    }
    CHECK(big != NULL, "270-part CompositeMoniker built");
    if (big) {
        IMoniker *prefix = NULL;
        hr = IMoniker_CommonPrefixWith(big, big, &prefix);
        CHECK(hr == MK_S_US && prefix != NULL, "270-part CommonPrefixWith(self) hr=0x%lx", (unsigned long)hr);
        if (prefix) {
            IEnumMoniker *en = NULL;
            hr = IMoniker_Enum(prefix, TRUE, &en);
            CHECK(hr == S_OK && en != NULL, "prefix->Enum hr=0x%lx", (unsigned long)hr);
            int cnt = 0;
            if (en) {
                IMoniker *x = NULL;
                ULONG got = 0;
                while (IEnumMoniker_Next(en, 1, &x, &got) == S_OK && got == 1) {
                    cnt++;
                    IMoniker_Release(x);
                }
                IEnumMoniker_Release(en);
            }
            CHECK(cnt == 270, "270-part CommonPrefixWith component count=%d (expected 270)", cnt);
            IMoniker_Release(prefix);
        }
        IMoniker_Release(big);
    }
    IBindCtx_Release(bc);
}

/* =========================================================================
 * 4. orpc.cpp P1-3: WH_CBT SEH unwind during STA OleMainThreadWndClass creation
 * ========================================================================= */
static volatile LONG g_cbt_throw = 0;
static volatile LONG g_cbt_hits = 0;

static LRESULT CALLBACK cbt_unwind_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND && InterlockedCompareExchange(&g_cbt_throw, 0, 0)) {
        WCHAR cls[64] = {0};
        if (GetClassNameW((HWND)wp, cls, 64) > 0 && lstrcmpiW(cls, L"OleMainThreadWndClass") == 0) {
            InterlockedIncrement(&g_cbt_hits);
            RaiseException(EXC_H26_UNWIND, 0, 0, NULL);
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static DWORD WINAPI orpc_cbt_thread(void *p)
{
    (void)p;
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "STA CoInitializeEx hr=0x%lx", (unsigned long)hr);
    HHOOK hk = SetWindowsHookExW(WH_CBT, cbt_unwind_proc, NULL, GetCurrentThreadId());
    CHECK(hk != NULL, "SetWindowsHookExW(WH_CBT) err=%lu", GetLastError());
    IMoniker *m = NULL;
    CreateItemMoniker(L"!", L"orpc_test", &m);
    if (hk && m) {
        g_seh_tid = GetCurrentThreadId();
        for (int i = 0; i < 3; i++) {
            InterlockedExchange(&g_cbt_throw, 1);
            InterlockedExchange(&g_seh_armed, 1);
            IStream *stm = NULL;
            if (setjmp(g_seh_jb) == 0) {
                CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)m, &stm);
                if (stm) IStream_Release(stm);
            }
            InterlockedExchange(&g_seh_armed, 0);
            InterlockedExchange(&g_cbt_throw, 0);
        }
        UnhookWindowsHookEx(hk);
        IStream *stm = NULL;
        hr = CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)m, &stm);
        CHECK(hr == S_OK && stm != NULL, "post-unwind CoMarshalInterThreadInterfaceInStream hr=0x%lx", (unsigned long)hr);
        if (stm) IStream_Release(stm);
    }
    if (m) IMoniker_Release(m);
    CoUninitialize();
    return 0;
}

static void test_orpc_cbt_unwind(void)
{
    HANDLE th = CreateThread(NULL, 0, orpc_cbt_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread(orpc_cbt_thread)");
    if (th) {
        DWORD wr = WaitForSingleObject(th, 4000);
        CHECK(wr == WAIT_OBJECT_0, "orpc_cbt_thread finished wr=%lu hits=%ld", wr, g_cbt_hits);
        CloseHandle(th);
    }
}

/* =========================================================================
 * 5. winscard.cpp P0-1: SCardGetStatusChangeW timeout + TerminateThread
 * ========================================================================= */
typedef struct {
    const WCHAR *szReader;
    void *pvUserData;
    DWORD dwCurrentState;
    DWORD dwEventState;
    DWORD cbAtr;
    BYTE rgbAtr[36];
} SCARD_RSW_;

typedef struct {
    ULONG_PTR ctx;
    HANDLE ready;
    FARPROC pGetStatus;
} ScardArg;

static DWORD WINAPI scard_wait_thread(void *p)
{
    ScardArg *a = (ScardArg *)p;
    typedef LONG (WINAPI *fn_GetStatus)(ULONG_PTR, DWORD, SCARD_RSW_ *, DWORD);
    SCARD_RSW_ rs;
    memset(&rs, 0, sizeof rs);
    rs.szReader = L"NonexistentH26Reader";
    rs.dwCurrentState = 0x00000004u; /* SCARD_STATE_UNKNOWN */
    SetEvent(a->ready);
    ((fn_GetStatus)a->pGetStatus)(a->ctx, 0xFFFFFFFFu, &rs, 1);
    return 0;
}

static void test_winscard_p0(void)
{
    HMODULE sc = LoadLibraryA("winscard.dll");
    CHECK(sc != NULL, "LoadLibrary(winscard.dll)");
    if (!sc) return;
    typedef LONG (WINAPI *fn_Est)(DWORD, const void *, const void *, ULONG_PTR *);
    typedef LONG (WINAPI *fn_Rel)(ULONG_PTR);
    typedef LONG (WINAPI *fn_GetStatus)(ULONG_PTR, DWORD, SCARD_RSW_ *, DWORD);
    fn_Est pEst = (fn_Est)GetProcAddress(sc, "SCardEstablishContext");
    fn_Rel pRel = (fn_Rel)GetProcAddress(sc, "SCardReleaseContext");
    fn_GetStatus pGet = (fn_GetStatus)GetProcAddress(sc, "SCardGetStatusChangeW");
    ULONG_PTR ctx = 0;
    LONG r = pEst(0, NULL, NULL, &ctx);
    CHECK(r == 0 && ctx != 0, "SCardEstablishContext r=0x%lx", (unsigned long)r);
    if (r == 0) {
        SCARD_RSW_ rs;
        memset(&rs, 0, sizeof rs);
        rs.szReader = L"NonexistentH26Reader";
        rs.dwCurrentState = 0x00000004u; /* SCARD_STATE_UNKNOWN */
        LONG tr = pGet(ctx, 25, &rs, 1);
        CHECK(tr == (LONG)0x8010000Au /* SCARD_E_TIMEOUT */, "SCardGetStatusChangeW timeout r=0x%lx", (unsigned long)tr);

        ScardArg a = { ctx, CreateEventA(NULL, TRUE, FALSE, NULL), (FARPROC)pGet };
        HANDLE th = CreateThread(NULL, 0, scard_wait_thread, &a, 0, NULL);
        WaitForSingleObject(a.ready, 2000);
        Sleep(20);
        BOOL tk = TerminateThread(th, 1);
        CHECK(tk, "TerminateThread on SCardGetStatusChangeW");
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        CloseHandle(a.ready);

        LONG rr = pRel(ctx);
        CHECK(rr == 0, "SCardReleaseContext after TerminateThread r=0x%lx", (unsigned long)rr);
    }
    FreeLibrary(sc);
}

/* =========================================================================
 * 6. P2-1 cap removals (ws2_32, credman, ninput, wintrust, dnsapi, winmm_midi)
 * ========================================================================= */
static void test_p2_caps(void)
{
    /* 6a. WSAConnectByList past index 256 (index 259) */
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        if (srv != INVALID_SOCKET && bind(srv, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(srv, 4) == 0) {
            int alen = sizeof sa;
            getsockname(srv, (struct sockaddr *)&sa, &alen);
            SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            struct sockaddr_in bad_sa;
            memset(&bad_sa, 0, sizeof bad_sa);
            bad_sa.sin_family = AF_INET;
            bad_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            bad_sa.sin_port = htons(1); /* closed port -> ECONNREFUSED */
            size_t sz = sizeof(SOCKET_ADDRESS_LIST) + 260 * sizeof(SOCKET_ADDRESS);
            SOCKET_ADDRESS_LIST *list = (SOCKET_ADDRESS_LIST *)calloc(1, sz);
            list->iAddressCount = 260;
            for (int i = 0; i < 259; i++) {
                list->Address[i].lpSockaddr = (LPSOCKADDR)&bad_sa;
                list->Address[i].iSockaddrLength = sizeof(bad_sa);
            }
            list->Address[259].lpSockaddr = (LPSOCKADDR)&sa;
            list->Address[259].iSockaddrLength = sizeof(sa);
            typedef BOOL (WINAPI *fn_ConnectByList)(SOCKET, SOCKET_ADDRESS_LIST *, LPDWORD, LPSOCKADDR, LPDWORD, LPSOCKADDR, const struct timeval *, LPWSAOVERLAPPED);
            fn_ConnectByList pCBL = (fn_ConnectByList)GetProcAddress(GetModuleHandleA("ws2_32.dll"), "WSAConnectByList");
            if (pCBL && cli != INVALID_SOCKET) {
                BOOL ok = pCBL(cli, list, NULL, NULL, NULL, NULL, NULL, NULL);
                CHECK(ok == TRUE, "WSAConnectByList index 259 ok=%d wsaerr=%d", ok, WSAGetLastError());
            }
            free(list);
            if (cli != INVALID_SOCKET) closesocket(cli);
        }
        if (srv != INVALID_SOCKET) closesocket(srv);
        WSACleanup();
    }

    /* 6b. credman CredReadDomainCredentialsW CredTypeCount = 70 (> 64) */
    HMODULE adv = LoadLibraryA("advapi32.dll");
    if (adv) {
        typedef struct {
            WCHAR *TargetName; WCHAR *NetbiosServerName; WCHAR *DnsServerName;
            WCHAR *NetbiosDomainName; WCHAR *DnsDomainName; WCHAR *DnsTreeName;
            WCHAR *PackageName; ULONG Flags; DWORD CredTypeCount; DWORD *CredTypes;
        } CRED_TIW_;
        typedef BOOL (WINAPI *fn_CredReadDom)(CRED_TIW_ *, DWORD, DWORD *, void ***);
        fn_CredReadDom pCRD = (fn_CredReadDom)GetProcAddress(adv, "CredReadDomainCredentialsW");
        if (pCRD) {
            DWORD types[70];
            for (int i = 0; i < 70; i++) types[i] = 2; /* CRED_TYPE_DOMAIN_PASSWORD */
            CRED_TIW_ ti;
            memset(&ti, 0, sizeof ti);
            ti.TargetName = (WCHAR *)L"h26-nonexistent-target.local";
            ti.CredTypeCount = 70;
            ti.CredTypes = types;
            DWORD cnt = 0;
            void **creds = NULL;
            SetLastError(0);
            BOOL ok = pCRD(&ti, 0, &cnt, &creds);
            DWORD err = GetLastError();
            CHECK(!ok && err == ERROR_NOT_FOUND, "CredReadDomainCredentialsW(70 types) ok=%d err=%lu", ok, err);
        }
        FreeLibrary(adv);
    }

    /* 6c. ninput Set/GetInteractionConfigurationInteractionContext count = 70 (> 64) */
    HMODULE ni = LoadLibraryA("ninput.dll");
    if (ni) {
        typedef struct { UINT32 interactionId; UINT32 enable; } IC_CFG_;
        typedef HRESULT (WINAPI *fn_CreateIC)(HANDLE *);
        typedef HRESULT (WINAPI *fn_DestroyIC)(HANDLE);
        typedef HRESULT (WINAPI *fn_SetIC)(HANDLE, UINT32, const IC_CFG_ *);
        typedef HRESULT (WINAPI *fn_GetIC)(HANDLE, UINT32, IC_CFG_ *);
        fn_CreateIC pCreate = (fn_CreateIC)GetProcAddress(ni, "CreateInteractionContext");
        fn_DestroyIC pDestroy = (fn_DestroyIC)GetProcAddress(ni, "DestroyInteractionContext");
        fn_SetIC pSet = (fn_SetIC)GetProcAddress(ni, "SetInteractionConfigurationInteractionContext");
        fn_GetIC pGet = (fn_GetIC)GetProcAddress(ni, "GetInteractionConfigurationInteractionContext");
        HANDLE ic = NULL;
        if (pCreate && pDestroy && pSet && pGet && pCreate(&ic) == S_OK && ic) {
            IC_CFG_ cfg[70];
            for (int i = 0; i < 70; i++) { cfg[i].interactionId = 1; cfg[i].enable = 1; }
            HRESULT hr1 = pSet(ic, 70, cfg);
            HRESULT hr2 = pGet(ic, 70, cfg);
            CHECK(hr1 == S_OK && hr2 == S_OK, "ninput 70 configs set=0x%lx get=0x%lx",
                  (unsigned long)hr1, (unsigned long)hr2);
            pDestroy(ic);
        }
        FreeLibrary(ni);
    }

    /* 6d. wintrust WTHelperCertFindIssuerCertificate chStores = 300 (> 256) */
    HMODULE wt = LoadLibraryA("wintrust.dll");
    if (wt) {
        typedef const void *(WINAPI *fn_FindIssuer)(const void *, DWORD, void **, void *, DWORD, DWORD *, DWORD *);
        fn_FindIssuer pFI = (fn_FindIssuer)GetProcAddress(wt, "WTHelperCertFindIssuerCertificate");
        if (pFI) {
            DWORD dummy_cert[4] = { 1, 0, 0, 0 };
            void *stores[300];
            memset(stores, 0, sizeof stores);
            SetLastError(0);
            const void *res = pFI(dummy_cert, 300, stores, NULL, 0, NULL, NULL);
            DWORD err = GetLastError();
            CHECK(res == NULL && err == 0x80092004u /* CRYPT_E_NOT_FOUND */,
                  "WTHelperCertFindIssuerCertificate(300) err=0x%lx", err);
        }
        FreeLibrary(wt);
    }

    /* 6e. dnsapi DnsFindAuthoritativeZone aipQueryServers count = 70 (> 64) */
    HMODULE dns = LoadLibraryA("dnsapi.dll");
    if (dns) {
        typedef LONG (WINAPI *fn_FAZ)(const char *, DWORD, void *, void **);
        typedef void (WINAPI *fn_FreeNI)(void *);
        fn_FAZ pFAZ = (fn_FAZ)GetProcAddress(dns, "DnsFindAuthoritativeZone");
        fn_FreeNI pFree = (fn_FreeNI)GetProcAddress(dns, "DnsFreeNetworkInformation");
        if (pFAZ) {
            DWORD srvs[71];
            srvs[0] = 70;
            for (int i = 1; i <= 70; i++) srvs[i] = htonl(INADDR_LOOPBACK);
            void *ni_out = NULL;
            LONG r = pFAZ("localhost", 0x00000010u /* DNS_QUERY_NO_WIRE_QUERY */, srvs, &ni_out);
            CHECK(r == 0 && ni_out != NULL, "DnsFindAuthoritativeZone(70 srvs) r=%ld", r);
            if (ni_out && pFree) pFree(ni_out);
        }
        FreeLibrary(dns);
    }

    /* 6f. winmm midiOutLongMsg exact 65536 and 70000 byte SysEx */
    HMIDIOUT hmo = NULL;
    MMRESULT mr = midiOutOpen(&hmo, MIDI_MAPPER, 0, 0, CALLBACK_NULL);
    if (mr == MMSYSERR_NOERROR && hmo) {
        DWORD sizes[2] = { 65536, 70000 };
        for (int k = 0; k < 2; k++) {
            DWORD sz = sizes[k];
            BYTE *buf = (BYTE *)calloc(1, sz);
            buf[0] = 0xF0;
            buf[sz - 1] = 0xF7;
            MIDIHDR hdr;
            memset(&hdr, 0, sizeof hdr);
            hdr.lpData = (LPSTR)buf;
            hdr.dwBufferLength = sz;
            MMRESULT pr = midiOutPrepareHeader(hmo, &hdr, sizeof hdr);
            MMRESULT lr = midiOutLongMsg(hmo, &hdr, sizeof hdr);
            MMRESULT ur = midiOutUnprepareHeader(hmo, &hdr, sizeof hdr);
            CHECK(pr == MMSYSERR_NOERROR && lr == MMSYSERR_NOERROR && ur == MMSYSERR_NOERROR,
                  "midiOutLongMsg(%lu) pr=%u lr=%u ur=%u", sz, pr, lr, ur);
            free(buf);
        }
        midiOutClose(hmo);
    }
}

int main(void)
{
    void *veh = AddVectoredExceptionHandler(1, h26_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx(MTA) hr=0x%lx", (unsigned long)hr);

    test_mfplat_p0_p1();
    test_dshow_amtimeline_p0();
    test_ole32_moniker();
    test_orpc_cbt_unwind();
    test_winscard_p0();
    test_p2_caps();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails == 0) {
        printf("TEST_H26_MEDIA_COM_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H26_MEDIA_COM_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
