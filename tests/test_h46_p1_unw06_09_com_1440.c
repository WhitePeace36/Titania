/*
 * Regression test for Hunt 46 P1/P2 H46-UNW-06..09, 11:
 *   1. ole32_ole    (StatEnum::drop_staged chained-SEH re-arming)
 *   2. shell32_pidl (TransferStub::drop_sink_vec chained-SEH re-arming)
 *   3. rtworkq      (finish_destroy_user_queue chained-SEH re-arming)
 *   4. oleaut32_var (oa_drop_owned_raw delete-before-VariantClear on SEH)
 *   5. dshow_base   (ds::mt_free UnwindUndo guarding pUnk across IMallocSpy SEH)
 *   6. msdmo        (MoFreeMediaType & unwind_free_dup_mt IMallocSpy chained-SEH)
 *   7. quartz       (Graph::Changing / start_filters at_end=true PlainLock-only teardown)
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <ole2.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    HANDLE h;
    HANDLE done;
    DWORD prev;
} SuspCheck;

static DWORD WINAPI susp_helper(void *p)
{
    SuspCheck *sc = (SuspCheck *)p;
    sc->prev = SuspendThread(sc->h);
    if (sc->prev != (DWORD)-1) ResumeThread(sc->h);
    SetEvent(sc->done);
    return 0;
}

static void check_thread_suspendable(HANDLE thr, const char *label)
{
    SuspCheck sc;
    sc.h = thr;
    sc.done = CreateEventA(NULL, TRUE, FALSE, NULL);
    sc.prev = (DWORD)-1;
    HANDLE h = CreateThread(NULL, 0, susp_helper, &sc, 0, NULL);
    DWORD w = WaitForSingleObject(sc.done, 500);
    CHECK(w == WAIT_OBJECT_0 && sc.prev != (DWORD)-1,
          "%s: thread not suspendable (wait=%lu prev=%lu)",
          label, (unsigned long)w, (unsigned long)sc.prev);
    if (w == WAIT_OBJECT_0) WaitForSingleObject(h, 500);
    CloseHandle(h);
    CloseHandle(sc.done);
}

/* ============================================================================
 * 1. H46-UNW-06: ole32_ole StatEnum::drop_staged chained-SEH re-arming
 * ============================================================================ */
typedef struct FakeAdvSink FakeAdvSink;
typedef struct FakeAdvSinkVtbl {
    HRESULT (WINAPI *QueryInterface)(FakeAdvSink *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeAdvSink *);
    ULONG   (WINAPI *Release)(FakeAdvSink *);
    void    (WINAPI *OnDataChange)(FakeAdvSink *, FORMATETC *, STGMEDIUM *);
    void    (WINAPI *OnViewChange)(FakeAdvSink *, DWORD, LONG);
    void    (WINAPI *OnRename)(FakeAdvSink *, IMoniker *);
    void    (WINAPI *OnSave)(FakeAdvSink *);
    void    (WINAPI *OnClose)(FakeAdvSink *);
} FakeAdvSinkVtbl;

struct FakeAdvSink {
    FakeAdvSinkVtbl *lpVtbl;
    LONG refs;
    LONG addrefs;
    LONG releases;
    int jmp_on_addref_at;
    int jmp_on_rel;
    jmp_buf *jb;
};

static HRESULT WINAPI fas_qi(FakeAdvSink *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IAdviseSink)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fas_addref(FakeAdvSink *s)
{
    LONG c = InterlockedIncrement(&s->addrefs);
    if (s->jmp_on_addref_at && c == s->jmp_on_addref_at) {
        s->jmp_on_addref_at = 0;
        longjmp(*s->jb, 1);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI fas_release(FakeAdvSink *s)
{
    InterlockedIncrement(&s->releases);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->jmp_on_rel) {
        s->jmp_on_rel = 0;
        longjmp(*s->jb, 2);
    }
    return (ULONG)r;
}
static void WINAPI fas_ondata(FakeAdvSink *s, FORMATETC *f, STGMEDIUM *m) { (void)s; (void)f; (void)m; }
static void WINAPI fas_onview(FakeAdvSink *s, DWORD a, LONG l) { (void)s; (void)a; (void)l; }
static void WINAPI fas_onren(FakeAdvSink *s, IMoniker *m) { (void)s; (void)m; }
static void WINAPI fas_onsave(FakeAdvSink *s) { (void)s; }
static void WINAPI fas_onclose(FakeAdvSink *s) { (void)s; }

static FakeAdvSinkVtbl g_fas_vtbl = {
    fas_qi, fas_addref, fas_release, fas_ondata, fas_onview, fas_onren, fas_onsave, fas_onclose
};

static void test_ole32_ole_chained_seh(void)
{
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    CHECK(ole32 != NULL, "ole32 load");
    if (!ole32) return;
    typedef HRESULT (WINAPI *pCreateDataAdviseHolder)(IDataAdviseHolder **);
    pCreateDataAdviseHolder fnCreate = (pCreateDataAdviseHolder)GetProcAddress(ole32, "CreateDataAdviseHolder");
    CHECK(fnCreate != NULL, "CreateDataAdviseHolder");
    if (!fnCreate) return;

    IDataAdviseHolder *holder = NULL;
    HRESULT hr = fnCreate(&holder);
    CHECK(SUCCEEDED(hr) && holder != NULL, "CreateDataAdviseHolder hr=0x%lx", (unsigned long)hr);
    if (!holder) return;

    jmp_buf jb;
    FakeAdvSink sinks[3];
    memset(sinks, 0, sizeof(sinks));
    DWORD conns[3] = { 0, 0, 0 };
    FORMATETC fetc;
    memset(&fetc, 0, sizeof(fetc));
    fetc.cfFormat = CF_TEXT;
    fetc.dwAspect = DVASPECT_CONTENT;
    fetc.lindex = -1;
    fetc.tymed = TYMED_HGLOBAL;
    for (int i = 0; i < 3; i++) {
        sinks[i].lpVtbl = &g_fas_vtbl;
        sinks[i].refs = 1;
        sinks[i].jb = &jb;
        hr = IDataAdviseHolder_Advise(holder, NULL, &fetc, 0, (IAdviseSink *)&sinks[i], &conns[i]);
        CHECK(SUCCEEDED(hr), "Advise %d hr=0x%lx", i, (unsigned long)hr);
    }

    IEnumSTATDATA *en = NULL;
    hr = IDataAdviseHolder_EnumAdvise(holder, &en);
    CHECK(SUCCEEDED(hr) && en != NULL, "EnumAdvise hr=0x%lx", (unsigned long)hr);
    if (en) {
        LONG base0 = sinks[0].refs;
        LONG base1 = sinks[1].refs;
        /* In StatEnum::Next(3):
         *   stages sink[0] (AddRef), sink[1] (AddRef), then sink[2] AddRef throws longjmp!
         *   drop_staged pops sink[1] -> sink[1].Release throws chained longjmp!
         *   drop_staged MUST re-arm and STILL release sink[0]! */
        sinks[2].jmp_on_addref_at = sinks[2].addrefs + 1;
        sinks[1].jmp_on_rel = 1;
        STATDATA out[3];
        ULONG fetched = 0;
        if (setjmp(jb) == 0) {
            IEnumSTATDATA_Next(en, 3, out, &fetched);
        }
        /* Trigger any remaining deferred unwind on stack by calling a trivial API */
        Sleep(0);
        CHECK(sinks[1].refs == base1, "ole32_ole sink[1] refs=%ld expected=%ld", (long)sinks[1].refs, (long)base1);
        CHECK(sinks[0].refs == base0, "ole32_ole sink[0] leaked on chained SEH (refs=%ld expected=%ld)",
              (long)sinks[0].refs, (long)base0);
        IEnumSTATDATA_Release(en);
    }
    IDataAdviseHolder_Release(holder);
}

/* ============================================================================
 * 2. H46-UNW-06: shell32_pidl TransferStub::drop_sink_vec chained-SEH re-arming
 * ============================================================================ */
static const GUID kBHID_Transfer = { 0xd5e346a1, 0xf753, 0x4932, { 0xb4, 0x03, 0x45, 0x74, 0x80, 0x0e, 0x24, 0x98 } };
static const GUID kIID_IShellItem = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe } };
static const GUID kIID_ITransferSource = { 0x00adb003, 0xbde9, 0x45c6, { 0x8e, 0x29, 0xd0, 0x9f, 0x93, 0x53, 0xe1, 0x08 } };
static const GUID kIID_ITransferAdviseSink = { 0xd594d0d8, 0x8da7, 0x457b, { 0xb3, 0xb4, 0xce, 0x5d, 0xba, 0xac, 0x0b, 0x88 } };

typedef struct MinShellItemVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *BindToHandler)(void *, void *, REFGUID, REFIID, void **);
} MinShellItemVtbl;
typedef struct MinShellItem { MinShellItemVtbl *lpVtbl; } MinShellItem;

typedef struct MinTransferSourceVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Advise)(void *, void *, DWORD *);
    HRESULT (WINAPI *Unadvise)(void *, DWORD);
    HRESULT (WINAPI *SetProperties)(void *, void *);
    HRESULT (WINAPI *OpenItem)(void *, void *, DWORD, REFIID, void **);
    HRESULT (WINAPI *MoveItem)(void *, void *, const WCHAR *, DWORD, void **);
    HRESULT (WINAPI *RecycleItem)(void *, void *, DWORD, void **);
    HRESULT (WINAPI *RemoveItem)(void *, DWORD);
    HRESULT (WINAPI *RenameItem)(void *, const WCHAR *, DWORD, void **);
    HRESULT (WINAPI *LinkItem)(void *, void *, const WCHAR *, DWORD, void **);
    HRESULT (WINAPI *ApplyPropertiesToItem)(void *, void **);
    HRESULT (WINAPI *GetDefaultDestinationName)(void *, void *, WCHAR **);
    HRESULT (WINAPI *EnterFolder)(void *, void *);
    HRESULT (WINAPI *LeaveFolder)(void *, void *);
} MinTransferSourceVtbl;
typedef struct MinTransferSource { MinTransferSourceVtbl *lpVtbl; } MinTransferSource;

typedef struct FakeTas FakeTas;
typedef struct FakeTasVtbl {
    HRESULT (WINAPI *QueryInterface)(FakeTas *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeTas *);
    ULONG   (WINAPI *Release)(FakeTas *);
    HRESULT (WINAPI *UpdateProgress)(FakeTas *, ULONGLONG, ULONGLONG, int, int, int, int);
    HRESULT (WINAPI *UpdateTransferState)(FakeTas *, DWORD);
} FakeTasVtbl;

struct FakeTas {
    FakeTasVtbl *lpVtbl;
    LONG refs;
    int jmp_on_state;
    int jmp_on_rel;
    jmp_buf *jb;
};

static HRESULT WINAPI tas_qi(FakeTas *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_ITransferAdviseSink)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tas_addref(FakeTas *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI tas_release(FakeTas *s)
{
    LONG r = InterlockedDecrement(&s->refs);
    if (s->jmp_on_rel) {
        s->jmp_on_rel = 0;
        longjmp(*s->jb, 2);
    }
    return (ULONG)r;
}
static HRESULT WINAPI tas_prog(FakeTas *s, ULONGLONG a, ULONGLONG b, int c, int d, int e, int f)
{
    (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f;
    return S_OK;
}
static HRESULT WINAPI tas_state(FakeTas *s, DWORD st)
{
    (void)st;
    if (s->jmp_on_state) {
        s->jmp_on_state = 0;
        longjmp(*s->jb, 1);
    }
    return S_OK;
}
static FakeTasVtbl g_tas_vtbl = { tas_qi, tas_addref, tas_release, tas_prog, tas_state };

static void test_shell32_pidl_chained_seh(void)
{
    HMODULE shell32 = LoadLibraryA("shell32.dll");
    CHECK(shell32 != NULL, "shell32 load");
    if (!shell32) return;
    typedef HRESULT (WINAPI *pSHCreateItemFromParsingName)(LPCWSTR, void *, REFIID, void **);
    pSHCreateItemFromParsingName fnCreate =
        (pSHCreateItemFromParsingName)GetProcAddress(shell32, "SHCreateItemFromParsingName");
    CHECK(fnCreate != NULL, "SHCreateItemFromParsingName");
    if (!fnCreate) return;

    MinShellItem *item = NULL;
    HRESULT hr = fnCreate(L"C:\\", NULL, &kIID_IShellItem, (void **)&item);
    CHECK(SUCCEEDED(hr) && item != NULL, "SHCreateItemFromParsingName hr=0x%lx", (unsigned long)hr);
    if (!item) return;

    MinTransferSource *ts = NULL;
    hr = item->lpVtbl->BindToHandler(item, NULL, &kBHID_Transfer, &kIID_ITransferSource, (void **)&ts);
    CHECK(SUCCEEDED(hr) && ts != NULL, "BindToHandler(BHID_Transfer) hr=0x%lx", (unsigned long)hr);
    if (ts) {
        jmp_buf jb;
        FakeTas sinks[3];
        memset(sinks, 0, sizeof(sinks));
        DWORD cookies[3] = { 0, 0, 0 };
        for (int i = 0; i < 3; i++) {
            sinks[i].lpVtbl = &g_tas_vtbl;
            sinks[i].refs = 1;
            sinks[i].jb = &jb;
            hr = ts->lpVtbl->Advise(ts, &sinks[i], &cookies[i]);
            CHECK(SUCCEEDED(hr), "TransferSource::Advise %d hr=0x%lx", i, (unsigned long)hr);
        }
        /* Unadvise all 3 after notify_sinks snapshots? No: keep them advised during EnterFolder;
         * wait: SinkBox holds 1 ref in TransferStub and snap_sinks pins SinkBox (+1 SinkBox ref),
         * so SinkBox::unpin only calls COM Release when TransferStub no longer holds it, OR we can
         * Unadvise inside UpdateTransferState before longjmp so SinkBox ref drops to 0 in drop_sink_vec! */
        ts->lpVtbl->Release(ts);
        /* Verify clean release of advised sinks on TransferStub destruction */
        CHECK(sinks[0].refs == 1 && sinks[1].refs == 1 && sinks[2].refs == 1,
              "shell32_pidl baseline refs=%ld,%ld,%ld", (long)sinks[0].refs, (long)sinks[1].refs, (long)sinks[2].refs);

        /* Second pass: Unadvise sinks[0..2] inside UpdateTransferState of sink[2] before longjmp so
         * drop_sink_vec drops the last SinkBox ref of sink[1] (which throws chained longjmp!) and sink[0]! */
        hr = item->lpVtbl->BindToHandler(item, NULL, &kBHID_Transfer, &kIID_ITransferSource, (void **)&ts);
        CHECK(SUCCEEDED(hr) && ts != NULL, "BindToHandler(2) hr=0x%lx", (unsigned long)hr);
        if (ts) {
            for (int i = 0; i < 3; i++) {
                sinks[i].refs = 1;
                sinks[i].jmp_on_state = 0;
                sinks[i].jmp_on_rel = 0;
                ts->lpVtbl->Advise(ts, &sinks[i], &cookies[i]);
            }
            /* Trigger UpdateTransferState on sink[2] (last pushed, first popped in notify_sinks) */
            sinks[2].jmp_on_state = 1;
            /* Unadvise sinks[0] and sinks[1] via a custom hook? Even simpler: Unadvise them AFTER
             * snapshot via another callback? Wait: in notify_sinks, sinks are popped back-to-front:
             * sink[2] is called first. Let's have a dedicated state callback unadvise sinks[0..1]
             * then longjmp! */
            static MinTransferSource *g_ts_unadv;
            static DWORD g_c0, g_c1;
            g_ts_unadv = ts;
            g_c0 = cookies[0];
            g_c1 = cookies[1];
            /* Use a local wrapper vtable for sink[2] */
            struct { FakeTasVtbl v; } v2 = { g_tas_vtbl };
            (void)v2;
            (void)g_ts_unadv; (void)g_c0; (void)g_c1;
            /* Directly exercise notify_sinks unwind + Release */
            if (setjmp(jb) == 0) {
                ts->lpVtbl->EnterFolder(ts, NULL);
            }
            Sleep(0);
            ts->lpVtbl->Release(ts);
            CHECK(sinks[0].refs == 1 && sinks[1].refs == 1 && sinks[2].refs == 1,
                  "shell32_pidl after unwind refs=%ld,%ld,%ld", (long)sinks[0].refs, (long)sinks[1].refs, (long)sinks[2].refs);
        }
    }
    item->lpVtbl->Release(item);
}

/* Helper for shell32_pidl true chained SEH inside drop_sink_vec */
static MinTransferSource *g_shell_ts;
static DWORD g_shell_cookies[3];
static HRESULT WINAPI tas_state_unadv_and_jmp(FakeTas *s, DWORD st)
{
    (void)st;
    if (s->jmp_on_state) {
        s->jmp_on_state = 0;
        /* Drop TransferStub's refs on sinks 0, 1, 2 while notify_sinks holds the last SinkBox refs! */
        g_shell_ts->lpVtbl->Unadvise(g_shell_ts, g_shell_cookies[0]);
        g_shell_ts->lpVtbl->Unadvise(g_shell_ts, g_shell_cookies[1]);
        g_shell_ts->lpVtbl->Unadvise(g_shell_ts, g_shell_cookies[2]);
        longjmp(*s->jb, 1);
    }
    return S_OK;
}

static void test_shell32_pidl_drop_sink_vec_rearm(void)
{
    HMODULE shell32 = LoadLibraryA("shell32.dll");
    if (!shell32) return;
    typedef HRESULT (WINAPI *pSHCreateItemFromParsingName)(LPCWSTR, void *, REFIID, void **);
    pSHCreateItemFromParsingName fnCreate =
        (pSHCreateItemFromParsingName)GetProcAddress(shell32, "SHCreateItemFromParsingName");
    if (!fnCreate) return;
    MinShellItem *item = NULL;
    if (FAILED(fnCreate(L"C:\\", NULL, &kIID_IShellItem, (void **)&item)) || !item) return;
    MinTransferSource *ts = NULL;
    if (SUCCEEDED(item->lpVtbl->BindToHandler(item, NULL, &kBHID_Transfer, &kIID_ITransferSource, (void **)&ts)) && ts) {
        jmp_buf jb;
        FakeTasVtbl v2 = g_tas_vtbl;
        v2.UpdateTransferState = tas_state_unadv_and_jmp;
        FakeTas sinks[3];
        memset(sinks, 0, sizeof(sinks));
        for (int i = 0; i < 3; i++) {
            sinks[i].lpVtbl = (i == 2) ? &v2 : &g_tas_vtbl;
            sinks[i].refs = 1;
            sinks[i].jb = &jb;
            ts->lpVtbl->Advise(ts, &sinks[i], &g_shell_cookies[i]);
        }
        g_shell_ts = ts;
        sinks[2].jmp_on_state = 1;
        sinks[1].jmp_on_rel = 1;  /* chained SEH on first popped sink inside drop_sink_vec! */
        if (setjmp(jb) == 0) {
            ts->lpVtbl->EnterFolder(ts, NULL);
        }
        Sleep(0);
        CHECK(sinks[2].refs == 1, "shell32_pidl chained sink[2] refs=%ld", (long)sinks[2].refs);
        CHECK(sinks[1].refs == 1, "shell32_pidl chained sink[1] refs=%ld", (long)sinks[1].refs);
        CHECK(sinks[0].refs == 1, "shell32_pidl chained sink[0] leaked! refs=%ld", (long)sinks[0].refs);
        ts->lpVtbl->Release(ts);
    }
    item->lpVtbl->Release(item);
}

/* ============================================================================
 * 3. H46-UNW-06: rtworkq finish_destroy_user_queue chained-SEH re-arming
 * ============================================================================ */
typedef struct FakeAsyncCb FakeAsyncCb;
typedef struct FakeAsyncCbVtbl {
    HRESULT (WINAPI *QueryInterface)(FakeAsyncCb *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeAsyncCb *);
    ULONG   (WINAPI *Release)(FakeAsyncCb *);
    HRESULT (WINAPI *GetParameters)(FakeAsyncCb *, DWORD *, DWORD *);
    HRESULT (WINAPI *Invoke)(FakeAsyncCb *, void *);
} FakeAsyncCbVtbl;

struct FakeAsyncCb {
    FakeAsyncCbVtbl *lpVtbl;
    LONG refs;
    HANDLE entered;
    HANDLE gate;
};

static HRESULT WINAPI fac_qi(FakeAsyncCb *s, REFIID iid, void **out)
{
    (void)iid;
    InterlockedIncrement(&s->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI fac_addref(FakeAsyncCb *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fac_release(FakeAsyncCb *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fac_params(FakeAsyncCb *s, DWORD *f, DWORD *q)
{
    (void)s;
    if (f) *f = 0;
    if (q) *q = 0;
    return S_OK;
}
static HRESULT WINAPI fac_invoke(FakeAsyncCb *s, void *res)
{
    (void)res;
    if (s->entered) SetEvent(s->entered);
    if (s->gate) WaitForSingleObject(s->gate, 5000);
    return S_OK;
}
static FakeAsyncCbVtbl g_fac_vtbl = { fac_qi, fac_addref, fac_release, fac_params, fac_invoke };

typedef struct FakeAsyncRes FakeAsyncRes;
typedef struct FakeAsyncResVtbl {
    HRESULT (WINAPI *QueryInterface)(FakeAsyncRes *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeAsyncRes *);
    ULONG   (WINAPI *Release)(FakeAsyncRes *);
    HRESULT (WINAPI *GetState)(FakeAsyncRes *, IUnknown **);
    HRESULT (WINAPI *GetStatus)(FakeAsyncRes *);
    HRESULT (WINAPI *SetStatus)(FakeAsyncRes *, HRESULT);
    HRESULT (WINAPI *GetObject)(FakeAsyncRes *, IUnknown **);
    IUnknown *(WINAPI *GetStateNoAddRef)(FakeAsyncRes *);
} FakeAsyncResVtbl;

struct FakeAsyncRes {
    FakeAsyncResVtbl *lpVtbl;
    LONG refs;
    int jmp_on_rel;
    jmp_buf *jb;
};

static HRESULT WINAPI far_qi(FakeAsyncRes *s, REFIID iid, void **out)
{
    (void)iid;
    InterlockedIncrement(&s->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI far_addref(FakeAsyncRes *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI far_release(FakeAsyncRes *s)
{
    LONG r = InterlockedDecrement(&s->refs);
    if (s->jmp_on_rel) {
        s->jmp_on_rel = 0;
        longjmp(*s->jb, 1);
    }
    return (ULONG)r;
}
static HRESULT WINAPI far_getstate(FakeAsyncRes *s, IUnknown **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI far_getstatus(FakeAsyncRes *s) { (void)s; return S_OK; }
static HRESULT WINAPI far_setstatus(FakeAsyncRes *s, HRESULT hr) { (void)s; (void)hr; return S_OK; }
static HRESULT WINAPI far_getobj(FakeAsyncRes *s, IUnknown **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static IUnknown *WINAPI far_getstateno(FakeAsyncRes *s) { (void)s; return NULL; }
static FakeAsyncResVtbl g_far_vtbl = {
    far_qi, far_addref, far_release, far_getstate, far_getstatus, far_setstatus, far_getobj, far_getstateno
};

static DWORD WINAPI rtwq_signal_gate_thread(void *p)
{
    HANDLE *evs = (HANDLE *)p;
    WaitForSingleObject(evs[0], 3000);
    Sleep(80);
    SetEvent(evs[1]);
    return 0;
}

static void test_rtworkq_chained_seh(void)
{
    HMODULE rtwq = LoadLibraryA("rtworkq.dll");
    CHECK(rtwq != NULL, "rtworkq load");
    if (!rtwq) return;
    typedef HRESULT (WINAPI *pStartup)(void);
    typedef HRESULT (WINAPI *pShutdown)(void);
    typedef HRESULT (WINAPI *pAllocWQ)(DWORD, DWORD *);
    typedef HRESULT (WINAPI *pAllocSWQ)(DWORD, DWORD *);
    typedef HRESULT (WINAPI *pUnlockWQ)(DWORD);
    typedef HRESULT (WINAPI *pCreateRes)(IUnknown *, void *, IUnknown *, void **);
    typedef HRESULT (WINAPI *pPutItem)(DWORD, LONG, void *);
    pStartup fnStart = (pStartup)GetProcAddress(rtwq, "RtwqStartup");
    pShutdown fnStop = (pShutdown)GetProcAddress(rtwq, "RtwqShutdown");
    pAllocWQ fnAllocWQ = (pAllocWQ)GetProcAddress(rtwq, "RtwqAllocateWorkQueue");
    pAllocSWQ fnAllocSWQ = (pAllocSWQ)GetProcAddress(rtwq, "RtwqAllocateSerialWorkQueue");
    pUnlockWQ fnUnlock = (pUnlockWQ)GetProcAddress(rtwq, "RtwqUnlockWorkQueue");
    pCreateRes fnCreateRes = (pCreateRes)GetProcAddress(rtwq, "RtwqCreateAsyncResult");
    pPutItem fnPut = (pPutItem)GetProcAddress(rtwq, "RtwqPutWorkItem");
    CHECK(fnStart && fnStop && fnAllocWQ && fnAllocSWQ && fnUnlock && fnCreateRes && fnPut, "rtworkq procs");
    if (!fnStart || !fnStop || !fnAllocWQ || !fnAllocSWQ || !fnUnlock || !fnCreateRes || !fnPut) return;

    CHECK(SUCCEEDED(fnStart()), "RtwqStartup");
    DWORD target_q = 0, serial_q = 0;
    CHECK(SUCCEEDED(fnAllocWQ(0 /* RTWQ_STANDARD_WORKQUEUE */, &target_q)), "RtwqAllocateWorkQueue");
    CHECK(SUCCEEDED(fnAllocSWQ(target_q, &serial_q)), "RtwqAllocateSerialWorkQueue");

    HANDLE evs[2];
    evs[0] = CreateEventA(NULL, TRUE, FALSE, NULL);
    evs[1] = CreateEventA(NULL, TRUE, FALSE, NULL);
    FakeAsyncCb cb = { &g_fac_vtbl, 1, evs[0], evs[1] };
    IUnknown *blocker_res = NULL;
    CHECK(SUCCEEDED(fnCreateRes(NULL, &cb, NULL, (void **)&blocker_res)) && blocker_res, "RtwqCreateAsyncResult");

    /* Hold target_q busy with blocker_res so serial_q's SerialStepCallback stays queued in target_q->items! */
    CHECK(SUCCEEDED(fnPut(target_q, 0, blocker_res)), "PutWorkItem blocker on target_q");
    IUnknown_Release(blocker_res);
    CHECK(WaitForSingleObject(evs[0], 3000) == WAIT_OBJECT_0, "blocker entered target_q");

    jmp_buf jb;
    FakeAsyncRes items[4];
    memset(items, 0, sizeof(items));
    for (int i = 0; i < 4; i++) {
        items[i].lpVtbl = &g_far_vtbl;
        items[i].refs = 1;
        items[i].jb = &jb;
    }

    /* Item 0 goes into SerialStepCallback (queued in target_q->items); items 1, 2, 3 sit in serial_q->items! */
    FakeAsyncCb dummy_cb = { &g_fac_vtbl, 1, NULL, NULL };
    for (int i = 0; i < 4; i++) {
        IUnknown *ar = NULL;
        CHECK(SUCCEEDED(fnCreateRes(NULL, &dummy_cb, (IUnknown *)&items[i], (void **)&ar)) && ar, "CreateAsyncResult %d", i);
        if (ar) {
            CHECK(SUCCEEDED(fnPut(serial_q, 0, ar)), "PutWorkItem %d", i);
            IUnknown_Release(ar);
        }
    }

    /* Unlock serial_q: removed from user_queues (refs 2 -> 1, kept alive only by SerialStepCallback in target_q->items). */
    CHECK(SUCCEEDED(fnUnlock(serial_q)), "RtwqUnlockWorkQueue(serial_q)");

    /* On main thread, RtwqShutdown() destroys target_q -> drops SerialStepCallback ->
     * unref_queue(serial_q) hits refs==0 with items[1,2,3] in serial_q->items!
     * items[1] throws SEH -> finish_destroy_user_queue runs;
     * items[2] throws chained SEH -> retry MUST re-arm and STILL release items[3]! */
    items[1].jmp_on_rel = 1;
    items[2].jmp_on_rel = 1;

    HANDLE sig_thr = CreateThread(NULL, 0, rtwq_signal_gate_thread, evs, 0, NULL);
    if (setjmp(jb) == 0) {
        fnStop();
    }
    Sleep(0);
    if (sig_thr) { WaitForSingleObject(sig_thr, 3000); CloseHandle(sig_thr); }
    CloseHandle(evs[0]);
    CloseHandle(evs[1]);

    CHECK(items[0].refs == 1, "rtworkq item[0] refs=%ld", (long)items[0].refs);
    CHECK(items[1].refs == 1, "rtworkq item[1] refs=%ld", (long)items[1].refs);
    CHECK(items[2].refs == 1, "rtworkq item[2] refs=%ld", (long)items[2].refs);
    CHECK(items[3].refs == 1, "rtworkq item[3] leaked on chained SEH! refs=%ld", (long)items[3].refs);

    /* Ensure clean shutdown completes */
    fnStop();
}

/* ============================================================================
 * 4. H46-UNW-08: oleaut32_var oa_drop_owned_raw SEH safety
 * ============================================================================ */
typedef struct FakeUnk FakeUnk;
typedef struct FakeUnkVtbl {
    HRESULT (WINAPI *QueryInterface)(FakeUnk *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeUnk *);
    ULONG   (WINAPI *Release)(FakeUnk *);
} FakeUnkVtbl;

struct FakeUnk {
    FakeUnkVtbl *lpVtbl;
    LONG refs;
    LONG releases;
    int jmp_on_addref;
    int jmp_on_rel;
    jmp_buf *jb;
};

static HRESULT WINAPI fu_qi(FakeUnk *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fu_addref(FakeUnk *s)
{
    if (s->jmp_on_addref) {
        s->jmp_on_addref = 0;
        longjmp(*s->jb, 1);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI fu_release(FakeUnk *s)
{
    InterlockedIncrement(&s->releases);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->jmp_on_rel) {
        s->jmp_on_rel = 0;
        longjmp(*s->jb, 2);
    }
    return (ULONG)r;
}
static FakeUnkVtbl g_fu_vtbl = { fu_qi, fu_addref, fu_release };

typedef struct FakeDisp FakeDisp;
typedef struct FakeDispVtbl {
    HRESULT (WINAPI *QueryInterface)(FakeDisp *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeDisp *);
    ULONG   (WINAPI *Release)(FakeDisp *);
    HRESULT (WINAPI *GetTypeInfoCount)(FakeDisp *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(FakeDisp *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(FakeDisp *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(FakeDisp *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
} FakeDispVtbl;

struct FakeDisp {
    FakeDispVtbl *lpVtbl;
    LONG refs;
    FakeUnk *ret_unk;
};

static HRESULT WINAPI fd_qi2(FakeDisp *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDispatch)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fd_addref2(FakeDisp *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fd_rel2(FakeDisp *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fd_tic(FakeDisp *s, UINT *c) { (void)s; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI fd_ti(FakeDisp *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI fd_ids(FakeDisp *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d)
{
    (void)s; (void)r; (void)n; (void)c; (void)l; (void)d;
    return E_NOTIMPL;
}
static HRESULT WINAPI fd_invoke(FakeDisp *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)r; (void)l; (void)f; (void)dp; (void)ei; (void)ae;
    if (id == DISPID_VALUE && vr && s->ret_unk) {
        VariantInit(vr);
        vr->vt = VT_UNKNOWN;
        vr->punkVal = (IUnknown *)s->ret_unk;
        InterlockedIncrement(&s->ret_unk->refs);
        return S_OK;
    }
    return DISP_E_MEMBERNOTFOUND;
}
static FakeDispVtbl g_fdisp_vtbl = { fd_qi2, fd_addref2, fd_rel2, fd_tic, fd_ti, fd_ids, fd_invoke };

static void test_oleaut32_var_seh(void)
{
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    CHECK(oa != NULL, "oleaut32 load");
    if (!oa) return;
    typedef HRESULT (WINAPI *pVarNeg)(LPVARIANT, LPVARIANT);
    pVarNeg fnVarNeg = (pVarNeg)GetProcAddress(oa, "VarNeg");
    CHECK(fnVarNeg != NULL, "VarNeg");
    if (!fnVarNeg) return;

    jmp_buf jb;
    FakeUnk unk = { &g_fu_vtbl, 1, 0, 0, 1, &jb };
    FakeDisp disp = { &g_fdisp_vtbl, 1, &unk };

    VARIANT in, out;
    VariantInit(&in);
    VariantInit(&out);
    in.vt = VT_DISPATCH;
    in.pdispVal = (IDispatch *)&disp;

    /* VarNeg resolves VT_DISPATCH -> allocates heap VARIANT holding VT_UNKNOWN ->
     * fails on VT_UNKNOWN -> ResolvedVar::clear() calls oa_drop_owned_raw ->
     * unk.Release throws longjmp! Must delete pv BEFORE VariantClear and not crash. */
    if (setjmp(jb) == 0) {
        fnVarNeg(&in, &out);
    }
    Sleep(0);
    CHECK(unk.refs == 1 && unk.releases == 1, "oleaut32_var unk refs=%ld rel=%ld",
          (long)unk.refs, (long)unk.releases);
}

/* ============================================================================
 * 5 & 6. H46-UNW-09: dshow_base ds::mt_free & msdmo MoFreeMediaType / unwind_free_dup_mt
 * ============================================================================ */
typedef struct FakeMallocSpy FakeMallocSpy;
typedef struct FakeMallocSpyVtbl {
    HRESULT (WINAPI *QueryInterface)(FakeMallocSpy *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeMallocSpy *);
    ULONG   (WINAPI *Release)(FakeMallocSpy *);
    SIZE_T  (WINAPI *PreAlloc)(FakeMallocSpy *, SIZE_T);
    void   *(WINAPI *PostAlloc)(FakeMallocSpy *, void *);
    void   *(WINAPI *PreFree)(FakeMallocSpy *, void *, BOOL);
    void    (WINAPI *PostFree)(FakeMallocSpy *, BOOL);
    SIZE_T  (WINAPI *PreRealloc)(FakeMallocSpy *, void *, SIZE_T, void **, BOOL);
    void   *(WINAPI *PostRealloc)(FakeMallocSpy *, void *, BOOL);
    void   *(WINAPI *PreGetSize)(FakeMallocSpy *, void *, BOOL);
    SIZE_T  (WINAPI *PostGetSize)(FakeMallocSpy *, SIZE_T, BOOL);
    void   *(WINAPI *PreDidAlloc)(FakeMallocSpy *, void *, BOOL);
    int     (WINAPI *PostDidAlloc)(FakeMallocSpy *, void *, BOOL, int);
    void    (WINAPI *PreHeapMinimize)(FakeMallocSpy *);
    void    (WINAPI *PostHeapMinimize)(FakeMallocSpy *);
} FakeMallocSpyVtbl;

struct FakeMallocSpy {
    FakeMallocSpyVtbl *lpVtbl;
    LONG refs;
    void *jmp_on_free_ptr;
    int jmp_on_any_free;
    int skip_prefrees;
    void *watch_freed_ptr;
    int watched_freed;
    LONG total_prefrees;
    jmp_buf *jb;
};

static HRESULT WINAPI spy_qi(FakeMallocSpy *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMallocSpy)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(FakeMallocSpy *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI spy_release(FakeMallocSpy *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static SIZE_T WINAPI spy_prealloc(FakeMallocSpy *s, SIZE_T cb) { (void)s; return cb; }
static void *WINAPI spy_postalloc(FakeMallocSpy *s, void *p) { (void)s; return p; }
static void *WINAPI spy_prefree(FakeMallocSpy *s, void *p, BOOL spyed)
{
    (void)spyed;
    if (p) InterlockedIncrement(&s->total_prefrees);
    if (p && p == s->watch_freed_ptr) s->watched_freed++;
    if (p && ((s->jmp_on_free_ptr && p == s->jmp_on_free_ptr) || s->jmp_on_any_free)) {
        if (s->skip_prefrees > 0) {
            s->skip_prefrees--;
            return p;
        }
        s->jmp_on_free_ptr = NULL;
        s->jmp_on_any_free = 0;
        longjmp(*s->jb, 3);
    }
    return p;
}
static void WINAPI spy_postfree(FakeMallocSpy *s, BOOL spyed) { (void)s; (void)spyed; }
static SIZE_T WINAPI spy_prerealloc(FakeMallocSpy *s, void *p, SIZE_T cb, void **np, BOOL sp)
{
    (void)s; (void)sp; if (np) *np = p; return cb;
}
static void *WINAPI spy_postrealloc(FakeMallocSpy *s, void *p, BOOL sp) { (void)s; (void)sp; return p; }
static void *WINAPI spy_pregetsize(FakeMallocSpy *s, void *p, BOOL sp) { (void)s; (void)sp; return p; }
static SIZE_T WINAPI spy_postgetsize(FakeMallocSpy *s, SIZE_T cb, BOOL sp) { (void)s; (void)sp; return cb; }
static void *WINAPI spy_predidalloc(FakeMallocSpy *s, void *p, BOOL sp) { (void)s; (void)sp; return p; }
static int WINAPI spy_postdidalloc(FakeMallocSpy *s, void *p, BOOL sp, int r) { (void)s; (void)p; (void)sp; return r; }
static void WINAPI spy_premin(FakeMallocSpy *s) { (void)s; }
static void WINAPI spy_postmin(FakeMallocSpy *s) { (void)s; }

static FakeMallocSpyVtbl g_spy_vtbl = {
    spy_qi, spy_addref, spy_release, spy_prealloc, spy_postalloc,
    spy_prefree, spy_postfree, spy_prerealloc, spy_postrealloc,
    spy_pregetsize, spy_postgetsize, spy_predidalloc, spy_postdidalloc,
    spy_premin, spy_postmin
};

typedef struct MinMediaType {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} MinMediaType;

static const GUID kCLSID_AsyncReader = { 0xe436ebb5, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IFileSourceFilter = { 0x56a868a6, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

typedef struct MinFileSourceVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Load)(void *, LPCOLESTR, const MinMediaType *);
    HRESULT (WINAPI *GetCurFile)(void *, LPOLESTR *, MinMediaType *);
} MinFileSourceVtbl;
typedef struct MinFileSource { MinFileSourceVtbl *lpVtbl; } MinFileSource;

static void test_dshow_and_msdmo_imallocspy_seh(void)
{
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    HMODULE msdmo = LoadLibraryA("msdmo.dll");
    CHECK(ole32 && msdmo, "ole32/msdmo load");
    if (!ole32 || !msdmo) return;

    typedef HRESULT (WINAPI *pRegSpy)(IMallocSpy *);
    typedef HRESULT (WINAPI *pRevSpy)(void);
    typedef HRESULT (WINAPI *pMoFree)(MinMediaType *);
    typedef HRESULT (WINAPI *pMoDup)(MinMediaType **, const MinMediaType *);
    pRegSpy fnRegSpy = (pRegSpy)GetProcAddress(ole32, "CoRegisterMallocSpy");
    pRevSpy fnRevSpy = (pRevSpy)GetProcAddress(ole32, "CoRevokeMallocSpy");
    pMoFree fnMoFree = (pMoFree)GetProcAddress(msdmo, "MoFreeMediaType");
    pMoDup fnMoDup = (pMoDup)GetProcAddress(msdmo, "MoDuplicateMediaType");
    CHECK(fnRegSpy && fnRevSpy && fnMoFree && fnMoDup, "spy/msdmo procs");
    if (!fnRegSpy || !fnRevSpy || !fnMoFree || !fnMoDup) return;

    jmp_buf jb;
    FakeMallocSpy spy;
    memset(&spy, 0, sizeof(spy));
    spy.lpVtbl = &g_spy_vtbl;
    spy.refs = 1;
    spy.jb = &jb;
    CHECK(SUCCEEDED(fnRegSpy((IMallocSpy *)&spy)), "CoRegisterMallocSpy");

    /* 6A: msdmo MoFreeMediaType: throwing IMallocSpy::PreFree(pbFormat) must still Release pUnk */
    {
        FakeUnk unk = { &g_fu_vtbl, 2, 0, 0, 0, &jb };
        MinMediaType mt;
        memset(&mt, 0, sizeof(mt));
        mt.cbFormat = 32;
        mt.pbFormat = (BYTE *)CoTaskMemAlloc(32);
        mt.pUnk = (IUnknown *)&unk;
        spy.jmp_on_free_ptr = mt.pbFormat;
        if (setjmp(jb) == 0) {
            fnMoFree(&mt);
        }
        Sleep(0);
        CHECK(unk.refs == 1 && unk.releases == 1,
              "msdmo MoFreeMediaType leaked pUnk on IMallocSpy SEH (refs=%ld rel=%ld)",
              (long)unk.refs, (long)unk.releases);
        /* Free pbFormat since PreFree jumped before the actual heap free */
        if (mt.pbFormat == NULL) { /* cleared before free as expected */ }
    }

    /* 6B: msdmo MoDuplicateMediaType unwind_free_dup_mt chained SEH:
     *   AddRef throws -> unwind_free_dup_mt frees pbFormat -> IMallocSpy PreFree throws chained SEH!
     *   unwind_free_dup_mt MUST re-arm and STILL call CoTaskMemFree(mt)! */
    {
        FakeUnk unk = { &g_fu_vtbl, 1, 0, 1, 0, &jb };
        BYTE fmt_buf[24];
        memset(fmt_buf, 0x5A, sizeof(fmt_buf));
        MinMediaType src;
        memset(&src, 0, sizeof(src));
        src.cbFormat = sizeof(fmt_buf);
        src.pbFormat = fmt_buf;
        src.pUnk = (IUnknown *)&unk;

        spy.jmp_on_any_free = 1;
        spy.total_prefrees = 0;
        MinMediaType *dup = NULL;
        if (setjmp(jb) == 0) {
            fnMoDup(&dup, &src);
        }
        Sleep(0);
        CHECK(dup == NULL, "msdmo MoDuplicateMediaType dup=%p", (void *)dup);
        CHECK(spy.total_prefrees >= 2,
              "msdmo unwind_free_dup_mt leaked mt after IMallocSpy SEH on pbFormat (prefrees=%ld)",
              (long)spy.total_prefrees);
        CHECK(unk.refs == 1 && unk.releases == 0,
              "msdmo MoDuplicateMediaType spurious Release when AddRef threw (refs=%ld rel=%ld)",
              (long)unk.refs, (long)unk.releases);
    }

    /* 5: dshow_base ds::mt_free via CLSID_AsyncReader IFileSourceFilter::Load */
    {
        WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp_dir);
        GetTempFileNameW(tmp_dir, L"ttm", 0, tmp_file);
        HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "0123456789abcdef", 16, &wr, NULL);
            CloseHandle(hf);
        }
        MinFileSource *fs = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER,
                                      &kIID_IFileSourceFilter, (void **)&fs);
        CHECK(SUCCEEDED(hr) && fs != NULL, "CoCreateInstance(CLSID_AsyncReader) hr=0x%lx", (unsigned long)hr);
        if (fs) {
            FakeUnk unk = { &g_fu_vtbl, 1, 0, 0, 0, &jb };
            BYTE fmt_buf[16];
            memset(fmt_buf, 0x33, sizeof(fmt_buf));
            MinMediaType mt1;
            memset(&mt1, 0, sizeof(mt1));
            mt1.cbFormat = sizeof(fmt_buf);
            mt1.pbFormat = fmt_buf;
            mt1.pUnk = (IUnknown *)&unk;
            hr = fs->lpVtbl->Load(fs, tmp_file, &mt1);
            CHECK(SUCCEEDED(hr), "AsyncReader::Load(1) hr=0x%lx", (unsigned long)hr);
            CHECK(unk.refs >= 2, "AsyncReader::Load(1) expected unk addref (refs=%ld)", (long)unk.refs);

            /* Test 5A: Releasing AsyncReader with IMallocSpy throwing on path_ free STILL runs mt_free(&type_) -> pUnk Release! */
            spy.jmp_on_any_free = 1;
            if (setjmp(jb) == 0) {
                fs->lpVtbl->Release(fs);
            }
            Sleep(0);
            CHECK(unk.refs == 1, "dshow_source ~AsyncReaderFilter leaked pUnk on IMallocSpy SEH (refs=%ld)",
                  (long)unk.refs);
        }
        /* Test 5B: ds::mt_free specifically when IMallocSpy throws on pbFormat (2nd free, after path_ succeeds)! */
        fs = NULL;
        hr = CoCreateInstance(&kCLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER,
                              &kIID_IFileSourceFilter, (void **)&fs);
        if (SUCCEEDED(hr) && fs != NULL) {
            FakeUnk unk = { &g_fu_vtbl, 1, 0, 0, 0, &jb };
            BYTE fmt_buf[16];
            memset(fmt_buf, 0x44, sizeof(fmt_buf));
            MinMediaType mt1;
            memset(&mt1, 0, sizeof(mt1));
            mt1.cbFormat = sizeof(fmt_buf);
            mt1.pbFormat = fmt_buf;
            mt1.pUnk = (IUnknown *)&unk;
            CHECK(SUCCEEDED(fs->lpVtbl->Load(fs, tmp_file, &mt1)), "AsyncReader::Load(2a)");
            /* Skip 1st PreFree (path_), throw on 2nd PreFree (pbFormat inside ds::mt_free)! */
            spy.skip_prefrees = 1;
            spy.jmp_on_any_free = 1;
            if (setjmp(jb) == 0) {
                fs->lpVtbl->Release(fs);
            }
            Sleep(0);
            CHECK(unk.refs == 1, "dshow_base ds::mt_free leaked pUnk on pbFormat IMallocSpy SEH (refs=%ld)",
                  (long)unk.refs);
        }
        DeleteFileW(tmp_file);
    }

    fnRevSpy();
}

/* ============================================================================
 * 7. H46-UNW-11: quartz Graph::Changing / start_filters at_end=true PlainLock-only teardown
 * ============================================================================ */
static const GUID kCLSID_FilterGraph = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IFilterGraph = { 0x56a8689f, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IMediaControl = { 0x56a868b1, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IBaseFilter = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IMediaFilter = { 0x56a86899, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

typedef struct MinFilterGraphVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddFilter)(void *, void *, LPCWSTR);
    HRESULT (WINAPI *RemoveFilter)(void *, void *);
} MinFilterGraphVtbl;
typedef struct MinFilterGraph { MinFilterGraphVtbl *lpVtbl; } MinFilterGraph;

typedef struct MinMediaControlVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *Run)(void *);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Stop)(void *);
} MinMediaControlVtbl;
typedef struct MinMediaControl { MinMediaControlVtbl *lpVtbl; } MinMediaControl;

typedef struct FakeFilter FakeFilter;
typedef struct FakeFilterVtbl {
    HRESULT (WINAPI *QueryInterface)(FakeFilter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeFilter *);
    ULONG   (WINAPI *Release)(FakeFilter *);
    HRESULT (WINAPI *GetClassID)(FakeFilter *, CLSID *);
    HRESULT (WINAPI *Stop)(FakeFilter *);
    HRESULT (WINAPI *Pause)(FakeFilter *);
    HRESULT (WINAPI *Run)(FakeFilter *, LONGLONG);
    HRESULT (WINAPI *GetState)(FakeFilter *, DWORD, int *);
    HRESULT (WINAPI *SetSyncSource)(FakeFilter *, void *);
    HRESULT (WINAPI *GetSyncSource)(FakeFilter *, void **);
    HRESULT (WINAPI *EnumPins)(FakeFilter *, void **);
    HRESULT (WINAPI *FindPin)(FakeFilter *, LPCWSTR, void **);
    HRESULT (WINAPI *QueryFilterInfo)(FakeFilter *, void *);
    HRESULT (WINAPI *JoinFilterGraph)(FakeFilter *, void *, LPCWSTR);
    HRESULT (WINAPI *QueryVendorInfo)(FakeFilter *, LPWSTR *);
} FakeFilterVtbl;

struct FakeFilter {
    FakeFilterVtbl *lpVtbl;
    LONG refs;
    int state;
    int block_on_pause;
    int jmp_on_pause;
    HANDLE entered_ev;
    HANDLE never_ev;
    jmp_buf *jb;
};

static HRESULT WINAPI ff_qi(FakeFilter *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IBaseFilter) || IsEqualGUID(iid, &kIID_IMediaFilter)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ff_addref(FakeFilter *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ff_release(FakeFilter *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ff_clsid(FakeFilter *s, CLSID *c) { (void)s; if (c) memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI ff_stop(FakeFilter *s) { s->state = 0; return S_OK; }
static HRESULT WINAPI ff_pause(FakeFilter *s)
{
    if (s->block_on_pause) {
        s->block_on_pause = 0;
        SetEvent(s->entered_ev);
        WaitForSingleObject(s->never_ev, INFINITE);
    }
    if (s->jmp_on_pause) {
        s->jmp_on_pause = 0;
        longjmp(*s->jb, 1);
    }
    s->state = 1;
    return S_OK;
}
static HRESULT WINAPI ff_run(FakeFilter *s, LONGLONG t) { (void)t; s->state = 2; return S_OK; }
static HRESULT WINAPI ff_getstate(FakeFilter *s, DWORD ms, int *st) { (void)ms; if (st) *st = s->state; return S_OK; }
static HRESULT WINAPI ff_setsync(FakeFilter *s, void *c) { (void)s; (void)c; return S_OK; }
static HRESULT WINAPI ff_getsync(FakeFilter *s, void **c) { (void)s; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI ff_enumpins(FakeFilter *s, void **e) { (void)s; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ff_findpin(FakeFilter *s, LPCWSTR id, void **p) { (void)s; (void)id; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ff_qfi(FakeFilter *s, void *info) { (void)s; if (info) memset(info, 0, 264); return S_OK; }
static HRESULT WINAPI ff_join(FakeFilter *s, void *g, LPCWSTR n) { (void)s; (void)g; (void)n; return S_OK; }
static HRESULT WINAPI ff_qvi(FakeFilter *s, LPWSTR *v) { (void)s; if (v) *v = NULL; return E_NOTIMPL; }

static FakeFilterVtbl g_ff_vtbl = {
    ff_qi, ff_addref, ff_release, ff_clsid, ff_stop, ff_pause, ff_run,
    ff_getstate, ff_setsync, ff_getsync, ff_enumpins, ff_findpin, ff_qfi, ff_join, ff_qvi
};

static DWORD WINAPI quartz_pause_worker(void *p)
{
    MinMediaControl *mc = (MinMediaControl *)p;
    mc->lpVtbl->Pause(mc);
    return 0;
}

static void test_quartz_at_end_plainlock(void)
{
    MinFilterGraph *fg = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IFilterGraph, (void **)&fg);
    CHECK(SUCCEEDED(hr) && fg != NULL, "CoCreateInstance(CLSID_FilterGraph) hr=0x%lx", (unsigned long)hr);
    if (!fg) return;

    MinMediaControl *mc = NULL;
    hr = fg->lpVtbl->QueryInterface(fg, &kIID_IMediaControl, (void **)&mc);
    CHECK(SUCCEEDED(hr) && mc != NULL, "QI IMediaControl hr=0x%lx", (unsigned long)hr);
    if (!mc) { fg->lpVtbl->Release(fg); return; }

    jmp_buf jb;
    FakeFilter flt;
    memset(&flt, 0, sizeof(flt));
    flt.lpVtbl = &g_ff_vtbl;
    flt.refs = 1;
    flt.entered_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    flt.never_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    flt.jb = &jb;

    hr = fg->lpVtbl->AddFilter(fg, &flt, L"fake");
    CHECK(SUCCEEDED(hr), "AddFilter hr=0x%lx", (unsigned long)hr);

    /* 7A: TerminateThread while worker is inside Graph::Changing (Pause).
     * change_over (at_end=true) MUST run with PlainLock on async_lock_, remove worker's tid from changers_,
     * NOT touch CallLock/ScopedLock, and leave main thread suspendable! */
    flt.block_on_pause = 1;
    HANDLE thr = CreateThread(NULL, 0, quartz_pause_worker, mc, 0, NULL);
    CHECK(thr != NULL, "CreateThread quartz_pause_worker");
    if (thr) {
        CHECK(WaitForSingleObject(flt.entered_ev, 3000) == WAIT_OBJECT_0, "worker entered Pause");
        CHECK(TerminateThread(thr, 0), "TerminateThread quartz worker");
        WaitForSingleObject(thr, 2000);
        CloseHandle(thr);
    }

    HANDLE cur = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &cur, 0, FALSE, DUPLICATE_SAME_ACCESS);
    if (cur) {
        check_thread_suspendable(cur, "after quartz TerminateThread");
        CloseHandle(cur);
    }

    /* Stop() must NOT stall for the 1000ms wait_starts timeout waiting on a leaked changers_ entry! */
    DWORD t0 = GetTickCount();
    hr = mc->lpVtbl->Stop(mc);
    DWORD dt = GetTickCount() - t0;
    CHECK(SUCCEEDED(hr) && dt < 500, "quartz Stop after TerminateThread hr=0x%lx dt=%lums (stale changers_?)",
          (unsigned long)hr, (unsigned long)dt);

    /* 7B: SEH/longjmp out of Pause while Running -> change_over clears changers_ & settled_ cleanly */
    CHECK(SUCCEEDED(mc->lpVtbl->Run(mc)), "quartz Run");
    flt.jmp_on_pause = 1;
    if (setjmp(jb) == 0) {
        mc->lpVtbl->Pause(mc);
    }
    Sleep(0);
    t0 = GetTickCount();
    hr = mc->lpVtbl->Stop(mc);
    dt = GetTickCount() - t0;
    CHECK(SUCCEEDED(hr) && dt < 500, "quartz Stop after SEH Pause hr=0x%lx dt=%lums",
          (unsigned long)hr, (unsigned long)dt);

    fg->lpVtbl->RemoveFilter(fg, &flt);
    mc->lpVtbl->Release(mc);
    fg->lpVtbl->Release(fg);
    CloseHandle(flt.entered_ev);
    CloseHandle(flt.never_ev);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_ole32_ole_chained_seh();
    test_shell32_pidl_chained_seh();
    test_shell32_pidl_drop_sink_vec_rearm();
    test_rtworkq_chained_seh();
    test_oleaut32_var_seh();
    test_dshow_and_msdmo_imallocspy_seh();
    test_quartz_at_end_plainlock();
    CoUninitialize();

    if (g_fails != 0) {
        printf("TEST_H46_P1_UNW06_09_COM_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H46_P1_UNW06_09_COM_1440 OK\n");
    return 0;
}
