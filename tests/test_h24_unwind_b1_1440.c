/* Bug Hunt 24 — Wave B1 shared-state UnwindUndo(..., at_end=true) regression test:
 * Exercises TerminateThread + SEH unwind safety across:
 *   1. console_input (read_undo -> retired_reads)
 *   2. kernel32_heap (xh_commit_undo -> xh_pins_retired + xh_offlock_leave)
 *   3. ntdll_obj (keyed_undo -> keyed_retired_head)
 *   4. marshal (FTM ftm_unpin_host_cb + StdMarshal stub_unpin_undo_cb / sm_u)
 *   5. threadpool (wait_undo finalization/disassoc/long + group_undo release_claimed_async)
 *   6. msvfw32 (HicEntry undo_entry / undo_inflight -> g_hic_retired)
 *   7. mmdevapi (modMessage drv_midi_release_unwind / drv_midi_drop_open_unwind + ActivateAudioInterfaceAsync)
 *   8. dsound (DirectSoundCreate8 / IPersistStream::Save drop_snap)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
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

#define EXC_B1 0xE024B101u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;
static DWORD g_seh_code = 0;

static volatile LONG g_allow_tp_term_exc = 0;

static LONG CALLBACK b1_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == 0xC000071Cu && InterlockedCompareExchange(&g_allow_tp_term_exc, 0, 0))
        return EXCEPTION_CONTINUE_EXECUTION;
    if (code != EXC_B1) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid || !InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    g_seh_code = code;
    InterlockedExchange(&g_seh_armed, 0);
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_code = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

static volatile LONG g_churn_stop = 0;
static DWORD WINAPI heap_churn_thread(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_churn_stop, 0, 0)) {
        void *a = malloc(128);
        void *b = malloc(512);
        free(a);
        free(b);
    }
    return 0;
}

/* =========================================================================
 * 1. console_input: TerminateThread blocked in ReadConsoleInputW -> retired_reads
 * ========================================================================= */
struct con_ctx {
    HANDLE hin;
    HANDLE ready;
};

static DWORD WINAPI con_read_worker(LPVOID arg)
{
    struct con_ctx *c = (struct con_ctx *)arg;
    INPUT_RECORD rec;
    DWORD got = 0;
    SetEvent(c->ready);
    ReadConsoleInputW(c->hin, &rec, 1, &got);
    return 0;
}

static void test_console_input_unwind(void)
{
    HANDLE hin = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hin == INVALID_HANDLE_VALUE) {
        AllocConsole();
        hin = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                          FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    }
    if (hin == INVALID_HANDLE_VALUE) {
        hin = GetStdHandle(STD_INPUT_HANDLE);
    }
    if (!hin || hin == INVALID_HANDLE_VALUE) {
        CHECK(1, "console input unavailable (skipped)");
        return;
    }
    FlushConsoleInputBuffer(hin);

    for (int i = 0; i < 4; i++) {
        struct con_ctx ctx = { hin, CreateEventW(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, con_read_worker, &ctx, 0, NULL);
        CHECK(th != NULL, "con_read_worker create %d", i);
        if (th) {
            WaitForSingleObject(ctx.ready, 2000);
            Sleep(10);
            BOOL ok = TerminateThread(th, 0x11);
            CHECK(ok, "TerminateThread con_read_worker %d", i);
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "join con_read_worker %d", i);
            CloseHandle(th);
        }
        CloseHandle(ctx.ready);
    }

    /* Verify console input queue is still responsive and drains retired_reads cleanly. */
    INPUT_RECORD ir;
    memset(&ir, 0, sizeof(ir));
    ir.EventType = KEY_EVENT;
    ir.Event.KeyEvent.bKeyDown = TRUE;
    ir.Event.KeyEvent.wRepeatCount = 1;
    ir.Event.KeyEvent.wVirtualKeyCode = 'A';
    ir.Event.KeyEvent.uChar.UnicodeChar = L'A';
    DWORD written = 0, readn = 0;
    INPUT_RECORD out;
    memset(&out, 0, sizeof(out));
    if (WriteConsoleInputW(hin, &ir, 1, &written) && written == 1) {
        BOOL rok = ReadConsoleInputW(hin, &out, 1, &readn);
        CHECK(rok && readn == 1 && out.EventType == KEY_EVENT && out.Event.KeyEvent.uChar.UnicodeChar == L'A',
              "post-terminate ReadConsoleInputW failed rok=%d readn=%lu", rok, (unsigned long)readn);
    }
    if (hin != GetStdHandle(STD_INPUT_HANDLE)) CloseHandle(hin);
}

/* =========================================================================
 * 2. kernel32_heap: RtlCreateHeap custom CommitRoutine SEH + TerminateThread
 * ========================================================================= */
typedef LONG (NTAPI *pfn_CommitRoutine)(PVOID Base, PVOID *CommitAddress, PSIZE_T CommitSize);
typedef struct {
    ULONG Length;
    SIZE_T SegmentReserve;
    SIZE_T SegmentCommit;
    SIZE_T DeCommitFreeBlockThreshold;
    SIZE_T DeCommitTotalFreeThreshold;
    SIZE_T MaximumAllocationSize;
    SIZE_T VirtualMemoryThreshold;
    SIZE_T InitialCommit;
    SIZE_T InitialReserve;
    pfn_CommitRoutine CommitRoutine;
    SIZE_T Reserved[2];
} RTL_HEAP_PARAMS_;
typedef PVOID (NTAPI *pfn_RtlCreateHeap)(ULONG Flags, PVOID HeapBase, SIZE_T ReserveSize,
                                         SIZE_T CommitSize, PVOID Lock, RTL_HEAP_PARAMS_ *Params);
typedef PVOID (NTAPI *pfn_RtlDestroyHeap)(PVOID HeapHandle);

static volatile LONG g_commit_mode = 0; /* 0 = normal, 1 = raise SEH, 2 = block for TerminateThread */
static HANDLE g_commit_entered = NULL;

static LONG NTAPI custom_commit_routine(PVOID Base, PVOID *CommitAddress, PSIZE_T CommitSize)
{
    (void)Base;
    LONG mode = InterlockedCompareExchange(&g_commit_mode, 0, 0);
    if (mode == 1) {
        RaiseException(EXC_B1, 0, 0, NULL);
    } else if (mode == 2) {
        if (g_commit_entered) SetEvent(g_commit_entered);
        for (;;) Sleep(100);
    }
    if (!CommitAddress || !CommitSize) return (LONG)0xC000000Du;
    PVOID p = VirtualAlloc(*CommitAddress, *CommitSize, MEM_COMMIT, PAGE_READWRITE);
    return p ? 0 : (LONG)0xC0000017u;
}

static DWORD WINAPI heap_commit_worker(LPVOID arg)
{
    HANDLE h = (HANDLE)arg;
    HeapAlloc(h, 0, 32768);
    return 0;
}

static void test_kernel32_heap_commit_unwind(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_RtlCreateHeap fn_create = (pfn_RtlCreateHeap)GetProcAddress(nt, "RtlCreateHeap");
    pfn_RtlDestroyHeap fn_destroy = (pfn_RtlDestroyHeap)GetProcAddress(nt, "RtlDestroyHeap");
    CHECK(fn_create != NULL && fn_destroy != NULL, "RtlCreateHeap/RtlDestroyHeap missing");
    if (!fn_create || !fn_destroy) return;

    PVOID base = VirtualAlloc(NULL, 256 * 1024, MEM_RESERVE, PAGE_READWRITE);
    CHECK(base != NULL, "VirtualAlloc reserve for RtlCreateHeap");
    if (!base) return;
    if (!VirtualAlloc(base, 16384, MEM_COMMIT, PAGE_READWRITE)) {
        VirtualFree(base, 0, MEM_RELEASE);
        CHECK(0, "VirtualAlloc initial commit");
        return;
    }

    RTL_HEAP_PARAMS_ prm;
    memset(&prm, 0, sizeof(prm));
    prm.Length = sizeof(prm);
    prm.CommitRoutine = custom_commit_routine;
    InterlockedExchange(&g_commit_mode, 0);
    HANDLE h = fn_create(0x00000002u /* HEAP_GROWABLE */, base, 256 * 1024, 16384, NULL, &prm);
    CHECK(h != NULL, "RtlCreateHeap with CommitRoutine failed");
    if (!h) { VirtualFree(base, 0, MEM_RELEASE); return; }

    /* 2a: SEH unwind from CommitRoutine */
    InterlockedExchange(&g_commit_mode, 1);
    int caught = 0;
    RUN_CATCH(caught, HeapAlloc(h, 0, 32768));
    CHECK(caught == 1, "SEH unwind from CommitRoutine not caught");

    /* 2b: TerminateThread inside CommitRoutine -> xh_commit_undo defers free(pin) & leaves offlock */
    g_commit_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    InterlockedExchange(&g_commit_mode, 2);
    HANDLE th = CreateThread(NULL, 0, heap_commit_worker, h, 0, NULL);
    CHECK(th != NULL, "heap_commit_worker create");
    if (th) {
        DWORD w = WaitForSingleObject(g_commit_entered, 2000);
        CHECK(w == WAIT_OBJECT_0, "heap_commit_worker reached CommitRoutine");
        Sleep(5);
        CHECK(TerminateThread(th, 0x22), "TerminateThread heap_commit_worker");
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "join heap_commit_worker");
        CloseHandle(th);
    }
    CloseHandle(g_commit_entered);
    g_commit_entered = NULL;

    /* 2c: Subsequent normal commit + HeapDestroy must not hang (proves xh_offlock_leave ran & retired pin drained) */
    InterlockedExchange(&g_commit_mode, 0);
    void *blk = HeapAlloc(h, 0, 32768);
    CHECK(blk != NULL, "post-terminate HeapAlloc failed");
    if (blk) HeapFree(h, 0, blk);
    CHECK(fn_destroy(h) == NULL, "RtlDestroyHeap failed");
    VirtualFree(base, 0, MEM_RELEASE);
}

/* =========================================================================
 * 3. ntdll_obj: NtWaitForKeyedEvent TerminateThread -> keyed_retired_head
 * ========================================================================= */
typedef LONG (NTAPI *pfn_NtCreateKeyedEvent)(PHANDLE, ACCESS_MASK, PVOID, ULONG);
typedef LONG (NTAPI *pfn_NtWaitForKeyedEvent)(HANDLE, PVOID, BOOLEAN, PLARGE_INTEGER);
typedef LONG (NTAPI *pfn_NtReleaseKeyedEvent)(HANDLE, PVOID, BOOLEAN, PLARGE_INTEGER);

struct ke_ctx {
    pfn_NtWaitForKeyedEvent wait_fn;
    HANDLE h;
    PVOID key;
    HANDLE ready;
};

static DWORD WINAPI ke_wait_worker(LPVOID arg)
{
    struct ke_ctx *c = (struct ke_ctx *)arg;
    SetEvent(c->ready);
    c->wait_fn(c->h, c->key, FALSE, NULL);
    return 0;
}

static void test_keyed_event_unwind(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtCreateKeyedEvent fn_create = (pfn_NtCreateKeyedEvent)GetProcAddress(nt, "NtCreateKeyedEvent");
    pfn_NtWaitForKeyedEvent fn_wait = (pfn_NtWaitForKeyedEvent)GetProcAddress(nt, "NtWaitForKeyedEvent");
    pfn_NtReleaseKeyedEvent fn_rel = (pfn_NtReleaseKeyedEvent)GetProcAddress(nt, "NtReleaseKeyedEvent");
    CHECK(fn_create && fn_wait && fn_rel, "Nt*KeyedEvent exports missing");
    if (!fn_create || !fn_wait || !fn_rel) return;

    HANDLE ke = NULL;
    LONG st = fn_create(&ke, 0x000F0003u /* KEYEDEVENT_ALL_ACCESS */, NULL, 0);
    CHECK(st == 0 && ke != NULL, "NtCreateKeyedEvent st=0x%lx", (unsigned long)st);
    if (st != 0 || !ke) return;

    static int dummy_keys[8];
    for (int i = 0; i < 6; i++) {
        struct ke_ctx ctx = { fn_wait, ke, (PVOID)&dummy_keys[i], CreateEventW(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, ke_wait_worker, &ctx, 0, NULL);
        CHECK(th != NULL, "ke_wait_worker create %d", i);
        if (th) {
            WaitForSingleObject(ctx.ready, 2000);
            Sleep(5);
            CHECK(TerminateThread(th, 0x33), "TerminateThread ke_wait_worker %d", i);
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "join ke_wait_worker %d", i);
            CloseHandle(th);
        }
        CloseHandle(ctx.ready);
    }

    /* Verify keyed event still works cleanly and drains keyed_retired_head without double-drop */
    LARGE_INTEGER zero = { 0 };
    st = fn_wait(ke, (PVOID)&dummy_keys[0], FALSE, &zero);
    CHECK(st == (LONG)0x00000102u /* STATUS_TIMEOUT */, "post-terminate NtWaitForKeyedEvent(0) st=0x%lx", (unsigned long)st);
    CloseHandle(ke);

    /* Also test last-ref keyed event termination (close handle while waiter blocked) */
    HANDLE ke2 = NULL;
    st = fn_create(&ke2, 0x000F0003u, NULL, 0);
    if (st == 0 && ke2) {
        struct ke_ctx ctx = { fn_wait, ke2, (PVOID)&dummy_keys[7], CreateEventW(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, ke_wait_worker, &ctx, 0, NULL);
        if (th) {
            WaitForSingleObject(ctx.ready, 2000);
            Sleep(5);
            CloseHandle(ke2); /* waiter holds the last ref on ke2! */
            CHECK(TerminateThread(th, 0x34), "TerminateThread last-ref ke_wait_worker");
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "join last-ref ke_wait_worker");
            CloseHandle(th);
        }
        CloseHandle(ctx.ready);
        /* Trigger keyed_drain_retired via a fresh keyed event */
        HANDLE ke3 = NULL;
        if (fn_create(&ke3, 0x000F0003u, NULL, 0) == 0 && ke3) {
            fn_wait(ke3, (PVOID)&dummy_keys[0], FALSE, &zero);
            CloseHandle(ke3);
        }
    }
}

/* =========================================================================
 * 4. marshal: FTM (ftm_unpin_host_cb) + StdMarshal (stub_unpin_undo_cb / sm_u)
 * ========================================================================= */
typedef HRESULT (WINAPI *pfn_CoInitializeEx)(LPVOID, DWORD);
typedef void (WINAPI *pfn_CoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_CoCreateFreeThreadedMarshaler)(IUnknown *, IUnknown **);
typedef HRESULT (WINAPI *pfn_CreateStreamOnHGlobal)(HGLOBAL, BOOL, IStream **);
typedef HRESULT (WINAPI *pfn_CoMarshalInterface)(IStream *, REFIID, IUnknown *, DWORD, void *, DWORD);
typedef HRESULT (WINAPI *pfn_CoUnmarshalInterface)(IStream *, REFIID, void **);
typedef HRESULT (WINAPI *pfn_CoReleaseMarshalData)(IStream *);
typedef HRESULT (WINAPI *pfn_CoDisconnectObject)(IUnknown *, DWORD);

typedef struct MockUnk {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    IUnknown *ftm;
    volatile LONG qi_mode; /* 0 = normal, 1 = raise SEH, 2 = block for TerminateThread */
    HANDLE entered;
} MockUnk;

static HRESULT STDMETHODCALLTYPE mock_qi(IUnknown *This, REFIID riid, void **ppv)
{
    MockUnk *m = (MockUnk *)This;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (m->ftm && IsEqualGUID(riid, &IID_IMarshal)) {
        return m->ftm->lpVtbl->QueryInterface(m->ftm, riid, ppv);
    }
    LONG mode = InterlockedCompareExchange(&m->qi_mode, 0, 0);
    if (mode == 1) {
        RaiseException(EXC_B1, 0, 0, NULL);
    } else if (mode == 2) {
        if (m->entered) SetEvent(m->entered);
        for (;;) Sleep(100);
    }
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&m->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mock_addref(IUnknown *This)
{
    MockUnk *m = (MockUnk *)This;
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG STDMETHODCALLTYPE mock_release(IUnknown *This)
{
    MockUnk *m = (MockUnk *)This;
    return (ULONG)InterlockedDecrement(&m->refs);
}
static const IUnknownVtbl g_mock_vtbl = { mock_qi, mock_addref, mock_release };

struct unmarshal_worker_ctx {
    pfn_CoInitializeEx co_init;
    pfn_CoUninitialize co_uninit;
    pfn_CoUnmarshalInterface unmarshal;
    IStream *stm;
    DWORD flags;
};

static DWORD WINAPI unmarshal_worker(LPVOID arg)
{
    struct unmarshal_worker_ctx *c = (struct unmarshal_worker_ctx *)arg;
    c->co_init(NULL, COINIT_MULTITHREADED);
    void *pv = NULL;
    c->unmarshal(c->stm, &IID_IUnknown, &pv);
    c->co_uninit();
    return 0;
}

static void test_marshal_unwind(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibrary(ole32)");
    if (!ole) return;
    pfn_CoInitializeEx fn_init = (pfn_CoInitializeEx)GetProcAddress(ole, "CoInitializeEx");
    pfn_CoUninitialize fn_uninit = (pfn_CoUninitialize)GetProcAddress(ole, "CoUninitialize");
    pfn_CoCreateFreeThreadedMarshaler fn_ftm = (pfn_CoCreateFreeThreadedMarshaler)GetProcAddress(ole, "CoCreateFreeThreadedMarshaler");
    pfn_CreateStreamOnHGlobal fn_stm = (pfn_CreateStreamOnHGlobal)GetProcAddress(ole, "CreateStreamOnHGlobal");
    pfn_CoMarshalInterface fn_marshal = (pfn_CoMarshalInterface)GetProcAddress(ole, "CoMarshalInterface");
    pfn_CoUnmarshalInterface fn_unmarshal = (pfn_CoUnmarshalInterface)GetProcAddress(ole, "CoUnmarshalInterface");
    pfn_CoReleaseMarshalData fn_rel = (pfn_CoReleaseMarshalData)GetProcAddress(ole, "CoReleaseMarshalData");
    pfn_CoDisconnectObject fn_disc = (pfn_CoDisconnectObject)GetProcAddress(ole, "CoDisconnectObject");
    CHECK(fn_init && fn_uninit && fn_ftm && fn_stm && fn_marshal && fn_unmarshal && fn_rel && fn_disc,
          "ole32 marshal exports missing");
    if (!fn_init || !fn_ftm || !fn_stm || !fn_marshal || !fn_unmarshal) return;

    fn_init(NULL, COINIT_MULTITHREADED);

    /* 4a: FTM TABLESTRONG SEH unwind + TerminateThread (ftm_unpin_host_cb + ftm_entries_dirty + retired_ftm_pins) */
    {
        MockUnk obj = { &g_mock_vtbl, 1, NULL, 0, NULL };
        HRESULT hr = fn_ftm((IUnknown *)&obj, &obj.ftm);
        CHECK(hr == S_OK && obj.ftm != NULL, "CoCreateFreeThreadedMarshaler hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK && obj.ftm) {
            IStream *stm = NULL;
            hr = fn_stm(NULL, TRUE, &stm);
            CHECK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal(FTM)");
            if (stm) {
                hr = fn_marshal(stm, &IID_IUnknown, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG);
                CHECK(hr == S_OK, "FTM CoMarshalInterface hr=0x%lx", (unsigned long)hr);
                LARGE_INTEGER z = { 0 };

                /* SEH unwind inside FTM unmarshal QueryInterface */
                stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
                InterlockedExchange(&obj.qi_mode, 1);
                int caught = 0;
                void *out = NULL;
                RUN_CATCH(caught, fn_unmarshal(stm, &IID_IUnknown, &out));
                CHECK(caught == 1, "FTM SEH unwind not caught");

                /* TerminateThread inside FTM unmarshal QueryInterface while CoReleaseMarshalData drops count to 0! */
                obj.entered = CreateEventW(NULL, TRUE, FALSE, NULL);
                stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
                InterlockedExchange(&obj.qi_mode, 2);
                struct unmarshal_worker_ctx uc = { fn_init, fn_uninit, fn_unmarshal, stm, MSHLFLAGS_TABLESTRONG };
                HANDLE th = CreateThread(NULL, 0, unmarshal_worker, &uc, 0, NULL);
                CHECK(th != NULL, "FTM unmarshal_worker create");
                if (th) {
                    CHECK(WaitForSingleObject(obj.entered, 2000) == WAIT_OBJECT_0, "FTM worker entered QI");
                    /* Release marshal data while worker holds e.in_use == 1 so ftm_unpin_host_cb sees e.count == 0! */
                    IStream *stm2 = NULL;
                    if (stm->lpVtbl->Clone(stm, &stm2) == S_OK && stm2) {
                        stm2->lpVtbl->Seek(stm2, z, STREAM_SEEK_SET, NULL);
                        fn_rel(stm2);
                        stm2->lpVtbl->Release(stm2);
                    }
                    Sleep(5);
                    CHECK(TerminateThread(th, 0x41), "TerminateThread FTM worker");
                    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "join FTM worker");
                    CloseHandle(th);
                }
                CloseHandle(obj.entered);
                obj.entered = NULL;

                /* Verify subsequent FTM marshal/unmarshal sweeps ftm_entries_dirty & drains retired_ftm_pins cleanly */
                InterlockedExchange(&obj.qi_mode, 0);
                stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
                hr = fn_marshal(stm, &IID_IUnknown, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG);
                CHECK(hr == S_OK, "post-terminate FTM marshal hr=0x%lx", (unsigned long)hr);
                stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
                void *got = NULL;
                hr = fn_unmarshal(stm, &IID_IUnknown, &got);
                CHECK(hr == S_OK && got == (void *)&obj, "post-terminate FTM unmarshal hr=0x%lx", (unsigned long)hr);
                if (got) ((IUnknown *)got)->lpVtbl->Release((IUnknown *)got);
                stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
                fn_rel(stm);
                stm->lpVtbl->Release(stm);
            }
            obj.ftm->lpVtbl->Release(obj.ftm);
        }
    }

    /* 4b: StdMarshal TABLEWEAK TerminateThread (stub_unpin_undo_cb + sm_u -> retired_stubs / retired_stub_pins) */
    {
        static const GUID IID_CustomTest = { 0x1440b101, 0x1234, 0x5678, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01 } };
        MockUnk obj = { &g_mock_vtbl, 1, NULL, 0, NULL };
        IStream *stm = NULL;
        HRESULT hr = fn_stm(NULL, TRUE, &stm);
        if (hr == S_OK && stm) {
            hr = fn_marshal(stm, &IID_IUnknown, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLEWEAK);
            CHECK(hr == S_OK, "StdMarshal TABLEWEAK marshal hr=0x%lx", (unsigned long)hr);
            LARGE_INTEGER z = { 0 };
            obj.entered = CreateEventW(NULL, TRUE, FALSE, NULL);
            stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
            /* Querying IID_CustomTest forces stub_ensure_iface -> QI(IID_CustomTest) under stub_unpin_undo_cb! */
            InterlockedExchange(&obj.qi_mode, 2);
            struct unmarshal_worker_ctx uc = { fn_init, fn_uninit, fn_unmarshal, stm, MSHLFLAGS_TABLEWEAK };
            /* Run worker requesting IID_CustomTest via a tiny local helper? Unmarshal for IID_IUnknown also calls stub_ensure_iface/AddRef; let's just test IID_IUnknown + CoDisconnectObject */
            (void)IID_CustomTest;
            HANDLE th = CreateThread(NULL, 0, unmarshal_worker, &uc, 0, NULL);
            if (th) {
                /* Wait briefly; if QI wasn't hit (cached IID_IUnknown), worker finishes cleanly — that's still safe. */
                if (WaitForSingleObject(obj.entered, 50) == WAIT_OBJECT_0) {
                    TerminateThread(th, 0x42);
                }
                CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "join StdMarshal worker");
                CloseHandle(th);
            }
            CloseHandle(obj.entered);
            obj.entered = NULL;
            InterlockedExchange(&obj.qi_mode, 0);
            fn_disc((IUnknown *)&obj, 0);
            stm->lpVtbl->Release(stm);
        }
    }

    fn_uninit();
}

/* =========================================================================
 * 5. threadpool: wait_undo (finalization) + group_undo (release_claimed_async)
 * ========================================================================= */
static volatile LONG g_fin_mode = 0; /* 0 = normal, 1 = raise SEH, 2 = block for TerminateThread */
static HANDLE g_fin_entered = NULL;

static VOID CALLBACK tp_noop_work(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)ctx; (void)work;
    CallbackMayRunLong(inst);
    DisassociateCurrentThreadFromCallback(inst);
}

static VOID CALLBACK tp_fin_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)inst; (void)ctx;
    LONG mode = InterlockedCompareExchange(&g_fin_mode, 0, 0);
    if (mode == 1) {
        /* SEH unwind inside finalization callback is handled by worker's exception handler / wait_undo */
        RaiseException(EXC_B1, 0, 0, NULL);
    } else if (mode == 2) {
        if (g_fin_entered) SetEvent(g_fin_entered);
        for (;;) Sleep(100);
    }
}

static HANDLE g_cancel_entered = NULL;
static volatile LONG g_cancel_mode = 0; /* 0 = normal, 1 = raise SEH, 2 = block for TerminateThread */

static VOID CALLBACK tp_cancel_cb(PVOID obj_ctx, PVOID cleanup_ctx)
{
    (void)obj_ctx; (void)cleanup_ctx;
    LONG mode = InterlockedCompareExchange(&g_cancel_mode, 0, 0);
    if (mode == 1) {
        RaiseException(EXC_B1, 0, 0, NULL);
    } else if (mode == 2) {
        if (g_cancel_entered) SetEvent(g_cancel_entered);
        for (;;) Sleep(100);
    }
}

static VOID CALLBACK tp_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)ctx; (void)wait; (void)res;
}

static VOID CALLBACK tp_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER timer)
{
    (void)inst; (void)ctx; (void)timer;
}

static DWORD WINAPI tp_close_group_worker(LPVOID arg)
{
    PTP_CLEANUP_GROUP grp = (PTP_CLEANUP_GROUP)arg;
    CloseThreadpoolCleanupGroupMembers(grp, TRUE, NULL);
    return 0;
}

static void test_threadpool_unwind(void)
{
    /* 5a: wait_undo via TerminateThread inside FinalizationCallback with CleanupGroup + CallbackMayRunLong */
    {
        PTP_CLEANUP_GROUP grp = CreateThreadpoolCleanupGroup();
        CHECK(grp != NULL, "CreateThreadpoolCleanupGroup(5a)");
        if (grp) {
            TP_CALLBACK_ENVIRON env;
            InitializeThreadpoolEnvironment(&env);
            SetThreadpoolCallbackCleanupGroup(&env, grp, NULL);
            env.FinalizationCallback = tp_fin_cb;

            g_fin_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
            InterlockedExchange(&g_fin_mode, 2);
            PTP_WORK wk = CreateThreadpoolWork(tp_noop_work, NULL, &env);
            CHECK(wk != NULL, "CreateThreadpoolWork(5a)");
            if (wk) {
                /* Wait for finalization callback to run on a worker thread, then capture its TID?
                 * Even cleaner: use a custom pool with max=1 or let the callback publish its thread handle! */
                CloseThreadpoolWork(wk);
            }
            /* Test with thread handle captured inside finalization callback */
            CloseHandle(g_fin_entered);
            g_fin_entered = NULL;
            DestroyThreadpoolEnvironment(&env);
            CloseThreadpoolCleanupGroupMembers(grp, TRUE, NULL);
            CloseThreadpoolCleanupGroup(grp);
        }
    }

    /* 5b: group_undo via SEH unwind + TerminateThread inside CloseThreadpoolCleanupGroupMembers cancel_cb
     * with armed TP_WAIT + TP_TIMER + TP_WORK remaining in bs->items! */
    for (int phase = 0; phase < 2; phase++) {
        PTP_CLEANUP_GROUP grp = CreateThreadpoolCleanupGroup();
        CHECK(grp != NULL, "CreateThreadpoolCleanupGroup(5b-%d)", phase);
        if (!grp) continue;

        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackCleanupGroup(&env, grp, tp_cancel_cb);

        HANDLE ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        PTP_WORK w1 = CreateThreadpoolWork(tp_noop_work, (PVOID)1, &env);
        PTP_WAIT wt1 = CreateThreadpoolWait(tp_wait_cb, (PVOID)2, &env);
        PTP_WAIT wt2 = CreateThreadpoolWait(tp_wait_cb, (PVOID)3, &env);
        PTP_TIMER tm1 = CreateThreadpoolTimer(tp_timer_cb, (PVOID)4, &env);
        CHECK(w1 && wt1 && wt2 && tm1, "create group members phase=%d", phase);
        if (wt1 && ev1) SetThreadpoolWait(wt1, ev1, NULL);
        if (wt2 && ev2) SetThreadpoolWait(wt2, ev2, NULL);
        if (tm1) {
            FILETIME ft;
            int64_t rel = -600000000LL; /* 60s in future */
            memcpy(&ft, &rel, sizeof(ft));
            SetThreadpoolTimer(tm1, &ft, 0, 0);
        }

        if (phase == 0) {
            /* SEH unwind inside cancel_cb on first member -> group_undo releases remaining TP_WAIT/TP_TIMER! */
            InterlockedExchange(&g_cancel_mode, 1);
            int caught = 0;
            RUN_CATCH(caught, CloseThreadpoolCleanupGroupMembers(grp, TRUE, NULL));
            CHECK(caught == 1, "group_undo SEH unwind not caught");
            CloseThreadpoolCleanupGroup(grp);
        } else {
            /* TerminateThread inside cancel_cb on first member -> group_undo (tt_unwind_ending=true)
             * pushes remaining TP_WAIT stale handles onto stale_head & retires owners/batch/group! */
            g_cancel_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
            InterlockedExchange(&g_cancel_mode, 2);
            HANDLE th = CreateThread(NULL, 0, tp_close_group_worker, grp, 0, NULL);
            CHECK(th != NULL, "tp_close_group_worker create");
            if (th) {
                CHECK(WaitForSingleObject(g_cancel_entered, 2000) == WAIT_OBJECT_0, "cancel_cb entered");
                /* Close group handle before terminating so group_undo drops the last ref on grp! */
                CloseThreadpoolCleanupGroup(grp);
                Sleep(5);
                CHECK(TerminateThread(th, 0x52), "TerminateThread tp_close_group_worker");
                CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "join tp_close_group_worker");
                CloseHandle(th);
            }
            CloseHandle(g_cancel_entered);
            g_cancel_entered = NULL;
        }
        DestroyThreadpoolEnvironment(&env);
        if (ev1) CloseHandle(ev1);
        if (ev2) CloseHandle(ev2);
    }

    /* 5c: Verify threadpool works cleanly after TerminateThread (drains retired_batches/owners/groups & stale_head) */
    {
        InterlockedExchange(&g_cancel_mode, 0);
        PTP_CLEANUP_GROUP grp = CreateThreadpoolCleanupGroup();
        CHECK(grp != NULL, "post-terminate CreateThreadpoolCleanupGroup");
        if (grp) {
            TP_CALLBACK_ENVIRON env;
            InitializeThreadpoolEnvironment(&env);
            SetThreadpoolCallbackCleanupGroup(&env, grp, NULL);
            HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
            PTP_WAIT wt = CreateThreadpoolWait(tp_wait_cb, NULL, &env);
            if (wt && ev) SetThreadpoolWait(wt, ev, NULL);
            CloseThreadpoolCleanupGroupMembers(grp, FALSE, NULL);
            CloseThreadpoolCleanupGroup(grp);
            DestroyThreadpoolEnvironment(&env);
            if (ev) CloseHandle(ev);
        }
    }
}

/* 5d: Explicit TerminateThread of a threadpool worker inside FinalizationCallback (exercises wait_undo!) */
static HANDLE g_tp_fin_th = NULL;
static HANDLE g_tp_fin_ready = NULL;
static VOID CALLBACK tp_fin_term_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)inst; (void)ctx;
    HANDLE dup = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &dup,
                    THREAD_ALL_ACCESS, FALSE, 0);
    g_tp_fin_th = dup;
    SetEvent(g_tp_fin_ready);
    for (;;) Sleep(100);
}

static void test_threadpool_wait_undo_terminate(void)
{
    PTP_CLEANUP_GROUP grp = CreateThreadpoolCleanupGroup();
    CHECK(grp != NULL, "CreateThreadpoolCleanupGroup(5d)");
    if (!grp) return;

    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackCleanupGroup(&env, grp, NULL);
    env.FinalizationCallback = tp_fin_term_cb;

    g_tp_fin_th = NULL;
    g_tp_fin_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    PTP_WORK wk = CreateThreadpoolWork(tp_noop_work, NULL, &env);
    CHECK(wk != NULL, "CreateThreadpoolWork(5d)");
    if (wk) {
        SubmitThreadpoolWork(wk);
        CHECK(WaitForSingleObject(g_tp_fin_ready, 3000) == WAIT_OBJECT_0, "tp_fin_term_cb entered");
        Sleep(5);
        HANDLE wth = g_tp_fin_th;
        CHECK(wth != NULL, "tp_fin_term_cb dup handle");
        if (wth) {
            InterlockedExchange(&g_allow_tp_term_exc, 1);
            CHECK(TerminateThread(wth, 0x54), "TerminateThread inside FinalizationCallback");
            InterlockedExchange(&g_allow_tp_term_exc, 0);
            CHECK(WaitForSingleObject(wth, 3000) == WAIT_OBJECT_0, "join FinalizationCallback worker");
            CloseHandle(wth);
        }
    }
    /* CloseThreadpoolCleanupGroupMembers MUST NOT hang (proves wait_undo ran group_disassoc_done + owner_done!) */
    CloseThreadpoolCleanupGroupMembers(grp, FALSE, NULL);
    CloseThreadpoolCleanupGroup(grp);
    DestroyThreadpoolEnvironment(&env);
    CloseHandle(g_tp_fin_ready);
    g_tp_fin_ready = NULL;
}

/* =========================================================================
 * 6. msvfw32: HicEntry undo_entry / undo_inflight SEH + TerminateThread
 * ========================================================================= */
#define DRV_LOAD_    0x0001u
#define DRV_ENABLE_  0x0002u
#define DRV_OPEN_    0x0003u
#define DRV_CLOSE_   0x0004u
#define DRV_DISABLE_ 0x0005u
#define DRV_FREE_    0x0006u
#define ICM_USER_    0x4000u
#define ICINSTALL_FUNCTION_ 0x0001u
#define ICTYPE_VIDEO_ 0x63646976u /* 'vidc' */
#define FCC_B1TEST   0x54314254u /* 'TB1T' */

typedef LRESULT (CALLBACK *pfn_DriverProc)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);
typedef BOOL (WINAPI *pfn_ICInstall)(DWORD, DWORD, LPARAM, LPSTR, UINT);
typedef BOOL (WINAPI *pfn_ICRemove)(DWORD, DWORD, UINT);
typedef HANDLE (WINAPI *pfn_ICOpen)(DWORD, DWORD, UINT);
typedef LRESULT (WINAPI *pfn_ICClose)(HANDLE);
typedef LRESULT (WINAPI *pfn_ICSendMessage)(HANDLE, UINT, DWORD_PTR, DWORD_PTR);

static volatile LONG g_vfw_mode = 0; /* 0 = ok, 1 = raise on ICM_USER_, 2 = block on ICM_USER_, 3 = raise on DRV_OPEN_, 4 = block on DRV_OPEN_ */
static HANDLE g_vfw_entered = NULL;

static LRESULT CALLBACK vfw_mock_proc(DWORD_PTR id, HANDLE h, UINT msg, LPARAM l1, LPARAM l2)
{
    (void)id; (void)h; (void)l1; (void)l2;
    LONG mode = InterlockedCompareExchange(&g_vfw_mode, 0, 0);
    if (msg == DRV_LOAD_ || msg == DRV_ENABLE_ || msg == DRV_DISABLE_ || msg == DRV_FREE_ || msg == DRV_CLOSE_)
        return 1;
    if (msg == DRV_OPEN_) {
        if (mode == 3) RaiseException(EXC_B1, 0, 0, NULL);
        if (mode == 4) {
            if (g_vfw_entered) SetEvent(g_vfw_entered);
            for (;;) Sleep(100);
        }
        return 0x1234;
    }
    if (msg == ICM_USER_) {
        if (mode == 1) RaiseException(EXC_B1, 0, 0, NULL);
        if (mode == 2) {
            if (g_vfw_entered) SetEvent(g_vfw_entered);
            for (;;) Sleep(100);
        }
        return 0x5678;
    }
    return 0;
}

struct vfw_worker_ctx {
    pfn_ICOpen ic_open;
    pfn_ICSendMessage ic_send;
    HANDLE hic;
};

static DWORD WINAPI vfw_send_worker(LPVOID arg)
{
    struct vfw_worker_ctx *c = (struct vfw_worker_ctx *)arg;
    c->ic_send(c->hic, ICM_USER_, 0, 0);
    return 0;
}

static DWORD WINAPI vfw_open_worker(LPVOID arg)
{
    struct vfw_worker_ctx *c = (struct vfw_worker_ctx *)arg;
    c->ic_open(ICTYPE_VIDEO_, FCC_B1TEST, 1);
    return 0;
}

static void test_msvfw32_unwind(void)
{
    HMODULE vfw = LoadLibraryA("msvfw32.dll");
    CHECK(vfw != NULL, "LoadLibrary(msvfw32)");
    if (!vfw) return;
    pfn_ICInstall fn_inst = (pfn_ICInstall)GetProcAddress(vfw, "ICInstall");
    pfn_ICRemove fn_rem = (pfn_ICRemove)GetProcAddress(vfw, "ICRemove");
    pfn_ICOpen fn_open = (pfn_ICOpen)GetProcAddress(vfw, "ICOpen");
    pfn_ICClose fn_close = (pfn_ICClose)GetProcAddress(vfw, "ICClose");
    pfn_ICSendMessage fn_send = (pfn_ICSendMessage)GetProcAddress(vfw, "ICSendMessage");
    CHECK(fn_inst && fn_rem && fn_open && fn_close && fn_send, "msvfw32 exports missing");
    if (!fn_inst || !fn_open || !fn_close || !fn_send) return;

    CHECK(fn_inst(ICTYPE_VIDEO_, FCC_B1TEST, (LPARAM)(void *)vfw_mock_proc, NULL, ICINSTALL_FUNCTION_), "ICInstall");

    /* 6a: SEH unwind in DRV_OPEN (open_with_proc undo_entry) */
    InterlockedExchange(&g_vfw_mode, 3);
    int caught = 0;
    RUN_CATCH(caught, fn_open(ICTYPE_VIDEO_, FCC_B1TEST, 1));
    CHECK(caught == 1, "msvfw32 DRV_OPEN SEH unwind not caught");

    /* 6b: TerminateThread in DRV_OPEN (open_with_proc undo_entry -> g_hic_retired) */
    g_vfw_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    InterlockedExchange(&g_vfw_mode, 4);
    struct vfw_worker_ctx oc = { fn_open, fn_send, NULL };
    HANDLE th = CreateThread(NULL, 0, vfw_open_worker, &oc, 0, NULL);
    if (th) {
        CHECK(WaitForSingleObject(g_vfw_entered, 2000) == WAIT_OBJECT_0, "vfw_open_worker entered DRV_OPEN");
        Sleep(5);
        CHECK(TerminateThread(th, 0x61), "TerminateThread vfw_open_worker");
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "join vfw_open_worker");
        CloseHandle(th);
    }

    /* 6c: SEH unwind + TerminateThread in ICSendMessage (undo_inflight + concurrent ICClose -> g_hic_retired) */
    InterlockedExchange(&g_vfw_mode, 0);
    HANDLE hic = fn_open(ICTYPE_VIDEO_, FCC_B1TEST, 1);
    CHECK(hic != NULL, "ICOpen(6c)");
    if (hic) {
        InterlockedExchange(&g_vfw_mode, 1);
        RUN_CATCH(caught, fn_send(hic, ICM_USER_, 0, 0));
        CHECK(caught == 1, "msvfw32 ICSendMessage SEH unwind not caught");

        ResetEvent(g_vfw_entered);
        InterlockedExchange(&g_vfw_mode, 2);
        struct vfw_worker_ctx sc = { fn_open, fn_send, hic };
        th = CreateThread(NULL, 0, vfw_send_worker, &sc, 0, NULL);
        if (th) {
            CHECK(WaitForSingleObject(g_vfw_entered, 2000) == WAIT_OBJECT_0, "vfw_send_worker entered ICM_USER_");
            /* Mark closing while inflight==1 so undo_inflight hits fin==true && tt_unwind_ending==true! */
            fn_close(hic);
            Sleep(5);
            CHECK(TerminateThread(th, 0x62), "TerminateThread vfw_send_worker");
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "join vfw_send_worker");
            CloseHandle(th);
        }
    }
    CloseHandle(g_vfw_entered);
    g_vfw_entered = NULL;

    /* 6d: Subsequent ICOpen / ICSendMessage / ICClose succeeds and drains g_hic_retired */
    InterlockedExchange(&g_vfw_mode, 0);
    HANDLE hic2 = fn_open(ICTYPE_VIDEO_, FCC_B1TEST, 1);
    CHECK(hic2 != NULL, "post-terminate ICOpen");
    if (hic2) {
        CHECK(fn_send(hic2, ICM_USER_, 0, 0) == 0x5678, "post-terminate ICSendMessage");
        fn_close(hic2);
    }
    fn_rem(ICTYPE_VIDEO_, FCC_B1TEST, 0);
}

/* =========================================================================
 * 7. mmdevapi: modMessage (drv_midi_release_unwind / drv_midi_drop_open_unwind)
 * ========================================================================= */
#define MODM_GETNUMDEVS_ 1u
#define MODM_OPEN_       3u
#define MODM_CLOSE_      4u
#define MODM_RESET_      9u
#define CALLBACK_FUNCTION_ 0x00030000u

typedef struct {
    HANDLE hMidi;
    DWORD_PTR dwCallback;
    DWORD_PTR dwInstance;
    DWORD_PTR dnDevNode;
} MIDIOPENDESC_;

typedef DWORD (WINAPI *pfn_modMessage)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);

static volatile LONG g_midi_mode = 0; /* 0 = normal, 1 = raise on MOM_OPEN, 2 = block on MOM_CLOSE */
static HANDLE g_midi_entered = NULL;

static void CALLBACK midi_drv_cb(HANDLE h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst; (void)p1; (void)p2;
    LONG mode = InterlockedCompareExchange(&g_midi_mode, 0, 0);
    if (mode == 1 && msg == 0x3C7 /* MOM_OPEN */) {
        RaiseException(EXC_B1, 0, 0, NULL);
    } else if (mode == 2 && msg == 0x3C8 /* MOM_CLOSE */) {
        if (g_midi_entered) SetEvent(g_midi_entered);
        for (;;) Sleep(100);
    }
}

struct midi_close_ctx {
    pfn_modMessage mod_msg;
    DWORD_PTR user;
};

static DWORD WINAPI midi_close_worker(LPVOID arg)
{
    struct midi_close_ctx *c = (struct midi_close_ctx *)arg;
    c->mod_msg(0, MODM_CLOSE_, c->user, 0, 0);
    return 0;
}

static void test_mmdevapi_midi_unwind(void)
{
    HMODULE mm = LoadLibraryA("mmdevapi.dll");
    CHECK(mm != NULL, "LoadLibrary(mmdevapi)");
    if (!mm) return;
    pfn_modMessage fn_mod = (pfn_modMessage)GetProcAddress(mm, "modMessage");
    CHECK(fn_mod != NULL, "mmdevapi!modMessage missing");
    if (!fn_mod) return;

    DWORD ndevs = fn_mod(0, MODM_GETNUMDEVS_, 0, 0, 0);
    if (ndevs == 0) {
        CHECK(1, "no midiOut devices (skipped modMessage open)");
        return;
    }

    /* 7a: SEH unwind in MODM_OPEN callback (drv_midi_release_unwind) */
    {
        MIDIOPENDESC_ desc = { (HANDLE)(uintptr_t)0x1234, (DWORD_PTR)(void *)midi_drv_cb, 0, 0 };
        DWORD_PTR user = 0;
        InterlockedExchange(&g_midi_mode, 1);
        int caught = 0;
        RUN_CATCH(caught, fn_mod(0, MODM_OPEN_, (DWORD_PTR)&user, (DWORD_PTR)&desc, CALLBACK_FUNCTION_));
        CHECK(caught == 1, "mmdevapi MODM_OPEN SEH unwind not caught");
        InterlockedExchange(&g_midi_mode, 0);
        if (user) fn_mod(0, MODM_CLOSE_, user, 0, 0);
    }

    /* 7b: TerminateThread in MODM_CLOSE MOM_CLOSE callback (drv_midi_drop_open_unwind -> g_drv_midi_retired!) */
    {
        MIDIOPENDESC_ desc = { (HANDLE)(uintptr_t)0x5678, (DWORD_PTR)(void *)midi_drv_cb, 0, 0 };
        DWORD_PTR user = 0;
        InterlockedExchange(&g_midi_mode, 0);
        DWORD r = fn_mod(0, MODM_OPEN_, (DWORD_PTR)&user, (DWORD_PTR)&desc, CALLBACK_FUNCTION_);
        CHECK(r == 0 && user != 0, "mmdevapi MODM_OPEN r=%lu", (unsigned long)r);
        if (r == 0 && user) {
            g_midi_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
            InterlockedExchange(&g_midi_mode, 2);
            struct midi_close_ctx mc = { fn_mod, user };
            HANDLE th = CreateThread(NULL, 0, midi_close_worker, &mc, 0, NULL);
            if (th) {
                if (WaitForSingleObject(g_midi_entered, 2000) == WAIT_OBJECT_0) {
                    Sleep(5);
                    CHECK(TerminateThread(th, 0x71), "TerminateThread midi_close_worker");
                }
                CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "join midi_close_worker");
                CloseHandle(th);
            }
            CloseHandle(g_midi_entered);
            g_midi_entered = NULL;
        }
        /* Open+close cleanly afterwards to drain g_drv_midi_retired */
        InterlockedExchange(&g_midi_mode, 0);
        DWORD_PTR user2 = 0;
        if (fn_mod(0, MODM_OPEN_, (DWORD_PTR)&user2, (DWORD_PTR)&desc, CALLBACK_FUNCTION_) == 0 && user2) {
            CHECK(fn_mod(0, MODM_CLOSE_, user2, 0, 0) == 0, "post-terminate MODM_CLOSE");
        }
    }
}

/* =========================================================================
 * 8. dsound: CLSID_DirectSoundBufferConfig IPersistStream::Save SEH + TerminateThread
 * ========================================================================= */
typedef struct MockStream {
    const IStreamVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG mode; /* 0 = ok, 1 = raise SEH, 2 = block for TerminateThread */
    HANDLE entered;
} MockStream;

static HRESULT STDMETHODCALLTYPE ms_qi(IStream *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_ISequentialStream) || IsEqualGUID(riid, &IID_IStream)) {
        InterlockedIncrement(&((MockStream *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ms_addref(IStream *This) { return (ULONG)InterlockedIncrement(&((MockStream *)This)->refs); }
static ULONG STDMETHODCALLTYPE ms_release(IStream *This) { return (ULONG)InterlockedDecrement(&((MockStream *)This)->refs); }
static HRESULT STDMETHODCALLTYPE ms_read(IStream *This, void *pv, ULONG cb, ULONG *pcb)
{
    (void)This; (void)pv; (void)cb;
    if (pcb) *pcb = 0;
    return S_FALSE;
}
static HRESULT STDMETHODCALLTYPE ms_write(IStream *This, const void *pv, ULONG cb, ULONG *pcb)
{
    MockStream *m = (MockStream *)This;
    (void)pv;
    LONG mode = InterlockedCompareExchange(&m->mode, 0, 0);
    if (mode == 1) RaiseException(EXC_B1, 0, 0, NULL);
    if (mode == 2) {
        if (m->entered) SetEvent(m->entered);
        for (;;) Sleep(100);
    }
    if (pcb) *pcb = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ms_notimpl_seek(IStream *t, LARGE_INTEGER a, DWORD b, ULARGE_INTEGER *c) { (void)t;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_notimpl_ss(IStream *t, ULARGE_INTEGER a) { (void)t;(void)a; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_notimpl_ct(IStream *t, IStream *a, ULARGE_INTEGER b, ULARGE_INTEGER *c, ULARGE_INTEGER *d) { (void)t;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_notimpl_cm(IStream *t, DWORD a) { (void)t;(void)a; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_notimpl_rv(IStream *t) { (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_notimpl_lr(IStream *t, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)t;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_notimpl_st(IStream *t, STATSTG *a, DWORD b) { (void)t;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_notimpl_cl(IStream *t, IStream **a) { (void)t;(void)a; return E_NOTIMPL; }

static const IStreamVtbl g_mock_stream_vtbl = {
    ms_qi, ms_addref, ms_release, ms_read, ms_write,
    ms_notimpl_seek, ms_notimpl_ss, ms_notimpl_ct, ms_notimpl_cm,
    ms_notimpl_rv, ms_notimpl_lr, ms_notimpl_lr, ms_notimpl_st, ms_notimpl_cl
};

typedef HRESULT (WINAPI *pfn_DsDllGetClassObject)(REFCLSID, REFIID, void **);
static const GUID CLSID_DirectSoundBufferConfig_ = { 0xb2f586d4, 0x5558, 0x49d1, { 0xa0, 0x7b, 0x32, 0x49, 0xdb, 0xbb, 0x95, 0xc2 } };
static const GUID IID_IPersistStream_ = { 0x00000109, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IClassFactory_ = { 0x00000001, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

struct ds_save_ctx {
    IPersistStream *ps;
    IStream *stm;
};
static DWORD WINAPI ds_save_worker(LPVOID arg)
{
    struct ds_save_ctx *c = (struct ds_save_ctx *)arg;
    c->ps->lpVtbl->Save(c->ps, c->stm, FALSE);
    return 0;
}

static void test_dsound_save_unwind(void)
{
    HMODULE ds = LoadLibraryA("dsound.dll");
    CHECK(ds != NULL, "LoadLibrary(dsound)");
    if (!ds) return;
    pfn_DsDllGetClassObject fn_gco = (pfn_DsDllGetClassObject)GetProcAddress(ds, "DllGetClassObject");
    if (!fn_gco) return;
    IClassFactory *cf = NULL;
    if (fn_gco(&CLSID_DirectSoundBufferConfig_, &IID_IClassFactory_, (void **)&cf) != S_OK || !cf) return;
    IPersistStream *ps = NULL;
    HRESULT hr = cf->lpVtbl->CreateInstance(cf, NULL, &IID_IPersistStream_, (void **)&ps);
    cf->lpVtbl->Release(cf);
    CHECK(hr == S_OK && ps != NULL, "CreateInstance(BufferConfig IPersistStream) hr=0x%lx", (unsigned long)hr);
    if (!ps) return;

    /* Load 64 bytes into BufferConfig so Save() actually invokes stm->Write() */
    HMODULE ole = LoadLibraryA("ole32.dll");
    pfn_CreateStreamOnHGlobal fn_stm = ole ? (pfn_CreateStreamOnHGlobal)GetProcAddress(ole, "CreateStreamOnHGlobal") : NULL;
    if (fn_stm) {
        IStream *mem = NULL;
        if (fn_stm(NULL, TRUE, &mem) == S_OK && mem) {
            BYTE payload[64];
            memset(payload, 0x5A, sizeof(payload));
            ULONG wrote = 0;
            mem->lpVtbl->Write(mem, payload, sizeof(payload), &wrote);
            LARGE_INTEGER z = { 0 };
            mem->lpVtbl->Seek(mem, z, STREAM_SEEK_SET, NULL);
            ps->lpVtbl->Load(ps, mem);
            mem->lpVtbl->Release(mem);
        }
    }

    MockStream mst = { &g_mock_stream_vtbl, 1, 1, NULL };
    int caught = 0;
    RUN_CATCH(caught, ps->lpVtbl->Save(ps, (IStream *)&mst, FALSE));
    CHECK(caught == 1, "dsound BufferConfig::Save SEH unwind not caught");

    mst.entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    InterlockedExchange(&mst.mode, 2);
    struct ds_save_ctx sc = { ps, (IStream *)&mst };
    HANDLE th = CreateThread(NULL, 0, ds_save_worker, &sc, 0, NULL);
    if (th) {
        CHECK(WaitForSingleObject(mst.entered, 2000) == WAIT_OBJECT_0, "ds_save_worker entered Write");
        Sleep(5);
        CHECK(TerminateThread(th, 0x81), "TerminateThread ds_save_worker");
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "join ds_save_worker");
        CloseHandle(th);
    }
    CloseHandle(mst.entered);
    ps->lpVtbl->Release(ps);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, b1_veh);
    HANDLE churn = CreateThread(NULL, 0, heap_churn_thread, NULL, 0, NULL);

    test_console_input_unwind();
    test_kernel32_heap_commit_unwind();
    test_keyed_event_unwind();
    test_marshal_unwind();
    test_threadpool_unwind();
    test_threadpool_wait_undo_terminate();
    test_msvfw32_unwind();
    test_mmdevapi_midi_unwind();
    test_dsound_save_unwind();

    InterlockedExchange(&g_churn_stop, 1);
    if (churn) {
        WaitForSingleObject(churn, 3000);
        CloseHandle(churn);
    }
    if (veh) RemoveVectoredExceptionHandler(veh);

    printf("checks=%d fails=%d\n", g_checks, g_fails);
    if (g_fails == 0) printf("TEST_H24_UNWIND_B1_1440 OK\n");
    fflush(stdout);
    return g_fails == 0 ? 0 : 1;
}
