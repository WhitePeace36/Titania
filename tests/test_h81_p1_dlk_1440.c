/*
 * Regression tests for Bug Hunt 81 Domain 1 (w1440-h81-p1-dlk):
 *   - H81-DLK-01: schannel.cpp InitializeSecurityContext rev_undo declared off-lock before CtxLock
 *   - H81-DLK-02: msctf.cpp msctf_drain_retired_tms cur_u is host-only (zero guest Release under tt_nosuspend>=1)
 *   - H81-DLK-03: spawn.cpp job_shm_open maps via separate un-locked /proc/self/fd/<fd> OFD so vma->vm_file
 *                 never pins F_OFD_SETLK liveness lock past waitid(WEXITED)
 *   - H81-DLK-04 & H81-AV-05 (D2D1): multi-threaded D2D1 factory StateBlock/ColorContext/CommandList/Effect
 *                 TOCTOU-safe probes & off-FLock guest/COM release
 *   - H81-DLK-05: outer destroy() with re-arming UnwindUndo across all 6 COM classes:
 *                 WsdDeviceHostImpl, EditableStreamImpl, CIDLDataObject, DSOControlObj,
 *                 ComCacheRequest, ScriptDispatchObj
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define CINTERFACE
#define SECURITY_WIN32
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <security.h>
#include <schannel.h>
#include <d2d1_1.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static void *g_jb[5];
static volatile int g_jump_armed = 0;

static __attribute__((noinline)) int run_with_bare_jump(void (*fn)(void *), void *arg)
{
    if (!__builtin_setjmp(g_jb)) {
        fn(arg);
        g_jump_armed = 0;
        return 0;
    }
    g_jump_armed = 0;
    return 1;
}

static BOOL CALLBACK enum_jump_cb(HWND hwnd, LPARAM lp)
{
    (void)hwnd; (void)lp;
    if (g_jump_armed) {
        g_jump_armed = 0;
        __builtin_longjmp(g_jb, 1);
    }
    return FALSE;
}

static void call_enum_windows(void *arg)
{
    (void)arg;
    EnumWindows(enum_jump_cb, 0);
}

static void drain_pending_undos(void)
{
    g_jump_armed = 0;
    EnumWindows(enum_jump_cb, 0);
}

/* Generic guest COM object whose Release() optionally performs a bare __builtin_longjmp */
typedef struct FakeComObj FakeComObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeComObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeComObj *);
    ULONG   (WINAPI *Release)(FakeComObj *);
    /* Extra stub slots for IAVIStream::Info (slot 4) / IDispatch / etc. */
    HRESULT (WINAPI *Slot3)(FakeComObj *, LONG_PTR, LONG_PTR);
    HRESULT (WINAPI *Slot4)(FakeComObj *, void *, LONG);
    HRESULT (WINAPI *Slot5)(FakeComObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot6)(FakeComObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot7)(FakeComObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot8)(FakeComObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot9)(FakeComObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot10)(FakeComObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot11)(FakeComObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot12)(FakeComObj *, void *, void *, void *, void *);
} FakeComVtbl;

struct FakeComObj {
    const FakeComVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
    int jump_on_release;
    int avi_info_mode;
};

static HRESULT WINAPI fake_qi(FakeComObj *self, REFIID riid, void **ppv)
{
    (void)riid;
    if (!ppv) return E_POINTER;
    InterlockedIncrement(&self->refs);
    *ppv = self;
    return S_OK;
}
static ULONG WINAPI fake_addref(FakeComObj *self)
{
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI fake_release(FakeComObj *self)
{
    InterlockedIncrement(&self->release_calls);
    LONG r = InterlockedDecrement(&self->refs);
    if (self->jump_on_release && g_jump_armed) {
        g_jump_armed = 0;
        __builtin_longjmp(g_jb, 1);
    }
    return (ULONG)r;
}
static HRESULT WINAPI fake_slot3(FakeComObj *self, LONG_PTR a, LONG_PTR b)
{
    (void)self; (void)a; (void)b;
    return S_OK;
}
/* AVISTREAMINFOW layout: sizeof == 204, dwScale=d[5], dwRate=d[6], dwStart=d[7], dwLength=d[8] */
static HRESULT WINAPI fake_slot4_avi_info(FakeComObj *self, void *psi, LONG lSize)
{
    if (!self->avi_info_mode) return E_NOTIMPL;
    if (!psi || lSize < 204) return E_INVALIDARG;
    memset(psi, 0, (size_t)lSize);
    DWORD *d = (DWORD *)psi;
    d[0] = 0x73646976u; /* 'vids' */
    d[5] = 1;           /* dwScale */
    d[6] = 30;          /* dwRate */
    d[7] = 0;           /* dwStart */
    d[8] = 16;          /* dwLength (> 0 so EditableStreamImpl retains a segment!) */
    return S_OK;
}
static HRESULT WINAPI fake_slot_noop(FakeComObj *self, void *a, void *b, void *c, void *d)
{
    (void)self; (void)a; (void)b; (void)c; (void)d;
    return E_NOTIMPL;
}
static const FakeComVtbl g_fake_vtbl = {
    fake_qi, fake_addref, fake_release, fake_slot3, fake_slot4_avi_info,
    fake_slot_noop, fake_slot_noop, fake_slot_noop, fake_slot_noop,
    fake_slot_noop, fake_slot_noop, fake_slot_noop, fake_slot_noop
};

static void fake_init(FakeComObj *o, int jump)
{
    o->lpVtbl = &g_fake_vtbl;
    o->refs = 1;
    o->release_calls = 0;
    o->jump_on_release = jump;
    o->avi_info_mode = 0;
}

static void release_unk_call(void *p)
{
    IUnknown *u = (IUnknown *)p;
    u->lpVtbl->Release(u);
}

/* =========================================================================
 * 1. H81-DLK-03: Named job OFD lock un-pinned from mmap vma->vm_file on exit
 * ========================================================================= */
static volatile LONG g_proc_hammer_stop = 0;
static volatile DWORD g_proc_hammer_pid = 0;

static DWORD WINAPI proc_hammer_thread(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_proc_hammer_stop, 0, 0)) {
        DWORD pid = (DWORD)InterlockedCompareExchange((volatile LONG *)&g_proc_hammer_pid, 0, 0);
        if (pid) {
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (h) {
                FILETIME c, e, k, u;
                GetProcessTimes(h, &c, &e, &k, &u);
                CloseHandle(h);
            }
        } else {
            Sleep(0);
        }
    }
    return 0;
}

static int run_job_child(const char *mode, const char *ready_a, const char *quit_a, const char *job_a)
{
    WCHAR ready_w[128], quit_w[128], job_w[128];
    MultiByteToWideChar(CP_UTF8, 0, ready_a, -1, ready_w, 128);
    MultiByteToWideChar(CP_UTF8, 0, quit_a, -1, quit_w, 128);
    MultiByteToWideChar(CP_UTF8, 0, job_a, -1, job_w, 128);

    HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, ready_w);
    HANDLE quit = OpenEventW(SYNCHRONIZE, FALSE, quit_w);
    if (!ready || !quit) return 10;

    /* Open the named job so THIS process maps job_shm via job_shm_open() and acquires F_OFD_SETLK */
    HANDLE hj = OpenJobObjectW(JOB_OBJECT_ALL_ACCESS, FALSE, job_w);
    if (!hj) return 11;

    SetEvent(ready);
    if (!strcmp(mode, "clean")) {
        WaitForSingleObject(quit, 10000);
        /* Do NOT close hj before ExitProcess: kernel must drop F_OFD_SETLK in exit_files()! */
        ExitProcess(0);
    } else {
        WaitForSingleObject(quit, 15000);
        ExitProcess(12);
    }
    return 0;
}

static void test_h81_dlk_03_named_job_exit(void)
{
    WCHAR exe[MAX_PATH];
    DWORD elen = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(elen > 0 && elen < MAX_PATH, "GetModuleFileNameW failed");
    if (!elen) return;

    g_proc_hammer_stop = 0;
    g_proc_hammer_pid = 0;
    HANDLE ht = CreateThread(NULL, 0, proc_hammer_thread, NULL, 0, NULL);

    DWORD pid = GetCurrentProcessId();
    for (int iter = 0; iter < 16; iter++) {
        int kill_mode = (iter & 1);
        WCHAR ready_w[128], quit_w[128], job_w[128];
        swprintf(ready_w, 128, L"TitaniaH81JobReady_%lu_%d", (unsigned long)pid, iter);
        swprintf(quit_w,  128, L"TitaniaH81JobQuit_%lu_%d",  (unsigned long)pid, iter);
        swprintf(job_w,   128, L"TitaniaH81Job_%lu_%d",      (unsigned long)pid, iter);

        HANDLE ready = CreateEventW(NULL, TRUE, FALSE, ready_w);
        HANDLE quit  = CreateEventW(NULL, TRUE, FALSE, quit_w);
        HANDLE job   = CreateJobObjectW(NULL, job_w);
        CHECK(ready && quit && job, "H81-DLK-03 iter=%d create failed", iter);
        if (!ready || !quit || !job) {
            if (ready) CloseHandle(ready);
            if (quit) CloseHandle(quit);
            if (job) CloseHandle(job);
            break;
        }

        WCHAR cmd[1024];
        swprintf(cmd, 1024, L"\"%ls\" --child-job %ls %ls %ls %ls",
                 exe, kill_mode ? L"kill" : L"clean", ready_w, quit_w, job_w);
        STARTUPINFOW si = { sizeof(si) };
        PROCESS_INFORMATION pi = { 0 };
        BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "H81-DLK-03 iter=%d CreateProcessW err=%lu", iter, (unsigned long)GetLastError());
        if (ok) {
            InterlockedExchange((volatile LONG *)&g_proc_hammer_pid, (LONG)pi.dwProcessId);
            CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0, "H81-DLK-03 iter=%d ready timeout", iter);

            /* Parent drops its job handle BEFORE child exits so ONLY child holds the named job! */
            CloseHandle(job);
            job = NULL;

            if (kill_mode) TerminateProcess(pi.hProcess, 0);
            else SetEvent(quit);

            CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "H81-DLK-03 iter=%d wait failed", iter);
            InterlockedExchange((volatile LONG *)&g_proc_hammer_pid, 0);

            /* Immediately after child exits (0ms delay), named job MUST be gone! */
            SetLastError(0);
            HANDLE oj = OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, job_w);
            DWORD ej = GetLastError();
            CHECK(oj == NULL && ej == ERROR_FILE_NOT_FOUND,
                  "H81-DLK-03 iter=%d(%s): OpenJobObjectW=%p err=%lu (want NULL/2)",
                  iter, kill_mode ? "kill" : "clean", (void *)oj, (unsigned long)ej);
            if (oj) CloseHandle(oj);

            /* Re-creating the same name must create a brand-new job (not ERROR_ALREADY_EXISTS). */
            SetLastError(0);
            HANDLE nj = CreateJobObjectW(NULL, job_w);
            DWORD en = GetLastError();
            CHECK(nj != NULL && en != ERROR_ALREADY_EXISTS,
                  "H81-DLK-03 iter=%d(%s): CreateJobObjectW=%p err=%lu (want fresh)",
                  iter, kill_mode ? "kill" : "clean", (void *)nj, (unsigned long)en);
            if (nj) CloseHandle(nj);

            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if (job) CloseHandle(job);
        CloseHandle(ready);
        CloseHandle(quit);
    }

    InterlockedExchange(&g_proc_hammer_stop, 1);
    if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
}

/* =========================================================================
 * 2. H81-DLK-01: schannel InitializeSecurityContext off-lock rev_undo
 * ========================================================================= */
static void test_h81_dlk_01_schannel(void)
{
    HMODULE hsec = LoadLibraryW(L"secur32.dll");
    if (!hsec) { CHECK(0, "LoadLibrary(secur32.dll) failed"); return; }
    typedef SECURITY_STATUS (WINAPI *PFN_Acq)(LPWSTR, LPWSTR, ULONG, void *, void *, void *, void *, PCredHandle, PTimeStamp);
    typedef SECURITY_STATUS (WINAPI *PFN_Init)(PCredHandle, PCtxtHandle, LPWSTR, ULONG, ULONG, ULONG, PSecBufferDesc, ULONG, PCtxtHandle, PSecBufferDesc, PULONG, PTimeStamp);
    typedef SECURITY_STATUS (WINAPI *PFN_Del)(PCtxtHandle);
    typedef SECURITY_STATUS (WINAPI *PFN_Free)(PCredHandle);
    PFN_Acq  pAcq  = (PFN_Acq)(void *)GetProcAddress(hsec, "AcquireCredentialsHandleW");
    PFN_Init pInit = (PFN_Init)(void *)GetProcAddress(hsec, "InitializeSecurityContextW");
    PFN_Del  pDel  = (PFN_Del)(void *)GetProcAddress(hsec, "DeleteSecurityContext");
    PFN_Free pFree = (PFN_Free)(void *)GetProcAddress(hsec, "FreeCredentialsHandle");
    CHECK(pAcq && pInit && pDel && pFree, "H81-DLK-01 secur32 exports missing");
    if (!pAcq || !pInit || !pDel || !pFree) return;

    SCHANNEL_CRED sc;
    memset(&sc, 0, sizeof(sc));
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION;
    CredHandle cred = { 0, 0 };
    TimeStamp ts = { 0 };
    SECURITY_STATUS st = pAcq(NULL, (LPWSTR)L"Microsoft Unified Security Protocol Provider",
                              SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &cred, &ts);
    CHECK(st == SEC_E_OK, "H81-DLK-01 AcquireCredentialsHandleW st=0x%lx", (unsigned long)st);
    if (st != SEC_E_OK) return;

    /* Leave a stale UnwindUndo via __builtin_longjmp before entering InitializeSecurityContextW */
    HWND hw = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 4, 4, NULL, NULL, NULL, NULL);
    g_jump_armed = 1;
    (void)run_with_bare_jump(call_enum_windows, NULL);
    if (hw) DestroyWindow(hw);

    BYTE outbuf[8192];
    SecBuffer sb = { sizeof(outbuf), SECBUFFER_TOKEN, outbuf };
    SecBufferDesc sbd = { SECBUFFER_VERSION, 1, &sb };
    CtxtHandle ctxt = { 0, 0 };
    ULONG attr = 0;
    st = pInit(&cred, NULL, (LPWSTR)L"example.invalid",
               ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_STREAM,
               0, 0, NULL, 0, &ctxt, &sbd, &attr, &ts);
    CHECK(st == SEC_I_CONTINUE_NEEDED && sb.cbBuffer > 0,
          "H81-DLK-01 InitializeSecurityContextW st=0x%lx cb=%lu", (unsigned long)st, (unsigned long)sb.cbBuffer);
    if (st == SEC_I_CONTINUE_NEEDED) pDel(&ctxt);
    pFree(&cred);
}

/* =========================================================================
 * 3. H81-DLK-02: msctf_drain_retired_tms host-only cur_u (no guest Release under tt_nosuspend>=1)
 * ========================================================================= */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Activate)(void *, DWORD *);
    HRESULT (WINAPI *Deactivate)(void *);
    HRESULT (WINAPI *CreateDocumentMgr)(void *, void **);
    HRESULT (WINAPI *EnumDocumentMgrs)(void *, void **);
    HRESULT (WINAPI *GetFocus)(void *, void **);
    HRESULT (WINAPI *SetFocus)(void *, void *);
} ITfThreadMgr_Vtbl;
typedef struct { const ITfThreadMgr_Vtbl *lpVtbl; } ITfThreadMgr_Obj;

static FakeComObj g_msctf_doc;
static ITfThreadMgr_Obj *g_msctf_worker_tm = NULL;

static DWORD WINAPI msctf_retire_worker(LPVOID arg)
{
    typedef HRESULT (WINAPI *PFN_CreateTM)(void **);
    PFN_CreateTM pCreate = (PFN_CreateTM)arg;
    ITfThreadMgr_Obj *tm = NULL;
    if (pCreate((void **)&tm) == S_OK && tm) {
        /* SetFocus retains g_msctf_doc; keep tm alive across thread exit so tm_thread_exit_cleanup
         * retires it onto g_retired_tms! */
        tm->lpVtbl->SetFocus(tm, &g_msctf_doc);
        g_msctf_worker_tm = tm;
    }
    return 0;
}

static void call_create_tm(void *arg)
{
    typedef HRESULT (WINAPI *PFN_CreateTM)(void **);
    PFN_CreateTM pCreate = (PFN_CreateTM)arg;
    ITfThreadMgr_Obj *tm = NULL;
    if (pCreate((void **)&tm) == S_OK && tm) tm->lpVtbl->Release(tm);
}

static void test_h81_dlk_02_msctf(void)
{
    HMODULE h = LoadLibraryW(L"msctf.dll");
    if (!h) { CHECK(0, "LoadLibrary(msctf.dll) failed"); return; }
    typedef HRESULT (WINAPI *PFN_CreateTM)(void **);
    PFN_CreateTM pCreate = (PFN_CreateTM)(void *)GetProcAddress(h, "TF_CreateThreadMgr");
    if (!pCreate) { CHECK(0, "TF_CreateThreadMgr missing"); return; }

    /* Do NOT arm jump_on_release until after worker thread exits and retires tm! */
    fake_init(&g_msctf_doc, 0);
    HANDLE th = CreateThread(NULL, 0, msctf_retire_worker, (LPVOID)(void *)pCreate, 0, NULL);
    CHECK(th != NULL, "H81-DLK-02 CreateThread failed");
    if (th) {
        WaitForSingleObject(th, 10000);
        CloseHandle(th);
    }

    /* Main thread triggers msctf_drain_retired_tms(): detach_thread_state() calls g_msctf_doc.Release()
     * which jumps out! cur_u (at_end=true) MUST only repush tm (host-only), never call tm->Release() under tt_nosuspend>=1. */
    Sleep(20);
    g_msctf_doc.jump_on_release = 1;
    g_jump_armed = 1;
    int jumped = run_with_bare_jump(call_create_tm, (void *)pCreate);
    g_msctf_doc.jump_on_release = 0;
    CHECK(jumped == 1, "H81-DLK-02 msctf_drain_retired_tms did not trigger jump");
    /* Next entry drains the repushed retired ThreadMgr cleanly without crashing or deadlocking! */
    g_jump_armed = 0;
    ITfThreadMgr_Obj *tm = NULL;
    HRESULT hr = pCreate((void **)&tm);
    CHECK(hr == S_OK && tm != NULL, "H81-DLK-02 post-unwind TF_CreateThreadMgr hr=0x%lx", (unsigned long)hr);
    if (tm) tm->lpVtbl->Release(tm);
    if (g_msctf_worker_tm) { g_msctf_worker_tm->lpVtbl->Release(g_msctf_worker_tm); g_msctf_worker_tm = NULL; }
    CHECK(g_msctf_doc.release_calls >= 1, "H81-DLK-02 g_msctf_doc release_calls=%ld", (long)g_msctf_doc.release_calls);
}

/* =========================================================================
 * 4. H81-DLK-04 & H81-AV-05 (D2D1): StateBlock/ColorContext TOCTOU-safe probes
 * ========================================================================= */
static void test_h81_d2d1_probes(void)
{
    HMODULE hd2d = LoadLibraryW(L"d2d1.dll");
    if (!hd2d) { CHECK(0, "LoadLibrary(d2d1.dll) failed"); return; }
    typedef HRESULT (WINAPI *PFN_CreateFac)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    PFN_CreateFac pCreate = (PFN_CreateFac)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    if (!pCreate) { CHECK(0, "D2D1CreateFactory missing"); return; }

    static const GUID kIID_ID2D1Factory1 = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa,0x1d,0x14,0xba,0x40,0x1c,0xfa,0x1f } };
    ID2D1Factory1 *fac = NULL;
    HRESULT hr = pCreate(D2D1_FACTORY_TYPE_MULTI_THREADED, &kIID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "H81-D2D1 D2D1CreateFactory(MT) hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro    = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noacc != NULL && ro != NULL, "H81-D2D1 VirtualAlloc guard pages failed");

    typedef struct {
        HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(void *);
        ULONG   (WINAPI *Release)(void *);
        void    (WINAPI *GetFactory)(void *, void **);
        void    (WINAPI *GetDescription)(void *, D2D1_DRAWING_STATE_DESCRIPTION *);
        void    (WINAPI *SetDescription)(void *, const D2D1_DRAWING_STATE_DESCRIPTION *);
        void    (WINAPI *SetTextRenderingParams)(void *, void *);
        void    (WINAPI *GetTextRenderingParams)(void *, void **);
        void    (WINAPI *GetDescription1)(void *, D2D1_DRAWING_STATE_DESCRIPTION1 *);
        void    (WINAPI *SetDescription1)(void *, const D2D1_DRAWING_STATE_DESCRIPTION1 *);
    } SB1_Vtbl;
    typedef struct { const SB1_Vtbl *lpVtbl; } SB1_Obj;

    SB1_Obj *sb = NULL;
    D2D1_DRAWING_STATE_DESCRIPTION1 init_d;
    memset(&init_d, 0, sizeof(init_d));
    init_d.antialiasMode = D2D1_ANTIALIAS_MODE_ALIASED;
    init_d.tag1 = 0x11223344ULL;
    init_d.tag2 = 0x55667788ULL;
    init_d.transform._11 = 1.0f;
    init_d.transform._22 = 1.0f;
    init_d.primitiveBlend = D2D1_PRIMITIVE_BLEND_COPY;
    hr = ID2D1Factory1_CreateDrawingStateBlock(fac, &init_d, NULL, (ID2D1DrawingStateBlock1 **)&sb);
    CHECK(hr == S_OK && sb != NULL, "H81-D2D1 CreateDrawingStateBlock1 hr=0x%lx", (unsigned long)hr);
    if (sb) {
        /* Valid round-trip */
        D2D1_DRAWING_STATE_DESCRIPTION d0;
        D2D1_DRAWING_STATE_DESCRIPTION1 d1;
        memset(&d0, 0, sizeof(d0));
        memset(&d1, 0, sizeof(d1));
        sb->lpVtbl->GetDescription(sb, &d0);
        sb->lpVtbl->GetDescription1(sb, &d1);
        CHECK(d0.tag1 == 0x11223344ULL && d1.tag2 == 0x55667788ULL && d1.primitiveBlend == D2D1_PRIMITIVE_BLEND_COPY,
              "H81-D2D1 StateBlock roundtrip failed");

        /* Fault-safe bad pointers (NULL, PAGE_NOACCESS, PAGE_READONLY) must not crash */
        sb->lpVtbl->GetDescription(sb, NULL);
        sb->lpVtbl->GetDescription(sb, (D2D1_DRAWING_STATE_DESCRIPTION *)noacc);
        sb->lpVtbl->GetDescription(sb, (D2D1_DRAWING_STATE_DESCRIPTION *)ro);
        sb->lpVtbl->SetDescription(sb, NULL);
        sb->lpVtbl->SetDescription(sb, (const D2D1_DRAWING_STATE_DESCRIPTION *)noacc);
        sb->lpVtbl->GetDescription1(sb, NULL);
        sb->lpVtbl->GetDescription1(sb, (D2D1_DRAWING_STATE_DESCRIPTION1 *)noacc);
        sb->lpVtbl->GetDescription1(sb, (D2D1_DRAWING_STATE_DESCRIPTION1 *)ro);
        sb->lpVtbl->SetDescription1(sb, NULL);
        sb->lpVtbl->SetDescription1(sb, (const D2D1_DRAWING_STATE_DESCRIPTION1 *)noacc);

        /* Values remain intact after invalid SetDescription calls */
        memset(&d1, 0, sizeof(d1));
        sb->lpVtbl->GetDescription1(sb, &d1);
        CHECK(d1.tag1 == 0x11223344ULL && d1.tag2 == 0x55667788ULL,
              "H81-D2D1 StateBlock corrupted after bad SetDescription");
        IUnknown_Release((IUnknown *)sb);
    }

    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    IUnknown_Release((IUnknown *)fac);
}

/* =========================================================================
 * 5. H81-DLK-05: Outer destroy() unwind safety across all 6 COM classes
 * ========================================================================= */

/* 5a. WsdDeviceHostImpl (wsdapi.dll) */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Init)(void *, const WCHAR *, void *, void **, DWORD);
    HRESULT (WINAPI *Start)(void *, ULONGLONG, const void *, void *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *Terminate)(void *);
    HRESULT (WINAPI *RegisterPortType)(void *, const void *);
    HRESULT (WINAPI *SetMetadata)(void *, const void *, const void *, const void *, const void *);
    HRESULT (WINAPI *RegisterService)(void *, const WCHAR *, void *);
} IWSDDevHost_Vtbl;
typedef struct { const IWSDDevHost_Vtbl *lpVtbl; } IWSDDevHost_Obj;

static void test_h81_dlk_05_wsd_host(void)
{
    HMODULE h = LoadLibraryW(L"wsdapi.dll");
    if (!h) { CHECK(0, "LoadLibrary(wsdapi.dll) failed"); return; }
    typedef HRESULT (WINAPI *PFN_CreateHost)(const WCHAR *, void *, void **);
    PFN_CreateHost pCreate = (PFN_CreateHost)(void *)GetProcAddress(h, "WSDCreateDeviceHost");
    if (!pCreate) { CHECK(0, "WSDCreateDeviceHost missing"); return; }

    FakeComObj ctx, svc1, svc2;
    fake_init(&ctx, 1);
    fake_init(&svc1, 0);
    fake_init(&svc2, 0);
    IWSDDevHost_Obj *host = NULL;
    HRESULT hr = pCreate(L"urn:uuid:11111111-2222-3333-4444-555555555555", &ctx, (void **)&host);
    CHECK(hr == S_OK && host != NULL, "H81-DLK-05 WSDCreateDeviceHost hr=0x%lx", (unsigned long)hr);
    if (!host) return;
    CHECK(host->lpVtbl->RegisterService(host, L"svc1", &svc1) == S_OK, "H81-DLK-05 RegisterService svc1");
    CHECK(host->lpVtbl->RegisterService(host, L"svc2", &svc2) == S_OK, "H81-DLK-05 RegisterService svc2");

    g_jump_armed = 1;
    int jumped = run_with_bare_jump(release_unk_call, host);
    CHECK(jumped == 1, "H81-DLK-05 WsdDeviceHostImpl did not jump");
    drain_pending_undos();
    CHECK(ctx.release_calls == 1 && svc1.release_calls == 1 && svc2.release_calls == 1,
          "H81-DLK-05 WsdDeviceHostImpl ctx=%ld svc1=%ld svc2=%ld (want 1,1,1)",
          (long)ctx.release_calls, (long)svc1.release_calls, (long)svc2.release_calls);
}

/* 5b. EditableStreamImpl (avifil32.dll) */
static void test_h81_dlk_05_editable_stream(void)
{
    HMODULE h = LoadLibraryW(L"avifil32.dll");
    if (!h) { CHECK(0, "LoadLibrary(avifil32.dll) failed"); return; }
    typedef HRESULT (WINAPI *PFN_CreateEd)(void **, void *);
    PFN_CreateEd pCreate = (PFN_CreateEd)(void *)GetProcAddress(h, "CreateEditableStream");
    if (!pCreate) { CHECK(0, "CreateEditableStream missing"); return; }

    FakeComObj src;
    fake_init(&src, 1);
    src.avi_info_mode = 1;
    IUnknown *ed = NULL;
    HRESULT hr = pCreate((void **)&ed, &src);
    CHECK(hr == S_OK && ed != NULL, "H81-DLK-05 CreateEditableStream hr=0x%lx", (unsigned long)hr);
    if (!ed) return;

    g_jump_armed = 1;
    int jumped = run_with_bare_jump(release_unk_call, ed);
    CHECK(jumped == 1, "H81-DLK-05 EditableStreamImpl did not jump");
    drain_pending_undos();
    CHECK(src.release_calls == 1, "H81-DLK-05 EditableStreamImpl src_rel=%ld (want 1)", (long)src.release_calls);
}

/* 5c. CIDLDataObject (shell32.dll SHCreateDataObject) */
static void test_h81_dlk_05_shell_dataobj(void)
{
    HMODULE h = LoadLibraryW(L"shell32.dll");
    if (!h) { CHECK(0, "LoadLibrary(shell32.dll) failed"); return; }
    typedef HRESULT (WINAPI *PFN_CreateDO)(const void *, UINT, const void *const *, IDataObject *, REFIID, void **);
    PFN_CreateDO pCreate = (PFN_CreateDO)(void *)GetProcAddress(h, "SHCreateDataObject");
    if (!pCreate) { CHECK(0, "SHCreateDataObject missing"); return; }

    static const GUID kIID_IDataObject = { 0x0000010e, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    WORD empty_pidl = 0;
    IDataObject *dob = NULL;
    HRESULT hr = pCreate(&empty_pidl, 0, NULL, NULL, &kIID_IDataObject, (void **)&dob);
    CHECK(hr == S_OK && dob != NULL, "H81-DLK-05 SHCreateDataObject hr=0x%lx", (unsigned long)hr);
    if (!dob) return;

    /* CIDLDataObject::destroy pops from back(), so s2 is released first (jumps), then retry releases s1! */
    FakeComObj s1, s2;
    fake_init(&s1, 0);
    fake_init(&s2, 1);

    FORMATETC fe1 = { 0xC101, NULL, DVASPECT_CONTENT, -1, TYMED_ISTREAM };
    STGMEDIUM sm1; memset(&sm1, 0, sizeof(sm1)); sm1.tymed = TYMED_ISTREAM; sm1.pstm = (IStream *)&s1;
    CHECK(IDataObject_SetData(dob, &fe1, &sm1, TRUE) == S_OK, "H81-DLK-05 SetData s1");

    FORMATETC fe2 = { 0xC102, NULL, DVASPECT_CONTENT, -1, TYMED_ISTREAM };
    STGMEDIUM sm2; memset(&sm2, 0, sizeof(sm2)); sm2.tymed = TYMED_ISTREAM; sm2.pstm = (IStream *)&s2;
    CHECK(IDataObject_SetData(dob, &fe2, &sm2, TRUE) == S_OK, "H81-DLK-05 SetData s2");

    /* Reset release counts after fRelease=TRUE adoption so we verify destroy() + retry release both once. */
    s1.release_calls = 0;
    s2.release_calls = 0;
    g_jump_armed = 1;
    int jumped = run_with_bare_jump(release_unk_call, dob);
    CHECK(jumped == 1, "H81-DLK-05 CIDLDataObject did not jump");
    drain_pending_undos();
    CHECK(s1.release_calls == 1 && s2.release_calls == 1,
          "H81-DLK-05 CIDLDataObject s1=%ld s2=%ld (want 1,1)",
          (long)s1.release_calls, (long)s2.release_calls);
}

/* 5d. DSOControlObj (CLSID_XMLDSOControl / IDSOControl) */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_XMLDocument)(void *, IUnknown **);
    HRESULT (WINAPI *put_XMLDocument)(void *, IUnknown *);
} IDSOControl_Vtbl;
typedef struct { const IDSOControl_Vtbl *lpVtbl; } IDSOControl_Obj;

static void test_h81_dlk_05_dso_control(void)
{
    static const GUID kCLSID_XMLDSO = { 0x550DDA30, 0x0541, 0x11D2, { 0x9C,0xA9,0x00,0x60,0xB0,0xEC,0x3D,0x39 } };
    static const GUID kIID_IDSOControl = { 0x310AFA62, 0x0575, 0x11D2, { 0x9C,0xA9,0x00,0x60,0xB0,0xEC,0x3D,0x39 } };
    IDSOControl_Obj *dso = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_XMLDSO, NULL, CLSCTX_INPROC_SERVER, &kIID_IDSOControl, (void **)&dso);
    CHECK(hr == S_OK && dso != NULL, "H81-DLK-05 CoCreateInstance(XMLDSOControl) hr=0x%lx", (unsigned long)hr);
    if (!dso) return;

    FakeComObj doc;
    fake_init(&doc, 1);
    CHECK(dso->lpVtbl->put_XMLDocument(dso, (IUnknown *)&doc) == S_OK, "H81-DLK-05 put_XMLDocument");

    g_jump_armed = 1;
    int jumped = run_with_bare_jump(release_unk_call, dso);
    CHECK(jumped == 1, "H81-DLK-05 DSOControlObj did not jump");
    drain_pending_undos();
    CHECK(doc.release_calls == 1, "H81-DLK-05 DSOControlObj doc_rel=%ld (want 1)", (long)doc.release_calls);
}

/* 5e. ComCacheRequest (uiautomationcore.dll CUIAutomation::CreateCacheRequest) */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddProperty)(void *, int);
    HRESULT (WINAPI *AddPattern)(void *, int);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *get_TreeScope)(void *, int *);
    HRESULT (WINAPI *put_TreeScope)(void *, int);
    HRESULT (WINAPI *get_TreeFilter)(void *, void **);
    HRESULT (WINAPI *put_TreeFilter)(void *, void *);
} IUIACacheReq_Vtbl;
typedef struct { const IUIACacheReq_Vtbl *lpVtbl; } IUIACacheReq_Obj;

static void test_h81_dlk_05_uia_cache_req(void)
{
    static const GUID kCLSID_CUIAutomation = { 0xff48dba4, 0x60ef, 0x4201, { 0xaa,0x87,0x54,0x10,0x3e,0xef,0x59,0x4e } };
    static const GUID kIID_IUIAutomation   = { 0x30cbe57d, 0xd9d0, 0x452a, { 0xab,0x13,0x7a,0xc5,0xac,0x48,0x25,0xee } };
    void **uia = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation, (void **)&uia);
    CHECK(hr == S_OK && uia != NULL, "H81-DLK-05 CoCreateInstance(CUIAutomation) hr=0x%lx", (unsigned long)hr);
    if (!uia) return;

    /* IUIAutomation::CreateCacheRequest is slot 20 (3 IUnknown + 17 preceding methods) */
    typedef HRESULT (WINAPI *PFN_CreateCR)(void *, IUIACacheReq_Obj **);
    void **vt = *(void ***)uia;
    PFN_CreateCR pCreateCR = (PFN_CreateCR)vt[20];
    IUIACacheReq_Obj *cr = NULL;
    hr = pCreateCR(uia, &cr);
    CHECK(hr == S_OK && cr != NULL, "H81-DLK-05 CreateCacheRequest hr=0x%lx", (unsigned long)hr);
    if (cr) {
        FakeComObj filt;
        fake_init(&filt, 1);
        CHECK(cr->lpVtbl->put_TreeFilter(cr, &filt) == S_OK, "H81-DLK-05 put_TreeFilter");
        g_jump_armed = 1;
        int jumped = run_with_bare_jump(release_unk_call, cr);
        CHECK(jumped == 1, "H81-DLK-05 ComCacheRequest did not jump");
        drain_pending_undos();
        CHECK(filt.release_calls == 1, "H81-DLK-05 ComCacheRequest filt_rel=%ld (want 1)", (long)filt.release_calls);
    }
    IUnknown_Release((IUnknown *)uia);
}

/* 5f. ScriptDispatchObj (jscript.dll) */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetLCID)(void *, LCID *);
    HRESULT (WINAPI *GetItemInfo)(void *, LPCOLESTR, DWORD, IUnknown **, ITypeInfo **);
    HRESULT (WINAPI *GetDocVersionString)(void *, BSTR *);
    HRESULT (WINAPI *OnScriptTerminate)(void *, const VARIANT *, const EXCEPINFO *);
    HRESULT (WINAPI *OnStateChange)(void *, DWORD);
    HRESULT (WINAPI *OnScriptError)(void *, void *);
    HRESULT (WINAPI *OnEnterScript)(void *);
    HRESULT (WINAPI *OnLeaveScript)(void *);
} IActiveScriptSite_MinVtbl;

static HRESULT WINAPI site_qi(void *t, REFIID r, void **o) { (void)r; *o = t; return S_OK; }
static ULONG WINAPI site_ref(void *t) { (void)t; return 1; }
static HRESULT WINAPI site_lcid(void *t, LCID *l) { (void)t; *l = 0x0409; return S_OK; }
static HRESULT WINAPI site_item(void *t, LPCOLESTR n, DWORD f, IUnknown **u, ITypeInfo **ti) { (void)t; (void)n; (void)f; (void)u; (void)ti; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT WINAPI site_ver(void *t, BSTR *b) { (void)t; *b = NULL; return E_NOTIMPL; }
static HRESULT WINAPI site_term(void *t, const VARIANT *v, const EXCEPINFO *e) { (void)t; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI site_state(void *t, DWORD s) { (void)t; (void)s; return S_OK; }
static HRESULT WINAPI site_err(void *t, void *e) { (void)t; (void)e; return S_OK; }
static HRESULT WINAPI site_enter(void *t) { (void)t; return S_OK; }
static HRESULT WINAPI site_leave(void *t) { (void)t; return S_OK; }
static const IActiveScriptSite_MinVtbl g_site_vt = {
    site_qi, site_ref, site_ref, site_lcid, site_item, site_ver, site_term, site_state, site_err, site_enter, site_leave
};

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetDispID)(void *, BSTR, DWORD, DISPID *);
    HRESULT (WINAPI *InvokeEx)(void *, DISPID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, void *);
} IDispatchEx_MinVtbl;
typedef struct { const IDispatchEx_MinVtbl *lpVtbl; } IDispatchEx_MinObj;

static void test_h81_dlk_05_script_dispatch(void)
{
    static const GUID kCLSID_JScript         = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6,0xD1,0x00,0xAA,0x00,0xBB,0xBB,0x58 } };
    static const GUID kIID_IActiveScript     = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
    static const GUID kIID_IActiveScriptParse32 = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
    static const GUID kIID_IActiveScriptParse64 = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97,0xEA,0xD5,0x2C,0xB4,0xD7,0x6D,0x17 } };
    static const GUID kIID_IDispatchEx       = { 0xA6EF9860, 0xC720, 0x11D0, { 0x93,0x37,0x00,0xA0,0xC9,0x0D,0xCA,0xA9 } };

    void *as = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_JScript, NULL, CLSCTX_INPROC_SERVER, &kIID_IActiveScript, &as);
    CHECK(hr == S_OK && as != NULL, "H81-DLK-05 CoCreateInstance(JScript) hr=0x%lx", (unsigned long)hr);
    if (!as) return;

    const IActiveScriptSite_MinVtbl *site = &g_site_vt;
    void **as_vt = *(void ***)as;
    typedef HRESULT (WINAPI *PFN_SetSite)(void *, void *);
    typedef HRESULT (WINAPI *PFN_SetState)(void *, DWORD);
    typedef HRESULT (WINAPI *PFN_Close)(void *);
    hr = ((PFN_SetSite)as_vt[3])(as, (void *)&site);
    CHECK(hr == S_OK, "H81-DLK-05 SetScriptSite hr=0x%lx", (unsigned long)hr);

    void *asp = NULL;
    hr = IUnknown_QueryInterface((IUnknown *)as,
                                 sizeof(void *) == 8 ? &kIID_IActiveScriptParse64 : &kIID_IActiveScriptParse32,
                                 &asp);
    CHECK(hr == S_OK && asp != NULL, "H81-DLK-05 QI IActiveScriptParse hr=0x%lx", (unsigned long)hr);
    if (!asp) { IUnknown_Release((IUnknown *)as); return; }

    void **asp_vt = *(void ***)asp;
    typedef HRESULT (WINAPI *PFN_InitNew)(void *);
    typedef HRESULT (WINAPI *PFN_Parse)(void *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
    CHECK(((PFN_InitNew)asp_vt[3])(asp) == S_OK, "H81-DLK-05 InitNew");
    CHECK(((PFN_SetState)as_vt[5])(as, 1 /* SCRIPTSTATE_STARTED */) == S_OK, "H81-DLK-05 SetScriptState");

    VARIANT res;
    VariantInit(&res);
    hr = ((PFN_Parse)asp_vt[5])(asp, L"({ a: 1 })", NULL, NULL, NULL, 0, 0, 0x20 /* SCRIPTTEXT_ISEXPRESSION */, &res, NULL);
    CHECK(hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal != NULL,
          "H81-DLK-05 ParseScriptText hr=0x%lx vt=%u", (unsigned long)hr, (unsigned)res.vt);

    if (hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal) {
        IDispatchEx_MinObj *dex = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)res.pdispVal, &kIID_IDispatchEx, (void **)&dex);
        CHECK(hr == S_OK && dex != NULL, "H81-DLK-05 QI IDispatchEx hr=0x%lx", (unsigned long)hr);
        if (dex) {
            /* ScriptDispatchObj::destroy pops props_ from back(), so p2 is released first (jumps), then retry releases p1! */
            FakeComObj o1, o2;
            fake_init(&o1, 0);
            fake_init(&o2, 1);

            const WCHAR *names[2] = { L"p1", L"p2" };
            FakeComObj *objs[2] = { &o1, &o2 };
            for (int i = 0; i < 2; i++) {
                BSTR bn = SysAllocString(names[i]);
                DISPID id = 0;
                hr = dex->lpVtbl->GetDispID(dex, bn, 2 /* fdexNameEnsure */, &id);
                SysFreeString(bn);
                CHECK(hr == S_OK, "H81-DLK-05 GetDispID %d hr=0x%lx", i, (unsigned long)hr);
                if (hr == S_OK) {
                    VARIANT arg;
                    VariantInit(&arg);
                    arg.vt = VT_UNKNOWN;
                    arg.punkVal = (IUnknown *)objs[i];
                    DISPID put_id = DISPID_PROPERTYPUT;
                    DISPPARAMS dp = { &arg, &put_id, 1, 1 };
                    hr = dex->lpVtbl->InvokeEx(dex, id, 0x0409, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
                    CHECK(hr == S_OK, "H81-DLK-05 InvokeEx put %d hr=0x%lx", i, (unsigned long)hr);
                }
            }
            /* Close engine and drop res.pdispVal so dex is the LAST reference to ScriptDispatchObj */
            ((PFN_Close)as_vt[7])(as);
            IUnknown_Release((IUnknown *)res.pdispVal);
            res.pdispVal = NULL;
            res.vt = VT_EMPTY;

            g_jump_armed = 1;
            int jumped = run_with_bare_jump(release_unk_call, dex);
            CHECK(jumped == 1, "H81-DLK-05 ScriptDispatchObj did not jump");
            drain_pending_undos();
            CHECK(o1.release_calls == 1 && o2.release_calls == 1,
                  "H81-DLK-05 ScriptDispatchObj o1=%ld o2=%ld (want 1,1)",
                  (long)o1.release_calls, (long)o2.release_calls);
        } else {
            ((PFN_Close)as_vt[7])(as);
            VariantClear(&res);
        }
    } else {
        ((PFN_Close)as_vt[7])(as);
    }

    IUnknown_Release((IUnknown *)asp);
    IUnknown_Release((IUnknown *)as);
}

int main(int argc, char **argv)
{
    if (argc >= 6 && !strcmp(argv[1], "--child-job")) {
        return run_job_child(argv[2], argv[3], argv[4], argv[5]);
    }

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_h81_dlk_03_named_job_exit();
    test_h81_dlk_01_schannel();
    test_h81_dlk_02_msctf();
    test_h81_d2d1_probes();
    test_h81_dlk_05_wsd_host();
    test_h81_dlk_05_editable_stream();
    test_h81_dlk_05_shell_dataobj();
    test_h81_dlk_05_dso_control();
    test_h81_dlk_05_uia_cache_req();
    test_h81_dlk_05_script_dispatch();

    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H81_P1_DLK_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H81_P1_DLK_1440 FAILED (%ld errors)\n", (long)g_fails);
    return 1;
}
