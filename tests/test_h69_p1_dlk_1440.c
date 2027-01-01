/* Regression test for Bug Hunt 69 Domain 1 (H69-DLK-01..04):
 *  1. H69-DLK-01: CallMutex::lock_blocking() TerminateThread post-CAS/pre-~NoStop deadlock &
 *     FUTEX_WAKE relay (LdrLockLoaderLock, IMFAttributes::LockStore, RtlTraceDatabaseLock + TraceDbRef).
 *  2. H69-DLK-02: always_inline UnwindUndo-member gates (ClipShmGate, ClipOpenGate, CredWriteGate,
 *     DosDevWriteGate) — concurrent access + nested UnwindUndo (CredWrite -> choose_backend).
 *  3. H69-DLK-03: Host-only TT_RETIRE_DRAIN_HOOKs in wmi.cpp and shell_ext.cpp — unrelated
 *     ReadFile/CloseHandle/TerminateThread must NEVER synchronously invoke guest COM Release()/SetStatus().
 *  4. H69-DLK-04: OOM-guarded locked paths in gdi_text, msi_ext (IDT export escaping), and dirwatch.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <wbemcli.h>
#include <wincred.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void *vt_slot(void *obj, int idx) { return (*(void ***)obj)[idx]; }
static ULONG com_rel(void *obj) { return ((ULONG (WINAPI *)(void *))vt_slot(obj, 2))(obj); }

/* =========================================================================
 * 1a. H69-DLK-01: LdrLockLoaderLock TerminateThread + FUTEX_WAKE relay
 * ========================================================================= */
typedef LONG (WINAPI *pLdrLockLoaderLock)(ULONG, ULONG *, ULONG_PTR *);
typedef LONG (WINAPI *pLdrUnlockLoaderLock)(ULONG, ULONG_PTR);

static pLdrLockLoaderLock g_ldr_lock = NULL;
static pLdrUnlockLoaderLock g_ldr_unlock = NULL;

typedef struct {
    HANDLE ready_ev;
    HANDLE go_ev;
    volatile LONG acquired;
} LdrWaitCtx;

static DWORD WINAPI ldr_waiter_proc(LPVOID arg)
{
    LdrWaitCtx *c = (LdrWaitCtx *)arg;
    ULONG_PTR cookie = 0;
    SetEvent(c->ready_ev);
    if (WaitForSingleObject(c->go_ev, 5000) != WAIT_OBJECT_0) return 1;
    if (g_ldr_lock(0, NULL, &cookie) == 0) {
        InterlockedExchange(&c->acquired, 1);
        g_ldr_unlock(0, cookie);
    }
    return 0;
}

static void test_dlk01_loader_lock(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    g_ldr_lock = (pLdrLockLoaderLock)(void *)GetProcAddress(ntdll, "LdrLockLoaderLock");
    g_ldr_unlock = (pLdrUnlockLoaderLock)(void *)GetProcAddress(ntdll, "LdrUnlockLoaderLock");
    CHECK(g_ldr_lock && g_ldr_unlock, "LdrLockLoaderLock/Unlock exports");
    if (!g_ldr_lock || !g_ldr_unlock) return;

    for (int r = 0; r < 16; r++) {
        HANDLE go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        LdrWaitCtx c1 = { CreateEventA(NULL, TRUE, FALSE, NULL), go_ev, 0 };
        LdrWaitCtx c2 = { CreateEventA(NULL, TRUE, FALSE, NULL), go_ev, 0 };
        /* Spawn waiters before taking the loader lock so DLL_THREAD_ATTACH completes before they block on g_ldr_lock. */
        HANDLE t1 = CreateThread(NULL, 0, ldr_waiter_proc, &c1, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, ldr_waiter_proc, &c2, 0, NULL);
        CHECK(go_ev && t1 && t2, "round %d: CreateThread", r);
        if (go_ev && t1 && t2) {
            CHECK(WaitForSingleObject(c1.ready_ev, 2000) == WAIT_OBJECT_0, "round %d: c1 ready", r);
            CHECK(WaitForSingleObject(c2.ready_ev, 2000) == WAIT_OBJECT_0, "round %d: c2 ready", r);
            ULONG_PTR cookie = 0;
            LONG st = g_ldr_lock(0, NULL, &cookie);
            CHECK(st == 0, "round %d: main LdrLockLoaderLock st=0x%lx", r, (unsigned long)st);
            SetEvent(go_ev);
            Sleep(5);
            if ((r & 1) == 0) {
                /* Even rounds: TerminateThread(t1) while blocked in CallMutex::lock_blocking_slow() */
                TerminateThread(t1, 0xDEAD);
                DWORD w1 = WaitForSingleObject(t1, 5000);
                CHECK(w1 == WAIT_OBJECT_0, "round %d: t1 terminate wait=%lu", r, (unsigned long)w1);
                g_ldr_unlock(0, cookie);
                DWORD w2 = WaitForSingleObject(t2, 5000);
                CHECK(w2 == WAIT_OBJECT_0 && c2.acquired == 1,
                      "round %d: t2 must acquire loader lock after t1 TerminateThread (w2=%lu acq=%ld)",
                      r, (unsigned long)w2, (long)c2.acquired);
            } else {
                /* Odd rounds: SuspendThread(t1) + unlock tests FUTEX_WAKE relay to t2 before ResumeThread(t1) */
                SuspendThread(t1);
                g_ldr_unlock(0, cookie);
                DWORD w2 = WaitForSingleObject(t2, 5000);
                CHECK(w2 == WAIT_OBJECT_0 && c2.acquired == 1,
                      "round %d: t2 must acquire loader lock while t1 suspended (w2=%lu acq=%ld)",
                      r, (unsigned long)w2, (long)c2.acquired);
                ResumeThread(t1);
                DWORD w1 = WaitForSingleObject(t1, 5000);
                CHECK(w1 == WAIT_OBJECT_0 && c1.acquired == 1,
                      "round %d: t1 resume acquire (w1=%lu acq=%ld)", r, (unsigned long)w1, (long)c1.acquired);
            }
            CloseHandle(t1);
            CloseHandle(t2);
        } else {
            if (go_ev) SetEvent(go_ev);
            if (t1) { WaitForSingleObject(t1, 2000); CloseHandle(t1); }
            if (t2) { WaitForSingleObject(t2, 2000); CloseHandle(t2); }
        }
        if (go_ev) CloseHandle(go_ev);
        CloseHandle(c1.ready_ev);
        CloseHandle(c2.ready_ev);
    }

    /* Final non-blocking try-lock check to confirm loader lock is free */
    ULONG disp = 0;
    ULONG_PTR cookie = 0;
    LONG st = g_ldr_lock(2 /* LDR_LOCK_LOADER_LOCK_FLAG_TRY_ONLY */, &disp, &cookie);
    CHECK(st == 0 && disp == 1, "loader lock free after stress (st=0x%lx disp=%lu)", (unsigned long)st, (unsigned long)disp);
    if (st == 0 && disp == 1) g_ldr_unlock(0, cookie);
}

/* =========================================================================
 * 1b. H69-DLK-01: IMFAttributes::LockStore TerminateThread + FUTEX_WAKE relay
 * ========================================================================= */
typedef HRESULT (WINAPI *pMFCreateAttributes)(void **, UINT32);
typedef HRESULT (WINAPI *pAttrLockStore)(void *);
typedef HRESULT (WINAPI *pAttrUnlockStore)(void *);
typedef HRESULT (WINAPI *pAttrGetCount)(void *, UINT32 *);

typedef struct {
    void *attr;
    HANDLE ready_ev;
    volatile LONG acquired;
} MfWaitCtx;

static DWORD WINAPI mf_waiter_proc(LPVOID arg)
{
    MfWaitCtx *c = (MfWaitCtx *)arg;
    SetEvent(c->ready_ev);
    if (SUCCEEDED(((pAttrLockStore)vt_slot(c->attr, 28))(c->attr))) {
        InterlockedExchange(&c->acquired, 1);
        ((pAttrUnlockStore)vt_slot(c->attr, 29))(c->attr);
    }
    return 0;
}

static DWORD WINAPI mf_getcount_waiter_proc(LPVOID arg)
{
    MfWaitCtx *c = (MfWaitCtx *)arg;
    UINT32 cnt = 0;
    SetEvent(c->ready_ev);
    if (SUCCEEDED(((pAttrGetCount)vt_slot(c->attr, 30))(c->attr, &cnt)))
        InterlockedExchange(&c->acquired, 1);
    return 0;
}

static void test_dlk01_mf_attr_lock(void)
{
    HMODULE mf = LoadLibraryA("mfplat.dll");
    CHECK(mf != NULL, "LoadLibrary mfplat.dll");
    if (!mf) return;
    pMFCreateAttributes pCreate = (pMFCreateAttributes)(void *)GetProcAddress(mf, "MFCreateAttributes");
    CHECK(pCreate != NULL, "MFCreateAttributes export");
    if (!pCreate) { FreeLibrary(mf); return; }

    void *attr = NULL;
    HRESULT hr = pCreate(&attr, 4);
    CHECK(SUCCEEDED(hr) && attr != NULL, "MFCreateAttributes hr=0x%lx", (unsigned long)hr);
    if (!attr) { FreeLibrary(mf); return; }

    for (int r = 0; r < 24; r++) {
        hr = ((pAttrLockStore)vt_slot(attr, 28))(attr);
        CHECK(SUCCEEDED(hr), "round %d: main LockStore hr=0x%lx", r, (unsigned long)hr);

        MfWaitCtx c1 = { attr, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
        MfWaitCtx c2 = { attr, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
        HANDLE t1 = CreateThread(NULL, 0, (r % 3 == 2) ? mf_getcount_waiter_proc : mf_waiter_proc, &c1, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, mf_waiter_proc, &c2, 0, NULL);
        CHECK(t1 && t2, "round %d: mf CreateThread", r);
        if (t1 && t2) {
            WaitForSingleObject(c1.ready_ev, 2000);
            WaitForSingleObject(c2.ready_ev, 2000);
            Sleep(5);
            if (r % 3 == 0) {
                /* Kill t1 while blocked in LockStore -> CallMutex::lock_blocking_slow() */
                TerminateThread(t1, 1);
                CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0, "round %d: mf t1 term", r);
                ((pAttrUnlockStore)vt_slot(attr, 29))(attr);
                DWORD w2 = WaitForSingleObject(t2, 5000);
                CHECK(w2 == WAIT_OBJECT_0 && c2.acquired == 1,
                      "round %d: mf t2 after term (w2=%lu acq=%ld)", r, (unsigned long)w2, (long)c2.acquired);
            } else if (r % 3 == 1) {
                /* Suspend t1 while blocked -> unlock must relay FUTEX_WAKE to t2 */
                SuspendThread(t1);
                ((pAttrUnlockStore)vt_slot(attr, 29))(attr);
                DWORD w2 = WaitForSingleObject(t2, 5000);
                CHECK(w2 == WAIT_OBJECT_0 && c2.acquired == 1,
                      "round %d: mf t2 while t1 suspended (w2=%lu acq=%ld)", r, (unsigned long)w2, (long)c2.acquired);
                ResumeThread(t1);
                DWORD w1 = WaitForSingleObject(t1, 5000);
                CHECK(w1 == WAIT_OBJECT_0 && c1.acquired == 1,
                      "round %d: mf t1 resume (w1=%lu acq=%ld)", r, (unsigned long)w1, (long)c1.acquired);
            } else {
                /* Race UnlockStore against TerminateThread(t1 in GetCount) — tests post-CAS/~NoStop window */
                ((pAttrUnlockStore)vt_slot(attr, 29))(attr);
                TerminateThread(t1, 1);
                CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0, "round %d: mf t1 race term", r);
                DWORD w2 = WaitForSingleObject(t2, 5000);
                CHECK(w2 == WAIT_OBJECT_0 && c2.acquired == 1,
                      "round %d: mf t2 after race (w2=%lu acq=%ld)", r, (unsigned long)w2, (long)c2.acquired);
            }
            CloseHandle(t1);
            CloseHandle(t2);
        } else {
            ((pAttrUnlockStore)vt_slot(attr, 29))(attr);
            if (t1) CloseHandle(t1);
            if (t2) CloseHandle(t2);
        }
        CloseHandle(c1.ready_ev);
        CloseHandle(c2.ready_ev);
    }

    CHECK(SUCCEEDED(((pAttrLockStore)vt_slot(attr, 28))(attr)), "final LockStore");
    CHECK(SUCCEEDED(((pAttrUnlockStore)vt_slot(attr, 29))(attr)), "final UnlockStore");
    com_rel(attr);
    FreeLibrary(mf);
}

/* =========================================================================
 * 1c. H69-DLK-01: RtlTraceDatabaseLock TerminateThread + TraceDbRef guard
 * ========================================================================= */
typedef void *(WINAPI *pRtlTraceDbCreate)(ULONG, SIZE_T, ULONG, ULONG, void *);
typedef BOOLEAN (WINAPI *pRtlTraceDbBool)(void *);

static pRtlTraceDbBool g_tdb_lock = NULL;
static pRtlTraceDbBool g_tdb_unlock = NULL;
static pRtlTraceDbBool g_tdb_validate = NULL;

typedef struct {
    void *db;
    HANDLE ready_ev;
    volatile LONG acquired;
} TraceWaitCtx;

static DWORD WINAPI trace_waiter_proc(LPVOID arg)
{
    TraceWaitCtx *c = (TraceWaitCtx *)arg;
    SetEvent(c->ready_ev);
    if (g_tdb_lock(c->db)) {
        InterlockedExchange(&c->acquired, 1);
        g_tdb_unlock(c->db);
    }
    return 0;
}

static DWORD WINAPI trace_validate_waiter_proc(LPVOID arg)
{
    TraceWaitCtx *c = (TraceWaitCtx *)arg;
    SetEvent(c->ready_ev);
    if (g_tdb_validate(c->db))
        InterlockedExchange(&c->acquired, 1);
    return 0;
}

static void test_dlk01_trace_db(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pRtlTraceDbCreate pCreate = (pRtlTraceDbCreate)(void *)GetProcAddress(ntdll, "RtlTraceDatabaseCreate");
    pRtlTraceDbBool pDestroy = (pRtlTraceDbBool)(void *)GetProcAddress(ntdll, "RtlTraceDatabaseDestroy");
    g_tdb_validate = (pRtlTraceDbBool)(void *)GetProcAddress(ntdll, "RtlTraceDatabaseValidate");
    g_tdb_lock = (pRtlTraceDbBool)(void *)GetProcAddress(ntdll, "RtlTraceDatabaseLock");
    g_tdb_unlock = (pRtlTraceDbBool)(void *)GetProcAddress(ntdll, "RtlTraceDatabaseUnlock");
    CHECK(pCreate && pDestroy && g_tdb_validate && g_tdb_lock && g_tdb_unlock, "RtlTraceDatabase* exports");
    if (!pCreate || !pDestroy || !g_tdb_validate || !g_tdb_lock || !g_tdb_unlock) return;

    void *db = pCreate(16, 0, 0, 0, NULL);
    CHECK(db != NULL, "RtlTraceDatabaseCreate");
    if (!db) return;

    for (int r = 0; r < 24; r++) {
        CHECK(g_tdb_lock(db) == TRUE, "round %d: main RtlTraceDatabaseLock", r);
        TraceWaitCtx c1 = { db, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
        TraceWaitCtx c2 = { db, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
        HANDLE t1 = CreateThread(NULL, 0, (r % 3 == 2) ? trace_validate_waiter_proc : trace_waiter_proc, &c1, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, trace_waiter_proc, &c2, 0, NULL);
        if (t1 && t2) {
            WaitForSingleObject(c1.ready_ev, 2000);
            WaitForSingleObject(c2.ready_ev, 2000);
            Sleep(5);
            if (r % 3 == 0) {
                /* Terminate t1 while blocked inside RtlTraceDatabaseLock (tests CallEntry + TraceDbRef undo) */
                TerminateThread(t1, 1);
                CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0, "round %d: trace t1 term", r);
                g_tdb_unlock(db);
                DWORD w2 = WaitForSingleObject(t2, 5000);
                CHECK(w2 == WAIT_OBJECT_0 && c2.acquired == 1,
                      "round %d: trace t2 after term (w2=%lu acq=%ld)", r, (unsigned long)w2, (long)c2.acquired);
            } else if (r % 3 == 1) {
                /* Suspend t1 while blocked -> unlock relays FUTEX_WAKE to t2 */
                SuspendThread(t1);
                g_tdb_unlock(db);
                DWORD w2 = WaitForSingleObject(t2, 5000);
                CHECK(w2 == WAIT_OBJECT_0 && c2.acquired == 1,
                      "round %d: trace t2 while t1 suspended (w2=%lu acq=%ld)", r, (unsigned long)w2, (long)c2.acquired);
                ResumeThread(t1);
                DWORD w1 = WaitForSingleObject(t1, 5000);
                CHECK(w1 == WAIT_OBJECT_0 && c1.acquired == 1,
                      "round %d: trace t1 resume (w1=%lu acq=%ld)", r, (unsigned long)w1, (long)c1.acquired);
            } else {
                /* Race unlock against TerminateThread(t1 in RtlTraceDatabaseValidate) — never holds lock in guest code */
                g_tdb_unlock(db);
                TerminateThread(t1, 1);
                CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0, "round %d: trace t1 race term", r);
                DWORD w2 = WaitForSingleObject(t2, 5000);
                CHECK(w2 == WAIT_OBJECT_0 && c2.acquired == 1,
                      "round %d: trace t2 after race (w2=%lu acq=%ld)", r, (unsigned long)w2, (long)c2.acquired);
            }
            CloseHandle(t1);
            CloseHandle(t2);
        } else {
            g_tdb_unlock(db);
            if (t1) CloseHandle(t1);
            if (t2) CloseHandle(t2);
        }
        CloseHandle(c1.ready_ev);
        CloseHandle(c2.ready_ev);
    }

    CHECK(g_tdb_validate(db) == TRUE, "RtlTraceDatabaseValidate after TerminateThread stress");
    CHECK(pDestroy(db) == TRUE, "RtlTraceDatabaseDestroy after TerminateThread stress");
}

/* =========================================================================
 * 2. H69-DLK-02: CredWriteGate, ClipShmGate, ClipOpenGate, DosDevWriteGate
 * ========================================================================= */
static DWORD WINAPI cred_worker_proc(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    WCHAR target[64];
    swprintf(target, 64, L"TitaniaH69Dlk02_%d", id);
    BYTE secret[8] = { 'h', '6', '9', '_', 'd', 'l', 'k', (BYTE)('0' + id) };
    for (int i = 0; i < 12; i++) {
        CREDENTIALW c;
        memset(&c, 0, sizeof(c));
        c.Type = CRED_TYPE_GENERIC;
        c.TargetName = target;
        c.CredentialBlobSize = sizeof(secret);
        c.CredentialBlob = secret;
        c.Persist = CRED_PERSIST_LOCAL_MACHINE;
        c.UserName = L"user";
        if (!CredWriteW(&c, 0)) return 1;
        PCREDENTIALW out = NULL;
        if (!CredReadW(target, CRED_TYPE_GENERIC, 0, &out)) return 2;
        if (out->CredentialBlobSize != sizeof(secret) || memcmp(out->CredentialBlob, secret, sizeof(secret)) != 0) {
            CredFree(out);
            return 3;
        }
        CredFree(out);
        if (!CredDeleteW(target, CRED_TYPE_GENERIC, 0)) return 4;
    }
    return 0;
}

static DWORD WINAPI clip_worker_proc(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    for (int i = 0; i < 16; i++) {
        if (OpenClipboard(NULL)) {
            EmptyClipboard();
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
            if (hg) {
                char *p = (char *)GlobalLock(hg);
                if (p) {
                    snprintf(p, 16, "h69-%d-%d", id, i);
                    GlobalUnlock(hg);
                    if (!SetClipboardData(CF_TEXT, hg)) GlobalFree(hg);
                } else {
                    GlobalFree(hg);
                }
            }
            CloseClipboard();
        }
        Sleep(1);
    }
    return 0;
}

static void test_dlk02_gates(void)
{
    /* CredWriteGate: concurrent CredWrite/Read/Delete (first call also exercises choose_backend nested UnwindUndo) */
    HANDLE ct[2];
    ct[0] = CreateThread(NULL, 0, cred_worker_proc, (LPVOID)1, 0, NULL);
    ct[1] = CreateThread(NULL, 0, cred_worker_proc, (LPVOID)2, 0, NULL);
    CHECK(ct[0] && ct[1], "cred worker threads");
    if (ct[0] && ct[1]) {
        DWORD w = WaitForMultipleObjects(2, ct, TRUE, 10000);
        CHECK(w == WAIT_OBJECT_0, "cred workers timed out (%lu)", (unsigned long)w);
        DWORD ec0 = 99, ec1 = 99;
        GetExitCodeThread(ct[0], &ec0);
        GetExitCodeThread(ct[1], &ec1);
        CHECK(ec0 == 0 && ec1 == 0, "cred worker exit codes %lu / %lu", (unsigned long)ec0, (unsigned long)ec1);
    }
    if (ct[0]) CloseHandle(ct[0]);
    if (ct[1]) CloseHandle(ct[1]);

    /* ClipOpenGate + ClipShmGate: concurrent OpenClipboard/EmptyClipboard/SetClipboardData/CloseClipboard + listener */
    HWND hwnd = CreateWindowExA(0, "STATIC", "h69clip", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, GetModuleHandleA(NULL), NULL);
    if (hwnd) AddClipboardFormatListener(hwnd);
    HANDLE clt[2];
    clt[0] = CreateThread(NULL, 0, clip_worker_proc, (LPVOID)1, 0, NULL);
    clt[1] = CreateThread(NULL, 0, clip_worker_proc, (LPVOID)2, 0, NULL);
    CHECK(clt[0] && clt[1], "clip worker threads");
    if (clt[0] && clt[1]) {
        DWORD w = WaitForMultipleObjects(2, clt, TRUE, 10000);
        CHECK(w == WAIT_OBJECT_0, "clip workers timed out (%lu)", (unsigned long)w);
    }
    if (clt[0]) CloseHandle(clt[0]);
    if (clt[1]) CloseHandle(clt[1]);
    if (hwnd) {
        RemoveClipboardFormatListener(hwnd);
        DestroyWindow(hwnd);
    }

    /* DosDevWriteGate: DefineDosDeviceW / QueryDosDeviceW / remove */
    WCHAR qbuf[260];
    CHECK(DefineDosDeviceW(0, L"H69DlkTestDev", L"\\??\\C:\\Windows"), "DefineDosDeviceW add");
    DWORD qn = QueryDosDeviceW(L"H69DlkTestDev", qbuf, 260);
    CHECK(qn > 0, "QueryDosDeviceW len=%lu", (unsigned long)qn);
    CHECK(DefineDosDeviceW(DDD_REMOVE_DEFINITION, L"H69DlkTestDev", NULL), "DefineDosDeviceW remove");
}

/* =========================================================================
 * 3a. H69-DLK-03: shell_ext ThreadUndoManager retire must NOT run in ReadFile/CloseHandle
 * ========================================================================= */
static volatile LONG g_in_unrelated_io = 0;

typedef struct {
    void **vt;
    volatile LONG refs;
    volatile LONG released_during_io;
    volatile LONG release_calls;
    BOOL throw_on_release;
} ProbeUndoUnit;

static HRESULT WINAPI puu_qi(ProbeUndoUnit *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { InterlockedIncrement(&o->refs); *out = o; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI puu_addref(ProbeUndoUnit *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI puu_release(ProbeUndoUnit *o)
{
    if (InterlockedCompareExchange(&g_in_unrelated_io, 0, 0) != 0)
        InterlockedIncrement(&o->released_during_io);
    InterlockedIncrement(&o->release_calls);
    LONG r = InterlockedDecrement(&o->refs);
    if (o->throw_on_release) RaiseException(0xE0006901u, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI puu_do(ProbeUndoUnit *o, void *m) { (void)o; (void)m; return S_OK; }
static HRESULT WINAPI puu_desc(ProbeUndoUnit *o, WCHAR **b) { (void)o; if (b) *b = SysAllocString(L"h69"); return S_OK; }
static HRESULT WINAPI puu_type(ProbeUndoUnit *o, GUID *g, LONG *id) { (void)o; if (g) memset(g, 0, sizeof(*g)); if (id) *id = 1; return S_OK; }
static HRESULT WINAPI puu_nextadd(ProbeUndoUnit *o) { (void)o; return S_OK; }
static void *g_puu_vt[7] = {
    (void *)puu_qi, (void *)puu_addref, (void *)puu_release,
    (void *)puu_do, (void *)puu_desc, (void *)puu_type, (void *)puu_nextadd
};

typedef HRESULT (WINAPI *pGetUndoMgr)(void **, BOOL);
static pGetUndoMgr g_get_um = NULL;

static DWORD WINAPI undo_retire_thread(LPVOID arg)
{
    ProbeUndoUnit *unit = (ProbeUndoUnit *)arg;
    void *um = NULL;
    if (SUCCEEDED(g_get_um(&um, TRUE)) && um) {
        typedef HRESULT (WINAPI *add_t)(void *, void *);
        ((add_t)vt_slot(um, 5))(um, unit);
        com_rel(um); /* drops caller ref; TLS ref remains until pthread_key dtor retires um */
    }
    return 0;
}

static void trigger_unrelated_io(void)
{
    HANDLE r = NULL, w = NULL;
    if (CreatePipe(&r, &w, NULL, 0)) {
        char buf[8] = "h69";
        DWORD n = 0;
        WriteFile(w, buf, 3, &n, NULL);
        ReadFile(r, buf, 3, &n, NULL);
        CloseHandle(r);
        CloseHandle(w);
    }
}

static void test_dlk03_shell_retire(void)
{
    HMODULE hsh = LoadLibraryA("shell32.dll");
    CHECK(hsh != NULL, "LoadLibrary shell32.dll");
    if (!hsh) return;
    g_get_um = (pGetUndoMgr)(void *)GetProcAddress(hsh, "SHELL32_SHGetThreadUndoManager");
    CHECK(g_get_um != NULL, "SHELL32_SHGetThreadUndoManager export");
    if (!g_get_um) { FreeLibrary(hsh); return; }

    ProbeUndoUnit u1 = { g_puu_vt, 1, 0, 0, FALSE };
    HANDLE th = CreateThread(NULL, 0, undo_retire_thread, &u1, 0, NULL);
    CHECK(th != NULL, "undo_retire_thread 1");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    /* Allow host pthread_key dtor (undo_tls_dtor) to finish retiring ThreadUndoManager before I/O check */
    Sleep(40);

    /* Trigger tt_retire_obj_drain() via unrelated ReadFile/WriteFile/CloseHandle */
    InterlockedExchange(&g_in_unrelated_io, 1);
    for (int i = 0; i < 8; i++) trigger_unrelated_io();
    InterlockedExchange(&g_in_unrelated_io, 0);

    CHECK(u1.released_during_io == 0, "H69-DLK-03 shell: IOleUndoUnit::Release must NOT run during ReadFile/CloseHandle (got %ld)",
          (long)u1.released_during_io);
    CHECK(u1.release_calls == 0 && u1.refs == 2,
          "H69-DLK-03 shell: retired undo manager should wait for shell COM entrypoint (calls=%ld refs=%ld)",
          (long)u1.release_calls, (long)u1.refs);

    /* Now drain on shell COM entrypoint (retry briefly in case host pthread TSD dtor is still finishing) */
    for (int i = 0; i < 50 && InterlockedCompareExchange(&u1.release_calls, 0, 0) == 0; i++) {
        void *um = NULL;
        g_get_um(&um, FALSE);
        if (um) com_rel(um);
        if (InterlockedCompareExchange(&u1.release_calls, 0, 0) == 0) Sleep(10);
    }
    CHECK(u1.release_calls == 1 && u1.refs == 1,
          "H69-DLK-03 shell: SHGetThreadUndoManager drained retired undo manager (calls=%ld refs=%ld)",
          (long)u1.release_calls, (long)u1.refs);

    /* SEH-throwing guest IOleUndoUnit::Release must not escape SHGetThreadUndoManager or skip a second retired manager */
    ProbeUndoUnit u_throw = { g_puu_vt, 1, 0, 0, TRUE };
    ProbeUndoUnit u2 = { g_puu_vt, 1, 0, 0, FALSE };
    HANDLE th2 = CreateThread(NULL, 0, undo_retire_thread, &u2, 0, NULL);
    if (th2) { WaitForSingleObject(th2, 5000); CloseHandle(th2); }
    HANDLE th3 = CreateThread(NULL, 0, undo_retire_thread, &u_throw, 0, NULL);
    if (th3) { WaitForSingleObject(th3, 5000); CloseHandle(th3); }
    Sleep(40);
    for (int i = 0; i < 50 && (InterlockedCompareExchange(&u_throw.release_calls, 0, 0) == 0 ||
                                InterlockedCompareExchange(&u2.release_calls, 0, 0) == 0); i++) {
        void *um = NULL;
        g_get_um(&um, FALSE);
        if (um) com_rel(um);
        if (InterlockedCompareExchange(&u_throw.release_calls, 0, 0) == 0 ||
            InterlockedCompareExchange(&u2.release_calls, 0, 0) == 0) Sleep(10);
    }
    CHECK(u_throw.release_calls == 1 && u2.release_calls == 1,
          "H69-DLK-03 shell SEH guard: throw_calls=%ld u2_calls=%ld",
          (long)u_throw.release_calls, (long)u2.release_calls);

    FreeLibrary(hsh);
}

/* =========================================================================
 * 3b. H69-DLK-03: WMI retire drain hook must NOT call guest IWbemObjectSink::Release()
 * ========================================================================= */
typedef struct {
    IWbemObjectSinkVtbl *lpVtbl;
    volatile LONG refs;
    volatile DWORD worker_tid;
    HANDLE entered_ev;
    HANDLE hold_ev;
    volatile LONG released_on_main_io;
    DWORD main_tid;
} ProbeWbemSink;

static HRESULT WINAPI ws_qi(IWbemObjectSink *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWbemObjectSink)) {
        InterlockedIncrement(&((ProbeWbemSink *)s)->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ws_addref(IWbemObjectSink *s) { return (ULONG)InterlockedIncrement(&((ProbeWbemSink *)s)->refs); }
static ULONG WINAPI ws_release(IWbemObjectSink *s)
{
    ProbeWbemSink *p = (ProbeWbemSink *)s;
    if (GetCurrentThreadId() == p->main_tid && InterlockedCompareExchange(&g_in_unrelated_io, 0, 0) != 0)
        InterlockedIncrement(&p->released_on_main_io);
    return (ULONG)InterlockedDecrement(&p->refs);
}
static HRESULT WINAPI ws_ind(IWbemObjectSink *s, LONG n, IWbemClassObject **o)
{
    ProbeWbemSink *p = (ProbeWbemSink *)s;
    (void)n; (void)o;
    InterlockedExchange((volatile LONG *)&p->worker_tid, (LONG)GetCurrentThreadId());
    SetEvent(p->entered_ev);
    WaitForSingleObject(p->hold_ev, 5000);
    return S_OK;
}
static HRESULT WINAPI ws_stat(IWbemObjectSink *s, LONG f, HRESULT h, BSTR str, IWbemClassObject *o)
{
    ProbeWbemSink *p = (ProbeWbemSink *)s;
    (void)f; (void)h; (void)str; (void)o;
    if (InterlockedCompareExchange((volatile LONG *)&p->worker_tid, (LONG)GetCurrentThreadId(), 0) == 0) {
        SetEvent(p->entered_ev);
        WaitForSingleObject(p->hold_ev, 5000);
    }
    return S_OK;
}
static IWbemObjectSinkVtbl g_ws_vtbl = { ws_qi, ws_addref, ws_release, ws_ind, ws_stat };

static void test_dlk03_wmi_retire(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    IWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc != NULL, "CoCreateInstance WbemLocator hr=0x%lx", (unsigned long)hr);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(SUCCEEDED(hr) && svc != NULL, "ConnectServer hr=0x%lx", (unsigned long)hr);
    if (!svc) { IWbemLocator_Release(loc); return; }

    ProbeWbemSink sink;
    memset(&sink, 0, sizeof(sink));
    sink.lpVtbl = &g_ws_vtbl;
    sink.refs = 1;
    sink.entered_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    sink.hold_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    sink.main_tid = GetCurrentThreadId();

    BSTR lang = SysAllocString(L"WQL");
    BSTR query = SysAllocString(L"SELECT * FROM Win32_OperatingSystem");
    hr = IWbemServices_ExecQueryAsync(svc, lang, query, 0, NULL, (IWbemObjectSink *)&sink);
    SysFreeString(lang);
    SysFreeString(query);
    CHECK(SUCCEEDED(hr), "ExecQueryAsync hr=0x%lx", (unsigned long)hr);

    if (SUCCEEDED(hr)) {
        DWORD w = WaitForSingleObject(sink.entered_ev, 5000);
        CHECK(w == WAIT_OBJECT_0 && sink.worker_tid != 0, "WMI worker entered sink (w=%lu tid=%lu)",
              (unsigned long)w, (unsigned long)sink.worker_tid);
        if (w == WAIT_OBJECT_0 && sink.worker_tid != 0) {
            HANDLE hW = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, sink.worker_tid);
            CHECK(hW != NULL, "OpenThread WMI worker");
            if (hW) {
                /* Kill WMI worker mid-job -> wmi_worker_pool_undo retires active_job and marks g_wmi_async_drain_hook */
                TerminateThread(hW, 0);
                WaitForSingleObject(hW, 5000);
                CloseHandle(hW);
            }
        }

        /* Unrelated ReadFile/CloseHandle triggers tt_retire_obj_drain(); must NOT call sink.Release on main thread */
        InterlockedExchange(&g_in_unrelated_io, 1);
        for (int i = 0; i < 8; i++) trigger_unrelated_io();
        InterlockedExchange(&g_in_unrelated_io, 0);

        CHECK(sink.released_on_main_io == 0,
              "H69-DLK-03 WMI: IWbemObjectSink::Release must NOT run synchronously inside ReadFile/CloseHandle (got %ld)",
              (long)sink.released_on_main_io);

        /* Wait for respawned WMI worker (or CancelAsyncCall entrypoint) to drain retired job and release sink */
        for (int i = 0; i < 100 && InterlockedCompareExchange(&sink.refs, 0, 0) > 1; i++) Sleep(20);
        if (InterlockedCompareExchange(&sink.refs, 0, 0) > 1)
            IWbemServices_CancelAsyncCall(svc, (IWbemObjectSink *)&sink);
        CHECK(InterlockedCompareExchange(&sink.refs, 0, 0) == 1,
              "H69-DLK-03 WMI: retired sink ref must drop cleanly back to 1 (got %ld)", (long)sink.refs);
    }

    SetEvent(sink.hold_ev);
    CloseHandle(sink.entered_ev);
    CloseHandle(sink.hold_ev);
    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
    CoUninitialize();
}

/* =========================================================================
 * 4. H69-DLK-04: GDI unicode ranges, MSI IDT export escaping, dirwatch replace
 * ========================================================================= */
static void test_dlk04_gdi_msi_dirwatch(void)
{
    /* GDI: GetFontUnicodeRanges (exercises ensure_glyphset_ms + collect_unicode_ranges) */
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC");
    if (hdc) {
        DWORD sz = GetFontUnicodeRanges(hdc, NULL);
        CHECK(sz >= sizeof(GLYPHSET), "GetFontUnicodeRanges size=%lu", (unsigned long)sz);
        if (sz >= sizeof(GLYPHSET)) {
            GLYPHSET *gs = (GLYPHSET *)calloc(1, sz);
            if (gs) {
                gs->cbThis = sz;
                DWORD got = GetFontUnicodeRanges(hdc, gs);
                CHECK(got == sz && gs->cRanges > 0 && gs->cGlyphsSupported > 0,
                      "GetFontUnicodeRanges fill got=%lu ranges=%lu glyphs=%lu",
                      (unsigned long)got, (unsigned long)gs->cRanges, (unsigned long)gs->cGlyphsSupported);
                free(gs);
            }
        }
        DeleteDC(hdc);
    }

    /* MSI: MsiDatabaseExportW with TryBuf + escaped \t/\r/\n fields */
    WCHAR tmp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    WCHAR work_dir[MAX_PATH];
    swprintf(work_dir, MAX_PATH, L"%sh69_dlk_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(work_dir, NULL);

    HMODULE hMsi = LoadLibraryA("msi.dll");
    CHECK(hMsi != NULL, "LoadLibrary msi.dll");
    if (hMsi) {
        typedef UINT (WINAPI *pOpenDbW)(LPCWSTR, LPCWSTR, DWORD *);
        typedef UINT (WINAPI *pOpenViewW)(DWORD, LPCWSTR, DWORD *);
        typedef UINT (WINAPI *pViewExec)(DWORD, DWORD);
        typedef UINT (WINAPI *pDbExportW)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR);
        typedef UINT (WINAPI *pCloseH)(DWORD);
        pOpenDbW fOpenDb = (pOpenDbW)(void *)GetProcAddress(hMsi, "MsiOpenDatabaseW");
        pOpenViewW fOpenView = (pOpenViewW)(void *)GetProcAddress(hMsi, "MsiDatabaseOpenViewW");
        pViewExec fExec = (pViewExec)(void *)GetProcAddress(hMsi, "MsiViewExecute");
        pDbExportW fExport = (pDbExportW)(void *)GetProcAddress(hMsi, "MsiDatabaseExportW");
        pCloseH fClose = (pCloseH)(void *)GetProcAddress(hMsi, "MsiCloseHandle");
        CHECK(fOpenDb && fOpenView && fExec && fExport && fClose, "msi exports");
        if (fOpenDb && fOpenView && fExec && fExport && fClose) {
            WCHAR db_path[MAX_PATH];
            swprintf(db_path, MAX_PATH, L"%s\\test.msi", work_dir);
            DWORD hdb = 0;
            UINT r = fOpenDb(db_path, (LPCWSTR)(uintptr_t)4 /* MSIDBOPEN_CREATEDIRECT */, &hdb);
            CHECK(r == ERROR_SUCCESS && hdb != 0, "MsiOpenDatabaseW r=%u", r);
            if (r == ERROR_SUCCESS && hdb) {
                DWORD hv = 0;
                r = fOpenView(hdb, L"CREATE TABLE `Notes` (`Id` CHAR(32) NOT NULL, `Val` CHAR(255) PRIMARY KEY `Id`)", &hv);
                if (r == ERROR_SUCCESS) { fExec(hv, 0); fClose(hv); }
                hv = 0;
                r = fOpenView(hdb, L"INSERT INTO `Notes` (`Id`, `Val`) VALUES ('k1', 'a\tb\rc\nd')", &hv);
                CHECK(r == ERROR_SUCCESS, "MSI INSERT view r=%u", r);
                if (r == ERROR_SUCCESS) { r = fExec(hv, 0); CHECK(r == ERROR_SUCCESS, "MSI INSERT exec r=%u", r); fClose(hv); }
                r = fExport(hdb, L"Notes", work_dir, L"Notes.idt");
                CHECK(r == ERROR_SUCCESS, "MsiDatabaseExportW r=%u", r);
                fClose(hdb);

                WCHAR idt_path[MAX_PATH];
                swprintf(idt_path, MAX_PATH, L"%s\\Notes.idt", work_dir);
                HANDLE hf = CreateFileW(idt_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                CHECK(hf != INVALID_HANDLE_VALUE, "open exported Notes.idt");
                if (hf != INVALID_HANDLE_VALUE) {
                    char buf[512];
                    DWORD got = 0;
                    ReadFile(hf, buf, sizeof(buf) - 1, &got, NULL);
                    buf[got] = '\0';
                    CloseHandle(hf);
                    CHECK(strstr(buf, "k1\ta\x10" "b\x11" "c\x19" "d\r\n") != NULL,
                          "Notes.idt escaped row content mismatch (got=%lu)", (unsigned long)got);
                }
                DeleteFileW(idt_path);
            }
            DeleteFileW(db_path);
        }
        FreeLibrary(hMsi);
    }

    /* Dirwatch: ReadDirectoryChangesW across MoveFileExW replace (exercises below_root_sv + dirwatch_mark_begin/end) */
    HANDLE hdir = CreateFileW(work_dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hdir != INVALID_HANDLE_VALUE, "open watch dir");
    if (hdir != INVALID_HANDLE_VALUE) {
        WCHAR f1[MAX_PATH], f2[MAX_PATH];
        swprintf(f1, MAX_PATH, L"%s\\src_long_name_for_heap_string_check.txt", work_dir);
        swprintf(f2, MAX_PATH, L"%s\\dst_long_name_for_heap_string_check.txt", work_dir);
        HANDLE hf1 = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf1 != INVALID_HANDLE_VALUE) CloseHandle(hf1);
        HANDLE hf2 = CreateFileW(f2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf2 != INVALID_HANDLE_VALUE) CloseHandle(hf2);

        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        BYTE nbuf[1024];
        DWORD bytes = 0;
        BOOL ok = ReadDirectoryChangesW(hdir, nbuf, sizeof(nbuf), TRUE,
                                        FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE,
                                        NULL, &ov, NULL);
        CHECK(ok, "ReadDirectoryChangesW start err=%lu", (unsigned long)GetLastError());
        if (ok) {
            CHECK(MoveFileExW(f1, f2, MOVEFILE_REPLACE_EXISTING), "MoveFileExW replace err=%lu", (unsigned long)GetLastError());
            DWORD w = WaitForSingleObject(ov.hEvent, 5000);
            CHECK(w == WAIT_OBJECT_0, "dirwatch notification wait=%lu", (unsigned long)w);
            if (w == WAIT_OBJECT_0) {
                CHECK(GetOverlappedResult(hdir, &ov, &bytes, FALSE) && bytes > 0,
                      "dirwatch GetOverlappedResult bytes=%lu", (unsigned long)bytes);
            }
        }
        CloseHandle(ov.hEvent);
        CloseHandle(hdir);
        DeleteFileW(f1);
        DeleteFileW(f2);
    }
    RemoveDirectoryW(work_dir);
}

int main(void)
{
    test_dlk01_loader_lock();
    test_dlk01_mf_attr_lock();
    test_dlk01_trace_db();
    test_dlk02_gates();
    test_dlk03_shell_retire();
    test_dlk03_wmi_retire();
    test_dlk04_gdi_msi_dirwatch();

    if (g_fail) {
        fprintf(stderr, "TEST_H69_P1_DLK_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H69_P1_DLK_1440 OK\n");
    return 0;
}
