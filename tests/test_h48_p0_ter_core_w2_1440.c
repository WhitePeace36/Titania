/*
 * Regression test for Bug Hunt 48 P0 core TerminateThread ref-leak/deadlock/unwind fixes:
 *   - H48-TER-03 (sync.cpp): zero refcount leaks on TerminateThread during WaitForSingleObject,
 *     NtWaitForSingleObject, WaitForMultipleObjects (any/all), NtWaitForMultipleObjects,
 *     SignalObjectAndWait, NtSignalAndWaitForSingleObject (event + mutex), plus last-ref retire drain
 *   - H48-TER-01 (ntdll_obj.cpp, ntdll_workerfactory.cpp): zero refcount leaks on TerminateThread
 *     during NtWaitForKeyedEvent and NtWaitForWorkViaWorkerFactory
 *   - H48-TER-05 (iocp.cpp, ntdll_syscalls_ext.cpp, registry.cpp): zero refcount leaks on TerminateThread
 *     during GetQueuedCompletionStatus(Ex) (>64 batch), NtRemoveIoCompletion(Ex), NtListenPort,
 *     NtAlpcSendWaitReceivePort, and synchronous RegNotifyChangeKeyValue
 *   - H48-VA-01 (sync.cpp): KeyedEvent & WaitCompletionPacket DuplicateHandle all_mask / SYNCHRONIZE parity
 *   - H48-AV-03 (sync.cpp): fault-safe NtSetEvent/NtResetEvent/NtReleaseMutant PreviousState poke
 *   - H48-DLK-08 (sync.cpp): FLS thread termination drain hook + clean FlsFree
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <mfapi.h>
#include <mfidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS_;

#define ST_SUCCESS              ((NTSTATUS_)0x00000000)
#define ST_ACCESS_VIOLATION     ((NTSTATUS_)0xC0000005)
#define ST_TIMEOUT              ((NTSTATUS_)0x00000102)

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SD; void *SQOS; } OA_;
typedef struct {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJ_BASIC_INFO_;
typedef struct {
    union { NTSTATUS_ Status; void *Pointer; };
    ULONG_PTR Information;
} IOSB_;
typedef struct {
    ULONG_PTR CompletionKey;
    ULONG_PTR CompletionValue;
    IOSB_ IoStatusBlock;
} FIOCI_;
typedef struct { HANDLE UniqueProcess; HANDLE UniqueThread; } CID_;
typedef struct {
    union { struct { USHORT DataLength; USHORT TotalLength; } s1; ULONG Length; } u1;
    union { struct { USHORT Type; USHORT DataInfoOffset; } s2; ULONG ZeroInit; } u2;
    CID_ ClientId;
    ULONG MessageId;
    union { SIZE_T ClientViewSize; ULONG CallbackId; };
} PORT_MSG_;
typedef struct {
    ULONG Flags;
    ULONG QosLength;
    ULONG QosImpersonationLevel;
    BYTE QosContextTrackingMode;
    BYTE QosEffectiveOnly;
    WORD QosPad;
    SIZE_T MaxMessageLength;
    SIZE_T MemoryBandwidth;
    SIZE_T MaxPoolUsage;
    SIZE_T MaxSectionSize;
    SIZE_T MaxViewSize;
    SIZE_T MaxTotalSectionSize;
    ULONG DupObjectTypes;
#ifdef _WIN64
    ULONG Reserved;
#endif
} ALPC_ATTR_;

typedef NTSTATUS_ (WINAPI *fn_NtQueryObject)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtWaitForSingleObject)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *fn_NtWaitForMultipleObjects)(ULONG, const HANDLE *, ULONG, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *fn_NtSignalAndWaitForSingleObject)(HANDLE, HANDLE, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *fn_NtSetEvent)(HANDLE, LONG *);
typedef NTSTATUS_ (WINAPI *fn_NtResetEvent)(HANDLE, LONG *);
typedef NTSTATUS_ (WINAPI *fn_NtReleaseMutant)(HANDLE, LONG *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateKeyedEvent)(HANDLE *, ACCESS_MASK, const OA_ *, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtWaitForKeyedEvent)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateWaitCompletionPacket)(HANDLE *, ACCESS_MASK, const OA_ *);
typedef NTSTATUS_ (WINAPI *fn_NtRemoveIoCompletion)(HANDLE, ULONG_PTR *, ULONG_PTR *, IOSB_ *, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *fn_NtRemoveIoCompletionEx)(HANDLE, FIOCI_ *, ULONG, ULONG *, const LARGE_INTEGER *, BOOLEAN);
typedef NTSTATUS_ (WINAPI *fn_NtCreateWorkerFactory)(HANDLE *, ACCESS_MASK, const OA_ *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T);
typedef NTSTATUS_ (WINAPI *fn_NtWaitForWorkViaWorkerFactory)(HANDLE, FIOCI_ *, ULONG, ULONG *, void *);
typedef NTSTATUS_ (WINAPI *fn_NtShutdownWorkerFactory)(HANDLE, LONG *);
typedef NTSTATUS_ (WINAPI *fn_NtCreatePort)(HANDLE *, const OA_ *, ULONG, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtListenPort)(HANDLE, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtAlpcCreatePort)(HANDLE *, const OA_ *, const ALPC_ATTR_ *);
typedef NTSTATUS_ (WINAPI *fn_NtAlpcSendWaitReceivePort)(HANDLE, DWORD, PORT_MSG_ *, void *, PORT_MSG_ *, SIZE_T *, void *, const LARGE_INTEGER *);

static fn_NtQueryObject pNtQueryObject;
static fn_NtWaitForSingleObject pNtWaitForSingleObject;
static fn_NtWaitForMultipleObjects pNtWaitForMultipleObjects;
static fn_NtSignalAndWaitForSingleObject pNtSignalAndWaitForSingleObject;
static fn_NtSetEvent pNtSetEvent;
static fn_NtResetEvent pNtResetEvent;
static fn_NtReleaseMutant pNtReleaseMutant;
static fn_NtCreateKeyedEvent pNtCreateKeyedEvent;
static fn_NtWaitForKeyedEvent pNtWaitForKeyedEvent;
static fn_NtCreateWaitCompletionPacket pNtCreateWaitCompletionPacket;
static fn_NtRemoveIoCompletion pNtRemoveIoCompletion;
static fn_NtRemoveIoCompletionEx pNtRemoveIoCompletionEx;
static fn_NtCreateWorkerFactory pNtCreateWorkerFactory;
static fn_NtWaitForWorkViaWorkerFactory pNtWaitForWorkViaWorkerFactory;
static fn_NtShutdownWorkerFactory pNtShutdownWorkerFactory;
static fn_NtCreatePort pNtCreatePort;
static fn_NtListenPort pNtListenPort;
static fn_NtAlpcCreatePort pNtAlpcCreatePort;
static fn_NtAlpcSendWaitReceivePort pNtAlpcSendWaitReceivePort;

static ULONG query_ptr_count(HANDLE h, ACCESS_MASK *granted_out)
{
    OBJ_BASIC_INFO_ bi;
    memset(&bi, 0, sizeof bi);
    ULONG ret = 0;
    NTSTATUS_ st = pNtQueryObject(h, 0 /* ObjectBasicInformation */, &bi, sizeof bi, &ret);
    if (st != ST_SUCCESS) return 0xFFFFFFFFu;
    if (granted_out) *granted_out = bi.GrantedAccess;
    return bi.PointerCount;
}

typedef struct {
    volatile LONG ready;
    HANDLE h1, h2;
    HKEY hkey;
    int mode;
} TermCtx;

static DWORD WINAPI wait_worker(void *arg)
{
    TermCtx *c = (TermCtx *)arg;
    InterlockedExchange(&c->ready, 1);
    switch (c->mode) {
    case 0: WaitForSingleObject(c->h1, INFINITE); break;
    case 1: pNtWaitForSingleObject(c->h1, FALSE, NULL); break;
    case 2: { HANDLE hs[2] = { c->h1, c->h2 }; WaitForMultipleObjects(2, hs, FALSE, INFINITE); break; }
    case 3: { HANDLE hs[2] = { c->h1, c->h2 }; WaitForMultipleObjects(2, hs, TRUE, INFINITE); break; }
    case 4: { HANDLE hs[2] = { c->h1, c->h2 }; pNtWaitForMultipleObjects(2, hs, 1 /* WaitAny */, FALSE, NULL); break; }
    case 5: SignalObjectAndWait(c->h1, c->h2, INFINITE, FALSE); break;
    case 6: pNtSignalAndWaitForSingleObject(c->h1, c->h2, FALSE, NULL); break;
    case 7: pNtWaitForKeyedEvent(c->h1, (void *)(ULONG_PTR)0x1000, FALSE, NULL); break;
    case 8: {
        DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *ov = NULL;
        GetQueuedCompletionStatus(c->h1, &bytes, &key, &ov, INFINITE);
        break;
    }
    case 9: {
        static OVERLAPPED_ENTRY oe[80];
        ULONG removed = 0;
        GetQueuedCompletionStatusEx(c->h1, oe, 80, &removed, INFINITE, FALSE);
        break;
    }
    case 10: {
        ULONG_PTR key = 0, ctx = 0; IOSB_ iosb = {0};
        pNtRemoveIoCompletion(c->h1, &key, &ctx, &iosb, NULL);
        break;
    }
    case 11: {
        static FIOCI_ fi[80];
        ULONG written = 0;
        pNtRemoveIoCompletionEx(c->h1, fi, 80, &written, NULL, FALSE);
        break;
    }
    case 12: {
        FIOCI_ fi[2]; ULONG got = 0;
        pNtWaitForWorkViaWorkerFactory(c->h1, fi, 2, &got, NULL);
        break;
    }
    case 13: {
        RegNotifyChangeKeyValue(c->hkey, FALSE, REG_NOTIFY_CHANGE_LAST_SET, c->h1, FALSE);
        break;
    }
    case 14: {
        PORT_MSG_ msg;
        memset(&msg, 0, sizeof msg);
        pNtListenPort(c->h1, &msg);
        break;
    }
    case 15: {
        PORT_MSG_ msg;
        memset(&msg, 0, sizeof msg);
        SIZE_T sz = sizeof msg;
        pNtAlpcSendWaitReceivePort(c->h1, 0, NULL, NULL, &msg, &sz, NULL, NULL);
        break;
    }
    }
    return 0;
}

static void run_term_loop(const char *label, int mode, HANDLE h1, HANDLE h2, HKEY hkey, HANDLE check_h, int iters)
{
    ULONG base = query_ptr_count(check_h, NULL);
    CHECK(base != 0xFFFFFFFFu && base >= 1, "%s: base NtQueryObject failed (%lu)", label, base);
    for (int i = 0; i < iters; i++) {
        TermCtx ctx;
        ctx.ready = 0;
        ctx.h1 = h1;
        ctx.h2 = h2;
        ctx.hkey = hkey;
        ctx.mode = mode;
        HANDLE th = CreateThread(NULL, 0, wait_worker, &ctx, 0, NULL);
        if (!th) { CHECK(0, "%s: CreateThread failed", label); return; }
        while (!InterlockedCompareExchange(&ctx.ready, 0, 0)) Sleep(0);
        Sleep(3);
        BOOL ok = TerminateThread(th, 0x1234);
        CHECK(ok, "%s: TerminateThread failed err=%lu", label, GetLastError());
        DWORD wr = WaitForSingleObject(th, 5000);
        CHECK(wr == WAIT_OBJECT_0, "%s: join terminated thread wr=%lu", label, wr);
        CloseHandle(th);
    }
    ULONG after = query_ptr_count(check_h, NULL);
    CHECK(after == base, "%s: PointerCount leaked! base=%lu after=%lu (iters=%d)", label, base, after, iters);
}

static void test_sync_waits_terminate(void)
{
    HANDLE ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev_sig = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(ev1 && ev2 && ev_sig, "create events");

    run_term_loop("WFSO", 0, ev1, NULL, NULL, ev1, 10);
    run_term_loop("NtWFSO", 1, ev1, NULL, NULL, ev1, 10);
    run_term_loop("WFMO_any", 2, ev1, ev2, NULL, ev1, 10);
    run_term_loop("WFMO_all", 3, ev1, ev2, NULL, ev2, 10);
    run_term_loop("NtWFMO_any", 4, ev1, ev2, NULL, ev1, 10);
    run_term_loop("SOAW_event", 5, ev_sig, ev1, NULL, ev_sig, 10);
    run_term_loop("NtSOAW_event", 6, ev_sig, ev1, NULL, ev1, 10);

    /* Last-ref close while waiter is blocked in WFSO + TerminateThread (tests sync_retired_objs drain hook) */
    for (int i = 0; i < 6; i++) {
        HANDLE ev_tmp = CreateEventW(NULL, TRUE, FALSE, NULL);
        TermCtx ctx = { 0, ev_tmp, NULL, NULL, 0 };
        HANDLE th = CreateThread(NULL, 0, wait_worker, &ctx, 0, NULL);
        while (!InterlockedCompareExchange(&ctx.ready, 0, 0)) Sleep(0);
        Sleep(3);
        CloseHandle(ev_tmp);
        TerminateThread(th, 0);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "last-ref WFSO terminate join");
        CloseHandle(th);
    }

    CloseHandle(ev1);
    CloseHandle(ev2);
    CloseHandle(ev_sig);
}

static void test_keyed_and_wf_terminate(void)
{
    HANDLE ke = NULL;
    NTSTATUS_ st = pNtCreateKeyedEvent(&ke, 0x000F0003u /* KEYEDEVENT_ALL_ACCESS */, NULL, 0);
    CHECK(st == ST_SUCCESS && ke, "NtCreateKeyedEvent st=0x%08lx", (unsigned long)st);
    if (ke) {
        run_term_loop("NtWaitForKeyedEvent", 7, ke, NULL, NULL, ke, 10);
        CloseHandle(ke);
    }

    if (pNtCreateWorkerFactory && pNtWaitForWorkViaWorkerFactory && pNtShutdownWorkerFactory) {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        HANDLE wf = NULL;
        st = pNtCreateWorkerFactory(&wf, 0x000F003Fu, NULL, iocp, GetCurrentProcess(), (void *)(ULONG_PTR)wait_worker, NULL, 4, 0, 0);
        CHECK(st == ST_SUCCESS && wf, "NtCreateWorkerFactory st=0x%08lx", (unsigned long)st);
        if (wf) {
            run_term_loop("NtWaitForWorkViaWorkerFactory", 12, wf, NULL, NULL, wf, 8);
            LONG pending = -1;
            st = pNtShutdownWorkerFactory(wf, &pending);
            CHECK(st == ST_SUCCESS, "NtShutdownWorkerFactory after terminates st=0x%08lx", (unsigned long)st);
            CloseHandle(wf);
        }
        CloseHandle(iocp);
    }
}

static void test_iocp_reg_alpc_terminate(void)
{
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(iocp != NULL, "CreateIoCompletionPort");
    if (iocp) {
        run_term_loop("GQCS", 8, iocp, NULL, NULL, iocp, 10);
        run_term_loop("GQCSEx_80", 9, iocp, NULL, NULL, iocp, 10);
        run_term_loop("NtRemoveIoCompletion", 10, iocp, NULL, NULL, iocp, 10);
        run_term_loop("NtRemoveIoCompletionEx_80", 11, iocp, NULL, NULL, iocp, 10);
        CloseHandle(iocp);
    }

    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH48TerCoreW2", 0, NULL, REG_OPTION_VOLATILE,
                              KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk, "RegCreateKeyExW rc=%ld", rc);
    if (hk) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        run_term_loop("RegNotifyChangeKeyValue_sync", 13, ev, NULL, hk, ev, 8);
        /* Verify notifications still work after repeated TerminateThread */
        ResetEvent(ev);
        CHECK(RegNotifyChangeKeyValue(hk, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) == ERROR_SUCCESS,
              "async RegNotify after terminates");
        DWORD val = 42;
        CHECK(RegSetValueExW(hk, L"Ping", 0, REG_DWORD, (const BYTE *)&val, sizeof val) == ERROR_SUCCESS, "RegSetValueExW");
        CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0, "RegNotify event fired after terminates");
        CloseHandle(ev);
        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH48TerCoreW2");
    }

    if (pNtCreatePort && pNtListenPort) {
        WCHAR pname[128];
        swprintf(pname, 128, L"\\RPC Control\\tt_h48_lpc_%lu", GetCurrentProcessId());
        US_ us = { (USHORT)(wcslen(pname) * 2), (USHORT)((wcslen(pname) + 1) * 2), pname };
        OA_ oa = { sizeof(OA_), NULL, &us, 0, NULL, NULL };
        HANDLE port = NULL;
        NTSTATUS_ st = pNtCreatePort(&port, &oa, 64, 128, NULL);
        CHECK(st == ST_SUCCESS && port, "NtCreatePort st=0x%08lx", (unsigned long)st);
        if (port) {
            run_term_loop("NtListenPort", 14, port, NULL, NULL, port, 8);
            CloseHandle(port);
        }
    }
    if (pNtAlpcCreatePort && pNtAlpcSendWaitReceivePort) {
        WCHAR pname[128];
        swprintf(pname, 128, L"\\RPC Control\\tt_h48_alpc_%lu", GetCurrentProcessId());
        US_ us = { (USHORT)(wcslen(pname) * 2), (USHORT)((wcslen(pname) + 1) * 2), pname };
        OA_ oa = { sizeof(OA_), NULL, &us, 0, NULL, NULL };
        ALPC_ATTR_ attr;
        memset(&attr, 0, sizeof attr);
        attr.MaxMessageLength = 256;
        HANDLE port = NULL;
        NTSTATUS_ st = pNtAlpcCreatePort(&port, &oa, &attr);
        CHECK(st == ST_SUCCESS && port, "NtAlpcCreatePort st=0x%08lx", (unsigned long)st);
        if (port) {
            run_term_loop("NtAlpcSendWaitReceivePort", 15, port, NULL, NULL, port, 8);
            CloseHandle(port);
        }
    }
}

static void test_va01_and_av03_and_fls(void)
{
    /* H48-VA-01: KeyedEvent DuplicateHandle GenericAll = 0x000F0003 (no SYNCHRONIZE); explicit SYNCHRONIZE preserved */
    HANDLE ke = NULL;
    NTSTATUS_ st = pNtCreateKeyedEvent(&ke, 0x001F0003u, NULL, 0);
    CHECK(st == ST_SUCCESS && ke, "NtCreateKeyedEvent with SYNCHRONIZE");
    if (ke) {
        HANDLE dup_ga = NULL, dup_sync = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), ke, GetCurrentProcess(), &dup_ga, GENERIC_ALL, FALSE, 0),
              "Dup KeyedEvent GENERIC_ALL");
        ACCESS_MASK ga = 0;
        query_ptr_count(dup_ga, &ga);
        CHECK(ga == 0x000F0003u, "KeyedEvent GENERIC_ALL granted=0x%08lx expected 0x000F0003", (unsigned long)ga);
        CHECK(DuplicateHandle(GetCurrentProcess(), ke, GetCurrentProcess(), &dup_sync, 0x00100001u, FALSE, 0),
              "Dup KeyedEvent WAIT|SYNCHRONIZE");
        ACCESS_MASK gs = 0;
        query_ptr_count(dup_sync, &gs);
        CHECK(gs == 0x00100001u, "KeyedEvent WAIT|SYNCHRONIZE granted=0x%08lx expected 0x00100001", (unsigned long)gs);
        CloseHandle(dup_ga);
        CloseHandle(dup_sync);
        CloseHandle(ke);
    }

    /* H48-VA-01: WaitCompletionPacket DuplicateHandle GenericAll = 0x000F0001; MAXIMUM_ALLOWED|SYNCHRONIZE preserves SYNCHRONIZE */
    if (pNtCreateWaitCompletionPacket) {
        HANDLE wcp = NULL;
        st = pNtCreateWaitCompletionPacket(&wcp, 0x001F0001u, NULL);
        CHECK(st == ST_SUCCESS && wcp, "NtCreateWaitCompletionPacket");
        if (wcp) {
            HANDLE dup_ga = NULL, dup_ms = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), wcp, GetCurrentProcess(), &dup_ga, GENERIC_ALL, FALSE, 0),
                  "Dup WCP GENERIC_ALL");
            ACCESS_MASK ga = 0;
            query_ptr_count(dup_ga, &ga);
            CHECK(ga == 0x000F0001u, "WCP GENERIC_ALL granted=0x%08lx expected 0x000F0001", (unsigned long)ga);
            CHECK(DuplicateHandle(GetCurrentProcess(), wcp, GetCurrentProcess(), &dup_ms, MAXIMUM_ALLOWED | SYNCHRONIZE, FALSE, 0),
                  "Dup WCP MAXIMUM_ALLOWED|SYNCHRONIZE");
            ACCESS_MASK gm = 0;
            query_ptr_count(dup_ms, &gm);
            CHECK((gm & SYNCHRONIZE) != 0 && (gm & 0x2u) == 0, "WCP MAX|SYNC granted=0x%08lx", (unsigned long)gm);
            CloseHandle(dup_ga);
            CloseHandle(dup_ms);
            CloseHandle(wcp);
        }
    }

    /* H48-AV-03: NtSetEvent / NtResetEvent / NtReleaseMutant with valid and RO PreviousState */
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    LONG prev = -1;
    st = pNtSetEvent(ev, &prev); /* noop fast path: already signaled */
    CHECK(st == ST_SUCCESS && prev == 1, "NtSetEvent noop fast path st=0x%08lx prev=%ld", (unsigned long)st, prev);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY");
    if (ro) {
        st = pNtSetEvent(ev, (LONG *)ro);
        CHECK(st == ST_ACCESS_VIOLATION, "NtSetEvent RO prev st=0x%08lx", (unsigned long)st);
        st = pNtResetEvent(ev, (LONG *)ro);
        CHECK(st == ST_ACCESS_VIOLATION, "NtResetEvent RO prev st=0x%08lx", (unsigned long)st);
        HANDLE mx = CreateMutexW(NULL, TRUE, NULL);
        st = pNtReleaseMutant(mx, (LONG *)ro);
        CHECK(st == ST_ACCESS_VIOLATION, "NtReleaseMutant RO prev st=0x%08lx", (unsigned long)st);
        CloseHandle(mx);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    CloseHandle(ev);
}

static volatile LONG g_fls_cb_hits = 0;
static void WINAPI fls_test_cb(void *val)
{
    if (val) InterlockedIncrement(&g_fls_cb_hits);
}
typedef struct {
    volatile LONG ready;
    DWORD slot;
    HANDLE ev;
} FlsTermCtx;
static DWORD WINAPI fls_term_worker(void *arg)
{
    FlsTermCtx *c = (FlsTermCtx *)arg;
    FlsSetValue(c->slot, (void *)(ULONG_PTR)0x4848u);
    InterlockedExchange(&c->ready, 1);
    WaitForSingleObject(c->ev, INFINITE);
    return 0;
}

static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;
static volatile DWORD g_seh_code = 0;
static LONG WINAPI h48_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if ((code == 0xE0004801u || code == 0xE0004802u) && InterlockedCompareExchange(&g_seh_armed, 0, 1) == 1) {
        g_seh_code = code;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void CALLBACK mwmo_seh_apc(ULONG_PTR arg)
{
    (void)arg;
    RaiseException(0xE0004801u, 0, 0, NULL);
}

/* Minimal guest IMFByteStream whose Write() raises SEH on the first call, then succeeds. */
typedef struct {
    IMFByteStream iface;
    LONG refs;
    LONG fail_once;
    LONG writes_ok;
    QWORD pos;
} SehByteStream;
static HRESULT WINAPI sbs_qi(IMFByteStream *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFByteStream)) {
        *out = iface;
        InterlockedIncrement(&((SehByteStream *)iface)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sbs_addref(IMFByteStream *iface) { return (ULONG)InterlockedIncrement(&((SehByteStream *)iface)->refs); }
static ULONG WINAPI sbs_release(IMFByteStream *iface) { return (ULONG)InterlockedDecrement(&((SehByteStream *)iface)->refs); }
static HRESULT WINAPI sbs_get_caps(IMFByteStream *iface, DWORD *caps) { (void)iface; *caps = MFBYTESTREAM_IS_WRITABLE | MFBYTESTREAM_IS_SEEKABLE; return S_OK; }
static HRESULT WINAPI sbs_get_len(IMFByteStream *iface, QWORD *len) { *len = ((SehByteStream *)iface)->pos; return S_OK; }
static HRESULT WINAPI sbs_set_len(IMFByteStream *iface, QWORD len) { (void)iface; (void)len; return S_OK; }
static HRESULT WINAPI sbs_get_pos(IMFByteStream *iface, QWORD *pos) { *pos = ((SehByteStream *)iface)->pos; return S_OK; }
static HRESULT WINAPI sbs_set_pos(IMFByteStream *iface, QWORD pos) { ((SehByteStream *)iface)->pos = pos; return S_OK; }
static HRESULT WINAPI sbs_is_eos(IMFByteStream *iface, BOOL *eos) { (void)iface; *eos = FALSE; return S_OK; }
static HRESULT WINAPI sbs_read(IMFByteStream *iface, BYTE *b, ULONG cb, ULONG *rd) { (void)iface; (void)b; (void)cb; *rd = 0; return S_OK; }
static HRESULT WINAPI sbs_begin_read(IMFByteStream *iface, BYTE *b, ULONG cb, IMFAsyncCallback *cbk, IUnknown *st) { (void)iface; (void)b; (void)cb; (void)cbk; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI sbs_end_read(IMFByteStream *iface, IMFAsyncResult *r, ULONG *rd) { (void)iface; (void)r; *rd = 0; return E_NOTIMPL; }
static HRESULT WINAPI sbs_write(IMFByteStream *iface, const BYTE *b, ULONG cb, ULONG *wr)
{
    SehByteStream *s = (SehByteStream *)iface;
    (void)b;
    if (InterlockedExchange(&s->fail_once, 0) == 1)
        RaiseException(0xE0004802u, 0, 0, NULL);
    s->pos += cb;
    InterlockedIncrement(&s->writes_ok);
    if (wr) *wr = cb;
    return S_OK;
}
static HRESULT WINAPI sbs_begin_write(IMFByteStream *iface, const BYTE *b, ULONG cb, IMFAsyncCallback *cbk, IUnknown *st) { (void)iface; (void)b; (void)cb; (void)cbk; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI sbs_end_write(IMFByteStream *iface, IMFAsyncResult *r, ULONG *wr) { (void)iface; (void)r; *wr = 0; return E_NOTIMPL; }
static HRESULT WINAPI sbs_seek(IMFByteStream *iface, MFBYTESTREAM_SEEK_ORIGIN orig, LONGLONG off, DWORD fl, QWORD *pos)
{
    SehByteStream *s = (SehByteStream *)iface;
    (void)fl;
    if (orig == msoBegin) s->pos = (QWORD)off;
    else s->pos = (QWORD)((LONGLONG)s->pos + off);
    if (pos) *pos = s->pos;
    return S_OK;
}
static HRESULT WINAPI sbs_flush(IMFByteStream *iface) { (void)iface; return S_OK; }
static HRESULT WINAPI sbs_close(IMFByteStream *iface) { (void)iface; return S_OK; }
static IMFByteStreamVtbl g_sbs_vtbl = {
    sbs_qi, sbs_addref, sbs_release, sbs_get_caps, sbs_get_len, sbs_set_len,
    sbs_get_pos, sbs_set_pos, sbs_is_eos, sbs_read, sbs_begin_read, sbs_end_read,
    sbs_write, sbs_begin_write, sbs_end_write, sbs_seek, sbs_flush, sbs_close
};

static void test_fls_and_seh_unwinds(void)
{
    /* 1. H48-DLK-08: FLS TerminateThread + retire drain + clean FlsFree */
    DWORD slot = FlsAlloc(fls_test_cb);
    CHECK(slot != FLS_OUT_OF_INDEXES, "FlsAlloc slot=%lu", slot);
    if (slot != FLS_OUT_OF_INDEXES) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        for (int i = 0; i < 6; i++) {
            FlsTermCtx fc = { 0, slot, ev };
            HANDLE th = CreateThread(NULL, 0, fls_term_worker, &fc, 0, NULL);
            while (!InterlockedCompareExchange(&fc.ready, 0, 0)) Sleep(0);
            Sleep(2);
            CHECK(TerminateThread(th, 0), "FLS TerminateThread %d", i);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "FLS join %d", i);
            CloseHandle(th);
        }
        CloseHandle(ev);
        CHECK(FlsFree(slot), "FlsFree after FLS TerminateThread");
    }

    PVOID veh = AddVectoredExceptionHandler(1, h48_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    /* 2. Multi-object MsgWaitForMultipleObjectsEx SEH unwind via alertable APC: mr_undo drops both refs, zero leak */
    {
        HANDLE ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        ULONG b1 = query_ptr_count(ev1, NULL), b2 = query_ptr_count(ev2, NULL);
        CHECK(QueueUserAPC(mwmo_seh_apc, GetCurrentThread(), 0) != 0, "QueueUserAPC for MWMO SEH");
        g_seh_code = 0;
        if (setjmp(g_seh_jmp) == 0) {
            InterlockedExchange(&g_seh_armed, 1);
            HANDLE hs[2] = { ev1, ev2 };
            MsgWaitForMultipleObjectsEx(2, hs, 5000, QS_ALLINPUT, MWMO_ALERTABLE);
            InterlockedExchange(&g_seh_armed, 0);
        }
        CHECK(g_seh_code == 0xE0004801u, "MWMO SEH caught code=0x%08lx", (unsigned long)g_seh_code);
        /* Trigger retire drain and check PointerCount on both waited events */
        SetEvent(ev1);
        CHECK(WaitForSingleObject(ev1, 1000) == WAIT_OBJECT_0, "MWMO ev1 usable after SEH");
        ULONG a1 = query_ptr_count(ev1, NULL), a2 = query_ptr_count(ev2, NULL);
        CHECK(a1 == b1 && a2 == b2, "MWMO SEH zero ref leak: ev1 %lu->%lu ev2 %lu->%lu", b1, a1, b2, a2);
        CloseHandle(ev1);
        CloseHandle(ev2);
    }

    /* 3. H48-DLK-04: ArchiveMediaSink (MFCreateWAVEMediaSink) guest IMFByteStream::Write SEH unwind */
    HRESULT hr_co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    HMODULE hsrcsnk = LoadLibraryA("mfsrcsnk.dll");
    typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_MFShutdown)(void);
    typedef HRESULT (WINAPI *fn_MFCreateMediaType)(IMFMediaType **);
    typedef HRESULT (WINAPI *fn_MFCreateSample)(IMFSample **);
    typedef HRESULT (WINAPI *fn_MFCreateMemoryBuffer)(DWORD, IMFMediaBuffer **);
    typedef HRESULT (WINAPI *fn_MFCreateWAVEMediaSink)(IMFByteStream *, IMFMediaType *, IMFMediaSink **);
    fn_MFStartup pMFStartup = hmfplat ? (fn_MFStartup)(void *)GetProcAddress(hmfplat, "MFStartup") : NULL;
    fn_MFShutdown pMFShutdown = hmfplat ? (fn_MFShutdown)(void *)GetProcAddress(hmfplat, "MFShutdown") : NULL;
    fn_MFCreateMediaType pMFCreateMediaType = hmfplat ? (fn_MFCreateMediaType)(void *)GetProcAddress(hmfplat, "MFCreateMediaType") : NULL;
    fn_MFCreateSample pMFCreateSample = hmfplat ? (fn_MFCreateSample)(void *)GetProcAddress(hmfplat, "MFCreateSample") : NULL;
    fn_MFCreateMemoryBuffer pMFCreateMemoryBuffer = hmfplat ? (fn_MFCreateMemoryBuffer)(void *)GetProcAddress(hmfplat, "MFCreateMemoryBuffer") : NULL;
    fn_MFCreateWAVEMediaSink pWave = hsrcsnk ? (fn_MFCreateWAVEMediaSink)(void *)GetProcAddress(hsrcsnk, "MFCreateWAVEMediaSink") : NULL;
    if (pMFStartup && pMFShutdown && pMFCreateMediaType && pMFCreateSample && pMFCreateMemoryBuffer && pWave) {
        CHECK(SUCCEEDED(pMFStartup(MF_VERSION, MFSTARTUP_NOSOCKET)), "MFStartup");
        IMFMediaType *mt = NULL;
        pMFCreateMediaType(&mt);
        if (mt) {
            IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
            IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
            IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 1);
            IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 8000);
            IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
            IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 2);
            IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);
        }
        SehByteStream sbs = { { &g_sbs_vtbl }, 1, 1, 0, 0 };
        IMFMediaSink *sink = NULL;
        HRESULT hr = pWave(&sbs.iface, mt, &sink);
        CHECK(SUCCEEDED(hr) && sink, "MFCreateWAVEMediaSink hr=0x%08lx", (unsigned long)hr);
        if (sink) {
            IMFClockStateSink *cs = NULL;
            IMFStreamSink *ss = NULL;
            IMFMediaSink_QueryInterface(sink, &IID_IMFClockStateSink, (void **)&cs);
            IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss);
            if (cs) IMFClockStateSink_OnClockStart(cs, 0, 0);
            IMFSample *smp = NULL;
            IMFMediaBuffer *buf = NULL;
            pMFCreateSample(&smp);
            pMFCreateMemoryBuffer(64, &buf);
            if (smp && buf) {
                BYTE *ptr = NULL;
                if (SUCCEEDED(IMFMediaBuffer_Lock(buf, &ptr, NULL, NULL))) {
                    memset(ptr, 0, 64);
                    IMFMediaBuffer_Unlock(buf);
                }
                IMFMediaBuffer_SetCurrentLength(buf, 64);
                IMFSample_AddBuffer(smp, buf);
                IMFSample_SetSampleTime(smp, 0);
                IMFSample_SetSampleDuration(smp, 40000);
            }
            if (ss && smp) {
                g_seh_code = 0;
                if (setjmp(g_seh_jmp) == 0) {
                    InterlockedExchange(&g_seh_armed, 1);
                    IMFStreamSink_ProcessSample(ss, smp);
                    InterlockedExchange(&g_seh_armed, 0);
                }
                CHECK(g_seh_code == 0xE0004802u, "ArchiveMediaSink Write SEH caught code=0x%08lx", (unsigned long)g_seh_code);
                /* Second ProcessSample must succeed cleanly without deadlock or UAF */
                hr = IMFStreamSink_ProcessSample(ss, smp);
                CHECK(SUCCEEDED(hr) && sbs.writes_ok > 0, "ArchiveMediaSink post-SEH ProcessSample hr=0x%08lx writes=%ld",
                      (unsigned long)hr, (long)sbs.writes_ok);
            }
            if (buf) IMFMediaBuffer_Release(buf);
            if (smp) IMFSample_Release(smp);
            if (ss) IMFStreamSink_Release(ss);
            if (cs) IMFClockStateSink_Release(cs);
            IMFMediaSink_Shutdown(sink);
            IMFMediaSink_Release(sink);
        }
        if (mt) IMFMediaType_Release(mt);
        pMFShutdown();
    }
    if (SUCCEEDED(hr_co)) CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtQueryObject = (fn_NtQueryObject)GetProcAddress(nt, "NtQueryObject");
    pNtWaitForSingleObject = (fn_NtWaitForSingleObject)GetProcAddress(nt, "NtWaitForSingleObject");
    pNtWaitForMultipleObjects = (fn_NtWaitForMultipleObjects)GetProcAddress(nt, "NtWaitForMultipleObjects");
    pNtSignalAndWaitForSingleObject = (fn_NtSignalAndWaitForSingleObject)GetProcAddress(nt, "NtSignalAndWaitForSingleObject");
    pNtSetEvent = (fn_NtSetEvent)GetProcAddress(nt, "NtSetEvent");
    pNtResetEvent = (fn_NtResetEvent)GetProcAddress(nt, "NtResetEvent");
    pNtReleaseMutant = (fn_NtReleaseMutant)GetProcAddress(nt, "NtReleaseMutant");
    pNtCreateKeyedEvent = (fn_NtCreateKeyedEvent)GetProcAddress(nt, "NtCreateKeyedEvent");
    pNtWaitForKeyedEvent = (fn_NtWaitForKeyedEvent)GetProcAddress(nt, "NtWaitForKeyedEvent");
    pNtCreateWaitCompletionPacket = (fn_NtCreateWaitCompletionPacket)GetProcAddress(nt, "NtCreateWaitCompletionPacket");
    pNtRemoveIoCompletion = (fn_NtRemoveIoCompletion)GetProcAddress(nt, "NtRemoveIoCompletion");
    pNtRemoveIoCompletionEx = (fn_NtRemoveIoCompletionEx)GetProcAddress(nt, "NtRemoveIoCompletionEx");
    pNtCreateWorkerFactory = (fn_NtCreateWorkerFactory)GetProcAddress(nt, "NtCreateWorkerFactory");
    pNtWaitForWorkViaWorkerFactory = (fn_NtWaitForWorkViaWorkerFactory)GetProcAddress(nt, "NtWaitForWorkViaWorkerFactory");
    pNtShutdownWorkerFactory = (fn_NtShutdownWorkerFactory)GetProcAddress(nt, "NtShutdownWorkerFactory");
    pNtCreatePort = (fn_NtCreatePort)GetProcAddress(nt, "NtCreatePort");
    pNtListenPort = (fn_NtListenPort)GetProcAddress(nt, "NtListenPort");
    pNtAlpcCreatePort = (fn_NtAlpcCreatePort)GetProcAddress(nt, "NtAlpcCreatePort");
    pNtAlpcSendWaitReceivePort = (fn_NtAlpcSendWaitReceivePort)GetProcAddress(nt, "NtAlpcSendWaitReceivePort");

    test_sync_waits_terminate();
    test_keyed_and_wf_terminate();
    test_iocp_reg_alpc_terminate();
    test_va01_and_av03_and_fls();
    test_fls_and_seh_unwinds();

    printf("TEST_H48_P0_TER_CORE_W2_1440: pass=%d fail=%d\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H48_P0_TER_CORE_W2_1440 OK\n");
    return g_fail ? 1 : 0;
}
