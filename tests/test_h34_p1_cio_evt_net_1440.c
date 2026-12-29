/*
 * Bug Hunt 34 P1/P2 regression test (w1440-h34-p1-cio-evt-net):
 *   1. H34-CIO-04: eventlog.cpp CRS-1 durability (init, record-before-header sync,
 *      atomic front-reclaim via temp+sync+rename, atomic ClearEventLogW, close check,
 *      concurrent reader/writer consistency, errno preservation).
 *   2. H34-ABI-06: eventlog.cpp O_NOFOLLOW on internal .evt and mirror .evtx opens
 *      (symlink at C:\Windows\System32\winevt\Logs\<log>.evtx is not followed).
 *   3. H34-CIO-05 + H34-CIO-07: EINTR-resilient wake eventfd/pipe signal & drain
 *      in webservices_channel.cpp (listener_wake / listener_drain_wake_pipe),
 *      dirwatch.cpp (wake_signal / wake_drain), and orpc.cpp (STA efd_signal / efd_drain)
 *      under active SIG_SUSPEND signal storms (SuspendThread/ResumeThread).
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <webservices.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt " (gle=%lu)\n", __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fails++; \
    } \
} while (0)

/* ============================================================================
 * Helper: SIG_SUSPEND storm thread to inject EINTR into target threads
 * ============================================================================ */
typedef struct {
    HANDLE target;
    volatile LONG stop;
    volatile LONG pulses;
} StormCtx;

static DWORD WINAPI storm_proc(void *arg)
{
    StormCtx *c = (StormCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (SuspendThread(c->target) != (DWORD)-1) {
            InterlockedIncrement(&c->pulses);
            ResumeThread(c->target);
        }
        Sleep(1);
    }
    return 0;
}

static HANDLE start_storm(HANDLE target, StormCtx *ctx)
{
    ctx->target = target;
    ctx->stop = 0;
    ctx->pulses = 0;
    return CreateThread(NULL, 0, storm_proc, ctx, 0, NULL);
}

static void stop_storm(HANDLE th, StormCtx *ctx)
{
    if (!th) return;
    InterlockedExchange(&ctx->stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
}

/* ============================================================================
 * 1. H34-CIO-04: eventlog.cpp CRS-1 durability, atomic front-reclaim, clear,
 *    concurrent reader/writer consistency, and CRT errno preservation
 * ============================================================================ */
typedef struct {
    volatile LONG stop;
    volatile LONG reads;
    volatile LONG corrupt;
} EvtReaderCtx;

static DWORD WINAPI evt_reader_proc(void *arg)
{
    EvtReaderCtx *ctx = (EvtReaderCtx *)arg;
    HANDLE h = OpenEventLogW(NULL, L"H34EvtTest");
    if (!h) { InterlockedIncrement(&ctx->corrupt); return 1; }
    BYTE buf[8192];
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        DWORD cnt = 0, oldest = 0;
        if (!GetNumberOfEventLogRecords(h, &cnt) || !GetOldestEventLogRecord(h, &oldest)) {
            DWORD e = GetLastError();
            if (e == 1500 /* ERROR_EVENTLOG_FILE_CORRUPT */) InterlockedIncrement(&ctx->corrupt);
            continue;
        }
        if (cnt > 0) {
            DWORD rd = 0, need = 0;
            BOOL ok = ReadEventLogW(h, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, oldest, buf, sizeof buf, &rd, &need);
            if (!ok) {
                DWORD e = GetLastError();
                if (e == 1500 /* ERROR_EVENTLOG_FILE_CORRUPT */) InterlockedIncrement(&ctx->corrupt);
            } else {
                InterlockedIncrement(&ctx->reads);
            }
        }
        Sleep(0);
    }
    CloseEventLog(h);
    return 0;
}

static void test_eventlog_durability(void)
{
    const WCHAR *keyPath = L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\H34EvtTest";
    HKEY hk = NULL, hsrc = NULL;
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, keyPath, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS,
          "RegCreateKeyExW H34EvtTest");
    if (!hk) return;

    DWORD maxSize = 65536;   /* 64 KiB minimum: triggers front reclaim quickly */
    DWORD retention = 0;     /* overwrite as needed */
    CHECK(RegSetValueExW(hk, L"MaxSize", 0, REG_DWORD, (const BYTE *)&maxSize, sizeof maxSize) == ERROR_SUCCESS,
          "Set MaxSize");
    CHECK(RegSetValueExW(hk, L"Retention", 0, REG_DWORD, (const BYTE *)&retention, sizeof retention) == ERROR_SUCCESS,
          "Set Retention");
    CHECK(RegCreateKeyExW(hk, L"H34EvtSrc", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hsrc, NULL) == ERROR_SUCCESS,
          "Create H34EvtSrc");
    if (hsrc) RegCloseKey(hsrc);
    RegCloseKey(hk);

    /* Verify errno preservation across eventlog operations */
    errno = EACCES;
    HANDLE hlog = OpenEventLogW(NULL, L"H34EvtTest");
    CHECK(hlog != NULL, "OpenEventLogW H34EvtTest");
    CHECK(errno == EACCES, "OpenEventLogW preserved errno=%d", errno);

    errno = EACCES;
    HANDLE hsrcLog = RegisterEventSourceW(NULL, L"H34EvtSrc");
    CHECK(hsrcLog != NULL, "RegisterEventSourceW H34EvtSrc");
    CHECK(errno == EACCES, "RegisterEventSourceW preserved errno=%d", errno);
    if (!hlog || !hsrcLog) {
        if (hlog) CloseEventLog(hlog);
        if (hsrcLog) DeregisterEventSource(hsrcLog);
        return;
    }

    errno = EACCES;
    CHECK(ClearEventLogW(hlog, NULL), "initial ClearEventLogW");
    CHECK(errno == EACCES, "ClearEventLogW preserved errno=%d", errno);

    DWORD cnt = 99, oldest = 99;
    errno = EACCES;
    CHECK(GetNumberOfEventLogRecords(hlog, &cnt) && cnt == 0, "empty count=%lu", (unsigned long)cnt);
    CHECK(GetOldestEventLogRecord(hlog, &oldest) && oldest == 0, "empty oldest=%lu", (unsigned long)oldest);
    CHECK(errno == EACCES, "counts preserved errno=%d", errno);

    /* Start concurrent reader while writing > 100 KiB to force multiple atomic front-reclaims */
    EvtReaderCtx rctx = { 0, 0, 0 };
    HANDLE rth = CreateThread(NULL, 0, evt_reader_proc, &rctx, 0, NULL);

    BYTE payload[2400];
    for (size_t i = 0; i < sizeof payload; i++) payload[i] = (BYTE)((i * 37u) ^ 0x5Au);
    const WCHAR *strs[1] = { L"H34-CIO-04 durability record" };

    for (DWORD i = 0; i < 48; i++) {
        payload[0] = (BYTE)i;
        errno = EACCES;
        CHECK(ReportEventW(hsrcLog, EVENTLOG_INFORMATION_TYPE, 1, 0x1000u + i, NULL, 1, sizeof payload, strs, payload),
              "ReportEventW #%lu", (unsigned long)i);
        CHECK(errno == EACCES, "ReportEventW preserved errno=%d", errno);
    }

    /* Trigger atomic ClearEventLogW mid-stream while reader is active, then write again */
    CHECK(ClearEventLogW(hlog, NULL), "mid-stream ClearEventLogW");
    DWORD postClearCnt = 99;
    CHECK(GetNumberOfEventLogRecords(hlog, &postClearCnt) && postClearCnt == 0, "post-clear count=%lu", (unsigned long)postClearCnt);

    for (DWORD i = 0; i < 40; i++) {
        payload[0] = (BYTE)(0x80u + i);
        CHECK(ReportEventW(hsrcLog, EVENTLOG_WARNING_TYPE, 2, 0x2000u + i, NULL, 1, sizeof payload, strs, payload),
              "post-clear ReportEventW #%lu", (unsigned long)i);
    }

    InterlockedExchange(&rctx.stop, 1);
    if (rth) {
        WaitForSingleObject(rth, 5000);
        CloseHandle(rth);
    }
    CHECK(rctx.corrupt == 0, "concurrent reader saw %ld corrupt reads", (long)rctx.corrupt);

    /* Verify final log integrity: sequential forward readback matches count, RecordNumber, EventID, payload */
    CHECK(GetNumberOfEventLogRecords(hlog, &cnt) && cnt > 0 && cnt < 40,
          "reclaimed count=%lu (expected 1..39)", (unsigned long)cnt);
    CHECK(GetOldestEventLogRecord(hlog, &oldest) && oldest > 48,
          "monotonic oldest=%lu across clear+reclaim", (unsigned long)oldest);

    HANDLE hread = OpenEventLogW(NULL, L"H34EvtTest");
    CHECK(hread != NULL, "reopen H34EvtTest for readback");
    if (hread) {
        BYTE rbuf[16384];
        DWORD seen = 0, expectRec = oldest;
        for (;;) {
            DWORD rd = 0, need = 0;
            errno = EACCES;
            BOOL ok = ReadEventLogW(hread, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, rbuf, sizeof rbuf, &rd, &need);
            CHECK(errno == EACCES, "ReadEventLogW preserved errno=%d", errno);
            if (!ok) {
                CHECK(GetLastError() == ERROR_HANDLE_EOF, "ReadEventLogW EOF gle=%lu", GetLastError());
                break;
            }
            DWORD pos = 0;
            while (pos + sizeof(EVENTLOGRECORD) <= rd) {
                EVENTLOGRECORD *rec = (EVENTLOGRECORD *)(rbuf + pos);
                CHECK(rec->RecordNumber == expectRec, "RecordNumber=%lu expected %lu",
                      (unsigned long)rec->RecordNumber, (unsigned long)expectRec);
                CHECK(rec->DataLength == sizeof payload, "DataLength=%lu", (unsigned long)rec->DataLength);
                if (rec->DataLength == sizeof payload && pos + rec->DataOffset + rec->DataLength <= rd) {
                    const BYTE *dp = (const BYTE *)rec + rec->DataOffset;
                    DWORD idx = rec->EventID - 0x2000u;
                    CHECK(idx < 40 && dp[0] == (BYTE)(0x80u + idx), "payload tag mismatch id=0x%lx", (unsigned long)rec->EventID);
                }
                pos += rec->Length;
                expectRec++;
                seen++;
            }
        }
        CHECK(seen == cnt, "forward readback seen=%lu != count=%lu", (unsigned long)seen, (unsigned long)cnt);
        CloseEventLog(hread);
    }

    /* Verify BackupEventLogW + OpenBackupEventLogW round-trip */
    WCHAR tmpDir[MAX_PATH], bakPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpDir);
    swprintf(bakPath, MAX_PATH, L"%ls\\h34_evt_bak_%lu.evt", tmpDir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(bakPath);
    CHECK(BackupEventLogW(hlog, bakPath), "BackupEventLogW");
    HANDLE hbak = OpenBackupEventLogW(NULL, bakPath);
    CHECK(hbak != NULL, "OpenBackupEventLogW");
    if (hbak) {
        DWORD bcnt = 0;
        CHECK(GetNumberOfEventLogRecords(hbak, &bcnt) && bcnt == cnt, "backup count=%lu expected %lu",
              (unsigned long)bcnt, (unsigned long)cnt);
        CloseEventLog(hbak);
    }
    DeleteFileW(bakPath);

    DeregisterEventSource(hsrcLog);
    CloseEventLog(hlog);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\H34EvtTest\\H34EvtSrc");
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, keyPath);
}

/* ============================================================================
 * 2. H34-ABI-06: eventlog.cpp O_NOFOLLOW on mirror .evtx
 * ============================================================================ */
static void test_eventlog_nofollow(void)
{
    const WCHAR *keyPath = L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\H34SymLog";
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, keyPath, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS,
          "Create H34SymLog key");
    if (hk) RegCloseKey(hk);

    CreateDirectoryW(L"C:\\Windows\\System32\\winevt", NULL);
    CreateDirectoryW(L"C:\\Windows\\System32\\winevt\\Logs", NULL);

    WCHAR canary[MAX_PATH];
    WCHAR tmpDir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpDir);
    swprintf(canary, MAX_PATH, L"%ls\\h34_evtx_canary_%lu.txt", tmpDir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(canary);

    const WCHAR *evtxLink = L"C:\\Windows\\System32\\winevt\\Logs\\H34SymLog.evtx";
    DeleteFileW(evtxLink);

    typedef BOOLEAN (WINAPI *pfn_CreateSymbolicLinkW)(LPCWSTR, LPCWSTR, DWORD);
    pfn_CreateSymbolicLinkW pCreateSymlink = (pfn_CreateSymbolicLinkW)(void *)GetProcAddress(
        GetModuleHandleW(L"kernel32.dll"), "CreateSymbolicLinkW");
    if (pCreateSymlink && pCreateSymlink(evtxLink, canary, 0)) {
        HANDLE h = OpenEventLogW(NULL, L"H34SymLog");
        CHECK(h != NULL, "OpenEventLogW H34SymLog still opens .evt store");
        if (h) CloseEventLog(h);
        CHECK(GetFileAttributesW(canary) == INVALID_FILE_ATTRIBUTES,
              "O_NOFOLLOW must not follow .evtx symlink and create canary");
        DeleteFileW(evtxLink);
    }
    DeleteFileW(canary);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, keyPath);
}

/* ============================================================================
 * 3. H34-CIO-05 + H34-CIO-07: webservices_channel listener wake/drain under SIG_SUSPEND
 * ============================================================================ */
typedef HRESULT (WINAPI *pfn_WsCreateListener)(WS_CHANNEL_TYPE, WS_CHANNEL_BINDING, const WS_LISTENER_PROPERTY *, ULONG, const WS_SECURITY_DESCRIPTION *, WS_LISTENER **, WS_ERROR *);
typedef HRESULT (WINAPI *pfn_WsOpenListener)(WS_LISTENER *, const WS_STRING *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
typedef HRESULT (WINAPI *pfn_WsCloseListener)(WS_LISTENER *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
typedef HRESULT (WINAPI *pfn_WsAbortListener)(WS_LISTENER *, WS_ERROR *);
typedef HRESULT (WINAPI *pfn_WsResetListener)(WS_LISTENER *, WS_ERROR *);
typedef void    (WINAPI *pfn_WsFreeListener)(WS_LISTENER *);
typedef HRESULT (WINAPI *pfn_WsCreateChannelForListener)(WS_LISTENER *, const WS_CHANNEL_PROPERTY *, ULONG, WS_CHANNEL **, WS_ERROR *);
typedef HRESULT (WINAPI *pfn_WsAcceptChannel)(WS_LISTENER *, WS_CHANNEL *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
typedef void    (WINAPI *pfn_WsFreeChannel)(WS_CHANNEL *);

typedef struct {
    WS_LISTENER *listener;
    pfn_WsCreateChannelForListener createCh;
    pfn_WsAcceptChannel acceptCh;
    pfn_WsFreeChannel freeCh;
    HANDLE readyEv;
    HRESULT acceptHr;
} WsAcceptCtx;

static DWORD WINAPI ws_accept_proc(void *arg)
{
    WsAcceptCtx *c = (WsAcceptCtx *)arg;
    WS_CHANNEL *ch = NULL;
    if (SUCCEEDED(c->createCh(c->listener, NULL, 0, &ch, NULL))) {
        SetEvent(c->readyEv);
        c->acceptHr = c->acceptCh(c->listener, ch, NULL, NULL);
        c->freeCh(ch);
    } else {
        SetEvent(c->readyEv);
        c->acceptHr = E_FAIL;
    }
    return 0;
}

static void test_webservices_listener_eintr(void)
{
    HMODULE hws = LoadLibraryA("webservices.dll");
    CHECK(hws != NULL, "LoadLibrary(webservices.dll)");
    if (!hws) return;

    pfn_WsCreateListener pCreate = (pfn_WsCreateListener)(void *)GetProcAddress(hws, "WsCreateListener");
    pfn_WsOpenListener pOpen = (pfn_WsOpenListener)(void *)GetProcAddress(hws, "WsOpenListener");
    pfn_WsCloseListener pClose = (pfn_WsCloseListener)(void *)GetProcAddress(hws, "WsCloseListener");
    pfn_WsAbortListener pAbort = (pfn_WsAbortListener)(void *)GetProcAddress(hws, "WsAbortListener");
    pfn_WsResetListener pReset = (pfn_WsResetListener)(void *)GetProcAddress(hws, "WsResetListener");
    pfn_WsFreeListener pFree = (pfn_WsFreeListener)(void *)GetProcAddress(hws, "WsFreeListener");
    pfn_WsCreateChannelForListener pCreateCh = (pfn_WsCreateChannelForListener)(void *)GetProcAddress(hws, "WsCreateChannelForListener");
    pfn_WsAcceptChannel pAccept = (pfn_WsAcceptChannel)(void *)GetProcAddress(hws, "WsAcceptChannel");
    pfn_WsFreeChannel pFreeCh = (pfn_WsFreeChannel)(void *)GetProcAddress(hws, "WsFreeChannel");

    if (!pCreate || !pOpen || !pClose || !pAbort || !pReset || !pFree || !pCreateCh || !pAccept || !pFreeCh) {
        CHECK(0, "missing webservices listener exports");
        return;
    }

    WS_LISTENER *listener = NULL;
    CHECK(pCreate(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING, NULL, 0, NULL, &listener, NULL) == S_OK && listener,
          "WsCreateListener");
    if (!listener) return;

    HANDLE me = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &me, 0, FALSE, DUPLICATE_SAME_ACCESS);
    StormCtx storm;
    HANDLE sth = me ? start_storm(me, &storm) : NULL;

    USHORT basePort = (USHORT)(39100u + (GetCurrentProcessId() % 1000u));
    WCHAR urlBuf[128];
    WS_STRING url = { 0, urlBuf };

    for (int iter = 0; iter < 12; iter++) {
        HRESULT hr = E_FAIL;
        for (int tries = 0; tries < 20; tries++) {
            int n = swprintf(urlBuf, 128, L"net.tcp://127.0.0.1:%u/h34", (unsigned)(basePort + iter * 2 + tries));
            url.length = (ULONG)n;
            hr = pOpen(listener, &url, NULL, NULL);
            if (SUCCEEDED(hr)) break;
        }
        CHECK(SUCCEEDED(hr), "WsOpenListener iter=%d hr=0x%08lx", iter, (unsigned long)hr);
        if (FAILED(hr)) break;

        WsAcceptCtx actx = { listener, pCreateCh, pAccept, pFreeCh, CreateEventW(NULL, TRUE, FALSE, NULL), S_OK };
        HANDLE ath = CreateThread(NULL, 0, ws_accept_proc, &actx, 0, NULL);
        if (ath) {
            WaitForSingleObject(actx.readyEv, 2000);
            Sleep(5);
            if (iter & 1) hr = pAbort(listener, NULL);
            else hr = pClose(listener, NULL, NULL);
            CHECK(SUCCEEDED(hr), "WsClose/AbortListener iter=%d hr=0x%08lx", iter, (unsigned long)hr);
            DWORD w = WaitForSingleObject(ath, 5000);
            CHECK(w == WAIT_OBJECT_0, "WsAcceptChannel thread exited on wake iter=%d wait=%lu", iter, (unsigned long)w);
            CloseHandle(ath);
        }
        CloseHandle(actx.readyEv);
        CHECK(pReset(listener, NULL) == S_OK, "WsResetListener iter=%d", iter);
    }

    stop_storm(sth, &storm);
    if (me) CloseHandle(me);
    pFree(listener);
}

/* ============================================================================
 * 4. H34-CIO-05 + H34-CIO-07: dirwatch wake_signal / wake_drain under SIG_SUSPEND
 * ============================================================================ */
static void test_dirwatch_eintr(void)
{
    WCHAR tmpDir[MAX_PATH], watchDir[MAX_PATH], filePath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpDir);
    swprintf(watchDir, MAX_PATH, L"%ls\\h34_dw_%lu", tmpDir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(watchDir, NULL);

    HANDLE h1 = CreateFileW(watchDir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    HANDLE h2 = CreateFileW(watchDir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "open dirwatch handles");
    if (h1 == INVALID_HANDLE_VALUE || h2 == INVALID_HANDLE_VALUE) {
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        RemoveDirectoryW(watchDir);
        return;
    }

    HANDLE me = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &me, 0, FALSE, DUPLICATE_SAME_ACCESS);
    StormCtx storm;
    HANDLE sth = me ? start_storm(me, &storm) : NULL;

    BYTE buf1[4096], buf2[4096];
    OVERLAPPED ov1, ov2;
    HANDLE ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);

    for (int i = 0; i < 10; i++) {
        memset(&ov1, 0, sizeof ov1); ov1.hEvent = ev1; ResetEvent(ev1);
        memset(&ov2, 0, sizeof ov2); ov2.hEvent = ev2; ResetEvent(ev2);
        CHECK(ReadDirectoryChangesW(h1, buf1, sizeof buf1, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov1, NULL),
              "ReadDirectoryChangesW h1 iter=%d", i);
        CHECK(ReadDirectoryChangesW(h2, buf2, sizeof buf2, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov2, NULL),
              "ReadDirectoryChangesW h2 iter=%d", i);

        swprintf(filePath, MAX_PATH, L"%ls\\f_%d.tmp", watchDir, i);
        HANDLE hf = CreateFileW(filePath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

        DWORD b1 = 0, b2 = 0;
        CHECK(WaitForSingleObject(ev1, 5000) == WAIT_OBJECT_0 && GetOverlappedResult(h1, &ov1, &b1, FALSE) && b1 > 0,
              "dirwatch h1 notify iter=%d", i);
        CHECK(WaitForSingleObject(ev2, 5000) == WAIT_OBJECT_0 && GetOverlappedResult(h2, &ov2, &b2, FALSE) && b2 > 0,
              "dirwatch h2 notify iter=%d", i);
        DeleteFileW(filePath);
    }

    stop_storm(sth, &storm);
    if (me) CloseHandle(me);
    CloseHandle(ev1);
    CloseHandle(ev2);
    CloseHandle(h1);
    CloseHandle(h2);
    RemoveDirectoryW(watchDir);
}

/* ============================================================================
 * 5. H34-CIO-05 + H34-CIO-07: orpc STA efd_signal / efd_drain under SIG_SUSPEND
 * ============================================================================ */
typedef struct {
    IStream *marshalStream;
    HANDLE readyEv;
    HANDLE doneEv;
    DWORD staTid;
    int calls;
    int okCalls;
} OrpcCtx;

static DWORD WINAPI orpc_sta_proc(void *arg)
{
    OrpcCtx *c = (OrpcCtx *)arg;
    c->staTid = GetCurrentThreadId();
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(hr)) { SetEvent(c->readyEv); return 1; }

    IStream *obj = NULL;
    if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &obj)) && obj) {
        const char msg[] = "h34-orpc";
        ULONG wr = 0;
        obj->lpVtbl->Write(obj, msg, sizeof msg, &wr);
        CoMarshalInterThreadInterfaceInStream(&IID_IStream, (IUnknown *)obj, &c->marshalStream);
        SetEvent(c->readyEv);

        MSG m;
        while (WaitForSingleObject(c->doneEv, 0) != WAIT_OBJECT_0) {
            DWORD w = MsgWaitForMultipleObjects(1, &c->doneEv, FALSE, 50, QS_ALLINPUT);
            if (w == WAIT_OBJECT_0) break;
            while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&m);
                DispatchMessageW(&m);
            }
        }
        obj->lpVtbl->Release(obj);
    } else {
        SetEvent(c->readyEv);
    }
    CoUninitialize();
    return 0;
}

static void test_orpc_sta_eintr(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx MTA hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    OrpcCtx ctx = { NULL, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), 0, 24, 0 };
    HANDLE staTh = CreateThread(NULL, 0, orpc_sta_proc, &ctx, 0, NULL);
    CHECK(staTh != NULL, "CreateThread STA");
    if (staTh) {
        WaitForSingleObject(ctx.readyEv, 5000);
        IStream *proxy = NULL;
        if (ctx.marshalStream) {
            hr = CoGetInterfaceAndReleaseStream(ctx.marshalStream, &IID_IStream, (void **)&proxy);
            ctx.marshalStream = NULL;
            CHECK(SUCCEEDED(hr) && proxy != NULL, "CoGetInterfaceAndReleaseStream hr=0x%08lx", (unsigned long)hr);
        }
        if (proxy) {
            StormCtx storm;
            HANDLE sth = start_storm(staTh, &storm);
            for (int i = 0; i < ctx.calls; i++) {
                STATSTG st;
                memset(&st, 0, sizeof st);
                hr = proxy->lpVtbl->Stat(proxy, &st, STATFLAG_NONAME);
                if (SUCCEEDED(hr) && st.cbSize.QuadPart == 9) ctx.okCalls++;
            }
            stop_storm(sth, &storm);
            proxy->lpVtbl->Release(proxy);
            CHECK(ctx.okCalls == ctx.calls, "ORPC STA calls %d/%d", ctx.okCalls, ctx.calls);
        }
        SetEvent(ctx.doneEv);
        CHECK(WaitForSingleObject(staTh, 5000) == WAIT_OBJECT_0, "STA thread exit");
        CloseHandle(staTh);
    }
    CloseHandle(ctx.readyEv);
    CloseHandle(ctx.doneEv);
    CoUninitialize();
}

int main(void)
{
    test_eventlog_durability();
    test_eventlog_nofollow();
    test_webservices_listener_eintr();
    test_dirwatch_eintr();
    test_orpc_sta_eintr();

    if (g_fails == 0) {
        printf("TEST_H34_P1_CIO_EVT_NET_1440 OK\n");
        return 0;
    }
    printf("TEST_H34_P1_CIO_EVT_NET_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
