/*
 * Hunt 42/45 P1/P2 pipe.cpp, registry.cpp, mfwriter.cpp regression test:
 *   1. pipe.cpp (H42-NFI-03): PIPE_NOWAIT & broken-pipe overlapped error updates
 *      OVERLAPPED::Internal/InternalHigh and wakes waiters so GetOverlappedResult(..., TRUE)
 *      never hangs at STATUS_PENDING.
 *   2. pipe.cpp (H45-PRF-04, H45-PRF-07): Pending-read peer sync (zero-alloc PendRdKey),
 *      alertable synchronous pipe wait TLS eventfd reuse, and contended/uncontended
 *      message-pipe write queue (msg_wq_enter).
 *   3. registry.cpp (H42-NFI-04, H45-NFI-10): RegRestoreKey access-check & handle-slot
 *      safety across hive load, RegNotifyChangeKeyValue watch lifecycle, and RegLoadAppKey
 *      unload cleanup.
 *   4. mfwriter.cpp (H45-DSE-07): IMFSinkWriter::Finalize drains queued guest IMFSample*
 *      objects cleanly with exact Release() parity (zero leaks).
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <ole2.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ---- 1. pipe.cpp: H42-NFI-03 + H45-PRF-04 + H45-PRF-07 ---- */

typedef struct {
    HANDLE h;
    OVERLAPPED *ov;
    DWORD bytes;
    BOOL ok;
    DWORD err;
} GorArg;

static DWORD WINAPI gor_wait_thread(LPVOID p)
{
    GorArg *a = (GorArg *)p;
    a->bytes = 0xDEADBEEFu;
    SetLastError(0);
    a->ok = GetOverlappedResult(a->h, a->ov, &a->bytes, TRUE);
    a->err = GetLastError();
    return 0;
}

static void check_gor_immediate_err(HANDLE h, OVERLAPPED *ov, DWORD want_err, DWORD want_status)
{
    CHECK((DWORD)ov->Internal == want_status);
    CHECK(ov->InternalHigh == 0);
    GorArg ga = { h, ov, 0, TRUE, 0 };
    HANDLE th = CreateThread(NULL, 0, gor_wait_thread, &ga, 0, NULL);
    CHECK(th != NULL);
    if (!th) return;
    DWORD w = WaitForSingleObject(th, 5000);
    CHECK(w == WAIT_OBJECT_0);
    CloseHandle(th);
    CHECK(!ga.ok);
    CHECK(ga.err == want_err);
}

static void test_pipe_h42_nfi03(void)
{
    WCHAR name[128];
    wsprintfW(name, L"\\\\.\\pipe\\titania_h45_nfi03_%lu", GetCurrentProcessId());

    HANDLE srv = CreateNamedPipeW(
        name,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
        2, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE);
    if (srv == INVALID_HANDLE_VALUE) return;

    /* Listening server end (end_fd_pin fails with ST_PIPE_LISTENING): ov->Internal must not stay STATUS_PENDING */
    char buf[64];
    DWORD got = 0x55555555u;
    OVERLAPPED lov = { 0 };
    lov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    SetLastError(0);
    BOOL lok = ReadFile(srv, buf, sizeof(buf), &got, &lov);
    CHECK(!lok && GetLastError() == ERROR_PIPE_LISTENING);
    check_gor_immediate_err(srv, &lov, ERROR_PIPE_LISTENING, 0xC00000B3u /* STATUS_PIPE_LISTENING */);
    CloseHandle(lov.hEvent);

    OVERLAPPED cov = { 0 };
    cov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL cok = ConnectNamedPipe(srv, &cov);
    CHECK(cok || GetLastError() == ERROR_IO_PENDING || GetLastError() == ERROR_PIPE_CONNECTED);

    HANDLE cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE);
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(cov.hEvent); CloseHandle(srv); return; }

    DWORD dummy = 0;
    if (!cok && GetLastError() == ERROR_IO_PENDING)
        CHECK(GetOverlappedResult(srv, &cov, &dummy, TRUE));
    CloseHandle(cov.hEvent);

    /* Put client in PIPE_NOWAIT: ReadFile on empty pipe hits pipe_io_on error exit with ov != NULL */
    DWORD mode = PIPE_READMODE_MESSAGE | PIPE_NOWAIT;
    CHECK(SetNamedPipeHandleState(cli, &mode, NULL, NULL));

    OVERLAPPED rov = { 0 };
    rov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    SetLastError(0);
    BOOL rok = ReadFile(cli, buf, sizeof(buf), &got, &rov);
    DWORD rerr = GetLastError();
    CHECK(!rok);
    CHECK(rerr == ERROR_NO_DATA);
    check_gor_immediate_err(cli, &rov, ERROR_NO_DATA, 0xC00000D9u /* STATUS_PIPE_EMPTY */);

    /* DisconnectNamedPipe on server so end_fd_pin fails with ST_PIPE_DISCONNECTED on server end */
    CHECK(DisconnectNamedPipe(srv));
    HANDLE hrov = rov.hEvent;
    ZeroMemory(&rov, sizeof(rov));
    rov.hEvent = hrov;
    ResetEvent(hrov);
    SetLastError(0);
    rok = ReadFile(srv, buf, sizeof(buf), &got, &rov);
    CHECK(!rok && GetLastError() == ERROR_PIPE_NOT_CONNECTED);
    check_gor_immediate_err(srv, &rov, ERROR_PIPE_NOT_CONNECTED, 0xC00000B0u /* STATUS_PIPE_DISCONNECTED */);

    /* Close server so client ReadFile fails with ERROR_PIPE_NOT_CONNECTED */
    CloseHandle(srv);
    Sleep(10);
    ZeroMemory(&rov, sizeof(rov));
    rov.hEvent = hrov;
    ResetEvent(hrov);
    SetLastError(0);
    rok = ReadFile(cli, buf, sizeof(buf), &got, &rov);
    rerr = GetLastError();
    CHECK(!rok && rerr == ERROR_PIPE_NOT_CONNECTED);
    check_gor_immediate_err(cli, &rov, ERROR_PIPE_NOT_CONNECTED, 0xC00000B0u /* STATUS_PIPE_DISCONNECTED */);

    CloseHandle(hrov);
    CloseHandle(cli);

    /* Broken-pipe check (server closes without DisconnectNamedPipe -> ERROR_BROKEN_PIPE / 0xC000014B) */
    wsprintfW(name, L"\\\\.\\pipe\\titania_h45_nfi03_brk_%lu", GetCurrentProcessId());
    srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                           PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 2, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE);
    if (srv != INVALID_HANDLE_VALUE) {
        cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE);
        if (cli != INVALID_HANDLE_VALUE) {
            CHECK(SetNamedPipeHandleState(cli, &mode, NULL, NULL));
            CloseHandle(srv);
            Sleep(10);
            OVERLAPPED bov = { 0 };
            bov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            SetLastError(0);
            rok = ReadFile(cli, buf, sizeof(buf), &got, &bov);
            CHECK(!rok && GetLastError() == ERROR_BROKEN_PIPE);
            check_gor_immediate_err(cli, &bov, ERROR_BROKEN_PIPE, 0xC000014Bu /* STATUS_PIPE_BROKEN */);
            CloseHandle(bov.hEvent);
            CloseHandle(cli);
        } else {
            CloseHandle(srv);
        }
    }
}

typedef struct {
    HANDLE pipe;
    DWORD msg_size;
    int count;
    LONG ok_count;
} MsgWriterArg;

static DWORD WINAPI msg_writer_thread(LPVOID p)
{
    MsgWriterArg *a = (MsgWriterArg *)p;
    char *buf = (char *)malloc(a->msg_size);
    if (!buf) return 1;
    memset(buf, 'M', a->msg_size);
    for (int i = 0; i < a->count; i++) {
        DWORD wr = 0;
        if (WriteFile(a->pipe, buf, a->msg_size, &wr, NULL) && wr == a->msg_size)
            InterlockedIncrement(&a->ok_count);
    }
    free(buf);
    return 0;
}

static void test_pipe_h45_prf04_07(void)
{
    /* Exercise PendRdKey (pending overlapped reads + same-process writes) */
    WCHAR name[128];
    wsprintfW(name, L"\\\\.\\pipe\\titania_h45_prf04_%lu", GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(
        name,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        2, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE);
    if (srv == INVALID_HANDLE_VALUE) return;

    HANDLE cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE);
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); return; }

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 64; i++) {
        char rbuf[32] = { 0 };
        char wbuf[16];
        sprintf(wbuf, "msg-%04d", i);
        OVERLAPPED rov = { 0 }, wov = { 0 };
        rov.hEvent = ev;
        ResetEvent(ev);
        DWORD rn = 0, wn = 0;
        BOOL rr = ReadFile(cli, rbuf, sizeof(rbuf), &rn, &rov);
        CHECK(rr || GetLastError() == ERROR_IO_PENDING);
        BOOL wr = WriteFile(srv, wbuf, (DWORD)strlen(wbuf), &wn, &wov);
        if (!wr && GetLastError() == ERROR_IO_PENDING)
            CHECK(GetOverlappedResult(srv, &wov, &wn, TRUE));
        else
            CHECK(wr);
        if (!rr) CHECK(GetOverlappedResult(cli, &rov, &rn, TRUE));
        CHECK(rn == (DWORD)strlen(wbuf) && memcmp(rbuf, wbuf, rn) == 0);
    }
    CloseHandle(ev);
    CloseHandle(cli);
    CloseHandle(srv);

    /* Exercise message-pipe msg_wq_enter (uncontended + contended) & sync TLS eventfd reuse */
    wsprintfW(name, L"\\\\.\\pipe\\titania_h45_prf07_%lu", GetCurrentProcessId());
    srv = CreateNamedPipeW(
        name,
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
        2, 1024, 1024, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE);
    if (srv == INVALID_HANDLE_VALUE) return;

    cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE);
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); return; }

    /* Two concurrent writers exceed 1024-byte pipe quota so msg_wq_enter handles both front and queued writers */
    MsgWriterArg wa[2] = {
        { cli, 700, 12, 0 },
        { cli, 700, 12, 0 }
    };
    HANDLE wth[2];
    wth[0] = CreateThread(NULL, 0, msg_writer_thread, &wa[0], 0, NULL);
    wth[1] = CreateThread(NULL, 0, msg_writer_thread, &wa[1], 0, NULL);
    char mbuf[1024];
    for (int i = 0; i < 24; i++) {
        DWORD got = 0;
        CHECK(ReadFile(srv, mbuf, sizeof(mbuf), &got, NULL) && got == 700);
    }
    CHECK(WaitForMultipleObjects(2, wth, TRUE, 10000) == WAIT_OBJECT_0);
    CloseHandle(wth[0]);
    CloseHandle(wth[1]);
    CHECK(wa[0].ok_count == 12 && wa[1].ok_count == 12);
    CloseHandle(cli);
    CloseHandle(srv);
}

/* ---- 2. registry.cpp: H42-NFI-04 + H45-NFI-10 ---- */

static void enable_priv(const WCHAR *priv_name)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    TOKEN_PRIVILEGES tp = { 0 };
    if (LookupPrivilegeValueW(NULL, priv_name, &tp.Privileges[0].Luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
    }
    CloseHandle(tok);
}

typedef struct {
    const WCHAR *subkey;
    volatile LONG stop;
    LONG ro_opens;
} RegSlotChurnArg;

static DWORD WINAPI reg_slot_churn_thread(LPVOID p)
{
    RegSlotChurnArg *a = (RegSlotChurnArg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        HKEY hk = NULL;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, a->subkey, 0, KEY_READ, &hk) == ERROR_SUCCESS) {
            InterlockedIncrement(&a->ro_opens);
            RegCloseKey(hk);
        }
    }
    return 0;
}

static void test_registry_h42_nfi04_h45_nfi10(void)
{
    enable_priv(L"SeBackupPrivilege");
    enable_priv(L"SeRestorePrivilege");

    WCHAR base[128], src_path[160], dst_path[160], ro_path[160];
    wsprintfW(base, L"Software\\TitaniaH45Reg1440_%lu", GetCurrentProcessId());
    wsprintfW(src_path, L"%s\\Src", base);
    wsprintfW(dst_path, L"%s\\Dst", base);
    wsprintfW(ro_path, L"%s\\RoTarget", base);

    HKEY hSrc = NULL, hDst = NULL, hRoCreate = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, src_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hSrc, NULL) == ERROR_SUCCESS);
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, dst_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hDst, NULL) == ERROR_SUCCESS);
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, ro_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hRoCreate, NULL) == ERROR_SUCCESS);
    if (!hSrc || !hDst || !hRoCreate) return;

    DWORD v_src = 0x11223344u, v_ro = 0xAABBCCDDu;
    CHECK(RegSetValueExW(hSrc, L"Marker", 0, REG_DWORD, (const BYTE *)&v_src, sizeof(v_src)) == ERROR_SUCCESS);
    CHECK(RegSetValueExW(hRoCreate, L"Sentinel", 0, REG_DWORD, (const BYTE *)&v_ro, sizeof(v_ro)) == ERROR_SUCCESS);
    RegCloseKey(hRoCreate);

    WCHAR tmp_dir[MAX_PATH] = { 0 }, hive_file[MAX_PATH] = { 0 }, app_file[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(hive_file, L"%s\\titania_h45_hive_%lu.hiv", tmp_dir, GetCurrentProcessId());
    wsprintfW(app_file, L"%s\\titania_h45_app_%lu.hiv", tmp_dir, GetCurrentProcessId());
    DeleteFileW(hive_file);
    DeleteFileW(app_file);

    LONG sr = RegSaveKeyW(hSrc, hive_file, NULL);
    CHECK(sr == ERROR_SUCCESS);

    if (sr == ERROR_SUCCESS) {
        /* KEY_READ handle must be rejected by RegRestoreKeyW */
        HKEY hRo = NULL;
        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, ro_path, 0, KEY_READ, &hRo) == ERROR_SUCCESS);
        if (hRo) {
            LONG rr = RegRestoreKeyW(hRo, hive_file, 0);
            CHECK(rr == ERROR_ACCESS_DENIED);
            RegCloseKey(hRo);
        }

        /* Restore into writable key while another thread churns KEY_READ handles on RoTarget */
        RegSlotChurnArg ca = { ro_path, 0, 0 };
        HANDLE churn = CreateThread(NULL, 0, reg_slot_churn_thread, &ca, 0, NULL);
        for (int i = 0; i < 8; i++) {
            LONG rr = RegRestoreKeyW(hDst, hive_file, 0);
            CHECK(rr == ERROR_SUCCESS);
        }
        InterlockedExchange(&ca.stop, 1);
        if (churn) { WaitForSingleObject(churn, 5000); CloseHandle(churn); }

        /* Verify Dst got Marker and RoTarget kept Sentinel intact */
        DWORD got = 0, sz = sizeof(got), type = 0;
        CHECK(RegQueryValueExW(hDst, L"Marker", NULL, &type, (BYTE *)&got, &sz) == ERROR_SUCCESS && got == v_src);
        HKEY hRoChk = NULL;
        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, ro_path, 0, KEY_READ, &hRoChk) == ERROR_SUCCESS);
        if (hRoChk) {
            got = 0; sz = sizeof(got);
            CHECK(RegQueryValueExW(hRoChk, L"Sentinel", NULL, &type, (BYTE *)&got, &sz) == ERROR_SUCCESS && got == v_ro);
            CHECK(RegQueryValueExW(hRoChk, L"Marker", NULL, &type, (BYTE *)&got, &sz) == ERROR_FILE_NOT_FOUND);
            RegCloseKey(hRoChk);
        }
    }

    /* H45-NFI-10: RegNotifyChangeKeyValue (add_watch single lookup) + RegLoadAppKey unload path */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(RegNotifyChangeKeyValue(hDst, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) == ERROR_SUCCESS);
    DWORD v_new = 0x55667788u;
    CHECK(RegSetValueExW(hDst, L"WatchHit", 0, REG_DWORD, (const BYTE *)&v_new, sizeof(v_new)) == ERROR_SUCCESS);
    CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0);
    CloseHandle(ev);

    /* App hive load + value write + close (triggers pending_app_unloads + drain_app_unloads_locked) */
    HKEY hApp = NULL;
    LONG al = RegLoadAppKeyW(app_file, &hApp, KEY_ALL_ACCESS, 0, 0);
    CHECK(al == ERROR_SUCCESS && hApp != NULL);
    if (al == ERROR_SUCCESS && hApp) {
        CHECK(RegSetValueExW(hApp, L"AppVal", 0, REG_DWORD, (const BYTE *)&v_new, sizeof(v_new)) == ERROR_SUCCESS);
        CHECK(RegCloseKey(hApp) == ERROR_SUCCESS);
    }

    RegCloseKey(hDst);
    RegCloseKey(hSrc);
    RegDeleteTreeW(HKEY_CURRENT_USER, base);
    DeleteFileW(hive_file);
    DeleteFileW(app_file);
}

/* ---- 3. mfwriter.cpp: H45-DSE-07 ---- */

typedef struct {
    IMFSampleGrabberSinkCallback iface;
    LONG ref;
    LONG seen;
    BOOL fail_after_first;
} H45Grabber;

static HRESULT WINAPI g_qi(IMFSampleGrabberSinkCallback *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFClockStateSink) ||
        IsEqualGUID(iid, &IID_IMFSampleGrabberSinkCallback)) {
        *out = i; IMFSampleGrabberSinkCallback_AddRef(i); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI g_addref(IMFSampleGrabberSinkCallback *i) { return InterlockedIncrement(&((H45Grabber *)i)->ref); }
static ULONG WINAPI g_release(IMFSampleGrabberSinkCallback *i) { return InterlockedDecrement(&((H45Grabber *)i)->ref); }
static HRESULT WINAPI g_start(IMFSampleGrabberSinkCallback *i, MFTIME s, LONGLONG o) { (void)i; (void)s; (void)o; return S_OK; }
static HRESULT WINAPI g_stop(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI g_pause(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI g_restart(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI g_rate(IMFSampleGrabberSinkCallback *i, MFTIME s, float r) { (void)i; (void)s; (void)r; return S_OK; }
static HRESULT WINAPI g_setclock(IMFSampleGrabberSinkCallback *i, IMFPresentationClock *c) { (void)i; (void)c; return S_OK; }
static HRESULT WINAPI g_sample(IMFSampleGrabberSinkCallback *i, REFGUID m, DWORD f, LONGLONG t, LONGLONG d, const BYTE *b, DWORD sz)
{
    (void)m; (void)f; (void)t; (void)d; (void)b; (void)sz;
    H45Grabber *g = (H45Grabber *)i;
    LONG n = InterlockedIncrement(&g->seen);
    if (n == 1) Sleep(30); /* keep worker busy while remaining samples + Finalize queue into ops_ */
    return (g->fail_after_first && n >= 1) ? E_FAIL : S_OK;
}
static HRESULT WINAPI g_shutdown(IMFSampleGrabberSinkCallback *i) { (void)i; return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl g_vtbl = {
    g_qi, g_addref, g_release, g_start, g_stop, g_pause, g_restart, g_rate, g_setclock, g_sample, g_shutdown
};

/* Ref-tracked guest IMFSample wrapper around a real MFCreateSample */
typedef struct {
    IMFSample iface;
    IMFSample *inner;
    LONG ref;
    LONG *live_counter;
} TrackedSample;

static HRESULT WINAPI ts_qi(IMFSample *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFAttributes) || IsEqualGUID(iid, &IID_IMFSample)) {
        *out = i; IMFSample_AddRef(i); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(IMFSample *i) { return InterlockedIncrement(&((TrackedSample *)i)->ref); }
static ULONG WINAPI ts_release(IMFSample *i)
{
    TrackedSample *t = (TrackedSample *)i;
    LONG r = InterlockedDecrement(&t->ref);
    if (r == 0) {
        if (t->inner) IMFSample_Release(t->inner);
        InterlockedDecrement(t->live_counter);
        free(t);
    }
    return (ULONG)r;
}
static HRESULT WINAPI ts_GetItem(IMFSample *i, REFGUID k, PROPVARIANT *v) { return IMFSample_GetItem(((TrackedSample *)i)->inner, k, v); }
static HRESULT WINAPI ts_GetItemType(IMFSample *i, REFGUID k, MF_ATTRIBUTE_TYPE *t) { return IMFSample_GetItemType(((TrackedSample *)i)->inner, k, t); }
static HRESULT WINAPI ts_CompareItem(IMFSample *i, REFGUID k, REFPROPVARIANT v, BOOL *r) { return IMFSample_CompareItem(((TrackedSample *)i)->inner, k, v, r); }
static HRESULT WINAPI ts_Compare(IMFSample *i, IMFAttributes *o, MF_ATTRIBUTES_MATCH_TYPE m, BOOL *r) { return IMFSample_Compare(((TrackedSample *)i)->inner, o, m, r); }
static HRESULT WINAPI ts_GetUINT32(IMFSample *i, REFGUID k, UINT32 *v) { return IMFSample_GetUINT32(((TrackedSample *)i)->inner, k, v); }
static HRESULT WINAPI ts_GetUINT64(IMFSample *i, REFGUID k, UINT64 *v) { return IMFSample_GetUINT64(((TrackedSample *)i)->inner, k, v); }
static HRESULT WINAPI ts_GetDouble(IMFSample *i, REFGUID k, double *v) { return IMFSample_GetDouble(((TrackedSample *)i)->inner, k, v); }
static HRESULT WINAPI ts_GetGUID(IMFSample *i, REFGUID k, GUID *v) { return IMFSample_GetGUID(((TrackedSample *)i)->inner, k, v); }
static HRESULT WINAPI ts_GetStringLength(IMFSample *i, REFGUID k, UINT32 *v) { return IMFSample_GetStringLength(((TrackedSample *)i)->inner, k, v); }
static HRESULT WINAPI ts_GetString(IMFSample *i, REFGUID k, LPWSTR b, UINT32 c, UINT32 *v) { return IMFSample_GetString(((TrackedSample *)i)->inner, k, b, c, v); }
static HRESULT WINAPI ts_GetAllocatedString(IMFSample *i, REFGUID k, LPWSTR *b, UINT32 *v) { return IMFSample_GetAllocatedString(((TrackedSample *)i)->inner, k, b, v); }
static HRESULT WINAPI ts_GetBlobSize(IMFSample *i, REFGUID k, UINT32 *v) { return IMFSample_GetBlobSize(((TrackedSample *)i)->inner, k, v); }
static HRESULT WINAPI ts_GetBlob(IMFSample *i, REFGUID k, UINT8 *b, UINT32 c, UINT32 *v) { return IMFSample_GetBlob(((TrackedSample *)i)->inner, k, b, c, v); }
static HRESULT WINAPI ts_GetAllocatedBlob(IMFSample *i, REFGUID k, UINT8 **b, UINT32 *v) { return IMFSample_GetAllocatedBlob(((TrackedSample *)i)->inner, k, b, v); }
static HRESULT WINAPI ts_GetUnknown(IMFSample *i, REFGUID k, REFIID riid, LPVOID *v) { return IMFSample_GetUnknown(((TrackedSample *)i)->inner, k, riid, v); }
static HRESULT WINAPI ts_SetItem(IMFSample *i, REFGUID k, REFPROPVARIANT v) { return IMFSample_SetItem(((TrackedSample *)i)->inner, k, v); }
static HRESULT WINAPI ts_DeleteItem(IMFSample *i, REFGUID k) { return IMFSample_DeleteItem(((TrackedSample *)i)->inner, k); }
static HRESULT WINAPI ts_DeleteAllItems(IMFSample *i) { return IMFSample_DeleteAllItems(((TrackedSample *)i)->inner); }
static HRESULT WINAPI ts_SetUINT32(IMFSample *i, REFGUID k, UINT32 v) { return IMFSample_SetUINT32(((TrackedSample *)i)->inner, k, v); }
static HRESULT WINAPI ts_SetUINT64(IMFSample *i, REFGUID k, UINT64 v) { return IMFSample_SetUINT64(((TrackedSample *)i)->inner, k, v); }
static HRESULT WINAPI ts_SetDouble(IMFSample *i, REFGUID k, double v) { return IMFSample_SetDouble(((TrackedSample *)i)->inner, k, v); }
static HRESULT WINAPI ts_SetGUID(IMFSample *i, REFGUID k, REFGUID v) { return IMFSample_SetGUID(((TrackedSample *)i)->inner, k, v); }
static HRESULT WINAPI ts_SetString(IMFSample *i, REFGUID k, LPCWSTR v) { return IMFSample_SetString(((TrackedSample *)i)->inner, k, v); }
static HRESULT WINAPI ts_SetBlob(IMFSample *i, REFGUID k, const UINT8 *b, UINT32 c) { return IMFSample_SetBlob(((TrackedSample *)i)->inner, k, b, c); }
static HRESULT WINAPI ts_SetUnknown(IMFSample *i, REFGUID k, IUnknown *v) { return IMFSample_SetUnknown(((TrackedSample *)i)->inner, k, v); }
static HRESULT WINAPI ts_LockStore(IMFSample *i) { return IMFSample_LockStore(((TrackedSample *)i)->inner); }
static HRESULT WINAPI ts_UnlockStore(IMFSample *i) { return IMFSample_UnlockStore(((TrackedSample *)i)->inner); }
static HRESULT WINAPI ts_GetCount(IMFSample *i, UINT32 *c) { return IMFSample_GetCount(((TrackedSample *)i)->inner, c); }
static HRESULT WINAPI ts_GetItemByIndex(IMFSample *i, UINT32 idx, GUID *k, PROPVARIANT *v) { return IMFSample_GetItemByIndex(((TrackedSample *)i)->inner, idx, k, v); }
static HRESULT WINAPI ts_CopyAllItems(IMFSample *i, IMFAttributes *d) { return IMFSample_CopyAllItems(((TrackedSample *)i)->inner, d); }
static HRESULT WINAPI ts_GetSampleFlags(IMFSample *i, DWORD *f) { return IMFSample_GetSampleFlags(((TrackedSample *)i)->inner, f); }
static HRESULT WINAPI ts_SetSampleFlags(IMFSample *i, DWORD f) { return IMFSample_SetSampleFlags(((TrackedSample *)i)->inner, f); }
static HRESULT WINAPI ts_GetSampleTime(IMFSample *i, LONGLONG *t) { return IMFSample_GetSampleTime(((TrackedSample *)i)->inner, t); }
static HRESULT WINAPI ts_SetSampleTime(IMFSample *i, LONGLONG t) { return IMFSample_SetSampleTime(((TrackedSample *)i)->inner, t); }
static HRESULT WINAPI ts_GetSampleDuration(IMFSample *i, LONGLONG *d) { return IMFSample_GetSampleDuration(((TrackedSample *)i)->inner, d); }
static HRESULT WINAPI ts_SetSampleDuration(IMFSample *i, LONGLONG d) { return IMFSample_SetSampleDuration(((TrackedSample *)i)->inner, d); }
static HRESULT WINAPI ts_GetBufferCount(IMFSample *i, DWORD *c) { return IMFSample_GetBufferCount(((TrackedSample *)i)->inner, c); }
static HRESULT WINAPI ts_GetBufferByIndex(IMFSample *i, DWORD idx, IMFMediaBuffer **b) { return IMFSample_GetBufferByIndex(((TrackedSample *)i)->inner, idx, b); }
static HRESULT WINAPI ts_ConvertToContiguousBuffer(IMFSample *i, IMFMediaBuffer **b) { return IMFSample_ConvertToContiguousBuffer(((TrackedSample *)i)->inner, b); }
static HRESULT WINAPI ts_AddBuffer(IMFSample *i, IMFMediaBuffer *b) { return IMFSample_AddBuffer(((TrackedSample *)i)->inner, b); }
static HRESULT WINAPI ts_RemoveBufferByIndex(IMFSample *i, DWORD idx) { return IMFSample_RemoveBufferByIndex(((TrackedSample *)i)->inner, idx); }
static HRESULT WINAPI ts_RemoveAllBuffers(IMFSample *i) { return IMFSample_RemoveAllBuffers(((TrackedSample *)i)->inner); }
static HRESULT WINAPI ts_GetTotalLength(IMFSample *i, DWORD *l) { return IMFSample_GetTotalLength(((TrackedSample *)i)->inner, l); }
static HRESULT WINAPI ts_CopyToBuffer(IMFSample *i, IMFMediaBuffer *b) { return IMFSample_CopyToBuffer(((TrackedSample *)i)->inner, b); }

static IMFSampleVtbl ts_vtbl = {
    ts_qi, ts_addref, ts_release,
    ts_GetItem, ts_GetItemType, ts_CompareItem, ts_Compare,
    ts_GetUINT32, ts_GetUINT64, ts_GetDouble, ts_GetGUID,
    ts_GetStringLength, ts_GetString, ts_GetAllocatedString,
    ts_GetBlobSize, ts_GetBlob, ts_GetAllocatedBlob, ts_GetUnknown,
    ts_SetItem, ts_DeleteItem, ts_DeleteAllItems,
    ts_SetUINT32, ts_SetUINT64, ts_SetDouble, ts_SetGUID,
    ts_SetString, ts_SetBlob, ts_SetUnknown,
    ts_LockStore, ts_UnlockStore, ts_GetCount, ts_GetItemByIndex, ts_CopyAllItems,
    ts_GetSampleFlags, ts_SetSampleFlags, ts_GetSampleTime, ts_SetSampleTime,
    ts_GetSampleDuration, ts_SetSampleDuration, ts_GetBufferCount, ts_GetBufferByIndex,
    ts_ConvertToContiguousBuffer, ts_AddBuffer, ts_RemoveBufferByIndex, ts_RemoveAllBuffers,
    ts_GetTotalLength, ts_CopyToBuffer
};

static IMFSample *make_tracked_sample(LONGLONG ts, LONG *live_counter)
{
    IMFSample *inner = NULL;
    IMFMediaBuffer *buf = NULL;
    if (MFCreateSample(&inner) != S_OK) return NULL;
    if (MFCreateMemoryBuffer(1764, &buf) != S_OK) { IMFSample_Release(inner); return NULL; }
    BYTE *p = NULL;
    if (IMFMediaBuffer_Lock(buf, &p, NULL, NULL) == S_OK) {
        memset(p, 0x33, 1764);
        IMFMediaBuffer_Unlock(buf);
    }
    IMFMediaBuffer_SetCurrentLength(buf, 1764);
    IMFSample_AddBuffer(inner, buf);
    IMFSample_SetSampleTime(inner, ts);
    IMFSample_SetSampleDuration(inner, 100000);
    IMFMediaBuffer_Release(buf);

    TrackedSample *t = (TrackedSample *)calloc(1, sizeof(*t));
    if (!t) { IMFSample_Release(inner); return NULL; }
    t->iface.lpVtbl = &ts_vtbl;
    t->inner = inner;
    t->ref = 1;
    t->live_counter = live_counter;
    InterlockedIncrement(live_counter);
    return &t->iface;
}

static void run_mfw_case(BOOL fail_after_first)
{
    H45Grabber g = { { &g_vtbl }, 1, 0, fail_after_first };
    IMFMediaType *pcm = NULL;
    CHECK(MFCreateMediaType(&pcm) == S_OK && pcm);
    if (!pcm) return;
    IMFMediaType_SetGUID(pcm, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(pcm, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
    IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400);

    IMFActivate *act = NULL;
    IMFMediaSink *sink = NULL;
    IMFSinkWriter *w = NULL;
    IMFAttributes *attrs = NULL;
    CHECK(MFCreateAttributes(&attrs, 2) == S_OK && attrs);
    if (attrs) IMFAttributes_SetUINT32(attrs, &MF_SINK_WRITER_DISABLE_THROTTLING, TRUE);
    CHECK(MFCreateSampleGrabberSinkActivate(pcm, &g.iface, &act) == S_OK && act);
    if (act) {
        IMFActivate_SetUINT32(act, &MF_SAMPLEGRABBERSINK_IGNORE_CLOCK, TRUE);
        CHECK(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink) == S_OK && sink);
        if (sink) {
            CHECK(MFCreateSinkWriterFromMediaSink(sink, attrs, &w) == S_OK && w);
            if (w) {
                CHECK(IMFSinkWriter_SetInputMediaType(w, 0, pcm, NULL) == S_OK);
                CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
                LONG live = 0;
                for (int k = 0; k < 16; k++) {
                    IMFSample *s = make_tracked_sample((LONGLONG)k * 100000, &live);
                    CHECK(s != NULL);
                    if (s) {
                        (void)IMFSinkWriter_WriteSample(w, 0, s);
                        IMFSample_Release(s);
                    }
                }
                HRESULT fhr = IMFSinkWriter_Finalize(w);
                if (!fail_after_first) CHECK(fhr == S_OK);
                else CHECK(fhr == E_FAIL || fhr == S_OK);
                IMFSinkWriter_Release(w);
                /* Every queued IMFSample* must have been released back to 0 */
                CHECK(live == 0);
            }
            IMFMediaSink_Shutdown(sink);
            IMFMediaSink_Release(sink);
        }
        IMFActivate_Release(act);
    }
    if (attrs) IMFAttributes_Release(attrs);
    IMFMediaType_Release(pcm);
}

static void test_mfwriter_h45_dse07(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK);
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET) == S_OK);
    run_mfw_case(FALSE);
    run_mfw_case(TRUE);
    MFShutdown();
    CoUninitialize();
}

int main(void)
{
    test_pipe_h42_nfi03();
    test_pipe_h45_prf04_07();
    test_registry_h42_nfi04_h45_nfi10();
    test_mfwriter_h45_dse07();
    if (fails) {
        printf("TEST_H45_P1_PIPE_REG_MFW_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H45_P1_PIPE_REG_MFW_1440 OK\n");
    return 0;
}
