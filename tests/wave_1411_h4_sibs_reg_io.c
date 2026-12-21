#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <activscp.h>
#include <shlwapi.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef NTSTATUS_ (WINAPI *pfn_RtlGetLastNtStatus)(void);
typedef DWORD (WINAPI *pfn_RtlNtStatusToDosError)(NTSTATUS_);

static pfn_RtlGetLastNtStatus g_get_nt_status;
static pfn_RtlNtStatusToDosError g_nt_to_dos;

static void arm_sentinel(void)
{
    g_nt_to_dos((NTSTATUS_)0xC000009Au); /* STATUS_INSUFFICIENT_RESOURCES */
    SetLastError(0);
    NTSTATUS_ s = g_get_nt_status();
    CHECK(s == (NTSTATUS_)0xC000009Au, "sentinel not armed: 0x%08lx", (unsigned long)s);
}

static void enable_priv(const WCHAR *name)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    LUID luid;
    if (LookupPrivilegeValueW(NULL, name, &luid)) {
        TOKEN_PRIVILEGES tp;
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
    }
    CloseHandle(tok);
}

/* ---------------- 1. Registry MountIoState durability barriers ---------------- */

typedef LONG (WINAPI *pfn_RegLoadAppKeyW)(LPCWSTR, PHKEY, REGSAM, DWORD, DWORD);

struct reg_writer_ctx {
    HKEY hApp;
    HANDLE ev_written;
    volatile LONG stop;
    volatile LONG last_seq;
};

static DWORD WINAPI reg_writer_thread(void *arg)
{
    struct reg_writer_ctx *c = (struct reg_writer_ctx *)arg;
    BYTE blob[2048];
    for (DWORD i = 1; i <= 40 && !InterlockedCompareExchange(&c->stop, 0, 0); i++) {
        memset(blob, (int)(i & 0xFF), sizeof(blob));
        RegSetValueExW(c->hApp, L"Blob", 0, REG_BINARY, blob, sizeof(blob));
        RegSetValueExW(c->hApp, L"Seq", 0, REG_DWORD, (const BYTE *)&i, sizeof(i));
        InterlockedExchange(&c->last_seq, (LONG)i);
        if (i == 1) SetEvent(c->ev_written);
    }
    return 0;
}

static void test_registry_mount_barriers(void)
{
    enable_priv(L"SeRestorePrivilege");
    enable_priv(L"SeBackupPrivilege");

    HMODULE adv = GetModuleHandleW(L"advapi32.dll");
    pfn_RegLoadAppKeyW pRegLoadAppKeyW = (pfn_RegLoadAppKeyW)GetProcAddress(adv, "RegLoadAppKeyW");
    CHECK(pRegLoadAppKeyW != NULL, "RegLoadAppKeyW export missing");
    if (!pRegLoadAppKeyW) return;

    WCHAR tmp[MAX_PATH], hive[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(hive, L"%lsw1411_app_%lu.hiv", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(hive);

    HKEY hApp = NULL;
    LONG r = pRegLoadAppKeyW(hive, &hApp, KEY_ALL_ACCESS, 0, 0);
    CHECK(r == ERROR_SUCCESS && hApp != NULL, "RegLoadAppKeyW failed (%ld)", r);
    if (r != ERROR_SUCCESS || !hApp) return;

    HKEY hDst = NULL;
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_w1411_dst");
    r = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_w1411_dst", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hDst, NULL);
    CHECK(r == ERROR_SUCCESS && hDst != NULL, "create restore dst (%ld)", r);

    /* Concurrent writer + RegFlushKey + direct hive read + RegRestoreKeyW */
    struct reg_writer_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.hApp = hApp;
    ctx.ev_written = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, reg_writer_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread reg_writer");
    if (th) {
        WaitForSingleObject(ctx.ev_written, 5000);
        for (int iter = 0; iter < 15; iter++) {
            LONG fr = RegFlushKey(hApp);
            CHECK(fr == ERROR_SUCCESS, "concurrent RegFlushKey iter=%d (%ld)", iter, fr);

            /* Immediately read hive file on disk: must be a complete, valid regf image */
            HANDLE hf = CreateFileW(hive, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "open hive after flush iter=%d (err=%lu)", iter, (unsigned long)GetLastError());
            if (hf != INVALID_HANDLE_VALUE) {
                char hdr[4] = {0};
                DWORD got = 0;
                BOOL ok = ReadFile(hf, hdr, 4, &got, NULL);
                DWORD fsz = GetFileSize(hf, NULL);
                CloseHandle(hf);
                CHECK(ok && got == 4 && memcmp(hdr, "regf", 4) == 0 && fsz >= 4096,
                      "hive header/size invalid iter=%d ok=%d got=%lu sz=%lu", iter, ok, (unsigned long)got, (unsigned long)fsz);
            }

            /* restore_key() must wait_mount_io_idle(path) so it never reads a torn/stale file */
            if (hDst) {
                LONG rr = RegRestoreKeyW(hDst, hive, 0);
                CHECK(rr == ERROR_SUCCESS, "concurrent RegRestoreKeyW iter=%d (%ld)", iter, rr);
            }
        }
        WaitForSingleObject(th, 15000);
        CloseHandle(th);
    }
    CloseHandle(ctx.ev_written);

    /* Deterministic durability barrier: write final sentinel -> RegFlushKey -> RegRestoreKeyW immediately observes it */
    DWORD final_val = 0x1411BEEFu;
    r = RegSetValueExW(hApp, L"Seq", 0, REG_DWORD, (const BYTE *)&final_val, sizeof(final_val));
    CHECK(r == ERROR_SUCCESS, "final RegSetValueExW (%ld)", r);
    r = RegFlushKey(hApp);
    CHECK(r == ERROR_SUCCESS, "final RegFlushKey (%ld)", r);

    if (hDst) {
        r = RegRestoreKeyW(hDst, hive, 0);
        CHECK(r == ERROR_SUCCESS, "final RegRestoreKeyW (%ld)", r);
        DWORD got_val = 0, got_type = 0, got_len = sizeof(got_val);
        r = RegQueryValueExW(hDst, L"Seq", NULL, &got_type, (BYTE *)&got_val, &got_len);
        CHECK(r == ERROR_SUCCESS && got_type == REG_DWORD && got_val == final_val,
              "restored Seq mismatch r=%ld type=%lu val=0x%08lx", r, (unsigned long)got_type, (unsigned long)got_val);
        RegCloseKey(hDst);
    }
    RegCloseKey(hApp);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_w1411_dst");
    DeleteFileW(hive);
}

/* ---------------- 2A. dirwatch.cpp TEB.LastStatusValue ---------------- */

struct dw_ctx {
    HANDLE hDir;
    HANDLE ev_ready;
    BOOL ok;
    DWORD err;
    NTSTATUS_ nt;
};

static DWORD WINAPI dw_sync_thread(void *arg)
{
    struct dw_ctx *c = (struct dw_ctx *)arg;
    DWORD buf[64];
    DWORD ret = 0;
    arm_sentinel();
    SetEvent(c->ev_ready);
    c->ok = ReadDirectoryChangesW(c->hDir, buf, sizeof(buf), FALSE,
                                  FILE_NOTIFY_CHANGE_FILE_NAME, &ret, NULL, NULL);
    c->err = GetLastError();
    c->nt = g_get_nt_status();
    return 0;
}

static void test_dirwatch_last_status(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dir, L"%lsw1411_dw_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);

    HANDLE hDir = CreateFileW(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hDir != INVALID_HANDLE_VALUE, "open dirwatch dir (%lu)", (unsigned long)GetLastError());
    if (hDir == INVALID_HANDLE_VALUE) { RemoveDirectoryW(dir); return; }

    struct dw_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.hDir = hDir;
    ctx.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, dw_sync_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread dw_sync_thread");
    if (th) {
        WaitForSingleObject(ctx.ev_ready, 5000);
        for (int i = 0; i < 50; i++) {
            Sleep(10);
            if (CancelSynchronousIo(th)) break;
        }
        DWORD wr = WaitForSingleObject(th, 5000);
        CHECK(wr == WAIT_OBJECT_0, "dw_sync_thread did not exit after CancelSynchronousIo");
        CloseHandle(th);
        CHECK(!ctx.ok && ctx.err == ERROR_OPERATION_ABORTED && ctx.nt == (NTSTATUS_)0xC0000120u,
              "dirwatch sync cancel: ok=%d err=%lu nt=0x%08lx", ctx.ok, (unsigned long)ctx.err, (unsigned long)ctx.nt);
    }
    CloseHandle(ctx.ev_ready);
    CloseHandle(hDir);
    RemoveDirectoryW(dir);
}

/* ---------------- 2B. iocp.cpp TEB.LastStatusValue ---------------- */

static void test_iocp_last_status(void)
{
    WCHAR pname[128];
    wsprintfW(pname, L"\\\\.\\pipe\\w1411_iocp_%lu", (unsigned long)GetCurrentProcessId());

    /* GetQueuedCompletionStatus + GetOverlappedResult cancelled */
    HANDLE hSrv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                   PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                   1, 4096, 4096, 0, NULL);
    HANDLE hCli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hSrv != INVALID_HANDLE_VALUE && hCli != INVALID_HANDLE_VALUE, "iocp pipe open");

    HANDLE iocp = CreateIoCompletionPort(hCli, NULL, 0x1411, 0);
    CHECK(iocp != NULL, "CreateIoCompletionPort");

    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    char buf[32];
    DWORD n = 0;
    BOOL ok = ReadFile(hCli, buf, sizeof(buf), &n, &ov);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "iocp pend read ok=%d err=%lu", ok, (unsigned long)GetLastError());

    CHECK(CancelIoEx(hCli, &ov), "CancelIoEx");

    DWORD bytes = 0;
    ULONG_PTR key = 0;
    OVERLAPPED *pov = NULL;
    arm_sentinel();
    ok = GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 5000);
    DWORD e = GetLastError();
    NTSTATUS_ nt = g_get_nt_status();
    CHECK(!ok && pov == &ov && e == ERROR_OPERATION_ABORTED && nt == (NTSTATUS_)0xC0000120u,
          "GQCS cancel: ok=%d pov=%p err=%lu nt=0x%08lx", ok, (void *)pov, (unsigned long)e, (unsigned long)nt);

    /* ov_fail_status via GetOverlappedResult (cancelled) */
    arm_sentinel();
    ok = GetOverlappedResult(hCli, &ov, &bytes, TRUE);
    e = GetLastError();
    nt = g_get_nt_status();
    CHECK(!ok && e == ERROR_OPERATION_ABORTED && nt == (NTSTATUS_)0xC0000120u,
          "GOR cancel: ok=%d err=%lu nt=0x%08lx", ok, (unsigned long)e, (unsigned long)nt);

    /* tt_async_io immediate failure on closed peer: write -> ERROR_NO_DATA, read -> ERROR_BROKEN_PIPE */
    CloseHandle(hSrv);
    Sleep(20);
    OVERLAPPED ov2;
    memset(&ov2, 0, sizeof(ov2));
    ov2.hEvent = ov.hEvent;
    ResetEvent(ov2.hEvent);
    arm_sentinel();
    ok = WriteFile(hCli, "hi", 2, &n, &ov2);
    e = GetLastError();
    nt = g_get_nt_status();
    CHECK(!ok && e == ERROR_NO_DATA && (nt == (NTSTATUS_)0xC00000B1u || nt == (NTSTATUS_)0xC000014Bu),
          "async_io write closed: ok=%d err=%lu nt=0x%08lx", ok, (unsigned long)e, (unsigned long)nt);

    ResetEvent(ov2.hEvent);
    arm_sentinel();
    ok = ReadFile(hCli, buf, sizeof(buf), &n, &ov2);
    e = GetLastError();
    nt = g_get_nt_status();
    CHECK(!ok && e == ERROR_BROKEN_PIPE && nt == (NTSTATUS_)0xC000014Bu,
          "async_io read closed: ok=%d err=%lu nt=0x%08lx", ok, (unsigned long)e, (unsigned long)nt);

    CloseHandle(ov.hEvent);
    CloseHandle(iocp);
    CloseHandle(hCli);

    /* ov_fail_status with STATUS_END_OF_FILE -> ERROR_HANDLE_EOF */
    WCHAR tmp[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(fpath, L"%lsw1411_eof_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open eof file");
    if (hf != INVALID_HANDLE_VALUE) {
        OVERLAPPED ove;
        memset(&ove, 0, sizeof(ove));
        ove.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        /* Manually drive GetOverlappedResult against STATUS_END_OF_FILE completion */
        ove.Internal = (ULONG_PTR)0xC0000011u; /* STATUS_END_OF_FILE */
        ove.InternalHigh = 0;
        SetEvent(ove.hEvent);
        arm_sentinel();
        ok = GetOverlappedResult(hf, &ove, &bytes, FALSE);
        e = GetLastError();
        nt = g_get_nt_status();
        CHECK(!ok && e == ERROR_HANDLE_EOF && nt == (NTSTATUS_)0xC0000011u,
              "GOR EOF: ok=%d err=%lu nt=0x%08lx", ok, (unsigned long)e, (unsigned long)nt);
        CloseHandle(ove.hEvent);
        CloseHandle(hf);
        DeleteFileW(fpath);
    }
}

/* ---------------- 2C. pipe.cpp TEB.LastStatusValue ---------------- */

static void WINAPI dummy_apc(DWORD err, DWORD bytes, LPOVERLAPPED ov) { (void)err; (void)bytes; (void)ov; }

static void test_pipe_last_status(void)
{
    WCHAR pname[128];
    wsprintfW(pname, L"\\\\.\\pipe\\w1411_pipe_%lu", (unsigned long)GetCurrentProcessId());

    HANDLE hSrv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                   PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                   1, 4096, 4096, 0, NULL);
    CHECK(hSrv != INVALID_HANDLE_VALUE, "CreateNamedPipeW listening");
    if (hSrv == INVALID_HANDLE_VALUE) return;

    char buf[32];
    DWORD n = 0;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));

    /* Listening server pipe: ReadFile, ReadFileEx, PeekNamedPipe, TransactNamedPipe */
    arm_sentinel();
    BOOL ok = ReadFile(hSrv, buf, sizeof(buf), &n, NULL);
    DWORD e = GetLastError();
    NTSTATUS_ nt = g_get_nt_status();
    CHECK(!ok && e == ERROR_PIPE_LISTENING && nt == (NTSTATUS_)0xC00000B3u,
          "pipe listen ReadFile: ok=%d err=%lu nt=0x%08lx", ok, (unsigned long)e, (unsigned long)nt);

    arm_sentinel();
    ok = ReadFileEx(hSrv, buf, sizeof(buf), &ov, dummy_apc);
    e = GetLastError();
    nt = g_get_nt_status();
    CHECK(!ok && e == ERROR_PIPE_LISTENING && nt == (NTSTATUS_)0xC00000B3u,
          "pipe listen ReadFileEx: ok=%d err=%lu nt=0x%08lx", ok, (unsigned long)e, (unsigned long)nt);

    arm_sentinel();
    ok = PeekNamedPipe(hSrv, buf, sizeof(buf), &n, NULL, NULL);
    e = GetLastError();
    nt = g_get_nt_status();
    CHECK(!ok && e == ERROR_BAD_PIPE && nt == (NTSTATUS_)0xC00000ADu,
          "pipe listen PeekNamedPipe: ok=%d err=%lu nt=0x%08lx", ok, (unsigned long)e, (unsigned long)nt);

    arm_sentinel();
    ok = TransactNamedPipe(hSrv, "a", 1, buf, sizeof(buf), &n, NULL);
    e = GetLastError();
    nt = g_get_nt_status();
    CHECK(!ok && e == ERROR_BAD_PIPE && nt == (NTSTATUS_)0xC00000ADu,
          "pipe listen TransactNamedPipe: ok=%d err=%lu nt=0x%08lx", ok, (unsigned long)e, (unsigned long)nt);

    /* Connect client (in byte read mode by default), test TransactNamedPipe on byte-mode pipe */
    HANDLE hCli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hCli != INVALID_HANDLE_VALUE, "pipe client connect");
    if (hCli != INVALID_HANDLE_VALUE) {
        arm_sentinel();
        ok = TransactNamedPipe(hCli, "a", 1, buf, sizeof(buf), &n, NULL);
        e = GetLastError();
        nt = g_get_nt_status();
        CHECK(!ok && e == ERROR_BAD_PIPE && nt == (NTSTATUS_)0xC00000ADu,
              "pipe byte TransactNamedPipe: ok=%d err=%lu nt=0x%08lx", ok, (unsigned long)e, (unsigned long)nt);

        /* Close server -> client WriteFile (ERROR_NO_DATA / STATUS_PIPE_CLOSING), ReadFile, ReadFileEx, PeekNamedPipe */
        CloseHandle(hSrv);
        hSrv = INVALID_HANDLE_VALUE;

        arm_sentinel();
        ok = WriteFile(hCli, "x", 1, &n, NULL);
        e = GetLastError();
        nt = g_get_nt_status();
        CHECK(!ok && e == ERROR_NO_DATA && nt == (NTSTATUS_)0xC00000B1u,
              "pipe closed WriteFile: ok=%d err=%lu nt=0x%08lx", ok, (unsigned long)e, (unsigned long)nt);

        arm_sentinel();
        ok = ReadFile(hCli, buf, sizeof(buf), &n, NULL);
        e = GetLastError();
        nt = g_get_nt_status();
        CHECK(!ok && e == ERROR_BROKEN_PIPE && nt == (NTSTATUS_)0xC000014Bu,
              "pipe closed ReadFile: ok=%d err=%lu nt=0x%08lx", ok, (unsigned long)e, (unsigned long)nt);

        arm_sentinel();
        ok = ReadFileEx(hCli, buf, sizeof(buf), &ov, dummy_apc);
        e = GetLastError();
        nt = g_get_nt_status();
        CHECK(!ok && e == ERROR_BROKEN_PIPE && nt == (NTSTATUS_)0xC000014Bu,
              "pipe closed ReadFileEx: ok=%d err=%lu nt=0x%08lx", ok, (unsigned long)e, (unsigned long)nt);

        arm_sentinel();
        ok = PeekNamedPipe(hCli, buf, sizeof(buf), &n, NULL, NULL);
        e = GetLastError();
        nt = g_get_nt_status();
        CHECK(!ok && e == ERROR_BROKEN_PIPE && nt == (NTSTATUS_)0xC000014Bu,
              "pipe closed PeekNamedPipe: ok=%d err=%lu nt=0x%08lx", ok, (unsigned long)e, (unsigned long)nt);

        CloseHandle(hCli);
    }
    if (hSrv != INVALID_HANDLE_VALUE) CloseHandle(hSrv);

    /* DisconnectNamedPipe -> client FlushFileBuffers (ERROR_PIPE_NOT_CONNECTED / STATUS_PIPE_DISCONNECTED) */
    wsprintfW(pname, L"\\\\.\\pipe\\w1411_pipe2_%lu", (unsigned long)GetCurrentProcessId());
    hSrv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    hCli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (hSrv != INVALID_HANDLE_VALUE && hCli != INVALID_HANDLE_VALUE) {
        DisconnectNamedPipe(hSrv);
        arm_sentinel();
        ok = FlushFileBuffers(hCli);
        e = GetLastError();
        nt = g_get_nt_status();
        CHECK(!ok && e == ERROR_PIPE_NOT_CONNECTED && nt == (NTSTATUS_)0xC00000B0u,
              "pipe disconnected FlushFileBuffers: ok=%d err=%lu nt=0x%08lx", ok, (unsigned long)e, (unsigned long)nt);
    }
    if (hCli != INVALID_HANDLE_VALUE) CloseHandle(hCli);
    if (hSrv != INVALID_HANDLE_VALUE) CloseHandle(hSrv);
}

/* ---------------- 2D. process_suspend.cpp TEB.LastStatusValue ---------------- */

static void test_thread_context_last_status(void)
{
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL;

    arm_sentinel();
    BOOL ok = GetThreadContext((HANDLE)(ULONG_PTR)0xDEAD, &ctx);
    DWORD e = GetLastError();
    NTSTATUS_ nt = g_get_nt_status();
    CHECK(!ok && e == ERROR_INVALID_HANDLE && nt == (NTSTATUS_)0xC0000008u,
          "GetThreadContext bad handle: ok=%d err=%lu nt=0x%08lx", ok, (unsigned long)e, (unsigned long)nt);

    HANDLE hLim = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    CHECK(hLim != NULL, "OpenThread limited (%lu)", (unsigned long)GetLastError());
    if (hLim) {
        arm_sentinel();
        ok = GetThreadContext(hLim, &ctx);
        e = GetLastError();
        nt = g_get_nt_status();
        CHECK(!ok && e == ERROR_ACCESS_DENIED && nt == (NTSTATUS_)0xC0000022u,
              "GetThreadContext access denied: ok=%d err=%lu nt=0x%08lx", ok, (unsigned long)e, (unsigned long)nt);
        CloseHandle(hLim);
    }

#ifndef _WIN64
    ctx.ContextFlags = 0xFFFFFFFFu;
    arm_sentinel();
    ok = GetThreadContext(GetCurrentThread(), &ctx);
    e = GetLastError();
    nt = g_get_nt_status();
    CHECK(!ok && e == ERROR_INVALID_PARAMETER && nt == (NTSTATUS_)0xC000000Du,
          "GetThreadContext i386 bad flags: ok=%d err=%lu nt=0x%08lx", ok, (unsigned long)e, (unsigned long)nt);
#endif
}

/* ---------------- 3. Newly unified allocator call sites ---------------- */

static void test_unified_allocators(void)
{
    /* shlwapi_assoc.cpp (tt_CoTaskMemAlloc) */
    {
        PERCEIVED pt = PERCEIVED_TYPE_UNKNOWN;
        PERCEIVEDFLAG pf = 0;
        PWSTR psz = NULL;
        HRESULT hr = AssocGetPerceivedType(L".txt", &pt, &pf, &psz);
        CHECK(hr == S_OK && psz != NULL && lstrcmpiW(psz, L"text") == 0,
              "AssocGetPerceivedType(.txt) hr=0x%08lx psz=%ls", (unsigned long)hr, psz ? psz : L"(null)");
        if (psz) CoTaskMemFree(psz);
    }

    /* shlwapi_str.cpp (tt_CoTaskMemFree via StrRetToBufW) */
    {
        STRRET sr;
        memset(&sr, 0, sizeof(sr));
        sr.uType = STRRET_WSTR;
        const WCHAR *src = L"w1411_strret";
        sr.pOleStr = (LPWSTR)CoTaskMemAlloc((lstrlenW(src) + 1) * sizeof(WCHAR));
        CHECK(sr.pOleStr != NULL, "CoTaskMemAlloc for STRRET");
        if (sr.pOleStr) {
            lstrcpyW(sr.pOleStr, src);
            WCHAR out[64] = {0};
            HRESULT hr = StrRetToBufW(&sr, NULL, out, 64);
            CHECK(hr == S_OK && lstrcmpW(out, src) == 0, "StrRetToBufW hr=0x%08lx out=%ls", (unsigned long)hr, out);
        }
    }

    /* url.dll (tt_LocalAlloc via TranslateURLW) */
    {
        HMODULE hUrl = LoadLibraryW(L"url.dll");
        typedef HRESULT (WINAPI *pfn_TranslateURLW)(LPCWSTR, DWORD, LPWSTR *);
        pfn_TranslateURLW pTU = hUrl ? (pfn_TranslateURLW)GetProcAddress(hUrl, "TranslateURLW") : NULL;
        CHECK(pTU != NULL, "url.dll TranslateURLW missing");
        if (pTU) {
            LPWSTR out = NULL;
            HRESULT hr = pTU(L"www.example.com", 1 /* TRANSLATEURL_FL_GUESS_PROTOCOL */, &out);
            CHECK(hr == S_OK && out != NULL && wcsstr(out, L"www.example.com") != NULL,
                  "TranslateURLW hr=0x%08lx out=%ls", (unsigned long)hr, out ? out : L"(null)");
            if (out) LocalFree(out);
        }
        if (hUrl) FreeLibrary(hUrl);
    }

    /* stdctrls.cpp (multiline EDIT EM_GETHANDLE -> tt_LocalAlloc/ReAlloc/Lock/Unlock/Size/Free) */
    {
        HWND hw = CreateWindowExW(0, L"EDIT", L"hello_w1411", WS_OVERLAPPED | ES_MULTILINE,
                                  0, 0, 100, 40, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(hw != NULL, "CreateWindowExW EDIT");
        if (hw) {
            HLOCAL hloc = (HLOCAL)SendMessageW(hw, EM_GETHANDLE, 0, 0);
            CHECK(hloc != NULL, "EM_GETHANDLE returned NULL");
            if (hloc) {
                const WCHAR *p = (const WCHAR *)LocalLock(hloc);
                CHECK(p != NULL && lstrcmpW(p, L"hello_w1411") == 0, "EM_GETHANDLE text=%ls", p ? p : L"(null)");
                if (p) LocalUnlock(hloc);
            }
            SetWindowTextW(hw, L"longer_text_for_local_realloc_in_w1411_edit_control");
            hloc = (HLOCAL)SendMessageW(hw, EM_GETHANDLE, 0, 0);
            if (hloc) {
                const WCHAR *p = (const WCHAR *)LocalLock(hloc);
                CHECK(p != NULL && lstrcmpW(p, L"longer_text_for_local_realloc_in_w1411_edit_control") == 0,
                      "EM_GETHANDLE resized text=%ls", p ? p : L"(null)");
                if (p) LocalUnlock(hloc);
            }
            DestroyWindow(hw);
        }
    }

    /* COM: msxml.cpp (tt_VariantCopyInd) + p2_web_script_classes.cpp (tt_SysStringByteLen / tt_SysAllocStringByteLen) */
    {
        HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

        /* MSXML DOMDocument60: setAttribute with VT_BYREF|VT_BSTR exercises VariantCopyInd */
        CLSID clsid_dom;
        if (SUCCEEDED(CLSIDFromProgID(L"MSXML2.DOMDocument.6.0", &clsid_dom))) {
            IDispatch *doc = NULL;
            hr = CoCreateInstance(&clsid_dom, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&doc);
            CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance MSXML2.DOMDocument.6.0 hr=0x%08lx", (unsigned long)hr);
            if (doc) {
                /* loadXML("<r/>") */
                LPOLESTR mLoad = (LPOLESTR)L"loadXML";
                DISPID did = 0;
                if (SUCCEEDED(doc->lpVtbl->GetIDsOfNames(doc, &IID_NULL, &mLoad, 1, LOCALE_USER_DEFAULT, &did))) {
                    VARIANT arg, res;
                    VariantInit(&arg); VariantInit(&res);
                    arg.vt = VT_BSTR;
                    arg.bstrVal = SysAllocString(L"<r/>");
                    DISPPARAMS dp = { &arg, NULL, 1, 0 };
                    hr = doc->lpVtbl->Invoke(doc, did, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, &res, NULL, NULL);
                    CHECK(SUCCEEDED(hr) && res.vt == VT_BOOL && res.boolVal == VARIANT_TRUE,
                          "msxml loadXML hr=0x%08lx", (unsigned long)hr);
                    VariantClear(&arg); VariantClear(&res);
                }
                /* documentElement.setAttribute("k", VT_BYREF|VT_BSTR "v1411") */
                LPOLESTR mRoot = (LPOLESTR)L"documentElement";
                if (SUCCEEDED(doc->lpVtbl->GetIDsOfNames(doc, &IID_NULL, &mRoot, 1, LOCALE_USER_DEFAULT, &did))) {
                    VARIANT vroot;
                    VariantInit(&vroot);
                    DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
                    hr = doc->lpVtbl->Invoke(doc, did, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &dp0, &vroot, NULL, NULL);
                    if (SUCCEEDED(hr) && vroot.vt == VT_DISPATCH && vroot.pdispVal) {
                        IDispatch *el = vroot.pdispVal;
                        LPOLESTR mSet = (LPOLESTR)L"setAttribute";
                        LPOLESTR mGet = (LPOLESTR)L"getAttribute";
                        DISPID dSet = 0, dGet = 0;
                        if (SUCCEEDED(el->lpVtbl->GetIDsOfNames(el, &IID_NULL, &mSet, 1, LOCALE_USER_DEFAULT, &dSet)) &&
                            SUCCEEDED(el->lpVtbl->GetIDsOfNames(el, &IID_NULL, &mGet, 1, LOCALE_USER_DEFAULT, &dGet))) {
                            BSTR bv = SysAllocString(L"v1411");
                            VARIANT args[2];
                            VariantInit(&args[0]); VariantInit(&args[1]);
                            args[0].vt = VT_BYREF | VT_BSTR;
                            args[0].pbstrVal = &bv;
                            args[1].vt = VT_BSTR;
                            args[1].bstrVal = SysAllocString(L"k");
                            DISPPARAMS dps = { args, NULL, 2, 0 };
                            hr = el->lpVtbl->Invoke(el, dSet, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dps, NULL, NULL, NULL);
                            CHECK(SUCCEEDED(hr), "msxml setAttribute(VT_BYREF|VT_BSTR) hr=0x%08lx", (unsigned long)hr);
                            SysFreeString(bv);
                            SysFreeString(args[1].bstrVal);

                            VARIANT ag, rg;
                            VariantInit(&ag); VariantInit(&rg);
                            ag.vt = VT_BSTR; ag.bstrVal = SysAllocString(L"k");
                            DISPPARAMS dpg = { &ag, NULL, 1, 0 };
                            hr = el->lpVtbl->Invoke(el, dGet, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dpg, &rg, NULL, NULL);
                            CHECK(SUCCEEDED(hr) && rg.vt == VT_BSTR && rg.bstrVal && lstrcmpW(rg.bstrVal, L"v1411") == 0,
                                  "msxml getAttribute hr=0x%08lx vt=%u", (unsigned long)hr, rg.vt);
                            VariantClear(&ag); VariantClear(&rg);
                        }
                    }
                    VariantClear(&vroot);
                }
                doc->lpVtbl->Release(doc);
            }
        }

        /* VBScript (p2_web_script_classes.cpp): byte-string funcs (LenB/ChrB/RightB/AscB) -> tt_SysAllocStringByteLen/tt_SysStringByteLen */
        {
            static const GUID clsid_vbs = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
            static const GUID iid_as    = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef _WIN64
            static const GUID iid_asp   = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
            static const GUID iid_asp   = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif
            IActiveScript *as = NULL;
            hr = CoCreateInstance(&clsid_vbs, NULL, CLSCTX_INPROC_SERVER, &iid_as, (void **)&as);
            CHECK(SUCCEEDED(hr) && as != NULL, "CoCreateInstance VBScript hr=0x%08lx", (unsigned long)hr);
            if (as) {
                IActiveScriptParse *asp = NULL;
                hr = as->lpVtbl->QueryInterface(as, &iid_asp, (void **)&asp);
                CHECK(SUCCEEDED(hr) && asp != NULL, "VBScript QI IActiveScriptParse hr=0x%08lx", (unsigned long)hr);
                if (asp) {
                    hr = asp->lpVtbl->InitNew(asp);
                    CHECK(SUCCEEDED(hr), "VBScript InitNew hr=0x%08lx", (unsigned long)hr);
                    VARIANT rv;
                    VariantInit(&rv);
                    hr = asp->lpVtbl->ParseScriptText(
                        asp, L"LenB(ChrB(65)) * 100 + AscB(ChrB(66)) + LenB(LeftB(\"AB\", 3)) * 10",
                        NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &rv, NULL);
                    CHECK(SUCCEEDED(hr) && (rv.vt == VT_I4 || rv.vt == VT_I2) && (rv.vt == VT_I4 ? rv.lVal : rv.iVal) == 196,
                          "VBScript byte-string Eval hr=0x%08lx vt=%u val=%ld", (unsigned long)hr, rv.vt,
                          (long)(rv.vt == VT_I4 ? rv.lVal : rv.iVal));
                    VariantClear(&rv);
                    asp->lpVtbl->Release(asp);
                }
                as->lpVtbl->Close(as);
                as->lpVtbl->Release(as);
            }
        }

        CoUninitialize();
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    g_get_nt_status = (pfn_RtlGetLastNtStatus)GetProcAddress(nt, "RtlGetLastNtStatus");
    g_nt_to_dos = (pfn_RtlNtStatusToDosError)GetProcAddress(nt, "RtlNtStatusToDosError");
    CHECK(g_get_nt_status != NULL && g_nt_to_dos != NULL, "ntdll RtlGetLastNtStatus/RtlNtStatusToDosError");
    if (!g_get_nt_status || !g_nt_to_dos) return 1;

    test_registry_mount_barriers();
    test_dirwatch_last_status();
    test_iocp_last_status();
    test_pipe_last_status();
    test_thread_context_last_status();
    test_unified_allocators();

    if (g_fail) {
        printf("WAVE_1411_H4_SIBS_REG_IO FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1411_H4_SIBS_REG_IO OK\n");
    return 0;
}
