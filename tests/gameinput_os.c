/* The OS pieces Microsoft's GameInput redistributable (src/redist.cpp entry "gameinput") runs on:
 *   - gameinput.dll (src/gameinput.cpp): absent until GameInputRedist.dll is installed, then a forwarder to it
 *     (a fake redistributable: tests/gameinput_fake_dll.c; one without the exports: tests/fakedll_dll.c)
 *   - WNF (src/wnf.cpp): the foreground process id state the GameInput service gates input with
 *   - NtQueryLicenseValue, RtlDisownModuleHeapAllocation (src/ntdll.cpp)
 *   - WTSEnumerateSessions, WTSQueryUserToken (src/session.cpp; only in a service; "uac" mode: the filtered token)
 *   - HSTRING_HEADER filled by the caller (src/session.cpp: Windows' layout)
 * Run: gameinput_os.exe (the parent; it starts itself with "child <mode>" for the gameinput.dll cases). */
#define COBJMACROS
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <stdlib.h>
#include <wtsapi32.h>
#include <winstring.h>
#include <roapi.h>
#include <oleauto.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(expr, want) do { HRESULT hr_ = (expr); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = 0x%08lx, want 0x%08lx\n", __LINE__, #expr, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS 0
#define ST_INVALID_PARAMETER ((NTSTATUS_)0xC000000D)
#define ST_BUFFER_TOO_SMALL ((NTSTATUS_)0xC0000023)
#define ST_OBJECT_NAME_NOT_FOUND ((NTSTATUS_)0xC0000034)

static FARPROC nt(const char *name) { return GetProcAddress(GetModuleHandleA("ntdll.dll"), name); }

/* ------------------------------------------------------------------ gameinput.dll */

static const char *redist_dir(void) { return sizeof(void *) == 8 ? "C:\\Program Files\\Microsoft GameInput\\x64" : "C:\\Program Files\\Microsoft GameInput\\x86"; }
static void redist_path(char *out, size_t n) { snprintf(out, n, "%s\\GameInputRedist.dll", redist_dir()); }
static const GUID IID_test = { 0x11be2a7e, 0x4254, 0x445a, { 0x9c, 0x09, 0xff, 0xc4, 0x0f, 0x00, 0x69, 0x18 } };

/* a child process: gameinput.dll as the parent arranged it ("absent", "noexports", "fake") */
static int child(const char *mode)
{
    SetLastError(0xdeadbeef);
    HMODULE m = LoadLibraryA("gameinput.dll");
    if (!strcmp(mode, "absent")) {
        CHECK(!m);
        CHECK(GetLastError() == ERROR_MOD_NOT_FOUND);
        return fails;
    }
    CHECK(m != NULL);
    if (!m) return fails;
    HRESULT (WINAPI *create)(void **) = (void *)GetProcAddress(m, "GameInputCreate");
    HRESULT (WINAPI *init)(const GUID *, void **) = (void *)GetProcAddress(m, "GameInputInitialize");
    CHECK(create && init);
    if (!create || !init) return fails;
    void *out = (void *)1;
    if (!strcmp(mode, "noexports")) {   /* the installed DLL lacks the export: ERROR_PROC_NOT_FOUND, out cleared */
        CHECK_HR(create(&out), HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND));
        CHECK(out == NULL);
        out = (void *)1;
        CHECK_HR(init(&IID_test, &out), HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND));
        CHECK(out == NULL);
        CHECK_HR(create(NULL), HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND));   /* NULL out: not written */
        return fails;
    }
    /* "fake": both calls reach the installed DLL with their arguments, and its results come back */
    CHECK_HR(create(&out), S_OK);
    CHECK(out == (void *)0x1234);
    out = NULL;
    CHECK_HR(init(&IID_test, &out), S_OK);
    CHECK(out == (void *)&IID_test);   /* (the fake returns the IID it was given) */
    CHECK_HR(create(NULL), E_POINTER);   /* NULL out goes to the implementation, which decides */
    CHECK_HR(init(NULL, &out), E_INVALIDARG);
    /* the installed DLL is loaded once, from its directory */
    char p[MAX_PATH], q[MAX_PATH]; redist_path(p, sizeof p);
    HMODULE impl = GetModuleHandleA(p);
    CHECK(impl != NULL);
    CHECK(GetModuleFileNameA(impl, q, sizeof q) && !lstrcmpiA(p, q));
    return fails;
}

static DWORD run_child(const char *mode)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" child %s", exe, mode);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { printf("FAIL: cannot start %s\n", cmd); return 99; }
    WaitForSingleObject(pi.hProcess, 60000);
    DWORD code = 99; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code;
}

static void test_gameinput_dll(void)
{
    char dst[MAX_PATH], exe[MAX_PATH], src[MAX_PATH];
    redist_path(dst, sizeof dst);
    DeleteFileA(dst);
    CHECK(run_child("absent") == 0);   /* nothing installed: no builtin either (the redistributable is what installs) */
    CreateDirectoryA("C:\\Program Files\\Microsoft GameInput", NULL);
    CHECK(CreateDirectoryA(redist_dir(), NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    GetModuleFileNameA(NULL, exe, sizeof exe);
    char *slash = strrchr(exe, '\\');
    if (slash) *slash = 0;
    snprintf(src, sizeof src, "%s\\fakedll.dll", exe);
    CHECK(CopyFileA(src, dst, FALSE));
    CHECK(run_child("noexports") == 0);
    snprintf(src, sizeof src, "%s\\gameinput_fake.dll", exe);
    CHECK(CopyFileA(src, dst, FALSE));
    CHECK(run_child("fake") == 0);
    CHECK(DeleteFileA(dst));
    RemoveDirectoryA(redist_dir());
    RemoveDirectoryA("C:\\Program Files\\Microsoft GameInput");
    CHECK(run_child("absent") == 0);   /* removed: absent again */
}

/* ------------------------------------------------------------------ WNF */

typedef NTSTATUS_ (WINAPI *wnf_cb)(ULONGLONG, ULONG, const void *, void *, const void *, ULONG);
static NTSTATUS_ (WINAPI *pNtQueryWnfStateData)(const ULONGLONG *, const void *, const void *, ULONG *, void *, ULONG *);
static NTSTATUS_ (WINAPI *pRtlSubscribe)(void **, ULONGLONG, ULONG, wnf_cb, void *, const void *, ULONG, ULONG);
static NTSTATUS_ (WINAPI *pRtlUnsubscribeWait)(void *);
static NTSTATUS_ (WINAPI *pRtlUnsubscribe)(void *);
static const ULONGLONG WNF_FG = 0x0D83063EA3BC7875ull;

static volatile LONG cb_calls, cb_last_pid = -1, cb_bad, self_calls;
static volatile ULONG cb_last_stamp;
static DWORD cb_thread;
static HANDLE cb_event;
static NTSTATUS_ WINAPI fg_callback(ULONGLONG state, ULONG stamp, const void *type, void *ctx, const void *buf, ULONG size)
{
    (void)type;
    if (state != WNF_FG || ctx != (void *)0x77 || size != 4 || !buf) InterlockedIncrement(&cb_bad);
    if (cb_thread && cb_thread != GetCurrentThreadId()) InterlockedIncrement(&cb_bad);   /* one thread runs them, in order */
    cb_thread = GetCurrentThreadId();
    if (stamp <= cb_last_stamp) InterlockedIncrement(&cb_bad);   /* every delivery is a newer change */
    cb_last_stamp = stamp;
    cb_last_pid = buf && size == 4 ? (LONG)*(const DWORD *)buf : -1;
    InterlockedIncrement(&cb_calls);
    SetEvent(cb_event);
    return 0;
}
static void *self_sub;
static NTSTATUS_ WINAPI self_unsub_callback(ULONGLONG state, ULONG stamp, const void *type, void *ctx, const void *buf, ULONG size)
{
    (void)state; (void)stamp; (void)type; (void)ctx; (void)buf; (void)size;
    /* unsubscribing from its own callback: returns (no wait for itself), and it never runs again */
    if (InterlockedIncrement(&self_calls) == 1 && pRtlUnsubscribeWait(self_sub) != ST_SUCCESS) InterlockedIncrement(&cb_bad);
    return 0;
}
static BOOL wait_pid(LONG pid)
{
    for (int i = 0; i < 100 && cb_last_pid != pid; i++) WaitForSingleObject(cb_event, 50);
    return cb_last_pid == pid;
}

static void test_wnf(void)
{
    pNtQueryWnfStateData = (void *)nt("NtQueryWnfStateData");
    pRtlSubscribe = (void *)nt("RtlSubscribeWnfStateChangeNotification");
    pRtlUnsubscribeWait = (void *)nt("RtlUnsubscribeWnfNotificationWaitForCompletion");
    pRtlUnsubscribe = (void *)nt("RtlUnsubscribeWnfStateChangeNotification");
    CHECK(pNtQueryWnfStateData && pRtlSubscribe && pRtlUnsubscribeWait && pRtlUnsubscribe && nt("ZwQueryWnfStateData"));
    if (!pNtQueryWnfStateData || !pRtlSubscribe || !pRtlUnsubscribeWait || !pRtlUnsubscribe) return;
    ULONG stamp = 9, size = 4; DWORD data = 0;
    /* NtQueryWnfStateData: bad arguments */
    CHECK(pNtQueryWnfStateData(NULL, NULL, NULL, &stamp, &data, &size) == (NTSTATUS_)0xC0000005);
    CHECK(pNtQueryWnfStateData(&WNF_FG, NULL, NULL, NULL, &data, &size) == ST_INVALID_PARAMETER);
    CHECK(pNtQueryWnfStateData(&WNF_FG, NULL, NULL, &stamp, &data, NULL) == ST_INVALID_PARAMETER);
    /* an unregistered well-known state name: Win 10.0.26100 returns STATUS_OBJECT_NAME_NOT_FOUND without clobbering */
    ULONGLONG other = 0x0D83063EA3BE0075ull;
    stamp = 9; size = 4;
    CHECK(pNtQueryWnfStateData(&other, NULL, NULL, &stamp, &data, &size) == (NTSTATUS_)0xC0000034 && stamp == 9 && size == 4);
    /* subscriptions: bad arguments */
    void *sub = (void *)1;
    CHECK(pRtlSubscribe(NULL, WNF_FG, 0, fg_callback, NULL, NULL, 0, 0) == ST_INVALID_PARAMETER);
    CHECK(pRtlSubscribe(&sub, WNF_FG, 0, NULL, NULL, NULL, 0, 0) == ST_INVALID_PARAMETER);
    CHECK(pRtlUnsubscribeWait(NULL) == ST_INVALID_PARAMETER && pRtlUnsubscribe(NULL) == ST_INVALID_PARAMETER);
    /* a subscription to a state that never changes: no callback, unsubscribed at once */
    void *quiet = NULL;
    CHECK(pRtlSubscribe(&quiet, other, 0, fg_callback, (void *)0x77, NULL, 0, 0) == ST_SUCCESS && quiet);
    CHECK(pRtlUnsubscribe(quiet) == ST_SUCCESS);

    /* the foreground process: a window of ours activated, then destroyed */
    cb_event = CreateEventA(NULL, FALSE, FALSE, NULL);
    size = 4;
    CHECK(pNtQueryWnfStateData(&WNF_FG, NULL, NULL, &stamp, &data, &size) == ST_SUCCESS);
    cb_last_stamp = stamp;   /* (an earlier change is delivered to a subscription with an older stamp: here none) */
    CHECK(pRtlSubscribe(&sub, WNF_FG, stamp, fg_callback, (void *)0x77, NULL, 0, 0) == ST_SUCCESS && sub);
    CHECK(pRtlSubscribe(&self_sub, WNF_FG, stamp, self_unsub_callback, NULL, NULL, 0, 0) == ST_SUCCESS && self_sub);
    HWND w = CreateWindowExA(0, "STATIC", "wnf", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(w != NULL);
    ShowWindow(w, SW_SHOW);
    MSG msg;
    for (int i = 0; i < 100 && cb_last_pid != (LONG)GetCurrentProcessId(); i++) {   /* (with a compositor: its focus) */
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        WaitForSingleObject(cb_event, 50);
    }
    CHECK(cb_last_pid == (LONG)GetCurrentProcessId());
    /* the state as a query sees it */
    ULONG st2 = 0; size = 4; data = 0;
    CHECK(pNtQueryWnfStateData(&WNF_FG, NULL, NULL, &st2, &data, &size) == ST_SUCCESS);
    CHECK(size == 4 && data == GetCurrentProcessId() && st2 > stamp && st2 == cb_last_stamp);
    size = 2;   /* too small: the size it needs */
    CHECK(pNtQueryWnfStateData(&WNF_FG, NULL, NULL, &st2, &data, &size) == ST_BUFFER_TOO_SMALL && size == 4);
    size = 4;
    CHECK(pNtQueryWnfStateData(&WNF_FG, NULL, NULL, &st2, NULL, &size) == ST_BUFFER_TOO_SMALL && size == 4);
    /* a second activation of the same process is no change */
    LONG calls = cb_calls;
    CHECK(SetForegroundWindow(w));
    Sleep(200);
    CHECK(cb_calls == calls);
    DestroyWindow(w);
    CHECK(wait_pid(0));   /* no foreground window of ours: nobody */
    size = 4;
    CHECK(pNtQueryWnfStateData(&WNF_FG, NULL, NULL, &st2, &data, &size) == ST_SUCCESS && size == 4 && data == 0);
    CHECK(self_calls == 1);   /* it unsubscribed itself in its first callback */
    CHECK(pRtlUnsubscribeWait(sub) == ST_SUCCESS);
    calls = cb_calls;
    w = CreateWindowExA(0, "STATIC", "wnf2", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    ShowWindow(w, SW_SHOW);
    Sleep(300);
    CHECK(cb_calls == calls);   /* unsubscribed: no more calls */
    DestroyWindow(w);
    CHECK(cb_bad == 0);
    CloseHandle(cb_event);
}

/* ------------------------------------------------------------------ ntdll: license values, heap ownership */

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
static void test_license(void)
{
    NTSTATUS_ (WINAPI *q)(USTR *, ULONG *, void *, ULONG, ULONG *) = (void *)nt("NtQueryLicenseValue");
    CHECK(q && nt("ZwQueryLicenseValue"));
    if (!q) return;
    /* a ProductPolicy blob with two values: a DWORD and a string */
    BYTE blob[256] = { 0 }; size_t o = 20;
    struct { const WCHAR *name; ULONG type; const void *data; USHORT size; } v[2] = {
        { L"Kernel-ProductInfo", REG_DWORD, "\x30\0\0\0", 4 }, { L"Test-Name", REG_SZ, L"ab", 6 } };
    for (int i = 0; i < 2; i++) {
        USHORT cbn = (USHORT)(lstrlenW(v[i].name) * 2), rec = (USHORT)(16 + cbn + v[i].size);
        rec = (USHORT)((rec + 3) & ~3);
        memcpy(blob + o, &rec, 2); memcpy(blob + o + 2, &cbn, 2); memcpy(blob + o + 4, &v[i].type, 2); memcpy(blob + o + 6, &v[i].size, 2);
        memcpy(blob + o + 16, v[i].name, cbn); memcpy(blob + o + 16 + cbn, v[i].data, v[i].size);
        o += rec;
    }
    DWORD values = (DWORD)(o - 20), total = (DWORD)o + 4, endsz = 4;
    memcpy(blob, &total, 4); memcpy(blob + 4, &values, 4); memcpy(blob + 8, &endsz, 4);
    memcpy(blob + o, "\x45\x45\x45\x45", 4);
    HKEY k;
    CHECK(!RegCreateKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\ProductOptions", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL));
    BYTE saved[4096]; DWORD saved_size = sizeof saved, saved_type = 0;
    BOOL had = !RegQueryValueExA(k, "ProductPolicy", NULL, &saved_type, saved, &saved_size);
    RegDeleteValueA(k, "ProductPolicy");
    USTR name = { 36, 38, (WCHAR *)L"Kernel-ProductInfo" };
    ULONG type = 0, ret = 0; DWORD dw = 0;
    CHECK(q(&name, &type, &dw, 4, &ret) == ST_OBJECT_NAME_NOT_FOUND);   /* no policy at all */
    CHECK(!RegSetValueExA(k, "ProductPolicy", 0, REG_BINARY, blob, total));
    CHECK(q(&name, &type, &dw, 4, &ret) == ST_SUCCESS && type == REG_DWORD && ret == 4 && dw == 0x30);
    USTR lower = { 36, 38, (WCHAR *)L"kernel-productinfo" };   /* names match case-insensitively */
    dw = 0; CHECK(q(&lower, NULL, &dw, 4, &ret) == ST_SUCCESS && dw == 0x30);
    USTR s = { 18, 20, (WCHAR *)L"Test-Name" };
    WCHAR buf[8] = { 0 };
    CHECK(q(&s, &type, buf, sizeof buf, &ret) == ST_SUCCESS && type == REG_SZ && ret == 6 && !lstrcmpW(buf, L"ab"));
    ret = 0;
    CHECK(q(&s, &type, buf, 2, &ret) == ST_BUFFER_TOO_SMALL && ret == 6);
    CHECK(q(&s, &type, NULL, 0, &ret) == ST_BUFFER_TOO_SMALL && ret == 6);
    USTR missing = { 8, 10, (WCHAR *)L"Nope" };
    CHECK(q(&missing, &type, &dw, 4, &ret) == ST_OBJECT_NAME_NOT_FOUND);
    USTR prefix = { 12, 14, (WCHAR *)L"Kernel" };   /* a prefix of a name is not that name */
    CHECK(q(&prefix, &type, &dw, 4, &ret) == ST_OBJECT_NAME_NOT_FOUND);
    CHECK(q(NULL, &type, &dw, 4, &ret) == ST_INVALID_PARAMETER);
    CHECK(q(&name, &type, &dw, 4, NULL) == ST_INVALID_PARAMETER);
    USTR empty = { 0, 2, (WCHAR *)L"" };
    CHECK(q(&empty, &type, &dw, 4, &ret) == ST_INVALID_PARAMETER);
    /* a damaged record (size past the values): no values after it, no read past the blob */
    USHORT big = 0xFFF0; memcpy(blob + 20, &big, 2);
    CHECK(!RegSetValueExA(k, "ProductPolicy", 0, REG_BINARY, blob, total));
    CHECK(q(&s, &type, buf, sizeof buf, &ret) == ST_OBJECT_NAME_NOT_FOUND);
    CHECK(!RegSetValueExA(k, "ProductPolicy", 0, REG_BINARY, blob, 10));   /* shorter than the header */
    CHECK(q(&name, &type, &dw, 4, &ret) == ST_OBJECT_NAME_NOT_FOUND);
    if (had) RegSetValueExA(k, "ProductPolicy", 0, saved_type, saved, saved_size); else RegDeleteValueA(k, "ProductPolicy");
    RegCloseKey(k);

    NTSTATUS_ (WINAPI *disown)(HANDLE, void *) = (void *)nt("RtlDisownModuleHeapAllocation");
    CHECK(disown != NULL);
    if (!disown) return;
    void *p = HeapAlloc(GetProcessHeap(), 0, 16);
    CHECK(disown(GetProcessHeap(), p) == ST_SUCCESS);
    CHECK(HeapFree(GetProcessHeap(), 0, p));   /* still the caller's to free */
    CHECK(disown(NULL, p) == ST_INVALID_PARAMETER);
    CHECK(disown(GetProcessHeap(), NULL) == ST_INVALID_PARAMETER);
}

/* ------------------------------------------------------------------ WTS */

static void test_wts(void)
{
    WTS_SESSION_INFOW *w = NULL; DWORD n = 0;
    CHECK(WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &w, &n));
    CHECK(n == 2 && w);
    if (w && n == 2) {
        CHECK(w[0].SessionId == 0 && w[0].State == WTSDisconnected && !lstrcmpW(w[0].pWinStationName, L"Services"));
        CHECK(w[1].SessionId == 1 && w[1].State == WTSActive && !lstrcmpW(w[1].pWinStationName, L"Console"));
        DWORD me = 99;
        CHECK(ProcessIdToSessionId(GetCurrentProcessId(), &me) && me == w[1].SessionId);   /* we are in the active one */
    }
    WTSFreeMemory(w);
    WTS_SESSION_INFOA *a = NULL; n = 0;
    CHECK(WTSEnumerateSessionsA(WTS_CURRENT_SERVER_HANDLE, 0, 1, &a, &n) && n == 2 && a && !strcmp(a[1].pWinStationName, "Console"));
    WTSFreeMemory(a);
    w = NULL;
    SetLastError(0);
    CHECK(!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 1, 1, &w, &n) && GetLastError() == ERROR_INVALID_PARAMETER);   /* reserved */
    SetLastError(0);
    CHECK(!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 2, &w, &n) && GetLastError() == ERROR_INVALID_PARAMETER);   /* version */
    SetLastError(0);
    CHECK(!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, NULL, &n) && GetLastError() == ERROR_INVALID_USER_BUFFER);
    SetLastError(0);
    CHECK(!WTSEnumerateSessionsA(WTS_CURRENT_SERVER_HANDLE, 0, 1, &a, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER);

    /* review 133 F3: only a service (SeTcbPrivilege) has the user's token; launchers take success for "I am a service" */
    HANDLE tok = (HANDLE)1;
    SetLastError(0);
    CHECK(!WTSQueryUserToken(1, &tok) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD && tok == NULL);
    /* in a process the SCM started (TITANIA_SERVICE in its environment) */
    SetEnvironmentVariableA("TITANIA_SERVICE", "TitaniaFakeService");
    CHECK(run_child("wts") == 0);
    SetEnvironmentVariableA("TITANIA_SERVICE", NULL);
    CHECK(!WTSQueryUserToken(1, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
}

static DWORD token_elevated(HANDLE t)
{
    TOKEN_ELEVATION e = { 0 }; DWORD got = 0;
    return GetTokenInformation(t, TokenElevation, &e, sizeof e, &got) ? e.TokenIsElevated : 99;
}
/* a "service" child (TITANIA_SERVICE set): the console user's primary token; under TITANIA_UAC=1 the filtered one,
 * also for an elevated caller ("wts-elevated": started with runas) */
static int child_wts(int must_be_elevated)
{
    HANDLE self = NULL, tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &self));
    DWORD own = token_elevated(self);
    if (must_be_elevated) CHECK(own == 1);
    char u[8] = "";
    BOOL uac = GetEnvironmentVariableA("TITANIA_UAC", u, sizeof u) && strcmp(u, "0");
    /* a service's (SeTcbPrivilege) TokenLinkedToken is a primary token (else SecurityIdentification) */
    TOKEN_LINKED_TOKEN lt = { 0 }; DWORD lg = 0;
    CHECK(GetTokenInformation(self, TokenLinkedToken, &lt, sizeof lt, &lg) && lt.LinkedToken);
    if (lt.LinkedToken) {
        TOKEN_TYPE ltt = 0;
        CHECK(GetTokenInformation(lt.LinkedToken, TokenType, &ltt, sizeof ltt, &lg) && ltt == TokenPrimary);
        CloseHandle(lt.LinkedToken);
    }
    CHECK(WTSQueryUserToken(1, &tok) && tok);
    if (tok) {
        TOKEN_TYPE tt = 0; DWORD got = 0;
        CHECK(GetTokenInformation(tok, TokenType, &tt, sizeof tt, &got) && tt == TokenPrimary);
        CHECK(token_elevated(tok) == (uac ? 0 : own));
        /* review 133 R1: the program a service starts in the user's session is no service (the marker is not in the
         * service's environment, so no child inherits it) */
        char v[64];
        CHECK(!GetEnvironmentVariableA("TITANIA_SERVICE", v, sizeof v) && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
        WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child user %lu", exe, token_elevated(tok));
        STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
        CHECK(CreateProcessAsUserW(tok, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
        if (pi.hProcess) {
            DWORD code = 99;
            WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &code);
            CHECK(code == 0);
            CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        }
        CloseHandle(tok);
    }
    tok = (HANDLE)1;
    SetLastError(0);
    CHECK(!WTSQueryUserToken(0, &tok) && GetLastError() == ERROR_NO_TOKEN && tok == NULL);   /* the services' session has no user */
    SetLastError(0);
    CHECK(!WTSQueryUserToken(7, &tok) && GetLastError() == ERROR_FILE_NOT_FOUND);   /* no such session */
    SetLastError(0);
    CHECK(!WTSQueryUserToken(1, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CloseHandle(self);
    return fails;
}
static void WINAPI no_main(DWORD argc, LPWSTR *argv) { (void)argc; (void)argv; }
/* the user-session child of a service: no service, no user token, no dispatcher */
/* the elevation of a process: IsUserAnAdmin, its token, and a child it starts (gameinput_os.exe child admin) */
static int admin_now(void) { return IsUserAnAdmin() ? 1 : 0; }
static int child_user(int want_elevated)
{
    /* review 145 F2: the program an elevated service starts with the user's filtered token is not elevated: its token
     * said so, but IsUserAnAdmin, CreateService and its own children went by the service's elevation */
    if (want_elevated >= 0) {
        HANDLE self = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &self));
        CHECK(token_elevated(self) == (DWORD)want_elevated);
        CloseHandle(self);
        CHECK(admin_now() == want_elevated);
        WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        swprintf(cmd, MAX_PATH + 32, L"\"%ls\" child admin", exe);
        STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 99;
        CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
        if (pi.hProcess) { WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
        CHECK(code == (DWORD)want_elevated);
    }
    HANDLE tok = (HANDLE)1;
    SetLastError(0);
    CHECK(!WTSQueryUserToken(1, &tok) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD && tok == NULL);
    SERVICE_TABLE_ENTRYW table[] = { { (WCHAR *)L"TitaniaFakeService", no_main }, { NULL, NULL } };
    SetLastError(0);
    CHECK(!StartServiceCtrlDispatcherW(table) && GetLastError() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT);
    return fails;
}
/* gameinput_os.exe uac (TITANIA_UAC=1): an elevated service process gets the filtered token */
static int test_wts_uac(void)
{
    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    SetEnvironmentVariableA("TITANIA_SERVICE", "TitaniaFakeService");
    SHELLEXECUTEINFOA ei = { sizeof ei };
    ei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC; ei.lpVerb = "runas"; ei.lpFile = exe; ei.lpParameters = "child wts-elevated"; ei.nShow = SW_HIDE;
    CHECK(ShellExecuteExA(&ei) && ei.hProcess);
    SetEnvironmentVariableA("TITANIA_SERVICE", NULL);
    if (ei.hProcess) {
        WaitForSingleObject(ei.hProcess, 60000);
        DWORD code = 99; GetExitCodeProcess(ei.hProcess, &code);
        CHECK(code == 0);
        CloseHandle(ei.hProcess);
    }
    printf(fails ? "GAMEINPUT OS UAC FAILED (%d)\n" : "GAMEINPUT OS UAC OK\n", fails);
    return fails != 0;
}

/* ------------------------------------------------------------------ HSTRING_HEADER filled by the caller */

static void test_hstring_header(void)
{
    /* Windows' layout of a reference string's header (code builds it by hand: GameInput's service did, and
     * Titania's other layout made RoGetActivationFactory read the buffer pointer from the wrong place) */
    static const WCHAR text[] = L"Windows.Gaming.Input.Gamepad";
    HSTRING_HEADER hdr; HSTRING s = NULL;
    memset(&hdr, 0xcc, sizeof hdr);
    CHECK(WindowsCreateStringReference(text, (UINT32)(ARRAYSIZE(text) - 1), &hdr, &s) == S_OK && s == (HSTRING)&hdr);
    const BYTE *b = (const BYTE *)&hdr;
    CHECK(*(const UINT32 *)(b + 4) == ARRAYSIZE(text) - 1);
    CHECK(*(const WCHAR *const *)(b + 16) == text);
    /* a header made by hand */
    HSTRING_HEADER mine; memset(&mine, 0, sizeof mine);
    BYTE *m = (BYTE *)&mine;
    *(UINT32 *)m = 1; *(UINT32 *)(m + 4) = ARRAYSIZE(text) - 1; *(const WCHAR **)(m + 16) = text;
    UINT32 len = 0;
    const WCHAR *raw = WindowsGetStringRawBuffer((HSTRING)&mine, &len);
    CHECK(raw == text && len == ARRAYSIZE(text) - 1);
    CHECK(WindowsGetStringLen((HSTRING)&mine) == ARRAYSIZE(text) - 1);
    HSTRING dup = NULL;
    CHECK(WindowsDuplicateString((HSTRING)&mine, &dup) == S_OK && dup && dup != (HSTRING)&mine);   /* a reference is copied */
    raw = WindowsGetStringRawBuffer(dup, &len);
    CHECK(raw && raw != text && len == ARRAYSIZE(text) - 1 && !lstrcmpW(raw, text));
    WindowsDeleteString(dup);
    CHECK(RoInitialize(RO_INIT_MULTITHREADED) >= 0);
    IUnknown *f = NULL;
    CHECK(RoGetActivationFactory((HSTRING)&mine, &IID_IUnknown, (void **)&f) == S_OK && f);
    if (f) IUnknown_Release(f);
    *(const WCHAR **)(m + 16) = L"No.Such.Class";
    *(UINT32 *)(m + 4) = 13;
    f = (IUnknown *)1;
    CHECK(RoGetActivationFactory((HSTRING)&mine, &IID_IUnknown, (void **)&f) == REGDB_E_CLASSNOTREG && f == NULL);
    RoUninitialize();
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "child") && !strcmp(argv[2], "user")) return child_user(argc > 3 ? atoi(argv[3]) : -1);
    if (argc > 2 && !strcmp(argv[1], "child") && !strcmp(argv[2], "admin")) return admin_now();
    if (argc > 2 && !strcmp(argv[1], "child") && !strncmp(argv[2], "wts", 3)) return child_wts(!strcmp(argv[2], "wts-elevated"));
    if (argc > 2 && !strcmp(argv[1], "child")) return child(argv[2]);
    if (argc > 1 && !strcmp(argv[1], "uac")) return test_wts_uac();
    test_gameinput_dll();
    test_wnf();
    test_license();
    test_wts();
    test_hstring_header();
    if (fails) { printf("%d failure(s)\n", fails); return 1; }
    printf("GAMEINPUT OS OK\n");
    return 0;
}
