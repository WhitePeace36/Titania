/*
 * Regression tests for Hunt 55 P0 proc/idle/AV-05/PRF-04 wave:
 *   1. src/process.cpp: thread_create_sd_unwind (at_end=true UnwindUndo) is strictly
 *      nosuspend-safe (lock-free retire + TT_RETIRE_DRAIN_HOOK) across TerminateThread
 *      and SEH faults during CreateThread(sa != NULL).
 *   2. src/security_objects.cpp + src/misc.cpp + test_idle_clock_1440: Win11 System-IL
 *      NO_READ_UP parity on services.exe (denied without SeDebugPrivilege, granted with
 *      SeDebugPrivilege, still denied for SecurityIdentification impersonation tokens).
 *   3. src/winrt_classes_ext.cpp + src/mf_ext_asf.cpp: H55-AV-05 post-writeback *out
 *      fix (DeviceInformationStatics::CreateWatcher PAGE_READONLY *out -> E_POINTER,
 *      ASF StreamConfig clone).
 *   4. H55-PRF-04 core WINAPI helper smoke tests (ntdll/file/file_lock/threadpool/heap/registry).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <tlhelp32.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, fmt, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static volatile LONG g_child_runs = 0;
static volatile LONG g_stop_churn = 0;

static DWORD WINAPI noop_child(void *p)
{
    (void)p;
    InterlockedIncrement(&g_child_runs);
    return 0;
}

static DWORD WINAPI sd_create_churn(void *p)
{
    SECURITY_ATTRIBUTES *sa = (SECURITY_ATTRIBUTES *)p;
    while (!InterlockedCompareExchange(&g_stop_churn, 0, 0)) {
        HANDLE h = CreateThread(sa, 0, noop_child, NULL, 0, NULL);
        if (h) {
            WaitForSingleObject(h, 5000);
            CloseHandle(h);
        }
    }
    return 0;
}

static void test_thread_create_sd_unwind(void)
{
    SECURITY_DESCRIPTOR sd;
    CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION), "InitSD");
    CHECK(SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE), "SetSDDacl");
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };

    /* Direct CreateThread(sa != NULL) succeeds and runs */
    LONG before = g_child_runs;
    HANDLE h = CreateThread(&sa, 0, noop_child, NULL, 0, NULL);
    CHECK(h != NULL, "CreateThread(&sa) err=%lu", (unsigned long)GetLastError());
    if (h) {
        CHECK(WaitForSingleObject(h, 5000) == WAIT_OBJECT_0, "wait child");
        CloseHandle(h);
    }
    CHECK(g_child_runs > before, "child ran");

    /* TerminateThread while worker is churning CreateThread(&sa): exercises at_end=true
     * thread_create_sd_unwind under tt_nosuspend >= 1 without deadlocking or leaking live_threads. */
    for (int i = 0; i < 6; i++) {
        InterlockedExchange(&g_stop_churn, 0);
        HANDLE w = CreateThread(NULL, 0, sd_create_churn, &sa, 0, NULL);
        CHECK(w != NULL, "churn worker %d", i);
        if (w) {
            Sleep(15);
            CHECK(TerminateThread(w, 0), "TerminateThread churn %d err=%lu", i, (unsigned long)GetLastError());
            CHECK(WaitForSingleObject(w, 5000) == WAIT_OBJECT_0, "wait churn %d", i);
            CloseHandle(w);
        }
    }

    /* Post-churn CreateThread(&sa) still works cleanly (drains retired nodes, no hung suspend_lock) */
    h = CreateThread(&sa, 0, noop_child, NULL, 0, NULL);
    CHECK(h != NULL, "post-churn CreateThread(&sa) err=%lu", (unsigned long)GetLastError());
    if (h) {
        CHECK(WaitForSingleObject(h, 5000) == WAIT_OBJECT_0, "post-churn wait");
        CloseHandle(h);
    }
}

static BOOL set_debug_priv(BOOL enable)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &tok)) return FALSE;
    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid.LowPart = 20; /* SeDebugPrivilege */
    tp.Privileges[0].Luid.HighPart = 0;
    tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
    BOOL ok = AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
    CloseHandle(tok);
    return ok;
}

static void test_services_mic_and_debug_priv(void)
{
    DWORD svc_pid = 0;
    PROCESSENTRY32 e = { sizeof e };
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    CHECK(snap != INVALID_HANDLE_VALUE, "Toolhelp snapshot");
    if (snap != INVALID_HANDLE_VALUE) {
        for (BOOL ok = Process32First(snap, &e); ok && !svc_pid; ok = Process32Next(snap, &e))
            if (!_stricmp(e.szExeFile, "services.exe")) svc_pid = e.th32ProcessID;
        CloseHandle(snap);
    }
    CHECK(svc_pid != 0, "found services.exe");
    if (!svc_pid) return;

    /* Without SeDebugPrivilege: Win11 System-IL NO_READ_UP denies PROCESS_VM_READ */
    set_debug_priv(FALSE);
    SetLastError(0);
    HANDLE h0 = OpenProcess(PROCESS_VM_READ, FALSE, svc_pid);
    DWORD e0 = GetLastError();
    CHECK(h0 == NULL && e0 == ERROR_ACCESS_DENIED,
          "OpenProcess(services.exe) without SeDebugPrivilege: h=%p err=%lu", h0, (unsigned long)e0);
    if (h0) CloseHandle(h0);

    /* With SeDebugPrivilege enabled: Win11 bypasses System-IL MIC and opens services.exe */
    CHECK(set_debug_priv(TRUE), "enable SeDebugPrivilege");
    HANDLE h1 = OpenProcess(PROCESS_VM_READ, FALSE, svc_pid);
    CHECK(h1 != NULL, "OpenProcess(services.exe) with SeDebugPrivilege err=%lu", (unsigned long)GetLastError());
    if (h1) {
        BYTE k[0x330];
        SIZE_T got = 0;
        CHECK(ReadProcessMemory(h1, (void *)0x7FFE0000, k, sizeof k, &got) && got == sizeof k,
              "ReadProcessMemory(services.exe, 0x7FFE0000) err=%lu", (unsigned long)GetLastError());
        CHECK(*(ULONG *)(k + 0x26C) == 10, "NtMajorVersion=%lu", (unsigned long)*(ULONG *)(k + 0x26C));
        CloseHandle(h1);
    }

    /* SecurityIdentification impersonation token with SeDebugPrivilege must STILL be denied */
    HANDLE pt = NULL, ident = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &pt) && pt) {
        if (DuplicateTokenEx(pt, TOKEN_ALL_ACCESS, NULL, SecurityIdentification, TokenImpersonation, &ident) && ident) {
            CHECK(SetThreadToken(NULL, ident), "SetThreadToken(SecurityIdentification)");
            SetLastError(0);
            HANDLE h2 = OpenProcess(PROCESS_VM_READ, FALSE, svc_pid);
            CHECK(h2 == NULL && GetLastError() == ERROR_ACCESS_DENIED,
                  "SecurityIdentification OpenProcess(services.exe) denied: h=%p err=%lu", h2, (unsigned long)GetLastError());
            if (h2) CloseHandle(h2);
            RevertToSelf();
            CloseHandle(ident);
        }
        CloseHandle(pt);
    }

    /* Disabling SeDebugPrivilege restores denial */
    CHECK(set_debug_priv(FALSE), "disable SeDebugPrivilege");
    SetLastError(0);
    HANDLE h3 = OpenProcess(PROCESS_VM_READ, FALSE, svc_pid);
    CHECK(h3 == NULL && GetLastError() == ERROR_ACCESS_DENIED,
          "OpenProcess(services.exe) after disabling SeDebugPrivilege: h=%p err=%lu", h3, (unsigned long)GetLastError());
    if (h3) CloseHandle(h3);
}

/* WinRT DeviceInformationStatics::CreateWatcher PAGE_READONLY *out (H55-AV-05) */
typedef void *HSTRING_;
typedef HRESULT (WINAPI *pWindowsCreateString)(const WCHAR *, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *pWindowsDeleteString)(HSTRING_);
typedef HRESULT (WINAPI *pRoGetActivationFactory)(HSTRING_, const GUID *, void **);
typedef HRESULT (WINAPI *pRoInitialize)(int);
typedef void    (WINAPI *pRoUninitialize)(void);

struct VtblIUnknown {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
};
struct VtblDevInfoStatics {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *GetIids;
    void *GetRuntimeClassName;
    void *GetTrustLevel;
    void *CreateFromIdAsync;
    void *CreateFromIdAsyncAdditionalProperties;
    void *FindAllAsync;
    void *FindAllAsyncDeviceClass;
    void *FindAllAsyncAqsFilter;
    void *FindAllAsyncAqsFilterAndAdditionalProperties;
    HRESULT (WINAPI *CreateWatcher)(void *, void **);
};

static void test_winrt_watcher_out_probe(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary(combase.dll)");
    if (!cb) return;
    pRoInitialize fInit = (pRoInitialize)(void *)GetProcAddress(cb, "RoInitialize");
    pRoUninitialize fUninit = (pRoUninitialize)(void *)GetProcAddress(cb, "RoUninitialize");
    pWindowsCreateString fMake = (pWindowsCreateString)(void *)GetProcAddress(cb, "WindowsCreateString");
    pWindowsDeleteString fDel = (pWindowsDeleteString)(void *)GetProcAddress(cb, "WindowsDeleteString");
    pRoGetActivationFactory fGet = (pRoGetActivationFactory)(void *)GetProcAddress(cb, "RoGetActivationFactory");
    CHECK(fInit && fUninit && fMake && fDel && fGet, "combase WinRT exports");
    if (!fInit || !fUninit || !fMake || !fDel || !fGet) return;

    fInit(1 /* RO_INIT_MULTITHREADED */);
    static const GUID IID_DevInfoStatics = { 0xc17f100e, 0x3a46, 0x4a78, { 0x80,0x13,0x76,0x9d,0xc9,0xb9,0x73,0x90 } };
    const WCHAR *cls = L"Windows.Devices.Enumeration.DeviceInformation";
    HSTRING_ hs = NULL;
    HRESULT hr = fMake(cls, (UINT32)wcslen(cls), &hs);
    CHECK(SUCCEEDED(hr) && hs != NULL, "WindowsCreateString hr=0x%08lx", (unsigned long)hr);
    void *fac = NULL;
    if (SUCCEEDED(hr) && hs) {
        hr = fGet(hs, &IID_DevInfoStatics, &fac);
        fDel(hs);
    }
    CHECK(SUCCEEDED(hr) && fac != NULL, "RoGetActivationFactory(DeviceInformation) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && fac) {
        struct VtblDevInfoStatics *vt = *(struct VtblDevInfoStatics **)fac;
        void *w = NULL;
        hr = vt->CreateWatcher(fac, &w);
        CHECK(hr == S_OK && w != NULL, "CreateWatcher valid out hr=0x%08lx", (unsigned long)hr);
        if (w) (*(struct VtblIUnknown **)w)->Release(w);

        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY");
        if (ro) {
            hr = vt->CreateWatcher(fac, (void **)ro);
            CHECK(hr == E_POINTER, "CreateWatcher PAGE_READONLY out hr=0x%08lx (expected E_POINTER)", (unsigned long)hr);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        vt->Release(fac);
    }
    fUninit();
}

static volatile LONG g_tp_ran = 0;
static void CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    InterlockedIncrement(&g_tp_ran);
}

static void test_core_winapi_helpers(void)
{
    /* HeapCreate/HeapDestroy + LocalAlloc(LMEM_MOVEABLE)/LocalLock/LocalSize/LocalUnlock/LocalFree */
    HANDLE hp = HeapCreate(0, 4096, 0);
    CHECK(hp != NULL, "HeapCreate");
    if (hp) {
        void *b = HeapAlloc(hp, HEAP_ZERO_MEMORY, 128);
        CHECK(b != NULL, "HeapAlloc");
        if (b) CHECK(HeapFree(hp, 0, b), "HeapFree");
        CHECK(HeapDestroy(hp), "HeapDestroy");
    }
    HLOCAL mh = LocalAlloc(LMEM_MOVEABLE | LMEM_ZEROINIT, 64);
    CHECK(mh != NULL, "LocalAlloc(LMEM_MOVEABLE)");
    if (mh) {
        void *mp = LocalLock(mh);
        CHECK(mp != NULL, "LocalLock");
        CHECK(LocalSize(mh) >= 64, "LocalSize=%zu", (size_t)LocalSize(mh));
        LocalUnlock(mh);
        CHECK(LocalFree(mh) == NULL, "LocalFree");
    }

    /* File LockFileEx / UnlockFileEx with OVERLAPPED hEvent */
    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(path, sizeof path, "%sh55_lock_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFile lock");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        CHECK(WriteFile(hf, "abcd", 4, &wr, NULL) && wr == 4, "WriteFile");
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(LockFileEx(hf, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 4, 0, &ov), "LockFileEx");
        ResetEvent(ov.hEvent);
        CHECK(UnlockFileEx(hf, 0, 4, 0, &ov), "UnlockFileEx");
        CHECK(WaitForSingleObject(ov.hEvent, 1000) == WAIT_OBJECT_0, "UnlockFileEx signaled hEvent");
        CloseHandle(ov.hEvent);
        CloseHandle(hf);
        DeleteFileA(path);
    }

    /* Threadpool work submit/wait/close */
    PTP_WORK wk = CreateThreadpoolWork(tp_work_cb, NULL, NULL);
    CHECK(wk != NULL, "CreateThreadpoolWork");
    if (wk) {
        SubmitThreadpoolWork(wk);
        WaitForThreadpoolWorkCallbacks(wk, FALSE);
        CloseThreadpoolWork(wk);
        CHECK(g_tp_ran == 1, "tp_work_cb ran %ld", (long)g_tp_ran);
    }

    /* Registry create/set/query/close/delete (RegRwLock wrlock/wrunlock/close_key_ms) */
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaH55Test1440", 0, NULL, 0,
                          KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW");
    if (hk) {
        DWORD val = 0x12345678u, got = 0, sz = sizeof got, ty = 0;
        CHECK(RegSetValueExW(hk, L"V", 0, REG_DWORD, (const BYTE *)&val, sizeof val) == ERROR_SUCCESS, "RegSetValueExW");
        CHECK(RegQueryValueExW(hk, L"V", NULL, &ty, (BYTE *)&got, &sz) == ERROR_SUCCESS && got == val, "RegQueryValueExW");
        CHECK(RegCloseKey(hk) == ERROR_SUCCESS, "RegCloseKey");
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaH55Test1440");
    }
}

int main(void)
{
    test_thread_create_sd_unwind();
    test_services_mic_and_debug_priv();
    test_winrt_watcher_out_probe();
    test_core_winapi_helpers();
    if (g_fails) {
        printf("TEST_H55_P0_PROC_IDLE_AV5_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H55_P0_PROC_IDLE_AV5_1440 OK\n");
    return 0;
}
