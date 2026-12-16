/*
 * Topic 515 tests:
 *   1. Dotted Windows 10 system32 DLL names (windows.storage.dll, twinapi.appcore.dll, etc.)
 *      and preservation of non-.dll extensions (winspool.drv, hhctrl.ocx, bthprops.cpl, ...).
 *   2. WMI Win32_Process.CreationDate (25-char DMTF datetime YYYYMMDDHHMMSS.ffffff±OOO).
 *   3. TITANIA_TRACE_SYSCALLS=1 guest NtCreateFile / NtOpenFile path tracing + bad-OA fault safety.
 */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService; } OA;
typedef struct { union { NTSTATUS Status; PVOID Pointer; }; ULONG_PTR Information; } IOSB;

typedef NTSTATUS (WINAPI *NtCreateFile_t)(PHANDLE, ACCESS_MASK, OA *, IOSB *, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *NtOpenFile_t)(PHANDLE, ACCESS_MASK, OA *, IOSB *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *NtClose_t)(HANDLE);

static int is_valid_pe_file(const char *path)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    unsigned char buf[0x200];
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, sizeof buf, &got, NULL);
    CloseHandle(h);
    if (!ok || got < sizeof buf) return 0;
    if (buf[0] != 'M' || buf[1] != 'Z') return 0;
    DWORD lfanew = *(const DWORD *)(buf + 0x3C);
    if (lfanew < 0x80 || lfanew > sizeof buf - 6) return 0;   /* behind the DOS stub, as a system DLL's (Topic 578) */
    if (memcmp(buf + lfanew, "PE\0\0", 4) != 0) return 0;
    WORD mach = *(const WORD *)(buf + lfanew + 4);
#ifdef _WIN64
    return mach == 0x8664;
#else
    return mach == 0x014C;
#endif
}

static void test_dotted_dlls(void)
{
    static const char *const dotted[] = {
        "windows.storage",
        "windows.storage.applicationdata",
        "twinapi.appcore",
        "windows.networking",
        "windows.networking.connectivity",
        "windows.networking.hostname",
        "windows.applicationmodel",
        "windows.ui.xaml",
    };
    char sysdir[MAX_PATH];
    UINT n = GetSystemDirectoryA(sysdir, sizeof sysdir);
    CHECK(n > 0 && n < MAX_PATH);

    for (size_t i = 0; i < sizeof dotted / sizeof dotted[0]; i++) {
        char path_dll[MAX_PATH], path_bare[MAX_PATH];
        snprintf(path_dll, sizeof path_dll, "%s\\%s.dll", sysdir, dotted[i]);
        snprintf(path_bare, sizeof path_bare, "%s\\%s", sysdir, dotted[i]);
        if (!is_valid_pe_file(path_dll)) {
            printf("FAIL: missing or invalid PE: %s\n", path_dll);
            fails++;
        }
        DWORD attr_bare = GetFileAttributesA(path_bare);
        if (attr_bare != INVALID_FILE_ATTRIBUTES) {
            printf("FAIL: unexpected stale extensionless file: %s\n", path_bare);
            fails++;
        }
    }

    static const char *const non_dll[] = {
        "winspool.drv",
        "hhctrl.ocx",
        "bthprops.cpl",
        "l3codecx.ax",
        "imaadp32.acm",
    };
    for (size_t i = 0; i < sizeof non_dll / sizeof non_dll[0]; i++) {
        char path_ok[MAX_PATH], path_double[MAX_PATH];
        snprintf(path_ok, sizeof path_ok, "%s\\%s", sysdir, non_dll[i]);
        snprintf(path_double, sizeof path_double, "%s\\%s.dll", sysdir, non_dll[i]);
        if (!is_valid_pe_file(path_ok)) {
            printf("FAIL: missing or invalid non-.dll PE: %s\n", path_ok);
            fails++;
        }
        if (GetFileAttributesA(path_double) != INVALID_FILE_ATTRIBUTES) {
            printf("FAIL: unexpected double-extension file: %s\n", path_double);
            fails++;
        }
    }

    /* Loading dotted builtins & version query */
    HMODULE h1 = LoadLibraryA("windows.storage.dll");
    HMODULE h2 = LoadLibraryA("twinapi.appcore.dll");
    CHECK(h1 != NULL);
    CHECK(h2 != NULL);
    if (h1) FreeLibrary(h1);
    if (h2) FreeLibrary(h2);

    WCHAR wpath[MAX_PATH];
    UINT wn = GetSystemDirectoryW(wpath, MAX_PATH);
    CHECK(wn > 0 && wn + 24 < MAX_PATH);
    wcscat(wpath, L"\\windows.storage.dll");
    DWORD dummy = 0;
    CHECK(GetFileVersionInfoSizeW(wpath, &dummy) > 0);
}

static int valid_dmtf_datetime(const WCHAR *s)
{
    if (!s || wcslen(s) != 25) return 0;
    for (int i = 0; i < 14; i++) if (s[i] < L'0' || s[i] > L'9') return 0;
    if (s[14] != L'.') return 0;
    for (int i = 15; i < 21; i++) if (s[i] < L'0' || s[i] > L'9') return 0;
    if (s[21] != L'+' && s[21] != L'-') return 0;
    for (int i = 22; i < 25; i++) if (s[i] < L'0' || s[i] > L'9') return 0;

    int yr = (s[0] - L'0') * 1000 + (s[1] - L'0') * 100 + (s[2] - L'0') * 10 + (s[3] - L'0');
    int mo = (s[4] - L'0') * 10 + (s[5] - L'0');
    int dy = (s[6] - L'0') * 10 + (s[7] - L'0');
    int hr = (s[8] - L'0') * 10 + (s[9] - L'0');
    int mn = (s[10] - L'0') * 10 + (s[11] - L'0');
    int sc = (s[12] - L'0') * 10 + (s[13] - L'0');
    int tz = (s[22] - L'0') * 100 + (s[23] - L'0') * 10 + (s[24] - L'0');
    return yr >= 2020 && yr <= 2100 && mo >= 1 && mo <= 12 && dy >= 1 && dy <= 31 &&
           hr >= 0 && hr <= 23 && mn >= 0 && mn <= 59 && sc >= 0 && sc <= 60 && tz <= 840;
}

static void test_wmi_creation_date(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr));
    IWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc != NULL);
    if (!svc) { IWbemLocator_Release(loc); return; }

    BSTR wql = SysAllocString(L"WQL");
    BSTR q = SysAllocString(L"SELECT ProcessId, Name, CreationDate FROM Win32_Process");
    IEnumWbemClassObject *en = NULL;
    hr = IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
    SysFreeString(q);
    CHECK(hr == S_OK && en != NULL);

    DWORD self_pid = GetCurrentProcessId();
    int found_self = 0;
    if (en) {
        for (;;) {
            IWbemClassObject *obj = NULL;
            ULONG got = 0;
            hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &got);
            if (hr != S_OK || !got || !obj) break;
            VARIANT vpid, vname, vcdate;
            VariantInit(&vpid); VariantInit(&vname); VariantInit(&vcdate);
            CIMTYPE ct = 0;
            HRESULT hp = IWbemClassObject_Get(obj, L"ProcessId", 0, &vpid, NULL, NULL);
            HRESULT hn = IWbemClassObject_Get(obj, L"Name", 0, &vname, NULL, NULL);
            HRESULT hc = IWbemClassObject_Get(obj, L"CreationDate", 0, &vcdate, &ct, NULL);
            CHECK(hp == S_OK && V_VT(&vpid) == VT_I4);
            CHECK(hn == S_OK && V_VT(&vname) == VT_BSTR);
            int idle = hp == S_OK && V_VT(&vpid) == VT_I4 && !V_I4(&vpid);   /* Idle: no creation date (NULL), as on Windows */
            CHECK(hc == S_OK && V_VT(&vcdate) == (idle ? VT_NULL : VT_BSTR));
            CHECK(ct == CIM_DATETIME);
            if (hc == S_OK && V_VT(&vcdate) == VT_BSTR) {
                if (!valid_dmtf_datetime(V_BSTR(&vcdate))) {
                    printf("FAIL: invalid DMTF CreationDate='%ls'\n", V_BSTR(&vcdate));
                    fails++;
                }
            }
            if (hp == S_OK && V_VT(&vpid) == VT_I4 && (DWORD)V_I4(&vpid) == self_pid) {
                found_self = 1;
            }
            VariantClear(&vpid); VariantClear(&vname); VariantClear(&vcdate);
            IWbemClassObject_Release(obj);
        }
        IEnumWbemClassObject_Release(en);
    }
    CHECK(found_self == 1);

    /* WHERE query on self */
    WCHAR qbuf[128];
    swprintf(qbuf, 128, L"SELECT CreationDate FROM Win32_Process WHERE ProcessId = %lu", (unsigned long)self_pid);
    q = SysAllocString(qbuf);
    en = NULL;
    hr = IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
    SysFreeString(q);
    SysFreeString(wql);
    CHECK(hr == S_OK && en != NULL);
    if (en) {
        IWbemClassObject *obj = NULL;
        ULONG got = 0;
        hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &got);
        CHECK(hr == S_OK && got == 1 && obj != NULL);
        if (obj) {
            VARIANT vcdate; VariantInit(&vcdate);
            CIMTYPE ct = 0;
            CHECK(IWbemClassObject_Get(obj, L"CreationDate", 0, &vcdate, &ct, NULL) == S_OK);
            CHECK(V_VT(&vcdate) == VT_BSTR && ct == CIM_DATETIME && valid_dmtf_datetime(V_BSTR(&vcdate)));
            VariantClear(&vcdate);
            IWbemClassObject_Release(obj);
        }
        IEnumWbemClassObject_Release(en);
    }

    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
    CoUninitialize();
}

static void run_nt_file_probes(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL);
    NtCreateFile_t pNtCreateFile = (NtCreateFile_t)(void *)GetProcAddress(ntdll, "NtCreateFile");
    NtOpenFile_t pNtOpenFile = (NtOpenFile_t)(void *)GetProcAddress(ntdll, "NtOpenFile");
    NtClose_t pNtClose = (NtClose_t)(void *)GetProcAddress(ntdll, "NtClose");
    CHECK(pNtCreateFile && pNtOpenFile && pNtClose);
    if (!pNtCreateFile || !pNtOpenFile || !pNtClose) return;

    /* 1. NtOpenFile existing system32\ntdll.dll */
    WCHAR p1[] = L"\\??\\C:\\windows\\system32\\ntdll.dll";
    USTR u1 = { (USHORT)(wcslen(p1) * sizeof(WCHAR)), (USHORT)((wcslen(p1) + 1) * sizeof(WCHAR)), p1 };
    OA oa1 = { sizeof oa1, NULL, &u1, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    HANDLE h = NULL;
    IOSB iosb = { { 0 }, 0 };
    NTSTATUS st = pNtOpenFile(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa1, &iosb, FILE_SHARE_READ | FILE_SHARE_WRITE, 0x20);
    CHECK(st == 0 && h != NULL);
    if (h) pNtClose(h);

    /* 2. NtCreateFile nonexistent path (FILE_OPEN = 1) */
    WCHAR p2[] = L"\\??\\C:\\titania_trace_probe_515.tmp";
    USTR u2 = { (USHORT)(wcslen(p2) * sizeof(WCHAR)), (USHORT)((wcslen(p2) + 1) * sizeof(WCHAR)), p2 };
    OA oa2 = { sizeof oa2, NULL, &u2, 0x40, NULL, NULL };
    h = NULL;
    memset(&iosb, 0, sizeof iosb);
    st = pNtCreateFile(&h, GENERIC_READ, &oa2, &iosb, NULL, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, 1 /* FILE_OPEN */, 0x40 /* FILE_NON_DIRECTORY_FILE */, NULL, 0);
    CHECK((ULONG)st == 0xC0000034u);

    /* 3. Bad OBJECT_ATTRIBUTES* must return STATUS_ACCESS_VIOLATION cleanly & preserve LastError */
    SetLastError(0x51500001u);
    h = NULL;
    memset(&iosb, 0, sizeof iosb);
    st = pNtOpenFile(&h, FILE_READ_ATTRIBUTES, (OA *)(uintptr_t)0x1234, &iosb, FILE_SHARE_READ, 0);
    CHECK((ULONG)st == 0xC0000005u);
    CHECK(GetLastError() == 0x51500001u);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--trace-child")) {
        run_nt_file_probes();
        if (fails) { printf("TRACE_CHILD_515 FAIL (%d)\n", fails); return 1; }
        printf("TRACE_CHILD_515 OK\n");
        return 0;
    }

    test_dotted_dlls();
    test_wmi_creation_date();
    run_nt_file_probes();

    if (fails) {
        printf("DOTTED_DLL_WMI_515 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("DOTTED_DLL_WMI_515 OK\n");
    return 0;
}
