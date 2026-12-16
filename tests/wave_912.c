/*
 * Wave 912:
 *   1. Symlink inside drive_c/ -> m->win_path, GetModuleFileNameW,
 *      NtQueryVirtualMemory(MemoryMappedFilenameInformation) & K32GetMappedFileNameW
 *      report C:\... / \Device\HarddiskVolume1\..., never Z:\...
 *   2. Win32_SystemDriver WMI query unified with SCM EnumServicesStatusExW(SERVICE_DRIVER):
 *      exact driver set match (ACPI, AFD, Disk, Ntfs, Null, Tcpip, volmgr), required WMI
 *      properties, and every PathName exists on disk under C:\Windows\System32\drivers\*.sys.
 *      Every Running driver is a loaded module in NtQuerySystemInformation(SystemModuleInformation) under
 *      \SystemRoot\System32\drivers\, with non-overlapping image ranges (AION 2: afd.sys/Null.SYS were missing).
 *   3. --probe-dll <dll> [--expect-fail]: helper mode for staging lifecycle checks
 *      (staged regular file in system32/SysWOW64, source refresh, non-clobber of user files,
 *      PROTON_NO_D3D11=1 and TITANIA_BUNDLED=0 isolation).
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef NTSTATUS (WINAPI *NtQueryVirtualMemory_t)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
typedef DWORD (WINAPI *K32GetMappedFileNameW_t)(HANDLE, void *, WCHAR *, DWORD);

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s ", __LINE__, #c); printf("" __VA_ARGS__); printf("\n"); } } while (0)

static int wstarts_ci(const WCHAR *s, const WCHAR *pre)
{
    size_t n = wcslen(pre);
    return !_wcsnicmp(s, pre, n);
}
static int wends_ci(const WCHAR *s, const WCHAR *suf)
{
    size_t sl = wcslen(s), fl = wcslen(suf);
    return sl >= fl && !_wcsicmp(s + sl - fl, suf);
}

static void check_mapped_c_path(HMODULE hMod, const WCHAR *want_tail)
{
    WCHAR mod_path[MAX_PATH] = { 0 };
    DWORD n = GetModuleFileNameW(hMod, mod_path, MAX_PATH);
    CHECK(n > 0 && wstarts_ci(mod_path, L"C:\\") && wends_ci(mod_path, want_tail),
          "GetModuleFileNameW=%ls", mod_path);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    NtQueryVirtualMemory_t pQVM = (NtQueryVirtualMemory_t)(void *)GetProcAddress(nt, "NtQueryVirtualMemory");
    K32GetMappedFileNameW_t pGMF = (K32GetMappedFileNameW_t)(void *)GetProcAddress(k32, "K32GetMappedFileNameW");
    CHECK(pQVM && pGMF, "resolve QVM/GMF");
    if (!pQVM || !pGMF) return;

    union { USTR us; BYTE raw[4096]; } q;
    memset(&q, 0, sizeof q);
    SIZE_T ret = 0;
    NTSTATUS st = pQVM(GetCurrentProcess(), hMod, 2 /* MemoryMappedFilenameInformation */, &q, sizeof q, &ret);
    CHECK(st == 0 && q.us.Buffer && q.us.Length > 0, "NtQVM(cls=2) st=0x%lx", (unsigned long)st);
    if (st == 0 && q.us.Buffer) {
        CHECK(wstarts_ci(q.us.Buffer, L"\\Device\\HarddiskVolume1\\") && wends_ci(q.us.Buffer, want_tail),
              "NtQVM(cls=2)=%ls", q.us.Buffer);
    }

    WCHAR mf[1024] = { 0 };
    DWORD mn = pGMF(GetCurrentProcess(), hMod, mf, 1024);
    CHECK(mn > 0 && wstarts_ci(mf, L"\\Device\\HarddiskVolume1\\") && wends_ci(mf, want_tail),
          "K32GetMappedFileNameW=%ls", mf);
}

static void test_symlink_in_drive_c(void)
{
    WCHAR self[MAX_PATH] = { 0 }, fake[MAX_PATH] = { 0 };
    DWORD n = GetModuleFileNameW(NULL, self, MAX_PATH);
    CHECK(n > 0, "GetModuleFileNameW(NULL)");
    WCHAR *sl = wcsrchr(self, L'\\');
    if (sl) sl[1] = 0;
    _snwprintf(fake, MAX_PATH, L"%lsfakedll.dll", self);
    CHECK(GetFileAttributesW(fake) != INVALID_FILE_ATTRIBUTES, "missing %ls", fake);

    DWORD pid = GetCurrentProcessId();
    WCHAR target[MAX_PATH], sym[MAX_PATH], tail[128];
    _snwprintf(target, MAX_PATH, L"Z:\\tmp\\w912_out_%lu.dll", (unsigned long)pid);
    _snwprintf(tail, 128, L"\\windows\\temp\\w912_sym_%lu.dll", (unsigned long)pid);
    _snwprintf(sym, MAX_PATH, L"C:%ls", tail);

    CreateDirectoryW(L"C:\\windows\\temp", NULL);
    DeleteFileW(sym);
    DeleteFileW(target);
    CHECK(CopyFileW(fake, target, FALSE), "CopyFileW(%ls -> %ls) err=%lu", fake, target, GetLastError());
    CHECK(CreateSymbolicLinkW(sym, target, 0) != 0, "CreateSymbolicLinkW(%ls -> %ls) err=%lu", sym, target, GetLastError());

    HMODULE h = LoadLibraryW(sym);
    CHECK(h != NULL, "LoadLibraryW(%ls) err=%lu", sym, GetLastError());
    if (h) {
        check_mapped_c_path(h, tail);
        FreeLibrary(h);
    }
    DeleteFileW(sym);
    DeleteFileW(target);
}

typedef struct {
    void *Section, *MappedBase, *ImageBase;
    ULONG ImageSize, Flags;
    USHORT LoadOrderIndex, InitOrderIndex, LoadCount, OffsetToFileName;
    char FullPathName[256];
} KMOD;
typedef struct { ULONG NumberOfModules; KMOD Modules[1]; } KMODS;

/* on Windows a running driver is a loaded kernel module: each Running Win32_SystemDriver (file name) is in cls=11 */
static void check_running_drivers_loaded(WCHAR (*running)[64], DWORD nrun)
{
    typedef NTSTATUS (WINAPI *qsi_t)(int, void *, ULONG, ULONG *);
    qsi_t qsi = (qsi_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    ULONG need = 0;
    CHECK(qsi && qsi(11, NULL, 0, &need) == (NTSTATUS)0xC0000004 && need, "QSI(11) size need=%lu", need);
    KMODS *m = need ? (KMODS *)calloc(1, need) : NULL;
    if (!m || qsi(11, m, need, &need) != 0) { CHECK(0, "QSI(11) query"); free(m); return; }
    for (DWORD r = 0; r < nrun; r++) {
        int found = 0;
        for (ULONG i = 0; i < m->NumberOfModules; i++) {
            WCHAR fn[64];
            MultiByteToWideChar(CP_ACP, 0, m->Modules[i].FullPathName + m->Modules[i].OffsetToFileName, -1, fn, 64);
            if (_wcsicmp(fn, running[r])) continue;
            found = 1;
            CHECK(!_strnicmp(m->Modules[i].FullPathName, "\\SystemRoot\\System32\\drivers\\", 29),
                  "%ls path %s", running[r], m->Modules[i].FullPathName);
        }
        CHECK(found, "Running driver %ls not in SystemModuleInformation", running[r]);
    }
    for (ULONG i = 0; i < m->NumberOfModules; i++)
        for (ULONG j = i + 1; j < m->NumberOfModules; j++) {
            ULONG_PTR a = (ULONG_PTR)m->Modules[i].ImageBase, b = (ULONG_PTR)m->Modules[j].ImageBase;
            if (!a || !b) continue;   /* Win11 24H2 zeroes kernel bases for callers without SeDebugPrivilege */
            CHECK(a + m->Modules[i].ImageSize <= b || b + m->Modules[j].ImageSize <= a,
                  "modules %s and %s overlap", m->Modules[i].FullPathName, m->Modules[j].FullPathName);
        }
    free(m);
}

static void test_wmi_system_driver_scm_parity(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    CHECK(scm != NULL, "OpenSCManagerW err=%lu", GetLastError());
    if (!scm) return;

    DWORD need = 0, scm_count = 0, resume = 0;
    BYTE scm_buf[32768];
    BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL,
                                    scm_buf, sizeof scm_buf, &need, &scm_count, &resume, NULL);
    CHECK(ok && scm_count >= 7, "EnumServicesStatusExW(SERVICE_DRIVER) ok=%d count=%lu", ok, (unsigned long)scm_count);
    ENUM_SERVICE_STATUS_PROCESSW *scm_list = (ENUM_SERVICE_STATUS_PROCESSW *)scm_buf;

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx 0x%lx", (unsigned long)hr);
    IWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc, "CoCreateInstance WbemLocator 0x%lx", (unsigned long)hr);
    if (!loc) { CloseServiceHandle(scm); return; }

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc, "ConnectServer 0x%lx", (unsigned long)hr);
    if (svc) {
        BSTR wql = SysAllocString(L"WQL");
        BSTR q = SysAllocString(L"SELECT * FROM Win32_SystemDriver");
        IEnumWbemClassObject *en = NULL;
        hr = IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en);
        CHECK(hr == S_OK && en, "ExecQuery Win32_SystemDriver 0x%lx", (unsigned long)hr);
        SysFreeString(q);
        SysFreeString(wql);

        WCHAR wmi_names[64][128], run_files[64][64];
        DWORD wmi_count = 0, run_count = 0;
        if (en) {
            IWbemClassObject *o = NULL;
            ULONG ret = 0;
            while (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &ret) == S_OK && ret == 1) {
                VARIANT v;
                VariantInit(&v);
                CHECK(IWbemClassObject_Get(o, L"Name", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_BSTR && V_BSTR(&v)[0], "Name");
                if (V_VT(&v) == VT_BSTR && wmi_count < 64) {
                    wcsncpy(wmi_names[wmi_count], V_BSTR(&v), 127);
                    wmi_names[wmi_count][127] = 0;
                    wmi_count++;
                }
                VariantClear(&v);
                int running = 0;
                WCHAR file[64] = { 0 };

                static const WCHAR *const req_str[] = {
                    L"DisplayName", L"PathName", L"State", L"Status", L"StartMode",
                    L"ServiceType", L"Caption", L"Description", L"SystemName", NULL
                };
                for (int i = 0; req_str[i]; i++) {
                    VariantInit(&v);
                    CHECK(IWbemClassObject_Get(o, req_str[i], 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_BSTR && V_BSTR(&v)[0],
                          "prop %ls", req_str[i]);
                    if (!wcscmp(req_str[i], L"State") && V_VT(&v) == VT_BSTR) running = !wcscmp(V_BSTR(&v), L"Running");
                    if (!wcscmp(req_str[i], L"PathName") && V_VT(&v) == VT_BSTR) {
                        const WCHAR *bs = wcsrchr(V_BSTR(&v), L'\\');
                        wcsncpy(file, bs ? bs + 1 : V_BSTR(&v), 63);
                        DWORD attr = GetFileAttributesW(V_BSTR(&v));
                        CHECK(wstarts_ci(V_BSTR(&v), L"C:\\Windows\\System32\\drivers\\") &&
                              wends_ci(V_BSTR(&v), L".sys") &&
                              attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY),
                              "PathName=%ls attr=0x%lx", V_BSTR(&v), (unsigned long)attr);
                    }
                    VariantClear(&v);
                }

                static const WCHAR *const req_bool[] = { L"Started", L"AcceptStop", L"AcceptPause", NULL };
                for (int i = 0; req_bool[i]; i++) {
                    VariantInit(&v);
                    CHECK(IWbemClassObject_Get(o, req_bool[i], 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_BOOL,
                          "bool prop %ls", req_bool[i]);
                    VariantClear(&v);
                }
                if (running && file[0] && run_count < 64) wcscpy(run_files[run_count++], file);
                IWbemClassObject_Release(o);
            }
            IEnumWbemClassObject_Release(en);
        }
        CHECK(run_count >= 7, "Running drivers=%lu", (unsigned long)run_count);
        check_running_drivers_loaded(run_files, run_count);

        CHECK(wmi_count == scm_count, "wmi_count=%lu != scm_count=%lu", (unsigned long)wmi_count, (unsigned long)scm_count);
        static const WCHAR *const expected[] = { L"ACPI", L"AFD", L"Disk", L"Ntfs", L"Null", L"Tcpip", L"volmgr", NULL };
        for (int e = 0; expected[e]; e++) {
            int in_wmi = 0, in_scm = 0;
            for (DWORD i = 0; i < wmi_count; i++) if (!_wcsicmp(wmi_names[i], expected[e])) in_wmi = 1;
            for (DWORD i = 0; i < scm_count; i++) if (!_wcsicmp(scm_list[i].lpServiceName, expected[e])) in_scm = 1;
            CHECK(in_wmi && in_scm, "driver %ls missing (wmi=%d scm=%d)", expected[e], in_wmi, in_scm);
        }
        /* Every WMI driver must exist in SCM */
        for (DWORD i = 0; i < wmi_count; i++) {
            int in_scm = 0;
            for (DWORD j = 0; j < scm_count; j++) if (!_wcsicmp(wmi_names[i], scm_list[j].lpServiceName)) in_scm = 1;
            CHECK(in_scm, "WMI driver %ls not in SCM", wmi_names[i]);
        }
        IWbemServices_Release(svc);
    }
    IWbemLocator_Release(loc);
    CoUninitialize();
    CloseServiceHandle(scm);
}

static int probe_dll(const char *dll, int expect_fail)
{
    WCHAR wdll[128] = { 0 }, tail[256] = { 0 };
    MultiByteToWideChar(CP_UTF8, 0, dll, -1, wdll, 128);
    _snwprintf(tail, 256, L"\\windows\\%ls\\%ls", sizeof(void *) == 8 ? L"system32" : L"SysWOW64", wdll);

    SetLastError(0);
    HMODULE h = LoadLibraryW(wdll);
    DWORD err = GetLastError();
    if (expect_fail) {
        CHECK(!h && err == ERROR_MOD_NOT_FOUND, "expected load failure for %s (h=%p err=%lu)", dll, (void *)h, (unsigned long)err);
        if (!fails) printf("PROBE_FAIL_OK %s\n", dll);
        return fails ? 1 : 0;
    }
    CHECK(h != NULL, "LoadLibraryW(%s) err=%lu", dll, (unsigned long)err);
    if (h) {
        check_mapped_c_path(h, tail);
        WCHAR mod_path[MAX_PATH] = { 0 };
        GetModuleFileNameW(h, mod_path, MAX_PATH);
        HANDLE fh = CreateFileW(mod_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(fh != INVALID_HANDLE_VALUE, "CreateFileW(%ls) err=%lu", mod_path, GetLastError());
        if (fh != INVALID_HANDLE_VALUE) {
            DWORD sz = GetFileSize(fh, NULL);
            char tag[32] = { 0 };
            if (sz >= 16) {
                SetFilePointer(fh, (LONG)(sz - 16), NULL, FILE_BEGIN);
                DWORD got = 0;
                ReadFile(fh, tag, 16, &got, NULL);
            }
            CloseHandle(fh);
            printf("PROBE_OK %lu %.16s\n", (unsigned long)sz, tag);
        }
        FreeLibrary(h);
    }
    return fails ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "--probe-dll")) {
        int expect_fail = (argc >= 4 && !strcmp(argv[3], "--expect-fail"));
        return probe_dll(argv[2], expect_fail);
    }

    test_symlink_in_drive_c();
    test_wmi_system_driver_scm_parity();

    if (!fails) printf("WAVE_912 OK\n");
    return fails ? 1 : 0;
}
