/*
 * Regression test for SWBF2 / EA App Session-0 -> Session-1 fixes + whole-codebase siblings:
 *   1. CLSID_ShellWindows (explorer.exe -Embedding) activated from a Session-0 service (running under
 *      services.exe with TITANIA_SERVICES_ENV=1 & stripped env) spawns Session-1 children sharing
 *      Local\ named objects, with TITANIA_SERVICES_ENV unset and Session-1 SteamAppId/DXVK_HUD restored
 *      in BOTH Windows and Linux environments.
 *   2. SHCreateProcessAsUserW (shell32) & RtlCreateUserProcess (ntdll) honor non-NULL Session-1 user tokens.
 *   3. CreateProcessAsUserW with explicit lpEnvironment preserves caller overrides while restoring missing
 *      Session-1 vars and unsetting TITANIA_SERVICES_ENV.
 *   4. CreateEnvironmentBlock(user_tok, FALSE) from Session 0 sets user profile (not systemprofile).
 *   5. Session-0 WTS/WinSta parity: QueryActiveSession == 1, IsInteractiveUserSession(1/0).
 *   6. steam.cpp waitforexitandrun waits for service-launched Session-1 descendants (non-Linux-children)
 *      after direct launcher exits, keeps ActiveProcess\pid live, and exits promptly once they exit
 *      even while passive explorer.exe -Embedding and services.exe remain alive.
 *   7. WMI ROOT\Microsoft\Windows\Storage MSFT_Disk returns valid Number matching MSFT_PhysicalDisk.UniqueId
 *      and MSFT_Partition.DiskNumber.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <exdisp.h>
#include <shldisp.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <wbemidl.h>
#include <wtsapi32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const GUID SID_STopLevelBrowser_t = { 0x4C96BE40, 0x915C, 0x11CF, { 0x99, 0xD3, 0x00, 0xAA, 0x00, 0x4A, 0xE8, 0x37 } };

static int read_proc_environ(char **out_buf, size_t *out_len)
{
    *out_buf = NULL;
    *out_len = 0;
    FILE *f = fopen("Z:\\proc\\self\\environ", "rb");
    if (!f) return 0;
    size_t cap = 4096, len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) { fclose(f); return 0; }
    for (;;) {
        if (len + 4096 > cap) {
            cap *= 2;
            char *nb = (char *)realloc(buf, cap);
            if (!nb) { free(buf); fclose(f); return 0; }
            buf = nb;
        }
        size_t n = fread(buf + len, 1, 4096, f);
        len += n;
        if (n < 4096) break;
    }
    fclose(f);
    buf[len] = 0;
    *out_buf = buf;
    *out_len = len;
    return 1;
}

static const char *find_linux_env(const char *buf, size_t len, const char *key)
{
    size_t klen = strlen(key);
    for (size_t i = 0; i < len; ) {
        size_t n = strlen(buf + i);
        if (n > klen && !strncmp(buf + i, key, klen) && buf[i + klen] == '=')
            return buf + i + klen + 1;
        i += n + 1;
    }
    return NULL;
}

static DWORD read_active_pid(void)
{
    HKEY k = NULL;
    DWORD pid = 0, type = 0, sz = sizeof pid;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", 0, KEY_READ, &k) != ERROR_SUCCESS)
        return 0;
    if (RegQueryValueExW(k, L"pid", NULL, &type, (BYTE *)&pid, &sz) != ERROR_SUCCESS ||
        type != REG_DWORD || sz != sizeof pid)
        pid = 0;
    RegCloseKey(k);
    return pid;
}

static int pid_is_live(DWORD pid)
{
    if (!pid) return 0;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    DWORD code = 0;
    int alive = GetExitCodeProcess(h, &code) && code == STILL_ACTIVE;
    CloseHandle(h);
    return alive;
}

static int verify_session1_env(const char *tag, const WCHAR *want_appid, const char *want_linux_appid, const WCHAR *want_custom)
{
    DWORD sid = 99;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &sid) || sid != 1) {
        fprintf(stderr, "FAIL [%s]: session=%lu (want 1)\n", tag, (unsigned long)sid);
        return 10;
    }
    WCHAR val[256] = { 0 };
    DWORD n = GetEnvironmentVariableW(L"SteamAppId", val, 256);
    if (!n || wcscmp(val, want_appid) != 0) {
        fprintf(stderr, "FAIL [%s]: Win SteamAppId='%ls' (want '%ls')\n", tag, val, want_appid);
        return 11;
    }
    val[0] = 0;
    n = GetEnvironmentVariableW(L"DXVK_HUD", val, 256);
    if (!n || wcscmp(val, L"fps") != 0) {
        fprintf(stderr, "FAIL [%s]: Win DXVK_HUD='%ls' (want 'fps')\n", tag, val);
        return 12;
    }
    if (want_custom) {
        val[0] = 0;
        n = GetEnvironmentVariableW(L"CUSTOM_ONLY", val, 256);
        if (!n || wcscmp(val, want_custom) != 0) {
            fprintf(stderr, "FAIL [%s]: Win CUSTOM_ONLY='%ls' (want '%ls')\n", tag, val, want_custom);
            return 13;
        }
    }
    char *ebuf = NULL;
    size_t elen = 0;
    if (!read_proc_environ(&ebuf, &elen)) {
        fprintf(stderr, "FAIL [%s]: cannot read /proc/self/environ\n", tag);
        return 14;
    }
    int rc = 0;
    const char *svce = find_linux_env(ebuf, elen, "TITANIA_SERVICES_ENV");
    const char *lapp = find_linux_env(ebuf, elen, "SteamAppId");
    const char *ldx  = find_linux_env(ebuf, elen, "DXVK_HUD");
    if (svce != NULL) {
        fprintf(stderr, "FAIL [%s]: TITANIA_SERVICES_ENV leaked ('%s')\n", tag, svce);
        rc = 15;
    } else if (!lapp || strcmp(lapp, want_linux_appid) != 0) {
        fprintf(stderr, "FAIL [%s]: Linux SteamAppId='%s' (want '%s')\n", tag, lapp ? lapp : "(null)", want_linux_appid);
        rc = 16;
    } else if (!ldx || strcmp(ldx, "fps") != 0) {
        fprintf(stderr, "FAIL [%s]: Linux DXVK_HUD='%s' (want 'fps')\n", tag, ldx ? ldx : "(null)");
        rc = 17;
    }
    free(ebuf);
    return rc;
}

/* ---- WMI MSFT_Disk check ---- */
static int run_wmi_disk(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(hr)) { fprintf(stderr, "FAIL wmi: CoInitializeEx 0x%lx\n", (unsigned long)hr); return 1; }

    IWbemLocator *loc = NULL;
    IWbemServices *svc = NULL;
    IEnumWbemClassObject *en = NULL;
    int fails = 0;

    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    if (FAILED(hr) || !loc) { fprintf(stderr, "FAIL wmi: CoCreateInstance(WbemLocator) 0x%lx\n", (unsigned long)hr); CoUninitialize(); return 1; }

    BSTR ns = SysAllocString(L"ROOT\\Microsoft\\Windows\\Storage");
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    if (FAILED(hr) || !svc) {
        fprintf(stderr, "FAIL wmi: ConnectServer(Storage) 0x%lx\n", (unsigned long)hr);
        IWbemLocator_Release(loc);
        CoUninitialize();
        return 1;
    }

    BSTR wql = SysAllocString(L"WQL");
    BSTR q1 = SysAllocString(L"SELECT FriendlyName, UniqueId, Size FROM MSFT_PhysicalDisk");
    hr = IWbemServices_ExecQuery(svc, wql, q1, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
    SysFreeString(q1);
    WCHAR uid[256] = { 0 };
    if (SUCCEEDED(hr) && en) {
        IWbemClassObject *obj = NULL;
        ULONG got = 0;
        if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &got) == S_OK && got == 1 && obj) {
            VARIANT v;
            VariantInit(&v);
            if (SUCCEEDED(IWbemClassObject_Get(obj, L"UniqueId", 0, &v, NULL, NULL)) && v.vt == VT_BSTR && v.bstrVal && v.bstrVal[0])
                wcsncpy(uid, v.bstrVal, 255);
            VariantClear(&v);
            IWbemClassObject_Release(obj);
        }
        IEnumWbemClassObject_Release(en);
        en = NULL;
    }
    if (!uid[0]) { fprintf(stderr, "FAIL wmi: MSFT_PhysicalDisk returned no UniqueId\n"); fails++; }

    LONG disk_num = -1;
    if (uid[0]) {
        WCHAR qbuf[512];
        _snwprintf(qbuf, 512, L"SELECT Number, UniqueId, FriendlyName, Size, PartitionStyle, IsSystem, IsBoot FROM MSFT_Disk WHERE UniqueId = '%ls'", uid);
        qbuf[511] = 0;
        BSTR q2 = SysAllocString(qbuf);
        hr = IWbemServices_ExecQuery(svc, wql, q2, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
        SysFreeString(q2);
        if (FAILED(hr) || !en) {
            fprintf(stderr, "FAIL wmi: ExecQuery(MSFT_Disk) hr=0x%lx\n", (unsigned long)hr);
            fails++;
        } else {
            IWbemClassObject *obj = NULL;
            ULONG got = 0;
            if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &got) == S_OK && got == 1 && obj) {
                VARIANT v;
                VariantInit(&v);
                if (SUCCEEDED(IWbemClassObject_Get(obj, L"Number", 0, &v, NULL, NULL)) && (v.vt == VT_I4 || v.vt == VT_UI4))
                    disk_num = v.lVal;
                VariantClear(&v);
                VariantInit(&v);
                if (FAILED(IWbemClassObject_Get(obj, L"FriendlyName", 0, &v, NULL, NULL)) || v.vt != VT_BSTR || !v.bstrVal || !v.bstrVal[0]) {
                    fprintf(stderr, "FAIL wmi: MSFT_Disk FriendlyName empty\n");
                    fails++;
                }
                VariantClear(&v);
                VariantInit(&v);
                if (FAILED(IWbemClassObject_Get(obj, L"UniqueId", 0, &v, NULL, NULL)) || v.vt != VT_BSTR || !v.bstrVal || wcscmp(v.bstrVal, uid) != 0) {
                    fprintf(stderr, "FAIL wmi: MSFT_Disk UniqueId mismatch\n");
                    fails++;
                }
                VariantClear(&v);
                IWbemClassObject_Release(obj);
            } else {
                fprintf(stderr, "FAIL wmi: MSFT_Disk returned 0 rows for UniqueId='%ls'\n", uid);
                fails++;
            }
            IEnumWbemClassObject_Release(en);
            en = NULL;
        }
    }
    if (disk_num < 0) {
        fprintf(stderr, "FAIL wmi: MSFT_Disk Number=%ld\n", (long)disk_num);
        fails++;
    } else {
        WCHAR qbuf[256];
        _snwprintf(qbuf, 256, L"SELECT DriveLetter FROM MSFT_Partition WHERE DiskNumber = %ld", (long)disk_num);
        qbuf[255] = 0;
        BSTR q3 = SysAllocString(qbuf);
        hr = IWbemServices_ExecQuery(svc, wql, q3, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
        SysFreeString(q3);
        int part_rows = 0;
        if (SUCCEEDED(hr) && en) {
            IWbemClassObject *obj = NULL;
            ULONG got = 0;
            while (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &got) == S_OK && got == 1 && obj) {
                part_rows++;
                IWbemClassObject_Release(obj);
            }
            IEnumWbemClassObject_Release(en);
        }
        if (part_rows == 0) {
            fprintf(stderr, "FAIL wmi: MSFT_Partition DiskNumber=%ld returned 0 rows\n", (long)disk_num);
            fails++;
        }
    }

    SysFreeString(wql);
    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
    CoUninitialize();
    return fails ? 1 : 0;
}

/* ---- Session-0 service ---- */
static SERVICE_STATUS_HANDLE g_ssh;
static SERVICE_STATUS g_ss;

static void WINAPI svc_ctrl(DWORD code)
{
    if (code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN) {
        g_ss.dwCurrentState = SERVICE_STOPPED;
        SetServiceStatus(g_ssh, &g_ss);
    }
}

typedef struct _SHCREATEPROCESSINFOW_T {
    DWORD cbSize;
    ULONG fMask;
    HWND hwnd;
    LPCWSTR pszFile;
    LPCWSTR pszParameters;
    LPCWSTR pszCurrentDirectory;
    HANDLE hUserToken;
    LPSECURITY_ATTRIBUTES lpProcessAttributes;
    LPSECURITY_ATTRIBUTES lpThreadAttributes;
    BOOL bInheritHandles;
    DWORD dwCreationFlags;
    LPSTARTUPINFOW lpStartupInfo;
    LPPROCESS_INFORMATION lpProcessInformation;
} SHCREATEPROCESSINFOW_T;

typedef struct _UNICODE_STRING_T {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UNICODE_STRING_T;

typedef struct _RTL_USER_PROC_PARAMS_T {
    ULONG MaximumLength, Length, Flags, DebugFlags;
    HANDLE ConsoleHandle;
    ULONG ConsoleFlags;
    HANDLE StdInput, StdOutput, StdError;
    UNICODE_STRING_T CurDirPath;
    HANDLE CurDirHandle;
    UNICODE_STRING_T DllPath;
    UNICODE_STRING_T ImagePathName;
    UNICODE_STRING_T CommandLine;
    void *Environment;
} RTL_USER_PROC_PARAMS_T;

typedef struct _RTL_USER_PROC_INFO_T {
    ULONG Length;
    HANDLE Process;
    HANDLE Thread;
    struct { HANDLE UniqueProcess; HANDLE UniqueThread; } ClientId;
    BYTE ImageInformation[64];
} RTL_USER_PROC_INFO_T;

static void write_status_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    if (f) { fputs(text, f); fclose(f); }
}

static void WINAPI svc_main(DWORD argc, LPWSTR *argv)
{
    (void)argc; (void)argv;
    g_ssh = RegisterServiceCtrlHandlerW(L"TtSwbf2Svc", svc_ctrl);
    if (!g_ssh) return;
    g_ss.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_ss.dwCurrentState = SERVICE_RUNNING;
    g_ss.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    SetServiceStatus(g_ssh, &g_ss);

    HANDLE go = NULL;
    for (int i = 0; i < 200; i++) {
        go = OpenEventW(SYNCHRONIZE, FALSE, L"Global\\TtSwbf2SvcGo");
        if (go) break;
        Sleep(10);
    }
    if (!go || WaitForSingleObject(go, 8000) != WAIT_OBJECT_0) {
        if (go) CloseHandle(go);
        write_status_file("C:\\swbf2_svc_ok.txt", "FAIL: timeout waiting for Global\\TtSwbf2SvcGo\n");
        g_ss.dwCurrentState = SERVICE_STOPPED;
        SetServiceStatus(g_ssh, &g_ss);
        return;
    }
    CloseHandle(go);

    char errbuf[512] = "SVC OK\n";
    int ok = 1;
    WCHAR self[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self, MAX_PATH);

    /* 1. Verify we are in Session 0 with stripped env and TITANIA_SERVICES_ENV=1 */
    DWORD sid = 99;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &sid) || sid != 0) {
        snprintf(errbuf, sizeof errbuf, "FAIL: svc session=%lu (want 0)\n", (unsigned long)sid);
        ok = 0;
    }
    WCHAR tmpv[64] = { 0 };
    if (ok && GetEnvironmentVariableW(L"SteamAppId", tmpv, 64) != 0) {
        snprintf(errbuf, sizeof errbuf, "FAIL: svc unexpectedly has SteamAppId='%ls'\n", tmpv);
        ok = 0;
    }
    if (ok) {
        char *ebuf = NULL; size_t elen = 0;
        if (!read_proc_environ(&ebuf, &elen) || !find_linux_env(ebuf, elen, "TITANIA_SERVICES_ENV")) {
            snprintf(errbuf, sizeof errbuf, "FAIL: svc missing TITANIA_SERVICES_ENV in /proc/self/environ\n");
            ok = 0;
        }
        free(ebuf);
    }

    /* 2. S10: wtsapi32!QueryActiveSession & IsInteractiveUserSession from Session 0 */
    if (ok) {
        HMODULE ws = LoadLibraryW(L"wtsapi32.dll");
        typedef BOOL (WINAPI *qas_t)(ULONG *);
        typedef BOOL (WINAPI *iius_t)(ULONG, BOOL *);
        qas_t qas = ws ? (qas_t)GetProcAddress(ws, "QueryActiveSession") : NULL;
        iius_t iius = ws ? (iius_t)GetProcAddress(ws, "IsInteractiveUserSession") : NULL;
        ULONG asid = 99;
        BOOL b1 = FALSE, b0 = TRUE;
        if (!qas || !qas(&asid) || asid != 1 || !iius || !iius(1, &b1) || !b1 || !iius(0, &b0) || b0) {
            snprintf(errbuf, sizeof errbuf, "FAIL: winsta S10 asid=%lu b1=%d b0=%d\n", (unsigned long)asid, b1, b0);
            ok = 0;
        }
    }

    /* 3. WTSQueryUserToken(1) + S8 CreateEnvironmentBlock + S2 SHCreateProcessAsUserW + S3 RtlCreateUserProcess + override */
    HANDLE utok = NULL;
    if (ok && (!WTSQueryUserToken(1, &utok) || !utok)) {
        snprintf(errbuf, sizeof errbuf, "FAIL: WTSQueryUserToken(1) err=%lu\n", (unsigned long)GetLastError());
        ok = 0;
    }

    if (ok) {
        HMODULE ue = LoadLibraryW(L"userenv.dll");
        typedef BOOL (WINAPI *ceb_t)(void **, HANDLE, BOOL);
        typedef BOOL (WINAPI *deb_t)(void *);
        ceb_t ceb = ue ? (ceb_t)GetProcAddress(ue, "CreateEnvironmentBlock") : NULL;
        deb_t deb = ue ? (deb_t)GetProcAddress(ue, "DestroyEnvironmentBlock") : NULL;
        void *eblk = NULL;
        if (!ceb || !ceb(&eblk, utok, FALSE) || !eblk) {
            snprintf(errbuf, sizeof errbuf, "FAIL: CreateEnvironmentBlock err=%lu\n", (unsigned long)GetLastError());
            ok = 0;
        } else {
            int found_uprof = 0;
            for (const WCHAR *p = (const WCHAR *)eblk; *p; p += wcslen(p) + 1) {
                if (!_wcsnicmp(p, L"USERPROFILE=", 12)) {
                    if (!_wcsnicmp(p + 12, L"C:\\users\\", 9) && !wcsstr(p + 12, L"systemprofile"))
                        found_uprof = 1;
                    else
                        snprintf(errbuf, sizeof errbuf, "FAIL: S8 USERPROFILE='%ls'\n", p + 12);
                    break;
                }
            }
            if (!found_uprof) {
                if (ok && !strncmp(errbuf, "SVC OK", 6)) snprintf(errbuf, sizeof errbuf, "FAIL: S8 USERPROFILE missing\n");
                ok = 0;
            }
            if (deb) deb(eblk);
        }
    }

    /* S2: SHCreateProcessAsUserW */
    if (ok) {
        typedef BOOL (WINAPI *shcpau_t)(SHCREATEPROCESSINFOW_T *);
        shcpau_t shcpau = (shcpau_t)GetProcAddress(LoadLibraryW(L"shell32.dll"), "SHCreateProcessAsUserW");
        STARTUPINFOW si = { sizeof si };
        PROCESS_INFORMATION pi = { 0 };
        SHCREATEPROCESSINFOW_T info = { 0 };
        info.cbSize = sizeof info;
        info.pszFile = self;
        info.pszParameters = L"token-child sh";
        info.hUserToken = utok;
        info.lpStartupInfo = &si;
        info.lpProcessInformation = &pi;
        if (!shcpau || !shcpau(&info)) {
            snprintf(errbuf, sizeof errbuf, "FAIL: S2 SHCreateProcessAsUserW err=%lu\n", (unsigned long)GetLastError());
            ok = 0;
        } else {
            DWORD code = 99;
            WaitForSingleObject(pi.hProcess, 8000);
            GetExitCodeProcess(pi.hProcess, &code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            if (code != 0) {
                snprintf(errbuf, sizeof errbuf, "FAIL: S2 sh-child exit=%lu\n", (unsigned long)code);
                ok = 0;
            }
        }
    }

    /* S3: RtlCreateUserProcess with Session-1 token */
    if (ok) {
        typedef LONG (WINAPI *rcup_t)(const UNICODE_STRING_T *, ULONG, const RTL_USER_PROC_PARAMS_T *, void *, void *, HANDLE, BOOLEAN, HANDLE, HANDLE, RTL_USER_PROC_INFO_T *);
        rcup_t rcup = (rcup_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateUserProcess");
        WCHAR nt_img[MAX_PATH + 8], cmd[MAX_PATH + 64];
        _snwprintf(nt_img, MAX_PATH + 8, L"\\??\\%ls", self);
        _snwprintf(cmd, MAX_PATH + 64, L"\"%ls\" token-child rtl", self);
        UNICODE_STRING_T us_img = { (USHORT)(wcslen(nt_img) * 2), (USHORT)((wcslen(nt_img) + 1) * 2), nt_img };
        RTL_USER_PROC_PARAMS_T pp = { 0 };
        pp.MaximumLength = sizeof pp;
        pp.Length = sizeof pp;
        pp.CommandLine.Length = (USHORT)(wcslen(cmd) * 2);
        pp.CommandLine.MaximumLength = (USHORT)((wcslen(cmd) + 1) * 2);
        pp.CommandLine.Buffer = cmd;
        RTL_USER_PROC_INFO_T rpi = { 0 };
        LONG st = rcup ? rcup(&us_img, 0, &pp, NULL, NULL, NULL, FALSE, NULL, utok, &rpi) : -1;
        if (st != 0 || !rpi.Process || !rpi.Thread) {
            snprintf(errbuf, sizeof errbuf, "FAIL: S3 RtlCreateUserProcess st=0x%lx\n", (unsigned long)st);
            ok = 0;
        } else {
            ResumeThread(rpi.Thread);
            DWORD code = 99;
            WaitForSingleObject(rpi.Process, 8000);
            GetExitCodeProcess(rpi.Process, &code);
            CloseHandle(rpi.Thread);
            CloseHandle(rpi.Process);
            if (code != 0) {
                snprintf(errbuf, sizeof errbuf, "FAIL: S3 rtl-child exit=%lu\n", (unsigned long)code);
                ok = 0;
            }
        }
    }

    /* Explicit lpEnvironment override preservation on Session 0 -> Session 1 */
    if (ok) {
        WCHAR cmd[MAX_PATH + 64];
        _snwprintf(cmd, MAX_PATH + 64, L"\"%ls\" override-child", self);
        WCHAR env_block[] = L"SteamAppId=9999\0CUSTOM_ONLY=yes\0SystemRoot=C:\\windows\0";
        STARTUPINFOW si = { sizeof si };
        PROCESS_INFORMATION pi = { 0 };
        if (!CreateProcessAsUserW(utok, self, cmd, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT, env_block, NULL, &si, &pi)) {
            snprintf(errbuf, sizeof errbuf, "FAIL: CreateProcessAsUserW override err=%lu\n", (unsigned long)GetLastError());
            ok = 0;
        } else {
            DWORD code = 99;
            WaitForSingleObject(pi.hProcess, 8000);
            GetExitCodeProcess(pi.hProcess, &code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            if (code != 0) {
                snprintf(errbuf, sizeof errbuf, "FAIL: override-child exit=%lu\n", (unsigned long)code);
                ok = 0;
            }
        }
    }

    if (utok) CloseHandle(utok);

    /* 4. Bug 1 + Bug 3: CLSID_ShellWindows -> explorer.exe -Embedding -> ShellExecute("explorer-gc") */
    if (ok) {
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        IShellWindows *sw = NULL; IDispatch *disp = NULL; IServiceProvider *sp = NULL;
        IShellBrowser *br = NULL; IShellView *view = NULL; IShellFolderViewDual *fv = NULL; IShellDispatch2 *sd = NULL;
        VARIANT loc, root, empty, va;
        long hwnd = 0;
        V_VT(&loc) = VT_I4; V_I4(&loc) = CSIDL_DESKTOP;
        VariantInit(&root); VariantInit(&empty); VariantInit(&va);
        HRESULT hr = CoCreateInstance(&CLSID_ShellWindows, NULL, CLSCTX_LOCAL_SERVER, &IID_IShellWindows, (void **)&sw);
        if (FAILED(hr) || !sw) { snprintf(errbuf, sizeof errbuf, "FAIL: CLSID_ShellWindows hr=0x%lx\n", (unsigned long)hr); ok = 0; }
        if (ok && (IShellWindows_FindWindowSW(sw, &loc, &root, SWC_DESKTOP, &hwnd, SWFO_NEEDDISPATCH, &disp) != S_OK || !disp)) {
            snprintf(errbuf, sizeof errbuf, "FAIL: FindWindowSW\n"); ok = 0;
        }
        if (ok && FAILED(IDispatch_QueryInterface(disp, &IID_IServiceProvider, (void **)&sp))) { snprintf(errbuf, sizeof errbuf, "FAIL: QI IServiceProvider\n"); ok = 0; }
        if (ok && FAILED(IServiceProvider_QueryService(sp, &SID_STopLevelBrowser_t, &IID_IShellBrowser, (void **)&br))) { snprintf(errbuf, sizeof errbuf, "FAIL: QueryService IShellBrowser\n"); ok = 0; }
        if (ok && (FAILED(IShellBrowser_QueryActiveShellView(br, &view)) || !view)) { snprintf(errbuf, sizeof errbuf, "FAIL: QueryActiveShellView\n"); ok = 0; }
        if (disp) { IDispatch_Release(disp); disp = NULL; }
        if (ok && (FAILED(IShellView_GetItemObject(view, SVGIO_BACKGROUND, &IID_IDispatch, (void **)&disp)) || !disp)) { snprintf(errbuf, sizeof errbuf, "FAIL: GetItemObject\n"); ok = 0; }
        if (ok && FAILED(IDispatch_QueryInterface(disp, &IID_IShellFolderViewDual, (void **)&fv))) { snprintf(errbuf, sizeof errbuf, "FAIL: QI IShellFolderViewDual\n"); ok = 0; }
        if (disp) { IDispatch_Release(disp); disp = NULL; }
        if (ok && (FAILED(IShellFolderViewDual_get_Application(fv, &disp)) || !disp)) { snprintf(errbuf, sizeof errbuf, "FAIL: get_Application\n"); ok = 0; }
        if (ok && FAILED(IDispatch_QueryInterface(disp, &IID_IShellDispatch2, (void **)&sd))) { snprintf(errbuf, sizeof errbuf, "FAIL: QI IShellDispatch2\n"); ok = 0; }
        if (ok) {
            BSTR bexe = SysAllocString(self);
            V_VT(&va) = VT_BSTR;
            V_BSTR(&va) = SysAllocString(L"explorer-gc");
            hr = IShellDispatch2_ShellExecute(sd, bexe, va, empty, empty, empty);
            SysFreeString(bexe);
            VariantClear(&va);
            if (FAILED(hr)) { snprintf(errbuf, sizeof errbuf, "FAIL: IShellDispatch2::ShellExecute hr=0x%lx\n", (unsigned long)hr); ok = 0; }
        }
        if (sd) IShellDispatch2_Release(sd);
        if (disp) IDispatch_Release(disp);
        if (fv) IShellFolderViewDual_Release(fv);
        if (view) IShellView_Release(view);
        if (br) IShellBrowser_Release(br);
        if (sp) IServiceProvider_Release(sp);
        if (sw) IShellWindows_Release(sw);
        CoUninitialize();
    }

    write_status_file("C:\\swbf2_svc_ok.txt", errbuf);
    if (!ok) {
        /* Unblock launcher on failure so test finishes immediately with diagnostic. */
        HANDLE st = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"Global\\TtSwbf2GcStarted");
        if (st) { SetEvent(st); CloseHandle(st); }
    }

    HANDLE done = OpenEventW(SYNCHRONIZE, FALSE, L"Global\\TtSwbf2SvcDone");
    if (done) {
        WaitForSingleObject(done, 8000);
        CloseHandle(done);
    }
    g_ss.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(g_ssh, &g_ss);
}

int main(int argc, char **argv)
{
    if (argc < 2) return 2;

    if (!strcmp(argv[1], "wmi-disk"))
        return run_wmi_disk();

    if (!strcmp(argv[1], "register-svc")) {
        WCHAR self[MAX_PATH], bin[MAX_PATH + 32];
        if (!GetModuleFileNameW(NULL, self, MAX_PATH)) return 1;
        _snwprintf(bin, MAX_PATH + 32, L"\"%ls\" svc", self);
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
        if (!scm) { fprintf(stderr, "FAIL: OpenSCManagerW err=%lu\n", (unsigned long)GetLastError()); return 1; }
        SC_HANDLE s = CreateServiceW(scm, L"TtSwbf2Svc", L"TtSwbf2Svc", SERVICE_ALL_ACCESS,
                                     SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                                     bin, NULL, NULL, NULL, NULL, NULL);
        if (!s && GetLastError() == ERROR_SERVICE_EXISTS)
            s = OpenServiceW(scm, L"TtSwbf2Svc", SERVICE_ALL_ACCESS);
        if (!s) { fprintf(stderr, "FAIL: CreateServiceW err=%lu\n", (unsigned long)GetLastError()); CloseServiceHandle(scm); return 1; }
        CloseServiceHandle(s);
        CloseServiceHandle(scm);
        return 0;
    }

    if (!strcmp(argv[1], "svc")) {
        SERVICE_TABLE_ENTRYW tbl[] = { { (LPWSTR)L"TtSwbf2Svc", svc_main }, { NULL, NULL } };
        return StartServiceCtrlDispatcherW(tbl) ? 0 : 1;
    }

    if (!strcmp(argv[1], "token-child"))
        return verify_session1_env(argc > 2 ? argv[2] : "tok", L"1237950", "1237950", NULL);

    if (!strcmp(argv[1], "override-child"))
        return verify_session1_env("override", L"9999", "9999", L"yes");

    if (!strcmp(argv[1], "explorer-gc")) {
        int rc = verify_session1_env("explorer-gc", L"1237950", "1237950", NULL);
        HANDLE shared = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"Local\\TtSwbf2SharedEvt");
        if (!shared) {
            write_status_file("C:\\swbf2_gc_ok.txt", "FAIL: cannot open Session-1 Local\\TtSwbf2SharedEvt\n");
            rc = 20;
        } else {
            SetEvent(shared);
            CloseHandle(shared);
        }
        HANDLE started = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"Global\\TtSwbf2GcStarted");
        if (started) { SetEvent(started); CloseHandle(started); }
        if (rc != 0) {
            if (rc < 20) write_status_file("C:\\swbf2_gc_ok.txt", "FAIL: explorer-gc env/session mismatch\n");
            return rc;
        }
        /* Outlive launcher (which exits immediately upon Global\TtSwbf2GcStarted) and verify steam.exe stays alive. */
        Sleep(350);
        DWORD apid = read_active_pid();
        int live = pid_is_live(apid);
        write_status_file("C:\\swbf2_gc_ok.txt", live ? "EXPLORER_GC OK\n" : "FAIL: ActiveProcess pid gone while service-launched Session-1 grandchild ran\n");
        return live ? 0 : 21;
    }

    if (!strcmp(argv[1], "launcher")) {
        HANDLE shared = CreateEventW(NULL, TRUE, FALSE, L"Local\\TtSwbf2SharedEvt");
        HANDLE started = CreateEventW(NULL, TRUE, FALSE, L"Global\\TtSwbf2GcStarted");
        HANDLE done = CreateEventW(NULL, TRUE, FALSE, L"Global\\TtSwbf2SvcDone");
        HANDLE go = CreateEventW(NULL, TRUE, FALSE, L"Global\\TtSwbf2SvcGo");
        if (!shared || !started || !done || !go) {
            fprintf(stderr, "FAIL: launcher CreateEventW err=%lu\n", (unsigned long)GetLastError());
            return 1;
        }
        SetEvent(go);
        DWORD wr = WaitForSingleObject(started, 10000);
        DWORD shared_wr = WaitForSingleObject(shared, 0);
        SetEvent(done);
        CloseHandle(go);
        CloseHandle(done);
        CloseHandle(started);
        CloseHandle(shared);
        if (wr != WAIT_OBJECT_0 || shared_wr != WAIT_OBJECT_0) {
            fprintf(stderr, "FAIL: launcher wait started=%lu shared=%lu\n", (unsigned long)wr, (unsigned long)shared_wr);
            return 1;
        }
        /* Exit immediately while explorer-gc is still running (sleeps 350 ms) so steam.exe must wait for it. */
        return 42;
    }

    if (!strcmp(argv[1], "check-pid-zero")) {
        DWORD apid = read_active_pid();
        if (apid != 0) {
            fprintf(stderr, "FAIL: ActiveProcess\\pid=%lu (want 0)\n", (unsigned long)apid);
            return 1;
        }
        return 0;
    }

    return 2;
}
