/*
 * Wave AS 1439 regression tests (dual-arch x86_64 & i386):
 *   1. kernel32!Wow64{Get,Set}ThreadContext: zero-extended 16-bit FloatSave.ControlWord
 *      (0xFFFF027F -> 0x027F when WOW64_CONTEXT_FLOATING_POINT is set), untouched when not set,
 *      and Wow64SetThreadContext syncing TEB64 WOW64_TLS_CPURESERVED CPU area.
 *   2. Service-profile skeleton directories (ServiceProfiles\{LocalService,NetworkService}\AppData\{Local,Roaming}
 *      and systemprofile) + ProfileList\S-1-5-{18,19,20}\ProfileImagePath.
 *   3. SHGetFolderPath{W,A}, SHGetFolderPathAndSubDirW, SHGetKnownFolderPath with Default User
 *      ((HANDLE)-1), interactive user tokens, invalid handles, and service-account tokens/impersonation.
 *   4. userenv!CreateEnvironmentBlock & GetUserProfileDirectory{W,A} with interactive and service tokens.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;

typedef NTSTATUS_ (WINAPI *pfn_NtQIT)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_ (WINAPI *pfn_RtlWow64GetCpuAreaInfo)(PVOID, ULONG, PVOID);
typedef BOOL (WINAPI *pfn_Wow64GetThreadContext)(HANDLE, PVOID);
typedef BOOL (WINAPI *pfn_Wow64SetThreadContext)(HANDLE, const VOID *);
typedef BOOL (WINAPI *pfn_CreateEnvironmentBlock)(LPVOID *, HANDLE, BOOL);
typedef BOOL (WINAPI *pfn_DestroyEnvironmentBlock)(LPVOID);
typedef BOOL (WINAPI *pfn_GetUserProfileDirectoryW)(HANDLE, LPWSTR, LPDWORD);
typedef BOOL (WINAPI *pfn_GetUserProfileDirectoryA)(HANDLE, LPSTR, LPDWORD);
typedef HRESULT (WINAPI *pfn_SHGetFolderPathW)(HWND, int, HANDLE, DWORD, LPWSTR);
typedef HRESULT (WINAPI *pfn_SHGetFolderPathA)(HWND, int, HANDLE, DWORD, LPSTR);
typedef HRESULT (WINAPI *pfn_SHGetFolderPathAndSubDirW)(HWND, int, HANDLE, DWORD, LPCWSTR, LPWSTR);
typedef HRESULT (WINAPI *pfn_SHGetKnownFolderPath)(const GUID *, DWORD, HANDLE, PWSTR *);
typedef void (WINAPI *pfn_CoTaskMemFree)(LPVOID);

#ifndef CSIDL_APPDATA
#define CSIDL_APPDATA 0x001a
#endif
#ifndef CSIDL_LOCAL_APPDATA
#define CSIDL_LOCAL_APPDATA 0x001c
#endif
#ifndef CSIDL_COMMON_APPDATA
#define CSIDL_COMMON_APPDATA 0x0023
#endif
#ifndef CSIDL_PROFILE
#define CSIDL_PROFILE 0x0028
#endif
#ifndef CSIDL_FLAG_DONT_VERIFY
#define CSIDL_FLAG_DONT_VERIFY 0x4000
#endif

static const GUID kFOLDERID_Profile =
    { 0x5E6C858F, 0x0E22, 0x4760, { 0x9A, 0xFE, 0xEA, 0x33, 0x17, 0xB6, 0x71, 0x73 } };
static const GUID kFOLDERID_RoamingAppData =
    { 0x3EB685DB, 0x65F9, 0x4CF6, { 0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D } };
static const GUID kFOLDERID_LocalAppData =
    { 0xF1B32785, 0x6FBA, 0x4FCF, { 0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91 } };

#ifdef _WIN64
typedef struct {
    USHORT Flags;
    USHORT Machine;
} WOW64_CPURESERVED_;

typedef struct {
    PVOID Context;
    PVOID ContextEx;
    PVOID ContextFlagsLocation;
    PVOID CpuReserved;
    ULONG ContextFlag;
    USHORT Machine;
} WOW64_CPU_AREA_INFO_;

typedef struct {
    NTSTATUS_ ExitStatus;
    PVOID TebBaseAddress;
    ULONG_PTR UniqueProcess;
    ULONG_PTR UniqueThread;
    ULONG_PTR AffinityMask;
    LONG Priority;
    LONG BasePriority;
} TBI_;

static void test_wow64_thread_context(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pfn_Wow64GetThreadContext pGet = (pfn_Wow64GetThreadContext)GetProcAddress(k32, "Wow64GetThreadContext");
    pfn_Wow64SetThreadContext pSet = (pfn_Wow64SetThreadContext)GetProcAddress(k32, "Wow64SetThreadContext");
    pfn_NtQIT pQit = (pfn_NtQIT)GetProcAddress(ntdll, "NtQueryInformationThread");
    pfn_RtlWow64GetCpuAreaInfo pCpuArea = (pfn_RtlWow64GetCpuAreaInfo)GetProcAddress(ntdll, "RtlWow64GetCpuAreaInfo");
    CHECK(pGet && pSet && pQit && pCpuArea, "Wow64/ntdll exports resolved");
    if (!pGet || !pSet || !pQit || !pCpuArea) return;

    WOW64_CONTEXT wctx;
    memset(&wctx, 0x55, sizeof wctx);
    wctx.ContextFlags = WOW64_CONTEXT_ALL;

    SetLastError(0);
    CHECK(!pGet(GetCurrentThread(), &wctx) && GetLastError() == ERROR_INVALID_PARAMETER,
          "Wow64GetThreadContext(self) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pSet(GetCurrentThread(), &wctx) && GetLastError() == ERROR_INVALID_PARAMETER,
          "Wow64SetThreadContext(self) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pGet((HANDLE)(uintptr_t)0xdeadbeef, &wctx) && GetLastError() == ERROR_INVALID_HANDLE,
          "Wow64GetThreadContext(bad handle) err=%lu", (unsigned long)GetLastError());

    STARTUPINFOA si = {};
    PROCESS_INFORMATION pi = {};
    si.cb = sizeof si;
    char cmd[] = "\"C:\\windows\\syswow64\\cmd.exe\" /c exit 0";
    BOOL created = CreateProcessA("C:\\windows\\syswow64\\cmd.exe", cmd, NULL, NULL, FALSE,
                                  CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    CHECK(created, "CreateProcessA syswow64\\cmd.exe err=%lu", (unsigned long)GetLastError());
    if (!created) return;

    SetLastError(0);
    CHECK(!pGet(pi.hThread, NULL) && GetLastError() == ERROR_NOACCESS,
          "Wow64GetThreadContext(NULL) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pSet(pi.hThread, NULL) && GetLastError() == ERROR_NOACCESS,
          "Wow64SetThreadContext(NULL) err=%lu", (unsigned long)GetLastError());

    /* Floating-point control word must be zero-extended (0x027F, not 0xFFFF027F). */
    memset(&wctx, 0x55, sizeof wctx);
    wctx.ContextFlags = WOW64_CONTEXT_ALL;
    CHECK(pGet(pi.hThread, &wctx), "Wow64GetThreadContext(ALL) err=%lu", (unsigned long)GetLastError());
    CHECK(wctx.ContextFlags == WOW64_CONTEXT_ALL, "ContextFlags=%#lx", (unsigned long)wctx.ContextFlags);
    CHECK(wctx.FloatSave.ControlWord == 0x027Fu, "FloatSave.ControlWord=%#lx want=0x27f",
          (unsigned long)wctx.FloatSave.ControlWord);
    CHECK(*(WORD *)wctx.ExtendedRegisters == 0x027Fu, "ExtendedRegisters cw=%#x",
          (unsigned)*(WORD *)wctx.ExtendedRegisters);

    /* Without WOW64_CONTEXT_FLOATING_POINT, caller's FloatSave.ControlWord must stay untouched. */
    WOW64_CONTEXT wint;
    memset(&wint, 0, sizeof wint);
    wint.ContextFlags = WOW64_CONTEXT_INTEGER;
    wint.FloatSave.ControlWord = 0xCAFEBABEu;
    CHECK(pGet(pi.hThread, &wint), "Wow64GetThreadContext(INTEGER) err=%lu", (unsigned long)GetLastError());
    CHECK(wint.FloatSave.ControlWord == 0xCAFEBABEu, "INTEGER touched ControlWord=%#lx",
          (unsigned long)wint.FloatSave.ControlWord);

    /* Query TEB64 WOW64_TLS_CPURESERVED and verify Wow64SetThreadContext syncs it. */
    TBI_ tbi = {};
    CHECK(pQit(pi.hThread, 0, &tbi, sizeof tbi, NULL) == 0 && tbi.TebBaseAddress != NULL, "QIT(0) child");
    uint8_t teb64[0x1838];
    SIZE_T got = 0;
    CHECK(ReadProcessMemory(pi.hProcess, tbi.TebBaseAddress, teb64, sizeof teb64, &got) && got == sizeof teb64,
          "RPM TEB64 got=%Iu", got);
    void *cpu_res = NULL;
    memcpy(&cpu_res, teb64 + 0x1488, 8);
    CHECK(cpu_res != NULL, "TEB64.TlsSlots[WOW64_TLS_CPURESERVED]=%p", cpu_res);
    if (cpu_res) {
        SIZE_T cpu_size = 0x1000 - ((ULONG_PTR)cpu_res & 0xfff);
        WOW64_CPURESERVED_ *cpu = (WOW64_CPURESERVED_ *)malloc(cpu_size);
        CHECK(cpu != NULL, "malloc cpu");
        if (cpu) {
            wctx.Ebx = 0xCAFE1234u;
            wctx.Ecx = 0xBEEF5678u;
            CHECK(pSet(pi.hThread, &wctx), "Wow64SetThreadContext err=%lu", (unsigned long)GetLastError());

            CHECK(ReadProcessMemory(pi.hProcess, cpu_res, cpu, cpu_size, &got) && got == cpu_size,
                  "RPM cpu_res after Wow64SetThreadContext");
            WOW64_CPU_AREA_INFO_ cinfo = {};
            CHECK(pCpuArea(cpu, 0, &cinfo) == 0 && cinfo.Context != NULL, "RtlWow64GetCpuAreaInfo");
            if (cinfo.Context) {
                WOW64_CONTEXT *ctx_ptr = (WOW64_CONTEXT *)cinfo.Context;
                CHECK(ctx_ptr->Ebx == 0xCAFE1234u && ctx_ptr->Ecx == 0xBEEF5678u,
                      "TEB64 CPU area synced Ebx=%#lx Ecx=%#lx",
                      (unsigned long)ctx_ptr->Ebx, (unsigned long)ctx_ptr->Ecx);
                CHECK(ctx_ptr->FloatSave.ControlWord == 0x027Fu,
                      "TEB64 CPU area ControlWord=%#lx", (unsigned long)ctx_ptr->FloatSave.ControlWord);
            }
            free(cpu);
        }
    }

    WOW64_CONTEXT w2;
    memset(&w2, 0xAA, sizeof w2);
    w2.ContextFlags = WOW64_CONTEXT_ALL;
    CHECK(pGet(pi.hThread, &w2), "Wow64GetThreadContext after set err=%lu", (unsigned long)GetLastError());
    CHECK(w2.Ebx == 0xCAFE1234u && w2.Ecx == 0xBEEF5678u && w2.FloatSave.ControlWord == 0x027Fu,
          "after set Ebx=%#lx Ecx=%#lx cw=%#lx",
          (unsigned long)w2.Ebx, (unsigned long)w2.Ecx, (unsigned long)w2.FloatSave.ControlWord);

    /* Handle access check: THREAD_QUERY_INFORMATION alone lacks GET/SET_CONTEXT. */
    HANDLE hro = OpenThread(THREAD_QUERY_INFORMATION, FALSE, pi.dwThreadId);
    CHECK(hro != NULL, "OpenThread(QUERY_INFO) err=%lu", (unsigned long)GetLastError());
    if (hro) {
        SetLastError(0);
        CHECK(!pGet(hro, &w2) && GetLastError() == ERROR_ACCESS_DENIED,
              "Wow64GetThreadContext(no GET_CONTEXT) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!pSet(hro, &w2) && GetLastError() == ERROR_ACCESS_DENIED,
              "Wow64SetThreadContext(no SET_CONTEXT) err=%lu", (unsigned long)GetLastError());
        CloseHandle(hro);
    }

    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static void test_toolhelp_wow64_modules(void)
{
    STARTUPINFOA si = {};
    PROCESS_INFORMATION pi = {};
    si.cb = sizeof si;
    char cmd[] = "C:\\windows\\syswow64\\msinfo32.exe";
    BOOL created = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(created, "toolhelp CreateProcessA syswow64\\msinfo32.exe err=%lu", (unsigned long)GetLastError());
    if (!created) return;
    CHECK(WaitForInputIdle(pi.hProcess, 5000) == 0, "WaitForInputIdle(msinfo32) err=%lu", (unsigned long)GetLastError());

    /* TH32CS_SNAPMODULE only: 64-bit host view (main exe once + system32\ntdll/wow64/wow64win/wow64cpu, no syswow64\kernel32). */
    HANDLE snap64 = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pi.dwProcessId);
    CHECK(snap64 != INVALID_HANDLE_VALUE, "SNAPMODULE(wow64) err=%lu", (unsigned long)GetLastError());
    if (snap64 != INVALID_HANDLE_VALUE) {
        MODULEENTRY32 me = {};
        me.dwSize = sizeof me;
        int exe_cnt = 0, nt64 = 0, w64 = 0, w64win = 0, w64cpu = 0, k32_32 = 0;
        if (Module32First(snap64, &me)) {
            do {
                if (!_stricmp(me.szModule, "msinfo32.exe")) exe_cnt++;
                else if (!_stricmp(me.szModule, "ntdll.dll") && !_strnicmp(me.szExePath, "C:\\windows\\system32\\", 20)) nt64++;
                else if (!_stricmp(me.szModule, "wow64.dll") && !_strnicmp(me.szExePath, "C:\\windows\\system32\\", 20)) w64++;
                else if (!_stricmp(me.szModule, "wow64win.dll") && !_strnicmp(me.szExePath, "C:\\windows\\system32\\", 20)) w64win++;
                else if (!_stricmp(me.szModule, "wow64cpu.dll") && !_strnicmp(me.szExePath, "C:\\windows\\system32\\", 20)) w64cpu++;
                else if (!_stricmp(me.szModule, "kernel32.dll")) k32_32++;
            } while (Module32Next(snap64, &me));
        }
        CHECK(exe_cnt == 1 && nt64 == 1 && w64 == 1 && w64win == 1 && w64cpu == 1 && k32_32 == 0,
              "SNAPMODULE(wow64) exe=%d nt64=%d w64=%d win=%d cpu=%d k32=%d",
              exe_cnt, nt64, w64, w64win, w64cpu, k32_32);
        CloseHandle(snap64);
    }

    /* TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32: 64-bit host view + 32-bit list (main exe twice, both ntdll.dll, syswow64\kernel32). */
    HANDLE snap32 = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pi.dwProcessId);
    CHECK(snap32 != INVALID_HANDLE_VALUE, "SNAPMODULE|SNAPMODULE32(wow64) err=%lu", (unsigned long)GetLastError());
    if (snap32 != INVALID_HANDLE_VALUE) {
        MODULEENTRY32 me = {};
        me.dwSize = sizeof me;
        int exe_cnt = 0, nt64 = 0, nt32 = 0, w64 = 0, w64win = 0, w64cpu = 0, k32_32 = 0;
        if (Module32First(snap32, &me)) {
            do {
                if (!_stricmp(me.szModule, "msinfo32.exe")) exe_cnt++;
                else if (!_stricmp(me.szModule, "ntdll.dll") && !_strnicmp(me.szExePath, "C:\\windows\\system32\\", 20)) nt64++;
                else if (!_stricmp(me.szModule, "ntdll.dll") && !_strnicmp(me.szExePath, "C:\\windows\\syswow64\\", 20)) nt32++;
                else if (!_stricmp(me.szModule, "wow64.dll") && !_strnicmp(me.szExePath, "C:\\windows\\system32\\", 20)) w64++;
                else if (!_stricmp(me.szModule, "wow64win.dll") && !_strnicmp(me.szExePath, "C:\\windows\\system32\\", 20)) w64win++;
                else if (!_stricmp(me.szModule, "wow64cpu.dll") && !_strnicmp(me.szExePath, "C:\\windows\\system32\\", 20)) w64cpu++;
                else if (!_stricmp(me.szModule, "kernel32.dll") && !_strnicmp(me.szExePath, "C:\\windows\\syswow64\\", 20)) k32_32++;
            } while (Module32Next(snap32, &me));
        }
        CHECK(exe_cnt == 2 && nt64 == 1 && nt32 == 1 && w64 == 1 && w64win == 1 && w64cpu == 1 && k32_32 == 1,
              "SNAPMODULE|32(wow64) exe=%d nt64=%d nt32=%d w64=%d win=%d cpu=%d k32=%d",
              exe_cnt, nt64, nt32, w64, w64win, w64cpu, k32_32);
        CloseHandle(snap32);
    }

    /* TH32CS_SNAPMODULE32 alone yields no modules. */
    HANDLE snap_only32 = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE32, pi.dwProcessId);
    CHECK(snap_only32 != INVALID_HANDLE_VALUE, "SNAPMODULE32 alone");
    if (snap_only32 != INVALID_HANDLE_VALUE) {
        MODULEENTRY32 me = {};
        me.dwSize = sizeof me;
        CHECK(!Module32First(snap_only32, &me), "SNAPMODULE32 alone yields no modules");
        CloseHandle(snap_only32);
    }

    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}
#else
static void test_toolhelp_wow64_modules(void) {}
static DWORD WINAPI dummy_thread(LPVOID p) { (void)p; Sleep(5000); return 0; }

static void test_wow64_thread_context(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_Wow64GetThreadContext pGet = (pfn_Wow64GetThreadContext)GetProcAddress(k32, "Wow64GetThreadContext");
    pfn_Wow64SetThreadContext pSet = (pfn_Wow64SetThreadContext)GetProcAddress(k32, "Wow64SetThreadContext");
    CHECK(pGet && pSet, "Wow64Get/SetThreadContext resolved on i386");
    if (!pGet || !pSet) return;

    SetLastError(0);
    CHECK(!pGet(GetCurrentThread(), NULL) && GetLastError() == ERROR_NOACCESS,
          "i386 Wow64GetThreadContext(NULL) err=%lu", (unsigned long)GetLastError());
    HANDLE th = CreateThread(NULL, 0, dummy_thread, NULL, CREATE_SUSPENDED, NULL);
    CHECK(th != NULL, "CreateThread suspended");
    if (th) {
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_FULL;
        CHECK(pGet(th, &ctx) && ctx.Eip != 0 && ctx.Esp != 0,
              "i386 Wow64GetThreadContext ok Eip=%#lx Esp=%#lx",
              (unsigned long)ctx.Eip, (unsigned long)ctx.Esp);
        TerminateThread(th, 0);
        CloseHandle(th);
    }
}
#endif

static void test_service_profile_skeleton(void)
{
    static const WCHAR *const dirs[] = {
        L"C:\\Windows\\System32\\config\\systemprofile",
        L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local",
        L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Roaming",
        L"C:\\Windows\\ServiceProfiles\\LocalService",
        L"C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local",
        L"C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Roaming",
        L"C:\\Windows\\ServiceProfiles\\NetworkService",
        L"C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local",
        L"C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Roaming",
    };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        DWORD attr = GetFileAttributesW(dirs[i]);
        CHECK(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY),
              "skeleton dir missing idx=%u attr=%#lx", (unsigned)i, (unsigned long)attr);
    }

    static const struct { const WCHAR *sid; const WCHAR *exp; } profs[] = {
        { L"S-1-5-18", L"C:\\windows\\system32\\config\\systemprofile" },
        { L"S-1-5-19", L"C:\\windows\\ServiceProfiles\\LocalService" },
        { L"S-1-5-20", L"C:\\windows\\ServiceProfiles\\NetworkService" },
    };
    for (size_t i = 0; i < sizeof(profs) / sizeof(profs[0]); i++) {
        WCHAR key[256], val[256] = {};
        wcscpy(key, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\");
        wcscat(key, profs[i].sid);
        DWORD sz = sizeof val;
        LSTATUS ls = RegGetValueW(HKEY_LOCAL_MACHINE, key, L"ProfileImagePath",
                                  RRF_RT_REG_SZ, NULL, val, &sz);
        CHECK(ls == ERROR_SUCCESS && !_wcsicmp(val, profs[i].exp),
              "ProfileList idx=%u ls=%ld got=%ls", (unsigned)i, (long)ls, val);
    }
}

static const WCHAR *find_env_var(const WCHAR *block, const WCHAR *name)
{
    size_t nlen = wcslen(name);
    for (const WCHAR *p = block; p && *p; p += wcslen(p) + 1) {
        if (!_wcsnicmp(p, name, nlen) && p[nlen] == L'=')
            return p + nlen + 1;
    }
    return NULL;
}

static void test_shell_and_userenv_profiles(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    HMODULE uenv = LoadLibraryA("userenv.dll");
    CHECK(sh32 && ole32 && uenv, "LoadLibrary shell32/ole32/userenv");
    if (!sh32 || !ole32 || !uenv) return;

    pfn_SHGetFolderPathW pSHW = (pfn_SHGetFolderPathW)GetProcAddress(sh32, "SHGetFolderPathW");
    pfn_SHGetFolderPathA pSHA = (pfn_SHGetFolderPathA)GetProcAddress(sh32, "SHGetFolderPathA");
    pfn_SHGetFolderPathAndSubDirW pSHSubW = (pfn_SHGetFolderPathAndSubDirW)GetProcAddress(sh32, "SHGetFolderPathAndSubDirW");
    pfn_SHGetKnownFolderPath pSHKF = (pfn_SHGetKnownFolderPath)GetProcAddress(sh32, "SHGetKnownFolderPath");
    pfn_CoTaskMemFree pCoFree = (pfn_CoTaskMemFree)GetProcAddress(ole32, "CoTaskMemFree");
    pfn_CreateEnvironmentBlock pCEB = (pfn_CreateEnvironmentBlock)GetProcAddress(uenv, "CreateEnvironmentBlock");
    pfn_DestroyEnvironmentBlock pDEB = (pfn_DestroyEnvironmentBlock)GetProcAddress(uenv, "DestroyEnvironmentBlock");
    pfn_GetUserProfileDirectoryW pGUPW = (pfn_GetUserProfileDirectoryW)GetProcAddress(uenv, "GetUserProfileDirectoryW");
    pfn_GetUserProfileDirectoryA pGUPA = (pfn_GetUserProfileDirectoryA)GetProcAddress(uenv, "GetUserProfileDirectoryA");
    CHECK(pSHW && pSHA && pSHSubW && pSHKF && pCoFree && pCEB && pDEB && pGUPW && pGUPA,
          "shell32/ole32/userenv exports resolved");
    if (!pSHW || !pSHA || !pSHSubW || !pSHKF || !pCoFree || !pCEB || !pDEB || !pGUPW || !pGUPA) return;

    /* Default User pseudo-token (HANDLE)-1 across SHGetFolderPath{W,A}, AndSubDirW, SHGetKnownFolderPath. */
    WCHAR wbuf[MAX_PATH] = {};
    char abuf[MAX_PATH] = {};
    HRESULT hr = pSHW(NULL, CSIDL_PROFILE | CSIDL_FLAG_DONT_VERIFY, (HANDLE)(LONG_PTR)-1, 0, wbuf);
    CHECK(hr == S_OK && !_wcsicmp(wbuf, L"C:\\Users\\Default"),
          "SHGetFolderPathW(-1, PROFILE) hr=%#lx got=%ls", (unsigned long)hr, wbuf);

    hr = pSHA(NULL, CSIDL_PROFILE | CSIDL_FLAG_DONT_VERIFY, (HANDLE)(LONG_PTR)-1, 0, abuf);
    CHECK(hr == S_OK && !_stricmp(abuf, "C:\\Users\\Default"),
          "SHGetFolderPathA(-1, PROFILE) hr=%#lx got=%s", (unsigned long)hr, abuf);

    hr = pSHW(NULL, CSIDL_APPDATA | CSIDL_FLAG_DONT_VERIFY, (HANDLE)(LONG_PTR)-1, 0, wbuf);
    CHECK(hr == S_OK && !_wcsicmp(wbuf, L"C:\\Users\\Default\\AppData\\Roaming"),
          "SHGetFolderPathW(-1, APPDATA) hr=%#lx got=%ls", (unsigned long)hr, wbuf);

    hr = pSHW(NULL, CSIDL_LOCAL_APPDATA | CSIDL_FLAG_DONT_VERIFY, (HANDLE)(LONG_PTR)-1, 0, wbuf);
    CHECK(hr == S_OK && !_wcsicmp(wbuf, L"C:\\Users\\Default\\AppData\\Local"),
          "SHGetFolderPathW(-1, LOCAL_APPDATA) hr=%#lx got=%ls", (unsigned long)hr, wbuf);

    hr = pSHSubW(NULL, CSIDL_PROFILE | CSIDL_FLAG_DONT_VERIFY, (HANDLE)(LONG_PTR)-1, 0, L"AppData\\Local", wbuf);
    CHECK(hr == S_OK && !_wcsicmp(wbuf, L"C:\\Users\\Default\\AppData\\Local"),
          "SHGetFolderPathAndSubDirW(-1) hr=%#lx got=%ls", (unsigned long)hr, wbuf);

    hr = pSHW(NULL, CSIDL_COMMON_APPDATA | CSIDL_FLAG_DONT_VERIFY, (HANDLE)(LONG_PTR)-1, 0, wbuf);
    CHECK(hr == S_OK && !_wcsicmp(wbuf, L"C:\\ProgramData"),
          "SHGetFolderPathW(-1, COMMON_APPDATA) hr=%#lx got=%ls", (unsigned long)hr, wbuf);

    PWSTR kp = NULL;
    hr = pSHKF(&kFOLDERID_Profile, 0, (HANDLE)(LONG_PTR)-1, &kp);
    CHECK(hr == S_OK && kp && !_wcsicmp(kp, L"C:\\Users\\Default"),
          "SHGetKnownFolderPath(-1, Profile) hr=%#lx got=%ls", (unsigned long)hr, kp ? kp : L"(null)");
    if (kp) pCoFree(kp);
    kp = NULL;
    hr = pSHKF(&kFOLDERID_RoamingAppData, 0, (HANDLE)(LONG_PTR)-1, &kp);
    CHECK(hr == S_OK && kp && !_wcsicmp(kp, L"C:\\Users\\Default\\AppData\\Roaming"),
          "SHGetKnownFolderPath(-1, RoamingAppData) hr=%#lx", (unsigned long)hr);
    if (kp) pCoFree(kp);
    kp = NULL;
    hr = pSHKF(&kFOLDERID_LocalAppData, 0, (HANDLE)(LONG_PTR)-1, &kp);
    CHECK(hr == S_OK && kp && !_wcsicmp(kp, L"C:\\Users\\Default\\AppData\\Local"),
          "SHGetKnownFolderPath(-1, LocalAppData) hr=%#lx", (unsigned long)hr);
    if (kp) pCoFree(kp);

    /* Invalid token handle returns E_HANDLE. */
    hr = pSHW(NULL, CSIDL_PROFILE | CSIDL_FLAG_DONT_VERIFY, (HANDLE)(uintptr_t)0xdeadbeef, 0, wbuf);
    CHECK(hr == (HRESULT)0x80070006u, "SHGetFolderPathW(bad tok) hr=%#lx", (unsigned long)hr);

    /* Interactive user profile consistency across NULL, (HANDLE)-4, (HANDLE)-6, and OpenProcessToken. */
    WCHAR env_up[MAX_PATH] = {};
    CHECK(GetEnvironmentVariableW(L"USERPROFILE", env_up, MAX_PATH) > 0, "USERPROFILE env present");
    hr = pSHW(NULL, CSIDL_PROFILE | CSIDL_FLAG_DONT_VERIFY, NULL, 0, wbuf);
    CHECK(hr == S_OK && !_wcsicmp(wbuf, env_up), "SHGetFolderPathW(NULL) got=%ls want=%ls", wbuf, env_up);
    hr = pSHW(NULL, CSIDL_PROFILE | CSIDL_FLAG_DONT_VERIFY, (HANDLE)(LONG_PTR)-4, 0, wbuf);
    CHECK(hr == S_OK && !_wcsicmp(wbuf, env_up), "SHGetFolderPathW(-4) got=%ls", wbuf);
    hr = pSHW(NULL, CSIDL_PROFILE | CSIDL_FLAG_DONT_VERIFY, (HANDLE)(LONG_PTR)-6, 0, wbuf);
    CHECK(hr == S_OK && !_wcsicmp(wbuf, env_up), "SHGetFolderPathW(-6) got=%ls", wbuf);

    HANDLE ptok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &ptok), "OpenProcessToken");
    if (ptok) {
        LPVOID env = NULL;
        CHECK(pCEB(&env, ptok, FALSE) && env != NULL, "CreateEnvironmentBlock(ptok)");
        if (env) {
            const WCHAR *up = find_env_var((const WCHAR *)env, L"USERPROFILE");
            CHECK(up && !_wcsicmp(up, env_up), "CEB(ptok) USERPROFILE=%ls", up ? up : L"(null)");
            pDEB(env);
        }
        DWORD n = MAX_PATH;
        CHECK(pGUPW(ptok, wbuf, &n) && !_wcsicmp(wbuf, env_up), "GetUserProfileDirectoryW(ptok) got=%ls", wbuf);
        CloseHandle(ptok);
    }

    /* Invalid token handle for userenv. */
    LPVOID bad_env = NULL;
    SetLastError(0);
    CHECK(!pCEB(&bad_env, (HANDLE)(uintptr_t)0xdeadbeef, FALSE) && GetLastError() == ERROR_INVALID_HANDLE,
          "CEB(bad tok) err=%lu", (unsigned long)GetLastError());

    /* Service-account tokens via LogonUserA (exercises S-1-5-18/19/20 via NT AUTHORITY service logon). */
    static const struct {
        const char *user;
        const WCHAR *prof;
        const char *prof_a;
        const WCHAR *appdata;
        const WCHAR *local_appdata;
    } svc_accts[] = {
        { "System",
          L"C:\\WINDOWS\\system32\\config\\systemprofile",
          "C:\\WINDOWS\\system32\\config\\systemprofile",
          L"C:\\WINDOWS\\system32\\config\\systemprofile\\AppData\\Roaming",
          L"C:\\WINDOWS\\system32\\config\\systemprofile\\AppData\\Local" },
        { "LocalService",
          L"C:\\WINDOWS\\ServiceProfiles\\LocalService",
          "C:\\WINDOWS\\ServiceProfiles\\LocalService",
          L"C:\\WINDOWS\\ServiceProfiles\\LocalService\\AppData\\Roaming",
          L"C:\\WINDOWS\\ServiceProfiles\\LocalService\\AppData\\Local" },
        { "NetworkService",
          L"C:\\WINDOWS\\ServiceProfiles\\NetworkService",
          "C:\\WINDOWS\\ServiceProfiles\\NetworkService",
          L"C:\\WINDOWS\\ServiceProfiles\\NetworkService\\AppData\\Roaming",
          L"C:\\WINDOWS\\ServiceProfiles\\NetworkService\\AppData\\Local" },
    };
    for (size_t i = 0; i < sizeof(svc_accts) / sizeof(svc_accts[0]); i++) {
        HANDLE stok = NULL;
        CHECK(LogonUserA(svc_accts[i].user, "NT AUTHORITY", NULL,
                         LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &stok) && stok != NULL,
              "%s LogonUserA err=%lu", svc_accts[i].user, (unsigned long)GetLastError());
        if (!stok) continue;
        for (int inh = 0; inh <= 1; inh++) {
            LPVOID env = NULL;
            CHECK(pCEB(&env, stok, inh ? TRUE : FALSE) && env != NULL,
                  "%s CEB(inh=%d) err=%lu", svc_accts[i].user, inh, (unsigned long)GetLastError());
            if (env) {
                const WCHAR *v_up = find_env_var((const WCHAR *)env, L"USERPROFILE");
                const WCHAR *v_ad = find_env_var((const WCHAR *)env, L"APPDATA");
                const WCHAR *v_la = find_env_var((const WCHAR *)env, L"LOCALAPPDATA");
                CHECK(v_up && !_wcsicmp(v_up, svc_accts[i].prof), "%s USERPROFILE=%ls", svc_accts[i].user, v_up ? v_up : L"(null)");
                CHECK(v_ad && !_wcsicmp(v_ad, svc_accts[i].appdata), "%s APPDATA=%ls", svc_accts[i].user, v_ad ? v_ad : L"(null)");
                CHECK(v_la && !_wcsicmp(v_la, svc_accts[i].local_appdata), "%s LOCALAPPDATA=%ls", svc_accts[i].user, v_la ? v_la : L"(null)");
                pDEB(env);
            }
        }
        DWORD n = MAX_PATH;
        CHECK(pGUPW(stok, wbuf, &n) && !_wcsicmp(wbuf, svc_accts[i].prof),
              "%s GetUserProfileDirectoryW got=%ls", svc_accts[i].user, wbuf);
        n = MAX_PATH;
        abuf[0] = '\0';
        CHECK(pGUPA(stok, abuf, &n) && !_stricmp(abuf, svc_accts[i].prof_a),
              "%s GetUserProfileDirectoryA got=%s", svc_accts[i].user, abuf);

        CHECK(ImpersonateLoggedOnUser(stok), "%s ImpersonateLoggedOnUser", svc_accts[i].user);
        hr = pSHW(NULL, CSIDL_PROFILE | CSIDL_FLAG_DONT_VERIFY, NULL, 0, wbuf);
        CHECK(hr == S_OK && !_wcsicmp(wbuf, svc_accts[i].prof),
              "%s imp SHGetFolderPathW(NULL, PROFILE) got=%ls", svc_accts[i].user, wbuf);
        hr = pSHW(NULL, CSIDL_APPDATA | CSIDL_FLAG_DONT_VERIFY, NULL, 0, wbuf);
        CHECK(hr == S_OK && !_wcsicmp(wbuf, svc_accts[i].appdata),
              "%s imp SHGetFolderPathW(NULL, APPDATA) got=%ls", svc_accts[i].user, wbuf);
        hr = pSHW(NULL, CSIDL_LOCAL_APPDATA | CSIDL_FLAG_DONT_VERIFY, NULL, 0, wbuf);
        CHECK(hr == S_OK && !_wcsicmp(wbuf, svc_accts[i].local_appdata),
              "%s imp SHGetFolderPathW(NULL, LOCAL_APPDATA) got=%ls", svc_accts[i].user, wbuf);
        hr = pSHW(NULL, CSIDL_PROFILE | CSIDL_FLAG_DONT_VERIFY, (HANDLE)(LONG_PTR)-1, 0, wbuf);
        CHECK(hr == S_OK && !_wcsicmp(wbuf, L"C:\\Users\\Default"),
              "%s imp SHGetFolderPathW(-1, PROFILE) got=%ls", svc_accts[i].user, wbuf);
        kp = NULL;
        hr = pSHKF(&kFOLDERID_Profile, 0, NULL, &kp);
        CHECK(hr == S_OK && kp && !_wcsicmp(kp, svc_accts[i].prof),
              "%s imp SHGetKnownFolderPath(NULL, Profile) got=%ls", svc_accts[i].user, kp ? kp : L"(null)");
        if (kp) pCoFree(kp);
        CHECK(RevertToSelf(), "%s RevertToSelf", svc_accts[i].user);

        hr = pSHW(NULL, CSIDL_PROFILE | CSIDL_FLAG_DONT_VERIFY, NULL, 0, wbuf);
        CHECK(hr == S_OK && !_wcsicmp(wbuf, env_up), "%s after revert SHGetFolderPathW(NULL) got=%ls", svc_accts[i].user, wbuf);

        hr = pSHW(NULL, CSIDL_PROFILE | CSIDL_FLAG_DONT_VERIFY, stok, 0, wbuf);
        CHECK(hr == S_OK && !_wcsicmp(wbuf, svc_accts[i].prof),
              "%s explicit SHGetFolderPathW(tok, PROFILE) got=%ls", svc_accts[i].user, wbuf);
        kp = NULL;
        hr = pSHKF(&kFOLDERID_Profile, 0, stok, &kp);
        CHECK(hr == S_OK && kp && !_wcsicmp(kp, svc_accts[i].prof),
              "%s explicit SHGetKnownFolderPath(tok, Profile) got=%ls", svc_accts[i].user, kp ? kp : L"(null)");
        if (kp) pCoFree(kp);

        CloseHandle(stok);
    }
}

int main(void)
{
    test_wow64_thread_context();
    test_toolhelp_wow64_modules();
    test_service_profile_skeleton();
    test_shell_and_userenv_profiles();
    if (fails) {
        printf("TEST_WAVE_AS_SVC_PROF_1439 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_WAVE_AS_SVC_PROF_1439 OK\n");
    return 0;
}
