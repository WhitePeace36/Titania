/* Regression test for Bug Hunt 78 Domain 2 Part A + file/ws2_32 PERF:
 *   - H78-AV-01  (file_path.cpp):          FindFirstFileA/W/ExA/ExW & FindNextFileA/W probe/poke safety & no-consume on bad fd
 *   - H78-AV-02  (ntdll_ktm/obj/spawn):    Named job & keyed event creation/open round-trip
 *   - H78-AV-03  (spawn.cpp):              CreateProcessA/W & env_block_from fault-safe peek/env block & normal spawn
 *   - H78-AV-05  (credman.cpp):            CredWriteA/W fault-safe peek & attribute round-trip
 *   - H78-AV-06  (ws2_32_sock.cpp):        WSAAccept CF_DEFER multi-connection overflow (piecewise_construct deque)
 *   - H78-AV-07  (kernel32/file/ws2_32/credman): TZ/SetFilePointerEx/GetFileSizeEx/WSAStartup/CredGetSessionTypes poke safety
 *   - H78-AV-08  (dpa.cpp):                DPA_Sort probe-before-alloc on invalid ptrs with large count + normal sort
 *   - H78-P3-01  (ntdll_proc_rtl.cpp):     RtlSetProcessPlaceholderCompatibilityMode round-trip
 *   - H78-PRF-04 (file.cpp):               SetFilePointer/SetFilePointerEx/GetFileSizeEx hot-path correctness
 *   - H78-PRF-05 (ws2_32.cpp):             AF_UNIX bind/getsockname/close (un_fd_names/un_host_names pthread_once init)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincred.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_;

static void test_h78_av_01_find_files(void *ro_page, void *na_page)
{
    WCHAR tmp_root[MAX_PATH], dir_w[MAX_PATH], pat_w[MAX_PATH], fpath_w[MAX_PATH];
    char dir_a[MAX_PATH], pat_a[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_root);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    if (!n) return;
    _snwprintf(dir_w, MAX_PATH, L"%sh78_av01_%lu", tmp_root, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir_w, NULL);
    const WCHAR *names[3] = { L"alpha.txt", L"beta.txt", L"gamma.txt" };
    for (int i = 0; i < 3; i++) {
        _snwprintf(fpath_w, MAX_PATH, L"%s\\%s", dir_w, names[i]);
        HANDLE hf = CreateFileW(fpath_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW %ls", names[i]);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    }
    _snwprintf(pat_w, MAX_PATH, L"%s\\*.txt", dir_w);
    WideCharToMultiByte(CP_ACP, 0, dir_w, -1, dir_a, MAX_PATH, NULL, NULL);
    snprintf(pat_a, sizeof pat_a, "%s\\*.txt", dir_a);

    WIN32_FIND_DATAW fdw;
    WIN32_FIND_DATAA fda;
    SetLastError(0);
    CHECK(FindFirstFileW((LPCWSTR)na_page, &fdw) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "FindFirstFileW(na_page) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(FindFirstFileW(pat_w, (WIN32_FIND_DATAW *)ro_page) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "FindFirstFileW(ro_page) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(FindFirstFileW(L"NUL", (WIN32_FIND_DATAW *)ro_page) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "FindFirstFileW(NUL, ro_page) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(FindFirstFileExW((LPCWSTR)na_page, FindExInfoStandard, &fdw, FindExSearchNameMatch, NULL, 0) == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_NOACCESS, "FindFirstFileExW(na_page) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(FindFirstFileExW(pat_w, FindExInfoStandard, (WIN32_FIND_DATAW *)ro_page, FindExSearchNameMatch, NULL, 0) == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_NOACCESS, "FindFirstFileExW(ro_page) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(FindFirstFileA((LPCSTR)na_page, &fda) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "FindFirstFileA(na_page) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(FindFirstFileA(pat_a, (WIN32_FIND_DATAA *)ro_page) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "FindFirstFileA(ro_page) gle=%lu", (unsigned long)GetLastError());

    /* FindNextFileW: NULL / ro_page / na_page must fail cleanly AND not consume an entry */
    HANDLE h = FindFirstFileW(pat_w, &fdw);
    CHECK(h != INVALID_HANDLE_VALUE, "FindFirstFileW valid");
    if (h != INVALID_HANDLE_VALUE) {
        int seen = 1;
        SetLastError(0);
        CHECK(!FindNextFileW(h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "FindNextFileW(NULL) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!FindNextFileW(h, (WIN32_FIND_DATAW *)ro_page) && GetLastError() == ERROR_NOACCESS,
              "FindNextFileW(ro_page) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!FindNextFileW(h, (WIN32_FIND_DATAW *)na_page) && GetLastError() == ERROR_NOACCESS,
              "FindNextFileW(na_page) gle=%lu", (unsigned long)GetLastError());
        while (FindNextFileW(h, &fdw)) seen++;
        CHECK(GetLastError() == ERROR_NO_MORE_FILES, "FindNextFileW end gle=%lu", (unsigned long)GetLastError());
        CHECK(seen == 3, "FindNextFileW did not drop entries: seen=%d", seen);
        FindClose(h);
    }

    /* FindNextFileA: same non-consuming probe guarantee */
    h = FindFirstFileA(pat_a, &fda);
    CHECK(h != INVALID_HANDLE_VALUE, "FindFirstFileA valid");
    if (h != INVALID_HANDLE_VALUE) {
        int seen = 1;
        SetLastError(0);
        CHECK(!FindNextFileA(h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "FindNextFileA(NULL) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!FindNextFileA(h, (WIN32_FIND_DATAA *)ro_page) && GetLastError() == ERROR_NOACCESS,
              "FindNextFileA(ro_page) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!FindNextFileA(h, (WIN32_FIND_DATAA *)na_page) && GetLastError() == ERROR_NOACCESS,
              "FindNextFileA(na_page) gle=%lu", (unsigned long)GetLastError());
        while (FindNextFileA(h, &fda)) seen++;
        CHECK(GetLastError() == ERROR_NO_MORE_FILES, "FindNextFileA end gle=%lu", (unsigned long)GetLastError());
        CHECK(seen == 3, "FindNextFileA did not drop entries: seen=%d", seen);
        FindClose(h);
    }

    for (int i = 0; i < 3; i++) {
        _snwprintf(fpath_w, MAX_PATH, L"%s\\%s", dir_w, names[i]);
        DeleteFileW(fpath_w);
    }
    RemoveDirectoryW(dir_w);
}

static void test_h78_av_02_named_objects(void)
{
    WCHAR jname[64];
    _snwprintf(jname, 64, L"Local\\h78_job_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hj = CreateJobObjectW(NULL, jname);
    CHECK(hj != NULL, "CreateJobObjectW named");
    HANDLE hj2 = OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, jname);
    CHECK(hj2 != NULL, "OpenJobObjectW named");
    if (hj2) CloseHandle(hj2);
    if (hj) CloseHandle(hj);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_ (WINAPI *pCke_t)(HANDLE *, ACCESS_MASK, OA_ *, ULONG);
    typedef NTSTATUS_ (WINAPI *pOke_t)(HANDLE *, ACCESS_MASK, OA_ *);
    pCke_t pCke = (pCke_t)(void *)GetProcAddress(nt, "NtCreateKeyedEvent");
    pOke_t pOke = (pOke_t)(void *)GetProcAddress(nt, "NtOpenKeyedEvent");
    if (pCke && pOke) {
        WCHAR kname[64];
        _snwprintf(kname, 64, L"\\BaseNamedObjects\\h78_ke_%lu", (unsigned long)GetCurrentProcessId());
        USTR_ us = { (USHORT)(wcslen(kname) * 2), (USHORT)((wcslen(kname) + 1) * 2), kname };
        OA_ oa = { sizeof oa, NULL, &us, 0, NULL, NULL };
        HANDLE hk = NULL, hk2 = NULL;
        NTSTATUS_ st = pCke(&hk, 0x001F0003u, &oa, 0);
        CHECK(st == 0 && hk != NULL, "NtCreateKeyedEvent st=%#lx", (unsigned long)st);
        st = pOke(&hk2, 0x00000003u, &oa);
        CHECK(st == 0 && hk2 != NULL, "NtOpenKeyedEvent st=%#lx", (unsigned long)st);
        if (hk2) CloseHandle(hk2);
        if (hk) CloseHandle(hk);
    }
}

static void test_h78_av_03_spawn(void *na_page)
{
    WCHAR self_w[MAX_PATH];
    char self_a[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, self_w, MAX_PATH) > 0, "GetModuleFileNameW");
    CHECK(GetModuleFileNameA(NULL, self_a, MAX_PATH) > 0, "GetModuleFileNameA");

    STARTUPINFOW siw;
    STARTUPINFOA sia;
    PROCESS_INFORMATION pi;
    memset(&siw, 0, sizeof siw); siw.cb = sizeof siw;
    memset(&sia, 0, sizeof sia); sia.cb = sizeof sia;
    memset(&pi, 0, sizeof pi);

    SetLastError(0);
    CHECK(!CreateProcessW((LPCWSTR)na_page, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &siw, &pi) &&
          GetLastError() == ERROR_NOACCESS, "CreateProcessW(bad app) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!CreateProcessW(NULL, (LPWSTR)na_page, NULL, NULL, FALSE, 0, NULL, NULL, &siw, &pi) &&
          GetLastError() == ERROR_NOACCESS, "CreateProcessW(bad cmd) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!CreateProcessW(self_w, NULL, NULL, NULL, FALSE, 0, NULL, (LPCWSTR)na_page, &siw, &pi) &&
          GetLastError() == ERROR_NOACCESS, "CreateProcessW(bad dir) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!CreateProcessW(self_w, NULL, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT, na_page, NULL, &siw, &pi) &&
          GetLastError() == ERROR_NOACCESS, "CreateProcessW(bad u16 env) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!CreateProcessW(self_w, NULL, NULL, NULL, FALSE, 0, na_page, NULL, &siw, &pi) &&
          GetLastError() == ERROR_NOACCESS, "CreateProcessW(bad ansi env) gle=%lu", (unsigned long)GetLastError());

    /* Unterminated environment block straddling into NOACCESS page */
    char *two = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(two != NULL, "VirtualAlloc two pages");
    if (two) {
        DWORD oldp = 0;
        VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp);
        /* ANSI unterminated */
        memcpy(two + 4090, "A=1234", 6);
        SetLastError(0);
        CHECK(!CreateProcessW(self_w, NULL, NULL, NULL, FALSE, 0, two + 4090, NULL, &siw, &pi) &&
              GetLastError() == ERROR_NOACCESS, "CreateProcessW(unterm ansi env) gle=%lu", (unsigned long)GetLastError());
        /* Unicode unterminated */
        WCHAR *uw = (WCHAR *)(two + 4096 - 6);
        uw[0] = L'A'; uw[1] = L'='; uw[2] = L'1';
        SetLastError(0);
        CHECK(!CreateProcessW(self_w, NULL, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT, uw, NULL, &siw, &pi) &&
              GetLastError() == ERROR_NOACCESS, "CreateProcessW(unterm u16 env) gle=%lu", (unsigned long)GetLastError());
        VirtualFree(two, 0, MEM_RELEASE);
    }

    SetLastError(0);
    CHECK(!CreateProcessA((LPCSTR)na_page, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &sia, &pi) &&
          GetLastError() == ERROR_NOACCESS, "CreateProcessA(bad app) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!CreateProcessA(NULL, (LPSTR)na_page, NULL, NULL, FALSE, 0, NULL, NULL, &sia, &pi) &&
          GetLastError() == ERROR_NOACCESS, "CreateProcessA(bad cmd) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!CreateProcessA(self_a, NULL, NULL, NULL, FALSE, 0, NULL, (LPCSTR)na_page, &sia, &pi) &&
          GetLastError() == ERROR_NOACCESS, "CreateProcessA(bad dir) gle=%lu", (unsigned long)GetLastError());

    /* Valid Unicode & ANSI explicit env spawn */
    WCHAR cmd_w[MAX_PATH + 32];
    _snwprintf(cmd_w, MAX_PATH + 32, L"\"%s\" --child-env", self_w);
    WCHAR uenv[] = L"H78_ENV=UNI_OK\0";
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(self_w, cmd_w, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT, uenv, NULL, &siw, &pi);
    CHECK(ok, "CreateProcessW valid u16 env gle=%lu", (unsigned long)GetLastError());
    if (ok) {
        DWORD ec = 99;
        WaitForSingleObject(pi.hProcess, 10000);
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 42, "child u16 env exit=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    char cmd_a[MAX_PATH + 32];
    snprintf(cmd_a, sizeof cmd_a, "\"%s\" --child-env", self_a);
    char aenv[] = "H78_ENV=ANSI_OK\0";
    memset(&pi, 0, sizeof pi);
    ok = CreateProcessA(self_a, cmd_a, NULL, NULL, FALSE, 0, aenv, NULL, &sia, &pi);
    CHECK(ok, "CreateProcessA valid ansi env gle=%lu", (unsigned long)GetLastError());
    if (ok) {
        DWORD ec = 99;
        WaitForSingleObject(pi.hProcess, 10000);
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 43, "child ansi env exit=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

static void test_h78_av_05_07_credman(void *ro_page, void *na_page)
{
    SetLastError(0);
    CHECK(!CredWriteW((PCREDENTIALW)na_page, 0) && GetLastError() == ERROR_NOACCESS,
          "CredWriteW(na_page) gle=%lu", (unsigned long)GetLastError());

    CREDENTIALW cw;
    memset(&cw, 0, sizeof cw);
    cw.Type = CRED_TYPE_GENERIC;
    cw.TargetName = (LPWSTR)na_page;
    cw.Persist = CRED_PERSIST_SESSION;
    SetLastError(0);
    CHECK(!CredWriteW(&cw, 0) && GetLastError() == ERROR_NOACCESS,
          "CredWriteW(bad TargetName) gle=%lu", (unsigned long)GetLastError());

    WCHAR tgt[64];
    _snwprintf(tgt, 64, L"h78_cred_%lu", (unsigned long)GetCurrentProcessId());
    CREDENTIAL_ATTRIBUTEW bad_attr = { (LPWSTR)na_page, 0, 4, (LPBYTE)"abcd" };
    cw.TargetName = tgt;
    cw.AttributeCount = 1;
    cw.Attributes = &bad_attr;
    SetLastError(0);
    CHECK(!CredWriteW(&cw, 0) && GetLastError() == ERROR_NOACCESS,
          "CredWriteW(bad attr Keyword) gle=%lu", (unsigned long)GetLastError());

    CREDENTIAL_ATTRIBUTEW bad_val = { (LPWSTR)L"k", 0, 4, (LPBYTE)na_page };
    cw.Attributes = &bad_val;
    SetLastError(0);
    CHECK(!CredWriteW(&cw, 0) && GetLastError() == ERROR_NOACCESS,
          "CredWriteW(bad attr Value) gle=%lu", (unsigned long)GetLastError());

    CREDENTIAL_ATTRIBUTEW good_attr = { (LPWSTR)L"attr_k", 0, 4, (LPBYTE)"val1" };
    cw.Attributes = &good_attr;
    cw.CredentialBlobSize = 6;
    cw.CredentialBlob = (LPBYTE)"secret";
    CHECK(CredWriteW(&cw, 0), "CredWriteW valid gle=%lu", (unsigned long)GetLastError());
    PCREDENTIALW out = NULL;
    CHECK(CredReadW(tgt, CRED_TYPE_GENERIC, 0, &out) && out && out->AttributeCount == 1 &&
          out->Attributes[0].ValueSize == 4 && memcmp(out->Attributes[0].Value, "val1", 4) == 0,
          "CredReadW attr round-trip");
    if (out) CredFree(out);
    CredDeleteW(tgt, CRED_TYPE_GENERIC, 0);

    typedef BOOL (WINAPI *pGst_t)(DWORD, DWORD *);
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    pGst_t pGst = adv ? (pGst_t)(void *)GetProcAddress(adv, "CredGetSessionTypes") : NULL;
    if (pGst) {
        SetLastError(0);
        CHECK(!pGst(7, (DWORD *)ro_page) && GetLastError() == ERROR_NOACCESS,
              "CredGetSessionTypes(ro_page) gle=%lu", (unsigned long)GetLastError());
        DWORD st[7] = { 0 };
        CHECK(pGst(7, st) && st[1] != 0, "CredGetSessionTypes valid");
    }
}

static int CALLBACK defer_cond(LPWSABUF a, LPWSABUF b, LPQOS c, LPQOS d, LPWSABUF e, LPWSABUF f, GROUP *g, DWORD_PTR ctx)
{
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g;
    int *rem = (int *)ctx;
    if (*rem > 0) { (*rem)--; return CF_DEFER; }
    return CF_ACCEPT;
}

static void test_h78_av_06_07_prf05_ws2(void *ro_page)
{
    CHECK(WSAStartup(MAKEWORD(2, 2), (WSADATA *)ro_page) == WSAEFAULT, "WSAStartup(ro_page) -> WSAEFAULT");

    WSADATA wsa;
    memset(&wsa, 0x5A, sizeof wsa);
    char *sentinel_vendor = (char *)(uintptr_t)0x12345678u;
    wsa.lpVendorInfo = sentinel_vendor;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup valid");
    CHECK(wsa.wVersion == MAKEWORD(2, 2) && wsa.lpVendorInfo == sentinel_vendor &&
          strcmp(wsa.szDescription, "WinSock 2.0") == 0 && (unsigned char)wsa.szDescription[200] == 0x5Au,
          "WSAStartup preserves lpVendorInfo and szDescription tail");

    /* H78-AV-06: WSAAccept CF_DEFER with 3 concurrent connections (exercises g_deferred_q piecewise_construct) */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "socket TCP listen");
    if (ls != INVALID_SOCKET) {
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof sin);
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = 0;
        int slen = sizeof sin;
        CHECK(bind(ls, (struct sockaddr *)&sin, sizeof sin) == 0, "bind TCP");
        CHECK(getsockname(ls, (struct sockaddr *)&sin, &slen) == 0, "getsockname TCP");
        CHECK(listen(ls, 8) == 0, "listen TCP");

        SOCKET cs[3];
        for (int i = 0; i < 3; i++) {
            cs[i] = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            CHECK(cs[i] != INVALID_SOCKET && connect(cs[i], (struct sockaddr *)&sin, sizeof sin) == 0,
                  "connect %d", i);
        }
        int defer_n = 3;
        for (int i = 0; i < 3; i++) {
            SOCKET a = WSAAccept(ls, NULL, NULL, defer_cond, (DWORD_PTR)&defer_n);
            CHECK(a == INVALID_SOCKET && WSAGetLastError() == WSATRY_AGAIN,
                  "WSAAccept CF_DEFER %d err=%d", i, WSAGetLastError());
        }
        for (int i = 0; i < 3; i++) {
            SOCKET a = WSAAccept(ls, NULL, NULL, defer_cond, (DWORD_PTR)&defer_n);
            CHECK(a != INVALID_SOCKET, "WSAAccept accept deferred %d err=%d", i, WSAGetLastError());
            if (a != INVALID_SOCKET) closesocket(a);
        }
        for (int i = 0; i < 3; i++) if (cs[i] != INVALID_SOCKET) closesocket(cs[i]);
        closesocket(ls);
    }

    /* H78-PRF-05: AF_UNIX bind/getsockname/close (un_fd_names / un_host_names) */
    SOCKET us = socket(AF_UNIX, SOCK_STREAM, 0);
    if (us != INVALID_SOCKET) {
        struct { ADDRESS_FAMILY sun_family; char sun_path[108]; } sa, got;
        memset(&sa, 0, sizeof sa);
        sa.sun_family = AF_UNIX;
        char tmp[MAX_PATH];
        GetTempPathA(sizeof tmp, tmp);
        snprintf(sa.sun_path, sizeof sa.sun_path, "%sh78_un_%lu.sock", tmp, (unsigned long)GetCurrentProcessId());
        DeleteFileA(sa.sun_path);
        if (bind(us, (struct sockaddr *)&sa, sizeof sa) == 0) {
            int gl = sizeof got;
            memset(&got, 0, sizeof got);
            CHECK(getsockname(us, (struct sockaddr *)&got, &gl) == 0 && got.sun_family == AF_UNIX,
                  "AF_UNIX getsockname");
        }
        closesocket(us);
        DeleteFileA(sa.sun_path);
    }

    WSACleanup();
}

static void test_h78_av_07_prf04_tz_and_file(void *ro_page, void *na_page)
{
    SetLastError(0);
    CHECK(GetTimeZoneInformation((TIME_ZONE_INFORMATION *)ro_page) == TIME_ZONE_ID_INVALID &&
          GetLastError() == ERROR_NOACCESS, "GetTimeZoneInformation(ro) gle=%lu", (unsigned long)GetLastError());
    TIME_ZONE_INFORMATION tzi;
    SetLastError(0);
    CHECK(!GetTimeZoneInformationForYear(2024, (DYNAMIC_TIME_ZONE_INFORMATION *)na_page, &tzi) &&
          GetLastError() == ERROR_NOACCESS, "GetTimeZoneInformationForYear(na dtz) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!GetTimeZoneInformationForYear(2024, NULL, (TIME_ZONE_INFORMATION *)ro_page) &&
          GetLastError() == ERROR_NOACCESS, "GetTimeZoneInformationForYear(ro out) gle=%lu", (unsigned long)GetLastError());
    CHECK(GetTimeZoneInformationForYear(2024, NULL, &tzi), "GetTimeZoneInformationForYear valid");

    typedef DWORD (WINAPI *pEff_t)(const DYNAMIC_TIME_ZONE_INFORMATION *, DWORD *, DWORD *);
    pEff_t pEff = (pEff_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetDynamicTimeZoneInformationEffectiveYears");
    if (pEff) {
        DWORD f = 0, l = 0;
        CHECK(pEff((const DYNAMIC_TIME_ZONE_INFORMATION *)na_page, &f, &l) == ERROR_NOACCESS,
              "GetDynamicTimeZoneInformationEffectiveYears(na)");
        DYNAMIC_TIME_ZONE_INFORMATION dtz;
        memset(&dtz, 0, sizeof dtz);
        CHECK(pEff(&dtz, (DWORD *)ro_page, &l) == ERROR_NOACCESS,
              "GetDynamicTimeZoneInformationEffectiveYears(ro first)");
    }

    /* File pointer & size */
    char tmp[MAX_PATH], fp[MAX_PATH];
    GetTempPathA(sizeof tmp, tmp);
    snprintf(fp, sizeof fp, "%sh78_file_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(fp, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA h78_file");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        CHECK(WriteFile(hf, "0123456789ABCDEF", 16, &wr, NULL) && wr == 16, "WriteFile 16");
        LARGE_INTEGER zero = {{ 0, 0 }}, pos = {{ 0, 0 }}, ten = {{ 10, 0 }}, sz = {{ 0, 0 }};
        CHECK(SetFilePointerEx(hf, zero, &pos, FILE_BEGIN) && pos.QuadPart == 0, "SetFilePointerEx 0");
        SetLastError(0);
        CHECK(!SetFilePointerEx(hf, ten, (LARGE_INTEGER *)ro_page, FILE_BEGIN) && GetLastError() == ERROR_NOACCESS,
              "SetFilePointerEx(ro newpos) gle=%lu", (unsigned long)GetLastError());
        /* Pointer must NOT have moved on ro_page error */
        CHECK(SetFilePointerEx(hf, zero, &pos, FILE_CURRENT) && pos.QuadPart == 0,
              "SetFilePointerEx did not move on bad newpos: pos=%lld", (long long)pos.QuadPart);
        CHECK(SetFilePointer(hf, 5, NULL, FILE_BEGIN) == 5, "SetFilePointer(5, NULL) trusted stack &np");
        SetLastError(0);
        CHECK(SetFilePointer(hf, 0, (LONG *)ro_page, FILE_CURRENT) == INVALID_SET_FILE_POINTER &&
              GetLastError() == ERROR_NOACCESS, "SetFilePointer(ro hi) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!GetFileSizeEx(hf, (LARGE_INTEGER *)ro_page) && GetLastError() == ERROR_NOACCESS,
              "GetFileSizeEx(ro) gle=%lu", (unsigned long)GetLastError());
        CHECK(GetFileSizeEx(hf, &sz) && sz.QuadPart == 16, "GetFileSizeEx valid sz=%lld", (long long)sz.QuadPart);
        SetLastError(0);
        CHECK(GetFileSize(hf, (DWORD *)ro_page) == INVALID_FILE_SIZE && GetLastError() == ERROR_NOACCESS,
              "GetFileSize(ro hi) gle=%lu", (unsigned long)GetLastError());
        DWORD hi = 99;
        CHECK(GetFileSize(hf, &hi) == 16 && hi == 0, "GetFileSize valid");
        CloseHandle(hf);
    }
    DeleteFileA(fp);
}

static int CALLBACK dpa_cmp(void *a, void *b, LPARAM lp)
{
    (void)lp;
    uintptr_t ua = (uintptr_t)a, ub = (uintptr_t)b;
    return ua < ub ? -1 : ua > ub ? 1 : 0;
}

static void test_h78_av_08_dpa(void *na_page)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    typedef HDPA (WINAPI *pCreate_t)(int);
    typedef BOOL (WINAPI *pDestroy_t)(HDPA);
    typedef int (WINAPI *pInsert_t)(HDPA, int, void *);
    typedef void *(WINAPI *pGet_t)(HDPA, INT_PTR);
    typedef BOOL (WINAPI *pSort_t)(HDPA, PFNDPACOMPARE, LPARAM);
    pCreate_t pCreate = cc ? (pCreate_t)(void *)GetProcAddress(cc, "DPA_Create") : NULL;
    pDestroy_t pDestroy = cc ? (pDestroy_t)(void *)GetProcAddress(cc, "DPA_Destroy") : NULL;
    pInsert_t pInsert = cc ? (pInsert_t)(void *)GetProcAddress(cc, "DPA_InsertPtr") : NULL;
    pGet_t pGet = cc ? (pGet_t)(void *)GetProcAddress(cc, "DPA_GetPtr") : NULL;
    pSort_t pSort = cc ? (pSort_t)(void *)GetProcAddress(cc, "DPA_Sort") : NULL;
    CHECK(pCreate && pDestroy && pInsert && pGet && pSort, "resolve DPA exports");
    if (!pCreate || !pDestroy || !pInsert || !pGet || !pSort) return;

    /* Probe-before-alloc: huge count with unmapped ptrs must fail cleanly without OOM/crash */
    struct { int count; void **ptrs; HANDLE heap; int alloc, grow; } fake = { 10000000, (void **)na_page, NULL, 10000000, 8 };
    CHECK(!pSort((HDPA)&fake, dpa_cmp, 0), "DPA_Sort(unmapped ptrs, 10M) -> FALSE");

    HDPA d = pCreate(4);
    CHECK(d != NULL, "DPA_Create");
    if (d) {
        pInsert(d, 0x7fffffff, (void *)(uintptr_t)30);
        pInsert(d, 0x7fffffff, (void *)(uintptr_t)10);
        pInsert(d, 0x7fffffff, (void *)(uintptr_t)20);
        CHECK(pSort(d, dpa_cmp, 0), "DPA_Sort valid");
        CHECK(pGet(d, 0) == (void *)(uintptr_t)10 &&
              pGet(d, 1) == (void *)(uintptr_t)20 &&
              pGet(d, 2) == (void *)(uintptr_t)30, "DPA_Sort order");
        pDestroy(d);
    }
}

static void test_h78_p3_01_phcm(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef char (WINAPI *pSet_t)(char);
    pSet_t pSet = (pSet_t)(void *)GetProcAddress(nt, "RtlSetProcessPlaceholderCompatibilityMode");
    CHECK(pSet != NULL, "resolve RtlSetProcessPlaceholderCompatibilityMode");
    if (!pSet) return;
    CHECK(pSet(3) == (char)-1, "PHCM invalid 3 -> -1");
    char orig = pSet(2);
    CHECK(pSet(1) == 2, "PHCM set 1 prev==2");
    CHECK(pSet(orig) == 1, "PHCM restore prev==1");
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-env") == 0) {
        char buf[64] = { 0 };
        DWORD n = GetEnvironmentVariableA("H78_ENV", buf, sizeof buf);
        if (n && strcmp(buf, "UNI_OK") == 0) return 42;
        if (n && strcmp(buf, "ANSI_OK") == 0) return 43;
        return 1;
    }

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc ro/na pages");
    if (!ro_page || !na_page) return 1;

    test_h78_av_01_find_files(ro_page, na_page);
    test_h78_av_02_named_objects();
    test_h78_av_03_spawn(na_page);
    test_h78_av_05_07_credman(ro_page, na_page);
    test_h78_av_06_07_prf05_ws2(ro_page);
    test_h78_av_07_prf04_tz_and_file(ro_page, na_page);
    test_h78_av_08_dpa(na_page);
    test_h78_p3_01_phcm();

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H78_P0_AV1_1440 FAILED (%d checks)\n", g_fail);
        return 1;
    }
    printf("TEST_H78_P0_AV1_1440 OK\n");
    return 0;
}
