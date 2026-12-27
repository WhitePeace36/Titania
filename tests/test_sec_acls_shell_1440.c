/*
 * Regression tests for B32A-SECURITY-ACLS-TOKENS + H7:
 *  - SY-OWNER-1: owner_allowed checks token_user_sid(t) so impersonating SYSTEM/LocalService
 *    can create/access objects with owner SYSTEM/LocalService (not 1307 ERROR_INVALID_OWNER)
 *  - SW-10: GetNamedSecurityInfo/SetNamedSecurityInfo(A/W) preserve SE_REGISTRY_WOW64_32KEY(12)
 *    and SE_REGISTRY_WOW64_64KEY(13) registry views
 *  - LI-5: NetUserEnum / NetShareEnum / NetGroupEnum / NetLocalGroupEnum / NetScheduleJobEnum
 *    key-based resume handles survive deletions between pages without skipping/duplicating entries
 *  - ANSI1-2: LsaGetUserName, MSChapSrvChangePassword(2), SamEnumerateUsersInDomain decode
 *    UTF-8 usernames (e.g. "José") via UTF-8->UTF-16 rather than byte-by-byte widening
 *  - UNF-7 (netapi32): NetRemoteTOD and NetpLocalTimeZoneOffset obey SetTimeZoneInformation
 *    and avoid 32-bit time_t truncation
 *  - H7S-7 (shell32_fs + ntdll_sysadmin): SheGetCurDrive on CWD > 260 chars and
 *    NtSaveMergedKeys when %TEMP% > 260 chars
 *  - H7P-13 (shell32_pidl): SHCreateShellItemArray and CIDLData_CreateFromIDArray cap cidl
 *    at (1<<20) and return E_OUTOFMEMORY cleanly
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <lm.h>
#include <lmat.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} LSA_USTR;

/* ---- 1. SY-OWNER-1 ---- */
static void test_sy_owner_1(void)
{
    PSECURITY_DESCRIPTOR sd_sys = NULL, sd_file = NULL, sd_ls = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:SYG:SYD:(A;;GA;;;SY)", SDDL_REVISION_1, &sd_sys, NULL),
        "SDDL O:SY failed (%lu)", GetLastError());
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:SYG:SYD:(A;;FA;;;SY)", SDDL_REVISION_1, &sd_file, NULL),
        "SDDL file O:SY failed (%lu)", GetLastError());
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:LSG:LSD:(A;;GA;;;LS)", SDDL_REVISION_1, &sd_ls, NULL),
        "SDDL O:LS failed (%lu)", GetLastError());
    if (!sd_sys || !sd_file || !sd_ls) return;

    SECURITY_ATTRIBUTES sa_sys = { sizeof(sa_sys), sd_sys, FALSE };
    SECURITY_ATTRIBUTES sa_file = { sizeof(sa_file), sd_file, FALSE };
    SECURITY_ATTRIBUTES sa_ls = { sizeof(sa_ls), sd_ls, FALSE };

    /* Interactive user (without SeRestorePrivilege) must fail with ERROR_INVALID_OWNER (1307) */
    WCHAR ev_name[128], sec_name[128], ls_name[128], fpath[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    wsprintfW(ev_name, L"Local\\titania_sy_owner_ev_%lu", pid);
    wsprintfW(sec_name, L"Local\\titania_sy_owner_sec_%lu", pid);
    wsprintfW(ls_name, L"Local\\titania_sy_owner_ls_%lu", pid);

    SetLastError(0);
    HANDLE h_denied = CreateEventW(&sa_sys, TRUE, FALSE, ev_name);
    DWORD e_denied = GetLastError();
    CHECK(h_denied == NULL && e_denied == ERROR_INVALID_OWNER,
          "non-SYSTEM CreateEventW(O:SY) got h=%p err=%lu (want NULL/1307)", h_denied, e_denied);
    if (h_denied) CloseHandle(h_denied);

    /* Impersonate SYSTEM -> creating event, section, and file with O:SY and accessing them succeeds */
    HANDLE tok = NULL;
    CHECK(LogonUserW(L"System", L"NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE,
                     LOGON32_PROVIDER_DEFAULT, &tok) && tok != NULL,
          "LogonUserW(System) failed (%lu)", GetLastError());
    if (tok) {
        CHECK(ImpersonateLoggedOnUser(tok), "ImpersonateLoggedOnUser(System) failed (%lu)", GetLastError());

        HANDLE hev = CreateEventW(&sa_sys, TRUE, FALSE, ev_name);
        CHECK(hev != NULL, "SYSTEM CreateEventW(O:SY) failed (%lu)", GetLastError());
        if (hev) {
            HANDLE hev2 = OpenEventW(EVENT_ALL_ACCESS, FALSE, ev_name);
            CHECK(hev2 != NULL, "SYSTEM OpenEventW(O:SY) failed (%lu)", GetLastError());
            if (hev2) CloseHandle(hev2);
            CloseHandle(hev);
        }

        HANDLE hsec = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa_sys, PAGE_READWRITE, 0, 4096, sec_name);
        CHECK(hsec != NULL, "SYSTEM CreateFileMappingW(O:SY) failed (%lu)", GetLastError());
        if (hsec) {
            HANDLE hsec2 = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, sec_name);
            CHECK(hsec2 != NULL, "SYSTEM OpenFileMappingW(O:SY) failed (%lu)", GetLastError());
            if (hsec2) CloseHandle(hsec2);
            CloseHandle(hsec);
        }

        WCHAR tdir[MAX_PATH];
        GetTempPathW(MAX_PATH, tdir);
        wsprintfW(fpath, L"%stitania_sy_owner_%lu.tmp", tdir, pid);
        DeleteFileW(fpath);
        HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, &sa_file, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != NULL && hf != INVALID_HANDLE_VALUE, "SYSTEM CreateFileW(O:SY) failed (%lu)", GetLastError());
        if (hf && hf != INVALID_HANDLE_VALUE) {
            CloseHandle(hf);
            HANDLE hf2 = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                                     FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf2 != NULL && hf2 != INVALID_HANDLE_VALUE, "SYSTEM reopen file(O:SY) failed (%lu)", GetLastError());
            if (hf2 && hf2 != INVALID_HANDLE_VALUE) CloseHandle(hf2);
            DeleteFileW(fpath);
        }

        CHECK(RevertToSelf(), "RevertToSelf failed (%lu)", GetLastError());
        CloseHandle(tok);
    }

    /* Impersonate LocalService -> creating event with O:LS succeeds */
    HANDLE ltok = NULL;
    CHECK(LogonUserW(L"LocalService", L"NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE,
                     LOGON32_PROVIDER_DEFAULT, &ltok) && ltok != NULL,
          "LogonUserW(LocalService) failed (%lu)", GetLastError());
    if (ltok) {
        CHECK(ImpersonateLoggedOnUser(ltok), "ImpersonateLoggedOnUser(LS) failed (%lu)", GetLastError());
        HANDLE hls = CreateEventW(&sa_ls, TRUE, FALSE, ls_name);
        CHECK(hls != NULL, "LocalService CreateEventW(O:LS) failed (%lu)", GetLastError());
        if (hls) CloseHandle(hls);
        RevertToSelf();
        CloseHandle(ltok);
    }

    LocalFree(sd_sys);
    LocalFree(sd_file);
    LocalFree(sd_ls);
}

/* ---- 2. SW-10 ---- */
static DWORD dacl_ace_count(PACL dacl)
{
    ACL_SIZE_INFORMATION info;
    if (!dacl || !GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation))
        return 0xFFFFFFFFu;
    return info.AceCount;
}

static void test_sw_10(void)
{
    const SE_OBJECT_TYPE se_reg_64 = (SE_OBJECT_TYPE)13; /* SE_REGISTRY_WOW64_64KEY */
    WCHAR sub[128], named_w[160];
    char named_a[160];
    DWORD pid = GetCurrentProcessId();
    wsprintfW(sub, L"Software\\TitaniaSw10_%lu", pid);
    wsprintfW(named_w, L"MACHINE\\Software\\TitaniaSw10_%lu", pid);
    wsprintfA(named_a, "MACHINE\\Software\\TitaniaSw10_%lu", pid);

    HKEY k64 = NULL, k32 = NULL;
    LONG r64 = RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, NULL, 0,
                               KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &k64, NULL);
    LONG r32 = RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, NULL, 0,
                               KEY_ALL_ACCESS | KEY_WOW64_32KEY, NULL, &k32, NULL);
    CHECK(r64 == ERROR_SUCCESS && k64 != NULL, "RegCreateKeyExW 64KEY failed (%ld)", r64);
    CHECK(r32 == ERROR_SUCCESS && k32 != NULL, "RegCreateKeyExW 32KEY failed (%ld)", r32);
    if (!k64 || !k32) {
        if (k64) RegCloseKey(k64);
        if (k32) RegCloseKey(k32);
        return;
    }

    PSECURITY_DESCRIPTOR sd64 = NULL, sd32 = NULL;
    BOOL present = FALSE, deflt = FALSE;
    PACL dacl64 = NULL, dacl32 = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:P(A;;KA;;;SY)(A;;KA;;;BA)", SDDL_REVISION_1, &sd64, NULL) &&
        GetSecurityDescriptorDacl(sd64, &present, &dacl64, &deflt) && dacl64,
        "SDDL dacl64 failed");
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;WD)", SDDL_REVISION_1, &sd32, NULL) &&
        GetSecurityDescriptorDacl(sd32, &present, &dacl32, &deflt) && dacl32,
        "SDDL dacl32 failed");

    if (dacl64 && dacl32) {
        DWORD sr64 = SetNamedSecurityInfoW(named_w, se_reg_64,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            NULL, NULL, dacl64, NULL);
        CHECK(sr64 == ERROR_SUCCESS, "SetNamedSecurityInfoW(64KEY) got %lu", sr64);

        DWORD sr32 = SetNamedSecurityInfoW(named_w, SE_REGISTRY_WOW64_32KEY,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            NULL, NULL, dacl32, NULL);
        CHECK(sr32 == ERROR_SUCCESS, "SetNamedSecurityInfoW(32KEY) got %lu", sr32);

        /* Verify via GetNamedSecurityInfoW on both views */
        PACL g64 = NULL, g32 = NULL;
        PSECURITY_DESCRIPTOR gs64 = NULL, gs32 = NULL;
        DWORD gr64 = GetNamedSecurityInfoW(named_w, se_reg_64,
            DACL_SECURITY_INFORMATION, NULL, NULL, &g64, NULL, &gs64);
        DWORD gr32 = GetNamedSecurityInfoW(named_w, SE_REGISTRY_WOW64_32KEY,
            DACL_SECURITY_INFORMATION, NULL, NULL, &g32, NULL, &gs32);
        CHECK(gr64 == ERROR_SUCCESS && dacl_ace_count(g64) == 2,
              "GetNamedSecurityInfoW(64KEY) r=%lu aces=%lu (want 0/2)", gr64, dacl_ace_count(g64));
        CHECK(gr32 == ERROR_SUCCESS && dacl_ace_count(g32) == 3,
              "GetNamedSecurityInfoW(32KEY) r=%lu aces=%lu (want 0/3)", gr32, dacl_ace_count(g32));
        if (gs64) LocalFree(gs64);
        if (gs32) LocalFree(gs32);

        /* Cross-check directly on the explicit KEY_WOW64_64KEY / KEY_WOW64_32KEY handles */
        PACL h64 = NULL, h32 = NULL;
        PSECURITY_DESCRIPTOR hs64 = NULL, hs32 = NULL;
        DWORD hr64 = GetSecurityInfo(k64, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION, NULL, NULL, &h64, NULL, &hs64);
        DWORD hr32 = GetSecurityInfo(k32, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION, NULL, NULL, &h32, NULL, &hs32);
        CHECK(hr64 == ERROR_SUCCESS && dacl_ace_count(h64) == 2,
              "direct k64 GetSecurityInfo r=%lu aces=%lu (want 0/2)", hr64, dacl_ace_count(h64));
        CHECK(hr32 == ERROR_SUCCESS && dacl_ace_count(h32) == 3,
              "direct k32 GetSecurityInfo r=%lu aces=%lu (want 0/3)", hr32, dacl_ace_count(h32));
        if (hs64) LocalFree(hs64);
        if (hs32) LocalFree(hs32);

        /* Verify A entry points too + out-of-range type (14) rejected */
        PACL ga64 = NULL, ga32 = NULL;
        PSECURITY_DESCRIPTOR gsa64 = NULL, gsa32 = NULL;
        CHECK(GetNamedSecurityInfoA(named_a, se_reg_64,
              DACL_SECURITY_INFORMATION, NULL, NULL, &ga64, NULL, &gsa64) == ERROR_SUCCESS &&
              dacl_ace_count(ga64) == 2,
              "GetNamedSecurityInfoA(64KEY) failed (aces=%lu)", dacl_ace_count(ga64));
        CHECK(GetNamedSecurityInfoA(named_a, SE_REGISTRY_WOW64_32KEY,
              DACL_SECURITY_INFORMATION, NULL, NULL, &ga32, NULL, &gsa32) == ERROR_SUCCESS &&
              dacl_ace_count(ga32) == 3,
              "GetNamedSecurityInfoA(32KEY) failed (aces=%lu)", dacl_ace_count(ga32));
        if (gsa64) LocalFree(gsa64);
        if (gsa32) LocalFree(gsa32);

        CHECK(SetNamedSecurityInfoA(named_a, se_reg_64,
              DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
              NULL, NULL, dacl64, NULL) == ERROR_SUCCESS,
              "SetNamedSecurityInfoA(64KEY) failed");
        CHECK(GetNamedSecurityInfoW(named_w, (SE_OBJECT_TYPE)14,
              DACL_SECURITY_INFORMATION, NULL, NULL, &g64, NULL, &gs64) == ERROR_INVALID_PARAMETER,
              "type 14 should return ERROR_INVALID_PARAMETER");
        CHECK(SetNamedSecurityInfoW(named_w, (SE_OBJECT_TYPE)14,
              DACL_SECURITY_INFORMATION, NULL, NULL, dacl64, NULL) == ERROR_INVALID_PARAMETER,
              "SetNamed type 14 should return ERROR_INVALID_PARAMETER");
    }

    if (sd64) LocalFree(sd64);
    if (sd32) LocalFree(sd32);
    RegCloseKey(k64);
    RegCloseKey(k32);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, sub, KEY_WOW64_64KEY, 0);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, sub, KEY_WOW64_32KEY, 0);
}

/* ---- 3. LI-5 (netapi32 paginated resume across mutations) ---- */
static void test_li_5(void)
{
    DWORD pid = GetCurrentProcessId();

    /* 3a. NetUserEnum: add 5 users, paginate 1-by-1, delete first returned user after page 1 */
    {
        WCHAR names[5][32];
        int seen[5] = { 0 };
        for (int i = 0; i < 5; i++) {
            wsprintfW(names[i], L"li5u_%lu_%d", pid, i);
            USER_INFO_1 ui;
            memset(&ui, 0, sizeof(ui));
            ui.usri1_name = names[i];
            ui.usri1_password = L"Pass1234!";
            ui.usri1_priv = USER_PRIV_USER;
            ui.usri1_flags = UF_SCRIPT | UF_NORMAL_ACCOUNT;
            DWORD parm = 0;
            CHECK(NetUserAdd(NULL, 1, (LPBYTE)&ui, &parm) == NERR_Success, "NetUserAdd %d", i);
        }

        DWORD rh = 0, er = 0, tot = 0;
        int deleted_idx = -1, iters = 0;
        for (;;) {
            LPBYTE buf = NULL;
            DWORD r = NetUserEnum(NULL, 0, FILTER_NORMAL_ACCOUNT, &buf,
                                  (DWORD)(sizeof(USER_INFO_0) + 40), &er, &tot, &rh);
            CHECK(r == NERR_Success || r == ERROR_MORE_DATA, "NetUserEnum r=%lu", r);
            if (buf) {
                USER_INFO_0 *arr = (USER_INFO_0 *)buf;
                for (DWORD j = 0; j < er; j++) {
                    for (int i = 0; i < 5; i++) {
                        if (lstrcmpiW(arr[j].usri0_name, names[i]) == 0) seen[i]++;
                    }
                }
                if (deleted_idx < 0 && r == ERROR_MORE_DATA) {
                    /* Delete the first of our test users that has already been seen, or names[0] if it's earlier */
                    for (int i = 0; i < 5; i++) {
                        if (seen[i]) {
                            CHECK(NetUserDel(NULL, names[i]) == NERR_Success, "NetUserDel mid-enum");
                            deleted_idx = i;
                            break;
                        }
                    }
                    /* If page 1 returned a built-in user before our li5u_* users, delete names[0] only once seen */
                }
                NetApiBufferFree(buf);
            }
            if (++iters > 64 || r != ERROR_MORE_DATA) break;
        }
        CHECK(deleted_idx >= 0, "NetUserEnum never triggered mid-enum delete");
        for (int i = 0; i < 5; i++) {
            CHECK(seen[i] == 1, "NetUserEnum user %d seen=%d (want 1, deleted=%d)", i, seen[i], deleted_idx);
            if (i != deleted_idx) NetUserDel(NULL, names[i]);
        }
    }

    /* 3b. NetShareEnum: add 5 shares, paginate, delete first seen share mid-enum */
    {
        WCHAR names[5][32];
        int seen[5] = { 0 };
        for (int i = 0; i < 5; i++) {
            wsprintfW(names[i], L"li5s_%lu_%d", pid, i);
            SHARE_INFO_2 si;
            memset(&si, 0, sizeof(si));
            si.shi2_netname = names[i];
            si.shi2_type = STYPE_DISKTREE;
            si.shi2_max_uses = SHI_USES_UNLIMITED;
            si.shi2_path = L"C:\\Windows\\Temp";
            DWORD parm = 0;
            CHECK(NetShareAdd(NULL, 2, (LPBYTE)&si, &parm) == NERR_Success, "NetShareAdd %d", i);
        }

        DWORD rh = 0, er = 0, tot = 0;
        int deleted_idx = -1, iters = 0;
        for (;;) {
            LPBYTE buf = NULL;
            DWORD r = NetShareEnum(NULL, 0, &buf, (DWORD)(sizeof(SHARE_INFO_0) + 32), &er, &tot, &rh);
            CHECK(r == NERR_Success || r == ERROR_MORE_DATA, "NetShareEnum r=%lu", r);
            if (buf) {
                SHARE_INFO_0 *arr = (SHARE_INFO_0 *)buf;
                for (DWORD j = 0; j < er; j++) {
                    for (int i = 0; i < 5; i++) {
                        if (lstrcmpiW(arr[j].shi0_netname, names[i]) == 0) seen[i]++;
                    }
                }
                if (deleted_idx < 0 && r == ERROR_MORE_DATA) {
                    for (int i = 0; i < 5; i++) {
                        if (seen[i]) {
                            CHECK(NetShareDel(NULL, names[i], 0) == NERR_Success, "NetShareDel mid-enum");
                            deleted_idx = i;
                            break;
                        }
                    }
                }
                NetApiBufferFree(buf);
            }
            if (++iters > 64 || r != ERROR_MORE_DATA) break;
        }
        CHECK(deleted_idx >= 0, "NetShareEnum never triggered mid-enum delete");
        for (int i = 0; i < 5; i++) {
            CHECK(seen[i] == 1, "NetShareEnum share %d seen=%d (want 1)", i, seen[i]);
            if (i != deleted_idx) NetShareDel(NULL, names[i], 0);
        }
    }

    /* 3c. NetLocalGroupEnum: add 5 local groups, paginate, delete first seen mid-enum */
    {
        WCHAR names[5][32];
        int seen[5] = { 0 };
        for (int i = 0; i < 5; i++) {
            wsprintfW(names[i], L"li5lg_%lu_%d", pid, i);
            LOCALGROUP_INFO_0 lgi = { names[i] };
            DWORD parm = 0;
            CHECK(NetLocalGroupAdd(NULL, 0, (LPBYTE)&lgi, &parm) == NERR_Success, "NetLocalGroupAdd %d", i);
        }

        DWORD_PTR rh = 0;
        DWORD er = 0, tot = 0;
        int deleted_idx = -1, iters = 0;
        for (;;) {
            LPBYTE buf = NULL;
            DWORD r = NetLocalGroupEnum(NULL, 0, &buf, (DWORD)(sizeof(LOCALGROUP_INFO_0) + 40), &er, &tot, &rh);
            CHECK(r == NERR_Success || r == ERROR_MORE_DATA, "NetLocalGroupEnum r=%lu", r);
            if (buf) {
                LOCALGROUP_INFO_0 *arr = (LOCALGROUP_INFO_0 *)buf;
                for (DWORD j = 0; j < er; j++) {
                    for (int i = 0; i < 5; i++) {
                        if (lstrcmpiW(arr[j].lgrpi0_name, names[i]) == 0) seen[i]++;
                    }
                }
                if (deleted_idx < 0 && r == ERROR_MORE_DATA) {
                    for (int i = 0; i < 5; i++) {
                        if (seen[i]) {
                            CHECK(NetLocalGroupDel(NULL, names[i]) == NERR_Success, "NetLocalGroupDel mid-enum");
                            deleted_idx = i;
                            break;
                        }
                    }
                }
                NetApiBufferFree(buf);
            }
            if (++iters > 64 || r != ERROR_MORE_DATA) break;
        }
        CHECK(deleted_idx >= 0, "NetLocalGroupEnum never triggered mid-enum delete");
        for (int i = 0; i < 5; i++) {
            CHECK(seen[i] == 1, "NetLocalGroupEnum lg %d seen=%d (want 1)", i, seen[i]);
            if (i != deleted_idx) NetLocalGroupDel(NULL, names[i]);
        }
    }

    /* 3d. NetScheduleJobEnum: add 5 jobs, paginate 1-by-1, delete job 0 after page 1 */
    {
        DWORD ids[5] = { 0 };
        int seen[5] = { 0 };
        for (int i = 0; i < 5; i++) {
            AT_INFO ai;
            memset(&ai, 0, sizeof(ai));
            ai.JobTime = 60000 * (i + 1);
            ai.Command = L"cmd.exe /c echo li5";
            CHECK(NetScheduleJobAdd(NULL, (LPBYTE)&ai, &ids[i]) == NERR_Success, "NetScheduleJobAdd %d", i);
        }

        DWORD rh = 0, er = 0, tot = 0;
        int deleted_idx = -1, iters = 0;
        for (;;) {
            LPBYTE buf = NULL;
            DWORD r = NetScheduleJobEnum(NULL, &buf, (DWORD)(sizeof(AT_ENUM) + 48), &er, &tot, &rh);
            CHECK(r == NERR_Success || r == ERROR_MORE_DATA, "NetScheduleJobEnum r=%lu", r);
            if (buf) {
                AT_ENUM *arr = (AT_ENUM *)buf;
                for (DWORD j = 0; j < er; j++) {
                    for (int i = 0; i < 5; i++) {
                        if (arr[j].JobId == ids[i]) seen[i]++;
                    }
                }
                if (deleted_idx < 0 && r == ERROR_MORE_DATA) {
                    for (int i = 0; i < 5; i++) {
                        if (seen[i]) {
                            CHECK(NetScheduleJobDel(NULL, ids[i], ids[i]) == NERR_Success, "NetScheduleJobDel mid-enum");
                            deleted_idx = i;
                            break;
                        }
                    }
                }
                NetApiBufferFree(buf);
            }
            if (++iters > 64 || r != ERROR_MORE_DATA) break;
        }
        CHECK(deleted_idx >= 0, "NetScheduleJobEnum never triggered mid-enum delete");
        for (int i = 0; i < 5; i++) {
            CHECK(seen[i] == 1, "NetScheduleJobEnum job %d seen=%d (want 1)", i, seen[i]);
            if (i != deleted_idx) NetScheduleJobDel(NULL, ids[i], ids[i]);
        }
    }
}

/* ---- 4. UNF-7 (netapi32 timezone + 64-bit time) ---- */
static void test_unf_7(void)
{
    HMODULE hnet = LoadLibraryA("netapi32.dll");
    CHECK(hnet != NULL, "LoadLibrary netapi32 failed");
    typedef LONG (WINAPI *pNetpLocalTimeZoneOffset)(void);
    pNetpLocalTimeZoneOffset fn_off = hnet ? (pNetpLocalTimeZoneOffset)GetProcAddress(hnet, "NetpLocalTimeZoneOffset") : NULL;
    CHECK(fn_off != NULL, "GetProcAddress NetpLocalTimeZoneOffset failed");

    TIME_ZONE_INFORMATION orig;
    DWORD orig_id = GetTimeZoneInformation(&orig);
    CHECK(orig_id != TIME_ZONE_ID_INVALID, "GetTimeZoneInformation failed");

    const LONG biases[2] = { 180, -240 };
    for (int k = 0; k < 2; k++) {
        TIME_ZONE_INFORMATION tz;
        memset(&tz, 0, sizeof(tz));
        tz.Bias = biases[k];
        wcscpy(tz.StandardName, L"TitaniaTestStd");
        wcscpy(tz.DaylightName, L"TitaniaTestDst");
        CHECK(SetTimeZoneInformation(&tz), "SetTimeZoneInformation(%ld) failed (%lu)", biases[k], GetLastError());

        LPBYTE buf = NULL;
        DWORD r = NetRemoteTOD(NULL, &buf);
        CHECK(r == NERR_Success && buf != NULL, "NetRemoteTOD failed (%lu)", r);
        if (buf) {
            TIME_OF_DAY_INFO *tod = (TIME_OF_DAY_INFO *)buf;
            CHECK(tod->tod_timezone == biases[k],
                  "NetRemoteTOD.tod_timezone=%ld (want %ld)", tod->tod_timezone, biases[k]);
            CHECK(tod->tod_year >= 2024 && tod->tod_month >= 1 && tod->tod_month <= 12 &&
                  tod->tod_day >= 1 && tod->tod_day <= 31 && tod->tod_weekday <= 6,
                  "NetRemoteTOD invalid UTC date %lu-%lu-%lu wd=%lu",
                  tod->tod_year, tod->tod_month, tod->tod_day, tod->tod_weekday);
            NetApiBufferFree(buf);
        }

        if (fn_off) {
            LONG off_s = fn_off();
            CHECK(off_s == biases[k] * 60,
                  "NetpLocalTimeZoneOffset()=%ld (want %ld)", off_s, biases[k] * 60);
        }
    }

    if (orig_id != TIME_ZONE_ID_INVALID) SetTimeZoneInformation(&orig);
    if (hnet) FreeLibrary(hnet);
}

/* ---- 5. H7S-7 (SheGetCurDrive & NtSaveMergedKeys on >260 char paths) ---- */
static void test_h7s_7(void)
{
    HMODULE hsh = LoadLibraryA("shell32.dll");
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    typedef int (WINAPI *pSheGetCurDrive)(void);
    typedef LONG (WINAPI *pNtSaveMergedKeys)(HANDLE, HANDLE, HANDLE);
    pSheGetCurDrive fn_curdrv = hsh ? (pSheGetCurDrive)GetProcAddress(hsh, "SheGetCurDrive") : NULL;
    pNtSaveMergedKeys fn_save_merged = hnt ? (pNtSaveMergedKeys)GetProcAddress(hnt, "NtSaveMergedKeys") : NULL;
    CHECK(fn_curdrv != NULL, "GetProcAddress SheGetCurDrive failed");
    CHECK(fn_save_merged != NULL, "GetProcAddress NtSaveMergedKeys failed");

    WCHAR orig_cwd[MAX_PATH], orig_temp[MAX_PATH], orig_tmp[MAX_PATH];
    DWORD ocwd_n = GetCurrentDirectoryW(MAX_PATH, orig_cwd);
    DWORD otmp_n = GetEnvironmentVariableW(L"TEMP", orig_temp, MAX_PATH);
    DWORD otmp2_n = GetEnvironmentVariableW(L"TMP", orig_tmp, MAX_PATH);

    WCHAR base_tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, base_tmp);
    DWORD pid = GetCurrentProcessId();

    /* Build a nested directory path > 280 chars inside base_tmp */
    WCHAR seg[72];
    WCHAR dirs[5][512];
    wsprintfW(dirs[0], L"%sh7s7_%lu", base_tmp, pid);
    CreateDirectoryW(dirs[0], NULL);
    for (int i = 1; i < 5; i++) {
        wsprintfW(seg, L"long_segment_%d_0123456789_abcdefghijklmnopqrstuvwxyz_0123456789", i);
        wsprintfW(dirs[i], L"%s\\%s", dirs[i - 1], seg);
        CHECK(CreateDirectoryW(dirs[i], NULL) || GetLastError() == ERROR_ALREADY_EXISTS,
              "CreateDirectoryW level %d failed (%lu)", i, GetLastError());
    }
    const WCHAR *long_dir = dirs[4];
    CHECK(wcslen(long_dir) > 270, "long_dir len=%u (need >270)", (unsigned)wcslen(long_dir));

    /* 5a. SheGetCurDrive on >260-char CWD */
    if (fn_curdrv) {
        CHECK(SetCurrentDirectoryW(long_dir), "SetCurrentDirectoryW(long_dir) failed (%lu)", GetLastError());
        int expected_drv = (long_dir[0] >= 'a' && long_dir[0] <= 'z') ? (long_dir[0] - 'a') : (long_dir[0] - 'A');
        int got_drv = fn_curdrv();
        CHECK(got_drv == expected_drv, "SheGetCurDrive on >260 CWD got %d (want %d)", got_drv, expected_drv);
        if (ocwd_n) SetCurrentDirectoryW(orig_cwd);
    }

    /* 5b. NtSaveMergedKeys when %TEMP% > 260 chars */
    if (fn_save_merged) {
        /* Enable SeBackupPrivilege */
        HANDLE htok = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &htok)) {
            TOKEN_PRIVILEGES tp;
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            if (LookupPrivilegeValueW(NULL, L"SeBackupPrivilege", &tp.Privileges[0].Luid))
                AdjustTokenPrivileges(htok, FALSE, &tp, 0, NULL, NULL);
            CloseHandle(htok);
        }

        WCHAR k_hi[96], k_lo[96];
        wsprintfW(k_hi, L"Software\\TitaniaH7S7_Hi_%lu", pid);
        wsprintfW(k_lo, L"Software\\TitaniaH7S7_Lo_%lu", pid);
        HKEY hhi = NULL, hlo = NULL;
        RegCreateKeyExW(HKEY_CURRENT_USER, k_hi, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hhi, NULL);
        RegCreateKeyExW(HKEY_CURRENT_USER, k_lo, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hlo, NULL);
        DWORD v1 = 1, v2 = 2;
        if (hhi) RegSetValueExW(hhi, L"hi", 0, REG_DWORD, (const BYTE *)&v1, sizeof(v1));
        if (hlo) RegSetValueExW(hlo, L"lo", 0, REG_DWORD, (const BYTE *)&v2, sizeof(v2));

        WCHAR out_file[MAX_PATH];
        wsprintfW(out_file, L"%sh7s7_out_%lu.hiv", base_tmp, pid);
        DeleteFileW(out_file);
        HANDLE hf = CreateFileW(out_file, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create out hive file failed (%lu)", GetLastError());

        SetEnvironmentVariableW(L"TEMP", long_dir);
        SetEnvironmentVariableW(L"TMP", long_dir);
        if (hhi && hlo && hf != INVALID_HANDLE_VALUE) {
            LONG st = fn_save_merged(hhi, hlo, hf);
            CHECK(st == 0, "NtSaveMergedKeys with >260 TEMP failed: 0x%08lx", (unsigned long)st);
            if (st == 0) {
                char magic[4] = { 0 };
                DWORD rd = 0;
                SetFilePointer(hf, 0, NULL, FILE_BEGIN);
                CHECK(ReadFile(hf, magic, 4, &rd, NULL) && rd == 4 && memcmp(magic, "regf", 4) == 0,
                      "NtSaveMergedKeys output missing regf header (rd=%lu)", rd);
            }
        }

        if (otmp_n) SetEnvironmentVariableW(L"TEMP", orig_temp); else SetEnvironmentVariableW(L"TEMP", NULL);
        if (otmp2_n) SetEnvironmentVariableW(L"TMP", orig_tmp); else SetEnvironmentVariableW(L"TMP", NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        DeleteFileW(out_file);
        if (hhi) RegCloseKey(hhi);
        if (hlo) RegCloseKey(hlo);
        RegDeleteKeyW(HKEY_CURRENT_USER, k_hi);
        RegDeleteKeyW(HKEY_CURRENT_USER, k_lo);
    }

    for (int i = 4; i >= 0; i--) RemoveDirectoryW(dirs[i]);
    if (hsh) FreeLibrary(hsh);
}

/* ---- 6. H7P-13 (shell32_pidl cidl cap) ---- */
static void test_h7p_13(void)
{
    HMODULE hsh = LoadLibraryA("shell32.dll");
    typedef HRESULT (WINAPI *pSHCreateShellItemArray)(LPCITEMIDLIST, IShellFolder *, UINT, LPCITEMIDLIST *, IShellItemArray **);
    typedef HRESULT (WINAPI *pCIDLData_CreateFromIDArray)(LPCITEMIDLIST, UINT, LPCITEMIDLIST *, IDataObject **);
    pSHCreateShellItemArray fn_sia = hsh ? (pSHCreateShellItemArray)GetProcAddress(hsh, "SHCreateShellItemArray") : NULL;
    pCIDLData_CreateFromIDArray fn_cidl = hsh ? (pCIDLData_CreateFromIDArray)GetProcAddress(hsh, "CIDLData_CreateFromIDArray") : NULL;
    CHECK(fn_sia != NULL, "GetProcAddress SHCreateShellItemArray failed");
    CHECK(fn_cidl != NULL, "GetProcAddress CIDLData_CreateFromIDArray failed");
    if (!fn_sia || !fn_cidl) { if (hsh) FreeLibrary(hsh); return; }

    /* Minimal valid PIDLs: desktop {0,0} and a small 1-item child PIDL */
    static const BYTE empty_pidl[2] = { 0, 0 };
    static const BYTE child_pidl[6] = { 4, 0, 0x31, 0x00, 0, 0 };
    const UINT over_cap = (1u << 20) + 1u;

    /* Readable buffer so can_read() would succeed without the cidl cap! */
    LPCITEMIDLIST *big = (LPCITEMIDLIST *)VirtualAlloc(NULL, (size_t)over_cap * sizeof(LPCITEMIDLIST),
                                                       MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big != NULL, "VirtualAlloc readable big array failed");
    if (big) {
        big[0] = (LPCITEMIDLIST)child_pidl;

        /* 757fef333 + W4 removed artificial 1u<<20 cap: big[1]==NULL now returns E_INVALIDARG */
        IShellItemArray *sia = (IShellItemArray *)(uintptr_t)0x1234;
        HRESULT hr1 = fn_sia((LPCITEMIDLIST)empty_pidl, NULL, over_cap, big, &sia);
        CHECK(hr1 == E_INVALIDARG && sia == NULL,
              "SHCreateShellItemArray(over_cap, big[1]==NULL) hr=0x%08lx sia=%p (want E_INVALIDARG/NULL)",
              (unsigned long)hr1, sia);

        IDataObject *dto = (IDataObject *)(uintptr_t)0x1234;
        HRESULT hr2 = fn_cidl((LPCITEMIDLIST)empty_pidl, over_cap, big, &dto);
        CHECK(hr2 == E_INVALIDARG && dto == NULL,
              "CIDLData_CreateFromIDArray(over_cap, big[1]==NULL) hr=0x%08lx dto=%p (want E_INVALIDARG/NULL)",
              (unsigned long)hr2, dto);

        /* NULL apidl with over_cap must still fail with E_INVALIDARG (NULL check before cap) */
        IDataObject *dto_null = (IDataObject *)(uintptr_t)0x1234;
        HRESULT hr_null = fn_cidl((LPCITEMIDLIST)empty_pidl, over_cap, NULL, &dto_null);
        CHECK(hr_null == E_INVALIDARG && dto_null == NULL,
              "CIDLData_CreateFromIDArray(over_cap, NULL) hr=0x%08lx dto=%p (want E_INVALIDARG/NULL)",
              (unsigned long)hr_null, dto_null);

        VirtualFree(big, 0, MEM_RELEASE);
    }

    /* Normal valid calls still succeed (use a real PIDL from ILCreateFromPathW) */
    LPITEMIDLIST full_pidl = ILCreateFromPathW(L"C:\\Windows");
    CHECK(full_pidl != NULL, "ILCreateFromPathW(C:\\Windows) failed");
    if (full_pidl) {
        LPCITEMIDLIST last_id = ILFindLastID(full_pidl);
        LPITEMIDLIST parent_pidl = ILClone(full_pidl);
        if (parent_pidl) ILRemoveLastID(parent_pidl);

        LPCITEMIDLIST one[1] = { last_id };
        IDataObject *dto_ok = NULL;
        HRESULT hr_ok = fn_cidl(parent_pidl ? parent_pidl : (LPCITEMIDLIST)empty_pidl, 1, one, &dto_ok);
        CHECK(hr_ok == S_OK && dto_ok != NULL, "CIDLData_CreateFromIDArray(1) failed hr=0x%08lx", (unsigned long)hr_ok);
        if (dto_ok) IDataObject_Release(dto_ok);

        IShellItemArray *sia_ok = NULL;
        HRESULT hr_sia_ok = fn_sia(parent_pidl ? parent_pidl : (LPCITEMIDLIST)empty_pidl, NULL, 1, one, &sia_ok);
        CHECK(hr_sia_ok == S_OK && sia_ok != NULL, "SHCreateShellItemArray(1) failed hr=0x%08lx", (unsigned long)hr_sia_ok);
        if (sia_ok) IShellItemArray_Release(sia_ok);

        if (parent_pidl) ILFree(parent_pidl);
        ILFree(full_pidl);
    }

    if (hsh) FreeLibrary(hsh);
}

/* ---- 7. ANSI1-2 (UTF-8 username "José" in advapi32_lsa_efs_safer + samlib) ---- */
static void test_ansi1_2(void)
{
    static const WCHAR want_jose[5] = { 'J', 'o', 's', 0x00E9, 0 };

    HMODULE hadv = GetModuleHandleA("advapi32.dll");
    typedef LONG (WINAPI *pLsaGetUserName)(LSA_USTR **, LSA_USTR **);
    typedef LONG (WINAPI *pLsaGetRemoteUserName)(LSA_USTR *, LSA_USTR **, LSA_USTR **);
    typedef LONG (WINAPI *pLsaFreeMemory)(PVOID);
    typedef DWORD (WINAPI *pMSChap1)(WCHAR *, WCHAR *, BOOLEAN, void *, void *, void *, void *);
    typedef DWORD (WINAPI *pMSChap2)(WCHAR *, WCHAR *, void *, void *, BOOLEAN, void *, void *);

    pLsaGetUserName fn_lgu = hadv ? (pLsaGetUserName)GetProcAddress(hadv, "LsaGetUserName") : NULL;
    pLsaGetRemoteUserName fn_lgru = hadv ? (pLsaGetRemoteUserName)GetProcAddress(hadv, "LsaGetRemoteUserName") : NULL;
    pLsaFreeMemory fn_lfm = hadv ? (pLsaFreeMemory)GetProcAddress(hadv, "LsaFreeMemory") : NULL;
    pMSChap1 fn_mc1 = hadv ? (pMSChap1)GetProcAddress(hadv, "MSChapSrvChangePassword") : NULL;
    pMSChap2 fn_mc2 = hadv ? (pMSChap2)GetProcAddress(hadv, "MSChapSrvChangePassword2") : NULL;

    CHECK(fn_lgu && fn_lgru && fn_lfm && fn_mc1 && fn_mc2, "advapi32 exports missing");
    if (fn_lgu && fn_lfm) {
        LSA_USTR *u = NULL, *d = NULL;
        LONG st = fn_lgu(&u, &d);
        CHECK(st == 0 && u != NULL, "LsaGetUserName failed 0x%08lx", (unsigned long)st);
        if (u) {
            CHECK(u->Length == 4 * sizeof(WCHAR) &&
                  memcmp(u->Buffer, want_jose, 4 * sizeof(WCHAR)) == 0,
                  "LsaGetUserName len=%u ch3=0x%04x (want 8 / 0x00E9)",
                  u->Length, u->Length >= 8 ? u->Buffer[3] : 0);
            fn_lfm(u);
        }
        if (d) fn_lfm(d);
    }
    if (fn_lgru && fn_lfm) {
        LSA_USTR *u = NULL, *d = NULL;
        LONG st = fn_lgru(NULL, &u, &d);
        CHECK(st == 0 && u != NULL, "LsaGetRemoteUserName failed 0x%08lx", (unsigned long)st);
        if (u) {
            CHECK(u->Length == 4 * sizeof(WCHAR) &&
                  memcmp(u->Buffer, want_jose, 4 * sizeof(WCHAR)) == 0,
                  "LsaGetRemoteUserName len=%u ch3=0x%04x (want 8 / 0x00E9)",
                  u->Length, u->Length >= 8 ? u->Buffer[3] : 0);
            fn_lfm(u);
        }
        if (d) fn_lfm(d);
    }

    if (fn_mc1 && fn_mc2) {
        BYTE b16[16] = { 0 };
        BYTE b516[516] = { 0 };
        DWORD r1 = fn_mc1(NULL, (WCHAR *)want_jose, FALSE, NULL, NULL, b16, b16);
        CHECK(r1 == ERROR_WRONG_PASSWORD, "MSChapSrvChangePassword(Jose) got %lu (want %d)", r1, ERROR_WRONG_PASSWORD);
        DWORD r2 = fn_mc2(NULL, (WCHAR *)want_jose, b516, b16, FALSE, NULL, NULL);
        CHECK(r2 == ERROR_WRONG_PASSWORD, "MSChapSrvChangePassword2(Jose) got %lu (want %d)", r2, ERROR_WRONG_PASSWORD);
    }

    /* samlib: SamEnumerateUsersInDomain must list L"Jos\x00E9" */
    HMODULE hsam = LoadLibraryA("samlib.dll");
    CHECK(hsam != NULL, "LoadLibrary samlib.dll failed");
    if (hsam) {
        typedef struct { ULONG RelativeId; LSA_USTR Name; } SAM_RID_ENUM;
        typedef LONG (WINAPI *pSamConnect)(LSA_USTR *, HANDLE *, ACCESS_MASK, void *);
        typedef LONG (WINAPI *pSamEnumDomains)(HANDLE, ULONG *, void **, ULONG, ULONG *);
        typedef LONG (WINAPI *pSamLookupDomain)(HANDLE, LSA_USTR *, PSID *);
        typedef LONG (WINAPI *pSamOpenDomain)(HANDLE, ACCESS_MASK, PSID, HANDLE *);
        typedef LONG (WINAPI *pSamEnumUsers)(HANDLE, ULONG *, ULONG, void **, ULONG, ULONG *);
        typedef LONG (WINAPI *pSamFreeMemory)(void *);
        typedef LONG (WINAPI *pSamCloseHandle)(HANDLE);

        pSamConnect fn_conn = (pSamConnect)GetProcAddress(hsam, "SamConnect");
        pSamEnumDomains fn_edom = (pSamEnumDomains)GetProcAddress(hsam, "SamEnumerateDomainsInSamServer");
        pSamLookupDomain fn_ldom = (pSamLookupDomain)GetProcAddress(hsam, "SamLookupDomainInSamServer");
        pSamOpenDomain fn_odom = (pSamOpenDomain)GetProcAddress(hsam, "SamOpenDomain");
        pSamEnumUsers fn_eusr = (pSamEnumUsers)GetProcAddress(hsam, "SamEnumerateUsersInDomain");
        pSamFreeMemory fn_free = (pSamFreeMemory)GetProcAddress(hsam, "SamFreeMemory");
        pSamCloseHandle fn_close = (pSamCloseHandle)GetProcAddress(hsam, "SamCloseHandle");
        CHECK(fn_conn && fn_edom && fn_ldom && fn_odom && fn_eusr && fn_free && fn_close,
              "samlib exports missing");

        if (fn_conn && fn_edom && fn_ldom && fn_odom && fn_eusr && fn_free && fn_close) {
            HANDLE srv = NULL;
            LONG st = fn_conn(NULL, &srv, MAXIMUM_ALLOWED, NULL);
            CHECK(st == 0 && srv != NULL, "SamConnect failed 0x%08lx", (unsigned long)st);
            if (srv) {
                ULONG ctx = 0, cnt = 0;
                SAM_RID_ENUM *doms = NULL;
                st = fn_edom(srv, &ctx, (void **)&doms, 65536, &cnt);
                CHECK(st == 0 && doms != NULL && cnt >= 1, "SamEnumerateDomains failed 0x%08lx cnt=%lu", (unsigned long)st, cnt);
                int found_jose = 0;
                for (ULONG i = 0; i < cnt && doms; i++) {
                    if (doms[i].Name.Length == 7 * sizeof(WCHAR) &&
                        _wcsnicmp(doms[i].Name.Buffer, L"Builtin", 7) == 0)
                        continue;
                    PSID dsid = NULL;
                    if (fn_ldom(srv, &doms[i].Name, &dsid) == 0 && dsid) {
                        HANDLE dom = NULL;
                        if (fn_odom(srv, MAXIMUM_ALLOWED, dsid, &dom) == 0 && dom) {
                            ULONG uctx = 0, ucnt = 0;
                            SAM_RID_ENUM *usrs = NULL;
                            if (fn_eusr(dom, &uctx, 0, (void **)&usrs, 65536, &ucnt) == 0 && usrs) {
                                for (ULONG j = 0; j < ucnt; j++) {
                                    if (usrs[j].Name.Length == 4 * sizeof(WCHAR) &&
                                        memcmp(usrs[j].Name.Buffer, want_jose, 4 * sizeof(WCHAR)) == 0) {
                                        found_jose = 1;
                                    }
                                }
                                fn_free(usrs);
                            }
                            fn_close(dom);
                        }
                        fn_free(dsid);
                    }
                }
                if (doms) fn_free(doms);
                CHECK(found_jose == 1, "SamEnumerateUsersInDomain did not find UTF-16 L\"Jos\\u00E9\"");
                fn_close(srv);
            }
        }

        /* SamiOemChangePasswordUser2 must decode SAM_OEM_STRING using CP_OEMCP (not CP_ACP) */
        typedef struct { USHORT Length; USHORT MaximumLength; PSTR Buffer; } OEM_STR;
        typedef LONG (WINAPI *pRtlU2Oem)(OEM_STR *, const LSA_USTR *, BOOLEAN);
        typedef void (WINAPI *pRtlFreeOem)(OEM_STR *);
        typedef LONG (WINAPI *pSamiOemChgPw2)(OEM_STR *, OEM_STR *, void *, void *);
        HMODULE hnt = GetModuleHandleA("ntdll.dll");
        pRtlU2Oem fn_u2oem = hnt ? (pRtlU2Oem)GetProcAddress(hnt, "RtlUnicodeStringToOemString") : NULL;
        pRtlFreeOem fn_freeoem = hnt ? (pRtlFreeOem)GetProcAddress(hnt, "RtlFreeOemString") : NULL;
        pSamiOemChgPw2 fn_oemchg = (pSamiOemChgPw2)GetProcAddress(hsam, "SamiOemChangePasswordUser2");
        CHECK(fn_u2oem && fn_freeoem && fn_oemchg, "OEM/SamiOemChangePasswordUser2 exports missing");
        if (fn_u2oem && fn_freeoem && fn_oemchg) {
            LSA_USTR u_jose = { 4 * sizeof(WCHAR), 5 * sizeof(WCHAR), (PWSTR)want_jose };
            OEM_STR o_jose = { 0, 0, NULL };
            LONG ost = fn_u2oem(&o_jose, &u_jose, TRUE);
            CHECK(ost == 0 && o_jose.Buffer != NULL && o_jose.Length == 4,
                  "RtlUnicodeStringToOemString failed ost=0x%08lx len=%u", (unsigned long)ost, o_jose.Length);
            if (ost == 0 && o_jose.Buffer) {
                BYTE b16[16] = { 0 };
                LONG cst = fn_oemchg(NULL, &o_jose, b16, b16);
                CHECK(cst == 0, "SamiOemChangePasswordUser2(OEM Jose) got 0x%08lx (want 0)", (unsigned long)cst);
                fn_freeoem(&o_jose);
            }
        }
        FreeLibrary(hsam);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "ansi1_2") == 0) {
        test_ansi1_2();
        if (g_fail) return 1;
        puts("TEST_SEC_ACLS_SHELL_1440 ansi1_2 OK");
        return 0;
    }

    test_sy_owner_1();
    test_sw_10();
    test_li_5();
    test_unf_7();
    test_h7s_7();
    test_h7p_13();

    if (g_fail) return 1;
    puts("TEST_SEC_ACLS_SHELL_1440 main OK");
    return 0;
}
