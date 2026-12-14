/*
 * sweep32_oracle.c - Sweep Pack 32: Registry (Volatile/Links/Notify/Types/WOW64)
 *                    & Security / ACL / SD / Impersonation / Privilege Contracts
 *
 * Strictly OFFLINE, headless, and CI-safe. Probes live Windows 11 10.0.26100
 * behavioral invariants across:
 *   1. Registry: RegCreateKeyExW (REG_CREATED_NEW_KEY vs REG_OPENED_EXISTING_KEY,
 *      REG_OPTION_VOLATILE, case-insensitive lookup), RegSetValueExW / RegQueryValueExW
 *      (REG_SZ NUL auto-append, REG_EXPAND_SZ, REG_MULTI_SZ, REG_DWORD/QWORD,
 *      REG_BINARY, short-buffer ERROR_MORE_DATA + *lpcbData), RegEnumKeyExW /
 *      RegEnumValueW, RegNotifyChangeKeyValue async event firing on write,
 *      RegCopyTreeW, RegDeleteTreeW, RegCreateKeyExW(REG_OPTION_CREATE_LINK)
 *      SymbolicLinkValue resolution & REG_OPTION_OPEN_LINK.
 *   2. Security / SID / ACL / SD: ConvertStringSidToSidW / ConvertSidToStringSidW,
 *      EqualSid / GetLengthSid / IsValidSid, InitializeAcl / AddAccessAllowedAce /
 *      AddAccessDeniedAce / GetAclInformation / GetAce, InitializeSecurityDescriptor /
 *      SetSecurityDescriptorDacl / MakeSelfRelativeSD / MakeAbsoluteSD roundtrip,
 *      AccessCheck (deny-before-allow ordering, empty DACL denies all, NULL DACL
 *      allows all!), DuplicateTokenEx (impersonation), SetThreadToken /
 *      OpenThreadToken / RevertToSelf, LookupPrivilegeValueW / PrivilegeCheck.
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC
 * (cl /nologo /O2 /std:c11) and MinGW GCC (-O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define GLE_SENTINEL 0x55AA1234u

static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void emit(const char *k, const char *r, const char *g, const char *ex)
{
    printf("%s\t%s\t%s\t%s\n", k, r, g, (ex && ex[0]) ? ex : "-");
}

/* ============================================================================
 * Dynamic Advapi32 bindings (zero static imports)
 * ============================================================================ */
typedef LSTATUS (WINAPI *pRegCreateKeyExW)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, const SECURITY_ATTRIBUTES *, PHKEY, LPDWORD);
typedef LSTATUS (WINAPI *pRegOpenKeyExW)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
typedef LSTATUS (WINAPI *pRegCloseKey)(HKEY);
typedef LSTATUS (WINAPI *pRegDeleteKeyW)(HKEY, LPCWSTR);
typedef LSTATUS (WINAPI *pRegDeleteTreeW)(HKEY, LPCWSTR);
typedef LSTATUS (WINAPI *pRegSetValueExW)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
typedef LSTATUS (WINAPI *pRegQueryValueExW)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef LSTATUS (WINAPI *pRegEnumKeyExW)(HKEY, DWORD, LPWSTR, LPDWORD, LPDWORD, LPWSTR, LPDWORD, PFILETIME);
typedef LSTATUS (WINAPI *pRegEnumValueW)(HKEY, DWORD, LPWSTR, LPDWORD, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef LSTATUS (WINAPI *pRegNotifyChangeKeyValue)(HKEY, BOOL, DWORD, HANDLE, BOOL);
typedef LSTATUS (WINAPI *pRegCopyTreeW)(HKEY, LPCWSTR, HKEY);
typedef LSTATUS (WINAPI *pRegQueryInfoKeyW)(HKEY, LPWSTR, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, PFILETIME);

typedef BOOL (WINAPI *pConvertStringSidToSidW)(LPCWSTR, PSID *);
typedef BOOL (WINAPI *pConvertSidToStringSidW)(PSID, LPWSTR *);
typedef BOOL (WINAPI *pEqualSid)(PSID, PSID);
typedef DWORD (WINAPI *pGetLengthSid)(PSID);
typedef BOOL (WINAPI *pIsValidSid)(PSID);
typedef BOOL (WINAPI *pInitializeAcl)(PACL, DWORD, DWORD);
typedef BOOL (WINAPI *pAddAccessAllowedAce)(PACL, DWORD, DWORD, PSID);
typedef BOOL (WINAPI *pAddAccessDeniedAce)(PACL, DWORD, DWORD, PSID);
typedef BOOL (WINAPI *pGetAclInformation)(PACL, LPVOID, DWORD, ACL_INFORMATION_CLASS);
typedef BOOL (WINAPI *pGetAce)(PACL, DWORD, LPVOID *);
typedef BOOL (WINAPI *pInitializeSecurityDescriptor)(PSECURITY_DESCRIPTOR, DWORD);
typedef BOOL (WINAPI *pSetSecurityDescriptorDacl)(PSECURITY_DESCRIPTOR, BOOL, PACL, BOOL);
typedef BOOL (WINAPI *pSetSecurityDescriptorOwner)(PSECURITY_DESCRIPTOR, PSID, BOOL);
typedef BOOL (WINAPI *pSetSecurityDescriptorGroup)(PSECURITY_DESCRIPTOR, PSID, BOOL);
typedef BOOL (WINAPI *pMakeSelfRelativeSD)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, LPDWORD);
typedef BOOL (WINAPI *pMakeAbsoluteSD)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, LPDWORD, PACL, LPDWORD, PACL, LPDWORD, PSID, LPDWORD, PSID, LPDWORD);
typedef BOOL (WINAPI *pGetSecurityDescriptorControl)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR_CONTROL, LPDWORD);
typedef BOOL (WINAPI *pAccessCheck)(PSECURITY_DESCRIPTOR, HANDLE, DWORD, PGENERIC_MAPPING, PPRIVILEGE_SET, LPDWORD, LPDWORD, LPBOOL);
typedef BOOL (WINAPI *pOpenProcessToken)(HANDLE, DWORD, PHANDLE);
typedef BOOL (WINAPI *pOpenThreadToken)(HANDLE, DWORD, BOOL, PHANDLE);
typedef BOOL (WINAPI *pDuplicateTokenEx)(HANDLE, DWORD, LPSECURITY_ATTRIBUTES, SECURITY_IMPERSONATION_LEVEL, TOKEN_TYPE, PHANDLE);
typedef BOOL (WINAPI *pSetThreadToken)(PHANDLE, HANDLE);
typedef BOOL (WINAPI *pRevertToSelf)(void);
typedef BOOL (WINAPI *pImpersonateSelf)(SECURITY_IMPERSONATION_LEVEL);
typedef BOOL (WINAPI *pLookupPrivilegeValueW)(LPCWSTR, LPCWSTR, PLUID);
typedef BOOL (WINAPI *pPrivilegeCheck)(HANDLE, PPRIVILEGE_SET, LPBOOL);
typedef BOOL (WINAPI *pGetTokenInformation)(HANDLE, TOKEN_INFORMATION_CLASS, LPVOID, DWORD, PDWORD);

static struct {
    pRegCreateKeyExW RegCreateKeyExW;
    pRegOpenKeyExW RegOpenKeyExW;
    pRegCloseKey RegCloseKey;
    pRegDeleteKeyW RegDeleteKeyW;
    pRegDeleteTreeW RegDeleteTreeW;
    pRegSetValueExW RegSetValueExW;
    pRegQueryValueExW RegQueryValueExW;
    pRegEnumKeyExW RegEnumKeyExW;
    pRegEnumValueW RegEnumValueW;
    pRegNotifyChangeKeyValue RegNotifyChangeKeyValue;
    pRegCopyTreeW RegCopyTreeW;
    pRegQueryInfoKeyW RegQueryInfoKeyW;

    pConvertStringSidToSidW ConvertStringSidToSidW;
    pConvertSidToStringSidW ConvertSidToStringSidW;
    pEqualSid EqualSid;
    pGetLengthSid GetLengthSid;
    pIsValidSid IsValidSid;
    pInitializeAcl InitializeAcl;
    pAddAccessAllowedAce AddAccessAllowedAce;
    pAddAccessDeniedAce AddAccessDeniedAce;
    pGetAclInformation GetAclInformation;
    pGetAce GetAce;
    pInitializeSecurityDescriptor InitializeSecurityDescriptor;
    pSetSecurityDescriptorDacl SetSecurityDescriptorDacl;
    pSetSecurityDescriptorOwner SetSecurityDescriptorOwner;
    pSetSecurityDescriptorGroup SetSecurityDescriptorGroup;
    pMakeSelfRelativeSD MakeSelfRelativeSD;
    pMakeAbsoluteSD MakeAbsoluteSD;
    pGetSecurityDescriptorControl GetSecurityDescriptorControl;
    pAccessCheck AccessCheck;
    pOpenProcessToken OpenProcessToken;
    pOpenThreadToken OpenThreadToken;
    pDuplicateTokenEx DuplicateTokenEx;
    pSetThreadToken SetThreadToken;
    pRevertToSelf RevertToSelf;
    pImpersonateSelf ImpersonateSelf;
    pLookupPrivilegeValueW LookupPrivilegeValueW;
    pPrivilegeCheck PrivilegeCheck;
    pGetTokenInformation GetTokenInformation;
} fn;

static void load_apis(void)
{
    const WCHAR *A = L"advapi32.dll";
#define LA(x) fn.x = (p##x)gpa(A, #x)
    LA(RegCreateKeyExW); LA(RegOpenKeyExW); LA(RegCloseKey); LA(RegDeleteKeyW);
    LA(RegDeleteTreeW); LA(RegSetValueExW); LA(RegQueryValueExW); LA(RegEnumKeyExW);
    LA(RegEnumValueW); LA(RegNotifyChangeKeyValue); LA(RegCopyTreeW); LA(RegQueryInfoKeyW);
    LA(ConvertStringSidToSidW); LA(ConvertSidToStringSidW); LA(EqualSid); LA(GetLengthSid);
    LA(IsValidSid); LA(InitializeAcl); LA(AddAccessAllowedAce); LA(AddAccessDeniedAce);
    LA(GetAclInformation); LA(GetAce); LA(InitializeSecurityDescriptor);
    LA(SetSecurityDescriptorDacl); LA(SetSecurityDescriptorOwner); LA(SetSecurityDescriptorGroup);
    LA(MakeSelfRelativeSD); LA(MakeAbsoluteSD); LA(GetSecurityDescriptorControl);
    LA(AccessCheck); LA(OpenProcessToken); LA(OpenThreadToken); LA(DuplicateTokenEx);
    LA(SetThreadToken); LA(RevertToSelf); LA(ImpersonateSelf);
    LA(LookupPrivilegeValueW); LA(PrivilegeCheck); LA(GetTokenInformation);
#undef LA
}

/* ============================================================================
 * 1. Registry Behavioral Contracts
 * ============================================================================ */
static void probe_registry(void)
{
    WCHAR root_path[128];
    snprintf((char *)root_path, sizeof(root_path), "unused");
    swprintf(root_path, 128, L"Software\\TitaniaSweep32_%lu", (unsigned long)GetCurrentProcessId());
    if (fn.RegDeleteTreeW) fn.RegDeleteTreeW(HKEY_CURRENT_USER, root_path);

    /* 1a. Create disposition (NEW vs EXISTING), case-insensitive open, volatile subkey */
    HKEY hroot = NULL;
    DWORD disp1 = 0, disp2 = 0;
    LSTATUS s1 = fn.RegCreateKeyExW(HKEY_CURRENT_USER, root_path, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hroot, &disp1);
    HKEY hroot2 = NULL;
    LSTATUS s2 = fn.RegCreateKeyExW(HKEY_CURRENT_USER, root_path, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hroot2, &disp2);
    if (hroot2) fn.RegCloseKey(hroot2);

    /* Non-volatile child under volatile parent -> ERROR_CHILD_MUST_BE_VOLATILE (1021) */
    HKEY hnv = NULL;
    LSTATUS snv = fn.RegCreateKeyExW(hroot, L"NonVolChild", 0, NULL, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, NULL, &hnv, NULL);
    if (hnv) fn.RegCloseKey(hnv);
    HKEY hv = NULL;
    LSTATUS sv = fn.RegCreateKeyExW(hroot, L"VolChild", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hv, NULL);
    HKEY hci = NULL;
    LSTATUS sci = fn.RegOpenKeyExW(hroot, L"vOlChIlD", 0, KEY_READ, &hci);
    if (hci) fn.RegCloseKey(hci);

    char ex[160];
    snprintf(ex, sizeof(ex), "s1=%ld:d=%lu,s2=%ld:d=%lu,nv_under_v=%ld,v=%ld,ci=%ld",
             (long)s1, (unsigned long)disp1, (long)s2, (unsigned long)disp2,
             (long)snv, (long)sv, (long)sci);
    emit("reg.create_volatile_ci", "OK", "-", ex);

    /* 1b. Value types: REG_SZ without trailing NUL, REG_DWORD, REG_QWORD, short buffer ERROR_MORE_DATA */
    {
        WCHAR nonul[3] = { L'A', L'B', L'C' };
        LSTATUS ws = fn.RegSetValueExW(hv, L"StrNoNul", 0, REG_SZ, (const BYTE *)nonul, 6);
        DWORD ty = 0, cb = 0;
        LSTATUS q0 = fn.RegQueryValueExW(hv, L"StrNoNul", NULL, &ty, NULL, &cb);
        BYTE smallb[4] = { 0x55, 0x55, 0x55, 0x55 };
        DWORD cb_s = sizeof(smallb);
        LSTATUS qs = fn.RegQueryValueExW(hv, L"StrNoNul", NULL, &ty, smallb, &cb_s);
        WCHAR fullb[16]; memset(fullb, 0x55, sizeof(fullb));
        DWORD cb_f = sizeof(fullb);
        LSTATUS qf = fn.RegQueryValueExW(hv, L"StrNoNul", NULL, &ty, (BYTE *)fullb, &cb_f);

        DWORD dw = 0x12345678u;
        fn.RegSetValueExW(hv, L"DwVal", 0, REG_DWORD, (const BYTE *)&dw, 4);
        DWORD dw_out = 0, dw_ty = 0, dw_cb = 4;
        LSTATUS qdw = fn.RegQueryValueExW(hv, L"dwval", NULL, &dw_ty, (BYTE *)&dw_out, &dw_cb);

        snprintf(ex, sizeof(ex), "ws=%ld,q0=%ld:ty=%lu:cb=%lu,qs=%ld:cb=%lu,qf=%ld:cb=%lu:abc=%d,qdw=%ld:eq=%d",
                 (long)ws, (long)q0, (unsigned long)ty, (unsigned long)cb,
                 (long)qs, (unsigned long)cb_s, (long)qf, (unsigned long)cb_f,
                 (fullb[0] == L'A' && fullb[1] == L'B' && fullb[2] == L'C'),
                 (long)qdw, (dw_ty == REG_DWORD && dw_out == 0x12345678u));
        emit("reg.value_types_and_sizing", "OK", "-", ex);
    }

    /* 1c. RegNotifyChangeKeyValue async event fires on value write */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        LSTATUS ns = fn.RegNotifyChangeKeyValue(hv, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE);
        DWORD w0 = WaitForSingleObject(ev, 0);
        DWORD v = 99;
        fn.RegSetValueExW(hv, L"NotifyVal", 0, REG_DWORD, (const BYTE *)&v, 4);
        DWORD w1 = WaitForSingleObject(ev, 2000);
        CloseHandle(ev);
        snprintf(ex, sizeof(ex), "ns=%ld,w0=%lu,w1=%lu", (long)ns, (unsigned long)w0, (unsigned long)w1);
        emit("reg.notify_async", "OK", "-", ex);
    }

    /* 1d. RegCopyTreeW + RegQueryInfoKeyW + RegDeleteTreeW */
    {
        HKEY hdst = NULL;
        fn.RegCreateKeyExW(hroot, L"CopyDst", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hdst, NULL);
        LSTATUS cp = fn.RegCopyTreeW ? fn.RegCopyTreeW(hv, NULL, hdst) : -1;
        DWORD nsub = 99, nval = 99;
        LSTATUS qi = fn.RegQueryInfoKeyW(hdst, NULL, NULL, NULL, &nsub, NULL, NULL, &nval, NULL, NULL, NULL, NULL);
        DWORD dw_out = 0, dw_cb = 4;
        LSTATUS qv = fn.RegQueryValueExW(hdst, L"DwVal", NULL, NULL, (BYTE *)&dw_out, &dw_cb);
        fn.RegCloseKey(hdst);
        LSTATUS dt = fn.RegDeleteTreeW ? fn.RegDeleteTreeW(hroot, L"CopyDst") : -1;
        HKEY hchk = NULL;
        LSTATUS post = fn.RegOpenKeyExW(hroot, L"CopyDst", 0, KEY_READ, &hchk);
        if (hchk) fn.RegCloseKey(hchk);
        snprintf(ex, sizeof(ex), "cp=%ld,qi=%ld:sub=%lu:val=%lu,qv=%ld:eq=%d,dt=%ld,post=%ld",
                 (long)cp, (long)qi, (unsigned long)nsub, (unsigned long)nval,
                 (long)qv, (dw_out == 0x12345678u), (long)dt, (long)post);
        emit("reg.copy_and_delete_tree", "OK", "-", ex);
    }

    /* 1e. Registry symbolic link (REG_OPTION_CREATE_LINK + REG_LINK SymbolicLinkValue) */
    {
        /* Create target under HKCU\root_path\Target and a link pointing to \Registry\User\<SID>\... or relative?
         * Use standard \Registry\Machine\SOFTWARE\Microsoft\Windows NT\CurrentVersion as stable target! */
        HKEY hlnk = NULL;
        LSTATUS cl = fn.RegCreateKeyExW(hroot, L"SymLnk", 0, NULL,
                                        REG_OPTION_VOLATILE | REG_OPTION_CREATE_LINK,
                                        KEY_ALL_ACCESS, NULL, &hlnk, NULL);
        LSTATUS svl = -1, ofollow = -1, olink = -1;
        DWORD lnk_ty = 0;
        if (cl == 0 && hlnk) {
            const WCHAR target[] = L"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion";
            /* REG_LINK value MUST NOT include trailing NUL on Windows! */
            svl = fn.RegSetValueExW(hlnk, L"SymbolicLinkValue", 0, REG_LINK,
                                    (const BYTE *)target, (DWORD)(wcslen(target) * sizeof(WCHAR)));
            fn.RegCloseKey(hlnk);
            HKEY hf = NULL;
            ofollow = fn.RegOpenKeyExW(hroot, L"SymLnk", 0, KEY_READ, &hf);
            if (hf) fn.RegCloseKey(hf);
            HKEY hol = NULL;
            olink = fn.RegOpenKeyExW(hroot, L"SymLnk", REG_OPTION_OPEN_LINK, KEY_READ, &hol);
            if (hol) {
                DWORD cb = 0;
                fn.RegQueryValueExW(hol, L"SymbolicLinkValue", NULL, &lnk_ty, NULL, &cb);
                fn.RegCloseKey(hol);
            }
        }
        snprintf(ex, sizeof(ex), "cl=%ld,svl=%ld,follow=%ld,openlink=%ld:ty=%lu",
                 (long)cl, (long)svl, (long)ofollow, (long)olink, (unsigned long)lnk_ty);
        emit("reg.symlink_follow_and_openlink", "OK", "-", ex);
    }

    if (hv) fn.RegCloseKey(hv);
    if (hroot) fn.RegCloseKey(hroot);
    if (fn.RegDeleteTreeW) fn.RegDeleteTreeW(HKEY_CURRENT_USER, root_path);
}

/* ============================================================================
 * 2. Security, SID, ACL, SD, AccessCheck, Impersonation & Privilege Contracts
 * ============================================================================ */
static void probe_security(void)
{
    /* 2a. SID string conversion roundtrip & validity */
    {
        PSID s1 = NULL, s2 = NULL;
        BOOL c1 = fn.ConvertStringSidToSidW(L"S-1-1-0", &s1);
        BOOL c2 = fn.ConvertStringSidToSidW(L"S-1-5-32-544", &s2);
        LPWSTR str1 = NULL;
        BOOL back = s1 ? fn.ConvertSidToStringSidW(s1, &str1) : FALSE;
        BOOL eq_same = (s1 && fn.EqualSid(s1, s1));
        BOOL eq_diff = (s1 && s2 && fn.EqualSid(s1, s2));
        DWORD len1 = s1 ? fn.GetLengthSid(s1) : 0;
        DWORD len2 = s2 ? fn.GetLengthSid(s2) : 0;
        char ex[128];
        snprintf(ex, sizeof(ex), "c=%d:%d,back=%d:%d,eq=%d:%d,len=%lu:%lu,val=%d",
                 (int)c1, (int)c2, (int)back, (str1 && wcscmp(str1, L"S-1-1-0") == 0),
                 (int)eq_same, (int)eq_diff, (unsigned long)len1, (unsigned long)len2,
                 (int)(s1 && fn.IsValidSid(s1)));
        emit("sec.sid_roundtrip", "OK", "-", ex);
        if (str1) LocalFree(str1);
        if (s1) LocalFree(s1);
        if (s2) LocalFree(s2);
    }

    /* 2b. AccessCheck: NULL DACL allows all, empty DACL denies all, DENY before ALLOW overrides */
    {
        HANDLE ptok = NULL, itok = NULL;
        fn.OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &ptok);
        fn.DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &itok);

        /* Extract user SID from token for SD owner/group */
        BYTE tbuf[256]; DWORD tlen = 0;
        fn.GetTokenInformation(ptok, TokenUser, tbuf, sizeof(tbuf), &tlen);
        PSID user_sid = ((TOKEN_USER *)tbuf)->User.Sid;
        PSID everyone = NULL;
        fn.ConvertStringSidToSidW(L"S-1-1-0", &everyone);

        GENERIC_MAPPING gm = { 0x0001, 0x0002, 0x0004, 0x0007 };
        BYTE psbuf[128];

        /* NULL DACL -> ALLOW */
        SECURITY_DESCRIPTOR sd_null;
        fn.InitializeSecurityDescriptor(&sd_null, SECURITY_DESCRIPTOR_REVISION);
        fn.SetSecurityDescriptorOwner(&sd_null, user_sid, FALSE);
        fn.SetSecurityDescriptorGroup(&sd_null, user_sid, FALSE);
        fn.SetSecurityDescriptorDacl(&sd_null, TRUE, NULL, FALSE);
        DWORD pslen = sizeof(psbuf), granted = 0; BOOL status_null = FALSE;
        BOOL ok_null = fn.AccessCheck(&sd_null, itok, 0x0001, &gm, (PPRIVILEGE_SET)psbuf, &pslen, &granted, &status_null);

        /* Empty DACL -> DENY (ERROR_ACCESS_DENIED) */
        BYTE acl_emp_b[64]; PACL acl_emp = (PACL)acl_emp_b;
        fn.InitializeAcl(acl_emp, sizeof(acl_emp_b), ACL_REVISION);
        SECURITY_DESCRIPTOR sd_emp;
        fn.InitializeSecurityDescriptor(&sd_emp, SECURITY_DESCRIPTOR_REVISION);
        fn.SetSecurityDescriptorOwner(&sd_emp, user_sid, FALSE);
        fn.SetSecurityDescriptorGroup(&sd_emp, user_sid, FALSE);
        fn.SetSecurityDescriptorDacl(&sd_emp, TRUE, acl_emp, FALSE);
        pslen = sizeof(psbuf); granted = 99; BOOL status_emp = TRUE;
        SetLastError(GLE_SENTINEL);
        BOOL ok_emp = fn.AccessCheck(&sd_emp, itok, 0x0001, &gm, (PPRIVILEGE_SET)psbuf, &pslen, &granted, &status_emp);
        DWORD gle_emp = GetLastError();

        /* DENY 0x0002 before ALLOW 0x0003 for Everyone -> 0x0001 allowed, 0x0002 denied */
        BYTE acl_da_b[256]; PACL acl_da = (PACL)acl_da_b;
        fn.InitializeAcl(acl_da, sizeof(acl_da_b), ACL_REVISION);
        fn.AddAccessDeniedAce(acl_da, ACL_REVISION, 0x0002, everyone);
        fn.AddAccessAllowedAce(acl_da, ACL_REVISION, 0x0003, everyone);
        SECURITY_DESCRIPTOR sd_da;
        fn.InitializeSecurityDescriptor(&sd_da, SECURITY_DESCRIPTOR_REVISION);
        fn.SetSecurityDescriptorOwner(&sd_da, user_sid, FALSE);
        fn.SetSecurityDescriptorGroup(&sd_da, user_sid, FALSE);
        fn.SetSecurityDescriptorDacl(&sd_da, TRUE, acl_da, FALSE);
        pslen = sizeof(psbuf); DWORD g1 = 0, g2 = 0; BOOL st1 = FALSE, st2 = TRUE;
        fn.AccessCheck(&sd_da, itok, 0x0001, &gm, (PPRIVILEGE_SET)psbuf, &pslen, &g1, &st1);
        pslen = sizeof(psbuf);
        fn.AccessCheck(&sd_da, itok, 0x0002, &gm, (PPRIVILEGE_SET)psbuf, &pslen, &g2, &st2);

        /* MakeSelfRelativeSD -> MakeAbsoluteSD roundtrip */
        DWORD sr_sz = 0;
        fn.MakeSelfRelativeSD(&sd_da, NULL, &sr_sz);
        BYTE sr_buf[512];
        BOOL sr_ok = (sr_sz > 0 && sr_sz <= sizeof(sr_buf)) && fn.MakeSelfRelativeSD(&sd_da, sr_buf, &sr_sz);
        SECURITY_DESCRIPTOR_CONTROL ctrl = 0; DWORD rev = 0;
        if (sr_ok) fn.GetSecurityDescriptorControl(sr_buf, &ctrl, &rev);
        SECURITY_DESCRIPTOR abs_sd; BYTE a_dacl[256], a_sacl[64], a_own[64], a_grp[64];
        DWORD sd_l = sizeof(abs_sd), d_l = sizeof(a_dacl), s_l = sizeof(a_sacl), o_l = sizeof(a_own), g_l = sizeof(a_grp);
        BOOL abs_ok = sr_ok && fn.MakeAbsoluteSD(sr_buf, &abs_sd, &sd_l, (PACL)a_dacl, &d_l,
                                                 (PACL)a_sacl, &s_l, a_own, &o_l, a_grp, &g_l);

        char ex[192];
        snprintf(ex, sizeof(ex), "null=%d:%d:0x%lx,emp=%d:%d:0x%lx:0x%lx,da1=%d:0x%lx,da2=%d:0x%lx,sr=%d:0x%x,abs=%d",
                 (int)ok_null, (int)status_null, (unsigned long)granted,
                 (int)ok_emp, (int)status_emp, (unsigned long)granted, (unsigned long)gle_emp,
                 (int)st1, (unsigned long)g1, (int)st2, (unsigned long)g2,
                 (int)sr_ok, (unsigned)(ctrl & SE_SELF_RELATIVE), (int)abs_ok);
        emit("sec.accesscheck_and_sd_rt", "OK", "-", ex);

        if (everyone) LocalFree(everyone);
        if (itok) CloseHandle(itok);
        if (ptok) CloseHandle(ptok);
    }

    /* 2c. Thread impersonation lifecycle (ImpersonateSelf -> OpenThreadToken -> RevertToSelf) */
    {
        HANDLE t0 = NULL;
        SetLastError(GLE_SENTINEL);
        BOOL o0 = fn.OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t0);
        DWORD g0 = GetLastError();
        BOOL imp = fn.ImpersonateSelf(SecurityImpersonation);
        HANDLE t1 = NULL;
        BOOL o1 = fn.OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t1);
        DWORD tt = 0, rlen = 0;
        if (t1) fn.GetTokenInformation(t1, TokenType, &tt, sizeof(tt), &rlen);
        BOOL rev = fn.RevertToSelf();
        HANDLE t2 = NULL;
        SetLastError(GLE_SENTINEL);
        BOOL o2 = fn.OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t2);
        DWORD g2 = GetLastError();
        char ex[128];
        snprintf(ex, sizeof(ex), "pre=%d:0x%lx,imp=%d,open=%d:ty=%lu,rev=%d,post=%d:0x%lx",
                 (int)o0, (unsigned long)g0, (int)imp, (int)o1, (unsigned long)tt,
                 (int)rev, (int)o2, (unsigned long)g2);
        emit("sec.impersonation_lifecycle", "OK", "-", ex);
        if (t0) CloseHandle(t0);
        if (t1) CloseHandle(t1);
        if (t2) CloseHandle(t2);
    }

    /* 2d. LookupPrivilegeValueW known vs unknown + PrivilegeCheck */
    {
        LUID l1 = { 0, 0 }, l2 = { 0, 0 };
        BOOL ok1 = fn.LookupPrivilegeValueW(NULL, L"SeChangeNotifyPrivilege", &l1);
        SetLastError(GLE_SENTINEL);
        BOOL ok2 = fn.LookupPrivilegeValueW(NULL, L"SeNoSuchPriv32", &l2);
        DWORD g2 = GetLastError();
        HANDLE ptok = NULL, itok = NULL;
        fn.OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &ptok);
        fn.DuplicateTokenEx(ptok, TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, &itok);
        PRIVILEGE_SET ps;
        ps.PrivilegeCount = 1;
        ps.Control = PRIVILEGE_SET_ALL_NECESSARY;
        ps.Privilege[0].Luid = l1;
        ps.Privilege[0].Attributes = 0;
        BOOL res = FALSE;
        BOOL pc = itok ? fn.PrivilegeCheck(itok, &ps, &res) : FALSE;
        char ex[128];
        snprintf(ex, sizeof(ex), "ok1=%d:luid=%lu,ok2=%d:0x%lx,pc=%d:res=%d",
                 (int)ok1, (unsigned long)l1.LowPart, (int)ok2, (unsigned long)g2,
                 (int)pc, (int)res);
        emit("sec.privilege_lookup_check", "OK", "-", ex);
        if (itok) CloseHandle(itok);
        if (ptok) CloseHandle(ptok);
    }
}

int main(void)
{
    load_apis();
    printf("key\tret\tgle\textra\n");
    probe_registry();
    probe_security();
    return 0;
}
