/*
 * Hunt-15 P4B Security/ETW/WMI/LSA/SAM/WinBio regression test:
 *   - H15H-1  (etw.cpp): EventSetInformation guest probing + off-lock traits snapshot
 *   - H15H-3  (wmi.cpp): Refresher::Refresh UnwindUndo (active_refreshers + COM refs) + VariantInit(&v)
 *   - H15H-5  (security_objects.cpp): SetPrivateObjectSecurityEx probes/flags/token + assign_sd NULL SACL priv
 *   - H15H-7  (security_access.cpp): NtDuplicateToken maps ERROR_PRIVILEGE_NOT_HELD -> STATUS_PRIVILEGE_NOT_HELD
 *   - H15H-8  (advapi32_ext.cpp): lsa_secret_obj granted access enforcement on Set/Query/Delete/QuerySD/SetSD
 *   - H15H-9  (advapi32_sec_audit_ext.cpp, security_access.cpp): SeAuditPrivilege + AUDIT_ALLOW_NO_PRIVILEGE
 *   - H15H-10 (samlib.cpp): Sam{Query,Set}SecurityObject access/priv, absolute SD, non-null owner/group
 *   - H15H-11 (winbio.cpp): WinBioAsyncEnumServiceProviders BspSchemaArray freed by WinBioFree(AsyncResult)
 *   - H15H-20 (wmi.cpp): ClassObject::CompareTo VT_I2 + VT_ARRAY|* (UI1/I4/BSTR) + VT_UNKNOWN
 *   - H15H-21 (wmi.cpp, wbemdisp.cpp): REFERENCES OF WQL + SWbemObjectSet deferred error propagation
 *   - H15H-22 (security_sd.cpp): ConvertStringSidToSid/LookupAccount{Sid,Name}{A,W} probes + UTF-8->UTF-16
 *   - H15H-26 (wbemdisp.cpp): SWbemObjectPath GetIDsOfNames/Invoke for SetAsClass/SetAsSingleton/Keys
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <sddl.h>
#include <objbase.h>
#include <oaidl.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((LONG)0x00000000L)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((LONG)0xC0000022L)
#endif
#ifndef STATUS_PRIVILEGE_NOT_HELD
#define STATUS_PRIVILEGE_NOT_HELD ((LONG)0xC0000061L)
#endif
#ifndef STATUS_INVALID_SECURITY_DESCR
#define STATUS_INVALID_SECURITY_DESCR ((LONG)0xC0000079L)
#endif
#ifndef STATUS_INVALID_OWNER
#define STATUS_INVALID_OWNER ((LONG)0xC000005AL)
#endif
#ifndef STATUS_INVALID_PRIMARY_GROUP
#define STATUS_INVALID_PRIMARY_GROUP ((LONG)0xC000005BL)
#endif
#ifndef AUDIT_ALLOW_NO_PRIVILEGE
#define AUDIT_ALLOW_NO_PRIVILEGE 0x1u
#endif
#ifndef SEF_AVOID_PRIVILEGE_CHECK
#define SEF_AVOID_PRIVILEGE_CHECK 0x08u
#endif
#ifndef SEF_AVOID_OWNER_CHECK
#define SEF_AVOID_OWNER_CHECK 0x10u
#endif
#ifndef WBEM_S_SAME
#define WBEM_S_SAME ((HRESULT)0)
#endif
#ifndef WBEM_S_DIFFERENT
#define WBEM_S_DIFFERENT ((HRESULT)0x40003)
#endif
#ifndef WBEM_FLAG_RETURN_IMMEDIATELY
#define WBEM_FLAG_RETURN_IMMEDIATELY 0x10
#endif

static void *g_noacc = NULL;
static void *g_ro_page = NULL;

#define SEH_CODE_H15H3 0xE0154003u
static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_tid = 0;
static volatile DWORD g_seh_want = 0;

static LONG CALLBACK h15h_veh(PEXCEPTION_POINTERS ep)
{
    if (GetCurrentThreadId() == g_seh_tid && g_seh_want != 0 &&
        ep->ExceptionRecord->ExceptionCode == g_seh_want) {
        g_seh_want = 0;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static BOOL set_priv_on_token(HANDLE tok, const WCHAR *name, BOOL enable)
{
    LUID luid;
    if (!LookupPrivilegeValueW(NULL, name, &luid)) return FALSE;
    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
    SetLastError(0);
    return AdjustTokenPrivileges(tok, FALSE, &tp, sizeof tp, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
}

static BOOL set_proc_priv(const WCHAR *name, BOOL enable)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return FALSE;
    BOOL ok = set_priv_on_token(tok, name, enable);
    CloseHandle(tok);
    return ok;
}

/* ================================================================== H15H-7: NtDuplicateToken */
static void test_h15h_7_nt_dup_token(void)
{
    typedef LONG (WINAPI *pfn_NtDuplicateToken)(HANDLE, ACCESS_MASK, void *, BOOLEAN, TOKEN_TYPE, PHANDLE);
    pfn_NtDuplicateToken pDup = (pfn_NtDuplicateToken)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDuplicateToken");
    CHECK(pDup != NULL, "H15H-7: NtDuplicateToken export");
    if (!pDup) return;

    set_proc_priv(L"SeSecurityPrivilege", FALSE);
    HANDLE htok = NULL, hdup = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &htok), "H15H-7: OpenProcessToken");
    if (htok) {
        LONG st = pDup(htok, ACCESS_SYSTEM_SECURITY | TOKEN_QUERY, NULL, FALSE, TokenPrimary, &hdup);
        CHECK(st == STATUS_PRIVILEGE_NOT_HELD && hdup == NULL,
              "H15H-7: NtDuplicateToken(ACCESS_SYSTEM_SECURITY) without priv st=0x%08lx (want 0xC0000061)",
              (unsigned long)st);
        if (hdup) CloseHandle(hdup);
        CloseHandle(htok);
    }
}

/* ================================================================== H15H-8: LSA secret access */
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } LSA_US_T;
typedef struct { ULONG Length; HANDLE RootDirectory; void *ObjectName; ULONG Attributes; void *SD; void *SQOS; } LSA_OA_T;

static void test_h15h_8_lsa_secret_access(void)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    typedef LONG (WINAPI *pOpenPol)(void *, LSA_OA_T *, ACCESS_MASK, PHANDLE);
    typedef LONG (WINAPI *pClose)(HANDLE);
    typedef LONG (WINAPI *pFreeMem)(void *);
    typedef LONG (WINAPI *pCreateSec)(HANDLE, LSA_US_T *, ACCESS_MASK, PHANDLE);
    typedef LONG (WINAPI *pOpenSec)(HANDLE, LSA_US_T *, ACCESS_MASK, PHANDLE);
    typedef LONG (WINAPI *pSetSec)(HANDLE, LSA_US_T *, LSA_US_T *);
    typedef LONG (WINAPI *pQuerySec)(HANDLE, void **, int64_t *, void **, int64_t *);
    typedef LONG (WINAPI *pDelete)(HANDLE);
    typedef LONG (WINAPI *pQuerySD)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR *);
    typedef LONG (WINAPI *pSetSD)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);

    pOpenPol   fnOpenPol = (pOpenPol)GetProcAddress(adv, "LsaOpenPolicy");
    pClose     fnClose   = (pClose)GetProcAddress(adv, "LsaClose");
    pFreeMem   fnFree    = (pFreeMem)GetProcAddress(adv, "LsaFreeMemory");
    pCreateSec fnCreate  = (pCreateSec)GetProcAddress(adv, "LsaCreateSecret");
    pOpenSec   fnOpen    = (pOpenSec)GetProcAddress(adv, "LsaOpenSecret");
    pSetSec    fnSet     = (pSetSec)GetProcAddress(adv, "LsaSetSecret");
    pQuerySec  fnQuery   = (pQuerySec)GetProcAddress(adv, "LsaQuerySecret");
    pDelete    fnDel     = (pDelete)GetProcAddress(adv, "LsaDelete");
    pQuerySD   fnQSD     = (pQuerySD)GetProcAddress(adv, "LsaQuerySecurityObject");
    pSetSD     fnSSD     = (pSetSD)GetProcAddress(adv, "LsaSetSecurityObject");
    CHECK(fnOpenPol && fnClose && fnFree && fnCreate && fnOpen && fnSet && fnQuery && fnDel && fnQSD && fnSSD,
          "H15H-8: LSA secret exports");
    if (!fnOpenPol || !fnCreate || !fnOpen || !fnSet || !fnQuery || !fnDel || !fnQSD || !fnSSD) return;

    LSA_OA_T oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    HANDLE pol = NULL;
    CHECK(fnOpenPol(NULL, &oa, 0x000F0FFFu, &pol) == 0 && pol, "H15H-8: LsaOpenPolicy");
    if (!pol) return;

    WCHAR sname[64];
    swprintf(sname, 64, L"L$H15H8Sec_%lu", (unsigned long)GetCurrentProcessId());
    LSA_US_T us_name = { (USHORT)(wcslen(sname) * 2), (USHORT)((wcslen(sname) + 1) * 2), sname };
    WCHAR v1[] = L"ValOne", v2[] = L"ValTwo";
    LSA_US_T us_v1 = { (USHORT)(wcslen(v1) * 2), (USHORT)((wcslen(v1) + 1) * 2), v1 };
    LSA_US_T us_v2 = { (USHORT)(wcslen(v2) * 2), (USHORT)((wcslen(v2) + 1) * 2), v2 };

    HANDLE h_all = NULL;
    CHECK(fnCreate(pol, &us_name, 0x000F0003u /* SECRET_ALL_ACCESS */, &h_all) == 0 && h_all, "H15H-8: LsaCreateSecret");
    CHECK(fnSet(h_all, &us_v1, NULL) == 0, "H15H-8: LsaSetSecret(h_all)");

    /* Restricted handle: SECRET_QUERY_VALUE (0x2) only */
    HANDLE h_q = NULL;
    CHECK(fnOpen(pol, &us_name, 0x00000002u, &h_q) == 0 && h_q, "H15H-8: LsaOpenSecret(QUERY)");
    if (h_q) {
        void *cur = NULL;
        CHECK(fnQuery(h_q, &cur, NULL, NULL, NULL) == 0 && cur != NULL, "H15H-8: Query on QUERY handle");
        if (cur) fnFree(cur);

        LONG st = fnSet(h_q, &us_v2, NULL);
        CHECK(st == STATUS_ACCESS_DENIED, "H15H-8: Set on QUERY handle st=0x%08lx (want C0000022)", (unsigned long)st);

        PSECURITY_DESCRIPTOR sd = NULL;
        st = fnQSD(h_q, OWNER_SECURITY_INFORMATION, &sd);
        CHECK(st == STATUS_ACCESS_DENIED && sd == NULL, "H15H-8: QuerySD without READ_CONTROL st=0x%08lx", (unsigned long)st);
        if (sd) fnFree(sd);

        PSECURITY_DESCRIPTOR valid_sd = NULL;
        CHECK(fnQSD(h_all, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &valid_sd) == 0 && valid_sd,
              "H15H-8: QuerySD on h_all");
        if (valid_sd) {
            st = fnSSD(h_q, DACL_SECURITY_INFORMATION, valid_sd);
            CHECK(st == STATUS_ACCESS_DENIED, "H15H-8: SetSD without WRITE_DAC st=0x%08lx", (unsigned long)st);
            fnFree(valid_sd);
        }

        st = fnDel(h_q);
        CHECK(st == STATUS_ACCESS_DENIED, "H15H-8: Delete without DELETE st=0x%08lx", (unsigned long)st);
        /* Handle must still be open after failed LsaDelete */
        cur = NULL;
        CHECK(fnQuery(h_q, &cur, NULL, NULL, NULL) == 0 && cur != NULL, "H15H-8: handle still valid after denied Delete");
        if (cur) fnFree(cur);
        fnClose(h_q);
    }

    /* Restricted handle: 0xF0000 (STANDARD_RIGHTS_REQUIRED, no SECRET_SET/QUERY) */
    HANDLE h_std = NULL;
    CHECK(fnOpen(pol, &us_name, 0x000F0000u, &h_std) == 0 && h_std, "H15H-8: LsaOpenSecret(0xF0000)");
    if (h_std) {
        void *cur = NULL;
        CHECK(fnSet(h_std, &us_v2, NULL) == STATUS_ACCESS_DENIED, "H15H-8: Set on 0xF0000 denied");
        CHECK(fnQuery(h_std, &cur, NULL, NULL, NULL) == STATUS_ACCESS_DENIED, "H15H-8: Query on 0xF0000 denied");
        if (cur) fnFree(cur);
        fnClose(h_std);
    }

    /* Restricted handle: SECRET_SET_VALUE (0x1) only */
    HANDLE h_s = NULL;
    CHECK(fnOpen(pol, &us_name, 0x00000001u, &h_s) == 0 && h_s, "H15H-8: LsaOpenSecret(SET)");
    if (h_s) {
        void *cur = NULL;
        CHECK(fnQuery(h_s, &cur, NULL, NULL, NULL) == STATUS_ACCESS_DENIED, "H15H-8: Query on SET handle denied");
        if (cur) fnFree(cur);
        CHECK(fnSet(h_s, &us_v2, NULL) == 0, "H15H-8: Set on SET handle ok");
        fnClose(h_s);
    }

    CHECK(fnDel(h_all) == 0, "H15H-8: Delete on h_all");
    fnClose(pol);
}

/* ================================================================== H15H-9: AuditAlarm SeAuditPrivilege */
static void test_h15h_9_audit_priv_impl(BOOL as_system)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    HMODULE nt  = GetModuleHandleA("ntdll.dll");

    typedef BOOL (WINAPI *pAcW)(LPCWSTR, LPVOID, LPCWSTR, LPCWSTR, PSECURITY_DESCRIPTOR, PSID, DWORD, AUDIT_EVENT_TYPE, DWORD, POBJECT_TYPE_LIST, DWORD, PGENERIC_MAPPING, BOOL, LPDWORD, LPBOOL, LPBOOL);
    typedef BOOL (WINAPI *pAcA)(LPCSTR, LPVOID, LPCSTR, LPCSTR, PSECURITY_DESCRIPTOR, PSID, DWORD, AUDIT_EVENT_TYPE, DWORD, POBJECT_TYPE_LIST, DWORD, PGENERIC_MAPPING, BOOL, LPDWORD, LPBOOL, LPBOOL);
    typedef BOOL (WINAPI *pRlW)(LPCWSTR, LPVOID, LPCWSTR, LPCWSTR, PSECURITY_DESCRIPTOR, PSID, DWORD, AUDIT_EVENT_TYPE, DWORD, POBJECT_TYPE_LIST, DWORD, PGENERIC_MAPPING, BOOL, LPDWORD, LPDWORD, LPBOOL);
    typedef BOOL (WINAPI *pRlA)(LPCSTR, LPVOID, LPCSTR, LPCSTR, PSECURITY_DESCRIPTOR, PSID, DWORD, AUDIT_EVENT_TYPE, DWORD, POBJECT_TYPE_LIST, DWORD, PGENERIC_MAPPING, BOOL, LPDWORD, LPDWORD, LPBOOL);
    typedef BOOL (WINAPI *pRlhW)(LPCWSTR, LPVOID, HANDLE, LPCWSTR, LPCWSTR, PSECURITY_DESCRIPTOR, PSID, DWORD, AUDIT_EVENT_TYPE, DWORD, POBJECT_TYPE_LIST, DWORD, PGENERIC_MAPPING, BOOL, LPDWORD, LPDWORD, LPBOOL);
    typedef BOOL (WINAPI *pRlhA)(LPCSTR, LPVOID, HANDLE, LPCSTR, LPCSTR, PSECURITY_DESCRIPTOR, PSID, DWORD, AUDIT_EVENT_TYPE, DWORD, POBJECT_TYPE_LIST, DWORD, PGENERIC_MAPPING, BOOL, LPDWORD, LPDWORD, LPBOOL);
    typedef LONG (WINAPI *pNtAc)(void *, HANDLE, void *, void *, PSECURITY_DESCRIPTOR, ACCESS_MASK, PGENERIC_MAPPING, BOOLEAN, PACCESS_MASK, PLONG, PBOOLEAN);
    typedef LONG (WINAPI *pNtAcBt)(void *, HANDLE, void *, void *, PSECURITY_DESCRIPTOR, PSID, ACCESS_MASK, ULONG, ULONG, POBJECT_TYPE_LIST, ULONG, PGENERIC_MAPPING, BOOLEAN, PACCESS_MASK, PLONG, PBOOLEAN);

    pAcW   fnAcW   = (pAcW)GetProcAddress(adv, "AccessCheckByTypeAndAuditAlarmW");
    pAcA   fnAcA   = (pAcA)GetProcAddress(adv, "AccessCheckByTypeAndAuditAlarmA");
    pRlW   fnRlW   = (pRlW)GetProcAddress(adv, "AccessCheckByTypeResultListAndAuditAlarmW");
    pRlA   fnRlA   = (pRlA)GetProcAddress(adv, "AccessCheckByTypeResultListAndAuditAlarmA");
    pRlhW  fnRlhW  = (pRlhW)GetProcAddress(adv, "AccessCheckByTypeResultListAndAuditAlarmByHandleW");
    pRlhA  fnRlhA  = (pRlhA)GetProcAddress(adv, "AccessCheckByTypeResultListAndAuditAlarmByHandleA");
    pNtAc   fnNtAc   = (pNtAc)GetProcAddress(nt, "NtAccessCheckAndAuditAlarm");
    pNtAcBt fnNtAcBt = (pNtAcBt)GetProcAddress(nt, "NtAccessCheckByTypeAndAuditAlarm");
    CHECK(fnAcW && fnAcA && fnRlW && fnRlA && fnRlhW && fnRlhA && fnNtAc && fnNtAcBt, "H15H-9: exports");
    if (!fnAcW || !fnNtAc || !fnNtAcBt) return;

    PSECURITY_DESCRIPTOR sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:SYG:SYD:(A;;0x00120089;;;WD)", SDDL_REVISION_1, &sd, NULL), "H15H-9: SD");
    GENERIC_MAPPING gm = { 0x00120089, 0x00120116, 0x001200A0, 0x001F01FF };
    GUID g0 = { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };
    OBJECT_TYPE_LIST otl = { 0, 0, &g0 };

    CHECK(ImpersonateSelf(SecurityImpersonation), "H15H-9: ImpersonateSelf");
    HANDLE htok = NULL;
    CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &htok) && htok, "H15H-9: OpenThreadToken");

    DWORD granted = 0, g_arr[1] = {0}, s_arr[1] = {0};
    BOOL acc_st = FALSE, gen_close = TRUE;
    LONG nt_acc = -1;
    BOOLEAN nt_gc = TRUE;

    if (!as_system) {
        /* Without SeAuditPrivilege and flags==0: all 8 must fail with ERROR_PRIVILEGE_NOT_HELD / STATUS_PRIVILEGE_NOT_HELD */
        SetLastError(0);
        CHECK(!fnAcW(L"Sub", NULL, L"T", L"N", sd, NULL, 0x20000, AuditEventObjectAccess, 0, &otl, 1, &gm, FALSE, &granted, &acc_st, &gen_close) &&
              GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "H15H-9: AcW flags=0 -> 1314 (got %lu)", GetLastError());
        SetLastError(0);
        CHECK(!fnAcA("Sub", NULL, "T", "N", sd, NULL, 0x20000, AuditEventObjectAccess, 0, &otl, 1, &gm, FALSE, &granted, &acc_st, &gen_close) &&
              GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "H15H-9: AcA flags=0 -> 1314 (got %lu)", GetLastError());
        SetLastError(0);
        CHECK(!fnRlW(L"Sub", NULL, L"T", L"N", sd, NULL, 0x20000, AuditEventObjectAccess, 0, &otl, 1, &gm, FALSE, g_arr, s_arr, &gen_close) &&
              GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "H15H-9: RlW flags=0 -> 1314 (got %lu)", GetLastError());
        SetLastError(0);
        CHECK(!fnRlA("Sub", NULL, "T", "N", sd, NULL, 0x20000, AuditEventObjectAccess, 0, &otl, 1, &gm, FALSE, g_arr, s_arr, &gen_close) &&
              GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "H15H-9: RlA flags=0 -> 1314 (got %lu)", GetLastError());
        SetLastError(0);
        CHECK(!fnRlhW(L"Sub", NULL, htok, L"T", L"N", sd, NULL, 0x20000, AuditEventObjectAccess, 0, &otl, 1, &gm, FALSE, g_arr, s_arr, &gen_close) &&
              GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "H15H-9: RlhW flags=0 -> 1314 (got %lu)", GetLastError());
        SetLastError(0);
        CHECK(!fnRlhA("Sub", NULL, htok, "T", "N", sd, NULL, 0x20000, AuditEventObjectAccess, 0, &otl, 1, &gm, FALSE, g_arr, s_arr, &gen_close) &&
              GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "H15H-9: RlhA flags=0 -> 1314 (got %lu)", GetLastError());

        LONG st = fnNtAc(NULL, NULL, NULL, NULL, sd, 0x20000, &gm, FALSE, &granted, &nt_acc, &nt_gc);
        CHECK(st == STATUS_PRIVILEGE_NOT_HELD, "H15H-9: NtAccessCheckAndAuditAlarm -> C0000061 (got 0x%08lx)", (unsigned long)st);
        st = fnNtAcBt(NULL, NULL, NULL, NULL, sd, NULL, 0x20000, 0, 0, &otl, 1, &gm, FALSE, &granted, &nt_acc, &nt_gc);
        CHECK(st == STATUS_PRIVILEGE_NOT_HELD, "H15H-9: NtAccessCheckByTypeAndAuditAlarm flags=0 -> C0000061 (got 0x%08lx)", (unsigned long)st);

        /* With AUDIT_ALLOW_NO_PRIVILEGE (0x1): ByType variants succeed */
        granted = 0; acc_st = FALSE;
        CHECK(fnAcW(L"Sub", NULL, L"T", L"N", sd, NULL, 0x20000, AuditEventObjectAccess, AUDIT_ALLOW_NO_PRIVILEGE, &otl, 1, &gm, FALSE, &granted, &acc_st, &gen_close) &&
              acc_st && granted == 0x20000, "H15H-9: AcW AUDIT_ALLOW_NO_PRIVILEGE");
        g_arr[0] = 0; s_arr[0] = 99;
        CHECK(fnRlhW(L"Sub", NULL, htok, L"T", L"N", sd, NULL, 0x20000, AuditEventObjectAccess, AUDIT_ALLOW_NO_PRIVILEGE, &otl, 1, &gm, FALSE, g_arr, s_arr, &gen_close) &&
              g_arr[0] == 0x20000 && s_arr[0] == 0, "H15H-9: RlhW AUDIT_ALLOW_NO_PRIVILEGE");
        granted = 0; nt_acc = -1;
        st = fnNtAcBt(NULL, NULL, NULL, NULL, sd, NULL, 0x20000, 0, AUDIT_ALLOW_NO_PRIVILEGE, &otl, 1, &gm, FALSE, &granted, &nt_acc, &nt_gc);
        CHECK(st == 0 && nt_acc == 0 && granted == 0x20000, "H15H-9: NtAcBt AUDIT_ALLOW_NO_PRIVILEGE st=0x%08lx", (unsigned long)st);
    } else {
        /* Running as SYSTEM (holds SeAuditPrivilege enabled): flags==0 succeeds! */
        granted = 0; acc_st = FALSE;
        CHECK(fnAcW(L"Sub", NULL, L"T", L"N", sd, NULL, 0x20000, AuditEventObjectAccess, 0, &otl, 1, &gm, FALSE, &granted, &acc_st, &gen_close) &&
              acc_st && granted == 0x20000, "H15H-9(SYSTEM): AcW flags=0");
        granted = 0; nt_acc = -1;
        LONG st = fnNtAc(NULL, NULL, NULL, NULL, sd, 0x20000, &gm, FALSE, &granted, &nt_acc, &nt_gc);
        CHECK(st == 0 && nt_acc == 0 && granted == 0x20000, "H15H-9(SYSTEM): NtAc st=0x%08lx", (unsigned long)st);
        granted = 0; nt_acc = -1;
        st = fnNtAcBt(NULL, NULL, NULL, NULL, sd, NULL, 0x20000, 0, 0, &otl, 1, &gm, FALSE, &granted, &nt_acc, &nt_gc);
        CHECK(st == 0 && nt_acc == 0 && granted == 0x20000, "H15H-9(SYSTEM): NtAcBt flags=0 st=0x%08lx", (unsigned long)st);
    }

    if (htok) CloseHandle(htok);
    RevertToSelf();
    LocalFree(sd);
}

static void test_h15h_9_audit_priv(void)
{
    test_h15h_9_audit_priv_impl(FALSE);

    /* Spawn SYSTEM child to verify positive path with SeAuditPrivilege */
    HANDLE stok = NULL;
    STARTUPINFOA si; memset(&si, 0, sizeof si); si.cb = sizeof si;
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);
    char self[MAX_PATH], cmd[] = "test_h15h_sec_1440.exe as_system";
    DWORD code = 99;
    GetModuleFileNameA(NULL, self, sizeof self);
    if (LogonUserA("SYSTEM", "NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &stok) && stok) {
        CHECK(CreateProcessAsUserA(stok, self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
              "H15H-9: CreateProcessAsUser(SYSTEM)");
        if (pi.hProcess) {
            CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0 &&
                  GetExitCodeProcess(pi.hProcess, &code) && code == 0,
                  "H15H-9: SYSTEM child exit=%lu", (unsigned long)code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(stok);
    }
}

/* ================================================================== H15H-10: SAM security object */
static void test_h15h_10_sam_sec(void)
{
    HMODULE sam = LoadLibraryA("samlib.dll");
    CHECK(sam != NULL, "H15H-10: load samlib.dll");
    if (!sam) return;
    typedef LONG (WINAPI *pConn)(void *, PHANDLE, ACCESS_MASK, void *);
    typedef LONG (WINAPI *pClose)(HANDLE);
    typedef LONG (WINAPI *pFree)(void *);
    typedef LONG (WINAPI *pQSec)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR *);
    typedef LONG (WINAPI *pSSec)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
    pConn  fnConn  = (pConn)GetProcAddress(sam, "SamConnect");
    pClose fnClose = (pClose)GetProcAddress(sam, "SamCloseHandle");
    pFree  fnFree  = (pFree)GetProcAddress(sam, "SamFreeMemory");
    pQSec  fnQSec  = (pQSec)GetProcAddress(sam, "SamQuerySecurityObject");
    pSSec  fnSSec  = (pSSec)GetProcAddress(sam, "SamSetSecurityObject");
    CHECK(fnConn && fnClose && fnFree && fnQSec && fnSSec, "H15H-10: SAM exports");
    if (!fnConn || !fnQSec || !fnSSec) { FreeLibrary(sam); return; }

    set_proc_priv(L"SeSecurityPrivilege", FALSE);

    /* 1. Restricted handle: SAM_SERVER_CONNECT (0x1) only -> no READ_CONTROL */
    HANDLE h_min = NULL;
    CHECK(fnConn(NULL, &h_min, 0x00000001u, NULL) == 0 && h_min, "H15H-10: SamConnect(0x1)");
    if (h_min) {
        PSECURITY_DESCRIPTOR sd = NULL;
        LONG st = fnQSec(h_min, OWNER_SECURITY_INFORMATION, &sd);
        CHECK(st == STATUS_ACCESS_DENIED && sd == NULL, "H15H-10: Query without READ_CONTROL st=0x%08lx", (unsigned long)st);
        if (sd) fnFree(sd);
        fnClose(h_min);
    }

    /* 2. READ_CONTROL only: Query(OWNER|DACL) ok, Query(SACL) & Set(DACL) denied */
    HANDLE h_ro = NULL;
    CHECK(fnConn(NULL, &h_ro, READ_CONTROL, NULL) == 0 && h_ro, "H15H-10: SamConnect(READ_CONTROL)");
    if (h_ro) {
        PSECURITY_DESCRIPTOR sd = NULL;
        CHECK(fnQSec(h_ro, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &sd) == 0 && sd, "H15H-10: Query(OWNER|DACL) on READ_CONTROL");
        PSECURITY_DESCRIPTOR sacl_sd = NULL;
        CHECK(fnQSec(h_ro, SACL_SECURITY_INFORMATION, &sacl_sd) == STATUS_ACCESS_DENIED && sacl_sd == NULL, "H15H-10: Query(SACL) denied without ACCESS_SYSTEM_SECURITY");
        if (sacl_sd) fnFree(sacl_sd);
        if (sd) {
            CHECK(fnSSec(h_ro, DACL_SECURITY_INFORMATION, sd) == STATUS_ACCESS_DENIED, "H15H-10: Set(DACL) denied without WRITE_DAC");
            fnFree(sd);
        }
        fnClose(h_ro);
    }

    /* 3. ACCESS_SYSTEM_SECURITY without SeSecurityPrivilege -> STATUS_PRIVILEGE_NOT_HELD */
    HANDLE h_sacl = NULL;
    LONG st_priv = fnConn(NULL, &h_sacl, ACCESS_SYSTEM_SECURITY | READ_CONTROL, NULL);
    CHECK(st_priv == STATUS_PRIVILEGE_NOT_HELD && h_sacl == NULL,
          "H15H-10: SamConnect(ACCESS_SYSTEM_SECURITY) without priv st=0x%08lx", (unsigned long)st_priv);
    if (h_sacl) fnClose(h_sacl);

    /* 4. Full handle: absolute SD accepted, NULL owner/group rejected without wiping stored SD */
    HANDLE h_all = NULL;
    CHECK(fnConn(NULL, &h_all, 0x000F003Fu, NULL) == 0 && h_all, "H15H-10: SamConnect(ALL)");
    if (h_all) {
        SECURITY_DESCRIPTOR abs_sd;
        CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION), "H15H-10: InitSD");
        CHECK(SetSecurityDescriptorDacl(&abs_sd, TRUE, NULL, FALSE), "H15H-10: SetDacl(abs)");
        LONG st = fnSSec(h_all, DACL_SECURITY_INFORMATION, &abs_sd);
        CHECK(st == 0, "H15H-10: SamSetSecurityObject accepts absolute SD (st=0x%08lx)", (unsigned long)st);

        /* NULL owner must fail and NOT erase stored owner */
        st = fnSSec(h_all, OWNER_SECURITY_INFORMATION, &abs_sd);
        CHECK(st == STATUS_INVALID_SECURITY_DESCR || st == STATUS_INVALID_OWNER,
              "H15H-10: Set(OWNER) with NULL owner rejected (st=0x%08lx)", (unsigned long)st);
        PSECURITY_DESCRIPTOR qsd = NULL;
        CHECK(fnQSec(h_all, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION, &qsd) == 0 && qsd, "H15H-10: Query after NULL owner");
        if (qsd) {
            PSID own = NULL, grp = NULL; BOOL def = FALSE;
            CHECK(GetSecurityDescriptorOwner(qsd, &own, &def) && own != NULL, "H15H-10: stored owner intact");
            CHECK(GetSecurityDescriptorGroup(qsd, &grp, &def) && grp != NULL, "H15H-10: stored group intact");
            fnFree(qsd);
        }

        /* NULL group must fail and NOT erase stored group */
        st = fnSSec(h_all, GROUP_SECURITY_INFORMATION, &abs_sd);
        CHECK(st == STATUS_INVALID_SECURITY_DESCR || st == STATUS_INVALID_PRIMARY_GROUP,
              "H15H-10: Set(GROUP) with NULL group rejected (st=0x%08lx)", (unsigned long)st);

        /* SACL set without ACCESS_SYSTEM_SECURITY / SeSecurityPrivilege -> denied */
        st = fnSSec(h_all, SACL_SECURITY_INFORMATION, &abs_sd);
        CHECK(st == STATUS_ACCESS_DENIED || st == STATUS_PRIVILEGE_NOT_HELD,
              "H15H-10: Set(SACL) without priv/right denied (st=0x%08lx)", (unsigned long)st);

        /* Review follow-up: SamCreateUser2/Group/AliasInDomain with ACCESS_SYSTEM_SECURITY without priv must fail cleanly without bumping DomainModifiedCount or creating object */
        typedef struct { ULONG RelativeId; LSA_US_T Name; } SAM_RID_ENUM_T;
        typedef struct { int64_t DomainModifiedCount; int64_t CreationTime; } SAM_DOM_MOD_T;
        typedef LONG (WINAPI *pEnumDom)(HANDLE, ULONG *, void **, ULONG, ULONG *);
        typedef LONG (WINAPI *pLookupDom)(HANDLE, LSA_US_T *, void **);
        typedef LONG (WINAPI *pOpenDom)(HANDLE, ACCESS_MASK, void *, PHANDLE);
        typedef LONG (WINAPI *pQueryDom)(HANDLE, ULONG, void **);
        typedef LONG (WINAPI *pCreateUser2)(HANDLE, LSA_US_T *, ULONG, ACCESS_MASK, PHANDLE, ULONG *, ULONG *);
        typedef LONG (WINAPI *pCreateGrp)(HANDLE, LSA_US_T *, ACCESS_MASK, PHANDLE, ULONG *);
        typedef LONG (WINAPI *pCreateAli)(HANDLE, LSA_US_T *, ACCESS_MASK, PHANDLE, ULONG *);
        typedef LONG (WINAPI *pDelUser)(HANDLE);
        pEnumDom     fnEnumDom  = (pEnumDom)GetProcAddress(sam, "SamEnumerateDomainsInSamServer");
        pLookupDom   fnLookDom  = (pLookupDom)GetProcAddress(sam, "SamLookupDomainInSamServer");
        pOpenDom     fnOpenDom  = (pOpenDom)GetProcAddress(sam, "SamOpenDomain");
        pQueryDom    fnQDom     = (pQueryDom)GetProcAddress(sam, "SamQueryInformationDomain");
        pCreateUser2 fnCUser2   = (pCreateUser2)GetProcAddress(sam, "SamCreateUser2InDomain");
        pCreateGrp   fnCGrp     = (pCreateGrp)GetProcAddress(sam, "SamCreateGroupInDomain");
        pCreateAli   fnCAli     = (pCreateAli)GetProcAddress(sam, "SamCreateAliasInDomain");
        pDelUser     fnDelU     = (pDelUser)GetProcAddress(sam, "SamDeleteUser");
        if (fnEnumDom && fnLookDom && fnOpenDom && fnQDom && fnCUser2 && fnCGrp && fnCAli && fnDelU) {
            ULONG ctx = 0, cnt = 0;
            SAM_RID_ENUM_T *doms = NULL;
            if (fnEnumDom(h_all, &ctx, (void **)&doms, 65536, &cnt) == 0 && doms && cnt > 0) {
                void *dsid = NULL;
                if (fnLookDom(h_all, &doms[0].Name, &dsid) == 0 && dsid) {
                    HANDLE hdom = NULL;
                    if (fnOpenDom(h_all, 0x000F07FFu, dsid, &hdom) == 0 && hdom) {
                        SAM_DOM_MOD_T *m0 = NULL, *m1 = NULL;
                        CHECK(fnQDom(hdom, 8, (void **)&m0) == 0 && m0, "H15H-10: QueryDomMod before");
                        int64_t before_mod = m0 ? m0->DomainModifiedCount : -1;
                        if (m0) fnFree(m0);

                        WCHAR uname[] = L"H15H10NoPrivU", gname[] = L"H15H10NoPrivG", aname[] = L"H15H10NoPrivA";
                        LSA_US_T us_u = { (USHORT)(wcslen(uname) * 2), (USHORT)((wcslen(uname) + 1) * 2), uname };
                        LSA_US_T us_g = { (USHORT)(wcslen(gname) * 2), (USHORT)((wcslen(gname) + 1) * 2), gname };
                        LSA_US_T us_a = { (USHORT)(wcslen(aname) * 2), (USHORT)((wcslen(aname) + 1) * 2), aname };
                        HANDLE hu = NULL, hg = NULL, ha = NULL;
                        ULONG ga = 0, rid = 0;
                        CHECK(fnCUser2(hdom, &us_u, 0x10, ACCESS_SYSTEM_SECURITY | 0x000F07FFu, &hu, &ga, &rid) == STATUS_PRIVILEGE_NOT_HELD && !hu && !rid,
                              "H15H-10: CreateUser2(ACCESS_SYSTEM_SECURITY) without priv -> C0000061");
                        CHECK(fnCGrp(hdom, &us_g, ACCESS_SYSTEM_SECURITY | 0x000F001Fu, &hg, &rid) == STATUS_PRIVILEGE_NOT_HELD && !hg && !rid,
                              "H15H-10: CreateGroup(ACCESS_SYSTEM_SECURITY) without priv -> C0000061");
                        CHECK(fnCAli(hdom, &us_a, ACCESS_SYSTEM_SECURITY | 0x000F001Fu, &ha, &rid) == STATUS_PRIVILEGE_NOT_HELD && !ha && !rid,
                              "H15H-10: CreateAlias(ACCESS_SYSTEM_SECURITY) without priv -> C0000061");

                        CHECK(fnQDom(hdom, 8, (void **)&m1) == 0 && m1 && m1->DomainModifiedCount == before_mod,
                              "H15H-10: DomainModifiedCount unchanged after failed creates (%lld vs %lld)",
                              m1 ? (long long)m1->DomainModifiedCount : -1LL, (long long)before_mod);
                        if (m1) fnFree(m1);

                        /* Verify user was not created: normal create with same name succeeds */
                        CHECK(fnCUser2(hdom, &us_u, 0x10, 0x000F07FFu, &hu, &ga, &rid) == 0 && hu && rid,
                              "H15H-10: normal CreateUser2 succeeds after denied attempt");
                        if (hu) fnDelU(hu);
                        fnClose(hdom);
                    }
                    fnFree(dsid);
                }
                fnFree(doms);
            }
        }

        fnClose(h_all);
    }
    FreeLibrary(sam);
}

/* ================================================================== H15H-11: WinBio async leak */
typedef struct {
    ULONG SessionHandle;
    ULONG Operation;
    ULONGLONG SequenceNumber;
    LONGLONG TimeStamp;
    HRESULT ApiStatus;
    ULONG UnitId;
    void *UserData;
    union {
        struct { SIZE_T BspCount; void *BspSchemaArray; } EnumServiceProviders;
        ULONGLONG Align8;
        BYTE Raw[128];
    } Parameters;
} WB_ASYNC_RES_H15;

static HRESULT (WINAPI *g_wb_free)(void *) = NULL;
static void *g_wb_saved_bsp = NULL;
static int g_wb_free_child_first = 0;
static HRESULT g_wb_child_free_hr = E_FAIL;

static void WINAPI h15h11_wb_cb(WB_ASYNC_RES_H15 *res)
{
    if (res && res->Operation == 20 && res->Parameters.EnumServiceProviders.BspCount == 1) {
        g_wb_saved_bsp = res->Parameters.EnumServiceProviders.BspSchemaArray;
        if (g_wb_free_child_first && g_wb_saved_bsp) {
            g_wb_child_free_hr = g_wb_free(g_wb_saved_bsp);
        }
    }
    if (res) g_wb_free(res);
}

static void test_h15h_11_winbio_leak(void)
{
    HMODULE wb = LoadLibraryA("winbio.dll");
    CHECK(wb != NULL, "H15H-11: load winbio.dll");
    if (!wb) return;
    typedef HRESULT (WINAPI *pOpenFw)(ULONG, HWND, UINT, void *, void *, BOOL, ULONG *);
    typedef HRESULT (WINAPI *pEnumBsp)(ULONG, ULONG);
    typedef HRESULT (WINAPI *pCloseFw)(ULONG);
    pOpenFw  fnOpen  = (pOpenFw)GetProcAddress(wb, "WinBioAsyncOpenFramework");
    pEnumBsp fnEnum  = (pEnumBsp)GetProcAddress(wb, "WinBioAsyncEnumServiceProviders");
    pCloseFw fnClose = (pCloseFw)GetProcAddress(wb, "WinBioCloseFramework");
    g_wb_free = (HRESULT (WINAPI *)(void *))GetProcAddress(wb, "WinBioFree");
    CHECK(fnOpen && fnEnum && fnClose && g_wb_free, "H15H-11: winbio exports");
    if (!fnOpen || !fnEnum || !fnClose || !g_wb_free) { FreeLibrary(wb); return; }

    ULONG fh = 0;
    CHECK(fnOpen(1, NULL, 0, (void *)h15h11_wb_cb, NULL, FALSE, &fh) == S_OK && fh, "H15H-11: AsyncOpenFramework");
    if (fh) {
        /* Case 1: MSDN single WinBioFree(res) must also release BspSchemaArray */
        g_wb_saved_bsp = NULL;
        g_wb_free_child_first = 0;
        CHECK(fnEnum(fh, 8 /* WINBIO_TYPE_FINGERPRINT */) == S_OK && g_wb_saved_bsp != NULL,
              "H15H-11: AsyncEnumServiceProviders");
        if (g_wb_saved_bsp) {
            HRESULT hr = g_wb_free(g_wb_saved_bsp);
            CHECK(hr == E_INVALIDARG,
                  "H15H-11: BspSchemaArray must already be freed by WinBioFree(res) (got hr=0x%08lx)", (unsigned long)hr);
        }

        /* Case 2: Caller freeing BspSchemaArray then res must succeed without double-free */
        g_wb_saved_bsp = NULL;
        g_wb_free_child_first = 1;
        g_wb_child_free_hr = E_FAIL;
        CHECK(fnEnum(fh, 8) == S_OK && g_wb_saved_bsp != NULL && g_wb_child_free_hr == S_OK,
              "H15H-11: child-then-parent free works (hr=0x%08lx)", (unsigned long)g_wb_child_free_hr);
        if (g_wb_saved_bsp) {
            CHECK(g_wb_free(g_wb_saved_bsp) == E_INVALIDARG, "H15H-11: second free of BspSchemaArray -> E_INVALIDARG");
        }
        fnClose(fh);
    }
    FreeLibrary(wb);
}

/* ================================================================== H15H-3: WMI Refresher::Refresh */
typedef struct FakeChildRef {
    void **vtbl;
    LONG refs;
    int throw_next;
    int calls;
} FakeChildRef;

static HRESULT WINAPI fcr_qi(FakeChildRef *self, REFIID iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    *out = self;
    InterlockedIncrement(&self->refs);
    return S_OK;
}
static ULONG WINAPI fcr_addref(FakeChildRef *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI fcr_release(FakeChildRef *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI fcr_refresh(FakeChildRef *self, LONG flags)
{
    (void)flags;
    self->calls++;
    if (self->throw_next) RaiseException(SEH_CODE_H15H3, 0, 0, NULL);
    return S_OK;
}
static void *g_fcr_vtbl[4] = { (void *)fcr_qi, (void *)fcr_addref, (void *)fcr_release, (void *)fcr_refresh };

/* Custom IWbemClassObject + IWbemServices to test uninitialized VARIANT v & SEH unwind in Next() */
typedef struct FakeObj {
    void **vtbl;
    LONG refs;
    int next_step;
    int throw_in_next;
    int saw_non_empty_vt;
    VARTYPE seen_vt;
} FakeObj;

static HRESULT WINAPI fo_qi(FakeObj *s, REFIID i, void **o) { (void)i; *o = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG WINAPI fo_ar(FakeObj *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fo_rel(FakeObj *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fo_stub(FakeObj *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fo_put(FakeObj *s, LPCWSTR n, LONG f, VARIANT *v, LONG c) { (void)s; (void)n; (void)f; (void)v; (void)c; return S_OK; }
static HRESULT WINAPI fo_begin(FakeObj *s, LONG f) { (void)f; s->next_step = 0; return S_OK; }
static HRESULT WINAPI fo_next(FakeObj *s, LONG f, BSTR *pn, VARIANT *v, LONG *cim, LONG *fl)
{
    (void)f; (void)fl;
    if (s->throw_in_next) RaiseException(SEH_CODE_H15H3, 0, 0, NULL);
    if (s->next_step == 0) {
        s->next_step = 1;
        if (v) {
            s->seen_vt = v->vt;
            if (v->vt != VT_EMPTY) s->saw_non_empty_vt = 1;
            /* Intentionally do NOT write *v: Refresh must have VariantInit(&v) so VariantClear is safe */
        }
        if (pn) *pn = SysAllocString(L"TestProp");
        if (cim) *cim = 0;
        return S_OK;
    }
    return WBEM_S_NO_MORE_DATA;
}
static HRESULT WINAPI fo_end(FakeObj *s) { (void)s; return S_OK; }

static void *g_fo_vtbl[25] = {
    (void *)fo_qi, (void *)fo_ar, (void *)fo_rel,
    (void *)fo_stub, (void *)fo_stub, (void *)fo_put, /* 3..5 */
    (void *)fo_stub, (void *)fo_stub, (void *)fo_begin, (void *)fo_next, (void *)fo_end, /* 6..10 */
    (void *)fo_stub, (void *)fo_stub, (void *)fo_stub, (void *)fo_stub, (void *)fo_stub,
    (void *)fo_stub, (void *)fo_stub, (void *)fo_stub, (void *)fo_stub, (void *)fo_stub,
    (void *)fo_stub, (void *)fo_stub, (void *)fo_stub, (void *)fo_stub
};

typedef struct FakeSvc {
    void **vtbl;
    LONG refs;
    FakeObj *target_obj;
    FakeObj *fresh_obj;
    int get_calls;
} FakeSvc;

static HRESULT WINAPI fs_qi(FakeSvc *s, REFIID i, void **o) { (void)i; *o = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG WINAPI fs_ar(FakeSvc *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fs_rel(FakeSvc *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fs_stub(FakeSvc *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fs_getobj(FakeSvc *s, const BSTR path, LONG fl, IWbemContext *ctx, IWbemClassObject **out, IWbemCallResult **res)
{
    (void)path; (void)fl; (void)ctx; (void)res;
    s->get_calls++;
    FakeObj *ret = (s->get_calls == 1) ? s->target_obj : s->fresh_obj;
    InterlockedIncrement(&ret->refs);
    *out = (IWbemClassObject *)ret;
    return S_OK;
}
static void *g_fs_vtbl[22] = {
    (void *)fs_qi, (void *)fs_ar, (void *)fs_rel,
    (void *)fs_stub, (void *)fs_stub, (void *)fs_stub, (void *)fs_getobj, /* 3..6 */
    (void *)fs_stub, (void *)fs_stub, (void *)fs_stub, (void *)fs_stub, (void *)fs_stub,
    (void *)fs_stub, (void *)fs_stub, (void *)fs_stub, (void *)fs_stub, (void *)fs_stub,
    (void *)fs_stub, (void *)fs_stub, (void *)fs_stub, (void *)fs_stub, (void *)fs_stub
};

static __attribute__((noinline)) void dirty_stack(void)
{
    volatile unsigned char buf[2048];
    for (size_t i = 0; i < sizeof buf; i++) buf[i] = 0x55;
}

static void test_h15h_3_wmi_refresher(void)
{
    static const CLSID CLSID_WbemRefresher_t = { 0xc71566f2, 0x561e, 0x11d1, { 0xad,0x87,0x00,0xc0,0x4f,0xd8,0xfd,0xff } };
    static const IID IID_IWbemRefresher_t = { 0x49353c99, 0x516b, 0x11d1, { 0xae,0xa6,0x00,0xc0,0x4f,0xb6,0x88,0x20 } };
    static const IID IID_IWbemConfigureRefresher_t = { 0x49353c92, 0x516b, 0x11d1, { 0xae,0xa6,0x00,0xc0,0x4f,0xb6,0x88,0x20 } };

    IWbemRefresher *ref = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemRefresher_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemRefresher_t, (void **)&ref);
    CHECK(hr == S_OK && ref != NULL, "H15H-3: CoCreateInstance(WbemRefresher) hr=0x%08lx", (unsigned long)hr);
    if (!ref) return;

    IWbemConfigureRefresher *cfg = NULL;
    hr = IWbemRefresher_QueryInterface(ref, &IID_IWbemConfigureRefresher_t, (void **)&cfg);
    CHECK(hr == S_OK && cfg != NULL, "H15H-3: QI IWbemConfigureRefresher");
    if (!cfg) { IWbemRefresher_Release(ref); return; }

    /* Subtest A: SEH unwind in child refresher must pop active_refreshers & release COM refs */
    FakeChildRef child = { g_fcr_vtbl, 1, 1, 0 };
    LONG cid = 0;
    hr = IWbemConfigureRefresher_AddRefresher(cfg, (IWbemRefresher *)&child, 0, &cid);
    CHECK(hr == S_OK, "H15H-3: AddRefresher hr=0x%08lx", (unsigned long)hr);

    g_seh_tid = GetCurrentThreadId();
    g_seh_want = SEH_CODE_H15H3;
    int caught = 0;
    if (setjmp(g_seh_jmp) == 0) {
        IWbemRefresher_Refresh(ref, 0);
    } else {
        caught = 1;
    }
    g_seh_want = 0;
    CHECK(caught == 1 && child.calls == 1, "H15H-3: child threw SEH (caught=%d calls=%d)", caught, child.calls);

    child.throw_next = 0;
    child.calls = 0;
    hr = IWbemRefresher_Refresh(ref, 0);
    CHECK(hr == S_OK && child.calls == 1,
          "H15H-3: Refresh after SEH unwind must run child (hr=0x%08lx calls=%d)", (unsigned long)hr, child.calls);

    CHECK(IWbemConfigureRefresher_Remove(cfg, cid, 0) == S_OK, "H15H-3: Remove child");
    CHECK(child.refs == 1, "H15H-3: child refcount not leaked (refs=%ld)", (long)child.refs);

    /* Subtest B: uninitialized VARIANT v in Refresh + SEH unwind in fresh->Next */
    FakeObj target_obj = { g_fo_vtbl, 1, 0, 0, 0, 0 };
    FakeObj fresh_obj  = { g_fo_vtbl, 1, 0, 0, 0, 0 };
    FakeSvc fake_svc   = { g_fs_vtbl, 1, &target_obj, &fresh_obj, 0 };
    IWbemClassObject *added = NULL;
    LONG oid = 0;
    hr = IWbemConfigureRefresher_AddObjectByPath(cfg, (IWbemServices *)&fake_svc, L"FakeClass.Id=1", 0, NULL, &added, &oid);
    CHECK(hr == S_OK && added != NULL, "H15H-3: AddObjectByPath hr=0x%08lx", (unsigned long)hr);
    if (added) IWbemClassObject_Release(added);

    dirty_stack();
    hr = IWbemRefresher_Refresh(ref, 0);
    CHECK(hr == S_OK && !fresh_obj.saw_non_empty_vt,
          "H15H-3: Refresh must VariantInit(&v) before Next (saw_non_empty=%d vt=0x%x)",
          fresh_obj.saw_non_empty_vt, (unsigned)fresh_obj.seen_vt);
    CHECK(fresh_obj.refs == 1, "H15H-3: fresh_obj released after normal Refresh (refs=%ld)", (long)fresh_obj.refs);

    /* SEH unwind inside fresh->Next must release fresh_obj and pop active_refreshers */
    fresh_obj.throw_in_next = 1;
    g_seh_want = SEH_CODE_H15H3;
    caught = 0;
    if (setjmp(g_seh_jmp) == 0) {
        IWbemRefresher_Refresh(ref, 0);
    } else {
        caught = 1;
    }
    g_seh_want = 0;
    CHECK(caught == 1, "H15H-3: fresh->Next threw SEH");
    CHECK(fresh_obj.refs == 1, "H15H-3: fresh_obj released on SEH unwind (refs=%ld)", (long)fresh_obj.refs);

    fresh_obj.throw_in_next = 0;
    int prev_gets = fake_svc.get_calls;
    hr = IWbemRefresher_Refresh(ref, 0);
    CHECK(hr == S_OK && fake_svc.get_calls == prev_gets + 1, "H15H-3: Refresh runs after Next SEH unwind");

    CHECK(IWbemConfigureRefresher_Remove(cfg, oid, 0) == S_OK, "H15H-3: Remove obj");
    CHECK(fake_svc.refs == 1 && target_obj.refs == 1,
          "H15H-3: fake_svc/target_obj not leaked (svc=%ld tgt=%ld)", (long)fake_svc.refs, (long)target_obj.refs);

    IWbemConfigureRefresher_Release(cfg);
    ULONG rem = IWbemRefresher_Release(ref);
    CHECK(rem == 0, "H15H-3: Refresher final refcount == 0 (got %lu)", (unsigned long)rem);
}

/* ================================================================== H15H-20: WMI CompareTo */
static VARIANT make_i4_arr(LONG a, LONG b)
{
    VARIANT v; VariantInit(&v);
    SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 2);
    LONG i0 = 0, i1 = 1;
    SafeArrayPutElement(sa, &i0, &a);
    SafeArrayPutElement(sa, &i1, &b);
    v.vt = VT_ARRAY | VT_I4;
    v.parray = sa;
    return v;
}

static VARIANT make_u8_arr(BYTE a, BYTE b)
{
    VARIANT v; VariantInit(&v);
    SAFEARRAY *sa = SafeArrayCreateVector(VT_UI1, 0, 2);
    LONG i0 = 0, i1 = 1;
    SafeArrayPutElement(sa, &i0, &a);
    SafeArrayPutElement(sa, &i1, &b);
    v.vt = VT_ARRAY | VT_UI1;
    v.parray = sa;
    return v;
}

static VARIANT make_bstr_arr(const WCHAR *a, const WCHAR *b)
{
    VARIANT v; VariantInit(&v);
    SAFEARRAY *sa = SafeArrayCreateVector(VT_BSTR, 0, 2);
    LONG i0 = 0, i1 = 1;
    BSTR ba = SysAllocString(a), bb = SysAllocString(b);
    SafeArrayPutElement(sa, &i0, ba);
    SafeArrayPutElement(sa, &i1, bb);
    SysFreeString(ba); SysFreeString(bb);
    v.vt = VT_ARRAY | VT_BSTR;
    v.parray = sa;
    return v;
}

static void test_h15h_20_wmi_compareto(void)
{
    static const CLSID CLSID_WbemLocator_t = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };
    static const IID IID_IWbemLocator_t = { 0xdc12a687, 0x737f, 0x11cf, { 0x88,0x4d,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };

    IWbemLocator *loc = NULL;
    IWbemServices *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_t, (void **)&loc);
    CHECK(hr == S_OK && loc, "H15H-20: WbemLocator");
    if (!loc) return;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc, "H15H-20: ConnectServer");
    if (!svc) { IWbemLocator_Release(loc); return; }

    BSTR path = SysAllocString(L"Win32_OperatingSystem=@");
    IWbemClassObject *o1 = NULL, *o2 = NULL;
    hr = IWbemServices_GetObject(svc, path, 0, NULL, &o1, NULL);
    SysFreeString(path);
    CHECK(hr == S_OK && o1, "H15H-20: GetObject OS");
    if (o1) {
        CHECK(IWbemClassObject_Clone(o1, &o2) == S_OK && o2, "H15H-20: Clone OS");
        if (o2) {
            CHECK(IWbemClassObject_CompareTo(o1, 0, o2) == WBEM_S_SAME, "H15H-20: identical clones SAME");

            /* VT_I2 (CIM_SINT16) */
            VARIANT v1, v2; VariantInit(&v1); VariantInit(&v2);
            v1.vt = VT_I2; v1.iVal = 10;
            v2.vt = VT_I2; v2.iVal = 20;
            CHECK(IWbemClassObject_Put(o1, L"P_I2", 0, &v1, CIM_SINT16) == S_OK, "H15H-20: Put I2 o1");
            CHECK(IWbemClassObject_Put(o2, L"P_I2", 0, &v2, CIM_SINT16) == S_OK, "H15H-20: Put I2 o2");
            CHECK(IWbemClassObject_CompareTo(o1, 0, o2) == WBEM_S_DIFFERENT, "H15H-20: VT_I2 10 vs 20 -> DIFFERENT");
            CHECK(IWbemClassObject_Put(o2, L"P_I2", 0, &v1, CIM_SINT16) == S_OK, "H15H-20: Put I2 equal");
            CHECK(IWbemClassObject_CompareTo(o1, 0, o2) == WBEM_S_SAME, "H15H-20: VT_I2 10 vs 10 -> SAME");

            /* VT_ARRAY | VT_I4 */
            VARIANT a1 = make_i4_arr(1, 2), a2 = make_i4_arr(1, 3);
            CHECK(IWbemClassObject_Put(o1, L"P_I4A", 0, &a1, CIM_SINT32 | CIM_FLAG_ARRAY) == S_OK, "H15H-20: Put I4A o1");
            CHECK(IWbemClassObject_Put(o2, L"P_I4A", 0, &a2, CIM_SINT32 | CIM_FLAG_ARRAY) == S_OK, "H15H-20: Put I4A o2");
            CHECK(IWbemClassObject_CompareTo(o1, 0, o2) == WBEM_S_DIFFERENT, "H15H-20: VT_ARRAY|VT_I4 diff -> DIFFERENT");
            CHECK(IWbemClassObject_Put(o2, L"P_I4A", 0, &a1, CIM_SINT32 | CIM_FLAG_ARRAY) == S_OK, "H15H-20: Put I4A eq");
            CHECK(IWbemClassObject_CompareTo(o1, 0, o2) == WBEM_S_SAME, "H15H-20: VT_ARRAY|VT_I4 eq -> SAME");
            VariantClear(&a1); VariantClear(&a2);

            /* VT_ARRAY | VT_BSTR */
            VARIANT s1 = make_bstr_arr(L"aa", L"bb"), s2 = make_bstr_arr(L"aa", L"cc");
            CHECK(IWbemClassObject_Put(o1, L"P_SA", 0, &s1, CIM_STRING | CIM_FLAG_ARRAY) == S_OK, "H15H-20: Put SA o1");
            CHECK(IWbemClassObject_Put(o2, L"P_SA", 0, &s2, CIM_STRING | CIM_FLAG_ARRAY) == S_OK, "H15H-20: Put SA o2");
            CHECK(IWbemClassObject_CompareTo(o1, 0, o2) == WBEM_S_DIFFERENT, "H15H-20: VT_ARRAY|VT_BSTR diff -> DIFFERENT");
            CHECK(IWbemClassObject_Put(o2, L"P_SA", 0, &s1, CIM_STRING | CIM_FLAG_ARRAY) == S_OK, "H15H-20: Put SA eq");
            CHECK(IWbemClassObject_CompareTo(o1, 0, o2) == WBEM_S_SAME, "H15H-20: VT_ARRAY|VT_BSTR eq -> SAME");
            VariantClear(&s1); VariantClear(&s2);

            /* VT_ARRAY | VT_UI1 */
            VARIANT u1 = make_u8_arr(1, 2), u2 = make_u8_arr(1, 9);
            CHECK(IWbemClassObject_Put(o1, L"P_UA", 0, &u1, CIM_UINT8 | CIM_FLAG_ARRAY) == S_OK, "H15H-20: Put UA o1");
            CHECK(IWbemClassObject_Put(o2, L"P_UA", 0, &u2, CIM_UINT8 | CIM_FLAG_ARRAY) == S_OK, "H15H-20: Put UA o2");
            CHECK(IWbemClassObject_CompareTo(o1, 0, o2) == WBEM_S_DIFFERENT, "H15H-20: VT_ARRAY|VT_UI1 diff -> DIFFERENT");
            VariantClear(&u1); VariantClear(&u2);

            IWbemClassObject_Release(o2);
        }
        IWbemClassObject_Release(o1);
    }
    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
}

/* ================================================================== H15H-21 & H15H-26: REFERENCES OF + SWbemObjectSet + SWbemObjectPath */
static HRESULT disp_call(IDispatch *d, const WCHAR *name, WORD flags, VARIANT *args, UINT nargs, VARIANT *res)
{
    LPOLESTR nm = (LPOLESTR)name;
    DISPID id = DISPID_UNKNOWN;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &IID_NULL, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp = { args, NULL, nargs, 0 };
    if (res) VariantInit(res);
    return IDispatch_Invoke(d, id, &IID_NULL, 0, flags, &dp, res, NULL, NULL);
}

static void test_h15h_21_26_wbemdisp(void)
{
    static const CLSID CLSID_WbemLocator_t = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };
    static const IID IID_IWbemLocator_t = { 0xdc12a687, 0x737f, 0x11cf, { 0x88,0x4d,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };
    static const CLSID CLSID_SWbemLocator_t = { 0x76a64158, 0xcb41, 0x11d1, { 0x8b,0x02,0x00,0x60,0x08,0x06,0xd9,0xb6 } };
    static const CLSID CLSID_SWbemObjectPath_t = { 0x5791bc26, 0xce9c, 0x11d1, { 0x97,0xbf,0x00,0x00,0xf8,0x1e,0x84,0x9c } };

    /* H15H-21 Part 1: Direct WQL REFERENCES OF in wmi.cpp */
    IWbemLocator *loc = NULL;
    IWbemServices *svc = NULL;
    if (CoCreateInstance(&CLSID_WbemLocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_t, (void **)&loc) == S_OK && loc) {
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        if (IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc) == S_OK && svc) {
            BSTR lang = SysAllocString(L"WQL");
            BSTR q = SysAllocString(L"REFERENCES OF {Win32_LogicalDisk.DeviceID='C:'}");
            IEnumWbemClassObject *en = NULL;
            HRESULT hr = IWbemServices_ExecQuery(svc, lang, q, 0, NULL, &en);
            CHECK(hr == S_OK && en != NULL, "H15H-21: ExecQuery(REFERENCES OF) hr=0x%08lx", (unsigned long)hr);
            if (en) {
                IWbemClassObject *o = NULL; ULONG got = 0;
                hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got);
                CHECK(hr == S_OK && got == 1 && o != NULL, "H15H-21: REFERENCES OF returned row (hr=0x%08lx got=%lu)", (unsigned long)hr, (unsigned long)got);
                if (o) {
                    VARIANT cls; VariantInit(&cls);
                    CHECK(IWbemClassObject_Get(o, L"__CLASS", 0, &cls, NULL, NULL) == S_OK &&
                          cls.vt == VT_BSTR && _wcsicmp(cls.bstrVal, L"Win32_LogicalDiskToPartition") == 0,
                          "H15H-21: REFERENCES OF __CLASS is Win32_LogicalDiskToPartition");
                    VariantClear(&cls);
                    IWbemClassObject_Release(o);
                }
                IEnumWbemClassObject_Release(en);
            }
            SysFreeString(q);
            /* Filtered by Role=Dependent & ResultClass */
            q = SysAllocString(L"REFERENCES OF {Win32_LogicalDisk.DeviceID='C:'} WHERE ResultClass=Win32_LogicalDiskToPartition Role=Dependent");
            en = NULL;
            hr = IWbemServices_ExecQuery(svc, lang, q, 0, NULL, &en);
            CHECK(hr == S_OK && en != NULL, "H15H-21: REFERENCES OF WHERE ResultClass+Role hr=0x%08lx", (unsigned long)hr);
            if (en) {
                IWbemClassObject *o = NULL; ULONG got = 0;
                hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got);
                CHECK(hr == S_OK && got == 1 && o != NULL, "H15H-21: filtered REFERENCES OF returned row");
                if (o) IWbemClassObject_Release(o);
                IEnumWbemClassObject_Release(en);
            }
            SysFreeString(q);
            SysFreeString(lang);
            IWbemServices_Release(svc);
        }
        SysFreeString(ns);
        IWbemLocator_Release(loc);
    }

    /* H15H-21 Part 2: SWbemServices::ReferencesTo & SWbemObjectSet deferred error propagation */
    IDispatch *sloc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SWbemLocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&sloc);
    CHECK(hr == S_OK && sloc != NULL, "H15H-21: CoCreateInstance(SWbemLocator) hr=0x%08lx", (unsigned long)hr);
    if (sloc) {
        VARIANT sres;
        hr = disp_call(sloc, L"ConnectServer", DISPATCH_METHOD, NULL, 0, &sres);
        CHECK(hr == S_OK && sres.vt == VT_DISPATCH && sres.pdispVal, "H15H-21: SWbemLocator.ConnectServer");
        if (hr == S_OK && sres.vt == VT_DISPATCH && sres.pdispVal) {
            IDispatch *ssvc = sres.pdispVal;
            /* ReferencesTo via IDispatch */
            VARIANT rarg; VariantInit(&rarg);
            rarg.vt = VT_BSTR; rarg.bstrVal = SysAllocString(L"Win32_LogicalDisk.DeviceID='C:'");
            VARIANT rset;
            hr = disp_call(ssvc, L"ReferencesTo", DISPATCH_METHOD, &rarg, 1, &rset);
            VariantClear(&rarg);
            CHECK(hr == S_OK && rset.vt == VT_DISPATCH && rset.pdispVal, "H15H-21: SWbemServices.ReferencesTo hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && rset.vt == VT_DISPATCH && rset.pdispVal) {
                VARIANT cnt;
                HRESULT chr = disp_call(rset.pdispVal, L"Count", DISPATCH_PROPERTYGET, NULL, 0, &cnt);
                CHECK(chr == S_OK && cnt.vt == VT_I4 && cnt.lVal >= 1,
                      "H15H-21: ReferencesTo.Count >= 1 (hr=0x%08lx cnt=%ld)", (unsigned long)chr, cnt.vt == VT_I4 ? (long)cnt.lVal : -1L);
                VariantClear(&cnt);
                VariantClear(&rset);
            }

            /* Invalid WQL via late-bound ExecQuery (defaults to WBEM_FLAG_RETURN_IMMEDIATELY): must NOT return Count==0 with S_OK! */
            VARIANT qarg; VariantInit(&qarg);
            qarg.vt = VT_BSTR; qarg.bstrVal = SysAllocString(L"TOTALLY INVALID WQL QUERY");
            VARIANT qset;
            hr = disp_call(ssvc, L"ExecQuery", DISPATCH_METHOD, &qarg, 1, &qset);
            VariantClear(&qarg);
            if (SUCCEEDED(hr) && qset.vt == VT_DISPATCH && qset.pdispVal) {
                VARIANT cnt, enu;
                HRESULT chr = disp_call(qset.pdispVal, L"Count", DISPATCH_PROPERTYGET, NULL, 0, &cnt);
                CHECK(chr == (HRESULT)WBEM_E_INVALID_QUERY,
                      "H15H-21: invalid ExecQuery Count must return WBEM_E_INVALID_QUERY (got 0x%08lx)", (unsigned long)chr);
                HRESULT ehr = disp_call(qset.pdispVal, L"_NewEnum", DISPATCH_PROPERTYGET, NULL, 0, &enu);
                CHECK(ehr == (HRESULT)WBEM_E_INVALID_QUERY,
                      "H15H-21: invalid ExecQuery _NewEnum must return WBEM_E_INVALID_QUERY (got 0x%08lx)", (unsigned long)ehr);
                VariantClear(&cnt); VariantClear(&enu);
                VariantClear(&qset);
            } else {
                CHECK(hr == (HRESULT)WBEM_E_INVALID_QUERY, "H15H-21: invalid ExecQuery hr=0x%08lx", (unsigned long)hr);
            }

            /* Unknown class via late-bound InstancesOf: must propagate WBEM_E_INVALID_CLASS */
            VARIANT iarg; VariantInit(&iarg);
            iarg.vt = VT_BSTR; iarg.bstrVal = SysAllocString(L"Win32_NoSuchClassH15H21");
            VARIANT iset;
            hr = disp_call(ssvc, L"InstancesOf", DISPATCH_METHOD, &iarg, 1, &iset);
            VariantClear(&iarg);
            if (SUCCEEDED(hr) && iset.vt == VT_DISPATCH && iset.pdispVal) {
                VARIANT cnt;
                HRESULT chr = disp_call(iset.pdispVal, L"Count", DISPATCH_PROPERTYGET, NULL, 0, &cnt);
                CHECK(chr == (HRESULT)WBEM_E_INVALID_CLASS,
                      "H15H-21: unknown InstancesOf Count must return WBEM_E_INVALID_CLASS (got 0x%08lx)", (unsigned long)chr);
                VariantClear(&cnt);
                VariantClear(&iset);
            } else {
                CHECK(hr == (HRESULT)WBEM_E_INVALID_CLASS, "H15H-21: unknown InstancesOf hr=0x%08lx", (unsigned long)hr);
            }
            VariantClear(&sres);
        }
        IDispatch_Release(sloc);
    }

    /* H15H-26: SWbemObjectPath GetIDsOfNames & Invoke for SetAsClass (8), SetAsSingleton (10), Keys (11) */
    IDispatch *opath = NULL;
    hr = CoCreateInstance(&CLSID_SWbemObjectPath_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&opath);
    CHECK(hr == S_OK && opath != NULL, "H15H-26: CoCreateInstance(SWbemObjectPath) hr=0x%08lx", (unsigned long)hr);
    if (opath) {
        LPOLESTR n1 = (LPOLESTR)L"SetAsClass", n2 = (LPOLESTR)L"SetAsSingleton", n3 = (LPOLESTR)L"Keys";
        DISPID id1 = -1, id2 = -1, id3 = -1;
        CHECK(IDispatch_GetIDsOfNames(opath, &IID_NULL, &n1, 1, 0, &id1) == S_OK && id1 == 8,
              "H15H-26: GetIDsOfNames(SetAsClass) id=%ld", (long)id1);
        CHECK(IDispatch_GetIDsOfNames(opath, &IID_NULL, &n2, 1, 0, &id2) == S_OK && id2 == 10,
              "H15H-26: GetIDsOfNames(SetAsSingleton) id=%ld", (long)id2);
        CHECK(IDispatch_GetIDsOfNames(opath, &IID_NULL, &n3, 1, 0, &id3) == S_OK && id3 == 11,
              "H15H-26: GetIDsOfNames(Keys) id=%ld", (long)id3);

        VARIANT vr;
        CHECK(disp_call(opath, L"SetAsClass", DISPATCH_METHOD, NULL, 0, NULL) == S_OK, "H15H-26: Invoke SetAsClass");
        CHECK(disp_call(opath, L"IsClass", DISPATCH_PROPERTYGET, NULL, 0, &vr) == S_OK && vr.vt == VT_BOOL && vr.boolVal == VARIANT_TRUE,
              "H15H-26: IsClass TRUE after SetAsClass");
        VariantClear(&vr);

        CHECK(disp_call(opath, L"SetAsSingleton", DISPATCH_METHOD, NULL, 0, NULL) == S_OK, "H15H-26: Invoke SetAsSingleton");
        CHECK(disp_call(opath, L"IsSingleton", DISPATCH_PROPERTYGET, NULL, 0, &vr) == S_OK && vr.vt == VT_BOOL && vr.boolVal == VARIANT_TRUE,
              "H15H-26: IsSingleton TRUE after SetAsSingleton");
        VariantClear(&vr);

        CHECK(disp_call(opath, L"Keys", DISPATCH_PROPERTYGET, NULL, 0, &vr) == S_OK && vr.vt == VT_DISPATCH && vr.pdispVal != NULL,
              "H15H-26: Invoke Keys returns IDispatch");
        VariantClear(&vr);
        IDispatch_Release(opath);
    }
}

/* ================================================================== H15H-5: PrivateObjectSecurity */
static void test_h15h_5_priv_sec(void)
{
    GENERIC_MAPPING gm = { 0x1, 0x2, 0x4, 0xF };
    set_proc_priv(L"SeSecurityPrivilege", FALSE);

    /* 1. assign_sd: SE_SACL_PRESENT + NULL SACL requires SeSecurityPrivilege */
    SECURITY_DESCRIPTOR null_sacl_sd;
    CHECK(InitializeSecurityDescriptor(&null_sacl_sd, SECURITY_DESCRIPTOR_REVISION), "H15H-5: InitSD");
    CHECK(SetSecurityDescriptorSacl(&null_sacl_sd, TRUE, NULL, FALSE), "H15H-5: SetSacl(NULL)");
    HANDLE ptok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok) && ptok, "H15H-5: OpenProcessToken");
    PSECURITY_DESCRIPTOR out_sd = NULL;
    SetLastError(0);
    CHECK(!CreatePrivateObjectSecurityEx(NULL, &null_sacl_sd, &out_sd, NULL, FALSE, 0, ptok, &gm) &&
          GetLastError() == ERROR_PRIVILEGE_NOT_HELD && out_sd == NULL,
          "H15H-5: CreatePrivateObjectSecurity(NULL SACL) without priv -> 1314 (got %lu)", GetLastError());
    CHECK(CreatePrivateObjectSecurityEx(NULL, &null_sacl_sd, &out_sd, NULL, FALSE, SEF_AVOID_PRIVILEGE_CHECK, ptok, &gm) && out_sd,
          "H15H-5: CreatePrivateObjectSecurity(NULL SACL, AVOID_PRIV) ok");
    if (out_sd) DestroyPrivateObjectSecurity(&out_sd);

    /* 2. SetPrivateObjectSecurityEx flags & explicit token */
    PSECURITY_DESCRIPTOR priv = NULL;
    CHECK(CreatePrivateObjectSecurity(NULL, NULL, &priv, FALSE, ptok, &gm) && priv, "H15H-5: CreatePrivateObjectSecurity base");
    if (priv) {
        PSECURITY_DESCRIPTOR sys_owner = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:SY", SDDL_REVISION_1, &sys_owner, NULL), "H15H-5: O:SY");
        SetLastError(0);
        CHECK(!SetPrivateObjectSecurityEx(OWNER_SECURITY_INFORMATION, sys_owner, &priv, 0, &gm, ptok) &&
              GetLastError() == ERROR_INVALID_OWNER, "H15H-5: Set(O:SY, flags=0) -> 1307 (got %lu)", GetLastError());
        CHECK(SetPrivateObjectSecurityEx(OWNER_SECURITY_INFORMATION, sys_owner, &priv, SEF_AVOID_OWNER_CHECK, &gm, ptok),
              "H15H-5: Set(O:SY, SEF_AVOID_OWNER_CHECK) succeeds (gle=%lu)", GetLastError());
        LocalFree(sys_owner);

        /* SEF_AVOID_PRIVILEGE_CHECK for SACL */
        SetLastError(0);
        CHECK(!SetPrivateObjectSecurityEx(SACL_SECURITY_INFORMATION, &null_sacl_sd, &priv, 0, &gm, ptok) &&
              GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "H15H-5: Set(SACL, flags=0) -> 1314 (got %lu)", GetLastError());
        CHECK(SetPrivateObjectSecurityEx(SACL_SECURITY_INFORMATION, &null_sacl_sd, &priv, SEF_AVOID_PRIVILEGE_CHECK, &gm, ptok),
              "H15H-5: Set(SACL, SEF_AVOID_PRIVILEGE_CHECK) succeeds (gle=%lu)", GetLastError());

        /* Explicit token with SeSecurityPrivilege enabled while process token has it disabled */
        HANDLE tok_priv = NULL;
        CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &tok_priv) && tok_priv,
              "H15H-5: DuplicateTokenEx");
        if (tok_priv) {
            CHECK(set_priv_on_token(tok_priv, L"SeSecurityPrivilege", TRUE), "H15H-5: enable SeSecurityPrivilege on dup");
            CHECK(SetPrivateObjectSecurityEx(SACL_SECURITY_INFORMATION, &null_sacl_sd, &priv, 0, &gm, tok_priv),
                  "H15H-5: Set(SACL) honors explicit token with SeSecurityPrivilege (gle=%lu)", GetLastError());
            CloseHandle(tok_priv);
        }

        /* Probing: bad map pointer (use DACL with an ACE so map_generic is exercised) */
        PSECURITY_DESCRIPTOR dacl_sd = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GR;;;WD)", SDDL_REVISION_1, &dacl_sd, NULL) && dacl_sd,
              "H15H-5: build dacl_sd");
        SetLastError(0);
        CHECK(!SetPrivateObjectSecurityEx(DACL_SECURITY_INFORMATION, dacl_sd, &priv, 0, (PGENERIC_MAPPING)g_noacc, ptok) &&
              GetLastError() == ERROR_NOACCESS, "H15H-5: bad map -> ERROR_NOACCESS (got %lu)", GetLastError());

        /* Probing: read-only obj pointer MUST fail without freeing old SD! */
        PSECURITY_DESCRIPTOR *ro_slot = (PSECURITY_DESCRIPTOR *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(ro_slot != NULL, "H15H-5: alloc ro_slot");
        if (ro_slot) {
            *ro_slot = priv;
            DWORD oldp = 0;
            CHECK(VirtualProtect(ro_slot, 4096, PAGE_READONLY, &oldp), "H15H-5: PAGE_READONLY");
            SetLastError(0);
            CHECK(!SetPrivateObjectSecurityEx(DACL_SECURITY_INFORMATION, dacl_sd, ro_slot, 0, &gm, ptok) &&
                  GetLastError() == ERROR_NOACCESS, "H15H-5: read-only obj -> ERROR_NOACCESS (got %lu)", GetLastError());
            CHECK(*ro_slot == priv && IsValidSecurityDescriptor(*ro_slot), "H15H-5: old SD still valid (no free-before-write UAF)");
            BYTE qbuf[256]; DWORD qneed = 0;
            CHECK(GetPrivateObjectSecurity(*ro_slot, OWNER_SECURITY_INFORMATION, qbuf, sizeof qbuf, &qneed),
                  "H15H-5: GetPrivateObjectSecurity still succeeds on preserved SD");
            VirtualProtect(ro_slot, 4096, PAGE_READWRITE, &oldp);
            DestroyPrivateObjectSecurity(ro_slot);
            VirtualFree(ro_slot, 0, MEM_RELEASE);
            priv = NULL;
        }
        if (dacl_sd) LocalFree(dacl_sd);
        if (priv) DestroyPrivateObjectSecurity(&priv);
    }
    if (ptok) CloseHandle(ptok);
}

/* ================================================================== H15H-1: ETW EventSetInformation */
static void test_h15h_1_etw(void)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    typedef ULONG (WINAPI *pReg)(const GUID *, void *, void *, ULONGLONG *);
    typedef ULONG (WINAPI *pSet)(ULONGLONG, int, void *, ULONG);
    typedef ULONG (WINAPI *pUnreg)(ULONGLONG);
    pReg   fnReg   = (pReg)GetProcAddress(adv, "EventRegister");
    pSet   fnSet   = (pSet)GetProcAddress(adv, "EventSetInformation");
    pUnreg fnUnreg = (pUnreg)GetProcAddress(adv, "EventUnregister");
    CHECK(fnReg && fnSet && fnUnreg, "H15H-1: ETW exports");
    if (!fnReg || !fnSet || !fnUnreg) return;

    static const GUID prov = { 0x15151515, 0x1440, 0x4001, { 0x80,0x01,0x02,0x03,0x04,0x05,0x06,0x07 } };
    ULONGLONG h = 0;
    CHECK(fnReg(&prov, NULL, NULL, &h) == ERROR_SUCCESS && h != 0, "H15H-1: EventRegister");
    if (!h) return;

    CHECK(fnSet(h, 2, g_noacc, 16) == ERROR_NOACCESS, "H15H-1: cls=2 bad info -> ERROR_NOACCESS");
    CHECK(fnSet(h, 3, g_noacc, sizeof(BOOLEAN)) == ERROR_NOACCESS, "H15H-1: cls=3 bad info -> ERROR_NOACCESS");

    /* Traits header readable, body straddles into PAGE_NOACCESS -> must return ERROR_NOACCESS without deadlocking etw_lock */
    BYTE *pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pair != NULL, "H15H-1: alloc straddle pair");
    if (pair) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pair + 4096, 4096, PAGE_NOACCESS, &oldp), "H15H-1: protect 2nd page");
        BYTE *straddle = pair + 4096 - 4;
        uint16_t sz = 16;
        memcpy(straddle, &sz, sizeof sz);
        straddle[2] = 'A';
        straddle[3] = 'B';
        ULONG r = fnSet(h, 2, straddle, 16);
        CHECK(r == ERROR_NOACCESS, "H15H-1: straddling traits -> ERROR_NOACCESS (got %lu)", (unsigned long)r);
        VirtualFree(pair, 0, MEM_RELEASE);
    }

    /* Valid traits after failed calls proves etw_lock was not leaked */
    struct { uint16_t sz; char name[8]; } valid_tr = { sizeof valid_tr, "H15H1Ok" };
    CHECK(fnSet(h, 2, &valid_tr, sizeof valid_tr) == ERROR_SUCCESS, "H15H-1: valid traits ok after errors");
    CHECK(fnUnreg(h) == ERROR_SUCCESS, "H15H-1: EventUnregister");
}

/* ================================================================== H15H-22: security_sd probes */
static void test_h15h_22_sec_sd_probes(void)
{
    PSID sid = NULL;
    SetLastError(0);
    CHECK(!ConvertStringSidToSidA((LPCSTR)g_noacc, &sid) && GetLastError() == ERROR_NOACCESS,
          "H15H-22: ConvertStringSidToSidA bad s -> 998 (got %lu)", GetLastError());
    SetLastError(0);
    CHECK(!ConvertStringSidToSidW((LPCWSTR)g_noacc, &sid) && GetLastError() == ERROR_NOACCESS,
          "H15H-22: ConvertStringSidToSidW bad s -> 998 (got %lu)", GetLastError());
    SetLastError(0);
    CHECK(!ConvertStringSidToSidA("S-1-1-0", (PSID *)g_ro_page) && GetLastError() == ERROR_NOACCESS,
          "H15H-22: ConvertStringSidToSidA ro out -> 998 (got %lu)", GetLastError());
    SetLastError(0);
    CHECK(!ConvertStringSidToSidW(L"S-1-1-0", (PSID *)g_ro_page) && GetLastError() == ERROR_NOACCESS,
          "H15H-22: ConvertStringSidToSidW ro out -> 998 (got %lu)", GetLastError());

    CHECK(ConvertStringSidToSidW(L"S-1-1-0", &sid) && sid != NULL, "H15H-22: valid S-1-1-0");
    if (sid) {
        WCHAR wn[64], wd[64]; char an[64], ad[64];
        DWORD nl = 64, dl = 64; SID_NAME_USE use = 0;

        SetLastError(0);
        CHECK(!LookupAccountSidW((LPCWSTR)g_noacc, sid, wn, &nl, wd, &dl, &use) && GetLastError() == ERROR_NOACCESS,
              "H15H-22: LookupAccountSidW bad sys -> 998 (got %lu)", GetLastError());
        SetLastError(0);
        CHECK(!LookupAccountSidW(NULL, g_noacc, wn, &nl, wd, &dl, &use) && GetLastError() == ERROR_NOACCESS,
              "H15H-22: LookupAccountSidW bad sid -> 998 (got %lu)", GetLastError());
        nl = 64; dl = 64;
        SetLastError(0);
        CHECK(!LookupAccountSidW(NULL, sid, (LPWSTR)g_ro_page, &nl, wd, &dl, &use) && GetLastError() == ERROR_NOACCESS,
              "H15H-22: LookupAccountSidW ro name -> 998 (got %lu)", GetLastError());
        nl = 64; dl = 64;
        SetLastError(0);
        CHECK(!LookupAccountSidA(NULL, g_noacc, an, &nl, ad, &dl, &use) && GetLastError() == ERROR_NOACCESS,
              "H15H-22: LookupAccountSidA bad sid -> 998 (got %lu)", GetLastError());
        nl = 64; dl = 64;
        CHECK(LookupAccountSidW(NULL, sid, wn, &nl, wd, &dl, &use) && wcscmp(wn, L"Everyone") == 0,
              "H15H-22: LookupAccountSidW Everyone ok");

        BYTE sbuf[68]; DWORD sl = sizeof sbuf; dl = 64;
        SetLastError(0);
        CHECK(!LookupAccountNameW(NULL, (LPCWSTR)g_noacc, sbuf, &sl, wd, &dl, &use) && GetLastError() == ERROR_NOACCESS,
              "H15H-22: LookupAccountNameW bad acct -> 998 (got %lu)", GetLastError());
        sl = sizeof sbuf; dl = 64;
        SetLastError(0);
        CHECK(!LookupAccountNameW(NULL, L"Everyone", g_ro_page, &sl, wd, &dl, &use) && GetLastError() == ERROR_NOACCESS,
              "H15H-22: LookupAccountNameW ro sid -> 998 (got %lu)", GetLastError());
        sl = sizeof sbuf; dl = 64;
        SetLastError(0);
        CHECK(!LookupAccountNameA(NULL, (LPCSTR)g_noacc, sbuf, &sl, ad, &dl, &use) && GetLastError() == ERROR_NOACCESS,
              "H15H-22: LookupAccountNameA bad acct -> 998 (got %lu)", GetLastError());
        sl = sizeof sbuf; dl = 64;
        CHECK(LookupAccountNameW(NULL, L"Everyone", sbuf, &sl, wd, &dl, &use) && EqualSid(sbuf, sid),
              "H15H-22: LookupAccountNameW Everyone ok");

        LocalFree(sid);
    }
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    if (argc > 1 && strcmp(argv[1], "as_system") == 0) {
        test_h15h_9_audit_priv_impl(TRUE);
        return g_fails ? 1 : 0;
    }

    g_noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(g_noacc && g_ro_page, "alloc probe pages");
    if (!g_noacc || !g_ro_page) return 1;

    PVOID veh = AddVectoredExceptionHandler(1, h15h_veh);
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");

    test_h15h_7_nt_dup_token();
    test_h15h_8_lsa_secret_access();
    test_h15h_9_audit_priv();
    test_h15h_10_sam_sec();
    test_h15h_11_winbio_leak();
    test_h15h_3_wmi_refresher();
    test_h15h_20_wmi_compareto();
    test_h15h_21_26_wbemdisp();
    test_h15h_5_priv_sec();
    test_h15h_1_etw();
    test_h15h_22_sec_sd_probes();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);
    VirtualFree(g_noacc, 0, MEM_RELEASE);
    VirtualFree(g_ro_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H15H_SEC_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H15H_SEC_1440 OK\n");
    return 0;
}
