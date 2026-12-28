/*
 * test_fuzz_r3_1440.c — Pass-2 Wave R3 Win11 10.0.26100 Parity Regression Suite
 *
 * Covers both narrow bug triggers and end-to-end contracts for all 5 Wave R3 fixes:
 *  1. OperationStart / OperationEnd: preserve LastError on success; bad version -> ERROR_REVISION_MISMATCH (1306)
 *  2. SaferIdentifyLevel: V1/V2 cbSize & criteria-flag validation, (0, NULL) safe FALSE/87, multi-element & token lifecycle
 *  3. LsaOpenPolicySce: requires SeSecurityPrivilege unconditionally (0xC0000061 without, full lifecycle with)
 *  4. Audit* (sechost + advapi32 AuditQuerySystemPolicy) clear GLE=0 on success; FileEncryptionStatusW/A sets GLE=234
 *  5. WldpQueryDynamicCodeTrust: x64 S_OK vs i386 WoW64 0xD0000003 for in-memory image; file handle S_OK on both arches
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsafer.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct { ULONG Version; ULONG OperationId; ULONG Flags; } R3_OP_PARAMS;

#include <pshpack8.h>
typedef struct {
    SAFER_CODE_PROPERTIES v1;
    LPCWSTR PackageMoniker;
    LPCWSTR PackagePublisher;
    LPCWSTR PackageName;
    ULONG64 PackageVersion;
    BOOL PackageIsFramework;
} R3_SAFER_V2;
#include <poppack.h>

typedef struct { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } R3_LSA_US;
typedef struct {
    ULONG Length; HANDLE RootDirectory; R3_LSA_US *ObjectName;
    ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService;
} R3_LSA_OA;
typedef struct { GUID AuditSubCategoryGuid; ULONG AuditingInformation; GUID AuditCategoryGuid; } R3_AUDIT_POL;

static const DWORD kSentinel = 0x55AA1234u;

static BOOL set_priv(const WCHAR *name, BOOL enable)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return FALSE;
    LUID luid = { 0, 0 };
    BOOL ok = LookupPrivilegeValueW(NULL, name, &luid);
    if (ok) {
        TOKEN_PRIVILEGES tp;
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
        ok = AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok);
    return ok;
}

static void test_operation_start_end(HMODULE adv)
{
    typedef BOOL (WINAPI *fn_op_t)(R3_OP_PARAMS *);
    fn_op_t pStart = (fn_op_t)(void *)GetProcAddress(adv, "OperationStart");
    fn_op_t pEnd   = (fn_op_t)(void *)GetProcAddress(adv, "OperationEnd");
    CHECK(pStart && pEnd, "OperationStart/End exports");
    if (!pStart || !pEnd) return;

    /* NULL guardrail */
    SetLastError(kSentinel);
    CHECK(!pStart(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "OperationStart(NULL) gle=%lu", GetLastError());
    SetLastError(kSentinel);
    CHECK(!pEnd(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "OperationEnd(NULL) gle=%lu", GetLastError());

    /* Invalid version -> ERROR_REVISION_MISMATCH (1306) on both Start and End */
    const ULONG bad_vers[3] = { 0, 2, 99 };
    for (int i = 0; i < 3; i++) {
        R3_OP_PARAMS p = { bad_vers[i], 0x200u, 0 };
        SetLastError(kSentinel);
        CHECK(!pStart(&p) && GetLastError() == ERROR_REVISION_MISMATCH,
              "OperationStart(ver=%lu) gle=%lu", bad_vers[i], GetLastError());
        SetLastError(kSentinel);
        CHECK(!pEnd(&p) && GetLastError() == ERROR_REVISION_MISMATCH,
              "OperationEnd(ver=%lu) gle=%lu", bad_vers[i], GetLastError());
    }

    /* Invalid flags -> ERROR_INVALID_PARAMETER (87) */
    R3_OP_PARAMS badf = { 1, 0x201u, 0x80u };
    SetLastError(kSentinel);
    CHECK(!pStart(&badf) && GetLastError() == ERROR_INVALID_PARAMETER, "OperationStart bad flags gle=%lu", GetLastError());
    SetLastError(kSentinel);
    CHECK(!pEnd(&badf) && GetLastError() == ERROR_INVALID_PARAMETER, "OperationEnd bad flags gle=%lu", GetLastError());

    /* Valid lifecycle preserves LastError on success */
    R3_OP_PARAMS st = { 1, 0x202u, 0 };
    SetLastError(kSentinel);
    CHECK(pStart(&st) && GetLastError() == kSentinel, "OperationStart(0) gle=0x%lx", GetLastError());
    st.Flags = 1; /* OPERATION_START_TRACE_CURRENT_THREAD */
    SetLastError(kSentinel);
    CHECK(pStart(&st) && GetLastError() == kSentinel, "OperationStart(thread) gle=0x%lx", GetLastError());

    R3_OP_PARAMS en = { 1, 0x202u, 0 };
    SetLastError(kSentinel);
    CHECK(pEnd(&en) && GetLastError() == kSentinel, "OperationEnd(0) gle=0x%lx", GetLastError());
    en.Flags = 1; /* OPERATION_END_DISCARD */
    SetLastError(kSentinel);
    CHECK(pEnd(&en) && GetLastError() == kSentinel, "OperationEnd(discard) gle=0x%lx", GetLastError());
}

static void test_safer_identify_level(HMODULE adv)
{
    typedef BOOL (WINAPI *fn_ident_t)(DWORD, PSAFER_CODE_PROPERTIES, SAFER_LEVEL_HANDLE *, LPVOID);
    typedef BOOL (WINAPI *fn_close_t)(SAFER_LEVEL_HANDLE);
    typedef BOOL (WINAPI *fn_getinfo_t)(SAFER_LEVEL_HANDLE, SAFER_OBJECT_INFO_CLASS, LPVOID, DWORD, LPDWORD);
    typedef BOOL (WINAPI *fn_token_t)(SAFER_LEVEL_HANDLE, HANDLE, PHANDLE, DWORD, LPVOID);

    fn_ident_t   pIdent   = (fn_ident_t)(void *)GetProcAddress(adv, "SaferIdentifyLevel");
    fn_close_t   pClose   = (fn_close_t)(void *)GetProcAddress(adv, "SaferCloseLevel");
    fn_getinfo_t pGetInfo = (fn_getinfo_t)(void *)GetProcAddress(adv, "SaferGetLevelInformation");
    fn_token_t   pToken   = (fn_token_t)(void *)GetProcAddress(adv, "SaferComputeTokenFromLevel");
    CHECK(pIdent && pClose && pGetInfo && pToken, "Safer exports");
    if (!pIdent || !pClose || !pGetInfo || !pToken) return;

    SAFER_LEVEL_HANDLE h = NULL;

    /* (0, NULL), (0, &v1), (1, NULL), reserved != NULL, handle_out == NULL */
    SetLastError(kSentinel);
    CHECK(!pIdent(0, NULL, &h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER && h == NULL,
          "SaferIdentifyLevel(0, NULL) gle=%lu", GetLastError());

    SAFER_CODE_PROPERTIES v1;
    memset(&v1, 0, sizeof(v1));
    v1.cbSize = sizeof(v1);
    v1.dwCheckFlags = SAFER_CRITERIA_IMAGEPATH | SAFER_CRITERIA_URLZONE;

    SetLastError(kSentinel);
    CHECK(!pIdent(0, &v1, &h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SaferIdentifyLevel(0, &v1) gle=%lu", GetLastError());
    SetLastError(kSentinel);
    CHECK(!pIdent(1, NULL, &h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SaferIdentifyLevel(1, NULL) gle=%lu", GetLastError());
    SetLastError(kSentinel);
    CHECK(!pIdent(1, &v1, &h, (LPVOID)1) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SaferIdentifyLevel(reserved) gle=%lu", GetLastError());
    SetLastError(kSentinel);
    CHECK(!pIdent(1, &v1, NULL, NULL) && GetLastError() == ERROR_NOACCESS,
          "SaferIdentifyLevel(NULL out) gle=%lu", GetLastError());

    /* Invalid cbSize values */
    const DWORD bad_sizes[] = { 0, 3, 14, (DWORD)sizeof(v1) - 4, (DWORD)sizeof(v1) + 4, (DWORD)sizeof(R3_SAFER_V2) + 4 };
    for (size_t i = 0; i < sizeof(bad_sizes) / sizeof(bad_sizes[0]); i++) {
        SAFER_CODE_PROPERTIES bad = v1;
        bad.cbSize = bad_sizes[i];
        SetLastError(kSentinel);
        CHECK(!pIdent(1, &bad, &h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SaferIdentifyLevel bad cbSize=%lu gle=%lu", bad_sizes[i], GetLastError());
    }

    /* V1 rejects V2-only SAFER_CRITERIA_APPX_PACKAGE (0x20) and unknown flag bits */
    const DWORD bad_v1_flags[] = { 0x20u, 0x30u, 0x24u, 0x39u, 0x2bu, 0x40u, 0x8000u };
    for (size_t i = 0; i < sizeof(bad_v1_flags) / sizeof(bad_v1_flags[0]); i++) {
        SAFER_CODE_PROPERTIES bad = v1;
        bad.dwCheckFlags = bad_v1_flags[i];
        SetLastError(kSentinel);
        CHECK(!pIdent(1, &bad, &h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SaferIdentifyLevel V1 bad flags=0x%lx gle=%lu", bad_v1_flags[i], GetLastError());
    }

    /* V1 accepts valid V1 criteria masks and produces a usable FULLYTRUSTED level handle */
    const DWORD ok_v1_flags[] = { 0x0u, 0x16u, 0x1bu, 0x1cu, 0x101Fu };
    for (size_t i = 0; i < sizeof(ok_v1_flags) / sizeof(ok_v1_flags[0]); i++) {
        SAFER_CODE_PROPERTIES good = v1;
        good.dwCheckFlags = ok_v1_flags[i];
        h = NULL;
        SetLastError(kSentinel);
        CHECK(pIdent(1, &good, &h, NULL) && h != NULL && GetLastError() == kSentinel,
              "SaferIdentifyLevel V1 ok flags=0x%lx gle=0x%lx", ok_v1_flags[i], GetLastError());
        if (h) {
            DWORD lid = 0, need = 0;
            CHECK(pGetInfo(h, SaferObjectLevelId, &lid, sizeof(lid), &need) && lid == SAFER_LEVELID_FULLYTRUSTED,
                  "SaferGetLevelInformation lid=0x%lx", lid);
            HANDLE tok = (HANDLE)(intptr_t)1;
            CHECK(pToken(h, NULL, &tok, SAFER_TOKEN_NULL_IF_EQUAL, NULL) && tok == NULL,
                  "SaferComputeTokenFromLevel NULL_IF_EQUAL");
            CHECK(pClose(h), "SaferCloseLevel");
        }
    }

    /* V2 accepts SAFER_CRITERIA_APPX_PACKAGE (0x20) + 0x103F, rejects 0x40 */
    R3_SAFER_V2 v2;
    memset(&v2, 0, sizeof(v2));
    v2.v1.cbSize = sizeof(v2);
    v2.v1.dwCheckFlags = 0x20u;
    h = NULL;
    CHECK(pIdent(1, (PSAFER_CODE_PROPERTIES)&v2, &h, NULL) && h != NULL, "SaferIdentifyLevel V2 0x20");
    if (h) CHECK(pClose(h), "SaferCloseLevel V2");

    v2.v1.dwCheckFlags = 0x103Fu;
    h = NULL;
    CHECK(pIdent(1, (PSAFER_CODE_PROPERTIES)&v2, &h, NULL) && h != NULL, "SaferIdentifyLevel V2 0x103F");
    if (h) CHECK(pClose(h), "SaferCloseLevel V2 full");

    v2.v1.dwCheckFlags = 0x40u;
    SetLastError(kSentinel);
    CHECK(!pIdent(1, (PSAFER_CODE_PROPERTIES)&v2, &h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SaferIdentifyLevel V2 unknown flag 0x40");

    /* Multi-element array validation & overflow count */
    SAFER_CODE_PROPERTIES arr[2];
    memset(arr, 0, sizeof(arr));
    arr[0].cbSize = sizeof(arr[0]); arr[0].dwCheckFlags = 0x10u;
    arr[1].cbSize = sizeof(arr[1]); arr[1].dwCheckFlags = 0x05u;
    h = NULL;
    CHECK(pIdent(2, arr, &h, NULL) && h != NULL, "SaferIdentifyLevel count=2 valid");
    if (h) CHECK(pClose(h), "SaferCloseLevel count=2");

    arr[1].dwCheckFlags = 0x20u;
    CHECK(!pIdent(2, arr, &h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "SaferIdentifyLevel count=2 elem1 bad flag");
    arr[1].dwCheckFlags = 0x05u;
    arr[1].cbSize = 16;
    CHECK(!pIdent(2, arr, &h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "SaferIdentifyLevel count=2 elem1 bad cbSize");
#ifdef _WIN64
    CHECK(!pIdent(0x10000001u, arr, &h, NULL) && GetLastError() == ERROR_NOACCESS,
          "SaferIdentifyLevel huge count OOB gle=%lu", GetLastError());
#else
    CHECK(!pIdent(0x10000001u, arr, &h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SaferIdentifyLevel overflow count gle=%lu", GetLastError());
#endif
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (na) {
        CHECK(!pIdent(1, (PSAFER_CODE_PROPERTIES)na, &h, NULL) && GetLastError() == ERROR_NOACCESS,
              "SaferIdentifyLevel unreadable props gle=%lu", GetLastError());
        VirtualFree(na, 0, MEM_RELEASE);
    }
}

static void test_lsa_open_policy_sce(HMODULE adv)
{
    typedef LONG (WINAPI *fn_open_t)(R3_LSA_US *, R3_LSA_OA *, DWORD, HANDLE *);
    typedef LONG (WINAPI *fn_query_t)(HANDLE, int, PVOID *);
    typedef LONG (WINAPI *fn_close_t)(HANDLE);
    typedef LONG (WINAPI *fn_free_t)(PVOID);

    fn_open_t  pOpen    = (fn_open_t)(void *)GetProcAddress(adv, "LsaOpenPolicy");
    fn_open_t  pOpenSce = (fn_open_t)(void *)GetProcAddress(adv, "LsaOpenPolicySce");
    fn_query_t pQuery   = (fn_query_t)(void *)GetProcAddress(adv, "LsaQueryInformationPolicy");
    fn_close_t pClose   = (fn_close_t)(void *)GetProcAddress(adv, "LsaClose");
    fn_free_t  pFree    = (fn_free_t)(void *)GetProcAddress(adv, "LsaFreeMemory");
    CHECK(pOpen && pOpenSce && pQuery && pClose && pFree, "LSA exports");
    if (!pOpen || !pOpenSce || !pQuery || !pClose || !pFree) return;

    set_priv(L"SeSecurityPrivilege", FALSE);

    R3_LSA_OA oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);

    /* NULL params */
    HANDLE h = (HANDLE)(intptr_t)1;
    CHECK(pOpenSce(NULL, &oa, 0x0001u, NULL) == (LONG)0xC000000D, "LsaOpenPolicySce NULL out");
    CHECK(pOpenSce(NULL, NULL, 0x0001u, &h) == (LONG)0xC000000D && h == NULL, "LsaOpenPolicySce NULL oa");

    /* Without SeSecurityPrivilege: fails with STATUS_PRIVILEGE_NOT_HELD even for POLICY_VIEW_LOCAL_INFORMATION */
    SetLastError(kSentinel);
    h = (HANDLE)(intptr_t)1;
    LONG st = pOpenSce(NULL, &oa, 0x0001u /* POLICY_VIEW_LOCAL_INFORMATION */, &h);
    CHECK(st == (LONG)0xC0000061 && h == NULL && GetLastError() == kSentinel,
          "LsaOpenPolicySce(VIEW_LOCAL) no priv st=0x%08lx gle=0x%lx", (unsigned long)st, GetLastError());

    st = pOpenSce(NULL, &oa, 0x000F0FFFu /* POLICY_ALL_ACCESS */, &h);
    CHECK(st == (LONG)0xC0000061 && h == NULL, "LsaOpenPolicySce(ALL) no priv st=0x%08lx", (unsigned long)st);

    /* Regular LsaOpenPolicy still works without SeSecurityPrivilege */
    st = pOpen(NULL, &oa, 0x0001u, &h);
    CHECK(st == 0 && h != NULL, "LsaOpenPolicy(VIEW_LOCAL) no priv st=0x%08lx", (unsigned long)st);
    if (h) { pClose(h); h = NULL; }

    /* With SeSecurityPrivilege enabled: full open -> query -> close lifecycle */
    CHECK(set_priv(L"SeSecurityPrivilege", TRUE), "enable SeSecurityPrivilege");
    SetLastError(kSentinel);
    st = pOpenSce(NULL, &oa, 0x0001u, &h);
    CHECK(st == 0 && h != NULL && GetLastError() == kSentinel,
          "LsaOpenPolicySce(VIEW_LOCAL) with priv st=0x%08lx gle=0x%lx", (unsigned long)st, GetLastError());
    if (h) {
        PVOID qbuf = NULL;
        CHECK(pQuery(h, 3 /* PolicyPrimaryDomainInformation */, &qbuf) == 0 && qbuf != NULL,
              "LsaQueryInformationPolicy on SCE handle");
        if (qbuf) pFree(qbuf);
        CHECK(pClose(h) == 0, "LsaClose SCE handle");
        h = NULL;
    }

    /* Disable again -> back to STATUS_PRIVILEGE_NOT_HELD */
    set_priv(L"SeSecurityPrivilege", FALSE);
    st = pOpenSce(NULL, &oa, 0x0001u, &h);
    CHECK(st == (LONG)0xC0000061 && h == NULL, "LsaOpenPolicySce after disable st=0x%08lx", (unsigned long)st);
}

static void test_audit_and_efs_lasterror(HMODULE adv)
{
    HMODULE sech = LoadLibraryA("sechost.dll");
    CHECK(sech != NULL, "load sechost.dll");

    typedef BOOLEAN (WINAPI *fn_enum_cat_t)(GUID **, ULONG *);
    typedef BOOLEAN (WINAPI *fn_enum_sub_t)(const GUID *, BOOLEAN, GUID **, ULONG *);
    typedef BOOLEAN (WINAPI *fn_qry_sys_t)(const GUID *, ULONG, R3_AUDIT_POL **);
    typedef BOOLEAN (WINAPI *fn_set_sys_t)(const R3_AUDIT_POL *, ULONG);
    typedef BOOLEAN (WINAPI *fn_name_w_t)(const GUID *, LPWSTR *);
    typedef BOOLEAN (WINAPI *fn_enum_pu_t)(PVOID *);
    typedef BOOLEAN (WINAPI *fn_qry_pu_t)(PSID, const GUID *, ULONG, R3_AUDIT_POL **);
    typedef BOOLEAN (WINAPI *fn_eff_sid_t)(PSID, const GUID *, ULONG, R3_AUDIT_POL **);
    typedef BOOLEAN (WINAPI *fn_qry_sacl_t)(LPCWSTR, PACL *);
    typedef BOOLEAN (WINAPI *fn_qry_sec_t)(SECURITY_INFORMATION, PSECURITY_DESCRIPTOR *);
    typedef VOID    (WINAPI *fn_free_t)(PVOID);

    fn_enum_cat_t pEnumCat = (fn_enum_cat_t)(void *)GetProcAddress(adv, "AuditEnumerateCategories");
    if (!pEnumCat && sech) pEnumCat = (fn_enum_cat_t)(void *)GetProcAddress(sech, "AuditEnumerateCategories");
    fn_enum_sub_t pEnumSub = (fn_enum_sub_t)(void *)GetProcAddress(adv, "AuditEnumerateSubCategories");
    if (!pEnumSub && sech) pEnumSub = (fn_enum_sub_t)(void *)GetProcAddress(sech, "AuditEnumerateSubCategories");
    fn_qry_sys_t  pQrySys  = (fn_qry_sys_t)(void *)GetProcAddress(adv, "AuditQuerySystemPolicy");
    fn_set_sys_t  pSetSys  = (fn_set_sys_t)(void *)GetProcAddress(sech ? sech : adv, "AuditSetSystemPolicy");
    fn_name_w_t   pCatNm   = (fn_name_w_t)(void *)GetProcAddress(sech ? sech : adv, "AuditLookupCategoryNameW");
    fn_name_w_t   pSubNm   = (fn_name_w_t)(void *)GetProcAddress(sech ? sech : adv, "AuditLookupSubCategoryNameW");
    fn_enum_pu_t  pEnumPu  = (fn_enum_pu_t)(void *)GetProcAddress(sech ? sech : adv, "AuditEnumeratePerUserPolicy");
    fn_qry_pu_t   pQryPu   = (fn_qry_pu_t)(void *)GetProcAddress(sech ? sech : adv, "AuditQueryPerUserPolicy");
    fn_eff_sid_t  pEffSid  = (fn_eff_sid_t)(void *)GetProcAddress(sech ? sech : adv, "AuditComputeEffectivePolicyBySid");
    fn_qry_sacl_t pQrySacl = (fn_qry_sacl_t)(void *)GetProcAddress(sech ? sech : adv, "AuditQueryGlobalSaclW");
    fn_qry_sec_t  pQrySec  = (fn_qry_sec_t)(void *)GetProcAddress(sech ? sech : adv, "AuditQuerySecurity");
    fn_free_t     pFree    = (fn_free_t)(void *)GetProcAddress(adv, "AuditFree");
    CHECK(pEnumCat && pEnumSub && pQrySys && pSetSys && pCatNm && pSubNm &&
          pEnumPu && pQryPu && pEffSid && pQrySacl && pQrySec && pFree, "Audit exports");

    if (pEnumCat && pEnumSub && pQrySys && pSetSys && pCatNm && pSubNm &&
        pEnumPu && pQryPu && pEffSid && pQrySacl && pQrySec && pFree) {
        GUID *cats = NULL; ULONG ncat = 0;
        SetLastError(kSentinel);
        CHECK(pEnumCat(&cats, &ncat) && cats && ncat > 0 && GetLastError() == 0,
              "AuditEnumerateCategories gle=%lu", GetLastError());

        GUID *subs = NULL; ULONG nsub = 0;
        SetLastError(kSentinel);
        CHECK(pEnumSub(NULL, TRUE, &subs, &nsub) && subs && nsub > 0 && GetLastError() == 0,
              "AuditEnumerateSubCategories(all) gle=%lu", GetLastError());

        if (cats && subs) {
            LPWSTR nm = NULL;
            SetLastError(kSentinel);
            CHECK(pCatNm(&cats[0], &nm) && nm && nm[0] && GetLastError() == 0,
                  "AuditLookupCategoryNameW gle=%lu", GetLastError());
            if (nm) { pFree(nm); nm = NULL; }

            SetLastError(kSentinel);
            CHECK(pSubNm(&subs[0], &nm) && nm && nm[0] && GetLastError() == 0,
                  "AuditLookupSubCategoryNameW gle=%lu", GetLastError());
            if (nm) { pFree(nm); nm = NULL; }

            /* Roundtrip AuditSetSystemPolicy -> AuditQuerySystemPolicy with GLE=0 */
            R3_AUDIT_POL setp;
            memset(&setp, 0, sizeof(setp));
            setp.AuditSubCategoryGuid = subs[0];
            setp.AuditingInformation = 3; /* SUCCESS | FAILURE */
            SetLastError(kSentinel);
            CHECK(pSetSys(&setp, 1) && GetLastError() == 0, "AuditSetSystemPolicy gle=%lu", GetLastError());

            R3_AUDIT_POL *pol = NULL;
            SetLastError(kSentinel);
            CHECK(pQrySys(&subs[0], 1, &pol) && pol && pol[0].AuditingInformation == 3 && GetLastError() == 0,
                  "AuditQuerySystemPolicy gle=%lu", GetLastError());
            if (pol) pFree(pol);

            /* Restore policy to 0 */
            setp.AuditingInformation = 0;
            pSetSys(&setp, 1);

            /* Sibling sechost Audit* exports also clear GLE=0 */
            PVOID pu_arr = NULL;
            SetLastError(kSentinel);
            CHECK(pEnumPu(&pu_arr) && pu_arr && GetLastError() == 0, "AuditEnumeratePerUserPolicy gle=%lu", GetLastError());
            if (pu_arr) pFree(pu_arr);

            SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
            PSID ev_sid = NULL;
            if (AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &ev_sid)) {
                pol = NULL;
                SetLastError(kSentinel);
                CHECK(pQryPu(ev_sid, &subs[0], 1, &pol) && pol && GetLastError() == 0,
                      "AuditQueryPerUserPolicy gle=%lu", GetLastError());
                if (pol) pFree(pol);

                pol = NULL;
                SetLastError(kSentinel);
                CHECK(pEffSid(ev_sid, &subs[0], 1, &pol) && pol && GetLastError() == 0,
                      "AuditComputeEffectivePolicyBySid gle=%lu", GetLastError());
                if (pol) pFree(pol);
                FreeSid(ev_sid);
            }

            PACL sacl = (PACL)(intptr_t)1;
            SetLastError(kSentinel);
            CHECK(pQrySacl(L"File", &sacl) && sacl == NULL && GetLastError() == 0,
                  "AuditQueryGlobalSaclW gle=%lu", GetLastError());

            PSECURITY_DESCRIPTOR sd = NULL;
            SetLastError(kSentinel);
            CHECK(pQrySec(OWNER_SECURITY_INFORMATION, &sd) && sd != NULL && GetLastError() == 0,
                  "AuditQuerySecurity gle=%lu", GetLastError());
            if (sd) pFree(sd);
        }
        if (subs) pFree(subs);
        if (cats) pFree(cats);

        /* Invalid args still fail with ERROR_INVALID_PARAMETER */
        SetLastError(kSentinel);
        CHECK(!pEnumCat(NULL, &ncat) && GetLastError() == ERROR_INVALID_PARAMETER, "AuditEnumerateCategories(NULL)");
    }

    /* FileEncryptionStatusW/A: sets GLE=234 (ERROR_MORE_DATA) on plain file success; DecryptFileW preserves GLE */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    char tmp_file_a[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && GetTempFileNameW(tmp_dir, L"r3e", 0, tmp_file) != 0, "create temp file for EFS");
    if (tmp_file[0]) {
        DWORD st = 0xDEADBEEFu;
        SetLastError(kSentinel);
        CHECK(FileEncryptionStatusW(tmp_file, &st) && st == FILE_ENCRYPTABLE && GetLastError() == ERROR_MORE_DATA,
              "FileEncryptionStatusW st=%lu gle=%lu", st, GetLastError());

        if (WideCharToMultiByte(CP_ACP, 0, tmp_file, -1, tmp_file_a, MAX_PATH, NULL, NULL) > 0) {
            st = 0xDEADBEEFu;
            SetLastError(kSentinel);
            CHECK(FileEncryptionStatusA(tmp_file_a, &st) && st == FILE_ENCRYPTABLE && GetLastError() == ERROR_MORE_DATA,
                  "FileEncryptionStatusA st=%lu gle=%lu", st, GetLastError());
        }

        /* DecryptFileW still preserves LastError on success */
        SetLastError(kSentinel);
        CHECK(DecryptFileW(tmp_file, 0) && GetLastError() == kSentinel,
              "DecryptFileW preserves LastError gle=0x%lx", GetLastError());

        /* Error paths unchanged */
        SetLastError(kSentinel);
        CHECK(!FileEncryptionStatusW(tmp_file, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "FileEncryptionStatusW(NULL status)");
        DeleteFileW(tmp_file);
        SetLastError(kSentinel);
        CHECK(!FileEncryptionStatusW(tmp_file, &st) && GetLastError() == ERROR_FILE_NOT_FOUND,
              "FileEncryptionStatusW(deleted)");
    }
    if (sech) FreeLibrary(sech);
}

static void test_wldp_dynamic_code_trust(void)
{
    HMODULE wldp = LoadLibraryA("wldp.dll");
    CHECK(wldp != NULL, "load wldp.dll");
    if (!wldp) return;

    typedef HRESULT (WINAPI *fn_wldp_t)(HANDLE, PVOID, ULONG);
    fn_wldp_t pTrust = (fn_wldp_t)(void *)GetProcAddress(wldp, "WldpQueryDynamicCodeTrust");
    CHECK(pTrust != NULL, "WldpQueryDynamicCodeTrust export");
    if (!pTrust) { FreeLibrary(wldp); return; }

    BYTE img[64];
    memset(img, 0x90, sizeof(img));

    /* Boundary checks identical on both arches */
    CHECK(pTrust(NULL, NULL, 0) == E_INVALIDARG, "Wldp(NULL, NULL, 0)");
    CHECK(pTrust(NULL, img, 0) == E_INVALIDARG, "Wldp(NULL, img, 0)");
    CHECK(pTrust(INVALID_HANDLE_VALUE, NULL, 0) == E_INVALIDARG, "Wldp(INVALID_HANDLE_VALUE)");
    CHECK(pTrust((HANDLE)(uintptr_t)0xBAD1234, NULL, 0) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE),
          "Wldp(bad handle)");

    /* In-memory query: x64 S_OK vs i386 WoW64 0xD0000003 (HRESULT_FROM_NT(STATUS_INVALID_INFO_CLASS)) */
    HRESULT hr_mem = pTrust(NULL, img, sizeof(img));
#ifdef _WIN64
    CHECK(hr_mem == S_OK, "Wldp(NULL, img, 64) x64 hr=0x%08lx", (unsigned long)hr_mem);
#else
    CHECK(hr_mem == (HRESULT)0xD0000003u, "Wldp(NULL, img, 64) i386 hr=0x%08lx", (unsigned long)hr_mem);
#endif

    /* File-handle query succeeds on both arches; both specified -> E_INVALIDARG */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmp_dir) > 0 && GetTempFileNameW(tmp_dir, L"r3w", 0, tmp_file) != 0) {
        HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL,
                                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open temp file for WLDP");
        if (hf != INVALID_HANDLE_VALUE) {
            CHECK(pTrust(hf, NULL, 0) == S_OK, "Wldp(hf, NULL, 0)");
            CHECK(pTrust(hf, img, sizeof(img)) == E_INVALIDARG, "Wldp(hf, img, 64)");
            CloseHandle(hf);
        }
    }
    FreeLibrary(wldp);
}

int main(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "load advapi32.dll");
    if (adv) {
        test_operation_start_end(adv);
        test_safer_identify_level(adv);
        test_lsa_open_policy_sce(adv);
        test_audit_and_efs_lasterror(adv);
    }
    test_wldp_dynamic_code_trust();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_FUZZ_R3_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_R3_1440 OK\n");
    return 0;
}
