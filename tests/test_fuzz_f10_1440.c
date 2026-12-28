/*
 * Regression & contract test for Pass-1 Win11 26100 Diff Fuzzer Wave F10:
 *   #42 ntmarta: AccConvertAccessMaskToActrlAccess direct ACCESS_RIGHTS return,
 *                AccConvertAccessToSD swapped args 8/9 (ppSD, pSDSize),
 *                AccConvertAclToAccess NULL arg2 -> ERROR_INVALID_PARAMETER + valid round-trip
 *   #43 ntdll:   RtlIsPartialPlaceholderFileInfo rejects classes 4 & 34 with STATUS_NOT_SUPPORTED
 *   #44 ntdll:   RtlCreateEnvironmentEx(src_env != NULL, &env, EMPTY=4) -> STATUS_INVALID_PARAMETER_MIX
 *   #45 ntdll:   RtlAddResourceAttributeAce (STATUS_ALLOTTED_SPACE_EXCEEDED, ace_rev=1),
 *                RtlAddScopedPolicyIDAce (S-1-17-* authority + mask==0),
 *                RtlAddAccessFilterAce (ace_type==0x15 + valid 'artx' bytecode),
 *                RtlOwnerAcesPresent (PACL ABI, FALSE on SECURITY_DESCRIPTOR),
 *                RtlNormalizeSecurityDescriptor (CheckOnly=TRUE leaves NewSdLen untouched),
 *                RtlReplaceSidInSd (same-length in-place offset & AclSize preservation + diff-len),
 *                RtlpMergeSecurityAttributeInformation(NULL, NULL, ...) -> STATUS_SUCCESS
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <accctrl.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} US_F10;

typedef struct {
    LPCWSTR Name;
    USHORT  ValueType;
    USHORT  Reserved;
    ULONG   Flags;
    ULONG   ValueCount;
    const void *Values;
} CLAIM_ATTR_V1_F10;

typedef struct {
    USHORT Version;
    USHORT Reserved;
    ULONG  AttributeCount;
    const CLAIM_ATTR_V1_F10 *pAttributeV1;
} CLAIM_ATTRS_INFO_F10;

static const BYTE kSidWorld[12]       = { 1, 1, 0,0,0,0,0,1, 0,0,0,0 };   /* S-1-1-0 */
static const BYTE kSidOwnerRights[12] = { 1, 1, 0,0,0,0,0,3, 4,0,0,0 };   /* S-1-3-4 */
static const BYTE kSidAuthUsers[12]   = { 1, 1, 0,0,0,0,0,5, 11,0,0,0 };  /* S-1-5-11 */
static const BYTE kSidSystem[12]      = { 1, 1, 0,0,0,0,0,5, 18,0,0,0 };  /* S-1-5-18 */
static const BYTE kSidScopedPol[12]   = { 1, 1, 0,0,0,0,0,17, 1,0,0,0 };  /* S-1-17-1 */
static const BYTE kSidAdmins[16]      = { 1, 2, 0,0,0,0,0,5, 32,0,0,0, 0x20,0x02,0,0 }; /* S-1-5-32-544 */

/* ===================================================================== #42 NTMARTA */
static void test_ntmarta_f10(void)
{
    HMODULE hm = LoadLibraryA("ntmarta.dll");
    CHECK(hm != NULL, "LoadLibrary(ntmarta.dll)");
    if (!hm) return;

    typedef ACCESS_RIGHTS (WINAPI *pMask2Actrl)(ACCESS_MASK, SE_OBJECT_TYPE, BOOL, void *);
    typedef DWORD (WINAPI *pSD2Acc)(SE_OBJECT_TYPE, PSECURITY_DESCRIPTOR, PVOID *, PVOID *, LPWSTR *, LPWSTR *);
    typedef DWORD (WINAPI *pAcc2SD)(SE_OBJECT_TYPE, SECURITY_INFORMATION, PVOID, PVOID, LPCWSTR, LPCWSTR, DWORD, PSECURITY_DESCRIPTOR *, PULONG);
    typedef DWORD (WINAPI *pAcc2SecDesc)(PVOID, PVOID, LPCWSTR, LPCWSTR, PSECURITY_DESCRIPTOR *);
    typedef DWORD (WINAPI *pAcl2Acc)(PACL, void *, PVOID *);
    typedef DWORD (WINAPI *pSetEntriesAList)(ULONG, void *, ULONG, LPCWSTR, void *, void *, void *, void **);

    pMask2Actrl      fnMask2Actrl = (pMask2Actrl)(void *)GetProcAddress(hm, "AccConvertAccessMaskToActrlAccess");
    pSD2Acc          fnSD2Acc     = (pSD2Acc)(void *)GetProcAddress(hm, "AccConvertSDToAccess");
    pAcc2SD          fnAcc2SD     = (pAcc2SD)(void *)GetProcAddress(hm, "AccConvertAccessToSD");
    pAcc2SecDesc     fnAcc2SecD   = (pAcc2SecDesc)(void *)GetProcAddress(hm, "AccConvertAccessToSecurityDescriptor");
    pAcl2Acc         fnAcl2Acc    = (pAcl2Acc)(void *)GetProcAddress(hm, "AccConvertAclToAccess");
    pSetEntriesAList fnSetAList   = (pSetEntriesAList)(void *)GetProcAddress(hm, "AccSetEntriesInAList");

    CHECK(fnMask2Actrl && fnSD2Acc && fnAcc2SD && fnAcc2SecD && fnAcl2Acc && fnSetAList, "ntmarta exports present");
    if (!fnMask2Actrl || !fnSD2Acc || !fnAcc2SD || !fnAcc2SecD || !fnAcl2Acc || !fnSetAList) {
        FreeLibrary(hm);
        return;
    }

    /* 42a. AccConvertAccessMaskToActrlAccess: returns ACCESS_RIGHTS directly in EAX/RAX, arg 4 untouched */
    ACCESS_RIGHTS canary = 0xDEADBEEFu;
    CHECK(fnMask2Actrl(GENERIC_READ, SE_FILE_OBJECT, FALSE, &canary) == 0x90000000u && canary == 0xDEADBEEFu,
          "GENERIC_READ -> 0x90000000, canary untouched");
    CHECK(fnMask2Actrl(GENERIC_ALL, SE_FILE_OBJECT, FALSE, &canary) == 0xF8000000u && canary == 0xDEADBEEFu,
          "GENERIC_ALL -> 0xF8000000");
    CHECK(fnMask2Actrl(FILE_ALL_ACCESS, SE_FILE_OBJECT, FALSE, &canary) == 0xF8000000u && canary == 0xDEADBEEFu,
          "FILE_ALL_ACCESS -> 0xF8000000");
    CHECK(fnMask2Actrl(READ_CONTROL, SE_FILE_OBJECT, FALSE, NULL) == 0x10000000u,
          "READ_CONTROL (NULL arg4) -> 0x10000000");
    CHECK(fnMask2Actrl(DELETE | WRITE_DAC | WRITE_OWNER, SE_FILE_OBJECT, FALSE, NULL) == 0x68000000u,
          "DELETE|WRITE_DAC|WRITE_OWNER -> 0x68000000");
    CHECK(fnMask2Actrl(ACCESS_SYSTEM_SECURITY, SE_FILE_OBJECT, TRUE, NULL) == 0x04000000u,
          "ACCESS_SYSTEM_SECURITY -> 0x04000000");
    CHECK(fnMask2Actrl(0, SE_FILE_OBJECT, FALSE, &canary) == 0u && canary == 0xDEADBEEFu,
          "mask=0 -> 0");
    CHECK(fnMask2Actrl(GENERIC_ALL, SE_REGISTRY_KEY, FALSE, NULL) == 0x78000000u,
          "SE_REGISTRY_KEY GENERIC_ALL -> 0x78000000");

    /* Build sample self-relative SD for AccConvert* round-trips */
    BYTE acl_b[128];
    memset(acl_b, 0, sizeof(acl_b));
    CHECK(InitializeAcl((PACL)acl_b, sizeof(acl_b), ACL_REVISION), "InitializeAcl");
    CHECK(AddAccessAllowedAce((PACL)acl_b, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, (PSID)(uintptr_t)kSidWorld),
          "AddAccessAllowedAce");
    SECURITY_DESCRIPTOR abs_sd;
    InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorOwner(&abs_sd, (PSID)(uintptr_t)kSidWorld, FALSE);
    SetSecurityDescriptorGroup(&abs_sd, (PSID)(uintptr_t)kSidAuthUsers, FALSE);
    SetSecurityDescriptorDacl(&abs_sd, TRUE, (PACL)acl_b, FALSE);
    BYTE sr_sd[256];
    DWORD sr_sz = sizeof(sr_sd);
    CHECK(MakeSelfRelativeSD(&abs_sd, sr_sd, &sr_sz), "MakeSelfRelativeSD");

    /* 42b. AccConvertAccessToSD: Win11 26100 (ObjectType, SecurityInfo, pAccess, pAudit, lpOwner, lpGroup, dwFlags, ppSD, pSDSize) */
    PVOID al = NULL;
    DWORD err = fnSD2Acc(SE_KERNEL_OBJECT, sr_sd, &al, NULL, NULL, NULL);
    CHECK(err == ERROR_SUCCESS && al != NULL, "AccConvertSDToAccess err=%lu", (unsigned long)err);
    if (err == ERROR_SUCCESS && al) {
        PSECURITY_DESCRIPTOR out_sd = NULL;
        ULONG out_len = 0xCAFEBABEu;
        err = fnAcc2SD(SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, al, NULL, NULL, NULL, 0, &out_sd, &out_len);
        CHECK(err == ERROR_SUCCESS && out_sd != NULL && IsValidSecurityDescriptor(out_sd),
              "AccConvertAccessToSD err=%lu sd=%p", (unsigned long)err, out_sd);
        if (out_sd) {
            SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
            DWORD rev = 0;
            CHECK(GetSecurityDescriptorControl(out_sd, &ctrl, &rev) && ctrl == 0x0104u,
                  "AccConvertAccessToSD abs ctrl=0x%04x (expected 0x0104)", (unsigned)ctrl);
            ULONG expected_len = (ULONG)(sizeof(void *) == 8 ? 68u : 48u);
            CHECK(out_len == expected_len,
                  "AccConvertAccessToSD len=%lu expected=%lu", (unsigned long)out_len, (unsigned long)expected_len);
            LocalFree(out_sd);
        }

        /* Win11 26100: pSDSize == NULL -> ERROR_INVALID_PARAMETER (87) */
        out_sd = NULL;
        err = fnAcc2SD(SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, al, NULL, NULL, NULL, 0, &out_sd, NULL);
        CHECK(err == ERROR_INVALID_PARAMETER && out_sd == NULL,
              "AccConvertAccessToSD(NULL len) err=%lu", (unsigned long)err);

        /* Arg 8 == NULL -> ERROR_INVALID_PARAMETER */
        out_len = 123;
        CHECK(fnAcc2SD(SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, al, NULL, NULL, NULL, 0, NULL, &out_len) == ERROR_INVALID_PARAMETER,
              "AccConvertAccessToSD(NULL ppSD) -> ERROR_INVALID_PARAMETER");

        /* Missing required pointer for requested SecurityInfo bit -> ERROR_INVALID_PARAMETER */
        CHECK(fnAcc2SD(SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, 0, &out_sd, &out_len) == ERROR_INVALID_PARAMETER,
              "AccConvertAccessToSD(DACL_SI, NULL al) -> ERROR_INVALID_PARAMETER");

        LocalFree(al);
    }

    /* 42c. AccConvertAclToAccess: arg 2 == NULL -> ERROR_INVALID_PARAMETER (87); valid round-trip works */
    PVOID al2 = (PVOID)(uintptr_t)1;
    err = fnAcl2Acc((PACL)acl_b, NULL, &al2);
    CHECK(err == ERROR_INVALID_PARAMETER && al2 == NULL,
          "AccConvertAclToAccess(NULL p2) err=%lu al=%p", (unsigned long)err, al2);

    al2 = NULL;
    err = fnAcl2Acc((PACL)acl_b, (void *)L"", &al2);
    CHECK(err == ERROR_SUCCESS && al2 != NULL, "AccConvertAclToAccess(valid p2) err=%lu", (unsigned long)err);
    if (al2) {
        PSECURITY_DESCRIPTOR rt_sd = NULL;
        CHECK(fnAcc2SecD(al2, NULL, NULL, NULL, &rt_sd) == ERROR_SUCCESS && rt_sd && IsValidSecurityDescriptor(rt_sd),
              "AccConvertAclToAccess -> AccConvertAccessToSecurityDescriptor round-trip");
        if (rt_sd) LocalFree(rt_sd);
        LocalFree(al2);
    }

    /* Internal caller AccSetEntriesInAList must stay working after AccConvertAclToAccess NULL-p2 check */
    {
        ACTRL_ACCESS_ENTRYW ent;
        memset(&ent, 0, sizeof(ent));
        BuildTrusteeWithSidW(&ent.Trustee, (PSID)(uintptr_t)kSidWorld);
        ent.fAccessFlags = ACTRL_ACCESS_ALLOWED;
        ent.Access = FILE_READ_DATA;
        void *al_out = NULL;
        err = fnSetAList(1, &ent, 1 /* GRANT_ACCESS */, NULL, NULL, NULL, NULL, &al_out);
        CHECK(err == ERROR_SUCCESS && al_out != NULL, "AccSetEntriesInAList err=%lu", (unsigned long)err);
        if (al_out) LocalFree(al_out);
    }

    FreeLibrary(hm);
}

/* ===================================================================== #43 & #44 NTDLL PROC/RTL */
static void test_ntdll_proc_rtl_f10(HMODULE nt)
{
    typedef LONG (WINAPI *pIPPH)(const void *, ULONG, BOOLEAN *);
    typedef LONG (WINAPI *pCreateEnvEx)(PVOID, PVOID *, ULONG);
    typedef LONG (WINAPI *pDestroyEnv)(PVOID);
    typedef LONG (WINAPI *pQueryEnvU)(const WCHAR *, const US_F10 *, US_F10 *);

    pIPPH        fnIPPH       = (pIPPH)(void *)GetProcAddress(nt, "RtlIsPartialPlaceholderFileInfo");
    pCreateEnvEx fnCreateEnv  = (pCreateEnvEx)(void *)GetProcAddress(nt, "RtlCreateEnvironmentEx");
    pDestroyEnv  fnDestroyEnv = (pDestroyEnv)(void *)GetProcAddress(nt, "RtlDestroyEnvironment");
    pQueryEnvU   fnQueryEnvU  = (pQueryEnvU)(void *)GetProcAddress(nt, "RtlQueryEnvironmentVariable_U");

    CHECK(fnIPPH && fnCreateEnv && fnDestroyEnv && fnQueryEnvU, "ntdll_proc_rtl exports present");
    if (!fnIPPH || !fnCreateEnv || !fnDestroyEnv || !fnQueryEnvU) return;

    /* #43. RtlIsPartialPlaceholderFileInfo rejects classes 4 & 34 with STATUS_NOT_SUPPORTED */
    BYTE fi[128];
    memset(fi, 0, sizeof(fi));
    *(DWORD *)(fi + 32) = 0x00400000u; /* FileBasicInformation offset */
    *(DWORD *)(fi + 48) = 0x00400000u; /* FileNetworkOpenInformation offset */
    BOOLEAN p = 0xA5;
    CHECK(fnIPPH(fi, 4, &p) == (LONG)0xC00000BBu && p == 0xA5,
          "IPPH(cls=4 FileBasicInformation) -> STATUS_NOT_SUPPORTED, p untouched");
    CHECK(fnIPPH(fi, 34, &p) == (LONG)0xC00000BBu && p == 0xA5,
          "IPPH(cls=34 FileNetworkOpenInformation) -> STATUS_NOT_SUPPORTED, p untouched");
    CHECK(fnIPPH(fi, 84, &p) == (LONG)0xC0000003u && p == 0xA5,
          "IPPH(cls=84) -> STATUS_INVALID_INFO_CLASS");

    /* Positive contract on supported classes (2, 35, 37) */
    memset(fi, 0, sizeof(fi));
    *(DWORD *)(fi + 56) = 0x00400000u;
    p = 0xA5;
    CHECK(fnIPPH(fi, 37, &p) == 0 && p == 1, "IPPH(cls=37, RECALL_ON_DATA) -> 1");
    *(DWORD *)(fi + 56) = FILE_ATTRIBUTE_NORMAL;
    CHECK(fnIPPH(fi, 2, &p) == 0 && p == 0, "IPPH(cls=2, NORMAL) -> 0");
    memset(fi, 0, sizeof(fi));
    *(DWORD *)(fi + 0) = 0x00040000u; /* RECALL_ON_OPEN */
    CHECK(fnIPPH(fi, 35, &p) == 0 && p == 1, "IPPH(cls=35, RECALL_ON_OPEN) -> 1");

    /* #44. RtlCreateEnvironmentEx(src != NULL, &env, EMPTY=4) -> STATUS_INVALID_PARAMETER_MIX */
    static const WCHAR kWideSrc[] = L"F10_K=VAL\0\0";
    static const char  kAnsiSrc[] = "F10_A=123\0\0";
    PVOID env = (PVOID)(uintptr_t)0x11223344u;
    LONG st = fnCreateEnv((PVOID)(uintptr_t)kWideSrc, &env, 4u);
    CHECK(st == (LONG)0xC0000030u && env == (PVOID)(uintptr_t)0x11223344u,
          "CreateEnvEx(src!=NULL, EMPTY) st=0x%08lx env=%p", (unsigned long)(uint32_t)st, env);
    CHECK(fnCreateEnv(NULL, &env, 5u) == (LONG)0xC0000030u, "CreateEnvEx(NULL, EMPTY|TRANSLATE) -> INVALID_PARAMETER_MIX");
    CHECK(fnCreateEnv((PVOID)(uintptr_t)kAnsiSrc, &env, 2u) == (LONG)0xC00000F1u, "CreateEnvEx(FROM_OEM alone) -> INVALID_PARAMETER_3");
    CHECK(fnCreateEnv((PVOID)(uintptr_t)kAnsiSrc, &env, 8u) == (LONG)0xC00000F1u, "CreateEnvEx(unknown flag) -> INVALID_PARAMETER_3");

    /* Valid EMPTY (NULL src + flag 4) & TRANSLATE (ANSI/OEM) round-trips */
    env = NULL;
    CHECK(fnCreateEnv(NULL, &env, 4u) == 0 && env != NULL, "CreateEnvEx(NULL, EMPTY) succeeds");
    if (env) {
        CHECK(((const WCHAR *)env)[0] == 0 && ((const WCHAR *)env)[1] == 0, "EMPTY env double-NUL");
        fnDestroyEnv(env);
        env = NULL;
    }
    CHECK(fnCreateEnv((PVOID)(uintptr_t)kAnsiSrc, &env, 1u) == 0 && env != NULL, "CreateEnvEx(ANSI, TRANSLATE) succeeds");
    if (env) {
        WCHAR kbuf[] = L"F10_A", vbuf[32] = { 0 };
        US_F10 ku = { 10, 12, kbuf }, vu = { 0, sizeof(vbuf), vbuf };
        CHECK(fnQueryEnvU((const WCHAR *)env, &ku, &vu) == 0 && vu.Length == 6 && memcmp(vbuf, L"123", 6) == 0,
              "CreateEnvEx ANSI value query");
        fnDestroyEnv(env);
        env = NULL;
    }
}

/* ===================================================================== #45 NTDLL SEC SYSCALLS */
static void test_ntdll_sec_f10(HMODULE nt)
{
    typedef LONG    (WINAPI *pAddResAce)(PACL, ULONG, ULONG, DWORD, const void *, const void *, ULONG *);
    typedef LONG    (WINAPI *pAddScoped)(PACL, ULONG, ULONG, DWORD, const void *);
    typedef LONG    (WINAPI *pAddFilter)(PACL, ULONG, ULONG, const void *, BYTE, DWORD, const void *, ULONG);
    typedef PVOID   (WINAPI *pFindAce)(const ACL *, BYTE, ULONG *);
    typedef LONG    (WINAPI *pGetAcesSz)(const ACL *, ULONG *);
    typedef BOOLEAN (WINAPI *pOwnerPres)(const void *);
    typedef BOOLEAN (WINAPI *pNormSd)(PVOID *, ULONG, PVOID *, ULONG *, BOOLEAN);
    typedef LONG    (WINAPI *pReplSid)(PVOID, const void *, const void *, ULONG *);
    typedef LONG    (WINAPI *pMergeSec)(const ACL *, const ACL *, PACL *, BOOLEAN);

    pAddResAce fnAddRes    = (pAddResAce)(void *)GetProcAddress(nt, "RtlAddResourceAttributeAce");
    pAddScoped fnAddScoped = (pAddScoped)(void *)GetProcAddress(nt, "RtlAddScopedPolicyIDAce");
    pAddFilter fnAddFilter = (pAddFilter)(void *)GetProcAddress(nt, "RtlAddAccessFilterAce");
    pFindAce   fnFindAce   = (pFindAce)(void *)GetProcAddress(nt, "RtlFindAceByType");
    pGetAcesSz fnGetAcesSz = (pGetAcesSz)(void *)GetProcAddress(nt, "RtlGetAcesBufferSize");
    pOwnerPres fnOwnerPres = (pOwnerPres)(void *)GetProcAddress(nt, "RtlOwnerAcesPresent");
    pNormSd    fnNormSd    = (pNormSd)(void *)GetProcAddress(nt, "RtlNormalizeSecurityDescriptor");
    pReplSid   fnReplSid   = (pReplSid)(void *)GetProcAddress(nt, "RtlReplaceSidInSd");
    pMergeSec  fnMergeSec  = (pMergeSec)(void *)GetProcAddress(nt, "RtlpMergeSecurityAttributeInformation");

    CHECK(fnAddRes && fnAddScoped && fnAddFilter && fnFindAce && fnGetAcesSz &&
          fnOwnerPres && fnNormSd && fnReplSid && fnMergeSec, "ntdll_sec exports present");
    if (!fnAddRes || !fnAddScoped || !fnAddFilter || !fnFindAce || !fnGetAcesSz ||
        !fnOwnerPres || !fnNormSd || !fnReplSid || !fnMergeSec) return;

    /* 45a, 45b, 45c: exact p8s1 ACL sequence -> sz == 152 */
    {
        BYTE acl_buf[256], tiny_acl[16];
        memset(acl_buf, 0, sizeof(acl_buf));
        memset(tiny_acl, 0, sizeof(tiny_acl));
        InitializeAcl((PACL)acl_buf, sizeof(acl_buf), ACL_REVISION);
        InitializeAcl((PACL)tiny_acl, sizeof(tiny_acl), ACL_REVISION);

        uint64_t val = 42;
        CLAIM_ATTR_V1_F10 attr = { L"P8://AttrOne", 2 /* UINT64 */, 0, 0, 1, &val };
        CLAIM_ATTRS_INFO_F10 cinfo = { 1, 0, 1, &attr };

        ULONG rl = 0;
        CHECK(fnAddRes((PACL)acl_buf, ACL_REVISION, 0, 0, kSidWorld, &cinfo, &rl) == 0 && rl == 84u,
              "45a/b AddResAce ok rl=%lu", (unsigned long)rl);
        rl = 0;
        CHECK(fnAddRes((PACL)tiny_acl, ACL_REVISION, 0, 0, kSidWorld, &cinfo, &rl) == (LONG)0xC0000099u && rl == 84u,
              "45a AddResAce tiny -> STATUS_ALLOTTED_SPACE_EXCEEDED rl=%lu", (unsigned long)rl);
        CHECK(fnAddRes((PACL)acl_buf, 1, 0, 0, kSidWorld, &cinfo, &rl) == 0,
              "45b AddResAce ace_rev=1 -> STATUS_SUCCESS");
        CHECK(fnAddRes((PACL)acl_buf, 0, 0, 0, kSidWorld, &cinfo, &rl) == (LONG)0xC0000059u,
              "45b AddResAce ace_rev=0 -> STATUS_REVISION_MISMATCH");
        CHECK(fnAddRes((PACL)acl_buf, 5, 0, 0, kSidWorld, &cinfo, &rl) == (LONG)0xC0000059u,
              "45b AddResAce ace_rev=5 -> STATUS_REVISION_MISMATCH");

        /* 45c: rejected invalid scoped/filter ACEs keep ACL size at 152 */
        CHECK(fnAddScoped((PACL)acl_buf, ACL_REVISION, 0, 0, kSidWorld) == (LONG)0xC000000Du,
              "45c AddScoped(S-1-1-0) -> STATUS_INVALID_PARAMETER");
        CHECK(fnAddScoped((PACL)acl_buf, ACL_REVISION, 0, 0, kSidSystem) == (LONG)0xC000000Du,
              "45c AddScoped(S-1-5-18) -> STATUS_INVALID_PARAMETER");
        CHECK(fnAddScoped((PACL)acl_buf, ACL_REVISION, 0, GENERIC_READ, kSidScopedPol) == (LONG)0xC000000Du,
              "45c AddScoped(non-zero mask) -> STATUS_INVALID_PARAMETER");

        static const BYTE kBareArtx[4] = { 0x61, 0x72, 0x74, 0x78 };
        static const BYTE kBadCond[8]  = { 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00 };
        CHECK(fnAddFilter((PACL)acl_buf, ACL_REVISION, 0, kSidWorld, 0x15, GENERIC_READ, kBareArtx, sizeof(kBareArtx)) == (LONG)0xC000000Du,
              "45c AddFilter(bare 'artx') -> STATUS_INVALID_PARAMETER");
        CHECK(fnAddFilter((PACL)acl_buf, ACL_REVISION, 0, kSidWorld, 0x15, GENERIC_READ, kBadCond, sizeof(kBadCond)) == (LONG)0xC000000Du,
              "45c AddFilter(bad magic) -> STATUS_INVALID_PARAMETER");
        CHECK(fnAddFilter((PACL)acl_buf, ACL_REVISION, 0, kSidWorld, 0x00, GENERIC_READ, NULL, 0) == (LONG)0xC000000Du,
              "45c AddFilter(bad ace_type=0) -> STATUS_INVALID_PARAMETER");

        ULONG asz = 0;
        CHECK(fnGetAcesSz((PACL)acl_buf, &asz) == 0 && asz == 152u,
              "45a-c RtlGetAcesBufferSize=%lu (expected 152)", (unsigned long)asz);

        /* Positive contract: valid S-1-17-1 scoped policy ACE & valid conditional filter ACE succeed */
        CHECK(fnAddScoped((PACL)acl_buf, ACL_REVISION, 0, 0, kSidScopedPol) == 0,
              "45c AddScoped(S-1-17-1) succeeds");
        ULONG fidx = 0;
        CHECK(fnFindAce((PACL)acl_buf, 0x13, &fidx) != NULL && fidx == 2u, "found ScopedPolicyIDAce at idx 2");

        static const BYTE kValidCond[8] = { 0x61, 0x72, 0x74, 0x78, 0x01, 0x00, 0x00, 0x00 };
        CHECK(fnAddFilter((PACL)acl_buf, ACL_REVISION, 0, kSidWorld, 0x15, GENERIC_READ, kValidCond, sizeof(kValidCond)) == 0,
              "45c AddFilter(valid 'artx'+op) succeeds");
        fidx = 0;
        CHECK(fnFindAce((PACL)acl_buf, 0x15, &fidx) != NULL && fidx == 3u, "found AccessFilterAce at idx 3");
    }

    /* 45d: RtlOwnerAcesPresent takes PACL, returns FALSE on SECURITY_DESCRIPTOR */
    {
        BYTE dacl_b[128];
        memset(dacl_b, 0, sizeof(dacl_b));
        InitializeAcl((PACL)dacl_b, sizeof(dacl_b), ACL_REVISION);
        AddAccessAllowedAce((PACL)dacl_b, ACL_REVISION, GENERIC_READ, (PSID)(uintptr_t)kSidWorld);
        CHECK(!fnOwnerPres(NULL), "45d RtlOwnerAcesPresent(NULL) -> FALSE");
        CHECK(!fnOwnerPres((PACL)dacl_b), "45d RtlOwnerAcesPresent(ACL without S-1-3-4) -> FALSE");

        AddAccessAllowedAce((PACL)dacl_b, ACL_REVISION, READ_CONTROL, (PSID)(uintptr_t)kSidOwnerRights);
        CHECK(fnOwnerPres((PACL)dacl_b) == TRUE, "45d RtlOwnerAcesPresent(ACL with S-1-3-4) -> TRUE");

        SECURITY_DESCRIPTOR abs_sd;
        InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorDacl(&abs_sd, TRUE, (PACL)dacl_b, FALSE);
        BYTE sr_sd[256];
        DWORD sr_sz = sizeof(sr_sd);
        CHECK(MakeSelfRelativeSD(&abs_sd, sr_sd, &sr_sz), "MakeSelfRelativeSD");
        CHECK(!fnOwnerPres(&abs_sd), "45d RtlOwnerAcesPresent(abs SD) -> FALSE");
        CHECK(!fnOwnerPres(sr_sd), "45d RtlOwnerAcesPresent(self-rel SD) -> FALSE");
    }

    /* 45e: RtlNormalizeSecurityDescriptor(CheckOnly=TRUE) leaves *NewSdLen untouched */
    {
        BYTE dacl_b[128];
        memset(dacl_b, 0, sizeof(dacl_b));
        InitializeAcl((PACL)dacl_b, sizeof(dacl_b), ACL_REVISION);
        AddAccessAllowedAce((PACL)dacl_b, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, (PSID)(uintptr_t)kSidWorld);
        AddAccessAllowedAce((PACL)dacl_b, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, (PSID)(uintptr_t)kSidWorld);
        AddAccessAllowedAce((PACL)dacl_b, ACL_REVISION, READ_CONTROL, (PSID)(uintptr_t)kSidOwnerRights);
        SECURITY_DESCRIPTOR abs_sd;
        InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorOwner(&abs_sd, (PSID)(uintptr_t)kSidWorld, FALSE);
        SetSecurityDescriptorGroup(&abs_sd, (PSID)(uintptr_t)kSidAuthUsers, FALSE);
        SetSecurityDescriptorDacl(&abs_sd, TRUE, (PACL)dacl_b, FALSE);
        BYTE sr_sd[256];
        DWORD sr_sz = sizeof(sr_sd);
        CHECK(MakeSelfRelativeSD(&abs_sd, sr_sd, &sr_sz), "MakeSelfRelativeSD dup");
        ULONG sd_len = GetSecurityDescriptorLength(sr_sd);

        PVOID cur = sr_sd;
        ULONG out_len = 0;
        CHECK(fnNormSd(&cur, sd_len, NULL, &out_len, TRUE) == TRUE && out_len == 0u,
              "45e NormSD CheckOnly=TRUE leaves nl=0 (got %lu)", (unsigned long)out_len);
        out_len = 0x1234u;
        CHECK(fnNormSd(&cur, sd_len, NULL, &out_len, TRUE) == TRUE && out_len == 0x1234u,
              "45e NormSD CheckOnly=TRUE preserves sentinel (got 0x%lx)", (unsigned long)out_len);

        PVOID norm = NULL;
        out_len = 0;
        CHECK(fnNormSd(&cur, sd_len, &norm, &out_len, FALSE) == TRUE && norm != NULL && out_len == 92u,
              "45e NormSD CheckOnly=FALSE allocates 92B (got %lu)", (unsigned long)out_len);
        if (norm) {
            PVOID cur2 = norm;
            ULONG len2 = 0x5678u;
            CHECK(fnNormSd(&cur2, out_len, NULL, &len2, TRUE) == FALSE && len2 == 0x5678u,
                  "45e already-normalized SD returns FALSE");
            HeapFree(GetProcessHeap(), 0, norm);
        }
    }

    /* 45f: RtlReplaceSidInSd preserves layout/AclSize in-place for same-length SIDs + supports diff-length */
    {
        BYTE dacl_b[128];
        memset(dacl_b, 0, sizeof(dacl_b));
        InitializeAcl((PACL)dacl_b, sizeof(dacl_b), ACL_REVISION);
        AddAccessAllowedAce((PACL)dacl_b, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, (PSID)(uintptr_t)kSidWorld);
        AddAccessAllowedAce((PACL)dacl_b, ACL_REVISION, READ_CONTROL, (PSID)(uintptr_t)kSidOwnerRights);
        SECURITY_DESCRIPTOR abs_sd;
        InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorOwner(&abs_sd, (PSID)(uintptr_t)kSidWorld, FALSE);
        SetSecurityDescriptorGroup(&abs_sd, (PSID)(uintptr_t)kSidAuthUsers, FALSE);
        SetSecurityDescriptorDacl(&abs_sd, TRUE, (PACL)dacl_b, FALSE);
        BYTE sr_sd[256];
        DWORD sr_sz = sizeof(sr_sd);
        CHECK(MakeSelfRelativeSD(&abs_sd, sr_sd, &sr_sz), "MakeSelfRelativeSD replace");

        DWORD orig_o = *(const DWORD *)(sr_sd + 4);
        DWORD orig_g = *(const DWORD *)(sr_sd + 8);
        DWORD orig_d = *(const DWORD *)(sr_sd + 16);
        ULONG repl = 0;
        CHECK(fnReplSid(sr_sd, kSidWorld, kSidAuthUsers, &repl) == 0 && repl == 2u,
              "45f RtlReplaceSidInSd same-len repl=%lu", (unsigned long)repl);
        CHECK(*(const DWORD *)(sr_sd + 4) == orig_o &&
              *(const DWORD *)(sr_sd + 8) == orig_g &&
              *(const DWORD *)(sr_sd + 16) == orig_d,
              "45f same-len preserves SD part offsets in-place");
        PACL rd_dacl = NULL; BOOL pres = FALSE, def = FALSE;
        CHECK(GetSecurityDescriptorDacl(sr_sd, &pres, &rd_dacl, &def) && pres && rd_dacl && rd_dacl->AclSize == 128u,
              "45f same-len preserves DACL AclSize=%u (expected 128)", rd_dacl ? rd_dacl->AclSize : 0);
        PSID rd_own = NULL;
        CHECK(GetSecurityDescriptorOwner(sr_sd, &rd_own, &def) && rd_own && EqualSid(rd_own, (PSID)(uintptr_t)kSidAuthUsers),
              "45f owner replaced with AuthUsers");

        /* Different-length SID shrink (16B S-1-5-32-544 -> 12B S-1-1-0) */
        BYTE dacl_d[128];
        memset(dacl_d, 0, sizeof(dacl_d));
        InitializeAcl((PACL)dacl_d, sizeof(dacl_d), ACL_REVISION);
        AddAccessAllowedAce((PACL)dacl_d, ACL_REVISION, GENERIC_READ, (PSID)(uintptr_t)kSidAdmins);
        InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorOwner(&abs_sd, (PSID)(uintptr_t)kSidAdmins, FALSE);
        SetSecurityDescriptorDacl(&abs_sd, TRUE, (PACL)dacl_d, FALSE);
        sr_sz = sizeof(sr_sd);
        CHECK(MakeSelfRelativeSD(&abs_sd, sr_sd, &sr_sz), "MakeSelfRelativeSD shrink");
        repl = 0;
        CHECK(fnReplSid(sr_sd, kSidAdmins, kSidWorld, &repl) == 0 && repl == 2u && IsValidSecurityDescriptor(sr_sd),
              "45f diff-len shrink repl=%lu", (unsigned long)repl);
    }

    /* 45g: RtlpMergeSecurityAttributeInformation(NULL, NULL, &outAcl, FALSE) -> STATUS_SUCCESS (0) */
    {
        PACL merged = (PACL)(uintptr_t)0x1234;
        CHECK(fnMergeSec(NULL, NULL, &merged, FALSE) == 0 && merged == NULL,
              "45g RtlpMergeSecurityAttributeInformation(NULL,NULL) -> 0, out=%p", (void *)merged);
        CHECK(fnMergeSec(NULL, NULL, NULL, FALSE) == (LONG)0xC000000Du,
              "45g RtlpMergeSecurityAttributeInformation(NULL ppMerged) -> STATUS_INVALID_PARAMETER");
    }
}

typedef struct {
    volatile LONG stop;
    BYTE sid[12];
    BYTE cond[8];
} TOCTOU_FLIP_F10;

static DWORD WINAPI toctou_flip_worker(LPVOID param)
{
    TOCTOU_FLIP_F10 *ctx = (TOCTOU_FLIP_F10 *)param;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        ctx->sid[7] = 17;
        ctx->cond[0] = 'a'; ctx->cond[1] = 'r'; ctx->cond[2] = 't'; ctx->cond[3] = 'x';
        ctx->sid[7] = 5;
        ctx->cond[0] = 'X'; ctx->cond[1] = 'X'; ctx->cond[2] = 'X'; ctx->cond[3] = 'X';
    }
    return 0;
}

static void test_ntdll_sec_toctou_f10(HMODULE nt)
{
    typedef LONG (WINAPI *pAddScoped)(PACL, ULONG, ULONG, DWORD, const void *);
    typedef LONG (WINAPI *pAddFilter)(PACL, ULONG, ULONG, const void *, BYTE, DWORD, const void *, ULONG);
    pAddScoped fnAddScoped = (pAddScoped)(void *)GetProcAddress(nt, "RtlAddScopedPolicyIDAce");
    pAddFilter fnAddFilter = (pAddFilter)(void *)GetProcAddress(nt, "RtlAddAccessFilterAce");
    if (!fnAddScoped || !fnAddFilter) return;

    TOCTOU_FLIP_F10 ctx;
    memset(&ctx, 0, sizeof(ctx));
    memcpy(ctx.sid, kSidScopedPol, sizeof(kSidScopedPol));
    memcpy(ctx.cond, "artx\x01\x00\x00\x00", 8);

    HANDLE th = CreateThread(NULL, 0, toctou_flip_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "toctou flipper thread created");
    if (!th) return;

    int bad_scoped = 0, bad_filter = 0;
    for (int i = 0; i < 4000; i++) {
        BYTE acl_s[64], acl_f[64];
        InitializeAcl((PACL)acl_s, sizeof(acl_s), ACL_REVISION);
        if (fnAddScoped((PACL)acl_s, ACL_REVISION, 0, 0, ctx.sid) == 0) {
            /* Written ACE starts at offset 8 (ACL hdr); SID starts at offset 8+8=16; auth byte at 16+7=23 */
            if (acl_s[23] != 17) bad_scoped++;
        }
        InitializeAcl((PACL)acl_f, sizeof(acl_f), ACL_REVISION);
        if (fnAddFilter((PACL)acl_f, ACL_REVISION, 0, kSidWorld, 0x15, GENERIC_READ, ctx.cond, 8) == 0) {
            /* Written ACE starts at offset 8; SID (12B) at 16..27; cond starts at 28 */
            if (memcmp(acl_f + 28, "artx", 4) != 0) bad_filter++;
        }
    }

    InterlockedExchange(&ctx.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CHECK(bad_scoped == 0, "45c RtlAddScopedPolicyIDAce single-snapshot TOCTOU bad=%d", bad_scoped);
    CHECK(bad_filter == 0, "45c RtlAddAccessFilterAce single-snapshot TOCTOU bad=%d", bad_filter);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll.dll)");
    if (nt) {
        test_ntmarta_f10();
        test_ntdll_proc_rtl_f10(nt);
        test_ntdll_sec_f10(nt);
        test_ntdll_sec_toctou_f10(nt);
    }
    if (g_fails) {
        fprintf(stderr, "TEST_FUZZ_F10_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_F10_1440 OK\n");
    return 0;
}
