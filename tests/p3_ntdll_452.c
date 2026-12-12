/*
 * Comprehensive test for Topic 452 (P3-1 Core Kernel Part 1 — ntdll.dll 100% REAL-Wine closure).
 * Exercises export resolution, SID/ACL/ACE/SD/LUID security helpers, LZNT1 + XPRESS compression,
 * ALPC message attributes, handle tables, NLS/codepage/OEM/CustomCP/locale/IDN, registry helpers,
 * time/timezones, extended contexts, heap APIs, legacy threadpool, activation contexts (including
 * i386 fastcall), path/loader/PE/FormatMessage, Wow64, WinSqm, alerts, frames, stacks, NtUserPfn,
 * and SEH (RtlRaiseStatus / RtlVirtualUnwind2).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define GET_PROC(mod, name) GetProcAddress(mod, #name)

static HMODULE g_ntdll = NULL;

/* ================================================================== 1. Export presence */

static void test_all_exports_resolve(void)
{
    static const char *const kNames[] = {
        "RtlConvertDeviceFamilyInfoToString", "RtlConvertSidToUnicodeString", "RtlIsEcCode",
        "RtlIsNameLegalDOS8Dot3", "RtlLocalTimeToSystemTime", "RtlUnicodeStringToOemString",
        "AlpcGetHeaderSize", "AlpcGetMessageAttribute", "AlpcInitializeMessageAttribute",
        "KiRaiseUserExceptionDispatcher", "KiUserCallbackDispatcher",
        "NlsAnsiCodePage", "NlsMbCodePageTag", "NlsMbOemCodePageTag",
        "NtAlertMultipleThreadByThreadId", "ZwAlertMultipleThreadByThreadId",
        "RtlAbsoluteToSelfRelativeSD", "RtlAcquirePebLock",
        "RtlActivateActivationContext", "RtlActivateActivationContextEx", "RtlActivateActivationContextUnsafeFast",
        "RtlAddAccessAllowedAce", "RtlAddAccessAllowedAceEx", "RtlAddAccessAllowedObjectAce",
        "RtlAddAccessDeniedAce", "RtlAddAccessDeniedAceEx", "RtlAddAccessDeniedObjectAce",
        "RtlAddAce", "RtlAddAuditAccessAce", "RtlAddAuditAccessAceEx", "RtlAddAuditAccessObjectAce",
        "RtlAddMandatoryAce", "RtlAddRefActivationContext", "RtlAddressInSectionTable",
        "RtlAllocateAndInitializeSid", "RtlAllocateHandle", "RtlAnsiCharToUnicodeChar",
        "RtlAnsiStringToUnicodeSize", "RtlAreAllAccessesGranted", "RtlAreAnyAccessesGranted",
        "RtlAssert", "RtlCheckRegistryKey", "RtlCompactHeap", "RtlCompressBuffer",
        "RtlConvertToAutoInheritSecurityObject", "RtlCopyContext", "RtlCopyExtendedContext",
        "RtlCopyLuid", "RtlCopyLuidAndAttributesArray", "RtlCopyMemoryNonTemporal",
        "RtlCopySecurityDescriptor", "RtlCopySid", "RtlCreateAcl", "RtlCreateActivationContext",
        "RtlCreateHeap", "RtlCreateRegistryKey", "RtlCreateSecurityDescriptor", "RtlCreateServiceSid",
        "RtlCreateTimer", "RtlCreateTimerQueue", "RtlCreateUserStack", "RtlCustomCPToUnicodeN",
        "RtlDeactivateActivationContext", "RtlDeactivateActivationContextUnsafeFast",
        "RtlDecompressBuffer", "RtlDecompressFragment", "RtlDefaultNpAcl", "RtlDeleteAce",
        "RtlDeleteRegistryValue", "RtlDeleteTimer", "RtlDeleteTimerQueueEx",
        "RtlDeregisterWait", "RtlDeregisterWaitEx", "RtlDeriveCapabilitySidsFromName",
        "RtlDestroyHandleTable", "RtlDestroyHeap", "RtlDosSearchPath_U",
        "RtlEqualLuid", "RtlEqualPrefixSid", "RtlEqualSid",
        "RtlFindActivationContextSectionGuid", "RtlFindActivationContextSectionString",
        "RtlFirstFreeAce", "RtlFormatMessage", "RtlFormatMessageEx",
        "RtlFreeActivationContextStack", "RtlFreeHandle", "RtlFreeSid", "RtlFreeUserStack",
        "RtlGetAce", "RtlGetActiveActivationContext", "RtlGetCompressionWorkSpaceSize",
        "RtlGetControlSecurityDescriptor", "RtlGetCurrentTransaction", "RtlGetDaclSecurityDescriptor",
        "RtlGetExePath", "RtlGetExtendedContextLength", "RtlGetExtendedContextLength2",
        "RtlGetExtendedFeaturesMask", "RtlGetFrame", "RtlGetGroupSecurityDescriptor",
        "RtlGetLocaleFileMappingAddress", "RtlGetLongestNtPathLength", "RtlGetNtGlobalFlags",
        "RtlGetNtProductType", "RtlGetOwnerSecurityDescriptor", "RtlGetProductInfo",
        "RtlGetSaclSecurityDescriptor", "RtlGetSearchPath", "RtlGetUserInfoHeap",
        "RtlIdentifierAuthoritySid", "RtlIdnToAscii", "RtlIdnToNameprepUnicode", "RtlIdnToUnicode",
        "RtlImpersonateSelf", "RtlInitCodePageTable", "RtlInitNlsTables",
        "RtlInitializeExtendedContext", "RtlInitializeExtendedContext2", "RtlInitializeHandleTable",
        "RtlInitializeNtUserPfn", "RtlInitializeSid", "RtlIsActivationContextActive",
        "RtlIsValidHandle", "RtlIsValidIndexHandle", "RtlIsValidLocaleName",
        "RtlLcidToLocaleName", "RtlLengthRequiredSid", "RtlLengthSecurityDescriptor", "RtlLengthSid",
        "RtlLocaleNameToLcid", "RtlLocateExtendedFeature", "RtlLocateExtendedFeature2",
        "RtlLocateLegacyContext", "RtlLockHeap", "RtlMakeSelfRelativeSD", "RtlMapGenericMask",
        "RtlMultiByteToUnicodeSize", "RtlNewSecurityObjectWithMultipleInheritance",
        "RtlNtStatusToDosErrorNoTeb", "RtlOemStringToUnicodeSize", "RtlOemStringToUnicodeString",
        "RtlOemToUnicodeN", "RtlPopFrame", "RtlPushFrame",
        "RtlQueryActivationContextApplicationSettings", "RtlQueryDynamicTimeZoneInformation",
        "RtlQueryHeapInformation", "RtlQueryInformationAcl", "RtlQueryInformationActivationContext",
        "RtlQueryInformationActiveActivationContext", "RtlQueryPackageIdentity",
        "RtlQueryRegistryValues", "RtlQueryRegistryValuesEx", "RtlQueryTimeZoneInformation",
        "RtlQueueWorkItem", "RtlRaiseStatus", "RtlRegisterWait", "RtlReleaseActivationContext",
        "RtlReleasePebLock", "RtlResetNtUserPfn", "RtlResetRtlTranslations", "RtlRetrieveNtUserPfn",
        "RtlSelfRelativeToAbsoluteSD", "RtlSetControlSecurityDescriptor", "RtlSetCurrentTransaction",
        "RtlSetDaclSecurityDescriptor", "RtlSetExtendedFeaturesMask", "RtlSetGroupSecurityDescriptor",
        "RtlSetHeapInformation", "RtlSetIoCompletionCallback", "RtlSetOwnerSecurityDescriptor",
        "RtlSetSaclSecurityDescriptor", "RtlSetSearchPathMode", "RtlSetTimeZoneInformation",
        "RtlSetUserFlagsHeap", "RtlSetUserValueHeap", "RtlSubAuthorityCountSid", "RtlSubAuthoritySid",
        "RtlSystemTimeToLocalTime", "RtlTimeToElapsedTimeFields",
        "RtlUnicodeStringToAnsiSize", "RtlUnicodeStringToOemSize", "RtlUnicodeToCustomCPN",
        "RtlUnicodeToOemN", "RtlUnlockHeap", "RtlUpcaseUnicodeStringToAnsiString",
        "RtlUpcaseUnicodeStringToCountedOemString", "RtlUpcaseUnicodeStringToOemString",
        "RtlUpcaseUnicodeToCustomCPN", "RtlUpcaseUnicodeToMultiByteN", "RtlUpcaseUnicodeToOemN",
        "RtlUpdateTimer", "RtlValidAcl", "RtlValidRelativeSecurityDescriptor",
        "RtlValidSecurityDescriptor", "RtlValidSid", "RtlValidateHeap", "RtlVirtualUnwind2",
        "RtlWalkHeap", "RtlWow64EnableFsRedirection", "RtlWow64EnableFsRedirectionEx",
        "RtlWow64GetCpuAreaInfo", "RtlWow64GetCurrentCpuArea", "RtlWow64GetCurrentMachine",
        "RtlWow64IsWowGuestMachineSupported", "RtlWriteRegistryValue", "RtlZombifyActivationContext",
        "RtlpNtCreateKey", "RtlpNtEnumerateSubKey", "RtlpNtMakeTemporaryKey", "RtlpNtOpenKey",
        "RtlpNtQueryValueKey", "RtlpNtSetValueKey", "RtlpQueryDefaultUILanguage",
        "RtlpUnWaitCriticalSection", "RtlpWaitForCriticalSection",
        "RtlxAnsiStringToUnicodeSize", "RtlxOemStringToUnicodeSize",
        "RtlxUnicodeStringToAnsiSize", "RtlxUnicodeStringToOemSize",
        "WinSqmEndSession", "WinSqmIncrementDWORD", "WinSqmIsOptedIn",
        "WinSqmSetDWORD", "WinSqmSetIfMaxDWORD", "WinSqmStartSession",
    };
    size_t n = sizeof(kNames) / sizeof(kNames[0]);
    for (size_t i = 0; i < n; i++) {
        FARPROC p = GetProcAddress(g_ntdll, kNames[i]);
        CHECK(p != NULL, "missing ntdll export %s", kNames[i]);
    }
}

/* ================================================================== 2. Security */

static void test_security(void)
{
    NTSTATUS (WINAPI *pAllocSid)(PSID_IDENTIFIER_AUTHORITY, BYTE, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, PSID *) =
        (void *)GET_PROC(g_ntdll, RtlAllocateAndInitializeSid);
    DWORD (WINAPI *pFreeSid)(PSID) = (void *)GET_PROC(g_ntdll, RtlFreeSid);
    DWORD (WINAPI *pLenReqSid)(DWORD) = (void *)GET_PROC(g_ntdll, RtlLengthRequiredSid);
    DWORD (WINAPI *pLenSid)(PSID) = (void *)GET_PROC(g_ntdll, RtlLengthSid);
    BOOLEAN (WINAPI *pValidSid)(PSID) = (void *)GET_PROC(g_ntdll, RtlValidSid);
    BOOLEAN (WINAPI *pEqSid)(PSID, PSID) = (void *)GET_PROC(g_ntdll, RtlEqualSid);
    BOOLEAN (WINAPI *pEqPrefSid)(PSID, PSID) = (void *)GET_PROC(g_ntdll, RtlEqualPrefixSid);
    NTSTATUS (WINAPI *pCopySid)(DWORD, PSID, PSID) = (void *)GET_PROC(g_ntdll, RtlCopySid);
    NTSTATUS (WINAPI *pInitSid)(PSID, PSID_IDENTIFIER_AUTHORITY, BYTE) = (void *)GET_PROC(g_ntdll, RtlInitializeSid);
    PSID_IDENTIFIER_AUTHORITY (WINAPI *pIdAuth)(PSID) = (void *)GET_PROC(g_ntdll, RtlIdentifierAuthoritySid);
    BYTE *(WINAPI *pSubCnt)(PSID) = (void *)GET_PROC(g_ntdll, RtlSubAuthorityCountSid);
    DWORD *(WINAPI *pSubAuth)(PSID, DWORD) = (void *)GET_PROC(g_ntdll, RtlSubAuthoritySid);
    NTSTATUS (WINAPI *pSidToUstr)(PUNICODE_STRING, PSID, BOOLEAN) = (void *)GET_PROC(g_ntdll, RtlConvertSidToUnicodeString);
    NTSTATUS (WINAPI *pSvcSid)(const UNICODE_STRING *, PSID, DWORD *) = (void *)GET_PROC(g_ntdll, RtlCreateServiceSid);
    NTSTATUS (WINAPI *pCapSid)(const UNICODE_STRING *, PSID, PSID) = (void *)GET_PROC(g_ntdll, RtlDeriveCapabilitySidsFromName);
    void (WINAPI *pFreeUstr)(PUNICODE_STRING) = (void *)GET_PROC(g_ntdll, RtlFreeUnicodeString);

    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID sid1 = NULL, sid2 = NULL;
    CHECK(pLenReqSid(2) == 16, "RtlLengthRequiredSid(2)=%lu", (unsigned long)pLenReqSid(2));
    CHECK(pAllocSid(&nt_auth, 2, 32, 544, 0, 0, 0, 0, 0, 0, &sid1) == 0 && sid1 != NULL, "RtlAllocateAndInitializeSid");
    CHECK(pValidSid(sid1) && pLenSid(sid1) == 16, "RtlValidSid/RtlLengthSid");
    CHECK(pIdAuth(sid1)->Value[5] == 5 && *pSubCnt(sid1) == 2 && *pSubAuth(sid1, 1) == 544, "SID accessors");

    BYTE buf_sid[64] = {0};
    CHECK(pInitSid(buf_sid, &nt_auth, 2) == 0, "RtlInitializeSid");
    *pSubAuth(buf_sid, 0) = 32;
    *pSubAuth(buf_sid, 1) = 545;
    CHECK(!pEqSid(sid1, buf_sid) && pEqPrefSid(sid1, buf_sid), "RtlEqualPrefixSid");
    CHECK(pCopySid(8, buf_sid, sid1) == (NTSTATUS)0xC0000023, "RtlCopySid too small");
    CHECK(pCopySid(sizeof(buf_sid), buf_sid, sid1) == 0 && pEqSid(sid1, buf_sid), "RtlCopySid + RtlEqualSid");

    UNICODE_STRING us_sid = {0};
    CHECK(pSidToUstr(&us_sid, sid1, TRUE) == 0, "RtlConvertSidToUnicodeString");
    CHECK(us_sid.Buffer && wcscmp(us_sid.Buffer, L"S-1-5-32-544") == 0, "SID string mismatch");
    pFreeUstr(&us_sid);

    /* Service SID: case-insensitive SHA-1 */
    UNICODE_STRING svc1 = { 16, 18, L"TestSvc1" }, svc2 = { 16, 18, L"testsvc1" };
    BYTE sbuf1[68], sbuf2[68];
    DWORD slen1 = 4, slen2 = sizeof(sbuf2);
    CHECK(pSvcSid(&svc1, sbuf1, &slen1) == (NTSTATUS)0xC0000023 && slen1 == 32, "RtlCreateServiceSid size query");
    CHECK(pSvcSid(&svc1, sbuf1, &slen1) == 0 && pSvcSid(&svc2, sbuf2, &slen2) == 0, "RtlCreateServiceSid");
    CHECK(pValidSid(sbuf1) && pEqSid(sbuf1, sbuf2) && *pSubAuth(sbuf1, 0) == 80, "Service SID deterministic");

    /* Capability SIDs */
    BYTE cgrp[68], csid[68];
    CHECK(pCapSid(&svc1, cgrp, csid) == 0 && pValidSid(cgrp) && pValidSid(csid), "RtlDeriveCapabilitySidsFromName");
    CHECK(*pSubAuth(cgrp, 0) == 32 && *pSubAuth(csid, 0) == 3 && *pSubAuth(csid, 1) == 1024, "Capability SID prefixes");

    /* LUIDs & generic masks */
    void (WINAPI *pCopyLuid)(PLUID, const LUID *) = (void *)GET_PROC(g_ntdll, RtlCopyLuid);
    BOOLEAN (WINAPI *pEqLuid)(const LUID *, const LUID *) = (void *)GET_PROC(g_ntdll, RtlEqualLuid);
    void (WINAPI *pCopyLuidArr)(ULONG, const LUID_AND_ATTRIBUTES *, PLUID_AND_ATTRIBUTES) = (void *)GET_PROC(g_ntdll, RtlCopyLuidAndAttributesArray);
    BOOLEAN (WINAPI *pAllAcc)(ACCESS_MASK, ACCESS_MASK) = (void *)GET_PROC(g_ntdll, RtlAreAllAccessesGranted);
    BOOLEAN (WINAPI *pAnyAcc)(ACCESS_MASK, ACCESS_MASK) = (void *)GET_PROC(g_ntdll, RtlAreAnyAccessesGranted);
    void (WINAPI *pMapGen)(ACCESS_MASK *, const GENERIC_MAPPING *) = (void *)GET_PROC(g_ntdll, RtlMapGenericMask);

    LUID l1 = { 42, 7 }, l2 = { 0, 0 };
    pCopyLuid(&l2, &l1);
    CHECK(pEqLuid(&l1, &l2), "RtlCopyLuid/RtlEqualLuid");
    LUID_AND_ATTRIBUTES la1[2] = { { l1, 3 }, { { 99, 1 }, 2 } }, la2[2] = {0};
    pCopyLuidArr(2, la1, la2);
    CHECK(la2[1].Luid.LowPart == 99 && la2[1].Attributes == 2, "RtlCopyLuidAndAttributesArray");
    CHECK(pAllAcc(0x0F, 0x05) && !pAllAcc(0x0F, 0x15) && pAnyAcc(0x0F, 0x18) && !pAnyAcc(0x0F, 0xF0), "RtlAre*AccessesGranted");
    GENERIC_MAPPING gm = { 0x1, 0x2, 0x4, 0x7 };
    ACCESS_MASK m = GENERIC_READ | GENERIC_WRITE;
    pMapGen(&m, &gm);
    CHECK(m == 0x3, "RtlMapGenericMask got 0x%lx", (unsigned long)m);

    /* ACLs & ACEs */
    NTSTATUS (WINAPI *pCreateAcl)(PACL, DWORD, DWORD) = (void *)GET_PROC(g_ntdll, RtlCreateAcl);
    BOOLEAN (WINAPI *pValidAcl)(PACL) = (void *)GET_PROC(g_ntdll, RtlValidAcl);
    BOOLEAN (WINAPI *pFirstFree)(PACL, LPVOID *) = (void *)GET_PROC(g_ntdll, RtlFirstFreeAce);
    NTSTATUS (WINAPI *pAddAllow)(PACL, DWORD, DWORD, PSID) = (void *)GET_PROC(g_ntdll, RtlAddAccessAllowedAce);
    NTSTATUS (WINAPI *pAddAllowObj)(PACL, DWORD, DWORD, DWORD, GUID *, GUID *, PSID) = (void *)GET_PROC(g_ntdll, RtlAddAccessAllowedObjectAce);
    NTSTATUS (WINAPI *pAddDeny)(PACL, DWORD, DWORD, PSID) = (void *)GET_PROC(g_ntdll, RtlAddAccessDeniedAce);
    NTSTATUS (WINAPI *pAddAudit)(PACL, DWORD, DWORD, PSID, BOOLEAN, BOOLEAN) = (void *)GET_PROC(g_ntdll, RtlAddAuditAccessAce);
    NTSTATUS (WINAPI *pAddMand)(PACL, DWORD, DWORD, DWORD, DWORD, PSID) = (void *)GET_PROC(g_ntdll, RtlAddMandatoryAce);
    NTSTATUS (WINAPI *pGetAce)(PACL, DWORD, LPVOID *) = (void *)GET_PROC(g_ntdll, RtlGetAce);
    NTSTATUS (WINAPI *pDelAce)(PACL, DWORD) = (void *)GET_PROC(g_ntdll, RtlDeleteAce);
    NTSTATUS (WINAPI *pQryAcl)(PACL, LPVOID, DWORD, ACL_INFORMATION_CLASS) = (void *)GET_PROC(g_ntdll, RtlQueryInformationAcl);
    NTSTATUS (WINAPI *pDefNpAcl)(PACL *) = (void *)GET_PROC(g_ntdll, RtlDefaultNpAcl);

    BYTE acl_buf[512];
    PACL acl = (PACL)acl_buf;
    CHECK(pCreateAcl(acl, sizeof(acl_buf), ACL_REVISION_DS) == 0 && pValidAcl(acl), "RtlCreateAcl/RtlValidAcl");
    void *ff = NULL;
    CHECK(pFirstFree(acl, &ff) && ff == acl_buf + sizeof(ACL), "RtlFirstFreeAce");
    CHECK(pAddAllow(acl, ACL_REVISION, GENERIC_READ, sid1) == 0, "RtlAddAccessAllowedAce");
    GUID gobj = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    CHECK(pAddAllowObj(acl, ACL_REVISION_DS, 0, GENERIC_WRITE, &gobj, NULL, sid1) == 0, "RtlAddAccessAllowedObjectAce");
    CHECK(pAddDeny(acl, ACL_REVISION, GENERIC_EXECUTE, sid1) == 0, "RtlAddAccessDeniedAce");
    CHECK(pAddAudit(acl, ACL_REVISION, GENERIC_ALL, sid1, TRUE, FALSE) == 0, "RtlAddAuditAccessAce");
    CHECK(pAddMand(acl, ACL_REVISION, 0, 1, 0x11, sid1) == 0, "RtlAddMandatoryAce");
    ACL_SIZE_INFORMATION asi = {0};
    CHECK(pQryAcl(acl, &asi, sizeof(asi), AclSizeInformation) == 0 && asi.AceCount == 5, "RtlQueryInformationAcl count=%lu", (unsigned long)asi.AceCount);
    void *ace_ptr = NULL;
    CHECK(pGetAce(acl, 1, &ace_ptr) == 0 && ((PACE_HEADER)ace_ptr)->AceType == 5, "RtlGetAce object ace");
    CHECK(pDelAce(acl, 1) == 0, "RtlDeleteAce");
    CHECK(pQryAcl(acl, &asi, sizeof(asi), AclSizeInformation) == 0 && asi.AceCount == 4, "RtlDeleteAce reduced count");

    PACL np_acl = NULL;
    CHECK(pDefNpAcl(&np_acl) == 0 && np_acl != NULL && pValidAcl(np_acl), "RtlDefaultNpAcl");
    HeapFree(GetProcessHeap(), 0, np_acl);

    /* Security Descriptors */
    NTSTATUS (WINAPI *pCreateSD)(PSECURITY_DESCRIPTOR, DWORD) = (void *)GET_PROC(g_ntdll, RtlCreateSecurityDescriptor);
    BOOLEAN (WINAPI *pValidSD)(PSECURITY_DESCRIPTOR) = (void *)GET_PROC(g_ntdll, RtlValidSecurityDescriptor);
    BOOLEAN (WINAPI *pValidRelSD)(PSECURITY_DESCRIPTOR, ULONG, SECURITY_INFORMATION) = (void *)GET_PROC(g_ntdll, RtlValidRelativeSecurityDescriptor);
    ULONG (WINAPI *pLenSD)(PSECURITY_DESCRIPTOR) = (void *)GET_PROC(g_ntdll, RtlLengthSecurityDescriptor);
    NTSTATUS (WINAPI *pCopySD)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR) = (void *)GET_PROC(g_ntdll, RtlCopySecurityDescriptor);
    NTSTATUS (WINAPI *pSetOwner)(PSECURITY_DESCRIPTOR, PSID, BOOLEAN) = (void *)GET_PROC(g_ntdll, RtlSetOwnerSecurityDescriptor);
    NTSTATUS (WINAPI *pGetOwner)(PSECURITY_DESCRIPTOR, PSID *, PBOOLEAN) = (void *)GET_PROC(g_ntdll, RtlGetOwnerSecurityDescriptor);
    NTSTATUS (WINAPI *pSetDacl)(PSECURITY_DESCRIPTOR, BOOLEAN, PACL, BOOLEAN) = (void *)GET_PROC(g_ntdll, RtlSetDaclSecurityDescriptor);
    NTSTATUS (WINAPI *pGetDacl)(PSECURITY_DESCRIPTOR, PBOOLEAN, PACL *, PBOOLEAN) = (void *)GET_PROC(g_ntdll, RtlGetDaclSecurityDescriptor);
    NTSTATUS (WINAPI *pAbs2Rel)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, PULONG) = (void *)GET_PROC(g_ntdll, RtlAbsoluteToSelfRelativeSD);
    NTSTATUS (WINAPI *pRel2Abs)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, PDWORD, PACL, PDWORD, PACL, PDWORD, PSID, PDWORD, PSID, PDWORD) =
        (void *)GET_PROC(g_ntdll, RtlSelfRelativeToAbsoluteSD);
    NTSTATUS (WINAPI *pConvAuto)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR *, GUID *, BOOLEAN, PGENERIC_MAPPING) =
        (void *)GET_PROC(g_ntdll, RtlConvertToAutoInheritSecurityObject);
    NTSTATUS (WINAPI *pImpSelf)(SECURITY_IMPERSONATION_LEVEL) = (void *)GET_PROC(g_ntdll, RtlImpersonateSelf);

    SECURITY_DESCRIPTOR sd;
    CHECK(pCreateSD(&sd, SECURITY_DESCRIPTOR_REVISION) == 0 && pValidSD(&sd), "RtlCreateSecurityDescriptor");
    CHECK(pSetOwner(&sd, sid1, FALSE) == 0 && pSetDacl(&sd, TRUE, acl, FALSE) == 0, "RtlSetOwner/Dacl");
    BOOLEAN pres = FALSE, def = TRUE;
    PACL gdacl = NULL; PSID gown = NULL;
    CHECK(pGetOwner(&sd, &gown, &def) == 0 && gown == sid1 && !def, "RtlGetOwnerSecurityDescriptor");
    CHECK(pGetDacl(&sd, &pres, &gdacl, &def) == 0 && pres && gdacl == acl && !def, "RtlGetDaclSecurityDescriptor");

    ULONG rlen = 0;
    CHECK(pAbs2Rel(&sd, NULL, &rlen) == (NTSTATUS)0xC0000023 && rlen > 20, "RtlAbsoluteToSelfRelativeSD size");
    BYTE *rel = (BYTE *)malloc(rlen), *rel2 = (BYTE *)malloc(rlen);
    CHECK(pAbs2Rel(&sd, rel, &rlen) == 0, "RtlAbsoluteToSelfRelativeSD");
    CHECK(pValidRelSD(rel, rlen, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION), "RtlValidRelativeSecurityDescriptor");
    CHECK(pLenSD(rel) == rlen, "RtlLengthSecurityDescriptor");
    CHECK(pCopySD(rel, rel2) == 0 && pValidRelSD(rel2, rlen, OWNER_SECURITY_INFORMATION), "RtlCopySecurityDescriptor");

    SECURITY_DESCRIPTOR abs_sd;
    BYTE d_buf[512], s_buf[64], o_buf[64], g_buf[64];
    DWORD al = sizeof(abs_sd), dl = sizeof(d_buf), sl = sizeof(s_buf), ol = sizeof(o_buf), gl = sizeof(g_buf);
    CHECK(pRel2Abs(rel, &abs_sd, &al, (PACL)d_buf, &dl, (PACL)s_buf, &sl, o_buf, &ol, g_buf, &gl) == 0, "RtlSelfRelativeToAbsoluteSD");
    CHECK(pEqSid(o_buf, sid1), "SelfRelative->Absolute owner roundtrip");

    PSECURITY_DESCRIPTOR auto_sd = NULL;
    CHECK(pConvAuto(NULL, rel, &auto_sd, NULL, FALSE, &gm) == 0 && auto_sd != NULL && pValidSD(auto_sd), "RtlConvertToAutoInheritSecurityObject");
    HeapFree(GetProcessHeap(), 0, auto_sd);

    CHECK(pImpSelf(SecurityImpersonation) == 0, "RtlImpersonateSelf");
    RevertToSelf();

    free(rel); free(rel2);
    CHECK(pFreeSid(sid1) == 0, "RtlFreeSid");
    (void)sid2;
}

/* ================================================================== 3. Compression */

/* an [MS-XCA] XPRESS_HUFF bit writer: every symbol 9 bits long (code = symbol), bits MSB first in 16-bit LE words */
static void huff_bits(BYTE *s, size_t *bit, unsigned v, int n)
{
    for (int b = n - 1; b >= 0; b--, (*bit)++)
        if ((v >> b) & 1) { unsigned in = 15 - (unsigned)(*bit % 16); s[*bit / 16 * 2 + in / 8] |= (BYTE)(1u << (in % 8)); }
}
/* a block: the table (all lengths 9), then the stream; ends after the words the decoder has read (one ahead) */
static BYTE *huff_block(BYTE *p, const unsigned *sym, const int *nb, int n)
{
    memset(p, 0x99, 256);
    BYTE *s = p + 256;
    size_t bit = 0;
    for (int i = 0; i < n; i++) huff_bits(s, &bit, sym[i], nb[i]);
    return s + 2 * (1 + (bit + 15) / 16);
}

static void test_compression(void)
{
    NTSTATUS (WINAPI *pGetWS)(USHORT, PULONG, PULONG) = (void *)GET_PROC(g_ntdll, RtlGetCompressionWorkSpaceSize);
    NTSTATUS (WINAPI *pComp)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, ULONG, PULONG, PVOID) = (void *)GET_PROC(g_ntdll, RtlCompressBuffer);
    NTSTATUS (WINAPI *pDecomp)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG) = (void *)GET_PROC(g_ntdll, RtlDecompressBuffer);
    NTSTATUS (WINAPI *pDecompFrag)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, ULONG, PULONG, PVOID) = (void *)GET_PROC(g_ntdll, RtlDecompressFragment);

    ULONG cws = 0, dws = 0;
    CHECK(pGetWS(COMPRESSION_FORMAT_NONE, &cws, &dws) == (NTSTATUS)0xC000000D, "WS NONE invalid");
    CHECK(pGetWS(COMPRESSION_FORMAT_LZNT1, &cws, &dws) == 0 && cws > 0 && dws >= 0x1000, "WS LZNT1");

    /* Multi-chunk repetitive data (6000 bytes -> 2 LZNT1 chunks) */
    BYTE src[6000];
    for (int i = 0; i < (int)sizeof(src); i++) src[i] = (BYTE)("Titania-LZNT1-Compression-Test!"[i % 31]);
    BYTE comp[8192], out[6000];
    void *ws = malloc(cws > dws ? cws : dws);
    ULONG clen = 0, dlen = 0;
    CHECK(pComp(COMPRESSION_FORMAT_LZNT1, src, sizeof(src), comp, sizeof(comp), 4096, &clen, ws) == 0, "LZNT1 compress");
    CHECK(clen > 0 && clen < sizeof(src) / 4, "LZNT1 actually compressed (clen=%lu)", (unsigned long)clen);
    memset(out, 0, sizeof(out));
    CHECK(pDecomp(COMPRESSION_FORMAT_LZNT1, out, sizeof(out), comp, clen, &dlen) == 0 && dlen == sizeof(src), "LZNT1 decompress len");
    CHECK(memcmp(src, out, sizeof(src)) == 0, "LZNT1 roundtrip byte match");

    /* Fragment decompress from middle of second chunk */
    BYTE frag[100] = {0};
    ULONG flen = 0;
    CHECK(pDecompFrag(COMPRESSION_FORMAT_LZNT1, frag, sizeof(frag), comp, clen, 4500, &flen, ws) == 0 && flen == sizeof(frag), "LZNT1 fragment");
    CHECK(memcmp(frag, src + 4500, sizeof(frag)) == 0, "LZNT1 fragment match");

    /* XPRESS format 3 roundtrip */
    clen = 0; dlen = 0;
    CHECK(pComp(3, src, sizeof(src), comp, sizeof(comp), 4096, &clen, ws) == 0 && clen < sizeof(src), "XPRESS compress");
    memset(out, 0, sizeof(out));
    CHECK(pDecomp(3, out, sizeof(out), comp, clen, &dlen) == 0 && dlen == sizeof(src) && memcmp(src, out, sizeof(src)) == 0, "XPRESS roundtrip");
    /* XPRESS without its end (the final flags word cut off): STATUS_BAD_COMPRESSION_BUFFER, not a short success */
    CHECK(pDecomp(3, out, sizeof(out), comp, clen - 4, &dlen) == (NTSTATUS)0xC0000242, "XPRESS truncated");

    /* XPRESS_HUFF (4), standard and maximum engine: RtlDecompressBufferEx with a workspace; plain RtlDecompressBuffer
     * has none for it (STATUS_INVALID_USER_BUFFER); an engine other than standard/maximum is STATUS_NOT_SUPPORTED */
    NTSTATUS (WINAPI *pDecompEx)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, PVOID) = (void *)GET_PROC(g_ntdll, RtlDecompressBufferEx);
    CHECK(pGetWS(4, &cws, &dws) == 0 && cws && dws, "WS XPRESS_HUFF");
    CHECK(pGetWS(0x204, &cws, &dws) == (NTSTATUS)0xC00000BB, "WS bad engine");
    void *ws2 = malloc(0x10000);
    for (USHORT fmt = 4; fmt <= 0x104; fmt += 0x100) {
        clen = 0; dlen = 0;
        CHECK(pComp(fmt, src, sizeof(src), comp, sizeof(comp), 4096, &clen, ws2) == 0 && clen < sizeof(src) / 4, "HUFF compress %#x", fmt);
        memset(out, 0, sizeof(out));
        CHECK(pDecompEx(4, out, sizeof(out), comp, clen, &dlen, ws2) == 0 && dlen == sizeof(src) && !memcmp(src, out, sizeof(src)), "HUFF roundtrip %#x", fmt);
    }
    CHECK(pDecomp(4, out, sizeof(out), comp, clen, &dlen) == (NTSTATUS)0xC00000E8, "HUFF without workspace");
    CHECK(pDecompEx(4, out, sizeof(out), comp, clen, &dlen, NULL) == (NTSTATUS)0xC00000E8, "HUFF Ex NULL workspace");
    CHECK(pDecompEx(4, out, sizeof(out), comp, 100, &dlen, ws2) == (NTSTATUS)0xC0000242, "HUFF truncated");
    /* matches across 64 KiB blocks ([MS-XCA] 2.2.4): into the previous block, and past a block's end */
    {
        enum { N = 65536 };
        unsigned *sym = malloc(sizeof(unsigned) * (N + 3)); int *nb = malloc(sizeof(int) * (N + 3));
        BYTE *in = calloc(1, 2 * 80000), *res = malloc(N + 64), *exp = malloc(N + 64);
        for (int i = 0; i < N + 3; i++) nb[i] = 9;
        for (int i = 0; i < N; i++) sym[i] = exp[i] = (BYTE)(i ^ (i >> 8) ^ (i >> 13));
        /* 1: block 1 = 65536 literals; block 2 = a match 10 long, 40000 back (into block 1), then EOF */
        BYTE *e = huff_block(in, sym, nb, N);
        unsigned s2[] = { 256 + (15 << 4) + 7, 40000 - 32768, 256 }; int n2[] = { 9, 15, 9 };
        e = huff_block(e, s2, n2, 3);
        for (int i = N; i < N + 10; i++) exp[i] = exp[i - 40000];
        dlen = 0;
        CHECK(pDecompEx(4, res, N + 64, in, (ULONG)(e - in), &dlen, ws2) == 0 && dlen == N + 10 && !memcmp(res, exp, N + 10), "HUFF match into the previous block");
        /* 2: block 1 = 65530 literals + a match 10 long, 1 back (ends 4 past the block); block 2 = 'Z', EOF */
        memset(in, 0, 2 * 80000);
        sym[N - 6] = 256 + 7;
        e = huff_block(in, sym, nb, N - 5);
        unsigned s3[] = { 'Z', 256 }; int n3[] = { 9, 9 };
        e = huff_block(e, s3, n3, 2);
        for (int i = N - 6; i < N + 4; i++) exp[i] = exp[N - 7];
        exp[N + 4] = 'Z';
        dlen = 0;
        CHECK(pDecompEx(4, res, N + 64, in, (ULONG)(e - in), &dlen, ws2) == 0 && dlen == N + 5 && !memcmp(res, exp, N + 5), "HUFF match past the block end");
        free(sym); free(nb); free(in); free(res); free(exp);
    }
    free(ws2);

    /* LZNT1 of all zeros: STATUS_BUFFER_ALL_ZEROS (NTFS keeps the range sparse) */
    BYTE zero[4096] = {0};
    CHECK(pComp(COMPRESSION_FORMAT_LZNT1, zero, sizeof(zero), comp, sizeof(comp), 4096, &clen, ws) == 0x117, "LZNT1 all zeros");
    free(ws);
}

/* ================================================================== 4. ALPC & Handle Tables */

static void test_alpc_and_handles(void)
{
    SIZE_T (WINAPI *pAlpcHdr)(ULONG) = (void *)GET_PROC(g_ntdll, AlpcGetHeaderSize);
    void *(WINAPI *pAlpcGet)(void *, ULONG) = (void *)GET_PROC(g_ntdll, AlpcGetMessageAttribute);
    NTSTATUS (WINAPI *pAlpcInit)(ULONG, void *, SIZE_T, SIZE_T *) = (void *)GET_PROC(g_ntdll, AlpcInitializeMessageAttribute);

    ULONG flags = 0x80000000u | 0x20000000u | 0x08000000u; /* SEC | CTX | TOK */
    SIZE_T req = 0, sz = pAlpcHdr(flags);
    CHECK(sz > 8, "AlpcGetHeaderSize=%Iu", sz);
    CHECK(pAlpcInit(flags, NULL, 0, &req) == (NTSTATUS)0xC0000023 && req == sz, "AlpcInitializeMessageAttribute size");
    void *abuf = calloc(1, sz);
    CHECK(pAlpcInit(flags, abuf, sz, &req) == 0, "AlpcInitializeMessageAttribute ok");
    void *p_sec = pAlpcGet(abuf, 0x80000000u);
    void *p_ctx = pAlpcGet(abuf, 0x20000000u);
    void *p_tok = pAlpcGet(abuf, 0x08000000u);
    CHECK(p_sec && p_ctx && p_tok && p_sec < p_ctx && p_ctx < p_tok, "AlpcGetMessageAttribute ordering");
    CHECK(pAlpcGet(abuf, 0x40000000u) == NULL && pAlpcGet(abuf, flags) == NULL, "AlpcGetMessageAttribute invalid");
    free(abuf);

    /* Handle Table */
    typedef struct { void *Next; DWORD Tag; } TEST_HANDLE;
    typedef struct { ULONG MaxHandleCount, HandleSize, Unused[2]; void *NextFree, *FirstHandle, *ReservedMemory, *MaxHandle; } TEST_HTAB;
    void (WINAPI *pInitHT)(ULONG, ULONG, TEST_HTAB *) = (void *)GET_PROC(g_ntdll, RtlInitializeHandleTable);
    NTSTATUS (WINAPI *pDestHT)(TEST_HTAB *) = (void *)GET_PROC(g_ntdll, RtlDestroyHandleTable);
    TEST_HANDLE *(WINAPI *pAllocH)(TEST_HTAB *, ULONG *) = (void *)GET_PROC(g_ntdll, RtlAllocateHandle);
    BOOLEAN (WINAPI *pFreeH)(TEST_HTAB *, TEST_HANDLE *) = (void *)GET_PROC(g_ntdll, RtlFreeHandle);
    BOOLEAN (WINAPI *pValidH)(const TEST_HTAB *, const TEST_HANDLE *) = (void *)GET_PROC(g_ntdll, RtlIsValidHandle);
    BOOLEAN (WINAPI *pValidIdx)(const TEST_HTAB *, ULONG, TEST_HANDLE **) = (void *)GET_PROC(g_ntdll, RtlIsValidIndexHandle);

    TEST_HTAB ht;
    pInitHT(64, sizeof(TEST_HANDLE), &ht);
    ULONG idx = 999;
    TEST_HANDLE *h0 = pAllocH(&ht, &idx);
    CHECK(h0 != NULL && idx == 0, "RtlAllocateHandle");
    h0->Next = (void *)(uintptr_t)1; /* mark allocated */
    h0->Tag = 0xCAFE;
    CHECK(pValidH(&ht, h0), "RtlIsValidHandle");
    TEST_HANDLE *h_lookup = NULL;
    CHECK(pValidIdx(&ht, 0, &h_lookup) && h_lookup == h0, "RtlIsValidIndexHandle");
    CHECK(pFreeH(&ht, h0) && !pValidH(&ht, h0), "RtlFreeHandle");
    CHECK(pDestHT(&ht) == 0, "RtlDestroyHandleTable");
}

/* ================================================================== 5. NLS / OEM / Locale / IDN */

static void test_nls_oem_locale_idn(void)
{
    USHORT *pAcp = (USHORT *)GET_PROC(g_ntdll, NlsAnsiCodePage);
    BOOLEAN *pMb = (BOOLEAN *)GET_PROC(g_ntdll, NlsMbCodePageTag);
    BOOLEAN *pMbOem = (BOOLEAN *)GET_PROC(g_ntdll, NlsMbOemCodePageTag);
    CHECK(pAcp && *pAcp != 0 && pMb && pMbOem, "Nls* data exports acp=%u", pAcp ? *pAcp : 0);

    WCHAR (WINAPI *pAnsiChar)(char **) = (void *)GET_PROC(g_ntdll, RtlAnsiCharToUnicodeChar);
    char s_ab[] = "AB";
    char *cur = s_ab;
    CHECK(pAnsiChar(&cur) == L'A' && cur == s_ab + 1 && pAnsiChar(&cur) == L'B', "RtlAnsiCharToUnicodeChar");

    typedef struct { USHORT Length, MaximumLength; char *Buffer; } OEM_STR;
    NTSTATUS (WINAPI *pU2Oem)(OEM_STR *, const UNICODE_STRING *, BOOLEAN) = (void *)GET_PROC(g_ntdll, RtlUnicodeStringToOemString);
    NTSTATUS (WINAPI *pOem2U)(UNICODE_STRING *, const OEM_STR *, BOOLEAN) = (void *)GET_PROC(g_ntdll, RtlOemStringToUnicodeString);
    NTSTATUS (WINAPI *pUpU2A)(OEM_STR *, const UNICODE_STRING *, BOOLEAN) = (void *)GET_PROC(g_ntdll, RtlUpcaseUnicodeStringToAnsiString);
    NTSTATUS (WINAPI *pUpU2COem)(OEM_STR *, const UNICODE_STRING *, BOOLEAN) = (void *)GET_PROC(g_ntdll, RtlUpcaseUnicodeStringToCountedOemString);
    DWORD (WINAPI *pU2OemSz)(const UNICODE_STRING *) = (void *)GET_PROC(g_ntdll, RtlUnicodeStringToOemSize);
    DWORD (WINAPI *pOem2USz)(const OEM_STR *) = (void *)GET_PROC(g_ntdll, RtlOemStringToUnicodeSize);
    void (WINAPI *pFreeAnsi)(OEM_STR *) = (void *)GET_PROC(g_ntdll, RtlFreeAnsiString);
    void (WINAPI *pFreeUstr)(UNICODE_STRING *) = (void *)GET_PROC(g_ntdll, RtlFreeUnicodeString);

    UNICODE_STRING src = { 10, 12, L"hello" };
    OEM_STR oem = {0};
    CHECK(pU2OemSz(&src) == 6, "RtlUnicodeStringToOemSize");
    CHECK(pU2Oem(&oem, &src, TRUE) == 0 && oem.Length == 5 && strcmp(oem.Buffer, "hello") == 0, "RtlUnicodeStringToOemString");
    CHECK(pOem2USz(&oem) == 12, "RtlOemStringToUnicodeSize");
    UNICODE_STRING back = {0};
    CHECK(pOem2U(&back, &oem, TRUE) == 0 && back.Length == 10 && wcscmp(back.Buffer, L"hello") == 0, "RtlOemStringToUnicodeString");
    pFreeAnsi(&oem); pFreeUstr(&back);

    OEM_STR up = {0};
    CHECK(pUpU2A(&up, &src, TRUE) == 0 && strcmp(up.Buffer, "HELLO") == 0, "RtlUpcaseUnicodeStringToAnsiString");
    pFreeAnsi(&up);
    char cbuf[5] = {0};
    OEM_STR coem = { 0, 5, cbuf };
    CHECK(pUpU2COem(&coem, &src, FALSE) == 0 && coem.Length == 5 && memcmp(cbuf, "HELLO", 5) == 0, "RtlUpcaseUnicodeStringToCountedOemString");

    /* Locale & IDN */
    BOOLEAN (WINAPI *pValidLoc)(const WCHAR *, ULONG) = (void *)GET_PROC(g_ntdll, RtlIsValidLocaleName);
    NTSTATUS (WINAPI *pName2Lcid)(const WCHAR *, LCID *, ULONG) = (void *)GET_PROC(g_ntdll, RtlLocaleNameToLcid);
    NTSTATUS (WINAPI *pLcid2Name)(LCID, UNICODE_STRING *, ULONG, BOOLEAN) = (void *)GET_PROC(g_ntdll, RtlLcidToLocaleName);
    NTSTATUS (WINAPI *pDefUI)(LANGID *, BOOLEAN) = (void *)GET_PROC(g_ntdll, RtlpQueryDefaultUILanguage);
    NTSTATUS (WINAPI *pIdnA)(DWORD, const WCHAR *, INT, WCHAR *, INT *) = (void *)GET_PROC(g_ntdll, RtlIdnToAscii);
    NTSTATUS (WINAPI *pIdnU)(DWORD, const WCHAR *, INT, WCHAR *, INT *) = (void *)GET_PROC(g_ntdll, RtlIdnToUnicode);

    CHECK(pValidLoc(L"en-US", 0) && !pValidLoc(L"xx-INVALID-999", 0), "RtlIsValidLocaleName");
    LCID lcid = 0;
    CHECK(pName2Lcid(L"en-US", &lcid, 0) == 0 && lcid == 0x0409, "RtlLocaleNameToLcid");
    UNICODE_STRING lname = {0};
    CHECK(pLcid2Name(0x0409, &lname, 0, TRUE) == 0 && wcscmp(lname.Buffer, L"en-US") == 0, "RtlLcidToLocaleName");
    pFreeUstr(&lname);
    LANGID ui = 0;
    CHECK(pDefUI(&ui, FALSE) == 0 && ui != 0, "RtlpQueryDefaultUILanguage");

    WCHAR idn_a[64] = {0}, idn_u[64] = {0};
    INT len_a = 64, len_u = 64;
    CHECK(pIdnA(0, L"m\x00FC" L"nchen.de", -1, idn_a, &len_a) == 0 && wcsstr(idn_a, L"xn--") != NULL, "RtlIdnToAscii");
    CHECK(pIdnU(0, idn_a, -1, idn_u, &len_u) == 0 && wcscmp(idn_u, L"m\x00FC" L"nchen.de") == 0, "RtlIdnToUnicode");
}

/* ================================================================== 6. Registry */

static void test_registry(void)
{
    NTSTATUS (WINAPI *pCreateReg)(ULONG, PWSTR) = (void *)GET_PROC(g_ntdll, RtlCreateRegistryKey);
    NTSTATUS (WINAPI *pCheckReg)(ULONG, PWSTR) = (void *)GET_PROC(g_ntdll, RtlCheckRegistryKey);
    NTSTATUS (WINAPI *pWriteReg)(ULONG, PCWSTR, PCWSTR, ULONG, PVOID, ULONG) = (void *)GET_PROC(g_ntdll, RtlWriteRegistryValue);
    NTSTATUS (WINAPI *pDelReg)(ULONG, PCWSTR, PCWSTR) = (void *)GET_PROC(g_ntdll, RtlDeleteRegistryValue);
    typedef struct {
        void *QueryRoutine; ULONG Flags; PCWSTR Name; PVOID EntryContext; ULONG DefaultType; PVOID DefaultData; ULONG DefaultLength;
    } QREG_ENTRY;
    NTSTATUS (WINAPI *pQryReg)(ULONG, PCWSTR, QREG_ENTRY *, PVOID, PVOID) = (void *)GET_PROC(g_ntdll, RtlQueryRegistryValues);

    WCHAR sub[] = L"Software\\TitaniaTest452";
    CHECK(pCreateReg(5 /* RTL_REGISTRY_USER */, sub) == 0, "RtlCreateRegistryKey");
    CHECK(pCheckReg(5, sub) == 0, "RtlCheckRegistryKey");
    DWORD val = 0x12345678;
    CHECK(pWriteReg(5, sub, L"TestDword", REG_DWORD, &val, sizeof(val)) == 0, "RtlWriteRegistryValue");

    DWORD got = 0;
    QREG_ENTRY tbl[2] = {0};
    tbl[0].Flags = 0x20 /* RTL_QUERY_REGISTRY_DIRECT */ | 0x04 /* REQUIRED */;
    tbl[0].Name = L"TestDword";
    tbl[0].EntryContext = &got;
    CHECK(pQryReg(5, sub, tbl, NULL, NULL) == 0 && got == 0x12345678, "RtlQueryRegistryValues got=0x%lx", (unsigned long)got);
    CHECK(pDelReg(5, sub, L"TestDword") == 0, "RtlDeleteRegistryValue");
}

/* ================================================================== 7. Time, Context, Heap, Threadpool, ActCtx, Misc */

static volatile LONG g_tp_fired = 0;
static void WINAPI test_tp_cb(void *ctx, BOOLEAN timed_out) { (void)ctx; (void)timed_out; InterlockedIncrement(&g_tp_fired); }
static DWORD WINAPI test_work_cb(void *ctx) { (void)ctx; InterlockedIncrement(&g_tp_fired); return 0; }

static volatile LONG g_veh_hit = 0;
static LONG WINAPI test_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0452001u) {
        g_veh_hit = 1;
        return EXCEPTION_CONTINUE_SEARCH;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_time_context_heap_tp_actctx_misc(void)
{
    /* Time & Timezones */
    NTSTATUS (WINAPI *pSys2Loc)(const LARGE_INTEGER *, PLARGE_INTEGER) = (void *)GET_PROC(g_ntdll, RtlSystemTimeToLocalTime);
    NTSTATUS (WINAPI *pLoc2Sys)(const LARGE_INTEGER *, PLARGE_INTEGER) = (void *)GET_PROC(g_ntdll, RtlLocalTimeToSystemTime);
    typedef struct { SHORT Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday; } TF_;
    void (WINAPI *pElapsed)(const LARGE_INTEGER *, TF_ *) = (void *)GET_PROC(g_ntdll, RtlTimeToElapsedTimeFields);
    NTSTATUS (WINAPI *pQryTz)(void *) = (void *)GET_PROC(g_ntdll, RtlQueryTimeZoneInformation);
    NTSTATUS (WINAPI *pQryDTz)(void *) = (void *)GET_PROC(g_ntdll, RtlQueryDynamicTimeZoneInformation);
    NTSTATUS (WINAPI *pSetTz)(const void *) = (void *)GET_PROC(g_ntdll, RtlSetTimeZoneInformation);

    LARGE_INTEGER st, lt, st2;
    st.QuadPart = 133000000000000000LL;
    CHECK(pSys2Loc(&st, &lt) == 0 && pLoc2Sys(&lt, &st2) == 0 && st2.QuadPart == st.QuadPart, "SysTime<->LocalTime roundtrip");
    LARGE_INTEGER dur; dur.QuadPart = ((2LL * 86400 + 3 * 3600 + 4 * 60 + 5) * 1000LL + 678) * 10000LL;
    TF_ tf = {0};
    pElapsed(&dur, &tf);
    CHECK(tf.Day == 2 && tf.Hour == 3 && tf.Minute == 4 && tf.Second == 5 && tf.Milliseconds == 678, "RtlTimeToElapsedTimeFields");
    TIME_ZONE_INFORMATION tzi = {0};
    DYNAMIC_TIME_ZONE_INFORMATION dtzi = {0};
    CHECK(pQryTz(&tzi) == 0 && pQryDTz(&dtzi) == 0 && pSetTz(&tzi) == (NTSTATUS)0xC0000061, "Rtl*TimeZoneInformation");

    /* Extended Context */
    NTSTATUS (WINAPI *pGetExtLen)(ULONG, ULONG *) = (void *)GET_PROC(g_ntdll, RtlGetExtendedContextLength);
    NTSTATUS (WINAPI *pInitExt)(void *, ULONG, void **) = (void *)GET_PROC(g_ntdll, RtlInitializeExtendedContext);
    void *(WINAPI *pLocLeg)(void *, ULONG *) = (void *)GET_PROC(g_ntdll, RtlLocateLegacyContext);
    void (WINAPI *pSetMask)(void *, ULONG64) = (void *)GET_PROC(g_ntdll, RtlSetExtendedFeaturesMask);
    ULONG64 (WINAPI *pGetMask)(void *) = (void *)GET_PROC(g_ntdll, RtlGetExtendedFeaturesMask);
    NTSTATUS (WINAPI *pCopyCtx)(CONTEXT *, DWORD, CONTEXT *) = (void *)GET_PROC(g_ntdll, RtlCopyContext);

    ULONG xlen = 0;
    ULONG xflags = CONTEXT_FULL | 0x40;
    CHECK(pGetExtLen(xflags, &xlen) == 0 && xlen > sizeof(CONTEXT), "RtlGetExtendedContextLength");
    void *xbuf = calloc(1, xlen);
    void *cex = NULL;
    CHECK(pInitExt(xbuf, xflags, &cex) == 0 && cex != NULL, "RtlInitializeExtendedContext");
    ULONG leg_len = 0;
    CONTEXT *lc = (CONTEXT *)pLocLeg(cex, &leg_len);
    /* (32-bit without CONTEXT_EXTENDED_REGISTERS: the legacy part ends at ExtendedRegisters, 0xcc, as Windows) */
    CHECK(lc != NULL && leg_len == (sizeof(void *) == 8 ? sizeof(CONTEXT) : 0xcc), "RtlLocateLegacyContext");
    pSetMask(cex, 0x4);
    CHECK(pGetMask(cex) == 0x4, "RtlSet/GetExtendedFeaturesMask");
    CONTEXT c1 = {0}, c2 = {0};
    c1.ContextFlags = CONTEXT_INTEGER; c2.ContextFlags = CONTEXT_INTEGER;
#ifdef _WIN64
    c1.Rax = 0x1122334455667788ULL;
    CHECK(pCopyCtx(&c2, CONTEXT_INTEGER, &c1) == 0 && c2.Rax == c1.Rax, "RtlCopyContext x64");
#else
    c1.Eax = 0x11223344u;
    CHECK(pCopyCtx(&c2, CONTEXT_INTEGER, &c1) == 0 && c2.Eax == c1.Eax, "RtlCopyContext x86");
#endif
    free(xbuf);

    /* Heap */
    HANDLE (WINAPI *pCreateHeap)(ULONG, PVOID, SIZE_T, SIZE_T, PVOID, PVOID) = (void *)GET_PROC(g_ntdll, RtlCreateHeap);
    HANDLE (WINAPI *pDestroyHeap)(HANDLE) = (void *)GET_PROC(g_ntdll, RtlDestroyHeap);
    BOOLEAN (WINAPI *pLockHeap)(HANDLE) = (void *)GET_PROC(g_ntdll, RtlLockHeap);
    BOOLEAN (WINAPI *pUnlockHeap)(HANDLE) = (void *)GET_PROC(g_ntdll, RtlUnlockHeap);
    BOOLEAN (WINAPI *pValidHeap)(HANDLE, ULONG, LPCVOID) = (void *)GET_PROC(g_ntdll, RtlValidateHeap);
    NTSTATUS (WINAPI *pQryHeap)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T) = (void *)GET_PROC(g_ntdll, RtlQueryHeapInformation);
    NTSTATUS (WINAPI *pSetHeap)(HANDLE, ULONG, PVOID, SIZE_T) = (void *)GET_PROC(g_ntdll, RtlSetHeapInformation);
    BOOLEAN (WINAPI *pSetUVal)(HANDLE, ULONG, PVOID, PVOID) = (void *)GET_PROC(g_ntdll, RtlSetUserValueHeap);
    BOOLEAN (WINAPI *pSetUFlg)(HANDLE, ULONG, PVOID, ULONG, ULONG) = (void *)GET_PROC(g_ntdll, RtlSetUserFlagsHeap);
    BOOLEAN (WINAPI *pGetUInfo)(HANDLE, ULONG, PVOID, PVOID *, PULONG) = (void *)GET_PROC(g_ntdll, RtlGetUserInfoHeap);

    HANDLE h = pCreateHeap(0, NULL, 0, 4096, NULL, NULL);
    CHECK(h != NULL, "RtlCreateHeap");
    CHECK(pLockHeap(h) && pUnlockHeap(h), "RtlLock/UnlockHeap");
    void *blk = HeapAlloc(h, 0, 64);
    CHECK(blk && pValidHeap(h, 0, blk), "RtlValidateHeap");
    CHECK(pSetUVal(h, 0, blk, (void *)(uintptr_t)0xBEEF) && pSetUFlg(h, 0, blk, 0, 0x200), "RtlSetUser*Heap");
    void *uval = NULL; ULONG uflg = 0;
    CHECK(pGetUInfo(h, 0, blk, &uval, &uflg) && uval == (void *)(uintptr_t)0xBEEF && uflg == 0x200, "RtlGetUserInfoHeap");
    ULONG compat = 2, compat_out = 99; SIZE_T outsz = 0;
    CHECK(pSetHeap(h, 0, &compat, sizeof(compat)) == 0 && pQryHeap(h, 0, &compat_out, sizeof(compat_out), &outsz) == 0 && compat_out == 2, "RtlSet/QueryHeapInformation");
    CHECK(pDestroyHeap(GetProcessHeap()) == GetProcessHeap(), "RtlDestroyHeap(processHeap) refuses");
    CHECK(pDestroyHeap(h) == NULL, "RtlDestroyHeap(private) returns NULL");

    /* Legacy Threadpool */
    NTSTATUS (WINAPI *pCreateTQ)(PHANDLE) = (void *)GET_PROC(g_ntdll, RtlCreateTimerQueue);
    NTSTATUS (WINAPI *pDelTQE)(HANDLE, HANDLE) = (void *)GET_PROC(g_ntdll, RtlDeleteTimerQueueEx);
    NTSTATUS (WINAPI *pCreateT)(HANDLE, PHANDLE, void *, PVOID, DWORD, DWORD, ULONG) = (void *)GET_PROC(g_ntdll, RtlCreateTimer);
    NTSTATUS (WINAPI *pDelT)(HANDLE, HANDLE, HANDLE) = (void *)GET_PROC(g_ntdll, RtlDeleteTimer);
    NTSTATUS (WINAPI *pRegW)(PHANDLE, HANDLE, void *, PVOID, ULONG, ULONG) = (void *)GET_PROC(g_ntdll, RtlRegisterWait);
    NTSTATUS (WINAPI *pDeregWE)(HANDLE, HANDLE) = (void *)GET_PROC(g_ntdll, RtlDeregisterWaitEx);
    NTSTATUS (WINAPI *pQueueWI)(void *, PVOID, ULONG) = (void *)GET_PROC(g_ntdll, RtlQueueWorkItem);

    g_tp_fired = 0;
    HANDLE tq = NULL, tm = NULL;
    CHECK(pCreateTQ(&tq) == 0 && tq != NULL, "RtlCreateTimerQueue");
    CHECK(pCreateT(tq, &tm, (void *)test_tp_cb, NULL, 10, 0, 0) == 0 && tm != NULL, "RtlCreateTimer");
    for (int i = 0; i < 100 && !g_tp_fired; i++) Sleep(10);
    CHECK(g_tp_fired >= 1, "RtlCreateTimer callback fired");
    CHECK(pDelT(tq, tm, INVALID_HANDLE_VALUE) == 0 && pDelTQE(tq, INVALID_HANDLE_VALUE) == 0, "RtlDeleteTimer/Queue");

    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL), rw = NULL;
    LONG before = g_tp_fired;
    CHECK(pRegW(&rw, ev, (void *)test_tp_cb, NULL, 1000, WT_EXECUTEONLYONCE) == 0, "RtlRegisterWait");
    for (int i = 0; i < 100 && g_tp_fired == before; i++) Sleep(10);
    CHECK(g_tp_fired > before, "RtlRegisterWait fired");
    CHECK(pDeregWE(rw, INVALID_HANDLE_VALUE) == 0, "RtlDeregisterWaitEx");
    CloseHandle(ev);

    before = g_tp_fired;
    CHECK(pQueueWI((void *)test_work_cb, NULL, 0) == 0, "RtlQueueWorkItem");
    for (int i = 0; i < 100 && g_tp_fired == before; i++) Sleep(10);
    CHECK(g_tp_fired > before, "RtlQueueWorkItem fired");

    /* Activation contexts (including i386 fastcall!) */
    NTSTATUS (WINAPI *pActEx)(ULONG, void *, void *, ULONG_PTR *) = (void *)GET_PROC(g_ntdll, RtlActivateActivationContextEx);
    void (WINAPI *pDeact)(DWORD, ULONG_PTR) = (void *)GET_PROC(g_ntdll, RtlDeactivateActivationContext);
    BOOLEAN (WINAPI *pIsAct)(void *) = (void *)GET_PROC(g_ntdll, RtlIsActivationContextActive);
    NTSTATUS (WINAPI *pGetAct)(void **) = (void *)GET_PROC(g_ntdll, RtlGetActiveActivationContext);
#ifdef _WIN64
    void *(WINAPI *pFastAct)(void *, void *) = (void *)GET_PROC(g_ntdll, RtlActivateActivationContextUnsafeFast);
    void (WINAPI *pFastDeact)(void *) = (void *)GET_PROC(g_ntdll, RtlDeactivateActivationContextUnsafeFast);
#else
    void *(__fastcall *pFastAct)(void *, void *) = (void *)GET_PROC(g_ntdll, RtlActivateActivationContextUnsafeFast);
    void (__fastcall *pFastDeact)(void *) = (void *)GET_PROC(g_ntdll, RtlDeactivateActivationContextUnsafeFast);
#endif
    ULONG_PTR cookie = 0;
    CHECK(pActEx(0, NULL, NULL, &cookie) == 0 && cookie != 0, "RtlActivateActivationContextEx");
    CHECK(pIsAct(NULL), "RtlIsActivationContextActive(NULL)");
    void *cur_ac = (void *)1;
    CHECK(pGetAct(&cur_ac) == 0 && cur_ac == NULL, "RtlGetActiveActivationContext");
    pDeact(0, cookie);

    BYTE fast_frame[64] = {0};
    CHECK(pFastAct(fast_frame, NULL) != NULL, "RtlActivateActivationContextUnsafeFast");
    pFastDeact(fast_frame);

    /* Path / DOS 8.3 / FormatMessage / Misc */
    BOOLEAN (WINAPI *pDos83)(const UNICODE_STRING *, void *, PBOOLEAN) = (void *)GET_PROC(g_ntdll, RtlIsNameLegalDOS8Dot3);
    DWORD (WINAPI *pMaxPath)(void) = (void *)GET_PROC(g_ntdll, RtlGetLongestNtPathLength);
    NTSTATUS (WINAPI *pFmtMsg)(LPCWSTR, ULONG, BOOLEAN, BOOLEAN, BOOLEAN, void *, LPWSTR, ULONG, ULONG *) = (void *)GET_PROC(g_ntdll, RtlFormatMessage);
    NTSTATUS (WINAPI *pGetSearch)(PWSTR *) = (void *)GET_PROC(g_ntdll, RtlGetSearchPath);
    NTSTATUS (WINAPI *pGetExe)(PCWSTR, PWSTR *) = (void *)GET_PROC(g_ntdll, RtlGetExePath);
    void (WINAPI *pRelPath)(PWSTR) = (void *)GET_PROC(g_ntdll, RtlReleasePath);
    NTSTATUS (WINAPI *pSetSpMode)(ULONG) = (void *)GET_PROC(g_ntdll, RtlSetSearchPathMode);

    UNICODE_STRING d_ok = { 20, 22, L"README.TXT" }, d_sp = { 10, 12, L"A B.C" }, d_bad = { 26, 28, L"TOOLONGNAME.T" };
    BOOLEAN has_sp = TRUE;
    CHECK(pDos83(&d_ok, NULL, &has_sp) && !has_sp, "RtlIsNameLegalDOS8Dot3 valid");
    CHECK(pDos83(&d_sp, NULL, &has_sp) && has_sp, "RtlIsNameLegalDOS8Dot3 spaces");
    CHECK(!pDos83(&d_bad, NULL, NULL), "RtlIsNameLegalDOS8Dot3 too long");
    CHECK(pMaxPath() == 277, "RtlGetLongestNtPathLength");

    ULONG_PTR fm_args[2] = { (ULONG_PTR)L"Hello", (ULONG_PTR)42 };
    WCHAR fm_buf[128] = {0}; ULONG fm_ret = 0;
    CHECK(pFmtMsg(L"%1!s! = %2!u!", 0, FALSE, FALSE, TRUE, fm_args, fm_buf, sizeof(fm_buf), &fm_ret) == 0 && wcscmp(fm_buf, L"Hello = 42") == 0,
          "RtlFormatMessage");

    PWSTR sp = NULL, ep = NULL;
    CHECK(pSetSpMode(1) == 0 && pGetSearch(&sp) == 0 && sp != NULL, "RtlSetSearchPathMode/RtlGetSearchPath");
    CHECK(pGetExe(L"test.exe", &ep) == 0 && ep != NULL, "RtlGetExePath");
    pRelPath(sp); pRelPath(ep);

    /* Frames, PEB lock, UserStack, NtUserPfn, Transactions, DeviceFamily, ProductInfo, Alerts, Wow64, WinSqm */
    void (WINAPI *pAcqPeb)(void) = (void *)GET_PROC(g_ntdll, RtlAcquirePebLock);
    void (WINAPI *pRelPeb)(void) = (void *)GET_PROC(g_ntdll, RtlReleasePebLock);
    pAcqPeb(); pAcqPeb(); pRelPeb(); pRelPeb();

    typedef struct { ULONG Flags; void *Previous; const void *Context; } FRAME_;
    void (WINAPI *pPushF)(FRAME_ *) = (void *)GET_PROC(g_ntdll, RtlPushFrame);
    void (WINAPI *pPopF)(FRAME_ *) = (void *)GET_PROC(g_ntdll, RtlPopFrame);
    FRAME_ *(WINAPI *pGetF)(void) = (void *)GET_PROC(g_ntdll, RtlGetFrame);
    FRAME_ f1 = { 1, NULL, (void *)0x111 }, f2 = { 2, NULL, (void *)0x222 };
    pPushF(&f1); pPushF(&f2);
    CHECK(pGetF() == &f2 && f2.Previous == &f1, "RtlPushFrame/RtlGetFrame");
    pPopF(&f2); CHECK(pGetF() == &f1, "RtlPopFrame 1");
    pPopF(&f1); CHECK(pGetF() == NULL, "RtlPopFrame 2");

    typedef struct { void *OldBase, *OldLim, *Base, *Lim, *Dealloc; } ITEB_;
    NTSTATUS (WINAPI *pCreateStk)(SIZE_T, SIZE_T, ULONG, SIZE_T, SIZE_T, ITEB_ *) = (void *)GET_PROC(g_ntdll, RtlCreateUserStack);
    void (WINAPI *pFreeStk)(void *) = (void *)GET_PROC(g_ntdll, RtlFreeUserStack);
    ITEB_ iteb = {0};
    CHECK(pCreateStk(0x10000, 0x100000, 0, 0x1000, 0x10000, &iteb) == 0 && iteb.Dealloc && iteb.Base > iteb.Lim, "RtlCreateUserStack");
    pFreeStk(iteb.Dealloc);

    NTSTATUS (WINAPI *pInitPfn)(const void *, ULONG, const void *, ULONG, const void *, ULONG) = (void *)GET_PROC(g_ntdll, RtlInitializeNtUserPfn);
    NTSTATUS (WINAPI *pRetPfn)(const void **, const void **, const void **) = (void *)GET_PROC(g_ntdll, RtlRetrieveNtUserPfn);
    NTSTATUS (WINAPI *pRstPfn)(void) = (void *)GET_PROC(g_ntdll, RtlResetNtUserPfn);
    void *pa[2] = { (void *)1, (void *)2 }, *pw[2] = { (void *)3, (void *)4 }, *pk[2] = { (void *)5, (void *)6 };
    const void *ra = NULL, *rw2 = NULL, *rk = NULL;
    CHECK(pInitPfn(pa, sizeof(pa), pw, sizeof(pw), pk, sizeof(pk)) == 0, "RtlInitializeNtUserPfn");
    CHECK(pRetPfn(&ra, &rw2, &rk) == 0 && ra && rw2 && rk, "RtlRetrieveNtUserPfn");
    CHECK(pRstPfn() == 0, "RtlResetNtUserPfn");

    BOOL (WINAPI *pSetTx)(HANDLE) = (void *)GET_PROC(g_ntdll, RtlSetCurrentTransaction);
    HANDLE (WINAPI *pGetTx)(void) = (void *)GET_PROC(g_ntdll, RtlGetCurrentTransaction);
    CHECK(pSetTx((HANDLE)(uintptr_t)0x555) && pGetTx() == (HANDLE)(uintptr_t)0x555, "RtlSet/GetCurrentTransaction");
    pSetTx(NULL);

    DWORD (WINAPI *pDevFam)(DWORD *, DWORD *, WCHAR *, WCHAR *) = (void *)GET_PROC(g_ntdll, RtlConvertDeviceFamilyInfoToString);
    WCHAR fam[64] = {0}, form[64] = {0};
    DWORD famsz = sizeof(fam), formsz = sizeof(form);
    CHECK(pDevFam(&famsz, &formsz, fam, form) == 0 && wcscmp(fam, L"Windows.Desktop") == 0, "RtlConvertDeviceFamilyInfoToString");

    BOOLEAN (WINAPI *pProdType)(DWORD *) = (void *)GET_PROC(g_ntdll, RtlGetNtProductType);
    BOOLEAN (WINAPI *pProdInfo)(DWORD, DWORD, DWORD, DWORD, DWORD *) = (void *)GET_PROC(g_ntdll, RtlGetProductInfo);
    DWORD pt = 0, pi = 0;
    CHECK(pProdType(&pt) && pt == 1 && pProdInfo(10, 0, 0, 0, &pi) && pi != 0, "RtlGetNtProductType/RtlGetProductInfo");

    NTSTATUS (WINAPI *pAlertMulti)(HANDLE *, ULONG, void *, void *) = (void *)GET_PROC(g_ntdll, NtAlertMultipleThreadByThreadId);
    HANDLE self_tid = (HANDLE)(ULONG_PTR)GetCurrentThreadId();
    HANDLE bad_tid = (HANDLE)(ULONG_PTR)0x7FFFFFFF;
    CHECK(pAlertMulti(&self_tid, 1, NULL, NULL) == 0, "NtAlertMultipleThreadByThreadId self");
    CHECK(pAlertMulti(&bad_tid, 1, NULL, NULL) == (NTSTATUS)0xC000000B, "NtAlertMultipleThreadByThreadId invalid CID");

    USHORT (WINAPI *pWowMach)(void) = (void *)GET_PROC(g_ntdll, RtlWow64GetCurrentMachine);
    NTSTATUS (WINAPI *pWowSup)(USHORT, BOOLEAN *) = (void *)GET_PROC(g_ntdll, RtlWow64IsWowGuestMachineSupported);
    NTSTATUS (WINAPI *pWowFsEx)(ULONG, ULONG *) = (void *)GET_PROC(g_ntdll, RtlWow64EnableFsRedirectionEx);
    BOOLEAN sup = FALSE; ULONG old_fs = 99;
#ifdef _WIN64
    CHECK(pWowMach() == 0x8664, "RtlWow64GetCurrentMachine x64");
#else
    CHECK(pWowMach() == 0x014C, "RtlWow64GetCurrentMachine x86");
#endif
    CHECK(pWowSup(0x014C, &sup) == 0 && sup, "RtlWow64IsWowGuestMachineSupported");
    NTSTATUS (WINAPI *pWowFs)(BOOLEAN) = (void *)GET_PROC(g_ntdll, RtlWow64EnableFsRedirection);
#ifdef _WIN64
    CHECK(pWowFsEx(1, &old_fs) == (NTSTATUS)0xC0000002 && old_fs == 99, "RtlWow64EnableFsRedirectionEx x64: not WOW64");
    CHECK(pWowFs(FALSE) == (NTSTATUS)0xC0000002, "RtlWow64EnableFsRedirection x64: not WOW64");
#else
    CHECK(pWowFsEx(1, &old_fs) == 0 && old_fs == 0 && pWowFsEx(0, &old_fs) == 0 && old_fs == 1, "RtlWow64EnableFsRedirectionEx");
    CHECK(pWowFsEx(123, &old_fs) == 0 && pWowFsEx(0, &old_fs) == 0 && old_fs == 123, "RtlWow64EnableFsRedirectionEx keeps the value");
    CHECK(pWowFsEx(1, NULL) == (NTSTATUS)0xC0000005 && pWowFsEx(0, &old_fs) == 0 && old_fs == 0, "RtlWow64EnableFsRedirectionEx NULL changes nothing");
    /* bug: the paths did not follow ntdll's switch; Sysnative works with redirection on and off */
    HANDLE rf = CreateFileA("C:\\windows\\Sysnative\\tt_redir452.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(rf != INVALID_HANDLE_VALUE, "a file in the real system32");
    CloseHandle(rf);
#define REDIR_SEES(p) (GetFileAttributesA("C:\\windows\\" p "\\tt_redir452.txt") != INVALID_FILE_ATTRIBUTES)
    CHECK(!REDIR_SEES("system32") && REDIR_SEES("Sysnative"), "redirection on");
    CHECK(pWowFs(FALSE) == 0 && REDIR_SEES("system32") && REDIR_SEES("Sysnative"), "RtlWow64EnableFsRedirection(FALSE)");
    void *wow_old = NULL;
    CHECK(Wow64DisableWow64FsRedirection(&wow_old) && wow_old == (void *)1 && Wow64RevertWow64FsRedirection(wow_old), "kernel32 reads ntdll's switch");
    CHECK(pWowFs(TRUE) == 0 && !REDIR_SEES("system32") && REDIR_SEES("Sysnative"), "RtlWow64EnableFsRedirection(TRUE)");
#undef REDIR_SEES
    DeleteFileA("C:\\windows\\Sysnative\\tt_redir452.txt");
#endif

    /* WinSqm */
    BOOL (WINAPI *pSqmOpt)(void) = (void *)GET_PROC(g_ntdll, WinSqmIsOptedIn);
    HANDLE (WINAPI *pSqmStart)(const GUID *, DWORD, DWORD) = (void *)GET_PROC(g_ntdll, WinSqmStartSession);
    void (WINAPI *pSqmSet)(HANDLE, DWORD, DWORD) = (void *)GET_PROC(g_ntdll, WinSqmSetDWORD);
    void (WINAPI *pSqmInc)(HANDLE, DWORD, DWORD) = (void *)GET_PROC(g_ntdll, WinSqmIncrementDWORD);
    void (WINAPI *pSqmMax)(HANDLE, DWORD, DWORD) = (void *)GET_PROC(g_ntdll, WinSqmSetIfMaxDWORD);
    NTSTATUS (WINAPI *pSqmEnd)(HANDLE) = (void *)GET_PROC(g_ntdll, WinSqmEndSession);
    CHECK(!pSqmOpt(), "WinSqmIsOptedIn");
    HANDLE sqm = pSqmStart(NULL, 1, 0);
    CHECK(sqm && sqm != INVALID_HANDLE_VALUE, "WinSqmStartSession");
    pSqmSet(sqm, 100, 5); pSqmInc(sqm, 100, 3); pSqmMax(sqm, 100, 20);
    CHECK(pSqmEnd(sqm) == 0, "WinSqmEndSession");

    /* RtlCopyMemoryNonTemporal & RtlNtStatusToDosErrorNoTeb & RtlIsEcCode */
    void (WINAPI *pCopyNT)(void *, const void *, SIZE_T) = (void *)GET_PROC(g_ntdll, RtlCopyMemoryNonTemporal);
    ULONG (WINAPI *pNt2Dos)(NTSTATUS) = (void *)GET_PROC(g_ntdll, RtlNtStatusToDosErrorNoTeb);
    BOOLEAN (WINAPI *pIsEc)(ULONG_PTR) = (void *)GET_PROC(g_ntdll, RtlIsEcCode);
    char nt_src[] = "NonTemporal", nt_dst[16] = {0};
    pCopyNT(nt_dst, nt_src, sizeof(nt_src));
    CHECK(strcmp(nt_dst, nt_src) == 0, "RtlCopyMemoryNonTemporal");
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    void (WINAPI *pKbCopyNT)(void *, const void *, SIZE_T) = kb ? (void *)GetProcAddress(kb, "CopyMemoryNonTemporal") : NULL;
    CHECK(pKbCopyNT != NULL, "kernelbase!CopyMemoryNonTemporal resolves");
    if (pKbCopyNT) {
        char nt_dst2[16] = {0};
        pKbCopyNT(nt_dst2, nt_src, sizeof(nt_src));
        CHECK(strcmp(nt_dst2, nt_src) == 0, "kernelbase!CopyMemoryNonTemporal");
    }
    CHECK(pNt2Dos(0) == 0 && pNt2Dos((NTSTATUS)0xC0000022) == ERROR_ACCESS_DENIED, "RtlNtStatusToDosErrorNoTeb");
    CHECK(!pIsEc((ULONG_PTR)&test_veh), "RtlIsEcCode");

    /* RtlpWaitForCriticalSection / RtlpUnWaitCriticalSection (pre-signaled non-deadlocking case) */
    NTSTATUS (WINAPI *pWaitCS)(CRITICAL_SECTION *) = (void *)GET_PROC(g_ntdll, RtlpWaitForCriticalSection);
    NTSTATUS (WINAPI *pUnWaitCS)(CRITICAL_SECTION *) = (void *)GET_PROC(g_ntdll, RtlpUnWaitCriticalSection);
    CRITICAL_SECTION cs;
    InitializeCriticalSection(&cs);
    CHECK(pUnWaitCS(&cs) == 0 && pWaitCS(&cs) == 0, "RtlpUnWaitCriticalSection + RtlpWaitForCriticalSection");
    DeleteCriticalSection(&cs);
}

static int g_qreg_del_count = 0;
static NTSTATUS WINAPI qreg_del_cb(const WCHAR *name, ULONG type, void *data, ULONG len, void *ctx, void *ectx)
{
    (void)name; (void)type; (void)data; (void)len; (void)ctx; (void)ectx;
    g_qreg_del_count++;
    return 0;
}

static void test_review_regressions(void)
{
    /* C1: XPRESS 32-bit dp+len overflow & RtlDecompressFragment offset+size overflow + M7 LZNT1 bad sig */
    NTSTATUS (WINAPI *pDecomp)(USHORT, BYTE *, ULONG, BYTE *, ULONG, ULONG *) = (void *)GET_PROC(g_ntdll, RtlDecompressBuffer);
    NTSTATUS (WINAPI *pDecompFrag)(USHORT, BYTE *, ULONG, BYTE *, ULONG, ULONG, ULONG *, void *) = (void *)GET_PROC(g_ntdll, RtlDecompressFragment);
    {
        /* XPRESS stream: flags = 0x0FFFFFFF (4 literals then match: bits 31..28 = 0, bit 27 = 1),
         * match token: disp=1 (0<<3), len=7 (7), nibble=0x0F, byte=0xFF, word=0x0000, u32=0xFFFFFFFC */
        BYTE bad_xpress[4 + 4 + 2 + 1 + 1 + 2 + 4];
        ULONG flags = 0x08000000u; /* bits 31,30,29,28 = 0 (4 literals), bit 27 = 1 (match) */
        memcpy(bad_xpress + 0, &flags, 4);
        bad_xpress[4] = 'A'; bad_xpress[5] = 'B'; bad_xpress[6] = 'C'; bad_xpress[7] = 'D';
        WORD tok = 0x0007u; memcpy(bad_xpress + 8, &tok, 2);
        bad_xpress[10] = 0x0Fu;
        bad_xpress[11] = 0xFFu;
        WORD zw = 0; memcpy(bad_xpress + 12, &zw, 2);
        ULONG wrap_len = 0xFFFFFFFCu; memcpy(bad_xpress + 14, &wrap_len, 4);
        BYTE out[64] = {0}; ULONG flen = 0;
        CHECK(pDecomp(3 /* XPRESS */, out, sizeof(out), bad_xpress, sizeof(bad_xpress), &flen) == (NTSTATUS)0xC0000242,
              "C1: XPRESS dp+len 32-bit overflow rejected");
        CHECK(pDecompFrag(3, out, 0x100, bad_xpress, sizeof(bad_xpress), 0xFFFFFFF0u, &flen, NULL) == (NTSTATUS)0xC000000D,
              "C1: RtlDecompressFragment offset+size wrap rejected");
        /* M7: Windows ignores the chunk signature bits (Wine's ntdll rtl.c test_RtlDecompressBuffer, "uncompressed chunk
         * with invalid magic": STATUS_SUCCESS); the chunk size still bounds the copy */
        BYTE bad_lznt1[4] = { 0x01, 0x40, 'x', 'y' }; /* signature bits != 0x3000 */
        CHECK(pDecomp(2 /* LZNT1 */, out, sizeof(out), bad_lznt1, sizeof(bad_lznt1), &flen) == 0 && flen == 2 &&
              out[0] == 'x' && out[1] == 'y', "M7: LZNT1 chunk with another signature decoded like Windows");

        /* "ABCD" + match(dist 4, len 8) + EOF: a fragment ending inside the match keeps the bytes that fit */
        BYTE x[4 + 4 + 2] = { 0xFF, 0xFF, 0xFF, 0x0F, 'A', 'B', 'C', 'D', (3 << 3) | 5, 0 };
        memset(out, 0, sizeof(out)); flen = 0;
        CHECK(pDecompFrag(3, out, 8, x, sizeof(x), 0, &flen, NULL) == 0 && flen == 8 && !memcmp(out, "ABCDABCD", 8),
              "XPRESS fragment ending inside a match keeps its head (flen=%lu)", (unsigned long)flen);
        memset(out, 0, sizeof(out)); flen = 0;
        CHECK(pDecompFrag(3, out, 4, x, sizeof(x), 6, &flen, NULL) == 0 && flen == 4 && !memcmp(out, "CDAB", 4),
              "XPRESS fragment at offset inside a match (flen=%lu)", (unsigned long)flen);
        CHECK(pDecomp(3, out, 8, x, sizeof(x), &flen) == (NTSTATUS)0xC0000242, "XPRESS buffer too small for the match");

        /* one ~2 GiB match at a 3 GiB fragment offset: STATUS_NO_MEMORY, not an aborting 2 GiB staging vector */
        ULONG huge = 0x7FFFFFF0u;
        BYTE big[sizeof(bad_xpress)];
        memcpy(big, bad_xpress, sizeof(big));
        ULONG all = 0x0FFFFFFFu; memcpy(big, &all, 4);
        memcpy(big + 14, &huge, 4);
        CHECK(pDecompFrag(3, out, 0x10, big, sizeof(big), 0xC0000000u, &flen, NULL) == (NTSTATUS)0xC0000017,
              "XPRESS huge match at huge fragment offset -> STATUS_NO_MEMORY");
    }

    /* C2/C3/C4: Security Descriptor regressions */
    BOOLEAN (WINAPI *pValidRel)(const void *, ULONG, DWORD) = (void *)GET_PROC(g_ntdll, RtlValidRelativeSecurityDescriptor);
    ULONG (WINAPI *pLenSD)(const void *) = (void *)GET_PROC(g_ntdll, RtlLengthSecurityDescriptor);
    NTSTATUS (WINAPI *pCopySD)(const void *, void *) = (void *)GET_PROC(g_ntdll, RtlCopySecurityDescriptor);
    NTSTATUS (WINAPI *pMakeRel)(const void *, void *, DWORD *) = (void *)GET_PROC(g_ntdll, RtlMakeSelfRelativeSD);
    NTSTATUS (WINAPI *pGetOwner)(const void *, void **, BOOLEAN *) = (void *)GET_PROC(g_ntdll, RtlGetOwnerSecurityDescriptor);
    BOOLEAN (WINAPI *pEqSid)(const void *, const void *) = (void *)GET_PROC(g_ntdll, RtlEqualSid);
    {
        /* C3: 32-bit offset wrap in RtlValidRelativeSecurityDescriptor */
        BYTE crafted[64]; memset(crafted, 0, sizeof(crafted));
        crafted[0] = 1; /* Revision */
        *(WORD *)(crafted + 2) = 0x8000u; /* SE_SELF_RELATIVE */
        *(DWORD *)(crafted + 4) = 0xFFFFFFFCu; /* Owner offset wraps +8 -> 4 */
        CHECK(!pValidRel(crafted, sizeof(crafted), 1), "C3: RtlValidRelativeSecurityDescriptor 32-bit wrap rejected");

        /* C2: Non-contiguous self-relative SD copy compacts into exact RtlLengthSecurityDescriptor buffer */
        BYTE sparse[128]; memset(sparse, 0, sizeof(sparse));
        sparse[0] = 1;
        *(WORD *)(sparse + 2) = 0x8000u; /* SE_SELF_RELATIVE */
        *(DWORD *)(sparse + 4) = 64u; /* Owner at offset 64 (44-byte gap after 20-byte header) */
        BYTE *osid = sparse + 64;
        osid[0] = 1; osid[1] = 1; osid[7] = 5; *(DWORD *)(osid + 8) = 18; /* S-1-5-18 */
        ULONG compact_len = pLenSD(sparse);
        CHECK(compact_len == 20 + 12, "C2: RtlLengthSecurityDescriptor returns compacted length");
        BYTE *dst = (BYTE *)malloc(compact_len + 16);
        memset(dst, 0xA5, compact_len + 16);
        CHECK(pCopySD(sparse, dst) == 0, "C2: RtlCopySecurityDescriptor on non-contiguous SD");
        CHECK(pValidRel(dst, compact_len, 1), "C2: copied compacted SD is valid");
        void *got_owner = NULL; BOOLEAN def = FALSE;
        CHECK(pGetOwner(dst, &got_owner, &def) == 0 && got_owner && pEqSid(got_owner, osid), "C2: copied owner matches");
        /* Verify canary past compact_len untouched */
        int canary_ok = 1;
        for (ULONG i = compact_len; i < compact_len + 16; i++) if (dst[i] != 0xA5) canary_ok = 0;
        CHECK(canary_ok, "C2: no OOB write past compact_len");
        free(dst);

        /* C4: Unprobed bad len pointer returns STATUS_ACCESS_VIOLATION */
        CHECK(pMakeRel(sparse, NULL, (DWORD *)(uintptr_t)0x1000) == (NTSTATUS)0xC0000005,
              "C4: RtlMakeSelfRelativeSD bad len ptr -> STATUS_ACCESS_VIOLATION");
    }

    /* H1: RtlpWaitForCriticalSection / RtlpUnWaitCriticalSection does NOT alias Enter/LeaveCriticalSection */
    {
        NTSTATUS (WINAPI *pWaitCS)(CRITICAL_SECTION *) = (void *)GET_PROC(g_ntdll, RtlpWaitForCriticalSection);
        NTSTATUS (WINAPI *pUnWaitCS)(CRITICAL_SECTION *) = (void *)GET_PROC(g_ntdll, RtlpUnWaitCriticalSection);
        CRITICAL_SECTION cs;
        InitializeCriticalSection(&cs);
        /* UnWait on unlocked CS must NOT corrupt CS_FUTEX and deadlock EnterCriticalSection */
        CHECK(pUnWaitCS(&cs) == 0, "H1: RtlpUnWaitCriticalSection on unlocked CS");
        EnterCriticalSection(&cs);
        CHECK(pWaitCS(&cs) == 0, "H1: RtlpWaitForCriticalSection consumes dedicated sem while CS held");
        LeaveCriticalSection(&cs);
        CHECK(TryEnterCriticalSection(&cs), "H1: TryEnterCriticalSection still works cleanly");
        LeaveCriticalSection(&cs);
        DeleteCriticalSection(&cs);
    }

    /* H3: RTL_HANDLE_TABLE multi-page non-power-of-two HandleSize (24) + double-free / bad-ptr rejection */
    {
        void (WINAPI *pInitHT)(ULONG, ULONG, void *) = (void *)GET_PROC(g_ntdll, RtlInitializeHandleTable);
        NTSTATUS (WINAPI *pDestHT)(void *) = (void *)GET_PROC(g_ntdll, RtlDestroyHandleTable);
        void *(WINAPI *pAllocH)(void *, ULONG *) = (void *)GET_PROC(g_ntdll, RtlAllocateHandle);
        BOOLEAN (WINAPI *pFreeH)(void *, void *) = (void *)GET_PROC(g_ntdll, RtlFreeHandle);
        BOOLEAN (WINAPI *pValidH)(const void *, const void *) = (void *)GET_PROC(g_ntdll, RtlIsValidHandle);
        BOOLEAN (WINAPI *pValidIH)(const void *, ULONG, void **) = (void *)GET_PROC(g_ntdll, RtlIsValidIndexHandle);
        struct { ULONG max_cnt, hsz, un[2]; void *nf, *fh, *rm, *mh; } ht;
        pInitHT(400, 24, &ht);
        void *hs[250];
        int all_ok = 1;
        for (int i = 0; i < 250; i++) {
            ULONG idx = 0xFFFFFFFFu;
            hs[i] = pAllocH(&ht, &idx);
            if (!hs[i] || idx != (ULONG)i) { all_ok = 0; break; }
            *(uintptr_t *)hs[i] = 1; /* RTL_HANDLE_ALLOCATED */
            void *got = NULL;
            if (!pValidH(&ht, hs[i]) || !pValidIH(&ht, (ULONG)i, &got) || got != hs[i]) { all_ok = 0; break; }
        }
        CHECK(all_ok, "H3: RTL_HANDLE_TABLE 250 handles of size 24 across 3 pages all valid");
        CHECK(pFreeH(&ht, hs[170]) == TRUE, "H3: RtlFreeHandle first free succeeds");
        CHECK(pFreeH(&ht, hs[170]) == FALSE, "H3: RtlFreeHandle double-free rejected");
        int bogus_local = 0;
        CHECK(pFreeH(&ht, &bogus_local) == FALSE, "H3: RtlFreeHandle out-of-range ptr rejected");
        CHECK(pDestHT(&ht) == 0, "H3: RtlDestroyHandleTable");
    }

    /* H4: NlsAnsiCodePage matches GetACP() */
    {
        const USHORT *pAcp = (const USHORT *)GetProcAddress(g_ntdll, "NlsAnsiCodePage");
        CHECK(pAcp && *pAcp == (USHORT)GetACP(), "H4: NlsAnsiCodePage matches GetACP()");
    }

    /* H5: RtlNtStatusToDosErrorNoTeb does NOT overwrite TEB->LastStatusValue */
    {
        ULONG (WINAPI *pWithTeb)(NTSTATUS) = (void *)GET_PROC(g_ntdll, RtlNtStatusToDosError);
        ULONG (WINAPI *pNoTeb)(NTSTATUS) = (void *)GET_PROC(g_ntdll, RtlNtStatusToDosErrorNoTeb);
        NTSTATUS (WINAPI *pGetLastNt)(void) = (void *)GET_PROC(g_ntdll, RtlGetLastNtStatus);
        CHECK(pWithTeb((NTSTATUS)0xC0000022) == ERROR_ACCESS_DENIED, "H5: seed LastStatusValue");
        CHECK(pGetLastNt() == (NTSTATUS)0xC0000022, "H5: LastStatusValue seeded");
        CHECK(pNoTeb((NTSTATUS)0xC0000034) == ERROR_FILE_NOT_FOUND, "H5: RtlNtStatusToDosErrorNoTeb maps error");
        CHECK(pGetLastNt() == (NTSTATUS)0xC0000022, "H5: RtlNtStatusToDosErrorNoTeb preserved LastStatusValue");
    }

    /* C5/H6/M3: Registry regressions (RtlpNtQueryValueKey wrap, SUBKEY, direct bin bounds, DELETE, CheckRegistryKey handle) */
    {
        NTSTATUS (WINAPI *pChkKey)(ULONG, WCHAR *) = (void *)GET_PROC(g_ntdll, RtlCheckRegistryKey);
        NTSTATUS (WINAPI *pQryValKey)(HANDLE, ULONG *, BYTE *, DWORD *, void *) = (void *)GET_PROC(g_ntdll, RtlpNtQueryValueKey);
        NTSTATUS (WINAPI *pQryVals)(ULONG, const WCHAR *, void *, void *, void *) = (void *)GET_PROC(g_ntdll, RtlQueryRegistryValues);
        CHECK(pChkKey(0x40000000u /* RTL_REGISTRY_HANDLE */, NULL) == (NTSTATUS)0xC0000008,
              "M3: RtlCheckRegistryKey(HANDLE, NULL) -> STATUS_INVALID_HANDLE");
        HKEY hk = NULL, sub = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest452Reg", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0) {
            BYTE bdata[8] = {1,2,3,4,5,6,7,8};
            RegSetValueExW(hk, L"", 0, REG_BINARY, bdata, sizeof(bdata));
            RegSetValueExW(hk, L"BinVal", 0, REG_BINARY, bdata, sizeof(bdata));
            RegSetValueExW(hk, L"DelA", 0, REG_DWORD, bdata, 4);
            RegSetValueExW(hk, L"DelB", 0, REG_DWORD, bdata, 4);
            if (RegCreateKeyExW(hk, L"ChildSub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub, NULL) == 0) {
                DWORD cv = 0x55AAu;
                RegSetValueExW(sub, L"SubDw", 0, REG_DWORD, (const BYTE *)&cv, sizeof(cv));
                RegCloseKey(sub);
            }
            /* C5: RtlpNtQueryValueKey with huge *result_len = 0xFFFFFFFC */
            DWORD huge_len = 0xFFFFFFFCu; ULONG rtype = 0; BYTE outb[16] = {0};
            CHECK(pQryValKey(hk, &rtype, outb, &huge_len, NULL) == 0 && huge_len == 8 && outb[7] == 8,
                  "C5: RtlpNtQueryValueKey huge cap does not wrap");
            /* H6: direct binary overflow check (cap=10 < 8+8=16): nothing written, and the call still succeeds as on
             * Windows (Wine's ntdll reg.c test_RtlQueryRegistryValues, direct_typed with size_limit 1: STATUS_SUCCESS) */
            struct { void *cb; ULONG flags; const WCHAR *name; void *ctx; ULONG dt; void *dd; ULONG dl; } tbl[3];
            memset(tbl, 0, sizeof(tbl));
            BYTE binbuf[32]; memset(binbuf, 0xCC, sizeof(binbuf));
            *(LONG *)binbuf = 10; /* needs 8 + 8 = 16 */
            tbl[0].flags = 0x20u; /* DIRECT */
            tbl[0].name = L"BinVal";
            tbl[0].ctx = binbuf;
            NTSTATUS qst = pQryVals(0x40000000u, (const WCHAR *)hk, tbl, NULL, NULL);
            CHECK(qst == 0, "H6: direct binary cap=10 for 8B data returns STATUS_SUCCESS (%#lx)", (unsigned long)qst);
            CHECK(binbuf[4] == 0xCC && binbuf[10] == 0xCC && binbuf[15] == 0xCC, "H6: no 8-byte binary buffer overflow");
            /* H6: RTL_QUERY_REGISTRY_SUBKEY relative to topkey */
            DWORD sub_out = 0;
            memset(tbl, 0, sizeof(tbl));
            tbl[0].flags = 0x01u | 0x08u; /* SUBKEY | NOVALUE */
            tbl[0].name = L"ChildSub";
            tbl[1].flags = 0x20u; /* DIRECT */
            tbl[1].name = L"SubDw";
            tbl[1].ctx = &sub_out;
            CHECK(pQryVals(0x40000000u, (const WCHAR *)hk, tbl, NULL, NULL) == 0 && sub_out == 0x55AAu,
                  "H6: RTL_QUERY_REGISTRY_SUBKEY opens relative to topkey");
            /* H6: RTL_QUERY_REGISTRY_DELETE enumerates & deletes all values without skipping */
            HKEY dhk = NULL;
            if (RegCreateKeyExW(hk, L"DelSub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &dhk, NULL) == 0) {
                DWORD v1 = 1, v2 = 2;
                RegSetValueExW(dhk, L"V1", 0, REG_DWORD, (const BYTE *)&v1, 4);
                RegSetValueExW(dhk, L"V2", 0, REG_DWORD, (const BYTE *)&v2, 4);
                g_qreg_del_count = 0;
                memset(tbl, 0, sizeof(tbl));
                tbl[0].cb = (void *)qreg_del_cb;
                tbl[0].flags = 0x40u; /* DELETE */
                tbl[0].name = NULL;
                CHECK(pQryVals(0x40000000u, (const WCHAR *)dhk, tbl, NULL, NULL) == 0 && g_qreg_del_count == 2,
                      "H6: RTL_QUERY_REGISTRY_DELETE visits & deletes all values without skipping");
                RegCloseKey(dhk);
            }
            RegDeleteKeyW(hk, L"ChildSub");
            RegDeleteKeyW(hk, L"DelSub");
            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest452Reg");
        }
    }

    /* M8: RtlLcidToLocaleName size query writes str->Length */
    {
        NTSTATUS (WINAPI *pLcid2Name)(DWORD, UNICODE_STRING *, ULONG, BOOLEAN) = (void *)GET_PROC(g_ntdll, RtlLcidToLocaleName);
        UNICODE_STRING u = { 0, 0, NULL };
        CHECK(pLcid2Name(0x0409, &u, 0, FALSE) == (NTSTATUS)0xC0000023 && u.Length > 0,
              "M8: RtlLcidToLocaleName size query writes Length");
    }

    /* M1: RtlFreeActivationContextStack(NULL) is a no-op */
    {
        void (WINAPI *pFreeStack)(void *) = (void *)GET_PROC(g_ntdll, RtlFreeActivationContextStack);
        pFreeStack(NULL);
        CHECK(1, "M1: RtlFreeActivationContextStack(NULL) is a safe no-op");
    }
}

int main(void)
{
    g_ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(g_ntdll != NULL, "GetModuleHandleA(ntdll)");
    if (!g_ntdll) return 1;

    test_all_exports_resolve();
    test_security();
    test_compression();
    test_alpc_and_handles();
    test_nls_oem_locale_idn();
    test_registry();
    test_time_context_heap_tp_actctx_misc();
    test_review_regressions();

    if (g_fail) {
        fprintf(stderr, "P3_NTDLL_452 FAILED (%d errors)\n", g_fail);
        return 1;
    }
    printf("P3_NTDLL_452 OK\n");
    return 0;
}
