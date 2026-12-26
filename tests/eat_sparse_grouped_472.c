/*
 * Topic 472: Sparse Satellite Synthetic PE EAT Parity Sweep #6
 * Verifies 100% Wine .spec PE EAT + GetProcAddress + pure-Windows behavior,
 * guest pointer probing, and NULL-buffer size queries across all 18 satellites:
 *   6 grouped: sfc_os, sechost, sspicli, secur32, schannel, cryptbase
 *  12 isolated: url, shdocvw, prntvpt, fontsub, icmui, mshtml, xolehlp,
 *               mfplay, scrrun, dpwsockx, midimap, quartz
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: %s (err=%lu)\n", __FILE__, __LINE__, #cond, GetLastError()); \
        g_fails++; \
    } \
} while (0)

/* Manual PE Export Address Table (EAT) walker */
static int pe_eat_has_name(HMODULE mod, const char *want)
{
    const uint8_t *base = (const uint8_t *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (!base || dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress || !dd->Size) return 0;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + dd->VirtualAddress);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *nm = (const char *)(base + names[i]);
        if (strcmp(nm, want) == 0) return 1;
    }
    return 0;
}

static void verify_exports(const char *dll, const char *const *names, size_t count)
{
    HMODULE h = LoadLibraryA(dll);
    if (!h) {
        printf("FAIL: LoadLibraryA(%s) failed (err=%lu)\n", dll, GetLastError());
        g_fails++;
        return;
    }
    for (size_t i = 0; i < count; i++) {
        if (!pe_eat_has_name(h, names[i])) {
            printf("FAIL: %s PE EAT missing %s\n", dll, names[i]);
            g_fails++;
        }
        if (!GetProcAddress(h, names[i])) {
            printf("FAIL: %s GetProcAddress missing %s\n", dll, names[i]);
            g_fails++;
        }
    }
    FreeLibrary(h);
}

/* a minimal IHlink for HlinkFrameNavigate: only GetStringReference (slot 8) is called */
static const WCHAR *g_hl_target;
static HRESULT g_hl_hr;
static HRESULT WINAPI hl_qi(void *self, REFIID riid, void **out) { (void)self; (void)riid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI hl_ref(void *self) { (void)self; return 1; }
static HRESULT WINAPI hl_unused(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI hl_get_string_ref(void *self, DWORD which, WCHAR **target, WCHAR **loc)
{
    (void)self; (void)which;
    if (target) *target = NULL;
    if (loc) *loc = NULL;
    if (FAILED(g_hl_hr)) return g_hl_hr;
    size_t n = (wcslen(g_hl_target) + 1) * sizeof(WCHAR);
    *target = CoTaskMemAlloc(n);
    if (!*target) return E_OUTOFMEMORY;
    memcpy(*target, g_hl_target, n);
    return S_OK;
}
static void *g_hl_vtbl[9] = { (void *)hl_qi, (void *)hl_ref, (void *)hl_ref, (void *)hl_unused, (void *)hl_unused,
                              (void *)hl_unused, (void *)hl_unused, (void *)hl_unused, (void *)hl_get_string_ref };
static struct { void **vtbl; } g_hl = { g_hl_vtbl };

/* ================================================================== 1. sfc_os */
static void test_sfc_os(void)
{
    static const char *const kNames[] = {
        "BeginFileMapEnumeration", "CloseFileMapEnumeration", "GetNextFileMapContent",
        "SRSetRestorePointA", "SRSetRestorePointW", "SfcClose", "SfcConnectToServer",
        "SfcFileException", "SfcGetNextProtectedFile", "SfcInitProt", "SfcInitiateScan",
        "SfcInstallProtectedFiles", "SfcIsFileProtected", "SfcIsKeyProtected",
        "SfcTerminateWatcherThread", "SfpDeleteCatalog", "SfpInstallCatalog", "SfpVerifyFile"
    };
    verify_exports("sfc_os.dll", kNames, sizeof(kNames) / sizeof(kNames[0]));

    HMODULE h = LoadLibraryA("sfc_os.dll");
    CHECK(h != NULL);
    if (!h) return;

    BOOL (WINAPI *pBegin)(DWORD, const BYTE *, DWORD, HANDLE *) = (void *)GetProcAddress(h, "BeginFileMapEnumeration");
    BOOL (WINAPI *pNext)(HANDLE, DWORD, WCHAR *, DWORD *) = (void *)GetProcAddress(h, "GetNextFileMapContent");
    BOOL (WINAPI *pClose)(HANDLE) = (void *)GetProcAddress(h, "CloseFileMapEnumeration");
    DWORD (WINAPI *pFileEx)(HANDLE, LPCWSTR, DWORD) = (void *)GetProcAddress(h, "SfcFileException");
    DWORD (WINAPI *pInitProt)(DWORD, DWORD, DWORD, DWORD, DWORD, HWND, HANDLE) = (void *)GetProcAddress(h, "SfcInitProt");
    BOOL (WINAPI *pScan)(HANDLE, DWORD) = (void *)GetProcAddress(h, "SfcInitiateScan");
    BOOL (WINAPI *pInst)(HANDLE, LPCWSTR, BOOL, LPCWSTR, LPCWSTR, LPCWSTR, void *, void *) = (void *)GetProcAddress(h, "SfcInstallProtectedFiles");
    void (WINAPI *pTerm)(void) = (void *)GetProcAddress(h, "SfcTerminateWatcherThread");
    void (WINAPI *pSfcClose)(HANDLE) = (void *)GetProcAddress(h, "SfcClose");
    DWORD (WINAPI *pInstCat)(LPCSTR, LPCSTR, void *) = (void *)GetProcAddress(h, "SfpInstallCatalog");
    DWORD (WINAPI *pDelCat)(LPCSTR) = (void *)GetProcAddress(h, "SfpDeleteCatalog");

    HANDLE eh = NULL;
    CHECK(!pBegin(0, NULL, 0, NULL));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(pBegin(0, NULL, 0, &eh) && eh != NULL);
    DWORD sz = 123;
    SetLastError(0);
    CHECK(!pNext(eh, 0, NULL, &sz) && GetLastError() == ERROR_NO_MORE_ITEMS && sz == 0);
    CHECK(pClose(eh));
    CHECK(!pClose(eh) && GetLastError() == ERROR_INVALID_HANDLE);

    CHECK(pFileEx(NULL, NULL, 0) == ERROR_INVALID_PARAMETER);
    CHECK(pFileEx(NULL, L"C:\\Windows\\notepad.exe", 0) == ERROR_SUCCESS);
    CHECK(pInitProt(0, 0, 0, 0, 0, NULL, NULL) == ERROR_SUCCESS);
    CHECK(pScan(NULL, 0) == TRUE);
    CHECK(pInst(NULL, L"test.dll", FALSE, NULL, NULL, NULL, NULL, NULL) == TRUE);
    pTerm();
    pSfcClose(NULL);
    CHECK(pInstCat(NULL, NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pInstCat("C:\\test.cat", "test.cat", NULL) == ERROR_SUCCESS);
    CHECK(pDelCat(NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pDelCat("test.cat") == ERROR_SUCCESS);

    FreeLibrary(h);
}

/* ================================================================== 2. sechost */
typedef struct { GUID SubCategoryGuid; ULONG AuditingInformation; GUID CategoryGuid; } AUDIT_POL_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;

static void test_sechost(void)
{
    static const char *const kNames[] = {
        "AuditComputeEffectivePolicyBySid", "AuditEnumerateCategories", "AuditEnumeratePerUserPolicy",
        "AuditEnumerateSubCategories", "AuditFree", "AuditLookupCategoryNameW", "AuditLookupSubCategoryNameW",
        "AuditQueryGlobalSaclW", "AuditQueryPerUserPolicy", "AuditQuerySecurity", "AuditQuerySystemPolicy",
        "AuditSetGlobalSaclW", "AuditSetPerUserPolicy", "AuditSetSecurity", "AuditSetSystemPolicy",
        "BuildSecurityDescriptorForSharingAccess", "BuildSecurityDescriptorForSharingAccessEx",
        "CapabilityCheck", "CapabilityCheckForSingleSessionSku", "RpcClientCapabilityCheck",
        "ConvertSDToStringSDRootDomainW", "ConvertStringSDToSDDomainA", "ConvertStringSDToSDDomainW",
        "ConvertStringSDToSDRootDomainW", "CreateServiceEx",
        "CredBackupCredentials", "CredEncryptAndMarshalBinaryBlob", "CredFindBestCredentialA",
        "CredFindBestCredentialW", "CredGetTargetInfoA", "CredGetTargetInfoW", "CredIsProtectedA",
        "CredIsProtectedW", "CredParseUserNameWithType", "CredProfileLoaded", "CredProfileLoadedEx",
        "CredProfileUnloaded", "CredProtectA", "CredProtectW", "CredReadByTokenHandle",
        "CredRestoreCredentials", "CredUnprotectA", "CredUnprotectW",
        "CredWriteDomainCredentialsA", "CredWriteDomainCredentialsW",
        "CredpConvertCredential", "CredpConvertOneCredentialSize", "CredpConvertTargetInfo",
        "CredpDecodeCredential", "CredpEncodeCredential", "CredpEncodeSecret",
        "EnumerateIdentityProviders", "EtwQueryRealtimeConsumer", "FreeTransientObjectSecurityDescriptor",
        "GetDefaultIdentityProvider", "GetIdentityProviderInfoByGUID", "GetIdentityProviderInfoByName",
        "GetServiceDirectory", "GetServiceRegistryStateKey",
        "I_QueryTagInformation", "I_RegisterSvchostNotificationCallback",
        "I_ScBroadcastServiceControlMessage", "I_ScIsSecurityProcess", "I_ScPnPGetServiceName",
        "I_ScQueryServiceConfig", "I_ScRegisterPreshutdownRestart", "I_ScReparseServiceDatabase",
        "I_ScRpcBindA", "I_ScRpcBindW", "I_ScSendPnPMessage", "I_ScSendTSMessage",
        "I_ScSetServiceBitsA", "I_ScSetServiceBitsW", "I_ScValidatePnPService",
        "LocalGetConditionForString", "LocalGetReferencedTokenTypesForCondition", "LocalGetStringForCondition",
        "LocalRpcBindingCreateWithSecurity", "LocalRpcBindingSetAuthInfoEx",
        "LookupAccountNameLocalA", "LookupAccountNameLocalW",
        "LsaCreateSecret", "LsaDelete", "LsaICLookupNames", "LsaICLookupNamesWithCreds",
        "LsaICLookupSids", "LsaICLookupSidsWithCreds", "LsaLookupClose", "LsaLookupFreeMemory",
        "LsaLookupGetDomainInfo", "LsaLookupManageSidNameMapping", "LsaLookupOpenLocalPolicy",
        "LsaLookupSids2", "LsaLookupTranslateNames", "LsaLookupTranslateSids", "LsaLookupUserAccountType",
        "LsaOpenSecret", "LsaQuerySecret", "NotifyServiceStatusChange", "NotifyServiceStatusChangeA",
        "QueryLocalUserServiceName", "QueryServiceDynamicInformation", "QueryTransientObjectSecurityDescriptor",
        "QueryUserServiceName", "QueryUserServiceNameForContext", "ReleaseIdentityProviderEnumContext",
        "SetLocalRpcServerInterfaceSecurity", "SetLocalRpcServerProtseqSecurity",
        "SubscribeServiceChangeNotifications", "UnsubscribeServiceChangeNotifications", "WaitServiceState"
    };
    verify_exports("sechost.dll", kNames, sizeof(kNames) / sizeof(kNames[0]));

    HMODULE h = LoadLibraryA("sechost.dll");
    CHECK(h != NULL);
    if (!h) return;

    /* Audit APIs */
    BOOLEAN (WINAPI *pEnumCats)(GUID **, ULONG *) = (void *)GetProcAddress(h, "AuditEnumerateCategories");
    BOOLEAN (WINAPI *pEnumSubs)(const GUID *, BOOLEAN, GUID **, ULONG *) = (void *)GetProcAddress(h, "AuditEnumerateSubCategories");
    BOOLEAN (WINAPI *pCatName)(const GUID *, LPWSTR *) = (void *)GetProcAddress(h, "AuditLookupCategoryNameW");
    BOOLEAN (WINAPI *pSubName)(const GUID *, LPWSTR *) = (void *)GetProcAddress(h, "AuditLookupSubCategoryNameW");
    BOOLEAN (WINAPI *pSetSys)(const AUDIT_POL_ *, ULONG) = (void *)GetProcAddress(h, "AuditSetSystemPolicy");
    BOOLEAN (WINAPI *pEff)(const void *, const GUID *, ULONG, AUDIT_POL_ **) = (void *)GetProcAddress(h, "AuditComputeEffectivePolicyBySid");
    void (WINAPI *pAuditFree)(void *) = (void *)GetProcAddress(h, "AuditFree");

    GUID *cats = NULL; ULONG ncats = 0;
    CHECK(!pEnumCats(NULL, &ncats));
    CHECK(pEnumCats(&cats, &ncats) && cats != NULL && ncats == 9);
    LPWSTR cname = NULL;
    CHECK(pCatName(&cats[0], &cname) && cname != NULL && wcscmp(cname, L"System") == 0);
    pAuditFree(cname);
    GUID *subs = NULL; ULONG nsubs = 0;
    CHECK(pEnumSubs(&cats[0], FALSE, &subs, &nsubs) && subs != NULL && nsubs >= 1);
    LPWSTR sname = NULL;
    CHECK(pSubName(&subs[0], &sname) && sname != NULL && sname[0] != 0);
    pAuditFree(sname);

    AUDIT_POL_ sp = { subs[0], 3, cats[0] };
    CHECK(pSetSys(&sp, 1));
    /* M1 + L1: AuditQuerySystemPolicy sees policy set by AuditSetSystemPolicy + populated CategoryGuid */
    BOOLEAN (WINAPI *pQrySys)(const GUID *, ULONG, AUDIT_POL_ **) = (void *)GetProcAddress(h, "AuditQuerySystemPolicy");
    AUDIT_POL_ *qsys = NULL;
    CHECK(pQrySys(&subs[0], 1, &qsys) && qsys != NULL && qsys[0].AuditingInformation == 3 &&
          memcmp(&qsys[0].CategoryGuid, &cats[0], sizeof(GUID)) == 0);
    pAuditFree(qsys);
    static const BYTE kSid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 }; /* S-1-5-18 */
    AUDIT_POL_ *eff = NULL;
    CHECK(pEff(kSid, &subs[0], 1, &eff) && eff != NULL && eff[0].AuditingInformation == 3 &&
          memcmp(&eff[0].CategoryGuid, &cats[0], sizeof(GUID)) == 0);
    pAuditFree(eff);
    pAuditFree(subs);
    pAuditFree(cats);

    /* CredProtectW / CredIsProtectedW / CredUnprotectW round-trip + size query */
    BOOL (WINAPI *pProtW)(BOOL, WCHAR *, DWORD, WCHAR *, DWORD *, DWORD *) = (void *)GetProcAddress(h, "CredProtectW");
    BOOL (WINAPI *pIsProtW)(WCHAR *, DWORD *) = (void *)GetProcAddress(h, "CredIsProtectedW");
    BOOL (WINAPI *pUnprotW)(BOOL, WCHAR *, DWORD, WCHAR *, DWORD *) = (void *)GetProcAddress(h, "CredUnprotectW");
    WCHAR secret_w[] = L"MySecret123!";
    DWORD out_cch = 0, ptype = 0;
    CHECK(!pProtW(FALSE, secret_w, (DWORD)wcslen(secret_w) + 1, NULL, &out_cch, &ptype));
    CHECK(GetLastError() == ERROR_INSUFFICIENT_BUFFER && out_cch > 10);
    WCHAR prot_w[256] = {0};
    DWORD cap_w = 256;
    CHECK(pProtW(FALSE, secret_w, (DWORD)wcslen(secret_w) + 1, prot_w, &cap_w, &ptype) && ptype == 1);
    DWORD detected = 99;
    CHECK(pIsProtW(prot_w, &detected) && detected == 1);
    CHECK(pIsProtW(secret_w, &detected) && detected == 0);
    DWORD dec_cch = 0;
    CHECK(!pUnprotW(FALSE, prot_w, cap_w, NULL, &dec_cch) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    WCHAR dec_w[128] = {0};
    DWORD dec_cap = 128;
    CHECK(pUnprotW(FALSE, prot_w, cap_w, dec_w, &dec_cap) && wcscmp(dec_w, secret_w) == 0);

    /* CredProtectA / CredUnprotectA round-trip */
    BOOL (WINAPI *pProtA)(BOOL, char *, DWORD, char *, DWORD *, DWORD *) = (void *)GetProcAddress(h, "CredProtectA");
    BOOL (WINAPI *pUnprotA)(BOOL, char *, DWORD, char *, DWORD *) = (void *)GetProcAddress(h, "CredUnprotectA");
    char secret_a[] = "AnsiPass42";
    char prot_a[256] = {0}; DWORD pa_cap = 256;
    CHECK(pProtA(FALSE, secret_a, (DWORD)strlen(secret_a) + 1, prot_a, &pa_cap, &ptype));
    char dec_a[128] = {0}; DWORD da_cap = 128;
    CHECK(pUnprotA(FALSE, prot_a, pa_cap, dec_a, &da_cap) && strcmp(dec_a, secret_a) == 0);
    /* L3: reject mid-stream '=' padding in base64 */
    char bad_b64[] = "TTCP1:AA==AAAA";
    da_cap = 128;
    CHECK(!pUnprotA(FALSE, bad_b64, (DWORD)strlen(bad_b64), dec_a, &da_cap));

    /* H4: CredEncryptAndMarshalBinaryBlob freed via CredFree (no ProcessHeap/glibc mismatch!) */
    BOOL (WINAPI *pEncBlob)(const BYTE *, DWORD, WCHAR **) = (void *)GetProcAddress(h, "CredEncryptAndMarshalBinaryBlob");
    void (WINAPI *pCredFree)(void *) = (void *)GetProcAddress(h, "CredFree");
    BYTE raw_blob[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    WCHAR *marshaled_blob = NULL;
    CHECK(pEncBlob(raw_blob, 4, &marshaled_blob) && marshaled_blob != NULL);
    pCredFree(marshaled_blob);

    /* CredParseUserNameWithType (M4: optional NULL out-params) */
    LONG (WINAPI *pParseU)(US_ *, US_ *, US_ *, ULONG *) = (void *)GetProcAddress(h, "CredParseUserNameWithType");
    WCHAR domuser[] = L"CORP\\alice";
    US_ full_us = { (USHORT)(wcslen(domuser) * 2), (USHORT)((wcslen(domuser) + 1) * 2), domuser };
    US_ u_out = {0}, d_out = {0}; ULONG utype = 0;
    CHECK(pParseU(&full_us, &u_out, &d_out, &utype) == 0 && utype == 2 && d_out.Length == 8 && u_out.Length == 10);
    utype = 99;
    CHECK(pParseU(&full_us, NULL, NULL, &utype) == 0 && utype == 2);

    /* CapabilityCheck */
    BOOL (WINAPI *pCap)(HANDLE, LPCWSTR, BOOL *) = (void *)GetProcAddress(h, "CapabilityCheck");
    BOOL has_cap = FALSE;
    CHECK(!pCap(NULL, NULL, &has_cap));
    CHECK(pCap(NULL, L"internetClient", &has_cap) && has_cap == TRUE);

    /* H1: Unified LSA secrets (LsaCreateSecret -> LsaSetSecret -> LsaOpenSecret -> LsaQuerySecret -> LsaDelete -> LsaClose) */
    LONG (WINAPI *pOpenPol)(void *, DWORD, HANDLE *) = (void *)GetProcAddress(h, "LsaLookupOpenLocalPolicy");
    LONG (WINAPI *pClosePol)(HANDLE) = (void *)GetProcAddress(h, "LsaLookupClose");
    LONG (WINAPI *pLsaFreeMem)(void *) = (void *)GetProcAddress(h, "LsaFreeMemory");
    LONG (WINAPI *pCreateSec)(HANDLE, US_ *, DWORD, HANDLE *) = (void *)GetProcAddress(h, "LsaCreateSecret");
    LONG (WINAPI *pOpenSec)(HANDLE, US_ *, DWORD, HANDLE *) = (void *)GetProcAddress(h, "LsaOpenSecret");
    LONG (WINAPI *pSetSec)(HANDLE, US_ *, US_ *) = (void *)GetProcAddress(h, "LsaSetSecret");
    LONG (WINAPI *pQuerySec)(HANDLE, void **, int64_t *, void **, int64_t *) = (void *)GetProcAddress(h, "LsaQuerySecret");
    LONG (WINAPI *pDelSec)(HANDLE) = (void *)GetProcAddress(h, "LsaDelete");
    struct { ULONG Len; HANDLE Root; void *Name; ULONG Attr; void *Sd; void *Qos; } oa = { sizeof(oa), NULL, NULL, 0, NULL, NULL };
    HANDLE pol = NULL, sh = NULL, sh2 = NULL, sh_dup = NULL;
    CHECK(pOpenPol(&oa, 0x00000820 /* POLICY_LOOKUP_NAMES | POLICY_CREATE_SECRET */, &pol) == 0 && pol != NULL);
    WCHAR sname_w[] = L"L$TestSecret472";
    US_ sname_us = { (USHORT)(wcslen(sname_w) * 2), (USHORT)((wcslen(sname_w) + 1) * 2), sname_w };
    /* Bad policy handle rejected */
    CHECK(pCreateSec((HANDLE)(uintptr_t)0x1234, &sname_us, 0xF0000, &sh) == (LONG)0xC0000008);
    CHECK(pCreateSec(pol, &sname_us, 0xF0003 /* SECRET_ALL_ACCESS */, &sh) == 0 && sh != NULL);
    /* Duplicate create returns STATUS_OBJECT_NAME_COLLISION */
    CHECK(pCreateSec(pol, &sname_us, 0xF0000, &sh_dup) == (LONG)0xC0000035 && sh_dup == NULL);
    /* Set secret via real LsaSetSecret */
    WCHAR sval_c[] = L"CurSecretVal";
    WCHAR sval_o[] = L"OldSecretVal";
    US_ us_c = { (USHORT)(wcslen(sval_c) * 2), (USHORT)((wcslen(sval_c) + 1) * 2), sval_c };
    US_ us_o = { (USHORT)(wcslen(sval_o) * 2), (USHORT)((wcslen(sval_o) + 1) * 2), sval_o };
    CHECK(pSetSec(sh, &us_c, &us_o) == 0);
    /* Open returns independent handle (sh2 != sh) */
    CHECK(pOpenSec(pol, &sname_us, 0xF0003 /* SECRET_ALL_ACCESS */, &sh2) == 0 && sh2 != NULL && sh2 != sh);
    US_ *qcur = NULL, *qold = NULL; int64_t ct = 0, ot = 0;
    CHECK(pQuerySec(sh2, (void **)&qcur, &ct, (void **)&qold, &ot) == 0 && qcur != NULL && qold != NULL && ct > 0 && ot > 0);
    if (qcur) { CHECK(qcur->Length == us_c.Length && memcmp(qcur->Buffer, sval_c, us_c.Length) == 0); pLsaFreeMem(qcur); }
    if (qold) { CHECK(qold->Length == us_o.Length && memcmp(qold->Buffer, sval_o, us_o.Length) == 0); pLsaFreeMem(qold); }
    /* LsaDelete unlinks & closes sh; sh2 still safely queries & closes via LsaClose */
    CHECK(pDelSec(sh) == 0);
    CHECK(pOpenSec(pol, &sname_us, 0xF0000, &sh_dup) == (LONG)0xC0000034);
    qcur = NULL;
    CHECK(pQuerySec(sh2, (void **)&qcur, NULL, NULL, NULL) == 0 && qcur != NULL);
    if (qcur) pLsaFreeMem(qcur);
    CHECK(pClosePol(sh2) == 0);
    CHECK(pClosePol(pol) == 0);

    /* GetServiceDirectory (size query + full), GetServiceRegistryStateKey, QueryServiceDynamicInformation */
    DWORD (WINAPI *pSvcDir)(HANDLE, DWORD, WCHAR *, DWORD, DWORD *) = (void *)GetProcAddress(h, "GetServiceDirectory");
    DWORD (WINAPI *pSvcReg)(HANDLE, DWORD, DWORD, HKEY *) = (void *)GetProcAddress(h, "GetServiceRegistryStateKey");
    BOOL (WINAPI *pDynInfo)(HANDLE, DWORD, void **) = (void *)GetProcAddress(h, "QueryServiceDynamicInformation");
    DWORD req = 0;
    CHECK(pSvcDir(NULL, 0, NULL, 0, &req) == ERROR_INSUFFICIENT_BUFFER && req > 5);
    WCHAR sdir[260] = {0};
    CHECK(pSvcDir(NULL, 0, sdir, 260, &req) == ERROR_SUCCESS && sdir[0] == L'C');
    HKEY skey = NULL;
    CHECK(pSvcReg(NULL, 0, KEY_READ, &skey) == ERROR_SUCCESS && skey != NULL);
    if (skey) RegCloseKey(skey);
    void *dinfo = NULL;
    CHECK(!pDynInfo((HANDLE)(uintptr_t)1, 99, &dinfo) && GetLastError() == ERROR_INVALID_LEVEL);
    CHECK(pDynInfo((HANDLE)(uintptr_t)1, 1, &dinfo) && dinfo != NULL && *(DWORD *)dinfo == 1);
    if (dinfo) LocalFree(dinfo);

    /* Subscribe / Unsubscribe */
    DWORD (WINAPI *pSub)(HANDLE, DWORD, void *, void *, void **) = (void *)GetProcAddress(h, "SubscribeServiceChangeNotifications");
    void (WINAPI *pUnsub)(void *) = (void *)GetProcAddress(h, "UnsubscribeServiceChangeNotifications");
    void *sub = NULL;
    CHECK(pSub((HANDLE)(uintptr_t)1, 1, (void *)(uintptr_t)1, NULL, &sub) == ERROR_SUCCESS && sub != NULL);
    pUnsub(sub);

    FreeLibrary(h);
}

/* ================================================================== 3 & 4. sspicli & secur32 */
typedef struct {
    WCHAR *TargetName, *NetbiosServerName, *DnsServerName;
    WCHAR *NetbiosDomainName, *DnsDomainName, *DnsTreeName, *PackageName;
    ULONG Flags;
    DWORD CredTypeCount;
    DWORD *CredTypes;
} CTI_W_;

typedef struct { ULONG cbBuffer, BufferType; void *pvBuffer; } SBUF_;
typedef struct { ULONG ulVersion, cBuffers; SBUF_ *pBuffers; } SBUFD_;

static void test_sspicli_secur32(void)
{
    static const char *const kSspicli[] = {
        "ChangeAccountPasswordA", "ChangeAccountPasswordW",
        "CredMarshalTargetInfo", "CredUnmarshalTargetInfo",
        "GetSecurityUserInfo", "LogonUserExExW",
        "QueryContextAttributesExA", "QueryContextAttributesExW",
        "QueryCredentialsAttributesExA", "QueryCredentialsAttributesExW",
        "SaslAcceptSecurityContext", "SaslEnumerateProfilesA", "SaslEnumerateProfilesW",
        "SaslGetContextOption", "SaslGetProfilePackageA", "SaslGetProfilePackageW",
        "SaslIdentifyPackageA", "SaslIdentifyPackageW",
        "SaslInitializeSecurityContextA", "SaslInitializeSecurityContextW", "SaslSetContextOption",
        "SecCacheSspiPackages", "SecDeleteUserModeContext",
        "SeciAllocateAndSetCallFlags", "SeciAllocateAndSetIPAddress", "SeciFreeCallContext",
        "SeciIsProtectedUser", "SecInitUserModeContext",
        "SetCredentialsAttributesA", "SetCredentialsAttributesW",
        "SspiCompareAuthIdentities", "SspiCopyAuthIdentity",
        "SspiDecryptAuthIdentity", "SspiDecryptAuthIdentityEx",
        "SspiEncryptAuthIdentity", "SspiEncryptAuthIdentityEx",
        "SspiExcludePackage", "SspiGetComputerNameForSPN", "SspiGetTargetHostName",
        "SspiIsAuthIdentityEncrypted", "SspiPrepareForCredRead",
        "SspiUnmarshalAuthIdentityInternal", "SspiValidateAuthIdentity"
    };
    static const char *const kSecur32[] = {
        "GetSecurityUserInfo", "SaslAcceptSecurityContext",
        "SaslEnumerateProfilesA", "SaslEnumerateProfilesW",
        "SaslGetProfilePackageA", "SaslGetProfilePackageW",
        "SaslIdentifyPackageA", "SaslIdentifyPackageW",
        "SaslInitializeSecurityContextA", "SaslInitializeSecurityContextW",
        "SecCacheSspiPackages", "SecDeleteUserModeContext",
        "SecGetLocaleSpecificEncryptionRules", "SecInitUserModeContext",
        "SecpFreeMemory", "SecpTranslateName", "SecpTranslateNameEx"
    };
    verify_exports("sspicli.dll", kSspicli, sizeof(kSspicli) / sizeof(kSspicli[0]));
    verify_exports("secur32.dll", kSecur32, sizeof(kSecur32) / sizeof(kSecur32[0]));

    HMODULE hs = LoadLibraryA("sspicli.dll");
    HMODULE h32 = LoadLibraryA("secur32.dll");
    CHECK(hs != NULL && h32 != NULL);
    if (!hs || !h32) return;

    LONG (WINAPI *pFreeCtx)(void *) = (void *)GetProcAddress(h32, "FreeContextBuffer");
    LONG (WINAPI *pLsaFreeRet)(void *) = (void *)GetProcAddress(h32, "LsaFreeReturnBuffer");
    LONG (WINAPI *pSaslEnumA)(char **, ULONG *) = (void *)GetProcAddress(hs, "SaslEnumerateProfilesA");
    LONG (WINAPI *pSaslEnumW)(WCHAR **, ULONG *) = (void *)GetProcAddress(h32, "SaslEnumerateProfilesW");
    LONG (WINAPI *pSaslPkgA)(char *, void **) = (void *)GetProcAddress(hs, "SaslGetProfilePackageA");
    LONG (WINAPI *pSaslIdA)(void *, void **) = (void *)GetProcAddress(hs, "SaslIdentifyPackageA");
    LONG (WINAPI *pSaslGetOpt)(void *, ULONG, void *, ULONG, ULONG *) = (void *)GetProcAddress(hs, "SaslGetContextOption");
    LONG (WINAPI *pGetUserInfo)(const void *, ULONG, void **) = (void *)GetProcAddress(h32, "GetSecurityUserInfo");

    char *profsA = NULL; ULONG cntA = 0;
    CHECK(pSaslEnumA(&profsA, &cntA) == 0 && profsA != NULL && cntA == 1 && strcmp(profsA, "GSSAPI") == 0);
    CHECK(pFreeCtx(profsA) == 0);

    WCHAR *profsW = NULL; ULONG cntW = 0;
    CHECK(pSaslEnumW(&profsW, &cntW) == 0 && profsW != NULL && cntW == 1 && wcscmp(profsW, L"GSSAPI") == 0);
    CHECK(pFreeCtx(profsW) == 0);

    void *pkgInfo = NULL;
    CHECK(pSaslPkgA("GSSAPI", &pkgInfo) == 0 && pkgInfo != NULL);
    CHECK(pFreeCtx(pkgInfo) == 0);
    CHECK(pSaslPkgA("UnknownSaslMech", &pkgInfo) == (LONG)0x80090305);

    char ntlm_tok[16] = "NTLMSSP\0\x01\0\0\0";
    SBUF_ sb = { 12, 2, ntlm_tok };
    SBUFD_ sbd = { 0, 1, &sb };
    pkgInfo = NULL;
    CHECK(pSaslIdA(&sbd, &pkgInfo) == 0 && pkgInfo != NULL);
    CHECK(pFreeCtx(pkgInfo) == 0);

    uintptr_t fake_ctx[2] = { 1, 2 };
    ULONG needed = 0; DWORD opt_val = 0;
    CHECK(pSaslGetOpt(fake_ctx, 1, NULL, 0, &needed) == (LONG)0x80090321 && needed == 4);
    CHECK(pSaslGetOpt(fake_ctx, 1, &opt_val, sizeof(opt_val), &needed) == 0 && opt_val == 65536);

    void *uinfo = NULL;
    CHECK(pGetUserInfo(NULL, 0, &uinfo) == 0 && uinfo != NULL);
    CHECK(pLsaFreeRet(uinfo) == 0);

    /* SSPI AuthIdentity round-trip */
    LONG (WINAPI *pEncId)(const WCHAR *, const WCHAR *, const WCHAR *, void **) = (void *)GetProcAddress(hs, "SspiEncodeStringsAsAuthIdentity");
    void (WINAPI *pFreeId)(void *) = (void *)GetProcAddress(hs, "SspiFreeAuthIdentity");
    void (WINAPI *pLocalFree)(void *) = (void *)GetProcAddress(hs, "SspiLocalFree");
    LONG (WINAPI *pValId)(void *) = (void *)GetProcAddress(hs, "SspiValidateAuthIdentity");
    LONG (WINAPI *pCopyId)(void *, void **) = (void *)GetProcAddress(hs, "SspiCopyAuthIdentity");
    LONG (WINAPI *pCmpId)(void *, void *, BOOLEAN *, BOOLEAN *) = (void *)GetProcAddress(hs, "SspiCompareAuthIdentities");
    BOOLEAN (WINAPI *pIsEnc)(void *) = (void *)GetProcAddress(hs, "SspiIsAuthIdentityEncrypted");
    LONG (WINAPI *pEncryptEx)(ULONG, void *) = (void *)GetProcAddress(hs, "SspiEncryptAuthIdentityEx");
    LONG (WINAPI *pDecryptEx)(ULONG, void *) = (void *)GetProcAddress(hs, "SspiDecryptAuthIdentityEx");
    LONG (WINAPI *pGetHost)(const WCHAR *, WCHAR **) = (void *)GetProcAddress(hs, "SspiGetTargetHostName");
    LONG (WINAPI *pPrepRead)(void *, const WCHAR *, ULONG *, const WCHAR **) = (void *)GetProcAddress(hs, "SspiPrepareForCredRead");

    void *id1 = NULL, *id2 = NULL;
    CHECK(pEncId(L"alice", L"CORP", L"s3cr3t", &id1) == 0 && id1 != NULL);
    CHECK(pValId(id1) == 0);
    CHECK(pValId(NULL) != 0);
    CHECK(pCopyId(id1, &id2) == 0 && id2 != NULL);
    BOOLEAN su = FALSE, si = FALSE;
    CHECK(pCmpId(id1, id2, &su, &si) == 0 && su == TRUE && si == TRUE);
    CHECK(pIsEnc(id1) == FALSE);
    /* Win11 26100: an encoded (marshalled) identity cannot be encrypted, a plaintext one not decrypted */
    CHECK(pEncryptEx(1, id1) == (LONG)0x80090308 && pIsEnc(id1) == FALSE);
    CHECK(pDecryptEx(1, id1) == (LONG)0x80090308);
    {   /* SEC_WINNT_AUTH_IDENTITY_EXW: drop SEC_WINNT_AUTH_IDENTITY_MARSHALLED, as an app-built identity */
        struct { ULONG Version, Length; void *User; ULONG UserLength; void *Domain; ULONG DomainLength;
                 void *Password; ULONG PasswordLength; ULONG Flags; } *ex = id1;
        CHECK(ex->Version == 0x200);
        ex->Flags &= ~0x4u;
    }
    CHECK(pEncryptEx(1, id1) == 0 && pIsEnc(id1) == TRUE);
    /* H5: SspiCopyAuthIdentity preserves SSPI_FL_ENC_ and SspiCompareAuthIdentities compares encrypted vs plaintext */
    void *id_enc_copy = NULL;
    CHECK(pCopyId(id1, &id_enc_copy) == 0 && id_enc_copy != NULL && pIsEnc(id_enc_copy) == TRUE);
    su = FALSE; si = FALSE;
    CHECK(pCmpId(id1, id2, &su, &si) == 0 && su == TRUE && si == TRUE);
    CHECK(pDecryptEx(1, id_enc_copy) == 0 && pIsEnc(id_enc_copy) == FALSE);
    su = FALSE; si = FALSE;
    CHECK(pCmpId(id_enc_copy, id2, &su, &si) == 0 && su == TRUE && si == TRUE);
    pFreeId(id_enc_copy);
    CHECK(pDecryptEx(1, id1) == 0 && pIsEnc(id1) == FALSE);
    CHECK(pCmpId(id1, id2, &su, &si) == 0 && su == TRUE && si == TRUE);

    /* C1: i386 wraparound guard in SspiEncryptAuthIdentityEx */
    {
        struct {
            ULONG Version; USHORT cbHeaderLength; ULONG cbStructureLength;
            ULONG UserOffset; USHORT UserLength; ULONG DomainOffset; USHORT DomainLength;
            ULONG PackedCredentialsOffset; USHORT PackedCredentialsLength;
            ULONG Flags; ULONG PackageListOffset; USHORT PackageListLength;
        } crafted;
        struct { uint8_t guard_before[32]; uint8_t body[64]; } wrap_buf;
        memset(&wrap_buf, 0xAA, sizeof(wrap_buf));
        memset(&crafted, 0, sizeof(crafted));
        crafted.Version = 0x201;
        crafted.cbHeaderLength = sizeof(crafted);
        crafted.cbStructureLength = 64;
        crafted.PackedCredentialsOffset = 0xFFFFFFF0u;
        crafted.PackedCredentialsLength = 0x0020u;
        crafted.Flags = 2;
        memcpy(wrap_buf.body, &crafted, sizeof(crafted));
        CHECK(pEncryptEx(1, wrap_buf.body) == (LONG)0x8009035D);
        int untouched = 1;
        for (int i = 0; i < 32; i++) if (wrap_buf.guard_before[i] != 0xAA) untouched = 0;
        CHECK(untouched);
    }

    /* H3: QueryContextAttributesExW / QueryCredentialsAttributesExW buffer size checks */
    {
        LONG (WINAPI *pQCtxExW)(void *, ULONG, void *, ULONG) = (void *)GetProcAddress(hs, "QueryContextAttributesExW");
        LONG (WINAPI *pQCredExW)(void *, ULONG, void *, ULONG) = (void *)GetProcAddress(hs, "QueryCredentialsAttributesExW");
        LONG (WINAPI *pAcqCredW)(const WCHAR *, const WCHAR *, ULONG, void *, void *, void *, void *, void *, void *) =
            (void *)GetProcAddress(h32, "AcquireCredentialsHandleW");
        LONG (WINAPI *pFreeCred)(void *) = (void *)GetProcAddress(h32, "FreeCredentialsHandle");
        BYTE small_buf[24];
        memset(small_buf, 0x5A, sizeof(small_buf));
        CHECK(pQCtxExW(fake_ctx, 0, small_buf, 0) == (LONG)0x8009035D);
        CHECK(pQCtxExW(fake_ctx, 0, small_buf, 4) == (LONG)0x80090321); /* SECPKG_ATTR_SIZES needs 16B */
        CHECK(small_buf[4] == 0x5A);
        uintptr_t cred[2] = { 0, 0 };
        int64_t exp = 0;
        if (pAcqCredW && pAcqCredW(NULL, L"Schannel", 2 /* SECPKG_CRED_OUTBOUND */, NULL, NULL, NULL, NULL, cred, &exp) == 0) {
            DWORD protos = 0;
            CHECK(pQCredExW(cred, 0x58, &protos, 2) == (LONG)0x80090321);
            CHECK(pQCredExW(cred, 0x58, &protos, sizeof(protos)) == 0 && protos != 0);
            pFreeCred(cred);
        }
    }

    /* H6: SecpTranslateNameEx takes const ULONG *desired_fmts */
    {
        BOOLEAN (WINAPI *pTrEx)(const WCHAR *, const WCHAR *, ULONG, const ULONG *, ULONG, WCHAR ***) =
            (void *)GetProcAddress(h32, "SecpTranslateNameEx");
        LONG (WINAPI *pSecpFree)(void *) = (void *)GetProcAddress(h32, "SecpFreeMemory");
        ULONG fmts[2] = { 2 /* NameSamCompatible */, 3 /* NameDisplay */ };
        WCHAR **out_names = NULL;
        CHECK(!pTrEx(NULL, L"CORP\\alice", 2, NULL, 2, &out_names));
        if (pTrEx(NULL, L"CORP\\alice", 2, fmts, 2, &out_names)) {
            CHECK(out_names != NULL && out_names[0] != NULL && out_names[1] != NULL);
            CHECK(pSecpFree(out_names) == 0);
        }
    }

    WCHAR *host = NULL;
    CHECK(pGetHost(L"HTTP/api.example.com:443/v1", &host) == 0 && host != NULL && wcscmp(host, L"api.example.com") == 0);
    pLocalFree(host);

    ULONG ct = 0; const WCHAR *ctgt = NULL;
    CHECK(pPrepRead(id1, L"server.corp", &ct, &ctgt) == 0 && ct == 2 && ctgt != NULL && wcscmp(ctgt, L"server.corp") == 0);
    pLocalFree((void *)ctgt);
    pFreeId(id1);
    pFreeId(id2);

    /* CredMarshalTargetInfo / CredUnmarshalTargetInfo round-trip + H4 CredFree + M3 NUL check */
    LONG (WINAPI *pMarshalTI)(void *, USHORT **, ULONG *) = (void *)GetProcAddress(hs, "CredMarshalTargetInfo");
    LONG (WINAPI *pUnmarshalTI)(USHORT *, ULONG, void **, ULONG *) = (void *)GetProcAddress(hs, "CredUnmarshalTargetInfo");
    HMODULE hsech = LoadLibraryA("sechost.dll");
    void (WINAPI *pCredFree2)(void *) = hsech ? (void *)GetProcAddress(hsech, "CredFree") : NULL;
    DWORD ctypes[2] = { 1, 2 };
    CTI_W_ in_ti = { L"tgt.local", L"SRV", L"srv.local", L"DOM", L"dom.local", NULL, L"Negotiate", 7, 2, ctypes };
    USHORT *m_buf = NULL; ULONG m_sz = 0;
    CHECK(pMarshalTI(&in_ti, &m_buf, &m_sz) == 0 && m_buf != NULL && m_sz > 0);
    CTI_W_ *out_ti = NULL; ULONG actual = 0;
    CHECK(pUnmarshalTI(m_buf, m_sz, (void **)&out_ti, &actual) == 0 && out_ti != NULL && actual == m_sz);
    CHECK(wcscmp(out_ti->TargetName, L"tgt.local") == 0 && wcscmp(out_ti->PackageName, L"Negotiate") == 0);
    CHECK(out_ti->DnsTreeName == NULL && out_ti->Flags == 7 && out_ti->CredTypeCount == 2 && out_ti->CredTypes[1] == 2);
    /* M3: corrupt final NUL WCHAR -> must reject with STATUS_INVALID_PARAMETER */
    ((WCHAR *)m_buf)[(m_sz / sizeof(WCHAR)) - 1] = L'X';
    CTI_W_ *bad_ti = NULL;
    CHECK(pUnmarshalTI(m_buf, m_sz, (void **)&bad_ti, NULL) == (LONG)0xC000000D && bad_ti == NULL);
    /* H4: free both via CredFree (must not crash!) */
    CHECK(pCredFree2 != NULL);
    if (pCredFree2) { pCredFree2(m_buf); pCredFree2(out_ti); }
    if (hsech) FreeLibrary(hsech);

    /* secur32 encryption rules + SeciIsProtectedUser */
    LONG (WINAPI *pRules)(ULONG *) = (void *)GetProcAddress(h32, "SecGetLocaleSpecificEncryptionRules");
    ULONG rules = 99;
    CHECK(pRules(&rules) == 0 && rules == 0);
    LONG (WINAPI *pProtU)(BOOLEAN *) = (void *)GetProcAddress(hs, "SeciIsProtectedUser");
    BOOLEAN pu = TRUE;
    CHECK(pProtU(&pu) == 0 && pu == FALSE);

    FreeLibrary(h32);
    FreeLibrary(hs);
}

/* ================================================================== 5 & 6. schannel & cryptbase */
static void test_schannel_cryptbase(void)
{
    static const char *const kSchan[] = {
        "CloseSslPerformanceData", "CollectSslPerformanceData", "OpenSslPerformanceData",
        "SslCrackCertificate", "SslFreeCertificate", "SslGenerateKeyPair",
        "SslGenerateRandomBits", "SslGetMaximumKeySize", "SslLoadCertificate"
    };
    static const char *const kCrypt[] = {
        "SystemFunction001", "SystemFunction002", "SystemFunction003",
        "SystemFunction004", "SystemFunction005",
        "SystemFunction028", "SystemFunction029", "SystemFunction034",
        "SystemFunction036", "SystemFunction040", "SystemFunction041"
    };
    verify_exports("schannel.dll", kSchan, sizeof(kSchan) / sizeof(kSchan[0]));
    verify_exports("cryptbase.dll", kCrypt, sizeof(kCrypt) / sizeof(kCrypt[0]));

    HMODULE hsch = LoadLibraryA("schannel.dll");
    CHECK(hsch != NULL);
    if (hsch) {
        DWORD (WINAPI *pMaxKey)(DWORD) = (void *)GetProcAddress(hsch, "SslGetMaximumKeySize");
        void (WINAPI *pRand)(BYTE *, LONG) = (void *)GetProcAddress(hsch, "SslGenerateRandomBits");
        BOOL (WINAPI *pCrack)(BYTE *, DWORD, DWORD, void **) = (void *)GetProcAddress(hsch, "SslCrackCertificate");
        void (WINAPI *pFreeC)(void *) = (void *)GetProcAddress(hsch, "SslFreeCertificate");
        DWORD (WINAPI *pOpenP)(LPCWSTR) = (void *)GetProcAddress(hsch, "OpenSslPerformanceData");
        DWORD (WINAPI *pColP)(LPCWSTR, void **, DWORD *, DWORD *) = (void *)GetProcAddress(hsch, "CollectSslPerformanceData");
        DWORD (WINAPI *pCloseP)(void) = (void *)GetProcAddress(hsch, "CloseSslPerformanceData");

        CHECK(pMaxKey(0) == 2048);
        BYTE rbuf[32] = {0};
        pRand(rbuf, 32);
        int nz = 0;
        for (int i = 0; i < 32; i++) if (rbuf[i]) nz++;
        CHECK(nz > 0);
        BYTE bad[4] = { 1, 2, 3, 4 };
        void *cert = (void *)1;
        CHECK(!pCrack(bad, 4, 0, &cert) && cert == NULL);
        pFreeC(NULL);
        CHECK(pOpenP(NULL) == ERROR_SUCCESS);
        void *dp = NULL; DWORD tot = 99, nobj = 99;
        CHECK(pColP(NULL, &dp, &tot, &nobj) == ERROR_SUCCESS && tot == 0 && nobj == 0);
        CHECK(pCloseP() == ERROR_SUCCESS);
        FreeLibrary(hsch);
    }

    HMODULE hcb = LoadLibraryA("cryptbase.dll");
    CHECK(hcb != NULL);
    if (hcb) {
        LONG (WINAPI *pSF28)(void *, BYTE *) = (void *)GetProcAddress(hcb, "SystemFunction028");
        LONG (WINAPI *pSF29)(void *, BYTE *) = (void *)GetProcAddress(hcb, "SystemFunction029");
        LONG (WINAPI *pSF34)(void *, ULONG, BYTE *) = (void *)GetProcAddress(hcb, "SystemFunction034");
        BYTE key[16];
        CHECK(pSF28(NULL, NULL) == (LONG)0xC000000D);
        CHECK(pSF28(NULL, key) == (LONG)0xC0000008);
        CHECK(pSF28((void *)(uintptr_t)1, key) == (LONG)0xC0000001);
        CHECK(pSF29((void *)(uintptr_t)1, key) == (LONG)0xC0000001);
        CHECK(pSF34((void *)(uintptr_t)1, 0, key) == (LONG)0xC0000001);
        FreeLibrary(hcb);
    }
}

/* ================================================================== 7-18. 12 Small Isolated Satellites */
static void *__cdecl test_cfp_alloc(size_t n) { return malloc(n); }
static void *__cdecl test_cfp_realloc(void *p, size_t n) { return realloc(p, n); }
static void __cdecl test_cfp_free(void *p) { free(p); }

static int g_icm_cb_hit = 0;
static BOOL WINAPI test_icm_cb(void *cms, LPARAM lp) { (void)cms; g_icm_cb_hit = (int)lp; return TRUE; }

static void test_small_isolated(void)
{
    /* url.dll */
    static const char *const kUrl[] = {
        "AddMIMEFileTypesPS", "AutodialHookCallback", "DummyEntryPoint", "DummyEntryPointA",
        "FileProtocolHandler", "FileProtocolHandlerA", "InetIsOffline",
        "MIMEAssociationDialogA", "MIMEAssociationDialogW",
        "MailToProtocolHandler", "MailToProtocolHandlerA",
        "NewsProtocolHandler", "NewsProtocolHandlerA",
        "OpenURL", "OpenURLA", "TelnetProtocolHandler", "TelnetProtocolHandlerA",
        "TranslateURLA", "TranslateURLW", "URLAssociationDialogA", "URLAssociationDialogW"
    };
    verify_exports("url.dll", kUrl, sizeof(kUrl) / sizeof(kUrl[0]));
    {
        HMODULE h = LoadLibraryA("url.dll");
        HRESULT (WINAPI *pUrlA)(HWND, DWORD, LPCSTR, LPCSTR, LPSTR, UINT) = (void *)GetProcAddress(h, "URLAssociationDialogA");
        HRESULT (WINAPI *pMimeW)(HWND, DWORD, LPCWSTR, LPCWSTR, LPWSTR, UINT) = (void *)GetProcAddress(h, "MIMEAssociationDialogW");
        char abuf[64] = "x";
        CHECK(pUrlA(NULL, 0, NULL, "http://a", abuf, 64) == E_INVALIDARG);
        CHECK(pUrlA(NULL, 0, "a.url", "http://a", abuf, 64) == S_FALSE && abuf[0] == 0);
        WCHAR wbuf[64] = L"x";
        CHECK(pMimeW(NULL, 0, L"a.txt", L"text/plain", wbuf, 64) == S_FALSE && wbuf[0] == 0);
        FreeLibrary(h);
    }

    /* shdocvw.dll */
    static const char *const kShdoc[] = {
        "AddUrlToFavorites", "DllRegisterWindowClasses", "DoAddToFavDlg", "DoAddToFavDlgW",
        "DoFileDownload", "DoFileDownloadEx", "DoOrganizeFavDlg", "DoOrganizeFavDlgW",
        "DoPrivacyDlg", "HlinkFindFrame", "HlinkFrameNavigate", "HlinkFrameNavigateNHL",
        "IEAboutBox", "IEWriteErrorLog", "ImportPrivacySettings", "InstallReg_RunDLL",
        "OpenURL", "SHAddSubscribeFavorite", "SHGetIDispatchForFolder",
        "SetQueryNetSessionCount", "SetShellOfflineState", "SoftwareUpdateMessageBox",
        "URLQualifyA", "URLQualifyW"
    };
    verify_exports("shdocvw.dll", kShdoc, sizeof(kShdoc) / sizeof(kShdoc[0]));
    {
        HMODULE h = LoadLibraryA("shdocvw.dll");
        HRESULT (WINAPI *pQualA)(LPCSTR, DWORD, LPSTR *) = (void *)GetProcAddress(h, "URLQualifyA");
        DWORD (WINAPI *pUpd)(HWND, LPCWSTR, DWORD, void *) = (void *)GetProcAddress(h, "SoftwareUpdateMessageBox");
        HRESULT (WINAPI *pOff)(BOOL) = (void *)GetProcAddress(h, MAKEINTRESOURCEA(157));
        FARPROC p106 = GetProcAddress(h, MAKEINTRESOURCEA(106));
        FARPROC p107 = GetProcAddress(h, MAKEINTRESOURCEA(107));
        FARPROC p108 = GetProcAddress(h, MAKEINTRESOURCEA(108));
        FARPROC p132 = GetProcAddress(h, MAKEINTRESOURCEA(132));
        FARPROC p163 = GetProcAddress(h, MAKEINTRESOURCEA(163));
        CHECK(p106 != NULL && p106 == GetProcAddress(h, "AddUrlToFavorites"));
        CHECK(p107 != NULL && p107 == GetProcAddress(h, "DllCanUnloadNow"));
        CHECK(p108 != NULL && p108 == GetProcAddress(h, "DllGetClassObject"));
        CHECK(p132 != NULL && p132 == GetProcAddress(h, "HlinkFindFrame"));
        CHECK(p163 != NULL && p163 == GetProcAddress(h, "SHAddSubscribeFavorite"));
        char *qout = NULL;
        CHECK(pQualA("example.com", 3, &qout) == S_OK && qout != NULL && strstr(qout, "example.com") != NULL);
        if (qout) LocalFree(qout);
        CHECK(pUpd(NULL, L"dist", 0, NULL) == IDNO);
        CHECK(pOff && pOff(TRUE) == S_OK && pOff(FALSE) == S_OK);

        /* HlinkFrameNavigate*: the hyperlink's target opens through the shell (a missing file: not found) */
        HRESULT (WINAPI *pNav)(DWORD, void *, void *, void *, void *) = (void *)GetProcAddress(h, "HlinkFrameNavigate");
        HRESULT (WINAPI *pNavNHL)(DWORD, void *, void *, LPCWSTR, LPCWSTR, LPCWSTR) = (void *)GetProcAddress(h, "HlinkFrameNavigateNHL");
        const WCHAR *missing = L"C:\\windows\\titania_no_such_file_472.htm";
        HRESULT fnf = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), pnf = HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND);
        CHECK(pNav(0, NULL, NULL, NULL, NULL) == E_INVALIDARG);
        g_hl_hr = E_FAIL;
        CHECK(pNav(0, NULL, NULL, &g_hl, NULL) == E_FAIL);
        g_hl_hr = S_OK; g_hl_target = L"";
        CHECK(pNav(0, NULL, NULL, &g_hl, NULL) == E_INVALIDARG);
        g_hl_target = missing;
        HRESULT hr = pNav(0, NULL, NULL, &g_hl, NULL);
        CHECK(hr == fnf || hr == pnf);
        CHECK(pNavNHL(0, NULL, NULL, NULL, NULL, NULL) == E_INVALIDARG);
        hr = pNavNHL(0, NULL, NULL, NULL, missing, L"top");
        CHECK(hr == fnf || hr == pnf);
        /* an existing local file with a location: the location is a URL fragment, never part of the file name
         * (bug: "file#intro" was looked up and failed ERROR_FILE_NOT_FOUND). The unknown type and "MZ" content
         * keep the shell from opening anything: no association. */
        WCHAR local[MAX_PATH + 32];
        GetTempPathW(MAX_PATH, local); wcscat(local, L"titania_hlink_472.tt472");
        HANDLE lf = CreateFileW(local, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD lw = 0;
        CHECK(lf != INVALID_HANDLE_VALUE && WriteFile(lf, "MZ", 2, &lw, NULL));
        if (lf != INVALID_HANDLE_VALUE) CloseHandle(lf);
        hr = pNavNHL(0, NULL, NULL, NULL, local, L"intro");
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION));
        DeleteFileW(local);

        /* IEAboutBox: an owner that is not a window fails before any dialog */
        LONG_PTR (WINAPI *pAbout)(HWND) = (void *)GetProcAddress(h, "IEAboutBox");
        SetLastError(0);
        CHECK(pAbout((HWND)(ULONG_PTR)0x7ffe1234) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        FreeLibrary(h);
    }

    /* prntvpt.dll */
    static const char *const kPrnt[] = {
        "BindPTProviderThunk", "ConvertDevModeToPrintTicketThunk", "ConvertDevModeToPrintTicketThunk2",
        "ConvertPrintTicketToDevModeThunk", "ConvertPrintTicketToDevModeThunk2",
        "GetDeviceDefaultPrintTicketThunk", "GetDeviceNamespacesThunk",
        "GetPrintCapabilitiesThunk", "GetPrintCapabilitiesThunk2", "GetSchemaVersionThunk",
        "MergeAndValidatePrintTicketThunk", "MergeAndValidatePrintTicketThunk2",
        "PTCloseProvider", "PTConvertDevModeToPrintTicket", "PTConvertPrintTicketToDevMode",
        "PTGetPrintCapabilities", "PTMergeAndValidatePrintTicket", "PTOpenProvider",
        "PTOpenProviderEx", "PTQuerySchemaVersionSupport", "PTReleaseMemory", "UnbindPTProviderThunk"
    };
    verify_exports("prntvpt.dll", kPrnt, sizeof(kPrnt) / sizeof(kPrnt[0]));
    {
        HMODULE h = LoadLibraryA("prntvpt.dll");
        DWORD (WINAPI *pVer)(LPCWSTR) = (void *)GetProcAddress(h, "GetSchemaVersionThunk");
        HRESULT (WINAPI *pOpen)(LPCWSTR, DWORD, void **) = (void *)GetProcAddress(h, "PTOpenProvider");
        HRESULT (WINAPI *pClose)(void *) = (void *)GetProcAddress(h, "PTCloseProvider");
        HRESULT (WINAPI *pRel)(void *) = (void *)GetProcAddress(h, "PTReleaseMemory");
        HRESULT (WINAPI *pDef)(void *, BYTE **, INT *) = (void *)GetProcAddress(h, "GetDeviceDefaultPrintTicketThunk");
        HRESULT (WINAPI *pNs)(void *, INT *, BSTR *) = (void *)GetProcAddress(h, "GetDeviceNamespacesThunk");
        HRESULT (WINAPI *pCaps)(void *, BYTE *, INT, BYTE **, INT *) = (void *)GetProcAddress(h, "GetPrintCapabilitiesThunk");
        HRESULT (WINAPI *pMerge2)(void *, BYTE *, INT, BYTE *, INT, DWORD, BYTE **, INT *, BSTR *) = (void *)GetProcAddress(h, "MergeAndValidatePrintTicketThunk2");
        CHECK(pVer(NULL) == 0);
        void *prov = NULL;
        if (pOpen(L"Microsoft Print to PDF", 1, &prov) == S_OK && prov) {
            CHECK(pVer(L"Microsoft Print to PDF") == 1);
            BSTR ns = NULL; INT ns_cb = 0;
            CHECK(pNs(prov, &ns_cb, &ns) == S_OK && ns != NULL && ns_cb > 0);
            if (ns) SysFreeString(ns);
            BYTE *pt = NULL; INT pt_cb = 0;
            CHECK(pDef(prov, &pt, &pt_cb) == S_OK && pt != NULL && pt_cb > 0);
            BYTE *caps = NULL; INT caps_cb = 0;
            CHECK(pCaps(prov, pt, pt_cb, &caps, &caps_cb) == S_OK && caps != NULL && caps_cb > 0);
            if (caps) pRel(caps);
            BYTE *res = NULL; INT res_cb = 0; BSTR err = NULL;
            CHECK(pMerge2(prov, pt, pt_cb, NULL, 0, 2, &res, &res_cb, &err) == (HRESULT)0x00040001 && res != NULL && res_cb > 0);
            if (res) pRel(res);
            if (err) SysFreeString(err);
            /* M2: !delta && delta_size != 0 -> E_INVALIDARG; invalid delta XML -> E_DELTA_PRINTTICKET_FORMAT */
            CHECK(pMerge2(prov, pt, pt_cb, NULL, 5, 2, &res, &res_cb, &err) == E_INVALIDARG);
            BYTE bad_xml[] = "not-xml";
            CHECK(pMerge2(prov, pt, pt_cb, bad_xml, (INT)sizeof(bad_xml) - 1, 2, &res, &res_cb, &err) == (HRESULT)0x80040005);
            if (err) SysFreeString(err);
            HRESULT (WINAPI *pMerge1)(void *, BYTE *, INT, BYTE *, INT, DWORD, void *) = (void *)GetProcAddress(h, "MergeAndValidatePrintTicketThunk");
            CHECK(pMerge1(prov, pt, pt_cb, NULL, 0, 2, (void *)(uintptr_t)0x1000) == E_INVALIDARG);
            if (pt) pRel(pt);
            CHECK(pClose(prov) == S_OK);
        }
        FreeLibrary(h);
    }

    /* fontsub.dll (CDECL!) */
    static const char *const kFontsub[] = { "CreateFontPackage", "MergeFontPackage" };
    verify_exports("fontsub.dll", kFontsub, 2);
    {
        HMODULE h = LoadLibraryA("fontsub.dll");
        ULONG (__cdecl *pMerge)(const unsigned char *, ULONG, const unsigned char *, ULONG,
                                unsigned char **, ULONG *, ULONG *, unsigned short,
                                void *, void *, void *, void *) = (void *)GetProcAddress(h, "MergeFontPackage");
        unsigned char dummy_sfnt[16] = { 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        unsigned char *dest = NULL; ULONG dsz = 0, wr = 0;
        CHECK(pMerge(NULL, 0, NULL, 0, &dest, &dsz, &wr, 0, test_cfp_alloc, test_cfp_realloc, test_cfp_free, NULL) == 1000);
        CHECK(pMerge(NULL, 0, dummy_sfnt, sizeof(dummy_sfnt), &dest, &dsz, &wr, 0,
                     test_cfp_alloc, test_cfp_realloc, test_cfp_free, NULL) == 0 && dest != NULL && wr == 16);
        free(dest);
        FreeLibrary(h);
    }

    /* icmui.dll */
    static const char *const kIcmui[] = { "SetupColorMatchingA", "SetupColorMatchingW" };
    verify_exports("icmui.dll", kIcmui, 2);
    {
        HMODULE h = LoadLibraryA("icmui.dll");
        typedef struct {
            DWORD dwSize, dwVersion, dwFlags; HWND hwndOwner;
            const char *pSourceName, *pDisplayName, *pPrinterName;
            DWORD dwRenderIntent, dwProofingIntent;
            char *pMonitorProfile; DWORD ccMonitorProfile;
            char *pPrinterProfile; DWORD ccPrinterProfile;
            char *pTargetProfile; DWORD ccTargetProfile;
            void *lpfnHook; LPARAM lParam; void *lpfnApplyCallback; LPARAM lParamApplyCallback;
        } CMS_A_;
        BOOL (WINAPI *pIcmA)(CMS_A_ *) = (void *)GetProcAddress(h, "SetupColorMatchingA");
        CMS_A_ cms = {0};
        CHECK(!pIcmA(&cms));
        char mon[128] = {0};
        cms.dwSize = sizeof(cms);
        cms.dwVersion = 0x0200;
        /* H2 negative: CMS_ENABLEPROOFING (0x2) must NOT invoke bogus lpfnApplyCallback */
        cms.dwFlags = 0x0002;
        cms.lpfnApplyCallback = (void *)(uintptr_t)0xDEAD;
        cms.pMonitorProfile = mon;
        cms.ccMonitorProfile = sizeof(mon);
        CHECK(pIcmA(&cms) && strcmp(mon, "sRGB Color Space Profile.icm") == 0);
        /* H2 positive: CMS_USEAPPLYCALLBACK (0x100) invokes callback */
        cms.dwFlags = 0x0100;
        cms.lpfnApplyCallback = (void *)test_icm_cb;
        cms.lParamApplyCallback = 77;
        g_icm_cb_hit = 0;
        CHECK(pIcmA(&cms) && g_icm_cb_hit == 77);
        /* H2 version check: bad dwVersion rejected */
        cms.dwVersion = 0x0100;
        CHECK(!pIcmA(&cms));
        FreeLibrary(h);
    }

    /* mshtml.dll */
    static const char *const kMshtml[] = {
        "CreateHTMLPropertyPage", "DllEnumClassObjects", "MatchExactGetIDsOfNames",
        "NP_GetEntryPoints", "PrintHTML", "RNIGetCompatibleVersion",
        "RunHTMLApplication", "ShowHTMLDialog", "ShowModalDialog", "ShowModelessHTMLDialog"
    };
    verify_exports("mshtml.dll", kMshtml, sizeof(kMshtml) / sizeof(kMshtml[0]));
    {
        HMODULE h = LoadLibraryA("mshtml.dll");
        HRESULT (WINAPI *pEnum)(int, GUID *, void **) = (void *)GetProcAddress(h, "DllEnumClassObjects");
        HRESULT (WINAPI *pMatch)(void *, const GUID *, WCHAR **, UINT, DWORD, LONG *, BOOL) = (void *)GetProcAddress(h, "MatchExactGetIDsOfNames");
        GUID g = {1}; void *u = (void *)1;
        CHECK(pEnum(0, &g, &u) == S_FALSE && u == NULL);
        LONG disp[2] = { 5, 6 };
        CHECK(pMatch(NULL, NULL, NULL, 2, 0, disp, TRUE) == (HRESULT)0x80020006 && disp[0] == -1 && disp[1] == -1);
        FreeLibrary(h);
    }

    /* xolehlp.dll (CDECL!) */
    static const char *const kXole[] = {
        "DtcGetTransactionManager", "DtcGetTransactionManagerC",
        "DtcGetTransactionManagerEx", "DtcGetTransactionManagerExA",
        "DtcGetTransactionManagerExW", "GetDtcLocaleResourceHandle"
    };
    verify_exports("xolehlp.dll", kXole, sizeof(kXole) / sizeof(kXole[0]));
    {
        HMODULE h = LoadLibraryA("xolehlp.dll");
        HMODULE (__cdecl *pRes)(void) = (void *)GetProcAddress(h, "GetDtcLocaleResourceHandle");
        HRESULT (__cdecl *pC)(const char *, const char *, const GUID *, DWORD, WORD, void *, void **) = (void *)GetProcAddress(h, "DtcGetTransactionManagerC");
        HRESULT (__cdecl *pEx)(const char *, const char *, const GUID *, DWORD, void *, void **) = (void *)GetProcAddress(h, "DtcGetTransactionManagerEx");
        CHECK(pRes() == h);
        void *ppv = NULL; GUID iid = {0};
        CHECK(FAILED(pC(NULL, NULL, &iid, 0, 0, NULL, &ppv)));
        CHECK(FAILED(pEx(NULL, NULL, &iid, 0, NULL, &ppv)));
        /* M5: unmapped riid/ppv probed cleanly without SIGSEGV */
        CHECK(pC(NULL, NULL, (const GUID *)(uintptr_t)0x1000, 0, 0, NULL, &ppv) == E_INVALIDARG);
        CHECK(pEx(NULL, NULL, (const GUID *)(uintptr_t)0x1000, 0, NULL, &ppv) == E_INVALIDARG);
        CHECK(pC(NULL, NULL, &iid, 0, 0, NULL, (void **)(uintptr_t)0x1000) == E_POINTER);
        FreeLibrary(h);
    }

    /* mfplay.dll */
    static const char *const kMfplay[] = { "MFPCreateMediaPlayer", "MFPCreateMediaPlayerEx" };
    verify_exports("mfplay.dll", kMfplay, 2);
    {
        HMODULE h = LoadLibraryA("mfplay.dll");
        HRESULT (WINAPI *pEx)(LPCWSTR, BOOL, DWORD, void *, HWND, void *, void **) = (void *)GetProcAddress(h, "MFPCreateMediaPlayerEx");
        CHECK(pEx(NULL, FALSE, 0, NULL, NULL, NULL, NULL) == E_POINTER);
        FreeLibrary(h);
    }

    /* scrrun.dll */
    static const char *const kScrrun[] = { "DLLGetDocumentation", "DoOpenPipeStream" };
    verify_exports("scrrun.dll", kScrrun, 2);
    {
        HMODULE h = LoadLibraryA("scrrun.dll");
        HRESULT (WINAPI *pDoc)(void *, void *, DWORD, DWORD, BSTR *) = (void *)GetProcAddress(h, "DLLGetDocumentation");
        BSTR b = (BSTR)1;
        CHECK(pDoc(NULL, NULL, 0, 0, NULL) == E_POINTER);
        CHECK(pDoc(NULL, NULL, 0, 0, &b) == (HRESULT)0x8002802B && b == NULL);
        FreeLibrary(h);
    }

    /* dpwsockx.dll */
    static const char *const kDpws[] = { "SPInit", "DPWS_GetEnumPort", "DPWS_BuildIPMessageHeader" };
    verify_exports("dpwsockx.dll", kDpws, 3);
    {
        HMODULE h = LoadLibraryA("dpwsockx.dll");
        HRESULT (WINAPI *pPort)(void *, WORD *) = (void *)GetProcAddress(h, MAKEINTRESOURCEA(3));
        HRESULT (WINAPI *pHdr)(void *, DWORD, void *) = (void *)GetProcAddress(h, MAKEINTRESOURCEA(4));
        WORD port = 0;
        CHECK(pPort && pPort(NULL, &port) == S_OK && port == 47624);
        BYTE pkt[16] = {0};
        CHECK(pHdr && pHdr(pkt, 16, NULL) == S_OK && memcmp(pkt + 4, "play", 4) == 0);
        FreeLibrary(h);
    }

    /* midimap.dll */
    static const char *const kMidi[] = { "DriverProc", "modMessage", "modmCallback" };
    verify_exports("midimap.dll", kMidi, 3);
    {
        HMODULE h = LoadLibraryA("midimap.dll");
        void (WINAPI *pCb)(HANDLE, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR) = (void *)GetProcAddress(h, "modmCallback");
        pCb(NULL, 0, 0, 0, 0);
        FreeLibrary(h);
    }

    /* quartz.dll */
    static const char *const kQuartz[] = {
        "AMGetErrorTextA", "AMGetErrorTextW", "AmpFactorToDB", "DBToAmpFactor", "GetProxyDllInfo"
    };
    verify_exports("quartz.dll", kQuartz, 5);
    {
        HMODULE h = LoadLibraryA("quartz.dll");
        void (WINAPI *pPdi)(const void ***, const GUID **) = (void *)GetProcAddress(h, "GetProxyDllInfo");
        const void **plist = (const void **)1; const GUID *pclsid = (const GUID *)1;
        pPdi(&plist, &pclsid);
        CHECK(plist == NULL && pclsid == NULL);
        FreeLibrary(h);
    }
}

int main(void)
{
    test_sfc_os();
    test_sechost();
    test_sspicli_secur32();
    test_schannel_cryptbase();
    test_small_isolated();

    if (g_fails) {
        printf("EAT_SPARSE_GROUPED_472 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("EAT_SPARSE_GROUPED_472 OK\n");
    return 0;
}
