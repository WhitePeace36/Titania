/*
 * Dual-arch regression test for Phase 2 Wave 1A (w1440-p2-p4-doc-stubs):
 *   - msdrm.dll    (89 exports: full AD RMS handle/session/license/crypto/query/cert-chain/callback API)
 *   - rasdlg.dll   (36 exports: RasDialDlg/RasEntryDlg/RasPhonebookDlg + RasSrv/RasWiz/User helpers)
 *   - dsuiext.dll  (DsBrowseForContainerA/W, DsGetFriendlyClassName, DsGetIcon)
 *   - regapi.dll   (RegIsMachinePolicyAllowHelp registry-backed policy check + preserve-when-absent)
 *   - query.dll & nddeapi.dll (Win11 10.0.26100 parity sanity checks)
 */
#define COBJMACROS
#include <windows.h>
#include <msdrm.h>
#include <rasdlg.h>
#include <dsclient.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

#define GPA(h, sym) ((void *)GetProcAddress((h), (sym)))

/* ---- msdrm.dll callback tracker ---- */
static int g_drm_cb_count = 0;
static DRM_STATUS_MSG g_drm_last_msg = (DRM_STATUS_MSG)99;
static HRESULT g_drm_last_hr = E_FAIL;
static WCHAR g_drm_signed_xml[4096];

static HRESULT WINAPI test_drm_callback(DRM_STATUS_MSG msg, HRESULT hr, void *pvParam, void *pvContext)
{
    (void)pvContext;
    g_drm_cb_count++;
    g_drm_last_msg = msg;
    g_drm_last_hr = hr;
    if (msg == DRM_MSG_SIGN_ISSUANCE_LICENSE && pvParam) {
        wcsncpy(g_drm_signed_xml, (const WCHAR *)pvParam, 4095);
        g_drm_signed_xml[4095] = 0;
    }
    return S_OK;
}

static void test_msdrm(void)
{
    HMODULE h = LoadLibraryA("msdrm.dll");
    CHECK(h != NULL, "LoadLibraryA(msdrm.dll)");
    if (!h) return;

    static const char *const kExports[] = {
        "DRMAcquireAdvisories", "DRMAcquireIssuanceLicenseTemplate", "DRMAcquireLicense", "DRMActivate",
        "DRMAddLicense", "DRMAddRightWithUser", "DRMAttest", "DRMCheckSecurity", "DRMClearAllRights",
        "DRMCloseEnvironmentHandle", "DRMCloseHandle", "DRMClosePubHandle", "DRMCloseQueryHandle",
        "DRMCloseSession", "DRMConstructCertificateChain", "DRMCreateBoundLicense", "DRMCreateClientSession",
        "DRMCreateEnablingBitsDecryptor", "DRMCreateEnablingBitsEncryptor", "DRMCreateEnablingPrincipal",
        "DRMCreateIssuanceLicense", "DRMCreateLicenseStorageSession", "DRMCreateRight", "DRMCreateUser",
        "DRMDecode", "DRMDeconstructCertificateChain", "DRMDecrypt", "DRMDeleteLicense",
        "DRMDuplicateEnvironmentHandle", "DRMDuplicateHandle", "DRMDuplicatePubHandle", "DRMDuplicateSession",
        "DRMEncode", "DRMEncrypt", "DRMEnumerateLicense", "DRMGetApplicationSpecificData",
        "DRMGetBoundLicenseAttribute", "DRMGetBoundLicenseAttributeCount", "DRMGetBoundLicenseObject",
        "DRMGetBoundLicenseObjectCount", "DRMGetCertificateChainCount", "DRMGetClientVersion",
        "DRMGetEnvironmentInfo", "DRMGetInfo", "DRMGetIntervalTime", "DRMGetIssuanceLicenseInfo",
        "DRMGetIssuanceLicenseTemplate", "DRMGetMetaData", "DRMGetNameAndDescription", "DRMGetOwnerLicense",
        "DRMGetProcAddress", "DRMGetRevocationPoint", "DRMGetRightExtendedInfo", "DRMGetRightInfo",
        "DRMGetSecurityProvider", "DRMGetServiceLocation", "DRMGetSignedIssuanceLicense",
        "DRMGetSignedIssuanceLicenseEx", "DRMGetTime", "DRMGetUnboundLicenseAttribute",
        "DRMGetUnboundLicenseAttributeCount", "DRMGetUnboundLicenseObject", "DRMGetUnboundLicenseObjectCount",
        "DRMGetUsagePolicy", "DRMGetUserInfo", "DRMGetUserRights", "DRMGetUsers", "DRMInitEnvironment",
        "DRMIsActivated", "DRMIsWindowProtected", "DRMLoadLibrary", "DRMParseUnboundLicense",
        "DRMRegisterContent", "DRMRegisterProtectedWindow", "DRMRegisterRevocationList", "DRMRepair",
        "DRMSetApplicationSpecificData", "DRMSetGlobalOptions", "DRMSetIntervalTime", "DRMSetMetaData",
        "DRMSetNameAndDescription", "DRMSetRevocationPoint", "DRMSetUsagePolicy", "DRMVerify",
        "__AddMachineCertToLicenseStore", "DllCanUnloadNow", "DllGetClassObject",
        "DllRegisterServer", "DllUnregisterServer",
    };
    int resolved = 0;
    for (size_t i = 0; i < sizeof(kExports) / sizeof(kExports[0]); ++i) {
        if (GetProcAddress(h, kExports[i]) != NULL) resolved++;
        else printf("FAIL: missing msdrm export %s\n", kExports[i]);
    }
    CHECK(resolved == (int)(sizeof(kExports) / sizeof(kExports[0])),
          "all 89 msdrm exports resolved (%d/89)", resolved);

    #define F(name) __typeof__(name) *p_##name = (__typeof__(name) *)GPA(h, #name)
    F(DRMRepair); F(DRMSetGlobalOptions); F(DRMGetSecurityProvider);
    F(DRMEncode); F(DRMDecode);
    F(DRMConstructCertificateChain); F(DRMGetCertificateChainCount); F(DRMDeconstructCertificateChain);
    F(DRMInitEnvironment); F(DRMCloseEnvironmentHandle); F(DRMDuplicateEnvironmentHandle);
    F(DRMCheckSecurity); F(DRMRegisterRevocationList); F(DRMGetEnvironmentInfo); F(DRMGetTime);
    F(DRMRegisterProtectedWindow); F(DRMIsWindowProtected);
    F(DRMLoadLibrary); F(DRMGetProcAddress); F(DRMCloseHandle); F(DRMDuplicateHandle);
    F(DRMCreateEnablingPrincipal); F(DRMAttest); F(DRMVerify);
    F(DRMCreateUser); F(DRMGetUserInfo); F(DRMCreateRight); F(DRMGetRightInfo); F(DRMGetRightExtendedInfo);
    F(DRMCreateIssuanceLicense); F(DRMAddRightWithUser); F(DRMClearAllRights); F(DRMGetUsers); F(DRMGetUserRights);
    F(DRMSetMetaData); F(DRMGetMetaData);
    F(DRMSetApplicationSpecificData); F(DRMGetApplicationSpecificData);
    F(DRMSetNameAndDescription); F(DRMGetNameAndDescription);
    F(DRMSetRevocationPoint); F(DRMGetRevocationPoint);
    F(DRMSetUsagePolicy); F(DRMGetUsagePolicy);
    F(DRMSetIntervalTime); F(DRMGetIntervalTime);
    F(DRMGetIssuanceLicenseInfo); F(DRMGetIssuanceLicenseTemplate);
    F(DRMGetSignedIssuanceLicense); F(DRMGetSignedIssuanceLicenseEx); F(DRMGetOwnerLicense);
    F(DRMClosePubHandle); F(DRMDuplicatePubHandle);
    F(DRMParseUnboundLicense); F(DRMCloseQueryHandle);
    F(DRMGetUnboundLicenseObjectCount); F(DRMGetUnboundLicenseObject);
    F(DRMGetUnboundLicenseAttributeCount); F(DRMGetUnboundLicenseAttribute);
    F(DRMCreateBoundLicense); F(DRMGetBoundLicenseObjectCount); F(DRMGetBoundLicenseObject);
    F(DRMGetBoundLicenseAttributeCount); F(DRMGetBoundLicenseAttribute);
    F(DRMCreateEnablingBitsEncryptor); F(DRMCreateEnablingBitsDecryptor);
    F(DRMEncrypt); F(DRMDecrypt); F(DRMGetInfo);
    F(DRMCreateClientSession); F(DRMCreateLicenseStorageSession);
    F(DRMCloseSession); F(DRMDuplicateSession);
    F(DRMActivate); F(DRMIsActivated); F(DRMGetServiceLocation);
    F(DRMAddLicense); F(DRMDeleteLicense); F(DRMEnumerateLicense);
    F(DRMAcquireLicense); F(DRMAcquireAdvisories); F(DRMAcquireIssuanceLicenseTemplate);
    #undef F
    HRESULT (WINAPI *p_AddMach)(DRMHSESSION, PWSTR, UINT) =
        (HRESULT (WINAPI *)(DRMHSESSION, PWSTR, UINT))GPA(h, "__AddMachineCertToLicenseStore");
    HRESULT (WINAPI *p_CanUnload)(void) = (HRESULT (WINAPI *)(void))GPA(h, "DllCanUnloadNow");

    /* 1. Utility & Encode/Decode */
    CHECK(p_DRMRepair() == S_OK, "DRMRepair");
    DWORD opt = 1;
    CHECK(p_DRMSetGlobalOptions(DRMGLOBALOPTIONS_USE_WINHTTP, &opt, sizeof(opt)) == S_OK, "DRMSetGlobalOptions");
    CHECK(p_DRMSetGlobalOptions((DRMGLOBALOPTIONS)99, &opt, sizeof(opt)) == E_INVALIDARG, "DRMSetGlobalOptions bad");

    UINT tlen = 0, plen = 0;
    WCHAR tbuf[64], pbuf[128];
    CHECK(p_DRMGetSecurityProvider(0, &tlen, NULL, &plen, NULL) == S_OK && tlen > 1 && plen > 1, "DRMGetSecurityProvider size");
    CHECK(p_DRMGetSecurityProvider(0, &tlen, tbuf, &plen, pbuf) == S_OK && wcscmp(tbuf, L"SoftwareSecRep") == 0, "DRMGetSecurityProvider val");

    BYTE raw[] = { 0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x21 }; /* "Hello!" */
    UINT elen = 0;
    WCHAR enc[64] = {0};
    CHECK(p_DRMEncode((PWSTR)L"base64", sizeof(raw), raw, &elen, NULL) == S_OK && elen == 9, "DRMEncode size");
    CHECK(p_DRMEncode((PWSTR)L"base64", sizeof(raw), raw, &elen, enc) == S_OK && wcscmp(enc, L"SGVsbG8h") == 0, "DRMEncode val");
    CHECK(p_DRMEncode((PWSTR)L"bogus", sizeof(raw), raw, &elen, enc) == (HRESULT)0x8004CF09u, "DRMEncode bad alg");
    /* Review #4: huge uDataLen (> 16 MiB) must fail cleanly with E_INVALIDARG (no OOM abort or UINT wrap) */
    CHECK(p_DRMEncode((PWSTR)L"base64", 0x02000000u, raw, &elen, NULL) == E_INVALIDARG, "DRMEncode huge uDataLen -> E_INVALIDARG");

    BYTE dec[32] = {0};
    UINT dlen = 0;
    CHECK(p_DRMDecode((PWSTR)L"base64", enc, &dlen, NULL) == S_OK && dlen == sizeof(raw), "DRMDecode size");
    CHECK(p_DRMDecode((PWSTR)L"base64", enc, &dlen, dec) == S_OK && memcmp(dec, raw, sizeof(raw)) == 0, "DRMDecode val");

    /* 2. Certificate chain round-trip */
    PWSTR certs[2] = { (PWSTR)L"<CERT>A</CERT>", (PWSTR)L"<CERT>B</CERT>" };
    UINT clen = 0;
    WCHAR chain[512] = {0};
    CHECK(p_DRMConstructCertificateChain(2, certs, &clen, NULL) == S_OK && clen > 10 && clen < 512, "ConstructCertChain size");
    CHECK(p_DRMConstructCertificateChain(2, certs, &clen, chain) == S_OK, "ConstructCertChain data");
    UINT ccnt = 0;
    CHECK(p_DRMGetCertificateChainCount(chain, &ccnt) == S_OK && ccnt == 2, "GetCertChainCount == 2");
    WCHAR c0[64] = {0}, c1[64] = {0};
    UINT c0l = 64, c1l = 64;
    CHECK(p_DRMDeconstructCertificateChain(chain, 0, &c0l, c0) == S_OK && wcscmp(c0, L"<CERT>A</CERT>") == 0, "Deconstruct[0]");
    CHECK(p_DRMDeconstructCertificateChain(chain, 1, &c1l, c1) == S_OK && wcscmp(c1, L"<CERT>B</CERT>") == 0, "Deconstruct[1]");
    CHECK(p_DRMDeconstructCertificateChain(chain, 2, &c1l, c1) == (HRESULT)0x8004CF33u, "Deconstruct[2] NO_MORE_DATA");

    /* 3. Environment, Library, Principal, Attest/Verify, Protected Window */
    DRMENVHANDLE hEnv = 0, hEnvDup = 0;
    DRMHANDLE hDefLib = 0, hLib2 = 0, hPrinc = 0, hPrincDup = 0;
    CHECK(p_DRMInitEnvironment(DRMSECURITYPROVIDERTYPE_SOFTWARESECREP, DRMSPECTYPE_FILENAME,
                               (PWSTR)L"SoftwareSecRep", (PWSTR)L"<MANIFEST/>", (PWSTR)L"<MACH/>",
                               &hEnv, &hDefLib) == S_OK && hEnv != 0 && hDefLib != 0, "DRMInitEnvironment");
    CHECK(p_DRMCheckSecurity(hEnv, 1) == S_OK, "DRMCheckSecurity");
    CHECK(p_DRMRegisterRevocationList(hEnv, (PWSTR)L"<RL/>") == S_OK, "DRMRegisterRevocationList");
    CHECK(p_DRMDuplicateEnvironmentHandle(hEnv, &hEnvDup) == S_OK && hEnvDup != hEnv, "DRMDuplicateEnv");

    DRMENCODINGTYPE encType = DRMENCODINGTYPE_RAW;
    UINT eblen = 0;
    WCHAR envbuf[128] = {0};
    CHECK(p_DRMGetEnvironmentInfo(hEnv, (PWSTR)L"security-provider", &encType, &eblen, NULL) == S_OK && eblen > 0, "GetEnvInfo size");
    CHECK(p_DRMGetEnvironmentInfo(hEnv, (PWSTR)L"security-provider", &encType, &eblen, (BYTE *)envbuf) == S_OK &&
          wcscmp(envbuf, L"SoftwareSecRep") == 0, "GetEnvInfo val");
    SYSTEMTIME st = {0};
    CHECK(p_DRMGetTime(hEnv, DRMTIMETYPE_SYSTEMUTC, &st) == S_OK && st.wYear >= 2024, "DRMGetTime");

    HWND fakeHwnd = (HWND)(ULONG_PTR)0x12340;
    BOOL prot = TRUE;
    CHECK(p_DRMIsWindowProtected(fakeHwnd, &prot) == S_OK && !prot, "Window initially unprotected");
    CHECK(p_DRMRegisterProtectedWindow(hEnv, fakeHwnd) == S_OK, "DRMRegisterProtectedWindow");
    CHECK(p_DRMIsWindowProtected(fakeHwnd, &prot) == S_OK && prot, "Window now protected");

    CHECK(p_DRMLoadLibrary(hEnv, DRMSPECTYPE_FILENAME, (PWSTR)L"msdrm.dll", NULL, &hLib2) == S_OK && hLib2 != 0, "DRMLoadLibrary");
    FARPROC proc = NULL;
    CHECK(p_DRMGetProcAddress(hLib2, (PWSTR)L"DRMRepair", &proc) == S_OK && proc != NULL, "DRMGetProcAddress");

    DRMID pid = { 0, (PWSTR)L"Windows", (PWSTR)L"User1" };
    CHECK(p_DRMCreateEnablingPrincipal(hEnv, hDefLib, (PWSTR)L"Principal", &pid, (PWSTR)L"<CREDS/>", &hPrinc) == S_OK, "CreatePrincipal");
    CHECK(p_DRMDuplicateHandle(hPrinc, &hPrincDup) == S_OK && hPrincDup != hPrinc, "DRMDuplicateHandle");

    WCHAR att[512] = {0};
    UINT alen = 512;
    /* Review #1c: XML entities (&, <, >, ") must round-trip cleanly through DRMAttest -> DRMVerify */
    CHECK(p_DRMAttest(hPrinc, (PWSTR)L"A&B <C> \"Q\"", DRMATTESTTYPE_HASHONLY, &alen, att) == S_OK, "DRMAttest");
    WCHAR vdata[128] = {0}, vprinc[128] = {0}, vman[128] = {0};
    UINT vdl = 128, vpl = 128, vml = 128;
    DRMATTESTTYPE vtype = DRMATTESTTYPE_FULLENVIRONMENT;
    CHECK(p_DRMVerify(att, &vdl, vdata, &vtype, &vpl, vprinc, &vml, vman) == S_OK &&
          vtype == DRMATTESTTYPE_HASHONLY &&
          wcscmp(vdata, L"A&B <C> \"Q\"") == 0 &&
          wcscmp(vprinc, L"<CREDS/>") == 0, "DRMVerify entity round-trip");

    /* 4. Publishing (User, Right, Issuance License, Metadata, AppData, NameDesc, RevPoint, Policy, Sign) */
    DRMPUBHANDLE hUser = 0, hRight = 0, hIL = 0, hILDup = 0;
    CHECK(p_DRMCreateUser((PWSTR)L"alice@contoso.com", (PWSTR)L"S-1-5-21-1", (PWSTR)L"Windows", &hUser) == S_OK, "DRMCreateUser");
    WCHAR uname[64] = {0}, uid[64] = {0}, uidt[64] = {0};
    UINT unl = 64, uil = 64, uitl = 64;
    CHECK(p_DRMGetUserInfo(hUser, &unl, uname, &uil, uid, &uitl, uidt) == S_OK &&
          wcscmp(uname, L"alice@contoso.com") == 0 && wcscmp(uid, L"S-1-5-21-1") == 0, "DRMGetUserInfo");

    PWSTR ek[1] = { (PWSTR)L"Watermark" };
    PWSTR ev[1] = { (PWSTR)L"Confidential" };
    CHECK(p_DRMCreateRight((PWSTR)L"VIEW", NULL, NULL, 1, ek, ev, &hRight) == S_OK, "DRMCreateRight");
    WCHAR rname[64] = {0}, rk[64] = {0}, rv[64] = {0};
    UINT rnl = 64, rkl = 64, rvl = 64;
    CHECK(p_DRMGetRightInfo(hRight, &rnl, rname, NULL, NULL) == S_OK && wcscmp(rname, L"VIEW") == 0, "DRMGetRightInfo");
    CHECK(p_DRMGetRightExtendedInfo(hRight, 0, &rkl, rk, &rvl, rv) == S_OK && wcscmp(rv, L"Confidential") == 0, "DRMGetRightExtendedInfo");

    CHECK(p_DRMCreateIssuanceLicense(NULL, NULL, (PWSTR)L"CorpRMS", (PWSTR)L"https://rms.local/lic",
                                     hUser, NULL, 0, &hIL) == S_OK, "DRMCreateIssuanceLicense");
    CHECK(p_DRMDuplicatePubHandle(hIL, &hILDup) == S_OK && hILDup != hIL, "DRMDuplicatePubHandle");
    CHECK(p_DRMAddRightWithUser(hIL, hRight, hUser) == S_OK, "DRMAddRightWithUser");

    DRMPUBHANDLE hGotUser = 0, hGotRight = 0;
    CHECK(p_DRMGetUsers(hIL, 0, &hGotUser) == S_OK && hGotUser != 0, "DRMGetUsers[0]");
    CHECK(p_DRMGetUsers(hIL, 1, &hGotUser) == (HRESULT)0x8004CF33u, "DRMGetUsers[1] NO_MORE_DATA");
    CHECK(p_DRMGetUserRights(hIL, hGotUser, 0, &hGotRight) == S_OK && hGotRight != 0, "DRMGetUserRights[0]");
    p_DRMClosePubHandle(hGotRight);
    p_DRMClosePubHandle(hGotUser);

    CHECK(p_DRMSetMetaData(hIL, (PWSTR)L"{11111111-2222-3333-4444-555555555555}", (PWSTR)L"MS-GUID",
                           (PWSTR)L"SKU1", (PWSTR)L"SKU-TYPE", (PWSTR)L"Doc", (PWSTR)L"Secret.docx") == S_OK, "DRMSetMetaData");
    WCHAR cid[64] = {0}, cname[64] = {0};
    UINT cidl = 64, cnamel = 64;
    CHECK(p_DRMGetMetaData(hIL, &cidl, cid, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &cnamel, cname) == S_OK &&
          wcscmp(cname, L"Secret.docx") == 0, "DRMGetMetaData");

    CHECK(p_DRMSetApplicationSpecificData(hIL, FALSE, (PWSTR)L"AppKey", (PWSTR)L"AppVal") == S_OK, "SetAppData");
    WCHAR ak[32] = {0}, av[32] = {0};
    UINT akl = 32, avl = 32;
    CHECK(p_DRMGetApplicationSpecificData(hIL, 0, &akl, ak, &avl, av) == S_OK && wcscmp(av, L"AppVal") == 0, "GetAppData");

    CHECK(p_DRMSetNameAndDescription(hIL, FALSE, 1033, (PWSTR)L"Policy1", (PWSTR)L"Desc1") == S_OK, "SetNameDesc");
    UINT lcid = 0, ndnl = 32, nddl = 32;
    WCHAR ndn[32] = {0}, ndd[32] = {0};
    CHECK(p_DRMGetNameAndDescription(hIL, 0, &lcid, &ndnl, ndn, &nddl, ndd) == S_OK && lcid == 1033 && wcscmp(ndd, L"Desc1") == 0, "GetNameDesc");

    /* Review #5: relative SYSTEMTIME duration (wYear==0, wMonth==0, wDay==7) must succeed */
    SYSTEMTIME revFreq;
    memset(&revFreq, 0, sizeof(revFreq));
    revFreq.wDay = 7;
    CHECK(p_DRMSetRevocationPoint(hIL, FALSE, (PWSTR)L"R1", (PWSTR)L"GUID", (PWSTR)L"https://rms.local/rev",
                                  &revFreq, (PWSTR)L"RevPt", (PWSTR)L"PK1") == S_OK, "SetRevocationPoint relative freq");
    WCHAR rurl[64] = {0};
    UINT rurll = 64;
    SYSTEMTIME gotFreq;
    memset(&gotFreq, 0xFF, sizeof(gotFreq));
    CHECK(p_DRMGetRevocationPoint(hIL, NULL, NULL, NULL, NULL, &rurll, rurl, &gotFreq, NULL, NULL, NULL, NULL) == S_OK &&
          wcscmp(rurl, L"https://rms.local/rev") == 0 && gotFreq.wYear == 0 && gotFreq.wDay == 7,
          "GetRevocationPoint relative freq");

    BYTE dig[4] = { 1, 2, 3, 4 };
    CHECK(p_DRMSetUsagePolicy(hIL, DRM_USAGEPOLICY_TYPE_BYNAME, FALSE, FALSE, (PWSTR)L"Word",
                              (PWSTR)L"1.0", (PWSTR)L"9.0", NULL, (PWSTR)L"SHA256", dig, 4) == S_OK, "SetUsagePolicy");
    DRM_USAGEPOLICY_TYPE upt = DRM_USAGEPOLICY_TYPE_BYDIGEST;
    BOOL excl = TRUE;
    WCHAR upn[32] = {0};
    UINT upnl = 32, updl = 4;
    BYTE outdig[4] = {0};
    CHECK(p_DRMGetUsagePolicy(hIL, 0, &upt, &excl, &upnl, upn, NULL, NULL, NULL, NULL,
                              NULL, NULL, NULL, NULL, &updl, outdig) == S_OK &&
          upt == DRM_USAGEPOLICY_TYPE_BYNAME && !excl && wcscmp(upn, L"Word") == 0 && memcmp(outdig, dig, 4) == 0,
          "GetUsagePolicy");

    CHECK(p_DRMSetIntervalTime(hIL, 30) == S_OK, "SetIntervalTime");
    UINT days = 0;
    CHECK(p_DRMGetIntervalTime(hIL, &days) == S_OK && days == 30, "GetIntervalTime == 30");

    WCHAR dpurl[64] = {0};
    UINT dpurll = 64;
    BOOL official = TRUE;
    /* Review #2: small-buffer failure with phOwner != NULL must NOT leak an owner handle */
    UINT tinyUrl = 2;
    DRMPUBHANDLE leakedOwner = 0xDEADBEEFu;
    CHECK(p_DRMGetIssuanceLicenseInfo(hIL, NULL, NULL, 0, NULL, NULL, &tinyUrl, dpurl, &leakedOwner, &official) ==
          (HRESULT)0x8007007Au && leakedOwner == 0xDEADBEEFu, "GetIssuanceLicenseInfo small buf no owner leak");
    CHECK(p_DRMGetIssuanceLicenseInfo(hIL, NULL, NULL, 0, NULL, NULL, &dpurll, dpurl, NULL, &official) == S_OK &&
          !official && wcscmp(dpurl, L"https://rms.local/lic") == 0, "GetIssuanceLicenseInfo");

    WCHAR tmpl[2048] = {0};
    UINT tmpll = 2048;
    CHECK(p_DRMGetIssuanceLicenseTemplate(hIL, &tmpll, tmpl) == S_OK && wcsstr(tmpl, L"<XrML") != NULL, "GetIssuanceLicenseTemplate");

    g_drm_cb_count = 0;
    g_drm_signed_xml[0] = 0;
    CHECK(p_DRMGetSignedIssuanceLicense(hEnv, hIL, 0, NULL, 0, (PWSTR)L"AES", NULL,
                                        test_drm_callback, NULL, NULL) == S_OK &&
          g_drm_cb_count == 1 && g_drm_last_msg == DRM_MSG_SIGN_ISSUANCE_LICENSE &&
          wcsstr(g_drm_signed_xml, L"<SIGNATURE>") != NULL, "GetSignedIssuanceLicense + callback");

    WCHAR owner_lic[2048] = {0};
    UINT oll = 2048;
    CHECK(p_DRMGetOwnerLicense(hIL, &oll, owner_lic) == S_OK && wcsstr(owner_lic, L"<XrML") != NULL, "GetOwnerLicense");

    /* 5. Unbound License XML Query + malformed/deep-nesting hardening (Review #1a/b) */
    DRMQUERYHANDLE hQ = 0, hBody = 0, hBadQ = 0;
    CHECK(p_DRMParseUnboundLicense((PWSTR)L"<a /x>", &hBadQ) == (HRESULT)0x8004CF00u, "XML stray slash no hang");
    CHECK(p_DRMParseUnboundLicense((PWSTR)L"<a / >", &hBadQ) == (HRESULT)0x8004CF00u, "XML stray slash space no hang");
    {
        /* H18F-14: 160 nested <a>...</a> parses cleanly via iterative heap stack without host stack overflow */
        static WCHAR deepXml[160 * 7 + 1];
        size_t p = 0;
        for (int i = 0; i < 160; ++i) { deepXml[p++] = L'<'; deepXml[p++] = L'a'; deepXml[p++] = L'>'; }
        for (int i = 0; i < 160; ++i) { deepXml[p++] = L'<'; deepXml[p++] = L'/'; deepXml[p++] = L'a'; deepXml[p++] = L'>'; }
        deepXml[p] = 0;
        hBadQ = 0;
        CHECK(p_DRMParseUnboundLicense(deepXml, &hBadQ) == S_OK && hBadQ != 0, "XML 160-level iterative nesting succeeds");
        if (hBadQ) CHECK(p_DRMCloseQueryHandle(hBadQ) == S_OK, "CloseQueryHandle(deepXml)");
    }
    CHECK(p_DRMParseUnboundLicense(g_drm_signed_xml, &hQ) == S_OK && hQ != 0, "DRMParseUnboundLicense");
    UINT bcnt = 0;
    CHECK(p_DRMGetUnboundLicenseObjectCount(hQ, (PWSTR)L"BODY", &bcnt) == S_OK && bcnt == 1, "UnboundObjCount(BODY)==1");
    CHECK(p_DRMGetUnboundLicenseObject(hQ, (PWSTR)L"BODY", 0, &hBody) == S_OK && hBody != 0, "UnboundObj(BODY)");
    UINT acnt = 0;
    CHECK(p_DRMGetUnboundLicenseAttributeCount(hBody, (PWSTR)L"type", &acnt) == S_OK && acnt == 1, "UnboundAttrCount(type)==1");
    WCHAR btype[64] = {0};
    UINT btypel = sizeof(btype);
    CHECK(p_DRMGetUnboundLicenseAttribute(hBody, (PWSTR)L"type", 0, &encType, &btypel, (BYTE *)btype) == S_OK &&
          wcscmp(btype, L"Microsoft Rights Label") == 0, "UnboundAttr(type)");
    CHECK(p_DRMCloseQueryHandle(hBody) == S_OK && p_DRMCloseQueryHandle(hQ) == S_OK, "CloseQueryHandles");

    /* 6. Bound License + Encrypt/Decrypt round-trip */
    DRMBOUNDLICENSEPARAMS blp;
    memset(&blp, 0, sizeof(blp));
    blp.uVersion = 0;
    blp.hEnablingPrincipal = hPrinc;
    blp.wszRightsRequested = (PWSTR)L"VIEW";
    blp.wszRightsGroup = (PWSTR)L"Main-Rights";
    DRMHANDLE hBound = 0, hErrLog = 0;
    CHECK(p_DRMCreateBoundLicense(hEnv, &blp, g_drm_signed_xml, &hBound, &hErrLog) == S_OK && hBound != 0, "CreateBoundLicense");
    UINT rcnt = 0;
    CHECK(p_DRMGetBoundLicenseObjectCount(hBound, (PWSTR)L"right", &rcnt) == S_OK && rcnt >= 1, "BoundObjCount(right)>=1");
    DRMHANDLE hBoundRight = 0;
    CHECK(p_DRMGetBoundLicenseObject(hBound, (PWSTR)L"right", 0, &hBoundRight) == S_OK, "BoundObj(right)");
    UINT rac = 0;
    CHECK(p_DRMGetBoundLicenseAttributeCount(hBoundRight, (PWSTR)L"name", &rac) == S_OK && rac == 1, "BoundAttrCount(name)==1");
    WCHAR brn[32] = {0};
    UINT brnl = sizeof(brn);
    CHECK(p_DRMGetBoundLicenseAttribute(hBoundRight, (PWSTR)L"name", 0, &encType, &brnl, (BYTE *)brn) == S_OK &&
          wcscmp(brn, L"VIEW") == 0, "BoundAttr(name)==VIEW");
    p_DRMCloseHandle(hBoundRight);

    DRMHANDLE hEnc = 0, hDec = 0;
    CHECK(p_DRMCreateEnablingBitsEncryptor(hBound, (PWSTR)L"VIEW", 0, NULL, &hEnc) == S_OK, "CreateEncryptor");
    CHECK(p_DRMCreateEnablingBitsDecryptor(hBound, (PWSTR)L"VIEW", 0, NULL, &hDec) == S_OK, "CreateDecryptor");
    UINT bs = 0, bsl = sizeof(bs);
    CHECK(p_DRMGetInfo(hEnc, (PWSTR)L"block-size", &encType, &bsl, (BYTE *)&bs) == S_OK && bs == 16, "DRMGetInfo(block-size)==16");

    BYTE pt[] = "Titania AD RMS Secret Payload 123456";
    BYTE ct[64] = {0}, rt[64] = {0};
    UINT csz = sizeof(ct), rsz = sizeof(rt);
    CHECK(p_DRMEncrypt(hEnc, 0, sizeof(pt), pt, &csz, ct) == S_OK && csz == sizeof(pt) && memcmp(ct, pt, sizeof(pt)) != 0, "DRMEncrypt");
    CHECK(p_DRMDecrypt(hDec, 0, csz, ct, &rsz, rt) == S_OK && rsz == sizeof(pt) && memcmp(rt, pt, sizeof(pt)) == 0, "DRMDecrypt round-trip");

    /* SignedIssuanceLicenseEx */
    CHECK(p_DRMGetSignedIssuanceLicenseEx(hEnv, hIL, 0, NULL, 0, (PWSTR)L"AES", NULL,
                                          hPrinc, hBound, test_drm_callback, NULL) == S_OK, "GetSignedIssuanceLicenseEx");

    /* 7. ClientSession + StorageSession + Activation + Enumerate/Delete + MachineCert */
    DRMHSESSION hCli = 0, hCliDup = 0, hStor = 0;
    CHECK(p_DRMCreateClientSession(test_drm_callback, 0, (PWSTR)L"WindowsAuthProvider", NULL, &hCli) == S_OK, "CreateClientSession");
    CHECK(p_DRMDuplicateSession(hCli, &hCliDup) == S_OK && hCliDup != hCli, "DuplicateSession");
    CHECK(p_DRMIsActivated(hCli, 1, NULL) == (HRESULT)0x8004CF3Du, "IsActivated before activation");
    CHECK(p_DRMActivate(hCli, 1, 0, NULL, NULL, NULL) == S_OK, "DRMActivate machine");
    CHECK(p_DRMIsActivated(hCli, 1, NULL) == S_OK, "IsActivated after activation");

    WCHAR svcUrl[128] = {0};
    UINT svcl = 128;
    CHECK(p_DRMGetServiceLocation(hCli, 0, 0, g_drm_signed_xml, &svcl, svcUrl) == S_OK &&
          wcscmp(svcUrl, L"https://rms.local/lic") == 0, "GetServiceLocation from IL");
    CHECK(p_DRMGetServiceLocation(hCli, 0, 0, NULL, &svcl, svcUrl) == (HRESULT)0x8004CF48u, "GetServiceLocation absent");

    CHECK(p_DRMCreateLicenseStorageSession(hEnv, hDefLib, hCli, 0, g_drm_signed_xml, &hStor) == S_OK, "CreateLicenseStorageSession");
    CHECK(p_DRMAddLicense(hStor, 0, (PWSTR)L"<LIC>One</LIC>") == S_OK, "DRMAddLicense");
    WCHAR enumLic[64] = {0};
    UINT enumLen = 64;
    BOOL sharedFlag = TRUE;
    /* Review #6: DRM_EL_MACHINE (1) must return E_DRM_NO_MORE_DATA when machine cert store is empty (not user licenses) */
    CHECK(p_DRMEnumerateLicense(hStor, 1u, 0, &sharedFlag, &enumLen, enumLic) == (HRESULT)0x8004CF33u,
          "DRMEnumerateLicense(DRM_EL_MACHINE) empty -> NO_MORE_DATA");
    enumLen = 64;
    CHECK(p_DRMEnumerateLicense(hStor, 0, 0, &sharedFlag, &enumLen, enumLic) == S_OK &&
          wcscmp(enumLic, L"<LIC>One</LIC>") == 0 && !sharedFlag, "DRMEnumerateLicense[0]");
    CHECK(p_DRMDeleteLicense(hStor, (PWSTR)L"<LIC>One</LIC>") == S_OK, "DRMDeleteLicense");
    CHECK(p_DRMEnumerateLicense(hStor, 0, 0, &sharedFlag, &enumLen, enumLic) == (HRESULT)0x8004CF33u, "DRMEnumerateLicense empty");
    CHECK(p_AddMach(hCli, (PWSTR)L"<MACHCERT/>", 0) == S_OK, "__AddMachineCertToLicenseStore");
    enumLen = 64;
    CHECK(p_DRMEnumerateLicense(hStor, 1u, 0, &sharedFlag, &enumLen, enumLic) == S_OK &&
          wcscmp(enumLic, L"<MACHCERT/>") == 0, "DRMEnumerateLicense(DRM_EL_MACHINE) after add");
    CHECK(p_DRMAcquireLicense(hStor, 0, NULL, NULL, NULL, NULL, NULL) == S_OK, "DRMAcquireLicense");
    CHECK(p_DRMAcquireAdvisories(hStor, (PWSTR)L"<LIC/>", NULL, NULL) == S_OK, "DRMAcquireAdvisories");
    CHECK(p_DRMAcquireIssuanceLicenseTemplate(hCli, 0, NULL, 0, NULL, NULL, NULL) == S_OK, "DRMAcquireIssuanceLicenseTemplate");

    /* 8. Teardown + invalid-handle check + DllCanUnloadNow */
    CHECK(p_DRMClearAllRights(hIL) == S_OK, "DRMClearAllRights");
    CHECK(p_DRMCloseSession(hStor) == S_OK && p_DRMCloseSession(hCliDup) == S_OK && p_DRMCloseSession(hCli) == S_OK, "CloseSessions");
    CHECK(p_DRMCloseSession(hCli) == (HRESULT)0x8004CF2Cu, "double close -> E_DRM_INVALID_HANDLE");
    CHECK(p_DRMClosePubHandle(hILDup) == S_OK && p_DRMClosePubHandle(hIL) == S_OK &&
          p_DRMClosePubHandle(hRight) == S_OK && p_DRMClosePubHandle(hUser) == S_OK, "ClosePubHandles");
    CHECK(p_DRMCloseHandle(hEnc) == S_OK && p_DRMCloseHandle(hDec) == S_OK &&
          p_DRMCloseHandle(hBound) == S_OK && p_DRMCloseHandle(hErrLog) == S_OK &&
          p_DRMCloseHandle(hPrincDup) == S_OK && p_DRMCloseHandle(hPrinc) == S_OK &&
          p_DRMCloseHandle(hLib2) == S_OK && p_DRMCloseHandle(hDefLib) == S_OK, "CloseHandles");
    /* Review #3: closing 1st of 2 dup env handles keeps window protected; closing 2nd cleans up */
    CHECK(p_DRMCloseEnvironmentHandle(hEnvDup) == S_OK, "CloseEnvHandle(dup)");
    CHECK(p_DRMIsWindowProtected(fakeHwnd, &prot) == S_OK && prot, "Window still protected while 2nd env open");
    CHECK(p_DRMCloseEnvironmentHandle(hEnv) == S_OK, "CloseEnvHandle(orig)");
    CHECK(p_DRMIsWindowProtected(fakeHwnd, &prot) == S_OK && !prot, "Window unprotected after last Env close");
    CHECK(p_CanUnload() == S_OK, "msdrm DllCanUnloadNow == S_OK after full teardown");
}

static void test_rasdlg(void)
{
    HMODULE h = LoadLibraryA("rasdlg.dll");
    CHECK(h != NULL, "LoadLibraryA(rasdlg.dll)");
    if (!h) return;

    static const char *const kExports[] = {
        "DwTerminalDlg", "GetRasDialOutProtocols", "RasAutodialDisableDlgA", "RasAutodialDisableDlgW",
        "RasAutodialQueryDlgA", "RasAutodialQueryDlgW", "RasDialDlgA", "RasDialDlgW",
        "RasEntryDlgA", "RasEntryDlgW", "RasMonitorDlgA", "RasMonitorDlgW",
        "RasPhonebookDlgA", "RasPhonebookDlgW", "RasSrvAddPropPages", "RasSrvAddWizPages",
        "RasSrvAllowConnectionsConfig", "RasSrvCleanupService", "RasSrvEnumConnections",
        "RasSrvHangupConnection", "RasSrvInitializeService", "RasSrvIsConnectionConnected",
        "RasSrvIsServiceRunning", "RasSrvQueryShowIcon", "RasUserEnableManualDial",
        "RasUserGetManualDial", "RasUserPrefsDlg", "RasWizCreateNewEntry", "RasWizGetNCCFlags",
        "RasWizGetSuggestedEntryName", "RasWizGetUserInputConnectionName", "RasWizIsEntryRenamable",
        "RasWizQueryMaxPageCount", "RasWizSetEntryName", "RouterEntryDlgA", "RouterEntryDlgW",
    };
    int resolved = 0;
    for (size_t i = 0; i < sizeof(kExports) / sizeof(kExports[0]); ++i) {
        if (GetProcAddress(h, kExports[i]) != NULL) resolved++;
        else printf("FAIL: missing rasdlg export %s\n", kExports[i]);
    }
    CHECK(resolved == 36, "all 36 rasdlg exports resolved (%d/36)", resolved);

    /* RasEntryDlgA */
    BOOL (WINAPI *pEntryA)(LPSTR, LPSTR, LPRASENTRYDLGA) = (BOOL (WINAPI *)(LPSTR, LPSTR, LPRASENTRYDLGA))GPA(h, "RasEntryDlgA");
    RASENTRYDLGA ea;
    memset(&ea, 0, sizeof(ea));
    ea.dwSize = 8;
    CHECK(!pEntryA(NULL, NULL, &ea) && GetLastError() == 632, "RasEntryDlgA bad dwSize -> 632");
    memset(&ea, 0, sizeof(ea));
    ea.dwSize = sizeof(ea);
    ea.dwError = 99;
    CHECK(!pEntryA(NULL, (LPSTR)"VpnAnsi", &ea) && ea.dwError == 0 && strcmp(ea.szEntry, "VpnAnsi") == 0, "RasEntryDlgA valid");

    /* RasDialDlgW & RasDialDlgA */
    BOOL (WINAPI *pDialW)(LPWSTR, LPWSTR, LPWSTR, LPRASDIALDLG) =
        (BOOL (WINAPI *)(LPWSTR, LPWSTR, LPWSTR, LPRASDIALDLG))GPA(h, "RasDialDlgW");
    BOOL (WINAPI *pDialA)(LPSTR, LPSTR, LPSTR, LPRASDIALDLG) =
        (BOOL (WINAPI *)(LPSTR, LPSTR, LPSTR, LPRASDIALDLG))GPA(h, "RasDialDlgA");
    RASDIALDLG dd;
    memset(&dd, 0, sizeof(dd));
    dd.dwSize = 4;
    CHECK(!pDialW(NULL, NULL, NULL, &dd) && GetLastError() == 632, "RasDialDlgW bad dwSize -> 632");
    memset(&dd, 0, sizeof(dd));
    dd.dwSize = sizeof(dd);
    CHECK(!pDialW(NULL, (LPWSTR)L"NoSuchEntry_1440", NULL, &dd) && dd.dwError == 623, "RasDialDlgW missing entry -> 623");
    CHECK(!pDialA(NULL, (LPSTR)"", (LPSTR)"555-0100", &dd) && dd.dwError == 0, "RasDialDlgA direct number cancel");

    /* RasPhonebookDlgW & A */
    BOOL (WINAPI *pPbW)(LPWSTR, LPWSTR, LPRASPBDLGW) = (BOOL (WINAPI *)(LPWSTR, LPWSTR, LPRASPBDLGW))GPA(h, "RasPhonebookDlgW");
    BOOL (WINAPI *pPbA)(LPSTR, LPSTR, LPRASPBDLGA) = (BOOL (WINAPI *)(LPSTR, LPSTR, LPRASPBDLGA))GPA(h, "RasPhonebookDlgA");
    RASPBDLGW pbw;
    memset(&pbw, 0, sizeof(pbw));
    pbw.dwSize = sizeof(pbw);
    pbw.dwError = 77;
    CHECK(!pPbW(NULL, NULL, &pbw) && pbw.dwError == 0, "RasPhonebookDlgW valid");
    RASPBDLGA pba;
    memset(&pba, 0, sizeof(pba));
    pba.dwSize = sizeof(pba);
    pba.dwError = 77;
    CHECK(!pPbA(NULL, NULL, &pba) && pba.dwError == 0, "RasPhonebookDlgA valid");

    /* Manual dial + RasSrv + RasWiz round-trips */
    DWORD (WINAPI *pEnMD)(HWND, BOOL, BOOL) = (DWORD (WINAPI *)(HWND, BOOL, BOOL))GPA(h, "RasUserEnableManualDial");
    DWORD (WINAPI *pGetMD)(HWND, BOOL, BOOL *) = (DWORD (WINAPI *)(HWND, BOOL, BOOL *))GPA(h, "RasUserGetManualDial");
    BOOL md = FALSE;
    CHECK(pEnMD(NULL, FALSE, TRUE) == 0 && pGetMD(NULL, FALSE, &md) == 0 && md == TRUE, "ManualDial TRUE round-trip");
    CHECK(pEnMD(NULL, FALSE, FALSE) == 0 && pGetMD(NULL, FALSE, &md) == 0 && md == FALSE, "ManualDial FALSE round-trip");

    DWORD (WINAPI *pProts)(void) = (DWORD (WINAPI *)(void))GPA(h, "GetRasDialOutProtocols");
    CHECK((pProts() & 1u) != 0, "GetRasDialOutProtocols includes IP");

    DWORD (WINAPI *pSug)(DWORD, void *, WCHAR *) = (DWORD (WINAPI *)(DWORD, void *, WCHAR *))GPA(h, "RasWizGetSuggestedEntryName");
    DWORD (WINAPI *pSet)(DWORD, void *, const WCHAR *) = (DWORD (WINAPI *)(DWORD, void *, const WCHAR *))GPA(h, "RasWizSetEntryName");
    DWORD (WINAPI *pGet)(void *, WCHAR *) = (DWORD (WINAPI *)(void *, WCHAR *))GPA(h, "RasWizGetUserInputConnectionName");
    WCHAR wname[260] = {0};
    CHECK(pSug(0x02, NULL, wname) == 0 && wcsstr(wname, L"VPN") != NULL, "RasWizGetSuggestedEntryName");
    CHECK(pSet(0, NULL, L"MyCorpVPN") == 0 && pGet(NULL, wname) == 0 && wcscmp(wname, L"MyCorpVPN") == 0, "RasWizSet/GetEntryName");
}

static void test_dsuiext(void)
{
    HMODULE h = LoadLibraryA("dsuiext.dll");
    CHECK(h != NULL, "LoadLibraryA(dsuiext.dll)");
    if (!h) return;

    int (WINAPI *pBrowseW)(PDSBROWSEINFOW) = (int (WINAPI *)(PDSBROWSEINFOW))GPA(h, "DsBrowseForContainerW");
    int (WINAPI *pBrowseA)(PDSBROWSEINFOA) = (int (WINAPI *)(PDSBROWSEINFOA))GPA(h, "DsBrowseForContainerA");
    HRESULT (WINAPI *pFriendly)(LPWSTR, LPWSTR, UINT) = (HRESULT (WINAPI *)(LPWSTR, LPWSTR, UINT))GPA(h, "DsGetFriendlyClassName");
    HICON (WINAPI *pIcon)(DWORD, LPWSTR, INT, INT) = (HICON (WINAPI *)(DWORD, LPWSTR, INT, INT))GPA(h, "DsGetIcon");
    CHECK(pBrowseW && pBrowseA && pFriendly && pIcon, "all 4 dsuiext exports resolved");

    CHECK(pBrowseW(NULL) == -1 && pBrowseA(NULL) == -1, "DsBrowseForContainer NULL -> -1");
    DSBROWSEINFOW biw;
    memset(&biw, 0, sizeof(biw));
    biw.cbStruct = 16;
    CHECK(pBrowseW(&biw) == -1, "DsBrowseForContainerW bad cbStruct -> -1");
    WCHAR pathbuf[128] = {0};
    biw.cbStruct = sizeof(biw);
    biw.pszCaption = L"Pick";
    biw.pszPath = pathbuf;
    biw.cchPath = 128;
    CHECK(pBrowseW(&biw) == IDCANCEL, "DsBrowseForContainerW valid -> IDCANCEL");

    DSBROWSEINFOA bia;
    memset(&bia, 0, sizeof(bia));
    bia.cbStruct = sizeof(bia);
    bia.pszCaption = "Pick";
    bia.pszPath = pathbuf;
    bia.cchPath = 128;
    CHECK(pBrowseA(&bia) == IDCANCEL, "DsBrowseForContainerA valid -> IDCANCEL");

    WCHAR fbuf[64] = {0};
    CHECK(pFriendly((LPWSTR)L"user", fbuf, 64) == S_OK && wcscmp(fbuf, L"User") == 0, "DsGetFriendlyClassName(user)");
    CHECK(pFriendly((LPWSTR)L"organizationalUnit", fbuf, 64) == S_OK &&
          wcscmp(fbuf, L"Organizational Unit") == 0, "DsGetFriendlyClassName(OU)");
    CHECK(pFriendly((LPWSTR)L"customThing", fbuf, 64) == S_OK &&
          wcscmp(fbuf, L"customThing") == 0, "DsGetFriendlyClassName(custom)");
    CHECK(pFriendly((LPWSTR)L"organizationalUnit", fbuf, 4) == (HRESULT)0x8007007Au, "DsGetFriendlyClassName small buf");
    CHECK(pFriendly(NULL, fbuf, 64) == E_INVALIDARG, "DsGetFriendlyClassName NULL");

    HICON ico = pIcon(DSGIF_ISNORMAL, (LPWSTR)L"user", 16, 16);
    CHECK(ico != NULL, "DsGetIcon(user) returns valid HICON");
    if (ico) CHECK(DestroyIcon(ico) != FALSE, "DestroyIcon(DsGetIcon)");
    CHECK(pIcon(0, NULL, 16, 16) == NULL, "DsGetIcon(NULL) -> NULL");
}

static void test_regapi(void)
{
    HMODULE h = LoadLibraryA("regapi.dll");
    CHECK(h != NULL, "LoadLibraryA(regapi.dll)");
    if (!h) return;

    DWORD (WINAPI *pAllowHelp)(DWORD *) = (DWORD (WINAPI *)(DWORD *))GPA(h, "RegIsMachinePolicyAllowHelp");
    BOOL (WINAPI *pDenyTS)(void) = (BOOL (WINAPI *)(void))GPA(h, "RegDenyTSConnectionsPolicy");
    CHECK(pAllowHelp != NULL && pDenyTS != NULL, "RegIsMachinePolicyAllowHelp & RegDenyTSConnectionsPolicy resolved");
    if (!pAllowHelp || !pDenyTS) return;

    /* Default (policy absent): returns 0 and preserves *pdwAllow; RegDenyTSConnectionsPolicy returns FALSE */
    DWORD allow = 99;
    CHECK(pAllowHelp(&allow) == 0 && allow == 99, "RegIsMachinePolicyAllowHelp default absent preserves 99");
    CHECK(pDenyTS() == FALSE, "RegDenyTSConnectionsPolicy default FALSE");

    /* Set HKLM policy values -> returns 1 and writes *pdwAllow (including unaligned pointer) */
    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                              L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services",
                              0, NULL, 0, KEY_SET_VALUE | KEY_QUERY_VALUE, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW Terminal Services policy key");
    if (rc == ERROR_SUCCESS && hk) {
        DWORD v = 1;
        CHECK(RegSetValueExW(hk, L"fAllowToGetHelp", 0, REG_DWORD, (const BYTE *)&v, sizeof(v)) == ERROR_SUCCESS,
              "set fAllowToGetHelp=1");
        BYTE unaligned[8];
        memset(unaligned, 0xCC, sizeof(unaligned));
        CHECK(pAllowHelp((DWORD *)(unaligned + 1)) == 1, "RegIsMachinePolicyAllowHelp unaligned ptr");
        DWORD uval = 0;
        memcpy(&uval, unaligned + 1, sizeof(uval));
        CHECK(uval == 1, "RegIsMachinePolicyAllowHelp unaligned value == 1");

        v = 0;
        CHECK(RegSetValueExW(hk, L"fAllowToGetHelp", 0, REG_DWORD, (const BYTE *)&v, sizeof(v)) == ERROR_SUCCESS,
              "set fAllowToGetHelp=0");
        allow = 99;
        CHECK(pAllowHelp(&allow) == 1 && allow == 0, "RegIsMachinePolicyAllowHelp policy=0");
        RegDeleteValueW(hk, L"fAllowToGetHelp");
        allow = 77;
        CHECK(pAllowHelp(&allow) == 0 && allow == 77, "RegIsMachinePolicyAllowHelp after delete preserves 77");

        /* Review #7: RegDenyTSConnectionsPolicy Group Policy round-trip + REG_DWORD type check */
        v = 1;
        CHECK(RegSetValueExW(hk, L"fDenyTSConnections", 0, REG_DWORD, (const BYTE *)&v, sizeof(v)) == ERROR_SUCCESS,
              "set fDenyTSConnections=1");
        CHECK(pDenyTS() == TRUE, "RegDenyTSConnectionsPolicy policy=1 -> TRUE");
        v = 0;
        CHECK(RegSetValueExW(hk, L"fDenyTSConnections", 0, REG_DWORD, (const BYTE *)&v, sizeof(v)) == ERROR_SUCCESS,
              "set fDenyTSConnections=0");
        CHECK(pDenyTS() == FALSE, "RegDenyTSConnectionsPolicy policy=0 -> FALSE");
        CHECK(RegSetValueExW(hk, L"fDenyTSConnections", 0, REG_SZ, (const BYTE *)L"1", 4) == ERROR_SUCCESS,
              "set fDenyTSConnections REG_SZ");
        CHECK(pDenyTS() == FALSE, "RegDenyTSConnectionsPolicy rejects non-DWORD REG_SZ");
        RegDeleteValueW(hk, L"fDenyTSConnections");
        RegCloseKey(hk);
    }
}

static void test_query_nddeapi_win11_parity(void)
{
    HMODULE hq = LoadLibraryA("query.dll");
    CHECK(hq != NULL, "LoadLibraryA(query.dll)");
    if (hq) {
        HRESULT (WINAPI *pCI)(LPCWSTR, LPCWSTR, void *) = (HRESULT (WINAPI *)(LPCWSTR, LPCWSTR, void *))GPA(hq, "CIState");
        CHECK(pCI && pCI(L"System", NULL, NULL) == E_NOTIMPL, "query!CIState Win11 E_NOTIMPL");
        CHECK(GetProcAddress(hq, "CIBuildQueryNode") == NULL, "query!CIBuildQueryNode Win11 absent");
    }
    HMODULE hn = LoadLibraryA("nddeapi.dll");
    CHECK(hn != NULL, "LoadLibraryA(nddeapi.dll)");
    if (hn) {
        BOOL (WINAPI *pValid)(LPCWSTR) = (BOOL (WINAPI *)(LPCWSTR))GPA(hn, "NDdeIsValidShareNameW");
        CHECK(pValid && pValid(L"Share$") == FALSE, "nddeapi!NDdeIsValidShareNameW Win11 FALSE");
        CHECK(GetProcAddress(hn, "NDdeSpecialCommandW") == NULL, "nddeapi!NDdeSpecialCommandW Win11 absent");
    }
}

int main(void)
{
    test_msdrm();
    test_rasdlg();
    test_dsuiext();
    test_regapi();
    test_query_nddeapi_win11_parity();
    printf("test_p2_p4_doc_stubs_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_P2_P4_DOC_STUBS_1440 OK\n");
    return g_fail ? 1 : 0;
}
