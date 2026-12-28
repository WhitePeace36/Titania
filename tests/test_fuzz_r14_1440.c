/*
 * Pass-2 Wave R14 Win11 10.0.26100 Parity Regression Test (#73, #74a/b/c, #75, #76, #77)
 *
 * Covers:
 *  - #73a (security_aclapi): SetEntriesInAclW merges matching SID + access mode + flags ACEs
 *  - #73b (advapi32_ext): GetAuditedPermissionsFromAclW/A rejects DACL ACEs with ERROR_INVALID_ACL (1336)
 *  - #74a (security_sd): SDDL binary self-relative SD canonical order (SACL->DACL->Owner->Group)
 *  - #74b (security_sd): SDDL trailing non-'(' chars after >=1 valid ACE accepted (Win11 26100)
 *  - #74c (security_sd): acl_ok / RtlValidRelativeSecurityDescriptor rejects compound/object ACEs on wrong ACL revision
 *  - #75  (cryptxml): CryptXmlDigestReference XML validation (WS_E_INVALID_FORMAT 0x803D0000) & unsigned CryptXmlEncode (S_OK)
 *  - #76  (crypt_message): CryptDecryptMessage rejects legacy CAPI AT_SIGNATURE keys, accepts AT_KEYEXCHANGE
 *  - #77  (msasn1): ASN1_WRN_NOEOD (1002), non-minimal high-tag form -> ASN1_ERR_BADTAG (-1011) + PeekTag=1,
 *                   ASN1BERDecEndOfContents leftover bytes -> ASN1_ERR_CORRUPT (-1003)
 */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static uint64_t fnv1a64(const void *p, size_t n) {
    const uint8_t *b = (const uint8_t *)p;
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)b[i];
        h *= 0x100000001B3ULL;
    }
    return h;
}

/* ---- #73: SetEntriesInAclW merge & GetAuditedPermissionsFromAclW/A ---- */
static void test_73_aclapi(void) {
    PSID wd = NULL, sy = NULL;
    CHECK(ConvertStringSidToSidW(L"S-1-1-0", &wd) && wd, "WD sid");
    CHECK(ConvertStringSidToSidW(L"S-1-5-18", &sy) && sy, "SY sid");
    if (!wd || !sy) { if (wd) LocalFree(wd); if (sy) LocalFree(sy); return; }

    /* 1. Merge GRANT_ACCESS for same SID + flags across calls */
    EXPLICIT_ACCESS_W ea;
    memset(&ea, 0, sizeof(ea));
    ea.grfAccessPermissions = 0x00000004u;
    ea.grfAccessMode = GRANT_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea.Trustee.ptstrName = (LPWSTR)sy;

    PACL a1 = NULL, a2 = NULL;
    CHECK(SetEntriesInAclW(1, &ea, NULL, &a1) == ERROR_SUCCESS && a1, "SetEntries grant 1");
    ea.grfAccessPermissions = 0x00000002u;
    CHECK(SetEntriesInAclW(1, &ea, a1, &a2) == ERROR_SUCCESS && a2, "SetEntries grant 2");
    if (a2) {
        ACL_SIZE_INFORMATION asi = {0};
        CHECK(GetAclInformation(a2, &asi, sizeof(asi), AclSizeInformation) && asi.AceCount == 1,
              "merged GRANT AceCount=%lu", (unsigned long)asi.AceCount);
        ULONG nExp = 0; PEXPLICIT_ACCESS_W pExp = NULL;
        CHECK(GetExplicitEntriesFromAclW(a2, &nExp, &pExp) == ERROR_SUCCESS && nExp == 1 &&
              pExp[0].grfAccessPermissions == 0x00000006u,
              "merged GRANT explicit n=%lu mask=0x%lx", (unsigned long)nExp,
              (unsigned long)(pExp && nExp ? pExp[0].grfAccessPermissions : 0));
        if (pExp) LocalFree(pExp);
    }

    /* Different inheritance flags must NOT merge */
    PACL a3 = NULL;
    ea.grfInheritance = OBJECT_INHERIT_ACE;
    ea.grfAccessPermissions = 0x00000001u;
    CHECK(SetEntriesInAclW(1, &ea, a2, &a3) == ERROR_SUCCESS && a3 && a3->AceCount == 2,
          "distinct flags keep 2 ACEs (got %u)", a3 ? a3->AceCount : 0);

    /* 2. Merge DENY_ACCESS for same SID + flags */
    EXPLICIT_ACCESS_W d1, d2;
    memset(&d1, 0, sizeof(d1));
    d1.grfAccessPermissions = 0x00000002u;
    d1.grfAccessMode = DENY_ACCESS;
    d1.grfInheritance = NO_INHERITANCE;
    d1.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    d1.Trustee.ptstrName = (LPWSTR)wd;
    d2 = d1;
    d2.grfAccessPermissions = 0x00000008u;

    PACL da1 = NULL, da2 = NULL, da_batch = NULL;
    CHECK(SetEntriesInAclW(1, &d1, NULL, &da1) == ERROR_SUCCESS && da1, "SetEntries deny 1");
    CHECK(SetEntriesInAclW(1, &d2, da1, &da2) == ERROR_SUCCESS && da2 && da2->AceCount == 1,
          "merged DENY AceCount=%u", da2 ? da2->AceCount : 0);
    if (da2) {
        ACCESS_DENIED_ACE *ace = NULL;
        CHECK(GetAce(da2, 0, (void **)&ace) && ace->Mask == 0x0000000Au,
              "merged DENY mask=0x%lx", (unsigned long)(ace ? ace->Mask : 0));
    }
    EXPLICIT_ACCESS_W pair[2] = { d1, d2 };
    CHECK(SetEntriesInAclW(2, pair, NULL, &da_batch) == ERROR_SUCCESS && da_batch && da_batch->AceCount == 1,
          "same-call DENY merge AceCount=%u", da_batch ? da_batch->AceCount : 0);

    /* 3. GetAuditedPermissionsFromAclW/A on DACL returns ERROR_INVALID_ACL (1336) */
    ACCESS_MASK succ = 0x1111u, fail_m = 0x2222u;
    DWORD r = GetAuditedPermissionsFromAclW(a1, &ea.Trustee, &succ, &fail_m);
    CHECK(r == ERROR_INVALID_ACL && succ == 0 && fail_m == 0,
          "GetAuditedPermissionsFromAclW on GRANT DACL r=%lu s=%lx f=%lx",
          (unsigned long)r, (unsigned long)succ, (unsigned long)fail_m);

    r = GetAuditedPermissionsFromAclW(da1, &d1.Trustee, &succ, &fail_m);
    CHECK(r == ERROR_INVALID_ACL, "GetAuditedPermissionsFromAclW on DENY DACL r=%lu", (unsigned long)r);

    TRUSTEE_A ta;
    memset(&ta, 0, sizeof(ta));
    ta.TrusteeForm = TRUSTEE_IS_SID;
    ta.ptstrName = (LPSTR)wd;
    r = GetAuditedPermissionsFromAclA(da1, &ta, &succ, &fail_m);
    CHECK(r == ERROR_INVALID_ACL, "GetAuditedPermissionsFromAclA on DENY DACL r=%lu", (unsigned long)r);

    /* Inherit-only DACL ACE is still a DACL -> ERROR_INVALID_ACL */
    BYTE ioAclBuf[64];
    PACL ioAcl = (PACL)ioAclBuf;
    InitializeAcl(ioAcl, sizeof(ioAclBuf), ACL_REVISION);
    AddAccessAllowedAceEx(ioAcl, ACL_REVISION, INHERIT_ONLY_ACE | OBJECT_INHERIT_ACE, GENERIC_READ, wd);
    r = GetAuditedPermissionsFromAclW(ioAcl, &d1.Trustee, &succ, &fail_m);
    CHECK(r == ERROR_INVALID_ACL, "GetAuditedPermissionsFromAclW on inherit-only DACL r=%lu", (unsigned long)r);

    /* Valid SACL still returns ERROR_SUCCESS with expected audited masks */
    BYTE saclBuf[128];
    PACL sacl = (PACL)saclBuf;
    InitializeAcl(sacl, sizeof(saclBuf), ACL_REVISION);
    AddAuditAccessAce(sacl, ACL_REVISION, FILE_READ_DATA, wd, TRUE, FALSE);
    AddAuditAccessAce(sacl, ACL_REVISION, FILE_WRITE_DATA, wd, FALSE, TRUE);
    succ = 0; fail_m = 0;
    r = GetAuditedPermissionsFromAclW(sacl, &d1.Trustee, &succ, &fail_m);
    CHECK(r == ERROR_SUCCESS && (succ & FILE_READ_DATA) && (fail_m & FILE_WRITE_DATA),
          "GetAuditedPermissionsFromAclW on valid SACL r=%lu s=%lx f=%lx",
          (unsigned long)r, (unsigned long)succ, (unsigned long)fail_m);

    /* NULL ACL returns ERROR_SUCCESS */
    succ = 0xFF; fail_m = 0xFF;
    r = GetAuditedPermissionsFromAclW(NULL, &d1.Trustee, &succ, &fail_m);
    CHECK(r == ERROR_SUCCESS && succ == 0 && fail_m == 0, "GetAuditedPermissionsFromAclW NULL ACL");

    if (da_batch) LocalFree(da_batch);
    if (da2) LocalFree(da2);
    if (da1) LocalFree(da1);
    if (a3) LocalFree(a3);
    if (a2) LocalFree(a2);
    if (a1) LocalFree(a1);
    LocalFree(sy);
    LocalFree(wd);
}

/* ---- #74a/b/c: SDDL canonical layout, trailing chars after ACE, & compound/object ACL validation ---- */
typedef BOOLEAN (NTAPI *fn_RtlValidRelSd)(PSECURITY_DESCRIPTOR, ULONG, SECURITY_INFORMATION);

static void test_74_sddl_and_acl_valid(void) {
    /* 74a: Exact Win11 26100 canonical self-relative SD bytes & FNV-1a hash */
    PSECURITY_DESCRIPTOR pSd = NULL;
    ULONG sdLen = 0;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
              L"O:SYG:SYD:(D;;0x00000002;;;WD)(A;;0x00000001;;;WD)", SDDL_REVISION_1, &pSd, &sdLen) && pSd,
          "SDDL to SD");
    if (pSd) {
        DWORD gl = GetSecurityDescriptorLength(pSd);
        uint64_t h = fnv1a64(pSd, gl);
        const SECURITY_DESCRIPTOR_RELATIVE *rel = (const SECURITY_DESCRIPTOR_RELATIVE *)pSd;
        CHECK(gl == 92 && sdLen == 92 && h == 0x462c9f7986427ca2ULL,
              "SDDL canonical bytes l=%lu h=%016llx (want 92, 462c9f7986427ca2)",
              (unsigned long)gl, (unsigned long long)h);
        CHECK(rel->Sacl == 0 && rel->Dacl == 20 && rel->Owner == 68 && rel->Group == 80,
              "SDDL offsets D=%lu O=%lu G=%lu S=%lu",
              (unsigned long)rel->Dacl, (unsigned long)rel->Owner,
              (unsigned long)rel->Group, (unsigned long)rel->Sacl);

        /* Must roundtrip byte-for-byte through MakeAbsoluteSD -> MakeSelfRelativeSD */
        BYTE absBuf[256], daclBuf[256], saclBuf[64], ownBuf[64], grpBuf[64], relBuf[256];
        DWORD absSz = sizeof(absBuf), daclSz = sizeof(daclBuf), saclSz = sizeof(saclBuf),
              ownSz = sizeof(ownBuf), grpSz = sizeof(grpBuf), relSz = sizeof(relBuf);
        CHECK(MakeAbsoluteSD(pSd, absBuf, &absSz, (PACL)daclBuf, &daclSz,
                             (PACL)saclBuf, &saclSz, (PSID)ownBuf, &ownSz, (PSID)grpBuf, &grpSz),
              "MakeAbsoluteSD");
        CHECK(MakeSelfRelativeSD(absBuf, relBuf, &relSz) && GetSecurityDescriptorLength(relBuf) == gl &&
              memcmp(relBuf, pSd, gl) == 0,
              "MakeSelfRelativeSD byte-identical to SDDL");
        LocalFree(pSd);
    }

    /* Full S-D-O-G ordering */
    pSd = NULL; sdLen = 0;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
              L"O:SYG:SYD:(A;;GR;;;WD)S:(AU;SA;GR;;;WD)", SDDL_REVISION_1, &pSd, &sdLen) && pSd,
          "SDDL full SDOG");
    if (pSd) {
        const SECURITY_DESCRIPTOR_RELATIVE *rel = (const SECURITY_DESCRIPTOR_RELATIVE *)pSd;
        CHECK(rel->Sacl == 20 && rel->Sacl < rel->Dacl && rel->Dacl < rel->Owner && rel->Owner < rel->Group,
              "SDDL S<D<O<G (%lu<%lu<%lu<%lu)",
              (unsigned long)rel->Sacl, (unsigned long)rel->Dacl,
              (unsigned long)rel->Owner, (unsigned long)rel->Group);
        LocalFree(pSd);
    }

    /* 74b: Trailing non-'(' chars after parsed ACEs accepted (Win11 mut_sddl s=16) */
    static const WCHAR kMut16[] = L"O:SYG:SYD:(A;;GRGW;;;WD)}\x10=)|wJ4\"\x03KIjV\x0fq\x02\x08";
    pSd = NULL; sdLen = 0;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(kMut16, SDDL_REVISION_1, &pSd, &sdLen) && pSd,
          "mut_sddl s=16 accepted");
    if (pSd) {
        BOOL pres = FALSE, def = FALSE; PACL dacl = NULL;
        CHECK(GetSecurityDescriptorDacl(pSd, &pres, &dacl, &def) && pres && dacl && dacl->AceCount == 1,
              "mut_sddl s=16 has 1 ACE");
        LocalFree(pSd);
    }

    /* Invalid SDDL rejections preserved */
    pSd = NULL;
    CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:Q(A;;GA;;;WD)", SDDL_REVISION_1, &pSd, NULL) &&
          GetLastError() == ERROR_INVALID_ACL, "reject bad ACL flag before '('");
    CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:NO_ACCESS_CONTROL(A;;GA;;;WD)", SDDL_REVISION_1, &pSd, NULL) &&
          GetLastError() == ERROR_INVALID_ACL, "reject NO_ACCESS_CONTROL + ACE");
    CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:SYG:SY\x7f>(A;;GRGW;;;WD)", SDDL_REVISION_1, &pSd, NULL),
          "reject mut_sddl s=3");

    /* 74c: Compound ACE (type=4) in rev-2 ACL rejected (mut_rel_sd s=13), valid rev-3 accepted */
    fn_RtlValidRelSd pValidRel = (fn_RtlValidRelSd)(void *)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "RtlValidRelativeSecurityDescriptor");
    CHECK(pValidRel != NULL, "RtlValidRelativeSecurityDescriptor");

    pSd = NULL; sdLen = 0;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
              L"O:SYG:SYD:(A;;GRGW;;;WD)", SDDL_REVISION_1, &pSd, &sdLen) && pSd && sdLen == 72,
          "seed SD for 74c");
    if (pSd) {
        BYTE buf[72];
        memcpy(buf, pSd, 72);
        /* Flip ace0.AceType 0 -> 4 (ACCESS_ALLOWED_COMPOUND_ACE_TYPE) in rev-2 ACL */
        buf[28] = 4;
        CHECK(!IsValidAcl((PACL)(buf + 20)), "rev-2 compound ACE IsValidAcl == FALSE");
        if (pValidRel) {
            CHECK(!pValidRel(buf, 72, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION),
                  "rev-2 compound ACE RtlValidRelativeSecurityDescriptor == FALSE");
        }
        /* Flip ace0.AceType 0 -> 5 (ACCESS_ALLOWED_OBJECT_ACE_TYPE) in rev-2 ACL */
        buf[28] = 5;
        CHECK(!IsValidAcl((PACL)(buf + 20)), "rev-2 object ACE IsValidAcl == FALSE");
        LocalFree(pSd);
    }

    /* Rev-3 ACL with truncated vs valid compound ACE (2 SIDs) */
    PSID wd = NULL, sy = NULL;
    ConvertStringSidToSidW(L"S-1-1-0", &wd);
    ConvertStringSidToSidW(L"S-1-5-18", &sy);
    if (wd && sy) {
        BYTE badComp[64];
        memset(badComp, 0, sizeof(badComp));
        badComp[0] = 3; /* ACL_REVISION3 */
        *(WORD *)(badComp + 2) = 28; /* 8 + 20 */
        *(WORD *)(badComp + 4) = 1;
        badComp[8] = 4; /* compound */
        *(WORD *)(badComp + 10) = 20; /* too small for 2 SIDs */
        memcpy(badComp + 16, wd, 12);
        CHECK(!IsValidAcl((PACL)badComp), "rev-3 truncated compound ACE rejected");

        BYTE okComp[64];
        memset(okComp, 0, sizeof(okComp));
        okComp[0] = 3; /* ACL_REVISION3 */
        *(WORD *)(okComp + 2) = 8 + 36; /* header(8) + compound(12 + 12 + 12) */
        *(WORD *)(okComp + 4) = 1;
        okComp[8] = 4; /* compound */
        *(WORD *)(okComp + 10) = 36;
        *(DWORD *)(okComp + 12) = GENERIC_READ;
        *(WORD *)(okComp + 16) = 1; /* COMPOUND_ACE_IMPERSONATION */
        memcpy(okComp + 20, sy, 12);
        memcpy(okComp + 32, wd, 12);
        CHECK(IsValidAcl((PACL)okComp), "rev-3 valid compound ACE accepted");
    }
    if (wd) LocalFree(wd);
    if (sy) LocalFree(sy);
}

/* ---- #75: CryptXmlDigestReference XML validation & unsigned CryptXmlEncode ---- */
typedef struct { DWORD dwCharset; ULONG cbData; BYTE *pbData; } R14_CXML_BLOB;
typedef struct { ULONG cbSize; const WCHAR *wszAlgorithm; R14_CXML_BLOB Encoded; } R14_CXML_ALG;
typedef HRESULT (WINAPI *R14_CXML_READ)(void *, BYTE *, ULONG, ULONG *);
typedef HRESULT (WINAPI *R14_CXML_CLOSE)(void *);
typedef HRESULT (WINAPI *R14_CXML_WRITE)(void *, const BYTE *, ULONG);
typedef struct { void *pvCallbackState; ULONG cbBufferSize; R14_CXML_READ pfnRead; R14_CXML_CLOSE pfnClose; } R14_CXML_DP;

typedef HRESULT (WINAPI *fn_cxml_open_enc)(const void *, DWORD, const WCHAR *, const void *, ULONG, const void *, void **);
typedef HRESULT (WINAPI *fn_cxml_create_ref)(void *, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, const R14_CXML_ALG *, ULONG, const R14_CXML_ALG *, void **);
typedef HRESULT (WINAPI *fn_cxml_digest_ref)(void *, DWORD, const R14_CXML_DP *);
typedef HRESULT (WINAPI *fn_cxml_set_hmac)(void *, const BYTE *, ULONG);
typedef HRESULT (WINAPI *fn_cxml_encode)(void *, DWORD, const void *, ULONG, void *, R14_CXML_WRITE);
typedef HRESULT (WINAPI *fn_cxml_close)(void *);

typedef struct { const BYTE *data; ULONG len; ULONG pos; } R14ReadSt;
static HRESULT WINAPI r14_xml_read(void *st, BYTE *buf, ULONG cb, ULONG *pcbRead) {
    R14ReadSt *s = (R14ReadSt *)st;
    ULONG rem = (s->pos < s->len) ? (s->len - s->pos) : 0;
    ULONG take = (cb < rem) ? cb : rem;
    if (take) { memcpy(buf, s->data + s->pos, take); s->pos += take; }
    *pcbRead = take;
    return S_OK;
}

typedef struct { char buf[2048]; ULONG len; } R14WriteSt;
static HRESULT WINAPI r14_xml_write(void *st, const BYTE *pb, ULONG cb) {
    R14WriteSt *w = (R14WriteSt *)st;
    ULONG room = (w->len + 1 < sizeof(w->buf)) ? (ULONG)(sizeof(w->buf) - 1 - w->len) : 0;
    ULONG take = (cb < room) ? cb : room;
    if (take) { memcpy(w->buf + w->len, pb, take); w->len += take; w->buf[w->len] = '\0'; }
    return S_OK;
}

static void test_75_cryptxml(void) {
    HMODULE hm = LoadLibraryW(L"cryptxml.dll");
    CHECK(hm != NULL, "LoadLibrary(cryptxml.dll)");
    if (!hm) return;
    fn_cxml_open_enc   pOpenEnc = (fn_cxml_open_enc)(void *)GetProcAddress(hm, "CryptXmlOpenToEncode");
    fn_cxml_create_ref pCrRef   = (fn_cxml_create_ref)(void *)GetProcAddress(hm, "CryptXmlCreateReference");
    fn_cxml_digest_ref pDigRef  = (fn_cxml_digest_ref)(void *)GetProcAddress(hm, "CryptXmlDigestReference");
    fn_cxml_set_hmac   pSetHmac = (fn_cxml_set_hmac)(void *)GetProcAddress(hm, "CryptXmlSetHMACSecret");
    fn_cxml_encode     pEncode  = (fn_cxml_encode)(void *)GetProcAddress(hm, "CryptXmlEncode");
    fn_cxml_close      pClose   = (fn_cxml_close)(void *)GetProcAddress(hm, "CryptXmlClose");
    CHECK(pOpenEnc && pCrRef && pDigRef && pSetHmac && pEncode && pClose, "cryptxml exports");
    if (!pOpenEnc || !pCrRef || !pDigRef || !pSetHmac || !pEncode || !pClose) { FreeLibrary(hm); return; }

    void *hEnc = NULL, *hRefFrag = NULL, *hRefExt = NULL;
    CHECK(pOpenEnc(NULL, 0, L"sig1", NULL, 0, NULL, &hEnc) == S_OK && hEnc, "OpenToEncode");
    R14_CXML_ALG dalg;
    memset(&dalg, 0, sizeof(dalg));
    dalg.cbSize = sizeof(dalg);
    dalg.wszAlgorithm = L"http://www.w3.org/2001/04/xmlenc#sha256";

    CHECK(pCrRef(hEnc, 0, L"r1", L"#d1", NULL, &dalg, 0, NULL, &hRefFrag) == S_OK && hRefFrag, "CreateRef #d1");
    CHECK(pCrRef(hEnc, 0, L"r2", L"urn:r14:ext", NULL, &dalg, 0, NULL, &hRefExt) == S_OK && hRefExt, "CreateRef ext");

    /* Non-XML payload on same-document #d1 ref with dwFlags=0 -> WS_E_INVALID_FORMAT (0x803D0000) */
    static const BYTE kRaw[] = "p8r4_xml_ref_body";
    R14ReadSt rs1 = { kRaw, (ULONG)(sizeof(kRaw) - 1), 0 };
    R14_CXML_DP dp1 = { &rs1, 64, r14_xml_read, NULL };
    HRESULT hr = pDigRef(hRefFrag, 0, &dp1);
    CHECK(hr == (HRESULT)0x803D0000u, "DigestRef #d1 non-XML hr=0x%08lx (want 0x803d0000)", (unsigned long)hr);

    /* Same payload with CRYPT_XML_DIGEST_REFERENCE_DATA_TRANSFORMED (1) -> S_OK */
    R14ReadSt rs2 = { kRaw, (ULONG)(sizeof(kRaw) - 1), 0 };
    R14_CXML_DP dp2 = { &rs2, 64, r14_xml_read, NULL };
    CHECK(pDigRef(hRefFrag, 1, &dp2) == S_OK, "DigestRef #d1 DATA_TRANSFORMED");

    /* Valid XML on same-document #d1 ref with dwFlags=0 -> S_OK */
    static const BYTE kXml[] = "<Data Id=\"d1\">hello</Data>";
    R14ReadSt rs3 = { kXml, (ULONG)(sizeof(kXml) - 1), 0 };
    R14_CXML_DP dp3 = { &rs3, 64, r14_xml_read, NULL };
    CHECK(pDigRef(hRefFrag, 0, &dp3) == S_OK, "DigestRef #d1 valid XML");

    /* External URI with raw bytes & dwFlags=0 -> S_OK */
    R14ReadSt rs4 = { kRaw, (ULONG)(sizeof(kRaw) - 1), 0 };
    R14_CXML_DP dp4 = { &rs4, 64, r14_xml_read, NULL };
    CHECK(pDigRef(hRefExt, 0, &dp4) == S_OK, "DigestRef external raw");

    /* CryptXmlEncode on unsigned OpenToEncode handle -> S_OK with XML output */
    BYTE hkey[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    CHECK(pSetHmac(hEnc, hkey, sizeof(hkey)) == S_OK, "SetHMACSecret");
    R14WriteSt ws;
    memset(&ws, 0, sizeof(ws));
    hr = pEncode(hEnc, 1 /* UTF8 */, NULL, 0, &ws, r14_xml_write);
    CHECK(hr == S_OK && ws.len > 0 && strstr(ws.buf, "<Signature") != NULL && strstr(ws.buf, "</Signature>") != NULL,
          "CryptXmlEncode unsigned hr=0x%08lx len=%lu", (unsigned long)hr, (unsigned long)ws.len);

    CHECK(pClose(hEnc) == S_OK, "CryptXmlClose");
    FreeLibrary(hm);
}

/* ---- #76: CryptEncryptMessage / CryptDecryptMessage AT_SIGNATURE vs AT_KEYEXCHANGE ---- */
static void cleanup_cert_key(PCCERT_CONTEXT cert) {
    if (!cert) return;
    DWORD cb = 0;
    if (CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &cb) && cb >= sizeof(CRYPT_KEY_PROV_INFO)) {
        CRYPT_KEY_PROV_INFO *kpi = (CRYPT_KEY_PROV_INFO *)calloc(1, cb);
        if (kpi) {
            if (CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, kpi, &cb) && kpi->pwszContainerName) {
                HCRYPTPROV hp = 0;
                CryptAcquireContextW(&hp, kpi->pwszContainerName, kpi->pwszProvName, kpi->dwProvType,
                                     CRYPT_DELETEKEYSET | CRYPT_SILENT);
            }
            free(kpi);
        }
    }
    CertFreeCertificateContext(cert);
}

static void test_76_crypt_message(void) {
    static const BYTE kPlain[] = "WaveR14SecretPayload";
    DWORD plainLen = (DWORD)(sizeof(kPlain) - 1);
    BYTE subjDer[128]; DWORD subjLen = sizeof(subjDer);
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=WaveR14Sig", CERT_X500_NAME_STR, NULL, subjDer, &subjLen, NULL),
          "CertStrToNameW");
    CERT_NAME_BLOB subj = { subjLen, subjDer };

    /* 1. Default CertCreateSelfSignCertificate uses AT_SIGNATURE -> CryptDecryptMessage must fail */
    PCCERT_CONTEXT sigCert = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(sigCert != NULL, "CertCreateSelfSignCertificate AT_SIGNATURE");
    if (sigCert) {
        HCERTSTORE hStore = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CHECK(hStore && CertAddCertificateContextToStore(hStore, sigCert, CERT_STORE_ADD_ALWAYS, NULL), "add sigCert");
        CRYPT_ENCRYPT_MESSAGE_PARA ep; memset(&ep, 0, sizeof(ep));
        ep.cbSize = sizeof(ep);
        ep.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
        ep.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES128_CBC;
        DWORD eblen = 0;
        CHECK(CryptEncryptMessage(&ep, 1, &sigCert, kPlain, plainLen, NULL, &eblen) && eblen > 0, "Encrypt size sigCert");
        BYTE *eblob = (BYTE *)malloc(eblen);
        CHECK(eblob && CryptEncryptMessage(&ep, 1, &sigCert, kPlain, plainLen, eblob, &eblen), "Encrypt sigCert");
        CRYPT_DECRYPT_MESSAGE_PARA dp; memset(&dp, 0, sizeof(dp));
        dp.cbSize = sizeof(dp);
        dp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
        dp.cCertStore = 1; dp.rghCertStore = &hStore;
        BYTE dout[64]; DWORD doutLen = sizeof(dout);
        BOOL decOk = CryptDecryptMessage(&dp, eblob, eblen, dout, &doutLen, NULL);
        CHECK(!decOk, "CryptDecryptMessage must reject AT_SIGNATURE cert");
        free(eblob);
        CertCloseStore(hStore, 0);
        cleanup_cert_key(sigCert);
    }

    /* 2. AT_KEYEXCHANGE cert -> CryptEncryptMessage + CryptDecryptMessage round-trips cleanly */
    WCHAR contName[96];
    _snwprintf(contName, 96, L"titania_r14_kx_%lu", (unsigned long)GetCurrentProcessId());
    HCRYPTPROV hProv = 0; HCRYPTKEY hKey = 0;
    CryptAcquireContextW(&hProv, contName, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET | CRYPT_SILENT);
    BOOL ok = CryptAcquireContextW(&hProv, contName, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET | CRYPT_SILENT);
    CHECK(ok && CryptGenKey(hProv, AT_KEYEXCHANGE, (1024u << 16) | CRYPT_EXPORTABLE, &hKey), "GenKey AT_KEYEXCHANGE");
    if (hKey) CryptDestroyKey(hKey);
    if (hProv) CryptReleaseContext(hProv, 0);

    CRYPT_KEY_PROV_INFO kpi; memset(&kpi, 0, sizeof(kpi));
    kpi.pwszContainerName = contName;
    kpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_KEYEXCHANGE;
    PCCERT_CONTEXT kxCert = CertCreateSelfSignCertificate(0, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
    CHECK(kxCert != NULL, "CertCreateSelfSignCertificate AT_KEYEXCHANGE");
    if (kxCert) {
        HCERTSTORE hStore = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CHECK(hStore && CertAddCertificateContextToStore(hStore, kxCert, CERT_STORE_ADD_ALWAYS, NULL), "add kxCert");
        CRYPT_ENCRYPT_MESSAGE_PARA ep; memset(&ep, 0, sizeof(ep));
        ep.cbSize = sizeof(ep);
        ep.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
        ep.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES128_CBC;
        DWORD eblen = 0;
        CHECK(CryptEncryptMessage(&ep, 1, &kxCert, kPlain, plainLen, NULL, &eblen) && eblen > 0, "Encrypt size kxCert");
        BYTE *eblob = (BYTE *)malloc(eblen);
        CHECK(eblob && CryptEncryptMessage(&ep, 1, &kxCert, kPlain, plainLen, eblob, &eblen), "Encrypt kxCert");
        CRYPT_DECRYPT_MESSAGE_PARA dp; memset(&dp, 0, sizeof(dp));
        dp.cbSize = sizeof(dp);
        dp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
        dp.cCertStore = 1; dp.rghCertStore = &hStore;
        BYTE dout[64]; DWORD doutLen = sizeof(dout);
        BOOL decOk = CryptDecryptMessage(&dp, eblob, eblen, dout, &doutLen, NULL);
        CHECK(decOk && doutLen == plainLen && memcmp(dout, kPlain, plainLen) == 0,
              "CryptDecryptMessage succeeds on AT_KEYEXCHANGE cert (ok=%d len=%lu)", decOk, (unsigned long)doutLen);
        free(eblob);
        CertCloseStore(hStore, 0);
        cleanup_cert_key(kxCert);
    } else {
        CryptAcquireContextW(&hProv, contName, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET | CRYPT_SILENT);
    }
}

/* ---- #77: msasn1 BER decode codes (1002, -1011 + pk=1, -1003) ---- */
typedef uint8_t  ASN1octet_t;
typedef uint32_t ASN1uint32_t;
typedef int32_t  ASN1int32_t;
typedef int32_t  ASN1error_e;
typedef struct { ASN1uint32_t length; ASN1octet_t *value; } ASN1octetstring_t;
typedef void *ASN1module_t;
typedef struct ASN1decoding_s {
    ASN1uint32_t magic, version;
    ASN1module_t module;
    ASN1octet_t *buf;
    ASN1uint32_t size, len;
    ASN1error_e  err;
    ASN1uint32_t bit;
    ASN1octet_t *pos;
    ASN1uint32_t eRule, dwFlags;
} *ASN1decoding_t;
typedef ASN1int32_t (WINAPI *ASN1GenericFun_t)(void);
typedef void (WINAPI *ASN1FreeFun_t)(void *);

typedef ASN1module_t (WINAPI *fn_CreateMod)(ASN1uint32_t, ASN1uint32_t, ASN1uint32_t, ASN1uint32_t, const ASN1GenericFun_t *, const ASN1GenericFun_t *, const ASN1FreeFun_t *, const ASN1uint32_t *, ASN1uint32_t);
typedef void (WINAPI *fn_CloseMod)(ASN1module_t);
typedef ASN1error_e (WINAPI *fn_CreateDec)(ASN1module_t, ASN1decoding_t *, ASN1octet_t *, ASN1uint32_t, ASN1decoding_t);
typedef void (WINAPI *fn_CloseDec)(ASN1decoding_t);
typedef ASN1error_e (WINAPI *fn_Decode)(ASN1decoding_t, void **, ASN1uint32_t, ASN1uint32_t, ASN1octet_t *, ASN1uint32_t);
typedef void (WINAPI *fn_FreeDec)(ASN1decoding_t, void *, ASN1uint32_t);
typedef int (WINAPI *fn_PeekTag)(ASN1decoding_t, ASN1uint32_t *);
typedef int (WINAPI *fn_DecExpTag)(ASN1decoding_t, ASN1uint32_t, ASN1decoding_t *, ASN1octet_t **);
typedef int (WINAPI *fn_DecS32)(ASN1decoding_t, ASN1uint32_t, ASN1int32_t *);
typedef int (WINAPI *fn_DecOct)(ASN1decoding_t, ASN1uint32_t, ASN1octetstring_t *);
typedef int (WINAPI *fn_DecEoc)(ASN1decoding_t, ASN1decoding_t, ASN1octet_t *);
typedef void (WINAPI *fn_OctFree)(ASN1octetstring_t *);

static fn_DecExpTag g_dec_exp;
static fn_DecS32    g_dec_s32;
static fn_DecOct    g_dec_oct;
static fn_DecEoc    g_dec_eoc;
static fn_OctFree   g_oct_free;

typedef struct { ASN1int32_t num; ASN1octetstring_t bytes; } R14Pdu;
static ASN1int32_t WINAPI r14_dec_pdu(ASN1decoding_t dec, ASN1uint32_t tag, void *data) {
    R14Pdu *p = (R14Pdu *)data;
    ASN1decoding_t dd = NULL; ASN1octet_t *di = NULL;
    if (!g_dec_exp(dec, tag ? tag : 0x10u, &dd, &di)) return 0;
    if (!g_dec_s32(dd, 0x02u, &p->num)) return 0;
    if (!g_dec_oct(dd, 0x04u, &p->bytes)) return 0;
    return g_dec_eoc(dec, dd, di);
}
static void WINAPI r14_free_pdu(void *data) {
    R14Pdu *p = (R14Pdu *)data;
    if (g_oct_free) g_oct_free(&p->bytes);
}

static void test_77_msasn1(void) {
    HMODULE hm = LoadLibraryW(L"msasn1.dll");
    CHECK(hm != NULL, "LoadLibrary(msasn1.dll)");
    if (!hm) return;
    fn_CreateMod pCreateMod = (fn_CreateMod)(void *)GetProcAddress(hm, "ASN1_CreateModule");
    fn_CloseMod  pCloseMod  = (fn_CloseMod)(void *)GetProcAddress(hm, "ASN1_CloseModule");
    fn_CreateDec pCreateDec = (fn_CreateDec)(void *)GetProcAddress(hm, "ASN1_CreateDecoder");
    fn_CloseDec  pCloseDec  = (fn_CloseDec)(void *)GetProcAddress(hm, "ASN1_CloseDecoder");
    fn_Decode    pDecode    = (fn_Decode)(void *)GetProcAddress(hm, "ASN1_Decode");
    fn_FreeDec   pFreeDec   = (fn_FreeDec)(void *)GetProcAddress(hm, "ASN1_FreeDecoded");
    fn_PeekTag   pPeekTag   = (fn_PeekTag)(void *)GetProcAddress(hm, "ASN1BERDecPeekTag");
    g_dec_exp               = (fn_DecExpTag)(void *)GetProcAddress(hm, "ASN1BERDecExplicitTag");
    g_dec_s32               = (fn_DecS32)(void *)GetProcAddress(hm, "ASN1BERDecS32Val");
    g_dec_oct               = (fn_DecOct)(void *)GetProcAddress(hm, "ASN1BERDecOctetString");
    g_dec_eoc               = (fn_DecEoc)(void *)GetProcAddress(hm, "ASN1BERDecEndOfContents");
    g_oct_free              = (fn_OctFree)(void *)GetProcAddress(hm, "ASN1octetstring_free");
    CHECK(pCreateMod && pCloseMod && pCreateDec && pCloseDec && pDecode && pFreeDec && pPeekTag &&
          g_dec_exp && g_dec_s32 && g_dec_oct && g_dec_eoc && g_oct_free, "msasn1 exports");
    if (!pCreateMod || !pCloseMod || !pCreateDec || !pCloseDec || !pDecode || !pFreeDec || !pPeekTag) {
        FreeLibrary(hm); return;
    }

    static const ASN1GenericFun_t enc_t[1] = { NULL };
    static const ASN1GenericFun_t dec_t[1] = { (ASN1GenericFun_t)(void *)r14_dec_pdu };
    static const ASN1FreeFun_t    fr_t[1]  = { r14_free_pdu };
    static const ASN1uint32_t     sz_t[1]  = { (ASN1uint32_t)sizeof(R14Pdu) };
    ASN1module_t mod = pCreateMod(0x00010000u, 0x0400u /* ASN1_BER_RULE_DER */, 0, 1, enc_t, dec_t, fr_t, sz_t, 0x52313400u);
    CHECK(mod != NULL, "ASN1_CreateModule");
    if (!mod) { FreeLibrary(hm); return; }

    /* 1. Exact valid PDU -> 0 (ASN1_SUCCESS) */
    ASN1octet_t ok_buf[] = { 0x30, 0x09, 0x02, 0x01, 0x2A, 0x04, 0x04, 1, 2, 3, 4 };
    ASN1decoding_t dec = NULL; void *out = NULL;
    CHECK(pCreateDec(mod, &dec, ok_buf, sizeof(ok_buf), NULL) == 0 && dec, "CreateDec ok");
    ASN1error_e er = pDecode(dec, &out, 0, 0x08u /* ASN1DECODE_SETBUFFER */, ok_buf, sizeof(ok_buf));
    CHECK(er == 0 && out && ((R14Pdu *)out)->num == 42 && dec->len == 11, "exact PDU er=%ld", (long)er);
    if (out) pFreeDec(dec, out, 0);
    pCloseDec(dec);

    /* 2. Valid PDU + trailing bytes (s=2) -> 1002 (ASN1_WRN_NOEOD) */
    ASN1octet_t trail_buf[] = { 0x30, 0x09, 0x02, 0x01, 0x2A, 0x04, 0x04, 1, 2, 3, 4, 0xAA, 0xBB };
    dec = NULL; out = NULL;
    CHECK(pCreateDec(mod, &dec, trail_buf, sizeof(trail_buf), NULL) == 0 && dec, "CreateDec trail");
    er = pDecode(dec, &out, 0, 0x08u, trail_buf, sizeof(trail_buf));
    CHECK(er == 1002 && out && ((R14Pdu *)out)->num == 42 && dec->len == 11,
          "trailing bytes er=%ld (want 1002)", (long)er);
    if (out) pFreeDec(dec, out, 0);
    pCloseDec(dec);

    /* 3. Non-minimal high-tag-number form inside SEQ (s=4: ff 04) -> -1011 (ASN1_ERR_BADTAG) */
    ASN1octet_t s4_buf[] = { 0x30, 0x09, 0x02, 0x01, 0xFE, 0xFF, 0x04, 0x01, 0x02, 0x03, 0x04 };
    dec = NULL; out = NULL;
    CHECK(pCreateDec(mod, &dec, s4_buf, sizeof(s4_buf), NULL) == 0 && dec, "CreateDec s4");
    er = pDecode(dec, &out, 0, 0x08u, s4_buf, sizeof(s4_buf));
    CHECK(er == -1011 && !out, "s4 non-minimal high-tag er=%ld (want -1011)", (long)er);
    pCloseDec(dec);

    /* 4. Non-minimal high-tag-number form at top level (s=14: 7f 09 02) -> PeekTag=1, Decode=-1011 */
    ASN1octet_t s14_buf[] = { 0x7F, 0x09, 0x02 };
    dec = NULL; out = NULL;
    CHECK(pCreateDec(mod, &dec, s14_buf, sizeof(s14_buf), NULL) == 0 && dec, "CreateDec s14");
    ASN1uint32_t tag = 0;
    int pk = pPeekTag(dec, &tag);
    CHECK(pk == 1 && tag == 0x40000009u, "s14 PeekTag pk=%d tag=0x%08lx", pk, (unsigned long)tag);
    er = pDecode(dec, &out, 0, 0x08u, s14_buf, sizeof(s14_buf));
    CHECK(er == -1011 && !out, "s14 Decode er=%ld (want -1011)", (long)er);
    pCloseDec(dec);

    /* 5. Leftover bytes inside definite-length SEQUENCE (s=11) -> -1003 (ASN1_ERR_CORRUPT) */
    ASN1octet_t s11_buf[] = { 0x30, 0x09, 0x02, 0x01, 0x2A, 0x04, 0x01, 0x01, 0x02, 0x03, 0x04 };
    dec = NULL; out = NULL;
    CHECK(pCreateDec(mod, &dec, s11_buf, sizeof(s11_buf), NULL) == 0 && dec, "CreateDec s11");
    er = pDecode(dec, &out, 0, 0x08u, s11_buf, sizeof(s11_buf));
    CHECK(er == -1003 && !out, "s11 EOC leftover er=%ld (want -1003)", (long)er);
    pCloseDec(dec);

    pCloseMod(mod);
    FreeLibrary(hm);
}

int main(void) {
    test_73_aclapi();
    test_74_sddl_and_acl_valid();
    test_75_cryptxml();
    test_76_crypt_message();
    test_77_msasn1();
    if (g_fails) {
        fprintf(stderr, "TEST_FUZZ_R14_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_R14_1440 OK\n");
    return 0;
}
