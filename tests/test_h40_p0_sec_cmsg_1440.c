/*
 * Bug Hunt 40 P0+P1 Security & Crypto Message regression tests:
 *   - H40-SEC-01 [P0] (src/security_objects.cpp):
 *       CreatePrivateObjectSecurity* / RtlNewSecurityObject* (assign_sd) validates
 *       creator->Owner against explicit ClientToken, not calling process/thread token (-6).
 *   - H40-SEC-02 [P1] (src/crypt_cmsg_param.cpp):
 *       CryptMsgControl(CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR) checks der_read(wrap) and
 *       at.size()==1 (no empty at[0] OOB/UB); CryptMsgGetAndVerifySigner no RW->RO clobber.
 *   - H40-SEC-03 [P1] (src/crypt_message.cpp):
 *       CryptVerifyDetachedMessageHash enforces CMSG_TYPE_PARAM == CMSG_HASHED even when
 *       count==0 && !hash_len; guest probes/snapshots in CryptVerifyDetachedMessage{Hash,Signature},
 *       CryptSignMessage, CryptHashMessage; zero RW->RO partial clobbers.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <wincrypt.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pRtlNewSecurityObject)(
    PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR *,
    BOOLEAN, HANDLE, PGENERIC_MAPPING);
typedef NTSTATUS (WINAPI *pRtlNewSecurityObjectEx)(
    PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR *,
    GUID *, BOOLEAN, ULONG, HANDLE, PGENERIC_MAPPING);
typedef NTSTATUS (WINAPI *pRtlDeleteSecurityObject)(PSECURITY_DESCRIPTOR *);

#ifndef STATUS_INVALID_OWNER
#define STATUS_INVALID_OWNER ((NTSTATUS)0xC000005A)
#endif

static void test_h40_sec_01(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pRtlNewSecurityObject fn_rtl_new = (pRtlNewSecurityObject)GetProcAddress(nt, "RtlNewSecurityObject");
    pRtlNewSecurityObjectEx fn_rtl_new_ex = (pRtlNewSecurityObjectEx)GetProcAddress(nt, "RtlNewSecurityObjectEx");
    pRtlDeleteSecurityObject fn_rtl_del = (pRtlDeleteSecurityObject)GetProcAddress(nt, "RtlDeleteSecurityObject");
    CHECK(fn_rtl_new && fn_rtl_new_ex && fn_rtl_del, "ntdll RtlNewSecurityObject* missing");
    if (!fn_rtl_new || !fn_rtl_new_ex || !fn_rtl_del) return;

    HANDLE ptok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(),
                           TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE | TOKEN_ASSIGN_PRIMARY,
                           &ptok),
          "OpenProcessToken err=%lu", GetLastError());
    if (!ptok) return;

    /* Create an unrestricted impersonation token (has BUILTIN\Administrators enabled) */
    HANDLE unres_imp = NULL;
    CHECK(DuplicateTokenEx(ptok, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenImpersonation, &unres_imp),
          "DuplicateTokenEx unres err=%lu", GetLastError());

    /* Create a restricted token with BUILTIN\Administrators disabled (deny-only) & privileges stripped */
    PSID ba_sid = NULL;
    CHECK(ConvertStringSidToSidW(L"S-1-5-32-544", &ba_sid), "ConvertStringSidToSidW BA err=%lu", GetLastError());
    SID_AND_ATTRIBUTES disable_sids[1];
    disable_sids[0].Sid = ba_sid;
    disable_sids[0].Attributes = 0;

    HANDLE restr_pri = NULL, restr_imp = NULL;
    CHECK(CreateRestrictedToken(ptok, DISABLE_MAX_PRIVILEGE, 1, disable_sids, 0, NULL, 0, NULL, &restr_pri),
          "CreateRestrictedToken err=%lu", GetLastError());
    if (restr_pri) {
        CHECK(DuplicateTokenEx(restr_pri, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenImpersonation, &restr_imp),
              "DuplicateTokenEx restr err=%lu", GetLastError());
    }

    PSECURITY_DESCRIPTOR ba_sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BA", SDDL_REVISION_1, &ba_sd, NULL),
          "ConvertStringSD O:BA err=%lu", GetLastError());

    GENERIC_MAPPING gm = { 1, 2, 4, 7 };

    if (unres_imp && restr_imp && ba_sd) {
        PSECURITY_DESCRIPTOR out = NULL;

        /* Baseline: unrestricted token allows O:BA */
        CHECK(CreatePrivateObjectSecurity(NULL, ba_sd, &out, FALSE, unres_imp, &gm) && out != NULL,
              "CreatePrivateObjectSecurity(unres, O:BA) err=%lu", GetLastError());
        if (out) DestroyPrivateObjectSecurity(&out);

        /* P0 bypass check: caller has BA enabled, but explicit ClientToken (restr_imp) does NOT */
        SetLastError(0);
        out = (PSECURITY_DESCRIPTOR)(uintptr_t)0x1234;
        BOOL ok = CreatePrivateObjectSecurity(NULL, ba_sd, &out, FALSE, restr_imp, &gm);
        CHECK(!ok && GetLastError() == ERROR_INVALID_OWNER && out == NULL,
              "CreatePrivateObjectSecurity(restr, O:BA) ok=%d err=%lu out=%p",
              ok, GetLastError(), out);

        SetLastError(0);
        ok = CreatePrivateObjectSecurityEx(NULL, ba_sd, &out, NULL, FALSE, 0, restr_imp, &gm);
        CHECK(!ok && GetLastError() == ERROR_INVALID_OWNER,
              "CreatePrivateObjectSecurityEx(restr, O:BA) ok=%d err=%lu", ok, GetLastError());

        NTSTATUS st = fn_rtl_new(NULL, ba_sd, &out, FALSE, restr_imp, &gm);
        CHECK(st == STATUS_INVALID_OWNER,
              "RtlNewSecurityObject(restr, O:BA) st=0x%08lx", (unsigned long)st);

        st = fn_rtl_new_ex(NULL, ba_sd, &out, NULL, FALSE, 0, restr_imp, &gm);
        CHECK(st == STATUS_INVALID_OWNER,
              "RtlNewSecurityObjectEx(restr, O:BA) st=0x%08lx", (unsigned long)st);

        /* SEF_AVOID_OWNER_CHECK (0x10) still bypasses owner check intentionally */
        out = NULL;
        ok = CreatePrivateObjectSecurityEx(NULL, ba_sd, &out, NULL, FALSE, SEF_AVOID_OWNER_CHECK, restr_imp, &gm);
        CHECK(ok && out != NULL,
              "CreatePrivateObjectSecurityEx(restr, SEF_AVOID_OWNER_CHECK) ok=%d err=%lu", ok, GetLastError());
        if (out) DestroyPrivateObjectSecurity(&out);

        /* Reverse direction: thread impersonates restricted token, but explicit ClientToken is unrestricted */
        CHECK(SetThreadToken(NULL, restr_imp), "SetThreadToken(restr_imp) err=%lu", GetLastError());

        /* NULL token uses caller's impersonation token (restr_imp) -> must fail ERROR_INVALID_OWNER */
        SetLastError(0);
        ok = CreatePrivateObjectSecurity(NULL, ba_sd, &out, FALSE, NULL, &gm);
        CHECK(!ok && GetLastError() == ERROR_INVALID_OWNER,
              "CreatePrivateObjectSecurity(NULL while imp restr, O:BA) ok=%d err=%lu", ok, GetLastError());

        /* Explicit unrestricted ClientToken while impersonating restricted token -> must SUCCEED */
        out = NULL;
        ok = CreatePrivateObjectSecurity(NULL, ba_sd, &out, FALSE, unres_imp, &gm);
        CHECK(ok && out != NULL,
              "CreatePrivateObjectSecurity(unres while imp restr, O:BA) ok=%d err=%lu", ok, GetLastError());
        if (out) DestroyPrivateObjectSecurity(&out);

        out = NULL;
        st = fn_rtl_new_ex(NULL, ba_sd, &out, NULL, FALSE, 0, unres_imp, &gm);
        CHECK(st == 0 && out != NULL,
              "RtlNewSecurityObjectEx(unres while imp restr, O:BA) st=0x%08lx", (unsigned long)st);
        if (out) fn_rtl_del(&out);

        CHECK(RevertToSelf(), "RevertToSelf err=%lu", GetLastError());
    }

    if (ba_sd) LocalFree(ba_sd);
    if (ba_sid) LocalFree(ba_sid);
    if (restr_imp) CloseHandle(restr_imp);
    if (restr_pri) CloseHandle(restr_pri);
    if (unres_imp) CloseHandle(unres_imp);
    CloseHandle(ptok);
}

static PCCERT_CONTEXT make_test_cert(HCERTSTORE *out_store, HCRYPTPROV *out_prov, wchar_t *cont, size_t cont_cap)
{
    swprintf(cont, cont_cap, L"tt_h40_p0_%lu", (unsigned long)GetCurrentProcessId());
    CryptAcquireContextW(out_prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    if (!CryptAcquireContextW(out_prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET))
        return NULL;
    HCRYPTKEY hkey = 0;
    if (!CryptGenKey(*out_prov, AT_KEYEXCHANGE, (1024u << 16) | CRYPT_EXPORTABLE, &hkey))
        return NULL;
    CryptDestroyKey(hkey);

    BYTE name_blob_buf[128];
    DWORD name_len = sizeof(name_blob_buf);
    if (!CertStrToNameW(X509_ASN_ENCODING, L"CN=H40Test", CERT_X500_NAME_STR, NULL, name_blob_buf, &name_len, NULL))
        return NULL;
    CERT_NAME_BLOB subj = { name_len, name_blob_buf };
    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof(kpi));
    kpi.pwszContainerName = cont;
    kpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_KEYEXCHANGE;

    PCCERT_CONTEXT c = CertCreateSelfSignCertificate(*out_prov, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
    if (!c) return NULL;
    *out_store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    if (!*out_store) { CertFreeCertificateContext(c); return NULL; }
    PCCERT_CONTEXT stored = NULL;
    if (!CertAddCertificateContextToStore(*out_store, c, CERT_STORE_ADD_ALWAYS, &stored)) {
        CertFreeCertificateContext(c);
        return NULL;
    }
    CertFreeCertificateContext(c);
    return stored;
}

static void test_h40_sec_02_and_03(PCCERT_CONTEXT cert, HCERTSTORE store)
{
    const DWORD ENC = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    const BYTE msg_data[] = "hunt40-sec-cmsg-payload";
    const DWORD msg_len = (DWORD)(sizeof(msg_data) - 1);
    const BYTE *items1[1] = { msg_data };
    DWORD sizes1[1] = { msg_len };

    BYTE *pg_noaccess = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    BYTE *pg_ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg_noaccess && pg_ro, "VirtualAlloc failed");
    if (!pg_noaccess || !pg_ro) return;
    DWORD old_prot = 0;
    CHECK(VirtualProtect(pg_ro, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");

    /* Build CMSG_SIGNED, CMSG_HASHED (detached), CMSG_ENVELOPED, and CMSG_DATA blobs */
    CRYPT_SIGN_MESSAGE_PARA sp;
    memset(&sp, 0, sizeof(sp));
    sp.cbSize = sizeof(sp);
    sp.dwMsgEncodingType = ENC;
    sp.pSigningCert = cert;
    sp.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    sp.cMsgCert = 1;
    sp.rgpMsgCert = &cert;

    BYTE signed_blob[8192];
    DWORD signed_len = sizeof(signed_blob);
    CHECK(CryptSignMessage(&sp, FALSE, 1, items1, sizes1, signed_blob, &signed_len),
          "CryptSignMessage err=%#lx", (unsigned long)GetLastError());

    BYTE detached_sig[8192];
    DWORD detached_sig_len = sizeof(detached_sig);
    CHECK(CryptSignMessage(&sp, TRUE, 1, items1, sizes1, detached_sig, &detached_sig_len),
          "CryptSignMessage(detached) err=%#lx", (unsigned long)GetLastError());

    CRYPT_HASH_MESSAGE_PARA hp;
    memset(&hp, 0, sizeof(hp));
    hp.cbSize = sizeof(hp);
    hp.dwMsgEncodingType = ENC;
    hp.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;

    BYTE hashed_blob[4096];
    DWORD hashed_len = sizeof(hashed_blob);
    CHECK(CryptHashMessage(&hp, TRUE, 1, items1, sizes1, hashed_blob, &hashed_len, NULL, NULL),
          "CryptHashMessage(detached) err=%#lx", (unsigned long)GetLastError());

    CRYPT_ENCRYPT_MESSAGE_PARA ep;
    memset(&ep, 0, sizeof(ep));
    ep.cbSize = sizeof(ep);
    ep.dwMsgEncodingType = ENC;
    ep.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES128_CBC;

    BYTE env_blob[8192];
    DWORD env_len = sizeof(env_blob);
    CHECK(CryptEncryptMessage(&ep, 1, &cert, msg_data, msg_len, env_blob, &env_len),
          "CryptEncryptMessage err=%#lx", (unsigned long)GetLastError());

    BYTE data_blob[512];
    DWORD data_len = sizeof(data_blob);
    {
        HCRYPTMSG hd = CryptMsgOpenToEncode(ENC, 0, CMSG_DATA, NULL, NULL, NULL);
        CHECK(hd != NULL, "CryptMsgOpenToEncode(CMSG_DATA) err=%#lx", (unsigned long)GetLastError());
        if (hd) {
            CHECK(CryptMsgUpdate(hd, msg_data, msg_len, TRUE), "CryptMsgUpdate(DATA)");
            CHECK(CryptMsgGetParam(hd, CMSG_CONTENT_PARAM, 0, data_blob, &data_len), "CryptMsgGetParam(DATA)");
            CryptMsgClose(hd);
        }
    }

    /* ---- H40-SEC-02: CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR & CryptMsgGetAndVerifySigner ---- */
    {
        HCRYPTMSG hm = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
        CHECK(hm != NULL && CryptMsgUpdate(hm, signed_blob, signed_len, TRUE), "decode signed");
        if (hm) {
            /* Valid DER attribute succeeds */
            BYTE good_attr[] = { 0x30, 0x0a, 0x06, 0x03, 0x2a, 0x03, 0x04, 0x31, 0x03, 0x04, 0x01, 0x05 };
            CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR_PARA ua = { sizeof(ua), 0, { sizeof(good_attr), good_attr } };
            CHECK(CryptMsgControl(hm, 0, CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR, &ua),
                  "ADD_UNAUTH valid err=%#lx", (unsigned long)GetLastError());

            /* Non-SEQUENCE tag -> fails cleanly */
            BYTE bad_tag[] = { 0x04, 0x01, 0x00 };
            ua.blob.cbData = sizeof(bad_tag);
            ua.blob.pbData = bad_tag;
            SetLastError(0);
            CHECK(!CryptMsgControl(hm, 0, CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR, &ua) &&
                  GetLastError() == (DWORD)CRYPT_E_ASN1_BADTAG,
                  "ADD_UNAUTH bad tag err=%#lx", (unsigned long)GetLastError());

            /* Empty SEQUENCE -> missing OID, must fail cleanly without empty at[0] UB */
            BYTE empty_seq[] = { 0x30, 0x00 };
            ua.blob.cbData = sizeof(empty_seq);
            ua.blob.pbData = empty_seq;
            SetLastError(0);
            CHECK(!CryptMsgControl(hm, 0, CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR, &ua),
                  "ADD_UNAUTH empty seq should fail");

            /* Truncated / empty blob -> fails cleanly */
            BYTE trunc[] = { 0x30 };
            ua.blob.cbData = sizeof(trunc);
            ua.blob.pbData = trunc;
            SetLastError(0);
            CHECK(!CryptMsgControl(hm, 0, CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR, &ua),
                  "ADD_UNAUTH truncated should fail");

            ua.blob.cbData = 0;
            ua.blob.pbData = good_attr;
            SetLastError(0);
            CHECK(!CryptMsgControl(hm, 0, CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR, &ua),
                  "ADD_UNAUTH zero len should fail");

            /* Indefinite-length malformed TLV -> fails cleanly without UB */
            BYTE indef[] = { 0x30, 0x80, 0x00, 0x00 };
            ua.blob.cbData = sizeof(indef);
            ua.blob.pbData = indef;
            SetLastError(0);
            CHECK(!CryptMsgControl(hm, 0, CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR, &ua),
                  "ADD_UNAUTH indef should fail");

            /* CryptMsgGetAndVerifySigner RW->RO no partial clobber */
            PCCERT_CONTEXT sentinel = (PCCERT_CONTEXT)(uintptr_t)0x1234u;
            PCCERT_CONTEXT out_signer = sentinel;
            SetLastError(0);
            BOOL gv = CryptMsgGetAndVerifySigner(hm, 0, NULL, 0, &out_signer, (DWORD *)pg_ro);
            CHECK(!gv && out_signer == sentinel,
                  "GetAndVerifySigner RW->RO clobbered signer=%p gv=%d", (void *)out_signer, gv);

            CryptMsgClose(hm);
        }
    }

    /* ---- H40-SEC-03: CryptVerifyDetachedMessageHash type check & probes ---- */
    {
        /* Valid detached CMSG_HASHED with count=0, hash_len=NULL succeeds (Win11 parity) */
        CHECK(CryptVerifyDetachedMessageHash(&hp, hashed_blob, hashed_len, 0, NULL, NULL, NULL, NULL),
              "VerifyDetachedHash(HASHED, count=0) err=%#lx", (unsigned long)GetLastError());

        /* Valid detached CMSG_HASHED with actual payload verifies */
        BYTE out_hash[64];
        DWORD out_hlen = sizeof(out_hash);
        CHECK(CryptVerifyDetachedMessageHash(&hp, hashed_blob, hashed_len, 1, items1, sizes1, out_hash, &out_hlen) &&
              out_hlen == 32,
              "VerifyDetachedHash(HASHED, payload) err=%#lx hlen=%lu", (unsigned long)GetLastError(), (unsigned long)out_hlen);

        /* Non-CMSG_HASHED blobs with count=0 && !hash_len MUST fail with CRYPT_E_INVALID_MSG_TYPE */
        SetLastError(0);
        CHECK(!CryptVerifyDetachedMessageHash(&hp, signed_blob, signed_len, 0, NULL, NULL, NULL, NULL) &&
              GetLastError() == (DWORD)CRYPT_E_INVALID_MSG_TYPE,
              "VerifyDetachedHash(SIGNED, count=0) err=%#lx", (unsigned long)GetLastError());

        SetLastError(0);
        CHECK(!CryptVerifyDetachedMessageHash(&hp, data_blob, data_len, 0, NULL, NULL, NULL, NULL) &&
              GetLastError() == (DWORD)CRYPT_E_INVALID_MSG_TYPE,
              "VerifyDetachedHash(DATA, count=0) err=%#lx", (unsigned long)GetLastError());

        SetLastError(0);
        CHECK(!CryptVerifyDetachedMessageHash(&hp, env_blob, env_len, 0, NULL, NULL, NULL, NULL) &&
              GetLastError() == (DWORD)CRYPT_E_INVALID_MSG_TYPE,
              "VerifyDetachedHash(ENVELOPED, count=0) err=%#lx", (unsigned long)GetLastError());

        /* Unprobed/bad guest items/sizes arrays fail cleanly with STATUS_ACCESS_VIOLATION */
        SetLastError(0);
        CHECK(!CryptVerifyDetachedMessageHash(&hp, hashed_blob, hashed_len, 1,
                                             (const BYTE **)pg_noaccess, sizes1, NULL, NULL) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION,
              "VerifyDetachedHash bad items err=%#lx", (unsigned long)GetLastError());

        SetLastError(0);
        CHECK(!CryptVerifyDetachedMessageHash(&hp, hashed_blob, hashed_len, 1,
                                             items1, (DWORD *)pg_noaccess, NULL, NULL) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION,
              "VerifyDetachedHash bad sizes err=%#lx", (unsigned long)GetLastError());

        SetLastError(0);
        CHECK(!CryptVerifyDetachedMessageHash(&hp, hashed_blob, hashed_len, 0x80000001u,
                                             items1, sizes1, NULL, NULL) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION,
              "VerifyDetachedHash overflow count err=%#lx", (unsigned long)GetLastError());

        /* CryptVerifyDetachedMessageSignature bad items/sizes */
        CRYPT_VERIFY_MESSAGE_PARA vp;
        memset(&vp, 0, sizeof(vp));
        vp.cbSize = sizeof(vp);
        vp.dwMsgAndCertEncodingType = ENC;

        SetLastError(0);
        CHECK(!CryptVerifyDetachedMessageSignature(&vp, 0, detached_sig, detached_sig_len, 1,
                                                  (const BYTE **)pg_noaccess, sizes1, NULL) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION,
              "VerifyDetachedSig bad items err=%#lx", (unsigned long)GetLastError());

        CHECK(CryptVerifyDetachedMessageSignature(&vp, 0, detached_sig, detached_sig_len, 1,
                                                  items1, sizes1, NULL),
              "VerifyDetachedSig valid err=%#lx", (unsigned long)GetLastError());

        /* CryptSignMessage bad pSigningCert / rgpMsgCert / rgpMsgCert[0] / items */
        DWORD sl = 0;
        CRYPT_SIGN_MESSAGE_PARA bad_sp = sp;
        bad_sp.pSigningCert = (PCCERT_CONTEXT)pg_noaccess;
        SetLastError(0);
        CHECK(!CryptSignMessage(&bad_sp, FALSE, 1, items1, sizes1, NULL, &sl) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION,
              "CryptSignMessage bad pSigningCert err=%#lx", (unsigned long)GetLastError());

        bad_sp = sp;
        bad_sp.rgpMsgCert = (PCCERT_CONTEXT *)pg_noaccess;
        SetLastError(0);
        CHECK(!CryptSignMessage(&bad_sp, FALSE, 1, items1, sizes1, NULL, &sl) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION,
              "CryptSignMessage bad rgpMsgCert err=%#lx", (unsigned long)GetLastError());

        PCCERT_CONTEXT bad_cert_arr[1] = { (PCCERT_CONTEXT)pg_noaccess };
        bad_sp = sp;
        bad_sp.rgpMsgCert = bad_cert_arr;
        SetLastError(0);
        CHECK(!CryptSignMessage(&bad_sp, FALSE, 1, items1, sizes1, NULL, &sl) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION,
              "CryptSignMessage bad rgpMsgCert[0] err=%#lx", (unsigned long)GetLastError());

        SetLastError(0);
        CHECK(!CryptSignMessage(&sp, FALSE, 1, (const BYTE **)pg_noaccess, sizes1, NULL, &sl) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION,
              "CryptSignMessage bad items err=%#lx", (unsigned long)GetLastError());

        /* CryptHashMessage size-only bad sizes */
        DWORD hl = 0;
        SetLastError(0);
        CHECK(!CryptHashMessage(&hp, TRUE, 1, items1, (DWORD *)pg_noaccess, NULL, &hl, NULL, NULL) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION,
              "CryptHashMessage size-only bad sizes err=%#lx", (unsigned long)GetLastError());

        /* RW->RO no partial clobbers in CryptVerifyMessageSignature, CryptDecryptMessage, CryptDecryptAndVerifyMessageSignature */
        PCCERT_CONTEXT sentinel = (PCCERT_CONTEXT)(uintptr_t)0x5678u;
        PCCERT_CONTEXT out_s = sentinel, out_x = sentinel;

        SetLastError(0);
        CHECK(!CryptVerifyMessageSignature(&vp, 0, signed_blob, signed_len, NULL, (DWORD *)pg_ro, &out_s) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION && out_s == sentinel,
              "CryptVerifyMessageSignature RW->RO clobbered signer=%p err=%#lx",
              (void *)out_s, (unsigned long)GetLastError());

        CRYPT_DECRYPT_MESSAGE_PARA dp;
        memset(&dp, 0, sizeof(dp));
        dp.cbSize = sizeof(dp);
        dp.dwMsgAndCertEncodingType = ENC;
        dp.cCertStore = 1;
        dp.rghCertStore = &store;

        out_x = sentinel;
        SetLastError(0);
        CHECK(!CryptDecryptMessage(&dp, env_blob, env_len, NULL, (DWORD *)pg_ro, &out_x) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION && out_x == sentinel,
              "CryptDecryptMessage RW->RO clobbered xchg=%p err=%#lx",
              (void *)out_x, (unsigned long)GetLastError());

        out_x = sentinel;
        out_s = sentinel;
        SetLastError(0);
        CHECK(!CryptDecryptAndVerifyMessageSignature(&dp, &vp, 0, env_blob, env_len, NULL, (DWORD *)pg_ro, &out_x, &out_s) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION && out_x == sentinel && out_s == sentinel,
              "CryptDecryptAndVerify RW->RO clobbered xchg=%p signer=%p err=%#lx",
              (void *)out_x, (void *)out_s, (unsigned long)GetLastError());
    }

    VirtualFree(pg_ro, 0, MEM_RELEASE);
    VirtualFree(pg_noaccess, 0, MEM_RELEASE);
}

int main(void)
{
    test_h40_sec_01();

    HCERTSTORE store = NULL;
    HCRYPTPROV prov = 0;
    wchar_t cont[64];
    PCCERT_CONTEXT cert = make_test_cert(&store, &prov, cont, 64);
    CHECK(cert != NULL, "make_test_cert failed err=%#lx", (unsigned long)GetLastError());
    if (cert) {
        test_h40_sec_02_and_03(cert, store);
        CertFreeCertificateContext(cert);
    }
    if (store) CertCloseStore(store, 0);
    if (prov) {
        CryptReleaseContext(prov, 0);
        CryptAcquireContextW(&prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    }

    if (g_fails) {
        printf("TEST_H40_P0_SEC_CMSG_1440 FAIL (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H40_P0_SEC_CMSG_1440 OK\n");
    return 0;
}
