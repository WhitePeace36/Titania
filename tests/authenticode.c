/* Authenticode: WinVerifyTrust, CryptQueryObject, CryptMsgGetParam and the publisher lookup programs
 * do. usage: authenticode.exe SIGNED.exe TAMPERED.exe UNSIGNED.exe [EXPECTED-SIGNER] */
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf(" (error %#lx)\n", GetLastError()); fails++; } } while (0)

static LONG verify(const WCHAR *path)
{
    WINTRUST_FILE_INFO fi = { sizeof fi };
    fi.pcwszFilePath = path;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wd = { sizeof wd };
    wd.dwUIChoice = WTD_UI_NONE; wd.fdwRevocationChecks = WTD_REVOKE_NONE; wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi; wd.dwStateAction = WTD_STATEACTION_VERIFY;
    LONG r = WinVerifyTrust(NULL, &action, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &action, &wd);
    return r;
}

/* the usual "who signed this file" code */
static int signer_name(const WCHAR *path, WCHAR *name, DWORD n)
{
    DWORD enc, content, format;
    HCERTSTORE store = NULL; HCRYPTMSG msg = NULL;
    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, path, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY, 0,
                          &enc, &content, &format, &store, &msg, NULL)) return 0;
    CHECK(content == CERT_QUERY_CONTENT_PKCS7_SIGNED_EMBED && format == CERT_QUERY_FORMAT_BINARY, "content %lu format %lu", content, format);
    DWORD count = 0, cl = sizeof count;
    CHECK(CryptMsgGetParam(msg, CMSG_SIGNER_COUNT_PARAM, 0, &count, &cl) && count == 1, "signer count %lu", count);
    DWORD len = 0;
    CHECK(CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, NULL, &len) && len > sizeof(CMSG_SIGNER_INFO), "signer info size %lu", len);
    CMSG_SIGNER_INFO *si = (CMSG_SIGNER_INFO *)malloc(len);
    int ok = 0;
    if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, si, &len)) {
        CHECK(!strcmp(si->HashAlgorithm.pszObjId, szOID_NIST_sha256), "hash %s", si->HashAlgorithm.pszObjId);
        CHECK(si->AuthAttrs.cAttr >= 2 && si->EncryptedHash.cbData >= 128, "attrs %lu", si->AuthAttrs.cAttr);
        CERT_INFO ci = { 0 };
        ci.Issuer = si->Issuer; ci.SerialNumber = si->SerialNumber;
        PCCERT_CONTEXT c = CertFindCertificateInStore(store, enc, 0, CERT_FIND_SUBJECT_CERT, &ci, NULL);
        CHECK(c != NULL, "signer certificate");
        if (c) { ok = CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, n) > 1; CertFreeCertificateContext(c); }
    }
    free(si);
    CryptMsgClose(msg);
    CertCloseStore(store, 0);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc < 4) { printf("usage: authenticode SIGNED TAMPERED UNSIGNED [SIGNER]\n"); return 2; }
    WCHAR signed_[MAX_PATH], tampered[MAX_PATH], unsigned_[MAX_PATH], want[256] = L"Titania Test Signer";
    MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, signed_, MAX_PATH);
    MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, tampered, MAX_PATH);
    MultiByteToWideChar(CP_UTF8, 0, argv[3], -1, unsigned_, MAX_PATH);
    if (argc > 4) MultiByteToWideChar(CP_UTF8, 0, argv[4], -1, want, 256);

    LONG r = verify(signed_);
    CHECK(r == ERROR_SUCCESS, "signed file: %#lx", r);
    r = verify(tampered);
    CHECK(r == TRUST_E_BAD_DIGEST, "tampered file: %#lx", r);
    r = verify(unsigned_);
    CHECK(r == TRUST_E_NOSIGNATURE, "unsigned file: %#lx", r);
    WCHAR name[256] = L"";
    CHECK(signer_name(signed_, name, 256) && !wcscmp(name, want), "signer '%ls'", name);
    DWORD enc, content, format; HCERTSTORE st = NULL; HCRYPTMSG msg = NULL;
    CHECK(!CryptQueryObject(CERT_QUERY_OBJECT_FILE, unsigned_, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY, 0,
                            &enc, &content, &format, &st, &msg, NULL), "unsigned file has no embedded signature");
    if (!fails) printf("AUTHENTICODE OK\n");
    return fails != 0;
}
