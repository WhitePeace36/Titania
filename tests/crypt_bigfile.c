/*
 * crypt_bigfile: Authenticode, catalog and SIP functions on a file larger than 2 GiB (sparse: a PE image, then
 * holes). They map the file instead of copying it into the heap: an honest answer on x64, an honest error on
 * i386 when the address space cannot hold it, never an abort; IsCatalogFile and CryptSIPRetrieveSubjectGuid
 * read only the head. CryptSIPPutSignedDataMsg appends the certificate and patches the security directory
 * last; RemoveSignedDataMsg cuts it out in place. The image hash stays the same throughout.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <mssip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d (err=0x%lx): ", __LINE__, (unsigned long)GetLastError()); \
    printf(__VA_ARGS__); printf("\n"); g_fail++; } } while (0)

static const GUID SIP_PE = { 0xC689AAB8, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
static const LONGLONG BIG = 0x80010000LL;   /* past 2 GiB: more than a 32-bit long, more than the old 1 GiB cap */
static const int is64 = sizeof(void *) == 8;
static SIP_DISPATCH_INFO sip;
static const BYTE msg_a[16] = { 0x30, 0x0E, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02, 0xA0, 0x01, 0x00 };
static const BYTE msg_b[21] = { 0x30, 0x13, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02, 0xA0, 0x06, 1, 2, 3, 4, 5, 6 };

static LONGLONG size_of(const WCHAR *p)
{
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (!GetFileAttributesExW(p, GetFileExInfoStandard, &a)) return -1;
    return ((LONGLONG)a.nFileSizeHigh << 32) | a.nFileSizeLow;
}
static LONG verify(const WCHAR *path, HANDLE h)
{
    WINTRUST_FILE_INFO fi = { sizeof fi, path, h, NULL };
    WINTRUST_DATA wd;
    memset(&wd, 0, sizeof wd);
    wd.cbStruct = sizeof wd;
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    return WinVerifyTrust(NULL, &act, &wd);
}
static void subject(SIP_SUBJECTINFO *si, const WCHAR *path, HANDLE h)
{
    memset(si, 0, sizeof *si);
    si->cbSize = sizeof *si;
    si->pgSubjectType = (GUID *)&SIP_PE;
    si->pwsFileName = path;
    si->hFile = h;
    si->DigestAlgorithm.pszObjId = (char *)szOID_NIST_sha256;
}
/* the message at index i equals want (n bytes, 8-byte zero-padded per WIN_CERTIFICATE.dwLength) */
static int msg_is(SIP_SUBJECTINFO *si, DWORD i, const BYTE *want, DWORD n)
{
    BYTE buf[64];
    DWORD cb = sizeof buf, enc = 0, padded = (n + 7u) & ~7u;
    if (!sip.pfGet(si, &enc, i, &cb, buf) || cb != padded || memcmp(buf, want, n) != 0) return 0;
    for (DWORD j = n; j < cb; j++) if (buf[j] != 0) return 0;
    return 1;
}

/* append-then-patch: sizes, indices, messages and the image hash (VerifyIndirectData) */
static void test_put_remove(const WCHAR *pe)
{
    SIP_SUBJECTINFO si;
    subject(&si, pe, NULL);
    LONGLONG orig = size_of(pe), aligned = (orig + 7) & ~7LL;
    DWORD cb = 0, idx = 99;
    CHECK(sip.pfCreate(&si, &cb, NULL) && cb, "CreateIndirectData size");
    SIP_INDIRECT_DATA *ind = calloc(1, cb);
    CHECK(ind && sip.pfCreate(&si, &cb, ind), "CreateIndirectData");

    CHECK(sip.pfPut(&si, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &idx, sizeof msg_a, (BYTE *)msg_a) && idx == 0, "Put A idx=%lu", idx);
    CHECK(size_of(pe) == aligned + 24, "after Put A: %lld, want %lld", size_of(pe), aligned + 24);
    CHECK(sip.pfPut(&si, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &idx, sizeof msg_b, (BYTE *)msg_b) && idx == 1, "Put B idx=%lu", idx);
    CHECK(size_of(pe) == aligned + 24 + 32, "after Put B: %lld", size_of(pe));
    CHECK(msg_is(&si, 0, msg_a, sizeof msg_a) && msg_is(&si, 1, msg_b, sizeof msg_b), "Get A, B");
    CHECK(ind && sip.pfVerify(&si, ind), "image hash unchanged by the certificates");

    /* a handle without write access: fails, the file stays as it was */
    HANDLE ro = CreateFileW(pe, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    SIP_SUBJECTINFO sro;
    subject(&sro, NULL, ro);
    SetLastError(0xdead);
    CHECK(ro != INVALID_HANDLE_VALUE && !sip.pfPut(&sro, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &idx, sizeof msg_a, (BYTE *)msg_a) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "Put through a read-only handle");
    CloseHandle(ro);
    CHECK(size_of(pe) == aligned + 24 + 32 && msg_is(&si, 1, msg_b, sizeof msg_b), "file unchanged by the failed Put");

    CHECK(sip.pfRemove(&si, 0), "Remove A");
    CHECK(size_of(pe) == aligned + 32 && msg_is(&si, 0, msg_b, sizeof msg_b), "B moved down: %lld", size_of(pe));
    SetLastError(0);
    CHECK(!sip.pfRemove(&si, 1) && GetLastError() == (DWORD)CRYPT_E_NO_MATCH, "Remove past the end");
    CHECK(sip.pfRemove(&si, 0), "Remove B");
    CHECK(size_of(pe) == aligned, "table gone: %lld, want %lld", size_of(pe), aligned);
    DWORD enc = 0;
    cb = 0;
    SetLastError(0);
    CHECK(!sip.pfGet(&si, &enc, 0, &cb, NULL) && GetLastError() == (DWORD)TRUST_E_NOSIGNATURE, "no signature left");
    CHECK(ind && sip.pfVerify(&si, ind), "image hash unchanged after removal");
    free(ind);
}

static void test_big(const WCHAR *big)
{
    HANDLE h = CreateFileW(big, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    LARGE_INTEGER at;
    at.QuadPart = BIG;
    CHECK(h != INVALID_HANDLE_VALUE && SetFilePointerEx(h, at, NULL, FILE_BEGIN) && SetEndOfFile(h), "extend to %lld", BIG);
    if (size_of(big) != BIG) { CloseHandle(h); return; }

    /* the head is enough: the same answers on both architectures (IsCatalogFile: not in mingw's headers) */
    BOOL (WINAPI *pIsCatalogFile)(HANDLE, WCHAR *) = (void *)GetProcAddress(GetModuleHandleA("wintrust.dll"), "IsCatalogFile");
    CHECK(pIsCatalogFile && !pIsCatalogFile(NULL, (WCHAR *)big), "IsCatalogFile(path)");
    CHECK(pIsCatalogFile && !pIsCatalogFile(h, NULL), "IsCatalogFile(handle)");
    GUID g;
    memset(&g, 0, sizeof g);
    CHECK(CryptSIPRetrieveSubjectGuid(big, NULL, &g) && IsEqualGUID(&g, &SIP_PE), "RetrieveSubjectGuid(path)");
    memset(&g, 0, sizeof g);
    CHECK(CryptSIPRetrieveSubjectGuid(NULL, h, &g) && IsEqualGUID(&g, &SIP_PE), "RetrieveSubjectGuid(handle)");

    /* the whole file: x64 answers, i386 may not have the address space (an error code, not an abort) */
    LONG r = verify(big, NULL);
    CHECK(r == TRUST_E_NOSIGNATURE || (!is64 && r == CRYPT_E_FILE_ERROR), "WinVerifyTrust(path) = 0x%lx", (unsigned long)r);
    r = verify(NULL, h);
    CHECK(r == TRUST_E_NOSIGNATURE || (!is64 && r == CRYPT_E_FILE_ERROR), "WinVerifyTrust(handle) = 0x%lx", (unsigned long)r);
    BYTE hash[20];
    DWORD cb = sizeof hash;
    BOOL ok = CryptCATAdminCalcHashFromFileHandle(h, &cb, hash, 0);
    CHECK((ok && cb == 20) || (!is64 && !ok), "CalcHashFromFileHandle ok=%d cb=%lu", ok, cb);
    DWORD ct = 0;
    SetLastError(0);
    ok = CryptQueryObject(CERT_QUERY_OBJECT_FILE, big, CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_ALL, 0,
                          NULL, &ct, NULL, NULL, NULL, NULL);
    CHECK(!ok && (GetLastError() == (DWORD)CRYPT_E_NO_MATCH || !is64), "CryptQueryObject ok=%d", ok);

    /* a certificate added to it: only the new bytes are written */
    SIP_SUBJECTINFO si;
    subject(&si, NULL, h);
    DWORD idx = 99;
    ok = sip.pfPut(&si, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &idx, sizeof msg_a, (BYTE *)msg_a);
    CHECK(ok || !is64, "Put on the big file");
    if (ok) {
        CHECK(idx == 0 && size_of(big) == BIG + 24 && msg_is(&si, 0, msg_a, sizeof msg_a), "Put: idx %lu size %lld", idx, size_of(big));
        CHECK(sip.pfRemove(&si, 0) && size_of(big) == BIG, "Remove on the big file: %lld", size_of(big));
    } else {
        CHECK(size_of(big) == BIG, "failed Put left the file alone");
    }
    CloseHandle(h);
}

int main(void)
{
    WCHAR self[MAX_PATH], dir[MAX_PATH], pe[MAX_PATH], big[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, self, MAX_PATH) && GetTempPathW(MAX_PATH, dir), "paths");
    CHECK(CryptSIPLoad(&SIP_PE, 0, (sip.cbSize = sizeof sip, &sip)) && sip.pfPut && sip.pfGet && sip.pfRemove, "CryptSIPLoad");
    CHECK(GetTempFileNameW(dir, L"cbf", 0, pe) && CopyFileW(self, pe, FALSE), "small copy");
    CHECK(GetTempFileNameW(dir, L"cbg", 0, big) && CopyFileW(self, big, FALSE), "big copy");
    if (!g_fail) {
        test_put_remove(pe);
        test_big(big);
    }
    DeleteFileW(pe);
    DeleteFileW(big);
    if (g_fail) { printf("crypt_bigfile: %d failures\n", g_fail); return 1; }
    printf("CRYPT_BIGFILE OK\n");
    return 0;
}
