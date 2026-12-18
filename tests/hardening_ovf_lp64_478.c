/* Regression tests for Topic 478: whole-codebase 32-bit/signed mul/add overflow & LP64 ABI hardening. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <mmsystem.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

/* 1. DPAPI: CryptProtectData / CryptUnprotectData overflow & bounds checks (C1, C2) */
static void test_dpapi(void)
{
    const BYTE plain[] = "dpapi-478-secret";
    DATA_BLOB in = { sizeof(plain), (BYTE *)plain };
    DATA_BLOB ent = { 4, (BYTE *)"ent!" };
    DATA_BLOB enc = { 0, NULL };
    DATA_BLOB dec = { 0, NULL };
    LPWSTR desc = NULL;

    /* Valid roundtrip */
    CHECK(CryptProtectData(&in, L"desc478", &ent, NULL, NULL, 0, &enc),
          "CryptProtectData valid failed err=%lu", (unsigned long)GetLastError());
    CHECK(enc.pbData != NULL && enc.cbData >= 36, "enc blob invalid");
    if (enc.pbData) {
        CHECK(CryptUnprotectData(&enc, &desc, &ent, NULL, NULL, 0, &dec),
              "CryptUnprotectData valid failed err=%lu", (unsigned long)GetLastError());
        CHECK(dec.cbData == sizeof(plain) && dec.pbData && memcmp(dec.pbData, plain, sizeof(plain)) == 0,
              "DPAPI plaintext mismatch");
        CHECK(desc != NULL && wcscmp(desc, L"desc478") == 0, "DPAPI desc mismatch");
        LocalFree(dec.pbData);
        LocalFree(desc);
        LocalFree(enc.pbData);
    }

    /* C1: huge cbData that would wrap DWORD total */
    DATA_BLOB huge_in = { 0xFFFFFFE0u, (BYTE *)plain };
    DATA_BLOB out = { 0, NULL };
    SetLastError(0);
    CHECK(!CryptProtectData(&huge_in, L"x", NULL, NULL, NULL, 0, &out),
          "CryptProtectData huge cbData unexpectedly succeeded");
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER,
          "CryptProtectData huge cbData err=%lu (want ERROR_INVALID_PARAMETER)", (unsigned long)GetLastError());

    DATA_BLOB gt_intmax = { 0x80000001u, (BYTE *)plain };
    SetLastError(0);
    CHECK(!CryptProtectData(&gt_intmax, NULL, NULL, NULL, NULL, 0, &out),
          "CryptProtectData >INT_MAX unexpectedly succeeded");
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER,
          "CryptProtectData >INT_MAX err=%lu", (unsigned long)GetLastError());

    /* C2: crafted TTDP header with dl = 0xFFFFFFE0 that would wrap hdr + 28 */
    BYTE crafted[64];
    memset(crafted, 0, sizeof(crafted));
    memcpy(crafted, "TTDP", 4);
    DWORD bad_dl = 0xFFFFFFE0u;
    memcpy(crafted + 4, &bad_dl, 4);

    DATA_BLOB bad_blob1 = { 0xFFFFFFF0u, crafted };
    SetLastError(0);
    CHECK(!CryptUnprotectData(&bad_blob1, NULL, NULL, NULL, NULL, 0, &out),
          "CryptUnprotectData wrapped hdr+28 unexpectedly succeeded");
    CHECK(GetLastError() == ERROR_INVALID_DATA,
          "CryptUnprotectData wrapped hdr+28 err=%lu (want ERROR_INVALID_DATA)", (unsigned long)GetLastError());

    DATA_BLOB bad_blob2 = { sizeof(crafted), crafted };
    SetLastError(0);
    CHECK(!CryptUnprotectData(&bad_blob2, NULL, NULL, NULL, NULL, 0, &out),
          "CryptUnprotectData huge dl unexpectedly succeeded");
    CHECK(GetLastError() == ERROR_INVALID_DATA,
          "CryptUnprotectData huge dl err=%lu", (unsigned long)GetLastError());
}

/* 2. Version: VerLanguageNameW & VerFindFileW 0x80000000 zero-wrap bypass (C8, C9) */
static void test_version(void)
{
    HMODULE hver = LoadLibraryA("version.dll");
    CHECK(hver != NULL, "LoadLibrary(version.dll) failed");
    if (!hver) return;

    typedef DWORD (WINAPI *vlnw_t)(DWORD, LPWSTR, DWORD);
    typedef DWORD (WINAPI *vffw_t)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, UINT *, LPWSTR, UINT *);
    vlnw_t pVerLanguageNameW = (vlnw_t)GetProcAddress(hver, "VerLanguageNameW");
    vffw_t pVerFindFileW = (vffw_t)GetProcAddress(hver, "VerFindFileW");
    CHECK(pVerLanguageNameW != NULL && pVerFindFileW != NULL, "version.dll exports missing");

    if (pVerLanguageNameW) {
        WCHAR buf[64] = { 0 };
        DWORD n = pVerLanguageNameW(0x0409, buf, 64);
        CHECK(n > 0 && buf[0] != 0, "VerLanguageNameW valid failed n=%lu", (unsigned long)n);

        /* C8: 0x80000000 * sizeof(WCHAR) == 0 on i386 must NOT bypass tt_mem_writable */
        n = pVerLanguageNameW(0x0409, (LPWSTR)(uintptr_t)0x1000, 0x80000000u);
        CHECK(n == 0, "VerLanguageNameW(unmapped, 0x80000000) returned %lu (want 0)", (unsigned long)n);
    }

    if (pVerFindFileW) {
        /* C9: *plen = 0x80000000 with unmapped dst must NOT wrap *plen * 2 to 0 and memcpy 0xFFFFFFFE */
        UINT curLen = 0x80000000u, dstLen = 0x80000000u;
        DWORD r = pVerFindFileW(0, L"no_such_478_file.dll", L"C:\\windows", L"C:\\app478",
                                (LPWSTR)(uintptr_t)0x1000, &curLen,
                                (LPWSTR)(uintptr_t)0x1000, &dstLen);
        CHECK((r & 4u) != 0, "VerFindFileW unmapped+0x80000000 missing VFF_BUFFTOOSMALL r=%#lx", (unsigned long)r);
        CHECK(curLen > 0 && curLen < 1024 && dstLen > 0 && dstLen < 1024,
              "VerFindFileW lengths unexpected cur=%u dst=%u", curLen, dstLen);
    }
    FreeLibrary(hver);
}

/* 3. WinINet: InternetGetConnectedStateExW 0x80000000 zero-wrap bypass (C10) */
static void test_wininet(void)
{
    HMODULE hinet = LoadLibraryA("wininet.dll");
    CHECK(hinet != NULL, "LoadLibrary(wininet.dll) failed");
    if (!hinet) return;

    typedef BOOL (WINAPI *igcsew_t)(DWORD *, LPWSTR, DWORD, DWORD);
    igcsew_t pIGCSEW = (igcsew_t)GetProcAddress(hinet, "InternetGetConnectedStateExW");
    CHECK(pIGCSEW != NULL, "InternetGetConnectedStateExW missing");
    if (pIGCSEW) {
        DWORD flags = 0;
        SetLastError(0);
        BOOL ok = pIGCSEW(&flags, (LPWSTR)(uintptr_t)0x1000, 0x80000000u, 0);
        CHECK(!ok, "InternetGetConnectedStateExW(unmapped, 0x80000000) unexpectedly succeeded");
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER,
              "InternetGetConnectedStateExW err=%lu (want ERROR_INVALID_PARAMETER)", (unsigned long)GetLastError());
    }
    FreeLibrary(hinet);
}

/* 4. User32: Get/SetClassLong* & Get/SetWindowLongPtr* signed int overflow (C6, C7) */
static LRESULT CALLBACK dummy_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

static void test_user32_extra(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = dummy_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Hardening478Cls";
    wc.cbClsExtra = 16;
    wc.cbWndExtra = 16;
    ATOM atom = RegisterClassW(&wc);
    CHECK(atom != 0, "RegisterClassW failed err=%lu", (unsigned long)GetLastError());
    if (!atom) return;

    HWND hwnd = CreateWindowExW(0, L"Hardening478Cls", L"t478", 0, 0, 0, 10, 10,
                                HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW failed err=%lu", (unsigned long)GetLastError());
    if (hwnd) {
        /* Valid offsets work */
        SetLastError(0);
        SetClassLongW(hwnd, 0, 0x11223344);
        CHECK(GetClassLongW(hwnd, 0) == 0x11223344u, "GetClassLongW(0) mismatch");

        SetLastError(0);
        SetWindowLongPtrW(hwnd, 0, (LONG_PTR)0x55667788);
        CHECK(GetWindowLongPtrW(hwnd, 0) == (LONG_PTR)0x55667788, "GetWindowLongPtrW(0) mismatch");

        /* C6: signed int overflow idx + size wrapping negative */
        int bad_idxs[] = { 0x7FFFFFFC, 0x7FFFFFF8, INT_MAX };
        for (size_t i = 0; i < sizeof(bad_idxs) / sizeof(bad_idxs[0]); i++) {
            int idx = bad_idxs[i];
            SetLastError(0);
            DWORD cr = GetClassLongW(hwnd, idx);
            CHECK(cr == 0 && GetLastError() == ERROR_INVALID_INDEX,
                  "GetClassLongW(%#x) -> %#lx err=%lu", idx, (unsigned long)cr, (unsigned long)GetLastError());

            SetLastError(0);
            cr = SetClassLongW(hwnd, idx, 0x1234);
            CHECK(cr == 0 && GetLastError() == ERROR_INVALID_INDEX,
                  "SetClassLongW(%#x) -> %#lx err=%lu", idx, (unsigned long)cr, (unsigned long)GetLastError());

            /* C7: GetWindowLongPtrW / SetWindowLongPtrW signed int overflow */
            SetLastError(0);
            LONG_PTR wr = GetWindowLongPtrW(hwnd, idx);
            CHECK(wr == 0 && GetLastError() == ERROR_INVALID_INDEX,
                  "GetWindowLongPtrW(%#x) -> %lld err=%lu", idx, (long long)wr, (unsigned long)GetLastError());

            SetLastError(0);
            wr = SetWindowLongPtrW(hwnd, idx, 0x1234);
            CHECK(wr == 0 && GetLastError() == ERROR_INVALID_INDEX,
                  "SetWindowLongPtrW(%#x) -> %lld err=%lu", idx, (long long)wr, (unsigned long)GetLastError());
        }

        /* Ensure valid slot 0 was NOT clobbered */
        CHECK(GetClassLongW(hwnd, 0) == 0x11223344u, "class extra clobbered");
        CHECK(GetWindowLongPtrW(hwnd, 0) == (LONG_PTR)0x55667788, "wnd extra clobbered");

        DestroyWindow(hwnd);
    }
    UnregisterClassW(L"Hardening478Cls", wc.hInstance);
}

/* 5. MMIO: mmioWrite signed LONG overflow (C12) */
static void test_mmio(void)
{
    HMODULE hwinmm = LoadLibraryA("winmm.dll");
    CHECK(hwinmm != NULL, "LoadLibrary(winmm.dll) failed");
    if (!hwinmm) return;

    typedef HMMIO (WINAPI *opena_t)(LPSTR, LPMMIOINFO, DWORD);
    typedef LONG (WINAPI *write_t)(HMMIO, const char *, LONG);
    typedef MMRESULT (WINAPI *close_t)(HMMIO, UINT);
    opena_t pOpen = (opena_t)GetProcAddress(hwinmm, "mmioOpenA");
    write_t pWrite = (write_t)GetProcAddress(hwinmm, "mmioWrite");
    close_t pClose = (close_t)GetProcAddress(hwinmm, "mmioClose");
    CHECK(pOpen && pWrite && pClose, "mmio exports missing");

    if (pOpen && pWrite && pClose) {
        MMIOINFO mi;
        memset(&mi, 0, sizeof(mi));
        mi.fccIOProc = FOURCC_MEM;
        mi.cchBuffer = 64;
        mi.adwInfo[0] = 64;
        HMMIO h = pOpen(NULL, &mi, MMIO_READWRITE | MMIO_CREATE);
        CHECK(h != NULL, "mmioOpenA(MEM) failed");
        if (h) {
            char data[16] = "0123456789abcdef";
            CHECK(pWrite(h, data, 16) == 16, "mmioWrite initial 16 failed");
            /* pos=16, n=INT_MAX -> pos + n overflows signed LONG */
            CHECK(pWrite(h, data, INT_MAX) == -1, "mmioWrite(INT_MAX) did not fail");
            CHECK(pWrite(h, data, -1) == -1, "mmioWrite(-1) did not fail");
            CHECK(pWrite(h, data, 8) == 8, "mmioWrite after rejected overflow failed");
            pClose(h, 0);
        }
    }
    FreeLibrary(hwinmm);
}

/* 6. GDI: CreateDIBSection overflow dimensions (C14) */
static void test_gdi_dib(void)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    /* stride = 0x40000, h = 0x8000 -> stride * h = 0x80000000 (> INT32_MAX, wraps signed long on i386) */
    void *bits = (void *)(uintptr_t)0xdeadbeef;
    bi.bmiHeader.biWidth = 0x10000;
    bi.bmiHeader.biHeight = 0x8000;
    SetLastError(0);
    HBITMAP hb = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(hb == NULL && bits == NULL, "CreateDIBSection(0x10000 x 0x8000 x 32bpp) unexpectedly succeeded");

    /* Valid 16x16 DIB still works */
    bi.bmiHeader.biWidth = 16;
    bi.bmiHeader.biHeight = 16;
    hb = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(hb != NULL && bits != NULL, "CreateDIBSection(16x16) failed err=%lu", (unsigned long)GetLastError());
    if (hb) DeleteObject(hb);
}

/* 7. Codepage: CharToOemBuffA/W overflow (C16) */
static void test_codepage(void)
{
    char dst[32] = { 0 };
    const char src[] = "hello";
    const WCHAR wsrc[] = L"hello";

    CHECK(CharToOemBuffA(src, dst, 6) && strcmp(dst, "hello") == 0, "CharToOemBuffA valid failed");

    SetLastError(0);
    CHECK(!CharToOemBuffA(src, dst, 0x80000001u), "CharToOemBuffA(0x80000001) unexpectedly succeeded");
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER,
          "CharToOemBuffA overflow err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!CharToOemBuffW(wsrc, dst, 0x30000000u), "CharToOemBuffW(0x30000000) unexpectedly succeeded");
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER,
          "CharToOemBuffW overflow err=%lu", (unsigned long)GetLastError());
}

/* 8. Crypt32 ASN.1: d_u32_value / d_i32_value / der_int LP64 parity (LP64-1) & kpi_flatten (C3) */
static void test_crypt_asn1_and_kpi(void)
{
    /* X509_BASIC_CONSTRAINTS2 = (LPCSTR)15 */
    /* Valid: SEQUENCE { BOOLEAN TRUE, INTEGER 3 } */
    const BYTE bc_ok[] = { 0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x03 };
    CERT_BASIC_CONSTRAINTS2_INFO info;
    DWORD cb = sizeof(info);
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, bc_ok, sizeof(bc_ok),
                              0, NULL, &info, &cb),
          "decode valid BASIC_CONSTRAINTS2 failed err=%#lx", (unsigned long)GetLastError());
    CHECK(info.fCA && info.fPathLenConstraint && info.dwPathLenConstraint == 3,
          "valid BASIC_CONSTRAINTS2 values wrong (%d,%d,%lu)",
          info.fCA, info.fPathLenConstraint, (unsigned long)info.dwPathLenConstraint);

    /* Valid 5-byte unsigned 32-bit positive INTEGER: 0x80000005 (00 80 00 00 05) */
    const BYTE bc_u32_hi[] = { 0x30, 0x0A, 0x01, 0x01, 0xFF, 0x02, 0x05, 0x00, 0x80, 0x00, 0x00, 0x05 };
    memset(&info, 0, sizeof(info));
    cb = sizeof(info);
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, bc_u32_hi, sizeof(bc_u32_hi),
                              0, NULL, &info, &cb),
          "decode 5-byte u32 BASIC_CONSTRAINTS2 failed err=%#lx", (unsigned long)GetLastError());
    CHECK(info.fPathLenConstraint && info.dwPathLenConstraint == 0x80000005u,
          "5-byte u32 pathLen mismatch: got %#lx", (unsigned long)info.dwPathLenConstraint);

    /* Re-encode 0x80000005u via der_int and verify it stays positive on both i386 and x64 */
    BYTE enc_buf[64];
    DWORD enc_cb = sizeof(enc_buf);
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &info, 0, NULL, enc_buf, &enc_cb),
          "encode 0x80000005 BASIC_CONSTRAINTS2 failed err=%#lx", (unsigned long)GetLastError());
    memset(&info, 0, sizeof(info));
    cb = sizeof(info);
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, enc_buf, enc_cb,
                              0, NULL, &info, &cb) && info.dwPathLenConstraint == 0x80000005u,
          "roundtrip 0x80000005 BASIC_CONSTRAINTS2 failed (got %#lx err=%#lx)",
          (unsigned long)info.dwPathLenConstraint, (unsigned long)GetLastError());

    /* Oversized 5-byte INTEGER: 0x100000003 (01 00 00 00 03) MUST fail with CRYPT_E_ASN1_LARGE */
    const BYTE bc_ovf[] = { 0x30, 0x0A, 0x01, 0x01, 0xFF, 0x02, 0x05, 0x01, 0x00, 0x00, 0x00, 0x03 };
    cb = sizeof(info);
    SetLastError(0);
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, bc_ovf, sizeof(bc_ovf),
                               0, NULL, &info, &cb),
          "5-byte 0x100000003 BASIC_CONSTRAINTS2 unexpectedly succeeded (truncated to %#lx)",
          (unsigned long)info.dwPathLenConstraint);
    CHECK(GetLastError() == (DWORD)CRYPT_E_ASN1_LARGE,
          "5-byte 0x100000003 err=%#lx (want CRYPT_E_ASN1_LARGE %#lx)",
          (unsigned long)GetLastError(), (unsigned long)CRYPT_E_ASN1_LARGE);

    /* Win11 26100 (79582d34a / wave_1010_sweep61_63): dwPathLenConstraint is encoded/decoded as a signed 32-bit
     * INTEGER, so -1 (02 01 FF) decodes back to 0xFFFFFFFFu; a 5-byte negative INTEGER still fails CRYPT_E_ASN1_LARGE. */
    const BYTE bc_neg[] = { 0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0xFF };
    memset(&info, 0, sizeof(info));
    cb = sizeof(info);
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, bc_neg, sizeof(bc_neg),
                              0, NULL, &info, &cb) && info.fPathLenConstraint && info.dwPathLenConstraint == 0xFFFFFFFFu,
          "signed -1 pathLen decode failed (got %#lx err=%#lx)",
          (unsigned long)info.dwPathLenConstraint, (unsigned long)GetLastError());
    const BYTE bc_neg5[] = { 0x30, 0x0A, 0x01, 0x01, 0xFF, 0x02, 0x05, 0xFF, 0x7F, 0xFF, 0xFF, 0xFF };
    cb = sizeof(info);
    SetLastError(0);
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, bc_neg5, sizeof(bc_neg5),
                               0, NULL, &info, &cb),
          "5-byte negative pathLen unexpectedly succeeded");
    CHECK(GetLastError() == (DWORD)CRYPT_E_ASN1_LARGE,
          "5-byte negative pathLen err=%#lx", (unsigned long)GetLastError());

    /* X509_INTEGER 5-byte rejection */
    const BYTE int5[] = { 0x02, 0x05, 0x01, 0x00, 0x00, 0x00, 0x01 };
    int iv = 0;
    cb = sizeof(iv);
    SetLastError(0);
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, int5, sizeof(int5), 0, NULL, &iv, &cb),
          "5-byte X509_INTEGER unexpectedly succeeded");
    CHECK(GetLastError() == (DWORD)CRYPT_E_ASN1_LARGE,
          "5-byte X509_INTEGER err=%#lx", (unsigned long)GetLastError());

    /* C3: kpi_flatten with huge cProvParam & NULL rgProvParam */
    /* Minimal self-signed cert? No, use a synthetic CERT_CONTEXT or skip if store create needs real cert.
     * Instead, create a valid encoded cert via CertCreateSelfSignCertificate or skip if unavailable. */
    HCERTSTORE hStore = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(hStore != NULL, "CertOpenStore(MEMORY) failed");
    if (hStore) {
        /* Build a minimal valid DER X.509 cert via CryptEncodeObjectEx */
        CERT_INFO ci;
        memset(&ci, 0, sizeof(ci));
        BYTE sn[4] = { 1, 2, 3, 4 };
        ci.dwVersion = 2;
        ci.SerialNumber.cbData = 4; ci.SerialNumber.pbData = sn;
        ci.SignatureAlgorithm.pszObjId = (LPSTR)"1.2.840.113549.1.1.11";
        BYTE dn_der[64]; DWORD dn_cb = sizeof(dn_der);
        /* Use CertStrToNameA for Issuer/Subject */
        if (CertStrToNameA(X509_ASN_ENCODING, "CN=Test478", CERT_X500_NAME_STR, NULL, dn_der, &dn_cb, NULL)) {
            ci.Issuer.cbData = dn_cb; ci.Issuer.pbData = dn_der;
            ci.Subject.cbData = dn_cb; ci.Subject.pbData = dn_der;
            ci.NotBefore.dwLowDateTime = 1; ci.NotBefore.dwHighDateTime = 0x01d00000;
            ci.NotAfter.dwLowDateTime = 1; ci.NotAfter.dwHighDateTime = 0x01f00000;
            BYTE pk[4] = { 0x30, 0x00 };
            ci.SubjectPublicKeyInfo.Algorithm.pszObjId = (LPSTR)"1.2.840.113549.1.1.1";
            ci.SubjectPublicKeyInfo.PublicKey.cbData = 2; ci.SubjectPublicKeyInfo.PublicKey.pbData = pk;
            BYTE tbs[512]; DWORD tbs_cb = sizeof(tbs);
            if (CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, &ci, 0, NULL, tbs, &tbs_cb)) {
                CERT_SIGNED_CONTENT_INFO sci;
                memset(&sci, 0, sizeof(sci));
                sci.ToBeSigned.cbData = tbs_cb; sci.ToBeSigned.pbData = tbs;
                sci.SignatureAlgorithm.pszObjId = (LPSTR)"1.2.840.113549.1.1.11";
                BYTE sig[4] = { 1, 2, 3, 4 };
                sci.Signature.cbData = 4; sci.Signature.pbData = sig;
                BYTE cert_der[1024]; DWORD cert_cb = sizeof(cert_der);
                if (CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CERT, &sci, 0, NULL, cert_der, &cert_cb)) {
                    PCCERT_CONTEXT cc = CertCreateCertificateContext(X509_ASN_ENCODING, cert_der, cert_cb);
                    CHECK(cc != NULL, "CertCreateCertificateContext failed");
                    if (cc) {
                        CRYPT_KEY_PROV_INFO kpi;
                        memset(&kpi, 0, sizeof(kpi));
                        kpi.cProvParam = 0x20000000u;
                        kpi.rgProvParam = NULL;
                        SetLastError(0);
                        CHECK(!CertSetCertificateContextProperty(cc, CERT_KEY_PROV_INFO_PROP_ID, 0, &kpi),
                              "kpi_flatten huge cProvParam unexpectedly succeeded");
                        /* Also test overflow with non-NULL rgProvParam pointer (cProvParam * 16 wraps on i386) */
                        CRYPT_KEY_PROV_PARAM dummy_param = { 0, NULL, 0, 0 };
                        kpi.cProvParam = 0x20000001u;
                        kpi.rgProvParam = &dummy_param;
                        SetLastError(0);
                        CHECK(!CertSetCertificateContextProperty(cc, CERT_KEY_PROV_INFO_PROP_ID, 0, &kpi),
                              "kpi_flatten mul-overflow cProvParam unexpectedly succeeded");
                        CertFreeCertificateContext(cc);
                    }
                }
            }
        }
        CertCloseStore(hStore, 0);
    }
}

/* 9. MSVCRT: __doserrno() 4-byte TLS ABI (LP64-2) */
static void test_msvcrt_doserrno(void)
{
    HMODULE hcrt = LoadLibraryA("msvcrt.dll");
    CHECK(hcrt != NULL, "LoadLibrary(msvcrt.dll) failed");
    if (!hcrt) return;

    typedef uint32_t *(__cdecl *doserrno_t)(void);
    typedef int (__cdecl *get_doserrno_t)(uint32_t *);
    typedef int (__cdecl *set_doserrno_t)(uint32_t);
    doserrno_t pDoserrno = (doserrno_t)GetProcAddress(hcrt, "__doserrno");
    get_doserrno_t pGet = (get_doserrno_t)GetProcAddress(hcrt, "_get_doserrno");
    set_doserrno_t pSet = (set_doserrno_t)GetProcAddress(hcrt, "_set_doserrno");
    CHECK(pDoserrno != NULL, "__doserrno missing");
    if (pDoserrno) {
        uint32_t *slot = pDoserrno();
        CHECK(slot != NULL, "__doserrno() returned NULL");
        if (slot) {
            if (pSet) CHECK(pSet(0x12345678u) == 0, "_set_doserrno failed");
            else *slot = 0x12345678u;
            CHECK(*slot == 0x12345678u, "*__doserrno()=%#x (want 0x12345678)", *slot);

            *slot = 0xCAFEBABEu;
            if (pGet) {
                uint32_t got = 0;
                CHECK(pGet(&got) == 0 && got == 0xCAFEBABEu,
                      "_get_doserrno got=%#x (want 0xCAFEBABE)", got);
            }
            *slot = 0;
        }
    }
    FreeLibrary(hcrt);
}

/* 10. CryptNet: CertDllVerifyRevocation cContext overflow (H1) */
static void test_cryptnet(void)
{
    HMODULE hcn = LoadLibraryA("cryptnet.dll");
    CHECK(hcn != NULL, "LoadLibrary(cryptnet.dll) failed");
    if (!hcn) return;

    typedef BOOL (WINAPI *verify_rev_t)(DWORD, DWORD, DWORD, void **, DWORD, void *, CERT_REVOCATION_STATUS *);
    verify_rev_t pVerify = (verify_rev_t)GetProcAddress(hcn, "CertDllVerifyRevocation");
    CHECK(pVerify != NULL, "CertDllVerifyRevocation missing");
    if (pVerify) {
        CERT_REVOCATION_STATUS st;
        memset(&st, 0, sizeof(st));
        st.cbSize = sizeof(st);
        SetLastError(0);
        BOOL ok = pVerify(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE,
                          0x40000000u, (void **)(uintptr_t)0x1000, 0, NULL, &st);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "CertDllVerifyRevocation(0x40000000) ok=%d err=%lu", ok, (unsigned long)GetLastError());
    }
    FreeLibrary(hcn);
}

/* 11. UpDown: UDM_SETACCEL huge wParam probe & cap (H10) */
static void test_updown(void)
{
    InitCommonControls();
    HWND hud = CreateWindowExW(0, L"msctls_updown32", L"", 0, 0, 0, 20, 20,
                               HWND_MESSAGE, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hud != NULL, "CreateWindowExW(msctls_updown32) failed err=%lu", (unsigned long)GetLastError());
    if (hud) {
        UDACCEL got[4];
        CHECK(SendMessageW(hud, UDM_GETACCEL, 4, (LPARAM)got) == 3, "UDM_GETACCEL default count != 3");
        LRESULT r = SendMessageW(hud, UDM_SETACCEL, (WPARAM)0x20000000u, (LPARAM)(uintptr_t)0x1000);
        CHECK(r == FALSE, "UDM_SETACCEL(0x20000000, unmapped) returned %lld (want FALSE)", (long long)r);
        UDACCEL acc = { 1, 2 };
        CHECK(SendMessageW(hud, UDM_SETACCEL, 1, (LPARAM)&acc) == TRUE, "UDM_SETACCEL valid failed");
        CHECK(SendMessageW(hud, UDM_GETACCEL, 4, (LPARAM)got) == 1 && got[0].nSec == 1 && got[0].nInc == 2,
              "UDM_GETACCEL after set mismatch");
        DestroyWindow(hud);
    }
}

/* 12. Propsys: PropVariantToUInt32Vector i386 mul-overflow (H9) */
static void test_propsys(void)
{
    HMODULE hps = LoadLibraryA("propsys.dll");
    CHECK(hps != NULL, "LoadLibrary(propsys.dll) failed");
    if (!hps) return;

    typedef HRESULT (WINAPI *pv2u32v_t)(const void *, ULONG *, ULONG, ULONG *);
    pv2u32v_t pFn = (pv2u32v_t)GetProcAddress(hps, "PropVariantToUInt32Vector");
    CHECK(pFn != NULL, "PropVariantToUInt32Vector missing");
    if (pFn) {
        struct {
            WORD vt, r1, r2, r3;
            ULONG cElems;
            ULONG *pElems;
        } pv;
        memset(&pv, 0, sizeof(pv));
        ULONG vals[2] = { 11, 22 };
        ULONG out[2] = { 0, 0 };
        ULONG got = 0;
        pv.vt = 0x1000 /* VT_VECTOR */ | 19 /* VT_UI4 */;
        pv.cElems = 2;
        pv.pElems = vals;
        CHECK(pFn(&pv, out, 2, &got) == S_OK && got == 2 && out[0] == 11 && out[1] == 22,
              "PropVariantToUInt32Vector valid failed");

#if !defined(__x86_64__)
        /* On i386: 0x40000000 * sizeof(ULONG) wraps to 0; must reject with E_INVALIDARG */
        pv.cElems = 0x40000000u;
        got = 99;
        HRESULT hr = pFn(&pv, out, 0x40000000u, &got);
        CHECK(hr == E_INVALIDARG && got == 0,
              "PropVariantToUInt32Vector(0x40000000) hr=%#lx got=%lu", (unsigned long)hr, (unsigned long)got);
#endif
    }
    FreeLibrary(hps);
}

int main(void)
{
    test_dpapi();
    test_version();
    test_wininet();
    test_user32_extra();
    test_mmio();
    test_gdi_dib();
    test_codepage();
    test_crypt_asn1_and_kpi();
    test_msvcrt_doserrno();
    test_cryptnet();
    test_updown();
    test_propsys();

    if (failures == 0) {
        printf("HARDENING_OVF_LP64_478 OK\n");
        return 0;
    }
    printf("HARDENING_OVF_LP64_478 FAILED (%d failures)\n", failures);
    return 1;
}
