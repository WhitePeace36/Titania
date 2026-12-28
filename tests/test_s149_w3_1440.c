/*
 * Sweep 149 W3 + S148-OPEN-16 Win11 26100 parity & end-to-end contract test:
 *   1. crypt32 / crypt_asn1: S149-OPEN-6 (truncated high-tag DER -> CRYPT_E_ASN1_EOD) &
 *                            S148-OPEN-16 (CertControlStore(SK_MEMORY, RESYNC) -> FALSE/120)
 *   2. cldapi (p3_kernel_sat): S149-OPEN-13 (CfGetPlaceholderInfo regular/bad-class -> 0x80070001 + lifecycle)
 *   3. wofutil (p3_kernel_sat): S149-OPEN-14 (WofWimAddEntry missing -> 0x80070002; WofSetFileDataLocation -> 0x80070158 + roundtrip)
 *   4. feclient (p3_nobuiltin_a): S149-OPEN-15 (EfsClientOpenFileRaw missing+bad-flags -> 5; EdpDplUpgradePinInfo -> 0x80070032)
 *   5. msv1_0 (p2_security_ext): S149-OPEN-16 (LsaApCallPackageUntrusted NULL/unknown -> 0xC000000D, proto_status=0 + happy paths)
 *   6. tdh: S149-OPEN-17 (TdhEnumerateProviderFieldInformation bad field_type -> 50 before lookup; CRIM v3.1 vs v5.1/XML)
 *   7. winscard: S149-OPEN-18 (SCardGetReaderDeviceInstanceIdW/A(0) -> ERROR_INVALID_HANDLE(6) + reader lifecycle)
 *   8. mpr: S149-OPEN-19 (WNetGetPropertyTextW/A & WNetDirectoryNotifyW/A -> ERROR_NOT_SUPPORTED(50))
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

static void make_temp_dir(WCHAR *out, size_t cap)
{
    WCHAR base[MAX_PATH];
    GetTempPathW(MAX_PATH, base);
    _snwprintf(out, cap, L"%ls\\s149_w3_%lu_%lu", base, (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    CreateDirectoryW(out, NULL);
}

static void test_crypt32_asn1(void)
{
    /* Happy-path X509_BASIC_CONSTRAINTS2 encode/decode roundtrip */
    CERT_BASIC_CONSTRAINTS2_INFO bc = { TRUE, TRUE, 3 };
    BYTE *enc = NULL;
    DWORD enc_len = 0;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc,
                              CRYPT_ENCODE_ALLOC_FLAG, NULL, &enc, &enc_len) && enc && enc_len > 0,
          "CryptEncodeObjectEx(X509_BASIC_CONSTRAINTS2) failed gle=0x%lx", (unsigned long)GetLastError());
    if (enc) {
        CERT_BASIC_CONSTRAINTS2_INFO *dec = NULL;
        DWORD dec_len = 0;
        CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, enc, enc_len,
                                  CRYPT_DECODE_ALLOC_FLAG, NULL, &dec, &dec_len) && dec &&
              dec->fCA == TRUE && dec->fPathLenConstraint == TRUE && dec->dwPathLenConstraint == 3,
              "CryptDecodeObjectEx(X509_BASIC_CONSTRAINTS2) roundtrip gle=0x%lx", (unsigned long)GetLastError());
        if (dec) LocalFree(dec);
        LocalFree(enc);
    }

    /* S149-OPEN-6: truncated high-tag DER -> CRYPT_E_ASN1_EOD (0x80093102), NOT CRYPT_E_ASN1_BADTAG */
    const BYTE trunc_hi1[4] = { 0xFF, 0xFF, 0xFF, 0xFF };
    const BYTE trunc_hi2[2] = { 0xFF, 0x80 };
    const BYTE trunc_hi3[1] = { 0x1F };
    const BYTE done_hi[3]   = { 0xFF, 0x1F, 0x00 };
    const BYTE wrong_tag[3] = { 0x04, 0x01, 0x00 };
    void *outp = NULL;
    DWORD outl = 0;

    SetLastError(0x13572468);
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, trunc_hi1, sizeof(trunc_hi1),
                               CRYPT_DECODE_ALLOC_FLAG, NULL, &outp, &outl) &&
          GetLastError() == (DWORD)0x80093102u,
          "CryptDecodeObjectEx({FF,FF,FF,FF}) gle=0x%08lx (want 0x80093102)", (unsigned long)GetLastError());
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, trunc_hi2, sizeof(trunc_hi2),
                               CRYPT_DECODE_ALLOC_FLAG, NULL, &outp, &outl) &&
          GetLastError() == (DWORD)0x80093102u,
          "CryptDecodeObjectEx({FF,80}) gle=0x%08lx", (unsigned long)GetLastError());
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, trunc_hi3, sizeof(trunc_hi3),
                               CRYPT_DECODE_ALLOC_FLAG, NULL, &outp, &outl) &&
          GetLastError() == (DWORD)0x80093102u,
          "CryptDecodeObjectEx({1F}) gle=0x%08lx", (unsigned long)GetLastError());
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, done_hi, sizeof(done_hi),
                               CRYPT_DECODE_ALLOC_FLAG, NULL, &outp, &outl) &&
          GetLastError() == (DWORD)0x8009310Bu,
          "CryptDecodeObjectEx({FF,1F,00}) gle=0x%08lx (want BADTAG)", (unsigned long)GetLastError());
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, wrong_tag, sizeof(wrong_tag),
                               CRYPT_DECODE_ALLOC_FLAG, NULL, &outp, &outl) &&
          GetLastError() == (DWORD)0x8009310Bu,
          "CryptDecodeObjectEx({04,01,00}) gle=0x%08lx (want BADTAG)", (unsigned long)GetLastError());

    /* Sibling: CertCreateCertificateContext on truncated high-tag DER -> CRYPT_E_ASN1_EOD */
    CHECK(!CertCreateCertificateContext(X509_ASN_ENCODING, trunc_hi1, sizeof(trunc_hi1)) &&
          GetLastError() == (DWORD)0x80093102u,
          "CertCreateCertificateContext({FF,FF,FF,FF}) gle=0x%08lx", (unsigned long)GetLastError());
    CHECK(!CertCreateCertificateContext(X509_ASN_ENCODING, done_hi, sizeof(done_hi)) &&
          GetLastError() == (DWORD)0x8009310Bu,
          "CertCreateCertificateContext({FF,1F,00}) gle=0x%08lx", (unsigned long)GetLastError());

    /* S148-OPEN-16: CertControlStore(SK_MEMORY, CERT_STORE_CTRL_RESYNC) -> FALSE / ERROR_CALL_NOT_IMPLEMENTED */
    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(mem != NULL, "CertOpenStore(MEMORY)");
    if (mem) {
        SetLastError(0);
        CHECK(!CertControlStore(mem, 0, CERT_STORE_CTRL_RESYNC, NULL) &&
              GetLastError() == ERROR_CALL_NOT_IMPLEMENTED,
              "CertControlStore(MEMORY, RESYNC) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!CertControlStore(mem, 0, CERT_STORE_CTRL_COMMIT, NULL) &&
              GetLastError() == ERROR_CALL_NOT_IMPLEMENTED,
              "CertControlStore(MEMORY, COMMIT) gle=%lu", (unsigned long)GetLastError());
        CHECK(!CertControlStore(NULL, 0, CERT_STORE_CTRL_RESYNC, NULL) &&
              GetLastError() == ERROR_INVALID_HANDLE,
              "CertControlStore(NULL, RESYNC) gle=%lu", (unsigned long)GetLastError());

        /* Collection containing SK_MEMORY sibling (and system ROOT store with host_root_store) must still RESYNC/COMMIT */
        HCERTSTORE coll = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
        CHECK(coll != NULL, "CertOpenStore(COLLECTION)");
        if (coll) {
            CHECK(CertAddStoreToCollection(coll, mem, 0, 0), "CertAddStoreToCollection(mem)");
            CHECK(CertControlStore(coll, 0, CERT_STORE_CTRL_RESYNC, NULL),
                  "CertControlStore(COLLECTION+MEMORY, RESYNC) gle=%lu", (unsigned long)GetLastError());
            CHECK(CertControlStore(coll, 0, CERT_STORE_CTRL_COMMIT, NULL),
                  "CertControlStore(COLLECTION+MEMORY, COMMIT) gle=%lu", (unsigned long)GetLastError());
            CHECK(CertCloseStore(coll, 0), "CertCloseStore(COLLECTION)");
        }
        HCERTSTORE root = CertOpenSystemStoreW(0, L"ROOT");
        CHECK(root != NULL, "CertOpenSystemStoreW(ROOT)");
        if (root) {
            CHECK(CertControlStore(root, 0, CERT_STORE_CTRL_RESYNC, NULL),
                  "CertControlStore(ROOT, RESYNC) gle=%lu", (unsigned long)GetLastError());
            CHECK(CertCloseStore(root, 0), "CertCloseStore(ROOT)");
        }
        CHECK(CertCloseStore(mem, 0), "CertCloseStore(MEMORY)");
    }
}

static void test_cldapi_wofutil(const WCHAR *tdir)
{
    /* S149-OPEN-13: cldapi.dll */
    HMODULE hcf = LoadLibraryW(L"cldapi.dll");
    CHECK(hcf != NULL, "LoadLibrary(cldapi.dll)");
    if (hcf) {
        typedef HRESULT (WINAPI *pOpenOp)(const WCHAR *, DWORD, HANDLE *);
        typedef void (WINAPI *pClose)(HANDLE);
        typedef HRESULT (WINAPI *pInfo)(HANDLE, DWORD, void *, DWORD, DWORD *);
        typedef HRESULT (WINAPI *pConv)(HANDLE, const void *, DWORD, DWORD, LONGLONG *, void *);
        typedef HRESULT (WINAPI *pRev)(HANDLE, DWORD, void *);
        pOpenOp fOpen = (pOpenOp)(void *)GetProcAddress(hcf, "CfOpenFileWithOplock");
        pClose fClose = (pClose)(void *)GetProcAddress(hcf, "CfCloseHandle");
        pInfo fInfo = (pInfo)(void *)GetProcAddress(hcf, "CfGetPlaceholderInfo");
        pConv fConv = (pConv)(void *)GetProcAddress(hcf, "CfConvertToPlaceholder");
        pRev fRev = (pRev)(void *)GetProcAddress(hcf, "CfRevertPlaceholder");
        CHECK(fOpen && fClose && fInfo && fConv && fRev, "cldapi exports");
        if (fOpen && fClose && fInfo && fConv && fRev) {
            WCHAR p[MAX_PATH];
            _snwprintf(p, MAX_PATH, L"%ls\\cf149.dat", tdir);
            HANDLE f = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            if (f != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(f, "cloud", 5, &w, NULL); CloseHandle(f); }

            HANDLE ph = INVALID_HANDLE_VALUE;
            CHECK(fOpen(NULL, 0, &ph) == (HRESULT)0x8007007Bu, "CfOpenFileWithOplock(NULL)");
            CHECK(fOpen(L"", 0, &ph) == (HRESULT)0x8007007Bu, "CfOpenFileWithOplock(empty)");
            CHECK(fOpen(p, 0x02, &ph) == S_OK && ph != INVALID_HANDLE_VALUE, "CfOpenFileWithOplock(ok)");
            if (ph != INVALID_HANDLE_VALUE) {
                BYTE ibuf[128] = { 0 };
                DWORD retl = 0;
                CHECK(fInfo(INVALID_HANDLE_VALUE, 0, ibuf, sizeof(ibuf), &retl) == (HRESULT)0x80070006u,
                      "CfGetPlaceholderInfo(INVALID_HANDLE)");
                CHECK(fInfo(ph, 0, ibuf, sizeof(ibuf), &retl) == (HRESULT)0x80070001u,
                      "CfGetPlaceholderInfo(regular, 0) -> 0x80070001");
                CHECK(fInfo(ph, 99, ibuf, sizeof(ibuf), &retl) == (HRESULT)0x80070001u,
                      "CfGetPlaceholderInfo(regular, 99) -> 0x80070001");

                /* Full placeholder lifecycle */
                const char id[] = "s149-cf-id";
                LONGLONG usn = 0;
                CHECK(fConv(ph, id, (DWORD)sizeof(id), 1, &usn, NULL) == S_OK, "CfConvertToPlaceholder");
                CHECK(fInfo(ph, 0, ibuf, sizeof(ibuf), &retl) == S_OK && retl == 28 + sizeof(id) &&
                      memcmp(ibuf + 28, id, sizeof(id)) == 0, "CfGetPlaceholderInfo after convert");
                CHECK(fInfo(ph, 99, ibuf, sizeof(ibuf), &retl) == E_INVALIDARG,
                      "CfGetPlaceholderInfo(placeholder, bad class 99) -> E_INVALIDARG");
                CHECK(fRev(ph, 0, NULL) == S_OK, "CfRevertPlaceholder");
                CHECK(fInfo(ph, 0, ibuf, sizeof(ibuf), &retl) == (HRESULT)0x80070001u,
                      "CfGetPlaceholderInfo after revert -> 0x80070001");
                fClose(ph);
            }
            DeleteFileW(p);
        }
        FreeLibrary(hcf);
    }

    /* S149-OPEN-14: wofutil.dll */
    HMODULE hwof = LoadLibraryW(L"wofutil.dll");
    CHECK(hwof != NULL, "LoadLibrary(wofutil.dll)");
    if (hwof) {
        typedef HRESULT (WINAPI *pAdd)(const WCHAR *, const WCHAR *, DWORD, DWORD, ULONGLONG *);
        typedef HRESULT (WINAPI *pRem)(const WCHAR *, ULONGLONG);
        typedef HRESULT (WINAPI *pSet)(HANDLE, ULONG, void *, ULONG);
        typedef HRESULT (WINAPI *pIsExt)(const WCHAR *, BOOL *, ULONG *, void *, ULONG *);
        pAdd fAdd = (pAdd)(void *)GetProcAddress(hwof, "WofWimAddEntry");
        pRem fRem = (pRem)(void *)GetProcAddress(hwof, "WofWimRemoveEntry");
        pSet fSet = (pSet)(void *)GetProcAddress(hwof, "WofSetFileDataLocation");
        pIsExt fIsExt = (pIsExt)(void *)GetProcAddress(hwof, "WofIsExternalFile");
        CHECK(fAdd && fRem && fSet && fIsExt, "wofutil exports");
        if (fAdd && fRem && fSet && fIsExt) {
            WCHAR miss_wim[MAX_PATH], real_wim[MAX_PATH], tiny_f[MAX_PATH], big_f[MAX_PATH];
            _snwprintf(miss_wim, MAX_PATH, L"%ls\\no_such_149.wim", tdir);
            _snwprintf(real_wim, MAX_PATH, L"%ls\\ok_149.wim", tdir);
            _snwprintf(tiny_f, MAX_PATH, L"%ls\\tiny149.bin", tdir);
            _snwprintf(big_f, MAX_PATH, L"%ls\\big149.bin", tdir);

            ULONGLONG dsid = 77;
            CHECK(fAdd(L"C:\\", miss_wim, 1, 1, &dsid) == (HRESULT)0x80070002u && dsid == 0,
                  "WofWimAddEntry(missing) -> 0x80070002");

            HANDLE hw = CreateFileW(real_wim, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            if (hw != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hw, "MSWIM\0\0\0", 8, &w, NULL); CloseHandle(hw); }
            CHECK(fAdd(L"C:\\", real_wim, 1, 1, &dsid) == S_OK && dsid > 0, "WofWimAddEntry(existing)");
            CHECK(fRem(L"C:\\", dsid) == S_OK, "WofWimRemoveEntry(existing)");
            CHECK(fRem(L"C:\\", dsid) == (HRESULT)0x80070002u, "WofWimRemoveEntry(twice)");

            DWORD ci[2] = { 1 /* WOF_FILE_COMPRESSION_INFO_V1 */, 2 /* LZX */ };
            CHECK(fSet(INVALID_HANDLE_VALUE, 2, ci, sizeof(ci)) == (HRESULT)0x80070006u,
                  "WofSetFileDataLocation(INVALID_HANDLE)");

            HANDLE ht = CreateFileW(tiny_f, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
            if (ht != INVALID_HANDLE_VALUE) {
                DWORD w = 0; WriteFile(ht, "wof149", 6, &w, NULL);
                CHECK(fSet(ht, 2, ci, 0xFFFFFFFCu) == (HRESULT)0x80070158u,
                      "WofSetFileDataLocation(tiny, overflow len) -> 0x80070158");
                CHECK(fSet(ht, 2, ci, sizeof(ci)) == (HRESULT)0x80070158u,
                      "WofSetFileDataLocation(tiny, 8) -> 0x80070158");
                CHECK(fSet(ht, 2, ci, 4) == E_INVALIDARG, "WofSetFileDataLocation(len<8) -> E_INVALIDARG");
                CloseHandle(ht);
            }

            HANDLE hb = CreateFileW(big_f, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
            if (hb != INVALID_HANDLE_VALUE) {
                BYTE page[8192]; memset(page, 'A', sizeof(page));
                DWORD w = 0; WriteFile(hb, page, sizeof(page), &w, NULL);
                CHECK(fSet(hb, 2, ci, sizeof(ci)) == S_OK, "WofSetFileDataLocation(8KB, V1)");
                BOOL ext = FALSE; ULONG prov = 0, blen = sizeof(ci);
                DWORD out_ci[2] = { 0, 0 };
                CHECK(fIsExt(big_f, &ext, &prov, out_ci, &blen) == S_OK && ext == TRUE && prov == 2 &&
                      out_ci[0] == 1 && out_ci[1] == 2, "WofIsExternalFile reads back V1");
                CloseHandle(hb);
            }
            DeleteFileW(real_wim);
            DeleteFileW(tiny_f);
            DeleteFileW(big_f);
        }
        FreeLibrary(hwof);
    }
}

static void test_feclient(const WCHAR *tdir)
{
    /* S149-OPEN-15: feclient.dll */
    HMODULE hfe = LoadLibraryW(L"feclient.dll");
    CHECK(hfe != NULL, "LoadLibrary(feclient.dll)");
    if (!hfe) return;

    typedef DWORD (WINAPI *pOpenRaw)(const WCHAR *, ULONG, void **);
    typedef void (WINAPI *pCloseRaw)(void *);
    typedef HRESULT (WINAPI *pUpdPin)(const void *, const void *, DWORD, DWORD);
    pOpenRaw fOpen = (pOpenRaw)(void *)GetProcAddress(hfe, "EfsClientOpenFileRaw");
    pCloseRaw fClose = (pCloseRaw)(void *)GetProcAddress(hfe, "EfsClientCloseFileRaw");
    pUpdPin fPin = (pUpdPin)(void *)GetProcAddress(hfe, "EdpDplUpgradePinInfo");
    CHECK(fOpen && fClose && fPin, "feclient exports");
    if (fOpen && fClose && fPin) {
        WCHAR miss[MAX_PATH], okf[MAX_PATH];
        _snwprintf(miss, MAX_PATH, L"%ls\\no_such_efs149.dat", tdir);
        _snwprintf(okf, MAX_PATH, L"%ls\\ok_efs149.dat", tdir);
        void *ctx = (void *)(uintptr_t)1;

        CHECK(fOpen(NULL, 0, &ctx) == ERROR_INVALID_PARAMETER && ctx == NULL, "EfsClientOpenFileRaw(NULL path)");
        CHECK(fOpen(miss, 0, NULL) == ERROR_INVALID_PARAMETER, "EfsClientOpenFileRaw(NULL out)");
        CHECK(fOpen(miss, 0, &ctx) == ERROR_ACCESS_DENIED && ctx == NULL, "EfsClientOpenFileRaw(missing, 0) -> 5");
        CHECK(fOpen(miss, 0x8000u, &ctx) == ERROR_ACCESS_DENIED && ctx == NULL,
              "EfsClientOpenFileRaw(missing, 0x8000) -> 5");

        /* Happy-path import + export + bad-flags on existing file */
        HANDLE hf = CreateFileW(okf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hf, "efs", 3, &w, NULL); CloseHandle(hf); }
        CHECK(fOpen(okf, 0x8000u, &ctx) == ERROR_INVALID_PARAMETER && ctx == NULL,
              "EfsClientOpenFileRaw(existing, 0x8000) -> 87");
        CHECK(fOpen(okf, 0, &ctx) == ERROR_SUCCESS && ctx != NULL, "EfsClientOpenFileRaw(existing, export)");
        if (ctx) { fClose(ctx); ctx = NULL; }
        DeleteFileW(okf);

        const BYTE pin[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        CHECK(fPin(NULL, NULL, 0, 0) == (HRESULT)0x80070032u, "EdpDplUpgradePinInfo(NULL) -> 0x80070032");
        CHECK(fPin(NULL, pin, sizeof(pin), 0) == (HRESULT)0x80070032u, "EdpDplUpgradePinInfo(pin) -> 0x80070032");
    }
    FreeLibrary(hfe);
}

static void test_msv1_0(void)
{
    /* S149-OPEN-16: msv1_0.dll */
    HMODULE hm = LoadLibraryA("msv1_0.dll");
    CHECK(hm != NULL, "LoadLibrary(msv1_0.dll)");
    if (!hm) return;

    typedef LONG (WINAPI *pCall_t)(void *, void *, void *, ULONG, void **, ULONG *, LONG *);
    pCall_t fUntr = (pCall_t)(void *)GetProcAddress(hm, "LsaApCallPackageUntrusted");
    pCall_t fCall = (pCall_t)(void *)GetProcAddress(hm, "LsaApCallPackage");
    CHECK(fUntr && fCall, "msv1_0 exports");
    if (fUntr && fCall) {
        void *rbuf = (void *)(uintptr_t)0xdead;
        ULONG rlen = 99;
        LONG pstat = (LONG)0xC00000BBu;

        LONG st = fUntr(NULL, NULL, NULL, 0, &rbuf, &rlen, &pstat);
        CHECK((ULONG)st == 0xC000000Du && pstat == 0 && rbuf == NULL && rlen == 0,
              "LsaApCallPackageUntrusted(NULL) st=0x%08lx pstat=0x%08lx", (unsigned long)st, (unsigned long)pstat);

        ULONG bad_msg = 999;
        pstat = (LONG)0xC00000BBu;
        st = fUntr(NULL, &bad_msg, NULL, sizeof(bad_msg), &rbuf, &rlen, &pstat);
        CHECK((ULONG)st == 0xC000000Du && pstat == 0,
              "LsaApCallPackageUntrusted(999) st=0x%08lx pstat=0x%08lx", (unsigned long)st, (unsigned long)pstat);

        pstat = -1;
        st = fCall(NULL, &bad_msg, NULL, sizeof(bad_msg), &rbuf, &rlen, &pstat);
        CHECK((ULONG)st == 0xC000000Du && pstat == 0,
              "LsaApCallPackage(999) st=0x%08lx pstat=0x%08lx", (unsigned long)st, (unsigned long)pstat);

        /* Happy-path MsV1_0Lm20ChallengeRequest (0) */
        ULONG req0 = 0;
        pstat = -1; rbuf = NULL; rlen = 0;
        st = fUntr(NULL, &req0, NULL, sizeof(req0), &rbuf, &rlen, &pstat);
        CHECK(st == 0 && pstat == 0 && rbuf != NULL && rlen == 12,
              "LsaApCallPackageUntrusted(Lm20Challenge) st=0x%08lx rlen=%lu", (unsigned long)st, (unsigned long)rlen);
    }
    FreeLibrary(hm);
}

static uint32_t append_wevt_wstr(BYTE *buf, uint32_t off, const WCHAR *s)
{
    uint32_t n = (uint32_t)wcslen(s) + 1;
    uint32_t sz = 4 + n * 2;
    memcpy(buf + off, &sz, 4);
    memcpy(buf + off + 4, s, n * 2);
    return off + sz;
}

static uint32_t build_crim_blob(BYTE *crim, const GUID *pg, uint16_t maj)
{
    memset(crim, 0, 256);
    uint32_t wevt_off = 36, dir_off = 56, keyw_off = 64, keyw_sz = 28;
    uint32_t s_kw = keyw_off + keyw_sz;
    uint32_t total = append_wevt_wstr(crim, s_kw, L"KW_S149");
    uint16_t minv = 1;
    uint32_t pn = 1, wsz = total - wevt_off, mid = 0xFFFFFFFFu, en = 1, unkn = 0, cnt = 1;
    uint64_t kv = 0x10ull;

    memcpy(crim + 0, "CRIM", 4);
    memcpy(crim + 4, &total, 4);
    memcpy(crim + 8, &maj, 2);
    memcpy(crim + 10, &minv, 2);
    memcpy(crim + 12, &pn, 4);
    memcpy(crim + 16, pg, 16);
    memcpy(crim + 32, &wevt_off, 4);

    memcpy(crim + wevt_off + 0, "WEVT", 4);
    memcpy(crim + wevt_off + 4, &wsz, 4);
    memcpy(crim + wevt_off + 8, &mid, 4);
    memcpy(crim + wevt_off + 12, &en, 4);
    memcpy(crim + wevt_off + 16, &unkn, 4);
    memcpy(crim + dir_off + 0, &keyw_off, 4);

    memcpy(crim + keyw_off + 0, "KEYW", 4);
    memcpy(crim + keyw_off + 4, &keyw_sz, 4);
    memcpy(crim + keyw_off + 8, &cnt, 4);
    memcpy(crim + keyw_off + 12, &kv, 8);
    memcpy(crim + keyw_off + 20, &mid, 4);
    memcpy(crim + keyw_off + 24, &s_kw, 4);
    return total;
}

static void test_tdh(void)
{
    /* S149-OPEN-17: tdh.dll */
    HMODULE htdh = LoadLibraryA("tdh.dll");
    CHECK(htdh != NULL, "LoadLibrary(tdh.dll)");
    if (!htdh) return;

    typedef ULONG (WINAPI *pLoad_t)(const void *, ULONG);
    typedef ULONG (WINAPI *pEnumF_t)(GUID *, ULONG, void *, ULONG *);
    typedef ULONG (WINAPI *pQueryF_t)(GUID *, ULONGLONG, ULONG, void *, ULONG *);
    pLoad_t fLoad = (pLoad_t)(void *)GetProcAddress(htdh, "TdhLoadManifestFromMemory");
    pLoad_t fUnload = (pLoad_t)(void *)GetProcAddress(htdh, "TdhUnloadManifestFromMemory");
    pEnumF_t fEnum = (pEnumF_t)(void *)GetProcAddress(htdh, "TdhEnumerateProviderFieldInformation");
    pQueryF_t fQuery = (pQueryF_t)(void *)GetProcAddress(htdh, "TdhQueryProviderFieldInformation");
    CHECK(fLoad && fUnload && fEnum && fQuery, "tdh exports");
    if (fLoad && fUnload && fEnum && fQuery) {
        GUID unkn = { 0x99887766u, 0x5544u, 0x3322u, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        BYTE out[512];
        ULONG sz = sizeof(out);
        CHECK(fEnum(&unkn, 0, out, &sz) == ERROR_NOT_FOUND, "TdhEnum(unknown, 0) -> 1168");
        sz = sizeof(out);
        CHECK(fEnum(&unkn, 99, out, &sz) == ERROR_NOT_SUPPORTED,
              "TdhEnum(unknown, field_type=99) -> 50 (ERROR_NOT_SUPPORTED)");
        sz = sizeof(out);
        CHECK(fEnum(&unkn, 3, out, &sz) == ERROR_NOT_SUPPORTED, "TdhEnum(unknown, Task=3) -> 50");
        CHECK(fEnum(&unkn, 0, NULL, NULL) == ERROR_INVALID_PARAMETER, "TdhEnum(NULL size) -> 87");
        sz = sizeof(out);
        CHECK(fQuery(&unkn, 0x10ull, 0, out, &sz) == ERROR_NOT_FOUND, "TdhQuery(unknown) -> 1168");

        /* Invalid CRIM v5.1 and XML text -> ERROR_XML_PARSE_ERROR (1465); valid CRIM v3.1 -> roundtrip */
        GUID pg = { 0x11223344u, 0x5566u, 0x7788u, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x49 } };
        BYTE crim5[256], crim3[256];
        uint32_t c5 = build_crim_blob(crim5, &pg, 5);
        uint32_t c3 = build_crim_blob(crim3, &pg, 3);
        const char xml[] = "<instrumentationManifest/>";
        CHECK(fLoad(crim5, c5) == 1465u, "TdhLoadManifestFromMemory(CRIM v5.1) -> 1465");
        CHECK(fLoad(xml, (ULONG)sizeof(xml)) == 1465u, "TdhLoadManifestFromMemory(XML) -> 1465");
        CHECK(fLoad(crim3, c3) == ERROR_SUCCESS, "TdhLoadManifestFromMemory(CRIM v3.1) -> 0");

        sz = 0;
        CHECK(fEnum(&pg, 0, NULL, &sz) == ERROR_INSUFFICIENT_BUFFER && sz > 8, "TdhEnum(v3.1) size query");
        sz = sizeof(out);
        CHECK(fEnum(&pg, 0, out, &sz) == ERROR_SUCCESS, "TdhEnum(v3.1) fill");
        typedef struct { ULONG NameOffset; ULONG DescOffset; ULONGLONG Value; } FI_;
        typedef struct { ULONG Num; ULONG Type; FI_ Arr[1]; } FIA_;
        FIA_ *fia = (FIA_ *)out;
        CHECK(fia->Num == 1 && fia->Arr[0].Value == 0x10ull &&
              wcscmp((const WCHAR *)(out + fia->Arr[0].NameOffset), L"KW_S149") == 0,
              "TdhEnum(v3.1) entry");
        sz = sizeof(out);
        CHECK(fQuery(&pg, 0x10ull, 0, out, &sz) == ERROR_SUCCESS && fia->Num == 1, "TdhQuery(v3.1) hit");
        sz = sizeof(out);
        CHECK(fQuery(&pg, 0x8000ull, 0, out, &sz) == ERROR_NOT_FOUND, "TdhQuery(v3.1) miss");
        CHECK(fUnload(crim3, c3) == ERROR_SUCCESS, "TdhUnloadManifestFromMemory(v3.1)");
        sz = sizeof(out);
        CHECK(fEnum(&pg, 0, out, &sz) == ERROR_NOT_FOUND, "TdhEnum after unload -> 1168");
    }
    FreeLibrary(htdh);
}

static void test_winscard(void)
{
    /* S149-OPEN-18: winscard.dll */
    HMODULE hsc = LoadLibraryA("winscard.dll");
    CHECK(hsc != NULL, "LoadLibrary(winscard.dll)");
    if (!hsc) return;

    typedef ULONG_PTR SC_CTX;
    typedef LONG (WINAPI *pEst)(DWORD, const void *, const void *, SC_CTX *);
    typedef LONG (WINAPI *pRel)(SC_CTX);
    typedef LONG (WINAPI *pIntroW)(SC_CTX, LPCWSTR, LPCWSTR);
    typedef LONG (WINAPI *pForgetW)(SC_CTX, LPCWSTR);
    typedef LONG (WINAPI *pDevW)(SC_CTX, LPCWSTR, LPWSTR, LPDWORD);
    typedef LONG (WINAPI *pDevA)(SC_CTX, LPCSTR, LPSTR, LPDWORD);
    typedef LONG (WINAPI *pCtrl)(ULONG_PTR, DWORD, const void *, DWORD, void *, DWORD, LPDWORD);

    pEst fEst = (pEst)(void *)GetProcAddress(hsc, "SCardEstablishContext");
    pRel fRel = (pRel)(void *)GetProcAddress(hsc, "SCardReleaseContext");
    pIntroW fIntro = (pIntroW)(void *)GetProcAddress(hsc, "SCardIntroduceReaderW");
    pForgetW fForget = (pForgetW)(void *)GetProcAddress(hsc, "SCardForgetReaderW");
    pDevW fDevW = (pDevW)(void *)GetProcAddress(hsc, "SCardGetReaderDeviceInstanceIdW");
    pDevA fDevA = (pDevA)(void *)GetProcAddress(hsc, "SCardGetReaderDeviceInstanceIdA");
    pCtrl fCtrl = (pCtrl)(void *)GetProcAddress(hsc, "SCardControl");
    CHECK(fEst && fRel && fIntro && fForget && fDevW && fDevA && fCtrl, "winscard exports");
    if (fEst && fRel && fIntro && fForget && fDevW && fDevA && fCtrl) {
        WCHAR wbuf[64] = { 0 };
        char abuf[64] = { 0 };
        DWORD cch = 64;
        CHECK(fDevW(0, L"NoSuchReader", wbuf, &cch) == ERROR_INVALID_HANDLE,
              "SCardGetReaderDeviceInstanceIdW(0) -> ERROR_INVALID_HANDLE (6)");
        cch = 64;
        CHECK(fDevA(0, "NoSuchReader", abuf, &cch) == ERROR_INVALID_HANDLE,
              "SCardGetReaderDeviceInstanceIdA(0) -> ERROR_INVALID_HANDLE (6)");
        DWORD ret = 0;
        CHECK(fCtrl(0, 0x00313520u, NULL, 0, abuf, sizeof(abuf), &ret) == ERROR_INVALID_HANDLE,
              "SCardControl(0) -> ERROR_INVALID_HANDLE (6)");

        /* Full reader lifecycle with valid context */
        SC_CTX ctx = 0;
        CHECK(fEst(0, NULL, NULL, &ctx) == 0 && ctx != 0, "SCardEstablishContext");
        if (ctx) {
            cch = 64;
            CHECK((ULONG)fDevW(ctx, L"NoSuchReader", wbuf, &cch) == 0x80100009u,
                  "SCardGetReaderDeviceInstanceIdW(valid ctx, unknown) -> SCARD_E_UNKNOWN_READER");
            CHECK(fIntro(ctx, L"S149Reader", L"USB\\VID_1490&PID_0001\\0") == 0, "SCardIntroduceReaderW");
            cch = 64;
            CHECK(fDevW(ctx, L"S149Reader", wbuf, &cch) == 0 &&
                  wcscmp(wbuf, L"USB\\VID_1490&PID_0001\\0") == 0, "SCardGetReaderDeviceInstanceIdW(ok)");
            cch = 64;
            CHECK(fDevA(ctx, "S149Reader", abuf, &cch) == 0 &&
                  strcmp(abuf, "USB\\VID_1490&PID_0001\\0") == 0, "SCardGetReaderDeviceInstanceIdA(ok)");
            CHECK(fForget(ctx, L"S149Reader") == 0, "SCardForgetReaderW");
            CHECK(fRel(ctx) == 0, "SCardReleaseContext");
            cch = 64;
            CHECK((ULONG)fDevW(ctx, L"S149Reader", wbuf, &cch) == 0x80100003u,
                  "SCardGetReaderDeviceInstanceIdW(released ctx) -> SCARD_E_INVALID_HANDLE");
        }
    }
    FreeLibrary(hsc);
}

static void test_mpr(void)
{
    /* S149-OPEN-19: mpr.dll */
    HMODULE hmpr = LoadLibraryA("mpr.dll");
    CHECK(hmpr != NULL, "LoadLibrary(mpr.dll)");
    if (!hmpr) return;

    typedef DWORD (WINAPI *pPropW)(DWORD, DWORD, LPWSTR, LPWSTR, DWORD, DWORD);
    typedef DWORD (WINAPI *pPropA)(DWORD, DWORD, LPSTR, LPSTR, DWORD, DWORD);
    typedef DWORD (WINAPI *pDirW)(HWND, LPWSTR, DWORD);
    typedef DWORD (WINAPI *pDirA)(HWND, LPSTR, DWORD);
    typedef DWORD (WINAPI *pDlgW)(HWND, DWORD, DWORD, LPWSTR, DWORD);
    pPropW fPropW = (pPropW)(void *)GetProcAddress(hmpr, "WNetGetPropertyTextW");
    pPropA fPropA = (pPropA)(void *)GetProcAddress(hmpr, "WNetGetPropertyTextA");
    pDirW fDirW = (pDirW)(void *)GetProcAddress(hmpr, "WNetDirectoryNotifyW");
    pDirA fDirA = (pDirA)(void *)GetProcAddress(hmpr, "WNetDirectoryNotifyA");
    pDlgW fDlgW = (pDlgW)(void *)GetProcAddress(hmpr, "WNetPropertyDialogW");
    CHECK(fPropW && fPropA && fDirW && fDirA && fDlgW, "mpr exports");
    if (fPropW && fPropA && fDirW && fDirA && fDlgW) {
        WCHAR unc_w[] = L"\\\\filesrv\\share", btn_w[32] = { 0 }, dir_w[] = L"\\\\filesrv\\share\\d";
        char  unc_a[] = "\\\\filesrv\\share",  btn_a[32] = { 0 }, dir_a[] = "\\\\filesrv\\share\\d";

        CHECK(fPropW(1, 0, unc_w, btn_w, 32, 1) == ERROR_NOT_SUPPORTED && GetLastError() == ERROR_NOT_SUPPORTED,
              "WNetGetPropertyTextW(b1) -> 50");
        CHECK(fPropW(2, 0, unc_w, btn_w, 32, 1) == ERROR_NOT_SUPPORTED, "WNetGetPropertyTextW(b2) -> 50");
        CHECK(fPropW(1, 0, unc_w, btn_w, 2, 1) == ERROR_NOT_SUPPORTED, "WNetGetPropertyTextW(short) -> 50");
        CHECK(fPropA(1, 0, unc_a, btn_a, 32, 1) == ERROR_NOT_SUPPORTED && GetLastError() == ERROR_NOT_SUPPORTED,
              "WNetGetPropertyTextA(b1) -> 50");

        CHECK(fDirW(NULL, NULL, 1) == ERROR_NOT_SUPPORTED && GetLastError() == ERROR_NOT_SUPPORTED,
              "WNetDirectoryNotifyW(NULL) -> 50");
        CHECK(fDirW(NULL, dir_w, 0) == ERROR_NOT_SUPPORTED, "WNetDirectoryNotifyW(op0) -> 50");
        CHECK(fDirW(NULL, dir_w, 1) == ERROR_NOT_SUPPORTED, "WNetDirectoryNotifyW(op1) -> 50");
        CHECK(fDirA(NULL, dir_a, 1) == ERROR_NOT_SUPPORTED && GetLastError() == ERROR_NOT_SUPPORTED,
              "WNetDirectoryNotifyA(op1) -> 50");

        /* Win11 26100 (mpr_dir_dlg): WNetPropertyDialogW returns ERROR_NOT_SUPPORTED (50) */
        WCHAR loc_w[] = L"Q:\\local";
        CHECK(fDlgW(NULL, 1, 0, unc_w, 1) == ERROR_NOT_SUPPORTED, "WNetPropertyDialogW(UNC) -> 50");
        CHECK(fDlgW(NULL, 1, 0, loc_w, 1) == ERROR_NOT_SUPPORTED, "WNetPropertyDialogW(local) -> 50");
    }
    FreeLibrary(hmpr);
}

int main(void)
{
    WCHAR tdir[MAX_PATH];
    make_temp_dir(tdir, MAX_PATH);

    test_crypt32_asn1();
    test_cldapi_wofutil(tdir);
    test_feclient(tdir);
    test_msv1_0();
    test_tdh();
    test_winscard();
    test_mpr();

    RemoveDirectoryW(tdir);
    if (g_fail) {
        fprintf(stderr, "TEST_S149_W3_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_S149_W3_1440 OK (%d passed)\n", g_pass);
    return 0;
}
