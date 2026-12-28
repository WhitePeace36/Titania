/*
 * Regression test for Bug Hunt 20 Slice 5 Crypto/MSI P2 fixes (H20-S5-22..30):
 *   - H20-S5-22 (src/crypt32.cpp): <4 KiB stack buffers in read_unix()/read_handle() (>5 KiB store round-trip)
 *   - H20-S5-23 (src/crypt_asn1.cpp): CryptDecodeObjectEx 2048 B stack_snap + heap fallback;
 *               CryptInstallOIDFunctionAddress n > 4096 uncapped (normal + BEFORE ordering + overflow guard)
 *   - H20-S5-24 (src/crypt_sip.cpp): CryptSIPRemoveSignedDataMsg 2048 B shift buffer (>3 KiB blob shift)
 *   - H20-S5-25 (src/crypto.cpp): SystemFunction040/041 (>2048 B AES & 3DES multi-chunk) +
 *               BCryptProcessMultiOperations (>2048 B multi-chunk hash)
 *   - H20-S5-26 (src/wintrust_cat.cpp): CryptCATAdminAcquireContext (heap-allocated catroot_paths/ensure_catroot_dirs)
 *   - H20-S5-27 (src/schannel.cpp): SslGetServerIdentity (<2048 B stack_buf + >2048 B heap_buf fallback)
 *   - H20-S5-28 (src/dssenh.cpp): CPEncrypt/CPDecrypt uncapped >1 GiB size queries, genuine DWORD overflow
 *               (0xFFFFFFF8 -> NTE_BAD_LEN), short-buffer rejection, and >16 MiB multi-chunk round-trip + hash
 *   - H20-S5-29 (src/msi_db.cpp): canonical_db_key() realpath(path, nullptr) on create + reopen
 *   - H20-S5-30 (src/msi_package.cpp): Package::log() >4096-char log line without truncation +
 *               act_ini clean_empty_ini >2048 B whitespace-only INI cleanup
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mssip.h>
#include <mscat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void make_temp_dir(WCHAR *out, DWORD cap)
{
    WCHAR tmp[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    _snwprintf(out, cap, L"%sh20_s5_sec_p2_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(out, NULL);
}

/* ================================================================ H20-S5-22: crypt32 read_unix/read_handle */

static void test_h20_s5_22_crypt32(const WCHAR *dir)
{
    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(mem != NULL, "H20-S5-22: CertOpenStore(MEMORY)");
    if (!mem) return;

    /* Create >6 KiB serialized store (16 distinct certs) so read_unix/read_handle cross multiple 2048 B chunks */
    for (int i = 0; i < 16; i++) {
        BYTE subj_der[32];
        char name[32];
        int nlen = sprintf(name, "CN=H20S522-Cert-%02d", i);
        DWORD cb = sizeof subj_der;
        CERT_NAME_BLOB nb = { 0, NULL };
        if (CertStrToNameA(X509_ASN_ENCODING, name, CERT_X500_NAME_STR, NULL, subj_der, &cb, NULL)) {
            nb.cbData = cb;
            nb.pbData = subj_der;
        }
        (void)nlen;
        /* Add a serialized blob via CertCreateCertificateContext with minimal valid DER TBS+Sig */
        BYTE der[420];
        /* Build valid minimal DER X.509 v1 cert using CryptEncodeObjectEx */
        CERT_INFO ci;
        memset(&ci, 0, sizeof ci);
        BYTE serial[4] = { 0x01, 0x02, 0x03, (BYTE)(i + 1) };
        ci.SerialNumber.cbData = sizeof serial;
        ci.SerialNumber.pbData = serial;
        ci.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
        ci.Issuer = nb;
        ci.Subject = nb;
        SYSTEMTIME st;
        memset(&st, 0, sizeof st);
        st.wYear = 2025; st.wMonth = 1; st.wDay = 1;
        SystemTimeToFileTime(&st, &ci.NotBefore);
        st.wYear = 2035;
        SystemTimeToFileTime(&st, &ci.NotAfter);
        BYTE pubkey[32];
        memset(pubkey, (BYTE)(0x50 + i), sizeof pubkey);
        ci.SubjectPublicKeyInfo.Algorithm.pszObjId = (LPSTR)szOID_RSA_RSA;
        ci.SubjectPublicKeyInfo.PublicKey.cbData = sizeof pubkey;
        ci.SubjectPublicKeyInfo.PublicKey.pbData = pubkey;

        DWORD tbs_cb = 0;
        BYTE *tbs = NULL;
        CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, &ci,
                                  CRYPT_ENCODE_ALLOC_FLAG, NULL, &tbs, &tbs_cb),
              "H20-S5-22: encode TBS %d gle=%lu", i, (unsigned long)GetLastError());
        if (!tbs) continue;

        CERT_SIGNED_CONTENT_INFO sci;
        memset(&sci, 0, sizeof sci);
        sci.ToBeSigned.cbData = tbs_cb;
        sci.ToBeSigned.pbData = tbs;
        sci.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
        BYTE sig[256];
        memset(sig, (BYTE)(0xA0 + i), sizeof sig);
        sci.Signature.cbData = sizeof sig;
        sci.Signature.pbData = sig;

        DWORD cert_cb = sizeof der;
        BYTE *cert_buf = NULL;
        BOOL enc_ok = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CERT, &sci,
                                          CRYPT_ENCODE_ALLOC_FLAG, NULL, &cert_buf, &cert_cb);
        LocalFree(tbs);
        CHECK(enc_ok && cert_buf && cert_cb > 300, "H20-S5-22: encode cert %d cb=%lu", i, (unsigned long)cert_cb);
        if (enc_ok && cert_buf) {
            CHECK(CertAddEncodedCertificateToStore(mem, X509_ASN_ENCODING, cert_buf, cert_cb,
                                                   CERT_STORE_ADD_ALWAYS, NULL),
                  "H20-S5-22: add cert %d gle=%lu", i, (unsigned long)GetLastError());
            LocalFree(cert_buf);
        }
    }

    WCHAR sst[MAX_PATH];
    _snwprintf(sst, MAX_PATH, L"%s\\store22.sst", dir);
    HANDLE hf = CreateFileW(sst, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "H20-S5-22: CreateFile sst");
    if (hf != INVALID_HANDLE_VALUE) {
        CHECK(CertSaveStore(mem, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                            CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_FILE, hf, 0),
              "H20-S5-22: CertSaveStore gle=%lu", (unsigned long)GetLastError());
        DWORD fsz = GetFileSize(hf, NULL);
        CHECK(fsz > 5000, "H20-S5-22: saved store size=%lu > 5000", (unsigned long)fsz);

        /* Exercise read_handle() */
        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
        HCERTSTORE hst = CertOpenStore(CERT_STORE_PROV_FILE, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                       0, CERT_STORE_READONLY_FLAG, hf);
        CHECK(hst != NULL, "H20-S5-22: CertOpenStore(FILE) gle=%lu", (unsigned long)GetLastError());
        if (hst) {
            int cnt = 0;
            PCCERT_CONTEXT c = NULL;
            while ((c = CertEnumCertificatesInStore(hst, c)) != NULL) cnt++;
            CHECK(cnt == 16, "H20-S5-22: FILE store cert count=%d expected 16", cnt);
            CertCloseStore(hst, 0);
        }
        CloseHandle(hf);

        /* Exercise read_unix() */
        HCERTSTORE ust = CertOpenStore(CERT_STORE_PROV_FILENAME_W, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                       0, CERT_STORE_READONLY_FLAG, sst);
        CHECK(ust != NULL, "H20-S5-22: CertOpenStore(FILENAME_W) gle=%lu", (unsigned long)GetLastError());
        if (ust) {
            int cnt = 0;
            PCCERT_CONTEXT c = NULL;
            while ((c = CertEnumCertificatesInStore(ust, c)) != NULL) cnt++;
            CHECK(cnt == 16, "H20-S5-22: FILENAME_W store cert count=%d expected 16", cnt);
            CertCloseStore(ust, 0);
        }
        DeleteFileW(sst);
    }
    CertCloseStore(mem, 0);
}

/* ================================================================ H20-S5-23: crypt_asn1 */

static void test_h20_s5_23_crypt_asn1(void)
{
    /* 1. CryptInstallOIDFunctionAddress with n = 5000 (> old 4096 artificial cap) */
    const DWORD N = 5000u;
    CRYPT_OID_FUNC_ENTRY *entries = (CRYPT_OID_FUNC_ENTRY *)calloc(N, sizeof(CRYPT_OID_FUNC_ENTRY));
    char (*oids)[48] = (char (*)[48])calloc(N, sizeof(*oids));
    CHECK(entries && oids, "H20-S5-23: alloc 5000 OID entries");
    if (entries && oids) {
        for (DWORD i = 0; i < N; i++) {
            sprintf(oids[i], "1.3.6.1.4.1.99999.%lu", (unsigned long)i);
            entries[i].pszOID = oids[i];
            entries[i].pvFuncAddr = (void *)(uintptr_t)(0x100000u + i);
        }
        SetLastError(0);
        BOOL ok = CryptInstallOIDFunctionAddress(NULL, X509_ASN_ENCODING, "H20S523_Normal", N, entries, 0);
        CHECK(ok, "H20-S5-23: CryptInstallOIDFunctionAddress(n=5000) gle=0x%lx", (unsigned long)GetLastError());

        HCRYPTOIDFUNCSET hset = CryptInitOIDFunctionSet("H20S523_Normal", 0);
        CHECK(hset != NULL, "H20-S5-23: CryptInitOIDFunctionSet");
        if (ok && hset) {
            DWORD check_idx[3] = { 0u, 4096u, 4999u };
            for (int k = 0; k < 3; k++) {
                void *fn = NULL;
                HCRYPTOIDFUNCADDR hfa = NULL;
                BOOL got = CryptGetOIDFunctionAddress(hset, X509_ASN_ENCODING, oids[check_idx[k]], 0, &fn, &hfa);
                CHECK(got && fn == (void *)(uintptr_t)(0x100000u + check_idx[k]),
                      "H20-S5-23: lookup idx=%lu got=%d fn=%p", (unsigned long)check_idx[k], got, fn);
                if (hfa) CryptFreeOIDFunctionAddress(hfa, 0);
            }
        }

        /* CRYPT_INSTALL_OID_FUNC_BEFORE_FLAG with n = 5000 + duplicate OID ordering check */
        entries[0].pszOID = "1.3.6.1.4.1.99998.1";
        entries[0].pvFuncAddr = (void *)(uintptr_t)0x200001u;
        entries[N - 1].pszOID = "1.3.6.1.4.1.99998.1";
        entries[N - 1].pvFuncAddr = (void *)(uintptr_t)0x200002u;
        SetLastError(0);
        ok = CryptInstallOIDFunctionAddress(NULL, X509_ASN_ENCODING, "H20S523_Before", N, entries,
                                            CRYPT_INSTALL_OID_FUNC_BEFORE_FLAG);
        CHECK(ok, "H20-S5-23: CryptInstallOIDFunctionAddress(BEFORE, n=5000) gle=0x%lx", (unsigned long)GetLastError());
        HCRYPTOIDFUNCSET hset_b = CryptInitOIDFunctionSet("H20S523_Before", 0);
        if (ok && hset_b) {
            void *fn = NULL;
            HCRYPTOIDFUNCADDR hfa = NULL;
            BOOL got = CryptGetOIDFunctionAddress(hset_b, X509_ASN_ENCODING, "1.3.6.1.4.1.99998.1", 0, &fn, &hfa);
            CHECK(got && fn == (void *)(uintptr_t)0x200002u,
                  "H20-S5-23: BEFORE order expected 0x200002 got %p", fn);
            if (hfa) CryptFreeOIDFunctionAddress(hfa, 0);

            fn = NULL; hfa = NULL;
            got = CryptGetOIDFunctionAddress(hset_b, X509_ASN_ENCODING, oids[4096], 0, &fn, &hfa);
            CHECK(got && fn == (void *)(uintptr_t)(0x100000u + 4096u),
                  "H20-S5-23: BEFORE lookup idx=4096 got=%d fn=%p", got, fn);
            if (hfa) CryptFreeOIDFunctionAddress(hfa, 0);
        }

        /* R1 regression: repeated n=1 appends (>4096 calls) stay O(N) via geometric capacity growth */
        BOOL rep_ok = TRUE;
        for (DWORD i = 0; i < N; i++) {
            CRYPT_OID_FUNC_ENTRY one = { oids[i], (void *)(uintptr_t)(0x300000u + i) };
            if (!CryptInstallOIDFunctionAddress(NULL, X509_ASN_ENCODING, "H20S523_Repeat1", 1, &one, 0)) {
                rep_ok = FALSE;
                break;
            }
        }
        CHECK(rep_ok, "H20-S5-23: 5000 repeated n=1 appends failed gle=0x%lx", (unsigned long)GetLastError());
        HCRYPTOIDFUNCSET hset_r = CryptInitOIDFunctionSet("H20S523_Repeat1", 0);
        if (rep_ok && hset_r) {
            DWORD ridx[3] = { 0u, 2500u, N - 1u };
            for (int k = 0; k < 3; k++) {
                void *fn = NULL; HCRYPTOIDFUNCADDR hfa = NULL;
                BOOL got = CryptGetOIDFunctionAddress(hset_r, X509_ASN_ENCODING, oids[ridx[k]], 0, &fn, &hfa);
                CHECK(got && fn == (void *)(uintptr_t)(0x300000u + ridx[k]),
                      "H20-S5-23: repeat1 lookup idx=%lu got=%d fn=%p", (unsigned long)ridx[k], got, fn);
                if (hfa) CryptFreeOIDFunctionAddress(hfa, 0);
            }
        }

        /* Overflow / unreadable count must fail cleanly with E_INVALIDARG */
        SetLastError(0);
        ok = CryptInstallOIDFunctionAddress(NULL, X509_ASN_ENCODING, "H20S523_Ovf", 0x40000000u, entries, 0);
        CHECK(!ok && GetLastError() == (DWORD)E_INVALIDARG,
              "H20-S5-23: overflow n=0x40000000 ok=%d gle=0x%lx", ok, (unsigned long)GetLastError());
    }
    free(oids);
    free(entries);

    /* 2. CryptDecodeObjectEx across 2048 B stack_snap / heap_snap threshold */
    const DWORD lens[2] = { 128u, 3500u };
    for (int t = 0; t < 2; t++) {
        BYTE *raw = (BYTE *)malloc(lens[t]);
        CHECK(raw != NULL, "H20-S5-23: malloc raw %lu", (unsigned long)lens[t]);
        if (!raw) continue;
        for (DWORD i = 0; i < lens[t]; i++) raw[i] = (BYTE)((i * 37u + 13u) & 0xFFu);
        CRYPT_DATA_BLOB in_blob = { lens[t], raw };
        BYTE *der = NULL;
        DWORD der_cb = 0;
        CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING, &in_blob,
                                  CRYPT_ENCODE_ALLOC_FLAG, NULL, &der, &der_cb),
              "H20-S5-23: encode OCTET_STRING %lu", (unsigned long)lens[t]);
        if (der) {
            CRYPT_DATA_BLOB *dec = NULL;
            DWORD dec_cb = 0;
            CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING, der, der_cb,
                                      CRYPT_DECODE_ALLOC_FLAG, NULL, &dec, &dec_cb),
                  "H20-S5-23: decode OCTET_STRING %lu gle=0x%lx", (unsigned long)lens[t], (unsigned long)GetLastError());
            if (dec) {
                CHECK(dec->cbData == lens[t] && memcmp(dec->pbData, raw, lens[t]) == 0,
                      "H20-S5-23: decode OCTET_STRING %lu mismatch", (unsigned long)lens[t]);
                LocalFree(dec);
            }
            LocalFree(der);
        }
        free(raw);
    }
}

/* ================================================================ H20-S5-24: crypt_sip */

static const GUID kGuidSipPe = { 0xc689aab8, 0x8e78, 0x11d0, { 0x8c, 0x47, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };

static void test_h20_s5_24_crypt_sip(const WCHAR *dir)
{
    WCHAR self_exe[MAX_PATH], pe_copy[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, self_exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "H20-S5-24: GetModuleFileNameW");
    _snwprintf(pe_copy, MAX_PATH, L"%s\\sip24.exe", dir);
    CHECK(CopyFileW(self_exe, pe_copy, FALSE), "H20-S5-24: CopyFileW gle=%lu", (unsigned long)GetLastError());

    SIP_SUBJECTINFO si;
    memset(&si, 0, sizeof si);
    si.cbSize = sizeof si;
    si.pgSubjectType = (GUID *)&kGuidSipPe;
    si.pwsFileName = pe_copy;
    si.DigestAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;

    BYTE sig0[512];
    BYTE *sig1 = (BYTE *)malloc(3200);
    BYTE *got = (BYTE *)malloc(3200);
    CHECK(sig1 && got, "H20-S5-24: alloc sig buffers");
    if (sig1 && got) {
        memset(sig0, 0x41, sizeof sig0);
        for (size_t i = 0; i < 3200; i++) sig1[i] = (BYTE)((i * 73u + 5u) & 0xFFu);

        DWORD idx0 = 99, idx1 = 99;
        CHECK(CryptSIPPutSignedDataMsg(&si, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &idx0, sizeof sig0, sig0) && idx0 == 0,
              "H20-S5-24: Put sig0 gle=0x%lx", (unsigned long)GetLastError());
        CHECK(CryptSIPPutSignedDataMsg(&si, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &idx1, 3200, sig1) && idx1 == 1,
              "H20-S5-24: Put sig1 gle=0x%lx", (unsigned long)GetLastError());

        /* Remove index 0 so 3200-byte sig1 shifts down across multiple 2048 B chunks */
        CHECK(CryptSIPRemoveSignedDataMsg(&si, 0),
              "H20-S5-24: Remove sig0 gle=0x%lx", (unsigned long)GetLastError());

        DWORD enc = 0, got_len = 3200;
        memset(got, 0, 3200);
        CHECK(CryptSIPGetSignedDataMsg(&si, &enc, 0, &got_len, got) && got_len == 3200 &&
              memcmp(got, sig1, 3200) == 0,
              "H20-S5-24: shifted sig1 mismatch len=%lu gle=0x%lx", (unsigned long)got_len, (unsigned long)GetLastError());
    }
    free(got);
    free(sig1);
    DeleteFileW(pe_copy);
}

/* ================================================================ H20-S5-25: crypto.cpp */

typedef LONG (WINAPI *pfn_SysFunc040)(void *, ULONG, ULONG);
typedef LONG (WINAPI *pfn_BCryptCreateMultiHash)(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE *, ULONG, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
typedef LONG (WINAPI *pfn_BCryptProcessMultiOperations)(BCRYPT_HANDLE, ULONG, PVOID, ULONG, ULONG);

struct MULTI_HASH_OP_ {
    ULONG iHash;
    ULONG hashOperation; /* 1=HASH_DATA, 2=FINISH_HASH */
    PUCHAR pbBuffer;
    ULONG cbBuffer;
};

static void test_h20_s5_25_crypto(void)
{
    /* 1. SystemFunction040 / SystemFunction041 across 2048 B boundary (AES 2064 B & 3DES 2056 B) */
    HMODULE adv = LoadLibraryW(L"advapi32.dll");
    pfn_SysFunc040 sf040 = adv ? (pfn_SysFunc040)(void *)GetProcAddress(adv, "SystemFunction040") : NULL;
    pfn_SysFunc040 sf041 = adv ? (pfn_SysFunc040)(void *)GetProcAddress(adv, "SystemFunction041") : NULL;
    CHECK(sf040 && sf041, "H20-S5-25: SystemFunction040/041 exports");
    if (sf040 && sf041) {
        const ULONG sizes[2] = { 2064u, 2056u };
        for (int t = 0; t < 2; t++) {
            BYTE *orig = (BYTE *)malloc(sizes[t]);
            BYTE *buf = (BYTE *)malloc(sizes[t]);
            CHECK(orig && buf, "H20-S5-25: alloc %lu", (unsigned long)sizes[t]);
            if (orig && buf) {
                for (ULONG i = 0; i < sizes[t]; i++) orig[i] = (BYTE)((i * 19u + 7u) & 0xFFu);
                memcpy(buf, orig, sizes[t]);
                LONG st = sf040(buf, sizes[t], 0);
                CHECK(st == 0 && memcmp(buf, orig, sizes[t]) != 0,
                      "H20-S5-25: SF040 len=%lu st=0x%lx", (unsigned long)sizes[t], (unsigned long)st);
                st = sf041(buf, sizes[t], 0);
                CHECK(st == 0 && memcmp(buf, orig, sizes[t]) == 0,
                      "H20-S5-25: SF041 len=%lu st=0x%lx", (unsigned long)sizes[t], (unsigned long)st);
            }
            free(buf);
            free(orig);
        }
    }

    /* 2. BCryptProcessMultiOperations hashing 5000 B (> 2048 B chunk) */
    HMODULE bc = LoadLibraryW(L"bcrypt.dll");
    pfn_BCryptCreateMultiHash pCreate = bc ? (pfn_BCryptCreateMultiHash)(void *)GetProcAddress(bc, "BCryptCreateMultiHash") : NULL;
    pfn_BCryptProcessMultiOperations pProc = bc ? (pfn_BCryptProcessMultiOperations)(void *)GetProcAddress(bc, "BCryptProcessMultiOperations") : NULL;
    CHECK(pCreate && pProc, "H20-S5-25: BCryptMultiHash exports");
    if (pCreate && pProc) {
        BCRYPT_ALG_HANDLE alg = NULL;
        CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0x00000040u /* BCRYPT_MULTI_FLAG */) == 0,
              "H20-S5-25: BCryptOpenAlgorithmProvider(SHA256|MULTI)");
        if (alg) {
            BCRYPT_HASH_HANDLE mh = NULL;
            CHECK(pCreate(alg, &mh, 2, NULL, 0, NULL, 0, 0) == 0 && mh,
                  "H20-S5-25: BCryptCreateMultiHash");
            BYTE *data = (BYTE *)malloc(5000);
            if (mh && data) {
                for (size_t i = 0; i < 5000; i++) data[i] = (BYTE)((i * 29u + 3u) & 0xFFu);
                BYTE d0[32] = { 0 }, d1[32] = { 0 }, ref[32] = { 0 };
                struct MULTI_HASH_OP_ ops[4] = {
                    { 0, 1, data, 5000 },
                    { 1, 1, data, 2500 },
                    { 1, 1, data + 2500, 2500 },
                    { 0, 2, d0, 32 }
                };
                CHECK(pProc(mh, 1, ops, sizeof ops, 0) == 0, "H20-S5-25: BCryptProcessMultiOperations batch 1");
                struct MULTI_HASH_OP_ fin1 = { 1, 2, d1, 32 };
                CHECK(pProc(mh, 1, &fin1, sizeof fin1, 0) == 0, "H20-S5-25: BCryptProcessMultiOperations fin1");

                BCRYPT_ALG_HANDLE alg1 = NULL;
                BCRYPT_HASH_HANDLE h1 = NULL;
                if (BCryptOpenAlgorithmProvider(&alg1, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0 &&
                    BCryptCreateHash(alg1, &h1, NULL, 0, NULL, 0, 0) == 0) {
                    BCryptHashData(h1, data, 5000, 0);
                    BCryptFinishHash(h1, ref, 32, 0);
                    BCryptDestroyHash(h1);
                }
                if (alg1) BCryptCloseAlgorithmProvider(alg1, 0);

                CHECK(memcmp(d0, ref, 32) == 0 && memcmp(d1, ref, 32) == 0,
                      "H20-S5-25: multi-hash 5000B SHA-256 matches reference");
            }
            free(data);
            if (mh) BCryptDestroyHash(mh);
            BCryptCloseAlgorithmProvider(alg, 0);
        }
    }
}

/* ================================================================ H20-S5-26: wintrust_cat */

static void test_h20_s5_26_wintrust_cat(void)
{
    static const GUID kDrvVerify = DRIVER_ACTION_VERIFY;
    HCATADMIN hca = NULL;
    CHECK(CryptCATAdminAcquireContext(&hca, &kDrvVerify, 0) && hca != NULL,
          "H20-S5-26: CryptCATAdminAcquireContext gle=0x%lx", (unsigned long)GetLastError());
    if (hca) {
        BYTE hash[20];
        memset(hash, 0x5A, sizeof hash);
        HCATINFO hci = CryptCATAdminEnumCatalogFromHash(hca, hash, sizeof hash, 0, NULL);
        if (hci) CryptCATAdminReleaseCatalogContext(hca, hci, 0);
        CHECK(CryptCATAdminReleaseContext(hca, 0), "H20-S5-26: CryptCATAdminReleaseContext");
    }
}

/* ================================================================ H20-S5-27: schannel SslGetServerIdentity */

typedef LONG (WINAPI *pfn_SslGetServerIdentity)(const BYTE *, DWORD, BYTE **, DWORD *, DWORD);

static DWORD build_client_hello(BYTE *buf, const char *sni, WORD pad_len)
{
    size_t sni_len = strlen(sni);
    WORD sni_ext_data_len = (WORD)(2 + 1 + 2 + sni_len);
    WORD ext_total = (WORD)(4 + sni_ext_data_len + (pad_len ? (4 + pad_len) : 0));
    /* Handshake body: version(2) + random(32) + sid_len(1) + cs_len(2)+cs(2) + comp_len(1)+comp(1) + ext_len(2) + exts */
    DWORD hs_body = 2 + 32 + 1 + 4 + 2 + 2 + ext_total;
    DWORD rec_len = 4 + hs_body;

    size_t p = 0;
    /* TLS record header */
    buf[p++] = 0x16; buf[p++] = 0x03; buf[p++] = 0x01;
    buf[p++] = (BYTE)(rec_len >> 8); buf[p++] = (BYTE)(rec_len & 0xFF);
    /* Handshake ClientHello header */
    buf[p++] = 0x01;
    buf[p++] = (BYTE)(hs_body >> 16); buf[p++] = (BYTE)(hs_body >> 8); buf[p++] = (BYTE)(hs_body & 0xFF);
    /* legacy_version + 32B random */
    buf[p++] = 0x03; buf[p++] = 0x03;
    memset(buf + p, 0x11, 32); p += 32;
    /* session_id len = 0 */
    buf[p++] = 0x00;
    /* cipher_suites: 1 suite */
    buf[p++] = 0x00; buf[p++] = 0x02; buf[p++] = 0x00; buf[p++] = 0x2F;
    /* compression_methods: 1 null */
    buf[p++] = 0x01; buf[p++] = 0x00;
    /* extensions length */
    buf[p++] = (BYTE)(ext_total >> 8); buf[p++] = (BYTE)(ext_total & 0xFF);
    /* optional padding extension (0x0015) placed BEFORE SNI so parser walks >2048 bytes */
    if (pad_len) {
        buf[p++] = 0x00; buf[p++] = 0x15;
        buf[p++] = (BYTE)(pad_len >> 8); buf[p++] = (BYTE)(pad_len & 0xFF);
        memset(buf + p, 0x00, pad_len); p += pad_len;
    }
    /* SNI extension (0x0000) */
    buf[p++] = 0x00; buf[p++] = 0x00;
    buf[p++] = (BYTE)(sni_ext_data_len >> 8); buf[p++] = (BYTE)(sni_ext_data_len & 0xFF);
    WORD list_len = (WORD)(1 + 2 + sni_len);
    buf[p++] = (BYTE)(list_len >> 8); buf[p++] = (BYTE)(list_len & 0xFF);
    buf[p++] = 0x00; /* host_name */
    buf[p++] = (BYTE)(sni_len >> 8); buf[p++] = (BYTE)(sni_len & 0xFF);
    memcpy(buf + p, sni, sni_len); p += sni_len;
    return (DWORD)p;
}

static void test_h20_s5_27_schannel(void)
{
    HMODULE sch = LoadLibraryW(L"schannel.dll");
    pfn_SslGetServerIdentity pGetSni = sch ? (pfn_SslGetServerIdentity)(void *)GetProcAddress(sch, "SslGetServerIdentity") : NULL;
    CHECK(pGetSni != NULL, "H20-S5-27: SslGetServerIdentity export");
    if (!pGetSni) return;

    const char *host = "h20-s5-27.example.test";
    BYTE *ch = (BYTE *)malloc(4096);
    CHECK(ch != NULL, "H20-S5-27: alloc ClientHello");
    if (ch) {
        /* Case 1: <2048 B (stack_buf path) */
        DWORD len1 = build_client_hello(ch, host, 0);
        BYTE *id1 = NULL; DWORD id1_len = 0;
        LONG st1 = pGetSni(ch, len1, &id1, &id1_len, 0);
        CHECK(st1 == 0 && id1 && id1_len == strlen(host) && memcmp(id1, host, id1_len) == 0,
              "H20-S5-27: small ClientHello (%lu B) st=0x%lx len=%lu", (unsigned long)len1, (unsigned long)st1, (unsigned long)id1_len);

        /* Case 2: >2048 B (heap_buf fallback path) */
        DWORD len2 = build_client_hello(ch, host, 2500);
        CHECK(len2 > 2500, "H20-S5-27: large ClientHello len=%lu", (unsigned long)len2);
        BYTE *id2 = NULL; DWORD id2_len = 0;
        LONG st2 = pGetSni(ch, len2, &id2, &id2_len, 0);
        CHECK(st2 == 0 && id2 && id2_len == strlen(host) && memcmp(id2, host, id2_len) == 0,
              "H20-S5-27: large ClientHello (%lu B) st=0x%lx len=%lu", (unsigned long)len2, (unsigned long)st2, (unsigned long)id2_len);
    }
    free(ch);
}

/* ================================================================ H20-S5-28: dssenh CPEncrypt/CPDecrypt */

typedef struct {
    DWORD Version;
    void *FuncVerifyImage;
    void *FuncReturnhWnd;
    DWORD dwProvType;
    BYTE *pbContextInfo;
    DWORD cbContextInfo;
    LPSTR pszProvName;
} VTABLE_PROV_STRUC_A_28;

typedef BOOL (WINAPI *pfn_CPAcquireContext28)(HCRYPTPROV *, CHAR *, DWORD, VTABLE_PROV_STRUC_A_28 *);
typedef BOOL (WINAPI *pfn_CPReleaseContext28)(HCRYPTPROV, DWORD);
typedef BOOL (WINAPI *pfn_CPGenKey28)(HCRYPTPROV, ALG_ID, DWORD, HCRYPTKEY *);
typedef BOOL (WINAPI *pfn_CPDestroyKey28)(HCRYPTPROV, HCRYPTKEY);
typedef BOOL (WINAPI *pfn_CPCreateHash28)(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *);
typedef BOOL (WINAPI *pfn_CPDestroyHash28)(HCRYPTPROV, HCRYPTHASH);
typedef BOOL (WINAPI *pfn_CPHashData28)(HCRYPTPROV, HCRYPTHASH, const BYTE *, DWORD, DWORD);
typedef BOOL (WINAPI *pfn_CPGetHashParam28)(HCRYPTPROV, HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *pfn_CPEncrypt28)(HCRYPTPROV, HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *pfn_CPDecrypt28)(HCRYPTPROV, HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *);

static void test_h20_s5_28_dssenh(void)
{
    HMODULE hmod = LoadLibraryW(L"dssenh.dll");
    CHECK(hmod != NULL, "H20-S5-28: LoadLibrary dssenh");
    if (!hmod) return;

    pfn_CPAcquireContext28 pAcq = (pfn_CPAcquireContext28)(void *)GetProcAddress(hmod, "CPAcquireContext");
    pfn_CPReleaseContext28 pRel = (pfn_CPReleaseContext28)(void *)GetProcAddress(hmod, "CPReleaseContext");
    pfn_CPGenKey28 pGen = (pfn_CPGenKey28)(void *)GetProcAddress(hmod, "CPGenKey");
    pfn_CPDestroyKey28 pDes = (pfn_CPDestroyKey28)(void *)GetProcAddress(hmod, "CPDestroyKey");
    pfn_CPCreateHash28 pCrHash = (pfn_CPCreateHash28)(void *)GetProcAddress(hmod, "CPCreateHash");
    pfn_CPDestroyHash28 pDesHash = (pfn_CPDestroyHash28)(void *)GetProcAddress(hmod, "CPDestroyHash");
    pfn_CPHashData28 pHashData = (pfn_CPHashData28)(void *)GetProcAddress(hmod, "CPHashData");
    pfn_CPGetHashParam28 pGetHash = (pfn_CPGetHashParam28)(void *)GetProcAddress(hmod, "CPGetHashParam");
    pfn_CPEncrypt28 pEnc = (pfn_CPEncrypt28)(void *)GetProcAddress(hmod, "CPEncrypt");
    pfn_CPDecrypt28 pDec = (pfn_CPDecrypt28)(void *)GetProcAddress(hmod, "CPDecrypt");
    CHECK(pAcq && pRel && pGen && pDes && pCrHash && pDesHash && pHashData && pGetHash && pEnc && pDec,
          "H20-S5-28: dssenh exports");
    if (!pAcq || !pRel || !pGen || !pDes || !pCrHash || !pDesHash || !pHashData || !pGetHash || !pEnc || !pDec) return;

    HCRYPTPROV prov = 0;
    VTABLE_PROV_STRUC_A_28 vt;
    memset(&vt, 0, sizeof vt);
    vt.Version = 3;
    vt.dwProvType = PROV_DSS_DH;
    CHECK(pAcq(&prov, NULL, CRYPT_VERIFYCONTEXT, &vt) && prov, "H20-S5-28: CPAcquireContext");
    if (!prov) return;

    HCRYPTKEY k3des = 0, krc4 = 0;
    CHECK(pGen(prov, CALG_3DES, 0, &k3des) && k3des, "H20-S5-28: CPGenKey 3DES");
    CHECK(pGen(prov, CALG_RC4, 0, &krc4) && krc4, "H20-S5-28: CPGenKey RC4");

    if (k3des) {
        /* 1. Uncapped >1 GiB & >2 GiB size queries (pbData == NULL) MUST succeed */
        DWORD sz = 0x40000000u;
        SetLastError(0);
        CHECK(pEnc(prov, k3des, 0, TRUE, 0, NULL, &sz, 0) && sz == 0x40000008u,
              "H20-S5-28: 3DES size query 1GiB sz=0x%lx gle=0x%lx", (unsigned long)sz, (unsigned long)GetLastError());

        sz = 0x80000000u;
        SetLastError(0);
        CHECK(pEnc(prov, k3des, 0, TRUE, 0, NULL, &sz, 0) && sz == 0x80000008u,
              "H20-S5-28: 3DES size query 2GiB sz=0x%lx gle=0x%lx", (unsigned long)sz, (unsigned long)GetLastError());

        /* 2. Genuine DWORD overflow (0xFFFFFFF8 + 8 > UINT32_MAX) MUST fail with NTE_BAD_LEN */
        sz = 0xFFFFFFF8u;
        SetLastError(0);
        CHECK(!pEnc(prov, k3des, 0, TRUE, 0, NULL, &sz, 0) && GetLastError() == (DWORD)NTE_BAD_LEN,
              "H20-S5-28: 3DES DWORD overflow gle=0x%lx", (unsigned long)GetLastError());

        /* 3. Short buffer with huge length fails cleanly with ERROR_INVALID_PARAMETER (not crash/OOM) */
        BYTE small_buf[64] = { 0 };
        sz = 0x40000000u;
        SetLastError(0);
        CHECK(!pEnc(prov, k3des, 0, TRUE, 0, small_buf, &sz, 0x40000010u) && GetLastError() == ERROR_INVALID_PARAMETER,
              "H20-S5-28: short buf CPEncrypt gle=0x%lx", (unsigned long)GetLastError());
        sz = 0x40000000u;
        SetLastError(0);
        CHECK(!pDec(prov, k3des, 0, TRUE, 0, small_buf, &sz) && GetLastError() == ERROR_INVALID_PARAMETER,
              "H20-S5-28: short buf CPDecrypt gle=0x%lx", (unsigned long)GetLastError());
    }

    if (krc4) {
        /* RC4 size query up to UINT32_MAX */
        DWORD sz = 0xFFFFFFFFu;
        SetLastError(0);
        CHECK(pEnc(prov, krc4, 0, TRUE, 0, NULL, &sz, 0) && sz == 0xFFFFFFFFu,
              "H20-S5-28: RC4 size query UINT32_MAX sz=0x%lx gle=0x%lx", (unsigned long)sz, (unsigned long)GetLastError());

        /* Multi-chunk (>16 MiB chunk boundary) encrypt + decrypt + simultaneous SHA-1 hash */
        const DWORD big_len = (17u << 20) + 37u;
        BYTE *buf = (BYTE *)VirtualAlloc(NULL, big_len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(buf != NULL, "H20-S5-28: VirtualAlloc 17MiB");
        if (buf) {
            for (DWORD i = 0; i < big_len; i += 4096u) buf[i] = (BYTE)((i >> 12) ^ 0xA5u);
            buf[0] = 0x12; buf[big_len - 1] = 0x34;

            HCRYPTHASH href = 0, henc = 0, hdec = 0;
            CHECK(pCrHash(prov, CALG_SHA1, 0, 0, &href) && pHashData(prov, href, buf, big_len, 0),
                  "H20-S5-28: ref hash");
            CHECK(pCrHash(prov, CALG_SHA1, 0, 0, &henc) && pCrHash(prov, CALG_SHA1, 0, 0, &hdec),
                  "H20-S5-28: enc/dec hashes");

            DWORD dlen = big_len;
            CHECK(pEnc(prov, krc4, henc, TRUE, 0, buf, &dlen, big_len) && dlen == big_len,
                  "H20-S5-28: 17MiB RC4 CPEncrypt gle=0x%lx", (unsigned long)GetLastError());
            CHECK(pDec(prov, krc4, hdec, TRUE, 0, buf, &dlen) && dlen == big_len,
                  "H20-S5-28: 17MiB RC4 CPDecrypt gle=0x%lx", (unsigned long)GetLastError());
            CHECK(buf[0] == 0x12 && buf[big_len - 1] == 0x34, "H20-S5-28: 17MiB boundary bytes");

            BYTE d_ref[20] = { 0 }, d_enc[20] = { 0 }, d_dec[20] = { 0 };
            DWORD hl = 20;
            CHECK(pGetHash(prov, href, HP_HASHVAL, d_ref, &hl, 0) && hl == 20, "H20-S5-28: get ref hash");
            hl = 20;
            CHECK(pGetHash(prov, henc, HP_HASHVAL, d_enc, &hl, 0) && hl == 20, "H20-S5-28: get enc hash");
            hl = 20;
            CHECK(pGetHash(prov, hdec, HP_HASHVAL, d_dec, &hl, 0) && hl == 20, "H20-S5-28: get dec hash");
            CHECK(memcmp(d_ref, d_enc, 20) == 0 && memcmp(d_ref, d_dec, 20) == 0,
                  "H20-S5-28: 17MiB simultaneous hash matches");

            if (href) pDesHash(prov, href);
            if (henc) pDesHash(prov, henc);
            if (hdec) pDesHash(prov, hdec);
            VirtualFree(buf, 0, MEM_RELEASE);
        }
    }

    if (k3des) pDes(prov, k3des);
    if (krc4) pDes(prov, krc4);
    pRel(prov, 0);
}

/* ================================================================ H20-S5-29 & H20-S5-30: msi_db & msi_package */

typedef UINT (WINAPI *pfn_MsiOpenDatabaseW)(LPCWSTR, LPCWSTR, DWORD *);
typedef UINT (WINAPI *pfn_MsiDatabaseCommit)(DWORD);
typedef UINT (WINAPI *pfn_MsiCloseHandle)(DWORD);
typedef UINT (WINAPI *pfn_MsiDatabaseOpenViewW)(DWORD, LPCWSTR, DWORD *);
typedef UINT (WINAPI *pfn_MsiViewExecute)(DWORD, DWORD);
typedef UINT (WINAPI *pfn_MsiViewClose)(DWORD);
typedef UINT (WINAPI *pfn_MsiEnableLogW)(DWORD, LPCWSTR, DWORD);
typedef UINT (WINAPI *pfn_MsiOpenPackageW)(LPCWSTR, DWORD *);
typedef UINT (WINAPI *pfn_MsiDoActionW)(DWORD, LPCWSTR);

static BOOL msi_exec_sql(pfn_MsiDatabaseOpenViewW pOpenV, pfn_MsiViewExecute pExec,
                         pfn_MsiViewClose pCloseV, pfn_MsiCloseHandle pCloseH,
                         DWORD db, const WCHAR *sql)
{
    DWORD view = 0;
    if (pOpenV(db, sql, &view) != 0) return FALSE;
    UINT r = pExec(view, 0);
    pCloseV(view);
    pCloseH(view);
    return r == 0;
}

static void test_h20_s5_29_30_msi(const WCHAR *dir)
{
    HMODULE msi = LoadLibraryW(L"msi.dll");
    CHECK(msi != NULL, "H20-S5-29/30: LoadLibrary msi.dll");
    if (!msi) return;

    pfn_MsiOpenDatabaseW pOpenDb = (pfn_MsiOpenDatabaseW)(void *)GetProcAddress(msi, "MsiOpenDatabaseW");
    pfn_MsiDatabaseCommit pCommit = (pfn_MsiDatabaseCommit)(void *)GetProcAddress(msi, "MsiDatabaseCommit");
    pfn_MsiCloseHandle pClose = (pfn_MsiCloseHandle)(void *)GetProcAddress(msi, "MsiCloseHandle");
    pfn_MsiDatabaseOpenViewW pOpenV = (pfn_MsiDatabaseOpenViewW)(void *)GetProcAddress(msi, "MsiDatabaseOpenViewW");
    pfn_MsiViewExecute pExec = (pfn_MsiViewExecute)(void *)GetProcAddress(msi, "MsiViewExecute");
    pfn_MsiViewClose pCloseV = (pfn_MsiViewClose)(void *)GetProcAddress(msi, "MsiViewClose");
    pfn_MsiEnableLogW pEnableLog = (pfn_MsiEnableLogW)(void *)GetProcAddress(msi, "MsiEnableLogW");
    pfn_MsiOpenPackageW pOpenPkg = (pfn_MsiOpenPackageW)(void *)GetProcAddress(msi, "MsiOpenPackageW");
    pfn_MsiDoActionW pDoAct = (pfn_MsiDoActionW)(void *)GetProcAddress(msi, "MsiDoActionW");
    CHECK(pOpenDb && pCommit && pClose && pOpenV && pExec && pCloseV && pEnableLog && pOpenPkg && pDoAct,
          "H20-S5-29/30: msi.dll exports");
    if (!pOpenDb || !pCommit || !pClose || !pOpenV || !pExec || !pCloseV || !pEnableLog || !pOpenPkg || !pDoAct) return;

    WCHAR db_path[MAX_PATH], log_path[MAX_PATH], ini_path[MAX_PATH];
    _snwprintf(db_path, MAX_PATH, L"%s\\h20s5.msi", dir);
    _snwprintf(log_path, MAX_PATH, L"%s\\h20s5.log", dir);
    _snwprintf(ini_path, MAX_PATH, L"%s\\empty30.ini", dir);
    DeleteFileW(db_path);
    DeleteFileW(log_path);
    DeleteFileW(ini_path);

    /* Create INI file with 1 key + >3000 bytes of trailing whitespace to test clean_empty_ini across 2048 B chunks */
    HANDLE hi = CreateFileW(ini_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hi != INVALID_HANDLE_VALUE, "H20-S5-30: CreateFile empty30.ini");
    if (hi != INVALID_HANDLE_VALUE) {
        const char *hdr = "[Sec]\r\nKey=Val\r\n";
        DWORD wr = 0;
        WriteFile(hi, hdr, (DWORD)strlen(hdr), &wr, NULL);
        char ws[3072];
        memset(ws, ' ', sizeof ws);
        ws[sizeof ws - 2] = '\r'; ws[sizeof ws - 1] = '\n';
        WriteFile(hi, ws, sizeof ws, &wr, NULL);
        CloseHandle(hi);
    }

    /* H20-S5-29: MsiOpenDatabaseW CREATE (non-existent path) + tables + commit + reopen (existing path) */
    DWORD db = 0;
    UINT r = pOpenDb(db_path, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &db);
    CHECK(r == 0 && db != 0, "H20-S5-29: MsiOpenDatabaseW CREATE r=%u", r);
    if (r == 0 && db) {
        CHECK(msi_exec_sql(pOpenV, pExec, pCloseV, pClose, db,
                           L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)"),
              "H20-S5-29: CREATE Property");
        CHECK(msi_exec_sql(pOpenV, pExec, pCloseV, pClose, db,
                           L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{12345678-1234-1234-1234-123456789029}')"),
              "H20-S5-29: INSERT ProductCode");
        CHECK(msi_exec_sql(pOpenV, pExec, pCloseV, pClose, db,
                           L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H20S5Test')"),
              "H20-S5-29: INSERT ProductName");
        CHECK(msi_exec_sql(pOpenV, pExec, pCloseV, pClose, db,
                           L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)"),
              "H20-S5-29: CREATE Directory");
        CHECK(msi_exec_sql(pOpenV, pExec, pCloseV, pClose, db,
                           L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')"),
              "H20-S5-29: INSERT Directory");
        WCHAR sql_dir[MAX_PATH + 128];
        _snwprintf(sql_dir, MAX_PATH + 128,
                   L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('INIDIR', '%s')", dir);
        CHECK(msi_exec_sql(pOpenV, pExec, pCloseV, pClose, db, sql_dir), "H20-S5-29: INSERT INIDIR");
        CHECK(msi_exec_sql(pOpenV, pExec, pCloseV, pClose, db,
                           L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)"),
              "H20-S5-29: CREATE Feature");
        CHECK(msi_exec_sql(pOpenV, pExec, pCloseV, pClose, db,
                           L"INSERT INTO `Feature` (`Feature`, `Feature_Parent`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('F1', '', 'F1', '', 1, 1, 'TARGETDIR', 0)"),
              "H20-S5-29: INSERT Feature");
        CHECK(msi_exec_sql(pOpenV, pExec, pCloseV, pClose, db,
                           L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)"),
              "H20-S5-29: CREATE Component");
        CHECK(msi_exec_sql(pOpenV, pExec, pCloseV, pClose, db,
                           L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath`) VALUES ('C1', '{12345678-1234-1234-1234-123456789030}', 'INIDIR', 0, '', '')"),
              "H20-S5-29: INSERT Component");
        CHECK(msi_exec_sql(pOpenV, pExec, pCloseV, pClose, db,
                           L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)"),
              "H20-S5-29: CREATE FeatureComponents");
        CHECK(msi_exec_sql(pOpenV, pExec, pCloseV, pClose, db,
                           L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F1', 'C1')"),
              "H20-S5-29: INSERT FeatureComponents");
        CHECK(msi_exec_sql(pOpenV, pExec, pCloseV, pClose, db,
                           L"CREATE TABLE `RemoveIniFile` (`RemoveIniFile` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `DirProperty` CHAR(72), `Section` CHAR(96) NOT NULL, `Key` CHAR(128) NOT NULL, `Value` CHAR(255), `Action` SHORT NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `RemoveIniFile`)"),
              "H20-S5-29: CREATE RemoveIniFile");
        CHECK(msi_exec_sql(pOpenV, pExec, pCloseV, pClose, db,
                           L"INSERT INTO `RemoveIniFile` (`RemoveIniFile`, `FileName`, `DirProperty`, `Section`, `Key`, `Value`, `Action`, `Component_`) VALUES ('RI1', 'empty30.ini', 'INIDIR', 'Sec', 'Key', '', 2, 'C1')"),
              "H20-S5-29: INSERT RemoveIniFile");
        {
            typedef UINT (WINAPI *fnGetSiW)(DWORD, LPCWSTR, UINT, DWORD *);
            typedef UINT (WINAPI *fnSetSiW)(DWORD, UINT, UINT, int, FILETIME *, LPCWSTR);
            typedef UINT (WINAPI *fnPersSi)(DWORD);
            fnGetSiW pGetSi = (fnGetSiW)(void *)GetProcAddress(msi, "MsiGetSummaryInformationW");
            fnSetSiW pSetSi = (fnSetSiW)(void *)GetProcAddress(msi, "MsiSummaryInfoSetPropertyW");
            fnPersSi pPersSi = (fnPersSi)(void *)GetProcAddress(msi, "MsiSummaryInfoPersist");
            DWORD si = 0;
            if (pGetSi && pSetSi && pPersSi && pGetSi(db, NULL, 4, &si) == 0 && si) {
                pSetSi(si, 9, 30, 0, NULL, L"{12345678-1234-1234-1234-123456782030}");
                pSetSi(si, 14, 3, 200, NULL, NULL);
                pPersSi(si);
                pClose(si);
            }
        }
        CHECK(pCommit(db) == 0, "H20-S5-29: MsiDatabaseCommit");
        pClose(db);
    }

    /* Reopen existing DB via canonical_db_key (realpath existing branch) */
    DWORD db2 = 0;
    r = pOpenDb(db_path, (LPCWSTR)(uintptr_t)0 /* MSIDBOPEN_READONLY */, &db2);
    CHECK(r == 0 && db2 != 0, "H20-S5-29: MsiOpenDatabaseW READONLY reopen r=%u", r);
    if (db2) pClose(db2);

    /* H20-S5-30: Package::log() >4096 chars must NOT truncate + act_ini clean_empty_ini >2048 B */
    CHECK(pEnableLog(0x1000u /* INSTALLLOGMODE_VERBOSE */ | 0x0400u /* ACTIONSTART */, log_path, 0) == 0,
          "H20-S5-30: MsiEnableLogW");
    DWORD pkg = 0;
    r = pOpenPkg(db_path, &pkg);
    CHECK(r == 0 && pkg != 0, "H20-S5-30: MsiOpenPackageW r=%u", r);
    if (r == 0 && pkg) {
        /* 4600-char action name: Package::log formats "Action start: <name>." -> >4600 bytes */
        const size_t pad_n = 4580;
        const WCHAR *tail = L"_H20S530_TAIL_OK";
        WCHAR *long_act = (WCHAR *)malloc((pad_n + wcslen(tail) + 1) * sizeof(WCHAR));
        CHECK(long_act != NULL, "H20-S5-30: alloc long action name");
        if (long_act) {
            for (size_t i = 0; i < pad_n; i++) long_act[i] = L'A';
            wcscpy(long_act + pad_n, tail);
            /* Unknown action still logs "Action start: <long_act>." before returning ERROR_CALL_NOT_IMPLEMENTED / 0 */
            (void)pDoAct(pkg, long_act);
            free(long_act);
        }

        /* Run CostInitialize/CostFinalize + RemoveIniValues so clean_empty_ini reads >3000 B whitespace and unlinks INI */
        CHECK(pDoAct(pkg, L"CostInitialize") == 0, "H20-S5-30: CostInitialize");
        CHECK(pDoAct(pkg, L"CostFinalize") == 0, "H20-S5-30: CostFinalize");
        CHECK(pDoAct(pkg, L"RemoveIniValues") == 0, "H20-S5-30: RemoveIniValues");
        pClose(pkg);
    }
    pEnableLog(0, NULL, 0);

    /* Verify >4600-byte log line was NOT truncated at 4095 bytes */
    HANDLE hl = CreateFileW(log_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hl != INVALID_HANDLE_VALUE, "H20-S5-30: open log file gle=%lu", (unsigned long)GetLastError());
    if (hl != INVALID_HANDLE_VALUE) {
        DWORD lsz = GetFileSize(hl, NULL);
        char *lbuf = (char *)calloc(1, (size_t)lsz + 1u);
        DWORD rd = 0;
        CHECK(lbuf && ReadFile(hl, lbuf, lsz, &rd, NULL) && rd == lsz, "H20-S5-30: read log %lu", (unsigned long)lsz);
        if (lbuf) {
            CHECK(strstr(lbuf, "_H20S530_TAIL_OK") != NULL,
                  "H20-S5-30: >4096-byte Package::log line truncated (missing _H20S530_TAIL_OK, log_sz=%lu)", (unsigned long)lsz);
            free(lbuf);
        }
        CloseHandle(hl);
    }

    /* Verify whitespace-only >3000 B INI was cleaned up */
    DWORD attr = GetFileAttributesW(ini_path);
    CHECK(attr == INVALID_FILE_ATTRIBUTES, "H20-S5-30: empty30.ini should be unlinked (attr=0x%lx)", (unsigned long)attr);

    DeleteFileW(ini_path);
    DeleteFileW(log_path);
    DeleteFileW(db_path);
}

int main(void)
{
    WCHAR dir[MAX_PATH];
    make_temp_dir(dir, MAX_PATH);

    test_h20_s5_22_crypt32(dir);
    test_h20_s5_23_crypt_asn1();
    test_h20_s5_24_crypt_sip(dir);
    test_h20_s5_25_crypto();
    test_h20_s5_26_wintrust_cat();
    test_h20_s5_27_schannel();
    test_h20_s5_28_dssenh();
    test_h20_s5_29_30_msi(dir);

    RemoveDirectoryW(dir);

    if (g_fail) {
        fprintf(stderr, "TEST_H20_S5_SEC_P2_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H20_S5_SEC_P2_1440 OK\n");
    return 0;
}
