/*
 * test_arc_wvt_1440: Regression test for Arc Raiders (1808500) WinVerifyTrust > 256 MiB
 * dense PE failure (0x80092003 CRYPT_E_FILE_ERROR from FileView::map_fd MAX_DENSE_BYTES).
 *
 * Verifies on both x64 (> 256 MiB dense PE) and i386 (> 128 MiB dense PE):
 *   1. Dense signed PE passes WinVerifyTrust (path, handle preserving file pointer,
 *      WTD_STATEACTION_VERIFY/CLOSE), CryptQueryObject, CryptSIPRetrieveSubjectGuid,
 *      CryptSIPGetSignedDataMsg, CryptSIPCreateIndirectData, CryptSIPVerifyIndirectData.
 *   2. Tampering 1 byte past the 256 MiB / 128 MiB mark (in section and in trailing bytes)
 *      is detected (TRUST_E_BAD_DIGEST = 0x80096010).
 *   3. CryptSIPPutSignedDataMsg / CryptSIPRemoveSignedDataMsg work on the dense >256/128 MiB PE.
 *   4. Concurrent PE truncation race never crashes with SIGBUS (H8P-7 safety preserved).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mssip.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d (err=0x%lx): ", __LINE__, (unsigned long)GetLastError()); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        g_fail++; \
    } \
} while (0)

static const GUID kSipPe = { 0xC689AAB8, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
static const GUID kActionVerify = WINTRUST_ACTION_GENERIC_VERIFY_V2;

static void wr16(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, uint32_t v)
{
    p[0] = (BYTE)v;
    p[1] = (BYTE)(v >> 8);
    p[2] = (BYTE)(v >> 16);
    p[3] = (BYTE)(v >> 24);
}

static BOOL write_all(HANDLE h, const void *buf, DWORD n)
{
    const BYTE *p = (const BYTE *)buf;
    DWORD done = 0;
    while (done < n) {
        DWORD w = 0;
        if (!WriteFile(h, p + done, n - done, &w, NULL) || !w) return FALSE;
        done += w;
    }
    return TRUE;
}

static BOOL build_signed_dense_pe(const WCHAR *path, DWORD dense_bytes,
                                  PCCERT_CONTEXT cert, HCRYPTPROV prov,
                                  BYTE digest_out[32],
                                  BYTE **pkcs7_out, DWORD *pkcs7_len_out,
                                  DWORD *sec_dir_off_out)
{
    const int is64 = (sizeof(void *) == 8);
    const DWORD pe = 0x80;
    const DWORD opt_fixed = is64 ? 112 : 96;
    const DWORD opt_sz = opt_fixed + 16 * 8;   /* 240 (PE32+) or 224 (PE32) */
    const DWORD cks = pe + 24 + 64;
    const DWORD dir = pe + 24 + opt_fixed + 4 * 8;
    const DWORD sec_off = pe + 24 + opt_sz;
    const DWORD hdr_sz = 0x200;
    const DWORD trail_sz = 64;

    BYTE hdr[0x200];
    memset(hdr, 0, sizeof hdr);
    hdr[0] = 'M'; hdr[1] = 'Z';
    wr32(hdr + 0x3C, pe);
    memcpy(hdr + pe, "PE\0\0", 4);
    wr16(hdr + pe + 4, is64 ? 0x8664 : 0x014C);
    wr16(hdr + pe + 6, 1);                     /* NumberOfSections */
    wr16(hdr + pe + 20, (uint16_t)opt_sz);     /* SizeOfOptionalHeader */
    wr16(hdr + pe + 22, 0x0022);               /* Characteristics */
    wr16(hdr + pe + 24, is64 ? 0x20B : 0x10B); /* OptionalHeader.Magic */
    wr32(hdr + pe + 24 + 32, 0x1000);          /* SectionAlignment */
    wr32(hdr + pe + 24 + 36, 0x200);           /* FileAlignment */
    wr32(hdr + pe + 24 + 56, 0x20000000u);     /* SizeOfImage */
    wr32(hdr + pe + 24 + 60, hdr_sz);          /* SizeOfHeaders */
    wr32(hdr + pe + 24 + (is64 ? 108 : 92), 16); /* NumberOfRvaAndSizes */

    /* Section 0: .text covering [0x200, 0x200 + dense_bytes) */
    memcpy(hdr + sec_off, ".text", 5);
    wr32(hdr + sec_off + 8, dense_bytes);      /* VirtualSize */
    wr32(hdr + sec_off + 12, 0x1000);          /* VirtualAddress */
    wr32(hdr + sec_off + 16, dense_bytes);     /* SizeOfRawData */
    wr32(hdr + sec_off + 20, hdr_sz);          /* PointerToRawData */
    wr32(hdr + sec_off + 36, 0x60000020u);     /* Characteristics */

    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;

    HCRYPTHASH hh = 0;
    if (!CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hh)) {
        CloseHandle(h);
        return FALSE;
    }

    /* Hash PE headers excluding CheckSum [cks, cks+4) and DataDirectory[4] [dir, dir+8) */
    BOOL ok = write_all(h, hdr, hdr_sz) &&
              CryptHashData(hh, hdr, cks, 0) &&
              CryptHashData(hh, hdr + cks + 4, dir - (cks + 4), 0) &&
              CryptHashData(hh, hdr + dir + 8, hdr_sz - (dir + 8), 0);

    const DWORD chunk_sz = 1u << 20; /* 1 MiB */
    BYTE *chunk = (BYTE *)malloc(chunk_sz);
    if (!chunk) ok = FALSE;

    DWORD rem = dense_bytes;
    DWORD idx = 0;
    while (ok && rem > 0) {
        DWORD n = rem < chunk_sz ? rem : chunk_sz;
        /* Non-zero dense pattern so every block is allocated on disk/tmpfs */
        memset(chunk, (int)(((idx ^ 0x5Au) | 1u) & 0xFFu), n);
        wr32(chunk, idx + 1u);
        ok = write_all(h, chunk, n) && CryptHashData(hh, chunk, n, 0);
        rem -= n;
        idx++;
    }
    free(chunk);

    BYTE trail[64];
    memset(trail, 0xC3, sizeof trail);
    if (ok) ok = write_all(h, trail, trail_sz) && CryptHashData(hh, trail, trail_sz, 0);

    DWORD hlen = 32;
    if (ok) ok = CryptGetHashParam(hh, HP_HASHVAL, digest_out, &hlen, 0) && hlen == 32;
    CryptDestroyHash(hh);
    if (!ok) { CloseHandle(h); return FALSE; }

    /* Build DER SpcIndirectDataContent (72 bytes) for SHA-256 PE image digest */
    BYTE spc[72] = {
        0x30, 0x46,
          0x30, 0x11,
            0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0F,
            0x30, 0x03, 0x03, 0x01, 0x00,
          0x30, 0x31,
            0x30, 0x0D,
              0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
              0x05, 0x00,
            0x04, 0x20
    };
    memcpy(spc + 40, digest_out, 32);

    BYTE opus_der[2] = { 0x30, 0x00 };
    CRYPT_ATTR_BLOB opus_val = { sizeof opus_der, opus_der };
    CRYPT_ATTRIBUTE auth_attr = { (LPSTR)"1.3.6.1.4.1.311.2.1.12", 1, &opus_val };

    CMSG_SIGNER_ENCODE_INFO signer;
    memset(&signer, 0, sizeof signer);
    signer.cbSize = sizeof signer;
    signer.pCertInfo = cert->pCertInfo;
    signer.hCryptProv = prov;
    signer.dwKeySpec = AT_SIGNATURE;
    signer.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    signer.cAuthAttr = 1;
    signer.rgAuthAttr = &auth_attr;

    CERT_BLOB cert_blob = { cert->cbCertEncoded, cert->pbCertEncoded };
    CMSG_SIGNED_ENCODE_INFO sei;
    memset(&sei, 0, sizeof sei);
    sei.cbSize = sizeof sei;
    sei.cSigners = 1;
    sei.rgSigners = &signer;
    sei.cCertEncoded = 1;
    sei.rgCertEncoded = &cert_blob;

    HCRYPTMSG msg = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                         0, CMSG_SIGNED, &sei,
                                         "1.3.6.1.4.1.311.2.1.4", NULL);
    if (!msg) { CloseHandle(h); return FALSE; }

    DWORD sig_len = 0;
    BYTE *sig_buf = NULL;
    ok = CryptMsgUpdate(msg, spc, sizeof spc, TRUE) &&
         CryptMsgGetParam(msg, CMSG_CONTENT_PARAM, 0, NULL, &sig_len) && sig_len > 64;
    if (ok) {
        sig_buf = (BYTE *)malloc(sig_len);
        ok = sig_buf && CryptMsgGetParam(msg, CMSG_CONTENT_PARAM, 0, sig_buf, &sig_len);
    }
    CryptMsgClose(msg);
    if (!ok) { free(sig_buf); CloseHandle(h); return FALSE; }

    /* Append 8-byte-aligned WIN_CERTIFICATE and patch DataDirectory[4] */
    DWORD cert_off = hdr_sz + dense_bytes + trail_sz;
    DWORD entry_len = (8u + sig_len + 7u) & ~7u;
    BYTE wchdr[8];
    wr32(wchdr, entry_len);
    wr16(wchdr + 4, 0x0200); /* WIN_CERT_REVISION_2_0 */
    wr16(wchdr + 6, 0x0002); /* WIN_CERT_TYPE_PKCS_SIGNED_DATA */
    BYTE pad[8] = { 0 };
    DWORD pad_len = entry_len - 8u - sig_len;

    ok = write_all(h, wchdr, 8) &&
         write_all(h, sig_buf, sig_len) &&
         (!pad_len || write_all(h, pad, pad_len));
    if (ok) {
        BYTE dir_entry[8];
        wr32(dir_entry, cert_off);
        wr32(dir_entry + 4, entry_len);
        LARGE_INTEGER pos;
        pos.QuadPart = dir;
        ok = SetFilePointerEx(h, pos, NULL, FILE_BEGIN) && write_all(h, dir_entry, 8);
    }
    CloseHandle(h);
    if (!ok) { free(sig_buf); return FALSE; }

    *pkcs7_out = sig_buf;
    *pkcs7_len_out = sig_len;
    if (sec_dir_off_out) *sec_dir_off_out = dir;
    return TRUE;
}

static LONG run_wvt(const WCHAR *path, HANDLE hf, DWORD state_action, HANDLE *state_out)
{
    WINTRUST_FILE_INFO fi;
    memset(&fi, 0, sizeof fi);
    fi.cbStruct = sizeof fi;
    fi.pcwszFilePath = path;
    fi.hFile = hf;

    WINTRUST_DATA wd;
    memset(&wd, 0, sizeof wd);
    wd.cbStruct = sizeof wd;
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = state_action;
    if (state_action == WTD_STATEACTION_CLOSE && state_out)
        wd.hWVTStateData = *state_out;

    GUID act = kActionVerify;
    LONG r = WinVerifyTrust(NULL, &act, &wd);
    if (state_action == WTD_STATEACTION_VERIFY && state_out)
        *state_out = wd.hWVTStateData;
    return r;
}

static BOOL flip_byte_at(const WCHAR *path, ULONGLONG off)
{
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    LARGE_INTEGER pos;
    pos.QuadPart = (LONGLONG)off;
    BYTE b = 0;
    DWORD io = 0;
    BOOL ok = SetFilePointerEx(h, pos, NULL, FILE_BEGIN) &&
              ReadFile(h, &b, 1, &io, NULL) && io == 1;
    if (ok) {
        b ^= 0x01;
        ok = SetFilePointerEx(h, pos, NULL, FILE_BEGIN) &&
             WriteFile(h, &b, 1, &io, NULL) && io == 1;
    }
    CloseHandle(h);
    return ok;
}

typedef struct {
    volatile LONG stop;
    WCHAR path[MAX_PATH];
    BYTE *orig;
    DWORD orig_len;
} PeTruncCtx;

static DWORD WINAPI pe_trunc_thread(void *arg)
{
    PeTruncCtx *c = (PeTruncCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HANDLE h = CreateFileW(c->path, GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            SetFilePointer(h, 0, NULL, FILE_BEGIN);
            SetEndOfFile(h);
            SwitchToThread();
            SetFilePointer(h, 0, NULL, FILE_BEGIN);
            write_all(h, c->orig, c->orig_len);
            CloseHandle(h);
        }
        SwitchToThread();
    }
    return 0;
}

int main(void)
{
    const int is64 = (sizeof(void *) == 8);
    /* Exceeds old MAX_DENSE_BYTES (256 MiB x64 / 128 MiB i386) */
    const DWORD dense_bytes = is64 ? (257u << 20) : (129u << 20);
    const ULONGLONG min_dense = is64 ? (256ull << 20) : (128ull << 20);

    WCHAR tmpdir[MAX_PATH] = { 0 }, pe_path[MAX_PATH] = { 0 }, trunc_path[MAX_PATH] = { 0 };
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0, "GetTempPathW");
    swprintf(pe_path, MAX_PATH, L"%sarc_wvt_1440_%lu.exe", tmpdir, (unsigned long)GetCurrentProcessId());
    swprintf(trunc_path, MAX_PATH, L"%sarc_wvt_trunc_%lu.exe", tmpdir, (unsigned long)GetCurrentProcessId());

    /* Create ephemeral RSA key + self-signed codeSigning cert and trust it in Root */
    WCHAR cont[64];
    swprintf(cont, 64, L"tt_arc_wvt_1440_%lu", (unsigned long)GetCurrentProcessId());
    HCRYPTPROV prov = 0;
    CryptAcquireContextW(&prov, cont, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CHECK(CryptAcquireContextW(&prov, cont, NULL, PROV_RSA_AES, CRYPT_NEWKEYSET), "CryptAcquireContextW");
    HCRYPTKEY key = 0;
    CHECK(prov && CryptGenKey(prov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &key), "CryptGenKey");
    if (key) CryptDestroyKey(key);

    CERT_NAME_BLOB subj = { 0, NULL };
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=Titania Arc WVT Test", CERT_X500_NAME_STR,
                         NULL, NULL, &subj.cbData, NULL), "CertStrToNameW size");
    subj.pbData = subj.cbData ? (BYTE *)malloc(subj.cbData) : NULL;
    CHECK(subj.pbData && CertStrToNameW(X509_ASN_ENCODING, L"CN=Titania Arc WVT Test", CERT_X500_NAME_STR,
                                        NULL, subj.pbData, &subj.cbData, NULL), "CertStrToNameW");

    /* EKU extension: SEQUENCE { OID 1.3.6.1.5.5.7.3.3 (id-kp-codeSigning) } */
    BYTE eku_der[12] = { 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03 };
    CERT_EXTENSION eku_ext;
    memset(&eku_ext, 0, sizeof eku_ext);
    eku_ext.pszObjId = (LPSTR)szOID_ENHANCED_KEY_USAGE;
    eku_ext.fCritical = FALSE;
    eku_ext.Value.cbData = sizeof eku_der;
    eku_ext.Value.pbData = eku_der;
    CERT_EXTENSIONS exts = { 1, &eku_ext };

    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof kpi);
    kpi.pwszContainerName = cont;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_SIGNATURE;

    CRYPT_ALGORITHM_IDENTIFIER sigalg;
    memset(&sigalg, 0, sizeof sigalg);
    sigalg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;

    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, &sigalg, NULL, NULL, &exts);
    CHECK(cert != NULL, "CertCreateSelfSignCertificate");

    HCERTSTORE root_store = CertOpenSystemStoreW(0, L"Root");
    PCCERT_CONTEXT root_added = NULL;
    CHECK(cert && root_store &&
          CertAddCertificateContextToStore(root_store, cert, CERT_STORE_ADD_REPLACE_EXISTING, &root_added),
          "add test root");

    BYTE want_digest[32] = { 0 };
    BYTE *pkcs7 = NULL;
    DWORD pkcs7_len = 0, sec_dir_off = 0;
    CHECK(cert && build_signed_dense_pe(pe_path, dense_bytes, cert, prov,
                                        want_digest, &pkcs7, &pkcs7_len, &sec_dir_off),
          "build_signed_dense_pe (%lu MiB)", (unsigned long)(dense_bytes >> 20));

    if (!g_fail) {
        /* Confirm the file is genuinely dense (> 256 MiB x64 / > 128 MiB i386 allocated) */
        DWORD comp_hi = 0;
        DWORD comp_lo = GetCompressedFileSizeW(pe_path, &comp_hi);
        ULONGLONG comp_sz = ((ULONGLONG)comp_hi << 32) | comp_lo;
        CHECK(comp_lo != INVALID_FILE_SIZE && comp_sz > min_dense,
              "dense allocated size=%llu > %llu", (unsigned long long)comp_sz, (unsigned long long)min_dense);

        /* 1. WinVerifyTrust by path -> 0 (not 0x80092003 CRYPT_E_FILE_ERROR!) */
        LONG r = run_wvt(pe_path, NULL, WTD_STATEACTION_IGNORE, NULL);
        CHECK(r == 0, "WinVerifyTrust(path) = 0x%08lx, want 0", (unsigned long)r);

        /* 2. WinVerifyTrust by handle with WTD_STATEACTION_VERIFY/CLOSE preserving caller's file offset */
        HANDLE hf = CreateFileW(pe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open dense PE for handle WVT");
        if (hf != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER seek_to, cur_pos;
            seek_to.QuadPart = 12345;
            CHECK(SetFilePointerEx(hf, seek_to, NULL, FILE_BEGIN), "seek handle");
            HANDLE state = NULL;
            r = run_wvt(NULL, hf, WTD_STATEACTION_VERIFY, &state);
            CHECK(r == 0 && state != NULL, "WinVerifyTrust(handle+VERIFY) = 0x%08lx state=%p", (unsigned long)r, state);
            seek_to.QuadPart = 0;
            cur_pos.QuadPart = -1;
            CHECK(SetFilePointerEx(hf, seek_to, &cur_pos, FILE_CURRENT) && cur_pos.QuadPart == 12345,
                  "handle offset preserved=%lld", (long long)cur_pos.QuadPart);
            if (state) {
                CRYPT_PROVIDER_DATA *pd = WTHelperProvDataFromStateData(state);
                CHECK(pd != NULL, "WTHelperProvDataFromStateData");
                CRYPT_PROVIDER_SGNR *sg = pd ? WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0) : NULL;
                CHECK(sg != NULL && sg->csCertChain >= 1, "WTHelperGetProvSignerFromChain");
                CHECK(run_wvt(NULL, hf, WTD_STATEACTION_CLOSE, &state) == 0, "WinVerifyTrust(CLOSE)");
            }
            CloseHandle(hf);
        }

        /* 4. CryptQueryObject on dense >256/128 MiB signed PE */
        DWORD enc = 0, ctype = 0, ftype = 0;
        HCERTSTORE qstore = NULL;
        HCRYPTMSG qmsg = NULL;
        BOOL qok = CryptQueryObject(CERT_QUERY_OBJECT_FILE, pe_path,
                                    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                                    CERT_QUERY_FORMAT_FLAG_BINARY, 0,
                                    &enc, &ctype, &ftype, &qstore, &qmsg, NULL);
        CHECK(qok && ctype == CERT_QUERY_CONTENT_PKCS7_SIGNED_EMBED && qstore && qmsg,
              "CryptQueryObject ok=%d ctype=%lu", qok, (unsigned long)ctype);
        if (qmsg) CryptMsgClose(qmsg);
        if (qstore) CertCloseStore(qstore, 0);

        /* 5. CryptSIP*: RetrieveSubjectGuid, GetSignedDataMsg, CreateIndirectData, VerifyIndirectData */
        GUID g;
        memset(&g, 0, sizeof g);
        CHECK(CryptSIPRetrieveSubjectGuid(pe_path, NULL, &g) && IsEqualGUID(&g, &kSipPe),
              "CryptSIPRetrieveSubjectGuid");

        SIP_SUBJECTINFO si;
        memset(&si, 0, sizeof si);
        si.cbSize = sizeof si;
        si.pgSubjectType = (GUID *)&kSipPe;
        si.pwsFileName = pe_path;
        si.DigestAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;

        DWORD msg_enc = 0, msg_cb = 0;
        CHECK(CryptSIPGetSignedDataMsg(&si, &msg_enc, 0, &msg_cb, NULL) && msg_cb >= pkcs7_len,
              "CryptSIPGetSignedDataMsg size=%lu", (unsigned long)msg_cb);
        BYTE *got_msg = msg_cb ? (BYTE *)malloc(msg_cb) : NULL;
        DWORD got_cb = msg_cb;
        CHECK(got_msg && CryptSIPGetSignedDataMsg(&si, &msg_enc, 0, &got_cb, got_msg) &&
              got_cb >= pkcs7_len && memcmp(got_msg, pkcs7, pkcs7_len) == 0,
              "CryptSIPGetSignedDataMsg data");
        free(got_msg);

        DWORD ind_cb = 0;
        CHECK(CryptSIPCreateIndirectData(&si, &ind_cb, NULL) && ind_cb > sizeof(SIP_INDIRECT_DATA),
              "CryptSIPCreateIndirectData size=%lu", (unsigned long)ind_cb);
        SIP_INDIRECT_DATA *ind = ind_cb ? (SIP_INDIRECT_DATA *)calloc(1, ind_cb) : NULL;
        CHECK(ind && CryptSIPCreateIndirectData(&si, &ind_cb, ind) &&
              ind->Digest.cbData == 32 && memcmp(ind->Digest.pbData, want_digest, 32) == 0,
              "CryptSIPCreateIndirectData digest match");

        /* 6. Tamper 1 byte past the 256 MiB (x64) / 128 MiB (i386) mark inside .text */
        ULONGLONG tamper_sec_off = 0x200ull + dense_bytes - 4096ull;
        CHECK(tamper_sec_off > min_dense, "tamper offset past cap");
        CHECK(flip_byte_at(pe_path, tamper_sec_off), "flip byte in section past cap");
        SetLastError(0);
        CHECK(ind && !CryptSIPVerifyIndirectData(&si, ind) && GetLastError() == (DWORD)TRUST_E_BAD_DIGEST,
              "CryptSIPVerifyIndirectData(tampered section) err=0x%lx", (unsigned long)GetLastError());
        CHECK(flip_byte_at(pe_path, tamper_sec_off), "restore section byte");

        /* 7. Tamper 1 byte in trailing bytes past .text and past 256/128 MiB */
        ULONGLONG tamper_trail_off = 0x200ull + dense_bytes + 16ull;
        CHECK(flip_byte_at(pe_path, tamper_trail_off), "flip byte in trailing region");
        r = run_wvt(pe_path, NULL, WTD_STATEACTION_IGNORE, NULL);
        CHECK(r == (LONG)TRUST_E_BAD_DIGEST, "WinVerifyTrust(tampered trail) = 0x%08lx, want TRUST_E_BAD_DIGEST", (unsigned long)r);
        CHECK(flip_byte_at(pe_path, tamper_trail_off), "restore trailing byte");

        /* 8. CryptSIPPutSignedDataMsg + CryptSIPRemoveSignedDataMsg + VerifyIndirectData on dense >256/128 MiB PE */
        static const BYTE extra_sig[16] = { 0x30, 0x0E, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02, 0xA0, 0x01, 0x00 };
        DWORD put_idx = 99;
        CHECK(CryptSIPPutSignedDataMsg(&si, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &put_idx,
                                       sizeof extra_sig, (BYTE *)extra_sig) && put_idx == 1,
              "CryptSIPPutSignedDataMsg idx=%lu", (unsigned long)put_idx);
        BYTE buf2[64];
        DWORD cb2 = sizeof buf2, enc2 = 0;
        CHECK(CryptSIPGetSignedDataMsg(&si, &enc2, 1, &cb2, buf2) &&
              cb2 == sizeof extra_sig && memcmp(buf2, extra_sig, sizeof extra_sig) == 0,
              "CryptSIPGetSignedDataMsg(idx=1)");
        CHECK(CryptSIPRemoveSignedDataMsg(&si, 1), "CryptSIPRemoveSignedDataMsg(idx=1)");
        CHECK(ind && CryptSIPVerifyIndirectData(&si, ind), "VerifyIndirectData after restore + Put/Remove");
        free(ind);
    }

    /* Delete large temp PE immediately to release tmpfs RAM */
    DeleteFileW(pe_path);

    /* 9. Concurrent truncation race on a streaming PE (H8P-7: must never SIGBUS) */
    if (!g_fail && cert) {
        BYTE d_small[32];
        BYTE *sig_s = NULL;
        DWORD sig_s_len = 0;
        if (build_signed_dense_pe(trunc_path, 65536, cert, prov, d_small, &sig_s, &sig_s_len, NULL)) {
            free(sig_s);
            HANDLE hs = CreateFileW(trunc_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hs != INVALID_HANDLE_VALUE) {
                DWORD fsz = GetFileSize(hs, NULL);
                BYTE *orig = fsz ? (BYTE *)malloc(fsz) : NULL;
                DWORD rd = 0;
                if (orig && ReadFile(hs, orig, fsz, &rd, NULL) && rd == fsz) {
                    CloseHandle(hs);
                    PeTruncCtx tc;
                    tc.stop = 0;
                    lstrcpynW(tc.path, trunc_path, MAX_PATH);
                    tc.orig = orig;
                    tc.orig_len = fsz;
                    HANDLE th = CreateThread(NULL, 0, pe_trunc_thread, &tc, 0, NULL);
                    CHECK(th != NULL, "CreateThread pe_trunc_thread");
                    if (th) {
                        for (int i = 0; i < 20; i++) {
                            run_wvt(trunc_path, NULL, WTD_STATEACTION_IGNORE, NULL);
                            DWORD e = 0, ct = 0, ft = 0;
                            CryptQueryObject(CERT_QUERY_OBJECT_FILE, trunc_path,
                                             CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_ALL,
                                             0, &e, &ct, &ft, NULL, NULL, NULL);
                        }
                        InterlockedExchange(&tc.stop, 1);
                        WaitForSingleObject(th, 5000);
                        CloseHandle(th);
                    }
                } else {
                    CloseHandle(hs);
                }
                free(orig);
            }
        }
        DeleteFileW(trunc_path);
    }

    /* 10. Crafted PE with empty WIN_CERTIFICATE (dwLength=8, payload=0) & sparse huge WIN_CERTIFICATE (OOM-safe) */
    {
        WCHAR edge_path[MAX_PATH] = { 0 };
        swprintf(edge_path, MAX_PATH, L"%sarc_wvt_edge_%lu.exe", tmpdir, (unsigned long)GetCurrentProcessId());
        const DWORD pe = 0x80;
        const DWORD opt_fixed = is64 ? 112 : 96;
        const DWORD opt_sz = opt_fixed + 16 * 8;
        const DWORD dir = pe + 24 + opt_fixed + 4 * 8;
        BYTE hdr[0x208];
        memset(hdr, 0, sizeof hdr);
        hdr[0] = 'M'; hdr[1] = 'Z';
        wr32(hdr + 0x3C, pe);
        memcpy(hdr + pe, "PE\0\0", 4);
        wr16(hdr + pe + 4, is64 ? 0x8664 : 0x014C);
        wr16(hdr + pe + 20, (uint16_t)opt_sz);
        wr16(hdr + pe + 24, is64 ? 0x20B : 0x10B);
        wr32(hdr + pe + 24 + 60, 0x200);
        wr32(hdr + pe + 24 + (is64 ? 108 : 92), 16);
        /* Case A: payload == 0 (dwLength = 8) at offset 0x200 */
        wr32(hdr + dir, 0x200);
        wr32(hdr + dir + 4, 8);
        wr32(hdr + 0x200, 8);
        wr16(hdr + 0x204, 0x0200);
        wr16(hdr + 0x206, 0x0002);
        HANDLE he = CreateFileW(edge_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(he != INVALID_HANDLE_VALUE && write_all(he, hdr, sizeof hdr), "create payload==0 PE");
        if (he != INVALID_HANDLE_VALUE) CloseHandle(he);
        LONG re = run_wvt(edge_path, NULL, WTD_STATEACTION_IGNORE, NULL);
        CHECK(re == (LONG)0x8009200D /* CRYPT_E_BAD_MSG */, "payload==0 WVT = 0x%08lx", (unsigned long)re);
        DWORD e = 0, ct = 0, ft = 0;
        SetLastError(0);
        CHECK(!CryptQueryObject(CERT_QUERY_OBJECT_FILE, edge_path, CERT_QUERY_CONTENT_FLAG_ALL,
                                CERT_QUERY_FORMAT_FLAG_ALL, 0, &e, &ct, &ft, NULL, NULL, NULL) &&
              GetLastError() == (DWORD)CRYPT_E_NO_MATCH, "payload==0 CryptQueryObject err=0x%lx", (unsigned long)GetLastError());

        /* Case B (i386): sparse PE with huge WIN_CERTIFICATE (1.75 GiB) must fail cleanly on OOM, never SIGABRT */
        if (!is64) {
            const DWORD huge_len = 0x6FFFFE00u; /* 0x200 + 0x6FFFFE00 = 0x70000000 (1.75 GiB sparse) */
            wr32(hdr + dir, 0x200);
            wr32(hdr + dir + 4, huge_len);
            wr32(hdr + 0x200, huge_len);
            he = CreateFileW(edge_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            LARGE_INTEGER end_pos;
            end_pos.QuadPart = 0x70000000LL;
            CHECK(he != INVALID_HANDLE_VALUE && write_all(he, hdr, sizeof hdr) &&
                  SetFilePointerEx(he, end_pos, NULL, FILE_BEGIN) && SetEndOfFile(he),
                  "create huge sparse WIN_CERTIFICATE PE");
            if (he != INVALID_HANDLE_VALUE) CloseHandle(he);
            re = run_wvt(edge_path, NULL, WTD_STATEACTION_IGNORE, NULL);
            CHECK(re == (LONG)TRUST_E_NOSIGNATURE, "huge sparse cert WVT = 0x%08lx, want TRUST_E_NOSIGNATURE", (unsigned long)re);
            SetLastError(0);
            CHECK(!CryptQueryObject(CERT_QUERY_OBJECT_FILE, edge_path, CERT_QUERY_CONTENT_FLAG_ALL,
                                    CERT_QUERY_FORMAT_FLAG_ALL, 0, &e, &ct, &ft, NULL, NULL, NULL) &&
                  GetLastError() == (DWORD)CRYPT_E_NO_MATCH,
                  "huge sparse cert CryptQueryObject err=0x%lx", (unsigned long)GetLastError());
            SIP_SUBJECTINFO si_h;
            memset(&si_h, 0, sizeof si_h);
            si_h.cbSize = sizeof si_h;
            si_h.pgSubjectType = (GUID *)&kSipPe;
            si_h.pwsFileName = edge_path;
            DWORD menc = 0, mcb = 0;
            SetLastError(0);
            CHECK(!CryptSIPGetSignedDataMsg(&si_h, &menc, 0, &mcb, NULL) &&
                  GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
                  "huge sparse cert CryptSIPGetSignedDataMsg err=0x%lx", (unsigned long)GetLastError());
        }
        DeleteFileW(edge_path);
    }

    free(pkcs7);
    free(subj.pbData);
    if (root_added) CertDeleteCertificateFromStore(root_added);
    if (root_store) CertCloseStore(root_store, 0);
    if (cert) CertFreeCertificateContext(cert);
    if (prov) CryptReleaseContext(prov, 0);
    CryptAcquireContextW(&prov, cont, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);

    if (g_fail) {
        printf("test_arc_wvt_1440: %d failures\n", g_fail);
        return 1;
    }
    printf("TEST_ARC_WVT_1440 OK\n");
    return 0;
}
