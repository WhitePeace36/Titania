/*
 * test_p132_fcapp_1440: Regression tests for Push 132 remaining file-cap,
 * artificial-limit, and atomic handle-inherit fixes:
 *   1. SIB-FCAP-7 (mssign32) & SIB-FCAP-1 (wintrust_cat): streaming >128 MiB
 *      signing/timestamping and >2 GiB sparse PE hashing/SoftpubLoadMessage.
 *   2. SIB-ALIM-2 (pipe): >256 concurrent named pipe instances (NSLOTS slab
 *      growth) and >64 MiB overlapped WriteFile (PIPE_PW_MAX_BYTES removal).
 *   3. SIB-ALIM-6 (http/winhttp/wininet): >256 MiB streaming HTTP uploads and
 *      >64 MiB WebSocket binary frame send.
 *   4. SIB-ALIM-15 & SIB-H17HR-8 (registry): >512 MiB raw registry value write
 *      without 8x amplification + atomic RegCreateKeyExW HANDLE_FLAG_INHERIT.
 *   5. SIB-ALIM-3 (win32u_ext): >16 MiB WM_COPYDATA via NtUserMessageCall.
 *   6. SIB-ALIM-10 & SIB-H17HR-7 (kernel32_ext): >1024/>4096 char
 *      SetDllDirectoryW/GetDllDirectoryW/A + atomic OpenThread inherit/access.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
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

static void wr16(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, uint32_t v)
{
    p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24);
}

/* ---------- 1. SIB-FCAP-7 (mssign32) & SIB-FCAP-1 (wintrust_cat) ---------- */
typedef struct { DWORD cbSize; LPCWSTR pwszFileName; HANDLE hFile; } SIGNER_FILE_INFO_T;
typedef struct {
    DWORD cbSize; DWORD *pdwIndex; DWORD dwSubjectChoice;
    union { SIGNER_FILE_INFO_T *pSignerFileInfo; void *pSignerBlobInfo; };
} SIGNER_SUBJECT_INFO_T;
typedef struct { DWORD cbSize; PCCERT_CONTEXT pSigningCert; DWORD dwCertPolicy; HCERTSTORE hCertStore; } SIGNER_CERT_STORE_INFO_T;
typedef struct {
    DWORD cbSize; DWORD dwCertChoice;
    union { LPCWSTR pwszSpcFile; void *pCertStoreInfo; void *pSpcChainInfo; };
    HWND hwnd;
} SIGNER_CERT_T;
typedef struct {
    DWORD cbSize; ALG_ID algidHash; DWORD dwAttrChoice;
    union { void *pAttrAuthcode; };
    PCRYPT_ATTRIBUTES psAuthenticated; PCRYPT_ATTRIBUTES psUnauthenticated;
} SIGNER_SIGNATURE_INFO_T;
typedef struct {
    DWORD cbSize; LPCWSTR pwszProviderName; DWORD dwProviderType; DWORD dwKeySpec;
    DWORD dwPvkChoice; union { LPWSTR pwszPvkFileName; LPWSTR pwszKeyContainer; };
} SIGNER_PROVIDER_INFO_T;
typedef struct { DWORD cbSize; DWORD cbBlob; BYTE *pbBlob; } SIGNER_CONTEXT_T;

typedef HRESULT (WINAPI *pfn_SignerSignEx)(DWORD, SIGNER_SUBJECT_INFO_T *, SIGNER_CERT_T *,
    SIGNER_SIGNATURE_INFO_T *, SIGNER_PROVIDER_INFO_T *, LPCWSTR, PCRYPT_ATTRIBUTES, void *, SIGNER_CONTEXT_T **);
typedef HRESULT (WINAPI *pfn_SignerFreeSignerContext)(SIGNER_CONTEXT_T *);
typedef HRESULT (WINAPI *pfn_SignerCreateTimeStampRequest)(SIGNER_SUBJECT_INFO_T *,
    PCRYPT_ATTRIBUTES, void *, BYTE *, DWORD *);
typedef BOOL (WINAPI *pfn_CryptCATAdminAcquireContext2)(HANDLE *, const GUID *, LPCWSTR, const void *, DWORD);
typedef BOOL (WINAPI *pfn_CryptCATAdminReleaseContext)(HANDLE, DWORD);
typedef BOOL (WINAPI *pfn_CryptCATAdminCalcHashFromFileHandle2)(HANDLE, HANDLE, DWORD *, BYTE *, DWORD);
typedef LONG (WINAPI *pfn_SoftpubLoadMessage)(void *);

static BOOL write_sparse_pe(const WCHAR *path, DWORD sec_bytes)
{
    const int is64 = (sizeof(void *) == 8);
    const DWORD pe = 0x80;
    const DWORD opt_fixed = is64 ? 112 : 96;
    const DWORD opt_sz = opt_fixed + 16 * 8;
    const DWORD sec_off = pe + 24 + opt_sz;
    const DWORD hdr_sz = 0x200;

    BYTE hdr[0x200];
    memset(hdr, 0, sizeof hdr);
    hdr[0] = 'M'; hdr[1] = 'Z';
    wr32(hdr + 0x3C, pe);
    memcpy(hdr + pe, "PE\0\0", 4);
    wr16(hdr + pe + 4, is64 ? 0x8664 : 0x014C);
    wr16(hdr + pe + 6, 1);
    wr16(hdr + pe + 20, (uint16_t)opt_sz);
    wr16(hdr + pe + 22, 0x0022);
    wr16(hdr + pe + 24, is64 ? 0x20B : 0x10B);
    wr32(hdr + pe + 24 + 32, 0x1000);
    wr32(hdr + pe + 24 + 36, 0x200);
    wr32(hdr + pe + 24 + 56, 0x20000000u);
    wr32(hdr + pe + 24 + 60, hdr_sz);
    wr32(hdr + pe + 24 + (is64 ? 108 : 92), 16);
    memcpy(hdr + sec_off, ".text", 5);
    wr32(hdr + sec_off + 8, sec_bytes);
    wr32(hdr + sec_off + 12, 0x1000);
    wr32(hdr + sec_off + 16, sec_bytes);
    wr32(hdr + sec_off + 20, hdr_sz);
    wr32(hdr + sec_off + 36, 0x60000020u);

    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD w = 0;
    BOOL ok = WriteFile(h, hdr, hdr_sz, &w, NULL) && w == hdr_sz;
    if (ok) {
        BYTE tail[64];
        memset(tail, 0xA5, sizeof tail);
        LARGE_INTEGER pos;
        pos.QuadPart = (LONGLONG)hdr_sz + (LONGLONG)sec_bytes - (LONGLONG)sizeof(tail);
        ok = SetFilePointerEx(h, pos, NULL, FILE_BEGIN) &&
             WriteFile(h, tail, sizeof tail, &w, NULL) && w == sizeof tail;
    }
    CloseHandle(h);
    return ok;
}

static void test_fcap_mssign_wintrust(void)
{
    HMODULE hm = LoadLibraryA("mssign32.dll");
    HMODULE hw = LoadLibraryA("wintrust.dll");
    CHECK(hm != NULL && hw != NULL, "load mssign32/wintrust");
    if (!hm || !hw) return;

    pfn_SignerSignEx pSignEx = (pfn_SignerSignEx)GetProcAddress(hm, "SignerSignEx");
    pfn_SignerFreeSignerContext pFreeCtx = (pfn_SignerFreeSignerContext)GetProcAddress(hm, "SignerFreeSignerContext");
    pfn_SignerCreateTimeStampRequest pTsReq = (pfn_SignerCreateTimeStampRequest)GetProcAddress(hm, "SignerCreateTimeStampRequest");
    pfn_CryptCATAdminAcquireContext2 pAcq2 = (pfn_CryptCATAdminAcquireContext2)GetProcAddress(hw, "CryptCATAdminAcquireContext2");
    pfn_CryptCATAdminReleaseContext pRel = (pfn_CryptCATAdminReleaseContext)GetProcAddress(hw, "CryptCATAdminReleaseContext");
    pfn_CryptCATAdminCalcHashFromFileHandle2 pCalc2 = (pfn_CryptCATAdminCalcHashFromFileHandle2)GetProcAddress(hw, "CryptCATAdminCalcHashFromFileHandle2");
    pfn_SoftpubLoadMessage pLoadMsg = (pfn_SoftpubLoadMessage)GetProcAddress(hw, "SoftpubLoadMessage");
    CHECK(pSignEx && pFreeCtx && pTsReq && pAcq2 && pRel && pCalc2 && pLoadMsg, "resolve exports");
    if (!pSignEx || !pFreeCtx || !pTsReq || !pAcq2 || !pRel || !pCalc2 || !pLoadMsg) return;

    WCHAR tmp_dir[MAX_PATH], pe130[MAX_PATH], pe2g[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(pe130, L"%sp132_sign130_%lu.exe", tmp_dir, (unsigned long)GetCurrentProcessId());
    wsprintfW(pe2g, L"%sp132_sparse2g_%lu.exe", tmp_dir, (unsigned long)GetCurrentProcessId());

    CHECK(write_sparse_pe(pe130, 130u * 1024u * 1024u), "create 130 MiB sparse PE");
    CHECK(write_sparse_pe(pe2g, 0x84000000u), "create 2.1 GiB sparse PE");

    /* Generate self-signed cert for SignerSignEx */
    WCHAR cname[64];
    wsprintfW(cname, L"TitaniaP132Sign_%lu", (unsigned long)GetCurrentProcessId());
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    CryptAcquireContextW(&prov, cname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CHECK(CryptAcquireContextW(&prov, cname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET), "acquire keyset");
    CHECK(CryptGenKey(prov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &key), "gen key");

    BYTE name_blob[128];
    DWORD name_len = sizeof name_blob;
    CERT_NAME_BLOB subj_blob = { 0, name_blob };
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=TitaniaP132", CERT_X500_NAME_STR, NULL, name_blob, &name_len, NULL), "CertStrToNameW");
    subj_blob.cbData = name_len;

    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof kpi);
    kpi.pwszContainerName = cname;
    kpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_SIGNATURE;

    CRYPT_ALGORITHM_IDENTIFIER sig_alg;
    memset(&sig_alg, 0, sizeof sig_alg);
    sig_alg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;

    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(prov, &subj_blob, 0, &kpi, &sig_alg, NULL, NULL, NULL);
    CHECK(cert != NULL, "CertCreateSelfSignCertificate");

    if (cert) {
        HCERTSTORE memstore = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CHECK(memstore != NULL && CertAddCertificateContextToStore(memstore, cert, CERT_STORE_ADD_ALWAYS, NULL), "cert store");

        SIGNER_CERT_STORE_INFO_T csi = { sizeof(csi), cert, 2 /* SIGNER_CERT_POLICY_CHAIN */, memstore };
        SIGNER_CERT_T sc = { sizeof(sc), 2 /* SIGNER_CERT_STORE */, { NULL }, NULL };
        sc.pCertStoreInfo = &csi;
        SIGNER_SIGNATURE_INFO_T sigi;
        memset(&sigi, 0, sizeof sigi);
        sigi.cbSize = sizeof(sigi);
        sigi.algidHash = CALG_SHA_256;
        SIGNER_PROVIDER_INFO_T pi;
        memset(&pi, 0, sizeof pi);
        pi.cbSize = sizeof(pi);
        pi.pwszProviderName = MS_ENH_RSA_AES_PROV_W;
        pi.dwProviderType = PROV_RSA_AES;
        pi.dwKeySpec = AT_SIGNATURE;
        pi.dwPvkChoice = 2 /* PVK_TYPE_KEYCONTAINER */;
        pi.pwszKeyContainer = cname;

        /* 1a. Sign 130 MiB PE by path (exceeds old MAX_PE_SIGN_BYTES_ = 128 MiB) */
        DWORD idx = 0;
        SIGNER_FILE_INFO_T fi = { sizeof(fi), pe130, NULL };
        SIGNER_SUBJECT_INFO_T si = { sizeof(si), &idx, 1 /* SIGNER_SUBJECT_FILE */, { &fi } };
        SIGNER_CONTEXT_T *sctx = NULL;
        HRESULT hr = pSignEx(0, &si, &sc, &sigi, &pi, NULL, NULL, NULL, &sctx);
        CHECK(hr == S_OK && sctx && sctx->cbBlob > 0, "SignerSignEx 130 MiB PE by path hr=0x%lx", (unsigned long)hr);
        if (sctx) pFreeCtx(sctx);

        /* 1b. SignerCreateTimeStampRequest on signed 130 MiB PE (by path & handle) */
        DWORD tslen = 0;
        hr = pTsReq(&si, NULL, NULL, NULL, &tslen);
        CHECK(hr == S_OK && tslen > 16, "SignerCreateTimeStampRequest size 130 MiB path hr=0x%lx len=%lu", (unsigned long)hr, (unsigned long)tslen);
        if (hr == S_OK && tslen > 0) {
            BYTE *tsbuf = (BYTE *)malloc(tslen);
            hr = pTsReq(&si, NULL, NULL, tsbuf, &tslen);
            CHECK(hr == S_OK, "SignerCreateTimeStampRequest fill 130 MiB path hr=0x%lx", (unsigned long)hr);
            free(tsbuf);
        }
        /* R1 #5: SignerCreateTimeStampRequest rejects symlink (single O_NOFOLLOW open, no TOCTOU) */
        WCHAR pe130_lnk[MAX_PATH];
        wsprintfW(pe130_lnk, L"%sp132_sign130_lnk_%lu.exe", tmp_dir, (unsigned long)GetCurrentProcessId());
        DeleteFileW(pe130_lnk);
        if (CreateSymbolicLinkW(pe130_lnk, pe130, 0x2 /* SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE */)) {
            SIGNER_FILE_INFO_T filnk = { sizeof(filnk), pe130_lnk, NULL };
            SIGNER_SUBJECT_INFO_T silnk = { sizeof(silnk), &idx, 1, { &filnk } };
            DWORD tslen_lnk = 0;
            HRESULT hr_lnk = pTsReq(&silnk, NULL, NULL, NULL, &tslen_lnk);
            CHECK(hr_lnk != S_OK, "SignerCreateTimeStampRequest symlink rejected hr=0x%lx", (unsigned long)hr_lnk);
            DeleteFileW(pe130_lnk);
        }

        HANDLE hf130 = CreateFileW(pe130, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf130 != INVALID_HANDLE_VALUE, "open 130 MiB PE");
        if (hf130 != INVALID_HANDLE_VALUE) {
            SIGNER_FILE_INFO_T fih = { sizeof(fih), NULL, hf130 };
            SIGNER_SUBJECT_INFO_T sih = { sizeof(sih), &idx, 1, { &fih } };
            DWORD tslen2 = 0;
            hr = pTsReq(&sih, NULL, NULL, NULL, &tslen2);
            CHECK(hr == S_OK && tslen2 == tslen, "SignerCreateTimeStampRequest 130 MiB handle hr=0x%lx len=%lu", (unsigned long)hr, (unsigned long)tslen2);

            /* 1c. CryptCATAdminCalcHashFromFileHandle2 on 130 MiB PE & 2.1 GiB sparse PE */
            HANDLE hcat = NULL;
            CHECK(pAcq2(&hcat, NULL, L"SHA256", NULL, 0) && hcat, "CryptCATAdminAcquireContext2");
            if (hcat) {
                BYTE hash1[64];
                DWORD hlen1 = sizeof hash1;
                CHECK(pCalc2(hcat, hf130, &hlen1, hash1, 0) && hlen1 == 32, "CalcHash2 130 MiB PE len=%lu", (unsigned long)hlen1);

                HANDLE hf2g = CreateFileW(pe2g, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
                CHECK(hf2g != INVALID_HANDLE_VALUE, "open 2.1 GiB sparse PE");
                if (hf2g != INVALID_HANDLE_VALUE) {
                    BYTE hash2[64];
                    DWORD hlen2 = sizeof hash2;
                    CHECK(pCalc2(hcat, hf2g, &hlen2, hash2, 0) && hlen2 == 32,
                          "CalcHash2 2.1 GiB sparse PE len=%lu", (unsigned long)hlen2);

                    /* 1d. SoftpubLoadMessage on signed 130 MiB PE (S_OK) and unsigned 2.1 GiB PE (TRUST_E_NOSIGNATURE) */
                    DWORD step_errs[40];
                    memset(step_errs, 0, sizeof step_errs);
                    WINTRUST_FILE_INFO wfi;
                    memset(&wfi, 0, sizeof wfi);
                    wfi.cbStruct = sizeof wfi;
                    wfi.pcwszFilePath = pe130;
                    wfi.hFile = hf130;
                    WINTRUST_DATA wd;
                    memset(&wd, 0, sizeof wd);
                    wd.cbStruct = sizeof wd;
                    wd.dwUnionChoice = WTD_CHOICE_FILE;
                    wd.pFile = &wfi;
                    CRYPT_PROVIDER_DATA pd;
                    memset(&pd, 0, sizeof pd);
                    pd.cbStruct = sizeof pd;
                    pd.pWintrustData = &wd;
                    pd.padwTrustStepErrors = step_errs;
                    LONG lr = pLoadMsg(&pd);
                    CHECK(lr == 0, "SoftpubLoadMessage 130 MiB signed PE lr=0x%lx step32=0x%lx",
                          (unsigned long)lr, (unsigned long)step_errs[32]);

                    memset(step_errs, 0, sizeof step_errs);
                    wfi.pcwszFilePath = pe2g;
                    wfi.hFile = hf2g;
                    lr = pLoadMsg(&pd);
                    CHECK(lr == 1 && step_errs[32] == (DWORD)TRUST_E_NOSIGNATURE,
                          "SoftpubLoadMessage 2.1 GiB unsigned PE lr=0x%lx step32=0x%lx",
                          (unsigned long)lr, (unsigned long)step_errs[32]);
                    CloseHandle(hf2g);
                }
                pRel(hcat, 0);
            }
            CloseHandle(hf130);
        }
        if (memstore) CertCloseStore(memstore, 0);
        CertFreeCertificateContext(cert);
    }
    if (key) CryptDestroyKey(key);
    if (prov) {
        CryptReleaseContext(prov, 0);
        CryptAcquireContextW(&prov, cname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    }
    DeleteFileW(pe130);
    DeleteFileW(pe2g);
}

/* ---------- 2. SIB-ALIM-2 (pipe.cpp): >256 instances & >64 MiB write ---------- */
struct pipe_rd_ctx {
    HANDLE h;
    DWORD total;
    DWORD got;
    BYTE first;
    BYTE last;
    BOOL ok;
};

static DWORD WINAPI pipe_reader_thread(void *arg)
{
    struct pipe_rd_ctx *c = (struct pipe_rd_ctx *)arg;
    BYTE *buf = (BYTE *)malloc(65536);
    c->got = 0;
    c->ok = TRUE;
    while (c->got < c->total) {
        DWORD n = 0;
        DWORD want = c->total - c->got < 65536 ? c->total - c->got : 65536;
        if (!ReadFile(c->h, buf, want, &n, NULL) || n == 0) { c->ok = FALSE; break; }
        if (c->got == 0) c->first = buf[0];
        if (c->got + n == c->total) c->last = buf[n - 1];
        c->got += n;
    }
    free(buf);
    return 0;
}

static void test_pipe_limits(void)
{
    /* 2a. >256 concurrent named pipe instances (NSLOTS = 256 -> dynamic slab) */
    WCHAR pname[128];
    wsprintfW(pname, L"\\\\.\\pipe\\titania_p132_nslots_%lu", (unsigned long)GetCurrentProcessId());
    enum { NINST = 270 };
    HANDLE hs[NINST];
    int created = 0;
    for (int i = 0; i < NINST; i++) {
        hs[i] = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                 PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, NULL);
        if (hs[i] == INVALID_HANDLE_VALUE) break;
        created++;
    }
    CHECK(created == NINST, "CreateNamedPipeW created %d/%d (>256 NSLOTS)", created, NINST);
    if (created == NINST) {
        /* Close slots 0..255 so ONLY slab-1 slots (256..269) remain listening */
        for (int i = 0; i < 256; i++) { CloseHandle(hs[i]); hs[i] = INVALID_HANDLE_VALUE; }
        CHECK(WaitNamedPipeW(pname, 2000), "WaitNamedPipeW on slab-1 slot >=256");
        HANDLE hc = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hc != INVALID_HANDLE_VALUE, "CreateFileW client on slab-1 slot >=256");
        if (hc != INVALID_HANDLE_VALUE) {
            BOOL cn = ConnectNamedPipe(hs[256], NULL);
            CHECK(cn || GetLastError() == ERROR_PIPE_CONNECTED, "ConnectNamedPipe slot 256");
            DWORD wr = 0, rd = 0;
            const char msg[] = "SLAB1_PING";
            char rbuf[32] = {0};
            CHECK(WriteFile(hc, msg, sizeof(msg) - 1, &wr, NULL) && wr == sizeof(msg) - 1, "write slot 256");
            CHECK(ReadFile(hs[256], rbuf, sizeof(rbuf), &rd, NULL) && rd == sizeof(msg) - 1 && !memcmp(rbuf, msg, rd),
                  "read slot 256");
            CloseHandle(hc);
        }
    }
    for (int i = 0; i < created; i++)
        if (hs[i] != INVALID_HANDLE_VALUE) CloseHandle(hs[i]);

    /* R1 #3: dead-server recovery after >256 slots cleans up stale .ns.<chunk> slabs */
    {
        WCHAR cpname[128], exe[MAX_PATH], cmd[MAX_PATH + 192];
        wsprintfW(cpname, L"\\\\.\\pipe\\titania_p132_crash_%lu", (unsigned long)GetCurrentProcessId());
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        wsprintfW(cmd, L"\"%s\" --pipe-crash %s", exe, cpname);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, L"Local\\TitaniaP132PipeCrashReady");
        CHECK(ev && CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn pipe-crash child");
        if (pi.hProcess) {
            CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "wait pipe-crash child 270 slots ready");
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            /* Recover dead pipe with 1 instance and close -> ns_unlink_files must unlink stale .ns.1 too */
            HANDLE hrec = CreateNamedPipeW(cpname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                           PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, NULL);
            CHECK(hrec != INVALID_HANDLE_VALUE, "recover dead >256-slot pipe");
            if (hrec != INVALID_HANDLE_VALUE) CloseHandle(hrec);
        }
        if (ev) CloseHandle(ev);
    }

    /* 2b. >64 MiB overlapped WriteFile (old PIPE_PW_MAX_BYTES = 64 MiB) */
    WCHAR bpname[128];
    wsprintfW(bpname, L"\\\\.\\pipe\\titania_p132_bigwr_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hs2 = CreateNamedPipeW(bpname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 65536, 65536, 0, NULL);
    CHECK(hs2 != INVALID_HANDLE_VALUE, "CreateNamedPipeW bigwr");
    HANDLE hc2 = CreateFileW(bpname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hc2 != INVALID_HANDLE_VALUE, "CreateFileW bigwr client");
    if (hs2 != INVALID_HANDLE_VALUE && hc2 != INVALID_HANDLE_VALUE) {
        const DWORD big_sz = 65u * 1024u * 1024u;
        BYTE *wbuf = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(wbuf != NULL, "VirtualAlloc 65 MiB pipe buf");
        if (wbuf) {
            wbuf[0] = 0x5A;
            wbuf[big_sz - 1] = 0xC3;
            struct pipe_rd_ctx rctx = { hc2, big_sz, 0, 0, 0, FALSE };
            HANDLE th = CreateThread(NULL, 0, pipe_reader_thread, &rctx, 0, NULL);
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD wr = 0;
            BOOL wok = WriteFile(hs2, wbuf, big_sz, &wr, &ov);
            if (!wok && GetLastError() == ERROR_IO_PENDING)
                wok = GetOverlappedResult(hs2, &ov, &wr, TRUE);
            CHECK(wok && wr == big_sz, "overlapped WriteFile 65 MiB wok=%d wr=%lu", wok, (unsigned long)wr);
            if (!wok) { CloseHandle(hs2); hs2 = INVALID_HANDLE_VALUE; }
            if (th) { WaitForSingleObject(th, 15000); CloseHandle(th); }
            CHECK(rctx.ok && rctx.got == big_sz && rctx.first == 0x5A && rctx.last == 0xC3,
                  "pipe 65 MiB readback ok=%d got=%lu first=0x%02x last=0x%02x",
                  rctx.ok, (unsigned long)rctx.got, rctx.first, rctx.last);
            CloseHandle(ov.hEvent);
            VirtualFree(wbuf, 0, MEM_RELEASE);
        }
    }
    if (hc2 != INVALID_HANDLE_VALUE) CloseHandle(hc2);
    if (hs2 != INVALID_HANDLE_VALUE) CloseHandle(hs2);
}

/* ---------- 3. SIB-ALIM-6 (http/winhttp/wininet): >256 MiB upload & >64 MiB WS ---------- */
typedef int (WSAAPI *pfn_WSAStartup)(WORD, LPWSADATA);
typedef int (WSAAPI *pfn_WSACleanup)(void);
typedef SOCKET (WSAAPI *pfn_socket)(int, int, int);
typedef int (WSAAPI *pfn_bind)(SOCKET, const struct sockaddr *, int);
typedef int (WSAAPI *pfn_listen)(SOCKET, int);
typedef int (WSAAPI *pfn_getsockname)(SOCKET, struct sockaddr *, int *);
typedef SOCKET (WSAAPI *pfn_accept)(SOCKET, struct sockaddr *, int *);
typedef int (WSAAPI *pfn_recv)(SOCKET, char *, int, int);
typedef int (WSAAPI *pfn_send)(SOCKET, const char *, int, int);
typedef int (WSAAPI *pfn_closesocket)(SOCKET);
typedef u_short (WSAAPI *pfn_ntohs)(u_short);

struct http_srv_ctx {
    SOCKET ls;
    pfn_accept p_accept;
    pfn_recv p_recv;
    pfn_send p_send;
    pfn_closesocket p_close;
    uint64_t up1_bytes;
    uint64_t up2_bytes;
    uint64_t ws_frame_len;
    BYTE ws_first;
    BYTE ws_last;
    BOOL ws_ok;
};

static BOOL sock_recv_exact(struct http_srv_ctx *s, SOCKET c, BYTE *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        int r = s->p_recv(c, (char *)buf + got, (int)((n - got) > 65536 ? 65536 : (n - got)), 0);
        if (r <= 0) return FALSE;
        got += (size_t)r;
    }
    return TRUE;
}

static DWORD WINAPI http_srv_thread(void *arg)
{
    struct http_srv_ctx *s = (struct http_srv_ctx *)arg;
    BYTE *drain = (BYTE *)malloc(65536);

    /* Serve 2 POST uploads + 1 WebSocket frame */
    for (int conn = 0; conn < 3; conn++) {
        SOCKET c = s->p_accept(s->ls, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char hdr[4096];
        size_t hlen = 0;
        const char *hend = NULL;
        while (hlen + 1 < sizeof hdr) {
            int r = s->p_recv(c, hdr + hlen, (int)(sizeof(hdr) - 1 - hlen), 0);
            if (r <= 0) break;
            hlen += (size_t)r;
            hdr[hlen] = 0;
            hend = strstr(hdr, "\r\n\r\n");
            if (hend) break;
        }
        if (!hend) { s->p_close(c); continue; }
        size_t body_off = (size_t)(hend + 4 - hdr);
        size_t extra = hlen - body_off;

        if (strstr(hdr, "Upgrade: websocket") || strstr(hdr, "Upgrade: WebSocket")) {
            /* Extract Sec-WebSocket-Key and compute SHA-1 + Base64 accept */
            const char *kp = strstr(hdr, "Sec-WebSocket-Key:");
            char key[128] = {0};
            if (kp) {
                kp += 18;
                while (*kp == ' ') kp++;
                size_t ki = 0;
                while (kp[ki] && kp[ki] != '\r' && kp[ki] != '\n' && ki + 1 < sizeof key) { key[ki] = kp[ki]; ki++; }
            }
            char cat[256];
            wsprintfA(cat, "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
            HCRYPTPROV hp = 0;
            HCRYPTHASH hh = 0;
            BYTE sha1[20];
            DWORD slen = 20;
            char b64[64] = {0};
            DWORD b64len = sizeof b64;
            if (CryptAcquireContextA(&hp, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) &&
                CryptCreateHash(hp, CALG_SHA1, 0, 0, &hh) &&
                CryptHashData(hh, (const BYTE *)cat, (DWORD)strlen(cat), 0) &&
                CryptGetHashParam(hh, HP_HASHVAL, sha1, &slen, 0)) {
                CryptBinaryToStringA(sha1, 20, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, b64, &b64len);
            }
            if (hh) CryptDestroyHash(hh);
            if (hp) CryptReleaseContext(hp, 0);
            char resp[512];
            wsprintfA(resp, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", b64);
            s->p_send(c, resp, (int)strlen(resp), 0);

            BYTE fhdr[14];
            if (sock_recv_exact(s, c, fhdr, 2) && (fhdr[0] & 0x8F) == 0x82 && (fhdr[1] & 0xFF) == 0xFF) {
                if (sock_recv_exact(s, c, fhdr + 2, 12)) {
                    uint64_t plen = 0;
                    for (int i = 0; i < 8; i++) plen = (plen << 8) | fhdr[2 + i];
                    BYTE mask[4] = { fhdr[10], fhdr[11], fhdr[12], fhdr[13] };
                    s->ws_frame_len = plen;
                    uint64_t got = 0;
                    BOOL ok = TRUE;
                    while (got < plen) {
                        size_t want = (plen - got) > 65536 ? 65536 : (size_t)(plen - got);
                        if (!sock_recv_exact(s, c, drain, want)) { ok = FALSE; break; }
                        if (got == 0) s->ws_first = drain[0] ^ mask[0];
                        if (got + want == plen) s->ws_last = drain[want - 1] ^ mask[(got + want - 1) & 3];
                        got += want;
                    }
                    s->ws_ok = ok && got == plen;
                }
            }
            s->p_close(c);
        } else {
            uint64_t clen = 0;
            const char *cl = strstr(hdr, "Content-Length:");
            if (!cl) cl = strstr(hdr, "content-length:");
            if (cl) clen = (uint64_t)_strtoui64(cl + 15, NULL, 10);
            uint64_t got = extra;
            while (got < clen) {
                int r = s->p_recv(c, (char *)drain, 65536, 0);
                if (r <= 0) break;
                got += (uint64_t)r;
            }
            if (conn == 0) s->up1_bytes = got;
            else s->up2_bytes = got;
            const char ok_resp[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            s->p_send(c, ok_resp, (int)(sizeof(ok_resp) - 1), 0);
            s->p_close(c);
        }
    }
    free(drain);
    return 0;
}

static void test_http_ws_limits(void)
{
    HMODULE hws = LoadLibraryA("ws2_32.dll");
    HMODULE hwh = LoadLibraryA("winhttp.dll");
    HMODULE hwi = LoadLibraryA("wininet.dll");
    CHECK(hws && hwh && hwi, "load ws2_32/winhttp/wininet");
    if (!hws || !hwh || !hwi) return;

    pfn_WSAStartup pWSAStartup = (pfn_WSAStartup)GetProcAddress(hws, "WSAStartup");
    pfn_WSACleanup pWSACleanup = (pfn_WSACleanup)GetProcAddress(hws, "WSACleanup");
    pfn_socket pSocket = (pfn_socket)GetProcAddress(hws, "socket");
    pfn_bind pBind = (pfn_bind)GetProcAddress(hws, "bind");
    pfn_listen pListen = (pfn_listen)GetProcAddress(hws, "listen");
    pfn_getsockname pGetsockname = (pfn_getsockname)GetProcAddress(hws, "getsockname");
    pfn_accept pAccept = (pfn_accept)GetProcAddress(hws, "accept");
    pfn_recv pRecv = (pfn_recv)GetProcAddress(hws, "recv");
    pfn_send pSend = (pfn_send)GetProcAddress(hws, "send");
    pfn_closesocket pClose = (pfn_closesocket)GetProcAddress(hws, "closesocket");
    pfn_ntohs pNtohs = (pfn_ntohs)GetProcAddress(hws, "ntohs");

    WSADATA wd;
    CHECK(pWSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    SOCKET ls = pSocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    int slen = sizeof sa;
    CHECK(ls != INVALID_SOCKET && pBind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 &&
          pListen(ls, 4) == 0 && pGetsockname(ls, (struct sockaddr *)&sa, &slen) == 0, "bind loopback");
    WORD port = pNtohs(sa.sin_port);

    struct http_srv_ctx sctx;
    memset(&sctx, 0, sizeof sctx);
    sctx.ls = ls; sctx.p_accept = pAccept; sctx.p_recv = pRecv; sctx.p_send = pSend; sctx.p_close = pClose;
    HANDLE sth = CreateThread(NULL, 0, http_srv_thread, &sctx, 0, NULL);

    const DWORD up_sz = 257u * 1024u * 1024u;
    const DWORD ws_sz = 65u * 1024u * 1024u;
    BYTE *big = (BYTE *)VirtualAlloc(NULL, up_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big != NULL, "VirtualAlloc 257 MiB HTTP buf");
    if (big) {
        big[0] = 0x33;
        big[ws_sz - 1] = 0x77;

        /* 3a. WinHTTP 257 MiB single WinHttpWriteData */
        typedef void *(WINAPI *wh_open_t)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef void *(WINAPI *wh_conn_t)(void *, LPCWSTR, WORD, DWORD);
        typedef void *(WINAPI *wh_req_t)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
        typedef BOOL (WINAPI *wh_send_t)(void *, LPCWSTR, DWORD, void *, DWORD, DWORD, DWORD_PTR);
        typedef BOOL (WINAPI *wh_write_t)(void *, const void *, DWORD, DWORD *);
        typedef BOOL (WINAPI *wh_recv_t)(void *, void *);
        typedef BOOL (WINAPI *wh_setopt_t)(void *, DWORD, void *, DWORD);
        typedef BOOL (WINAPI *wh_close_t)(void *);
        typedef void *(WINAPI *wh_ws_up_t)(void *, DWORD_PTR);
        typedef DWORD (WINAPI *wh_ws_send_t)(void *, DWORD, void *, DWORD);
        wh_open_t pWhOpen = (wh_open_t)GetProcAddress(hwh, "WinHttpOpen");
        wh_conn_t pWhConn = (wh_conn_t)GetProcAddress(hwh, "WinHttpConnect");
        wh_req_t pWhReq = (wh_req_t)GetProcAddress(hwh, "WinHttpOpenRequest");
        wh_send_t pWhSend = (wh_send_t)GetProcAddress(hwh, "WinHttpSendRequest");
        wh_write_t pWhWrite = (wh_write_t)GetProcAddress(hwh, "WinHttpWriteData");
        wh_recv_t pWhRecv = (wh_recv_t)GetProcAddress(hwh, "WinHttpReceiveResponse");
        wh_setopt_t pWhSetOpt = (wh_setopt_t)GetProcAddress(hwh, "WinHttpSetOption");
        wh_close_t pWhClose = (wh_close_t)GetProcAddress(hwh, "WinHttpCloseHandle");
        wh_ws_up_t pWhWsUp = (wh_ws_up_t)GetProcAddress(hwh, "WinHttpWebSocketCompleteUpgrade");
        wh_ws_send_t pWhWsSend = (wh_ws_send_t)GetProcAddress(hwh, "WinHttpWebSocketSend");

        void *hs = pWhOpen(L"TitaniaP132", 1 /* NO_PROXY */, NULL, NULL, 0);
        void *hc = hs ? pWhConn(hs, L"127.0.0.1", port, 0) : NULL;
        void *hr = hc ? pWhReq(hc, L"POST", L"/up1", NULL, NULL, NULL, 0) : NULL;
        CHECK(hr != NULL, "WinHttpOpenRequest /up1");
        if (hr) {
            DWORD wr = 0;
            BOOL ok = pWhSend(hr, NULL, 0, NULL, 0, up_sz, 0) &&
                      pWhWrite(hr, big, up_sz, &wr) && wr == up_sz &&
                      pWhRecv(hr, NULL);
            CHECK(ok, "WinHttpWriteData 257 MiB ok=%d wr=%lu", ok, (unsigned long)wr);
            pWhClose(hr);
        }

        /* 3b. WinINet 257 MiB single InternetWriteFile */
        typedef void *(WINAPI *wi_open_t)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef void *(WINAPI *wi_conn_t)(void *, LPCWSTR, WORD, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
        typedef void *(WINAPI *wi_req_t)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD, DWORD_PTR);
        typedef BOOL (WINAPI *wi_sendex_t)(void *, void *, void *, DWORD, DWORD_PTR);
        typedef BOOL (WINAPI *wi_write_t)(void *, const void *, DWORD, DWORD *);
        typedef BOOL (WINAPI *wi_end_t)(void *, void *, DWORD, DWORD_PTR);
        typedef BOOL (WINAPI *wi_close_t)(void *);
        wi_open_t pWiOpen = (wi_open_t)GetProcAddress(hwi, "InternetOpenW");
        wi_conn_t pWiConn = (wi_conn_t)GetProcAddress(hwi, "InternetConnectW");
        wi_req_t pWiReq = (wi_req_t)GetProcAddress(hwi, "HttpOpenRequestW");
        wi_sendex_t pWiSendEx = (wi_sendex_t)GetProcAddress(hwi, "HttpSendRequestExW");
        wi_write_t pWiWrite = (wi_write_t)GetProcAddress(hwi, "InternetWriteFile");
        wi_end_t pWiEnd = (wi_end_t)GetProcAddress(hwi, "HttpEndRequestW");
        wi_close_t pWiClose = (wi_close_t)GetProcAddress(hwi, "InternetCloseHandle");

        void *is = pWiOpen(L"TitaniaP132", 1 /* DIRECT */, NULL, NULL, 0);
        void *ic = is ? pWiConn(is, L"127.0.0.1", port, NULL, NULL, 3 /* HTTP */, 0, 0) : NULL;
        void *ir = ic ? pWiReq(ic, L"POST", L"/up2", NULL, NULL, NULL, 0, 0) : NULL;
        CHECK(ir != NULL, "HttpOpenRequestW /up2");
        if (ir) {
            struct {
                DWORD dwStructSize; void *Next; LPCWSTR lpcszHeader; DWORD dwHeadersLength, dwHeadersTotal;
                void *lpvBuffer; DWORD dwBufferLength, dwBufferTotal, dwOffsetLow, dwOffsetHigh;
            } ib;
            memset(&ib, 0, sizeof ib);
            ib.dwStructSize = sizeof ib;
            ib.dwBufferTotal = up_sz;
            DWORD wr = 0;
            BOOL ok = pWiSendEx(ir, &ib, NULL, 0, 0) &&
                      pWiWrite(ir, big, up_sz, &wr) && wr == up_sz &&
                      pWiEnd(ir, NULL, 0, 0);
            CHECK(ok, "InternetWriteFile 257 MiB ok=%d wr=%lu", ok, (unsigned long)wr);
            pWiClose(ir);
        }
        if (ic) pWiClose(ic);
        if (is) pWiClose(is);

        /* 3c. WinHTTP WebSocket 65 MiB frame send (old MAX_WS_FRAME_LEN = 64 MiB) */
        void *hrw = hc ? pWhReq(hc, L"GET", L"/ws", NULL, NULL, NULL, 0) : NULL;
        if (hrw) {
            BOOL ok = pWhSetOpt(hrw, 114 /* WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET */, NULL, 0) &&
                      pWhSend(hrw, NULL, 0, NULL, 0, 0, 0) &&
                      pWhRecv(hrw, NULL);
            void *ws = ok ? pWhWsUp(hrw, 0) : NULL;
            CHECK(ws != NULL, "WinHttpWebSocketCompleteUpgrade");
            if (ws) {
                DWORD e = pWhWsSend(ws, 0 /* BINARY_MESSAGE */, big, ws_sz);
                CHECK(e == 0, "WinHttpWebSocketSend 65 MiB err=%lu", (unsigned long)e);
                pWhClose(ws);
            }
            pWhClose(hrw);
        }
        if (hc) pWhClose(hc);
        if (hs) pWhClose(hs);
        VirtualFree(big, 0, MEM_RELEASE);
    }

    pClose(ls);
    if (sth) { WaitForSingleObject(sth, 15000); CloseHandle(sth); }
    pWSACleanup();
    CHECK(sctx.up1_bytes == up_sz, "server got WinHTTP 257 MiB (%llu)", (unsigned long long)sctx.up1_bytes);
    CHECK(sctx.up2_bytes == up_sz, "server got WinINet 257 MiB (%llu)", (unsigned long long)sctx.up2_bytes);
    CHECK(sctx.ws_ok && sctx.ws_frame_len == ws_sz && sctx.ws_first == 0x33 && sctx.ws_last == 0x77,
          "server got WS 65 MiB ok=%d len=%llu first=0x%02x last=0x%02x",
          sctx.ws_ok, (unsigned long long)sctx.ws_frame_len, sctx.ws_first, sctx.ws_last);
}

/* ---------- 4. SIB-ALIM-15 & SIB-H17HR-8 (registry.cpp) ---------- */
static void test_registry_limits_and_inherit(void)
{
    WCHAR kname[128];
    wsprintfW(kname, L"Software\\TitaniaP132Reg_%lu", (unsigned long)GetCurrentProcessId());
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HKEY hk = NULL;
    DWORD disp = 0;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, kname, 0, NULL, 0, KEY_ALL_ACCESS, &sa, &hk, &disp);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW inherit r=%ld", (long)r);
    if (hk) {
        DWORD flags = 0;
        CHECK(GetHandleInformation((HANDLE)hk, &flags) && (flags & HANDLE_FLAG_INHERIT),
              "RegCreateKeyExW bInheritHandle=TRUE flags=0x%lx", (unsigned long)flags);

        /* Non-inheritable key */
        SECURITY_ATTRIBUTES sa0 = { sizeof(sa0), NULL, FALSE };
        HKEY hk0 = NULL;
        r = RegCreateKeyExW(hk, L"NoInh", 0, NULL, 0, KEY_ALL_ACCESS, &sa0, &hk0, NULL);
        CHECK(r == ERROR_SUCCESS && hk0 != NULL, "RegCreateKeyExW non-inherit r=%ld", (long)r);
        if (hk0) {
            DWORD f0 = 0xFF;
            CHECK(GetHandleInformation((HANDLE)hk0, &f0) && !(f0 & HANDLE_FLAG_INHERIT),
                  "RegCreateKeyExW bInheritHandle=FALSE flags=0x%lx", (unsigned long)f0);
            RegCloseKey(hk0);
        }

        /* R1 #4: RegCreateKeyExW with SACL-denied SD + bInheritHandle=TRUE must fail with NULL *out */
        {
            SECURITY_DESCRIPTOR sd;
            InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
            SetSecurityDescriptorSacl(&sd, TRUE, NULL, FALSE);
            SECURITY_ATTRIBUTES sa_sacl = { sizeof(sa_sacl), &sd, TRUE };
            HKEY hks = (HKEY)(uintptr_t)0xDEAD;
            LONG rs = RegCreateKeyExW(hk, L"SaclDenied", 0, NULL, 0, KEY_ALL_ACCESS, &sa_sacl, &hks, NULL);
            CHECK(rs == ERROR_ACCESS_DENIED && hks == NULL,
                  "RegCreateKeyExW SACL denied + inherit rs=%ld hks=%p", (long)rs, (void *)hks);
            RegDeleteKeyW(hk, L"SaclDenied");
        }

        /* 4 MiB REG_BINARY round-trip (exercises streaming 64 KiB log write) */
        const DWORD bsz = 4u * 1024u * 1024u;
        BYTE *bbuf = (BYTE *)VirtualAlloc(NULL, bsz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(bbuf != NULL, "VirtualAlloc 4 MiB reg bin");
        if (bbuf) {
            bbuf[0] = 0x11; bbuf[bsz - 1] = 0xEE;
            r = RegSetValueExW(hk, L"Bin4M", 0, REG_BINARY, bbuf, bsz);
            CHECK(r == ERROR_SUCCESS, "RegSetValueExW 4 MiB binary r=%ld", (long)r);
            BYTE *qbuf = (BYTE *)VirtualAlloc(NULL, bsz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            DWORD qlen = bsz, qtype = 0;
            r = RegQueryValueExW(hk, L"Bin4M", NULL, &qtype, qbuf, &qlen);
            CHECK(r == ERROR_SUCCESS && qtype == REG_BINARY && qlen == bsz && qbuf[0] == 0x11 && qbuf[bsz - 1] == 0xEE,
                  "RegQueryValueExW 4 MiB binary r=%ld len=%lu", (long)r, (unsigned long)qlen);
            VirtualFree(qbuf, 0, MEM_RELEASE);
            VirtualFree(bbuf, 0, MEM_RELEASE);
        }

        /* 260 MiB ANSI REG_SZ -> 520 MiB UTF-16 raw (> old REG_MAX_VAL = 512 MiB) */
        const DWORD asz = 260u * 1024u * 1024u;
        char *abuf = (char *)VirtualAlloc(NULL, asz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(abuf != NULL, "VirtualAlloc 260 MiB reg sz");
        if (abuf) {
            memset(abuf, 'A', asz - 1);
            abuf[0] = 'X';
            abuf[asz - 2] = 'Z';
            abuf[asz - 1] = '\0';
            r = RegSetValueExA(hk, "BigSz", 0, REG_SZ, (const BYTE *)abuf, asz);
            CHECK(r == ERROR_SUCCESS, "RegSetValueExA 260 MiB (520 MiB UTF-16 > 512 MiB cap) r=%ld", (long)r);
            VirtualFree(abuf, 0, MEM_RELEASE);
            DWORD qlen = 0, qtype = 0;
            r = RegQueryValueExW(hk, L"BigSz", NULL, &qtype, NULL, &qlen);
            CHECK(r == ERROR_SUCCESS && qtype == REG_SZ && qlen == asz * 2u,
                  "RegQueryValueExW 520 MiB size r=%ld type=%lu len=%lu", (long)r, (unsigned long)qtype, (unsigned long)qlen);
            RegDeleteValueW(hk, L"BigSz");
        }
        RegDeleteKeyW(hk, L"NoInh");
        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, kname);
    }
}

/* ---------- 5. SIB-ALIM-3 (win32u_ext.cpp): >16 MiB WM_COPYDATA ---------- */
static DWORD g_cd_cb;
static BYTE g_cd_first, g_cd_last;
static LRESULT CALLBACK cd_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_COPYDATA) {
        const COPYDATASTRUCT *cds = (const COPYDATASTRUCT *)lp;
        if (cds && cds->dwData == 0xCAFE && cds->lpData && cds->cbData > 0) {
            const BYTE *p = (const BYTE *)cds->lpData;
            g_cd_cb = cds->cbData;
            g_cd_first = p[0];
            g_cd_last = p[cds->cbData - 1];
            return 0x1337;
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_win32u_copydata(void)
{
    typedef LRESULT (WINAPI *pfn_NtUserMessageCall)(HWND, UINT, WPARAM, LPARAM, ULONG_PTR, DWORD, BOOL);
    HMODULE hw32u = LoadLibraryA("win32u.dll");
    pfn_NtUserMessageCall pCall = hw32u ? (pfn_NtUserMessageCall)GetProcAddress(hw32u, "NtUserMessageCall") : NULL;
    CHECK(pCall != NULL, "resolve win32u!NtUserMessageCall");
    if (!pCall) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = cd_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitaniaP132CopyDataCls";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW HWND_MESSAGE");
    if (hw) {
        const DWORD csz = 17u * 1024u * 1024u;
        BYTE *buf = (BYTE *)VirtualAlloc(NULL, csz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(buf != NULL, "VirtualAlloc 17 MiB WM_COPYDATA");
        if (buf) {
            buf[0] = 0x42;
            buf[csz - 1] = 0x99;
            COPYDATASTRUCT cds = { 0xCAFE, csz, buf };
            g_cd_cb = 0; g_cd_first = 0; g_cd_last = 0;
            LRESULT lr = pCall(hw, WM_COPYDATA, (WPARAM)hw, (LPARAM)&cds, 0, 0x02b1 /* NtUserSendMessage */, FALSE);
            CHECK(lr == 0x1337 && g_cd_cb == csz && g_cd_first == 0x42 && g_cd_last == 0x99,
                  "NtUserMessageCall WM_COPYDATA 17 MiB lr=0x%lx cb=%lu f=0x%02x l=0x%02x",
                  (unsigned long)lr, (unsigned long)g_cd_cb, g_cd_first, g_cd_last);
            VirtualFree(buf, 0, MEM_RELEASE);
        }
        DestroyWindow(hw);
    }
}

/* ---------- 6. SIB-ALIM-10 & SIB-H17HR-7 (kernel32_ext.cpp) ---------- */
static void test_k32_dlldir_and_openthread(void)
{
    /* 6a. SetDllDirectoryW > 1024 and > 4096 chars */
    const DWORD long_len = 5000;
    WCHAR *wdir = (WCHAR *)malloc((long_len + 1) * sizeof(WCHAR));
    wdir[0] = L'C'; wdir[1] = L':'; wdir[2] = L'\\';
    for (DWORD i = 3; i < long_len; i++) wdir[i] = (i % 10 == 0) ? L'\\' : L'a';
    wdir[long_len] = 0;

    CHECK(SetDllDirectoryW(wdir), "SetDllDirectoryW 5000 chars");
    DWORD needw = GetDllDirectoryW(0, NULL);
    CHECK(needw == long_len + 1, "GetDllDirectoryW need=%lu expected=%lu", (unsigned long)needw, (unsigned long)(long_len + 1));
    WCHAR *wout = (WCHAR *)calloc(long_len + 2, sizeof(WCHAR));
    DWORD gotw = GetDllDirectoryW(long_len + 1, wout);
    CHECK(gotw == long_len && wcscmp(wout, wdir) == 0, "GetDllDirectoryW round-trip got=%lu", (unsigned long)gotw);
    free(wout);

    DWORD needa = GetDllDirectoryA(0, NULL);
    CHECK(needa == long_len + 1, "GetDllDirectoryA need=%lu expected=%lu", (unsigned long)needa, (unsigned long)(long_len + 1));
    char *aout = (char *)calloc(long_len + 2, 1);
    DWORD gota = GetDllDirectoryA(long_len + 1, aout);
    CHECK(gota == long_len && strlen(aout) == long_len && aout[long_len - 1] == 'a',
          "GetDllDirectoryA 5000 chars (no 4096 trunc) got=%lu strlen=%lu", (unsigned long)gota, (unsigned long)strlen(aout));
    free(aout);
    free(wdir);
    CHECK(SetDllDirectoryW(NULL), "SetDllDirectoryW(NULL) reset");

    /* 6b. OpenThread local atomic inherit */
    HANDLE ht1 = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, TRUE, GetCurrentThreadId());
    CHECK(ht1 != NULL, "OpenThread local inherit=TRUE");
    if (ht1) {
        DWORD fl = 0;
        CHECK(GetHandleInformation(ht1, &fl) && (fl & HANDLE_FLAG_INHERIT), "OpenThread local inherit flag=0x%lx", (unsigned long)fl);
        CloseHandle(ht1);
    }
    HANDLE ht0 = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    CHECK(ht0 != NULL, "OpenThread local inherit=FALSE");
    if (ht0) {
        DWORD fl = 0xFF;
        CHECK(GetHandleInformation(ht0, &fl) && !(fl & HANDLE_FLAG_INHERIT), "OpenThread local non-inherit flag=0x%lx", (unsigned long)fl);
        CloseHandle(ht0);
    }

    /* 6c. OpenThread remote atomic inherit + access rights */
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    wsprintfW(cmd, L"\"%s\" --child", exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi), "spawn suspended child");
    if (pi.hProcess) {
        HANDLE hrt = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, TRUE, pi.dwThreadId);
        CHECK(hrt != NULL, "OpenThread remote inherit=TRUE");
        if (hrt) {
            DWORD fl = 0, code = 0;
            CHECK(GetHandleInformation(hrt, &fl) && (fl & HANDLE_FLAG_INHERIT),
                  "OpenThread remote inherit flag=0x%lx", (unsigned long)fl);
            CHECK(GetExitCodeThread(hrt, &code) && code == STILL_ACTIVE,
                  "OpenThread remote GetExitCodeThread code=0x%lx", (unsigned long)code);
            SetLastError(0);
            DWORD sr = ResumeThread(hrt);
            CHECK(sr == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED,
                  "OpenThread remote ResumeThread denied sr=%lu err=%lu", (unsigned long)sr, (unsigned long)GetLastError());
            CloseHandle(hrt);
        }
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child") == 0) {
        Sleep(10000);
        return 0;
    }
    if (argc > 2 && strcmp(argv[1], "--pipe-crash") == 0) {
        WCHAR wpn[128];
        MultiByteToWideChar(CP_ACP, 0, argv[2], -1, wpn, 128);
        HANDLE hs[270];
        for (int i = 0; i < 270; i++)
            hs[i] = CreateNamedPipeW(wpn, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                     PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, NULL);
        HANDLE ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"Local\\TitaniaP132PipeCrashReady");
        if (ev) { SetEvent(ev); CloseHandle(ev); }
        Sleep(30000);
        (void)hs;
        return 0;
    }
    test_fcap_mssign_wintrust();
    test_pipe_limits();
    test_http_ws_limits();
    test_registry_limits_and_inherit();
    test_win32u_copydata();
    test_k32_dlldir_and_openthread();
    if (g_fail) {
        printf("TEST_P132_FCAPP_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P132_FCAPP_1440 OK\n");
    return 0;
}
