/*
 * Regression test for Hunt-8 Wave 2 Batch 2C (7 bugs):
 *   1. H8P-4  (crypt32):  CryptMsgUpdate guest copy off m->lock + bounded buffers + HASHED_ENCODE_INFO TOCTOU
 *   2. H8P-7  (crypt32):  FileView::map_fd no file-backed mmap SIGBUS on concurrent file truncation
 *   3. H8P-5  (shlwapi / ole32): MemStream Read/Write bounce off mb->m; HGlobalLockBytes probe buf/got/put/st
 *   4. H8P-10 (schannel): ImportSecurityContext SecBuffer snapshot, cbBuffer cap, local copy parse (no TOCTOU)
 *   5. H8U-10 (dssenh):   CALG_HMAC streaming via EVP_MAC_CTX + CPDuplicateHash + HP_HMAC_INFO state check
 *   6. H8S-6  (wintrust): CryptCATOpen(CREATENEW) & CryptCATPersistStore enforce Win32 share/RO checks
 *   7. H8U-6  (mssign32 / netapi32): PvkPrivateKey*A & Ds*A decode/encode ANSI strings as ACP (not UTF-8)
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <objidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#ifndef STG_E_INVALIDPOINTER
#define STG_E_INVALIDPOINTER ((HRESULT)0x80030009L)
#endif
#ifndef SEC_E_OK
#define SEC_E_OK ((LONG)0x00000000L)
#endif
#ifndef SEC_E_INVALID_TOKEN
#define SEC_E_INVALID_TOKEN ((LONG)0x80090308L)
#endif
#ifndef NTE_BAD_HASH_STATE
#define NTE_BAD_HASH_STATE ((DWORD)0x8009000CL)
#endif
#ifndef CRYPTCAT_OPEN_CREATENEW
#define CRYPTCAT_OPEN_CREATENEW 0x00000001u
#define CRYPTCAT_OPEN_EXISTING  0x00000004u
#define CRYPTCAT_VERSION_1      0x100u
#endif

/* ================================================================== 1. H8P-4: CryptMsgUpdate / open_encode */
typedef struct {
    DWORD cbContent;
    BOOL (WINAPI *pfnStreamOutput)(const void *, BYTE *, DWORD, BOOL);
    void *pvArg;
} MY_CMSG_STREAM_INFO;

static BOOL WINAPI dummy_stream_cb(const void *arg, BYTE *pb, DWORD cb, BOOL final)
{
    (void)arg; (void)pb; (void)cb; (void)final;
    return TRUE;
}

typedef struct {
    volatile LONG stop;
    void *buf;
    SIZE_T sz;
} ProtectRace;

static DWORD WINAPI protect_race_thread(void *arg)
{
    ProtectRace *r = (ProtectRace *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        VirtualProtect(r->buf, r->sz, PAGE_NOACCESS, &oldp);
        SwitchToThread();
        VirtualProtect(r->buf, r->sz, PAGE_READWRITE, &oldp);
        SwitchToThread();
    }
    VirtualProtect(r->buf, r->sz, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_h8p4_cmsg(void *noacc)
{
    HMODULE c32 = LoadLibraryA("crypt32.dll");
    CHECK(c32 != NULL, "LoadLibraryA(crypt32.dll)");
    if (!c32) return;

    HCRYPTMSG (WINAPI *pOpenEnc)(DWORD, DWORD, DWORD, const void *, LPCSTR, void *) =
        (void *)GetProcAddress(c32, "CryptMsgOpenToEncode");
    HCRYPTMSG (WINAPI *pOpenDec)(DWORD, DWORD, DWORD, HCRYPTPROV_LEGACY, PCERT_INFO, void *) =
        (void *)GetProcAddress(c32, "CryptMsgOpenToDecode");
    BOOL (WINAPI *pUpdate)(HCRYPTMSG, const BYTE *, DWORD, BOOL) =
        (void *)GetProcAddress(c32, "CryptMsgUpdate");
    BOOL (WINAPI *pGetParam)(HCRYPTMSG, DWORD, DWORD, void *, DWORD *) =
        (void *)GetProcAddress(c32, "CryptMsgGetParam");
    BOOL (WINAPI *pClose)(HCRYPTMSG) =
        (void *)GetProcAddress(c32, "CryptMsgClose");
    CHECK(pOpenEnc && pOpenDec && pUpdate && pGetParam && pClose, "crypt32 CryptMsg* exports");
    if (!pOpenEnc || !pOpenDec || !pUpdate || !pGetParam || !pClose) return;

    /* Invalid guest pointer to CryptMsgUpdate must fail cleanly */
    CMSG_HASHED_ENCODE_INFO hi;
    memset(&hi, 0, sizeof(hi));
    hi.cbSize = sizeof(hi);
    hi.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    HCRYPTMSG hm = pOpenEnc(PKCS_7_ASN_ENCODING, CMSG_DETACHED_FLAG, CMSG_HASHED, &hi, NULL, NULL);
    CHECK(hm != NULL, "CryptMsgOpenToEncode(HASHED)");
    if (hm) {
        SetLastError(0);
        BOOL ok = pUpdate(hm, (const BYTE *)noacc, 64, FALSE);
        CHECK(!ok && GetLastError() == (DWORD)E_INVALIDARG,
              "CryptMsgUpdate(noacc) ok=%d gle=0x%lx", ok, (unsigned long)GetLastError());

        /* Concurrent VirtualProtect(PAGE_NOACCESS) race while CryptMsgUpdate reads guest buffer */
        void *rbuf = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(rbuf != NULL, "VirtualAlloc race buf");
        if (rbuf) {
            memset(rbuf, 0x42, 65536);
            ProtectRace pr = { 0, rbuf, 65536 };
            HANDLE th = CreateThread(NULL, 0, protect_race_thread, &pr, 0, NULL);
            CHECK(th != NULL, "CreateThread protect_race");
            if (th) {
                for (int i = 0; i < 60; i++)
                    pUpdate(hm, (const BYTE *)rbuf, 65536, FALSE);
                InterlockedExchange(&pr.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
            VirtualFree(rbuf, 0, MEM_RELEASE);
        }
        pClose(hm);
    }

    /* Unbounded open_encode HASHED_ENCODE_INFO Parameters blob cap */
    {
        CMSG_HASHED_ENCODE_INFO bad_hi;
        memset(&bad_hi, 0, sizeof(bad_hi));
        bad_hi.cbSize = sizeof(bad_hi);
        bad_hi.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
        BYTE small_b[4] = { 5, 0, 0, 0 };
        bad_hi.HashAlgorithm.Parameters.pbData = small_b;
        bad_hi.HashAlgorithm.Parameters.cbData = 32u << 20; /* 32 MiB > cap */
        SetLastError(0);
        HCRYPTMSG bad_m = pOpenEnc(PKCS_7_ASN_ENCODING, 0, CMSG_HASHED, &bad_hi, NULL, NULL);
        CHECK(bad_m == NULL, "open_encode huge Parameters blob rejected");
        if (bad_m) pClose(bad_m);
    }

    /* Cumulative streamed decode >64 MiB (5 x 16 MiB = 80 MiB) succeeds without artificial 64 MiB cap */
    {
        MY_CMSG_STREAM_INFO si;
        si.cbContent = 0xFFFFFFFFu;
        si.pfnStreamOutput = dummy_stream_cb;
        si.pvArg = NULL;
        HCRYPTMSG dm = pOpenDec(PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, &si);
        CHECK(dm != NULL, "CryptMsgOpenToDecode(streamed)");
        if (dm) {
            DWORD chunk_sz = 16u << 20;
            BYTE *chunk = (BYTE *)VirtualAlloc(NULL, chunk_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(chunk != NULL, "VirtualAlloc 16 MiB chunk");
            if (chunk) {
                /* Start with indefinite ContentInfo + incomplete 80 MiB OID so walker buffers across updates */
                chunk[0] = 0x30; chunk[1] = 0x80;
                chunk[2] = 0x06; chunk[3] = 0x84; chunk[4] = 0x05; chunk[5] = 0x00; chunk[6] = 0x00; chunk[7] = 0x00;
                int ok_chunks = 0;
                DWORD last_gle = 0;
                for (int i = 0; i < 5; i++) {
                    SetLastError(0);
                    BOOL ok = pUpdate(dm, chunk, chunk_sz, FALSE);
                    if (!ok) {
                        last_gle = GetLastError();
                        break;
                    }
                    ok_chunks++;
                    memset(chunk, 0x01, 8);
                }
                CHECK(ok_chunks == 5, "CryptMsgUpdate cumulative 80MiB (>64MiB) succeeds (ok=%d gle=%lu)",
                      ok_chunks, (unsigned long)last_gle);

                /* Detached CMSG_ENVELOPED decode (m->st == S_DATA_FINAL, !m->cx) cumulative >64MiB
                 * in both non-streamed and streamed modes succeeds without artificial 64 MiB cap */
                CMSG_ENVELOPED_ENCODE_INFO ei;
                memset(&ei, 0, sizeof(ei));
                ei.cbSize = sizeof(ei);
                ei.ContentEncryptionAlgorithm.pszObjId = (LPSTR)"2.16.840.1.101.3.4.1.2"; /* AES-128-CBC */
                HCRYPTMSG em = pOpenEnc(PKCS_7_ASN_ENCODING, CMSG_DETACHED_FLAG, CMSG_ENVELOPED, &ei, NULL, NULL);
                CHECK(em != NULL, "CryptMsgOpenToEncode(detached ENVELOPED)");
                if (em) {
                    BYTE env_der[512];
                    DWORD env_len = sizeof(env_der);
                    BOOL enc_ok = pUpdate(em, NULL, 0, TRUE) &&
                                  pGetParam(em, CMSG_CONTENT_PARAM, 0, env_der, &env_len) && env_len > 0;
                    CHECK(enc_ok, "encode detached ENVELOPED header len=%lu", (unsigned long)env_len);
                    pClose(em);
                    if (enc_ok) {
                        for (int streamed = 0; streamed <= 1; streamed++) {
                            HCRYPTMSG edm = pOpenDec(PKCS_7_ASN_ENCODING, CMSG_DETACHED_FLAG, 0, 0, NULL,
                                                     streamed ? &si : NULL);
                            CHECK(edm != NULL, "OpenToDecode detached ENVELOPED streamed=%d", streamed);
                            if (edm) {
                                CHECK(pUpdate(edm, env_der, env_len, TRUE), "feed detached ENVELOPED header streamed=%d", streamed);
                                int env_ok = 0;
                                DWORD env_gle = 0;
                                for (int i = 0; i < 5; i++) {
                                    SetLastError(0);
                                    if (!pUpdate(edm, chunk, chunk_sz, FALSE)) {
                                        env_gle = GetLastError();
                                        break;
                                    }
                                    env_ok++;
                                }
                                CHECK(env_ok == 5, "detached ENVELOPED 80MiB (>64MiB) streamed=%d succeeds (ok=%d gle=%lu)",
                                      streamed, env_ok, (unsigned long)env_gle);
                                pClose(edm);
                            }
                        }
                    }
                }
                VirtualFree(chunk, 0, MEM_RELEASE);
            }
            pClose(dm);
        }
    }
}

/* ================================================================== 2. H8P-7: FileView::map_fd truncation race */
typedef struct {
    volatile LONG stop;
    WCHAR path[MAX_PATH];
} TruncRace;

static DWORD WINAPI trunc_race_thread(void *arg)
{
    TruncRace *r = (TruncRace *)arg;
    BYTE page[65536];
    memset(page, 0x30, sizeof(page));
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        HANDLE h = CreateFileW(r->path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            SetFilePointer(h, 0, NULL, FILE_BEGIN);
            SetEndOfFile(h);
            SwitchToThread();
            SetFilePointer(h, 0, NULL, FILE_BEGIN);
            WriteFile(h, page, sizeof(page), &w, NULL);
            CloseHandle(h);
        }
        SwitchToThread();
    }
    return 0;
}

static void test_h8p7_fileview_trunc(void)
{
    HMODULE c32 = LoadLibraryA("crypt32.dll");
    HMODULE wt = LoadLibraryA("wintrust.dll");
    CHECK(c32 && wt, "LoadLibrary crypt32/wintrust");
    if (!c32 || !wt) return;

    BOOL (WINAPI *pQueryObj)(DWORD, const void *, DWORD, DWORD, DWORD, DWORD *, DWORD *, DWORD *, HCERTSTORE *, HCRYPTMSG *, const void **) =
        (void *)GetProcAddress(c32, "CryptQueryObject");
    BOOL (WINAPI *pCalcHash)(HANDLE, DWORD *, BYTE *, DWORD) =
        (void *)GetProcAddress(wt, "CryptCATAdminCalcHashFromFileHandle");
    CHECK(pQueryObj && pCalcHash, "CryptQueryObject / CryptCATAdminCalcHashFromFileHandle");
    if (!pQueryObj || !pCalcHash) return;

    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"h8t", 0, path);

    BYTE init_data[65536];
    memset(init_data, 0x30, sizeof(init_data));
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create trunc test file");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hf, init_data, sizeof(init_data), &w, NULL);
        CloseHandle(hf);
    }

    TruncRace tr;
    tr.stop = 0;
    lstrcpynW(tr.path, path, MAX_PATH);
    HANDLE th = CreateThread(NULL, 0, trunc_race_thread, &tr, 0, NULL);
    CHECK(th != NULL, "CreateThread trunc_race");
    if (th) {
        for (int i = 0; i < 60; i++) {
            DWORD enc = 0, ctype = 0, ftype = 0;
            pQueryObj(CERT_QUERY_OBJECT_FILE, path, CERT_QUERY_CONTENT_FLAG_ALL,
                      CERT_QUERY_FORMAT_FLAG_ALL, 0, &enc, &ctype, &ftype, NULL, NULL, NULL);
            HANDLE hr = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hr != INVALID_HANDLE_VALUE) {
                BYTE hash[64];
                DWORD cb = sizeof(hash);
                pCalcHash(hr, &cb, hash, 0);
                CloseHandle(hr);
            }
        }
        InterlockedExchange(&tr.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    DeleteFileW(path);
}

/* ================================================================== 4. H8P-10: Schannel ImportSecurityContext */
typedef struct {
    ULONG cbBuffer;
    ULONG BufferType;
    void *pvBuffer;
} MY_SEC_BUFFER;

typedef struct {
    ULONG_PTR dwLower;
    ULONG_PTR dwUpper;
} MY_SEC_HANDLE;

#pragma pack(push, 1)
typedef struct {
    char magic[4];
    uint32_t version;
    uint32_t min_ver;
    uint32_t max_ver;
    uint32_t flags;
    uint32_t target_len;
    uint32_t sess_len;
    uint8_t sign_key[32];
} MY_EXPORTED_CTX_HDR;
#pragma pack(pop)

typedef struct {
    volatile LONG stop;
    MY_SEC_BUFFER *sb;
    ULONG small_sz;
    ULONG big_sz;
} SbRace;

static DWORD WINAPI sb_race_thread(void *arg)
{
    SbRace *r = (SbRace *)arg;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        r->sb->cbBuffer = r->big_sz;
        SwitchToThread();
        r->sb->cbBuffer = r->small_sz;
        SwitchToThread();
    }
    return 0;
}

static void test_h8p10_schannel(void)
{
    HMODULE sec = LoadLibraryA("secur32.dll");
    CHECK(sec != NULL, "LoadLibraryA(secur32.dll)");
    if (!sec) return;

    LONG (WINAPI *pImportA)(const char *, MY_SEC_BUFFER *, void *, MY_SEC_HANDLE *) =
        (void *)GetProcAddress(sec, "ImportSecurityContextA");
    LONG (WINAPI *pDelete)(MY_SEC_HANDLE *) =
        (void *)GetProcAddress(sec, "DeleteSecurityContext");
    CHECK(pImportA && pDelete, "ImportSecurityContextA / DeleteSecurityContext");
    if (!pImportA || !pDelete) return;

    const char *pkg = "Microsoft Unified Security Protocol Provider";

    /* 1. Oversized cbBuffer (> sizeof(hdr) + 4096 + 65536) rejected with SEC_E_INVALID_TOKEN */
    {
        SIZE_T huge_sz = 128u * 1024u;
        BYTE *buf = (BYTE *)VirtualAlloc(NULL, huge_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(buf != NULL, "VirtualAlloc huge secbuf");
        if (buf) {
            MY_EXPORTED_CTX_HDR hdr;
            memset(&hdr, 0, sizeof(hdr));
            memcpy(hdr.magic, "TTEX", 4);
            hdr.version = 1;
            hdr.min_ver = 0x0303;
            hdr.max_ver = 0x0303;
            hdr.target_len = 0;
            hdr.sess_len = 0;
            memcpy(buf, &hdr, sizeof(hdr));
            MY_SEC_BUFFER sb = { (ULONG)huge_sz, 0, buf };
            MY_SEC_HANDLE ctx = { 0, 0 };
            LONG st = pImportA(pkg, &sb, NULL, &ctx);
            CHECK(st == SEC_E_INVALID_TOKEN, "ImportSecurityContext huge cbBuffer st=0x%lx", (unsigned long)st);
            if (st == SEC_E_OK) pDelete(&ctx);
            VirtualFree(buf, 0, MEM_RELEASE);
        }
    }

    /* 2. Valid small exported context header round-trip succeeds */
    {
        const char *host = "example.com";
        DWORD hlen = (DWORD)strlen(host);
        BYTE buf[256];
        memset(buf, 0, sizeof(buf));
        MY_EXPORTED_CTX_HDR hdr;
        memset(&hdr, 0, sizeof(hdr));
        memcpy(hdr.magic, "TTEX", 4);
        hdr.version = 1;
        hdr.min_ver = 0x0303;
        hdr.max_ver = 0x0303;
        hdr.target_len = hlen;
        hdr.sess_len = 0;
        memcpy(buf, &hdr, sizeof(hdr));
        memcpy(buf + sizeof(hdr), host, hlen);
        MY_SEC_BUFFER sb = { (ULONG)(sizeof(hdr) + hlen), 0, buf };
        MY_SEC_HANDLE ctx = { 0, 0 };
        LONG st = pImportA(pkg, &sb, NULL, &ctx);
        CHECK(st == SEC_E_OK, "ImportSecurityContext valid hdr st=0x%lx", (unsigned long)st);
        if (st == SEC_E_OK) pDelete(&ctx);
    }

    /* 3. Concurrent cbBuffer TOCTOU race across page boundary -> no crash */
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pages != NULL, "VirtualAlloc 2 pages");
        if (pages) {
            DWORD oldp = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            BYTE *tail = pages + 4096 - sizeof(MY_EXPORTED_CTX_HDR);
            MY_EXPORTED_CTX_HDR hdr;
            memset(&hdr, 0, sizeof(hdr));
            memcpy(hdr.magic, "TTEX", 4);
            hdr.version = 1;
            hdr.min_ver = 0x0303;
            hdr.max_ver = 0x0303;
            hdr.target_len = 256; /* reaches into PAGE_NOACCESS if TOCTOU lets big_sz pass */
            hdr.sess_len = 0;
            memcpy(tail, &hdr, sizeof(hdr));
            MY_SEC_BUFFER sb = { (ULONG)sizeof(hdr), 0, tail };
            SbRace sr = { 0, &sb, (ULONG)sizeof(hdr), (ULONG)(sizeof(hdr) + 512) };
            HANDLE th = CreateThread(NULL, 0, sb_race_thread, &sr, 0, NULL);
            CHECK(th != NULL, "CreateThread sb_race");
            if (th) {
                for (int i = 0; i < 200; i++) {
                    MY_SEC_HANDLE ctx = { 0, 0 };
                    LONG st = pImportA(pkg, &sb, NULL, &ctx);
                    if (st == SEC_E_OK) pDelete(&ctx);
                }
                InterlockedExchange(&sr.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }
}

/* ================================================================== 5. H8U-10: dssenh CALG_HMAC streaming */
typedef struct {
    DWORD Version;
    void *FuncVerifyImage;
    void *FuncReturnhWnd;
    DWORD dwProvType;
    BYTE *pbContextInfo;
    DWORD cbContextInfo;
    const char *pszProvName;
} DSS_VTABLE_A;

typedef struct {
    BLOBHEADER hdr;
    DWORD keylen;
    BYTE key[4];
} PLAIN_RC4_BLOB;

static void test_h8u10_dssenh_hmac(void)
{
    HMODULE dss = LoadLibraryA("dssenh.dll");
    CHECK(dss != NULL, "LoadLibraryA(dssenh.dll)");
    if (!dss) return;

    BOOL (WINAPI *pAcquire)(HCRYPTPROV *, const char *, DWORD, const DSS_VTABLE_A *) = (void *)GetProcAddress(dss, "CPAcquireContext");
    BOOL (WINAPI *pRelease)(HCRYPTPROV, DWORD) = (void *)GetProcAddress(dss, "CPReleaseContext");
    BOOL (WINAPI *pImportKey)(HCRYPTPROV, const BYTE *, DWORD, HCRYPTKEY, DWORD, HCRYPTKEY *) = (void *)GetProcAddress(dss, "CPImportKey");
    BOOL (WINAPI *pDestroyKey)(HCRYPTPROV, HCRYPTKEY) = (void *)GetProcAddress(dss, "CPDestroyKey");
    BOOL (WINAPI *pCreateHash)(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *) = (void *)GetProcAddress(dss, "CPCreateHash");
    BOOL (WINAPI *pDestroyHash)(HCRYPTPROV, HCRYPTHASH) = (void *)GetProcAddress(dss, "CPDestroyHash");
    BOOL (WINAPI *pDupHash)(HCRYPTPROV, HCRYPTHASH, DWORD *, DWORD, HCRYPTHASH *) = (void *)GetProcAddress(dss, "CPDuplicateHash");
    BOOL (WINAPI *pHashData)(HCRYPTPROV, HCRYPTHASH, const BYTE *, DWORD, DWORD) = (void *)GetProcAddress(dss, "CPHashData");
    BOOL (WINAPI *pGetHash)(HCRYPTPROV, HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD) = (void *)GetProcAddress(dss, "CPGetHashParam");
    BOOL (WINAPI *pSetHash)(HCRYPTPROV, HCRYPTHASH, DWORD, const BYTE *, DWORD) = (void *)GetProcAddress(dss, "CPSetHashParam");
    CHECK(pAcquire && pRelease && pImportKey && pDestroyKey && pCreateHash && pDestroyHash &&
          pDupHash && pHashData && pGetHash && pSetHash, "dssenh exports");
    if (!pAcquire || !pImportKey || !pCreateHash || !pDupHash || !pHashData || !pGetHash || !pSetHash) return;

    DSS_VTABLE_A vt;
    memset(&vt, 0, sizeof(vt));
    vt.Version = 3;
    vt.dwProvType = PROV_DSS_DH;
    HCRYPTPROV hprov = 0;
    CHECK(pAcquire(&hprov, NULL, CRYPT_VERIFYCONTEXT, &vt), "dssenh CPAcquireContext");
    if (!hprov) return;

    /* RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?" */
    PLAIN_RC4_BLOB kb;
    memset(&kb, 0, sizeof(kb));
    kb.hdr.bType = PLAINTEXTKEYBLOB;
    kb.hdr.bVersion = CUR_BLOB_VERSION;
    kb.hdr.aiKeyAlg = CALG_RC4;
    kb.keylen = 4;
    memcpy(kb.key, "Jefe", 4);

    HCRYPTKEY hkey = 0;
    CHECK(pImportKey(hprov, (const BYTE *)&kb, sizeof(kb), 0, 0, &hkey), "dssenh CPImportKey(Jefe)");
    if (hkey) {
        HCRYPTHASH h1 = 0, h2 = 0;
        CHECK(pCreateHash(hprov, CALG_HMAC, hkey, 0, &h1), "dssenh CPCreateHash(CALG_HMAC)");
        if (h1) {
            HMAC_INFO hi;
            memset(&hi, 0, sizeof(hi));
            hi.HashAlgid = CALG_SHA_256;
            CHECK(pSetHash(hprov, h1, HP_HMAC_INFO, (const BYTE *)&hi, 0), "dssenh HP_HMAC_INFO(SHA256)");

            const char *part1 = "what do ya want ";
            const char *part2 = "for nothing?";
            const char *alt2  = "for something?";
            CHECK(pHashData(hprov, h1, (const BYTE *)part1, (DWORD)strlen(part1), 0), "CPHashData part1");

            /* Setting HP_HMAC_INFO after streaming started must fail with NTE_BAD_HASH_STATE */
            SetLastError(0);
            HMAC_INFO hi_md5;
            memset(&hi_md5, 0, sizeof(hi_md5));
            hi_md5.HashAlgid = CALG_MD5;
            BOOL late_set = pSetHash(hprov, h1, HP_HMAC_INFO, (const BYTE *)&hi_md5, 0);
            CHECK(!late_set && GetLastError() == NTE_BAD_HASH_STATE,
                  "HP_HMAC_INFO after CPHashData rejected ok=%d gle=0x%lx", late_set, (unsigned long)GetLastError());

            /* Duplicate mid-stream: h1 gets part2 (RFC 4231), h2 gets alt2 */
            CHECK(pDupHash(hprov, h1, NULL, 0, &h2), "CPDuplicateHash mid-stream");
            CHECK(pHashData(hprov, h1, (const BYTE *)part2, (DWORD)strlen(part2), 0), "CPHashData part2");
            if (h2) CHECK(pHashData(hprov, h2, (const BYTE *)alt2, (DWORD)strlen(alt2), 0), "CPHashData alt2");

            static const BYTE rfc4231_tc2[32] = {
                0x5b,0xdc,0xc1,0x46,0xbf,0x60,0x75,0x4e,0x6a,0x04,0x24,0x26,0x08,0x95,0x75,0xc7,
                0x5a,0x00,0x3f,0x08,0x9d,0x27,0x39,0x83,0x9d,0xec,0x58,0xb9,0x64,0xec,0x38,0x43
            };
            BYTE d1[32] = { 0 }, d2[32] = { 0 };
            DWORD l1 = sizeof(d1), l2 = sizeof(d2);
            CHECK(pGetHash(hprov, h1, HP_HASHVAL, d1, &l1, 0) && l1 == 32 &&
                  memcmp(d1, rfc4231_tc2, 32) == 0, "dssenh HMAC-SHA256 matches RFC 4231 TC2");
            if (h2) {
                CHECK(pGetHash(hprov, h2, HP_HASHVAL, d2, &l2, 0) && l2 == 32 &&
                      memcmp(d1, d2, 32) != 0, "dssenh duplicated HMAC diverges cleanly");
                pDestroyHash(hprov, h2);
            }
            pDestroyHash(hprov, h1);
        }

        /* Multi-chunk streaming test (16 MiB across 256 x 64 KiB chunks) */
        HCRYPTHASH hs = 0;
        CHECK(pCreateHash(hprov, CALG_HMAC, hkey, 0, &hs), "dssenh streaming CALG_HMAC");
        if (hs) {
            HMAC_INFO hi;
            memset(&hi, 0, sizeof(hi));
            hi.HashAlgid = CALG_SHA_256;
            CHECK(pSetHash(hprov, hs, HP_HMAC_INFO, (const BYTE *)&hi, 0), "streaming HP_HMAC_INFO");
            BYTE blk[65536];
            memset(blk, 0x5A, sizeof(blk));
            BOOL ok = TRUE;
            for (int i = 0; i < 256 && ok; i++)
                ok = pHashData(hprov, hs, blk, sizeof(blk), 0);
            CHECK(ok, "streaming 16 MiB into dssenh CALG_HMAC");
            BYTE dig[32] = { 0 };
            DWORD dl = sizeof(dig);
            CHECK(pGetHash(hprov, hs, HP_HASHVAL, dig, &dl, 0) && dl == 32, "streaming HMAC finalize");
            pDestroyHash(hprov, hs);
        }
        pDestroyKey(hprov, hkey);
    }
    pRelease(hprov, 0);
}

/* ================================================================== 6. H8S-6: CryptCATOpen share/RO checks */
static void test_h8s6_wintrust_cat(void)
{
    HMODULE wt = LoadLibraryA("wintrust.dll");
    CHECK(wt != NULL, "LoadLibraryA(wintrust.dll)");
    if (!wt) return;

    HANDLE (WINAPI *pCatOpen)(WCHAR *, DWORD, HCRYPTPROV, DWORD, DWORD) = (void *)GetProcAddress(wt, "CryptCATOpen");
    BOOL (WINAPI *pCatClose)(HANDLE) = (void *)GetProcAddress(wt, "CryptCATClose");
    BOOL (WINAPI *pCatPersist)(HANDLE) = (void *)GetProcAddress(wt, "CryptCATPersistStore");
    CHECK(pCatOpen && pCatClose && pCatPersist, "wintrust CryptCAT* exports");
    if (!pCatOpen || !pCatClose || !pCatPersist) return;

    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"h8c", 0, path);

    /* Create and persist a real non-empty catalog */
    HANDLE hc = pCatOpen(path, CRYPTCAT_OPEN_CREATENEW, 0, CRYPTCAT_VERSION_1, 0);
    CHECK(hc != INVALID_HANDLE_VALUE, "initial CryptCATOpen(CREATENEW)");
    if (hc == INVALID_HANDLE_VALUE) { DeleteFileW(path); return; }
    CHECK(pCatPersist(hc), "initial CryptCATPersistStore");
    pCatClose(hc);

    /* Record original catalog bytes */
    BYTE orig[8192];
    DWORD orig_len = 0;
    {
        HANDLE hr = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hr != INVALID_HANDLE_VALUE, "open persisted cat for read");
        if (hr != INVALID_HANDLE_VALUE) {
            ReadFile(hr, orig, sizeof(orig), &orig_len, NULL);
            CHECK(orig_len > 16, "persisted cat non-empty len=%lu", (unsigned long)orig_len);

            /* While reader holds FILE_SHARE_READ (no FILE_SHARE_WRITE), CREATENEW must fail with
             * ERROR_SHARING_VIOLATION and MUST NOT truncate the existing catalog! */
            SetLastError(0);
            HANDLE hc2 = pCatOpen(path, CRYPTCAT_OPEN_CREATENEW, 0, CRYPTCAT_VERSION_1, 0);
            DWORD gle = GetLastError();
            CHECK(hc2 == INVALID_HANDLE_VALUE && gle == ERROR_SHARING_VIOLATION,
                  "CryptCATOpen(CREATENEW) while reader open: h=%p gle=%lu", hc2, (unsigned long)gle);
            if (hc2 != INVALID_HANDLE_VALUE) pCatClose(hc2);

            /* Verify catalog bytes are completely intact */
            BYTE after[8192];
            DWORD after_len = 0;
            SetFilePointer(hr, 0, NULL, FILE_BEGIN);
            ReadFile(hr, after, sizeof(after), &after_len, NULL);
            CHECK(after_len == orig_len && memcmp(orig, after, orig_len) == 0,
                  "existing cat preserved while reader open (before=%lu after=%lu)",
                  (unsigned long)orig_len, (unsigned long)after_len);
            CloseHandle(hr);
        }
    }

    /* Also verify CryptCATPersistStore fails with ERROR_SHARING_VIOLATION while reader holds FILE_SHARE_READ */
    {
        HANDLE hopen = pCatOpen(path, CRYPTCAT_OPEN_EXISTING, 0, 0, 0);
        CHECK(hopen != INVALID_HANDLE_VALUE, "CryptCATOpen(EXISTING)");
        if (hopen != INVALID_HANDLE_VALUE) {
            HANDLE hr = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hr != INVALID_HANDLE_VALUE, "open reader before PersistStore");
            if (hr != INVALID_HANDLE_VALUE) {
                SetLastError(0);
                BOOL ok = pCatPersist(hopen);
                CHECK(!ok && GetLastError() == ERROR_SHARING_VIOLATION,
                      "CryptCATPersistStore while reader open: ok=%d gle=%lu", ok, (unsigned long)GetLastError());
                CloseHandle(hr);
            }
            pCatClose(hopen);
        }
    }

    /* Read-only catalog must not be truncated by CREATENEW */
    SetFileAttributesW(path, FILE_ATTRIBUTE_READONLY);
    SetLastError(0);
    HANDLE hc_ro = pCatOpen(path, CRYPTCAT_OPEN_CREATENEW, 0, CRYPTCAT_VERSION_1, 0);
    CHECK(hc_ro == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
          "CryptCATOpen(CREATENEW) on RO cat: h=%p gle=%lu", hc_ro, (unsigned long)GetLastError());
    if (hc_ro != INVALID_HANDLE_VALUE) pCatClose(hc_ro);
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);

    /* Unlocked writable catalog: CREATENEW + Close empties file (Win11 26100 wintrust:crypt parity) */
    HANDLE hc3 = pCatOpen(path, CRYPTCAT_OPEN_CREATENEW, 0, CRYPTCAT_VERSION_1, 0);
    CHECK(hc3 != INVALID_HANDLE_VALUE, "unlocked CryptCATOpen(CREATENEW)");
    if (hc3 != INVALID_HANDLE_VALUE) pCatClose(hc3);
    {
        HANDLE hr = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hr != INVALID_HANDLE_VALUE) {
            DWORD fsz = GetFileSize(hr, NULL);
            CHECK(fsz == 0, "unlocked CREATENEW empties file (Win11 parity), size=%lu", (unsigned long)fsz);
            CloseHandle(hr);
        }
    }
    DeleteFileW(path);
}

/* ================================================================== 7. H8U-6: mssign32 & netapi32 ACP */
static void test_h8u6_acp(void)
{
    /* Part A: mssign32 PvkPrivateKey*A <-> PvkPrivateKey*W round-trip with non-ASCII CP1252 password */
    HMODULE ms = LoadLibraryA("mssign32.dll");
    CHECK(ms != NULL, "LoadLibraryA(mssign32.dll)");
    if (ms) {
        BOOL (WINAPI *pSaveMemA)(HCRYPTPROV, DWORD, HWND, const char *, DWORD, BYTE *, DWORD *) =
            (void *)GetProcAddress(ms, "PvkPrivateKeySaveToMemoryA");
        BOOL (WINAPI *pSaveMemW)(HCRYPTPROV, DWORD, HWND, const WCHAR *, DWORD, BYTE *, DWORD *) =
            (void *)GetProcAddress(ms, "PvkPrivateKeySaveToMemory");
        BOOL (WINAPI *pLoadMemA)(HCRYPTPROV, BYTE *, DWORD, HWND, const char *, DWORD, DWORD *) =
            (void *)GetProcAddress(ms, "PvkPrivateKeyLoadFromMemoryA");
        BOOL (WINAPI *pLoadMemW)(HCRYPTPROV, BYTE *, DWORD, HWND, const WCHAR *, DWORD, DWORD *) =
            (void *)GetProcAddress(ms, "PvkPrivateKeyLoadFromMemory");
        BOOL (WINAPI *pAcqMemA)(const char *, DWORD, BYTE *, DWORD, HWND, const char *, DWORD *, HCRYPTPROV *, char **) =
            (void *)GetProcAddress(ms, "PvkPrivateKeyAcquireContextFromMemoryA");
        BOOL (WINAPI *pRelCtxA)(HCRYPTPROV, const char *, DWORD, char *) =
            (void *)GetProcAddress(ms, "PvkPrivateKeyReleaseContextA");
        CHECK(pSaveMemA && pSaveMemW && pLoadMemA && pLoadMemW && pAcqMemA && pRelCtxA, "mssign32 Pvk* exports");

        if (pSaveMemA && pSaveMemW && pLoadMemA && pLoadMemW && pAcqMemA && pRelCtxA) {
            HCRYPTPROV hsrc = 0, hdst = 0;
            HCRYPTKEY hkey = 0;
            CHECK(CryptAcquireContextW(&hsrc, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT), "CryptAcquireContextW src");
            CHECK(CryptAcquireContextW(&hdst, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT), "CryptAcquireContextW dst");
            if (hsrc && hdst) {
                CHECK(CryptGenKey(hsrc, AT_SIGNATURE, (512u << 16) | CRYPT_EXPORTABLE, &hkey), "CryptGenKey RSA 512");
            }
            if (hkey) {
                /* Convert L"caf\x00E9" using CP_ACP so test works under any Windows ACP */
                const WCHAR wpass[] = { 'c', 'a', 'f', 0x00E9, 0 };
                char apass[16] = { 0 };
                BOOL used_def = FALSE;
                int alen = WideCharToMultiByte(CP_ACP, 0, wpass, -1, apass, sizeof(apass), NULL, &used_def);
                CHECK(alen > 0 && !used_def && (unsigned char)apass[3] >= 0x80u, "CP_ACP encodes U+00E9");

                /* Save via A, load via W (PVK_RC4_PASSWORD_ENCRYPT = 1) */
                DWORD cb = 0;
                CHECK(pSaveMemA(hsrc, AT_SIGNATURE, NULL, apass, 1, NULL, &cb) && cb > 24, "PvkPrivateKeySaveToMemoryA size");
                BYTE *pvk = cb ? (BYTE *)malloc(cb) : NULL;
                if (pvk) {
                    CHECK(pSaveMemA(hsrc, AT_SIGNATURE, NULL, apass, 1, pvk, &cb), "PvkPrivateKeySaveToMemoryA data");
                    DWORD spec = 0;
                    CHECK(pLoadMemW(hdst, pvk, cb, NULL, wpass, 0, &spec) && spec == AT_SIGNATURE,
                          "PvkPrivateKeyLoadFromMemory(W) loads key saved by SaveToMemoryA with ACP password");

                    /* Also test PvkPrivateKeyAcquireContextFromMemoryA + ReleaseContextA */
                    HCRYPTPROV htmp = 0;
                    char *tmp_cont = NULL;
                    DWORD spec2 = 0;
                    CHECK(pAcqMemA(NULL, PROV_RSA_FULL, pvk, cb, NULL, apass, &spec2, &htmp, &tmp_cont) && htmp != 0,
                          "PvkPrivateKeyAcquireContextFromMemoryA with ACP password");
                    if (htmp) CHECK(pRelCtxA(htmp, NULL, PROV_RSA_FULL, tmp_cont), "PvkPrivateKeyReleaseContextA");
                    free(pvk);
                }

                /* Reverse: Save via W, load via A */
                cb = 0;
                CHECK(pSaveMemW(hsrc, AT_SIGNATURE, NULL, wpass, 1, NULL, &cb) && cb > 24, "PvkPrivateKeySaveToMemory(W) size");
                pvk = cb ? (BYTE *)malloc(cb) : NULL;
                if (pvk) {
                    CHECK(pSaveMemW(hsrc, AT_SIGNATURE, NULL, wpass, 1, pvk, &cb), "PvkPrivateKeySaveToMemory(W) data");
                    DWORD spec = 0;
                    CHECK(pLoadMemA(hdst, pvk, cb, NULL, apass, 0, &spec) && spec == AT_SIGNATURE,
                          "PvkPrivateKeyLoadFromMemoryA loads key saved by SaveToMemory(W) with ACP password");
                    free(pvk);
                }
                CryptDestroyKey(hkey);
            }
            if (hsrc) CryptReleaseContext(hsrc, 0);
            if (hdst) CryptReleaseContext(hdst, 0);
        }
    }

    /* Part B: netapi32 DsGetSiteNameA / DsEnumerateDomainTrustsA / DsGetDcNameA ACP decoding */
    HMODULE na = LoadLibraryA("netapi32.dll");
    CHECK(na != NULL, "LoadLibraryA(netapi32.dll)");
    if (na) {
        DWORD (WINAPI *pSiteA)(LPCSTR, LPSTR *) = (void *)GetProcAddress(na, "DsGetSiteNameA");
        DWORD (WINAPI *pTrustA)(LPSTR, ULONG, void **, PULONG) = (void *)GetProcAddress(na, "DsEnumerateDomainTrustsA");
        DWORD (WINAPI *pDcA)(LPCSTR, LPCSTR, void *, LPCSTR, ULONG, void **) = (void *)GetProcAddress(na, "DsGetDcNameA");
        CHECK(pSiteA && pTrustA && pDcA, "netapi32 Ds*A exports");
        if (pSiteA && pTrustA && pDcA) {
            LPSTR site = (LPSTR)(uintptr_t)0x1;
            DWORD r = pSiteA(NULL, &site);
            CHECK(r == 1919u /* ERROR_NO_SITENAME */ && site == NULL, "DsGetSiteNameA(NULL) r=%lu", (unsigned long)r);
            /* Non-ASCII ACP computer name (invalid UTF-8) returns RPC_S_SERVER_UNAVAIL cleanly */
            const char acp_host[] = { 'c', 'a', 'f', (char)0xE9, 0 };
            r = pSiteA(acp_host, &site);
            CHECK(r == 1722u /* RPC_S_SERVER_UNAVAIL */, "DsGetSiteNameA(ACP) r=%lu", (unsigned long)r);
            void *doms = NULL;
            ULONG cnt = 99;
            r = pTrustA((LPSTR)acp_host, 1, &doms, &cnt);
            CHECK(r == 1722u && doms == NULL && cnt == 0, "DsEnumerateDomainTrustsA(ACP) r=%lu", (unsigned long)r);
            void *dci = NULL;
            r = pDcA(acp_host, NULL, NULL, NULL, 0, &dci);
            CHECK(r == 1722u && dci == NULL, "DsGetDcNameA(ACP) r=%lu", (unsigned long)r);
        }
    }
}

/* ================================================================== 3. H8P-5: MemStream & HGlobalLockBytes */
static void test_h8p5_streams(void *ro, void *noacc)
{
    HMODULE sh = LoadLibraryA("shlwapi.dll");
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(sh && ole, "LoadLibrary shlwapi/ole32");
    if (!sh || !ole) return;

    IStream *(WINAPI *pCreateMem)(const BYTE *, UINT) = (void *)GetProcAddress(sh, "SHCreateMemStream");
    HRESULT (WINAPI *pCreateLB)(HGLOBAL, BOOL, ILockBytes **) = (void *)GetProcAddress(ole, "CreateILockBytesOnHGlobal");
    CHECK(pCreateMem && pCreateLB, "SHCreateMemStream / CreateILockBytesOnHGlobal");
    if (!pCreateMem || !pCreateLB) return;

    /* Part A: SHCreateMemStream concurrent VirtualProtect race during Read/Write */
    {
        BYTE init[65536];
        memset(init, 0xAB, sizeof(init));
        IStream *st = pCreateMem(init, sizeof(init));
        CHECK(st != NULL, "SHCreateMemStream(64K)");
        if (st) {
            ULONG got = 0, put = 0;
            CHECK(IStream_Read(st, ro, 16, &got) == STG_E_INVALIDPOINTER, "MemStream::Read(ro)");
            CHECK(IStream_Read(st, noacc, 16, &got) == STG_E_INVALIDPOINTER, "MemStream::Read(noacc)");
            CHECK(IStream_Read(st, init, 16, (ULONG *)ro) == STG_E_INVALIDPOINTER, "MemStream::Read(got=ro)");
            CHECK(IStream_Write(st, noacc, 16, &put) == STG_E_INVALIDPOINTER, "MemStream::Write(noacc)");
            CHECK(IStream_Write(st, init, 16, (ULONG *)ro) == STG_E_INVALIDPOINTER, "MemStream::Write(put=ro)");

            void *rbuf = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(rbuf != NULL, "VirtualAlloc stream race buf");
            if (rbuf) {
                memset(rbuf, 0x33, 65536);
                ProtectRace pr = { 0, rbuf, 65536 };
                HANDLE th = CreateThread(NULL, 0, protect_race_thread, &pr, 0, NULL);
                CHECK(th != NULL, "CreateThread stream protect_race");
                if (th) {
                    LARGE_INTEGER zero;
                    zero.QuadPart = 0;
                    for (int i = 0; i < 80; i++) {
                        IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
                        IStream_Read(st, rbuf, 65536, &got);
                        IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
                        IStream_Write(st, rbuf, 65536, &put);
                    }
                    InterlockedExchange(&pr.stop, 1);
                    WaitForSingleObject(th, 5000);
                    CloseHandle(th);
                }
                VirtualFree(rbuf, 0, MEM_RELEASE);
            }
            IStream_Release(st);
        }
    }

    /* Part B: HGlobalLockBytes unprobed buf/got/put/st -> STG_E_INVALIDPOINTER (no SIGSEGV) */
    {
        CHECK(pCreateLB(NULL, TRUE, (ILockBytes **)ro) == E_INVALIDARG, "CreateILockBytesOnHGlobal(out=ro)");

        ILockBytes *lb = NULL;
        CHECK(pCreateLB(NULL, TRUE, &lb) == S_OK && lb != NULL, "CreateILockBytesOnHGlobal");
        if (lb) {
            ULARGE_INTEGER off;
            off.QuadPart = 0;
            ULONG put = 0, got = 0;
            const char *msg = "hello world";
            CHECK(ILockBytes_WriteAt(lb, off, msg, 11, &put) == S_OK && put == 11, "HGlobalLockBytes WriteAt normal");

            char rbuf[16] = { 0 };
            CHECK(ILockBytes_ReadAt(lb, off, rbuf, 11, &got) == S_OK && got == 11 && memcmp(rbuf, msg, 11) == 0,
                  "HGlobalLockBytes ReadAt normal");

            CHECK(ILockBytes_ReadAt(lb, off, ro, 11, &got) == STG_E_INVALIDPOINTER, "HGlobalLockBytes ReadAt(buf=ro)");
            CHECK(ILockBytes_ReadAt(lb, off, noacc, 11, &got) == STG_E_INVALIDPOINTER, "HGlobalLockBytes ReadAt(buf=noacc)");
            CHECK(ILockBytes_ReadAt(lb, off, rbuf, 11, (ULONG *)ro) == STG_E_INVALIDPOINTER, "HGlobalLockBytes ReadAt(got=ro)");
            CHECK(ILockBytes_WriteAt(lb, off, noacc, 11, &put) == STG_E_INVALIDPOINTER, "HGlobalLockBytes WriteAt(buf=noacc)");
            CHECK(ILockBytes_WriteAt(lb, off, msg, 11, (ULONG *)ro) == STG_E_INVALIDPOINTER, "HGlobalLockBytes WriteAt(put=ro)");
            CHECK(ILockBytes_Stat(lb, (STATSTG *)ro, STATFLAG_NONAME) == STG_E_INVALIDPOINTER, "HGlobalLockBytes Stat(ro)");
            CHECK(ILockBytes_Stat(lb, (STATSTG *)noacc, STATFLAG_NONAME) == STG_E_INVALIDPOINTER, "HGlobalLockBytes Stat(noacc)");

            STATSTG st;
            memset(&st, 0xCC, sizeof(st));
            CHECK(ILockBytes_Stat(lb, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == 11 && st.type == STGTY_LOCKBYTES,
                  "HGlobalLockBytes Stat normal");

            ILockBytes_Release(lb);
        }
    }
}

int main(void)
{
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro && noacc, "VirtualAlloc ro/noacc");
    if (ro) {
        DWORD oldp = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
    }

    test_h8p4_cmsg(noacc);
    test_h8p7_fileview_trunc();
    test_h8p10_schannel();
    test_h8u10_dssenh_hmac();
    test_h8s6_wintrust_cat();
    test_h8u6_acp();
    test_h8p5_streams(ro, noacc);

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H8_W2C_CRYPTO_MMAP_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H8_W2C_CRYPTO_MMAP_1440 OK\n");
    return 0;
}
