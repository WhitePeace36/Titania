/*
 * Regression tests for Hunt-15 P6C Satellites Worker B (w1440-h15-p6c-b):
 *   - H15P-4  (src/dssenh.cpp): DssKey::pkey locking in CPImportKey (DH) & CPVerifySignature
 *   - H15P-17 (src/dssenh.cpp): >2048-bit DH PUBLICKEYBLOB & DH PRIVATEKEYBLOB (MAGIC_DH2)
 *   - H15P-18 (src/dssenh.cpp): CPEncrypt cipher init before hash_update & handle exhaustion check
 *   - H15P-10 (src/atom.cpp): RtlCreateAtomTable probes *ret before read/write
 *   - H15P-14 (src/rtl_env.cpp): odd UNICODE_STRING::Length==1 does not match/clobber "=C:=..."
 *   - H15P-15 (src/nsi.cpp): verified Win11 26100 parity (ERROR_MORE_DATA preserves written *count)
 *   - H15P-19 (src/ntdll_nls_ext.cpp): Rtl*UTF8*String preserves STATUS_SOME_NOT_MAPPED;
 *             RtlLCIDToCultureName accepts neutral LCIDs (0x0009 -> "en")
 *   - H15P-20 (src/mssign32.cpp): SignerSignEx allocates SIGNER_CONTEXT & pbBlob on guest heap
 *   - H15P-21 (src/advpack.cpp): adv_install_run / RegInstallW clean up HINF & temp .ini on SEH unwind
 *   - H15P-22 (src/p4_tail_w4.cpp): MimeOleOpenFileStream closes handle & cleans up on unwind
 *   - H15P-24 (src/ndr_call.cpp): tt_ndr_async_client_start unbinds & frees on SEH unwind
 *   - H15P-27 (src/statusbar.cpp, src/kbdlayout.cpp, src/mmio.cpp): CreateStatusWindowA /
 *             LoadKeyboardLayoutW string probes & mmioRead custom MMIOPROC clamping
 *   - H15P-28/29/30 (src/profile.cpp, src/wpcap.cpp, src/kernelbase_appmodel_ext.cpp):
 *             smoke coverage for GetVolumeInformationA, pcap_findalldevs, AddPackageDependency
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <commctrl.h>
#include <mmsystem.h>
#include <objbase.h>
#include <rpc.h>
#include <rpcndr.h>
#include <rpcasync.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

/* ---- VEH + setjmp SEH catcher ---- */
typedef struct SehSlot {
    jmp_buf jb;
    volatile LONG active;
    volatile LONG caught;
    volatile DWORD code;
    DWORD filter_code;
} SehSlot;

static DWORD g_seh_tls = TLS_OUT_OF_INDEXES;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    SehSlot *s = (g_seh_tls != TLS_OUT_OF_INDEXES) ? (SehSlot *)TlsGetValue(g_seh_tls) : NULL;
    if (s && s->active) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (s->filter_code == 0 || c == s->filter_code) {
            s->active = 0;
            s->caught = 1;
            s->code = c;
            longjmp(s->jb, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} USTR;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    char *Buffer;
} ASTR;

/* =========================================================================
 * 1. H15P-4 / H15P-17 / H15P-18 (src/dssenh.cpp)
 * ========================================================================= */
static const BYTE kRfc3526_3072_LE[384] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xCA, 0xD2, 0x3A, 0xA9, 0x20, 0xD1, 0x82, 0x4B,
    0x8E, 0x10, 0xFD, 0xE0, 0xFC, 0x5B, 0xDB, 0x43, 0x31, 0xAB, 0xE5, 0x74, 0xA0, 0x4F, 0xE2, 0x08,
    0xE2, 0x46, 0xD9, 0xBA, 0xC0, 0x88, 0x09, 0x77, 0x6C, 0x5D, 0x61, 0x7A, 0x57, 0x17, 0xE1, 0xBB,
    0x0C, 0x20, 0x7B, 0x17, 0x18, 0x2B, 0x1F, 0x52, 0x64, 0x6A, 0xC8, 0x3E, 0x73, 0x02, 0x76, 0xD8,
    0x64, 0x08, 0x8A, 0xD9, 0x06, 0xFA, 0x2F, 0xF1, 0x6B, 0xEE, 0xD2, 0x1A, 0x26, 0xD2, 0xE3, 0xCE,
    0x9D, 0x61, 0x25, 0x4A, 0xE0, 0x94, 0x8C, 0x1E, 0xD7, 0x33, 0x09, 0xDB, 0x8C, 0xAE, 0xF5, 0xAB,
    0xC7, 0xE4, 0xE1, 0xA6, 0x85, 0x0F, 0x97, 0xB3, 0x7D, 0x0C, 0x06, 0x5D, 0x57, 0x71, 0xEA, 0x8A,
    0x0A, 0xEF, 0xDB, 0x58, 0x04, 0x85, 0xFB, 0xEC, 0x64, 0xBA, 0x1C, 0xDF, 0xAB, 0x21, 0x55, 0xA8,
    0x33, 0x7A, 0x50, 0x04, 0x0D, 0x17, 0x33, 0xAD, 0x2D, 0xC4, 0xAA, 0x8A, 0x5A, 0x8E, 0x72, 0x15,
    0x10, 0x05, 0xFA, 0x98, 0x18, 0x26, 0xD2, 0x15, 0xE5, 0x6A, 0x95, 0xEA, 0x7C, 0x49, 0x95, 0x39,
    0x18, 0x17, 0x58, 0x95, 0xF6, 0xCB, 0x2B, 0xDE, 0xC9, 0x52, 0x4C, 0x6F, 0xF0, 0x5D, 0xC5, 0xB5,
    0x8F, 0xA2, 0x07, 0xEC, 0xA2, 0x83, 0x27, 0x9B, 0x03, 0x86, 0x0E, 0x18, 0x2C, 0x77, 0x9E, 0xE3,
    0x3B, 0xCE, 0x36, 0x2E, 0x46, 0x5E, 0x90, 0x32, 0x7C, 0x21, 0x18, 0xCA, 0x08, 0x6C, 0x74, 0xF1,
    0x04, 0x98, 0xBC, 0x4A, 0x4E, 0x35, 0x0C, 0x67, 0x6D, 0x96, 0x96, 0x70, 0x07, 0x29, 0xD5, 0x9E,
    0xBB, 0x52, 0x85, 0x20, 0x56, 0xF3, 0x62, 0x1C, 0x96, 0xAD, 0xA3, 0xDC, 0x23, 0x5D, 0x65, 0x83,
    0x5F, 0xCF, 0x24, 0xFD, 0xA8, 0x3F, 0x16, 0x69, 0x9A, 0xD3, 0x55, 0x1C, 0x36, 0x48, 0xDA, 0x98,
    0x05, 0xBF, 0x63, 0xA1, 0xB8, 0x7C, 0x00, 0xC2, 0x3D, 0x5B, 0xE4, 0xEC, 0x51, 0x66, 0x28, 0x49,
    0xE6, 0x1F, 0x4B, 0x7C, 0x11, 0x24, 0x9F, 0xAE, 0xA5, 0x9F, 0x89, 0x5A, 0xFB, 0x6B, 0x38, 0xEE,
    0xED, 0xB7, 0x06, 0xF4, 0xB6, 0x5C, 0xFF, 0x0B, 0x6B, 0xED, 0x37, 0xA6, 0xE9, 0x42, 0x4C, 0xF4,
    0xC6, 0x7E, 0x5E, 0x62, 0x76, 0xB5, 0x85, 0xE4, 0x45, 0xC2, 0x51, 0x6D, 0x6D, 0x35, 0xE1, 0x4F,
    0x37, 0x14, 0x5F, 0xF2, 0x6D, 0x0A, 0x2B, 0x30, 0x1B, 0x43, 0x3A, 0xCD, 0xB3, 0x19, 0x95, 0xEF,
    0xDD, 0x04, 0x34, 0x8E, 0x79, 0x08, 0x4A, 0x51, 0x22, 0x9B, 0x13, 0x3B, 0xA6, 0xBE, 0x0B, 0x02,
    0x74, 0xCC, 0x67, 0x8A, 0x08, 0x4E, 0x02, 0x29, 0xD1, 0x1C, 0xDC, 0x80, 0x8B, 0x62, 0xC6, 0xC4,
    0x34, 0xC2, 0x68, 0x21, 0xA2, 0xDA, 0x0F, 0xC9, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
};

typedef struct {
    DWORD Version;
    void *FuncVerifyImage;
    void *FuncReturnhWnd;
    DWORD dwProvType;
    BYTE *pbContextInfo;
    DWORD cbContextInfo;
    const char *pszProvName;
} TT_VTABLE_PROV_STRUC_A;

typedef BOOL (WINAPI *pfn_CPAcquireContext)(ULONG_PTR *, const char *, DWORD, void *);
typedef BOOL (WINAPI *pfn_CPReleaseContext)(ULONG_PTR, DWORD);
typedef BOOL (WINAPI *pfn_CPGenKey)(ULONG_PTR, DWORD, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *pfn_CPDestroyKey)(ULONG_PTR, ULONG_PTR);
typedef BOOL (WINAPI *pfn_CPImportKey)(ULONG_PTR, const BYTE *, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *pfn_CPExportKey)(ULONG_PTR, ULONG_PTR, ULONG_PTR, DWORD, DWORD, BYTE *, DWORD *);
typedef BOOL (WINAPI *pfn_CPSetKeyParam)(ULONG_PTR, ULONG_PTR, DWORD, const BYTE *, DWORD);
typedef BOOL (WINAPI *pfn_CPGetKeyParam)(ULONG_PTR, ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *pfn_CPEncrypt)(ULONG_PTR, ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *pfn_CPDecrypt)(ULONG_PTR, ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE *, DWORD *);
typedef BOOL (WINAPI *pfn_CPCreateHash)(ULONG_PTR, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *pfn_CPDestroyHash)(ULONG_PTR, ULONG_PTR);
typedef BOOL (WINAPI *pfn_CPHashData)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, DWORD);
typedef BOOL (WINAPI *pfn_CPGetHashParam)(ULONG_PTR, ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *pfn_CPSignHash)(ULONG_PTR, ULONG_PTR, DWORD, const WCHAR *, DWORD, BYTE *, DWORD *);
typedef BOOL (WINAPI *pfn_CPVerifySignature)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, ULONG_PTR, const WCHAR *, DWORD);

typedef struct {
    pfn_CPCreateHash cpCreateHash;
    pfn_CPHashData cpHashData;
    pfn_CPVerifySignature cpVerifySignature;
    pfn_CPDestroyHash cpDestroyHash;
    pfn_CPImportKey cpImportKey;
    pfn_CPDestroyKey cpDestroyKey;
    ULONG_PTR prov;
    ULONG_PTR key;
    BYTE sig[40];
    BYTE pub_blob[128];
    DWORD pub_len;
    volatile LONG stop;
    int is_dh;
} DssConcCtx;

static DWORD WINAPI dss_conc_worker(void *arg)
{
    DssConcCtx *c = (DssConcCtx *)arg;
    for (int i = 0; i < 32 && !c->stop; i++) {
        if (!c->is_dh) {
            ULONG_PTR hh = 0;
            if (c->cpCreateHash(c->prov, CALG_SHA1, 0, 0, &hh)) {
                c->cpHashData(c->prov, hh, (const BYTE *)"hello-dss", 9, 0);
                BOOL ok = c->cpVerifySignature(c->prov, hh, c->sig, 40, c->key, NULL, 0);
                CHECK(ok, "H15P-4 concurrent CPVerifySignature failed");
                c->cpDestroyHash(c->prov, hh);
            }
        } else {
            ULONG_PTR agr = 0;
            BOOL ok = c->cpImportKey(c->prov, c->pub_blob, c->pub_len, c->key, 0, &agr);
            CHECK(ok && agr != 0, "H15P-4 concurrent DH CPImportKey failed");
            if (agr) c->cpDestroyKey(c->prov, agr);
        }
    }
    return 0;
}

static void test_dssenh(void)
{
    HMODULE dss = LoadLibraryA("dssenh.dll");
    CHECK(dss != NULL, "LoadLibraryA(dssenh.dll)");
    if (!dss) return;

    pfn_CPAcquireContext cpAcquire = (pfn_CPAcquireContext)(void *)GetProcAddress(dss, "CPAcquireContext");
    pfn_CPReleaseContext cpRelease = (pfn_CPReleaseContext)(void *)GetProcAddress(dss, "CPReleaseContext");
    pfn_CPGenKey cpGenKey = (pfn_CPGenKey)(void *)GetProcAddress(dss, "CPGenKey");
    pfn_CPDestroyKey cpDestroyKey = (pfn_CPDestroyKey)(void *)GetProcAddress(dss, "CPDestroyKey");
    pfn_CPImportKey cpImportKey = (pfn_CPImportKey)(void *)GetProcAddress(dss, "CPImportKey");
    pfn_CPExportKey cpExportKey = (pfn_CPExportKey)(void *)GetProcAddress(dss, "CPExportKey");
    pfn_CPSetKeyParam cpSetKeyParam = (pfn_CPSetKeyParam)(void *)GetProcAddress(dss, "CPSetKeyParam");
    pfn_CPGetKeyParam cpGetKeyParam = (pfn_CPGetKeyParam)(void *)GetProcAddress(dss, "CPGetKeyParam");
    pfn_CPEncrypt cpEncrypt = (pfn_CPEncrypt)(void *)GetProcAddress(dss, "CPEncrypt");
    pfn_CPDecrypt cpDecrypt = (pfn_CPDecrypt)(void *)GetProcAddress(dss, "CPDecrypt");
    pfn_CPCreateHash cpCreateHash = (pfn_CPCreateHash)(void *)GetProcAddress(dss, "CPCreateHash");
    pfn_CPDestroyHash cpDestroyHash = (pfn_CPDestroyHash)(void *)GetProcAddress(dss, "CPDestroyHash");
    pfn_CPHashData cpHashData = (pfn_CPHashData)(void *)GetProcAddress(dss, "CPHashData");
    pfn_CPGetHashParam cpGetHashParam = (pfn_CPGetHashParam)(void *)GetProcAddress(dss, "CPGetHashParam");
    pfn_CPSignHash cpSignHash = (pfn_CPSignHash)(void *)GetProcAddress(dss, "CPSignHash");
    pfn_CPVerifySignature cpVerifySignature = (pfn_CPVerifySignature)(void *)GetProcAddress(dss, "CPVerifySignature");

    TT_VTABLE_PROV_STRUC_A vt;
    memset(&vt, 0, sizeof vt);
    vt.Version = 3;
    vt.dwProvType = PROV_DSS_DH;
    vt.pszProvName = "Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider";

    ULONG_PTR prov = 0;
    BOOL ok = cpAcquire(&prov, NULL, CRYPT_VERIFYCONTEXT, &vt);
    CHECK(ok && prov != 0, "dssenh CPAcquireContext PROV_DSS_DH");
    if (!ok) { FreeLibrary(dss); return; }

    /* H15P-17 Part 1: 3072-bit DH PRIVATEKEYBLOB (MAGIC_DH2) import + >2048-bit DH PUBLICKEYBLOB agreement */
    {
        const DWORD bits = 3072u;
        const size_t ksz = bits / 8u; /* 384 */
        const size_t priv_sz = sizeof(BLOBHEADER) + sizeof(DSSPUBKEY) + ksz * 3;
        BYTE *privA = (BYTE *)calloc(1, priv_sz);
        BYTE *privB = (BYTE *)calloc(1, priv_sz);
        BLOBHEADER bh = { PRIVATEKEYBLOB, CUR_BLOB_VERSION, 0, CALG_DH_EPHEM };
        DSSPUBKEY dp = { 0x32484400u /* '\0DH2' */, bits };

        memcpy(privA, &bh, sizeof bh);
        memcpy(privA + sizeof bh, &dp, sizeof dp);
        memcpy(privA + sizeof bh + sizeof dp, kRfc3526_3072_LE, ksz);
        privA[sizeof bh + sizeof dp + ksz] = 2;          /* g = 2 */
        privA[sizeof bh + sizeof dp + ksz * 2] = 0x13;   /* xA */
        privA[sizeof bh + sizeof dp + ksz * 2 + 1] = 0x57;

        memcpy(privB, privA, priv_sz);
        privB[sizeof bh + sizeof dp + ksz * 2] = 0x29;   /* xB */
        privB[sizeof bh + sizeof dp + ksz * 2 + 1] = 0x71;

        ULONG_PTR hA = 0, hB = 0;
        CHECK(cpImportKey(prov, privA, (DWORD)priv_sz, 0, CRYPT_EXPORTABLE, &hA) && hA != 0,
              "H15P-17 import 3072-bit DH PRIVATEKEYBLOB A");
        CHECK(cpImportKey(prov, privB, (DWORD)priv_sz, 0, CRYPT_EXPORTABLE, &hB) && hB != 0,
              "H15P-17 import 3072-bit DH PRIVATEKEYBLOB B");

        if (hA && hB) {
            BYTE pubA[512], pubB[512];
            DWORD pubALen = sizeof pubA, pubBLen = sizeof pubB;
            CHECK(cpExportKey(prov, hA, 0, PUBLICKEYBLOB, 0, pubA, &pubALen) && pubALen == sizeof(BLOBHEADER) + sizeof(DSSPUBKEY) + ksz,
                  "H15P-17 export 3072-bit DH PUBLICKEYBLOB A (len=%lu)", (unsigned long)pubALen);
            CHECK(cpExportKey(prov, hB, 0, PUBLICKEYBLOB, 0, pubB, &pubBLen) && pubBLen == sizeof(BLOBHEADER) + sizeof(DSSPUBKEY) + ksz,
                  "H15P-17 export 3072-bit DH PUBLICKEYBLOB B (len=%lu)", (unsigned long)pubBLen);

            ULONG_PTR agrA = 0, agrB = 0;
            CHECK(cpImportKey(prov, pubB, pubBLen, hA, 0, &agrA) && agrA != 0,
                  "H15P-17 3072-bit DH PUBLICKEYBLOB key agreement A");
            CHECK(cpImportKey(prov, pubA, pubALen, hB, 0, &agrB) && agrB != 0,
                  "H15P-17 3072-bit DH PUBLICKEYBLOB key agreement B");

            if (agrA && agrB) {
                ALG_ID rc4 = CALG_RC4;
                CHECK(cpSetKeyParam(prov, agrA, KP_ALGID, (const BYTE *)&rc4, 0), "H15P-17 KP_ALGID A");
                CHECK(cpSetKeyParam(prov, agrB, KP_ALGID, (const BYTE *)&rc4, 0), "H15P-17 KP_ALGID B");
                BYTE msg[32] = "3072-bit-dh-agreement-works!";
                DWORD mlen = 28;
                CHECK(cpEncrypt(prov, agrA, 0, TRUE, 0, msg, &mlen, sizeof msg), "H15P-17 encrypt with agrA");
                CHECK(cpDecrypt(prov, agrB, 0, TRUE, 0, msg, &mlen), "H15P-17 decrypt with agrB");
                CHECK(mlen == 28 && memcmp(msg, "3072-bit-dh-agreement-works!", 28) == 0,
                      "H15P-17 3072-bit DH shared secret roundtrip mismatch");
            }
            if (agrA) cpDestroyKey(prov, agrA);
            if (agrB) cpDestroyKey(prov, agrB);
        }
        if (hA) cpDestroyKey(prov, hA);
        if (hB) cpDestroyKey(prov, hB);
        free(privA);
        free(privB);
    }

    /* H15P-17 Part 2: 512-bit generated DH PRIVATEKEYBLOB export -> import roundtrip */
    {
        ULONG_PTR dh1 = 0, dh2 = 0;
        CHECK(cpGenKey(prov, CALG_DH_EPHEM, (512u << 16) | CRYPT_EXPORTABLE, &dh1), "H15P-17 gen 512 DH");
        if (dh1) {
            BYTE pblob[512], pub1[256], pub2[256];
            DWORD plen = sizeof pblob, u1 = sizeof pub1, u2 = sizeof pub2;
            CHECK(cpExportKey(prov, dh1, 0, PRIVATEKEYBLOB, 0, pblob, &plen), "H15P-17 export 512 DH priv");
            CHECK(cpExportKey(prov, dh1, 0, PUBLICKEYBLOB, 0, pub1, &u1), "H15P-17 export 512 DH pub1");
            CHECK(cpImportKey(prov, pblob, plen, 0, CRYPT_EXPORTABLE, &dh2) && dh2 != 0,
                  "H15P-17 import exported 512 DH PRIVATEKEYBLOB");
            if (dh2) {
                CHECK(cpExportKey(prov, dh2, 0, PUBLICKEYBLOB, 0, pub2, &u2) && u1 == u2 && memcmp(pub1, pub2, u1) == 0,
                      "H15P-17 imported DH key reproduces identical PUBLICKEYBLOB");
                cpDestroyKey(prov, dh2);
            }
            /* H15P-4: concurrent DH CPImportKey + CPGetKeyParam */
            DssConcCtx dc;
            memset(&dc, 0, sizeof dc);
            dc.cpCreateHash = cpCreateHash; dc.cpHashData = cpHashData;
            dc.cpVerifySignature = cpVerifySignature; dc.cpDestroyHash = cpDestroyHash;
            dc.cpImportKey = cpImportKey; dc.cpDestroyKey = cpDestroyKey;
            dc.prov = prov;
            dc.key = dh1;
            memcpy(dc.pub_blob, pub1, u1);
            dc.pub_len = u1;
            dc.is_dh = 1;
            HANDLE th = CreateThread(NULL, 0, dss_conc_worker, &dc, 0, NULL);
            for (int i = 0; i < 32; i++) {
                BYTE tmp[128]; DWORD tl = sizeof tmp;
                (void)cpGetKeyParam(prov, dh1, KP_P, tmp, &tl, 0);
                DWORD perm = 0xFFFFFFFFu;
                (void)cpSetKeyParam(prov, dh1, KP_PERMISSIONS, (const BYTE *)&perm, 0);
            }
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            cpDestroyKey(prov, dh1);
        }
    }

    /* H15P-4: concurrent DSS CPVerifySignature + CPSetKeyParam */
    {
        ULONG_PTR sk = 0, pk = 0;
        if (cpGenKey(prov, AT_SIGNATURE, (512u << 16) | CRYPT_EXPORTABLE, &sk)) {
            ULONG_PTR hh = 0;
            BYTE sig[64]; DWORD slen = sizeof sig;
            if (cpCreateHash(prov, CALG_SHA1, 0, 0, &hh)) {
                cpHashData(prov, hh, (const BYTE *)"hello-dss", 9, 0);
                CHECK(cpSignHash(prov, hh, AT_SIGNATURE, NULL, 0, sig, &slen) && slen == 40, "H15P-4 sign DSS");
                cpDestroyHash(prov, hh);
            }
            BYTE pub[512]; DWORD plen = sizeof pub;
            if (cpExportKey(prov, sk, 0, PUBLICKEYBLOB, 0, pub, &plen) &&
                cpImportKey(prov, pub, plen, 0, 0, &pk)) {
                DssConcCtx dc;
                memset(&dc, 0, sizeof dc);
                dc.cpCreateHash = cpCreateHash; dc.cpHashData = cpHashData;
                dc.cpVerifySignature = cpVerifySignature; dc.cpDestroyHash = cpDestroyHash;
                dc.cpImportKey = cpImportKey; dc.cpDestroyKey = cpDestroyKey;
                dc.prov = prov;
                dc.key = pk;
                memcpy(dc.sig, sig, 40);
                dc.is_dh = 0;
                HANDLE th = CreateThread(NULL, 0, dss_conc_worker, &dc, 0, NULL);
                for (int i = 0; i < 32; i++) {
                    DWORD perm = 0xFFFFFFFFu;
                    (void)cpSetKeyParam(prov, pk, KP_PERMISSIONS, (const BYTE *)&perm, 0);
                }
                if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                cpDestroyKey(prov, pk);
            }
            cpDestroyKey(prov, sk);
        }
    }

    /* H15P-18: CPEncrypt hash ordering & state preservation on error */
    {
        ULONG_PTR rc2 = 0;
        CHECK(cpGenKey(prov, CALG_RC2, CRYPT_EXPORTABLE, &rc2), "H15P-18 gen RC2");
        if (rc2) {
            ULONG_PTR hRef = 0, hTest = 0, hFin = 0;
            CHECK(cpCreateHash(prov, CALG_SHA1, 0, 0, &hRef), "H15P-18 create hRef");
            CHECK(cpCreateHash(prov, CALG_SHA1, 0, 0, &hTest), "H15P-18 create hTest");
            CHECK(cpCreateHash(prov, CALG_SHA1, 0, 0, &hFin), "H15P-18 create hFin");
            if (hRef && hTest && hFin) {
                /* Finalize hFin first, verify CPEncrypt rejects it cleanly without mutating rc2 */
                BYTE dummy_dig[20]; DWORD dl = sizeof dummy_dig;
                CHECK(cpGetHashParam(prov, hFin, HP_HASHVAL, dummy_dig, &dl, 0), "H15P-18 finalize hFin");
                BYTE tmp[32] = "secret-plaintext";
                DWORD tlen = 16;
                CHECK(!cpEncrypt(prov, rc2, hFin, TRUE, 0, tmp, &tlen, sizeof tmp),
                      "H15P-18 CPEncrypt with finalized hash must fail");

                /* Valid encrypt + simultaneous hash matches reference SHA-1 of plaintext */
                CHECK(cpHashData(prov, hRef, (const BYTE *)"prefix", 6, 0), "H15P-18 hash hRef prefix");
                CHECK(cpHashData(prov, hRef, (const BYTE *)"secret-plaintext", 16, 0), "H15P-18 hash hRef data");
                CHECK(cpHashData(prov, hTest, (const BYTE *)"prefix", 6, 0), "H15P-18 hash hTest prefix");
                BYTE buf[32] = "secret-plaintext";
                DWORD dlen = 16;
                CHECK(cpEncrypt(prov, rc2, hTest, TRUE, 0, buf, &dlen, sizeof buf) && dlen == 24,
                      "H15P-18 CPEncrypt with hTest succeeds");
                BYTE dRef[20] = { 0 }, dTest[20] = { 0 };
                DWORD lRef = sizeof dRef, lTest = sizeof dTest;
                CHECK(cpGetHashParam(prov, hRef, HP_HASHVAL, dRef, &lRef, 0), "H15P-18 get hRef");
                CHECK(cpGetHashParam(prov, hTest, HP_HASHVAL, dTest, &lTest, 0), "H15P-18 get hTest");
                CHECK(memcmp(dRef, dTest, 20) == 0, "H15P-18 CPEncrypt simultaneous hash mismatch");
                CHECK(cpDecrypt(prov, rc2, 0, TRUE, 0, buf, &dlen) && dlen == 16 &&
                      memcmp(buf, "secret-plaintext", 16) == 0, "H15P-18 CPDecrypt roundtrip");
            }
            if (hRef) cpDestroyHash(prov, hRef);
            if (hTest) cpDestroyHash(prov, hTest);
            if (hFin) cpDestroyHash(prov, hFin);
            cpDestroyKey(prov, rc2);
        }
    }

    cpRelease(prov, 0);
    FreeLibrary(dss);
}

/* =========================================================================
 * 2. H15P-10 (src/atom.cpp)
 * ========================================================================= */
static void test_atom(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *create_t)(ULONG, PVOID *);
    typedef LONG (WINAPI *destroy_t)(PVOID);
    create_t pCreate = (create_t)(void *)GetProcAddress(nt, "RtlCreateAtomTable");
    destroy_t pDestroy = (destroy_t)(void *)GetProcAddress(nt, "RtlDestroyAtomTable");
    CHECK(pCreate && pDestroy, "load RtlCreateAtomTable/RtlDestroyAtomTable");
    if (!pCreate || !pDestroy) return;

    /* Invalid/unmapped ret pointer -> STATUS_ACCESS_VIOLATION (0xC0000005), no crash */
    SehSlot slot;
    memset(&slot, 0, sizeof slot);
    TlsSetValue(g_seh_tls, &slot);

    LONG st = 0;
    slot.filter_code = 0;
    slot.caught = 0;
    if (setjmp(slot.jb) == 0) {
        slot.active = 1;
        st = pCreate(37, (PVOID *)(uintptr_t)0x1000);
        slot.active = 0;
    }
    CHECK(!slot.caught && st == (LONG)0xC0000005L,
          "H15P-10 RtlCreateAtomTable(unmapped) caught=%ld st=0x%08lx", (long)slot.caught, (unsigned long)st);

    /* Read-only page containing NULL -> STATUS_ACCESS_VIOLATION, no crash */
    PVOID *ro = (PVOID *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ro) {
        *ro = NULL;
        DWORD oldp = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
        st = 0;
        slot.caught = 0;
        if (setjmp(slot.jb) == 0) {
            slot.active = 1;
            st = pCreate(37, ro);
            slot.active = 0;
        }
        CHECK(!slot.caught && st == (LONG)0xC0000005L,
              "H15P-10 RtlCreateAtomTable(readonly) caught=%ld st=0x%08lx", (long)slot.caught, (unsigned long)st);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    TlsSetValue(g_seh_tls, NULL);

    /* Normal roundtrip */
    PVOID tbl = NULL;
    st = pCreate(37, &tbl);
    CHECK(st == 0 && tbl != NULL, "H15P-10 valid RtlCreateAtomTable st=0x%08lx", (unsigned long)st);
    if (tbl) CHECK(pDestroy(tbl) == 0, "H15P-10 RtlDestroyAtomTable");
}

/* =========================================================================
 * 3. H15P-14 (src/rtl_env.cpp)
 * ========================================================================= */
static void test_rtl_env(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *create_t)(BOOLEAN, WCHAR **);
    typedef LONG (WINAPI *destroy_t)(WCHAR *);
    typedef LONG (WINAPI *query_t)(const WCHAR *, const USTR *, USTR *);
    typedef LONG (WINAPI *set_t)(WCHAR **, const USTR *, const USTR *);
    create_t pCreate = (create_t)(void *)GetProcAddress(nt, "RtlCreateEnvironment");
    destroy_t pDestroy = (destroy_t)(void *)GetProcAddress(nt, "RtlDestroyEnvironment");
    query_t pQuery = (query_t)(void *)GetProcAddress(nt, "RtlQueryEnvironmentVariable_U");
    set_t pSet = (set_t)(void *)GetProcAddress(nt, "RtlSetEnvironmentVariable");
    CHECK(pCreate && pDestroy && pQuery && pSet, "load Rtl*Environment*");
    if (!pCreate || !pDestroy || !pQuery || !pSet) return;

    WCHAR *env = NULL;
    CHECK(pCreate(FALSE, &env) == 0 && env != NULL, "H15P-14 RtlCreateEnvironment");
    if (!env) return;

    WCHAR n_drv[] = L"=C:";
    WCHAR v_drv[] = L"C:\\Windows";
    USTR un_drv = { 6, 8, n_drv }, uv_drv = { 20, 22, v_drv };
    CHECK(pSet(&env, &un_drv, &uv_drv) == 0, "H15P-14 set =C:");

    WCHAR odd_buf[2] = { L'X', 0 };
    USTR odd_name = { 1, 2, odd_buf };
    WCHAR out_buf[64] = { 0 };
    USTR out_u = { 0, sizeof out_buf, out_buf };

    LONG qst = pQuery(env, &odd_name, &out_u);
    CHECK(qst == (LONG)0xC0000100L /* STATUS_VARIABLE_NOT_FOUND */,
          "H15P-14 Query(Length=1) expected STATUS_VARIABLE_NOT_FOUND, got 0x%08lx", (unsigned long)qst);

    LONG dst = pSet(&env, &odd_name, NULL);
    CHECK(dst == (LONG)0xC000000DL /* STATUS_INVALID_PARAMETER */,
          "H15P-14 Set(Length=1, NULL) expected STATUS_INVALID_PARAMETER, got 0x%08lx", (unsigned long)dst);

    WCHAR bogus[] = L"CLOBBER";
    USTR u_bogus = { 14, 16, bogus };
    LONG ost = pSet(&env, &odd_name, &u_bogus);
    CHECK(ost == (LONG)0xC000000DL /* STATUS_INVALID_PARAMETER */,
          "H15P-14 Set(Length=1, val) expected STATUS_INVALID_PARAMETER, got 0x%08lx", (unsigned long)ost);

    /* Confirm =C: is completely intact */
    memset(out_buf, 0, sizeof out_buf);
    out_u.Length = 0;
    out_u.MaximumLength = sizeof out_buf;
    CHECK(pQuery(env, &un_drv, &out_u) == 0 && out_u.Length == 20 && wcscmp(out_buf, L"C:\\Windows") == 0,
          "H15P-14 =C: was clobbered or deleted!");

    pDestroy(env);
}

/* =========================================================================
 * 4. H15P-15 (src/nsi.cpp)
 * ========================================================================= */
typedef struct {
    USHORT Length;
    ULONG Type;
    GUID Guid;
} TT_NPI_MODULEID;

static void test_nsi(void)
{
    HMODULE nsi = LoadLibraryA("nsi.dll");
    CHECK(nsi != NULL, "load nsi.dll");
    if (!nsi) return;

    typedef DWORD (WINAPI *enum_t)(DWORD, DWORD, const TT_NPI_MODULEID *, DWORD,
                                   void *, DWORD, void *, DWORD, void *, DWORD,
                                   void *, DWORD, ULONG_PTR *);
    enum_t pEnum = (enum_t)(void *)GetProcAddress(nsi, "NsiEnumerateObjectsAllParameters");
    CHECK(pEnum != NULL, "GetProcAddress NsiEnumerateObjectsAllParameters");
    if (!pEnum) { FreeLibrary(nsi); return; }

    TT_NPI_MODULEID ndis_mod = {
        sizeof(TT_NPI_MODULEID), 1 /* MIT_GUID */,
        { 0xeb004a11, 0x9b1a, 0x11d4, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } }
    };
    ULONG_PTR total = 0;
    DWORD err = pEnum(1, 0, &ndis_mod, 0 /* NSI_NDIS_IFINFO_TABLE */,
                      NULL, 0, NULL, 0, NULL, 0, NULL, 0, &total);
    CHECK(err == 0 && total >= 1, "H15P-15 NSI count query err=%lu total=%lu", (unsigned long)err, (unsigned long)total);

    if (err == 0 && total >= 1) {
        ULONG64 dummy_key = 0;
        ULONG_PTR cnt = 0; /* Win11 26100 (nsi:nsi:231-232): ERROR_MORE_DATA leaves *count as written count (0) */
        err = pEnum(1, 0, &ndis_mod, 0, &dummy_key, sizeof(ULONG64), NULL, 0, NULL, 0, NULL, 0, &cnt);
        CHECK(err == ERROR_MORE_DATA && cnt == 0,
              "H15P-15 Win11 NSI MORE_DATA preserves written count: err=%lu cnt=%lu",
              (unsigned long)err, (unsigned long)cnt);
    }
    FreeLibrary(nsi);
}

/* =========================================================================
 * 5. H15P-19 (src/ntdll_nls_ext.cpp)
 * ========================================================================= */
static void test_nls(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *u8_to_u16_t)(USTR *, const ASTR *, BOOLEAN);
    typedef LONG (WINAPI *u16_to_u8_t)(ASTR *, const USTR *, BOOLEAN);
    typedef BOOLEAN (WINAPI *lcid_to_cult_t)(ULONG, USTR *);
    typedef void (WINAPI *free_u_t)(USTR *);
    typedef void (WINAPI *free_a_t)(ASTR *);
    u8_to_u16_t pU8to16 = (u8_to_u16_t)(void *)GetProcAddress(nt, "RtlUTF8StringToUnicodeString");
    u16_to_u8_t pU16to8 = (u16_to_u8_t)(void *)GetProcAddress(nt, "RtlUnicodeStringToUTF8String");
    lcid_to_cult_t pLcid2Cult = (lcid_to_cult_t)(void *)GetProcAddress(nt, "RtlLCIDToCultureName");
    free_u_t pFreeU = (free_u_t)(void *)GetProcAddress(nt, "RtlFreeUnicodeString");
    free_a_t pFreeA = (free_a_t)(void *)GetProcAddress(nt, "RtlFreeAnsiString");
    CHECK(pU8to16 && pU16to8 && pLcid2Cult && pFreeU && pFreeA, "load NLS funcs");
    if (!pU8to16 || !pU16to8 || !pLcid2Cult) return;

    /* Invalid UTF-8 bytes -> STATUS_SOME_NOT_MAPPED (0x00000107) */
    char bad_u8_bytes[4] = { (char)0xFF, (char)0xFE, 'A', 0 };
    ASTR bad_u8 = { 3, 4, bad_u8_bytes };
    USTR out_u16 = { 0, 0, NULL };
    LONG st = pU8to16(&out_u16, &bad_u8, TRUE);
    CHECK(st == 0x00000107L, "H15P-19 RtlUTF8StringToUnicodeString(alloc=TRUE) st=0x%08lx", (unsigned long)st);
    if (out_u16.Buffer) pFreeU(&out_u16);

    WCHAR u16_buf[16];
    out_u16.Length = 0; out_u16.MaximumLength = sizeof u16_buf; out_u16.Buffer = u16_buf;
    st = pU8to16(&out_u16, &bad_u8, FALSE);
    CHECK(st == 0x00000107L, "H15P-19 RtlUTF8StringToUnicodeString(alloc=FALSE) st=0x%08lx", (unsigned long)st);

    /* Unpaired UTF-16 surrogate -> STATUS_SOME_NOT_MAPPED (0x00000107) */
    WCHAR bad_u16_chars[3] = { 0xD800, L'A', 0 };
    USTR bad_u16 = { 4, 6, bad_u16_chars };
    ASTR out_u8 = { 0, 0, NULL };
    st = pU16to8(&out_u8, &bad_u16, TRUE);
    CHECK(st == 0x00000107L, "H15P-19 RtlUnicodeStringToUTF8String(alloc=TRUE) st=0x%08lx", (unsigned long)st);
    if (out_u8.Buffer) pFreeA(&out_u8);

    char u8_buf[32];
    out_u8.Length = 0; out_u8.MaximumLength = sizeof u8_buf; out_u8.Buffer = u8_buf;
    st = pU16to8(&out_u8, &bad_u16, FALSE);
    CHECK(st == 0x00000107L, "H15P-19 RtlUnicodeStringToUTF8String(alloc=FALSE) st=0x%08lx", (unsigned long)st);

    /* Neutral LCID 0x0009 -> "en" */
    WCHAR cname[64] = { 0 };
    USTR cu = { 0, sizeof cname, cname };
    BOOLEAN ok = pLcid2Cult(0x0009, &cu);
    CHECK(ok == TRUE && cu.Length == 4 && _wcsicmp(cname, L"en") == 0,
          "H15P-19 RtlLCIDToCultureName(0x0009) ok=%d name='%ls'", (int)ok, cname);
}

/* =========================================================================
 * 6. H15P-20 (src/mssign32.cpp)
 * ========================================================================= */
#pragma pack(push, 8)
typedef struct { DWORD cbSize; DWORD cbBlob; BYTE *pbBlob; } TT_SIGNER_CONTEXT;
typedef struct { DWORD cbSize; LPCWSTR pwszFileName; HANDLE hFile; } TT_SIGNER_FILE_INFO;
typedef struct { DWORD cbSize; DWORD *pdwIndex; DWORD dwSubjectChoice; union { TT_SIGNER_FILE_INFO *pSignerFileInfo; void *pSignerBlobInfo; }; } TT_SIGNER_SUBJECT_INFO;
typedef struct { DWORD cbSize; PCCERT_CONTEXT pSigningCert; DWORD dwCertPolicy; HCERTSTORE hCertStore; } TT_SIGNER_CERT_STORE_INFO;
typedef struct { DWORD cbSize; DWORD dwCertChoice; union { LPCWSTR pwszSpcFile; TT_SIGNER_CERT_STORE_INFO *pCertStoreInfo; void *pSpcChainInfo; }; HWND hwnd; } TT_SIGNER_CERT;
typedef struct { DWORD cbSize; ALG_ID algidHash; DWORD dwAttrChoice; union { void *pAttrAuthcode; }; PCRYPT_ATTRIBUTES psAuthenticated; PCRYPT_ATTRIBUTES psUnauthenticated; } TT_SIGNER_SIGNATURE_INFO;
#pragma pack(pop)

static void test_mssign32(void)
{
    HMODULE ms = LoadLibraryA("mssign32.dll");
    CHECK(ms != NULL, "load mssign32.dll");
    if (!ms) return;
    typedef HRESULT (WINAPI *sign_ex_t)(DWORD, TT_SIGNER_SUBJECT_INFO *, TT_SIGNER_CERT *,
                                        TT_SIGNER_SIGNATURE_INFO *, void *, LPCWSTR, void *, void *, TT_SIGNER_CONTEXT **);
    typedef HRESULT (WINAPI *free_ctx_t)(TT_SIGNER_CONTEXT *);
    sign_ex_t pSignEx = (sign_ex_t)(void *)GetProcAddress(ms, "SignerSignEx");
    free_ctx_t pFreeCtx = (free_ctx_t)(void *)GetProcAddress(ms, "SignerFreeSignerContext");
    CHECK(pSignEx && pFreeCtx, "load SignerSignEx/SignerFreeSignerContext");
    if (!pSignEx || !pFreeCtx) { FreeLibrary(ms); return; }

    WCHAR cont[64];
    swprintf(cont, 64, L"TitaniaH15P20_%lu", (unsigned long)GetCurrentProcessId());
    HCRYPTPROV prov = 0;
    CryptAcquireContextW(&prov, cont, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CHECK(CryptAcquireContextW(&prov, cont, NULL, PROV_RSA_AES, CRYPT_NEWKEYSET), "H15P-20 new keyset");
    if (!prov) { FreeLibrary(ms); return; }
    HCRYPTKEY key = 0;
    CHECK(CryptGenKey(prov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &key), "H15P-20 gen RSA key");
    if (key) CryptDestroyKey(key);

    CERT_NAME_BLOB subj = { 0, NULL };
    CertStrToNameW(X509_ASN_ENCODING, L"CN=H15P20", CERT_X500_NAME_STR, NULL, NULL, &subj.cbData, NULL);
    subj.pbData = (BYTE *)malloc(subj.cbData ? subj.cbData : 1);
    CertStrToNameW(X509_ASN_ENCODING, L"CN=H15P20", CERT_X500_NAME_STR, NULL, subj.pbData, &subj.cbData, NULL);

    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof kpi);
    kpi.pwszContainerName = cont;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_SIGNATURE;
    CRYPT_ALGORITHM_IDENTIFIER sigalg;
    memset(&sigalg, 0, sizeof sigalg);
    sigalg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;

    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, &sigalg, NULL, NULL, NULL);
    CHECK(cert != NULL, "H15P-20 CertCreateSelfSignCertificate");
    if (cert) {
        HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CertAddCertificateContextToStore(st, cert, CERT_STORE_ADD_ALWAYS, NULL);

        WCHAR self_pe[MAX_PATH] = { 0 }, tmp_dir[MAX_PATH] = { 0 }, dst_pe[MAX_PATH] = { 0 }, blob_out[MAX_PATH] = { 0 };
        GetModuleFileNameW(NULL, self_pe, MAX_PATH);
        GetTempPathW(MAX_PATH, tmp_dir);
        swprintf(dst_pe, MAX_PATH, L"%sh15p20_%lu.exe", tmp_dir, (unsigned long)GetCurrentProcessId());
        swprintf(blob_out, MAX_PATH, L"%sh15p20_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
        CopyFileW(self_pe, dst_pe, FALSE);

        TT_SIGNER_FILE_INFO fi = { sizeof fi, dst_pe, NULL };
        DWORD idx = 0;
        TT_SIGNER_SUBJECT_INFO si = { sizeof si, &idx, 1, { &fi } };
        TT_SIGNER_CERT_STORE_INFO csi = { sizeof csi, cert, 1, st };
        TT_SIGNER_CERT sc = { sizeof sc, 2, { NULL }, NULL };
        sc.pCertStoreInfo = &csi;
        TT_SIGNER_SIGNATURE_INFO sgi = { sizeof sgi, CALG_SHA_256, 0, { NULL }, NULL, NULL };
        TT_SIGNER_CONTEXT *sctx = NULL;

        HRESULT hr = pSignEx(0, &si, &sc, &sgi, NULL, NULL, NULL, NULL, &sctx);
        CHECK(hr == S_OK && sctx && sctx->pbBlob && sctx->cbBlob > 32,
              "H15P-20 SignerSignEx hr=0x%08lx", (unsigned long)hr);
        if (sctx) {
            HANDLE heap = GetProcessHeap();
            CHECK(HeapValidate(heap, 0, sctx), "H15P-20 sctx must be on guest process heap (%p)", (void *)sctx);
            CHECK(HeapValidate(heap, 0, sctx->pbBlob), "H15P-20 sctx->pbBlob must be on guest process heap (%p)", (void *)sctx->pbBlob);
#if !defined(_WIN64)
            CHECK((uintptr_t)sctx < 0x80000000u && (uintptr_t)sctx->pbBlob < 0x80000000u,
                  "H15P-20 non-LAA i386 pointers must be < 0x80000000 (%p, %p)", (void *)sctx, (void *)sctx->pbBlob);
#endif
            HANDLE hf = CreateFileW(blob_out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                CHECK(WriteFile(hf, sctx->pbBlob, sctx->cbBlob, &wr, NULL) && wr == sctx->cbBlob,
                      "H15P-20 WriteFile(sctx->pbBlob) must succeed");
                CloseHandle(hf);
                DeleteFileW(blob_out);
            }
            CHECK(pFreeCtx(sctx) == S_OK, "H15P-20 SignerFreeSignerContext");
        }
        DeleteFileW(dst_pe);
        if (st) CertCloseStore(st, 0);
        CertFreeCertificateContext(cert);
    }
    free(subj.pbData);
    CryptReleaseContext(prov, 0);
    CryptAcquireContextW(&prov, cont, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    FreeLibrary(ms);
}

/* =========================================================================
 * 7. H15P-21 (src/advpack.cpp)
 * ========================================================================= */
static volatile LONG g_adv_throw = 0;

/* 0-arg __cdecl matches 0-arg __stdcall ABI while exporting undecorated "DllRegisterServer" on i386 MinGW */
__declspec(dllexport) HRESULT __cdecl DllRegisterServer(void)
{
    if (g_adv_throw) RaiseException(0xE0001521u, 0, 0, NULL);
    return S_OK;
}

static int count_avp_temps(const WCHAR *tmp_dir)
{
    WCHAR pat[MAX_PATH];
    swprintf(pat, MAX_PATH, L"%savp*.tmp", tmp_dir);
    WIN32_FIND_DATAW fd;
    HANDLE fh = FindFirstFileW(pat, &fd);
    if (fh == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do { n++; } while (FindNextFileW(fh, &fd));
    FindClose(fh);
    return n;
}

static void test_advpack(void)
{
    HMODULE ap = LoadLibraryA("advpack.dll");
    CHECK(ap != NULL, "load advpack.dll");
    if (!ap) return;

    typedef LONG (WINAPI *reg_inst_w_t)(HMODULE, LPCWSTR, const void *);
    reg_inst_w_t pRegInstW = (reg_inst_w_t)(void *)GetProcAddress(ap, "RegInstallW");
    CHECK(pRegInstW != NULL, "GetProcAddress RegInstallW");
    if (!pRegInstW) { FreeLibrary(ap); return; }

    WCHAR self_pe[MAX_PATH] = { 0 }, tmp_dir[MAX_PATH] = { 0 }, res_pe[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self_pe, MAX_PATH);
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(res_pe, MAX_PATH, L"%sh15p21_%lu.exe", tmp_dir, (unsigned long)GetCurrentProcessId());
    CHECK(CopyFileW(self_pe, res_pe, FALSE), "H15P-21 copy self PE");

    char self_a[MAX_PATH] = { 0 };
    WideCharToMultiByte(CP_ACP, 0, self_pe, -1, self_a, MAX_PATH, NULL, NULL);
    char inf_body[1024];
    int ilen = snprintf(inf_body, sizeof inf_body,
                        "[Version]\r\nSignature=\"$Chicago$\"\r\n"
                        "[DefaultInstall]\r\nRegisterOCXs=ThrowOcx\r\n"
                        "[ThrowOcx]\r\n%s\r\n", self_a);

    HANDLE hupd = BeginUpdateResourceW(res_pe, FALSE);
    CHECK(hupd != NULL, "H15P-21 BeginUpdateResourceW");
    if (hupd) {
        CHECK(UpdateResourceW(hupd, L"REGINST", L"REGINST", 0x0409, inf_body, (DWORD)ilen), "H15P-21 UpdateResourceW");
        CHECK(EndUpdateResourceW(hupd, FALSE), "H15P-21 EndUpdateResourceW");

        HMODULE hres = LoadLibraryExW(res_pe, NULL, LOAD_LIBRARY_AS_DATAFILE);
        CHECK(hres != NULL, "H15P-21 LoadLibraryExW(res_pe)");
        if (hres) {
            int before = count_avp_temps(tmp_dir);
            SehSlot slot;
            memset(&slot, 0, sizeof slot);
            TlsSetValue(g_seh_tls, &slot);
            slot.filter_code = 0xE0001521u;
            g_adv_throw = 1;
            if (setjmp(slot.jb) == 0) {
                slot.active = 1;
                (void)pRegInstW(hres, L"DefaultInstall", NULL);
                slot.active = 0;
            }
            g_adv_throw = 0;
            TlsSetValue(g_seh_tls, NULL);

            int after = count_avp_temps(tmp_dir);
            CHECK(slot.caught == 1, "H15P-21 SEH from RegisterOCXs caught");
            CHECK(after == before, "H15P-21 RegInstallW leaked temp .ini on SEH unwind (before=%d after=%d)", before, after);
            FreeLibrary(hres);
        }
    }
    DeleteFileW(res_pe);
    FreeLibrary(ap);
}

/* =========================================================================
 * 8. H15P-22 (src/p4_tail_w4.cpp)
 * ========================================================================= */
static void test_inetcomm(void)
{
    HMODULE ic = LoadLibraryA("inetcomm.dll");
    CHECK(ic != NULL, "load inetcomm.dll");
    if (!ic) return;
    typedef HRESULT (WINAPI *open_stm_t)(LPCSTR, DWORD, DWORD, IStream **);
    open_stm_t pOpen = (open_stm_t)(void *)GetProcAddress(ic, "MimeOleOpenFileStream");
    CHECK(pOpen != NULL, "GetProcAddress MimeOleOpenFileStream");
    if (!pOpen) { FreeLibrary(ic); return; }

    char tmp_dir[MAX_PATH] = { 0 }, fpath[MAX_PATH] = { 0 };
    GetTempPathA(MAX_PATH, tmp_dir);
    snprintf(fpath, sizeof fpath, "%sh15p22_%lu.txt", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "mime-stream-ok", 14, &wr, NULL);
        CloseHandle(hf);
    }
    IStream *stm = NULL;
    HRESULT hr = pOpen(fpath, OPEN_EXISTING, GENERIC_READ, &stm);
    CHECK(hr == S_OK && stm != NULL, "H15P-22 MimeOleOpenFileStream hr=0x%08lx", (unsigned long)hr);
    if (stm) {
        char buf[32] = { 0 };
        ULONG got = 0;
        CHECK(IStream_Read(stm, buf, 14, &got) == S_OK && got == 14 && memcmp(buf, "mime-stream-ok", 14) == 0,
              "H15P-22 IStream::Read content");
        IStream_Release(stm);
    }
    CHECK(DeleteFileA(fpath), "H15P-22 file handle closed and deletable");
    FreeLibrary(ic);
}

/* =========================================================================
 * 9. H15P-24 (src/ndr_call.cpp)
 * ========================================================================= */
static volatile LONG g_ndr_binds = 0;
static volatile LONG g_ndr_unbinds = 0;
static volatile LONG g_ndr_bind_mode = 0; /* 0: ok, 1: return NULL, 2: raise SEH */

static void * __RPC_USER my_midl_alloc(size_t n) { return malloc(n); }
static void __RPC_USER my_midl_free(void *p) { free(p); }

static handle_t WINAPI h15p24_bind(void *h)
{
    (void)h;
    InterlockedIncrement(&g_ndr_binds);
    if (g_ndr_bind_mode == 1) return NULL;
    if (g_ndr_bind_mode == 2) RaiseException(0xE0001525u, 0, 0, NULL);
    return (handle_t)(uintptr_t)0x12340001u;
}
static void WINAPI h15p24_unbind(void *obj, unsigned char *h)
{
    (void)obj; (void)h;
    InterlockedIncrement(&g_ndr_unbinds);
}

static const GENERIC_BINDING_ROUTINE_PAIR kGenPairs[] = {
    { (GENERIC_BINDING_ROUTINE)h15p24_bind, (GENERIC_UNBIND_ROUTINE)h15p24_unbind }
};
static const GUID kIfH15P24 = { 0x15241440, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };
static const RPC_SYNTAX_IDENTIFIER kNdr20 = {
    { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, { 2, 0 }
};

#define U16_(v) (unsigned char)((v) & 0xFF), (unsigned char)(((v) >> 8) & 0xFF)
#define PSZ_ ((unsigned short)sizeof(void *))

/* Type format: offset 2: FC_RP, FC_SIMPLE_POINTER, FC_LONG, FC_PAD */
static const unsigned char kNdrTypes[] = {
    0x00, 0x00,
    0x11, 0x08, 0x08, 0x5C, /* [2]: FC_RP | FC_SIMPLE_POINTER -> FC_LONG */
};

/* Async proc format:
 *   handle_type=0 (explicit), Oi_flags=0, proc_num=0, stack_size=3*PSZ
 *   explicit handle: FC_BIND_GENERIC (0x31), flags=sizeof(void*), stack_off=1*PSZ, pair_idx=0, pad
 *   Oi2: client_buf=8, srv_buf=0, oi2_flags=0x80 (Oi2_ASYNC), nparams=1
 *   param 0 (stack_off=2*PSZ): [in] ref ptr to LONG (type off 2)
 */
static const unsigned char kNdrProcFmt[] = {
    0x00, 0x00,
    U16_(0),
    U16_(3 * PSZ_),
    0x31, (unsigned char)sizeof(void *), U16_(1 * PSZ_), 0x00, 0x00,
    U16_(8), U16_(0),
    0x80, 0x01,
    U16_(0x000B), U16_(2 * PSZ_), U16_(2), /* MustSize|MustFree|In, type off 2 */
};

static void test_ndr_async_unwind(void)
{
    RPC_CLIENT_INTERFACE cif;
    memset(&cif, 0, sizeof cif);
    cif.Length = sizeof cif;
    cif.InterfaceId.SyntaxGUID = kIfH15P24;
    cif.InterfaceId.SyntaxVersion.MajorVersion = 1;
    cif.TransferSyntax = kNdr20;

    MIDL_STUB_DESC desc;
    memset(&desc, 0, sizeof desc);
    desc.RpcInterfaceInformation = &cif;
    desc.pfnAllocate = my_midl_alloc;
    desc.pfnFree = my_midl_free;
    desc.aGenericBindingRoutinePairs = kGenPairs;
    desc.pFormatTypes = kNdrTypes;
    desc.Version = 0x50002;
    desc.MIDLVersion = 0x8000253;

    RPC_ASYNC_STATE ast;
    memset(&ast, 0, sizeof ast);
    RpcAsyncInitializeHandle(&ast, sizeof ast);
    ast.NotificationType = RpcNotificationTypeEvent;
    ast.u.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);

    g_ndr_binds = 0;
    g_ndr_unbinds = 0;
    g_ndr_bind_mode = 0;

    SehSlot slot;
    memset(&slot, 0, sizeof slot);
    TlsSetValue(g_seh_tls, &slot);
    slot.filter_code = EXCEPTION_ACCESS_VIOLATION;

    /* Pass unmapped [in] pointer 0x1000 so do_param triggers AV after generic bind */
    if (setjmp(slot.jb) == 0) {
        slot.active = 1;
#if defined(_WIN64)
        NdrAsyncClientCall(&desc, kNdrProcFmt, &ast, (handle_t)(uintptr_t)0x5555, (DWORD *)(uintptr_t)0x1000);
#else
        void *frame[3] = { &ast, (void *)(uintptr_t)0x5555, (void *)(uintptr_t)0x1000 };
        NdrAsyncClientCall(&desc, kNdrProcFmt, frame);
#endif
        slot.active = 0;
    }

    CHECK(slot.caught == 1, "H15P-24 AV during async marshal caught");
    CHECK(g_ndr_binds == 1 && g_ndr_unbinds == 1,
          "H15P-24 tt_ndr_async_client_start leaked binding on SEH unwind (binds=%ld unbinds=%ld)",
          (long)g_ndr_binds, (long)g_ndr_unbinds);

    /* Review finding 1: truncated page-boundary pFormat faulting inside parse() after nparams */
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pages != NULL, "H15P-24 alloc 2 pages");
        if (pages) {
            DWORD oldp = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            /* Place header + nparams=2 + full [out] param 0 + partial param 1 across page boundary so parse() faults after recording an [out] param */
            unsigned char out_fmt[sizeof(kNdrProcFmt) + 2];
            memcpy(out_fmt, kNdrProcFmt, sizeof kNdrProcFmt);
            out_fmt[17] = 0x02; /* nparams = 2 */
            out_fmt[18] = 0x10; out_fmt[19] = 0x00; /* param 0: P_OUT (0x0010), no P_IN */
            out_fmt[sizeof(kNdrProcFmt)] = 0x10;
            out_fmt[sizeof(kNdrProcFmt) + 1] = 0x00;
            BYTE *trunc_fmt = pages + 4096 - sizeof(out_fmt);
            memcpy(trunc_fmt, out_fmt, sizeof out_fmt);

            slot.caught = 0;
            slot.filter_code = EXCEPTION_ACCESS_VIOLATION;
            DWORD dummy_in = 42;
            if (setjmp(slot.jb) == 0) {
                slot.active = 1;
#if defined(_WIN64)
                NdrAsyncClientCall(&desc, trunc_fmt, &ast, (handle_t)(uintptr_t)0x5555, &dummy_in);
#else
                void *frame[3] = { &ast, (void *)(uintptr_t)0x5555, &dummy_in };
                NdrAsyncClientCall(&desc, trunc_fmt, frame);
#endif
                slot.active = 0;
            }
            CHECK(slot.caught == 1, "H15P-24 truncated parse() AV must unwind cleanly without host crash");
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }

    /* Review finding 2a: generic bind returning NULL must NOT call unbind(obj, NULL) */
    {
        g_ndr_binds = 0;
        g_ndr_unbinds = 0;
        g_ndr_bind_mode = 1;
        DWORD dummy_in = 42;
        slot.caught = 0;
        slot.filter_code = 0;
        if (setjmp(slot.jb) == 0) {
            slot.active = 1;
#if defined(_WIN64)
            NdrAsyncClientCall(&desc, kNdrProcFmt, &ast, (handle_t)(uintptr_t)0x5555, &dummy_in);
#else
            void *frame[3] = { &ast, (void *)(uintptr_t)0x5555, &dummy_in };
            NdrAsyncClientCall(&desc, kNdrProcFmt, frame);
#endif
            slot.active = 0;
        }
        CHECK(g_ndr_binds == 1 && g_ndr_unbinds == 0,
              "H15P-24 bind->NULL must not call unbind (binds=%ld unbinds=%ld)",
              (long)g_ndr_binds, (long)g_ndr_unbinds);
    }

    /* Review finding 2b: generic bind unwinding via SEH+longjmp must NOT call unbind(obj, NULL) */
    {
        g_ndr_binds = 0;
        g_ndr_unbinds = 0;
        g_ndr_bind_mode = 2;
        DWORD dummy_in = 42;
        slot.caught = 0;
        slot.filter_code = 0xE0001525u;
        if (setjmp(slot.jb) == 0) {
            slot.active = 1;
#if defined(_WIN64)
            NdrAsyncClientCall(&desc, kNdrProcFmt, &ast, (handle_t)(uintptr_t)0x5555, &dummy_in);
#else
            void *frame[3] = { &ast, (void *)(uintptr_t)0x5555, &dummy_in };
            NdrAsyncClientCall(&desc, kNdrProcFmt, frame);
#endif
            slot.active = 0;
        }
        g_ndr_bind_mode = 0;
        CHECK(slot.caught == 1 && g_ndr_binds == 1 && g_ndr_unbinds == 0,
              "H15P-24 bind SEH unwind must not call unbind (caught=%ld binds=%ld unbinds=%ld)",
              (long)slot.caught, (long)g_ndr_binds, (long)g_ndr_unbinds);
    }

    TlsSetValue(g_seh_tls, NULL);
    if (ast.u.hEvent) CloseHandle(ast.u.hEvent);
}

/* =========================================================================
 * 10. H15P-27 (src/statusbar.cpp, src/kbdlayout.cpp, src/mmio.cpp)
 * ========================================================================= */
static LRESULT CALLBACK bad_mmioproc(LPSTR lpmmioinfo, UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    LPMMIOINFO info = (LPMMIOINFO)lpmmioinfo;
    (void)lParam1;
    switch (uMsg) {
    case MMIOM_OPEN:
        info->lDiskOffset = 0;
        return 0;
    case MMIOM_CLOSE:
        return 0;
    case MMIOM_SEEK:
        info->lDiskOffset = (LONG)lParam1;
        return info->lDiskOffset;
    case MMIOM_READ:
        /* Deliberately return a huge bogus byte count > requested lParam2 */
        info->lDiskOffset += (LONG)lParam2;
        return 99999;
    default:
        return 0;
    }
}

static void test_probes_and_mmio(void)
{
    /* statusbar.cpp: CreateStatusWindowA unprobed text */
    SetLastError(0);
    HWND sw = CreateStatusWindowA(WS_CHILD, (LPCSTR)(uintptr_t)0x1000, NULL, 1);
    CHECK(sw == NULL && GetLastError() == ERROR_NOACCESS,
          "H15P-27 CreateStatusWindowA(bad ptr) sw=%p gle=%lu", (void *)sw, (unsigned long)GetLastError());

    /* kbdlayout.cpp: LoadKeyboardLayoutW unprobed klid_str */
    HKL hkl = LoadKeyboardLayoutW((LPCWSTR)(uintptr_t)0x1000, 0);
    CHECK(hkl == NULL, "H15P-27 LoadKeyboardLayoutW(bad ptr) hkl=%p", (void *)hkl);

    /* mmio.cpp: custom MMIOPROC returning > requested count (buffered direct-read & unbuffered) */
    MMIOINFO mi;
    memset(&mi, 0, sizeof mi);
    mi.pIOProc = bad_mmioproc;
    mi.cchBuffer = 16;
    HMMIO hm = mmioOpenA(NULL, &mi, MMIO_READ | MMIO_ALLOCBUF);
    CHECK(hm != NULL, "H15P-27 mmioOpenA buffered custom proc");
    if (hm) {
        char buf[64];
        LONG got = mmioRead(hm, buf, 32); /* n=32 >= cchBuffer=16 -> direct-read path */
        LONG pos = mmioSeek(hm, 0, SEEK_CUR);
        CHECK(got == 32 && pos == 32, "H15P-27 buffered mmioRead unclamped: got=%ld pos=%ld", (long)got, (long)pos);
        mmioClose(hm, 0);
    }

    memset(&mi, 0, sizeof mi);
    mi.pIOProc = bad_mmioproc;
    hm = mmioOpenA(NULL, &mi, MMIO_READ);
    CHECK(hm != NULL, "H15P-27 mmioOpenA unbuffered custom proc");
    if (hm) {
        char buf[32];
        LONG got = mmioRead(hm, buf, 16);
        CHECK(got == 16, "H15P-27 unbuffered mmioRead unclamped: got=%ld", (long)got);
        mmioClose(hm, 0);
    }
}

/* =========================================================================
 * 11. H15P-28 / H15P-29 / H15P-30 smoke checks
 * ========================================================================= */
typedef struct win_pcap_if_t {
    struct win_pcap_if_t *next;
    char *name;
    char *description;
    void *addresses;
    DWORD flags;
} win_pcap_if_t;

static void test_oom_smoke(void)
{
    /* H15P-28: GetVolumeInformationA */
    char vol[64] = { 0 }, fs[64] = { 0 };
    DWORD ser = 0, maxc = 0, fl = 0;
    CHECK(GetVolumeInformationA("C:\\", vol, sizeof vol, &ser, &maxc, &fl, fs, sizeof fs) && fs[0] != 0,
          "H15P-28 GetVolumeInformationA smoke");

    /* H15P-29: wpcap pcap_findalldevs */
    HMODULE wp = LoadLibraryA("wpcap.dll");
    if (wp) {
        typedef int (__cdecl *findall_t)(win_pcap_if_t **, char *);
        typedef void (__cdecl *freeall_t)(win_pcap_if_t *);
        findall_t pFind = (findall_t)(void *)GetProcAddress(wp, "pcap_findalldevs");
        freeall_t pFree = (freeall_t)(void *)GetProcAddress(wp, "pcap_freealldevs");
        if (pFind && pFree) {
            win_pcap_if_t *devs = NULL;
            char errbuf[256] = { 0 };
            CHECK(pFind(&devs, errbuf) == 0 && devs != NULL, "H15P-29 pcap_findalldevs");
            for (win_pcap_if_t *d = devs; d; d = d->next) {
                CHECK(d->name != NULL && d->description != NULL, "H15P-29 dev fields non-null");
            }
            pFree(devs);
        }
        FreeLibrary(wp);
    }

    /* H15P-30: AddPackageDependency */
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    if (kb) {
        typedef HRESULT (WINAPI *try_t)(PSID, LPCWSTR, UINT64, int, int, LPCWSTR, int, LPWSTR *);
        typedef HRESULT (WINAPI *add_t)(LPCWSTR, INT32, DWORD, HANDLE *, LPWSTR *);
        typedef HRESULT (WINAPI *rem_t)(HANDLE);
        typedef HRESULT (WINAPI *del_t)(LPCWSTR);
        try_t pTry = (try_t)(void *)GetProcAddress(kb, "TryCreatePackageDependency");
        add_t pAdd = (add_t)(void *)GetProcAddress(kb, "AddPackageDependency");
        rem_t pRem = (rem_t)(void *)GetProcAddress(kb, "RemovePackageDependency");
        del_t pDel = (del_t)(void *)GetProcAddress(kb, "DeletePackageDependency");
        if (pTry && pAdd && pRem && pDel) {
            LPWSTR depId = NULL;
            HRESULT hr = pTry(NULL, L"H15P30.Pkg_8wekyb3d8bbwe", 0, 0, 0, NULL, 1 /* DoNotVerifyDependencyResolution */, &depId);
            CHECK(hr == S_OK && depId != NULL, "H15P-30 TryCreatePackageDependency hr=0x%08lx", (unsigned long)hr);
            if (depId) {
                HANDLE ctx = NULL;
                LPWSTR full = NULL;
                hr = pAdd(depId, 0, 0, &ctx, &full);
                CHECK(hr == S_OK && ctx != NULL && full != NULL, "H15P-30 AddPackageDependency hr=0x%08lx", (unsigned long)hr);
                if (full) HeapFree(GetProcessHeap(), 0, full);
                if (ctx) CHECK(pRem(ctx) == S_OK, "H15P-30 RemovePackageDependency");
                CHECK(pDel(depId) == S_OK, "H15P-30 DeletePackageDependency");
                HeapFree(GetProcessHeap(), 0, depId);
            }
        }
    }
}

int main(void)
{
    g_seh_tls = TlsAlloc();
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);

    test_dssenh();
    test_atom();
    test_rtl_env();
    test_nsi();
    test_nls();
    test_mssign32();
    test_advpack();
    test_inetcomm();
    test_ndr_async_unwind();
    test_probes_and_mmio();
    test_oom_smoke();

    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_seh_tls != TLS_OUT_OF_INDEXES) TlsFree(g_seh_tls);

    if (g_fails) {
        fprintf(stderr, "TEST_H15P_B_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H15P_B_1440 OK\n");
    return 0;
}
