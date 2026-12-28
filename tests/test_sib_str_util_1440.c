/*
 * Regression test for SIB-STRCONV-OOM / SIB-STR-RESERVE-2X in core util headers:
 *   - src/util/try_alloc.h (tt::try_str_reserve, tt::try_str_reset_resize)
 *   - src/util/str_conv.h  (tt_acp_to_u16, tt_u16_to_acp, tt_utf8_to_u16_strict,
 *                           tt_u16_to_utf8_strict 3x expansion, tt_u16_to_utf8, tt_utf8_to_u16)
 *   - src/util/base64.h    (tt_base64_encode, tt_base64_decode strict/lenient/trunc)
 *   - src/util/fd_io.h     (tt_read_regular_file OOM + retained-capacity safety)
 *   - src/msi_api.cpp      (S128-OPEN-1: MsiSummaryInfoPersist clears handle props)
 *   - src/util/sid.h       (S128-OPEN-2: reject 48-bit SID authority overflow >= 2^48)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <msasn1.h>
#include <msber.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

typedef ASN1module_t (WINAPI *pfn_ASN1_CreateModule)(
    ASN1uint32_t, ASN1encodingrule_e, ASN1uint32_t, ASN1uint32_t,
    const ASN1GenericFun_t[], const ASN1GenericFun_t[], const ASN1FreeFun_t[],
    const ASN1uint32_t[], ASN1magic_t);
typedef void (WINAPI *pfn_ASN1_CloseModule)(ASN1module_t);
typedef ASN1error_e (WINAPI *pfn_ASN1_CreateEncoder)(
    ASN1module_t, ASN1encoding_t *, ASN1octet_t *, ASN1uint32_t, ASN1encoding_t);
typedef void (WINAPI *pfn_ASN1_CloseEncoder)(ASN1encoding_t);
typedef ASN1error_e (WINAPI *pfn_ASN1_CreateDecoder)(
    ASN1module_t, ASN1decoding_t *, ASN1octet_t *, ASN1uint32_t, ASN1decoding_t);
typedef void (WINAPI *pfn_ASN1_CloseDecoder)(ASN1decoding_t);
typedef int (WINAPI *pfn_ASN1BEREncUTF8String)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, WCHAR *);
typedef int (WINAPI *pfn_ASN1BERDecUTF8String)(ASN1decoding_t, ASN1uint32_t, ASN1wstring_t *);
typedef BOOL (WINAPI *pfn_EncodeID)(ULONG, const BYTE *, LPSTR);
typedef BOOL (WINAPI *pfn_FDecodeID)(LPSTR, ULONG *, BYTE *);
typedef HRESULT (WINAPI *pfn_GetVersionFromFileA)(const char *, DWORD *, DWORD *, BOOL);

static int write_valid_1x1_ico(const WCHAR *path)
{
    /* Minimal valid 1x1 32bpp ICO (ICONDIR 6 + ICONDIRENTRY 16 + BITMAPINFOHEADER 40 + XOR 4 + AND 4 = 70 bytes) */
    static const BYTE ico[70] = {
        0,0, 1,0, 1,0,                                  /* ICONDIR: type=1, count=1 */
        1, 1, 0, 0, 1,0, 32,0, 48,0,0,0, 22,0,0,0,      /* ICONDIRENTRY: 1x1, 32bpp, 48 bytes @ 22 */
        40,0,0,0, 1,0,0,0, 2,0,0,0, 1,0, 32,0,          /* BITMAPINFOHEADER: w=1, h=2 (XOR+AND), 32bpp */
        0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
        0xFF,0x00,0x00,0xFF,                            /* XOR pixel */
        0x00,0x00,0x00,0x00                             /* AND mask */
    };
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, ico, (DWORD)sizeof(ico), &wr, NULL);
    CloseHandle(h);
    return ok && wr == sizeof(ico);
}

static int create_sparse_file(const WCHAR *path, DWORD size_bytes)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)size_bytes;
    BOOL ok = SetFilePointerEx(h, li, NULL, FILE_BEGIN) && SetEndOfFile(h);
    CloseHandle(h);
    return ok ? 1 : 0;
}

static ASN1int32_t WINAPI dummy_enc(ASN1encoding_t e, ASN1uint32_t t, void *d) { (void)e; (void)t; (void)d; return 1; }
static ASN1int32_t WINAPI dummy_dec(ASN1decoding_t e, ASN1uint32_t t, void *d) { (void)e; (void)t; (void)d; return 1; }
static void WINAPI dummy_free(void *d) { (void)d; }

int main(void)
{
    HMODULE hAsn1 = LoadLibraryA("msasn1.dll");
    HMODULE hMapi = LoadLibraryA("mapi32.dll");
    HMODULE hAdvp = LoadLibraryA("advpack.dll");
    CHECK(hAsn1 && hMapi && hAdvp, "LoadLibrary msasn1/mapi32/advpack");
    if (!hAsn1 || !hMapi || !hAdvp) return 1;

    pfn_ASN1_CreateModule  fnCreateMod = (pfn_ASN1_CreateModule)(void *)GetProcAddress(hAsn1, "ASN1_CreateModule");
    pfn_ASN1_CloseModule   fnCloseMod  = (pfn_ASN1_CloseModule)(void *)GetProcAddress(hAsn1, "ASN1_CloseModule");
    pfn_ASN1_CreateEncoder fnCreateEnc = (pfn_ASN1_CreateEncoder)(void *)GetProcAddress(hAsn1, "ASN1_CreateEncoder");
    pfn_ASN1_CloseEncoder  fnCloseEnc  = (pfn_ASN1_CloseEncoder)(void *)GetProcAddress(hAsn1, "ASN1_CloseEncoder");
    pfn_ASN1_CreateDecoder fnCreateDec = (pfn_ASN1_CreateDecoder)(void *)GetProcAddress(hAsn1, "ASN1_CreateDecoder");
    pfn_ASN1_CloseDecoder  fnCloseDec  = (pfn_ASN1_CloseDecoder)(void *)GetProcAddress(hAsn1, "ASN1_CloseDecoder");
    pfn_ASN1BEREncUTF8String fnEncUtf8 = (pfn_ASN1BEREncUTF8String)(void *)GetProcAddress(hAsn1, "ASN1BEREncUTF8String");
    pfn_ASN1BERDecUTF8String fnDecUtf8 = (pfn_ASN1BERDecUTF8String)(void *)GetProcAddress(hAsn1, "ASN1BERDecUTF8String");
    pfn_EncodeID fnEncodeID = (pfn_EncodeID)(void *)GetProcAddress(hMapi, "EncodeID@12");
    pfn_FDecodeID fnFDecodeID = (pfn_FDecodeID)(void *)GetProcAddress(hMapi, "FDecodeID@12");
    pfn_GetVersionFromFileA fnGetVerA = (pfn_GetVersionFromFileA)(void *)GetProcAddress(hAdvp, "GetVersionFromFileA");
    CHECK(fnCreateMod && fnCloseMod && fnCreateEnc && fnCloseEnc &&
          fnCreateDec && fnCloseDec && fnEncUtf8 && fnDecUtf8 &&
          fnEncodeID && fnFDecodeID && fnGetVerA, "GetProcAddress all");
    if (!fnCreateMod || !fnEncUtf8 || !fnDecUtf8 || !fnEncodeID || !fnFDecodeID || !fnGetVerA) return 1;

    const ASN1GenericFun_t encfns[] = { (ASN1GenericFun_t)dummy_enc };
    const ASN1GenericFun_t decfns[] = { (ASN1GenericFun_t)dummy_dec };
    const ASN1FreeFun_t freefns[]   = { dummy_free };
    const ASN1uint32_t sizes[]      = { 16u };
    ASN1module_t mod = fnCreateMod(ASN1_THIS_VERSION, ASN1_BER_RULE_DER, ASN1FLAGS_NOASSERT, 1,
                                   encfns, decfns, freefns, sizes, 0x12345678u);
    CHECK(mod != NULL, "ASN1_CreateModule");
    if (!mod) return 1;

    /* =====================================================================
     * Part 1: Normal functional correctness (str_conv strict 3x/4-byte,
     *         base64 encode/decode, fd_io regular file read)
     * ===================================================================== */
    {
        /* 1a. str_conv strict UTF-16 <-> UTF-8: 1/2/3/4-byte code points + 3x expansion */
        WCHAR sample[] = { L'A', 0x00E9, 0x4E2D, 0xD83D, 0xDE00 };
        ASN1encoding_t enc = NULL;
        CHECK(fnCreateEnc(mod, &enc, NULL, 0, NULL) == ASN1_SUCCESS && enc, "CreateEncoder sample");
        if (enc) {
            CHECK(fnEncUtf8(enc, 0x0Cu, 5, sample) == 1, "EncUTF8String mixed");
            ASN1decoding_t dec = NULL;
            CHECK(fnCreateDec(mod, &dec, enc->buf, enc->len, NULL) == ASN1_SUCCESS && dec, "CreateDecoder sample");
            if (dec) {
                ASN1wstring_t out = { 0, NULL };
                CHECK(fnDecUtf8(dec, 0x0Cu, &out) == 1 && out.length == 5 &&
                      memcmp(out.value, sample, sizeof(sample)) == 0,
                      "DecUTF8String round-trip len=%u", (unsigned)out.length);
                fnCloseDec(dec);
            }
            /* Reject lone high and lone low surrogate */
            WCHAR lone_hi[1] = { 0xD800 };
            WCHAR lone_lo[1] = { 0xDC00 };
            CHECK(fnEncUtf8(enc, 0x0Cu, 1, lone_hi) == 0, "Reject lone high surrogate");
            CHECK(fnEncUtf8(enc, 0x0Cu, 1, lone_lo) == 0, "Reject lone low surrogate");
            fnCloseEnc(enc);
        }

        /* 1b. 3x UTF-16 -> UTF-8 expansion (20000 CJK chars -> 60000 UTF-8 bytes) */
        const UINT cjk_n = 20000;
        WCHAR *cjk = (WCHAR *)malloc(cjk_n * sizeof(WCHAR));
        CHECK(cjk != NULL, "malloc cjk");
        if (cjk) {
            for (UINT i = 0; i < cjk_n; i++) cjk[i] = 0x4E2D;
            ASN1encoding_t enc2 = NULL;
            CHECK(fnCreateEnc(mod, &enc2, NULL, 0, NULL) == ASN1_SUCCESS && enc2, "CreateEncoder cjk");
            if (enc2) {
                CHECK(fnEncUtf8(enc2, 0x0Cu, cjk_n, cjk) == 1 && enc2->len == 4 + cjk_n * 3,
                      "EncUTF8String 3x CJK len=%u", (unsigned)enc2->len);
                ASN1decoding_t dec2 = NULL;
                CHECK(fnCreateDec(mod, &dec2, enc2->buf, enc2->len, NULL) == ASN1_SUCCESS && dec2, "CreateDecoder cjk");
                if (dec2) {
                    ASN1wstring_t out2 = { 0, NULL };
                    CHECK(fnDecUtf8(dec2, 0x0Cu, &out2) == 1 && out2.length == cjk_n &&
                          memcmp(out2.value, cjk, cjk_n * sizeof(WCHAR)) == 0,
                          "DecUTF8String 3x CJK round-trip");
                    fnCloseDec(dec2);
                }
                fnCloseEnc(enc2);
            }
            free(cjk);
        }

        /* 1c. Reject overlong UTF-8 and surrogate UTF-8 */
        static const BYTE bad_overlong[] = { 0x0C, 0x02, 0xC0, 0xAF };
        static const BYTE bad_surr[]     = { 0x0C, 0x03, 0xED, 0xA0, 0x80 };
        ASN1decoding_t dec_bad = NULL;
        if (fnCreateDec(mod, &dec_bad, (ASN1octet_t *)bad_overlong, sizeof(bad_overlong), NULL) == ASN1_SUCCESS) {
            ASN1wstring_t w = { 0, NULL };
            CHECK(fnDecUtf8(dec_bad, 0x0Cu, &w) == 0, "Reject overlong UTF-8");
            fnCloseDec(dec_bad);
        }
        if (fnCreateDec(mod, &dec_bad, (ASN1octet_t *)bad_surr, sizeof(bad_surr), NULL) == ASN1_SUCCESS) {
            ASN1wstring_t w = { 0, NULL };
            CHECK(fnDecUtf8(dec_bad, 0x0Cu, &w) == 0, "Reject UTF-8 surrogate");
            fnCloseDec(dec_bad);
        }

        /* 1d. base64 encode/decode round-trips + strict rejection */
        static const BYTE raw_in[7] = { 0x00, 0xFF, 0x10, 0x20, 0x30, 0x40, 0x50 };
        char b64_buf[32];
        BYTE dec_buf[32];
        for (ULONG n = 0; n <= 7; n++) {
            memset(b64_buf, 0xAA, sizeof(b64_buf));
            CHECK(fnEncodeID(n, raw_in, b64_buf) == TRUE, "EncodeID n=%lu", (unsigned long)n);
            ULONG dec_len = 0;
            memset(dec_buf, 0x55, sizeof(dec_buf));
            CHECK(fnFDecodeID(b64_buf, &dec_len, dec_buf) == TRUE && dec_len == n &&
                  (n == 0 || memcmp(dec_buf, raw_in, n) == 0),
                  "FDecodeID round-trip n=%lu got=%lu", (unsigned long)n, (unsigned long)dec_len);
        }
        ULONG bad_len = 99;
        CHECK(fnFDecodeID("A", &bad_len, dec_buf) == FALSE, "FDecodeID reject len%4==1");
        CHECK(fnFDecodeID("AB=A", &bad_len, dec_buf) == FALSE, "FDecodeID reject bad pad");
        CHECK(fnFDecodeID("AB*D", &bad_len, dec_buf) == FALSE, "FDecodeID reject invalid char");
    }

    /* Prepare temp files for fd_io tests before VA drain */
    WCHAR tmp_dir[MAX_PATH], ico_ok[MAX_PATH], ico_big[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(tlen > 0 && tlen < MAX_PATH - 40, "GetTempPathW");
    DWORD pid = GetCurrentProcessId();
    wsprintfW(ico_ok,  L"%ssib_str_ok_%lu.ico",  tmp_dir, (unsigned long)pid);
    wsprintfW(ico_big, L"%ssib_str_big_%lu.ico", tmp_dir, (unsigned long)pid);

    CHECK(write_valid_1x1_ico(ico_ok) == 1, "write 1x1 ico");
    HICON hOk = (HICON)LoadImageW(NULL, ico_ok, IMAGE_ICON, 0, 0, LR_LOADFROMFILE);
    CHECK(hOk != NULL, "LoadImageW 1x1 ico");
    if (hOk) DestroyIcon(hOk);

    const DWORD big_file_sz = 10u << 20; /* 10 MiB <= 16 MiB cursoricon limit */
    CHECK(create_sparse_file(ico_big, big_file_sz) == 1, "create 10MiB sparse ico");

    /* =====================================================================
     * Part 2: Real OOM non-abort under prlimit --as + VirtualAlloc VA drain
     * On x64 VirtualAlloc preserves 64 MiB VM_HEADROOM, so OOM allocations
     * must exceed 64 MiB (e.g. 80-84 MiB) to guarantee real ENOMEM.
     * ===================================================================== */
    const int    is64          = (sizeof(void *) == 8);
    const UINT   cjk_oom_chars = is64 ? (28u << 20) : (10u << 20);  /* 28M/10M WCHAR -> 84/30 MiB UTF-8 */
    const size_t ansi_oom_len  = is64 ? (40u << 20) : (12u << 20);  /* 40/12 MiB ANSI -> 80/24 MiB UTF-16 */
    const ULONG  b64_oom_bin   = is64 ? (60u << 20) : (18u << 20);  /* 60/18 MiB bin -> 80/24 MiB Base64 */
    const size_t b64_oom_out   = is64 ? (80u << 20) : (24u << 20);
    const size_t ber_payload   = is64 ? (40u << 20) : (12u << 20);  /* 40/12 MiB ASCII -> 80/24 MiB UTF-16 */
    const size_t b64_dec_len   = 1048572u;                          /* < 1 MiB FDecodeID limit -> 786 KiB decoded */

    /* Load msi.dll upfront (used for i386 glibc-arena drain before FDecodeID OOM + Part 3 S128-OPEN-1) */
    HMODULE hMsi = LoadLibraryA("msi.dll");
    CHECK(hMsi != NULL, "LoadLibrary msi.dll");
    typedef DWORD (WINAPI *pMsiCreateRecord)(UINT);
    typedef UINT (WINAPI *pMsiRecordSetStringA)(DWORD, UINT, LPCSTR);
    typedef UINT (WINAPI *pMsiRecordClearData)(DWORD);
    typedef UINT (WINAPI *pMsiCloseHandle)(DWORD);
    pMsiCreateRecord fnMsiCreateRec = hMsi ? (pMsiCreateRecord)(void *)GetProcAddress(hMsi, "MsiCreateRecord") : NULL;
    pMsiRecordSetStringA fnMsiRecSetA = hMsi ? (pMsiRecordSetStringA)(void *)GetProcAddress(hMsi, "MsiRecordSetStringA") : NULL;
    pMsiRecordClearData fnMsiRecClear = hMsi ? (pMsiRecordClearData)(void *)GetProcAddress(hMsi, "MsiRecordClearData") : NULL;
    pMsiCloseHandle fnMsiClose = hMsi ? (pMsiCloseHandle)(void *)GetProcAddress(hMsi, "MsiCloseHandle") : NULL;
    DWORD rec_drain = (!is64 && fnMsiCreateRec) ? fnMsiCreateRec(64) : 0;
    const size_t drain_str_len = 200u << 10; /* 200 KiB ASCII -> 400 KiB host std::u16string */
    char *drain_str = !is64 ? (char *)VirtualAlloc(NULL, drain_str_len + 1u,
                                                   MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) : NULL;
    if (drain_str) {
        memset(drain_str, 'D', drain_str_len);
        drain_str[drain_str_len] = '\0';
    }

    WCHAR *big_cjk = (WCHAR *)VirtualAlloc(NULL, (size_t)cjk_oom_chars * sizeof(WCHAR),
                                           MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    char *big_ansi = (char *)VirtualAlloc(NULL, ansi_oom_len + 1u,
                                          MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *big_bin  = (BYTE *)VirtualAlloc(NULL, b64_oom_bin,
                                          MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    char *big_b64o = (char *)VirtualAlloc(NULL, b64_oom_out + 16u,
                                          MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *big_ber  = (BYTE *)VirtualAlloc(NULL, ber_payload + 8u,
                                          MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    char *big_b64d = (char *)VirtualAlloc(NULL, b64_dec_len + 1u,
                                          MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *big_decb = (BYTE *)VirtualAlloc(NULL, b64_dec_len,
                                          MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

    CHECK(big_cjk && big_ansi && big_bin && big_b64o && big_ber && big_b64d && big_decb,
          "VirtualAlloc OOM payloads");
    if (big_cjk && big_ansi && big_bin && big_b64o && big_ber && big_b64d && big_decb) {
        for (UINT i = 0; i < cjk_oom_chars; i++) big_cjk[i] = 0x4E2D;
        memset(big_ansi, 'A', ansi_oom_len);
        big_ansi[ansi_oom_len] = '\0';
        memset(big_bin, 0x5A, b64_oom_bin);
        /* Build BER UTF8String (tag 0x0C, 4-byte definite length 0x84 ... = ber_payload) */
        big_ber[0] = 0x0Cu;
        big_ber[1] = 0x84u;
        big_ber[2] = (BYTE)((ber_payload >> 24) & 0xFFu);
        big_ber[3] = (BYTE)((ber_payload >> 16) & 0xFFu);
        big_ber[4] = (BYTE)((ber_payload >> 8) & 0xFFu);
        big_ber[5] = (BYTE)(ber_payload & 0xFFu);
        memset(big_ber + 6, 'B', ber_payload);
        memset(big_b64d, 'A', b64_dec_len);
        big_b64d[b64_dec_len] = '\0';

        ASN1encoding_t enc_oom = NULL;
        ASN1decoding_t dec_oom = NULL;
        CHECK(fnCreateEnc(mod, &enc_oom, NULL, 0, NULL) == ASN1_SUCCESS && enc_oom, "CreateEncoder oom");
        CHECK(fnCreateDec(mod, &dec_oom, big_ber, (ASN1uint32_t)(ber_payload + 6u), NULL) == ASN1_SUCCESS && dec_oom,
              "CreateDecoder oom");

        /* Drain address space under prlimit --as down to <= 64 KiB holes, holding a 4 MiB cushion
         * (plus a 256 KiB sub-cushion for tight i386 FDecodeID OOM before LoadImageW expands glibc heap). */
        void *cushion = VirtualAlloc(NULL, 4u << 20, MEM_RESERVE, PAGE_NOACCESS);
        void *sub_cushion = !is64 ? VirtualAlloc(NULL, 256u << 10, MEM_RESERVE, PAGE_NOACCESS) : NULL;
        static void *held[1 << 16];
        size_t nheld = 0;
        for (size_t sz = 64u << 20; sz >= (64u << 10); sz /= 2u) {
            while (nheld < sizeof(held) / sizeof(held[0]) &&
                   (held[nheld] = VirtualAlloc(NULL, sz, MEM_RESERVE, PAGE_NOACCESS))) {
                nheld++;
            }
        }
        CHECK(cushion != NULL && (is64 || sub_cushion != NULL) &&
              nheld > 0 && nheld < sizeof(held) / sizeof(held[0]),
              "VA drain nheld=%u", (unsigned)nheld);

        /* 2a0. On i386 (no 64 MiB VM_HEADROOM), run FDecodeID (786 KiB output) BEFORE releasing the
         *      4 MiB cushion: first drain any >= 400 KiB free chunks sitting in host glibc's startup
         *      arena via OOM-safe MsiRecordSetStringA(200 KiB -> 400 KiB u16), so neither glibc heap
         *      nor kernel VA can satisfy 786 KiB regardless of ASLR/binary layout. */
        if (!is64) {
            if (sub_cushion) VirtualFree(sub_cushion, 0, MEM_RELEASE);
            if (rec_drain && drain_str && fnMsiRecSetA) {
                for (UINT di = 1; di <= 64; di++) {
                    if (fnMsiRecSetA(rec_drain, di, drain_str) != ERROR_SUCCESS) break;
                }
            }
            ULONG out_len = 0;
            BOOL ok = fnFDecodeID(big_b64d, &out_len, big_decb);
            CHECK(ok == FALSE, "FDecodeID 786KiB OOM must fail cleanly (ok=%d)", ok);
            if (rec_drain && fnMsiRecClear) fnMsiRecClear(rec_drain);
        }
        if (cushion) VirtualFree(cushion, 0, MEM_RELEASE);

        /* 2a. str_conv.h tt_u16_to_utf8_strict 3x expansion OOM (9 MiB > 7 MiB) -> clean fail */
        if (enc_oom) {
            int ok = fnEncUtf8(enc_oom, 0x0Cu, cjk_oom_chars, big_cjk);
            CHECK(ok == 0, "ASN1BEREncUTF8String 3x OOM must fail cleanly (ok=%d)", ok);
        }

        /* 2b. str_conv.h tt_utf8_to_u16_strict OOM (5 MiB TryBuf + 10 MiB u16 > 7 MiB) -> clean fail */
        if (dec_oom) {
            ASN1wstring_t ws = { 0, NULL };
            int ok = fnDecUtf8(dec_oom, 0x0Cu, &ws);
            CHECK(ok == 0 && ws.value == NULL, "ASN1BERDecUTF8String OOM must fail cleanly (ok=%d)", ok);
        }

        /* 2c. str_conv.h tt_acp_to_u16 OOM (5 MiB TryBuf + 10 MiB u16 > 7 MiB) -> clean fail */
        {
            DWORD ms = 0, ls = 0;
            HRESULT hr = fnGetVerA(big_ansi, &ms, &ls, TRUE);
            CHECK(FAILED(hr), "GetVersionFromFileA tt_acp_to_u16 OOM hr=0x%08lx", (unsigned long)hr);
        }

        /* 2d. base64.h tt_base64_encode OOM (8 MiB > 7 MiB) -> clean empty return, no abort */
        {
            big_b64o[0] = 'X';
            BOOL ok = fnEncodeID(b64_oom_bin, big_bin, big_b64o);
            CHECK(ok == TRUE && big_b64o[0] == '\0', "EncodeID OOM must not abort (ok=%d ch=%d)", ok, (int)big_b64o[0]);
        }

        /* 2e. fd_io.h tt_read_regular_file OOM (10 MiB > 7 MiB) -> NULL, no abort */
        {
            HICON hBig = (HICON)LoadImageW(NULL, ico_big, IMAGE_ICON, 0, 0, LR_LOADFROMFILE);
            CHECK(hBig == NULL, "LoadImageW 10MiB OOM must return NULL");
        }

        for (size_t i = 0; i < nheld; i++) VirtualFree(held[i], 0, MEM_RELEASE);
        if (enc_oom) fnCloseEnc(enc_oom);
        if (dec_oom) fnCloseDec(dec_oom);
    }

    if (rec_drain && fnMsiClose) fnMsiClose(rec_drain);
    if (drain_str) VirtualFree(drain_str, 0, MEM_RELEASE);
    if (big_cjk)  VirtualFree(big_cjk,  0, MEM_RELEASE);
    if (big_ansi) VirtualFree(big_ansi, 0, MEM_RELEASE);
    if (big_bin)  VirtualFree(big_bin,  0, MEM_RELEASE);
    if (big_b64o) VirtualFree(big_b64o, 0, MEM_RELEASE);
    if (big_ber)  VirtualFree(big_ber,  0, MEM_RELEASE);
    if (big_b64d) VirtualFree(big_b64d, 0, MEM_RELEASE);
    if (big_decb) VirtualFree(big_decb, 0, MEM_RELEASE);

    /* =====================================================================
     * Part 3: Sweep 128 Final 2 Win11 26100 Parity Regressions
     *         (S128-OPEN-1 MsiSummaryInfoPersist + S128-OPEN-2 SID 48-bit authority)
     * ===================================================================== */
    {
        /* 3a. S128-OPEN-1: MsiSummaryInfoPersist clears handle props while fresh/reopened handles read them back */
        if (hMsi) {
            typedef UINT (WINAPI *pMsiOpenDatabaseW)(LPCWSTR, LPCWSTR, DWORD *);
            typedef UINT (WINAPI *pMsiDatabaseCommit)(DWORD);
            typedef UINT (WINAPI *pMsiGetSummaryInformationW)(DWORD, LPCWSTR, UINT, DWORD *);
            typedef UINT (WINAPI *pMsiSummaryInfoGetPropertyCount)(DWORD, UINT *);
            typedef UINT (WINAPI *pMsiSummaryInfoGetPropertyW)(DWORD, UINT, UINT *, INT *, FILETIME *, LPWSTR, DWORD *);
            typedef UINT (WINAPI *pMsiSummaryInfoSetPropertyW)(DWORD, UINT, UINT, INT, FILETIME *, LPCWSTR);
            typedef UINT (WINAPI *pMsiSummaryInfoPersist)(DWORD);
            pMsiOpenDatabaseW fnOpenDb = (pMsiOpenDatabaseW)(void *)GetProcAddress(hMsi, "MsiOpenDatabaseW");
            pMsiDatabaseCommit fnCommit = (pMsiDatabaseCommit)(void *)GetProcAddress(hMsi, "MsiDatabaseCommit");
            pMsiCloseHandle fnClose = fnMsiClose;
            pMsiGetSummaryInformationW fnGetSi = (pMsiGetSummaryInformationW)(void *)GetProcAddress(hMsi, "MsiGetSummaryInformationW");
            pMsiSummaryInfoGetPropertyCount fnSiCnt = (pMsiSummaryInfoGetPropertyCount)(void *)GetProcAddress(hMsi, "MsiSummaryInfoGetPropertyCount");
            pMsiSummaryInfoGetPropertyW fnSiGet = (pMsiSummaryInfoGetPropertyW)(void *)GetProcAddress(hMsi, "MsiSummaryInfoGetPropertyW");
            pMsiSummaryInfoSetPropertyW fnSiSet = (pMsiSummaryInfoSetPropertyW)(void *)GetProcAddress(hMsi, "MsiSummaryInfoSetPropertyW");
            pMsiSummaryInfoPersist fnSiPersist = (pMsiSummaryInfoPersist)(void *)GetProcAddress(hMsi, "MsiSummaryInfoPersist");
            CHECK(fnOpenDb && fnCommit && fnClose && fnGetSi && fnSiCnt && fnSiGet && fnSiSet && fnSiPersist,
                  "GetProcAddress msi summary info");
            if (fnOpenDb && fnCommit && fnClose && fnGetSi && fnSiCnt && fnSiGet && fnSiSet && fnSiPersist) {
                WCHAR msi_path[MAX_PATH];
                wsprintfW(msi_path, L"%ss128_si_%lu.msi", tmp_dir, (unsigned long)pid);
                DeleteFileW(msi_path);
                DWORD hdb = 0, hsi = 0, hsi2 = 0, hdb2 = 0, hsi3 = 0;
                /* MSIDBOPEN_CREATE = (LPCWSTR)3, MSIDBOPEN_READONLY = (LPCWSTR)0 */
                CHECK(fnOpenDb(msi_path, (LPCWSTR)(ULONG_PTR)3, &hdb) == ERROR_SUCCESS && hdb, "MsiOpenDatabaseW CREATE");
                if (hdb) {
                    CHECK(fnGetSi(hdb, NULL, 4, &hsi) == ERROR_SUCCESS && hsi, "MsiGetSummaryInformationW");
                    if (hsi) {
                        CHECK(fnSiSet(hsi, 2 /* PID_TITLE */, 30 /* VT_LPSTR */, 0, NULL, L"S128Title") == ERROR_SUCCESS,
                              "SetProperty TITLE");
                        CHECK(fnSiSet(hsi, 14 /* PID_PAGECOUNT */, 3 /* VT_I4 */, 42, NULL, NULL) == ERROR_SUCCESS,
                              "SetProperty PAGECOUNT");
                        UINT cnt = 99, vt = 99;
                        INT iv = -1;
                        WCHAR buf[64];
                        DWORD cch = 64;
                        CHECK(fnSiCnt(hsi, &cnt) == ERROR_SUCCESS && cnt == 2, "before persist cnt=%u", cnt);
                        CHECK(fnSiGet(hsi, 2, &vt, NULL, NULL, buf, &cch) == ERROR_SUCCESS &&
                              vt == 30 && wcscmp(buf, L"S128Title") == 0, "before persist TITLE");
                        CHECK(fnSiPersist(hsi) == ERROR_SUCCESS, "MsiSummaryInfoPersist");

                        /* S128-OPEN-1: Win11 26100 clears handle props immediately after persist */
                        cnt = 99;
                        CHECK(fnSiCnt(hsi, &cnt) == ERROR_SUCCESS && cnt == 0,
                              "S128-OPEN-1: after persist cnt must be 0 (got %u)", cnt);
                        vt = 99; cch = 64; buf[0] = L'X'; buf[1] = 0;
                        CHECK(fnSiGet(hsi, 2, &vt, NULL, NULL, buf, &cch) == ERROR_SUCCESS && vt == 0,
                              "S128-OPEN-1: after persist TITLE vt must be VT_EMPTY (got %u)", vt);
                        vt = 99; iv = -1;
                        CHECK(fnSiGet(hsi, 14, &vt, &iv, NULL, NULL, NULL) == ERROR_SUCCESS && vt == 0 && iv == -1,
                              "S128-OPEN-1: after persist PAGECOUNT vt=%u iv=%d", vt, iv);

                        /* Fresh handle on same DB before commit reads back persisted props */
                        CHECK(fnGetSi(hdb, NULL, 0, &hsi2) == ERROR_SUCCESS && hsi2, "fresh hsi2");
                        if (hsi2) {
                            cnt = 99; vt = 99; cch = 64; buf[0] = 0; iv = -1;
                            CHECK(fnSiCnt(hsi2, &cnt) == ERROR_SUCCESS && cnt == 2, "fresh hsi2 cnt=%u", cnt);
                            CHECK(fnSiGet(hsi2, 2, &vt, NULL, NULL, buf, &cch) == ERROR_SUCCESS &&
                                  vt == 30 && wcscmp(buf, L"S128Title") == 0, "fresh hsi2 TITLE");
                            CHECK(fnSiGet(hsi2, 14, &vt, &iv, NULL, NULL, NULL) == ERROR_SUCCESS &&
                                  vt == 3 && iv == 42, "fresh hsi2 PAGECOUNT=%d", iv);
                            fnClose(hsi2);
                        }
                        fnClose(hsi);
                    }
                    CHECK(fnCommit(hdb) == ERROR_SUCCESS, "MsiDatabaseCommit");
                    fnClose(hdb);
                }
                /* Reopened DB after commit reads back persisted props */
                CHECK(fnOpenDb(msi_path, (LPCWSTR)(ULONG_PTR)0, &hdb2) == ERROR_SUCCESS && hdb2, "reopen DB");
                if (hdb2) {
                    CHECK(fnGetSi(hdb2, NULL, 0, &hsi3) == ERROR_SUCCESS && hsi3, "reopen hsi3");
                    if (hsi3) {
                        UINT cnt = 99, vt = 99;
                        INT iv = -1;
                        WCHAR buf[64] = {0};
                        DWORD cch = 64;
                        CHECK(fnSiCnt(hsi3, &cnt) == ERROR_SUCCESS && cnt == 2, "reopen hsi3 cnt=%u", cnt);
                        CHECK(fnSiGet(hsi3, 2, &vt, NULL, NULL, buf, &cch) == ERROR_SUCCESS &&
                              vt == 30 && wcscmp(buf, L"S128Title") == 0, "reopen hsi3 TITLE");
                        CHECK(fnSiGet(hsi3, 14, &vt, &iv, NULL, NULL, NULL) == ERROR_SUCCESS &&
                              vt == 3 && iv == 42, "reopen hsi3 PAGECOUNT=%d", iv);
                        fnClose(hsi3);
                    }
                    fnClose(hdb2);
                }
                /* Also verify path-opened persist clears handle and seals it against further SetProperty/Persist (Win11 26100 p8r9) */
                DWORD hsi_p = 0;
                CHECK(fnGetSi(0, msi_path, 1, &hsi_p) == ERROR_SUCCESS && hsi_p, "path-open hsi_p updates=1");
                if (hsi_p) {
                    CHECK(fnSiSet(hsi_p, 2, 30, 0, NULL, L"PathTitle") == ERROR_SUCCESS, "path SetProperty 1");
                    CHECK(fnSiPersist(hsi_p) == ERROR_SUCCESS, "path Persist 1");
                    UINT cnt = 99;
                    CHECK(fnSiCnt(hsi_p, &cnt) == ERROR_SUCCESS && cnt == 0, "path after persist cnt=%u", cnt);
                    CHECK(fnSiSet(hsi_p, 2, 30, 0, NULL, L"PathTitle2") == ERROR_FUNCTION_FAILED, "path SetProperty 2 sealed after persist");
                    CHECK(fnSiSet(hsi_p, 14, 3, 7, NULL, NULL) == ERROR_FUNCTION_FAILED, "path SetProperty I4 sealed after persist");
                    CHECK(fnSiPersist(hsi_p) == ERROR_FUNCTION_FAILED, "path Persist 2 sealed after persist");
                    fnClose(hsi_p);
                }
                DeleteFileW(msi_path);
            }
            FreeLibrary(hMsi);
        }

        /* 3b. S128-OPEN-2: ConvertStringSidToSidW/A rejects 48-bit authority overflow (>= 2^48) */
        HMODULE hAdv = LoadLibraryA("advapi32.dll");
        CHECK(hAdv != NULL, "LoadLibrary advapi32.dll");
        if (hAdv) {
            typedef BOOL (WINAPI *pConvW)(LPCWSTR, PSID *);
            typedef BOOL (WINAPI *pConvA)(LPCSTR, PSID *);
            typedef BOOL (WINAPI *pSidToStrW)(PSID, LPWSTR *);
            pConvW fnConvW = (pConvW)(void *)GetProcAddress(hAdv, "ConvertStringSidToSidW");
            pConvA fnConvA = (pConvA)(void *)GetProcAddress(hAdv, "ConvertStringSidToSidA");
            pSidToStrW fnSidToStrW = (pSidToStrW)(void *)GetProcAddress(hAdv, "ConvertSidToStringSidW");
            CHECK(fnConvW && fnConvA && fnSidToStrW, "GetProcAddress ConvertStringSid*");
            if (fnConvW && fnConvA && fnSidToStrW) {
                PSID ps = NULL;
                /* Max valid 48-bit authority: 2^48 - 1 = 281474976710655 = 0xFFFFFFFFFFFF */
                CHECK(fnConvW(L"S-1-281474976710655-1", &ps) == TRUE && ps != NULL,
                      "S128-OPEN-2: max 48-bit authority accepted");
                if (ps) {
                    LPWSTR s = NULL;
                    CHECK(fnSidToStrW(ps, &s) == TRUE && s && wcscmp(s, L"S-1-0xFFFFFFFFFFFF-1") == 0,
                          "S128-OPEN-2: max 48-bit roundtrip");
                    if (s) LocalFree(s);
                    LocalFree(ps);
                    ps = NULL;
                }
                /* 2^48 = 281474976710656 must fail with ERROR_INVALID_SID (1337), NOT saturate */
                SetLastError(0);
                CHECK(fnConvW(L"S-1-281474976710656-0", &ps) == FALSE &&
                      GetLastError() == ERROR_INVALID_SID,
                      "S128-OPEN-2: 2^48 decimal W must fail ERROR_INVALID_SID");
                if (ps) { LocalFree(ps); ps = NULL; }

                SetLastError(0);
                CHECK(fnConvA("S-1-281474976710656-1", &ps) == FALSE &&
                      GetLastError() == ERROR_INVALID_SID,
                      "S128-OPEN-2: 2^48 decimal A must fail ERROR_INVALID_SID");
                if (ps) { LocalFree(ps); ps = NULL; }

                SetLastError(0);
                CHECK(fnConvW(L"S-1-0x1000000000000-1", &ps) == FALSE &&
                      GetLastError() == ERROR_INVALID_SID,
                      "S128-OPEN-2: 0x1000000000000 hex W must fail ERROR_INVALID_SID");
                if (ps) { LocalFree(ps); ps = NULL; }
            }
        }
    }

    DeleteFileW(ico_ok);
    DeleteFileW(ico_big);
    fnCloseMod(mod);

    if (g_fail == 0) {
        printf("TEST_SIB_STR_UTIL_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_SIB_STR_UTIL_1440 FAILED (%d/%d failed)\n", g_fail, g_pass + g_fail);
    return 1;
}
