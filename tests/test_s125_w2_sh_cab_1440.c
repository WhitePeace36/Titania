/* Sweep 125 Wave 2 regression test (Win11 26100 parity):
 *   S125-OPEN-8  (RP-14): cabinet!FCIAddFile typeCompress matrix (LZX=3 -> erfOper 8 FCIERR_MCI_FAIL)
 *   S125-OPEN-19 (WO-51): user32!wsprintfW/A & wvsprintfW/A no %f formatting + 1024-char (+NUL) limit
 *   S125-OPEN-20 (WO-52): cabinet!Decompress COMPRESS_RAW NULL output -> ERROR_INVALID_PARAMETER (87)
 *   S125-OPEN-21 (WO-53): cabinet!Set/QueryCompressorInformation ERROR_UNSUPPORTED_TYPE (1630) & 0-byte Compress/Decompress
 */
#include <windows.h>
#include <shlwapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

/* ---- S125-OPEN-8: FCIAddFile typeCompress erfOper matrix ---- */
typedef struct { int erfOper, erfType; BOOL fError; } ERF_;
typedef struct {
    ULONG cb, cbFolderThresh;
    UINT cbReserveCFHeader, cbReserveCFFolder, cbReserveCFData;
    int iCab, iDisk, fFailOnIncompressible;
    USHORT setID;
    char szDisk[256], szCab[256], szCabPath[256];
} CCAB_;

static char g_cab_dir[MAX_PATH];
static int g_cab_tmp;

static void * __cdecl fci_alloc(ULONG cb) { return malloc(cb); }
static void   __cdecl fci_free(void *p) { free(p); }
static INT_PTR __cdecl fci_open(char *fn, int oflag, int pmode, int *err, void *pv)
{
    (void)pmode; (void)pv;
    DWORD acc = ((oflag & 3) == 0) ? GENERIC_READ : ((oflag & 3) == 1) ? GENERIC_WRITE : (GENERIC_READ | GENERIC_WRITE);
    DWORD disp = (oflag & 0x0100) ? ((oflag & 0x0200) ? CREATE_ALWAYS : OPEN_ALWAYS) : OPEN_EXISTING;
    HANDLE h = CreateFileA(fn, acc, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, disp, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { *err = (int)GetLastError(); return -1; }
    return (INT_PTR)h;
}
static UINT __cdecl fci_read(INT_PTR hf, void *m, UINT cb, int *err, void *pv)
{
    (void)pv; DWORD n = 0;
    if (!ReadFile((HANDLE)hf, m, cb, &n, NULL)) { *err = (int)GetLastError(); return (UINT)-1; }
    return (UINT)n;
}
static UINT __cdecl fci_write(INT_PTR hf, void *m, UINT cb, int *err, void *pv)
{
    (void)pv; DWORD n = 0;
    if (!WriteFile((HANDLE)hf, m, cb, &n, NULL)) { *err = (int)GetLastError(); return (UINT)-1; }
    return (UINT)n;
}
static int __cdecl fci_close(INT_PTR hf, int *err, void *pv)
{
    (void)pv;
    if (!CloseHandle((HANDLE)hf)) { *err = (int)GetLastError(); return -1; }
    return 0;
}
static LONG __cdecl fci_seek(INT_PTR hf, LONG dist, int seektype, int *err, void *pv)
{
    (void)pv;
    DWORD r = SetFilePointer((HANDLE)hf, dist, NULL, (DWORD)seektype);
    if (r == INVALID_SET_FILE_POINTER && GetLastError() != NO_ERROR) { *err = (int)GetLastError(); return -1; }
    return (LONG)r;
}
static int __cdecl fci_del(char *fn, int *err, void *pv)
{
    (void)pv;
    if (!DeleteFileA(fn)) { *err = (int)GetLastError(); return -1; }
    return 0;
}
static BOOL __cdecl fci_temp(char *fn, int cb, void *pv)
{
    (void)pv;
    int n = snprintf(fn, (size_t)cb, "%s\\s125_tmp_%d.cab", g_cab_dir, ++g_cab_tmp);
    return n > 0 && n < cb;
}
static int __cdecl fci_placed(CCAB_ *p, char *fn, LONG cb, BOOL cont, void *pv)
{ (void)p; (void)fn; (void)cb; (void)cont; (void)pv; return 0; }
static BOOL __cdecl fci_nextcab(CCAB_ *p, ULONG prev, void *pv)
{ (void)p; (void)prev; (void)pv; return TRUE; }
static LONG __cdecl fci_status(UINT t, ULONG a, ULONG b, void *pv)
{ (void)t; (void)a; (void)b; (void)pv; return 0; }
static INT_PTR __cdecl fci_openinfo(char *fn, USHORT *d, USHORT *t, USHORT *a, int *err, void *pv)
{ *d = 0x5821; *t = 0; *a = 0x20; return fci_open(fn, 0, 0, err, pv); }

static void test_s125_open8_fci(void)
{
    HMODULE m = LoadLibraryA("cabinet.dll");
    CHECK(m != NULL, "LoadLibrary(cabinet.dll)");
    if (!m) return;

    typedef void *(__cdecl *fn_create)(ERF_ *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, CCAB_ *, void *);
    typedef BOOL  (__cdecl *fn_add)(void *, char *, char *, BOOL, void *, void *, void *, USHORT);
    typedef BOOL  (__cdecl *fn_destroy)(void *);
    fn_create  pCreate  = (fn_create)(void *)GetProcAddress(m, "FCICreate");
    fn_add     pAdd     = (fn_add)(void *)GetProcAddress(m, "FCIAddFile");
    fn_destroy pDestroy = (fn_destroy)(void *)GetProcAddress(m, "FCIDestroy");
    CHECK(pCreate && pAdd && pDestroy, "FCI exports");
    if (!(pCreate && pAdd && pDestroy)) { FreeLibrary(m); return; }

    char tbase[MAX_PATH];
    GetTempPathA(sizeof(tbase), tbase);
    snprintf(g_cab_dir, sizeof(g_cab_dir), "%ss125_w2_cab_%lu", tbase, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(g_cab_dir, NULL);

    char src[MAX_PATH];
    snprintf(src, sizeof(src), "%s\\in.txt", g_cab_dir);
    HANDLE hf = CreateFileA(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create in.txt");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(hf, "0123456789abcdef", 16, &nw, NULL);
        CloseHandle(hf);
    }

    static const struct { USHORT tc; BOOL want_ok; int want_oper; } cases[] = {
        { 0x0000, TRUE,  0 }, /* tcompTYPE_NONE */
        { 0x0001, TRUE,  0 }, /* tcompTYPE_MSZIP */
        { 0x0002, FALSE, 5 }, /* tcompTYPE_QUANTUM -> FCIERR_BAD_COMPR_TYPE */
        { 0x0003, FALSE, 8 }, /* tcompTYPE_LZX     -> FCIERR_MCI_FAIL (S125-OPEN-8) */
        { 0x0004, FALSE, 5 }, /* invalid           -> FCIERR_BAD_COMPR_TYPE */
        { 0x000F, FALSE, 2 }, /* tcompBAD          -> FCIERR_READ_SRC */
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        CCAB_ ccab;
        memset(&ccab, 0, sizeof(ccab));
        ccab.cb = 0x7FFFFFFFu;
        ccab.cbFolderThresh = 0x7FFFFFFFu;
        ccab.iCab = 1;
        ccab.iDisk = 1;
        snprintf(ccab.szDisk, sizeof(ccab.szDisk), "DISK1");
        snprintf(ccab.szCab, sizeof(ccab.szCab), "t%u.cab", (unsigned)i);
        snprintf(ccab.szCabPath, sizeof(ccab.szCabPath), "%s\\", g_cab_dir);

        ERF_ erf;
        memset(&erf, 0, sizeof(erf));
        void *hfci = pCreate(&erf, (void *)fci_placed, (void *)fci_alloc, (void *)fci_free,
                             (void *)fci_open, (void *)fci_read, (void *)fci_write,
                             (void *)fci_close, (void *)fci_seek, (void *)fci_del,
                             (void *)fci_temp, &ccab, NULL);
        CHECK(hfci != NULL && !erf.fError, "FCICreate tc=0x%x", cases[i].tc);
        if (hfci) {
            memset(&erf, 0, sizeof(erf));
            BOOL ok = pAdd(hfci, src, (char *)"in.txt", FALSE, (void *)fci_nextcab, (void *)fci_status, (void *)fci_openinfo, cases[i].tc);
            CHECK(ok == cases[i].want_ok && erf.erfOper == cases[i].want_oper,
                  "FCIAddFile(tc=0x%x) got ok=%d oper=%d, want ok=%d oper=%d",
                  cases[i].tc, ok, erf.erfOper, cases[i].want_ok, cases[i].want_oper);
            pDestroy(hfci);
        }
    }

    DeleteFileA(src);
    RemoveDirectoryA(g_cab_dir);
    FreeLibrary(m);
}

/* ---- S125-OPEN-19 [P0]: user32!wsprintfW/A float literal & 1024-char truncation ---- */
static void test_s125_open19_wsprintf(void)
{
    WCHAR wb[128];
    char ab[128];
    int r;

    /* Core WO-51 Win11 26100 float non-support */
    r = wsprintfW(wb, L"[%f]", 1.5);
    CHECK(r == 3 && !wcscmp(wb, L"[f]"), "wsprintfW [%%f] got r=%d \"%ls\"", r, wb);

    r = wsprintfW(wb, L"[%.2f|%10.3lf|%e|%E|%g|%G|%a|%A|%F]", 1.5);
    CHECK(r == 19 && !wcscmp(wb, L"[f|f|e|E|g|G|a|A|F]"), "wsprintfW all floats got r=%d \"%ls\"", r, wb);

    /* Float specifier must NOT consume an argument before subsequent %d */
    r = wsprintfW(wb, L"[%f|%d]", 42);
    CHECK(r == 6 && !wcscmp(wb, L"[f|42]"), "wsprintfW [%%f|%%d] got r=%d \"%ls\"", r, wb);

    /* Escaped %% + narrow %C rewrite + float literal + %d combined */
    r = wsprintfW(wb, L"[%%f|%C|%f|%d]", 'q', 7);
    CHECK(r == 10 && !wcscmp(wb, L"[%f|q|f|7]"), "wsprintfW combo got r=%d \"%ls\"", r, wb);

    /* Dynamic width * before float must not shift subsequent %d */
    r = wsprintfW(wb, L"[%*f|%d]", 5, 99);
    CHECK(r == 6 && !wcscmp(wb, L"[f|99]"), "wsprintfW [%%*f|%%d] got r=%d \"%ls\"", r, wb);

    /* NULL va_list safe when float specifier is stripped (incl. N/I/z/t/T modifiers & mixed '*' + digits) */
    r = wvsprintfW(wb, L"[%f]", NULL);
    CHECK(r == 3 && !wcscmp(wb, L"[f]"), "wvsprintfW(NULL) got r=%d \"%ls\"", r, wb);
    r = wvsprintfW(wb, L"[%Nf|%N%f|%N%%f|%I%f|%z%f|%t%f|%T%f|%*1f|%1*f|%.*1f]", NULL);
    CHECK(r == 27 && !wcscmp(wb, L"[f|%f|%f|If|zf|tf|Tf|f|f|f]"),
          "wvsprintfW(NULL) modifier/width edge cases got r=%d \"%ls\"", r, wb);
    r = wsprintfW(wb, L"[%*q|%*f|%d]", 5, 99);
    CHECK(r == 8 && !wcscmp(wb, L"[q|f|99]"), "wsprintfW [%%*q|%%*f|%%d] got r=%d \"%ls\"", r, wb);

    /* ANSI wsprintfA / wvsprintfA parity */
    r = wsprintfA(ab, "[%f]", 1.5);
    CHECK(r == 3 && !strcmp(ab, "[f]"), "wsprintfA [%%f] got r=%d \"%s\"", r, ab);

    r = wsprintfA(ab, "[%.2f|%e|%E|%g|%G|%a|%A|%F|%d]", 42);
    CHECK(r == 20 && !strcmp(ab, "[f|e|E|g|G|a|A|F|42]"), "wsprintfA all floats got r=%d \"%s\"", r, ab);

    r = wsprintfA(ab, "[%lls|%f|%d]", "hi", 7);
    CHECK(r == 8 && !strcmp(ab, "[hi|f|7]"), "wsprintfA combo got r=%d \"%s\"", r, ab);

    r = wsprintfA(ab, "[%*f|%d]", 5, 99);
    CHECK(r == 6 && !strcmp(ab, "[f|99]"), "wsprintfA [%%*f|%%d] got r=%d \"%s\"", r, ab);

    r = wvsprintfA(ab, "[%f]", NULL);
    CHECK(r == 3 && !strcmp(ab, "[f]"), "wvsprintfA(NULL) got r=%d \"%s\"", r, ab);
    r = wvsprintfA(ab, "[%Nf|%N%f|%N%%f|%I%f|%z%f|%t%f|%T%f|%*1f|%1*f|%.*1f]", NULL);
    CHECK(r == 27 && !strcmp(ab, "[f|%f|%f|If|zf|tf|Tf|f|f|f]"),
          "wvsprintfA(NULL) modifier/width edge cases got r=%d \"%s\"", r, ab);
    r = wsprintfA(ab, "[%*q|%*f|%d]", 5, 99);
    CHECK(r == 8 && !strcmp(ab, "[q|f|99]"), "wsprintfA [%%*q|%%*f|%%d] got r=%d \"%s\"", r, ab);

    /* Preserved string/integer formatting from WO-51 */
    r = wsprintfW(wb, L"%hs|%ls|%S|%I64d", "ab", L"cd", "ef", (long long)-42);
    CHECK(r == 12 && !wcscmp(wb, L"ab|cd|ef|-42"), "wsprintfW str got r=%d \"%ls\"", r, wb);

    /* 1024-char (+ NUL at index 1024) truncation limit for both W and A */
    WCHAR wbig[1200], wout[1100];
    for (int i = 0; i < 1199; i++) wbig[i] = L'A';
    wbig[1199] = 0;
    for (int i = 0; i < 1100; i++) wout[i] = 0xBEEF;
    r = wsprintfW(wout, L"%s", wbig);
    CHECK(r == 1024 && wcslen(wout) == 1024 && wout[1023] == L'A' && wout[1024] == 0 && wout[1025] == 0xBEEF,
          "wsprintfW 1024 truncation got r=%d len=%zu tail=%04x", r, wcslen(wout), (unsigned)wout[1025]);

    /* Exact 1024 chars (no truncation) */
    wbig[1024] = 0;
    for (int i = 0; i < 1100; i++) wout[i] = 0xBEEF;
    r = wsprintfW(wout, L"%s", wbig);
    CHECK(r == 1024 && wcslen(wout) == 1024 && wout[1024] == 0 && wout[1025] == 0xBEEF,
          "wsprintfW exact 1024 got r=%d len=%zu", r, wcslen(wout));

    char abig[1200], aout[1100];
    memset(abig, 'B', 1199); abig[1199] = 0;
    memset(aout, 0x5A, sizeof(aout));
    r = wsprintfA(aout, "%s", abig);
    CHECK(r == 1024 && strlen(aout) == 1024 && aout[1023] == 'B' && aout[1024] == 0 && aout[1025] == 0x5A,
          "wsprintfA 1024 truncation got r=%d len=%zu tail=%02x", r, strlen(aout), (unsigned char)aout[1025]);

    abig[1024] = 0;
    memset(aout, 0x5A, sizeof(aout));
    r = wsprintfA(aout, "%s", abig);
    CHECK(r == 1024 && strlen(aout) == 1024 && aout[1024] == 0 && aout[1025] == 0x5A,
          "wsprintfA exact 1024 got r=%d len=%zu", r, strlen(aout));

    /* wnsprintf edge cases from WO-51 */
    CHECK(wnsprintfW(wb, 0, L"hi") == -1, "wnsprintfW cap=0");
    CHECK(wnsprintfW(wb, -1, L"hi") == -1, "wnsprintfW cap=-1");
    CHECK(wnsprintfW(wb, 4, L"hello") == -1 && !wcscmp(wb, L"hel"), "wnsprintfW cap=4");
    r = wnsprintfA(ab, 32, "%lls|%ls", "ab", L"cd");
    CHECK(r == 5 && !strcmp(ab, "ab|cd"), "wnsprintfA got r=%d \"%s\"", r, ab);
}

/* ---- S125-OPEN-20 & S125-OPEN-21: CompressAPI COMPRESS_RAW, info classes & 0-byte ---- */
typedef BOOL (WINAPI *pfn_CreateC)(DWORD, void *, void **);
typedef BOOL (WINAPI *pfn_SetC)(void *, int, const void *, SIZE_T);
typedef BOOL (WINAPI *pfn_QueryC)(void *, int, void *, SIZE_T);
typedef BOOL (WINAPI *pfn_Compress)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
typedef BOOL (WINAPI *pfn_CloseC)(void *);
typedef BOOL (WINAPI *pfn_CreateD)(DWORD, void *, void **);
typedef BOOL (WINAPI *pfn_SetD)(void *, int, const void *, SIZE_T);
typedef BOOL (WINAPI *pfn_QueryD)(void *, int, void *, SIZE_T);
typedef BOOL (WINAPI *pfn_Decompress)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
typedef BOOL (WINAPI *pfn_CloseD)(void *);

static void test_s125_open20_21_compressapi(void)
{
    HMODULE cab = LoadLibraryA("cabinet.dll");
    CHECK(cab != NULL, "LoadLibrary(cabinet.dll)");
    if (!cab) return;

    pfn_CreateC    pCreateC    = (pfn_CreateC)(void *)GetProcAddress(cab, "CreateCompressor");
    pfn_SetC       pSetC       = (pfn_SetC)(void *)GetProcAddress(cab, "SetCompressorInformation");
    pfn_QueryC     pQueryC     = (pfn_QueryC)(void *)GetProcAddress(cab, "QueryCompressorInformation");
    pfn_Compress   pCompress   = (pfn_Compress)(void *)GetProcAddress(cab, "Compress");
    pfn_CloseC     pCloseC     = (pfn_CloseC)(void *)GetProcAddress(cab, "CloseCompressor");
    pfn_CreateD    pCreateD    = (pfn_CreateD)(void *)GetProcAddress(cab, "CreateDecompressor");
    pfn_SetD       pSetD       = (pfn_SetD)(void *)GetProcAddress(cab, "SetDecompressorInformation");
    pfn_QueryD     pQueryD     = (pfn_QueryD)(void *)GetProcAddress(cab, "QueryDecompressorInformation");
    pfn_Decompress pDecompress = (pfn_Decompress)(void *)GetProcAddress(cab, "Decompress");
    pfn_CloseD     pCloseD     = (pfn_CloseD)(void *)GetProcAddress(cab, "CloseDecompressor");
    CHECK(pCreateC && pSetC && pQueryC && pCompress && pCloseC &&
          pCreateD && pSetD && pQueryD && pDecompress && pCloseD, "CompressAPI exports");
    if (!(pCreateC && pSetC && pQueryC && pCompress && pCloseC &&
          pCreateD && pSetD && pQueryD && pDecompress && pCloseD)) { FreeLibrary(cab); return; }

    const DWORD RAW = (1u << 29);
    const char *pat = "The quick brown fox jumps over the lazy dog. ";
    BYTE src[256];
    for (size_t i = 0; i < sizeof(src); i++) src[i] = (BYTE)pat[i % strlen(pat)];

    /* S125-OPEN-20: buffer mode Decompress(NULL, 0) -> 122 + size; COMPRESS_RAW -> 87 (size untouched) */
    for (DWORD alg = 2; alg <= 5; alg++) {
        for (int is_raw = 0; is_raw < 2; is_raw++) {
            DWORD full = is_raw ? (alg | RAW) : alg;
            void *ch = NULL, *dh = NULL;
            CHECK(pCreateC(full, NULL, &ch) && ch, "CreateCompressor 0x%lx", full);
            CHECK(pCreateD(full, NULL, &dh) && dh, "CreateDecompressor 0x%lx", full);
            if (ch && dh) {
                BYTE cbuf[1024], ubuf[512];
                SIZE_T cneed = 0, clen = 0, uneed = 0x55AA, ulen = 0;
                SetLastError(0);
                BOOL okq = pCompress(ch, src, sizeof(src), NULL, 0, &cneed);
                CHECK(!okq && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cneed > 0 && cneed <= sizeof(cbuf),
                      "Compress size query alg=0x%lx ok=%d gle=%lu cneed=%zu", full, okq, GetLastError(), (size_t)cneed);
                CHECK(pCompress(ch, src, sizeof(src), cbuf, sizeof(cbuf), &clen) && clen <= cneed,
                      "Compress alg=0x%lx clen=%zu", full, (size_t)clen);

                SetLastError(0);
                BOOL okdq = pDecompress(dh, cbuf, clen, NULL, 0, &uneed);
                DWORD gle = GetLastError();
                if (is_raw) {
                    CHECK(!okdq && gle == ERROR_INVALID_PARAMETER && uneed == 0x55AA,
                          "RAW Decompress(NULL,0) alg=0x%lx ok=%d gle=%lu uneed=%zu", full, okdq, gle, (size_t)uneed);
                    if (alg != 5) {
                        /* Non-NULL tiny buffer still counts and reports ERROR_INSUFFICIENT_BUFFER */
                        BYTE tiny[1];
                        SIZE_T tneed = 0;
                        SetLastError(0);
                        CHECK(!pDecompress(dh, cbuf, clen, tiny, 1, &tneed) &&
                              GetLastError() == ERROR_INSUFFICIENT_BUFFER && tneed == sizeof(src),
                              "RAW Decompress(tiny,1) alg=0x%lx gle=%lu tneed=%zu", full, GetLastError(), (size_t)tneed);
                    }
                } else {
                    CHECK(!okdq && gle == ERROR_INSUFFICIENT_BUFFER && uneed == sizeof(src),
                          "BufMode Decompress(NULL,0) alg=0x%lx ok=%d gle=%lu uneed=%zu", full, okdq, gle, (size_t)uneed);
                }

                memset(ubuf, 0, sizeof(ubuf));
                SIZE_T dst_cap = (is_raw && alg == 5) ? sizeof(src) : sizeof(ubuf);
                CHECK(pDecompress(dh, cbuf, clen, ubuf, dst_cap, &ulen) && ulen == sizeof(src) && !memcmp(ubuf, src, sizeof(src)),
                      "Decompress roundtrip alg=0x%lx ulen=%zu", full, (size_t)ulen);

                /* S125-OPEN-21: 0-byte Compress -> FALSE / ERROR_INVALID_PARAMETER (87) / *CompressedDataSize = 0 */
                SIZE_T zlen = 0x1234;
                SetLastError(0);
                BOOL okz = pCompress(ch, "", 0, cbuf, sizeof(cbuf), &zlen);
                CHECK(!okz && GetLastError() == ERROR_INVALID_PARAMETER && zlen == 0,
                      "Compress(0) alg=0x%lx ok=%d gle=%lu zlen=%zu", full, okz, GetLastError(), (size_t)zlen);
            }
            if (ch) pCloseC(ch);
            if (dh) pCloseD(dh);
        }
    }

    /* S125-OPEN-21: Info-class support (ERROR_UNSUPPORTED_TYPE = 1630) & 0-byte Decompress (122) */
    void *hm = NULL, *hl = NULL, *hx = NULL, *hh = NULL, *dm = NULL;
    CHECK(pCreateC(2, NULL, &hm) && hm, "CreateC MSZIP");
    CHECK(pCreateC(5, NULL, &hl) && hl, "CreateC LZMS");
    CHECK(pCreateC(3, NULL, &hx) && hx, "CreateC XPRESS");
    CHECK(pCreateC(4, NULL, &hh) && hh, "CreateC XPRESS_HUFF");
    CHECK(pCreateD(2, NULL, &dm) && dm, "CreateD MSZIP");
    if (hm && hl && hx && hh && dm) {
        DWORD v;
        /* MSZIP: LEVEL (2) rejected with 1630 even with out-of-range value 32768; unknown class 3 & 0 -> 1630 */
        v = 32768; SetLastError(0);
        CHECK(!pSetC(hm, 2, &v, 4) && GetLastError() == 1630, "MSZIP SetC(LEVEL,32768) gle=%lu", GetLastError());
        v = 0; SetLastError(0);
        CHECK(!pSetC(hm, 3, &v, 4) && GetLastError() == 1630, "MSZIP SetC(3,0) gle=%lu", GetLastError());
        v = 0; SetLastError(0);
        CHECK(!pSetC(hm, 0, &v, 4) && GetLastError() == 1630, "MSZIP SetC(0,0) gle=%lu", GetLastError());
        v = 0x77; SetLastError(0);
        CHECK(!pQueryC(hm, 2, &v, 4) && GetLastError() == 1630 && v == 0x77, "MSZIP QueryC(LEVEL) gle=%lu v=%lu", GetLastError(), v);
        v = 0x77; SetLastError(0);
        CHECK(!pQueryC(hm, 3, &v, 4) && GetLastError() == 1630 && v == 0x77, "MSZIP QueryC(3) gle=%lu v=%lu", GetLastError(), v);

        /* LZMS: LEVEL (2) rejected with 1630; unknown class 3 -> 1630 */
        v = 0x88; SetLastError(0);
        CHECK(!pQueryC(hl, 2, &v, 4) && GetLastError() == 1630 && v == 0x88, "LZMS QueryC(LEVEL) gle=%lu v=%lu", GetLastError(), v);
        v = 0; SetLastError(0);
        CHECK(!pSetC(hl, 2, &v, 4) && GetLastError() == 1630, "LZMS SetC(LEVEL,0) gle=%lu", GetLastError());
        v = 0; SetLastError(0);
        CHECK(!pSetC(hl, 3, &v, 4) && GetLastError() == 1630, "LZMS SetC(3,0) gle=%lu", GetLastError());

        /* XPRESS & XPRESS_HUFF: LEVEL (2) works (0/1 ok, 2 -> 87); unknown class 3 -> 1630 */
        void *lvl_handles[2] = { hx, hh };
        for (int i = 0; i < 2; i++) {
            v = 99;
            CHECK(pQueryC(lvl_handles[i], 2, &v, 4) && v == 0, "XPRESS[%d] QueryC(LEVEL) v=%lu", i, v);
            v = 1;
            CHECK(pSetC(lvl_handles[i], 2, &v, 4), "XPRESS[%d] SetC(LEVEL,1)", i);
            v = 99;
            CHECK(pQueryC(lvl_handles[i], 2, &v, 4) && v == 1, "XPRESS[%d] QueryC(LEVEL) after set v=%lu", i, v);
            v = 2; SetLastError(0);
            CHECK(!pSetC(lvl_handles[i], 2, &v, 4) && GetLastError() == ERROR_INVALID_PARAMETER, "XPRESS[%d] SetC(LEVEL,2) gle=%lu", i, GetLastError());
            v = 0; SetLastError(0);
            CHECK(!pSetC(lvl_handles[i], 3, &v, 4) && GetLastError() == 1630, "XPRESS[%d] SetC(3,0) gle=%lu", i, GetLastError());
        }

        /* Decompressor unknown class 3 -> 1630 (while LEVEL stays ERROR_NOT_SUPPORTED=50) */
        v = 0; SetLastError(0);
        CHECK(!pSetD(dm, 3, &v, 4) && GetLastError() == 1630, "SetD(3) gle=%lu", GetLastError());
        v = 0; SetLastError(0);
        CHECK(!pQueryD(dm, 3, &v, 4) && GetLastError() == 1630, "QueryD(3) gle=%lu", GetLastError());
        v = 0; SetLastError(0);
        CHECK(!pQueryD(dm, 2, &v, 4) && GetLastError() == ERROR_NOT_SUPPORTED, "QueryD(LEVEL) gle=%lu", GetLastError());

        /* 0-byte Decompress -> ERROR_INSUFFICIENT_BUFFER (122); 4-byte garbage -> ERROR_BAD_COMPRESSION_BUFFER (605) */
        BYTE ubuf[256];
        SIZE_T ulen = 0;
        SetLastError(0);
        CHECK(!pDecompress(dm, "", 0, ubuf, sizeof(ubuf), &ulen) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "Decompress(0) gle=%lu", GetLastError());
        SetLastError(0);
        CHECK(!pDecompress(dm, "XXXX", 4, ubuf, sizeof(ubuf), &ulen) && GetLastError() == ERROR_BAD_COMPRESSION_BUFFER,
              "Decompress(XXXX) gle=%lu", GetLastError());
    }
    if (hm) pCloseC(hm);
    if (hl) pCloseC(hl);
    if (hx) pCloseC(hx);
    if (hh) pCloseC(hh);
    if (dm) pCloseD(dm);
    FreeLibrary(cab);
}

static void test_h20_s3_18_stream_rw(void)
{
    typedef IStream *(WINAPI *SHCreateMemStream_t)(const BYTE *, UINT);
    HMODULE sh = LoadLibraryA("shlwapi.dll");
    SHCreateMemStream_t pCreate = sh ? (SHCreateMemStream_t)(void *)GetProcAddress(sh, "SHCreateMemStream") : NULL;
    CHECK(pCreate != NULL, "SHCreateMemStream export");
    if (!pCreate) { if (sh) FreeLibrary(sh); return; }

    static const ULONG sizes[] = { 512, 1024, 1025, 8192 };
    BYTE *src = (BYTE *)malloc(8192);
    BYTE *dst = (BYTE *)malloc(8192);
    CHECK(src && dst, "malloc");
    if (src && dst) {
        for (ULONG i = 0; i < 8192; i++) src[i] = (BYTE)((i * 37u + 13u) & 0xFFu);
        for (size_t k = 0; k < sizeof(sizes) / sizeof(sizes[0]); k++) {
            ULONG sz = sizes[k];
            IStream *st = pCreate(NULL, 0);
            CHECK(st != NULL, "SHCreateMemStream sz=%lu", (unsigned long)sz);
            if (!st) continue;
            ULONG put = 0, got = 0;
            LARGE_INTEGER zero = { { 0, 0 } };
            memset(dst, 0xCC, sz);
            CHECK(st->lpVtbl->Write(st, src, sz, &put) == S_OK && put == sz,
                  "Stream::Write sz=%lu put=%lu", (unsigned long)sz, (unsigned long)put);
            CHECK(st->lpVtbl->Seek(st, zero, STREAM_SEEK_SET, NULL) == S_OK, "Stream::Seek sz=%lu", (unsigned long)sz);
            CHECK(st->lpVtbl->Read(st, dst, sz, &got) == S_OK && got == sz && memcmp(src, dst, sz) == 0,
                  "Stream::Read sz=%lu got=%lu", (unsigned long)sz, (unsigned long)got);
            st->lpVtbl->Release(st);
        }
    }
    free(src);
    free(dst);
    FreeLibrary(sh);
}

int main(void)
{
    test_s125_open8_fci();
    test_s125_open19_wsprintf();
    test_s125_open20_21_compressapi();
    test_h20_s3_18_stream_rw();
    printf(g_fails ? "%d FAILED\n" : "TEST_S125_W2_SH_CAB_1440 OK\n", g_fails);
    return g_fails != 0;
}
