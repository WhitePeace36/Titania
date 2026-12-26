/*
 * Regression test for Push-136 Setup/Crypto/Net artificial-cap removals (H18E-12)
 * and SIB-STK64K 64 KiB thread-stack safety across setupapi_inf, advpack,
 * winrt_net, crypt_msg, iphlpapi, dnsapi, and ntdll_ldr.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <setupapi.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. setupapi_inf: H18E-12 caps (MAX_INF_SIZE, MAX_SETUP_STR, ST_MAX_EXTRA, SourceList) ---- */

static void test_setupapi_caps(void)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    CHECK(sa != NULL, "LoadLibrary setupapi.dll");
    if (!sa) return;

    typedef HINF (WINAPI *open_inf_t)(const WCHAR *, const WCHAR *, DWORD, UINT *);
    typedef BOOL (WINAPI *find_first_t)(HINF, const WCHAR *, const WCHAR *, INFCONTEXT *);
    typedef BOOL (WINAPI *get_field_t)(INFCONTEXT *, DWORD, WCHAR *, DWORD, DWORD *);
    typedef void (WINAPI *close_inf_t)(HINF);
    typedef BOOL (WINAPI *set_src_t)(DWORD, const WCHAR **, UINT);
    typedef BOOL (WINAPI *cancel_src_t)(void);
    open_inf_t pOpenInf = (open_inf_t)GetProcAddress(sa, "SetupOpenInfFileW");
    find_first_t pFindFirst = (find_first_t)GetProcAddress(sa, "SetupFindFirstLineW");
    get_field_t pGetField = (get_field_t)GetProcAddress(sa, "SetupGetStringFieldW");
    close_inf_t pCloseInf = (close_inf_t)GetProcAddress(sa, "SetupCloseInfFile");
    set_src_t pSetSrc = (set_src_t)GetProcAddress(sa, "SetupSetSourceListW");
    cancel_src_t pCancelSrc = (cancel_src_t)GetProcAddress(sa, "SetupCancelTemporarySourceList");
    CHECK(pOpenInf && pFindFirst && pGetField && pCloseInf && pSetSrc && pCancelSrc, "setupapi core exports");

    /* 1a. INF file > 64 MiB (MAX_INF_SIZE removed) */
    WCHAR tdir[MAX_PATH] = { 0 }, inf_path[MAX_PATH] = { 0 };
    CHECK(GetTempPathW(MAX_PATH, tdir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tdir, L"p36", 0, inf_path) != 0, "GetTempFileNameW");
    {
        HANDLE hf = CreateFileW(inf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW big INF");
        if (hf != INVALID_HANDLE_VALUE) {
            const char hdr[] = "[Version]\r\nSignature=\"$Chicago$\"\r\n[BigSec]\r\nKey1=ValAbove64M\r\n;";
            DWORD wr = 0;
            CHECK(WriteFile(hf, hdr, (DWORD)(sizeof(hdr) - 1), &wr, NULL) && wr == sizeof(hdr) - 1, "write INF hdr");
            /* Pad to 64 MiB + 4 KiB using 64 KiB comment chunks */
            char *pad = (char *)malloc(65536);
            CHECK(pad != NULL, "malloc 64 KiB pad");
            if (pad) {
                memset(pad, ' ', 65534);
                pad[65534] = '\r';
                pad[65535] = '\n';
                /* Start each chunk with ';' so parser skips immediately to EOL */
                pad[0] = ';';
                DWORD rem = (64u << 20) + 4096u;
                while (rem > 0) {
                    DWORD chunk = rem > 65536u ? 65536u : rem;
                    if (chunk < 65536u) {
                        pad[chunk - 2] = '\r';
                        pad[chunk - 1] = '\n';
                    }
                    CHECK(WriteFile(hf, pad, chunk, &wr, NULL) && wr == chunk, "write INF pad");
                    if (wr != chunk) break;
                    rem -= chunk;
                }
                free(pad);
            }
            CloseHandle(hf);

            UINT err_line = 0;
            SetLastError(0);
            HINF hinf = pOpenInf ? pOpenInf(inf_path, NULL, INF_STYLE_WIN4, &err_line) : INVALID_HANDLE_VALUE;
            CHECK(hinf != INVALID_HANDLE_VALUE, "SetupOpenInfFileW >64 MiB INF ok (err=%lu line=%u)",
                  (unsigned long)GetLastError(), err_line);
            if (hinf != INVALID_HANDLE_VALUE) {
                INFCONTEXT ctx;
                WCHAR val[64] = { 0 };
                CHECK(pFindFirst(hinf, L"BigSec", L"Key1", &ctx), "SetupFindFirstLineW in >64 MiB INF");
                CHECK(pGetField(&ctx, 1, val, 64, NULL) && wcscmp(val, L"ValAbove64M") == 0,
                      "SetupGetStringFieldW >64 MiB INF val");
                pCloseInf(hinf);
            }
            DeleteFileW(inf_path);
        }
    }

    /* 1b. MAX_SETUP_STR (> 32768) in DuplicateString, MultiByteToUnicode, UnicodeToMultiByte,
     * CaptureStringArg, CaptureAndConvertAnsiArg, MyGetFileTitle, StringTableAdd/LookUp */
    typedef WCHAR *(WINAPI *dup_t)(const WCHAR *);
    typedef void (WINAPI *myfree_t)(const void *);
    typedef char *(WINAPI *u2m_t)(const WCHAR *, UINT);
    typedef WCHAR *(WINAPI *m2u_t)(const char *, UINT);
    typedef DWORD (WINAPI *capw_t)(const WCHAR *, WCHAR **);
    typedef DWORD (WINAPI *capa_t)(const char *, WCHAR **);
    typedef const WCHAR *(WINAPI *ftitle_t)(const WCHAR *);
    typedef void *(WINAPI *sti_ex_t)(DWORD, DWORD);
    typedef void (WINAPI *std_t)(void *);
    typedef DWORD (WINAPI *sta_ex_t)(void *, const WCHAR *, DWORD, const void *, DWORD);
    typedef DWORD (WINAPI *stl_ex_t)(void *, const WCHAR *, DWORD, void *, DWORD);

    dup_t pDup = (dup_t)GetProcAddress(sa, "DuplicateString");
    myfree_t pFree = (myfree_t)GetProcAddress(sa, "MyFree");
    u2m_t pU2m = (u2m_t)GetProcAddress(sa, "UnicodeToMultiByte");
    m2u_t pM2u = (m2u_t)GetProcAddress(sa, "MultiByteToUnicode");
    capw_t pCapW = (capw_t)GetProcAddress(sa, "CaptureStringArg");
    capa_t pCapA = (capa_t)GetProcAddress(sa, "CaptureAndConvertAnsiArg");
    ftitle_t pTitle = (ftitle_t)GetProcAddress(sa, "MyGetFileTitle");
    sti_ex_t pSti = (sti_ex_t)GetProcAddress(sa, "StringTableInitializeEx");
    std_t pStd = (std_t)GetProcAddress(sa, "StringTableDestroy");
    sta_ex_t pSta = (sta_ex_t)GetProcAddress(sa, "StringTableAddStringEx");
    stl_ex_t pStl = (stl_ex_t)GetProcAddress(sa, "StringTableLookUpStringEx");

    const size_t long_n = 40000;
    WCHAR *long_w = (WCHAR *)malloc((long_n + 32) * sizeof(WCHAR));
    char *long_a = (char *)malloc(long_n + 32);
    CHECK(long_w != NULL && long_a != NULL, "malloc 40000-char strings");
    if (long_w && long_a) {
        long_w[0] = L'C'; long_w[1] = L':'; long_w[2] = L'\\';
        long_a[0] = 'C';  long_a[1] = ':';  long_a[2] = '\\';
        for (size_t i = 3; i < long_n - 9; i++) { long_w[i] = L'a'; long_a[i] = 'a'; }
        memcpy(long_w + long_n - 9, L"\\leaf.dll", 10 * sizeof(WCHAR));
        memcpy(long_a + long_n - 9, "\\leaf.dll", 10);

        if (pDup && pFree) {
            WCHAR *d = pDup(long_w);
            CHECK(d != NULL && wcslen(d) == long_n && wcscmp(d + long_n - 8, L"leaf.dll") == 0,
                  "DuplicateString >32768 (err=%lu)", (unsigned long)GetLastError());
            if (d) pFree(d);
        }
        if (pU2m && pM2u && pFree) {
            char *a = pU2m(long_w, CP_ACP);
            CHECK(a != NULL && strlen(a) == long_n, "UnicodeToMultiByte >32768 (err=%lu)", (unsigned long)GetLastError());
            if (a) {
                WCHAR *w2 = pM2u(a, CP_ACP);
                CHECK(w2 != NULL && wcslen(w2) == long_n, "MultiByteToUnicode >32768 (err=%lu)", (unsigned long)GetLastError());
                if (w2) pFree(w2);
                pFree(a);
            }
        }
        if (pCapW && pCapA && pFree) {
            WCHAR *cw = NULL, *ca = NULL;
            DWORD rw = pCapW(long_w, &cw);
            CHECK(rw == 0 && cw != NULL && wcslen(cw) == long_n, "CaptureStringArg >32768 (r=%lu)", (unsigned long)rw);
            if (cw) pFree(cw);
            DWORD ra = pCapA(long_a, &ca);
            CHECK(ra == 0 && ca != NULL && wcslen(ca) == long_n, "CaptureAndConvertAnsiArg >32768 (r=%lu)", (unsigned long)ra);
            if (ca) pFree(ca);
        }
        if (pTitle) {
            const WCHAR *t = pTitle(long_w);
            CHECK(t != NULL && wcscmp(t, L"leaf.dll") == 0, "MyGetFileTitle >32768");
        }
        if (pSti && pStd && pSta && pStl) {
            void *st = pSti(sizeof(DWORD), 0);
            CHECK(st != NULL, "StringTableInitializeEx(4)");
            if (st) {
                DWORD ex_in = 0x12345678u, ex_out = 0;
                DWORD id = pSta(st, long_w, 1, &ex_in, sizeof(ex_in));
                CHECK(id != (DWORD)-1, "StringTableAddStringEx >32768");
                DWORD id2 = pStl(st, long_w, 1, &ex_out, sizeof(ex_out));
                CHECK(id2 == id && ex_out == ex_in, "StringTableLookUpStringEx >32768");
                pStd(st);
            }
            /* 1c. ST_MAX_EXTRA > 64 MiB */
            SetLastError(0);
            void *st_big = pSti((64u << 20) + 4096u, 0);
            CHECK(st_big != NULL, "StringTableInitializeEx >64 MiB (err=%lu)", (unsigned long)GetLastError());
            if (st_big) pStd(st_big);
        }
    }
    free(long_w);
    free(long_a);

    /* 1d. SetupSetSourceListW > 4096 entries */
    const UINT n_src = 5000;
    const WCHAR **src_list = (const WCHAR **)malloc(n_src * sizeof(WCHAR *));
    CHECK(src_list != NULL, "malloc 5000 source list");
    if (src_list && pSetSrc && pCancelSrc) {
        for (UINT i = 0; i < n_src; i++) src_list[i] = L"C:\\";
        SetLastError(0);
        BOOL ok = pSetSrc(SRCLIST_TEMPORARY, src_list, n_src);
        CHECK(ok, "SetupSetSourceListW(5000) ok (err=%lu)", (unsigned long)GetLastError());
        pCancelSrc();
        free(src_list);
    } else {
        free(src_list);
    }

    /* 1e. R1 review pins: empty-string probe safety + SP_INF_INFORMATION pointer-wraparound rejection */
    if (pDup && pFree) {
        WCHAR *e = pDup(L"");
        CHECK(e != NULL && e[0] == 0, "DuplicateString(L\"\") ok");
        if (e) pFree(e);
    }
    typedef BOOL (WINAPI *drv_loc_w_t)(const WCHAR *, const void *, const WCHAR *, WCHAR *, DWORD, DWORD *);
    typedef BOOL (WINAPI *drv_loc_a_t)(const char *, const void *, const char *, char *, DWORD, DWORD *);
    typedef BOOL (WINAPI *q_inf_file_w_t)(const void *, UINT, WCHAR *, DWORD, DWORD *);
    typedef BOOL (WINAPI *q_inf_orig_w_t)(const void *, UINT, void *, void *);
    drv_loc_w_t pDrvW = (drv_loc_w_t)GetProcAddress(sa, "SetupGetInfDriverStoreLocationW");
    drv_loc_a_t pDrvA = (drv_loc_a_t)GetProcAddress(sa, "SetupGetInfDriverStoreLocationA");
    q_inf_file_w_t pQInfFile = (q_inf_file_w_t)GetProcAddress(sa, "SetupQueryInfFileInformationW");
    q_inf_orig_w_t pQInfOrig = (q_inf_orig_w_t)GetProcAddress(sa, "SetupQueryInfOriginalFileInformationW");
    if (pDrvW && pDrvA) {
        DWORD req = 0;
        SetLastError(0);
        CHECK(!pDrvW(L"", NULL, NULL, NULL, 0, &req) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetupGetInfDriverStoreLocationW(L\"\") rejects empty cleanly");
        SetLastError(0);
        CHECK(!pDrvA("", NULL, NULL, NULL, 0, &req) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetupGetInfDriverStoreLocationA(\"\") rejects empty cleanly");
    }
    if (pQInfFile && pQInfOrig) {
        struct { DWORD style, count, po, vo; } bad_info = { INF_STYLE_WIN4, 0x30000000u, 0xFFFFFFF0u, 0xFFFFFFF0u };
        WCHAR out_w[32] = { 0 };
        DWORD req = 0;
        SP_ORIGINAL_FILE_INFO_W orig = { sizeof(orig) };
        /* Wraparound index (0x20000001 * 8 = 0x100000008 on x64, wraps on i386) and wraparound po/vo */
        SetLastError(0);
        CHECK(!pQInfFile(&bad_info, 0x1FFFFFFFu, out_w, 32, &req) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetupQueryInfFileInformationW wraparound index rejected (err=%lu)", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!pQInfFile(&bad_info, 0, out_w, 32, &req) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetupQueryInfFileInformationW wraparound po/vo rejected (err=%lu)", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!pQInfOrig(&bad_info, 0x1FFFFFFFu, NULL, &orig) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetupQueryInfOriginalFileInformationW wraparound index rejected (err=%lu)", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!pQInfOrig(&bad_info, 0, NULL, &orig) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetupQueryInfOriginalFileInformationW wraparound po/vo rejected (err=%lu)", (unsigned long)GetLastError());
    }
}

/* ---- 2. advpack: H18E-12 caps (MAX_ADV_STR, MAX_LIST_CHARS, RegInstall cEntries > 65536) ---- */

typedef struct {
    char *pszName;
    char *pszValue;
} STRENTRYA_T;
typedef struct {
    DWORD cEntries;
    STRENTRYA_T *pse;
} STRTABLEA_T;

static void test_advpack_caps(void)
{
    HMODULE ap = LoadLibraryA("advpack.dll");
    CHECK(ap != NULL, "LoadLibrary advpack.dll");
    if (!ap) return;

    typedef HRESULT (WINAPI *adbe_w_t)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD);
    typedef HRESULT (WINAPI *adbe_a_t)(const char *, const char *, const char *, DWORD);
    typedef HRESULT (WINAPI *reginst_a_t)(HMODULE, const char *, const STRTABLEA_T *);

    adbe_w_t pAdbeW = (adbe_w_t)GetProcAddress(ap, "AddDelBackupEntryW");
    adbe_a_t pAdbeA = (adbe_a_t)GetProcAddress(ap, "AddDelBackupEntryA");
    reginst_a_t pRegInstA = (reginst_a_t)GetProcAddress(ap, "RegInstallA");
    CHECK(pAdbeW && pAdbeA && pRegInstA, "advpack exports found");

    /* 2a. Multi-sz > 1 MiB chars (MAX_LIST_CHARS) AND single string > 65536 chars (MAX_ADV_STR) */
    if (pAdbeW) {
        const size_t total_chars = (1u << 20) + 16384u;
        WCHAR *msz = (WCHAR *)malloc((total_chars + 4) * sizeof(WCHAR));
        CHECK(msz != NULL, "malloc >1M WCHAR multi-sz");
        if (msz) {
            /* Fill with 15 strings of 70,000 chars each (~1,050,015 chars > 1 MiB, each > 65536) */
            size_t pos = 0;
            for (int k = 0; k < 15; k++) {
                for (size_t j = 0; j < 70000; j++) msz[pos++] = L'x';
                msz[pos++] = 0;
            }
            msz[pos++] = 0;
            /* Also pass backup_dir > 65536 WCHARs with flags=0 (probed, no disk writes) */
            const size_t dir_n = 70000;
            WCHAR *big_dir = (WCHAR *)malloc((dir_n + 2) * sizeof(WCHAR));
            CHECK(big_dir != NULL, "malloc 70000 WCHAR dir");
            if (big_dir) {
                big_dir[0] = L'C'; big_dir[1] = L':'; big_dir[2] = L'\\';
                for (size_t j = 3; j < dir_n; j++) big_dir[j] = L'd';
                big_dir[dir_n] = 0;
                HRESULT hr = pAdbeW(msz, big_dir, L"p136adv", 0);
                CHECK(hr == S_OK, "AddDelBackupEntryW >1M list & >65536 dir (hr=0x%08lx)", (unsigned long)hr);
                free(big_dir);
            }
            free(msz);
        }
    }
    if (pAdbeA) {
        const size_t total_chars = (1u << 20) + 16384u;
        char *msz = (char *)malloc(total_chars + 4);
        CHECK(msz != NULL, "malloc >1M char multi-sz");
        if (msz) {
            size_t pos = 0;
            for (int k = 0; k < 15; k++) {
                memset(msz + pos, 'y', 70000);
                pos += 70000;
                msz[pos++] = '\0';
            }
            msz[pos++] = '\0';
            HRESULT hr = pAdbeA(msz, NULL, "p136adva", 0);
            CHECK(hr == S_OK, "AddDelBackupEntryA >1M list (hr=0x%08lx)", (unsigned long)hr);
            free(msz);
        }
    }
    /* R1 review pin: empty-string probe safety (L"" / "") in advpack */
    if (pAdbeW && pAdbeA) {
        static const WCHAR empty_w[2] = { 0, 0 };
        static const char empty_a[2] = { 0, 0 };
        CHECK(pAdbeW(empty_w, L"", L"", 0) == S_OK, "AddDelBackupEntryW empty strings ok");
        CHECK(pAdbeA(empty_a, "", "", 0) == S_OK, "AddDelBackupEntryA empty strings ok");
    }
    if (pRegInstA) {
        /* 2b. RegInstallA with cEntries = 65537 (> 65536) should not fail with E_INVALIDARG;
         * with GetModuleHandle(NULL) (no REGINST resource), it should reach E_FAIL (0x80004005). */
        const DWORD cnt = 65537u;
        STRENTRYA_T *ents = (STRENTRYA_T *)calloc(cnt, sizeof(STRENTRYA_T));
        CHECK(ents != NULL, "calloc 65537 STRENTRYA");
        if (ents) {
            STRTABLEA_T tbl = { cnt, ents };
            HRESULT hr = pRegInstA(GetModuleHandleA(NULL), "NoSec", &tbl);
            CHECK(hr == E_FAIL, "RegInstallA cEntries=65537 not rejected as E_INVALIDARG (hr=0x%08lx)", (unsigned long)hr);
            free(ents);
        }
    }
}

/* ---- 3. winrt_net: H18E-12 kMaxEndpointPairs > 65536 ---- */

typedef void *HSTRING_T;
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    void *s6, *s7, *s8, *s9;
    HRESULT (WINAPI *GetProxyConfigurationAsync)(void *, void *, void **);
    HRESULT (WINAPI *GetSortedEndpointPairs)(void *, void *, uint32_t, void **);
} NetInfoVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *GetAt)(void *, uint32_t, void **);
    HRESULT (WINAPI *get_Size)(void *, uint32_t *);
    HRESULT (WINAPI *IndexOf)(void *, void *, uint32_t *, uint8_t *);
    HRESULT (WINAPI *GetMany)(void *, uint32_t, uint32_t, void **, uint32_t *);
} ObjViewVtbl_T;

typedef struct MockItem MockItem;
typedef struct {
    HRESULT (WINAPI *QI)(MockItem *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockItem *);
    ULONG   (WINAPI *Release)(MockItem *);
} MockItemVtbl;
struct MockItem { MockItemVtbl *lpVtbl; LONG refs; };
static HRESULT WINAPI mi_qi(MockItem *s, REFIID r, void **o) { (void)r; *o = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG WINAPI mi_ar(MockItem *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mi_rl(MockItem *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static MockItemVtbl g_mi_vtbl = { mi_qi, mi_ar, mi_rl };

typedef struct MockBigIter MockBigIter;
typedef struct {
    HRESULT (WINAPI *QI)(MockBigIter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockBigIter *);
    ULONG   (WINAPI *Release)(MockBigIter *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *FirstOrCurrent)(MockBigIter *, void **);
    HRESULT (WINAPI *get_HasCurrent)(MockBigIter *, uint8_t *);
    HRESULT (WINAPI *MoveNext)(MockBigIter *, uint8_t *);
} MockBigIterVtbl;
struct MockBigIter {
    MockBigIterVtbl *lpVtbl;
    LONG refs;
    int idx;
    int total;
    MockItem *item;
};
static HRESULT WINAPI mbi_qi(MockBigIter *s, REFIID r, void **o) { (void)r; *o = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG WINAPI mbi_ar(MockBigIter *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mbi_rl(MockBigIter *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mbi_stub(MockBigIter *s, void *a, void *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI mbi_first_or_cur(MockBigIter *s, void **out)
{
    if (s->idx < 0) {
        s->idx = 0;
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    InterlockedIncrement(&s->item->refs);
    *out = s->item;
    return S_OK;
}
static HRESULT WINAPI mbi_has(MockBigIter *s, uint8_t *has) { *has = (s->idx >= 0 && s->idx < s->total) ? 1 : 0; return S_OK; }
static HRESULT WINAPI mbi_next(MockBigIter *s, uint8_t *has) { s->idx++; *has = (s->idx < s->total) ? 1 : 0; return S_OK; }
static MockBigIterVtbl g_mbi_vtbl = {
    mbi_qi, mbi_ar, mbi_rl, (void *)mbi_stub, (void *)mbi_stub, (void *)mbi_stub,
    mbi_first_or_cur, mbi_has, mbi_next
};

static void test_winrt_net_caps(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary combase.dll");
    if (!cb) return;
    typedef HRESULT (WINAPI *ro_init_t)(int);
    typedef void (WINAPI *ro_uninit_t)(void);
    typedef HRESULT (WINAPI *ro_get_t)(HSTRING_T, REFIID, void **);
    typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, UINT32, HSTRING_T *);
    typedef HRESULT (WINAPI *wds_t)(HSTRING_T);

    ro_init_t fnInit = (ro_init_t)GetProcAddress(cb, "RoInitialize");
    ro_uninit_t fnUninit = (ro_uninit_t)GetProcAddress(cb, "RoUninitialize");
    ro_get_t fnRoGet = (ro_get_t)GetProcAddress(cb, "RoGetActivationFactory");
    wcs_t fnWcs = (wcs_t)GetProcAddress(cb, "WindowsCreateString");
    wds_t fnWds = (wds_t)GetProcAddress(cb, "WindowsDeleteString");
    CHECK(fnInit && fnUninit && fnRoGet && fnWcs && fnWds, "combase WinRT exports");
    if (!fnInit || !fnUninit || !fnRoGet || !fnWcs || !fnWds) return;

    fnInit(1 /* RO_INIT_MULTITHREADED */);
    static const GUID IID_INetInf = { 0x5074f851, 0x950d, 0x4165, { 0x9c, 0x15, 0x36, 0x56, 0x19, 0x48, 0x1e, 0xea } };
    HSTRING_T cls = NULL;
    fnWcs(L"Windows.Networking.Connectivity.NetworkInformation", 50, &cls);
    struct { NetInfoVtbl *lpVtbl; } *ni = NULL;
    HRESULT hr = fnRoGet(cls, &IID_INetInf, (void **)&ni);
    CHECK(SUCCEEDED(hr) && ni != NULL, "RoGet NetworkInformation (hr=0x%08lx)", (unsigned long)hr);
    if (ni) {
        MockItem item = { &g_mi_vtbl, 1 };
        const int total = 66000;
        MockBigIter it = { &g_mbi_vtbl, 1, -1, total, &item };
        struct { ObjViewVtbl_T *lpVtbl; } *view = NULL;
        hr = ni->lpVtbl->GetSortedEndpointPairs(ni, &it, 0, (void **)&view);
        CHECK(hr == S_OK && view != NULL, "GetSortedEndpointPairs(66000) ok (hr=0x%08lx)", (unsigned long)hr);
        if (view) {
            uint32_t sz = 0;
            hr = view->lpVtbl->get_Size(view, &sz);
            CHECK(hr == S_OK && sz == (uint32_t)total, "ObjView::get_Size == 66000 (got %u)", sz);
            void *last = NULL;
            hr = view->lpVtbl->GetAt(view, (uint32_t)(total - 1), &last);
            CHECK(hr == S_OK && last == &item, "ObjView::GetAt(65999) ok");
            if (last) mi_rl((MockItem *)last);
            /* R1 review pin: ObjView::GetMany on 66,000-item view (TryPtrs staging + start+k bounds) */
            void *many[4] = { (void *)1, (void *)1, (void *)1, (void *)1 };
            uint32_t got = 0;
            hr = view->lpVtbl->GetMany(view, (uint32_t)(total - 2), 4, many, &got);
            CHECK(hr == S_OK && got == 2 && many[0] == &item && many[1] == &item && many[2] == NULL,
                  "ObjView::GetMany tail of 66000 view ok (hr=0x%08lx got=%u)", (unsigned long)hr, got);
            for (uint32_t j = 0; j < got; j++) if (many[j]) mi_rl((MockItem *)many[j]);
            got = 99;
            hr = view->lpVtbl->GetMany(view, (uint32_t)(total + 1), 2, many, &got);
            CHECK(hr == (HRESULT)0x8000000B /* E_BOUNDS */ && got == 0,
                  "ObjView::GetMany start>size -> E_BOUNDS (hr=0x%08lx got=%u)", (unsigned long)hr, got);
            view->lpVtbl->Release(view);
        }
        CHECK(item.refs == 1 && it.refs == 1, "GetSortedEndpointPairs(66000) balanced refs (item=%ld it=%ld)",
              (long)item.refs, (long)it.refs);
        ni->lpVtbl->Release(ni);
    }
    fnWds(cls);
    fnUninit();
}

/* ---- 4. crypt_msg: H18E-12 kMaxBinToStrBytes > 64 MiB ---- */

static void test_crypt_bin_to_str_caps(void)
{
    const DWORD len = (64u << 20) + 16u;
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc 64MiB+16B");
    if (!buf) return;
    buf[0] = 0xAB;
    buf[len - 1] = 0xCD;

    DWORD expected = ((len + 2u) / 3u) * 4u + 1u;
    DWORD cch_a = 0;
    SetLastError(0);
    BOOL ok_a = CryptBinaryToStringA(buf, len, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, NULL, &cch_a);
    CHECK(ok_a && cch_a == expected, "CryptBinaryToStringA >64 MiB size query ok=%d cch=%lu want=%lu err=%lu",
          ok_a, (unsigned long)cch_a, (unsigned long)expected, (unsigned long)GetLastError());

    DWORD cch_w = 0;
    SetLastError(0);
    BOOL ok_w = CryptBinaryToStringW(buf, len, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, NULL, &cch_w);
    CHECK(ok_w && cch_w == expected, "CryptBinaryToStringW >64 MiB size query ok=%d cch=%lu want=%lu err=%lu",
          ok_w, (unsigned long)cch_w, (unsigned long)expected, (unsigned long)GetLastError());

    /* Full >64 MiB CryptBinaryToStringA -> CryptStringToBinaryA round-trip */
    if (ok_a && cch_a == expected) {
        char *b64 = (char *)VirtualAlloc(NULL, cch_a, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(b64 != NULL, "VirtualAlloc >85 MiB b64");
        if (b64) {
            DWORD out_cch = cch_a;
            BOOL enc_ok = CryptBinaryToStringA(buf, len, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, b64, &out_cch);
            CHECK(enc_ok && out_cch == expected - 1u, "CryptBinaryToStringA >64 MiB encode ok=%d cch=%lu err=%lu",
                  enc_ok, (unsigned long)out_cch, (unsigned long)GetLastError());
            if (enc_ok) {
                DWORD dec_cb = 0;
                BOOL q_ok = CryptStringToBinaryA(b64, out_cch, CRYPT_STRING_BASE64, NULL, &dec_cb, NULL, NULL);
                CHECK(q_ok && dec_cb == len, "CryptStringToBinaryA >64 MiB size query ok=%d cb=%lu want=%lu err=%lu",
                      q_ok, (unsigned long)dec_cb, (unsigned long)len, (unsigned long)GetLastError());
                BYTE *dec = (BYTE *)VirtualAlloc(NULL, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(dec != NULL, "VirtualAlloc >64 MiB dec");
                if (dec) {
                    DWORD got_cb = len;
                    BOOL d_ok = CryptStringToBinaryA(b64, out_cch, CRYPT_STRING_BASE64, dec, &got_cb, NULL, NULL);
                    CHECK(d_ok && got_cb == len && dec[0] == 0xAB && dec[len - 1] == 0xCD,
                          "CryptStringToBinaryA >64 MiB roundtrip ok=%d cb=%lu b0=0x%02x bend=0x%02x err=%lu",
                          d_ok, (unsigned long)got_cb, dec[0], dec[len - 1], (unsigned long)GetLastError());
                    VirtualFree(dec, 0, MEM_RELEASE);
                }
            }
            VirtualFree(b64, 0, MEM_RELEASE);
        }
    }
    VirtualFree(buf, 0, MEM_RELEASE);

    /* CryptStringToBinaryW >32 MiB WCHARs (old 32 MiB cap removed) */
    {
        const DWORD wlen = (32u << 20) + 16u; /* multiple of 4 base64 'A's -> 24 MiB + 12 B */
        WCHAR *wbuf = (WCHAR *)VirtualAlloc(NULL, (size_t)(wlen + 1u) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(wbuf != NULL, "VirtualAlloc >32M WCHARs");
        if (wbuf) {
            for (DWORD i = 0; i < wlen; i++) wbuf[i] = L'A';
            wbuf[wlen] = 0;
            DWORD cb_w = 0;
            BOOL ok_sw = CryptStringToBinaryW(wbuf, wlen, CRYPT_STRING_BASE64, NULL, &cb_w, NULL, NULL);
            DWORD want_w = (wlen / 4u) * 3u;
            CHECK(ok_sw && cb_w == want_w, "CryptStringToBinaryW >32M WCHARs ok=%d cb=%lu want=%lu err=%lu",
                  ok_sw, (unsigned long)cb_w, (unsigned long)want_w, (unsigned long)GetLastError());
            VirtualFree(wbuf, 0, MEM_RELEASE);
        }
    }
}

/* ---- 5. SIB-STK64K: 64 KiB reserved-stack thread calling setupapi/iphlpapi/dnsapi/ntdll_ldr ---- */

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} USTR_T;

static void WINAPI dummy_if_cb(void *ctx, void *row, DWORD type) { (void)ctx; (void)row; (void)type; }
static void WINAPI dummy_browse_cb(DWORD status, void *ctx, void *recs) { (void)status; (void)ctx; (void)recs; }

static DWORD WINAPI stack64k_worker(void *arg)
{
    (void)arg;
    /* Touch a small local frame first so we run near the bottom of the 64 KiB stack */
    volatile BYTE probe[512];
    probe[0] = 1;
    probe[511] = 2;
    (void)probe;

    /* 5a. setupapi_inf: fl_load_from_disk + reg_line + inf_field */
    HMODULE sa = LoadLibraryA("setupapi.dll");
    CHECK(sa != NULL, "64K stack: LoadLibrary setupapi");
    WCHAR tdir[MAX_PATH] = { 0 }, log_path[MAX_PATH] = { 0 }, inf_path[MAX_PATH] = { 0 };
    if (sa && GetTempPathW(MAX_PATH, tdir)) {
        typedef HSPFILELOG (WINAPI *init_log_t)(const WCHAR *, DWORD);
        typedef BOOL (WINAPI *term_log_t)(HSPFILELOG);
        typedef HINF (WINAPI *open_inf_t)(const WCHAR *, const WCHAR *, DWORD, UINT *);
        typedef void (WINAPI *close_inf_t)(HINF);
        typedef BOOL (WINAPI *inst_sec_t)(HWND, HINF, const WCHAR *, UINT, HKEY, const WCHAR *, UINT, void *, void *, HDEVINFO, void *);
        init_log_t pInitLog = (init_log_t)GetProcAddress(sa, "SetupInitializeFileLogW");
        term_log_t pTermLog = (term_log_t)GetProcAddress(sa, "SetupTerminateFileLog");
        open_inf_t pOpenInf = (open_inf_t)GetProcAddress(sa, "SetupOpenInfFileW");
        close_inf_t pCloseInf = (close_inf_t)GetProcAddress(sa, "SetupCloseInfFile");
        inst_sec_t pInstSec = (inst_sec_t)GetProcAddress(sa, "SetupInstallFromInfSectionW");
        if (pInitLog && pTermLog && GetTempFileNameW(tdir, L"s64", 0, log_path)) {
            HANDLE hf = CreateFileW(log_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                const char ltxt[] = "[Files.WinNt]\r\nC:\\foo.txt=src.txt,0\r\n";
                DWORD wr = 0;
                WriteFile(hf, ltxt, (DWORD)(sizeof(ltxt) - 1), &wr, NULL);
                CloseHandle(hf);
            }
            HSPFILELOG fl = pInitLog(log_path, 0);
            CHECK(fl != INVALID_HANDLE_VALUE, "64K stack: SetupInitializeFileLogW (fl_load_from_disk)");
            if (fl != INVALID_HANDLE_VALUE) pTermLog(fl);
            DeleteFileW(log_path);
        }
        if (pOpenInf && pCloseInf && pInstSec && GetTempFileNameW(tdir, L"i64", 0, inf_path)) {
            HANDLE hf = CreateFileW(inf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                const char itxt[] =
                    "[Version]\r\nSignature=\"$Chicago$\"\r\n"
                    "[DefaultInstall]\r\nAddReg=TestAddReg\r\n"
                    "[TestAddReg]\r\nHKCU,\"Software\\TitaniaP136Stk64K\",\"Val\",0,\"ok\"\r\n";
                DWORD wr = 0;
                WriteFile(hf, itxt, (DWORD)(sizeof(itxt) - 1), &wr, NULL);
                CloseHandle(hf);
            }
            HINF hi = pOpenInf(inf_path, NULL, INF_STYLE_WIN4, NULL);
            CHECK(hi != INVALID_HANDLE_VALUE, "64K stack: SetupOpenInfFileW");
            if (hi != INVALID_HANDLE_VALUE) {
                BOOL ok = pInstSec(NULL, hi, L"DefaultInstall", SPINST_REGISTRY, NULL, NULL, 0, NULL, NULL, NULL, NULL);
                CHECK(ok, "64K stack: SetupInstallFromInfSectionW (reg_line)");
                pCloseInf(hi);
                RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaP136Stk64K");
            }
            DeleteFileW(inf_path);
        }
    }

    /* 5b. iphlpapi: read_snmp (GetIpStatisticsEx), route_get (GetBestRoute), monitor (NotifyIpInterfaceChange) */
    HMODULE iph = LoadLibraryA("iphlpapi.dll");
    CHECK(iph != NULL, "64K stack: LoadLibrary iphlpapi");
    if (iph) {
        typedef DWORD (WINAPI *get_ipstat_t)(void *, ULONG);
        typedef DWORD (WINAPI *get_best_t)(DWORD, DWORD, void *);
        typedef DWORD (WINAPI *notify_if_t)(WORD, void *, void *, BOOLEAN, HANDLE *);
        typedef DWORD (WINAPI *cancel_t)(HANDLE);
        get_ipstat_t pStat = (get_ipstat_t)GetProcAddress(iph, "GetIpStatisticsEx");
        get_best_t pRoute = (get_best_t)GetProcAddress(iph, "GetBestRoute");
        notify_if_t pNotify = (notify_if_t)GetProcAddress(iph, "NotifyIpInterfaceChange");
        cancel_t pCancel = (cancel_t)GetProcAddress(iph, "CancelMibChangeNotify2");
        if (pStat) {
            BYTE st[128] = { 0 };
            DWORD r = pStat(st, 2 /* AF_INET */);
            CHECK(r == 0, "64K stack: GetIpStatisticsEx (read_snmp) r=%lu", (unsigned long)r);
        }
        if (pRoute) {
            BYTE row[128] = { 0 };
            (void)pRoute(0x0100007Fu, 0, row); /* loopback */
        }
        if (pNotify && pCancel) {
            HANDLE hnot = NULL;
            DWORD r = pNotify(0 /* AF_UNSPEC */, (void *)dummy_if_cb, NULL, FALSE, &hnot);
            CHECK(r == 0 && hnot != NULL, "64K stack: NotifyIpInterfaceChange (monitor 64K) r=%lu", (unsigned long)r);
            if (hnot) pCancel(hnot);
        }
    }

    /* 5c. dnsapi: mdns_resolve_local_name + mdns_pump_thread */
    HMODULE dns = LoadLibraryA("dnsapi.dll");
    CHECK(dns != NULL, "64K stack: LoadLibrary dnsapi");
    if (dns) {
        typedef DWORD (WINAPI *dns_q_t)(const WCHAR *, WORD, DWORD, void *, void **, void *);
        typedef void (WINAPI *dns_free_t)(void *, int);
        typedef DWORD (WINAPI *dns_browse_t)(void *, void *);
        typedef DWORD (WINAPI *dns_cancel_t)(void *);
        dns_q_t pQ = (dns_q_t)GetProcAddress(dns, "DnsQuery_W");
        dns_free_t pF = (dns_free_t)GetProcAddress(dns, "DnsRecordListFree");
        dns_browse_t pB = (dns_browse_t)GetProcAddress(dns, "DnsServiceBrowse");
        dns_cancel_t pC = (dns_cancel_t)GetProcAddress(dns, "DnsServiceBrowseCancel");
        if (pQ) {
            void *recs = NULL;
            (void)pQ(L"p136-nonexistent.local", 1 /* A */, 0x10 /* DNS_QUERY_NO_WIRE_QUERY */, NULL, &recs, NULL);
            if (recs && pF) pF(recs, 1);
        }
        if (pB && pC) {
            struct {
                ULONG Version;
                ULONG InterfaceIndex;
                const WCHAR *QueryName;
                void *pBrowseCallback;
                void *pQueryContext;
            } req = { 1, 0, L"_p136._tcp.local", (void *)dummy_browse_cb, NULL };
            void *cancel[4] = { 0 };
            DWORD r = pB(&req, cancel);
            if (r == 997 /* DNS_REQUEST_PENDING */) pC(cancel);
        }
    }

    /* 5d. ntdll_ldr: LdrGetDllPath + RtlDosApplyFileIsolationRedirection_Ustr */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (nt) {
        typedef LONG (WINAPI *ldr_path_t)(const WCHAR *, ULONG, WCHAR **, WCHAR **);
        typedef LONG (WINAPI *rtl_iso_t)(ULONG, const USTR_T *, const USTR_T *, USTR_T *, USTR_T *, USTR_T **, ULONG *, SIZE_T *, SIZE_T *);
        typedef BOOLEAN (WINAPI *rtl_free_t)(HANDLE, ULONG, void *);
        ldr_path_t pPath = (ldr_path_t)GetProcAddress(nt, "LdrGetDllPath");
        rtl_iso_t pIso = (rtl_iso_t)GetProcAddress(nt, "RtlDosApplyFileIsolationRedirection_Ustr");
        rtl_free_t pRFree = (rtl_free_t)GetProcAddress(nt, "RtlFreeHeap");
        if (pPath) {
            WCHAR *pout = NULL;
            LONG st = pPath(L"kernel32.dll", 0, &pout, NULL);
            CHECK(st == 0 && pout != NULL && pout[0] != 0, "64K stack: LdrGetDllPath st=0x%08lx", (unsigned long)st);
            if (pout && pRFree) pRFree(GetProcessHeap(), 0, pout);
        }
        if (pIso) {
            WCHAR nm[] = L"p136_no_such_redir.dll";
            USTR_T u = { (USHORT)(sizeof(nm) - 2), (USHORT)sizeof(nm), nm };
            USTR_T dyn = { 0, 0, NULL };
            LONG st = pIso(0, &u, NULL, NULL, &dyn, NULL, NULL, NULL, NULL);
            CHECK(st == (LONG)0xC0150008 /* STATUS_SXS_KEY_NOT_FOUND */,
                  "64K stack: RtlDosApplyFileIsolationRedirection_Ustr st=0x%08lx", (unsigned long)st);
        }
    }

    return 0x5164u;
}

static void test_stack64k_thread(void)
{
    HANDLE th = CreateThread(NULL, 65536u, stack64k_worker, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th != NULL, "CreateThread 64 KiB reserved stack");
    if (!th) return;
    DWORD w = WaitForSingleObject(th, 15000);
    DWORD code = 0;
    GetExitCodeThread(th, &code);
    CloseHandle(th);
    CHECK(w == WAIT_OBJECT_0 && code == 0x5164u, "64 KiB thread completed cleanly (w=%lu code=0x%lx)",
          (unsigned long)w, (unsigned long)code);
}

int main(void)
{
    test_setupapi_caps();
    test_advpack_caps();
    test_winrt_net_caps();
    test_crypt_bin_to_str_caps();
    test_stack64k_thread();

    if (g_fail) {
        fprintf(stderr, "TEST_P136_SUPNET_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_P136_SUPNET_1440 OK\n");
    return 0;
}
