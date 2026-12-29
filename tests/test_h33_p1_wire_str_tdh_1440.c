/*
 * Bug Hunt 33 P1 Wave 2 regression test (w1440-h33-p1-wire-str-tdh):
 *   1. H33-UNIFY-02: Unified bounds- and fault-checked NDR wire cursor (src/util/wire_buf.h)
 *      across ole32 (HMETAFILE, HMETAFILEPICT, HENHMETAFILE, SNB, STGMEDIUM, HMONITOR, HRGN),
 *      combase (HSTRING), and usrmarshal (HBITMAP, HPALETTE) — plain flags (no USER_MARSHAL_CB)
 *      with PAGE_NOACCESS / page-edge truncated wire buffers must raise RPC_X_BAD_STUB_DATA
 *      instead of crashing the host.
 *   2. H33-AV-06 (usrmarshal): CLIPFORMAT_UserUnmarshal oversized/invalid wire count & PAGE_NOACCESS
 *      payload + valid round-trip.
 *   3. H33-UNIFY-04 + H33-AV-06 (tdh) + H33-SC-09 (apphelp):
 *      - tdh: TdhLoadManifest / TdhUnloadManifest / TdhCreatePayloadFilter PAGE_NOACCESS & long strings,
 *        plus TdhEnumerateProviderFieldInformation registry path reading with large REG_SZ.
 *      - tapi32: PAGE_NOACCESS and >512-char app_name in lineInitialize / lineInitializeExW / tapiRequestMakeCallA.
 *      - credui: PAGE_NOACCESS and >1024-char credentials in CredUIParseUserNameA / CredUIParseUserNameW.
 *      - apphelp: PAGE_NOACCESS in SdbStringDuplicate / SdbStringReplace, >65536-char SdbStringDuplicate,
 *        and H33-SC-09 >1048576-char SdbStringReplace output.
 *      - comctl32 & toolbar: PAGE_NOACCESS strings in ImageList_LoadImageA, ComboBoxEx32, ToolbarWindow32.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <commctrl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef RPC_S_INVALID_BOUND
#define RPC_S_INVALID_BOUND 1734u
#endif
#ifndef RPC_X_BAD_STUB_DATA
#define RPC_X_BAD_STUB_DATA 1783u
#endif

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); } \
} while (0)

static volatile DWORD g_raised = 0;
static volatile int g_expecting = 0;

static LONG WINAPI test_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_expecting) return EXCEPTION_CONTINUE_SEARCH;
    g_raised = ep->ExceptionRecord->ExceptionCode;
    return EXCEPTION_CONTINUE_EXECUTION;
}

#define EXPECT_RAISE(code, stmt, msg) do { \
    g_raised = 0; g_expecting = 1; stmt; g_expecting = 0; \
    CHECK(g_raised == (DWORD)(code), msg); \
} while (0)

typedef struct {
    unsigned char *rw;
    unsigned char *noacc;
} PagePair;

static PagePair alloc_page_pair(void)
{
    PagePair pp = { NULL, NULL };
    unsigned char *base = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(base != NULL, "VirtualAlloc 2-page pair");
    if (!base) return pp;
    DWORD oldp = 0;
    CHECK(VirtualProtect(base + 4096, 4096, PAGE_NOACCESS, &oldp) != 0, "VirtualProtect guard page PAGE_NOACCESS");
    pp.rw = base;
    pp.noacc = base + 4096;
    return pp;
}

/* ============================================================================
 * 1. H33-UNIFY-02: ole32 / combase / usrmarshal Wire::need() read probing
 * ============================================================================ */
static void test_wire_unmarshal(const PagePair *pp)
{
    typedef unsigned char *(WINAPI *um_h_t)(ULONG *, unsigned char *, HANDLE *);
    typedef unsigned char *(WINAPI *um_snb_t)(ULONG *, unsigned char *, WCHAR ***);
    typedef ULONG (WINAPI *sz_snb_t)(ULONG *, ULONG, WCHAR ***);
    typedef unsigned char *(WINAPI *ma_snb_t)(ULONG *, unsigned char *, WCHAR ***);
    typedef void (WINAPI *fr_snb_t)(ULONG *, WCHAR ***);
    typedef unsigned char *(WINAPI *um_stg_t)(ULONG *, unsigned char *, STGMEDIUM *);
    typedef unsigned char *(WINAPI *um_hs_t)(ULONG *, unsigned char *, void **);

    HMODULE hole = LoadLibraryA("ole32.dll");
    HMODULE hcb  = LoadLibraryA("combase.dll");
    CHECK(hole != NULL && hcb != NULL, "LoadLibrary(ole32, combase)");
    if (!hole || !hcb) return;

    um_h_t pHmf  = (um_h_t)(void *)GetProcAddress(hole, "HMETAFILE_UserUnmarshal");
    um_h_t pHmfp = (um_h_t)(void *)GetProcAddress(hole, "HMETAFILEPICT_UserUnmarshal");
    um_h_t pHemf = (um_h_t)(void *)GetProcAddress(hole, "HENHMETAFILE_UserUnmarshal");
    um_snb_t pSnbU = (um_snb_t)(void *)GetProcAddress(hole, "SNB_UserUnmarshal");
    sz_snb_t pSnbS = (sz_snb_t)(void *)GetProcAddress(hole, "SNB_UserSize");
    ma_snb_t pSnbM = (ma_snb_t)(void *)GetProcAddress(hole, "SNB_UserMarshal");
    fr_snb_t pSnbF = (fr_snb_t)(void *)GetProcAddress(hole, "SNB_UserFree");
    um_stg_t pStgU = (um_stg_t)(void *)GetProcAddress(hole, "STGMEDIUM_UserUnmarshal");
    um_h_t pHmon = (um_h_t)(void *)GetProcAddress(hole, "HMONITOR_UserUnmarshal");
    um_h_t pHrgn = (um_h_t)(void *)GetProcAddress(hole, "HRGN_UserUnmarshal");
    um_h_t pHbmp = (um_h_t)(void *)GetProcAddress(hole, "HBITMAP_UserUnmarshal");
    um_h_t pHpal = (um_h_t)(void *)GetProcAddress(hole, "HPALETTE_UserUnmarshal");
    um_hs_t pHstr = (um_hs_t)(void *)GetProcAddress(hcb, "HSTRING_UserUnmarshal");

    CHECK(pHmf && pHmfp && pHemf && pSnbU && pStgU && pHmon && pHrgn && pHbmp && pHpal && pHstr,
          "Resolve UserUnmarshal exports");
    if (!pHmf || !pHmfp || !pHemf || !pSnbU || !pStgU || !pHmon || !pHrgn || !pHbmp || !pHpal || !pHstr) return;

    /* Plain ULONG flags (NOT a USER_MARSHAL_CB -> buffer_end_of() == NULL):
     * every unmarshaler MUST probe guest readability via Wire::need() instead of crashing. */
    ULONG flags = 0; /* MSHCTX_LOCAL */
    HANDLE h = NULL;
    WCHAR **snb = NULL;
    STGMEDIUM med;
    memset(&med, 0, sizeof(med));
    void *hs = NULL;

    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pHmf(&flags, pp->noacc, &h), "HMETAFILE_UserUnmarshal(NOACCESS) -> BAD_STUB_DATA");
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pHmfp(&flags, pp->noacc, &h), "HMETAFILEPICT_UserUnmarshal(NOACCESS) -> BAD_STUB_DATA");
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pHemf(&flags, pp->noacc, &h), "HENHMETAFILE_UserUnmarshal(NOACCESS) -> BAD_STUB_DATA");
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pSnbU(&flags, pp->noacc, &snb), "SNB_UserUnmarshal(NOACCESS) -> BAD_STUB_DATA");
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pStgU(&flags, pp->noacc, &med), "STGMEDIUM_UserUnmarshal(NOACCESS) -> BAD_STUB_DATA");
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pHmon(&flags, pp->noacc, &h), "HMONITOR_UserUnmarshal(NOACCESS) -> BAD_STUB_DATA");
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pHrgn(&flags, pp->noacc, &h), "HRGN_UserUnmarshal(NOACCESS) -> BAD_STUB_DATA");
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pHbmp(&flags, pp->noacc, &h), "HBITMAP_UserUnmarshal(NOACCESS) -> BAD_STUB_DATA");
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pHpal(&flags, pp->noacc, &h), "HPALETTE_UserUnmarshal(NOACCESS) -> BAD_STUB_DATA");
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pHstr(&flags, pp->noacc, &hs), "HSTRING_UserUnmarshal(NOACCESS) -> BAD_STUB_DATA");

    /* Page-edge truncated payloads straddling into PAGE_NOACCESS */
    {
        /* HMETAFILE & HENHMETAFILE remote payload: tag=WDT_REMOTE_CALL, val=1, n_conf=n=256, only 16 bytes readable */
        unsigned char *edge = pp->noacc - 24;
        DWORD hdr[4] = { 0x52746457u /* WDT_REMOTE_CALL */, 1u, 256u, 256u };
        memcpy(edge, hdr, sizeof(hdr));
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pHmf(&flags, edge, &h), "HMETAFILE_UserUnmarshal(truncated payload) -> BAD_STUB_DATA");
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pHemf(&flags, edge, &h), "HENHMETAFILE_UserUnmarshal(truncated payload) -> BAD_STUB_DATA");
    }
    {
        /* SNB truncated payload: cnt_char=64, cnt_str=1, wire_char=64, only 8 bytes readable after header */
        unsigned char *edge = pp->noacc - 20;
        DWORD hdr[3] = { 64u, 1u, 64u };
        memcpy(edge, hdr, sizeof(hdr));
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pSnbU(&flags, edge, &snb), "SNB_UserUnmarshal(truncated payload) -> BAD_STUB_DATA");
    }
    {
        /* STGMEDIUM TYMED_FILE truncated filename straddling PAGE_NOACCESS */
        unsigned char *edge = pp->noacc - 28;
        DWORD hdr[6] = { 2u /* TYMED_FILE */, 1u /* has_u */, 0u /* has_unk */, 64u, 0u, 64u };
        memcpy(edge, hdr, sizeof(hdr));
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pStgU(&flags, edge, &med), "STGMEDIUM_UserUnmarshal(TYMED_FILE truncated) -> BAD_STUB_DATA");
    }
    {
        /* HRGN remote payload truncated straddling PAGE_NOACCESS */
        unsigned char *edge = pp->noacc - 16;
        DWORD hdr[3] = { 0x52746457u /* WDT_REMOTE_CALL */, 1u, 256u };
        memcpy(edge, hdr, sizeof(hdr));
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pHrgn(&flags, edge, &h), "HRGN_UserUnmarshal(truncated payload) -> BAD_STUB_DATA");
    }

    /* Valid SNB round-trip check */
    if (pSnbS && pSnbM && pSnbF) {
        WCHAR s1[] = L"Alpha";
        WCHAR s2[] = L"Beta";
        WCHAR *arr[3] = { s1, s2, NULL };
        WCHAR **in_snb = arr;
        ULONG sz = pSnbS(&flags, 0, &in_snb);
        CHECK(sz > 0 && sz <= 4096, "SNB_UserSize valid");
        if (sz > 0 && sz <= 4096) {
            unsigned char *end_m = pSnbM(&flags, pp->rw, &in_snb);
            CHECK(end_m == pp->rw + sz, "SNB_UserMarshal advances exact size");
            WCHAR **out_snb = NULL;
            unsigned char *end_u = pSnbU(&flags, pp->rw, &out_snb);
            CHECK(end_u == end_m && out_snb != NULL, "SNB_UserUnmarshal succeeds");
            if (out_snb) {
                CHECK(out_snb[0] && wcscmp(out_snb[0], L"Alpha") == 0 &&
                      out_snb[1] && wcscmp(out_snb[1], L"Beta") == 0 &&
                      out_snb[2] == NULL, "SNB round-trip strings match");
                pSnbF(&flags, &out_snb);
                CHECK(out_snb == NULL, "SNB_UserFree clears pointer");
            }
        }
    }
}

/* ============================================================================
 * 2. H33-AV-06 (usrmarshal): CLIPFORMAT_UserUnmarshal oversized/invalid wire count
 * ============================================================================ */
static void test_usrmarshal_clipformat(const PagePair *pp)
{
    typedef ULONG (WINAPI *cf_sz_t)(ULONG *, ULONG, WORD *);
    typedef unsigned char *(WINAPI *cf_ma_t)(ULONG *, unsigned char *, WORD *);
    typedef unsigned char *(WINAPI *cf_um_t)(ULONG *, unsigned char *, WORD *);

    HMODULE hole = LoadLibraryA("ole32.dll");
    CHECK(hole != NULL, "LoadLibrary(ole32.dll) for CLIPFORMAT");
    if (!hole) return;

    cf_sz_t pSz = (cf_sz_t)(void *)GetProcAddress(hole, "CLIPFORMAT_UserSize");
    cf_ma_t pMa = (cf_ma_t)(void *)GetProcAddress(hole, "CLIPFORMAT_UserMarshal");
    cf_um_t pUm = (cf_um_t)(void *)GetProcAddress(hole, "CLIPFORMAT_UserUnmarshal");
    CHECK(pSz && pMa && pUm, "Resolve CLIPFORMAT_User* exports");
    if (!pSz || !pMa || !pUm) return;

    ULONG flags = 0; /* remote */
    WORD cf_out = 0;

    /* Oversized wire len (> 0x10000) and huge len (0x7FFFFFFF) -> RPC_S_INVALID_BOUND */
    {
        DWORD bad[5] = { 0x52746457u /* WDT_REMOTE_CALL */, 1u /* refid */, 0x10001u, 0u, 0x10001u };
        memcpy(pp->rw, bad, sizeof(bad));
        EXPECT_RAISE(RPC_S_INVALID_BOUND, pUm(&flags, pp->rw, &cf_out), "CLIPFORMAT_UserUnmarshal(len=0x10001) -> INVALID_BOUND");

        bad[2] = 0x7FFFFFFFu; bad[4] = 0x7FFFFFFFu;
        memcpy(pp->rw, bad, sizeof(bad));
        EXPECT_RAISE(RPC_S_INVALID_BOUND, pUm(&flags, pp->rw, &cf_out), "CLIPFORMAT_UserUnmarshal(len=0x7FFFFFFF) -> INVALID_BOUND");

        bad[2] = 0u; bad[4] = 0u;
        memcpy(pp->rw, bad, sizeof(bad));
        EXPECT_RAISE(RPC_S_INVALID_BOUND, pUm(&flags, pp->rw, &cf_out), "CLIPFORMAT_UserUnmarshal(len=0) -> INVALID_BOUND");
    }

    /* Truncated payload straddling into PAGE_NOACCESS -> RPC_X_BAD_STUB_DATA */
    {
        unsigned char *edge = pp->noacc - 24;
        DWORD hdr[5] = { 0x52746457u, 1u, 32u, 0u, 32u };
        memcpy(edge, hdr, sizeof(hdr));
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pUm(&flags, edge, &cf_out), "CLIPFORMAT_UserUnmarshal(truncated into NOACCESS) -> BAD_STUB_DATA");
    }

    /* Valid custom clipboard format remote round-trip */
    {
        UINT reg = RegisterClipboardFormatW(L"Titania_H33_ClipFmt_1440");
        CHECK(reg >= 0xC000u && reg <= 0xFFFFu, "RegisterClipboardFormatW custom format");
        if (reg >= 0xC000u) {
            WORD cf_in = (WORD)reg;
            ULONG sz = pSz(&flags, 0, &cf_in);
            CHECK(sz > 20 && sz <= 4096, "CLIPFORMAT_UserSize valid");
            unsigned char *end_m = pMa(&flags, pp->rw, &cf_in);
            CHECK(end_m <= pp->rw + sz, "CLIPFORMAT_UserMarshal within size");
            cf_out = 0;
            unsigned char *end_u = pUm(&flags, pp->rw, &cf_out);
            CHECK(end_u == end_m && cf_out == cf_in, "CLIPFORMAT remote round-trip matches");
        }
    }
}

/* ============================================================================
 * 3. H33-UNIFY-04 + H33-AV-06 (tdh)
 * ============================================================================ */
static void test_tdh(const PagePair *pp)
{
    typedef ULONG (WINAPI *load_m_t)(WCHAR *);
    typedef ULONG (WINAPI *unload_m_t)(WCHAR *);
    typedef struct {
        USHORT Id; UCHAR Version; UCHAR Channel; UCHAR Level; UCHAR Opcode; USHORT Task; ULONGLONG Keyword;
    } EV_DESC;
    typedef struct {
        WCHAR *FieldName; USHORT CompareOp; WCHAR *Value;
    } PRED_DESC;
    typedef ULONG (WINAPI *create_pf_t)(const GUID *, const EV_DESC *, BOOLEAN, ULONG, const PRED_DESC *, void **);
    typedef ULONG (WINAPI *delete_pf_t)(void **);
    typedef ULONG (WINAPI *enum_pf_t)(const GUID *, ULONG, void *, ULONG *);

    HMODULE htdh = LoadLibraryA("tdh.dll");
    CHECK(htdh != NULL, "LoadLibrary(tdh.dll)");
    if (!htdh) return;

    load_m_t pLoad = (load_m_t)(void *)GetProcAddress(htdh, "TdhLoadManifest");
    unload_m_t pUnload = (unload_m_t)(void *)GetProcAddress(htdh, "TdhUnloadManifest");
    create_pf_t pCreatePf = (create_pf_t)(void *)GetProcAddress(htdh, "TdhCreatePayloadFilter");
    delete_pf_t pDeletePf = (delete_pf_t)(void *)GetProcAddress(htdh, "TdhDeletePayloadFilter");
    enum_pf_t pEnumPf = (enum_pf_t)(void *)GetProcAddress(htdh, "TdhEnumerateProviderFieldInformation");
    CHECK(pLoad && pUnload && pCreatePf && pDeletePf && pEnumPf, "Resolve tdh exports");
    if (!pLoad || !pUnload || !pCreatePf || !pDeletePf || !pEnumPf) return;

    /* PAGE_NOACCESS manifest & payload filter strings must return ERROR_INVALID_PARAMETER without crashing */
    CHECK(pLoad((WCHAR *)pp->noacc) == ERROR_INVALID_PARAMETER, "TdhLoadManifest(NOACCESS) -> INVALID_PARAMETER");
    CHECK(pUnload((WCHAR *)pp->noacc) == ERROR_INVALID_PARAMETER, "TdhUnloadManifest(NOACCESS) -> INVALID_PARAMETER");

    /* Long >32768-WCHAR path must not be rejected with INVALID_PARAMETER as truncated */
    {
        size_t n = 34000;
        WCHAR *long_p = (WCHAR *)calloc(n + 1, sizeof(WCHAR));
        CHECK(long_p != NULL, "alloc long tdh manifest path");
        if (long_p) {
            long_p[0] = L'C'; long_p[1] = L':'; long_p[2] = L'\\';
            for (size_t i = 3; i < n; i++) long_p[i] = L'a';
            long_p[n] = 0;
            ULONG r = pLoad(long_p);
            CHECK(r != ERROR_INVALID_PARAMETER, "TdhLoadManifest(>32768 WCHAR) passes string probe");
            free(long_p);
        }
    }

    /* Payload filter predicate with PAGE_NOACCESS FieldName / Value */
    {
        GUID g = { 0x14401111, 0x2222, 0x3333, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        EV_DESC ed;
        memset(&ed, 0, sizeof(ed));
        ed.Id = 1;
        void *flt = NULL;
        PRED_DESC bad1 = { (WCHAR *)pp->noacc, 0, L"val" };
        PRED_DESC bad2 = { L"field", 0, (WCHAR *)pp->noacc };
        CHECK(pCreatePf(&g, &ed, FALSE, 1, &bad1, &flt) == ERROR_INVALID_PARAMETER, "TdhCreatePayloadFilter(NOACCESS FieldName)");
        CHECK(pCreatePf(&g, &ed, FALSE, 1, &bad2, &flt) == ERROR_INVALID_PARAMETER, "TdhCreatePayloadFilter(NOACCESS Value)");

        PRED_DESC okp = { L"FieldA", 0, L"ValueA" };
        CHECK(pCreatePf(&g, &ed, FALSE, 1, &okp, &flt) == ERROR_SUCCESS && flt != NULL, "TdhCreatePayloadFilter valid");
        if (flt) CHECK(pDeletePf(&flt) == ERROR_SUCCESS, "TdhDeletePayloadFilter valid");
    }

    /* Exercise wevt_read_reg_path with a large REG_SZ (64 KiB) under HKLM WINEVT\Publishers */
    {
        HKEY hk = NULL;
        const WCHAR *sub = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers\\{14401440-1111-2222-3333-444455556666}";
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
            size_t chars = 32768;
            WCHAR *big = (WCHAR *)calloc(chars + 1, sizeof(WCHAR));
            if (big) {
                big[0] = L'C'; big[1] = L':'; big[2] = L'\\';
                for (size_t i = 3; i < chars; i++) big[i] = L'x';
                big[chars] = 0;
                RegSetValueExW(hk, L"ResourceFileName", 0, REG_SZ, (const BYTE *)big, (DWORD)((chars + 1) * sizeof(WCHAR)));
                free(big);
            }
            RegCloseKey(hk);

            GUID g = { 0x14401440, 0x1111, 0x2222, { 0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x66 } };
            ULONG bsz = 0;
            ULONG r = pEnumPf(&g, 0 /* EventKeywordInformation */, NULL, &bsz);
            CHECK(r == ERROR_NOT_FOUND || r == ERROR_INSUFFICIENT_BUFFER || r == ERROR_SUCCESS,
                  "TdhEnumerateProviderFieldInformation handles large REG_SZ cleanly");
            RegDeleteKeyW(HKEY_LOCAL_MACHINE, sub);
        }
    }
}

/* ============================================================================
 * 4. H33-UNIFY-04: tapi32 / credui / apphelp (+ H33-SC-09) / comctl32 / toolbar
 * ============================================================================ */
static void CALLBACK dummy_line_cb(DWORD a, DWORD b, DWORD_PTR c, DWORD_PTR d, DWORD_PTR e, DWORD_PTR f)
{
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f;
}

static void test_tapi32(const PagePair *pp)
{
    typedef LONG (WINAPI *li_a_t)(DWORD *, HINSTANCE, void *, const char *, DWORD *);
    typedef LONG (WINAPI *li_exw_t)(DWORD *, HINSTANCE, void *, const WCHAR *, DWORD *, DWORD *, void *);
    typedef LONG (WINAPI *ls_t)(DWORD);
    typedef LONG (WINAPI *rmc_a_t)(const char *, const char *, const char *, const char *);

    HMODULE htapi = LoadLibraryA("tapi32.dll");
    CHECK(htapi != NULL, "LoadLibrary(tapi32.dll)");
    if (!htapi) return;

    li_a_t pInitA = (li_a_t)(void *)GetProcAddress(htapi, "lineInitialize");
    li_exw_t pInitExW = (li_exw_t)(void *)GetProcAddress(htapi, "lineInitializeExW");
    ls_t pShut = (ls_t)(void *)GetProcAddress(htapi, "lineShutdown");
    rmc_a_t pRmcA = (rmc_a_t)(void *)GetProcAddress(htapi, "tapiRequestMakeCallA");
    CHECK(pInitA && pInitExW && pShut && pRmcA, "Resolve tapi32 exports");
    if (!pInitA || !pInitExW || !pShut || !pRmcA) return;

    DWORD hApp = 0, nDevs = 0, apiVer = 0x00020002u;
    DWORD params[16];
    memset(params, 0, sizeof(params));
    params[0] = sizeof(params);
    params[3] = 1u; /* LINEINITIALIZEEXOPTION_USEHIDDENWINDOW */

    CHECK(pInitA(&hApp, GetModuleHandleA(NULL), (void *)dummy_line_cb, (const char *)pp->noacc, &nDevs) == (LONG)0x80000035u,
          "lineInitialize(NOACCESS app_name) -> LINEERR_INVALPOINTER");
    CHECK(pInitExW(&hApp, GetModuleHandleA(NULL), (void *)dummy_line_cb, (const WCHAR *)pp->noacc, &nDevs, &apiVer, params) == (LONG)0x80000035u,
          "lineInitializeExW(NOACCESS app_name) -> LINEERR_INVALPOINTER");
    CHECK(pRmcA((const char *)pp->noacc, NULL, NULL, NULL) == -4 /* TAPIERR_INVALDESTADDRESS */,
          "tapiRequestMakeCallA(NOACCESS dest) -> TAPIERR_INVALDESTADDRESS");

    /* Long (>512-char) app_name must succeed (artificial 512 cap removed) */
    char long_a[1025];
    memset(long_a, 'T', 1024);
    long_a[1024] = '\0';
    CHECK(pInitA(&hApp, GetModuleHandleA(NULL), (void *)dummy_line_cb, long_a, &nDevs) == 0 && hApp != 0,
          "lineInitialize(>512-char app_name) succeeds");
    if (hApp) pShut(hApp);

    WCHAR long_w[1025];
    for (int i = 0; i < 1024; i++) long_w[i] = L'W';
    long_w[1024] = 0;
    hApp = 0; apiVer = 0x00020002u;
    CHECK(pInitExW(&hApp, GetModuleHandleA(NULL), (void *)dummy_line_cb, long_w, &nDevs, &apiVer, params) == 0 && hApp != 0,
          "lineInitializeExW(>512-char app_name) succeeds");
    if (hApp) pShut(hApp);
}

static void test_credui(const PagePair *pp)
{
    typedef DWORD (WINAPI *parse_a_t)(const char *, char *, ULONG, char *, ULONG);
    typedef DWORD (WINAPI *parse_w_t)(const WCHAR *, WCHAR *, ULONG, WCHAR *, ULONG);

    HMODULE hcred = LoadLibraryA("credui.dll");
    CHECK(hcred != NULL, "LoadLibrary(credui.dll)");
    if (!hcred) return;

    parse_a_t pParseA = (parse_a_t)(void *)GetProcAddress(hcred, "CredUIParseUserNameA");
    parse_w_t pParseW = (parse_w_t)(void *)GetProcAddress(hcred, "CredUIParseUserNameW");
    CHECK(pParseA && pParseW, "Resolve CredUIParseUserNameA/W");
    if (!pParseA || !pParseW) return;

    char ua[1600], da[256];
    WCHAR uw[1600], dw[256];
    CHECK(pParseA((const char *)pp->noacc, ua, sizeof(ua), da, sizeof(da)) == ERROR_INVALID_PARAMETER,
          "CredUIParseUserNameA(NOACCESS) -> INVALID_PARAMETER");
    CHECK(pParseW((const WCHAR *)pp->noacc, uw, 1600, dw, 256) == ERROR_INVALID_PARAMETER,
          "CredUIParseUserNameW(NOACCESS) -> INVALID_PARAMETER");

    /* Valid ANSI parse & long (>1024-char) username round-trip */
    CHECK(pParseA("DOM\\alice", ua, sizeof(ua), da, sizeof(da)) == ERROR_SUCCESS &&
          strcmp(da, "DOM") == 0 && strcmp(ua, "alice") == 0,
          "CredUIParseUserNameA valid DOM\\alice");

    char long_in[1300];
    memcpy(long_in, "CORP\\", 5);
    memset(long_in + 5, 'u', 1200);
    long_in[1205] = '\0';
    CHECK(pParseA(long_in, ua, sizeof(ua), da, sizeof(da)) == ERROR_SUCCESS &&
          strcmp(da, "CORP") == 0 && strlen(ua) == 1200,
          "CredUIParseUserNameA(>1024-char) succeeds");
}

static void test_apphelp(const PagePair *pp)
{
    typedef LPWSTR (WINAPI *sdb_dup_t)(LPCWSTR);
    typedef BOOL (WINAPI *sdb_rep_t)(LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, DWORD);

    HMODULE hah = LoadLibraryA("apphelp.dll");
    CHECK(hah != NULL, "LoadLibrary(apphelp.dll)");
    if (!hah) return;

    sdb_dup_t pDup = (sdb_dup_t)(void *)GetProcAddress(hah, "SdbStringDuplicate");
    sdb_rep_t pRep = (sdb_rep_t)(void *)GetProcAddress(hah, "SdbStringReplace");
    CHECK(pDup && pRep, "Resolve SdbStringDuplicate/SdbStringReplace");
    if (!pDup || !pRep) return;

    CHECK(pDup((LPCWSTR)pp->noacc) == NULL, "SdbStringDuplicate(NOACCESS) -> NULL");
    WCHAR dst_small[32];
    CHECK(pRep((LPCWSTR)pp->noacc, L"a", L"b", dst_small, 32) == FALSE, "SdbStringReplace(NOACCESS src) -> FALSE");
    CHECK(pRep(L"abc", (LPCWSTR)pp->noacc, L"b", dst_small, 32) == FALSE, "SdbStringReplace(NOACCESS old) -> FALSE");
    CHECK(pRep(L"abc", L"a", (LPCWSTR)pp->noacc, dst_small, 32) == FALSE, "SdbStringReplace(NOACCESS new) -> FALSE");

    /* >65536-WCHAR SdbStringDuplicate (artificial 65536 cap removed) */
    {
        size_t n = 70000;
        WCHAR *src = (WCHAR *)calloc(n + 1, sizeof(WCHAR));
        CHECK(src != NULL, "alloc 70k WCHAR");
        if (src) {
            for (size_t i = 0; i < n; i++) src[i] = L'Z';
            src[n] = 0;
            LPWSTR dup = pDup(src);
            CHECK(dup != NULL && wcslen(dup) == n && dup[0] == L'Z' && dup[n - 1] == L'Z',
                  "SdbStringDuplicate(>65536 WCHAR) succeeds");
            if (dup) HeapFree(GetProcessHeap(), 0, dup);
            free(src);
        }
    }

    /* H33-SC-09: SdbStringReplace output > MAX_REPLACE_CHARS (1,048,576 WCHARs) */
    {
        /* 110,000 'a's replaced with 10 'b's each = 1,100,000 WCHARs (> 1,048,576) */
        size_t n_in = 110000;
        size_t n_out = n_in * 10;
        WCHAR *src = (WCHAR *)calloc(n_in + 1, sizeof(WCHAR));
        WCHAR *dst = (WCHAR *)calloc(n_out + 2, sizeof(WCHAR));
        CHECK(src != NULL && dst != NULL, "alloc >1M WCHAR replace buffers");
        if (src && dst) {
            for (size_t i = 0; i < n_in; i++) src[i] = L'a';
            src[n_in] = 0;
            BOOL ok = pRep(src, L"a", L"bbbbbbbbbb", dst, (DWORD)(n_out + 2));
            CHECK(ok == TRUE && dst[0] == L'b' && dst[n_out - 1] == L'b' && dst[n_out] == 0,
                  "SdbStringReplace(>1048576 WCHAR output, H33-SC-09) succeeds");
        }
        free(src);
        free(dst);
    }
}

static void test_comctl32_toolbar(const PagePair *pp)
{
    typedef void *(WINAPI *il_load_a_t)(HINSTANCE, const char *, int, int, COLORREF, UINT, UINT);
    typedef BOOL (WINAPI *icce_t)(const INITCOMMONCONTROLSEX *);

    HMODULE hcc = LoadLibraryA("comctl32.dll");
    CHECK(hcc != NULL, "LoadLibrary(comctl32.dll)");
    if (!hcc) return;

    il_load_a_t pIlLoadA = (il_load_a_t)(void *)GetProcAddress(hcc, "ImageList_LoadImageA");
    icce_t pIcce = (icce_t)(void *)GetProcAddress(hcc, "InitCommonControlsEx");
    CHECK(pIlLoadA && pIcce, "Resolve comctl32 exports");
    if (!pIlLoadA || !pIcce) return;

    CHECK(pIlLoadA(NULL, (const char *)pp->noacc, 16, 1, 0, IMAGE_BITMAP, 0) == NULL,
          "ImageList_LoadImageA(NOACCESS) -> NULL");

    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_BAR_CLASSES | ICC_USEREX_CLASSES };
    pIcce(&icc);

    HWND htb = CreateWindowExW(0, L"ToolbarWindow32", NULL, WS_POPUP, 0, 0, 200, 40, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(htb != NULL, "CreateWindowExW(ToolbarWindow32)");
    if (htb) {
        SendMessageW(htb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
        CHECK(SendMessageA(htb, TB_ADDSTRINGA, 0, (LPARAM)pp->noacc) == -1, "TB_ADDSTRINGA(NOACCESS) -> -1");
        CHECK(SendMessageW(htb, TB_ADDSTRINGW, 0, (LPARAM)pp->noacc) == -1, "TB_ADDSTRINGW(NOACCESS) -> -1");

        TBBUTTON btn;
        memset(&btn, 0, sizeof(btn));
        btn.idCommand = 101;
        btn.fsState = TBSTATE_ENABLED;
        btn.fsStyle = BTNS_BUTTON;
        btn.iString = (INT_PTR)pp->noacc;
        CHECK(SendMessageW(htb, TB_ADDBUTTONSW, 1, (LPARAM)&btn) == TRUE, "TB_ADDBUTTONSW(NOACCESS iString) does not crash");

        btn.idCommand = 102;
        btn.iString = (INT_PTR)L"ValidBtn";
        CHECK(SendMessageW(htb, TB_ADDBUTTONSW, 1, (LPARAM)&btn) == TRUE, "TB_ADDBUTTONSW(valid iString)");
        WCHAR txt[64] = {0};
        LRESULT got = SendMessageW(htb, TB_GETBUTTONTEXTW, 102, (LPARAM)txt);
        CHECK(got == 8 && wcscmp(txt, L"ValidBtn") == 0, "TB_GETBUTTONTEXTW matches ValidBtn");
        DestroyWindow(htb);
    }

    HWND hcbe = CreateWindowExW(0, L"ComboBoxEx32", NULL, WS_POPUP, 0, 0, 200, 120, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hcbe != NULL, "CreateWindowExW(ComboBoxEx32)");
    if (hcbe) {
        COMBOBOXEXITEMW cbiw;
        memset(&cbiw, 0, sizeof(cbiw));
        cbiw.mask = CBEIF_TEXT;
        cbiw.iItem = -1;
        cbiw.pszText = (LPWSTR)pp->noacc;
        SendMessageW(hcbe, CBEM_INSERTITEMW, 0, (LPARAM)&cbiw);

        COMBOBOXEXITEMA cbia;
        memset(&cbia, 0, sizeof(cbia));
        cbia.mask = CBEIF_TEXT;
        cbia.iItem = -1;
        cbia.pszText = (LPSTR)pp->noacc;
        SendMessageA(hcbe, CBEM_INSERTITEMA, 0, (LPARAM)&cbia);
        CHECK(1, "ComboBoxEx32 CBEM_INSERTITEMA/W(NOACCESS) survived");
        DestroyWindow(hcbe);
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    PagePair pp = alloc_page_pair();
    if (pp.rw && pp.noacc) {
        test_wire_unmarshal(&pp);
        test_usrmarshal_clipformat(&pp);
        test_tdh(&pp);
        test_tapi32(&pp);
        test_credui(&pp);
        test_apphelp(&pp);
        test_comctl32_toolbar(&pp);
        VirtualFree(pp.rw, 0, MEM_RELEASE);
    }

    if (veh) RemoveVectoredExceptionHandler(veh);
    printf("test_h33_p1_wire_str_tdh_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H33_P1_WIRE_STR_TDH_1440 OK\n");
    return g_fail == 0 ? 0 : 1;
}
