/* Regression test for Bug Hunt 83 Domain 2 Part A:
 *   - H83-AV-01 (P0): Fault-safe tt_peek_copy + tt::try_vec_grow across user32_ext, qmgr,
 *     ndr_ext, esent, dplay, mpr, winscard, wpcap, ws2_32_ws1, gdi_ddi_local_ext, gdi,
 *     gdiplus, p4_tail_w4, snmp_net_ext, rasapi32, usp10.
 *   - H83-AV-03 (P0): Guarded -fno-exceptions allocs + i386 size_t wrap + fault-safe peek/poke
 *     across user32_ui_ext, etw, p2_inst_ext, normaliz, credui, p2_web_script_classes.
 *   - H83-AV-07 (P2): gdi CreatePenIndirect & esent JetGetBookmark fault-safe peek/poke.
 *   - H83-PRF-05 (P2): gdi CreateBrushIndirect 0-spill/0-canary tail-call dispatch parity.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. user32_ext: CreateAcceleratorTableW / CopyAcceleratorTableW ---- */
static void test_user32_ext(void *na_page)
{
    ACCEL acc[2] = {
        { FVIRTKEY | FCONTROL, 'C', 101 },
        { FVIRTKEY | FALT | 0x80, 'X', 102 }
    };
    HACCEL h = CreateAcceleratorTableW(acc, 2);
    CHECK(h != NULL, "CreateAcceleratorTableW valid err=%lu", (unsigned long)GetLastError());
    if (h) {
        ACCEL out[2] = {{0}};
        int n = CopyAcceleratorTableW(h, out, 2);
        CHECK(n == 2 && out[0].cmd == 101 && out[1].cmd == 102 && (out[1].fVirt & 0x80) == 0,
              "CopyAcceleratorTableW n=%d cmds=%u,%u fVirt=0x%x", n, out[0].cmd, out[1].cmd, out[1].fVirt);
        CHECK(DestroyAcceleratorTable(h), "DestroyAcceleratorTable");
    }
    SetLastError(0);
    CHECK(CreateAcceleratorTableW((ACCEL *)na_page, 2) == NULL && GetLastError() == ERROR_NOACCESS,
          "CreateAcceleratorTableW(na_page) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(CreateAcceleratorTableW(acc, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateAcceleratorTableW(n=0) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(CreateAcceleratorTableW(acc, 32768) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateAcceleratorTableW(n=32768) err=%lu", (unsigned long)GetLastError());
}

/* ---- 2. gdi: CreatePenIndirect, ExtCreatePen, CreateBrushIndirect ---- */
static void test_gdi(void *na_page)
{
    LOGPEN lp = { PS_SOLID, { 2, 0 }, RGB(10, 20, 30) };
    HPEN hp = CreatePenIndirect(&lp);
    CHECK(hp != NULL, "CreatePenIndirect valid");
    if (hp) DeleteObject(hp);
    CHECK(CreatePenIndirect((const LOGPEN *)na_page) == NULL, "CreatePenIndirect(na_page)");
    CHECK(CreatePenIndirect(NULL) == NULL, "CreatePenIndirect(NULL)");
    CHECK(CreatePenIndirect((const LOGPEN *)(uintptr_t)-4) == NULL, "CreatePenIndirect(wrap)");

    LOGBRUSH lb = { BS_SOLID, RGB(40, 50, 60), 0 };
    DWORD ustyle[2] = { 4, 2 };
    HPEN ep = ExtCreatePen(PS_GEOMETRIC | PS_USERSTYLE, 2, &lb, 2, ustyle);
    CHECK(ep != NULL, "ExtCreatePen PS_USERSTYLE valid err=%lu", (unsigned long)GetLastError());
    if (ep) DeleteObject(ep);
    CHECK(ExtCreatePen(PS_GEOMETRIC | PS_USERSTYLE, 2, (const LOGBRUSH *)na_page, 2, ustyle) == NULL,
          "ExtCreatePen(na lb)");
    CHECK(ExtCreatePen(PS_GEOMETRIC | PS_USERSTYLE, 2, &lb, 2, (const DWORD *)na_page) == NULL,
          "ExtCreatePen(na ustyle)");
    DWORD bad_u[2] = { 0, 0 };
    CHECK(ExtCreatePen(PS_GEOMETRIC | PS_USERSTYLE, 2, &lb, 2, bad_u) == NULL,
          "ExtCreatePen(all zero ustyle)");

    /* CreateBrushIndirect (H83-PRF-05) */
    HBRUSH b0 = CreateBrushIndirect(&lb);
    CHECK(b0 != NULL, "CreateBrushIndirect BS_SOLID");
    if (b0) DeleteObject(b0);

    LOGBRUSH lb_null = { BS_NULL, 0, 0 };
    HBRUSH b1 = CreateBrushIndirect(&lb_null);
    CHECK(b1 != NULL && b1 == (HBRUSH)GetStockObject(NULL_BRUSH), "CreateBrushIndirect BS_NULL -> stock");

    LOGBRUSH lb_hatch = { BS_HATCHED, RGB(1, 2, 3), HS_CROSS };
    HBRUSH b2 = CreateBrushIndirect(&lb_hatch);
    CHECK(b2 != NULL, "CreateBrushIndirect BS_HATCHED");
    if (b2) DeleteObject(b2);

    LOGBRUSH lb_bad = { 99, 0, 0 };
    SetLastError(0);
    CHECK(CreateBrushIndirect(&lb_bad) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateBrushIndirect invalid style err=%lu", (unsigned long)GetLastError());
    CHECK(CreateBrushIndirect((const LOGBRUSH *)na_page) == NULL, "CreateBrushIndirect(na_page)");
}

/* ---- 3. gdi_ddi_local_ext: EngCreatePalette / EngDeletePalette ---- */
static void test_gdi_ddi(void *na_page)
{
    HMODULE hm = LoadLibraryA("gdi32.dll");
    if (!hm) return;
    typedef HANDLE (WINAPI *ecp_t)(ULONG, ULONG, const ULONG *, ULONG, ULONG, ULONG);
    typedef BOOL (WINAPI *edp_t)(HANDLE);
    ecp_t pEcp = (ecp_t)(void *)GetProcAddress(hm, "EngCreatePalette");
    edp_t pEdp = (edp_t)(void *)GetProcAddress(hm, "EngDeletePalette");
    if (!pEcp || !pEdp) return;
    ULONG cols[2] = { 0x00112233, 0x00445566 };
    HANDLE h = pEcp(1 /* PAL_INDEXED */, 2, cols, 0, 0, 0);
    CHECK(h != NULL, "EngCreatePalette valid");
    if (h) CHECK(pEdp(h), "EngDeletePalette");
    /* Unreadable / huge cColors must not crash or leak */
    HANDLE h2 = pEcp(1, 2, (const ULONG *)na_page, 0, 0, 0);
    if (h2) pEdp(h2);
    HANDLE h3 = pEcp(1, 0x7FFFFFFFu, (const ULONG *)na_page, 0, 0, 0);
    if (h3) pEdp(h3);
}

/* ---- 4. gdiplus: GdipSetImagePalette / GdipGetImagePalette ---- */
static void test_gdiplus(void *na_page)
{
    HMODULE hm = LoadLibraryA("gdiplus.dll");
    CHECK(hm != NULL, "LoadLibrary(gdiplus.dll)");
    if (!hm) return;
    typedef struct { UINT32 ver; void *cb; BOOL no_bg; BOOL no_codecs; } gsi_t;
    typedef int (WINAPI *start_t)(ULONG_PTR *, const gsi_t *, void *);
    typedef void (WINAPI *stop_t)(ULONG_PTR);
    typedef int (WINAPI *create_t)(INT, INT, INT, INT, BYTE *, void **);
    typedef int (WINAPI *disp_t)(void *);
    typedef int (WINAPI *setp_t)(void *, const UINT *);
    typedef int (WINAPI *getp_t)(void *, UINT *, INT);
    start_t pStart = (start_t)(void *)GetProcAddress(hm, "GdiplusStartup");
    stop_t pStop = (stop_t)(void *)GetProcAddress(hm, "GdiplusShutdown");
    create_t pCreate = (create_t)(void *)GetProcAddress(hm, "GdipCreateBitmapFromScan0");
    disp_t pDisp = (disp_t)(void *)GetProcAddress(hm, "GdipDisposeImage");
    setp_t pSetP = (setp_t)(void *)GetProcAddress(hm, "GdipSetImagePalette");
    getp_t pGetP = (getp_t)(void *)GetProcAddress(hm, "GdipGetImagePalette");
    if (!pStart || !pStop || !pCreate || !pDisp || !pSetP || !pGetP) return;
    ULONG_PTR tok = 0;
    gsi_t si = { 1, NULL, FALSE, FALSE };
    if (pStart(&tok, &si, NULL) != 0) return;
    void *bmp = NULL;
    if (pCreate(4, 4, 0, 0x30803 /* PixelFormat8bppIndexed */, NULL, &bmp) == 0 && bmp) {
        UINT pal[6] = { 0, 4, 0xFF000000u, 0xFFFF0000u, 0xFF00FF00u, 0xFF0000FFu };
        CHECK(pSetP(bmp, pal) == 0, "GdipSetImagePalette valid");
        UINT out[6] = {0};
        CHECK(pGetP(bmp, out, (INT)sizeof(out)) == 0 && out[1] == 4 && out[3] == 0xFFFF0000u,
              "GdipGetImagePalette roundtrip cnt=%u c1=0x%x", out[1], out[3]);
        CHECK(pSetP(bmp, (const UINT *)na_page) == 2 /* InvalidParameter */, "GdipSetImagePalette(na_page)");
        pDisp(bmp);
    }
    pStop(tok);
}

/* ---- 5. esent: JetCreateIndexW/A, JetGetBookmark, JetGotoBookmark ---- */
static void test_esent(void *na_page)
{
    HMODULE hm = LoadLibraryA("esent.dll");
    CHECK(hm != NULL, "LoadLibrary(esent.dll)");
    if (!hm) return;
    typedef LONG (WINAPI *ci_t)(ULONG_PTR *, const WCHAR *);
    typedef LONG (WINAPI *init_t)(ULONG_PTR *);
    typedef LONG (WINAPI *term_t)(ULONG_PTR);
    typedef LONG (WINAPI *bs_t)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
    typedef LONG (WINAPI *es_t)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *cdb_t)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
    typedef LONG (WINAPI *ct_t)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *ac_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, const void *, const void *, ULONG, ULONG *);
    typedef LONG (WINAPI *cixw_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, ULONG, const WCHAR *, ULONG, ULONG);
    typedef LONG (WINAPI *cixa_t)(ULONG_PTR, ULONG_PTR, const char *, ULONG, const char *, ULONG, ULONG);
    typedef LONG (WINAPI *pu_t)(ULONG_PTR, ULONG_PTR, ULONG);
    typedef LONG (WINAPI *sc_t)(ULONG_PTR, ULONG_PTR, ULONG, const void *, ULONG, ULONG, void *);
    typedef LONG (WINAPI *up_t)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *);
    typedef LONG (WINAPI *mv_t)(ULONG_PTR, ULONG_PTR, LONG, ULONG);
    typedef LONG (WINAPI *gbm_t)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *);
    typedef LONG (WINAPI *goto_t)(ULONG_PTR, ULONG_PTR, void *, ULONG);
    ci_t pCI = (ci_t)(void *)GetProcAddress(hm, "JetCreateInstanceW");
    init_t pInit = (init_t)(void *)GetProcAddress(hm, "JetInit");
    term_t pTerm = (term_t)(void *)GetProcAddress(hm, "JetTerm");
    bs_t pBS = (bs_t)(void *)GetProcAddress(hm, "JetBeginSessionW");
    es_t pES = (es_t)(void *)GetProcAddress(hm, "JetEndSession");
    cdb_t pCDB = (cdb_t)(void *)GetProcAddress(hm, "JetCreateDatabaseW");
    ct_t pCT = (ct_t)(void *)GetProcAddress(hm, "JetCreateTableW");
    ac_t pAC = (ac_t)(void *)GetProcAddress(hm, "JetAddColumnW");
    cixw_t pCIxW = (cixw_t)(void *)GetProcAddress(hm, "JetCreateIndexW");
    cixa_t pCIxA = (cixa_t)(void *)GetProcAddress(hm, "JetCreateIndexA");
    pu_t pPU = (pu_t)(void *)GetProcAddress(hm, "JetPrepareUpdate");
    sc_t pSC = (sc_t)(void *)GetProcAddress(hm, "JetSetColumn");
    up_t pUp = (up_t)(void *)GetProcAddress(hm, "JetUpdate");
    mv_t pMv = (mv_t)(void *)GetProcAddress(hm, "JetMove");
    gbm_t pGBM = (gbm_t)(void *)GetProcAddress(hm, "JetGetBookmark");
    goto_t pGoto = (goto_t)(void *)GetProcAddress(hm, "JetGotoBookmark");
    if (!pCI || !pInit || !pTerm || !pBS || !pES || !pCDB || !pCT || !pAC || !pCIxW || !pCIxA ||
        !pPU || !pSC || !pUp || !pMv || !pGBM || !pGoto) return;

    ULONG_PTR inst = 0, ses = 0, tbl = 0;
    ULONG dbid = 0, colid = 0;
    WCHAR tmpdir[MAX_PATH] = {0}, dbpath[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(dbpath, L"%sh83_av1_%lu.edb", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(dbpath);
    CHECK(pCI(&inst, L"h83_inst") == 0 && pInit(&inst) == 0, "JetCreateInstance/Init");
    if (inst && pBS(inst, &ses, NULL, NULL) == 0) {
        if (pCDB(ses, dbpath, NULL, &dbid, 0) == 0 && pCT(ses, dbid, L"T1", 1, 80, &tbl) == 0) {
            struct { ULONG cb; ULONG colid; ULONG coltyp; WORD country; WORD langid; WORD cp; WORD collate; ULONG cbMax; ULONG grbit; } cd = {
                sizeof(cd), 0, 4 /* JET_coltypLong */, 0, 0, 0, 0, 4, 0
            };
            CHECK(pAC(ses, tbl, L"id", &cd, NULL, 0, &colid) == 0, "JetAddColumnW");
            static const WCHAR kw[] = L"+id\0";
            CHECK(pCIxW(ses, tbl, L"idx_w", 0, kw, (ULONG)sizeof(kw), 80) == 0, "JetCreateIndexW valid");
            CHECK(pCIxW(ses, tbl, L"idx_bad", 0, (const WCHAR *)na_page, 16, 80) != 0, "JetCreateIndexW(na)");
            static const char ka[] = "+id\0";
            CHECK(pCIxA(ses, tbl, "idx_a", 0, ka, (ULONG)sizeof(ka), 80) == 0, "JetCreateIndexA valid");
            CHECK(pCIxA(ses, tbl, "idx_abad", 0, (const char *)na_page, 16, 80) != 0, "JetCreateIndexA(na)");

            LONG val = 42;
            CHECK(pPU(ses, tbl, 0) == 0 && pSC(ses, tbl, colid, &val, sizeof(val), 0, NULL) == 0 &&
                  pUp(ses, tbl, NULL, 0, NULL) == 0 && pMv(ses, tbl, (LONG)0x80000000 /* JET_MoveFirst */, 0) == 0,
                  "ESE insert+move");
            BYTE bm[64] = {0};
            ULONG bmlen = 0;
            CHECK(pGBM(ses, tbl, bm, sizeof(bm), &bmlen) == 0 && bmlen > 0, "JetGetBookmark valid len=%lu", (unsigned long)bmlen);
            CHECK(pGBM(ses, tbl, na_page, 64, &bmlen) != 0, "JetGetBookmark(na buf)");
            CHECK(pGBM(ses, tbl, bm, sizeof(bm), (ULONG *)na_page) != 0, "JetGetBookmark(na actual)");
            CHECK(pGoto(ses, tbl, bm, bmlen) == 0, "JetGotoBookmark valid");
            CHECK(pGoto(ses, tbl, na_page, 8) != 0, "JetGotoBookmark(na)");
        }
        pES(ses, 0);
    }
    if (inst) pTerm(inst);
    DeleteFileW(dbpath);
}

/* ---- 6. mpr: WNetCachePassword / WNetGetCachedPassword / WNetRemoveCachedPassword ---- */
static void test_mpr(void *na_page)
{
    HMODULE hm = LoadLibraryA("mpr.dll");
    CHECK(hm != NULL, "LoadLibrary(mpr.dll)");
    if (!hm) return;
    typedef DWORD (WINAPI *cp_t)(LPSTR, WORD, LPSTR, WORD, BYTE, WORD);
    typedef DWORD (WINAPI *gp_t)(LPSTR, WORD, LPSTR, WORD *, BYTE);
    typedef UINT (WINAPI *rp_t)(LPSTR, WORD, BYTE);
    cp_t pCP = (cp_t)(void *)GetProcAddress(hm, "WNetCachePassword");
    gp_t pGP = (gp_t)(void *)GetProcAddress(hm, "WNetGetCachedPassword");
    rp_t pRP = (rp_t)(void *)GetProcAddress(hm, "WNetRemoveCachedPassword");
    if (!pCP || !pGP || !pRP) return;

    char res[] = "h83_res";
    char pw[] = "s3cr3t";
    CHECK(pCP(res, (WORD)strlen(res), pw, (WORD)strlen(pw), 1, 0) == 0, "WNetCachePassword valid");
    CHECK(pCP((LPSTR)na_page, 4, pw, 6, 1, 0) != 0, "WNetCachePassword(na res)");
    CHECK(pCP(res, 7, (LPSTR)na_page, 4, 1, 0) != 0, "WNetCachePassword(na pw)");

    char got[32] = {0};
    WORD glen = sizeof(got);
    CHECK(pGP(res, (WORD)strlen(res), got, &glen, 1) == 0 && glen == 6 && memcmp(got, pw, 6) == 0,
          "WNetGetCachedPassword roundtrip glen=%u", (unsigned)glen);
    WORD small_len = 2;
    CHECK(pGP(res, (WORD)strlen(res), got, &small_len, 1) == ERROR_MORE_DATA && small_len == 6,
          "WNetGetCachedPassword MORE_DATA len=%u", (unsigned)small_len);
    CHECK(pGP((LPSTR)na_page, 4, got, &glen, 1) != 0, "WNetGetCachedPassword(na res)");
    CHECK(pRP((LPSTR)na_page, 4, 1) != 0, "WNetRemoveCachedPassword(na res)");
    CHECK(pRP(res, (WORD)strlen(res), 1) == 0, "WNetRemoveCachedPassword valid");
}

/* ---- 7. winscard: SCardIntroduceCardTypeW ---- */
static void test_winscard(void *na_page)
{
    HMODULE hm = LoadLibraryA("winscard.dll");
    CHECK(hm != NULL, "LoadLibrary(winscard.dll)");
    if (!hm) return;
    typedef LONG (WINAPI *est_t)(DWORD, const void *, const void *, ULONG_PTR *);
    typedef LONG (WINAPI *rel_t)(ULONG_PTR);
    typedef LONG (WINAPI *intro_t)(ULONG_PTR, LPCWSTR, const GUID *, const GUID *, DWORD, const BYTE *, const BYTE *, DWORD);
    typedef LONG (WINAPI *forg_t)(ULONG_PTR, LPCWSTR);
    est_t pEst = (est_t)(void *)GetProcAddress(hm, "SCardEstablishContext");
    rel_t pRel = (rel_t)(void *)GetProcAddress(hm, "SCardReleaseContext");
    intro_t pIntro = (intro_t)(void *)GetProcAddress(hm, "SCardIntroduceCardTypeW");
    forg_t pForg = (forg_t)(void *)GetProcAddress(hm, "SCardForgetCardTypeW");
    if (!pEst || !pRel || !pIntro || !pForg) return;
    ULONG_PTR ctx = 0;
    if (pEst(0, NULL, NULL, &ctx) != 0) return;
    GUID g = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
    BYTE atr[4] = { 0x3B, 0x00, 0x11, 0x22 };
    CHECK(pIntro(ctx, L"H83TestCard", &g, &g, 1, atr, NULL, 4) == 0, "SCardIntroduceCardTypeW valid");
    CHECK(pIntro(ctx, L"H83Bad1", (const GUID *)na_page, NULL, 0, atr, NULL, 4) != 0, "SCardIntroduceCardTypeW(na prov)");
    CHECK(pIntro(ctx, L"H83Bad2", NULL, (const GUID *)na_page, 1, atr, NULL, 4) != 0, "SCardIntroduceCardTypeW(na ifaces)");
    CHECK(pIntro(ctx, L"H83Bad3", NULL, NULL, 0, (const BYTE *)na_page, NULL, 4) != 0, "SCardIntroduceCardTypeW(na atr)");
    CHECK(pIntro(ctx, L"H83Bad4", NULL, &g, 0x7FFFFFFFu, atr, NULL, 4) != 0, "SCardIntroduceCardTypeW(huge iface cnt)");
    pForg(ctx, L"H83TestCard");
    pRel(ctx);
}

/* ---- 8. wpcap: pcap_setfilter / pcap_freecode ---- */
static void test_wpcap(void *na_page)
{
    HMODULE hm = LoadLibraryA("wpcap.dll");
    if (!hm) return;
    typedef struct { uint32_t bf_len; void *bf_insns; } bpf_prog_t;
    typedef void *(__cdecl *open_dead_t)(int, int);
    typedef void (__cdecl *close_t)(void *);
    typedef int (__cdecl *sf_t)(void *, bpf_prog_t *);
    typedef void (__cdecl *fc_t)(bpf_prog_t *);
    open_dead_t pOD = (open_dead_t)(void *)GetProcAddress(hm, "pcap_open_dead");
    close_t pCl = (close_t)(void *)GetProcAddress(hm, "pcap_close");
    sf_t pSF = (sf_t)(void *)GetProcAddress(hm, "pcap_setfilter");
    fc_t pFC = (fc_t)(void *)GetProcAddress(hm, "pcap_freecode");
    if (!pOD || !pCl || !pSF || !pFC) return;
    void *p = pOD(1, 65535);
    CHECK(p != NULL, "pcap_open_dead");
    if (p) {
        uint64_t insn = 0x0000FFFF00000006ull; /* BPF_RET|BPF_K 65535 */
        bpf_prog_t fp = { 1, &insn };
        CHECK(pSF(p, &fp) == 0, "pcap_setfilter valid");
        CHECK(pSF(p, (bpf_prog_t *)na_page) != 0, "pcap_setfilter(na fp)");
        bpf_prog_t bad_fp = { 1, na_page };
        CHECK(pSF(p, &bad_fp) != 0, "pcap_setfilter(na insns)");
        pFC((bpf_prog_t *)na_page); /* must not crash */
        pCl(p);
    }
}

/* ---- 9. ws2_32_ws1: SetServiceW ---- */
static void test_ws2_ws1(void *na_page)
{
    HMODULE hm = LoadLibraryA("mswsock.dll");
    if (!hm) hm = LoadLibraryA("wsock32.dll");
    if (!hm) return;
    typedef INT (WINAPI *ssw_t)(DWORD, DWORD, DWORD, void *, void *, DWORD *);
    ssw_t pSSW = (ssw_t)(void *)GetProcAddress(hm, "SetServiceW");
    if (!pSSW) return;
    typedef struct { DWORD dwAddressType, dwAddressFlags, dwAddressLength, dwPrincipalLength; BYTE *lpAddress; BYTE *lpPrincipal; } sa_t;
    typedef struct { DWORD dwAddressCount; sa_t Addresses[1]; } sas_t;
    typedef struct { ULONG cbSize; BYTE *pBlobData; } blob_t;
    typedef struct {
        GUID *lpServiceType; WCHAR *lpServiceName; WCHAR *lpComment; WCHAR *lpLocale;
        DWORD dwDisplayHint, dwVersion, dwTime; WCHAR *lpMachineName;
        sas_t *lpServiceAddress; blob_t ServiceSpecificInfo;
    } si_t;
    GUID st = { 0xAABBCCDD, 0x1122, 0x3344, { 1,2,3,4,5,6,7,8 } };
    BYTE addr[4] = { 127, 0, 0, 1 }, blob[4] = { 1, 2, 3, 4 };
    sas_t sas = { 1, { { 2, 0, 4, 0, addr, NULL } } };
    si_t si = { &st, (WCHAR *)L"H83Svc", NULL, NULL, 0, 1, 0, NULL, &sas, { 4, blob } };
    DWORD status = 0;
    CHECK(pSSW(12, 1 /* SERVICE_REGISTER */, 0, &si, NULL, &status) == 0, "SetServiceW register valid");
    CHECK(pSSW(12, 2 /* SERVICE_DEREGISTER */, 0, &si, NULL, &status) == 0, "SetServiceW deregister valid");
    si_t bad1 = si; bad1.lpServiceAddress = (sas_t *)na_page;
    CHECK(pSSW(12, 1, 0, &bad1, NULL, &status) == -1, "SetServiceW(na lpServiceAddress)");
    si_t bad2 = si; bad2.ServiceSpecificInfo.pBlobData = (BYTE *)na_page; bad2.ServiceSpecificInfo.cbSize = 64;
    CHECK(pSSW(12, 1, 0, &bad2, NULL, &status) == -1, "SetServiceW(na blob)");
}

/* ---- 10. p4_tail_w4: wiasSetValidListFloat/Guid/Long + wiasWritePropBin ---- */
static void test_wias(void *na_page)
{
    HMODULE hm = LoadLibraryA("wiaservc.dll");
    if (!hm) return;
    typedef HRESULT (WINAPI *svlf_t)(BYTE *, ULONG, ULONG, FLOAT, const FLOAT *);
    typedef HRESULT (WINAPI *svlg_t)(BYTE *, ULONG, ULONG, GUID, const GUID *);
    typedef HRESULT (WINAPI *svll_t)(BYTE *, ULONG, ULONG, LONG, const LONG *);
    typedef HRESULT (WINAPI *wpb_t)(BYTE *, ULONG, LONG, const BYTE *);
    svlf_t pF = (svlf_t)(void *)GetProcAddress(hm, "wiasSetValidListFloat");
    svlg_t pG = (svlg_t)(void *)GetProcAddress(hm, "wiasSetValidListGuid");
    svll_t pL = (svll_t)(void *)GetProcAddress(hm, "wiasSetValidListLong");
    wpb_t pB = (wpb_t)(void *)GetProcAddress(hm, "wiasWritePropBin");
    GUID z = {0};
    if (pF) CHECK(pF(NULL, 1, 2, 1.0f, (const FLOAT *)na_page) == E_INVALIDARG, "wiasSetValidListFloat(na)");
    if (pG) CHECK(pG(NULL, 1, 2, z, (const GUID *)na_page) == E_INVALIDARG, "wiasSetValidListGuid(na)");
    if (pL) CHECK(pL(NULL, 1, 2, 1, (const LONG *)na_page) == E_INVALIDARG, "wiasSetValidListLong(na)");
    if (pB) CHECK(pB(NULL, 1, 8, (const BYTE *)na_page) == E_INVALIDARG, "wiasWritePropBin(na)");
}

/* ---- 11. snmp_net_ext: wsnmp32 + clusapi ---- */
static void test_snmp_clus(void *na_page)
{
    HMODULE hm = LoadLibraryA("wsnmp32.dll");
    if (hm) {
        typedef struct { UINT32 len; BYTE *ptr; } oct_t;
        typedef struct { UINT32 len; UINT32 *ptr; } oid_t;
        typedef DWORD (WINAPI *st_t)(DWORD *, DWORD *, DWORD *, DWORD *, DWORD *);
        typedef DWORD (WINAPI *cl_t)(void);
        typedef HANDLE (WINAPI *cs_t)(HWND, UINT, void *, void *);
        typedef DWORD (WINAPI *xs_t)(HANDLE);
        typedef HANDLE (WINAPI *s2c_t)(HANDLE, const oct_t *);
        typedef DWORD (WINAPI *fc_t)(HANDLE);
        typedef DWORD (WINAPI *reg_t)(HANDLE, HANDLE, HANDLE, HANDLE, const oid_t *, DWORD);
        st_t pSt = (st_t)(void *)GetProcAddress(hm, "SnmpStartup");
        cl_t pCl = (cl_t)(void *)GetProcAddress(hm, "SnmpCleanup");
        cs_t pCS = (cs_t)(void *)GetProcAddress(hm, "SnmpCreateSession");
        xs_t pXS = (xs_t)(void *)GetProcAddress(hm, "SnmpClose");
        s2c_t pS2C = (s2c_t)(void *)GetProcAddress(hm, "SnmpStrToContext");
        fc_t pFC = (fc_t)(void *)GetProcAddress(hm, "SnmpFreeContext");
        reg_t pReg = (reg_t)(void *)GetProcAddress(hm, "SnmpRegister");
        if (pSt && pCl && pCS && pXS && pS2C && pFC && pReg) {
            DWORD a, b, c, d, e;
            if (pSt(&a, &b, &c, &d, &e)) {
                HANDLE s = pCS(NULL, 0, NULL, NULL);
                if (s) {
                    BYTE comm[6] = "public";
                    oct_t ok_oct = { 6, comm };
                    HANDLE hc = pS2C(s, &ok_oct);
                    CHECK(hc != NULL, "SnmpStrToContext valid");
                    if (hc) pFC(hc);
                    CHECK(pS2C(s, (const oct_t *)na_page) == NULL, "SnmpStrToContext(na str)");
                    oct_t bad_oct = { 8, (BYTE *)na_page };
                    CHECK(pS2C(s, &bad_oct) == NULL, "SnmpStrToContext(na ptr)");
                    UINT32 ids[3] = { 1, 3, 6 };
                    oid_t ok_oid = { 3, ids };
                    CHECK(pReg(s, NULL, NULL, NULL, &ok_oid, 1) == 1, "SnmpRegister valid");
                    CHECK(pReg(s, NULL, NULL, NULL, (const oid_t *)na_page, 1) == 0, "SnmpRegister(na notf)");
                    oid_t bad_oid = { 3, (UINT32 *)na_page };
                    CHECK(pReg(s, NULL, NULL, NULL, &bad_oid, 1) == 0, "SnmpRegister(na ptr)");
                    pXS(s);
                }
                pCl();
            }
        }
    }
    HMODULE ch = LoadLibraryA("clusapi.dll");
    if (ch) {
        typedef DWORD (WINAPI *snpo_t)(HANDLE, DWORD, const HANDLE *);
        typedef DWORD (WINAPI *sgnl_t)(HANDLE, DWORD, const HANDLE *);
        typedef LONG (WINAPI *crsv_t)(HANDLE, const WCHAR *, DWORD, const BYTE *, DWORD);
        snpo_t pN = (snpo_t)(void *)GetProcAddress(ch, "SetClusterNetworkPriorityOrder");
        sgnl_t pG = (sgnl_t)(void *)GetProcAddress(ch, "SetClusterGroupNodeList");
        crsv_t pV = (crsv_t)(void *)GetProcAddress(ch, "ClusterRegSetValue");
        if (pN) CHECK(pN(NULL, 2, (const HANDLE *)na_page) == ERROR_INVALID_PARAMETER, "SetClusterNetworkPriorityOrder(na)");
        if (pG) CHECK(pG(NULL, 2, (const HANDLE *)na_page) == ERROR_INVALID_PARAMETER, "SetClusterGroupNodeList(na)");
        if (pV) CHECK(pV(NULL, L"v", REG_BINARY, (const BYTE *)na_page, 8) == ERROR_INVALID_PARAMETER, "ClusterRegSetValue(na)");
    }
}

/* ---- 12. rasapi32: RasScriptSend ---- */
static void test_rasapi32(void *na_page)
{
    HMODULE hm = LoadLibraryA("rasapi32.dll");
    if (!hm) return;
    typedef DWORD (WINAPI *rss_t)(void *, const BYTE *, DWORD);
    rss_t pSend = (rss_t)(void *)GetProcAddress(hm, "RasScriptSend");
    if (!pSend) return;
    CHECK(pSend((void *)(uintptr_t)0x1234, (const BYTE *)na_page, 8) == ERROR_INVALID_PARAMETER, "RasScriptSend(na)");
    BYTE ok = 'A';
    CHECK(pSend((void *)(uintptr_t)0x1234, &ok, 1) == ERROR_INVALID_HANDLE, "RasScriptSend(invalid handle)");
}

/* ---- 13. usp10: ScriptStringAnalyse ---- */
static void test_usp10(void *na_page)
{
    HMODULE hm = LoadLibraryA("usp10.dll");
    CHECK(hm != NULL, "LoadLibrary(usp10.dll)");
    if (!hm) return;
    typedef struct { int cTabStops; int iScale; int *pTabStops; int iTabOrigin; } tabdef_t;
    typedef HRESULT (WINAPI *ssa_t)(HDC, const void *, int, int, int, DWORD, int, void *, void *, const int *, tabdef_t *, const BYTE *, void **);
    typedef HRESULT (WINAPI *ssf_t)(void **);
    ssa_t pSSA = (ssa_t)(void *)GetProcAddress(hm, "ScriptStringAnalyse");
    ssf_t pSSF = (ssf_t)(void *)GetProcAddress(hm, "ScriptStringFree");
    if (!pSSA || !pSSF) return;
    HDC dc = CreateCompatibleDC(NULL);
    void *ssa = NULL;
    int stops[2] = { 40, 80 };
    tabdef_t td = { 2, 1, stops, 0 };
    HRESULT hr = pSSA(dc, L"Hello\tWorld", 11, 32, -1, 0x00000080 /* SSA_GLYPHS */ | 0x00000002 /* SSA_TAB */,
                      0, NULL, NULL, NULL, &td, NULL, &ssa);
    CHECK(hr == S_OK && ssa != NULL, "ScriptStringAnalyse valid hr=0x%lx", (unsigned long)hr);
    if (ssa) pSSF(&ssa);

    tabdef_t bad_td = { 2, 1, (int *)na_page, 0 };
    hr = pSSA(dc, L"Hello", 5, 32, -1, 0x00000080 /* SSA_GLYPHS */ | 0x00000002 /* SSA_TAB */, 0, NULL, NULL, NULL, &bad_td, NULL, &ssa);
    CHECK(hr == E_INVALIDARG, "ScriptStringAnalyse(na tab stops) hr=0x%lx", (unsigned long)hr);

    hr = pSSA(dc, na_page, 5, 32, -1, 0x00000080 /* SSA_GLYPHS */, 0, NULL, NULL, NULL, NULL, NULL, &ssa);
    CHECK(hr == E_INVALIDARG, "ScriptStringAnalyse(na str) hr=0x%lx", (unsigned long)hr);
    if (dc) DeleteDC(dc);
}

/* ---- 14. H83-AV-03: user32_ui_ext SetSysColorsTemp ---- */
static void test_syscolors_temp(void *na_page)
{
    HMODULE hm = LoadLibraryA("user32.dll");
    if (!hm) return;
    typedef ULONG_PTR (WINAPI *ssct_t)(const DWORD *, const HBRUSH *, ULONG_PTR);
    ssct_t pSSCT = (ssct_t)(void *)GetProcAddress(hm, "SetSysColorsTemp");
    if (!pSSCT) return;
    DWORD pens[2] = { RGB(10, 20, 30), RGB(40, 50, 60) };
    ULONG_PTR h = pSSCT(pens, NULL, 2);
    CHECK(h != 0, "SetSysColorsTemp save err=%lu", (unsigned long)GetLastError());
    if (h) CHECK(pSSCT(NULL, NULL, h) != 0, "SetSysColorsTemp restore");
    CHECK(pSSCT((const DWORD *)na_page, NULL, 2) == 0, "SetSysColorsTemp(na pPens)");
    CHECK(pSSCT(pens, NULL, 0) == 0, "SetSysColorsTemp(n=0)");
    CHECK(pSSCT(pens, NULL, 32) == 0, "SetSysColorsTemp(n=32)");
}

/* ---- 15. H83-AV-03: etw EventWrite ---- */
static void test_etw(void *na_page)
{
    HMODULE hm = LoadLibraryA("advapi32.dll");
    if (!hm) return;
    typedef struct { ULONGLONG Ptr; ULONG Size; ULONG Reserved; } edd_t;
    typedef struct { USHORT Id; UCHAR Version, Channel, Level, Opcode; USHORT Task; ULONGLONG Keyword; } edesc_t;
    typedef ULONG (WINAPI *er_t)(const GUID *, void *, void *, ULONGLONG *);
    typedef ULONG (WINAPI *ew_t)(ULONGLONG, const edesc_t *, ULONG, edd_t *);
    typedef ULONG (WINAPI *eu_t)(ULONGLONG);
    typedef ULONG (WINAPI *st_t)(ULONGLONG *, LPCWSTR, void *);
    typedef ULONG (WINAPI *et2_t)(ULONGLONG, const GUID *, ULONG, UCHAR, ULONGLONG, ULONGLONG, ULONG, void *);
    typedef ULONG (WINAPI *ct_t)(ULONGLONG, LPCWSTR, void *, ULONG);
    er_t pReg = (er_t)(void *)GetProcAddress(hm, "EventRegister");
    ew_t pWr = (ew_t)(void *)GetProcAddress(hm, "EventWrite");
    eu_t pUn = (eu_t)(void *)GetProcAddress(hm, "EventUnregister");
    st_t pST = (st_t)(void *)GetProcAddress(hm, "StartTraceW");
    et2_t pET2 = (et2_t)(void *)GetProcAddress(hm, "EnableTraceEx2");
    ct_t pCT = (ct_t)(void *)GetProcAddress(hm, "ControlTraceW");
    if (!pReg || !pWr || !pUn || !pST || !pET2 || !pCT) return;
    GUID prov = { 0x83838383, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
    /* Start a real-time ETW session enabling prov so EventWrite exercises descriptor copy path */
    BYTE props[512];
    memset(props, 0, sizeof(props));
    *(ULONG *)(props + 0) = sizeof(props); /* Wnode.BufferSize */
    *(ULONG *)(props + 44) = 0x00020000u;  /* Wnode.Flags = WNODE_FLAG_TRACED_GUID */
    *(ULONG *)(props + 64) = 0x00000100u;  /* LogFileMode = EVENT_TRACE_REAL_TIME_MODE */
    *(ULONG *)(props + 116) = 120;         /* LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES) */
    WCHAR sname[64];
    wsprintfW(sname, L"H83EtwSess_%lu", (unsigned long)GetCurrentProcessId());
    ULONGLONG sh = 0;
    ULONG st_rc = pST(&sh, sname, props);
    CHECK(st_rc == 0 && sh != 0, "StartTraceW rc=%lu", (unsigned long)st_rc);
    if (st_rc == 0) pET2(sh, &prov, 1 /* EVENT_CONTROL_CODE_ENABLE_PROVIDER */, 5, ~0ull, 0, 0, NULL);
    ULONGLONG rh = 0;
    CHECK(pReg(&prov, NULL, NULL, &rh) == 0 && rh != 0, "EventRegister");
    if (rh) {
        edesc_t desc = { 1, 0, 0, 4, 0, 0, 1 };
        char msg[] = "hello etw";
        edd_t dd = { (ULONGLONG)(uintptr_t)msg, (ULONG)sizeof(msg), 0 };
        CHECK(pWr(rh, &desc, 1, &dd) == 0, "EventWrite valid");
        edd_t bad = { (ULONGLONG)(uintptr_t)na_page, 16, 0 };
        CHECK(pWr(rh, &desc, 1, &bad) == ERROR_NOACCESS, "EventWrite(na data ptr)");
        CHECK(pWr(rh, &desc, 1, (edd_t *)na_page) == ERROR_NOACCESS, "EventWrite(na desc array)");
        pUn(rh);
    }
    if (st_rc == 0) pCT(sh, NULL, props, 1 /* EVENT_TRACE_CONTROL_STOP */);
}

/* ---- 16. H83-AV-03: p2_inst_ext GetFilePatchSignatureByBuffer (i386 wrap + na) ---- */
static void test_mspatcha(void *na_page)
{
    HMODULE hm = LoadLibraryA("mspatcha.dll");
    if (!hm) return;
    typedef struct { ULONG OffsetInOldFile; ULONG LengthInBytes; } pir_t;
    typedef BOOL (WINAPI *gfps_t)(BYTE *, ULONG, ULONG, void *, ULONG, const pir_t *, ULONG, const void *, ULONG, char *);
    gfps_t pSig = (gfps_t)(void *)GetProcAddress(hm, "GetFilePatchSignatureByBuffer");
    if (!pSig) return;
    BYTE data[64];
    for (int i = 0; i < 64; i++) data[i] = (BYTE)i;
    pir_t ig = { 4, 8 };
    char sig1[64] = {0}, sig2[64] = {0};
    CHECK(pSig(data, sizeof(data), 0, NULL, 1, &ig, 0, NULL, sizeof(sig1), sig1) && sig1[0] != '\0',
          "GetFilePatchSignatureByBuffer valid sig='%s'", sig1);
    data[6] ^= 0xFF; /* inside ignored range -> signature must stay identical */
    CHECK(pSig(data, sizeof(data), 0, NULL, 1, &ig, 0, NULL, sizeof(sig2), sig2) && strcmp(sig1, sig2) == 0,
          "GetFilePatchSignatureByBuffer ignore range stable");
    CHECK(!pSig(data, sizeof(data), 0, NULL, 1, (const pir_t *)na_page, 0, NULL, sizeof(sig1), sig1),
          "GetFilePatchSignatureByBuffer(na ignores)");
    /* i386 32-bit size_t wrap check: ignore_cnt = 0xFFFFFFFE */
    CHECK(!pSig(data, sizeof(data), 0, NULL, 0xFFFFFFFEu, &ig, 0, NULL, sizeof(sig1), sig1),
          "GetFilePatchSignatureByBuffer(huge ignore_cnt 0xFFFFFFFE)");
}

/* ---- 17. H83-AV-03: normaliz FoldStringA ---- */
static void test_foldstring_a(void *na_page)
{
    char dst[64] = {0};
    int r = FoldStringA(MAP_EXPAND_LIGATURES, "Hello", -1, dst, sizeof(dst));
    CHECK(r == 6 && strcmp(dst, "Hello") == 0, "FoldStringA ASCII r=%d dst='%s'", r, dst);
    /* Non-ASCII CP1252 ligature 0xC6 ('AE' U+00C6) */
    const char lig[2] = { (char)0xC6, 0 };
    memset(dst, 0, sizeof(dst));
    r = FoldStringA(MAP_EXPAND_LIGATURES, lig, -1, dst, sizeof(dst));
    CHECK(r == 3 && strcmp(dst, "AE") == 0, "FoldStringA non-ASCII lig r=%d dst='%s'", r, dst);
    SetLastError(0);
    CHECK(FoldStringA(MAP_EXPAND_LIGATURES, (const char *)na_page, -1, dst, sizeof(dst)) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "FoldStringA(na src, -1) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(FoldStringA(MAP_EXPAND_LIGATURES, (const char *)na_page, 4, dst, sizeof(dst)) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "FoldStringA(na src, 4) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(FoldStringA(MAP_EXPAND_LIGATURES, "Hello", -1, (char *)na_page, 16) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "FoldStringA(na dst) err=%lu", (unsigned long)GetLastError());
}

/* ---- 18. H83-AV-03: credui CredUnPackAuthenticationBufferA ---- */
static void test_credui(void *na_page)
{
    HMODULE hm = LoadLibraryA("credui.dll");
    CHECK(hm != NULL, "LoadLibrary(credui.dll)");
    if (!hm) return;
    typedef BOOL (WINAPI *pack_t)(DWORD, LPWSTR, LPWSTR, BYTE *, DWORD *);
    typedef BOOL (WINAPI *unpack_t)(DWORD, void *, DWORD, char *, DWORD *, char *, DWORD *, char *, DWORD *);
    pack_t pPack = (pack_t)(void *)GetProcAddress(hm, "CredPackAuthenticationBufferW");
    unpack_t pUnpack = (unpack_t)(void *)GetProcAddress(hm, "CredUnPackAuthenticationBufferA");
    if (!pPack || !pUnpack) return;
    DWORD cb = 0;
    pPack(0, (LPWSTR)L"DOM\\alice", (LPWSTR)L"pw123", NULL, &cb);
    CHECK(cb > 0, "CredPackAuthenticationBufferW size cb=%lu", (unsigned long)cb);
    BYTE *buf = (BYTE *)malloc(cb);
    if (!buf) return;
    if (pPack(0, (LPWSTR)L"DOM\\alice", (LPWSTR)L"pw123", buf, &cb)) {
        char u[64] = {0}, d[64] = {0}, p[64] = {0};
        DWORD cu = sizeof(u), cd = sizeof(d), cp = sizeof(p);
        CHECK(pUnpack(0, buf, cb, u, &cu, d, &cd, p, &cp) &&
              strcmp(u, "DOM\\alice") == 0 && strcmp(d, "") == 0 && strcmp(p, "pw123") == 0,
              "CredUnPackAuthenticationBufferA roundtrip u='%s' d='%s' p='%s'", u, d, p);
        DWORD zero = 0;
        SetLastError(0);
        CHECK(!pUnpack(0, buf, cb, NULL, &zero, NULL, NULL, NULL, NULL) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && zero == 10,
              "CredUnPackAuthenticationBufferA size query err=%lu need=%lu", (unsigned long)GetLastError(), (unsigned long)zero);
        CHECK(!pUnpack(0, buf, cb, (char *)na_page, &cu, d, &cd, p, &cp),
              "CredUnPackAuthenticationBufferA(na pszUserName)");
        CHECK(!pUnpack(0, buf, cb, u, (DWORD *)na_page, d, &cd, p, &cp),
              "CredUnPackAuthenticationBufferA(na pcchMaxUserName)");
    }
    free(buf);
}

int main(void)
{
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(na_page != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!na_page) return 1;

    test_user32_ext(na_page);
    test_gdi(na_page);
    test_gdi_ddi(na_page);
    test_gdiplus(na_page);
    test_esent(na_page);
    test_mpr(na_page);
    test_winscard(na_page);
    test_wpcap(na_page);
    test_ws2_ws1(na_page);
    test_wias(na_page);
    test_snmp_clus(na_page);
    test_rasapi32(na_page);
    test_usp10(na_page);
    test_syscolors_temp(na_page);
    test_etw(na_page);
    test_mspatcha(na_page);
    test_foldstring_a(na_page);
    test_credui(na_page);

    VirtualFree(na_page, 0, MEM_RELEASE);
    if (g_fail) {
        fprintf(stderr, "TEST_H83_P0_AV1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H83_P0_AV1_1440 OK\n");
    return 0;
}
