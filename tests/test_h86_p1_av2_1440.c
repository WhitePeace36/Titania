/* Regression test for Bug Hunt 86 Domain 2 remaining P1/P2/P3 + esent DbMutLock:
 *   - H86-AV-02: SetupScanFileQueueW / SetupCommitFileQueueW and wpcap pcap_dispatch/pcap_loop
 *     < 2 GiB guest callback staging + UnwindUndo.
 *   - H86-AV-03: MsiEnumProductsW/A/ExW/ExA, GdipImageGetFrameCount/SelectActiveFrame/GetImagePaletteSize,
 *     AntiMoniker (RO/NA + count > 1000 display name), ClassMoniker, TypeLibImpl (RO/NA + multi-out non-clobber).
 *   - H86-AV-04 / H86-AV-05 / H86-AV-06 / H86-PRF-09: NetApi / NetpHexDump (> 4096 bytes & partial NA),
 *     CreateErrorInfo, SHGetFolderPathEx, JetGetCurrentIndexW/A / JetRetrieveKey.
 *   - H86-AV-09 / H86-AV-10 / H86-AV-11: userenv (ERROR_INVALID_PARAMETER on > 0x7FFF0000u),
 *     NdrPipePull/Push, bpf_validate, EvrVideoMixer::GetAttributes, StgCreatePropStg.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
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

static BYTE *g_na;
static BYTE *g_ro;

static int ptr_is_guest_ok(const void *p)
{
    if (!p) return 0;
#if !defined(_WIN64)
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    return 1;
}

/* ---------------- 1. SetupAPI (H86-AV-02 + H86-AV-05 + H86-AV-09) ---------------- */

typedef struct {
    const WCHAR *Target;
    const WCHAR *Source;
    UINT Win32Error;
    DWORD Flags;
} FP_W;

typedef struct {
    const WCHAR *Target;
    const WCHAR *Source;
    UINT Win32Error;
    DWORD Flags;
    const WCHAR *DigitalSigner;
    const WCHAR *Version;
    const WCHAR *CatalogFile;
} FPS_W;

typedef struct {
    const WCHAR *Reserved;
    const WCHAR *Tagfile;
    const WCHAR *Description;
    const WCHAR *SourcePath;
    const WCHAR *SourceFile;
    DWORD Flags;
} SM_W;

typedef UINT (WINAPI *SP_CB)(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2);

static int g_scan_wstr_ok, g_scan_ex_ok, g_scan_sig_ok;
static int g_commit_media_ok, g_commit_copy_ok, g_commit_del_ok;

static UINT WINAPI scan_cb_w(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    (void)ctx; (void)p2;
    if (n == 15 /* SPFILENOTIFY_QUEUESCAN */) {
        const WCHAR *p = (const WCHAR *)p1;
        if (ptr_is_guest_ok(p) && wcsstr(p, L"dst_h86.bin")) g_scan_wstr_ok++;
    } else if (n == 0x18 /* SPFILENOTIFY_QUEUESCAN_EX */) {
        const FP_W *fp = (const FP_W *)p1;
        if (ptr_is_guest_ok(fp) && ptr_is_guest_ok(fp->Target) && ptr_is_guest_ok(fp->Source) &&
            wcsstr(fp->Target, L"dst_h86.bin") && wcsstr(fp->Source, L"src_h86.bin"))
            g_scan_ex_ok++;
    } else if (n == 0x40 /* SPFILENOTIFY_QUEUESCAN_SIGNERINFO */) {
        const FPS_W *fp = (const FPS_W *)p1;
        if (ptr_is_guest_ok(fp) && ptr_is_guest_ok(fp->Target) && ptr_is_guest_ok(fp->Source) &&
            wcsstr(fp->Target, L"dst_h86.bin") && wcsstr(fp->Source, L"src_h86.bin"))
            g_scan_sig_ok++;
    }
    return 0;
}

static UINT WINAPI commit_cb_w(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    (void)ctx;
    if (n == 1 /* STARTQUEUE */ || n == 3 /* STARTSUBQUEUE */) return 1;
    if (n == 14 /* SPFILENOTIFY_NEEDMEDIA */) {
        const SM_W *sm = (const SM_W *)p1;
        WCHAR *np = (WCHAR *)p2;
        if (ptr_is_guest_ok(sm) && ptr_is_guest_ok(sm->SourcePath) && ptr_is_guest_ok(sm->SourceFile) &&
            ptr_is_guest_ok(np))
            g_commit_media_ok++;
        return 1 /* FILEOP_DOIT */;
    }
    if (n == 11 /* SPFILENOTIFY_STARTCOPY */) {
        const FP_W *fp = (const FP_W *)p1;
        if (ptr_is_guest_ok(fp) && ptr_is_guest_ok(fp->Target) && ptr_is_guest_ok(fp->Source))
            g_commit_copy_ok++;
        return 2 /* FILEOP_SKIP */;
    }
    if (n == 5 /* SPFILENOTIFY_STARTDELETE */) {
        const FP_W *fp = (const FP_W *)p1;
        if (ptr_is_guest_ok(fp) && ptr_is_guest_ok(fp->Target))
            g_commit_del_ok++;
        return 2 /* FILEOP_SKIP */;
    }
    return 1;
}

static void test_setupapi(void)
{
    HMODULE h = LoadLibraryA("setupapi.dll");
    CHECK(h != NULL, "load setupapi.dll");
    if (!h) return;
    typedef void *(WINAPI *openq_t)(void);
    typedef BOOL (WINAPI *closeq_t)(void *);
    typedef BOOL (WINAPI *qcopy_t)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *,
                                   const WCHAR *, const WCHAR *, const WCHAR *, DWORD);
    typedef BOOL (WINAPI *qdel_t)(void *, const WCHAR *, const WCHAR *);
    typedef BOOL (WINAPI *scanq_t)(void *, DWORD, HWND, SP_CB, void *, DWORD *);
    typedef BOOL (WINAPI *commq_t)(HWND, void *, SP_CB, void *);
    typedef BOOL (WINAPI *inflist_t)(const WCHAR *, DWORD, WCHAR *, DWORD, DWORD *);
    typedef BOOL (WINAPI *altplat_t)(void *, void *, const WCHAR *);

    openq_t pOpen = (openq_t)GetProcAddress(h, "SetupOpenFileQueue");
    closeq_t pClose = (closeq_t)GetProcAddress(h, "SetupCloseFileQueue");
    qcopy_t pCopy = (qcopy_t)GetProcAddress(h, "SetupQueueCopyW");
    qdel_t pDel = (qdel_t)GetProcAddress(h, "SetupQueueDeleteW");
    scanq_t pScan = (scanq_t)GetProcAddress(h, "SetupScanFileQueueW");
    commq_t pCommit = (commq_t)GetProcAddress(h, "SetupCommitFileQueueW");
    inflist_t pInfW = (inflist_t)GetProcAddress(h, "SetupGetInfFileListW");
    altplat_t pAlt = (altplat_t)GetProcAddress(h, "SetupSetFileQueueAlternatePlatformW");

    void *q = pOpen ? pOpen() : INVALID_HANDLE_VALUE;
    CHECK(q && q != INVALID_HANDLE_VALUE, "SetupOpenFileQueue");
    if (q && q != INVALID_HANDLE_VALUE) {
        CHECK(pCopy(q, L"C:\\Temp", L"sub", L"src_h86.bin", L"Disk1", L"disk1.tag", L"C:\\Temp", L"dst_h86.bin", 0), "SetupQueueCopyW");
        CHECK(pDel(q, L"C:\\Temp", L"del_h86.bin"), "SetupQueueDeleteW");
        DWORD res = 0xDEAD;
        CHECK(pScan(q, 0x04 /* SPQ_SCAN_USE_CALLBACK */, NULL, scan_cb_w, NULL, &res), "SetupScanFileQueueW CB");
        CHECK(pScan(q, 0x08 /* SPQ_SCAN_USE_CALLBACKEX */, NULL, scan_cb_w, NULL, &res), "SetupScanFileQueueW CBEX");
        CHECK(pScan(q, 0x40 /* SPQ_SCAN_USE_CALLBACK_SIGNERINFO */, NULL, scan_cb_w, NULL, &res), "SetupScanFileQueueW SIGNERINFO");
        CHECK(g_scan_wstr_ok == 1 && g_scan_ex_ok == 1 && g_scan_sig_ok == 1,
              "scan guest ptrs ok=%d/%d/%d", g_scan_wstr_ok, g_scan_ex_ok, g_scan_sig_ok);
        CHECK(!pScan(q, 0x04, NULL, scan_cb_w, NULL, (DWORD *)g_ro), "SetupScanFileQueueW RO result");
        CHECK(pCommit(NULL, q, commit_cb_w, NULL), "SetupCommitFileQueueW");
        CHECK(g_commit_media_ok >= 1 && g_commit_copy_ok >= 1 && g_commit_del_ok >= 1,
              "commit guest ptrs media=%d copy=%d del=%d", g_commit_media_ok, g_commit_copy_ok, g_commit_del_ok);
        if (pAlt) CHECK(!pAlt(q, g_na, NULL), "SetupSetFileQueueAlternatePlatformW NA");
        pClose(q);
    }
    if (pInfW) {
        CHECK(!pInfW(L"C:\\Windows\\inf", 2, (WCHAR *)g_ro, 64, NULL), "SetupGetInfFileListW RO");
    }
}

/* ---------------- 2. MSI (H86-AV-03) ---------------- */

static void test_msi(void)
{
    HMODULE h = LoadLibraryA("msi.dll");
    CHECK(h != NULL, "load msi.dll");
    if (!h) return;
    typedef UINT (WINAPI *epw_t)(DWORD, WCHAR *);
    typedef UINT (WINAPI *epa_t)(DWORD, char *);
    typedef UINT (WINAPI *epexw_t)(const WCHAR *, const WCHAR *, DWORD, DWORD, WCHAR *, int *, WCHAR *, DWORD *);
    typedef UINT (WINAPI *epexa_t)(const char *, const char *, DWORD, DWORD, char *, int *, char *, DWORD *);

    epw_t pW = (epw_t)GetProcAddress(h, "MsiEnumProductsW");
    epa_t pA = (epa_t)GetProcAddress(h, "MsiEnumProductsA");
    epexw_t pExW = (epexw_t)GetProcAddress(h, "MsiEnumProductsExW");
    epexa_t pExA = (epexa_t)GetProcAddress(h, "MsiEnumProductsExA");
    CHECK(pW && pA && pExW && pExA, "msi exports");
    if (!pW || !pA || !pExW || !pExA) return;

    CHECK(pW(0, (WCHAR *)g_ro) == ERROR_INVALID_PARAMETER, "MsiEnumProductsW RO");
    CHECK(pW(0, (WCHAR *)g_na) == ERROR_INVALID_PARAMETER, "MsiEnumProductsW NA");
    CHECK(pA(0, (char *)g_ro) == ERROR_INVALID_PARAMETER, "MsiEnumProductsA RO");
    CHECK(pA(0, (char *)g_na) == ERROR_INVALID_PARAMETER, "MsiEnumProductsA NA");
    CHECK(pExW(NULL, NULL, 7, 0, (WCHAR *)g_ro, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "MsiEnumProductsExW RO out");
    CHECK(pExW(NULL, NULL, 7, 0, NULL, (int *)g_ro, NULL, NULL) == ERROR_INVALID_PARAMETER, "MsiEnumProductsExW RO octx");
    CHECK(pExW(NULL, NULL, 7, 0, NULL, NULL, NULL, (DWORD *)g_ro) == ERROR_INVALID_PARAMETER, "MsiEnumProductsExW RO sidlen");
    CHECK(pExA(NULL, NULL, 7, 0, (char *)g_ro, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "MsiEnumProductsExA RO out");
    CHECK(pExA(NULL, NULL, 7, 0, NULL, NULL, NULL, (DWORD *)g_na) == ERROR_INVALID_PARAMETER, "MsiEnumProductsExA NA sidlen");

    WCHAR code[40] = {0};
    UINT r = pW(0, code);
    CHECK(r == ERROR_SUCCESS || r == ERROR_NO_MORE_ITEMS, "MsiEnumProductsW valid r=%u", r);
}

/* ---------------- 3. GDI+ (H86-AV-03) ---------------- */

static void test_gdiplus(void)
{
    HMODULE h = LoadLibraryA("gdiplus.dll");
    CHECK(h != NULL, "load gdiplus.dll");
    if (!h) return;
    struct GdiplusStartupInput { UINT32 ver; void *cb; BOOL no_bg; BOOL no_codecs; } in = { 1, NULL, FALSE, FALSE };
    typedef int (WINAPI *start_t)(ULONG_PTR *, const void *, void *);
    typedef void (WINAPI *shut_t)(ULONG_PTR);
    typedef int (WINAPI *mkbmp_t)(INT, INT, INT, INT, BYTE *, void **);
    typedef int (WINAPI *disp_t)(void *);
    typedef int (WINAPI *fc_t)(void *, const GUID *, UINT *);
    typedef int (WINAPI *saf_t)(void *, const GUID *, UINT);
    typedef int (WINAPI *palsz_t)(void *, INT *);

    start_t pStart = (start_t)GetProcAddress(h, "GdiplusStartup");
    shut_t pShut = (shut_t)GetProcAddress(h, "GdiplusShutdown");
    mkbmp_t pMk = (mkbmp_t)GetProcAddress(h, "GdipCreateBitmapFromScan0");
    disp_t pDisp = (disp_t)GetProcAddress(h, "GdipDisposeImage");
    fc_t pFc = (fc_t)GetProcAddress(h, "GdipImageGetFrameCount");
    saf_t pSaf = (saf_t)GetProcAddress(h, "GdipImageSelectActiveFrame");
    palsz_t pPalSz = (palsz_t)GetProcAddress(h, "GdipGetImagePaletteSize");

    ULONG_PTR tok = 0;
    CHECK(pStart(&tok, &in, NULL) == 0, "GdiplusStartup");
    void *bmp = NULL;
    CHECK(pMk(16, 16, 0, 0x26200A /* 32bppARGB */, NULL, &bmp) == 0 && bmp, "GdipCreateBitmapFromScan0");
    UINT fc = 99;
    INT psz = -1;
    CHECK(pFc((void *)0x1234, NULL, &fc) == 2 /* InvalidParameter */, "GdipImageGetFrameCount bad img");
    CHECK(pFc(bmp, NULL, (UINT *)g_ro) == 2, "GdipImageGetFrameCount RO n");
    CHECK(pFc(bmp, NULL, &fc) == 0 && fc == 1, "GdipImageGetFrameCount valid fc=%u", fc);
    CHECK(pSaf((void *)0x1234, NULL, 0) == 2, "GdipImageSelectActiveFrame bad img");
    CHECK(pSaf(bmp, (const GUID *)g_na, 0) == 2, "GdipImageSelectActiveFrame NA dim");
    CHECK(pPalSz((void *)0x1234, &psz) == 2, "GdipGetImagePaletteSize bad img");
    CHECK(pPalSz(bmp, (INT *)g_ro) == 2, "GdipGetImagePaletteSize RO size");
    CHECK(pPalSz(bmp, &psz) == 0 && psz >= 12, "GdipGetImagePaletteSize valid psz=%d", psz);
    if (bmp) pDisp(bmp);
    pShut(tok);
}

/* ---------------- 4. AntiMoniker & ClassMoniker (H86-AV-03 + H86-AV-06) ---------------- */

static void test_monikers(void)
{
    IMoniker *am = NULL, *am2 = NULL, *cm = NULL;
    IBindCtx *bc = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK && bc, "CreateBindCtx");
    CHECK(CreateAntiMoniker(&am) == S_OK && am, "CreateAntiMoniker");
    CHECK(CreateAntiMoniker(&am2) == S_OK && am2, "CreateAntiMoniker #2");

    /* Load count = 1100 into AntiMoniker via IPersistStream to test > 3000-char display name (H86-AV-06) */
    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal");
    DWORD cnt1100 = 1100, written = 0;
    LARGE_INTEGER z = { { 0, 0 } };
    CHECK(IStream_Write(stm, &cnt1100, sizeof(cnt1100), &written) == S_OK, "write count");
    CHECK(IStream_Seek(stm, z, STREAM_SEEK_SET, NULL) == S_OK, "seek 0");
    CHECK(IMoniker_Load(am, stm) == S_OK, "AntiMoniker::Load(1100)");
    WCHAR *disp = NULL;
    CHECK(IMoniker_GetDisplayName(am, bc, NULL, &disp) == S_OK && disp, "AntiMoniker::GetDisplayName(1100)");
    if (disp) {
        size_t len = wcslen(disp);
        CHECK(len == 1100u * 3u, "AntiMoniker display name len=%u (want 3300, no 3000 cap)", (unsigned)len);
        CHECK(wcsncmp(disp, L"\\..", 3) == 0 && wcscmp(disp + len - 3, L"\\..") == 0, "AntiMoniker display name content");
        CoTaskMemFree(disp);
    }

    /* Fault-safe RO/NA out-params on AntiMoniker + refcount balance */
    IMoniker_AddRef(am);
    ULONG ref_before = IMoniker_Release(am);
    CHECK(IMoniker_GetSizeMax(am, (ULARGE_INTEGER *)g_ro) == E_POINTER, "AntiMoniker::GetSizeMax RO");
    CHECK(IMoniker_BindToObject(am, bc, NULL, &IID_IUnknown, (void **)g_ro) == E_POINTER, "AntiMoniker::BindToObject RO");
    CHECK(IMoniker_BindToStorage(am, bc, NULL, &IID_IUnknown, (void **)g_na) == E_POINTER, "AntiMoniker::BindToStorage NA");
    CHECK(IMoniker_ComposeWith(am, am2, FALSE, (IMoniker **)g_ro) == E_POINTER, "AntiMoniker::ComposeWith RO");
    CHECK(IMoniker_CommonPrefixWith(am, am, (IMoniker **)g_ro) == E_POINTER, "AntiMoniker::CommonPrefixWith RO");
    CHECK(IMoniker_Hash(am, (DWORD *)g_ro) == E_POINTER, "AntiMoniker::Hash RO");
    CHECK(IMoniker_Inverse(am, (IMoniker **)g_ro) == E_POINTER, "AntiMoniker::Inverse RO");
    CHECK(IMoniker_ParseDisplayName(am, bc, NULL, (LPOLESTR)L"x", (ULONG *)g_ro, NULL) == E_POINTER, "AntiMoniker::ParseDisplayName RO eaten");
    IMoniker *pdn_sent = (IMoniker *)(uintptr_t)0x1234;
    CHECK(IMoniker_ParseDisplayName(am, bc, NULL, (LPOLESTR)L"x", (ULONG *)g_ro, &pdn_sent) == E_POINTER &&
          pdn_sent == (IMoniker *)(uintptr_t)0x1234, "AntiMoniker::ParseDisplayName non-clobber out on RO eaten");
    CHECK(IMoniker_IsSystemMoniker(am, (DWORD *)g_ro) == E_POINTER, "AntiMoniker::IsSystemMoniker RO");
    IMoniker_AddRef(am);
    ULONG ref_after = IMoniker_Release(am);
    CHECK(ref_after == ref_before, "AntiMoniker refcount leak check before=%lu after=%lu", ref_before, ref_after);

    /* ClassMoniker Reduce / ComposeWith RO + refcount balance */
    static const GUID kCls = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
    CHECK(CreateClassMoniker(&kCls, &cm) == S_OK && cm, "CreateClassMoniker");
    if (cm) {
        IMoniker_AddRef(cm);
        ULONG cb = IMoniker_Release(cm);
        CHECK(IMoniker_Reduce(cm, bc, 0, NULL, (IMoniker **)g_ro) == E_POINTER, "ClassMoniker::Reduce RO");
        CHECK(IMoniker_ComposeWith(cm, am, FALSE, (IMoniker **)g_ro) == E_POINTER, "ClassMoniker::ComposeWith RO");
        IMoniker_AddRef(cm);
        ULONG ca = IMoniker_Release(cm);
        CHECK(ca == cb, "ClassMoniker refcount leak check before=%lu after=%lu", cb, ca);
        IMoniker *red = NULL;
        CHECK(IMoniker_Reduce(cm, bc, 0, NULL, &red) == MK_S_REDUCED_TO_SELF && red == cm, "ClassMoniker::Reduce ok");
        if (red) IMoniker_Release(red);
        IMoniker_Release(cm);
    }

    if (stm) IStream_Release(stm);
    if (am2) IMoniker_Release(am2);
    if (am) IMoniker_Release(am);
    if (bc) IBindCtx_Release(bc);
}

/* ---------------- 5. TypeLibImpl (H86-AV-03) ---------------- */

static void test_typelib(void)
{
    WCHAR tmpdir[MAX_PATH] = {0}, tlbpath[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(tlbpath, L"%sh86_av2_%lu.tlb", tmpdir, (unsigned long)GetCurrentProcessId());
    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(SYS_WIN32, tlbpath, &ctl);
    CHECK(hr == S_OK && ctl, "CreateTypeLib2 hr=0x%lx", (unsigned long)hr);
    if (!ctl) return;
    ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"H86Lib");
    ICreateTypeLib2_SetDocString(ctl, (LPOLESTR)L"H86Doc");
    ICreateTypeLib2_SetHelpFileName(ctl, (LPOLESTR)L"H86Help.chm");
    ICreateTypeLib2_SetHelpContext(ctl, 42);
    CHECK(ICreateTypeLib2_SaveAllChanges(ctl) == S_OK, "SaveAllChanges");
    ICreateTypeLib2_Release(ctl);

    ITypeLib *tl = NULL;
    hr = LoadTypeLib(tlbpath, &tl);
    CHECK(hr == S_OK && tl, "LoadTypeLib hr=0x%lx", (unsigned long)hr);
    if (tl) {
        CHECK(ITypeLib_GetTypeInfo(tl, 0, (ITypeInfo **)g_ro) == E_POINTER, "TypeLib::GetTypeInfo RO");
        CHECK(ITypeLib_GetTypeInfoOfGuid(tl, &IID_IUnknown, (ITypeInfo **)g_ro) == E_POINTER, "TypeLib::GetTypeInfoOfGuid RO");
        CHECK(ITypeLib_GetLibAttr(tl, (TLIBATTR **)g_ro) == E_POINTER, "TypeLib::GetLibAttr RO");
        CHECK(ITypeLib_GetTypeComp(tl, (ITypeComp **)g_ro) == E_POINTER, "TypeLib::GetTypeComp RO");

        /* Multi-out-param non-clobber on GetDocumentation(-1, ...) */
        BSTR sentinel = (BSTR)(uintptr_t)0x1234;
        BSTR bn = sentinel, bf = sentinel;
        DWORD ctx = 0xCAFEBABEu;
        CHECK(ITypeLib_GetDocumentation(tl, -1, &bn, (BSTR *)g_ro, &ctx, &bf) == E_POINTER, "TypeLib::GetDocumentation RO doc");
        CHECK(bn == sentinel && ctx == 0xCAFEBABEu && bf == sentinel, "TypeLib::GetDocumentation non-clobber");

        /* Valid calls */
        TLIBATTR *la = NULL;
        CHECK(ITypeLib_GetLibAttr(tl, &la) == S_OK && la, "TypeLib::GetLibAttr valid");
        if (la) ITypeLib_ReleaseTLibAttr(tl, la);
        ITypeComp *tc = NULL;
        CHECK(ITypeLib_GetTypeComp(tl, &tc) == S_OK && tc, "TypeLib::GetTypeComp valid");
        if (tc) ITypeComp_Release(tc);
        BSTR n1 = NULL, d1 = NULL, f1 = NULL;
        DWORD c1 = 0;
        CHECK(ITypeLib_GetDocumentation(tl, -1, &n1, &d1, &c1, &f1) == S_OK && c1 == 42, "TypeLib::GetDocumentation valid");
        if (n1) { CHECK(wcscmp(n1, L"H86Lib") == 0, "TypeLib name"); SysFreeString(n1); }
        if (d1) { CHECK(wcscmp(d1, L"H86Doc") == 0, "TypeLib doc"); SysFreeString(d1); }
        if (f1) { CHECK(wcscmp(f1, L"H86Help.chm") == 0, "TypeLib helpfile"); SysFreeString(f1); }
        ITypeLib_Release(tl);
    }
    DeleteFileW(tlbpath);
}

/* ---------------- 6. NetApi & NetpHexDump (H86-AV-04 + H86-AV-06) ---------------- */

static void test_netapi(void)
{
    HMODULE h = LoadLibraryA("netapi32.dll");
    CHECK(h != NULL, "load netapi32.dll");
    if (!h) return;
    typedef DWORD (WINAPI *free_t)(void *);
    typedef DWORD (WINAPI *wug_t)(const WCHAR *, DWORD, BYTE **);
    typedef DWORD (WINAPI *sgi_t)(const WCHAR *, DWORD, BYTE **);
    typedef DWORD (WINAPI *she_t)(const WCHAR *, DWORD, BYTE **, DWORD, DWORD *, DWORD *, DWORD *);
    typedef DWORD (WINAPI *sae_t)(const WCHAR *, DWORD, BYTE **, DWORD, DWORD *, DWORD *, DWORD *);
    typedef void (WINAPI *hexd_t)(BYTE *, DWORD);

    free_t pFree = (free_t)GetProcAddress(h, "NetApiBufferFree");
    wug_t pWug = (wug_t)GetProcAddress(h, "NetWkstaUserGetInfo");
    sgi_t pSgi = (sgi_t)GetProcAddress(h, "NetServerGetInfo");
    she_t pShe = (she_t)GetProcAddress(h, "NetShareEnum");
    sae_t pSae = (sae_t)GetProcAddress(h, "NetServerAliasEnum");
    hexd_t pHex = (hexd_t)GetProcAddress(h, "NetpHexDump");

    if (pWug) {
        CHECK(pWug(NULL, 1, (BYTE **)g_ro) != 0, "NetWkstaUserGetInfo RO");
        BYTE *b = NULL;
        if (pWug(NULL, 1, &b) == 0 && b) pFree(b);
    }
    if (pSgi) {
        CHECK(pSgi(NULL, 502, (BYTE **)g_ro) != 0, "NetServerGetInfo 502 RO");
        BYTE *b = NULL;
        CHECK(pSgi(NULL, 503, &b) == 0 && b, "NetServerGetInfo 503 valid");
        if (b) pFree(b);
    }
    if (pShe) {
        DWORD er = 0, tot = 0, rh = 0;
        BYTE *b = NULL;
        CHECK(pShe(NULL, 0, (BYTE **)g_ro, 0xFFFFFFFFu, &er, &tot, &rh) != 0, "NetShareEnum RO buf");
        CHECK(pShe(NULL, 0, &b, 0xFFFFFFFFu, &er, &tot, (DWORD *)g_ro) != 0, "NetShareEnum RO rh");
        CHECK(pShe(NULL, 0, &b, 0xFFFFFFFFu, &er, &tot, &rh) == 0, "NetShareEnum valid");
        if (b) pFree(b);
    }
    if (pSae) {
        DWORD er = 0, tot = 0;
        BYTE *b = NULL;
        CHECK(pSae(NULL, 0, (BYTE **)g_ro, 0xFFFFFFFFu, &er, &tot, NULL) != 0, "NetServerAliasEnum RO");
        if (pSae(NULL, 0, &b, 0xFFFFFFFFu, &er, &tot, NULL) == 0 && b) pFree(b);
    }
    if (pHex) {
        /* > 4096 bytes (H86-AV-06) + straddling into PAGE_NOACCESS (clean stop on fault) */
        BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(two != NULL, "alloc 8192 for NetpHexDump");
        if (two) {
            memset(two, 0xA5, 8192);
            pHex(two, 5000);
            DWORD oldp = 0;
            VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp);
            pHex(two + 4080, 64);
            VirtualFree(two, 0, MEM_RELEASE);
        }
    }
}

/* ---------------- 7. CreateErrorInfo & SHGetFolderPathEx (H86-AV-04) ---------------- */

static void test_errinfo_and_shell(void)
{
    ICreateErrorInfo *cei = NULL;
    IErrorInfo *ei = NULL;
    CHECK(CreateErrorInfo(&cei) == S_OK && cei, "CreateErrorInfo");
    if (cei) {
        GUID g = { 0xAABBCCDD, 0x1122, 0x3344, { 1,2,3,4,5,6,7,8 } };
        ICreateErrorInfo_SetGUID(cei, &g);
        ICreateErrorInfo_SetSource(cei, (LPOLESTR)L"H86Src");
        ICreateErrorInfo_SetDescription(cei, (LPOLESTR)L"H86Desc");
        ICreateErrorInfo_SetHelpFile(cei, (LPOLESTR)L"H86.hlp");
        ICreateErrorInfo_SetHelpContext(cei, 77);
        CHECK(ICreateErrorInfo_QueryInterface(cei, &IID_IErrorInfo, (void **)&ei) == S_OK && ei, "QI IErrorInfo");
        if (ei) {
            CHECK(IErrorInfo_GetSource(ei, (BSTR *)g_ro) == E_POINTER, "IErrorInfo::GetSource RO");
            CHECK(IErrorInfo_GetDescription(ei, (BSTR *)g_na) == E_POINTER, "IErrorInfo::GetDescription NA");
            CHECK(IErrorInfo_GetGUID(ei, (GUID *)g_ro) == E_POINTER, "IErrorInfo::GetGUID RO");
            CHECK(IErrorInfo_GetHelpContext(ei, (DWORD *)g_ro) == E_POINTER, "IErrorInfo::GetHelpContext RO");
            BSTR s = NULL;
            GUID og = {0};
            DWORD hc = 0;
            CHECK(IErrorInfo_GetSource(ei, &s) == S_OK && s && wcscmp(s, L"H86Src") == 0, "IErrorInfo::GetSource valid");
            if (s) SysFreeString(s);
            CHECK(IErrorInfo_GetGUID(ei, &og) == S_OK && memcmp(&og, &g, sizeof(g)) == 0, "IErrorInfo::GetGUID valid");
            CHECK(IErrorInfo_GetHelpContext(ei, &hc) == S_OK && hc == 77, "IErrorInfo::GetHelpContext valid");
            IErrorInfo_Release(ei);
        }
        ICreateErrorInfo_Release(cei);
    }

    HMODULE sh = LoadLibraryA("shell32.dll");
    if (sh) {
        typedef HRESULT (WINAPI *fpex_t)(const GUID *, DWORD, HANDLE, WCHAR *, DWORD);
        fpex_t pEx = (fpex_t)GetProcAddress(sh, "SHGetFolderPathEx");
        if (pEx) {
            static const GUID kWin = { 0xF38BF404, 0x1D43, 0x42F2, { 0x93,0x05,0x67,0xDE,0x0B,0x28,0xFC,0x23 } };
            CHECK(pEx(&kWin, 0, NULL, (WCHAR *)g_ro, MAX_PATH) == E_INVALIDARG, "SHGetFolderPathEx RO");
            WCHAR path[MAX_PATH] = {0};
            CHECK(pEx(&kWin, 0, NULL, path, MAX_PATH) == S_OK && path[0] != 0, "SHGetFolderPathEx valid");
        }
    }
}

/* ---------------- 8. ESENT (H86-AV-04 + H86-AV-05 + H86-PRF-09) ---------------- */

static void test_esent(void)
{
    HMODULE h = LoadLibraryA("esent.dll");
    CHECK(h != NULL, "load esent.dll");
    if (!h) return;
    typedef LONG (WINAPI *cr_t)(ULONG_PTR *, const char *);
    typedef LONG (WINAPI *init_t)(ULONG_PTR *);
    typedef LONG (WINAPI *term_t)(ULONG_PTR);
    typedef LONG (WINAPI *bses_t)(ULONG_PTR, ULONG_PTR *, const char *, const char *);
    typedef LONG (WINAPI *eses_t)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *cdb_t)(ULONG_PTR, const char *, const char *, ULONG *, ULONG);
    typedef LONG (WINAPI *ctbl_t)(ULONG_PTR, ULONG, const char *, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *mkey_t)(ULONG_PTR, ULONG_PTR, const void *, ULONG, ULONG);
    typedef LONG (WINAPI *rkey_t)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *, ULONG);
    typedef LONG (WINAPI *gciw_t)(ULONG_PTR, ULONG_PTR, WCHAR *, ULONG);
    typedef LONG (WINAPI *gcia_t)(ULONG_PTR, ULONG_PTR, char *, ULONG);

    cr_t pCr = (cr_t)GetProcAddress(h, "JetCreateInstanceA");
    init_t pInit = (init_t)GetProcAddress(h, "JetInit");
    term_t pTerm = (term_t)GetProcAddress(h, "JetTerm");
    bses_t pBses = (bses_t)GetProcAddress(h, "JetBeginSessionA");
    eses_t pEses = (eses_t)GetProcAddress(h, "JetEndSession");
    cdb_t pCdb = (cdb_t)GetProcAddress(h, "JetCreateDatabaseA");
    ctbl_t pCtbl = (ctbl_t)GetProcAddress(h, "JetCreateTableA");
    mkey_t pMkey = (mkey_t)GetProcAddress(h, "JetMakeKey");
    rkey_t pRkey = (rkey_t)GetProcAddress(h, "JetRetrieveKey");
    gciw_t pGciW = (gciw_t)GetProcAddress(h, "JetGetCurrentIndexW");
    gcia_t pGciA = (gcia_t)GetProcAddress(h, "JetGetCurrentIndexA");
    if (!pCr || !pInit || !pTerm || !pBses || !pEses || !pCdb || !pCtbl || !pMkey || !pRkey || !pGciW || !pGciA) return;

    char dbpath[MAX_PATH] = {0}, tmp[MAX_PATH] = {0};
    GetTempPathA(MAX_PATH, tmp);
    snprintf(dbpath, sizeof(dbpath), "%sh86_ese_%lu.edb", tmp, (unsigned long)GetCurrentProcessId());
    ULONG_PTR inst = 0, ses = 0, tbl = 0;
    ULONG dbid = 0;
    if (pCr(&inst, "h86_inst") == 0 && pInit(&inst) == 0) {
        if (pBses(inst, &ses, NULL, NULL) == 0) {
            if (pCdb(ses, dbpath, NULL, &dbid, 0x200 /* OverwriteExisting */) == 0 &&
                pCtbl(ses, dbid, "t1", 1, 100, &tbl) == 0) {
                const char key[] = "hello";
                CHECK(pMkey(ses, tbl, key, 5, 1 /* JET_bitNewKey */) == 0, "JetMakeKey");
                CHECK(pGciW(ses, tbl, (WCHAR *)g_ro, 64) != 0, "JetGetCurrentIndexW RO");
                CHECK(pGciA(ses, tbl, (char *)g_ro, 64) != 0, "JetGetCurrentIndexA RO");
                CHECK(pRkey(ses, tbl, g_ro, 16, NULL, 0) != 0, "JetRetrieveKey RO data");
                CHECK(pRkey(ses, tbl, NULL, 0, (ULONG *)g_ro, 0) != 0, "JetRetrieveKey RO actual");
                BYTE kbuf[16] = {0};
                ULONG act = 0;
                CHECK(pRkey(ses, tbl, kbuf, sizeof(kbuf), &act, 0) == 0 && act == 5 && memcmp(kbuf, key, 5) == 0,
                      "JetRetrieveKey valid act=%lu", (unsigned long)act);
                WCHAR iw[32] = {0};
                char ia[32] = {0};
                CHECK(pGciW(ses, tbl, iw, sizeof(iw)) == 0, "JetGetCurrentIndexW valid");
                CHECK(pGciA(ses, tbl, ia, sizeof(ia)) == 0, "JetGetCurrentIndexA valid");
            }
            pEses(ses, 0);
        }
        pTerm(inst);
    }
    DeleteFileA(dbpath);
}

/* ---------------- 9. userenv, NdrPipe, wpcap, mfformat, ole32_propset ---------------- */

static int g_pcap_cb_ok;
struct test_pcap_pkthdr { int32_t sec, usec; uint32_t caplen, len; };
static void __cdecl test_pcap_cb(BYTE *user, const struct test_pcap_pkthdr *h, const BYTE *data)
{
    (void)user;
    if (ptr_is_guest_ok(h) && ptr_is_guest_ok(data) && h->caplen == 4 &&
        data[0] == 0xDE && data[1] == 0xAD && data[2] == 0xBE && data[3] == 0xEF)
        g_pcap_cb_ok++;
}

static void test_misc_fixes(void)
{
    /* userenv (H86-AV-09) */
    HMODULE ue = LoadLibraryA("userenv.dll");
    if (ue) {
        typedef BOOL (WINAPI *au_w)(WCHAR *, DWORD *);
        typedef BOOL (WINAPI *au_a)(char *, DWORD *);
        au_w pW = (au_w)GetProcAddress(ue, "GetAllUsersProfileDirectoryW");
        au_a pA = (au_a)GetProcAddress(ue, "GetAllUsersProfileDirectoryA");
        if (pW && pA) {
            WCHAR wb[MAX_PATH] = {0};
            char ab[MAX_PATH] = {0};
            DWORD big = 0x80000000u;
            SetLastError(0);
            CHECK(!pA(ab, &big) && GetLastError() == ERROR_INVALID_PARAMETER, "userenv A >0x7FFF0000 sets ERROR_INVALID_PARAMETER");
            big = 0x80000000u;
            SetLastError(0);
            CHECK(!pW(wb, &big) && GetLastError() == ERROR_INVALID_PARAMETER, "userenv W >0x7FFF0000 sets ERROR_INVALID_PARAMETER");
            DWORD sz = MAX_PATH;
            CHECK(pW(wb, &sz) && wb[0] != 0, "GetAllUsersProfileDirectoryW valid");
            sz = MAX_PATH;
            CHECK(pA(ab, &sz) > 0 && ab[0] != 0, "GetAllUsersProfileDirectoryA valid");
            sz = MAX_PATH;
            CHECK(!pA((char *)g_ro, &sz) && GetLastError() == ERROR_INVALID_PARAMETER, "GetAllUsersProfileDirectoryA RO");
        }
    }

    /* rpcrt4 NdrPipePull/Push (H86-AV-09) */
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    if (rpc) {
        typedef void (WINAPI *pull_t)(char *, void *, ULONG, ULONG *);
        typedef void (WINAPI *push_t)(char *, void *, ULONG);
        pull_t pPull = (pull_t)GetProcAddress(rpc, "NdrPipePull");
        push_t pPush = (push_t)GetProcAddress(rpc, "NdrPipePush");
        if (pPull && pPush) {
            char st[32] = {0};
            pPush(st, g_na, 16);
            pPull(st, g_ro, 16, (ULONG *)g_ro);
        }
    }

    /* wpcap (H86-AV-02 + H86-AV-09) */
    HMODULE wp = LoadLibraryA("wpcap.dll");
    if (wp) {
        typedef int (__cdecl *bpfv_t)(const void *, int);
        typedef void *(__cdecl *openoff_t)(const char *, char *);
        typedef int (__cdecl *disp_t)(void *, int, void *, BYTE *);
        typedef void (__cdecl *cls_t)(void *);
        bpfv_t pBpf = (bpfv_t)GetProcAddress(wp, "bpf_validate");
        openoff_t pOff = (openoff_t)GetProcAddress(wp, "pcap_open_offline");
        disp_t pDisp = (disp_t)GetProcAddress(wp, "pcap_dispatch");
        cls_t pCls = (cls_t)GetProcAddress(wp, "pcap_close");
        if (pBpf) CHECK(pBpf(g_na, 1) == 0, "bpf_validate NA");
        if (pOff && pDisp && pCls) {
            char ppath[MAX_PATH] = {0}, tmp[MAX_PATH] = {0}, errbuf[256] = {0};
            GetTempPathA(MAX_PATH, tmp);
            snprintf(ppath, sizeof(ppath), "%sh86_%lu.pcap", tmp, (unsigned long)GetCurrentProcessId());
            FILE *f = fopen(ppath, "wb");
            if (f) {
                uint32_t ghdr[6] = { 0xa1b2c3d4u, 0x00040002u, 0, 0, 65535, 1 };
                uint32_t phdr[4] = { 1, 2, 4, 4 };
                BYTE pkt[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
                fwrite(ghdr, 4, 6, f);
                fwrite(phdr, 4, 4, f);
                fwrite(pkt, 1, 4, f);
                fclose(f);
                void *ph = pOff(ppath, errbuf);
                CHECK(ph != NULL, "pcap_open_offline err=%s", errbuf);
                if (ph) {
                    int n = pDisp(ph, 1, (void *)test_pcap_cb, NULL);
                    CHECK(n == 1 && g_pcap_cb_ok == 1, "pcap_dispatch guest staging n=%d ok=%d", n, g_pcap_cb_ok);
                    pCls(ph);
                }
                DeleteFileA(ppath);
            }
        }
    }

    /* mfformat EvrVideoMixer::GetAttributes (H86-AV-10) */
    HMODULE evr = LoadLibraryA("evr.dll");
    if (evr) {
        typedef HRESULT (WINAPI *mkvm_t)(IUnknown *, const GUID *, const GUID *, void **);
        mkvm_t pMk = (mkvm_t)GetProcAddress(evr, "MFCreateVideoMixer");
        if (pMk) {
            static const GUID kD3D9 = { 0xD0223B96, 0xBF7A, 0x43FD, { 0x92,0xBD,0xA4,0x3B,0x0D,0x82,0xB9,0xEB } };
            static const GUID kMFT  = { 0xBF94C121, 0x5B05, 0x4E6F, { 0x80,0x00,0xBA,0x59,0x89,0x61,0x41,0x4D } };
            IUnknown *mft = NULL;
            if (pMk(NULL, &kD3D9, &kMFT, (void **)&mft) == S_OK && mft) {
                typedef HRESULT (WINAPI *getattrs_t)(void *, void **);
                void **vtbl = *(void ***)mft;
                getattrs_t pGA = (getattrs_t)vtbl[8];
                CHECK(pGA(mft, (void **)g_ro) == E_POINTER, "EvrVideoMixer::GetAttributes RO");
                IUnknown *attrs = NULL;
                CHECK(pGA(mft, (void **)&attrs) == S_OK && attrs, "EvrVideoMixer::GetAttributes valid");
                if (attrs) IUnknown_Release(attrs);
                IUnknown_Release(mft);
            }
        }
    }

    /* ole32_propset StgCreatePropStg (H86-AV-11) */
    HMODULE ole = LoadLibraryA("ole32.dll");
    if (ole) {
        typedef HRESULT (WINAPI *cps_t)(IUnknown *, const GUID *, const GUID *, DWORD, DWORD, void **);
        cps_t pCps = (cps_t)GetProcAddress(ole, "StgCreatePropStg");
        if (pCps) {
            IStream *stm = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm) {
                static const GUID kFmt = { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB,0x91,0x08,0x00,0x2B,0x27,0xB3,0xD9 } };
                IUnknown *ps = NULL;
                CHECK(pCps((IUnknown *)stm, &kFmt, NULL, 0, 0, (void **)&ps) == S_OK && ps, "StgCreatePropStg");
                if (ps) IUnknown_Release(ps);
                IStream_Release(stm);
            }
        }
    }
}

int main(void)
{
    g_na = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_na && g_ro, "alloc guard pages");
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_setupapi();
    test_msi();
    test_gdiplus();
    test_monikers();
    test_typelib();
    test_netapi();
    test_errinfo_and_shell();
    test_esent();
    test_misc_fixes();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H86_P1_AV2_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H86_P1_AV2_1440 OK\n");
    return 0;
}
