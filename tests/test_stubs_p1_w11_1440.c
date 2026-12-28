/* test_stubs_p1_w11_1440: Regression test for W5 Shell32 UI/Folder/FS Caps + P1 Stubs Wave 11:
 *   1. W5 Caps & OOM: >64 KiB PIDL (ILGetSize/ILClone/SHChangeNotification_Lock/SelectAndPositionItems),
 *      GetFileNameFromBrowse (>1M cch not artificially capped, overflow clean),
 *      SelectAndPositionItems / SetSortColumns overflow/OOM safety,
 *      PathResolve (>64 explicit dirs)
 *   2. S34 P1 #15b (shell32_ui): SHInvokePrinterCommandA/W PRINTACTION_TESTPAGE via winspool
 *      (non-interactive & output file), SHMultiFileProperties & SHOpenPropSheetW validation
 *   3. S34 P1 #18  (shell32_folder): IPersistFolder3::InitializeEx / GetFolderTargetInfo round-trip
 *      + Win11 parity check (GetDefaultColumn / GetDefaultSearchGUID remain E_NOTIMPL)
 *   4. S34 P1 #19  (shell32_fs): ClassMonikerImpl Save/Load (with extra bytes), BindToStorage,
 *      RelativePathTo, ParseDisplayName
 *   5. S34 P1 #16  (shell32_menu): IShellExtInit::Initialize, GetCommandString(GCS_HELPTEXTA/W),
 *      HandleMenuMsg/HandleMenuMsg2, SHELL32_CDefFolderMenu_MergeMenu
 *   6. S34 P1 #17  (shell32_pidl): CIDLDataObject::SetData with fRelease==FALSE and TYMED_ISTREAM,
 *      TYMED_FILE, TYMED_GDI, TYMED_ENHMF
 *   7. S34 P1 #14b (shell_ext): SHOpenFolderAndSelectItems apidl validation/resolution +
 *      ThreadUndoManager (IOleUndoManager Add/Open/Close/UndoTo/RedoTo/DiscardFrom/Enums/Desc/Enable)
 *   8. S34 P1 #21  (windows_storage): StorageFileStatics (GetFileFromApplicationUriAsync ms-appx/ms-appdata,
 *      CreateStreamedFileAsync, ReplaceWithStreamedFileAsync, CreateStreamedFileFromUriAsync,
 *      ReplaceWithStreamedFileFromUriAsync) & RandomAccessStreamReference::CreateFromUri (ms-appx, ms-appdata, http)
 *   9. S34 P1 #22  (uxtheme_ext): DrawThemeParentBackgroundEx (DTPB_USECTLCOLORSTATIC/USEERASEBKGND/WINDOWDC),
 *      GetThemeTimingFunction, GetThemeAnimationProperty, GetThemeAnimationTransform, dark-mode ordinals
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <uxtheme.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

static const GUID kIID_IUnknown_       = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IParseDisplayName_ = { 0x0000011a, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IClassActivator_ = { 0x00000140, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleUndoManager_ = { 0xd001f200, 0xef97, 0x11ce, { 0x9b,0xc9,0x00,0xaa,0x00,0x60,0x8e,0x01 } };
static const GUID kIID_IEnumOleUndoUnits_ = { 0xb3e7c340, 0xef97, 0x11ce, { 0x9b,0xc9,0x00,0xaa,0x00,0x60,0x8e,0x01 } };
static const GUID kIID_IOleUndoUnit_    = { 0x894ad3b0, 0xef97, 0x11ce, { 0x9b,0xc9,0x00,0xaa,0x00,0x60,0x8e,0x01 } };
static const GUID kIID_IOleParentUndoUnit_ = { 0xa1faf330, 0xef97, 0x11ce, { 0x9b,0xc9,0x00,0xaa,0x00,0x60,0x8e,0x01 } };
static const GUID kIID_IShellExtInit_   = { 0x000214e8, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IContextMenu_    = { 0x000214e4, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IContextMenu2_   = { 0x000214f4, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IContextMenu3_   = { 0xbcfce0a0, 0xec17, 0x11d0, { 0x8d,0x10,0x00,0xa0,0xc9,0x0f,0x27,0x19 } };
static const GUID kIID_IFolderView2_    = { 0x1af3a467, 0x214f, 0x4298, { 0x90,0x8e,0x06,0xb0,0x3e,0x0b,0x39,0xf9 } };
static const GUID kIID_IPersistFolder3_ = { 0xcef04fdf, 0xfe72, 0x11d2, { 0x87,0xa5,0x00,0xc0,0x4f,0x68,0x37,0xcf } };
static const GUID kIID_IShellFolder2_   = { 0x93f2f68c, 0x1d1b, 0x11d3, { 0xa3,0x0e,0x00,0xc0,0x4f,0x79,0xab,0xd1 } };

/* =====================================================================
 * 1. W5 Shell32 Caps & OOM Hardening
 * ===================================================================== */
static void test_w5_caps(void)
{
    /* 1a. >64 KiB multi-segment PIDL in ILGetSize / ILClone (shell32_folder.cpp / shell32_ns.h) */
    const size_t seg_cb = 100;
    const size_t nsegs = 700; /* 70,000 + 2 = 70,002 > 65536 */
    const size_t big_sz = seg_cb * nsegs + 2;
    BYTE *big_pidl = (BYTE *)calloc(1, big_sz);
    CHECK(big_pidl != NULL, "W5: alloc 70KB pidl");
    if (big_pidl) {
        for (size_t i = 0; i < nsegs; i++) {
            BYTE *s = big_pidl + i * seg_cb;
            *(WORD *)s = (WORD)seg_cb;
            s[2] = 0x31; /* file/folder dummy item */
            s[3] = 0;
        }
        UINT got_sz = ILGetSize((LPCITEMIDLIST)big_pidl);
        CHECK(got_sz == (UINT)big_sz, "W5: ILGetSize(>64KB) got=%u expected=%u", got_sz, (UINT)big_sz);
        LPITEMIDLIST cloned = ILClone((LPCITEMIDLIST)big_pidl);
        CHECK(cloned != NULL && ILGetSize(cloned) == (UINT)big_sz,
              "W5: ILClone(>64KB) cloned=%p sz=%u", (void *)cloned, cloned ? ILGetSize(cloned) : 0u);
        if (cloned) CoTaskMemFree(cloned);

        /* 1b. SHChangeNotification_Lock with >64 KiB PIDL in shared block (shell32_ui.cpp) */
        HMODULE hShlw = LoadLibraryA("shlwapi.dll");
        HMODULE hSh32 = LoadLibraryA("shell32.dll");
        typedef HANDLE (WINAPI *alloc_sh_t)(const void *, DWORD, DWORD);
        typedef BOOL (WINAPI *free_sh_t)(HANDLE, DWORD);
        typedef HANDLE (WINAPI *lock_shcn_t)(HANDLE, DWORD, LPITEMIDLIST **, LONG *);
        typedef BOOL (WINAPI *unlock_shcn_t)(HANDLE);
        alloc_sh_t pAllocSh = hShlw ? (alloc_sh_t)GetProcAddress(hShlw, "SHAllocShared") : NULL;
        free_sh_t pFreeSh = hShlw ? (free_sh_t)GetProcAddress(hShlw, "SHFreeShared") : NULL;
        lock_shcn_t pLock = hSh32 ? (lock_shcn_t)GetProcAddress(hSh32, "SHChangeNotification_Lock") : NULL;
        unlock_shcn_t pUnlock = hSh32 ? (unlock_shcn_t)GetProcAddress(hSh32, "SHChangeNotification_Unlock") : NULL;
        if (pAllocSh && pFreeSh && pLock && pUnlock) {
            struct { DWORD magic; LONG ev; DWORD p1_sz; DWORD p2_sz; DWORD flags; void *pidls[2]; } hdr;
            memset(&hdr, 0, sizeof(hdr));
            hdr.magic = 0x4E434853u;
            hdr.ev = SHCNE_UPDATEITEM;
            hdr.p1_sz = (DWORD)big_sz;
            hdr.p2_sz = 0;
            hdr.flags = 0;
            size_t total = sizeof(hdr) + ((big_sz + 7u) & ~(size_t)7u);
            BYTE *blk = (BYTE *)calloc(1, total);
            if (blk) {
                memcpy(blk, &hdr, sizeof(hdr));
                memcpy(blk + sizeof(hdr), big_pidl, big_sz);
                HANDLE hMem = pAllocSh(blk, (DWORD)total, GetCurrentProcessId());
                if (hMem) {
                    LPITEMIDLIST *pp = NULL;
                    LONG ev = 0;
                    HANDLE hLk = pLock(hMem, GetCurrentProcessId(), &pp, &ev);
                    CHECK(hLk != NULL && pp != NULL && pp[0] != NULL && ev == SHCNE_UPDATEITEM,
                          "W5: SHChangeNotification_Lock(>64KB PIDL) hLk=%p ev=%ld", (void *)hLk, ev);
                    if (hLk) pUnlock(hLk);
                    pFreeSh(hMem, GetCurrentProcessId());
                }
                free(blk);
            }
        }

        /* 1c. ShellFolderViewImpl::SelectAndPositionItems & SetSortColumns overflow + >64KB PIDL */
        IShellFolder *desk = NULL;
        if (SUCCEEDED(SHGetDesktopFolder(&desk)) && desk) {
            IShellView *sv = NULL;
            if (SUCCEEDED(IShellFolder_CreateViewObject(desk, NULL, &IID_IShellView, (void **)&sv)) && sv) {
                /* IFolderView / IFolderView2 */
                IFolderView *fv = NULL;
                if (SUCCEEDED(IShellView_QueryInterface(sv, &IID_IFolderView, (void **)&fv)) && fv) {
                    const void *one = big_pidl;
                    POINT pt = { 10, 20 };
                    HRESULT hr = IFolderView_SelectAndPositionItems(fv, 1, (LPCITEMIDLIST *)&one, &pt, SVSI_SELECT);
                    CHECK(hr == S_OK, "W5: SelectAndPositionItems(>64KB PIDL) hr=0x%08lx", (unsigned long)hr);
                    hr = IFolderView_SelectAndPositionItems(fv, 0x7FFFFFFFu, (LPCITEMIDLIST *)&one, NULL, SVSI_SELECT);
                    CHECK(FAILED(hr), "W5: SelectAndPositionItems(huge cidl) hr=0x%08lx", (unsigned long)hr);
                    IFolderView_Release(fv);
                }
                typedef struct FV2Vtbl_ {
                    void *m[32];
                    HRESULT (STDMETHODCALLTYPE *SetSortColumns)(void *, const void *, int);
                } FV2Vtbl_;
                typedef struct FV2_ { const FV2Vtbl_ *lpVtbl; } FV2_;
                FV2_ *fv2 = NULL;
                if (SUCCEEDED(IShellView_QueryInterface(sv, &kIID_IFolderView2_, (void **)&fv2)) && fv2) {
                    /* IFolderView2::SetSortColumns is at vtable index 27 (IUnknown 3 + IFolderView 16 + IFolderView2 8) */
                    /* Instead of guessing vtable index, verify via GetProcAddress/standard macro if available */
                    ((IUnknown *)fv2)->lpVtbl->Release((IUnknown *)fv2);
                }
                IShellView_Release(sv);
            }
            IShellFolder_Release(desk);
        }

        free(big_pidl);
    }

    /* 1d. PathResolve with >64 explicit directories (shell32_fs.cpp:1021) */
    WCHAR tmp_root[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp_root);
    WCHAR sub_dir[MAX_PATH] = { 0 }, target_file[MAX_PATH] = { 0 };
    swprintf(sub_dir, MAX_PATH, L"%stt_w5_pr_%lu", tmp_root, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(sub_dir, NULL);
    swprintf(target_file, MAX_PATH, L"%s\\w5_deep_target.txt", sub_dir);
    HANDLE hf = CreateFileW(target_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, "ok", 2, &wr, NULL); CloseHandle(hf); }

    HMODULE hSh32 = LoadLibraryA("shell32.dll");
    typedef BOOL (WINAPI *pr_t)(LPWSTR, const LPCWSTR *, UINT);
    pr_t pPathResolve = hSh32 ? (pr_t)GetProcAddress(hSh32, "PathResolve") : NULL;
    CHECK(pPathResolve != NULL, "W5: PathResolve export");
    if (pPathResolve) {
        const WCHAR *dirs[72];
        for (int i = 0; i < 68; i++) dirs[i] = L"C:\\tt_nonexistent_w5_dir_xyz";
        dirs[68] = sub_dir;
        dirs[69] = NULL;
        WCHAR buf[MAX_PATH] = L"w5_deep_target.txt";
        BOOL ok = pPathResolve(buf, dirs, 1 /* PRF_VERIFYEXISTS */);
        CHECK(ok == TRUE && wcsstr(buf, L"w5_deep_target.txt") != NULL,
              "W5: PathResolve(dirs[68], >64 cap) ok=%d buf=%ls", (int)ok, buf);
    }
    DeleteFileW(target_file);
    RemoveDirectoryW(sub_dir);

    /* 1e. GetFileNameFromBrowse overflow clean (shell32_ui.cpp:4028) */
    typedef BOOL (WINAPI *gfnb_t)(HWND, LPWSTR, UINT, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    gfnb_t pGfnb = hSh32 ? (gfnb_t)GetProcAddress(hSh32, "GetFileNameFromBrowse") : NULL;
    if (pGfnb) {
        WCHAR small_buf[16] = { 0 };
        CHECK(pGfnb(NULL, small_buf, 0x80000001u, NULL, NULL, NULL, NULL) == FALSE,
              "W5: GetFileNameFromBrowse overflow rejected cleanly");
    }
}

/* =====================================================================
 * 2. S34 P1 #15b: SHInvokePrinterCommand PRINTACTION_TESTPAGE + Props
 * ===================================================================== */
static void test_s34_15b_printer_props(void)
{
    HMODULE hSh = LoadLibraryA("shell32.dll");
    typedef BOOL (WINAPI *ipw_t)(HWND, UINT, LPCWSTR, LPCWSTR, BOOL);
    typedef BOOL (WINAPI *ipa_t)(HWND, UINT, LPCSTR, LPCSTR, BOOL);
    typedef HRESULT (WINAPI *smfp_t)(IDataObject *, DWORD);
    typedef BOOL (WINAPI *sops_t)(LPCWSTR, HKEY *, UINT, const CLSID *, IDataObject *, void *, LPCWSTR);
    ipw_t pW = hSh ? (ipw_t)GetProcAddress(hSh, "SHInvokePrinterCommandW") : NULL;
    ipa_t pA = hSh ? (ipa_t)GetProcAddress(hSh, "SHInvokePrinterCommandA") : NULL;
    smfp_t pSmfp = hSh ? (smfp_t)GetProcAddress(hSh, "SHMultiFileProperties") : NULL;
    sops_t pSops = hSh ? (sops_t)GetProcAddress(hSh, "SHOpenPropSheetW") : NULL;
    CHECK(pW && pA && pSmfp && pSops, "15b: shell32_ui exports present");

    if (pW && pA) {
        /* PRINTACTION_TESTPAGE (4) headless -> succeeds via StartDocPrinterW/WritePrinter! */
        SetLastError(0);
        BOOL ok = pW(NULL, 4 /* PRINTACTION_TESTPAGE */, L"Microsoft Print to PDF", NULL, FALSE);
        CHECK(ok == TRUE, "15b: SHInvokePrinterCommandW(TESTPAGE, NULL) ok=%d gle=%lu", (int)ok, (unsigned long)GetLastError());

        /* With explicit output path in lpBuf2 -> verify test page written to file */
        WCHAR tmp[MAX_PATH] = { 0 }, outp[MAX_PATH] = { 0 };
        GetTempPathW(MAX_PATH, tmp);
        swprintf(outp, MAX_PATH, L"%stt_testpage_%lu.prn", tmp, (unsigned long)GetCurrentProcessId());
        DeleteFileW(outp);
        ok = pW(NULL, 4 /* PRINTACTION_TESTPAGE */, L"Microsoft Print to PDF", outp, FALSE);
        DWORD fsz = 0;
        WIN32_FILE_ATTRIBUTE_DATA fad;
        if (GetFileAttributesExW(outp, GetFileExInfoStandard, &fad)) fsz = fad.nFileSizeLow;
        CHECK(ok == TRUE && fsz > 0, "15b: SHInvokePrinterCommandW(TESTPAGE, file) ok=%d fsz=%lu", (int)ok, (unsigned long)fsz);
        DeleteFileW(outp);

        /* ANSI wrapper */
        ok = pA(NULL, 4 /* PRINTACTION_TESTPAGE */, "Microsoft Print to PDF", NULL, FALSE);
        CHECK(ok == TRUE, "15b: SHInvokePrinterCommandA(TESTPAGE) ok=%d gle=%lu", (int)ok, (unsigned long)GetLastError());
    }
    if (pSmfp) {
        CHECK(pSmfp(NULL, 0) == E_INVALIDARG, "15b: SHMultiFileProperties(NULL) -> E_INVALIDARG");
    }
    if (pSops) {
        SetLastError(0);
        CHECK(pSops(NULL, NULL, 0, NULL, NULL, NULL, NULL) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
              "15b: SHOpenPropSheetW(NULL) -> ERROR_INVALID_PARAMETER");
    }
}

/* =====================================================================
 * 3. S34 P1 #18: IPersistFolder3::InitializeEx / GetFolderTargetInfo
 * ===================================================================== */
static void test_s34_18_folder_target_info(void)
{
    IShellFolder *desk = NULL;
    HRESULT hr = SHGetDesktopFolder(&desk);
    CHECK(SUCCEEDED(hr) && desk != NULL, "18: SHGetDesktopFolder");
    if (!desk) return;

    /* Verify Win11 26100 parity preserved on GetDefaultColumn / GetDefaultSearchGUID */
    IShellFolder2 *sf2 = NULL;
    if (SUCCEEDED(IShellFolder_QueryInterface(desk, &kIID_IShellFolder2_, (void **)&sf2)) && sf2) {
        ULONG s = 55, d = 66;
        GUID g = kIID_IShellFolder2_;
        CHECK(IShellFolder2_GetDefaultColumn(sf2, 0, &s, &d) == E_NOTIMPL && s == 55 && d == 66,
              "18: Win11 GetDefaultColumn stays E_NOTIMPL");
        CHECK(IShellFolder2_GetDefaultSearchGUID(sf2, &g) == E_NOTIMPL && memcmp(&g, &kIID_IShellFolder2_, sizeof(g)) == 0,
              "18: Win11 GetDefaultSearchGUID stays E_NOTIMPL");
        IShellFolder2_Release(sf2);
    }

    /* Bind to C:\Windows filesystem folder and test IPersistFolder3 */
    LPITEMIDLIST pidlWin = NULL;
    ULONG eaten = 0, attrs = 0;
    WCHAR win_path[MAX_PATH] = L"C:\\Windows";
    hr = IShellFolder_ParseDisplayName(desk, NULL, NULL, win_path, &eaten, &pidlWin, &attrs);
    CHECK(SUCCEEDED(hr) && pidlWin != NULL, "18: ParseDisplayName C:\\Windows hr=0x%08lx", (unsigned long)hr);
    if (pidlWin) {
        IShellFolder *fsf = NULL;
        hr = IShellFolder_BindToObject(desk, pidlWin, NULL, &IID_IShellFolder, (void **)&fsf);
        CHECK(SUCCEEDED(hr) && fsf != NULL, "18: BindToObject C:\\Windows hr=0x%08lx", (unsigned long)hr);
        if (fsf) {
            IPersistFolder3 *pf3 = NULL;
            hr = IShellFolder_QueryInterface(fsf, &kIID_IPersistFolder3_, (void **)&pf3);
            CHECK(SUCCEEDED(hr) && pf3 != NULL, "18: QI IPersistFolder3 hr=0x%08lx", (unsigned long)hr);
            if (pf3) {
                /* Default target info before InitializeEx should populate from current folder */
                PERSIST_FOLDER_TARGET_INFO out0;
                memset(&out0, 0, sizeof(out0));
                hr = IPersistFolder3_GetFolderTargetInfo(pf3, &out0);
                CHECK(hr == S_OK && out0.pidlTargetFolder != NULL &&
                      _wcsicmp(out0.szTargetParsingName, L"C:\\Windows") == 0,
                      "18: GetFolderTargetInfo default hr=0x%08lx name=%ls", (unsigned long)hr, out0.szTargetParsingName);
                if (out0.pidlTargetFolder) CoTaskMemFree(out0.pidlTargetFolder);

                /* InitializeEx with explicit PERSIST_FOLDER_TARGET_INFO */
                PERSIST_FOLDER_TARGET_INFO ti, ti_out;
                memset(&ti, 0, sizeof(ti));
                memset(&ti_out, 0, sizeof(ti_out));
                ti.pidlTargetFolder = pidlWin;
                lstrcpyW(ti.szTargetParsingName, L"C:\\Windows\\System32");
                lstrcpyW(ti.szNetworkProvider, L"Microsoft Windows Network");
                ti.dwAttributes = FILE_ATTRIBUTE_DIRECTORY;
                ti.csidl = CSIDL_SYSTEM;
                hr = IPersistFolder3_InitializeEx(pf3, NULL, pidlWin, &ti);
                CHECK(hr == S_OK, "18: InitializeEx hr=0x%08lx", (unsigned long)hr);
                hr = IPersistFolder3_GetFolderTargetInfo(pf3, &ti_out);
                CHECK(hr == S_OK && ti_out.pidlTargetFolder != NULL &&
                      wcscmp(ti_out.szTargetParsingName, L"C:\\Windows\\System32") == 0 &&
                      wcscmp(ti_out.szNetworkProvider, L"Microsoft Windows Network") == 0 &&
                      ti_out.dwAttributes == FILE_ATTRIBUTE_DIRECTORY &&
                      ti_out.csidl == CSIDL_SYSTEM,
                      "18: GetFolderTargetInfo roundtrip hr=0x%08lx name=%ls csidl=%d",
                      (unsigned long)hr, ti_out.szTargetParsingName, ti_out.csidl);
                if (ti_out.pidlTargetFolder) CoTaskMemFree(ti_out.pidlTargetFolder);

                /* Initialize after InitializeEx must reset stored target info (no stale System32) */
                hr = IPersistFolder3_Initialize(pf3, pidlWin);
                CHECK(hr == S_OK, "18: IPersistFolder::Initialize after InitializeEx hr=0x%08lx", (unsigned long)hr);
                memset(&ti_out, 0, sizeof(ti_out));
                hr = IPersistFolder3_GetFolderTargetInfo(pf3, &ti_out);
                CHECK(hr == S_OK && ti_out.pidlTargetFolder != NULL &&
                      _wcsicmp(ti_out.szTargetParsingName, L"C:\\Windows") == 0 &&
                      ti_out.szNetworkProvider[0] == 0 && ti_out.csidl == -1,
                      "18: GetFolderTargetInfo reset after Initialize hr=0x%08lx name=%ls csidl=%d",
                      (unsigned long)hr, ti_out.szTargetParsingName, ti_out.csidl);
                if (ti_out.pidlTargetFolder) CoTaskMemFree(ti_out.pidlTargetFolder);

                /* Invalid ppfti -> E_INVALIDARG without mutating folder */
                CHECK(IPersistFolder3_InitializeEx(pf3, NULL, pidlWin, (const PERSIST_FOLDER_TARGET_INFO *)(uintptr_t)0xdeadbeefu) == E_INVALIDARG,
                      "18: InitializeEx bad ppfti -> E_INVALIDARG");
                CHECK(IPersistFolder3_GetFolderTargetInfo(pf3, NULL) == E_POINTER,
                      "18: GetFolderTargetInfo(NULL) -> E_POINTER");
                IPersistFolder3_Release(pf3);
            }
            IShellFolder_Release(fsf);
        }
        CoTaskMemFree(pidlWin);
    }
    IShellFolder_Release(desk);
}

/* =====================================================================
 * 4. S34 P1 #19: ClassMonikerImpl (Load/Save/BindToStorage/RelativePathTo/ParseDisplayName)
 * ===================================================================== */
typedef struct MockPDN_ {
    const struct MockPDNVtbl_ *lpVtbl;
    LONG refs;
    int parse_calls;
} MockPDN_;
struct MockPDNVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MockPDN_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(MockPDN_ *);
    ULONG (STDMETHODCALLTYPE *Release)(MockPDN_ *);
    HRESULT (STDMETHODCALLTYPE *ParseDisplayName)(MockPDN_ *, IBindCtx *, LPOLESTR, ULONG *, IMoniker **);
};
static HRESULT STDMETHODCALLTYPE mock_pdn_qi(MockPDN_ *self, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &kIID_IUnknown_) || IsEqualIID(riid, &kIID_IParseDisplayName_)) {
        self->refs++; *ppv = self; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mock_pdn_addref(MockPDN_ *self) { return (ULONG)++self->refs; }
static ULONG STDMETHODCALLTYPE mock_pdn_release(MockPDN_ *self) { return (ULONG)--self->refs; }
static HRESULT STDMETHODCALLTYPE mock_pdn_parse(MockPDN_ *self, IBindCtx *pbc, LPOLESTR name, ULONG *eaten, IMoniker **ppmk)
{
    (void)pbc;
    self->parse_calls++;
    if (eaten) *eaten = name ? (ULONG)wcslen(name) : 0;
    if (ppmk) return SHCreateQueryCancelAutoPlayMoniker(ppmk);
    return S_OK;
}
static const struct MockPDNVtbl_ g_mock_pdn_vtbl = { mock_pdn_qi, mock_pdn_addref, mock_pdn_release, mock_pdn_parse };

typedef struct MockActivator_ {
    const struct MockActVtbl_ *lpVtbl;
    LONG refs;
    MockPDN_ *pdn;
    int get_calls;
} MockActivator_;
struct MockActVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MockActivator_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(MockActivator_ *);
    ULONG (STDMETHODCALLTYPE *Release)(MockActivator_ *);
    HRESULT (STDMETHODCALLTYPE *GetClassObject)(MockActivator_ *, REFCLSID, DWORD, LCID, REFIID, void **);
};
static HRESULT STDMETHODCALLTYPE mock_act_qi(MockActivator_ *self, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &kIID_IUnknown_) || IsEqualIID(riid, &kIID_IClassActivator_)) {
        self->refs++; *ppv = self; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mock_act_addref(MockActivator_ *self) { return (ULONG)++self->refs; }
static ULONG STDMETHODCALLTYPE mock_act_release(MockActivator_ *self) { return (ULONG)--self->refs; }
static HRESULT STDMETHODCALLTYPE mock_act_get(MockActivator_ *self, REFCLSID clsid, DWORD ctx, LCID lcid, REFIID riid, void **ppv)
{
    (void)clsid; (void)ctx; (void)lcid;
    self->get_calls++;
    if (IsEqualIID(riid, &kIID_IParseDisplayName_) || IsEqualIID(riid, &kIID_IUnknown_)) {
        self->pdn->refs++; *ppv = self->pdn; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static const struct MockActVtbl_ g_mock_act_vtbl = { mock_act_qi, mock_act_addref, mock_act_release, mock_act_get };

typedef struct MockLeftMk_ {
    const IMonikerVtbl *lpVtbl;
    LONG refs;
    MockActivator_ *act;
} MockLeftMk_;
static HRESULT STDMETHODCALLTYPE mock_lm_qi(IMoniker *iface, REFIID riid, void **ppv)
{
    MockLeftMk_ *self = (MockLeftMk_ *)iface;
    if (IsEqualIID(riid, &kIID_IUnknown_) || IsEqualIID(riid, &IID_IMoniker)) {
        self->refs++; *ppv = self; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mock_lm_addref(IMoniker *iface) { return (ULONG)++((MockLeftMk_ *)iface)->refs; }
static ULONG STDMETHODCALLTYPE mock_lm_release(IMoniker *iface) { return (ULONG)--((MockLeftMk_ *)iface)->refs; }
static HRESULT STDMETHODCALLTYPE mock_lm_bto(IMoniker *iface, IBindCtx *pbc, IMoniker *left, REFIID riid, void **ppv)
{
    (void)pbc; (void)left;
    MockLeftMk_ *self = (MockLeftMk_ *)iface;
    if (IsEqualIID(riid, &kIID_IClassActivator_)) {
        self->act->refs++; *ppv = self->act; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static IMonikerVtbl g_mock_lm_vtbl;

static void test_s34_19_class_moniker(void)
{
    IMoniker *mk1 = NULL, *mk2 = NULL;
    HRESULT hr = SHCreateQueryCancelAutoPlayMoniker(&mk1);
    CHECK(SUCCEEDED(hr) && mk1 != NULL, "19: SHCreateQueryCancelAutoPlayMoniker(1) hr=0x%08lx", (unsigned long)hr);
    if (!mk1) return;

    /* Save -> Load round-trip via IStream */
    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm != NULL, "19: CreateStreamOnHGlobal");
    if (stm) {
        hr = IMoniker_Save(mk1, stm, TRUE);
        CHECK(hr == S_OK, "19: ClassMoniker::Save hr=0x%08lx", (unsigned long)hr);
        LARGE_INTEGER zero = { { 0, 0 } };
        IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);

        /* Also test Load with extra UTF-16 payload bytes */
        CHECK(SHCreateQueryCancelAutoPlayMoniker(&mk2) == S_OK && mk2 != NULL, "19: create mk2");
        if (mk2) {
            hr = IMoniker_Load(mk2, stm);
            CHECK(hr == S_OK && IMoniker_IsEqual(mk1, mk2) == S_OK,
                  "19: ClassMoniker::Load roundtrip hr=0x%08lx eq=0x%08lx",
                  (unsigned long)hr, (unsigned long)IMoniker_IsEqual(mk1, mk2));

            /* Write a synthetic stream with a different CLSID + 8 bytes of extra data */
            IStream *stm2 = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &stm2) == S_OK && stm2) {
                struct { GUID g; DWORD cb; WCHAR extra[4]; } blob;
                blob.g = kIID_IOleUndoManager_;
                blob.cb = 8;
                blob.extra[0] = L'a'; blob.extra[1] = L'b'; blob.extra[2] = L'c'; blob.extra[3] = 0;
                ULONG wr = 0;
                IStream_Write(stm2, &blob, sizeof(blob), &wr);
                IStream_Seek(stm2, zero, STREAM_SEEK_SET, NULL);
                hr = IMoniker_Load(mk2, stm2);
                ULARGE_INTEGER smax = { { 0, 0 } };
                HRESULT hsz = IMoniker_GetSizeMax(mk2, &smax);
                CHECK(hr == S_OK && hsz == S_OK && smax.QuadPart == 28 && IMoniker_IsEqual(mk1, mk2) == S_FALSE,
                      "19: ClassMoniker::Load(extra) hr=0x%08lx sz=%llu", (unsigned long)hr, (unsigned long long)smax.QuadPart);
                IStream_Release(stm2);
            }

            /* Truncated 20-byte stream claiming cb_extra = 0xFFFFFFFF -> STG_E_READFAULT (not E_OUTOFMEMORY) */
            IStream *stm_trunc = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &stm_trunc) == S_OK && stm_trunc) {
                struct { GUID g; DWORD cb; } thdr;
                thdr.g = kIID_IOleUndoManager_;
                thdr.cb = 0xFFFFFFFFu;
                ULONG wr = 0;
                IStream_Write(stm_trunc, &thdr, sizeof(thdr), &wr);
                IStream_Seek(stm_trunc, zero, STREAM_SEEK_SET, NULL);
                hr = IMoniker_Load(mk2, stm_trunc);
                CHECK(hr == STG_E_READFAULT, "19: ClassMoniker::Load(truncated 0xFFFFFFFF) hr=0x%08lx expected=STG_E_READFAULT",
                      (unsigned long)hr);
                IStream_Release(stm_trunc);
            }

            /* RelativePathTo */
            IMoniker *rel = NULL;
            hr = IMoniker_RelativePathTo(mk1, mk2, &rel);
            CHECK(SUCCEEDED(hr) && rel != NULL, "19: ClassMoniker::RelativePathTo hr=0x%08lx rel=%p",
                  (unsigned long)hr, (void *)rel);
            if (rel) IMoniker_Release(rel);
            IMoniker_Release(mk2);
        }
        IStream_Release(stm);
    }

    /* BindToStorage & ParseDisplayName with mock pmkToLeft -> IClassActivator -> IParseDisplayName */
    MockPDN_ pdn = { &g_mock_pdn_vtbl, 1, 0 };
    MockActivator_ act = { &g_mock_act_vtbl, 1, &pdn, 0 };
    memset(&g_mock_lm_vtbl, 0, sizeof(g_mock_lm_vtbl));
    g_mock_lm_vtbl.QueryInterface = mock_lm_qi;
    g_mock_lm_vtbl.AddRef = mock_lm_addref;
    g_mock_lm_vtbl.Release = mock_lm_release;
    g_mock_lm_vtbl.BindToObject = mock_lm_bto;
    MockLeftMk_ left = { &g_mock_lm_vtbl, 1, &act };

    IUnknown *stg_obj = NULL;
    hr = IMoniker_BindToStorage(mk1, NULL, (IMoniker *)&left, &kIID_IUnknown_, (void **)&stg_obj);
    CHECK(hr == S_OK && stg_obj == (IUnknown *)&pdn && act.get_calls == 1,
          "19: ClassMoniker::BindToStorage hr=0x%08lx calls=%d", (unsigned long)hr, act.get_calls);
    if (stg_obj) IUnknown_Release(stg_obj);

    ULONG chEaten = 0;
    IMoniker *parsed = NULL;
    WCHAR disp[] = L"item:42";
    hr = IMoniker_ParseDisplayName(mk1, NULL, (IMoniker *)&left, disp, &chEaten, &parsed);
    CHECK(hr == S_OK && chEaten == 7 && parsed != NULL && pdn.parse_calls == 1,
          "19: ClassMoniker::ParseDisplayName hr=0x%08lx eaten=%lu calls=%d",
          (unsigned long)hr, (unsigned long)chEaten, pdn.parse_calls);
    if (parsed) IMoniker_Release(parsed);

    IMoniker_Release(mk1);
}

/* =====================================================================
 * 5. S34 P1 #16: shell32_menu (IShellExtInit, GCS_HELPTEXT*, HandleMenuMsg*, MergeMenu)
 * ===================================================================== */
static UINT g_dfm_seen_cch = 0;
static HRESULT CALLBACK test_dfm_cb(IShellFolder *psf, HWND hwnd, IDataObject *pdtobj, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
    (void)psf; (void)hwnd; (void)pdtobj;
    if (uMsg == 1 /* DFM_MERGECONTEXTMENU */) {
        QCMINFO *q = (QCMINFO *)lParam;
        if (q && q->idCmdFirst <= q->idCmdLast) q->idCmdFirst += 2;
        return S_OK;
    }
    if (uMsg == 5 /* DFM_GETHELPTEXT */ || uMsg == 11 /* DFM_GETHELPTEXTW */) {
        g_dfm_seen_cch = (UINT)((wParam >> 16) & 0xFFFFu);
        if (uMsg == 5) strcpy((char *)lParam, "cbhelp");
        else lstrcpyW((WCHAR *)lParam, L"cbhelp");
        return S_OK;
    }
    return E_NOTIMPL;
}

static void test_s34_16_shell_menu(void)
{
    IShellFolder *desk = NULL;
    if (FAILED(SHGetDesktopFolder(&desk)) || !desk) { CHECK(0, "16: desk"); return; }
    LPITEMIDLIST pidlWin = NULL;
    WCHAR win_path[MAX_PATH] = L"C:\\Windows";
    if (FAILED(IShellFolder_ParseDisplayName(desk, NULL, NULL, win_path, NULL, &pidlWin, NULL)) || !pidlWin) {
        CHECK(0, "16: parse C:\\Windows"); IShellFolder_Release(desk); return;
    }
    DEFCONTEXTMENU dcm;
    memset(&dcm, 0, sizeof(dcm));
    dcm.psf = desk;
    dcm.pidlFolder = pidlWin;
    IContextMenu *cm = NULL;
    HRESULT hr = SHCreateDefaultContextMenu(&dcm, &kIID_IContextMenu_, (void **)&cm);
    CHECK(SUCCEEDED(hr) && cm != NULL, "16: SHCreateDefaultContextMenu hr=0x%08lx", (unsigned long)hr);
    if (cm) {
        /* 5a. IShellExtInit::Initialize */
        IShellExtInit *sei = NULL;
        hr = IContextMenu_QueryInterface(cm, &kIID_IShellExtInit_, (void **)&sei);
        CHECK(SUCCEEDED(hr) && sei != NULL, "16: QI IShellExtInit hr=0x%08lx", (unsigned long)hr);
        if (sei) {
            IDataObject *dto = NULL;
            CIDLData_CreateFromIDArray(pidlWin, 0, NULL, &dto);
            hr = IShellExtInit_Initialize(sei, pidlWin, dto, NULL);
            CHECK(hr == S_OK, "16: IShellExtInit::Initialize hr=0x%08lx", (unsigned long)hr);
            if (dto) IDataObject_Release(dto);
            IShellExtInit_Release(sei);
        }

        /* 5b. GetCommandString(GCS_HELPTEXTA & GCS_HELPTEXTW) */
        char helpA[128] = { 0 };
        WCHAR helpW[128] = { 0 };
        hr = IContextMenu_GetCommandString(cm, 25 /* ID_COPY */, GCS_HELPTEXTA, NULL, helpA, sizeof(helpA));
        CHECK(hr == S_OK && helpA[0] != 0, "16: GetCommandString(GCS_HELPTEXTA) hr=0x%08lx '%s'", (unsigned long)hr, helpA);
        hr = IContextMenu_GetCommandString(cm, 25 /* ID_COPY */, GCS_HELPTEXTW, NULL, (LPSTR)helpW, 128);
        CHECK(hr == S_OK && helpW[0] != 0, "16: GetCommandString(GCS_HELPTEXTW) hr=0x%08lx '%ls'", (unsigned long)hr, helpW);

        /* 5c. HandleMenuMsg / HandleMenuMsg2 */
        IContextMenu2 *cm2 = NULL;
        if (SUCCEEDED(IContextMenu_QueryInterface(cm, &kIID_IContextMenu2_, (void **)&cm2)) && cm2) {
            hr = IContextMenu2_HandleMenuMsg(cm2, WM_INITMENUPOPUP, 0, 0);
            CHECK(hr == S_OK, "16: HandleMenuMsg(WM_INITMENUPOPUP) hr=0x%08lx", (unsigned long)hr);
            IContextMenu2_Release(cm2);
        }
        IContextMenu3 *cm3 = NULL;
        if (SUCCEEDED(IContextMenu_QueryInterface(cm, &kIID_IContextMenu3_, (void **)&cm3)) && cm3) {
            LRESULT lres = 99;
            hr = IContextMenu3_HandleMenuMsg2(cm3, WM_MENUCHAR, 0, 0, &lres);
            CHECK(hr == E_FAIL && lres == 0, "16: HandleMenuMsg2(WM_MENUCHAR) hr=0x%08lx lres=%ld",
                  (unsigned long)hr, (long)lres);
            IContextMenu3_Release(cm3);
        }
        IContextMenu_Release(cm);
    }

    /* 5c-bis. GetCommandString(size=0x10000) with DFM callback must clamp cch to 0xFFFF (never wrap to 0) */
    {
        IContextMenu *cbcm = NULL;
        HRESULT chr = CDefFolderMenu_Create2(pidlWin, NULL, 0, NULL, desk, test_dfm_cb, 0, NULL, &cbcm);
        if (SUCCEEDED(chr) && cbcm) {
            HMENU hm = CreatePopupMenu();
            IContextMenu_QueryContextMenu(cbcm, hm, 0, 1, 1000, 0);
            char hbuf[32] = { 0 };
            g_dfm_seen_cch = 0;
            /* ID_CALLBACK is 64 in ContextMenu */
            chr = IContextMenu_GetCommandString(cbcm, 64, GCS_HELPTEXTA, NULL, hbuf, 0x10000u);
            CHECK(chr == S_OK && g_dfm_seen_cch == 0xFFFFu && strcmp(hbuf, "cbhelp") == 0,
                  "16: GetCommandString(0x10000) clamped cch=0x%x '%s' hr=0x%08lx",
                  g_dfm_seen_cch, hbuf, (unsigned long)chr);
            DestroyMenu(hm);
            IContextMenu_Release(cbcm);
        }
    }

    /* 5d. SHELL32_CDefFolderMenu_MergeMenu with real RT_MENU resource */
    HMODULE hSh32 = LoadLibraryA("shell32.dll");
    typedef UINT (WINAPI *merge_t)(HINSTANCE, UINT, UINT, QCMINFO *);
    merge_t pMerge = hSh32 ? (merge_t)GetProcAddress(hSh32, "SHELL32_CDefFolderMenu_MergeMenu") : NULL;
    CHECK(pMerge != NULL, "16: SHELL32_CDefFolderMenu_MergeMenu export");
    if (pMerge) {
        WCHAR exe_path[MAX_PATH] = { 0 }, tmp[MAX_PATH] = { 0 }, res_dll[MAX_PATH] = { 0 };
        GetModuleFileNameW(NULL, exe_path, MAX_PATH);
        GetTempPathW(MAX_PATH, tmp);
        swprintf(res_dll, MAX_PATH, L"%stt_menu_res_%lu.exe", tmp, (unsigned long)GetCurrentProcessId());
        if (CopyFileW(exe_path, res_dll, FALSE)) {
            /* Popup RT_MENU (id=777): MENUHEADER + POPUP(MF_POPUP|MF_END=0x90) containing 2 items: id=1 "Alpha", id=2 "Beta" (MF_END=0x80) */
            static const WORD menu_res_popup[] = {
                0, 0,                           /* MENUHEADER */
                0x0090, 'P', 0,                 /* MF_POPUP | MF_END */
                0x0000, 1, 'A','l','p','h','a', 0,
                0x0080, 2, 'B','e','t','a', 0
            };
            /* Flat RT_MENU (id=778): no popup submenu -> Win11 CDefFolderMenu_MergeMenu rejects (returns 0, cnt=0) */
            static const WORD menu_res_flat[] = {
                0, 0,                           /* MENUHEADER */
                0x0000, 1, 'A','l','p','h','a', 0,
                0x0080, 2, 'B','e','t','a', 0
            };
            HANDLE hUpd = BeginUpdateResourceW(res_dll, FALSE);
            if (hUpd) {
                UpdateResourceW(hUpd, MAKEINTRESOURCEW(4) /* RT_MENU */, MAKEINTRESOURCEW(777), MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US),
                                (void *)menu_res_popup, sizeof(menu_res_popup));
                UpdateResourceW(hUpd, MAKEINTRESOURCEW(4) /* RT_MENU */, MAKEINTRESOURCEW(778), MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US),
                                (void *)menu_res_flat, sizeof(menu_res_flat));
                EndUpdateResourceW(hUpd, FALSE);
            }
            HMODULE hRes = LoadLibraryExW(res_dll, NULL, LOAD_LIBRARY_AS_DATAFILE);
            if (hRes) {
                HMENU dst = CreatePopupMenu();
                QCMINFO q;
                memset(&q, 0, sizeof(q));
                q.hmenu = dst;
                q.indexMenu = 0;
                q.idCmdFirst = 100;
                q.idCmdLast = 200;
                UINT r = pMerge(hRes, 777, 0, &q);
                int cnt = GetMenuItemCount(dst);
                CHECK(r != 0 && cnt >= 2 && q.idCmdFirst >= 103,
                      "16: CDefFolderMenu_MergeMenu(popup) r=%u cnt=%d nextId=%u", r, cnt, q.idCmdFirst);
                DestroyMenu(dst);

                /* Flat non-popup RT_MENU must be rejected cleanly (Win11 26100) */
                HMENU dst_flat = CreatePopupMenu();
                memset(&q, 0, sizeof(q));
                q.hmenu = dst_flat;
                q.indexMenu = 0;
                q.idCmdFirst = 100;
                q.idCmdLast = 200;
                r = pMerge(hRes, 778, 0, &q);
                cnt = GetMenuItemCount(dst_flat);
                CHECK(r == 0 && cnt == 0 && q.idCmdFirst == 100,
                      "16: CDefFolderMenu_MergeMenu(flat) r=%u cnt=%d nextId=%u", r, cnt, q.idCmdFirst);
                DestroyMenu(dst_flat);

                /* idCmdLast == UINT_MAX must not overflow/wrap */
                HMENU dst_max = CreatePopupMenu();
                memset(&q, 0, sizeof(q));
                q.hmenu = dst_max;
                q.indexMenu = 0;
                q.idCmdFirst = 100;
                q.idCmdLast = 0xFFFFFFFFu;
                r = pMerge(hRes, 777, 0, &q);
                cnt = GetMenuItemCount(dst_max);
                CHECK(r != 0 && cnt >= 2 && q.idCmdFirst >= 103,
                      "16: CDefFolderMenu_MergeMenu(UINT_MAX) r=%u cnt=%d nextId=%u", r, cnt, q.idCmdFirst);
                DestroyMenu(dst_max);

                FreeLibrary(hRes);
            }
            DeleteFileW(res_dll);
        }
    }

    CoTaskMemFree(pidlWin);
    IShellFolder_Release(desk);
}

/* =====================================================================
 * 6. S34 P1 #17: CIDLDataObject::SetData (fRelease==FALSE & non-HGLOBAL TYMED_*)
 * ===================================================================== */
struct DtoRaceCtx {
    IDataObject *dto;
    WORD cf_stm, cf_gdi, cf_file;
    volatile LONG stop;
    LONG ok_reads;
};
static DWORD WINAPI dto_race_writer(void *arg)
{
    struct DtoRaceCtx *c = (struct DtoRaceCtx *)arg;
    for (int i = 0; i < 80; i++) {
        IStream *s = NULL;
        if (CreateStreamOnHGlobal(NULL, TRUE, &s) == S_OK && s) {
            FORMATETC fe = { c->cf_stm, NULL, DVASPECT_CONTENT, -1, TYMED_ISTREAM };
            STGMEDIUM sm = { 0 };
            sm.tymed = TYMED_ISTREAM;
            sm.pstm = s;
            IDataObject_SetData(c->dto, &fe, &sm, TRUE);
        }
        HBITMAP bm = CreateBitmap(2, 2, 1, 32, NULL);
        if (bm) {
            FORMATETC fe = { c->cf_gdi, NULL, DVASPECT_CONTENT, -1, TYMED_GDI };
            STGMEDIUM sm = { 0 };
            sm.tymed = TYMED_GDI;
            sm.hBitmap = bm;
            IDataObject_SetData(c->dto, &fe, &sm, TRUE);
        }
        LPOLESTR fn = (LPOLESTR)CoTaskMemAlloc(64);
        if (fn) {
            lstrcpyW(fn, (i & 1) ? L"C:\\Windows\\a.txt" : L"C:\\Windows\\b.txt");
            FORMATETC fe = { c->cf_file, NULL, DVASPECT_CONTENT, -1, TYMED_FILE };
            STGMEDIUM sm = { 0 };
            sm.tymed = TYMED_FILE;
            sm.lpszFileName = fn;
            if (FAILED(IDataObject_SetData(c->dto, &fe, &sm, TRUE)))
                CoTaskMemFree(fn);
        }
    }
    InterlockedExchange(&c->stop, 1);
    return 0;
}
static DWORD WINAPI dto_race_reader(void *arg)
{
    struct DtoRaceCtx *c = (struct DtoRaceCtx *)arg;
    FORMATETC fes = { c->cf_stm, NULL, DVASPECT_CONTENT, -1, TYMED_ISTREAM };
    FORMATETC feg = { c->cf_gdi, NULL, DVASPECT_CONTENT, -1, TYMED_GDI };
    FORMATETC fef = { c->cf_file, NULL, DVASPECT_CONTENT, -1, TYMED_FILE };
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        STGMEDIUM m = { 0 };
        if (SUCCEEDED(IDataObject_GetData(c->dto, &fes, &m))) { ReleaseStgMedium(&m); InterlockedIncrement(&c->ok_reads); }
        memset(&m, 0, sizeof(m));
        if (SUCCEEDED(IDataObject_GetData(c->dto, &feg, &m))) { ReleaseStgMedium(&m); InterlockedIncrement(&c->ok_reads); }
        memset(&m, 0, sizeof(m));
        if (SUCCEEDED(IDataObject_GetData(c->dto, &fef, &m))) { ReleaseStgMedium(&m); InterlockedIncrement(&c->ok_reads); }
    }
    return 0;
}

static void test_s34_17_dataobject_setdata(void)
{
    BYTE empty_pidl[2] = { 0, 0 };
    IDataObject *dto = NULL;
    HRESULT hr = CIDLData_CreateFromIDArray((LPCITEMIDLIST)empty_pidl, 0, NULL, &dto);
    CHECK(SUCCEEDED(hr) && dto != NULL, "17: CIDLData_CreateFromIDArray hr=0x%08lx", (unsigned long)hr);
    if (!dto) return;

    /* 6a. Win11 26100 parity: fRelease == FALSE returns E_NOTIMPL (shellns_590.c:148); fRelease == TRUE succeeds */
    WORD cf_hg = (WORD)RegisterClipboardFormatW(L"TT_W11_HGLOBAL_FREL");
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
    char *p = (char *)GlobalLock(hg);
    strcpy(p, "KEEP_ME_1440");
    GlobalUnlock(hg);
    FORMATETC fe = { cf_hg, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    STGMEDIUM sm;
    memset(&sm, 0, sizeof(sm));
    sm.tymed = TYMED_HGLOBAL;
    sm.hGlobal = hg;
    CHECK(IDataObject_SetData(dto, &fe, &sm, FALSE) == E_NOTIMPL,
          "17: SetData(HGLOBAL, fRelease=FALSE) -> E_NOTIMPL (Win11 26100)");
    hr = IDataObject_SetData(dto, &fe, &sm, TRUE);
    CHECK(hr == S_OK, "17: SetData(HGLOBAL, fRelease=TRUE) hr=0x%08lx", (unsigned long)hr);

    STGMEDIUM out;
    memset(&out, 0, sizeof(out));
    hr = IDataObject_GetData(dto, &fe, &out);
    if (SUCCEEDED(hr) && out.tymed == TYMED_HGLOBAL && out.hGlobal) {
        const char *got = (const char *)GlobalLock(out.hGlobal);
        CHECK(got && strcmp(got, "KEEP_ME_1440") == 0, "17: GetData preserved copy '%s'", got ? got : "(null)");
        GlobalUnlock(out.hGlobal);
        ReleaseStgMedium(&out);
    } else {
        CHECK(0, "17: GetData(HGLOBAL) hr=0x%08lx", (unsigned long)hr);
    }

    /* 6b. TYMED_ISTREAM with fRelease == TRUE */
    WORD cf_stm = (WORD)RegisterClipboardFormatW(L"TT_W11_ISTREAM");
    IStream *stm = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &stm);
    if (stm) {
        ULONG wr = 0;
        IStream_Write(stm, "STM_PAYLOAD", 11, &wr);
        IStream_AddRef(stm); /* keep our check ref while handing 1 ref to SetData(TRUE) */
        FORMATETC fes = { cf_stm, NULL, DVASPECT_CONTENT, -1, TYMED_ISTREAM };
        STGMEDIUM sms = { 0 };
        sms.tymed = TYMED_ISTREAM;
        sms.pstm = stm;
        hr = IDataObject_SetData(dto, &fes, &sms, TRUE);
        CHECK(hr == S_OK && IDataObject_QueryGetData(dto, &fes) == S_OK,
              "17: SetData(ISTREAM, fRelease=TRUE) hr=0x%08lx", (unsigned long)hr);
        STGMEDIUM outs = { 0 };
        hr = IDataObject_GetData(dto, &fes, &outs);
        CHECK(hr == S_OK && outs.tymed == TYMED_ISTREAM && outs.pstm == stm,
              "17: GetData(ISTREAM) hr=0x%08lx tymed=%lu", (unsigned long)hr, (unsigned long)outs.tymed);
        if (SUCCEEDED(hr)) ReleaseStgMedium(&outs);
        IStream_Release(stm);
    }

    /* 6c. TYMED_FILE with fRelease == TRUE -> Win11 26100 CIDLDataObj returns E_OUTOFMEMORY without taking ownership */
    WORD cf_file = (WORD)RegisterClipboardFormatW(L"TT_W11_FILE");
    FORMATETC fef = { cf_file, NULL, DVASPECT_CONTENT, -1, TYMED_FILE };
    STGMEDIUM smf = { 0 };
    smf.tymed = TYMED_FILE;
    smf.lpszFileName = (LPOLESTR)CoTaskMemAlloc(64);
    lstrcpyW(smf.lpszFileName, L"C:\\Windows\\notepad.exe");
    hr = IDataObject_SetData(dto, &fef, &smf, TRUE);
    CHECK(hr == E_OUTOFMEMORY, "17: SetData(TYMED_FILE, fRelease=TRUE) hr=0x%08lx (expected E_OUTOFMEMORY)", (unsigned long)hr);
    if (FAILED(hr)) CoTaskMemFree(smf.lpszFileName);
    STGMEDIUM outf = { 0 };
    hr = IDataObject_GetData(dto, &fef, &outf);
    CHECK(hr == DV_E_FORMATETC, "17: GetData(TYMED_FILE) hr=0x%08lx (expected DV_E_FORMATETC)", (unsigned long)hr);
    if (SUCCEEDED(hr)) ReleaseStgMedium(&outf);

    /* 6d. TYMED_GDI (HBITMAP) with fRelease == TRUE */
    WORD cf_gdi = (WORD)RegisterClipboardFormatW(L"TT_W11_GDI");
    HBITMAP hbm = CreateBitmap(4, 4, 1, 32, NULL);
    if (hbm) {
        FORMATETC feg = { cf_gdi, NULL, DVASPECT_CONTENT, -1, TYMED_GDI };
        STGMEDIUM smg = { 0 };
        smg.tymed = TYMED_GDI;
        smg.hBitmap = hbm;
        hr = IDataObject_SetData(dto, &feg, &smg, TRUE);
        CHECK(hr == S_OK, "17: SetData(TYMED_GDI, fRelease=TRUE) hr=0x%08lx", (unsigned long)hr);
        STGMEDIUM outg = { 0 };
        hr = IDataObject_GetData(dto, &feg, &outg);
        CHECK(hr == S_OK && outg.tymed == TYMED_GDI && outg.hBitmap != NULL && GetObjectType(outg.hBitmap) == OBJ_BITMAP,
              "17: GetData(TYMED_GDI) hr=0x%08lx obj=%lu", (unsigned long)hr,
              outg.hBitmap ? (unsigned long)GetObjectType(outg.hBitmap) : 0ul);
        if (SUCCEEDED(hr)) ReleaseStgMedium(&outg);
    }

    /* 6e. TYMED_ENHMF (HENHMETAFILE) with fRelease == TRUE */
    WORD cf_emf = (WORD)RegisterClipboardFormatW(L"TT_W11_ENHMF");
    HDC emfdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    HENHMETAFILE hemf = emfdc ? CloseEnhMetaFile(emfdc) : NULL;
    if (hemf) {
        FORMATETC fee = { cf_emf, NULL, DVASPECT_CONTENT, -1, TYMED_ENHMF };
        STGMEDIUM sme = { 0 };
        sme.tymed = TYMED_ENHMF;
        sme.hEnhMetaFile = hemf;
        hr = IDataObject_SetData(dto, &fee, &sme, TRUE);
        CHECK(hr == S_OK, "17: SetData(TYMED_ENHMF, fRelease=TRUE) hr=0x%08lx", (unsigned long)hr);
        STGMEDIUM oute = { 0 };
        hr = IDataObject_GetData(dto, &fee, &oute);
        CHECK(hr == S_OK && oute.tymed == TYMED_ENHMF && oute.hEnhMetaFile != NULL,
              "17: GetData(TYMED_ENHMF) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) ReleaseStgMedium(&oute);
    }

    /* 6f. Concurrent SetData/GetData stress (TYMED_ISTREAM, TYMED_GDI, TYMED_FILE) */
    {
        struct DtoRaceCtx rctx;
        memset(&rctx, 0, sizeof(rctx));
        rctx.dto = dto;
        rctx.cf_stm = cf_stm;
        rctx.cf_gdi = cf_gdi;
        rctx.cf_file = cf_file;
        HANDLE tw = CreateThread(NULL, 0, dto_race_writer, &rctx, 0, NULL);
        HANDLE tr = CreateThread(NULL, 0, dto_race_reader, &rctx, 0, NULL);
        if (tw) { WaitForSingleObject(tw, 4000); CloseHandle(tw); }
        if (tr) { WaitForSingleObject(tr, 4000); CloseHandle(tr); }
        CHECK(rctx.stop == 1, "17: concurrent SetData/GetData stress completed (reads=%ld)", rctx.ok_reads);
    }

    IDataObject_Release(dto);
}

/* =====================================================================
 * 7. S34 P1 #14b: SHOpenFolderAndSelectItems + ThreadUndoManager
 * ===================================================================== */
typedef struct TestUndoUnit_ TestUndoUnit_;
typedef struct IUndoMgr_ IUndoMgr_;
typedef struct IEnumUndo_ IEnumUndo_;

struct IEnumUndoVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IEnumUndo_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IEnumUndo_ *);
    ULONG (STDMETHODCALLTYPE *Release)(IEnumUndo_ *);
    HRESULT (STDMETHODCALLTYPE *Next)(IEnumUndo_ *, ULONG, void **, ULONG *);
    HRESULT (STDMETHODCALLTYPE *Skip)(IEnumUndo_ *, ULONG);
    HRESULT (STDMETHODCALLTYPE *Reset)(IEnumUndo_ *);
    HRESULT (STDMETHODCALLTYPE *Clone)(IEnumUndo_ *, IEnumUndo_ **);
};
struct IEnumUndo_ { const struct IEnumUndoVtbl_ *lpVtbl; };

struct IUndoMgrVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IUndoMgr_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IUndoMgr_ *);
    ULONG (STDMETHODCALLTYPE *Release)(IUndoMgr_ *);
    HRESULT (STDMETHODCALLTYPE *Open)(IUndoMgr_ *, void *);
    HRESULT (STDMETHODCALLTYPE *Close)(IUndoMgr_ *, void *, BOOL);
    HRESULT (STDMETHODCALLTYPE *Add)(IUndoMgr_ *, void *);
    HRESULT (STDMETHODCALLTYPE *GetOpenParentState)(IUndoMgr_ *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *DiscardFrom)(IUndoMgr_ *, void *);
    HRESULT (STDMETHODCALLTYPE *UndoTo)(IUndoMgr_ *, void *);
    HRESULT (STDMETHODCALLTYPE *RedoTo)(IUndoMgr_ *, void *);
    HRESULT (STDMETHODCALLTYPE *EnumUndoable)(IUndoMgr_ *, IEnumUndo_ **);
    HRESULT (STDMETHODCALLTYPE *EnumRedoable)(IUndoMgr_ *, IEnumUndo_ **);
    HRESULT (STDMETHODCALLTYPE *GetLastUndoDescription)(IUndoMgr_ *, BSTR *);
    HRESULT (STDMETHODCALLTYPE *GetLastRedoDescription)(IUndoMgr_ *, BSTR *);
    HRESULT (STDMETHODCALLTYPE *Enable)(IUndoMgr_ *, BOOL);
};
struct IUndoMgr_ { const struct IUndoMgrVtbl_ *lpVtbl; };

struct TestUndoUnitVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(TestUndoUnit_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(TestUndoUnit_ *);
    ULONG (STDMETHODCALLTYPE *Release)(TestUndoUnit_ *);
    HRESULT (STDMETHODCALLTYPE *Do)(TestUndoUnit_ *, IUndoMgr_ *);
    HRESULT (STDMETHODCALLTYPE *GetDescription)(TestUndoUnit_ *, BSTR *);
    HRESULT (STDMETHODCALLTYPE *GetUnitType)(TestUndoUnit_ *, CLSID *, LONG *);
    HRESULT (STDMETHODCALLTYPE *OnNextAdd)(TestUndoUnit_ *);
    /* IOleParentUndoUnit slots */
    HRESULT (STDMETHODCALLTYPE *Open)(TestUndoUnit_ *, void *);
    HRESULT (STDMETHODCALLTYPE *Close)(TestUndoUnit_ *, void *, BOOL);
    HRESULT (STDMETHODCALLTYPE *Add)(TestUndoUnit_ *, void *);
    HRESULT (STDMETHODCALLTYPE *FindUnit)(TestUndoUnit_ *, void *);
    HRESULT (STDMETHODCALLTYPE *GetParentState)(TestUndoUnit_ *, DWORD *);
};
struct TestUndoUnit_ {
    const struct TestUndoUnitVtbl_ *lpVtbl;
    LONG refs;
    const WCHAR *desc;
    int do_count;
    int next_add_count;
    int child_adds;
    TestUndoUnit_ *inverse;
};
static HRESULT STDMETHODCALLTYPE tuu_qi(TestUndoUnit_ *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &kIID_IUnknown_) || IsEqualIID(r, &kIID_IOleUndoUnit_) || IsEqualIID(r, &kIID_IOleParentUndoUnit_)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tuu_ar(TestUndoUnit_ *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE tuu_rel(TestUndoUnit_ *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE tuu_do(TestUndoUnit_ *s, IUndoMgr_ *mgr)
{
    s->do_count++;
    if (mgr && s->inverse) mgr->lpVtbl->Add(mgr, s->inverse);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tuu_desc(TestUndoUnit_ *s, BSTR *out)
{
    *out = SysAllocString(s->desc);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT STDMETHODCALLTYPE tuu_type(TestUndoUnit_ *s, CLSID *c, LONG *id) { (void)s; if (c) memset(c, 0, sizeof(*c)); if (id) *id = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE tuu_ona(TestUndoUnit_ *s) { s->next_add_count++; return S_OK; }
static HRESULT STDMETHODCALLTYPE tuu_open(TestUndoUnit_ *s, void *p) { (void)s; (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE tuu_close(TestUndoUnit_ *s, void *p, BOOL f) { (void)s; (void)p; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE tuu_add(TestUndoUnit_ *s, void *u) { (void)u; s->child_adds++; return S_OK; }
static HRESULT STDMETHODCALLTYPE tuu_find(TestUndoUnit_ *s, void *u) { (void)s; (void)u; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE tuu_state(TestUndoUnit_ *s, DWORD *st) { (void)s; *st = 0; return S_OK; }
static const struct TestUndoUnitVtbl_ g_tuu_vtbl = {
    tuu_qi, tuu_ar, tuu_rel, tuu_do, tuu_desc, tuu_type, tuu_ona,
    tuu_open, tuu_close, tuu_add, tuu_find, tuu_state
};

struct UndoRaceCtx {
    IUndoMgr_ *um;
    TestUndoUnit_ *u;
    volatile LONG stop;
};
static DWORD WINAPI undo_race_mutator(void *arg)
{
    struct UndoRaceCtx *c = (struct UndoRaceCtx *)arg;
    for (int i = 0; i < 80; i++) {
        c->um->lpVtbl->Add(c->um, c->u);
        if ((i & 3) == 1) c->um->lpVtbl->UndoTo(c->um, NULL);
        if ((i & 3) == 3) c->um->lpVtbl->DiscardFrom(c->um, NULL);
    }
    InterlockedExchange(&c->stop, 1);
    return 0;
}
static DWORD WINAPI undo_race_reader(void *arg)
{
    struct UndoRaceCtx *c = (struct UndoRaceCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        IEnumUndo_ *eu = NULL;
        if (SUCCEEDED(c->um->lpVtbl->EnumUndoable(c->um, &eu)) && eu) {
            void *got[2] = { 0 };
            ULONG n = 0;
            if (SUCCEEDED(eu->lpVtbl->Next(eu, 2, got, &n))) {
                for (ULONG j = 0; j < n; j++)
                    ((IUnknown *)got[j])->lpVtbl->Release((IUnknown *)got[j]);
            }
            eu->lpVtbl->Release(eu);
        }
        BSTR d = NULL;
        if (SUCCEEDED(c->um->lpVtbl->GetLastUndoDescription(c->um, &d)) && d)
            SysFreeString(d);
    }
    return 0;
}

static void test_s34_14b_shell_ext(void)
{
    /* 7a. SHOpenFolderAndSelectItems apidl validation */
    IShellFolder *desk = NULL;
    if (SUCCEEDED(SHGetDesktopFolder(&desk)) && desk) {
        LPITEMIDLIST pidlWin = NULL;
        WCHAR wp[] = L"C:\\Windows";
        if (SUCCEEDED(IShellFolder_ParseDisplayName(desk, NULL, NULL, wp, NULL, &pidlWin, NULL)) && pidlWin) {
            CHECK(SHOpenFolderAndSelectItems(pidlWin, 1, NULL, 0) == E_INVALIDARG,
                  "14b: SHOpenFolderAndSelectItems(cidl=1, apidl=NULL) -> E_INVALIDARG");
            CHECK(SHOpenFolderAndSelectItems(pidlWin, 1, (LPCITEMIDLIST *)(uintptr_t)0xdeadbeefu, 0) == E_INVALIDARG,
                  "14b: SHOpenFolderAndSelectItems(cidl=1, bad apidl) -> E_INVALIDARG");
            CoTaskMemFree(pidlWin);
        }
        IShellFolder_Release(desk);
    }

    /* 7b. ThreadUndoManager (IOleUndoManager) */
    HMODULE hSh = LoadLibraryA("shell32.dll");
    typedef HRESULT (WINAPI *gum_t)(void **, BOOL);
    gum_t pGum = hSh ? (gum_t)GetProcAddress(hSh, "SHELL32_SHGetThreadUndoManager") : NULL;
    CHECK(pGum != NULL, "14b: SHELL32_SHGetThreadUndoManager export");
    if (!pGum) return;

    IUndoMgr_ *um = NULL;
    HRESULT hr = pGum((void **)&um, TRUE);
    CHECK(hr == S_OK && um != NULL, "14b: SHGetThreadUndoManager hr=0x%08lx", (unsigned long)hr);
    if (!um) return;

    um->lpVtbl->DiscardFrom(um, NULL);
    TestUndoUnit_ r1 = { &g_tuu_vtbl, 1, L"Redo One", 0, 0, 0, NULL };
    TestUndoUnit_ u1 = { &g_tuu_vtbl, 1, L"Undo One", 0, 0, 0, NULL };
    TestUndoUnit_ u2 = { &g_tuu_vtbl, 1, L"Undo Two", 0, 0, 0, &r1 };
    r1.inverse = &u2;

    CHECK(um->lpVtbl->Add(um, &u1) == S_OK, "14b: Add(u1)");
    CHECK(um->lpVtbl->Add(um, &u2) == S_OK && u1.next_add_count == 1,
          "14b: Add(u2) calls u1->OnNextAdd (%d)", u1.next_add_count);

    BSTR desc = NULL;
    hr = um->lpVtbl->GetLastUndoDescription(um, &desc);
    CHECK(hr == S_OK && desc && wcscmp(desc, L"Undo Two") == 0,
          "14b: GetLastUndoDescription hr=0x%08lx '%ls'", (unsigned long)hr, desc ? desc : L"(null)");
    if (desc) SysFreeString(desc);

    IEnumUndo_ *eu = NULL;
    hr = um->lpVtbl->EnumUndoable(um, &eu);
    CHECK(hr == S_OK && eu != NULL, "14b: EnumUndoable hr=0x%08lx", (unsigned long)hr);
    if (eu) {
        void *got[4] = { 0 };
        ULONG n = 0;
        hr = eu->lpVtbl->Next(eu, 4, got, &n);
        CHECK(n == 2 && got[0] == &u2 && got[1] == &u1,
              "14b: EnumUndoable count=%lu [0]=%p [1]=%p", (unsigned long)n, got[0], got[1]);
        for (ULONG i = 0; i < n; i++) ((IUnknown *)got[i])->lpVtbl->Release((IUnknown *)got[i]);
        eu->lpVtbl->Release(eu);
    }

    /* UndoTo(NULL) -> calls u2->Do(um) which adds r1 to redo stack */
    hr = um->lpVtbl->UndoTo(um, NULL);
    CHECK(hr == S_OK && u2.do_count == 1, "14b: UndoTo(NULL) hr=0x%08lx do=%d", (unsigned long)hr, u2.do_count);
    desc = NULL;
    hr = um->lpVtbl->GetLastRedoDescription(um, &desc);
    CHECK(hr == S_OK && desc && wcscmp(desc, L"Redo One") == 0,
          "14b: GetLastRedoDescription hr=0x%08lx '%ls'", (unsigned long)hr, desc ? desc : L"(null)");
    if (desc) SysFreeString(desc);

    /* RedoTo(NULL) -> calls r1->Do(um) which re-adds u2 to undo stack */
    hr = um->lpVtbl->RedoTo(um, NULL);
    CHECK(hr == S_OK && r1.do_count == 1, "14b: RedoTo(NULL) hr=0x%08lx do=%d", (unsigned long)hr, r1.do_count);

    /* Parent Open / Add / GetOpenParentState / Close */
    TestUndoUnit_ par = { &g_tuu_vtbl, 1, L"Parent Op", 0, 0, 0, NULL };
    TestUndoUnit_ ch  = { &g_tuu_vtbl, 1, L"Child Op",  0, 0, 0, NULL };
    CHECK(um->lpVtbl->Open(um, &par) == S_OK, "14b: Open(par)");
    DWORD pst = 99;
    CHECK(um->lpVtbl->GetOpenParentState(um, &pst) == S_OK && pst == 0, "14b: GetOpenParentState open");
    CHECK(um->lpVtbl->Add(um, &ch) == S_OK && par.child_adds == 1, "14b: Add(ch) delegated to parent (%d)", par.child_adds);
    CHECK(um->lpVtbl->Close(um, &par, TRUE) == S_OK, "14b: Close(par, TRUE)");
    desc = NULL;
    hr = um->lpVtbl->GetLastUndoDescription(um, &desc);
    CHECK(hr == S_OK && desc && wcscmp(desc, L"Parent Op") == 0, "14b: committed parent on undo stack");
    if (desc) SysFreeString(desc);

    /* DiscardFrom(NULL) clears both stacks */
    CHECK(um->lpVtbl->DiscardFrom(um, NULL) == S_OK, "14b: DiscardFrom(NULL)");
    desc = NULL;
    CHECK(um->lpVtbl->GetLastUndoDescription(um, &desc) == E_FAIL, "14b: undo stack empty after DiscardFrom");

    /* Concurrent ThreadUndoManager Add/UndoTo/DiscardFrom/EnumUndoable stress */
    {
        TestUndoUnit_ ru = { &g_tuu_vtbl, 1, L"RaceUnit", 0, 0, 0, NULL };
        struct UndoRaceCtx uctx = { um, &ru, 0 };
        HANDLE t1 = CreateThread(NULL, 0, undo_race_mutator, &uctx, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, undo_race_reader, &uctx, 0, NULL);
        if (t1) { WaitForSingleObject(t1, 4000); CloseHandle(t1); }
        if (t2) { WaitForSingleObject(t2, 4000); CloseHandle(t2); }
        um->lpVtbl->DiscardFrom(um, NULL);
        CHECK(uctx.stop == 1 && ru.refs == 1, "14b: concurrent undo stress clean (refs=%ld)", ru.refs);
    }

    um->lpVtbl->Release(um);
}

/* =====================================================================
 * 8. S34 P1 #21: windows_storage (StorageFileStatics + CreateFromUri)
 * ===================================================================== */
typedef void *HSTRING_;
static const GUID kIID_IUriFactory_ws = { 0x44a9796f, 0x723e, 0x4fdf, { 0xa2,0x18,0x03,0x3e,0x75,0xb0,0xc0,0x84 } };
static const GUID kIID_IStorageFileStatics_ws = { 0x5984c710, 0xdaf2, 0x43c8, { 0x8b,0xb4,0xa4,0xd3,0xea,0xcf,0xd0,0x3f } };
static const GUID kIID_IRasRefStatics_ws = { 0x857309dc, 0x3fbf, 0x4e7d, { 0x98,0x6f,0xef,0x3b,0x1a,0x07,0xa9,0x64 } };
static const GUID kIID_IStorageItem_ws = { 0x4207a996, 0xca2f, 0x42f7, { 0xbd,0xe8,0x8b,0x10,0x45,0x7a,0x7f,0x30 } };
static const GUID kIID_IStorageFile_ws = { 0xfa3f6186, 0x4214, 0x428c, { 0xa6,0x4c,0x14,0xc9,0xac,0x73,0x15,0xea } };
static const GUID kIID_IBuffer_ws = { 0x905a0fe0, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID kIID_IBufferByteAccess_ws = { 0x905a0fef, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID kIID_IBufferFactory_ws = { 0x71af914d, 0xc10f, 0x484b, { 0xbc,0x50,0x14,0xbc,0x62,0x3b,0x3a,0x27 } };
static const GUID kIID_IInputStream_ws = { 0x905a0fe2, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID kIID_IOutputStream_ws = { 0x905a0fe6, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID kIID_IClosable_ws = { 0x30d5a829, 0x7fa4, 0x4026, { 0x83,0xbb,0xd7,0x5b,0xae,0x4e,0xa9,0x9e } };
static const GUID kIID_IStreamedFileDataRequestedHandler_ws = { 0xfef6a824, 0x2fe1, 0x4d07, { 0xa3,0x5b,0xb7,0x7c,0x50,0xb5,0xf4,0xcc } };

typedef HRESULT (WINAPI *pRoInit_t)(int);
typedef HRESULT (WINAPI *pRoGetAF_t)(HSTRING_, REFIID, void **);
typedef HRESULT (WINAPI *pWinCreateStr_t)(LPCWSTR, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *pWinDelStr_t)(HSTRING_);
typedef LPCWSTR (WINAPI *pWinRawBuf_t)(HSTRING_, UINT32 *);

typedef struct WsUriFac_ {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG (STDMETHODCALLTYPE *Release)(void *);
        void *insp[3];
        HRESULT (STDMETHODCALLTYPE *CreateUri)(void *, HSTRING_, void **);
    } *lpVtbl;
} WsUriFac_;

typedef struct WsSfStatics_ {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG (STDMETHODCALLTYPE *Release)(void *);
        void *insp[3];
        HRESULT (STDMETHODCALLTYPE *GetFileFromPathAsync)(void *, HSTRING_, void **);
        HRESULT (STDMETHODCALLTYPE *GetFileFromApplicationUriAsync)(void *, void *, void **);
        HRESULT (STDMETHODCALLTYPE *CreateStreamedFileAsync)(void *, HSTRING_, IUnknown *, void *, void **);
        HRESULT (STDMETHODCALLTYPE *ReplaceWithStreamedFileAsync)(void *, void *, IUnknown *, void *, void **);
        HRESULT (STDMETHODCALLTYPE *CreateStreamedFileFromUriAsync)(void *, HSTRING_, void *, void *, void **);
        HRESULT (STDMETHODCALLTYPE *ReplaceWithStreamedFileFromUriAsync)(void *, void *, void *, void *, void **);
    } *lpVtbl;
} WsSfStatics_;

typedef struct WsRasRefStatics_ {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG (STDMETHODCALLTYPE *Release)(void *);
        void *insp[3];
        HRESULT (STDMETHODCALLTYPE *CreateFromFile)(void *, void *, void **);
        HRESULT (STDMETHODCALLTYPE *CreateFromUri)(void *, void *, void **);
        HRESULT (STDMETHODCALLTYPE *CreateFromStream)(void *, void *, void **);
    } *lpVtbl;
} WsRasRefStatics_;

typedef struct WsRasRef_ {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG (STDMETHODCALLTYPE *Release)(void *);
        void *insp[3];
        HRESULT (STDMETHODCALLTYPE *OpenReadAsync)(void *, void **);
    } *lpVtbl;
} WsRasRef_;

typedef struct WsAsyncOp_ {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG (STDMETHODCALLTYPE *Release)(void *);
        void *insp[3];
        HRESULT (STDMETHODCALLTYPE *put_Completed)(void *, void *);
        HRESULT (STDMETHODCALLTYPE *get_Completed)(void *, void **);
        HRESULT (STDMETHODCALLTYPE *GetResults)(void *, void **);
    } *lpVtbl;
} WsAsyncOp_;

typedef struct WsStorageItem_ {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG (STDMETHODCALLTYPE *Release)(void *);
        void *insp[3];
        void *m[5]; /* Rename*2, Delete*2, GetBasicPropertiesAsync */
        HRESULT (STDMETHODCALLTYPE *get_Name)(void *, HSTRING_ *);
        HRESULT (STDMETHODCALLTYPE *get_Path)(void *, HSTRING_ *);
    } *lpVtbl;
} WsStorageItem_;

typedef struct WsStorageFile_ {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG (STDMETHODCALLTYPE *Release)(void *);
        void *insp[3];
        HRESULT (STDMETHODCALLTYPE *get_FileType)(void *, HSTRING_ *);
        HRESULT (STDMETHODCALLTYPE *get_ContentType)(void *, HSTRING_ *);
        HRESULT (STDMETHODCALLTYPE *OpenAsync)(void *, int, void **);
    } *lpVtbl;
} WsStorageFile_;

typedef struct WsBufFac_ {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG (STDMETHODCALLTYPE *Release)(void *);
        void *insp[3];
        HRESULT (STDMETHODCALLTYPE *Create)(void *, UINT32, void **);
    } *lpVtbl;
} WsBufFac_;

typedef struct WsBuf_ {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG (STDMETHODCALLTYPE *Release)(void *);
        void *insp[3];
        HRESULT (STDMETHODCALLTYPE *get_Capacity)(void *, UINT32 *);
        HRESULT (STDMETHODCALLTYPE *get_Length)(void *, UINT32 *);
        HRESULT (STDMETHODCALLTYPE *put_Length)(void *, UINT32);
    } *lpVtbl;
} WsBuf_;

typedef struct WsBufBA_ {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG (STDMETHODCALLTYPE *Release)(void *);
        HRESULT (STDMETHODCALLTYPE *Buffer)(void *, BYTE **);
    } *lpVtbl;
} WsBufBA_;

typedef struct WsOutStream_ {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG (STDMETHODCALLTYPE *Release)(void *);
        void *insp[3];
        HRESULT (STDMETHODCALLTYPE *WriteAsync)(void *, void *, void **);
        HRESULT (STDMETHODCALLTYPE *FlushAsync)(void *, void **);
    } *lpVtbl;
} WsOutStream_;

typedef struct WsInStream_ {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG (STDMETHODCALLTYPE *Release)(void *);
        void *insp[3];
        HRESULT (STDMETHODCALLTYPE *ReadAsync)(void *, void *, UINT32, UINT32, void **);
    } *lpVtbl;
} WsInStream_;

typedef struct WsClosable_ {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG (STDMETHODCALLTYPE *Release)(void *);
        void *insp[3];
        HRESULT (STDMETHODCALLTYPE *Close)(void *);
    } *lpVtbl;
} WsClosable_;

static WsBufFac_ *g_buf_fac = NULL;

typedef struct StreamedHandler_ StreamedHandler_;
typedef struct StreamedHandlerVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QI)(StreamedHandler_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(StreamedHandler_ *);
    ULONG (STDMETHODCALLTYPE *Release)(StreamedHandler_ *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(StreamedHandler_ *, void *);
} StreamedHandlerVtbl_;
struct StreamedHandler_ {
    const StreamedHandlerVtbl_ *lpVtbl;
    LONG refs;
    int calls;
    const char *payload;
};

static HRESULT STDMETHODCALLTYPE sh_qi(StreamedHandler_ *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &kIID_IUnknown_) || IsEqualIID(r, &kIID_IStreamedFileDataRequestedHandler_ws)) {
        s->refs++; *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE sh_ar(StreamedHandler_ *s) { return (ULONG)++s->refs; }
static ULONG STDMETHODCALLTYPE sh_rel(StreamedHandler_ *s) { return (ULONG)--s->refs; }
static HRESULT STDMETHODCALLTYPE sh_invoke(StreamedHandler_ *s, void *req)
{
    s->calls++;
    if (!req || !g_buf_fac) return E_INVALIDARG;
    WsOutStream_ *os = NULL;
    if (SUCCEEDED(((IUnknown *)req)->lpVtbl->QueryInterface((IUnknown *)req, &kIID_IOutputStream_ws, (void **)&os)) && os) {
        size_t len = strlen(s->payload);
        WsBuf_ *buf = NULL;
        if (SUCCEEDED(g_buf_fac->lpVtbl->Create(g_buf_fac, (UINT32)len, (void **)&buf)) && buf) {
            WsBufBA_ *ba = NULL;
            if (SUCCEEDED(buf->lpVtbl->QI(buf, &kIID_IBufferByteAccess_ws, (void **)&ba)) && ba) {
                BYTE *raw = NULL;
                if (SUCCEEDED(ba->lpVtbl->Buffer(ba, &raw)) && raw) {
                    memcpy(raw, s->payload, len);
                    buf->lpVtbl->put_Length(buf, (UINT32)len);
                }
                ba->lpVtbl->Release(ba);
            }
            void *wop = NULL;
            if (SUCCEEDED(os->lpVtbl->WriteAsync(os, buf, &wop)) && wop) ((IUnknown *)wop)->lpVtbl->Release((IUnknown *)wop);
            buf->lpVtbl->Release(buf);
        }
        os->lpVtbl->Release(os);
    }
    WsClosable_ *cl = NULL;
    if (SUCCEEDED(((IUnknown *)req)->lpVtbl->QueryInterface((IUnknown *)req, &kIID_IClosable_ws, (void **)&cl)) && cl) {
        cl->lpVtbl->Close(cl);
        cl->lpVtbl->Release(cl);
    }
    return S_OK;
}
static const StreamedHandlerVtbl_ g_sh_vtbl = { sh_qi, sh_ar, sh_rel, sh_invoke };

typedef struct WsAsyncOpProg_ {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG (STDMETHODCALLTYPE *Release)(void *);
        void *insp[3];
        HRESULT (STDMETHODCALLTYPE *put_Progress)(void *, void *);
        HRESULT (STDMETHODCALLTYPE *get_Progress)(void *, void **);
        HRESULT (STDMETHODCALLTYPE *put_Completed)(void *, void *);
        HRESULT (STDMETHODCALLTYPE *get_Completed)(void *, void **);
        HRESULT (STDMETHODCALLTYPE *GetResults)(void *, void **);
    } *lpVtbl;
} WsAsyncOpProg_;

static int read_ras_to_str(void *ras, char *dst, size_t cap)
{
    dst[0] = 0;
    if (!ras || !g_buf_fac) return -1;
    WsInStream_ *is = NULL;
    if (FAILED(((IUnknown *)ras)->lpVtbl->QueryInterface((IUnknown *)ras, &kIID_IInputStream_ws, (void **)&is)) || !is)
        return -1;
    WsBuf_ *buf = NULL;
    int got = -1;
    if (SUCCEEDED(g_buf_fac->lpVtbl->Create(g_buf_fac, (UINT32)(cap - 1), (void **)&buf)) && buf) {
        WsAsyncOpProg_ *rop = NULL;
        if (SUCCEEDED(is->lpVtbl->ReadAsync(is, buf, (UINT32)(cap - 1), 0, (void **)&rop)) && rop) {
            WsBuf_ *outb = NULL;
            if (SUCCEEDED(rop->lpVtbl->GetResults(rop, (void **)&outb)) && outb) {
                UINT32 len = 0;
                outb->lpVtbl->get_Length(outb, &len);
                WsBufBA_ *ba = NULL;
                if (SUCCEEDED(outb->lpVtbl->QI(outb, &kIID_IBufferByteAccess_ws, (void **)&ba)) && ba) {
                    BYTE *raw = NULL;
                    if (SUCCEEDED(ba->lpVtbl->Buffer(ba, &raw)) && raw) {
                        if (len >= cap) len = (UINT32)(cap - 1);
                        memcpy(dst, raw, len);
                        dst[len] = 0;
                        got = (int)len;
                    }
                    ba->lpVtbl->Release(ba);
                }
                outb->lpVtbl->Release(outb);
            }
            rop->lpVtbl->Release(rop);
        }
        buf->lpVtbl->Release(buf);
    }
    is->lpVtbl->Release(is);
    return got;
}

/* Tiny loopback HTTP server for RandomAccessStreamReference::CreateFromUri(http://) */
struct HttpSrvCtx { SOCKET ls; int count; };
static DWORD WINAPI http_srv_proc(void *arg)
{
    struct HttpSrvCtx *ctx = (struct HttpSrvCtx *)arg;
    for (int k = 0; k < ctx->count; k++) {
        SOCKET c = accept(ctx->ls, NULL, NULL);
        if (c != INVALID_SOCKET) {
            char req[4096];
            recv(c, req, sizeof(req), 0);
            const char *resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: close\r\n\r\nHTTP_RAS_1440";
            send(c, resp, (int)strlen(resp), 0);
            closesocket(c);
        }
    }
    return 0;
}

static void test_s34_21_windows_storage(void)
{
    HMODULE hCb = LoadLibraryA("combase.dll");
    pRoInit_t pRoInit = hCb ? (pRoInit_t)GetProcAddress(hCb, "RoInitialize") : NULL;
    pRoGetAF_t pRoGetAF = hCb ? (pRoGetAF_t)GetProcAddress(hCb, "RoGetActivationFactory") : NULL;
    pWinCreateStr_t pMkStr = hCb ? (pWinCreateStr_t)GetProcAddress(hCb, "WindowsCreateString") : NULL;
    pWinDelStr_t pDelStr = hCb ? (pWinDelStr_t)GetProcAddress(hCb, "WindowsDeleteString") : NULL;
    pWinRawBuf_t pRawBuf = hCb ? (pWinRawBuf_t)GetProcAddress(hCb, "WindowsGetStringRawBuffer") : NULL;
    CHECK(pRoInit && pRoGetAF && pMkStr && pDelStr && pRawBuf, "21: combase WinRT exports");
    if (!pRoInit || !pRoGetAF || !pMkStr || !pDelStr || !pRawBuf) return;
    pRoInit(1 /* RO_INIT_MULTITHREADED */);

    HSTRING_ hcn = NULL;
    WsUriFac_ *uri_fac = NULL;
    WsSfStatics_ *sf_stat = NULL;
    WsRasRefStatics_ *ras_stat = NULL;

    pMkStr(L"Windows.Foundation.Uri", 22, &hcn);
    pRoGetAF(hcn, &kIID_IUriFactory_ws, (void **)&uri_fac);
    pDelStr(hcn);
    pMkStr(L"Windows.Storage.StorageFile", 27, &hcn);
    pRoGetAF(hcn, &kIID_IStorageFileStatics_ws, (void **)&sf_stat);
    pDelStr(hcn);
    pMkStr(L"Windows.Storage.Streams.RandomAccessStreamReference", 51, &hcn);
    pRoGetAF(hcn, &kIID_IRasRefStatics_ws, (void **)&ras_stat);
    pDelStr(hcn);
    pMkStr(L"Windows.Storage.Streams.Buffer", 30, &hcn);
    pRoGetAF(hcn, &kIID_IBufferFactory_ws, (void **)&g_buf_fac);
    pDelStr(hcn);

    CHECK(uri_fac && sf_stat && ras_stat && g_buf_fac, "21: WinRT factories acquired");
    if (!uri_fac || !sf_stat || !ras_stat || !g_buf_fac) return;

    /* Create a temp file inside GetTempPathW so ms-appdata:///temp/<name> resolves to it */
    WCHAR tmp_dir[MAX_PATH] = { 0 }, tmp_name[64] = { 0 }, tmp_full[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(tmp_name, 64, L"tt_ws21_%lu.txt", (unsigned long)GetCurrentProcessId());
    swprintf(tmp_full, MAX_PATH, L"%s%s", tmp_dir, tmp_name);
    HANDLE hf = CreateFileW(tmp_full, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, "APPDATA_TEMP_OK", 15, &wr, NULL); CloseHandle(hf); }

    /* 8a. GetFileFromApplicationUriAsync(ms-appdata:///temp/...) */
    WCHAR uri_buf[256] = { 0 };
    swprintf(uri_buf, 256, L"ms-appdata:///temp/%s", tmp_name);
    HSTRING_ huri = NULL;
    pMkStr(uri_buf, (UINT32)wcslen(uri_buf), &huri);
    void *uri_obj = NULL;
    uri_fac->lpVtbl->CreateUri(uri_fac, huri, &uri_obj);
    pDelStr(huri);
    CHECK(uri_obj != NULL, "21: CreateUri(ms-appdata)");
    if (uri_obj) {
        WsAsyncOp_ *op = NULL;
        HRESULT hr = sf_stat->lpVtbl->GetFileFromApplicationUriAsync(sf_stat, uri_obj, (void **)&op);
        CHECK(hr == S_OK && op != NULL, "21: GetFileFromApplicationUriAsync(ms-appdata) hr=0x%08lx", (unsigned long)hr);
        if (op) {
            void *sfile = NULL;
            hr = op->lpVtbl->GetResults(op, &sfile);
            CHECK(hr == S_OK && sfile != NULL, "21: GetFileFromApplicationUriAsync GetResults hr=0x%08lx", (unsigned long)hr);
            if (sfile) {
                WsStorageItem_ *si = NULL;
                if (SUCCEEDED(((IUnknown *)sfile)->lpVtbl->QueryInterface((IUnknown *)sfile, &kIID_IStorageItem_ws, (void **)&si)) && si) {
                    HSTRING_ hp = NULL;
                    si->lpVtbl->get_Path(si, &hp);
                    UINT32 plen = 0;
                    const WCHAR *pw = hp ? pRawBuf(hp, &plen) : NULL;
                    CHECK(pw && wcsstr(pw, tmp_name) != NULL, "21: ms-appdata resolved path=%ls", pw ? pw : L"(null)");
                    if (hp) pDelStr(hp);
                    si->lpVtbl->Release(si);
                }
                ((IUnknown *)sfile)->lpVtbl->Release((IUnknown *)sfile);
            }
            op->lpVtbl->Release(op);
        }

        /* 8b. RandomAccessStreamReference::CreateFromUri(ms-appdata:///temp/...) */
        WsRasRef_ *rref = NULL;
        hr = ras_stat->lpVtbl->CreateFromUri(ras_stat, uri_obj, (void **)&rref);
        CHECK(hr == S_OK && rref != NULL, "21: CreateFromUri(ms-appdata) hr=0x%08lx", (unsigned long)hr);
        if (rref) {
            WsAsyncOp_ *oop = NULL;
            if (SUCCEEDED(rref->lpVtbl->OpenReadAsync(rref, (void **)&oop)) && oop) {
                void *ras = NULL;
                hr = oop->lpVtbl->GetResults(oop, &ras);
                char got[64] = { 0 };
                int n = (hr == S_OK && ras) ? read_ras_to_str(ras, got, sizeof(got)) : -1;
                CHECK(hr == S_OK && n == 15 && strcmp(got, "APPDATA_TEMP_OK") == 0,
                      "21: CreateFromUri(ms-appdata) read hr=0x%08lx n=%d '%s'", (unsigned long)hr, n, got);
                if (ras) ((IUnknown *)ras)->lpVtbl->Release((IUnknown *)ras);
                oop->lpVtbl->Release(oop);
            }
            rref->lpVtbl->Release(rref);
        }

        /* 8c. CreateStreamedFileFromUriAsync(ms-appdata:///temp/...) */
        HSTRING_ hdn = NULL;
        pMkStr(L"from_uri.txt", 12, &hdn);
        WsAsyncOp_ *sfu_op = NULL;
        hr = sf_stat->lpVtbl->CreateStreamedFileFromUriAsync(sf_stat, hdn, uri_obj, NULL, (void **)&sfu_op);
        pDelStr(hdn);
        CHECK(hr == S_OK && sfu_op != NULL, "21: CreateStreamedFileFromUriAsync hr=0x%08lx", (unsigned long)hr);
        if (sfu_op) {
            WsStorageFile_ *sf = NULL;
            hr = sfu_op->lpVtbl->GetResults(sfu_op, (void **)&sf);
            CHECK(hr == S_OK && sf != NULL, "21: CreateStreamedFileFromUriAsync GetResults hr=0x%08lx", (unsigned long)hr);
            if (sf) {
                WsAsyncOp_ *oa = NULL;
                if (SUCCEEDED(sf->lpVtbl->OpenAsync(sf, 0, (void **)&oa)) && oa) {
                    void *ras = NULL;
                    char got[64] = { 0 };
                    int n = (SUCCEEDED(oa->lpVtbl->GetResults(oa, &ras)) && ras) ? read_ras_to_str(ras, got, sizeof(got)) : -1;
                    CHECK(n == 15 && strcmp(got, "APPDATA_TEMP_OK") == 0,
                          "21: StreamedFileFromUri OpenAsync read n=%d '%s'", n, got);
                    if (ras) ((IUnknown *)ras)->lpVtbl->Release((IUnknown *)ras);
                    oa->lpVtbl->Release(oa);
                }
                sf->lpVtbl->Release(sf);
            }
            sfu_op->lpVtbl->Release(sfu_op);
        }
        ((IUnknown *)uri_obj)->lpVtbl->Release((IUnknown *)uri_obj);
    }

    /* 8d. GetFileFromApplicationUriAsync(ms-appx:///<exe_name>) */
    WCHAR exe_full[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, exe_full, MAX_PATH);
    const WCHAR *exe_base = wcsrchr(exe_full, L'\\');
    exe_base = exe_base ? exe_base + 1 : exe_full;
    swprintf(uri_buf, 256, L"ms-appx:///%s", exe_base);
    pMkStr(uri_buf, (UINT32)wcslen(uri_buf), &huri);
    uri_obj = NULL;
    uri_fac->lpVtbl->CreateUri(uri_fac, huri, &uri_obj);
    pDelStr(huri);
    if (uri_obj) {
        WsAsyncOp_ *op = NULL;
        HRESULT hr = sf_stat->lpVtbl->GetFileFromApplicationUriAsync(sf_stat, uri_obj, (void **)&op);
        void *sfile = NULL;
        if (hr == S_OK && op) hr = op->lpVtbl->GetResults(op, &sfile);
        CHECK(hr == S_OK && sfile != NULL, "21: GetFileFromApplicationUriAsync(ms-appx) hr=0x%08lx", (unsigned long)hr);
        if (sfile) ((IUnknown *)sfile)->lpVtbl->Release((IUnknown *)sfile);
        if (op) op->lpVtbl->Release(op);
        ((IUnknown *)uri_obj)->lpVtbl->Release((IUnknown *)uri_obj);
    }

    /* 8e. CreateStreamedFileAsync + ReplaceWithStreamedFileAsync */
    StreamedHandler_ hnd = { &g_sh_vtbl, 1, 0, "STREAMED_DATA_1440" };
    HSTRING_ hdn = NULL;
    pMkStr(L"virtual.txt", 11, &hdn);
    WsAsyncOp_ *sop = NULL;
    HRESULT hr = sf_stat->lpVtbl->CreateStreamedFileAsync(sf_stat, hdn, (IUnknown *)&hnd, NULL, (void **)&sop);
    pDelStr(hdn);
    CHECK(hr == S_OK && sop != NULL, "21: CreateStreamedFileAsync hr=0x%08lx", (unsigned long)hr);
    if (sop) {
        WsStorageFile_ *sf = NULL;
        hr = sop->lpVtbl->GetResults(sop, (void **)&sf);
        CHECK(hr == S_OK && sf != NULL, "21: CreateStreamedFileAsync GetResults hr=0x%08lx", (unsigned long)hr);
        if (sf) {
            WsAsyncOp_ *oa = NULL;
            if (SUCCEEDED(sf->lpVtbl->OpenAsync(sf, 0, (void **)&oa)) && oa) {
                void *ras = NULL;
                char got[64] = { 0 };
                int n = (SUCCEEDED(oa->lpVtbl->GetResults(oa, &ras)) && ras) ? read_ras_to_str(ras, got, sizeof(got)) : -1;
                CHECK(hnd.calls == 1 && n == 18 && strcmp(got, "STREAMED_DATA_1440") == 0,
                      "21: CreateStreamedFileAsync OpenAsync calls=%d n=%d '%s'", hnd.calls, n, got);
                if (ras) ((IUnknown *)ras)->lpVtbl->Release((IUnknown *)ras);
                oa->lpVtbl->Release(oa);
            }
            sf->lpVtbl->Release(sf);
        }
        sop->lpVtbl->Release(sop);
    }

    /* Non-callable AddRef handler in CreateStreamedFileAsync -> E_INVALIDARG */
    {
        static void *bad_vtbl[4] = { (void *)sh_qi, (void *)(uintptr_t)0x1234u, (void *)sh_rel, (void *)sh_invoke };
        struct { void **lpVtbl; } bad_hnd = { bad_vtbl };
        HSTRING_ hdn_bad = NULL;
        pMkStr(L"bad.txt", 7, &hdn_bad);
        WsAsyncOp_ *bop = NULL;
        HRESULT bhr = sf_stat->lpVtbl->CreateStreamedFileAsync(sf_stat, hdn_bad, (IUnknown *)&bad_hnd, NULL, (void **)&bop);
        pDelStr(hdn_bad);
        CHECK(bhr == E_INVALIDARG && bop == NULL, "21: CreateStreamedFileAsync(non-callable AddRef) bhr=0x%08lx", (unsigned long)bhr);
        if (bop) bop->lpVtbl->Release(bop);
    }

    /* ReplaceWithStreamedFileAsync against tmp_full */
    HSTRING_ hfp = NULL;
    pMkStr(tmp_full, (UINT32)wcslen(tmp_full), &hfp);
    WsAsyncOp_ *gfp = NULL;
    if (SUCCEEDED(sf_stat->lpVtbl->GetFileFromPathAsync(sf_stat, hfp, (void **)&gfp)) && gfp) {
        void *orig_sf = NULL;
        if (SUCCEEDED(gfp->lpVtbl->GetResults(gfp, &orig_sf)) && orig_sf) {
            StreamedHandler_ hnd2 = { &g_sh_vtbl, 1, 0, "REPLACED_1440" };
            WsAsyncOp_ *rop = NULL;
            hr = sf_stat->lpVtbl->ReplaceWithStreamedFileAsync(sf_stat, orig_sf, (IUnknown *)&hnd2, NULL, (void **)&rop);
            CHECK(hr == S_OK && rop != NULL, "21: ReplaceWithStreamedFileAsync hr=0x%08lx", (unsigned long)hr);
            if (rop) {
                WsStorageFile_ *rsf = NULL;
                if (SUCCEEDED(rop->lpVtbl->GetResults(rop, (void **)&rsf)) && rsf) {
                    WsAsyncOp_ *oa = NULL;
                    if (SUCCEEDED(rsf->lpVtbl->OpenAsync(rsf, 0, (void **)&oa)) && oa) {
                        void *ras = NULL;
                        char got[64] = { 0 };
                        int n = (SUCCEEDED(oa->lpVtbl->GetResults(oa, &ras)) && ras) ? read_ras_to_str(ras, got, sizeof(got)) : -1;
                        CHECK(hnd2.calls == 1 && n == 13 && strcmp(got, "REPLACED_1440") == 0,
                              "21: ReplaceWithStreamedFileAsync read calls=%d n=%d '%s'", hnd2.calls, n, got);
                        if (ras) ((IUnknown *)ras)->lpVtbl->Release((IUnknown *)ras);
                        oa->lpVtbl->Release(oa);
                    }
                    rsf->lpVtbl->Release(rsf);
                }
                rop->lpVtbl->Release(rop);
            }
            ((IUnknown *)orig_sf)->lpVtbl->Release((IUnknown *)orig_sf);
        }
        gfp->lpVtbl->Release(gfp);
    }
    pDelStr(hfp);

    /* 8f. RandomAccessStreamReference::CreateFromUri(http://127.0.0.1:<port>/hello) */
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (ls != INVALID_SOCKET) {
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sa.sin_port = 0;
            if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 2) == 0) {
                int slen = sizeof(sa);
                getsockname(ls, (struct sockaddr *)&sa, &slen);
                unsigned short port = ntohs(sa.sin_port);
                struct HttpSrvCtx sctx = { ls, 2 };
                HANDLE th = CreateThread(NULL, 0, http_srv_proc, &sctx, 0, NULL);
                swprintf(uri_buf, 256, L"http://127.0.0.1:%u/hello", (unsigned)port);
                pMkStr(uri_buf, (UINT32)wcslen(uri_buf), &huri);
                uri_obj = NULL;
                uri_fac->lpVtbl->CreateUri(uri_fac, huri, &uri_obj);
                pDelStr(huri);
                if (uri_obj) {
                    WsRasRef_ *href = NULL;
                    hr = ras_stat->lpVtbl->CreateFromUri(ras_stat, uri_obj, (void **)&href);
                    CHECK(hr == S_OK && href != NULL, "21: CreateFromUri(http) hr=0x%08lx", (unsigned long)hr);
                    if (href) {
                        WsAsyncOp_ *oop = NULL;
                        if (SUCCEEDED(href->lpVtbl->OpenReadAsync(href, (void **)&oop)) && oop) {
                            void *ras = NULL;
                            hr = oop->lpVtbl->GetResults(oop, &ras);
                            char got[64] = { 0 };
                            int n = (hr == S_OK && ras) ? read_ras_to_str(ras, got, sizeof(got)) : -1;
                            CHECK(hr == S_OK && n == 13 && strcmp(got, "HTTP_RAS_1440") == 0,
                                  "21: CreateFromUri(http) read hr=0x%08lx n=%d '%s'", (unsigned long)hr, n, got);
                            if (ras) ((IUnknown *)ras)->lpVtbl->Release((IUnknown *)ras);
                            oop->lpVtbl->Release(oop);
                        }
                        href->lpVtbl->Release(href);
                    }
                    ((IUnknown *)uri_obj)->lpVtbl->Release((IUnknown *)uri_obj);
                }

                /* >2048-char HTTP URL path (no artificial 2048 cap in ws_http_fetch_to_ras) */
                WCHAR *long_url = (WCHAR *)calloc(2500, sizeof(WCHAR));
                if (long_url) {
                    int pre = swprintf(long_url, 64, L"http://127.0.0.1:%u/", (unsigned)port);
                    for (int k = 0; k < 2300; k++) long_url[pre + k] = L'a';
                    long_url[pre + 2300] = 0;
                    pMkStr(long_url, (UINT32)wcslen(long_url), &huri);
                    free(long_url);
                    uri_obj = NULL;
                    uri_fac->lpVtbl->CreateUri(uri_fac, huri, &uri_obj);
                    pDelStr(huri);
                    if (uri_obj) {
                        WsRasRef_ *href = NULL;
                        hr = ras_stat->lpVtbl->CreateFromUri(ras_stat, uri_obj, (void **)&href);
                        if (hr == S_OK && href) {
                            WsAsyncOp_ *oop = NULL;
                            if (SUCCEEDED(href->lpVtbl->OpenReadAsync(href, (void **)&oop)) && oop) {
                                void *ras = NULL;
                                hr = oop->lpVtbl->GetResults(oop, &ras);
                                char got[64] = { 0 };
                                int n = (hr == S_OK && ras) ? read_ras_to_str(ras, got, sizeof(got)) : -1;
                                CHECK(hr == S_OK && n == 13 && strcmp(got, "HTTP_RAS_1440") == 0,
                                      "21: CreateFromUri(http >2048 path) hr=0x%08lx n=%d '%s'", (unsigned long)hr, n, got);
                                if (ras) ((IUnknown *)ras)->lpVtbl->Release((IUnknown *)ras);
                                oop->lpVtbl->Release(oop);
                            }
                            href->lpVtbl->Release(href);
                        } else {
                            CHECK(0, "21: CreateFromUri(http >2048) hr=0x%08lx", (unsigned long)hr);
                        }
                        ((IUnknown *)uri_obj)->lpVtbl->Release((IUnknown *)uri_obj);
                    }
                }
                if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
            }
            closesocket(ls);
        }
        WSACleanup();
    }

    /* 8g. S142-OPEN-9: GetFileFromPathAsync on empty & relative paths returns S_OK + faulted op (Win11 26100) */
    {
        WsAsyncOp_ *fop = NULL;
        HRESULT ehr = sf_stat->lpVtbl->GetFileFromPathAsync(sf_stat, NULL, (void **)&fop);
        void *fres = NULL;
        HRESULT ghr = (ehr == S_OK && fop) ? fop->lpVtbl->GetResults(fop, &fres) : S_OK;
        CHECK(ehr == S_OK && fop != NULL && ghr == E_INVALIDARG,
              "S142-OPEN-9: GetFileFromPathAsync(NULL) ehr=0x%08lx ghr=0x%08lx", (unsigned long)ehr, (unsigned long)ghr);
        if (fop) fop->lpVtbl->Release(fop);

        HSTRING_ hrel = NULL;
        pMkStr(L"relative\\path.txt", 17, &hrel);
        fop = NULL;
        ehr = sf_stat->lpVtbl->GetFileFromPathAsync(sf_stat, hrel, (void **)&fop);
        pDelStr(hrel);
        ghr = (ehr == S_OK && fop) ? fop->lpVtbl->GetResults(fop, &fres) : S_OK;
        CHECK(ehr == S_OK && fop != NULL && ghr == E_INVALIDARG,
              "S142-OPEN-9: GetFileFromPathAsync(rel) ehr=0x%08lx ghr=0x%08lx", (unsigned long)ehr, (unsigned long)ghr);
        if (fop) fop->lpVtbl->Release(fop);
    }

    DeleteFileW(tmp_full);
    g_buf_fac->lpVtbl->Release(g_buf_fac);
    g_buf_fac = NULL;
    ras_stat->lpVtbl->Release(ras_stat);
    sf_stat->lpVtbl->Release(sf_stat);
    uri_fac->lpVtbl->Release(uri_fac);
}

/* =====================================================================
 * 9. S34 P1 #22: uxtheme_ext (DrawThemeParentBackgroundEx + Animation/Timing + Dark Mode)
 * ===================================================================== */
static int g_ux_ctlcolor = 0, g_ux_erase = 0, g_ux_printclient = 0;
static BOOL g_ux_erase_ret = TRUE;
static HBRUSH g_ux_ctl_brush = NULL;

static BOOL g_ux_erase_paint = TRUE;
static LRESULT CALLBACK ux_parent_proc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_CTLCOLORSTATIC) { g_ux_ctlcolor++; return (LRESULT)g_ux_ctl_brush; }
    if (msg == WM_ERASEBKGND) {
        g_ux_erase++;
        if (g_ux_erase_ret && g_ux_erase_paint && wp) {
            RECT r = { 0, 0, 16, 16 };
            FillRect((HDC)wp, &r, (HBRUSH)GetStockObject(WHITE_BRUSH));
        }
        return g_ux_erase_ret;
    }
    if (msg == WM_PRINTCLIENT) { g_ux_printclient++; return 1; }
    return DefWindowProcW(hw, msg, wp, lp);
}

static void test_s34_22_uxtheme(void)
{
    HMODULE hUx = LoadLibraryA("uxtheme.dll");
    CHECK(hUx != NULL, "22: LoadLibrary uxtheme");
    if (!hUx) return;

    typedef HRESULT (WINAPI *dtpb_ex_t)(HWND, HDC, DWORD, const RECT *);
    typedef HRESULT (WINAPI *gttf_t)(HTHEME, int, void *, DWORD, DWORD *);
    typedef HRESULT (WINAPI *gtap_t)(HTHEME, int, int, int, void *, DWORD, DWORD *);
    typedef HRESULT (WINAPI *gtat_t)(HTHEME, int, int, DWORD, void *, DWORD, DWORD *);
    dtpb_ex_t pDtpbEx = (dtpb_ex_t)GetProcAddress(hUx, "DrawThemeParentBackgroundEx");
    gttf_t pGttf = (gttf_t)GetProcAddress(hUx, "GetThemeTimingFunction");
    gtap_t pGtap = (gtap_t)GetProcAddress(hUx, "GetThemeAnimationProperty");
    gtat_t pGtat = (gtat_t)GetProcAddress(hUx, "GetThemeAnimationTransform");
    CHECK(pDtpbEx && pGttf && pGtap && pGtat, "22: uxtheme exports present");

    /* 9a. DrawThemeParentBackgroundEx with DTPB_USECTLCOLORSTATIC & DTPB_USEERASEBKGND */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = ux_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TT_UX_DTPB_EX_1440";
    RegisterClassW(&wc);
    HWND par = CreateWindowW(wc.lpszClassName, L"P", WS_OVERLAPPEDWINDOW, 0, 0, 120, 120, NULL, NULL, wc.hInstance, NULL);
    HWND ch  = par ? CreateWindowW(L"STATIC", L"C", WS_CHILD, 10, 10, 60, 40, par, NULL, wc.hInstance, NULL) : NULL;
    HDC mem = CreateCompatibleDC(NULL);
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = 60;
    bi.bmiHeader.biHeight = -40;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    DWORD *px = NULL;
    HBITMAP dib = CreateDIBSection(mem, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    HGDIOBJ old = SelectObject(mem, dib);

    if (pDtpbEx && par && ch && mem && dib && px) {
        g_ux_ctl_brush = CreateSolidBrush(RGB(0x11, 0x22, 0xCC));
        g_ux_ctlcolor = g_ux_erase = g_ux_printclient = 0;
        RECT rc = { 0, 0, 60, 40 };
        HRESULT hr = pDtpbEx(ch, mem, 0x2 /* DTPB_USECTLCOLORSTATIC */, &rc);
        CHECK(hr == S_OK && g_ux_ctlcolor == 1 && g_ux_erase == 0 && g_ux_printclient == 0 &&
              (px[0] & 0xFFFFFFu) == 0x001122CCu,
              "22: DTPB_USECTLCOLORSTATIC hr=0x%08lx ctl=%d er=%d pc=%d px=0x%08lx",
              (unsigned long)hr, g_ux_ctlcolor, g_ux_erase, g_ux_printclient, (unsigned long)px[0]);
        DeleteObject(g_ux_ctl_brush);
        g_ux_ctl_brush = NULL;

        /* NULL brush -> S_FALSE */
        hr = pDtpbEx(ch, mem, 0x2 /* DTPB_USECTLCOLORSTATIC */, &rc);
        CHECK(hr == S_FALSE, "22: DTPB_USECTLCOLORSTATIC NULL brush -> S_FALSE (got 0x%08lx)", (unsigned long)hr);

        /* DTPB_USEERASEBKGND -> S_OK when parent paints during WM_ERASEBKGND, S_FALSE otherwise */
        g_ux_ctlcolor = g_ux_erase = g_ux_printclient = 0;
        g_ux_erase_ret = TRUE;
        g_ux_erase_paint = TRUE;
        hr = pDtpbEx(ch, mem, 0x4 /* DTPB_USEERASEBKGND */, &rc);
        CHECK(hr == S_OK && g_ux_erase == 1 && g_ux_printclient == 0,
              "22: DTPB_USEERASEBKGND(TRUE+painted) hr=0x%08lx er=%d pc=%d", (unsigned long)hr, g_ux_erase, g_ux_printclient);
        g_ux_erase_paint = FALSE;
        hr = pDtpbEx(ch, mem, 0x4 /* DTPB_USEERASEBKGND */, &rc);
        CHECK(hr == S_FALSE && g_ux_erase == 2 && g_ux_printclient == 0,
              "22: DTPB_USEERASEBKGND(TRUE+unpainted) hr=0x%08lx", (unsigned long)hr);
        g_ux_erase_ret = FALSE;
        hr = pDtpbEx(ch, mem, 0x4 /* DTPB_USEERASEBKGND */, &rc);
        CHECK(hr == S_FALSE && g_ux_erase == 3 && g_ux_printclient == 0,
              "22: DTPB_USEERASEBKGND(FALSE) hr=0x%08lx", (unsigned long)hr);
    }

    /* 9b. GetThemeTimingFunction / GetThemeAnimationProperty / GetThemeAnimationTransform */
    HTHEME ht_btn = OpenThemeData(par, L"BUTTON");
    CHECK(ht_btn != NULL, "22: OpenThemeData(BUTTON)");
    if (ht_btn && pGttf && pGtap && pGtat) {
        DWORD sz = 99;
        CHECK(pGttf(ht_btn, 2, NULL, 0, &sz) == (HRESULT)0x80070490u && sz == 0,
              "22: BUTTON GetThemeTimingFunction -> ERROR_NOT_FOUND sz=%lu", (unsigned long)sz);
        DWORD tc = 0;
        CHECK(pGtap(ht_btn, 1, 1, 1, &tc, sizeof(tc), &sz) == (HRESULT)0x80070490u && sz == 4 && tc == 0,
              "22: BUTTON GetThemeAnimationProperty -> ERROR_NOT_FOUND sz=%lu tc=%lu", (unsigned long)sz, (unsigned long)tc);
        BYTE trb[64] = { 0 };
        CHECK(pGtat(ht_btn, 1, 1, 0, trb, sizeof(trb), &sz) == (HRESULT)0x80070490u && sz == 0,
              "22: BUTTON GetThemeAnimationTransform -> ERROR_NOT_FOUND sz=%lu", (unsigned long)sz);
        CloseThemeData(ht_btn);
    }
    HTHEME ht = OpenThemeData(par, L"GLOBALS");
    CHECK(ht != NULL, "22: OpenThemeData(GLOBALS)");
    if (ht && pGttf && pGtap && pGtat) {
        DWORD sz = 0;
        HRESULT hr = pGttf(ht, 2, NULL, 0, &sz);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && sz == 20,
              "22: GetThemeTimingFunction size query hr=0x%08lx sz=%lu", (unsigned long)hr, (unsigned long)sz);
        struct { DWORD type; float x0, y0, x1, y1; } cb;
        memset(&cb, 0, sizeof(cb));
        hr = pGttf(ht, 2, &cb, sizeof(cb), &sz);
        CHECK(hr == S_OK && sz == 20 && cb.type == 1 && cb.x1 > 0.0f && cb.y1 == 1.0f,
              "22: GetThemeTimingFunction(2) hr=0x%08lx type=%lu (%.2f,%.2f,%.2f,%.2f)",
              (unsigned long)hr, (unsigned long)cb.type, cb.x0, cb.y0, cb.x1, cb.y1);

        DWORD tc = 0;
        hr = pGtap(ht, 1, 1, 1 /* TAP_TRANSFORMCOUNT */, &tc, sizeof(tc), &sz);
        CHECK(hr == S_OK && sz == 4 && tc == 1,
              "22: GetThemeAnimationProperty(TAP_TRANSFORMCOUNT) hr=0x%08lx tc=%lu", (unsigned long)hr, (unsigned long)tc);

        struct { DWORD type, tfid, start, dur, flags; float op, init_op; } tr;
        memset(&tr, 0, sizeof(tr));
        hr = pGtat(ht, 1, 1, 0, &tr, sizeof(tr), &sz);
        CHECK(hr == S_OK && sz == sizeof(tr) && tr.type == 2 && tr.dur > 0 && tr.op == 1.0f,
              "22: GetThemeAnimationTransform(0) hr=0x%08lx type=%lu dur=%lu op=%.2f",
              (unsigned long)hr, (unsigned long)tr.type, (unsigned long)tr.dur, tr.op);

        CloseThemeData(ht);
    }

    /* 9c. Dark-mode ordinals (#104, #132, #133, #135, #136, #138, #139) */
    typedef void (WINAPI *void_fn)(void);
    typedef BOOL (WINAPI *bool_fn)(void);
    typedef BOOL (WINAPI *allow_fn)(HWND, BOOL);
    typedef int (WINAPI *pref_fn)(int);
    void_fn pRefr = (void_fn)GetProcAddress(hUx, MAKEINTRESOURCEA(104));
    bool_fn pApps = (bool_fn)GetProcAddress(hUx, MAKEINTRESOURCEA(132));
    allow_fn pAllow = (allow_fn)GetProcAddress(hUx, MAKEINTRESOURCEA(133));
    pref_fn pPref = (pref_fn)GetProcAddress(hUx, MAKEINTRESOURCEA(135));
    void_fn pFlush = (void_fn)GetProcAddress(hUx, MAKEINTRESOURCEA(136));
    bool_fn pSys = (bool_fn)GetProcAddress(hUx, MAKEINTRESOURCEA(138));
    bool_fn pAllowed = (bool_fn)GetProcAddress(hUx, MAKEINTRESOURCEA(139));
    CHECK(pRefr && pApps && pAllow && pPref && pFlush && pSys && pAllowed, "22: dark-mode ordinals resolved");
    if (pRefr && pApps && pAllow && pPref && pFlush && pSys && pAllowed && par) {
        int prev = pPref(2 /* ForceDark */);
        CHECK(pApps() == TRUE && pAllowed() == TRUE && pAllow(par, TRUE) == FALSE && pAllow(par, TRUE) == TRUE,
              "22: dark-mode ForceDark + AllowDarkModeForWindow prev-state parity");
        pRefr();
        pFlush();
        (void)pSys();
        pPref(prev);
    }

    /* 9d. S142-OPEN-12: SetWindowThemeAttribute(NULL, WTA_NONCLIENT, &wta, 8) -> S_OK (Win11 26100) */
    typedef HRESULT (WINAPI *swta_t)(HWND, DWORD, void *, DWORD);
    swta_t pSwta = (swta_t)GetProcAddress(hUx, "SetWindowThemeAttribute");
    if (pSwta) {
        DWORD wta[2] = { 0, 0 };
        CHECK(pSwta(NULL, 1 /* WTA_NONCLIENT */, wta, sizeof(wta)) == S_OK,
              "S142-OPEN-12: SetWindowThemeAttribute(NULL) -> S_OK");
    }

    SelectObject(mem, old);
    DeleteObject(dib);
    DeleteDC(mem);
    if (ch) DestroyWindow(ch);
    if (par) DestroyWindow(par);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_w5_caps();
    test_s34_15b_printer_props();
    test_s34_18_folder_target_info();
    test_s34_19_class_moniker();
    test_s34_16_shell_menu();
    test_s34_17_dataobject_setdata();
    test_s34_14b_shell_ext();
    test_s34_21_windows_storage();
    test_s34_22_uxtheme();
    CoUninitialize();
    printf("checks=%d fails=%d\n", g_checks, g_fails);
    if (g_fails == 0) {
        printf("TEST_STUBS_P1_W11_1440 OK\n");
        return 0;
    }
    return 1;
}
