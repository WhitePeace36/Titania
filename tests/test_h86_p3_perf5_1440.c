/*
 * Focused dual-arch regression test for Bug Hunt 86 P3 perf5 (H86-PRF-08 Wave 5):
 * Exercises SysvScoped{,Rd,Wr}Lock & preserved 0-spill Scoped{,Rd,Wr}Lock paths across all 18 TUs:
 *   1. mfsource.cpp (MFCreateTempFile, IMFByteStream Write/Seek/SetCurrentPosition/Read/GetLength/Close,
 *      MFHasLocallyRegisteredByteStreamHandlers, MFHasLocallyRegisteredSchemeHandlers, MFCreateSourceResolver)
 *   2. oledrag.cpp (OleInitialize, RegisterDragDrop/RevokeDragDrop, CLSID_DragDropHelper)
 *   3. dssenh.cpp (MS_ENH_DSS_DH_PROV_W CryptAcquireContextW, CryptGenRandom, SHA1 hash + duplicate)
 *   4. scrollbar.cpp (SetScrollInfo/GetScrollInfo, SetScrollRange/GetScrollRange, FlatSB_Initialize/SetScrollProp/GetScrollPropPtr/Uninitialize)
 *   5. p4_tail_w2.cpp (ntprint.dll PSetupCreatePrinterDeviceInfoList/SelectDriver/SelectDeviceButtons/IsOemDriver/DestroyPrinterDeviceInfoList)
 *   6. ntdll_trace_ext.cpp (DbgSetDebugFilterState/DbgQueryDebugFilterState, RtlInitializeStackTraceDataBase, RtlLogStackBackTrace)
 *   7. netapi32_ext.cpp (NetpOpenConfigData/NetpSetConfigDword/NetpGetConfigDword/NetpCloseConfigData, NetErrorLogClear)
 *   8. kernelbase_appmodel_ext.cpp (TryCreatePackageDependency/AddPackageDependency/RemovePackageDependency/DeletePackageDependency)
 *   9. uring.cpp (FILE_FLAG_OVERLAPPED async WriteFile/ReadFile + GetOverlappedResult + CancelIoEx)
 *  10. kernelbase_internal_ext.cpp (PcwCreateQuery/PcwSetQueryItemUserData/CloseHandle, RegKrnGetAppKeyEventAddressInternal/HKEY_ClassesRootAddress)
 *  11. comdlg.cpp (GetFileTitleW, ILCreateFromPathW/SHGetPathFromIDListW/ILFree, CLSID_FileOpenDialog IFileDialogCustomize)
 *  12. activeds.cpp (ADsSetLastError/ADsGetLastError, ConvertSecDescriptorToVariant -> IADsSecurityDescriptor)
 *  13. user32_dwm_band_ext.cpp (SuppressWindowActions/GetSuppressedWindowActions, SuppressWindowDisplayChange/IsWindowDisplayChangeSuppressed)
 *  14. hbroker.cpp (CreatePipe, DuplicateHandle, SetHandleInformation/GetHandleInformation)
 *  15. xwindow.cpp (CreateWindowExW, SetWindowPos, SetWindowTextW, GetWindowRect, DestroyWindow)
 *  16. wnf.cpp (NtCreateWnfStateName, NtUpdateWnfStateData, NtQueryWnfStateData, NtSubscribeWnfStateChange, NtUnsubscribeWnfStateChange, NtDeleteWnfStateName)
 *  17. p2_launcher_ui_classes.cpp (CLSID_CompCatCacheDaemon IRunnableTask Run/IsRunning/Kill, CLSID_UIAnimationManager)
 *  18. ktm.cpp (CreateTransaction, GetTransactionInformation, CommitTransaction, RollbackTransaction)
 * Plus multi-threaded contention + x64 XMM6-15 preservation checks across every section.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <commctrl.h>
#include <shlobj.h>
#include <mfapi.h>
#include <mfidl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
static __attribute__((noinline)) void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    xmm128_t saved[10];
    load_xmm_canary(saved);
    fn();
    CHECK(check_and_restore_xmm(saved), "XMM6-15 clobbered in %s", tag);
}
#else
static void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    (void)tag;
    fn();
}
#endif

/* Minimal IDropTarget for oledrag.cpp */
typedef struct {
    IDropTarget iface;
    LONG refs;
} MinDropTarget;

static HRESULT WINAPI dt_qi(IDropTarget *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDropTarget)) {
        *ppv = self;
        InterlockedIncrement(&((MinDropTarget *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dt_addref(IDropTarget *self) { return (ULONG)InterlockedIncrement(&((MinDropTarget *)self)->refs); }
static ULONG WINAPI dt_release(IDropTarget *self) { return (ULONG)InterlockedDecrement(&((MinDropTarget *)self)->refs); }
static HRESULT WINAPI dt_enter(IDropTarget *self, IDataObject *d, DWORD ks, POINTL pt, DWORD *eff) { (void)self; (void)d; (void)ks; (void)pt; if (eff) *eff = 0; return S_OK; }
static HRESULT WINAPI dt_over(IDropTarget *self, DWORD ks, POINTL pt, DWORD *eff) { (void)self; (void)ks; (void)pt; if (eff) *eff = 0; return S_OK; }
static HRESULT WINAPI dt_leave(IDropTarget *self) { (void)self; return S_OK; }
static HRESULT WINAPI dt_drop(IDropTarget *self, IDataObject *d, DWORD ks, POINTL pt, DWORD *eff) { (void)self; (void)d; (void)ks; (void)pt; if (eff) *eff = 0; return S_OK; }

static IDropTargetVtbl g_dt_vtbl = { dt_qi, dt_addref, dt_release, dt_enter, dt_over, dt_leave, dt_drop };

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

/* 1. mfsource.cpp */
static __attribute__((noinline)) void test_mfsource(void)
{
    HMODULE mod = LoadLibraryA("mfplat.dll");
    CHECK(mod != NULL, "LoadLibrary(mfplat.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
    typedef HRESULT (WINAPI *pfn_MFCreateTempFile)(MF_FILE_ACCESSMODE, MF_FILE_OPENMODE, MF_FILE_FLAGS, IMFByteStream **);
    typedef HRESULT (WINAPI *pfn_MFCreateSourceResolver)(IMFSourceResolver **);
    typedef HRESULT (WINAPI *pfn_MFHasLocal)(BOOL *);
    pfn_MFStartup pStartup = (pfn_MFStartup)GetProcAddress(mod, "MFStartup");
    pfn_MFShutdown pShutdown = (pfn_MFShutdown)GetProcAddress(mod, "MFShutdown");
    pfn_MFCreateTempFile pTemp = (pfn_MFCreateTempFile)GetProcAddress(mod, "MFCreateTempFile");
    pfn_MFCreateSourceResolver pRes = (pfn_MFCreateSourceResolver)GetProcAddress(mod, "MFCreateSourceResolver");
    pfn_MFHasLocal pHasBs = (pfn_MFHasLocal)GetProcAddress(mod, "MFHasLocallyRegisteredByteStreamHandlers");
    pfn_MFHasLocal pHasSc = (pfn_MFHasLocal)GetProcAddress(mod, "MFHasLocallyRegisteredSchemeHandlers");
    CHECK(pStartup && pShutdown && pTemp && pRes && pHasBs && pHasSc, "mfplat exports");
    if (!pStartup || !pShutdown || !pTemp || !pRes || !pHasBs || !pHasSc) return;

    CHECK(SUCCEEDED(pStartup(MF_VERSION, 0)), "MFStartup");
    BOOL hb = FALSE, hs = FALSE;
    CHECK(SUCCEEDED(pHasBs(&hb)), "MFHasLocallyRegisteredByteStreamHandlers");
    CHECK(SUCCEEDED(pHasSc(&hs)), "MFHasLocallyRegisteredSchemeHandlers");

    IMFByteStream *bs = NULL;
    HRESULT hr = pTemp(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, MF_FILEFLAGS_NONE, &bs);
    CHECK(SUCCEEDED(hr) && bs != NULL, "MFCreateTempFile hr=0x%lx", (unsigned long)hr);
    if (bs) {
        DWORD caps = 0;
        CHECK(SUCCEEDED(IMFByteStream_GetCapabilities(bs, &caps)) && (caps & 1), "GetCapabilities");
        static const BYTE payload[16] = "perf5_mfsource!";
        ULONG written = 0, got = 0;
        CHECK(SUCCEEDED(IMFByteStream_Write(bs, payload, sizeof(payload), &written)) && written == sizeof(payload), "Write");
        QWORD pos = 999, len = 0;
        CHECK(SUCCEEDED(IMFByteStream_SetCurrentPosition(bs, 0)), "SetCurrentPosition(0)");
        CHECK(SUCCEEDED(IMFByteStream_GetCurrentPosition(bs, &pos)) && pos == 0, "GetCurrentPosition");
        CHECK(SUCCEEDED(IMFByteStream_Seek(bs, msoBegin, 0, 0, &pos)) && pos == 0, "Seek");
        CHECK(SUCCEEDED(IMFByteStream_GetLength(bs, &len)) && len == sizeof(payload), "GetLength");
        BYTE rd[16] = { 0 };
        CHECK(SUCCEEDED(IMFByteStream_Read(bs, rd, sizeof(rd), &got)) && got == sizeof(rd), "Read");
        CHECK(memcmp(rd, payload, sizeof(payload)) == 0, "Read content match");
        CHECK(SUCCEEDED(IMFByteStream_Close(bs)), "Close");
        IMFByteStream_Release(bs);
    }

    IMFSourceResolver *sr = NULL;
    CHECK(SUCCEEDED(pRes(&sr)) && sr != NULL, "MFCreateSourceResolver");
    if (sr) IMFSourceResolver_Release(sr);

    pShutdown();
}

/* 2. oledrag.cpp + 4. scrollbar.cpp + 13. user32_dwm_band_ext.cpp + 15. xwindow.cpp */
static __attribute__((noinline)) void test_window_drag_scroll_dwm(void)
{
    static const WCHAR kCls[] = L"TtPerf5TestWndCls";
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = kCls;
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(0, kCls, L"perf5-win", WS_OVERLAPPEDWINDOW | WS_VSCROLL | WS_HSCROLL,
                                10, 10, 320, 240, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW (xwindow)");
    if (hwnd) {
        /* 15. xwindow.cpp */
        CHECK(SetWindowTextW(hwnd, L"perf5-renamed"), "SetWindowTextW");
        CHECK(SetWindowPos(hwnd, NULL, 20, 30, 400, 300, SWP_NOZORDER | SWP_NOACTIVATE), "SetWindowPos");
        RECT rc = { 0 };
        CHECK(GetWindowRect(hwnd, &rc) && (rc.right - rc.left) == 400, "GetWindowRect");
        WCHAR title[64] = { 0 };
        CHECK(GetWindowTextW(hwnd, title, 64) > 0 && wcscmp(title, L"perf5-renamed") == 0, "GetWindowTextW");

        /* 2. oledrag.cpp */
        MinDropTarget dt;
        dt.iface.lpVtbl = &g_dt_vtbl;
        dt.refs = 1;
        HRESULT hr = RegisterDragDrop(hwnd, &dt.iface);
        CHECK(hr == S_OK, "RegisterDragDrop hr=0x%lx", (unsigned long)hr);
        CHECK(RegisterDragDrop(hwnd, &dt.iface) == DRAGDROP_E_ALREADYREGISTERED, "RegisterDragDrop dup");
        CHECK(RevokeDragDrop(hwnd) == S_OK, "RevokeDragDrop");
        CHECK(RevokeDragDrop(hwnd) == DRAGDROP_E_NOTREGISTERED, "RevokeDragDrop 2nd");

        static const CLSID clsid_ddh = { 0x4657278a, 0x411b, 0x11d2, { 0x83, 0x9a, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0xd0 } };
        IUnknown *ddh = NULL;
        hr = CoCreateInstance(&clsid_ddh, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&ddh);
        CHECK(SUCCEEDED(hr) && ddh != NULL, "CoCreateInstance(CLSID_DragDropHelper) hr=0x%lx", (unsigned long)hr);
        if (ddh) IUnknown_Release(ddh);

        /* 4. scrollbar.cpp */
        SCROLLINFO si;
        memset(&si, 0, sizeof(si));
        si.cbSize = sizeof(si);
        si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
        si.nMin = 0; si.nMax = 200; si.nPage = 25; si.nPos = 40;
        SetScrollInfo(hwnd, SB_VERT, &si, FALSE);
        SCROLLINFO si2;
        memset(&si2, 0, sizeof(si2));
        si2.cbSize = sizeof(si2);
        si2.fMask = SIF_ALL;
        CHECK(GetScrollInfo(hwnd, SB_VERT, &si2) && si2.nPos == 40 && si2.nMax == 200,
              "Set/GetScrollInfo min=%d max=%d page=%u pos=%d", si2.nMin, si2.nMax, si2.nPage, si2.nPos);
        CHECK(SetScrollRange(hwnd, SB_HORZ, 0, 100, FALSE), "SetScrollRange");
        int lo = -1, hi = -1;
        CHECK(GetScrollRange(hwnd, SB_HORZ, &lo, &hi) && lo == 0 && hi == 100, "GetScrollRange");

        HMODULE cc = LoadLibraryA("comctl32.dll");
        if (cc) {
            typedef BOOL (WINAPI *pfn_InitFlatSB)(HWND);
            typedef HRESULT (WINAPI *pfn_UninitFlatSB)(HWND);
            typedef BOOL (WINAPI *pfn_FlatSB_SetScrollProp)(HWND, UINT, INT_PTR, BOOL);
            typedef BOOL (WINAPI *pfn_FlatSB_GetScrollPropPtr)(HWND, UINT, INT_PTR *);
            pfn_InitFlatSB pInit = (pfn_InitFlatSB)GetProcAddress(cc, "InitializeFlatSB");
            pfn_UninitFlatSB pUninit = (pfn_UninitFlatSB)GetProcAddress(cc, "UninitializeFlatSB");
            pfn_FlatSB_SetScrollProp pSetP = (pfn_FlatSB_SetScrollProp)GetProcAddress(cc, "FlatSB_SetScrollProp");
            pfn_FlatSB_GetScrollPropPtr pGetP = (pfn_FlatSB_GetScrollPropPtr)GetProcAddress(cc, "FlatSB_GetScrollPropPtr");
            if (pInit && pUninit && pSetP && pGetP) {
                CHECK(pInit(hwnd), "InitializeFlatSB");
                CHECK(pSetP(hwnd, WSB_PROP_CXVSCROLL, 19, FALSE), "FlatSB_SetScrollProp");
                INT_PTR pv = 0;
                CHECK(pGetP(hwnd, WSB_PROP_CXVSCROLL, &pv) && pv == 19, "FlatSB_GetScrollPropPtr");
                CHECK(SUCCEEDED(pUninit(hwnd)), "UninitializeFlatSB");
            }
        }

        /* 13. user32_dwm_band_ext.cpp */
        HMODULE u32 = GetModuleHandleA("user32.dll");
        if (u32) {
            typedef BOOL (WINAPI *pfn_SuppressActions)(HWND, DWORD);
            typedef BOOL (WINAPI *pfn_GetSuppressedActions)(HWND, DWORD *);
            typedef BOOL (WINAPI *pfn_SuppressDisp)(HWND, BOOL);
            typedef BOOL (WINAPI *pfn_IsDispSuppressed)(HWND);
            pfn_SuppressActions pSA = (pfn_SuppressActions)GetProcAddress(u32, "SuppressWindowActions");
            pfn_GetSuppressedActions pGA = (pfn_GetSuppressedActions)GetProcAddress(u32, "GetSuppressedWindowActions");
            pfn_SuppressDisp pSD = (pfn_SuppressDisp)GetProcAddress(u32, "SuppressWindowDisplayChange");
            pfn_IsDispSuppressed pID = (pfn_IsDispSuppressed)GetProcAddress(u32, "IsWindowDisplayChangeSuppressed");
            CHECK(pSA && pGA && pSD && pID, "user32_dwm_band_ext exports");
            if (pSA && pGA && pSD && pID) {
                DWORD act = 0;
                CHECK(pSA(hwnd, 0x3u), "SuppressWindowActions");
                CHECK(pGA(hwnd, &act) && act == 0x3u, "GetSuppressedWindowActions");
                CHECK(pSD(hwnd, TRUE), "SuppressWindowDisplayChange(TRUE)");
                CHECK(pID(hwnd) == TRUE, "IsWindowDisplayChangeSuppressed(TRUE)");
                CHECK(pSD(hwnd, FALSE), "SuppressWindowDisplayChange(FALSE)");
                CHECK(pID(hwnd) == FALSE, "IsWindowDisplayChangeSuppressed(FALSE)");
            }
        }

        CHECK(DestroyWindow(hwnd), "DestroyWindow");
    }
}

/* 3. dssenh.cpp */
static __attribute__((noinline)) void test_dssenh(void)
{
    HCRYPTPROV prov = 0;
    BOOL ok = CryptAcquireContextW(&prov, NULL, MS_ENH_DSS_DH_PROV_W, PROV_DSS_DH, CRYPT_VERIFYCONTEXT);
    CHECK(ok && prov != 0, "CryptAcquireContextW(MS_ENH_DSS_DH_PROV_W)");
    if (ok && prov) {
        BYTE rnd[16] = { 0 };
        CHECK(CryptGenRandom(prov, sizeof(rnd), rnd), "CryptGenRandom(dssenh)");
        HCRYPTHASH h = 0, h2 = 0;
        CHECK(CryptCreateHash(prov, CALG_SHA1, 0, 0, &h), "CryptCreateHash(SHA1)");
        if (h) {
            static const BYTE msg[] = "perf5-dssenh-hash";
            CHECK(CryptHashData(h, msg, sizeof(msg) - 1, 0), "CryptHashData");
            CHECK(CryptDuplicateHash(h, NULL, 0, &h2), "CryptDuplicateHash");
            BYTE d1[20] = { 0 }, d2[20] = { 0 };
            DWORD l1 = sizeof(d1), l2 = sizeof(d2);
            CHECK(CryptGetHashParam(h, HP_HASHVAL, d1, &l1, 0) && l1 == 20, "CryptGetHashParam 1");
            CHECK(h2 && CryptGetHashParam(h2, HP_HASHVAL, d2, &l2, 0) && l2 == 20, "CryptGetHashParam 2");
            CHECK(memcmp(d1, d2, 20) == 0, "dssenh duplicate hash matches");
            if (h2) CryptDestroyHash(h2);
            CryptDestroyHash(h);
        }
        CHECK(CryptReleaseContext(prov, 0), "CryptReleaseContext(dssenh)");
    }
}

/* 5. p4_tail_w2.cpp */
static __attribute__((noinline)) void test_p4_tail_w2(void)
{
    HMODULE mod = LoadLibraryA("ntprint.dll");
    CHECK(mod != NULL, "LoadLibrary(ntprint.dll)");
    if (!mod) return;
    typedef HANDLE (WINAPI *pfn_Create)(HWND);
    typedef BOOL (WINAPI *pfn_Destroy)(HANDLE);
    typedef BOOL (WINAPI *pfn_SelectDrv)(HANDLE);
    typedef BOOL (WINAPI *pfn_SelectBtns)(HANDLE, DWORD, DWORD);
    typedef BOOL (WINAPI *pfn_IsOem)(HANDLE, void *);
    pfn_Create pCreate = (pfn_Create)GetProcAddress(mod, "PSetupCreatePrinterDeviceInfoList");
    pfn_Destroy pDestroy = (pfn_Destroy)GetProcAddress(mod, "PSetupDestroyPrinterDeviceInfoList");
    pfn_SelectDrv pSel = (pfn_SelectDrv)GetProcAddress(mod, "PSetupSelectDriver");
    pfn_SelectBtns pBtns = (pfn_SelectBtns)GetProcAddress(mod, "PSetupSelectDeviceButtons");
    pfn_IsOem pOem = (pfn_IsOem)GetProcAddress(mod, "PSetupIsOemDriver");
    CHECK(pCreate && pDestroy && pSel && pBtns && pOem, "ntprint exports");
    if (!pCreate || !pDestroy || !pSel || !pBtns || !pOem) return;

    HANDLE h = pCreate(NULL);
    CHECK(h != NULL && h != INVALID_HANDLE_VALUE, "PSetupCreatePrinterDeviceInfoList");
    if (h && h != INVALID_HANDLE_VALUE) {
        CHECK(pBtns(h, 0x1u, 0u), "PSetupSelectDeviceButtons");
        (void)pSel(h);
        (void)pOem(h, NULL);
        CHECK(pDestroy(h), "PSetupDestroyPrinterDeviceInfoList");
    }
}

/* 6. ntdll_trace_ext.cpp */
static __attribute__((noinline)) void test_ntdll_trace_ext(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandle(ntdll)");
    if (!ntdll) return;
    typedef LONG (WINAPI *pfn_DbgSet)(ULONG, ULONG, BOOLEAN);
    typedef LONG (WINAPI *pfn_DbgQuery)(ULONG, ULONG);
    typedef LONG (WINAPI *pfn_InitStdb)(void *, SIZE_T, SIZE_T);
    typedef USHORT (WINAPI *pfn_LogBt)(void);
    pfn_DbgSet pSet = (pfn_DbgSet)GetProcAddress(ntdll, "DbgSetDebugFilterState");
    pfn_DbgQuery pQry = (pfn_DbgQuery)GetProcAddress(ntdll, "DbgQueryDebugFilterState");
    pfn_InitStdb pInit = (pfn_InitStdb)GetProcAddress(ntdll, "RtlInitializeStackTraceDataBase");
    pfn_LogBt pLog = (pfn_LogBt)GetProcAddress(ntdll, "RtlLogStackBackTrace");
    CHECK(pSet && pQry && pInit && pLog, "ntdll_trace_ext exports");
    if (!pSet || !pQry || !pInit || !pLog) return;

    CHECK(pSet(101, 2, TRUE) == 0, "DbgSetDebugFilterState(TRUE)");
    CHECK(pQry(101, 2) == TRUE, "DbgQueryDebugFilterState(TRUE)");
    CHECK(pSet(101, 2, FALSE) == 0, "DbgSetDebugFilterState(FALSE)");
    CHECK(pInit(NULL, 65536, 1024 * 1024) == 0, "RtlInitializeStackTraceDataBase");
    (void)pLog();
}

/* 7. netapi32_ext.cpp */
static __attribute__((noinline)) void test_netapi32_ext(void)
{
    HMODULE mod = LoadLibraryA("netapi32.dll");
    CHECK(mod != NULL, "LoadLibrary(netapi32.dll)");
    if (!mod) return;
    typedef DWORD (WINAPI *pfn_OpenCfg)(LPVOID *, LPCWSTR, LPCWSTR, BOOL);
    typedef DWORD (WINAPI *pfn_SetDword)(LPVOID, LPCWSTR, DWORD);
    typedef DWORD (WINAPI *pfn_GetDword)(LPVOID, LPCWSTR, DWORD, LPDWORD);
    typedef DWORD (WINAPI *pfn_CloseCfg)(LPVOID);
    typedef DWORD (WINAPI *pfn_ErrClear)(LPCWSTR, LPCWSTR, LPBYTE);
    pfn_OpenCfg pOpen = (pfn_OpenCfg)GetProcAddress(mod, "NetpOpenConfigData");
    pfn_SetDword pSet = (pfn_SetDword)GetProcAddress(mod, "NetpSetConfigDword");
    pfn_GetDword pGet = (pfn_GetDword)GetProcAddress(mod, "NetpGetConfigDword");
    pfn_CloseCfg pClose = (pfn_CloseCfg)GetProcAddress(mod, "NetpCloseConfigData");
    pfn_ErrClear pClear = (pfn_ErrClear)GetProcAddress(mod, "NetErrorLogClear");
    CHECK(pOpen && pSet && pGet && pClose && pClear, "netapi32_ext exports");
    if (!pOpen || !pSet || !pGet || !pClose || !pClear) return;

    LPVOID cfg = NULL;
    DWORD rc = pOpen(&cfg, NULL, L"Perf5TestSection", FALSE);
    CHECK(rc == 0 && cfg != NULL, "NetpOpenConfigData rc=%lu", (unsigned long)rc);
    if (rc == 0 && cfg) {
        CHECK(pSet(cfg, L"TestKey", 0x1440u) == 0, "NetpSetConfigDword");
        DWORD val = 0;
        CHECK(pGet(cfg, L"TestKey", 0, &val) == 0 && val == 0x1440u, "NetpGetConfigDword");
        CHECK(pClose(cfg) == 0, "NetpCloseConfigData");
    }
    CHECK(pClear(NULL, NULL, NULL) == 0, "NetErrorLogClear");
}

/* 8. kernelbase_appmodel_ext.cpp */
static __attribute__((noinline)) void test_kernelbase_appmodel_ext(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "kernelbase.dll");
    if (!kb) return;
    typedef HRESULT (WINAPI *pfn_TryCreate)(HANDLE, const WCHAR *, ULONG64, DWORD, DWORD, const WCHAR *, DWORD, WCHAR **);
    typedef HRESULT (WINAPI *pfn_Add)(const WCHAR *, INT32, DWORD, HANDLE *, WCHAR **);
    typedef HRESULT (WINAPI *pfn_Remove)(HANDLE);
    typedef HRESULT (WINAPI *pfn_Delete)(const WCHAR *);
    pfn_TryCreate pCreate = (pfn_TryCreate)GetProcAddress(kb, "TryCreatePackageDependency");
    pfn_Add pAdd = (pfn_Add)GetProcAddress(kb, "AddPackageDependency");
    pfn_Remove pRem = (pfn_Remove)GetProcAddress(kb, "RemovePackageDependency");
    pfn_Delete pDel = (pfn_Delete)GetProcAddress(kb, "DeletePackageDependency");
    CHECK(pCreate && pAdd && pRem && pDel, "kernelbase_appmodel_ext exports");
    if (!pCreate || !pAdd || !pRem || !pDel) return;

    WCHAR *dep_id = NULL;
    HRESULT hr = pCreate(NULL, L"Titania.Perf5Test_8wekyb3d8bbwe", 0, 0, 0, NULL, 1 /* DoNotVerifyDependencyResolution */, &dep_id);
    CHECK(SUCCEEDED(hr) && dep_id != NULL, "TryCreatePackageDependency hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && dep_id) {
        HANDLE ctx = NULL;
        WCHAR *full = NULL;
        hr = pAdd(dep_id, 0, 0, &ctx, &full);
        CHECK(SUCCEEDED(hr) && ctx != NULL, "AddPackageDependency hr=0x%lx", (unsigned long)hr);
        if (full) HeapFree(GetProcessHeap(), 0, full);
        if (ctx) CHECK(SUCCEEDED(pRem(ctx)), "RemovePackageDependency");
        CHECK(SUCCEEDED(pDel(dep_id)), "DeletePackageDependency");
        HeapFree(GetProcessHeap(), 0, dep_id);
    }
}

/* 9. uring.cpp */
static __attribute__((noinline)) void test_uring_overlapped(void)
{
    WCHAR tmp_dir[MAX_PATH], tmp_path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmp_dir, L"up5", 0, tmp_path) != 0, "GetTempFileNameW");

    HANDLE h = CreateFileW(tmp_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW(OVERLAPPED)");
    if (h != INVALID_HANDLE_VALUE) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL, "CreateEventW");
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = ev;
        static const char wbuf[32] = "uring-perf5-overlapped-payload!";
        DWORD xfer = 0;
        BOOL ok = WriteFile(h, wbuf, sizeof(wbuf), &xfer, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING)
            ok = GetOverlappedResult(h, &ov, &xfer, TRUE);
        CHECK(ok && xfer == sizeof(wbuf), "Overlapped WriteFile");

        ResetEvent(ev);
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = ev;
        char rbuf[32] = { 0 };
        xfer = 0;
        ok = ReadFile(h, rbuf, sizeof(rbuf), &xfer, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING)
            ok = GetOverlappedResult(h, &ov, &xfer, TRUE);
        CHECK(ok && xfer == sizeof(rbuf) && memcmp(rbuf, wbuf, sizeof(wbuf)) == 0, "Overlapped ReadFile");
        (void)CancelIoEx(h, NULL);
        CloseHandle(ev);
        CloseHandle(h);
    }
}

/* 10. kernelbase_internal_ext.cpp */
static __attribute__((noinline)) void test_kernelbase_internal_ext(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "kernelbase.dll (internal)");
    if (!kb) return;
    typedef LONG (WINAPI *pfn_PcwCreateQuery)(HANDLE *, const void *);
    typedef LONG (WINAPI *pfn_PcwSetUserData)(HANDLE, ULONG, ULONG_PTR);
    typedef void *(WINAPI *pfn_RegKrnEvent)(void);
    typedef HKEY *(WINAPI *pfn_RegKrnHkcr)(void);
    pfn_PcwCreateQuery pQry = (pfn_PcwCreateQuery)GetProcAddress(kb, "PcwCreateQuery");
    pfn_PcwSetUserData pSet = (pfn_PcwSetUserData)GetProcAddress(kb, "PcwSetQueryItemUserData");
    pfn_RegKrnEvent pEv = (pfn_RegKrnEvent)GetProcAddress(kb, "RegKrnGetAppKeyEventAddressInternal");
    pfn_RegKrnHkcr pHkcr = (pfn_RegKrnHkcr)GetProcAddress(kb, "RegKrnGetHKEY_ClassesRootAddress");
    CHECK(pQry && pSet && pEv && pHkcr, "kernelbase_internal_ext exports");
    if (!pQry || !pSet || !pEv || !pHkcr) return;

    HANDLE q = NULL;
    CHECK(pQry(&q, NULL) == 0 && q != NULL, "PcwCreateQuery");
    if (q) {
        CHECK(pSet(q, 1, 0x1440) != 0, "PcwSetQueryItemUserData(missing id)");
        CloseHandle(q);
    }
    void *ev_slot = pEv();
    HKEY *hkcr_slot = pHkcr();
    CHECK(ev_slot != NULL && hkcr_slot != NULL && *hkcr_slot == HKEY_CLASSES_ROOT, "RegKrnGet* slots");
}

/* 11. comdlg.cpp */
static __attribute__((noinline)) void test_comdlg(void)
{
    HMODULE cd = LoadLibraryA("comdlg32.dll");
    CHECK(cd != NULL, "LoadLibrary(comdlg32.dll)");
    if (cd) {
        typedef short (WINAPI *pfn_GetFileTitleW)(LPCWSTR, LPWSTR, WORD);
        pfn_GetFileTitleW pGft = (pfn_GetFileTitleW)GetProcAddress(cd, "GetFileTitleW");
        CHECK(pGft != NULL, "GetProcAddress(GetFileTitleW)");
        if (pGft) {
            WCHAR title[64] = { 0 };
            CHECK(pGft(L"C:\\Windows\\notepad.exe", title, 64) == 0 && title[0] != 0, "GetFileTitleW");
        }
    }

    HMODULE sh = LoadLibraryA("shell32.dll");
    if (sh) {
        typedef void *(WINAPI *pfn_ILCreate)(const WCHAR *);
        typedef BOOL (WINAPI *pfn_SHGetPathW)(const void *, WCHAR *);
        typedef void (WINAPI *pfn_ILFree)(void *);
        pfn_ILCreate pCreate = (pfn_ILCreate)GetProcAddress(sh, "ILCreateFromPathW");
        pfn_SHGetPathW pGetPath = (pfn_SHGetPathW)GetProcAddress(sh, "SHGetPathFromIDListW");
        pfn_ILFree pFree = (pfn_ILFree)GetProcAddress(sh, "ILFree");
        if (pCreate && pGetPath && pFree) {
            void *pidl = pCreate(L"C:\\Windows");
            CHECK(pidl != NULL, "ILCreateFromPathW");
            if (pidl) {
                WCHAR out[MAX_PATH] = { 0 };
                CHECK(pGetPath(pidl, out) && out[0] != 0, "SHGetPathFromIDListW");
                pFree(pidl);
            }
        }
    }

    static const CLSID clsid_fod = { 0xdc1c5a9c, 0xe88a, 0x4dde, { 0xa5, 0xa1, 0x60, 0xf8, 0x2a, 0x20, 0xae, 0xf7 } };
    static const IID iid_cust = { 0xe6fdd21a, 0x163f, 0x4975, { 0x9c, 0x8c, 0xa6, 0x9f, 0x1b, 0xa3, 0x70, 0x34 } };
    IFileDialogCustomize *cust = NULL;
    HRESULT hr = CoCreateInstance(&clsid_fod, NULL, CLSCTX_INPROC_SERVER, &iid_cust, (void **)&cust);
    CHECK(SUCCEEDED(hr) && cust != NULL, "CoCreateInstance(FileOpenDialog, IFileDialogCustomize) hr=0x%lx", (unsigned long)hr);
    if (cust) {
        CHECK(SUCCEEDED(IFileDialogCustomize_AddComboBox(cust, 1001)), "AddComboBox");
        CHECK(SUCCEEDED(IFileDialogCustomize_AddSeparator(cust, 1002)), "AddSeparator");
        CHECK(SUCCEEDED(IFileDialogCustomize_EnableOpenDropDown(cust, 1003)), "EnableOpenDropDown");
        IFileDialogCustomize_Release(cust);
    }
}

/* 12. activeds.cpp */
typedef struct IADsSecurityDescriptor_t IADsSecurityDescriptor_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADsSecurityDescriptor_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADsSecurityDescriptor_t *);
    ULONG   (WINAPI *Release)(IADsSecurityDescriptor_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADsSecurityDescriptor_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADsSecurityDescriptor_t *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IADsSecurityDescriptor_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADsSecurityDescriptor_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Revision)(IADsSecurityDescriptor_t *, LONG *);
    HRESULT (WINAPI *put_Revision)(IADsSecurityDescriptor_t *, LONG);
    HRESULT (WINAPI *get_Control)(IADsSecurityDescriptor_t *, LONG *);
    HRESULT (WINAPI *put_Control)(IADsSecurityDescriptor_t *, LONG);
    HRESULT (WINAPI *get_Owner)(IADsSecurityDescriptor_t *, BSTR *);
    HRESULT (WINAPI *put_Owner)(IADsSecurityDescriptor_t *, BSTR);
    HRESULT (WINAPI *get_OwnerDefaulted)(IADsSecurityDescriptor_t *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_OwnerDefaulted)(IADsSecurityDescriptor_t *, VARIANT_BOOL);
} IADsSDVtbl;
struct IADsSecurityDescriptor_t { const IADsSDVtbl *lpVtbl; };

static __attribute__((noinline)) void test_activeds(void)
{
    HMODULE mod = LoadLibraryA("activeds.dll");
    CHECK(mod != NULL, "LoadLibrary(activeds.dll)");
    if (!mod) return;
    typedef void (WINAPI *pfn_SetErr)(DWORD, const WCHAR *, const WCHAR *);
    typedef HRESULT (WINAPI *pfn_GetErr)(DWORD *, WCHAR *, DWORD, WCHAR *, DWORD);
    typedef HRESULT (WINAPI *pfn_ConvSD)(const WCHAR *, void *, DWORD, BYTE *, DWORD, VARIANT *);
    pfn_SetErr pSet = (pfn_SetErr)GetProcAddress(mod, "ADsSetLastError");
    pfn_GetErr pGet = (pfn_GetErr)GetProcAddress(mod, "ADsGetLastError");
    pfn_ConvSD pConv = (pfn_ConvSD)GetProcAddress(mod, "ConvertSecDescriptorToVariant");
    CHECK(pSet && pGet && pConv, "activeds exports");
    if (!pSet || !pGet || !pConv) return;

    pSet(42, L"perf5-err", L"LDAP");
    DWORD err = 0;
    WCHAR msg[64] = { 0 }, prov[64] = { 0 };
    CHECK(SUCCEEDED(pGet(&err, msg, 64, prov, 64)) && err == 42, "ADsSet/GetLastError");

    DWORD sd[5] = { 0x80000001u, 0, 0, 0, 0 };
    VARIANT v;
    VariantInit(&v);
    HRESULT hr = pConv(NULL, NULL, 0, (BYTE *)sd, sizeof(sd), &v);
    CHECK(SUCCEEDED(hr) && v.vt == VT_DISPATCH && v.pdispVal != NULL, "ConvertSecDescriptorToVariant hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && v.vt == VT_DISPATCH && v.pdispVal) {
        static const IID iid_sd = { 0xb8c787ca, 0x9bdd, 0x11d0, { 0x85, 0x2c, 0x00, 0xc0, 0x4f, 0xd8, 0xd5, 0x03 } };
        IADsSecurityDescriptor_t *isd = NULL;
        hr = IDispatch_QueryInterface(v.pdispVal, &iid_sd, (void **)&isd);
        CHECK(SUCCEEDED(hr) && isd != NULL, "QI IADsSecurityDescriptor");
        if (isd) {
            LONG rev = 0, ctrl = 0;
            CHECK(SUCCEEDED(isd->lpVtbl->put_Revision(isd, 1)), "put_Revision");
            CHECK(SUCCEEDED(isd->lpVtbl->get_Revision(isd, &rev)) && rev == 1, "get_Revision");
            CHECK(SUCCEEDED(isd->lpVtbl->put_Control(isd, 0x8004)), "put_Control");
            CHECK(SUCCEEDED(isd->lpVtbl->get_Control(isd, &ctrl)) && ctrl == 0x8004, "get_Control");
            BSTR owner = SysAllocString(L"S-1-5-18");
            BSTR got_owner = NULL;
            CHECK(SUCCEEDED(isd->lpVtbl->put_Owner(isd, owner)), "put_Owner");
            CHECK(SUCCEEDED(isd->lpVtbl->get_Owner(isd, &got_owner)) && got_owner && wcscmp(got_owner, L"S-1-5-18") == 0, "get_Owner");
            SysFreeString(owner);
            if (got_owner) SysFreeString(got_owner);
            VARIANT_BOOL od = 0;
            CHECK(SUCCEEDED(isd->lpVtbl->put_OwnerDefaulted(isd, -1)), "put_OwnerDefaulted");
            CHECK(SUCCEEDED(isd->lpVtbl->get_OwnerDefaulted(isd, &od)) && od == -1, "get_OwnerDefaulted");
            isd->lpVtbl->Release(isd);
        }
        VariantClear(&v);
    }
}

/* 14. hbroker.cpp */
static __attribute__((noinline)) void test_hbroker(void)
{
    HANDLE r = NULL, w = NULL, wdup = NULL;
    CHECK(CreatePipe(&r, &w, NULL, 0), "CreatePipe (hbroker)");
    if (r && w) {
        CHECK(DuplicateHandle(GetCurrentProcess(), w, GetCurrentProcess(), &wdup, 0, FALSE, DUPLICATE_SAME_ACCESS), "DuplicateHandle");
        DWORD flags = 0;
        CHECK(SetHandleInformation(wdup, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT), "SetHandleInformation");
        CHECK(GetHandleInformation(wdup, &flags) && (flags & HANDLE_FLAG_INHERIT), "GetHandleInformation");
        static const char msg[] = "hbroker-ok";
        DWORD nw = 0, nr = 0;
        char buf[32] = { 0 };
        CHECK(WriteFile(wdup, msg, sizeof(msg), &nw, NULL) && nw == sizeof(msg), "WriteFile(dup)");
        CHECK(ReadFile(r, buf, sizeof(msg), &nr, NULL) && nr == sizeof(msg) && memcmp(buf, msg, sizeof(msg)) == 0, "ReadFile(pipe)");
        CloseHandle(wdup);
        CloseHandle(w);
        CloseHandle(r);
    }
}

/* 16. wnf.cpp */
static __attribute__((noinline)) void test_wnf(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "ntdll (wnf)");
    if (!ntdll) return;
    typedef LONG (WINAPI *pfn_Create)(uint64_t *, ULONG, ULONG, BOOLEAN, const void *, ULONG, const void *);
    typedef LONG (WINAPI *pfn_Update)(const uint64_t *, const void *, ULONG, const void *, const void *, ULONG, ULONG);
    typedef LONG (WINAPI *pfn_Query)(const uint64_t *, const void *, const void *, ULONG *, void *, ULONG *);
    typedef LONG (WINAPI *pfn_Sub)(const uint64_t *, ULONG, ULONG, uint64_t *);
    typedef LONG (WINAPI *pfn_Unsub)(const uint64_t *);
    typedef LONG (WINAPI *pfn_Del)(const uint64_t *);
    pfn_Create pCr = (pfn_Create)GetProcAddress(ntdll, "NtCreateWnfStateName");
    pfn_Update pUp = (pfn_Update)GetProcAddress(ntdll, "NtUpdateWnfStateData");
    pfn_Query pQr = (pfn_Query)GetProcAddress(ntdll, "NtQueryWnfStateData");
    pfn_Sub pSub = (pfn_Sub)GetProcAddress(ntdll, "NtSubscribeWnfStateChange");
    pfn_Unsub pUnsub = (pfn_Unsub)GetProcAddress(ntdll, "NtUnsubscribeWnfStateChange");
    pfn_Del pDel = (pfn_Del)GetProcAddress(ntdll, "NtDeleteWnfStateName");
    CHECK(pCr && pUp && pQr && pSub && pUnsub && pDel, "wnf exports");
    if (!pCr || !pUp || !pQr || !pSub || !pUnsub || !pDel) return;

    DWORD sd[5] = { 0x80000001u, 0, 0, 0, 0 };
    uint64_t name = 0;
    LONG st = pCr(&name, 3 /* WnfTemporaryStateName */, 1 /* WnfDataScopeSession */, FALSE, NULL, 256, sd);
    CHECK(st == 0 && name != 0, "NtCreateWnfStateName st=0x%lx", (unsigned long)st);
    if (st == 0 && name) {
        uint32_t v = 0x1440cafeu, outv = 0;
        ULONG stamp = 0, sz = sizeof(outv);
        CHECK(pUp(&name, &v, sizeof(v), NULL, NULL, 0, 0) == 0, "NtUpdateWnfStateData");
        CHECK(pQr(&name, NULL, NULL, &stamp, &outv, &sz) == 0 && outv == v && stamp >= 1, "NtQueryWnfStateData");
        uint64_t sub_id = 0;
        CHECK(pSub(&name, stamp, 1, &sub_id) == 0, "NtSubscribeWnfStateChange");
        CHECK(pUnsub(&name) == 0, "NtUnsubscribeWnfStateChange");
        CHECK(pDel(&name) == 0, "NtDeleteWnfStateName");
    }
}

/* 17. p2_launcher_ui_classes.cpp */
typedef struct IRunnableTask_t IRunnableTask_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRunnableTask_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRunnableTask_t *);
    ULONG   (WINAPI *Release)(IRunnableTask_t *);
    HRESULT (WINAPI *Run)(IRunnableTask_t *);
    HRESULT (WINAPI *Kill)(IRunnableTask_t *, BOOL);
    HRESULT (WINAPI *Suspend)(IRunnableTask_t *);
    HRESULT (WINAPI *Resume)(IRunnableTask_t *);
    ULONG   (WINAPI *IsRunning)(IRunnableTask_t *);
} MinRunnableTaskVtbl;
struct IRunnableTask_t { const MinRunnableTaskVtbl *lpVtbl; };

static __attribute__((noinline)) void test_p2_launcher_ui_classes(void)
{
    static const CLSID clsid_cc = { 0x8c7461ef, 0x2b13, 0x11d2, { 0xbe, 0x35, 0x30, 0x78, 0x30, 0x2c, 0x20, 0x30 } };
    static const IID iid_rt = { 0x85788d00, 0x6807, 0x11d0, { 0xb8, 0x10, 0x00, 0xc0, 0x4f, 0xd7, 0x06, 0xec } };
    IRunnableTask_t *rt = NULL;
    HRESULT hr = CoCreateInstance(&clsid_cc, NULL, CLSCTX_INPROC_SERVER, &iid_rt, (void **)&rt);
    CHECK(SUCCEEDED(hr) && rt != NULL, "CoCreateInstance(CompCatCacheDaemon) hr=0x%lx", (unsigned long)hr);
    if (rt) {
        CHECK(SUCCEEDED(rt->lpVtbl->Run(rt)), "CompCatCacheDaemon::Run");
        (void)rt->lpVtbl->IsRunning(rt);
        CHECK(SUCCEEDED(rt->lpVtbl->Kill(rt, FALSE)), "CompCatCacheDaemon::Kill");
        rt->lpVtbl->Release(rt);
    }

    static const CLSID clsid_uia = { 0x4c1fc63a, 0x695c, 0x47e8, { 0xa3, 0x39, 0x1a, 0x19, 0x4b, 0xe3, 0xd0, 0xb8 } };
    IUnknown *uam = NULL;
    hr = CoCreateInstance(&clsid_uia, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&uam);
    CHECK(SUCCEEDED(hr) && uam != NULL, "CoCreateInstance(UIAnimationManager) hr=0x%lx", (unsigned long)hr);
    if (uam) IUnknown_Release(uam);
}

/* 18. ktm.cpp */
static __attribute__((noinline)) void test_ktm(void)
{
    HMODULE mod = LoadLibraryA("ktmw32.dll");
    CHECK(mod != NULL, "LoadLibrary(ktmw32.dll)");
    if (!mod) return;
    typedef HANDLE (WINAPI *pfn_CreateTx)(void *, void *, DWORD, DWORD, DWORD, DWORD, LPWSTR);
    typedef BOOL (WINAPI *pfn_CommitTx)(HANDLE);
    typedef BOOL (WINAPI *pfn_RollbackTx)(HANDLE);
    typedef BOOL (WINAPI *pfn_GetInfo)(HANDLE, DWORD *, DWORD *, DWORD *, DWORD *, DWORD, LPWSTR);
    pfn_CreateTx pCr = (pfn_CreateTx)GetProcAddress(mod, "CreateTransaction");
    pfn_CommitTx pCm = (pfn_CommitTx)GetProcAddress(mod, "CommitTransaction");
    pfn_RollbackTx pRb = (pfn_RollbackTx)GetProcAddress(mod, "RollbackTransaction");
    pfn_GetInfo pGi = (pfn_GetInfo)GetProcAddress(mod, "GetTransactionInformation");
    CHECK(pCr && pCm && pRb && pGi, "ktmw32 exports");
    if (!pCr || !pCm || !pRb || !pGi) return;

    HANDLE tx1 = pCr(NULL, NULL, 0, 0, 0, 5000, L"perf5-tx-commit");
    CHECK(tx1 != NULL && tx1 != INVALID_HANDLE_VALUE, "CreateTransaction(1)");
    if (tx1 && tx1 != INVALID_HANDLE_VALUE) {
        DWORD outcome = 0;
        CHECK(pGi(tx1, &outcome, NULL, NULL, NULL, 0, NULL), "GetTransactionInformation");
        CHECK(pCm(tx1), "CommitTransaction");
        CloseHandle(tx1);
    }
    HANDLE tx2 = pCr(NULL, NULL, 0, 0, 0, 5000, L"perf5-tx-rollback");
    CHECK(tx2 != NULL && tx2 != INVALID_HANDLE_VALUE, "CreateTransaction(2)");
    if (tx2 && tx2 != INVALID_HANDLE_VALUE) {
        CHECK(pRb(tx2), "RollbackTransaction");
        CloseHandle(tx2);
    }
}

/* Multi-threaded lock contention across SysvScoped{,Rd,Wr}Lock & preserved Scoped*Lock */
static __attribute__((noinline)) void contention_body(void)
{
    HMODULE ktm = GetModuleHandleA("ktmw32.dll");
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    typedef HANDLE (WINAPI *pfn_CreateTx)(void *, void *, DWORD, DWORD, DWORD, DWORD, LPWSTR);
    typedef BOOL (WINAPI *pfn_CommitTx)(HANDLE);
    typedef LONG (WINAPI *pfn_CreateWnf)(uint64_t *, ULONG, ULONG, BOOLEAN, const void *, ULONG, const void *);
    typedef LONG (WINAPI *pfn_DelWnf)(const uint64_t *);
    pfn_CreateTx pCrTx = ktm ? (pfn_CreateTx)GetProcAddress(ktm, "CreateTransaction") : NULL;
    pfn_CommitTx pCmTx = ktm ? (pfn_CommitTx)GetProcAddress(ktm, "CommitTransaction") : NULL;
    pfn_CreateWnf pCrWnf = ntdll ? (pfn_CreateWnf)GetProcAddress(ntdll, "NtCreateWnfStateName") : NULL;
    pfn_DelWnf pDelWnf = ntdll ? (pfn_DelWnf)GetProcAddress(ntdll, "NtDeleteWnfStateName") : NULL;

    DWORD sd[5] = { 0x80000001u, 0, 0, 0, 0 };
    for (int i = 0; i < 20; ++i) {
        HCRYPTPROV prov = 0;
        if (CryptAcquireContextW(&prov, NULL, MS_ENH_DSS_DH_PROV_W, PROV_DSS_DH, CRYPT_VERIFYCONTEXT)) {
            BYTE b[8];
            CryptGenRandom(prov, sizeof(b), b);
            CryptReleaseContext(prov, 0);
        }
        if (pCrTx && pCmTx) {
            HANDLE tx = pCrTx(NULL, NULL, 0, 0, 0, 1000, L"mt");
            if (tx && tx != INVALID_HANDLE_VALUE) {
                pCmTx(tx);
                CloseHandle(tx);
            }
        }
        if (pCrWnf && pDelWnf) {
            uint64_t wn = 0;
            if (pCrWnf(&wn, 3, 1, FALSE, NULL, 64, sd) == 0 && wn)
                pDelWnf(&wn);
        }
    }
}

static DWORD WINAPI contention_worker(LPVOID arg)
{
    int tid = (int)(intptr_t)arg;
    run_xmm_guarded(contention_body, "contention_worker");
    return (DWORD)(tid + 1);
}

int main(void)
{
    CHECK(SUCCEEDED(OleInitialize(NULL)), "OleInitialize");

    run_xmm_guarded(test_mfsource, "mfsource");
    run_xmm_guarded(test_window_drag_scroll_dwm, "window_drag_scroll_dwm");
    run_xmm_guarded(test_dssenh, "dssenh");
    run_xmm_guarded(test_p4_tail_w2, "p4_tail_w2");
    run_xmm_guarded(test_ntdll_trace_ext, "ntdll_trace_ext");
    run_xmm_guarded(test_netapi32_ext, "netapi32_ext");
    run_xmm_guarded(test_kernelbase_appmodel_ext, "kernelbase_appmodel_ext");
    run_xmm_guarded(test_uring_overlapped, "uring");
    run_xmm_guarded(test_kernelbase_internal_ext, "kernelbase_internal_ext");
    run_xmm_guarded(test_comdlg, "comdlg");
    run_xmm_guarded(test_activeds, "activeds");
    run_xmm_guarded(test_hbroker, "hbroker");
    run_xmm_guarded(test_wnf, "wnf");
    run_xmm_guarded(test_p2_launcher_ui_classes, "p2_launcher_ui_classes");
    run_xmm_guarded(test_ktm, "ktm");

    HANDLE th[4];
    for (int i = 0; i < 4; ++i) {
        th[i] = CreateThread(NULL, 0, contention_worker, (LPVOID)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread(%d)", i);
    }
    for (int i = 0; i < 4; ++i) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 15000) == WAIT_OBJECT_0, "WaitForSingleObject(%d)", i);
            CloseHandle(th[i]);
        }
    }

    OleUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H86_P3_PERF5_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H86_P3_PERF5_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
