/* Bug Hunt 20 Slice 3 P1+P2 regression tests (H20-S3-08, 13..24). */
#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00
#include <windows.h>
#include <objbase.h>
#include <prsht.h>
#include <commdlg.h>
#include <objidl.h>
#include <shellapi.h>
#include <shlwapi.h>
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

/* ---- H20-S3-08: ShellExecuteExW SEE_MASK_DOENVSUBST > 2048 WCHARs + 64 KiB fiber ---- */
typedef struct {
    BOOL ok;
    DWORD exit_code;
} FiberExecArg;

static void *g_main_fiber = NULL;
static void WINAPI fiber_exec_entry(void *param)
{
    FiberExecArg *a = (FiberExecArg *)param;
    SHELLEXECUTEINFOW sei;
    memset(&sei, 0, sizeof(sei));
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_DOENVSUBST | SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
    sei.lpFile = L"%TT_H20_LONG_EXE%";
    sei.lpParameters = L"--child";
    sei.nShow = SW_HIDE;
    a->ok = ShellExecuteExW(&sei);
    if (a->ok && sei.hProcess) {
        WaitForSingleObject(sei.hProcess, 5000);
        GetExitCodeProcess(sei.hProcess, &a->exit_code);
        CloseHandle(sei.hProcess);
    }
    SwitchToFiber(g_main_fiber);
}

static void test_shell_execute_long_env(void)
{
    WCHAR self[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, self, MAX_PATH);
    CHECK(n > 3 && n < MAX_PATH, "GetModuleFileNameW n=%lu", (unsigned long)n);
    if (n <= 3 || n >= MAX_PATH) return;

    /* Find first backslash (after drive "C:" or "Z:") and insert 1100 "\." segments (>2200 WCHARs) */
    WCHAR *slash = wcschr(self, L'\\');
    CHECK(slash != NULL, "self path has backslash");
    if (!slash) return;

    size_t prefix_len = (size_t)(slash - self);
    size_t rest_len = wcslen(slash);
    const size_t segs = 1100;
    size_t total = prefix_len + segs * 2 + rest_len + 1;
    WCHAR *long_path = (WCHAR *)malloc(total * sizeof(WCHAR));
    CHECK(long_path != NULL, "malloc long_path");
    if (!long_path) return;
    memcpy(long_path, self, prefix_len * sizeof(WCHAR));
    WCHAR *p = long_path + prefix_len;
    for (size_t i = 0; i < segs; i++) {
        *p++ = L'\\';
        *p++ = L'.';
    }
    memcpy(p, slash, (rest_len + 1) * sizeof(WCHAR));
    CHECK(wcslen(long_path) > 2200, "long_path len=%lu", (unsigned long)wcslen(long_path));

    CHECK(SetEnvironmentVariableW(L"TT_H20_LONG_EXE", long_path), "SetEnvironmentVariableW TT_H20_LONG_EXE");
    free(long_path);

    /* Run on a 64 KiB fiber to verify both >2048 env expansion AND <4 KiB stack frame */
    g_main_fiber = ConvertThreadToFiber(NULL);
    CHECK(g_main_fiber != NULL, "ConvertThreadToFiber");
    if (g_main_fiber) {
        FiberExecArg arg = { FALSE, 0 };
        void *fib = CreateFiber(65536, fiber_exec_entry, &arg);
        CHECK(fib != NULL, "CreateFiber(65536)");
        if (fib) {
            SwitchToFiber(fib);
            DeleteFiber(fib);
            CHECK(arg.ok && arg.exit_code == 42,
                  "H20-S3-08 ShellExecuteExW >2048 env on 64K fiber (ok=%d code=%lu)",
                  arg.ok, (unsigned long)arg.exit_code);
        }
        ConvertFiberToThread();
    }
    SetEnvironmentVariableW(L"TT_H20_LONG_EXE", NULL);
}

/* ---- H20-S3-14: ImmLockImeDpi > 64 entries ---- */
static void test_imm_lock_ime_dpi(void)
{
    HMODULE hImm = LoadLibraryA("imm32.dll");
    CHECK(hImm != NULL, "LoadLibrary imm32");
    if (!hImm) return;
    typedef void *(WINAPI *lock_t)(HKL);
    typedef void (WINAPI *unlock_t)(void *);
    lock_t pLock = (lock_t)(void *)GetProcAddress(hImm, "ImmLockImeDpi");
    unlock_t pUnlock = (unlock_t)(void *)GetProcAddress(hImm, "ImmUnlockImeDpi");
    CHECK(pLock && pUnlock, "ImmLockImeDpi/ImmUnlockImeDpi exported");
    if (!pLock || !pUnlock) return;

    enum { N = 80 };
    void *dpis[N];
    int ok_count = 0;
    for (int i = 0; i < N; i++) {
        HKL hkl = (HKL)(ULONG_PTR)(0xE0010409u + ((unsigned)i << 16));
        dpis[i] = pLock(hkl);
        if (dpis[i]) ok_count++;
    }
    CHECK(ok_count == N, "H20-S3-14 ImmLockImeDpi locked %d/%d distinct IME HKLs (cap=64 removed)", ok_count, N);
    for (int i = 0; i < N; i++) {
        if (dpis[i]) pUnlock(dpis[i]);
    }
}

/* ---- H20-S3-15: dwmapi_ext > 64/256 live entries without eviction ---- */
static void test_dwmapi_ext_unlimited(void)
{
    HMODULE hDwm = LoadLibraryA("dwmapi.dll");
    CHECK(hDwm != NULL, "LoadLibrary dwmapi");
    if (!hDwm) return;
    typedef LONG (WINAPI *show_t)(DWORD, DWORD);
    typedef LONG (WINAPI *tether_t)(DWORD, BOOL, POINT);
    typedef LONG (WINAPI *bind_t)(HWND, void *, void *);
    typedef LONG (WINAPI *unbind_t)(HWND, void *);
    typedef LONG (WINAPI *upd_t)(HWND, ULONGLONG, DWORD, HMONITOR, const RECT *);
    show_t pShow = (show_t)(void *)GetProcAddress(hDwm, "DwmShowContact");
    tether_t pTether = (tether_t)(void *)GetProcAddress(hDwm, "DwmTetherContact");
    bind_t pBind = (bind_t)(void *)GetProcAddress(hDwm, "DwmpDxBindSwapChain");
    unbind_t pUnbind = (unbind_t)(void *)GetProcAddress(hDwm, "DwmpDxUnbindSwapChain");
    upd_t pUpd = (upd_t)(void *)GetProcAddress(hDwm, "DwmpDxUpdateWindowSharedSurface");

    if (pShow) {
        int ok = 1;
        for (DWORD id = 1; id <= 300; id++) if (pShow(id, 1) != S_OK) ok = 0;
        CHECK(ok, "H20-S3-15 DwmShowContact 300 entries");
    }
    if (pTether) {
        int ok = 1;
        POINT pt = { 10, 20 };
        for (DWORD id = 1; id <= 80; id++) if (pTether(id, TRUE, pt) != S_OK) ok = 0;
        for (DWORD id = 1; id <= 80; id++) if (pTether(id, FALSE, pt) != S_OK) ok = 0;
        CHECK(ok, "H20-S3-15 DwmTetherContact 80 entries");
    }
    if (pBind && pUnbind && pUpd) {
        enum { NW = 270 };
        HWND ws[NW];
        void *dummy_sc = (void *)&ws[0];
        int ok = 1;
        for (int i = 0; i < NW; i++) {
            ws[i] = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 8, 8, NULL, NULL, NULL, NULL);
            if (!ws[i]) { ok = 0; break; }
            if (pBind(ws[i], dummy_sc, NULL) != S_OK) ok = 0;
            if (pUpd(ws[i], (ULONGLONG)(i + 1), 0, NULL, NULL) != S_OK) ok = 0;
        }
        CHECK(ok, "H20-S3-15 DwmpDxBindSwapChain/UpdateWindowSharedSurface 270 live windows");
        for (int i = 0; i < NW; i++) {
            if (ws[i]) {
                pUnbind(ws[i], dummy_sc);
                DestroyWindow(ws[i]);
            }
        }
    }
}

/* ---- H20-S3-16: SetSysColorsTemp > 256 live handles without eviction ---- */
static void test_user32_ui_ext_unlimited(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef ULONG_PTR (WINAPI *syscol_t)(const DWORD *, const HBRUSH *, ULONG_PTR);
    syscol_t pSysCol = (syscol_t)(void *)GetProcAddress(u32, "SetSysColorsTemp");
    CHECK(pSysCol != NULL, "SetSysColorsTemp exported");
    if (!pSysCol) return;

    DWORD orig = GetSysColor(0);
    enum { N = 270 };
    ULONG_PTR handles[N];
    int save_ok = 1;
    for (int i = 0; i < N; i++) {
        DWORD c = (DWORD)(0x00010200u + (unsigned)i);
        handles[i] = pSysCol(&c, NULL, 1);
        if (handles[i] <= 1) save_ok = 0;
    }
    CHECK(save_ok, "H20-S3-16 SetSysColorsTemp saved %d handles", N);

    /* Restore handle #0 FIRST: on golden, #0 was evicted at 256 so this returns 0! */
    ULONG_PTR r0 = pSysCol(NULL, NULL, handles[0]);
    CHECK(r0 == 1, "H20-S3-16 SetSysColorsTemp oldest handle #0 NOT evicted (r0=%lu)", (unsigned long)r0);
    int rest_ok = 1;
    for (int i = N - 1; i >= 1; i--) {
        if (pSysCol(NULL, NULL, handles[i]) != 1) rest_ok = 0;
    }
    CHECK(rest_ok, "H20-S3-16 SetSysColorsTemp restored all %d handles", N);
    /* Re-restore original color cleanly */
    int idx0 = 0;
    SetSysColors(1, &idx0, &orig);

    /* DelegateInput / UndelegateInput past 4096 live entries: no eviction and O(1) amortized insert */
    typedef BOOL (WINAPI *del_t)(void *, void *, void *, void *, void *, void *);
    typedef BOOL (WINAPI *undel_t)(void *, void *);
    del_t pDel = (del_t)(void *)GetProcAddress(u32, "DelegateInput");
    undel_t pUndel = (undel_t)(void *)GetProcAddress(u32, "UndelegateInput");
    if (pDel && pUndel) {
        enum { ND = 4120 };
        HWND dst = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 8, 8, NULL, NULL, NULL, NULL);
        HWND *srcs = (HWND *)calloc(ND, sizeof(HWND));
        CHECK(dst != NULL && srcs != NULL, "alloc 4120 DelegateInput HWNDs");
        if (dst && srcs) {
            int del_ok = 1;
            for (int i = 0; i < ND; i++) {
                srcs[i] = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 4, 4, NULL, NULL, NULL, NULL);
                if (!srcs[i] || !pDel(srcs[i], dst, NULL, NULL, NULL, NULL)) { del_ok = 0; break; }
            }
            CHECK(del_ok, "H20-S3-16 DelegateInput 4120 live windows");
            /* Oldest entry #0 must still be present (not evicted at 4096) */
            CHECK(pUndel(srcs[0], dst) == TRUE, "H20-S3-16 DelegateInput oldest #0 NOT evicted past 4096");
            for (int i = 1; i < ND; i++) {
                if (srcs[i]) pUndel(srcs[i], dst);
            }
            for (int i = 0; i < ND; i++) {
                if (srcs[i]) DestroyWindow(srcs[i]);
            }
        }
        free(srcs);
        if (dst) DestroyWindow(dst);
    }
}

/* ---- H20-S3-17: GetDCompositionHwndBitmap > 4096 px ---- */
static void test_dcomp_hwnd_bitmap_wide(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef BOOL (WINAPI *getbmp_t)(HWND, HANDLE *);
    getbmp_t pGetBmp = (getbmp_t)(void *)GetProcAddress(u32, "GetDCompositionHwndBitmap");
    CHECK(pGetBmp != NULL, "GetDCompositionHwndBitmap exported");
    if (!pGetBmp) return;

    HWND hw = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 4200, 16, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW 4200x16");
    if (!hw) return;

    HANDLE hbmp = NULL;
    BOOL ok = pGetBmp(hw, &hbmp);
    CHECK(ok && hbmp != NULL, "H20-S3-17 GetDCompositionHwndBitmap(4200x16) ok=%d hbmp=%p", ok, hbmp);
    if (hbmp) {
        BITMAP bm;
        memset(&bm, 0, sizeof(bm));
        int got = GetObjectA(hbmp, sizeof(bm), &bm);
        CHECK(got == (int)sizeof(bm) && bm.bmWidth == 4200 && bm.bmHeight == 16,
              "H20-S3-17 bitmap dimensions 4200x16 (got %ldx%ld)", (long)bm.bmWidth, (long)bm.bmHeight);
        DeleteObject(hbmp);
    }
    DestroyWindow(hw);
}

/* ---- H20-S3-18: shlwapi_ext WrapperStream Read/Write stack (<=1024 B) & heap (>1024 B) paths ---- */
static void test_shlwapi_stream_rw(void)
{
    HMODULE hShl = LoadLibraryA("shlwapi.dll");
    CHECK(hShl != NULL, "LoadLibrary shlwapi");
    if (!hShl) return;
    typedef HRESULT (WINAPI *csw_t)(BYTE *, DWORD, DWORD, IStream **);
    csw_t pCreateWrap = (csw_t)(void *)GetProcAddress(hShl, "SHCreateStreamWrapper");
    CHECK(pCreateWrap != NULL, "SHCreateStreamWrapper exported");
    if (!pCreateWrap) return;

    uint8_t src[4096], dst[4096];
    for (size_t i = 0; i < sizeof(src); i++) src[i] = (uint8_t)((i * 37u + 11u) & 0xFFu);

    IStream *stm = NULL;
    HRESULT hr = pCreateWrap(NULL, 0, 0, &stm);
    CHECK(hr == S_OK && stm != NULL, "SHCreateStreamWrapper empty (hr=0x%lx)", (unsigned long)hr);
    if (!stm) return;

    ULONG wrote = 0, got = 0;
    /* Small write (<= 1024 B stack fast path) + large write (> 1024 B heap fallback) */
    hr = stm->lpVtbl->Write(stm, src, 256, &wrote);
    CHECK(hr == S_OK && wrote == 256, "H20-S3-18 WrapperStream::Write 256 B (hr=0x%lx w=%lu)", (unsigned long)hr, (unsigned long)wrote);
    hr = stm->lpVtbl->Write(stm, src + 256, 3840, &wrote);
    CHECK(hr == S_OK && wrote == 3840, "H20-S3-18 WrapperStream::Write 3840 B (hr=0x%lx w=%lu)", (unsigned long)hr, (unsigned long)wrote);

    LARGE_INTEGER zero;
    zero.QuadPart = 0;
    hr = stm->lpVtbl->Seek(stm, zero, STREAM_SEEK_SET, NULL);
    CHECK(hr == S_OK, "WrapperStream::Seek(0)");

    memset(dst, 0, sizeof(dst));
    /* Small read (<= 1024 B stack fast path) + large read (> 1024 B heap fallback) */
    hr = stm->lpVtbl->Read(stm, dst, 256, &got);
    CHECK(hr == S_OK && got == 256 && memcmp(dst, src, 256) == 0, "H20-S3-18 WrapperStream::Read 256 B");
    hr = stm->lpVtbl->Read(stm, dst + 256, 3840, &got);
    CHECK(hr == S_OK && got == 3840 && memcmp(dst + 256, src + 256, 3840) == 0, "H20-S3-18 WrapperStream::Read 3840 B");
    stm->lpVtbl->Release(stm);
}

/* ---- H20-S3-19: SHFileOperationW > 1M WCHAR double-NUL list ---- */
static void test_shfileop_large_list(void)
{
    /* 11000 entries of a 105-char nonexistent path = ~1,166,000 WCHARs (> 1u << 20) */
    const WCHAR *base = L"C:\\tt_h20_nonexistent_dir_012345678901234567890123456789012345678901234567890123456789\\missing.tmp";
    size_t elen = wcslen(base) + 1;
    const size_t cnt = 11000;
    size_t total = cnt * elen + 1;
    CHECK(total > (1u << 20), "pFrom total=%lu > 1M", (unsigned long)total);

    WCHAR *list = (WCHAR *)malloc(total * sizeof(WCHAR));
    CHECK(list != NULL, "malloc >1M WCHAR list");
    if (!list) return;
    WCHAR *p = list;
    for (size_t i = 0; i < cnt; i++) {
        memcpy(p, base, elen * sizeof(WCHAR));
        p += elen;
    }
    *p = 0;

    SHFILEOPSTRUCTW op;
    memset(&op, 0, sizeof(op));
    op.wFunc = FO_DELETE;
    op.pFrom = list;
    op.fFlags = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI;
    int r = SHFileOperationW(&op);
    free(list);
    /* On golden, read_list_w rejects >1M WCHARs with ERROR_INVALID_PARAMETER (87).
     * On fixed runtime, read_list_w accepts it and FO_DELETE reaches path resolution (DE_INVALIDFILES=124 / ERROR_FILE_NOT_FOUND=2). */
    CHECK(r != ERROR_INVALID_PARAMETER && (r == 124 || r == ERROR_FILE_NOT_FOUND),
          "H20-S3-19 SHFileOperationW >1M WCHAR list (got r=%d, expected 124/2 not 87)", r);
}

/* ---- H20-S3-20: PrintDlgExW > 4096 page ranges ---- */
typedef struct {
    volatile LONG stop;
    volatile LONG seen;
} PrintDlgDriverArg;

static DWORD WINAPI print_cancel_driver(void *param)
{
    PrintDlgDriverArg *a = (PrintDlgDriverArg *)param;
    for (int i = 0; i < 400 && !a->stop; i++) {
        HWND dlg = FindWindowW(L"#32770", L"Print");
        if (dlg) {
            InterlockedExchange(&a->seen, 1);
            PostMessageW(dlg, WM_COMMAND, MAKEWPARAM(IDCANCEL, BN_CLICKED), 0);
            break;
        }
        Sleep(10);
    }
    return 0;
}

static void test_printdlgex_many_ranges(void)
{
    HMODULE hCd = LoadLibraryA("comdlg32.dll");
    CHECK(hCd != NULL, "LoadLibrary comdlg32");
    if (!hCd) return;
    typedef HRESULT (WINAPI *pdx_t)(LPPRINTDLGEXW);
    pdx_t pPrintDlgExW = (pdx_t)(void *)GetProcAddress(hCd, "PrintDlgExW");
    CHECK(pPrintDlgExW != NULL, "PrintDlgExW exported");
    if (!pPrintDlgExW) return;

    HWND owner = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    CHECK(owner != NULL, "CreateWindowExW print owner");
    if (!owner) return;

    const DWORD NR = 4100;
    PRINTPAGERANGE *ranges = (PRINTPAGERANGE *)malloc(NR * sizeof(PRINTPAGERANGE));
    CHECK(ranges != NULL, "malloc 4100 PRINTPAGERANGE");
    if (ranges) {
        for (DWORD i = 0; i < NR; i++) {
            ranges[i].nFromPage = 1;
            ranges[i].nToPage = 1;
        }
        PRINTDLGEXW px;
        memset(&px, 0, sizeof(px));
        px.lStructSize = sizeof(px);
        px.hwndOwner = owner;
        px.nMinPage = 1;
        px.nMaxPage = 10;
        px.nCopies = 1;
        px.nStartPage = START_PAGE_GENERAL;
        px.nMaxPageRanges = NR;
        px.nPageRanges = NR;
        px.lpPageRanges = ranges;

        PrintDlgDriverArg da = { 0, 0 };
        HANDLE th = CreateThread(NULL, 0, print_cancel_driver, &da, 0, NULL);
        HRESULT hr = pPrintDlgExW(&px);
        InterlockedExchange(&da.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }

        CHECK(hr == S_OK && px.dwResultAction == PD_RESULT_CANCEL && da.seen == 1,
              "H20-S3-20 PrintDlgExW 4100 page ranges accepted (hr=0x%lx act=%lu seen=%ld)",
              (unsigned long)hr, (unsigned long)px.dwResultAction, (long)da.seen);
        free(ranges);
    }
    DestroyWindow(owner);
}

/* ---- H20-S3-22: LoadImageW > 16 MiB .ico + SearchPathW > 1024 chars ---- */
static BOOL write_valid_ico(const WCHAR *path, DWORD pad_to_size)
{
    /* Minimal valid 16x16 32bpp .ico: 6-byte header + 16-byte dir + 40-byte BITMAPINFOHEADER + 1024 XOR + 64 AND */
    uint8_t ico[6 + 16 + 40 + 16 * 16 * 4 + 16 * 4];
    memset(ico, 0, sizeof(ico));
    ico[2] = 1; /* ICON */
    ico[4] = 1; /* 1 image */
    ico[6] = 16; ico[7] = 16; /* 16x16 */
    ico[12] = 1; /* planes */
    ico[14] = 32; /* bpp */
    DWORD img_sz = 40 + 16 * 16 * 4 + 16 * 4;
    memcpy(ico + 6 + 8, &img_sz, 4);
    DWORD img_off = 22;
    memcpy(ico + 6 + 12, &img_off, 4);

    uint8_t *bih = ico + 22;
    DWORD hsz = 40; int32_t w = 16, h = 32; uint16_t pl = 1, bpp = 32;
    memcpy(bih + 0, &hsz, 4);
    memcpy(bih + 4, &w, 4);
    memcpy(bih + 8, &h, 4);
    memcpy(bih + 12, &pl, 2);
    memcpy(bih + 14, &bpp, 2);

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, ico, (DWORD)sizeof(ico), &wr, NULL) && wr == sizeof(ico);
    if (ok && pad_to_size > sizeof(ico)) {
        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)pad_to_size;
        ok = SetFilePointerEx(hf, li, NULL, FILE_BEGIN) && SetEndOfFile(hf);
    }
    CloseHandle(hf);
    return ok;
}

static void test_cursoricon_large_and_long_searchpath(void)
{
    WCHAR tmpdir[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(tn > 0 && tn < MAX_PATH, "GetTempPathW");
    if (!tn || tn >= MAX_PATH) return;

    /* 1. > 16 MiB valid .ico file */
    WCHAR big_ico[MAX_PATH + 64];
    swprintf(big_ico, MAX_PATH + 64, L"%lsh20_s3_22_big_%lu.ico", tmpdir, (unsigned long)GetCurrentProcessId());
    CHECK(write_valid_ico(big_ico, (16u << 20) + 4096u), "create >16 MiB .ico");
    HICON hi = (HICON)LoadImageW(NULL, big_ico, IMAGE_ICON, 16, 16, LR_LOADFROMFILE);
    CHECK(hi != NULL, "H20-S3-22 LoadImageW >16 MiB .ico succeeded (gle=%lu)", (unsigned long)GetLastError());
    if (hi) DestroyIcon(hi);
    DeleteFileW(big_ico);

    /* 2. SearchPathW result >= 1024 WCHARs */
    WCHAR small_name[64];
    swprintf(small_name, 64, L"h20_s3_22_sp_%lu.ico", (unsigned long)GetCurrentProcessId());
    WCHAR small_ico[MAX_PATH + 64];
    swprintf(small_ico, MAX_PATH + 64, L"%ls%ls", tmpdir, small_name);
    CHECK(write_valid_ico(small_ico, 0), "create small .ico for SearchPathW");

    /* Build a > 1100-char PATH entry pointing to tmpdir via "\." segments */
    WCHAR *slash = wcschr(tmpdir, L'\\');
    if (slash) {
        size_t pre = (size_t)(slash - tmpdir);
        size_t rest = wcslen(slash);
        const size_t segs = 560; /* +1120 chars */
        DWORD old_len = GetEnvironmentVariableW(L"PATH", NULL, 0);
        size_t total = pre + segs * 2 + rest + 1 + old_len + 2;
        WCHAR *new_path = (WCHAR *)malloc(total * sizeof(WCHAR));
        WCHAR *old_path = old_len ? (WCHAR *)malloc((old_len + 1) * sizeof(WCHAR)) : NULL;
        if (new_path) {
            if (old_path) GetEnvironmentVariableW(L"PATH", old_path, old_len + 1);
            memcpy(new_path, tmpdir, pre * sizeof(WCHAR));
            WCHAR *p = new_path + pre;
            for (size_t i = 0; i < segs; i++) { *p++ = L'\\'; *p++ = L'.'; }
            memcpy(p, slash, rest * sizeof(WCHAR));
            p += rest;
            if (old_path && old_path[0]) {
                *p++ = L';';
                wcscpy(p, old_path);
            } else {
                *p = 0;
            }
            SetEnvironmentVariableW(L"PATH", new_path);
            HICON hs = (HICON)LoadImageW(NULL, small_name, IMAGE_ICON, 16, 16, LR_LOADFROMFILE);
            CHECK(hs != NULL, "H20-S3-22 LoadImageW via >1024-char SearchPathW succeeded (gle=%lu)",
                  (unsigned long)GetLastError());
            if (hs) DestroyIcon(hs);
            SetEnvironmentVariableW(L"PATH", old_path ? old_path : L"");
            free(new_path);
        }
        free(old_path);
    }
    DeleteFileW(small_ico);
}

/* ---- H20-S3-23: menu_name_from ANSI safe copy & TOCTOU against guard page ---- */
typedef struct {
    char *tail;
    volatile LONG stop;
} MenuFlipArg;

static DWORD WINAPI menu_nul_flipper(void *param)
{
    MenuFlipArg *a = (MenuFlipArg *)param;
    while (!a->stop) {
        *(volatile char *)a->tail = 'X';
        *(volatile char *)a->tail = '\0';
    }
    return 0;
}

static void test_menu_name_from_ansi(void)
{
    /* Normal round-trip */
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H20S3_MenuAnsiTest";
    wc.lpszMenuName = "MyAnsiMenuName";
    ATOM a = RegisterClassA(&wc);
    CHECK(a != 0, "RegisterClassA normal ANSI menu name");
    if (a) {
        WNDCLASSA got;
        memset(&got, 0, sizeof(got));
        CHECK(GetClassInfoA(wc.hInstance, wc.lpszClassName, &got) &&
              got.lpszMenuName && strcmp(got.lpszMenuName, "MyAnsiMenuName") == 0,
              "GetClassInfoA ANSI menu name round-trip");
        UnregisterClassA(wc.lpszClassName, wc.hInstance);
    }

    /* Concurrent NUL-flip right before PAGE_NOACCESS: strdup overreads into PAGE_NOACCESS;
     * tt_peek_copy + NUL-term safely copies or returns ERROR_NOACCESS without crashing. */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (!pages) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS");
    memset(pages, 'M', 4095);
    pages[4095] = '\0';

    MenuFlipArg fa = { pages + 4095, 0 };
    HANDLE th = CreateThread(NULL, 0, menu_nul_flipper, &fa, 0, NULL);
    for (int i = 0; i < 400; i++) {
        WNDCLASSA w2;
        memset(&w2, 0, sizeof(w2));
        w2.lpfnWndProc = DefWindowProcA;
        w2.hInstance = GetModuleHandleA(NULL);
        w2.lpszClassName = "H20S3_MenuRaceTest";
        w2.lpszMenuName = pages + 4080;
        ATOM r = RegisterClassA(&w2);
        if (r) UnregisterClassA(w2.lpszClassName, w2.hInstance);
    }
    InterlockedExchange(&fa.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    VirtualFree(pages, 0, MEM_RELEASE);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child") == 0)
        return 42;

    test_shell_execute_long_env();
    test_imm_lock_ime_dpi();
    test_dwmapi_ext_unlimited();
    test_user32_ui_ext_unlimited();
    test_dcomp_hwnd_bitmap_wide();
    test_shlwapi_stream_rw();
    test_shfileop_large_list();
    test_printdlgex_many_ranges();
    test_cursoricon_large_and_long_searchpath();
    test_menu_name_from_ansi();

    if (g_fail) {
        fprintf(stderr, "TEST_H20_S3_UI_P2_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H20_S3_UI_P2_1440 OK\n");
    return 0;
}
