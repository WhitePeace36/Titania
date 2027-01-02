/*
 * Focused dual-arch regression test for Bug Hunt 85 P3 probes/staging (H85-AV-14/15)
 * and Tier 1 SysvScoped{,Rd,Wr}Lock sweep (H85-PRF-04):
 *   1. GetSystemWow64Directory2W/A (kernel32_more.cpp): RO/NOACCESS -> 0 + ERROR_NOACCESS
 *   2. GetConsoleSelectionInfo (kernel32.cpp): RO/NOACCESS -> FALSE + ERROR_NOACCESS
 *   3. GetCPInfo / GetCPInfoExW / GetCPInfoExA (codepage.cpp): RO/NOACCESS -> FALSE + ERROR_NOACCESS
 *   4. StrRetToStrN (shell32_pidl.cpp): NOACCESS sr & RO/NOACCESS dst -> FALSE (no crash)
 *   5. SetWindowTextW/A(hwnd, NULL) (user32_geom.cpp): WM_SETTEXT LPARAM is guest-addressable
 *      (< 2 GiB on non-LAA i386), points to NUL string, and preserves XMM6-15 on x64
 *   6. XMM6-15 preservation across clipboard, comctl32, msxml, etw, rpc_rt
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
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
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

typedef struct {
    UINT uType;
    union {
        LPWSTR pOleStr;
        UINT uOffset;
        char cStr[260];
    } u;
} STRRET_TEST;

/* ------------------------------------------------------------------ 1. H85-AV-14 */
static void test_av14_probes(void *ro_page, void *na_page)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "kernelbase.dll loaded");

    typedef UINT (WINAPI *pGetSysWow2W)(WCHAR *, UINT, WORD);
    typedef UINT (WINAPI *pGetSysWow2A)(char *, UINT, WORD);
    pGetSysWow2W fn2W = kb ? (pGetSysWow2W)GetProcAddress(kb, "GetSystemWow64Directory2W") : NULL;
    pGetSysWow2A fn2A = kb ? (pGetSysWow2A)GetProcAddress(kb, "GetSystemWow64Directory2A") : NULL;
    CHECK(fn2W != NULL && fn2A != NULL, "GetSystemWow64Directory2W/A resolved");

    if (fn2W && fn2A) {
        WCHAR wbuf[MAX_PATH] = {0};
        char abuf[MAX_PATH] = {0};
        UINT lw = fn2W(wbuf, MAX_PATH, 0x014C);
        CHECK(lw > 0 && wbuf[0] != 0, "GetSystemWow64Directory2W valid len=%u", lw);
        UINT la = fn2A(abuf, MAX_PATH, 0x014C);
        CHECK(la == lw && abuf[0] != 0, "GetSystemWow64Directory2A valid len=%u", la);

        SetLastError(0);
        CHECK(fn2W((WCHAR *)ro_page, MAX_PATH, 0x014C) == 0 && GetLastError() == ERROR_NOACCESS,
              "GetSystemWow64Directory2W(RO) -> 0 + ERROR_NOACCESS");
        SetLastError(0);
        CHECK(fn2W((WCHAR *)na_page, MAX_PATH, 0x014C) == 0 && GetLastError() == ERROR_NOACCESS,
              "GetSystemWow64Directory2W(NA) -> 0 + ERROR_NOACCESS");
        SetLastError(0);
        CHECK(fn2A((char *)ro_page, MAX_PATH, 0x014C) == 0 && GetLastError() == ERROR_NOACCESS,
              "GetSystemWow64Directory2A(RO) -> 0 + ERROR_NOACCESS");
        SetLastError(0);
        CHECK(fn2A((char *)na_page, MAX_PATH, 0x014C) == 0 && GetLastError() == ERROR_NOACCESS,
              "GetSystemWow64Directory2A(NA) -> 0 + ERROR_NOACCESS");
    }

    /* GetConsoleSelectionInfo */
    CONSOLE_SELECTION_INFO csi;
    memset(&csi, 0xAA, sizeof(csi));
    CHECK(GetConsoleSelectionInfo(&csi) && csi.dwFlags == 0, "GetConsoleSelectionInfo(valid)");
    SetLastError(0);
    CHECK(!GetConsoleSelectionInfo(NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetConsoleSelectionInfo(NULL) -> ERROR_INVALID_PARAMETER");
    SetLastError(0);
    CHECK(!GetConsoleSelectionInfo((CONSOLE_SELECTION_INFO *)ro_page) && GetLastError() == ERROR_NOACCESS,
          "GetConsoleSelectionInfo(RO) -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!GetConsoleSelectionInfo((CONSOLE_SELECTION_INFO *)na_page) && GetLastError() == ERROR_NOACCESS,
          "GetConsoleSelectionInfo(NA) -> ERROR_NOACCESS");

    /* GetCPInfo / GetCPInfoExW / GetCPInfoExA */
    CPINFO cpi;
    CPINFOEXW cpiw;
    CPINFOEXA cpia;
    memset(&cpi, 0, sizeof(cpi));
    memset(&cpiw, 0, sizeof(cpiw));
    memset(&cpia, 0, sizeof(cpia));
    CHECK(GetCPInfo(CP_UTF8, &cpi) && cpi.MaxCharSize >= 1, "GetCPInfo(CP_UTF8) valid");
    CHECK(GetCPInfoExW(CP_UTF8, 0, &cpiw) && cpiw.CodePage == CP_UTF8, "GetCPInfoExW(CP_UTF8) valid");
    CHECK(GetCPInfoExA(CP_UTF8, 0, &cpia) && cpia.CodePage == CP_UTF8, "GetCPInfoExA(CP_UTF8) valid");

    SetLastError(0);
    CHECK(!GetCPInfo(CP_UTF8, (CPINFO *)ro_page) && GetLastError() == ERROR_NOACCESS,
          "GetCPInfo(RO) -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!GetCPInfo(CP_UTF8, (CPINFO *)na_page) && GetLastError() == ERROR_NOACCESS,
          "GetCPInfo(NA) -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!GetCPInfoExW(CP_UTF8, 0, (CPINFOEXW *)ro_page) && GetLastError() == ERROR_NOACCESS,
          "GetCPInfoExW(RO) -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!GetCPInfoExW(CP_UTF8, 0, (CPINFOEXW *)na_page) && GetLastError() == ERROR_NOACCESS,
          "GetCPInfoExW(NA) -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!GetCPInfoExA(CP_UTF8, 0, (CPINFOEXA *)ro_page) && GetLastError() == ERROR_NOACCESS,
          "GetCPInfoExA(RO) -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!GetCPInfoExA(CP_UTF8, 0, (CPINFOEXA *)na_page) && GetLastError() == ERROR_NOACCESS,
          "GetCPInfoExA(NA) -> ERROR_NOACCESS");

    /* StrRetToStrN */
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    typedef BOOL (WINAPI *pStrRetToStrN)(WCHAR *, DWORD, STRRET_TEST *, const void *);
    pStrRetToStrN fnStrRet = sh32 ? (pStrRetToStrN)GetProcAddress(sh32, "StrRetToStrN") : NULL;
    CHECK(fnStrRet != NULL, "shell32!StrRetToStrN resolved");
    if (fnStrRet) {
        WCHAR dst[64];
        STRRET_TEST sr;
        memset(&sr, 0, sizeof(sr));
        sr.uType = 2; /* STRRET_CSTR */
        strcpy(sr.u.cStr, "hello");
        dst[0] = 0;
        CHECK(fnStrRet(dst, 64, &sr, NULL) && wcscmp(dst, L"hello") == 0, "StrRetToStrN(valid CSTR)");

        /* uType > 2 writes NUL and returns TRUE on writable dst, FALSE on RO/NA dst */
        sr.uType = 99;
        dst[0] = L'X';
        CHECK(fnStrRet(dst, 64, &sr, NULL) && dst[0] == 0, "StrRetToStrN(uType>2, valid dst)");
        CHECK(!fnStrRet((WCHAR *)ro_page, 64, &sr, NULL), "StrRetToStrN(uType>2, RO dst) -> FALSE");
        CHECK(!fnStrRet((WCHAR *)na_page, 64, &sr, NULL), "StrRetToStrN(uType>2, NA dst) -> FALSE");

        /* NOACCESS sr -> FALSE */
        CHECK(!fnStrRet(dst, 64, (STRRET_TEST *)na_page, NULL), "StrRetToStrN(NA sr) -> FALSE");

        /* Valid CSTR with RO/NA dst -> FALSE */
        sr.uType = 2;
        CHECK(!fnStrRet((WCHAR *)ro_page, 64, &sr, NULL), "StrRetToStrN(CSTR, RO dst) -> FALSE");
        CHECK(!fnStrRet((WCHAR *)na_page, 64, &sr, NULL), "StrRetToStrN(CSTR, NA dst) -> FALSE");
    }
    if (sh32) FreeLibrary(sh32);
}

/* ------------------------------------------------------------------ 2. H85-AV-15 */
static volatile int g_wm_settext_seen = 0;
static volatile uintptr_t g_wm_settext_lparam = 0;
static volatile WCHAR g_wm_settext_ch0 = 0xFFFF;

static LRESULT CALLBACK swt_wndproc_w(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_SETTEXT) {
        g_wm_settext_seen++;
        g_wm_settext_lparam = (uintptr_t)lp;
        if (lp) g_wm_settext_ch0 = *(const WCHAR *)lp;
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static LRESULT CALLBACK swt_wndproc_a(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_SETTEXT) {
        g_wm_settext_seen++;
        g_wm_settext_lparam = (uintptr_t)lp;
        if (lp) g_wm_settext_ch0 = (WCHAR)(unsigned char)(*(const char *)lp);
        return DefWindowProcA(hwnd, msg, wp, lp);
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void test_av15_setwindowtext_null(void)
{
    WNDCLASSW wcw;
    memset(&wcw, 0, sizeof(wcw));
    wcw.lpfnWndProc = swt_wndproc_w;
    wcw.hInstance = GetModuleHandleW(NULL);
    wcw.lpszClassName = L"H85SwtNullW";
    CHECK(RegisterClassW(&wcw) != 0, "RegisterClassW(H85SwtNullW)");

    HWND hw = CreateWindowExW(0, L"H85SwtNullW", L"init", WS_OVERLAPPEDWINDOW,
                              0, 0, 100, 100, NULL, NULL, wcw.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW");

    if (hw) {
        g_wm_settext_seen = 0;
        g_wm_settext_lparam = 0;
        g_wm_settext_ch0 = 0xFFFF;
        BOOL ok = FALSE;
        XMM_GUARD_BEGIN();
        ok = SetWindowTextW(hw, NULL);
        XMM_GUARD_END("SetWindowTextW(NULL)");
        CHECK(ok, "SetWindowTextW(hw, NULL) succeeded");
        CHECK(g_wm_settext_seen == 1 && g_wm_settext_lparam != 0 && g_wm_settext_ch0 == 0,
              "SetWindowTextW(NULL) delivered non-NULL NUL LPARAM=0x%llx ch0=%u",
              (unsigned long long)g_wm_settext_lparam, (unsigned)g_wm_settext_ch0);
#if defined(__i386__)
        CHECK(g_wm_settext_lparam < 0x80000000u,
              "SetWindowTextW(NULL) LPARAM 0x%lx < 2 GiB on i386", (unsigned long)g_wm_settext_lparam);
#endif
        /* Non-NULL fast path */
        XMM_GUARD_BEGIN();
        ok = SetWindowTextW(hw, L"fast");
        XMM_GUARD_END("SetWindowTextW(non-NULL)");
        CHECK(ok && g_wm_settext_ch0 == L'f', "SetWindowTextW(non-NULL) succeeded");
        DestroyWindow(hw);
    }

    WNDCLASSA wca;
    memset(&wca, 0, sizeof(wca));
    wca.lpfnWndProc = swt_wndproc_a;
    wca.hInstance = GetModuleHandleA(NULL);
    wca.lpszClassName = "H85SwtNullA";
    CHECK(RegisterClassA(&wca) != 0, "RegisterClassA(H85SwtNullA)");

    HWND ha = CreateWindowExA(0, "H85SwtNullA", "init", WS_OVERLAPPEDWINDOW,
                              0, 0, 100, 100, NULL, NULL, wca.hInstance, NULL);
    CHECK(ha != NULL, "CreateWindowExA");
    if (ha) {
        g_wm_settext_seen = 0;
        g_wm_settext_lparam = 0;
        g_wm_settext_ch0 = 0xFFFF;
        BOOL ok = FALSE;
        XMM_GUARD_BEGIN();
        ok = SetWindowTextA(ha, NULL);
        XMM_GUARD_END("SetWindowTextA(NULL)");
        CHECK(ok, "SetWindowTextA(ha, NULL) succeeded");
        CHECK(g_wm_settext_seen == 1 && g_wm_settext_lparam != 0 && g_wm_settext_ch0 == 0,
              "SetWindowTextA(NULL) delivered non-NULL NUL LPARAM=0x%llx ch0=%u",
              (unsigned long long)g_wm_settext_lparam, (unsigned)g_wm_settext_ch0);
#if defined(__i386__)
        CHECK(g_wm_settext_lparam < 0x80000000u,
              "SetWindowTextA(NULL) LPARAM 0x%lx < 2 GiB on i386", (unsigned long)g_wm_settext_lparam);
#endif
        XMM_GUARD_BEGIN();
        ok = SetWindowTextA(ha, "fastA");
        XMM_GUARD_END("SetWindowTextA(non-NULL)");
        CHECK(ok && g_wm_settext_ch0 == 'f', "SetWindowTextA(non-NULL) succeeded");
        DestroyWindow(ha);
    }
}

/* ------------------------------------------------------------------ 3. H85-PRF-04 XMM6-15 */
static void test_prf04_xmm_preservation(void)
{
    /* 3a. clipboard */
    {
        BOOL opened = FALSE, emptied = FALSE;
        HANDLE got = NULL;
        XMM_GUARD_BEGIN();
        opened = OpenClipboard(NULL);
        emptied = opened ? EmptyClipboard() : FALSE;
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
        if (hg) {
            char *p = (char *)GlobalLock(hg);
            if (p) { strcpy(p, "h85clip"); GlobalUnlock(hg); }
            if (opened) SetClipboardData(CF_TEXT, hg);
            else GlobalFree(hg);
        }
        got = opened ? GetClipboardData(CF_TEXT) : NULL;
        HWND vw = GetClipboardViewer();
        HWND ow = GetOpenClipboardWindow();
        (void)vw; (void)ow;
        if (opened) CloseClipboard();
        XMM_GUARD_END("clipboard");
        CHECK(opened && emptied && got != NULL, "clipboard round-trip");
    }

    /* 3b. comctl32 (ImageList) */
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "comctl32.dll loaded");
    if (cc) {
        typedef void * (WINAPI *pILCreate)(int, int, UINT, int, int);
        typedef BOOL (WINAPI *pILDestroy)(void *);
        typedef int (WINAPI *pILGetCount)(void *);
        typedef BOOL (WINAPI *pILSetCount)(void *, UINT);
        typedef BOOL (WINAPI *pILDragLeave)(HWND);
        pILCreate fnCreate = (pILCreate)GetProcAddress(cc, "ImageList_Create");
        pILDestroy fnDestroy = (pILDestroy)GetProcAddress(cc, "ImageList_Destroy");
        pILGetCount fnGetCount = (pILGetCount)GetProcAddress(cc, "ImageList_GetImageCount");
        pILSetCount fnSetCount = (pILSetCount)GetProcAddress(cc, "ImageList_SetImageCount");
        pILDragLeave fnDragLeave = (pILDragLeave)GetProcAddress(cc, "ImageList_DragLeave");
        CHECK(fnCreate && fnDestroy && fnGetCount && fnSetCount && fnDragLeave, "comctl32 ImageList exports");
        if (fnCreate && fnDestroy && fnGetCount && fnSetCount && fnDragLeave) {
            void *himl = NULL;
            BOOL sc = FALSE, d = FALSE;
            int cnt = -1;
            XMM_GUARD_BEGIN();
            himl = fnCreate(16, 16, 0x20 /* ILC_COLOR32 */, 2, 2);
            sc = himl ? fnSetCount(himl, 3) : FALSE;
            cnt = himl ? fnGetCount(himl) : -1;
            fnDragLeave(NULL);
            d = himl ? fnDestroy(himl) : FALSE;
            XMM_GUARD_END("comctl32");
            CHECK(himl != NULL && sc && cnt == 3 && d, "comctl32 ImageList count=%d", cnt);
        }
        FreeLibrary(cc);
    }

    /* 3c. msxml (MSXML6 DOMDocument via CoCreateInstance) */
    {
        HRESULT hrInit = CoInitializeEx(NULL, COINIT_MULTITHREADED);
        static const CLSID CLSID_DOMDocument60 =
            { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
        static const IID IID_IUnknown_local =
            { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        IUnknown *unk = NULL;
        HRESULT hr = E_FAIL;
        XMM_GUARD_BEGIN();
        hr = CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                              &IID_IUnknown_local, (void **)&unk);
        if (SUCCEEDED(hr) && unk) {
            IUnknown_AddRef(unk);
            IUnknown_Release(unk);
            IUnknown_Release(unk);
        }
        XMM_GUARD_END("msxml");
        CHECK(SUCCEEDED(hr), "msxml CoCreateInstance DOMDocument60 hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hrInit)) CoUninitialize();
    }

    /* 3d. etw (EventRegister/EventEnabled/EventUnregister + WmiOpenBlock/WmiCloseBlock) */
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "advapi32.dll loaded");
    if (adv) {
        typedef ULONG (WINAPI *pEventRegister)(const GUID *, void *, void *, ULONGLONG *);
        typedef BOOLEAN (WINAPI *pEventEnabled)(ULONGLONG, const void *);
        typedef ULONG (WINAPI *pEventUnregister)(ULONGLONG);
        typedef ULONG (WINAPI *pWmiOpenBlock)(GUID *, ULONG, HANDLE *);
        typedef ULONG (WINAPI *pWmiQueryAllDataW)(HANDLE, ULONG *, void *);
        typedef ULONG (WINAPI *pWmiCloseBlock)(HANDLE);
        pEventRegister fnReg = (pEventRegister)GetProcAddress(adv, "EventRegister");
        pEventEnabled fnEn = (pEventEnabled)GetProcAddress(adv, "EventEnabled");
        pEventUnregister fnUnreg = (pEventUnregister)GetProcAddress(adv, "EventUnregister");
        pWmiOpenBlock fnWmiOpen = (pWmiOpenBlock)GetProcAddress(adv, "WmiOpenBlock");
        pWmiQueryAllDataW fnWmiQ = (pWmiQueryAllDataW)GetProcAddress(adv, "WmiQueryAllDataW");
        pWmiCloseBlock fnWmiClose = (pWmiCloseBlock)GetProcAddress(adv, "WmiCloseBlock");
        CHECK(fnReg && fnEn && fnUnreg && fnWmiOpen && fnWmiQ && fnWmiClose, "etw/wmi exports");
        if (fnReg && fnEn && fnUnreg && fnWmiOpen && fnWmiQ && fnWmiClose) {
            GUID prov = { 0x12345678, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
            ULONGLONG reg = 0;
            HANDLE hblk = NULL;
            ULONG sz = 0;
            ULONG r1 = 1, r2 = 1, r3 = 1, r4 = 0, r5 = 1;
            struct { USHORT Id; UCHAR Version, Channel, Level, Opcode; USHORT Task; ULONGLONG Keyword; } desc;
            memset(&desc, 0, sizeof(desc));
            XMM_GUARD_BEGIN();
            r1 = fnReg(&prov, NULL, NULL, &reg);
            BOOLEAN en = fnEn(reg, &desc);
            r2 = fnUnreg(reg);
            r3 = fnWmiOpen(&prov, 0, &hblk);
            r4 = (r3 == 0 && hblk) ? fnWmiQ(hblk, &sz, NULL) : 0;
            r5 = (r3 == 0 && hblk) ? fnWmiClose(hblk) : 0;
            (void)en; (void)r4;
            XMM_GUARD_END("etw");
            CHECK(r1 == 0 && r2 == 0 && r3 == 0 && r5 == 0,
                  "etw/wmi lifecycle r1=%lu r2=%lu r3=%lu r5=%lu", r1, r2, r3, r5);
        }
        FreeLibrary(adv);
    }

    /* 3e. rpc_rt (rpcrt4!RpcStringBindingComposeA / RpcBindingFromStringBindingA / RpcBindingFree) */
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "rpcrt4.dll loaded");
    if (rpc) {
        typedef LONG (WINAPI *pComposeA)(unsigned char *, unsigned char *, unsigned char *,
                                         unsigned char *, unsigned char *, unsigned char **);
        typedef LONG (WINAPI *pStrFreeA)(unsigned char **);
        typedef LONG (WINAPI *pFromStrA)(unsigned char *, void **);
        typedef LONG (WINAPI *pBindFree)(void **);
        pComposeA fnComp = (pComposeA)GetProcAddress(rpc, "RpcStringBindingComposeA");
        pStrFreeA fnSFree = (pStrFreeA)GetProcAddress(rpc, "RpcStringFreeA");
        pFromStrA fnFrom = (pFromStrA)GetProcAddress(rpc, "RpcBindingFromStringBindingA");
        pBindFree fnBFree = (pBindFree)GetProcAddress(rpc, "RpcBindingFree");
        CHECK(fnComp && fnSFree && fnFrom && fnBFree, "rpcrt4 exports");
        if (fnComp && fnSFree && fnFrom && fnBFree) {
            unsigned char *sb = NULL;
            void *bh = NULL;
            LONG s1 = -1, s2 = -1, s3 = -1, s4 = -1;
            XMM_GUARD_BEGIN();
            s1 = fnComp(NULL, (unsigned char *)"ncalrpc", NULL, (unsigned char *)"h85ep", NULL, &sb);
            s2 = (s1 == 0 && sb) ? fnFrom(sb, &bh) : -1;
            s3 = (s2 == 0 && bh) ? fnBFree(&bh) : -1;
            s4 = sb ? fnSFree(&sb) : -1;
            XMM_GUARD_END("rpc_rt");
            CHECK(s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0,
                  "rpc_rt binding lifecycle s1=%ld s2=%ld s3=%ld s4=%ld", s1, s2, s3, s4);
        }
        FreeLibrary(rpc);
    }
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc RO/NA pages");

    if (ro_page && na_page) {
        test_av14_probes(ro_page, na_page);
    }
    test_av15_setwindowtext_null();
    test_prf04_xmm_preservation();

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (na_page) VirtualFree(na_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P3_PERF4_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H85_P3_PERF4_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
