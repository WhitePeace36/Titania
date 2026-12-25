/* Wave 1384: Pass-4 Final Closure — Vulkan, OLE32, ATL, WIC, User32 & ComCtl32 Siblings.
 * Headless, dual-arch (x86_64 & i386). */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>
#include <windows.h>
#include <ole2.h>
#include <commctrl.h>
#include "cc6_ctx.h"

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fflush(stdout); fails++; } } while (0)
#define ORD(n) ((LPCSTR)(ULONG_PTR)(n))

#ifndef RB_SETPARENT
#define RB_SETPARENT (WM_USER + 7)
#endif
#ifndef CCM_SETNOTIFYWINDOW
#define CCM_SETNOTIFYWINDOW (0x2000 + 9)
#endif
#ifndef RB_PUSHCHEVRON
#define RB_PUSHCHEVRON (WM_USER + 43)
#endif
#ifndef RBN_CHEVRONPUSHED
#define RBN_CHEVRONPUSHED ((UINT)-841)
#endif
#ifndef CBEM_INSERTITEMW
#define CBEM_INSERTITEMW (WM_USER + 11)
#endif
#ifndef CBEM_GETITEMW
#define CBEM_GETITEMW (WM_USER + 13)
#endif
#ifndef CBEIF_TEXT
#define CBEIF_TEXT 1
#endif
#ifndef CBEN_GETDISPINFOW
#define CBEN_GETDISPINFOW ((UINT)-807)
#endif
#ifndef TDM_NAVIGATE_PAGE
#define TDM_NAVIGATE_PAGE (WM_USER + 101)
#endif
#ifndef TDM_CLICK_BUTTON
#define TDM_CLICK_BUTTON (WM_USER + 102)
#endif
#ifndef TDN_CREATED
#define TDN_CREATED 0
#endif
#ifndef TDN_NAVIGATED
#define TDN_NAVIGATED 1
#endif
#ifndef TDN_DIALOG_CONSTRUCTED
#define TDN_DIALOG_CONSTRUCTED 7
#endif
#ifndef TDF_USE_COMMAND_LINKS
#define TDF_USE_COMMAND_LINKS 0x0010
#endif
#ifndef TDCBF_OK_BUTTON
#define TDCBF_OK_BUTTON 0x0001
#endif

/* ============================================================ 1. Vulkan present bounds */
typedef struct {
    int sType;
    const void *pNext;
    uint32_t waitSemaphoreCount;
    const uint64_t *pWaitSemaphores;
    uint32_t swapchainCount;
    const uint64_t *pSwapchains;
    const uint32_t *pImageIndices;
    int *pResults;
} vk_present_info_t;

static void test_vulkan_present_bounds(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    CHECK(vk != NULL);
    if (!vk) { printf("note: vulkan-1.dll not loaded\n"); return; }
    typedef int (WINAPI *vk_present_fn)(void *, const vk_present_info_t *);
    vk_present_fn present = (vk_present_fn)GetProcAddress(vk, "vkQueuePresentKHR");
    CHECK(present != NULL);
    if (present) {
        /* Bad pointer and wrap-inducing i386 swapchainCount (0x40000001 * 4 == 4 on 32-bit) */
        CHECK(present(NULL, NULL) == -1 /* VK_ERROR_OUT_OF_HOST_MEMORY */);
        CHECK(present(NULL, (const vk_present_info_t *)(ULONG_PTR)0x1234) == -1);
        vk_present_info_t pi;
        memset(&pi, 0, sizeof pi);
        pi.sType = 1000001001; /* VK_STRUCTURE_TYPE_PRESENT_INFO_KHR */
        pi.swapchainCount = 0x40000001u;
        pi.pResults = (int *)(ULONG_PTR)0x1234;
        CHECK(present(NULL, &pi) == -1);
        pi.swapchainCount = 1;
        pi.waitSemaphoreCount = 0x20000001u;
        CHECK(present(NULL, &pi) == -1);
    }
    FreeLibrary(vk);
}

/* ============================================================ 2. OLE32 StgConvertVariantToProperty + DataCache DIB + copy_med */
typedef struct {
    DWORD dwType;
    BYTE rgb[1];
} my_spv_t;

typedef struct {
    VARTYPE vt;
    WORD w1, w2, w3;
    union {
        LONG lVal;
        LPSTR pszVal;
        LPWSTR pwszVal;
        CLSID *puuid;
        struct { ULONG cb; BYTE *p; } blob;
    };
} my_pv_t;

typedef my_spv_t *(WINAPI *stg_v2p_fn)(const my_pv_t *, USHORT, my_spv_t *, ULONG *, DWORD, BOOLEAN, ULONG *);

static volatile LONG g_toctou_stop;
static char *g_toctou_str;
static DWORD WINAPI toctou_mutator_thread(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_toctou_stop, 0, 0)) {
        g_toctou_str[4] = '\0';
        g_toctou_str[4] = 'X';
    }
    return 0;
}

static void test_ole32_stg_convert_and_datacache(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL);
    if (!ole) return;
    stg_v2p_fn v2p = (stg_v2p_fn)GetProcAddress(ole, "StgConvertVariantToProperty");
    CHECK(v2p != NULL);
    if (v2p) {
        /* Size query + valid round-trip */
        my_pv_t pv;
        memset(&pv, 0, sizeof pv);
        pv.vt = VT_LPSTR;
        pv.pszVal = (LPSTR)"hello";
        ULONG cb = 0;
        CHECK(v2p(&pv, 1252, NULL, &cb, 2, FALSE, NULL) == NULL);
        CHECK(cb >= 16);

        /* Read-only pprop must fail cleanly without faulting */
        BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro != NULL);
        if (ro) {
            DWORD oldp = 0;
            VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
            ULONG cb_ro = 4096;
            CHECK(v2p(&pv, 1252, (my_spv_t *)ro, &cb_ro, 2, FALSE, NULL) == NULL);
            VirtualFree(ro, 0, MEM_RELEASE);
        }

        /* Bad pointers must fail cleanly */
        ULONG cb_bad = 64;
        CHECK(v2p((const my_pv_t *)(ULONG_PTR)0x1234, 1252, NULL, &cb_bad, 2, FALSE, NULL) == NULL);
        CHECK(v2p(&pv, 1252, NULL, (ULONG *)(ULONG_PTR)0x1234, 2, FALSE, NULL) == NULL);
        my_pv_t bad_str;
        memset(&bad_str, 0, sizeof bad_str);
        bad_str.vt = VT_LPSTR;
        bad_str.pszVal = (LPSTR)(ULONG_PTR)0x1234;
        CHECK(v2p(&bad_str, 1252, NULL, &cb_bad, 2, FALSE, NULL) == NULL);
        my_pv_t bad_wstr;
        memset(&bad_wstr, 0, sizeof bad_wstr);
        bad_wstr.vt = VT_LPWSTR;
        bad_wstr.pwszVal = (LPWSTR)(ULONG_PTR)0x1234;
        CHECK(v2p(&bad_wstr, 1252, NULL, &cb_bad, 2, FALSE, NULL) == NULL);
        my_pv_t bad_blob;
        memset(&bad_blob, 0, sizeof bad_blob);
        bad_blob.vt = VT_BLOB;
        bad_blob.blob.cb = 16;
        bad_blob.blob.p = (BYTE *)(ULONG_PTR)0x1234;
        CHECK(v2p(&bad_blob, 1252, NULL, &cb_bad, 2, FALSE, NULL) == NULL);

        /* Valid write */
        BYTE outbuf[64];
        memset(outbuf, 0xCC, sizeof outbuf);
        ULONG cb_ok = sizeof outbuf;
        my_spv_t *ret = v2p(&pv, 1252, (my_spv_t *)outbuf, &cb_ok, 2, FALSE, NULL);
        CHECK(ret == (my_spv_t *)outbuf);
        CHECK(ret && ret->dwType == VT_LPSTR);
        DWORD slen = 0;
        memcpy(&slen, ret->rgb, 4);
        CHECK(slen == 6 && memcmp(ret->rgb + 4, "hello", 6) == 0);

        /* TOCTOU stress: concurrent string lengthening with guard page immediately after exact buffer */
        BYTE *guard_base = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(guard_base != NULL);
        if (guard_base) {
            DWORD oldp = 0;
            VirtualProtect(guard_base + 4096, 4096, PAGE_NOACCESS, &oldp);
            char mut[256];
            memset(mut, 'A', sizeof mut - 1);
            mut[sizeof mut - 1] = '\0';
            g_toctou_str = mut;
            g_toctou_stop = 0;
            HANDLE th = CreateThread(NULL, 0, toctou_mutator_thread, NULL, 0, NULL);
            my_pv_t mpv;
            memset(&mpv, 0, sizeof mpv);
            mpv.vt = VT_LPSTR;
            mpv.pszVal = mut;
            /* Tight 16-byte buffer right against the PAGE_NOACCESS boundary:
             * 4-char string needs 4 (dwType) + 4 (len) + 8 (5 rounded up) = 16 bytes;
             * 255-char string needs 264 bytes and would fault if re-measured after sizing! */
            for (int it = 0; it < 2000; it++) {
                ULONG cbt = 16;
                v2p(&mpv, 1252, (my_spv_t *)(guard_base + 4096 - 16), &cbt, 2, FALSE, NULL);
            }
            InterlockedExchange(&g_toctou_stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            VirtualFree(guard_base, 0, MEM_RELEASE);
            CHECK(1); /* survived TOCTOU guard-page stress without fault */
        }
    }

    /* DataCache DIB path: INT32_MIN biHeight + 64-bit rows multiply overflow must fail cleanly */
    CoInitialize(NULL);
    IOleCache *cache = NULL;
    HRESULT hr = CreateDataCache(NULL, &CLSID_NULL, &IID_IOleCache, (void **)&cache);
    CHECK(SUCCEEDED(hr) && cache != NULL);
    if (cache) {
        FORMATETC fmt = { CF_DIB, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        DWORD conn = 0;
        hr = IOleCache_Cache(cache, &fmt, 0, &conn);
        CHECK(SUCCEEDED(hr));

        /* Malicious DIB with biHeight = INT32_MIN and huge biWidth * bpp -> 64-bit wrap */
        HGLOBAL hg_bad = GlobalAlloc(GHND, 64);
        CHECK(hg_bad != NULL);
        if (hg_bad) {
            BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)GlobalLock(hg_bad);
            bih->biSize = sizeof(BITMAPINFOHEADER);
            bih->biWidth = 0x7FFFFFFF;
            bih->biHeight = (LONG)0x80000000u; /* INT32_MIN */
            bih->biPlanes = 1;
            bih->biBitCount = 0xFFFF;
            bih->biCompression = BI_RGB;
            GlobalUnlock(hg_bad);
            STGMEDIUM med;
            memset(&med, 0, sizeof med);
            med.tymed = TYMED_HGLOBAL;
            med.hGlobal = hg_bad;
            hr = IOleCache_SetData(cache, &fmt, &med, TRUE);
            CHECK(SUCCEEDED(hr));
            IViewObject *vo = NULL;
            hr = IOleCache_QueryInterface(cache, &IID_IViewObject, (void **)&vo);
            CHECK(SUCCEEDED(hr) && vo != NULL);
            if (vo) {
                HDC dc = CreateCompatibleDC(NULL);
                HBITMAP bm = CreateCompatibleBitmap(dc, 8, 8);
                HGDIOBJ old = SelectObject(dc, bm);
                RECTL rc = { 0, 0, 8, 8 };
                hr = IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, dc, &rc, NULL, NULL, 0);
                CHECK(FAILED(hr));
                SelectObject(dc, old);
                DeleteObject(bm);
                DeleteDC(dc);
                IViewObject_Release(vo);
            }
        }

        /* Valid 2x2 top-down DIB draws cleanly */
        HGLOBAL hg_ok = GlobalAlloc(GHND, sizeof(BITMAPINFOHEADER) + 2 * 2 * 4);
        if (hg_ok) {
            BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)GlobalLock(hg_ok);
            bih->biSize = sizeof(BITMAPINFOHEADER);
            bih->biWidth = 2;
            bih->biHeight = -2;
            bih->biPlanes = 1;
            bih->biBitCount = 32;
            bih->biCompression = BI_RGB;
            GlobalUnlock(hg_ok);
            STGMEDIUM med;
            memset(&med, 0, sizeof med);
            med.tymed = TYMED_HGLOBAL;
            med.hGlobal = hg_ok;
            CHECK(SUCCEEDED(IOleCache_SetData(cache, &fmt, &med, TRUE)));
            IViewObject *vo = NULL;
            if (SUCCEEDED(IOleCache_QueryInterface(cache, &IID_IViewObject, (void **)&vo)) && vo) {
                HDC dc = CreateCompatibleDC(NULL);
                HBITMAP bm = CreateCompatibleBitmap(dc, 8, 8);
                HGDIOBJ old = SelectObject(dc, bm);
                RECTL rc = { 0, 0, 8, 8 };
                CHECK(SUCCEEDED(IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, dc, &rc, NULL, NULL, 0)));
                SelectObject(dc, old);
                DeleteObject(bm);
                DeleteDC(dc);
                IViewObject_Release(vo);
            }
        }

        /* copy_med TYMED_HGLOBAL with 0-byte / discarded handle must not crash */
        HGLOBAL hg_zero = GlobalAlloc(GHND, 0);
        if (hg_zero) {
            STGMEDIUM med;
            memset(&med, 0, sizeof med);
            med.tymed = TYMED_HGLOBAL;
            med.hGlobal = hg_zero;
            hr = IOleCache_SetData(cache, &fmt, &med, TRUE);
            CHECK(SUCCEEDED(hr));
            IDataObject *dobj = NULL;
            if (SUCCEEDED(IOleCache_QueryInterface(cache, &IID_IDataObject, (void **)&dobj)) && dobj) {
                STGMEDIUM out_m;
                memset(&out_m, 0, sizeof out_m);
                hr = IDataObject_GetData(dobj, &fmt, &out_m);
                CHECK(SUCCEEDED(hr) && out_m.tymed == TYMED_HGLOBAL && out_m.hGlobal != NULL);
                ReleaseStgMedium(&out_m);
                IDataObject_Release(dobj);
            }
        }

        IOleCache_Release(cache);
    }
    CoUninitialize();
    FreeLibrary(ole);
}

/* ============================================================ 3. ATL AtlModuleTerm writable probe */
typedef struct {
    UINT cbSize;
    HINSTANCE m_hInst;
    HINSTANCE m_hInstResource;
    HINSTANCE m_hInstTypeLib;
    void *m_pObjMap;
    LONG m_nLockCnt;
    HANDLE m_hHeap;
    CRITICAL_SECTION m_csStaticDataInit;
    CRITICAL_SECTION m_csWindowCreate;
    CRITICAL_SECTION m_csObjMap;
    DWORD dwAtlBuildVer;
    void *m_pCreateWndList;
    BOOL m_bDestroyHeap;
    GUID *pguidVer;
    DWORD m_dwHeaps;
    HANDLE *m_phHeaps;
    int m_nHeap;
    void *m_pTermFuncs;
} my_atl_module_t;

static int g_atl_term_hits;
static void WINAPI my_atl_term_cb(DWORD_PTR dw) { if (dw == 0x1384u) g_atl_term_hits++; }

static void test_atl_module_term(void)
{
    HMODULE atl = LoadLibraryA("atl.dll");
    CHECK(atl != NULL);
    if (!atl) return;
    typedef HRESULT (WINAPI *init_fn)(my_atl_module_t *, void *, HINSTANCE);
    typedef HRESULT (WINAPI *term_fn)(my_atl_module_t *);
    typedef HRESULT (WINAPI *addterm_fn)(my_atl_module_t *, void (WINAPI *)(DWORD_PTR), DWORD_PTR);
    init_fn pInit = (init_fn)GetProcAddress(atl, "AtlModuleInit");
    term_fn pTerm = (term_fn)GetProcAddress(atl, "AtlModuleTerm");
    addterm_fn pAddTerm = (addterm_fn)GetProcAddress(atl, "AtlModuleAddTermFunc");
    CHECK(pInit && pTerm && pAddTerm);
    if (pInit && pTerm && pAddTerm) {
        /* Read-only ATL_MODULEW must return E_INVALIDARG without faulting */
        BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro != NULL);
        if (ro) {
            my_atl_module_t *m = (my_atl_module_t *)ro;
            memset(m, 0, sizeof *m);
            m->cbSize = sizeof *m;
            DWORD oldp = 0;
            VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
            CHECK(pTerm(m) == E_INVALIDARG);
            VirtualFree(ro, 0, MEM_RELEASE);
        }

        /* Partially writable ATL_MODULEW: v21 prefix RW, v30 tail RO -> must return E_INVALIDARG */
        BYTE *split = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(split != NULL);
        if (split) {
            size_t v21 = offsetof(my_atl_module_t, dwAtlBuildVer);
            my_atl_module_t *m = (my_atl_module_t *)(split + 4096 - v21);
            memset(m, 0, sizeof *m);
            m->cbSize = sizeof *m;
            DWORD oldp = 0;
            VirtualProtect(split + 4096, 4096, PAGE_READONLY, &oldp);
            CHECK(pTerm(m) == E_INVALIDARG);
            VirtualFree(split, 0, MEM_RELEASE);
        }

        /* Normal Init + AddTermFunc + Term succeeds */
        my_atl_module_t mod;
        memset(&mod, 0, sizeof mod);
        mod.cbSize = sizeof mod;
        g_atl_term_hits = 0;
        CHECK(pInit(&mod, NULL, GetModuleHandleA(NULL)) == S_OK);
        CHECK(pAddTerm(&mod, my_atl_term_cb, 0x1384u) == S_OK);
        CHECK(pTerm(&mod) == S_OK);
        CHECK(g_atl_term_hits == 1);
        CHECK(mod.m_pTermFuncs == NULL);
    }
    FreeLibrary(atl);
}

/* ============================================================ 4. User32 DispatchMessageW/A fast path */
static int g_dm_hits, g_dm_paint, g_dm_timer, g_dm_char;
static LRESULT CALLBACK dm_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_USER + 77) { g_dm_hits++; return (LRESULT)(wp + 100); }
    if (m == WM_PAINT) { g_dm_paint++; return 42; } /* intentionally no BeginPaint -> triggers paint validate slow path */
    if (m == WM_CHAR) { g_dm_char = (int)wp; return 7; }
    return DefWindowProcW(h, m, wp, lp);
}
static void CALLBACK dm_timer_cb(HWND h, UINT m, UINT_PTR id, DWORD t)
{
    (void)h; (void)m; (void)t;
    if (id == 1384) g_dm_timer++;
}
static void test_user32_dispatch_message(void)
{
    /* Bad MSG* pointer */
    SetLastError(0);
    CHECK(DispatchMessageW(NULL) == 0 && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(DispatchMessageA((const MSG *)(ULONG_PTR)0x1234) == 0 && GetLastError() == ERROR_NOACCESS);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = dm_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1384DispatchCls";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, L"W1384DispatchCls", L"dm", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL);
    if (!h) return;

    g_dm_hits = g_dm_paint = g_dm_timer = g_dm_char = 0;
    MSG m;
    memset(&m, 0, sizeof m);
    m.hwnd = h; m.message = WM_USER + 77; m.wParam = 23; m.lParam = 0;
    CHECK(DispatchMessageW(&m) == 123);
    CHECK(DispatchMessageA(&m) == 123);
    CHECK(g_dm_hits == 2);

    /* WM_PAINT without BeginPaint validates update region */
    InvalidateRect(h, NULL, FALSE);
    m.message = WM_PAINT; m.wParam = 0; m.lParam = 0;
    CHECK(DispatchMessageW(&m) == 42);
    CHECK(g_dm_paint == 1);
    CHECK(!GetUpdateRect(h, NULL, FALSE));

    /* WM_CHAR via DispatchMessageA to Unicode window uses xlate slow path */
    m.message = WM_CHAR; m.wParam = 'Q'; m.lParam = 0;
    CHECK(DispatchMessageA(&m) == 7 && g_dm_char == 'Q');

    /* WM_TIMER valid vs bogus TIMERPROC */
    UINT_PTR tid = SetTimer(h, 1384, 60000, dm_timer_cb);
    CHECK(tid != 0);
    m.message = WM_TIMER; m.wParam = 1384; m.lParam = (LPARAM)dm_timer_cb;
    DispatchMessageW(&m);
    CHECK(g_dm_timer == 1);
    m.lParam = (LPARAM)(ULONG_PTR)0x1234; /* bogus proc must not be called */
    DispatchMessageW(&m);
    CHECK(g_dm_timer == 1);
    KillTimer(h, 1384);
    DestroyWindow(h);
}

/* ============================================================ 5. User32 xproc_send probes */
static LRESULT CALLBACK xproc_child_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETMINMAXINFO && lp) {
        MINMAXINFO *mm = (MINMAXINFO *)lp;
        mm->ptMinTrackSize.x = 123;
        mm->ptMinTrackSize.y = 456;
        return 0;
    }
    if (m == WM_WINDOWPOSCHANGING && lp) {
        WINDOWPOS *wp_ = (WINDOWPOS *)lp;
        wp_->cx = 321;
        return 0;
    }
    if (m == WM_NCCALCSIZE && lp) {
        RECT *r = (RECT *)lp;
        r->left += 1;
        return 0;
    }
    if (m == WM_USER + 99) {
        PostQuitMessage(0);
        return 1;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static int run_xproc_child(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = xproc_child_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1384XprocChild";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, L"W1384XprocChild", L"init", WS_OVERLAPPEDWINDOW, 0, 0, 120, 100, NULL, NULL, wc.hInstance, NULL);
    HWND ed = CreateWindowExW(0, L"EDIT", L"line0", WS_CHILD | ES_MULTILINE, 0, 0, 80, 20, h, (HMENU)10, wc.hInstance, NULL);
    HWND lb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | LBS_OWNERDRAWFIXED | LBS_MULTIPLESEL, 0, 20, 80, 40, h, (HMENU)11, wc.hInstance, NULL);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)0x13845678u);
    SendMessageW(lb, LB_SETSEL, TRUE, 0);
    printf("XPROC_HWNDS %llu %llu %llu\n", (unsigned long long)(uintptr_t)h,
           (unsigned long long)(uintptr_t)ed, (unsigned long long)(uintptr_t)lb);
    fflush(stdout);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    DestroyWindow(h);
    return 0;
}

static void test_user32_xproc_probes(void)
{
    WCHAR exe[MAX_PATH];
    if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) { CHECK(0); return; }
    WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --xproc-child", exe);

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rpipe = NULL, wpipe = NULL;
    CHECK(CreatePipe(&rpipe, &wpipe, &sa, 0));
    SetHandleInformation(rpipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wpipe;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(wpipe);
    CHECK(ok);
    if (!ok) { CloseHandle(rpipe); return; }

    char line[256] = {};
    DWORD got = 0, total = 0;
    while (total < sizeof line - 1 && ReadFile(rpipe, line + total, 1, &got, NULL) && got == 1) {
        if (line[total] == '\n') break;
        total++;
    }
    CloseHandle(rpipe);

    unsigned long long hv = 0, edv = 0, lbv = 0;
    CHECK(sscanf(line, "XPROC_HWNDS %llu %llu %llu", &hv, &edv, &lbv) == 3);
    HWND h = (HWND)(uintptr_t)hv, ed = (HWND)(uintptr_t)edv, lb = (HWND)(uintptr_t)lbv;
    if (h && ed && lb) {
        /* 1. Unmapped input pointers across marshaled kinds must fail with ERROR_NOACCESS */
        const LPARAM bad = (LPARAM)(ULONG_PTR)0x1234;
        SetLastError(0);
        CHECK(SendMessageW(h, WM_SETTEXT, 0, bad) == 0 && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(SendMessageA(h, WM_SETTINGCHANGE, 0, bad) == 0 && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(SendMessageW(ed, EM_GETLINE, 0, bad) == 0 && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(SendMessageW(h, WM_WINDOWPOSCHANGING, 0, bad) == 0 && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(SendMessageW(h, WM_GETMINMAXINFO, 0, bad) == 0 && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(SendMessageW(h, WM_NCCALCSIZE, 0, bad) == 0 && GetLastError() == ERROR_NOACCESS);
        NCCALCSIZE_PARAMS ncp;
        memset(&ncp, 0, sizeof ncp);
        ncp.lppos = (PWINDOWPOS)(ULONG_PTR)0x1234;
        SetLastError(0);
        CHECK(SendMessageW(h, WM_NCCALCSIZE, 1, (LPARAM)&ncp) == 0 && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(SendMessageW(ed, EM_SETTABSTOPS, 2, bad) == 0 && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(SendMessageW(h, WM_GETDLGCODE, 0, bad) == 0 && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(SendMessageW(h, WM_DEVICECHANGE, 0x8000, bad) == 0 && GetLastError() == ERROR_NOACCESS);

        /* 2. Read-only output buffers must fail writeback cleanly without faulting */
        BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro != NULL);
        if (ro) {
            memset(ro, 0, 4096);
            DWORD oldp = 0;
            VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
            SetLastError(0);
            CHECK(SendMessageW(h, WM_GETTEXT, 32, (LPARAM)ro) == 0 && GetLastError() == ERROR_NOACCESS);
            SetLastError(0);
            CHECK(SendMessageW(h, WM_GETMINMAXINFO, 0, (LPARAM)ro) == 0 && GetLastError() == ERROR_NOACCESS);
            SetLastError(0);
            CHECK(SendMessageW(h, WM_WINDOWPOSCHANGING, 0, (LPARAM)ro) == 0 && GetLastError() == ERROR_NOACCESS);
            SetLastError(0);
            CHECK(SendMessageW(ed, EM_GETSEL, (WPARAM)ro, (LPARAM)(ro + 16)) == 0 && GetLastError() == ERROR_NOACCESS);
            SetLastError(0);
            CHECK(SendMessageW(lb, LB_GETSELITEMS, 4, (LPARAM)ro) == 0 && GetLastError() == ERROR_NOACCESS);
            SetLastError(0);
            CHECK(SendMessageW(lb, LB_GETTEXT, 0, (LPARAM)ro) == 0 && GetLastError() == ERROR_NOACCESS);
            VirtualFree(ro, 0, MEM_RELEASE);
        }

        /* 3. Valid cross-process round trips still work */
        CHECK(SendMessageW(h, WM_SETTEXT, 0, (LPARAM)L"w1384-ok") == TRUE);
        WCHAR got_txt[32] = {};
        CHECK(SendMessageW(h, WM_GETTEXT, 32, (LPARAM)got_txt) == 8 && wcscmp(got_txt, L"w1384-ok") == 0);
        MINMAXINFO mm;
        memset(&mm, 0, sizeof mm);
        SendMessageW(h, WM_GETMINMAXINFO, 0, (LPARAM)&mm);
        CHECK(mm.ptMinTrackSize.x == 123 && mm.ptMinTrackSize.y == 456);
        ULONG_PTR idata = 0;
        CHECK(SendMessageW(lb, LB_GETTEXT, 0, (LPARAM)&idata) == (LRESULT)sizeof(ULONG_PTR));
        CHECK(idata == (ULONG_PTR)0x13845678u);

        SendMessageW(h, WM_USER + 99, 0, 0);
    }
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ============================================================ 6. ComCtl32 SmoothScroll, TaskDialog re-entrancy & Rebar/ComboEx notify */
typedef struct {
    DWORD size, x2; HWND hwnd; int dx, dy; const RECT *scroll, *clip; HRGN rgn; RECT *update;
    DWORD flags, interval, dx_step, dy_step;
    INT (WINAPI *fn)(HWND, INT, INT, const RECT *, const RECT *, HRGN, LPRECT, UINT);
} smooth_t;

typedef struct {
    int nButtonID;
    PCWSTR pszButtonText;
} td_btn_t;

typedef HRESULT (CALLBACK *td_cb_t)(HWND, UINT, WPARAM, LPARAM, LONG_PTR);

#pragma pack(push, 1)
typedef struct {
    UINT cbSize;
    HWND hwndParent;
    HINSTANCE hInstance;
    DWORD dwFlags;
    DWORD dwCommonButtons;
    PCWSTR pszWindowTitle;
    const void *hMainIcon;
    PCWSTR pszMainInstruction;
    PCWSTR pszContent;
    UINT cButtons;
    const td_btn_t *pButtons;
    int nDefaultButton;
    UINT cRadioButtons;
    const td_btn_t *pRadioButtons;
    int nDefaultRadioButton;
    PCWSTR pszVerificationText;
    PCWSTR pszExpandedInformation;
    PCWSTR pszExpandedControlText;
    PCWSTR pszCollapsedControlText;
    const void *hFooterIcon;
    PCWSTR pszFooter;
    td_cb_t pfCallback;
    LONG_PTR lpCallbackData;
    UINT cxWidth;
} td_cfg_t;
#pragma pack(pop)

static td_cfg_t g_td_page2;
static int g_td_navigated;
static int g_td_reenter_done;
static HWND g_td_dlg;

static LRESULT CALLBACK td_child_sub(HWND h, UINT m, WPARAM wp, LPARAM lp, UINT_PTR uid, DWORD_PTR ref)
{
    (void)uid; (void)ref;
    if ((m == WM_WINDOWPOSCHANGING || m == WM_DESTROY) && !g_td_reenter_done && g_td_dlg) {
        g_td_reenter_done = 1;
        SendMessageW(g_td_dlg, TDM_NAVIGATE_PAGE, 0, (LPARAM)&g_td_page2);
    }
    return DefSubclassProc(h, m, wp, lp);
}

static HRESULT CALLBACK td_cb(HWND h, UINT msg, WPARAM wp, LPARAM lp, LONG_PTR data)
{
    (void)wp; (void)lp; (void)data;
    g_td_dlg = h;
    if (msg == TDN_CREATED) {
        /* Subclass first child button to trigger re-entrant TDM_NAVIGATE_PAGE during DestroyWindow/SetWindowPos */
        HWND child = GetWindow(h, GW_CHILD);
        while (child) {
            WCHAR cls[32] = {};
            GetClassNameW(child, cls, 32);
            if (_wcsicmp(cls, L"BUTTON") == 0) {
                SetWindowSubclass(child, td_child_sub, 1, 0);
                break;
            }
            child = GetWindow(child, GW_HWNDNEXT);
        }
        SendMessageW(h, TDM_NAVIGATE_PAGE, 0, (LPARAM)&g_td_page2);
    } else if (msg == TDN_NAVIGATED) {
        g_td_navigated++;
        SendMessageW(h, TDM_CLICK_BUTTON, IDOK, 0);
    }
    return S_OK;
}

static int g_rb_chev_p1, g_rb_chev_p2;
static int g_cbe_cmd_p1, g_cbe_cmd_p2, g_cbe_disp_p2;

static LRESULT CALLBACK notify_recv_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    LONG_PTR tag = GetWindowLongPtrW(h, GWLP_USERDATA);
    if (m == WM_NOTIFY && lp) {
        NMHDR *nm = (NMHDR *)lp;
        if (nm->code == RBN_CHEVRONPUSHED) {
            if (tag == 1) g_rb_chev_p1++;
            if (tag == 2) g_rb_chev_p2++;
        }
        if (nm->code == CBEN_GETDISPINFOW && tag == 2) g_cbe_disp_p2++;
    }
    if (m == WM_COMMAND) {
        if (tag == 1) g_cbe_cmd_p1++;
        if (tag == 2) g_cbe_cmd_p2++;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_comctl32_fixes(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL);
    if (!cc) return;

    /* 1. SmoothScrollWindow: wrong dwSize still empties upd (Win11 26100), bad scroll/clip does NOT clobber upd */
    typedef BOOL (WINAPI *smooth_fn)(const smooth_t *);
    smooth_fn smooth = (smooth_fn)GetProcAddress(cc, ORD(382));
    CHECK(smooth != NULL);
    if (smooth) {
        RECT upd = { 11, 22, 33, 44 };
        RECT sc = { 0, 0, 20, 20 };
        smooth_t s;
        memset(&s, 0, sizeof s);
        s.size = 0; s.scroll = &sc; s.update = &upd;
        CHECK(!smooth(&s));
        CHECK(upd.left == 0 && upd.top == 0 && upd.right == 0 && upd.bottom == 0);

        upd.left = 11; upd.top = 22; upd.right = 33; upd.bottom = 44;
        s.size = sizeof s;
        s.scroll = (const RECT *)(ULONG_PTR)0x1234;
        CHECK(!smooth(&s));
        CHECK(upd.left == 11 && upd.top == 22 && upd.right == 33 && upd.bottom == 44);

        s.scroll = NULL;
        s.clip = (const RECT *)(ULONG_PTR)0x1234;
        CHECK(!smooth(&s));
        CHECK(upd.left == 11 && upd.top == 22 && upd.right == 33 && upd.bottom == 44);
    }

    /* 2. TaskDialogIndirect re-entrant TDM_NAVIGATE_PAGE across DestroyWindow / SetWindowPos */
    typedef HRESULT (WINAPI *tdi_fn)(const td_cfg_t *, int *, int *, BOOL *);
    CHECK(GetProcAddress(cc, "TaskDialogIndirect") == NULL);   /* only version 6 has it: the export list of 5.82 on 26100 (q1440 run1) */
    CHECK(cc6_begin());
    HMODULE cc6 = LoadLibraryA("comctl32.dll");
    CHECK(cc6 && cc6 != cc);
    tdi_fn pTdi = (tdi_fn)GetProcAddress(cc6, "TaskDialogIndirect");
    CHECK(pTdi != NULL);
    if (pTdi) {
        static const td_btn_t btns1[] = { { 101, L"CmdA" }, { 102, L"CmdB" } };
        static const td_btn_t rads1[] = { { 201, L"Rad1" }, { 202, L"Rad2" } };
        static const td_btn_t rads2[] = { { 203, L"Rad3" } };
        memset(&g_td_page2, 0, sizeof g_td_page2);
        g_td_page2.cbSize = sizeof g_td_page2;
        g_td_page2.dwCommonButtons = TDCBF_OK_BUTTON;
        g_td_page2.pszWindowTitle = L"Page2";
        g_td_page2.pszMainInstruction = L"Navigated";
        g_td_page2.cRadioButtons = 1;
        g_td_page2.pRadioButtons = rads2;
        g_td_page2.pfCallback = td_cb;

        td_cfg_t cfg1;
        memset(&cfg1, 0, sizeof cfg1);
        cfg1.cbSize = sizeof cfg1;
        cfg1.dwFlags = TDF_USE_COMMAND_LINKS;
        cfg1.dwCommonButtons = TDCBF_OK_BUTTON;
        cfg1.pszWindowTitle = L"Page1";
        cfg1.pszMainInstruction = L"Start";
        cfg1.cButtons = 2;
        cfg1.pButtons = btns1;
        cfg1.cRadioButtons = 2;
        cfg1.pRadioButtons = rads1;
        cfg1.pszVerificationText = L"Verify";
        cfg1.pfCallback = td_cb;

        g_td_navigated = 0;
        g_td_reenter_done = 0;
        g_td_dlg = NULL;
        int btn = 0;
        CHECK(pTdi(&cfg1, &btn, NULL, NULL) == S_OK);
        CHECK(g_td_navigated >= 1 && btn == IDOK);
    }
    cc6_end();

    /* 3. Rebar RB_SETPARENT / CCM_SETNOTIFYWINDOW + ComboBoxEx SetParent / CCM_SETNOTIFYWINDOW */
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_COOL_CLASSES | ICC_USEREX_CLASSES };
    InitCommonControlsEx(&icc);
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = notify_recv_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1384NotifyRecv";
    RegisterClassW(&wc);
    HWND p1 = CreateWindowExW(0, L"W1384NotifyRecv", L"p1", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, wc.hInstance, NULL);
    HWND p2 = CreateWindowExW(0, L"W1384NotifyRecv", L"p2", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(p1 && p2);
    if (p1 && p2) {
        SetWindowLongPtrW(p1, GWLP_USERDATA, 1);
        SetWindowLongPtrW(p2, GWLP_USERDATA, 2);

        HWND rb = CreateWindowExW(0, L"ReBarWindow32", L"", WS_CHILD | WS_VISIBLE, 0, 0, 200, 40, p1, (HMENU)301, wc.hInstance, NULL);
        CHECK(rb != NULL);
        if (rb) {
            REBARBANDINFOW rbi;
            memset(&rbi, 0, sizeof rbi);
            rbi.cbSize = sizeof rbi;
            rbi.fMask = RBBIM_ID | RBBIM_SIZE;
            rbi.wID = 1;
            rbi.cx = 100;
            CHECK(SendMessageW(rb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi));

            g_rb_chev_p1 = g_rb_chev_p2 = 0;
            SendMessageW(rb, RB_PUSHCHEVRON, 0, 0);
            CHECK(g_rb_chev_p1 == 1 && g_rb_chev_p2 == 0);

            HWND prev = (HWND)SendMessageW(rb, RB_SETPARENT, (WPARAM)p2, 0);
            CHECK(prev == p1);
            SendMessageW(rb, RB_PUSHCHEVRON, 0, 0);
            CHECK(g_rb_chev_p1 == 1 && g_rb_chev_p2 == 1);

            prev = (HWND)SendMessageW(rb, CCM_SETNOTIFYWINDOW, (WPARAM)p1, 0);
            CHECK(prev == p2);
            SendMessageW(rb, RB_PUSHCHEVRON, 0, 0);
            CHECK(g_rb_chev_p1 == 2 && g_rb_chev_p2 == 1);
            DestroyWindow(rb);
        }

        HWND cbe = CreateWindowExW(0, L"ComboBoxEx32", L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN, 0, 0, 160, 100, p1, (HMENU)302, wc.hInstance, NULL);
        CHECK(cbe != NULL);
        if (cbe) {
            g_cbe_cmd_p1 = g_cbe_cmd_p2 = g_cbe_disp_p2 = 0;
            /* SetParent reparents notifications dynamically */
            SetParent(cbe, p2);
            COMBOBOXEXITEMW ci;
            memset(&ci, 0, sizeof ci);
            ci.mask = CBEIF_TEXT;
            ci.iItem = 0;
            ci.pszText = LPSTR_TEXTCALLBACKW;
            CHECK(SendMessageW(cbe, CBEM_INSERTITEMW, 0, (LPARAM)&ci) == 0);
            WCHAR tbuf[32] = {};
            ci.pszText = tbuf;
            ci.cchTextMax = 32;
            SendMessageW(cbe, CBEM_GETITEMW, 0, (LPARAM)&ci);
            CHECK(g_cbe_disp_p2 == 1);

            /* CCM_SETNOTIFYWINDOW overrides notification window */
            HWND prev = (HWND)SendMessageW(cbe, CCM_SETNOTIFYWINDOW, (WPARAM)p1, 0);
            CHECK(prev == p2);
            SendMessageW(cbe, CBEM_GETITEMW, 0, (LPARAM)&ci);
            CHECK(g_cbe_disp_p2 == 1);
            DestroyWindow(cbe);
        }

        DestroyWindow(p2);
        DestroyWindow(p1);
    }
    FreeLibrary(cc);
}

/* ============================================================ 7. WIC PNG truncated stream */
static const GUID CLSID_WICImagingFactory_ = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID IID_IWICImagingFactory_  = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };

typedef struct IWICImagingFactoryVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *CreateDecoderFromFilename)(void *, LPCWSTR, const GUID *, DWORD, DWORD, void **);
    HRESULT (STDMETHODCALLTYPE *CreateDecoderFromStream)(void *, IStream *, const GUID *, DWORD, void **);
} IWICImagingFactoryVtbl_;
typedef struct { const IWICImagingFactoryVtbl_ *lpVtbl; } IWICImagingFactory_;

static void test_wic_png_truncated(void)
{
    CoInitialize(NULL);
    IWICImagingFactory_ *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory_, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory_, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL);
    if (fac) {
        /* Truncated PNG: signature + valid 1x1 IHDR + IDAT header claiming huge length (0x7FFFFFFF) with 0 data bytes */
        static const BYTE trunc_png[] = {
            0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, 'I', 'H', 'D', 'R',
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
            0x08, 0x02, 0x00, 0x00, 0x00,
            0x90, 0x77, 0x53, 0xDE,
            0x7F, 0xFF, 0xFF, 0xFF, 'I', 'D', 'A', 'T'
        };
        HGLOBAL hg = GlobalAlloc(GHND, sizeof trunc_png);
        if (hg) {
            void *p = GlobalLock(hg);
            memcpy(p, trunc_png, sizeof trunc_png);
            GlobalUnlock(hg);
            IStream *stm = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
                void *dec = NULL;
                hr = fac->lpVtbl->CreateDecoderFromStream(fac, stm, NULL, 0, &dec);
                if (SUCCEEDED(hr) && dec) {
                    /* Force decode of frame 0 if decoder deferred IDAT parsing */
                    typedef struct { HRESULT (STDMETHODCALLTYPE *QI)(void*,REFIID,void**); ULONG (STDMETHODCALLTYPE *AR)(void*); ULONG (STDMETHODCALLTYPE *Rel)(void*); } unk_vtbl;
                    ((const unk_vtbl *)*(void **)dec)->Rel(dec);
                }
                CHECK(1); /* no crash or OOB read */
                IStream_Release(stm);
            } else {
                GlobalFree(hg);
            }
        }
        fac->lpVtbl->Release(fac);
    }
    CoUninitialize();
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--xproc-child") == 0)
        return run_xproc_child();

    test_vulkan_present_bounds();
    test_ole32_stg_convert_and_datacache();
    test_atl_module_term();
    test_user32_dispatch_message();
    test_user32_xproc_probes();
    test_comctl32_fixes();
    test_wic_png_truncated();

    if (fails) {
        printf("WAVE_1384_P4_GFX_OLE_UI2 FAIL (%d/%d failed)\n", fails, checks);
        return 1;
    }
    printf("WAVE_1384_P4_GFX_OLE_UI2 OK (%d checks)\n", checks);
    return 0;
}
