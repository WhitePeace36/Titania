/* Bug Hunt 47 P0: H47-STR-01 & H47-STR-02
 * - tt_safe_strnlen fault-safe chunked tt_peek_copy (no VMA-unmap SIGSEGV TOCTOU)
 * - src/util/guest_probe.h single-pass chunked C-string readers:
 *   zero embedded-NUL corruption under racing writers, lifted 32768 default cap,
 *   exact page-boundary & PAGE_GUARD behavior, counted-string NUL preservation
 * - P0-A/P0-B sites: shell_ext (AppUserModelID), rpcrt4_ext (MIDL_wchar_strcpy),
 *   mapi32 (ScUNCFromLocalPath / ScLocalPathFromUNC), setupapi_inf (NEEDMEDIA),
 *   rtl (RtlFindExportedRoutineByName), ntdll_ldr (LdrResolveDelayLoadsFromDll),
 *   crypt_cert (CertGetPublicKeyLength / CryptImportPublicKeyInfoEx), opengl (wglGetDefaultProcAddress).
 */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <dwrite.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    volatile LONG stop;
    volatile void *ptr;
    int width; /* 1 or 2 */
    uint16_t a, b;
} ToggleCtx;

static DWORD WINAPI toggle_thread(void *arg)
{
    ToggleCtx *tc = (ToggleCtx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&tc->stop, 0, 0)) {
        uint16_t v = (i++ & 1) ? tc->a : tc->b;
        if (tc->width == 1)
            *(volatile uint8_t *)tc->ptr = (uint8_t)v;
        else
            *(volatile uint16_t *)tc->ptr = v;
    }
    return 0;
}

typedef struct {
    volatile LONG stop;
    void *page;
} ProtectCtx;

static DWORD WINAPI protect_thread(void *arg)
{
    ProtectCtx *pc = (ProtectCtx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&pc->stop, 0, 0)) {
        DWORD old = 0;
        VirtualProtect(pc->page, 4096, (i++ & 1) ? PAGE_NOACCESS : PAGE_READWRITE, &old);
    }
    return 0;
}

/* ---- 1. Racing embedded-NUL truncation + long >32768 C-strings + counted NUL preservation ---- */
static void test_dwrite_and_appid_race(void)
{
    HMODULE hDw = LoadLibraryA("dwrite.dll");
    CHECK(hDw != NULL, "LoadLibrary dwrite failed");
    if (hDw) {
        typedef HRESULT (WINAPI *dcf_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
        dcf_t pCreate = (dcf_t)GetProcAddress(hDw, "DWriteCreateFactory");
        CHECK(pCreate != NULL, "missing DWriteCreateFactory");
        IDWriteFactory *fac = NULL;
        if (pCreate && SUCCEEDED(pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac)) && fac) {
            /* Long >32768 font family name (lifted 32768 default cap) */
            const UINT32 big_len = 40000;
            WCHAR *big = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (big_len + 1) * sizeof(WCHAR));
            CHECK(big != NULL, "alloc big");
            if (big) {
                for (UINT32 i = 0; i < big_len; i++) big[i] = L'F';
                big[big_len] = 0;
                IDWriteTextFormat *fmt = NULL;
                HRESULT hr = IDWriteFactory_CreateTextFormat(fac, big, NULL, DWRITE_FONT_WEIGHT_NORMAL,
                    DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 12.0f, L"en-us", &fmt);
                CHECK(SUCCEEDED(hr) && fmt != NULL, "CreateTextFormat 40000 hr=%#lx", hr);
                if (fmt) {
                    UINT32 got_len = IDWriteTextFormat_GetFontFamilyNameLength(fmt);
                    CHECK(got_len == big_len, "GetFontFamilyNameLength=%u want %u", got_len, big_len);
                    IDWriteTextFormat_Release(fmt);
                }
                HeapFree(GetProcessHeap(), 0, big);
            }

            /* Counted/binary string with embedded NUL must still be accepted with explicit length 3 */
            IDWriteTextFormat *fmt = NULL;
            HRESULT hr = IDWriteFactory_CreateTextFormat(fac, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL,
                DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 12.0f, L"en-us", &fmt);
            CHECK(SUCCEEDED(hr) && fmt != NULL, "CreateTextFormat Arial hr=%#lx", hr);
            if (fmt) {
                static const WCHAR with_nul[3] = { L'a', 0, L'b' };
                IDWriteTextLayout *lay = NULL;
                hr = IDWriteFactory_CreateTextLayout(fac, with_nul, 3, fmt, 100.0f, 100.0f, &lay);
                CHECK(SUCCEEDED(hr) && lay != NULL, "CreateTextLayout counted NUL hr=%#lx", hr);
                if (lay) {
                    /* Racing embedded NUL on SetFontFamilyName (tt_peek_guest_wstr) */
                    WCHAR name[41];
                    for (int i = 0; i < 40; i++) name[i] = L'x';
                    name[40] = 0;
                    DWRITE_TEXT_RANGE all = { 0, 3 };
                    ToggleCtx tc = { 0, &name[20], 2, L'x', 0 };
                    HANDLE th = CreateThread(NULL, 0, toggle_thread, &tc, 0, NULL);
                    CHECK(th != NULL, "CreateThread dwrite race");
                    if (th) {
                        for (int iter = 0; iter < 1500; iter++) {
                            WCHAR back[41] = { 0 };
                            UINT32 n0 = 0, n1 = 0;
                            hr = IDWriteTextLayout_SetFontFamilyName(lay, name, all);
                            CHECK(SUCCEEDED(hr), "SetFontFamilyName race hr=%#lx", hr);
                            hr = IDWriteTextLayout_GetFontFamilyNameLength(lay, 0, &n0, NULL);
                            CHECK(SUCCEEDED(hr), "GetFontFamilyNameLength(0) hr=%#lx", hr);
                            hr = IDWriteTextLayout_GetFontFamilyNameLength(lay, 2, &n1, NULL);
                            CHECK(SUCCEEDED(hr), "GetFontFamilyNameLength(2) hr=%#lx", hr);
                            hr = IDWriteTextLayout_GetFontFamilyName(lay, 0, back, 41, NULL);
                            CHECK(SUCCEEDED(hr), "GetFontFamilyName hr=%#lx", hr);
                            CHECK(n0 == n1 && n0 == (UINT32)lstrlenW(back) && (n0 == 20 || n0 == 40),
                                  "dwrite embedded NUL mismatch: n0=%u n1=%u lstrlen=%d", n0, n1, lstrlenW(back));
                            if (g_fail > 5) break;
                        }
                        InterlockedExchange(&tc.stop, 1);
                        WaitForSingleObject(th, INFINITE);
                        CloseHandle(th);
                    }
                    IDWriteTextLayout_Release(lay);
                }
                IDWriteTextFormat_Release(fmt);
            }
            IDWriteFactory_Release(fac);
        }
    }

    /* SetCurrentProcessExplicitAppUserModelID / GetCurrentProcessExplicitAppUserModelID (shell_ext.cpp:7353) */
    HMODULE hShell = LoadLibraryA("shell32.dll");
    HMODULE hOle = LoadLibraryA("ole32.dll");
    CHECK(hShell != NULL && hOle != NULL, "LoadLibrary shell32/ole32");
    if (hShell && hOle) {
        typedef HRESULT (WINAPI *set_appid_t)(PCWSTR);
        typedef HRESULT (WINAPI *get_appid_t)(PWSTR *);
        typedef void (WINAPI *cofree_t)(void *);
        set_appid_t pSet = (set_appid_t)GetProcAddress(hShell, "SetCurrentProcessExplicitAppUserModelID");
        get_appid_t pGet = (get_appid_t)GetProcAddress(hShell, "GetCurrentProcessExplicitAppUserModelID");
        cofree_t pFree = (cofree_t)GetProcAddress(hOle, "CoTaskMemFree");
        CHECK(pSet && pGet && pFree, "missing AppUserModelID exports");
        if (pSet && pGet && pFree) {
            /* 127 chars allowed, 128 chars rejected */
            WCHAR s127[128], s128[129];
            for (int i = 0; i < 127; i++) s127[i] = L'A';
            s127[127] = 0;
            for (int i = 0; i < 128; i++) s128[i] = L'B';
            s128[128] = 0;
            CHECK(pSet(s127) == S_OK, "127-char AppID should succeed");
            CHECK(pSet(s128) == E_INVALIDARG, "128-char AppID should fail E_INVALIDARG");
            CHECK(pSet((const WCHAR *)(uintptr_t)0x1000) == E_INVALIDARG, "bad ptr AppID should fail");

            /* Racing NUL on AppID: returned string length must always match lstrlenW */
            WCHAR appid[65];
            for (int i = 0; i < 64; i++) appid[i] = L'Z';
            appid[64] = 0;
            ToggleCtx tc = { 0, &appid[20], 2, L'Z', 0 };
            HANDLE th = CreateThread(NULL, 0, toggle_thread, &tc, 0, NULL);
            CHECK(th != NULL, "CreateThread appid race");
            if (th) {
                for (int iter = 0; iter < 1000; iter++) {
                    HRESULT hr = pSet(appid);
                    CHECK(hr == S_OK, "SetAppID race hr=%#lx", hr);
                    WCHAR *got = NULL;
                    hr = pGet(&got);
                    CHECK(hr == S_OK && got != NULL, "GetAppID race hr=%#lx", hr);
                    if (got) {
                        int gl = lstrlenW(got);
                        CHECK(gl == 20 || gl == 64, "AppID race len=%d", gl);
                        pFree(got);
                    }
                    if (g_fail > 10) break;
                }
                InterlockedExchange(&tc.stop, 1);
                WaitForSingleObject(th, INFINITE);
                CloseHandle(th);
            }
        }
    }
}

/* ---- 2. P0-A: MIDL_wchar_strcpy, ScUNCFromLocalPath / ScLocalPathFromUNC, SetupDefaultQueueCallback ---- */
static void test_p0a_copies(void)
{
    /* MIDL_wchar_strcpy (rpcrt4_ext.cpp:1847) */
    HMODULE hRpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hRpc != NULL, "LoadLibrary rpcrt4");
    if (hRpc) {
        typedef void (WINAPI *midl_strcpy_t)(WCHAR *, const WCHAR *);
        midl_strcpy_t pStrcpy = (midl_strcpy_t)GetProcAddress(hRpc, "MIDL_wchar_strcpy");
        CHECK(pStrcpy != NULL, "missing MIDL_wchar_strcpy");
        if (pStrcpy) {
            /* >32768 WCHARs copy */
            const size_t n = 40000;
            WCHAR *src = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (n + 1) * sizeof(WCHAR));
            WCHAR *dst = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (n + 2) * sizeof(WCHAR));
            CHECK(src && dst, "alloc MIDL buffers");
            if (src && dst) {
                for (size_t i = 0; i < n; i++) src[i] = (WCHAR)(L'A' + (i % 26));
                src[n] = 0;
                memset(dst, 0xCC, (n + 2) * sizeof(WCHAR));
                pStrcpy(dst, src);
                CHECK(dst[0] == L'A' && dst[n - 1] == src[n - 1] && dst[n] == 0 && dst[n + 1] == 0xCCCC,
                      "MIDL_wchar_strcpy 40000 failed");
                HeapFree(GetProcessHeap(), 0, src);
                HeapFree(GetProcessHeap(), 0, dst);
            }

            /* Racing NUL on MIDL_wchar_strcpy: dst MUST always be NUL-terminated at 16 or 40 */
            WCHAR rsrc[41], rdst[44];
            for (int i = 0; i < 40; i++) rsrc[i] = L'M';
            rsrc[40] = 0;
            ToggleCtx tc = { 0, &rsrc[16], 2, L'M', 0 };
            HANDLE th = CreateThread(NULL, 0, toggle_thread, &tc, 0, NULL);
            CHECK(th != NULL, "CreateThread MIDL race");
            if (th) {
                for (int iter = 0; iter < 1500; iter++) {
                    memset(rdst, 0xCC, sizeof(rdst));
                    pStrcpy(rdst, rsrc);
                    int dl = 0;
                    while (dl < 44 && rdst[dl] != 0) dl++;
                    CHECK(dl == 16 || dl == 40, "MIDL_wchar_strcpy race unterminated or bad len=%d", dl);
                    if (g_fail > 15) break;
                }
                InterlockedExchange(&tc.stop, 1);
                WaitForSingleObject(th, INFINITE);
                CloseHandle(th);
            }
        }
    }

    /* ScUNCFromLocalPath / ScLocalPathFromUNC (mapi32.cpp:6170,6180) */
    HMODULE hMapi = LoadLibraryA("mapi32.dll");
    CHECK(hMapi != NULL, "LoadLibrary mapi32");
    if (hMapi) {
        typedef LONG (WINAPI *sc_path_t)(LPSTR, LPSTR, UINT);
        sc_path_t pToUnc = (sc_path_t)GetProcAddress(hMapi, "ScUNCFromLocalPath@12");
        sc_path_t pToLoc = (sc_path_t)GetProcAddress(hMapi, "ScLocalPathFromUNC@12");
        CHECK(pToUnc && pToLoc, "missing mapi32 Sc*Path exports");
        if (pToUnc && pToLoc) {
            const UINT n = 40000;
            char *src = (char *)HeapAlloc(GetProcessHeap(), 0, n + 1);
            char *dst = (char *)HeapAlloc(GetProcessHeap(), 0, n + 2);
            CHECK(src && dst, "alloc mapi buffers");
            if (src && dst) {
                memset(src, 'p', n);
                src[n] = 0;
                memset(dst, 0xAA, n + 2);
                CHECK(pToUnc(src, dst, n + 1) == S_OK && dst[n] == 0 && dst[n - 1] == 'p', "ScUNCFromLocalPath 40000");
                CHECK(pToUnc(src, dst, n) == (LONG)0x80040305u /* MAPI_E_TOO_BIG */, "ScUNCFromLocalPath too big");
                memset(dst, 0xAA, n + 2);
                CHECK(pToLoc(src, dst, n + 1) == S_OK && dst[n] == 0 && dst[n - 1] == 'p', "ScLocalPathFromUNC 40000");
                HeapFree(GetProcessHeap(), 0, src);
                HeapFree(GetProcessHeap(), 0, dst);
            }

            /* Racing NUL on ScUNCFromLocalPath & ScLocalPathFromUNC */
            char rsrc[41], rdst[44];
            memset(rsrc, 'u', 40);
            rsrc[40] = 0;
            ToggleCtx tc = { 0, &rsrc[15], 1, 'u', 0 };
            HANDLE th = CreateThread(NULL, 0, toggle_thread, &tc, 0, NULL);
            CHECK(th != NULL, "CreateThread mapi race");
            if (th) {
                for (int iter = 0; iter < 1500; iter++) {
                    memset(rdst, 0x55, sizeof(rdst));
                    LONG sc = (iter & 1) ? pToUnc(rsrc, rdst, 41) : pToLoc(rsrc, rdst, 41);
                    CHECK(sc == S_OK, "mapi race sc=%#lx", sc);
                    int dl = 0;
                    while (dl < 44 && rdst[dl] != 0) dl++;
                    CHECK(dl == 15 || dl == 40, "mapi race bad/unterminated len=%d", dl);
                    if (g_fail > 20) break;
                }
                InterlockedExchange(&tc.stop, 1);
                WaitForSingleObject(th, INFINITE);
                CloseHandle(th);
            }
        }
    }

    /* SetupDefaultQueueCallbackW/A SPFILENOTIFY_NEEDMEDIA (setupapi_inf.cpp:2770,2781) */
    HMODULE hSetup = LoadLibraryA("setupapi.dll");
    CHECK(hSetup != NULL, "LoadLibrary setupapi");
    if (hSetup) {
        typedef UINT (WINAPI *defcb_t)(void *, UINT, UINT_PTR, UINT_PTR);
        defcb_t pCbW = (defcb_t)GetProcAddress(hSetup, "SetupDefaultQueueCallbackW");
        defcb_t pCbA = (defcb_t)GetProcAddress(hSetup, "SetupDefaultQueueCallbackA");
        CHECK(pCbW && pCbA, "missing SetupDefaultQueueCallbackW/A");
        if (pCbW && pCbA) {
            typedef struct {
                const WCHAR *Reserved, *Tagfile, *Description, *SourcePath, *SourceFile;
                DWORD Flags;
            } SMW;
            typedef struct {
                const char *Reserved, *Tagfile, *Description, *SourcePath, *SourceFile;
                DWORD Flags;
            } SMA;
            WCHAR outW[MAX_PATH];
            char outA[MAX_PATH];
            memset(outW, 0xCC, sizeof(outW));
            memset(outA, 0xCC, sizeof(outA));
            SMW mw = { NULL, NULL, NULL, L"C:\\Media\\Dir", NULL, 0 };
            SMA ma = { NULL, NULL, NULL, "C:\\Media\\Dir", NULL, 0 };
            CHECK(pCbW(NULL, 14 /* SPFILENOTIFY_NEEDMEDIA */, (UINT_PTR)&mw, (UINT_PTR)outW) == 1 /* FILEOP_DOIT */, "NEEDMEDIA W");
            CHECK(lstrcmpW(outW, L"C:\\Media\\Dir") == 0, "NEEDMEDIA W out mismatch");
            CHECK(pCbA(NULL, 14 /* SPFILENOTIFY_NEEDMEDIA */, (UINT_PTR)&ma, (UINT_PTR)outA) == 1 /* FILEOP_DOIT */, "NEEDMEDIA A");
            CHECK(strcmp(outA, "C:\\Media\\Dir") == 0, "NEEDMEDIA A out mismatch");
            /* Fault-safe bad SourcePath & read-only p2 */
            mw.SourcePath = (const WCHAR *)(uintptr_t)0x1000;
            CHECK(pCbW(NULL, 14, (UINT_PTR)&mw, (UINT_PTR)outW) == 1, "NEEDMEDIA W bad src");
            ma.SourcePath = (const char *)(uintptr_t)0x1000;
            CHECK(pCbA(NULL, 14, (UINT_PTR)&ma, (UINT_PTR)outA) == 1, "NEEDMEDIA A bad src");
        }
    }
}

/* ---- 3. Faulted tail pages, PAGE_GUARD non-consumption, odd-aligned straddle, racing VirtualProtect ---- */
static void test_page_boundaries_and_protect_race(void)
{
    uint8_t *pages = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (!pages) return;

    HMODULE hRpc = LoadLibraryA("rpcrt4.dll");
    HMODULE hMapi = LoadLibraryA("mapi32.dll");
    typedef void (WINAPI *midl_strcpy_t)(WCHAR *, const WCHAR *);
    typedef LONG (WINAPI *sc_path_t)(LPSTR, LPSTR, UINT);
    midl_strcpy_t pStrcpy = hRpc ? (midl_strcpy_t)GetProcAddress(hRpc, "MIDL_wchar_strcpy") : NULL;
    sc_path_t pToUnc = hMapi ? (sc_path_t)GetProcAddress(hMapi, "ScUNCFromLocalPath@12") : NULL;
    CHECK(pStrcpy && pToUnc, "exports for boundary test");
    if (!pStrcpy || !pToUnc) { VirtualFree(pages, 0, MEM_RELEASE); return; }

    /* 3a: Exact end-of-page NUL with PAGE_GUARD on page 2 -> MUST succeed AND NOT consume PAGE_GUARD */
    DWORD old = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &old), "set PAGE_GUARD");
    memcpy(pages + 4091, "abcd", 5); /* NUL at byte 4095 */
    char abuf[16] = { 0 };
    CHECK(pToUnc((char *)(pages + 4091), abuf, sizeof(abuf)) == S_OK && strcmp(abuf, "abcd") == 0,
          "end-of-page ANSI NUL failed");
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    CHECK(VirtualQuery(pages + 4096, &mbi, sizeof(mbi)) != 0 && (mbi.Protect & PAGE_GUARD),
          "PAGE_GUARD was spuriously consumed by end-of-page ANSI NUL (protect=%#lx)", mbi.Protect);

    WCHAR wsrc[3] = { L'A', L'B', 0 };
    memcpy(pages + 4090, wsrc, 6); /* NUL at bytes 4094..4095 */
    WCHAR wbuf[16] = { 0 };
    pStrcpy(wbuf, (const WCHAR *)(pages + 4090));
    CHECK(lstrcmpW(wbuf, L"AB") == 0, "end-of-page WCHAR NUL failed");
    CHECK(VirtualQuery(pages + 4096, &mbi, sizeof(mbi)) != 0 && (mbi.Protect & PAGE_GUARD),
          "PAGE_GUARD was spuriously consumed by end-of-page WCHAR NUL (protect=%#lx)", mbi.Protect);

    /* Odd-aligned WCHAR ending at 4093..4094 (1 byte left before page 2) -> MUST NOT touch page 2 */
    WCHAR wodd[2] = { L'Q', 0 };
    memcpy(pages + 4091, wodd, 4); /* 'Q' at 4091..4092, NUL at 4093..4094 */
    memset(wbuf, 0xCC, sizeof(wbuf));
    pStrcpy(wbuf, (const WCHAR *)(pages + 4091));
    CHECK(lstrcmpW(wbuf, L"Q") == 0, "odd-aligned pre-boundary WCHAR NUL failed");
    CHECK(VirtualQuery(pages + 4096, &mbi, sizeof(mbi)) != 0 && (mbi.Protect & PAGE_GUARD),
          "PAGE_GUARD was spuriously consumed by odd-aligned pre-boundary WCHAR");

    /* 3b: Unterminated string crossing into PAGE_GUARD -> fails cleanly & consumes PAGE_GUARD */
    memset(pages + 4088, 'X', 8);
    CHECK(pToUnc((char *)(pages + 4088), abuf, sizeof(abuf)) != S_OK, "overrun into PAGE_GUARD must fail");
    CHECK(VirtualQuery(pages + 4096, &mbi, sizeof(mbi)) != 0 && !(mbi.Protect & PAGE_GUARD),
          "PAGE_GUARD should be consumed on overrun");

    /* 3c: Odd-aligned WCHAR straddling page 1 -> page 2 (both readable vs page 2 NOACCESS) */
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READWRITE, &old), "restore RW");
    WCHAR wstraddle[3] = { L'X', L'Y', 0 };
    memcpy(pages + 4091, wstraddle, 6); /* 'X' 4091..4092, 'Y' 4093..4094, NUL 4095..4096 */
    memset(wbuf, 0xCC, sizeof(wbuf));
    pStrcpy(wbuf, (const WCHAR *)(pages + 4091));
    CHECK(lstrcmpW(wbuf, L"XY") == 0, "odd-aligned page-straddling WCHAR NUL failed");

    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old), "set NOACCESS");
    memset(wbuf, 0xCC, sizeof(wbuf));
    pStrcpy(wbuf, (const WCHAR *)(pages + 4091)); /* straddling NUL faults on byte 4096 */
    CHECK(wbuf[0] == 0xCCCC, "straddling NOACCESS should fail without writing dst");

    /* 3d: Racing VirtualProtect(PAGE_NOACCESS / PAGE_READWRITE) on page 2 while reading spanning ANSI then WCHAR strings */
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READWRITE, &old), "RW for ANSI race");
    memset(pages + 4080, 'r', 32);
    pages[4080 + 32] = 0; /* spans 4080..4112 across page 1 -> page 2 */
    ProtectCtx pc = { 0, pages + 4096 };
    HANDLE th = CreateThread(NULL, 0, protect_thread, &pc, 0, NULL);
    CHECK(th != NULL, "CreateThread ANSI protect race");
    if (th) {
        for (int iter = 0; iter < 1000; iter++) {
            char aout[64] = { 0 };
            (void)pToUnc((char *)(pages + 4080), aout, sizeof(aout));
        }
        InterlockedExchange(&pc.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
    }
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READWRITE, &old), "RW for WCHAR race");
    WCHAR *rw_src = (WCHAR *)(pages + 4064);
    for (int i = 0; i < 24; i++) rw_src[i] = L'R';
    rw_src[24] = 0; /* spans 4064..4113 across page 1 -> page 2 */
    pc.stop = 0;
    th = CreateThread(NULL, 0, protect_thread, &pc, 0, NULL);
    CHECK(th != NULL, "CreateThread WCHAR protect race");
    if (th) {
        for (int iter = 0; iter < 1000; iter++) {
            WCHAR wout[64] = { 0 };
            pStrcpy(wout, rw_src);
        }
        InterlockedExchange(&pc.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
    }

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ---- 4. P0-B probe-then-raw sites: rtl, ntdll_ldr, crypt_cert, opengl ---- */
static void test_p0b_sites(void)
{
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    CHECK(hNtdll != NULL, "GetModuleHandle ntdll");
    if (hNtdll) {
        typedef void *(WINAPI *find_exp_t)(HMODULE, const char *);
        typedef LONG (WINAPI *resolve_delay_t)(HMODULE, const char *, ULONG);
        find_exp_t pFindExp = (find_exp_t)GetProcAddress(hNtdll, "RtlFindExportedRoutineByName");
        resolve_delay_t pResDelay = (resolve_delay_t)GetProcAddress(hNtdll, "LdrResolveDelayLoadsFromDll");
        CHECK(pFindExp != NULL, "missing RtlFindExportedRoutineByName");
        if (pFindExp) {
            CHECK(pFindExp(hNtdll, "NtClose") != NULL, "RtlFindExportedRoutineByName(NtClose)");
            CHECK(pFindExp(hNtdll, (const char *)(uintptr_t)0x1000) == NULL, "RtlFindExportedRoutineByName bad ptr");
            /* Racing NUL on name passed to RtlFindExportedRoutineByName */
            char nm[16];
            strcpy(nm, "NtClose");
            ToggleCtx tc = { 0, &nm[2], 1, 'C', 0 };
            HANDLE th = CreateThread(NULL, 0, toggle_thread, &tc, 0, NULL);
            if (th) {
                for (int i = 0; i < 800; i++) {
                    void *fn = pFindExp(hNtdll, nm);
                    (void)fn;
                }
                InterlockedExchange(&tc.stop, 1);
                WaitForSingleObject(th, INFINITE);
                CloseHandle(th);
            }
        }
        if (pResDelay) {
            LONG st = pResDelay(GetModuleHandleA(NULL), (const char *)(uintptr_t)0x1000, 0);
            CHECK(st == (LONG)0xC0000005u /* STATUS_ACCESS_VIOLATION */, "LdrResolveDelayLoadsFromDll bad ptr st=%#lx", st);
        }
    }

    /* crypt_cert.cpp: CertGetPublicKeyLength & CryptImportPublicKeyInfoEx with bad/racing pszObjId */
    HMODULE hCrypt = LoadLibraryA("crypt32.dll");
    CHECK(hCrypt != NULL, "LoadLibrary crypt32");
    if (hCrypt) {
        typedef DWORD (WINAPI *get_pklen_t)(DWORD, PCERT_PUBLIC_KEY_INFO);
        typedef BOOL (WINAPI *imp_pk_t)(ULONG_PTR, DWORD, PCERT_PUBLIC_KEY_INFO, DWORD, DWORD, void *, ULONG_PTR *);
        get_pklen_t pPkLen = (get_pklen_t)GetProcAddress(hCrypt, "CertGetPublicKeyLength");
        imp_pk_t pImpPk = (imp_pk_t)GetProcAddress(hCrypt, "CryptImportPublicKeyInfoEx");
        CHECK(pPkLen && pImpPk, "missing crypt32 exports");
        if (pPkLen && pImpPk) {
            CERT_PUBLIC_KEY_INFO spki;
            memset(&spki, 0, sizeof(spki));
            spki.Algorithm.pszObjId = (LPSTR)(uintptr_t)0x1000;
            CHECK(pPkLen(X509_ASN_ENCODING, &spki) == 0, "CertGetPublicKeyLength bad OID should return 0");
            ULONG_PTR key = 0;
            CHECK(!pImpPk(0, X509_ASN_ENCODING, &spki, 0, 0, NULL, &key), "CryptImportPublicKeyInfoEx bad OID should fail");

            char oid[32];
            strcpy(oid, "1.2.840.113549.1.1.1");
            spki.Algorithm.pszObjId = oid;
            BYTE dummy[4] = { 0x30, 0x00, 0x00, 0x00 };
            spki.PublicKey.pbData = dummy;
            spki.PublicKey.cbData = 2;
            ToggleCtx tc = { 0, &oid[5], 1, '4', 0 };
            HANDLE th = CreateThread(NULL, 0, toggle_thread, &tc, 0, NULL);
            if (th) {
                for (int i = 0; i < 600; i++) {
                    (void)pPkLen(X509_ASN_ENCODING, &spki);
                    (void)pImpPk(0, X509_ASN_ENCODING, &spki, 0, 0, NULL, &key);
                }
                InterlockedExchange(&tc.stop, 1);
                WaitForSingleObject(th, INFINITE);
                CloseHandle(th);
            }
        }
    }

    /* opengl.cpp: wglGetDefaultProcAddress with bad pointer & >256-char name */
    HMODULE hGl = LoadLibraryA("opengl32.dll");
    if (hGl) {
        typedef void *(WINAPI *wgl_def_t)(const char *);
        wgl_def_t pDef = (wgl_def_t)GetProcAddress(hGl, "wglGetDefaultProcAddress");
        if (pDef) {
            CHECK(pDef((const char *)(uintptr_t)0x1000) == NULL, "wglGetDefaultProcAddress bad ptr");
            char longname[320];
            memset(longname, 'g', 319);
            longname[319] = 0;
            CHECK(pDef(longname) == NULL, "wglGetDefaultProcAddress >256 name");
        }
    }
}

int main(void)
{
    test_dwrite_and_appid_race();
    test_p0a_copies();
    test_page_boundaries_and_protect_race();
    test_p0b_sites();
    if (g_fail) {
        fprintf(stderr, "TEST_H47_P0_PEEK_STR_P0_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H47_P0_PEEK_STR_P0_1440 OK\n");
    return 0;
}
