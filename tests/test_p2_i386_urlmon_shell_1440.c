/* Phase 2 Wave 2N regression test:
 * - prntvpt: Win11 26100 WoW64 (i386) rejects cross-thread PTCloseProvider/UnbindPTProviderThunk with
 *   E_HANDLE without closing the handle (so the owning thread still closes with S_OK, and double-close
 *   returns E_HANDLE), while x86_64 allows cross-thread close with S_OK (matching Win11 26100 x86_64).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winspool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static int g_checks, g_fails;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        printf("FAIL line %d: " #c " — ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        g_fails++; \
    } \
} while (0)

typedef HRESULT (WINAPI *pfn_PTOpenProvider)(PCWSTR, DWORD, HANDLE *);
typedef HRESULT (WINAPI *pfn_PTOpenProviderEx)(PCWSTR, DWORD, DWORD, HANDLE *, DWORD *);
typedef HRESULT (WINAPI *pfn_PTCloseProvider)(HANDLE);

struct close_ctx {
    pfn_PTCloseProvider fn;
    HANDLE hprov;
    HRESULT hr;
};

static DWORD WINAPI close_worker(void *arg)
{
    struct close_ctx *ctx = (struct close_ctx *)arg;
    ctx->hr = ctx->fn(ctx->hprov);
    return 0;
}

struct open_ctx {
    pfn_PTOpenProvider fn;
    PCWSTR printer;
    HANDLE hprov;
    HRESULT hr;
};

static DWORD WINAPI open_and_exit_worker(void *arg)
{
    struct open_ctx *ctx = (struct open_ctx *)arg;
    ctx->hr = ctx->fn(ctx->printer, 1, &ctx->hprov);
    return 0;
}

static void check_cross_thread_close(const char *label, pfn_PTCloseProvider close_fn, HANDLE hprov)
{
    struct close_ctx ctx = { close_fn, hprov, (HRESULT)0xdeadbeef };
    HANDLE th = CreateThread(NULL, 0, close_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "%s: CreateThread failed (%lu)", label, GetLastError());
    if (!th) return;
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "%s: worker wait failed", label);
    CloseHandle(th);
#ifdef _WIN64
    CHECK(ctx.hr == S_OK, "%s: x64 cross-thread close got %#lx, want S_OK", label, (unsigned long)ctx.hr);
    /* Already closed by worker; second close must fail with E_HANDLE */
    HRESULT hr2 = close_fn(hprov);
    CHECK(hr2 == E_HANDLE, "%s: x64 double-close got %#lx, want E_HANDLE", label, (unsigned long)hr2);
#else
    CHECK(ctx.hr == E_HANDLE, "%s: i386 cross-thread close got %#lx, want E_HANDLE", label, (unsigned long)ctx.hr);
    /* Handle must still be live on the owning thread */
    HRESULT hr2 = close_fn(hprov);
    CHECK(hr2 == S_OK, "%s: i386 owner close after rejected cross-thread close got %#lx, want S_OK", label, (unsigned long)hr2);
    /* Double-close on owning thread must return E_HANDLE */
    HRESULT hr3 = close_fn(hprov);
    CHECK(hr3 == E_HANDLE, "%s: i386 double-close got %#lx, want E_HANDLE", label, (unsigned long)hr3);
#endif
}

static void test_prntvpt_thread_affinity(void)
{
    HMODULE spool = LoadLibraryA("winspool.drv");
    HMODULE pt = LoadLibraryA("prntvpt.dll");
    CHECK(spool != NULL && pt != NULL, "LoadLibrary winspool/prntvpt failed");
    if (!spool || !pt) return;

    typedef BOOL (WINAPI *pfn_GetDefaultPrinterW)(LPWSTR, LPDWORD);
    pfn_GetDefaultPrinterW pGetDef = (pfn_GetDefaultPrinterW)(void *)GetProcAddress(spool, "GetDefaultPrinterW");
    pfn_PTOpenProvider pOpen = (pfn_PTOpenProvider)(void *)GetProcAddress(pt, "PTOpenProvider");
    pfn_PTOpenProviderEx pOpenEx = (pfn_PTOpenProviderEx)(void *)GetProcAddress(pt, "PTOpenProviderEx");
    pfn_PTCloseProvider pClose = (pfn_PTCloseProvider)(void *)GetProcAddress(pt, "PTCloseProvider");
    pfn_PTCloseProvider pUnbind = (pfn_PTCloseProvider)(void *)GetProcAddress(pt, "UnbindPTProviderThunk");
    CHECK(pGetDef && pOpen && pOpenEx && pClose && pUnbind, "missing prntvpt/winspool exports");
    if (!pGetDef || !pOpen || !pOpenEx || !pClose || !pUnbind) return;

    WCHAR def_name[256] = { 0 };
    DWORD sz = 256;
    CHECK(pGetDef(def_name, &sz) && def_name[0] != 0, "GetDefaultPrinterW failed (%lu)", GetLastError());
    if (!def_name[0]) return;

    /* Invalid handle always E_HANDLE */
    CHECK(pClose(NULL) == E_HANDLE, "PTCloseProvider(NULL) should be E_HANDLE");

    /* PTOpenProvider + cross-thread PTCloseProvider */
    HANDLE h1 = NULL;
    HRESULT hr = pOpen(def_name, 1, &h1);
    CHECK(hr == S_OK && h1 != NULL, "PTOpenProvider failed %#lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && h1)
        check_cross_thread_close("PTOpenProvider/PTCloseProvider", pClose, h1);

    /* PTOpenProviderEx + cross-thread PTCloseProvider */
    HANDLE h2 = NULL;
    DWORD used = 0;
    hr = pOpenEx(def_name, 1, 1, &h2, &used);
    CHECK(hr == S_OK && h2 != NULL && used == 1, "PTOpenProviderEx failed %#lx used=%lu", (unsigned long)hr, used);
    if (SUCCEEDED(hr) && h2)
        check_cross_thread_close("PTOpenProviderEx/PTCloseProvider", pClose, h2);

    /* PTOpenProvider + cross-thread UnbindPTProviderThunk */
    HANDLE h3 = NULL;
    hr = pOpen(def_name, 1, &h3);
    CHECK(hr == S_OK && h3 != NULL, "PTOpenProvider(3) failed %#lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && h3)
        check_cross_thread_close("PTOpenProvider/UnbindPTProviderThunk", pUnbind, h3);

    /* Review finding 1 (pthread_t ABA): thread A opens provider and exits; newly created thread B
     * (which may reuse thread A's pthread_t slot in glibc) must still fail with E_HANDLE on i386. */
    {
        struct open_ctx octx = { pOpen, def_name, NULL, (HRESULT)0xdeadbeef };
        HANDLE tha = CreateThread(NULL, 0, open_and_exit_worker, &octx, 0, NULL);
        CHECK(tha != NULL, "ABA CreateThread A failed (%lu)", GetLastError());
        if (tha) {
            CHECK(WaitForSingleObject(tha, 10000) == WAIT_OBJECT_0, "ABA wait A failed");
            CloseHandle(tha);
            CHECK(octx.hr == S_OK && octx.hprov != NULL, "ABA thread A PTOpenProvider failed %#lx", (unsigned long)octx.hr);
            if (SUCCEEDED(octx.hr) && octx.hprov) {
                struct close_ctx cctx = { pClose, octx.hprov, (HRESULT)0xdeadbeef };
                HANDLE thb = CreateThread(NULL, 0, close_worker, &cctx, 0, NULL);
                CHECK(thb != NULL, "ABA CreateThread B failed (%lu)", GetLastError());
                if (thb) {
                    CHECK(WaitForSingleObject(thb, 10000) == WAIT_OBJECT_0, "ABA wait B failed");
                    CloseHandle(thb);
#ifdef _WIN64
                    CHECK(cctx.hr == S_OK, "ABA x64 thread B close got %#lx, want S_OK", (unsigned long)cctx.hr);
#else
                    CHECK(cctx.hr == E_HANDLE, "ABA i386 thread B close after A exited got %#lx, want E_HANDLE", (unsigned long)cctx.hr);
#endif
                }
            }
        }
    }

    /* Version validation sanity */
    HANDLE hbad = (HANDLE)(ULONG_PTR)0xdead;
    CHECK(pOpen(def_name, 0, &hbad) == E_INVALIDARG && hbad == NULL, "PTOpenProvider ver=0 failed");
    CHECK(pOpen(def_name, 2, &hbad) == (HRESULT)0x80040001u && hbad == NULL, "PTOpenProvider ver=2 failed");
}

static void test_enum_display_settings_dmsize(void)
{
    const size_t wend = offsetof(DEVMODEW, dmICMMethod);
    const size_t aend = offsetof(DEVMODEA, dmICMMethod);
    const size_t wf_off = offsetof(DEVMODEW, dmFields);
    const size_t af_off = offsetof(DEVMODEA, dmFields);

    /* Non-Ex EnumDisplaySettingsW/A ignore input dmSize (even dmSize=1) and write disp_sz */
    DEVMODEW dmw;
    memset(&dmw, 0xAB, sizeof dmw);
    dmw.dmSize = 1;
    dmw.dmDriverExtra = 0xCCCC;
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dmw), "EnumDisplaySettingsW(dmSize=1) failed");
    CHECK(dmw.dmSize == wend && dmw.dmDriverExtra == 0 && dmw.dmSpecVersion == DM_SPECVERSION,
          "EnumDisplaySettingsW(dmSize=1): dmSize=%u extra=%u spec=%#x", dmw.dmSize, dmw.dmDriverExtra, dmw.dmSpecVersion);
    CHECK(dmw.dmPelsWidth > 0 && dmw.dmPelsWidth != 0xABABABABu && dmw.dmBitsPerPel == 32,
          "EnumDisplaySettingsW(dmSize=1): w=%lu bpp=%lu", dmw.dmPelsWidth, dmw.dmBitsPerPel);
    CHECK(((BYTE *)&dmw)[wend] == 0xAB, "EnumDisplaySettingsW wrote past dmICMMethod");

    DEVMODEA dma;
    memset(&dma, 0xAB, sizeof dma);
    dma.dmSize = 1;
    dma.dmDriverExtra = 0xCCCC;
    CHECK(EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, &dma), "EnumDisplaySettingsA(dmSize=1) failed");
    CHECK(dma.dmSize == aend && dma.dmDriverExtra == 0 && dma.dmSpecVersion == DM_SPECVERSION,
          "EnumDisplaySettingsA(dmSize=1): dmSize=%u extra=%u spec=%#x", dma.dmSize, dma.dmDriverExtra, dma.dmSpecVersion);
    CHECK(dma.dmPelsWidth > 0 && dma.dmPelsWidth != 0xABABABABu && dma.dmBitsPerPel == 32,
          "EnumDisplaySettingsA(dmSize=1): w=%lu bpp=%lu", dma.dmPelsWidth, dma.dmBitsPerPel);
    CHECK(((BYTE *)&dma)[aend] == 0xAB, "EnumDisplaySettingsA wrote past dmICMMethod");

    /* Ex forms still clamp to caller's small dmSize (user32:sysparams parity) */
    memset(&dmw, 0, sizeof dmw);
    dmw.dmSize = (WORD)wf_off;
    CHECK(EnumDisplaySettingsExW(NULL, ENUM_CURRENT_SETTINGS, &dmw, 0), "EnumDisplaySettingsExW(wf_off) failed");
    CHECK(dmw.dmSize == wf_off && dmw.dmFields == 0 && dmw.dmPelsWidth == 0,
          "EnumDisplaySettingsExW(wf_off): dmSize=%u fields=%#lx w=%lu", dmw.dmSize, dmw.dmFields, dmw.dmPelsWidth);

    memset(&dmw, 0, sizeof dmw);
    dmw.dmSize = (WORD)(wf_off + 1);
    CHECK(EnumDisplaySettingsExW(NULL, ENUM_CURRENT_SETTINGS, &dmw, 0), "EnumDisplaySettingsExW(wf_off+1) failed");
    CHECK(dmw.dmSize == wf_off + 1 && dmw.dmPelsWidth == 0,
          "EnumDisplaySettingsExW(wf_off+1): dmSize=%u w=%lu", dmw.dmSize, dmw.dmPelsWidth);

    memset(&dma, 0, sizeof dma);
    dma.dmSize = (WORD)af_off;
    CHECK(EnumDisplaySettingsExA(NULL, ENUM_CURRENT_SETTINGS, &dma, 0), "EnumDisplaySettingsExA(af_off) failed");
    CHECK(dma.dmSize == af_off && dma.dmFields == 0 && dma.dmPelsWidth == 0,
          "EnumDisplaySettingsExA(af_off): dmSize=%u fields=%#lx w=%lu", dma.dmSize, dma.dmFields, dma.dmPelsWidth);

    memset(&dma, 0, sizeof dma);
    dma.dmSize = (WORD)(af_off + 1);
    CHECK(EnumDisplaySettingsExA(NULL, ENUM_CURRENT_SETTINGS, &dma, 0), "EnumDisplaySettingsExA(af_off+1) failed");
    CHECK(dma.dmSize == af_off + 1 && dma.dmPelsWidth == 0,
          "EnumDisplaySettingsExA(af_off+1): dmSize=%u w=%lu", dma.dmSize, dma.dmPelsWidth);

    /* Review finding 2: guest pointer probing on PAGE_READONLY, PAGE_NOACCESS, and guard-page-truncated buffers */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    const SIZE_T pg = si.dwPageSize;
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, pg * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc 2 pages failed (%lu)", GetLastError());
    if (mem) {
        DWORD old = 0;
        CHECK(VirtualProtect(mem + pg, pg, PAGE_NOACCESS, &old), "VirtualProtect guard page failed");

        /* Guard-page-truncated W buffer: only disp_sz - 4 bytes writable */
        DEVMODEW *truncw = (DEVMODEW *)(mem + pg - (wend - 4));
        memset(truncw, 0, wend - 4);
        truncw->dmSize = sizeof(DEVMODEW);
        SetLastError(0xdeadbeef);
        CHECK(!EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, truncw) && GetLastError() == ERROR_NOACCESS,
              "EnumDisplaySettingsW(trunc) le=%lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!EnumDisplaySettingsExW(NULL, ENUM_CURRENT_SETTINGS, truncw, 0) && GetLastError() == ERROR_NOACCESS,
              "EnumDisplaySettingsExW(trunc, full dmSize) le=%lu", GetLastError());
        /* ExW with dmSize fitting before guard page must succeed without faulting */
        truncw->dmSize = (WORD)wf_off;
        CHECK(EnumDisplaySettingsExW(NULL, ENUM_CURRENT_SETTINGS, truncw, 0) && truncw->dmSize == wf_off,
              "EnumDisplaySettingsExW(trunc, wf_off) failed le=%lu", GetLastError());

        /* Guard-page-truncated A buffer: only aend - 4 bytes writable */
        DEVMODEA *trunca = (DEVMODEA *)(mem + pg - (aend - 4));
        memset(trunca, 0, aend - 4);
        trunca->dmSize = sizeof(DEVMODEA);
        SetLastError(0xdeadbeef);
        CHECK(!EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, trunca) && GetLastError() == ERROR_NOACCESS,
              "EnumDisplaySettingsA(trunc) le=%lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!EnumDisplaySettingsExA(NULL, ENUM_CURRENT_SETTINGS, trunca, 0) && GetLastError() == ERROR_NOACCESS,
              "EnumDisplaySettingsExA(trunc, full dmSize) le=%lu", GetLastError());
        trunca->dmSize = (WORD)af_off;
        CHECK(EnumDisplaySettingsExA(NULL, ENUM_CURRENT_SETTINGS, trunca, 0) && trunca->dmSize == af_off,
              "EnumDisplaySettingsExA(trunc, af_off) failed le=%lu", GetLastError());

        /* PAGE_NOACCESS buffer: ExW/ExA dmSize read probe + non-Ex write probe must fail cleanly */
        DEVMODEW *noaccw = (DEVMODEW *)(mem + pg);
        DEVMODEA *noacca = (DEVMODEA *)(mem + pg);
        SetLastError(0xdeadbeef);
        CHECK(!EnumDisplaySettingsExW(NULL, ENUM_CURRENT_SETTINGS, noaccw, 0) && GetLastError() == ERROR_NOACCESS,
              "EnumDisplaySettingsExW(NOACCESS) le=%lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!EnumDisplaySettingsExA(NULL, ENUM_CURRENT_SETTINGS, noacca, 0) && GetLastError() == ERROR_NOACCESS,
              "EnumDisplaySettingsExA(NOACCESS) le=%lu", GetLastError());

        /* PAGE_READONLY buffer: all 4 variants must fail with ERROR_NOACCESS */
        memset(mem, 0, pg);
        ((DEVMODEW *)mem)->dmSize = sizeof(DEVMODEW);
        CHECK(VirtualProtect(mem, pg, PAGE_READONLY, &old), "VirtualProtect PAGE_READONLY failed");
        SetLastError(0xdeadbeef);
        CHECK(!EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, (DEVMODEW *)mem) && GetLastError() == ERROR_NOACCESS,
              "EnumDisplaySettingsW(RO) le=%lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!EnumDisplaySettingsExW(NULL, ENUM_CURRENT_SETTINGS, (DEVMODEW *)mem, 0) && GetLastError() == ERROR_NOACCESS,
              "EnumDisplaySettingsExW(RO) le=%lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, (DEVMODEA *)mem) && GetLastError() == ERROR_NOACCESS,
              "EnumDisplaySettingsA(RO) le=%lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!EnumDisplaySettingsExA(NULL, ENUM_CURRENT_SETTINGS, (DEVMODEA *)mem, 0) && GetLastError() == ERROR_NOACCESS,
              "EnumDisplaySettingsExA(RO) le=%lu", GetLastError());

        VirtualFree(mem, 0, MEM_RELEASE);
    }
}

int main(void)
{
    test_prntvpt_thread_affinity();
    test_enum_display_settings_dmsize();
    printf("%d checks, %d failures\n", g_checks, g_fails);
    if (!g_fails) printf("TEST_P2_I386_URLMON_SHELL_1440 OK\n");
    return g_fails != 0;
}
