/*
 * Dual-arch regression tests for Bug Hunt 73 Domain-2 Part A:
 *   - H73-AV-05: wmvcore WMCheckURLExtension / WMCheckURLScheme / WMIsAvailableOffline
 *                and IWMStreamConfig invalid/RO pointers + valid paths
 *   - H73-AV-04: rpcrt4 I_RpcNsInterfaceExported / Unexported with 1024-WCHAR non-NUL buffer
 *                flush against PAGE_NOACCESS guard page + >1024-WCHAR valid string
 *   - H73-AV-06 & H73-LIM-01:
 *       * gdi_text AddFontResourceW/ExW/A & RemoveFontResourceW/A >32768-char path + bad ptrs
 *       * user32_more OpenDesktopA >32768-char name + bad ptr
 *       * statusbar DrawStatusTextW/A valid + NULL + invalid ptrs
 *       * dnsapi DnsCreateStandardDnsNameCopy + DnsStringToAddress guard-page & bad ptrs
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static BYTE *alloc_guarded(size_t rw_bytes)
{
    size_t pages = (rw_bytes + 4095u) / 4096u;
    size_t total = (pages + 1u) * 4096u;
    BYTE *base = (BYTE *)VirtualAlloc(NULL, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) return NULL;
    DWORD old = 0;
    if (!VirtualProtect(base + pages * 4096u, 4096u, PAGE_NOACCESS, &old)) {
        VirtualFree(base, 0, MEM_RELEASE);
        return NULL;
    }
    return base;
}

typedef struct IWMStreamConfig_c IWMStreamConfig_c;
typedef struct IWMStreamConfigVtbl_c {
    HRESULT (WINAPI *QueryInterface)(IWMStreamConfig_c *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IWMStreamConfig_c *);
    ULONG (WINAPI *Release)(IWMStreamConfig_c *);
    HRESULT (WINAPI *GetStreamType)(IWMStreamConfig_c *, GUID *);
    HRESULT (WINAPI *GetStreamNumber)(IWMStreamConfig_c *, WORD *);
    HRESULT (WINAPI *SetStreamNumber)(IWMStreamConfig_c *, WORD);
    HRESULT (WINAPI *GetStreamName)(IWMStreamConfig_c *, WCHAR *, WORD *);
    HRESULT (WINAPI *SetStreamName)(IWMStreamConfig_c *, const WCHAR *);
    HRESULT (WINAPI *GetConnectionName)(IWMStreamConfig_c *, WCHAR *, WORD *);
    HRESULT (WINAPI *SetConnectionName)(IWMStreamConfig_c *, const WCHAR *);
    HRESULT (WINAPI *GetBitrate)(IWMStreamConfig_c *, DWORD *);
    HRESULT (WINAPI *SetBitrate)(IWMStreamConfig_c *, DWORD);
    HRESULT (WINAPI *GetBufferWindow)(IWMStreamConfig_c *, DWORD *);
    HRESULT (WINAPI *SetBufferWindow)(IWMStreamConfig_c *, DWORD);
} IWMStreamConfigVtbl_c;
struct IWMStreamConfig_c { const IWMStreamConfigVtbl_c *lpVtbl; };

typedef struct IWMProfile_c IWMProfile_c;
typedef struct IWMProfileVtbl_c {
    HRESULT (WINAPI *QueryInterface)(IWMProfile_c *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IWMProfile_c *);
    ULONG (WINAPI *Release)(IWMProfile_c *);
    HRESULT (WINAPI *GetVersion)(IWMProfile_c *, int *);
    HRESULT (WINAPI *GetName)(IWMProfile_c *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetName)(IWMProfile_c *, const WCHAR *);
    HRESULT (WINAPI *GetDescription)(IWMProfile_c *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetDescription)(IWMProfile_c *, const WCHAR *);
    HRESULT (WINAPI *GetStreamCount)(IWMProfile_c *, DWORD *);
    HRESULT (WINAPI *GetStream)(IWMProfile_c *, DWORD, IWMStreamConfig_c **);
    HRESULT (WINAPI *GetStreamByNumber)(IWMProfile_c *, WORD, IWMStreamConfig_c **);
    HRESULT (WINAPI *RemoveStream)(IWMProfile_c *, IWMStreamConfig_c *);
    HRESULT (WINAPI *RemoveStreamByNumber)(IWMProfile_c *, WORD);
    HRESULT (WINAPI *AddStream)(IWMProfile_c *, IWMStreamConfig_c *);
    HRESULT (WINAPI *ReconfigStream)(IWMProfile_c *, IWMStreamConfig_c *);
    HRESULT (WINAPI *CreateNewStream)(IWMProfile_c *, const GUID *, IWMStreamConfig_c **);
} IWMProfileVtbl_c;
struct IWMProfile_c { const IWMProfileVtbl_c *lpVtbl; };

typedef struct IWMProfileManager_c IWMProfileManager_c;
typedef struct IWMProfileManagerVtbl_c {
    HRESULT (WINAPI *QueryInterface)(IWMProfileManager_c *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IWMProfileManager_c *);
    ULONG (WINAPI *Release)(IWMProfileManager_c *);
    HRESULT (WINAPI *CreateEmptyProfile)(IWMProfileManager_c *, int, IWMProfile_c **);
} IWMProfileManagerVtbl_c;
struct IWMProfileManager_c { const IWMProfileManagerVtbl_c *lpVtbl; };

static void test_wmvcore(BYTE *ro_page)
{
    HMODULE hwmv = LoadLibraryA("wmvcore.dll");
    CHECK(hwmv != NULL, "LoadLibrary wmvcore.dll");
    if (!hwmv) return;

    typedef HRESULT (WINAPI *pfn_check_ext)(LPCWSTR);
    typedef HRESULT (WINAPI *pfn_check_scheme)(LPCWSTR);
    typedef HRESULT (WINAPI *pfn_avail_offline)(LPCWSTR, LPCWSTR, BOOL *);
    typedef HRESULT (WINAPI *pfn_create_pm)(IWMProfileManager_c **);

    pfn_check_ext check_ext = (pfn_check_ext)GetProcAddress(hwmv, "WMCheckURLExtension");
    pfn_check_scheme check_scheme = (pfn_check_scheme)GetProcAddress(hwmv, "WMCheckURLScheme");
    pfn_avail_offline avail_offline = (pfn_avail_offline)GetProcAddress(hwmv, "WMIsAvailableOffline");
    pfn_create_pm create_pm = (pfn_create_pm)GetProcAddress(hwmv, "WMCreateProfileManager");

    CHECK(check_ext != NULL, "WMCheckURLExtension exported");
    CHECK(check_scheme != NULL, "WMCheckURLScheme exported");
    CHECK(avail_offline != NULL, "WMIsAvailableOffline exported");
    if (!check_ext || !check_scheme || !avail_offline) return;

    const WCHAR *bad_ptr = (const WCHAR *)(uintptr_t)0x1234;
    const HRESULT NS_E_INVALID_NAME_ = (HRESULT)0xC00D001Cu;

    CHECK(check_ext(bad_ptr) == E_INVALIDARG, "WMCheckURLExtension(bad_ptr)");
    CHECK(check_ext(L"http://example.com/movie.wmv") == S_OK, "WMCheckURLExtension(wmv)");
    CHECK(check_ext(L"http://example.com/movie.unknownext") == NS_E_INVALID_NAME_, "WMCheckURLExtension(unknown)");

    CHECK(check_scheme(bad_ptr) == NS_E_INVALID_NAME_, "WMCheckURLScheme(bad_ptr)");
    CHECK(check_scheme(L"https") == S_OK, "WMCheckURLScheme(https)");
    CHECK(check_scheme(L"gopher") == NS_E_INVALID_NAME_, "WMCheckURLScheme(gopher)");

    BOOL off = -1;
    CHECK(avail_offline(bad_ptr, NULL, &off) == E_INVALIDARG, "WMIsAvailableOffline(bad url)");
    CHECK(avail_offline(L"http://example.com/a.wmv", NULL, (BOOL *)ro_page) == E_INVALIDARG, "WMIsAvailableOffline(ro out)");
    CHECK(avail_offline(L"http://example.com/a.wmv", NULL, (BOOL *)(uintptr_t)0x1234) == E_INVALIDARG, "WMIsAvailableOffline(bad out)");
    CHECK(avail_offline(L"file:///C:/a.wmv", NULL, &off) == S_OK && off == TRUE, "WMIsAvailableOffline(file url) off=%d", off);
    CHECK(avail_offline(L"http://example.com/a.wmv", NULL, &off) == S_OK && off == FALSE, "WMIsAvailableOffline(http url) off=%d", off);

    if (create_pm) {
        IWMProfileManager_c *pm = NULL;
        HRESULT hr = create_pm(&pm);
        CHECK(hr == S_OK && pm != NULL, "WMCreateProfileManager hr=%#lx", (unsigned long)hr);
        if (pm) {
            IWMProfile_c *prof = NULL;
            hr = pm->lpVtbl->CreateEmptyProfile(pm, 0x00080000 /* WMT_VER_8_0 */, &prof);
            CHECK(hr == S_OK && prof != NULL, "CreateEmptyProfile hr=%#lx", (unsigned long)hr);
            if (prof) {
                /* WMMEDIATYPE_Audio = {73647561-0000-0010-8000-00AA00389B71} */
                static const GUID mediatype_audio = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
                IWMStreamConfig_c *sc = NULL;
                hr = prof->lpVtbl->CreateNewStream(prof, &mediatype_audio, &sc);
                CHECK(hr == S_OK && sc != NULL, "CreateNewStream hr=%#lx", (unsigned long)hr);
                if (sc) {
                    CHECK(sc->lpVtbl->GetStreamType(sc, (GUID *)ro_page) == E_POINTER, "StreamConfig::GetStreamType(ro)");
                    CHECK(sc->lpVtbl->GetStreamNumber(sc, (WORD *)ro_page) == E_POINTER, "StreamConfig::GetStreamNumber(ro)");
                    CHECK(sc->lpVtbl->GetBitrate(sc, (DWORD *)ro_page) == E_POINTER, "StreamConfig::GetBitrate(ro)");
                    CHECK(sc->lpVtbl->GetBufferWindow(sc, (DWORD *)ro_page) == E_POINTER, "StreamConfig::GetBufferWindow(ro)");
                    CHECK(sc->lpVtbl->SetStreamName(sc, bad_ptr) == E_POINTER, "StreamConfig::SetStreamName(bad)");
                    CHECK(sc->lpVtbl->SetConnectionName(sc, bad_ptr) == E_POINTER, "StreamConfig::SetConnectionName(bad)");

                    GUID gt = {0};
                    WORD num = 0;
                    DWORD br = 0, bw = 0;
                    CHECK(sc->lpVtbl->SetStreamName(sc, L"AudioMain") == S_OK, "SetStreamName(valid)");
                    CHECK(sc->lpVtbl->SetConnectionName(sc, L"Conn1") == S_OK, "SetConnectionName(valid)");
                    CHECK(sc->lpVtbl->GetStreamType(sc, &gt) == S_OK && memcmp(&gt, &mediatype_audio, sizeof(gt)) == 0, "GetStreamType(valid)");
                    CHECK(sc->lpVtbl->GetStreamNumber(sc, &num) == S_OK && num >= 1, "GetStreamNumber(valid)");
                    CHECK(sc->lpVtbl->GetBitrate(sc, &br) == S_OK && br > 0, "GetBitrate(valid)");
                    CHECK(sc->lpVtbl->GetBufferWindow(sc, &bw) == S_OK && bw > 0, "GetBufferWindow(valid)");
                    sc->lpVtbl->Release(sc);
                }
                prof->lpVtbl->Release(prof);
            }
            pm->lpVtbl->Release(pm);
        }
    }
}

static void test_rpcrt4_ns_exported(void)
{
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibrary rpcrt4.dll");
    if (!hrpc) return;

    typedef LONG (WINAPI *pfn_ns_if)(ULONG, WCHAR *, void *);
    pfn_ns_if fn_exp = (pfn_ns_if)GetProcAddress(hrpc, "I_RpcNsInterfaceExported");
    pfn_ns_if fn_unexp = (pfn_ns_if)GetProcAddress(hrpc, "I_RpcNsInterfaceUnexported");
    CHECK(fn_exp != NULL && fn_unexp != NULL, "I_RpcNsInterfaceExported/Unexported exported");
    if (!fn_exp || !fn_unexp) return;

    /* 1024 WCHARs (2048 bytes) with NO NUL flush against PAGE_NOACCESS guard page */
    BYTE *g = alloc_guarded(4096);
    CHECK(g != NULL, "alloc_guarded rpcrt4");
    if (!g) return;
    WCHAR *flush1024 = (WCHAR *)(g + 4096 - 1024 * sizeof(WCHAR));
    for (int i = 0; i < 1024; i++) flush1024[i] = L'A';
    ULONG dummy_if = 0x12345678u;

    LONG r1 = fn_exp(3, flush1024, &dummy_if);
    CHECK(r1 == 87 /* RPC_S_INVALID_ARG */, "I_RpcNsInterfaceExported(1024 non-NUL flush guard) r=%ld", (long)r1);
    LONG r2 = fn_unexp(3, flush1024, &dummy_if);
    CHECK(r2 == 87 /* RPC_S_INVALID_ARG */, "I_RpcNsInterfaceUnexported(1024 non-NUL flush guard) r=%ld", (long)r2);
    VirtualFree(g, 0, MEM_RELEASE);

    /* >1024-WCHAR valid NUL-terminated string (no artificial 1024 cap) */
    WCHAR *long_name = (WCHAR *)malloc(2049 * sizeof(WCHAR));
    CHECK(long_name != NULL, "malloc long_name");
    if (long_name) {
        for (int i = 0; i < 2048; i++) long_name[i] = (WCHAR)(L'a' + (i % 26));
        long_name[2048] = 0;
        CHECK(fn_exp(3, long_name, &dummy_if) == 0, "I_RpcNsInterfaceExported(>1024 valid)");
        CHECK(fn_unexp(3, long_name, &dummy_if) == 0, "I_RpcNsInterfaceUnexported(>1024 valid)");
        CHECK(fn_unexp(3, long_name, &dummy_if) == 1735 /* RPC_S_NO_ENTRY_NAME */, "I_RpcNsInterfaceUnexported(second) r");
        free(long_name);
    }
}

static void test_gdi_font_resource(void)
{
    size_t len = 34000;
    WCHAR *wpath = (WCHAR *)malloc((len + 1) * sizeof(WCHAR));
    char *apath = (char *)malloc(len + 1);
    CHECK(wpath && apath, "malloc font paths");
    if (!wpath || !apath) { free(wpath); free(apath); return; }

    wpath[0] = L'C'; wpath[1] = L':'; wpath[2] = L'\\';
    apath[0] = 'C'; apath[1] = ':'; apath[2] = '\\';
    for (size_t i = 3; i < len - 4; i++) {
        wpath[i] = L'a';
        apath[i] = 'a';
    }
    memcpy(wpath + len - 4, L".ttf", 5 * sizeof(WCHAR));
    memcpy(apath + len - 4, ".ttf", 5);

    /* Previously rejected at 32768 cap without setting ERROR_FILE_NOT_FOUND */
    SetLastError(0x1337u);
    CHECK(AddFontResourceW(wpath) == 0, "AddFontResourceW(>32768 non-existent) == 0");
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND, "AddFontResourceW(>32768) le=%lu", (unsigned long)GetLastError());

    SetLastError(0x1337u);
    CHECK(AddFontResourceExW(wpath, FR_PRIVATE, NULL) == 0, "AddFontResourceExW(>32768) == 0");
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND, "AddFontResourceExW(>32768) le=%lu", (unsigned long)GetLastError());

    SetLastError(0x1337u);
    CHECK(AddFontResourceA(apath) == 0, "AddFontResourceA(>32768) == 0");
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND, "AddFontResourceA(>32768) le=%lu", (unsigned long)GetLastError());

    SetLastError(0x1337u);
    CHECK(RemoveFontResourceW(wpath) == FALSE, "RemoveFontResourceW(>32768) == FALSE");
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND, "RemoveFontResourceW(>32768) le=%lu", (unsigned long)GetLastError());

    SetLastError(0x1337u);
    CHECK(RemoveFontResourceA(apath) == FALSE, "RemoveFontResourceA(>32768) == FALSE");
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND, "RemoveFontResourceA(>32768) le=%lu", (unsigned long)GetLastError());

    /* Invalid non-NULL pointers must not crash */
    CHECK(AddFontResourceW((LPCWSTR)(uintptr_t)0x1234) == 0, "AddFontResourceW(bad ptr)");
    CHECK(AddFontResourceA((LPCSTR)(uintptr_t)0x1234) == 0, "AddFontResourceA(bad ptr)");
    CHECK(RemoveFontResourceW((LPCWSTR)(uintptr_t)0x1234) == FALSE, "RemoveFontResourceW(bad ptr)");
    CHECK(RemoveFontResourceA((LPCSTR)(uintptr_t)0x1234) == FALSE, "RemoveFontResourceA(bad ptr)");

    free(wpath);
    free(apath);
}

static void test_user32_open_desktop_a(void)
{
    size_t len = 34000;
    char *name = (char *)malloc(len + 1);
    CHECK(name != NULL, "malloc desktop name");
    if (!name) return;
    memset(name, 'D', len);
    name[len] = 0;

    SetLastError(0);
    HDESK h = OpenDesktopA(name, 0, FALSE, DESKTOP_READOBJECTS);
    DWORD le = GetLastError();
    CHECK(h == NULL && le != ERROR_NOACCESS, "OpenDesktopA(>32768) h=%p le=%lu (must not hit 32768 cap/NOACCESS)", h, (unsigned long)le);

    SetLastError(0);
    h = OpenDesktopA((LPCSTR)(uintptr_t)0x1234, 0, FALSE, DESKTOP_READOBJECTS);
    le = GetLastError();
    CHECK(h == NULL && le == ERROR_NOACCESS, "OpenDesktopA(bad ptr) h=%p le=%lu", h, (unsigned long)le);

    free(name);
}

static void test_statusbar_draw(void)
{
    HMODULE hcc = LoadLibraryA("comctl32.dll");
    CHECK(hcc != NULL, "LoadLibrary comctl32.dll");
    if (!hcc) return;

    typedef void (WINAPI *pfn_draw_w)(HDC, const RECT *, LPCWSTR, UINT);
    typedef void (WINAPI *pfn_draw_a)(HDC, const RECT *, LPCSTR, UINT);
    pfn_draw_w draw_w = (pfn_draw_w)GetProcAddress(hcc, "DrawStatusTextW");
    pfn_draw_a draw_a = (pfn_draw_a)GetProcAddress(hcc, "DrawStatusTextA");
    CHECK(draw_w != NULL && draw_a != NULL, "DrawStatusTextW/A exported");
    if (!draw_w || !draw_a) return;

    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP hbm = CreateCompatibleBitmap(hdc, 128, 32);
    HGDIOBJ old = SelectObject(hdc, hbm);
    RECT rc = { 0, 0, 128, 32 };

    draw_w(hdc, &rc, L"Left\tCenter\tRight", 0);
    draw_w(hdc, &rc, NULL, 0);
    draw_w(hdc, &rc, (LPCWSTR)(uintptr_t)0x1234, 0);
    draw_w(hdc, (const RECT *)(uintptr_t)0x1234, L"x", 0);

    draw_a(hdc, &rc, "Left\tCenter\tRight", 0);
    draw_a(hdc, &rc, NULL, 0);
    draw_a(hdc, &rc, (LPCSTR)(uintptr_t)0x1234, 0);
    draw_a(hdc, (const RECT *)(uintptr_t)0x1234, "x", 0);

    SelectObject(hdc, old);
    DeleteObject(hbm);
    DeleteDC(hdc);
    CHECK(1, "DrawStatusTextW/A survived valid, NULL, and invalid pointers");
}

static void test_dnsapi_helpers(void)
{
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    CHECK(hdns != NULL, "LoadLibrary dnsapi.dll");
    if (!hdns) return;

    typedef char *(WINAPI *pfn_std_copy)(const char *, DWORD, DWORD);
    typedef void (WINAPI *pfn_dns_free)(void *, int);
    typedef BOOL (WINAPI *pfn_str_to_addr)(BYTE *, DWORD *, BOOL *, const char *, DWORD, void *);

    pfn_std_copy std_copy = (pfn_std_copy)GetProcAddress(hdns, "DnsCreateStandardDnsNameCopy");
    pfn_dns_free dns_free = (pfn_dns_free)GetProcAddress(hdns, "DnsFree");
    pfn_str_to_addr str_to_addr = (pfn_str_to_addr)GetProcAddress(hdns, "DnsStringToAddress");

    if (std_copy) {
        char *cp = std_copy("example.com", 0, 0);
        CHECK(cp != NULL && strcmp(cp, "example.com") == 0, "DnsCreateStandardDnsNameCopy(valid)");
        if (cp && dns_free) dns_free(cp, 0 /* DnsFreeFlat */);

        /* Non-NUL buffer flush against PAGE_NOACCESS guard page with explicit cchName */
        BYTE *g = alloc_guarded(4096);
        if (g) {
            char *flush = (char *)(g + 4096 - 11);
            memcpy(flush, "example.org", 11);
            cp = std_copy(flush, 11, 0);
            CHECK(cp != NULL && strcmp(cp, "example.org") == 0, "DnsCreateStandardDnsNameCopy(flush non-NUL cch=11)");
            if (cp && dns_free) dns_free(cp, 0);

            /* cchName=0 against non-NUL flush page must fail cleanly without SIGSEGV */
            CHECK(std_copy(flush, 0, 0) == NULL, "DnsCreateStandardDnsNameCopy(flush non-NUL cch=0) == NULL");
            VirtualFree(g, 0, MEM_RELEASE);
        }
    }
    if (str_to_addr) {
        BYTE addr[16] = {0};
        DWORD alen = sizeof(addr);
        BOOL v6 = -1;
        CHECK(str_to_addr(addr, &alen, &v6, "127.0.0.1", 0, NULL) == TRUE && alen == 4 && v6 == FALSE,
              "DnsStringToAddress(127.0.0.1)");
        CHECK(str_to_addr(addr, &alen, &v6, (const char *)(uintptr_t)0x1234, 0, NULL) == FALSE,
              "DnsStringToAddress(bad ptr)");
    }
}

int main(void)
{
    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    if (!ro_page) return 1;
    DWORD old = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &old);

    test_wmvcore(ro_page);
    test_rpcrt4_ns_exported();
    test_gdi_font_resource();
    test_user32_open_desktop_a();
    test_statusbar_draw();
    test_dnsapi_helpers();

    VirtualFree(ro_page, 0, MEM_RELEASE);
    if (g_fails) {
        fprintf(stderr, "TEST_H73_P0_AV_U8_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H73_P0_AV_U8_1440 OK\n");
    return 0;
}
