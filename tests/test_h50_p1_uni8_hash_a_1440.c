#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <prsht.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

/* 1. ntdll_rtl_range: combined g_ht_dirs + g_ht_tables probe + expand + delete */
static void test_rtl_hash_table(void)
{
    typedef BOOLEAN (WINAPI *pfn_RtlCreateHashTableEx)(void **, ULONG, ULONG, ULONG);
    typedef BOOLEAN (WINAPI *pfn_RtlExpandHashTable)(void *);
    typedef void    (WINAPI *pfn_RtlDeleteHashTable)(void *);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pfn_RtlCreateHashTableEx create_ex = nt ? (pfn_RtlCreateHashTableEx)GetProcAddress(nt, "RtlCreateHashTableEx") : NULL;
    pfn_RtlExpandHashTable   expand_ht = nt ? (pfn_RtlExpandHashTable)GetProcAddress(nt, "RtlExpandHashTable") : NULL;
    pfn_RtlDeleteHashTable   delete_ht = nt ? (pfn_RtlDeleteHashTable)GetProcAddress(nt, "RtlDeleteHashTable") : NULL;
    CHECK(create_ex && expand_ht && delete_ht, "ntdll Rtl*HashTable exports missing");
    if (!create_ex || !expand_ht || !delete_ht) return;

    void *hts[24];
    memset(hts, 0, sizeof(hts));
    for (int i = 0; i < 24; i++) {
        BOOLEAN ok = create_ex(&hts[i], 128, 0, 0);
        CHECK(ok && hts[i] != NULL, "RtlCreateHashTableEx[%d] failed", i);
    }
    if (hts[0]) {
        BOOLEAN exp_ok = expand_ht(hts[0]);
        CHECK(exp_ok, "RtlExpandHashTable failed");
    }
    for (int i = 0; i < 24; i++) {
        if (hts[i]) delete_ht(hts[i]);
    }
}

/* 2. ntdll_csr: g_csr_bufs insert/rehash/erase */
static void test_csr_capture_bufs(void)
{
    typedef void *(WINAPI *pfn_CsrAllocateCaptureBuffer)(ULONG, ULONG);
    typedef void  (WINAPI *pfn_CsrFreeCaptureBuffer)(void *);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pfn_CsrAllocateCaptureBuffer alloc_cb = nt ? (pfn_CsrAllocateCaptureBuffer)GetProcAddress(nt, "CsrAllocateCaptureBuffer") : NULL;
    pfn_CsrFreeCaptureBuffer     free_cb  = nt ? (pfn_CsrFreeCaptureBuffer)GetProcAddress(nt, "CsrFreeCaptureBuffer") : NULL;
    CHECK(alloc_cb && free_cb, "ntdll Csr*CaptureBuffer exports missing");
    if (!alloc_cb || !free_cb) return;

    void *bufs[24];
    for (int i = 0; i < 24; i++) {
        bufs[i] = alloc_cb(2, 64);
        CHECK(bufs[i] != NULL, "CsrAllocateCaptureBuffer[%d] failed", i);
    }
    for (int i = 0; i < 24; i++) {
        if (bufs[i]) free_cb(bufs[i]);
    }
}

/* 3. mpr: pw_cache, pwd_status, enums insert/rehash/lookup/erase */
static void test_mpr_maps(void)
{
    typedef DWORD (WINAPI *pfn_WNetCachePassword)(LPSTR, WORD, LPSTR, WORD, BYTE, WORD);
    typedef DWORD (WINAPI *pfn_WNetGetCachedPassword)(LPSTR, WORD, LPSTR, WORD *, BYTE);
    typedef UINT  (WINAPI *pfn_WNetRemoveCachedPassword)(LPSTR, WORD, BYTE);
    typedef DWORD (WINAPI *pfn_PwdSetPasswordStatusW)(LPCWSTR, DWORD, DWORD);
    typedef DWORD (WINAPI *pfn_PwdGetPasswordStatusW)(LPCWSTR, DWORD, LPDWORD);
    typedef DWORD (WINAPI *pfn_WNetOpenEnumW)(DWORD, DWORD, DWORD, void *, HANDLE *);
    typedef DWORD (WINAPI *pfn_WNetCloseEnum)(HANDLE);

    HMODULE mpr = LoadLibraryW(L"mpr.dll");
    CHECK(mpr != NULL, "LoadLibrary(mpr.dll) failed");
    if (!mpr) return;

    pfn_WNetCachePassword        cache_pw  = (pfn_WNetCachePassword)GetProcAddress(mpr, "WNetCachePassword");
    pfn_WNetGetCachedPassword    get_pw    = (pfn_WNetGetCachedPassword)GetProcAddress(mpr, "WNetGetCachedPassword");
    pfn_WNetRemoveCachedPassword rem_pw    = (pfn_WNetRemoveCachedPassword)GetProcAddress(mpr, "WNetRemoveCachedPassword");
    pfn_PwdSetPasswordStatusW    set_st    = (pfn_PwdSetPasswordStatusW)GetProcAddress(mpr, "PwdSetPasswordStatusW");
    pfn_PwdGetPasswordStatusW    get_st    = (pfn_PwdGetPasswordStatusW)GetProcAddress(mpr, "PwdGetPasswordStatusW");
    pfn_WNetOpenEnumW            open_en   = (pfn_WNetOpenEnumW)GetProcAddress(mpr, "WNetOpenEnumW");
    pfn_WNetCloseEnum            close_en  = (pfn_WNetCloseEnum)GetProcAddress(mpr, "WNetCloseEnum");
    CHECK(cache_pw && get_pw && rem_pw && set_st && get_st && open_en && close_en, "mpr exports missing");
    if (!cache_pw || !get_pw || !rem_pw || !set_st || !get_st || !open_en || !close_en) return;

    for (int i = 0; i < 24; i++) {
        char res[32], pwd[32];
        int rlen = snprintf(res, sizeof(res), "h50-res-%02d", i);
        int plen = snprintf(pwd, sizeof(pwd), "h50-pwd-%02d", i);
        DWORD rc = cache_pw(res, (WORD)rlen, pwd, (WORD)plen, 1, 0);
        CHECK(rc == 0, "WNetCachePassword[%d] rc=%lu", i, (unsigned long)rc);
    }
    for (int i = 0; i < 24; i++) {
        char res[32], exp[32], got[32];
        int rlen = snprintf(res, sizeof(res), "h50-res-%02d", i);
        int elen = snprintf(exp, sizeof(exp), "h50-pwd-%02d", i);
        WORD glen = (WORD)sizeof(got);
        memset(got, 0, sizeof(got));
        DWORD rc = get_pw(res, (WORD)rlen, got, &glen, 1);
        CHECK(rc == 0 && glen == (WORD)elen && memcmp(got, exp, (size_t)elen) == 0,
              "WNetGetCachedPassword[%d] mismatch rc=%lu len=%u", i, (unsigned long)rc, (unsigned)glen);
        UINT rrc = rem_pw(res, (WORD)rlen, 1);
        CHECK(rrc == 0, "WNetRemoveCachedPassword[%d] rc=%u", i, rrc);
    }

    for (int i = 0; i < 24; i++) {
        DWORD rc = set_st(L"H50Provider", (DWORD)i, (DWORD)(100 + i));
        CHECK(rc == 0, "PwdSetPasswordStatusW[%d] rc=%lu", i, (unsigned long)rc);
    }
    for (int i = 0; i < 24; i++) {
        DWORD st = 0;
        DWORD rc = get_st(L"H50Provider", (DWORD)i, &st);
        CHECK(rc == 0 && st == (DWORD)(100 + i), "PwdGetPasswordStatusW[%d] rc=%lu st=%lu",
              i, (unsigned long)rc, (unsigned long)st);
    }

    HANDLE enums[20];
    memset(enums, 0, sizeof(enums));
    for (int i = 0; i < 20; i++) {
        DWORD rc = open_en(1 /* RESOURCE_CONNECTED */, 0 /* RESOURCETYPE_ANY */, 0, NULL, &enums[i]);
        CHECK(rc == 0 && enums[i] != NULL, "WNetOpenEnumW[%d] rc=%lu", i, (unsigned long)rc);
    }
    for (int i = 0; i < 20; i++) {
        if (enums[i]) CHECK(close_en(enums[i]) == 0, "WNetCloseEnum[%d] failed", i);
    }
}

/* 4. propsheet: g_pages insert/rehash/destroy */
static INT_PTR CALLBACK dummy_dlg_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)h; (void)m; (void)w; (void)l;
    return FALSE;
}

static void test_propsheet_pages(void)
{
    typedef HPROPSHEETPAGE (WINAPI *pfn_CreatePropertySheetPageW)(const PROPSHEETPAGEW *);
    typedef BOOL           (WINAPI *pfn_DestroyPropertySheetPage)(HPROPSHEETPAGE);

    HMODULE cc = LoadLibraryW(L"comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary(comctl32.dll) failed");
    if (!cc) return;
    pfn_CreatePropertySheetPageW create_pg  = (pfn_CreatePropertySheetPageW)GetProcAddress(cc, "CreatePropertySheetPageW");
    pfn_DestroyPropertySheetPage destroy_pg = (pfn_DestroyPropertySheetPage)GetProcAddress(cc, "DestroyPropertySheetPage");
    CHECK(create_pg && destroy_pg, "comctl32 Create/DestroyPropertySheetPage exports missing");
    if (!create_pg || !destroy_pg) return;

    struct {
        DLGTEMPLATE dt;
        WORD menu, cls, title;
    } tmpl;
    memset(&tmpl, 0, sizeof(tmpl));
    tmpl.dt.style = WS_CHILD;
    tmpl.dt.cx = 80;
    tmpl.dt.cy = 40;

    HPROPSHEETPAGE pages[24];
    memset(pages, 0, sizeof(pages));
    for (int i = 0; i < 24; i++) {
        PROPSHEETPAGEW psp;
        memset(&psp, 0, sizeof(psp));
        psp.dwSize = sizeof(psp);
        psp.dwFlags = PSP_DLGINDIRECT | PSP_USETITLE;
        psp.pResource = &tmpl.dt;
        psp.pfnDlgProc = dummy_dlg_proc;
        psp.pszTitle = L"H50Page";
        pages[i] = create_pg(&psp);
        CHECK(pages[i] != NULL, "CreatePropertySheetPageW[%d] failed", i);
    }
    for (int i = 0; i < 24; i++) {
        if (pages[i]) CHECK(destroy_pg(pages[i]), "DestroyPropertySheetPage[%d] failed", i);
    }
}

/* 5. ws2_32_sock: excl_binds_by_key + excl_bind_sock_key insert/rehash/erase */
static void test_ws2_sock_binds(void)
{
    typedef int    (WSAAPI *pfn_WSAStartup)(WORD, LPWSADATA);
    typedef int    (WSAAPI *pfn_WSACleanup)(void);
    typedef SOCKET (WSAAPI *pfn_socket)(int, int, int);
    typedef int    (WSAAPI *pfn_setsockopt)(SOCKET, int, int, const char *, int);
    typedef int    (WSAAPI *pfn_bind)(SOCKET, const struct sockaddr *, int);
    typedef int    (WSAAPI *pfn_getsockname)(SOCKET, struct sockaddr *, int *);
    typedef int    (WSAAPI *pfn_closesocket)(SOCKET);

    HMODULE ws = LoadLibraryW(L"ws2_32.dll");
    CHECK(ws != NULL, "LoadLibrary(ws2_32.dll) failed");
    if (!ws) return;

    pfn_WSAStartup  wsa_start = (pfn_WSAStartup)GetProcAddress(ws, "WSAStartup");
    pfn_WSACleanup  wsa_clean = (pfn_WSACleanup)GetProcAddress(ws, "WSACleanup");
    pfn_socket      fn_sock   = (pfn_socket)GetProcAddress(ws, "socket");
    pfn_setsockopt  fn_setopt = (pfn_setsockopt)GetProcAddress(ws, "setsockopt");
    pfn_bind        fn_bind   = (pfn_bind)GetProcAddress(ws, "bind");
    pfn_getsockname fn_gname  = (pfn_getsockname)GetProcAddress(ws, "getsockname");
    pfn_closesocket fn_close  = (pfn_closesocket)GetProcAddress(ws, "closesocket");
    CHECK(wsa_start && wsa_clean && fn_sock && fn_setopt && fn_bind && fn_gname && fn_close, "ws2_32 exports missing");
    if (!wsa_start || !wsa_clean || !fn_sock || !fn_setopt || !fn_bind || !fn_gname || !fn_close) return;

    WSADATA wd;
    CHECK(wsa_start(MAKEWORD(2, 2), &wd) == 0, "WSAStartup failed");

    SOCKET socks[24];
    for (int i = 0; i < 24; i++) socks[i] = INVALID_SOCKET;
    for (int i = 0; i < 24; i++) {
        socks[i] = fn_sock(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(socks[i] != INVALID_SOCKET, "socket[%d] failed", i);
        if (socks[i] == INVALID_SOCKET) continue;
        int on = 1;
        fn_setopt(socks[i], SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&on, sizeof(on));
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = 0x0100007Fu; /* 127.0.0.1 in network byte order */
        sa.sin_port = 0;
        CHECK(fn_bind(socks[i], (const struct sockaddr *)&sa, sizeof(sa)) == 0, "bind[%d] failed", i);
        int sl = sizeof(sa);
        CHECK(fn_gname(socks[i], (struct sockaddr *)&sa, &sl) == 0 && sa.sin_port != 0, "getsockname[%d] failed", i);
    }
    for (int i = 0; i < 24; i++) {
        if (socks[i] != INVALID_SOCKET) CHECK(fn_close(socks[i]) == 0, "closesocket[%d] failed", i);
    }
    wsa_clean();
}

/* 6. threadpool: sh.bindings insert/rehash/erase via CreateThreadpoolIo */
static VOID CALLBACK dummy_tp_io_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PVOID ov,
                                    ULONG res, ULONG_PTR bytes, PTP_IO io)
{
    (void)inst; (void)ctx; (void)ov; (void)res; (void)bytes; (void)io;
}

static void test_threadpool_io_bindings(void)
{
    HANDLE pipes[32];
    PTP_IO ios[32];
    memset(pipes, 0, sizeof(pipes));
    memset(ios, 0, sizeof(ios));
    DWORD pid = GetCurrentProcessId();
    for (int i = 0; i < 32; i++) {
        WCHAR name[96];
        swprintf(name, 96, L"\\\\.\\pipe\\titania_h50_uni8_%lu_%d", (unsigned long)pid, i);
        pipes[i] = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                    PIPE_TYPE_BYTE | PIPE_WAIT, 1, 512, 512, 0, NULL);
        CHECK(pipes[i] != INVALID_HANDLE_VALUE, "CreateNamedPipeW[%d] failed err=%lu", i, (unsigned long)GetLastError());
        if (pipes[i] == INVALID_HANDLE_VALUE) continue;
        ios[i] = CreateThreadpoolIo(pipes[i], dummy_tp_io_cb, NULL, NULL);
        CHECK(ios[i] != NULL, "CreateThreadpoolIo[%d] failed err=%lu", i, (unsigned long)GetLastError());
    }
    for (int i = 0; i < 32; i++) {
        if (ios[i]) CloseThreadpoolIo(ios[i]);
        if (pipes[i] && pipes[i] != INVALID_HANDLE_VALUE) CloseHandle(pipes[i]);
    }
}

/* 7. gdi_region: paint_carets insert/restore via BeginPaint/EndPaint on caret window */
static void test_gdi_region_paint_caret(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H50Uni8CaretWnd";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"H50", WS_OVERLAPPEDWINDOW,
                              10, 10, 120, 80, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW failed");
    if (!hw) return;

    CHECK(CreateCaret(hw, NULL, 2, 14), "CreateCaret failed");
    ShowCaret(hw);
    for (int i = 0; i < 4; i++) {
        InvalidateRect(hw, NULL, TRUE);
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hw, &ps);
        CHECK(dc != NULL, "BeginPaint[%d] failed", i);
        if (dc) EndPaint(hw, &ps);
    }
    DestroyCaret();
    DestroyWindow(hw);
}

/* 8. user32_display: dc_boot_persist_set + mon_orient_map */
static void test_user32_display_maps(void)
{
    typedef LONG (WINAPI *pfn_GetDisplayConfigBufferSizes)(UINT32, UINT32 *, UINT32 *);
    typedef LONG (WINAPI *pfn_QueryDisplayConfig)(UINT32, UINT32 *, void *, UINT32 *, void *, void *);
    typedef LONG (WINAPI *pfn_DisplayConfigSetDeviceInfo)(const DISPLAYCONFIG_DEVICE_INFO_HEADER *);
    typedef LONG (WINAPI *pfn_DisplayConfigGetDeviceInfo)(DISPLAYCONFIG_DEVICE_INFO_HEADER *);

    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    pfn_GetDisplayConfigBufferSizes get_sz = u32 ? (pfn_GetDisplayConfigBufferSizes)GetProcAddress(u32, "GetDisplayConfigBufferSizes") : NULL;
    pfn_QueryDisplayConfig          qdc    = u32 ? (pfn_QueryDisplayConfig)GetProcAddress(u32, "QueryDisplayConfig") : NULL;
    pfn_DisplayConfigSetDeviceInfo  set_di = u32 ? (pfn_DisplayConfigSetDeviceInfo)GetProcAddress(u32, "DisplayConfigSetDeviceInfo") : NULL;
    pfn_DisplayConfigGetDeviceInfo  get_di = u32 ? (pfn_DisplayConfigGetDeviceInfo)GetProcAddress(u32, "DisplayConfigGetDeviceInfo") : NULL;
    CHECK(get_sz && qdc && set_di && get_di, "user32 DisplayConfig exports missing");
    if (!get_sz || !qdc || !set_di || !get_di) return;

    UINT32 np = 0, nm = 0;
    if (get_sz(QDC_ONLY_ACTIVE_PATHS, &np, &nm) == ERROR_SUCCESS && np > 0 && nm > 0) {
        DISPLAYCONFIG_PATH_INFO *pi = (DISPLAYCONFIG_PATH_INFO *)calloc(np, sizeof(*pi));
        DISPLAYCONFIG_MODE_INFO *mi = (DISPLAYCONFIG_MODE_INFO *)calloc(nm, sizeof(*mi));
        if (pi && mi && qdc(QDC_ONLY_ACTIVE_PATHS, &np, pi, &nm, mi, NULL) == ERROR_SUCCESS && np > 0) {
            DISPLAYCONFIG_SET_TARGET_PERSISTENCE stp;
            memset(&stp, 0, sizeof(stp));
            stp.header.type = DISPLAYCONFIG_DEVICE_INFO_SET_TARGET_PERSISTENCE;
            stp.header.size = sizeof(stp);
            stp.header.adapterId = pi[0].targetInfo.adapterId;
            stp.header.id = pi[0].targetInfo.id;
            stp.bootPersistenceOn = 1;
            LONG r1 = set_di(&stp.header);
            CHECK(r1 == ERROR_SUCCESS, "DisplayConfigSetDeviceInfo(persist=1) failed: %ld", (long)r1);
            stp.bootPersistenceOn = 0;
            LONG r2 = set_di(&stp.header);
            CHECK(r2 == ERROR_SUCCESS, "DisplayConfigSetDeviceInfo(persist=0) failed: %ld", (long)r2);
        }
        free(pi);
        free(mi);
    }

    DEVMODEW dm;
    memset(&dm, 0, sizeof(dm));
    dm.dmSize = sizeof(dm);
    if (EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm)) {
        DWORD orig = dm.dmDisplayOrientation;
        dm.dmFields = DM_DISPLAYORIENTATION;
        dm.dmDisplayOrientation = DMDO_90;
        LONG rc1 = ChangeDisplaySettingsExW(NULL, &dm, NULL, CDS_TEST, NULL);
        CHECK(rc1 == DISP_CHANGE_SUCCESSFUL || rc1 == DISP_CHANGE_BADMODE || rc1 == DISP_CHANGE_RESTART,
              "ChangeDisplaySettingsExW(TEST) unexpected rc=%ld", (long)rc1);
        dm.dmDisplayOrientation = orig;
        ChangeDisplaySettingsExW(NULL, &dm, NULL, 0, NULL);
    }
}

/* 9. schannel: ctx_buf_shards[..].bufs insert/rehash/erase via EnumerateSecurityPackagesW + FreeContextBuffer */
static void test_schannel_ctx_bufs(void)
{
    typedef LONG (WINAPI *pfn_EnumerateSecurityPackagesW)(ULONG *, void **);
    typedef LONG (WINAPI *pfn_FreeContextBuffer)(void *);

    HMODULE sec = LoadLibraryW(L"secur32.dll");
    CHECK(sec != NULL, "LoadLibrary(secur32.dll) failed");
    if (!sec) return;
    pfn_EnumerateSecurityPackagesW enum_pkgs = (pfn_EnumerateSecurityPackagesW)GetProcAddress(sec, "EnumerateSecurityPackagesW");
    pfn_FreeContextBuffer          free_buf  = (pfn_FreeContextBuffer)GetProcAddress(sec, "FreeContextBuffer");
    CHECK(enum_pkgs && free_buf, "secur32 EnumerateSecurityPackagesW/FreeContextBuffer missing");
    if (!enum_pkgs || !free_buf) return;

    void *bufs[64];
    memset(bufs, 0, sizeof(bufs));
    for (int i = 0; i < 64; i++) {
        ULONG cnt = 0;
        LONG st = enum_pkgs(&cnt, &bufs[i]);
        CHECK(st == 0 && cnt > 0 && bufs[i] != NULL, "EnumerateSecurityPackagesW[%d] st=0x%lx cnt=%lu",
              i, (unsigned long)st, (unsigned long)cnt);
    }
    for (int i = 0; i < 64; i++) {
        if (bufs[i]) {
            LONG st = free_buf(bufs[i]);
            CHECK(st == 0, "FreeContextBuffer[%d] st=0x%lx", i, (unsigned long)st);
        }
    }
}

int main(void)
{
    test_rtl_hash_table();
    test_csr_capture_bufs();
    test_mpr_maps();
    test_propsheet_pages();
    test_ws2_sock_binds();
    test_threadpool_io_bindings();
    test_gdi_region_paint_caret();
    test_user32_display_maps();
    test_schannel_ctx_bufs();

    if (failures == 0) {
        printf("TEST_H50_P1_UNI8_HASH_A_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H50_P1_UNI8_HASH_A_1440 FAILED (%d failures)\n", failures);
    return 1;
}
