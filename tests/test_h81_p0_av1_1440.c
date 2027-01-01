/* Regression test for Bug Hunt 81 Domain 2 Part A:
 *   - H81-AV-01 (P0): menu.cpp (AppendMenuA, InsertMenuA, ModifyMenuA, GetMenuStringA)
 *   - H81-AV-02 (P0): file_path.cpp, kernel32_ext.cpp, p3_kernel_sat.cpp, crt_locale.cpp, msvcrt_file.cpp
 *   - H81-AV-04 (P1) + H81-LIM-01 #1 (P2): ws2_32_dns.cpp, ws2_32_ext.cpp (>64 lpiProtocols, Wah*, WSC*, WSAHtons/Ntohs, DNS/addrinfo)
 *   - H81-AV-05 (P1) + H81-LIM-01 #3 (P2): user32.cpp, user32_internal.h, user32_shell_legacy_ext.cpp, p3_kernel_sat.cpp (Wof*),
 *                                          crypt_int.h (fill_out pointer relocation & TOCTOU), crypt_asn1.cpp (CertStrToNameA/W)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <ws2spi.h>
#include <windows.h>
#include <tlhelp32.h>
#include <wincrypt.h>
#include <direct.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
static void *g_na_page;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- H81-AV-01: menu.cpp ---- */
static void test_menu_ansi(void *ro_page, void *na_page)
{
    HMENU m = CreatePopupMenu();
    CHECK(m != NULL, "CreatePopupMenu");
    if (!m) return;

    /* Invalid unmapped LPCSTR text must fail cleanly with ERROR_NOACCESS instead of SIGSEGV */
    SetLastError(0);
    BOOL ok = AppendMenuA(m, MF_STRING, 100, (LPCSTR)na_page);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "AppendMenuA(na_page) ok=%d err=%lu", ok, (unsigned long)GetLastError());

    SetLastError(0);
    ok = InsertMenuA(m, 0, MF_BYPOSITION | MF_STRING, 101, (LPCSTR)na_page);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "InsertMenuA(na_page) ok=%d err=%lu", ok, (unsigned long)GetLastError());

    ok = AppendMenuA(m, MF_STRING, 102, "HelloMenu");
    CHECK(ok, "AppendMenuA(valid) err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    ok = ModifyMenuA(m, 102, MF_BYCOMMAND | MF_STRING, 102, (LPCSTR)na_page);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "ModifyMenuA(na_page) ok=%d err=%lu", ok, (unsigned long)GetLastError());

    /* MF_SEPARATOR / MF_OWNERDRAW do not treat text as string */
    ok = AppendMenuA(m, MF_SEPARATOR, 0, (LPCSTR)na_page);
    CHECK(ok, "AppendMenuA(MF_SEPARATOR, na_page) err=%lu", (unsigned long)GetLastError());

    ok = InsertMenuA(m, 0, MF_BYPOSITION | MF_STRING, 103, "FirstItem");
    CHECK(ok, "InsertMenuA(valid) err=%lu", (unsigned long)GetLastError());

    ok = ModifyMenuA(m, 102, MF_BYCOMMAND | MF_STRING, 102, "UpdatedMenu");
    CHECK(ok, "ModifyMenuA(valid) err=%lu", (unsigned long)GetLastError());

    char abuf[64] = {0};
    int len = GetMenuStringA(m, 102, abuf, sizeof abuf, MF_BYCOMMAND);
    CHECK(len == 11 && strcmp(abuf, "UpdatedMenu") == 0, "GetMenuStringA len=%d '%s'", len, abuf);

    SetLastError(0);
    len = GetMenuStringA(m, 102, (LPSTR)ro_page, 64, MF_BYCOMMAND);
    CHECK(len == 0 && GetLastError() == ERROR_NOACCESS, "GetMenuStringA(ro_page) len=%d err=%lu", len, (unsigned long)GetLastError());

    SetLastError(0);
    HMENU lm = LoadMenuA(GetModuleHandleA(NULL), (LPCSTR)na_page);
    CHECK(lm == NULL && GetLastError() == ERROR_NOACCESS, "LoadMenuA(na_page) lm=%p err=%lu", (void *)lm, (unsigned long)GetLastError());

    DestroyMenu(m);
}

/* ---- H81-AV-02 & H81-AV-05 (file_path, kernel32_ext, p3_kernel_sat Wof*, crt_locale, msvcrt_file) ---- */
static void test_file_toolhelp_wof_crt(void *ro_page, void *na_page)
{
    WCHAR tmp_dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    WCHAR base[MAX_PATH];
    swprintf(base, MAX_PATH, L"%sh81_av1_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(base, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "CreateDirectoryW");

    WCHAR tpl[MAX_PATH], sub[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH], fbak[MAX_PATH], fcp[MAX_PATH], fmv[MAX_PATH], fhl[MAX_PATH];
    swprintf(tpl, MAX_PATH, L"%s\\tpl", base);
    swprintf(sub, MAX_PATH, L"%s\\sub", base);
    swprintf(f1, MAX_PATH, L"%s\\orig.txt", base);
    swprintf(f2, MAX_PATH, L"%s\\repl.txt", base);
    swprintf(fbak, MAX_PATH, L"%s\\orig.bak", base);
    swprintf(fcp, MAX_PATH, L"%s\\copy.txt", base);
    swprintf(fmv, MAX_PATH, L"%s\\move.txt", base);
    swprintf(fhl, MAX_PATH, L"%s\\hard.txt", base);

    CHECK(CreateDirectoryW(tpl, NULL), "CreateDirectoryW(tpl)");
    CHECK(CreateDirectoryExW(tpl, sub, NULL), "CreateDirectoryExW");

    HANDLE h = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW(f1)");
    DWORD wr = 0;
    if (h != INVALID_HANDLE_VALUE) { WriteFile(h, "OLD1", 4, &wr, NULL); CloseHandle(h); }
    h = CreateFileW(f2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW(f2)");
    if (h != INVALID_HANDLE_VALUE) { WriteFile(h, "NEW2", 4, &wr, NULL); CloseHandle(h); }

    CHECK(ReplaceFileW(f1, f2, fbak, 0, NULL, NULL), "ReplaceFileW err=%lu", (unsigned long)GetLastError());
    CHECK(GetFileAttributesW(fbak) != INVALID_FILE_ATTRIBUTES, "ReplaceFileW backup exists");
    CHECK(CopyFileW(f1, fcp, FALSE), "CopyFileW");
    CHECK(CopyFileExW(f1, fcp, NULL, NULL, NULL, 0), "CopyFileExW");
    CHECK(MoveFileExW(fcp, fmv, MOVEFILE_REPLACE_EXISTING), "MoveFileExW");
    CHECK(CreateHardLinkW(fhl, fmv, NULL), "CreateHardLinkW err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!CreateHardLinkA(NULL, "x", NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "CreateHardLinkA(NULL)");

    /* Toolhelp snapshot */
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPMODULE | TH32CS_SNAPTHREAD | TH32CS_SNAPHEAPLIST, 0);
    CHECK(snap != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot err=%lu", (unsigned long)GetLastError());
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe; pe.dwSize = sizeof pe;
        MODULEENTRY32W me; me.dwSize = sizeof me;
        HEAPLIST32 hl; hl.dwSize = sizeof hl;
        CHECK(Process32FirstW(snap, &pe), "Process32FirstW");
        CHECK(Module32FirstW(snap, &me), "Module32FirstW");
        CHECK(Heap32ListFirst(snap, &hl), "Heap32ListFirst");
        CloseHandle(snap);
    }

    /* Wof* APIs (wofutil.dll) */
    HMODULE hwof = LoadLibraryA("wofutil.dll");
    CHECK(hwof != NULL, "LoadLibrary(wofutil.dll)");
    if (hwof) {
        typedef HRESULT (WINAPI *fn_is_ext)(LPCWSTR, BOOL *, ULONG *, void *, ULONG *);
        typedef BOOL (WINAPI *fn_should)(LPCWSTR, ULONG *);
        typedef HRESULT (WINAPI *fn_enum)(LPCWSTR, ULONG, void *, void *);
        typedef HRESULT (WINAPI *fn_fenum)(LPCWSTR, ULONG, void *, void *);
        typedef HRESULT (WINAPI *fn_drv)(HANDLE, ULONG, ULONG *);
        typedef HRESULT (WINAPI *fn_wenum)(LPCWSTR, ULONGLONG, void *, void *);
        fn_is_ext pIsExt = (fn_is_ext)GetProcAddress(hwof, "WofIsExternalFile");
        fn_should pShould = (fn_should)GetProcAddress(hwof, "WofShouldCompressBinaries");
        fn_enum pEnum = (fn_enum)GetProcAddress(hwof, "WofEnumEntries");
        fn_fenum pFEnum = (fn_fenum)GetProcAddress(hwof, "WofFileEnumFiles");
        fn_drv pDrv = (fn_drv)GetProcAddress(hwof, "WofGetDriverVersion");
        fn_wenum pWEnum = (fn_wenum)GetProcAddress(hwof, "WofWimEnumFiles");
        CHECK(pIsExt && pShould && pEnum && pFEnum && pDrv && pWEnum, "Wof* exports");
        if (pIsExt) {
            BOOL ext = TRUE; ULONG prov = 99, bl = 16;
            HRESULT hr = pIsExt(f1, &ext, &prov, NULL, &bl);
            CHECK(hr == S_OK && !ext && prov == 0 && bl == 0, "WofIsExternalFile(valid) hr=0x%lx", (unsigned long)hr);
            hr = pIsExt(f1, (BOOL *)ro_page, &prov, NULL, &bl);
            CHECK(hr == E_POINTER, "WofIsExternalFile(ro is_ext) hr=0x%lx", (unsigned long)hr);
        }
        if (pShould) {
            ULONG alg = 77;
            CHECK(!pShould(L"C:\\", &alg) && alg == 0, "WofShouldCompressBinaries(valid)");
            CHECK(!pShould((LPCWSTR)na_page, &alg), "WofShouldCompressBinaries(na vol)");
            CHECK(!pShould(L"C:\\", (ULONG *)ro_page), "WofShouldCompressBinaries(ro alg)");
        }
        if (pEnum) {
            CHECK(pEnum((LPCWSTR)na_page, 2, (void *)(uintptr_t)0x1000, NULL) == E_INVALIDARG, "WofEnumEntries(na vol)");
            CHECK(pEnum(L"C:\\", 2, (void *)(uintptr_t)0x1000, NULL) == S_OK, "WofEnumEntries(valid)");
        }
        if (pFEnum) {
            CHECK(pFEnum((LPCWSTR)na_page, 0, (void *)(uintptr_t)0x1000, NULL) == E_INVALIDARG, "WofFileEnumFiles(na vol)");
        }
        if (pWEnum) {
            CHECK(pWEnum((LPCWSTR)na_page, 1, (void *)(uintptr_t)0x1000, NULL) == E_INVALIDARG, "WofWimEnumFiles(na vol)");
        }
        if (pDrv) {
            HANDLE hf = CreateFileW(f1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                ULONG ver = 0;
                CHECK(pDrv(hf, 2, &ver) == S_OK && ver == 1, "WofGetDriverVersion(valid)");
                CHECK(pDrv(hf, 2, (ULONG *)ro_page) == E_POINTER, "WofGetDriverVersion(ro)");
                CloseHandle(hf);
            }
        }
        FreeLibrary(hwof);
    }

    /* CRT locale & _chdir */
    _locale_t loc = _create_locale(LC_ALL, "C");
    CHECK(loc != NULL, "_create_locale(C)");
    if (loc) _free_locale(loc);
    char old_cwd[MAX_PATH];
    CHECK(_getcwd(old_cwd, sizeof old_cwd) != NULL, "_getcwd");
    CHECK(_chdir(old_cwd) == 0, "_chdir(old_cwd)");

    DeleteFileW(fhl); DeleteFileW(fmv); DeleteFileW(fbak); DeleteFileW(f1);
    RemoveDirectoryW(sub); RemoveDirectoryW(tpl); RemoveDirectoryW(base);
}

/* ---- H81-AV-04 & H81-LIM-01 #1: ws2_32_dns.cpp, ws2_32_ext.cpp ---- */
static void test_winsock(void *ro_page, void *na_page)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(s != INVALID_SOCKET, "socket()");
    if (s != INVALID_SOCKET) {
        u_short out = 0;
        CHECK(WSAHtons(s, 0x1234, &out) == 0 && out == 0x3412, "WSAHtons valid out=0x%x", out);
        CHECK(WSANtohs(s, 0x3412, &out) == 0 && out == 0x1234, "WSANtohs valid out=0x%x", out);
        WSASetLastError(0);
        CHECK(WSAHtons(s, 0x1234, (u_short *)ro_page) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSAHtons(ro)");
        WSASetLastError(0);
        CHECK(WSANtohs(s, 0x1234, (u_short *)na_page) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSANtohs(na)");
        closesocket(s);
    }

    /* getnameinfo / GetNameInfoW (exercises host-stack buffers inside tt_getnameinfo on i386!) */
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_port = htons(80);
    sin.sin_addr.s_addr = htonl(0x7F000001u);
    char host[NI_MAXHOST], serv[NI_MAXSERV];
    CHECK(getnameinfo((struct sockaddr *)&sin, sizeof sin, host, sizeof host, serv, sizeof serv, NI_NUMERICHOST | NI_NUMERICSERV) == 0 &&
          strcmp(host, "127.0.0.1") == 0 && strcmp(serv, "80") == 0, "getnameinfo valid host='%s' serv='%s'", host, serv);
    CHECK(getnameinfo((struct sockaddr *)na_page, sizeof sin, host, sizeof host, NULL, 0, NI_NUMERICHOST) == WSAEFAULT, "getnameinfo(na sa)");
    CHECK(getnameinfo((struct sockaddr *)&sin, sizeof sin, (char *)ro_page, 64, NULL, 0, NI_NUMERICHOST) == WSAEFAULT, "getnameinfo(ro host)");

    WCHAR whost[NI_MAXHOST], wserv[NI_MAXSERV];
    CHECK(GetNameInfoW((struct sockaddr *)&sin, sizeof sin, whost, NI_MAXHOST, wserv, NI_MAXSERV, NI_NUMERICHOST | NI_NUMERICSERV) == 0 &&
          wcscmp(whost, L"127.0.0.1") == 0 && wcscmp(wserv, L"80") == 0, "GetNameInfoW valid");

    /* gethostname / GetHostNameW / inet_ntop / InetNtopW */
    char hna[256] = {0};
    WCHAR hnw[256] = {0};
    CHECK(gethostname(hna, sizeof hna) == 0 && hna[0] != 0, "gethostname valid");
    CHECK(gethostname((char *)ro_page, 256) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "gethostname(ro)");
    HMODULE hws = GetModuleHandleA("ws2_32.dll");
    typedef int (WINAPI *fn_ghnw)(PWSTR, int);
    fn_ghnw pGetHostNameW = hws ? (fn_ghnw)GetProcAddress(hws, "GetHostNameW") : NULL;
    if (pGetHostNameW) {
        CHECK(pGetHostNameW(hnw, 256) == 0 && hnw[0] != 0, "GetHostNameW valid");
        CHECK(pGetHostNameW((PWSTR)ro_page, 256) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "GetHostNameW(ro)");
    }

    char ipbuf[64] = {0};
    WCHAR wipbuf[64] = {0};
    typedef PCSTR (WINAPI *fn_ntop)(INT, const void *, PSTR, size_t);
    typedef PCWSTR (WINAPI *fn_ntopw)(INT, const void *, PWSTR, size_t);
    fn_ntop pNtop = hws ? (fn_ntop)GetProcAddress(hws, "inet_ntop") : NULL;
    fn_ntopw pNtopW = hws ? (fn_ntopw)GetProcAddress(hws, "InetNtopW") : NULL;
    if (pNtop) {
        CHECK(pNtop(AF_INET, &sin.sin_addr, ipbuf, sizeof ipbuf) != NULL && strcmp(ipbuf, "127.0.0.1") == 0, "inet_ntop valid");
        CHECK(pNtop(AF_INET, na_page, ipbuf, sizeof ipbuf) == NULL, "inet_ntop(na src)");
        CHECK(pNtop(AF_INET, &sin.sin_addr, (PSTR)ro_page, 64) == NULL, "inet_ntop(ro dst)");
    }
    if (pNtopW) {
        CHECK(pNtopW(AF_INET, &sin.sin_addr, wipbuf, 64) != NULL && wcscmp(wipbuf, L"127.0.0.1") == 0, "InetNtopW valid");
        CHECK(pNtopW(AF_INET, &sin.sin_addr, (PWSTR)ro_page, 64) == NULL, "InetNtopW(ro dst)");
    }

    /* GetAddrInfoExW / GetAddrInfoExA / GetAddrInfoExOverlappedResult */
    ADDRINFOEXW *resw = NULL;
    CHECK(GetAddrInfoExW(L"127.0.0.1", L"80", NS_DNS, NULL, NULL, &resw, NULL, NULL, NULL, NULL) == 0 && resw != NULL, "GetAddrInfoExW(valid)");
    if (resw) FreeAddrInfoExW(resw);
    CHECK(GetAddrInfoExW(L"127.0.0.1", L"80", NS_DNS, NULL, NULL, (ADDRINFOEXW **)ro_page, NULL, NULL, NULL, NULL) == WSAEFAULT, "GetAddrInfoExW(ro res)");
    CHECK(GetAddrInfoExW(L"127.0.0.1", L"80", NS_DNS, NULL, (const ADDRINFOEXW *)na_page, &resw, NULL, NULL, NULL, NULL) == WSAEFAULT, "GetAddrInfoExW(na hints)");

    ADDRINFOEXA *resa = NULL;
    CHECK(GetAddrInfoExA("127.0.0.1", "80", NS_DNS, NULL, NULL, &resa, NULL, NULL, NULL, NULL) == 0 && resa != NULL, "GetAddrInfoExA(valid)");
    if (resa) FreeAddrInfoExW((ADDRINFOEXW *)resa);
    CHECK(GetAddrInfoExA("127.0.0.1", "80", NS_DNS, NULL, NULL, (ADDRINFOEXA **)ro_page, NULL, NULL, NULL, NULL) == WSAEFAULT, "GetAddrInfoExA(ro res)");

    typedef int (WINAPI *fn_gai_ov)(LPOVERLAPPED);
    fn_gai_ov pGaiOv = hws ? (fn_gai_ov)GetProcAddress(hws, "GetAddrInfoExOverlappedResult") : NULL;
    if (pGaiOv) {
        CHECK(pGaiOv((LPOVERLAPPED)na_page) == WSAEFAULT, "GetAddrInfoExOverlappedResult(na)");
    }

    /* H81-LIM-01 #1: WSAEnumProtocolsW with >64 entries in lpiProtocols (TCP at index 80) */
    int want[82];
    for (int i = 0; i < 80; i++) want[i] = 900 + i; /* unmatched protocol IDs */
    want[80] = IPPROTO_TCP;
    want[81] = 0;
    WSAPROTOCOL_INFOW pbuf[8];
    DWORD plen = sizeof pbuf;
    int cnt = WSAEnumProtocolsW(want, pbuf, &plen);
    CHECK(cnt >= 2, "WSAEnumProtocolsW(>64 protos, TCP@80) cnt=%d err=%d", cnt, WSAGetLastError());
    for (int i = 0; i < cnt; i++)
        CHECK(pbuf[i].iProtocol == IPPROTO_TCP, "WSAEnumProtocolsW[%d].iProtocol=%d", i, pbuf[i].iProtocol);

    /* WSCEnumProtocols + WSCGetProviderPath */
    int wsc_err = 0;
    plen = sizeof pbuf;
    cnt = WSCEnumProtocols(want, pbuf, &plen, &wsc_err);
    CHECK(cnt >= 2, "WSCEnumProtocols(>64 protos) cnt=%d err=%d", cnt, wsc_err);
    plen = sizeof pbuf;
    CHECK(WSCEnumProtocols((int *)na_page, pbuf, &plen, &wsc_err) == SOCKET_ERROR && wsc_err == WSAEFAULT, "WSCEnumProtocols(na want)");

    GUID msafd = { 0xE70F1AA0, 0xAB8B, 0x11CF, { 0x8C, 0xA3, 0x00, 0x80, 0x5F, 0x48, 0xA1, 0x92 } };
    WCHAR ppath[128] = {0};
    int pplen = 128;
    CHECK(WSCGetProviderPath(&msafd, ppath, &pplen, &wsc_err) == 0 && ppath[0] != 0, "WSCGetProviderPath(valid) err=%d", wsc_err);
    pplen = 128;
    CHECK(WSCGetProviderPath((GUID *)na_page, ppath, &pplen, &wsc_err) == SOCKET_ERROR && wsc_err == WSAEFAULT, "WSCGetProviderPath(na id)");
    pplen = 128;
    CHECK(WSCGetProviderPath(&msafd, (WCHAR *)ro_page, &pplen, &wsc_err) == SOCKET_ERROR && wsc_err == WSAEFAULT, "WSCGetProviderPath(ro path)");

    /* Wah* (ws2help.dll) */
    HMODULE hwah = LoadLibraryA("ws2help.dll");
    if (hwah) {
        typedef DWORD (WINAPI *fn_wah_create)(void **);
        typedef DWORD (WINAPI *fn_wah_destroy)(void *);
        typedef void *(WINAPI *fn_wah_ins)(void *, void *);
        typedef DWORD (WINAPI *fn_wah_rem)(void *, void *);
        fn_wah_create pCreate = (fn_wah_create)GetProcAddress(hwah, "WahCreateHandleContextTable");
        fn_wah_destroy pDestroy = (fn_wah_destroy)GetProcAddress(hwah, "WahDestroyHandleContextTable");
        fn_wah_ins pIns = (fn_wah_ins)GetProcAddress(hwah, "WahInsertHandleContext");
        fn_wah_rem pRem = (fn_wah_rem)GetProcAddress(hwah, "WahRemoveHandleContext");
        if (pCreate && pDestroy && pIns && pRem) {
            void *tbl = NULL;
            CHECK(pCreate(&tbl) == 0 && tbl != NULL, "WahCreateHandleContextTable");
            if (tbl) {
                struct { HANDLE Handle; LONG RefCount; } ctx = { (HANDLE)(uintptr_t)0x1234, 1 };
                CHECK(pIns(tbl, na_page) == NULL, "WahInsertHandleContext(na)");
                CHECK(pIns(tbl, &ctx) == &ctx, "WahInsertHandleContext(valid)");
                CHECK(pRem(tbl, na_page) == WSAEINVAL, "WahRemoveHandleContext(na)");
                CHECK(pRem(tbl, &ctx) == 0, "WahRemoveHandleContext(valid)");
                CHECK(pDestroy(tbl) == 0, "WahDestroyHandleContextTable");
            }
        }
        FreeLibrary(hwah);
    }

    WSACleanup();
}

/* ---- H81-AV-05: user32.cpp, user32_internal.h, user32_shell_legacy_ext.cpp ---- */
static LRESULT CALLBACK test_dlg_wndproc_w(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_GETDLGCODE && lp && (void *)lp != g_na_page) {
        const MSG *m = (const MSG *)lp;
        if (m->message == WM_CHAR) return (LRESULT)m->wParam;
    }
    return DefWindowProcW(hw, msg, wp, lp);
}

static void test_user32(void *ro_page, void *na_page)
{
    /* GetClassNameW on desktop pseudo-window */
    HWND desk = GetDesktopWindow();
    WCHAR cname[32] = {0};
    int clen = GetClassNameW(desk, cname, 32);
    CHECK(clen == 6 && wcscmp(cname, L"#32769") == 0, "GetClassNameW(desktop) len=%d", clen);
    SetLastError(0);
    clen = GetClassNameW(desk, (LPWSTR)ro_page, 32);
    CHECK(clen == 0 && GetLastError() == ERROR_NOACCESS, "GetClassNameW(desktop, ro) len=%d err=%lu", clen, (unsigned long)GetLastError());

    /* RegisterClass* / GetClassInfo* */
    SetLastError(0);
    CHECK(RegisterClassExW((const WNDCLASSEXW *)na_page) == 0 && GetLastError() == ERROR_NOACCESS, "RegisterClassExW(na)");
    SetLastError(0);
    CHECK(RegisterClassA((const WNDCLASSA *)na_page) == 0 && GetLastError() == ERROR_NOACCESS, "RegisterClassA(na)");

    HINSTANCE hi = GetModuleHandleW(NULL);
    WNDCLASSEXW wce;
    memset(&wce, 0, sizeof wce);
    wce.cbSize = sizeof wce;
    wce.lpfnWndProc = test_dlg_wndproc_w;
    wce.hInstance = hi;
    wce.lpszClassName = L"H81Av1ClsW";
    ATOM at = RegisterClassExW(&wce);
    CHECK(at != 0, "RegisterClassExW(valid)");

    WNDCLASSEXW outex;
    memset(&outex, 0, sizeof outex);
    outex.cbSize = sizeof outex;
    CHECK(GetClassInfoExW(hi, L"H81Av1ClsW", &outex) != 0 && outex.lpfnWndProc == test_dlg_wndproc_w, "GetClassInfoExW(valid)");
    SetLastError(0);
    CHECK(!GetClassInfoExW(hi, L"H81Av1ClsW", (WNDCLASSEXW *)ro_page) && GetLastError() == ERROR_NOACCESS, "GetClassInfoExW(ro)");

    WNDCLASSW outw;
    memset(&outw, 0, sizeof outw);
    CHECK(GetClassInfoW(hi, L"H81Av1ClsW", &outw) != 0 && outw.lpfnWndProc == test_dlg_wndproc_w, "GetClassInfoW(valid)");
    SetLastError(0);
    CHECK(!GetClassInfoW(hi, L"H81Av1ClsW", (WNDCLASSW *)ro_page) && GetLastError() == ERROR_NOACCESS, "GetClassInfoW(ro)");

    WNDCLASSA outa;
    memset(&outa, 0, sizeof outa);
    CHECK(GetClassInfoA(hi, "H81Av1ClsW", &outa) != 0, "GetClassInfoA(valid)");
    SetLastError(0);
    CHECK(!GetClassInfoA(hi, "H81Av1ClsW", (WNDCLASSA *)ro_page) && GetLastError() == ERROR_NOACCESS, "GetClassInfoA(ro)");

    /* padded_border via SM_CXPADDEDBORDER */
    (void)GetSystemMetrics(SM_CXPADDEDBORDER);

    /* WM_GETDLGCODE ANSI->Unicode translation & LB_GETTEXT ro buffer (user32_internal.h) */
    HWND hw = CreateWindowExW(0, L"H81Av1ClsW", L"t", 0, 0, 0, 20, 20, NULL, NULL, hi, NULL);
    CHECK(hw != NULL, "CreateWindowExW(H81Av1ClsW)");
    if (hw) {
        MSG m;
        memset(&m, 0, sizeof m);
        m.hwnd = hw;
        m.message = WM_CHAR;
        m.wParam = 'A';
        LRESULT r = SendMessageA(hw, WM_GETDLGCODE, 'A', (LPARAM)&m);
        CHECK(r == 'A', "SendMessageA(WM_GETDLGCODE, valid MSG) r=%ld", (long)r);
        r = SendMessageA(hw, WM_GETDLGCODE, 'A', (LPARAM)na_page);
        CHECK(r == 0, "SendMessageA(WM_GETDLGCODE, na_page) r=%ld", (long)r);
        DestroyWindow(hw);
    }

    HWND lb = CreateWindowExW(0, L"LISTBOX", L"", LBS_HASSTRINGS, 0, 0, 50, 50, NULL, NULL, hi, NULL);
    if (lb) {
        SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"ItemZero");
        char lbuf[32] = {0};
        LRESULT r = SendMessageA(lb, LB_GETTEXT, 0, (LPARAM)lbuf);
        CHECK(r == 8 && strcmp(lbuf, "ItemZero") == 0, "SendMessageA(LB_GETTEXT) r=%ld '%s'", (long)r, lbuf);
        r = SendMessageA(lb, LB_GETTEXT, 0, (LPARAM)ro_page);
        CHECK(r == LB_ERR, "SendMessageA(LB_GETTEXT, ro) r=%ld", (long)r);
        DestroyWindow(lb);
    }

    /* TranslateMessageEx (user32_shell_legacy_ext.cpp) */
    HMODULE hu32 = GetModuleHandleA("user32.dll");
    typedef BOOL (WINAPI *fn_tme)(const MSG *, UINT);
    fn_tme pTME = hu32 ? (fn_tme)GetProcAddress(hu32, "TranslateMessageEx") : NULL;
    if (pTME) {
        MSG m; memset(&m, 0, sizeof m); m.message = WM_NULL;
        (void)pTME(&m, 0);
        SetLastError(0);
        CHECK(!pTME((const MSG *)na_page, 0) && GetLastError() == ERROR_NOACCESS, "TranslateMessageEx(na) err=%lu", (unsigned long)GetLastError());
    }

    UnregisterClassW(L"H81Av1ClsW", hi);
}

/* ---- H81-AV-05: crypt_int.h (fill_out) & crypt_asn1.cpp (CertStrToNameA/W) ---- */
static void test_crypto(void *ro_page, void *na_page)
{
    /* CertStrToNameA / W */
    BYTE der[256];
    DWORD dlen = sizeof der;
    const char *err_a = (const char *)(uintptr_t)0x1;
    CHECK(CertStrToNameA(X509_ASN_ENCODING, "CN=TestH81", CERT_X500_NAME_STR, NULL, der, &dlen, &err_a) && dlen > 0 && err_a == NULL,
          "CertStrToNameA(valid) dlen=%lu", (unsigned long)dlen);

    dlen = sizeof der;
    err_a = NULL;
    CHECK(!CertStrToNameA(X509_ASN_ENCODING, "CN=Ok,BADKEY", CERT_X500_NAME_STR, NULL, der, &dlen, &err_a) && err_a != NULL,
          "CertStrToNameA(invalid) err_a=%p", (const void *)err_a);

    SetLastError(0);
    dlen = sizeof der;
    CHECK(!CertStrToNameA(X509_ASN_ENCODING, "CN=TestH81", CERT_X500_NAME_STR, NULL, der, &dlen, (const char **)ro_page) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "CertStrToNameA(ro err) err=%lu", (unsigned long)GetLastError());

    CHECK(!CertStrToNameA(X509_ASN_ENCODING, NULL, CERT_X500_NAME_STR, NULL, der, (DWORD *)ro_page, NULL), "CertStrToNameA(NULL, ro len)");

    /* fill_out (crypt_int.h) via CertGetEnhancedKeyUsage: size query, ERROR_MORE_DATA, full fill + pointer relocation check! */
    HCRYPTPROV hprov = 0;
    CHECK(CryptAcquireContextW(&hprov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT), "CryptAcquireContextW");
    if (hprov) {
        HCRYPTKEY hkey = 0;
        CHECK(CryptGenKey(hprov, AT_SIGNATURE, 0x04000000u /* 1024-bit */, &hkey), "CryptGenKey");
        if (hkey) {
            /* CryptExportPublicKeyInfo calls fill_out(info, len, ...) with SPKI containing embedded pszObjId & pbData! */
            DWORD need = 0;
            CHECK(CryptExportPublicKeyInfo(hprov, AT_SIGNATURE, X509_ASN_ENCODING, NULL, &need) && need > sizeof(CERT_PUBLIC_KEY_INFO),
                  "CryptExportPublicKeyInfo(size) need=%lu", (unsigned long)need);
            DWORD tiny = 4;
            SetLastError(0);
            BYTE small_buf[16];
            CHECK(!CryptExportPublicKeyInfo(hprov, AT_SIGNATURE, X509_ASN_ENCODING, (CERT_PUBLIC_KEY_INFO *)small_buf, &tiny) &&
                  GetLastError() == ERROR_MORE_DATA && tiny == need,
                  "CryptExportPublicKeyInfo(MORE_DATA) tiny=%lu err=%lu", (unsigned long)tiny, (unsigned long)GetLastError());

            BYTE *buf = (BYTE *)malloc(need + 64);
            CHECK(buf != NULL, "malloc(spki)");
            if (buf) {
                DWORD got = need + 64;
                CHECK(CryptExportPublicKeyInfo(hprov, AT_SIGNATURE, X509_ASN_ENCODING, (CERT_PUBLIC_KEY_INFO *)buf, &got) && got == need,
                      "CryptExportPublicKeyInfo(fill) got=%lu need=%lu", (unsigned long)got, (unsigned long)need);
                CERT_PUBLIC_KEY_INFO *spki = (CERT_PUBLIC_KEY_INFO *)buf;
                uintptr_t base = (uintptr_t)buf, end = base + need;
                CHECK((uintptr_t)spki->Algorithm.pszObjId >= base && (uintptr_t)spki->Algorithm.pszObjId < end &&
                      strcmp(spki->Algorithm.pszObjId, "1.2.840.113549.1.1.1") == 0,
                      "fill_out relocated pszObjId='%s'", spki->Algorithm.pszObjId ? spki->Algorithm.pszObjId : "(null)");
                CHECK(spki->PublicKey.cbData > 0 &&
                      (uintptr_t)spki->PublicKey.pbData >= base && (uintptr_t)spki->PublicKey.pbData + spki->PublicKey.cbData <= end,
                      "fill_out relocated PublicKey.pbData cb=%lu", (unsigned long)spki->PublicKey.cbData);
                free(buf);
            }

            /* Fault-safe checks on ro_page/na_page */
            DWORD bad_cap = need + 64;
            SetLastError(0);
            CHECK(!CryptExportPublicKeyInfo(hprov, AT_SIGNATURE, X509_ASN_ENCODING, (CERT_PUBLIC_KEY_INFO *)ro_page, &bad_cap),
                  "CryptExportPublicKeyInfo(ro buf)");
            CHECK(!CryptExportPublicKeyInfo(hprov, AT_SIGNATURE, X509_ASN_ENCODING, NULL, (DWORD *)ro_page),
                  "CryptExportPublicKeyInfo(ro len)");
            CHECK(!CryptExportPublicKeyInfo(hprov, AT_SIGNATURE, X509_ASN_ENCODING, (CERT_PUBLIC_KEY_INFO *)na_page, &bad_cap),
                  "CryptExportPublicKeyInfo(na buf)");

            CryptDestroyKey(hkey);
        }
        CryptReleaseContext(hprov, 0);
    }
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_na_page = na_page;
    DWORD old_prot = 0;
    CHECK(ro_page && na_page && VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualAlloc/Protect guard pages");
    if (!ro_page || !na_page) return 1;

    test_menu_ansi(ro_page, na_page);
    test_file_toolhelp_wof_crt(ro_page, na_page);
    test_winsock(ro_page, na_page);
    test_user32(ro_page, na_page);
    test_crypto(ro_page, na_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);
    if (g_fail) {
        fprintf(stderr, "TEST_H81_P0_AV1_1440 FAILED (%d checks)\n", g_fail);
        return 1;
    }
    printf("TEST_H81_P0_AV1_1440 OK\n");
    return 0;
}
