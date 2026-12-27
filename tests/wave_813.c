/* Wave 813 regression test: return values, error codes and message order as Windows 10.0.26100's oracle (pass 9)
 * records them. Window messages, GDI, COM, loader and activation contexts, sockets, NTLM, IDN. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#define SECURITY_WIN32
#include <secext.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
/* e returns r and leaves the error code err (0xdeadbeef: untouched) */
#define CHECK_ERR(e, r, err) do { SetLastError(0xdeadbeef); CHECK((e) == (r)); if (GetLastError() != (err)) { fprintf(stderr, "FAIL line %d: %s: error %#lx, want %#lx\n", __LINE__, #e, GetLastError(), (DWORD)(err)); fails++; } } while (0)
#define PROC(dll, f) __typeof__(f) *p##f = (__typeof__(f) *)(void *)GetProcAddress(LoadLibraryA(dll), #f)

/* ---- windows */
static int changing, changed;
static UINT changed_flags;
static BOOL refuse;
static char order[16];
static LRESULT CALLBACK wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    size_t n = strlen(order);
    if (m == WM_WINDOWPOSCHANGING) { changing++; if (refuse) ((WINDOWPOS *)l)->flags &= ~SWP_SHOWWINDOW; }
    if (m == WM_WINDOWPOSCHANGED) { changed++; changed_flags = ((WINDOWPOS *)l)->flags; }
    if (n < 12 && (m == WM_DESTROY || m == WM_NCDESTROY)) {
        order[n] = m == WM_DESTROY ? 'd' : 'n'; order[n + 1] = GetWindowLongPtrA(h, GWL_STYLE) & WS_CHILD ? 'c' : 'p'; order[n + 2] = 0;
    }
    return DefWindowProcA(h, m, w, l);
}
static LRESULT CALLBACK cbt(int c, WPARAM w, LPARAM l) { return CallNextHookEx(NULL, c, w, l); }
static void test_windows(void)
{
    WNDCLASSA wc = { .lpfnWndProc = wndproc, .hInstance = GetModuleHandleA(NULL), .lpszClassName = "W813" };
    ATOM atom = RegisterClassA(&wc);
    WNDCLASSEXA ca = { sizeof ca }; WNDCLASSEXW cw = { sizeof cw };
    CHECK(atom && GetClassInfoExA(wc.hInstance, "W813", &ca) == atom && GetClassInfoExW(wc.hInstance, L"W813", &cw) == atom);
    HWND p, c;   /* a top-level window clears the error, a child leaves it */
    CHECK_ERR((p = CreateWindowA("W813", "", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, wc.hInstance, NULL)) != NULL, TRUE, 0);
    CHECK_ERR((c = CreateWindowA("W813", "", WS_CHILD | WS_VISIBLE, 0, 0, 20, 10, p, NULL, wc.hInstance, NULL)) != NULL, TRUE, 0xdeadbeef);
    refuse = TRUE; CHECK(ShowWindow(p, SW_SHOW) == 0 && !IsWindowVisible(p)); refuse = FALSE;   /* the program takes SWP_SHOWWINDOW out */
    changing = changed = 0;
    CHECK(ShowWindow(p, SW_SHOW) == 0 && IsWindowVisible(p) && changing && changed && (changed_flags & SWP_SHOWWINDOW));
    changed = 0;
    CHECK(ShowWindow(p, SW_SHOW) == 0x18 && !changed);
    CHECK(ShowWindow(p, SW_HIDE) == 0x18 && !IsWindowVisible(p) && changed && (changed_flags & SWP_HIDEWINDOW));
    changing = changed = 0;
    CHECK(SetWindowPos(p, NULL, 5, 5, 210, 110, SWP_NOSENDCHANGING | SWP_NOZORDER | SWP_NOACTIVATE) && !changing && changed);
    CHECK(SetWindowPos(p, NULL, 6, 6, 220, 120, SWP_NOZORDER | SWP_NOACTIVATE) && changing);
    CHECK_ERR(GetPropW(p, L"none"), NULL, ERROR_FILE_NOT_FOUND);
    CHECK_ERR(RemovePropW(p, L"none"), NULL, ERROR_FILE_NOT_FOUND);
    CHECK_ERR(GetPropW(p, (LPCWSTR)(ULONG_PTR)0x1234), NULL, 0xdeadbeef);   /* no atom lookup, no error */
    CHECK_ERR(SetCapture((HWND)0xbad0), NULL, ERROR_INVALID_WINDOW_HANDLE);
    CHECK_ERR(RegisterWindowMessageW(L""), 0, 0xdeadbeef);
    UINT (WINAPI *gdw)(HWND) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "GetDpiForWindow");
    CHECK_ERR(gdw((HWND)0xbad0), 0, ERROR_INVALID_PARAMETER);
    CHECK_ERR(SetClipboardData(CF_TEXT, NULL), NULL, ERROR_CLIPBOARD_NOT_OPEN);
    CHECK(OpenClipboard(p) && EmptyClipboard() && CloseClipboard());
    CHECK_ERR(SetClipboardData(CF_TEXT, NULL), NULL, ERROR_CLIPBOARD_NOT_OPEN);   /* the owner too */
    HHOOK hk;
    CHECK_ERR((hk = SetWindowsHookExA(WH_CBT, cbt, NULL, GetCurrentThreadId())) != NULL, TRUE, 0xdeadbeef);
    UnhookWindowsHookEx(hk);
    order[0] = 0;
    CHECK(DestroyWindow(p) && !IsWindow(c));
    if (strcmp(order, "dpdcncnp")) { fprintf(stderr, "FAIL destroy order %s\n", order); fails++; }
}

/* ---- GDI */
static void test_gdi(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi = { { sizeof bi.bmiHeader, 64, -64, 1, 32 } };
    HBITMAP bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, NULL, NULL, 0);
    HRGN a = CreateRectRgn(0, 0, 20, 20), b = CreateRectRgn(0, 0, 0, 0);
    RECT r;
    CHECK(bmp && SelectObject(dc, bmp));
    CHECK(SelectClipRgn(dc, a) == SIMPLEREGION && IntersectClipRect(dc, 5, 5, 25, 25) == COMPLEXREGION && GetClipBox(dc, &r) == SIMPLEREGION);
    CHECK(r.left == 5 && r.top == 5 && r.right == 20 && r.bottom == 20);
    CHECK(IntersectClipRect(dc, 50, 50, 60, 60) == COMPLEXREGION);
    DWORD err = sizeof(void *) == 8 ? ERROR_INVALID_PARAMETER : 0xdeadbeef;   /* WOW64 leaves it alone */
    CHECK_ERR(CombineRgn(b, a, a, 99), 0, err);
    CHECK_ERR(RestoreDC(dc, 99), FALSE, err);
    CHECK_ERR(RestoreDC(NULL, -1), FALSE, ERROR_INVALID_HANDLE);
    CHECK(SaveDC(dc) == 1 && RestoreDC(dc, -1));
    bi.bmiHeader.biWidth = 0;
    CHECK_ERR(CreateDIBSection(dc, &bi, DIB_RGB_COLORS, NULL, NULL, 0), NULL, 0xdeadbeef);
    DeleteDC(dc); DeleteObject(bmp); DeleteObject(a); DeleteObject(b);
}

/* ---- COM */
static void test_com(void)
{
    PROC("ole32.dll", CoInitializeEx); PROC("ole32.dll", CoUninitialize); PROC("ole32.dll", CoGetMalloc);
    IMalloc *m = (IMalloc *)1;
    CHECK(pCoInitializeEx((void *)1, COINIT_MULTITHREADED) == E_INVALIDARG);
    CHECK(pCoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK);
    CHECK(pCoInitializeEx((void *)1, COINIT_MULTITHREADED) == E_INVALIDARG);   /* before RPC_E_CHANGED_MODE */
    CHECK(pCoInitializeEx(NULL, COINIT_MULTITHREADED) == RPC_E_CHANGED_MODE);
    CHECK(pCoGetMalloc(0, &m) == E_INVALIDARG && !m && pCoGetMalloc(2, NULL) == E_INVALIDARG);
    CHECK(pCoGetMalloc(1, &m) == S_OK && m && pCoGetMalloc(1, NULL) == E_INVALIDARG);
    pCoUninitialize();
    PROC("ole32.dll", CoInitialize);
    CHECK(pCoInitialize((void *)1) == E_INVALIDARG);   /* the reserved pointer (an IMalloc once) has to be NULL (Windows 11, wave_813:106) */
    CHECK(pCoInitialize(NULL) == S_OK);                /* and no apartment was entered */
    pCoUninitialize();
}

/* ---- loader */
static HANDLE actctx(const char *xml)
{
    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof dir, dir);
    snprintf(path, sizeof path, "%sw813.manifest", dir);
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, xml, (DWORD)strlen(xml), &n, NULL) && CloseHandle(f));
    ACTCTXA a = { .cbSize = sizeof a, .lpSource = path };
    SetLastError(0xdeadbeef);
    HANDLE h = CreateActCtxA(&a);
    DWORD err = GetLastError();
    DeleteFileA(path);
    SetLastError(err);
    return h;
}
static void test_loader(void)
{
    CHECK(actctx("<assembly><not closed") == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SXS_CANT_GEN_ACTCTX);
    HANDLE h = actctx("<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"></assembly>");
    CHECK(h != INVALID_HANDLE_VALUE);
    ReleaseActCtx(h);
    h = actctx("\r\n <assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"></assembly>\r\n ");   /* padding */
    CHECK(h != INVALID_HANDLE_VALUE);
    ReleaseActCtx(h);
    /* padding before an XML declaration: the trimmed text is kept, later queries parse it again */
    h = actctx("\r\n <?xml version=\"1.0\"?><assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">"
               "<security><requestedPrivileges><requestedExecutionLevel level=\"requireAdministrator\"/></requestedPrivileges></security></trustInfo></assembly>\r\n ");
    ACTIVATION_CONTEXT_RUN_LEVEL_INFORMATION rl = { 0 };
    CHECK(h != INVALID_HANDLE_VALUE && QueryActCtxW(0, h, NULL, RunlevelInformationInActivationContext, &rl, sizeof rl, NULL)
          && rl.RunLevel == ACTCTX_RUN_LEVEL_REQUIRE_ADMIN);
    ReleaseActCtx(h);
    PROC("kernel32.dll", AddDllDirectory); PROC("kernel32.dll", RemoveDllDirectory);
    CHECK_ERR(pAddDllDirectory(L""), NULL, ERROR_INVALID_PARAMETER);
    CHECK_ERR(pAddDllDirectory(L"rel\\dir"), NULL, ERROR_INVALID_PARAMETER);
    CHECK_ERR(pAddDllDirectory(L"C:rel"), NULL, ERROR_INVALID_PARAMETER);
    DLL_DIRECTORY_COOKIE k = pAddDllDirectory(L"C:\\windows");
    CHECK(k && pRemoveDllDirectory(k));
    CHECK(SetDllDirectoryW(L"rel") && SetDllDirectoryW(NULL));   /* takes a relative one */
    HMODULE m = GetModuleHandleA("kernel32.dll");
    HMODULE d = LoadLibraryExA("kernel32.dll", NULL, LOAD_LIBRARY_AS_DATAFILE), i = LoadLibraryExA("kernel32.dll", NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    CHECK(d == m && i == m && GetProcAddress(d, "Sleep"));
    CHECK(FreeLibrary(d) && FreeLibrary(i) && GetModuleHandleA("kernel32.dll") == m);
    CHECK((d = LoadLibraryExA("kernel32.dll", NULL, 0x100 /* SEARCH_DLL_LOAD_DIR */)) == m);
    FreeLibrary(d);
    CHECK_ERR(LoadLibraryExA("w813_none.dll", NULL, 0x100), NULL, ERROR_INVALID_PARAMETER);
    CHECK_ERR(LoadLibraryExA("rel\\kernel32.dll", NULL, 0x100), NULL, ERROR_INVALID_PARAMETER);
    WCHAR buf[MAX_PATH], *part;
    CHECK_ERR(SearchPathW(NULL, L"kernel32.dll", NULL, MAX_PATH, buf, &part) != 0, TRUE, 0xdeadbeef);
    CHECK_ERR(SearchPathW(NULL, L"w813_none.dll", NULL, MAX_PATH, buf, &part), 0, ERROR_FILE_NOT_FOUND);
}

/* ---- sockets, NTLM, names */
typedef struct { ULONG cb, type; void *p; } secbuf;
typedef struct { ULONG ver, n; secbuf *b; } secdesc;
typedef struct { ULONG_PTR lo, hi; } sechandle;
static void test_net(void)
{
    WSADATA wd;
    PROC("ws2_32.dll", WSAStartup); PROC("ws2_32.dll", socket); PROC("ws2_32.dll", setsockopt); PROC("ws2_32.dll", getsockopt); PROC("ws2_32.dll", closesocket); PROC("ws2_32.dll", shutdown);
    pWSAStartup(MAKEWORD(2, 2), &wd);
    SOCKET t = psocket(AF_INET, SOCK_STREAM, 0), u = psocket(AF_INET, SOCK_DGRAM, 0), t6 = psocket(AF_INET6, SOCK_STREAM, 0);
    BOOL on = TRUE; int v = -1, n = sizeof v;
    CHECK_ERR(psetsockopt(t, SOL_SOCKET, SO_BROADCAST, (char *)&on, sizeof on), SOCKET_ERROR, WSAENOPROTOOPT);
    CHECK(!psetsockopt(u, SOL_SOCKET, SO_BROADCAST, (char *)&on, sizeof on));
    CHECK_ERR(psetsockopt(t, 9999, 1, (char *)&on, sizeof on), SOCKET_ERROR, WSAEINVAL);
    CHECK_ERR(pgetsockopt(t, 9999, 1, (char *)&v, &n), SOCKET_ERROR, WSAEINVAL);
    CHECK_ERR(psetsockopt(t, SOL_SOCKET, 0x7777, (char *)&on, sizeof on), SOCKET_ERROR, WSAENOPROTOOPT);
    if (t6 != INVALID_SOCKET) {   /* (a host without IPv6) */
        on = FALSE;
        n = sizeof v;
        CHECK(!psetsockopt(t6, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&on, sizeof on));
        CHECK(!pgetsockopt(t6, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&v, &n) && v == 0 && n == 4);
        pclosesocket(t6);
    }
    CHECK_ERR(pshutdown(t, SD_SEND), SOCKET_ERROR, WSAENOTCONN);
    CHECK_ERR(pclosesocket(t), 0, 0);
    CHECK_ERR(pclosesocket(t), SOCKET_ERROR, WSAENOTSOCK);
    pclosesocket(u);
}
static void test_ntlm(void)
{
    HMODULE s = LoadLibraryA("secur32.dll");
    LONG (WINAPI *acquire)(void *, const char *, ULONG, void *, void *, void *, void *, sechandle *, LARGE_INTEGER *) = (void *)GetProcAddress(s, "AcquireCredentialsHandleA");
    LONG (WINAPI *init)(sechandle *, sechandle *, char *, ULONG, ULONG, ULONG, secdesc *, ULONG, sechandle *, secdesc *, ULONG *, LARGE_INTEGER *) = (void *)GetProcAddress(s, "InitializeSecurityContextA");
    LONG (WINAPI *del)(sechandle *) = (void *)GetProcAddress(s, "DeleteSecurityContext"), (WINAPI *freecred)(sechandle *) = (void *)GetProcAddress(s, "FreeCredentialsHandle");
    LONG (WINAPI *freebuf)(void *) = (void *)GetProcAddress(s, "FreeContextBuffer"), (WINAPI *info)(const char *, void **) = (void *)GetProcAddress(s, "QuerySecurityPackageInfoA");
    LONG (WINAPI *query)(sechandle *, ULONG, void *) = (void *)GetProcAddress(s, "QueryContextAttributesA");
    void *p = NULL;
    CHECK(info("NTLM", &p) == 0 && p); freebuf(p);
    sechandle cred, ctx, ctx2; LARGE_INTEGER exp; ULONG attr = 0; BYTE tok[64], small[8]; BYTE out[64];
    CHECK(acquire(NULL, "NTLM", 2 /* OUTBOUND */, NULL, NULL, NULL, NULL, &cred, &exp) == 0);
    LONG (WINAPI *qcred)(sechandle *, ULONG, void *) = (void *)GetProcAddress(s, "QueryCredentialsAttributesA");
    char *user = NULL, who[256]; ULONG wn = sizeof who;
    PROC("secur32.dll", GetUserNameExA);
    CHECK(qcred(&cred, 1 /* NAMES */, &user) == 0 && user && pGetUserNameExA(NameSamCompatible, who, &wn) && !strcmp(user, who) && strchr(user, '\\'));
    freebuf(user);
    SetLastError(0xdeadbeef);
    CHECK(qcred(&cred, 1, &user) == 0 && GetLastError() == 0xdeadbeef);   /* the name's size query leaves no ERROR_MORE_DATA */
    freebuf(user);
    secbuf sb = { sizeof small, 2 /* TOKEN */, small }; secdesc sd = { 0, 1, &sb };
    CHECK(init(&cred, NULL, NULL, 0x800, 0, 0x10, NULL, 0, &ctx, &sd, &attr, &exp) == (LONG)0x80090321 /* SEC_E_BUFFER_TOO_SMALL (Win11 26100) */);
    sb = (secbuf){ sizeof tok, 2, tok };
    CHECK(init(&cred, NULL, NULL, 0x800, 0, 0x10, NULL, 0, &ctx, &sd, &attr, &exp) == 0x90312 /* SEC_I_CONTINUE_NEEDED */);
    CHECK(sb.cb >= 32 && !memcmp(tok, "NTLMSSP\0\1\0\0\0", 12) && attr == 0x800);
    CHECK(query(&ctx, 0, out) != 0);
    secbuf in = { sb.cb, 2, out }; secdesc id = { 0, 1, &in };   /* (no challenge) */
    memset(out, 0, sizeof out);
    sb.cb = sizeof tok;
    CHECK(init(&cred, &ctx, NULL, 0x800, 0, 0x10, &id, 0, &ctx2, &sd, &attr, &exp) < 0);
    CHECK(del(&ctx) == 0 && del(&ctx) < 0);
    sb = (secbuf){ 0, 2, NULL };
    CHECK(init(&cred, NULL, NULL, 0x100 /* ALLOCATE_MEMORY */, 0, 0x10, NULL, 0, &ctx, &sd, &attr, &exp) == 0x90312 && sb.p && !memcmp(sb.p, "NTLMSSP", 8));
    CHECK(freebuf(sb.p) == 0 && del(&ctx) == 0 && freecred(&cred) == 0);
}
static void test_idn(void)
{
    PROC("kernel32.dll", IdnToAscii); PROC("kernel32.dll", IdnToUnicode);
    WCHAR b[16];
    CHECK_ERR(pIdnToAscii(0, L"", 0, b, 16), 0, ERROR_INVALID_NAME);
    CHECK_ERR(pIdnToUnicode(0, L"", 0, b, 16), 0, ERROR_INVALID_NAME);
    CHECK_ERR(pIdnToAscii(0, NULL, 0, b, 16), 0, ERROR_INVALID_PARAMETER);
    CHECK(pIdnToAscii(0, L"abc", 3, b, 16) == 3);
}

int main(void)
{
    test_windows();
    test_gdi();
    test_com();
    test_loader();
    test_net();
    test_ntlm();
    test_idn();
    printf("%s\n", fails ? "WAVE_813 FAIL" : "WAVE_813 OK");
    return fails ? 1 : 0;
}
