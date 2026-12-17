/* Wave 1098: live Win11 26100 sweep88 (ole_var_conv) and CPython 3.13 ProactorPipeObjectSupportTests:
 *   - VarFormat of VT_EMPTY with a number format is an empty string, not the zero section.
 *   - VarFormat rounds the 15 significant digits half away from zero ("12.5" by "0" is 13, not printf's even 12).
 *   - VarMod takes a VT_UI4 beyond VT_I4 as its bits (2.5 Mod 4000000000UL is VT_I4 2, not DISP_E_OVERFLOW).
 *   - VarDateFromUdate(VAR_VALIDDATE) refuses out-of-range fields (day 0, month 13, Feb 29 of a common year, hour 24)
 *     with E_INVALIDARG; without the flag they still roll over.
 *   - VarDecFromStr with flags the locale lookup rejects (0x400) parses with the default characters: German "123.45"
 *     is 123.45; with valid flags '.' stays German grouping. VariantChangeTypeEx keeps the locale for any wFlags.
 *   - A handle without FILE_FLAG_OVERLAPPED (regular file, CreatePipe, synchronous named pipe ends) takes no completion
 *     port: CreateIoCompletionPort / CreateThreadpoolIo / BindIoCompletionCallback fail with ERROR_INVALID_PARAMETER
 *     (asyncio's proactor relies on it; it hung in an overlapped ReadFile on the synchronous pipe).
 * The sweep88 k32_console rows need no change: Windows' own probe setup failed there (a pseudoconsole host).
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <oleauto.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

static void fmt_case(VARIANT *v, const WCHAR *fmt, const WCHAR *want, int line)
{
    BSTR out = (BSTR)0x1;
    HRESULT hr = VarFormat(v, (WCHAR *)fmt, 0, 0, 0, &out);
    int ok = hr == S_OK && out && !wcscmp(out, want) && SysStringLen(out) == wcslen(want);
    if (!ok) { fprintf(stderr, "FAIL line %d: VarFormat hr %#lx got '%ls' want '%ls'\n", line, hr, hr == S_OK && out ? out : L"?", want); g_fail++; }
    if (hr == S_OK) SysFreeString(out);
}

static void test_varformat(void)
{
    static const WCHAR sec3[] = L"\"x\"0;(0);\"zero\"";
    VARIANT v;
    VariantInit(&v);
    fmt_case(&v, sec3, L"", __LINE__);                     /* Empty: no section at all */
    V_VT(&v) = VT_I4; V_I4(&v) = 0;
    fmt_case(&v, sec3, L"zero", __LINE__);                 /* a real zero still takes the zero section */
    V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"12.5");
    fmt_case(&v, sec3, L"x13", __LINE__);
    VariantClear(&v);
    V_VT(&v) = VT_R8;
    V_R8(&v) = 2.5;     fmt_case(&v, L"0", L"3", __LINE__);
    V_R8(&v) = -2.5;    fmt_case(&v, L"0", L"-3", __LINE__);
    V_R8(&v) = 1.005;   fmt_case(&v, L"0.00", L"1.01", __LINE__);    /* binary 1.00499..., its 15 digits 1.005 */
    V_R8(&v) = 9.995;   fmt_case(&v, L"0.00", L"10.00", __LINE__);   /* the carry adds a digit */
    V_R8(&v) = 0.0049;  fmt_case(&v, L"#.##", L".", __LINE__);
    V_R8(&v) = 1.73245; fmt_case(&v, L"0.0000E+000", L"1.7325E+000", __LINE__);
    V_R8(&v) = 1e20;    fmt_case(&v, L"0", L"100000000000000000000", __LINE__);
    /* misuse: no output pointer */
    CHECK(VarFormat(&v, (WCHAR *)L"0", 0, 0, 0, NULL) == E_INVALIDARG, "VarFormat(NULL out)");
}

static void test_varmod(void)
{
    VARIANT l, r, o;
    VariantInit(&o);
    V_VT(&l) = VT_R8; V_R8(&l) = 2.5;
    V_VT(&r) = VT_UI4; V_UI4(&r) = 4000000000u;
    HRESULT hr = VarMod(&l, &r, &o);
    CHECK(hr == S_OK && V_VT(&o) == VT_I4 && V_I4(&o) == 2, "VarMod(2.5, 4e9UL) hr %#lx vt %u %ld", hr, V_VT(&o), (long)V_I4(&o));
    V_VT(&l) = VT_UI4; V_UI4(&l) = 0xFFFFFFF9u;   /* -7 as an I4 */
    V_VT(&r) = VT_I4; V_I4(&r) = 4;
    hr = VarMod(&l, &r, &o);
    CHECK(hr == S_OK && V_VT(&o) == VT_I4 && V_I4(&o) == -3, "VarMod(UI4 bits, 4) hr %#lx vt %u %ld", hr, V_VT(&o), (long)V_I4(&o));
    V_VT(&l) = VT_R8; V_R8(&l) = 3e9;              /* an R8 beyond VT_I4 still overflows */
    V_VT(&r) = VT_I4; V_I4(&r) = 7;
    CHECK(VarMod(&l, &r, &o) == DISP_E_OVERFLOW, "VarMod(3e9, 7)");
    V_VT(&l) = VT_UI4; V_UI4(&l) = 5;
    V_VT(&r) = VT_I4; V_I4(&r) = 0;
    CHECK(VarMod(&l, &r, &o) == DISP_E_DIVBYZERO, "VarMod(x, 0)");
}

static HRESULT udate(WORD y, WORD mo, WORD d, WORD h, WORD mi, WORD s, ULONG fl, DATE *out)
{
    UDATE u;
    memset(&u, 0, sizeof u);
    u.st.wYear = y; u.st.wMonth = mo; u.st.wDay = d; u.st.wHour = h; u.st.wMinute = mi; u.st.wSecond = s;
    *out = -1.0;
    return VarDateFromUdate(&u, fl, out);
}

static void test_validdate(void)
{
    DATE a, b;
    CHECK(udate(2024, 1, 0, 11, 46, 22, VAR_VALIDDATE, &a) == E_INVALIDARG, "day 0");
    CHECK(udate(1899, 13, 0, 24, 45, 25, VAR_VALIDDATE, &a) == E_INVALIDARG, "month 13");
    CHECK(udate(2023, 13, 1, 0, 0, 0, VAR_VALIDDATE, &a) == E_INVALIDARG, "month 13 day 1");
    CHECK(udate(2023, 4, 31, 0, 0, 0, VAR_VALIDDATE, &a) == E_INVALIDARG, "April 31");
    CHECK(udate(2023, 2, 29, 0, 0, 0, VAR_VALIDDATE, &a) == E_INVALIDARG, "Feb 29 2023");
    CHECK(udate(2023, 1, 1, 24, 0, 0, VAR_VALIDDATE, &a) == E_INVALIDARG, "hour 24");
    CHECK(udate(2024, 2, 29, 23, 59, 59, VAR_VALIDDATE, &a) == S_OK, "Feb 29 2024");
    CHECK(udate(2023, 1, 29, 3, 19, 0, VAR_VALIDDATE, &a) == S_OK && udate(2023, 1, 29, 3, 19, 0, 0, &b) == S_OK && a == b,
          "valid date %.9f %.9f", a, b);
    CHECK(udate(2024, 1, 0, 0, 0, 0, 0, &a) == S_OK && udate(2023, 12, 31, 0, 0, 0, 0, &b) == S_OK && a == b,
          "without VAR_VALIDDATE day 0 rolls back %.3f %.3f", a, b);
    CHECK(VarDateFromUdate(NULL, VAR_VALIDDATE, &a) == E_INVALIDARG, "NULL UDATE");
}

static void test_decfromstr(void)
{
    DECIMAL d;
    memset(&d, 0xCC, sizeof d);
    HRESULT hr = VarDecFromStr(L"123.45", 0x0407, LOCALE_NOUSEROVERRIDE | 0x400, &d);
    CHECK(hr == S_OK && d.scale == 2 && d.sign == 0 && d.Hi32 == 0 && d.Mid32 == 0 && d.Lo32 == 12345,
          "bad flags: hr %#lx scale %u lo %lu", hr, d.scale, (unsigned long)d.Lo32);
    memset(&d, 0xCC, sizeof d);
    hr = VarDecFromStr(L"123.45", 0x0407, LOCALE_NOUSEROVERRIDE, &d);
    CHECK(hr == S_OK && d.scale == 0 && d.Lo32 == 12345, "German grouping: hr %#lx scale %u lo %lu", hr, d.scale, (unsigned long)d.Lo32);
    double x = 0;
    CHECK(VarR8FromStr(L"1,25", 0x0407, LOCALE_NOUSEROVERRIDE, &x) == S_OK && x == 1.25, "German decimal %g", x);
    CHECK(VarDecFromStr(L"abc", 0x0407, 0x400, &d) == DISP_E_TYPEMISMATCH, "no number");
    CHECK(VarDecFromStr(NULL, 0x0407, 0, &d) == DISP_E_TYPEMISMATCH, "NULL string");
    /* VariantChangeTypeEx: only its low VARIANT_* flags reach the parser, the locale stays */
    VARIANT s, o;
    VariantInit(&o);
    V_VT(&s) = VT_BSTR; V_BSTR(&s) = SysAllocString(L"1,5");
    hr = VariantChangeTypeEx(&o, &s, 0x0407, 0x8000 | VARIANT_NOUSEROVERRIDE, VT_R8);
    CHECK(hr == S_OK && V_VT(&o) == VT_R8 && V_R8(&o) == 1.5, "VariantChangeTypeEx hr %#lx %g", hr, V_R8(&o));
    VariantClear(&s);
}

static WCHAR tmp_path[MAX_PATH];

static void expect_no_port(HANDLE h, const char *what)
{
    SetLastError(0xdeadbeef);
    HANDLE p = CreateIoCompletionPort(h, NULL, 1, 0);
    CHECK(p == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "%s: CreateIoCompletionPort %p err %lu", what, p, GetLastError());
    if (p) CloseHandle(p);
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    SetLastError(0xdeadbeef);
    p = CreateIoCompletionPort(h, port, 2, 0);
    CHECK(p == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "%s: existing port %p err %lu", what, p, GetLastError());
    CloseHandle(port);
}

static void CALLBACK bind_cb(DWORD e, DWORD n, OVERLAPPED *ov) { (void)e; (void)n; (void)ov; }
static void CALLBACK tp_cb(PTP_CALLBACK_INSTANCE i, void *c, void *ov, ULONG r, ULONG_PTR n, PTP_IO io)
{ (void)i; (void)c; (void)ov; (void)r; (void)n; (void)io; }

static void test_iocp_sync_handles(void)
{
    GetTempPathW(MAX_PATH, tmp_path);
    wcscat(tmp_path, L"w1098_sync.bin");
    /* a regular file: synchronous takes no port, still reads and writes */
    HANDLE f = CreateFileW(tmp_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "sync file");
    SetLastError(0xdeadbeef);
    CHECK(!BindIoCompletionCallback(f, bind_cb, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "BindIoCompletionCallback err %lu", GetLastError());
    SetLastError(0xdeadbeef);
    PTP_IO io = CreateThreadpoolIo(f, tp_cb, NULL, NULL);
    CHECK(io == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CreateThreadpoolIo %p err %lu", io, GetLastError());
    if (io) CloseThreadpoolIo(io);
    expect_no_port(f, "sync file");
    DWORD n = 0;
    char buf[8] = { 0 };
    CHECK(WriteFile(f, "spam", 4, &n, NULL) && n == 4, "sync write after the refusal");
    CHECK(SetFilePointer(f, 0, NULL, FILE_BEGIN) == 0 && ReadFile(f, buf, 8, &n, NULL) && n == 4 && !memcmp(buf, "spam", 4), "sync read");
    CloseHandle(f);

    /* an overlapped file binds, once */
    f = CreateFileW(tmp_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "overlapped file");
    HANDLE port = CreateIoCompletionPort(f, NULL, 7, 0);
    CHECK(port != NULL, "overlapped file binds: err %lu", GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(CreateIoCompletionPort(f, port, 8, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "second bind");
    CloseHandle(port);
    CloseHandle(f);

    /* CreatePipe ends (os.pipe) */
    HANDLE r, w;
    CHECK(CreatePipe(&r, &w, NULL, 0), "CreatePipe");
    expect_no_port(r, "CreatePipe read end");
    expect_no_port(w, "CreatePipe write end");
    CloseHandle(r); CloseHandle(w);

    /* asyncio's windows_utils.pipe(overlapped=(False, False)): a synchronous server and client */
    WCHAR name[64];
    wsprintfW(name, L"\\\\.\\pipe\\w1098_%lu", GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(name, PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW err %lu", GetLastError());
    HANDLE cli = CreateFileW(name, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "pipe client err %lu", GetLastError());
    expect_no_port(srv, "sync pipe server");
    expect_no_port(cli, "sync pipe client");
    CHECK(WriteFile(cli, "ab", 2, &n, NULL) && n == 2 && ReadFile(srv, buf, 8, &n, NULL) && n == 2, "sync pipe still works");
    CloseHandle(cli); CloseHandle(srv);

    /* an overlapped server binds */
    srv = CreateNamedPipeW(name, PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED, PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "overlapped server");
    port = CreateIoCompletionPort(srv, NULL, 9, 0);
    CHECK(port != NULL, "overlapped server binds: err %lu", GetLastError());
    CloseHandle(port); CloseHandle(srv);

    /* sockets are asynchronous */
    WSADATA wd;
    if (!WSAStartup(MAKEWORD(2, 2), &wd)) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(s != INVALID_SOCKET, "socket");
        port = CreateIoCompletionPort((HANDLE)s, NULL, 10, 0);
        CHECK(port != NULL, "socket binds: err %lu", GetLastError());
        if (port) CloseHandle(port);
        closesocket(s);
        WSACleanup();
    }
}

int main(void)
{
    test_varformat();
    test_varmod();
    test_validdate();
    test_decfromstr();
    test_iocp_sync_handles();
    if (g_fail) { printf("WAVE_1098 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1098 OK\n");
    return 0;
}
