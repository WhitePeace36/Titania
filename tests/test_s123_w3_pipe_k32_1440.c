/* Sweep 123 Wave 3 Win11 26100 parity regression test:
 *  - S123-NFP-16: QueryFullProcessImageNameW/A(NULL, small_cap) -> ERROR_INSUFFICIENT_BUFFER (122), not 87
 *  - S123-NFP-34: GetNamedPipeHandleStateW/A lpUserName before first read -> 1368 (fills state/cur), client -> 1
 *  - S123-NFP-44: SearchPathW/A matches directories
 *  - S123-NFP-45: NeedCurrentDirectoryForExePathW/A preserves LastError
 *  - S123-NFP-46: FormatMessageW/A %b expands to space (also with FORMAT_MESSAGE_IGNORE_INSERTS)
 *  - S123-NFP-49: GetFileVersionInfoW/A/ExW/ExA truncated buffer threshold (<92 -> 122, 92..raw-1 -> 13)
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void test_nfp16_query_full_image_name(void)
{
    WCHAR wbuf[512];
    char abuf[512];
    DWORD sz;

    /* Normal W/A success */
    sz = 512;
    CHECK(QueryFullProcessImageNameW(GetCurrentProcess(), 0, wbuf, &sz) && sz > 0 && wbuf[1] == L':',
          "QFPINW normal ok/sz=%lu err=%lu", (unsigned long)sz, (unsigned long)GetLastError());
    sz = 512;
    CHECK(QueryFullProcessImageNameW(GetCurrentProcess(), PROCESS_NAME_NATIVE, wbuf, &sz) &&
          sz > 8 && _wcsnicmp(wbuf, L"\\Device\\", 8) == 0,
          "QFPINW native sz=%lu err=%lu", (unsigned long)sz, (unsigned long)GetLastError());

    /* Invalid flag -> 87 */
    sz = 512;
    SetLastError(0);
    CHECK(!QueryFullProcessImageNameW(GetCurrentProcess(), 2, wbuf, &sz) && GetLastError() == ERROR_INVALID_PARAMETER,
          "QFPINW bad flag err=%lu", (unsigned long)GetLastError());

    /* NULL buf + sz=0 -> 122, sz unchanged */
    sz = 0;
    SetLastError(0);
    CHECK(!QueryFullProcessImageNameW(GetCurrentProcess(), 0, NULL, &sz) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz == 0,
          "QFPINW NULL/0 err=%lu sz=%lu", (unsigned long)GetLastError(), (unsigned long)sz);

    /* NULL buf + sz=10 (< pathlen+1) -> 122, NOT 87! */
    sz = 10;
    SetLastError(0);
    CHECK(!QueryFullProcessImageNameW(GetCurrentProcess(), 0, NULL, &sz) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz == 10,
          "QFPINW NULL/10 err=%lu sz=%lu", (unsigned long)GetLastError(), (unsigned long)sz);

    /* NULL buf + large sz -> ERROR_NOACCESS (998), no crash */
    sz = 1024;
    SetLastError(0);
    CHECK(!QueryFullProcessImageNameW(GetCurrentProcess(), 0, NULL, &sz) &&
          GetLastError() == ERROR_NOACCESS,
          "QFPINW NULL/1024 err=%lu", (unsigned long)GetLastError());

    /* Small non-NULL buf -> 122, sz unchanged */
    sz = 4;
    SetLastError(0);
    CHECK(!QueryFullProcessImageNameW(GetCurrentProcess(), 0, wbuf, &sz) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz == 4,
          "QFPINW small err=%lu sz=%lu", (unsigned long)GetLastError(), (unsigned long)sz);

    /* QueryFullProcessImageNameA parity */
    sz = 512;
    CHECK(QueryFullProcessImageNameA(GetCurrentProcess(), 0, abuf, &sz) && sz > 0 && abuf[1] == ':',
          "QFPINA normal sz=%lu err=%lu", (unsigned long)sz, (unsigned long)GetLastError());

    sz = 0;
    SetLastError(0);
    CHECK(!QueryFullProcessImageNameA(GetCurrentProcess(), 0, NULL, &sz) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz == 0,
          "QFPINA NULL/0 err=%lu sz=%lu", (unsigned long)GetLastError(), (unsigned long)sz);

    sz = 10;
    SetLastError(0);
    CHECK(!QueryFullProcessImageNameA(GetCurrentProcess(), 0, NULL, &sz) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz == 10,
          "QFPINA NULL/10 err=%lu sz=%lu", (unsigned long)GetLastError(), (unsigned long)sz);

    sz = 1024;
    SetLastError(0);
    CHECK(!QueryFullProcessImageNameA(GetCurrentProcess(), 0, NULL, &sz) &&
          GetLastError() == ERROR_NOACCESS,
          "QFPINA NULL/1024 err=%lu", (unsigned long)GetLastError());
}

static void test_nfp34_pipe_handle_state(void)
{
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\s123_w3_pipe_%lu_%lu",
             (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());

    HANDLE hs = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                 PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                 3, 4096, 4096, 0, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE, "CreateNamedPipeW err=%lu", (unsigned long)GetLastError());
    if (hs == INVALID_HANDLE_VALUE) return;

    /* Unconnected listening server asking for username -> 1368, state/cur still filled */
    DWORD st = 99, cur = 99;
    WCHAR ubuf[128];
    char abuf[128];
    ubuf[0] = L'X'; ubuf[1] = 0;
    SetLastError(0);
    CHECK(!GetNamedPipeHandleStateW(hs, &st, &cur, NULL, NULL, ubuf, 128) &&
          GetLastError() == ERROR_CANNOT_IMPERSONATE &&
          st == PIPE_READMODE_MESSAGE && cur == 1 && ubuf[0] == L'X',
          "GNPHSW listening err=%lu st=%lu cur=%lu u0=%u",
          (unsigned long)GetLastError(), (unsigned long)st, (unsigned long)cur, (unsigned)ubuf[0]);

    /* Connect client (default dynamic SQOS) */
    HANDLE hc = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hc != INVALID_HANDLE_VALUE, "CreateFileW client err=%lu", (unsigned long)GetLastError());
    if (hc == INVALID_HANDLE_VALUE) { CloseHandle(hs); return; }

    /* Connected server BEFORE first read: fills state & cur, fails 1368, leaves ubuf untouched */
    st = 99; cur = 99; ubuf[0] = L'X'; ubuf[1] = 0;
    SetLastError(0);
    CHECK(!GetNamedPipeHandleStateW(hs, &st, &cur, NULL, NULL, ubuf, 128) &&
          GetLastError() == ERROR_CANNOT_IMPERSONATE &&
          st == PIPE_READMODE_MESSAGE && cur == 1 && ubuf[0] == L'X',
          "GNPHSW pre-read err=%lu st=%lu cur=%lu u0=%u",
          (unsigned long)GetLastError(), (unsigned long)st, (unsigned long)cur, (unsigned)ubuf[0]);

    /* Tiny 1-char buffer BEFORE first read -> 1368 (impersonation check precedes buffer length check) */
    SetLastError(0);
    CHECK(!GetNamedPipeHandleStateW(hs, NULL, NULL, NULL, NULL, ubuf, 1) &&
          GetLastError() == ERROR_CANNOT_IMPERSONATE,
          "GNPHSW pre-read u1 err=%lu", (unsigned long)GetLastError());

    /* ANSI variant BEFORE first read -> 1368 */
    st = 99; cur = 99; abuf[0] = 'X'; abuf[1] = 0;
    SetLastError(0);
    CHECK(!GetNamedPipeHandleStateA(hs, &st, &cur, NULL, NULL, abuf, 128) &&
          GetLastError() == ERROR_CANNOT_IMPERSONATE &&
          st == PIPE_READMODE_MESSAGE && cur == 1 && abuf[0] == 'X',
          "GNPHSA pre-read err=%lu st=%lu cur=%lu a0=%u",
          (unsigned long)GetLastError(), (unsigned long)st, (unsigned long)cur, (unsigned)(unsigned char)abuf[0]);

    /* Client handle asking for username -> ERROR_INVALID_FUNCTION (1), fills state/cur */
    st = 99; cur = 99; ubuf[0] = L'Y'; ubuf[1] = 0;
    SetLastError(0);
    CHECK(!GetNamedPipeHandleStateW(hc, &st, &cur, NULL, NULL, ubuf, 128) &&
          GetLastError() == ERROR_INVALID_FUNCTION &&
          st == 0 && cur == 1 && ubuf[0] == L'Y',
          "GNPHSW client err=%lu st=%lu cur=%lu", (unsigned long)GetLastError(), (unsigned long)st, (unsigned long)cur);

    abuf[0] = 'Y'; abuf[1] = 0;
    SetLastError(0);
    CHECK(!GetNamedPipeHandleStateA(hc, NULL, NULL, NULL, NULL, abuf, 128) &&
          GetLastError() == ERROR_INVALID_FUNCTION && abuf[0] == 'Y',
          "GNPHSA client err=%lu", (unsigned long)GetLastError());

    /* Client writes and server reads -> username now succeeds! */
    DWORD nw = 0, nr = 0;
    char rbuf[16];
    CHECK(WriteFile(hc, "hi", 2, &nw, NULL) && nw == 2, "WriteFile client err=%lu", (unsigned long)GetLastError());
    CHECK(ReadFile(hs, rbuf, sizeof(rbuf), &nr, NULL) && nr == 2, "ReadFile server err=%lu", (unsigned long)GetLastError());

    st = 99; cur = 99; ubuf[0] = 0;
    CHECK(GetNamedPipeHandleStateW(hs, &st, &cur, NULL, NULL, ubuf, 128) &&
          st == PIPE_READMODE_MESSAGE && cur == 1 && ubuf[0] != 0,
          "GNPHSW post-read err=%lu st=%lu cur=%lu", (unsigned long)GetLastError(), (unsigned long)st, (unsigned long)cur);

    abuf[0] = 0;
    CHECK(GetNamedPipeHandleStateA(hs, NULL, NULL, NULL, NULL, abuf, 128) && abuf[0] != 0,
          "GNPHSA post-read err=%lu", (unsigned long)GetLastError());

    /* Tiny 1-char buffer AFTER first read -> ERROR_INSUFFICIENT_BUFFER (122) */
    SetLastError(0);
    CHECK(!GetNamedPipeHandleStateW(hs, NULL, NULL, NULL, NULL, ubuf, 1) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GNPHSW post-read u1 err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!GetNamedPipeHandleStateA(hs, NULL, NULL, NULL, NULL, abuf, 1) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GNPHSA post-read a1 err=%lu", (unsigned long)GetLastError());

    /* Disconnect + reconnect with a new dynamic client: requires new read before username succeeds */
    CloseHandle(hc);
    CHECK(DisconnectNamedPipe(hs), "DisconnectNamedPipe err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!GetNamedPipeHandleStateW(hs, NULL, NULL, NULL, NULL, ubuf, 128) &&
          GetLastError() == ERROR_CANNOT_IMPERSONATE,
          "GNPHSW after disconnect err=%lu", (unsigned long)GetLastError());

    /* Reconnect with static SQOS (no SECURITY_CONTEXT_TRACKING): succeeds before read */
    WCHAR pname2[128];
    swprintf(pname2, 128, L"\\\\.\\pipe\\s123_w3_static_%lu_%lu",
             (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    HANDLE hs2 = CreateNamedPipeW(pname2, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    HANDLE hc2 = CreateFileW(pname2, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                             SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, NULL);
    CHECK(hs2 != INVALID_HANDLE_VALUE && hc2 != INVALID_HANDLE_VALUE, "static sqos pipe open");
    if (hs2 != INVALID_HANDLE_VALUE && hc2 != INVALID_HANDLE_VALUE) {
        ubuf[0] = 0;
        CHECK(GetNamedPipeHandleStateW(hs2, NULL, NULL, NULL, NULL, ubuf, 128) && ubuf[0] != 0,
              "GNPHSW static SQOS pre-read err=%lu", (unsigned long)GetLastError());
    }
    if (hc2 != INVALID_HANDLE_VALUE) CloseHandle(hc2);
    if (hs2 != INVALID_HANDLE_VALUE) CloseHandle(hs2);
    CloseHandle(hs);
}

static void test_nfp44_searchpath_dir(void)
{
    WCHAR tmp[MAX_PATH], base[MAX_PATH], mydir[MAX_PATH], subext[MAX_PATH], footxt[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 64, "GetTempPathW");
    swprintf(base, MAX_PATH, L"%ls\\s123_w3_sp_%lu", tmp, (unsigned long)GetCurrentProcessId());
    swprintf(mydir, MAX_PATH, L"%ls\\mydir", base);
    swprintf(subext, MAX_PATH, L"%ls\\sub.ext", base);
    swprintf(footxt, MAX_PATH, L"%ls\\footxt", base);

    CreateDirectoryW(base, NULL);
    CHECK(CreateDirectoryW(mydir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "CreateDirectory mydir");
    CHECK(CreateDirectoryW(subext, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "CreateDirectory sub.ext");
    HANDLE hf = CreateFileW(footxt, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    WCHAR out[MAX_PATH];
    WCHAR *part = NULL;
    SetLastError(0);
    DWORD r = SearchPathW(base, L"mydir", NULL, MAX_PATH, out, &part);
    CHECK(r > 0 && part && _wcsicmp(part, L"mydir") == 0,
          "SearchPathW dir r=%lu err=%lu", (unsigned long)r, (unsigned long)GetLastError());

    part = NULL;
    r = SearchPathW(base, L"sub", L".ext", MAX_PATH, out, &part);
    CHECK(r > 0 && part && _wcsicmp(part, L"sub.ext") == 0,
          "SearchPathW dir+ext r=%lu err=%lu", (unsigned long)r, (unsigned long)GetLastError());

    /* SearchPathA parity for directory */
    char baseA[MAX_PATH], outA[MAX_PATH];
    char *partA = NULL;
    WideCharToMultiByte(CP_ACP, 0, base, -1, baseA, MAX_PATH, NULL, NULL);
    r = SearchPathA(baseA, "mydir", NULL, MAX_PATH, outA, &partA);
    CHECK(r > 0 && partA && _stricmp(partA, "mydir") == 0,
          "SearchPathA dir r=%lu err=%lu", (unsigned long)r, (unsigned long)GetLastError());

    /* Preserved Win11 behaviors: lpExtension without dot concatenates; empty lpPath -> 0/2 */
    r = SearchPathW(base, L"foo", L"txt", MAX_PATH, out, NULL);
    CHECK(r > 0, "SearchPathW nodot footxt r=%lu err=%lu", (unsigned long)r, (unsigned long)GetLastError());

    SetLastError(0);
    r = SearchPathW(L"", L"kernel32.dll", NULL, MAX_PATH, out, NULL);
    CHECK(r == 0 && GetLastError() == ERROR_FILE_NOT_FOUND,
          "SearchPathW empty lpPath r=%lu err=%lu", (unsigned long)r, (unsigned long)GetLastError());

    DeleteFileW(footxt);
    RemoveDirectoryW(subext);
    RemoveDirectoryW(mydir);
    RemoveDirectoryW(base);
}

static void test_nfp45_need_curdir_lasterror(void)
{
    static const WCHAR kVar[] = L"NoDefaultCurrentDirectoryInExePath";
    SetEnvironmentVariableW(kVar, NULL);

    SetLastError(0x13572468u);
    BOOL r = NeedCurrentDirectoryForExePathW(L"foo.exe");
    CHECK(r && GetLastError() == 0x13572468u,
          "NeedCurDirW unset r=%d err=0x%lx", (int)r, (unsigned long)GetLastError());

    SetLastError(0x13572468u);
    r = NeedCurrentDirectoryForExePathA("foo.exe");
    CHECK(r && GetLastError() == 0x13572468u,
          "NeedCurDirA unset r=%d err=0x%lx", (int)r, (unsigned long)GetLastError());

    CHECK(SetEnvironmentVariableW(kVar, L"1"), "SetEnv 1");
    SetLastError(0x24681357u);
    r = NeedCurrentDirectoryForExePathW(L"foo.exe");
    CHECK(!r && GetLastError() == 0x24681357u,
          "NeedCurDirW set1 bare r=%d err=0x%lx", (int)r, (unsigned long)GetLastError());

    SetLastError(0x24681357u);
    r = NeedCurrentDirectoryForExePathW(L"a\\foo.exe");
    CHECK(r && GetLastError() == 0x24681357u,
          "NeedCurDirW set1 backslash r=%d err=0x%lx", (int)r, (unsigned long)GetLastError());

    SetLastError(0x24681357u);
    r = NeedCurrentDirectoryForExePathW(L"a/foo.exe");
    CHECK(!r && GetLastError() == 0x24681357u,
          "NeedCurDirW set1 slash r=%d err=0x%lx", (int)r, (unsigned long)GetLastError());

    SetLastError(0x24681357u);
    r = NeedCurrentDirectoryForExePathA("foo.exe");
    CHECK(!r && GetLastError() == 0x24681357u,
          "NeedCurDirA set1 bare r=%d err=0x%lx", (int)r, (unsigned long)GetLastError());

    CHECK(SetEnvironmentVariableW(kVar, L""), "SetEnv empty");
    SetLastError(0x35792468u);
    r = NeedCurrentDirectoryForExePathW(L"foo.exe");
    CHECK(!r && GetLastError() == 0x35792468u,
          "NeedCurDirW empty var r=%d err=0x%lx", (int)r, (unsigned long)GetLastError());

    SetEnvironmentVariableW(kVar, NULL);
}

static void test_nfp46_formatmessage_percent_b(void)
{
    WCHAR wout[64];
    char aout[64];
    DWORD n;

    n = FormatMessageW(FORMAT_MESSAGE_FROM_STRING, L"a%bc", 0, 0, wout, 64, NULL);
    CHECK(n == 3 && wcscmp(wout, L"a c") == 0,
          "FormatMessageW %%b n=%lu out='%ls'", (unsigned long)n, wout);

    n = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, L"a%bc", 0, 0, wout, 64, NULL);
    CHECK(n == 3 && wcscmp(wout, L"a c") == 0,
          "FormatMessageW %%b IGNORE_INSERTS n=%lu out='%ls'", (unsigned long)n, wout);

    n = FormatMessageA(FORMAT_MESSAGE_FROM_STRING, "a%bc", 0, 0, aout, 64, NULL);
    CHECK(n == 3 && strcmp(aout, "a c") == 0,
          "FormatMessageA %%b n=%lu out='%s'", (unsigned long)n, aout);

    n = FormatMessageA(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, "a%bc", 0, 0, aout, 64, NULL);
    CHECK(n == 3 && strcmp(aout, "a c") == 0,
          "FormatMessageA %%b IGNORE_INSERTS n=%lu out='%s'", (unsigned long)n, aout);

    n = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, L"x%b%by", 0, 0, wout, 64, NULL);
    CHECK(n == 4 && wcscmp(wout, L"x  y") == 0,
          "FormatMessageW double %%b n=%lu", (unsigned long)n);

    /* %b is a hard (non-breaking) space when line-wrapping */
    n = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS | 6, L"aa%bbb cc", 0, 0, wout, 64, NULL);
    CHECK(n == 9 && wcscmp(wout, L"aa bb\r\ncc") == 0,
          "FormatMessageW %%b non-breaking wrap n=%lu out='%ls'", (unsigned long)n, wout);
}

static void test_nfp49_version_trunc_threshold(void)
{
    WCHAR sysdir[MAX_PATH], k32w[MAX_PATH];
    char k32a[MAX_PATH];
    UINT sl = GetSystemDirectoryW(sysdir, MAX_PATH);
    CHECK(sl > 0 && sl < MAX_PATH - 20, "GetSystemDirectoryW");
    swprintf(k32w, MAX_PATH, L"%ls\\kernel32.dll", sysdir);
    WideCharToMultiByte(CP_ACP, 0, k32w, -1, k32a, MAX_PATH, NULL, NULL);

    DWORD h = 0xdeadbeefu;
    DWORD full_sz = GetFileVersionInfoSizeW(k32w, &h);
    CHECK(full_sz > 188 && h == 0, "GetFileVersionInfoSizeW=%lu h=%lu", (unsigned long)full_sz, (unsigned long)h);
    if (full_sz <= 188) return;

    BYTE *full_blk = (BYTE *)calloc(1, full_sz);
    CHECK(full_blk && GetFileVersionInfoW(k32w, 0, full_sz, full_blk), "GetFileVersionInfoW full");
    WORD raw = full_blk ? *(WORD *)full_blk : 0;
    CHECK(raw > 92 && raw * 2u + 4u <= full_sz, "raw=%u full_sz=%lu", (unsigned)raw, (unsigned long)full_sz);
    if (raw <= 92) { free(full_blk); return; }

    BYTE *buf = (BYTE *)calloc(1, raw + 16);
    CHECK(buf != NULL, "calloc");
    if (!buf) { free(full_blk); return; }

    /* < 92 -> ERROR_INSUFFICIENT_BUFFER (122) */
    SetLastError(0);
    CHECK(!GetFileVersionInfoW(k32w, 0, 64, buf) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GFVIW 64 err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!GetFileVersionInfoW(k32w, 0, 91, buf) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GFVIW 91 err=%lu", (unsigned long)GetLastError());

    /* 92 <= n < raw -> ERROR_INVALID_DATA (13) */
    SetLastError(0);
    CHECK(!GetFileVersionInfoW(k32w, 0, 92, buf) && GetLastError() == ERROR_INVALID_DATA,
          "GFVIW 92 err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!GetFileVersionInfoW(k32w, 0, raw - 1, buf) && GetLastError() == ERROR_INVALID_DATA,
          "GFVIW raw-1 err=%lu", (unsigned long)GetLastError());

    /* Exact raw -> TRUE */
    SetLastError(0);
    CHECK(GetFileVersionInfoW(k32w, 0, raw, buf),
          "GFVIW raw err=%lu", (unsigned long)GetLastError());

    /* A and ExW/ExA parity (load ExW/ExA via GetProcAddress for i686 mingw libversion compat) */
    SetLastError(0);
    CHECK(!GetFileVersionInfoA(k32a, 0, 91, buf) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GFVIA 91 err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!GetFileVersionInfoA(k32a, 0, 92, buf) && GetLastError() == ERROR_INVALID_DATA,
          "GFVIA 92 err=%lu", (unsigned long)GetLastError());

    HMODULE hVer = LoadLibraryA("version.dll");
    typedef BOOL (WINAPI *pfn_gfvi_exw)(DWORD, LPCWSTR, DWORD, DWORD, LPVOID);
    typedef BOOL (WINAPI *pfn_gfvi_exa)(DWORD, LPCSTR, DWORD, DWORD, LPVOID);
    pfn_gfvi_exw pExW = hVer ? (pfn_gfvi_exw)(void *)GetProcAddress(hVer, "GetFileVersionInfoExW") : NULL;
    pfn_gfvi_exa pExA = hVer ? (pfn_gfvi_exa)(void *)GetProcAddress(hVer, "GetFileVersionInfoExA") : NULL;
    CHECK(pExW != NULL && pExA != NULL, "GetProcAddress GetFileVersionInfoExW/A");
    if (pExW) {
        SetLastError(0);
        CHECK(!pExW(FILE_VER_GET_NEUTRAL, k32w, 0, 91, buf) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "GFVIExW 91 err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!pExW(FILE_VER_GET_NEUTRAL, k32w, 0, 92, buf) && GetLastError() == ERROR_INVALID_DATA,
              "GFVIExW 92 err=%lu", (unsigned long)GetLastError());
    }
    if (pExA) {
        SetLastError(0);
        CHECK(!pExA(FILE_VER_GET_NEUTRAL, k32a, 0, 91, buf) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "GFVIExA 91 err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!pExA(FILE_VER_GET_NEUTRAL, k32a, 0, 92, buf) && GetLastError() == ERROR_INVALID_DATA,
              "GFVIExA 92 err=%lu", (unsigned long)GetLastError());
    }
    if (hVer) FreeLibrary(hVer);

    free(buf);
    free(full_blk);
}

int main(void)
{
    test_nfp16_query_full_image_name();
    test_nfp34_pipe_handle_state();
    test_nfp44_searchpath_dir();
    test_nfp45_need_curdir_lasterror();
    test_nfp46_formatmessage_percent_b();
    test_nfp49_version_trunc_threshold();
    if (g_fails) {
        printf("TEST_S123_W3_PIPE_K32_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_S123_W3_PIPE_K32_1440 OK\n");
    return 0;
}
