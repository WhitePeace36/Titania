/* Windows' tools and shell functions do not lose the user's data and do not say a wrong success (batch TOOLS-DATA)
 *   saves   (list_faults.so) regedit /e, reg export, ExportCookieFile, D3DWriteBlobToFile, ASFWriteHeaderToFile, ATMMakePFM and
 *           CreateCanonicalPriFile over a file, the disk refuses the last data at the close: an error, the old file is whole. bcp_exec
 *           to a file that holds something: refused, the file is whole
 *   ftp     (the same) FtpGetFile over a file: refused at the close, cut off by the server, whole
 *   bin     (sh tests/tools_data.sh) SHQueryRecycleBin and SHEmptyRecycleBin when the prefix is on another disk than the home trash
 *   cmd     exit codes and texts of del and rd: Windows 11 26100, win-26100-q1440/run24/p50_sweep370 q1440.plain|used|ro.del|rd *
 *   roots   [-name] by regedit /s, name one of the hives the user or the system lives in: nothing of it goes
 *   hive    [-HKEY_USERS\X] by regedit /s, X a loaded hive: run16/p12_sweep191 q1440.root.regedit_s_minus_key.HKU.keys_and_values
 *   ports   the default ports of iertutil's GetPortFromUrlScheme */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <winsock2.h>
#include <windows.h>
#include <wininet.h>
#include <shellapi.h>
#include <sddl.h>
#include <oleauto.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)
#define GLE GetLastError()
static char D[MAX_PATH];
static const char *at(const char *n) { static char b[8][MAX_PATH]; static int i; i = (i + 1) % 8; snprintf(b[i], MAX_PATH, "%s\\%s", D, n); return b[i]; }
static const WCHAR *w(const char *s) { static WCHAR b[4][MAX_PATH]; static int i; i = (i + 1) % 4; MultiByteToWideChar(CP_ACP, 0, s, -1, b[i], MAX_PATH); return b[i]; }
static void put(const char *p, const char *text)
{
    DWORD n = 0; HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, text, (DWORD)strlen(text), &n, NULL) && n == strlen(text), "put %s: %lu", p, GLE);
    CloseHandle(h);
}
static const char *got(const char *p, DWORD *size)
{
    static char b[4096]; DWORD n = 0; HANDLE h = CreateFileA(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    memset(b, 0, sizeof b);
    if (h == INVALID_HANDLE_VALUE) return "(gone)";
    ReadFile(h, b, sizeof b - 1, &n, NULL); if (size) *size = GetFileSize(h, NULL);
    CloseHandle(h);
    return b;
}
#define THERE(p) (GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES)
static void *proc(const char *dll, const char *name) { void *p = (void *)GetProcAddress(LoadLibraryA(dll), name); CHECK(p, "%s!%s", dll, name); return p; }
static char said[4096];
static DWORD run(const char *cmd, const char *input)   /* in D; the exit code, what it said in said */
{
    char c[1024]; DWORD e = ~0u, n = 0; HANDLE in = INVALID_HANDLE_VALUE;
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    static char out[MAX_PATH], txt[MAX_PATH]; GetTempPathA(MAX_PATH - 20, out); strcpy(txt, out); strcat(out, "td1440.out"); strcat(txt, "td1440.in");
    HANDLE h = CreateFileA(out, GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL);
    put(txt, input ? input : ""); in = CreateFileA(txt, GENERIC_READ, 7, &sa, OPEN_EXISTING, 0, NULL);
    strcpy(c, cmd); si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = in; si.hStdOutput = si.hStdError = h;
    memset(said, 0, sizeof said);
    if (CreateProcessA(NULL, c, NULL, NULL, TRUE, 0, NULL, D, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 20000); GetExitCodeProcess(pi.hProcess, &e); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        SetFilePointer(h, 0, NULL, FILE_BEGIN); ReadFile(h, said, sizeof said - 1, &n, NULL);
    } else CHECK(0, "%s: not started, %lu", cmd, GLE);
    CloseHandle(h); CloseHandle(in);
    return e;
}

#define OLD "the old content of this file, which is longer than anything that is written over it here, so that a save that does not cut the file shows: 0123456789 0123456789 0123456789 0123456789 0123456789"
/* ---- saves */
static IUnknown *blob;
static DWORD tool(const char *fmt, const char *p) { char c[600]; snprintf(c, sizeof c, fmt, sizeof(void *) == 4 ? "SysWOW64" : "system32", p); return run(c, NULL); }   /* (of this architecture, as list_faults.so) */
static BOOL s_regedit(const char *p) { char c[600]; snprintf(c, sizeof c, "C:\\windows\\%sregedit.exe /s /e \"%s\" HKEY_CURRENT_USER\\ToolsData", sizeof(void *) == 4 ? "SysWOW64\\" : "", p); return !run(c, NULL); }
static BOOL s_reg(const char *p) { return !tool("C:\\windows\\%s\\reg.exe export HKCU\\ToolsData \"%s\" /y", p); }
static BOOL s_cookies(const char *p) { return ((BOOL (WINAPI *)(LPCWSTR, BOOL))GetProcAddress(LoadLibraryA("wininet"), MAKEINTRESOURCEA(111)))(w(p), FALSE); }
static BOOL s_blob(const char *p) { return !((HRESULT (WINAPI *)(IUnknown *, LPCWSTR, BOOL))proc("d3dcompiler_47", "D3DWriteBlobToFile"))(blob, w(p), TRUE); }
static BOOL s_asf(const char *p) { BYTE h[64] = "header"; return !((HRESULT (WINAPI *)(LPCWSTR, const BYTE *, DWORD))proc("wmasf", "ASFWriteHeaderToFile"))(w(p), h, sizeof h); }
static BOOL s_pri(const char *p) { return !((HRESULT (WINAPI *)(LPCWSTR, LPCWSTR))proc("AppXDeploymentClient", "CreateCanonicalPriFile"))(w(D), w(p)); }
static BOOL s_pfm(const char *p) { return !((INT (WINAPI *)(LPCWSTR, LPCWSTR, LPCWSTR, INT))proc("atmlib", "ATMMakePFMW"))(L"a.afm", w(p), NULL, 0); }
static BOOL s_stream(const char *p)   /* adSaveCreateOverWrite: q1440.over.ADODB_SaveToFile_2.* */
{
    static const WCHAR *const name[] = { L"Open", L"WriteText", L"SaveToFile" };
    IDispatch *d = NULL; CLSID c; DISPID id; VARIANT a[2]; HRESULT hr = CoInitialize(NULL);
    CHECK(!CLSIDFromProgID(L"ADODB.Stream", &c) && !CoCreateInstance(&c, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&d), "ADODB.Stream");
    for (int i = 0; i < 3 && d; i++) {
        DISPPARAMS dp = { a, NULL, i, 0 };
        a[0].vt = VT_I4; a[0].lVal = 2; a[1].vt = VT_BSTR; a[1].bstrVal = SysAllocString(w(p));
        if (i == 1) { a[0].vt = VT_BSTR; a[0].bstrVal = SysAllocString(L"stream"); }
        hr = IDispatch_GetIDsOfNames(d, &IID_NULL, (LPOLESTR *)&name[i], 1, 0, &id);
        if (!hr) hr = IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
        CHECK(!hr || i == 2, "%ls: %08lx", name[i], hr);
    }
    if (d) IDispatch_Release(d);
    return !hr;
}
static const struct { const char *name; BOOL (*save)(const char *); DWORD size; } savers[] = {
    { "regedit /e", s_regedit, 0 }, { "reg export", s_reg, 0 }, { "ExportCookieFile", s_cookies, 0 }, { "D3DWriteBlobToFile", s_blob, 16 },
    { "ASFWriteHeaderToFile", s_asf, 64 }, { "CreateCanonicalPriFile", s_pri, 32 }, { "ATMMakePFM", s_pfm, 117 }, { "ADODB.Stream SaveToFile", s_stream, 0 } };
static void saves(void)
{
    HKEY k; DWORD n;
    CHECK(!RegCreateKeyA(HKEY_CURRENT_USER, "ToolsData", &k) && !RegSetValueExA(k, "v", 0, REG_SZ, (const BYTE *)"x", 2), "the key"); RegCloseKey(k);
    CHECK(InternetSetCookieA("http://tools.test/", NULL, "a=b; expires=Fri, 31 Dec 2038 23:59:59 GMT"), "the cookie: %lu", GLE);
    CHECK(!((HRESULT (WINAPI *)(SIZE_T, void *))proc("d3dcompiler_47", "D3DCreateBlob"))(16, &blob), "the blob");
    for (int i = 0; i < (int)(sizeof savers / sizeof *savers); i++) for (int good = 0; good < 2; good++) {
        const char *p = at(good ? "good" : "tt_quota");
        put(p, OLD);
        const BOOL r = savers[i].save(p); const char *now = got(p, &n);
        if (good) CHECK(r && strncmp(now, OLD, 10) && (!savers[i].size || n == savers[i].size) && !strstr(now, "56789"), "%s: %d, %lu bytes", savers[i].name, r, n);
        else CHECK(!r && !strcmp(now, OLD), "%s on a disk that refuses it: %d, the file holds '%.40s'", savers[i].name, r, now);
        /* they make the file anew: refused for a hidden or system file, ARCHIVE is set (sweep208 attr.CreateFileW.CREATE_ALWAYS.on_a_*.with_NORMAL) */
        for (DWORD a = FILE_ATTRIBUTE_HIDDEN; good && a <= FILE_ATTRIBUTE_NORMAL; a = a == FILE_ATTRIBUTE_HIDDEN ? FILE_ATTRIBUTE_SYSTEM : a == FILE_ATTRIBUTE_SYSTEM ? FILE_ATTRIBUTE_NORMAL : ~0u) {
            SetFileAttributesA(p, FILE_ATTRIBUTE_NORMAL); put(p, OLD); CHECK(SetFileAttributesA(p, a), "attributes: %lu", GLE);
            SetLastError(0);
            const BOOL s = savers[i].save(p); const DWORD gle = GLE; if (i >= 2 && i < 7 && !s) CHECK(gle == ERROR_ACCESS_DENIED, "%s, refused: last error %lu", savers[i].name, gle);   /* (in this process) */
            const DWORD is = GetFileAttributesA(p), want = a == FILE_ATTRIBUTE_NORMAL ? FILE_ATTRIBUTE_ARCHIVE : a;
            CHECK(s == (a == FILE_ATTRIBUTE_NORMAL) && s == !!strcmp(got(p, NULL), OLD) && is == want, "%s over a file with attributes %02lx: %d, then %02lx, not %02lx, it holds '%.40s'", savers[i].name, a, s, is, want, got(p, NULL));
        }
        SetFileAttributesA(p, FILE_ATTRIBUTE_NORMAL);
    }
    /* and for one that is mapped, which cannot be emptied (1224) */
    const char *m = at("mapped"); put(m, "0123456789abcdef");
    HANDLE f = CreateFileA(m, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL), map = CreateFileMappingA(f, NULL, PAGE_READONLY, 0, 0, NULL); CloseHandle(f); void *view = MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0);
    const HRESULT over = ((HRESULT (WINAPI *)(IUnknown *, LPCWSTR, BOOL))proc("d3dcompiler_47", "D3DWriteBlobToFile"))(blob, w(m), TRUE);
    CHECK(view && over == HRESULT_FROM_WIN32(ERROR_USER_MAPPED_FILE) && !memcmp(view, "0123456789abcdef", 16), "D3DWriteBlobToFile over a mapped file: %08lx", over);
    UnmapViewOfFile(view); CloseHandle(map);
    RegDeleteTreeA(HKEY_CURRENT_USER, "ToolsData");
    /* odbcbcp has no rows to write */
    LONG rows = -1; const HANDLE db = (HANDLE)0x1441; const char *p = at("table.txt");
    put(p, OLD);
    CHECK(((INT (WINAPI *)(HANDLE, LPCWSTR, LPCWSTR, LPCWSTR, INT))proc("odbcbcp", "bcp_initW"))(db, L"t", w(p), NULL, 2 /* DB_OUT */) == 1, "bcp_init");
    const INT r = ((INT (WINAPI *)(HANDLE, LONG *))proc("odbcbcp", "bcp_exec"))(db, &rows);
    CHECK(!r && !strcmp(got(p, NULL), OLD), "bcp_exec: %d, %ld rows, the file holds '%.40s'", r, rows, got(p, NULL));
    ((LONG (WINAPI *)(HANDLE))proc("odbcbcp", "bcp_done"))(db);
}

/* ---- ftp */
static SOCKET listener(WORD *p)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) }; int l = sizeof a; SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a) && !listen(s, 4) && !getsockname(s, (struct sockaddr *)&a, &l), "listen");
    *p = ntohs(a.sin_port);
    return s;
}
static DWORD WINAPI ftp_server(void *p)   /* one connection; "cut" is broken off */
{
    SOCKET c = accept((SOCKET)p, NULL, NULL), data; WORD port; char line[256], out[80];
    data = listener(&port);
    send(c, "220 ready\r\n", 11, 0);
    for (;;) {
        int n = 0; const char *a = "200 ok\r\n";
        while (n < 255 && recv(c, line + n, 1, 0) == 1 && line[n++] != '\n') ;
        if (!n) break;
        line[n] = 0;
        if (!strncmp(line, "USER", 4)) a = "331 password\r\n"; else if (!strncmp(line, "PASS", 4)) a = "230 in\r\n";
        else if (!strncmp(line, "PWD", 3)) a = "257 \"/\"\r\n"; else if (!strncmp(line, "RETR", 4)) a = "150 here\r\n";
        else if (!strncmp(line, "PASV", 4)) { sprintf(out, "227 passive (127,0,0,1,%u,%u)\r\n", port >> 8, port & 255); a = out; }
        send(c, a, (int)strlen(a), 0);
        if (strncmp(line, "RETR", 4)) continue;
        SOCKET d = accept(data, NULL, NULL); a = strstr(line, "cut") ? "426 broken off\r\n" : "226 sent\r\n";
        send(d, "all of it", 9, 0); closesocket(d); send(c, a, (int)strlen(a), 0);
    }
    closesocket(c);
    return 0;
}
static const char *acl_of(const char *p)
{
    static char sd[2048], text[600]; DWORD n; char *s = NULL;
    if (!GetFileSecurityA(p, DACL_SECURITY_INFORMATION, sd, sizeof sd, &n) || !ConvertSecurityDescriptorToStringSecurityDescriptorA(sd, 1, DACL_SECURITY_INFORMATION, &s, NULL)) return "?";
    snprintf(text, sizeof text, "%s", s); LocalFree(s);
    return text;
}
static void ftp(void)
{
    static const struct { const char *remote, *local; BOOL ok; } t[] = { { "whole", "tt_quota", FALSE }, { "cut", "part", FALSE }, { "whole", "good", TRUE } };
    WSADATA wd; WORD port; char before[600]; WIN32_FIND_DATAA fd; PSECURITY_DESCRIPTOR sd = NULL;
    WSAStartup(0x202, &wd);
    CloseHandle(CreateThread(NULL, 0, ftp_server, (void *)listener(&port), 0, NULL));
    HINTERNET s = InternetOpenA("t", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0), c = InternetConnectA(s, "127.0.0.1", port, "u", "p", INTERNET_SERVICE_FTP, INTERNET_FLAG_PASSIVE, 0);
    CHECK(c, "connect: %lu", GLE);
    ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;FA;;;WD)(A;;FR;;;BG)", 1, &sd, NULL);
    for (int i = 0; i < 3; i++) {
        const char *p = at(t[i].local);
        put(p, OLD); CHECK(SetFileSecurityA(p, DACL_SECURITY_INFORMATION, sd), "its descriptor: %lu", GLE); strcpy(before, acl_of(p));
        const BOOL r = FtpGetFileA(c, t[i].remote, p, FALSE, 0, FTP_TRANSFER_TYPE_BINARY, 0);
        CHECK(r == t[i].ok, "%s to %s: %d, %lu", t[i].remote, t[i].local, r, GLE);
        CHECK(!strcmp(got(p, NULL), r ? "all of it" : OLD), "%s to %s: the file holds '%.40s'", t[i].remote, t[i].local, got(p, NULL));
        CHECK(!strcmp(before, acl_of(p)) && strstr(before, "BG"), "%s: its descriptor was %s, is %s", t[i].local, before, acl_of(p));
    }
    HANDLE f = FindFirstFileA(at("*tmp*"), &fd); CHECK(f == INVALID_HANDLE_VALUE, "left behind: %s", fd.cFileName);
    InternetCloseHandle(s);
}

/* ---- bin */
static LONGLONG in_bin(const WCHAR *root, LONGLONG *size)
{
    SHQUERYRBINFO q = { sizeof q }; HRESULT hr = SHQueryRecycleBinW(root, &q);
    CHECK(!hr, "SHQueryRecycleBin: %08lx", hr);
    if (size) *size = q.i64Size;
    return q.i64NumItems;
}
static void recycle(const char *p)
{
    char from[MAX_PATH + 1] = { 0 }; strcpy(from, p);
    SHFILEOPSTRUCTA o = { 0 }; o.wFunc = FO_DELETE; o.pFrom = from; o.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI;
    const int r = SHFileOperationA(&o);
    CHECK(!r && !THERE(p), "%s to the bin: %d", p, r);
}
static void bin(const char *other)   /* a folder outside of drive C:, on the prefix's disk */
{
    char b[MAX_PATH]; LONGLONG size = -1;
    CHECK(!in_bin(NULL, NULL), "the bin is not empty before");
    CreateDirectoryA("C:\\toolsbin", NULL); CreateDirectoryA("C:\\toolsbin\\d", NULL);
    put("C:\\toolsbin\\one.txt", "12345"); put("C:\\toolsbin\\d\\two.txt", "123");
    snprintf(b, sizeof b, "%s\\other.txt", other); put(b, "1");
    recycle("C:\\toolsbin\\one.txt"); recycle("C:\\toolsbin\\d"); recycle(b);
    CHECK(in_bin(NULL, &size) == 2 && size == 8, "%d items, %d bytes", (int)in_bin(NULL, NULL), (int)size);
    CHECK(in_bin(L"C:\\", NULL) == 2, "C: %d items", (int)in_bin(L"C:\\", NULL));
    const HRESULT hr = SHEmptyRecycleBinW(NULL, NULL, SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);
    CHECK(!hr && !in_bin(NULL, NULL), "SHEmptyRecycleBin: %08lx, %d left", hr, (int)in_bin(NULL, NULL));   /* (tests/tools_data.sh looks for other.txt) */
}

/* ---- cmd */
static const struct { const char *cmd, *input, *held, *ro; DWORD code; const char *text, *left; } t_cmd[] = {   /* left: of d1 d2 p1 p2 p3 */
    { "del dir", NULL, NULL, NULL, 1, "<dir>\\dir\\*, Are you sure (Y/N)? \r\n", "12abc" },
    { "del dir", "n\r\n", NULL, NULL, 1, "<dir>\\dir\\*, Are you sure (Y/N)? n\r\n", "12abc" },
    { "del *.*", "n\r\n", NULL, NULL, 1, "<dir>\\*.*, Are you sure (Y/N)? n\r\n", "12abc" },
    { "del /p p1.log", "n\r\n", NULL, NULL, 0, "<dir>\\p1.log, Delete (Y/N)? n\r\n", "12abc" },
    { "del /p p1.log", "y\r\n", NULL, NULL, 0, "<dir>\\p1.log, Delete (Y/N)? y\r\n", "12bc" },   /* (the echo of the y as that of the n) */
    { "del nodir\\", NULL, NULL, NULL, 1, "The system cannot find the file specified.\r\n", "12abc" },
    { "del missing.log", NULL, NULL, NULL, 0, "Could Not Find <dir>\\missing.log\r\n", "12abc" },
    { "del p1.log missing.log p2.log", NULL, NULL, NULL, 0, "", "12c" },
    { "del p1.log", NULL, NULL, "p1.log", 0, "<dir>\\p1.log\r\nAccess is denied.\r\n", "12abc" },
    { "del *.log", NULL, NULL, "p1.log", 0, "<dir>\\p1.log\r\nAccess is denied.\r\n", "12a" },
    { "del p1.log", NULL, "p1.log", NULL, 0, "<dir>\\p1.log\r\nThe process cannot access the file because it is being used by another process.\r\n", "12abc" },
    { "rd dir", NULL, NULL, NULL, 145, "The directory is not empty.\r\n", "12abc" },
    { "rd /s dir", "n\r\n", NULL, NULL, 1, "dir, Are you sure (Y/N)? n\r\n", "12abc" },
    { "rd /s /q dir", NULL, "dir\\d1.log", NULL, 0, "dir\\d1.log - The process cannot access the file because it is being used by another process.\r\n", "1abc" },
    { "rd /s /q dir", NULL, NULL, "dir\\d1.log", 0, "", "abc" },
};
static void cmd(void)
{
    static const char *const f[] = { "dir\\d1.log", "dir\\d2.txt", "p1.log", "p2.log", "p3.log" };
    for (int i = 0; i < (int)(sizeof t_cmd / sizeof *t_cmd); i++) {
        char c[200], left[8] = "", want[400], *q; HANDLE h = NULL;
        CreateDirectoryA(at("dir"), NULL);
        for (int k = 0; k < 5; k++) { SetFileAttributesA(at(f[k]), FILE_ATTRIBUTE_NORMAL); put(at(f[k]), f[k]); }
        if (t_cmd[i].held) h = CreateFileA(at(t_cmd[i].held), GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (t_cmd[i].ro) SetFileAttributesA(at(t_cmd[i].ro), FILE_ATTRIBUTE_READONLY);
        snprintf(c, sizeof c, "cmd.exe /c %s", t_cmd[i].cmd);
        const DWORD e = run(c, t_cmd[i].input);
        if (h) CloseHandle(h);
        for (int k = 0; k < 5; k++) if (THERE(at(f[k]))) strncat(left, "12abc" + k, 1);
        snprintf(want, sizeof want, "%s", t_cmd[i].text);
        if ((q = strstr(want, "<dir>"))) snprintf(q, sizeof want - (q - want), "%s%s", D, strstr(t_cmd[i].text, "<dir>") + 5);
        CHECK(e == t_cmd[i].code && !strcmp(said, want) && !strcmp(left, t_cmd[i].left), "%s < %s: %lu, left %s, '%s', not %lu, %s, '%s'", t_cmd[i].cmd, t_cmd[i].input ? t_cmd[i].input : "", e, left, said, t_cmd[i].code, t_cmd[i].left, want);
    }
}

/* ---- hive */
static void hive(void)
{
    char file[MAX_PATH], reg[MAX_PATH], c[600]; HKEY k; BOOLEAN was; DWORD keys = 9, values = 9;
    BOOLEAN (WINAPI *priv)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "RtlAdjustPrivilege");
    priv(17, TRUE, FALSE, &was); priv(18, TRUE, FALSE, &was);   /* SeBackup, SeRestore */
    strcpy(file, at("tools.dat")); strcpy(reg, at("minus.reg"));
    put(reg, "REGEDIT4\r\n\r\n[-HKEY_USERS\\ToolsHive]\r\n");
    CHECK(!RegCreateKeyA(HKEY_CURRENT_USER, "ToolsHive\\sub\\below", &k), "keys"); RegCloseKey(k);
    CHECK(!RegOpenKeyA(HKEY_CURRENT_USER, "ToolsHive", &k) && !RegSetValueExA(k, "v", 0, REG_SZ, (const BYTE *)"x", 2) && !RegSaveKeyA(k, file, NULL), "a hive"); RegCloseKey(k);
    RegDeleteTreeA(HKEY_CURRENT_USER, "ToolsHive");
    CHECK(!RegLoadKeyA(HKEY_USERS, "ToolsHive", file), "RegLoadKey");
    snprintf(c, sizeof c, "C:\\windows\\regedit.exe /s \"%s\"", reg);
    const DWORD e = run(c, NULL);
    for (int again = 0; again < 2; again++) {
        CHECK(!RegOpenKeyA(HKEY_USERS, "ToolsHive", &k) && !RegQueryInfoKeyA(k, NULL, NULL, NULL, &keys, NULL, NULL, &values, NULL, NULL, NULL, NULL), "the root is gone"); RegCloseKey(k);
        CHECK(!e && !keys && values == 1, "regedit /s: %lu, %s: %lu keys, %lu values", e, again ? "loaded again" : "then", keys, values);
        CHECK(!RegUnLoadKeyA(HKEY_USERS, "ToolsHive") && (again || !RegLoadKeyA(HKEY_USERS, "ToolsHive", file)), "RegUnLoadKey");
    }
}

/* ---- roots */
static void roots(void)
{
    static const struct { HKEY root; const char *full, *sub; } t[] = {   /* %s: the user's SID */
        { HKEY_USERS, "HKEY_USERS", "%s_Classes" }, { HKEY_USERS, "HKEY_USERS", "%s" }, { HKEY_USERS, "HKEY_USERS", ".DEFAULT" }, { HKEY_USERS, "HKEY_USERS", "S-1-5-18" },
        { HKEY_USERS, "HKEY_USERS", "S-1-5-19" }, { HKEY_USERS, "HKEY_USERS", "S-1-5-20" }, { HKEY_CURRENT_USER, "HKEY_CURRENT_USER", "" }, { HKEY_CLASSES_ROOT, "HKEY_CLASSES_ROOT", "" },
        { HKEY_LOCAL_MACHINE, "HKEY_LOCAL_MACHINE", "" }, { HKEY_USERS, "HKEY_USERS", "" }, { HKEY_CURRENT_CONFIG, "HKEY_CURRENT_CONFIG", "" },
        { HKEY_CURRENT_USER, "HKEY_CURRENT_USER", "ToolsLink" }, { HKEY_USERS, "HKEY_USERS", "ToolsLink" }, { HKEY_LOCAL_MACHINE, "HKEY_LOCAL_MACHINE", "ToolsLink" },
        { HKEY_CURRENT_USER, "HKEY_CURRENT_USER", "ToolsUsers\\ToolsHive" } };
    char user[200], *sid = NULL, reg[MAX_PATH], text[400], c[600]; DWORD n = sizeof user; HANDLE tok; HKEY k; BOOLEAN was;
    BOOLEAN (WINAPI *priv)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "RtlAdjustPrivilege");
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && GetTokenInformation(tok, TokenUser, user, n, &n) && ConvertSidToStringSidA(((TOKEN_USER *)user)->User.Sid, &sid), "the SID"); CloseHandle(tok);
    priv(17, TRUE, FALSE, &was); priv(18, TRUE, FALSE, &was);
    /* a hive from a file under other names: links to it from each root, and one to HKEY_USERS */
    strcpy(c, at("link.dat")); strcpy(reg, at("roots.reg"));
    CHECK(!RegCreateKeyA(HKEY_CURRENT_USER, "ToolsHive\\keep", &k), "keys"); RegCloseKey(k);
    CHECK(!RegOpenKeyA(HKEY_CURRENT_USER, "ToolsHive", &k) && !RegSaveKeyA(k, c, NULL), "a hive"); RegCloseKey(k);
    CHECK(!RegDeleteTreeA(HKEY_CURRENT_USER, "ToolsHive") && !RegLoadKeyA(HKEY_USERS, "ToolsHive", c), "RegLoadKey");
    for (int i = 11; i < 15; i++) {
        const WCHAR *to = i < 14 ? L"\\REGISTRY\\USER\\ToolsHive" : L"\\REGISTRY\\USER";
        CHECK(!RegCreateKeyExA(t[i].root, i < 14 ? "ToolsLink" : "ToolsUsers", 0, NULL, REG_OPTION_CREATE_LINK | REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &k, NULL)
            && !RegSetValueExW(k, L"SymbolicLinkValue", 0, REG_LINK, (const BYTE *)to, 2 * lstrlenW(to)), "link %d", i); RegCloseKey(k);
    }
    for (int i = 0; i < (int)(sizeof t / sizeof *t); i++) {
        char sub[200], mark[260]; snprintf(sub, sizeof sub, t[i].sub, sid); snprintf(mark, sizeof mark, "%s%sToolsKeep%s", sub, *sub ? "\\" : "", t[i].root == HKEY_LOCAL_MACHINE || (t[i].root == HKEY_USERS && !*sub) ? "" : "\\below");
        const char *keep = !*sub && t[i].root == HKEY_LOCAL_MACHINE ? "SOFTWARE" : !*sub && t[i].root == HKEY_USERS ? ".DEFAULT" : mark;
        if (keep == mark) { const LONG e = RegCreateKeyA(t[i].root, mark, &k); CHECK(!e, "%s\\%s: %ld", t[i].full, mark, e); RegCloseKey(k); }
        snprintf(text, sizeof text, "REGEDIT4\r\n\r\n[-%s%s%s]\r\n", t[i].full, *sub ? "\\" : "", sub); put(reg, text);
        snprintf(c, sizeof c, "C:\\windows\\regedit.exe /s \"%s\"", reg);
        const DWORD e = run(c, NULL); const LONG there = RegOpenKeyA(t[i].root, keep, &k);
        CHECK(!e && !there, "[-%s%s%s]: exit code %lu, %s: %ld", t[i].full, *sub ? "\\" : "", sub, e, keep, there); if (!there) RegCloseKey(k);
    }
    CHECK(!RegUnLoadKeyA(HKEY_USERS, "ToolsHive"), "RegUnLoadKey"); LocalFree(sid);
}

/* ---- ports */
static void ports(void)
{
    HRESULT (WINAPI *port)(DWORD, DWORD *) = proc("iertutil", "GetPortFromUrlScheme");
    static const struct { DWORD scheme, port; } t[] = { { 1, 21 }, { 2, 80 }, { 3, 70 }, { 6 /* NNTP */, 119 }, { 7 /* TELNET */, 23 }, { 8 /* WAIS */, 210 }, { 11, 443 } };
    for (int i = 0; i < 7; i++) { DWORD p = 0; const HRESULT hr = port(t[i].scheme, &p); CHECK(!hr && p == t[i].port, "scheme %lu: %08lx, port %lu", t[i].scheme, hr, p); }
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } t[] = { { "saves", saves }, { "ftp", ftp }, { "cmd", cmd }, { "hive", hive }, { "roots", roots }, { "ports", ports } };
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) return 2;
    GetTempPathA(MAX_PATH - 20, D); sprintf(D + strlen(D), "td%lu", GetCurrentProcessId()); CreateDirectoryA(D, NULL);
    if (!strcmp(argv[1], "bin") && argc > 2) bin(argv[2]);
    else if (!strcmp(argv[1], "look")) CHECK(!in_bin(NULL, NULL), "the bin is not empty");
    else for (int a = 1; a < argc; a++) { int ran = 0; for (int i = 0; i < 6; i++) if (!strcmp(argv[a], t[i].name)) { t[i].f(); ran = 1; } CHECK(ran, "no part %s", argv[a]); }
    if (!fails) printf("TOOLS DATA OK\n");
    return fails != 0;
}
