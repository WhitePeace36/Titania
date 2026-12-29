/*
 * wave_1035_stub_burn_w3: P1/P2 stub burn, wave 3 (core OS, network/web, security).
 *   1. wininet -noname #108-#111 ImportCookieFileA/W, ExportCookieFileA/W: Netscape cookies.txt both ways, persistent
 *      cookies only, append keeps one header; #101 DoConnectoidsExist; #104/#105 HttpCheckDavComplianceA/W (were a
 *      0-argument stub that unbalanced the i386 stack). UrlCacheFreeGlobalSpace frees down to the target size (it
 *      emptied the whole cache).
 *   2. urlmon -noname #108 IsInternetESCEnabledLocal (ZoneMap IEHarden), #111 IsProtectedModeURL (Win11 stub: 1).
 *   3. SetThreadPreferredUILanguages2 / RestoreThreadPreferredUILanguages and their Rtl forms: the snapshot really
 *      restores the thread's languages (it was always NULL and the restore did nothing).
 *   4. DnsValidateServerStatus asks the server (loopback responder) and reports refused / no SOA / answer /
 *      unreachable / no response / bad address / bad name; Dns_GetRandomXid is random (was a counter).
 *   5. BaseIsDosApplication: .exe/.com/.pif by suffix; RtlGetFileMUIPath does GetFileMUIPath's lookup.
 *   6. userenv: RefreshPolicy(Ex) / GenerateGPNotification set the RegisterGPNotification events, shared with
 *      kernelbase's *Internal list; EnterCriticalPolicySection excludes; ForceSyncFgPolicy / FreeGPOList are kernelbase's.
 *   7. i386: every new export pops exactly its stdcall arguments.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wininet.h>
#include <stdio.h>
#include <string.h>
#include "abi32.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); fails++; } } while (0)

static void *sym(const char *dll, const char *name)
{
    HMODULE m = LoadLibraryA(dll);
    void *f = m ? (void *)(INT_PTR)GetProcAddress(m, name) : NULL;
    if (!f) printf("missing %s!%s\n", dll, IS_INTRESOURCE(name) ? "(ordinal)" : name);
    return f;
}
#define ORD(n) ((LPCSTR)(ULONG_PTR)(n))

#ifdef __i386__
static int drift(FARPROC f, int n, unsigned a0, unsigned a1, unsigned a2, unsigned a3, unsigned a4, unsigned a5, unsigned a6)
{
    unsigned args[7] = { a0, a1, a2, a3, a4, a5, a6 };
    return f ? abi32_esp_drift((const void *)f, args, n, 0, NULL) : -1;
}
#endif

/* ------------------------------------------------------------------ 1. wininet */

static char *read_all(const char *path, DWORD *len)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    DWORD sz = GetFileSize(h, NULL), got = 0;
    char *b = (char *)calloc(sz + 1, 1);
    if (b && !ReadFile(h, b, sz, &got, NULL)) got = 0;
    CloseHandle(h);
    if (b) b[got] = 0;
    *len = got;
    return b;
}
static int count_of(const char *hay, const char *needle)
{
    int n = 0;
    for (const char *p = hay; (p = strstr(p, needle)); p++) n++;
    return n;
}
static void write_file(const char *path, const char *text)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD put = 0;
    if (h != INVALID_HANDLE_VALUE) { WriteFile(h, text, (DWORD)strlen(text), &put, NULL); CloseHandle(h); }
}

static void test_cookie_files(char *tmp)
{
    typedef BOOL (WINAPI *imp_a_t)(const char *);
    typedef BOOL (WINAPI *imp_w_t)(const WCHAR *);
    typedef BOOL (WINAPI *exp_a_t)(const char *, BOOL);
    typedef BOOL (WINAPI *exp_w_t)(const WCHAR *, BOOL);
    typedef BOOL (WINAPI *setc_t)(const char *, const char *, const char *);
    typedef BOOL (WINAPI *getcx_t)(const char *, const char *, char *, DWORD *, DWORD, void *);
    imp_a_t impA = (imp_a_t)sym("wininet.dll", ORD(108));
    exp_a_t expA = (exp_a_t)sym("wininet.dll", ORD(109));
    imp_w_t impW = (imp_w_t)sym("wininet.dll", ORD(110));
    exp_w_t expW = (exp_w_t)sym("wininet.dll", ORD(111));
    setc_t setc = (setc_t)sym("wininet.dll", "InternetSetCookieA");
    getcx_t getcx = (getcx_t)sym("wininet.dll", "InternetGetCookieExA");
    CHECK(impA && expA && impW && expW && setc && getcx);
    if (!impA || !expA || !impW || !expW || !setc || !getcx) return;
    CHECK(GetProcAddress(GetModuleHandleA("wininet.dll"), "ImportCookieFileA") == NULL);   /* ordinal-only, as on Windows */

    char path[MAX_PATH], path2[MAX_PATH];
    WCHAR wpath[MAX_PATH], wpath2[MAX_PATH];
    snprintf(path, sizeof path, "%sw1035_cookies.txt", tmp);
    snprintf(path2, sizeof path2, "%sw1035_import.txt", tmp);
    MultiByteToWideChar(CP_ACP, 0, path, -1, wpath, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, path2, -1, wpath2, MAX_PATH);

    CHECK(setc("http://w1035.example/", "pc", "v1; expires=Fri, 01 Jan 2100 00:00:00 GMT"));
    CHECK(setc("http://w1035.example/", "sc", "v2"));   /* a session cookie: not exported */
    SetLastError(0xdead);
    CHECK(expA(path, FALSE) && GetLastError() == 0);
    DWORD len = 0;
    char *t = read_all(path, &len);
    CHECK(t != NULL);
    if (t) {
        CHECK(count_of(t, "# Netscape HTTP Cookie File") == 1);
        /* no domain= : WinINet's legacy domain cookie (host-only needs INTERNET_COOKIE_APPLY_HOST_ONLY), so subdomains match */
        CHECK(strstr(t, "\nw1035.example\tTRUE\t/\tFALSE\t") != NULL);   /* no dot: run10/sweep137 q1440.cookie.wave_1035.no_domain */
        CHECK(strstr(t, "\tpc\tv1\n") != NULL);
        CHECK(strstr(t, "\tsc\t") == NULL);
        free(t);
    }
    CHECK(expW(wpath, TRUE));   /* appended: the cookie twice, the header once */
    t = read_all(path, &len);
    if (t) { CHECK(count_of(t, "# Netscape HTTP Cookie File") == 1 && count_of(t, "\tpc\tv1\n") == 2); free(t); }
    CHECK(expW(wpath, FALSE));  /* rewritten */
    t = read_all(path, &len);
    if (t) { CHECK(count_of(t, "\tpc\tv1\n") == 1); free(t); }

    write_file(path2,
               "# Netscape HTTP Cookie File\r\n"
               "\r\n"
               ".imp1035.example\tTRUE\t/\tFALSE\t4102444800\timp\tval\r\n"
               "nodot1035.example\tFALSE\t/\tFALSE\t4102444800\timp\tval\r\n"
               "old1035.example\tFALSE\t/\tFALSE\t1000\texpired\tgone\n"
               "bad1035.example\tFALSE\t/\tFALSE\tsoon\tbad\tline\n"
               "short\tline\n"
               "#HttpOnly_ho1035.example\tFALSE\t/\tFALSE\t4102444800\tho\tsecret\n");
    SetLastError(0xdead);
    CHECK(impW(wpath2) && GetLastError() == 0);
    char buf[512]; DWORD n = sizeof buf;
    /* not with a dot before the domain, always for subdomains: run8/sweep124 q1440.import.dot.TRUE, .no_dot.FALSE */
    CHECK(!getcx("http://www.imp1035.example/", NULL, buf, &n, 0, NULL) && GetLastError() == ERROR_NO_MORE_ITEMS);
    n = sizeof buf;
    CHECK(!getcx("http://imp1035.example/", NULL, buf, &n, 0, NULL));
    n = sizeof buf;
    CHECK(getcx("http://www.nodot1035.example/", NULL, buf, &n, 0, NULL) && !strcmp(buf, "imp=val"));
    n = sizeof buf;
    CHECK(!getcx("http://old1035.example/", NULL, buf, &n, 0, NULL));
    n = sizeof buf;
    CHECK(!getcx("http://bad1035.example/", NULL, buf, &n, 0, NULL));
    n = sizeof buf;
    CHECK(!getcx("http://ho1035.example/", NULL, buf, &n, 0, NULL));   /* HttpOnly: not to a script read */
    n = sizeof buf;
    CHECK(getcx("http://ho1035.example/", NULL, buf, &n, 0x2000 /* INTERNET_COOKIE_HTTPONLY */, NULL) && strstr(buf, "ho=secret"));
    CHECK(impA(path2));

    SetLastError(0); CHECK(!impA(NULL) && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0); CHECK(!impW(L"") && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0); CHECK(!expA((const char *)16, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); CHECK(!expW(NULL, TRUE) && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0);
    CHECK(!impA("C:\\w1035_no_such_dir\\c.txt") && (GetLastError() == ERROR_PATH_NOT_FOUND || GetLastError() == ERROR_FILE_NOT_FOUND));
    SetLastError(0);
    CHECK(!expA("C:\\w1035_no_such_dir\\c.txt", FALSE) && GetLastError() == ERROR_PATH_NOT_FOUND);
    DeleteFileA(path);
    DeleteFileA(path2);
}

static void test_wininet_ordinals(void)
{
    typedef BOOL (WINAPI *dce_t)(void);
    typedef BOOL (WINAPI *davA_t)(const char *, const char *, BOOL *, HWND, void *);
    typedef BOOL (WINAPI *davW_t)(const WCHAR *, const WCHAR *, BOOL *, HWND, void *);
    dce_t dce = (dce_t)sym("wininet.dll", ORD(101));
    davA_t davA = (davA_t)sym("wininet.dll", ORD(104));
    davW_t davW = (davW_t)sym("wininet.dll", ORD(105));
    CHECK(dce && davA && davW);
    if (!dce || !davA || !davW) return;
    CHECK(!dce());   /* no dial-up phonebook entry in a fresh prefix */
    BOOL found = 7;
    SetLastError(0); CHECK(!davA(NULL, "1", &found, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); CHECK(!davW(L"http://x/", NULL, &found, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); CHECK(!davW(L"http://x/", L"1", NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    found = 7;
    SetLastError(0); CHECK(!davW(L"not a url", L"1", &found, NULL, NULL) && GetLastError() == 12016 /* INVALID_OPERATION */ && found == FALSE);
    found = 7;
    SetLastError(0); CHECK(!davA("not a url", "1", &found, NULL, NULL) && GetLastError() == 12016 && found == FALSE);
}

static BOOL cache_add(const char *url, DWORD bytes)
{
    char file[MAX_PATH];
    if (!CreateUrlCacheEntryA(url, 0, "bin", file, 0)) return FALSE;
    HANDLE h = CreateFileA(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    static char zero[4096];
    DWORD put = 0;
    WriteFile(h, zero, bytes, &put, NULL);
    CloseHandle(h);
    FILETIME ft = { 0, 0 };
    return CommitUrlCacheEntryA(url, file, ft, ft, NORMAL_CACHE_ENTRY, NULL, 0, NULL, NULL);
}
static BOOL cache_has(const char *url)
{
    DWORD cb = 0;
    return GetUrlCacheEntryInfoA(url, NULL, &cb) || GetLastError() == ERROR_INSUFFICIENT_BUFFER;
}

static void test_cache_free(void)
{
    typedef DWORD (WINAPI *free_t)(ULONGLONG, DWORD);
    typedef DWORD (WINAPI *size_t_)(DWORD, ULONGLONG *, ULONGLONG *);
    free_t fr = (free_t)sym("wininet.dll", "UrlCacheFreeGlobalSpace");
    size_t_ gs = (size_t_)sym("wininet.dll", "UrlCacheGetGlobalCacheSize");
    CHECK(fr && gs);
    if (!fr || !gs) return;
    CHECK(fr(0, 0) == 0);   /* empties every unlocked entry */
    ULONGLONG sz = 1, lim = 0;
    CHECK(gs(0, &sz, &lim) == 0 && sz == 0);
    const char *a = "http://a1035.example/old.bin", *b = "http://b1035.example/new.bin";
    CHECK(cache_add(a, 1000));
    Sleep(50);
    CHECK(cache_add(b, 2000));
    CHECK(gs(0, &sz, &lim) == 0 && sz == 3000);
    CHECK(fr(3000, 0) == 0 && cache_has(a) && cache_has(b));   /* already small enough: nothing goes */
    CHECK(fr(2500, 0) == 0 && !cache_has(a) && cache_has(b));  /* the least recently used goes first, only it */
    CHECK(gs(0, &sz, &lim) == 0 && sz == 2000);
    CHECK(fr(0, 0) == 0 && !cache_has(b));
}

/* ------------------------------------------------------------------ 2. urlmon */

static void set_dword(HKEY root, const char *key, const char *name, DWORD v)
{
    HKEY k;
    if (RegCreateKeyExA(root, key, 0, NULL, 0, KEY_SET_VALUE, NULL, &k, NULL) == ERROR_SUCCESS) {
        RegSetValueExA(k, name, 0, REG_DWORD, (const BYTE *)&v, sizeof v);
        RegCloseKey(k);
    }
}
static void del_value(HKEY root, const char *key, const char *name)
{
    HKEY k;
    if (RegOpenKeyExA(root, key, 0, KEY_SET_VALUE, &k) == ERROR_SUCCESS) { RegDeleteValueA(k, name); RegCloseKey(k); }
}

static void test_urlmon(void)
{
    typedef BOOL (WINAPI *esc_t)(void);
    typedef HRESULT (__cdecl *pm_t)(const WCHAR *);   /* the Win11 i386 stub pops nothing: the caller cleans */
    esc_t esc = (esc_t)sym("urlmon.dll", ORD(108));
    pm_t pm = (pm_t)sym("urlmon.dll", ORD(111));
    CHECK(esc && pm);
    if (!esc || !pm) return;
    CHECK(GetProcAddress(GetModuleHandleA("urlmon.dll"), "IsProtectedModeURL") == NULL);
    const char *zm = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap";
    del_value(HKEY_CURRENT_USER, zm, "IEHarden");
    CHECK(!esc());
    set_dword(HKEY_CURRENT_USER, zm, "IEHarden", 1);
    CHECK(esc());
    set_dword(HKEY_CURRENT_USER, zm, "IEHarden", 0);
    CHECK(!esc());
    del_value(HKEY_CURRENT_USER, zm, "IEHarden");

    /* Win11 26100: a stub that returns 1 whatever the URL, zone policy or NULL (live sweep85 oracle) */
    const char *z3 = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Zones\\3";
    set_dword(HKEY_CURRENT_USER, z3, "2500", 3);
    CHECK(pm(L"http://www.example.com/") == 1);
    del_value(HKEY_CURRENT_USER, z3, "2500");
    CHECK(pm(L"file:///C:/windows/win.ini") == 1);
    CHECK(pm(NULL) == 1);
}

/* ------------------------------------------------------------------ 3. UI language snapshots */

static void test_ui_snapshot(void)
{
    typedef BOOL (WINAPI *set2_t)(DWORD, const WCHAR *, ULONG *, void **);
    typedef void (WINAPI *rest_t)(void *);
    typedef LONG (WINAPI *rset2_t)(DWORD, const WCHAR *, ULONG *, void **);
    typedef LONG (WINAPI *rrest_t)(void *);
    set2_t set2 = (set2_t)sym("kernelbase.dll", "SetThreadPreferredUILanguages2");
    rest_t rest = (rest_t)sym("kernelbase.dll", "RestoreThreadPreferredUILanguages");
    rset2_t rset2 = (rset2_t)sym("ntdll.dll", "RtlSetThreadPreferredUILanguages2");
    rrest_t rrest = (rrest_t)sym("ntdll.dll", "RtlRestoreThreadPreferredUILanguages");
    CHECK(set2 && rest && rset2 && rrest);
    if (!set2 || !rest || !rset2 || !rrest) return;
    ULONG num = 0;
    CHECK(SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, L"de-DE\0", &num) && num == 1);
    CHECK(GetThreadUILanguage() == 0x0407);
    void *snap = (void *)1;
    num = 0;
    CHECK(set2(MUI_LANGUAGE_NAME, L"fr-FR\0", &num, &snap) && num == 1 && snap != NULL && snap != (void *)1);
    CHECK(GetThreadUILanguage() == 0x040C);
    rest(snap);
    CHECK(GetThreadUILanguage() == 0x0407);
    WCHAR list[64]; ULONG cnt = 0, sz = 64;
    CHECK(GetThreadPreferredUILanguages(MUI_LANGUAGE_NAME | MUI_THREAD_LANGUAGES, &cnt, list, &sz) && cnt >= 1 && !wcscmp(list, L"de-DE"));
    /* the Rtl forms: NTSTATUS, same snapshot */
    snap = NULL;
    CHECK(rset2(MUI_LANGUAGE_NAME, L"it-IT\0", &num, &snap) == 0 && snap != NULL && GetThreadUILanguage() == 0x0410);
    CHECK(rrest(snap) == 0 && GetThreadUILanguage() == 0x0407);
    /* no snapshot asked: a plain change */
    CHECK(set2(MUI_LANGUAGE_NAME, L"es-ES\0", NULL, NULL) && GetThreadUILanguage() == 0x0C0A);
    CHECK(SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, L"de-DE\0", NULL));
    /* failures leave the languages and give no snapshot */
    snap = (void *)1;
    SetLastError(0);
    CHECK(!set2(MUI_LANGUAGE_NAME | MUI_LANGUAGE_ID, L"fr-FR\0", NULL, &snap) && GetLastError() == ERROR_INVALID_PARAMETER && snap == NULL);
    SetLastError(0);
    CHECK(!set2(MUI_LANGUAGE_NAME, L"fr-FR\0", NULL, (void **)16) && GetLastError() == ERROR_INVALID_PARAMETER);
    snap = (void *)1;
    CHECK(!set2(MUI_LANGUAGE_NAME, L"xx-W1035\0", NULL, &snap) && snap == NULL);
    CHECK(rset2(MUI_LANGUAGE_NAME | MUI_LANGUAGE_ID, L"fr-FR\0", NULL, NULL) == (LONG)0xC000000D);
    CHECK(GetThreadUILanguage() == 0x0407);
    /* not a snapshot: ignored */
    DWORD junk[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    rest(NULL);
    rest(junk);
    CHECK(rrest(junk) == 0 && GetThreadUILanguage() == 0x0407 && junk[0] == 1);
    /* a snapshot restores once: the second restore of the same handle is ignored */
    snap = NULL;
    CHECK(set2(MUI_LANGUAGE_NAME, L"fr-FR\0", NULL, &snap) && snap != NULL);
    rest(snap);
    CHECK(GetThreadUILanguage() == 0x0407);
    CHECK(SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, L"it-IT\0", NULL));
    rest(snap);
    CHECK(rrest(snap) == 0 && GetThreadUILanguage() == 0x0410);
    CHECK(SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, L"de-DE\0", NULL));
    /* an unreadable list (no second NUL before a PAGE_NOACCESS page): ERROR_NOACCESS / STATUS_ACCESS_VIOLATION */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 2 * si.dwPageSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old = 0;
    CHECK(pg && VirtualProtect(pg + si.dwPageSize, si.dwPageSize, PAGE_NOACCESS, &old));
    if (pg) {
        WCHAR *tail = (WCHAR *)(pg + si.dwPageSize) - 6;
        memcpy(tail, L"fr-FR", 6 * sizeof(WCHAR));   /* "fr-FR\0", the list's end lies in the guard page */
        snap = (void *)1;
        SetLastError(0);
        CHECK(!set2(MUI_LANGUAGE_NAME, tail, NULL, &snap) && GetLastError() == ERROR_NOACCESS && snap == NULL);
        CHECK(rset2(MUI_LANGUAGE_NAME, tail, NULL, NULL) == (LONG)0xC0000005);
        CHECK(rset2(MUI_LANGUAGE_NAME, (const WCHAR *)(pg + si.dwPageSize), NULL, NULL) == (LONG)0xC0000005);
        SetLastError(0);
        CHECK(!SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, tail, NULL) && GetLastError() == ERROR_NOACCESS);
        CHECK(GetThreadUILanguage() == 0x0407);
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    CHECK(SetThreadPreferredUILanguages(0, NULL, NULL));
}

/* ------------------------------------------------------------------ 4. dnsapi */

static volatile LONG resp_mode;   /* 0 refused, 1 SOA answer, 2 no records, 3 server failure, 4 silent */
static DWORD WINAPI responder(void *arg)
{
    SOCKET s = (SOCKET)(ULONG_PTR)arg;
    for (;;) {
        unsigned char q[512], r[600];
        struct sockaddr_in from; int fl = sizeof from;
        int n = recvfrom(s, (char *)q, sizeof q, 0, (struct sockaddr *)&from, &fl);
        if (n < 12) return 0;
        LONG mode = resp_mode;
        if (mode == 4) continue;
        memcpy(r, q, (size_t)n);
        r[2] = (unsigned char)(0x80 | (q[2] & 1)); r[3] = (unsigned char)(mode == 0 ? 5 : mode == 3 ? 2 : 0);
        int len = n;
        if (mode == 1) {
            static const unsigned char soa[] = { 0xC0, 0x0C, 0, 6, 0, 1, 0, 0, 0, 60, 0, 22, 0, 0,
                                                 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5 };
            r[7] = 1;
            memcpy(r + len, soa, sizeof soa);
            len += (int)sizeof soa;
        }
        sendto(s, (const char *)r, len, 0, (struct sockaddr *)&from, fl);
    }
}

static void test_dns(void)
{
    typedef DWORD (WINAPI *vss_t)(const void *, const WCHAR *, DWORD *);
    typedef WORD (WINAPI *xid_t)(void *);
    vss_t vss = (vss_t)sym("dnsapi.dll", "DnsValidateServerStatus");
    xid_t xid = (xid_t)sym("dnsapi.dll", "Dns_GetRandomXid");
    CHECK(vss && xid);
    if (!vss || !xid) return;
    struct sockaddr_in sa; memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    DWORD st = 77;
    CHECK(vss(NULL, L"example.com", &st) == ERROR_INVALID_PARAMETER);
    CHECK(vss(&sa, NULL, &st) == ERROR_INVALID_PARAMETER);
    CHECK(vss(&sa, L"example.com", NULL) == ERROR_INVALID_PARAMETER);
    CHECK(vss(&sa, L"example.com", &st) == 0 && st == 1);   /* 0.0.0.0: DNS_VALSVR_ERROR_INVALID_ADDR */
    sa.sin_addr.s_addr = htonl(0xFFFFFFFFu); st = 77;
    CHECK(vss(&sa, L"example.com", &st) == 0 && st == 4);
    sa.sin_addr.s_addr = htonl(0xE0000001u); st = 77;
    CHECK(vss(&sa, L"example.com", &st) == 0 && st == 1);
    struct sockaddr_in6 s6; memset(&s6, 0, sizeof s6);
    s6.sin6_family = AF_INET6; st = 77;
    CHECK(vss(&s6, L"example.com", &st) == 0 && st == 1);   /* :: */
    sa.sin_family = 99; sa.sin_addr.s_addr = htonl(0x7F000001u); st = 77;
    CHECK(vss(&sa, L"example.com", &st) == 0 && st == 1);
    sa.sin_family = AF_INET; st = 77;
    CHECK(vss(&sa, L"a..b", &st) == 0 && st == 2);          /* DNS_VALSVR_ERROR_INVALID_NAME */
    st = 77;
    CHECK(vss(&sa, L"", &st) == 0 && st == 2);

    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in lo; memset(&lo, 0, sizeof lo);
    lo.sin_family = AF_INET; lo.sin_addr.s_addr = htonl(0x7F000001u);
    int ll = sizeof lo;
    CHECK(s != INVALID_SOCKET && bind(s, (struct sockaddr *)&lo, sizeof lo) == 0 && getsockname(s, (struct sockaddr *)&lo, &ll) == 0);
    HANDLE th = CreateThread(NULL, 0, responder, (void *)(ULONG_PTR)s, 0, NULL);
    static const DWORD want[] = { 6 /* REFUSED */, 0 /* valid */, 5 /* NO_AUTH */, 0xFF /* UNKNOWN */ };
    for (LONG m = 0; m < 4; m++) {
        resp_mode = m; st = 77;
        CHECK(vss(&lo, L"w1035.example", &st) == 0);
        if (st != want[m]) printf("mode %ld: status %lu\n", (long)m, (unsigned long)st);
        CHECK(st == want[m]);
    }
    resp_mode = 4; st = 77;
    DWORD t0 = GetTickCount();
    CHECK(vss(&lo, L"w1035.example", &st) == 0 && st == 4);   /* DNS_VALSVR_ERROR_NO_RESPONSE */
    CHECK(GetTickCount() - t0 < 10000);
    closesocket(s);   /* ends the responder */
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    st = 77;
    CHECK(vss(&lo, L"w1035.example", &st) == 0 && (st == 3 || st == 4));   /* nothing listens now: unreachable */
    WSACleanup();

    WORD x[64];
    int seq = 0, same = 0;
    for (int i = 0; i < 64; i++) x[i] = xid(NULL);
    for (int i = 1; i < 64; i++) { seq += x[i] == (WORD)(x[i - 1] + 1); same += x[i] == x[i - 1]; }
    CHECK(seq < 8 && same < 8);   /* not a counter */
}

/* ------------------------------------------------------------------ 5. BaseIsDosApplication, RtlGetFileMUIPath */

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } ustr_t;

static ULONG dos_app(ULONG (WINAPI *f)(const ustr_t *, LONG), const WCHAR *s)
{
    ustr_t u = { (USHORT)(wcslen(s) * 2), (USHORT)(wcslen(s) * 2 + 2), (WCHAR *)s };
    return f(&u, (LONG)0xC000007B);
}

static void test_dos_and_mui(char *tmp)
{
    typedef ULONG (WINAPI *dos_t)(const ustr_t *, LONG);
    dos_t dos = (dos_t)sym("kernel32.dll", "BaseIsDosApplication");
    CHECK(dos != NULL);
    if (dos) {
        CHECK(dos_app(dos, L"C:\\dos\\GAME.EXE") == 1);
        CHECK(dos_app(dos, L"C:\\dos\\prog.Com") == 2);
        CHECK(dos_app(dos, L"setup.pif") == 3);
        CHECK(dos_app(dos, L"readme.txt") == 0);
        CHECK(dos_app(dos, L"exe") == 0);
        CHECK(dos_app(dos, L"x.exe2") == 0);
        CHECK(dos(NULL, 0) == 0);
        ustr_t odd = { 9, 12, (WCHAR *)L"a.com" };
        CHECK(dos(&odd, 0) == 0);
        ustr_t bad = { 10, 12, (WCHAR *)16 };
        CHECK(dos(&bad, 0) == 0);
    }

    typedef LONG (WINAPI *rmui_t)(ULONG, const WCHAR *, WCHAR *, ULONG *, WCHAR *, ULONG *, ULONGLONG *);
    rmui_t rmui = (rmui_t)sym("ntdll.dll", "RtlGetFileMUIPath");
    CHECK(rmui != NULL);
    if (!rmui) return;
    char dir[MAX_PATH], sub[MAX_PATH], mui[MAX_PATH];
    snprintf(dir, sizeof dir, "%.200sw1035mui", tmp);
    snprintf(sub, sizeof sub, "%.220s\\en-US", dir);
    snprintf(mui, sizeof mui, "%.220s\\en-US\\w1035.dll.mui", dir);
    CreateDirectoryA(dir, NULL);
    CreateDirectoryA(sub, NULL);
    write_file(mui, "MUI");
    WCHAR wdll[MAX_PATH], lang[16], path[MAX_PATH];
    char dll[MAX_PATH];
    snprintf(dll, sizeof dll, "%.220s\\w1035.dll", dir);
    MultiByteToWideChar(CP_ACP, 0, dll, -1, wdll, MAX_PATH);
    ULONG ll = 16, pl = MAX_PATH;
    ULONGLONG en = 0;
    SetLastError(0x1035);
    CHECK(rmui(0, wdll, lang, &ll, path, &pl, &en) == 0 && !wcscmp(lang, L"en-US") && wcsstr(path, L"\\en-US\\w1035.dll.mui") != NULL);
    CHECK(GetLastError() == 0x1035);   /* an Rtl function: the last error is not its business */
    ll = 16; pl = MAX_PATH;
    CHECK(rmui(0, wdll, lang, &ll, path, &pl, &en) == (LONG)0x80000006);   /* STATUS_NO_MORE_FILES: enumeration done */
    ll = 1; pl = MAX_PATH; en = 0;
    CHECK(rmui(0, wdll, lang, &ll, path, &pl, &en) == (LONG)0xC0000023 && ll == 6);   /* STATUS_BUFFER_TOO_SMALL */
    ll = 16; pl = MAX_PATH; en = 0;
    CHECK(rmui(0, L"C:\\w1035_none\\x.dll", lang, &ll, path, &pl, &en) == (LONG)0x80000006);
    en = 0;
    CHECK(rmui(0, NULL, lang, &ll, path, &pl, &en) == (LONG)0xC000000D);
    CHECK(rmui(0, wdll, lang, &ll, path, &pl, NULL) == (LONG)0xC000000D);
    DeleteFileA(mui);
    RemoveDirectoryA(sub);
    RemoveDirectoryA(dir);
}

/* ------------------------------------------------------------------ 6. userenv policy */

static HANDLE g_cs_ready;
static volatile LONG g_cs_entered;
static DWORD WINAPI cs_thread(void *arg)
{
    HANDLE (WINAPI *enter)(BOOL) = (HANDLE (WINAPI *)(BOOL))((void **)arg)[0];
    BOOL (WINAPI *leave)(HANDLE) = (BOOL (WINAPI *)(HANDLE))((void **)arg)[1];
    SetEvent(g_cs_ready);
    HANDLE h = enter(FALSE);
    InterlockedExchange(&g_cs_entered, 1);
    return h && leave(h) ? 0 : 1;
}

static void test_policy(void)
{
    typedef BOOL (WINAPI *reg_t)(HANDLE, BOOL);
    typedef BOOL (WINAPI *unreg_t)(HANDLE);
    typedef BOOL (WINAPI *ref_t)(BOOL);
    typedef BOOL (WINAPI *refx_t)(BOOL, DWORD);
    typedef DWORD (WINAPI *gen_t)(BOOL, const WCHAR *, DWORD);
    typedef HANDLE (WINAPI *enter_t)(BOOL);
    typedef BOOL (WINAPI *leave_t)(HANDLE);
    typedef DWORD (WINAPI *fsync_t)(const WCHAR *);
    typedef BOOL (WINAPI *issync_t)(HANDLE, BOOL, DWORD);
    typedef BOOL (WINAPI *free_t)(void *);
    reg_t reg = (reg_t)sym("userenv.dll", "RegisterGPNotification");
    unreg_t unreg = (unreg_t)sym("userenv.dll", "UnregisterGPNotification");
    reg_t kbreg = (reg_t)sym("kernelbase.dll", "RegisterGPNotificationInternal");
    unreg_t kbunreg = (unreg_t)sym("kernelbase.dll", "UnregisterGPNotificationInternal");
    ref_t ref = (ref_t)sym("userenv.dll", "RefreshPolicy");
    refx_t refx = (refx_t)sym("userenv.dll", "RefreshPolicyEx");
    gen_t gen = (gen_t)sym("userenv.dll", "GenerateGPNotification");
    enter_t enter = (enter_t)sym("userenv.dll", "EnterCriticalPolicySection");
    leave_t leave = (leave_t)sym("userenv.dll", "LeaveCriticalPolicySection");
    fsync_t fsync = (fsync_t)sym("userenv.dll", "ForceSyncFgPolicy");
    issync_t issync = (issync_t)sym("kernelbase.dll", "IsSyncForegroundPolicyRefresh");
    free_t freew = (free_t)sym("userenv.dll", "FreeGPOListW");
    free_t freea = (free_t)sym("userenv.dll", "FreeGPOListA");
    if (!reg || !unreg || !kbreg || !kbunreg || !ref || !refx || !gen || !enter || !leave || !fsync || !issync || !freew || !freea) {
        CHECK(!"userenv/kernelbase policy exports");
        return;
    }
    HANDLE user = CreateEventW(NULL, TRUE, FALSE, NULL), mach = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE kb = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(reg(user, FALSE) && reg(mach, TRUE) && kbreg(kb, FALSE));
    CHECK(ref(FALSE));
    CHECK(WaitForSingleObject(user, 0) == WAIT_OBJECT_0 && WaitForSingleObject(kb, 0) == WAIT_OBJECT_0);   /* one list */
    CHECK(WaitForSingleObject(mach, 0) == WAIT_TIMEOUT);
    ResetEvent(user); ResetEvent(kb);
    CHECK(refx(TRUE, 1 /* RP_FORCE */));
    CHECK(WaitForSingleObject(mach, 0) == WAIT_OBJECT_0 && WaitForSingleObject(user, 0) == WAIT_TIMEOUT);
    ResetEvent(mach);
    SetLastError(0x1035);
    CHECK(gen(FALSE, L"W1035 product", 0) == 0 && GetLastError() == 0x1035);
    CHECK(WaitForSingleObject(user, 0) == WAIT_OBJECT_0 && WaitForSingleObject(mach, 0) == WAIT_TIMEOUT);
    ResetEvent(user); ResetEvent(kb);
    CHECK(gen(TRUE, (const WCHAR *)16, 0) == ERROR_NOACCESS || gen(TRUE, (const WCHAR *)16, 0) == ERROR_INVALID_PARAMETER);
    CHECK(unreg(user) && kbunreg(kb));
    SetLastError(0); CHECK(!unreg(user) && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(ref(FALSE) && WaitForSingleObject(user, 0) == WAIT_TIMEOUT && WaitForSingleObject(kb, 0) == WAIT_TIMEOUT);
    CHECK(unreg(mach));
    SetLastError(0); CHECK(!reg(NULL, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER);
    CloseHandle(user); CloseHandle(mach); CloseHandle(kb);

    /* the user policy section excludes another thread until it is left */
    HANDLE h = enter(FALSE);
    CHECK(h != NULL);
    g_cs_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_cs_entered = 0;
    void *fns[2] = { (void *)enter, (void *)leave };
    HANDLE th = CreateThread(NULL, 0, cs_thread, fns, 0, NULL);
    WaitForSingleObject(g_cs_ready, 5000);
    Sleep(150);
    CHECK(g_cs_entered == 0);
    CHECK(leave(h));
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && g_cs_entered == 1);
    DWORD code = 1;
    CHECK(GetExitCodeThread(th, &code) && code == 0);
    CloseHandle(th); CloseHandle(g_cs_ready);
    SetLastError(0); CHECK(!leave(h));   /* left already */
    SetLastError(0); CHECK(!leave(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);

    CHECK(fsync(NULL) == 0 && issync(NULL, TRUE, 0));
    CHECK(freew(NULL) && freea(NULL));
}

/* ------------------------------------------------------------------ 7. i386 stack balance */

static void test_stdcall(void)
{
#ifdef __i386__
    CHECK(drift(sym("wininet.dll", ORD(101)), 0, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("wininet.dll", ORD(104)), 5, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("wininet.dll", ORD(105)), 5, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("wininet.dll", ORD(108)), 1, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("wininet.dll", ORD(109)), 2, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("wininet.dll", ORD(110)), 1, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("wininet.dll", ORD(111)), 2, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("wininet.dll", "UrlCacheFreeGlobalSpace"), 3, 0xFFFFFFFFu, 0xFFFFFFFFu, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("urlmon.dll", ORD(108)), 0, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("urlmon.dll", ORD(111)), 0, 0, 0, 0, 0, 0, 0, 0) == 0);   /* Win11 i386 stub pops nothing */
    CHECK(drift(sym("kernelbase.dll", "SetThreadPreferredUILanguages2"), 4, 0xC, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("kernelbase.dll", "RestoreThreadPreferredUILanguages"), 1, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("ntdll.dll", "RtlSetThreadPreferredUILanguages2"), 4, 0xC, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("ntdll.dll", "RtlRestoreThreadPreferredUILanguages"), 1, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("dnsapi.dll", "DnsValidateServerStatus"), 3, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("dnsapi.dll", "Dns_GetRandomXid"), 1, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("kernel32.dll", "BaseIsDosApplication"), 2, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("ntdll.dll", "RtlGetFileMUIPath"), 7, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("userenv.dll", "RefreshPolicy"), 1, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("userenv.dll", "RefreshPolicyEx"), 2, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("userenv.dll", "GenerateGPNotification"), 3, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("userenv.dll", "LeaveCriticalPolicySection"), 1, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("userenv.dll", "FreeGPOListW"), 1, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("userenv.dll", "FreeGPOListA"), 1, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(drift(sym("userenv.dll", "ForceSyncFgPolicy"), 1, 0, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(SetThreadPreferredUILanguages(0, NULL, NULL));
#endif
}

int main(void)
{
    char tmp[MAX_PATH];
    GetTempPathA(sizeof tmp, tmp);
    test_cookie_files(tmp);
    test_wininet_ordinals();
    test_cache_free();
    test_urlmon();
    test_ui_snapshot();
    test_dns();
    test_dos_and_mui(tmp);
    test_policy();
    test_stdcall();
    if (fails) { printf("WAVE_1035 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1035 OK\n");
    return 0;
}
