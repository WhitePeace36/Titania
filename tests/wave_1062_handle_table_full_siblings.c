/* Wave 1062 (Deep Audit #37): with the process handle table full, every call that makes a handle fails with an
 * error (never success with a NULL handle, never NULL where INVALID_HANDLE_VALUE is the failure value) and releases
 * what it made: no leaked share-mode entry (ReOpenFile), no leaked named object (CreateEvent), no stuck state.
 * Covers CreateEvent/OpenEvent (named and unnamed), FindFirstFile (directory and device), CreateFile of a volume,
 * ReOpenFile, CreateToolhelp32Snapshot, OpenThreadToken, GetTokenInformation(TokenLinkedToken), OpenService,
 * LsaOpenPolicy and NotifyAddrChange. Also RtlInitUnicodeString's length cap (Win11 26100: Length 0xFFFC). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ntsecapi.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
#define CHECK(cond, fmt, ...) do { if (!(cond)) { printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); failures++; } } while (0)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef void (WINAPI *init_fn)(USTR *, const WCHAR *);
typedef LONG (WINAPI *init_ex_fn)(USTR *, const WCHAR *);

static void test_init_unicode_string(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    init_fn init = (init_fn)(void *)GetProcAddress(nt, "RtlInitUnicodeString");
    init_ex_fn init_ex = (init_ex_fn)(void *)GetProcAddress(nt, "RtlInitUnicodeStringEx");
    CHECK(init && init_ex, "ntdll RtlInitUnicodeString(Ex) missing");
    if (!init || !init_ex) return;
    WCHAR *s = (WCHAR *)malloc(40001 * sizeof(WCHAR));
    if (!s) return;
    static const int lens[] = { 6, 32766, 32767, 40000 };
    for (int i = 0; i < 4; i++) {
        int n = lens[i];
        for (int k = 0; k < n; k++) s[k] = L'a';
        s[n] = 0;
        USTR u = { 1, 1, NULL };
        init(&u, s);
        USHORT want = (USHORT)(n * 2 > 0xFFFC ? 0xFFFC : n * 2);
        CHECK(u.Length == want && u.MaximumLength == want + 2 && u.Buffer == s, "RtlInitUnicodeString(%d chars): %u/%u", n, u.Length, u.MaximumLength);
        USTR e = { 0, 0, NULL };
        LONG st = init_ex(&e, s);
        if (n * 2 > 0xFFFC) CHECK(st == (LONG)0xC0000106, "RtlInitUnicodeStringEx(%d chars) = %08lx", n, (unsigned long)st);
        else CHECK(st == 0 && e.Length == want, "RtlInitUnicodeStringEx(%d chars) = %08lx len %u", n, (unsigned long)st, e.Length);
    }
    USTR z = { 1, 1, (WCHAR *)s };
    init(&z, NULL);
    CHECK(z.Length == 0 && z.MaximumLength == 0 && z.Buffer == NULL, "RtlInitUnicodeString(NULL): %u/%u", z.Length, z.MaximumLength);
    free(s);
}

#define CAP 70000
static HANDLE *fill;
static int nfill;

static int fill_table(void)
{
    nfill = 0;
    while (nfill < CAP) {
        HANDLE h = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (!h) break;
        fill[nfill++] = h;
    }
    return nfill < CAP;
}
static void drain_table(void)
{
    while (nfill) CloseHandle(fill[--nfill]);
}

#define EXPECT_ERR(what, err) CHECK(GetLastError() == (err), "%s: error %lu, want %lu", what, (unsigned long)GetLastError(), (unsigned long)(err))

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_init_unicode_string();

    DWORD pid = GetCurrentProcessId();
    WCHAR old_name[64], new_name[64], tmp[MAX_PATH], file[MAX_PATH], pat[MAX_PATH];
    swprintf(old_name, 64, L"Local\\tt1062_old_%lu", (unsigned long)pid);
    swprintf(new_name, 64, L"Local\\tt1062_new_%lu", (unsigned long)pid);
    GetTempPathW(MAX_PATH, tmp);
    swprintf(file, MAX_PATH, L"%lstt1062_%lu.tmp", tmp, (unsigned long)pid);
    swprintf(pat, MAX_PATH, L"%ls*", tmp);

    /* prepared before the table is full */
    HANDLE named = CreateEventW(NULL, TRUE, FALSE, old_name);
    CHECK(named != NULL, "CreateEvent(%ls) %lu", old_name, (unsigned long)GetLastError());
    HANDLE f0 = CreateFileW(file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f0 != INVALID_HANDLE_VALUE, "CreateFile(temp) %lu", (unsigned long)GetLastError());
    HANDLE ptok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &ptok), "OpenProcessToken %lu", (unsigned long)GetLastError());
    HANDLE linked = NULL; DWORD got = 0;
    BOOL have_linked = ptok && GetTokenInformation(ptok, TokenLinkedToken, &linked, sizeof linked, &got);
    if (have_linked) CloseHandle(linked);
    BOOL imp = ImpersonateSelf(SecurityImpersonation);
    CHECK(imp, "ImpersonateSelf %lu", (unsigned long)GetLastError());
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    CHECK(scm != NULL, "OpenSCManager %lu", (unsigned long)GetLastError());
    HANDLE vol = CreateFileW(L"\\\\.\\C:", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    BOOL have_vol = vol != INVALID_HANDLE_VALUE;
    if (have_vol) CloseHandle(vol);

    fill = (HANDLE *)calloc(CAP, sizeof(HANDLE));
    if (!fill) { printf("calloc failed\n"); return 1; }
    if (!fill_table()) {
        printf("handle table not exhausted after %d handles (not Titania's 65536-slot table): skipping\n", CAP);
        drain_table();
    } else {
        printf("handle table full at %d handles\n", nfill);
        HANDLE h;

        SetLastError(0xdead);
        h = CreateEventW(NULL, FALSE, FALSE, NULL);
        CHECK(h == NULL, "CreateEvent (unnamed) succeeded"); EXPECT_ERR("CreateEvent (unnamed)", ERROR_NOT_ENOUGH_MEMORY);
        SetLastError(0xdead);
        h = CreateEventW(NULL, TRUE, FALSE, old_name);
        CHECK(h == NULL, "CreateEvent (existing) succeeded"); EXPECT_ERR("CreateEvent (existing)", ERROR_NOT_ENOUGH_MEMORY);
        SetLastError(0xdead);
        h = CreateEventW(NULL, TRUE, FALSE, new_name);
        CHECK(h == NULL, "CreateEvent (new) succeeded"); EXPECT_ERR("CreateEvent (new)", ERROR_NOT_ENOUGH_MEMORY);
        SetLastError(0xdead);
        h = OpenEventW(EVENT_ALL_ACCESS, FALSE, old_name);
        CHECK(h == NULL, "OpenEvent succeeded"); EXPECT_ERR("OpenEvent", ERROR_NOT_ENOUGH_MEMORY);

        WIN32_FIND_DATAW fd;
        SetLastError(0xdead);
        h = FindFirstFileW(pat, &fd);
        CHECK(h == INVALID_HANDLE_VALUE, "FindFirstFile(dir) = %p", h); EXPECT_ERR("FindFirstFile(dir)", ERROR_NOT_ENOUGH_MEMORY);
        SetLastError(0xdead);
        h = FindFirstFileW(L"NUL", &fd);   /* a device: the special handle 1, no table entry (Win11 26100) */
        CHECK(h == (HANDLE)1, "FindFirstFile(NUL) = %p", h);

        if (have_vol) {
            SetLastError(0xdead);
            h = CreateFileW(L"\\\\.\\C:", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(h == INVALID_HANDLE_VALUE, "CreateFile(\\\\.\\C:) = %p", h); EXPECT_ERR("CreateFile(volume)", ERROR_NOT_ENOUGH_MEMORY);
        }
        if (f0 != INVALID_HANDLE_VALUE) {
            SetLastError(0xdead);
            h = ReOpenFile(f0, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
            CHECK(h == INVALID_HANDLE_VALUE, "ReOpenFile = %p", h); EXPECT_ERR("ReOpenFile", ERROR_NOT_ENOUGH_MEMORY);
            SetLastError(0xdead);
            h = ReOpenFile(f0, GENERIC_READ | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_FLAG_DELETE_ON_CLOSE);
            CHECK(h == INVALID_HANDLE_VALUE, "ReOpenFile(DELETE_ON_CLOSE) = %p", h); EXPECT_ERR("ReOpenFile(DELETE_ON_CLOSE)", ERROR_NOT_ENOUGH_MEMORY);
        }

        SetLastError(0xdead);
        h = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        CHECK(h == INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot = %p", h); EXPECT_ERR("CreateToolhelp32Snapshot", ERROR_NOT_ENOUGH_MEMORY);

        if (imp) {
            HANDLE t = (HANDLE)0x1234;
            SetLastError(0xdead);
            BOOL ok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t);
#ifdef _WIN64
            const HANDLE left = (HANDLE)0x1234;   /* a failing OpenThreadToken writes nothing on x64, NULL on x86 (Win11 26100, RUN16-ANSWERS 212) */
#else
            const HANDLE left = NULL;
#endif
            CHECK(!ok && t == left, "OpenThreadToken = %d, %p", ok, t); EXPECT_ERR("OpenThreadToken", ERROR_NOT_ENOUGH_MEMORY);
        }
        if (have_linked) {
            linked = NULL;
            SetLastError(0xdead);
            BOOL ok = GetTokenInformation(ptok, TokenLinkedToken, &linked, sizeof linked, &got);
            CHECK(!ok, "GetTokenInformation(TokenLinkedToken) succeeded (%p)", linked); EXPECT_ERR("TokenLinkedToken", ERROR_NOT_ENOUGH_MEMORY);
        }
        if (ptok) {
            HANDLE d = NULL;
            SetLastError(0xdead);
            BOOL ok = DuplicateTokenEx(ptok, TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, &d);
            CHECK(!ok, "DuplicateTokenEx succeeded (%p)", d); EXPECT_ERR("DuplicateTokenEx", ERROR_NOT_ENOUGH_MEMORY);
        }
        if (scm) {
            SetLastError(0xdead);
            SC_HANDLE s = OpenServiceW(scm, L"Spooler", SERVICE_QUERY_STATUS);
            CHECK(s == NULL, "OpenService succeeded"); EXPECT_ERR("OpenService", ERROR_NOT_ENOUGH_MEMORY);
        }

        LSA_OBJECT_ATTRIBUTES oa; memset(&oa, 0, sizeof oa);
        LSA_HANDLE pol = NULL;
        NTSTATUS st = LsaOpenPolicy(NULL, &oa, POLICY_VIEW_LOCAL_INFORMATION, &pol);
        CHECK(st == (NTSTATUS)0xC000009A && pol == NULL, "LsaOpenPolicy = %08lx (%p)", (unsigned long)st, pol);

        static OVERLAPPED ov;
        HANDLE nh = NULL;
        DWORD r = NotifyAddrChange(&nh, &ov);
        CHECK(r == ERROR_NOT_ENOUGH_MEMORY && nh == NULL, "NotifyAddrChange = %lu (%p)", (unsigned long)r, nh);

        drain_table();

        /* nothing the failed calls made is left behind */
        SetLastError(0xdead);
        h = OpenEventW(EVENT_ALL_ACCESS, FALSE, new_name);
        CHECK(h == NULL && GetLastError() == ERROR_FILE_NOT_FOUND, "the failed CreateEvent's object stayed (%p, %lu)", h, (unsigned long)GetLastError());
        if (h) CloseHandle(h);
        if (f0 != INVALID_HANDLE_VALUE) {
            CloseHandle(f0); f0 = INVALID_HANDLE_VALUE;
            CHECK(GetFileAttributesW(file) != INVALID_FILE_ATTRIBUTES, "the failed ReOpenFile(DELETE_ON_CLOSE) deleted the file");
            HANDLE x = CreateFileW(file, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(x != INVALID_HANDLE_VALUE, "exclusive open after the failed ReOpenFile: %lu (its share entry leaked)", (unsigned long)GetLastError());
            if (x != INVALID_HANDLE_VALUE) CloseHandle(x);
        }
        if (scm) {
            SC_HANDLE s = OpenServiceW(scm, L"Spooler", SERVICE_QUERY_STATUS);
            CHECK(s != NULL, "OpenService after drain %lu", (unsigned long)GetLastError());
            if (s) CloseServiceHandle(s);
        }
        h = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        CHECK(h != INVALID_HANDLE_VALUE && h != NULL, "CreateToolhelp32Snapshot after drain %lu", (unsigned long)GetLastError());
        if (h != INVALID_HANDLE_VALUE && h) CloseHandle(h);
        h = FindFirstFileW(L"NUL", &fd);
        CHECK(h != INVALID_HANDLE_VALUE && h != NULL, "FindFirstFile(NUL) after drain %lu", (unsigned long)GetLastError());
        if (h != INVALID_HANDLE_VALUE && h) FindClose(h);
        st = LsaOpenPolicy(NULL, &oa, POLICY_VIEW_LOCAL_INFORMATION, &pol);
        CHECK(st == 0 && pol, "LsaOpenPolicy after drain %08lx", (unsigned long)st);
        if (!st && pol) LsaClose(pol);
        r = NotifyAddrChange(&nh, &ov);
        CHECK(r == ERROR_IO_PENDING && nh != NULL, "NotifyAddrChange after drain = %lu (%p)", (unsigned long)r, nh);
        if (r == ERROR_IO_PENDING) CancelIPChangeNotify(&ov);
    }

    if (imp) RevertToSelf();
    if (scm) CloseServiceHandle(scm);
    if (ptok) CloseHandle(ptok);
    if (named) CloseHandle(named);
    if (f0 != INVALID_HANDLE_VALUE) CloseHandle(f0);
    DeleteFileW(file);
    free(fill);
    if (failures) { printf("WAVE_1062 FAILED (%d)\n", failures); return 1; }
    printf("WAVE_1062 OK\n");
    return 0;
}
