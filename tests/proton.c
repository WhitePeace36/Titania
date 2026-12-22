/* Proton-specific exports (src/proton_ntdll.cpp, opengl32's dmabuf export) and the Windows functions
 * Proton's components import: at least one successful and one failing case per function. */
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include "abi32.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; void *SD, *SQOS; } OA;
typedef struct { HANDLE UniqueProcess, UniqueThread; } CID;
#define ST_SUCCESS 0
#define ST_SOME_NOT_MAPPED 0x00000107
#define ST_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023)
#define ST_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#define ST_INVALID_PARAMETER_4 ((NTSTATUS)0xC00000F2)
#define ST_VARIABLE_NOT_FOUND ((NTSTATUS)0xC0000100)
#define ST_OBJECT_NAME_INVALID ((NTSTATUS)0xC0000033)
#define ST_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034)
#define ST_OBJECT_PATH_NOT_FOUND ((NTSTATUS)0xC000003A)
#define ST_NO_SUCH_FILE ((NTSTATUS)0xC000000F)
#define ST_INVALID_HANDLE ((NTSTATUS)0xC0000008)
#define ST_INVALID_CID ((NTSTATUS)0xC000000B)
#define ST_ACCESS_DENIED ((NTSTATUS)0xC0000022)

static void *fn(const char *dll, const char *n)
{
    void *p = (void *)GetProcAddress(LoadLibraryA(dll), n);
    if (!p) { printf("FAIL missing %s!%s\n", dll, n); fails++; }
    return p;
}
static void us(USTR *u, const WCHAR *s) { u->Buffer = (WCHAR *)s; u->Length = (USHORT)(wcslen(s) * 2); u->MaximumLength = u->Length + 2; }
#ifdef __i386__
/* calls a one-argument function the way MSVC code calls a cdecl one (push, call, add $4) and returns how far that
 * moved the caller's esp: 0 for a cdecl callee, 4 for one that pops its argument itself (stdcall). *res: its eax */
static int cdecl_esp_drift(void *f, const void *arg, void **res)
{
    unsigned a = (unsigned)(uintptr_t)arg, eax = 0;
    int d = abi32_esp_drift(f, &a, 1, 4, &eax);
    *res = (void *)(uintptr_t)eax;
    return d;
}
#endif

int main(void)
{
    NTSTATUS (WINAPI *get_env)(const char *, char *, unsigned) = fn("ntdll.dll", "__wine_get_unix_env");
    NTSTATUS (WINAPI *set_env)(const char *, const char *) = fn("ntdll.dll", "__wine_set_unix_env");
    NTSTATUS (WINAPI *nt2unix)(const OA *, char *, ULONG *, UINT) = fn("ntdll.dll", "wine_nt_to_unix_file_name");
    unsigned (WINAPI *ftrace)(char *, unsigned, unsigned) = fn("ntdll.dll", "__wine_dbg_ftrace");
    NTSTATUS (WINAPI *u8to16)(WCHAR *, ULONG, ULONG *, const char *, ULONG) = fn("ntdll.dll", "RtlUTF8ToUnicodeN");
    NTSTATUS (WINAPI *u16to8)(char *, ULONG, ULONG *, const WCHAR *, ULONG) = fn("ntdll.dll", "RtlUnicodeToUTF8N");
    NTSTATUS (WINAPI *qtok)(HANDLE, int, void *, ULONG, ULONG *) = fn("ntdll.dll", "NtQueryInformationToken");
    NTSTATUS (WINAPI *openproc)(HANDLE *, DWORD, const OA *, const CID *) = fn("ntdll.dll", "NtOpenProcess");
    char *(__cdecl *get_unix)(const WCHAR *) = fn("kernel32.dll", "wine_get_unix_file_name");   /* cdecl in Wine */
    WCHAR *(__cdecl *get_dos)(const char *) = fn("kernel32.dll", "wine_get_dos_file_name");
    BOOL (WINAPI *dmabuf_supported)(void) = fn("opengl32.dll", "wglWineDmaBufExportSupportedWINE");
    BOOL (WINAPI *dmabuf_export)(UINT, UINT, void *, int *) = fn("opengl32.dll", "wglWineExportDmaBufWINE");
    int (WINAPI *hwnd_open)(HWND) = fn("opengl32.dll", "wglWineHwndDmaBufOpenProducerWINE");
    int (WINAPI *hwnd_publish)(HWND, int, const void *, int) = fn("opengl32.dll", "wglWineHwndDmaBufPublishWINE");
    UINT (WINAPI *hwnd_caps)(HWND, void *, void *, UINT, UINT *) = fn("opengl32.dll", "wglWineHwndDmaBufGetCapsWINE");
    if (fails) { printf("PROTON FAIL\n"); return 1; }

    /* ---- __wine_get_unix_env / __wine_set_unix_env: the Linux environment ---- */
    {
        char buf[64];
        CHECK(set_env("A=B", "x") == ST_INVALID_PARAMETER);
        CHECK(set_env("TT_PROTON_TEST", "hello") == ST_SUCCESS);
        CHECK(get_env("TT_PROTON_TEST", buf, 3) == ST_BUFFER_TOO_SMALL);
        CHECK(get_env("TT_PROTON_TEST", buf, sizeof buf) == ST_SUCCESS && !strcmp(buf, "hello"));
        CHECK(set_env("TT_PROTON_TEST", NULL) == ST_SUCCESS);
        CHECK(get_env("TT_PROTON_TEST", buf, sizeof buf) == ST_VARIABLE_NOT_FOUND);
        CHECK(get_env(NULL, buf, sizeof buf) == ST_INVALID_PARAMETER);
        /* bug: a program switched Titania's test hooks on (TITANIA_TEST_HOOKS, TITANIA_TEST_* knobs that
         * later code reads with getenv, inherited by child processes): Titania's own knobs are refused */
        NTSTATUS hooks_before = get_env("TITANIA_TEST_HOOKS", buf, sizeof buf);
        CHECK(set_env("TITANIA_TEST_HOOKS", "1") == ST_ACCESS_DENIED);
        CHECK(get_env("TITANIA_TEST_HOOKS", buf, sizeof buf) == hooks_before);   /* unset in this test: stays unset */
        CHECK(set_env("TITANIA_TEST_DNS_SERVER", "10.0.0.1:53") == ST_ACCESS_DENIED);
        CHECK(get_env("TITANIA_TEST_DNS_SERVER", buf, sizeof buf) == ST_VARIABLE_NOT_FOUND);
        CHECK(set_env("titania_test_hooks", "1") == ST_ACCESS_DENIED);
        CHECK(get_env("TITANIA_STRICT", buf, sizeof buf) == ST_SUCCESS && !strcmp(buf, "1"));
        CHECK(set_env("TITANIA_STRICT", NULL) == ST_ACCESS_DENIED);   /* nor switch a knob off */
        CHECK(get_env("TITANIA_STRICT", buf, sizeof buf) == ST_SUCCESS && !strcmp(buf, "1"));
        CHECK(set_env("DXVK_HUD", "0") == ST_SUCCESS && set_env("DXVK_HUD", NULL) == ST_SUCCESS);   /* Proton's own still work */
    }

    /* ---- wine_nt_to_unix_file_name ---- */
    {
        char out[1024]; ULONG size; USTR name; OA oa = { sizeof oa, NULL, &name, 0x40 };
        WCHAR cwd[MAX_PATH], path[MAX_PATH + 32];
        GetCurrentDirectoryW(MAX_PATH, cwd);
        CreateDirectoryW(L"ntdir_p", NULL);
        swprintf(path, MAX_PATH + 32, L"\\??\\%ls\\ntdir_p", cwd); us(&name, path);
        size = 4;
        CHECK(nt2unix(&oa, out, &size, 1) == ST_BUFFER_TOO_SMALL && size > 4);
        size = sizeof out;
        CHECK(nt2unix(&oa, out, &size, 1) == ST_SUCCESS && out[0] == '/' && strstr(out, "/ntdir_p") && size == strlen(out) + 1);
        swprintf(path, MAX_PATH + 32, L"\\??\\%ls\\ntdir_p\\new.txt", cwd); us(&name, path); size = sizeof out;
        CHECK(nt2unix(&oa, out, &size, 1 /* FILE_OPEN */) == ST_OBJECT_NAME_NOT_FOUND);
        size = sizeof out;
        CHECK(nt2unix(&oa, out, &size, 2 /* FILE_CREATE */) == ST_NO_SUCH_FILE && strstr(out, "/ntdir_p/new.txt"));   /* creatable: path returned */
        swprintf(path, MAX_PATH + 32, L"\\??\\%ls\\no_dir\\x.txt", cwd); us(&name, path); size = sizeof out;
        CHECK(nt2unix(&oa, out, &size, 2) == ST_OBJECT_PATH_NOT_FOUND);
        us(&name, L"\\??\\UNC\\server\\share"); size = sizeof out;
        CHECK(nt2unix(&oa, out, &size, 1) == ST_OBJECT_NAME_INVALID);
        CHECK(nt2unix(NULL, out, &size, 1) == ST_INVALID_PARAMETER);
        RemoveDirectoryW(L"ntdir_p");
    }

    /* ---- wine_get_unix_file_name / wine_get_dos_file_name ---- */
    {
        SetLastError(0);
        CHECK(!get_unix(L"no_such_dir\\file.txt") && GetLastError() == ERROR_PATH_NOT_FOUND);
        char *u = get_unix(L".");
        CHECK(u && u[0] == '/');
        SetLastError(0);
        CHECK(!get_dos(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        WCHAR *d = u ? get_dos(u) : NULL, cwd[MAX_PATH];
        GetCurrentDirectoryW(MAX_PATH, cwd);
        CHECK(d && !_wcsicmp(d, cwd));                                                     /* round trip */
        if (u) HeapFree(GetProcessHeap(), 0, u);
        if (d) HeapFree(GetProcessHeap(), 0, d);
#ifdef __i386__
        /* both are cdecl: the caller pops the argument. Bug: as stdcall they popped it as well, so the caller's esp
         * moved by 4 (EOS Easy Anti-Cheat's 32-bit bootstrapper then called glibc's fork 4 bytes off alignment) */
        void *r = NULL;
        CHECK(cdecl_esp_drift((void *)get_unix, L".", &r) == 0 && r && ((char *)r)[0] == '/');
        if (r) HeapFree(GetProcessHeap(), 0, r);
        r = NULL;
        CHECK(cdecl_esp_drift((void *)get_unix, NULL, &r) == 0 && !r);                     /* failure path: same */
        r = NULL;
        CHECK(cdecl_esp_drift((void *)get_dos, "/", &r) == 0 && r && !wcscmp((WCHAR *)r, L"Z:\\"));
        if (r) HeapFree(GetProcessHeap(), 0, r);
        r = NULL;
        CHECK(cdecl_esp_drift((void *)get_dos, "", &r) == 0 && !r);
#endif
    }

    /* ---- __wine_dbg_ftrace (into WINE_FTRACE_FILE) ---- */
    {
        char marker[MAX_PATH] = "", *ux = get_unix(L"ftrace.txt");
        DeleteFileW(L"ftrace.txt");
        HANDLE f = CreateFileW(L"ftrace.txt", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
        CloseHandle(f);
        if (ux) { strcpy(marker, ux); HeapFree(GetProcessHeap(), 0, ux); }
        CHECK(set_env("WINE_FTRACE_FILE", marker) == ST_SUCCESS);
        char small[8] = "abc";
        CHECK(ftrace(small, sizeof small, 0) == ~0u);                                       /* no room for the context tag */
        char b1[64] = "frame", b2[64] = "frame";
        unsigned ctx = ftrace(b1, sizeof b1, 0);
        CHECK(ctx != ~0u && ctx != 0 && strstr(b1, "(begin_ctx="));
        CHECK(ftrace(b2, sizeof b2, ctx) == ctx && strstr(b2, "(end_ctx="));
        char got[256] = { 0 }; DWORD n = 0;
        f = CreateFileW(L"ftrace.txt", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        ReadFile(f, got, sizeof got - 1, &n, NULL); CloseHandle(f);
        CHECK(strstr(got, "frame (begin_ctx=") && strstr(got, "frame (end_ctx="));
        DeleteFileW(L"ftrace.txt");
    }

    /* ---- RtlUTF8ToUnicodeN / RtlUnicodeToUTF8N ---- */
    {
        WCHAR w[16]; ULONG r = 0; char a[16];
        CHECK(u8to16(w, sizeof w, &r, NULL, 3) == ST_INVALID_PARAMETER_4);
        CHECK(u8to16(w, sizeof w, NULL, "abc", 3) == ST_INVALID_PARAMETER);
        CHECK(u8to16(NULL, 0, &r, "a\xC3\xA4\xF0\x9F\x98\x80", 7) == ST_SUCCESS && r == 8);          /* a, ä, one surrogate pair */
        CHECK(u8to16(w, sizeof w, &r, "a\xC3\xA4\xF0\x9F\x98\x80", 7) == ST_SUCCESS && r == 8 && w[1] == 0xE4 && w[2] == 0xD83D && w[3] == 0xDE00);
        CHECK(u8to16(w, sizeof w, &r, "a\xC0\x80" "b", 4) == ST_SOME_NOT_MAPPED && r == 8 && w[1] == 0xFFFD && w[2] == 0xFFFD && w[3] == 'b');   /* overlong NUL */
        CHECK(u8to16(w, 4, &r, "abc", 3) == ST_BUFFER_TOO_SMALL && r == 4 && w[0] == 'a' && w[1] == 'b');
        static const WCHAR lone[] = { 'x', 0xD800, 'y' };
        CHECK(u16to8(a, sizeof a, &r, NULL, 2) == ST_INVALID_PARAMETER_4);
        CHECK(u16to8(a, sizeof a, &r, lone, sizeof lone) == ST_SOME_NOT_MAPPED && r == 5 && !memcmp(a, "x\xEF\xBF\xBDy", 5));
        CHECK(u16to8(a, sizeof a, &r, L"\x00e4", 2) == ST_SUCCESS && r == 2 && !memcmp(a, "\xC3\xA4", 2));
    }

    /* ---- NtQueryInformationToken / NtOpenProcess ---- */
    {
        HANDLE tok = NULL; BYTE buf[256]; ULONG r = 0;
        CHECK(qtok((HANDLE)(ULONG_PTR)0xdead0, 1 /* TokenUser */, buf, sizeof buf, &r) == ST_INVALID_HANDLE);
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok));
        CHECK(qtok(tok, 1, buf, 4, &r) == ST_BUFFER_TOO_SMALL && r > 4);
        CHECK(qtok(tok, 1, buf, sizeof buf, &r) == ST_SUCCESS && IsValidSid(((TOKEN_USER *)buf)->User.Sid));
        CloseHandle(tok);
        HANDLE p = (HANDLE)1; OA oa = { sizeof oa }; CID cid = { (HANDLE)(ULONG_PTR)0x7ffffff0, NULL };
#ifdef __i386__
        /* Win11 26100 WoW64 whNtOpenProcess zeroes *ProcessHandle on failure (ntdll:om:2180/2187). */
        CHECK(openproc(&p, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid) == ST_INVALID_CID && p == NULL);
#else
        /* Win11 26100 native x64 NtOpenProcess leaves *ProcessHandle untouched on failure. */
        CHECK(openproc(&p, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid) == ST_INVALID_CID && p == (HANDLE)1);
#endif
        CHECK(openproc(&p, PROCESS_QUERY_LIMITED_INFORMATION, &oa, NULL) == (NTSTATUS)0xC0000030);   /* STATUS_INVALID_PARAMETER_MIX, as Windows */
        cid.UniqueProcess = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
        CHECK(openproc(&p, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid) == ST_SUCCESS && p && GetProcessId(p) == GetCurrentProcessId());
        if (p) CloseHandle(p);
    }

    /* ---- opengl32 dmabuf export: refused without a current context; the HWND channel has no producer ---- */
    {
        DWORD desc[6]; int fd = 7; UINT count = 9;
        (void)dmabuf_supported();                                                         /* depends on the host EGL */
        SetLastError(0);
        CHECK(!dmabuf_export(0, 0x0DE1, desc, &fd) && fd == -1 && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(!dmabuf_export(1, 0x0DE1, desc, &fd) && fd == -1);                            /* no current context */
        CHECK(hwnd_open(GetDesktopWindow()) == -1);
        CHECK(hwnd_publish(NULL, -1, NULL, -1) == 2 /* HWND_DMABUF_CHANNEL_ERROR */ && hwnd_publish(NULL, -1, desc, -1) == 3 /* CLOSED */);
        CHECK(hwnd_caps(NULL, desc, NULL, 0, &count) == 0 && count == 0);
    }

    if (!fails) printf("PROTON OK\n");
    return fails;
}
