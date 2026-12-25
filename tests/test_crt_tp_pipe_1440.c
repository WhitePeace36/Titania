/*
 * Regression tests for Wave 1440 CRT/Threadpool/Pipe P3 fixes:
 *   CRTR-1b  ucrtbase narrow path/stdio/MBCS APIs use ucrtbase locale, not msvcrt slot 0
 *   WNN-2    CloseThreadpool drops queued simple callbacks (Win11 26100 RUN30 KY.8)
 *   SAV-2b   alertable waits in pipe_sio_poll_n and ws2_32 wait_fd_ns wake on special APCs (x64)
 *   PAN-1    small net.core.wmem_max / many tiny writes fill pipe quota without early wait
 *   PAN-2    cross-process quota-waiting write wakes as soon as quota fits & counts in ReadDataAvailable
 *   PAN-3    NtOpenFile(MAXIMUM_ALLOWED) on pipe with SD keeps DACL+owner rights (Win11 26100 RUN20 DM.3)
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <io.h>
#include <fcntl.h>
#include <sys/stat.h>

static volatile LONG g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d (%s): ", __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

typedef NTSTATUS (NTAPI *nt_open_file_t)(HANDLE *, ULONG, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG);
typedef NTSTATUS (NTAPI *nt_query_file_t)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, int);
typedef NTSTATUS (NTAPI *nt_query_obj_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS (NTAPI *nt_read_file_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, LARGE_INTEGER *, ULONG *);

static void init_ustr(UNICODE_STRING *u, WCHAR *s)
{
    u->Buffer = s;
    u->Length = (USHORT)(wcslen(s) * sizeof(WCHAR));
    u->MaximumLength = (USHORT)(u->Length + sizeof(WCHAR));
}

static ULONG pipe_read_avail(HANDLE h)
{
    nt_query_file_t qf = (nt_query_file_t)(void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtQueryInformationFile");
    ULONG info[10] = { 0 };
    IO_STATUS_BLOCK io = { 0 };
    NTSTATUS st = qf(h, &io, info, sizeof info, 24 /* FilePipeLocalInformation */);
    CHECK(st == 0, "NtQueryInformationFile(24) st=0x%lx", (unsigned long)st);
    return info[5];
}

static BYTE pat_byte(DWORD i) { return (BYTE)((i * 7u + (i >> 8) * 31u + 13u) & 0xFFu); }

/* ================================================================== CRTR-1b */
typedef char *(CDECL *setlocale_t)(int, const char *);
typedef int (CDECL *access_t)(const char *, int);
typedef int (CDECL *chmod_t)(const char *, int);
typedef int (CDECL *chdir_t)(const char *);
typedef char *(CDECL *getcwd_t)(char *, int);
typedef char *(CDECL *getdcwd_t)(int, char *, int);
typedef int (CDECL *mkdir_t)(const char *);
typedef int (CDECL *rmdir_t)(const char *);
typedef int (CDECL *rename_t)(const char *, const char *);
typedef int (CDECL *remove_t)(const char *);
typedef int (CDECL *open_t)(const char *, int, ...);
typedef int (CDECL *close_t)(int);
typedef void *(CDECL *fopen_t)(const char *, const char *);
typedef int (CDECL *fclose_t)(void *);
typedef unsigned short (CDECL *fputwc_t)(unsigned short, void *);
typedef unsigned short (CDECL *fgetwc_t)(void *);
typedef int (CDECL *searchenv_s_t)(const char *, const char *, char *, size_t);
typedef int (CDECL *mktemp_s_t)(char *, size_t);
typedef char *(CDECL *tempnam_t)(const char *, const char *);
typedef int (CDECL *isleadbyte_t)(int);
typedef void (CDECL *free_t)(void *);

static void test_crtr_1b(void)
{
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    HMODULE uc = LoadLibraryA("ucrtbase.dll");
    CHECK(ms && uc, "LoadLibrary msvcrt=%p ucrtbase=%p", (void *)ms, (void *)uc);
    if (!ms || !uc) return;

    setlocale_t ms_setloc = (setlocale_t)(void *)GetProcAddress(ms, "setlocale");
    setlocale_t uc_setloc = (setlocale_t)(void *)GetProcAddress(uc, "setlocale");
    access_t ms_access = (access_t)(void *)GetProcAddress(ms, "_access");
    access_t uc_access = (access_t)(void *)GetProcAddress(uc, "_access");
    chmod_t uc_chmod = (chmod_t)(void *)GetProcAddress(uc, "_chmod");
    chdir_t uc_chdir = (chdir_t)(void *)GetProcAddress(uc, "_chdir");
    getcwd_t ms_getcwd = (getcwd_t)(void *)GetProcAddress(ms, "_getcwd");
    getcwd_t uc_getcwd = (getcwd_t)(void *)GetProcAddress(uc, "_getcwd");
    getdcwd_t uc_getdcwd = (getdcwd_t)(void *)GetProcAddress(uc, "_getdcwd");
    mkdir_t uc_mkdir = (mkdir_t)(void *)GetProcAddress(uc, "_mkdir");
    rmdir_t uc_rmdir = (rmdir_t)(void *)GetProcAddress(uc, "_rmdir");
    rename_t uc_rename = (rename_t)(void *)GetProcAddress(uc, "rename");
    remove_t uc_remove = (remove_t)(void *)GetProcAddress(uc, "remove");
    open_t uc_open = (open_t)(void *)GetProcAddress(uc, "_open");
    close_t uc_close = (close_t)(void *)GetProcAddress(uc, "_close");
    fopen_t ms_fopen = (fopen_t)(void *)GetProcAddress(ms, "fopen");
    fopen_t uc_fopen = (fopen_t)(void *)GetProcAddress(uc, "fopen");
    fclose_t ms_fclose = (fclose_t)(void *)GetProcAddress(ms, "fclose");
    fclose_t uc_fclose = (fclose_t)(void *)GetProcAddress(uc, "fclose");
    fputwc_t ms_fputwc = (fputwc_t)(void *)GetProcAddress(ms, "fputwc");
    fputwc_t uc_fputwc = (fputwc_t)(void *)GetProcAddress(uc, "fputwc");
    fgetwc_t uc_fgetwc = (fgetwc_t)(void *)GetProcAddress(uc, "fgetwc");
    searchenv_s_t uc_searchenv_s = (searchenv_s_t)(void *)GetProcAddress(uc, "_searchenv_s");
    mktemp_s_t uc_mktemp_s = (mktemp_s_t)(void *)GetProcAddress(uc, "_mktemp_s");
    tempnam_t uc_tempnam = (tempnam_t)(void *)GetProcAddress(uc, "_tempnam");
    free_t uc_free = (free_t)(void *)GetProcAddress(uc, "free");
    isleadbyte_t ms_lead = (isleadbyte_t)(void *)GetProcAddress(ms, "isleadbyte");
    isleadbyte_t uc_lead = (isleadbyte_t)(void *)GetProcAddress(uc, "isleadbyte");

    WCHAR orig_cwd[MAX_PATH], tmp[MAX_PATH], base_w[MAX_PATH], dir_w[MAX_PATH], file_w[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, orig_cwd);
    GetTempPathW(MAX_PATH, tmp);
    swprintf(base_w, MAX_PATH, L"%stt_crtr1b_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(base_w, NULL);
    /* Non-ASCII folder name U+00E9 ('e' acute): UTF-8 is "\xC3\xA9", CP1252 is "\xE9" */
    swprintf(dir_w, MAX_PATH, L"%s\\caf\x00E9", base_w);
    swprintf(file_w, MAX_PATH, L"%s\\f.txt", dir_w);
    CHECK(CreateDirectoryW(dir_w, NULL), "CreateDirectoryW cafe err=%lu", (unsigned long)GetLastError());
    HANDLE hf = CreateFileW(file_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW f.txt err=%lu", (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(hf, "hi", 2, &nw, NULL); CloseHandle(hf); }

    char base_a[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, base_w, -1, base_a, sizeof base_a, NULL, NULL);
    char dir_u8[MAX_PATH], dir_acp[MAX_PATH], file_u8[MAX_PATH], file_acp[MAX_PATH];
    snprintf(dir_u8, sizeof dir_u8, "%s\\caf\xC3\xA9", base_a);
    snprintf(dir_acp, sizeof dir_acp, "%s\\caf\xE9", base_a);
    snprintf(file_u8, sizeof file_u8, "%s\\caf\xC3\xA9\\f.txt", base_a);
    snprintf(file_acp, sizeof file_acp, "%s\\caf\xE9\\f.txt", base_a);

    /* Keep msvcrt in "C" (ACP), switch ucrtbase to UTF-8 */
    CHECK(ms_setloc(0 /* LC_ALL */, "C") != NULL, "msvcrt setlocale C");
    CHECK(uc_setloc(0 /* LC_ALL */, ".UTF8") != NULL, "ucrtbase setlocale .UTF8");

    CHECK(uc_access(file_u8, 0) == 0, "ucrt _access(u8) failed");
    if (GetACP() == 1252) {
        CHECK(ms_access(file_acp, 0) == 0, "msvcrt _access(acp) failed");
        CHECK(ms_access(file_u8, 0) != 0, "msvcrt _access(u8) should fail in C locale");
    }
    CHECK(uc_chmod(file_u8, _S_IREAD | _S_IWRITE) == 0, "ucrt _chmod(u8) failed");

    CHECK(uc_chdir(dir_u8) == 0, "ucrt _chdir(u8) failed");
    char cwd_u8[MAX_PATH] = { 0 }, cwd_ms[MAX_PATH] = { 0 }, dcwd_u8[MAX_PATH] = { 0 };
    CHECK(uc_getcwd(cwd_u8, sizeof cwd_u8) != NULL && strstr(cwd_u8, "caf\xC3\xA9") != NULL,
          "ucrt _getcwd='%s' expected UTF-8 cafe", cwd_u8);
    CHECK(uc_getdcwd(0, dcwd_u8, sizeof dcwd_u8) != NULL && strstr(dcwd_u8, "caf\xC3\xA9") != NULL,
          "ucrt _getdcwd='%s' expected UTF-8 cafe", dcwd_u8);
    if (GetACP() == 1252) {
        CHECK(ms_getcwd(cwd_ms, sizeof cwd_ms) != NULL && strstr(cwd_ms, "caf\xE9") != NULL,
              "msvcrt _getcwd='%s' expected ACP cafe", cwd_ms);
    }
    SetCurrentDirectoryW(orig_cwd);

    int fd = uc_open(file_u8, _O_RDONLY);
    CHECK(fd >= 0, "ucrt _open(u8) failed");
    if (fd >= 0) uc_close(fd);

    /* ucrtbase vs msvcrt wide-to-narrow stdio (fputwc / fgetwc) */
    char wio_u8[MAX_PATH], wio_ms[MAX_PATH];
    snprintf(wio_u8, sizeof wio_u8, "%s\\caf\xC3\xA9\\wio_u.txt", base_a);
    snprintf(wio_ms, sizeof wio_ms, "%s\\wio_m.txt", base_a);
    void *uf = uc_fopen(wio_u8, "w");
    CHECK(uf != NULL, "ucrt fopen(u8, w) failed");
    if (uf) {
        CHECK(uc_fputwc(0x00E9, uf) == 0x00E9, "ucrt fputwc(0xE9) failed");
        uc_fclose(uf);
    }
    WCHAR wio_u8_w[MAX_PATH];
    swprintf(wio_u8_w, MAX_PATH, L"%s\\wio_u.txt", dir_w);
    HANDLE hchk = CreateFileW(wio_u8_w, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    unsigned char raw[8] = { 0 };
    DWORD nr = 0;
    if (hchk != INVALID_HANDLE_VALUE) { ReadFile(hchk, raw, sizeof raw, &nr, NULL); CloseHandle(hchk); }
    CHECK(nr == 2 && raw[0] == 0xC3 && raw[1] == 0xA9, "ucrt fputwc raw len=%lu [%02x %02x] expected C3 A9",
          (unsigned long)nr, raw[0], raw[1]);

    uf = uc_fopen(wio_u8, "r");
    CHECK(uf != NULL, "ucrt fopen(u8, r) failed");
    if (uf) {
        CHECK(uc_fgetwc(uf) == 0x00E9, "ucrt fgetwc expected 0x00E9");
        uc_fclose(uf);
    }

    void *mf = ms_fopen(wio_ms, "w");
    CHECK(mf != NULL, "msvcrt fopen(wio_ms) failed");
    if (mf) {
        CHECK(ms_fputwc(0x00E9, mf) == 0x00E9, "msvcrt fputwc(0xE9) failed");
        ms_fclose(mf);
    }
    HANDLE hmchk = CreateFileA(wio_ms, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    nr = 0; memset(raw, 0, sizeof raw);
    if (hmchk != INVALID_HANDLE_VALUE) { ReadFile(hmchk, raw, sizeof raw, &nr, NULL); CloseHandle(hmchk); }
    CHECK(nr == 1 && raw[0] == 0xE9, "msvcrt fputwc raw len=%lu [%02x] expected E9", (unsigned long)nr, raw[0]);

    /* _searchenv_s: search for UTF-8 filename inside dir_w via CRT env table */
    typedef int (CDECL *wputenv_s_t)(const WCHAR *, const WCHAR *);
    wputenv_s_t uc_wputenv_s = (wputenv_s_t)(void *)GetProcAddress(uc, "_wputenv_s");
    WCHAR u8f_w[MAX_PATH];
    swprintf(u8f_w, MAX_PATH, L"%s\\f\x00E9.txt", dir_w);
    HANDLE hsf = CreateFileW(u8f_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hsf != INVALID_HANDLE_VALUE) CloseHandle(hsf);
    CHECK(uc_wputenv_s && uc_wputenv_s(L"TT_SEARCH_1440", dir_w) == 0, "ucrt _wputenv_s TT_SEARCH_1440");
    char found[MAX_PATH] = { 0 };
    CHECK(uc_searchenv_s("f\xC3\xA9.txt", "TT_SEARCH_1440", found, sizeof found) == 0 &&
          strstr(found, "caf\xC3\xA9\\f\xC3\xA9.txt") != NULL,
          "ucrt _searchenv_s found='%s'", found);
    if (uc_wputenv_s) uc_wputenv_s(L"TT_SEARCH_1440", L"");
    DeleteFileW(u8f_w);

    /* _mkdir / rename / _rmdir / remove */
    char sub1[MAX_PATH], sub2[MAX_PATH];
    snprintf(sub1, sizeof sub1, "%s\\caf\xC3\xA9\\sub1", base_a);
    snprintf(sub2, sizeof sub2, "%s\\caf\xC3\xA9\\sub2", base_a);
    CHECK(uc_mkdir(sub1) == 0, "ucrt _mkdir(u8) failed");
    CHECK(uc_rename(sub1, sub2) == 0, "ucrt rename(u8) failed");
    CHECK(uc_rmdir(sub2) == 0, "ucrt _rmdir(u8) failed");
    CHECK(uc_remove(wio_u8) == 0, "ucrt remove(u8) failed");

    /* _mktemp_s on UTF-8 path: create 'a' candidate so _mktemp_s must pick 'b' */
    DWORD tid = GetCurrentThreadId() % 100000;
    WCHAR mk_a_w[MAX_PATH];
    swprintf(mk_a_w, MAX_PATH, L"%s\\ta%05lu", dir_w, (unsigned long)tid);
    HANDLE hmk = CreateFileW(mk_a_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hmk != INVALID_HANDLE_VALUE) CloseHandle(hmk);
    char tmpl[MAX_PATH];
    snprintf(tmpl, sizeof tmpl, "%s\\tXXXXXX", dir_u8);
    CHECK(uc_mktemp_s(tmpl, sizeof tmpl) == 0 && strstr(tmpl, "\\tb") != NULL,
          "ucrt _mktemp_s='%s' expected '\\tb...'", tmpl);
    DeleteFileW(mk_a_w);

    /* _tempnam with UTF-8 dir & prefix (clear TMP in CRT env so dir_u8 is used) */
    if (uc_wputenv_s) uc_wputenv_s(L"TMP", L"");
    char *tn = uc_tempnam(dir_u8, "p\xC3\xA9");
    CHECK(tn != NULL && strstr(tn, "caf\xC3\xA9") != NULL && strstr(tn, "p\xC3\xA9") != NULL,
          "ucrt _tempnam='%s' expected UTF-8", tn ? tn : "(null)");
    if (tn) uc_free(tn);
    if (uc_wputenv_s) uc_wputenv_s(L"TMP", tmp);

    /* isleadbyte isolation: ucrtbase CP932 (0x81 is lead), msvcrt "C" (0x81 is not) */
    CHECK(uc_setloc(2 /* LC_CTYPE */, ".932") != NULL, "ucrt setlocale .932");
    CHECK(uc_lead(0x81) != 0, "ucrt isleadbyte(0x81) in CP932 should be nonzero");
    CHECK(ms_lead(0x81) == 0, "msvcrt isleadbyte(0x81) in C should be 0");

    uc_setloc(0, "C");
    ms_setloc(0, "C");
    DeleteFileA(wio_ms);
    DeleteFileW(file_w);
    RemoveDirectoryW(dir_w);
    RemoveDirectoryW(base_w);
}

/* ================================================================== WNN-2 */
static HANDLE g_tp_entered, g_tp_go;
static volatile LONG g_tp_ran, g_tp_blocker_done;

static void CALLBACK tp_blocker(PTP_CALLBACK_INSTANCE inst, void *ctx)
{
    (void)inst; (void)ctx;
    SetEvent(g_tp_entered);
    WaitForSingleObject(g_tp_go, 5000);
    InterlockedExchange(&g_tp_blocker_done, 1);
}

static void CALLBACK tp_queued_simple(PTP_CALLBACK_INSTANCE inst, void *ctx)
{
    (void)inst; (void)ctx;
    InterlockedIncrement(&g_tp_ran);
}

static void CALLBACK tp_final_cb(PTP_CALLBACK_INSTANCE inst, void *ctx)
{
    (void)inst; (void)ctx;
}

static void test_wnn_2(void)
{
    g_tp_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_tp_go = CreateEventA(NULL, TRUE, FALSE, NULL);

    /* Case 1: unowned simple_owner callbacks queued behind a busy 1-thread pool */
    for (int owned = 0; owned < 2; owned++) {
        ResetEvent(g_tp_entered);
        ResetEvent(g_tp_go);
        InterlockedExchange(&g_tp_ran, 0);
        InterlockedExchange(&g_tp_blocker_done, 0);

        PTP_POOL pool = CreateThreadpool(NULL);
        CHECK(pool != NULL, "CreateThreadpool failed");
        SetThreadpoolThreadMaximum(pool, 1);

        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool);
        if (owned) env.FinalizationCallback = tp_final_cb;

        CHECK(TrySubmitThreadpoolCallback(tp_blocker, NULL, &env), "submit blocker owned=%d", owned);
        CHECK(WaitForSingleObject(g_tp_entered, 3000) == WAIT_OBJECT_0, "blocker entered owned=%d", owned);

        for (int i = 0; i < 5; i++)
            CHECK(TrySubmitThreadpoolCallback(tp_queued_simple, NULL, &env), "submit queued %d owned=%d", i, owned);

        CloseThreadpool(pool);
        SetEvent(g_tp_go);
        for (int w = 0; w < 200 && !InterlockedCompareExchange(&g_tp_blocker_done, 0, 0); w++) Sleep(5);
        Sleep(80);
        CHECK(g_tp_ran == 0, "WNN-2 owned=%d: %ld queued simple callbacks ran after CloseThreadpool (expected 0)",
              owned, (long)g_tp_ran);
        DestroyThreadpoolEnvironment(&env);
    }

    CloseHandle(g_tp_entered);
    CloseHandle(g_tp_go);
}

/* ================================================================== SAV-2b */
#ifdef _WIN64
typedef BOOL (WINAPI *queue_apc2_t)(PAPCFUNC, HANDLE, ULONG_PTR, ULONG);
static volatile LONG g_sav_pipe_apc, g_sav_ws_apc;
static volatile NTSTATUS g_sav_pipe_st;
static HANDLE g_sav_pipe_c, g_sav_ready;
static SOCKET g_sav_sock_srv, g_sav_sock_cli;

static void CALLBACK sav_pipe_apc_cb(ULONG_PTR arg)
{
    if (arg == 0x42) InterlockedIncrement(&g_sav_pipe_apc);
}

static DWORD WINAPI sav_pipe_waiter(void *arg)
{
    (void)arg;
    nt_read_file_t ntr = (nt_read_file_t)(void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtReadFile");
    IO_STATUS_BLOCK io = { 0 };
    char buf[16];
    SetEvent(g_sav_ready);
    g_sav_pipe_st = ntr(g_sav_pipe_c, NULL, NULL, NULL, &io, buf, sizeof buf, NULL, NULL);
    return 0;
}

static void CALLBACK sav_ws_apc_cb(ULONG_PTR arg)
{
    SOCKET peer = (SOCKET)arg;
    InterlockedIncrement(&g_sav_ws_apc);
    send(peer, "!", 1, 0);
}

static DWORD WINAPI sav_ws_waiter(void *arg)
{
    SOCKET s = (SOCKET)(ULONG_PTR)arg;
    char buf[16];
    SetEvent(g_sav_ready);
    int r = recv(s, buf, sizeof buf, 0);
    return (DWORD)(r == 1 && buf[0] == '!' ? 0 : 1);
}

static void test_sav_2b(void)
{
    queue_apc2_t qapc2 = (queue_apc2_t)(void *)GetProcAddress(GetModuleHandleA("kernelbase"), "QueueUserAPC2");
    if (!qapc2) qapc2 = (queue_apc2_t)(void *)GetProcAddress(GetModuleHandleA("kernel32"), "QueueUserAPC2");
    CHECK(qapc2 != NULL, "QueueUserAPC2 not found");
    if (!qapc2) return;

    /* 1. Alertable pipe wait (FILE_SYNCHRONOUS_IO_ALERT) */
    WCHAR pname[100], ntname[100];
    swprintf(pname, 100, L"\\\\.\\pipe\\tt_sav2b_%lu", (unsigned long)GetCurrentProcessId());
    swprintf(ntname, 100, L"\\??\\pipe\\tt_sav2b_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ps = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(ps != INVALID_HANDLE_VALUE, "CreateNamedPipeW err=%lu", (unsigned long)GetLastError());

    nt_open_file_t nto = (nt_open_file_t)(void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtOpenFile");
    UNICODE_STRING u; OBJECT_ATTRIBUTES oa; IO_STATUS_BLOCK io = { 0 };
    init_ustr(&u, ntname);
    InitializeObjectAttributes(&oa, &u, OBJ_CASE_INSENSITIVE, NULL, NULL);
    g_sav_pipe_c = NULL;
    NTSTATUS st = nto(&g_sav_pipe_c, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io, 0, 0x10 /* FILE_SYNCHRONOUS_IO_ALERT */);
    CHECK(st == 0 && g_sav_pipe_c != NULL, "NtOpenFile alertable pipe st=0x%lx", (unsigned long)st);

    g_sav_ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    InterlockedExchange(&g_sav_pipe_apc, 0);
    g_sav_pipe_st = 0;
    HANDLE th = CreateThread(NULL, 0, sav_pipe_waiter, NULL, 0, NULL);
    WaitForSingleObject(g_sav_ready, 2000);
    Sleep(25);
    CHECK(qapc2(sav_pipe_apc_cb, th, 0x42, 1 /* QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC */), "QueueUserAPC2 pipe failed err=%lu", (unsigned long)GetLastError());
    DWORD wr = WaitForSingleObject(th, 500);
    CHECK(wr == WAIT_OBJECT_0, "SAV-2b pipe alertable wait did not wake on special APC (wr=%lu)", (unsigned long)wr);
    CHECK(g_sav_pipe_apc == 1, "SAV-2b pipe special APC ran=%ld", (long)g_sav_pipe_apc);
    if (wr != WAIT_OBJECT_0) { CancelSynchronousIo(th); WaitForSingleObject(th, 1000); }
    CloseHandle(th);
    CloseHandle(g_sav_pipe_c);
    CloseHandle(ps);

    /* 2. Winsock alertable blocking recv wait */
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa = { 0 };
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0, "bind failed");
    int slen = sizeof sa;
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    listen(ls, 1);
    g_sav_sock_cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(g_sav_sock_cli, (struct sockaddr *)&sa, sizeof sa) == 0, "connect failed");
    g_sav_sock_srv = accept(ls, NULL, NULL);
    closesocket(ls);
    DWORD rto = 1500;
    setsockopt(g_sav_sock_cli, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);

    InterlockedExchange(&g_sav_ws_apc, 0);
    DWORD t0 = GetTickCount();
    th = CreateThread(NULL, 0, sav_ws_waiter, (void *)(ULONG_PTR)g_sav_sock_cli, 0, NULL);
    WaitForSingleObject(g_sav_ready, 2000);
    Sleep(25);
    CHECK(qapc2(sav_ws_apc_cb, th, (ULONG_PTR)g_sav_sock_srv, 1 /* QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC */), "QueueUserAPC2 ws failed err=%lu", (unsigned long)GetLastError());
    wr = WaitForSingleObject(th, 600);
    DWORD dt = GetTickCount() - t0;
    DWORD ec = 99;
    if (wr == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
    CHECK(wr == WAIT_OBJECT_0 && ec == 0 && g_sav_ws_apc == 1 && dt < 600,
          "SAV-2b ws2_32 recv did not wake on special APC (wr=%lu ec=%lu apc=%ld dt=%lums)",
          (unsigned long)wr, (unsigned long)ec, (long)g_sav_ws_apc, (unsigned long)dt);
    closesocket(g_sav_sock_srv);
    closesocket(g_sav_sock_cli);
    if (wr != WAIT_OBJECT_0) WaitForSingleObject(th, 2000);
    CloseHandle(th);
    CloseHandle(g_sav_ready);
    WSACleanup();
}
#endif

/* ================================================================== PAN-3 */
static void test_pan_3(void)
{
    nt_open_file_t nto = (nt_open_file_t)(void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtOpenFile");
    nt_query_obj_t ntqo = (nt_query_obj_t)(void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtQueryObject");
    WCHAR pname[100], ntname[100];
    swprintf(pname, 100, L"\\\\.\\pipe\\tt_pan3_%lu", (unsigned long)GetCurrentProcessId());
    swprintf(ntname, 100, L"\\??\\pipe\\tt_pan3_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING u; OBJECT_ATTRIBUTES oa; IO_STATUS_BLOCK io = { 0 };
    init_ustr(&u, ntname);
    InitializeObjectAttributes(&oa, &u, OBJ_CASE_INSENSITIVE, NULL, NULL);

    static const struct { const char *sddl; DWORD want; } cases[] = {
        { "D:(A;;0x12019b;;;WD)", 0x0016019Bu },
        { "D:(A;;0x120089;;;WD)", 0x00160089u },
        { "D:",                   0x00060000u },
    };
    for (int i = 0; i < (int)(sizeof cases / sizeof cases[0]); i++) {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, FALSE };
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA(cases[i].sddl, SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL),
              "SDDL %s", cases[i].sddl);
        HANDLE s = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, 0, 1, 4096, 4096, 0, &sa);
        CHECK(s != INVALID_HANDLE_VALUE, "CreateNamedPipeW %s err=%lu", cases[i].sddl, (unsigned long)GetLastError());
        HANDLE c = NULL;
        NTSTATUS st = nto(&c, MAXIMUM_ALLOWED, &oa, &io, 0, 0);
        CHECK(st == 0 && c != NULL, "NtOpenFile(MAXIMUM_ALLOWED) %s st=0x%lx", cases[i].sddl, (unsigned long)st);
        if (c) {
            ULONG info[14] = { 0 };
            CHECK(ntqo(c, 0 /* ObjectBasicInformation */, info, sizeof info, NULL) == 0, "NtQueryObject");
            CHECK(info[1] == cases[i].want, "PAN-3 %s: granted=0x%lx want=0x%lx",
                  cases[i].sddl, (unsigned long)info[1], (unsigned long)cases[i].want);
            CloseHandle(c);
        }
        CloseHandle(s);
        LocalFree(sa.lpSecurityDescriptor);
    }
}

/* ================================================================== PAN-1 & PAN-2 */
static void drain_verify(const char *tag, HANDLE r, DWORD size, DWORD total, BOOL msg)
{
    BYTE buf[4096];
    DWORD got = 0, bad = 0, n = 0;
    while (got < total && ReadFile(r, buf, msg ? 64 : sizeof buf, &n, NULL)) {
        if (msg && n != size) bad++;
        for (DWORD i = 0; i < n; i++) if (buf[i] != pat_byte(got + i)) bad++;
        got += n;
        if (!n) break;
    }
    CHECK(got == total && bad == 0, "%s: got=%lu/%lu bad=%lu err=%lu",
          tag, (unsigned long)got, (unsigned long)total, (unsigned long)bad, (unsigned long)GetLastError());
}

static void test_pan_1_inproc(void)
{
    WCHAR pname[100];
    /* 1a. 100,000 x 1-byte writes into 131072-byte pipe: exceeds Linux 64 MiB sk_buff truesize ceiling */
    swprintf(pname, 100, L"\\\\.\\pipe\\tt_pan1_big_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE s = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 131072, 131072, 0, NULL);
    HANDLE c = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(s != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE, "pan1 big pipe");
    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    const DWORD N1 = 100000;
    DWORD done_cnt = 0;
    for (DWORD k = 0; k < N1; k++) {
        BYTE b = pat_byte(k);
        DWORD nw = 0;
        ResetEvent(ov.hEvent);
        if (WriteFile(c, &b, 1, &nw, &ov)) { done_cnt++; continue; }
        CHECK(GetLastError() == ERROR_IO_PENDING, "pan1 big write %lu err=%lu", (unsigned long)k, (unsigned long)GetLastError());
        CancelIo(c);
        break;
    }
    CHECK(done_cnt == N1, "PAN-1 inproc 100k x 1B into 128KiB: only %lu done immediately (expected %lu)",
          (unsigned long)done_cnt, (unsigned long)N1);
    drain_verify("PAN-1 inproc 100k", s, 1, done_cnt, FALSE);
    CloseHandle(ov.hEvent);
    CloseHandle(c);
    CloseHandle(s);

    /* 1b. 2048 x 2-byte writes into 4096-byte pipe (byte & message), verifies both small wmem_max & exact quota */
    for (int msg = 0; msg < 2; msg++) {
        swprintf(pname, 100, L"\\\\.\\pipe\\tt_pan1_2b_%d_%lu", msg, (unsigned long)GetCurrentProcessId());
        s = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, (msg ? PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE : PIPE_TYPE_BYTE) | PIPE_WAIT,
                             1, 4096, 4096, 0, NULL);
        c = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(s != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE, "pan1 2b pipe msg=%d", msg);
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD k = 0;
        static BYTE pend_b[2];
        for (; k < 2049; k++) {
            pend_b[0] = pat_byte(k * 2); pend_b[1] = pat_byte(k * 2 + 1);
            DWORD nw = 0;
            ResetEvent(ov.hEvent);
            if (WriteFile(c, pend_b, 2, &nw, &ov)) continue;
            CHECK(GetLastError() == ERROR_IO_PENDING, "pan1 2b msg=%d write %lu err=%lu", msg, (unsigned long)k, (unsigned long)GetLastError());
            break;
        }
        CHECK(k == 2048, "PAN-1 inproc 2B msg=%d: %lu done at once (want 2048)", msg, (unsigned long)k);
        CHECK(pipe_read_avail(s) == 4098, "PAN-1 inproc 2B msg=%d: ReadDataAvailable=%lu (want 4098)",
              msg, (unsigned long)pipe_read_avail(s));
        drain_verify(msg ? "PAN-1 inproc 2B msg" : "PAN-1 inproc 2B byte", s, 2, (k + 1) * 2, msg);
        DWORD nw = 0;
        CHECK(GetOverlappedResultEx(c, &ov, &nw, 1000, FALSE) && nw == 2,
              "PAN-1 inproc 2B msg=%d: pending write err=%lu nw=%lu", msg, (unsigned long)GetLastError(), (unsigned long)nw);
        CloseHandle(ov.hEvent);
        CloseHandle(c);
        CloseHandle(s);
    }
}

/* Cross-process child for PAN-1 (2048 x 2B) + PAN-2 (immediate wake on 16B read + ReadDataAvailable == 4112) */
static int run_child_xproc(const char *tag, DWORD parent_pid)
{
    WCHAR pname[128], ev_fill_n[128], ev_done_n[128];
    swprintf(ev_fill_n, 128, L"Local\\tt_xp_fill_%hs_%lu", tag, (unsigned long)parent_pid);
    swprintf(ev_done_n, 128, L"Local\\tt_xp_done_%hs_%lu", tag, (unsigned long)parent_pid);
    HANDLE ev_fill = OpenEventW(EVENT_ALL_ACCESS, FALSE, ev_fill_n);
    HANDLE ev_done = OpenEventW(EVENT_ALL_ACCESS, FALSE, ev_done_n);
    CHECK(ev_fill && ev_done, "child OpenEvent %s", tag);

    int sync_mode = (strcmp(tag, "sync_byte") == 0 || strcmp(tag, "sync_msg") == 0);
    int msg = (strcmp(tag, "msg") == 0 || strcmp(tag, "sync_msg") == 0 || strcmp(tag, "pan1_msg") == 0);
    int small2 = (strcmp(tag, "pan1_byte") == 0 || strcmp(tag, "pan1_msg") == 0);
    DWORD sz = small2 ? 2 : 16;
    DWORD want = 4096 / sz;

    swprintf(pname, 128, L"\\\\.\\pipe\\tt_xp_%hs_%lu", tag, (unsigned long)parent_pid);
    HANDLE c = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                           sync_mode ? 0 : FILE_FLAG_OVERLAPPED, NULL);
    CHECK(c != INVALID_HANDLE_VALUE, "child open %s err=%lu", tag, (unsigned long)GetLastError());

    if (sync_mode) {
        BYTE pbuf[16];
        DWORD nw = 0;
        for (DWORD k = 0; k < want; k++) {
            for (DWORD i = 0; i < sz; i++) pbuf[i] = pat_byte(k * sz + i);
            CHECK(WriteFile(c, pbuf, sz, &nw, NULL) && nw == sz, "child %s sync fill %lu err=%lu",
                  tag, (unsigned long)k, (unsigned long)GetLastError());
        }
        /* Start blocking write #257 on a thread so we can signal ev_fill once it blocks */
        for (DWORD i = 0; i < sz; i++) pbuf[i] = pat_byte(want * sz + i);
        SetEvent(ev_fill);
        BOOL ok = WriteFile(c, pbuf, sz, &nw, NULL);
        CHECK(ok && nw == sz, "child %s sync blocking write ok=%d err=%lu nw=%lu",
              tag, ok, (unsigned long)GetLastError(), (unsigned long)nw);
        SetEvent(ev_done);
        CloseHandle(c);
        CloseHandle(ev_fill);
        CloseHandle(ev_done);
        return g_fails ? 1 : 0;
    }

    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    static BYTE pbuf[16];
    DWORD k = 0;
    for (; k <= want; k++) {
        for (DWORD i = 0; i < sz; i++) pbuf[i] = pat_byte(k * sz + i);
        DWORD nw = 0;
        ResetEvent(ov.hEvent);
        if (WriteFile(c, pbuf, sz, &nw, &ov)) continue;
        CHECK(GetLastError() == ERROR_IO_PENDING, "child %s write %lu err=%lu", tag, (unsigned long)k, (unsigned long)GetLastError());
        break;
    }
    CHECK(k == want, "child %s: %lu writes done at once (expected %lu)", tag, (unsigned long)k, (unsigned long)want);
    SetEvent(ev_fill);

    /* PAN-2: Parent will read ONLY ONE piece of sz bytes; our pending write MUST finish immediately! */
    DWORD nw = 0;
    BOOL ok = GetOverlappedResultEx(c, &ov, &nw, 600, FALSE);
    CHECK(ok && nw == sz, "child %s: pending write did not wake after 1 read (ok=%d err=%lu nw=%lu)",
          tag, ok, (unsigned long)GetLastError(), (unsigned long)nw);
    SetEvent(ev_done);

    /* Wait a brief moment before closing or let parent drain */
    CloseHandle(ov.hEvent);
    CloseHandle(c);
    CloseHandle(ev_fill);
    CloseHandle(ev_done);
    return g_fails ? 1 : 0;
}

static void run_xproc_case(const char *exe, const char *tag, BOOL msg, DWORD sz)
{
    DWORD pid = GetCurrentProcessId();
    WCHAR pname[128], ev_fill_n[128], ev_done_n[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\tt_xp_%hs_%lu", tag, (unsigned long)pid);
    swprintf(ev_fill_n, 128, L"Local\\tt_xp_fill_%hs_%lu", tag, (unsigned long)pid);
    swprintf(ev_done_n, 128, L"Local\\tt_xp_done_%hs_%lu", tag, (unsigned long)pid);

    HANDLE ev_fill = CreateEventW(NULL, TRUE, FALSE, ev_fill_n);
    HANDLE ev_done = CreateEventW(NULL, TRUE, FALSE, ev_done_n);
    HANDLE s = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                (msg ? PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE : PIPE_TYPE_BYTE) | PIPE_WAIT,
                                1, 4096, 4096, 0, NULL);
    CHECK(s != INVALID_HANDLE_VALUE, "xproc server %s err=%lu", tag, (unsigned long)GetLastError());

    char cmd[512];
    snprintf(cmd, sizeof cmd, "\"%s\" child_xproc %s %lu", exe, tag, (unsigned long)pid);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess %s err=%lu", tag, (unsigned long)GetLastError());

    BOOL conn = ConnectNamedPipe(s, NULL) || GetLastError() == ERROR_PIPE_CONNECTED;
    CHECK(conn, "ConnectNamedPipe %s err=%lu", tag, (unsigned long)GetLastError());
    CHECK(WaitForSingleObject(ev_fill, 4000) == WAIT_OBJECT_0, "xproc %s wait filled", tag);

    int is_sync = (strcmp(tag, "sync_byte") == 0 || strcmp(tag, "sync_msg") == 0);
    if (is_sync) {
        /* Give child's blocking WriteFile up to 200ms to enter quota wait (and check it didn't finish early!) */
        for (int w = 0; w < 40 && pipe_read_avail(s) < 4096 + sz; w++) Sleep(5);
        CHECK(WaitForSingleObject(ev_done, 0) == WAIT_TIMEOUT, "PAN-2 %s: blocking write #257 did not wait!", tag);
    }

    /* PAN-2 check 1: ReadDataAvailable must include the pending write (4096 + sz) */
    ULONG avail = pipe_read_avail(s);
    CHECK(avail == 4096 + sz, "PAN-2 %s: ReadDataAvailable=%lu (expected %lu)",
          tag, (unsigned long)avail, (unsigned long)(4096 + sz));

    /* PAN-2 check 2: Read ONLY ONE piece of sz bytes; child's pending write must wake IMMEDIATELY */
    BYTE first[32] = { 0 };
    DWORD nr = 0;
    CHECK(ReadFile(s, first, sz, &nr, NULL) && nr == sz, "xproc %s first read nr=%lu err=%lu",
          tag, (unsigned long)nr, (unsigned long)GetLastError());
    for (DWORD i = 0; i < sz; i++) CHECK(first[i] == pat_byte(i), "xproc %s first[%lu] mismatch", tag, (unsigned long)i);

    DWORD wd = WaitForSingleObject(ev_done, 1000);
    CHECK(wd == WAIT_OBJECT_0, "PAN-2 %s: child pending write did not complete after 1 read of %luB", tag, (unsigned long)sz);

    /* Drain remaining 4096 bytes and verify exact data */
    BYTE buf[4096];
    DWORD got = sz, bad = 0, total = 4096 + sz;
    int did_spill_peek = 0;
    while (got < total && ReadFile(s, buf, msg ? 64 : sizeof buf, &nr, NULL)) {
        if (msg && nr != sz) bad++;
        for (DWORD i = 0; i < nr; i++) if (buf[i] != pat_byte(got + i)) bad++;
        got += nr;
        if (!nr) break;
        /* Review #822 F1: after draining socket head on spilled message pipe, PeekNamedPipe must return the spilled head message */
        if (!did_spill_peek && strcmp(tag, "pan1_msg") == 0 && got == 3800) {
            did_spill_peek = 1;
            BYTE pk[16] = { 0 };
            DWORD pgot = 0, pavail = 0, pleft = 99;
            BOOL pok = PeekNamedPipe(s, pk, sizeof pk, &pgot, &pavail, &pleft);
            CHECK(pok && pgot == 2 && pleft == 0 && pavail == total - got &&
                  pk[0] == pat_byte(got) && pk[1] == pat_byte(got + 1),
                  "PAN-1 spill_peek msg: ok=%d got=%lu left=%lu avail=%lu (want %lu) b=%02x,%02x",
                  pok, (unsigned long)pgot, (unsigned long)pleft, (unsigned long)pavail,
                  (unsigned long)(total - got), pk[0], pk[1]);
        }
    }
    CHECK(got == total && bad == 0, "xproc %s drain got=%lu/%lu bad=%lu err=%lu",
          tag, (unsigned long)got, (unsigned long)total, (unsigned long)bad, (unsigned long)GetLastError());

    WaitForSingleObject(pi.hProcess, 3000);
    DWORD ec = 1;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "xproc %s child exit=%lu", tag, (unsigned long)ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(s);
    CloseHandle(ev_fill);
    CloseHandle(ev_done);
}

/* Review #822 F2 & F4: cross-process spilled small msgs + >64KiB long_msg FIFO, long_msg quota wait on full Q=4096, and queued p->ahead qw_bytes */
static int run_child_edge(DWORD parent_pid)
{
    WCHAR p1[128], p2[128], p3[128], ev_n[128];
    swprintf(p1, 128, L"\\\\.\\pipe\\tt_xpe1_%lu", (unsigned long)parent_pid);
    swprintf(p2, 128, L"\\\\.\\pipe\\tt_xpe2_%lu", (unsigned long)parent_pid);
    swprintf(p3, 128, L"\\\\.\\pipe\\tt_xpe3_%lu", (unsigned long)parent_pid);
    swprintf(ev_n, 128, L"Local\\tt_xpe_ev_%lu", (unsigned long)parent_pid);
    HANDLE ev = OpenEventW(EVENT_ALL_ACCESS, FALSE, ev_n);
    CHECK(ev != NULL, "edge child OpenEvent");

    /* Pipe 1 (Q=131072, message): 500 x 8B (spills under small wmem_max) followed by 70KiB message */
    HANDLE c1 = CreateFileW(p1, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c1 != INVALID_HANDLE_VALUE, "edge child c1 err=%lu", (unsigned long)GetLastError());
    BYTE small8[8];
    DWORD nw = 0;
    for (DWORD k = 0; k < 500; k++) {
        for (DWORD i = 0; i < 8; i++) small8[i] = pat_byte(k * 8 + i);
        CHECK(WriteFile(c1, small8, 8, &nw, NULL) && nw == 8, "edge c1 small %lu err=%lu", (unsigned long)k, (unsigned long)GetLastError());
    }
    const DWORD BIG = 71680;
    BYTE *big = (BYTE *)malloc(BIG);
    for (DWORD i = 0; i < BIG; i++) big[i] = pat_byte(4000 + i);
    CHECK(WriteFile(c1, big, BIG, &nw, NULL) && nw == BIG, "edge c1 big err=%lu nw=%lu", (unsigned long)GetLastError(), (unsigned long)nw);

    /* Pipe 2 (Q=4096, message, overlapped): 2B succeeds, then 70KiB MUST pend until 2B is read */
    HANDLE c2 = CreateFileW(p2, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(c2 != INVALID_HANDLE_VALUE, "edge child c2 err=%lu", (unsigned long)GetLastError());
    OVERLAPPED ov2 = { 0 };
    ov2.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BYTE two[2] = { 0x5A, 0xA5 };
    CHECK(WriteFile(c2, two, 2, &nw, &ov2) && nw == 2, "edge c2 2B err=%lu", (unsigned long)GetLastError());
    ResetEvent(ov2.hEvent);
    BOOL ok2 = WriteFile(c2, big, BIG, &nw, &ov2);
    CHECK(!ok2 && GetLastError() == ERROR_IO_PENDING, "PAN-2 long_msg on non-empty Q=4096 must pend (ok=%d err=%lu)", ok2, (unsigned long)GetLastError());

    /* Pipe 3 (Q=4096, byte, overlapped): 4088B succeeds, then 24B blocks on quota, then 8B queues behind it (p->ahead) */
    HANDLE c3 = CreateFileW(p3, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(c3 != INVALID_HANDLE_VALUE, "edge child c3 err=%lu", (unsigned long)GetLastError());
    BYTE fill[4088], w1[24], w2[8];
    for (DWORD i = 0; i < sizeof fill; i++) fill[i] = pat_byte(i);
    for (DWORD i = 0; i < sizeof w1; i++) w1[i] = pat_byte(4088 + i);
    for (DWORD i = 0; i < sizeof w2; i++) w2[i] = pat_byte(4112 + i);
    OVERLAPPED ov3a = { 0 }, ov3b = { 0 }, ov3c = { 0 };
    ov3a.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ov3b.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ov3c.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(WriteFile(c3, fill, sizeof fill, &nw, &ov3a) && nw == sizeof fill, "edge c3 4088B err=%lu", (unsigned long)GetLastError());
    CHECK(!WriteFile(c3, w1, sizeof w1, &nw, &ov3b) && GetLastError() == ERROR_IO_PENDING, "edge c3 24B pend err=%lu", (unsigned long)GetLastError());
    CHECK(!WriteFile(c3, w2, sizeof w2, &nw, &ov3c) && GetLastError() == ERROR_IO_PENDING, "edge c3 8B pend err=%lu", (unsigned long)GetLastError());

    SetEvent(ev);
    CHECK(GetOverlappedResultEx(c2, &ov2, &nw, 2000, FALSE) && nw == BIG, "edge c2 big done err=%lu nw=%lu", (unsigned long)GetLastError(), (unsigned long)nw);
    CHECK(GetOverlappedResultEx(c3, &ov3b, &nw, 2000, FALSE) && nw == sizeof w1, "edge c3 24B done err=%lu nw=%lu", (unsigned long)GetLastError(), (unsigned long)nw);
    CHECK(GetOverlappedResultEx(c3, &ov3c, &nw, 2000, FALSE) && nw == sizeof w2, "edge c3 8B done err=%lu nw=%lu", (unsigned long)GetLastError(), (unsigned long)nw);

    free(big);
    CloseHandle(ov2.hEvent); CloseHandle(ov3a.hEvent); CloseHandle(ov3b.hEvent); CloseHandle(ov3c.hEvent);
    CloseHandle(c1); CloseHandle(c2); CloseHandle(c3); CloseHandle(ev);
    return g_fails ? 1 : 0;
}

static void run_xproc_edges(const char *exe)
{
    DWORD pid = GetCurrentProcessId();
    WCHAR p1[128], p2[128], p3[128], ev_n[128];
    swprintf(p1, 128, L"\\\\.\\pipe\\tt_xpe1_%lu", (unsigned long)pid);
    swprintf(p2, 128, L"\\\\.\\pipe\\tt_xpe2_%lu", (unsigned long)pid);
    swprintf(p3, 128, L"\\\\.\\pipe\\tt_xpe3_%lu", (unsigned long)pid);
    swprintf(ev_n, 128, L"Local\\tt_xpe_ev_%lu", (unsigned long)pid);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, ev_n);
    HANDLE s1 = CreateNamedPipeW(p1, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 131072, 131072, 0, NULL);
    HANDLE s2 = CreateNamedPipeW(p2, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    HANDLE s3 = CreateNamedPipeW(p3, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(s1 != INVALID_HANDLE_VALUE && s2 != INVALID_HANDLE_VALUE && s3 != INVALID_HANDLE_VALUE, "edge servers");

    char cmd[512];
    snprintf(cmd, sizeof cmd, "\"%s\" child_edge %lu", exe, (unsigned long)pid);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "edge CreateProcess err=%lu", (unsigned long)GetLastError());

    CHECK(ConnectNamedPipe(s1, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "edge conn s1");
    CHECK(ConnectNamedPipe(s2, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "edge conn s2");
    CHECK(ConnectNamedPipe(s3, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "edge conn s3");
    CHECK(WaitForSingleObject(ev, 4000) == WAIT_OBJECT_0, "edge wait child ready");

    /* Check Pipe 3 (F4): ReadDataAvailable must include BOTH 24B AND queued 8B (4088 + 24 + 8 = 4120) */
    ULONG av3 = pipe_read_avail(s3);
    CHECK(av3 == 4120, "PAN-2 queued p->ahead ReadDataAvailable=%lu (expected 4120)", (unsigned long)av3);
    drain_verify("PAN-2 queued p->ahead", s3, 0, 4120, FALSE);

    /* Check Pipe 1 (F2): 500 x 8B MUST arrive BEFORE 70KiB long message (exact FIFO across spill) */
    const DWORD BIG = 71680;
    BYTE *rb = (BYTE *)malloc(BIG);
    DWORD nr = 0, bad1 = 0;
    for (DWORD k = 0; k < 500; k++) {
        BOOL ok = ReadFile(s1, rb, BIG, &nr, NULL);
        if (!ok || nr != 8) { bad1++; break; }
        for (DWORD i = 0; i < 8; i++) if (rb[i] != pat_byte(k * 8 + i)) bad1++;
    }
    CHECK(bad1 == 0, "PAN-1 spill+long_msg FIFO: 500x8B bad=%lu nr=%lu", (unsigned long)bad1, (unsigned long)nr);
    BOOL okb = ReadFile(s1, rb, BIG, &nr, NULL);
    DWORD badb = 0;
    if (okb && nr == BIG) { for (DWORD i = 0; i < BIG; i++) if (rb[i] != pat_byte(4000 + i)) badb++; }
    CHECK(okb && nr == BIG && badb == 0, "PAN-1 spill+long_msg big: ok=%d nr=%lu bad=%lu", okb, (unsigned long)nr, (unsigned long)badb);

    /* Check Pipe 2 (F2): drain 2B then 70KiB */
    BYTE t2[4] = { 0 };
    CHECK(ReadFile(s2, t2, sizeof t2, &nr, NULL) && nr == 2 && t2[0] == 0x5A && t2[1] == 0xA5, "edge s2 2B nr=%lu", (unsigned long)nr);
    okb = ReadFile(s2, rb, BIG, &nr, NULL);
    CHECK(okb && nr == BIG, "edge s2 big ok=%d nr=%lu", okb, (unsigned long)nr);
    free(rb);

    WaitForSingleObject(pi.hProcess, 3000);
    DWORD ec = 1;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "edge child exit=%lu", (unsigned long)ec);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    CloseHandle(s1); CloseHandle(s2); CloseHandle(s3); CloseHandle(ev);
}

int main(int argc, char **argv)
{
    if (argc >= 4 && strcmp(argv[1], "child_xproc") == 0) {
        return run_child_xproc(argv[2], (DWORD)strtoul(argv[3], NULL, 10));
    }
    if (argc >= 3 && strcmp(argv[1], "child_edge") == 0) {
        return run_child_edge((DWORD)strtoul(argv[2], NULL, 10));
    }

    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, sizeof exe);

    test_crtr_1b();
    test_wnn_2();
#ifdef _WIN64
    test_sav_2b();
#endif
    test_pan_3();
    test_pan_1_inproc();
    run_xproc_case(exe, "byte", FALSE, 16);
    run_xproc_case(exe, "msg", TRUE, 16);
    run_xproc_case(exe, "sync_byte", FALSE, 16);
    run_xproc_case(exe, "sync_msg", TRUE, 16);
    run_xproc_case(exe, "pan1_byte", FALSE, 2);
    run_xproc_case(exe, "pan1_msg", TRUE, 2);
    run_xproc_edges(exe);

    if (g_fails) {
        printf("TEST_CRT_TP_PIPE_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_CRT_TP_PIPE_1440 OK\n");
    return 0;
}
