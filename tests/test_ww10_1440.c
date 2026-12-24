/*
 * Regression test for WW10 game-log bugs:
 * - WW10-2 (P1): mscoree.dll Win11 26100 ordinals (#140 = _CorValidateImage, #139 = _CorImageUnloading,
 *   #137/#138 arch-specific _CorExeMain/_CorExeMain2 swap, #141/#142 not hijacked by _CorValidateImage).
 * - WW10-1 (P2): NtDuplicateObject / DuplicateHandle against a live foreign/cross-version peer
 *   (TITANIA_TEST_HB_FOREIGN=1) must fail immediately (< 200 ms, not 1000 ms stall in tt_spawn_sync_exited)
 *   with STATUS_ACCESS_DENIED (0xC0000022), NOT STATUS_PROCESS_IS_TERMINATING (0xC000010A), while a
 *   genuinely dead/terminated Titania child still returns STATUS_PROCESS_IS_TERMINATING.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

typedef LONG NTSTATUS_;
typedef NTSTATUS_ (WINAPI *pNtDuplicateObject_t)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pRtlGetLastNtStatus_t)(void);

#define ST_ACCESS_DENIED          ((NTSTATUS_)0xC0000022)
#define ST_PROCESS_IS_TERMINATING ((NTSTATUS_)0xC000010A)

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [L%d]: " fmt " (gle=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

static pNtDuplicateObject_t pNtDuplicateObject;
static pRtlGetLastNtStatus_t pRtlGetLastNtStatus;

static BOOL create_dir_tree(const char *path)
{
    char buf[MAX_PATH];
    size_t len = strlen(path);
    if (len >= sizeof(buf)) return FALSE;
    memcpy(buf, path, len + 1);
    for (size_t i = 3; i < len; i++) {
        if (buf[i] == '\\') {
            buf[i] = '\0';
            CreateDirectoryA(buf, NULL);
            buf[i] = '\\';
        }
    }
    CreateDirectoryA(buf, NULL);
    return GetFileAttributesA(buf) != INVALID_FILE_ATTRIBUTES;
}

static BOOL ensure_dummy_file(const char *path, BOOL *created_out)
{
    *created_out = FALSE;
    if (GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES) return TRUE;
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
    DWORD nw = 0;
    WriteFile(h, "MZ", 2, &nw, NULL);
    CloseHandle(h);
    *created_out = TRUE;
    return TRUE;
}

static void *eat_ord_addr(HMODULE m, WORD ord)
{
    const uint8_t *base = (const uint8_t *)m;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress || !dd->Size) return NULL;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + dd->VirtualAddress);
    if (ord < ed->Base) return NULL;
    DWORD idx = (DWORD)(ord - ed->Base);
    if (idx >= ed->NumberOfFunctions) return NULL;
    const DWORD *funcs = (const DWORD *)(base + ed->AddressOfFunctions);
    DWORD rva = funcs[idx];
    if (!rva) return NULL;
    return (void *)(base + rva);
}

static void test_mscoree_ordinals(void)
{
#ifdef _WIN64
    const char *fw_dir = "C:\\windows\\Microsoft.NET\\Framework64\\v4.0.30319";
#else
    const char *fw_dir = "C:\\windows\\Microsoft.NET\\Framework\\v4.0.30319";
#endif
    char p_mscoreei[MAX_PATH], p_clr[MAX_PATH];
    snprintf(p_mscoreei, sizeof(p_mscoreei), "%s\\mscoreei.dll", fw_dir);
    snprintf(p_clr, sizeof(p_clr), "%s\\clr.dll", fw_dir);

    BOOL created_mscoreei = FALSE, created_clr = FALSE;
    CHECK(create_dir_tree(fw_dir), "create_dir_tree(%s)", fw_dir);
    CHECK(ensure_dummy_file(p_mscoreei, &created_mscoreei), "ensure %s", p_mscoreei);
    CHECK(ensure_dummy_file(p_clr, &created_clr), "ensure %s", p_clr);

    HMODULE m = LoadLibraryA("mscoree.dll");
    CHECK(m != NULL, "LoadLibraryA(mscoree.dll)");
    if (m) {
        FARPROC pVal  = GetProcAddress(m, "_CorValidateImage");
        FARPROC pUnl  = GetProcAddress(m, "_CorImageUnloading");
        FARPROC pExe  = GetProcAddress(m, "_CorExeMain");
        FARPROC pExe2 = GetProcAddress(m, "_CorExeMain2");
        FARPROC pDll  = GetProcAddress(m, "_CorDllMain");
        FARPROC pClr  = GetProcAddress(m, "CLRCreateInstance");
        FARPROC pInit = GetProcAddress(m, "InitErrors");

        CHECK(pVal != NULL && pUnl != NULL && pExe != NULL && pExe2 != NULL,
              "named mscoree exports present");
        CHECK(pExe != pExe2 && pVal != pUnl, "distinct mscoree export addresses");

        FARPROC o140 = GetProcAddress(m, (LPCSTR)(uintptr_t)140);
        FARPROC o139 = GetProcAddress(m, (LPCSTR)(uintptr_t)139);
        FARPROC o141 = GetProcAddress(m, (LPCSTR)(uintptr_t)141);
        FARPROC o142 = GetProcAddress(m, (LPCSTR)(uintptr_t)142);
        FARPROC o137 = GetProcAddress(m, (LPCSTR)(uintptr_t)137);
        FARPROC o138 = GetProcAddress(m, (LPCSTR)(uintptr_t)138);
        FARPROC o136 = GetProcAddress(m, (LPCSTR)(uintptr_t)136);
        FARPROC o38  = GetProcAddress(m, (LPCSTR)(uintptr_t)38);
        FARPROC o24  = GetProcAddress(m, (LPCSTR)(uintptr_t)24);
        FARPROC o17  = GetProcAddress(m, (LPCSTR)(uintptr_t)17);

        CHECK(o140 == pVal, "mscoree #140 (%p) == _CorValidateImage (%p)", (void *)o140, (void *)pVal);
        CHECK(o139 == pUnl, "mscoree #139 (%p) == _CorImageUnloading (%p)", (void *)o139, (void *)pUnl);
        CHECK(o142 != pVal && o142 == NULL, "mscoree #142 (%p) must not be _CorValidateImage (%p) and must be NULL",
              (void *)o142, (void *)pVal);
        CHECK(o141 == NULL, "mscoree #141 (%p) must be NULL", (void *)o141);

#ifdef _WIN64
        CHECK(o137 == pExe,  "x64 mscoree #137 (%p) == _CorExeMain (%p)",  (void *)o137, (void *)pExe);
        CHECK(o138 == pExe2, "x64 mscoree #138 (%p) == _CorExeMain2 (%p)", (void *)o138, (void *)pExe2);
#else
        CHECK(o137 == pExe2, "x86 mscoree #137 (%p) == _CorExeMain2 (%p)", (void *)o137, (void *)pExe2);
        CHECK(o138 == pExe,  "x86 mscoree #138 (%p) == _CorExeMain (%p)",  (void *)o138, (void *)pExe);
#endif
        CHECK(o136 == pDll,  "mscoree #136 (%p) == _CorDllMain (%p)",       (void *)o136, (void *)pDll);
        CHECK(o38  == pClr,  "mscoree #38 (%p) == CLRCreateInstance (%p)",  (void *)o38,  (void *)pClr);
        CHECK(o17  == pInit, "mscoree #17 (%p) == InitErrors (%p)",         (void *)o17,  (void *)pInit);
        CHECK(o24  != NULL,  "mscoree #24 present");

        /* Also verify the synthetic PE EAT directly (mscoreei/CLR walk EAT ordinals). */
        void *e140 = eat_ord_addr(m, 140);
        void *e139 = eat_ord_addr(m, 139);
        void *e142 = eat_ord_addr(m, 142);
        void *e137 = eat_ord_addr(m, 137);
        void *e138 = eat_ord_addr(m, 138);
        CHECK(e140 == (void *)pVal, "EAT #140 (%p) == _CorValidateImage (%p)", e140, (void *)pVal);
        CHECK(e139 == (void *)pUnl, "EAT #139 (%p) == _CorImageUnloading (%p)", e139, (void *)pUnl);
        CHECK(e142 == NULL,         "EAT #142 (%p) must be NULL", e142);
#ifdef _WIN64
        CHECK(e137 == (void *)pExe  && e138 == (void *)pExe2, "x64 EAT #137/#138 match _CorExeMain/_CorExeMain2");
#else
        CHECK(e137 == (void *)pExe2 && e138 == (void *)pExe,  "x86 EAT #137/#138 match _CorExeMain2/_CorExeMain");
#endif
        FreeLibrary(m);
    }

    if (created_mscoreei) DeleteFileA(p_mscoreei);
    if (created_clr) DeleteFileA(p_clr);
}

static int run_child(const char *ev_ready, const char *ev_quit)
{
    HANDLE hr = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_ready);
    HANDLE hq = OpenEventA(SYNCHRONIZE, FALSE, ev_quit);
    if (!hr || !hq) return 10;
    SetEvent(hr);
    WaitForSingleObject(hq, 10000);
    CloseHandle(hr);
    CloseHandle(hq);
    return 0;
}

static BOOL spawn_child(const char *tag, HANDLE *hready_out, HANDLE *hquit_out, PROCESS_INFORMATION *pi_out)
{
    DWORD pid = GetCurrentProcessId();
    char ev_r[64], ev_q[64];
    snprintf(ev_r, sizeof(ev_r), "Local\\ww10_%s_r_%lu", tag, (unsigned long)pid);
    snprintf(ev_q, sizeof(ev_q), "Local\\ww10_%s_q_%lu", tag, (unsigned long)pid);
    HANDLE hr = CreateEventA(NULL, TRUE, FALSE, ev_r);
    HANDLE hq = CreateEventA(NULL, TRUE, FALSE, ev_q);
    if (!hr || !hq) return FALSE;

    char exe[MAX_PATH], cmd[MAX_PATH + 160];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof(cmd), "\"%s\" --child %s %s", exe, ev_r, ev_q);

    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(pi_out, 0, sizeof(*pi_out));
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, pi_out)) {
        CloseHandle(hr);
        CloseHandle(hq);
        return FALSE;
    }
    if (WaitForSingleObject(hr, 5000) != WAIT_OBJECT_0) {
        TerminateProcess(pi_out->hProcess, 1);
        CloseHandle(pi_out->hThread);
        CloseHandle(pi_out->hProcess);
        CloseHandle(hr);
        CloseHandle(hq);
        return FALSE;
    }
    *hready_out = hr;
    *hquit_out = hq;
    return TRUE;
}

static void test_dead_peer(void)
{
    HANDLE hr = NULL, hq = NULL;
    PROCESS_INFORMATION pi;
    CHECK(spawn_child("dead", &hr, &hq, &pi), "spawn dead child");
    if (!hr) return;

    CHECK(TerminateProcess(pi.hProcess, 42), "TerminateProcess(dead child)");
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "wait dead child exit");

    HANDLE me = GetCurrentProcess();
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE dup = (HANDLE)(uintptr_t)0xDEAD;

    NTSTATUS_ st_get = pNtDuplicateObject(pi.hProcess, (HANDLE)(uintptr_t)4, me, &dup, 0, 0, DUPLICATE_SAME_ACCESS);
    CHECK(st_get == ST_PROCESS_IS_TERMINATING,
          "dead peer GET returned 0x%08lx (want STATUS_PROCESS_IS_TERMINATING)", (unsigned long)st_get);

    NTSTATUS_ st_put = pNtDuplicateObject(me, ev, pi.hProcess, &dup, 0, 0, DUPLICATE_SAME_ACCESS);
    CHECK(st_put == ST_PROCESS_IS_TERMINATING,
          "dead peer PUT returned 0x%08lx (want STATUS_PROCESS_IS_TERMINATING)", (unsigned long)st_put);

    NTSTATUS_ st_cls = pNtDuplicateObject(pi.hProcess, (HANDLE)(uintptr_t)4, NULL, NULL, 0, 0, DUPLICATE_CLOSE_SOURCE);
    CHECK(st_cls == ST_PROCESS_IS_TERMINATING,
          "dead peer CLOSE returned 0x%08lx (want STATUS_PROCESS_IS_TERMINATING)", (unsigned long)st_cls);

    CloseHandle(ev);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hr);
    CloseHandle(hq);
}

static void test_foreign_peer(void)
{
    HANDLE hr = NULL, hq = NULL;
    PROCESS_INFORMATION pi;
    CHECK(spawn_child("foreign", &hr, &hq, &pi), "spawn foreign child");
    if (!hr) return;

    HANDLE hp = OpenProcess(PROCESS_DUP_HANDLE | SYNCHRONIZE, FALSE, pi.dwProcessId);
    CHECK(hp != NULL, "OpenProcess(PROCESS_DUP_HANDLE, live foreign child)");
    if (!hp) hp = pi.hProcess;

    HANDLE me = GetCurrentProcess();
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE dup = NULL;

    /* 1. GET from live foreign peer: must NOT stall 1000 ms, must return STATUS_ACCESS_DENIED. */
    ULONGLONG t0 = GetTickCount64();
    NTSTATUS_ st_get = pNtDuplicateObject(hp, (HANDLE)(uintptr_t)4, me, &dup, 0, 0, DUPLICATE_SAME_ACCESS);
    ULONGLONG dt_get = GetTickCount64() - t0;
    CHECK(st_get == ST_ACCESS_DENIED,
          "foreign GET status=0x%08lx (want 0x%08lx STATUS_ACCESS_DENIED)",
          (unsigned long)st_get, (unsigned long)ST_ACCESS_DENIED);
    CHECK(dt_get < 200, "foreign GET stalled %llu ms (want < 200 ms)", (unsigned long long)dt_get);

    /* 2. PUT into live foreign peer: must NOT stall 1000 ms, must return STATUS_ACCESS_DENIED. */
    t0 = GetTickCount64();
    NTSTATUS_ st_put = pNtDuplicateObject(me, ev, hp, &dup, 0, 0, DUPLICATE_SAME_ACCESS);
    ULONGLONG dt_put = GetTickCount64() - t0;
    CHECK(st_put == ST_ACCESS_DENIED,
          "foreign PUT status=0x%08lx (want 0x%08lx STATUS_ACCESS_DENIED)",
          (unsigned long)st_put, (unsigned long)ST_ACCESS_DENIED);
    CHECK(dt_put < 200, "foreign PUT stalled %llu ms (want < 200 ms)", (unsigned long long)dt_put);

    /* 3. CLOSE in live foreign peer: must NOT stall 1000 ms, must return STATUS_ACCESS_DENIED. */
    t0 = GetTickCount64();
    NTSTATUS_ st_cls = pNtDuplicateObject(hp, (HANDLE)(uintptr_t)4, NULL, NULL, 0, 0, DUPLICATE_CLOSE_SOURCE);
    ULONGLONG dt_cls = GetTickCount64() - t0;
    CHECK(st_cls == ST_ACCESS_DENIED,
          "foreign CLOSE status=0x%08lx (want 0x%08lx STATUS_ACCESS_DENIED)",
          (unsigned long)st_cls, (unsigned long)ST_ACCESS_DENIED);
    CHECK(dt_cls < 200, "foreign CLOSE stalled %llu ms (want < 200 ms)", (unsigned long long)dt_cls);

    /* 4. Win32 DuplicateHandle wrapper: fast, ERROR_ACCESS_DENIED, LastNtStatus == STATUS_ACCESS_DENIED. */
    SetLastError(0);
    t0 = GetTickCount64();
    BOOL ok = DuplicateHandle(hp, (HANDLE)(uintptr_t)4, me, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
    ULONGLONG dt_dh = GetTickCount64() - t0;
    DWORD gle = GetLastError();
    NTSTATUS_ lnt = pRtlGetLastNtStatus ? pRtlGetLastNtStatus() : 0;
    CHECK(!ok && gle == ERROR_ACCESS_DENIED,
          "foreign DuplicateHandle ok=%d gle=%lu (want 0, 5)", (int)ok, (unsigned long)gle);
    CHECK(lnt == ST_ACCESS_DENIED,
          "foreign DuplicateHandle RtlGetLastNtStatus=0x%08lx (want 0x%08lx)",
          (unsigned long)lnt, (unsigned long)ST_ACCESS_DENIED);
    CHECK(dt_dh < 200, "foreign DuplicateHandle stalled %llu ms (want < 200 ms)", (unsigned long long)dt_dh);

    /* Child must still be alive. */
    CHECK(WaitForSingleObject(hp, 0) == WAIT_TIMEOUT, "foreign child still alive");

    /* Once the child actually exits, NtDuplicateObject must return STATUS_PROCESS_IS_TERMINATING. */
    SetEvent(hq);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "foreign child clean exit");
    NTSTATUS_ st_after = pNtDuplicateObject(hp, (HANDLE)(uintptr_t)4, me, &dup, 0, 0, DUPLICATE_SAME_ACCESS);
    CHECK(st_after == ST_PROCESS_IS_TERMINATING,
          "exited child GET status=0x%08lx (want STATUS_PROCESS_IS_TERMINATING)", (unsigned long)st_after);

    if (hp != pi.hProcess) CloseHandle(hp);
    CloseHandle(ev);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hr);
    CloseHandle(hq);
}

int main(int argc, char **argv)
{
    if (argc >= 4 && !strcmp(argv[1], "--child"))
        return run_child(argv[2], argv[3]);

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtDuplicateObject = (pNtDuplicateObject_t)GetProcAddress(ntdll, "NtDuplicateObject");
    pRtlGetLastNtStatus = (pRtlGetLastNtStatus_t)GetProcAddress(ntdll, "RtlGetLastNtStatus");
    CHECK(pNtDuplicateObject != NULL, "resolve NtDuplicateObject");

    const char *mode = argc >= 2 ? argv[1] : "core";
    if (!strcmp(mode, "core")) {
        test_mscoree_ordinals();
        test_dead_peer();
        if (g_fail == 0) printf("TEST_WW10_1440 CORE OK\n");
    } else if (!strcmp(mode, "foreign")) {
        test_foreign_peer();
        if (g_fail == 0) printf("TEST_WW10_1440 FOREIGN OK\n");
    } else {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }
    return g_fail ? 1 : 0;
}
