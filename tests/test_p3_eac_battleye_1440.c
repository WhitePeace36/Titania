/* Phase 3.3 regression test: Official Linux-enabled Anti-Cheat bridges (EAC + BattlEye)
 * Tests on BOTH x86_64 and i386:
 *   1. Guest-pointer probing & unixlib safety (NtQueryVirtualMemory 1000/1002/1004, __wine_unix_call,
 *      wine_nt_to_unix_file_name, wine_get_unix_file_name, wine_get_dos_file_name, RtlUTF8ToUnicodeN/RtlUnicodeToUTF8N)
 *   2. PROTON_EAC_RUNTIME resolution: explicit env (v2/ and v1/ layouts), plain EasyAntiCheat.dll fallback
 *      (including GetModuleHandleA("EasyAntiCheat.dll") + i386 easyanticheat_x86.so), missing/bad path clean
 *      error/fallback (never faking success), ms_abi <-> sysv_abi 6-arg round-trip, KeUserModeCallback under
 *      tt::AppCall + SEH chain restoration, missing symbol & NULL unixlib slot handling.
 *   3. PROTON_BATTLEYE_RUNTIME resolution: explicit env, Windows SetEnvironmentVariable -> CreateProcess
 *      inheritance into child & grandchild, mixed-case bridge .so lookup, ms_abi <-> sysv_abi + KeUserModeCallback,
 *      Named Pipe IPC between parent & child, Job object (KILL_ON_JOB_CLOSE) lifecycle terminating grandchild.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; void *SD, *SQOS; } OA;

#define ST_SUCCESS               ((NTSTATUS)0x00000000)
#define ST_NOT_IMPLEMENTED       ((NTSTATUS)0xC0000002)
#define ST_ACCESS_VIOLATION      ((NTSTATUS)0xC0000005)
#define ST_INVALID_PARAMETER     ((NTSTATUS)0xC000000D)
#define ST_DLL_NOT_FOUND         ((NTSTATUS)0xC0000135)
#define ST_ENTRYPOINT_NOT_FOUND  ((NTSTATUS)0xC0000139)

#ifdef _WIN64
#define EAC_ARCH_DLL   "EasyAntiCheat_x64.dll"
#define EAC_ARCH_SO    "easyanticheat_x64.so"
#define EAC_BRIDGE_DLL "easyanticheat_x64.dll"
#define EAC_LIB_DIR    "lib64"
#define BE_DLL         "BEClient_x64.dll"
#define BE_CLIENT_SO   "BEClient_x64.so"
#define BE_BRIDGE_DLL  "beclient_x64.dll"
#define BE_BRIDGE_SO   "BEClient_x64.so"   /* intentional mixed case to test CI lookup */
#define BE_LIB_DIR     "lib64"
#else
#define EAC_ARCH_DLL   "EasyAntiCheat_x86.dll"
#define EAC_ARCH_SO    "easyanticheat_x86.so"
#define EAC_BRIDGE_DLL "easyanticheat_x86.dll"
#define EAC_LIB_DIR    "lib32"
#define BE_DLL         "BEClient.dll"
#define BE_CLIENT_SO   "BEClient.so"
#define BE_BRIDGE_DLL  "beclient.dll"
#define BE_BRIDGE_SO   "BEClient.so"
#define BE_LIB_DIR     "lib"
#endif

static void win_to_unix_path(const char *win, char *out, size_t n)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    char *(__cdecl *get_unix)(const WCHAR *) =
        (char *(__cdecl *)(const WCHAR *))(void *)GetProcAddress(k32, "wine_get_unix_file_name");
    WCHAR wbuf[512];
    int wn = MultiByteToWideChar(CP_UTF8, 0, win, -1, wbuf, 512);
    char *u = (get_unix && wn > 0) ? get_unix(wbuf) : NULL;
    if (u) {
        snprintf(out, n, "%s", u);
        HeapFree(GetProcessHeap(), 0, u);
        return;
    }
    if ((win[0] == 'Z' || win[0] == 'z') && win[1] == ':') win += 2;
    size_t j = 0;
    for (; win[j] && j + 1 < n; j++) out[j] = (win[j] == '\\') ? '/' : win[j];
    out[j] = 0;
}

static void mkdir_p(const char *path)
{
    char tmp[MAX_PATH];
    snprintf(tmp, sizeof tmp, "%s", path);
    for (char *p = tmp + 3; *p; p++) {
        if (*p == '\\') {
            *p = 0;
            CreateDirectoryA(tmp, NULL);
            *p = '\\';
        }
    }
    CreateDirectoryA(tmp, NULL);
}

static int copy_file_req(const char *src, const char *dst)
{
    if (!CopyFileA(src, dst, FALSE)) {
        printf("FAIL CopyFileA(%s -> %s): err=%lu\n", src, dst, (unsigned long)GetLastError());
        fails++;
        return 0;
    }
    return 1;
}

/* ---- 1. Direct guest-pointer & unixlib safety checks (no host faults) ---- */
static void test_guest_pointer_probing(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    NTSTATUS (WINAPI *qvm)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *) =
        (NTSTATUS (WINAPI *)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *))(void *)GetProcAddress(nt, "NtQueryVirtualMemory");
    NTSTATUS (WINAPI *ucall)(UINT64, unsigned, void *) =
        (NTSTATUS (WINAPI *)(UINT64, unsigned, void *))(void *)GetProcAddress(nt, "__wine_unix_call");
    NTSTATUS (WINAPI *nt2unix)(const OA *, char *, ULONG *, UINT) =
        (NTSTATUS (WINAPI *)(const OA *, char *, ULONG *, UINT))(void *)GetProcAddress(nt, "wine_nt_to_unix_file_name");
    NTSTATUS (WINAPI *u8to16)(WCHAR *, ULONG, ULONG *, const char *, ULONG) =
        (NTSTATUS (WINAPI *)(WCHAR *, ULONG, ULONG *, const char *, ULONG))(void *)GetProcAddress(nt, "RtlUTF8ToUnicodeN");
    NTSTATUS (WINAPI *u16to8)(char *, ULONG, ULONG *, const WCHAR *, ULONG) =
        (NTSTATUS (WINAPI *)(char *, ULONG, ULONG *, const WCHAR *, ULONG))(void *)GetProcAddress(nt, "RtlUnicodeToUTF8N");
    char *(__cdecl *get_unix)(const WCHAR *) =
        (char *(__cdecl *)(const WCHAR *))(void *)GetProcAddress(k32, "wine_get_unix_file_name");
    WCHAR *(__cdecl *get_dos)(const char *) =
        (WCHAR *(__cdecl *)(const char *))(void *)GetProcAddress(k32, "wine_get_dos_file_name");

    CHECK(qvm && ucall && nt2unix && u8to16 && u16to8 && get_unix && get_dos);
    if (!qvm || !ucall || !nt2unix || !u8to16 || !u16to8 || !get_unix || !get_dos) return;

    void *bad = (void *)(uintptr_t)0x1000;
    UINT64 out2[2] = { 0, 0 };

    /* NtQueryVirtualMemory(1002 / 1004): unreadable addr / UNICODE_STRING / Buffer under libs_lock must not fault */
    CHECK(qvm(GetCurrentProcess(), bad, 1002, out2, sizeof out2, NULL) == ST_ACCESS_VIOLATION);
    USTR bad_buf = { 10, 12, (WCHAR *)bad };
    CHECK(qvm(GetCurrentProcess(), &bad_buf, 1002, out2, sizeof out2, NULL) == ST_ACCESS_VIOLATION);
    USTR empty_us = { 0, 2, (WCHAR *)L"" };
    CHECK(qvm(GetCurrentProcess(), &empty_us, 1002, out2, sizeof out2, NULL) == ST_INVALID_PARAMETER);
    USTR odd_us = { 3, 4, (WCHAR *)L"ab" };
    CHECK(qvm(GetCurrentProcess(), &odd_us, 1002, out2, sizeof out2, NULL) == ST_INVALID_PARAMETER);
    USTR dotdot = { 4, 6, (WCHAR *)L".." };
    CHECK(qvm(GetCurrentProcess(), &dotdot, 1002, out2, sizeof out2, NULL) == ST_INVALID_PARAMETER);
    /* Embedded NULs must never truncate path or bypass .so / dot-segment checks */
    static const WCHAR nul_so[] = { 'f', 'o', 'o', 0, '.', 's', 'o' };
    static const WCHAR nul_dotdot[] = { '.', '.', 0, 'x' };
    static const WCHAR nul_trail[] = { 'x', '.', 's', 'o', 0 };
    USTR us_nul1 = { (USHORT)sizeof nul_so, (USHORT)sizeof nul_so, (WCHAR *)nul_so };
    USTR us_nul2 = { (USHORT)sizeof nul_dotdot, (USHORT)sizeof nul_dotdot, (WCHAR *)nul_dotdot };
    USTR us_nul3 = { (USHORT)sizeof nul_trail, (USHORT)sizeof nul_trail, (WCHAR *)nul_trail };
    CHECK(qvm(GetCurrentProcess(), &us_nul1, 1002, out2, sizeof out2, NULL) == ST_INVALID_PARAMETER);
    CHECK(qvm(GetCurrentProcess(), &us_nul2, 1002, out2, sizeof out2, NULL) == ST_INVALID_PARAMETER);
    CHECK(qvm(GetCurrentProcess(), &us_nul3, 1002, out2, sizeof out2, NULL) == ST_INVALID_PARAMETER);
    CHECK(qvm(GetCurrentProcess(), bad, 1004, NULL, 0, NULL) == ST_ACCESS_VIOLATION);

    /* __wine_unix_call: bogus / unregistered / stack handles must never dereference or jump */
    CHECK(ucall(0, 0, NULL) == ST_DLL_NOT_FOUND);
    CHECK(ucall((UINT64)(uintptr_t)bad, 0, NULL) == ST_INVALID_PARAMETER);
    UINT64 fake_table[4] = { (UINT64)(uintptr_t)bad, 0, 0, 0 };
    CHECK(ucall((UINT64)(uintptr_t)fake_table, 0, NULL) == ST_INVALID_PARAMETER);
#ifndef _WIN64
    CHECK(ucall((1ULL << 32) | (UINT64)(uintptr_t)fake_table, 0, NULL) == ST_INVALID_PARAMETER);
#endif

    /* wine_nt_to_unix_file_name: bad attr / ObjectName / Buffer / size / output buffer */
    char nbuf[64];
    ULONG nsz = sizeof nbuf;
    CHECK(nt2unix((const OA *)bad, nbuf, &nsz, 1) == ST_ACCESS_VIOLATION);
    OA bad_oa = { sizeof bad_oa, NULL, (USTR *)bad, 0x40, NULL, NULL };
    CHECK(nt2unix(&bad_oa, nbuf, &nsz, 1) == ST_ACCESS_VIOLATION);
    OA bad_oa2 = { sizeof bad_oa2, NULL, &bad_buf, 0x40, NULL, NULL };
    CHECK(nt2unix(&bad_oa2, nbuf, &nsz, 1) == ST_ACCESS_VIOLATION);
    USTR valid_u = { 12, 14, (WCHAR *)L"\\??\\C:" };
    OA ok_oa = { sizeof ok_oa, NULL, &valid_u, 0x40, NULL, NULL };
    CHECK(nt2unix(&ok_oa, nbuf, (ULONG *)bad, 1) == ST_ACCESS_VIOLATION);
    nsz = 256;
    CHECK(nt2unix(&ok_oa, (char *)bad, &nsz, 1) == ST_ACCESS_VIOLATION);

    /* wine_get_unix_file_name / wine_get_dos_file_name: bad pointers return NULL + ERROR_NOACCESS */
    SetLastError(0);
    CHECK(get_unix((const WCHAR *)bad) == NULL && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(get_dos((const char *)bad) == NULL && GetLastError() == ERROR_NOACCESS);

    /* RtlUTF8ToUnicodeN / RtlUnicodeToUTF8N: bad pointers return STATUS_ACCESS_VIOLATION */
    WCHAR wtmp[8];
    char ctmp[8];
    ULONG r = 0;
    CHECK(u8to16(wtmp, sizeof wtmp, (ULONG *)bad, "abc", 3) == ST_ACCESS_VIOLATION);
    CHECK(u8to16(wtmp, sizeof wtmp, &r, (const char *)bad, 3) == ST_ACCESS_VIOLATION);
    CHECK(u8to16((WCHAR *)bad, 8, &r, "abc", 3) == ST_ACCESS_VIOLATION);
    CHECK(u16to8(ctmp, sizeof ctmp, (ULONG *)bad, L"abc", 6) == ST_ACCESS_VIOLATION);
    CHECK(u16to8(ctmp, sizeof ctmp, &r, (const WCHAR *)bad, 6) == ST_ACCESS_VIOLATION);
    CHECK(u16to8((char *)bad, 8, &r, L"abc", 6) == ST_ACCESS_VIOLATION);
    /* Zero-length input with bad non-NULL destination writes 0 bytes and succeeds (Win11 parity) */
    r = 99;
    CHECK(u8to16((WCHAR *)bad, 64, &r, "abc", 0) == ST_SUCCESS && r == 0);
    r = 99;
    CHECK(u16to8((char *)bad, 64, &r, L"abc", 0) == ST_SUCCESS && r == 0);
    /* Page-end small buffer with oversized caller-declared capacity must probe only actual bytes written */
    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pg != NULL);
    if (pg) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &oldp));
        WCHAR *w_end = (WCHAR *)(pg + 4096 - 6);
        r = 0;
        CHECK(u8to16(w_end, 0x7FFFFFFFu, &r, "abc", 3) == ST_SUCCESS && r == 6 &&
              w_end[0] == 'a' && w_end[1] == 'b' && w_end[2] == 'c');
        /* Only 2 bytes available before PAGE_NOACCESS while 6 bytes are needed -> STATUS_ACCESS_VIOLATION */
        CHECK(u8to16((WCHAR *)(pg + 4096 - 2), 65536u, &r, "abc", 3) == ST_ACCESS_VIOLATION);
        char *c_end = (char *)(pg + 4096 - 3);
        r = 0;
        CHECK(u16to8(c_end, 0x7FFFFFFFu, &r, L"abc", 6) == ST_SUCCESS && r == 3 && !memcmp(c_end, "abc", 3));
        CHECK(u16to8((char *)(pg + 4096 - 1), 65536u, &r, L"abc", 6) == ST_ACCESS_VIOLATION);
        VirtualFree(pg, 0, MEM_RELEASE);
    }
}

/* ---- Child modes ---- */
static int child_eac_v2(const char *dll_bridge, const char *dll_no_optin)
{
    HMODULE h = LoadLibraryA(dll_bridge);
    CHECK(h != NULL);
    if (!h) return 1;
    int (WINAPI *create_client)(void) = (int (WINAPI *)(void))(void *)GetProcAddress(h, "CreateGameClient");
    CHECK(create_client && create_client() == 102);

    /* Bridge reports game's DLL path via GetModuleFileNameA */
    char got_path[MAX_PATH], full_path[MAX_PATH];
    CHECK(GetModuleFileNameA(h, got_path, MAX_PATH) && GetFullPathNameA(dll_bridge, MAX_PATH, full_path, NULL) &&
          !_stricmp(got_path, full_path));

    typedef int (WINAPI *eac_rt_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                                   int, uint64_t *, uint64_t *, uint32_t *, uint32_t *, uint32_t *, uint64_t *);
    eac_rt_t rt = (eac_rt_t)(void *)GetProcAddress(h, "EacBridgeRoundTrip");
    CHECK(rt != NULL);
    if (rt) {
        uint64_t a = 0x1122334455667788ULL, b = 0x2233445566778899ULL, c = 0x33445566778899AAULL;
        uint64_t d = 0x445566778899AABBULL, e = 0x5566778899AABBCCULL, f = 0x66778899AABBCCDDULL;
        uint64_t expect = (a * 3ULL) ^ (b * 5ULL) ^ (c * 7ULL) ^ (d * 11ULL) ^ (e * 13ULL) ^ (f * 17ULL) ^ 0xEAC02026ULL;
        uint64_t res = 0, cb_out = 0, uhandle = 0;
        uint32_t nul_st = 0, sym_st = 0, api_ok = 0;
        int rc = rt(a, b, c, d, e, f, 1, &res, &cb_out, &nul_st, &sym_st, &api_ok, &uhandle);
        CHECK(rc == 0);
        CHECK(res == expect);
        CHECK(cb_out == (expect ^ 0xA5A55A5A12345678ULL));
        CHECK(nul_st == (uint32_t)ST_NOT_IMPLEMENTED);
        CHECK(sym_st == (uint32_t)ST_ENTRYPOINT_NOT_FOUND);
        CHECK(api_ok == 1);
#ifndef _WIN64
        /* i386 upper-32-bit handle truncation guard on a real loaded unixlib handle */
        NTSTATUS (WINAPI *ucall)(UINT64, unsigned, void *) =
            (NTSTATUS (WINAPI *)(UINT64, unsigned, void *))(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "__wine_unix_call");
        CHECK(ucall && uhandle && ucall(uhandle | (1ULL << 32), 0, NULL) == ST_INVALID_PARAMETER);
#endif
    }
    FreeLibrary(h);

    /* Without opt-in .so: must load native game DLL (101), never fake bridge */
    HMODULE hn = LoadLibraryA(dll_no_optin);
    CHECK(hn != NULL);
    if (hn) {
        int (WINAPI *cc)(void) = (int (WINAPI *)(void))(void *)GetProcAddress(hn, "CreateGameClient");
        CHECK(cc && cc() == 101);
        FreeLibrary(hn);
    }
    return fails ? 1 : 0;
}

static int child_eac_v1_plain(const char *dll_plain)
{
    HMODULE h = LoadLibraryA(dll_plain);
    CHECK(h != NULL);
    if (!h) return 1;
    /* Plain EasyAntiCheat.dll fell back to easyanticheat_x64/x86.dll in v1/ layout;
     * GetModuleHandleA("EasyAntiCheat.dll") must still resolve to h! */
    CHECK(GetModuleHandleA("EasyAntiCheat.dll") == h);
    int (WINAPI *cc)(void) = (int (WINAPI *)(void))(void *)GetProcAddress(h, "CreateGameClient");
    CHECK(cc && cc() == 102);

    typedef int (WINAPI *eac_rt_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                                   int, uint64_t *, uint64_t *, uint32_t *, uint32_t *, uint32_t *, uint64_t *);
    eac_rt_t rt = (eac_rt_t)(void *)GetProcAddress(h, "EacBridgeRoundTrip");
    CHECK(rt != NULL);
    if (rt) {
        uint64_t res = 0, cb_out = 0;
        uint32_t nul_st = 0, sym_st = 0, api_ok = 0;
        uint64_t expect = (1ULL * 3ULL) ^ (2ULL * 5ULL) ^ (3ULL * 7ULL) ^ (4ULL * 11ULL) ^ (5ULL * 13ULL) ^ (6ULL * 17ULL) ^ 0xEAC02026ULL;
        CHECK(rt(1, 2, 3, 4, 5, 6, 1, &res, &cb_out, &nul_st, &sym_st, &api_ok, NULL) == 0);
        CHECK(res == expect && cb_out == (expect ^ 0xA5A55A5A12345678ULL) && api_ok == 1);
    }
    FreeLibrary(h);
    return fails ? 1 : 0;
}

static int child_expect_native(const char *dll, int expect_code, const char *missing_dll)
{
    HMODULE h = LoadLibraryA(dll);
    CHECK(h != NULL);
    if (h) {
        const char *sym = (expect_code == 201) ? "BEClientInit" : "CreateGameClient";
        int (WINAPI *cc)(void) = (int (WINAPI *)(void))(void *)GetProcAddress(h, sym);
        CHECK(cc && cc() == expect_code);
        FreeLibrary(h);
    }
    SetLastError(0);
    CHECK(LoadLibraryA(missing_dll) == NULL && GetLastError() == ERROR_MOD_NOT_FOUND);
    return fails ? 1 : 0;
}

static int child_be_grandchild(const char *be_dll, const char *ready_ev_name)
{
    /* Verify transitive CreateProcess inheritance of PROTON_BATTLEYE_RUNTIME and bridge execution */
    HMODULE h = LoadLibraryA(be_dll);
    if (!h) return 2;
    typedef int (WINAPI *be_rt_t)(uint64_t, int, uint64_t *, uint64_t *, uint32_t *, uint32_t *, uint32_t *, uint64_t *);
    be_rt_t rt = (be_rt_t)(void *)GetProcAddress(h, "BeBridgeRoundTrip");
    uint64_t res = 0, cb_out = 0;
    uint32_t nul_st = 0, sym_st = 0, api_ok = 0;
    uint64_t seed = 0xCAFEBABE12340001ULL;
    uint64_t expect = (seed * 0x100000001B3ULL) ^ 0xBE11E4E0ULL;
    if (!rt || rt(seed, 0, &res, &cb_out, &nul_st, &sym_st, &api_ok, NULL) != 0 || res != expect || !api_ok) {
        FreeLibrary(h);
        return 3;
    }
    FreeLibrary(h);
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready_ev_name);
    if (ev) { SetEvent(ev); CloseHandle(ev); }
    /* Sleep until parent closes the Job object (KILL_ON_JOB_CLOSE terminates us) */
    Sleep(30000);
    return 99;
}

static int child_be_ipc(const char *be_dll, const char *pipe_name, const char *ready_ev_name)
{
    HMODULE h = LoadLibraryA(be_dll);
    CHECK(h != NULL);
    if (!h) return 1;
    int (WINAPI *cc)(void) = (int (WINAPI *)(void))(void *)GetProcAddress(h, "CreateGameClient");
    CHECK(cc && cc() == 202);

    typedef int (WINAPI *be_rt_t)(uint64_t, int, uint64_t *, uint64_t *, uint32_t *, uint32_t *, uint32_t *, uint64_t *);
    be_rt_t rt = (be_rt_t)(void *)GetProcAddress(h, "BeBridgeRoundTrip");
    CHECK(rt != NULL);
    uint64_t seed = 0x0102030405060708ULL;
    uint64_t expect = (seed * 0x100000001B3ULL) ^ 0xBE11E4E0ULL;
    uint64_t res = 0, cb_out = 0;
    uint32_t nul_st = 0, sym_st = 0, api_ok = 0;
    if (rt) {
        CHECK(rt(seed, 1, &res, &cb_out, &nul_st, &sym_st, &api_ok, NULL) == 0);
        CHECK(res == expect);
        CHECK(cb_out == (expect ^ 0xA5A55A5A12345678ULL));
        CHECK(nul_st == (uint32_t)ST_NOT_IMPLEMENTED);
        CHECK(sym_st == (uint32_t)ST_ENTRYPOINT_NOT_FOUND);
        CHECK(api_ok == 1);
    }
    FreeLibrary(h);

    /* Spawn grandchild (inherits Job object AND PROTON_BATTLEYE_RUNTIME) */
    char self[MAX_PATH], cmd[MAX_PATH * 3];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" --child-be-gc \"%s\" \"%s\"", self, be_dll, ready_ev_name);
    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    DWORD gc_pid = pi.dwProcessId;
    if (pi.hThread) CloseHandle(pi.hThread);
    if (pi.hProcess) CloseHandle(pi.hProcess);

    /* Wait until grandchild finishes its own bridge round-trip */
    HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, ready_ev_name);
    CHECK(ev != NULL);
    if (ev) {
        CHECK(WaitForSingleObject(ev, 15000) == WAIT_OBJECT_0);
        CloseHandle(ev);
    }

    /* Send computed bridge result + callback proof + grandchild PID to parent over Named Pipe */
    HANDLE pipe = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 100 && pipe == INVALID_HANDLE_VALUE; i++) {
        pipe = CreateFileA(pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (pipe == INVALID_HANDLE_VALUE) Sleep(20);
    }
    CHECK(pipe != INVALID_HANDLE_VALUE);
    if (pipe != INVALID_HANDLE_VALUE) {
        struct { uint64_t res, cb_out; DWORD gc_pid, ok; } msg = { res, cb_out, gc_pid, fails == 0 ? 1u : 0u };
        DWORD wr = 0, rd = 0;
        char ack[8] = { 0 };
        CHECK(WriteFile(pipe, &msg, sizeof msg, &wr, NULL) && wr == sizeof msg);
        CHECK(ReadFile(pipe, ack, 4, &rd, NULL) && rd == 4 && !memcmp(ack, "ACK!", 4));
        CloseHandle(pipe);
    }
    return fails ? 1 : 0;
}

static DWORD run_child(const char *args, const char *env_key, const char *env_val)
{
    char prev[MAX_PATH * 2];
    DWORD had_prev = env_key ? GetEnvironmentVariableA(env_key, prev, sizeof prev) : 0;
    if (env_key) SetEnvironmentVariableA(env_key, env_val);

    char self[MAX_PATH], cmd[MAX_PATH * 4];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, args);
    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    DWORD code = 99;
    if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CHECK(WaitForSingleObject(pi.hProcess, 30000) == WAIT_OBJECT_0);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        printf("FAIL CreateProcessA(%s): err=%lu\n", cmd, (unsigned long)GetLastError());
        fails++;
    }

    if (env_key) SetEnvironmentVariableA(env_key, had_prev ? prev : NULL);
    return code;
}

int main(int argc, char **argv)
{
    if (argc >= 4 && !strcmp(argv[1], "--child-eac-v2"))
        return child_eac_v2(argv[2], argv[3]);
    if (argc >= 3 && !strcmp(argv[1], "--child-eac-v1-plain"))
        return child_eac_v1_plain(argv[2]);
    if (argc >= 5 && !strcmp(argv[1], "--child-expect-native"))
        return child_expect_native(argv[2], atoi(argv[3]), argv[4]);
    if (argc >= 5 && !strcmp(argv[1], "--child-be-ipc"))
        return child_be_ipc(argv[2], argv[3], argv[4]);
    if (argc >= 4 && !strcmp(argv[1], "--child-be-gc"))
        return child_be_grandchild(argv[2], argv[3]);

    /* 1. Direct guest-pointer probing & unixlib safety */
    test_guest_pointer_probing();

    /* Locate fixture directory next to this executable: <exe_dir>\p3_ac_fix_1440 */
    char self[MAX_PATH], fix_dir[MAX_PATH + 32];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    char *sl = strrchr(self, '\\');
    CHECK(sl != NULL);
    if (!sl) return 1;
    *sl = 0;
    snprintf(fix_dir, sizeof fix_dir, "%s\\p3_ac_fix_1440", self);

    /* Scratch layout in temp directory */
    char tmp_base[MAX_PATH], work[MAX_PATH + 64];
    GetTempPathA(MAX_PATH, tmp_base);
    snprintf(work, sizeof work, "%sp3_ac_1440_%lu", tmp_base, (unsigned long)GetCurrentProcessId());
    mkdir_p(work);

    /* Build EAC scratch game dirs + v2/ and v1/ runtimes + BattlEye runtime */
    char p_src[1024], p_dst[1024];
    char g_v2[512], g_plain[512], g_noopt[512], g_be[512];
    char rt_v2[512], rt_v1[512], rt_be[512], rt_bad[512];
    char rt_v2_u[512], rt_v1_u[512], rt_be_u[512], rt_bad_u[512];

    snprintf(g_v2, sizeof g_v2, "%s\\game_v2", work);
    snprintf(g_plain, sizeof g_plain, "%s\\game_plain", work);
    snprintf(g_noopt, sizeof g_noopt, "%s\\game_noopt", work);
    snprintf(g_be, sizeof g_be, "%s\\game_be", work);
    snprintf(rt_v2, sizeof rt_v2, "%s\\eac_rt_v2", work);
    snprintf(rt_v1, sizeof rt_v1, "%s\\eac_rt_v1", work);
    snprintf(rt_be, sizeof rt_be, "%s\\be_rt", work);
    snprintf(rt_bad, sizeof rt_bad, "%s\\bad_rt", work);
    mkdir_p(g_v2); mkdir_p(g_plain); mkdir_p(g_noopt); mkdir_p(g_be); mkdir_p(rt_bad);

    char d_v2[640], d_v1[640], d_be[640];
    snprintf(d_v2, sizeof d_v2, "%s\\v2\\%s", rt_v2, EAC_LIB_DIR);
    snprintf(d_v1, sizeof d_v1, "%s\\v1\\%s", rt_v1, EAC_LIB_DIR);
    snprintf(d_be, sizeof d_be, "%s\\v1\\%s\\wine", rt_be, BE_LIB_DIR);
    mkdir_p(d_v2); mkdir_p(d_v1); mkdir_p(d_be);

    /* Copy game DLLs + opt-in Linux client .so */
    snprintf(p_src, sizeof p_src, "%s\\game_native.dll", fix_dir);
    snprintf(p_dst, sizeof p_dst, "%s\\%s", g_v2, EAC_ARCH_DLL);      copy_file_req(p_src, p_dst);
    snprintf(p_dst, sizeof p_dst, "%s\\EasyAntiCheat.dll", g_plain); copy_file_req(p_src, p_dst);
    snprintf(p_dst, sizeof p_dst, "%s\\%s", g_noopt, EAC_ARCH_DLL);  copy_file_req(p_src, p_dst);
    snprintf(p_dst, sizeof p_dst, "%s\\%s", g_be, BE_DLL);           copy_file_req(p_src, p_dst);

    snprintf(p_src, sizeof p_src, "%s\\eac_client.so", fix_dir);
    snprintf(p_dst, sizeof p_dst, "%s\\%s", g_v2, EAC_ARCH_SO);    copy_file_req(p_src, p_dst);
    snprintf(p_dst, sizeof p_dst, "%s\\%s", g_plain, EAC_ARCH_SO); copy_file_req(p_src, p_dst);

    /* Copy EAC bridge PE + Linux .so into both v2/ and v1/ runtimes */
    snprintf(p_src, sizeof p_src, "%s\\eac_bridge.dll", fix_dir);
    snprintf(p_dst, sizeof p_dst, "%s\\%s", d_v2, EAC_BRIDGE_DLL); copy_file_req(p_src, p_dst);
    snprintf(p_dst, sizeof p_dst, "%s\\%s", d_v1, EAC_BRIDGE_DLL); copy_file_req(p_src, p_dst);
    snprintf(p_src, sizeof p_src, "%s\\eac_bridge.so", fix_dir);
    snprintf(p_dst, sizeof p_dst, "%s\\%s", d_v2, EAC_ARCH_SO);    copy_file_req(p_src, p_dst);
    snprintf(p_dst, sizeof p_dst, "%s\\%s", d_v1, EAC_ARCH_SO);    copy_file_req(p_src, p_dst);

    /* Copy BattlEye bridge PE + mixed-case Linux .so + BEClient*.so */
    snprintf(p_src, sizeof p_src, "%s\\be_bridge.dll", fix_dir);
    snprintf(p_dst, sizeof p_dst, "%s\\%s", d_be, BE_BRIDGE_DLL); copy_file_req(p_src, p_dst);
    snprintf(p_src, sizeof p_src, "%s\\be_bridge.so", fix_dir);
    snprintf(p_dst, sizeof p_dst, "%s\\%s", d_be, BE_BRIDGE_SO);  copy_file_req(p_src, p_dst);
    snprintf(p_src, sizeof p_src, "%s\\be_client.so", fix_dir);
    snprintf(p_dst, sizeof p_dst, "%s\\%s", rt_be, BE_CLIENT_SO); copy_file_req(p_src, p_dst);

    win_to_unix_path(rt_v2, rt_v2_u, sizeof rt_v2_u);
    win_to_unix_path(rt_v1, rt_v1_u, sizeof rt_v1_u);
    win_to_unix_path(rt_be, rt_be_u, sizeof rt_be_u);
    win_to_unix_path(rt_bad, rt_bad_u, sizeof rt_bad_u);

    /* 2a. EAC v2/ runtime via Windows SetEnvironmentVariable -> CreateProcess forwarding */
    char args[2048];
    snprintf(args, sizeof args, "--child-eac-v2 \"%s\\%s\" \"%s\\%s\"", g_v2, EAC_ARCH_DLL, g_noopt, EAC_ARCH_DLL);
    CHECK(run_child(args, "PROTON_EAC_RUNTIME", rt_v2_u) == 0);

    /* 2b. EAC v1/ runtime + plain EasyAntiCheat.dll fallback (x64 & i386) */
    snprintf(args, sizeof args, "--child-eac-v1-plain \"%s\\EasyAntiCheat.dll\"", g_plain);
    CHECK(run_child(args, "PROTON_EAC_RUNTIME", rt_v1_u) == 0);

    /* 2c. EAC bad/empty runtime path: never fake success, falls back to game's native DLL (101) */
    snprintf(args, sizeof args, "--child-expect-native \"%s\\%s\" 101 \"%s\\missing_eac.dll\"", g_v2, EAC_ARCH_DLL, work);
    CHECK(run_child(args, "PROTON_EAC_RUNTIME", rt_bad_u) == 0);

    /* 3a. BattlEye bad runtime path: never fake success, falls back to native DLL (201) */
    snprintf(args, sizeof args, "--child-expect-native \"%s\\%s\" 201 \"%s\\missing_be.dll\"", g_be, BE_DLL, work);
    CHECK(run_child(args, "PROTON_BATTLEYE_RUNTIME", rt_bad_u) == 0);

    /* 3b. BattlEye end-to-end: PROTON_BATTLEYE_RUNTIME inheritance + Named Pipe IPC + Job object lifecycle */
    {
        char pipe_name[128], ev_name[128];
        snprintf(pipe_name, sizeof pipe_name, "\\\\.\\pipe\\tt_p3_be_ipc_%lu", (unsigned long)GetCurrentProcessId());
        snprintf(ev_name, sizeof ev_name, "Local\\tt_p3_be_gc_ready_%lu", (unsigned long)GetCurrentProcessId());

        HANDLE ready_ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
        HANDLE pipe = CreateNamedPipeA(pipe_name, PIPE_ACCESS_DUPLEX,
                                       PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                       1, 4096, 4096, 5000, NULL);
        HANDLE job = CreateJobObjectA(NULL, NULL);
        CHECK(ready_ev && pipe != INVALID_HANDLE_VALUE && job != NULL);

        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jli;
        memset(&jli, 0, sizeof jli);
        jli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        CHECK(job && SetInformationJobObject(job, JobObjectExtendedLimitInformation, &jli, sizeof jli));

        SetEnvironmentVariableA("PROTON_BATTLEYE_RUNTIME", rt_be_u);
        char cmd[2048];
        snprintf(cmd, sizeof cmd, "\"%s\\test_p3_eac_battleye_1440.exe\" --child-be-ipc \"%s\\%s\" \"%s\" \"%s\"",
                 self, g_be, BE_DLL, pipe_name, ev_name);
        STARTUPINFOA si;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        PROCESS_INFORMATION pi;
        memset(&pi, 0, sizeof pi);
        BOOL spawned = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
        SetEnvironmentVariableA("PROTON_BATTLEYE_RUNTIME", NULL);
        CHECK(spawned);
        if (spawned) {
            CHECK(AssignProcessToJobObject(job, pi.hProcess));
            CHECK(ResumeThread(pi.hThread) != (DWORD)-1);

            BOOL connected = ConnectNamedPipe(pipe, NULL) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
            CHECK(connected);
            struct { uint64_t res, cb_out; DWORD gc_pid, ok; } msg;
            memset(&msg, 0, sizeof msg);
            DWORD rd = 0, wr = 0;
            CHECK(ReadFile(pipe, &msg, sizeof msg, &rd, NULL) && rd == sizeof msg);
            uint64_t seed = 0x0102030405060708ULL;
            uint64_t expect = (seed * 0x100000001B3ULL) ^ 0xBE11E4E0ULL;
            CHECK(msg.ok == 1 && msg.res == expect && msg.cb_out == (expect ^ 0xA5A55A5A12345678ULL) && msg.gc_pid != 0);
            CHECK(WriteFile(pipe, "ACK!", 4, &wr, NULL) && wr == 4);
            DisconnectNamedPipe(pipe);

            /* Open handle to grandchild before closing Job to verify KILL_ON_JOB_CLOSE terminates it */
            HANDLE gc_proc = msg.gc_pid ? OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, msg.gc_pid) : NULL;
            CHECK(gc_proc != NULL);

            DWORD code = 99;
            CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0);
            GetExitCodeProcess(pi.hProcess, &code);
            CHECK(code == 0);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);

            /* Closing the last Job handle must terminate the still-sleeping grandchild via KILL_ON_JOB_CLOSE */
            CloseHandle(job);
            job = NULL;
            if (gc_proc) {
                CHECK(WaitForSingleObject(gc_proc, 10000) == WAIT_OBJECT_0);
                CloseHandle(gc_proc);
            }
        }
        if (job) CloseHandle(job);
        if (pipe != INVALID_HANDLE_VALUE) CloseHandle(pipe);
        if (ready_ev) CloseHandle(ready_ev);
    }

    if (!fails) printf("TEST_P3_EAC_BATTLEYE_1440 OK\n");
    return fails ? 1 : 0;
}
