/* Phase 2 Wave 1G (1440): i386 Loader/Shutdown + WoW64 Redirection + SetProcessLaunchForegroundPolicy + inetmib1 parity.
 *
 * Pins:
 *  1. Direct LdrShutdownProcess() sets shutdown_in_progress without setting shutdown_tid:
 *     worker thread normal return (i386 tt_thread_entry_returned -> tt_ExitThread) and explicit
 *     ExitThread() (both arches) must exit cleanly and wake WaitForSingleObject(th), never hijacking
 *     tt_process_shutdown(0) and deadlocking 5 s on FastPebLock.
 *  2. i386 WoW64 with Wow64DisableWow64FsRedirection loading C:\windows\system32\<builtin>.dll as
 *     LOAD_LIBRARY_AS_IMAGE_RESOURCE or LOAD_LIBRARY_AS_DATAFILE returns a valid PE32+ (AMD64) view
 *     and still returns ERROR_FILE_NOT_FOUND for nonexistent system32 DLLs.
 *  3. user32!SetProcessLaunchForegroundPolicy validates PID (0 / invalid -> ERROR_INVALID_PARAMETER),
 *     denies policy > 2 (e.g. 4 -> ERROR_ACCESS_DENIED matching Win11 user32:win:13980), and stores
 *     valid per-PID policies (1, 2, 0 clear).
 *  4. inetmib1!SnmpExtensionQuery GETNEXT advances 1.3.6.1.2.1.1.1.0 -> 2.1.0 -> 2.2.1.1.<ifIndex>,
 *     steps to 1.3.6.1.2.2 past the last MIB-II entry, and returns NOSUCHNAME(2) at/past 1.3.6.1.2.2.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---------------- 1. Direct LdrShutdownProcess vs worker return / ExitThread ---------------- */

struct cs_worker_args {
    CRITICAL_SECTION *cs;
    HANDLE ev;
    volatile LONG *released;
    int use_exit_thread;
};

static DWORD WINAPI cs_worker_proc(void *p)
{
    struct cs_worker_args *a = (struct cs_worker_args *)p;
    EnterCriticalSection(a->cs);
    SetEvent(a->ev);
    Sleep(60);
    InterlockedExchange(a->released, 1);
    LeaveCriticalSection(a->cs);
    if (a->use_exit_thread)
        ExitThread(42);
    return 17;
}

static int run_child_ldr_shutdown(int use_exit_thread)
{
    typedef void (WINAPI *pfn_LdrShutdownProcess)(void);
    pfn_LdrShutdownProcess pLdrSd = (pfn_LdrShutdownProcess)GetProcAddress(
        GetModuleHandleA("ntdll.dll"), "LdrShutdownProcess");
    if (!pLdrSd) return 80;

    static CRITICAL_SECTION cs;
    InitializeCriticalSection(&cs);
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!ev) return 81;

    volatile LONG released = 0;
    struct cs_worker_args args = { &cs, ev, &released, use_exit_thread };
    HANDLE th = CreateThread(NULL, 0, cs_worker_proc, &args, 0, NULL);
    if (!th || WaitForSingleObject(ev, 5000) != WAIT_OBJECT_0) return 82;

    pLdrSd();

    EnterCriticalSection(&cs);
    LONG was_rel = released;
    LeaveCriticalSection(&cs);

    DWORD wr = WaitForSingleObject(th, 5000);
    DWORD tec = 0;
    GetExitCodeThread(th, &tec);
    CloseHandle(th);
    CloseHandle(ev);

    if (was_rel != 1) return 83;
    if (wr != WAIT_OBJECT_0) return 84;
    if (tec != (DWORD)(use_exit_thread ? 42 : 17)) return 85;
    return use_exit_thread ? 67 : 66;
}

static DWORD spawn_self_child(const char *arg)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof(cmd), "\"%s\" %s", exe, arg);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CHECK(0, "CreateProcess(%s) failed gle=%lu", arg, (unsigned long)GetLastError());
        return 0xFFFFFFFFu;
    }
    DWORD wr = WaitForSingleObject(pi.hProcess, 10000);
    DWORD ec = 0xFFFFFFFEu;
    if (wr == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &ec);
    } else {
        TerminateProcess(pi.hProcess, 250);
        CHECK(0, "child %s timed out (wr=%lu)", arg, (unsigned long)wr);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return ec;
}

static void test_ldr_shutdown_exitthread(void)
{
    DWORD ec1 = spawn_self_child("--child-ldr-shutdown-return");
    CHECK(ec1 == 66, "ldr-shutdown worker return expected 66, got %lu", (unsigned long)ec1);

    DWORD ec2 = spawn_self_child("--child-ldr-shutdown-exitthread");
    CHECK(ec2 == 67, "ldr-shutdown worker ExitThread expected 67, got %lu", (unsigned long)ec2);
}

/* ---------------- 2. WoW64 FS-redirection-disabled system32 datafile / image resource ---------------- */

static void test_wow64_system32_datafile(void)
{
    typedef IMAGE_NT_HEADERS *(WINAPI *pfn_RtlImageNtHeader)(PVOID);
    typedef BOOL (WINAPI *pfn_IsWow64Process)(HANDLE, PBOOL);
    typedef BOOL (WINAPI *pfn_Wow64Disable)(PVOID *);
    typedef BOOL (WINAPI *pfn_Wow64Revert)(PVOID);

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_RtlImageNtHeader pNtHdr = (pfn_RtlImageNtHeader)GetProcAddress(ntdll, "RtlImageNtHeader");
    pfn_IsWow64Process pIsWow64 = (pfn_IsWow64Process)GetProcAddress(k32, "IsWow64Process");
    pfn_Wow64Disable pDisable = (pfn_Wow64Disable)GetProcAddress(k32, "Wow64DisableWow64FsRedirection");
    pfn_Wow64Revert pRevert = (pfn_Wow64Revert)GetProcAddress(k32, "Wow64RevertWow64FsRedirection");
    CHECK(pNtHdr != NULL, "RtlImageNtHeader present");

    /* Baseline: redirected / native load of rasapi32.dll as image resource matches current arch */
    HMODULE mod = LoadLibraryExW(L"C:\\windows\\system32\\rasapi32.dll", NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    void *base = (void *)((ULONG_PTR)mod & ~(ULONG_PTR)3);
    CHECK(mod != NULL && ((ULONG_PTR)mod & 3) == 2 && base != NULL,
          "baseline rasapi32 AS_IMAGE_RESOURCE mod=%p gle=%lu", mod, (unsigned long)GetLastError());
    if (base && pNtHdr) {
        IMAGE_NT_HEADERS *nt = pNtHdr(base);
        CHECK(nt != NULL, "baseline RtlImageNtHeader non-NULL");
        if (nt) {
#ifdef _WIN64
            CHECK(nt->FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64,
                  "x64 rasapi32 machine=0x%x", nt->FileHeader.Machine);
#else
            CHECK(nt->FileHeader.Machine == IMAGE_FILE_MACHINE_I386,
                  "i386 redirected rasapi32 machine=0x%x", nt->FileHeader.Machine);
#endif
        }
    }
    if (mod) CHECK(FreeLibrary(mod), "FreeLibrary baseline rasapi32");

    BOOL is_wow64 = FALSE;
    if (pIsWow64) pIsWow64(GetCurrentProcess(), &is_wow64);
#ifndef _WIN64
    if (is_wow64 && pDisable && pRevert) {
        void *old_val = NULL;
        CHECK(pDisable(&old_val), "Wow64DisableWow64FsRedirection");

        /* AS_IMAGE_RESOURCE -> PE32+ (AMD64), MEM_IMAGE | PAGE_READONLY */
        HMODULE m_img = LoadLibraryExW(L"C:\\windows\\system32\\rasapi32.dll", NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        void *b_img = (void *)((ULONG_PTR)m_img & ~(ULONG_PTR)3);
        CHECK(m_img != NULL && ((ULONG_PTR)m_img & 3) == 2 && b_img != NULL,
              "WoW64 unredirected rasapi32 AS_IMAGE_RESOURCE m=%p gle=%lu", m_img, (unsigned long)GetLastError());
        if (b_img && pNtHdr) {
            IMAGE_NT_HEADERS *nt = pNtHdr(b_img);
            CHECK(nt != NULL && nt->FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64,
                  "WoW64 AS_IMAGE_RESOURCE expected AMD64, got nt=%p mach=0x%x",
                  nt, nt ? nt->FileHeader.Machine : 0);
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            CHECK(VirtualQuery(b_img, &mbi, sizeof(mbi)) == sizeof(mbi) &&
                  mbi.Type == MEM_IMAGE && mbi.Protect == PAGE_READONLY,
                  "WoW64 AS_IMAGE_RESOURCE MBI type=0x%lx prot=0x%lx",
                  (unsigned long)mbi.Type, (unsigned long)mbi.Protect);
        }
        if (m_img) CHECK(FreeLibrary(m_img), "FreeLibrary WoW64 AS_IMAGE_RESOURCE");

        /* AS_DATAFILE -> PE32+ (AMD64), MEM_MAPPED | PAGE_READONLY */
        HMODULE m_df = LoadLibraryExW(L"C:\\windows\\system32\\rasapi32.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
        void *b_df = (void *)((ULONG_PTR)m_df & ~(ULONG_PTR)3);
        CHECK(m_df != NULL && ((ULONG_PTR)m_df & 3) == 1 && b_df != NULL,
              "WoW64 unredirected rasapi32 AS_DATAFILE m=%p gle=%lu", m_df, (unsigned long)GetLastError());
        if (b_df && pNtHdr) {
            IMAGE_NT_HEADERS *nt = pNtHdr(b_df);
            CHECK(nt != NULL && nt->FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64,
                  "WoW64 AS_DATAFILE expected AMD64, got nt=%p mach=0x%x",
                  nt, nt ? nt->FileHeader.Machine : 0);
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            CHECK(VirtualQuery(b_df, &mbi, sizeof(mbi)) == sizeof(mbi) &&
                  mbi.Type == MEM_MAPPED && mbi.Protect == PAGE_READONLY,
                  "WoW64 AS_DATAFILE MBI type=0x%lx prot=0x%lx",
                  (unsigned long)mbi.Type, (unsigned long)mbi.Protect);
        }
        if (m_df) CHECK(FreeLibrary(m_df), "FreeLibrary WoW64 AS_DATAFILE");

        /* Nonexistent DLL in system32 still fails with ERROR_FILE_NOT_FOUND */
        SetLastError(0xdeadbeef);
        HMODULE m_bad = LoadLibraryExW(L"C:\\windows\\system32\\no_such_w1440_xyz.dll", NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        CHECK(m_bad == NULL && GetLastError() == ERROR_FILE_NOT_FOUND,
              "WoW64 nonexistent system32 DLL m=%p gle=%lu", m_bad, (unsigned long)GetLastError());

        CHECK(pRevert(old_val), "Wow64RevertWow64FsRedirection");
    }
#endif
}

/* ---------------- 3. user32!SetProcessLaunchForegroundPolicy ---------------- */

static void test_launch_foreground_policy(void)
{
    typedef BOOL (WINAPI *pfn_SetPolicy)(DWORD, DWORD);
    HMODULE u32 = LoadLibraryA("user32.dll");
    CHECK(u32 != NULL, "load user32.dll");
    if (!u32) return;

    pfn_SetPolicy pSet = (pfn_SetPolicy)GetProcAddress(u32, "SetProcessLaunchForegroundPolicy");
    CHECK(pSet != NULL, "SetProcessLaunchForegroundPolicy exported");
    if (!pSet) return;

    DWORD self_pid = GetCurrentProcessId();

    /* Invalid PIDs -> ERROR_INVALID_PARAMETER */
    SetLastError(0xdeadbeef);
    CHECK(!pSet(0, 1) && GetLastError() == ERROR_INVALID_PARAMETER,
          "pid=0 expected ERROR_INVALID_PARAMETER, gle=%lu", (unsigned long)GetLastError());

    SetLastError(0xdeadbeef);
    CHECK(!pSet(0xFFFFFFF0u, 1) && GetLastError() == ERROR_INVALID_PARAMETER,
          "invalid pid expected ERROR_INVALID_PARAMETER, gle=%lu", (unsigned long)GetLastError());

    /* Policy > 2 (including Win11 user32:win:13980 policy=4) -> ERROR_ACCESS_DENIED */
    SetLastError(0xcafecafe);
    CHECK(!pSet(self_pid, 4) && GetLastError() == ERROR_ACCESS_DENIED,
          "policy=4 expected ERROR_ACCESS_DENIED, gle=%lu", (unsigned long)GetLastError());

    SetLastError(0xcafecafe);
    CHECK(!pSet(self_pid, 0xFFFFFFFFu) && GetLastError() == ERROR_ACCESS_DENIED,
          "policy=0xFFFFFFFF expected ERROR_ACCESS_DENIED, gle=%lu", (unsigned long)GetLastError());

    /* Valid policies (1, 2, 0 clear) for live self PID succeed */
    CHECK(pSet(self_pid, 1) == TRUE, "policy=1 failed gle=%lu", (unsigned long)GetLastError());
    CHECK(pSet(self_pid, 2) == TRUE, "policy=2 update failed gle=%lu", (unsigned long)GetLastError());
    CHECK(pSet(self_pid, 0) == TRUE, "policy=0 clear failed gle=%lu", (unsigned long)GetLastError());
    CHECK(pSet(self_pid, 0) == TRUE, "policy=0 idempotent clear failed gle=%lu", (unsigned long)GetLastError());
}

/* ---------------- 4. inetmib1 GETNEXT traversal & end-of-MIB ---------------- */

#pragma pack(push, 4)
typedef struct { UINT idLength; UINT *ids; } T_Oid;
typedef struct { BYTE *stream; UINT length; BOOL dynamic; } T_Octet;
typedef struct {
    BYTE asnType;
    union {
        int32_t number;
        uint32_t unsigned32;
        uint64_t counter64;
        T_Octet string;
        T_Oid object;
    } asnValue;
} T_Any;
typedef struct { T_Oid name; T_Any value; } T_Vb;
typedef struct { T_Vb *list; UINT len; } T_Vbl;
#pragma pack(pop)

static void test_inetmib1_traversal(void)
{
    typedef BOOL (WINAPI *pfn_Query)(BYTE, T_Vbl *, int32_t *, int32_t *);
    typedef void (WINAPI *pfn_OidFree)(T_Oid *);
    HMODULE hI = LoadLibraryA("inetmib1.dll");
    HMODULE hS = LoadLibraryA("snmpapi.dll");
    CHECK(hI != NULL && hS != NULL, "load inetmib1 + snmpapi");
    if (!hI || !hS) return;

    pfn_Query pQuery = (pfn_Query)GetProcAddress(hI, "SnmpExtensionQuery");
    pfn_OidFree pOidFree = (pfn_OidFree)GetProcAddress(hS, "SnmpUtilOidFree");
    CHECK(pQuery != NULL && pOidFree != NULL, "resolve SnmpExtensionQuery + SnmpUtilOidFree");
    if (!pQuery || !pOidFree) return;

    UINT start_oid[] = { 1, 3, 6, 1, 2, 1, 1, 1, 0 };
    T_Vb vb;
    memset(&vb, 0, sizeof(vb));
    vb.name.idLength = 9;
    vb.name.ids = start_oid;
    T_Vbl vbl = { &vb, 1 };
    int32_t es = -1, ei = -1;

    /* GETNEXT 1.3.6.1.2.1.1.1.0 -> 1.3.6.1.2.1.2.1.0 (ifNumber) */
    CHECK(pQuery(0xA1, &vbl, &es, &ei) == TRUE && es == 0 && ei == 0 &&
          vb.name.idLength == 9 && vb.name.ids[6] == 2 && vb.name.ids[7] == 1 &&
          vb.name.ids[8] == 0 && vb.value.asnType == 0x02 && vb.value.asnValue.number >= 1,
          "GETNEXT 1.1.0 -> ifNumber es=%d ei=%d len=%u", es, ei, vb.name.idLength);

    /* GETNEXT 1.3.6.1.2.1.2.1.0 -> 1.3.6.1.2.1.2.2.1.1.<ifIndex> */
    es = -1; ei = -1;
    CHECK(pQuery(0xA1, &vbl, &es, &ei) == TRUE && es == 0 && ei == 0 &&
          vb.name.idLength == 11 && vb.name.ids[6] == 2 && vb.name.ids[7] == 2 &&
          vb.name.ids[8] == 1 && vb.name.ids[9] == 1 && vb.value.asnType == 0x02,
          "GETNEXT 2.1.0 -> ifIndex es=%d ei=%d len=%u", es, ei, vb.name.idLength);
    pOidFree(&vb.name);

    /* GETNEXT 1.3.6.1.2.1.99.0 -> sentinel 1.3.6.1.2.2 (NOERROR, ASN_NULL) */
    UINT high_mib2[] = { 1, 3, 6, 1, 2, 1, 99, 0 };
    memset(&vb, 0, sizeof(vb));
    vb.name.idLength = 8;
    vb.name.ids = high_mib2;
    es = -1; ei = -1;
    CHECK(pQuery(0xA1, &vbl, &es, &ei) == TRUE && es == 0 && ei == 0 &&
          vb.name.idLength == 6 && vb.name.ids[5] == 2 && vb.value.asnType == 0x05,
          "GETNEXT 1.3.6.1.2.1.99.0 -> 1.3.6.1.2.2 es=%d ei=%d", es, ei);

    /* GETNEXT at 1.3.6.1.2.2 -> NOSUCHNAME(2), ei=1 */
    es = -1; ei = -1;
    CHECK(pQuery(0xA1, &vbl, &es, &ei) == TRUE && es == 2 && ei == 1,
          "GETNEXT 1.3.6.1.2.2 -> NOSUCHNAME es=%d ei=%d", es, ei);
    pOidFree(&vb.name);

    /* GETNEXT past 1.3.6.1.2.2.0 -> NOSUCHNAME(2), ei=1 */
    UINT past_mib2[] = { 1, 3, 6, 1, 2, 2, 0 };
    memset(&vb, 0, sizeof(vb));
    vb.name.idLength = 7;
    vb.name.ids = past_mib2;
    es = -1; ei = -1;
    CHECK(pQuery(0xA1, &vbl, &es, &ei) == TRUE && es == 2 && ei == 1,
          "GETNEXT 1.3.6.1.2.2.0 -> NOSUCHNAME es=%d ei=%d", es, ei);
}

int main(int argc, char **argv)
{
    if (argc >= 2) {
        if (strcmp(argv[1], "--child-ldr-shutdown-return") == 0)
            return run_child_ldr_shutdown(0);
        if (strcmp(argv[1], "--child-ldr-shutdown-exitthread") == 0)
            return run_child_ldr_shutdown(1);
        return 99;
    }

    test_ldr_shutdown_exitthread();
    test_wow64_system32_datafile();
    test_launch_foreground_policy();
    test_inetmib1_traversal();

    if (g_fail == 0) {
        printf("TEST_P2_I386_LOADER_ASLR_1440 OK (%d passed)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_P2_I386_LOADER_ASLR_1440 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
