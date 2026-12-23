/* Builtin export lookup after the process start fix (src/syscall.cpp unnamed_register no longer searches for names it
 * knows, src/loader_builtin.cpp compares names before groups): which function a name gives must not change.
 * `titania --check-exports` checks the order between export tables; this checks what a program sees. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

static FARPROC gpa(const char *dll, const char *name)
{
    HMODULE m = LoadLibraryA(dll);
    CHECK(m != NULL, "LoadLibrary %s", dll);
    return m ? GetProcAddress(m, name) : NULL;
}
#define ORD(n) ((const char *)(uintptr_t)(n))

/* every Nt system call has its Zw name at the same address, in the export directory and through GetProcAddress */
static void test_nt_zw(void)
{
    BYTE *b = (BYTE *)GetModuleHandleA("ntdll.dll");
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + nt->OptionalHeader.DataDirectory[0].VirtualAddress);
    DWORD *names = (DWORD *)(b + ed->AddressOfNames), *funcs = (DWORD *)(b + ed->AddressOfFunctions);
    WORD *ords = (WORD *)(b + ed->AddressOfNameOrdinals);
    int nts = 0, zws = 0;
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *n = (const char *)(b + names[i]);
        if (!strncmp(n, "Zw", 2)) zws++;
        if (strncmp(n, "Nt", 2) || n[2] < 'A' || n[2] > 'Z' || !strcmp(n, "NtCurrentTeb") || !strcmp(n, "NtGetTickCount")) continue;
        nts++;
        char zw[128];
        snprintf(zw, sizeof zw, "Zw%s", n + 2);
        FARPROC a = GetProcAddress((HMODULE)b, n), z = GetProcAddress((HMODULE)b, zw);
        CHECK(a != NULL && (BYTE *)a == b + funcs[ords[i]], "%s is not its export directory entry", n);
        CHECK(z == a, "%s %p is not %s %p", zw, (void *)z, n, (void *)a);
    }
    CHECK(nts > 450 && zws == nts, "%d Nt names, %d Zw names", nts, zws);
}

static void test_order_and_forwarders(void)
{
    static const struct { const char *dll, *name, *dll2, *name2; } same[] = {
        { "kernel32.dll", "HeapAlloc", "ntdll.dll", "RtlAllocateHeap" },
        { "kernel32.dll", "EnterCriticalSection", "ntdll.dll", "RtlEnterCriticalSection" },
        { "kernel32.dll", "AcquireSRWLockExclusive", "ntdll.dll", "RtlAcquireSRWLockExclusive" },
        { "advapi32.dll", "SystemFunction036", "cryptbase.dll", "SystemFunction036" },
        { "ole32.dll", "CoTaskMemAlloc", "combase.dll", "CoTaskMemAlloc" },
        { "oleaut32.dll", ORD(4), "oleaut32.dll", "SysAllocStringLen" },
        { "oleaut32.dll", ORD(6), "oleaut32.dll", "SysFreeString" },
        { "ws2_32.dll", ORD(115), "ws2_32.dll", "WSAStartup" },
        { "ws2_32.dll", ORD(10), "ws2_32.dll", "ioctlsocket" },   /* the same number, another function in wsock32 */
        { "wsock32.dll", ORD(10), "wsock32.dll", "inet_addr" },
    };
    for (size_t i = 0; i < sizeof same / sizeof *same; i++) {
        FARPROC a = gpa(same[i].dll, same[i].name), b = gpa(same[i].dll2, same[i].name2);
        CHECK(a && a == b, "case %u: %s %p, %s!%s %p", (unsigned)i, same[i].dll, (void *)a, same[i].dll2, same[i].name2, (void *)b);
    }
    /* each DLL its own function under one name */
    CHECK(gpa("ucrtbase.dll", "strftime") != gpa("msvcrt.dll", "strftime"), "ucrtbase and msvcrt share strftime");
    CHECK(gpa("ole32.dll", "DllGetClassObject") != gpa("shell32.dll", "DllGetClassObject"), "ole32 and shell32 share DllGetClassObject");
    /* exported by number only */
    CHECK(gpa("uxtheme.dll", ORD(135)) != NULL && gpa("uxtheme.dll", ORD(135)) != gpa("uxtheme.dll", ORD(133)), "uxtheme #135");
    CHECK(gpa("version.dll", ORD(135)) == NULL, "version #135");
    CHECK(gpa("uxtheme.dll", "SetPreferredAppMode") == NULL, "uxtheme #135 has a name");
    CHECK(gpa("xinput1_4.dll", ORD(100)) != NULL, "xinput1_4 #100");
    CHECK(gpa("xinput1_4.dll", "XInputGetStateEx") == NULL, "xinput1_4 #100 has a name");
}

static void test_misses(void)
{
    static const struct { const char *dll, *name; } none[] = {
        { "ntdll.dll", "ZwNoSuchCall" }, { "ntdll.dll", "NtNoSuchCall" }, { "ntdll.dll", "ZwCurrentTeb" }, { "ntdll.dll", "CreateFileW" },
        { "kernel32.dll", "ZwClose" }, { "kernel32.dll", "NoSuchExport" }, { "kernel32.dll", "wine_get_version" },
        { "version.dll", "CreateFileW" }, { "gdi32.dll", "CreateWindowExW" }, { "user32.dll", "BitBlt" },
    };
    for (size_t i = 0; i < sizeof none / sizeof *none; i++)
        for (int again = 0; again < 2; again++) {   /* the second answer is remembered */
            SetLastError(0);
            FARPROC p = gpa(none[i].dll, none[i].name);
            CHECK(!p && GetLastError() == ERROR_PROC_NOT_FOUND, "%s!%s = %p", none[i].dll, none[i].name, (void *)p);
        }
    CHECK(gpa("ntdll.dll", ORD(60000)) == NULL, "ntdll #60000");
}

static void test_wine_names(void)   /* Proton's DLLs look for them: always visible */
{
    static const char *const names[] = {
        "wine_get_version", "wine_get_build_id", "wine_get_host_version", "__wine_dbg_output", "__wine_dbg_header",
        "__wine_dbg_strdup", "__wine_unix_call", "__wine_unix_call_dispatcher",
    };
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) CHECK(gpa("ntdll.dll", names[i]) != NULL, "ntdll!%s", names[i]);
}

/* the first lookup of a name from several threads at once */
static HANDLE g_go;
static DWORD WINAPI lookup_thread(void *arg)
{
    static const char *const hits[] = { "NtQueryTimerResolution", "ZwQueryTimerResolution", "RtlIpv6AddressToStringW", "ZwYieldExecution" };
    uintptr_t *out = (uintptr_t *)arg;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    WaitForSingleObject(g_go, INFINITE);
    for (int i = 0; i < 40; i++) {
        char n[40];
        snprintf(n, sizeof n, "ZwNoSuchCall%d", i);
        if (GetProcAddress(nt, n)) out[4]++;
    }
    for (int i = 0; i < 4; i++) out[i] = (uintptr_t)GetProcAddress(nt, hits[i]);
    return 0;
}
static void test_threads(void)
{
    enum { N = 4 };
    HANDLE t[N];
    uintptr_t got[N][5] = { { 0 } };
    g_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < N; i++) t[i] = CreateThread(NULL, 0, lookup_thread, got[i], 0, NULL);
    SetEvent(g_go);
    CHECK(WaitForMultipleObjects(N, t, TRUE, 30000) == WAIT_OBJECT_0, "threads");
    for (int i = 0; i < N; i++) {
        CHECK(!got[i][4] && got[i][0] && got[i][2] && got[i][3] && !memcmp(got[i], got[0], sizeof got[0]), "thread %d got other answers", i);
        CloseHandle(t[i]);
    }
    CloseHandle(g_go);
}

int main(void)
{
    test_threads();   /* first: nothing else has asked for its names */
    test_nt_zw();
    test_order_and_forwarders();
    test_misses();
    test_wine_names();
    if (!g_fail) printf("TEST_OPT_STARTUP_EXPORTS_1440 OK\n");
    return g_fail != 0;
}
