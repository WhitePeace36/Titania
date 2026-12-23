/* Builtin export lookup: a program finds what the DLL's export directory has and nothing else, as on Windows. Its
 * expectations are rows of tests/win_oracle/q1440 (q1440_exports_x64/x86.tsv, sweep111/114 of Windows 11 10.0.26100).
 * Also the process start fix (src/syscall.cpp unnamed_register no longer searches for names it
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

/* is there such a name (or, with name NULL, any name for function number ord) in the export directory? */
static BOOL in_names(HMODULE m, const char *name, const WORD *ord)
{
    BYTE *b = (BYTE *)m;
    if (!b) return FALSE;
    if (!((IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew))->OptionalHeader.DataDirectory[0].Size) return FALSE;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + nt->OptionalHeader.DataDirectory[0].VirtualAddress);
    for (DWORD i = 0; i < ed->NumberOfNames; i++)
        if (name ? !strcmp((const char *)(b + ((DWORD *)(b + ed->AddressOfNames))[i]), name)
                 : ((WORD *)(b + ed->AddressOfNameOrdinals))[i] + ed->Base == *ord) return TRUE;
    return FALSE;
}
static void check_unnamed(const char *dll, WORD ord)
{
    CHECK(gpa(dll, ORD(ord)) != NULL, "%s #%u", dll, ord);
    CHECK(!in_names(GetModuleHandleA(dll), NULL, &ord), "%s #%u has a name", dll, ord);
}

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
    static const WORD ux[] = { 1, 104, 132, 133, 135, 136, 137, 138, 139 }, xi[] = { 100, 101, 102, 103, 104, 108, 109 };
    for (size_t i = 0; i < sizeof ux / sizeof *ux; i++) check_unnamed("uxtheme.dll", ux[i]);
    for (size_t i = 0; i < sizeof xi / sizeof *xi; i++) check_unnamed("xinput1_4.dll", xi[i]);
    CHECK(gpa("uxtheme.dll", ORD(134)) != NULL && gpa("uxtheme.dll", ORD(134)) == gpa("uxtheme.dll", "EndPanningFeedback"), "uxtheme #134");
}

/* Windows exports these, Titania has them from another builtin DLL: the export directory must name them all the same */
static void test_in_directory(void)
{
    static const struct { const char *dll, *name; } in[] = {
        { "ucrtbase.dll", "_o_malloc" }, { "ucrtbase.dll", "_o__wcsicmp" }, { "gdi32full.dll", "BitBlt" }, { "ole32.dll", "CoGetModuleType" },
        { "secur32.dll", "LsaRegisterPolicyChangeNotification" }, { "advapi32.dll", "CredProtectW" }, { "advapi32.dll", "I_ScSetServiceBitsW" },
        { "wsock32.dll", "recv" }, { "advapi32.dll", "SystemFunction001" }, { "advapi32.dll", "SystemFunction028" },
        { "advapi32.dll", "SystemFunction036" }, { "advapi32.dll", "SystemFunction040" }, { "advapi32.dll", "SystemFunction041" },
#ifndef _WIN64
        { "kernel32.dll", "Wow64Transition" }, { "kernelbase.dll", "Wow64Transition" },
#endif
    };
    for (size_t i = 0; i < sizeof in / sizeof *in; i++) {
        CHECK(in_names(LoadLibraryA(in[i].dll), in[i].name, NULL), "%s's export directory has no %s", in[i].dll, in[i].name);
        CHECK(gpa(in[i].dll, in[i].name) != NULL, "%s!%s", in[i].dll, in[i].name);
    }
    /* one function for cryptbase and advapi32 */
    static const char *const sf[] = { "SystemFunction001", "SystemFunction002", "SystemFunction003", "SystemFunction004", "SystemFunction005",
                                      "SystemFunction036", "SystemFunction040", "SystemFunction041" };
    for (size_t i = 0; i < sizeof sf / sizeof *sf; i++)
        CHECK(gpa("advapi32.dll", sf[i]) == gpa("cryptbase.dll", sf[i]), "advapi32 and cryptbase have two %s", sf[i]);
    BOOLEAN (WINAPI *rnd)(void *, ULONG) = (BOOLEAN (WINAPI *)(void *, ULONG))gpa("cryptbase.dll", "SystemFunction036");
    BYTE buf[32] = { 0 }, zero[32] = { 0 };
    CHECK(rnd && rnd(buf, sizeof buf) && memcmp(buf, zero, sizeof buf), "SystemFunction036");
}

/* DLLs that have only what their group's other tables hold (bug: their export directory was empty, so GetProcAddress and
 * every delay import through their API sets failed). winmmbase: recorded names (exports_win26100_2026-12-10 in
 * tests/win_oracle/q1440/raw.tar.zst); kernel.appcore and clipc: inferred from mingw's import library of the API sets */
extern LONG WINAPI GetCurrentPackageFullName(UINT32 *, WCHAR *);
static void test_group_only_dlls(void)
{
    static const struct { const char *dll, *apiset, *name, *twin; } t[] = {
        { "kernel.appcore.dll", "api-ms-win-appmodel-runtime-l1-1-1.dll", "GetCurrentPackageFullName", "kernelbase.dll" },
        { "kernel.appcore.dll", "api-ms-win-appmodel-runtime-l1-1-0.dll", "GetCurrentApplicationUserModelId", "kernelbase.dll" },
        { "kernel.appcore.dll", "api-ms-win-appmodel-runtime-l1-1-2.dll", "AppPolicyGetProcessTerminationMethod", "kernelbase.dll" },
        { "kernel.appcore.dll", "api-ms-win-appmodel-runtime-l1-1-3.dll", "GetPackageInfo2", "kernelbase.dll" },
        { "kernel.appcore.dll", "api-ms-win-appmodel-state-l1-1-2.dll", "OpenState", "kernelbase.dll" },
        { "kernel.appcore.dll", "api-ms-win-appmodel-state-l1-2-0.dll", "GetStateFolder", "kernelbase.dll" },
        { "kernel.appcore.dll", "ext-ms-win-kernel32-package-l1-1-2.dll", "GetPackageFullName", "kernelbase.dll" },
        { "kernel.appcore.dll", "ext-ms-win-kernel32-package-current-l1-1-0.dll", "GetCurrentPackageId", "kernelbase.dll" },
        { "kernel.appcore.dll", "api-ms-win-appmodel-unlock-l1-1-0.dll", "IsDeveloperModeEnabled", "kernelbase.dll" },
        { "icmp.dll", "icmp.dll", "register_icmp", "iphlpapi.dll" },
        { "dxva2.dll", "dxva2.dll", "UABGetCertificate", "dxva2.dll" },
        { "winmmbase.dll", "api-ms-win-mm-mme-l1-1-0.dll", "waveOutOpen", "winmm.dll" },
        { "winmmbase.dll", "api-ms-win-mm-mme-l1-1-0.dll", "mixerOpen", "winmm.dll" },
        { "winmmbase.dll", "api-ms-win-mm-misc-l1-1-1.dll", "mmioOpenW", "winmm.dll" },
        { "clipc.dll", "api-ms-win-core-slapi-l1-1-0.dll", "SLGetWindowsInformation", "slc.dll" },
        { "clipc.dll", "api-ms-win-core-slapi-l1-1-0.dll", "SLGetWindowsInformationDWORD", "slc.dll" },
    };
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        CHECK(in_names(LoadLibraryA(t[i].dll), t[i].name, NULL), "%s's export directory has no %s", t[i].dll, t[i].name);
        CHECK(gpa(t[i].dll, t[i].name) != NULL, "%s!%s", t[i].dll, t[i].name);
        CHECK(gpa(t[i].apiset, t[i].name) != NULL, "%s!%s", t[i].apiset, t[i].name);
        CHECK(gpa(t[i].twin, t[i].name) != NULL, "%s!%s", t[i].twin, t[i].name);
        SetLastError(0);
        CHECK(!gpa(t[i].dll, "CreateFileW") && GetLastError() == ERROR_PROC_NOT_FOUND, "%s!CreateFileW", t[i].dll);
    }
    CHECK(gpa("winmmbase.dll", "PlaySoundW") == NULL, "winmmbase!PlaySoundW (winmm's only)");
    UINT32 len = 0;
    LONG r = GetCurrentPackageFullName(&len, NULL);   /* a delay import: C06D007F when the look-up fails */
    CHECK(r == 15700 /* APPMODEL_ERROR_NO_PACKAGE */, "delay import GetCurrentPackageFullName: %ld", (long)r);
}

/* system call numbers past ntdll's last one, and the names of WOW64's numbers */
static void test_numbers(void)
{
#ifdef _WIN64
    static const struct { DWORD n; LONG st; } t[] = {
        { 0x1E9, (LONG)0xC000001C }, { 0x1FD, (LONG)0xC000001C }, { 0xFFF, (LONG)0xC000001C },
        { 0x2000, (LONG)0xC0000005 }, { 0x4000, (LONG)0xC0000005 },   /* bits 0-12 count: NtAccessCheck with null pointers */
    };
    static const BYTE code[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };   /* mov r10,rcx; mov eax,n; syscall; ret */
#else
    static const struct { DWORD n; LONG st; } t[] = { { 0x1FD, (LONG)0xC0000005 }, { 0x200, (LONG)0xC0000005 }, { 0xFFF, (LONG)0xC0000005 }, { 0x1FFF, (LONG)0xC000000D } };
    static const char *const wow[] = {   /* 0x1E9 on; NULL: Titania has no such function yet, so no export either */
        "CsrClientConnectToServer", "CsrIdentifyAlertableThread", "CsrClientCallServer", "CsrAllocateCaptureBuffer", "CsrFreeCaptureBuffer",
        "CsrAllocateMessagePointer", "CsrCaptureMessageBuffer", "CsrCaptureMessageString", "CsrGetProcessId", "CsrVerifyRegion", NULL /* DebuggerCall */,
        "GetCurrentProcessorNumberEx", "GetNativeSystemInformation", "QueryInformationProcess64", NULL /* AllocateVirtualMemory64 */, "ReadVirtualMemory64",
        "WriteVirtualMemory64", NULL /* CallFunction64 */, "IsProcessorFeaturePresent", "GetCurrentProcessorNumber",
    };
    static const BYTE args[] = { 5, 0, 4, 2, 1, 3, 4, 5, 0, 2, 5, 1, 4, 5, 7, 7, 7, 7, 1, 0 };
    BYTE code[] = { 0xB8, 0, 0, 0, 0, 0xBA, 0, 0, 0, 0, 0xFF, 0xD2, 0xC3 };   /* mov eax,n; mov edx,gate; call edx; ret */
    FARPROC gate = gpa("ntdll.dll", "Wow64Transition");
    if (gate) memcpy(code + 6, (void *)gate, 4);
    /* "kernel32.dll 3 Wow64Transition -", "kernelbase.dll 9 Wow64Transition -", "user32.dll 1504 Wow64Transition -": a variable of their own, not a forwarder */
    static const char *const own[] = { "kernel32.dll", "kernelbase.dll", "win32u.dll", "user32.dll" };
    for (int i = 0; gate && i < 4; i++) {
        FARPROC g = gpa(own[i], "Wow64Transition");
        MEMORY_BASIC_INFORMATION mi = { 0 };
        if (g) VirtualQuery((void *)g, &mi, sizeof mi);
        CHECK(g && g != gate && mi.AllocationBase == (void *)GetModuleHandleA(own[i]), "%s!Wow64Transition %p is not in the DLL", own[i], (void *)g);
        CHECK(g && *(void **)g == *(void **)gate, "%s!Wow64Transition holds another gate", own[i]);
    }
    CHECK(gpa("user32.dll", ORD(1504)) == gpa("user32.dll", "Wow64Transition"), "user32 #1504");
    for (int i = 0; i < 20; i++) {
        char n[64];
        if (!wow[i]) continue;
        snprintf(n, sizeof n, "NtWow64%s", wow[i]);
        const BYTE *p = (const BYTE *)gpa("ntdll.dll", n);
        CHECK(p && p[0] == 0xB8 && *(const DWORD *)(p + 1) == 0x1E9u + i, "%s is not number %#x", n, 0x1E9 + i);
        for (int k = 5; p && k < 24; k++)   /* mov eax,n; mov edx,..; call edx; ret 4*args */
            if (p[k] == 0xC3 || p[k] == 0xC2) { CHECK((p[k] == 0xC3 ? 0 : p[k + 1] / 4) == args[i], "%s takes %d arguments", n, args[i]); break; }
    }
#endif
    BYTE *m = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(m != NULL, "VirtualAlloc");
    for (size_t i = 0; m && i < sizeof t / sizeof *t; i++) {
        memcpy(m, code, sizeof code);
        memcpy(m + (sizeof(void *) == 8 ? 4 : 1), &t[i].n, 4);
        FlushInstructionCache(GetCurrentProcess(), m, sizeof code);
#ifdef _WIN64
        LONG st = ((LONG (WINAPI *)(void *, void *, ULONG, void *, void *, void *, void *, void *))(void *)m)(NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL);
#else
        LONG st = ((LONG (WINAPI *)(void))(void *)m)();
#endif
        CHECK(st == t[i].st, "number %#lx: %#lx, not %#lx", (unsigned long)t[i].n, (unsigned long)st, (unsigned long)t[i].st);
    }
    if (m) VirtualFree(m, 0, MEM_RELEASE);
}

static void test_misses(void)
{
    static const struct { const char *dll, *name; } none[] = {
        { "ntdll.dll", "ZwNoSuchCall" }, { "ntdll.dll", "NtNoSuchCall" }, { "ntdll.dll", "ZwCurrentTeb" }, { "ntdll.dll", "CreateFileW" },
        { "kernel32.dll", "ZwClose" }, { "kernel32.dll", "NoSuchExport" }, { "kernel32.dll", "wine_get_version" },
        { "version.dll", "CreateFileW" }, { "gdi32.dll", "CreateWindowExW" }, { "user32.dll", "BitBlt" },
        /* what the other DLLs of a group or the DLL's own imports export */
        { "advapi32.dll", "CreateFileW" }, { "advapi32.dll", "NtClose" }, { "cryptbase.dll", "CreateFileW" }, { "cryptbase.dll", "NtClose" },
        { "cryptsp.dll", "CreateFileW" }, { "cryptsp.dll", "NtClose" }, { "cryptsp.dll", "SystemFunction036" }, { "wsock32.dll", "WSASend" },
        { "ucrtbase.dll", "_o_memcpy" }, { "msvcrt.dll", "??_7type_info@@6B@" }, { "uxtheme.dll", "SetPreferredAppMode" },
        { "xinput1_4.dll", "XInputGetStateEx" }, { "advapi32.dll", "LsaRegisterPolicyChangeNotification" },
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
    test_in_directory();
    test_numbers();
    test_group_only_dlls();
    test_misses();
    test_wine_names();
    if (!g_fail) printf("TEST_OPT_STARTUP_EXPORTS_1440 OK\n");
    return g_fail != 0;
}
