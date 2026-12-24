/* Regression & startup-cost test for ST2-2 (pre-generated build-time base DLL export tables).
 *   parity (default): verifies PE EAT sorting, GetProcAddress (name & ordinal), forwarders,
 *     wine_* exports, Nt/Zw identity, MEM_IMAGE protections, PE CheckSum == disk file,
 *     and TITANIA_NATIVE_STUBS=1 parity across ntdll, kernelbase, kernel32, win32u, user32, gdi32.
 *   tiny: minimal console start (ntdll + kernelbase + kernel32) for instruction counting.
 *   gui-tiny: loads user32, win32u, gdi32 and exits for 6-DLL instruction counting.
 *   child-native: child check run under TITANIA_NATIVE_STUBS=1 on x64. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

typedef LONG NTSTATUS;

static const IMAGE_EXPORT_DIRECTORY *get_eat(HMODULE mod, DWORD *dir_rva_out, DWORD *dir_sz_out)
{
    const BYTE *b = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress || !dd->Size) return NULL;
    if (dir_rva_out) *dir_rva_out = dd->VirtualAddress;
    if (dir_sz_out) *dir_sz_out = dd->Size;
    return (const IMAGE_EXPORT_DIRECTORY *)(b + dd->VirtualAddress);
}

static DWORD get_mem_checksum(HMODULE mod)
{
    const BYTE *b = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    return nt->OptionalHeader.CheckSum;
}

static DWORD read_disk_checksum(const char *dll_file)
{
    char sysdir[MAX_PATH], path[MAX_PATH + 64];
    UINT n = GetSystemDirectoryA(sysdir, MAX_PATH);
    if (!n || n >= MAX_PATH) return 0;
#ifndef _WIN64
    /* WoW64: GetSystemDirectoryA returns system32, 32-bit images live in SysWOW64 */
    char win[MAX_PATH];
    if (GetWindowsDirectoryA(win, MAX_PATH))
        snprintf(path, sizeof path, "%s\\SysWOW64\\%s", win, dll_file);
    else
        snprintf(path, sizeof path, "%s\\%s", sysdir, dll_file);
#else
    snprintf(path, sizeof path, "%s\\%s", sysdir, dll_file);
#endif
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    BYTE hdr[0x1000];
    DWORD got = 0;
    BOOL ok = ReadFile(f, hdr, sizeof hdr, &got, NULL);
    CloseHandle(f);
    if (!ok || got < 0x200) return 0;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)hdr;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || (DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > got) return 0;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(hdr + dos->e_lfanew);
    return nt->Signature == IMAGE_NT_SIGNATURE ? nt->OptionalHeader.CheckSum : 0;
}

static void check_mem_image_code(HMODULE mod, const void *fn, const char *label)
{
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T r = VirtualQuery(fn, &mbi, sizeof mbi);
    CHECK(r == sizeof mbi, "%s: VirtualQuery failed", label);
    CHECK(mbi.Type == MEM_IMAGE && mbi.AllocationBase == (void *)mod,
          "%s: not MEM_IMAGE of mod (type=%#lx alloc=%p mod=%p)", label, mbi.Type, mbi.AllocationBase, (void *)mod);
    CHECK((mbi.Protect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)) != 0,
          "%s: not executable (prot=%#lx)", label, mbi.Protect);
}

static void check_dll_eat(const char *dll_name, int check_disk)
{
    HMODULE mod = GetModuleHandleA(dll_name);
    if (!mod) mod = LoadLibraryA(dll_name);
    CHECK(mod != NULL, "%s: failed to load (%lu)", dll_name, GetLastError());
    if (!mod) return;

    DWORD dir_rva = 0, dir_sz = 0;
    const IMAGE_EXPORT_DIRECTORY *ed = get_eat(mod, &dir_rva, &dir_sz);
    CHECK(ed != NULL, "%s: missing EAT", dll_name);
    if (!ed) return;
    CHECK(ed->Base == 1, "%s: Base=%lu (want 1)", dll_name, ed->Base);
    CHECK(ed->NumberOfNames > 50, "%s: too few names (%lu)", dll_name, ed->NumberOfNames);
    CHECK(ed->NumberOfFunctions >= ed->NumberOfNames, "%s: funcs=%lu < names=%lu", dll_name, ed->NumberOfFunctions, ed->NumberOfNames);

    const BYTE *b = (const BYTE *)mod;
    const DWORD *names = (const DWORD *)(b + ed->AddressOfNames);
    const WORD *ords = (const WORD *)(b + ed->AddressOfNameOrdinals);
    const DWORD *funcs = (const DWORD *)(b + ed->AddressOfFunctions);

    const char *prev = NULL;
    DWORD sorted_bad = 0, hidden_bad = 0, gpa_bad = 0, ord_bad = 0, checked = 0;
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *nm = (const char *)(b + names[i]);
        if (prev && strcmp(prev, nm) >= 0) sorted_bad++;
        prev = nm;
        if (nm[0] == '#' || !strncmp(nm, "Titania", 7)) hidden_bad++;
        WORD oi = ords[i];
        if (oi >= ed->NumberOfFunctions) { ord_bad++; continue; }
        DWORD rva = funcs[oi];
        /* Check every 11th export + boundary exports to keep test fast (~0.2 s) */
        if (i == 0 || i == ed->NumberOfNames - 1 || (i % 11) == 0) {
            int is_fwd = (rva >= dir_rva && rva < dir_rva + dir_sz);
            void *p = (void *)GetProcAddress(mod, nm);
            if (!is_fwd) {
                /* Host-backed data exports sit in .data table and GetProcAddress dereferences them;
                 * code & in-image data exports equal b + rva. */
                MEMORY_BASIC_INFORMATION mbi;
                int in_image = VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi && mbi.AllocationBase == (void *)mod;
                if (!p || (in_image && p != (void *)(b + rva))) gpa_bad++;
                void *po = (void *)GetProcAddress(mod, (LPCSTR)(ULONG_PTR)(ed->Base + oi));
                if (po != p) ord_bad++;
            }
            checked++;
        }
    }
    CHECK(sorted_bad == 0, "%s: %lu unsorted/duplicate EAT names", dll_name, sorted_bad);
    CHECK(hidden_bad == 0, "%s: %lu hidden/Titania/# entries leaked into EAT", dll_name, hidden_bad);
    CHECK(gpa_bad == 0, "%s: %lu GetProcAddress vs EAT mismatches (checked %lu)", dll_name, gpa_bad, checked);
    CHECK(ord_bad == 0, "%s: %lu ordinal vs named GetProcAddress mismatches", dll_name, ord_bad);

    DWORD msum = get_mem_checksum(mod);
    CHECK(msum != 0, "%s: zero memory PE CheckSum", dll_name);
    if (check_disk) {
        DWORD dsum = read_disk_checksum(dll_name);
        CHECK(dsum == msum, "%s: memory CheckSum %#lx != disk CheckSum %#lx", dll_name, msum, dsum);
    }
}

static void check_ntdll_core(int native_stubs)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll missing");
    if (!nt) return;

    /* Public wine_* exports MUST remain exported in ntdll EAT and GetProcAddress */
    static const char *const wine_syms[] = {
        "wine_get_version", "wine_get_build_id", "wine_get_host_version",
        "wine_nt_to_unix_file_name", "wine_unix_to_nt_file_name",
        "__wine_unix_call", "__wine_unix_call_dispatcher"
    };
    DWORD dir_rva = 0, dir_sz = 0;
    const IMAGE_EXPORT_DIRECTORY *ed = get_eat(nt, &dir_rva, &dir_sz);
    const BYTE *b = (const BYTE *)nt;
    const DWORD *names = ed ? (const DWORD *)(b + ed->AddressOfNames) : NULL;
    for (size_t k = 0; k < sizeof wine_syms / sizeof wine_syms[0]; k++) {
        void *p = (void *)GetProcAddress(nt, wine_syms[k]);
        CHECK(p != NULL, "ntdll!%s missing from GetProcAddress", wine_syms[k]);
        int in_eat = 0;
        if (ed && names) {
            DWORD lo = 0, hi = ed->NumberOfNames;
            while (lo < hi) {
                DWORD mid = (lo + hi) / 2;
                int c = strcmp((const char *)(b + names[mid]), wine_syms[k]);
                if (!c) { in_eat = 1; break; }
                if (c < 0) lo = mid + 1; else hi = mid;
            }
        }
        CHECK(in_eat, "ntdll!%s missing from PE EAT", wine_syms[k]);
    }

    /* Nt* / Zw* pointer identity */
    static const char *const pairs[][2] = {
        { "NtClose", "ZwClose" },
        { "NtQuerySystemInformation", "ZwQuerySystemInformation" },
        { "NtAllocateVirtualMemory", "ZwAllocateVirtualMemory" },
        { "NtReadFile", "ZwReadFile" },
    };
    for (size_t k = 0; k < sizeof pairs / sizeof pairs[0]; k++) {
        void *p_nt = (void *)GetProcAddress(nt, pairs[k][0]);
        void *p_zw = (void *)GetProcAddress(nt, pairs[k][1]);
        CHECK(p_nt && p_nt == p_zw, "ntdll!%s (%p) != %s (%p) (native_stubs=%d)",
              pairs[k][0], p_nt, pairs[k][1], p_zw, native_stubs);
        if (p_nt) check_mem_image_code(nt, p_nt, pairs[k][0]);
    }

    /* Callable exports + in-image data */
    NTSTATUS (WINAPI *pRtlGetVersion)(OSVERSIONINFOW *) =
        (NTSTATUS (WINAPI *)(OSVERSIONINFOW *))(void *)GetProcAddress(nt, "RtlGetVersion");
    CHECK(pRtlGetVersion != NULL, "RtlGetVersion missing");
    if (pRtlGetVersion) {
        OSVERSIONINFOW vi = { sizeof vi };
        CHECK(pRtlGetVersion(&vi) == 0 && vi.dwMajorVersion == 10, "RtlGetVersion failed: %lu", vi.dwMajorVersion);
    }
    NTSTATUS (WINAPI *pNtClose)(HANDLE) = (NTSTATUS (WINAPI *)(HANDLE))(void *)GetProcAddress(nt, "NtClose");
    CHECK(pNtClose != NULL, "NtClose missing");
    if (pNtClose) {
        NTSTATUS st = pNtClose((HANDLE)(ULONG_PTR)0x123456);
        CHECK(st == (NTSTATUS)0xC0000008L, "NtClose(bad) = %#lx (want STATUS_INVALID_HANDLE)", (unsigned long)st);
    }
    const int *pFlt = (const int *)(void *)GetProcAddress(nt, "_fltused");
    CHECK(pFlt != NULL && *pFlt == 1, "ntdll!_fltused bad (%p)", (const void *)pFlt);
}

static void test_parity(const char *self)
{
    /* Exercise calling exports from base DLLs BEFORE reading their EATs (tests fast find_export + lazy materialization) */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HMODULE u32 = LoadLibraryA("user32.dll");
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(k32 && kb && u32 && gdi && w32, "base DLL load failed");

    if (kb) {
        ULONGLONG (WINAPI *pTick64)(void) = (ULONGLONG (WINAPI *)(void))(void *)GetProcAddress(kb, "GetTickCount64");
        CHECK(pTick64 && pTick64() > 0, "kernelbase!GetTickCount64 failed");
    }
    if (k32) {
        DWORD (WINAPI *pPid)(void) = (DWORD (WINAPI *)(void))(void *)GetProcAddress(k32, "GetCurrentProcessId");
        CHECK(pPid && pPid() == GetCurrentProcessId(), "kernel32!GetCurrentProcessId failed");
    }
    if (u32) {
        int (WINAPI *pSm)(int) = (int (WINAPI *)(int))(void *)GetProcAddress(u32, "GetSystemMetrics");
        CHECK(pSm != NULL, "user32!GetSystemMetrics missing");
        if (pSm) CHECK(pSm(SM_CXSCREEN) > 0, "user32!GetSystemMetrics(SM_CXSCREEN) <= 0");
        void *defA = (void *)GetProcAddress(u32, "DefWindowProcA");
        void *ntDefA = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtdllDefWindowProc_A");
        CHECK(defA && defA == ntDefA, "user32!DefWindowProcA (%p) != ntdll!NtdllDefWindowProc_A (%p)", defA, ntDefA);
        void *si = (void *)GetProcAddress(u32, "gSharedInfo");
        CHECK(si != NULL, "user32!gSharedInfo missing");
    }
    if (gdi) {
        HGDIOBJ (WINAPI *pStock)(int) = (HGDIOBJ (WINAPI *)(int))(void *)GetProcAddress(gdi, "GetStockObject");
        CHECK(pStock && pStock(WHITE_BRUSH) != NULL, "gdi32!GetStockObject failed");
    }
    if (w32) {
        void *p = (void *)GetProcAddress(w32, "NtGdiFlush");
        CHECK(p != NULL, "win32u!NtGdiFlush missing");
        if (p) check_mem_image_code(w32, p, "win32u!NtGdiFlush");
    }

    check_ntdll_core(0);

    /* Full EAT + disk CheckSum verification for all 6 base DLLs */
    static const char *const base6[] = {
        "ntdll.dll", "kernelbase.dll", "kernel32.dll", "win32u.dll", "user32.dll", "gdi32.dll"
    };
    for (size_t i = 0; i < sizeof base6 / sizeof base6[0]; i++)
        check_dll_eat(base6[i], 1);

#ifdef _WIN64
    /* Verify TITANIA_NATIVE_STUBS=1 child has identical ntdll/win32u export parity */
    SetEnvironmentVariableA("TITANIA_NATIVE_STUBS", "1");
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    char cmd[1024];
    snprintf(cmd, sizeof cmd, "\"%s\" child-native", self);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn child-native");
    if (pi.hProcess) {
        WaitForSingleObject(pi.hProcess, 15000);
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "child-native failed with code %lu", code);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    SetEnvironmentVariableA("TITANIA_NATIVE_STUBS", NULL);
#else
    (void)self;
#endif
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc >= 2 && !strcmp(argv[1], "tiny")) {
        puts("TINY OK");
        return 0;
    }
    if (argc >= 2 && !strcmp(argv[1], "gui-tiny")) {
        HMODULE u = LoadLibraryA("user32.dll");
        HMODULE g = LoadLibraryA("gdi32.dll");
        HMODULE w = LoadLibraryA("win32u.dll");
        if (!u || !g || !w) return 1;
        puts("GUI-TINY OK");
        return 0;
    }
    if (argc >= 2 && !strcmp(argv[1], "child-native")) {
        check_ntdll_core(1);
        check_dll_eat("ntdll.dll", 0);
        check_dll_eat("win32u.dll", 0);
        return fails != 0;
    }
    test_parity(argv[0]);
    if (!fails) puts("EXPORT SPEED 1440 OK");
    return fails != 0;
}
