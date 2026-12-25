/* Topic 514: Public Wine APIs in ntdll.dll and kernel32.dll (all callers + in-memory & on-disk PE EATs)
 * while internal __wine_* and opengl32 wglWine* remain gated and omitted from EATs. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; char *Buffer; } ASTR;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; void *SD, *SQOS; } OA;

#define ST_SUCCESS               ((NTSTATUS)0x00000000)
#define ST_ACCESS_VIOLATION      ((NTSTATUS)0xC0000005)
#define ST_INVALID_PARAMETER     ((NTSTATUS)0xC000000D)
#define ST_BUFFER_TOO_SMALL      ((NTSTATUS)0xC0000023)
#define ST_PROCEDURE_NOT_FOUND   ((NTSTATUS)0xC0000139)

static void *eat_find_mem(HMODULE mod, const char *target)
{
    BYTE *b = (BYTE *)mod;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)b;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress || !dd->Size) return NULL;
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + dd->VirtualAddress);
    DWORD *names = (DWORD *)(b + ed->AddressOfNames);
    WORD *ords = (WORD *)(b + ed->AddressOfNameOrdinals);
    DWORD *funcs = (DWORD *)(b + ed->AddressOfFunctions);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        if (!strcmp((const char *)(b + names[i]), target))
            return b + funcs[ords[i]];
    }
    return NULL;
}

static DWORD rva_to_off(const BYTE *buf, DWORD size, const IMAGE_NT_HEADERS *nt, DWORD rva)
{
    if (rva < nt->OptionalHeader.SizeOfHeaders) return rva < size ? rva : (DWORD)-1;
    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        DWORD va = sec[i].VirtualAddress;
        DWORD vsz = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
        if (rva >= va && rva < va + vsz) {
            DWORD delta = rva - va;
            if (delta < sec[i].SizeOfRawData && sec[i].PointerToRawData + delta < size)
                return sec[i].PointerToRawData + delta;
            return (DWORD)-1;
        }
    }
    return (DWORD)-1;
}

static BYTE *read_file_all(const char *path, DWORD *out_size)
{
    *out_size = 0;
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    DWORD sz = GetFileSize(f, NULL);
    if (sz == INVALID_FILE_SIZE || sz < 0x100 || sz > 32 * 1024 * 1024) { CloseHandle(f); return NULL; }
    BYTE *buf = (BYTE *)malloc(sz);
    if (!buf) { CloseHandle(f); return NULL; }
    DWORD got = 0, n = 0;
    while (got < sz && ReadFile(f, buf + got, sz - got, &n, NULL) && n) got += n;
    CloseHandle(f);
    if (got != sz) { free(buf); return NULL; }
    *out_size = sz;
    return buf;
}

static int eat_has_disk(const BYTE *buf, DWORD size, const char *target)
{
    if (size < sizeof(IMAGE_DOS_HEADER)) return 0;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)buf;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || (DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > size) return 0;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(buf + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress || !dd->Size) return 0;
    DWORD ed_off = rva_to_off(buf, size, nt, dd->VirtualAddress);
    if (ed_off == (DWORD)-1 || ed_off + sizeof(IMAGE_EXPORT_DIRECTORY) > size) return 0;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(buf + ed_off);
    DWORD names_off = rva_to_off(buf, size, nt, ed->AddressOfNames);
    if (names_off == (DWORD)-1 || names_off + ed->NumberOfNames * sizeof(DWORD) > size) return 0;
    const DWORD *names = (const DWORD *)(buf + names_off);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        DWORD noff = rva_to_off(buf, size, nt, names[i]);
        if (noff != (DWORD)-1 && !strcmp((const char *)(buf + noff), target)) return 1;
    }
    return 0;
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kbase = LoadLibraryA("kernelbase.dll");
    HMODULE ogl = LoadLibraryA("opengl32.dll");
    HMODULE imm = LoadLibraryA("imm32.dll");
    HMODULE u32 = LoadLibraryA("user32.dll");
    CHECK(nt && k32 && kbase && ogl && imm && u32);

    typedef NTSTATUS (WINAPI *ldr_gpa_t)(HMODULE, const ASTR *, ULONG, void **);
    typedef NTSTATUS (WINAPI *ldr_gpa_ex_t)(HMODULE, const ASTR *, ULONG, void **, ULONG);
    typedef NTSTATUS (WINAPI *ldr_gpa_caller_t)(HMODULE, const ASTR *, ULONG, void **, ULONG, void *);
    typedef void *(WINAPI *rfer_t)(HMODULE, const char *);

    ldr_gpa_t pLdrGpa = (ldr_gpa_t)(void *)GetProcAddress(nt, "LdrGetProcedureAddress");
    ldr_gpa_ex_t pLdrGpaEx = (ldr_gpa_ex_t)(void *)GetProcAddress(nt, "LdrGetProcedureAddressEx");
    ldr_gpa_caller_t pLdrGpaCaller = (ldr_gpa_caller_t)(void *)GetProcAddress(nt, "LdrGetProcedureAddressForCaller");
    rfer_t pRfer = (rfer_t)(void *)GetProcAddress(nt, "RtlFindExportedRoutineByName");
    CHECK(pLdrGpa && pLdrGpaEx && pLdrGpaCaller && pRfer);

    /* 1. All 18 standard Wine/Proton APIs resolve via GetProcAddress, LdrGetProcedureAddress*,
     *    RtlFindExportedRoutineByName, and in-memory PE EAT with exact pointer identity. */
    static const struct { const char *dll, *name; } pub[] = {
        { "ntdll.dll",    "wine_get_version" },
        { "ntdll.dll",    "wine_get_build_id" },
        { "ntdll.dll",    "wine_get_host_version" },
        { "ntdll.dll",    "wine_nt_to_unix_file_name" },
        { "ntdll.dll",    "wine_unix_to_nt_file_name" },
        { "ntdll.dll",    "__wine_unix_call" },
        { "ntdll.dll",    "__wine_unix_call_dispatcher" },
        { "ntdll.dll",    "__wine_dbg_get_channel_flags" },
        { "ntdll.dll",    "__wine_dbg_strdup" },
        { "ntdll.dll",    "__wine_dbg_output" },
        { "ntdll.dll",    "__wine_dbg_header" },
        { "ntdll.dll",    "__wine_dbg_write" },
        { "ntdll.dll",    "__wine_dbg_ftrace" },
        { "ntdll.dll",    "__wine_get_unix_env" },
        { "ntdll.dll",    "__wine_set_unix_env" },
        { "kernel32.dll", "wine_get_unix_file_name" },
        { "kernel32.dll", "wine_get_dos_file_name" },
        { "imm32.dll",    "__wine_ime_wnd_proc" },
    };
    for (unsigned i = 0; i < sizeof pub / sizeof pub[0]; i++) {
        HMODULE m = GetModuleHandleA(pub[i].dll);
        void *gp = (void *)GetProcAddress(m, pub[i].name);
        void *ew = eat_find_mem(m, pub[i].name);
        void *rf = pRfer(m, pub[i].name);
        ASTR as = { (USHORT)strlen(pub[i].name), (USHORT)strlen(pub[i].name) + 1, (char *)pub[i].name };
        void *l1 = NULL, *l2 = NULL, *l3 = NULL;
        CHECK(gp != NULL);
        CHECK(ew != NULL && ew == gp);
        CHECK(rf != NULL && rf == gp);
        CHECK(pLdrGpa(m, &as, 0, &l1) == ST_SUCCESS && l1 == gp);
        CHECK(pLdrGpaEx(m, &as, 0, &l2, 0) == ST_SUCCESS && l2 == gp);
        CHECK(pLdrGpaCaller(m, &as, 0, &l3, 0, NULL) == ST_SUCCESS && l3 == gp);
    }

    /* 2. On-disk C:\windows\system32\ntdll.dll and kernel32.dll EAT checks */
    {
        DWORD nsz = 0, ksz = 0;
        BYTE *ndisk = read_file_all("C:\\windows\\system32\\ntdll.dll", &nsz);
        BYTE *kdisk = read_file_all("C:\\windows\\system32\\kernel32.dll", &ksz);
        CHECK(ndisk != NULL && nsz > 0);
        CHECK(kdisk != NULL && ksz > 0);
        if (ndisk) {
            CHECK(eat_has_disk(ndisk, nsz, "wine_get_version") == 1);
            CHECK(eat_has_disk(ndisk, nsz, "wine_get_build_id") == 1);
            CHECK(eat_has_disk(ndisk, nsz, "wine_get_host_version") == 1);
            CHECK(eat_has_disk(ndisk, nsz, "wine_nt_to_unix_file_name") == 1);
            CHECK(eat_has_disk(ndisk, nsz, "wine_unix_to_nt_file_name") == 1);
            CHECK(eat_has_disk(ndisk, nsz, "wine_get_unix_file_name") == 0);
            CHECK(eat_has_disk(ndisk, nsz, "wine_get_dos_file_name") == 0);
            CHECK(eat_has_disk(ndisk, nsz, "__wine_get_unix_env") == 1);
            CHECK(eat_has_disk(ndisk, nsz, "__wine_set_unix_env") == 1);
            CHECK(eat_has_disk(ndisk, nsz, "__wine_dbg_output") == 1);
            CHECK(eat_has_disk(ndisk, nsz, "__wine_dbg_write") == 1);
            CHECK(eat_has_disk(ndisk, nsz, "__wine_unix_call") == 1);
            CHECK(eat_has_disk(ndisk, nsz, "__wine_unix_call_dispatcher") == 1);
            free(ndisk);
        }
        if (kdisk) {
            CHECK(eat_has_disk(kdisk, ksz, "wine_get_unix_file_name") == 1);
            CHECK(eat_has_disk(kdisk, ksz, "wine_get_dos_file_name") == 1);
            CHECK(eat_has_disk(kdisk, ksz, "wine_get_version") == 0);
            CHECK(eat_has_disk(kdisk, ksz, "wine_get_build_id") == 0);
            CHECK(eat_has_disk(kdisk, ksz, "__wine_get_unix_env") == 0);
            free(kdisk);
        }
    }

    /* 3. Functional checks: wine_get_version, wine_get_build_id, wine_get_host_version */
    {
        const char *(__cdecl *pVer)(void) = (void *)GetProcAddress(nt, "wine_get_version");
        const char *(__cdecl *pBid)(void) = (void *)GetProcAddress(nt, "wine_get_build_id");
        void (__cdecl *pHost)(const char **, const char **) = (void *)GetProcAddress(nt, "wine_get_host_version");
        CHECK(pVer && !strcmp(pVer(), "10.0"));
        CHECK(pBid && !strcmp(pBid(), "wine-10.0"));

        const char *sys = NULL, *rel = NULL;
        pHost(&sys, &rel);
        CHECK(sys && !strcmp(sys, "Linux"));
        CHECK(rel && rel[0] != '\0');

        const char *sys2 = NULL, *rel2 = NULL;
        pHost(&sys2, NULL);
        CHECK(sys2 && !strcmp(sys2, "Linux"));
        pHost(NULL, &rel2);
        CHECK(rel2 && !strcmp(rel2, rel));
        pHost(NULL, NULL);
    }

    /* 4. Functional checks: wine_nt_to_unix_file_name, wine_unix_to_nt_file_name,
     *    wine_get_unix_file_name, wine_get_dos_file_name */
    {
        NTSTATUS (WINAPI *pNt2Unix)(const OA *, char *, ULONG *, UINT) = (void *)GetProcAddress(nt, "wine_nt_to_unix_file_name");
        NTSTATUS (WINAPI *pUnix2Nt)(const char *, WCHAR *, DWORD *) = (void *)GetProcAddress(nt, "wine_unix_to_nt_file_name");
        char *(__cdecl *pGetUnix)(const WCHAR *) = (void *)GetProcAddress(k32, "wine_get_unix_file_name");
        WCHAR *(__cdecl *pGetDos)(const char *) = (void *)GetProcAddress(k32, "wine_get_dos_file_name");
        CHECK(pNt2Unix && pUnix2Nt && pGetUnix && pGetDos);

        /* Invalid parameter & bad pointer probing for wine_unix_to_nt_file_name */
        WCHAR wbuf[512];
        DWORD sz = 512;
        CHECK(pUnix2Nt(NULL, wbuf, &sz) == ST_INVALID_PARAMETER);
        CHECK(pUnix2Nt("/tmp", wbuf, NULL) == ST_INVALID_PARAMETER);
        CHECK(pUnix2Nt("", wbuf, &sz) == ST_INVALID_PARAMETER);
        CHECK(pUnix2Nt("/tmp", wbuf, (DWORD *)(uintptr_t)0x1000) == ST_ACCESS_VIOLATION);
        sz = 16;
        CHECK(pUnix2Nt("/tmp", (WCHAR *)(uintptr_t)0x1000, &sz) == ST_ACCESS_VIOLATION);

        /* Size query (NULL buffer, and small buffer) -> STATUS_BUFFER_TOO_SMALL with WCHAR count incl NUL */
        sz = 0;
        CHECK(pUnix2Nt("/tmp", NULL, &sz) == ST_BUFFER_TOO_SMALL);
        CHECK(sz == (DWORD)(wcslen(L"\\??\\Z:\\tmp") + 1));
        DWORD need = sz;
        sz = need - 1;
        CHECK(pUnix2Nt("/tmp", wbuf, &sz) == ST_BUFFER_TOO_SMALL && sz == need);

        /* Exact size -> STATUS_SUCCESS */
        memset(wbuf, 0xAA, sizeof wbuf);
        sz = need;
        CHECK(pUnix2Nt("/tmp", wbuf, &sz) == ST_SUCCESS);
        CHECK(sz == need && !wcscmp(wbuf, L"\\??\\Z:\\tmp"));

        /* Round-trip: kernel32!wine_get_unix_file_name -> ntdll!wine_unix_to_nt_file_name -> ntdll!wine_nt_to_unix_file_name.
         * The Unix name is the file an open would reach, so WOW64's file system redirection applies (checked against
         * Wine 11.23): a 32-bit process's system32 is syswow64, unless it turned the redirection off. */
        const WCHAR *sys32 = sizeof(void *) == 4 ? L"C:\\windows\\syswow64" : L"C:\\windows\\system32";
        char *u_sys32 = pGetUnix(L"C:\\windows\\system32");
        CHECK(u_sys32 && u_sys32[0] == '/');
        if (u_sys32) {
            WCHAR *d_sys32 = pGetDos(u_sys32);
            CHECK(d_sys32 && !_wcsicmp(d_sys32, sys32));

            sz = 512;
            CHECK(pUnix2Nt(u_sys32, wbuf, &sz) == ST_SUCCESS);
            CHECK(sz == (DWORD)(wcslen(wbuf) + 1));
            CHECK(!_wcsnicmp(wbuf, L"\\??\\", 4) && d_sys32 && !_wcsicmp(wbuf + 4, d_sys32));

            /* Back through wine_nt_to_unix_file_name */
            USTR us = { (USHORT)(wcslen(wbuf) * 2), (USHORT)((wcslen(wbuf) + 1) * 2), wbuf };
            OA oa = { sizeof oa, NULL, &us, 0x40, NULL, NULL };
            char u2[1024];
            ULONG u2sz = 4;
            CHECK(pNt2Unix(&oa, u2, &u2sz, 1 /* FILE_OPEN */) == ST_BUFFER_TOO_SMALL && u2sz > 4);
            u2sz = sizeof u2;
            CHECK(pNt2Unix(&oa, u2, &u2sz, 1 /* FILE_OPEN */) == ST_SUCCESS);
            CHECK(!strcmp(u2, u_sys32) && u2sz == strlen(u2) + 1);

            if (d_sys32) HeapFree(GetProcessHeap(), 0, d_sys32);
            HeapFree(GetProcessHeap(), 0, u_sys32);
        }
        if (sizeof(void *) == 4) {
            static const struct { const WCHAR *dos, *back, *back_off; } rd[] = {   /* back_off: redirection off */
                { L"C:\\windows\\system32",              L"C:\\windows\\syswow64",              L"C:\\windows\\system32" },
                { L"C:\\windows\\system32\\no514.txt",  L"C:\\windows\\syswow64\\no514.txt",  L"C:\\windows\\system32\\no514.txt" },
                { L"C:\\windows\\syswow64",              L"C:\\windows\\syswow64",              L"C:\\windows\\syswow64" },
                { L"C:\\windows\\sysnative",             L"C:\\windows\\sysnative",             L"C:\\windows\\system32" }, /* KL-28: i386 64-bit system32 -> Sysnative while redirection is on */
            };
            for (int off = 0; off < 2; off++) {
                PVOID old = NULL;
                if (off) CHECK(Wow64DisableWow64FsRedirection(&old));
                for (size_t i = 0; i < sizeof rd / sizeof *rd; i++) {
                    char *u = pGetUnix(rd[i].dos);
                    WCHAR *d = u ? pGetDos(u) : NULL;
                    if (!d || _wcsicmp(d, off ? rd[i].back_off : rd[i].back)) { printf("FAIL %ls (redirection %s) -> %s -> %ls\n", rd[i].dos, off ? "off" : "on", u ? u : "NULL", d ? d : L"NULL"); fails++; }
                    if (d) HeapFree(GetProcessHeap(), 0, d);
                    if (u) HeapFree(GetProcessHeap(), 0, u);
                }
                if (off) CHECK(Wow64RevertWow64FsRedirection(old));
            }
        }
    }

    /* 5. Negative checks: no cross-DLL leaks, no non-existent wine_*, internal __wine_* & wglWine* stay hidden */
    {
        static const struct { const char *dll, *name; } denied[] = {
            /* Cross-DLL non-leakage */
            { "kernel32.dll",   "wine_get_version" },
            { "kernel32.dll",   "wine_get_build_id" },
            { "kernel32.dll",   "wine_get_host_version" },
            { "kernel32.dll",   "wine_nt_to_unix_file_name" },
            { "kernel32.dll",   "wine_unix_to_nt_file_name" },
            { "kernelbase.dll", "wine_get_version" },
            { "kernelbase.dll", "wine_get_unix_file_name" },
            { "kernelbase.dll", "wine_get_dos_file_name" },
            { "ntdll.dll",      "wine_get_unix_file_name" },
            { "ntdll.dll",      "wine_get_dos_file_name" },
            /* Non-existent / case-sensitive */
            { "ntdll.dll",      "wine_get_nothing" },
            { "ntdll.dll",      "WINE_GET_VERSION" },
            /* Cross-DLL non-leakage & Proton-only opengl32 wglWine* helpers stay hidden */
            { "kernel32.dll",   "__wine_unix_call" },
            { "kernel32.dll",   "__wine_unix_call_dispatcher" },
            { "kernel32.dll",   "__wine_get_unix_env" },
            { "kernelbase.dll", "__wine_unix_call" },
            { "kernelbase.dll", "__wine_unix_call_dispatcher" },
            { "user32.dll",     "__wine_ime_wnd_proc" },
            { "opengl32.dll",   "wglWineDmaBufExportSupportedWINE" },
            { "opengl32.dll",   "wglWineExportDmaBufWINE" },
        };
        for (unsigned i = 0; i < sizeof denied / sizeof denied[0]; i++) {
            HMODULE m = GetModuleHandleA(denied[i].dll);
            SetLastError(0xdeadbeef);
            CHECK(GetProcAddress(m, denied[i].name) == NULL && GetLastError() == ERROR_PROC_NOT_FOUND);
            CHECK(eat_find_mem(m, denied[i].name) == NULL);
            CHECK(pRfer(m, denied[i].name) == NULL);
            ASTR as = { (USHORT)strlen(denied[i].name), (USHORT)strlen(denied[i].name) + 1, (char *)denied[i].name };
            void *out = (void *)1;
            CHECK(pLdrGpa(m, &as, 0, &out) == ST_PROCEDURE_NOT_FOUND && out == NULL);
        }
    }

    /* 7. Functional check: __wine_unix_call & *__wine_unix_call_dispatcher with a guest SysV trampoline */
    {
        typedef NTSTATUS (WINAPI *unix_call_fn)(UINT64, unsigned int, void *);
        unix_call_fn pUcall = (unix_call_fn)(void *)GetProcAddress(nt, "__wine_unix_call");
        unix_call_fn *ppDisp = (unix_call_fn *)(void *)GetProcAddress(nt, "__wine_unix_call_dispatcher");
        CHECK(pUcall != NULL && ppDisp != NULL && *ppDisp != NULL);
        if (pUcall && ppDisp && *ppDisp) {
            CHECK(pUcall(0, 0, NULL) == (NTSTATUS)0xC0000135u);
            CHECK((*ppDisp)(0, 0, NULL) == (NTSTATUS)0xC0000135u);
            BYTE *code = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            CHECK(code != NULL);
            if (code) {
#ifdef _WIN64
                /* SysV AMD64 trampoline: mov eax, 39 (Linux SYS_getpid); syscall; mov [rdi], rax; xor eax, eax; ret */
                static const BYTE stub[] = {
                    0xB8, 0x27, 0x00, 0x00, 0x00,
                    0x0F, 0x05,
                    0x48, 0x89, 0x07,
                    0x31, 0xC0,
                    0xC3
                };
                memcpy(code, stub, sizeof stub);
                void *tbl[1] = { code };
                INT64 pid1 = -1, pid2 = -1;
                CHECK(pUcall((UINT64)(ULONG_PTR)tbl, 0, &pid1) == ST_SUCCESS && pid1 > 0);
                CHECK((*ppDisp)((UINT64)(ULONG_PTR)tbl, 0, &pid2) == ST_SUCCESS && pid2 == pid1);
#else
                /* SysV i386 cdecl trampoline: mov eax, [esp+4]; mov dword ptr [eax], 0x12345678; xor eax, eax; ret */
                static const BYTE stub[] = {
                    0x8B, 0x44, 0x24, 0x04,
                    0xC7, 0x00, 0x78, 0x56, 0x34, 0x12,
                    0x31, 0xC0,
                    0xC3
                };
                memcpy(code, stub, sizeof stub);
                void *tbl[1] = { code };
                DWORD v1 = 0, v2 = 0;
                CHECK(pUcall((UINT64)(ULONG_PTR)tbl, 0, &v1) == ST_SUCCESS && v1 == 0x12345678u);
                CHECK((*ppDisp)((UINT64)(ULONG_PTR)tbl, 0, &v2) == ST_SUCCESS && v2 == 0x12345678u);
#endif
                VirtualFree(code, 0, MEM_RELEASE);
            }
        }
    }

    /* 8. Page-edge "__wine_" / "wglWine" strings without NUL in GetProcAddress must not crash host,
     *    and __wine_dbg_write handles empty, valid, and invalid pointers cleanly */
    {
        int (WINAPI *pDbgWrite)(const char *, unsigned int) =
            (int (WINAPI *)(const char *, unsigned int))(void *)GetProcAddress(nt, "__wine_dbg_write");
        int (__cdecl *pDbgHdr)(int, void *, const char *) =
            (int (__cdecl *)(int, void *, const char *))(void *)GetProcAddress(nt, "__wine_dbg_header");
        NTSTATUS (WINAPI *pGetEnv)(const char *, char *, unsigned int) =
            (NTSTATUS (WINAPI *)(const char *, char *, unsigned int))(void *)GetProcAddress(nt, "__wine_get_unix_env");
        NTSTATUS (WINAPI *pSetEnv)(const char *, const char *) =
            (NTSTATUS (WINAPI *)(const char *, const char *))(void *)GetProcAddress(nt, "__wine_set_unix_env");
        unsigned int (WINAPI *pFtrace)(char *, unsigned int, unsigned int) =
            (unsigned int (WINAPI *)(char *, unsigned int, unsigned int))(void *)GetProcAddress(nt, "__wine_dbg_ftrace");
        CHECK(pDbgWrite && pDbgHdr && pGetEnv && pSetEnv && pFtrace);
        if (pDbgWrite) {
            CHECK(pDbgWrite("", 0) == 0);
            CHECK(pDbgWrite(NULL, 4) == -1);
            CHECK(pDbgWrite((const char *)(ULONG_PTR)0x1000, 4) == -1);
        }
        if (pDbgHdr) {
            static const struct { unsigned char flags; char name[15]; } ro_ch = { 0x80, "probe" };
            CHECK(pDbgHdr(32, (void *)&ro_ch, "fn") == -1);
            CHECK(pDbgHdr(-1, (void *)&ro_ch, "fn") == -1);
            CHECK(pDbgHdr(0, (void *)(ULONG_PTR)0x1000, "fn") == -1);
        }
        if (pGetEnv && pSetEnv && pFtrace) {
            CHECK(pSetEnv("TT_PROBE_514_RO", "ok") == ST_SUCCESS);
            CHECK(pSetEnv("TT_PROBE_514_RO", (const char *)(ULONG_PTR)0x1000) == (NTSTATUS)0xC0000005u);
            CHECK(pGetEnv((const char *)(ULONG_PTR)0x1000, (char *)(ULONG_PTR)0x1000, 8) == (NTSTATUS)0xC0000005u);
            CHECK(pGetEnv("TT_PROBE_514_RO", (char *)"readonly", 8) == (NTSTATUS)0xC0000005u);
            CHECK(pSetEnv("TT_PROBE_514_RO", NULL) == ST_SUCCESS);
            CHECK(pFtrace((char *)(ULONG_PTR)0x1000, 64, ~0u) == ~0u);
            CHECK(pFtrace((char *)"ro_ftrace", 64, 1) == ~0u);
        }
        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg != NULL);
        if (pg) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &oldp));
            memcpy(pg + 4096 - 7, "__wine_", 7);
            SetLastError(0);
            CHECK(GetProcAddress(nt, (const char *)(pg + 4096 - 7)) == NULL && GetLastError() == ERROR_NOACCESS);
            memcpy(pg + 4096 - 7, "wglWine", 7);
            SetLastError(0);
            CHECK(GetProcAddress(ogl, (const char *)(pg + 4096 - 7)) == NULL && GetLastError() == ERROR_NOACCESS);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }

    /* 9. Wine "\??\unix\..." & "\\?\unix\..." NT symlink -> direct Linux root path */
    {
        typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;
        typedef NTSTATUS (WINAPI *nt_cf_t)(HANDLE *, ULONG, OA *, IOSB_ *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
        typedef NTSTATUS (WINAPI *nt_of_t)(HANDLE *, ULONG, OA *, IOSB_ *, ULONG, ULONG);
        typedef NTSTATUS (WINAPI *nt2u_t)(const OA *, char *, ULONG *, UINT);
        nt_cf_t pNtCreateFile = (nt_cf_t)(void *)GetProcAddress(nt, "NtCreateFile");
        nt_of_t pNtOpenFile = (nt_of_t)(void *)GetProcAddress(nt, "NtOpenFile");
        nt2u_t pNt2u = (nt2u_t)(void *)GetProcAddress(nt, "wine_nt_to_unix_file_name");
        CHECK(pNtCreateFile && pNtOpenFile && pNt2u);
        if (pNtCreateFile && pNtOpenFile && pNt2u) {
            /* Exact THE FINALS pattern: NtCreateFile("\??\unix\proc\", 0x100001, FILE_OPEN_IF) */
            static WCHAR wproc[] = L"\\??\\unix\\proc\\";
            USTR uproc = { (USHORT)(wcslen(wproc) * 2), (USHORT)((wcslen(wproc) + 1) * 2), wproc };
            OA oaproc = { sizeof(OA), NULL, &uproc, 0x40, NULL, NULL };
            IOSB_ io = { { 0 }, 0 };
            HANDLE hproc = NULL;
            NTSTATUS st = pNtCreateFile(&hproc, 0x100001, &oaproc, &io, NULL, 0,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        3 /* FILE_OPEN_IF */, 0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */, NULL, 0);
            CHECK(st == ST_SUCCESS && hproc != NULL);
            if (hproc) {
                /* Open relative "self\maps" under the \??\unix\proc\ handle */
                static WCHAR wrel[] = L"self\\maps";
                USTR urel = { (USHORT)(wcslen(wrel) * 2), (USHORT)((wcslen(wrel) + 1) * 2), wrel };
                OA oarel = { sizeof(OA), hproc, &urel, 0x40, NULL, NULL };
                HANDLE hmaps = NULL;
                NTSTATUS st2 = pNtOpenFile(&hmaps, GENERIC_READ | SYNCHRONIZE, &oarel, &io,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE, 0x20);
                CHECK(st2 == ST_SUCCESS && hmaps != NULL);
                if (hmaps) {
                    char buf[256] = { 0 };
                    DWORD got = 0;
                    CHECK(ReadFile(hmaps, buf, sizeof(buf) - 1, &got, NULL) && got > 0);
                    CloseHandle(hmaps);
                }
                CloseHandle(hproc);
            }
            /* Direct NtOpenFile("\??\unix\proc\self\maps") and wine_nt_to_unix_file_name */
            static WCHAR wmaps[] = L"\\??\\unix\\proc\\self\\maps";
            USTR umaps = { (USHORT)(wcslen(wmaps) * 2), (USHORT)((wcslen(wmaps) + 1) * 2), wmaps };
            OA oamaps = { sizeof(OA), NULL, &umaps, 0x40, NULL, NULL };
            HANDLE hmaps2 = NULL;
            CHECK(pNtOpenFile(&hmaps2, GENERIC_READ | SYNCHRONIZE, &oamaps, &io,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, 0x20) == ST_SUCCESS && hmaps2 != NULL);
            if (hmaps2) CloseHandle(hmaps2);
            char ubuf[128] = { 0 };
            ULONG ulen = sizeof ubuf;
            CHECK(pNt2u(&oamaps, ubuf, &ulen, 1) == ST_SUCCESS && !strcmp(ubuf, "/proc/self/maps"));
            /* GLOBALROOT\??\unix resolves, while GLOBALROOT\unix (bare NT root) is rejected */
            static WCHAR wgr_ok[] = L"\\??\\GLOBALROOT\\??\\unix\\proc\\self\\maps";
            USTR ugr_ok = { (USHORT)(wcslen(wgr_ok) * 2), (USHORT)((wcslen(wgr_ok) + 1) * 2), wgr_ok };
            OA oagr_ok = { sizeof(OA), NULL, &ugr_ok, 0x40, NULL, NULL };
            memset(ubuf, 0, sizeof ubuf); ulen = sizeof ubuf;
            CHECK(pNt2u(&oagr_ok, ubuf, &ulen, 1) == ST_SUCCESS && !strcmp(ubuf, "/proc/self/maps"));
            static WCHAR wgr_bad[] = L"\\??\\GLOBALROOT\\unix\\proc\\self\\maps";
            USTR ugr_bad = { (USHORT)(wcslen(wgr_bad) * 2), (USHORT)((wcslen(wgr_bad) + 1) * 2), wgr_bad };
            OA oagr_bad = { sizeof(OA), NULL, &ugr_bad, 0x40, NULL, NULL };
            ulen = sizeof ubuf;
            CHECK(pNt2u(&oagr_bad, ubuf, &ulen, 1) != ST_SUCCESS);
            CHECK(GetFileAttributesW(L"\\\\?\\GLOBALROOT\\unix\\proc\\self\\maps") == INVALID_FILE_ATTRIBUTES);
            /* Trailing backslash on file returns ERROR_DIRECTORY (Windows 26100, sweep157 slash.*), and existing Linux colon dirs work under \\?\unix\ */
            SetLastError(0);
            CHECK(CreateFileW(L"\\\\?\\unix\\proc\\self\\maps\\", GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE &&
                  GetLastError() == ERROR_DIRECTORY);
            if (GetFileAttributesW(L"Z:\\sys\\bus\\pci\\devices\\0000:00:00.0\\vendor") != INVALID_FILE_ATTRIBUTES) {
                CHECK(GetFileAttributesW(L"\\\\?\\unix\\sys\\bus\\pci\\devices\\0000:00:00.0\\vendor") != INVALID_FILE_ATTRIBUTES);
            }
            /* Win32 CreateFileW("\\?\unix\proc\self\maps") works, while relative "unix\proc" does NOT */
            HANDLE hcf = CreateFileW(L"\\\\?\\unix\\proc\\self\\maps", GENERIC_READ,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hcf != INVALID_HANDLE_VALUE);
            if (hcf != INVALID_HANDLE_VALUE) CloseHandle(hcf);
            HANDLE hrel = CreateFileW(L"unix\\proc\\self\\maps", GENERIC_READ,
                                      FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hrel == INVALID_HANDLE_VALUE);
            if (hrel != INVALID_HANDLE_VALUE) CloseHandle(hrel);
        }
    }

    if (!fails) printf("WINE_EXPORTS_514 OK\n");
    return fails ? 1 : 0;
}
