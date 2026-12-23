/* What kernel32 and kernelbase export, against the export tables of Windows 11 10.0.26100 (kernel_exports_26100.inc, from
 * tests/win_oracle/q1440). Bugs: kernel32 lacked 41 names (GetPackageId, CheckTokenCapability, CreateEnclave ...), had some
 * that only kernelbase exports, about 140 forwarders were functions of the DLL's own and 16 the other way round, and the
 * export directories gave the DLL's name in lower case. */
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

static const struct { BYTE who; const char *name, *fwd; } rows[] = {
#define R(who, name, fwd) { who, name, fwd },
#include "kernel_exports_26100.inc"
};
#define NROWS (sizeof rows / sizeof *rows)
#ifdef _WIN64
#define K32 1
#define KB 2
#else
#define K32 4
#define KB 8
#endif

/* the export directory's own entry of a name: its address, or the forwarder string (*fwd); names are sorted */
static BYTE *dir_entry(HMODULE m, const char *name, const char **fwd)
{
    BYTE *b = (BYTE *)m;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_DATA_DIRECTORY d = nt->OptionalHeader.DataDirectory[0];
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + d.VirtualAddress);
    DWORD *names = (DWORD *)(b + ed->AddressOfNames), lo = 0, hi = ed->NumberOfNames;
    *fwd = NULL;
    while (lo < hi) {
        DWORD mid = (lo + hi) / 2;
        int c = strcmp(name, (const char *)b + names[mid]);
        if (!c) {
            DWORD r = ((DWORD *)(b + ed->AddressOfFunctions))[((WORD *)(b + ed->AddressOfNameOrdinals))[mid]];
            if (r >= d.VirtualAddress && r < d.VirtualAddress + d.Size) *fwd = (const char *)b + r;
            return b + r;
        }
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return NULL;
}

/* every recorded name is there; what only kernelbase exports is not in kernel32 */
static void test_names(HMODULE k32, HMODULE kb)
{
    int in32 = 0, only = 0;
    for (size_t i = 0; i < NROWS; i++) {
        const char *n = rows[i].name, *f;
        if (rows[i].who & KB) CHECK(GetProcAddress(kb, n) && dir_entry(kb, n, &f), "kernelbase!%s missing", n);
        if (rows[i].who & K32) {
            in32++;
            CHECK(GetProcAddress(k32, n) && dir_entry(k32, n, &f), "kernel32!%s missing", n);
        }
        if ((rows[i].who & KB) && !(rows[i].who & K32)) {
            int other = (i && !strcmp(rows[i - 1].name, n) && (rows[i - 1].who & K32)) ||   /* another row: other forwarder */
                        (i + 1 < NROWS && !strcmp(rows[i + 1].name, n) && (rows[i + 1].who & K32));
            if (other) continue;
            only++;
            SetLastError(0);
            CHECK(!GetProcAddress(k32, n) && GetLastError() == ERROR_PROC_NOT_FOUND && !dir_entry(k32, n, &f), "kernel32!%s: only kernelbase has it", n);
        }
    }
    printf("%d names of kernel32, %d only in kernelbase\n", in32, only);
#ifdef _WIN64
    CHECK(in32 == 1692 && only == 960, "%d and %d names", in32, only);
#else
    CHECK(in32 == 1664 && only == 957, "%d and %d names", in32, only);
    CHECK(!GetProcAddress(k32, "RtlVirtualUnwind2"), "kernel32!RtlVirtualUnwind2 is x64's");
#endif
}

/* imports by name from kernel32 */
__declspec(dllimport) LONG WINAPI GetPackageId(HANDLE, UINT32 *, BYTE *);
__declspec(dllimport) BOOL WINAPI CheckTokenCapability(HANDLE, PSID, PBOOL);
static void test_imports(HMODULE k32)
{
    UINT32 len = 0;
    LONG r = GetPackageId(GetCurrentProcess(), &len, NULL);
    CHECK(r == 15700 /* APPMODEL_ERROR_NO_PACKAGE */, "GetPackageId: %ld", (long)r);
    CHECK((FARPROC)GetPackageId == GetProcAddress(k32, "GetPackageId"), "import and GetProcAddress differ for GetPackageId");
    CHECK((FARPROC)CheckTokenCapability == GetProcAddress(k32, "CheckTokenCapability"), "import and GetProcAddress differ for CheckTokenCapability");
}

int main(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll"), kb = GetModuleHandleA("kernelbase.dll");
    test_names(k32, kb);
    test_imports(k32);
    if (!g_fail) printf("TEST_FIX_KERNEL_EXPORTS_1440 OK\n");
    return g_fail != 0;
}
