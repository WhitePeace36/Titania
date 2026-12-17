/* Wave 1112: every system DLL has a VS_VERSION_INFO in its PE .rsrc (AION 2's NCGuard bb64.dll maps the loaded system32
 * DLLs with LoadLibraryEx(LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE) and reads RT_VERSION 1 of each; only
 * ntdll, kernel32, kernelbase, win32u and user32 had one, kernel.appcore no section at all).
 *  1. LoadLibraryEx(dll, 0x22) + FindResource(1, RT_VERSION) / LoadResource / LockResource / SizeofResource: a version
 *     block VerQueryValue reads (VS_FIXEDFILEINFO, VFT_DLL, CompanyName, ProductName, FileDescription).
 *  2. The loaded module (GetModuleHandle) has the same bytes, in an .rsrc section its resource directory points into.
 *  3. Its system32 (SysWOW64) file mapped AS_IMAGE_RESOURCE by path has the same bytes too.
 *  4. Misuse: a missing version id / an unknown type fails with ERROR_RESOURCE_NAME_NOT_FOUND / ERROR_RESOURCE_TYPE_NOT_FOUND. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); fails++; } } while (0)

static const WCHAR *const dlls[] = {
    L"advapi32.dll", L"ole32.dll", L"ws2_32.dll", L"crypt32.dll", L"bcrypt.dll", L"shell32.dll",
    L"setupapi.dll", L"ucrtbase.dll", L"kernel.appcore.dll", L"gdi32.dll",
};

/* the RT_VERSION 1 bytes of module h (NULL: none) */
static const BYTE *version_res(HMODULE h, DWORD *size)
{
    HRSRC r = FindResourceW(h, MAKEINTRESOURCEW(1), (LPCWSTR)RT_VERSION);
    HGLOBAL g = r ? LoadResource(h, r) : NULL;
    *size = r ? SizeofResource(h, r) : 0;
    return g ? (const BYTE *)LockResource(g) : NULL;
}

static const WCHAR *ver_string(void *blk, const WCHAR *name)
{
    WCHAR path[96];
    WCHAR *s = NULL;
    UINT len = 0;
    swprintf(path, 96, L"\\StringFileInfo\\040904B0\\%ls", name);
    return VerQueryValueW(blk, path, (void **)&s, &len) && s && len > 1 ? s : NULL;
}

/* a .rsrc section of the image at b holds its resource directory */
static int rsrc_section_ok(const BYTE *b)
{
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + ((const IMAGE_DOS_HEADER *)b)->e_lfanew);
    const IMAGE_DATA_DIRECTORY *d = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];
    const IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt);
    if (!d->VirtualAddress || !d->Size) return 0;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++)
        if (!memcmp(s[i].Name, ".rsrc", 6) && d->VirtualAddress >= s[i].VirtualAddress &&
            d->VirtualAddress + d->Size <= s[i].VirtualAddress + s[i].Misc.VirtualSize &&
            s[i].VirtualAddress + s[i].Misc.VirtualSize <= nt->OptionalHeader.SizeOfImage)
            return 1;
    return 0;
}

static int files_compared;

static void test_dll(const WCHAR *name)
{
    HMODULE mod = LoadLibraryW(name);
    CHECK(mod != NULL);
    if (!mod) { printf("  %ls: not loaded (%lu)\n", name, GetLastError()); return; }
    CHECK(GetModuleHandleW(name) == mod);
    CHECK(rsrc_section_ok((const BYTE *)mod));

    /* 1. as NCGuard reads it */
    HMODULE h = LoadLibraryExW(name, NULL, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    CHECK(h != NULL);
    if (!h) { printf("  %ls: LoadLibraryEx 0x22 failed (%lu)\n", name, GetLastError()); return; }
    DWORD size = 0, msize = 0;
    const BYTE *res = version_res(h, &size), *mres = version_res(mod, &msize);
    CHECK(res != NULL && size > sizeof(VS_FIXEDFILEINFO));
    if (res && size) {
        void *blk = HeapAlloc(GetProcessHeap(), 0, size * 2);   /* room VerQueryValue may use, as GetFileVersionInfo's */
        CHECK(blk != NULL);
        if (blk) {
            memcpy(blk, res, size);
            VS_FIXEDFILEINFO *ffi = NULL;
            UINT len = 0;
            CHECK(VerQueryValueW(blk, L"\\", (void **)&ffi, &len) && ffi && len == sizeof *ffi);
            if (ffi) {
                CHECK(ffi->dwSignature == 0xFEEF04BD);
                CHECK(ffi->dwFileType == VFT_DLL);
                CHECK(HIWORD(ffi->dwFileVersionMS) == 10);
            }
            const WCHAR *company = ver_string(blk, L"CompanyName"), *product = ver_string(blk, L"ProductName");
            const WCHAR *desc = ver_string(blk, L"FileDescription"), *orig = ver_string(blk, L"OriginalFilename");
            CHECK(company && !wcscmp(company, L"Microsoft Corporation"));
            CHECK(product && wcsstr(product, L"Windows"));
            CHECK(desc != NULL);
            CHECK(orig && !_wcsicmp(orig, name));
            HeapFree(GetProcessHeap(), 0, blk);
        }
        /* 2. the loaded module's own bytes */
        CHECK(mres != NULL && msize == size && !memcmp(mres, res, size));
    }
    FreeLibrary(h);

    /* 3. the system32 file, mapped by path */
    WCHAR path[MAX_PATH];
    UINT n = GetSystemDirectoryW(path, MAX_PATH);
    if (n && n + 1 + wcslen(name) < MAX_PATH) {
        wcscat(path, L"\\");
        wcscat(path, name);
        if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) {
            HMODULE f = LoadLibraryExW(path, NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
            CHECK(f != NULL);
            if (f) {
                DWORD fsize = 0;
                const BYTE *fres = version_res(f, &fsize);
                CHECK(fres != NULL && mres != NULL && fsize == msize && !memcmp(fres, mres, fsize));
                files_compared++;
                FreeLibrary(f);
            }
        }
    }

    /* 4. misuse */
    SetLastError(0xdeadbeef);
    CHECK(!FindResourceW(mod, MAKEINTRESOURCEW(2), (LPCWSTR)RT_VERSION) && GetLastError() == ERROR_RESOURCE_NAME_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(!FindResourceW(mod, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(0x7F00)) && GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND);
}

int main(void)
{
    for (size_t i = 0; i < sizeof dlls / sizeof *dlls; i++) test_dll(dlls[i]);
    CHECK(files_compared > 0);
    if (fails) { printf("WAVE_1112 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1112 OK (%d files)\n", files_compared);
    return 0;
}
