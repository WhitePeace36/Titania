/* After Microsoft's VC++ redistributable was installed into the prefix (tests/vcredist_native.sh): what
 * installers and programs look for, the way they look for it. 64-bit: the x64 and x86 detection keys,
 * the uninstall entries, the DLLs in system32 and SysWOW64; both: msvcp140/vcruntime140 load from this
 * architecture's system directory (SysWOW64 for 32-bit, WOW64's redirection), are Microsoft's files
 * and work through their exports. Prints VCREDIST CHECK OK. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static int runtime_key(const wchar_t *arch, REGSAM view)
{
    wchar_t k[128]; swprintf(k, 128, L"SOFTWARE\\Microsoft\\VisualStudio\\14.0\\VC\\Runtimes\\%ls", arch);
    HKEY h;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, k, 0, KEY_READ | view, &h)) return 0;
    DWORD inst = 0, major = 0, n = 4, type = 0;
    wchar_t ver[64] = L""; DWORD vn = sizeof ver;
    int ok = !RegQueryValueExW(h, L"Installed", NULL, &type, (BYTE *)&inst, &n) && type == REG_DWORD && inst == 1;
    n = 4; ok = ok && !RegQueryValueExW(h, L"Major", NULL, NULL, (BYTE *)&major, &n) && major == 14;
    ok = ok && !RegGetValueW(h, NULL, L"Version", RRF_RT_REG_SZ, NULL, ver, &vn) && !wcsncmp(ver, L"v14.", 4);
    RegCloseKey(h);
    return ok;
}

/* an Uninstall entry whose DisplayName starts with name; its UninstallString into us */
static int uninstall_entry_in(const wchar_t *name, wchar_t *us, DWORD usz, REGSAM view)
{
    HKEY root;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", 0, KEY_READ | view, &root)) return 0;
    int found = 0;
    wchar_t sub[256];
    for (DWORD i = 0; !found; i++) {
        DWORD sl = 256;
        if (RegEnumKeyExW(root, i, sub, &sl, NULL, NULL, NULL, NULL)) break;
        wchar_t dn[512]; DWORD dl = sizeof dn;
        /* Burn writes REG_SZ values without the terminating NUL: RegGetValue terminates them */
        if (RegGetValueW(root, sub, L"DisplayName", RRF_RT_REG_SZ, NULL, dn, &dl) || wcsncmp(dn, name, wcslen(name))) continue;
        DWORD ul = usz * sizeof(wchar_t);
        found = !RegGetValueW(root, sub, L"UninstallString", RRF_RT_REG_SZ, NULL, us, &ul);
    }
    RegCloseKey(root);
    return found;
}
/* Add/Remove Programs lists both registry views: the Burn bundles (a 32-bit engine) and the x86
 * packages register in WOW6432Node */
static int uninstall_entry(const wchar_t *name, wchar_t *us, DWORD usz)
{
    return uninstall_entry_in(name, us, usz, KEY_WOW64_64KEY) || uninstall_entry_in(name, us, usz, KEY_WOW64_32KEY);
}

static int has_file(const wchar_t *dir, const wchar_t *name)
{
    wchar_t p[MAX_PATH]; swprintf(p, MAX_PATH, L"%ls\\%ls", dir, name);
    return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES;
}

int main(void)
{
    int is64 = sizeof(void *) == 8;
    wchar_t sys[MAX_PATH], wow[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    CHECK(GetSystemWow64DirectoryW(wow, MAX_PATH) > 0);
    if (is64) {
        /* detection keys, as installers query them (both registry views) */
        CHECK(runtime_key(L"x64", 0) && runtime_key(L"X64", KEY_WOW64_64KEY));
        /* the x86 package's components are 32-bit: its key is in WOW6432Node only, as on Windows */
        CHECK(runtime_key(L"x86", KEY_WOW64_32KEY) && !runtime_key(L"x86", KEY_WOW64_64KEY));
        CHECK(!runtime_key(L"arm64", 0));
        wchar_t us[512];
        CHECK(uninstall_entry(L"Microsoft Visual C++ 2015-2022 Redistributable (x64)", us, 512) && wcsstr(us, L"/uninstall"));
        CHECK(uninstall_entry(L"Microsoft Visual C++ 2015-2022 Redistributable (x86)", us, 512) && wcsstr(us, L"/uninstall"));
        CHECK(uninstall_entry(L"Microsoft Visual C++ 2022 X64 Minimum Runtime", us, 512) && !wcsncmp(us, L"MsiExec.exe /X{", 15));
        CHECK(uninstall_entry(L"Microsoft Visual C++ 2022 X86 Additional Runtime", us, 512));
        CHECK(!uninstall_entry(L"Microsoft Visual C++ 2015-2022 Redistributable (arm64)", us, 512));
        static const wchar_t *const both[] = { L"msvcp140.dll", L"msvcp140_1.dll", L"msvcp140_2.dll", L"msvcp140_atomic_wait.dll",
            L"msvcp140_codecvt_ids.dll", L"vcruntime140.dll", L"concrt140.dll", L"vccorlib140.dll", L"vcomp140.dll", L"mfc140u.dll" };
        for (int i = 0; i < 10; i++) CHECK(has_file(sys, both[i]) && has_file(wow, both[i]));
        CHECK(has_file(sys, L"vcruntime140_1.dll") && !has_file(wow, L"vcruntime140_1.dll"));   /* x64 only */
    }
    /* the loader takes this architecture's native copies */
    HMODULE p = LoadLibraryA("msvcp140.dll"), v = LoadLibraryA("vcruntime140.dll");
    CHECK(p && v);
    if (p && v) {
        wchar_t path[MAX_PATH];
        CHECK(GetModuleFileNameW(p, path, MAX_PATH) && !_wcsicmp(path, is64 ? L"C:\\windows\\system32\\msvcp140.dll" : L"C:\\windows\\SysWOW64\\msvcp140.dll"));
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)((BYTE *)p + ((IMAGE_DOS_HEADER *)p)->e_lfanew);
        CHECK(nt->FileHeader.Machine == (is64 ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386));
        DWORD vl = GetFileVersionInfoSizeW(path, NULL);
        BYTE *vi = vl ? malloc(vl) : NULL;
        wchar_t *company = NULL; UINT cl = 0; VS_FIXEDFILEINFO *ffi = NULL; UINT fl = 0;
        CHECK(vi && GetFileVersionInfoW(path, 0, vl, vi) && VerQueryValueW(vi, L"\\StringFileInfo\\040904B0\\CompanyName", (void **)&company, &cl) &&
              !wcscmp(company, L"Microsoft Corporation") && VerQueryValueW(vi, L"\\", (void **)&ffi, &fl) && HIWORD(ffi->dwFileVersionMS) == 14);
        free(vi);
        unsigned (__cdecl *hwc)(void) = (void *)GetProcAddress(p, "_Thrd_hardware_concurrency");
        SYSTEM_INFO si; GetSystemInfo(&si);
        CHECK(hwc && hwc() == si.dwNumberOfProcessors);
        void *(__cdecl *mchr)(const void *, int, size_t) = (void *)GetProcAddress(v, "memchr");
        static const char s[] = "titania";
        CHECK(mchr && mchr(s, 'n', 7) == s + 4 && mchr(s, 'z', 7) == NULL);
        CHECK(!GetProcAddress(p, "NoSuchExport"));
    }
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("VCREDIST CHECK OK\n");
    return 0;
}
