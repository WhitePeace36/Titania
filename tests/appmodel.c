/* AppModel package identity (kernelbase) and the small kernel32/version/setupapi additions that
 * Proton's Wine has: each function with an error case and a success case. */
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <setupapi.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

#define APPMODEL_ERROR_NO_PACKAGE_ 15700
typedef struct { USHORT Revision, Build, Minor, Major; } PKG_VERSION;
typedef struct {
    UINT32 reserved, processorArchitecture;
    PKG_VERSION version;
    WCHAR *name, *publisher, *resourceId, *publisherId;
} PKG_ID;

typedef LONG (WINAPI *FromId_t)(const PKG_ID *, UINT32 *, WCHAR *);
typedef LONG (WINAPI *IdFromFull_t)(const WCHAR *, UINT32, UINT32 *, BYTE *);
typedef LONG (WINAPI *PathByFull_t)(const WCHAR *, UINT32 *, WCHAR *);
typedef LONG (WINAPI *Path_t)(const PKG_ID *, UINT32, UINT32 *, WCHAR *);
typedef LONG (WINAPI *ByFamily_t)(const WCHAR *, UINT32 *, WCHAR **, UINT32 *, WCHAR *);
typedef LONG (WINAPI *Current_t)(UINT32 *, void *);
typedef LONG (WINAPI *CurrentInfo_t)(UINT32, UINT32 *, BYTE *, UINT32 *);
typedef LONG (WINAPI *OfProcess_t)(HANDLE, UINT32 *, WCHAR *);
typedef HMODULE (WINAPI *LoadPackaged_t)(const WCHAR *, DWORD);
typedef BOOL (WINAPI *VhdBoot_t)(BOOL *);
typedef BOOL (WINAPI *SelInfo_t)(void *);
typedef BOOL (WINAPI *ByHandle_t)(DWORD, HANDLE, void **, DWORD *);
typedef BOOL (WINAPI *Alias_t)(HANDLE, void *, const GUID *, void *);

#define MS_PUBLISHER L"CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
#define REPO L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\PackageRepository\\Packages"

static void *fn(const char *dll, const char *name)
{
    HMODULE m = LoadLibraryA(dll);
    void *p = m ? (void *)GetProcAddress(m, name) : NULL;
    if (!p) { printf("FAIL missing %s!%s\n", dll, name); fails++; }
    return p;
}

int main(void)
{
    FromId_t PackageFullNameFromId = (FromId_t)fn("kernelbase.dll", "PackageFullNameFromId");
    FromId_t PackageFamilyNameFromId = (FromId_t)fn("kernelbase.dll", "PackageFamilyNameFromId");
    IdFromFull_t PackageIdFromFullName = (IdFromFull_t)fn("kernelbase.dll", "PackageIdFromFullName");
    PathByFull_t GetPackagePathByFullName = (PathByFull_t)fn("kernelbase.dll", "GetPackagePathByFullName");
    Path_t GetPackagePath = (Path_t)fn("kernel32.dll", "GetPackagePath");
    ByFamily_t GetPackagesByPackageFamily = (ByFamily_t)fn("kernelbase.dll", "GetPackagesByPackageFamily");
    Current_t GetCurrentPackageId = (Current_t)fn("kernel32.dll", "GetCurrentPackageId");
    Current_t GetCurrentPackageFullName = (Current_t)fn("kernel32.dll", "GetCurrentPackageFullName");
    Current_t GetCurrentPackageFamilyName = (Current_t)fn("kernel32.dll", "GetCurrentPackageFamilyName");
    Current_t GetCurrentPackagePath = (Current_t)fn("kernel32.dll", "GetCurrentPackagePath");
    CurrentInfo_t GetCurrentPackageInfo = (CurrentInfo_t)fn("kernel32.dll", "GetCurrentPackageInfo");
    OfProcess_t GetPackageFullName = (OfProcess_t)fn("kernel32.dll", "GetPackageFullName");
    OfProcess_t GetPackageFamilyName = (OfProcess_t)fn("kernel32.dll", "GetPackageFamilyName");
    LoadPackaged_t LoadPackagedLibrary = (LoadPackaged_t)fn("kernel32.dll", "LoadPackagedLibrary");
    VhdBoot_t IsNativeVhdBoot = (VhdBoot_t)fn("kernel32.dll", "IsNativeVhdBoot");
    SelInfo_t GetConsoleSelectionInfo = (SelInfo_t)fn("kernel32.dll", "GetConsoleSelectionInfo");
    ByHandle_t GetFileVersionInfoByHandle = (ByHandle_t)fn("version.dll", "GetFileVersionInfoByHandle");
    Alias_t SetupDiGetDeviceInterfaceAlias = (Alias_t)fn("setupapi.dll", "SetupDiGetDeviceInterfaceAlias");
    if (fails) { printf("APPMODEL FAIL\n"); return 1; }

    WCHAR buf[256], name[] = L"Microsoft.WindowsCalculator", pub[] = MS_PUBLISHER, res[] = L"", pid[] = L"8wekyb3d8bbwe";
    UINT32 len;
    PKG_ID id = { 0, 9 /* x64 */, { 0, 0, 0, 10 }, name, pub, NULL, NULL };

    /* ---- PackageFullNameFromId ---- */
    len = 256;
    CHECK(PackageFullNameFromId(NULL, &len, buf) == ERROR_INVALID_PARAMETER);
    CHECK(PackageFullNameFromId(&id, NULL, buf) == ERROR_INVALID_PARAMETER);
    { PKG_ID bad = id; bad.name = (WCHAR *)L"ab"; len = 256; CHECK(PackageFullNameFromId(&bad, &len, buf) == ERROR_INVALID_PARAMETER); }
    { PKG_ID bad = id; bad.processorArchitecture = 77; len = 256; CHECK(PackageFullNameFromId(&bad, &len, buf) == ERROR_INVALID_PARAMETER); }
    { PKG_ID bad = id; bad.publisher = NULL; len = 256; CHECK(PackageFullNameFromId(&bad, &len, buf) == ERROR_INVALID_PARAMETER); }
    { PKG_ID bad = id; bad.publisher = NULL; bad.publisherId = (WCHAR *)L"short"; len = 256; CHECK(PackageFullNameFromId(&bad, &len, buf) == ERROR_INVALID_PARAMETER); }
    len = 5;
    CHECK(PackageFullNameFromId(&id, &len, buf) == ERROR_INSUFFICIENT_BUFFER && len == wcslen(L"Microsoft.WindowsCalculator_10.0.0.0_x64__8wekyb3d8bbwe") + 1);
    len = 256;
    CHECK(PackageFullNameFromId(&id, &len, buf) == ERROR_SUCCESS);
    CHECK(!wcscmp(buf, L"Microsoft.WindowsCalculator_10.0.0.0_x64__8wekyb3d8bbwe"));   /* Windows' real publisher ID */
    CHECK(len == wcslen(buf) + 1);
    { PKG_ID r = id; r.publisher = NULL; r.publisherId = pid; r.resourceId = (WCHAR *)L"split.scale-100"; r.version = (PKG_VERSION){ 4, 3, 2, 1 };
      len = 256; CHECK(PackageFullNameFromId(&r, &len, buf) == ERROR_SUCCESS && !wcscmp(buf, L"Microsoft.WindowsCalculator_1.2.3.4_x64_split.scale-100_8wekyb3d8bbwe")); }
    (void)res;

    /* ---- PackageFamilyNameFromId ---- */
    len = 256;
    CHECK(PackageFamilyNameFromId(NULL, &len, buf) == ERROR_INVALID_PARAMETER);
    len = 0;
    CHECK(PackageFamilyNameFromId(&id, &len, NULL) == ERROR_INSUFFICIENT_BUFFER && len == wcslen(L"Microsoft.WindowsCalculator_8wekyb3d8bbwe") + 1);
    len = 256;
    CHECK(PackageFamilyNameFromId(&id, &len, buf) == ERROR_SUCCESS && !wcscmp(buf, L"Microsoft.WindowsCalculator_8wekyb3d8bbwe"));

    /* ---- PackageIdFromFullName ---- */
    {
        BYTE idbuf[512]; UINT32 n = sizeof idbuf;
        CHECK(PackageIdFromFullName(NULL, 0, &n, idbuf) == ERROR_INVALID_PARAMETER);
        CHECK(PackageIdFromFullName(L"no_underscores_enough", 0, &n, idbuf) == ERROR_INVALID_PARAMETER);
        CHECK(PackageIdFromFullName(L"Name_1.2.3_x64__8wekyb3d8bbwe", 0, &n, idbuf) == ERROR_INVALID_PARAMETER);    /* 3-part version */
        CHECK(PackageIdFromFullName(L"Name_1.2.3.4_sparc__8wekyb3d8bbwe", 0, &n, idbuf) == ERROR_INVALID_PARAMETER);
        CHECK(PackageIdFromFullName(L"Name_1.2.3.4_x64__8wekyb", 0, &n, idbuf) == ERROR_INVALID_PARAMETER);         /* short publisher ID */
        n = 4;
        CHECK(PackageIdFromFullName(L"Name_1.2.3.4_x86_res_8wekyb3d8bbwe", 0, &n, idbuf) == ERROR_INSUFFICIENT_BUFFER && n > sizeof(PKG_ID));
        n = sizeof idbuf;
        CHECK(PackageIdFromFullName(L"Name_1.2.3.4_x86_res_8wekyb3d8bbwe", 0, &n, idbuf) == ERROR_SUCCESS);
        PKG_ID *p = (PKG_ID *)idbuf;
        CHECK(p->processorArchitecture == 0 && p->version.Major == 1 && p->version.Minor == 2 && p->version.Build == 3 && p->version.Revision == 4);
        CHECK(!wcscmp(p->name, L"Name") && !wcscmp(p->resourceId, L"res") && !wcscmp(p->publisherId, L"8wekyb3d8bbwe") && !p->publisher);
        /* round trip */
        len = 256;
        CHECK(PackageFullNameFromId(p, &len, buf) == ERROR_SUCCESS && !wcscmp(buf, L"Name_1.2.3.4_x86_res_8wekyb3d8bbwe"));
    }

    /* ---- installed packages: GetPackagePathByFullName, GetPackagePath, GetPackagesByPackageFamily ---- */
    {
        const WCHAR *full = L"Titania.TestPkg_1.0.0.0_x64__8wekyb3d8bbwe";
        WCHAR key[600]; HKEY k;
        swprintf(key, 600, L"%ls\\%ls", REPO, full);
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, key);
        len = 256;
        CHECK(GetPackagePathByFullName(NULL, &len, buf) == ERROR_INVALID_PARAMETER);
        CHECK(GetPackagePathByFullName(L"not-a-full-name", &len, buf) == ERROR_INVALID_PARAMETER);
        CHECK(GetPackagePathByFullName(full, &len, buf) == ERROR_NOT_FOUND);                      /* not installed */
        CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, key, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == ERROR_SUCCESS);
        const WCHAR *dir = L"C:\\Program Files\\WindowsApps\\Titania.TestPkg";
        CHECK(RegSetValueExW(k, L"Path", 0, REG_SZ, (const BYTE *)dir, (DWORD)(wcslen(dir) + 1) * 2) == ERROR_SUCCESS);
        RegCloseKey(k);
        len = 3;
        CHECK(GetPackagePathByFullName(full, &len, buf) == ERROR_INSUFFICIENT_BUFFER && len == wcslen(dir) + 1);
        len = 256;
        CHECK(GetPackagePathByFullName(full, &len, buf) == ERROR_SUCCESS && !wcscmp(buf, dir));

        WCHAR tname[] = L"Titania.TestPkg";
        PKG_ID t = { 0, 9, { 0, 0, 0, 1 }, tname, NULL, NULL, pid };
        len = 256;
        CHECK(GetPackagePath(NULL, 0, &len, buf) == ERROR_INVALID_PARAMETER);
        CHECK(GetPackagePath(&t, 1, &len, buf) == ERROR_INVALID_PARAMETER);                       /* reserved != 0 */
        CHECK(GetPackagePath(&t, 0, NULL, buf) == ERROR_INVALID_PARAMETER);
        { PKG_ID other = t; other.version.Major = 2; len = 256; CHECK(GetPackagePath(&other, 0, &len, buf) == ERROR_NOT_FOUND); }
        len = 256;
        CHECK(GetPackagePath(&t, 0, &len, buf) == ERROR_SUCCESS && !wcscmp(buf, dir));

        UINT32 count = 0, chars = 0; WCHAR *names[4], nbuf[256];
        CHECK(GetPackagesByPackageFamily(NULL, &count, NULL, &chars, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(GetPackagesByPackageFamily(L"NoPublisher", &count, NULL, &chars, NULL) == ERROR_INVALID_PARAMETER);
        count = chars = 0;
        CHECK(GetPackagesByPackageFamily(L"Nobody.Here_8wekyb3d8bbwe", &count, NULL, &chars, NULL) == ERROR_SUCCESS && count == 0 && chars == 0);
        count = chars = 0;
        CHECK(GetPackagesByPackageFamily(L"Titania.TestPkg_8wekyb3d8bbwe", &count, NULL, &chars, NULL) == ERROR_INSUFFICIENT_BUFFER);
        CHECK(count == 1 && chars == wcslen(full) + 1);
        count = 4; chars = 256;
        CHECK(GetPackagesByPackageFamily(L"Titania.TestPkg_8wekyb3d8bbwe", &count, names, &chars, nbuf) == ERROR_SUCCESS);
        CHECK(count == 1 && !wcscmp(names[0], full));
        CHECK(RegDeleteKeyW(HKEY_LOCAL_MACHINE, key) == ERROR_SUCCESS);
    }

    /* ---- the current process has no package ---- */
    len = 256;
    CHECK(GetCurrentPackageId(NULL, buf) == ERROR_INVALID_PARAMETER);
    CHECK(GetCurrentPackageId(&len, buf) == APPMODEL_ERROR_NO_PACKAGE_);
    CHECK(GetCurrentPackageFullName(NULL, buf) == ERROR_INVALID_PARAMETER);
    CHECK(GetCurrentPackageFullName(&len, buf) == APPMODEL_ERROR_NO_PACKAGE_);
    CHECK(GetCurrentPackageFamilyName(NULL, buf) == ERROR_INVALID_PARAMETER);
    CHECK(GetCurrentPackageFamilyName(&len, buf) == APPMODEL_ERROR_NO_PACKAGE_);
    CHECK(GetCurrentPackagePath(NULL, buf) == ERROR_INVALID_PARAMETER);
    CHECK(GetCurrentPackagePath(&len, buf) == APPMODEL_ERROR_NO_PACKAGE_);
    { UINT32 c; len = 0;
      CHECK(GetCurrentPackageInfo(0, NULL, NULL, &c) == ERROR_INVALID_PARAMETER);
      CHECK(GetCurrentPackageInfo(0, &len, NULL, &c) == APPMODEL_ERROR_NO_PACKAGE_); }
    len = 256;
    CHECK(GetPackageFullName((HANDLE)(ULONG_PTR)0xdead0, &len, buf) == ERROR_INVALID_HANDLE);
    CHECK(GetPackageFullName(GetCurrentProcess(), NULL, buf) == ERROR_INVALID_PARAMETER);
    CHECK(GetPackageFullName(GetCurrentProcess(), &len, buf) == APPMODEL_ERROR_NO_PACKAGE_);
    CHECK(GetPackageFamilyName((HANDLE)(ULONG_PTR)0xdead0, &len, buf) == ERROR_INVALID_HANDLE);
    CHECK(GetPackageFamilyName(GetCurrentProcess(), &len, buf) == APPMODEL_ERROR_NO_PACKAGE_);
    SetLastError(0);
    CHECK(!LoadPackagedLibrary(L"kernel32.dll", 1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!LoadPackagedLibrary(L"kernel32.dll", 0) && GetLastError() == APPMODEL_ERROR_NO_PACKAGE_);

    /* ---- IsNativeVhdBoot ---- */
    { BOOL native = 7;
      SetLastError(0);
      CHECK(!IsNativeVhdBoot(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
      CHECK(IsNativeVhdBoot(&native) && native == FALSE); }

    /* ---- GetConsoleSelectionInfo ---- */
    { DWORD sel[4] = { 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff };
      SetLastError(0);
      CHECK(!GetConsoleSelectionInfo(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
      CHECK(GetConsoleSelectionInfo(sel) && sel[0] == 0 /* CONSOLE_NO_SELECTION */ && sel[1] == 0 && sel[2] == 0 && sel[3] == 0); }

    /* ---- GetFileVersionInfoByHandle ---- */
    {
        void *vi = NULL; DWORD vlen = 0;
        /* a file named like a builtin: version.dll answers with the builtin's synthesised version block */
        CreateDirectoryW(L"vbh", NULL);
        HANDLE f = CreateFileW(L"vbh\\kernel32.dll", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
        SetLastError(0);
        CHECK(!GetFileVersionInfoByHandle(0, f, NULL, &vlen) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        /* recorded: run22 q1440.byhandle.*.bad_handle */
        CHECK(!GetFileVersionInfoByHandle(0, (HANDLE)(ULONG_PTR)0xdead0, &vi, &vlen) && GetLastError() == ERROR_RESOURCE_DATA_NOT_FOUND && !vi && !vlen);
        CHECK(f != INVALID_HANDLE_VALUE && GetFileVersionInfoByHandle(0, f, &vi, &vlen) && vi && vlen > sizeof(VS_FIXEDFILEINFO));
        VS_FIXEDFILEINFO *ffi = NULL; UINT n = 0;
        CHECK(VerQueryValueW(vi, L"\\", (void **)&ffi, &n) && ffi && ffi->dwSignature == 0xFEEF04BD);
        CloseHandle(f);
        LocalFree(vi);
        DeleteFileW(L"vbh\\kernel32.dll"); RemoveDirectoryW(L"vbh");
    }

    /* ---- SetupDiGetDeviceInterfaceAlias ---- */
    {
        SP_DEVICE_INTERFACE_DATA a = { sizeof a }, b = { sizeof b };
        GUID g = { 0 };
        SetLastError(0);
        CHECK(!SetupDiGetDeviceInterfaceAlias(INVALID_HANDLE_VALUE, &a, &g, &b) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        CHECK(!SetupDiGetDeviceInterfaceAlias((HANDLE)(ULONG_PTR)0x1234, NULL, &g, &b) && GetLastError() == ERROR_INVALID_PARAMETER);
    }

    /* the other policies of a desktop app (topic 251; Win11 26100 exports all AppPolicyGet* from kernel32 -> kernelbase) */
    {
        typedef LONG (WINAPI *Policy_t)(HANDLE, int *);
        static const struct { const char *name; BOOL k32; } pol[] = {
            { "AppPolicyGetMediaFoundationCodecLoading", TRUE }, { "AppPolicyGetCreateFileAccess", TRUE }, { "AppPolicyGetLifecycleManagement", TRUE } };
        for (int i = 0; i < 3; i++) {
            Policy_t f = (Policy_t)fn("kernelbase.dll", pol[i].name);
            void *k = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), pol[i].name);
            if (pol[i].k32 ? !k : k != NULL) { printf("FAIL kernel32!%s export\n", pol[i].name); fails++; }
            if (!f) continue;
            HANDLE toks[] = { (HANDLE)(LONG_PTR)-6, (HANDLE)(LONG_PTR)-4 };
            for (int t = 0; t < 2; t++) {
                int v = 0x7fffffff;
                if (f(toks[t], &v) != ERROR_SUCCESS || v != 0) { printf("FAIL %s token %d: %d\n", pol[i].name, t, v); fails++; }
            }
            { int v = 0x7fffffff; CHECK(f(NULL, &v) == ERROR_INVALID_PARAMETER && v == 0x7fffffff); }
            CHECK(f(NULL, NULL) == ERROR_INVALID_PARAMETER);
        }
    }
    /* GetCurrentApplicationUserModelId: an unpackaged process has none */
    {
        Current_t GetCurrentApplicationUserModelId = (Current_t)fn("kernel32.dll", "GetCurrentApplicationUserModelId");
        if (GetCurrentApplicationUserModelId) {
            CHECK(fn("kernelbase.dll", "GetCurrentApplicationUserModelId") != NULL);
            len = 256; buf[0] = 'x';
            CHECK(GetCurrentApplicationUserModelId(&len, buf) == 15703 /* APPMODEL_ERROR_NO_APPLICATION */ && buf[0] == 'x');
            len = 0;
            CHECK(GetCurrentApplicationUserModelId(&len, NULL) == 15703);
            CHECK(GetCurrentApplicationUserModelId(NULL, buf) == ERROR_INVALID_PARAMETER);
            len = 5;
            CHECK(GetCurrentApplicationUserModelId(&len, NULL) == ERROR_INVALID_PARAMETER);
        }
    }
    /* AppPolicyGetClrCompat (kernel32 forwards to kernelbase on Win11 26100): a desktop app is ClassicDesktop (1) */
    {
        typedef LONG (WINAPI *ClrCompat_t)(HANDLE, int *);
        ClrCompat_t AppPolicyGetClrCompat = (ClrCompat_t)fn("kernelbase.dll", "AppPolicyGetClrCompat");
        CHECK(GetProcAddress(GetModuleHandleA("kernel32.dll"), "AppPolicyGetClrCompat") != NULL);
        if (AppPolicyGetClrCompat) {
            int v = -1;
            CHECK(AppPolicyGetClrCompat((HANDLE)(LONG_PTR)-6 /* GetCurrentThreadEffectiveToken */, &v) == ERROR_SUCCESS && v == 1);
            v = -1;
            CHECK(AppPolicyGetClrCompat(NULL, &v) == ERROR_INVALID_PARAMETER && v == -1);
            HANDLE tok = NULL;
            CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok));
            v = 0x7fffffff;
            CHECK(AppPolicyGetClrCompat(tok, &v) == ERROR_SUCCESS && v == 1);
            CloseHandle(tok);
            CHECK(AppPolicyGetClrCompat(NULL, NULL) == ERROR_INVALID_PARAMETER);
        }
    }

    if (!fails) printf("APPMODEL OK\n");
    return fails;
}
