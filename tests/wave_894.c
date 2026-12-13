/* Wave 894 regression test:
 *  1. All advertised on-disk driver stubs (WMI, SCM, SystemModuleInformation, DxDiag) exist in
 *     System32\drivers\ and SysWOW64\drivers\ as valid PE32+ native images with CheckSum and zero fingerprint leaks.
 *  2. All advertised System32\ kernel & service stubs (ntoskrnl.exe, hal.dll, kd.dll, ci.dll, CLFS.SYS,
 *     win32k*.sys, spoolsv.exe, userinit.exe) exist in System32\ (Sysnative\ on i386), not SysWOW64\,
 *     with exact DLL/Subsystem/CheckSum attributes and never mapped as user-mode DLLs via LoadLibraryW.
 *  3. Cross-check every NtQuerySystemInformation(11) module and SCM SERVICE_DRIVER + Spooler binary exists on disk.
 */
#include <windows.h>
#include <winsvc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef NTSTATUS_ (WINAPI *pNtQuerySystemInformation_t)(int, void *, ULONG, ULONG *);

typedef struct {
    void *Section;
    void *MappedBase;
    void *ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    char FullPathName[256];
} RTL_PROCESS_MODULE_INFO_T;

typedef struct {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFO_T Modules[1];
} RTL_PROCESS_MODULES_T;

static int mem_has_ci(const BYTE *buf, size_t len, const char *needle)
{
    size_t nlen = strlen(needle);
    if (!nlen || len < nlen) return 0;
    for (size_t i = 0; i <= len - nlen; i++) {
        size_t j = 0;
        while (j < nlen && tolower((unsigned char)buf[i + j]) == tolower((unsigned char)needle[j])) j++;
        if (j == nlen) return 1;
    }
    if (len >= nlen * 2) {
        for (size_t i = 0; i <= len - nlen * 2; i++) {
            size_t j = 0;
            while (j < nlen && buf[i + j * 2 + 1] == 0 &&
                   tolower((unsigned char)buf[i + j * 2]) == tolower((unsigned char)needle[j])) j++;
            if (j == nlen) return 1;
        }
    }
    return 0;
}

static void check_pe_stub(const WCHAR *path, int expect_dll, int expect_native, int check_load_blocked)
{
    DWORD attr = GetFileAttributesW(path);
    CHECK(attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY),
          "GetFileAttributesW(%ls) failed err=%lu", path, GetLastError());

    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(%ls) failed err=%lu", path, GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;

    DWORD fsize = GetFileSize(hf, NULL);
    CHECK(fsize >= 0x600 && fsize != INVALID_FILE_SIZE, "%ls unexpected size %lu", path, fsize);
    BYTE *raw = (BYTE *)malloc(fsize);
    DWORD rd = 0;
    CHECK(raw && ReadFile(hf, raw, fsize, &rd, NULL) && rd == fsize, "ReadFile(%ls) failed", path);
    CloseHandle(hf);

    if (raw && rd == fsize) {
        CHECK(raw[0] == 'M' && raw[1] == 'Z', "%ls bad MZ", path);
        DWORD pe = *(const DWORD *)(raw + 0x3C);
        CHECK(pe >= 0x40 && pe + 0x108 <= fsize && memcmp(raw + pe, "PE\0\0", 4) == 0, "%ls bad PE sig", path);
        if (pe + 0x108 <= fsize) {
            const IMAGE_FILE_HEADER *fh = (const IMAGE_FILE_HEADER *)(raw + pe + 4);
            const BYTE *oh = raw + pe + 24;
            CHECK(fh->Machine == 0x8664, "%ls Machine=%#x want 0x8664", path, fh->Machine);
            CHECK(fh->NumberOfSections >= 1, "%ls has 0 sections", path);
            if (expect_dll) CHECK((fh->Characteristics & IMAGE_FILE_DLL) != 0, "%ls missing DLL flag", path);
            else            CHECK((fh->Characteristics & IMAGE_FILE_DLL) == 0, "%ls unexpected DLL flag", path);
            CHECK(*(const WORD *)oh == 0x20B, "%ls Magic=%#x want 0x20B", path, *(const WORD *)oh);
            DWORD checksum = *(const DWORD *)(oh + 64);
            WORD  subsys   = *(const WORD  *)(oh + 68);
            if (expect_native) {
                CHECK(subsys == 1, "%ls Subsystem=%u want 1 (NATIVE)", path, subsys);
                CHECK(checksum != 0, "%ls CheckSum is 0", path);
            } else {
                CHECK(subsys == 2, "%ls Subsystem=%u want 2 (GUI)", path, subsys);
            }
        }
        CHECK(!mem_has_ci(raw, fsize, "titania"), "%ls leaked 'titania'", path);
        CHECK(!mem_has_ci(raw, fsize, "linux"),   "%ls leaked 'linux'", path);
        CHECK(!mem_has_ci(raw, fsize, "wine"),    "%ls leaked 'wine'", path);
    }
    free(raw);

    if (check_load_blocked) {
        HMODULE bad = LoadLibraryW(path);
        CHECK(bad == NULL, "LoadLibraryW(%ls) unexpectedly succeeded (%p)", path, (void *)bad);
        if (bad) FreeLibrary(bad);
    }

    HMODULE df = LoadLibraryExW(path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(df != NULL, "LoadLibraryExW(%ls, LOAD_LIBRARY_AS_DATAFILE) failed err=%lu", path, GetLastError());
    if (df) CHECK(FreeLibrary(df), "FreeLibrary(datafile %ls) failed", path);
}

static void test_driver_stubs(void)
{
    static const WCHAR *drivers[] = {
        L"ACPI.sys", L"afd.sys", L"BasicDisplay.sys", L"cng.sys", L"disk.sys", L"dxgkrnl.sys",
        L"fltmgr.sys", L"hdaudio.sys", L"kbdhid.sys", L"mouhid.sys", L"ndis.sys", L"ntfs.sys",
        L"null.sys", L"partmgr.sys", L"pci.sys", L"tcpip.sys", L"volmgr.sys", L"Wdf01000.sys",
    };
    WCHAR path[MAX_PATH];
    for (size_t i = 0; i < sizeof drivers / sizeof drivers[0]; i++) {
        swprintf(path, MAX_PATH, L"C:\\Windows\\System32\\drivers\\%ls", drivers[i]);
        check_pe_stub(path, 0, 1, 1);
#ifdef _WIN64
        swprintf(path, MAX_PATH, L"C:\\Windows\\SysWOW64\\drivers\\%ls", drivers[i]);
        check_pe_stub(path, 0, 1, 1);
#else
        swprintf(path, MAX_PATH, L"C:\\Windows\\Sysnative\\drivers\\%ls", drivers[i]);
        check_pe_stub(path, 0, 1, 1);
#endif
    }
}

static void test_kernel_and_service_stubs(void)
{
    static const struct { const WCHAR *name; int dll; int native; } stubs[] = {
        { L"ntoskrnl.exe",  0, 1 },
        { L"hal.dll",       1, 1 },
        { L"kd.dll",        1, 1 },
        { L"ci.dll",        1, 1 },
        { L"CLFS.SYS",      0, 1 },
        { L"win32k.sys",    0, 1 },
        { L"win32kbase.sys", 0, 1 },
        { L"win32kfull.sys", 0, 1 },
        { L"spoolsv.exe",   0, 0 },
        { L"userinit.exe",  0, 0 },
    };
    WCHAR path[MAX_PATH];
    for (size_t i = 0; i < sizeof stubs / sizeof stubs[0]; i++) {
#ifdef _WIN64
        swprintf(path, MAX_PATH, L"C:\\Windows\\System32\\%ls", stubs[i].name);
#else
        swprintf(path, MAX_PATH, L"C:\\Windows\\Sysnative\\%ls", stubs[i].name);
#endif
        check_pe_stub(path, stubs[i].dll, stubs[i].native, 1);

        swprintf(path, MAX_PATH, L"C:\\Windows\\SysWOW64\\%ls", stubs[i].name);
        CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES,
              "%ls should not exist in SysWOW64", stubs[i].name);
    }
}

static void test_inventory_sync(void)
{
    /* 1. Every module in NtQuerySystemInformation(11, SystemModuleInformation) exists on disk */
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtQuerySystemInformation_t pQsi = (pNtQuerySystemInformation_t)(void *)GetProcAddress(nt, "NtQuerySystemInformation");
    CHECK(pQsi != NULL, "missing NtQuerySystemInformation");
    if (pQsi) {
        ULONG need = 0;
        NTSTATUS_ st = pQsi(11, NULL, 0, &need);
        CHECK(st == (NTSTATUS_)0xC0000004 && need > 0, "QSI(11) size query st=%#lx need=%lu", (unsigned long)st, need);
        if (need > 0) {
            RTL_PROCESS_MODULES_T *mods = (RTL_PROCESS_MODULES_T *)calloc(1, need);
            ULONG ret = 0;
            CHECK(mods && pQsi(11, mods, need, &ret) == 0, "QSI(11) full query failed");
            if (mods) {
                CHECK(mods->NumberOfModules >= 20, "QSI(11) NumberOfModules=%lu", mods->NumberOfModules);
                for (ULONG i = 0; i < mods->NumberOfModules; i++) {
                    const char *fp = mods->Modules[i].FullPathName;
                    CHECK(!_strnicmp(fp, "\\SystemRoot\\", 12), "unexpected module path '%s'", fp);
                    if (!_strnicmp(fp, "\\SystemRoot\\", 12)) {
                        const char *rel = fp + 12;
                        WCHAR wpath[MAX_PATH];
#ifndef _WIN64
                        if (!_strnicmp(rel, "system32\\", 9))
                            swprintf(wpath, MAX_PATH, L"C:\\Windows\\Sysnative\\%hs", rel + 9);
                        else
#endif
                            swprintf(wpath, MAX_PATH, L"C:\\Windows\\%hs", rel);
                        DWORD a = GetFileAttributesW(wpath);
                        CHECK(a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY),
                              "QSI(11) module '%s' missing on disk (%ls) err=%lu", fp, wpath, GetLastError());
                    }
                }
                free(mods);
            }
        }
    }

    /* 2. Every SCM SERVICE_DRIVER binary + Spooler binary exists on disk */
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT);
    CHECK(scm != NULL, "OpenSCManagerW failed err=%lu", GetLastError());
    if (scm) {
        DWORD needed = 0, count = 0, resume = 0;
        EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL,
                              NULL, 0, &needed, &count, &resume, NULL);
        CHECK(needed > 0, "EnumServicesStatusExW(SERVICE_DRIVER) needed=0");
        if (needed > 0) {
            BYTE *buf = (BYTE *)calloc(1, needed);
            CHECK(buf && EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL,
                                               buf, needed, &needed, &count, &resume, NULL),
                  "EnumServicesStatusExW(SERVICE_DRIVER) failed err=%lu", GetLastError());
            if (buf) {
                ENUM_SERVICE_STATUS_PROCESSW *svcs = (ENUM_SERVICE_STATUS_PROCESSW *)buf;
                CHECK(count >= 7, "SCM driver count=%lu", count);
                for (DWORD i = 0; i < count; i++) {
                    SC_HANDLE s = OpenServiceW(scm, svcs[i].lpServiceName, SERVICE_QUERY_CONFIG);
                    CHECK(s != NULL, "OpenServiceW(%ls) failed", svcs[i].lpServiceName);
                    if (s) {
                        BYTE cbuf[2048];
                        DWORD cneed = 0;
                        if (QueryServiceConfigW(s, (QUERY_SERVICE_CONFIGW *)cbuf, sizeof cbuf, &cneed)) {
                            const WCHAR *bp = ((QUERY_SERVICE_CONFIGW *)cbuf)->lpBinaryPathName;
                            WCHAR wpath[MAX_PATH];
                            if (!_wcsnicmp(bp, L"System32\\", 9))
                                swprintf(wpath, MAX_PATH, L"C:\\Windows\\%ls", bp);
                            else
                                swprintf(wpath, MAX_PATH, L"%ls", bp);
                            DWORD a = GetFileAttributesW(wpath);
                            CHECK(a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY),
                                  "SCM driver %ls binary '%ls' missing (%ls)", svcs[i].lpServiceName, bp, wpath);
                        }
                        CloseServiceHandle(s);
                    }
                }
                free(buf);
            }
        }
        SC_HANDLE sp = OpenServiceW(scm, L"Spooler", SERVICE_QUERY_CONFIG);
        CHECK(sp != NULL, "OpenServiceW(Spooler) failed");
        if (sp) {
            BYTE cbuf[2048];
            DWORD cneed = 0;
            CHECK(QueryServiceConfigW(sp, (QUERY_SERVICE_CONFIGW *)cbuf, sizeof cbuf, &cneed),
                  "QueryServiceConfigW(Spooler) failed");
            const WCHAR *bp = ((QUERY_SERVICE_CONFIGW *)cbuf)->lpBinaryPathName;
            WCHAR wpath[MAX_PATH];
#ifndef _WIN64
            if (!_wcsnicmp(bp, L"C:\\windows\\System32\\", 20))
                swprintf(wpath, MAX_PATH, L"C:\\Windows\\Sysnative\\%ls", bp + 20);
            else
#endif
                swprintf(wpath, MAX_PATH, L"%ls", bp);
            DWORD a = GetFileAttributesW(wpath);
            CHECK(a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY),
                  "Spooler binary '%ls' missing (%ls)", bp, wpath);
            CloseServiceHandle(sp);
        }
        CloseServiceHandle(scm);
    }
}

int main(void)
{
    test_driver_stubs();
    test_kernel_and_service_stubs();
    test_inventory_sync();

    if (g_fail) {
        fprintf(stderr, "WAVE_894 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_894 OK\n");
    return 0;
}
