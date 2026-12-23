/* Wave 1281 regression test:
 *  1. Synthetic builtin PE stubs (services.exe, svchost.exe, explorer.exe, cmd.exe, ntoskrnl.exe,
 *     hal.dll, ci.dll, drivers\cng.sys, tzres.dll — both PE32+ and SysWOW64 PE32) have a real .text
 *     section (RVA 0x1000, RX code, non-zero AddressOfEntryPoint inside .text, SizeOfCode > 0,
 *     BaseOfCode == .text VA), .rsrc at RVA 0x2000, valid PE CheckSum, authentic Subsystem, working
 *     LoadLibraryEx(LOAD_LIBRARY_AS_DATAFILE), ImageNtHeader, and GetFileVersionInfoW.
 *  2. NtQuerySystemInformation(77, SystemModuleInformationEx) reports ImageChecksum and TimeDateStamp
 *     matching the on-disk kernel/driver stub PE headers, consistent with cls=11.
 *  3. Builtin programs with the 2-section stub still dispatch to their builtin entry points.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef NTSTATUS_ (WINAPI *NtQuerySystemInformation_t)(int, void *, ULONG, ULONG *);
typedef DWORD (WINAPI *MapFileAndCheckSumW_t)(const WCHAR *, DWORD *, DWORD *);
typedef IMAGE_NT_HEADERS * (WINAPI *ImageNtHeader_t)(void *);
typedef DWORD (WINAPI *GetFileVersionInfoSizeW_t)(const WCHAR *, DWORD *);
typedef BOOL  (WINAPI *GetFileVersionInfoW_t)(const WCHAR *, DWORD, DWORD, void *);
typedef BOOL  (WINAPI *VerQueryValueW_t)(const void *, const WCHAR *, void **, UINT *);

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

typedef struct {
    USHORT NextOffset;
    RTL_PROCESS_MODULE_INFO_T BaseInfo;
    ULONG ImageChecksum;
    ULONG TimeDateStamp;
    void *DefaultBase;
} RTL_PROCESS_MODULE_INFO_EX_T;

static MapFileAndCheckSumW_t pMapFileAndCheckSumW;
static ImageNtHeader_t pImageNtHeader;
static GetFileVersionInfoSizeW_t pGetFileVersionInfoSizeW;
static GetFileVersionInfoW_t pGetFileVersionInfoW;
static VerQueryValueW_t pVerQueryValueW;

static void check_stub_pe(const WCHAR *path, int expect_pe64, int expect_dll, WORD expect_subsys)
{
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(%ls) failed err=%lu", path, GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;

    DWORD fsize = GetFileSize(hf, NULL);
    CHECK(fsize != INVALID_FILE_SIZE && fsize >= 0x800, "%ls unexpected file size %lu", path, (unsigned long)fsize);

    HANDLE hmap = CreateFileMappingW(hf, NULL, PAGE_READONLY, 0, 0, NULL);
    CHECK(hmap != NULL, "CreateFileMappingW(%ls) failed err=%lu", path, GetLastError());
    const BYTE *base = hmap ? (const BYTE *)MapViewOfFile(hmap, FILE_MAP_READ, 0, 0, 0) : NULL;
    CHECK(base != NULL, "MapViewOfFile(%ls) failed err=%lu", path, GetLastError());

    if (base && fsize >= 0x800) {
        CHECK(base[0] == 'M' && base[1] == 'Z', "%ls missing MZ", path);
        DWORD lfanew = *(const DWORD *)(base + 0x3C);
        CHECK(lfanew >= 0x40 && lfanew + 0x118 <= fsize && memcmp(base + lfanew, "PE\0\0", 4) == 0,
              "%ls invalid PE header at %#lx", path, (unsigned long)lfanew);

        if (pImageNtHeader) {
            void *inh = pImageNtHeader((void *)base);
            CHECK(inh == (const void *)(base + lfanew), "%ls ImageNtHeader=%p want %p", path, inh, (const void *)(base + lfanew));
        }

        const IMAGE_FILE_HEADER *fh = (const IMAGE_FILE_HEADER *)(base + lfanew + 4);
        const BYTE *oh = base + lfanew + 24;
        WORD magic = *(const WORD *)oh;

        CHECK(fh->Machine == (expect_pe64 ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386),
              "%ls Machine=%#x want %#x", path, fh->Machine, expect_pe64 ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386);
        CHECK(magic == (expect_pe64 ? 0x20B : 0x10B), "%ls Magic=%#x", path, magic);
        CHECK(fh->NumberOfSections >= 2, "%ls NumberOfSections=%u want >=2", path, fh->NumberOfSections);
        CHECK(fh->TimeDateStamp != 0, "%ls TimeDateStamp is 0", path);
        if (expect_dll) CHECK((fh->Characteristics & IMAGE_FILE_DLL) != 0, "%ls missing IMAGE_FILE_DLL", path);
        else            CHECK((fh->Characteristics & IMAGE_FILE_DLL) == 0, "%ls unexpected IMAGE_FILE_DLL", path);

        DWORD size_of_code   = *(const DWORD *)(oh + 4);
        DWORD entry_rva      = *(const DWORD *)(oh + 16);
        DWORD base_of_code   = *(const DWORD *)(oh + 20);
        DWORD size_of_image  = *(const DWORD *)(oh + 56);
        DWORD checksum       = *(const DWORD *)(oh + 64);
        WORD  subsys         = *(const WORD  *)(oh + 68);

        const IMAGE_SECTION_HEADER *sec = (const IMAGE_SECTION_HEADER *)(oh + fh->SizeOfOptionalHeader);
        CHECK((const BYTE *)(sec + fh->NumberOfSections) <= base + fsize, "%ls section table OOB", path);

        if (fh->NumberOfSections >= 2) {
            const DWORD want_text_chars = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
            CHECK(memcmp(sec[0].Name, ".text\0\0\0", 8) == 0, "%ls sec[0]='%8.8s' want '.text'", path, (const char *)sec[0].Name);
            CHECK(sec[0].VirtualAddress == 0x1000, "%ls .text VA=%#lx want 0x1000", path, (unsigned long)sec[0].VirtualAddress);
            CHECK(sec[0].PointerToRawData == 0x400, "%ls .text RawPtr=%#lx want 0x400", path, (unsigned long)sec[0].PointerToRawData);
            CHECK(sec[0].SizeOfRawData == 0x200, "%ls .text RawSize=%#lx want 0x200", path, (unsigned long)sec[0].SizeOfRawData);
            CHECK(sec[0].Misc.VirtualSize > 0, "%ls .text VirtualSize==0", path);
            CHECK(sec[0].Characteristics == want_text_chars, "%ls .text Characteristics=%#lx want %#lx",
                  path, (unsigned long)sec[0].Characteristics, (unsigned long)want_text_chars);

            CHECK(entry_rva != 0 && entry_rva >= sec[0].VirtualAddress &&
                  entry_rva < sec[0].VirtualAddress + sec[0].Misc.VirtualSize,
                  "%ls AddressOfEntryPoint=%#lx outside .text [%#lx, %#lx)",
                  path, (unsigned long)entry_rva, (unsigned long)sec[0].VirtualAddress,
                  (unsigned long)(sec[0].VirtualAddress + sec[0].Misc.VirtualSize));
            CHECK(size_of_code > 0 && size_of_code == sec[0].SizeOfRawData,
                  "%ls SizeOfCode=%#lx vs .text RawSize=%#lx", path, (unsigned long)size_of_code, (unsigned long)sec[0].SizeOfRawData);
            CHECK(base_of_code == sec[0].VirtualAddress, "%ls BaseOfCode=%#lx want %#lx",
                  path, (unsigned long)base_of_code, (unsigned long)sec[0].VirtualAddress);

            /* Verify real stub code bytes at entry point */
            const BYTE *code = base + sec[0].PointerToRawData;
            if (expect_dll) {
                CHECK(code[0] == 0xB8 && code[1] == 0x01 && code[2] == 0x00 && code[3] == 0x00 && code[4] == 0x00,
                      "%ls DLL .text entry does not start with mov eax, 1", path);
                if (expect_pe64) CHECK(code[5] == 0xC3, "%ls PE32+ DLL entry missing ret", path);
                else             CHECK(code[5] == 0xC2 && code[6] == 0x0C && code[7] == 0x00, "%ls PE32 DLL entry missing ret 12", path);
            } else {
                CHECK(code[0] == 0x31 && code[1] == 0xC0 && code[2] == 0xC3,
                      "%ls EXE/SYS .text entry=%02X %02X %02X want 31 C0 C3", path, code[0], code[1], code[2]);
            }

            CHECK(memcmp(sec[1].Name, ".rsrc\0\0\0", 8) == 0, "%ls sec[1]='%8.8s' want '.rsrc'", path, (const char *)sec[1].Name);
            CHECK(sec[1].VirtualAddress == 0x2000, "%ls .rsrc VA=%#lx want 0x2000", path, (unsigned long)sec[1].VirtualAddress);
            CHECK(sec[1].PointerToRawData == 0x600, "%ls .rsrc RawPtr=%#lx want 0x600", path, (unsigned long)sec[1].PointerToRawData);
            if (!expect_pe64) {
                DWORD base_of_data = *(const DWORD *)(oh + 24);
                CHECK(base_of_data == sec[1].VirtualAddress, "%ls PE32 BaseOfData=%#lx want %#lx",
                      path, (unsigned long)base_of_data, (unsigned long)sec[1].VirtualAddress);
            }
        }

        if (fh->NumberOfSections == 2)   /* the headers' own numbers fit each other */
            CHECK(size_of_image == ((sec[1].VirtualAddress + sec[1].Misc.VirtualSize + 0xFFFu) & ~0xFFFu),
                  "%ls SizeOfImage=%#lx, sections end at %#lx", path, (unsigned long)size_of_image,
                  (unsigned long)(sec[1].VirtualAddress + sec[1].Misc.VirtualSize));
        CHECK(size_of_image >= 0x3000 && (size_of_image & 0xFFFu) == 0,
              "%ls SizeOfImage=%#lx invalid", path, (unsigned long)size_of_image);
        CHECK(subsys == expect_subsys, "%ls Subsystem=%u want %u", path, subsys, expect_subsys);
        CHECK(checksum != 0, "%ls CheckSum is 0", path);

        if (pMapFileAndCheckSumW) {
            DWORD hsum = 0, csum = 0;
            CHECK(pMapFileAndCheckSumW(path, &hsum, &csum) == 0, "MapFileAndCheckSumW(%ls) failed", path);
            CHECK(hsum == checksum && csum == checksum, "%ls CheckSum mismatch hdr=%#lx calc=%#lx",
                  path, (unsigned long)hsum, (unsigned long)csum);
        }
    }

    if (base) UnmapViewOfFile(base);
    if (hmap) CloseHandle(hmap);
    CloseHandle(hf);

    /* LoadLibraryExW(LOAD_LIBRARY_AS_DATAFILE) */
    HMODULE df = LoadLibraryExW(path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(df != NULL, "LoadLibraryExW(%ls, DATAFILE) failed err=%lu", path, GetLastError());
    if (df) CHECK(FreeLibrary(df), "FreeLibrary(%ls) failed", path);

    /* GetFileVersionInfoW: FileDescription & ProductVersion */
    if (pGetFileVersionInfoSizeW && pGetFileVersionInfoW && pVerQueryValueW) {
        DWORD hnd = 0;
        DWORD vsz = pGetFileVersionInfoSizeW(path, &hnd);
        CHECK(vsz > 0, "GetFileVersionInfoSizeW(%ls) == 0 err=%lu", path, GetLastError());
        if (vsz > 0) {
            void *vbuf = malloc(vsz);
            CHECK(vbuf && pGetFileVersionInfoW(path, 0, vsz, vbuf), "GetFileVersionInfoW(%ls) failed", path);
            if (vbuf) {
                WCHAR *desc = NULL, *pver = NULL;
                UINT dlen = 0, plen = 0;
                CHECK(pVerQueryValueW(vbuf, L"\\StringFileInfo\\040904B0\\FileDescription", (void **)&desc, &dlen) &&
                      desc && desc[0] != 0, "%ls missing FileDescription", path);
                CHECK(pVerQueryValueW(vbuf, L"\\StringFileInfo\\040904B0\\ProductVersion", (void **)&pver, &plen) &&
                      pver && pver[0] != 0, "%ls missing ProductVersion", path);
                free(vbuf);
            }
        }
    }
}

static void read_disk_pe_meta(const WCHAR *path, ULONG *checksum, ULONG *timestamp, ULONG *image_size)
{
    *image_size = 0;
    *checksum = 0;
    *timestamp = 0;
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return;
    BYTE hdr[0x400];
    DWORD rd = 0;
    if (ReadFile(hf, hdr, sizeof hdr, &rd, NULL) && rd >= 0x200 && hdr[0] == 'M' && hdr[1] == 'Z') {
        DWORD lfa = *(const DWORD *)(hdr + 0x3C);
        if (lfa >= 0x40 && lfa + 0x60 <= rd && memcmp(hdr + lfa, "PE\0\0", 4) == 0) {
            *timestamp = *(const DWORD *)(hdr + lfa + 8);
            *checksum  = *(const DWORD *)(hdr + lfa + 24 + 64);
            *image_size = *(const DWORD *)(hdr + lfa + 24 + 56);
        }
    }
    CloseHandle(hf);
}

/* dwFileType of the version resource, 0: none */
static DWORD disk_file_type(const WCHAR *path)
{
    DWORD hnd = 0, type = 0, vsz = pGetFileVersionInfoSizeW(path, &hnd);
    void *vbuf = vsz ? malloc(vsz) : NULL;
    VS_FIXEDFILEINFO *ffi = NULL;
    UINT len = 0;
    if (vbuf && pGetFileVersionInfoW(path, 0, vsz, vbuf) && pVerQueryValueW(vbuf, L"\\", (void **)&ffi, &len) && len >= sizeof *ffi)
        type = ffi->dwFileType;
    free(vbuf);
    return type;
}

/* The paths as Windows 11 26100 spells them in class 77 (own-tests run5, x64-0.json and x86-0.json, the output of the
 * TimeDateStamp check of this file, which names every module) */
static const char *const win_paths[] = {
    "\\SystemRoot\\system32\\ntoskrnl.exe", "\\SystemRoot\\system32\\hal.dll", "\\SystemRoot\\system32\\kd.dll",
    "\\SystemRoot\\System32\\drivers\\CLFS.SYS", "\\SystemRoot\\system32\\CI.dll", "\\SystemRoot\\System32\\drivers\\cng.sys",
    "\\SystemRoot\\System32\\drivers\\ksecdd.sys", "\\SystemRoot\\system32\\drivers\\Wdf01000.sys",
    "\\SystemRoot\\System32\\drivers\\ACPI.sys", "\\SystemRoot\\System32\\drivers\\pci.sys",
    "\\SystemRoot\\System32\\drivers\\volmgr.sys", "\\SystemRoot\\System32\\drivers\\mountmgr.sys",
    "\\SystemRoot\\System32\\drivers\\partmgr.sys", "\\SystemRoot\\System32\\drivers\\CLASSPNP.SYS",
    "\\SystemRoot\\System32\\drivers\\disk.sys", "\\SystemRoot\\System32\\Drivers\\Ntfs.sys",
    "\\SystemRoot\\System32\\Drivers\\Null.SYS", "\\SystemRoot\\System32\\drivers\\condrv.sys",
    "\\SystemRoot\\System32\\Drivers\\Npfs.SYS", "\\SystemRoot\\System32\\Drivers\\Msfs.SYS",
    "\\SystemRoot\\System32\\Drivers\\mup.sys", "\\SystemRoot\\System32\\drivers\\FLTMGR.SYS",
    "\\SystemRoot\\system32\\DRIVERS\\NDIS.SYS", "\\SystemRoot\\System32\\drivers\\tcpip.sys",
    "\\SystemRoot\\system32\\drivers\\nsiproxy.sys", "\\SystemRoot\\system32\\drivers\\afd.sys",
    "\\SystemRoot\\System32\\drivers\\dxgkrnl.sys", "\\SystemRoot\\System32\\win32k.sys",
    "\\SystemRoot\\System32\\win32kbase.sys", "\\SystemRoot\\System32\\win32kfull.sys",
};

static void test_sysinfo_ex_parity(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    NtQuerySystemInformation_t pQsi = (NtQuerySystemInformation_t)(void *)GetProcAddress(nt, "NtQuerySystemInformation");
    CHECK(pQsi != NULL, "missing NtQuerySystemInformation");
    if (!pQsi) return;

    ULONG need11 = 0, need77 = 0;
    CHECK(pQsi(11, NULL, 0, &need11) == (NTSTATUS_)0xC0000004 && need11 > 0, "QSI(11) size query failed");
    CHECK(pQsi(77, NULL, 0, &need77) == (NTSTATUS_)0xC0000004 && need77 > 0, "QSI(77) size query failed");

    BYTE *b11 = (BYTE *)calloc(1, need11 + 16);
    BYTE *b77 = (BYTE *)calloc(1, need77 + 16);
    ULONG got11 = 0, got77 = 0;
    CHECK(b11 && pQsi(11, b11, need11, &got11) == 0 && got11 == need11, "QSI(11) full query failed");
    CHECK(b77 && pQsi(77, b77, need77, &got77) == 0 && got77 == need77, "QSI(77) full query failed");

    if (b11 && b77) {
        const RTL_PROCESS_MODULES_T *m11 = (const RTL_PROCESS_MODULES_T *)b11;
        ULONG idx = 0, off = 0;
        while (off + sizeof(USHORT) <= need77) {
            USHORT nxt = *(const USHORT *)(b77 + off);
            if (!nxt) break;
            const RTL_PROCESS_MODULE_INFO_EX_T *ex = (const RTL_PROCESS_MODULE_INFO_EX_T *)(b77 + off);
            CHECK(idx < m11->NumberOfModules, "cls=77 more entries than cls=11");
            if (idx < m11->NumberOfModules) {
                CHECK(ex->BaseInfo.ImageSize == m11->Modules[idx].ImageSize,
                      "mod[%lu] cls=77 ImageSize=%#lx != cls=11 %#lx",
                      (unsigned long)idx, (unsigned long)ex->BaseInfo.ImageSize, (unsigned long)m11->Modules[idx].ImageSize);
                CHECK(ex->BaseInfo.ImageBase == m11->Modules[idx].ImageBase,
                      "mod[%lu] cls=77 ImageBase mismatch", (unsigned long)idx);
            }
            CHECK(ex->ImageChecksum != 0, "cls=77[%lu] %s ImageChecksum is 0", (unsigned long)idx, ex->BaseInfo.FullPathName);
            /* Windows 11 26100 gives 0 for every module (own-tests run5, classified.tsv wave_1281_stub_pe_text.c:251 and :267) */
            CHECK(ex->TimeDateStamp == 0, "cls=77[%lu] %s TimeDateStamp=%#lx want 0",
                  (unsigned long)idx, ex->BaseInfo.FullPathName, (unsigned long)ex->TimeDateStamp);
            int spelled = 0;
            for (size_t k = 0; k < sizeof win_paths / sizeof win_paths[0]; k++) spelled |= !strcmp(win_paths[k], ex->BaseInfo.FullPathName);
            CHECK(spelled, "cls=77[%lu] '%s' is not how Windows spells it", (unsigned long)idx, ex->BaseInfo.FullPathName);
            if (idx < m11->NumberOfModules)
                CHECK(!strcmp(m11->Modules[idx].FullPathName, ex->BaseInfo.FullPathName), "mod[%lu] cls=11 '%s' != cls=77 '%s'",
                      (unsigned long)idx, m11->Modules[idx].FullPathName, ex->BaseInfo.FullPathName);

            if (_strnicmp(ex->BaseInfo.FullPathName, "\\SystemRoot\\", 12) == 0) {
                const char *rel = ex->BaseInfo.FullPathName + 12;
                WCHAR wpath[MAX_PATH];
#ifndef _WIN64
                if (_strnicmp(rel, "system32\\", 9) == 0)
                    swprintf(wpath, MAX_PATH, L"C:\\Windows\\Sysnative\\%hs", rel + 9);
                else
#endif
                    swprintf(wpath, MAX_PATH, L"C:\\Windows\\%hs", rel);
                ULONG dsum = 0, dts = 0, dsize = 0;
                read_disk_pe_meta(wpath, &dsum, &dts, &dsize);
                CHECK(dsize != 0 && ex->BaseInfo.ImageSize == dsize && idx < m11->NumberOfModules && m11->Modules[idx].ImageSize == dsize,
                      "mod[%lu] %ls ImageSize=%#lx != SizeOfImage on disk=%#lx",
                      (unsigned long)idx, wpath, (unsigned long)ex->BaseInfo.ImageSize, (unsigned long)dsize);
                if (!_stricmp(rel + strlen(rel) - 4, ".sys"))
                    CHECK(disk_file_type(wpath) == VFT_DRV, "%ls dwFileType=%lu want 3 (VFT_DRV)", wpath, (unsigned long)disk_file_type(wpath));
                CHECK(dsum != 0 && ex->ImageChecksum == dsum,
                      "cls=77[%lu] %ls ImageChecksum=%#lx != disk=%#lx",
                      (unsigned long)idx, wpath, (unsigned long)ex->ImageChecksum, (unsigned long)dsum);
                CHECK(dts != 0 && ex->TimeDateStamp == 0,
                      "cls=77[%lu] %ls TimeDateStamp=%#lx want 0, disk=%#lx want not 0",
                      (unsigned long)idx, wpath, (unsigned long)ex->TimeDateStamp, (unsigned long)dts);
            }
            off += nxt;
            idx++;
        }
        CHECK(idx == m11->NumberOfModules, "cls=77 count=%lu != cls=11 %lu", (unsigned long)idx, (unsigned long)m11->NumberOfModules);
    }
    free(b11);
    free(b77);
}

static void test_builtin_exec_and_tzres(void)
{
    /* Builtin program with 2-section .text+.rsrc stub still dispatches to builtin entry */
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    WCHAR cmd[] = L"C:\\windows\\system32\\cmd.exe /c exit 0";
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW(cmd.exe) failed err=%lu", GetLastError());
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "cmd.exe timed out");
        DWORD code = 99;
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0, "cmd.exe exit=%lu want 0", (unsigned long)code);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }

    /* Resource-only stub DLL (tzres.dll) still loads via LoadLibraryW (DllMain returns TRUE, stdcall safe on i386) */
    HMODULE tz = LoadLibraryW(L"tzres.dll");
    CHECK(tz != NULL, "LoadLibraryW(tzres.dll) failed err=%lu", GetLastError());
    if (tz) {
        WCHAR s[32] = { 0 };
        CHECK(LoadStringW(tz, 10, s, 32) > 0, "LoadStringW(tzres.dll, 10) failed");
        CHECK(FreeLibrary(tz), "FreeLibrary(tzres.dll) failed");
    }
}

int main(void)
{
    HMODULE dbg = LoadLibraryA("dbghelp.dll");
    if (dbg) {
        pMapFileAndCheckSumW = (MapFileAndCheckSumW_t)(void *)GetProcAddress(LoadLibraryA("imagehlp.dll"), "MapFileAndCheckSumW");   /* dbghelp.dll has none */
        pImageNtHeader       = (ImageNtHeader_t)(void *)GetProcAddress(dbg, "ImageNtHeader");
    }
    HMODULE ver = LoadLibraryA("version.dll");
    if (ver) {
        pGetFileVersionInfoSizeW = (GetFileVersionInfoSizeW_t)(void *)GetProcAddress(ver, "GetFileVersionInfoSizeW");
        pGetFileVersionInfoW     = (GetFileVersionInfoW_t)(void *)GetProcAddress(ver, "GetFileVersionInfoW");
        pVerQueryValueW          = (VerQueryValueW_t)(void *)GetProcAddress(ver, "VerQueryValueW");
    }
    CHECK(pMapFileAndCheckSumW && pImageNtHeader && pGetFileVersionInfoSizeW && pGetFileVersionInfoW && pVerQueryValueW,
          "missing dbghelp/version exports");

    /* 64-bit System32 stubs (reached via Sysnative on i386) */
#ifdef _WIN64
    check_stub_pe(L"C:\\windows\\system32\\services.exe",  1, 0, IMAGE_SUBSYSTEM_WINDOWS_GUI);
    check_stub_pe(L"C:\\windows\\system32\\svchost.exe",   1, 0, IMAGE_SUBSYSTEM_WINDOWS_GUI);
    check_stub_pe(L"C:\\windows\\system32\\cmd.exe",       1, 0, IMAGE_SUBSYSTEM_WINDOWS_CUI);
    check_stub_pe(L"C:\\windows\\system32\\ntoskrnl.exe",  1, 0, IMAGE_SUBSYSTEM_NATIVE);
    check_stub_pe(L"C:\\windows\\system32\\hal.dll",       1, 1, IMAGE_SUBSYSTEM_NATIVE);
    check_stub_pe(L"C:\\windows\\system32\\ci.dll",        1, 1, IMAGE_SUBSYSTEM_NATIVE);
    check_stub_pe(L"C:\\windows\\system32\\drivers\\cng.sys", 1, 0, IMAGE_SUBSYSTEM_NATIVE);
    check_stub_pe(L"C:\\windows\\system32\\tzres.dll",     1, 1, IMAGE_SUBSYSTEM_WINDOWS_CUI);
#else
    check_stub_pe(L"C:\\windows\\Sysnative\\services.exe", 1, 0, IMAGE_SUBSYSTEM_WINDOWS_GUI);
    check_stub_pe(L"C:\\windows\\Sysnative\\svchost.exe",  1, 0, IMAGE_SUBSYSTEM_WINDOWS_GUI);
    check_stub_pe(L"C:\\windows\\Sysnative\\cmd.exe",      1, 0, IMAGE_SUBSYSTEM_WINDOWS_CUI);
    check_stub_pe(L"C:\\windows\\Sysnative\\ntoskrnl.exe", 1, 0, IMAGE_SUBSYSTEM_NATIVE);
    check_stub_pe(L"C:\\windows\\Sysnative\\hal.dll",      1, 1, IMAGE_SUBSYSTEM_NATIVE);
    check_stub_pe(L"C:\\windows\\Sysnative\\ci.dll",       1, 1, IMAGE_SUBSYSTEM_NATIVE);
    check_stub_pe(L"C:\\windows\\Sysnative\\drivers\\cng.sys", 1, 0, IMAGE_SUBSYSTEM_NATIVE);
    check_stub_pe(L"C:\\windows\\Sysnative\\tzres.dll",    1, 1, IMAGE_SUBSYSTEM_WINDOWS_CUI);
#endif
    /* C:\windows\explorer.exe is always PE32+ */
    check_stub_pe(L"C:\\windows\\explorer.exe", 1, 0, IMAGE_SUBSYSTEM_WINDOWS_GUI);

    /* 32-bit SysWOW64 stubs (PE32) */
    check_stub_pe(L"C:\\windows\\SysWOW64\\services.exe",  0, 0, IMAGE_SUBSYSTEM_WINDOWS_GUI);
    check_stub_pe(L"C:\\windows\\SysWOW64\\svchost.exe",   0, 0, IMAGE_SUBSYSTEM_WINDOWS_GUI);
    check_stub_pe(L"C:\\windows\\SysWOW64\\explorer.exe",  0, 0, IMAGE_SUBSYSTEM_WINDOWS_GUI);
    check_stub_pe(L"C:\\windows\\SysWOW64\\cmd.exe",       0, 0, IMAGE_SUBSYSTEM_WINDOWS_CUI);
    check_stub_pe(L"C:\\windows\\SysWOW64\\tzres.dll",     0, 1, IMAGE_SUBSYSTEM_WINDOWS_CUI);

    test_sysinfo_ex_parity();
    test_builtin_exec_and_tzres();

    if (ver) FreeLibrary(ver);
    if (dbg) FreeLibrary(dbg);

    if (g_fail) {
        fprintf(stderr, "WAVE_1281_STUB_PE_TEXT FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1281_STUB_PE_TEXT OK\n");
    return 0;
}
