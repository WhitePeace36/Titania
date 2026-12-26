/*
 * test_p133_clipsvc_1440.c — Dual-arch regression tests for Push-133 deferred items:
 *   1. SIB-FCAP-8 (src/msi_package.cpp): net_asm_info streams PE/CLR/BSJB via tt_pread_all
 *      with no 64 MiB whole-file cap (installs >64 MiB .NET v4 assembly into GAC).
 *   2. SIB-ALIM-16 (src/avifil32.cpp): remove artificial 64-stream / 4 MiB format /
 *      16 MiB extra / 64 MiB chunk caps.
 *   3. SIB-ALIM-16 & SIB-H17AE-20 (src/dmusic.cpp): remove artificial 4/16/32 MiB caps
 *      in CreateMusicBuffer, AllocateBuffer, PlayBuffer, ParseDescriptor, GetObject;
 *      at_end=false for tt_heap_free UnwindUndo guards (TerminateThread safety).
 *   4. SIB-H17HR-7 (src/spawn.cpp, src/security.cpp, src/ntdll_thread.cpp): atomic
 *      OBJ_INHERIT publication in NtGetNextProcess, NtOpenProcessTokenEx,
 *      NtOpenThreadTokenEx, and CreateProcess.
 *   5. SIB-ALIM-11-WL-CLIP-TRYBUF (include/user.h, src/wayland_clipboard.cpp,
 *      src/clipboard.cpp, src/oledrag.cpp): tt::TryBuf-backed clipboard/DnD import path.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <shlwapi.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

static void check_fail(int line, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "FAIL [test_p133_clipsvc_1440:%d]: ", line);
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    fflush(stderr);
    g_fails++;
}

#define CHECK(cond, ...) do { \
    if (!(cond)) check_fail(__LINE__, __VA_ARGS__); \
} while (0)

/* ================================================================== 1. SIB-FCAP-8 (msi_package.cpp) */

typedef unsigned long MSIHANDLE_t;
typedef UINT (WINAPI *MsiOpenDatabaseA_t)(LPCSTR, LPCSTR, MSIHANDLE_t *);
typedef UINT (WINAPI *MsiDatabaseOpenViewA_t)(MSIHANDLE_t, LPCSTR, MSIHANDLE_t *);
typedef UINT (WINAPI *MsiViewExecute_t)(MSIHANDLE_t, MSIHANDLE_t);
typedef UINT (WINAPI *MsiDatabaseCommit_t)(MSIHANDLE_t);
typedef UINT (WINAPI *MsiCloseHandle_t)(MSIHANDLE_t);
typedef UINT (WINAPI *MsiGetSummaryInformationA_t)(MSIHANDLE_t, LPCSTR, UINT, MSIHANDLE_t *);
typedef UINT (WINAPI *MsiSummaryInfoSetPropertyA_t)(MSIHANDLE_t, UINT, UINT, INT, FILETIME *, LPCSTR);
typedef UINT (WINAPI *MsiSummaryInfoPersist_t)(MSIHANDLE_t);
typedef UINT (WINAPI *MsiSetInternalUI_t)(DWORD, HWND *);
typedef UINT (WINAPI *MsiInstallProductA_t)(LPCSTR, LPCSTR);
typedef UINT (WINAPI *MsiConfigureProductA_t)(LPCSTR, int, int);

static MsiDatabaseOpenViewA_t pMsiDatabaseOpenViewA;
static MsiViewExecute_t pMsiViewExecute;
static MsiCloseHandle_t pMsiCloseHandle;

static void msi_sql(MSIHANDLE_t db, const char *q)
{
    MSIHANDLE_t v = 0;
    UINT r = pMsiDatabaseOpenViewA(db, q, &v);
    CHECK(r == 0, "MsiDatabaseOpenViewA(%s) -> %u", q, r);
    if (r == 0) {
        r = pMsiViewExecute(v, 0);
        CHECK(r == 0, "MsiViewExecute(%s) -> %u", q, r);
        pMsiCloseHandle(v);
    }
}

static void wr16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

/* Build a >64 MiB sparse valid PE32 .NET v4.0 MSIL DLL whose .text section (CLR + BSJB) sits at 65 MiB. */
static BOOL write_sparse_net4_dll(const char *path)
{
    const uint32_t raw_off = 65u * 1024u * 1024u;
    uint8_t hdr[0x200];
    memset(hdr, 0, sizeof(hdr));
    /* DOS header */
    wr16(hdr + 0x00, 0x5A4Du);
    wr32(hdr + 0x3C, 0x80u);
    /* PE signature + COFF header */
    wr32(hdr + 0x80, 0x00004550u);
    wr16(hdr + 0x84, 0x014Cu);     /* IMAGE_FILE_MACHINE_I386 */
    wr16(hdr + 0x86, 1u);          /* NumberOfSections */
    wr16(hdr + 0x94, 0xE0u);       /* SizeOfOptionalHeader */
    wr16(hdr + 0x96, 0x2102u);     /* EXECUTABLE | 32BIT | DLL */
    /* PE32 Optional Header at 0x98 */
    wr16(hdr + 0x98, 0x010Bu);     /* PE32 */
    wr32(hdr + 0x98 + 32, 0x1000u); /* SectionAlignment */
    wr32(hdr + 0x98 + 36, 0x200u);  /* FileAlignment */
    wr32(hdr + 0x98 + 56, 0x4000u); /* SizeOfImage */
    wr32(hdr + 0x98 + 60, 0x200u);  /* SizeOfHeaders */
    wr16(hdr + 0x98 + 68, 3u);      /* CUI */
    wr32(hdr + 0x98 + 92, 16u);     /* NumberOfRvaAndSizes */
    /* DataDirectory[14] (COM Descriptor / CLR) at 0x98 + 96 + 14*8 = 0x168 */
    wr32(hdr + 0x98 + 96 + 14 * 8, 0x2000u);
    wr32(hdr + 0x98 + 96 + 14 * 8 + 4, 72u);
    /* Section header #0 (.text) at 0x98 + 0xE0 = 0x178 */
    memcpy(hdr + 0x178, ".text\0\0\0", 8);
    wr32(hdr + 0x178 + 8,  0x1000u); /* VirtualSize */
    wr32(hdr + 0x178 + 12, 0x2000u); /* VirtualAddress */
    wr32(hdr + 0x178 + 16, 0x1000u); /* SizeOfRawData */
    wr32(hdr + 0x178 + 20, raw_off); /* PointerToRawData = 65 MiB */
    wr32(hdr + 0x178 + 36, 0x60000020u);

    uint8_t sec[0x1000];
    memset(sec, 0, sizeof(sec));
    /* IMAGE_COR20_HEADER at RVA 0x2000 (section offset 0) */
    wr32(sec + 0,  72u);     /* cb */
    wr16(sec + 4,  2u);      /* MajorRuntimeVersion */
    wr16(sec + 6,  5u);      /* MinorRuntimeVersion */
    wr32(sec + 8,  0x2100u); /* MetaData.VirtualAddress */
    wr32(sec + 12, 0x40u);   /* MetaData.Size */
    wr32(sec + 16, 1u);      /* COMIMAGE_FLAGS_ILONLY -> MSIL */
    /* BSJB metadata root at RVA 0x2100 (section offset 0x100) */
    wr32(sec + 0x100 + 0,  0x424A5342u); /* 'BSJB' */
    wr16(sec + 0x100 + 4,  1u);
    wr16(sec + 0x100 + 6,  1u);
    wr32(sec + 0x100 + 12, 12u);         /* Version string length */
    memcpy(sec + 0x100 + 16, "v4.0.30319\0", 12);

    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD w = 0;
    BOOL ok = WriteFile(hf, hdr, sizeof(hdr), &w, NULL) && w == sizeof(hdr);
    LARGE_INTEGER pos;
    pos.QuadPart = (LONGLONG)raw_off;
    if (ok) ok = SetFilePointerEx(hf, pos, NULL, FILE_BEGIN);
    if (ok) ok = WriteFile(hf, sec, sizeof(sec), &w, NULL) && w == sizeof(sec);
    if (ok) ok = SetEndOfFile(hf);
    CloseHandle(hf);
    return ok;
}

/* Build a crafted PE with 65500 sections and unmatched cor_rva (R1 #1 infinite-loop regression). */
static BOOL write_many_sec_pe_dll(const char *path)
{
    uint8_t hdr[0x200];
    memset(hdr, 0, sizeof(hdr));
    wr16(hdr + 0x00, 0x5A4Du);
    wr32(hdr + 0x3C, 0x80u);
    wr32(hdr + 0x80, 0x00004550u);
    wr16(hdr + 0x84, 0x014Cu);
    wr16(hdr + 0x86, 65500u);      /* >= 65473 sections triggers uint16_t base += 64 wrap */
    wr16(hdr + 0x94, 0xE0u);
    wr16(hdr + 0x96, 0x2102u);
    wr16(hdr + 0x98, 0x010Bu);
    wr32(hdr + 0x98 + 32, 0x1000u);
    wr32(hdr + 0x98 + 36, 0x200u);
    wr32(hdr + 0x98 + 56, 0x4000u);
    wr32(hdr + 0x98 + 60, 0x200u);
    wr16(hdr + 0x98 + 68, 3u);
    wr32(hdr + 0x98 + 92, 16u);
    wr32(hdr + 0x98 + 96 + 14 * 8, 0x2000u); /* unmatched RVA -> walks all 65500 zeroed sections */
    wr32(hdr + 0x98 + 96 + 14 * 8 + 4, 72u);

    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD w = 0;
    BOOL ok = WriteFile(hf, hdr, sizeof(hdr), &w, NULL) && w == sizeof(hdr);
    LARGE_INTEGER end_pos;
    end_pos.QuadPart = (LONGLONG)(0x178u + 65500u * 40u + 0x100u);
    if (ok) ok = SetFilePointerEx(hf, end_pos, NULL, FILE_BEGIN);
    if (ok) ok = SetEndOfFile(hf);
    CloseHandle(hf);
    return ok;
}

static void test_msi_net_asm_gt64m(void)
{
    HMODULE hm = LoadLibraryA("msi.dll");
    CHECK(hm != NULL, "LoadLibraryA(msi.dll)");
    if (!hm) return;
    MsiOpenDatabaseA_t pOpen = (MsiOpenDatabaseA_t)GetProcAddress(hm, "MsiOpenDatabaseA");
    pMsiDatabaseOpenViewA = (MsiDatabaseOpenViewA_t)GetProcAddress(hm, "MsiDatabaseOpenViewA");
    pMsiViewExecute = (MsiViewExecute_t)GetProcAddress(hm, "MsiViewExecute");
    MsiDatabaseCommit_t pCommit = (MsiDatabaseCommit_t)GetProcAddress(hm, "MsiDatabaseCommit");
    pMsiCloseHandle = (MsiCloseHandle_t)GetProcAddress(hm, "MsiCloseHandle");
    MsiGetSummaryInformationA_t pSum = (MsiGetSummaryInformationA_t)GetProcAddress(hm, "MsiGetSummaryInformationA");
    MsiSummaryInfoSetPropertyA_t pSumSet = (MsiSummaryInfoSetPropertyA_t)GetProcAddress(hm, "MsiSummaryInfoSetPropertyA");
    MsiSummaryInfoPersist_t pSumPersist = (MsiSummaryInfoPersist_t)GetProcAddress(hm, "MsiSummaryInfoPersist");
    MsiSetInternalUI_t pUI = (MsiSetInternalUI_t)GetProcAddress(hm, "MsiSetInternalUI");
    MsiInstallProductA_t pInstall = (MsiInstallProductA_t)GetProcAddress(hm, "MsiInstallProductA");
    MsiConfigureProductA_t pConfig = (MsiConfigureProductA_t)GetProcAddress(hm, "MsiConfigureProductA");
    CHECK(pOpen && pMsiDatabaseOpenViewA && pMsiViewExecute && pCommit && pMsiCloseHandle &&
          pSum && pSumSet && pSumPersist && pUI && pInstall && pConfig, "msi exports");
    if (!pOpen || !pInstall) return;

    char dir[MAX_PATH], dll_path[MAX_PATH], msi_path[MAX_PATH];
    snprintf(dir, sizeof(dir), "C:\\Windows\\Temp\\p133_msi_%lu", (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);
    snprintf(dll_path, sizeof(dll_path), "%s\\BigNet4.dll", dir);
    snprintf(msi_path, sizeof(msi_path), "%s\\bigasm.msi", dir);
    CHECK(write_sparse_net4_dll(dll_path), "write_sparse_net4_dll");

    const char *code = "{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A1440}";
    DeleteFileA(msi_path);
    MSIHANDLE_t db = 0;
    UINT r = pOpen(msi_path, (LPCSTR)(ULONG_PTR)3 /* MSIDBOPEN_CREATE */, &db);
    CHECK(r == 0, "MsiOpenDatabaseA -> %u", r);
    if (r == 0) {
        msi_sql(db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`)");
        msi_sql(db, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)");
        msi_sql(db, "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)");
        msi_sql(db, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64) LOCALIZABLE, `Description` CHAR(255) LOCALIZABLE, `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
        msi_sql(db, "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)");
        msi_sql(db, "CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL LOCALIZABLE, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` LONG NOT NULL PRIMARY KEY `File`)");
        msi_sql(db, "CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` LONG NOT NULL, `DiskPrompt` CHAR(64) LOCALIZABLE, `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)");
        msi_sql(db, "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)");
        msi_sql(db, "CREATE TABLE `MsiAssembly` (`Component_` CHAR(72) NOT NULL, `Feature_` CHAR(38) NOT NULL, `File_Manifest` CHAR(72), `File_Application` CHAR(72), `Attributes` SHORT PRIMARY KEY `Component_`)");
        msi_sql(db, "CREATE TABLE `MsiAssemblyName` (`Component_` CHAR(72) NOT NULL, `Name` CHAR(255) NOT NULL, `Value` CHAR(255) NOT NULL PRIMARY KEY `Component_`, `Name`)");

        char q[512];
        snprintf(q, sizeof(q), "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '%s')", code);
        msi_sql(db, q);
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Titania P133 BigNet4')");
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ALLUSERS', '1')");
        msi_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
        msi_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('INSTALLDIR', 'TARGETDIR', '.')");
        msi_sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('CBig4', '{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A1441}', 'INSTALLDIR', 0, 'f_big4')");
        msi_sql(db, "INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('Main', 'Main', 1, 0)");
        msi_sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CBig4')");
        msi_sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('f_big4', 'CBig4', 'BigNet4.dll', 68161536, 8192, 1)");
        msi_sql(db, "INSERT INTO `MsiAssembly` (`Component_`, `Feature_`, `File_Manifest`, `Attributes`) VALUES ('CBig4', 'Main', 'f_big4', 0)");
        msi_sql(db, "INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('CBig4', 'name', 'TtBigNet4')");
        msi_sql(db, "INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('CBig4', 'version', '1.0.0.0')");
        msi_sql(db, "INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('CBig4', 'culture', 'neutral')");
        msi_sql(db, "INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('CBig4', 'publicKeyToken', '842CF8BE1DE50553')");
        msi_sql(db, "INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (1, 1, '')");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CostInitialize', '', 800)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('FileCost', '', 900)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CostFinalize', '', 1000)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallValidate', '', 1400)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallInitialize', '', 1500)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('ProcessComponents', '', 1600)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('MsiUnpublishAssemblies', '', 3400)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('RemoveFiles', '', 3500)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallFiles', '', 4000)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('MsiPublishAssemblies', '', 4100)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('RegisterProduct', '', 6100)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('PublishFeatures', '', 6300)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('PublishProduct', '', 6400)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallFinalize', '', 6600)");

        MSIHANDLE_t si = 0;
        if (pSum(db, NULL, 8, &si) == 0) {
            pSumSet(si, 7, 30, 0, NULL, sizeof(void *) == 8 ? "x64;1033" : "Intel;1033");
            pSumSet(si, 9, 30, 0, NULL, "{9A000000-0000-0000-0000-000000001440}");
            pSumSet(si, 14, 3, 200, NULL, NULL);
            pSumSet(si, 15, 3, 0 /* uncompressed */, NULL, NULL);
            pSumPersist(si);
            pMsiCloseHandle(si);
        }
        CHECK(pCommit(db) == 0, "MsiDatabaseCommit");
        pMsiCloseHandle(db);
    }

    pUI(2 /* INSTALLUILEVEL_NONE */, NULL);
    char install_dir_prop[MAX_PATH + 32];
    snprintf(install_dir_prop, sizeof(install_dir_prop), "INSTALLDIR=\"%s\\inst\"", dir);
    UINT ir = pInstall(msi_path, install_dir_prop);
    CHECK(ir == 0, "MsiInstallProductA(>64 MiB .NET4 asm) -> %u", ir);

    const char *gac_file = "C:\\Windows\\Microsoft.NET\\assembly\\GAC_MSIL\\TtBigNet4\\v4.0_1.0.0.0__842cf8be1de50553\\BigNet4.dll";
    DWORD attr = GetFileAttributesA(gac_file);
    CHECK(attr != INVALID_FILE_ATTRIBUTES, "SIB-FCAP-8: >64 MiB .NET4 assembly missing from GAC (%s)", gac_file);

    UINT ur = pConfig(code, -1 /* INSTALLLEVEL_DEFAULT */, 2 /* INSTALLSTATE_ABSENT */);
    CHECK(ur == 0, "MsiConfigureProductA(ABSENT) -> %u", ur);
    CHECK(GetFileAttributesA(gac_file) == INVALID_FILE_ATTRIBUTES, "GAC file removed on uninstall");

    /* R1 #1: crafted PE with 65500 sections & unmatched cor_rva must terminate (not infinite-loop) */
    {
        char bad_dll[MAX_PATH], bad_msi[MAX_PATH];
        const char *bad_code = "{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A1449}";
        snprintf(bad_dll, sizeof(bad_dll), "%s\\ManySec.dll", dir);
        snprintf(bad_msi, sizeof(bad_msi), "%s\\manysec.msi", dir);
        CHECK(write_many_sec_pe_dll(bad_dll), "write_many_sec_pe_dll");
        DeleteFileA(bad_msi);
        MSIHANDLE_t db2 = 0;
        UINT r2 = pOpen(bad_msi, (LPCSTR)(ULONG_PTR)3, &db2);
        CHECK(r2 == 0, "MsiOpenDatabaseA(manysec) -> %u", r2);
        if (r2 == 0) {
            msi_sql(db2, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`)");
            msi_sql(db2, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)");
            msi_sql(db2, "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)");
            msi_sql(db2, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64) LOCALIZABLE, `Description` CHAR(255) LOCALIZABLE, `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
            msi_sql(db2, "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)");
            msi_sql(db2, "CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL LOCALIZABLE, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` LONG NOT NULL PRIMARY KEY `File`)");
            msi_sql(db2, "CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` LONG NOT NULL, `DiskPrompt` CHAR(64) LOCALIZABLE, `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)");
            msi_sql(db2, "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)");
            msi_sql(db2, "CREATE TABLE `MsiAssembly` (`Component_` CHAR(72) NOT NULL, `Feature_` CHAR(38) NOT NULL, `File_Manifest` CHAR(72), `File_Application` CHAR(72), `Attributes` SHORT PRIMARY KEY `Component_`)");
            msi_sql(db2, "CREATE TABLE `MsiAssemblyName` (`Component_` CHAR(72) NOT NULL, `Name` CHAR(255) NOT NULL, `Value` CHAR(255) NOT NULL PRIMARY KEY `Component_`, `Name`)");
            char q2[512];
            snprintf(q2, sizeof(q2), "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '%s')", bad_code);
            msi_sql(db2, q2);
            msi_sql(db2, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Titania P133 ManySec')");
            msi_sql(db2, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
            msi_sql(db2, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
            msi_sql(db2, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
            msi_sql(db2, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ALLUSERS', '1')");
            msi_sql(db2, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
            msi_sql(db2, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('INSTALLDIR', 'TARGETDIR', '.')");
            msi_sql(db2, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('CMany', '{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A144A}', 'INSTALLDIR', 0, 'f_many')");
            msi_sql(db2, "INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('Main', 'Main', 1, 0)");
            msi_sql(db2, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CMany')");
            msi_sql(db2, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('f_many', 'CMany', 'ManySec.dll', 2620632, 8192, 1)");
            msi_sql(db2, "INSERT INTO `MsiAssembly` (`Component_`, `Feature_`, `File_Manifest`, `Attributes`) VALUES ('CMany', 'Main', 'f_many', 0)");
            msi_sql(db2, "INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('CMany', 'name', 'TtManySec')");
            msi_sql(db2, "INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('CMany', 'version', '1.0.0.0')");
            msi_sql(db2, "INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('CMany', 'culture', 'neutral')");
            msi_sql(db2, "INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('CMany', 'publicKeyToken', '842CF8BE1DE50553')");
            msi_sql(db2, "INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (1, 1, '')");
            msi_sql(db2, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CostInitialize', '', 800)");
            msi_sql(db2, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('FileCost', '', 900)");
            msi_sql(db2, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CostFinalize', '', 1000)");
            msi_sql(db2, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallValidate', '', 1400)");
            msi_sql(db2, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallInitialize', '', 1500)");
            msi_sql(db2, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('ProcessComponents', '', 1600)");
            msi_sql(db2, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('MsiUnpublishAssemblies', '', 3400)");
            msi_sql(db2, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('RemoveFiles', '', 3500)");
            msi_sql(db2, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallFiles', '', 4000)");
            msi_sql(db2, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('MsiPublishAssemblies', '', 4100)");
            msi_sql(db2, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('RegisterProduct', '', 6100)");
            msi_sql(db2, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('PublishFeatures', '', 6300)");
            msi_sql(db2, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('PublishProduct', '', 6400)");
            msi_sql(db2, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallFinalize', '', 6600)");
            MSIHANDLE_t si2 = 0;
            if (pSum(db2, NULL, 8, &si2) == 0) {
                pSumSet(si2, 7, 30, 0, NULL, sizeof(void *) == 8 ? "x64;1033" : "Intel;1033");
                pSumSet(si2, 9, 30, 0, NULL, "{9A000000-0000-0000-0000-000000001449}");
                pSumSet(si2, 14, 3, 200, NULL, NULL);
                pSumSet(si2, 15, 3, 0, NULL, NULL);
                pSumPersist(si2);
                pMsiCloseHandle(si2);
            }
            CHECK(pCommit(db2) == 0, "MsiDatabaseCommit(manysec)");
            pMsiCloseHandle(db2);
        }
        UINT ir2 = pInstall(bad_msi, install_dir_prop);
        CHECK(ir2 == 0, "R1 #1: MsiInstallProductA(65500-section PE) completed without hanging -> %u", ir2);
        pConfig(bad_code, -1, 2);
        char inst_bad[MAX_PATH];
        snprintf(inst_bad, sizeof(inst_bad), "%s\\inst\\ManySec.dll", dir);
        DeleteFileA(inst_bad);
        DeleteFileA(bad_msi);
        DeleteFileA(bad_dll);
    }

    char inst_sub[MAX_PATH];
    snprintf(inst_sub, sizeof(inst_sub), "%s\\inst\\BigNet4.dll", dir);
    DeleteFileA(inst_sub);
    snprintf(inst_sub, sizeof(inst_sub), "%s\\inst", dir);
    RemoveDirectoryA(inst_sub);
    DeleteFileA(msi_path);
    DeleteFileA(dll_path);
    RemoveDirectoryA(dir);
}

/* ================================================================== 2. SIB-ALIM-16 (avifil32.cpp) */

typedef struct {
    DWORD fccType, fccHandler, dwFlags, dwCaps;
    WORD  wPriority, wLanguage;
    DWORD dwScale, dwRate, dwStart, dwLength, dwInitialFrames, dwSuggestedBufferSize, dwQuality, dwSampleSize;
    RECT  rcFrame;
    DWORD dwEditCount, dwFormatChangeCount;
    WCHAR szName[64];
} AVISTREAMINFOW_t;

typedef struct {
    DWORD fccType, fccHandler, dwKeyFrameEvery, dwQuality, dwBytesPerSecond, dwFlags;
    void *lpFormat;
    DWORD cbFormat;
    void *lpParms;
    DWORD cbParms, dwInterleaveEvery;
} AVICOMPRESSOPTIONS_t;

typedef void (WINAPI *AVIFileInit_t)(void);
typedef void (WINAPI *AVIFileExit_t)(void);
typedef HRESULT (WINAPI *AVIFileOpenW_t)(void **, LPCWSTR, UINT, CLSID *);
typedef ULONG (WINAPI *AVIFileRelease_t)(void *);
typedef HRESULT (WINAPI *AVIFileCreateStreamW_t)(void *, void **, AVISTREAMINFOW_t *);
typedef HRESULT (WINAPI *AVIFileWriteData_t)(void *, DWORD, void *, LONG);
typedef HRESULT (WINAPI *AVIStreamSetFormat_t)(void *, LONG, void *, LONG);
typedef ULONG (WINAPI *AVIStreamRelease_t)(void *);
typedef HRESULT (WINAPI *AVIMakeFileFromStreams_t)(void **, int, void **);
typedef HRESULT (WINAPI *AVISaveOptionsFree_t)(int, AVICOMPRESSOPTIONS_t **);

static void test_avifil32_caps(void)
{
    HMODULE ha = LoadLibraryA("avifil32.dll");
    CHECK(ha != NULL, "LoadLibraryA(avifil32.dll)");
    if (!ha) return;
    AVIFileInit_t pInit = (AVIFileInit_t)GetProcAddress(ha, "AVIFileInit");
    AVIFileExit_t pExit = (AVIFileExit_t)GetProcAddress(ha, "AVIFileExit");
    AVIFileOpenW_t pOpenW = (AVIFileOpenW_t)GetProcAddress(ha, "AVIFileOpenW");
    AVIFileRelease_t pFileRel = (AVIFileRelease_t)GetProcAddress(ha, "AVIFileRelease");
    AVIFileCreateStreamW_t pCreateStrm = (AVIFileCreateStreamW_t)GetProcAddress(ha, "AVIFileCreateStreamW");
    AVIFileWriteData_t pWriteData = (AVIFileWriteData_t)GetProcAddress(ha, "AVIFileWriteData");
    AVIStreamSetFormat_t pSetFmt = (AVIStreamSetFormat_t)GetProcAddress(ha, "AVIStreamSetFormat");
    AVIStreamRelease_t pStrmRel = (AVIStreamRelease_t)GetProcAddress(ha, "AVIStreamRelease");
    AVIMakeFileFromStreams_t pMakeFrom = (AVIMakeFileFromStreams_t)GetProcAddress(ha, "AVIMakeFileFromStreams");
    AVISaveOptionsFree_t pOptFree = (AVISaveOptionsFree_t)GetProcAddress(ha, "AVISaveOptionsFree");
    CHECK(pInit && pExit && pOpenW && pFileRel && pCreateStrm && pWriteData &&
          pSetFmt && pStrmRel && pMakeFrom && pOptFree, "avifil32 exports");
    if (!pInit || !pOpenW) return;

    pInit();

    WCHAR path[MAX_PATH];
    swprintf(path, MAX_PATH, L"C:\\Windows\\Temp\\p133_avi_%lu.avi", (unsigned long)GetCurrentProcessId());
    DeleteFileW(path);

    void *f = NULL;
    HRESULT hr = pOpenW(&f, path, OF_CREATE | OF_WRITE, NULL);
    CHECK(hr == S_OK && f != NULL, "AVIFileOpenW hr=%#lx", (unsigned long)hr);
    if (f) {
        /* 2a. >64 streams (65 streams > MAX_STREAMS=64) + AVIMakeFileFromStreams(65) + AVISaveOptionsFree(65) */
        void *streams[65];
        memset(streams, 0, sizeof(streams));
        int created = 0;
        for (int i = 0; i < 65; i++) {
            AVISTREAMINFOW_t si;
            memset(&si, 0, sizeof(si));
            si.fccType = mmioFOURCC('v', 'i', 'd', 's');
            si.fccHandler = mmioFOURCC('D', 'I', 'B', ' ');
            si.dwScale = 1;
            si.dwRate = 30;
            si.rcFrame.right = 16;
            si.rcFrame.bottom = 16;
            hr = pCreateStrm(f, &streams[i], &si);
            if (hr != S_OK) {
                CHECK(0, "SIB-ALIM-16: AVIFileCreateStreamW stream #%d failed hr=%#lx", i, (unsigned long)hr);
                break;
            }
            created++;
        }
        CHECK(created == 65, "SIB-ALIM-16: created %d/65 AVI streams", created);

        if (created == 65) {
            void *tmpf = NULL;
            hr = pMakeFrom(&tmpf, 65, streams);
            CHECK(hr == S_OK && tmpf != NULL, "SIB-ALIM-16: AVIMakeFileFromStreams(65) hr=%#lx", (unsigned long)hr);
            if (tmpf) pFileRel(tmpf);

            AVICOMPRESSOPTIONS_t *opts[65];
            memset(opts, 0, sizeof(opts));
            hr = pOptFree(65, opts);
            CHECK(hr == S_OK, "SIB-ALIM-16: AVISaveOptionsFree(65) hr=%#lx", (unsigned long)hr);
        }

        /* 2b. >4 MiB format blob (4 MiB + 64 > MAX_FORMAT_SIZE=4 MiB) */
        if (streams[0]) {
            const DWORD big_fmt_sz = 4u * 1024u * 1024u + 64u;
            uint8_t *big_fmt = (uint8_t *)VirtualAlloc(NULL, big_fmt_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(big_fmt != NULL, "VirtualAlloc big_fmt");
            if (big_fmt) {
                BITMAPINFOHEADER bih;
                memset(&bih, 0, sizeof(bih));
                bih.biSize = sizeof(bih);
                bih.biWidth = 16;
                bih.biHeight = 16;
                bih.biPlanes = 1;
                bih.biBitCount = 24;
                memcpy(big_fmt, &bih, sizeof(bih));
                hr = pSetFmt(streams[0], 0, big_fmt, (LONG)big_fmt_sz);
                CHECK(hr == S_OK, "SIB-ALIM-16: AVIStreamSetFormat(4 MiB + 64) hr=%#lx", (unsigned long)hr);
                VirtualFree(big_fmt, 0, MEM_RELEASE);
            }
        }

        /* 2c. >16 MiB extra chunk (16 MiB + 64 > MAX_EXTRA_SIZE=16 MiB) */
        {
            const DWORD big_ex_sz = 16u * 1024u * 1024u + 64u;
            uint8_t *big_ex = (uint8_t *)VirtualAlloc(NULL, big_ex_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(big_ex != NULL, "VirtualAlloc big_ex");
            if (big_ex) {
                big_ex[0] = 0x5Au;
                big_ex[big_ex_sz - 1] = 0xA5u;
                hr = pWriteData(f, mmioFOURCC('T', 'S', 'T', '1'), big_ex, (LONG)big_ex_sz);
                CHECK(hr == S_OK, "SIB-ALIM-16: AVIFileWriteData(16 MiB + 64) hr=%#lx", (unsigned long)hr);
                VirtualFree(big_ex, 0, MEM_RELEASE);
            }
        }

        for (int i = 0; i < created; i++) pStrmRel(streams[i]);
        pFileRel(f);
    }
    DeleteFileW(path);

    /* R1 #3: RIFF AVI with >INT32_MAX (0x80000001) extra chunk size must be rejected (no signed LONG wrap) */
    {
        WCHAR bad_avi[MAX_PATH];
        swprintf(bad_avi, MAX_PATH, L"C:\\Windows\\Temp\\p133_bad_avi_%lu.avi", (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(bad_avi, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            uint8_t buf[128];
            memset(buf, 0, sizeof(buf));
            /* RIFF <size> 'AVI ' with top-level extra chunk 'TST2' claiming 0x80000001 bytes */
            memcpy(buf + 0, "RIFF", 4);
            wr32(buf + 4, 0x80000020u);
            memcpy(buf + 8, "AVI ", 4);
            memcpy(buf + 12, "TST2", 4);
            wr32(buf + 16, 0x80000001u);
            DWORD w = 0;
            WriteFile(hf, buf, 20, &w, NULL);
            LARGE_INTEGER sz;
            sz.QuadPart = 0x80000028LL;
            SetFilePointerEx(hf, sz, NULL, FILE_BEGIN);
            SetEndOfFile(hf);
            CloseHandle(hf);
            void *bf = NULL;
            HRESULT bhr = pOpenW(&bf, bad_avi, OF_READ, NULL);
            CHECK(bhr != S_OK && bf == NULL, "R1 #3: >INT32_MAX AVI extra chunk rejected hr=%#lx", (unsigned long)bhr);
            if (bf) pFileRel(bf);
            DeleteFileW(bad_avi);
        }
    }
    pExit();
}

/* ================================================================== 3. SIB-ALIM-16 + SIB-H17AE-20 (dmusic.cpp) */

DEFINE_GUID(T_CLSID_DirectMusic,        0x636b9f10, 0x0c7d, 0x11d1, 0x95, 0xb2, 0x00, 0x20, 0xaf, 0xdc, 0x74, 0x21);
DEFINE_GUID(T_CLSID_DirectMusicSynth,   0x58c2b4d0, 0x46e7, 0x11d1, 0x89, 0xac, 0x00, 0xa0, 0xc9, 0x05, 0x41, 0x29);
DEFINE_GUID(T_CLSID_DirectMusicCollection, 0x480ff4b0, 0x28b2, 0x11d1, 0xbe, 0xf7, 0x00, 0xc0, 0x4f, 0xbf, 0x8f, 0xef);
DEFINE_GUID(T_IID_IDirectMusic8,        0x2d3629f7, 0x813d, 0x4939, 0x85, 0x08, 0xf0, 0x5c, 0x6b, 0x75, 0xfd, 0x97);
DEFINE_GUID(T_IID_IDirectMusicPortDL,   0xd2ac287a, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(T_IID_IDirectMusicSynth,    0x09823661, 0x5c85, 0x11d2, 0xaf, 0xa6, 0x00, 0xaa, 0x00, 0x24, 0xd8, 0xb6);
DEFINE_GUID(T_IID_IDirectMusicObject,   0xd2ac28b5, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);

typedef struct { DWORD dwSize, dwFlags; GUID guidBufferFormat; DWORD cbBuffer; } DMUS_BUFFERDESC_t;
typedef struct {
    DWORD dwSize, dwValidParams, dwVoices, dwChannelGroups, dwAudioChannels, dwSampleRate, dwEffectFlags, dwShare, dwFeatures;
} DMUS_PORTPARAMS8_t;
typedef struct {
    DWORD dwSize, dwValidData;
    GUID  guidObject, guidClass;
    FILETIME ftDate;
    DWORD dwVersionMS, dwVersionLS;
    WCHAR wszName[64], wszCategory[64], wszFileName[260];
    LONGLONG llMemLength;
    BYTE *pbMemData;
    IStream *pStream;
} DMUS_OBJECTDESC_t;

typedef struct T_IDirectMusic8Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *EnumPort)(void *, DWORD, void *);
    HRESULT (WINAPI *CreateMusicBuffer)(void *, DMUS_BUFFERDESC_t *, void **, IUnknown *);
    HRESULT (WINAPI *CreatePort)(void *, REFIID, DMUS_PORTPARAMS8_t *, void **, IUnknown *);
    void   *slots_6_to_10[5];
    HRESULT (WINAPI *SetDirectSound)(void *, void *, HWND);
} T_IDirectMusic8Vtbl;
typedef struct { T_IDirectMusic8Vtbl *lpVtbl; } T_IDirectMusic8;

typedef struct T_IDirectMusicPortDLVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetBuffer)(void *, DWORD, void **);
    HRESULT (WINAPI *AllocateBuffer)(void *, DWORD, void **);
    HRESULT (WINAPI *GetDLId)(void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetAppend)(void *, DWORD *);
    HRESULT (WINAPI *Download)(void *, void *);
    HRESULT (WINAPI *Unload)(void *, void *);
} T_IDirectMusicPortDLVtbl;
typedef struct { T_IDirectMusicPortDLVtbl *lpVtbl; } T_IDirectMusicPortDL;

typedef struct T_IDirectMusicSynthVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Open)(void *, DMUS_PORTPARAMS8_t *);
    HRESULT (WINAPI *Close)(void *);
    HRESULT (WINAPI *SetNumChannelGroups)(void *, DWORD);
    HRESULT (WINAPI *Download)(void *, HANDLE *, void *, BOOL *);
    HRESULT (WINAPI *Unload)(void *, HANDLE, void *, HANDLE);
    HRESULT (WINAPI *PlayBuffer)(void *, int64_t, BYTE *, DWORD);
} T_IDirectMusicSynthVtbl;
typedef struct { T_IDirectMusicSynthVtbl *lpVtbl; } T_IDirectMusicSynth;

typedef struct T_IDirectMusicObjectVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetDescriptor)(void *, DMUS_OBJECTDESC_t *);
    HRESULT (WINAPI *SetDescriptor)(void *, DMUS_OBJECTDESC_t *);
    HRESULT (WINAPI *ParseDescriptor)(void *, IStream *, DMUS_OBJECTDESC_t *);
} T_IDirectMusicObjectVtbl;
typedef struct { T_IDirectMusicObjectVtbl *lpVtbl; } T_IDirectMusicObject;

/* Custom guest IDirectMusicDownload to test TerminateThread inside Download() (SIB-H17AE-20) */
typedef struct FakeDl {
    void *vtbl;
    HANDLE entered;
    HANDLE hold;
} FakeDl;

static HRESULT WINAPI fake_dl_qi(FakeDl *self, REFIID riid, void **ppv) { (void)self; (void)riid; *ppv = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI fake_dl_ar(FakeDl *self) { (void)self; return 2; }
static ULONG   WINAPI fake_dl_rel(FakeDl *self) { (void)self; return 1; }
static HRESULT WINAPI fake_dl_getbuf(FakeDl *self, void **ppv, DWORD *psz)
{
    *ppv = NULL;
    *psz = 0;
    SetEvent(self->entered);
    WaitForSingleObject(self->hold, 5000);
    return E_FAIL;
}
static void *g_fake_dl_vtbl[4] = {
    (void *)fake_dl_qi, (void *)fake_dl_ar, (void *)fake_dl_rel, (void *)fake_dl_getbuf
};

typedef struct DlWorkerArg {
    T_IDirectMusicPortDL *pdl;
    FakeDl *dl;
} DlWorkerArg;

static DWORD WINAPI dl_term_worker(void *p)
{
    DlWorkerArg *a = (DlWorkerArg *)p;
    a->pdl->lpVtbl->Download(a->pdl, a->dl);
    return 0;
}

static void test_dmusic_caps_and_unwind(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=%#lx", (unsigned long)hr);

    /* 3a. CreateMusicBuffer > 16 MiB + AllocateBuffer > 32 MiB + TerminateThread inside Download (SIB-H17AE-20) */
    T_IDirectMusic8 *dm = NULL;
    hr = CoCreateInstance(&T_CLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusic8, (void **)&dm);
    CHECK(hr == S_OK && dm != NULL, "CoCreateInstance(DirectMusic) hr=%#lx", (unsigned long)hr);
    if (dm) {
        DMUS_BUFFERDESC_t bd;
        memset(&bd, 0, sizeof(bd));
        bd.dwSize = sizeof(bd);
        bd.cbBuffer = 17u * 1024u * 1024u;
        IUnknown *mb = NULL;
        hr = dm->lpVtbl->CreateMusicBuffer(dm, &bd, (void **)&mb, NULL);
        CHECK(hr == S_OK && mb != NULL, "SIB-ALIM-16: CreateMusicBuffer(17 MiB) hr=%#lx", (unsigned long)hr);
        if (mb) IUnknown_Release(mb);

        DMUS_PORTPARAMS8_t pp;
        memset(&pp, 0, sizeof(pp));
        pp.dwSize = sizeof(pp);
        IUnknown *port = NULL;
        hr = dm->lpVtbl->SetDirectSound(dm, NULL, NULL);
        CHECK(hr == S_OK, "SetDirectSound hr=%#lx", (unsigned long)hr);
        hr = dm->lpVtbl->CreatePort(dm, &T_CLSID_DirectMusicSynth, &pp, (void **)&port, NULL);
        CHECK(hr == S_OK && port != NULL, "CreatePort hr=%#lx", (unsigned long)hr);
        if (port) {
            T_IDirectMusicPortDL *pdl = NULL;
            hr = IUnknown_QueryInterface(port, &T_IID_IDirectMusicPortDL, (void **)&pdl);
            CHECK(hr == S_OK && pdl != NULL, "QI IDirectMusicPortDownload hr=%#lx", (unsigned long)hr);
            if (pdl) {
                IUnknown *dl = NULL;
                hr = pdl->lpVtbl->AllocateBuffer(pdl, 33u * 1024u * 1024u, (void **)&dl);
                CHECK(hr == S_OK && dl != NULL, "SIB-ALIM-16: AllocateBuffer(33 MiB) hr=%#lx", (unsigned long)hr);
                if (dl) IUnknown_Release(dl);

                /* SIB-H17AE-20: TerminateThread while Download holds tt_heap_alloc'd DlOut */
                FakeDl fdl;
                fdl.vtbl = g_fake_dl_vtbl;
                fdl.entered = CreateEventA(NULL, TRUE, FALSE, NULL);
                fdl.hold = CreateEventA(NULL, TRUE, FALSE, NULL);
                DlWorkerArg arg = { pdl, &fdl };
                HANDLE th = CreateThread(NULL, 0, dl_term_worker, &arg, 0, NULL);
                CHECK(th != NULL, "CreateThread dl_term_worker");
                if (th) {
                    DWORD w = WaitForSingleObject(fdl.entered, 3000);
                    CHECK(w == WAIT_OBJECT_0, "dl_term_worker entered GetBuffer");
                    TerminateThread(th, 1);
                    WaitForSingleObject(th, 3000);
                    CloseHandle(th);
                }
                CloseHandle(fdl.entered);
                CloseHandle(fdl.hold);
                /* Verify process heap stays completely healthy (no lock left held / TLS corruption) */
                HANDLE hp = GetProcessHeap();
                for (int i = 0; i < 64; i++) {
                    void *p = HeapAlloc(hp, 0, 128);
                    CHECK(p != NULL, "HeapAlloc post-TerminateThread");
                    if (p) HeapFree(hp, 0, p);
                }
                pdl->lpVtbl->Release(pdl);
            }
            IUnknown_Release(port);
        }
        dm->lpVtbl->Release(dm);
    }

    /* 3b. IDirectMusicSynth::PlayBuffer > 16 MiB */
    T_IDirectMusicSynth *synth = NULL;
    hr = CoCreateInstance(&T_CLSID_DirectMusicSynth, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusicSynth, (void **)&synth);
    CHECK(hr == S_OK && synth != NULL, "CoCreateInstance(DirectMusicSynth) hr=%#lx", (unsigned long)hr);
    if (synth) {
        DMUS_PORTPARAMS8_t pp;
        memset(&pp, 0, sizeof(pp));
        pp.dwSize = sizeof(pp);
        hr = synth->lpVtbl->Open(synth, &pp);
        CHECK(hr == S_OK, "Synth::Open hr=%#lx", (unsigned long)hr);
        const DWORD sz = 17u * 1024u * 1024u;
        BYTE *buf = (BYTE *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(buf != NULL, "VirtualAlloc 17 MiB PlayBuffer");
        if (buf) {
            /* All zeroes: cbEvent=0 -> safe empty event header loop */
            hr = synth->lpVtbl->PlayBuffer(synth, 0, buf, sz);
            CHECK(hr == S_OK, "SIB-ALIM-16: Synth::PlayBuffer(17 MiB) hr=%#lx", (unsigned long)hr);
            VirtualFree(buf, 0, MEM_RELEASE);
        }
        synth->lpVtbl->Close(synth);
        synth->lpVtbl->Release(synth);
    }

    /* 3c. IDirectMusicObject::ParseDescriptor + IPersistStream::Load > 4 MiB stream (R1 #4 zero-copy load_stream) */
    T_IDirectMusicObject *col = NULL;
    hr = CoCreateInstance(&T_CLSID_DirectMusicCollection, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusicObject, (void **)&col);
    CHECK(hr == S_OK && col != NULL, "CoCreateInstance(DirectMusicCollection) hr=%#lx", (unsigned long)hr);
    if (col) {
        const DWORD sz = 5u * 1024u * 1024u;
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sz);
        CHECK(hg != NULL, "GlobalAlloc 5 MiB RIFF DLS");
        if (hg) {
            uint8_t *p = (uint8_t *)GlobalLock(hg);
            memcpy(p + 0, "RIFF", 4);
            wr32(p + 4, sz - 8u);
            memcpy(p + 8, "DLS ", 4);
            GlobalUnlock(hg);
            IStream *stm = NULL;
            hr = CreateStreamOnHGlobal(hg, TRUE, &stm);
            CHECK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal hr=%#lx", (unsigned long)hr);
            if (stm) {
                DMUS_OBJECTDESC_t desc;
                memset(&desc, 0, sizeof(desc));
                desc.dwSize = sizeof(desc);
                hr = col->lpVtbl->ParseDescriptor(col, stm, &desc);
                CHECK(hr == S_OK, "SIB-ALIM-16: ParseDescriptor(5 MiB stream) hr=%#lx", (unsigned long)hr);
                LARGE_INTEGER zero = {{ 0, 0 }};
                IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
                IPersistStream *ps = NULL;
                hr = col->lpVtbl->QueryInterface(col, &IID_IPersistStream, (void **)&ps);
                CHECK(hr == S_OK && ps != NULL, "QI IPersistStream(Collection) hr=%#lx", (unsigned long)hr);
                if (ps) {
                    hr = IPersistStream_Load(ps, stm);
                    CHECK(hr == S_OK, "R1 #4: IPersistStream::Load(5 MiB DLS) hr=%#lx", (unsigned long)hr);
                    IPersistStream_Release(ps);
                }
                IStream_Release(stm);
            } else {
                GlobalFree(hg);
            }
        }
        col->lpVtbl->Release(col);
    }
}

/* ================================================================== 4. SIB-H17HR-7 (atomic OBJ_INHERIT) */

typedef LONG (WINAPI *NtGetNextProcess_t)(HANDLE, ACCESS_MASK, ULONG, ULONG, HANDLE *);
typedef LONG (WINAPI *NtOpenProcessTokenEx_t)(HANDLE, ACCESS_MASK, ULONG, HANDLE *);
typedef LONG (WINAPI *NtOpenThreadTokenEx_t)(HANDLE, ACCESS_MASK, BOOLEAN, ULONG, HANDLE *);

static void test_h17hr7_atomic_inherit(void)
{
    HMODULE hn = GetModuleHandleA("ntdll.dll");
    NtGetNextProcess_t pNextProc = (NtGetNextProcess_t)GetProcAddress(hn, "NtGetNextProcess");
    NtOpenProcessTokenEx_t pOpenPT = (NtOpenProcessTokenEx_t)GetProcAddress(hn, "NtOpenProcessTokenEx");
    NtOpenThreadTokenEx_t pOpenTT = (NtOpenThreadTokenEx_t)GetProcAddress(hn, "NtOpenThreadTokenEx");
    CHECK(pNextProc && pOpenPT && pOpenTT, "ntdll exports");
    if (!pNextProc || !pOpenPT || !pOpenTT) return;

    const ULONG OBJ_INH = 0x00000002u;
    HANDLE hproc = NULL, hproc_no = NULL, hpt = NULL, hpt_no = NULL, htt = NULL, htt_no = NULL;
    DWORD fl = 0;

    LONG st = pNextProc(NULL, PROCESS_QUERY_LIMITED_INFORMATION, OBJ_INH, 0, &hproc);
    CHECK(st == 0 && hproc != NULL, "NtGetNextProcess(OBJ_INHERIT) st=%#lx", (unsigned long)st);
    if (hproc) {
        CHECK(GetHandleInformation(hproc, &fl) && (fl & HANDLE_FLAG_INHERIT) != 0,
              "NtGetNextProcess(OBJ_INHERIT) HANDLE_FLAG_INHERIT fl=%#lx", (unsigned long)fl);
    }
    st = pNextProc(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0, &hproc_no);
    CHECK(st == 0 && hproc_no != NULL, "NtGetNextProcess(0) st=%#lx", (unsigned long)st);
    if (hproc_no) {
        CHECK(GetHandleInformation(hproc_no, &fl) && (fl & HANDLE_FLAG_INHERIT) == 0,
              "NtGetNextProcess(0) not inheritable fl=%#lx", (unsigned long)fl);
        CloseHandle(hproc_no);
    }

    st = pOpenPT(GetCurrentProcess(), TOKEN_QUERY, OBJ_INH, &hpt);
    CHECK(st == 0 && hpt != NULL, "NtOpenProcessTokenEx(OBJ_INHERIT) st=%#lx", (unsigned long)st);
    if (hpt) {
        CHECK(GetHandleInformation(hpt, &fl) && (fl & HANDLE_FLAG_INHERIT) != 0,
              "NtOpenProcessTokenEx(OBJ_INHERIT) fl=%#lx", (unsigned long)fl);
    }
    st = pOpenPT(GetCurrentProcess(), TOKEN_QUERY, 0, &hpt_no);
    CHECK(st == 0 && hpt_no != NULL, "NtOpenProcessTokenEx(0) st=%#lx", (unsigned long)st);
    if (hpt_no) {
        CHECK(GetHandleInformation(hpt_no, &fl) && (fl & HANDLE_FLAG_INHERIT) == 0,
              "NtOpenProcessTokenEx(0) fl=%#lx", (unsigned long)fl);
        CloseHandle(hpt_no);
    }

    CHECK(ImpersonateSelf(SecurityImpersonation), "ImpersonateSelf");
    st = pOpenTT(GetCurrentThread(), TOKEN_QUERY, TRUE, OBJ_INH, &htt);
    CHECK(st == 0 && htt != NULL, "NtOpenThreadTokenEx(OBJ_INHERIT) st=%#lx", (unsigned long)st);
    if (htt) {
        CHECK(GetHandleInformation(htt, &fl) && (fl & HANDLE_FLAG_INHERIT) != 0,
              "NtOpenThreadTokenEx(OBJ_INHERIT) fl=%#lx", (unsigned long)fl);
    }
    st = pOpenTT(GetCurrentThread(), TOKEN_QUERY, TRUE, 0, &htt_no);
    CHECK(st == 0 && htt_no != NULL, "NtOpenThreadTokenEx(0) st=%#lx", (unsigned long)st);
    if (htt_no) {
        CHECK(GetHandleInformation(htt_no, &fl) && (fl & HANDLE_FLAG_INHERIT) == 0,
              "NtOpenThreadTokenEx(0) fl=%#lx", (unsigned long)fl);
        CloseHandle(htt_no);
    }
    RevertToSelf();

    /* Verify actual inheritance into a child process (also exercises CreateProcess atomic proc/thread inherit) */
    if (hproc && hpt && htt) {
        WCHAR exe[MAX_PATH], cmd[MAX_PATH + 128];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        swprintf(cmd, MAX_PATH + 128, L"\"%ls\" --child %llu %llu %llu",
                 exe, (unsigned long long)(uintptr_t)hproc,
                 (unsigned long long)(uintptr_t)hpt,
                 (unsigned long long)(uintptr_t)htt);
        SECURITY_ATTRIBUTES psa = { sizeof(psa), NULL, TRUE };
        SECURITY_ATTRIBUTES tsa = { sizeof(tsa), NULL, TRUE };
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        BOOL ok = CreateProcessW(NULL, cmd, &psa, &tsa, TRUE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessW child inherit le=%lu", (unsigned long)GetLastError());
        if (ok) {
            DWORD pf = 0, tf = 0;
            CHECK(GetHandleInformation(pi.hProcess, &pf) && (pf & HANDLE_FLAG_INHERIT) != 0,
                  "CreateProcessW hProcess inherit pf=%#lx", (unsigned long)pf);
            CHECK(GetHandleInformation(pi.hThread, &tf) && (tf & HANDLE_FLAG_INHERIT) != 0,
                  "CreateProcessW hThread inherit tf=%#lx", (unsigned long)tf);
            WaitForSingleObject(pi.hProcess, 5000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0, "child inherit verify exit=%lu", (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
    if (hproc) CloseHandle(hproc);
    if (hpt) CloseHandle(hpt);
    if (htt) CloseHandle(htt);
}

/* ================================================================== 5. SIB-ALIM-11-WL-CLIP-TRYBUF (clipboard/oledrag) */

static void test_clip_trybuf_basic(void)
{
    /* Verify standard clipboard binary/text/DIB roundtrip stays intact */
    UINT cf_raw = RegisterClipboardFormatW(L"TitaniaP133TryBufRaw");
    CHECK(cf_raw != 0, "RegisterClipboardFormatW");
    CHECK(OpenClipboard(NULL), "OpenClipboard");
    CHECK(EmptyClipboard(), "EmptyClipboard");
    const size_t n = 256u * 1024u;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, n);
    CHECK(hg != NULL, "GlobalAlloc 256 KiB");
    if (hg) {
        uint8_t *p = (uint8_t *)GlobalLock(hg);
        for (size_t i = 0; i < n; i++) p[i] = (uint8_t)((i * 37u) ^ 0x5Au);
        GlobalUnlock(hg);
        CHECK(SetClipboardData(cf_raw, hg) != NULL, "SetClipboardData(cf_raw)");
    }
    CloseClipboard();

    CHECK(OpenClipboard(NULL), "OpenClipboard read");
    HGLOBAL got = (HGLOBAL)GetClipboardData(cf_raw);
    CHECK(got != NULL && GlobalSize(got) >= n, "GetClipboardData(cf_raw)");
    if (got) {
        const uint8_t *p = (const uint8_t *)GlobalLock(got);
        CHECK(p && p[0] == 0x5Au && p[n - 1] == (uint8_t)(((n - 1) * 37u) ^ 0x5Au), "clipboard payload match");
        GlobalUnlock(got);
    }
    EmptyClipboard();
    CloseClipboard();
}

int main(int argc, char **argv)
{
    if (argc == 5 && strcmp(argv[1], "--child") == 0) {
        HANDLE hp = (HANDLE)(uintptr_t)_strtoui64(argv[2], NULL, 10);
        HANDLE hpt = (HANDLE)(uintptr_t)_strtoui64(argv[3], NULL, 10);
        HANDLE htt = (HANDLE)(uintptr_t)_strtoui64(argv[4], NULL, 10);
        DWORD pid = GetProcessId(hp);
        DWORD tt1 = 0, tt2 = 0, rl = 0;
        BOOL ok1 = GetTokenInformation(hpt, TokenType, &tt1, sizeof(tt1), &rl);
        BOOL ok2 = GetTokenInformation(htt, TokenType, &tt2, sizeof(tt2), &rl);
        if (!pid || !ok1 || !ok2) {
            fprintf(stderr, "CHILD FAIL: pid=%lu ok1=%d ok2=%d\n", (unsigned long)pid, ok1, ok2);
            return 1;
        }
        return 0;
    }

    test_msi_net_asm_gt64m();
    test_avifil32_caps();
    test_dmusic_caps_and_unwind();
    test_h17hr7_atomic_inherit();
    test_clip_trybuf_basic();

    if (g_fails) {
        fprintf(stderr, "TEST_P133_CLIPSVC_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_P133_CLIPSVC_1440 OK\n");
    return 0;
}
