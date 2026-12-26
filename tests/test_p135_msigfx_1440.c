/* Regression test for Bug Hunt 18 & DXSETUP post-Push-135 MSI/MSHTML/D2D1/DWrite/Display/DComp tail fixes:
 *  1. src/msi_package.cpp: DXS-1/2 leaf-symlink unlink (host sentinel untouched), dangling leaf symlink,
 *     read-only target overwrite, security rejection of escaping dir symlink & leaf dir-target symlink,
 *     DuplicateFile read-only/symlink target.
 *  2. src/p2_web_mshtml_classes.cpp: R1-P133-MSHTML-HOSTSITE guest-heap staging in host_get_client_site /
 *     host_get_site, no host .rodata IIDs in guest QueryInterface/QueryService, unbounded read_wstr (>65536).
 *  3. src/d2d1_effect.cpp & src/d2d1_target.cpp: H18F-7 no .rodata IIDs in custom effect QI (19 sites),
 *     custom_effect_bounds ImgRef/inputs SEH unwind safety (no COM ref leak on guest SEH unwind),
 *     H18F-12 CreateSharedBitmap IWICBitmapLock stack IID, H18F-14 uncapped GetMaximumSupportedFeatureLevel
 *     (>65536) and GetEffectRequiredInputRectangles (>65536).
 *  4. src/dwrite.cpp & src/dwrite_fallback.cpp: H18F-14 uncapped CreateCustomFontFileReference (>65536 key),
 *     dwrite_font_files_equal (>65536), FontFallbackBuilder::AddMapping (>4096 families & >4096-char name),
 *     FontFallback1::MapCharacters (>4096 axis values).
 *  5. src/dcomp_xform.inc: H18A-5-XFORM uncapped CreateTransformGroup (>4096 transforms).
 *  6. src/user32_display.cpp: H18A-9-DISPLAY dynamic display/monitor structures & SetDisplayConfig width >16384.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleidl.h>
#include <dwrite_3.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <wincodec.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static volatile LONG g_pass = 0;
static volatile LONG g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

#define SLOT(obj, idx) (((void **)(*(void **)(obj)))[(idx)])

static void check_guest_ptr(const void *p, const char *what, int require_heap)
{
    CHECK(p != NULL, "%s: ptr is NULL", what);
    if (!p) return;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    SIZE_T r = VirtualQuery(p, &mbi, sizeof mbi);
    CHECK(r == sizeof(mbi) && mbi.State == MEM_COMMIT,
          "%s: ptr=%p not in committed guest VM (vq=%lu state=0x%lx)",
          what, p, (unsigned long)r, (unsigned long)mbi.State);
#if !defined(_WIN64)
    CHECK((uintptr_t)p < 0x7FFF0000u, "%s: i386 ptr=%p exceeds 2GiB user limit", what, p);
#endif
    if (require_heap) {
        BOOL hv = HeapValidate(GetProcessHeap(), 0, p);
        CHECK(hv != 0, "%s: ptr=%p not on guest process heap", what, p);
    }
}

/* ---- VEH + setjmp helper for SEH unwind tests ---- */
static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;
#define TEST_SEH_CODE 0xE0135144u

static LONG WINAPI test_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid &&
        ep->ExceptionRecord->ExceptionCode == TEST_SEH_CODE) {
        g_veh_armed = 0;
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * 1. MSI package: DXS-1/2 leaf-symlink unlink + read-only overwrite + safety
 * ========================================================================= */
typedef DWORD MSIHANDLE_;
typedef UINT (WINAPI *pfn_MsiOpenDatabaseW)(LPCWSTR, LPCWSTR, MSIHANDLE_ *);
typedef UINT (WINAPI *pfn_MsiDatabaseOpenViewW)(MSIHANDLE_, LPCWSTR, MSIHANDLE_ *);
typedef UINT (WINAPI *pfn_MsiViewExecute)(MSIHANDLE_, MSIHANDLE_);
typedef UINT (WINAPI *pfn_MsiViewClose)(MSIHANDLE_);
typedef UINT (WINAPI *pfn_MsiDatabaseCommit)(MSIHANDLE_);
typedef UINT (WINAPI *pfn_MsiCloseHandle)(MSIHANDLE_);
typedef UINT (WINAPI *pfn_MsiInstallProductW)(LPCWSTR, LPCWSTR);
typedef UINT (WINAPI *pfn_MsiSetInternalUI)(DWORD, HWND *);

static pfn_MsiOpenDatabaseW     pMsiOpenDatabaseW;
static pfn_MsiDatabaseOpenViewW pMsiDatabaseOpenViewW;
static pfn_MsiViewExecute       pMsiViewExecute;
static pfn_MsiViewClose         pMsiViewClose;
static pfn_MsiDatabaseCommit    pMsiDatabaseCommit;
static pfn_MsiCloseHandle       pMsiCloseHandle;
static pfn_MsiInstallProductW   pMsiInstallProductW;
static pfn_MsiSetInternalUI     pMsiSetInternalUI;

static UINT msi_sql(MSIHANDLE_ db, const WCHAR *q)
{
    MSIHANDLE_ v = 0;
    UINT r = pMsiDatabaseOpenViewW(db, q, &v);
    if (r) return r;
    r = pMsiViewExecute(v, 0);
    pMsiViewClose(v);
    pMsiCloseHandle(v);
    return r;
}

static BOOL write_file_str(const WCHAR *path, const char *s)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, s, (DWORD)strlen(s), &wr, NULL) && wr == strlen(s);
    CloseHandle(h);
    return ok;
}

static BOOL read_file_str(const WCHAR *path, char *buf, size_t cap)
{
    buf[0] = 0;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD rd = 0;
    BOOL ok = ReadFile(h, buf, (DWORD)(cap - 1), &rd, NULL);
    CloseHandle(h);
    if (ok) buf[rd] = 0;
    return ok;
}

static BOOL build_test_msi(const WCHAR *msi_path, const WCHAR *prod_guid, const WCHAR *comp_guid,
                           const WCHAR *fname, const WCHAR *dup_name)
{
    DeleteFileW(msi_path);
    MSIHANDLE_ db = 0;
    if (pMsiOpenDatabaseW(msi_path, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &db) != 0) return FALSE;
    UINT r = 0;
    r |= msi_sql(db, L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)");
    r |= msi_sql(db, L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)");
    r |= msi_sql(db, L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
    r |= msi_sql(db, L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)");
    r |= msi_sql(db, L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)");
    r |= msi_sql(db, L"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)");
    r |= msi_sql(db, L"CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64), `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)");
    r |= msi_sql(db, L"CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)");
    if (dup_name)
        r |= msi_sql(db, L"CREATE TABLE `DuplicateFile` (`FileKey` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `File_` CHAR(72) NOT NULL, `DestName` CHAR(255), `DestFolder` CHAR(72) PRIMARY KEY `FileKey`)");
    r |= msi_sql(db, L"CREATE TABLE `Shortcut` (`Shortcut` CHAR(72) NOT NULL, `Directory_` CHAR(72) NOT NULL, `Name` CHAR(128) NOT NULL, `Component_` CHAR(72) NOT NULL, `Target` CHAR(72) NOT NULL, `Arguments` CHAR(255), `Description` CHAR(255), `Hotkey` SHORT, `Icon_` CHAR(72), `IconIndex` SHORT, `ShowCmd` SHORT, `WkDir` CHAR(72) PRIMARY KEY `Shortcut`)");

    WCHAR q[1024];
    swprintf(q, 1024, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '%ls')", prod_guid);
    r |= msi_sql(db, q);
    r |= msi_sql(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'P135MsiTest')");
    r |= msi_sql(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
    r |= msi_sql(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
    r |= msi_sql(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('REINSTALLMODE', 'amus')");
    r |= msi_sql(db, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    r |= msi_sql(db, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('INSTDIR', 'TARGETDIR', '.')");
    r |= msi_sql(db, L"INSERT INTO `Feature` (`Feature`, `Feature_Parent`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('Main', '', 'Main', 'Main', 1, 1, 'INSTDIR', 0)");
    swprintf(q, 1024, L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath`) VALUES ('Comp1', '%ls', 'INSTDIR', 0, '', 'File1')", comp_guid);
    r |= msi_sql(db, q);
    r |= msi_sql(db, L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'Comp1')");
    swprintf(q, 1024, L"INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Version`, `Language`, `Attributes`, `Sequence`) VALUES ('File1', 'Comp1', '%ls', 12, '', '', 8192, 1)", fname);
    r |= msi_sql(db, q);
    r |= msi_sql(db, L"INSERT INTO `Media` (`DiskId`, `LastSequence`, `DiskPrompt`, `Cabinet`, `VolumeLabel`, `Source`) VALUES (1, 1, '', '', '', '')");
    if (dup_name) {
        swprintf(q, 1024, L"INSERT INTO `DuplicateFile` (`FileKey`, `Component_`, `File_`, `DestName`, `DestFolder`) VALUES ('Dup1', 'Comp1', 'File1', '%ls', 'INSTDIR')", dup_name);
        r |= msi_sql(db, q);
    }
    r |= msi_sql(db, L"INSERT INTO `Shortcut` (`Shortcut`, `Directory_`, `Name`, `Component_`, `Target`, `Arguments`, `Description`, `Hotkey`, `Icon_`, `IconIndex`, `ShowCmd`, `WkDir`) VALUES ('Sc1', 'INSTDIR', 'p135link', 'Comp1', 'Main', '', 'P135Link', 0, '', 0, 1, 'INSTDIR')");
    r |= msi_sql(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CostInitialize', '', 800)");
    r |= msi_sql(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('FileCost', '', 900)");
    r |= msi_sql(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CostFinalize', '', 1000)");
    r |= msi_sql(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallInitialize', '', 1500)");
    r |= msi_sql(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallFiles', '', 4000)");
    if (dup_name)
        r |= msi_sql(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('DuplicateFiles', '', 4210)");
    r |= msi_sql(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CreateShortcuts', '', 4500)");
    r |= msi_sql(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallFinalize', '', 6600)");
    r |= pMsiDatabaseCommit(db);
    pMsiCloseHandle(db);
    return r == 0;
}

static void test_msi_dxs12(void)
{
    HMODULE hmsi = LoadLibraryA("msi.dll");
    CHECK(hmsi != NULL, "LoadLibrary(msi.dll)");
    if (!hmsi) return;
    pMsiOpenDatabaseW     = (pfn_MsiOpenDatabaseW)(void *)GetProcAddress(hmsi, "MsiOpenDatabaseW");
    pMsiDatabaseOpenViewW = (pfn_MsiDatabaseOpenViewW)(void *)GetProcAddress(hmsi, "MsiDatabaseOpenViewW");
    pMsiViewExecute       = (pfn_MsiViewExecute)(void *)GetProcAddress(hmsi, "MsiViewExecute");
    pMsiViewClose         = (pfn_MsiViewClose)(void *)GetProcAddress(hmsi, "MsiViewClose");
    pMsiDatabaseCommit    = (pfn_MsiDatabaseCommit)(void *)GetProcAddress(hmsi, "MsiDatabaseCommit");
    pMsiCloseHandle       = (pfn_MsiCloseHandle)(void *)GetProcAddress(hmsi, "MsiCloseHandle");
    pMsiInstallProductW   = (pfn_MsiInstallProductW)(void *)GetProcAddress(hmsi, "MsiInstallProductW");
    pMsiSetInternalUI     = (pfn_MsiSetInternalUI)(void *)GetProcAddress(hmsi, "MsiSetInternalUI");
    if (!pMsiOpenDatabaseW || !pMsiInstallProductW) { CHECK(0, "msi exports missing"); return; }
    pMsiSetInternalUI(2 /* INSTALLUILEVEL_NONE */, NULL);

    DWORD pid = GetCurrentProcessId();
    WCHAR base[MAX_PATH], srcdir[MAX_PATH], instdir[MAX_PATH], hostdir[MAX_PATH];
    swprintf(base, MAX_PATH, L"C:\\tt_p135_msi_%lu", (unsigned long)pid);
    swprintf(srcdir, MAX_PATH, L"%ls\\src", base);
    swprintf(instdir, MAX_PATH, L"%ls\\inst", base);
    swprintf(hostdir, MAX_PATH, L"Z:\\tmp\\tt_p135_host_%lu", (unsigned long)pid);
    CreateDirectoryW(base, NULL);
    CreateDirectoryW(srcdir, NULL);
    CreateDirectoryW(instdir, NULL);
    CreateDirectoryW(hostdir, NULL);

    WCHAR srcfile[MAX_PATH], msi1[MAX_PATH], target[MAX_PATH], dup_tgt[MAX_PATH], lnk_tgt[MAX_PATH], sentinel[MAX_PATH], cmd[512];
    swprintf(srcfile, MAX_PATH, L"%ls\\payload.txt", srcdir);
    swprintf(msi1, MAX_PATH, L"%ls\\pkg1.msi", srcdir);
    swprintf(target, MAX_PATH, L"%ls\\payload.txt", instdir);
    swprintf(dup_tgt, MAX_PATH, L"%ls\\dup.txt", instdir);
    swprintf(lnk_tgt, MAX_PATH, L"%ls\\p135link.lnk", instdir);
    swprintf(sentinel, MAX_PATH, L"%ls\\host_sentinel.txt", hostdir);

    CHECK(write_file_str(srcfile, "MSI_NEW_DATA"), "write payload src");
    CHECK(write_file_str(sentinel, "HOST_SENTINEL"), "write host sentinel");
    CHECK(build_test_msi(msi1, L"{A1350001-1440-4000-8000-000000000001}", L"{B1350001-1440-4000-8000-000000000001}",
                         L"payload.txt", L"dup.txt"), "build pkg1.msi");

    /* 1a: DXS-1 leaf symlink pointing outside drive_c -> must unlink symlink & install regular file/shortcut, leaving sentinel untouched */
    DeleteFileW(target);
    DeleteFileW(dup_tgt);
    DeleteFileW(lnk_tgt);
    BOOL sl1 = CreateSymbolicLinkW(target, sentinel, 0);
    BOOL sl2 = CreateSymbolicLinkW(dup_tgt, sentinel, 0);
    BOOL sl3 = CreateSymbolicLinkW(lnk_tgt, sentinel, 0);
    CHECK(sl1 && sl2 && sl3, "CreateSymbolicLinkW leaf symlinks err=%lu", (unsigned long)GetLastError());
    swprintf(cmd, 512, L"INSTDIR=%ls", instdir);
    UINT ur = pMsiInstallProductW(msi1, cmd);
    CHECK(ur == ERROR_SUCCESS, "MSI install over leaf symlink failed: %u", ur);
    char buf[64], sbuf[64];
    CHECK(read_file_str(target, buf, sizeof buf) && strcmp(buf, "MSI_NEW_DATA") == 0,
          "target after leaf-symlink install: '%s'", buf);
    CHECK(read_file_str(dup_tgt, buf, sizeof buf) && strcmp(buf, "MSI_NEW_DATA") == 0,
          "dup_tgt after leaf-symlink install: '%s'", buf);
    CHECK(read_file_str(sentinel, sbuf, sizeof sbuf) && strcmp(sbuf, "HOST_SENTINEL") == 0,
          "host sentinel was corrupted: '%s'", sbuf);
    DWORD attr = GetFileAttributesW(target);
    CHECK(attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_REPARSE_POINT),
          "target is still a symlink attr=%#lx", (unsigned long)attr);
    DWORD lattr = GetFileAttributesW(lnk_tgt);
    CHECK(lattr != INVALID_FILE_ATTRIBUTES && !(lattr & FILE_ATTRIBUTE_REPARSE_POINT),
          "shortcut is still a symlink attr=%#lx", (unsigned long)lattr);

    /* 1b: DXS-1 dangling leaf symlink -> must unlink & install */
    DeleteFileW(target);
    DeleteFileW(dup_tgt);
    WCHAR missing_host[MAX_PATH];
    swprintf(missing_host, MAX_PATH, L"%ls\\does_not_exist.txt", hostdir);
    CHECK(CreateSymbolicLinkW(target, missing_host, 0), "CreateSymbolicLinkW dangling");
    ur = pMsiInstallProductW(msi1, cmd);
    CHECK(ur == ERROR_SUCCESS, "MSI install over dangling leaf symlink failed: %u", ur);
    CHECK(read_file_str(target, buf, sizeof buf) && strcmp(buf, "MSI_NEW_DATA") == 0,
          "target after dangling-symlink install: '%s'", buf);
    CHECK(GetFileAttributesW(missing_host) == INVALID_FILE_ATTRIBUTES,
          "dangling target was created outside drive_c!");

    /* 1c: DXS-2 read-only regular file target (and DuplicateFile + Shortcut read-only targets) -> must clear READONLY & overwrite */
    CHECK(write_file_str(srcfile, "MSI_RO_OVERW"), "rewrite payload src");
    CHECK(SetFileAttributesW(target, FILE_ATTRIBUTE_READONLY), "set target readonly");
    CHECK(SetFileAttributesW(dup_tgt, FILE_ATTRIBUTE_READONLY), "set dup_tgt readonly");
    CHECK(SetFileAttributesW(lnk_tgt, FILE_ATTRIBUTE_READONLY), "set lnk_tgt readonly");
    ur = pMsiInstallProductW(msi1, cmd);
    CHECK(ur == ERROR_SUCCESS, "MSI install over readonly targets failed: %u", ur);
    CHECK(read_file_str(target, buf, sizeof buf) && strcmp(buf, "MSI_RO_OVERW") == 0,
          "target after readonly overwrite: '%s'", buf);
    CHECK(read_file_str(dup_tgt, buf, sizeof buf) && strcmp(buf, "MSI_RO_OVERW") == 0,
          "dup_tgt after readonly overwrite: '%s'", buf);
    lattr = GetFileAttributesW(lnk_tgt);
    CHECK(lattr != INVALID_FILE_ATTRIBUTES && !(lattr & FILE_ATTRIBUTE_READONLY),
          "shortcut readonly bit not cleared after overwrite attr=%#lx", (unsigned long)lattr);

    /* 1d: Security negative test: escaping directory symlink must be rejected */
    WCHAR escdir[MAX_PATH], esc_out[MAX_PATH];
    swprintf(escdir, MAX_PATH, L"%ls\\escdir", base);
    swprintf(esc_out, MAX_PATH, L"%ls\\payload.txt", hostdir);
    DeleteFileW(esc_out);
    RemoveDirectoryW(escdir);
    CHECK(CreateSymbolicLinkW(escdir, hostdir, SYMBOLIC_LINK_FLAG_DIRECTORY), "CreateSymbolicLinkW escdir");
    swprintf(cmd, 512, L"INSTDIR=%ls", escdir);
    ur = pMsiInstallProductW(msi1, cmd);
    CHECK(ur != ERROR_SUCCESS, "MSI install into escaping dir symlink unexpectedly succeeded!");
    CHECK(GetFileAttributesW(esc_out) == INVALID_FILE_ATTRIBUTES, "escaping dir symlink wrote outside drive_c!");

    /* 1e: Security negative test: leaf symlink pointing to a directory must NOT be unlinked */
    WCHAR dirlink[MAX_PATH];
    swprintf(dirlink, MAX_PATH, L"%ls\\payload.txt", instdir);
    SetFileAttributesW(dirlink, FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(dirlink);
    CHECK(CreateSymbolicLinkW(dirlink, hostdir, SYMBOLIC_LINK_FLAG_DIRECTORY), "CreateSymbolicLinkW dir-target leaf");
    swprintf(cmd, 512, L"INSTDIR=%ls", instdir);
    ur = pMsiInstallProductW(msi1, cmd);
    CHECK(ur != ERROR_SUCCESS, "MSI install over dir-target leaf symlink unexpectedly succeeded!");
    DWORD dl_attr = GetFileAttributesW(dirlink);
    CHECK(dl_attr != INVALID_FILE_ATTRIBUTES && (dl_attr & FILE_ATTRIBUTE_REPARSE_POINT),
          "dir-target leaf symlink was unlinked! attr=%#lx", (unsigned long)dl_attr);

    /* Cleanup */
    RemoveDirectoryW(dirlink);
    RemoveDirectoryW(escdir);
    SetFileAttributesW(lnk_tgt, FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(lnk_tgt);
    SetFileAttributesW(dup_tgt, FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(dup_tgt);
    DeleteFileW(srcfile);
    DeleteFileW(msi1);
    DeleteFileW(sentinel);
    RemoveDirectoryW(instdir);
    RemoveDirectoryW(srcdir);
    RemoveDirectoryW(base);
    RemoveDirectoryW(hostdir);
}

/* =========================================================================
 * 2. MSHTML: R1-P133-MSHTML-HOSTSITE guest-heap staging + .rodata IIDs + MAX_WEB_CHARS
 * ========================================================================= */
static const GUID CLSID_HTMLDocument_L = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0, 0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID IID_IOleObject_L     = { 0x00000112, 0x0000, 0x0000, { 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IPersistStreamInit_L = { 0x7FD52380, 0x4E07, 0x101B, { 0xAE,0x2D, 0x08,0x00,0x2B,0x2E,0xC7,0x13 } };

typedef struct {
    void **vtbl;
    LONG refs;
    int qi_calls;
} MockClientSite;

static HRESULT STDMETHODCALLTYPE mcs_qi(MockClientSite *s, REFIID riid, void **ppv)
{
    s->qi_calls++;
    check_guest_ptr(riid, "mshtml client_site QI riid", 1);
    check_guest_ptr(ppv, "mshtml client_site QI ppv", 0);
    if (ppv) {
        BOOL on_heap = HeapValidate(GetProcessHeap(), 0, ppv) ||
                       HeapValidate(GetProcessHeap(), 0, (const char *)ppv - sizeof(GUID));
        CHECK(on_heap != 0, "mshtml client_site QI ppv=%p not in guest process heap block", (void *)ppv);
        *ppv = NULL;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mcs_ar(MockClientSite *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE mcs_rl(MockClientSite *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE mcs_stub(MockClientSite *s) { (void)s; return E_NOTIMPL; }
static void *g_mcs_vtbl[9] = {
    (void *)mcs_qi, (void *)mcs_ar, (void *)mcs_rl,
    (void *)mcs_stub, (void *)mcs_stub, (void *)mcs_stub,
    (void *)mcs_stub, (void *)mcs_stub, (void *)mcs_stub
};

static void test_mshtml_hostsite_and_caps(void)
{
    IUnknown *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument_L, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance(HTMLDocument) hr=%#lx", (unsigned long)hr);
    if (!doc) return;

    void *oo = NULL;
    hr = IUnknown_QueryInterface(doc, &IID_IOleObject_L, &oo);
    CHECK(SUCCEEDED(hr) && oo != NULL, "QI IOleObject hr=%#lx", (unsigned long)hr);
    if (oo) {
        MockClientSite mcs = { g_mcs_vtbl, 1, 0 };
        /* IOleObject::SetClientSite is slot 3 */
        hr = ((HRESULT (WINAPI *)(void *, void *))SLOT(oo, 3))(oo, &mcs);
        CHECK(SUCCEEDED(hr), "SetClientSite hr=%#lx", (unsigned long)hr);

        /* Trigger host_get_client_site via IPersistStreamInit::InitNew + message pump */
        void *psi = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(doc, &IID_IPersistStreamInit_L, &psi)) && psi) {
            /* IPersistStreamInit::InitNew is slot 8 */
            ((HRESULT (WINAPI *)(void *))SLOT(psi, 8))(psi);
            MSG msg;
            for (int i = 0; i < 16 && PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE); i++) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            IUnknown_Release((IUnknown *)psi);
        }

        /* IOleObject::SetHostNames (slot 5): >65536 WCHARs must succeed (MAX_WEB_CHARS removed) */
        size_t big_len = 70000;
        WCHAR *big = (WCHAR *)malloc((big_len + 1) * sizeof(WCHAR));
        CHECK(big != NULL, "malloc big host name");
        if (big) {
            for (size_t i = 0; i < big_len; i++) big[i] = L'A';
            big[big_len] = 0;
            hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, const WCHAR *))SLOT(oo, 5))(oo, big, L"obj");
            CHECK(SUCCEEDED(hr), "SetHostNames >65536 WCHARs hr=%#lx", (unsigned long)hr);
            free(big);
        }

        /* IOleObject::Close(0) is slot 6: also invokes csp->QueryInterface(IID_IOleClientSite_l) */
        hr = ((HRESULT (WINAPI *)(void *, DWORD))SLOT(oo, 6))(oo, 0);
        CHECK(SUCCEEDED(hr), "IOleObject::Close hr=%#lx", (unsigned long)hr);
        CHECK(mcs.qi_calls >= 1, "expected client_site QueryInterface calls, got %d", mcs.qi_calls);

        /* Detach client site */
        ((HRESULT (WINAPI *)(void *, void *))SLOT(oo, 3))(oo, NULL);
        IUnknown_Release((IUnknown *)oo);
    }
    IUnknown_Release(doc);
}

/* =========================================================================
 * 3. D2D1 Effect & Target: H18F-7 (.rodata IIDs + ImgRef SEH leak) + H18F-12 + H18F-14
 * ========================================================================= */
static const GUID IID_ID2D1Factory1_L      = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_ID2D1EffectImpl_L    = { 0xa248fd3f, 0x3e6c, 0x4e63, { 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9 } };
static const GUID IID_ID2D1TransformNode_L = { 0xb2efe1e7, 0x729f, 0x4102, { 0x94, 0x9f, 0x50, 0x5f, 0xa2, 0x1b, 0xf6, 0x66 } };
static const GUID IID_ID2D1Transform_L     = { 0xef1a287d, 0x342a, 0x4f76, { 0x8f, 0xdb, 0xda, 0x0d, 0x6e, 0xa9, 0xf9, 0x2b } };
static const GUID IID_IWICBitmapLock_L     = { 0x00000123, 0xa8f2, 0x4877, { 0xba, 0x0a, 0xfd, 0x2b, 0x66, 0x45, 0xfb, 0x94 } };
static const GUID CLSID_P135OuterFx        = { 0x1350cafe, 0x1440, 0x4000, { 0x80, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x01 } };
static const GUID CLSID_P135ThrowFx        = { 0x1350cafe, 0x1440, 0x4000, { 0x80, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x02 } };
static const GUID CLSID_D2D1Composite_L    = { 0x48fc9f51, 0xf6ac, 0x48f1, { 0x8b, 0x58, 0x3b, 0x28, 0xac, 0x46, 0xf7, 0x6d } };

typedef struct {
    void **vtbl;
    LONG refs;
    int qi_calls;
    int throw_on_prepare;
    int passthrough_mode;
    int check_fl_done;
    HRESULT fl_hr;
    UINT32 fl_out;
} MockFxObj;

static MockFxObj g_outer_impl, g_outer_xform, g_throw_impl;

static HRESULT STDMETHODCALLTYPE p135_fx_qi(MockFxObj *s, REFIID r, void **out)
{
    s->qi_calls++;
    check_guest_ptr(r, "d2d1_effect guest QI riid", 0);
    check_guest_ptr(out, "d2d1_effect guest QI out", 0);
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ID2D1EffectImpl_L) ||
        IsEqualGUID(r, &IID_ID2D1TransformNode_L) || IsEqualGUID(r, &IID_ID2D1Transform_L)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE p135_fx_ar(MockFxObj *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE p135_fx_rl(MockFxObj *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static UINT32 STDMETHODCALLTYPE p135_fx_incnt(MockFxObj *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE p135_fx_out2in(MockFxObj *s, const D2D1_RECT_L *out_r, D2D1_RECT_L *in_r, UINT32 n)
{
    (void)s;
    for (UINT32 i = 0; i < n; i++) in_r[i] = *out_r;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE p135_fx_in2out(MockFxObj *s, const D2D1_RECT_L *in_r, const D2D1_RECT_L *in_op,
                                                UINT32 n, D2D1_RECT_L *out_r, D2D1_RECT_L *out_op)
{
    (void)s; (void)n;
    *out_r = in_r[0];
    *out_op = in_op[0];
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE p135_fx_inval(MockFxObj *s, UINT32 idx, D2D1_RECT_L in_r, D2D1_RECT_L *out_r)
{
    (void)s; (void)idx; *out_r = in_r; return S_OK;
}
static void *g_p135_xform_vtbl[7] = {
    (void *)p135_fx_qi, (void *)p135_fx_ar, (void *)p135_fx_rl,
    (void *)p135_fx_incnt, (void *)p135_fx_out2in, (void *)p135_fx_in2out, (void *)p135_fx_inval
};

static HRESULT STDMETHODCALLTYPE p135_outer_init(MockFxObj *s, void *ectx, void *graph)
{
    /* H18F-14: ID2D1EffectContext::GetMaximumSupportedFeatureLevel (slot 5) with >65536 levels */
    if (!s->check_fl_done) {
        s->check_fl_done = 1;
        UINT32 cnt = 65537;
        UINT32 *lvls = (UINT32 *)malloc(cnt * sizeof(UINT32));
        if (lvls) {
            for (UINT32 i = 0; i < cnt; i++) lvls[i] = 0xa000u;
            lvls[cnt - 1] = 0xb000u;
            typedef HRESULT (WINAPI *gmfl_t)(void *, const UINT32 *, UINT32, UINT32 *);
            s->fl_out = 0;
            s->fl_hr = ((gmfl_t)SLOT(ectx, 5))(ectx, lvls, cnt, &s->fl_out);
            free(lvls);
        }
    }
    if (s->passthrough_mode) {
        /* ID2D1TransformGraph::SetPassthroughGraph is slot 11 */
        return ((HRESULT (WINAPI *)(void *, UINT32))SLOT(graph, 11))(graph, 0);
    }
    g_outer_xform.vtbl = g_p135_xform_vtbl;
    g_outer_xform.refs = 1;
    g_outer_xform.qi_calls = 0;
    return ((HRESULT (WINAPI *)(void *, void *))SLOT(graph, 4))(graph, &g_outer_xform);
}
static HRESULT STDMETHODCALLTYPE p135_outer_prepare(MockFxObj *s, UINT32 ch)
{
    (void)ch;
    if (s->throw_on_prepare) {
        s->throw_on_prepare = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE p135_outer_setgraph(MockFxObj *s, void *g) { (void)s; (void)g; return S_OK; }
static void *g_p135_impl_vtbl[6] = {
    (void *)p135_fx_qi, (void *)p135_fx_ar, (void *)p135_fx_rl,
    (void *)p135_outer_init, (void *)p135_outer_prepare, (void *)p135_outer_setgraph
};

static int g_next_passthrough = 0;
static HRESULT STDMETHODCALLTYPE p135_outer_factory(IUnknown **out)
{
    memset(&g_outer_impl, 0, sizeof g_outer_impl);
    g_outer_impl.vtbl = g_p135_impl_vtbl;
    g_outer_impl.refs = 1;
    g_outer_impl.passthrough_mode = g_next_passthrough;
    *out = (IUnknown *)&g_outer_impl;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE p135_throw_factory(IUnknown **out)
{
    memset(&g_throw_impl, 0, sizeof g_throw_impl);
    g_throw_impl.vtbl = g_p135_impl_vtbl;
    g_throw_impl.refs = 1;
    g_throw_impl.passthrough_mode = 1;
    *out = (IUnknown *)&g_throw_impl;
    return S_OK;
}

/* Mock IWICBitmapLock for H18F-12 CreateSharedBitmap IID_IWICBitmapLock check */
typedef struct {
    void **vtbl;
    LONG refs;
    int qi_calls;
} MockWicLock;

static HRESULT STDMETHODCALLTYPE mwl_qi(MockWicLock *s, REFIID r, void **out)
{
    s->qi_calls++;
    check_guest_ptr(r, "d2d1_target CreateSharedBitmap IWICBitmapLock QI riid", 0);
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mwl_ar(MockWicLock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE mwl_rl(MockWicLock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static void *g_mwl_vtbl[3] = { (void *)mwl_qi, (void *)mwl_ar, (void *)mwl_rl };

static void test_d2d1_effect_and_target(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    HMODULE hd3d = LoadLibraryA("d3d11.dll");
    typedef HRESULT (WINAPI *pfn_D2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    typedef HRESULT (WINAPI *pfn_D3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
                                                    const D3D_FEATURE_LEVEL *, UINT, UINT,
                                                    ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    pfn_D2D1CreateFactory pD2D1Create = hd2d ? (pfn_D2D1CreateFactory)(void *)GetProcAddress(hd2d, "D2D1CreateFactory") : NULL;
    pfn_D3D11CreateDevice pD3D11Create = hd3d ? (pfn_D3D11CreateDevice)(void *)GetProcAddress(hd3d, "D3D11CreateDevice") : NULL;
    CHECK(pD2D1Create && pD3D11Create, "d2d1/d3d11 exports");
    if (!pD2D1Create || !pD3D11Create) return;

    ID2D1Factory1 *fac = NULL;
    HRESULT hr = pD2D1Create(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1_L, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    ID3D11Device *d3d = NULL;
    ID3D11DeviceContext *d3d_ctx = NULL;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    hr = pD3D11Create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &d3d, &fl, &d3d_ctx);
    if (FAILED(hr))
        hr = pD3D11Create(NULL, D3D_DRIVER_TYPE_WARP, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &d3d, &fl, &d3d_ctx);
    CHECK(SUCCEEDED(hr) && d3d, "D3D11CreateDevice hr=%#lx", (unsigned long)hr);
    if (!d3d) { IUnknown_Release((IUnknown *)fac); return; }

    IDXGIDevice *dxgi = NULL;
    ID2D1Device *d2dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    hr = IUnknown_QueryInterface((IUnknown *)d3d, &IID_IDXGIDevice, (void **)&dxgi);
    if (SUCCEEDED(hr) && dxgi) hr = ID2D1Factory1_CreateDevice(fac, dxgi, &d2dev);
    if (SUCCEEDED(hr) && d2dev) hr = ID2D1Device_CreateDeviceContext(d2dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    CHECK(SUCCEEDED(hr) && dc, "CreateDeviceContext hr=%#lx", (unsigned long)hr);
    if (dc) {
        /* 3a: H18F-12 d2d1_target.cpp CreateSharedBitmap IID_IWICBitmapLock + CreateDxgiSurfaceRenderTarget stack IIDs */
        MockWicLock mwl = { g_mwl_vtbl, 1, 0 };
        ID2D1Bitmap *sbmp = NULL;
        hr = ID2D1RenderTarget_CreateSharedBitmap((ID2D1RenderTarget *)dc, &IID_IWICBitmapLock_L, &mwl, NULL, &sbmp);
        CHECK(hr == E_INVALIDARG && sbmp == NULL && mwl.qi_calls == 1,
              "CreateSharedBitmap IWICBitmapLock hr=%#lx calls=%d", (unsigned long)hr, mwl.qi_calls);

        MockWicLock msurf = { g_mwl_vtbl, 1, 0 };
        D2D1_RENDER_TARGET_PROPERTIES rtp;
        memset(&rtp, 0, sizeof rtp);
        rtp.type = D2D1_RENDER_TARGET_TYPE_DEFAULT;
        rtp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
        rtp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
        ID2D1RenderTarget *dxgi_rt = NULL;
        hr = ID2D1Factory_CreateDxgiSurfaceRenderTarget((ID2D1Factory *)fac, (IDXGISurface *)&msurf, &rtp, &dxgi_rt);
        CHECK(hr == E_INVALIDARG && dxgi_rt == NULL && msurf.qi_calls == 1,
              "CreateDxgiSurfaceRenderTarget stack IID hr=%#lx calls=%d", (unsigned long)hr, msurf.qi_calls);

        /* 3b: Register outer & inner custom effects (outer allows unbounded SetInputCount for OOM test) */
        static const WCHAR xml[] =
            L"<?xml version='1.0'?>"
            L"<Effect>"
            L"  <Property name='DisplayName' type='string' value='P135Fx'/>"
            L"  <Property name='Author' type='string' value='Test'/>"
            L"  <Property name='Category' type='string' value='Test'/>"
            L"  <Property name='Description' type='string' value='Test'/>"
            L"  <Inputs minimum='0' maximum='4294967295'><Input name='Source'/></Inputs>"
            L"</Effect>";
        CHECK(SUCCEEDED(ID2D1Factory1_RegisterEffectFromString(fac, &CLSID_P135OuterFx, xml, NULL, 0, p135_outer_factory)), "Reg OuterFx");
        CHECK(SUCCEEDED(ID2D1Factory1_RegisterEffectFromString(fac, &CLSID_P135ThrowFx, xml, NULL, 0, p135_throw_factory)), "Reg ThrowFx");

        /* Create inner throwing effect and outer transform effect */
        ID2D1Effect *inner_fx = NULL, *outer_fx = NULL;
        g_next_passthrough = 0;
        CHECK(SUCCEEDED(ID2D1DeviceContext_CreateEffect(dc, &CLSID_P135ThrowFx, &inner_fx)) && inner_fx, "Create ThrowFx");
        CHECK(SUCCEEDED(ID2D1DeviceContext_CreateEffect(dc, &CLSID_P135OuterFx, &outer_fx)) && outer_fx, "Create OuterFx");
        CHECK(g_outer_impl.fl_hr == S_OK && g_outer_impl.fl_out == 0xb000u,
              "GetMaximumSupportedFeatureLevel >65536 hr=%#lx out=%#x", (unsigned long)g_outer_impl.fl_hr, g_outer_impl.fl_out);
        CHECK(g_outer_impl.qi_calls >= 1 && g_outer_xform.qi_calls >= 1,
              "custom fx QI calls impl=%d xform=%d", g_outer_impl.qi_calls, g_outer_xform.qi_calls);

        /* Wire inner_fx output -> outer_fx input 0, then trigger SEH unwind inside inner_fx::PrepareForRender
         * while outer_fx's custom_effect_bounds holds `inputs` vector of ImgRefs! */
        if (inner_fx && outer_fx) {
            ID2D1Image *inner_out = NULL, *outer_out = NULL;
            ((void (WINAPI *)(void *, ID2D1Image **))SLOT(inner_fx, 18))(inner_fx, &inner_out);
            ((void (WINAPI *)(void *, ID2D1Image **))SLOT(outer_fx, 18))(outer_fx, &outer_out);
            /* Measure baseline refcount of inner_out BEFORE wiring into outer_fx */
            ULONG base_refs = IUnknown_AddRef((IUnknown *)inner_out) - 1;
            IUnknown_Release((IUnknown *)inner_out);
            ((void (WINAPI *)(void *, UINT32, ID2D1Image *, BOOL))SLOT(outer_fx, 14))(outer_fx, 0, inner_out, TRUE);

            g_throw_impl.throw_on_prepare = 1;
            g_veh_code = 0;
            g_veh_armed = 1;
            D2D1_RECT_F bnd = {};
            if (setjmp(g_veh_jmp) == 0) {
                ID2D1DeviceContext_GetImageLocalBounds(dc, outer_out, &bnd);
                g_veh_armed = 0;
            }
            CHECK(g_veh_code == TEST_SEH_CODE, "SEH unwind from custom_effect_bounds inputs loop");
            /* Detach input 0 so any leaked stack ImgRef keeps inner_out refcount > base_refs */
            ((void (WINAPI *)(void *, UINT32, ID2D1Image *, BOOL))SLOT(outer_fx, 14))(outer_fx, 0, NULL, TRUE);
            ULONG after_refs = IUnknown_AddRef((IUnknown *)inner_out) - 1;
            IUnknown_Release((IUnknown *)inner_out);
            CHECK(after_refs == base_refs, "ImgRef SEH leak in custom_effect_bounds inputs: before=%lu after=%lu",
                  (unsigned long)base_refs, (unsigned long)after_refs);

            /* Same SEH unwind test for passthrough pt_img in custom_effect_bounds! */
            ID2D1Effect *pt_fx = NULL;
            g_next_passthrough = 1;
            CHECK(SUCCEEDED(ID2D1DeviceContext_CreateEffect(dc, &CLSID_P135OuterFx, &pt_fx)) && pt_fx, "Create passthrough fx");
            if (pt_fx) {
                ID2D1Image *pt_out = NULL;
                ((void (WINAPI *)(void *, ID2D1Image **))SLOT(pt_fx, 18))(pt_fx, &pt_out);
                ULONG pt_base = IUnknown_AddRef((IUnknown *)inner_out) - 1;
                IUnknown_Release((IUnknown *)inner_out);
                ((void (WINAPI *)(void *, UINT32, ID2D1Image *, BOOL))SLOT(pt_fx, 14))(pt_fx, 0, inner_out, TRUE);
                g_throw_impl.throw_on_prepare = 1;
                g_veh_code = 0;
                g_veh_armed = 1;
                if (setjmp(g_veh_jmp) == 0) {
                    ID2D1DeviceContext_GetImageLocalBounds(dc, pt_out, &bnd);
                    g_veh_armed = 0;
                }
                CHECK(g_veh_code == TEST_SEH_CODE, "SEH unwind from custom_effect_bounds passthrough");
                ((void (WINAPI *)(void *, UINT32, ID2D1Image *, BOOL))SLOT(pt_fx, 14))(pt_fx, 0, NULL, TRUE);
                ULONG pt_after = IUnknown_AddRef((IUnknown *)inner_out) - 1;
                IUnknown_Release((IUnknown *)inner_out);
                CHECK(pt_after == pt_base, "ImgRef SEH leak in custom_effect_bounds pt_img: before=%lu after=%lu",
                      (unsigned long)pt_base, (unsigned long)pt_after);
                if (pt_out) IUnknown_Release((IUnknown *)pt_out);
                IUnknown_Release((IUnknown *)pt_fx);
            }

            /* 3c: H18F-14 SetInputCount OOM safety (no -fno-exceptions abort) on both CustomEffect & built-in Effect */
            UINT32 orig_custom_in = ((UINT32 (WINAPI *)(void *))SLOT(outer_fx, 17))(outer_fx);
            hr = ((HRESULT (WINAPI *)(void *, UINT32))SLOT(outer_fx, 15))(outer_fx, 0xFFFFFFFFu);
            CHECK(hr == E_OUTOFMEMORY && ((UINT32 (WINAPI *)(void *))SLOT(outer_fx, 17))(outer_fx) == orig_custom_in,
                  "CustomEffect::SetInputCount(0xFFFFFFFF) hr=%#lx cnt=%u", (unsigned long)hr,
                  ((UINT32 (WINAPI *)(void *))SLOT(outer_fx, 17))(outer_fx));

            ID2D1Effect *comp_fx = NULL;
            if (SUCCEEDED(ID2D1DeviceContext_CreateEffect(dc, &CLSID_D2D1Composite_L, &comp_fx)) && comp_fx) {
                UINT32 orig_comp_in = ((UINT32 (WINAPI *)(void *))SLOT(comp_fx, 17))(comp_fx);
                hr = ((HRESULT (WINAPI *)(void *, UINT32))SLOT(comp_fx, 15))(comp_fx, 0xFFFFFFFFu);
                CHECK(hr == E_OUTOFMEMORY && ((UINT32 (WINAPI *)(void *))SLOT(comp_fx, 17))(comp_fx) == orig_comp_in,
                      "Effect::SetInputCount(0xFFFFFFFF) hr=%#lx cnt=%u", (unsigned long)hr,
                      ((UINT32 (WINAPI *)(void *))SLOT(comp_fx, 17))(comp_fx));
                IUnknown_Release((IUnknown *)comp_fx);
            } else {
                CHECK(0, "CreateEffect(CLSID_D2D1Composite) failed");
            }

            /* 3d: H18F-14 GetEffectRequiredInputRectangles with n = 65537 (> 65536 cap in d2d1_target.cpp:3103) */
            UINT32 big_n = 65537;
            D2D1_EFFECT_INPUT_DESCRIPTION *inds = (D2D1_EFFECT_INPUT_DESCRIPTION *)calloc(big_n, sizeof(*inds));
            D2D1_RECT_F *reqs = (D2D1_RECT_F *)calloc(big_n, sizeof(*reqs));
            if (inds && reqs) {
                D2D1_RECT_F rr = { 0.f, 0.f, 8.f, 8.f };
                for (UINT32 i = 0; i < big_n; i++) {
                    inds[i].effect = outer_fx;
                    inds[i].inputIndex = 0;
                    inds[i].inputRectangle = rr;
                }
                hr = ID2D1DeviceContext_GetEffectRequiredInputRectangles(dc, outer_fx, &rr, inds, reqs, big_n);
                CHECK(SUCCEEDED(hr) && reqs[big_n - 1].right == 8.f,
                      "GetEffectRequiredInputRectangles n=65537 hr=%#lx", (unsigned long)hr);
            }
            free(inds);
            free(reqs);

            if (outer_out) IUnknown_Release((IUnknown *)outer_out);
            if (inner_out) IUnknown_Release((IUnknown *)inner_out);
            IUnknown_Release((IUnknown *)outer_fx);
            IUnknown_Release((IUnknown *)inner_fx);
        }
        ID2D1Factory1_UnregisterEffect(fac, &CLSID_P135OuterFx);
        ID2D1Factory1_UnregisterEffect(fac, &CLSID_P135ThrowFx);
        IUnknown_Release((IUnknown *)dc);
    }
    if (d2dev) IUnknown_Release((IUnknown *)d2dev);
    if (dxgi) IUnknown_Release((IUnknown *)dxgi);
    if (d3d_ctx) IUnknown_Release((IUnknown *)d3d_ctx);
    IUnknown_Release((IUnknown *)d3d);
    IUnknown_Release((IUnknown *)fac);
}

/* =========================================================================
 * 4. DirectWrite & Fallback: H18F-14 remaining artificial caps
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
} MockFileLoader;
static HRESULT STDMETHODCALLTYPE mfl_qi(MockFileLoader *s, REFIID r, void **out) { (void)r; *out = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG STDMETHODCALLTYPE mfl_ar(MockFileLoader *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE mfl_rl(MockFileLoader *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE mfl_create(MockFileLoader *s, const void *k, UINT32 ks, IDWriteFontFileStream **o) { (void)s; (void)k; (void)ks; *o = NULL; return E_NOTIMPL; }
static void *g_mfl_vtbl[4] = { (void *)mfl_qi, (void *)mfl_ar, (void *)mfl_rl, (void *)mfl_create };

typedef struct {
    const IDWriteTextAnalysisSourceVtbl *lpVtbl;
    const WCHAR *text;
    UINT32 len;
} SimpleTextSrc;
static HRESULT STDMETHODCALLTYPE sts_qi(IDWriteTextAnalysisSource *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE sts_ref(IDWriteTextAnalysisSource *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE sts_at(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    SimpleTextSrc *st = (SimpleTextSrc *)s;
    if (pos >= st->len) { *t = NULL; *n = 0; return S_OK; }
    *t = st->text + pos; *n = st->len - pos; return S_OK;
}
static HRESULT STDMETHODCALLTYPE sts_before(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    SimpleTextSrc *st = (SimpleTextSrc *)s;
    if (pos == 0 || pos > st->len) { *t = NULL; *n = 0; return S_OK; }
    *t = st->text; *n = pos; return S_OK;
}
static DWRITE_READING_DIRECTION STDMETHODCALLTYPE sts_dir(IDWriteTextAnalysisSource *s) { (void)s; return DWRITE_READING_DIRECTION_LEFT_TO_RIGHT; }
static HRESULT STDMETHODCALLTYPE sts_loc(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, const WCHAR **l)
{
    SimpleTextSrc *st = (SimpleTextSrc *)s;
    *n = pos < st->len ? st->len - pos : 0; *l = L"en-US"; return S_OK;
}
static HRESULT STDMETHODCALLTYPE sts_num(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, IDWriteNumberSubstitution **sub)
{
    SimpleTextSrc *st = (SimpleTextSrc *)s;
    *n = pos < st->len ? st->len - pos : 0; *sub = NULL; return S_OK;
}
static const IDWriteTextAnalysisSourceVtbl g_sts_vtbl = {
    sts_qi, sts_ref, sts_ref, sts_at, sts_before, sts_dir, sts_loc, sts_num
};

static const GUID IID_IDWriteFactory5_L      = { 0x958db99a, 0xbe2a, 0x4f09, { 0xaf, 0x7d, 0x65, 0x18, 0x98, 0x03, 0xd1, 0xd3 } };
static const GUID IID_IDWriteFontFallback1_L = { 0x2397599d, 0xdd0d, 0x4681, { 0xbd, 0x6a, 0xf4, 0xf3, 0x1e, 0xaa, 0xde, 0x77 } };

static void test_dwrite_caps(void)
{
    IDWriteFactory5 *fac5 = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory5_L, (IUnknown **)&fac5);
    CHECK(SUCCEEDED(hr) && fac5, "DWriteCreateFactory5 hr=%#lx", (unsigned long)hr);
    if (!fac5) return;

    /* 4a: CreateCustomFontFileReference with 70 KiB key (>65536 cap) */
    MockFileLoader ldr = { g_mfl_vtbl, 1 };
    hr = IDWriteFactory_RegisterFontFileLoader((IDWriteFactory *)fac5, (IDWriteFontFileLoader *)&ldr);
    CHECK(SUCCEEDED(hr), "RegisterFontFileLoader hr=%#lx", (unsigned long)hr);
    UINT32 big_key_sz = 70000;
    BYTE *big_key = (BYTE *)malloc(big_key_sz);
    if (big_key) {
        for (UINT32 i = 0; i < big_key_sz; i++) big_key[i] = (BYTE)(i & 0xFF);
        IDWriteFontFile *ff = NULL;
        hr = IDWriteFactory_CreateCustomFontFileReference((IDWriteFactory *)fac5, big_key, big_key_sz,
                                                          (IDWriteFontFileLoader *)&ldr, &ff);
        CHECK(SUCCEEDED(hr) && ff != NULL, "CreateCustomFontFileReference 70KiB hr=%#lx", (unsigned long)hr);
        if (ff) {
            const void *rk = NULL; UINT32 rks = 0;
            hr = IDWriteFontFile_GetReferenceKey(ff, &rk, &rks);
            CHECK(SUCCEEDED(hr) && rks == big_key_sz && rk && memcmp(rk, big_key, big_key_sz) == 0,
                  "GetReferenceKey 70KiB hr=%#lx rks=%u", (unsigned long)hr, rks);
            IDWriteFontFile_Release(ff);
        }
        free(big_key);
    }
    IDWriteFactory_UnregisterFontFileLoader((IDWriteFactory *)fac5, (IDWriteFontFileLoader *)&ldr);

    /* 4b: FontFallbackBuilder::AddMapping with >4096 families & >4096-char family name */
    IDWriteFontFallbackBuilder *fb = NULL;
    hr = IDWriteFactory2_CreateFontFallbackBuilder((IDWriteFactory2 *)fac5, &fb);
    CHECK(SUCCEEDED(hr) && fb, "CreateFontFallbackBuilder hr=%#lx", (unsigned long)hr);
    if (fb) {
        DWRITE_UNICODE_RANGE rng = { 'A', 'Z' };
        UINT32 nfam = 4097;
        const WCHAR **fams = (const WCHAR **)malloc(nfam * sizeof(WCHAR *));
        WCHAR *long_name = (WCHAR *)malloc(5000 * sizeof(WCHAR));
        if (fams && long_name) {
            for (int i = 0; i < 4999; i++) long_name[i] = L'X';
            long_name[4999] = 0;
            for (UINT32 i = 0; i < nfam - 1; i++) fams[i] = L"NoSuchFam";
            fams[nfam - 1] = L"Arial";
            hr = IDWriteFontFallbackBuilder_AddMapping(fb, &rng, 1, fams, nfam, NULL, NULL, NULL, 1.0f);
            CHECK(SUCCEEDED(hr), "AddMapping 4097 families hr=%#lx", (unsigned long)hr);
            const WCHAR *long_arr[1] = { long_name };
            hr = IDWriteFontFallbackBuilder_AddMapping(fb, &rng, 1, long_arr, 1, NULL, NULL, long_name, 1.0f);
            CHECK(SUCCEEDED(hr), "AddMapping >4096-char family/base_family hr=%#lx", (unsigned long)hr);
        }
        free(long_name);
        free(fams);

        IDWriteFontFallback *ffall = NULL;
        hr = IDWriteFontFallbackBuilder_CreateFontFallback(fb, &ffall);
        CHECK(SUCCEEDED(hr) && ffall, "CreateFontFallback hr=%#lx", (unsigned long)hr);
        if (ffall) {
            /* 4c: FontFallback1::MapCharacters with >4096 axis values */
            void *ff1 = NULL;
            hr = IUnknown_QueryInterface((IUnknown *)ffall, &IID_IDWriteFontFallback1_L, &ff1);
            CHECK(SUCCEEDED(hr) && ff1, "QI IDWriteFontFallback1 hr=%#lx", (unsigned long)hr);
            if (ff1) {
                UINT32 nax = 4097;
                DWRITE_FONT_AXIS_VALUE *ax = (DWRITE_FONT_AXIS_VALUE *)calloc(nax, sizeof(*ax));
                if (ax) {
                    for (UINT32 i = 0; i < nax; i++) { ax[i].axisTag = 0x74686777u /* wght */; ax[i].value = 400.0f; }
                    SimpleTextSrc src = { &g_sts_vtbl, L"A", 1 };
                    UINT32 mlen = 0; FLOAT sc = 0; void *face5 = NULL;
                    typedef HRESULT (WINAPI *map1_t)(void *, IDWriteTextAnalysisSource *, UINT32, UINT32,
                                                     IDWriteFontCollection *, const WCHAR *,
                                                     const DWRITE_FONT_AXIS_VALUE *, UINT32, UINT32 *, FLOAT *, void **);
                    hr = ((map1_t)SLOT(ff1, 4))(ff1, (IDWriteTextAnalysisSource *)&src, 0, 1, NULL, NULL, ax, nax, &mlen, &sc, &face5);
                    CHECK(SUCCEEDED(hr) && mlen == 1, "FontFallback1::MapCharacters 4097 axes hr=%#lx mlen=%u", (unsigned long)hr, mlen);
                    if (face5) IUnknown_Release((IUnknown *)face5);
                    free(ax);
                }
                IUnknown_Release((IUnknown *)ff1);
            }
            IDWriteFontFallback_Release(ffall);
        }
        IDWriteFontFallbackBuilder_Release(fb);
    }
    IUnknown_Release((IUnknown *)fac5);
}

/* =========================================================================
 * 5. DirectComposition: H18A-5-XFORM CreateTransformGroup > 4096
 * ========================================================================= */
static const GUID IID_IDCompositionDevice_L = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };

static void test_dcomp_xform_group_cap(void)
{
    HMODULE hdc = LoadLibraryA("dcomp.dll");
    typedef HRESULT (WINAPI *pfn_DCompCreate)(void *, REFIID, void **);
    pfn_DCompCreate pDCompCreate = hdc ? (pfn_DCompCreate)(void *)GetProcAddress(hdc, "DCompositionCreateDevice") : NULL;
    CHECK(pDCompCreate != NULL, "DCompositionCreateDevice export");
    if (!pDCompCreate) return;

    void *dev = NULL;
    HRESULT hr = pDCompCreate(NULL, &IID_IDCompositionDevice_L, &dev);
    CHECK(SUCCEEDED(hr) && dev, "DCompositionCreateDevice hr=%#lx", (unsigned long)hr);
    if (!dev) return;

    void *tx = NULL;
    /* CreateTranslateTransform is slot 12 on IDCompositionDevice */
    hr = ((HRESULT (WINAPI *)(void *, void **))SLOT(dev, 12))(dev, &tx);
    CHECK(SUCCEEDED(hr) && tx, "CreateTranslateTransform hr=%#lx", (unsigned long)hr);
    if (tx) {
        UINT n = 4097;
        void **arr = (void **)malloc(n * sizeof(void *));
        if (arr) {
            for (UINT i = 0; i < n; i++) arr[i] = tx;
            void *grp = NULL;
            /* CreateTransformGroup is slot 17 on IDCompositionDevice */
            hr = ((HRESULT (WINAPI *)(void *, void **, UINT, void **))SLOT(dev, 17))(dev, arr, n, &grp);
            CHECK(SUCCEEDED(hr) && grp != NULL, "CreateTransformGroup(4097) hr=%#lx", (unsigned long)hr);
            if (grp) IUnknown_Release((IUnknown *)grp);
            free(arr);
        }
        IUnknown_Release((IUnknown *)tx);
    }
    IUnknown_Release((IUnknown *)dev);
}

/* =========================================================================
 * 6. User32 Display: H18A-9-DISPLAY dynamic structures & SetDisplayConfig width > 16384
 * ========================================================================= */
static BOOL CALLBACK mon_enum_cb(HMONITOR hm, HDC dc, LPRECT rc, LPARAM lp)
{
    (void)hm; (void)dc; (void)rc;
    (*(int *)lp)++;
    return TRUE;
}

static void test_user32_display(void)
{
    int mon_cnt = 0;
    CHECK(EnumDisplayMonitors(NULL, NULL, mon_enum_cb, (LPARAM)&mon_cnt) && mon_cnt >= 1,
          "EnumDisplayMonitors cnt=%d", mon_cnt);

    UINT32 np = 0, nm = 0;
    LONG r = GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm);
    CHECK(r == ERROR_SUCCESS && np >= 1 && nm >= 2, "GetDisplayConfigBufferSizes r=%ld np=%u nm=%u", r, np, nm);
    if (r == ERROR_SUCCESS && np && nm) {
        DISPLAYCONFIG_PATH_INFO *pi = (DISPLAYCONFIG_PATH_INFO *)calloc(np, sizeof(*pi));
        DISPLAYCONFIG_MODE_INFO *mi = (DISPLAYCONFIG_MODE_INFO *)calloc(nm, sizeof(*mi));
        if (pi && mi) {
            r = QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, pi, &nm, mi, NULL);
            CHECK(r == ERROR_SUCCESS, "QueryDisplayConfig r=%ld", r);
            if (r == ERROR_SUCCESS) {
                /* SetDisplayConfig SDC_VALIDATE with width=20000 (> old 16384 cap) */
                for (UINT32 i = 0; i < nm; i++) {
                    if (mi[i].infoType == DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE) {
                        mi[i].sourceMode.width = 20000;
                        mi[i].sourceMode.height = 10000;
                        break;
                    }
                }
                r = SetDisplayConfig(np, pi, nm, mi, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG);
                CHECK(r == ERROR_SUCCESS, "SetDisplayConfig SDC_VALIDATE width=20000 r=%ld", r);
            }
        }
        free(pi);
        free(mi);
    }
}

int main(void)
{
    g_veh_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_msi_dxs12();
    test_mshtml_hostsite_and_caps();
    test_d2d1_effect_and_target();
    test_dwrite_caps();
    test_dcomp_xform_group_cap();
    test_user32_display();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    printf("test_p135_msigfx_1440: %ld passed, %ld failed\n", (long)g_pass, (long)g_fail);
    if (g_fail == 0) {
        printf("TEST_P135_MSIGFX_1440 OK\n");
        return 0;
    }
    return 1;
}
