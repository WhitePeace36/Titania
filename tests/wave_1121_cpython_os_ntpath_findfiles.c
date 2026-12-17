/* wave_1121: CPython test_os / test_ntpath + ReactOS kernel32:FindFiles + Win11 \\?\ wildcard parity:
 *   1. FindFirstFileA/W("C:") when C:'s current directory is C:\windows finds "windows" with LastError
 *      untouched (ReactOS FindFiles.c:153,344); on C:\ root fails with ERROR_FILE_NOT_FOUND.
 *   2. CreateFileW("\\.\CON" / "//./CON" / "\\.\CONIN$" / "\\.\CONOUT$") succeeds with FILE_TYPE_CHAR
 *      and GetLastError()==0 (CPython test_ntpath.test_con_device), while GetFileAttributesW("\\.\CON")
 *      still fails with ERROR_INVALID_PARAMETER.
 *   3. GetFileInformationByHandle & GetFileInformationByHandleEx on disk/volume handles ("//./C:", "\\.\C:")
 *      fail with ERROR_INVALID_FUNCTION (not ERROR_INVALID_HANDLE), matching CPython test_stat_block_device.
 *   4. Named pipe "//./PIPE/..." client handle has FILE_TYPE_PIPE (CPython test_isfile_named_pipe).
 *   5. Symlink reparse-point metadata parity: FindFirstFileW, GetFileAttributesExW, and open_link
 *      (FILE_FLAG_OPEN_REPARSE_POINT) all report the symlink's own timestamps & attributes (not the target's),
 *      and broken directory symlinks report DIRECTORY|REPARSE_POINT + IO_REPARSE_TAG_SYMLINK and remove via
 *      RemoveDirectoryW (CPython TestScandir.test_attributes / test_broken_symlink / Win32SymlinkTests).
 *   6. GetFullPathNameA/W("   ") sets ERROR_INVALID_NAME; CreateFileW("\\?\...\a*.txt") fails with
 *      ERROR_INVALID_NAME (Win11 NTFS rule). */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

#ifndef IO_REPARSE_TAG_SYMLINK
#define IO_REPARSE_TAG_SYMLINK 0xA000000Cu
#endif
#ifndef SYMBOLIC_LINK_FLAG_DIRECTORY
#define SYMBOLIC_LINK_FLAG_DIRECTORY 0x1u
#endif
#ifndef SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
#define SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE 0x2u
#endif

static ULONGLONG ft64(FILETIME ft)
{
    return ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

static void test_findfirst_bare_drive(void)
{
    WCHAR orig_cwd[MAX_PATH] = { 0 };
    WCHAR orig_eqc[MAX_PATH] = { 0 };
    DWORD orig_cwd_n = GetCurrentDirectoryW(MAX_PATH, orig_cwd);
    DWORD orig_eqc_n = GetEnvironmentVariableW(L"=C:", orig_eqc, MAX_PATH);

    CHECK(SetCurrentDirectoryW(L"C:\\windows"), "chdir C:\\windows err=%lu", GetLastError());

    WIN32_FIND_DATAA fda;
    memset(&fda, 0, sizeof fda);
    SetLastError(0xdeadbeef);
    HANDLE ha = FindFirstFileA("C:", &fda);
    DWORD ea = GetLastError();
    CHECK(ha != INVALID_HANDLE_VALUE, "FindFirstFileA('C:') failed err=%lu", ea);
    CHECK(ea == 0xdeadbeef, "FindFirstFileA('C:') clobbered LastError=%lu", ea);
    CHECK(fda.cFileName[0] && _stricmp(fda.cFileName, "windows") == 0, "FindFirstFileA('C:') name='%s'", fda.cFileName);
    if (ha != INVALID_HANDLE_VALUE) FindClose(ha);

    WIN32_FIND_DATAW fdw;
    memset(&fdw, 0, sizeof fdw);
    SetLastError(0xdeadbeef);
    HANDLE hw = FindFirstFileW(L"C:", &fdw);
    DWORD ew = GetLastError();
    CHECK(hw != INVALID_HANDLE_VALUE, "FindFirstFileW(L'C:') failed err=%lu", ew);
    CHECK(ew == 0xdeadbeef, "FindFirstFileW(L'C:') clobbered LastError=%lu", ew);
    CHECK(fdw.cFileName[0] && _wcsicmp(fdw.cFileName, L"windows") == 0, "FindFirstFileW(L'C:') name='%ls'", fdw.cFileName);
    if (hw != INVALID_HANDLE_VALUE) FindClose(hw);

    /* Non-current drive via =C: env var */
    if (SetCurrentDirectoryW(L"Z:\\")) {
        CHECK(SetEnvironmentVariableW(L"=C:", L"C:\\windows"), "set =C:");
        memset(&fdw, 0, sizeof fdw);
        SetLastError(0xdeadbeef);
        hw = FindFirstFileW(L"C:", &fdw);
        ew = GetLastError();
        CHECK(hw != INVALID_HANDLE_VALUE && ew == 0xdeadbeef && _wcsicmp(fdw.cFileName, L"windows") == 0,
              "FindFirstFileW('C:') via =C: h=%p err=%lu name='%ls'", hw, ew, fdw.cFileName);
        if (hw != INVALID_HANDLE_VALUE) FindClose(hw);
    }

    /* Root directory C:\ -> FindFirstFile("C:") must fail with ERROR_FILE_NOT_FOUND */
    CHECK(SetCurrentDirectoryW(L"C:\\"), "chdir C:\\ err=%lu", GetLastError());
    SetLastError(0xdeadbeef);
    ha = FindFirstFileA("C:", &fda);
    CHECK(ha == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
          "FindFirstFileA('C:') at root h=%p err=%lu", ha, GetLastError());
    if (ha != INVALID_HANDLE_VALUE) FindClose(ha);

    SetLastError(0xdeadbeef);
    hw = FindFirstFileW(L"C:", &fdw);
    CHECK(hw == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
          "FindFirstFileW(L'C:') at root h=%p err=%lu", hw, GetLastError());
    if (hw != INVALID_HANDLE_VALUE) FindClose(hw);

    SetEnvironmentVariableW(L"=C:", orig_eqc_n ? orig_eqc : NULL);
    if (orig_cwd_n) SetCurrentDirectoryW(orig_cwd);
}

static void test_con_device(void)
{
    static const WCHAR *const names[] = { L"\\\\.\\CON", L"//./CON", L"\\\\.\\CONIN$", L"\\\\.\\CONOUT$" };
    for (int i = 0; i < 4; i++) {
        HANDLE h = CreateFileW(names[i], FILE_READ_ATTRIBUTES, 0, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW(%ls) failed err=%lu", names[i], GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            SetLastError(0xdeadbeef);
            DWORD ft = GetFileType(h);
            DWORD err = GetLastError();
            CHECK(ft == FILE_TYPE_CHAR, "GetFileType(%ls)=%lu", names[i], ft);
            CHECK(err == 0 || err == 0xdeadbeef, "GetFileType(%ls) err=%lu", names[i], err);
            CloseHandle(h);
        }
    }
    SetLastError(0);
    DWORD attr = GetFileAttributesW(L"\\\\.\\CON");
    CHECK(attr == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetFileAttributesW(\\\\.\\CON) attr=0x%lx err=%lu", attr, GetLastError());
}

static void test_block_device_stat(void)
{
    static const WCHAR *const vols[] = { L"//./C:", L"\\\\.\\C:" };
    for (int i = 0; i < 2; i++) {
        HANDLE h = CreateFileW(vols[i], FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW(%ls) failed err=%lu", vols[i], GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            CHECK(GetFileType(h) == FILE_TYPE_DISK, "GetFileType(%ls)=%lu", vols[i], GetFileType(h));
            BY_HANDLE_FILE_INFORMATION bi;
            SetLastError(0xdeadbeef);
            CHECK(!GetFileInformationByHandle(h, &bi) && GetLastError() == ERROR_INVALID_FUNCTION,
                  "GetFileInformationByHandle(%ls) err=%lu", vols[i], GetLastError());
            FILE_BASIC_INFO fbi;
            SetLastError(0xdeadbeef);
            CHECK(!GetFileInformationByHandleEx(h, FileBasicInfo, &fbi, sizeof fbi) && GetLastError() == ERROR_INVALID_FUNCTION,
                  "GetFileInformationByHandleEx(%ls) err=%lu", vols[i], GetLastError());
            CloseHandle(h);
        }
    }
}

static void test_pipe_forward_slash_stat(void)
{
    WCHAR pname[128];
    wsprintfW(pname, L"//./PIPE/tt_w1121_pipe_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hs = CreateNamedPipeW(pname, PIPE_ACCESS_INBOUND, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE, "CreateNamedPipeW(%ls) err=%lu", pname, GetLastError());
    if (hs != INVALID_HANDLE_VALUE) {
        HANDLE hc = CreateFileW(pname, FILE_READ_ATTRIBUTES, 0, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(hc != INVALID_HANDLE_VALUE, "CreateFileW(%ls) err=%lu", pname, GetLastError());
        if (hc != INVALID_HANDLE_VALUE) {
            CHECK(GetFileType(hc) == FILE_TYPE_PIPE, "GetFileType(pipe)=%lu", GetFileType(hc));
            CloseHandle(hc);
        }
        CloseHandle(hs);
    }
}

static void test_symlink_metadata_and_broken_dir(void)
{
    typedef BOOLEAN (WINAPI *csl_fn)(LPCWSTR, LPCWSTR, DWORD);
    csl_fn pCSL = (csl_fn)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "CreateSymbolicLinkW");
    if (!pCSL) { CHECK(0, "CreateSymbolicLinkW missing"); return; }

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], tfile[MAX_PATH], tdir[MAX_PATH];
    WCHAR flnk[MAX_PATH], dlnk[MAX_PATH], bdlnk[MAX_PATH], starp[MAX_PATH + 16];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dir, L"%ls\\tt_w1121_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL), "CreateDirectoryW err=%lu", GetLastError());

    wsprintfW(tfile, L"%ls\\target.txt", dir);
    wsprintfW(tdir, L"%ls\\target_dir", dir);
    wsprintfW(flnk, L"%ls\\flnk.txt", dir);
    wsprintfW(dlnk, L"%ls\\dlnk", dir);
    wsprintfW(bdlnk, L"%ls\\broken_dlnk", dir);
    wsprintfW(starp, L"\\\\?\\%ls\\a*.txt", dir);

    /* Wildcard '*' under \\?\ must fail with ERROR_INVALID_NAME on Win11 NTFS */
    SetLastError(0);
    HANDLE hstar = CreateFileW(starp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(hstar == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME,
          "\\\\?\\...\\a*.txt h=%p err=%lu", hstar, GetLastError());
    if (hstar != INVALID_HANDLE_VALUE) CloseHandle(hstar);

    /* Create target file with an old mtime (2020-01-01) so symlink mtime clearly differs */
    HANDLE hf = CreateFileW(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create target.txt err=%lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(hf, "hello-world", 11, &nw, NULL);
        SYSTEMTIME st2020 = { 2020, 1, 3, 1, 12, 0, 0, 0 };
        FILETIME ft2020;
        SystemTimeToFileTime(&st2020, &ft2020);
        CHECK(SetFileTime(hf, NULL, &ft2020, &ft2020), "SetFileTime 2020 err=%lu", GetLastError());
        CloseHandle(hf);
    }
    CHECK(CreateDirectoryW(tdir, NULL), "create target_dir err=%lu", GetLastError());
    HANDLE hd = CreateFileW(tdir, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (hd != INVALID_HANDLE_VALUE) {
        SYSTEMTIME st2020 = { 2020, 1, 3, 1, 12, 0, 0, 0 };
        FILETIME ft2020;
        SystemTimeToFileTime(&st2020, &ft2020);
        SetFileTime(hd, NULL, &ft2020, &ft2020);
        CloseHandle(hd);
    }

    CHECK(pCSL(flnk, tfile, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE), "symlink flnk err=%lu", GetLastError());
    CHECK(pCSL(dlnk, tdir, SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE),
          "symlink dlnk err=%lu", GetLastError());
    CHECK(pCSL(bdlnk, L"C:\\does_not_exist_w1121_target",
               SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE),
          "symlink bdlnk err=%lu", GetLastError());

    /* Compare FindFirstFileW, GetFileAttributesExW, and open_link GetFileInformationByHandle for file & dir symlinks */
    const WCHAR *links[2] = { flnk, dlnk };
    for (int i = 0; i < 2; i++) {
        WIN32_FIND_DATAW fd;
        HANDLE hfind = FindFirstFileW(links[i], &fd);
        CHECK(hfind != INVALID_HANDLE_VALUE, "FindFirstFileW(%ls) err=%lu", links[i], GetLastError());
        if (hfind != INVALID_HANDLE_VALUE) FindClose(hfind);

        WIN32_FILE_ATTRIBUTE_DATA fad;
        CHECK(GetFileAttributesExW(links[i], GetFileExInfoStandard, &fad), "GetFileAttributesExW(%ls) err=%lu", links[i], GetLastError());

        HANDLE hl = CreateFileW(links[i], FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        CHECK(hl != INVALID_HANDLE_VALUE, "open_link(%ls) err=%lu", links[i], GetLastError());
        if (hl != INVALID_HANDLE_VALUE) {
            BY_HANDLE_FILE_INFORMATION bi;
            CHECK(GetFileInformationByHandle(hl, &bi), "GFI(%ls) err=%lu", links[i], GetLastError());
            CHECK(fd.dwFileAttributes == bi.dwFileAttributes && fad.dwFileAttributes == bi.dwFileAttributes,
                  "attrs mismatch %ls: find=0x%lx fad=0x%lx gfi=0x%lx", links[i], fd.dwFileAttributes, fad.dwFileAttributes, bi.dwFileAttributes);
            CHECK((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 && fd.dwReserved0 == IO_REPARSE_TAG_SYMLINK,
                  "reparse tag %ls: attr=0x%lx tag=0x%lx", links[i], fd.dwFileAttributes, fd.dwReserved0);
            CHECK(fd.nFileSizeLow == 0 && fad.nFileSizeLow == 0 && bi.nFileSizeLow == 0,
                  "size %ls: %lu %lu %lu", links[i], fd.nFileSizeLow, fad.nFileSizeLow, bi.nFileSizeLow);
            CHECK(ft64(fd.ftLastWriteTime) == ft64(bi.ftLastWriteTime) &&
                  ft64(fad.ftLastWriteTime) == ft64(bi.ftLastWriteTime),
                  "mtime mismatch %ls: find=%llu fad=%llu gfi=%llu",
                  links[i], (unsigned long long)ft64(fd.ftLastWriteTime),
                  (unsigned long long)ft64(fad.ftLastWriteTime), (unsigned long long)ft64(bi.ftLastWriteTime));
            /* Must be symlink's own mtime (current), not target's 2020-01-01 mtime */
            SYSTEMTIME st2020 = { 2020, 1, 3, 1, 12, 0, 0, 0 };
            FILETIME ft2020;
            SystemTimeToFileTime(&st2020, &ft2020);
            CHECK(ft64(fd.ftLastWriteTime) != ft64(ft2020), "find mtime leaked target's 2020 timestamp on %ls", links[i]);
            CloseHandle(hl);
        }
    }

    /* Broken directory symlink: attrs, FindFirstFile, open_link, RemoveDirectoryW */
    WIN32_FIND_DATAW bfd;
    HANDLE hbf = FindFirstFileW(bdlnk, &bfd);
    CHECK(hbf != INVALID_HANDLE_VALUE && (bfd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) &&
          bfd.dwReserved0 == IO_REPARSE_TAG_SYMLINK,
          "broken dir symlink FindFirstFile h=%p attr=0x%lx tag=0x%lx", hbf, bfd.dwFileAttributes, bfd.dwReserved0);
    if (hbf != INVALID_HANDLE_VALUE) FindClose(hbf);

    HANDLE hbl = CreateFileW(bdlnk, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING,
                             FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(hbl != INVALID_HANDLE_VALUE, "open_link(broken_dlnk) err=%lu", GetLastError());
    if (hbl != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION bbi;
        CHECK(GetFileInformationByHandle(hbl, &bbi) &&
              (bbi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT),
              "GFI(broken_dlnk) attr=0x%lx", bbi.dwFileAttributes);
        CloseHandle(hbl);
    }

    CHECK(RemoveDirectoryW(bdlnk), "RemoveDirectoryW(broken_dlnk) err=%lu", GetLastError());
    CHECK(RemoveDirectoryW(dlnk), "RemoveDirectoryW(dlnk) err=%lu", GetLastError());
    CHECK(DeleteFileW(flnk), "DeleteFileW(flnk) err=%lu", GetLastError());
    CHECK(RemoveDirectoryW(tdir), "RemoveDirectoryW(tdir) err=%lu", GetLastError());
    CHECK(DeleteFileW(tfile), "DeleteFileW(tfile) err=%lu", GetLastError());
    CHECK(RemoveDirectoryW(dir), "RemoveDirectoryW(dir) err=%lu", GetLastError());
}

static void test_fullpath_spaces_err(void)
{
    WCHAR wbuf[MAX_PATH];
    char abuf[MAX_PATH];
    SetLastError(0xdeadbeef);
    CHECK(GetFullPathNameW(L"   ", MAX_PATH, wbuf, NULL) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "GetFullPathNameW(spaces) err=%lu", GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(GetFullPathNameA("   ", MAX_PATH, abuf, NULL) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "GetFullPathNameA(spaces) err=%lu", GetLastError());
}

int main(void)
{
    test_findfirst_bare_drive();
    test_con_device();
    test_block_device_stat();
    test_pipe_forward_slash_stat();
    test_symlink_metadata_and_broken_dir();
    test_fullpath_spaces_err();
    if (fails) {
        printf("WAVE_1121 FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1121 OK\n");
    return 0;
}
