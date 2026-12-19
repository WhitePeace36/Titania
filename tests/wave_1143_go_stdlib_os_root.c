/* Wave 1143: Go 1.27.5 stdlib Win11 26100 parity + tracked ntdll symlink creation-time fix:
 *   1. NtQueryDirectoryFile reports symlink's own CreationTime (not target's).
 *   2. GetVolumeInformationW / GetVolumeInformationByHandleW / FileFsAttributeInformation expose
 *      FILE_SUPPORTS_OBJECT_IDS | FILE_SUPPORTS_OPEN_BY_FILE_ID | FILE_SUPPORTS_REPARSE_POINTS | FILE_SUPPORTS_HARD_LINKS
 *      and FileIdBothDirectoryRestartInfo returns matching non-zero FileId.
 *   3. Trailing slash rejected on regular files & non-dir/dangling symlinks across Win32 file/link/attr/move/delete APIs;
 *      CreateHardLinkW rejects directory symlinks (ERROR_ACCESS_DENIED); CreateSymbolicLinkW rejects '?' (ERROR_INVALID_NAME).
 *   4. Junction (IO_REPARSE_TAG_MOUNT_POINT) to a regular file fails open (ERROR_DIRECTORY), and dangling junction refuses file creation.
 *   5. Symlink FILE_ATTRIBUTE_READONLY via SetFileAttributesW (including dangling & dir-link trailing slash) and SetFileInformationByHandle(FileBasicInfo).
 *   6. AF_UNIX socket on disk: IO_REPARSE_TAG_AF_UNIX (0x80000023), FILE_TYPE_DISK, metadata/chmod/delete via O_PATH, data open ERROR_CANT_ACCESS_FILE,
 *      and WSAEnumProtocolsW includes AF_UNIX SOCK_STREAM.
 *   7. Extended-length \\?\ paths with '.' or '..' components fail with ERROR_INVALID_NAME.
 *   8. \\.\pipe\ reports FILE_ATTRIBUTE_DIRECTORY and enumerates; \\.\C: is not FILE_ATTRIBUTE_DIRECTORY and denies data access (ERROR_ACCESS_DENIED).
 *   9. Ill-formed UTF-16 unpaired surrogates round-trip in NtQueryDirectoryFile / FindFirstFileW.
 *  10. Root-relative '\foo'/'\', '\\?\foo', and '\\?\Volume{...}\' symlinks preserve Windows SubstituteName/PrintName/Flags in both
 *      CreateSymbolicLinkW and FSCTL_SET_REPARSE_POINT; SetCurrentDirectoryW to a directory symlink preserves symlink on Lstat(".").
 *  11. Inheriting an overlapped server named pipe with an already-connected client hands the connected socket to the child.
 *  12. cmd /c mklink /? advertises /D, /H, /J; hostname.exe and mountvol C: /L succeed.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

#ifndef SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
#define SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE 0x2
#endif
#ifndef IO_REPARSE_TAG_AF_UNIX
#define IO_REPARSE_TAG_AF_UNIX 0x80000023u
#endif
#ifndef ERROR_CANT_ACCESS_FILE
#define ERROR_CANT_ACCESS_FILE 1920u
#endif
#ifndef FILE_SUPPORTS_OBJECT_IDS
#define FILE_SUPPORTS_OBJECT_IDS 0x00010000u
#endif
#ifndef FILE_SUPPORTS_REPARSE_POINTS
#define FILE_SUPPORTS_REPARSE_POINTS 0x00000080u
#endif
#ifndef FILE_SUPPORTS_HARD_LINKS
#define FILE_SUPPORTS_HARD_LINKS 0x00400000u
#endif
#ifndef FILE_SUPPORTS_OPEN_BY_FILE_ID
#define FILE_SUPPORTS_OPEN_BY_FILE_ID 0x01000000u
#endif
#ifndef FSCTL_SET_REPARSE_POINT
#define FSCTL_SET_REPARSE_POINT 0x000900A4u
#endif
#ifndef FSCTL_GET_REPARSE_POINT
#define FSCTL_GET_REPARSE_POINT 0x000900A8u
#endif

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct { union { NTSTATUS_ Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;
typedef NTSTATUS_ (WINAPI *pNtQueryDirectoryFile)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, int, BOOLEAN, USTR_ *, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pNtQueryVolumeInformationFile)(HANDLE, IOSB_ *, void *, ULONG, int);

typedef struct {
    ULONG NextEntryOffset;
    ULONG FileIndex;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER EndOfFile;
    LARGE_INTEGER AllocationSize;
    ULONG FileAttributes;
    ULONG FileNameLength;
    ULONG EaSize;
    CCHAR ShortNameLength;
    WCHAR ShortName[12];
    LARGE_INTEGER FileId;
    WCHAR FileName[1];
} ID_BOTH_DIR_INFO_;

typedef struct {
    ULONG NextEntryOffset;
    ULONG FileIndex;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER EndOfFile;
    LARGE_INTEGER AllocationSize;
    ULONG FileAttributes;
    ULONG FileNameLength;
    ULONG EaSize;
    WCHAR FileName[1];
} FULL_DIR_INFO_;

typedef struct {
    DWORD ReparseTag;
    WORD  ReparseDataLength;
    WORD  Reserved;
    WORD  SubstituteNameOffset;
    WORD  SubstituteNameLength;
    WORD  PrintNameOffset;
    WORD  PrintNameLength;
    DWORD Flags;
    WCHAR PathBuffer[1];
} SYMLINK_RDB_;

typedef struct {
    DWORD ReparseTag;
    WORD  ReparseDataLength;
    WORD  Reserved;
    WORD  SubstituteNameOffset;
    WORD  SubstituteNameLength;
    WORD  PrintNameOffset;
    WORD  PrintNameLength;
    WCHAR PathBuffer[1];
} MOUNT_RDB_;

typedef struct {
    unsigned short sun_family;
    char sun_path[108];
} SOCKADDR_UN_;

static BOOL make_junction_win(const WCHAR *link, const WCHAR *target)
{
    if (!CreateDirectoryW(link, NULL)) return FALSE;
    HANDLE h = CreateFileW(link, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) { RemoveDirectoryW(link); return FALSE; }
    WCHAR sub[MAX_PATH + 64];
    swprintf(sub, MAX_PATH + 64, L"\\??\\%ls", target);
    WORD sl = (WORD)(wcslen(sub) * 2), pl = (WORD)(wcslen(target) * 2);
    WORD dlen = (WORD)(8 + sl + 2 + pl + 2);
    BYTE buf[2048];
    memset(buf, 0, sizeof buf);
    MOUNT_RDB_ *r = (MOUNT_RDB_ *)buf;
    r->ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
    r->ReparseDataLength = dlen;
    r->SubstituteNameOffset = 0;
    r->SubstituteNameLength = sl;
    r->PrintNameOffset = (WORD)(sl + 2);
    r->PrintNameLength = pl;
    memcpy(buf + 16, sub, sl);
    memcpy(buf + 16 + sl + 2, target, pl);
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, buf, 8 + dlen, NULL, 0, &ret, NULL);
    CloseHandle(h);
    if (!ok) RemoveDirectoryW(link);
    return ok;
}

static BOOL set_symlink_reparse(const WCHAR *path, const WCHAR *sub, const WCHAR *print, DWORD flags, BOOL is_dir)
{
    HANDLE h;
    if (is_dir) {
        if (!CreateDirectoryW(path, NULL)) return FALSE;
        h = CreateFileW(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    } else {
        h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                        FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    }
    if (h == INVALID_HANDLE_VALUE) { if (is_dir) RemoveDirectoryW(path); return FALSE; }
    WORD sl = (WORD)(wcslen(sub) * 2), pl = (WORD)(wcslen(print) * 2);
    WORD dlen = (WORD)(12 + sl + pl);
    BYTE buf[2048];
    memset(buf, 0, sizeof buf);
    SYMLINK_RDB_ *r = (SYMLINK_RDB_ *)buf;
    r->ReparseTag = IO_REPARSE_TAG_SYMLINK;
    r->ReparseDataLength = dlen;
    r->SubstituteNameOffset = 0;
    r->SubstituteNameLength = sl;
    r->PrintNameOffset = sl;
    r->PrintNameLength = pl;
    r->Flags = flags;
    memcpy(buf + 20, sub, sl);
    memcpy(buf + 20 + sl, print, pl);
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, buf, 8 + dlen, NULL, 0, &ret, NULL);
    CloseHandle(h);
    if (!ok) { if (is_dir) RemoveDirectoryW(path); else DeleteFileW(path); }
    return ok;
}

static BOOL run_cmd_capture(const WCHAR *cmdline, char *out, size_t outcap, DWORD *exit_code)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE r = NULL, w = NULL;
    if (!CreatePipe(&r, &w, &sa, 0)) return FALSE;
    SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = w;
    si.hStdError = w;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    WCHAR mutable_cmd[1024];
    wcsncpy(mutable_cmd, cmdline, 1023);
    mutable_cmd[1023] = 0;
    BOOL ok = CreateProcessW(NULL, mutable_cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(w);
    if (!ok) { CloseHandle(r); return FALSE; }
    size_t pos = 0;
    DWORD got = 0;
    while (pos + 1 < outcap && ReadFile(r, out + pos, (DWORD)(outcap - 1 - pos), &got, NULL) && got)
        pos += got;
    out[pos] = 0;
    CloseHandle(r);
    WaitForSingleObject(pi.hProcess, 10000);
    if (exit_code) GetExitCodeProcess(pi.hProcess, exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return TRUE;
}

static void make_base_dir(WCHAR *base, size_t cap)
{
    WCHAR tmp[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW failed");
    if (n > 0 && tmp[n - 1] == L'\\')
        swprintf(base, cap, L"%lstt_w1143_%lu", tmp, (unsigned long)GetCurrentProcessId());
    else
        swprintf(base, cap, L"%ls\\tt_w1143_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(base, NULL) || GetLastError() == ERROR_ALREADY_EXISTS,
          "CreateDirectoryW base failed (%lu)", GetLastError());
}

static void test_volume_flags_and_file_id(const WCHAR *base)
{
    DWORD flags = 0;
    CHECK(GetVolumeInformationW(L"C:\\", NULL, 0, NULL, NULL, &flags, NULL, 0), "GetVolumeInformationW failed");
    CHECK((flags & FILE_SUPPORTS_OBJECT_IDS) != 0, "GetVolumeInformationW missing FILE_SUPPORTS_OBJECT_IDS (%#lx)", flags);
    CHECK((flags & FILE_SUPPORTS_OPEN_BY_FILE_ID) != 0, "GetVolumeInformationW missing FILE_SUPPORTS_OPEN_BY_FILE_ID (%#lx)", flags);
    CHECK((flags & FILE_SUPPORTS_REPARSE_POINTS) != 0, "GetVolumeInformationW missing FILE_SUPPORTS_REPARSE_POINTS (%#lx)", flags);
    CHECK((flags & FILE_SUPPORTS_HARD_LINKS) != 0, "GetVolumeInformationW missing FILE_SUPPORTS_HARD_LINKS (%#lx)", flags);

    WCHAR fpath[MAX_PATH + 64];
    swprintf(fpath, MAX_PATH + 64, L"%ls\\id_test.txt", base);
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE | GENERIC_READ, 7, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW id_test failed (%lu)", GetLastError());
    BY_HANDLE_FILE_INFORMATION bhfi;
    memset(&bhfi, 0, sizeof bhfi);
    DWORD hflags = 0;
    if (hf != INVALID_HANDLE_VALUE) {
        CHECK(GetVolumeInformationByHandleW(hf, NULL, 0, NULL, NULL, &hflags, NULL, 0), "GetVolumeInformationByHandleW failed");
        CHECK((hflags & (FILE_SUPPORTS_OBJECT_IDS | FILE_SUPPORTS_OPEN_BY_FILE_ID)) == (FILE_SUPPORTS_OBJECT_IDS | FILE_SUPPORTS_OPEN_BY_FILE_ID),
              "GetVolumeInformationByHandleW flags=%#lx", hflags);
        CHECK(GetFileInformationByHandle(hf, &bhfi), "GetFileInformationByHandle failed");
        CloseHandle(hf);
    }

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pNtQueryVolumeInformationFile qvi = (pNtQueryVolumeInformationFile)(void *)GetProcAddress(ntdll, "NtQueryVolumeInformationFile");
    HANDLE hd = CreateFileW(base, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE, 7, NULL, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "open dir failed (%lu)", GetLastError());
    if (hd != INVALID_HANDLE_VALUE) {
        if (qvi) {
            BYTE fsa[64];
            IOSB_ io = { { 0 }, 0 };
            memset(fsa, 0, sizeof fsa);
            NTSTATUS_ st = qvi(hd, &io, fsa, sizeof fsa, 5 /* FileFsAttributeInformation */);
            DWORD fs_flags = 0;
            memcpy(&fs_flags, fsa, 4);
            CHECK(st == 0 && (fs_flags & (FILE_SUPPORTS_OBJECT_IDS | FILE_SUPPORTS_OPEN_BY_FILE_ID)) == (FILE_SUPPORTS_OBJECT_IDS | FILE_SUPPORTS_OPEN_BY_FILE_ID),
                  "FileFsAttributeInformation st=%#lx flags=%#lx", (unsigned long)st, fs_flags);
        }
        BYTE dbuf[8192];
        memset(dbuf, 0, sizeof dbuf);
        BOOL ok = GetFileInformationByHandleEx(hd, FileIdBothDirectoryRestartInfo, dbuf, sizeof dbuf);
        CHECK(ok, "FileIdBothDirectoryRestartInfo failed (%lu)", GetLastError());
        uint64_t want_id = ((uint64_t)bhfi.nFileIndexHigh << 32) | bhfi.nFileIndexLow;
        uint64_t got_id = 0;
        if (ok) {
            BYTE *p = dbuf;
            for (;;) {
                ID_BOTH_DIR_INFO_ *e = (ID_BOTH_DIR_INFO_ *)p;
                if (e->FileNameLength == wcslen(L"id_test.txt") * 2 &&
                    !_wcsnicmp(e->FileName, L"id_test.txt", e->FileNameLength / 2)) {
                    got_id = (uint64_t)e->FileId.QuadPart;
                    break;
                }
                if (!e->NextEntryOffset) break;
                p += e->NextEntryOffset;
            }
        }
        CHECK(got_id != 0 && got_id == want_id, "FileIdBothDirectoryInfo FileId=%llu want=%llu",
              (unsigned long long)got_id, (unsigned long long)want_id);
        CloseHandle(hd);
    }
    DeleteFileW(fpath);
}

static void test_symlink_dir_creation_time(const WCHAR *base)
{
    WCHAR tgt[MAX_PATH + 64], lnk[MAX_PATH + 64];
    swprintf(tgt, MAX_PATH + 64, L"%ls\\ctime_tgt.txt", base);
    swprintf(lnk, MAX_PATH + 64, L"%ls\\ctime_lnk", base);
    HANDLE hf = CreateFileW(tgt, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create ctime_tgt failed");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    Sleep(35);
    CHECK(CreateSymbolicLinkW(lnk, tgt, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE),
          "CreateSymbolicLinkW ctime_lnk failed (%lu)", GetLastError());

    HANDLE hl = CreateFileW(lnk, 0, 7, NULL, OPEN_EXISTING,
                            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    BY_HANDLE_FILE_INFORMATION lfi;
    memset(&lfi, 0, sizeof lfi);
    CHECK(hl != INVALID_HANDLE_VALUE && GetFileInformationByHandle(hl, &lfi), "stat ctime_lnk failed");
    if (hl != INVALID_HANDLE_VALUE) CloseHandle(hl);

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pNtQueryDirectoryFile qdf = (pNtQueryDirectoryFile)(void *)GetProcAddress(ntdll, "NtQueryDirectoryFile");
    HANDLE hd = CreateFileW(base, FILE_LIST_DIRECTORY | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(qdf && hd != INVALID_HANDLE_VALUE, "open dir for qdf failed");
    if (qdf && hd != INVALID_HANDLE_VALUE) {
        BYTE buf[4096];
        IOSB_ io = { { 0 }, 0 };
        WCHAR mask_w[] = L"ctime_lnk";
        USTR_ mask = { (USHORT)(wcslen(mask_w) * 2), (USHORT)(wcslen(mask_w) * 2 + 2), mask_w };
        NTSTATUS_ st = qdf(hd, NULL, NULL, NULL, &io, buf, sizeof buf, 37 /* FileIdBothDirectoryInformation */, TRUE, &mask, TRUE);
        CHECK(st == 0, "NtQueryDirectoryFile ctime_lnk st=%#lx", (unsigned long)st);
        if (st == 0) {
            ID_BOTH_DIR_INFO_ *e = (ID_BOTH_DIR_INFO_ *)buf;
            uint64_t lct = ((uint64_t)lfi.ftCreationTime.dwHighDateTime << 32) | lfi.ftCreationTime.dwLowDateTime;
            uint64_t dct = (uint64_t)e->CreationTime.QuadPart;
            CHECK(dct == lct, "NtQueryDirectoryFile symlink CreationTime=%llu want=%llu (symlink's own)",
                  (unsigned long long)dct, (unsigned long long)lct);
        }
        CloseHandle(hd);
    }
    DeleteFileW(lnk);
    DeleteFileW(tgt);
}

static void test_trailing_slash_junction_and_symlink_attrs(const WCHAR *base)
{
    WCHAR filep[MAX_PATH + 64], filesl[MAX_PATH + 64], dirp[MAX_PATH + 64];
    WCHAR dlink[MAX_PATH + 64], dlinksl[MAX_PATH + 64], dang[MAX_PATH + 64], dangsl[MAX_PATH + 64];
    WCHAR dst[MAX_PATH + 64], qmark[MAX_PATH + 64];
    swprintf(filep, MAX_PATH + 64, L"%ls\\regfile.txt", base);
    swprintf(filesl, MAX_PATH + 64, L"%ls\\regfile.txt\\", base);
    swprintf(dirp, MAX_PATH + 64, L"%ls\\subdir", base);
    swprintf(dlink, MAX_PATH + 64, L"%ls\\dirlink", base);
    swprintf(dlinksl, MAX_PATH + 64, L"%ls\\dirlink\\", base);
    swprintf(dang, MAX_PATH + 64, L"%ls\\danglink", base);
    swprintf(dangsl, MAX_PATH + 64, L"%ls\\danglink\\", base);
    swprintf(dst, MAX_PATH + 64, L"%ls\\moved_dst", base);
    swprintf(qmark, MAX_PATH + 64, L"%ls\\?", base);

    HANDLE hf = CreateFileW(filep, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create regfile failed");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    CHECK(CreateDirectoryW(dirp, NULL), "create subdir failed");
    CHECK(CreateSymbolicLinkW(dlink, dirp, SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE), "create dirlink failed");
    CHECK(CreateSymbolicLinkW(dang, L"no_such_target", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE), "create danglink failed");

    /* Trailing slash on regular file must fail across all Win32 APIs */
    WIN32_FILE_ATTRIBUTE_DATA fad;
    CHECK(GetFileAttributesW(filesl) == INVALID_FILE_ATTRIBUTES, "GetFileAttributesW(file/) succeeded");
    CHECK(!GetFileAttributesExW(filesl, GetFileExInfoStandard, &fad), "GetFileAttributesExW(file/) succeeded");
    CHECK(!SetFileAttributesW(filesl, FILE_ATTRIBUTE_READONLY), "SetFileAttributesW(file/) succeeded");
    CHECK(!DeleteFileW(filesl), "DeleteFileW(file/) succeeded");
    SetLastError(0);
    CHECK(!DeleteFileW(L"C:\\") && GetLastError() == ERROR_ACCESS_DENIED,
          "DeleteFileW(C:\\) err=%lu (want 5)", GetLastError());
    SetLastError(0);
    CHECK(!DeleteFileW(dlinksl) && GetLastError() == ERROR_ACCESS_DENIED,
          "DeleteFileW(dirlink\\) err=%lu (want 5)", GetLastError());
    CHECK(!MoveFileExW(filesl, dst, 0), "MoveFileExW(file/) succeeded");
    CHECK(!CreateHardLinkW(dst, filesl, NULL), "CreateHardLinkW(dst, file/) succeeded");

    /* CreateHardLinkW on directory symlink fails with ERROR_ACCESS_DENIED; CreateSymbolicLinkW on '?' fails with ERROR_INVALID_NAME */
    SetLastError(0);
    CHECK(!CreateHardLinkW(dst, dlinksl, NULL) && GetLastError() == ERROR_ACCESS_DENIED,
          "CreateHardLinkW(dirlink/) err=%lu (want 5)", GetLastError());
    SetLastError(0);
    CHECK(!CreateSymbolicLinkW(qmark, L"target", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE) && GetLastError() == ERROR_INVALID_NAME,
          "CreateSymbolicLinkW('?') err=%lu (want 123)", GetLastError());

    /* Trailing slash on dangling symlink fails even with FILE_FLAG_OPEN_REPARSE_POINT; dirlink/ succeeds */
    HANDLE h1 = CreateFileW(dangsl, 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(h1 == INVALID_HANDLE_VALUE, "CreateFileW(danglink/, OPEN_REPARSE_POINT) succeeded");
    if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
    HANDLE h2 = CreateFileW(dlinksl, 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(h2 != INVALID_HANDLE_VALUE, "CreateFileW(dirlink/, OPEN_REPARSE_POINT) failed (%lu)", GetLastError());
    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);

    /* SetFileAttributesW acts on symlink itself (including dangling & dirlink/) and FileBasicInfo sets/clears link READONLY */
    CHECK(SetFileAttributesW(dang, FILE_ATTRIBUTE_READONLY), "SetFileAttributesW(dangling, RO) failed (%lu)", GetLastError());
    DWORD da = GetFileAttributesW(dang);
    CHECK(da != INVALID_FILE_ATTRIBUTES && (da & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_REPARSE_POINT)) == (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_REPARSE_POINT),
          "dangling attrs after SetFileAttributesW=%#lx", da);
    HANDLE hdl = CreateFileW(dang, FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING,
                             FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(hdl != INVALID_HANDLE_VALUE, "open danglink for FileBasicInfo failed (%lu)", GetLastError());
    if (hdl != INVALID_HANDLE_VALUE) {
        FILE_BASIC_INFO fbi;
        memset(&fbi, 0, sizeof fbi);
        fbi.FileAttributes = FILE_ATTRIBUTE_NORMAL;
        CHECK(SetFileInformationByHandle(hdl, FileBasicInfo, &fbi, sizeof fbi), "SetFileInformationByHandle(danglink, NORMAL) failed (%lu)", GetLastError());
        CloseHandle(hdl);
        DWORD da2 = GetFileAttributesW(dang);
        CHECK(da2 != INVALID_FILE_ATTRIBUTES && !(da2 & FILE_ATTRIBUTE_READONLY), "dangling attrs after clear=%#lx", da2);
    }
    CHECK(SetFileAttributesW(dlinksl, FILE_ATTRIBUTE_READONLY), "SetFileAttributesW(dirlink/, RO) failed (%lu)", GetLastError());
    DWORD ta = GetFileAttributesW(dirp);
    CHECK(ta != INVALID_FILE_ATTRIBUTES && !(ta & FILE_ATTRIBUTE_READONLY), "dirlink/ SetFileAttributes leaked RO onto target dir (%#lx)", ta);
    SetFileAttributesW(dlink, FILE_ATTRIBUTE_NORMAL);

    /* Junction pointing to regular file fails open; dangling junction refuses file creation */
    WCHAR jfile[MAX_PATH + 64], jabs[MAX_PATH + 64], absent[MAX_PATH + 64];
    swprintf(jfile, MAX_PATH + 64, L"%ls\\junc_to_file", base);
    swprintf(jabs, MAX_PATH + 64, L"%ls\\junc_to_absent", base);
    swprintf(absent, MAX_PATH + 64, L"%ls\\never_created.txt", base);
    CHECK(make_junction_win(jfile, filep), "make_junction to file failed (%lu)", GetLastError());
    HANDLE hjf = CreateFileW(jfile, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hjf == INVALID_HANDLE_VALUE, "CreateFileW(junction->file) succeeded unexpectedly");
    if (hjf != INVALID_HANDLE_VALUE) CloseHandle(hjf);
    HANDLE hjfr = CreateFileW(jfile, 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(hjfr != INVALID_HANDLE_VALUE, "CreateFileW(junction->file, OPEN_REPARSE_POINT) failed (%lu)", GetLastError());
    if (hjfr != INVALID_HANDLE_VALUE) CloseHandle(hjfr);

    CHECK(make_junction_win(jabs, absent), "make_junction to absent failed (%lu)", GetLastError());
    HANDLE hja = CreateFileW(jabs, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hja == INVALID_HANDLE_VALUE, "CreateFileW(CREATE_ALWAYS, dangling junction) succeeded unexpectedly");
    if (hja != INVALID_HANDLE_VALUE) CloseHandle(hja);
    CHECK(GetFileAttributesW(absent) == INVALID_FILE_ATTRIBUTES, "dangling junction created target file");

    /* FileBasicInfo updating BOTH LastWriteTime and FileAttributes on a junction must preserve IO_REPARSE_TAG_MOUNT_POINT */
    WCHAR jdir[MAX_PATH + 64];
    swprintf(jdir, MAX_PATH + 64, L"%ls\\junc_to_dir", base);
    CHECK(make_junction_win(jdir, dirp), "make_junction to dir failed (%lu)", GetLastError());
    HANDLE hjd = CreateFileW(jdir, FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING,
                             FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(hjd != INVALID_HANDLE_VALUE, "open junc_to_dir failed (%lu)", GetLastError());
    if (hjd != INVALID_HANDLE_VALUE) {
        FILE_BASIC_INFO fbi;
        memset(&fbi, 0, sizeof fbi);
        fbi.LastWriteTime.QuadPart = 133000000000000000LL;
        fbi.FileAttributes = FILE_ATTRIBUTE_READONLY;
        CHECK(SetFileInformationByHandle(hjd, FileBasicInfo, &fbi, sizeof fbi),
              "SetFileInformationByHandle(junc_to_dir, time+RO) failed (%lu)", GetLastError());
        FILE_ATTRIBUTE_TAG_INFO ati;
        memset(&ati, 0, sizeof ati);
        CHECK(GetFileInformationByHandleEx(hjd, FileAttributeTagInfo, &ati, sizeof ati),
              "FileAttributeTagInfo(junc_to_dir) failed (%lu)", GetLastError());
        CHECK(ati.ReparseTag == IO_REPARSE_TAG_MOUNT_POINT && (ati.FileAttributes & FILE_ATTRIBUTE_READONLY),
              "junc_to_dir after time+attr: tag=%#lx attrs=%#lx", ati.ReparseTag, ati.FileAttributes);
        memset(&fbi, 0, sizeof fbi);
        fbi.FileAttributes = FILE_ATTRIBUTE_NORMAL;
        SetFileInformationByHandle(hjd, FileBasicInfo, &fbi, sizeof fbi);
        CloseHandle(hjd);
    }
    RemoveDirectoryW(jdir);

    RemoveDirectoryW(jabs);
    RemoveDirectoryW(jfile);
    DeleteFileW(dang);
    RemoveDirectoryW(dlink);
    RemoveDirectoryW(dirp);
    DeleteFileW(filep);
}

static void test_af_unix_reparse_and_catalog(const WCHAR *base)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup failed");
    DWORD len = 0;
    WSAEnumProtocolsW(NULL, NULL, &len);
    CHECK(len >= sizeof(WSAPROTOCOL_INFOW), "WSAEnumProtocolsW size=%lu", len);
    WSAPROTOCOL_INFOW *protos = (WSAPROTOCOL_INFOW *)malloc(len);
    int n = protos ? WSAEnumProtocolsW(NULL, protos, &len) : -1;
    int has_unix = 0;
    for (int i = 0; i < n; i++) {
        if (protos[i].iAddressFamily == AF_UNIX && protos[i].iSocketType == SOCK_STREAM && protos[i].iProtocol == 0)
            has_unix = 1;
    }
    free(protos);
    CHECK(has_unix, "WSAEnumProtocolsW missing AF_UNIX SOCK_STREAM (n=%d)", n);

    DWORD lena = 0;
    WSAEnumProtocolsA(NULL, NULL, &lena);
    CHECK(lena >= sizeof(WSAPROTOCOL_INFOA), "WSAEnumProtocolsA size=%lu", lena);
    WSAPROTOCOL_INFOA *protosa = (WSAPROTOCOL_INFOA *)malloc(lena);
    int na = protosa ? WSAEnumProtocolsA(NULL, protosa, &lena) : -1;
    int has_unix_a = 0;
    for (int i = 0; i < na; i++) {
        if (protosa[i].iAddressFamily == AF_UNIX && protosa[i].iSocketType == SOCK_STREAM && protosa[i].iProtocol == 0)
            has_unix_a = 1;
    }
    free(protosa);
    CHECK(na == n && has_unix_a, "WSAEnumProtocolsA missing AF_UNIX SOCK_STREAM (na=%d n=%d)", na, n);

    WCHAR spathw[MAX_PATH + 64];
    swprintf(spathw, MAX_PATH + 64, L"%ls\\test.sock", base);
    char spatha[MAX_PATH + 64];
    WideCharToMultiByte(CP_UTF8, 0, spathw, -1, spatha, sizeof spatha, NULL, NULL);
    SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(s != INVALID_SOCKET, "socket(AF_UNIX) failed (%d)", WSAGetLastError());
    if (s != INVALID_SOCKET) {
        SOCKADDR_UN_ sa;
        memset(&sa, 0, sizeof sa);
        sa.sun_family = AF_UNIX;
        size_t sl = strlen(spatha);
        CHECK(sl < sizeof sa.sun_path, "AF_UNIX path too long (%zu)", sl);
        if (sl < sizeof sa.sun_path) memcpy(sa.sun_path, spatha, sl + 1);
        CHECK(bind(s, (struct sockaddr *)&sa, sizeof sa) == 0, "bind(AF_UNIX) failed (%d)", WSAGetLastError());
        DWORD a = GetFileAttributesW(spathw);
        CHECK(a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT), "AF_UNIX attrs=%#lx", a);
        HANDLE hs = CreateFileW(spathw, 0, 7, NULL, OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        CHECK(hs != INVALID_HANDLE_VALUE, "CreateFileW(AF_UNIX, OPEN_REPARSE_POINT) failed (%lu)", GetLastError());
        if (hs != INVALID_HANDLE_VALUE) {
            CHECK(GetFileType(hs) == FILE_TYPE_DISK, "GetFileType(AF_UNIX file) = %lu (want FILE_TYPE_DISK)", GetFileType(hs));
            FILE_ATTRIBUTE_TAG_INFO ati;
            memset(&ati, 0, sizeof ati);
            CHECK(GetFileInformationByHandleEx(hs, FileAttributeTagInfo, &ati, sizeof ati), "FileAttributeTagInfo on AF_UNIX failed");
            CHECK(ati.ReparseTag == IO_REPARSE_TAG_AF_UNIX, "AF_UNIX ReparseTag=%#lx (want %#lx)", ati.ReparseTag, (unsigned long)IO_REPARSE_TAG_AF_UNIX);
            CloseHandle(hs);
        }
        SetLastError(0);
        HANDLE hd = CreateFileW(spathw, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hd == INVALID_HANDLE_VALUE && GetLastError() == ERROR_CANT_ACCESS_FILE,
              "CreateFileW(AF_UNIX, GENERIC_READ) h=%p err=%lu (want 1920)", (void *)hd, GetLastError());
        if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);

        /* Symlink pointing to AF_UNIX socket opened without FILE_FLAG_OPEN_REPARSE_POINT follows to the socket */
        WCHAR slnk[MAX_PATH + 64];
        swprintf(slnk, MAX_PATH + 64, L"%ls\\sock_lnk", base);
        CHECK(CreateSymbolicLinkW(slnk, spathw, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE),
              "CreateSymbolicLinkW(sock_lnk) failed (%lu)", GetLastError());
        HANDLE hsl = CreateFileW(slnk, 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(hsl != INVALID_HANDLE_VALUE, "CreateFileW(sock_lnk, follow) failed (%lu)", GetLastError());
        if (hsl != INVALID_HANDLE_VALUE) {
            FILE_ATTRIBUTE_TAG_INFO ati;
            memset(&ati, 0, sizeof ati);
            CHECK(GetFileInformationByHandleEx(hsl, FileAttributeTagInfo, &ati, sizeof ati),
                  "FileAttributeTagInfo(sock_lnk, follow) failed (%lu)", GetLastError());
            CHECK(ati.ReparseTag == IO_REPARSE_TAG_AF_UNIX,
                  "sock_lnk follow ReparseTag=%#lx (want %#lx)", ati.ReparseTag, (unsigned long)IO_REPARSE_TAG_AF_UNIX);
            CloseHandle(hsl);
        }
        DeleteFileW(slnk);

        closesocket(s);
        CHECK(DeleteFileW(spathw), "DeleteFileW(AF_UNIX) failed (%lu)", GetLastError());
    }
    WSACleanup();
}

static void test_ext_dot_pipe_vol_and_illformed_utf16(const WCHAR *base)
{
    /* \\?\ extended-length '.' and '..' components must fail with ERROR_INVALID_NAME */
    WCHAR pdir[MAX_PATH + 64], pdot[MAX_PATH + 64], pdd[MAX_PATH + 64];
    swprintf(pdir, MAX_PATH + 64, L"\\\\?\\%ls\\extdir\\", base);
    CHECK(CreateDirectoryW(pdir, NULL), "CreateDirectoryW(\\\\?\\...\\extdir\\) failed (%lu)", GetLastError());
    swprintf(pdot, MAX_PATH + 64, L"\\\\?\\%ls\\extdir\\.\\dir2", base);
    SetLastError(0);
    CHECK(!CreateDirectoryW(pdot, NULL) && GetLastError() == ERROR_INVALID_NAME,
          "CreateDirectoryW(\\\\?\\...\\.\\dir2) err=%lu (want 123)", GetLastError());
    swprintf(pdd, MAX_PATH + 64, L"\\\\?\\%ls\\extdir\\..", base);
    SetLastError(0);
    CHECK(GetFileAttributesW(pdd) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_INVALID_NAME,
          "GetFileAttributesW(\\\\?\\...\\..) err=%lu (want 123)", GetLastError());
    RemoveDirectoryW(pdir);

    /* \\.\pipe\ is a directory; \\.\C: is not a directory and denies data open */
    WIN32_FILE_ATTRIBUTE_DATA fad;
    CHECK(GetFileAttributesW(L"\\\\.\\pipe\\") == FILE_ATTRIBUTE_DIRECTORY, "GetFileAttributesW(\\\\.\\pipe\\)=%#lx", GetFileAttributesW(L"\\\\.\\pipe\\"));
    CHECK(GetFileAttributesExW(L"\\\\.\\pipe\\", GetFileExInfoStandard, &fad) && (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY),
          "GetFileAttributesExW(\\\\.\\pipe\\) failed");
    HANDLE hpdir = CreateFileW(L"\\\\.\\pipe\\", FILE_LIST_DIRECTORY | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hpdir != INVALID_HANDLE_VALUE, "open \\\\.\\pipe\\ failed (%lu)", GetLastError());
    if (hpdir != INVALID_HANDLE_VALUE) {
        BYTE pbuf[4096];
        BOOL ok = GetFileInformationByHandleEx(hpdir, FileFullDirectoryRestartInfo, pbuf, sizeof pbuf);
        CHECK(ok || GetLastError() == ERROR_NO_MORE_FILES || GetLastError() == ERROR_FILE_NOT_FOUND,
              "ReadDir \\\\.\\pipe\\ failed (%lu)", GetLastError());
        CloseHandle(hpdir);
    }
    CHECK(GetFileAttributesW(L"\\\\.\\C:") == INVALID_FILE_ATTRIBUTES, "GetFileAttributesW(\\\\.\\C:) unexpectedly succeeded");
    SetLastError(0);
    HANDLE hvol = CreateFileW(L"\\\\.\\C:", GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hvol != INVALID_HANDLE_VALUE && GetFileType(hvol) == FILE_TYPE_DISK,
          "CreateFileW(\\\\.\\C:, RW) h=%p err=%lu", (void *)hvol, GetLastError());
    if (hvol != INVALID_HANDLE_VALUE) {
        BYTE rb[512]; DWORD nr = 0;
        SetLastError(0);
        CHECK(!ReadFile(hvol, rb, sizeof rb, &nr, NULL) && GetLastError() == ERROR_ACCESS_DENIED,
              "ReadFile(\\\\.\\C:) err=%lu (want 5)", GetLastError());
        SetLastError(0);
        CHECK(!WriteFile(hvol, rb, sizeof rb, &nr, NULL) && GetLastError() == ERROR_ACCESS_DENIED,
              "WriteFile(\\\\.\\C:) err=%lu (want 5)", GetLastError());
        CloseHandle(hvol);
    }

    /* Ill-formed UTF-16 unpaired low surrogates round-trip in directory listing */
    WCHAR badname[] = { 0x2e, 0xdc6d, 0xdc73, 0xdc79, 0xdc73, L'0', L'0', L'0', L'1', 0 };
    WCHAR badpath[MAX_PATH + 64];
    size_t bl = wcslen(base);
    memcpy(badpath, base, bl * 2);
    badpath[bl] = L'\\';
    memcpy(badpath + bl + 1, badname, sizeof badname);
    HANDLE hbad = CreateFileW(badpath, GENERIC_ALL, 0, NULL, CREATE_NEW, 0, NULL);
    CHECK(hbad != INVALID_HANDLE_VALUE, "CreateFileW ill-formed UTF-16 failed (%lu)", GetLastError());
    if (hbad != INVALID_HANDLE_VALUE) CloseHandle(hbad);

    HANDLE hd = CreateFileW(base, FILE_LIST_DIRECTORY | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    int found_nt = 0, found_find = 0;
    if (hd != INVALID_HANDLE_VALUE) {
        BYTE buf[8192];
        if (GetFileInformationByHandleEx(hd, FileFullDirectoryRestartInfo, buf, sizeof buf)) {
            BYTE *p = buf;
            for (;;) {
                FULL_DIR_INFO_ *e = (FULL_DIR_INFO_ *)p;
                if (e->FileNameLength == 9 * 2 && memcmp(e->FileName, badname, 9 * 2) == 0) { found_nt = 1; break; }
                if (!e->NextEntryOffset) break;
                p += e->NextEntryOffset;
            }
        }
        CloseHandle(hd);
    }
    WCHAR pat[MAX_PATH + 64];
    swprintf(pat, MAX_PATH + 64, L"%ls\\*", base);
    WIN32_FIND_DATAW fd;
    HANDLE hfnd = FindFirstFileW(pat, &fd);
    if (hfnd != INVALID_HANDLE_VALUE) {
        do {
            if (wcslen(fd.cFileName) == 9 && memcmp(fd.cFileName, badname, 9 * 2) == 0) { found_find = 1; break; }
        } while (FindNextFileW(hfnd, &fd));
        FindClose(hfnd);
    }
    CHECK(found_nt, "ill-formed UTF-16 file missing from FileFullDirectoryInfo");
    CHECK(found_find, "ill-formed UTF-16 file missing from FindFirstFileW");
    DeleteFileW(badpath);
}

static void check_symlink_rdb(const WCHAR *path, DWORD want_flags, const WCHAR *want_sub)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, 7, NULL, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open symlink for GET_REPARSE failed (%lu)", GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;
    BYTE buf[2048];
    DWORD got = 0;
    CHECK(DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, buf, sizeof buf, &got, NULL),
          "FSCTL_GET_REPARSE_POINT failed (%lu)", GetLastError());
    CloseHandle(h);
    SYMLINK_RDB_ *r = (SYMLINK_RDB_ *)buf;
    CHECK(r->ReparseTag == IO_REPARSE_TAG_SYMLINK && r->Flags == want_flags,
          "reparse tag=%#lx flags=%#lx (want %#lx)", r->ReparseTag, r->Flags, want_flags);
    WCHAR sub[512];
    size_t sl = r->SubstituteNameLength / 2;
    if (sl >= 512) sl = 511;
    memcpy(sub, (BYTE *)r->PathBuffer + r->SubstituteNameOffset, sl * 2);
    sub[sl] = 0;
    CHECK(wcscmp(sub, want_sub) == 0, "SubstituteName=%ls want=%ls", sub, want_sub);
}

static void test_symlink_relativity_and_cwd(const WCHAR *base)
{
    WCHAR s1[MAX_PATH + 64], s2[MAX_PATH + 64], s3[MAX_PATH + 64], s4[MAX_PATH + 64], sroot[MAX_PATH + 64], scdrv[MAX_PATH + 64];
    swprintf(s1, MAX_PATH + 64, L"%ls\\rel_root_os", base);
    swprintf(s2, MAX_PATH + 64, L"%ls\\rel_root_fsctl", base);
    swprintf(s3, MAX_PATH + 64, L"%ls\\qpref_os", base);
    swprintf(s4, MAX_PATH + 64, L"%ls\\qpref_fsctl", base);
    swprintf(sroot, MAX_PATH + 64, L"%ls\\linkabs", base);
    swprintf(scdrv, MAX_PATH + 64, L"%ls\\linkabswin", base);

    CHECK(CreateSymbolicLinkW(s1, L"\\foo", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE), "CreateSymbolicLinkW(\\foo) failed (%lu)", GetLastError());
    CHECK(set_symlink_reparse(s2, L"\\foo", L"\\foo", 1, FALSE), "FSCTL_SET_REPARSE_POINT(\\foo, REL) failed (%lu)", GetLastError());
    check_symlink_rdb(s1, 1, L"\\foo");
    check_symlink_rdb(s2, 1, L"\\foo");

    /* Updating LastWriteTime + FileAttributes on symlink preserves rtarget xattr */
    HANDLE hs1 = CreateFileW(s1, FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING,
                             FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(hs1 != INVALID_HANDLE_VALUE, "open rel_root_os for time+attr failed (%lu)", GetLastError());
    if (hs1 != INVALID_HANDLE_VALUE) {
        FILE_BASIC_INFO fbi;
        memset(&fbi, 0, sizeof fbi);
        fbi.LastWriteTime.QuadPart = 133000000000000000LL;
        fbi.FileAttributes = FILE_ATTRIBUTE_READONLY;
        CHECK(SetFileInformationByHandle(hs1, FileBasicInfo, &fbi, sizeof fbi), "SetFileInformationByHandle(s1) failed");
        CloseHandle(hs1);
        check_symlink_rdb(s1, 1, L"\\foo");
        SetFileAttributesW(s1, FILE_ATTRIBUTE_NORMAL);
    }

    /* \\?\Volume{GUID} without trailing backslash resolves target AND preserves \??\Volume{GUID} */
    WCHAR vol[128] = { 0 };
    if (GetVolumeNameForVolumeMountPointW(L"C:\\", vol, 128) && wcslen(vol) == 49 && vol[48] == L'\\') {
        vol[48] = 0;   /* strip trailing '\' -> \\?\Volume{GUID} */
        WCHAR svol[MAX_PATH + 64], want_nt[128], svol_win[MAX_PATH + 80];
        swprintf(svol, MAX_PATH + 64, L"%ls\\linkvol_notrail", base);
        swprintf(want_nt, 128, L"\\??\\%ls", vol + 4);
        CHECK(CreateSymbolicLinkW(svol, vol, SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE),
              "CreateSymbolicLinkW(Volume no-trail) failed (%lu)", GetLastError());
        check_symlink_rdb(svol, 0, want_nt);
        swprintf(svol_win, MAX_PATH + 80, L"%ls\\Windows", svol);
        DWORD va = GetFileAttributesW(svol_win);
        CHECK(va != INVALID_FILE_ATTRIBUTES && (va & FILE_ATTRIBUTE_DIRECTORY),
              "follow Volume no-trail symlink to Windows attrs=%#lx", va);
        RemoveDirectoryW(svol);
    }

    CHECK(CreateSymbolicLinkW(s3, L"\\\\?\\foo", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE), "CreateSymbolicLinkW(\\\\?\\foo) failed (%lu)", GetLastError());
    CHECK(set_symlink_reparse(s4, L"\\??\\foo", L"\\\\?\\foo", 0, FALSE), "FSCTL_SET_REPARSE_POINT(\\??\\foo) failed (%lu)", GetLastError());
    check_symlink_rdb(s3, 0, L"\\??\\foo");
    check_symlink_rdb(s4, 0, L"\\??\\foo");

    CHECK(CreateSymbolicLinkW(sroot, L"\\", SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE), "CreateSymbolicLinkW(\\) failed");
    check_symlink_rdb(sroot, 1, L"\\");

    /* SetCurrentDirectoryW to directory symlink preserves symlink when querying "." */
    CHECK(CreateSymbolicLinkW(scdrv, L"C:\\", SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE), "CreateSymbolicLinkW(C:\\) failed");
    WCHAR old_cwd[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, old_cwd);
    CHECK(SetCurrentDirectoryW(scdrv), "SetCurrentDirectoryW(linkabswin) failed (%lu)", GetLastError());
    DWORD dota = GetFileAttributesW(L".");
    CHECK(dota != INVALID_FILE_ATTRIBUTES && (dota & FILE_ATTRIBUTE_REPARSE_POINT),
          "GetFileAttributesW('.') in symlink CWD=%#lx (want REPARSE_POINT)", dota);
    SetCurrentDirectoryW(old_cwd);

    DeleteFileW(s1); DeleteFileW(s2); DeleteFileW(s3); DeleteFileW(s4);
    RemoveDirectoryW(sroot); RemoveDirectoryW(scdrv);
}

static void test_stdin_overlapped_pipe(void)
{
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\tt_w1143_ov_%lu", (unsigned long)GetCurrentProcessId());
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE hs = CreateNamedPipeW(pname, PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED,
                                 PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                 1, 4096, 4096, 0, &sa);
    CHECK(hs != INVALID_HANDLE_VALUE, "CreateNamedPipeW failed (%lu)", GetLastError());
    if (hs == INVALID_HANDLE_VALUE) return;

    HANDLE hc = CreateFileW(pname, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hc != INVALID_HANDLE_VALUE, "open client end failed (%lu)", GetLastError());
    if (hc != INVALID_HANDLE_VALUE) {
        const char msg[] = "hello_w1143\n";
        DWORD nw = 0;
        CHECK(WriteFile(hc, msg, (DWORD)(sizeof msg - 1), &nw, NULL) && nw == sizeof msg - 1, "WriteFile to pipe failed");
        /* Do NOT call ConnectNamedPipe or ReadFile in parent: child inherits already-connected server handle as stdin. */
        WCHAR self[MAX_PATH], cmd[MAX_PATH + 64];
        GetModuleFileNameW(NULL, self, MAX_PATH);
        swprintf(cmd, MAX_PATH + 64, L"\"%ls\" --child-pipe", self);
        SECURITY_ATTRIBUTES psa = { sizeof psa, NULL, TRUE };
        HANDLE pr = NULL, pw = NULL;
        CHECK(CreatePipe(&pr, &pw, &psa, 0), "CreatePipe stdout failed");
        SetHandleInformation(pr, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOW si;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = hs;
        si.hStdOutput = pw;
        si.hStdError = pw;
        PROCESS_INFORMATION pi;
        memset(&pi, 0, sizeof pi);
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        CloseHandle(pw);
        CHECK(ok, "CreateProcessW --child-pipe failed (%lu)", GetLastError());
        char out[256] = { 0 };
        if (ok) {
            DWORD got = 0;
            ReadFile(pr, out, sizeof out - 1, &got, NULL);
            out[got] = 0;
            DWORD wres = WaitForSingleObject(pi.hProcess, 5000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(wres == WAIT_OBJECT_0 && ec == 0 && strstr(out, "hello_w1143") != NULL,
                  "child stdin overlapped pipe: wait=%lu ec=%lu out='%s'", wres, ec, out);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(pr);
        CloseHandle(hc);
    }
    CloseHandle(hs);
}

static void test_builtin_tools(void)
{
    char out[2048];
    DWORD ec = 99;
    CHECK(run_cmd_capture(L"cmd.exe /c mklink /?", out, sizeof out, &ec) && ec == 0,
          "mklink /? failed ec=%lu", ec);
    CHECK(strstr(out, " /D ") && strstr(out, " /H ") && strstr(out, " /J "),
          "mklink /? missing /D /H /J: %s", out);

    ec = 99; out[0] = 0;
    CHECK(run_cmd_capture(L"hostname.exe", out, sizeof out, &ec) && ec == 0 && strlen(out) > 1,
          "hostname.exe failed ec=%lu out='%s'", ec, out);

    ec = 99; out[0] = 0;
    CHECK(run_cmd_capture(L"cmd.exe /c mountvol C: /L", out, sizeof out, &ec) && ec == 0 && strstr(out, "\\\\?\\Volume{") != NULL,
          "mountvol C: /L failed ec=%lu out='%s'", ec, out);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child-pipe") == 0) {
        HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        char buf[64] = { 0 };
        DWORD got = 0;
        BOOL ok = ReadFile(in, buf, sizeof buf - 1, &got, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING)
            ok = GetOverlappedResult(in, &ov, &got, TRUE);
        CloseHandle(ov.hEvent);
        if (!ok || got == 0) {
            printf("ERR=%lu\n", GetLastError());
            return 1;
        }
        buf[got] = 0;
        printf("%s", buf);
        fflush(stdout);
        return 0;
    }

    WCHAR base[MAX_PATH + 64];
    make_base_dir(base, MAX_PATH + 64);
    test_volume_flags_and_file_id(base);
    test_symlink_dir_creation_time(base);
    test_trailing_slash_junction_and_symlink_attrs(base);
    test_af_unix_reparse_and_catalog(base);
    test_ext_dot_pipe_vol_and_illformed_utf16(base);
    test_symlink_relativity_and_cwd(base);
    test_stdin_overlapped_pipe();
    test_builtin_tools();
    RemoveDirectoryW(base);

    if (fails) {
        fprintf(stderr, "WAVE_1143 FAILED (%d)\n", fails);
        return 1;
    }
    puts("WAVE_1143 OK");
    return 0;
}
