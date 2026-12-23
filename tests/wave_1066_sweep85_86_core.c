/* Wave 1066: Win11 10.0.26100 Sweep 85/86 parity (tools/win_probe/sweep8{5,6}_oracle.c goldens):
 *   1. sparse files: SET_SPARSE keeps ARCHIVE, SET_ZERO_DATA frees whole 64 KiB units, GetCompressedFileSize counts
 *      the allocated units, a directory is 0 (also FileStandardInfo's EndOfFile);
 *   2. reparse points: GET needs sizeof(REPARSE_DATA_BUFFER) (28), a third-party tag needs the GUID header, a mount
 *      point on a file is ERROR_DIRECTORY, DELETE takes an 8 or a 24 byte header;
 *   3. GetVolumeInformationByHandleW with a too small FS name buffer: ERROR_BAD_LENGTH, nothing filled;
 *   4. "dir::$INDEX_ALLOCATION" names the directory; GetDiskFreeSpace(Ex) on a file ERROR_DIRECTORY, on a missing
 *      drive ERROR_PATH_NOT_FOUND;
 *   5. pipe calls on a disk file ERROR_INVALID_FUNCTION; SetNamedPipeHandleState checks the mode before the handle and
 *      with nothing to set succeeds;
 *   6. GetTempPathW: TMP="" is "\" and 2; a too small buffer asks for the variable's length + '\' + NUL;
 *   7. tokens: AddAccess*AceEx flags outside 0x1F ERROR_INVALID_FLAGS, NtDuplicateToken keeps an impersonation
 *      token's level without SQOS and checks TokenType first, TokenSource "User32 \0";
 *   8. WER: WerGetFlags(NULL process), WerRegisterFile(""), WerReportCreate with a 64-character event name.
 * TDH, the WER store and D2D image sources are pinned in wave_1038_crt_winrt_diag / wave_1034_d2d1_imgsrc. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fprintf(stderr, "FAIL line %d: ", __LINE__); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); fails++; } } while (0)

static WCHAR g_dir[MAX_PATH];

static void path(WCHAR *o, const WCHAR *name) { _snwprintf(o, MAX_PATH, L"%ls\\%ls", g_dir, name); o[MAX_PATH - 1] = 0; }

static HANDLE make_file(const WCHAR *name, DWORD size)
{
    WCHAR p[MAX_PATH];
    path(p, name);
    HANDLE h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    static BYTE buf[65536];
    memset(buf, 0x5A, sizeof buf);
    for (DWORD done = 0, w = 0; h != INVALID_HANDLE_VALUE && done < size; done += w)
        if (!WriteFile(h, buf, size - done < sizeof buf ? size - done : sizeof buf, &w, NULL) || !w) break;
    return h;
}

static void test_sparse(void)
{
    HANDLE h = make_file(L"sparse.bin", 4 * 65536);
    CHECK(h != INVALID_HANDLE_VALUE, "create %lu", GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD ret = 0;
    CHECK(DeviceIoControl(h, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &ret, NULL), "SET_SPARSE %lu", GetLastError());
    WCHAR p[MAX_PATH];
    path(p, L"sparse.bin");
    DWORD at = GetFileAttributesW(p);
    CHECK(at == (FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_SPARSE_FILE), "sparse attributes %lX", at);
    /* a range inside one 64 KiB unit: zeroed, nothing freed */
    FILE_ZERO_DATA_INFORMATION z;
    z.FileOffset.QuadPart = 10; z.BeyondFinalZero.QuadPart = 20;
    CHECK(DeviceIoControl(h, FSCTL_SET_ZERO_DATA, &z, sizeof z, NULL, 0, &ret, NULL), "zero small %lu", GetLastError());
    DWORD hi = 0, lo = GetCompressedFileSizeW(p, &hi);
    CHECK(lo == 4 * 65536 && hi == 0, "allocated after a small zero %lu", lo);
    BYTE b[32];
    SetFilePointer(h, 0, NULL, FILE_BEGIN);
    CHECK(ReadFile(h, b, sizeof b, &ret, NULL) && ret == sizeof b && b[9] == 0x5A && b[10] == 0 && b[19] == 0 && b[20] == 0x5A, "small zero data");
    /* [1000, 3*64K+5): units 1 and 2 freed, the edges written as zeros */
    z.FileOffset.QuadPart = 1000; z.BeyondFinalZero.QuadPart = 3 * 65536 + 5;
    CHECK(DeviceIoControl(h, FSCTL_SET_ZERO_DATA, &z, sizeof z, NULL, 0, &ret, NULL), "zero range %lu", GetLastError());
    lo = GetCompressedFileSizeW(p, &hi);
    CHECK(lo == 2 * 65536 && hi == 0, "allocated after freeing two units %lu", lo);
    SetFilePointer(h, 3 * 65536, NULL, FILE_BEGIN);
    CHECK(ReadFile(h, b, 8, &ret, NULL) && ret == 8 && b[4] == 0 && b[5] == 0x5A, "edge zeroed");
    LARGE_INTEGER sz;
    CHECK(GetFileSizeEx(h, &sz) && sz.QuadPart == 4 * 65536, "size kept");
    CloseHandle(h);
    DeleteFileW(p);
    /* a plain file: its size; a directory: 0, and EndOfFile 0 */
    h = make_file(L"plain.bin", 5000);
    CloseHandle(h);
    path(p, L"plain.bin");
    lo = GetCompressedFileSizeW(p, &hi);
    CHECK(lo == 5000 && hi == 0, "plain compressed size %lu", lo);
    DeleteFileW(p);
    hi = 7;
    CHECK(GetCompressedFileSizeW(g_dir, &hi) == 0 && hi == 0, "directory compressed size");
    h = CreateFileW(g_dir, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    FILE_STANDARD_INFO si;
    memset(&si, 0xCC, sizeof si);
    CHECK(h != INVALID_HANDLE_VALUE && GetFileInformationByHandleEx(h, FileStandardInfo, &si, sizeof si) && si.Directory && si.EndOfFile.QuadPart == 0,
          "directory EndOfFile %lld", (long long)si.EndOfFile.QuadPart);
    /* 3. FS name buffer of 2: FALSE, ERROR_BAD_LENGTH, nothing filled, by handle and by path */
    WCHAR fs[32] = L"zz";
    DWORD maxc = 0xDEAD, fl = 0xDEAD;
    SetLastError(0);
    CHECK(!GetVolumeInformationByHandleW(h, NULL, 0, NULL, &maxc, &fl, fs, 2) && GetLastError() == ERROR_BAD_LENGTH && maxc == 0xDEAD &&
          fl == 0xDEAD, "by handle, 2 chars: %lu", GetLastError());
    CHECK(GetVolumeInformationByHandleW(h, NULL, 0, NULL, &maxc, &fl, fs, 32) && !wcscmp(fs, L"NTFS") && maxc == 255, "by handle %lu", GetLastError());
    CloseHandle(h);
    WCHAR root[4] = { g_dir[0], L':', L'\\', 0 };
    wcscpy(fs, L"zz");
    maxc = fl = 0xDEAD;
    SetLastError(0);   /* recorded on 10.0.26100: sweep111 q1440.volinfo.fsname.by_path.2 */
    CHECK(!GetVolumeInformationW(root, NULL, 0, NULL, &maxc, &fl, fs, 2) && GetLastError() == ERROR_BAD_LENGTH && !wcscmp(fs, L"zz") &&
          maxc == 0xDEAD && fl == 0xDEAD, "by path, 2 chars: %lu", GetLastError());
}

#define TAG_MOUNT_POINT 0xA0000003u
static BOOL fsctl(HANDLE h, DWORD code, const void *in, DWORD inl, void *out, DWORD outl, DWORD *ret)
{
    SetLastError(0);
    return DeviceIoControl(h, code, (void *)in, inl, out, outl, ret, NULL);
}
static DWORD junction_data(BYTE *b, const WCHAR *target)
{
    WCHAR sub[MAX_PATH + 8];
    _snwprintf(sub, MAX_PATH + 8, L"\\??\\%ls", target);
    sub[MAX_PATH + 7] = 0;
    WORD sl = (WORD)(wcslen(sub) * 2), pl = (WORD)(wcslen(target) * 2);
    WORD dl = (WORD)(8 + sl + 2 + pl + 2), v;
    DWORD tag = TAG_MOUNT_POINT;
    memset(b, 0, 8 + dl);
    memcpy(b, &tag, 4); memcpy(b + 4, &dl, 2);
    v = 0; memcpy(b + 8, &v, 2); memcpy(b + 10, &sl, 2);
    v = (WORD)(sl + 2); memcpy(b + 12, &v, 2); memcpy(b + 14, &pl, 2);
    memcpy(b + 16, sub, sl); memcpy(b + 16 + sl + 2, target, pl);
    return 8u + dl;
}

static void test_reparse(void)
{
    WCHAR target[MAX_PATH], link[MAX_PATH], file[MAX_PATH];
    path(target, L"rp_target"); path(link, L"rp_link");
    CHECK(CreateDirectoryW(target, NULL) && CreateDirectoryW(link, NULL), "dirs %lu", GetLastError());
    HANDLE h = CreateFileW(link, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open link dir %lu", GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;
    static BYTE b[16384], out[16384];
    DWORD ret = 0;
    /* a third-party tag (bit 31 clear) without the GUID header: ERROR_INVALID_REPARSE_DATA */
    DWORD hdr[2] = { 0x00000020u, 0 };
    CHECK(!fsctl(h, FSCTL_SET_REPARSE_POINT, hdr, 8, NULL, 0, &ret) && GetLastError() == ERROR_INVALID_REPARSE_DATA, "third-party 8: %lu", GetLastError());
    DWORD n = junction_data(b, target);
    CHECK(fsctl(h, FSCTL_SET_REPARSE_POINT, b, n, NULL, 0, &ret), "set junction %lu", GetLastError());
    /* GET: under 28 bytes (sizeof(REPARSE_GUID_DATA_BUFFER)) too small, 28 the header with ERROR_MORE_DATA */
    CHECK(!fsctl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, out, 12, &ret) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "get 12: %lu", GetLastError());
    CHECK(!fsctl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, out, 27, &ret) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "get 27: %lu", GetLastError());
    memset(out, 0, 32);
    CHECK(!fsctl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, out, 28, &ret) && GetLastError() == ERROR_MORE_DATA && ret == 28 &&
          *(DWORD *)out == TAG_MOUNT_POINT, "get 28: %lu %lu", GetLastError(), ret);
    /* DELETE: 16 bytes are no header, 24 (REPARSE_GUID_DATA_BUFFER's) is */
    DWORD del[6] = { TAG_MOUNT_POINT, 0, 0, 0, 0, 0 };
    CHECK(!fsctl(h, FSCTL_DELETE_REPARSE_POINT, del, 16, NULL, 0, &ret) && GetLastError() == ERROR_INVALID_REPARSE_DATA, "delete 16: %lu", GetLastError());
    CHECK(fsctl(h, FSCTL_DELETE_REPARSE_POINT, del, 24, NULL, 0, &ret), "delete 24: %lu", GetLastError());
    CloseHandle(h);
    DWORD at = GetFileAttributesW(link);
    CHECK(at != INVALID_FILE_ATTRIBUTES && !(at & FILE_ATTRIBUTE_REPARSE_POINT), "junction gone %lX", at);
    /* a mount point on a file: ERROR_DIRECTORY (STATUS_NOT_A_DIRECTORY) */
    h = make_file(L"rp_file", 0);
    path(file, L"rp_file");
    CHECK(!fsctl(h, FSCTL_SET_REPARSE_POINT, b, n, NULL, 0, &ret) && GetLastError() == ERROR_DIRECTORY, "mount point on a file: %lu", GetLastError());
    CloseHandle(h);
    DeleteFileW(file);
    RemoveDirectoryW(link);
    RemoveDirectoryW(target);
}

static void test_paths(void)
{
    WCHAR p[MAX_PATH], q[MAX_PATH];
    /* 4. the directory's index stream is the directory */
    path(p, L"d2::$INDEX_ALLOCATION");
    CHECK(CreateDirectoryW(p, NULL), "mkdir ::$INDEX_ALLOCATION %lu", GetLastError());
    path(q, L"d2");
    CHECK(GetFileAttributesW(q) == FILE_ATTRIBUTE_DIRECTORY && GetFileAttributesW(p) == FILE_ATTRIBUTE_DIRECTORY, "d2 made");
    path(p, L"d2:$I30:$INDEX_ALLOCATION");
    CHECK(GetFileAttributesW(p) == FILE_ATTRIBUTE_DIRECTORY, "$I30 form");
    path(p, L"d4::$INDEX_ALLOCATION:x");
    SetLastError(0);
    CHECK(!CreateDirectoryW(p, NULL) && GetLastError() == ERROR_INVALID_NAME, "extra stream part %lu", GetLastError());
    CHECK(RemoveDirectoryW(q), "rmdir d2 %lu", GetLastError());
    HANDLE h = make_file(L"f.txt", 3);
    CloseHandle(h);
    path(p, L"f.txt::$INDEX_ALLOCATION");
    SetLastError(0);
    CHECK(GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_INVALID_NAME, "file index stream %lu", GetLastError());
    /* GetDiskFreeSpace(Ex): a file is no root directory */
    path(p, L"f.txt\\");
    DWORD spc = 0xDEAD, bps, fc, tc;
    ULARGE_INTEGER a, t, f;
    SetLastError(0);
    CHECK(!GetDiskFreeSpaceW(p, &spc, &bps, &fc, &tc) && GetLastError() == ERROR_DIRECTORY && spc == 0xDEAD, "free on file %lu", GetLastError());
    SetLastError(0);
    CHECK(!GetDiskFreeSpaceExW(p, &a, &t, &f) && GetLastError() == ERROR_DIRECTORY, "free ex on file %lu", GetLastError());
    _snwprintf(q, MAX_PATH, L"%ls\\", g_dir);
    CHECK(GetDiskFreeSpaceW(q, &spc, &bps, &fc, &tc) && spc == 8 && bps == 512, "free on dir %lu", GetLastError());
    CHECK(GetDiskFreeSpaceExW(q, &a, &t, &f) && t.QuadPart > 0, "free ex on dir %lu", GetLastError());
    DWORD drives = GetLogicalDrives();
    for (int i = 'Q' - 'A'; i < 26; i++) {
        if (drives & (1u << i)) continue;
        WCHAR r[4] = { (WCHAR)(L'A' + i), L':', L'\\', 0 };
        SetLastError(0);
        CHECK(!GetDiskFreeSpaceW(r, &spc, &bps, &fc, &tc) && GetLastError() == ERROR_PATH_NOT_FOUND, "missing drive %lu", GetLastError());
        SetLastError(0);
        CHECK(!GetDiskFreeSpaceExW(r, &a, &t, &f) && GetLastError() == ERROR_PATH_NOT_FOUND, "missing drive ex %lu", GetLastError());
        break;
    }
    /* 5. pipe calls on a disk file: the file system does not know the pipe FSCTL */
    path(p, L"f.txt");
    h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    BYTE in[4] = { 0 }, out[4];
    DWORD got = 0;
    SetLastError(0);
    CHECK(!ConnectNamedPipe(h, NULL) && GetLastError() == ERROR_INVALID_FUNCTION, "connect %lu", GetLastError());
    SetLastError(0);
    CHECK(!DisconnectNamedPipe(h) && GetLastError() == ERROR_INVALID_FUNCTION, "disconnect %lu", GetLastError());
    SetLastError(0);
    CHECK(!TransactNamedPipe(h, in, 1, out, 2, &got, NULL) && GetLastError() == ERROR_INVALID_FUNCTION, "transact %lu", GetLastError());
    ULONG pid = 0;
    SetLastError(0);
    CHECK(!GetNamedPipeClientProcessId(h, &pid) && GetLastError() == ERROR_INVALID_FUNCTION, "client pid %lu", GetLastError());
    DWORD mode = PIPE_READMODE_MESSAGE | PIPE_NOWAIT;
    SetLastError(0);
    CHECK(!SetNamedPipeHandleState(h, &mode, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "set state on file %lu", GetLastError());
    CloseHandle(h);
    DeleteFileW(p);
    /* a bad handle stays ERROR_INVALID_HANDLE */
    SetLastError(0);
    CHECK(!ConnectNamedPipe((HANDLE)(ULONG_PTR)0xdead0, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "connect bad %lu", GetLastError());
    SetLastError(0);
    CHECK(!DisconnectNamedPipe(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE, "disconnect bad %lu", GetLastError());
    /* SetNamedPipeHandleState: the mode first, nothing to set is TRUE */
    CHECK(SetNamedPipeHandleState(NULL, NULL, NULL, NULL), "nothing to set %lu", GetLastError());
    mode = 4;
    SetLastError(0);
    CHECK(!SetNamedPipeHandleState(NULL, &mode, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "bad mode %lu", GetLastError());
    mode = PIPE_NOWAIT;
    SetLastError(0);
    CHECK(!SetNamedPipeHandleState(NULL, &mode, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "good mode, no handle %lu", GetLastError());
    DWORD coll = 16;
    SetLastError(0);
    CHECK(!SetNamedPipeHandleState(NULL, NULL, &coll, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "collect, no handle %lu", GetLastError());
}

static void test_temp_path(void)
{
    WCHAR tmp[4096], temp[4096], buf[MAX_PATH + 2];
    DWORD ht = GetEnvironmentVariableW(L"TMP", tmp, 4096), he = GetEnvironmentVariableW(L"TEMP", temp, 4096);
    SetEnvironmentVariableW(L"TEMP", NULL);
    SetEnvironmentVariableW(L"TMP", L"");
    memset(buf, 0x55, sizeof buf);
    DWORD r = GetTempPathW(MAX_PATH + 1, buf);
    CHECK(r == 2 && !wcscmp(buf, L"\\"), "TMP=\"\": %lu", r);
    CHECK(GetTempPathW(0, NULL) == 2, "TMP=\"\", no buffer");
    SetEnvironmentVariableW(L"TMP", L"C:\\sw86\\..\\x");
    r = GetTempPathW(MAX_PATH + 1, buf);
    CHECK(r == 5 && !wcscmp(buf, L"C:\\x\\"), "dotted TMP: %lu", r);
    CHECK(GetTempPathW(5, buf) == 14, "dotted TMP, 5 chars: the variable's size");
    CHECK(GetTempPathW(0, NULL) == 14, "dotted TMP, no buffer");
    SetEnvironmentVariableW(L"TMP", L"C:\\sw86tmp\\");
    CHECK(GetTempPathW(MAX_PATH + 1, buf) == 11 && GetTempPathW(3, buf) == 12, "TMP with its backslash");
    SetEnvironmentVariableW(L"TMP", ht && ht < 4096 ? tmp : NULL);
    SetEnvironmentVariableW(L"TEMP", he && he < 4096 ? temp : NULL);
}

typedef struct { ULONG Length; HANDLE Root; void *Name; ULONG Attributes; void *Sd, *Qos; } OA_;
typedef LONG (WINAPI *dup_t)(HANDLE, ACCESS_MASK, OA_ *, BOOLEAN, int, HANDLE *);

static DWORD tok_dword(HANDLE t, TOKEN_INFORMATION_CLASS c)
{
    DWORD v = 0xDEAD, rl = 0;
    return GetTokenInformation(t, c, &v, sizeof v, &rl) ? v : 0xDEAD;
}

static void test_tokens(void)
{
    /* AddAccess*AceEx: inheritance flags only */
    union { ACL acl; BYTE b[256]; } u;
    SID_IDENTIFIER_AUTHORITY world = { SECURITY_WORLD_SID_AUTHORITY };
    PSID wd = NULL;
    CHECK(AllocateAndInitializeSid(&world, 1, 0, 0, 0, 0, 0, 0, 0, 0, &wd), "sid");
    CHECK(InitializeAcl(&u.acl, sizeof u, ACL_REVISION), "acl");
    SetLastError(0);
    CHECK(!AddAccessAllowedAceEx(&u.acl, ACL_REVISION, 0xC0, GENERIC_READ, wd) && GetLastError() == ERROR_INVALID_FLAGS, "allow C0 %lu", GetLastError());
    SetLastError(0);
    CHECK(!AddAccessDeniedAceEx(&u.acl, ACL_REVISION, 0x20, GENERIC_READ, wd) && GetLastError() == ERROR_INVALID_FLAGS, "deny 20 %lu", GetLastError());
    SetLastError(0);
    CHECK(!AddAccessAllowedAceEx(&u.acl, 5, 0xC0, GENERIC_READ, wd) && GetLastError() == ERROR_REVISION_MISMATCH, "rev 5 first %lu", GetLastError());
    CHECK(u.acl.AceCount == 0 && u.acl.AclRevision == ACL_REVISION, "ACL untouched");
    CHECK(AddAccessAllowedAceEx(&u.acl, ACL_REVISION, INHERITED_ACE | CONTAINER_INHERIT_ACE, GENERIC_READ, wd) &&
          AddAccessDeniedAceEx(&u.acl, ACL_REVISION, 0x1F, GENERIC_WRITE, wd) && u.acl.AceCount == 2, "valid flags %lu", GetLastError());
    FreeSid(wd);

    HANDLE proc = NULL, imp = NULL, d = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_QUERY_SOURCE | TOKEN_DUPLICATE, &proc), "process token");
    /* TokenSource: "User32 " and a NUL */
    TOKEN_SOURCE src;
    DWORD rl = 0;
    CHECK(GetTokenInformation(proc, TokenSource, &src, sizeof src, &rl) && !memcmp(src.SourceName, "User32 \0", 8), "source name");
    dup_t dup = (dup_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDuplicateToken");
    CHECK(dup != NULL, "NtDuplicateToken");
    if (!dup || !proc) return;
    SECURITY_QUALITY_OF_SERVICE q = { sizeof q, SecurityImpersonation, 0, FALSE };
    OA_ oa = { sizeof oa, NULL, NULL, 0, NULL, &q }, plain = { sizeof plain, NULL, NULL, 0, NULL, NULL };
    CHECK(dup(proc, TOKEN_ALL_ACCESS, &oa, FALSE, TokenImpersonation, &imp) == 0 && tok_dword(imp, TokenImpersonationLevel) == SecurityImpersonation, "imp");
    /* no SQOS: an impersonation token keeps its level (a primary one gives anonymous) */
    CHECK(dup(imp, TOKEN_ALL_ACCESS, &plain, FALSE, TokenImpersonation, &d) == 0 && tok_dword(d, TokenImpersonationLevel) == SecurityImpersonation,
          "level kept with OA");
    CloseHandle(d); d = NULL;
    CHECK(dup(imp, TOKEN_ALL_ACCESS, NULL, FALSE, TokenImpersonation, &d) == 0 && tok_dword(d, TokenImpersonationLevel) == SecurityImpersonation,
          "level kept without OA");
    CloseHandle(d); d = NULL;
    CHECK(dup(proc, TOKEN_ALL_ACCESS, &plain, FALSE, TokenImpersonation, &d) == 0 && tok_dword(d, TokenImpersonationLevel) == SecurityAnonymous,
          "primary source: anonymous");
    CloseHandle(d); d = NULL;
    /* a bad TokenType is checked before the source handle's access */
    HANDLE qonly = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &qonly), "query-only token");
    CHECK(dup(qonly, TOKEN_ALL_ACCESS, &oa, FALSE, 3, &d) == (LONG)0xC000000D && !d, "type 3 first");
    CHECK(dup(qonly, TOKEN_ALL_ACCESS, &oa, FALSE, TokenImpersonation, &d) == (LONG)0xC0000022 && !d, "no DUPLICATE right");
    CloseHandle(qonly);
    CloseHandle(imp);
    CloseHandle(proc);
}

static void test_wer(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HRESULT (WINAPI *get_flags)(HANDLE, DWORD *) = (void *)GetProcAddress(k32, "WerGetFlags");
    HRESULT (WINAPI *reg_file)(PCWSTR, int, DWORD) = (void *)GetProcAddress(k32, "WerRegisterFile");
    HRESULT (WINAPI *unreg_file)(PCWSTR) = (void *)GetProcAddress(k32, "WerUnregisterFile");
    CHECK(get_flags && reg_file && unreg_file, "kernel32 WER");
    DWORD f = 0;
    if (get_flags) {
        CHECK(get_flags(NULL, &f) == E_INVALIDARG, "WerGetFlags(NULL)");
        CHECK(get_flags(GetCurrentProcess(), &f) == S_OK, "WerGetFlags(self)");
    }
    if (reg_file && unreg_file) CHECK(reg_file(L"", 1, 0) == S_OK && unreg_file(L"") == S_OK, "WerRegisterFile(\"\")");
    HMODULE wer = LoadLibraryA("wer.dll");
    HRESULT (WINAPI *create)(PCWSTR, int, void *, HANDLE *) = wer ? (void *)GetProcAddress(wer, "WerReportCreate") : NULL;
    HRESULT (WINAPI *close_)(HANDLE) = wer ? (void *)GetProcAddress(wer, "WerReportCloseHandle") : NULL;
    CHECK(create && close_, "wer.dll");
    if (!create || !close_) return;
    WCHAR ev[80];
    for (int i = 0; i < 65; i++) ev[i] = L'e';
    HANDLE r = NULL;
    ev[63] = 0;
    CHECK(create(ev, 1, NULL, &r) == S_OK && r, "63 characters");
    if (r) close_(r);
    r = NULL;
    ev[63] = L'e'; ev[64] = 0;
    CHECK(create(ev, 1, NULL, &r) == (HRESULT)0x8007007A && !r, "64 characters: STRSAFE_E_INSUFFICIENT_BUFFER");
    ev[64] = L'e'; ev[65] = 0;
    CHECK(create(ev, 1, NULL, &r) == E_INVALIDARG && !r, "65 characters");
}

int main(void)
{
    WCHAR base[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, base);
    CHECK(n && n < MAX_PATH - 40, "temp path");
    _snwprintf(g_dir, MAX_PATH, L"%lsw1066_%lu", base, GetCurrentProcessId());
    CHECK(CreateDirectoryW(g_dir, NULL), "work dir %lu", GetLastError());
    test_sparse();
    test_reparse();
    test_paths();
    test_temp_path();
    test_tokens();
    test_wer();
    RemoveDirectoryW(g_dir);
    if (fails) { printf("WAVE_1066 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1066 OK\n");
    return 0;
}
