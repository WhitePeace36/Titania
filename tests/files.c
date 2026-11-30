#include <stdio.h>
#include <string.h>
#include <windows.h>

/* byte-range locks, attributes, file times: at least one successful and one failing case each */
static int rfails;
#define RCHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); rfails++; } } while (0)
static int test_locks_attrs_times(void)
{
    HANDLE a = CreateFileA("locktest.bin", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
    HANDLE b = CreateFileA("locktest.bin", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    RCHECK(a != INVALID_HANDLE_VALUE && b != INVALID_HANDLE_VALUE);
    OVERLAPPED o = { 0 };
    /* LockFile / UnlockFile */
    SetLastError(0);
    RCHECK(!LockFile((HANDLE)(ULONG_PTR)0xdead0, 0, 0, 10, 0) && GetLastError() == ERROR_INVALID_HANDLE);
    RCHECK(LockFile(a, 0, 0, 100, 0));
    SetLastError(0);
    RCHECK(!LockFile(b, 50, 0, 10, 0) && GetLastError() == ERROR_LOCK_VIOLATION);        /* another handle */
    SetLastError(0);
    RCHECK(!LockFile(a, 99, 0, 2, 0) && GetLastError() == ERROR_LOCK_VIOLATION);         /* overlapping, same handle */
    RCHECK(LockFile(b, 100, 0, 10, 0));                                                   /* adjacent */
    RCHECK(LockFile(a, 0, 0, 0, 0));                                                      /* zero length: allowed */
    SetLastError(0);
    RCHECK(!UnlockFile(a, 0, 0, 50, 0) && GetLastError() == ERROR_NOT_LOCKED);            /* not the locked range */
    RCHECK(UnlockFile(a, 0, 0, 100, 0));
    RCHECK(LockFile(b, 50, 0, 10, 0));                                                    /* free now */
    RCHECK(UnlockFile(b, 50, 0, 10, 0) && UnlockFile(b, 100, 0, 10, 0));
    /* LockFileEx: shared locks coexist, exclusive conflicts */
    SetLastError(0);
    RCHECK(!LockFileEx(a, 0, 0, 10, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    o.Offset = 1000;
    RCHECK(LockFileEx(a, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &o));
    RCHECK(LockFileEx(b, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &o));                       /* shared + shared */
    SetLastError(0);
    RCHECK(!LockFileEx(b, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 5, 0, &o) && GetLastError() == ERROR_LOCK_VIOLATION);
    RCHECK(UnlockFileEx(a, 0, 10, 0, &o) && UnlockFileEx(b, 0, 10, 0, &o));
    RCHECK(LockFileEx(b, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 5, 0, &o));
    SetLastError(0);
    RCHECK(!UnlockFileEx(b, 0, 6, 0, &o) && GetLastError() == ERROR_NOT_LOCKED);
    RCHECK(UnlockFileEx(b, 0, 5, 0, &o));
    /* SetFileTime */
    FILETIME w = { 0x12345000, 0x01d00000 }, got, zero = { 0, 0 };
    SetLastError(0);
    RCHECK(!SetFileTime((HANDLE)(ULONG_PTR)0xdead0, NULL, NULL, &w) && GetLastError() == ERROR_INVALID_HANDLE);
    RCHECK(SetFileTime(a, NULL, NULL, &w) && GetFileTime(a, NULL, NULL, &got) && got.dwHighDateTime == w.dwHighDateTime && got.dwLowDateTime == w.dwLowDateTime);
    RCHECK(SetFileTime(a, NULL, NULL, &zero) && GetFileTime(a, NULL, NULL, &got) && got.dwLowDateTime == w.dwLowDateTime);   /* 0: unchanged */
    CloseHandle(a); CloseHandle(b);
    /* SetFileAttributes */
    SetLastError(0);
    RCHECK(!SetFileAttributesA("no_such_file.bin", FILE_ATTRIBUTE_HIDDEN) && GetLastError() == ERROR_FILE_NOT_FOUND);
    RCHECK(SetFileAttributesA("locktest.bin", FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY));
    DWORD at = GetFileAttributesA("locktest.bin");
    RCHECK(at != INVALID_FILE_ATTRIBUTES && (at & FILE_ATTRIBUTE_READONLY) && (at & FILE_ATTRIBUTE_HIDDEN) && (at & FILE_ATTRIBUTE_SYSTEM) && !(at & FILE_ATTRIBUTE_ARCHIVE));
    WIN32_FIND_DATAA fd; HANDLE fh = FindFirstFileA("locktest.bin", &fd);
    RCHECK(fh != INVALID_HANDLE_VALUE && (fd.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN));    /* the same attributes when listing */
    if (fh != INVALID_HANDLE_VALUE) FindClose(fh);
    SetLastError(0);
    RCHECK(CreateFileA("locktest.bin", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE);   /* read-only for real */
    RCHECK(SetFileAttributesA("locktest.bin", FILE_ATTRIBUTE_NORMAL) && GetFileAttributesA("locktest.bin") == FILE_ATTRIBUTE_NORMAL);
    RCHECK(DeleteFileA("locktest.bin"));
    /* MoveFileEx with no new name deletes; a missing file fails with ERROR_FILE_NOT_FOUND (bug: the
     * error was not set) */
    HANDLE mf = CreateFileA("mvdel.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CloseHandle(mf);
    RCHECK(MoveFileExA("mvdel.bin", NULL, 0) && GetFileAttributesA("mvdel.bin") == INVALID_FILE_ATTRIBUTES);
    SetLastError(0);
    RCHECK(!MoveFileExA("mvdel.bin", NULL, 0) && GetLastError() == ERROR_FILE_NOT_FOUND);
    return rfails;
}
/* ReadFile/WriteFile with an OVERLAPPED on a handle opened without FILE_FLAG_OVERLAPPED transfer at
 * the OVERLAPPED's offset and leave the file pointer after the transfer (bug: pread/pwrite left it
 * where it was, so a following plain ReadFile/WriteFile used the old position) */
static int test_sync_handle_overlapped_offset(void)
{
    HANDLE h = CreateFileA("ovpos.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    RCHECK(h != INVALID_HANDLE_VALUE);
    DWORD n = 0; char b[16] = { 0 };
    RCHECK(WriteFile(h, "0123456789", 10, &n, NULL) && n == 10);
    OVERLAPPED o = { 0 };
    o.Offset = 2;
    RCHECK(WriteFile(h, "ab", 2, &n, &o) && n == 2);
    RCHECK(SetFilePointer(h, 0, NULL, FILE_CURRENT) == 4);              /* after the positioned write */
    RCHECK(WriteFile(h, "c", 1, &n, NULL) && n == 1);                     /* lands at 4 */
    o.Offset = 1;
    RCHECK(ReadFile(h, b, 3, &n, &o) && n == 3 && !memcmp(b, "1ab", 3));
    RCHECK(SetFilePointer(h, 0, NULL, FILE_CURRENT) == 4);              /* after the positioned read */
    RCHECK(ReadFile(h, b, 3, &n, NULL) && n == 3 && !memcmp(b, "c56", 3));
    /* failing case: past the end the read fails with ERROR_HANDLE_EOF */
    o.Offset = 50;
    SetLastError(0);
    RCHECK(!ReadFile(h, b, 3, &n, &o) && GetLastError() == ERROR_HANDLE_EOF && n == 0);
    CloseHandle(h);
    DeleteFileA("ovpos.bin");
    return rfails;
}
/* SetFilePointer(Ex): a position before the start fails with ERROR_NEGATIVE_SEEK and an unknown
 * move method with ERROR_INVALID_PARAMETER (bug: ERROR_INVALID_PARAMETER from lseek's EINVAL, and
 * an unknown method moved from the end) */
static int test_set_file_pointer_errors(void)
{
    HANDLE h = CreateFileA("seekerr.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n; LARGE_INTEGER d, np;
    RCHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, "0123456789", 10, &n, NULL));
    d.QuadPart = 4; np.QuadPart = 0;
    RCHECK(SetFilePointerEx(h, d, &np, FILE_BEGIN) && np.QuadPart == 4);
    SetLastError(0);
    RCHECK(SetFilePointer(h, -1, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_NEGATIVE_SEEK);
    d.QuadPart = -5;
    SetLastError(0);
    RCHECK(!SetFilePointerEx(h, d, &np, FILE_CURRENT) && GetLastError() == ERROR_NEGATIVE_SEEK);
    d.QuadPart = 0;
    SetLastError(0);
    RCHECK(!SetFilePointerEx(h, d, &np, 3) && GetLastError() == ERROR_INVALID_PARAMETER);
    RCHECK(SetFilePointer(h, 0, NULL, FILE_CURRENT) == 4);   /* the failures left it alone */
    CloseHandle(h);
    DeleteFileA("seekerr.bin");
    return rfails;
}
int main(void) {
    char tmp[MAX_PATH]; GetTempPathA(sizeof tmp, tmp); printf("temp=%s\n", tmp);
    CreateDirectoryA("C:\\titania_test", NULL);
    HANDLE h = CreateFileA("C:\\titania_test\\Data.TXT", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { printf("create failed %lu\n", GetLastError()); return 1; }
    DWORD w; WriteFile(h, "hello file\n", 11, &w, NULL); CloseHandle(h);
    h = CreateFileA("c:\\TITANIA_TEST\\data.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); /* case-insensitive */
    if (h == INVALID_HANDLE_VALUE) { printf("open (case-insensitive) failed %lu\n", GetLastError()); return 1; }
    char buf[32] = {0}; DWORD r; ReadFile(h, buf, sizeof buf - 1, &r, NULL);
    LARGE_INTEGER sz; GetFileSizeEx(h, &sz); CloseHandle(h);
    printf("read %lu bytes: %s size=%lld\n", r, buf, sz.QuadPart);
    WIN32_FIND_DATAA fd; HANDLE f = FindFirstFileA("C:\\titania_test\\*", &fd); int n = 0;
    if (f != INVALID_HANDLE_VALUE) { do { printf("  found: %s\n", fd.cFileName); n++; } while (FindNextFileA(f, &fd)); FindClose(f); }
    printf("attrs=%lx\n", GetFileAttributesA("C:\\titania_test\\data.txt"));
    DeleteFileA("C:\\titania_test\\data.txt"); RemoveDirectoryA("C:\\titania_test");
    printf("after delete attrs=%lx\n", GetFileAttributesA("C:\\titania_test\\data.txt"));
    FILE *fp = fopen("crt_test.txt", "w"); fprintf(fp, "crt %d\n", 5); fclose(fp);
    fp = fopen("crt_test.txt", "r"); char line[32]; fgets(line, sizeof line, fp); fclose(fp); remove("crt_test.txt");
    printf("crt line: %s", line);
    /* ReplaceFile (VKD3D-Proton commits its pipeline cache with it), with and without backup */
    int ok2 = 1;
    #define WRITE(name, text) do { HANDLE h_ = CreateFileA(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD w_; WriteFile(h_, text, sizeof text - 1, &w_, NULL); CloseHandle(h_); } while (0)
    #define CONTENT(name, out) do { HANDLE h_ = CreateFileA(name, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); DWORD r_ = 0; out[0] = 0; if (h_ != INVALID_HANDLE_VALUE) { ReadFile(h_, out, 15, &r_, NULL); out[r_] = 0; CloseHandle(h_); } } while (0)
    char c1[16];
    WRITE("rf_old.txt", "old"); WRITE("rf_new.txt", "new");
    if (!ReplaceFileA("rf_old.txt", "rf_new.txt", "rf_bak.txt", 0, NULL, NULL)) { printf("ReplaceFileA failed %lu\n", GetLastError()); ok2 = 0; }
    CONTENT("rf_old.txt", c1); if (strcmp(c1, "new")) { printf("replaced content '%s'\n", c1); ok2 = 0; }
    CONTENT("rf_bak.txt", c1); if (strcmp(c1, "old")) { printf("backup content '%s'\n", c1); ok2 = 0; }
    if (GetFileAttributesA("rf_new.txt") != INVALID_FILE_ATTRIBUTES) { printf("replacement still exists\n"); ok2 = 0; }
    WRITE("rf_new.txt", "v3");
    if (!ReplaceFileW(L"rf_old.txt", L"rf_new.txt", NULL, 0, NULL, NULL)) { printf("ReplaceFileW failed %lu\n", GetLastError()); ok2 = 0; }
    CONTENT("rf_old.txt", c1); if (strcmp(c1, "v3")) { printf("replaced content '%s'\n", c1); ok2 = 0; }
    if (ReplaceFileA("rf_missing.txt", "rf_old.txt", NULL, 0, NULL, NULL) || GetLastError() != ERROR_FILE_NOT_FOUND) { printf("ReplaceFile on a missing file\n"); ok2 = 0; }
    DeleteFileA("rf_old.txt"); DeleteFileA("rf_bak.txt");
    /* NtWriteFile / NtReadFile: sequential, positioned (ByteOffset), end-of-file status */
    typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB;
    typedef LONG (WINAPI *nt_io_fn)(HANDLE, HANDLE, void *, void *, IOSB *, void *, ULONG, LARGE_INTEGER *, ULONG *);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    nt_io_fn nt_write = (nt_io_fn)GetProcAddress(ntdll, "NtWriteFile"), nt_read = (nt_io_fn)GetProcAddress(ntdll, "NtReadFile");
    if (!nt_write || !nt_read) { printf("NtWriteFile/NtReadFile missing\n"); ok2 = 0; }
    else {
        HANDLE nf = CreateFileA("nt_io.txt", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        IOSB io = { 0 }; LARGE_INTEGER off; char rb[16] = { 0 };
        LONG st = nt_write(nf, NULL, NULL, NULL, &io, "hello world", 11, NULL, NULL);
        if (st || io.Status || io.Information != 11) { printf("NtWriteFile %#lx %lu\n", st, (unsigned long)io.Information); ok2 = 0; }
        off.QuadPart = 6;
        st = nt_write(nf, NULL, NULL, NULL, &io, "W", 1, &off, NULL);                  /* positioned: "hello World" */
        off.QuadPart = 0;
        st |= nt_read(nf, NULL, NULL, NULL, &io, rb, sizeof rb - 1, &off, NULL);
        if (st || io.Information != 11 || strcmp(rb, "hello World")) { printf("NtReadFile '%s' %lu\n", rb, (unsigned long)io.Information); ok2 = 0; }
        off.QuadPart = 11;
        st = nt_read(nf, NULL, NULL, NULL, &io, rb, 4, &off, NULL);
        if (st != (LONG)0xC0000011 /* STATUS_END_OF_FILE */ || io.Information) { printf("NtReadFile at EOF %#lx\n", st); ok2 = 0; }
        CloseHandle(nf); DeleteFileA("nt_io.txt");
    }
    /* QueryFullProcessImageName matches GetModuleFileName(NULL) */
    WCHAR img[MAX_PATH], mod[MAX_PATH]; DWORD isz = MAX_PATH, tiny = 3;
    GetModuleFileNameW(NULL, mod, MAX_PATH);
    if (!QueryFullProcessImageNameW(GetCurrentProcess(), 0, img, &isz) || wcscmp(img, mod) || isz != wcslen(mod)) { printf("QueryFullProcessImageNameW '%ls' %lu\n", img, isz); ok2 = 0; }
    if (QueryFullProcessImageNameW(GetCurrentProcess(), 0, img, &tiny) || GetLastError() != ERROR_INSUFFICIENT_BUFFER) { printf("QueryFullProcessImageNameW small buffer\n"); ok2 = 0; }
    /* volume roots and on-disk sizes */
    WCHAR vol[MAX_PATH];
    if (!GetVolumePathNameW(L"C:\\windows\\system32\\x.dll", vol, MAX_PATH) || wcscmp(vol, L"C:\\")) { printf("GetVolumePathNameW '%ls'\n", vol); ok2 = 0; }
    if (!GetVolumePathNameW(L"\\\\srv\\share\\dir\\f", vol, MAX_PATH) || wcscmp(vol, L"\\\\srv\\share\\")) { printf("GetVolumePathNameW UNC '%ls'\n", vol); ok2 = 0; }
    HANDLE cf = CreateFileA("csize.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD cw; WriteFile(cf, "0123456789", 10, &cw, NULL); CloseHandle(cf);
    DWORD chi = 1;
    if (GetCompressedFileSizeW(L"csize.txt", &chi) != 10 || chi) { printf("GetCompressedFileSizeW\n"); ok2 = 0; }
    if (GetCompressedFileSizeW(L"no-such-file.txt", NULL) != INVALID_FILE_SIZE || GetLastError() != ERROR_FILE_NOT_FOUND) { printf("GetCompressedFileSizeW missing\n"); ok2 = 0; }
    DeleteFileA("csize.txt");
    int rf = test_locks_attrs_times();
    rf |= test_sync_handle_overlapped_offset();
    rf |= test_set_file_pointer_errors();
    printf("%s\n", strcmp(buf, "hello file\n") == 0 && n >= 1 && ok2 && !rf ? "FILES OK" : "FILES FAIL");
    return 0;
}
