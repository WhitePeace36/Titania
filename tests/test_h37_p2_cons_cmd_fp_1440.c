/*
 * test_h37_p2_cons_cmd_fp_1440.c — Bug Hunt 37 P2 Console/Fingerprint KeepErrno +
 * CmdExe Caps + AppModel Access regression test:
 *   1. H37-ABI-03 (src/appmodel.cpp): GetPackageFullName & GetPackageFamilyName
 *      enforce PROCESS_QUERY_LIMITED_INFORMATION / PROCESS_QUERY_INFORMATION (0x1400)
 *      on process handles while preserving current-process pseudo-handle (HANDLE)-1
 *      and keeping LastError unchanged.
 *   2. H37-ABI-05 + H37-ABI-06 (src/console_output.cpp, src/console_tty.cpp,
 *      src/fingerprint.cpp): Win32 console, TTY, volume-serial, and adapter-MAC
 *      paths never clobber CRT errno via internal isatty()/ioctl()/open()/strto*.
 *   3. H37-SC-08 (src/cmd_exe.cpp): Dynamic growing GetTempPathW + CREATE_NEW
 *      temp files for FOR /F & in-process pipes with >1100-WCHAR %TEMP%, and
 *      dynamic FormatMessageW (FORMAT_MESSAGE_ALLOCATE_BUFFER) in sys_text().
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define APPMODEL_ERROR_NO_PACKAGE_ 15700L

/* ---- 1. H37-ABI-03: GetPackageFullName / GetPackageFamilyName access rights ---- */
static void test_appmodel_access(void)
{
    typedef LONG (WINAPI *pkg_proc_t)(HANDLE, UINT32 *, WCHAR *);
    HMODULE kb = LoadLibraryW(L"kernelbase.dll");
    CHECK(kb != NULL, "LoadLibraryW(kernelbase.dll) failed");
    if (!kb) return;

    pkg_proc_t pFull = (pkg_proc_t)(void *)GetProcAddress(kb, "GetPackageFullName");
    pkg_proc_t pFam  = (pkg_proc_t)(void *)GetProcAddress(kb, "GetPackageFamilyName");
    CHECK(pFull != NULL && pFam != NULL, "missing GetPackageFullName/FamilyName");
    if (!pFull || !pFam) return;

    pkg_proc_t fns[2] = { pFull, pFam };
    const char *names[2] = { "GetPackageFullName", "GetPackageFamilyName" };

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW failed");

    HANDLE h_sync = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
    CHECK(h_sync != NULL, "OpenProcess(SYNCHRONIZE) failed: %lu", GetLastError());

    HANDLE h_qlim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(h_qlim != NULL, "OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) failed: %lu", GetLastError());

    HANDLE h_qfull = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(h_qfull != NULL, "OpenProcess(PROCESS_QUERY_INFORMATION) failed: %lu", GetLastError());

    HANDLE h_dup_rc = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), h_qfull, GetCurrentProcess(), &h_dup_rc,
                          READ_CONTROL, FALSE, 0), "DuplicateHandle(READ_CONTROL) failed");

    HANDLE h_dup_vm = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &h_dup_vm,
                          PROCESS_VM_READ, FALSE, 0), "DuplicateHandle(PROCESS_VM_READ) failed");

    HANDLE h_dup_qlim = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &h_dup_qlim,
                          PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0), "DuplicateHandle(QUERY_LIMITED) failed");

    HANDLE h_dup_qfull = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &h_dup_qfull,
                          PROCESS_QUERY_INFORMATION, FALSE, 0), "DuplicateHandle(QUERY_INFORMATION) failed");

    for (int i = 0; i < 2; i++) {
        WCHAR buf[128];
        UINT32 len = 128;
        LONG r;

        /* Pseudo-handle (HANDLE)-1 must succeed with APPMODEL_ERROR_NO_PACKAGE and preserve LastError */
        SetLastError(0x13579u);
        r = fns[i](GetCurrentProcess(), &len, buf);
        CHECK(r == APPMODEL_ERROR_NO_PACKAGE_, "%s(-1) = %ld want %ld", names[i], r, APPMODEL_ERROR_NO_PACKAGE_);
        CHECK(GetLastError() == 0x13579u, "%s(-1) clobbered LastError=%lu", names[i], GetLastError());

        /* Thread pseudo-handle (HANDLE)-2 -> ERROR_INVALID_HANDLE */
        SetLastError(0x13579u);
        r = fns[i](GetCurrentThread(), &len, buf);
        CHECK(r == ERROR_INVALID_HANDLE, "%s(-2) = %ld want %ld", names[i], r, (long)ERROR_INVALID_HANDLE);
        CHECK(GetLastError() == 0x13579u, "%s(-2) clobbered LastError=%lu", names[i], GetLastError());

        /* Bogus handle & wrong-type handle -> ERROR_INVALID_HANDLE */
        SetLastError(0x13579u);
        r = fns[i]((HANDLE)(ULONG_PTR)0xDEAD0u, &len, buf);
        CHECK(r == ERROR_INVALID_HANDLE, "%s(bogus) = %ld want %ld", names[i], r, (long)ERROR_INVALID_HANDLE);
        CHECK(GetLastError() == 0x13579u, "%s(bogus) clobbered LastError=%lu", names[i], GetLastError());

        if (ev) {
            SetLastError(0x13579u);
            r = fns[i](ev, &len, buf);
            CHECK(r == ERROR_INVALID_HANDLE, "%s(event) = %ld want %ld", names[i], r, (long)ERROR_INVALID_HANDLE);
            CHECK(GetLastError() == 0x13579u, "%s(event) clobbered LastError=%lu", names[i], GetLastError());
        }

        /* Narrowed process handles lacking PROCESS_QUERY_(LIMITED_)INFORMATION -> ERROR_ACCESS_DENIED */
        if (h_sync) {
            SetLastError(0x13579u);
            r = fns[i](h_sync, &len, buf);
            CHECK(r == ERROR_ACCESS_DENIED, "%s(SYNCHRONIZE) = %ld want %ld", names[i], r, (long)ERROR_ACCESS_DENIED);
            CHECK(GetLastError() == 0x13579u, "%s(SYNCHRONIZE) clobbered LastError=%lu", names[i], GetLastError());
        }
        if (h_dup_rc) {
            SetLastError(0x13579u);
            r = fns[i](h_dup_rc, &len, buf);
            CHECK(r == ERROR_ACCESS_DENIED, "%s(READ_CONTROL) = %ld want %ld", names[i], r, (long)ERROR_ACCESS_DENIED);
        }
        if (h_dup_vm) {
            SetLastError(0x13579u);
            r = fns[i](h_dup_vm, &len, buf);
            CHECK(r == ERROR_ACCESS_DENIED, "%s(PROCESS_VM_READ) = %ld want %ld", names[i], r, (long)ERROR_ACCESS_DENIED);
        }

        /* Real process handles WITH PROCESS_QUERY_LIMITED_INFORMATION or PROCESS_QUERY_INFORMATION -> NO_PACKAGE */
        if (h_qlim) {
            r = fns[i](h_qlim, &len, buf);
            CHECK(r == APPMODEL_ERROR_NO_PACKAGE_, "%s(QUERY_LIMITED) = %ld want %ld", names[i], r, APPMODEL_ERROR_NO_PACKAGE_);
        }
        if (h_qfull) {
            r = fns[i](h_qfull, &len, buf);
            CHECK(r == APPMODEL_ERROR_NO_PACKAGE_, "%s(QUERY_INFORMATION) = %ld want %ld", names[i], r, APPMODEL_ERROR_NO_PACKAGE_);
        }
        if (h_dup_qlim) {
            r = fns[i](h_dup_qlim, &len, buf);
            CHECK(r == APPMODEL_ERROR_NO_PACKAGE_, "%s(dup QUERY_LIMITED) = %ld want %ld", names[i], r, APPMODEL_ERROR_NO_PACKAGE_);
        }
        if (h_dup_qfull) {
            r = fns[i](h_dup_qfull, &len, buf);
            CHECK(r == APPMODEL_ERROR_NO_PACKAGE_, "%s(dup QUERY_INFORMATION) = %ld want %ld", names[i], r, APPMODEL_ERROR_NO_PACKAGE_);
        }
    }

    if (h_dup_qfull) CloseHandle(h_dup_qfull);
    if (h_dup_qlim) CloseHandle(h_dup_qlim);
    if (h_dup_vm) CloseHandle(h_dup_vm);
    if (h_dup_rc) CloseHandle(h_dup_rc);
    if (h_qfull) CloseHandle(h_qfull);
    if (h_qlim) CloseHandle(h_qlim);
    if (h_sync) CloseHandle(h_sync);
    if (ev) CloseHandle(ev);
}

/* ---- 2. H37-ABI-05 + H37-ABI-06: Console/TTY/Fingerprint KeepErrno ---- */
static void test_keep_errno(void)
{
    const int CANARY = 42;
    int e;

    /* Console output & TTY paths (especially under redirected pipes where isatty()/ioctl() set ENOTTY) */
    errno = CANARY;
    HANDLE csb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                                           NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    e = errno;
    CHECK(e == CANARY, "CreateConsoleScreenBuffer clobbered errno: %d (want %d)", e, CANARY);

    if (csb != INVALID_HANDLE_VALUE) {
        CONSOLE_SCREEN_BUFFER_INFO csbi;
        memset(&csbi, 0, sizeof(csbi));
        errno = CANARY;
        BOOL ok = GetConsoleScreenBufferInfo(csb, &csbi);
        e = errno;
        CHECK(ok, "GetConsoleScreenBufferInfo failed: %lu", GetLastError());
        CHECK(e == CANARY, "GetConsoleScreenBufferInfo clobbered errno: %d (want %d)", e, CANARY);

        DWORD nw = 0;
        errno = CANARY;
        ok = WriteConsoleW(csb, L"H37", 3, &nw, NULL);
        e = errno;
        CHECK(ok && nw == 3, "WriteConsoleW failed: %lu", GetLastError());
        CHECK(e == CANARY, "WriteConsoleW clobbered errno: %d (want %d)", e, CANARY);

        errno = CANARY;
        ok = SetConsoleTitleW(L"H37_KeepErrno_Title");
        e = errno;
        CHECK(e == CANARY, "SetConsoleTitleW clobbered errno: %d (want %d)", e, CANARY);

        CloseHandle(csb);
    }

    errno = CANARY;
    HANDLE conout = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, 0, NULL);
    e = errno;
    CHECK(e == CANARY, "CreateFileW(CONOUT$) clobbered errno: %d (want %d)", e, CANARY);
    if (conout != INVALID_HANDLE_VALUE) {
        CONSOLE_SCREEN_BUFFER_INFO csbi;
        errno = CANARY;
        GetConsoleScreenBufferInfo(conout, &csbi);
        e = errno;
        CHECK(e == CANARY, "GetConsoleScreenBufferInfo(CONOUT$) clobbered errno: %d (want %d)", e, CANARY);
        CloseHandle(conout);
    }

    HANDLE conin = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, 0, NULL);
    if (conin != INVALID_HANDLE_VALUE) {
        DWORD mode = 0;
        if (GetConsoleMode(conin, &mode)) {
            errno = CANARY;
            SetConsoleMode(conin, mode);
            e = errno;
            CHECK(e == CANARY, "SetConsoleMode(CONIN$) clobbered errno: %d (want %d)", e, CANARY);
        }
        CloseHandle(conin);
    }

    {
        DWORD pids[16];
        errno = CANARY;
        (void)GetConsoleProcessList(pids, 16);
        e = errno;
        CHECK(e == CANARY, "GetConsoleProcessList clobbered errno: %d (want %d)", e, CANARY);
    }

    {
        /* Use CP_UTF8 so file.cpp!console_conv skips its own isatty() and reaches console_output.cpp!tt_console_written */
        UINT old_cp = GetConsoleOutputCP();
        SetConsoleOutputCP(65001);
        HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD nw = 0;
        const char nl = '\n';
        errno = CANARY;
        if (hOut && hOut != INVALID_HANDLE_VALUE) (void)WriteFile(hOut, &nl, 1, &nw, NULL);
        e = errno;
        SetConsoleOutputCP(old_cp);
        CHECK(e == CANARY, "WriteFile(stdout -> tt_console_written) clobbered errno: %d (want %d)", e, CANARY);
    }

    /* Fingerprint paths: volume_serial / fs_ioctl_serial (FS_IOC_GETFSUUID / FAT_IOCTL_GET_VOLUME_ID) */
    {
        WCHAR vname[128], fsname[128];
        DWORD serial = 0, mcl = 0, flags = 0;

        errno = CANARY;
        (void)GetVolumeInformationW(L"C:\\", vname, 128, &serial, &mcl, &flags, fsname, 128);
        e = errno;
        CHECK(e == CANARY, "GetVolumeInformationW(C:\\) clobbered errno: %d (want %d)", e, CANARY);

        errno = CANARY;
        (void)GetVolumeInformationW(L"Z:\\", vname, 128, &serial, &mcl, &flags, fsname, 128);
        e = errno;
        CHECK(e == CANARY, "GetVolumeInformationW(Z:\\) clobbered errno: %d (want %d)", e, CANARY);

        /* Also exercise GetVolumeInformationByHandleW -> tt_fp::volume_serial(dev, fd, path) -> fs_ioctl_serial */
        typedef BOOL (WINAPI *gvibh_t)(HANDLE, LPWSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPWSTR, DWORD);
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        gvibh_t pGVIBH = k32 ? (gvibh_t)(void *)GetProcAddress(k32, "GetVolumeInformationByHandleW") : NULL;
        WCHAR tmp[MAX_PATH], fpath[MAX_PATH];
        if (pGVIBH && GetTempPathW(MAX_PATH, tmp) > 0 && GetTempFileNameW(tmp, L"h37", 0, fpath) > 0) {
            HANDLE fh = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
            if (fh != INVALID_HANDLE_VALUE) {
                errno = CANARY;
                BOOL ok = pGVIBH(fh, vname, 128, &serial, &mcl, &flags, fsname, 128);
                e = errno;
                CHECK(ok, "GetVolumeInformationByHandleW failed: %lu", GetLastError());
                /* Note: file.cpp!tt_fat_name may set EINVAL; fingerprint.cpp!fs_ioctl_serial must never leak ENOTTY/EOPNOTSUPP */
                CHECK(e != 95 /* EOPNOTSUPP */ && e != 25 /* ENOTTY */,
                      "GetVolumeInformationByHandleW leaked fs_ioctl_serial errno=%d", e);
                CloseHandle(fh);
            } else {
                DeleteFileW(fpath);
            }
        }
    }

    /* Fingerprint paths: permanent_mac (SIOCETHTOOL) via iphlpapi!GetIfTable2 (iphlpapi's own netlink may set EAGAIN, never EOPNOTSUPP/ENOTTY from SIOCETHTOOL) */
    {
        typedef DWORD (WINAPI *git2_t)(void **);
        typedef void (WINAPI *fmt_t)(void *);
        HMODULE iph = LoadLibraryW(L"iphlpapi.dll");
        if (iph) {
            git2_t pGIT2 = (git2_t)(void *)GetProcAddress(iph, "GetIfTable2");
            fmt_t  pFMT  = (fmt_t)(void *)GetProcAddress(iph, "FreeMibTable");
            if (pGIT2 && pFMT) {
                void *tbl = NULL;
                errno = CANARY;
                DWORD r = pGIT2(&tbl);
                e = errno;
                CHECK(r == 0 && tbl != NULL, "GetIfTable2 failed: %lu", (unsigned long)r);
                CHECK(e != 95 /* EOPNOTSUPP */ && e != 25 /* ENOTTY */,
                      "GetIfTable2 leaked SIOCETHTOOL errno=%d", e);
                if (tbl) pFMT(tbl);
            }
            FreeLibrary(iph);
        }
    }

    /* Fingerprint paths: dns_host_name / computer_name */
    {
        WCHAR hbuf[256];
        DWORD hlen = 256;
        errno = CANARY;
        (void)GetComputerNameExW(ComputerNameDnsHostname, hbuf, &hlen);
        e = errno;
        CHECK(e == CANARY, "GetComputerNameExW clobbered errno: %d (want %d)", e, CANARY);
    }
}

/* ---- 3. H37-SC-08: cmd.exe dynamic GetTempPathW + CREATE_NEW & FormatMessageW ---- */
static BOOL run_cmd_capture(const WCHAR *cmdline, DWORD *exit_code_out,
                            char *out_buf, size_t out_cap,
                            char *err_buf, size_t err_cap)
{
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE o_rd = NULL, o_wr = NULL, e_rd = NULL, e_wr = NULL;
    if (!CreatePipe(&o_rd, &o_wr, &sa, 0)) return FALSE;
    if (!CreatePipe(&e_rd, &e_wr, &sa, 0)) { CloseHandle(o_rd); CloseHandle(o_wr); return FALSE; }
    SetHandleInformation(o_rd, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(e_rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput  = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = o_wr;
    si.hStdError  = e_wr;

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    WCHAR cmd_mut[2048];
    wcsncpy(cmd_mut, cmdline, 2047);
    cmd_mut[2047] = 0;

    BOOL ok = CreateProcessW(NULL, cmd_mut, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(o_wr);
    CloseHandle(e_wr);
    if (!ok) {
        CloseHandle(o_rd);
        CloseHandle(e_rd);
        return FALSE;
    }

    size_t opos = 0, epos = 0;
    DWORD got = 0;
    char tmp[512];
    while (ReadFile(o_rd, tmp, sizeof(tmp), &got, NULL) && got > 0) {
        if (out_buf && out_cap > 1) {
            size_t take = got;
            if (opos + take >= out_cap) take = out_cap - 1 - opos;
            if (take > 0) { memcpy(out_buf + opos, tmp, take); opos += take; }
        }
    }
    if (out_buf && out_cap > 0) out_buf[opos] = '\0';
    CloseHandle(o_rd);

    while (ReadFile(e_rd, tmp, sizeof(tmp), &got, NULL) && got > 0) {
        if (err_buf && err_cap > 1) {
            size_t take = got;
            if (epos + take >= err_cap) take = err_cap - 1 - epos;
            if (take > 0) { memcpy(err_buf + epos, tmp, take); epos += take; }
        }
    }
    if (err_buf && err_cap > 0) err_buf[epos] = '\0';
    CloseHandle(e_rd);

    DWORD wr = WaitForSingleObject(pi.hProcess, 15000);
    DWORD ec = 0xDEADu;
    if (wr == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
    else TerminateProcess(pi.hProcess, 0xDEADu);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exit_code_out) *exit_code_out = ec;
    return wr == WAIT_OBJECT_0;
}

static void test_cmd_long_temp_and_sys_text(void)
{
    WCHAR tmp_root[MAX_PATH];
    DWORD tl = GetTempPathW(MAX_PATH, tmp_root);
    CHECK(tl > 0 && tl < MAX_PATH, "GetTempPathW failed");
    if (!tl || tl >= MAX_PATH) return;

    /* Save original TEMP and TMP */
    WCHAR orig_temp[2048], orig_tmp[2048];
    DWORD has_temp = GetEnvironmentVariableW(L"TEMP", orig_temp, 2048);
    DWORD has_tmp  = GetEnvironmentVariableW(L"TMP", orig_tmp, 2048);

    /* Create a > 1100 WCHAR nested directory for %TEMP% (exceeds old 1024-WCHAR stack cap & MAX_PATH-14 GetTempFileNameW cap) */
    WCHAR ext_path[2048];
    WCHAR base_dirs[20][2048];
    int depth = 0;

    swprintf(ext_path, 2048, L"\\\\?\\%lsH37T_%lu", tmp_root, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(ext_path, NULL) || GetLastError() == ERROR_ALREADY_EXISTS,
          "CreateDirectoryW root failed: %lu", GetLastError());
    wcscpy(base_dirs[depth++], ext_path);

    const WCHAR *seg = L"hunt37_sc08_cmd_for_f_long_temp_dir_segment_0123456789abcdefghij";
    while (wcslen(ext_path) < 1140 && depth < 20) {
        wcscat(ext_path, L"\\");
        wcscat(ext_path, seg);
        BOOL mk = CreateDirectoryW(ext_path, NULL);
        CHECK(mk || GetLastError() == ERROR_ALREADY_EXISTS,
              "CreateDirectoryW depth=%d len=%zu failed: %lu", depth, wcslen(ext_path), GetLastError());
        wcscpy(base_dirs[depth++], ext_path);
    }
    const WCHAR *plain_dir = ext_path + 4; /* strip \\?\ */
    size_t plain_len = wcslen(plain_dir);
    CHECK(plain_len > 1100, "long temp dir len=%zu expected > 1100", plain_len);

    CHECK(SetEnvironmentVariableW(L"TEMP", plain_dir), "SetEnvironmentVariableW(TEMP) failed");
    CHECK(SetEnvironmentVariableW(L"TMP", plain_dir), "SetEnvironmentVariableW(TMP) failed");

    char out[2048], err[2048];
    DWORD ec = 0;

    /* 1) FOR /F command execution using long %TEMP% (> 1100 WCHARs) */
    memset(out, 0, sizeof(out));
    memset(err, 0, sizeof(err));
    CHECK(run_cmd_capture(L"cmd.exe /c for /f \"usebackq delims=\" %A in (`echo H37_FORF_LONG_TEMP_OK`) do @echo %A",
                          &ec, out, sizeof(out), err, sizeof(err)),
          "cmd FOR /F spawn failed");
    CHECK(ec == 0 && strstr(out, "H37_FORF_LONG_TEMP_OK") != NULL,
          "cmd FOR /F with >1100-WCHAR TEMP failed: ec=%lu out=[%s] err=[%s]",
          (unsigned long)ec, out, err);

    /* 2) In-process builtin pipeline using long %TEMP% (> 1100 WCHARs) */
    memset(out, 0, sizeof(out));
    memset(err, 0, sizeof(err));
    CHECK(run_cmd_capture(L"cmd.exe /c echo H37_PIPE_IN | echo H37_PIPE_LONG_TEMP_OK",
                          &ec, out, sizeof(out), err, sizeof(err)),
          "cmd pipe spawn failed");
    CHECK(ec == 0 && strstr(out, "H37_PIPE_LONG_TEMP_OK") != NULL,
          "cmd pipe with >1100-WCHAR TEMP failed: ec=%lu out=[%s] err=[%s]",
          (unsigned long)ec, out, err);

    /* 3) Verify no leaked cmd*.tmp files remain in the long temp directory */
    {
        WCHAR pat[2048];
        swprintf(pat, 2048, L"%ls\\*", ext_path);
        WIN32_FIND_DATAW fd;
        HANDLE fh = FindFirstFileW(pat, &fd);
        int leftovers = 0;
        if (fh != INVALID_HANDLE_VALUE) {
            do {
                if (wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0)
                    leftovers++;
            } while (FindNextFileW(fh, &fd));
            FindClose(fh);
        }
        CHECK(leftovers == 0, "leaked %d temp file(s) in long TEMP dir", leftovers);
    }

    /* 4) sys_text() using FORMAT_MESSAGE_ALLOCATE_BUFFER returns real Win32 error text */
    memset(out, 0, sizeof(out));
    memset(err, 0, sizeof(err));
    CHECK(run_cmd_capture(L"cmd.exe /c type Z:\\h37_no_such_file_1440_definitely_missing.txt",
                          &ec, out, sizeof(out), err, sizeof(err)),
          "cmd type missing spawn failed");
    CHECK(ec != 0, "cmd type missing expected nonzero exit, got %lu", (unsigned long)ec);
    CHECK(strlen(err) > 0 && strstr(err, "Error 2") == NULL,
          "cmd sys_text degraded to fallback or empty: err=[%s]", err);

    /* Restore TEMP/TMP and clean up nested directories deepest-first */
    SetEnvironmentVariableW(L"TEMP", has_temp ? orig_temp : NULL);
    SetEnvironmentVariableW(L"TMP", has_tmp ? orig_tmp : NULL);
    for (int i = depth - 1; i >= 0; i--) RemoveDirectoryW(base_dirs[i]);
}

int main(void)
{
    test_appmodel_access();
    test_keep_errno();
    test_cmd_long_temp_and_sys_text();
    if (g_fails) {
        fprintf(stderr, "TEST_H37_P2_CONS_CMD_FP_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H37_P2_CONS_CMD_FP_1440 OK\n");
    return 0;
}
