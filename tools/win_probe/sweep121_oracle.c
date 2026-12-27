/*
 * sweep121_oracle.c - Sweep 121 Windows 11 26100 Leniency & Real Open-Source Pattern Oracle (164 probes)
 *
 *   S121-LC-01..56:  Sloppy paths, file I/O, locks, tempfile, INI, registry, strings, env, NLS,
 *                    memory, heap, process, sync, SEH, loader, winsock, pipes, crypto & security leniency.
 *   S121-LU-01..56:  Sloppy User32, windows, dialogs, messages, controls, clipboard, GDI32, GDI+, WIC,
 *                    COM, OLE, OleAut32, VARIANT, BSTR, SafeArray, IStream, Shlwapi, Propsys, DWrite, D2D1, atoms.
 *   S121-OSS-01..52: Real open-source project patterns (libuv, Node.js, Go, Rust/mio/Tokio, .NET/CoreCLR,
 *                    SQLite, RocksDB, libgit2, CPython, SDL3, GLFW, Qt, Chromium/Electron, MFC/ATL, ICU, curl, OpenSSL).
 *
 * Strict C11 compatibility for BOTH MSVC VS 2026 (cl /std:c11) and MinGW GCC (-std=c11 -Wall -Wextra -Werror).
 */
#define COBJMACROS
#include "q1440.h"
#include <ws2tcpip.h>
#include <objbase.h>
#include <propidl.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <wincrypt.h>
#include <imm.h>
#include <float.h>

#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "imm32.lib")
#pragma comment(lib, "uuid.lib")
#endif

/* ==== Common Helpers ==== */
static const char *fmt_err(DWORD e, char buf[16])
{
    if (e == SEED) return "kept";
    snprintf(buf, 16, "%lu", (unsigned long)e);
    return buf;
}

static void **vtbl_of(void *obj) { return *(void ***)obj; }

static ULONG com_rel(void *obj)
{
    typedef ULONG (STDMETHODCALLTYPE *fn_t)(void *);
    return obj ? ((fn_t)vtbl_of(obj)[2])(obj) : 0;
}

static int write_all_file(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD nw = 0;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = len ? WriteFile(h, data, len, &nw, NULL) : TRUE;
    CloseHandle(h);
    return ok && nw == len;
}

static int read_all_file(const WCHAR *path, void *buf, DWORD cap, DWORD *got)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, 0, NULL);
    DWORD nr = 0;
    BOOL ok;
    if (got) *got = 0;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = ReadFile(h, buf, cap, &nr, NULL);
    CloseHandle(h);
    if (got) *got = nr;
    return ok != 0;
}

static void w_to_utf8_safe(const WCHAR *ws, char *out, size_t cap)
{
    size_t i = 0;
    if (!cap) return;
    if (!ws) { snprintf(out, cap, "<NULL>"); return; }
    while (ws[i] && i + 1 < cap) {
        WCHAR c = ws[i];
        out[i] = (c >= 0x20 && c < 0x7F && c != '\t' && c != '\r' && c != '\n') ? (char)c : '?';
        i++;
    }
    out[i] = 0;
}

static void reg_del_sub(HKEY root, const WCHAR *sub)
{
    HKEY hk = NULL;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WRITE, &hk) == ERROR_SUCCESS) {
        for (;;) {
            WCHAR name[128];
            DWORD nl = 128;
            if (RegEnumKeyExW(hk, 0, name, &nl, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
            reg_del_sub(hk, name);
        }
        RegCloseKey(hk);
    }
    RegDeleteKeyW(root, sub);
}

static void make_temp_regkey(WCHAR *out, size_t cap, int tag)
{
    _snwprintf(out, cap, L"Software\\TitaniaS121_%lu_%d", (unsigned long)GetCurrentProcessId(), tag);
    out[cap - 1] = 0;
}

static void make_temp_pipe(WCHAR *out, size_t cap, int tag)
{
    _snwprintf(out, cap, L"\\\\.\\pipe\\TitaniaS121_%lu_%d", (unsigned long)GetCurrentProcessId(), tag);
    out[cap - 1] = 0;
}

static int wsa_ensure(void)
{
    static int inited = 0;
    if (!inited) {
        WSADATA wd;
        if (WSAStartup(MAKEWORD(2, 2), &wd) == 0) inited = 1;
    }
    return inited;
}

/* ==========================================================================
 * GROUP 1: lc_io (S121-LC-01 .. S121-LC-18)
 * ========================================================================== */
static void grp_lc_io(int arg)
{
    (void)arg;

    if (CASE("S121-LC-01.path_trailing_dots_vs_verbatim")) {
        WCHAR p_base[MAX_PATH], p_sloppy[MAX_PATH + 32], p_verb[MAX_PATH + 32], fp[512];
        char c1 = 0, c_orig = 0, c_verb = 0;
        DWORD nr = 0, e2 = 0;
        HANDLE h2;
        int strip_ok = 0, open_sloppy = 0, verb_cr = 0, orig_ok = 0, verb_ok = 0;
        path_in(p_base, L"lc01_foo.txt");
        write_all_file(p_base, "A", 1);
        _snwprintf(p_sloppy, MAX_PATH + 32, L"%ls...   ", p_base);
        p_sloppy[MAX_PATH + 31] = 0;
        if (GetFullPathNameW(p_sloppy, 512, fp, NULL) > 0) {
            size_t fl = wcslen(fp);
            strip_ok = (fl >= 12 && _wcsicmp(fp + fl - 12, L"lc01_foo.txt") == 0);
        }
        if (read_all_file(p_sloppy, &c1, 1, &nr) && nr == 1 && c1 == 'A') open_sloppy = 1;
        _snwprintf(p_verb, MAX_PATH + 32, L"\\\\?\\%ls.", p_base);
        p_verb[MAX_PATH + 31] = 0;
        SetLastError(0);
        h2 = CreateFileW(p_verb, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        e2 = GetLastError();
        if (h2 != INVALID_HANDLE_VALUE) {
            DWORD nw = 0;
            verb_cr = 1;
            WriteFile(h2, "B", 1, &nw, NULL);
            CloseHandle(h2);
        }
        if (read_all_file(p_base, &c_orig, 1, &nr) && nr == 1 && c_orig == 'A') orig_ok = 1;
        if (read_all_file(p_verb, &c_verb, 1, &nr) && nr == 1 && c_verb == 'B') verb_ok = 1;
        DeleteFileW(p_verb);
        DeleteFileW(p_base);
        g_ret = 1; g_err = 0;
        ROW("strip=%d open_sloppy=%d verb_cr=%d/%lu distinct=%d/%d",
            strip_ok, open_sloppy, verb_cr, (unsigned long)e2, orig_ok, verb_ok);
    }

    if (CASE("S121-LC-02.path_sloppy_seps_vs_verbatim")) {
        WCHAR dsub[MAX_PATH], pf[MAX_PATH], p_mix[MAX_PATH + 64], b[512];
        WCHAR p_vsl[MAX_PATH + 64], p_vdot[MAX_PATH + 64], p_vdbl[MAX_PATH + 64];
        HANDLE h;
        int ok1 = 0, clamp_ok = 0;
        DWORD e1 = 0, e_sl = 0, e_dot = 0, e_dbl = 0;
        size_t i;
        path_in(dsub, L"lc02_sub");
        CreateDirectoryW(dsub, NULL);
        path_in(pf, L"lc02_sub\\f.txt");
        write_all_file(pf, "x", 1);
        _snwprintf(p_mix, MAX_PATH + 64, L"%ls/lc02_sub//./../lc02_sub///f.txt", g_dir);
        p_mix[MAX_PATH + 63] = 0;
        SetLastError(0);
        h = CreateFileW(p_mix, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        e1 = GetLastError();
        if (h != INVALID_HANDLE_VALUE) { ok1 = 1; CloseHandle(h); }
        if (GetFullPathNameW(L"C:\\..\\..\\Windows", 512, b, NULL) > 0)
            clamp_ok = (_wcsicmp(b, L"C:\\Windows") == 0);
        _snwprintf(p_vsl, MAX_PATH + 64, L"\\\\?\\%ls/lc02_sub/f.txt", g_dir);
        p_vsl[MAX_PATH + 63] = 0;
        for (i = 4; p_vsl[i]; i++) if (p_vsl[i] == L'\\') p_vsl[i] = L'/';
        SetLastError(0);
        h = CreateFileW(p_vsl, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        e_sl = (h == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        _snwprintf(p_vdot, MAX_PATH + 64, L"\\\\?\\%ls\\lc02_sub\\..\\lc02_sub\\f.txt", g_dir);
        p_vdot[MAX_PATH + 63] = 0;
        SetLastError(0);
        h = CreateFileW(p_vdot, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        e_dot = (h == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        _snwprintf(p_vdbl, MAX_PATH + 64, L"\\\\?\\%ls\\\\lc02_sub\\f.txt", g_dir);
        p_vdbl[MAX_PATH + 63] = 0;
        SetLastError(0);
        h = CreateFileW(p_vdbl, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        e_dbl = (h == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        DeleteFileW(pf);
        RemoveDirectoryW(dsub);
        g_ret = ok1; g_err = e1;
        ROW("clamp=%d verb_sl=%lu verb_dot=%lu verb_dbl=%lu",
            clamp_ok, (unsigned long)e_sl, (unsigned long)e_dot, (unsigned long)e_dbl);
    }

    if (CASE("S121-LC-03.path_trailing_backslash_file_vs_dir")) {
        WCHAR pf[MAX_PATH], pf_bs[MAX_PATH + 4], pdst[MAX_PATH], pd[MAX_PATH], pd_bs[MAX_PATH + 4];
        DWORD a1, ea1, eh1, edel1, emv1, eff1, ad, effd;
        HANDLE h1, ff1, ffd;
        BOOL del1, mv1;
        WIN32_FIND_DATAW fd;
        path_in(pf, L"lc03_f.txt");
        path_in(pdst, L"lc03_dst.txt");
        path_in(pd, L"lc03_sub");
        write_all_file(pf, "1", 1);
        CreateDirectoryW(pd, NULL);
        _snwprintf(pf_bs, MAX_PATH + 4, L"%ls\\", pf); pf_bs[MAX_PATH + 3] = 0;
        _snwprintf(pd_bs, MAX_PATH + 4, L"%ls\\", pd); pd_bs[MAX_PATH + 3] = 0;
        SetLastError(0); a1 = GetFileAttributesW(pf_bs); ea1 = GetLastError();
        SetLastError(0); h1 = CreateFileW(pf_bs, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); eh1 = GetLastError();
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        SetLastError(0); del1 = DeleteFileW(pf_bs); edel1 = GetLastError();
        SetLastError(0); mv1 = MoveFileExW(pf_bs, pdst, 0); emv1 = GetLastError();
        SetLastError(0); ff1 = FindFirstFileW(pf_bs, &fd); eff1 = GetLastError();
        if (ff1 != INVALID_HANDLE_VALUE) FindClose(ff1);
        ad = GetFileAttributesW(pd_bs);
        SetLastError(0); ffd = FindFirstFileW(pd_bs, &fd); effd = GetLastError();
        if (ffd != INVALID_HANDLE_VALUE) FindClose(ffd);
        DeleteFileW(pf); DeleteFileW(pdst); RemoveDirectoryW(pd);
        g_ret = 1; g_err = 0;
        ROW("fa=%d/%lu cf=%d/%lu del=%d/%lu mv=%d/%lu ff=%d/%lu dir_fa=%d dir_ff=%d/%lu",
            a1 != INVALID_FILE_ATTRIBUTES, (unsigned long)ea1,
            h1 != INVALID_HANDLE_VALUE, (unsigned long)eh1,
            del1 != 0, (unsigned long)edel1,
            mv1 != 0, (unsigned long)emv1,
            ff1 != INVALID_HANDLE_VALUE, (unsigned long)eff1,
            (ad != INVALID_FILE_ATTRIBUTES && (ad & FILE_ATTRIBUTE_DIRECTORY) != 0),
            ffd != INVALID_HANDLE_VALUE, (unsigned long)effd);
    }

    if (CASE("S121-LC-04.findfirst_dos_wildcards")) {
        WCHAR dw[MAX_PATH], pf[MAX_PATH], pat[MAX_PATH + 32];
        static const WCHAR *names[4] = { L"nodot", L"a.txt", L"ab.txt", L"abc.txt" };
        static const WCHAR *pats[7] = { L"*.*", L"a?.txt", L"a??.txt", L"nodot.", L"a>.txt", L"a<", L"nodot\"" };
        int cnt[7] = { 0 };
        int i;
        path_in(dw, L"lc04_w");
        CreateDirectoryW(dw, NULL);
        for (i = 0; i < 4; i++) {
            _snwprintf(pf, MAX_PATH, L"%ls\\%ls", dw, names[i]);
            pf[MAX_PATH - 1] = 0;
            write_all_file(pf, "x", 1);
        }
        for (i = 0; i < 7; i++) {
            WIN32_FIND_DATAW fd;
            HANDLE h;
            _snwprintf(pat, MAX_PATH + 32, L"%ls\\%ls", dw, pats[i]);
            pat[MAX_PATH + 31] = 0;
            h = FindFirstFileW(pat, &fd);
            if (h != INVALID_HANDLE_VALUE) {
                do {
                    if (wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0)
                        cnt[i]++;
                } while (FindNextFileW(h, &fd));
                FindClose(h);
            }
        }
        rmtree(dw);
        g_ret = 1; g_err = 0;
        ROW("star_dot=%d q1=%d q2=%d trdot=%d gt=%d lt=%d dq=%d",
            cnt[0], cnt[1], cnt[2], cnt[3], cnt[4], cnt[5], cnt[6]);
    }

    if (CASE("S121-LC-05.createfile_access0_bypass_exclusive")) {
        WCHAR pf[MAX_PATH];
        HANDLE h1, h2;
        DWORD nw = 0, nr = 0, e2 = 0, er1 = 0, er0 = 0, sz = 0;
        BOOL fi_ok = 0, r1 = 0, r0 = 0;
        BY_HANDLE_FILE_INFORMATION fi;
        char buf[8];
        path_in(pf, L"lc05.txt");
        h1 = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h1 != INVALID_HANDLE_VALUE) WriteFile(h1, "ABCD", 4, &nw, NULL);
        SetLastError(0);
        h2 = CreateFileW(pf, 0, 0, NULL, OPEN_EXISTING, 0, NULL);
        e2 = GetLastError();
        if (h2 != INVALID_HANDLE_VALUE) {
            memset(&fi, 0, sizeof fi);
            fi_ok = GetFileInformationByHandle(h2, &fi);
            sz = fi_ok ? fi.nFileSizeLow : 0;
            SetLastError(0); r1 = ReadFile(h2, buf, 1, &nr, NULL); er1 = GetLastError();
            SetLastError(0); r0 = ReadFile(h2, buf, 0, &nr, NULL); er0 = GetLastError();
            CloseHandle(h2);
        }
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        DeleteFileW(pf);
        g_ret = (h2 != INVALID_HANDLE_VALUE); g_err = e2;
        ROW("fi=%d/%lu rd1=%d/%lu rd0=%d/%lu",
            fi_ok != 0, (unsigned long)sz, r1 != 0, (unsigned long)er1, r0 != 0, (unsigned long)er0);
    }

    if (CASE("S121-LC-06.rw_zero_bytes_null_and_bad_ptr")) {
        WCHAR pf[MAX_PATH];
        HANDLE hs, ho;
        DWORD nr = 0, nw = 0;
        BOOL r1, r2, w1, w2, ro, wo;
        DWORD e1, e2, ew1, ew2, ero, ewo;
        OVERLAPPED ov;
        path_in(pf, L"lc06.txt");
        hs = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        SetLastError(0); r1 = ReadFile(hs, NULL, 0, &nr, NULL); e1 = GetLastError();
        SetLastError(0); r2 = ReadFile(hs, (void *)(ULONG_PTR)0x1234, 0, &nr, NULL); e2 = GetLastError();
        SetLastError(0); w1 = WriteFile(hs, NULL, 0, &nw, NULL); ew1 = GetLastError();
        SetLastError(0); w2 = WriteFile(hs, (void *)(ULONG_PTR)0x1234, 0, &nw, NULL); ew2 = GetLastError();
        CloseHandle(hs);

        ho = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        SetLastError(0); ro = ReadFile(ho, NULL, 0, &nr, &ov); ero = GetLastError();
        if (!ro && ero == ERROR_IO_PENDING) { ro = GetOverlappedResult(ho, &ov, &nr, TRUE); ero = GetLastError(); }
        ResetEvent(ov.hEvent);
        SetLastError(0); wo = WriteFile(ho, NULL, 0, &nw, &ov); ewo = GetLastError();
        if (!wo && ewo == ERROR_IO_PENDING) { wo = GetOverlappedResult(ho, &ov, &nw, TRUE); ewo = GetLastError(); }
        CloseHandle(ov.hEvent);
        CloseHandle(ho);
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("sr_null=%d/%lu sr_bad=%d/%lu sw_null=%d/%lu sw_bad=%d/%lu or_null=%d/%lu ow_null=%d/%lu",
            r1 != 0, (unsigned long)e1, r2 != 0, (unsigned long)e2,
            w1 != 0, (unsigned long)ew1, w2 != 0, (unsigned long)ew2,
            ro != 0, (unsigned long)ero, wo != 0, (unsigned long)ewo);
    }

    if (CASE("S121-LC-07.sync_rw_null_nbytes_seh")) {
        WCHAR pf[MAX_PATH];
        HANDLE hs;
        char buf[8];
        volatile BOOL r4 = 0, r0 = 0, w4 = 0, w0 = 0;
        volatile DWORD er4 = 0, er0 = 0, ew4 = 0, ew0 = 0;
        volatile DWORD xr4 = 0, xr0 = 0, xw4 = 0, xw0 = 0;
        path_in(pf, L"lc07.txt");
        write_all_file(pf, "TEST", 4);
        hs = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        g_exc = 0; TRY SetLastError(0); r4 = ReadFile(hs, buf, 4, NULL, NULL); er4 = GetLastError(); CATCH xr4 = g_exc;
        SetFilePointer(hs, 0, NULL, FILE_BEGIN);
        g_exc = 0; TRY SetLastError(0); r0 = ReadFile(hs, buf, 0, NULL, NULL); er0 = GetLastError(); CATCH xr0 = g_exc;
        SetFilePointer(hs, 0, NULL, FILE_BEGIN);
        g_exc = 0; TRY SetLastError(0); w4 = WriteFile(hs, "ABCD", 4, NULL, NULL); ew4 = GetLastError(); CATCH xw4 = g_exc;
        g_exc = 0; TRY SetLastError(0); w0 = WriteFile(hs, "ABCD", 0, NULL, NULL); ew0 = GetLastError(); CATCH xw0 = g_exc;
        g_exc = 0;
        CloseHandle(hs);
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("r4=%d/%lu/%08lX r0=%d/%lu/%08lX w4=%d/%lu/%08lX w0=%d/%lu/%08lX",
            r4 != 0, (unsigned long)er4, (unsigned long)xr4,
            r0 != 0, (unsigned long)er0, (unsigned long)xr0,
            w4 != 0, (unsigned long)ew4, (unsigned long)xw4,
            w0 != 0, (unsigned long)ew0, (unsigned long)xw0);
    }

    if (CASE("S121-LC-08.setfilepointer_eof_zfill_max_neg")) {
        WCHAR pf[MAX_PATH];
        HANDLE h;
        DWORD sz1, sz2, nr = 0, lo, e_max, neg, e_neg, i;
        BOOL r_eof;
        LONG hi = 0;
        BYTE zbuf[16];
        int zero_ok = 1;
        char bmax[16];
        path_in(pf, L"lc08.txt");
        write_all_file(pf, "AB", 2);
        h = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        SetFilePointer(h, 16, NULL, FILE_BEGIN);
        sz1 = GetFileSize(h, NULL);
        r_eof = ReadFile(h, zbuf, 4, &nr, NULL);
        SetEndOfFile(h);
        sz2 = GetFileSize(h, NULL);
        SetFilePointer(h, 2, NULL, FILE_BEGIN);
        memset(zbuf, 0xCC, sizeof zbuf);
        if (!ReadFile(h, zbuf, 14, &i, NULL) || i != 14) zero_ok = 0;
        for (i = 0; i < 14; i++) if (zbuf[i] != 0) zero_ok = 0;
        SetLastError(SEED);
        lo = SetFilePointer(h, (LONG)0xFFFFFFFFu, &hi, FILE_BEGIN);
        e_max = GetLastError();
        SetLastError(0);
        neg = SetFilePointer(h, -100, NULL, FILE_BEGIN);
        e_neg = GetLastError();
        CloseHandle(h);
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("sz1=%lu rd_eof=%d/%lu sz2=%lu zfill=%d ffff=%d/%s neg=%d/%lu",
            (unsigned long)sz1, r_eof != 0, (unsigned long)nr, (unsigned long)sz2, zero_ok,
            lo == 0xFFFFFFFFu, fmt_err(e_max, bmax), neg == 0xFFFFFFFFu, (unsigned long)e_neg);
    }

    if (CASE("S121-LC-09.lockfile_zero_past_eof_u64_sub")) {
        WCHAR pf[MAX_PATH];
        HANDLE h1, h2;
        BOOL z1, z2, adj, sp, top, ovf, sub;
        DWORD e_sp, e_ovf, e_sub;
        path_in(pf, L"lc09.txt");
        write_all_file(pf, "1234", 4);
        h1 = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        h2 = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        z1 = LockFile(h1, 10, 0, 0, 0);
        z2 = LockFile(h2, 10, 0, 0, 0);
        adj = LockFile(h2, 10, 0, 5, 0);
        SetLastError(0); sp = LockFile(h2, 5, 0, 10, 0); e_sp = GetLastError();
        UnlockFile(h1, 10, 0, 0, 0);
        UnlockFile(h2, 10, 0, 0, 0);
        UnlockFile(h2, 10, 0, 5, 0);
        top = LockFile(h1, 0xFFFFFFFFu, 0xFFFFFFFFu, 1, 0);
        if (top) UnlockFile(h1, 0xFFFFFFFFu, 0xFFFFFFFFu, 1, 0);
        SetLastError(0); ovf = LockFile(h1, 0xFFFFFFFFu, 0xFFFFFFFFu, 2, 0); e_ovf = GetLastError();
        if (ovf) UnlockFile(h1, 0xFFFFFFFFu, 0xFFFFFFFFu, 2, 0);
        LockFile(h1, 0, 0, 10, 0);
        SetLastError(0); sub = UnlockFile(h1, 0, 0, 5, 0); e_sub = GetLastError();
        UnlockFile(h1, 0, 0, 10, 0);
        CloseHandle(h2); CloseHandle(h1);
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("z=%d/%d adj=%d span=%d/%lu top=%d ovf=%d/%lu sub_unlk=%d/%lu",
            z1 != 0, z2 != 0, adj != 0, sp != 0, (unsigned long)e_sp,
            top != 0, ovf != 0, (unsigned long)e_ovf, sub != 0, (unsigned long)e_sub);
    }

    if (CASE("S121-LC-10.copy_move_onto_self_and_case")) {
        WCHAR pf[MAX_PATH], pf_up[MAX_PATH];
        BOOL cf, ct, m1, m2, m3;
        DWORD ecf, ect, em1, em2, em3, nr = 0;
        int case_ok = 0, data_ok = 0;
        WIN32_FIND_DATAW fd;
        HANDLE fh;
        char buf[8];
        path_in(pf, L"lc10_self.txt");
        path_in(pf_up, L"LC10_SELF.TXT");
        write_all_file(pf, "DATA", 4);
        SetLastError(0); cf = CopyFileW(pf, pf, FALSE); ecf = GetLastError();
        SetLastError(0); ct = CopyFileW(pf, pf, TRUE); ect = GetLastError();
        SetLastError(0); m1 = MoveFileW(pf, pf); em1 = GetLastError();
        SetLastError(0); m2 = MoveFileExW(pf, pf, 0); em2 = GetLastError();
        SetLastError(0); m3 = MoveFileExW(pf, pf_up, 0); em3 = GetLastError();
        fh = FindFirstFileW(pf_up, &fd);
        if (fh != INVALID_HANDLE_VALUE) {
            case_ok = (wcscmp(fd.cFileName, L"LC10_SELF.TXT") == 0);
            FindClose(fh);
        }
        if (read_all_file(pf_up, buf, 4, &nr) && nr == 4 && memcmp(buf, "DATA", 4) == 0) data_ok = 1;
        DeleteFileW(pf_up);
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("cpF=%d/%lu cpT=%d/%lu mv=%d/%lu mv0=%d/%lu mvCase=%d/%lu/%d/%d",
            cf != 0, (unsigned long)ecf, ct != 0, (unsigned long)ect,
            m1 != 0, (unsigned long)em1, m2 != 0, (unsigned long)em2,
            m3 != 0, (unsigned long)em3, case_ok, data_ok);
    }

    if (CASE("S121-LC-11.gettempfilename_prefix_unique_slash")) {
        WCHAR d_fs[MAX_PATH + 4], o1[MAX_PATH], o2[MAX_PATH], o3[MAX_PATH], o4[MAX_PATH], o5[MAX_PATH];
        UINT u1, u2, u3, u4;
        volatile UINT u5 = 0;
        volatile DWORD e5 = 0, x5 = 0;
        int l1_ok = 0, ex1 = 0, l2_ok = 0, l3_ok = 0, has_fsbs = 0;
        const WCHAR *leaf;
        size_t i;
        u1 = GetTempFileNameW(g_dir, L"A", 0x10005u, o1);
        leaf = wcsrchr(o1, L'\\');
        if (leaf && _wcsicmp(leaf + 1, L"A5.tmp") == 0) l1_ok = 1;
        ex1 = (GetFileAttributesW(o1) != INVALID_FILE_ATTRIBUTES);
        u2 = GetTempFileNameW(g_dir, L"", 1, o2);
        leaf = wcsrchr(o2, L'\\');
        if (leaf && _wcsicmp(leaf + 1, L"1.tmp") == 0) l2_ok = 1;
        u3 = GetTempFileNameW(g_dir, L"ABCD", 0xAB, o3);
        leaf = wcsrchr(o3, L'\\');
        if (leaf && _wcsicmp(leaf + 1, L"ABCAB.tmp") == 0) l3_ok = 1;
        _snwprintf(d_fs, MAX_PATH + 4, L"%ls/", g_dir);
        d_fs[MAX_PATH + 3] = 0;
        for (i = 0; d_fs[i]; i++) if (d_fs[i] == L'\\') d_fs[i] = L'/';
        o4[0] = 0;
        u4 = GetTempFileNameW(d_fs, L"XY", 7, o4);
        has_fsbs = (wcsstr(o4, L"/\\") != NULL);
        g_exc = 0;
        TRY SetLastError(0); u5 = GetTempFileNameW(g_dir, NULL, 1, o5); e5 = GetLastError(); CATCH
        x5 = g_exc; g_exc = 0;
        g_ret = 1; g_err = 0;
        ROW("u1=%u/%d/%d u2=%u/%d u3=%u/%d fs=%u/%d null_pre=%u/%lu/%08lX",
            u1, l1_ok, ex1, u2, l2_ok, u3, l3_ok, u4, has_fsbs, u5, (unsigned long)e5, (unsigned long)x5);
    }

    if (CASE("S121-LC-12.ini_quotes_and_default_trailing_ws")) {
        WCHAR pf[MAX_PATH], b[64];
        static const char ini[] = "[S]\r\nk1 = \"  hi  \"\r\nk2 = '  lo  '\r\nk3 = \"mix'\r\nk4 = \"\"dbl\"\"\r\n";
        int k1_ok, k2_ok, k3_ok, k4_ok, dsp_lead, dsp_strip, dtab_kept;
        DWORD dsp_len, dtab_len;
        path_in(pf, L"lc12.ini");
        write_all_file(pf, ini, (DWORD)(sizeof(ini) - 1));
        GetPrivateProfileStringW(L"S", L"k1", L"?", b, 64, pf); k1_ok = (wcscmp(b, L"  hi  ") == 0);
        GetPrivateProfileStringW(L"S", L"k2", L"?", b, 64, pf); k2_ok = (wcscmp(b, L"  lo  ") == 0);
        GetPrivateProfileStringW(L"S", L"k3", L"?", b, 64, pf); k3_ok = (wcscmp(b, L"\"mix'") == 0);
        GetPrivateProfileStringW(L"S", L"k4", L"?", b, 64, pf); k4_ok = (wcscmp(b, L"\"dbl\"") == 0);
        dsp_len = GetPrivateProfileStringW(L"S", L"miss", L"  def   ", b, 64, pf);
        dsp_lead = (wcsncmp(b, L"  def", 5) == 0);
        dsp_strip = (wcscmp(b, L"  def") == 0);
        dtab_len = GetPrivateProfileStringW(L"S", L"miss", L"def\t\t", b, 64, pf);
        dtab_kept = (wcscmp(b, L"def\t\t") == 0);
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("k1=%d k2=%d k3=%d k4=%d def_sp=%lu/%d/%d def_tab=%lu/%d",
            k1_ok, k2_ok, k3_ok, k4_ok, (unsigned long)dsp_len, dsp_lead, dsp_strip, (unsigned long)dtab_len, dtab_kept);
    }

    if (CASE("S121-LC-13.ini_sloppy_syntax_and_padded_args")) {
        WCHAR pf[MAX_PATH], b[64];
        static const char ini[] = "[]\r\ne=1\r\n[unclosed\r\nu=2\r\n[S] trailing\r\n;c=3\r\nk = val ; not_comment\r\nlast=99";
        int r_emp, r_uncl, r_semi, r_cmt, r_eof, r_pad;
        path_in(pf, L"lc13.ini");
        write_all_file(pf, ini, (DWORD)(sizeof(ini) - 1));
        GetPrivateProfileStringW(L"", L"e", L"D", b, 64, pf); r_emp = (wcscmp(b, L"1") == 0);
        GetPrivateProfileStringW(L"unclosed", L"u", L"D", b, 64, pf); r_uncl = (wcscmp(b, L"2") == 0);
        GetPrivateProfileStringW(L"S", L"k", L"D", b, 64, pf); r_semi = (wcscmp(b, L"val ; not_comment") == 0);
        GetPrivateProfileStringW(L"S", L";c", L"D", b, 64, pf); r_cmt = (wcscmp(b, L"D") == 0);
        GetPrivateProfileStringW(L"S", L"last", L"D", b, 64, pf); r_eof = (wcscmp(b, L"99") == 0);
        GetPrivateProfileStringW(L"  S  ", L"  last  ", L"D", b, 64, pf); r_pad = (wcscmp(b, L"99") == 0);
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("empty_sec=%d unclosed=%d inline_semi=%d cmt=%d no_eof_nl=%d pad_args=%d",
            r_emp, r_uncl, r_semi, r_cmt, r_eof, r_pad);
    }

    if (CASE("S121-LC-14.ini_null_enum_delete_flush")) {
        WCHAR pf[MAX_PATH], b[64];
        static const char ini[] = "[SecA]\r\nk1=1\r\nk2=2\r\n[SecB]\r\nb=3\r\n";
        DWORD n1, n1_sm, n2, efl;
        BOOL d1, d2, fl;
        int is_def, k1_gone, seca_gone;
        char bfl[16];
        path_in(pf, L"lc14.ini");
        write_all_file(pf, ini, (DWORD)(sizeof(ini) - 1));
        n1 = GetPrivateProfileStringW(NULL, NULL, L"D", b, 64, pf);
        n1_sm = GetPrivateProfileStringW(NULL, NULL, L"D", b, 5, pf);
        n2 = GetPrivateProfileStringW(L"NoSec", NULL, L"DEF", b, 64, pf);
        is_def = (wcscmp(b, L"DEF") == 0);
        d1 = WritePrivateProfileStringW(L"SecA", L"k1", NULL, pf);
        GetPrivateProfileStringW(L"SecA", L"k1", L"GONE", b, 64, pf);
        k1_gone = (wcscmp(b, L"GONE") == 0);
        d2 = WritePrivateProfileStringW(L"SecA", NULL, NULL, pf);
        GetPrivateProfileStringW(L"SecA", L"k2", L"GONE", b, 64, pf);
        seca_gone = (wcscmp(b, L"GONE") == 0);
        SetLastError(SEED);
        fl = WritePrivateProfileStringW(NULL, NULL, NULL, pf);
        efl = GetLastError();
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("sec_n=%lu sec_sm=%lu miss_knull=%lu/%d delk=%d/%d dels=%d/%d flush=%d/%s",
            (unsigned long)n1, (unsigned long)n1_sm, (unsigned long)n2, is_def,
            d1 != 0, k1_gone, d2 != 0, seca_gone, fl != 0, fmt_err(efl, bfl));
    }

    if (CASE("S121-LC-15.ini_relative_routing_and_int_parsing")) {
        WCHAR oldcwd[MAX_PATH], pf[MAX_PATH], b[32];
        static const char ini[] = "[N]\r\np=+42\r\nm=-7\r\nh=0x10\r\no=010\r\nt=12abc\r\nb=abc\r\ne=\r\n";
        int bare_miss, rel_hit;
        UINT vp, vm, vh, vo, vt, vb, ve;
        GetCurrentDirectoryW(MAX_PATH, oldcwd);
        SetCurrentDirectoryW(g_dir);
        path_in(pf, L"s121_rel.ini");
        write_all_file(pf, ini, (DWORD)(sizeof(ini) - 1));
        GetPrivateProfileStringW(L"N", L"p", L"MISS", b, 32, L"s121_rel.ini");
        bare_miss = (wcscmp(b, L"MISS") == 0);
        GetPrivateProfileStringW(L"N", L"p", L"MISS", b, 32, L".\\s121_rel.ini");
        rel_hit = (wcscmp(b, L"+42") == 0);
        vp = GetPrivateProfileIntW(L"N", L"p", 999, L".\\s121_rel.ini");
        vm = GetPrivateProfileIntW(L"N", L"m", 999, L".\\s121_rel.ini");
        vh = GetPrivateProfileIntW(L"N", L"h", 999, L".\\s121_rel.ini");
        vo = GetPrivateProfileIntW(L"N", L"o", 999, L".\\s121_rel.ini");
        vt = GetPrivateProfileIntW(L"N", L"t", 999, L".\\s121_rel.ini");
        vb = GetPrivateProfileIntW(L"N", L"b", 999, L".\\s121_rel.ini");
        ve = GetPrivateProfileIntW(L"N", L"e", 999, L".\\s121_rel.ini");
        DeleteFileW(pf);
        SetCurrentDirectoryW(oldcwd);
        g_ret = 1; g_err = 0;
        ROW("bare_miss=%d rel_hit=%d p=%u m=%d h=%u o=%u t=%u b=%u e=%u",
            bare_miss, rel_hit, vp, (int)vm, vh, vo, vt, vb, ve);
    }

    if (CASE("S121-LC-16.createfile_sloppy_flags_disp")) {
        WCHAR pf[MAX_PATH];
        HANDLE h1, h2, h3, h4;
        DWORD e1, e2, e3, e4;
        path_in(pf, L"lc16.txt");
        write_all_file(pf, "abc", 3);
        SetLastError(0); h1 = CreateFileW(pf, GENERIC_READ, 0, NULL, TRUNCATE_EXISTING, 0, NULL); e1 = GetLastError();
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        SetFileAttributesW(pf, FILE_ATTRIBUTE_HIDDEN);
        SetLastError(0); h2 = CreateFileW(pf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL); e2 = GetLastError();
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        SetLastError(0); h3 = CreateFileW(pf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_HIDDEN, NULL); e3 = GetLastError();
        if (h3 != INVALID_HANDLE_VALUE) CloseHandle(h3);
        SetFileAttributesW(pf, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(pf);
        SetLastError(0);
        h4 = CreateFileW(g_dir, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        e4 = GetLastError();
        if (h4 != INVALID_HANDLE_VALUE) CloseHandle(h4);
        g_ret = 1; g_err = 0;
        ROW("trunc_ro=%d/%lu ca_hid_norm=%d/%lu ca_hid_hid=%d/%lu dir_acc0=%d/%lu",
            h1 != INVALID_HANDLE_VALUE, (unsigned long)e1,
            h2 != INVALID_HANDLE_VALUE, (unsigned long)e2,
            h3 != INVALID_HANDLE_VALUE, (unsigned long)e3,
            h4 != INVALID_HANDLE_VALUE, (unsigned long)e4);
    }

    if (CASE("S121-LC-17.setfileattributes_zero_ro_dir_rmdir")) {
        WCHAR pf[MAX_PATH], pd[MAX_PATH], pd_bs[MAX_PATH + 4];
        BOOL ok1, del_ro, ok2, rm_ok;
        DWORD a1, edel_ro, a2, erm;
        path_in(pf, L"lc17.txt");
        path_in(pd, L"lc17_sub");
        write_all_file(pf, "x", 1);
        ok1 = SetFileAttributesW(pf, 0);
        a1 = GetFileAttributesW(pf);
        SetFileAttributesW(pf, FILE_ATTRIBUTE_READONLY);
        SetLastError(0); del_ro = DeleteFileW(pf); edel_ro = GetLastError();
        SetFileAttributesW(pf, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(pf);
        CreateDirectoryW(pd, NULL);
        ok2 = SetFileAttributesW(pd, FILE_ATTRIBUTE_NORMAL);
        a2 = GetFileAttributesW(pd);
        _snwprintf(pd_bs, MAX_PATH + 4, L"%ls\\", pd); pd_bs[MAX_PATH + 3] = 0;
        SetLastError(0); rm_ok = RemoveDirectoryW(pd_bs); erm = GetLastError();
        if (!rm_ok) RemoveDirectoryW(pd);
        g_ret = 1; g_err = 0;
        ROW("attr0=%d/%lX del_ro=%d/%lu dir_norm=%d/%lX rmdir_bs=%d/%lu",
            ok1 != 0, (unsigned long)a1, del_ro != 0, (unsigned long)edel_ro,
            ok2 != 0, (unsigned long)a2, rm_ok != 0, (unsigned long)erm);
    }

    if (CASE("S121-LC-18.short_long_pathname_inplace")) {
        WCHAR orig[MAX_PATH], b1[512], b2[512], sbuf[8], pmiss[MAX_PATH];
        DWORD n1, n1_sm, n2, n3, e3;
        int rt_ok = 0;
        path_in(orig, L"Long File Name 121.txt");
        write_all_file(orig, "z", 1);
        wcsncpy(b1, orig, 511); b1[511] = 0;
        n1 = GetShortPathNameW(b1, b1, 512);
        n1_sm = GetShortPathNameW(b1, sbuf, 4);
        n2 = GetLongPathNameW(b1, b1, 512);
        if (n2 > 0) rt_ok = (_wcsicmp(b1, orig) == 0);
        path_in(pmiss, L"no_such_s121_18.txt");
        SetLastError(0); n3 = GetLongPathNameW(pmiss, b2, 512); e3 = GetLastError();
        DeleteFileW(orig);
        g_ret = 1; g_err = 0;
        ROW("short_ip=%d short_sm=%d long_ip=%d/%d miss=%lu/%lu",
            n1 > 0, n1_sm == n1 + 1, n2 > 0, rt_ok, (unsigned long)n3, (unsigned long)e3);
    }
}

/* ==========================================================================
 * GROUP 2: lc_reg (S121-LC-19 .. S121-LC-32)
 * ========================================================================== */
static void grp_lc_reg(int arg)
{
    (void)arg;

    if (CASE("S121-LC-19.reg_nonnul_and_odd_reg_sz")) {
        WCHAR kname[96];
        HKEY hk = NULL;
        WCHAR nonul[3] = { L'A', L'B', L'X' };
        WCHAR withnul[3] = { L'A', L'B', 0 };
        BYTE odd[5] = { 'A', 0, 'B', 0, 'C' };
        BYTE out[32];
        DWORD cb1 = 32, gb1 = 32, cb2 = 32, cb3 = 32, gb3 = 32;
        LONG q1 = -1, g1 = -1, q2 = -1, r3 = -1, q3 = -1, g3 = -1;
        typedef LONG (WINAPI *p_rgv)(HKEY, LPCWSTR, LPCWSTR, DWORD, LPDWORD, PVOID, LPDWORD);
        p_rgv fn_rgv = (p_rgv)GET(GetModuleHandleW(L"advapi32.dll"), "RegGetValueW");
        make_temp_regkey(kname, 96, 19);
        reg_del_sub(HKEY_CURRENT_USER, kname);
        if (RegCreateKeyExW(HKEY_CURRENT_USER, kname, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
            RegSetValueExW(hk, L"v1", 0, REG_SZ, (const BYTE *)nonul, 4);
            q1 = RegQueryValueExW(hk, L"v1", NULL, NULL, out, &cb1);
            g1 = fn_rgv ? fn_rgv(hk, NULL, L"v1", RRF_RT_REG_SZ, NULL, out, &gb1) : -1;
            RegSetValueExW(hk, L"v2", 0, REG_SZ, (const BYTE *)withnul, 4);
            q2 = RegQueryValueExW(hk, L"v2", NULL, NULL, out, &cb2);
            r3 = RegSetValueExW(hk, L"v3", 0, REG_SZ, odd, 5);
            q3 = RegQueryValueExW(hk, L"v3", NULL, NULL, out, &cb3);
            g3 = fn_rgv ? fn_rgv(hk, NULL, L"v3", RRF_RT_REG_SZ, NULL, out, &gb3) : -1;
            RegCloseKey(hk);
        }
        reg_del_sub(HKEY_CURRENT_USER, kname);
        g_ret = 1; g_err = 0;
        ROW("v1_q=%ld/%lu v1_g=%ld/%lu v2_q=%ld/%lu v3_set=%ld v3_q=%ld/%lu v3_g=%ld/%lu",
            q1, (unsigned long)cb1, g1, (unsigned long)gb1, q2, (unsigned long)cb2,
            r3, q3, (unsigned long)cb3, g3, (unsigned long)gb3);
    }

    if (CASE("S121-LC-20.reg_open_sloppy_subkeys")) {
        WCHAR kname[96];
        HKEY hk = NULL, hs = NULL, o1 = NULL, o2 = NULL, o3 = NULL, o4 = NULL, o5 = NULL, o6 = NULL;
        LONG r1 = -1, r2 = -1, r3 = -1, r4 = -1, r5 = -1, r6 = -1;
        int s1 = 0, s2 = 0, s3 = 0;
        make_temp_regkey(kname, 96, 20);
        reg_del_sub(HKEY_CURRENT_USER, kname);
        if (RegCreateKeyExW(HKEY_CURRENT_USER, kname, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
            if (RegCreateKeyExW(hk, L"sub\\leaf", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hs, NULL) == ERROR_SUCCESS)
                RegCloseKey(hs);
            r1 = RegOpenKeyW(hk, L"", &o1); s1 = (o1 == hk);
            if (r1 == 0 && o1 && o1 != hk) RegCloseKey(o1);
            r2 = RegOpenKeyExW(hk, L"", 0, KEY_READ, &o2); s2 = (o2 == hk);
            if (r2 == 0 && o2 && o2 != hk) RegCloseKey(o2);
            r3 = RegOpenKeyExW(hk, NULL, 0, KEY_READ, &o3); s3 = (o3 == hk);
            if (r3 == 0 && o3 && o3 != hk) RegCloseKey(o3);
            r4 = RegOpenKeyExW(hk, L"sub\\", 0, KEY_READ, &o4);
            if (r4 == 0 && o4) RegCloseKey(o4);
            r5 = RegOpenKeyExW(hk, L"\\sub", 0, KEY_READ, &o5);
            if (r5 == 0 && o5) RegCloseKey(o5);
            r6 = RegOpenKeyExW(hk, L"sub\\\\leaf", 0, KEY_READ, &o6);
            if (r6 == 0 && o6) RegCloseKey(o6);
            RegCloseKey(hk);
        }
        reg_del_sub(HKEY_CURRENT_USER, kname);
        g_ret = 1; g_err = 0;
        ROW("rk_e=%ld/%d ex_e=%ld/%d ex_n=%ld/%d trail=%ld lead=%ld dbl=%ld",
            r1, s1, r2, s2, r3, s3, r4, r5, r6);
    }

    if (CASE("S121-LC-21.reg_create_sam0_and_volatile")) {
        WCHAR kname[96];
        HKEY hk = NULL, h1 = NULL, h2 = NULL, hv = NULL, h4 = NULL;
        DWORD d1 = 0, d2 = 0, dv = 0, d4 = 99;
        LONG r1 = -1, r2 = -1, r3 = -1, r4 = -1;
        make_temp_regkey(kname, 96, 21);
        reg_del_sub(HKEY_CURRENT_USER, kname);
        if (RegCreateKeyExW(HKEY_CURRENT_USER, kname, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
            r1 = RegCreateKeyExW(hk, L"z", 0, NULL, 0, 0, NULL, &h1, &d1);
            if (h1) RegCloseKey(h1);
            r2 = RegCreateKeyExW(hk, L"z", 0, NULL, 0, 0, NULL, &h2, &d2);
            if (h2) RegCloseKey(h2);
            r3 = RegCreateKeyExW(hk, L"vol", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hv, &dv);
            if (hv) {
                r4 = RegCreateKeyExW(hv, L"nv", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &h4, &d4);
                if (h4) RegCloseKey(h4);
                RegCloseKey(hv);
            }
            RegCloseKey(hk);
        }
        reg_del_sub(HKEY_CURRENT_USER, kname);
        g_ret = 1; g_err = 0;
        ROW("sam0_new=%ld/%lu sam0_ex=%ld/%lu vol=%ld/%lu nv_in_vol=%ld/%lu",
            r1, (unsigned long)d1, r2, (unsigned long)d2, r3, (unsigned long)dv, r4, (unsigned long)d4);
    }

    if (CASE("S121-LC-22.reg_enum_more_data_mutation")) {
        WCHAR kname[96], wbuf[64];
        BYTE bbuf[128];
        HKEY hk = NULL, hs = NULL;
        DWORD val = 0x12345678u, kl = 3, vn1 = 3, vd1 = 100, ty2 = 99, vn2 = 32, vd2 = 1, ty3 = 99;
        LONG r1 = -1, r2 = -1, r3 = -1;
        make_temp_regkey(kname, 96, 22);
        reg_del_sub(HKEY_CURRENT_USER, kname);
        if (RegCreateKeyExW(HKEY_CURRENT_USER, kname, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
            if (RegCreateKeyExW(hk, L"SubKeyLong", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hs, NULL) == ERROR_SUCCESS)
                RegCloseKey(hs);
            RegSetValueExW(hk, L"ValName", 0, REG_DWORD, (const BYTE *)&val, 4);
            r1 = RegEnumKeyExW(hk, 0, wbuf, &kl, NULL, NULL, NULL, NULL);
            r2 = RegEnumValueW(hk, 0, wbuf, &vn1, NULL, &ty2, bbuf, &vd1);
            r3 = RegEnumValueW(hk, 0, wbuf, &vn2, NULL, &ty3, bbuf, &vd2);
            RegCloseKey(hk);
        }
        reg_del_sub(HKEY_CURRENT_USER, kname);
        g_ret = 1; g_err = 0;
        ROW("ek=%ld/%lu ev_nsm=%ld/%lu/%lu/%lu ev_dsm=%ld/%lu/%lu/%lu",
            r1, (unsigned long)kl, r2, (unsigned long)vn1, (unsigned long)vd1, (unsigned long)ty2,
            r3, (unsigned long)vn2, (unsigned long)vd2, (unsigned long)ty3);
    }

    if (CASE("S121-LC-23.wctomb_utf8_forbidden_args_and_flags")) {
        char out[16];
        BOOL used = 0;
        WCHAR sur[1] = { 0xD800 };
        int r1, r2, r3, r4, r5, r6;
        DWORD e1, e2, e3, e4, e6;
        SetLastError(0); r1 = WideCharToMultiByte(CP_UTF8, 0, L"A", 1, out, 16, NULL, &used); e1 = GetLastError();
        SetLastError(0); r2 = WideCharToMultiByte(CP_UTF8, 0, L"A", 1, out, 16, "?", NULL); e2 = GetLastError();
        SetLastError(0); r3 = WideCharToMultiByte(CP_UTF8, WC_NO_BEST_FIT_CHARS, L"A", 1, out, 16, NULL, NULL); e3 = GetLastError();
        SetLastError(0); r4 = WideCharToMultiByte(CP_UTF8, WC_COMPOSITECHECK, L"A", 1, out, 16, NULL, NULL); e4 = GetLastError();
        r5 = WideCharToMultiByte(CP_UTF8, 0, sur, 1, out, 16, NULL, NULL);
        SetLastError(0); r6 = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, sur, 1, out, 16, NULL, NULL); e6 = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("used=%d/%lu def=%d/%lu nobf=%d/%lu comp=%d/%lu sur0=%d sur_err=%d/%lu",
            r1, (unsigned long)e1, r2, (unsigned long)e2, r3, (unsigned long)e3,
            r4, (unsigned long)e4, r5, r6, (unsigned long)e6);
    }

    if (CASE("S121-LC-24.mbtowc_utf8_flags_inv_and_neg")) {
        WCHAR wb[16];
        int r1, r2, r3, r4, r5, r6;
        DWORD e1, e3, e5;
        unsigned ch2;
        SetLastError(0); r1 = MultiByteToWideChar(CP_UTF8, MB_PRECOMPOSED, "A", 1, wb, 16); e1 = GetLastError();
        wb[0] = 0;
        r2 = MultiByteToWideChar(CP_UTF8, 0, "\xFF", 1, wb, 16);
        ch2 = (r2 == 1) ? (unsigned)wb[0] : 0u;
        SetLastError(0); r3 = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, "\xFF", 1, wb, 16); e3 = GetLastError();
        r4 = MultiByteToWideChar(CP_ACP, 0, "Hi", -2, wb, 16);
        SetLastError(0); r5 = MultiByteToWideChar(CP_ACP, 0, "Hi", 0, wb, 16); e5 = GetLastError();
        r6 = MultiByteToWideChar(CP_THREAD_ACP, 0, "Hi", 2, wb, 16);
        g_ret = 1; g_err = 0;
        ROW("pre=%d/%lu inv0=%d/%04X invE=%d/%lu neg2=%d z=%d/%lu tacp=%d",
            r1, (unsigned long)e1, r2, ch2, r3, (unsigned long)e3, r4, r5, (unsigned long)e5, r6);
    }

    if (CASE("S121-LC-25.mb_wc_overlapping_buffers")) {
        char buf[64];
        WCHAR wbuf[32];
        int r1, r2, r3, r4, r5;
        DWORD e2, e3, e4, e5;
        memcpy(buf, "ABCD", 5);
        r1 = MultiByteToWideChar(CP_UTF8, 0, buf, 4, (LPWSTR)buf, 0);
        SetLastError(0); r2 = MultiByteToWideChar(CP_UTF8, 0, buf, 4, (LPWSTR)buf, 16); e2 = GetLastError();
        memcpy(buf, "ABCD", 5);
        SetLastError(0); r3 = MultiByteToWideChar(CP_UTF8, 0, buf, 4, (LPWSTR)(buf + 2), 16); e3 = GetLastError();
        memcpy(wbuf, L"ABCD", 10);
        SetLastError(0); r4 = WideCharToMultiByte(CP_UTF8, 0, wbuf, 4, (LPSTR)wbuf, 32, NULL, NULL); e4 = GetLastError();
        memcpy(wbuf, L"ABCD", 10);
        SetLastError(0); r5 = WideCharToMultiByte(CP_UTF8, 0, wbuf, 4, ((LPSTR)wbuf) + 2, 32, NULL, NULL); e5 = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("mb_q=%d mb_eq=%d/%lu mb_part=%d/%lu wc_eq=%d/%lu wc_part=%d/%lu",
            r1, r2, (unsigned long)e2, r3, (unsigned long)e3, r4, (unsigned long)e4, r5, (unsigned long)e5);
    }

    if (CASE("S121-LC-26.formatmessage_weird_combos")) {
        LPWSTR p1 = NULL, p2 = NULL;
        WCHAR b[32];
        DWORD r1, r2, r4, r5, e4, e5;
        volatile DWORD r3 = 0, e3 = 0, x3 = 0;
        SIZE_T sz2 = 0;
        int p1_ok = 0;
        char b4[16];
        r1 = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS,
                            L"hi %1", 0, 0, (LPWSTR)&p1, 0, NULL);
        if (p1) { p1_ok = (wcscmp(p1, L"hi %1") == 0); LocalFree(p1); }
        r2 = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS,
                            L"hi", 0, 0, (LPWSTR)&p2, 100, NULL);
        if (p2) { sz2 = LocalSize(p2); LocalFree(p2); }
        g_exc = 0;
        TRY SetLastError(0); r3 = FormatMessageW(FORMAT_MESSAGE_FROM_STRING, L"hi %1", 0, 0, b, 32, NULL); e3 = GetLastError(); CATCH
        x3 = g_exc; g_exc = 0;
        SetLastError(SEED);
        r4 = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, L"", 0, 0, b, 32, NULL);
        e4 = GetLastError();
        SetLastError(0);
        r5 = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, L"hi", 0, 0, b, 0, NULL);
        e5 = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("al0=%lu/%d al100=%lu/%d nullva=%lu/%lu/%08lX empty=%lu/%s sz0=%lu/%lu",
            (unsigned long)r1, p1_ok, (unsigned long)r2, sz2 >= 200,
            (unsigned long)r3, (unsigned long)e3, (unsigned long)x3,
            (unsigned long)r4, fmt_err(e4, b4), (unsigned long)r5, (unsigned long)e5);
    }

    if (CASE("S121-LC-27.lstrcpyn_lstrcpy_lstrlen_leniency")) {
        WCHAR d[16] = L"ORIG";
        WCHAR ov[16] = L"ABCDEF";
        LPWSTR p0, pm, p1, pn;
        DWORD en;
        int d0_kept, d0_nul, l0;
        char ovs[32];
        p0 = lstrcpynW(d, L"NEW", 0);
        d0_kept = (wcscmp(d, L"ORIG") == 0);
        pm = lstrcpynW(d, NULL, -1);
        p1 = lstrcpynW(d, L"NEW", 1);
        d0_nul = (d[0] == 0 && d[1] == L'R');
        SetLastError(0); pn = lstrcpynW(d, NULL, 5); en = GetLastError();
        l0 = lstrlenW(NULL);
        lstrcpyW(ov, ov + 2);
        w_to_utf8_safe(ov, ovs, sizeof ovs);
        g_ret = 1; g_err = 0;
        ROW("n0=%d/%d nm=%d n1=%d/%d nnull=%d/%lu lnull=%d ov=%s",
            p0 == d, d0_kept, pm == d, p1 == d, d0_nul, pn == NULL, (unsigned long)en, l0, ovs);
    }

    if (CASE("S121-LC-28.comparestring_ordinal_lcmap_edge")) {
        const WCHAR a[3] = { L'a', 0, L'b' };
        const WCHAR b[3] = { L'a', 0, L'c' };
        const WCHAR c[3] = { L'a', 0, L'a' };
        const WCHAR d[2] = { L'a', L'a' };
        WCHAR s[8] = L"abc";
        typedef int (WINAPI *p_cso)(LPCWCH, int, LPCWCH, int, BOOL);
        p_cso fn_cso = (p_cso)GET(g_k32, "CompareStringOrdinal");
        int c1, c2, c3 = -1, c4 = -1, c5, c6 = -1, m1, m2;
        DWORD e6 = 0, e2 = 0;
        c1 = CompareStringW(LOCALE_INVARIANT, 0, a, 3, b, 3);
        c2 = CompareStringW(LOCALE_INVARIANT, 0, c, 3, d, 2);
        if (fn_cso) {
            c3 = fn_cso(a, 3, b, 3, FALSE);
            c4 = fn_cso(c, 3, d, 2, FALSE);
            SetLastError(0); c6 = fn_cso(L"hi", -2, L"hi", -2, FALSE); e6 = GetLastError();
        }
        c5 = CompareStringW(LOCALE_INVARIANT, 0, L"hi", -2, L"hi", -2);
        m1 = LCMapStringW(LOCALE_INVARIANT, LCMAP_UPPERCASE, s, 3, s, 8);
        SetLastError(0); m2 = LCMapStringW(LOCALE_INVARIANT, LCMAP_SORTKEY, s, 3, s, 8); e2 = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("emb=%d/%d ord=%d/%d neg2=%d/%d/%lu lcm_ip=%d/%d lcm_sk=%d/%lu",
            c1, c2, c3, c4, c5, c6, (unsigned long)e6, m1, wcscmp(s, L"ABC") == 0, m2, (unsigned long)e2);
    }

    if (CASE("S121-LC-29.expandenv_inplace_pct_and_exact_a")) {
        WCHAR ip[64] = L"%S121_X%_TAIL", o2[64], o3[64];
        char a[16], o2s[64];
        DWORD n1, n2, n3, na_q, na_ex, na_m1;
        int ip_ok, eu_ok, a_ok;
        SetEnvironmentVariableW(L"S121_X", L"0123456789ABCDEF");
        SetEnvironmentVariableW(L"S121_E", L"");
        n1 = ExpandEnvironmentStringsW(ip, ip, 64);
        ip_ok = (wcscmp(ip, L"0123456789ABCDEF_TAIL") == 0);
        o2[0] = 0;
        n2 = ExpandEnvironmentStringsW(L"%%S121_X%", o2, 64);
        w_to_utf8_safe(o2, o2s, sizeof o2s);
        o3[0] = 0;
        n3 = ExpandEnvironmentStringsW(L"a%S121_E%b%UNCL", o3, 64);
        eu_ok = (wcscmp(o3, L"ab%UNCL") == 0);
        na_q = ExpandEnvironmentStringsA("abc", NULL, 0);
        memset(a, 'Z', sizeof a);
        na_ex = ExpandEnvironmentStringsA("abc", a, na_q);
        a_ok = (strcmp(a, "abc") == 0);
        na_m1 = ExpandEnvironmentStringsA("abc", a, na_q > 0 ? na_q - 1 : 0);
        SetEnvironmentVariableW(L"S121_X", NULL);
        SetEnvironmentVariableW(L"S121_E", NULL);
        g_ret = 1; g_err = 0;
        ROW("ip=%lu/%d pct2=%lu/%s eu=%lu/%d a_q=%lu a_ex=%lu/%d a_m1=%lu",
            (unsigned long)n1, ip_ok, (unsigned long)n2, o2s, (unsigned long)n3, eu_ok,
            (unsigned long)na_q, (unsigned long)na_ex, a_ok, (unsigned long)na_m1);
    }

    if (CASE("S121-LC-30.env_empty_drive_hidden_and_smallbuf")) {
        WCHAR wb[32], sw[4] = L"ZZZ";
        char sa[4] = "ZZZ", b1[16];
        DWORD n1, e1, n2, e2, n3, e_eq, e_mid, ns_w, ns_a;
        BOOL ok_drv, ok_eq, ok_mid;
        int match3;
        SetEnvironmentVariableW(L"S121_EMP", L"");
        SetLastError(SEED); n1 = GetEnvironmentVariableW(L"S121_EMP", wb, 32); e1 = GetLastError();
        SetEnvironmentVariableW(L"S121_EMP", NULL);
        SetLastError(0); n2 = GetEnvironmentVariableW(L"S121_EMP", wb, 32); e2 = GetLastError();
        ok_drv = SetEnvironmentVariableW(L"=Q:", L"Q:\\dir");
        wb[0] = 0; n3 = GetEnvironmentVariableW(L"=Q:", wb, 32);
        match3 = (wcscmp(wb, L"Q:\\dir") == 0);
        SetEnvironmentVariableW(L"=Q:", NULL);
        SetLastError(0); ok_eq = SetEnvironmentVariableW(L"=", L"x"); e_eq = GetLastError();
        SetLastError(0); ok_mid = SetEnvironmentVariableW(L"A=B", L"x"); e_mid = GetLastError();
        SetEnvironmentVariableW(L"S121_BIG", L"ABCDEF");
        ns_w = GetEnvironmentVariableW(L"S121_BIG", sw, 3);
        ns_a = GetEnvironmentVariableA("S121_BIG", sa, 3);
        SetEnvironmentVariableW(L"S121_BIG", NULL);
        g_ret = 1; g_err = 0;
        ROW("emp=%lu/%s del=%lu/%lu drv=%d/%lu/%d bad=%d/%lu/%d/%lu sm_w=%lu/%u sm_a=%lu/%u",
            (unsigned long)n1, fmt_err(e1, b1), (unsigned long)n2, (unsigned long)e2,
            ok_drv != 0, (unsigned long)n3, match3,
            ok_eq != 0, (unsigned long)e_eq, ok_mid != 0, (unsigned long)e_mid,
            (unsigned long)ns_w, (unsigned)sw[0], (unsigned long)ns_a, (unsigned)(unsigned char)sa[0]);
    }

    if (CASE("S121-LC-31.charupper_charlower_int_coercion")) {
        ULONG_PTR u1 = (ULONG_PTR)CharUpperW((LPWSTR)(ULONG_PTR)'a');
        ULONG_PTR u2 = (ULONG_PTR)CharUpperW((LPWSTR)(ULONG_PTR)0x00E9u);
        ULONG_PTR u3 = (ULONG_PTR)CharLowerW((LPWSTR)(ULONG_PTR)'Z');
        ULONG_PTR u4 = (ULONG_PTR)CharUpperW(NULL);
        ULONG_PTR u5 = (ULONG_PTR)CharUpperA((LPSTR)(ULONG_PTR)'m');
        g_ret = 1; g_err = 0;
        ROW("w_a=%lu w_u=%04lX w_z=%lu w_0=%lu a_m=%lu",
            (unsigned long)u1, (unsigned long)u2, (unsigned long)u3, (unsigned long)u4, (unsigned long)u5);
    }

    if (CASE("S121-LC-32.getdateformat_gettimeformat_dow99")) {
        SYSTEMTIME st = { 2026, 6, 99, 15, 14, 5, 9, 0 };
        SYSTEMTIME bad = { 2026, 13, 0, 1, 0, 0, 0, 0 };
        WCHAR out[64];
        int n1, n2, n3, n4;
        DWORD e3;
        int has_mon, tm_ok;
        out[0] = 0;
        n1 = GetDateFormatW(LOCALE_INVARIANT, 0, &st, L"yyyy-MM-dd ddd", out, 64);
        has_mon = (wcscmp(out, L"2026-06-15 Mon") == 0);
        n2 = GetDateFormatW(LOCALE_INVARIANT, 0, &st, L"yyyy-MM-dd", NULL, 0);
        SetLastError(0); n3 = GetDateFormatW(LOCALE_INVARIANT, 0, &bad, L"yyyy", out, 64); e3 = GetLastError();
        out[0] = 0;
        n4 = GetTimeFormatW(LOCALE_INVARIANT, 0, &st, L"HH:mm:ss", out, 64);
        tm_ok = (wcscmp(out, L"14:05:09") == 0);
        g_ret = 1; g_err = 0;
        ROW("dow99=%d/%d szq=%d badm=%d/%lu tm=%d/%d",
            n1, has_mon, n2, n3, (unsigned long)e3, n4, tm_ok);
    }
}

/* ==========================================================================
 * GROUP 3: lc_core (S121-LC-33 .. S121-LC-46)
 * ========================================================================== */
static DWORD WINAPI lc45_exit259_fn(void *arg)
{
    (void)arg;
    ExitThread(STILL_ACTIVE);
    return 0;
}

typedef struct { HANDLE started; HANDLE go; } LC45Sync;
static DWORD WINAPI lc45_wait_fn(void *arg)
{
    LC45Sync *s = (LC45Sync *)arg;
    SetEvent(s->started);
    WaitForSingleObject(s->go, 5000);
    return 0;
}

static void grp_lc_core(int arg)
{
    (void)arg;

    if (CASE("S121-LC-33.heap_zero_and_null_leniency")) {
        HANDLE h = GetProcessHeap();
        void *p0, *pr, *p1, *p2;
        SIZE_T sz0, sz2, sn;
        BOOL f0;
        DWORD er, ef0, esn;
        char br[16], bf[16], bs[16];
        p0 = HeapAlloc(h, 0, 0);
        sz0 = p0 ? HeapSize(h, 0, p0) : 999;
        SetLastError(SEED); pr = HeapReAlloc(h, 0, NULL, 16); er = GetLastError();
        p1 = HeapAlloc(h, 0, 32);
        p2 = HeapReAlloc(h, 0, p1, 0);
        sz2 = p2 ? HeapSize(h, 0, p2) : 999;
        SetLastError(SEED); f0 = HeapFree(h, 0, NULL); ef0 = GetLastError();
        SetLastError(SEED); sn = HeapSize(h, 0, NULL); esn = GetLastError();
        if (p0) HeapFree(h, 0, p0);
        if (p2) HeapFree(h, 0, p2);
        else if (p1) HeapFree(h, 0, p1);
        g_ret = 1; g_err = 0;
        ROW("al0=%d/%lu ra_null=%d/%s ra0=%d/%lu fr_null=%d/%s sz_null=%d/%s",
            p0 != NULL, (unsigned long)sz0, pr == NULL, fmt_err(er, br),
            p2 != NULL, (unsigned long)sz2, f0 != 0, fmt_err(ef0, bf),
            sn == (SIZE_T)-1, fmt_err(esn, bs));
    }

    if (CASE("S121-LC-34.global_local_alloc_zero_and_discard")) {
        HGLOBAL gf, gm, gfn;
        HLOCAL lf, lm, lfn;
        SIZE_T gfsz, lfsz, lmsz, gmsz;
        void *gfl, *lfl, *lmp, *gmp;
        BOOL gfu, lfu;
        DWORD elfu, elmp, egmp;
        UINT lmf, gmf;
        char bl[16], bg[16];
        gf = GlobalAlloc(GMEM_FIXED, 0);
        gfsz = GlobalSize(gf); gfl = GlobalLock(gf); gfu = GlobalUnlock(gf);
        GlobalFree(gf);
        lf = LocalAlloc(LMEM_FIXED, 0);
        lfsz = LocalSize(lf); lfl = LocalLock(lf);
        SetLastError(0); lfu = LocalUnlock(lf); elfu = GetLastError();
        LocalFree(lf);
        lm = LocalAlloc(LMEM_MOVEABLE, 0);
        lmf = LocalFlags(lm); lmsz = LocalSize(lm);
        SetLastError(SEED); lmp = LocalLock(lm); elmp = GetLastError();
        LocalFree(lm);
        gm = GlobalAlloc(GMEM_MOVEABLE, 0);
        gmf = GlobalFlags(gm); gmsz = GlobalSize(gm);
        SetLastError(SEED); gmp = GlobalLock(gm); egmp = GetLastError();
        GlobalFree(gm);
        lfn = LocalFree(NULL);
        gfn = GlobalFree(NULL);
        g_ret = 1; g_err = 0;
        ROW("gf=%d/%lu/%d/%d lf=%d/%lu/%d/%d/%lu lm=%d/%X/%lu/%d/%s gm=%d/%X/%lu/%d/%s fnull=%d/%d",
            gf != NULL, (unsigned long)gfsz, gfl == gf, gfu != 0,
            lf != NULL, (unsigned long)lfsz, lfl == lf, lfu != 0, (unsigned long)elfu,
            lm != NULL, lmf, (unsigned long)lmsz, lmp == NULL, fmt_err(elmp, bl),
            gm != NULL, gmf, (unsigned long)gmsz, gmp == NULL, fmt_err(egmp, bg),
            lfn == NULL, gfn == NULL);
    }

    if (CASE("S121-LC-35.virtualalloc_recommit_unalign_sz0")) {
        void *p0, *p1, *p2;
        BYTE *base;
        DWORD e0;
        int kept = 0;
        SetLastError(0); p0 = VirtualAlloc(NULL, 0, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); e0 = GetLastError();
        base = (BYTE *)VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_READWRITE);
        p1 = base ? VirtualAlloc(base + 123, 1, MEM_COMMIT, PAGE_READWRITE) : NULL;
        p2 = NULL;
        if (base && p1 == base) {
            base[0] = 0x5A;
            base[123] = 0x5A;
            p2 = VirtualAlloc(base, 4096, MEM_COMMIT, PAGE_READWRITE);
            kept = (base[0] == 0x5A && base[123] == 0x5A);
        }
        if (base) VirtualFree(base, 0, MEM_RELEASE);
        g_ret = 1; g_err = 0;
        ROW("sz0=%d/%lu unalign=%d recommit=%d/%d",
            p0 == NULL, (unsigned long)e0, p1 == base, p2 == base, kept);
    }

    if (CASE("S121-LC-36.virtualprotect_free_query_edges")) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        DWORD oldp = 0, oldp2 = 0, e_vp0 = 0, e_r1 = 0, e_r2 = 0;
        BOOL ok_vp = 0, ok_vp0 = 0, ok_dc = 0, ok_r1 = 0, ok_r2 = 0, ok_r3 = 0;
        SIZE_T vq = 0;
        MEMORY_BASIC_INFORMATION mbi, mbi2;
        memset(&mbi, 0, sizeof mbi);
        memset(&mbi2, 0, sizeof mbi2);
        if (p) {
            ok_vp = VirtualProtect(p + 123, 1, PAGE_READONLY, &oldp);
            SetLastError(0); ok_vp0 = VirtualProtect(p, 0, PAGE_READWRITE, &oldp2); e_vp0 = GetLastError();
            vq = VirtualQuery(p + 123, &mbi, sizeof mbi);
            ok_dc = VirtualFree(p + 123, 1, MEM_DECOMMIT);
            VirtualQuery(p, &mbi2, sizeof mbi2);
            SetLastError(0); ok_r1 = VirtualFree(p, 4096, MEM_RELEASE); e_r1 = GetLastError();
            SetLastError(0); ok_r2 = VirtualFree(p + 4096, 0, MEM_RELEASE); e_r2 = GetLastError();
            ok_r3 = VirtualFree(p, 0, MEM_RELEASE);
        }
        g_ret = 1; g_err = 0;
        ROW("vp=%d/%lu vp0=%d/%lu vq=%d/%d/%lu dc=%d/%lX rel_sz=%d/%lu rel_off=%d/%lu rel_ok=%d",
            ok_vp != 0, (unsigned long)oldp, ok_vp0 != 0, (unsigned long)e_vp0,
            vq > 0, mbi.BaseAddress == p, (unsigned long)mbi.Protect,
            ok_dc != 0, (unsigned long)mbi2.State,
            ok_r1 != 0, (unsigned long)e_r1, ok_r2 != 0, (unsigned long)e_r2, ok_r3 != 0);
    }

    if (CASE("S121-LC-37.wfmo_dup_handles_and_bad_counts")) {
        HANDLE ev = CreateEventW(NULL, FALSE, TRUE, NULL);
        HANDLE arr[2], a65[65];
        DWORD r_any, r_after, r_all, e_all, r_0, e_0, r_65, e_65;
        int i;
        arr[0] = ev; arr[1] = ev;
        for (i = 0; i < 65; i++) a65[i] = ev;
        r_any = WaitForMultipleObjects(2, arr, FALSE, 0);
        r_after = WaitForSingleObject(ev, 0);
        SetEvent(ev);
        SetLastError(0); r_all = WaitForMultipleObjects(2, arr, TRUE, 0); e_all = GetLastError();
        SetLastError(0); r_0 = WaitForMultipleObjects(0, arr, FALSE, 0); e_0 = GetLastError();
        SetLastError(0); r_65 = WaitForMultipleObjects(65, a65, FALSE, 0); e_65 = GetLastError();
        CloseHandle(ev);
        g_ret = 1; g_err = 0;
        ROW("dup_any=%lu/%lu dup_all=%d/%lu n0=%d/%lu n65=%d/%lu",
            (unsigned long)r_any, (unsigned long)r_after,
            r_all == WAIT_FAILED, (unsigned long)e_all,
            r_0 == WAIT_FAILED, (unsigned long)e_0,
            r_65 == WAIT_FAILED, (unsigned long)e_65);
    }

    if (CASE("S121-LC-38.sync_empty_name_is_unnamed")) {
        HANDLE e1, e2, m1, m2, s1, s2, oe;
        DWORD ee2, em2, es2, eoe;
        int dist;
        char be[16], bm[16], bs[16];
        e1 = CreateEventW(NULL, TRUE, FALSE, L"");
        SetLastError(SEED); e2 = CreateEventW(NULL, TRUE, FALSE, L""); ee2 = GetLastError();
        SetEvent(e1);
        dist = (WaitForSingleObject(e2, 0) == WAIT_TIMEOUT);
        m1 = CreateMutexW(NULL, FALSE, L"");
        SetLastError(SEED); m2 = CreateMutexW(NULL, FALSE, L""); em2 = GetLastError();
        s1 = CreateSemaphoreW(NULL, 1, 2, L"");
        SetLastError(SEED); s2 = CreateSemaphoreW(NULL, 1, 2, L""); es2 = GetLastError();
        SetLastError(0); oe = OpenEventW(EVENT_ALL_ACCESS, FALSE, L""); eoe = GetLastError();
        if (oe) CloseHandle(oe);
        if (e1) CloseHandle(e1);
        if (e2) CloseHandle(e2);
        if (m1) CloseHandle(m1);
        if (m2) CloseHandle(m2);
        if (s1) CloseHandle(s1);
        if (s2) CloseHandle(s2);
        g_ret = 1; g_err = 0;
        ROW("ev=%d/%d/%s/%d mtx=%s sem=%s open_emp=%d/%lu",
            e1 != NULL, e2 != NULL, fmt_err(ee2, be), dist,
            fmt_err(em2, bm), fmt_err(es2, bs), oe == NULL, (unsigned long)eoe);
    }

    if (CASE("S121-LC-39.release_sem_mutex_sloppy_args")) {
        HANDLE sem = CreateSemaphoreW(NULL, 1, 2, NULL);
        HANDLE mtx = CreateMutexW(NULL, FALSE, NULL);
        LONG prev = 0x5555;
        BOOL r1, r2, r3, r4, r5;
        DWORD e2, e3, e4, e5;
        r1 = ReleaseSemaphore(sem, 1, NULL);
        SetLastError(0); r2 = ReleaseSemaphore(sem, 1, &prev); e2 = GetLastError();
        SetLastError(0); r3 = ReleaseSemaphore(sem, 0, &prev); e3 = GetLastError();
        SetLastError(0); r4 = ReleaseSemaphore(sem, -1, &prev); e4 = GetLastError();
        SetLastError(0); r5 = ReleaseMutex(mtx); e5 = GetLastError();
        CloseHandle(sem);
        CloseHandle(mtx);
        g_ret = 1; g_err = 0;
        ROW("null_prev=%d ovf=%d/%lu/%d z=%d/%lu neg=%d/%lu unown=%d/%lu",
            r1 != 0, r2 != 0, (unsigned long)e2, prev == 0x5555,
            r3 != 0, (unsigned long)e3, r4 != 0, (unsigned long)e4, r5 != 0, (unsigned long)e5);
    }

    if (CASE("S121-LC-40.cs_spincount_highbyte_zero_and_rec")) {
        CRITICAL_SECTION cs;
        DWORD s0, s_hi, s_all, prev, s_after, e_ex;
        BOOL t1, ok_ex;
        LONG rec;
        InitializeCriticalSectionAndSpinCount(&cs, 0);
        s0 = (DWORD)cs.SpinCount;
        DeleteCriticalSection(&cs);
        InitializeCriticalSectionAndSpinCount(&cs, 0xFF000000u);
        s_hi = (DWORD)cs.SpinCount;
        DeleteCriticalSection(&cs);
        InitializeCriticalSectionAndSpinCount(&cs, 0xFFFFFFFFu);
        s_all = (DWORD)cs.SpinCount;
        prev = SetCriticalSectionSpinCount(&cs, 123);
        s_after = (DWORD)cs.SpinCount;
        EnterCriticalSection(&cs);
        EnterCriticalSection(&cs);
        t1 = TryEnterCriticalSection(&cs);
        rec = cs.RecursionCount;
        LeaveCriticalSection(&cs);
        LeaveCriticalSection(&cs);
        LeaveCriticalSection(&cs);
        DeleteCriticalSection(&cs);
        SetLastError(0);
        ok_ex = InitializeCriticalSectionEx(&cs, 0x01000000u, 0);
        e_ex = GetLastError();
        if (ok_ex) DeleteCriticalSection(&cs);
        g_ret = 1; g_err = 0;
        ROW("s0=%lX shi=%lX sall=%lX set=%lX/%lu try_rec=%d/%ld ex_hi=%d/%lu",
            (unsigned long)s0, (unsigned long)s_hi, (unsigned long)s_all,
            (unsigned long)prev, (unsigned long)s_after, t1 != 0, (long)rec,
            ok_ex != 0, (unsigned long)e_ex);
    }

    if (CASE("S121-LC-41.loader_trailing_dot_space_fwdslash")) {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        HMODULE g1, g2, g3, g4, g5, l1, l2, l3, l4;
        DWORD eg2, eg3, eg4, eg5, el1, el2, el3, el4;
        WCHAR sys[MAX_PATH], fwd[MAX_PATH + 32];
        size_t i;
        GetSystemDirectoryW(sys, MAX_PATH);
        _snwprintf(fwd, MAX_PATH + 32, L"%ls/kernel32.dll", sys);
        fwd[MAX_PATH + 31] = 0;
        for (i = 0; fwd[i]; i++) if (fwd[i] == L'\\') fwd[i] = L'/';
        g1 = GetModuleHandleW(L"kernel32");
        SetLastError(0); g2 = GetModuleHandleW(L"kernel32."); eg2 = GetLastError();
        SetLastError(0); g3 = GetModuleHandleW(L"kernel32.dll."); eg3 = GetLastError();
        SetLastError(0); g4 = GetModuleHandleW(L"kernel32.dll   "); eg4 = GetLastError();
        SetLastError(0); g5 = GetModuleHandleW(fwd); eg5 = GetLastError();
        SetLastError(0); l1 = LoadLibraryW(L"kernel32."); el1 = GetLastError(); if (l1) FreeLibrary(l1);
        SetLastError(0); l2 = LoadLibraryW(L"kernel32.dll."); el2 = GetLastError(); if (l2) FreeLibrary(l2);
        SetLastError(0); l3 = LoadLibraryW(L"kernel32.dll   "); el3 = GetLastError(); if (l3) FreeLibrary(l3);
        SetLastError(0); l4 = LoadLibraryW(fwd); el4 = GetLastError(); if (l4) FreeLibrary(l4);
        g_ret = 1; g_err = 0;
        ROW("gmh=%d/%d/%lu/%d/%lu/%d/%lu/%d/%lu ll=%d/%lu/%d/%lu/%d/%lu/%d/%lu",
            g1 == k32, g2 == k32, (unsigned long)eg2, g3 == k32, (unsigned long)eg3,
            g4 == k32, (unsigned long)eg4, g5 == k32, (unsigned long)eg5,
            l1 == k32, (unsigned long)el1, l2 == k32, (unsigned long)el2,
            l3 == k32, (unsigned long)el3, l4 == k32, (unsigned long)el4);
    }

    if (CASE("S121-LC-42.getprocaddress_weird_names_ordinals_seh")) {
        HMODULE ws2 = LoadLibraryW(L"ws2_32.dll");
        FARPROC p_ord = NULL, p_hash = NULL, p_emp = NULL, p_max = NULL;
        volatile FARPROC p_null = NULL, p_hi = NULL;
        DWORD e_hash = 0, e_emp = 0, e_max = 0;
        volatile DWORD e_null = 0, e_hi = 0, x_hi = 0;
        if (ws2) {
            p_ord = GetProcAddress(ws2, (LPCSTR)(ULONG_PTR)1);
            SetLastError(0); p_hash = GetProcAddress(ws2, "#1"); e_hash = GetLastError();
            g_exc = 0;
            TRY SetLastError(0); p_null = GetProcAddress(ws2, NULL); e_null = GetLastError(); CATCH
            g_exc = 0;
            SetLastError(0); p_emp = GetProcAddress(ws2, ""); e_emp = GetLastError();
            SetLastError(0); p_max = GetProcAddress(ws2, (LPCSTR)(ULONG_PTR)0xFFFFu); e_max = GetLastError();
            g_exc = 0;
            TRY SetLastError(0); p_hi = GetProcAddress(ws2, (LPCSTR)(ULONG_PTR)0x00010000u); e_hi = GetLastError(); CATCH
            x_hi = g_exc; g_exc = 0;
            FreeLibrary(ws2);
        }
        g_ret = 1; g_err = 0;
        ROW("ord1=%d hash=%d/%lu null=%d/%lu emp=%d/%lu maxo=%d/%lu hi=%d/%lu/%08lX",
            p_ord != NULL, p_hash != NULL, (unsigned long)e_hash,
            p_null != NULL, (unsigned long)e_null, p_emp != NULL, (unsigned long)e_emp,
            p_max != NULL, (unsigned long)e_max,
            p_hi != NULL, (unsigned long)e_hi, (unsigned long)x_hi);
    }

    if (CASE("S121-LC-43.getmodulefilename_trunc_and_zero")) {
        WCHAR full[512], bfit[512], b1[2], b5[6];
        DWORD len, r0, e0, r1, e1, r5, e5, r_sh, e_sh, r_ok, e_ok;
        char bok[16];
        len = GetModuleFileNameW(NULL, full, 512);
        SetLastError(0); r0 = GetModuleFileNameW((HMODULE)(ULONG_PTR)0x123456u, full, 0); e0 = GetLastError();
        b1[0] = L'X'; b1[1] = L'Y';
        SetLastError(0); r1 = GetModuleFileNameW(NULL, b1, 1); e1 = GetLastError();
        memset(b5, 0x55, sizeof b5);
        SetLastError(0); r5 = GetModuleFileNameW(NULL, b5, 5); e5 = GetLastError();
        SetLastError(SEED); r_sh = GetModuleFileNameW(NULL, bfit, len); e_sh = GetLastError();
        SetLastError(SEED); r_ok = GetModuleFileNameW(NULL, bfit, len + 1); e_ok = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("z=%lu/%lu s1=%lu/%d/%d/%lu s5=%lu/%d/%lu sh=%d/%lu ok=%d/%s",
            (unsigned long)r0, (unsigned long)e0,
            (unsigned long)r1, b1[0] == 0, b1[1] == L'Y', (unsigned long)e1,
            (unsigned long)r5, b5[4] == 0, (unsigned long)e5,
            r_sh == len, (unsigned long)e_sh, r_ok == len, fmt_err(e_ok, bok));
    }

    if (CASE("S121-LC-44.duplicatehandle_close_src_and_acc0")) {
        HANDLE e1 = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE e2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE h0 = NULL;
        DWORD fl = 0, err1, egi, err2, ese;
        BOOL ok1, gi, ok2, se;
        SetLastError(0);
        ok1 = DuplicateHandle(GetCurrentProcess(), e1, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
        err1 = GetLastError();
        SetLastError(0); gi = GetHandleInformation(e1, &fl); egi = GetLastError();
        if (gi) CloseHandle(e1);
        SetLastError(0);
        ok2 = DuplicateHandle(GetCurrentProcess(), e2, GetCurrentProcess(), &h0, 0, FALSE, 0);
        err2 = GetLastError();
        SetLastError(0); se = h0 ? SetEvent(h0) : FALSE; ese = GetLastError();
        if (h0) CloseHandle(h0);
        CloseHandle(e2);
        g_ret = 1; g_err = 0;
        ROW("close_null=%d/%lu/%d/%lu acc0=%d/%lu/%d/%lu",
            ok1 != 0, (unsigned long)err1, gi == 0, (unsigned long)egi,
            ok2 != 0, (unsigned long)err2, se != 0, (unsigned long)ese);
    }

    if (CASE("S121-LC-45.createthread_stack1_stillactive_suspend")) {
        HANDLE t1, t2;
        DWORD ec = 0, r0 = 99, s1 = 99, s2 = 99, r1 = 99, r2 = 99;
        LC45Sync sy;
        t1 = CreateThread(NULL, 1, lc45_exit259_fn, NULL, 0, NULL);
        if (t1) {
            WaitForSingleObject(t1, 5000);
            GetExitCodeThread(t1, &ec);
            CloseHandle(t1);
        }
        sy.started = CreateEventW(NULL, TRUE, FALSE, NULL);
        sy.go = CreateEventW(NULL, TRUE, FALSE, NULL);
        t2 = CreateThread(NULL, 0, lc45_wait_fn, &sy, 0, NULL);
        if (t2) {
            WaitForSingleObject(sy.started, 5000);
            r0 = ResumeThread(t2);
            s1 = SuspendThread(t2);
            s2 = SuspendThread(t2);
            r1 = ResumeThread(t2);
            r2 = ResumeThread(t2);
            SetEvent(sy.go);
            WaitForSingleObject(t2, 5000);
            CloseHandle(t2);
        }
        CloseHandle(sy.started);
        CloseHandle(sy.go);
        g_ret = 1; g_err = 0;
        ROW("stack1=%d/%d susp=%lu/%lu/%lu/%lu/%lu",
            t1 != NULL, ec == STILL_ACTIVE,
            (unsigned long)r0, (unsigned long)s1, (unsigned long)s2, (unsigned long)r1, (unsigned long)r2);
    }

    if (CASE("S121-LC-46.heapcreate_gt_destroy_proc_tls_bad")) {
        HANDLE h1, h2;
        DWORD e1, e_dp, e_t, e_ts;
        BOOL ok_dp, ok_ts;
        void *p, *v;
        int still_ok;
        SetLastError(0); h1 = HeapCreate(0, 8192, 4096); e1 = GetLastError();
        if (h1) HeapDestroy(h1);
        h2 = HeapCreate(0, 0, 0);
        if (h2) { p = HeapAlloc(h2, 0, 64); (void)p; HeapDestroy(h2); }
        SetLastError(0); ok_dp = HeapDestroy(GetProcessHeap()); e_dp = GetLastError();
        p = HeapAlloc(GetProcessHeap(), 0, 16);
        still_ok = (p != NULL);
        if (p) HeapFree(GetProcessHeap(), 0, p);
        SetLastError(0); v = TlsGetValue(0xFFFFFFFFu); e_t = GetLastError();
        SetLastError(0); ok_ts = TlsSetValue(0xFFFFFFFFu, (void *)(ULONG_PTR)1); e_ts = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("hc_gt=%d/%lu hd_proc=%d/%lu/%d tls_bad=%d/%lu/%d/%lu",
            h1 != NULL, (unsigned long)e1, ok_dp != 0, (unsigned long)e_dp, still_ok,
            v == NULL, (unsigned long)e_t, ok_ts != 0, (unsigned long)e_ts);
    }
}

/* ==========================================================================
 * GROUP 4: lc_net (S121-LC-47 .. S121-LC-56)
 * ========================================================================== */
static void grp_lc_net(int arg)
{
    (void)arg;
    wsa_ensure();

    if (CASE("S121-LC-47.getsockname_pre_bind_and_double_bind")) {
        SOCKET st = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        SOCKET su = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in sa;
        int sl = sizeof sa;
        int rt0, et0, ru0, eu0, rb2, eb2, pt = 0, pu = 0;
        rt0 = getsockname(st, (struct sockaddr *)&sa, &sl); et0 = WSAGetLastError();
        sl = sizeof sa;
        ru0 = getsockname(su, (struct sockaddr *)&sa, &sl); eu0 = WSAGetLastError();
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_ANY);
        sa.sin_port = 0;
        bind(st, (struct sockaddr *)&sa, sizeof sa);
        sl = sizeof sa; if (getsockname(st, (struct sockaddr *)&sa, &sl) == 0) pt = ntohs(sa.sin_port);
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_ANY);
        sa.sin_port = 0;
        bind(su, (struct sockaddr *)&sa, sizeof sa);
        sl = sizeof sa; if (getsockname(su, (struct sockaddr *)&sa, &sl) == 0) pu = ntohs(sa.sin_port);
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_ANY);
        sa.sin_port = 0;
        rb2 = bind(st, (struct sockaddr *)&sa, sizeof sa); eb2 = WSAGetLastError();
        closesocket(st);
        closesocket(su);
        g_ret = 1; g_err = 0;
        ROW("tcp_pre=%d/%d udp_pre=%d/%d bound=%d/%d dbl_bind=%d/%d",
            rt0, et0, ru0, eu0, pt > 0, pu > 0, rb2, eb2);
    }

    if (CASE("S121-LC-48.send_recv_zero_and_neg_len")) {
        SOCKET lis = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        SOCKET a = INVALID_SOCKET;
        SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in lsa, usa;
        int sl = sizeof lsa;
        DWORD rto = 50;
        char buf[8];
        int s0 = -9, es0 = 0, sb = -9, sn = -9, esn = 0;
        int r0 = -9, er0 = 0, rn = -9, ern = 0;
        int stn = -9, estn = 0, rfn = -9, erfn = 0;
        memset(&lsa, 0, sizeof lsa);
        lsa.sin_family = AF_INET;
        lsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        lsa.sin_port = 0;
        bind(lis, (struct sockaddr *)&lsa, sizeof lsa);
        getsockname(lis, (struct sockaddr *)&lsa, &sl);
        listen(lis, 2);
        if (connect(c, (struct sockaddr *)&lsa, sizeof lsa) == 0)
            a = accept(lis, NULL, NULL);
        if (a != INVALID_SOCKET) {
            setsockopt(a, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);
            WSASetLastError(0); s0 = send(c, NULL, 0, 0); es0 = WSAGetLastError();
            sb = send(c, (const char *)(ULONG_PTR)0x1234, 0, 0);
            WSASetLastError(0); sn = send(c, "A", -1, 0); esn = WSAGetLastError();
            send(c, "X", 1, 0);
            Sleep(5);
            WSASetLastError(0); r0 = recv(a, NULL, 0, 0); er0 = WSAGetLastError();
            WSASetLastError(0); rn = recv(a, buf, -1, 0); ern = WSAGetLastError();
            closesocket(a);
        }
        closesocket(c);
        closesocket(lis);
        memset(&usa, 0, sizeof usa);
        usa.sin_family = AF_INET;
        usa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        usa.sin_port = 0;
        bind(u, (struct sockaddr *)&usa, sizeof usa);
        sl = sizeof usa; getsockname(u, (struct sockaddr *)&usa, &sl);
        setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);
        WSASetLastError(0); stn = sendto(u, "A", -1, 0, (struct sockaddr *)&usa, sizeof usa); estn = WSAGetLastError();
        /* queue 1 byte to self so a buggy len=-1 -> 0 clamp never blocks */
        sendto(u, "Y", 1, 0, (struct sockaddr *)&usa, sizeof usa);
        Sleep(5);
        WSASetLastError(0); rfn = recvfrom(u, buf, -1, 0, NULL, NULL); erfn = WSAGetLastError();
        closesocket(u);
        g_ret = 1; g_err = 0;
        ROW("s0=%d/%d sb=%d s_neg=%d/%d r0=%d/%d r_neg=%d/%d st_neg=%d/%d rf_neg=%d/%d",
            s0, es0, sb, sn, esn, r0, er0, rn, ern, stn, estn, rfn, erfn);
    }

    if (CASE("S121-LC-49.setsockopt_sloppy_optlen_and_udp_linger")) {
        SOCKET t = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        DWORD tv2[2] = { 250, 999 }, got_ms = 0, d = 500;
        int gl = sizeof got_ms;
        WORD w2 = 100;
        char b1 = 1;
        struct linger lg;
        int r_tv8, r_tv2, e_tv2, r_neg, e_neg, r_b1, r_b0, r_ul, e_ul;
        r_tv8 = setsockopt(t, SOL_SOCKET, SO_RCVTIMEO, (const char *)tv2, 8);
        getsockopt(t, SOL_SOCKET, SO_RCVTIMEO, (char *)&got_ms, &gl);
        r_tv2 = setsockopt(t, SOL_SOCKET, SO_RCVTIMEO, (const char *)&w2, 2); e_tv2 = WSAGetLastError();
        r_neg = setsockopt(t, SOL_SOCKET, SO_RCVTIMEO, (const char *)&d, -1); e_neg = WSAGetLastError();
        r_b1 = setsockopt(t, SOL_SOCKET, SO_REUSEADDR, &b1, 1);
        r_b0 = setsockopt(t, SOL_SOCKET, SO_REUSEADDR, &b1, 0);
        lg.l_onoff = 1; lg.l_linger = 2;
        r_ul = setsockopt(u, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof lg); e_ul = WSAGetLastError();
        closesocket(t);
        closesocket(u);
        g_ret = 1; g_err = 0;
        ROW("tv8=%d/%lu tv2=%d/%d neg=%d/%d b1=%d b0=%d udp_lg=%d/%d",
            r_tv8, (unsigned long)got_ms, r_tv2, e_tv2, r_neg, e_neg, r_b1, r_b0, r_ul, e_ul);
    }

    if (CASE("S121-LC-50.ioctlsocket_fionread_states_and_udp0")) {
        SOCKET t = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in sa;
        int sl = sizeof sa;
        u_long nt = 99, nl = 99, nu = 99, nu0 = 99, nc = 99;
        int rt, rl, ru, ru0, rc, ec;
        rt = ioctlsocket(t, FIONREAD, &nt);
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sa.sin_port = 0;
        bind(t, (struct sockaddr *)&sa, sizeof sa);
        listen(t, 2);
        rl = ioctlsocket(t, FIONREAD, &nl);
        ru = ioctlsocket(u, FIONREAD, &nu);
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sa.sin_port = 0;
        bind(u, (struct sockaddr *)&sa, sizeof sa);
        getsockname(u, (struct sockaddr *)&sa, &sl);
        sendto(u, "", 0, 0, (struct sockaddr *)&sa, sizeof sa);
        Sleep(10);
        ru0 = ioctlsocket(u, FIONREAD, &nu0);
        closesocket(t);
        rc = ioctlsocket(t, FIONREAD, &nc); ec = WSAGetLastError();
        closesocket(u);
        g_ret = 1; g_err = 0;
        ROW("tcp_un=%d/%lu tcp_lis=%d/%lu udp_un=%d/%lu udp_z=%d/%lu closed=%d/%d",
            rt, (unsigned long)nt, rl, (unsigned long)nl, ru, (unsigned long)nu,
            ru0, (unsigned long)nu0, rc, ec);
    }

    if (CASE("S121-LC-51.inet_addr_legacy_parsing_seh")) {
        ULONG lo = htonl(0x7F000001u);
        int p1 = (inet_addr("2130706433") == lo);
        int p2 = (inet_addr("127.1") == lo);
        int p3 = (inet_addr("127.0.1") == lo);
        int hx = (inet_addr("0x7f000001") == lo);
        int oc = (inet_addr("0177.0.0.1") == lo);
        int sp = (inet_addr(" ") == 0);
        int tr_ok = (inet_addr("127.0.0.1  ") == lo);
        int ld = (inet_addr(" 127.0.0.1") == INADDR_NONE);
        int em = (inet_addr("") == INADDR_NONE);
        volatile ULONG an = 0;
        volatile int en = 0;
        volatile DWORD xn = 0;
        g_exc = 0;
        TRY WSASetLastError(0); an = inet_addr(NULL); en = WSAGetLastError(); CATCH
        xn = g_exc; g_exc = 0;
        g_ret = 1; g_err = 0;
        ROW("p1=%d p2=%d p3=%d hx=%d oc=%d sp=%d tr=%d ld=%d em=%d null=%d/%d/%08lX",
            p1, p2, p3, hx, oc, sp, tr_ok, ld, em, an == INADDR_NONE, en, (unsigned long)xn);
    }

    if (CASE("S121-LC-52.namedpipe_buf0_peek_allnull_waitmiss")) {
        WCHAR nm[128];
        HANDLE h0, hs, hc, ar = NULL, aw = NULL;
        DWORD e0, av = 0, nw = 0, nr = 0, e4 = 0, ewn = 0;
        BOOL pk1 = 0, pk2 = 0, pk3 = 0, pk4 = 0, pka = 0, wn = 0;
        char buf[8];
        make_temp_pipe(nm, 128, 52);
        SetLastError(0); h0 = CreateNamedPipeW(nm, PIPE_ACCESS_DUPLEX, 0, 0, 0, 0, 0, NULL); e0 = GetLastError();
        if (h0 != INVALID_HANDLE_VALUE) CloseHandle(h0);
        hs = CreateNamedPipeW(nm, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, 0, 0, 0, NULL);
        hc = CreateFileW(nm, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (hs != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE) {
            pk1 = PeekNamedPipe(hs, NULL, 0, NULL, NULL, NULL);
            WriteFile(hc, "HI", 2, &nw, NULL);
            pk2 = PeekNamedPipe(hs, NULL, 0, NULL, NULL, NULL);
            pk3 = PeekNamedPipe(hs, NULL, 0, NULL, &av, NULL);
            CloseHandle(hc); hc = INVALID_HANDLE_VALUE;
            ReadFile(hs, buf, 2, &nr, NULL);
            SetLastError(0); pk4 = PeekNamedPipe(hs, NULL, 0, NULL, NULL, NULL); e4 = GetLastError();
        }
        if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
        if (CreatePipe(&ar, &aw, NULL, 0)) {
            pka = PeekNamedPipe(ar, NULL, 0, NULL, NULL, NULL);
            CloseHandle(ar); CloseHandle(aw);
        }
        SetLastError(0); wn = WaitNamedPipeW(L"\\\\.\\pipe\\S121_NO_SUCH_PIPE_XYZ_52", 10); ewn = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("m0=%d/%lu pk=%d/%d/%d/%lu brk=%d/%lu anon=%d wait_miss=%d/%lu",
            h0 == INVALID_HANDLE_VALUE, (unsigned long)e0,
            pk1 != 0, pk2 != 0, pk3 != 0, (unsigned long)av,
            pk4 != 0, (unsigned long)e4, pka != 0, wn != 0, (unsigned long)ewn);
    }

    if (CASE("S121-LC-53.cryptgenrandom_bcrypthash_zero_flags")) {
        HCRYPTPROV hp = 0;
        BOOL c1 = 0, c2 = 0;
        DWORD ec1 = SEED, ec2 = 0;
        char bc1[16];
        HMODULE bm = LoadLibraryW(L"bcrypt.dll");
        typedef LONG (WINAPI *p_open)(void **, LPCWSTR, LPCWSTR, ULONG);
        typedef LONG (WINAPI *p_close)(void *, ULONG);
        typedef LONG (WINAPI *p_crh)(void *, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);
        typedef LONG (WINAPI *p_hd)(void *, BYTE *, ULONG, ULONG);
        typedef LONG (WINAPI *p_fin)(void *, BYTE *, ULONG, ULONG);
        typedef LONG (WINAPI *p_des)(void *);
        p_open f_open = bm ? (p_open)GET(bm, "BCryptOpenAlgorithmProvider") : NULL;
        p_close f_close = bm ? (p_close)GET(bm, "BCryptCloseAlgorithmProvider") : NULL;
        p_crh f_crh = bm ? (p_crh)GET(bm, "BCryptCreateHash") : NULL;
        p_hd f_hd = bm ? (p_hd)GET(bm, "BCryptHashData") : NULL;
        p_fin f_fin = bm ? (p_fin)GET(bm, "BCryptFinishHash") : NULL;
        p_des f_des = bm ? (p_des)GET(bm, "BCryptDestroyHash") : NULL;
        LONG st1 = -1, st2 = -1, st3 = -1;
        int sha_ok = 0;
        if (CryptAcquireContextW(&hp, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
            SetLastError(SEED); c1 = CryptGenRandom(hp, 0, NULL); ec1 = GetLastError();
            SetLastError(0); c2 = CryptGenRandom(hp, 0, (BYTE *)(ULONG_PTR)0x1234); ec2 = GetLastError();
            CryptReleaseContext(hp, 0);
        }
        if (f_open && f_close && f_crh && f_hd && f_fin && f_des) {
            void *ha = NULL, *hh = NULL;
            BYTE b0[4] = { 0 }, dig[32] = { 0 };
            if (f_open(&ha, L"SHA256", NULL, 0) == 0 && f_crh(ha, &hh, NULL, 0, NULL, 0, 0) == 0) {
                st1 = f_hd(hh, NULL, 0, 0);
                st2 = f_hd(hh, (BYTE *)(ULONG_PTR)0x1234, 0, 0);
                st3 = f_hd(hh, b0, 0, 1);
                if (f_fin(hh, dig, 32, 0) == 0)
                    sha_ok = (dig[0] == 0xe3 && dig[1] == 0xb0 && dig[2] == 0xc4 && dig[3] == 0x42);
                f_des(hh);
            }
            if (ha) f_close(ha, 0);
        }
        if (bm) FreeLibrary(bm);
        g_ret = 1; g_err = 0;
        ROW("cgr0=%d/%s cgr_bad=%d/%lu bhd0=%08lX bhd_bad=%08lX bhd_fl=%08lX sha=%d",
            c1 != 0, fmt_err(ec1, bc1), c2 != 0, (unsigned long)ec2,
            (unsigned long)st1, (unsigned long)st2, (unsigned long)st3, sha_ok);
    }

    if (CASE("S121-LC-54.cryptstringtobinary_leniency")) {
        BYTE out[32];
        DWORD cb1 = 32, cb2 = 32, cb3 = 32, cb4 = 32, cb5 = 32, skip4 = 99, fl4 = 99;
        BOOL ok1, ok2, ok3, ok4, ok5;
        int h1, h2, hex_ok;
        ok1 = CryptStringToBinaryA(" SGVs \t\r\n bG8= ", 0, CRYPT_STRING_BASE64, out, &cb1, NULL, NULL);
        h1 = (ok1 && cb1 == 5 && memcmp(out, "Hello", 5) == 0);
        ok2 = CryptStringToBinaryA("SGVsbG8", 0, CRYPT_STRING_BASE64, out, &cb2, NULL, NULL);
        h2 = (ok2 && cb2 == 5 && memcmp(out, "Hello", 5) == 0);
        ok3 = CryptStringToBinaryA("SGVsbG8=!!!", 0, CRYPT_STRING_BASE64, out, &cb3, NULL, NULL);
        ok4 = CryptStringToBinaryA("JUNK-----BEGIN CERT-----\r\nSGVsbG8=\r\n-----END CERT-----", 0,
                                   CRYPT_STRING_BASE64_ANY, out, &cb4, &skip4, &fl4);
        ok5 = CryptStringToBinaryA("de-ad, be ef", 0, CRYPT_STRING_HEX, out, &cb5, NULL, NULL);
        hex_ok = (ok5 && cb5 == 4 && out[0] == 0xDE && out[1] == 0xAD && out[2] == 0xBE && out[3] == 0xEF);
        g_ret = 1; g_err = 0;
        ROW("ws=%d/%lu/%d unpad=%d/%lu/%d junk=%d/%lu pem=%d/%lu/%lu/%lu hex=%d/%lu/%d",
            ok1 != 0, (unsigned long)cb1, h1, ok2 != 0, (unsigned long)cb2, h2,
            ok3 != 0, (unsigned long)cb3,
            ok4 != 0, (unsigned long)skip4, (unsigned long)fl4, (unsigned long)cb4,
            ok5 != 0, (unsigned long)cb5, hex_ok);
    }

    if (CASE("S121-LC-55.isvalidsid_equalsid_null_malformed_seh")) {
        typedef BOOL (WINAPI *p_css)(LPCWSTR, PSID *);
        p_css fn_css = (p_css)GET(GetModuleHandleW(L"advapi32.dll"), "ConvertStringSidToSidW");
        PSID valid = NULL;
        BYTE bad[8 + 4 * 16] = { 1, 16, 0, 0, 0, 0, 0, 5 };
        BYTE rev2[12] = { 2, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
        volatile BOOL v1 = 0, eq1 = 0, eq2 = 0;
        BOOL v2, v3;
        volatile DWORD e1 = SEED, e2 = SEED, e3 = SEED, x1 = 0, x2 = 0, x3 = 0;
        DWORD e4, e5;
        char b1[16], b2[16], b3[16], b4[16], b5[16];
        if (fn_css) fn_css(L"S-1-5-18", &valid);
        g_exc = 0; TRY SetLastError(SEED); v1 = IsValidSid(NULL); e1 = GetLastError(); CATCH x1 = g_exc;
        g_exc = 0; TRY SetLastError(SEED); eq1 = EqualSid(NULL, valid); e2 = GetLastError(); CATCH x2 = g_exc;
        g_exc = 0; TRY SetLastError(SEED); eq2 = EqualSid(NULL, NULL); e3 = GetLastError(); CATCH x3 = g_exc;
        g_exc = 0;
        SetLastError(SEED); v2 = IsValidSid((PSID)bad); e4 = GetLastError();
        SetLastError(SEED); v3 = IsValidSid((PSID)rev2); e5 = GetLastError();
        if (valid) LocalFree(valid);
        g_ret = 1; g_err = 0;
        ROW("inv_null=%d/%s/%08lX eq_nv=%d/%s/%08lX eq_nn=%d/%s/%08lX cnt16=%d/%s rev2=%d/%s",
            v1 != 0, fmt_err(e1, b1), (unsigned long)x1,
            eq1 != 0, fmt_err(e2, b2), (unsigned long)x2,
            eq2 != 0, fmt_err(e3, b3), (unsigned long)x3,
            v2 != 0, fmt_err(e4, b4), v3 != 0, fmt_err(e5, b5));
    }

    if (CASE("S121-LC-56.convertstringsid_case_hex_sub16_trail")) {
        typedef BOOL (WINAPI *p_css)(LPCWSTR, PSID *);
        p_css fn_css = (p_css)GET(GetModuleHandleW(L"advapi32.dll"), "ConvertStringSidToSidW");
        PSID sys = NULL, ba = NULL, s1 = NULL, s2 = NULL, s3 = NULL, s4 = NULL, s5 = NULL, s6 = NULL, s7 = NULL;
        BOOL ok1 = 0, ok2 = 0, ok3 = 0, ok4 = 0, ok5 = 0, ok6 = 0, ok7 = 0;
        int m1 = 0, m2 = 0, m4 = 0, m5 = 0, iv6 = -1;
        DWORD e7 = 0;
        if (fn_css) {
            fn_css(L"S-1-5-18", &sys);
            fn_css(L"S-1-5-32-544", &ba);
            ok1 = fn_css(L"s-1-5-18", &s1); if (ok1 && s1 && sys) m1 = EqualSid(s1, sys) != 0;
            ok2 = fn_css(L"ba", &s2); if (ok2 && s2 && ba) m2 = EqualSid(s2, ba) != 0;
            ok3 = fn_css(L"wd", &s3);
            ok4 = fn_css(L"S-1-0x5-0x12", &s4); if (ok4 && s4 && sys) m4 = EqualSid(s4, sys) != 0;
            ok5 = fn_css(L"S-1-5-0018", &s5); if (ok5 && s5 && sys) m5 = EqualSid(s5, sys) != 0;
            ok6 = fn_css(L"S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16", &s6);
            if (ok6 && s6) iv6 = IsValidSid(s6) != 0;
            SetLastError(0); ok7 = fn_css(L"S-1-5-18 ", &s7); e7 = GetLastError();
        }
        if (sys) LocalFree(sys);
        if (ba) LocalFree(ba);
        if (s1) LocalFree(s1);
        if (s2) LocalFree(s2);
        if (s3) LocalFree(s3);
        if (s4) LocalFree(s4);
        if (s5) LocalFree(s5);
        if (s6) LocalFree(s6);
        if (s7) LocalFree(s7);
        g_ret = 1; g_err = 0;
        ROW("lc=%d/%d ba=%d/%d wd=%d hex=%d/%d lz=%d/%d sub16=%d/%d trsp=%d/%lu",
            ok1 != 0, m1, ok2 != 0, m2, ok3 != 0, ok4 != 0, m4, ok5 != 0, m5,
            ok6 != 0, iv6, ok7 != 0, (unsigned long)e7);
    }
}

/* ==========================================================================
 * GROUP 5: lu_u32 (S121-LU-01 .. S121-LU-20)
 * ========================================================================== */
static int g_lu01_x, g_lu01_y, g_lu01_cx, g_lu01_cy;
static LRESULT CALLBACK lu01_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NCCREATE) {
        const CREATESTRUCTW *cs = (const CREATESTRUCTW *)l;
        g_lu01_x = cs->x; g_lu01_y = cs->y; g_lu01_cx = cs->cx; g_lu01_cy = cs->cy;
    }
    return DefWindowProcW(h, m, w, l);
}

static UINT g_lu10_rmsg;
static int g_lu10_cnt_reg, g_lu10_cnt_usr;
static LRESULT CALLBACK lu10_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == g_lu10_rmsg) { g_lu10_cnt_reg++; return 42; }
    if (m == WM_USER + 1) { g_lu10_cnt_usr++; return 42; }
    return DefWindowProcW(h, m, w, l);
}

static int g_lu11_ran, g_lu11_args;
static void CALLBACK lu11_timer_cb(HWND h, UINT m, UINT_PTR id, DWORD t)
{
    g_lu11_ran++;
    if (h == NULL && m == WM_TIMER && id == 77 && t == 1234) g_lu11_args = 1;
}

static void grp_lu_u32(int arg)
{
    HINSTANCE hinst = GetModuleHandleW(NULL);
    (void)arg;

    if (CASE("S121-LU-01.u32_create_cw_usedefault_neg_dims")) {
        WNDCLASSW wc;
        HWND hp, hpar, hch, hneg, hmix;
        RECT rc;
        int pop_x = 0, pop_w = 0, pop_rw = 0, pop_rh = 0;
        int ch_x = 0, ch_w = 0, ch_rw = 0, ch_rh = 0;
        int neg_rw = 0, neg_rh = 0, mix_yd = 0, mix_cyd = 0, mix_rw = 0, mix_rh = 0;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = lu01_proc;
        wc.hInstance = hinst;
        wc.lpszClassName = L"S121_LU01_Cls";
        RegisterClassW(&wc);

        g_lu01_x = g_lu01_y = g_lu01_cx = g_lu01_cy = -777;
        hp = CreateWindowExW(0, L"S121_LU01_Cls", L"", WS_POPUP,
                             CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
                             NULL, NULL, hinst, NULL);
        pop_x = (g_lu01_x == (int)CW_USEDEFAULT) ? -1 : g_lu01_x;
        pop_w = (g_lu01_cx == (int)CW_USEDEFAULT) ? -1 : g_lu01_cx;
        if (hp) { GetWindowRect(hp, &rc); pop_rw = rc.right - rc.left; pop_rh = rc.bottom - rc.top; }

        hpar = CreateWindowExW(0, L"S121_LU01_Cls", L"", WS_POPUP, 0, 0, 200, 200, NULL, NULL, hinst, NULL);
        g_lu01_x = g_lu01_y = g_lu01_cx = g_lu01_cy = -777;
        hch = CreateWindowExW(0, L"S121_LU01_Cls", L"", WS_CHILD,
                              CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
                              hpar, NULL, hinst, NULL);
        ch_x = (g_lu01_x == (int)CW_USEDEFAULT) ? -1 : g_lu01_x;
        ch_w = (g_lu01_cx == (int)CW_USEDEFAULT) ? -1 : g_lu01_cx;
        if (hch) { GetWindowRect(hch, &rc); ch_rw = rc.right - rc.left; ch_rh = rc.bottom - rc.top; }

        hneg = CreateWindowExW(0, L"S121_LU01_Cls", L"", WS_POPUP, 10, 20, -50, -30, NULL, NULL, hinst, NULL);
        if (hneg) { GetWindowRect(hneg, &rc); neg_rw = rc.right - rc.left; neg_rh = rc.bottom - rc.top; }

        g_lu01_x = g_lu01_y = g_lu01_cx = g_lu01_cy = -777;
        hmix = CreateWindowExW(0, L"S121_LU01_Cls", L"", WS_OVERLAPPED,
                               10, CW_USEDEFAULT, 200, CW_USEDEFAULT, NULL, NULL, hinst, NULL);
        mix_yd = (g_lu01_y == (int)CW_USEDEFAULT);
        mix_cyd = (g_lu01_cy == (int)CW_USEDEFAULT);
        if (hmix) { GetWindowRect(hmix, &rc); mix_rw = rc.right - rc.left; mix_rh = rc.bottom - rc.top; }

        if (hmix) DestroyWindow(hmix);
        if (hneg) DestroyWindow(hneg);
        if (hch) DestroyWindow(hch);
        if (hpar) DestroyWindow(hpar);
        if (hp) DestroyWindow(hp);
        UnregisterClassW(L"S121_LU01_Cls", hinst);
        g_ret = 1; g_err = 0;
        ROW("pop_cs=%d/%d pop_rc=%dx%d ch_cs=%d/%d ch_rc=%dx%d neg_rc=%dx%d mix_cs=%d/%d mix_rc=%dx%d",
            pop_x, pop_w, pop_rw, pop_rh, ch_x, ch_w, ch_rw, ch_rh,
            neg_rw, neg_rh, mix_yd, mix_cyd, mix_rw, mix_rh);
    }

    if (CASE("S121-LU-02.u32_create_null_hinst_title_atom")) {
        WNDCLASSW wc;
        ATOM a;
        HWND h1, h2;
        int ok1 = 0, hi_exe = 0, hi_null = 0, tlen = -1, ok2 = 0, cls_eq = 0;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = DefWindowProcW;
        wc.hInstance = hinst;
        wc.lpszClassName = L"S121_LU02_Cls";
        a = RegisterClassW(&wc);
        h1 = CreateWindowExW(0, L"S121_LU02_Cls", NULL, WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        if (h1) {
            LONG_PTR hi = GetWindowLongPtrW(h1, GWLP_HINSTANCE);
            ok1 = 1;
            hi_exe = (hi == (LONG_PTR)hinst);
            hi_null = (hi == 0);
            tlen = GetWindowTextLengthW(h1);
            DestroyWindow(h1);
        }
        h2 = a ? CreateWindowExW(0, (LPCWSTR)(ULONG_PTR)a, L"ok", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL) : NULL;
        if (h2) {
            WCHAR cn[64] = { 0 };
            ok2 = 1;
            GetClassNameW(h2, cn, 64);
            cls_eq = (wcscmp(cn, L"S121_LU02_Cls") == 0);
            DestroyWindow(h2);
        }
        UnregisterClassW(L"S121_LU02_Cls", hinst);
        g_ret = 1; g_err = 0;
        ROW("ok1=%d hi_exe=%d hi_null=%d tlen=%d ok2=%d cls_eq=%d",
            ok1, hi_exe, hi_null, tlen, ok2, cls_eq);
    }

    if (CASE("S121-LU-03.u32_windowtext_edge_counts")) {
        HWND h = CreateWindowExW(0, L"Static", L"Hello", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hinst, NULL);
        WCHAR buf[16];
        int r0, r1, rn, rnull, len_after;
        DWORD e0, e1, en, enull;
        WCHAR c0, c1, cn;
        BOOL st;
        char b0[16], b1[16], bn[16], bnl[16];
        buf[0] = L'X'; SetLastError(SEED); r0 = GetWindowTextW(h, buf, 0); e0 = GetLastError(); c0 = buf[0];
        buf[0] = L'X'; SetLastError(SEED); r1 = GetWindowTextW(h, buf, 1); e1 = GetLastError(); c1 = buf[0];
        buf[0] = L'X'; SetLastError(SEED); rn = GetWindowTextW(h, buf, -5); en = GetLastError(); cn = buf[0];
        SetLastError(SEED); rnull = GetWindowTextW(h, NULL, 10); enull = GetLastError();
        st = SetWindowTextW(h, NULL);
        len_after = GetWindowTextLengthW(h);
        DestroyWindow(h);
        g_ret = 1; g_err = 0;
        ROW("r0=%d/%s/%u r1=%d/%s/%u rn=%d/%s/%u rnull=%d/%s st=%d len=%d",
            r0, fmt_err(e0, b0), (unsigned)c0,
            r1, fmt_err(e1, b1), (unsigned)c1,
            rn, fmt_err(en, bn), (unsigned)cn,
            rnull, fmt_err(enull, bnl), st != 0, len_after);
    }

    if (CASE("S121-LU-04.u32_getclassname_trunc_aw_parity")) {
        HWND h = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hinst, NULL);
        WCHAR wb[8];
        char ab[8];
        int w0, w1, w2, wn, wnl, a0, a1, a2, an;
        DWORD ew0, ew1, ew2, ewn, ewnl, ea0, ea1, ea2, ean;
        WCHAR wc0, wc1;
        char ac0, ac1;
        char b0[16], b1[16], b2[16], b3[16], b4[16], b5[16], b6[16], b7[16], b8[16];
        wb[0] = L'Z'; SetLastError(SEED); w0 = GetClassNameW(h, wb, 0); ew0 = GetLastError(); wc0 = wb[0];
        wb[0] = L'Z'; SetLastError(SEED); w1 = GetClassNameW(h, wb, 1); ew1 = GetLastError(); wc1 = wb[0];
        wb[0] = L'Z'; wb[1] = L'Z'; wb[2] = L'Z'; SetLastError(SEED); w2 = GetClassNameW(h, wb, 2); ew2 = GetLastError();
        SetLastError(SEED); wn = GetClassNameW(h, wb, -1); ewn = GetLastError();
        SetLastError(SEED); wnl = GetClassNameW(h, NULL, 10); ewnl = GetLastError();
        ab[0] = 'Z'; SetLastError(SEED); a0 = GetClassNameA(h, ab, 0); ea0 = GetLastError(); ac0 = ab[0];
        ab[0] = 'Z'; SetLastError(SEED); a1 = GetClassNameA(h, ab, 1); ea1 = GetLastError(); ac1 = ab[0];
        ab[0] = 'Z'; ab[1] = 'Z'; ab[2] = 'Z'; SetLastError(SEED); a2 = GetClassNameA(h, ab, 2); ea2 = GetLastError();
        SetLastError(SEED); an = GetClassNameA(h, ab, -1); ean = GetLastError();
        DestroyWindow(h);
        g_ret = 1; g_err = 0;
        ROW("w0=%d/%s/%u w1=%d/%s/%u w2=%d/%s/%d wn=%d/%s wnl=%d/%s a0=%d/%s/%u a1=%d/%s/%u a2=%d/%s/%d an=%d/%s",
            w0, fmt_err(ew0, b0), (unsigned)wc0, w1, fmt_err(ew1, b1), (unsigned)wc1,
            w2, fmt_err(ew2, b2), (wb[0] == L'S' && wb[1] == 0),
            wn, fmt_err(ewn, b3), wnl, fmt_err(ewnl, b4),
            a0, fmt_err(ea0, b5), (unsigned)(unsigned char)ac0,
            a1, fmt_err(ea1, b6), (unsigned)(unsigned char)ac1,
            a2, fmt_err(ea2, b7), (ab[0] == 'S' && ab[1] == 0),
            an, fmt_err(ean, b8));
    }

    if (CASE("S121-LU-05.u32_swp_contradictory_and_child_topmost")) {
        HWND p = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, hinst, NULL);
        HWND c = CreateWindowExW(0, L"Static", L"", WS_CHILD | WS_VISIBLE, 5, 5, 20, 20, p, NULL, hinst, NULL);
        int vis_hid, vis_vis, nosz_w, nosz_h, moved, cw, ch, ex_top;
        BOOL r_ct;
        RECT rc, prc;
        SetWindowPos(p, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW | SWP_HIDEWINDOW);
        vis_hid = IsWindowVisible(p) != 0;
        ShowWindow(p, SW_SHOWNOACTIVATE);
        SetWindowPos(p, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW | SWP_HIDEWINDOW);
        vis_vis = IsWindowVisible(p) != 0;
        SetWindowPos(p, NULL, 10, 10, -99, -99, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        GetWindowRect(p, &rc);
        nosz_w = rc.right - rc.left; nosz_h = rc.bottom - rc.top;
        r_ct = SetWindowPos(c, HWND_TOPMOST, 15, 25, 40, 50, SWP_NOACTIVATE);
        GetWindowRect(p, &prc);
        GetWindowRect(c, &rc);
        moved = ((rc.left - prc.left) == 15 && (rc.top - prc.top) == 25);
        cw = rc.right - rc.left; ch = rc.bottom - rc.top;
        ex_top = (GetWindowLongW(c, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0;
        DestroyWindow(p);
        g_ret = 1; g_err = 0;
        ROW("both_hid=%d both_vis=%d nosz_kept=%dx%d chtop=%d/%d/%dx%d/%d",
            vis_hid, vis_vis, nosz_w, nosz_h, r_ct != 0, moved, cw, ch, ex_top);
    }

    if (CASE("S121-LU-06.u32_prop_atom_hash_and_case")) {
        HWND h = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hinst, NULL);
        HANDLE gh, ga, gci, gva, rrm;
        ATOM a;
        int gone;
        BOOL sn, se;
        SetPropW(h, (LPCWSTR)(ULONG_PTR)0x1234, (HANDLE)(ULONG_PTR)0x111);
        gh = GetPropW(h, L"#4660");
        ga = GetPropW(h, (LPCWSTR)(ULONG_PTR)0x1234);
        SetPropW(h, L"S121_MyProp", (HANDLE)(ULONG_PTR)0x222);
        a = GlobalFindAtomW(L"S121_MyProp");
        gci = GetPropW(h, L"s121_myprop");
        gva = a ? GetPropW(h, (LPCWSTR)(ULONG_PTR)a) : NULL;
        rrm = a ? RemovePropW(h, (LPCWSTR)(ULONG_PTR)a) : NULL;
        gone = (GetPropW(h, L"S121_MyProp") == NULL);
        RemovePropW(h, L"S121_MyProp");
        RemovePropW(h, (LPCWSTR)(ULONG_PTR)0x1234);
        sn = SetPropW(h, NULL, (HANDLE)(ULONG_PTR)1);
        se = SetPropW(h, L"", (HANDLE)(ULONG_PTR)1);
        DestroyWindow(h);
        g_ret = 1; g_err = 0;
        ROW("hash=%lX atom=%lX ci=%lX via_a=%lX rm_a=%lX/%d null=%d emp=%d",
            (unsigned long)(ULONG_PTR)gh, (unsigned long)(ULONG_PTR)ga,
            (unsigned long)(ULONG_PTR)gci, (unsigned long)(ULONG_PTR)gva,
            (unsigned long)(ULONG_PTR)rrm, gone, sn != 0, se != 0);
    }

    if (CASE("S121-LU-07.u32_winlong_desktop_and_bad_index")) {
        HWND h = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hinst, NULL);
        HWND desk = GetDesktopWindow();
        LONG_PTR v0, vbad, voob, vd, gd;
        DWORD e0, ebad, eoob, ed;
        char b0[16], b1[16], b2[16], b3[16];
        SetLastError(SEED); v0 = SetWindowLongPtrW(h, GWLP_USERDATA, 0x55); e0 = GetLastError();
        SetLastError(SEED); vbad = SetWindowLongPtrW(h, -99, 1); ebad = GetLastError();
        SetLastError(SEED); voob = SetWindowLongPtrW(h, 0, 1); eoob = GetLastError();
        SetLastError(SEED); vd = SetWindowLongPtrW(desk, GWLP_USERDATA, 1); ed = GetLastError();
        gd = GetWindowLongPtrW(desk, GWL_STYLE);
        DestroyWindow(h);
        g_ret = 1; g_err = 0;
        ROW("ud0=%lld/%s bad=%lld/%s oob=%lld/%s desk_set=%lld/%s desk_st_nz=%d",
            (long long)v0, fmt_err(e0, b0), (long long)vbad, fmt_err(ebad, b1),
            (long long)voob, fmt_err(eoob, b2), (long long)vd, fmt_err(ed, b3), gd != 0);
    }

    if (CASE("S121-LU-08.u32_null_hwnd_callwndproc_ancestor")) {
        HWND o = CreateWindowExW(0, L"Static", L"", WS_OVERLAPPED, 0, 0, 20, 20, NULL, NULL, hinst, NULL);
        HWND p = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 20, 20, o, NULL, hinst, NULL);
        HWND w = CreateWindowExW(0, L"Static", L"", WS_OVERLAPPED, 0, 0, 20, 20, o, NULL, hinst, NULL);
        LRESULT cw;
        DWORD ecw, enull;
        BOOL iw, iv, ie;
        HWND ro_w;
        char b1[16], b2[16];
        SetLastError(SEED); cw = CallWindowProcW(NULL, o, WM_NULL, 0, 0); ecw = GetLastError();
        SetLastError(SEED); iw = IsWindow(NULL); iv = IsWindowVisible(NULL); ie = IsWindowEnabled(NULL); enull = GetLastError();
        ro_w = GetAncestor(w, GA_ROOTOWNER);
        g_ret = 1; g_err = 0;
        ROW("cw=%lld/%s null=%d/%d/%d/%s pop=%d/%d/%d/%d ov_gp=%d ov_ro=%s",
            (long long)cw, fmt_err(ecw, b1), iw != 0, iv != 0, ie != 0, fmt_err(enull, b2),
            GetParent(p) == o, GetAncestor(p, GA_PARENT) == GetDesktopWindow(),
            GetAncestor(p, GA_ROOT) == p, GetAncestor(p, GA_ROOTOWNER) == o,
            GetParent(w) == o, ro_w == w ? "self" : (ro_w == o ? "owner" : "other"));
        DestroyWindow(w); DestroyWindow(p); DestroyWindow(o);
    }

    if (CASE("S121-LU-09.u32_timer_zero_id_elapse_kill")) {
        HWND h = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hinst, NULL);
        UINT_PTR id0, idn;
        MSG msg;
        int got = 0, i;
        WPARAM got_wp = 99;
        BOOL k1, k0, kmiss, kn;
        DWORD ek;
        char bk[16];
        id0 = SetTimer(h, 0, 0, NULL);
        for (i = 0; i < 30; i++) {
            if (PeekMessageW(&msg, h, WM_TIMER, WM_TIMER, PM_REMOVE)) {
                got = 1; got_wp = msg.wParam; break;
            }
            Sleep(5);
        }
        k1 = KillTimer(h, 1);
        k0 = KillTimer(h, 0);
        SetLastError(SEED); kmiss = KillTimer(h, 9999); ek = GetLastError();
        idn = SetTimer(NULL, 0, 0, NULL);
        kn = idn ? KillTimer(NULL, idn) : FALSE;
        DestroyWindow(h);
        g_ret = 1; g_err = 0;
        ROW("ret0=%lu got=%d wp=%lu k1=%d k0=%d kmiss=%d/%s null_id_nz=%d kn=%d",
            (unsigned long)id0, got, (unsigned long)got_wp,
            k1 != 0, k0 != 0, kmiss != 0, fmt_err(ek, bk), idn != 0, kn != 0);
    }

    if (CASE("S121-LU-10.u32_msg_broadcast_and_post_null")) {
        WNDCLASSW wc;
        HWND h;
        LRESULT r_reg, r_usr;
        BOOL p_ok, got_pm;
        MSG m;
        int got = 0;
        g_lu10_rmsg = RegisterWindowMessageW(L"S121_Bcast_Probe");
        g_lu10_cnt_reg = 0; g_lu10_cnt_usr = 0;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = lu10_proc;
        wc.hInstance = hinst;
        wc.lpszClassName = L"S121_LU10_Cls";
        RegisterClassW(&wc);
        h = CreateWindowExW(0, L"S121_LU10_Cls", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hinst, NULL);
        r_reg = SendMessageW(HWND_BROADCAST, g_lu10_rmsg, 7, 8);
        r_usr = SendMessageW(HWND_BROADCAST, WM_USER + 1, 7, 8);
        p_ok = PostMessageW(NULL, WM_APP + 7, 11, 22);
        memset(&m, 0, sizeof m);
        got_pm = PeekMessageW(&m, (HWND)(LONG_PTR)-1, WM_APP + 7, WM_APP + 7, PM_REMOVE);
        if (got_pm && m.hwnd == NULL && m.wParam == 11 && m.lParam == 22) got = 1;
        DestroyWindow(h);
        UnregisterClassW(L"S121_LU10_Cls", hinst);
        g_ret = 1; g_err = 0;
        ROW("breg=%lld/%d busr=%lld/%d pnull=%d/%d",
            (long long)r_reg, g_lu10_cnt_reg, (long long)r_usr, g_lu10_cnt_usr, p_ok != 0, got);
    }

    if (CASE("S121-LU-11.u32_peek_inverted_and_timer_cb")) {
        MSG m, tm;
        BOOL p_inv, p_zmax;
        LRESULT dr;
        g_lu11_ran = 0; g_lu11_args = 0;
        PostMessageW(NULL, WM_APP + 12, 0, 0);
        p_inv = PeekMessageW(&m, NULL, WM_APP + 20, WM_APP + 5, PM_NOREMOVE);
        p_zmax = PeekMessageW(&m, NULL, WM_APP + 10, 0, PM_NOREMOVE);
        PeekMessageW(&m, (HWND)(LONG_PTR)-1, WM_APP + 12, WM_APP + 12, PM_REMOVE);
        memset(&tm, 0, sizeof tm);
        tm.hwnd = NULL; tm.message = WM_TIMER; tm.wParam = 77;
        tm.lParam = (LPARAM)lu11_timer_cb; tm.time = 1234;
        dr = DispatchMessageW(&tm);
        g_ret = 1; g_err = 0;
        ROW("inv=%d zmax=%d cb_ran=%d cb_args=%d dr=%lld",
            p_inv != 0, p_zmax != 0, g_lu11_ran, g_lu11_args, (long long)dr);
    }

    if (CASE("S121-LU-12.u32_edit_em_setsel_weird_ranges")) {
        HWND p = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 100, 40, NULL, NULL, hinst, NULL);
        HWND ed = CreateWindowExW(0, L"Edit", L"0123456789", WS_CHILD, 0, 0, 80, 20, p, NULL, hinst, NULL);
        LRESULT r1, r2, r3, r4;
        DWORD lo1 = 99, hi1 = 99, lo2 = 99, hi2 = 99, lo3 = 99, hi3 = 99, lo4 = 99, hi4 = 99;
        r1 = SendMessageW(ed, EM_SETSEL, 0, (LPARAM)-1); SendMessageW(ed, EM_GETSEL, (WPARAM)&lo1, (LPARAM)&hi1);
        r2 = SendMessageW(ed, EM_SETSEL, 5, 2); SendMessageW(ed, EM_GETSEL, (WPARAM)&lo2, (LPARAM)&hi2);
        r3 = SendMessageW(ed, EM_SETSEL, (WPARAM)-1, 0); SendMessageW(ed, EM_GETSEL, (WPARAM)&lo3, (LPARAM)&hi3);
        r4 = SendMessageW(ed, EM_SETSEL, (WPARAM)-5, 999); SendMessageW(ed, EM_GETSEL, (WPARAM)&lo4, (LPARAM)&hi4);
        DestroyWindow(p);
        g_ret = 1; g_err = 0;
        ROW("all=%lld/%lu..%lu rev=%lld/%lu..%lu desel=%lld/%lu..%lu neg=%lld/%lu..%lu",
            (long long)r1, (unsigned long)lo1, (unsigned long)hi1,
            (long long)r2, (unsigned long)lo2, (unsigned long)hi2,
            (long long)r3, (unsigned long)lo3, (unsigned long)hi3,
            (long long)r4, (unsigned long)lo4, (unsigned long)hi4);
    }

    if (CASE("S121-LU-13.u32_listbox_combo_null_cursel")) {
        HWND p = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 120, 120, NULL, NULL, hinst, NULL);
        HWND lb = CreateWindowExW(0, L"ListBox", L"", WS_CHILD, 0, 0, 100, 60, p, NULL, hinst, NULL);
        HWND cb = CreateWindowExW(0, L"ComboBox", L"", WS_CHILD | CBS_DROPDOWNLIST, 0, 60, 100, 60, p, NULL, hinst, NULL);
        LRESULT la_null, la_ok, lb_oob, lb_after_oob, lb_clr, lb_after_clr, ca_null, ca_ok, cb_clr, cb_after_clr;
        la_null = SendMessageW(lb, LB_ADDSTRING, 0, 0);
        la_ok = SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"A");
        SendMessageW(lb, LB_SETCURSEL, (WPARAM)la_ok, 0);
        lb_oob = SendMessageW(lb, LB_SETCURSEL, 99, 0);
        lb_after_oob = SendMessageW(lb, LB_GETCURSEL, 0, 0);
        lb_clr = SendMessageW(lb, LB_SETCURSEL, (WPARAM)-1, 0);
        lb_after_clr = SendMessageW(lb, LB_GETCURSEL, 0, 0);
        ca_null = SendMessageW(cb, CB_ADDSTRING, 0, 0);
        ca_ok = SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"B");
        SendMessageW(cb, CB_SETCURSEL, (WPARAM)ca_ok, 0);
        cb_clr = SendMessageW(cb, CB_SETCURSEL, (WPARAM)-1, 0);
        cb_after_clr = SendMessageW(cb, CB_GETCURSEL, 0, 0);
        DestroyWindow(p);
        g_ret = 1; g_err = 0;
        ROW("lb_null=%lld lb_oob=%lld/%d lb_clr=%lld/%lld cb_null=%lld cb_clr=%lld/%lld",
            (long long)la_null, (long long)lb_oob, lb_after_oob == la_ok,
            (long long)lb_clr, (long long)lb_after_clr,
            (long long)ca_null, (long long)cb_clr, (long long)cb_after_clr);
    }

    if (CASE("S121-LU-14.u32_button_bm_setcheck_clamp")) {
        HWND p = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, hinst, NULL);
        HWND bp = CreateWindowExW(0, L"Button", L"P", WS_CHILD | BS_PUSHBUTTON, 0, 0, 50, 20, p, NULL, hinst, NULL);
        HWND bc = CreateWindowExW(0, L"Button", L"C", WS_CHILD | BS_CHECKBOX, 0, 20, 50, 20, p, NULL, hinst, NULL);
        HWND b3 = CreateWindowExW(0, L"Button", L"3", WS_CHILD | BS_3STATE, 0, 40, 50, 20, p, NULL, hinst, NULL);
        LRESULT gp, gc2, gc99, g3;
        SendMessageW(bp, BM_SETCHECK, 1, 0); gp = SendMessageW(bp, BM_GETCHECK, 0, 0);
        SendMessageW(bc, BM_SETCHECK, 2, 0); gc2 = SendMessageW(bc, BM_GETCHECK, 0, 0);
        SendMessageW(bc, BM_SETCHECK, 99, 0); gc99 = SendMessageW(bc, BM_GETCHECK, 0, 0);
        SendMessageW(b3, BM_SETCHECK, 99, 0); g3 = SendMessageW(b3, BM_GETCHECK, 0, 0);
        DestroyWindow(p);
        g_ret = 1; g_err = 0;
        ROW("push=%lld chk2=%lld chk99=%lld st3=%lld",
            (long long)gp, (long long)gc2, (long long)gc99, (long long)g3);
    }

    if (CASE("S121-LU-15.u32_getdlgitemint_leniency")) {
        HWND p = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 100, 40, NULL, NULL, hinst, NULL);
        HWND ed = CreateWindowExW(0, L"Edit", L"", WS_CHILD, 0, 0, 80, 20, p, (HMENU)(ULONG_PTR)100, hinst, NULL);
        BOOL ok1, ok2, ok3, ok4, ok5, ok6, ok7s, ok7u, ok8;
        UINT v1, v2, v3, v4, v5, v6, v7s, v7u, v8;
        DWORD miss_e;
        (void)ed;
        SetDlgItemTextW(p, 100, L"  42"); ok1 = -1; v1 = GetDlgItemInt(p, 100, &ok1, TRUE);
        SetDlgItemTextW(p, 100, L"+42"); ok2 = -1; v2 = GetDlgItemInt(p, 100, &ok2, TRUE);
        SetDlgItemTextW(p, 100, L"+42"); ok3 = -1; v3 = GetDlgItemInt(p, 100, &ok3, FALSE);
        SetDlgItemTextW(p, 100, L" 42 "); ok4 = -1; v4 = GetDlgItemInt(p, 100, &ok4, TRUE);
        SetDlgItemTextW(p, 100, L"42abc"); ok5 = -1; v5 = GetDlgItemInt(p, 100, &ok5, TRUE);
        SetDlgItemTextW(p, 100, L"-42"); ok6 = -1; v6 = GetDlgItemInt(p, 100, &ok6, FALSE);
        SetDlgItemTextW(p, 100, L"2147483648"); ok7s = -1; v7s = GetDlgItemInt(p, 100, &ok7s, TRUE);
        ok7u = -1; v7u = GetDlgItemInt(p, 100, &ok7u, FALSE);
        SetDlgItemTextW(p, 100, L"99999999999"); ok8 = -1; v8 = GetDlgItemInt(p, 100, &ok8, FALSE);
        SetLastError(SEED); SendDlgItemMessageW(p, 999, WM_GETTEXTLENGTH, 0, 0); miss_e = GetLastError();
        (void)v7s; (void)v7u;
        DestroyWindow(p);
        g_ret = 1; g_err = 0;
        ROW("sp=%d/%u ps=%d/%u pu=%d/%u tr=%d/%u junk=%d/%u negu=%d/%u i32=%d/%d ov=%d/%u miss=%lu",
            ok1 != 0, v1, ok2 != 0, v2, ok3 != 0, v3, ok4 != 0, v4,
            ok5 != 0, v5, ok6 != 0, v6, ok7s != 0, ok7u != 0, ok8 != 0, v8, (unsigned long)miss_e);
    }

    if (CASE("S121-LU-16.u32_scroll_inverted_page_badcb")) {
        HWND h = CreateWindowExW(0, L"Static", L"", WS_POPUP | WS_VSCROLL, 0, 0, 100, 100, NULL, NULL, hinst, NULL);
        SCROLLINFO si, g1, g2;
        int r1, r2, r3;
        memset(&si, 0, sizeof si);
        si.cbSize = sizeof si; si.fMask = SIF_ALL; si.nMin = 100; si.nMax = 50; si.nPage = 10; si.nPos = 75;
        r1 = SetScrollInfo(h, SB_VERT, &si, FALSE);
        memset(&g1, 0, sizeof g1); g1.cbSize = sizeof g1; g1.fMask = SIF_ALL;
        GetScrollInfo(h, SB_VERT, &g1);
        memset(&si, 0, sizeof si);
        si.cbSize = sizeof si; si.fMask = SIF_ALL; si.nMin = 0; si.nMax = 10; si.nPage = 500; si.nPos = 99;
        r2 = SetScrollInfo(h, SB_VERT, &si, FALSE);
        memset(&g2, 0, sizeof g2); g2.cbSize = sizeof g2; g2.fMask = SIF_ALL;
        GetScrollInfo(h, SB_VERT, &g2);
        si.cbSize = 4; si.fMask = SIF_POS; si.nPos = 5;
        r3 = SetScrollInfo(h, SB_VERT, &si, FALSE);
        DestroyWindow(h);
        g_ret = 1; g_err = 0;
        ROW("inv=%d/%d..%d/%u/%d bigpg=%d/%d..%d/%u/%d badcb=%d",
            r1, g1.nMin, g1.nMax, g1.nPage, g1.nPos,
            r2, g2.nMin, g2.nMax, g2.nPage, g2.nPos, r3);
    }

    if (CASE("S121-LU-17.u32_clip_open_null_and_set_no_empty")) {
        HWND h1 = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hinst, NULL);
        BOOL o1, e1 = 0, o_same = 0, o_diff = 0, has_txt = 0;
        int own1 = 0, s1 = 0, s2 = 0;
        DWORD ediff = SEED;
        char bd[16];
        o1 = OpenClipboard(NULL);
        if (o1) {
            HGLOBAL g;
            e1 = EmptyClipboard();
            own1 = (GetClipboardOwner() == NULL);
            o_same = OpenClipboard(NULL);
            SetLastError(SEED); o_diff = OpenClipboard(h1); ediff = GetLastError();
            g = GlobalAlloc(GMEM_MOVEABLE, 4);
            if (g) {
                void *p = GlobalLock(g);
                if (p) { memcpy(p, "A", 2); GlobalUnlock(g); }
                if (SetClipboardData(CF_TEXT, g) != NULL) s1 = 1;
                else GlobalFree(g);
            }
            CloseClipboard();
        }
        if (OpenClipboard(h1)) {
            UINT f = RegisterClipboardFormatW(L"S121_NoEmpty");
            HGLOBAL g2 = GlobalAlloc(GMEM_MOVEABLE, 4);
            if (g2) {
                void *p = GlobalLock(g2);
                if (p) { memcpy(p, "B", 2); GlobalUnlock(g2); }
                if (SetClipboardData(f, g2) != NULL) s2 = 1;
                else GlobalFree(g2);
            }
            has_txt = IsClipboardFormatAvailable(CF_TEXT);
            EmptyClipboard();
            CloseClipboard();
        }
        DestroyWindow(h1);
        g_ret = 1; g_err = 0;
        ROW("o1=%d e1=%d own1=%d same=%d diff=%d/%s s1=%d s2=%d kept_txt=%d",
            o1 != 0, e1 != 0, own1, o_same != 0, o_diff != 0, fmt_err(ediff, bd), s1, s2, has_txt != 0);
    }

    if (CASE("S121-LU-18.u32_clip_register_format_case_ws")) {
        UINT f1, f2, f3, f_emp, f_null, f_int;
        DWORD e_emp, e_null;
        char be[16], bn[16];
        f1 = RegisterClipboardFormatW(L"S121_ClipFmt");
        f2 = RegisterClipboardFormatW(L"s121_clipfmt");
        f3 = RegisterClipboardFormatW(L" S121_ClipFmt ");
        SetLastError(SEED); f_emp = RegisterClipboardFormatW(L""); e_emp = GetLastError();
        SetLastError(SEED); f_null = RegisterClipboardFormatW(NULL); e_null = GetLastError();
        f_int = RegisterClipboardFormatW((LPCWSTR)(ULONG_PTR)123);
        g_ret = 1; g_err = 0;
        ROW("ci=%d ws=%d emp=%u/%s null=%u/%s int=%u",
            (f1 >= 0xC000u && f1 == f2), (f3 >= 0xC000u && f1 != f3),
            f_emp, fmt_err(e_emp, be), f_null, fmt_err(e_null, bn), f_int);
    }

    if (CASE("S121-LU-19.u32_rect_union_intersect_alias_ptin")) {
        RECT a = { 0, 0, 0, 0 }, b = { 10, 20, 30, 40 }, d = { 0 };
        RECT e1 = { 5, 5, 5, 5 }, e2 = { 10, 10, 10, 10 }, d2 = { 1, 1, 1, 1 };
        RECT inv = { 20, 20, 10, 10 }, d3 = { 0 };
        RECT al = { 0, 0, 20, 20 }, al2 = { 10, 10, 30, 30 };
        POINT p1 = { 10, 20 }, p2 = { 30, 20 }, p3 = { 10, 40 };
        BOOL u1, u2, u3, ia, pt1, pt2, pt3, off, inf;
        u1 = UnionRect(&d, &a, &b);
        u2 = UnionRect(&d2, &e1, &e2);
        u3 = UnionRect(&d3, &inv, &b);
        ia = IntersectRect(&al, &al, &al2);
        pt1 = PtInRect(&b, p1); pt2 = PtInRect(&b, p2); pt3 = PtInRect(&b, p3);
        off = OffsetRect(NULL, 1, 1);
        inf = InflateRect(NULL, 1, 1);
        g_ret = 1; g_err = 0;
        ROW("u1=%d/%ld,%ld,%ld,%ld u2=%d/%ld,%ld,%ld,%ld u3=%d/%ld,%ld,%ld,%ld ia=%d/%ld,%ld,%ld,%ld pt=%d/%d/%d off=%d inf=%d",
            u1 != 0, d.left, d.top, d.right, d.bottom,
            u2 != 0, d2.left, d2.top, d2.right, d2.bottom,
            u3 != 0, d3.left, d3.top, d3.right, d3.bottom,
            ia != 0, al.left, al.top, al.right, al.bottom,
            pt1 != 0, pt2 != 0, pt3 != 0, off != 0, inf != 0);
    }

    if (CASE("S121-LU-20.u32_defwndproc_settext_null_trunc")) {
        HWND h = CreateWindowExW(0, L"Static", L"ABCDEF", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hinst, NULL);
        WCHAR b[8] = L"ZZZZZZZ";
        LRESULT r4, r1, r0, ln;
        volatile LRESULT rs = 0;
        volatile DWORD xs = 0;
        WCHAR c1, c0;
        char b4s[16];
        r4 = DefWindowProcW(h, WM_GETTEXT, 4, (LPARAM)b);
        w_to_utf8_safe(b, b4s, sizeof b4s);
        b[0] = L'Z'; r1 = DefWindowProcW(h, WM_GETTEXT, 1, (LPARAM)b); c1 = b[0];
        b[0] = L'Z'; r0 = DefWindowProcW(h, WM_GETTEXT, 0, (LPARAM)b); c0 = b[0];
        g_exc = 0;
        TRY rs = DefWindowProcW(h, WM_SETTEXT, 0, 0); CATCH
        xs = g_exc; g_exc = 0;
        ln = DefWindowProcW(h, WM_GETTEXTLENGTH, 0, 0);
        DestroyWindow(h);
        g_ret = 1; g_err = 0;
        ROW("r4=%lld/%s r1=%lld/%u r0=%lld/%u setnull=%lld/%lld/%08lX",
            (long long)r4, b4s, (long long)r1, (unsigned)c1, (long long)r0, (unsigned)c0,
            (long long)rs, (long long)ln, (unsigned long)xs);
    }
}

/* ==========================================================================
 * GROUP 6: lu_gdi (S121-LU-21 .. S121-LU-32)
 * ========================================================================== */
static const GUID G_CLSID_WIC1      = { 0xcacaf262, 0x9370, 0x4615, { 0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a } };
static const GUID G_IID_IWICFactory = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70 } };
static const GUID G_WIC_32BGRA      = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0f } };

typedef struct {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} S121_GdiplusStartupInput;

typedef struct {
    HRESULT hr_st, hr_sz, hr_ok, hr_lk, hr_cp;
    UINT lw, lh;
    int cp_ok;
} LU32Res;

static DWORD WINAPI lu32_wic_thread(void *arg)
{
    LU32Res *r = (LU32Res *)arg;
    void *fac = NULL, *b0 = NULL, *b1 = NULL, *lk = NULL;
    BYTE buf[64], out[64];
    typedef HRESULT (STDMETHODCALLTYPE *p_cbm)(void *, UINT, UINT, const GUID *, UINT, UINT, BYTE *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *p_cp)(void *, const void *, UINT, UINT, BYTE *);
    typedef HRESULT (STDMETHODCALLTYPE *p_lk)(void *, const void *, DWORD, void **);
    typedef HRESULT (STDMETHODCALLTYPE *p_gs)(void *, UINT *, UINT *);
    memset(buf, 0x5A, 64);
    memset(out, 0, 64);
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) {
        if (SUCCEEDED(CoCreateInstance(&G_CLSID_WIC1, NULL, CLSCTX_INPROC_SERVER, &G_IID_IWICFactory, &fac)) && fac) {
            p_cbm fn_cbm = (p_cbm)vtbl_of(fac)[20];
            r->hr_st = fn_cbm(fac, 4, 4, &G_WIC_32BGRA, 12, 64, buf, &b0);
            if (b0) { com_rel(b0); b0 = NULL; }
            r->hr_sz = fn_cbm(fac, 4, 4, &G_WIC_32BGRA, 16, 60, buf, &b0);
            if (b0) { com_rel(b0); b0 = NULL; }
            r->hr_ok = fn_cbm(fac, 4, 4, &G_WIC_32BGRA, 16, 64, buf, &b1);
            if (SUCCEEDED(r->hr_ok) && b1) {
                p_lk fn_lk = (p_lk)vtbl_of(b1)[8];
                p_cp fn_cp = (p_cp)vtbl_of(b1)[7];
                r->hr_lk = fn_lk(b1, NULL, 1 /* WICBitmapLockRead */, &lk);
                if (SUCCEEDED(r->hr_lk) && lk) {
                    p_gs fn_gs = (p_gs)vtbl_of(lk)[3];
                    fn_gs(lk, &r->lw, &r->lh);
                    com_rel(lk);
                }
                r->hr_cp = fn_cp(b1, NULL, 16, 64, out);
                r->cp_ok = (out[0] == 0x5A && out[63] == 0x5A);
                com_rel(b1);
            }
            com_rel(fac);
        }
        CoUninitialize();
    }
    return 0;
}

static void grp_lu_gdi(int arg)
{
    (void)arg;

    if (CASE("S121-LU-21.gdi_font_height_sign_and_empty_face")) {
        HDC dc = CreateCompatibleDC(NULL);
        LOGFONTW lf;
        HFONT fn, fp, fz, old;
        TEXTMETRICW tm;
        SIZE s1 = { 99, 99 }, s2 = { 99, 99 };
        BOOL r1, r2;
        int neg_ok = 0, pos_ok = 0, z_ok = 0;
        memset(&lf, 0, sizeof lf);
        lf.lfHeight = -16; fn = CreateFontIndirectW(&lf);
        lf.lfHeight = 16;  fp = CreateFontIndirectW(&lf);
        lf.lfHeight = 0;   fz = CreateFontIndirectW(&lf);
        old = (HFONT)SelectObject(dc, fn);
        if (GetTextMetricsW(dc, &tm)) neg_ok = (tm.tmHeight - tm.tmInternalLeading >= 14 && tm.tmHeight >= 16);
        r1 = GetTextExtentPoint32W(dc, L"abc", 0, &s1);
        r2 = GetTextExtentPoint32A(dc, NULL, 0, &s2);
        SelectObject(dc, fp);
        if (GetTextMetricsW(dc, &tm)) pos_ok = (tm.tmHeight >= 14 && tm.tmHeight <= 18);
        SelectObject(dc, fz);
        if (GetTextMetricsW(dc, &tm)) z_ok = (tm.tmHeight > 0);
        SelectObject(dc, old);
        if (fn) DeleteObject(fn);
        if (fp) DeleteObject(fp);
        if (fz) DeleteObject(fz);
        DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("fneg=%d/%d fpos=%d/%d fz=%d/%d ext0=%d/%d/%d exta_null=%d/%d/%d",
            fn != NULL, neg_ok, fp != NULL, pos_ok, fz != NULL, z_ok,
            r1 != 0, s1.cx == 0, s1.cy > 0, r2 != 0, s2.cx == 0, s2.cy > 0);
    }

    if (CASE("S121-LU-22.gdi_drawtext_null_empty_calcrect")) {
        HDC dc = CreateCompatibleDC(NULL);
        RECT r;
        int h_nl, h_nl0, h_emp, emp_w, emp_h, h_z, z_mod, h_neg5, w_neg5;
        r.left = 10; r.top = 10; r.right = 50; r.bottom = 50; h_nl = DrawTextW(dc, NULL, -1, &r, DT_CALCRECT);
        r.left = 10; r.top = 10; r.right = 50; r.bottom = 50; h_nl0 = DrawTextW(dc, NULL, 0, &r, DT_CALCRECT);
        r.left = 10; r.top = 10; r.right = 50; r.bottom = 50; h_emp = DrawTextW(dc, L"", -1, &r, DT_CALCRECT);
        emp_w = r.right - r.left; emp_h = r.bottom - r.top;
        r.left = 10; r.top = 10; r.right = 50; r.bottom = 50; h_z = DrawTextW(dc, L"Hello", 0, &r, DT_CALCRECT);
        z_mod = (r.right != 50 || r.bottom != 50);
        r.left = 0; r.top = 0; r.right = 0; r.bottom = 0; h_neg5 = DrawTextW(dc, L"Hi", -5, &r, DT_CALCRECT);
        w_neg5 = r.right;
        DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("nl=%d nl0=%d emp=%d/%d/%d z=%d/%d neg5=%d/%d",
            h_nl, h_nl0, h_emp > 0, emp_w, emp_h > 0, h_z > 0, z_mod, h_neg5 > 0, w_neg5 > 0);
    }

    if (CASE("S121-LU-23.gdi_dibsection_topdown_null_bits")) {
        BITMAPINFO bmi;
        HBITMAP hb;
        DIBSECTION ds;
        int go = 0;
        memset(&bmi, 0, sizeof bmi);
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 8;
        bmi.bmiHeader.biHeight = -16;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        hb = CreateDIBSection(NULL, &bmi, DIB_RGB_COLORS, NULL, NULL, 0);
        memset(&ds, 0, sizeof ds);
        if (hb) {
            go = GetObjectW(hb, sizeof ds, &ds);
            DeleteObject(hb);
        }
        g_ret = 1; g_err = 0;
        ROW("hb=%d go=%d bm=%ldx%ld bih_h=%ld bits=%d szimg=%lu",
            hb != NULL, go == (int)sizeof(DIBSECTION),
            ds.dsBm.bmWidth, ds.dsBm.bmHeight, ds.dsBmih.biHeight,
            ds.dsBm.bmBits != NULL, (unsigned long)ds.dsBmih.biSizeImage);
    }

    if (CASE("S121-LU-24.gdi_compatbmp_zero_and_neg_dims")) {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP def = (HBITMAP)GetCurrentObject(dc, OBJ_BITMAP);
        HBITMAP b00, b01, b10, bn, bnul;
        BITMAP bm;
        DWORD en;
        char ben[16];
        memset(&bm, 0, sizeof bm);
        b00 = CreateCompatibleBitmap(dc, 0, 0);
        b01 = CreateCompatibleBitmap(dc, 0, 10);
        b10 = CreateCompatibleBitmap(dc, 10, 0);
        if (b00) GetObjectW(b00, sizeof bm, &bm);
        SetLastError(SEED); bn = CreateCompatibleBitmap(dc, -4, 4); en = GetLastError();
        bnul = CreateCompatibleBitmap(NULL, 4, 4);
        if (b00 && b00 != def) DeleteObject(b00);
        if (b01 && b01 != def && b01 != b00) DeleteObject(b01);
        if (b10 && b10 != def && b10 != b00) DeleteObject(b10);
        if (bn) DeleteObject(bn);
        if (bnul) DeleteObject(bnul);
        DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("b00=%d eq_def=%d eq01=%d eq10=%d dim=%ldx%ldx%u neg=%d/%s nul=%d",
            b00 != NULL, b00 == def, b01 == b00, b10 == b00,
            bm.bmWidth, bm.bmHeight, (unsigned)bm.bmBitsPixel,
            bn != NULL, fmt_err(en, ben), bnul != NULL);
    }

    if (CASE("S121-LU-25.gdi_brush_high_byte_colorref")) {
        HBRUSH br1 = CreateSolidBrush(0xFF112233u);
        HBRUSH br2 = CreateSolidBrush(0x02112233u);
        LOGBRUSH lb1, lb2;
        HDC dc = CreateCompatibleDC(NULL);
        BITMAPINFO bmi;
        void *bits = NULL;
        HBITMAP hb, old;
        RECT rc = { 0, 0, 2, 2 };
        DWORD px = 0;
        memset(&lb1, 0, sizeof lb1); memset(&lb2, 0, sizeof lb2);
        GetObjectW(br1, sizeof lb1, &lb1);
        GetObjectW(br2, sizeof lb2, &lb2);
        memset(&bmi, 0, sizeof bmi);
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 2; bmi.bmiHeader.biHeight = -2;
        bmi.bmiHeader.biPlanes = 1; bmi.bmiHeader.biBitCount = 32;
        hb = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
        if (hb && bits) {
            old = (HBITMAP)SelectObject(dc, hb);
            FillRect(dc, &rc, br1);
            px = ((DWORD *)bits)[0] & 0x00FFFFFFu;
            SelectObject(dc, old);
            DeleteObject(hb);
        }
        DeleteDC(dc);
        DeleteObject(br1);
        DeleteObject(br2);
        g_ret = 1; g_err = 0;
        ROW("lb1=0x%08lX lb2=0x%08lX px=0x%08lX",
            (unsigned long)lb1.lbColor, (unsigned long)lb2.lbColor, (unsigned long)px);
    }

    if (CASE("S121-LU-26.gdi_rgn_inverted_and_combine_alias")) {
        HRGN r1 = CreateRectRgn(20, 30, 10, 5);
        HRGN r0 = CreateRectRgn(10, 10, 10, 20);
        HRGN r2 = CreateRectRgn(15, 10, 25, 20);
        RECT rc1, rc0, rc_or, cb;
        int t1, t0, co, cx, sc_null;
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = CreateCompatibleBitmap(dc, 16, 16);
        HBITMAP old = (HBITMAP)SelectObject(dc, bm);
        t1 = GetRgnBox(r1, &rc1);
        t0 = GetRgnBox(r0, &rc0);
        co = CombineRgn(r1, r1, r2, RGN_OR);
        GetRgnBox(r1, &rc_or);
        cx = CombineRgn(r2, r2, r2, RGN_XOR);
        SelectClipRgn(dc, r1);
        sc_null = SelectClipRgn(dc, NULL);
        GetClipBox(dc, &cb);
        SelectObject(dc, old);
        DeleteObject(bm);
        DeleteDC(dc);
        DeleteObject(r1); DeleteObject(r0); DeleteObject(r2);
        g_ret = 1; g_err = 0;
        ROW("inv=%d/%ld,%ld,%ld,%ld deg=%d or=%d/%ld,%ld,%ld,%ld self_xor=%d clip_rst=%d/%ld,%ld,%ld,%ld",
            t1, rc1.left, rc1.top, rc1.right, rc1.bottom, t0,
            co, rc_or.left, rc_or.top, rc_or.right, rc_or.bottom, cx,
            sc_null, cb.left, cb.top, cb.right, cb.bottom);
    }

    if (CASE("S121-LU-27.gdi_blt_neg_dims_and_stretch_flip")) {
        HDC sdc = CreateCompatibleDC(NULL), ddc = CreateCompatibleDC(NULL);
        BITMAPINFO bmi;
        void *sbits = NULL, *dbits = NULL;
        HBITMAP sb, db, os, od;
        BOOL rs = 0, rb = 0, rw = 0;
        int flipped = 0, nz = 0, i;
        unsigned mask = 0;
        memset(&bmi, 0, sizeof bmi);
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 4; bmi.bmiHeader.biHeight = -1;
        bmi.bmiHeader.biPlanes = 1; bmi.bmiHeader.biBitCount = 32;
        sb = CreateDIBSection(sdc, &bmi, DIB_RGB_COLORS, &sbits, NULL, 0);
        db = CreateDIBSection(ddc, &bmi, DIB_RGB_COLORS, &dbits, NULL, 0);
        if (sb && db && sbits && dbits) {
            DWORD *sp = (DWORD *)sbits, *dp = (DWORD *)dbits;
            os = (HBITMAP)SelectObject(sdc, sb);
            od = (HBITMAP)SelectObject(ddc, db);
            sp[0] = 0x00FF0000u; sp[1] = 0x0000FF00u; sp[2] = 0x000000FFu; sp[3] = 0x00FFFFFFu;
            memset(dp, 0, 16);
            rs = StretchBlt(ddc, 3, 0, -4, 1, sdc, 0, 0, 4, 1, SRCCOPY);
            flipped = ((dp[0] & 0xFFFFFFu) == 0xFFFFFFu && (dp[1] & 0xFFFFFFu) == 0x0000FFu &&
                       (dp[2] & 0xFFFFFFu) == 0x00FF00u && (dp[3] & 0xFFFFFFu) == 0xFF0000u);
            memset(dp, 0, 16);
            rb = BitBlt(ddc, 3, 0, -2, 1, sdc, 0, 0, SRCCOPY);
            for (i = 0; i < 4; i++) if (dp[i] & 0xFFFFFFu) nz++;
            memset(dp, 0, 16);
            rw = BitBlt(ddc, 3, 0, -2, 1, NULL, 0, 0, WHITENESS);
            for (i = 0; i < 4; i++) if (dp[i] & 0xFFFFFFu) mask |= (1u << i);
            SelectObject(sdc, os); SelectObject(ddc, od);
        }
        if (sb) DeleteObject(sb);
        if (db) DeleteObject(db);
        DeleteDC(sdc); DeleteDC(ddc);
        g_ret = 1; g_err = 0;
        ROW("flip=%d/%d bneg_src=%d/%d bneg_w=%d/0x%X", rs != 0, flipped, rb != 0, nz, rw != 0, mask);
    }

    if (CASE("S121-LU-28.gdi_getobject_null_buf_short_size")) {
        HBRUSH br = CreateSolidBrush(0x112233u);
        HPEN pn = CreatePen(PS_SOLID, 1, 0x445566u);
        HBITMAP bm = CreateBitmap(2, 2, 1, 32, NULL);
        HFONT fn = (HFONT)GetStockObject(SYSTEM_FONT);
        int sb, sp, sm, sf, rb4, rp4, rm4, rf4, wrote_b;
        BYTE buf[16];
        sb = GetObjectW(br, 0, NULL);
        sp = GetObjectW(pn, 0, NULL);
        sm = GetObjectW(bm, 0, NULL);
        sf = GetObjectW(fn, 0, NULL);
        memset(buf, 0xCC, 16); rb4 = GetObjectW(br, 4, buf); wrote_b = (buf[0] != 0xCC);
        memset(buf, 0xCC, 16); rp4 = GetObjectW(pn, 4, buf);
        memset(buf, 0xCC, 16); rm4 = GetObjectW(bm, 4, buf);
        memset(buf, 0xCC, 16); rf4 = GetObjectW(fn, 4, buf);
        DeleteObject(br); DeleteObject(pn); DeleteObject(bm);
        g_ret = 1; g_err = 0;
        ROW("sz=%d/%d/%d/%d short_br=%d/%d short_pn=%d short_bm=%d short_fn=%d",
            sb == (int)sizeof(LOGBRUSH), sp == (int)sizeof(LOGPEN),
            sm == (int)sizeof(BITMAP), sf == (int)sizeof(LOGFONTW),
            rb4, wrote_b, rp4, rm4, rf4);
    }

    if (CASE("S121-LU-29.gdip_scan0_stride_zero_neg_small_clone")) {
        HMODULE gm = LoadLibraryW(L"gdiplus.dll");
        typedef int (WINAPI *p_su)(ULONG_PTR *, const S121_GdiplusStartupInput *, void *);
        typedef void (WINAPI *p_sd)(ULONG_PTR);
        typedef int (WINAPI *p_cb)(int, int, int, int, BYTE *, void **);
        typedef int (WINAPI *p_di)(void *);
        typedef int (WINAPI *p_gp)(void *, int, int, DWORD *);
        typedef int (WINAPI *p_cl)(void *, void **);
        p_su f_su = gm ? (p_su)GET(gm, "GdiplusStartup") : NULL;
        p_sd f_sd = gm ? (p_sd)GET(gm, "GdiplusShutdown") : NULL;
        p_cb f_cb = gm ? (p_cb)GET(gm, "GdipCreateBitmapFromScan0") : NULL;
        p_di f_di = gm ? (p_di)GET(gm, "GdipDisposeImage") : NULL;
        p_gp f_gp = gm ? (p_gp)GET(gm, "GdipBitmapGetPixel") : NULL;
        p_cl f_cl = gm ? (p_cl)GET(gm, "GdipCloneImage") : NULL;
        ULONG_PTR tok = 0;
        S121_GdiplusStartupInput in = { 1, NULL, FALSE, FALSE };
        int s_null0 = -1, s_null3 = -1, s_nz0 = -1, s_neg = -1, s_sm = -1;
        DWORD px0 = 0, pxc = 0;
        if (f_su && f_sd && f_cb && f_di && f_gp && f_cl && f_su(&tok, &in, NULL) == 0) {
            DWORD buf[16];
            void *b1 = NULL, *b2 = NULL, *b3 = NULL, *b4 = NULL, *b5 = NULL, *cl = NULL;
            memset(buf, 0, sizeof buf);
            buf[0] = 0xFF445566u; buf[12] = 0xFF112233u;
            s_null0 = f_cb(4, 4, 0, 0x26200A, NULL, &b1); if (b1) f_di(b1);
            s_null3 = f_cb(4, 4, 3, 0x26200A, NULL, &b2); if (b2) f_di(b2);
            s_nz0 = f_cb(4, 4, 0, 0x26200A, (BYTE *)buf, &b3); if (b3) f_di(b3);
            s_neg = f_cb(4, 4, -16, 0x26200A, (BYTE *)&buf[12], &b4);
            if (b4) {
                f_gp(b4, 0, 0, &px0);
                if (f_cl(b4, &cl) == 0 && cl) { f_gp(cl, 0, 0, &pxc); f_di(cl); }
                f_di(b4);
            }
            s_sm = f_cb(4, 4, 4, 0x26200A, (BYTE *)buf, &b5); if (b5) f_di(b5);
            f_sd(tok);
        }
        if (gm) FreeLibrary(gm);
        g_ret = 1; g_err = 0;
        ROW("null0=%d null3=%d nz0=%d neg=%d/%08lX/%08lX sm=%d",
            s_null0, s_null3, s_nz0, s_neg, (unsigned long)px0, (unsigned long)pxc, s_sm);
    }

    if (CASE("S121-LU-30.gdip_image_graphics_edge_cases")) {
        HMODULE gm = LoadLibraryW(L"gdiplus.dll");
        typedef int (WINAPI *p_su)(ULONG_PTR *, const S121_GdiplusStartupInput *, void *);
        typedef void (WINAPI *p_sd)(ULONG_PTR);
        typedef int (WINAPI *p_cb)(int, int, int, int, BYTE *, void **);
        typedef int (WINAPI *p_di)(void *);
        typedef int (WINAPI *p_gw)(void *, UINT *);
        typedef int (WINAPI *p_cl)(void *, void **);
        typedef int (WINAPI *p_gg)(void *, void **);
        typedef int (WINAPI *p_dg)(void *);
        typedef int (WINAPI *p_gc)(void *, DWORD);
        typedef int (WINAPI *p_gp)(void *, int, int, DWORD *);
        typedef int (WINAPI *p_sb)(DWORD, void **);
        typedef int (WINAPI *p_db)(void *);
        typedef int (WINAPI *p_fr)(void *, void *, float, float, float, float);
        p_su f_su = gm ? (p_su)GET(gm, "GdiplusStartup") : NULL;
        p_sd f_sd = gm ? (p_sd)GET(gm, "GdiplusShutdown") : NULL;
        p_cb f_cb = gm ? (p_cb)GET(gm, "GdipCreateBitmapFromScan0") : NULL;
        p_di f_di = gm ? (p_di)GET(gm, "GdipDisposeImage") : NULL;
        p_gw f_gw = gm ? (p_gw)GET(gm, "GdipGetImageWidth") : NULL;
        p_cl f_cl = gm ? (p_cl)GET(gm, "GdipCloneImage") : NULL;
        p_gg f_gg = gm ? (p_gg)GET(gm, "GdipGetImageGraphicsContext") : NULL;
        p_dg f_dg = gm ? (p_dg)GET(gm, "GdipDeleteGraphics") : NULL;
        p_gc f_gc = gm ? (p_gc)GET(gm, "GdipGraphicsClear") : NULL;
        p_gp f_gp = gm ? (p_gp)GET(gm, "GdipBitmapGetPixel") : NULL;
        p_sb f_sb = gm ? (p_sb)GET(gm, "GdipCreateSolidFill") : NULL;
        p_db f_db = gm ? (p_db)GET(gm, "GdipDeleteBrush") : NULL;
        p_fr f_fr = gm ? (p_fr)GET(gm, "GdipFillRectangle") : NULL;
        ULONG_PTR tok = 0;
        S121_GdiplusStartupInput in = { 1, NULL, FALSE, FALSE };
        int sw1 = -1, sw2 = -1, scl = -1, sgn = -1, sc = -1, sf = -1;
        DWORD px = 0;
        if (f_su && f_sd && f_cb && f_di && f_gw && f_cl && f_gg && f_dg && f_gc && f_gp && f_sb && f_db && f_fr &&
            f_su(&tok, &in, NULL) == 0) {
            void *b = NULL, *g = NULL, *br = NULL, *c = NULL;
            UINT w = 0;
            if (f_cb(4, 4, 0, 0x26200A, NULL, &b) == 0 && b) {
                sw1 = f_gw(NULL, &w);
                sw2 = f_gw(b, NULL);
                scl = f_cl(NULL, &c); if (c) f_di(c);
                sgn = f_gc(NULL, 0);
                if (f_gg(b, &g) == 0 && g) {
                    f_gc(g, 0xFFFFFFFFu);
                    sc = f_gc(g, 0x80204060u);
                    f_gp(b, 1, 1, &px);
                    if (f_sb(0xFF112233u, &br) == 0 && br) {
                        sf = f_fr(g, br, 0.0f, 0.0f, -5.0f, 10.0f);
                        f_db(br);
                    }
                    f_dg(g);
                }
                f_di(b);
            }
            f_sd(tok);
        }
        if (gm) FreeLibrary(gm);
        g_ret = 1; g_err = 0;
        ROW("w1=%d w2=%d cl=%d gn=%d clr=%d/%08lX fneg=%d",
            sw1, sw2, scl, sgn, sc, (unsigned long)px, sf);
    }

    if (CASE("S121-LU-31.gdi_createpen_neg_width_bad_style")) {
        HPEN p1 = CreatePen(PS_SOLID, -5, 0x112233u);
        HPEN p2 = CreatePen(99, 0, 0x445566u);
        HPEN p3 = CreatePen(PS_NULL, 7, 0);
        LOGPEN lp1, lp2;
        int eq_stk;
        memset(&lp1, 0, sizeof lp1); memset(&lp2, 0, sizeof lp2);
        if (p1) { GetObjectW(p1, sizeof lp1, &lp1); DeleteObject(p1); }
        if (p2) { GetObjectW(p2, sizeof lp2, &lp2); DeleteObject(p2); }
        eq_stk = (p3 == (HPEN)GetStockObject(NULL_PEN));
        if (p3 && !eq_stk) DeleteObject(p3);
        g_ret = 1; g_err = 0;
        ROW("neg=%u/%ld badst=%u/%ld null_stk=%d",
            lp1.lopnStyle, lp1.lopnWidth.x, lp2.lopnStyle, lp2.lopnWidth.x, eq_stk);
    }

    if (CASE("S121-LU-32.wic_bitmap_lock_and_null_rect")) {
        LU32Res r;
        HANDLE th;
        memset(&r, 0, sizeof r);
        r.hr_st = r.hr_sz = r.hr_ok = r.hr_lk = r.hr_cp = E_FAIL;
        th = CreateThread(NULL, 0, lu32_wic_thread, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("st=%08lX sz=%08lX ok=%08lX lk=%08lX/%ux%u cp=%08lX/%d",
            (unsigned long)r.hr_st, (unsigned long)r.hr_sz, (unsigned long)r.hr_ok,
            (unsigned long)r.hr_lk, r.lw, r.lh, (unsigned long)r.hr_cp, r.cp_ok);
    }
}

/* ==========================================================================
 * GROUP 7: lu_com (S121-LU-33 .. S121-LU-45)
 * ========================================================================== */
static HRESULT s121_get_apt(int *at, int *aq)
{
    typedef HRESULT (WINAPI *fn_t)(int *, int *);
    HMODULE m = GetModuleHandleW(L"ole32.dll");
    fn_t f = m ? (fn_t)GET(m, "CoGetApartmentType") : NULL;
    if (!f) { m = LoadLibraryW(L"combase.dll"); f = m ? (fn_t)GET(m, "CoGetApartmentType") : NULL; }
    *at = -1; *aq = 0;
    return f ? f(at, aq) : (HRESULT)0x80004001u;
}

typedef struct { HRESULT h1, h2, h3, a1, a2; DWORD e_ex; } LU40Res;
static DWORD WINAPI lu40_thread(void *arg)
{
    LU40Res *r = (LU40Res *)arg;
    int at, aq;
    r->h1 = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    r->h2 = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    r->h3 = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CoUninitialize();
    r->a1 = s121_get_apt(&at, &aq);
    CoUninitialize();
    r->a2 = s121_get_apt(&at, &aq);
    SetLastError(SEED);
    CoUninitialize();
    CoUninitialize();
    r->e_ex = GetLastError();
    return 0;
}

typedef struct { HRESULT r1, r2, hi, fl; } LU45Res;
static DWORD WINAPI lu45_thread(void *arg)
{
    LU45Res *r = (LU45Res *)arg;
    r->r1 = CoInitializeEx((void *)(ULONG_PTR)1, COINIT_MULTITHREADED);
    r->r2 = CoInitialize((void *)(ULONG_PTR)1);
    r->hi = CoInitializeEx(NULL, 0xFFFF0000u);
    if (SUCCEEDED(r->hi)) CoUninitialize();
    r->fl = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE | COINIT_SPEED_OVER_MEMORY);
    if (SUCCEEDED(r->fl)) CoUninitialize();
    return 0;
}

static IStream *s121_create_mem_stream(void)
{
    typedef IStream *(WINAPI *p_cms)(const BYTE *, UINT);
    HMODULE m = GetModuleHandleW(L"shlwapi.dll");
    p_cms f;
    if (!m) m = LoadLibraryW(L"shlwapi.dll");
    f = m ? (p_cms)GET(m, "SHCreateMemStream") : NULL;
    if (!f && m) f = (p_cms)GET(m, (LPCSTR)(ULONG_PTR)12);
    return f ? f(NULL, 0) : NULL;
}

static void lu42_run_stream(IStream *s, char out[128])
{
    HRESULT hw, hs, hr, hc, hself;
    LARGE_INTEGER z;
    ULARGE_INTEGER rd, wr, pos;
    char b[8];
    int eq;
    IStream *dst = NULL;
    STATSTG st;
    if (!s) { snprintf(out, 128, "NULL"); return; }
    hw = s->lpVtbl->Write(s, "hello", 5, NULL);
    z.QuadPart = 0;
    hs = s->lpVtbl->Seek(s, z, STREAM_SEEK_SET, NULL);
    memset(b, 0, sizeof b);
    hr = s->lpVtbl->Read(s, b, 5, NULL);
    eq = (memcmp(b, "hello", 5) == 0);
    s->lpVtbl->Seek(s, z, STREAM_SEEK_SET, NULL);
    CreateStreamOnHGlobal(NULL, TRUE, &dst);
    rd.QuadPart = 5;
    hc = dst ? s->lpVtbl->CopyTo(s, dst, rd, NULL, NULL) : E_FAIL;
    memset(&st, 0, sizeof st);
    if (dst) { dst->lpVtbl->Stat(dst, &st, STATFLAG_NONAME); dst->lpVtbl->Release(dst); }
    s->lpVtbl->Seek(s, z, STREAM_SEEK_SET, NULL);
    rd.QuadPart = 3; wr.QuadPart = 0; pos.QuadPart = 0;
    {
        ULARGE_INTEGER cb, cr, cw;
        cb.QuadPart = 3; cr.QuadPart = 0; cw.QuadPart = 0;
        hself = s->lpVtbl->CopyTo(s, s, cb, &cr, &cw);
        rd = cr; wr = cw;
    }
    s->lpVtbl->Seek(s, z, STREAM_SEEK_CUR, &pos);
    snprintf(out, 128, "%08lX/%08lX/%08lX/%d/%08lX/%llu self=%08lX/%llu/%llu/%llu",
             (unsigned long)hw, (unsigned long)hs, (unsigned long)hr, eq,
             (unsigned long)hc, (unsigned long long)st.cbSize.QuadPart,
             (unsigned long)hself, (unsigned long long)rd.QuadPart,
             (unsigned long long)wr.QuadPart, (unsigned long long)pos.QuadPart);
}

static void lu43_run_stream(IStream *s, char out[128])
{
    LARGE_INTEGER li;
    ULARGE_INTEGER p, p2, cur;
    ULONG rd = 99, rd2 = 99;
    HRESULT hr_eof, hr_past, hr_rpast, hr_bof;
    STATSTG st;
    char buf[8];
    if (!s) { snprintf(out, 128, "NULL"); return; }
    s->lpVtbl->Write(s, "abc", 3, NULL);
    li.QuadPart = 0; p.QuadPart = 0;
    s->lpVtbl->Seek(s, li, STREAM_SEEK_END, &p);
    hr_eof = s->lpVtbl->Read(s, buf, 4, &rd);
    li.QuadPart = 100; p.QuadPart = 0;
    hr_past = s->lpVtbl->Seek(s, li, STREAM_SEEK_END, &p);
    memset(&st, 0, sizeof st);
    s->lpVtbl->Stat(s, &st, STATFLAG_NONAME);
    hr_rpast = s->lpVtbl->Read(s, buf, 4, &rd2);
    li.QuadPart = 2; s->lpVtbl->Seek(s, li, STREAM_SEEK_SET, &p2);
    li.QuadPart = -10; hr_bof = s->lpVtbl->Seek(s, li, STREAM_SEEK_CUR, &p2);
    li.QuadPart = 0; cur.QuadPart = 999; s->lpVtbl->Seek(s, li, STREAM_SEEK_CUR, &cur);
    snprintf(out, 128, "eof=%08lX/%lu past=%08lX/%llu/%llu/%08lX/%lu bof=%08lX/%llu",
             (unsigned long)hr_eof, (unsigned long)rd,
             (unsigned long)hr_past, (unsigned long long)p.QuadPart,
             (unsigned long long)st.cbSize.QuadPart,
             (unsigned long)hr_rpast, (unsigned long)rd2,
             (unsigned long)hr_bof, (unsigned long long)cur.QuadPart);
}

static void grp_lu_com(int arg)
{
    (void)arg;

    if (CASE("S121-LU-33.oleaut_vct_empty_and_null_matrix")) {
        VARIANT ve, vn, d;
        HRESULT eb, ei, ebo, er, en, nb, ni, nbo, ne, nn;
        int eb_nn = 0, eb_len = -1, ei_v = -1, ebo_v = -1, er_v = -1;
        VariantInit(&ve); VariantInit(&vn); V_VT(&vn) = VT_NULL;
        VariantInit(&d); eb = VariantChangeType(&d, &ve, 0, VT_BSTR);
        if (SUCCEEDED(eb)) { eb_nn = (V_BSTR(&d) != NULL); eb_len = (int)SysStringLen(V_BSTR(&d)); }
        VariantClear(&d);
        ei = VariantChangeType(&d, &ve, 0, VT_I4); if (SUCCEEDED(ei)) ei_v = (int)V_I4(&d); VariantClear(&d);
        ebo = VariantChangeType(&d, &ve, 0, VT_BOOL); if (SUCCEEDED(ebo)) ebo_v = (int)V_BOOL(&d); VariantClear(&d);
        er = VariantChangeType(&d, &ve, 0, VT_R8); if (SUCCEEDED(er)) er_v = (int)V_R8(&d); VariantClear(&d);
        en = VariantChangeType(&d, &ve, 0, VT_NULL); VariantClear(&d);
        nb = VariantChangeType(&d, &vn, 0, VT_BSTR); VariantClear(&d);
        ni = VariantChangeType(&d, &vn, 0, VT_I4); VariantClear(&d);
        nbo = VariantChangeType(&d, &vn, 0, VT_BOOL); VariantClear(&d);
        ne = VariantChangeType(&d, &vn, 0, VT_EMPTY); VariantClear(&d);
        nn = VariantChangeType(&d, &vn, 0, VT_NULL); VariantClear(&d);
        g_ret = 1; g_err = 0;
        ROW("eb=%08lX/%d/%d ei=%08lX/%d ebo=%08lX/%d er=%08lX/%d en=%08lX nb=%08lX ni=%08lX nbo=%08lX ne=%08lX nn=%08lX",
            (unsigned long)eb, eb_nn, eb_len, (unsigned long)ei, ei_v, (unsigned long)ebo, ebo_v,
            (unsigned long)er, er_v, (unsigned long)en, (unsigned long)nb, (unsigned long)ni,
            (unsigned long)nbo, (unsigned long)ne, (unsigned long)nn);
    }

    if (CASE("S121-LU-34.oleaut_vct_bstr_weird_strings")) {
        static const WCHAR *strs[10] = {
            L"true", L"false", L"#TRUE#", L"#true#", L" 42 ", L"0x10", L"(5)", L"-0", L"", L""
        };
        static const VARTYPE vts[10] = {
            VT_BOOL, VT_BOOL, VT_BOOL, VT_BOOL, VT_I4, VT_I4, VT_I4, VT_R8, VT_I4, VT_BOOL
        };
        HRESULT hrs[10];
        long vals[10];
        int i;
        for (i = 0; i < 10; i++) {
            VARIANT s, d;
            VariantInit(&s); VariantInit(&d);
            V_VT(&s) = VT_BSTR; V_BSTR(&s) = SysAllocString(strs[i]);
            hrs[i] = VariantChangeTypeEx(&d, &s, 0x0409, 0, vts[i]);
            vals[i] = 0;
            if (SUCCEEDED(hrs[i])) {
                if (vts[i] == VT_BOOL) vals[i] = (long)V_BOOL(&d);
                else if (vts[i] == VT_I4) vals[i] = (long)V_I4(&d);
                else if (vts[i] == VT_R8) vals[i] = (long)V_R8(&d);
            }
            VariantClear(&d);
            VariantClear(&s);
        }
        g_ret = 1; g_err = 0;
        ROW("tb=%lX/%ld fb=%lX/%ld ht=%lX/%ld htlo=%lX sp42=%lX/%ld c0x=%lX par=%lX/%ld m0=%lX/%ld emp_i=%lX emp_b=%lX",
            (unsigned long)hrs[0], vals[0], (unsigned long)hrs[1], vals[1],
            (unsigned long)hrs[2], vals[2], (unsigned long)hrs[3],
            (unsigned long)hrs[4], vals[4], (unsigned long)hrs[5],
            (unsigned long)hrs[6], vals[6], (unsigned long)hrs[7], vals[7],
            (unsigned long)hrs[8], (unsigned long)hrs[9]);
    }

    if (CASE("S121-LU-35.oleaut_vct_noncanon_bool_bankers")) {
        VARIANT b1, bm1, d, r;
        long i1 = 0, r1 = 0, im1 = 0;
        char s0[32] = "?", sa[32] = "?";
        static const double dvals[4] = { 2.5, 3.5, -2.5, -3.5 };
        long rnd[4] = { 0 };
        int i;
        VariantInit(&b1); V_VT(&b1) = VT_BOOL; V_BOOL(&b1) = 1;
        VariantInit(&d);
        if (SUCCEEDED(VariantChangeTypeEx(&d, &b1, 0x0409, 0, VT_I4))) i1 = V_I4(&d);
        VariantClear(&d);
        if (SUCCEEDED(VariantChangeTypeEx(&d, &b1, 0x0409, 0, VT_R8))) r1 = (long)V_R8(&d);
        VariantClear(&d);
        if (SUCCEEDED(VariantChangeTypeEx(&d, &b1, 0x0409, 0, VT_BSTR))) w_to_utf8_safe(V_BSTR(&d), s0, sizeof s0);
        VariantClear(&d);
        if (SUCCEEDED(VariantChangeTypeEx(&d, &b1, 0x0409, VARIANT_ALPHABOOL, VT_BSTR))) w_to_utf8_safe(V_BSTR(&d), sa, sizeof sa);
        VariantClear(&d);
        VariantInit(&bm1); V_VT(&bm1) = VT_BOOL; V_BOOL(&bm1) = VARIANT_TRUE;
        if (SUCCEEDED(VariantChangeTypeEx(&d, &bm1, 0x0409, 0, VT_I4))) im1 = V_I4(&d);
        VariantClear(&d);
        for (i = 0; i < 4; i++) {
            VariantInit(&r); V_VT(&r) = VT_R8; V_R8(&r) = dvals[i];
            if (SUCCEEDED(VariantChangeTypeEx(&d, &r, 0x0409, 0, VT_I4))) rnd[i] = V_I4(&d);
            VariantClear(&d);
        }
        g_ret = 1; g_err = 0;
        ROW("b1=%ld/%ld/%s/%s bm1=%ld rnd=%ld/%ld/%ld/%ld",
            i1, r1, s0, sa, im1, rnd[0], rnd[1], rnd[2], rnd[3]);
    }

    if (CASE("S121-LU-36.oleaut_vct_byref_chains_and_null")) {
        VARIANT bn, d, mid, out, mid2, out2;
        LONG val = 42;
        volatile HRESULT hr_cp = E_FAIL, hr_cl = E_FAIL, hr_ci = E_FAIL, hr_ct = E_FAIL;
        HRESULT hr_c1, hr_t1, hr_c2;
        long v1 = 0;
        VariantInit(&bn); V_VT(&bn) = VT_BYREF | VT_I4; V_I4REF(&bn) = NULL;
        VariantInit(&d);
        g_exc = 0; TRY hr_cp = VariantCopy(&d, &bn); CATCH g_exc = 0;
        g_exc = 0; TRY hr_cl = VariantClear(&d); CATCH g_exc = 0;
        VariantInit(&d);
        g_exc = 0; TRY hr_ci = VariantCopyInd(&d, &bn); CATCH g_exc = 0;
        VariantClear(&d);
        g_exc = 0; TRY hr_ct = VariantChangeType(&d, &bn, 0, VT_I4); CATCH g_exc = 0;
        VariantClear(&d);
        VariantInit(&mid); V_VT(&mid) = VT_BYREF | VT_I4; V_I4REF(&mid) = &val;
        VariantInit(&out); V_VT(&out) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&out) = &mid;
        hr_c1 = VariantCopyInd(&d, &out);
        if (SUCCEEDED(hr_c1) && V_VT(&d) == VT_I4) v1 = V_I4(&d);
        VariantClear(&d);
        hr_t1 = VariantChangeType(&d, &out, 0, VT_I4);
        VariantClear(&d);
        VariantInit(&mid2); V_VT(&mid2) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&mid2) = &mid;
        VariantInit(&out2); V_VT(&out2) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&out2) = &mid2;
        hr_c2 = VariantCopyInd(&d, &out2);
        VariantClear(&d);
        g_ret = 1; g_err = 0;
        ROW("n_cp=%08lX n_cl=%08lX n_ci=%08lX n_ct=%08lX ch1=%08lX/%ld/%08lX ch2=%08lX",
            (unsigned long)hr_cp, (unsigned long)hr_cl, (unsigned long)hr_ci, (unsigned long)hr_ct,
            (unsigned long)hr_c1, v1, (unsigned long)hr_t1, (unsigned long)hr_c2);
    }

    if (CASE("S121-LU-37.oleaut_bstr_realloclen_null_and_cmp")) {
        BSTR b0 = SysAllocStringLen(NULL, 10);
        int al_nn = (b0 != NULL), al_len = b0 ? (int)SysStringLen(b0) : -1, al_nul = (b0 && b0[10] == 0);
        BSTR b, emp;
        INT r1, r2, r3;
        int sh_ok = 0, gr_len = -1, gr_kept = 0, sl_ok = 0;
        HRESULT c1, c2;
        if (b0) SysFreeString(b0);
        b = SysAllocString(L"hello world");
        r1 = SysReAllocStringLen(&b, NULL, 5);
        sh_ok = (b && wcscmp(b, L"hello") == 0 && SysStringLen(b) == 5);
        r2 = SysReAllocStringLen(&b, NULL, 500);
        if (b) {
            gr_len = (int)SysStringLen(b);
            gr_kept = (wcsncmp(b, L"hello", 5) == 0 && b[500] == 0);
        }
        r3 = b ? SysReAllocStringLen(&b, b + 1, 3) : 0;
        sl_ok = (b && wcscmp(b, L"ell") == 0);
        if (b) SysFreeString(b);
        emp = SysAllocString(L"");
        c1 = VarBstrCmp(NULL, emp, 0x0409, 0);
        c2 = VarBstrCmp(NULL, NULL, 0, 0);
        if (emp) SysFreeString(emp);
        g_ret = 1; g_err = 0;
        ROW("al10=%d/%d/%d sh5=%d/%d gr500=%d/%d/%d sl=%d/%d cmp=%ld/%ld",
            al_nn, al_len, al_nul, r1 != 0, sh_ok, r2 != 0, gr_len, gr_kept,
            r3 != 0, sl_ok, (long)c1, (long)c2);
    }

    if (CASE("S121-LU-38.oleaut_safearray_zero_null_neg_lbound")) {
        SAFEARRAY *sa0 = SafeArrayCreateVector(VT_UI1, 0, 0);
        LONG lb0 = 99, ub0 = 99, ubn = 99, idx = -5, v = 123, got = 0;
        void *pv = NULL;
        HRESULT hr_ad = E_FAIL, hr_p = E_FAIL, hr_g = E_FAIL;
        SAFEARRAY *san = SafeArrayCreateVector(VT_I4, -5, 3);
        UINT d0, e0;
        if (sa0) {
            SafeArrayGetLBound(sa0, 1, &lb0);
            SafeArrayGetUBound(sa0, 1, &ub0);
            hr_ad = SafeArrayAccessData(sa0, &pv);
            if (SUCCEEDED(hr_ad)) SafeArrayUnaccessData(sa0);
            SafeArrayDestroy(sa0);
        }
        if (san) {
            hr_p = SafeArrayPutElement(san, &idx, &v);
            hr_g = SafeArrayGetElement(san, &idx, &got);
            SafeArrayGetUBound(san, 1, &ubn);
            SafeArrayDestroy(san);
        }
        d0 = SafeArrayGetDim(NULL);
        e0 = SafeArrayGetElemsize(NULL);
        g_ret = 1; g_err = 0;
        ROW("sa0=%d/%ld/%ld/%08lX neg=%d/%ld/%08lX/%08lX/%ld nul=%u/%u",
            sa0 != NULL, lb0, ub0, (unsigned long)hr_ad,
            san != NULL, ubn, (unsigned long)hr_p, (unsigned long)hr_g, got, d0, e0);
    }

    if (CASE("S121-LU-39.oleaut_safearray_redim_shrink_grow")) {
        SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 4);
        SAFEARRAY *sa0 = SafeArrayCreateVector(VT_I4, 0, 0);
        SAFEARRAYBOUND b1 = { 2, 0 }, b2 = { 6, -3 }, b3 = { 3, 0 };
        HRESULT hr1 = E_FAIL, hr2 = E_FAIL, hr3 = E_FAIL;
        LONG ub1 = 99, v1 = 0, lb2 = 99, ub2 = 99, g0 = 99, g1 = 99, g2 = 99, g3 = 99, v0 = 99;
        LONG i;
        if (sa) {
            for (i = 0; i < 4; i++) { LONG val = (i + 1) * 10; SafeArrayPutElement(sa, &i, &val); }
            hr1 = SafeArrayRedim(sa, &b1);
            SafeArrayGetUBound(sa, 1, &ub1);
            i = 1; SafeArrayGetElement(sa, &i, &v1);
            hr2 = SafeArrayRedim(sa, &b2);
            SafeArrayGetLBound(sa, 1, &lb2);
            SafeArrayGetUBound(sa, 1, &ub2);
            i = -3; SafeArrayGetElement(sa, &i, &g0);
            i = -2; SafeArrayGetElement(sa, &i, &g1);
            i = -1; SafeArrayGetElement(sa, &i, &g2);
            i = 2;  SafeArrayGetElement(sa, &i, &g3);
            SafeArrayDestroy(sa);
        }
        if (sa0) {
            hr3 = SafeArrayRedim(sa0, &b3);
            i = 2; SafeArrayGetElement(sa0, &i, &v0);
            SafeArrayDestroy(sa0);
        }
        g_ret = 1; g_err = 0;
        ROW("sh=%08lX/%ld/%ld gr=%08lX/%ld..%ld/%ld,%ld,%ld,%ld gr0=%08lX/%ld",
            (unsigned long)hr1, ub1, v1,
            (unsigned long)hr2, lb2, ub2, g0, g1, g2, g3,
            (unsigned long)hr3, v0);
    }

    if (CASE("S121-LU-40.ole32_coinit_mismatch_extra_uninit")) {
        LU40Res r;
        HANDLE th;
        char be[16];
        memset(&r, 0, sizeof r);
        th = CreateThread(NULL, 0, lu40_thread, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("h1=%08lX h2=%08lX h3=%08lX a1=%08lX a2=%08lX ex=%s",
            (unsigned long)r.h1, (unsigned long)r.h2, (unsigned long)r.h3,
            (unsigned long)r.a1, (unsigned long)r.a2, fmt_err(r.e_ex, be));
    }

    if (CASE("S121-LU-41.ole32_cocreateguid_stringfromguid2")) {
        volatile HRESULT hr_n = E_FAIL;
        volatile DWORD xn = 0;
        GUID g;
        HRESULT hr_ok;
        WCHAR buf[40];
        int v4, r38, r39, r0, rn1, rn2, fmt_ok;
        WCHAR c38;
        memset(&g, 0, sizeof g);
        g_exc = 0; TRY hr_n = CoCreateGuid(NULL); CATCH xn = g_exc; g_exc = 0;
        hr_ok = CoCreateGuid(&g);
        v4 = (((g.Data3 >> 12) == 4) && ((g.Data4[0] >> 6) == 2));
        buf[0] = L'Z';
        r38 = StringFromGUID2(&g, buf, 38); c38 = buf[0];
        r39 = StringFromGUID2(&g, buf, 39);
        fmt_ok = (buf[0] == L'{' && buf[37] == L'}' && buf[38] == 0);
        r0 = StringFromGUID2(&g, buf, 0);
        rn1 = StringFromGUID2(NULL, buf, 40);
        rn2 = StringFromGUID2(&g, NULL, 40);
        g_ret = 1; g_err = 0;
        ROW("cgn=%08lX/%08lX cg=%08lX/%d s38=%d/%u s39=%d/%d s0=%d sn=%d/%d",
            (unsigned long)hr_n, (unsigned long)xn, (unsigned long)hr_ok, v4,
            r38, (unsigned)c38, r39, fmt_ok, r0, rn1, rn2);
    }

    if (CASE("S121-LU-42.ole32_istream_null_pcb_self_copy")) {
        IStream *shg = NULL, *sms = NULL;
        char b_hg[128], b_ms[128];
        CreateStreamOnHGlobal(NULL, TRUE, &shg);
        lu42_run_stream(shg, b_hg);
        if (shg) shg->lpVtbl->Release(shg);
        sms = s121_create_mem_stream();
        lu42_run_stream(sms, b_ms);
        if (sms) sms->lpVtbl->Release(sms);
        g_ret = 1; g_err = 0;
        ROW("hg=%s ms=%s", b_hg, b_ms);
    }

    if (CASE("S121-LU-43.ole32_istream_eof_seek_read_bof")) {
        IStream *shg = NULL, *sms = NULL;
        char b_hg[128], b_ms[128];
        CreateStreamOnHGlobal(NULL, TRUE, &shg);
        lu43_run_stream(shg, b_hg);
        if (shg) shg->lpVtbl->Release(shg);
        sms = s121_create_mem_stream();
        lu43_run_stream(sms, b_ms);
        if (sms) sms->lpVtbl->Release(sms);
        g_ret = 1; g_err = 0;
        ROW("hg={%s} ms={%s}", b_hg, b_ms);
    }

    if (CASE("S121-LU-44.oleaut_varcmp_and_varbstrcat_null")) {
        VARIANT ve, vn, vi0, vi1, vr1, vbn, vbe;
        HRESULT c1, c2, c3, c4, k1, k2;
        BSTR bhi = SysAllocString(L"hi"), o1 = NULL, o2 = NULL;
        int ok1, ok2, len2;
        VariantInit(&ve);
        VariantInit(&vn); V_VT(&vn) = VT_NULL;
        VariantInit(&vi0); V_VT(&vi0) = VT_I4; V_I4(&vi0) = 0;
        VariantInit(&vi1); V_VT(&vi1) = VT_I4; V_I4(&vi1) = 1;
        VariantInit(&vr1); V_VT(&vr1) = VT_R8; V_R8(&vr1) = 1.0;
        VariantInit(&vbn); V_VT(&vbn) = VT_BSTR; V_BSTR(&vbn) = NULL;
        VariantInit(&vbe); V_VT(&vbe) = VT_BSTR; V_BSTR(&vbe) = SysAllocString(L"");
        c1 = VarCmp(&ve, &vi0, 0x0409, 0);
        c2 = VarCmp(&vn, &vi0, 0x0409, 0);
        c3 = VarCmp(&vbn, &vbe, 0x0409, 0);
        c4 = VarCmp(&vi1, &vr1, 0x0409, 0);
        k1 = VarBstrCat(NULL, bhi, &o1);
        ok1 = (o1 && wcscmp(o1, L"hi") == 0);
        k2 = VarBstrCat(NULL, NULL, &o2);
        ok2 = (o2 != NULL);
        len2 = o2 ? (int)SysStringLen(o2) : -1;
        if (o1) SysFreeString(o1);
        if (o2) SysFreeString(o2);
        if (bhi) SysFreeString(bhi);
        VariantClear(&vbe);
        g_ret = 1; g_err = 0;
        ROW("ei=%ld ni=%ld bn=%ld ir=%ld cat1=%08lX/%d cat0=%08lX/%d/%d",
            (long)c1, (long)c2, (long)c3, (long)c4, (unsigned long)k1, ok1, (unsigned long)k2, ok2, len2);
    }

    if (CASE("S121-LU-45.ole32_coinit_reserved_and_flags")) {
        LU45Res r;
        HANDLE th;
        memset(&r, 0, sizeof r);
        th = CreateThread(NULL, 0, lu45_thread, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("r1=%08lX r2=%08lX hi=%08lX fl=%08lX",
            (unsigned long)r.r1, (unsigned long)r.r2, (unsigned long)r.hi, (unsigned long)r.fl);
    }
}

/* ==========================================================================
 * GROUP 8: lu_shl (S121-LU-46 .. S121-LU-56)
 * ========================================================================== */
static const GUID G_IID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48 } };
static const GUID G_IID_ID2D1Factory   = { 0x06152247, 0x6f50, 0x465a, { 0x92,0x45,0x11,0x8b,0xfd,0x3b,0x60,0x07 } };

typedef struct {
    FLOAT left, top, width, widthIncludingTrailingWhitespace, height, layoutWidth, layoutHeight;
    UINT32 maxBidiReorderingDepth, lineCount;
} S121_DW_METRICS;

typedef struct { FLOAT left, top, right, bottom; } S121_D2D_RECT;
typedef struct { S121_D2D_RECT rect; FLOAT radiusX, radiusY; } S121_D2D_RRECT;

static void fmt_shl_ptr(const WCHAR *p, char out[32])
{
    if (!p) { strcpy(out, "NULL"); return; }
    if (!*p) { strcpy(out, "<END>"); return; }
    w_to_utf8_safe(p, out, 32);
}

static void grp_lu_shl(int arg)
{
    HINSTANCE hinst = GetModuleHandleW(NULL);
    (void)arg;

    if (CASE("S121-LU-46.shlwapi_path_find_name_ext_weird")) {
        char fn_nl[32], fn_sl[32], fn_dr[32], fn_tr[32];
        char ex_nl[32], ex_sl[32], ex_dr[32], ex_dd[32], ex_sp[32], ex_ex[32];
        fmt_shl_ptr(PathFindFileNameW(NULL), fn_nl);
        fmt_shl_ptr(PathFindFileNameW(L"dir.v1/file"), fn_sl);
        fmt_shl_ptr(PathFindFileNameW(L"C:foo.txt"), fn_dr);
        fmt_shl_ptr(PathFindFileNameW(L"C:\\dir\\"), fn_tr);
        fmt_shl_ptr(PathFindExtensionW(NULL), ex_nl);
        fmt_shl_ptr(PathFindExtensionW(L"dir.v1/file"), ex_sl);
        fmt_shl_ptr(PathFindExtensionW(L"C:foo.txt"), ex_dr);
        fmt_shl_ptr(PathFindExtensionW(L"a..b"), ex_dd);
        fmt_shl_ptr(PathFindExtensionW(L"a.b c"), ex_sp);
        fmt_shl_ptr(PathFindExtensionW(L"\\\\?\\C:\\a\\b.txt"), ex_ex);
        g_ret = 1; g_err = 0;
        ROW("fn_nl=%s fn_sl=%s fn_dr=%s fn_tr=%s ext_nl=%s ext_sl=%s ext_dr=%s ext_dd=%s ext_sp=%s ext_ext=%s",
            fn_nl, fn_sl, fn_dr, fn_tr, ex_nl, ex_sl, ex_dr, ex_dd, ex_sp, ex_ex);
    }

    if (CASE("S121-LU-47.shlwapi_path_remove_combine_append")) {
        WCHAR b[MAX_PATH];
        char s_r[32], s_dr[32], s_fs[32], s_ex[32];
        char c_na[32], c_dn[32], c_ab[32], c_fs[32], a1s[32], a2s[32];
        BOOL rm_e, rm_r, rm_dr, rm_fs, rm_ex, ap1, ap2;
        LPWSTR p_na, p_dn, p_nn, p_ab, p_fs;
        b[0] = 0; rm_e = PathRemoveFileSpecW(b);
        wcscpy(b, L"C:\\"); rm_r = PathRemoveFileSpecW(b); w_to_utf8_safe(b, s_r, sizeof s_r);
        wcscpy(b, L"C:foo"); rm_dr = PathRemoveFileSpecW(b); w_to_utf8_safe(b, s_dr, sizeof s_dr);
        wcscpy(b, L"a/b"); rm_fs = PathRemoveFileSpecW(b); w_to_utf8_safe(b, s_fs, sizeof s_fs);
        wcscpy(b, L"\\\\?\\C:\\a\\b"); rm_ex = PathRemoveFileSpecW(b); w_to_utf8_safe(b, s_ex, sizeof s_ex);
        p_na = PathCombineW(b, NULL, L"a"); w_to_utf8_safe(p_na ? b : L"", c_na, sizeof c_na);
        p_dn = PathCombineW(b, L"C:\\d", NULL); w_to_utf8_safe(p_dn ? b : L"", c_dn, sizeof c_dn);
        p_nn = PathCombineW(b, NULL, NULL);
        p_ab = PathCombineW(b, L"C:\\d", L"\\abs"); w_to_utf8_safe(p_ab ? b : L"", c_ab, sizeof c_ab);
        p_fs = PathCombineW(b, L"C:\\d", L"a/b"); w_to_utf8_safe(p_fs ? b : L"", c_fs, sizeof c_fs);
        wcscpy(b, L"C:\\d"); ap1 = PathAppendW(b, L"\\sub"); w_to_utf8_safe(b, a1s, sizeof a1s);
        wcscpy(b, L"C:\\d"); ap2 = PathAppendW(b, L"\\\\srv\\sh"); w_to_utf8_safe(b, a2s, sizeof a2s);
        g_ret = 1; g_err = 0;
        ROW("rm_e=%d rm_r=%d/%s rm_dr=%d/%s rm_fs=%d/%s rm_ext=%d/%s cb_na=%d/%s cb_dn=%d/%s cb_nn=%d cb_abs=%d/%s cb_fs=%d/%s ap1=%d/%s ap2=%d/%s",
            rm_e != 0, rm_r != 0, s_r, rm_dr != 0, s_dr, rm_fs != 0, s_fs, rm_ex != 0, s_ex,
            p_na != NULL, c_na, p_dn != NULL, c_dn, p_nn != NULL, p_ab != NULL, c_ab, p_fs != NULL, c_fs,
            ap1 != 0, a1s, ap2 != 0, a2s);
    }

    if (CASE("S121-LU-48.shlwapi_strtointex_and_strstr")) {
        int v0 = 77, v1 = 77, vn1 = 77, vsp = 77, vbx = 77, vnl = 77, vov = 77;
        BOOL r0, r1, rn1, rsp, rbx, rnl, rov;
        const WCHAR *hay = L"Hello";
        const WCHAR *emp = L"";
        PCWSTR p1, p2, p3, p4;
        r0 = StrToIntExW(L"0x10", STIF_DEFAULT, &v0);
        r1 = StrToIntExW(L"0x10", STIF_SUPPORT_HEX, &v1);
        rn1 = StrToIntExW(L"-0x10", STIF_SUPPORT_HEX, &vn1);
        rsp = StrToIntExW(L"  +42abc", STIF_DEFAULT, &vsp);
        rbx = StrToIntExW(L"0x", STIF_SUPPORT_HEX, &vbx);
        rnl = StrToIntExW(NULL, STIF_DEFAULT, &vnl);
        rov = StrToIntExW(L"99999999999", STIF_DEFAULT, &vov);
        p1 = StrStrW(hay, L"");
        p2 = StrStrIW(hay, L"");
        p3 = StrStrIW(hay, NULL);
        p4 = StrStrIW(emp, L"");
        g_ret = 1; g_err = 0;
        ROW("h0=%d/%d h1=%d/%d nh1=%d/%d sp=%d/%d badx=%d/%d nl=%d/%d ov=%d/%d ss=%c ssi=%c ssn=%c sse=%c",
            r0 != 0, v0, r1 != 0, v1, rn1 != 0, vn1, rsp != 0, vsp, rbx != 0, vbx, rnl != 0, vnl, rov != 0, vov,
            p1 == hay ? 'H' : (p1 ? 'O' : 'N'), p2 == hay ? 'H' : (p2 ? 'O' : 'N'),
            p3 ? 'O' : 'N', p4 == emp ? 'H' : (p4 ? 'O' : 'N'));
    }

    if (CASE("S121-LU-49.shlwapi_url_canon_combine_frompath")) {
        WCHAR out[128];
        char sc[64], ssp[64], scb[64], sfp1[64];
        DWORD n, nq, n2;
        HRESULT hr_e, hr_c, hr_sp, hr_q, hr_cb, hr_fp1, hr_fp2;
        n = 128; hr_e = UrlCanonicalizeW(L"", out, &n, 0);
        n2 = 128; hr_c = UrlCanonicalizeW(L"  http://Example.COM/a\tb/c/../d  ", out, &n2, 0);
        w_to_utf8_safe(SUCCEEDED(hr_c) ? out : L"", sc, sizeof sc);
        n2 = 128; hr_sp = UrlCanonicalizeW(L"http://a.com/x y", out, &n2, URL_ESCAPE_SPACES_ONLY);
        w_to_utf8_safe(SUCCEEDED(hr_sp) ? out : L"", ssp, sizeof ssp);
        nq = 0; hr_q = UrlCombineW(L"http://a.com/p/q/r", L"../x", NULL, &nq, 0);
        n2 = 128; hr_cb = UrlCombineW(L"http://a.com/p/q/r", L"../x", out, &n2, 0);
        w_to_utf8_safe(SUCCEEDED(hr_cb) ? out : L"", scb, sizeof scb);
        n2 = 128; hr_fp1 = UrlCreateFromPathW(L"C:\\a b\\c.txt", out, &n2, 0);
        w_to_utf8_safe(SUCCEEDED(hr_fp1) ? out : L"", sfp1, sizeof sfp1);
        n2 = 128; hr_fp2 = UrlCreateFromPathW(L"file:///C:/a", out, &n2, 0);
        g_ret = 1; g_err = 0;
        ROW("emp=%08lX/%lu can=%08lX/%s sp=%08lX/%s cbq=%08lX/%lu cb=%08lX/%s fp1=%08lX/%s fp2=%08lX",
            (unsigned long)hr_e, (unsigned long)n, (unsigned long)hr_c, sc, (unsigned long)hr_sp, ssp,
            (unsigned long)hr_q, (unsigned long)nq, (unsigned long)hr_cb, scb,
            (unsigned long)hr_fp1, sfp1, (unsigned long)hr_fp2);
    }

    if (CASE("S121-LU-50.propsys_propvariant_clear_null_badvt")) {
        PROPVARIANT pv;
        HRESULT hr_nl, hr_i4, hr_ws0, hr_ws1, hr_bad, hr_fa;
        int i4_z, bad_z;
        hr_nl = PropVariantClear(NULL);
        memset(&pv, 0xAA, sizeof pv); pv.vt = VT_I4; pv.lVal = 42;
        hr_i4 = PropVariantClear(&pv);
        i4_z = (pv.vt == 0 && pv.lVal == 0 && pv.wReserved1 == 0);
        memset(&pv, 0, sizeof pv); pv.vt = VT_LPWSTR; pv.pwszVal = NULL;
        hr_ws0 = PropVariantClear(&pv);
        memset(&pv, 0, sizeof pv); pv.vt = VT_LPWSTR;
        pv.pwszVal = (LPWSTR)CoTaskMemAlloc(8);
        if (pv.pwszVal) wcscpy(pv.pwszVal, L"ok");
        hr_ws1 = PropVariantClear(&pv);
        memset(&pv, 0, sizeof pv); pv.vt = 999; pv.lVal = 77;
        hr_bad = PropVariantClear(&pv);
        bad_z = (pv.vt == 0);
        hr_fa = FreePropVariantArray(0, NULL);
        g_ret = 1; g_err = 0;
        ROW("nl=%08lX i4=%08lX/%d ws0=%08lX ws1=%08lX bad=%08lX/%d fa=%08lX",
            (unsigned long)hr_nl, (unsigned long)hr_i4, i4_z,
            (unsigned long)hr_ws0, (unsigned long)hr_ws1,
            (unsigned long)hr_bad, bad_z, (unsigned long)hr_fa);
    }

    if (CASE("S121-LU-51.propsys_propvariant_to_int32_bool")) {
        HMODULE pm = LoadLibraryW(L"propsys.dll");
        typedef HRESULT (WINAPI *p_pi32)(const PROPVARIANT *, LONG *);
        typedef HRESULT (WINAPI *p_pbool)(const PROPVARIANT *, BOOL *);
        p_pi32 f_i32 = pm ? (p_pi32)GET(pm, "PropVariantToInt32") : NULL;
        p_pbool f_bool = pm ? (p_pbool)GET(pm, "PropVariantToBoolean") : NULL;
        PROPVARIANT pv;
        LONG v_emp = -1, v_25 = -1, v_35 = -1, v_sp = -1, v_hx = -1, v_bt = -1, v_v1 = -1, v_v2 = -1;
        LONG arr1[1] = { 99 }, arr2[2] = { 99, 100 };
        BOOL b_1 = -1, b_i = -1, b_s = -1;
        HRESULT h_emp = E_FAIL, h_25 = E_FAIL, h_35 = E_FAIL, h_sp = E_FAIL, h_hx = E_FAIL;
        HRESULT h_bt = E_FAIL, h_v1 = E_FAIL, h_v2 = E_FAIL, h_b1 = E_FAIL, h_bi = E_FAIL, h_bs = E_FAIL;
        if (f_i32 && f_bool) {
            memset(&pv, 0, sizeof pv); pv.vt = VT_EMPTY; h_emp = f_i32(&pv, &v_emp);
            memset(&pv, 0, sizeof pv); pv.vt = VT_R8; pv.dblVal = 2.5; h_25 = f_i32(&pv, &v_25);
            memset(&pv, 0, sizeof pv); pv.vt = VT_R8; pv.dblVal = 3.5; h_35 = f_i32(&pv, &v_35);
            memset(&pv, 0, sizeof pv); pv.vt = VT_LPWSTR; pv.pwszVal = L" 42 "; h_sp = f_i32(&pv, &v_sp);
            memset(&pv, 0, sizeof pv); pv.vt = VT_LPWSTR; pv.pwszVal = L"0x10"; h_hx = f_i32(&pv, &v_hx);
            memset(&pv, 0, sizeof pv); pv.vt = VT_BOOL; pv.boolVal = VARIANT_TRUE; h_bt = f_i32(&pv, &v_bt);
            memset(&pv, 0, sizeof pv); pv.vt = VT_VECTOR | VT_I4; pv.cal.cElems = 1; pv.cal.pElems = arr1; h_v1 = f_i32(&pv, &v_v1);
            memset(&pv, 0, sizeof pv); pv.vt = VT_VECTOR | VT_I4; pv.cal.cElems = 2; pv.cal.pElems = arr2; h_v2 = f_i32(&pv, &v_v2);
            memset(&pv, 0, sizeof pv); pv.vt = VT_BOOL; pv.boolVal = 1; h_b1 = f_bool(&pv, &b_1);
            memset(&pv, 0, sizeof pv); pv.vt = VT_I4; pv.lVal = 5; h_bi = f_bool(&pv, &b_i);
            memset(&pv, 0, sizeof pv); pv.vt = VT_LPWSTR; pv.pwszVal = L"true"; h_bs = f_bool(&pv, &b_s);
        }
        if (pm) FreeLibrary(pm);
        g_ret = 1; g_err = 0;
        ROW("emp=%08lX/%ld r25=%08lX/%ld r35=%08lX/%ld sp42=%08lX/%ld hex=%08lX/%ld bt=%08lX/%ld v1=%08lX/%ld v2=%08lX b1=%08lX/%d bi=%08lX/%d bs=%08lX/%d",
            (unsigned long)h_emp, v_emp, (unsigned long)h_25, v_25, (unsigned long)h_35, v_35,
            (unsigned long)h_sp, v_sp, (unsigned long)h_hx, v_hx, (unsigned long)h_bt, v_bt,
            (unsigned long)h_v1, v_v1, (unsigned long)h_v2,
            (unsigned long)h_b1, b_1 != 0, (unsigned long)h_bi, b_i != 0, (unsigned long)h_bs, b_s != 0);
    }

    if (CASE("S121-LU-52.dwrite_textformat_layout_empty_fltmax")) {
        HMODULE dm = LoadLibraryW(L"dwrite.dll");
        typedef HRESULT (WINAPI *p_dwcf)(int, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_ctf)(void *, const WCHAR *, void *, int, int, int, FLOAT, const WCHAR *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_ctl)(void *, const WCHAR *, UINT32, void *, FLOAT, FLOAT, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_gm)(void *, S121_DW_METRICS *);
        p_dwcf f_cf = dm ? (p_dwcf)GET(dm, "DWriteCreateFactory") : NULL;
        void *fac = NULL, *tf1 = NULL, *tf2 = NULL, *l0 = NULL, *le = NULL, *lfm = NULL, *lng = NULL;
        HRESULT hr_ef = E_FAIL, hr_nl = E_FAIL, hr_l0 = E_FAIL, hr_le = E_FAIL, hr_fm = E_FAIL, hr_ng = E_FAIL;
        UINT32 lc = 0;
        int w0 = 0, hp = 0;
        if (f_cf && SUCCEEDED(f_cf(0 /* SHARED */, &G_IID_IDWriteFactory, &fac)) && fac) {
            p_ctf fn_ctf = (p_ctf)vtbl_of(fac)[15];
            p_ctl fn_ctl = (p_ctl)vtbl_of(fac)[18];
            hr_ef = fn_ctf(fac, L"", NULL, 400, 0, 5, 12.0f, L"", &tf1);
            hr_nl = fn_ctf(fac, L"Segoe UI", NULL, 400, 0, 5, 12.0f, NULL, &tf2);
            if (tf2) com_rel(tf2);
            if (tf1) {
                hr_l0 = fn_ctl(fac, NULL, 0, tf1, 100.0f, 100.0f, &l0);
                if (l0) com_rel(l0);
                hr_le = fn_ctl(fac, L"", 0, tf1, 0.0f, 0.0f, &le);
                if (le) {
                    S121_DW_METRICS m;
                    p_gm fn_gm = (p_gm)vtbl_of(le)[60];
                    memset(&m, 0, sizeof m);
                    if (SUCCEEDED(fn_gm(le, &m))) { lc = m.lineCount; w0 = (m.width == 0.0f); hp = (m.height > 0.0f); }
                    com_rel(le);
                }
                hr_fm = fn_ctl(fac, L"Hi", 2, tf1, FLT_MAX, FLT_MAX, &lfm);
                if (lfm) com_rel(lfm);
                hr_ng = fn_ctl(fac, L"Hi", 2, tf1, -1.0f, 100.0f, &lng);
                if (lng) com_rel(lng);
                com_rel(tf1);
            }
            com_rel(fac);
        }
        if (dm) FreeLibrary(dm);
        g_ret = 1; g_err = 0;
        ROW("ef=%08lX nl=%08lX l0=%08lX le=%08lX/%lu/%d/%d fm=%08lX ng=%08lX",
            (unsigned long)hr_ef, (unsigned long)hr_nl, (unsigned long)hr_l0,
            (unsigned long)hr_le, (unsigned long)lc, w0, hp,
            (unsigned long)hr_fm, (unsigned long)hr_ng);
    }

    if (CASE("S121-LU-53.d2d1_factory_geom_inverted_empty")) {
        HMODULE dm = LoadLibraryW(L"d2d1.dll");
        typedef HRESULT (WINAPI *p_d2cf)(int, const GUID *, const void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_crg)(void *, const S121_D2D_RECT *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_crrg)(void *, const S121_D2D_RRECT *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_cpg)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_gb)(void *, const void *, S121_D2D_RECT *);
        typedef HRESULT (STDMETHODCALLTYPE *p_open)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_close)(void *);
        p_d2cf f_cf = dm ? (p_d2cf)GET(dm, "D2D1CreateFactory") : NULL;
        void *fac = NULL, *rg = NULL, *rrg = NULL, *pg = NULL, *sk = NULL;
        HRESULT hr1 = E_FAIL, hr2 = E_FAIL, hr3 = E_FAIL;
        S121_D2D_RECT b1 = { 0 }, b2 = { 0 }, b3 = { 0 };
        int b2_ok = 0, emp_inv = 0;
        if (f_cf && SUCCEEDED(f_cf(0 /* SINGLE_THREADED */, &G_IID_ID2D1Factory, NULL, &fac)) && fac) {
            p_crg fn_crg = (p_crg)vtbl_of(fac)[5];
            p_crrg fn_crrg = (p_crrg)vtbl_of(fac)[6];
            p_cpg fn_cpg = (p_cpg)vtbl_of(fac)[10];
            S121_D2D_RECT inv = { 10.0f, 20.0f, 2.0f, 5.0f };
            S121_D2D_RRECT rr = { { 0.0f, 0.0f, 20.0f, 20.0f }, -2.0f, -2.0f };
            hr1 = fn_crg(fac, &inv, &rg);
            if (rg) { ((p_gb)vtbl_of(rg)[4])(rg, NULL, &b1); com_rel(rg); }
            hr2 = fn_crrg(fac, &rr, &rrg);
            if (rrg) {
                if (SUCCEEDED(((p_gb)vtbl_of(rrg)[4])(rrg, NULL, &b2)))
                    b2_ok = (b2.left == 0.0f && b2.top == 0.0f && b2.right == 20.0f && b2.bottom == 20.0f);
                com_rel(rrg);
            }
            if (SUCCEEDED(fn_cpg(fac, &pg)) && pg) {
                if (SUCCEEDED(((p_open)vtbl_of(pg)[17])(pg, &sk)) && sk) {
                    ((p_close)vtbl_of(sk)[9])(sk);
                    com_rel(sk);
                }
                hr3 = ((p_gb)vtbl_of(pg)[4])(pg, NULL, &b3);
                emp_inv = (b3.left > b3.right);
                com_rel(pg);
            }
            com_rel(fac);
        }
        if (dm) FreeLibrary(dm);
        g_ret = 1; g_err = 0;
        ROW("inv=%08lX/%d,%d,%d,%d rr=%08lX/%d emp=%08lX/%d",
            (unsigned long)hr1, (int)b1.left, (int)b1.top, (int)b1.right, (int)b1.bottom,
            (unsigned long)hr2, b2_ok, (unsigned long)hr3, emp_inv);
    }

    if (CASE("S121-LU-54.shlwapi_path_addext_unquote_pretty")) {
        typedef BOOL (WINAPI *p_pus)(LPWSTR);
        HMODULE sm = GetModuleHandleW(L"shlwapi.dll");
        p_pus fn_pus = sm ? (p_pus)GET(sm, "PathUnquoteSpacesW") : NULL;
        WCHAR b[64];
        char s1[32], s2[32], u1s[32], u3s[32], p1s[32];
        BOOL r1, r2, r3, u1 = 0, u2 = 0, u3 = 0, p1, p2;
        wcscpy(b, L"C:\\foo"); r1 = PathAddExtensionW(b, NULL); w_to_utf8_safe(b, s1, sizeof s1);
        wcscpy(b, L"C:\\foo"); r2 = PathAddExtensionW(b, L""); w_to_utf8_safe(b, s2, sizeof s2);
        wcscpy(b, L"C:\\foo.txt"); r3 = PathAddExtensionW(b, L".log");
        wcscpy(b, L"\"a\""); u1 = fn_pus ? fn_pus(b) : 0; w_to_utf8_safe(b, u1s, sizeof u1s);
        wcscpy(b, L"\"a"); u2 = fn_pus ? fn_pus(b) : 0;
        wcscpy(b, L"\"\""); u3 = fn_pus ? fn_pus(b) : 0; w_to_utf8_safe(b, u3s, sizeof u3s);
        wcscpy(b, L"HELLO"); p1 = PathMakePrettyW(b); w_to_utf8_safe(b, p1s, sizeof p1s);
        wcscpy(b, L"Hello"); p2 = PathMakePrettyW(b);
        g_ret = 1; g_err = 0;
        ROW("ext_nl=%d/%s ext_em=%d/%s ext_has=%d uq1=%d/%s uq2=%d uq3=%d/%s pr1=%d/%s pr2=%d",
            r1 != 0, s1, r2 != 0, s2, r3 != 0, u1 != 0, u1s, u2 != 0, u3 != 0, u3s, p1 != 0, p1s, p2 != 0);
    }

    if (CASE("S121-LU-55.comctl_edit_limittext_zero_replacesel")) {
        HWND p = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 100, 40, NULL, NULL, hinst, NULL);
        HWND ed = CreateWindowExW(0, L"Edit", L"", WS_CHILD, 0, 0, 80, 20, p, NULL, hinst, NULL);
        LRESULT l4, l0, r_rep;
        int len_wt;
        WCHAR txt[32] = { 0 };
        char txts[32];
        SendMessageW(ed, EM_SETLIMITTEXT, 4, 0);
        l4 = SendMessageW(ed, EM_GETLIMITTEXT, 0, 0);
        SetWindowTextW(ed, L"12345678");
        len_wt = GetWindowTextLengthW(ed);
        SendMessageW(ed, EM_SETLIMITTEXT, 0, 0);
        l0 = SendMessageW(ed, EM_GETLIMITTEXT, 0, 0);
        SendMessageW(ed, EM_SETSEL, 0, 2);
        r_rep = SendMessageW(ed, EM_REPLACESEL, FALSE, 0);
        GetWindowTextW(ed, txt, 32);
        w_to_utf8_safe(txt, txts, sizeof txts);
        DestroyWindow(p);
        g_ret = 1; g_err = 0;
        ROW("l4=%lld wt_len=%d l0_big=%d rep=%lld/%s",
            (long long)l4, len_wt, l0 > 1000, (long long)r_rep, txts);
    }

    if (CASE("S121-LU-56.u32_global_atom_int_vs_str_edges")) {
        WCHAR buf[32] = { 0 };
        char s1[32], b0[16], bbig[16];
        ATOM a1, d1, a0, abig, ahex, as, af;
        UINT ln1;
        DWORD e0, ebig;
        a1 = GlobalAddAtomW(L"#1234");
        ln1 = GlobalGetAtomNameW(a1, buf, 32);
        w_to_utf8_safe(buf, s1, sizeof s1);
        d1 = GlobalDeleteAtom(a1);
        SetLastError(SEED); a0 = GlobalAddAtomW(L"#0"); e0 = GetLastError();
        SetLastError(SEED); abig = GlobalAddAtomW(L"#65536"); ebig = GetLastError();
        if (abig >= 0xC000u) GlobalDeleteAtom(abig);
        ahex = GlobalAddAtomW(L"#0x10");
        if (ahex >= 0xC000u) GlobalDeleteAtom(ahex);
        as = GlobalAddAtomW(L"S121_Atom_56");
        af = GlobalFindAtomW(L"s121_atom_56");
        if (as >= 0xC000u) GlobalDeleteAtom(as);
        g_ret = 1; g_err = 0;
        ROW("i1234=%u/%u/%s/%u a0=%d/%s abig=%d/%s ahex_hi=%d ci=%d",
            (unsigned)a1, ln1, s1, (unsigned)d1,
            a0 == 0 ? 0 : (a0 >= 0xC000u ? 2 : 1), fmt_err(e0, b0),
            abig == 0 ? 0 : (abig >= 0xC000u ? 2 : 1), fmt_err(ebig, bbig),
            ahex >= 0xC000u, (as >= 0xC000u && as == af));
    }

    if (CASE("S121-LU-57.oleaut_variantinit_nonnull_bytes")) {
        VARIANT v;
        const BYTE *p = (const BYTE *)&v;
        size_t i;
        int rest_aa = 1, rest_zero = 1;
        memset(&v, 0xAA, sizeof v);
        VariantInit(&v);
        for (i = sizeof(VARTYPE); i < sizeof v; i++) {
            if (p[i] != 0xAA) rest_aa = 0;
            if (p[i] != 0x00) rest_zero = 0;
        }
        g_ret = 1; g_err = 0;
        ROW("vt=%u rest_aa=%d rest_zero=%d", (unsigned)V_VT(&v), rest_aa, rest_zero);
    }
}

/* ==========================================================================
 * GROUP 9: oss_io (S121-OSS-01 .. S121-OSS-11)
 * ========================================================================== */
typedef NTS (NTAPI *p_NtQueryInformationFile)(HANDLE, Iosb *, void *, ULONG, ULONG);
typedef NTS (NTAPI *p_NtSetInformationFile)(HANDLE, Iosb *, void *, ULONG, ULONG);

typedef struct {
    LONGLONG AllocationSize;
    LONGLONG EndOfFile;
    ULONG NumberOfLinks;
    BOOLEAN DeletePending;
    BOOLEAN Directory;
} S121_FILE_STD_INFO;

typedef struct {
    ULONG FileNameLength;
    WCHAR FileName[260];
} S121_FILE_NAME_INFO;

typedef struct {
    union {
        BOOLEAN ReplaceIfExists;
        ULONG Flags;
    } u;
    HANDLE RootDirectory;
    ULONG FileNameLength;
    WCHAR FileName[260];
} S121_FILE_RENAME_INFO;

typedef struct {
    HANDLE Port;
    ULONG_PTR Key;
} S121_FILE_COMP_INFO;

static volatile LONG g_oss05_apc_ran;
static void CALLBACK oss05_apc_cb(ULONG_PTR p) { (void)p; InterlockedIncrement(&g_oss05_apc_ran); }

static void grp_oss_io(int arg)
{
    p_NtQueryInformationFile fn_qif = (p_NtQueryInformationFile)GET(g_nt, "NtQueryInformationFile");
    p_NtSetInformationFile fn_sif = (p_NtSetInformationFile)GET(g_nt, "NtSetInformationFile");
    (void)arg;
    wsa_ensure();

    if (CASE("S121-OSS-01.nt_queryinfofile_core_classes")) {
        WCHAR pf[MAX_PATH];
        HANDLE h;
        Iosb io;
        S121_FILE_STD_INFO stdi;
        LONGLONG ino = 0, pos = 0;
        S121_FILE_NAME_INFO fni;
        BYTE allb[512];
        NTS s5 = -1, s6 = -1, s14 = -1, s9_4 = -1, s9_12 = -1, s9_ok = -1, s18_100 = -1, s18_104 = -1, s18_ok = -1;
        ULONG_PTR io12 = 0;
        int lead_bs = 0;
        DWORD nw = 0;
        path_in(pf, L"oss01.txt");
        h = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE && fn_qif) {
            WriteFile(h, "hello", 5, &nw, NULL);
            memset(&stdi, 0, sizeof stdi);
            s5 = fn_qif(h, &io, &stdi, (ULONG)sizeof stdi, 5);
            s6 = fn_qif(h, &io, &ino, (ULONG)sizeof ino, 6);
            s14 = fn_qif(h, &io, &pos, (ULONG)sizeof pos, 14);
            s9_4 = fn_qif(h, &io, &fni, 4, 9);
            memset(&fni, 0, sizeof fni);
            s9_12 = fn_qif(h, &io, &fni, 12, 9); io12 = io.Information;
            memset(&fni, 0, sizeof fni);
            s9_ok = fn_qif(h, &io, &fni, (ULONG)sizeof fni, 9);
            if (s9_ok == 0 && fni.FileNameLength >= 4)
                lead_bs = (fni.FileName[0] == L'\\' && fni.FileName[1] != L':');
            s18_100 = fn_qif(h, &io, allb, 100, 18);
            s18_104 = fn_qif(h, &io, allb, 104, 18);
            s18_ok = fn_qif(h, &io, allb, (ULONG)sizeof allb, 18);
        }
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("s5=%08lX/%lld s6=%08lX/%d s14=%08lX/%lld s9=%08lX/%08lX/%lu/%08lX/%d s18=%08lX/%08lX/%08lX",
            (unsigned long)s5, (long long)stdi.EndOfFile,
            (unsigned long)s6, ino != 0,
            (unsigned long)s14, (long long)pos,
            (unsigned long)s9_4, (unsigned long)s9_12, (unsigned long)io12, (unsigned long)s9_ok, lead_bs,
            (unsigned long)s18_100, (unsigned long)s18_104, (unsigned long)s18_ok);
    }

    if (CASE("S121-OSS-02.nt_pipe_local_info_anon_vs_named")) {
        HANDLE pr = NULL, pw = NULL, ns = INVALID_HANDLE_VALUE, nc = INVALID_HANDLE_VALUE;
        ULONG lr[10], lw[10], lnp[10];
        S121_FILE_NAME_INFO fni;
        Iosb io;
        NTS str = -1, stw = -1, stfn = -1, stnp = -1;
        DWORD nw = 0;
        WCHAR pnm[128];
        memset(lr, 0, sizeof lr); memset(lw, 0, sizeof lw); memset(lnp, 0, sizeof lnp);
        memset(&fni, 0, sizeof fni);
        if (CreatePipe(&pr, &pw, NULL, 4096) && fn_qif) {
            WriteFile(pw, "abcde", 5, &nw, NULL);
            str = fn_qif(pr, &io, lr, 40, 24);
            stw = fn_qif(pw, &io, lw, 40, 24);
            stfn = fn_qif(pr, &io, &fni, (ULONG)sizeof fni, 9);
        }
        if (pr) CloseHandle(pr);
        if (pw) CloseHandle(pw);
        make_temp_pipe(pnm, 128, 102);
        ns = CreateNamedPipeW(pnm, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
        if (ns != INVALID_HANDLE_VALUE) {
            nc = CreateFileW(pnm, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (nc != INVALID_HANDLE_VALUE && fn_qif) {
                WriteFile(nc, "abcde", 5, &nw, NULL);
                stnp = fn_qif(ns, &io, lnp, 40, 24);
            }
        }
        if (nc != INVALID_HANDLE_VALUE) CloseHandle(nc);
        if (ns != INVALID_HANDLE_VALUE) CloseHandle(ns);
        g_ret = 1; g_err = 0;
        ROW("ar=%08lX/%lu/%lu/%lu/%d/%lu/%lu aw=%08lX/%lu/%lu/%lu afn=%08lX/%d np=%08lX/%lu/%lu/%lu",
            (unsigned long)str, (unsigned long)lr[8], (unsigned long)lr[9], (unsigned long)lr[3],
            lr[4] >= 4096, (unsigned long)lr[5], (unsigned long)lr[7],
            (unsigned long)stw, (unsigned long)lw[8], (unsigned long)lw[9], (unsigned long)lw[7],
            (unsigned long)stfn, fni.FileNameLength > 0,
            (unsigned long)stnp, (unsigned long)lnp[8], (unsigned long)lnp[9], (unsigned long)lnp[5]);
    }

    if (CASE("S121-OSS-03.nt_file_disposition_ex_posix")) {
        WCHAR pf[MAX_PATH];
        HANDLE h1, h2 = INVALID_HANDLE_VALUE, h3 = INVALID_HANDLE_VALUE;
        Iosb io;
        ULONG f_bad = 0x80, f_pos = 3;
        NTS st_bad = -1, st_pos = -1;
        DWORD att = 0, e_att = 0, e3 = 0;
        int ok3 = 0;
        path_in(pf, L"oss03.txt");
        h1 = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE | DELETE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h1 != INVALID_HANDLE_VALUE) {
            h2 = CreateFileW(pf, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, 0, NULL);
            if (fn_sif) {
                st_bad = fn_sif(h1, &io, &f_bad, 4, 64);
                st_pos = fn_sif(h1, &io, &f_pos, 4, 64);
            }
            CloseHandle(h1);
            SetLastError(0); att = GetFileAttributesW(pf); e_att = GetLastError();
            SetLastError(0);
            h3 = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
            e3 = GetLastError();
            if (h3 != INVALID_HANDLE_VALUE) { ok3 = 1; CloseHandle(h3); }
        }
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("bad=%08lX pos=%08lX attr=%d/%lu recreate=%d/%lu",
            (unsigned long)st_bad, (unsigned long)st_pos,
            att == INVALID_FILE_ATTRIBUTES, (unsigned long)e_att, ok3, (unsigned long)e3);
    }

    if (CASE("S121-OSS-04.nt_file_rename_ex_posix_over_open")) {
        WCHAR psrc[MAX_PATH], pdst[MAX_PATH], ntdst[MAX_PATH + 8];
        HANDLE hdst, hsrc;
        S121_FILE_RENAME_INFO ri;
        Iosb io;
        NTS st10 = -1, st65 = -1;
        DWORD nr = 0;
        char b1[8] = { 0 }, b2[8] = { 0 };
        int old_ok = 0, new_ok = 0;
        path_in(psrc, L"oss04_src.txt");
        path_in(pdst, L"oss04_dst.txt");
        write_all_file(psrc, "NEW", 3);
        write_all_file(pdst, "OLD", 3);
        hdst = CreateFileW(pdst, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, 0, NULL);
        hsrc = CreateFileW(psrc, DELETE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, 0, NULL);
        if (hsrc != INVALID_HANDLE_VALUE && fn_sif) {
            ULONG sz;
            _snwprintf(ntdst, MAX_PATH + 8, L"\\??\\%ls", pdst);
            ntdst[MAX_PATH + 7] = 0;
            memset(&ri, 0, sizeof ri);
            ri.u.ReplaceIfExists = TRUE;
            ri.RootDirectory = NULL;
            ri.FileNameLength = (ULONG)(wcslen(ntdst) * sizeof(WCHAR));
            memcpy(ri.FileName, ntdst, ri.FileNameLength);
            sz = (ULONG)(offsetof(S121_FILE_RENAME_INFO, FileName) + ri.FileNameLength);
            st10 = fn_sif(hsrc, &io, &ri, sz, 10);
            ri.u.Flags = 3; /* FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS */
            st65 = fn_sif(hsrc, &io, &ri, sz, 65);
            CloseHandle(hsrc);
        }
        if (hdst != INVALID_HANDLE_VALUE) {
            if (ReadFile(hdst, b1, 3, &nr, NULL) && nr == 3 && memcmp(b1, "OLD", 3) == 0) old_ok = 1;
            CloseHandle(hdst);
        }
        if (read_all_file(pdst, b2, 3, &nr) && nr == 3 && memcmp(b2, "NEW", 3) == 0) new_ok = 1;
        DeleteFileW(psrc); DeleteFileW(pdst);
        g_ret = 1; g_err = 0;
        ROW("r10=%08lX r65=%08lX old_ok=%d new_ok=%d",
            (unsigned long)st10, (unsigned long)st65, old_ok, new_ok);
    }

    if (CASE("S121-OSS-05.gqcsex_batch70_zero_to_apc")) {
        typedef BOOL (WINAPI *p_gqcsex)(HANDLE, LPOVERLAPPED_ENTRY, ULONG, PULONG, DWORD, BOOL);
        p_gqcsex fn_ex = (p_gqcsex)GET(g_k32, "GetQueuedCompletionStatusEx");
        HANDLE cp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        OVERLAPPED_ENTRY ent[128];
        ULONG rem0 = 99, remt = 99, rema = 99, rem70 = 0, rem_dr = 0;
        BOOL r0 = 0, rt = 0, ra = 0, rb = 0;
        DWORD e0 = 0, et = 0, ea = 0;
        int i;
        g_oss05_apc_ran = 0;
        if (cp && fn_ex) {
            SetLastError(0); r0 = fn_ex(cp, ent, 0, &rem0, 0, FALSE); e0 = GetLastError();
            SetLastError(0); rt = fn_ex(cp, ent, 8, &remt, 0, FALSE); et = GetLastError();
            QueueUserAPC(oss05_apc_cb, GetCurrentThread(), 0);
            SetLastError(0); ra = fn_ex(cp, ent, 8, &rema, 50, TRUE); ea = GetLastError();
            for (i = 0; i < 70; i++)
                PostQueuedCompletionStatus(cp, (DWORD)i, (ULONG_PTR)(0x1000 + i), NULL);
            rb = fn_ex(cp, ent, 128, &rem70, 0, FALSE);
            while (fn_ex(cp, ent, 128, &rem_dr, 0, FALSE) && rem_dr > 0) {}
        }
        if (cp) CloseHandle(cp);
        g_ret = 1; g_err = 0;
        ROW("z=%d/%lu/%lu to=%d/%lu/%lu apc=%d/%lu/%ld batch70=%d/%lu",
            r0 != 0, (unsigned long)e0, (unsigned long)rem0,
            rt != 0, (unsigned long)et, (unsigned long)remt,
            ra != 0, (unsigned long)ea, (long)g_oss05_apc_ran,
            rb != 0, (unsigned long)rem70);
    }

    if (CASE("S121-OSS-06.setfilecompletionnotificationmodes")) {
        typedef BOOL (WINAPI *p_sfcnm)(HANDLE, UCHAR);
        p_sfcnm fn_sf = (p_sfcnm)GET(g_k32, "SetFileCompletionNotificationModes");
        WCHAR p1[MAX_PATH], p2[MAX_PATH], pnm[128];
        HANDLE fs, fo, cp, hp;
        SOCKET sock;
        BOOL r_sync = 0, r_bad = 0, r_ok = 0, r_z = 0, rr = 0, gq = 0, r_sock = 0, r_pipe = 0;
        DWORD e_sync = 0, e_bad = 0, e_ok = SEED, got = 0, nb = 0;
        ULONG_PTR key = 0;
        OVERLAPPED ov, *pov = NULL;
        char buf[8], bok[16];
        path_in(p1, L"oss06_s.txt"); path_in(p2, L"oss06_o.txt");
        write_all_file(p1, "ABCD", 4); write_all_file(p2, "ABCD", 4);
        fs = CreateFileW(p1, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        fo = CreateFileW(p2, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        cp = CreateIoCompletionPort(fo, NULL, 0x42, 0);
        if (fn_sf && fs != INVALID_HANDLE_VALUE && fo != INVALID_HANDLE_VALUE && cp) {
            SetLastError(0); r_sync = fn_sf(fs, 1); e_sync = GetLastError();
            SetLastError(0); r_bad = fn_sf(fo, 4); e_bad = GetLastError();
            SetLastError(SEED); r_ok = fn_sf(fo, 3); e_ok = GetLastError();
            r_z = fn_sf(fo, 0);
            memset(&ov, 0, sizeof ov);
            rr = ReadFile(fo, buf, 4, &got, &ov);
            if (!rr && GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(fo, &ov, &got, TRUE);
            gq = GetQueuedCompletionStatus(cp, &nb, &key, &pov, 10);
        }
        sock = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        if (sock != INVALID_SOCKET && fn_sf) r_sock = fn_sf((HANDLE)sock, 3);
        if (sock != INVALID_SOCKET) closesocket(sock);
        make_temp_pipe(pnm, 128, 106);
        hp = CreateNamedPipeW(pnm, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 256, 256, 0, NULL);
        if (hp != INVALID_HANDLE_VALUE && fn_sf) r_pipe = fn_sf(hp, 3);
        if (hp != INVALID_HANDLE_VALUE) CloseHandle(hp);
        if (cp) CloseHandle(cp);
        if (fo != INVALID_HANDLE_VALUE) CloseHandle(fo);
        if (fs != INVALID_HANDLE_VALUE) CloseHandle(fs);
        DeleteFileW(p1); DeleteFileW(p2);
        g_ret = 1; g_err = 0;
        ROW("sync=%d/%lu bad=%d/%lu ok=%d/%s z=%d rd=%d/%lu iocp_skipped=%d sock=%d pipe=%d",
            r_sync != 0, (unsigned long)e_sync, r_bad != 0, (unsigned long)e_bad,
            r_ok != 0, fmt_err(e_ok, bok), r_z != 0, rr != 0, (unsigned long)got,
            gq == 0, r_sock != 0, r_pipe != 0);
    }

    if (CASE("S121-OSS-07.cancelioex_vs_cancelio_idle_pending")) {
        typedef BOOL (WINAPI *p_ciex)(HANDLE, LPOVERLAPPED);
        p_ciex fn_ciex = (p_ciex)GET(g_k32, "CancelIoEx");
        WCHAR pnm[128];
        HANDLE hp;
        OVERLAPPED fake, ov;
        BOOL r_ci = 0, r_ex0 = 0, r_exf = 0, r_ex1 = 0, gor_ok = 0, r_ex2 = 0;
        DWORD e_ex0 = 0, e_exf = 0, gor_err = 0, e_ex2 = 0, b = 0;
        make_temp_pipe(pnm, 128, 107);
        hp = CreateNamedPipeW(pnm, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 256, 256, 0, NULL);
        if (hp != INVALID_HANDLE_VALUE && fn_ciex) {
            memset(&fake, 0, sizeof fake);
            memset(&ov, 0, sizeof ov);
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            r_ci = CancelIo(hp);
            SetLastError(0); r_ex0 = fn_ciex(hp, NULL); e_ex0 = GetLastError();
            SetLastError(0); r_exf = fn_ciex(hp, &fake); e_exf = GetLastError();
            ConnectNamedPipe(hp, &ov);
            r_ex1 = fn_ciex(hp, &ov);
            SetLastError(0); gor_ok = GetOverlappedResult(hp, &ov, &b, TRUE); gor_err = GetLastError();
            SetLastError(0); r_ex2 = fn_ciex(hp, &ov); e_ex2 = GetLastError();
            CloseHandle(ov.hEvent);
            CloseHandle(hp);
        }
        g_ret = 1; g_err = 0;
        ROW("ci_idle=%d ex_idle=%d/%lu ex_fake=%d/%lu cancel=%d/%d/%lu after=%d/%lu",
            r_ci != 0, r_ex0 != 0, (unsigned long)e_ex0, r_exf != 0, (unsigned long)e_exf,
            r_ex1 != 0, gor_ok != 0, (unsigned long)gor_err, r_ex2 != 0, (unsigned long)e_ex2);
    }

    if (CASE("S121-OSS-08.iocp_rebind_replace_completion_info")) {
        WCHAR pf[MAX_PATH];
        HANDLE cp1, cp_bad, cp2 = NULL, f;
        DWORD e_cr, e_bad, e_b2 = 0, nw = 0, nb = 0;
        int ok_b1 = 0, ok_b2 = 0, ok_b3 = 0, k_ok = 0;
        NTS st_det = -1;
        char bcr[16];
        SetLastError(SEED); cp1 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0); e_cr = GetLastError();
        SetLastError(0); cp_bad = CreateIoCompletionPort(INVALID_HANDLE_VALUE, cp1, 0, 0); e_bad = GetLastError();
        path_in(pf, L"oss08.txt");
        f = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
        if (f != INVALID_HANDLE_VALUE && cp1) {
            ok_b1 = (CreateIoCompletionPort(f, cp1, 0x11, 0) == cp1);
            SetLastError(0); ok_b2 = (CreateIoCompletionPort(f, cp1, 0x22, 0) != NULL); e_b2 = GetLastError();
            if (fn_sif) {
                Iosb io;
                S121_FILE_COMP_INFO ci = { NULL, 0 };
                st_det = fn_sif(f, &io, &ci, (ULONG)sizeof ci, 61);
            }
            cp2 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
            if (cp2) {
                ok_b3 = (CreateIoCompletionPort(f, cp2, 0x33, 0) == cp2);
                if (ok_b3) {
                    OVERLAPPED ov, *pov = NULL;
                    ULONG_PTR k = 0;
                    memset(&ov, 0, sizeof ov);
                    WriteFile(f, "Z", 1, &nw, &ov);
                    if (GetQueuedCompletionStatus(cp2, &nb, &k, &pov, 500))
                        k_ok = (k == 0x33);
                }
            }
        }
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        if (cp2) CloseHandle(cp2);
        if (cp1) CloseHandle(cp1);
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("cr=%d/%s bad=%d/%lu b1=%d b2=%d/%lu det=%08lX rebind=%d/%d",
            cp1 != NULL, fmt_err(e_cr, bcr), cp_bad == NULL, (unsigned long)e_bad,
            ok_b1, ok_b2, (unsigned long)e_b2, (unsigned long)st_det, ok_b3, k_ok);
    }

    if (CASE("S121-OSS-09.wsaioctl_base_bsp_loopback_fast_path")) {
        SOCKET st = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        SOCKET su = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET out_s = INVALID_SOCKET;
        DWORD cb = 0;
        int opt = 1;
        int rb, eq_b, r1, r2, r3, rsm, esm, rl_t, el_t, rl_n, el_n, rl_u, el_u;
        BYTE smbuf[2];
        rb = WSAIoctl(st, 0x48000022u /* SIO_BASE_HANDLE */, NULL, 0, &out_s, sizeof out_s, &cb, NULL, NULL);
        eq_b = (rb == 0 && cb == sizeof(SOCKET) && out_s == st);
        r1 = WSAIoctl(st, 0x4800001Bu /* SIO_BSP_HANDLE */, NULL, 0, &out_s, sizeof out_s, &cb, NULL, NULL);
        r2 = WSAIoctl(st, 0x4800001Cu /* SIO_BSP_HANDLE_SELECT */, NULL, 0, &out_s, sizeof out_s, &cb, NULL, NULL);
        r3 = WSAIoctl(st, 0x4800001Du /* SIO_BSP_HANDLE_POLL */, NULL, 0, &out_s, sizeof out_s, &cb, NULL, NULL);
        rsm = WSAIoctl(st, 0x48000022u, NULL, 0, smbuf, 2, &cb, NULL, NULL); esm = WSAGetLastError();
        rl_t = WSAIoctl(st, 0x98000010u /* SIO_LOOPBACK_FAST_PATH */, &opt, 4, NULL, 0, &cb, NULL, NULL); el_t = WSAGetLastError();
        rl_n = WSAIoctl(st, 0x98000010u, NULL, 0, NULL, 0, &cb, NULL, NULL); el_n = WSAGetLastError();
        rl_u = WSAIoctl(su, 0x98000010u, &opt, 4, NULL, 0, &cb, NULL, NULL); el_u = WSAGetLastError();
        closesocket(st); closesocket(su);
        g_ret = 1; g_err = 0;
        ROW("base=%d/%d bsp=%d/%d/%d sm=%d/%d lfp_tcp=%d/%d lfp_null=%d/%d lfp_udp=%d/%d",
            rb, eq_b, r1, r2, r3, rsm, esm, rl_t, el_t, rl_n, el_n, rl_u, el_u);
    }

    if (CASE("S121-OSS-10.wsaioctl_sio_udp_connreset")) {
        SOCKET tmp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET st = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        SOCKET s1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET s2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in dst, loc;
        int sl = sizeof dst;
        BYTE b0 = 0;
        DWORD cb = 0x77, cb2 = 0x77, rto = 40;
        int r_tcp, e_tcp, r_off, e_on, e_off;
        char buf[8];
        memset(&dst, 0, sizeof dst);
        dst.sin_family = AF_INET; dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK); dst.sin_port = 0;
        bind(tmp, (struct sockaddr *)&dst, sizeof dst);
        getsockname(tmp, (struct sockaddr *)&dst, &sl);
        closesocket(tmp);
        r_tcp = WSAIoctl(st, 0x9800000Cu /* SIO_UDP_CONNRESET */, &b0, 1, NULL, 0, &cb, NULL, NULL);
        e_tcp = WSAGetLastError();
        memset(&loc, 0, sizeof loc);
        loc.sin_family = AF_INET; loc.sin_addr.s_addr = htonl(INADDR_LOOPBACK); loc.sin_port = 0;
        bind(s1, (struct sockaddr *)&loc, sizeof loc);
        setsockopt(s1, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);
        sendto(s1, "x", 1, 0, (struct sockaddr *)&dst, sizeof dst);
        e_on = (recvfrom(s1, buf, sizeof buf, 0, NULL, NULL) == SOCKET_ERROR) ? WSAGetLastError() : 0;
        bind(s2, (struct sockaddr *)&loc, sizeof loc);
        setsockopt(s2, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);
        r_off = WSAIoctl(s2, 0x9800000Cu, &b0, 1, NULL, 0, &cb2, NULL, NULL);
        sendto(s2, "x", 1, 0, (struct sockaddr *)&dst, sizeof dst);
        e_off = (recvfrom(s2, buf, sizeof buf, 0, NULL, NULL) == SOCKET_ERROR) ? WSAGetLastError() : 0;
        closesocket(st); closesocket(s1); closesocket(s2);
        g_ret = 1; g_err = 0;
        ROW("tcp=%d/%d off1b=%d/%lu on_err=%d off_err=%d",
            r_tcp, e_tcp, r_off, (unsigned long)cb2, e_on, e_off);
    }

    if (CASE("S121-OSS-11.namedpipe_connected_nowait_peek_pids")) {
        typedef BOOL (WINAPI *p_pid)(HANDLE, PULONG);
        p_pid f_cpid = (p_pid)GET(g_k32, "GetNamedPipeClientProcessId");
        p_pid f_spid = (p_pid)GET(g_k32, "GetNamedPipeServerProcessId");
        WCHAR pnm[128], pf[MAX_PATH];
        HANDLE hs, hc = INVALID_HANDLE_VALUE, hf;
        BOOL rc = 0, r_nw = 0, r_file = 0;
        DWORD ec = 0, nw = 0, rd = 0, avail = 0, left = 0, nr = 0, e_empty = 0, e_file = 0;
        ULONG cpid = 0, spid = 0, me = GetCurrentProcessId();
        DWORD mode;
        char buf[16];
        make_temp_pipe(pnm, 128, 111);
        hs = CreateNamedPipeW(pnm, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                              1, 4096, 4096, 0, NULL);
        if (hs != INVALID_HANDLE_VALUE) {
            hc = CreateFileW(pnm, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (hc != INVALID_HANDLE_VALUE) {
                SetLastError(0); rc = ConnectNamedPipe(hs, NULL); ec = GetLastError();
                WriteFile(hc, "HELLO", 5, &nw, NULL);
                PeekNamedPipe(hs, buf, 2, &rd, &avail, &left);
                if (f_cpid) f_cpid(hs, &cpid);
                if (f_spid) f_spid(hc, &spid);
                mode = PIPE_READMODE_MESSAGE | PIPE_NOWAIT;
                r_nw = SetNamedPipeHandleState(hs, &mode, NULL, NULL);
                ReadFile(hs, buf, 16, &nr, NULL);
                SetLastError(0);
                if (!ReadFile(hs, buf, 16, &nr, NULL)) e_empty = GetLastError();
                CloseHandle(hc);
            }
            CloseHandle(hs);
        }
        path_in(pf, L"oss11.txt");
        write_all_file(pf, "a", 1);
        hf = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            mode = PIPE_NOWAIT;
            SetLastError(0); r_file = SetNamedPipeHandleState(hf, &mode, NULL, NULL); e_file = GetLastError();
            CloseHandle(hf);
        }
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("conn=%d/%lu peek=%lu/%lu/%lu pids=%d/%d nw=%d/%lu file=%d/%lu",
            rc != 0, (unsigned long)ec, (unsigned long)rd, (unsigned long)avail, (unsigned long)left,
            cpid == me, spid == me, r_nw != 0, (unsigned long)e_empty, r_file != 0, (unsigned long)e_file);
    }
}

/* ==========================================================================
 * GROUP 10: oss_rt (S121-OSS-12 .. S121-OSS-20)
 * ========================================================================== */
typedef BOOL (WINAPI *p_WaitOnAddress)(volatile void *, void *, SIZE_T, DWORD);
typedef void (WINAPI *p_WakeByAddressSingle)(void *);

typedef struct { volatile BYTE *b; p_WakeByAddressSingle fn_wake; } OSS12Arg;
static DWORD WINAPI oss12_waker(void *arg)
{
    OSS12Arg *a = (OSS12Arg *)arg;
    Sleep(8);
    *a->b = 1;
    a->fn_wake((void *)a->b);
    return 0;
}

static char g_oss14_tr[16];
static volatile LONG g_oss14_n;
static volatile int g_oss14_cont;
static void oss14_log(char c)
{
    LONG i = InterlockedIncrement(&g_oss14_n) - 1;
    if (i >= 0 && i < 14) { g_oss14_tr[i] = c; g_oss14_tr[i + 1] = 0; }
}
static LONG CALLBACK oss14_veh_head(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c == 0xE0121001u || c == 0xE0121002u) oss14_log('H');
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK oss14_veh_tail(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c == 0xE0121001u || c == 0xE0121002u) {
        oss14_log('T');
        if (c == 0xE0121002u && g_oss14_cont) return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK oss14_vch_fn(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c == 0xE0121001u || c == 0xE0121002u) oss14_log('C');
    return EXCEPTION_CONTINUE_SEARCH;
}
#ifdef _MSC_VER
static int oss14_seh_filter(DWORD code)
{
    if (code == 0xE0121001u) { oss14_log('S'); return EXCEPTION_EXECUTE_HANDLER; }
    return EXCEPTION_CONTINUE_SEARCH;
}
#else
static jmp_buf g_oss14_jb;
static LONG CALLBACK oss14_mingw_seh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0121001u) {
        oss14_log('S');
        longjmp(g_oss14_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

static void CALLBACK oss16_dummy_apc(void *arg, DWORD lo, DWORD hi) { (void)arg; (void)lo; (void)hi; }

static DWORD WINAPI oss17_waker(void *arg)
{
    CONDITION_VARIABLE *cv = (CONDITION_VARIABLE *)arg;
    Sleep(8);
    WakeConditionVariable(cv);
    return 0;
}

static volatile LONG g_oss18_apc;
static void CALLBACK oss18_apc(ULONG_PTR p) { (void)p; InterlockedIncrement(&g_oss18_apc); }

static void grp_oss_rt(int arg)
{
    (void)arg;

    if (CASE("S121-OSS-12.waitonaddress_sizes_errors_wake")) {
        HMODULE sm = LoadLibraryW(L"api-ms-win-core-synch-l1-2-0.dll");
        p_WaitOnAddress fn_wait;
        p_WakeByAddressSingle fn_wake;
        static const SIZE_T szs[4] = { 1, 2, 4, 8 };
        int all_ne = 1, all_to = 1, all_87 = 1, i;
        DWORD e_ne4 = SEED, e_to4 = 0;
        BOOL r_wake = 0;
        char bne[16];
        if (!sm) sm = LoadLibraryW(L"kernelbase.dll");
        fn_wait = sm ? (p_WaitOnAddress)GET(sm, "WaitOnAddress") : NULL;
        fn_wake = sm ? (p_WakeByAddressSingle)GET(sm, "WakeByAddressSingle") : NULL;
        if (fn_wait && fn_wake) {
            uint64_t a = 1, c;
            for (i = 0; i < 4; i++) {
                BOOL r; DWORD e;
                c = 2; SetLastError(SEED); r = fn_wait(&a, &c, szs[i], 0); e = GetLastError();
                if (!r) all_ne = 0;
                if (szs[i] == 4) e_ne4 = e;
                c = 1; SetLastError(0); r = fn_wait(&a, &c, szs[i], 0); e = GetLastError();
                if (r || e != ERROR_TIMEOUT) all_to = 0;
                if (szs[i] == 4) e_to4 = e;
            }
            {
                static const SIZE_T bsz[3] = { 0, 3, 16 };
                for (i = 0; i < 3; i++) {
                    SetLastError(0);
                    if (fn_wait(&a, &c, bsz[i], 0) || GetLastError() != ERROR_INVALID_PARAMETER) all_87 = 0;
                }
                SetLastError(0); if (fn_wait(NULL, &c, 4, 0) || GetLastError() != ERROR_INVALID_PARAMETER) all_87 = 0;
                SetLastError(0); if (fn_wait(&a, NULL, 4, 0) || GetLastError() != ERROR_INVALID_PARAMETER) all_87 = 0;
            }
            {
                volatile BYTE bv = 0;
                BYTE zero = 0;
                OSS12Arg wa;
                HANDLE th;
                wa.b = &bv; wa.fn_wake = fn_wake;
                th = CreateThread(NULL, 0, oss12_waker, &wa, 0, NULL);
                r_wake = fn_wait(&bv, &zero, 1, 1000);
                if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            }
        }
        if (sm) FreeLibrary(sm);
        g_ret = 1; g_err = 0;
        ROW("ne=%d/%s to=%d/%lu bad=%d wake=%d",
            all_ne, fmt_err(e_ne4, bne), all_to, (unsigned long)e_to4, all_87, r_wake != 0);
    }

    if (CASE("S121-OSS-13.virtualalloc_split_reset_decommit")) {
        BYTE *base = (BYTE *)VirtualAlloc(NULL, 128 * 1024, MEM_RESERVE, PAGE_READWRITE);
        MEMORY_BASIC_INFORMATION m0, m1, m2, md;
        void *r_rst = NULL, *r_badp = NULL, *r_undo = NULL;
        DWORD e_badp = 0, e_sz = 0, e_nb = 0;
        BOOL f_sz = 0, f_nb = 0, f_ok = 0;
        memset(&m0, 0, sizeof m0); memset(&m1, 0, sizeof m1); memset(&m2, 0, sizeof m2); memset(&md, 0, sizeof md);
        if (base) {
            DWORD *p1 = (DWORD *)VirtualAlloc(base + 4096, 4096, MEM_COMMIT, PAGE_READWRITE);
            if (p1) *p1 = 0x12345678u;
            VirtualQuery(base, &m0, sizeof m0);
            VirtualQuery(base + 4096, &m1, sizeof m1);
            VirtualQuery(base + 8192, &m2, sizeof m2);
            r_rst = VirtualAlloc(base + 4096, 4096, MEM_RESET, PAGE_READWRITE);
            SetLastError(0); r_badp = VirtualAlloc(base + 4096, 4096, MEM_RESET, 0); e_badp = GetLastError();
            r_undo = VirtualAlloc(base + 4096, 4096, 0x01000000u /* MEM_RESET_UNDO */, PAGE_READWRITE);
            VirtualFree(base + 4096, 4096, MEM_DECOMMIT);
            VirtualQuery(base + 4096, &md, sizeof md);
            SetLastError(0); f_sz = VirtualFree(base, 4096, MEM_RELEASE); e_sz = GetLastError();
            SetLastError(0); f_nb = VirtualFree(base + 4096, 0, MEM_RELEASE); e_nb = GetLastError();
            f_ok = VirtualFree(base, 0, MEM_RELEASE);
        }
        g_ret = 1; g_err = 0;
        ROW("q=%lX/%lu,%lX/%lu/%d,%lX/%lu rst=%d badp=%d/%lu undo=%d decomm=%lX/%lu relsz=%d/%lu relnb=%d/%lu ok=%d",
            (unsigned long)m0.State, (unsigned long)m0.RegionSize,
            (unsigned long)m1.State, (unsigned long)m1.RegionSize, m1.AllocationBase == base,
            (unsigned long)m2.State, (unsigned long)m2.RegionSize,
            r_rst != NULL, r_badp == NULL, (unsigned long)e_badp, r_undo != NULL,
            (unsigned long)md.State, (unsigned long)md.RegionSize,
            f_sz != 0, (unsigned long)e_sz, f_nb != 0, (unsigned long)e_nb, f_ok != 0);
    }

    if (CASE("S121-OSS-14.veh_seh_vch_ordering")) {
        void *v0 = AddVectoredExceptionHandler(0, oss14_veh_tail);
        void *v1 = AddVectoredExceptionHandler(1, oss14_veh_head);
        void *vc = AddVectoredContinueHandler(1, oss14_vch_fn);
        char tr_seh[16], tr_cont[16];
        ULONG rm1, rm2, rm0;
        g_oss14_n = 0; g_oss14_tr[0] = 0; g_oss14_cont = 0;
#ifdef _MSC_VER
        __try {
            RaiseException(0xE0121001u, 0, 0, NULL);
        } __except (oss14_seh_filter(GetExceptionCode())) {
            oss14_log('X');
        }
#else
        {
            void *vm = AddVectoredExceptionHandler(0, oss14_mingw_seh);
            if (!setjmp(g_oss14_jb)) {
                RaiseException(0xE0121001u, 0, 0, NULL);
            } else {
                oss14_log('X');
            }
            if (vm) RemoveVectoredExceptionHandler(vm);
        }
#endif
        strcpy(tr_seh, g_oss14_tr);

        g_oss14_n = 0; g_oss14_tr[0] = 0; g_oss14_cont = 1;
        RaiseException(0xE0121002u, 0, 0, NULL);
        g_oss14_cont = 0;
        strcpy(tr_cont, g_oss14_tr);

        rm1 = RemoveVectoredExceptionHandler(v1);
        rm2 = RemoveVectoredExceptionHandler(v1);
        rm0 = RemoveVectoredExceptionHandler(NULL);
        RemoveVectoredExceptionHandler(v0);
        RemoveVectoredContinueHandler(vc);
        g_ret = 1; g_err = 0;
        ROW("seh=%s cont=%s rm=%d/%lu/%lu", tr_seh, tr_cont, rm1 != 0, (unsigned long)rm2, (unsigned long)rm0);
    }

    if (CASE("S121-OSS-15.precise_filetime_and_interrupt_time")) {
        typedef void (WINAPI *p_gstp)(LPFILETIME);
        typedef BOOL (WINAPI *p_quit)(PULONGLONG);
        typedef void (WINAPI *p_qitp)(PULONGLONG);
        p_gstp fn_gstp = (p_gstp)GET(g_k32, "GetSystemTimePreciseAsFileTime");
        p_quit fn_quit = (p_quit)GET(g_k32, "QueryUnbiasedInterruptTime");
        HMODULE kb = LoadLibraryW(L"kernelbase.dll");
        p_qitp fn_qitp = kb ? (p_qitp)GET(kb, "QueryInterruptTimePrecise") : NULL;
        ULONGLONG ft[64], ftc = 0, u1 = 0, p1 = 0, p2 = 0;
        FILETIME f, fc;
        int mono = 1, near_ok = 0, i;
        BOOL ok_n = 0, ok_u = 0;
        DWORD e_n = 0, e_u = SEED;
        char bu[16];
        if (fn_gstp) {
            for (i = 0; i < 64; i++) {
                fn_gstp(&f);
                ft[i] = ((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime;
                if (i > 0 && ft[i] < ft[i - 1]) mono = 0;
            }
            GetSystemTimeAsFileTime(&fc);
            ftc = ((ULONGLONG)fc.dwHighDateTime << 32) | fc.dwLowDateTime;
            {
                LONGLONG diff = (LONGLONG)(ft[63] - ftc);
                if (diff < 0) diff = -diff;
                near_ok = (diff < 500000LL);
            }
        }
        if (fn_quit) {
            SetLastError(SEED); ok_n = fn_quit(NULL); e_n = GetLastError();
            SetLastError(SEED); ok_u = fn_quit(&u1); e_u = GetLastError();
        }
        if (fn_qitp) { fn_qitp(&p1); fn_qitp(&p2); }
        if (kb) FreeLibrary(kb);
        g_ret = 1; g_err = 0;
        ROW("mono=%d near=%d u_null=%d/%lu u_ok=%d/%s ip_ok=%d/%d",
            mono, near_ok, ok_n != 0, (unsigned long)e_n, ok_u != 0, fmt_err(e_u, bu),
            p2 >= p1, p2 >= u1);
    }

    if (CASE("S121-OSS-16.highres_waitable_timer_limits")) {
        typedef HANDLE (WINAPI *p_cwtex)(LPSECURITY_ATTRIBUTES, LPCWSTR, DWORD, DWORD);
        typedef BOOL (WINAPI *p_swtex)(HANDLE, const LARGE_INTEGER *, LONG, PTIMERAPCROUTINE, LPVOID, void *, ULONG);
        p_cwtex fn_cwtex = (p_cwtex)GET(g_k32, "CreateWaitableTimerExW");
        p_swtex fn_swtex = (p_swtex)GET(g_k32, "SetWaitableTimerEx");
        HANDLE h_bad = NULL, h_named = NULL, h = NULL;
        DWORD e_bad = 0, e_named = 0, e_apc = 0, e_res = 0, w1 = 99, w2 = 99;
        BOOL r_apc = 0, r_res = 0, r_arm = 0, r_can = 0;
        LARGE_INTEGER due;
        WCHAR tnm[96];
        due.QuadPart = -10000LL; /* 1 ms */
        _snwprintf(tnm, 96, L"Local\\S121_HR_%lu", (unsigned long)GetCurrentProcessId());
        tnm[95] = 0;
        if (fn_cwtex) {
            SetLastError(0); h_bad = fn_cwtex(NULL, NULL, 0x4, TIMER_ALL_ACCESS); e_bad = GetLastError();
            if (h_bad) CloseHandle(h_bad);
            SetLastError(0); h_named = fn_cwtex(NULL, tnm, 0x2 /* HIGH_RESOLUTION */, TIMER_ALL_ACCESS); e_named = GetLastError();
            if (h_named) CloseHandle(h_named);
            h = fn_cwtex(NULL, NULL, 0x3 /* MANUAL_RESET | HIGH_RESOLUTION */, TIMER_ALL_ACCESS);
            if (h) {
                SetLastError(0); r_apc = SetWaitableTimer(h, &due, 0, oss16_dummy_apc, NULL, FALSE); e_apc = GetLastError();
                SetLastError(0); r_res = SetWaitableTimer(h, &due, 0, NULL, NULL, TRUE); e_res = GetLastError();
                r_arm = fn_swtex ? fn_swtex(h, &due, 0, NULL, NULL, NULL, 0) : SetWaitableTimer(h, &due, 0, NULL, NULL, FALSE);
                w1 = WaitForSingleObject(h, 500);
                r_can = CancelWaitableTimer(h);
                w2 = WaitForSingleObject(h, 0);
                CloseHandle(h);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("bad=%d/%lu named=%d/%lu apc=%d/%lu res=%d/%lu arm=%d/%lu cancel=%d/%lu",
            h_bad == NULL, (unsigned long)e_bad, h_named != NULL, (unsigned long)e_named,
            r_apc != 0, (unsigned long)e_apc, r_res != 0, (unsigned long)e_res,
            r_arm != 0, (unsigned long)w1, r_can != 0, (unsigned long)w2);
    }

    if (CASE("S121-OSS-17.srwlock_condvar_contention_and_shared")) {
        SRWLOCK lk = SRWLOCK_INIT;
        CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
        BOOLEAN t_sh, t_ex, t_ex2, t_sh2;
        BOOL r_bf, r_t0e, r_t0s, r_w;
        DWORD e_bf, e_t0e, e_t0s, e_w;
        int held_e, held_s;
        HANDLE th;
        char bw[16];
        AcquireSRWLockShared(&lk);
        t_sh = TryAcquireSRWLockShared(&lk);
        t_ex = TryAcquireSRWLockExclusive(&lk);
        if (t_sh) ReleaseSRWLockShared(&lk);
        ReleaseSRWLockShared(&lk);
        AcquireSRWLockExclusive(&lk);
        t_ex2 = TryAcquireSRWLockExclusive(&lk);
        t_sh2 = TryAcquireSRWLockShared(&lk);
        SetLastError(0); r_bf = SleepConditionVariableSRW(&cv, &lk, 0, 2); e_bf = GetLastError();
        SetLastError(0); r_t0e = SleepConditionVariableSRW(&cv, &lk, 0, 0); e_t0e = GetLastError();
        held_e = (TryAcquireSRWLockShared(&lk) == 0);
        ReleaseSRWLockExclusive(&lk);
        AcquireSRWLockShared(&lk);
        SetLastError(0); r_t0s = SleepConditionVariableSRW(&cv, &lk, 0, CONDITION_VARIABLE_LOCKMODE_SHARED); e_t0s = GetLastError();
        held_s = (TryAcquireSRWLockShared(&lk) != 0);
        if (held_s) ReleaseSRWLockShared(&lk);
        ReleaseSRWLockShared(&lk);
        AcquireSRWLockExclusive(&lk);
        th = CreateThread(NULL, 0, oss17_waker, &cv, 0, NULL);
        SetLastError(SEED); r_w = SleepConditionVariableSRW(&cv, &lk, 1000, 0); e_w = GetLastError();
        ReleaseSRWLockExclusive(&lk);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("try=%d/%d/%d/%d bad=%d/%lu t0e=%d/%lu/%d t0s=%d/%lu/%d wake=%d/%s",
            t_sh != 0, t_ex != 0, t_ex2 != 0, t_sh2 != 0,
            r_bf != 0, (unsigned long)e_bf, r_t0e != 0, (unsigned long)e_t0e, held_e,
            r_t0s != 0, (unsigned long)e_t0s, held_s, r_w != 0, fmt_err(e_w, bw));
    }

    if (CASE("S121-OSS-18.nt_alertthread_testalert_apc")) {
        typedef NTS (NTAPI *p_ta)(void);
        typedef NTS (NTAPI *p_at)(HANDLE);
        typedef NTS (NTAPI *p_wfso)(HANDLE, BOOLEAN, PLARGE_INTEGER);
        p_ta fn_ta = (p_ta)GET(g_nt, "NtTestAlert");
        p_at fn_at = (p_at)GET(g_nt, "NtAlertThread");
        p_wfso fn_w = (p_wfso)GET(g_nt, "NtWaitForSingleObject");
        NTS st0 = -1, st_apc = -1, st_al1 = -1, st_al2 = -1, st_w = -1, st_al3 = -1;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        LARGE_INTEGER z;
        z.QuadPart = 0;
        g_oss18_apc = 0;
        if (fn_ta && fn_at && fn_w) {
            st0 = fn_ta();
            QueueUserAPC(oss18_apc, GetCurrentThread(), 0);
            st_apc = fn_ta();
            fn_at(GetCurrentThread());
            st_al1 = fn_ta();
            st_al2 = fn_ta();
            fn_at(GetCurrentThread());
            st_w = fn_w(ev, TRUE, &z);
            st_al3 = fn_ta();
        }
        CloseHandle(ev);
        g_ret = 1; g_err = 0;
        ROW("clean=%08lX apc=%08lX/%ld alert=%08lX/%08lX wait=%08lX/%08lX",
            (unsigned long)st0, (unsigned long)st_apc, (long)g_oss18_apc,
            (unsigned long)st_al1, (unsigned long)st_al2, (unsigned long)st_w, (unsigned long)st_al3);
    }

    if (CASE("S121-OSS-19.rtlgetversion_and_verifyversioninfo")) {
        typedef NTS (NTAPI *p_rgv)(OSVERSIONINFOEXW *);
        p_rgv fn_rgv = (p_rgv)GET(g_nt, "RtlGetVersion");
        OSVERSIONINFOEXW v0, vx, q;
        NTS st_null = -1, st0 = -1, stx = -1;
        ULONGLONG m;
        BOOL r_ok, r_hi;
        DWORD e_hi;
        memset(&v0, 0, sizeof v0);
        memset(&vx, 0, sizeof vx); vx.dwOSVersionInfoSize = sizeof vx;
        if (fn_rgv) {
            st_null = fn_rgv(NULL);
            st0 = fn_rgv(&v0);
            stx = fn_rgv(&vx);
        }
        m = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
        memset(&q, 0, sizeof q); q.dwOSVersionInfoSize = sizeof q; q.dwMajorVersion = 10;
        r_ok = VerifyVersionInfoW(&q, VER_MAJORVERSION, m);
        q.dwMajorVersion = 99;
        SetLastError(0); r_hi = VerifyVersionInfoW(&q, VER_MAJORVERSION, m); e_hi = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("null=%08lX s0=%08lX/%lu/%lu ex=%08lX/%lu.%lu.%lu m63=%d ver_ok=%d ver_hi=%d/%lu",
            (unsigned long)st_null, (unsigned long)st0, (unsigned long)v0.dwOSVersionInfoSize, (unsigned long)v0.dwMajorVersion,
            (unsigned long)stx, (unsigned long)vx.dwMajorVersion, (unsigned long)vx.dwMinorVersion, (unsigned long)vx.dwBuildNumber,
            (m >> 63) != 0, r_ok != 0, r_hi != 0, (unsigned long)e_hi);
    }

    if (CASE("S121-OSS-20.initonce_check_fail_rollback_align")) {
        INIT_ONCE io = INIT_ONCE_STATIC_INIT;
        BOOL pend = -1, pend2 = -1, pend3 = -1;
        void *ctx = NULL;
        BOOL r_chk0, r_c0, r_b1, r_aln, r_fail, r_b2, r_ok, r_chk1;
        DWORD e_chk0, e_c0, e_aln;
        SetLastError(0); r_chk0 = InitOnceBeginInitialize(&io, INIT_ONCE_CHECK_ONLY, &pend, &ctx); e_chk0 = GetLastError();
        SetLastError(0); r_c0 = InitOnceComplete(&io, 0, NULL); e_c0 = GetLastError();
        r_b1 = InitOnceBeginInitialize(&io, 0, &pend, &ctx);
        (void)r_b1;
        SetLastError(0); r_aln = InitOnceComplete(&io, 0, (void *)(ULONG_PTR)1); e_aln = GetLastError();
        r_fail = InitOnceComplete(&io, INIT_ONCE_INIT_FAILED, NULL);
        r_b2 = InitOnceBeginInitialize(&io, 0, &pend2, &ctx);
        r_ok = InitOnceComplete(&io, 0, (void *)(ULONG_PTR)0x1234);
        r_chk1 = InitOnceBeginInitialize(&io, INIT_ONCE_CHECK_ONLY, &pend3, &ctx);
        g_ret = 1; g_err = 0;
        ROW("chk0=%d/%lu c0=%d/%lu aln=%d/%lu roll=%d/%d/%d done=%d/%d/%d/%d",
            r_chk0 != 0, (unsigned long)e_chk0, r_c0 != 0, (unsigned long)e_c0,
            r_aln != 0, (unsigned long)e_aln, r_fail != 0, r_b2 != 0, pend2 != 0,
            r_ok != 0, r_chk1 != 0, pend3 != 0, ctx == (void *)(ULONG_PTR)0x1234);
    }
}

/* ==========================================================================
 * GROUP 11: oss_fs (S121-OSS-21 .. S121-OSS-30)
 * ========================================================================== */
typedef struct {
    ULONG ReparseTag;
    USHORT ReparseDataLength;
    USHORT Reserved;
    USHORT SubstituteNameOffset;
    USHORT SubstituteNameLength;
    USHORT PrintNameOffset;
    USHORT PrintNameLength;
    WCHAR PathBuffer[600];
} S121_REPARSE_MP;

static void grp_oss_fs(int arg)
{
    (void)arg;

    if (CASE("S121-OSS-21.sqlite_lockfileex_protocol")) {
        WCHAR pf[MAX_PATH];
        HANDLE h1, h2;
        OVERLAPPED osh, oex, op;
        BOOL s1 = 0, s2 = 0, ex_c = 0, u_sp = 0, u1 = 0, u2 = 0, u_dp = 0, ex_p = 0, sh_s = 0, h2_a = 0;
        DWORD ec = 0, esp = 0, edp = 0, esm = 0;
        path_in(pf, L"oss21.db");
        write_all_file(pf, "", 0);
        h1 = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        h2 = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
            memset(&osh, 0, sizeof osh); osh.Offset = 0x40000002u;
            memset(&oex, 0, sizeof oex); oex.Offset = 0x40000002u;
            memset(&op, 0, sizeof op); op.Offset = 0x40000000u;
            s1 = LockFileEx(h1, LOCKFILE_FAIL_IMMEDIATELY, 0, 510, 0, &osh);
            s2 = LockFileEx(h2, LOCKFILE_FAIL_IMMEDIATELY, 0, 510, 0, &osh);
            SetLastError(0); ex_c = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 510, 0, &oex); ec = GetLastError();
            SetLastError(0); u_sp = UnlockFileEx(h1, 0, 10, 0, &osh); esp = GetLastError();
            u1 = UnlockFileEx(h1, 0, 510, 0, &osh);
            u2 = UnlockFileEx(h2, 0, 510, 0, &osh);
            SetLastError(0); u_dp = UnlockFileEx(h2, 0, 510, 0, &osh); edp = GetLastError();
            ex_p = LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &op);
            SetLastError(0); sh_s = LockFileEx(h1, LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &op); esm = GetLastError();
            UnlockFileEx(h1, 0, 1, 0, &op);
            h2_a = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &op);
            if (h2_a) UnlockFileEx(h2, 0, 1, 0, &op);
            UnlockFileEx(h1, 0, 1, 0, &op);
        }
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("sh=%d/%d conf=%d/%lu split=%d/%lu u=%d/%d dup=%d/%lu stack=%d/%d/%lu/%d",
            s1 != 0, s2 != 0, ex_c != 0, (unsigned long)ec, u_sp != 0, (unsigned long)esp,
            u1 != 0, u2 != 0, u_dp != 0, (unsigned long)edp,
            ex_p != 0, sh_s != 0, (unsigned long)esm, h2_a != 0);
    }

    if (CASE("S121-OSS-22.flushfilebuffers_matrix")) {
        WCHAR pf[MAX_PATH], pd[MAX_PATH];
        HANDLE fw, fr, dr, dw, pr = NULL, pw = NULL;
        BOOL r_fw = 0, r_fr = 0, r_dr = 0, r_dw = 0, r_pw = 0;
        DWORD e_fr = 0, e_dr = 0, e_dw = 0, e_pw = 0;
        path_in(pf, L"oss22.txt");
        path_in(pd, L"oss22_dir");
        write_all_file(pf, "x", 1);
        CreateDirectoryW(pd, NULL);
        fw = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (fw != INVALID_HANDLE_VALUE) { r_fw = FlushFileBuffers(fw); CloseHandle(fw); }
        fr = CreateFileW(pf, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (fr != INVALID_HANDLE_VALUE) { SetLastError(0); r_fr = FlushFileBuffers(fr); e_fr = GetLastError(); CloseHandle(fr); }
        dr = CreateFileW(pd, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (dr != INVALID_HANDLE_VALUE) { SetLastError(0); r_dr = FlushFileBuffers(dr); e_dr = GetLastError(); CloseHandle(dr); }
        dw = CreateFileW(pd, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (dw != INVALID_HANDLE_VALUE) { SetLastError(0); r_dw = FlushFileBuffers(dw); e_dw = GetLastError(); CloseHandle(dw); }
        if (CreatePipe(&pr, &pw, NULL, 0)) {
            SetLastError(0); r_pw = FlushFileBuffers(pw); e_pw = GetLastError();
            CloseHandle(pr); CloseHandle(pw);
        }
        DeleteFileW(pf); RemoveDirectoryW(pd);
        g_ret = 1; g_err = 0;
        ROW("fw=%d fr=%d/%lu dr=%d/%lu dw=%d/%lu pipe=%d/%lu",
            r_fw != 0, r_fr != 0, (unsigned long)e_fr, r_dr != 0, (unsigned long)e_dr,
            r_dw != 0, (unsigned long)e_dw, r_pw != 0, (unsigned long)e_pw);
    }

    if (CASE("S121-OSS-23.delete_on_close_share_delete_lifecycle")) {
        WCHAR pf[MAX_PATH];
        HANDLE h1, h2 = INVALID_HANDLE_VALUE, h3 = INVALID_HANDLE_VALUE;
        int ok2 = 0, ex_both = 0, ok3 = 0;
        DWORD e3 = 0, a_mid = 0, e_amid = 0, a_end = 0, e_aend = 0;
        path_in(pf, L"oss23.tmp");
        h1 = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        if (h1 != INVALID_HANDLE_VALUE) {
            h2 = CreateFileW(pf, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, 0, NULL);
            ok2 = (h2 != INVALID_HANDLE_VALUE);
            ex_both = (GetFileAttributesW(pf) != INVALID_FILE_ATTRIBUTES);
            CloseHandle(h1);
            SetLastError(0);
            h3 = CreateFileW(pf, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, 0, NULL);
            e3 = GetLastError();
            if (h3 != INVALID_HANDLE_VALUE) { ok3 = 1; CloseHandle(h3); }
            SetLastError(0); a_mid = GetFileAttributesW(pf); e_amid = GetLastError();
            if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
            SetLastError(0); a_end = GetFileAttributesW(pf); e_aend = GetLastError();
        }
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("h2=%d both=%d mid_open=%d/%lu mid_attr=%d/%lu end=%d/%lu",
            ok2, ex_both, ok3, (unsigned long)e3,
            a_mid != INVALID_FILE_ATTRIBUTES, (unsigned long)e_amid,
            a_end == INVALID_FILE_ATTRIBUTES, (unsigned long)e_aend);
    }

    if (CASE("S121-OSS-24.getfinalpathnamebyhandle_w_and_a")) {
        typedef DWORD (WINAPI *p_gfpw)(HANDLE, LPWSTR, DWORD, DWORD);
        typedef DWORD (WINAPI *p_gfpa)(HANDLE, LPSTR, DWORD, DWORD);
        p_gfpw fn_w = (p_gfpw)GET(g_k32, "GetFinalPathNameByHandleW");
        p_gfpa fn_a = (p_gfpa)GET(g_k32, "GetFinalPathNameByHandleA");
        WCHAR pf[MAX_PATH], wb[512], smw[4] = L"ZZZ";
        char ab[512], sma[4] = "ZZZ";
        HANDLE h;
        int pdos = 0, pguid = 0, pnt = 0, pnone = 0, pop = 0;
        DWORD lw = 0, la = 0, rb = 0, eb = 0, rw = 0, ew = 0, ra = 0, ea = 0;
        path_in(pf, L"oss24.txt");
        write_all_file(pf, "1", 1);
        h = CreateFileW(pf, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE && fn_w && fn_a) {
            lw = fn_w(h, wb, 512, 0);
            pdos = (lw > 7 && wcsncmp(wb, L"\\\\?\\", 4) == 0 && wb[5] == L':' && wb[6] == L'\\');
            if (fn_w(h, wb, 512, 1) > 10) pguid = (wcsncmp(wb, L"\\\\?\\Volume{", 11) == 0);
            if (fn_w(h, wb, 512, 2) > 8) pnt = (_wcsnicmp(wb, L"\\Device\\", 8) == 0);
            if (fn_w(h, wb, 512, 4) > 1) pnone = (wb[0] == L'\\' && wcschr(wb, L':') == NULL);
            pop = (fn_w(h, wb, 512, 8) > 0);
            SetLastError(0); rb = fn_w(h, wb, 512, 7); eb = GetLastError();
            SetLastError(SEED); rw = fn_w(h, smw, 4, 0); ew = GetLastError();
            la = fn_a(h, ab, 512, 0);
            SetLastError(SEED); ra = fn_a(h, sma, 4, 0); ea = GetLastError();
            CloseHandle(h);
        }
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("pfx=%d/%d/%d/%d/%d bad=%lu/%lu smw=%ld/%lu/%d sma=%ld/%lu/%d",
            pdos, pguid, pnt, pnone, pop, (unsigned long)rb, (unsigned long)eb,
            (long)rw - (long)lw, (unsigned long)ew, smw[0] == L'Z',
            (long)ra - (long)la, (unsigned long)ea, sma[0] == 'Z');
    }

    if (CASE("S121-OSS-25.getfullpathname_strip_verb_filepart_dots")) {
        WCHAR b1[260], b2[260], b3[260], b4[260], b5[260];
        LPWSTR fp1 = NULL, fp2 = NULL, fp3 = NULL, fp4 = NULL, fp5 = NULL;
        char s1[64], s2[64], s3[64], s4[64], s5[64];
        GetFullPathNameW(L"C:\\s121\\foo. . ", 260, b1, &fp1);
        GetFullPathNameW(L"\\\\?\\C:\\s121\\foo.", 260, b2, &fp2);
        GetFullPathNameW(L"C:\\s121\\a\\..\\b\\", 260, b3, &fp3);
        GetFullPathNameW(L"C:/s121/bar", 260, b4, &fp4);
        GetFullPathNameW(L"C:\\s121\\...", 260, b5, &fp5);
        w_to_utf8_safe(b1, s1, sizeof s1);
        w_to_utf8_safe(b2, s2, sizeof s2);
        w_to_utf8_safe(b3, s3, sizeof s3);
        w_to_utf8_safe(b4, s4, sizeof s4);
        w_to_utf8_safe(b5, s5, sizeof s5);
        g_ret = 1; g_err = 0;
        ROW("strip=%s/%d verb=%s trail=%s/%d slash=%s/%d dots=%s",
            s1, (fp1 && wcscmp(fp1, L"foo") == 0), s2, s3, fp3 == NULL,
            s4, (fp4 && wcscmp(fp4, L"bar") == 0), s5);
    }

    if (CASE("S121-OSS-26.volume_diskfreespace_mountpoint_errors")) {
        DWORD spc, bps, fc, tc, ed_f, edx_f, ev_b, ev_s, ev_sb, e_vm;
        ULARGE_INTEGER av, to, fr;
        BOOL d_s, d_f, dx_s, dx_f, v_r, v_b, v_s, v_sb, ok_vp, ok_vm;
        WCHAR fs[32] = { 0 }, vp[260] = { 0 }, vn[64] = { 0 };
        char vps[32], bvm[16];
        d_s = GetDiskFreeSpaceW(L"C:\\Windows", &spc, &bps, &fc, &tc);
        SetLastError(0); d_f = GetDiskFreeSpaceW(L"C:\\Windows\\System32\\kernel32.dll", &spc, &bps, &fc, &tc); ed_f = GetLastError();
        dx_s = GetDiskFreeSpaceExW(L"C:\\Windows", &av, &to, &fr);
        SetLastError(0); dx_f = GetDiskFreeSpaceExW(L"C:\\Windows\\System32\\kernel32.dll", &av, &to, &fr); edx_f = GetLastError();
        v_r = GetVolumeInformationW(L"C:\\", NULL, 0, NULL, NULL, NULL, fs, 32);
        SetLastError(0); v_b = GetVolumeInformationW(L"C:", NULL, 0, NULL, NULL, NULL, fs, 32); ev_b = GetLastError();
        SetLastError(0); v_s = GetVolumeInformationW(L"C:\\Windows", NULL, 0, NULL, NULL, NULL, fs, 32); ev_s = GetLastError();
        SetLastError(0); v_sb = GetVolumeInformationW(L"C:\\Windows\\", NULL, 0, NULL, NULL, NULL, fs, 32); ev_sb = GetLastError();
        ok_vp = GetVolumePathNameW(L"C:\\Windows\\System32\\kernel32.dll", vp, 260);
        w_to_utf8_safe(ok_vp ? vp : L"", vps, sizeof vps);
        SetLastError(SEED); ok_vm = GetVolumeNameForVolumeMountPointW(L"C:\\", vn, 64); e_vm = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("dfs=%d/%d/%lu dfsx=%d/%d/%lu vol=%d/%d/%lu/%d/%lu/%d/%lu vpn=%s vm=%d/%s",
            d_s != 0, d_f != 0, (unsigned long)ed_f,
            dx_s != 0, dx_f != 0, (unsigned long)edx_f,
            v_r != 0, v_b != 0, (unsigned long)ev_b,
            v_s != 0, (unsigned long)ev_s, v_sb != 0, (unsigned long)ev_sb,
            vps, ok_vm != 0, fmt_err(e_vm, bvm));
    }

    if (CASE("S121-OSS-27.createprocess_unquoted_space_lead_conflict")) {
        WCHAR dsp[MAX_PATH], sys[MAX_PATH], src[MAX_PATH + 32], dst[MAX_PATH + 32];
        WCHAR cmd1[MAX_PATH + 64], cmd2[64], cmd3[64];
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        BOOL ok1 = 0, ok2 = 0, ok3 = 0;
        DWORD ec1 = 99, e2 = 0, e3 = 0;
        path_in(dsp, L"s121 sp");
        CreateDirectoryW(dsp, NULL);
        GetSystemDirectoryW(sys, MAX_PATH);
        _snwprintf(src, MAX_PATH + 32, L"%ls\\cmd.exe", sys); src[MAX_PATH + 31] = 0;
        _snwprintf(dst, MAX_PATH + 32, L"%ls\\s121child.exe", dsp); dst[MAX_PATH + 31] = 0;
        CopyFileW(src, dst, FALSE);
        _snwprintf(cmd1, MAX_PATH + 64, L"%ls\\s121child /c exit 7", dsp); cmd1[MAX_PATH + 63] = 0;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        ok1 = CreateProcessW(NULL, cmd1, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
        if (ok1) {
            WaitForSingleObject(pi.hProcess, 5000);
            GetExitCodeProcess(pi.hProcess, &ec1);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        wcscpy(cmd2, L" cmd.exe /c exit 0");
        memset(&pi, 0, sizeof pi);
        SetLastError(0); ok2 = CreateProcessW(NULL, cmd2, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi); e2 = GetLastError();
        if (ok2) { WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        wcscpy(cmd3, L"cmd.exe /c exit 0");
        memset(&pi, 0, sizeof pi);
        SetLastError(0); ok3 = CreateProcessW(NULL, cmd3, NULL, NULL, FALSE, DETACHED_PROCESS | CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi); e3 = GetLastError();
        if (ok3) { WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        DeleteFileW(dst); RemoveDirectoryW(dsp);
        g_ret = 1; g_err = 0;
        ROW("space_noext=%d/%lu lead=%d/%lu conflict=%d/%lu",
            ok1 != 0, (unsigned long)ec1, ok2 != 0, (unsigned long)e2, ok3 != 0, (unsigned long)e3);
    }

    if (CASE("S121-OSS-28.stdhandle_invalid_ids_and_getfiletype")) {
        HANDLE h0, h13, orig, gn, gi, hf, pr = NULL, pw = NULL;
        DWORD e0, e13, e_sb, tf = 99, tp = 99, tn, en, ti, ei, tb, eb;
        BOOL r_sb;
        WCHAR pf[MAX_PATH];
        char b0[16];
        SetLastError(SEED); h0 = GetStdHandle(0); e0 = GetLastError();
        SetLastError(0); h13 = GetStdHandle((DWORD)-13); e13 = GetLastError();
        SetLastError(0); r_sb = SetStdHandle(0, NULL); e_sb = GetLastError();
        orig = GetStdHandle(STD_ERROR_HANDLE);
        SetStdHandle(STD_ERROR_HANDLE, NULL); gn = GetStdHandle(STD_ERROR_HANDLE);
        SetStdHandle(STD_ERROR_HANDLE, INVALID_HANDLE_VALUE); gi = GetStdHandle(STD_ERROR_HANDLE);
        SetStdHandle(STD_ERROR_HANDLE, orig);
        path_in(pf, L"oss28.txt");
        write_all_file(pf, "a", 1);
        hf = CreateFileW(pf, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) { tf = GetFileType(hf); CloseHandle(hf); }
        if (CreatePipe(&pr, &pw, NULL, 0)) { tp = GetFileType(pr); CloseHandle(pr); CloseHandle(pw); }
        SetLastError(0); tn = GetFileType(NULL); en = GetLastError();
        SetLastError(0); ti = GetFileType(INVALID_HANDLE_VALUE); ei = GetLastError();
        SetLastError(0); tb = GetFileType((HANDLE)(ULONG_PTR)0x12345u); eb = GetLastError();
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("gbad=%d/%s/%d/%lu sbad=%d/%lu rt=%d/%d ft=%lu/%lu/%lu/%lu/%lu/%lu/%lu/%lu",
            h0 == INVALID_HANDLE_VALUE, fmt_err(e0, b0), h13 == INVALID_HANDLE_VALUE, (unsigned long)e13,
            r_sb != 0, (unsigned long)e_sb, gn == NULL, gi == INVALID_HANDLE_VALUE,
            (unsigned long)tf, (unsigned long)tp, (unsigned long)tn, (unsigned long)en,
            (unsigned long)ti, (unsigned long)ei, (unsigned long)tb, (unsigned long)eb);
    }

    if (CASE("S121-OSS-29.dir_junction_reparse_point")) {
        WCHAR dtgt[MAX_PATH], djunc[MAX_PATH], pmark[MAX_PATH], ptrav[MAX_PATH], sub[MAX_PATH + 8];
        HANDLE hj, ff, ht;
        S121_REPARSE_MP rp, rpo;
        DWORD br = 0, find_tag = 0, get_tag = 0;
        BOOL ok_set = 0, rm_j = 0;
        WIN32_FILE_ATTRIBUTE_DATA fad;
        WIN32_FIND_DATAW wfd;
        int attr_ok = 0, trav_ok = 0, tgt_alive = 0;
        path_in(dtgt, L"oss29_tgt");
        path_in(djunc, L"oss29_junc");
        CreateDirectoryW(dtgt, NULL);
        _snwprintf(pmark, MAX_PATH, L"%ls\\marker.txt", dtgt); pmark[MAX_PATH - 1] = 0;
        write_all_file(pmark, "OK", 2);
        CreateDirectoryW(djunc, NULL);
        hj = CreateFileW(djunc, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                         FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (hj != INVALID_HANDLE_VALUE) {
            USHORT sb, pb;
            _snwprintf(sub, MAX_PATH + 8, L"\\??\\%ls", dtgt); sub[MAX_PATH + 7] = 0;
            sb = (USHORT)(wcslen(sub) * sizeof(WCHAR));
            pb = (USHORT)(wcslen(dtgt) * sizeof(WCHAR));
            memset(&rp, 0, sizeof rp);
            rp.ReparseTag = 0xA0000003u; /* IO_REPARSE_TAG_MOUNT_POINT */
            rp.ReparseDataLength = (USHORT)(8 + sb + 2 + pb + 2);
            rp.SubstituteNameOffset = 0;
            rp.SubstituteNameLength = sb;
            rp.PrintNameOffset = (USHORT)(sb + 2);
            rp.PrintNameLength = pb;
            memcpy(rp.PathBuffer, sub, sb + 2);
            memcpy((BYTE *)rp.PathBuffer + sb + 2, dtgt, pb + 2);
            ok_set = DeviceIoControl(hj, 0x000900A4u /* FSCTL_SET_REPARSE_POINT */,
                                     &rp, (DWORD)(8 + rp.ReparseDataLength), NULL, 0, &br, NULL);
            CloseHandle(hj);
        }
        memset(&fad, 0, sizeof fad);
        if (GetFileAttributesExW(djunc, GetFileExInfoStandard, &fad))
            attr_ok = ((fad.dwFileAttributes & 0x410u) == 0x410u);
        ff = FindFirstFileW(djunc, &wfd);
        if (ff != INVALID_HANDLE_VALUE) { find_tag = wfd.dwReserved0; FindClose(ff); }
        _snwprintf(ptrav, MAX_PATH, L"%ls\\marker.txt", djunc); ptrav[MAX_PATH - 1] = 0;
        ht = CreateFileW(ptrav, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (ht != INVALID_HANDLE_VALUE) { trav_ok = 1; CloseHandle(ht); }
        hj = CreateFileW(djunc, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                         FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (hj != INVALID_HANDLE_VALUE) {
            memset(&rpo, 0, sizeof rpo);
            if (DeviceIoControl(hj, 0x000900A8u /* FSCTL_GET_REPARSE_POINT */, NULL, 0, &rpo, sizeof rpo, &br, NULL))
                get_tag = rpo.ReparseTag;
            CloseHandle(hj);
        }
        rm_j = RemoveDirectoryW(djunc);
        tgt_alive = (GetFileAttributesW(pmark) != INVALID_FILE_ATTRIBUTES);
        DeleteFileW(pmark); RemoveDirectoryW(dtgt);
        g_ret = 1; g_err = 0;
        ROW("set=%d attr=%d find_tag=%08lX trav=%d get_tag=%08lX rm=%d/%d",
            ok_set != 0, attr_ok, (unsigned long)find_tag, trav_ok,
            (unsigned long)get_tag, rm_j != 0, tgt_alive);
    }

    if (CASE("S121-OSS-30.comparestringordinal_casefold_edges")) {
        typedef int (WINAPI *p_cso)(LPCWCH, int, LPCWCH, int, BOOL);
        p_cso fn_cso = (p_cso)GET(g_k32, "CompareStringOrdinal");
        const WCHAR nul1[3] = { L'a', 0, L'b' };
        const WCHAR nul2[3] = { L'a', 0, L'c' };
        int c_asc = -1, c_lat = -1, c_ss = -1, c_tr = -1, c_nul = -1, c_z = -1, c_nl = -1;
        DWORD e_ok = SEED, e_nl = 0;
        char bok[16];
        if (fn_cso) {
            SetLastError(SEED); c_asc = fn_cso(L"abc", -1, L"ABC", -1, TRUE); e_ok = GetLastError();
            c_lat = fn_cso(L"\x00E9", 1, L"\x00C9", 1, TRUE);
            c_ss = fn_cso(L"\x00DF", 1, L"SS", 2, TRUE);
            c_tr = fn_cso(L"\x0130", 1, L"i", 1, TRUE);
            c_nul = fn_cso(nul1, 3, nul2, 3, FALSE);
            c_z = fn_cso(L"x", 0, L"y", 0, FALSE);
            SetLastError(0); c_nl = fn_cso(NULL, 0, L"", 0, FALSE); e_nl = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("asc=%d/%s lat=%d ss=%d tr=%d nul=%d z=%d null=%d/%lu",
            c_asc, fmt_err(e_ok, bok), c_lat, c_ss, c_tr, c_nul, c_z, c_nl, (unsigned long)e_nl);
    }
}

/* ==========================================================================
 * GROUP 12: oss_ui (S121-OSS-31 .. S121-OSS-46)
 * ========================================================================== */
static volatile LONG g_oss38_apc;
static void CALLBACK oss38_apc(ULONG_PTR p) { (void)p; InterlockedIncrement(&g_oss38_apc); }

typedef struct {
    HANDLE ready, ev_sn;
    HWND hw;
    DWORD fl_sm1, fl_sm2, fl_sn1, fl_sn2, fl_cb;
    BOOL rm_sm, rm_sn;
} OSS39Ctx;

static OSS39Ctx *g_oss39;
static LRESULT CALLBACK oss39_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 1) {
        g_oss39->fl_sm1 = InSendMessageEx(NULL);
        g_oss39->rm_sm = ReplyMessage(42);
        g_oss39->fl_sm2 = InSendMessageEx(NULL);
        return 99;
    }
    if (m == WM_APP + 2) {
        g_oss39->fl_sn1 = InSendMessageEx(NULL);
        g_oss39->rm_sn = ReplyMessage(0);
        g_oss39->fl_sn2 = InSendMessageEx(NULL);
        SetEvent(g_oss39->ev_sn);
        return 0;
    }
    if (m == WM_APP + 3) {
        g_oss39->fl_cb = InSendMessageEx(NULL);
        return 77;
    }
    if (m == WM_APP + 99) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI oss39_recv_thread(void *arg)
{
    OSS39Ctx *c = (OSS39Ctx *)arg;
    WNDCLASSW wc;
    MSG msg;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = oss39_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S121_OSS39_Cls";
    RegisterClassW(&wc);
    c->hw = CreateWindowExW(0, L"S121_OSS39_Cls", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    SetEvent(c->ready);
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (c->hw) DestroyWindow(c->hw);
    UnregisterClassW(L"S121_OSS39_Cls", wc.hInstance);
    return 0;
}

static DWORD g_oss39_cb_tid;
static ULONG_PTR g_oss39_cb_data;
static LRESULT g_oss39_cb_res;
static volatile int g_oss39_cb_ran;
static void CALLBACK oss39_async_cb(HWND h, UINT m, ULONG_PTR data, LRESULT res)
{
    (void)h; (void)m;
    g_oss39_cb_tid = GetCurrentThreadId();
    g_oss39_cb_data = data;
    g_oss39_cb_res = res;
    g_oss39_cb_ran = 1;
}

static DWORD g_oss39_same_fl;
static int g_oss39_same_ran;
static LRESULT CALLBACK oss39_same_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 5) {
        g_oss39_same_fl = InSendMessageEx(NULL);
        g_oss39_same_ran = 1;
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static int g_oss40_w_match, g_oss40_a_match;
static WNDPROC g_oss40_oldA;
static LRESULT CALLBACK oss40_origW(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_SETTEXT && l && wcscmp((const WCHAR *)l, L"hi") == 0) g_oss40_w_match = 1;
    return DefWindowProcW(h, m, w, l);
}
static LRESULT CALLBACK oss40_subA(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_SETTEXT && l && strcmp((const char *)l, "hi") == 0) g_oss40_a_match = 1;
    return CallWindowProcA(g_oss40_oldA, h, m, w, l);
}

static BOOL CALLBACK oss41_count_cb(HWND h, LPARAM l) { (void)h; (*(int *)l)++; return TRUE; }
static BOOL CALLBACK oss41_stop_cb(HWND h, LPARAM l) { (void)h; (*(int *)l)++; return FALSE; }

typedef struct {
    BOOL rc0, rc_all, rc_stop, rc_bad, rt_stop, rt_emp, rt_bad;
    int n0, n_all, n_stop, nt_stop, nt_emp;
    DWORD ec0, ec_bad;
} OSS41Res;

static DWORD WINAPI oss41_thread(void *arg)
{
    OSS41Res *r = (OSS41Res *)arg;
    HINSTANCE hi = GetModuleHandleW(NULL);
    HWND p = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, hi, NULL);
    int nb = 0, nt_bad = 0;
    SetLastError(SEED); r->rc0 = EnumChildWindows(p, oss41_count_cb, (LPARAM)&r->n0); r->ec0 = GetLastError();
    CreateWindowExW(0, L"Static", L"", WS_CHILD, 0, 0, 10, 10, p, NULL, hi, NULL);
    CreateWindowExW(0, L"Static", L"", WS_CHILD, 0, 0, 10, 10, p, NULL, hi, NULL);
    r->rc_all = EnumChildWindows(p, oss41_count_cb, (LPARAM)&r->n_all);
    r->rc_stop = EnumChildWindows(p, oss41_stop_cb, (LPARAM)&r->n_stop);
    SetLastError(SEED); r->rc_bad = EnumChildWindows((HWND)(ULONG_PTR)0x12345u, oss41_count_cb, (LPARAM)&nb); r->ec_bad = GetLastError();
    r->rt_stop = EnumThreadWindows(GetCurrentThreadId(), oss41_stop_cb, (LPARAM)&r->nt_stop);
    DestroyWindow(p);
    r->rt_emp = EnumThreadWindows(GetCurrentThreadId(), oss41_count_cb, (LPARAM)&r->nt_emp);
    r->rt_bad = EnumThreadWindows(0x7FFFFFF0u, oss41_count_cb, (LPARAM)&nt_bad);
    return 0;
}

static int g_oss44_cnt;
static LRESULT CALLBACK oss44_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 5) { g_oss44_cnt++; return 0; }
    return DefWindowProcW(h, m, w, l);
}

typedef struct {
    HRESULT hr_0, hr_to, hr_badf, hr_def, hr_pump, hr_cwm;
    DWORD idx0;
    int idx_kept, cnt_def, cnt_pump;
} OSS44Res;

static DWORD WINAPI oss44_sta_thread(void *arg)
{
    OSS44Res *r = (OSS44Res *)arg;
    typedef HRESULT (WINAPI *p_cwmo)(DWORD, DWORD, ULONG, const HANDLE *, LPDWORD);
    HMODULE om = GetModuleHandleW(L"ole32.dll");
    p_cwmo fn_cwmo = om ? (p_cwmo)GET(om, "CoWaitForMultipleObjects") : NULL;
    if (!fn_cwmo) {
        HMODULE cb = LoadLibraryW(L"combase.dll");
        if (cb) fn_cwmo = (p_cwmo)GET(cb, "CoWaitForMultipleObjects");
    }
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) {
        WNDCLASSW wc;
        HWND hw;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD idx;
        g_oss44_cnt = 0;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = oss44_proc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"S121_OSS44_Cls";
        RegisterClassW(&wc);
        hw = CreateWindowExW(0, L"S121_OSS44_Cls", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
        idx = 0x77; r->hr_0 = CoWaitForMultipleHandles(0, 0, 0, &ev, &idx); r->idx0 = idx;
        idx = 0x77; r->hr_to = CoWaitForMultipleHandles(0, 0, 1, &ev, &idx); r->idx_kept = (idx == 0x77);
        if (fn_cwmo) {
            r->hr_badf = fn_cwmo(0xFF, 0, 1, &ev, &idx);
            PostMessageW(hw, WM_APP + 5, 0, 0);
            r->hr_def = fn_cwmo(0 /* CWMO_DEFAULT */, 15, 1, &ev, &idx);
            r->cnt_def = g_oss44_cnt;
            r->hr_pump = fn_cwmo(2 /* CWMO_DISPATCH_WINDOW_MESSAGES */, 15, 1, &ev, &idx);
            r->cnt_pump = g_oss44_cnt;
        }
        r->hr_cwm = CoWaitForMultipleHandles(0x10 /* COWAIT_DISPATCH_WINDOW_MESSAGES */, 5, 1, &ev, &idx);
        DestroyWindow(hw);
        UnregisterClassW(L"S121_OSS44_Cls", wc.hInstance);
        CloseHandle(ev);
        CoUninitialize();
    }
    return 0;
}

typedef struct { DWORD cbSize; DWORD ExtStatus; } S121_CFS;

static void grp_oss_ui(int arg)
{
    HINSTANCE hinst = GetModuleHandleW(NULL);
    (void)arg;

    if (CASE("S121-OSS-31.adjustwindowrectex_and_fordpi")) {
        typedef BOOL (WINAPI *p_awrdpi)(LPRECT, DWORD, BOOL, DWORD, UINT);
        p_awrdpi fn_dpi = (p_awrdpi)GET(GetModuleHandleW(L"user32.dll"), "AdjustWindowRectExForDpi");
        RECT r, r1, r2, r3, r4, r96, r192;
        int pop_eq, scr_eq, menu_h;
        BOOL r0 = 0, rn = 0;
        DWORD e0 = 0, en = 0;
        r.left = 0; r.top = 0; r.right = 100; r.bottom = 100;
        AdjustWindowRectEx(&r, WS_POPUP, FALSE, 0);
        pop_eq = (r.left == 0 && r.top == 0 && r.right == 100 && r.bottom == 100);
        r1.left = 0; r1.top = 0; r1.right = 100; r1.bottom = 100;
        AdjustWindowRectEx(&r1, WS_OVERLAPPEDWINDOW, FALSE, 0);
        r2.left = 0; r2.top = 0; r2.right = 100; r2.bottom = 100;
        AdjustWindowRectEx(&r2, WS_OVERLAPPEDWINDOW | WS_VSCROLL | WS_HSCROLL, FALSE, 0);
        scr_eq = (memcmp(&r1, &r2, sizeof r1) == 0);
        r3.left = 0; r3.top = 0; r3.right = 100; r3.bottom = 100;
        AdjustWindowRectEx(&r3, WS_OVERLAPPEDWINDOW, TRUE, 0);
        menu_h = (int)(r1.top - r3.top);
        r4.left = 0; r4.top = 0; r4.right = 100; r4.bottom = 100;
        AdjustWindowRectEx(&r4, WS_POPUP, FALSE, WS_EX_CLIENTEDGE);
        memset(&r96, 0, sizeof r96); memset(&r192, 0, sizeof r192);
        if (fn_dpi) {
            r96.left = 0; r96.top = 0; r96.right = 100; r96.bottom = 100;
            fn_dpi(&r96, WS_OVERLAPPEDWINDOW, FALSE, 0, 96);
            r192.left = 0; r192.top = 0; r192.right = 100; r192.bottom = 100;
            fn_dpi(&r192, WS_OVERLAPPEDWINDOW, FALSE, 0, 192);
            r.left = 0; r.top = 0; r.right = 100; r.bottom = 100;
            SetLastError(0); r0 = fn_dpi(&r, WS_OVERLAPPEDWINDOW, FALSE, 0, 0); e0 = GetLastError();
            SetLastError(0); rn = fn_dpi(&r, WS_OVERLAPPEDWINDOW, FALSE, 0, (UINT)-1); en = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("pop=%d ov=%ld/%ld/%ld/%ld scr_eq=%d menu=%d ce=%ld/%ld d96=%ld/%ld d192=%ld/%ld d0=%d/%lu dn=%d/%lu",
            pop_eq, -r1.left, -r1.top, r1.right - 100, r1.bottom - 100, scr_eq, menu_h,
            -r4.left, -r4.top, -r96.left, -r96.top, -r192.left, -r192.top,
            r0 != 0, (unsigned long)e0, rn != 0, (unsigned long)en);
    }

    if (CASE("S121-OSS-32.clipcursor_roundtrip_inv_restore")) {
        RECT init, box = { 10, 10, 60, 60 }, got, inv = { 100, 100, 50, 50 }, after;
        BOOL ok_set, ok_inv, ok_rst;
        DWORD e_inv;
        int init_ok, eq, restored;
        char bi[16];
        memset(&init, 0, sizeof init); memset(&got, 0, sizeof got); memset(&after, 0, sizeof after);
        GetClipCursor(&init);
        init_ok = (init.right > init.left && init.bottom > init.top);
        ok_set = ClipCursor(&box);
        GetClipCursor(&got);
        eq = (memcmp(&got, &box, sizeof box) == 0);
        SetLastError(SEED); ok_inv = ClipCursor(&inv); e_inv = GetLastError();
        ok_rst = ClipCursor(NULL);
        GetClipCursor(&after);
        restored = (memcmp(&after, &init, sizeof init) == 0);
        g_ret = 1; g_err = 0;
        ROW("init_ok=%d set=%d/%d inv=%d/%s rst=%d/%d",
            init_ok, ok_set != 0, eq, ok_inv != 0, fmt_err(e_inv, bi), ok_rst != 0, restored);
    }

    if (CASE("S121-OSS-33.spi_workarea_ncm504_500_wheel")) {
        RECT wa;
        NONCLIENTMETRICSW ncm;
        BOOL rwa, r504, r500, r16, rwl, rht, rdf;
        UINT wl = 0, ht = 0;
        BOOL df = 0;
        DWORD e16;
        int wa_ok, cap_ok, font_ok;
        char b16[16];
        memset(&wa, 0, sizeof wa);
        rwa = SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
        wa_ok = (rwa && wa.right > wa.left && wa.bottom > wa.top);
        memset(&ncm, 0, sizeof ncm); ncm.cbSize = sizeof ncm;
        r504 = SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0);
        cap_ok = (ncm.iCaptionHeight > 0);
        font_ok = (ncm.lfMessageFont.lfFaceName[0] != 0);
        memset(&ncm, 0, sizeof ncm); ncm.cbSize = (UINT)(sizeof(ncm) - sizeof(int));
        r500 = SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, ncm.cbSize, &ncm, 0);
        ncm.cbSize = 16;
        SetLastError(SEED); r16 = SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, 16, &ncm, 0); e16 = GetLastError();
        rwl = SystemParametersInfoW(SPI_GETWHEELSCROLLLINES, 0, &wl, 0);
        rht = SystemParametersInfoW(SPI_GETMOUSEHOVERTIME, 0, &ht, 0);
        rdf = SystemParametersInfoW(SPI_GETDRAGFULLWINDOWS, 0, &df, 0);
        g_ret = 1; g_err = 0;
        ROW("wa=%d ncm504=%d/%d/%d ncm500=%d ncm16=%d/%s wl=%d/%d ht=%d/%d df=%d",
            wa_ok, r504 != 0, cap_ok, font_ok, r500 != 0, r16 != 0, fmt_err(e16, b16),
            rwl != 0, wl > 0, rht != 0, ht > 0, rdf != 0);
    }

    if (CASE("S121-OSS-34.mapvirtualkeyex_us_layout_vsc_ex")) {
        HKL prev[32], hkl;
        int nprev = GetKeyboardLayoutList(32, prev), had = 0, i;
        UINT vsc_ls, vsc_rs, vk_36, vkex_36, vkex_up, vscex_up, vscex_rc, vscex_pa, ch_a, ch_ret, ch_f1;
        DWORD e_f1;
        char bf1[16];
        for (i = 0; i < nprev; i++) if (((ULONG_PTR)prev[i] & 0xFFFFu) == 0x0409u) had = 1;
        hkl = LoadKeyboardLayoutW(L"00000409", KLF_NOTELLSHELL);
        vsc_ls = MapVirtualKeyExW(VK_LSHIFT, 0, hkl);
        vsc_rs = MapVirtualKeyExW(VK_RSHIFT, 0, hkl);
        vk_36 = MapVirtualKeyExW(0x36, 1, hkl);
        vkex_36 = MapVirtualKeyExW(0x36, 3, hkl);
        vkex_up = MapVirtualKeyExW(0xE048, 3, hkl);
        vscex_up = MapVirtualKeyExW(VK_UP, 4, hkl);
        vscex_rc = MapVirtualKeyExW(VK_RCONTROL, 4, hkl);
        vscex_pa = MapVirtualKeyExW(VK_PAUSE, 4, hkl);
        ch_a = MapVirtualKeyExW('A', 2, hkl);
        ch_ret = MapVirtualKeyExW(VK_RETURN, 2, hkl);
        SetLastError(SEED); ch_f1 = MapVirtualKeyExW(VK_F1, 2, hkl); e_f1 = GetLastError();
        if (hkl && !had) UnloadKeyboardLayout(hkl);
        g_ret = 1; g_err = 0;
        ROW("sh=%X/%X/%X/%X ext=%X/%X/%X/%X ch=%X/%X/%X/%s",
            vsc_ls, vsc_rs, vk_36, vkex_36, vkex_up, vscex_up, vscex_rc, vscex_pa,
            ch_a, ch_ret, ch_f1, fmt_err(e_f1, bf1));
    }

    if (CASE("S121-OSS-35.tounicodeex_deadkey_keep_flag4")) {
        HKL prev[32], hkl;
        int nprev = GetKeyboardLayoutList(32, prev), had = 0, i;
        BYTE ks[256];
        WCHAR out[4];
        int r_dk4 = -9, r_a1 = -9, r_dk0 = -9, r_a2 = -9, r_z = -9, r_up = -9;
        unsigned ch_dk4 = 0, ch_a1 = 0, ch_a2 = 0;
        DWORD e_z = SEED;
        char bz[16];
        memset(ks, 0, sizeof ks);
        for (i = 0; i < nprev; i++) if (((ULONG_PTR)prev[i] & 0xFFFFu) == 0x0407u) had = 1;
        hkl = LoadKeyboardLayoutW(L"00000407", KLF_NOTELLSHELL);
        if (hkl) {
            out[0] = 0; r_dk4 = ToUnicodeEx(VK_OEM_5, 0x29, ks, out, 4, 4, hkl); ch_dk4 = out[0];
            out[0] = 0; r_a1 = ToUnicodeEx('A', 0x1E, ks, out, 4, 4, hkl); ch_a1 = out[0];
            out[0] = 0; r_dk0 = ToUnicodeEx(VK_OEM_5, 0x29, ks, out, 4, 0, hkl);
            out[0] = 0; r_a2 = ToUnicodeEx('A', 0x1E, ks, out, 4, 0, hkl); ch_a2 = out[0];
            SetLastError(SEED); r_z = ToUnicodeEx('A', 0x1E, ks, out, 0, 4, hkl); e_z = GetLastError();
            r_up = ToUnicodeEx('A', 0x801E, ks, out, 4, 4, hkl);
            if (!had) UnloadKeyboardLayout(hkl);
        }
        g_ret = 1; g_err = 0;
        ROW("keep=%d/%04X/%d/%04X comp=%d/%d/%04X z=%d/%s up=%d",
            r_dk4, ch_dk4, r_a1, ch_a1, r_dk0, r_a2, ch_a2, r_z, fmt_err(e_z, bz), r_up);
    }

    if (CASE("S121-OSS-36.rawinput_register_query_remove")) {
        HWND hw = CreateWindowExW(0, L"Static", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, hinst, NULL);
        RAWINPUTDEVICE rid, arr[2];
        BOOL r_rmbad, r_skbad, r_reg, r_rm;
        DWORD e_rmbad, e_skbad;
        UINT n = 0, cap = 2, q0, q1, n2 = 99;
        int arr_eq = 0;
        rid.usUsagePage = 1; rid.usUsage = 2; rid.dwFlags = RIDEV_REMOVE; rid.hwndTarget = hw;
        SetLastError(0); r_rmbad = RegisterRawInputDevices(&rid, 1, sizeof rid); e_rmbad = GetLastError();
        rid.dwFlags = RIDEV_INPUTSINK; rid.hwndTarget = NULL;
        SetLastError(0); r_skbad = RegisterRawInputDevices(&rid, 1, sizeof rid); e_skbad = GetLastError();
        rid.dwFlags = RIDEV_INPUTSINK; rid.hwndTarget = hw;
        r_reg = RegisterRawInputDevices(&rid, 1, sizeof rid);
        q0 = GetRegisteredRawInputDevices(NULL, &n, sizeof rid);
        memset(arr, 0, sizeof arr);
        q1 = GetRegisteredRawInputDevices(arr, &cap, sizeof rid);
        if (q1 == 1 && arr[0].hwndTarget == hw) arr_eq = 1;
        rid.dwFlags = RIDEV_REMOVE; rid.hwndTarget = NULL;
        r_rm = RegisterRawInputDevices(&rid, 1, sizeof rid);
        GetRegisteredRawInputDevices(NULL, &n2, sizeof rid);
        DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("rmbad=%d/%lu skbad=%d/%lu reg=%d q=%u/%u/%u/%d rm=%d/%u",
            r_rmbad != 0, (unsigned long)e_rmbad, r_skbad != 0, (unsigned long)e_skbad,
            r_reg != 0, q0, n, q1, arr_eq, r_rm != 0, n2);
    }

    if (CASE("S121-OSS-37.changewindowmessagefilterex_extstatus")) {
        typedef BOOL (WINAPI *p_cwmf)(HWND, UINT, DWORD, S121_CFS *);
        p_cwmf fn_f = (p_cwmf)GET(GetModuleHandleW(L"user32.dll"), "ChangeWindowMessageFilterEx");
        HWND hw = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hinst, NULL);
        S121_CFS cfs;
        BOOL r1 = 0, r2 = 0, r3 = 0, r4 = 0, r5 = 0, rb = 0, ra = 0, rh = 0;
        DWORD s1 = 99, s2 = 99, s3 = 99, s4 = 99, s5 = 99, eb = 0, ea = 0, eh = 0;
        if (fn_f) {
            cfs.cbSize = sizeof cfs; cfs.ExtStatus = 99; r1 = fn_f(hw, 0x233, 1 /* ALLOW */, &cfs); s1 = cfs.ExtStatus;
            cfs.cbSize = sizeof cfs; cfs.ExtStatus = 99; r2 = fn_f(hw, 0x233, 1, &cfs); s2 = cfs.ExtStatus;
            cfs.cbSize = sizeof cfs; cfs.ExtStatus = 99; r3 = fn_f(hw, 0x233, 2 /* DISALLOW */, &cfs); s3 = cfs.ExtStatus;
            cfs.cbSize = sizeof cfs; cfs.ExtStatus = 99; r4 = fn_f(hw, 0x233, 2, &cfs); s4 = cfs.ExtStatus;
            cfs.cbSize = sizeof cfs; cfs.ExtStatus = 99; r5 = fn_f(hw, 0x233, 0 /* RESET */, &cfs); s5 = cfs.ExtStatus;
            cfs.cbSize = 4; SetLastError(0); rb = fn_f(hw, 0x233, 1, &cfs); eb = GetLastError();
            cfs.cbSize = sizeof cfs; SetLastError(0); ra = fn_f(hw, 0x233, 99, &cfs); ea = GetLastError();
            SetLastError(0); rh = fn_f((HWND)(ULONG_PTR)0x12345u, 0x233, 1, &cfs); eh = GetLastError();
        }
        DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("allow=%d/%lu,%d/%lu dis=%d/%lu,%d/%lu rst=%d/%lu bad=%d/%lu,%d/%lu,%d/%lu",
            r1 != 0, (unsigned long)s1, r2 != 0, (unsigned long)s2,
            r3 != 0, (unsigned long)s3, r4 != 0, (unsigned long)s4,
            r5 != 0, (unsigned long)s5,
            rb != 0, (unsigned long)eb, ra != 0, (unsigned long)ea, rh != 0, (unsigned long)eh);
    }

    if (CASE("S121-OSS-38.msgwaitformultipleobjectsex_0handles")) {
        HWND hw = CreateWindowExW(0, L"Static", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, hinst, NULL);
        MSG msg;
        DWORD r_emp, r_new, r_seen0, r_avail, r_apc, r_64, e_64;
        HANDLE hs[64];
        g_oss38_apc = 0;
        { int k; for (k = 0; k < 64 && PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE); k++) {} }
        r_emp = MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_ALLINPUT, 0);
        PostMessageW(hw, WM_APP + 7, 0, 0);
        r_new = MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_ALLINPUT, 0);
        PeekMessageW(&msg, hw, 0, 0, PM_NOREMOVE);
        r_seen0 = MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_ALLINPUT, 0);
        r_avail = MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        PeekMessageW(&msg, hw, 0, 0, PM_REMOVE);
        QueueUserAPC(oss38_apc, GetCurrentThread(), 0);
        r_apc = MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_ALLINPUT, MWMO_ALERTABLE);
        memset(hs, 0, sizeof hs);
        SetLastError(0); r_64 = MsgWaitForMultipleObjectsEx(64, hs, 0, QS_ALLINPUT, 0); e_64 = GetLastError();
        DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("emp=%lu new=%lu seen=%lu avail=%lu apc=%lu/%ld n64=%d/%lu",
            (unsigned long)r_emp, (unsigned long)r_new, (unsigned long)r_seen0, (unsigned long)r_avail,
            (unsigned long)r_apc, (long)g_oss38_apc, r_64 == WAIT_FAILED, (unsigned long)e_64);
    }

    if (CASE("S121-OSS-39.sendnotify_callback_reply_insendmsgex")) {
        OSS39Ctx c;
        HANDLE th;
        LRESULT r_sm = 0;
        int i;
        MSG msg;
        WNDCLASSW wc;
        HWND hloc;
        memset(&c, 0, sizeof c);
        c.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        c.ev_sn = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_oss39 = &c;
        g_oss39_cb_ran = 0; g_oss39_cb_tid = 0; g_oss39_cb_data = 0; g_oss39_cb_res = 0;
        th = CreateThread(NULL, 0, oss39_recv_thread, &c, 0, NULL);
        WaitForSingleObject(c.ready, 5000);
        if (c.hw) {
            r_sm = SendMessageW(c.hw, WM_APP + 1, 0, 0);
            SendNotifyMessageW(c.hw, WM_APP + 2, 0, 0);
            WaitForSingleObject(c.ev_sn, 5000);
            SendMessageCallbackW(c.hw, WM_APP + 3, 0, 0, oss39_async_cb, 0xCAFEu);
            for (i = 0; i < 100 && !g_oss39_cb_ran; i++) {
                PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
                Sleep(5);
            }
            PostMessageW(c.hw, WM_APP + 99, 0, 0);
        }
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CloseHandle(c.ready); CloseHandle(c.ev_sn);
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = oss39_same_proc; wc.hInstance = hinst; wc.lpszClassName = L"S121_OSS39_Loc";
        RegisterClassW(&wc);
        hloc = CreateWindowExW(0, L"S121_OSS39_Loc", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, hinst, NULL);
        g_oss39_same_fl = 99; g_oss39_same_ran = 0;
        SendNotifyMessageW(hloc, WM_APP + 5, 0, 0);
        DestroyWindow(hloc);
        UnregisterClassW(L"S121_OSS39_Loc", hinst);
        g_ret = 1; g_err = 0;
        ROW("sm=%lld/%lu/%d/%lu sn=%lu/%d/%lu cb=%lu/%d/%lld same=%lu/%d",
            (long long)r_sm, (unsigned long)c.fl_sm1, c.rm_sm != 0, (unsigned long)c.fl_sm2,
            (unsigned long)c.fl_sn1, c.rm_sn != 0, (unsigned long)c.fl_sn2,
            (unsigned long)c.fl_cb,
            (g_oss39_cb_ran && g_oss39_cb_tid == GetCurrentThreadId() && g_oss39_cb_data == 0xCAFEu),
            (long long)g_oss39_cb_res, (unsigned long)g_oss39_same_fl, g_oss39_same_ran);
    }

    if (CASE("S121-OSS-40.subclass_aw_thunk_iswindowunicode")) {
        WNDCLASSW wc;
        HWND hw;
        int u0, u1, u2, is_thunk;
        g_oss40_w_match = 0; g_oss40_a_match = 0; g_oss40_oldA = NULL;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = oss40_origW; wc.hInstance = hinst; wc.lpszClassName = L"S121_OSS40_Cls";
        RegisterClassW(&wc);
        hw = CreateWindowExW(0, L"S121_OSS40_Cls", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hinst, NULL);
        u0 = IsWindowUnicode(hw) != 0;
        g_oss40_oldA = (WNDPROC)SetWindowLongPtrA(hw, GWLP_WNDPROC, (LONG_PTR)oss40_subA);
        u1 = IsWindowUnicode(hw) != 0;
        is_thunk = (((ULONG_PTR)g_oss40_oldA >> 16) == 0xFFFFu);
        SendMessageA(hw, WM_SETTEXT, 0, (LPARAM)"hi");
        SetWindowLongPtrW(hw, GWLP_WNDPROC, (LONG_PTR)g_oss40_oldA);
        u2 = IsWindowUnicode(hw) != 0;
        DestroyWindow(hw);
        UnregisterClassW(L"S121_OSS40_Cls", hinst);
        g_ret = 1; g_err = 0;
        ROW("uni=%d/%d/%d thunk=%d sub_a=%d orig_w=%d", u0, u1, u2, is_thunk, g_oss40_a_match, g_oss40_w_match);
    }

    if (CASE("S121-OSS-41.enumchild_enumthread_early_stop_empty")) {
        OSS41Res r;
        HANDLE th;
        char b0[16], bb[16];
        memset(&r, 0, sizeof r);
        th = CreateThread(NULL, 0, oss41_thread, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("ch0=%d/%d/%s chall=%d/%d chstop=%d/%d chbad=%d/%s thstop=%d/%d themp=%d/%d thbad=%d",
            r.rc0 != 0, r.n0, fmt_err(r.ec0, b0),
            r.rc_all != 0, r.n_all, r.rc_stop != 0, r.n_stop,
            r.rc_bad != 0, fmt_err(r.ec_bad, bb),
            r.rt_stop != 0, r.nt_stop, r.rt_emp != 0, r.nt_emp, r.rt_bad != 0);
    }

    if (CASE("S121-OSS-42.trackmouseevent_query_hover_cancel_leave")) {
        HWND hw = CreateWindowExW(0, L"Static", L"", WS_POPUP, 20, 20, 100, 100, NULL, NULL, hinst, NULL);
        POINT orig = { 0, 0 };
        TRACKMOUSEEVENT tbad, q0, reg, q1, can, q2, lv;
        BOOL r_bad, r_q0, r_reg, got_leave;
        DWORD e_bad;
        MSG msg;
        GetCursorPos(&orig);
        ShowWindow(hw, SW_SHOWNOACTIVATE);
        memset(&tbad, 0, sizeof tbad); tbad.cbSize = 4;
        SetLastError(0); r_bad = TrackMouseEvent(&tbad); e_bad = GetLastError();
        memset(&q0, 0, sizeof q0); q0.cbSize = sizeof q0; q0.dwFlags = TME_QUERY;
        r_q0 = TrackMouseEvent(&q0);
        SetCursorPos(50, 50);
        memset(&reg, 0, sizeof reg); reg.cbSize = sizeof reg;
        reg.dwFlags = TME_HOVER | TME_LEAVE; reg.hwndTrack = hw; reg.dwHoverTime = HOVER_DEFAULT;
        r_reg = TrackMouseEvent(&reg);
        memset(&q1, 0, sizeof q1); q1.cbSize = sizeof q1; q1.dwFlags = TME_QUERY;
        TrackMouseEvent(&q1);
        memset(&can, 0, sizeof can); can.cbSize = sizeof can;
        can.dwFlags = TME_CANCEL | TME_HOVER; can.hwndTrack = hw;
        TrackMouseEvent(&can);
        memset(&q2, 0, sizeof q2); q2.cbSize = sizeof q2; q2.dwFlags = TME_QUERY;
        TrackMouseEvent(&q2);
        SetCursorPos(200, 200);
        { int k; for (k = 0; k < 64 && PeekMessageW(&msg, hw, WM_MOUSELEAVE, WM_MOUSELEAVE, PM_REMOVE); k++) {} }
        memset(&lv, 0, sizeof lv); lv.cbSize = sizeof lv; lv.dwFlags = TME_LEAVE; lv.hwndTrack = hw;
        TrackMouseEvent(&lv);
        got_leave = PeekMessageW(&msg, hw, WM_MOUSELEAVE, WM_MOUSELEAVE, PM_REMOVE);
        SetCursorPos(orig.x, orig.y);
        DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("bad=%d/%lu q0=%d/%lX/%d reg=%d/%lX/%d can=%lX out_leave=%d",
            r_bad != 0, (unsigned long)e_bad,
            r_q0 != 0, (unsigned long)q0.dwFlags, q0.hwndTrack == NULL,
            r_reg != 0, (unsigned long)q1.dwFlags,
            (q1.hwndTrack == hw && q1.dwHoverTime > 0 && q1.dwHoverTime != HOVER_DEFAULT),
            (unsigned long)q2.dwFlags, got_leave != 0);
    }

    if (CASE("S121-OSS-43.imm_context_associate_destroy_default")) {
        HWND hw = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hinst, NULL);
        HIMC h0, old, h_dis, old2, h_rst, hc, h_bad;
        LONG comp0 = -9;
        BOOL rel0 = 0, des_def = 0, des_c = 0;
        DWORD e_bad;
        h0 = ImmGetContext(hw);
        if (h0) {
            comp0 = ImmGetCompositionStringW(h0, GCS_COMPSTR, NULL, 0);
            rel0 = ImmReleaseContext(hw, h0);
            des_def = ImmDestroyContext(h0);
        }
        old = ImmAssociateContext(hw, NULL);
        h_dis = ImmGetContext(hw);
        if (h_dis) ImmReleaseContext(hw, h_dis);
        old2 = ImmAssociateContext(hw, old);
        h_rst = ImmGetContext(hw);
        if (h_rst) ImmReleaseContext(hw, h_rst);
        hc = ImmCreateContext();
        des_c = hc ? ImmDestroyContext(hc) : FALSE;
        SetLastError(0); h_bad = ImmGetContext((HWND)(ULONG_PTR)0x12345u); e_bad = GetLastError();
        DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("def=%d/%ld/%d des_def=%d dis=%d/%d rst=%d/%d custom=%d/%d bad=%d/%lu",
            h0 != NULL, comp0, rel0 != 0, des_def != 0,
            old == h0, h_dis == NULL, old2 == NULL, h_rst == h0,
            hc != NULL, des_c != 0, h_bad == NULL, (unsigned long)e_bad);
    }

    if (CASE("S121-OSS-44.cowaitformultiple_objects_sta_flags")) {
        OSS44Res r;
        HANDLE th;
        memset(&r, 0, sizeof r);
        r.hr_0 = r.hr_to = r.hr_badf = r.hr_def = r.hr_pump = r.hr_cwm = E_FAIL;
        th = CreateThread(NULL, 0, oss44_sta_thread, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("h0=%08lX/%lu to=%08lX/%d badf=%08lX def=%08lX/%d pump=%08lX/%d cwm=%08lX",
            (unsigned long)r.hr_0, (unsigned long)r.idx0,
            (unsigned long)r.hr_to, r.idx_kept,
            (unsigned long)r.hr_badf, (unsigned long)r.hr_def, r.cnt_def,
            (unsigned long)r.hr_pump, r.cnt_pump, (unsigned long)r.hr_cwm);
    }

    if (CASE("S121-OSS-45.actctx_early_force_invalid_cookie_seh")) {
        static const char xml[] = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
                                  "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"/>\r\n";
        WCHAR mp[MAX_PATH];
        ACTCTXW ac_bad, ac;
        HANDLE h_bad, h, cur = NULL, cur_after = (HANDLE)(ULONG_PTR)1;
        DWORD e_bad;
        ULONG_PTR c1 = 0, c2 = 0;
        volatile DWORD exc_early = 0, exc_force = 0, exc_unk = 0;
        BOOL r_z;
        int cur_eq = 0;
        path_in(mp, L"oss45.manifest");
        write_all_file(mp, xml, (DWORD)(sizeof(xml) - 1));
        memset(&ac_bad, 0, sizeof ac_bad); ac_bad.cbSize = 4;
        SetLastError(0); h_bad = CreateActCtxW(&ac_bad); e_bad = GetLastError();
        if (h_bad != INVALID_HANDLE_VALUE) ReleaseActCtx(h_bad);
        memset(&ac, 0, sizeof ac); ac.cbSize = sizeof ac; ac.lpSource = mp;
        h = CreateActCtxW(&ac);
        if (h != INVALID_HANDLE_VALUE) {
            ActivateActCtx(h, &c1);
            ActivateActCtx(h, &c2);
            if (GetCurrentActCtx(&cur)) { cur_eq = (cur == h); if (cur) ReleaseActCtx(cur); }
            g_exc = 0; TRY DeactivateActCtx(0, c1); CATCH exc_early = g_exc; g_exc = 0;
            g_exc = 0; TRY DeactivateActCtx(DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION, c1); CATCH exc_force = g_exc; g_exc = 0;
            cur_after = NULL;
            if (GetCurrentActCtx(&cur_after) && cur_after) { ReleaseActCtx(cur_after); }
            /* if force raised and didn't unwind, pop cleanly */
            if (cur_after == h) { DeactivateActCtx(0, c2); DeactivateActCtx(0, c1); }
            g_exc = 0; TRY DeactivateActCtx(0, (ULONG_PTR)0x123456u); CATCH exc_unk = g_exc; g_exc = 0;
            ReleaseActCtx(h);
        }
        r_z = DeactivateActCtx(0, 0);
        DeleteFileW(mp);
        g_ret = 1; g_err = 0;
        ROW("bad=%d/%lu cur=%d early=%08lX force=%08lX/%d unk=%08lX z=%d",
            h_bad == INVALID_HANDLE_VALUE, (unsigned long)e_bad, cur_eq,
            (unsigned long)exc_early, (unsigned long)exc_force, cur_after == NULL,
            (unsigned long)exc_unk, r_z != 0);
    }

    if (CASE("S121-OSS-46.nls_lcid_localename_resolve_infoex")) {
        typedef LCID (WINAPI *p_n2l)(LPCWSTR, DWORD);
        typedef int (WINAPI *p_l2n)(LCID, LPWSTR, int, DWORD);
        typedef int (WINAPI *p_res)(LPCWSTR, LPWSTR, int);
        typedef int (WINAPI *p_gli)(LPCWSTR, LCTYPE, LPWSTR, int);
        p_n2l f_n2l = (p_n2l)GET(g_k32, "LocaleNameToLCID");
        p_l2n f_l2n = (p_l2n)GET(g_k32, "LCIDToLocaleName");
        p_res f_res = (p_res)GET(g_k32, "ResolveLocaleName");
        p_gli f_gli = (p_gli)GET(g_k32, "GetLocaleInfoEx");
        LCID l_inv = 0, l_en0 = 0, l_enN = 0, l_zh0 = 0, l_zhN = 0, l_zz = 0;
        WCHAR b1[64] = { 0 }, b2[64] = { 0 }, b3[64] = { 0 };
        char s1[32], s2[32], s3[32];
        DWORD num = 0;
        int n_num = 0;
        if (f_n2l) {
            l_inv = f_n2l(L"", 0);
            l_en0 = f_n2l(L"en", 0);
            l_enN = f_n2l(L"en", 0x08000000u /* LOCALE_ALLOW_NEUTRAL_NAMES */);
            l_zh0 = f_n2l(L"zh-Hant", 0);
            l_zhN = f_n2l(L"zh-Hant", 0x08000000u);
            l_zz = f_n2l(L"zz-ZZ", 0);
        }
        if (f_l2n) {
            f_l2n(0x0009, b1, 64, 0);
            f_l2n(0x0009, b2, 64, 0x08000000u);
        }
        if (f_res) f_res(L"sr", b3, 64);
        if (f_gli) n_num = f_gli(L"en-US", LOCALE_ILANGUAGE | LOCALE_RETURN_NUMBER, (LPWSTR)&num, (int)(sizeof(num) / sizeof(WCHAR)));
        w_to_utf8_safe(b1, s1, sizeof s1);
        w_to_utf8_safe(b2, s2, sizeof s2);
        w_to_utf8_safe(b3, s3, sizeof s3);
        g_ret = 1; g_err = 0;
        ROW("lcid=%lX/%lX/%lX/%lX/%lX/%lX l2n=%s/%s res=%s info=%d/%lX",
            (unsigned long)l_inv, (unsigned long)l_en0, (unsigned long)l_enN,
            (unsigned long)l_zh0, (unsigned long)l_zhN, (unsigned long)l_zz,
            s1, s2, s3, n_num, (unsigned long)num);
    }
}

/* ==========================================================================
 * GROUP 13: oss_net (S121-OSS-47 .. S121-OSS-52)
 * ========================================================================== */
typedef struct {
    BOOL fAutoDetect;
    LPWSTR lpszAutoConfigUrl;
    LPWSTR lpszProxy;
    LPWSTR lpszProxyBypass;
} S121_WH_IE_PROXY;

typedef struct {
    DWORD dwAccessType;
    LPWSTR lpszProxy;
    LPWSTR lpszProxyBypass;
} S121_WH_PROXY_INFO;

typedef struct {
    DWORD dwFlags;
    DWORD dwAutoDetectFlags;
    LPCWSTR lpszAutoConfigUrl;
    LPVOID lpvReserved;
    DWORD dwReserved;
    BOOL fAutoLogonIfChallenged;
} S121_WH_AUTOPROXY;

static void grp_oss_net(int arg)
{
    (void)arg;
    wsa_ensure();

    if (CASE("S121-OSS-47.certstore_root_memory_check_flag")) {
        HCERTSTORE h_emp, h_root, h_mem;
        DWORD e_emp, e_chk = 0;
        int cnt = 0;
        BOOL c_root = 0, c_chk = 0;
        PCCERT_CONTEXT cur = NULL, first = NULL, held = NULL;
        SetLastError(0); h_emp = CertOpenSystemStoreW(0, L""); e_emp = GetLastError();
        if (h_emp) CertCloseStore(h_emp, 0);
        h_root = CertOpenSystemStoreW(0, L"ROOT");
        if (h_root) {
            while ((cur = CertEnumCertificatesInStore(h_root, cur)) != NULL) {
                cnt++;
                if (!first) first = CertDuplicateCertificateContext(cur);
            }
            c_root = CertCloseStore(h_root, 0);
        }
        h_mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        if (h_mem && first) {
            CertAddCertificateContextToStore(h_mem, first, CERT_STORE_ADD_ALWAYS, &held);
            SetLastError(0); c_chk = CertCloseStore(h_mem, CERT_CLOSE_STORE_CHECK_FLAG); e_chk = GetLastError();
        } else if (h_mem) {
            CertCloseStore(h_mem, 0);
        }
        if (held) CertFreeCertificateContext(held);
        if (first) CertFreeCertificateContext(first);
        g_ret = 1; g_err = 0;
        ROW("emp=%d/%08lX root=%d/%d/%d mem_chk=%d/%08lX",
            h_emp == NULL, (unsigned long)e_emp,
            h_root != NULL, cnt > 0, c_root != 0, c_chk != 0, (unsigned long)e_chk);
    }

    if (CASE("S121-OSS-48.dpapi_empty_and_wrong_entropy")) {
        DATA_BLOB in_null = { 0, NULL }, in_emp = { 0, (BYTE *)"" }, ent_ok = { 3, (BYTE *)"abc" }, ent_bad = { 3, (BYTE *)"xyz" };
        DATA_BLOB out0 = { 0 }, ct = { 0 }, pt = { 0 }, pt2 = { 0 };
        LPWSTR odesc = NULL;
        BOOL r_null, r_e, r_ok = 0, r_we = 0, r_ne = 0;
        DWORD e_null, e_we = 0, e_ne = 0, cb0 = 99;
        int desc_eq = 0;
        SetLastError(0); r_null = CryptProtectData(&in_null, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out0); e_null = GetLastError();
        if (out0.pbData) LocalFree(out0.pbData);
        r_e = CryptProtectData(&in_emp, L"s121", &ent_ok, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &ct);
        if (r_e) {
            r_ok = CryptUnprotectData(&ct, &odesc, &ent_ok, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &pt);
            if (r_ok) {
                cb0 = pt.cbData;
                desc_eq = (odesc && wcscmp(odesc, L"s121") == 0);
            }
            if (pt.pbData) LocalFree(pt.pbData);
            if (odesc) LocalFree(odesc);
            SetLastError(0); r_we = CryptUnprotectData(&ct, NULL, &ent_bad, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &pt2); e_we = GetLastError();
            if (pt2.pbData) { LocalFree(pt2.pbData); pt2.pbData = NULL; }
            SetLastError(0); r_ne = CryptUnprotectData(&ct, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &pt2); e_ne = GetLastError();
            if (pt2.pbData) { LocalFree(pt2.pbData); pt2.pbData = NULL; }
            if (ct.pbData) LocalFree(ct.pbData);
        }
        g_ret = 1; g_err = 0;
        ROW("null=%d/%lu emp=%d/%d/%lu/%d wrong_ent=%d/%08lX no_ent=%d/%08lX",
            r_null != 0, (unsigned long)e_null, r_e != 0, r_ok != 0, (unsigned long)cb0, desc_eq,
            r_we != 0, (unsigned long)e_we, r_ne != 0, (unsigned long)e_ne);
    }

    if (CASE("S121-OSS-49.winhttp_proxy_config_and_errors")) {
        HMODULE wm = LoadLibraryW(L"winhttp.dll");
        typedef BOOL (WINAPI *p_ie)(S121_WH_IE_PROXY *);
        typedef BOOL (WINAPI *p_def)(S121_WH_PROXY_INFO *);
        typedef void *(WINAPI *p_open)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef BOOL (WINAPI *p_gpfu)(void *, LPCWSTR, S121_WH_AUTOPROXY *, S121_WH_PROXY_INFO *);
        typedef BOOL (WINAPI *p_cls)(void *);
        p_ie f_ie = wm ? (p_ie)GET(wm, "WinHttpGetIEProxyConfigForCurrentUser") : NULL;
        p_def f_def = wm ? (p_def)GET(wm, "WinHttpGetDefaultProxyConfiguration") : NULL;
        p_open f_open = wm ? (p_open)GET(wm, "WinHttpOpen") : NULL;
        p_gpfu f_gpfu = wm ? (p_gpfu)GET(wm, "WinHttpGetProxyForUrl") : NULL;
        p_cls f_cls = wm ? (p_cls)GET(wm, "WinHttpCloseHandle") : NULL;
        BOOL r_ien = 0, r_ie = 0, r_def = 0, r_f0 = 0, r_u = 0, r_sc = 0, r_hn = 0;
        DWORD e_ien = 0, e_ie = SEED, e_f0 = 0, e_u = 0, e_sc = 0, e_hn = 0;
        char bie[16];
        if (f_ie && f_def && f_open && f_gpfu && f_cls) {
            S121_WH_IE_PROXY ie;
            S121_WH_PROXY_INFO pi, pout;
            S121_WH_AUTOPROXY ao;
            void *h;
            SetLastError(0); r_ien = f_ie(NULL); e_ien = GetLastError();
            memset(&ie, 0, sizeof ie);
            SetLastError(SEED); r_ie = f_ie(&ie); e_ie = GetLastError();
            if (ie.lpszAutoConfigUrl) GlobalFree(ie.lpszAutoConfigUrl);
            if (ie.lpszProxy) GlobalFree(ie.lpszProxy);
            if (ie.lpszProxyBypass) GlobalFree(ie.lpszProxyBypass);
            memset(&pi, 0, sizeof pi);
            r_def = f_def(&pi);
            if (pi.lpszProxy) GlobalFree(pi.lpszProxy);
            if (pi.lpszProxyBypass) GlobalFree(pi.lpszProxyBypass);
            h = f_open(L"s121", 1 /* NO_PROXY */, NULL, NULL, 0);
            if (h) {
                memset(&ao, 0, sizeof ao); memset(&pout, 0, sizeof pout);
                SetLastError(0); r_f0 = f_gpfu(h, L"http://127.0.0.1/", &ao, &pout); e_f0 = GetLastError();
                ao.dwFlags = 2 /* WINHTTP_AUTOPROXY_CONFIG_URL */;
                ao.lpszAutoConfigUrl = L"http://127.0.0.1/p.pac";
                SetLastError(0); r_u = f_gpfu(h, L"not-a-url", &ao, &pout); e_u = GetLastError();
                SetLastError(0); r_sc = f_gpfu(h, L"gopher://127.0.0.1/", &ao, &pout); e_sc = GetLastError();
                SetLastError(0); r_hn = f_gpfu(NULL, L"http://127.0.0.1/", &ao, &pout); e_hn = GetLastError();
                f_cls(h);
            }
        }
        if (wm) FreeLibrary(wm);
        g_ret = 1; g_err = 0;
        ROW("ien=%d/%lu ie=%d/%s def=%d f0=%d/%lu invurl=%d/%lu scheme=%d/%lu hnull=%d/%lu",
            r_ien != 0, (unsigned long)e_ien, r_ie != 0, fmt_err(e_ie, bie), r_def != 0,
            r_f0 != 0, (unsigned long)e_f0, r_u != 0, (unsigned long)e_u,
            r_sc != 0, (unsigned long)e_sc, r_hn != 0, (unsigned long)e_hn);
    }

    if (CASE("S121-OSS-50.getaddrinfo_flags_services_v4mapped")) {
        struct addrinfo hints, *ai = NULL;
        int r_num1, r_num2, r_cn, cn_eq = 0, r_pas, is_any = 0, is_lo = 0;
        int r_http, p_http = 0, r_emp, p_emp = -1, r_nn, r_v4m, is_v4m = 0;
        memset(&hints, 0, sizeof hints); hints.ai_flags = AI_NUMERICHOST;
        r_num1 = getaddrinfo("127.0.0.1", NULL, &hints, &ai); if (ai) { freeaddrinfo(ai); ai = NULL; }
        r_num2 = getaddrinfo("localhost", NULL, &hints, &ai); if (ai) { freeaddrinfo(ai); ai = NULL; }
        memset(&hints, 0, sizeof hints); hints.ai_flags = AI_CANONNAME; hints.ai_family = AF_INET;
        r_cn = getaddrinfo("127.0.0.1", NULL, &hints, &ai);
        if (r_cn == 0 && ai && ai->ai_canonname && strcmp(ai->ai_canonname, "127.0.0.1") == 0) cn_eq = 1;
        if (ai) { freeaddrinfo(ai); ai = NULL; }
        memset(&hints, 0, sizeof hints); hints.ai_flags = AI_PASSIVE; hints.ai_family = AF_INET;
        r_pas = getaddrinfo(NULL, "80", &hints, &ai);
        if (r_pas == 0 && ai && ai->ai_family == AF_INET) {
            struct sockaddr_in *s = (struct sockaddr_in *)ai->ai_addr;
            is_any = (s->sin_addr.s_addr == htonl(INADDR_ANY) && ntohs(s->sin_port) == 80);
        }
        if (ai) { freeaddrinfo(ai); ai = NULL; }
        memset(&hints, 0, sizeof hints); hints.ai_family = AF_INET;
        if (getaddrinfo(NULL, "80", &hints, &ai) == 0 && ai && ai->ai_family == AF_INET) {
            struct sockaddr_in *s = (struct sockaddr_in *)ai->ai_addr;
            is_lo = (s->sin_addr.s_addr == htonl(INADDR_LOOPBACK) && ntohs(s->sin_port) == 80);
        }
        if (ai) { freeaddrinfo(ai); ai = NULL; }
        memset(&hints, 0, sizeof hints); hints.ai_family = AF_INET;
        r_http = getaddrinfo("127.0.0.1", "http", &hints, &ai);
        if (r_http == 0 && ai) p_http = ntohs(((struct sockaddr_in *)ai->ai_addr)->sin_port);
        if (ai) { freeaddrinfo(ai); ai = NULL; }
        r_emp = getaddrinfo("127.0.0.1", "", &hints, &ai);
        if (r_emp == 0 && ai) p_emp = ntohs(((struct sockaddr_in *)ai->ai_addr)->sin_port);
        if (ai) { freeaddrinfo(ai); ai = NULL; }
        r_nn = getaddrinfo(NULL, NULL, NULL, &ai); if (ai) { freeaddrinfo(ai); ai = NULL; }
        memset(&hints, 0, sizeof hints); hints.ai_family = AF_INET6; hints.ai_flags = 0x0800 /* AI_V4MAPPED */;
        r_v4m = getaddrinfo("127.0.0.1", NULL, &hints, &ai);
        if (r_v4m == 0 && ai && ai->ai_family == AF_INET6) {
            const BYTE *b = (const BYTE *)&((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr;
            static const BYTE exp[16] = { 0,0,0,0, 0,0,0,0, 0,0,0xFF,0xFF, 127,0,0,1 };
            is_v4m = (memcmp(b, exp, 16) == 0);
        }
        if (ai) { freeaddrinfo(ai); ai = NULL; }
        g_ret = 1; g_err = 0;
        ROW("num=%d/%d cn=%d/%d pas=%d/%d/%d svc=%d/%d/%d/%d nn=%d v4m=%d/%d",
            r_num1, r_num2, r_cn, cn_eq, r_pas, is_any, is_lo,
            r_http, p_http, r_emp, p_emp, r_nn, r_v4m, is_v4m);
    }

    if (CASE("S121-OSS-51.getnameinfo_service_smallbuf_errors")) {
        struct sockaddr_in sa, sa_bad;
        char h[64], s[64], b1[16];
        int r1, r_sm, r_sl, r_af, r_nn;
        DWORD e1;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET; sa.sin_port = htons(80); sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        h[0] = 0; s[0] = 0;
        SetLastError(SEED);
        r1 = getnameinfo((struct sockaddr *)&sa, sizeof sa, h, sizeof h, s, sizeof s, NI_NUMERICHOST);
        e1 = (DWORD)WSAGetLastError();
        r_sm = getnameinfo((struct sockaddr *)&sa, sizeof sa, h, 4, NULL, 0, NI_NUMERICHOST);
        r_sl = getnameinfo((struct sockaddr *)&sa, 4, h, sizeof h, NULL, 0, NI_NUMERICHOST);
        sa_bad = sa; sa_bad.sin_family = 99;
        r_af = getnameinfo((struct sockaddr *)&sa_bad, sizeof sa_bad, h, sizeof h, NULL, 0, NI_NUMERICHOST);
        r_nn = getnameinfo((struct sockaddr *)&sa, sizeof sa, NULL, 0, NULL, 0, 0);
        g_ret = 1; g_err = 0;
        ROW("ok=%d/%s/%d/%d sm=%d sl=%d af=%d nn=%d",
            r1, fmt_err(e1, b1), strcmp(h, "127.0.0.1") == 0, _stricmp(s, "http") == 0,
            r_sm, r_sl, r_af, r_nn);
    }

    if (CASE("S121-OSS-52.reopenfile_and_getfileinfobyhandleex")) {
        typedef HANDLE (WINAPI *p_ro)(HANDLE, DWORD, DWORD, DWORD);
        typedef BOOL (WINAPI *p_gfi)(HANDLE, int, LPVOID, DWORD);
        p_ro fn_ro = (p_ro)GET(g_k32, "ReOpenFile");
        p_gfi fn_gfi = (p_gfi)GET(g_k32, "GetFileInformationByHandleEx");
        WCHAR pf[MAX_PATH], pd[MAX_PATH];
        HANDLE h1, h2 = INVALID_HANDLE_VALUE, h_attr = INVALID_HANDLE_VALUE, hd, h_dir = INVALID_HANDLE_VALUE;
        char b[8] = { 0 };
        DWORD nr = 0, e_attr = 0, e_dir = 0, e_fn10 = 0, e_fn4 = 0;
        BOOL r_fn10 = 0, r_fn4 = 0, r_id = 0;
        int indep = 0, fnlen_ok = 0, vsn_ok = 0;
        BYTE buf10[16], idb[24];
        path_in(pf, L"oss52.txt");
        path_in(pd, L"oss52_dir");
        write_all_file(pf, "ABCDEF", 6);
        CreateDirectoryW(pd, NULL);
        h1 = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h1 != INVALID_HANDLE_VALUE) {
            ReadFile(h1, b, 3, &nr, NULL);
            if (fn_ro) {
                h2 = fn_ro(h1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0);
                if (h2 != INVALID_HANDLE_VALUE) {
                    memset(b, 0, sizeof b);
                    if (ReadFile(h2, b, 3, &nr, NULL) && nr == 3 && memcmp(b, "ABC", 3) == 0) indep = 1;
                    CloseHandle(h2);
                }
                SetLastError(0); h_attr = fn_ro(h1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_ATTRIBUTE_NORMAL); e_attr = GetLastError();
                if (h_attr != INVALID_HANDLE_VALUE) CloseHandle(h_attr);
            }
            if (fn_gfi) {
                memset(buf10, 0, sizeof buf10);
                SetLastError(0); r_fn10 = fn_gfi(h1, 2 /* FileNameInfo */, buf10, 10); e_fn10 = GetLastError();
                {
                    DWORD fnlen = 0;
                    memcpy(&fnlen, buf10, 4);
                    fnlen_ok = (fnlen > 6);
                }
                SetLastError(0); r_fn4 = fn_gfi(h1, 2, buf10, 4); e_fn4 = GetLastError();
                memset(idb, 0, sizeof idb);
                r_id = fn_gfi(h1, 18 /* FileIdInfo */, idb, 24);
                {
                    ULONGLONG vsn = 0;
                    memcpy(&vsn, idb, 8);
                    vsn_ok = (vsn != 0);
                }
            }
            CloseHandle(h1);
        }
        hd = CreateFileW(pd, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (hd != INVALID_HANDLE_VALUE) {
            if (fn_ro) {
                SetLastError(0); h_dir = fn_ro(hd, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0); e_dir = GetLastError();
                if (h_dir != INVALID_HANDLE_VALUE) CloseHandle(h_dir);
            }
            CloseHandle(hd);
        }
        DeleteFileW(pf); RemoveDirectoryW(pd);
        g_ret = 1; g_err = 0;
        ROW("ro=%d/%d attr=%d/%lu dir=%d/%lu fn10=%d/%lu/%d fn4=%d/%lu id=%d/%d",
            h2 != INVALID_HANDLE_VALUE, indep,
            h_attr == INVALID_HANDLE_VALUE, (unsigned long)e_attr,
            h_dir == INVALID_HANDLE_VALUE, (unsigned long)e_dir,
            r_fn10 != 0, (unsigned long)e_fn10, fnlen_ok,
            r_fn4 != 0, (unsigned long)e_fn4, r_id != 0, vsn_ok);
    }
}

static const Group groups[] = {
    { "lc_io",   grp_lc_io,   0, 0, 15000 },
    { "lc_reg",  grp_lc_reg,  0, 0, 15000 },
    { "lc_core", grp_lc_core, 0, 0, 15000 },
    { "lc_net",  grp_lc_net,  0, 0, 15000 },
    { "lu_u32",  grp_lu_u32,  0, 0, 15000 },
    { "lu_gdi",  grp_lu_gdi,  0, 0, 15000 },
    { "lu_com",  grp_lu_com,  0, 0, 15000 },
    { "lu_shl",  grp_lu_shl,  0, 0, 15000 },
    { "oss_io",  grp_oss_io,  0, 0, 15000 },
    { "oss_rt",  grp_oss_rt,  0, 0, 15000 },
    { "oss_fs",  grp_oss_fs,  0, 0, 20000 },
    { "oss_ui",  grp_oss_ui,  0, 0, 20000 },
    { "oss_net", grp_oss_net, 0, 0, 15000 },
};

int main(int argc, char **argv)
{
    (void)ROWST;
    (void)SKIPROW;
    return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "s121");
}
