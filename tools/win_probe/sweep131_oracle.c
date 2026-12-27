/*
 * sweep131_oracle.c - Sweep 131 Windows 11 26100 Deep Weird / Lenient Real-OSS Oracle (85 probes)
 *
 *   Part A (S131-RP-01): 1 mandatory follow-up re-probe
 *     RP-01: GdipBitmapGetPixel OOB (-1,0)/(w,0)/(0,-1)/(0,h) with fresh 0xDEADBEEF sentinel per call
 *
 *   Part B (S131-WO-01..84): 84 brand-new weird/lenient & real-OSS Win11 26100 probes across 6 groups:
 *     Grp 2 (WO-01..14): NT / File / IO / FSCTL / Pipes / Paths (14 probes)
 *     Grp 3 (WO-15..26): Process / Thread / Job / Sync / Timer / Threadpool (12 probes)
 *     Grp 4 (WO-27..36): Memory / Heap / Section / Loader / PE / Resources (10 probes)
 *     Grp 5 (WO-37..48): Registry / INI / Locale / NLS / Time / Env / Strings (12 probes)
 *     Grp 6 (WO-49..64): User32 / GDI / GDI+ / DWrite / ComCtl / Dialog / Shell (16 probes)
 *     Grp 7 (WO-65..84): Winsock / WinHTTP / Crypto / Security / COM / OLE / CRT / RTL (20 probes)
 *
 * Strict C11 compatibility for BOTH MSVC VS 2022/2026 (cl /O2 /std:c11) and MinGW-w64
 * (-O2 -std=c11 -Wall -Wextra -Werror -Wpointer-arith -Wvla).
 */
#include "q1440.h"
#include <ws2tcpip.h>
#include <limits.h>
#include <errno.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <wincrypt.h>

#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "version.lib")
#pragma comment(lib, "comctl32.lib")
#endif

#define S131_SENT 0x13572468u

static const char *fe(DWORD e, char b[16])
{
    if (e == S131_SENT || e == SEED) { strcpy(b, "kept"); return b; }
    snprintf(b, 16, "%lu", (unsigned long)e);
    return b;
}

static void **vtbl_of(void *obj) { return *(void ***)obj; }

static ULONG com_rel(void *obj)
{
    typedef ULONG (STDMETHODCALLTYPE *fn_t)(void *);
    return obj ? ((fn_t)vtbl_of(obj)[2])(obj) : 0;
}

static void w2a(const WCHAR *ws, char *dst, int cap)
{
    int i = 0;
    if (!ws) { dst[0] = 0; return; }
    while (ws[i] && i < cap - 1) {
        WCHAR c = ws[i];
        dst[i] = (c >= 0x20 && c < 0x7F && c != '\t' && c != '\r' && c != '\n') ? (char)c : '?';
        i++;
    }
    dst[i] = 0;
}

static int write_file_bytes(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD nw = 0;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = len ? WriteFile(h, data, len, &nw, NULL) : TRUE;
    CloseHandle(h);
    return ok && nw == len;
}

static LRESULT CALLBACK s131_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static ATOM s131_reg_class(const WCHAR *cls, int cls_extra, int wnd_extra)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = s131_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls;
    wc.cbClsExtra = cls_extra;
    wc.cbWndExtra = wnd_extra;
    return RegisterClassW(&wc);
}

/* ============================================================================
 * GROUP 1: Mandatory Follow-Up Re-Probe (S131-RP-01)
 * ============================================================================ */

static void grp_s131_reprobe(int arg)
{
    (void)arg;

    /* S131-RP-01: GdipBitmapGetPixel OOB with fresh 0xDEADBEEF sentinel before EVERY call */
    if (CASE("S131-RP-01.gdip_bitmap_getpixel_oob_fresh_sentinel")) {
        HMODULE hgp = LoadLibraryW(L"gdiplus.dll");
        typedef struct { UINT32 ver; void *cb; BOOL noBg; BOOL noCod; } GPIn;
        typedef int (WINAPI *fn_start)(ULONG_PTR *, const GPIn *, void *);
        typedef void (WINAPI *fn_stop)(ULONG_PTR);
        typedef int (WINAPI *fn_cbmp)(INT, INT, INT, INT, BYTE *, void **);
        typedef int (WINAPI *fn_disp_img)(void *);
        typedef int (WINAPI *fn_spix)(void *, INT, INT, DWORD);
        typedef int (WINAPI *fn_gpix)(void *, INT, INT, DWORD *);
        ULONG_PTR tok = 0;
        GPIn gi = { 1, NULL, FALSE, FALSE };
        int st_s = -1, st_ok = -1, st_xm1 = -1, st_xw = -1, st_ym1 = -1, st_yh = -1;
        int st_nbmp = -1, st_ncol = -1;
        int sp_xm1 = -1, sp_xw = -1, sp_ym1 = -1, sp_yh = -1;
        DWORD px_ok = 0xDEADBEEFu, px_xm1 = 0xDEADBEEFu, px_xw = 0xDEADBEEFu;
        DWORD px_ym1 = 0xDEADBEEFu, px_yh = 0xDEADBEEFu, px_nbmp = 0xDEADBEEFu;

        if (hgp) {
            fn_start p_st = (fn_start)GET(hgp, "GdiplusStartup");
            fn_stop  p_sd = (fn_stop)GET(hgp, "GdiplusShutdown");
            if (p_st && p_sd && (st_s = p_st(&tok, &gi, NULL)) == 0) {
                fn_cbmp     p_cb = (fn_cbmp)GET(hgp, "GdipCreateBitmapFromScan0");
                fn_disp_img p_di = (fn_disp_img)GET(hgp, "GdipDisposeImage");
                fn_spix     p_sp = (fn_spix)GET(hgp, "GdipBitmapSetPixel");
                fn_gpix     p_gp = (fn_gpix)GET(hgp, "GdipBitmapGetPixel");
                void *bmp = NULL;

                if (p_cb && p_cb(4, 4, 0, 0x26200A /* 32bppARGB */, NULL, &bmp) == 0 && bmp) {
                    if (p_sp) {
                        p_sp(bmp, 0, 0, 0xFF112233u);
                        sp_xm1 = p_sp(bmp, -1, 0, 0xFF010203u);
                        sp_xw  = p_sp(bmp,  4, 0, 0xFF010203u);
                        sp_ym1 = p_sp(bmp,  0, -1, 0xFF010203u);
                        sp_yh  = p_sp(bmp,  0,  4, 0xFF010203u);
                    }
                    if (p_gp) {
                        px_ok   = 0xDEADBEEFu; st_ok   = p_gp(bmp,  0,  0, &px_ok);
                        px_xm1  = 0xDEADBEEFu; st_xm1  = p_gp(bmp, -1,  0, &px_xm1);
                        px_xw   = 0xDEADBEEFu; st_xw   = p_gp(bmp,  4,  0, &px_xw);
                        px_ym1  = 0xDEADBEEFu; st_ym1  = p_gp(bmp,  0, -1, &px_ym1);
                        px_yh   = 0xDEADBEEFu; st_yh   = p_gp(bmp,  0,  4, &px_yh);
                        px_nbmp = 0xDEADBEEFu; st_nbmp = p_gp(NULL, 0,  0, &px_nbmp);
                        st_ncol = p_gp(bmp, 0, 0, NULL);
                    }
                    if (p_di) p_di(bmp);
                }
                p_sd(tok);
            }
            FreeLibrary(hgp);
        }

        g_ret = 1; g_err = 0;
        ROW("s=%d ok=%d:%08lX xm1=%d:%08lX xw=%d:%08lX ym1=%d:%08lX yh=%d:%08lX nb=%d:%08lX nc=%d sp=%d,%d,%d,%d",
            st_s, st_ok, (unsigned long)px_ok,
            st_xm1, (unsigned long)px_xm1, st_xw, (unsigned long)px_xw,
            st_ym1, (unsigned long)px_ym1, st_yh, (unsigned long)px_yh,
            st_nbmp, (unsigned long)px_nbmp, st_ncol,
            sp_xm1, sp_xw, sp_ym1, sp_yh);
    }
}

/* ============================================================================
 * GROUP 2: NT / File / IO / FSCTL / Pipes / Paths (S131-WO-01..14)
 * ============================================================================ */

typedef struct { ULONG Flags; } S131_FILE_DISP_EX;
typedef struct { LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime; DWORD FileAttributes; } S131_FILE_BASIC;
typedef struct { LARGE_INTEGER AllocationSize, EndOfFile; DWORD NumberOfLinks; BOOLEAN DeletePending, Directory; } S131_FILE_STD;
typedef struct { DWORD FileNameLength; WCHAR FileName[260]; } S131_FILE_NAME;
typedef struct { DWORD FileAttributes; DWORD ReparseTag; } S131_FILE_ATTR_TAG;
typedef struct { ULONGLONG VolumeSerialNumber; BYTE FileId[16]; } S131_FILE_ID;
typedef struct { BOOLEAN ReplaceIfExists; HANDLE RootDirectory; DWORD FileNameLength; WCHAR FileName[260]; } S131_FILE_RENAME;

static void grp_s131_fileio(int arg)
{
    (void)arg;

    /* S131-WO-01: CreateFileW weird dispositions, GENERIC_READ+TRUNCATE, trailing backslash, backup dir */
    if (CASE("S131-WO-01.k32_createfile_dispositions_trailing_bs")) {
        WCHAR fp[MAX_PATH], fp_bs[MAX_PATH], dp[MAX_PATH], dp_bs[MAX_PATH], nonex[MAX_PATH];
        HANDLE h;
        DWORD e_tr_no = 0, e_tr_ro = 0, e_cn_ex = 0, e_oa_ex = 0, e_oa_new = 0;
        DWORD e_ca_ex = 0, e_ca_new = 0, e_tbs = 0, e_dir_no = 0, e_dir_bs = 0;
        int ok_oa_ex = 0, ok_oa_new = 0, ok_ca_ex = 0, ok_ca_new = 0, ok_dir_no = 0, ok_dir_bs = 0;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16], b7[16], b8[16], b9[16], b10[16];

        path_in(fp, L"s131_cf1.txt");
        path_in(fp_bs, L"s131_cf1.txt\\");
        path_in(dp, L"s131_cfdir");
        path_in(dp_bs, L"s131_cfdir\\");
        path_in(nonex, L"s131_cf_noexist.txt");
        write_file_bytes(fp, "hello", 5);
        CreateDirectoryW(dp, NULL);

        SetLastError(S131_SENT);
        h = CreateFileW(nonex, GENERIC_WRITE, 0, NULL, TRUNCATE_EXISTING, 0, NULL);
        e_tr_no = GetLastError(); if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        SetLastError(S131_SENT);
        h = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ, NULL, TRUNCATE_EXISTING, 0, NULL);
        e_tr_ro = GetLastError(); if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        SetLastError(S131_SENT);
        h = CreateFileW(fp, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
        e_cn_ex = GetLastError(); if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        SetLastError(S131_SENT);
        h = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_ALWAYS, 0, NULL);
        e_oa_ex = GetLastError(); ok_oa_ex = (h != INVALID_HANDLE_VALUE); if (ok_oa_ex) CloseHandle(h);

        SetLastError(S131_SENT);
        h = CreateFileW(nonex, GENERIC_WRITE, 0, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        e_oa_new = GetLastError(); ok_oa_new = (h != INVALID_HANDLE_VALUE); if (ok_oa_new) CloseHandle(h);
        DeleteFileW(nonex);

        SetLastError(S131_SENT);
        h = CreateFileW(fp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        e_ca_ex = GetLastError(); ok_ca_ex = (h != INVALID_HANDLE_VALUE); if (ok_ca_ex) CloseHandle(h);

        SetLastError(S131_SENT);
        h = CreateFileW(nonex, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        e_ca_new = GetLastError(); ok_ca_new = (h != INVALID_HANDLE_VALUE); if (ok_ca_new) CloseHandle(h);
        DeleteFileW(nonex);

        SetLastError(S131_SENT);
        h = CreateFileW(fp_bs, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        e_tbs = GetLastError(); if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        SetLastError(S131_SENT);
        h = CreateFileW(dp, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        e_dir_no = GetLastError(); ok_dir_no = (h != INVALID_HANDLE_VALUE); if (ok_dir_no) CloseHandle(h);

        SetLastError(S131_SENT);
        h = CreateFileW(dp_bs, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        e_dir_bs = GetLastError(); ok_dir_bs = (h != INVALID_HANDLE_VALUE); if (ok_dir_bs) CloseHandle(h);

        DeleteFileW(fp);
        RemoveDirectoryW(dp);

        g_ret = 1; g_err = 0;
        ROW("trno=%s trro=%s cnex=%s oa=%d/%s,%d/%s ca=%d/%s,%d/%s tbs=%s dir=%d/%s,%d/%s",
            fe(e_tr_no, b1), fe(e_tr_ro, b2), fe(e_cn_ex, b3),
            ok_oa_ex, fe(e_oa_ex, b4), ok_oa_new, fe(e_oa_new, b5),
            ok_ca_ex, fe(e_ca_ex, b6), ok_ca_new, fe(e_ca_new, b7),
            fe(e_tbs, b8), ok_dir_no, fe(e_dir_no, b9), ok_dir_bs, fe(e_dir_bs, b10));
    }

    /* S131-WO-02: CreateFileW FILE_FLAG_DELETE_ON_CLOSE with concurrent share-delete & read-only */
    if (CASE("S131-WO-02.k32_createfile_delete_on_close_and_share_del")) {
        WCHAR fp[MAX_PATH], fro[MAX_PATH];
        HANDLE h1, h2, h3, hro;
        DWORD e_h3 = 0, e_ro = 0, attr_mid = 0, attr_end = 0;
        int ok1 = 0, ok2 = 0, ok3 = 0, ok_ro = 0;
        char b1[16], b2[16];

        path_in(fp, L"s131_doc.txt");
        path_in(fro, L"s131_doc_ro.txt");
        write_file_bytes(fro, "ro", 2);
        SetFileAttributesW(fro, FILE_ATTRIBUTE_READONLY);

        h1 = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE | DELETE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        ok1 = (h1 != INVALID_HANDLE_VALUE);

        h2 = CreateFileW(fp, GENERIC_READ,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, 0, NULL);
        ok2 = (h2 != INVALID_HANDLE_VALUE);

        if (ok1) CloseHandle(h1);
        /* h2 is still open; file is now delete-pending */
        attr_mid = (GetFileAttributesW(fp) != INVALID_FILE_ATTRIBUTES);

        SetLastError(S131_SENT);
        h3 = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, 0, NULL);
        e_h3 = GetLastError();
        ok3 = (h3 != INVALID_HANDLE_VALUE);
        if (ok3) CloseHandle(h3);

        if (ok2) CloseHandle(h2);
        attr_end = (GetFileAttributesW(fp) != INVALID_FILE_ATTRIBUTES);

        SetLastError(S131_SENT);
        hro = CreateFileW(fro, GENERIC_READ | DELETE, FILE_SHARE_READ | FILE_SHARE_DELETE,
                          NULL, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        e_ro = GetLastError();
        ok_ro = (hro != INVALID_HANDLE_VALUE);
        if (ok_ro) CloseHandle(hro);

        SetFileAttributesW(fro, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(fro);
        DeleteFileW(fp);

        g_ret = 1; g_err = 0;
        ROW("h=%d,%d mid=%lu h3=%d/%s end=%lu ro=%d/%s",
            ok1, ok2, (unsigned long)attr_mid, ok3, fe(e_h3, b1),
            (unsigned long)attr_end, ok_ro, fe(e_ro, b2));
    }

    /* S131-WO-03: SetFileInformationByHandle FileDispositionInfo toggle & FileDispositionInfoEx POSIX/RO */
    if (CASE("S131-WO-03.k32_setfileinfo_disposition_ex_and_posix")) {
        WCHAR f1[MAX_PATH], f2[MAX_PATH], f3[MAX_PATH];
        HANDLE h1, h2, h2new, h3;
        FILE_DISPOSITION_INFO fdi;
        S131_FILE_DISP_EX fde;
        BOOL s1 = FALSE, s2 = FALSE, s_pos = FALSE, s_ro_no = FALSE, s_ro_ign = FALSE;
        DWORD e_ro_no = 0, e_ro_ign = 0, e_pos = 0;
        int ex1 = 0, ok_reuse = 0, ex3 = 0;
        char b1[16], b2[16], b3[16];

        path_in(f1, L"s131_disp1.txt");
        path_in(f2, L"s131_disp2.txt");
        path_in(f3, L"s131_disp3.txt");
        write_file_bytes(f1, "a", 1);
        write_file_bytes(f2, "b", 1);
        write_file_bytes(f3, "c", 1);
        SetFileAttributesW(f3, FILE_ATTRIBUTE_READONLY);

        /* Toggle DeleteFile TRUE then FALSE before close -> file survives */
        h1 = CreateFileW(f1, DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        if (h1 != INVALID_HANDLE_VALUE) {
            fdi.DeleteFile = TRUE;  s1 = SetFileInformationByHandle(h1, FileDispositionInfo, &fdi, sizeof fdi);
            fdi.DeleteFile = FALSE; s2 = SetFileInformationByHandle(h1, FileDispositionInfo, &fdi, sizeof fdi);
            CloseHandle(h1);
        }
        ex1 = (GetFileAttributesW(f1) != INVALID_FILE_ATTRIBUTES);

        /* FileDispositionInfoEx (class 21): DELETE | POSIX_SEMANTICS (0x03) */
        h2 = CreateFileW(f2, DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        if (h2 != INVALID_HANDLE_VALUE) {
            fde.Flags = 0x00000001u | 0x00000002u; /* DELETE | POSIX_SEMANTICS */
            SetLastError(S131_SENT);
            s_pos = SetFileInformationByHandle(h2, (FILE_INFO_BY_HANDLE_CLASS)21, &fde, sizeof fde);
            e_pos = GetLastError();
            CloseHandle(h2);
            /* Immediately reuse path */
            h2new = CreateFileW(f2, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
            ok_reuse = (h2new != INVALID_HANDLE_VALUE);
            if (ok_reuse) CloseHandle(h2new);
        }

        /* FileDispositionInfoEx on read-only: without IGNORE_READONLY vs with IGNORE_READONLY (0x10) */
        h3 = CreateFileW(f3, DELETE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        if (h3 != INVALID_HANDLE_VALUE) {
            fde.Flags = 0x00000001u; /* DELETE only */
            SetLastError(S131_SENT);
            s_ro_no = SetFileInformationByHandle(h3, (FILE_INFO_BY_HANDLE_CLASS)21, &fde, sizeof fde);
            e_ro_no = GetLastError();

            fde.Flags = 0x00000001u | 0x00000010u; /* DELETE | IGNORE_READONLY_ATTRIBUTE */
            SetLastError(S131_SENT);
            s_ro_ign = SetFileInformationByHandle(h3, (FILE_INFO_BY_HANDLE_CLASS)21, &fde, sizeof fde);
            e_ro_ign = GetLastError();
            CloseHandle(h3);
        }
        ex3 = (GetFileAttributesW(f3) != INVALID_FILE_ATTRIBUTES);

        SetFileAttributesW(f3, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(f1); DeleteFileW(f2); DeleteFileW(f3);

        g_ret = 1; g_err = 0;
        ROW("tog=%d,%d:ex=%d pos=%d/%s:reuse=%d ro=%d/%s,%d/%s:ex=%d",
            s1, s2, ex1, s_pos, fe(e_pos, b1), ok_reuse,
            s_ro_no, fe(e_ro_no, b2), s_ro_ign, fe(e_ro_ign, b3), ex3);
    }

    /* S131-WO-04: SetFileInformationByHandle FileRenameInfo replace/RO/self/empty */
    if (CASE("S131-WO-04.k32_setfileinfo_rename_replace_and_same")) {
        WCHAR src[MAX_PATH], dst[MAX_PATH], dro[MAX_PATH];
        HANDLE h;
        S131_FILE_RENAME ri;
        BOOL r_norep = FALSE, r_rep = FALSE, r_ro = FALSE, r_self0 = FALSE, r_self1 = FALSE, r_emp = FALSE;
        DWORD e_norep = 0, e_rep = 0, e_ro = 0, e_self0 = 0, e_self1 = 0, e_emp = 0;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16];

        path_in(src, L"s131_rsrc.txt");
        path_in(dst, L"s131_rdst.txt");
        path_in(dro, L"s131_rdro.txt");
        write_file_bytes(src, "src", 3);
        write_file_bytes(dst, "dst", 3);
        write_file_bytes(dro, "dro", 3);
        SetFileAttributesW(dro, FILE_ATTRIBUTE_READONLY);

        h = CreateFileW(src, DELETE | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            /* Empty filename */
            memset(&ri, 0, sizeof ri);
            ri.ReplaceIfExists = FALSE; ri.FileNameLength = 0;
            SetLastError(S131_SENT);
            r_emp = SetFileInformationByHandle(h, FileRenameInfo, &ri, offsetof(S131_FILE_RENAME, FileName) + sizeof(WCHAR));
            e_emp = GetLastError();

            /* Rename onto self: ReplaceIfExists=FALSE & TRUE */
            memset(&ri, 0, sizeof ri);
            ri.ReplaceIfExists = FALSE;
            ri.FileNameLength = (DWORD)(wcslen(src) * sizeof(WCHAR));
            wcscpy(ri.FileName, src);
            SetLastError(S131_SENT);
            r_self0 = SetFileInformationByHandle(h, FileRenameInfo, &ri, (DWORD)(offsetof(S131_FILE_RENAME, FileName) + ri.FileNameLength + sizeof(WCHAR)));
            e_self0 = GetLastError();

            ri.ReplaceIfExists = TRUE;
            SetLastError(S131_SENT);
            r_self1 = SetFileInformationByHandle(h, FileRenameInfo, &ri, (DWORD)(offsetof(S131_FILE_RENAME, FileName) + ri.FileNameLength + sizeof(WCHAR)));
            e_self1 = GetLastError();

            /* ReplaceIfExists=FALSE onto existing dst */
            memset(&ri, 0, sizeof ri);
            ri.ReplaceIfExists = FALSE;
            ri.FileNameLength = (DWORD)(wcslen(dst) * sizeof(WCHAR));
            wcscpy(ri.FileName, dst);
            SetLastError(S131_SENT);
            r_norep = SetFileInformationByHandle(h, FileRenameInfo, &ri, (DWORD)(offsetof(S131_FILE_RENAME, FileName) + ri.FileNameLength + sizeof(WCHAR)));
            e_norep = GetLastError();

            /* ReplaceIfExists=TRUE onto read-only target */
            memset(&ri, 0, sizeof ri);
            ri.ReplaceIfExists = TRUE;
            ri.FileNameLength = (DWORD)(wcslen(dro) * sizeof(WCHAR));
            wcscpy(ri.FileName, dro);
            SetLastError(S131_SENT);
            r_ro = SetFileInformationByHandle(h, FileRenameInfo, &ri, (DWORD)(offsetof(S131_FILE_RENAME, FileName) + ri.FileNameLength + sizeof(WCHAR)));
            e_ro = GetLastError();

            /* ReplaceIfExists=TRUE onto writable dst */
            memset(&ri, 0, sizeof ri);
            ri.ReplaceIfExists = TRUE;
            ri.FileNameLength = (DWORD)(wcslen(dst) * sizeof(WCHAR));
            wcscpy(ri.FileName, dst);
            SetLastError(S131_SENT);
            r_rep = SetFileInformationByHandle(h, FileRenameInfo, &ri, (DWORD)(offsetof(S131_FILE_RENAME, FileName) + ri.FileNameLength + sizeof(WCHAR)));
            e_rep = GetLastError();

            CloseHandle(h);
        }

        SetFileAttributesW(dro, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(src); DeleteFileW(dst); DeleteFileW(dro);

        g_ret = 1; g_err = 0;
        ROW("emp=%d/%s self0=%d/%s self1=%d/%s norep=%d/%s ro=%d/%s rep=%d/%s",
            r_emp, fe(e_emp, b1), r_self0, fe(e_self0, b2), r_self1, fe(e_self1, b3),
            r_norep, fe(e_norep, b4), r_ro, fe(e_ro, b5), r_rep, fe(e_rep, b6));
    }

    /* S131-WO-05: SetFileInformationByHandle FileEndOfFileInfo (pipe/dir/RO/neg) & FileBasicInfo (0/-1/-2) */
    if (CASE("S131-WO-05.k32_setfileinfo_eof_and_basic_sentinels")) {
        WCHAR fp[MAX_PATH], dp[MAX_PATH];
        HANDLE hr = NULL, hw = NULL, hf = INVALID_HANDLE_VALUE, hd = INVALID_HANDLE_VALUE, hro = INVALID_HANDLE_VALUE;
        FILE_END_OF_FILE_INFO eofi;
        S131_FILE_BASIC bi0, bi1, bi2;
        BOOL r_pipe = FALSE, r_dir = FALSE, r_ro = FALSE, r_neg = FALSE, r_b0 = FALSE, r_bm1 = FALSE;
        DWORD e_pipe = 0, e_dir = 0, e_ro = 0, e_neg = 0, e_b0 = 0, e_bm1 = 0;
        int attr_kept = 0, wt_kept = 0;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16];

        path_in(fp, L"s131_eofb.txt");
        path_in(dp, L"s131_eofdir");
        write_file_bytes(fp, "0123456789", 10);
        CreateDirectoryW(dp, NULL);

        if (CreatePipe(&hr, &hw, NULL, 0)) {
            eofi.EndOfFile.QuadPart = 4;
            SetLastError(S131_SENT);
            r_pipe = SetFileInformationByHandle(hw, FileEndOfFileInfo, &eofi, sizeof eofi);
            e_pipe = GetLastError();
            CloseHandle(hr); CloseHandle(hw);
        }

        hd = CreateFileW(dp, FILE_WRITE_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (hd != INVALID_HANDLE_VALUE) {
            eofi.EndOfFile.QuadPart = 4;
            SetLastError(S131_SENT);
            r_dir = SetFileInformationByHandle(hd, FileEndOfFileInfo, &eofi, sizeof eofi);
            e_dir = GetLastError();
            CloseHandle(hd);
        }

        hro = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (hro != INVALID_HANDLE_VALUE) {
            eofi.EndOfFile.QuadPart = 4;
            SetLastError(S131_SENT);
            r_ro = SetFileInformationByHandle(hro, FileEndOfFileInfo, &eofi, sizeof eofi);
            e_ro = GetLastError();
            CloseHandle(hro);
        }

        hf = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            eofi.EndOfFile.QuadPart = -1;
            SetLastError(S131_SENT);
            r_neg = SetFileInformationByHandle(hf, FileEndOfFileInfo, &eofi, sizeof eofi);
            e_neg = GetLastError();

            memset(&bi0, 0, sizeof bi0);
            GetFileInformationByHandleEx(hf, FileBasicInfo, &bi0, sizeof bi0);

            memset(&bi1, 0, sizeof bi1); /* all 0 = leave unchanged */
            SetLastError(S131_SENT);
            r_b0 = SetFileInformationByHandle(hf, FileBasicInfo, &bi1, sizeof bi1);
            e_b0 = GetLastError();

            memset(&bi1, 0, sizeof bi1);
            bi1.LastWriteTime.QuadPart = -1; /* freeze LastWriteTime */
            SetLastError(S131_SENT);
            r_bm1 = SetFileInformationByHandle(hf, FileBasicInfo, &bi1, sizeof bi1);
            e_bm1 = GetLastError();

            memset(&bi2, 0, sizeof bi2);
            GetFileInformationByHandleEx(hf, FileBasicInfo, &bi2, sizeof bi2);
            attr_kept = (bi2.FileAttributes == bi0.FileAttributes);
            wt_kept = (bi2.LastWriteTime.QuadPart == bi0.LastWriteTime.QuadPart);
            CloseHandle(hf);
        }

        DeleteFileW(fp);
        RemoveDirectoryW(dp);

        g_ret = 1; g_err = 0;
        ROW("pipe=%d/%s dir=%d/%s ro=%d/%s neg=%d/%s b0=%d/%s bm1=%d/%s ak=%d wk=%d",
            r_pipe, fe(e_pipe, b1), r_dir, fe(e_dir, b2), r_ro, fe(e_ro, b3),
            r_neg, fe(e_neg, b4), r_b0, fe(e_b0, b5), r_bm1, fe(e_bm1, b6),
            attr_kept, wt_kept);
    }

    /* S131-WO-06: LockFileEx / UnlockFileEx zero-length, shared vs exclusive, adjacent, bad reserved */
    if (CASE("S131-WO-06.k32_lockfileex_zero_overlap_shared_excl")) {
        WCHAR fp[MAX_PATH];
        HANDLE h1, h2;
        OVERLAPPED ov;
        BOOL l_z1 = FALSE, l_z2 = FALSE, l_s1 = FALSE, l_s2 = FALSE, l_ex_cf = FALSE;
        BOOL l_adj = FALSE, u_not = FALSE, u_res = FALSE;
        DWORD e_z2 = 0, e_ex_cf = 0, e_unot = 0, e_ures = 0;
        char b1[16], b2[16], b3[16], b4[16];

        path_in(fp, L"s131_lock.txt");
        write_file_bytes(fp, "01234567890123456789", 20);

        h1 = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        h2 = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
            /* Zero-length exclusive locks on two handles */
            memset(&ov, 0, sizeof ov);
            l_z1 = LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 0, 0, &ov);
            SetLastError(S131_SENT);
            l_z2 = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 0, 0, &ov);
            e_z2 = GetLastError();
            if (l_z1) UnlockFileEx(h1, 0, 0, 0, &ov);
            if (l_z2) UnlockFileEx(h2, 0, 0, 0, &ov);

            /* Shared + shared on [0..10), then exclusive conflict on [5..15) */
            memset(&ov, 0, sizeof ov);
            l_s1 = LockFileEx(h1, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &ov);
            l_s2 = LockFileEx(h2, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &ov);

            memset(&ov, 0, sizeof ov); ov.Offset = 5;
            SetLastError(S131_SENT);
            l_ex_cf = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &ov);
            e_ex_cf = GetLastError();

            /* Adjacent exclusive lock on [10..20) succeeds */
            memset(&ov, 0, sizeof ov); ov.Offset = 10;
            l_adj = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &ov);

            /* Unlock an unlocked range [50..60) */
            memset(&ov, 0, sizeof ov); ov.Offset = 50;
            SetLastError(S131_SENT);
            u_not = UnlockFileEx(h1, 0, 10, 0, &ov);
            e_unot = GetLastError();

            /* Unlock with dwReserved != 0 */
            memset(&ov, 0, sizeof ov);
            SetLastError(S131_SENT);
            u_res = UnlockFileEx(h1, 1, 10, 0, &ov);
            e_ures = GetLastError();

            memset(&ov, 0, sizeof ov);
            if (l_s1) UnlockFileEx(h1, 0, 10, 0, &ov);
            if (l_s2) UnlockFileEx(h2, 0, 10, 0, &ov);
            if (l_adj) { ov.Offset = 10; UnlockFileEx(h2, 0, 10, 0, &ov); }
        }
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        DeleteFileW(fp);

        g_ret = 1; g_err = 0;
        ROW("z=%d,%d/%s sh=%d,%d excf=%d/%s adj=%d unot=%d/%s ures=%d/%s",
            l_z1, l_z2, fe(e_z2, b1), l_s1, l_s2, l_ex_cf, fe(e_ex_cf, b2),
            l_adj, u_not, fe(e_unot, b3), u_res, fe(e_ures, b4));
    }

    /* S131-WO-07: GetFileInformationByHandleEx FileNameInfo/StandardInfo/AttrTagInfo/FileIdInfo/badClass */
    if (CASE("S131-WO-07.k32_getfileinfoex_name_std_attrtag")) {
        WCHAR fp[MAX_PATH];
        HANDLE h1, h2;
        S131_FILE_STD st;
        S131_FILE_NAME fn;
        S131_FILE_ATTR_TAG at;
        S131_FILE_ID id1, id2;
        BYTE smallbuf[8];
        BOOL r_st = FALSE, r_ns = FALSE, r_nl = FALSE, r_at = FALSE, r_id1 = FALSE, r_id2 = FALSE, r_bad = FALSE;
        DWORD e_ns = 0, e_bad = 0;
        int lead_bs = 0, no_colon = 0, id_eq = 0, id_nz = 0;
        char b1[16], b2[16];

        path_in(fp, L"s131_infoex.txt");
        write_file_bytes(fp, "abcdef", 6);

        h1 = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        h2 = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        memset(&st, 0, sizeof st);
        memset(&fn, 0, sizeof fn);
        memset(&at, 0, sizeof at);
        memset(&id1, 0, sizeof id1);
        memset(&id2, 0, sizeof id2);
        if (h1 != INVALID_HANDLE_VALUE) {
            r_st = GetFileInformationByHandleEx(h1, FileStandardInfo, &st, sizeof st);

            SetLastError(S131_SENT);
            r_ns = GetFileInformationByHandleEx(h1, FileNameInfo, smallbuf, sizeof smallbuf);
            e_ns = GetLastError();

            r_nl = GetFileInformationByHandleEx(h1, FileNameInfo, &fn, sizeof fn);
            if (r_nl && fn.FileNameLength >= sizeof(WCHAR)) {
                DWORD nch = fn.FileNameLength / sizeof(WCHAR);
                lead_bs = (fn.FileName[0] == L'\\');
                no_colon = 1;
                for (DWORD i = 0; i < nch && i < 260; i++) if (fn.FileName[i] == L':') no_colon = 0;
            }

            r_at = GetFileInformationByHandleEx(h1, FileAttributeTagInfo, &at, sizeof at);
            r_id1 = GetFileInformationByHandleEx(h1, (FILE_INFO_BY_HANDLE_CLASS)18 /* FileIdInfo */, &id1, sizeof id1);
            if (h2 != INVALID_HANDLE_VALUE)
                r_id2 = GetFileInformationByHandleEx(h2, (FILE_INFO_BY_HANDLE_CLASS)18, &id2, sizeof id2);
            id_eq = (r_id1 && r_id2 && memcmp(&id1, &id2, sizeof id1) == 0);
            for (int i = 0; i < 16; i++) if (id1.FileId[i]) id_nz = 1;

            SetLastError(S131_SENT);
            r_bad = GetFileInformationByHandleEx(h1, (FILE_INFO_BY_HANDLE_CLASS)99, smallbuf, sizeof smallbuf);
            e_bad = GetLastError();
        }
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        DeleteFileW(fp);

        g_ret = 1; g_err = 0;
        ROW("st=%d:%lld,%lu,%d,%d ns=%d/%s nl=%d:%d,%d at=%d:%lu id=%d,%d:%d,%d bad=%d/%s",
            r_st, (long long)st.EndOfFile.QuadPart, (unsigned long)st.NumberOfLinks,
            (int)st.DeletePending, (int)st.Directory,
            r_ns, fe(e_ns, b1), r_nl, lead_bs, no_colon,
            r_at, (unsigned long)at.ReparseTag, r_id1, r_id2, id_eq, id_nz,
            r_bad, fe(e_bad, b2));
    }

    /* S131-WO-08: FindFirstFileExW FindExInfoBasic, LARGE_FETCH, LimitToDirectories, trailing dot & slash */
    if (CASE("S131-WO-08.k32_findfirstfileex_large_fetch_dots_wild")) {
        WCHAR d[MAX_PATH], p1[MAX_PATH], p2[MAX_PATH], pat[MAX_PATH];
        WIN32_FIND_DATAW fd;
        HANDLE hf;
        int alt_empty = -1, dot_hit = 0, wild_cnt = 0, dir_lim_cnt = 0;
        DWORD e_tbs = 0, e_nomore = 0, e_close_inv = 0;
        BOOL c_inv = FALSE;
        char b1[16], b2[16], b3[16];

        path_in(d, L"s131_ffx");
        CreateDirectoryW(d, NULL);
        _snwprintf(p1, MAX_PATH, L"%ls\\foo", d);
        _snwprintf(p2, MAX_PATH, L"%ls\\sub", d);
        write_file_bytes(p1, "x", 1);
        CreateDirectoryW(p2, NULL);
        _snwprintf(p1, MAX_PATH, L"%ls\\bar.txt", d);
        write_file_bytes(p1, "y", 1);

        /* FindExInfoBasic + FIND_FIRST_EX_LARGE_FETCH (2) */
        _snwprintf(pat, MAX_PATH, L"%ls\\bar.txt", d);
        memset(&fd, 0x55, sizeof fd);
        hf = FindFirstFileExW(pat, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, 2 /* LARGE_FETCH */);
        if (hf != INVALID_HANDLE_VALUE) {
            alt_empty = (fd.cAlternateFileName[0] == 0);
            SetLastError(S131_SENT);
            if (!FindNextFileW(hf, &fd)) e_nomore = GetLastError();
            FindClose(hf);
        }

        /* Trailing dot "foo." matching extensionless "foo" */
        _snwprintf(pat, MAX_PATH, L"%ls\\foo.", d);
        hf = FindFirstFileExW(pat, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, 0);
        if (hf != INVALID_HANDLE_VALUE) { dot_hit = (_wcsicmp(fd.cFileName, L"foo") == 0); FindClose(hf); }

        /* Wildcard "*.t??" */
        _snwprintf(pat, MAX_PATH, L"%ls\\*.t??", d);
        hf = FindFirstFileExW(pat, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, 0);
        if (hf != INVALID_HANDLE_VALUE) {
            do { wild_cnt++; } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        }

        /* FindExSearchLimitToDirectories (advisory on NTFS: verify whether files still returned or skipped) */
        _snwprintf(pat, MAX_PATH, L"%ls\\*", d);
        hf = FindFirstFileExW(pat, FindExInfoBasic, &fd, FindExSearchLimitToDirectories, NULL, 0);
        if (hf != INVALID_HANDLE_VALUE) {
            do {
                if (wcscmp(fd.cFileName, L".") && wcscmp(fd.cFileName, L"..")) dir_lim_cnt++;
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        }

        /* Trailing backslash on directory pattern */
        _snwprintf(pat, MAX_PATH, L"%ls\\", d);
        SetLastError(S131_SENT);
        hf = FindFirstFileExW(pat, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, 0);
        e_tbs = GetLastError();
        if (hf != INVALID_HANDLE_VALUE) FindClose(hf);

        SetLastError(S131_SENT);
        c_inv = FindClose(INVALID_HANDLE_VALUE);
        e_close_inv = GetLastError();

        rmtree(d);

        g_ret = 1; g_err = 0;
        ROW("alt0=%d nomore=%s dot=%d w=%d dlim=%d tbs=%s cinv=%d/%s",
            alt_empty, fe(e_nomore, b1), dot_hit, wild_cnt, dir_lim_cnt,
            fe(e_tbs, b2), c_inv, fe(e_close_inv, b3));
    }

    /* S131-WO-09: MoveFileExW onto RO, self, dir, dir-onto-file, NULL dst without delay, nonexist */
    if (CASE("S131-WO-09.k32_movefileex_ro_self_dir_nonexist")) {
        WCHAR f1[MAX_PATH], fro[MAX_PATH], d1[MAX_PATH], d2[MAX_PATH], nonex[MAX_PATH];
        BOOL r_ro = FALSE, r_self0 = FALSE, r_self1 = FALSE, r_f2d = FALSE, r_d2f = FALSE;
        BOOL r_nonex = FALSE, r_nul = FALSE;
        DWORD e_ro = 0, e_self0 = 0, e_self1 = 0, e_f2d = 0, e_d2f = 0, e_nonex = 0, e_nul = 0;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16], b7[16];

        path_in(f1, L"s131_mv1.txt");
        path_in(fro, L"s131_mvro.txt");
        path_in(d1, L"s131_mvd1");
        path_in(d2, L"s131_mvd2");
        path_in(nonex, L"s131_mvno.txt");
        write_file_bytes(f1, "1", 1);
        write_file_bytes(fro, "r", 1);
        SetFileAttributesW(fro, FILE_ATTRIBUTE_READONLY);
        CreateDirectoryW(d1, NULL);
        CreateDirectoryW(d2, NULL);

        SetLastError(S131_SENT);
        r_ro = MoveFileExW(f1, fro, MOVEFILE_REPLACE_EXISTING);
        e_ro = GetLastError();

        SetLastError(S131_SENT);
        r_self0 = MoveFileExW(f1, f1, 0);
        e_self0 = GetLastError();

        SetLastError(S131_SENT);
        r_self1 = MoveFileExW(f1, f1, MOVEFILE_REPLACE_EXISTING);
        e_self1 = GetLastError();

        SetLastError(S131_SENT);
        r_f2d = MoveFileExW(f1, d1, MOVEFILE_REPLACE_EXISTING);
        e_f2d = GetLastError();

        SetLastError(S131_SENT);
        r_d2f = MoveFileExW(d2, f1, MOVEFILE_REPLACE_EXISTING);
        e_d2f = GetLastError();

        SetLastError(S131_SENT);
        r_nonex = MoveFileExW(nonex, d1, MOVEFILE_REPLACE_EXISTING);
        e_nonex = GetLastError();

        SetLastError(S131_SENT);
        r_nul = MoveFileExW(f1, NULL, 0);
        e_nul = GetLastError();

        SetFileAttributesW(fro, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(f1); DeleteFileW(fro);
        RemoveDirectoryW(d1); RemoveDirectoryW(d2);

        g_ret = 1; g_err = 0;
        ROW("ro=%d/%s s0=%d/%s s1=%d/%s f2d=%d/%s d2f=%d/%s no=%d/%s nul=%d/%s",
            r_ro, fe(e_ro, b1), r_self0, fe(e_self0, b2), r_self1, fe(e_self1, b3),
            r_f2d, fe(e_f2d, b4), r_d2f, fe(e_d2f, b5), r_nonex, fe(e_nonex, b6),
            r_nul, fe(e_nul, b7));
    }

    /* S131-WO-10: CreateHardLinkW errors & link visibility + CreateSymbolicLinkW error codes */
    if (CASE("S131-WO-10.k32_hardlink_and_symlink_errors")) {
        typedef BOOLEAN (WINAPI *fn_csl)(LPCWSTR, LPCWSTR, DWORD);
        fn_csl p_csl = (fn_csl)GET(g_k32, "CreateSymbolicLinkW");
        WCHAR f1[MAX_PATH], f2[MAX_PATH], hl[MAX_PATH], d1[MAX_PATH], badpar[MAX_PATH], nonex[MAX_PATH];
        BOOL r_ok = FALSE, r_ex = FALSE, r_no = FALSE, r_dir = FALSE;
        BOOLEAN s_bflg = FALSE, s_bpar = FALSE, s_emp = FALSE;
        DWORD e_ex = 0, e_no = 0, e_dir = 0, e_sbflg = 0, e_sbpar = 0, e_semp = 0;
        DWORD nlinks = 0;
        int vis = 0;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16];

        path_in(f1, L"s131_hl1.txt");
        path_in(f2, L"s131_hl2.txt");
        path_in(hl, L"s131_hl_link.txt");
        path_in(d1, L"s131_hldir");
        path_in(nonex, L"s131_hl_no.txt");
        path_in(badpar, L"s131_nosuchpar\\sym");
        write_file_bytes(f1, "ABCD", 4);
        write_file_bytes(f2, "WXYZ", 4);
        CreateDirectoryW(d1, NULL);

        r_ok = CreateHardLinkW(hl, f1, NULL);
        if (r_ok) {
            HANDLE h = CreateFileW(hl, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (h != INVALID_HANDLE_VALUE) {
                BY_HANDLE_FILE_INFORMATION bh;
                char buf[8] = {0}; DWORD nr = 0;
                if (GetFileInformationByHandle(h, &bh)) nlinks = bh.nNumberOfLinks;
                if (ReadFile(h, buf, 4, &nr, NULL) && nr == 4 && memcmp(buf, "ABCD", 4) == 0) vis = 1;
                CloseHandle(h);
            }
        }

        SetLastError(S131_SENT);
        r_ex = CreateHardLinkW(f2, f1, NULL);
        e_ex = GetLastError();

        SetLastError(S131_SENT);
        r_no = CreateHardLinkW(hl, nonex, NULL);
        e_no = GetLastError();

        SetLastError(S131_SENT);
        r_dir = CreateHardLinkW(nonex, d1, NULL);
        e_dir = GetLastError();

        if (p_csl) {
            SetLastError(S131_SENT);
            s_bflg = p_csl(nonex, f1, 0x8000u);
            e_sbflg = GetLastError();

            SetLastError(S131_SENT);
            s_bpar = p_csl(badpar, f1, 0x2 /* ALLOW_UNPRIVILEGED_CREATE */);
            e_sbpar = GetLastError();

            SetLastError(S131_SENT);
            s_emp = p_csl(L"", f1, 0x2);
            e_semp = GetLastError();
        }

        DeleteFileW(hl); DeleteFileW(f1); DeleteFileW(f2); DeleteFileW(nonex);
        RemoveDirectoryW(d1);

        g_ret = 1; g_err = 0;
        ROW("hl=%d:%lu,%d ex=%d/%s no=%d/%s dir=%d/%s sym=bf:%d/%s,bp:%d/%s,em:%d/%s",
            r_ok, (unsigned long)nlinks, vis,
            r_ex, fe(e_ex, b1), r_no, fe(e_no, b2), r_dir, fe(e_dir, b3),
            (int)s_bflg, fe(e_sbflg, b4), (int)s_bpar, fe(e_sbpar, b5), (int)s_emp, fe(e_semp, b6));
    }

    /* S131-WO-11: DeviceIoControl bad/zero buffers, FSCTL_GET_REPARSE_POINT, FSCTL_SET_SPARSE, bogus IOCTL */
    if (CASE("S131-WO-11.k32_deviceiocontrol_bad_zero_bufs")) {
        WCHAR fp[MAX_PATH];
        HANDLE h;
        DWORD br = 0;
        BYTE buf[64];
        FILE_ALLOCATED_RANGE_BUFFER qin;
        BOOL r_inv = FALSE, r_rep = FALSE, r_sp = FALSE, r_qar0 = FALSE, r_bog = FALSE, r_nbr = FALSE;
        DWORD e_inv = 0, e_rep = 0, e_sp = 0, e_qar0 = 0, e_bog = 0, e_nbr = 0;
        int is_sp = 0;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16];

        path_in(fp, L"s131_ioctl.bin");
        write_file_bytes(fp, "0123456789ABCDEF", 16);

        SetLastError(S131_SENT);
        r_inv = DeviceIoControl(INVALID_HANDLE_VALUE, FSCTL_GET_REPARSE_POINT, NULL, 0, buf, sizeof buf, &br, NULL);
        e_inv = GetLastError();

        h = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            SetLastError(S131_SENT);
            r_rep = DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, buf, sizeof buf, &br, NULL);
            e_rep = GetLastError();

            SetLastError(S131_SENT);
            r_sp = DeviceIoControl(h, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &br, NULL);
            e_sp = GetLastError();
            is_sp = (GetFileAttributesW(fp) & FILE_ATTRIBUTE_SPARSE_FILE) ? 1 : 0;

            qin.FileOffset.QuadPart = 0; qin.Length.QuadPart = 16;
            SetLastError(S131_SENT);
            r_qar0 = DeviceIoControl(h, FSCTL_QUERY_ALLOCATED_RANGES, &qin, sizeof qin, buf, 4, &br, NULL);
            e_qar0 = GetLastError();

            SetLastError(S131_SENT);
            r_bog = DeviceIoControl(h, 0x0009FFFFu, NULL, 0, NULL, 0, &br, NULL);
            e_bog = GetLastError();

            SetLastError(S131_SENT);
            TRY { r_nbr = DeviceIoControl(h, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, NULL, NULL); e_nbr = GetLastError(); } CATCH
            if (g_exc) { e_nbr = g_exc; g_exc = 0; }
            CloseHandle(h);
        }
        DeleteFileW(fp);

        g_ret = 1; g_err = 0;
        ROW("inv=%d/%s rep=%d/%s sp=%d/%s:%d qar4=%d/%s bog=%d/%s nbr=%d/%s",
            r_inv, fe(e_inv, b1), r_rep, fe(e_rep, b2), r_sp, fe(e_sp, b3), is_sp,
            r_qar0, fe(e_qar0, b4), r_bog, fe(e_bog, b5), r_nbr, fe(e_nbr, b6));
    }

    /* S131-WO-12: NtQueryDirectoryFile ReturnSingleEntry, RestartScan, FileName wildcard rebinding */
    if (CASE("S131-WO-12.nt_query_dir_file_restart_single_wild")) {
        typedef NTS (NTAPI *fn_nqdf)(HANDLE, HANDLE, void *, void *, Iosb *, void *, ULONG, ULONG, BOOLEAN, UStr *, BOOLEAN);
        fn_nqdf p_nqdf = (fn_nqdf)GET(g_nt, "NtQueryDirectoryFile");
        WCHAR d[MAX_PATH], p[MAX_PATH];
        HANDLE hd;
        BYTE buf[512];
        Iosb iosb;
        WCHAR w_a[] = L"a*", w_b[] = L"b*";
        UStr ua = { 4, 6, w_a }, ub = { 4, 6, w_b };
        NTS st_tiny = -1, st_1 = -1, st_2 = -1, st_3 = -1, st_rst = -1;
        int n1_a = 0, n2_a = 0, nrst_a = 0;

        path_in(d, L"s131_nqdf");
        CreateDirectoryW(d, NULL);
        _snwprintf(p, MAX_PATH, L"%ls\\a1.txt", d); write_file_bytes(p, "1", 1);
        _snwprintf(p, MAX_PATH, L"%ls\\a2.txt", d); write_file_bytes(p, "2", 1);
        _snwprintf(p, MAX_PATH, L"%ls\\b1.txt", d); write_file_bytes(p, "3", 1);

        hd = CreateFileW(d, FILE_LIST_DIRECTORY | SYNCHRONIZE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (hd != INVALID_HANDLE_VALUE && p_nqdf) {
            /* Tiny buffer before binding pattern */
            memset(&iosb, 0, sizeof iosb);
            st_tiny = p_nqdf(hd, NULL, NULL, NULL, &iosb, buf, 4, 3 /* FileBothDirectoryInformation */, TRUE, &ua, FALSE);

            /* First valid query binds "a*" */
            memset(buf, 0, sizeof buf); memset(&iosb, 0, sizeof iosb);
            st_1 = p_nqdf(hd, NULL, NULL, NULL, &iosb, buf, sizeof buf, 3, TRUE, &ua, FALSE);
            if (st_1 == 0) {
                /* Offset 94 in FILE_BOTH_DIR_INFORMATION is FileName */
                WCHAR c0 = *(WCHAR *)(buf + 94);
                n1_a = (c0 == L'a' || c0 == L'A');
            }

            /* Second query passes "b*" with RestartScan=FALSE (should ignore "b*" and return 2nd a*) */
            memset(buf, 0, sizeof buf); memset(&iosb, 0, sizeof iosb);
            st_2 = p_nqdf(hd, NULL, NULL, NULL, &iosb, buf, sizeof buf, 3, TRUE, &ub, FALSE);
            if (st_2 == 0) {
                WCHAR c0 = *(WCHAR *)(buf + 94);
                n2_a = (c0 == L'a' || c0 == L'A');
            }

            /* Third query exhausts a* */
            memset(&iosb, 0, sizeof iosb);
            st_3 = p_nqdf(hd, NULL, NULL, NULL, &iosb, buf, sizeof buf, 3, TRUE, &ub, FALSE);

            /* RestartScan=TRUE with "b*": NTFS keeps initial bound pattern "a*"! */
            memset(buf, 0, sizeof buf); memset(&iosb, 0, sizeof iosb);
            st_rst = p_nqdf(hd, NULL, NULL, NULL, &iosb, buf, sizeof buf, 3, TRUE, &ub, TRUE);
            if (st_rst == 0) {
                WCHAR c0 = *(WCHAR *)(buf + 94);
                nrst_a = (c0 == L'a' || c0 == L'A');
            }
            CloseHandle(hd);
        }
        rmtree(d);

        g_ret = 1; g_err = 0;
        ROW("tiny=%08lX s1=%08lX:%d s2=%08lX:%d s3=%08lX rst=%08lX:%d",
            (unsigned long)st_tiny, (unsigned long)st_1, n1_a,
            (unsigned long)st_2, n2_a, (unsigned long)st_3,
            (unsigned long)st_rst, nrst_a);
    }

    /* S131-WO-13: ReadDirectoryChangesW invalid handle, non-dir file, 0/tiny buf, 0 filter, async cancel */
    if (CASE("S131-WO-13.k32_readdirectorychanges_zero_tiny_invalid")) {
        WCHAR fp[MAX_PATH], dp[MAX_PATH];
        HANDLE hf, hd, ev;
        BYTE buf[256];
        DWORD br = 0;
        OVERLAPPED ov;
        BOOL r_inv = FALSE, r_file = FALSE, r_zbuf = FALSE, r_tbuf = FALSE, r_zflt = FALSE, r_as = FALSE, r_can = FALSE;
        DWORD e_inv = 0, e_file = 0, e_zbuf = 0, e_tbuf = 0, e_zflt = 0, e_as = 0, e_gor = 0;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16], b7[16];

        path_in(fp, L"s131_rdc.txt");
        path_in(dp, L"s131_rdcdir");
        write_file_bytes(fp, "x", 1);
        CreateDirectoryW(dp, NULL);

        SetLastError(S131_SENT);
        r_inv = ReadDirectoryChangesW(INVALID_HANDLE_VALUE, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &br, NULL, NULL);
        e_inv = GetLastError();

        hf = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            SetLastError(S131_SENT);
            r_file = ReadDirectoryChangesW(hf, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &br, NULL, NULL);
            e_file = GetLastError();
            CloseHandle(hf);
        }

        hd = CreateFileW(dp, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        if (hd != INVALID_HANDLE_VALUE) {
            ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            memset(&ov, 0, sizeof ov); ov.hEvent = ev;
            SetLastError(S131_SENT);
            r_zbuf = ReadDirectoryChangesW(hd, buf, 0, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL);
            e_zbuf = GetLastError();

            memset(&ov, 0, sizeof ov); ov.hEvent = ev;
            SetLastError(S131_SENT);
            r_tbuf = ReadDirectoryChangesW(hd, buf, 1, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL);
            e_tbuf = GetLastError();

            memset(&ov, 0, sizeof ov); ov.hEvent = ev;
            SetLastError(S131_SENT);
            r_zflt = ReadDirectoryChangesW(hd, buf, sizeof buf, FALSE, 0, NULL, &ov, NULL);
            e_zflt = GetLastError();

            memset(&ov, 0, sizeof ov); ov.hEvent = ev;
            SetLastError(S131_SENT);
            r_as = ReadDirectoryChangesW(hd, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL);
            e_as = GetLastError();
            if (r_as) {
                r_can = CancelIoEx(hd, &ov);
                SetLastError(S131_SENT);
                if (!GetOverlappedResult(hd, &ov, &br, TRUE)) e_gor = GetLastError();
            }
            CloseHandle(ev);
            CloseHandle(hd);
        }
        DeleteFileW(fp);
        RemoveDirectoryW(dp);

        g_ret = 1; g_err = 0;
        ROW("inv=%d/%s file=%d/%s zb=%d/%s tb=%d/%s zf=%d/%s as=%d/%s can=%d/%s",
            r_inv, fe(e_inv, b1), r_file, fe(e_file, b2), r_zbuf, fe(e_zbuf, b3),
            r_tbuf, fe(e_tbuf, b4), r_zflt, fe(e_zflt, b5), r_as, fe(e_as, b6),
            r_can, fe(e_gor, b7));
    }

    /* S131-WO-14: CreateFileW ADS (:stream), invalid stream (:), OPEN_REPARSE_POINT on normal, dwDesiredAccess=0 */
    if (CASE("S131-WO-14.k32_createfile_ads_and_reparse_open")) {
        WCHAR fp[MAX_PATH], ads[MAX_PATH], bads[MAX_PATH];
        HANDLE h;
        DWORD nr = 0, nw = 0, e_bads = 0, e_rd0 = 0;
        LARGE_INTEGER fsz;
        int ads_ok = 0, ads_match = 0, rep_ok = 0, acc0_info = 0, acc0_rd = 0;
        char b1[16], b2[16];

        path_in(fp, L"s131_ads.txt");
        path_in(ads, L"s131_ads.txt:s1");
        path_in(bads, L"s131_ads.txt:");
        write_file_bytes(fp, "MAIN", 4);

        h = CreateFileW(ads, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            ads_ok = WriteFile(h, "STREAM99", 8, &nw, NULL) && nw == 8;
            CloseHandle(h);
        }
        h = CreateFileW(ads, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            char buf[16] = {0};
            if (ReadFile(h, buf, sizeof buf, &nr, NULL) && nr == 8 && memcmp(buf, "STREAM99", 8) == 0)
                ads_match = 1;
            CloseHandle(h);
        }

        fsz.QuadPart = -1;
        h = CreateFileW(fp, 0 /* metadata-only */, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            BY_HANDLE_FILE_INFORMATION bh;
            char buf[4];
            acc0_info = GetFileInformationByHandle(h, &bh) && bh.nFileSizeLow == 4;
            GetFileSizeEx(h, &fsz);
            SetLastError(S131_SENT);
            acc0_rd = ReadFile(h, buf, 4, &nr, NULL);
            e_rd0 = GetLastError();
            CloseHandle(h);
        }

        SetLastError(S131_SENT);
        h = CreateFileW(bads, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        e_bads = GetLastError();
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        h = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        rep_ok = (h != INVALID_HANDLE_VALUE);
        if (rep_ok) CloseHandle(h);

        DeleteFileW(fp);

        g_ret = 1; g_err = 0;
        ROW("ads=%d,%d sz=%lld bads=%s rep=%d acc0=i:%d,r:%d/%s",
            ads_ok, ads_match, (long long)fsz.QuadPart, fe(e_bads, b1),
            rep_ok, acc0_info, acc0_rd, fe(e_rd0, b2));
    }
}

/* ============================================================================
 * GROUP 3: Process / Thread / Job / Sync / Timer / Threadpool (S131-WO-15..26)
 * ============================================================================ */

static BOOL CALLBACK s131_io_fail_once(PINIT_ONCE io, PVOID param, PVOID *ctx)
{
    int *cnt = (int *)param;
    (void)io;
    (*cnt)++;
    if (*cnt == 1) { SetLastError(ERROR_GEN_FAILURE); return FALSE; }
    *ctx = (PVOID)(ULONG_PTR)0xCAF0u; /* 4-byte aligned: low 2 bits reserved by InitOnce */
    return TRUE;
}

typedef struct { LONG fired; HANDLE ev; } S131_TP_CTX;

static void CALLBACK s131_tp_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER t)
{
    S131_TP_CTX *c = (S131_TP_CTX *)ctx;
    (void)inst; (void)t;
    InterlockedIncrement(&c->fired);
    if (c->ev) SetEvent(c->ev);
}

static void CALLBACK s131_tp_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT w, TP_WAIT_RESULT res)
{
    S131_TP_CTX *c = (S131_TP_CTX *)ctx;
    (void)inst; (void)w;
    InterlockedExchange(&c->fired, (LONG)res + 100);
    if (c->ev) SetEvent(c->ev);
}

static void CALLBACK s131_tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK w)
{
    S131_TP_CTX *c = (S131_TP_CTX *)ctx;
    (void)inst; (void)w;
    InterlockedIncrement(&c->fired);
}

static void CALLBACK s131_tp_io_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PVOID ov, ULONG io_res, ULONG_PTR nbytes, PTP_IO io)
{
    (void)inst; (void)ctx; (void)ov; (void)io_res; (void)nbytes; (void)io;
}

static void CALLBACK s131_apc_cb(ULONG_PTR param)
{
    LONG *p = (LONG *)param;
    if (p) InterlockedIncrement(p);
}

static DWORD WINAPI s131_apc_thread(LPVOID param)
{
    HANDLE ev = (HANDLE)param;
    SleepEx(2000, TRUE);
    if (ev) SetEvent(ev);
    return 0;
}

static void grp_s131_procsync(int arg)
{
    (void)arg;

    /* S131-WO-15: CreateJobObjectW + Set/QueryInformationJobObject flags, breakaway, working-set min>max, bad class */
    if (CASE("S131-WO-15.k32_job_limits_nested_and_breakaway")) {
        HANDLE hj = CreateJobObjectW(NULL, NULL);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION eli, eli_out;
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION bai;
        DWORD retlen = 0, e_ws = 0, e_bad = 0;
        BOOL s_ok = FALSE, q_ok = FALSE, q_bai = FALSE, s_ws = FALSE, q_bad = FALSE;
        DWORD flg_want = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK |
                         JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        char b1[16], b2[16];

        memset(&eli, 0, sizeof eli);
        memset(&eli_out, 0, sizeof eli_out);
        memset(&bai, 0, sizeof bai);
        if (hj) {
            eli.BasicLimitInformation.LimitFlags = flg_want;
            eli.BasicLimitInformation.ActiveProcessLimit = 3;
            s_ok = SetInformationJobObject(hj, JobObjectExtendedLimitInformation, &eli, sizeof eli);
            q_ok = QueryInformationJobObject(hj, JobObjectExtendedLimitInformation, &eli_out, sizeof eli_out, &retlen);
            q_bai = QueryInformationJobObject(hj, JobObjectBasicAccountingInformation, &bai, sizeof bai, &retlen);

            /* Invalid working set: min > max */
            memset(&eli, 0, sizeof eli);
            eli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_WORKINGSET;
            eli.BasicLimitInformation.MinimumWorkingSetSize = 64 * 1024 * 1024;
            eli.BasicLimitInformation.MaximumWorkingSetSize = 1 * 1024 * 1024;
            SetLastError(S131_SENT);
            s_ws = SetInformationJobObject(hj, JobObjectExtendedLimitInformation, &eli, sizeof eli);
            e_ws = GetLastError();

            SetLastError(S131_SENT);
            q_bad = QueryInformationJobObject(hj, (JOBOBJECTINFOCLASS)99, &bai, sizeof bai, &retlen);
            e_bad = GetLastError();
            CloseHandle(hj);
        }

        g_ret = 1; g_err = 0;
        ROW("s=%d q=%d:fl=%d,apl=%lu bai=%d:act=%lu ws=%d/%s bad=%d/%s",
            s_ok, q_ok, eli_out.BasicLimitInformation.LimitFlags == flg_want,
            (unsigned long)eli_out.BasicLimitInformation.ActiveProcessLimit,
            q_bai, (unsigned long)bai.ActiveProcesses,
            s_ws, fe(e_ws, b1), q_bad, fe(e_bad, b2));
    }

    /* S131-WO-16: WaitOnAddress / WakeByAddressSingle / WakeByAddressAll invalid sizes (0,3,5,16) */
    if (CASE("S131-WO-16.k32_waitonaddress_invalid_sizes_and_wake")) {
        HMODULE hkb = LoadLibraryW(L"api-ms-win-core-synch-l1-2-0.dll");
        typedef BOOL (WINAPI *fn_woa)(volatile VOID *, PVOID, SIZE_T, DWORD);
        typedef void (WINAPI *fn_wake)(PVOID);
        fn_woa  p_woa  = hkb ? (fn_woa)GET(hkb, "WaitOnAddress") : NULL;
        fn_wake p_ws   = hkb ? (fn_wake)GET(hkb, "WakeByAddressSingle") : NULL;
        fn_wake p_wa   = hkb ? (fn_wake)GET(hkb, "WakeByAddressAll") : NULL;
        ULONGLONG val = 0x1122334455667788ULL, cmp_eq = 0x1122334455667788ULL, cmp_ne = 0;
        static const SIZE_T bad_sz[5] = { 0, 3, 5, 7, 16 };
        DWORD e_bad[5] = {0}, e_to = 0, e_ws = 0, e_wa = 0;
        int r_bad[5] = {-1,-1,-1,-1,-1}, r_ne = -1, r_to = -1, i;
        char b1[16], b2[16], b3[16];

        if (p_woa) {
            for (i = 0; i < 5; i++) {
                SetLastError(S131_SENT);
                r_bad[i] = p_woa(&val, &cmp_eq, bad_sz[i], 0);
                e_bad[i] = GetLastError();
            }
            r_ne = p_woa(&val, &cmp_ne, 8, 0);
            SetLastError(S131_SENT);
            r_to = p_woa(&val, &cmp_eq, 4, 0);
            e_to = GetLastError();
        }
        if (p_ws) { SetLastError(S131_SENT); p_ws(NULL); e_ws = GetLastError(); }
        if (p_wa) { SetLastError(S131_SENT); p_wa(NULL); e_wa = GetLastError(); }
        if (hkb) FreeLibrary(hkb);

        g_ret = 1; g_err = 0;
        ROW("b=%d/%lu,%d/%lu,%d/%lu,%d/%lu,%d/%lu ne=%d to=%d/%s wn=%s,%s",
            r_bad[0], (unsigned long)e_bad[0], r_bad[1], (unsigned long)e_bad[1],
            r_bad[2], (unsigned long)e_bad[2], r_bad[3], (unsigned long)e_bad[3],
            r_bad[4], (unsigned long)e_bad[4],
            r_ne, r_to, fe(e_to, b1), fe(e_ws, b2), fe(e_wa, b3));
    }

    /* S131-WO-17: InitOnceExecuteOnce failure retry & InitOnceBeginInitialize / InitOnceComplete cancel/reinit */
    if (CASE("S131-WO-17.k32_initonce_fail_cancel_reinit")) {
        INIT_ONCE io1 = INIT_ONCE_STATIC_INIT, io2 = INIT_ONCE_STATIC_INIT;
        int cnt = 0;
        PVOID ctx = NULL, ctx2 = NULL;
        BOOL r1, r2, r3, chk0, beg1, can1, beg2, com2, chk1, bad_fl;
        BOOL pend = FALSE;
        DWORD e_r1, e_chk0, e_badfl;
        char b1[16], b2[16], b3[16];

        SetLastError(S131_SENT);
        r1 = InitOnceExecuteOnce(&io1, s131_io_fail_once, &cnt, &ctx);
        e_r1 = GetLastError();
        r2 = InitOnceExecuteOnce(&io1, s131_io_fail_once, &cnt, &ctx);
        r3 = InitOnceExecuteOnce(&io1, s131_io_fail_once, &cnt, &ctx);

        /* Begin/Cancel/Re-begin/Complete */
        SetLastError(S131_SENT);
        chk0 = InitOnceBeginInitialize(&io2, INIT_ONCE_CHECK_ONLY, &pend, &ctx2);
        e_chk0 = GetLastError();

        beg1 = InitOnceBeginInitialize(&io2, 0, &pend, &ctx2);
        can1 = InitOnceComplete(&io2, INIT_ONCE_INIT_FAILED, NULL);

        pend = FALSE;
        beg2 = InitOnceBeginInitialize(&io2, 0, &pend, &ctx2);
        /* Invalid flag combo: INIT_ONCE_ASYNC | INIT_ONCE_INIT_FAILED */
        SetLastError(S131_SENT);
        TRY { bad_fl = InitOnceComplete(&io2, INIT_ONCE_ASYNC | INIT_ONCE_INIT_FAILED, NULL); e_badfl = GetLastError(); } CATCH
        if (g_exc) { e_badfl = g_exc; g_exc = 0; }

        com2 = InitOnceComplete(&io2, 0, (PVOID)(ULONG_PTR)0xBEE0u);
        pend = TRUE; ctx2 = NULL;
        chk1 = InitOnceBeginInitialize(&io2, INIT_ONCE_CHECK_ONLY, &pend, &ctx2);

        g_ret = 1; g_err = 0;
        ROW("ex=%d/%s,%d,%d:cnt=%d,ctx=%lX chk0=%d/%s b1=%d,c1=%d b2=%d,bf=%d/%s,ok=%d chk1=%d:p=%d,ctx=%lX",
            r1, fe(e_r1, b1), r2, r3, cnt, (unsigned long)(ULONG_PTR)ctx,
            chk0, fe(e_chk0, b2), beg1, can1, beg2, bad_fl, fe(e_badfl, b3),
            com2, chk1, pend, (unsigned long)(ULONG_PTR)ctx2);
    }

    /* S131-WO-18: InitializeSynchronizationBarrier invalid args (<=0, spin<-1) and 1-thread enter */
    if (CASE("S131-WO-18.k32_sync_barrier_invalid_and_single")) {
        SYNCHRONIZATION_BARRIER sb;
        BOOL r_t0, r_tn, r_sn2, r_ok, r_ent, r_ent2, r_del;
        DWORD e_t0, e_tn, e_sn2;
        char b1[16], b2[16], b3[16];

        SetLastError(S131_SENT);
        r_t0 = InitializeSynchronizationBarrier(&sb, 0, -1);
        e_t0 = GetLastError();

        SetLastError(S131_SENT);
        r_tn = InitializeSynchronizationBarrier(&sb, -1, -1);
        e_tn = GetLastError();

        SetLastError(S131_SENT);
        r_sn2 = InitializeSynchronizationBarrier(&sb, 1, -2);
        e_sn2 = GetLastError();

        r_ok = InitializeSynchronizationBarrier(&sb, 1, -1);
        r_ent = r_ok ? EnterSynchronizationBarrier(&sb, 0) : FALSE;
        r_ent2 = r_ok ? EnterSynchronizationBarrier(&sb, SYNCHRONIZATION_BARRIER_FLAGS_SPIN_ONLY) : FALSE;
        r_del = r_ok ? DeleteSynchronizationBarrier(&sb) : FALSE;

        g_ret = 1; g_err = 0;
        ROW("t0=%d/%s tn=%d/%s sn2=%d/%s ok=%d ent=%d,%d del=%d",
            r_t0, fe(e_t0, b1), r_tn, fe(e_tn, b2), r_sn2, fe(e_sn2, b3),
            r_ok, r_ent, r_ent2, r_del);
    }

    /* S131-WO-19: CreateWaitableTimerExW HIGH_RESOLUTION, invalid flags, negative period, manual vs auto */
    if (CASE("S131-WO-19.k32_waitable_timer_ex_highres_period")) {
        HANDLE hbad, hman, hauto;
        LARGE_INTEGER due;
        DWORD e_badf = 0, e_negp = 0, w_m1 = 99, w_m2 = 99, w_a1 = 99, w_a2 = 99;
        BOOL s_negp = FALSE, s_m = FALSE, s_a = FALSE;
        char b1[16], b2[16];

        SetLastError(S131_SENT);
        hbad = CreateWaitableTimerExW(NULL, NULL, 0x8000u, TIMER_ALL_ACCESS);
        e_badf = GetLastError();
        if (hbad) CloseHandle(hbad);

        hman = CreateWaitableTimerExW(NULL, NULL,
                                      0x00000001u /* MANUAL_RESET */ | 0x00000002u /* HIGH_RESOLUTION */,
                                      TIMER_ALL_ACCESS);
        if (hman) {
            due.QuadPart = -10000;
            SetLastError(S131_SENT);
            s_negp = SetWaitableTimer(hman, &due, -5, NULL, NULL, FALSE);
            e_negp = GetLastError();

            due.QuadPart = 0; /* immediate */
            s_m = SetWaitableTimer(hman, &due, 0, NULL, NULL, FALSE);
            w_m1 = WaitForSingleObject(hman, 500);
            w_m2 = WaitForSingleObject(hman, 0);
            CloseHandle(hman);
        }

        hauto = CreateWaitableTimerExW(NULL, NULL, 0x00000002u /* HIGH_RESOLUTION auto */, TIMER_ALL_ACCESS);
        if (hauto) {
            due.QuadPart = 0;
            s_a = SetWaitableTimer(hauto, &due, 0, NULL, NULL, FALSE);
            w_a1 = WaitForSingleObject(hauto, 500);
            w_a2 = WaitForSingleObject(hauto, 0);
            CloseHandle(hauto);
        }

        g_ret = 1; g_err = 0;
        ROW("bf=%s negp=%d/%s man=%d:%lu,%lu auto=%d:%lu,%lu",
            fe(e_badf, b1), s_negp, fe(e_negp, b2),
            s_m, (unsigned long)w_m1, (unsigned long)w_m2,
            s_a, (unsigned long)w_a1, (unsigned long)w_a2);
    }

    /* S131-WO-20: CreateThreadpoolTimer IsThreadpoolTimerSet, re-arm, unset, wait */
    if (CASE("S131-WO-20.k32_threadpool_timer_rearm_unset_wait")) {
        S131_TP_CTX ctx = { 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
        PTP_TIMER pt = CreateThreadpoolTimer(s131_tp_timer_cb, &ctx, NULL);
        FILETIME ft;
        LARGE_INTEGER li;
        BOOL is0 = FALSE, is_far = FALSE, is_un = FALSE, is_imm = FALSE;
        DWORD wr = 99;

        if (pt) {
            is0 = IsThreadpoolTimerSet(pt);

            li.QuadPart = -10000000LL * 60LL; /* 60s in future */
            ft.dwLowDateTime = li.LowPart; ft.dwHighDateTime = (DWORD)li.HighPart;
            SetThreadpoolTimer(pt, &ft, 0, 0);
            is_far = IsThreadpoolTimerSet(pt);

            SetThreadpoolTimer(pt, NULL, 0, 0);
            is_un = IsThreadpoolTimerSet(pt);

            li.QuadPart = -1; /* immediate */
            ft.dwLowDateTime = li.LowPart; ft.dwHighDateTime = (DWORD)li.HighPart;
            SetThreadpoolTimer(pt, &ft, 0, 0);
            is_imm = IsThreadpoolTimerSet(pt);
            wr = WaitForSingleObject(ctx.ev, 2000);
            SetThreadpoolTimer(pt, NULL, 0, 0);
            WaitForThreadpoolTimerCallbacks(pt, TRUE);
            CloseThreadpoolTimer(pt);
        }
        CloseHandle(ctx.ev);

        g_ret = 1; g_err = 0;
        ROW("is=%d,%d,%d,%d wr=%lu fired=%ld",
            is0, is_far, is_un, is_imm, (unsigned long)wr, (long)ctx.fired);
    }

    /* S131-WO-21: CreateThreadpoolWait timeout vs signaled & disarm */
    if (CASE("S131-WO-21.k32_threadpool_wait_signaled_and_timeout")) {
        HANDLE ev_wait = CreateEventW(NULL, TRUE, FALSE, NULL);
        S131_TP_CTX ctx = { 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
        PTP_WAIT pw = CreateThreadpoolWait(s131_tp_wait_cb, &ctx, NULL);
        FILETIME ft0 = { 0, 0 }; /* 0 timeout -> immediate WAIT_TIMEOUT */
        LONG res_to = -1, res_sig = -1;

        if (pw) {
            SetThreadpoolWait(pw, ev_wait, &ft0);
            WaitForSingleObject(ctx.ev, 2000);
            WaitForThreadpoolWaitCallbacks(pw, FALSE);
            res_to = ctx.fired - 100;

            ResetEvent(ctx.ev);
            ctx.fired = 0;
            SetEvent(ev_wait);
            SetThreadpoolWait(pw, ev_wait, NULL);
            WaitForSingleObject(ctx.ev, 2000);
            SetThreadpoolWait(pw, NULL, NULL);
            WaitForThreadpoolWaitCallbacks(pw, TRUE);
            res_sig = ctx.fired - 100;
            CloseThreadpoolWait(pw);
        }
        CloseHandle(ev_wait);
        CloseHandle(ctx.ev);

        g_ret = 1; g_err = 0;
        ROW("to=%ld sig=%ld", (long)res_to, (long)res_sig);
    }

    /* S131-WO-22: CreateThreadpoolWork 3x submit + CreateThreadpoolIo non-overlapped/invalid + CleanupGroup */
    if (CASE("S131-WO-22.k32_threadpool_work_and_io_invalid")) {
        WCHAR fp[MAX_PATH];
        S131_TP_CTX ctx = { 0, NULL };
        PTP_WORK pw_null = NULL, pw = NULL;
        PTP_IO pio_inv = NULL, pio_sync = NULL;
        PTP_CLEANUP_GROUP cg = NULL;
        TP_CALLBACK_ENVIRON env;
        HANDLE hf;
        DWORD e_wnull = 0, e_ioinv = 0, e_iosync = 0;
        char b1[16], b2[16], b3[16];

        path_in(fp, L"s131_tpio.txt");
        write_file_bytes(fp, "x", 1);

        SetLastError(S131_SENT);
        TRY { pw_null = CreateThreadpoolWork(NULL, NULL, NULL); e_wnull = GetLastError(); } CATCH
        if (g_exc) { e_wnull = g_exc; g_exc = 0; }

        cg = CreateThreadpoolCleanupGroup();
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackCleanupGroup(&env, cg, NULL);
        pw = CreateThreadpoolWork(s131_tp_work_cb, &ctx, &env);
        if (pw) {
            SubmitThreadpoolWork(pw);
            SubmitThreadpoolWork(pw);
            SubmitThreadpoolWork(pw);
            WaitForThreadpoolWorkCallbacks(pw, FALSE);
        }
        CloseThreadpoolCleanupGroupMembers(cg, FALSE, NULL);
        CloseThreadpoolCleanupGroup(cg);
        DestroyThreadpoolEnvironment(&env);

        SetLastError(S131_SENT);
        pio_inv = CreateThreadpoolIo(INVALID_HANDLE_VALUE, s131_tp_io_cb, NULL, NULL);
        e_ioinv = GetLastError();
        if (pio_inv) CloseThreadpoolIo(pio_inv);

        hf = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0 /* non-overlapped */, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            SetLastError(S131_SENT);
            pio_sync = CreateThreadpoolIo(hf, s131_tp_io_cb, NULL, NULL);
            e_iosync = GetLastError();
            if (pio_sync) CloseThreadpoolIo(pio_sync);
            CloseHandle(hf);
        }
        DeleteFileW(fp);

        g_ret = 1; g_err = 0;
        ROW("wnull=%d/%s cnt=%ld ioinv=%d/%s iosync=%d/%s",
            pw_null != NULL, fe(e_wnull, b1), (long)ctx.fired,
            pio_inv != NULL, fe(e_ioinv, b2), pio_sync != NULL, fe(e_iosync, b3));
    }

    /* S131-WO-23: SwitchToThread, Get/SetThreadIdealProcessorEx, Set/GetThreadDescription */
    if (CASE("S131-WO-23.k32_thread_desc_ideal_proc_switch")) {
        typedef HRESULT (WINAPI *fn_std)(HANDLE, PCWSTR);
        typedef HRESULT (WINAPI *fn_gtd)(HANDLE, PWSTR *);
        fn_std p_std = (fn_std)GET(g_k32, "SetThreadDescription");
        fn_gtd p_gtd = (fn_gtd)GET(g_k32, "GetThreadDescription");
        PROCESSOR_NUMBER pn, pn_bad, pn_prev;
        BOOL gip = FALSE, sip_bad = FALSE;
        DWORD e_sw = 0, e_sip = 0;
        HRESULT hr_g0 = -1, hr_s1 = -1, hr_g1 = -1, hr_s_emp = -1, hr_g_emp = -1, hr_s_nul = -1, hr_g_nul = -1, hr_inv = -1;
        PWSTR d0 = NULL, d1 = NULL, d2 = NULL, d3 = NULL, dinv = NULL;
        int d0_emp = -1, d1_eq = -1, d2_emp = -1, d3_emp = -1;
        char b1[16], b2[16];

        SetLastError(S131_SENT);
        SwitchToThread();
        e_sw = GetLastError();

        memset(&pn, 0, sizeof pn);
        gip = GetThreadIdealProcessorEx(GetCurrentThread(), &pn);
        memset(&pn_bad, 0, sizeof pn_bad);
        pn_bad.Group = 0; pn_bad.Number = 255;
        SetLastError(S131_SENT);
        sip_bad = SetThreadIdealProcessorEx(GetCurrentThread(), &pn_bad, &pn_prev);
        e_sip = GetLastError();

        if (p_std && p_gtd) {
            hr_g0 = p_gtd(GetCurrentThread(), &d0);
            if (SUCCEEDED(hr_g0) && d0) { d0_emp = (d0[0] == 0); LocalFree(d0); }

            hr_s1 = p_std(GetCurrentThread(), L"s131_worker");
            hr_g1 = p_gtd(GetCurrentThread(), &d1);
            if (SUCCEEDED(hr_g1) && d1) { d1_eq = (wcscmp(d1, L"s131_worker") == 0); LocalFree(d1); }

            hr_s_emp = p_std(GetCurrentThread(), L"");
            hr_g_emp = p_gtd(GetCurrentThread(), &d2);
            if (SUCCEEDED(hr_g_emp) && d2) { d2_emp = (d2[0] == 0); LocalFree(d2); }

            hr_s_nul = p_std(GetCurrentThread(), NULL);
            hr_g_nul = p_gtd(GetCurrentThread(), &d3);
            if (SUCCEEDED(hr_g_nul) && d3) { d3_emp = (d3[0] == 0); LocalFree(d3); }

            hr_inv = p_gtd(INVALID_HANDLE_VALUE, &dinv);
            if (dinv) LocalFree(dinv);
        }

        g_ret = 1; g_err = 0;
        ROW("sw=%s gip=%d sipb=%d/%s td=g0:%08lX/%d,s1:%08lX/%d,em:%08lX/%d,nu:%08lX/%d,inv:%08lX",
            fe(e_sw, b1), gip, sip_bad, fe(e_sip, b2),
            (unsigned long)hr_g0, d0_emp, (unsigned long)hr_s1, d1_eq,
            (unsigned long)hr_s_emp, d2_emp, (unsigned long)hr_s_nul, d3_emp,
            (unsigned long)hr_inv);
    }

    /* S131-WO-24: QueueUserAPC self, suspended thread, exited thread, NULL callback */
    if (CASE("S131-WO-24.k32_queueuserapc_self_suspended_exited")) {
        LONG self_cnt = 0, thr_cnt = 0;
        DWORD q_self = 0, sw_ret = 0, q_susp = 0, q_exit = 0, e_exit = 0, q_null = 0, e_null = 0;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ht;
        char b1[16], b2[16];

        q_self = QueueUserAPC(s131_apc_cb, GetCurrentThread(), (ULONG_PTR)&self_cnt);
        /* Not executed until alertable wait */
        LONG pre_cnt = self_cnt;
        sw_ret = SleepEx(0, TRUE);

        ht = CreateThread(NULL, 0, s131_apc_thread, ev, CREATE_SUSPENDED, NULL);
        if (ht) {
            q_susp = QueueUserAPC(s131_apc_cb, ht, (ULONG_PTR)&thr_cnt);
            ResumeThread(ht);
            WaitForSingleObject(ht, 3000);
            /* Thread has exited; handle is still open */
            SetLastError(S131_SENT);
            q_exit = QueueUserAPC(s131_apc_cb, ht, (ULONG_PTR)&thr_cnt);
            e_exit = GetLastError();
            CloseHandle(ht);
        }
        CloseHandle(ev);

        SetLastError(S131_SENT);
        q_null = QueueUserAPC(NULL, GetCurrentThread(), 0);
        e_null = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("self=%lu:pre=%ld,sw=%lu,post=%ld susp=%lu:cnt=%ld exit=%lu/%s null=%lu/%s",
            (unsigned long)q_self, (long)pre_cnt, (unsigned long)sw_ret, (long)self_cnt,
            (unsigned long)q_susp, (long)thr_cnt,
            (unsigned long)q_exit, fe(e_exit, b1), (unsigned long)q_null, fe(e_null, b2));
    }

    /* S131-WO-25: SignalObjectAndWait same manual/auto event, unowned mutex, max sem, pipe, invalid */
    if (CASE("S131-WO-25.k32_signal_object_and_wait_edges")) {
        HANDLE ev_man = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ev_aut = CreateEventW(NULL, FALSE, FALSE, NULL);
        HANDLE mtx    = CreateMutexW(NULL, FALSE, NULL); /* unowned */
        HANDLE sem    = CreateSemaphoreW(NULL, 1, 1, NULL); /* already at max */
        HANDLE hr = NULL, hw = NULL;
        DWORD r_man, r_man_after, r_aut, r_aut_after, r_mtx, e_mtx, r_sem, e_sem, r_pipe = 99, e_pipe = 0, r_inv, e_inv;
        char b1[16], b2[16], b3[16], b4[16];

        r_man = SignalObjectAndWait(ev_man, ev_man, 100, FALSE);
        r_man_after = WaitForSingleObject(ev_man, 0);

        r_aut = SignalObjectAndWait(ev_aut, ev_aut, 100, FALSE);
        r_aut_after = WaitForSingleObject(ev_aut, 0);

        SetLastError(S131_SENT);
        r_mtx = SignalObjectAndWait(mtx, ev_man, 0, FALSE);
        e_mtx = GetLastError();

        SetLastError(S131_SENT);
        r_sem = SignalObjectAndWait(sem, ev_man, 0, FALSE);
        e_sem = GetLastError();

        if (CreatePipe(&hr, &hw, NULL, 0)) {
            SetLastError(S131_SENT);
            r_pipe = SignalObjectAndWait(hw, ev_man, 0, FALSE);
            e_pipe = GetLastError();
            CloseHandle(hr); CloseHandle(hw);
        }

        SetLastError(S131_SENT);
        r_inv = SignalObjectAndWait(ev_man, INVALID_HANDLE_VALUE, 0, FALSE);
        e_inv = GetLastError();

        CloseHandle(ev_man); CloseHandle(ev_aut); CloseHandle(mtx); CloseHandle(sem);

        g_ret = 1; g_err = 0;
        ROW("man=%lu,%lu aut=%lu,%lu mtx=%08lX/%s sem=%08lX/%s pipe=%08lX/%s inv=%08lX/%s",
            (unsigned long)r_man, (unsigned long)r_man_after,
            (unsigned long)r_aut, (unsigned long)r_aut_after,
            (unsigned long)r_mtx, fe(e_mtx, b1), (unsigned long)r_sem, fe(e_sem, b2),
            (unsigned long)r_pipe, fe(e_pipe, b3), (unsigned long)r_inv, fe(e_inv, b4));
    }

    /* S131-WO-26: GetProcessId/GetThreadId/GetProcessIdOfThread/GetExitCode/OpenProcess(0) */
    if (CASE("S131-WO-26.k32_process_id_exit_handles_pseudo")) {
        DWORD pid = GetCurrentProcessId(), tid = GetCurrentThreadId();
        DWORD p1, p_inv, e_pinv, t1, pt1, ec_p = 0, ec_t = 0, e_op0 = 0;
        BOOL ok_ecp, ok_ect;
        HANDLE hp0;
        char b1[16], b2[16];

        p1 = GetProcessId(GetCurrentProcess());
        SetLastError(S131_SENT);
        p_inv = GetProcessId(INVALID_HANDLE_VALUE);
        e_pinv = GetLastError();

        t1 = GetThreadId(GetCurrentThread());
        pt1 = GetProcessIdOfThread(GetCurrentThread());

        ok_ecp = GetExitCodeProcess(GetCurrentProcess(), &ec_p);
        ok_ect = GetExitCodeThread(GetCurrentThread(), &ec_t);

        SetLastError(S131_SENT);
        hp0 = OpenProcess(0, FALSE, pid);
        e_op0 = GetLastError();
        if (hp0) CloseHandle(hp0);

        g_ret = 1; g_err = 0;
        ROW("pid=%d inv=%lu/%s tid=%d pt=%d ecp=%d:%lu ect=%d:%lu op0=%d/%s",
            p1 == pid, (unsigned long)p_inv, fe(e_pinv, b1),
            t1 == tid, pt1 == pid, ok_ecp, (unsigned long)ec_p,
            ok_ect, (unsigned long)ec_t, hp0 != NULL, fe(e_op0, b2));
    }
}

/* ============================================================================
 * GROUP 4: Memory / Heap / Section / Loader / PE / Resources (S131-WO-27..36)
 * ============================================================================ */

static BOOL CALLBACK s131_enum_res_type_stop(HMODULE m, LPWSTR type, LONG_PTR lp)
{
    int *cnt = (int *)lp;
    (void)m; (void)type;
    (*cnt)++;
    return FALSE;
}

static BOOL CALLBACK s131_enum_res_type_stop_le(HMODULE m, LPWSTR type, LONG_PTR lp)
{
    int *cnt = (int *)lp;
    (void)m; (void)type;
    (*cnt)++;
    SetLastError(0x1234u);
    return FALSE;
}

static BOOL CALLBACK s131_enum_res_name_first(HMODULE m, LPCWSTR type, LPWSTR name, LONG_PTR lp)
{
    LPWSTR *out = (LPWSTR *)lp;
    (void)m; (void)type;
    *out = name;
    return FALSE;
}

static BOOL CALLBACK s131_enum_res_lang_stop(HMODULE m, LPCWSTR type, LPCWSTR name, WORD lang, LONG_PTR lp)
{
    int *cnt = (int *)lp;
    (void)m; (void)type; (void)name; (void)lang;
    (*cnt)++;
    return FALSE;
}

static void grp_s131_memldr(int arg)
{
    (void)arg;

    /* S131-WO-27: HeapCreate/Alloc/ReAlloc(IN_PLACE_ONLY)/Size/Validate/Compact/Destroy(ProcessHeap) */
    if (CASE("S131-WO-27.k32_heap_realloc_inplace_size_validate")) {
        HANDLE hh = HeapCreate(0, 0, 0);
        void *p0 = NULL, *p1 = NULL, *p_sh = NULL, *p_big = NULL;
        SIZE_T sz0 = (SIZE_T)-1, sz1 = (SIZE_T)-1, sz_sh = (SIZE_T)-1, cmp = 0;
        BOOL z_ok = TRUE, val_h = FALSE, val_p = FALSE, dest_proc = TRUE;
        DWORD e_big = 0, e_dp = 0;
        int intact = 0, i;
        char b1[16], b2[16];

        if (hh) {
            p0 = HeapAlloc(hh, 0, 0);
            if (p0) sz0 = HeapSize(hh, 0, p0);

            p1 = HeapAlloc(hh, HEAP_ZERO_MEMORY, 64);
            if (p1) {
                BYTE *bp = (BYTE *)p1;
                sz1 = HeapSize(hh, 0, p1);
                for (i = 0; i < 64; i++) if (bp[i] != 0) z_ok = FALSE;
                bp[0] = 0x5A; bp[31] = 0xA5;
                p_sh = HeapReAlloc(hh, HEAP_REALLOC_IN_PLACE_ONLY, p1, 32);
                if (p_sh) {
                    p1 = p_sh;
                    sz_sh = HeapSize(hh, 0, p1);
                }
                SetLastError(S131_SENT);
                p_big = HeapReAlloc(hh, HEAP_REALLOC_IN_PLACE_ONLY, p1, 64u * 1024u * 1024u);
                e_big = GetLastError();
                if (!p_big) intact = (((BYTE *)p1)[0] == 0x5A && ((BYTE *)p1)[31] == 0xA5);
                else p1 = p_big;
            }
            val_h = HeapValidate(hh, 0, NULL);
            val_p = p1 ? HeapValidate(hh, 0, p1) : FALSE;
            cmp = HeapCompact(hh, 0);
            if (p0) HeapFree(hh, 0, p0);
            if (p1) HeapFree(hh, 0, p1);
            HeapDestroy(hh);
        }

        SetLastError(S131_SENT);
        dest_proc = HeapDestroy(GetProcessHeap());
        e_dp = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("p0=%d:%u p1=%d:%u,z=%d sh=%d:%u big=%d/%s:in=%d val=%d,%d cmp=%d dp=%d/%s",
            p0 != NULL, (unsigned)sz0, p1 != NULL, (unsigned)sz1, z_ok,
            p_sh != NULL, (unsigned)sz_sh, p_big != NULL, fe(e_big, b1), intact,
            val_h, val_p, cmp > 0, dest_proc, fe(e_dp, b2));
    }

    /* S131-WO-28: VirtualAlloc2 / MapViewOfFile3 placeholder split, replace, unmap, coalesce, error cases */
    if (CASE("S131-WO-28.k32_virtualalloc2_placeholder_split_coalesce")) {
        HMODULE hkb = GetModuleHandleW(L"kernelbase.dll");
        typedef PVOID (WINAPI *fn_va2)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, void *, ULONG);
        typedef PVOID (WINAPI *fn_mv3)(HANDLE, HANDLE, PVOID, ULONG64, SIZE_T, ULONG, ULONG, void *, ULONG);
        typedef BOOL  (WINAPI *fn_umv2)(HANDLE, PVOID, ULONG);
        fn_va2  p_va2  = hkb ? (fn_va2)GET(hkb, "VirtualAlloc2") : NULL;
        fn_mv3  p_mv3  = hkb ? (fn_mv3)GET(hkb, "MapViewOfFile3") : NULL;
        fn_umv2 p_umv2 = hkb ? (fn_umv2)GET(hkb, "UnmapViewOfFile2") : NULL;
        void *p_unalign = NULL, *p_badprot = NULL, *base = NULL, *v1 = NULL;
        DWORD e_ua = 0, e_bp = 0, e_split = 0, e_coal = 0;
        BOOL f_split = FALSE, f_unmap = FALSE, f_coal = FALSE, f_rel = FALSE;
        int rw_ok = 0;
        char b1[16], b2[16], b3[16], b4[16];

        if (p_va2 && p_mv3 && p_umv2) {
            /* Unaligned placeholder size (4096 < 64KB granularity) */
            SetLastError(S131_SENT);
            p_unalign = p_va2(NULL, NULL, 4096, MEM_RESERVE | 0x00040000u /* MEM_RESERVE_PLACEHOLDER */, PAGE_NOACCESS, NULL, 0);
            e_ua = GetLastError();
            if (p_unalign) VirtualFree(p_unalign, 0, MEM_RELEASE);

            /* Placeholder with PAGE_READWRITE instead of PAGE_NOACCESS */
            SetLastError(S131_SENT);
            p_badprot = p_va2(NULL, NULL, 128u * 1024u, MEM_RESERVE | 0x00040000u, PAGE_READWRITE, NULL, 0);
            e_bp = GetLastError();
            if (p_badprot) VirtualFree(p_badprot, 0, MEM_RELEASE);

            /* Reserve 128KB placeholder -> split into two 64KB -> MapViewOfFile3 first half -> unmap preserve -> coalesce -> release */
            base = p_va2(NULL, NULL, 128u * 1024u, MEM_RESERVE | 0x00040000u, PAGE_NOACCESS, NULL, 0);
            if (base) {
                SetLastError(S131_SENT);
                f_split = VirtualFree(base, 64u * 1024u, MEM_RELEASE | 0x00000002u /* MEM_PRESERVE_PLACEHOLDER */);
                e_split = GetLastError();

                HANDLE hsec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 64u * 1024u, NULL);
                if (hsec && f_split) {
                    v1 = p_mv3(hsec, NULL, base, 0, 64u * 1024u, 0x00004000u /* MEM_REPLACE_PLACEHOLDER */, PAGE_READWRITE, NULL, 0);
                    if (v1 == base) {
                        ((BYTE *)v1)[0] = 0x77;
                        rw_ok = (((BYTE *)v1)[0] == 0x77);
                        f_unmap = p_umv2(GetCurrentProcess(), v1, 0x00000002u /* MEM_PRESERVE_PLACEHOLDER */);
                    }
                }
                if (hsec) CloseHandle(hsec);

                SetLastError(S131_SENT);
                f_coal = VirtualFree(base, 128u * 1024u, MEM_RELEASE | 0x00000001u /* MEM_COALESCE_PLACEHOLDERS */);
                e_coal = GetLastError();
                f_rel = VirtualFree(base, 0, MEM_RELEASE);
            }
        }

        g_ret = 1; g_err = 0;
        ROW("api=%d ua=%d/%s bp=%d/%s base=%d sp=%d/%s mv=%d:%d um=%d co=%d/%s rel=%d",
            (p_va2 && p_mv3 && p_umv2),
            p_unalign != NULL, fe(e_ua, b1), p_badprot != NULL, fe(e_bp, b2),
            base != NULL, f_split, fe(e_split, b3), v1 != NULL, rw_ok,
            f_unmap, f_coal, fe(e_coal, b4), f_rel);
    }

    /* S131-WO-29: VirtualProtect PAGE_GUARD one-shot trigger, PAGE_NOACCESS, reserved-only, prot=0, old=NULL */
    if (CASE("S131-WO-29.k32_virtualprotect_guard_and_noaccess_edges")) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        BYTE *pres = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_READWRITE);
        DWORD old = 0, exc1 = 0, exc2 = 0, e_res = 0, e_p0 = 0, e_nul = 0;
        BOOL vp_g = FALSE, vp_na = FALSE, vp_ro = FALSE, vp_rx = FALSE, vp_res = FALSE, vp_p0 = FALSE, vp_nul = FALSE;
        MEMORY_BASIC_INFORMATION mbi;
        char b1[16], b2[16], b3[16];

        memset(&mbi, 0, sizeof mbi);
        if (p) {
            p[0] = 0x42;
            vp_g = VirtualProtect(p, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
            g_exc = 0;
            TRY { volatile BYTE v = p[0]; (void)v; } CATCH
            exc1 = g_exc; g_exc = 0;
            /* Second read should succeed (PAGE_GUARD auto-cleared) */
            TRY { volatile BYTE v = p[0]; (void)v; } CATCH
            exc2 = g_exc; g_exc = 0;
            VirtualQuery(p, &mbi, sizeof mbi);

            vp_na = VirtualProtect(p, 4096, PAGE_NOACCESS, &old);
            vp_ro = VirtualProtect(p, 4096, PAGE_READONLY, &old);
            vp_rx = VirtualProtect(p, 4096, PAGE_EXECUTE_READ, &old);

            SetLastError(S131_SENT);
            vp_p0 = VirtualProtect(p, 4096, 0, &old);
            e_p0 = GetLastError();

            SetLastError(S131_SENT);
            vp_nul = VirtualProtect(p, 4096, PAGE_READWRITE, NULL);
            e_nul = GetLastError();

            VirtualFree(p, 0, MEM_RELEASE);
        }
        if (pres) {
            SetLastError(S131_SENT);
            vp_res = VirtualProtect(pres, 4096, PAGE_READWRITE, &old);
            e_res = GetLastError();
            VirtualFree(pres, 0, MEM_RELEASE);
        }

        g_ret = 1; g_err = 0;
        ROW("g=%d:x1=%08lX,x2=%08lX,pr=%lX tr=%d,%d,%d res=%d/%s p0=%d/%s nul=%d/%s",
            vp_g, (unsigned long)exc1, (unsigned long)exc2, (unsigned long)mbi.Protect,
            vp_na, vp_ro, vp_rx, vp_res, fe(e_res, b1), vp_p0, fe(e_p0, b2), vp_nul, fe(e_nul, b3));
    }

    /* S131-WO-30: GetWriteWatch / ResetWriteWatch track, reset, non-write-watch error */
    if (CASE("S131-WO-30.k32_write_watch_track_reset_and_bad_pages")) {
        BYTE *pw = (BYTE *)VirtualAlloc(NULL, 4 * 4096, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
        BYTE *pn = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        void *addrs[8];
        ULONG_PTR cnt0 = 8, cnt1 = 8, cnt2 = 8, cnt3 = 8, cnt_bad = 8;
        DWORD gran = 0, e_bad = 0, e_ng = 0;
        UINT r0 = 99, r1 = 99, r2 = 99, r3 = 99, r_rst = 99, r_bad = 99, r_ng = 99;
        int match2 = 0;
        char b1[16], b2[16];

        if (pw) {
            r0 = GetWriteWatch(0, pw, 4 * 4096, addrs, &cnt0, &gran);
            pw[0] = 1;
            pw[2 * 4096] = 2;
            r1 = GetWriteWatch(WRITE_WATCH_FLAG_RESET, pw, 4 * 4096, addrs, &cnt1, &gran);
            if (r1 == 0 && cnt1 == 2) {
                match2 = ((addrs[0] == pw && addrs[1] == pw + 2 * 4096) ||
                          (addrs[1] == pw && addrs[0] == pw + 2 * 4096));
            }
            r2 = GetWriteWatch(0, pw, 4 * 4096, addrs, &cnt2, &gran);

            pw[4096] = 3;
            r_rst = ResetWriteWatch(pw + 4096, 4096);
            r3 = GetWriteWatch(0, pw, 4 * 4096, addrs, &cnt3, &gran);

            SetLastError(S131_SENT);
            TRY { r_ng = GetWriteWatch(0, pw, 4096, addrs, &cnt_bad, NULL); e_ng = GetLastError(); } CATCH
            if (g_exc) { e_ng = g_exc; g_exc = 0; }
            VirtualFree(pw, 0, MEM_RELEASE);
        }
        if (pn) {
            cnt_bad = 8;
            SetLastError(S131_SENT);
            r_bad = GetWriteWatch(0, pn, 4096, addrs, &cnt_bad, &gran);
            e_bad = GetLastError();
            VirtualFree(pn, 0, MEM_RELEASE);
        }

        g_ret = 1; g_err = 0;
        ROW("r0=%u:%u r1=%u:%u,m=%d,g=%lu r2=%u:%u rst=%u:%u,%u bad=%u/%s ng=%u/%s",
            r0, (unsigned)cnt0, r1, (unsigned)cnt1, match2, (unsigned long)gran,
            r2, (unsigned)cnt2, r_rst, r3, (unsigned)cnt3,
            r_bad, fe(e_bad, b1), r_ng, fe(e_ng, b2));
    }

    /* S131-WO-31: EnumResourceTypesExW / NamesExW / LanguagesExW callback FALSE LastError & missing type */
    if (CASE("S131-WO-31.k32_enum_res_types_names_langs_stop_le")) {
        int c1 = 0, c2 = 0, c3 = 0;
        LPWSTR first_name = NULL;
        BOOL rt1, rt2, rn1, rl1 = FALSE, rn_miss, rt_badfl;
        DWORD e_t1, e_t2, e_n1, e_l1 = 0, e_miss, e_badfl;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16];

        SetLastError(S131_SENT);
        rt1 = EnumResourceTypesExW(g_k32, s131_enum_res_type_stop, (LONG_PTR)&c1, 0, 0);
        e_t1 = GetLastError();

        SetLastError(S131_SENT);
        rt2 = EnumResourceTypesExW(g_k32, s131_enum_res_type_stop_le, (LONG_PTR)&c2, 0, 0);
        e_t2 = GetLastError();

        SetLastError(S131_SENT);
        rn1 = EnumResourceNamesExW(g_k32, MAKEINTRESOURCEW(16), s131_enum_res_name_first, (LONG_PTR)&first_name, 0, 0);
        e_n1 = GetLastError();

        if (first_name) {
            SetLastError(S131_SENT);
            rl1 = EnumResourceLanguagesExW(g_k32, MAKEINTRESOURCEW(16), first_name, s131_enum_res_lang_stop, (LONG_PTR)&c3, 0, 0);
            e_l1 = GetLastError();
        }

        SetLastError(S131_SENT);
        rn_miss = EnumResourceNamesExW(g_k32, (LPCWSTR)(ULONG_PTR)65432, s131_enum_res_name_first, (LONG_PTR)&first_name, 0, 0);
        e_miss = GetLastError();

        SetLastError(S131_SENT);
        rt_badfl = EnumResourceTypesExW(g_k32, s131_enum_res_type_stop, (LONG_PTR)&c1, 0x8000u, 0);
        e_badfl = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("t1=%d/%s:%d t2=%d/%s:%d n1=%d/%s l1=%d/%s:%d miss=%d/%s bf=%d/%s",
            rt1, fe(e_t1, b1), c1, rt2, fe(e_t2, b2), c2,
            rn1, fe(e_n1, b3), rl1, fe(e_l1, b4), c3,
            rn_miss, fe(e_miss, b5), rt_badfl, fe(e_badfl, b6));
    }

    /* S131-WO-32: VerQueryValueW subblock quirks (\, "", \VarFileInfo\Translation, missing) */
    if (CASE("S131-WO-32.ver_queryvalue_subblocks_and_empty")) {
        DWORD hnd = 0xDEADBEEFu, sz, hnd_no = 0xDEADBEEFu, sz_no, e_no = 0;
        BOOL q_root = FALSE, q_emp = FALSE, q_tr = FALSE, q_miss = FALSE, q_str = FALSE;
        UINT l_root = 0, l_emp = 0, l_tr = 0, l_miss = 99, l_str = 0;
        void *p_root = NULL, *p_emp = NULL, *p_tr = NULL, *p_miss = NULL, *p_str = NULL;
        DWORD sig_ok = 0;
        char b1[16];

        sz = GetFileVersionInfoSizeW(L"kernel32.dll", &hnd);
        if (sz > 0) {
            void *buf = malloc(sz);
            if (buf && GetFileVersionInfoW(L"kernel32.dll", 0, sz, buf)) {
                q_root = VerQueryValueW(buf, L"\\", &p_root, &l_root);
                if (q_root && p_root && l_root >= sizeof(VS_FIXEDFILEINFO))
                    sig_ok = (((VS_FIXEDFILEINFO *)p_root)->dwSignature == 0xFEEF04BDu);
                q_emp  = VerQueryValueW(buf, L"", &p_emp, &l_emp);
                q_tr   = VerQueryValueW(buf, L"\\VarFileInfo\\Translation", &p_tr, &l_tr);
                if (q_tr && p_tr && l_tr >= 4) {
                    WORD *w = (WORD *)p_tr;
                    WCHAR sub[96];
                    _snwprintf(sub, 96, L"\\StringFileInfo\\%04x%04x\\CompanyName", w[0], w[1]);
                    q_str = VerQueryValueW(buf, sub, &p_str, &l_str);
                }
                q_miss = VerQueryValueW(buf, L"\\NoSuchBlock\\NoKey", &p_miss, &l_miss);
            }
            free(buf);
        }

        SetLastError(S131_SENT);
        sz_no = GetFileVersionInfoSizeW(L"C:\\s131_no_such_ver_file.dll", &hnd_no);
        e_no = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("sz=%d:h=%lu root=%d:%u,sig=%lu emp=%d:%u tr=%d:%d str=%d:%d miss=%d:%u no=%lu,h=%lu/%s",
            sz > 0, (unsigned long)hnd, q_root, l_root, (unsigned long)sig_ok,
            q_emp, l_emp, q_tr, l_tr >= 4, q_str, l_str > 0, q_miss, l_miss,
            (unsigned long)sz_no, (unsigned long)hnd_no, fe(e_no, b1));
    }

    /* S131-WO-33: CreateFileMappingW / MapViewOfFile unaligned offset, beyond EOF, FlushViewOfFile */
    if (CASE("S131-WO-33.k32_mapviewoffile_unaligned_and_beyond_eof")) {
        WCHAR fp[MAX_PATH];
        HANDLE hf, hm_ro_big = NULL, hm = NULL;
        void *v_ua = NULL, *v_big = NULL, *v_off = NULL, *v_ok = NULL;
        DWORD e_robig = 0, e_ua = 0, e_big = 0, e_off = 0, e_fln = 0;
        BOOL fl_ok = FALSE, fl_nul = FALSE;
        char b1[16], b2[16], b3[16], b4[16], b5[16];

        path_in(fp, L"s131_map.bin");
        write_file_bytes(fp, "0123456789ABCDEF", 16);

        hf = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            SetLastError(S131_SENT);
            hm_ro_big = CreateFileMappingW(hf, NULL, PAGE_READONLY, 0, 128u * 1024u, NULL);
            e_robig = GetLastError();
            if (hm_ro_big) CloseHandle(hm_ro_big);

            hm = CreateFileMappingW(hf, NULL, PAGE_READONLY, 0, 0, NULL);
            if (hm) {
                SetLastError(S131_SENT);
                v_ua = MapViewOfFile(hm, FILE_MAP_READ, 0, 4096, 0);
                e_ua = GetLastError();

                SetLastError(S131_SENT);
                v_big = MapViewOfFile(hm, FILE_MAP_READ, 0, 0, 128u * 1024u);
                e_big = GetLastError();

                SetLastError(S131_SENT);
                v_off = MapViewOfFile(hm, FILE_MAP_READ, 0, 64u * 1024u, 0);
                e_off = GetLastError();

                v_ok = MapViewOfFile(hm, FILE_MAP_READ, 0, 0, 16);
                if (v_ok) {
                    fl_ok = FlushViewOfFile(v_ok, 16);
                    UnmapViewOfFile(v_ok);
                }
                CloseHandle(hm);
            }
            CloseHandle(hf);
        }

        SetLastError(S131_SENT);
        fl_nul = FlushViewOfFile(NULL, 0);
        e_fln = GetLastError();
        DeleteFileW(fp);

        g_ret = 1; g_err = 0;
        ROW("robig=%d/%s ua=%d/%s big=%d/%s off=%d/%s ok=%d fl=%d fln=%d/%s",
            hm_ro_big != NULL, fe(e_robig, b1), v_ua != NULL, fe(e_ua, b2),
            v_big != NULL, fe(e_big, b3), v_off != NULL, fe(e_off, b4),
            v_ok != NULL, fl_ok, fl_nul, fe(e_fln, b5));
    }

    /* S131-WO-34: LoadLibraryExW DATAFILE low bits, GetModuleFileNameW, GetProcAddress ordinal 0/65535/""/NULL */
    if (CASE("S131-WO-34.k32_loadlib_datafile_and_getprocaddr_ord")) {
        HMODULE hdf = LoadLibraryExW(L"kernel32.dll", NULL, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        WCHAR fn[MAX_PATH];
        DWORD n_fn = 0, e_fn = 0, e_o0 = 0, e_o65 = 0, e_emp = 0, e_nul = 0;
        FARPROC p_o0, p_o65, p_emp, p_nul;
        ULONG_PTR lowbits = (ULONG_PTR)hdf & 3u;
        char b1[16], b2[16], b3[16], b4[16], b5[16];

        if (hdf) {
            SetLastError(S131_SENT);
            n_fn = GetModuleFileNameW(hdf, fn, MAX_PATH);
            e_fn = GetLastError();
            FreeLibrary(hdf);
        }

        SetLastError(S131_SENT); p_o0  = GetProcAddress(g_k32, (LPCSTR)(ULONG_PTR)0);     e_o0  = GetLastError();
        SetLastError(S131_SENT); p_o65 = GetProcAddress(g_k32, (LPCSTR)(ULONG_PTR)65535); e_o65 = GetLastError();
        SetLastError(S131_SENT); p_emp = GetProcAddress(g_k32, "");                        e_emp = GetLastError();
        SetLastError(S131_SENT); p_nul = GetProcAddress(NULL, "CreateFileW");              e_nul = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("df=%d:lb=%lu fn=%d/%s o0=%d/%s o65=%d/%s emp=%d/%s nul=%d/%s",
            hdf != NULL, (unsigned long)lowbits, n_fn > 0, fe(e_fn, b1),
            p_o0 != NULL, fe(e_o0, b2), p_o65 != NULL, fe(e_o65, b3),
            p_emp != NULL, fe(e_emp, b4), p_nul != NULL, fe(e_nul, b5));
    }

    /* S131-WO-35: VirtualLock / VirtualUnlock double-unlock/NULL/size0 & VirtualQuery NULL/0x1000 */
    if (CASE("S131-WO-35.k32_virtual_lock_unlock_and_query_working")) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        BOOL l_ok = FALSE, u_ok = FALSE, u_dup = FALSE, l_nul = FALSE, l_z0 = FALSE;
        DWORD e_dup = 0, e_nul = 0, e_z0 = 0;
        MEMORY_BASIC_INFORMATION m0, m1;
        SIZE_T q0, q1;
        char b1[16], b2[16], b3[16];

        if (p) {
            l_ok = VirtualLock(p, 4096);
            u_ok = VirtualUnlock(p, 4096);
            SetLastError(S131_SENT);
            u_dup = VirtualUnlock(p, 4096);
            e_dup = GetLastError();

            SetLastError(S131_SENT);
            l_z0 = VirtualLock(p, 0);
            e_z0 = GetLastError();
            VirtualFree(p, 0, MEM_RELEASE);
        }
        SetLastError(S131_SENT);
        l_nul = VirtualLock(NULL, 4096);
        e_nul = GetLastError();

        memset(&m0, 0, sizeof m0); memset(&m1, 0, sizeof m1);
        q0 = VirtualQuery(NULL, &m0, sizeof m0);
        q1 = VirtualQuery((void *)(ULONG_PTR)0x1000u, &m1, sizeof m1);

        g_ret = 1; g_err = 0;
        ROW("l=%d u=%d dup=%d/%s z0=%d/%s nul=%d/%s q0=%d:%lX,%d q1=%d:%lX",
            l_ok, u_ok, u_dup, fe(e_dup, b1), l_z0, fe(e_z0, b2), l_nul, fe(e_nul, b3),
            q0 > 0, (unsigned long)m0.State, m0.RegionSize >= 65536,
            q1 > 0, (unsigned long)m1.State);
    }

    /* S131-WO-36: RtlImageNtHeader valid/zero/bad-lfanew & RtlImageDirectoryEntryToData export/oob */
    if (CASE("S131-WO-36.nt_ldr_find_resource_and_image_nt_hdrs")) {
        typedef PIMAGE_NT_HEADERS (NTAPI *fn_inth)(PVOID);
        typedef PVOID (NTAPI *fn_ided)(PVOID, BOOLEAN, USHORT, PULONG);
        fn_inth p_inth = (fn_inth)GET(g_nt, "RtlImageNtHeader");
        fn_ided p_ided = (fn_ided)GET(g_nt, "RtlImageDirectoryEntryToData");
        BYTE fake_z[256], fake_mz[256];
        PIMAGE_NT_HEADERS h_self = NULL, h_z = NULL, h_mz = NULL;
        PVOID d_exp = NULL, d_oob = NULL;
        ULONG sz_exp = 0, sz_oob = 99;
        DWORD sig = 0;

        memset(fake_z, 0, sizeof fake_z);
        memset(fake_mz, 0, sizeof fake_mz);
        fake_mz[0] = 'M'; fake_mz[1] = 'Z';
        *(DWORD *)(fake_mz + 0x3C) = 0x40;
        memcpy(fake_mz + 0x40, "NOPE", 4);

        if (p_inth) {
            h_self = p_inth(GetModuleHandleW(NULL));
            if (h_self) sig = h_self->Signature;
            h_z  = p_inth(fake_z);
            h_mz = p_inth(fake_mz);
        }
        if (p_ided) {
            d_exp = p_ided(g_k32, TRUE, IMAGE_DIRECTORY_ENTRY_EXPORT, &sz_exp);
            d_oob = p_ided(g_k32, TRUE, 99, &sz_oob);
        }

        g_ret = 1; g_err = 0;
        ROW("self=%d:%08lX z=%d mz=%d exp=%d:%d oob=%d:%lu",
            h_self != NULL, (unsigned long)sig, h_z != NULL, h_mz != NULL,
            d_exp != NULL, sz_exp > 0, d_oob != NULL, (unsigned long)sz_oob);
    }
}

/* ============================================================================
 * GROUP 5: Registry / INI / Locale / NLS / Time / Env / Strings (S131-WO-37..48)
 * ============================================================================ */

static void grp_s131_regnls(int arg)
{
    (void)arg;

    /* S131-WO-37: RegCreateKeyExW REG_OPTION_VOLATILE under non-volatile & non-volatile under volatile, slashes */
    if (CASE("S131-WO-37.advapi_reg_volatile_and_path_slashes")) {
        static const WCHAR base[] = L"Software\\TitaniaS131Reg37";
        HKEY hk = NULL, hv = NULL, hnv = NULL, ht = NULL, hdd = NULL, hlead = NULL, hwow = NULL;
        LONG r_base, r_vol = -1, r_nvu = -1, r_tbs = -1, r_dbs = -1, r_lead = -1, r_wow = -1;

        RegDeleteTreeW(HKEY_CURRENT_USER, base);
        r_base = RegCreateKeyExW(HKEY_CURRENT_USER, base, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
        if (r_base == 0 && hk) {
            r_vol = RegCreateKeyExW(hk, L"VolKey", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hv, NULL);
            if (r_vol == 0 && hv) {
                r_nvu = RegCreateKeyExW(hv, L"NonVolChild", 0, NULL, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, NULL, &hnv, NULL);
                if (hnv) RegCloseKey(hnv);
                RegCloseKey(hv);
            }
            r_tbs  = RegCreateKeyExW(hk, L"SubA\\", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &ht, NULL);
            if (ht) RegCloseKey(ht);
            r_dbs  = RegCreateKeyExW(hk, L"SubA\\\\SubB", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hdd, NULL);
            if (hdd) RegCloseKey(hdd);
            r_lead = RegCreateKeyExW(hk, L"\\LeadSub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hlead, NULL);
            if (hlead) RegCloseKey(hlead);
            r_wow  = RegCreateKeyExW(hk, L"WowBoth", 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_32KEY | KEY_WOW64_64KEY, NULL, &hwow, NULL);
            if (hwow) RegCloseKey(hwow);
            RegCloseKey(hk);
        }
        RegDeleteTreeW(HKEY_CURRENT_USER, base);

        g_ret = 1; g_err = 0;
        ROW("vol=%ld nvu=%ld tbs=%ld dbs=%ld lead=%ld wow=%ld",
            r_vol, r_nvu, r_tbs, r_dbs, r_lead, r_wow);
    }

    /* S131-WO-38: RegEnumKeyExW & RegEnumValueW exact-fit vs 1-short buffer & data-short behavior */
    if (CASE("S131-WO-38.advapi_reg_enum_exact_vs_1short_buf")) {
        static const WCHAR base[] = L"Software\\TitaniaS131Reg38";
        HKEY hk = NULL, hs = NULL;
        WCHAR buf[32];
        BYTE dbuf[32];
        DWORD ck_ex = 5, ck_sh = 4, ck_0 = 0;
        DWORD cv_ex = 5, cv_sh = 4, dv_ex = 12, dv_sh = 3, ty = 0;
        LONG rk_ex = -1, rk_sh = -1, rk_0 = -1, rv_ex = -1, rv_sh = -1, rv_ds = -1;
        DWORD cv_ds = 16;

        RegDeleteTreeW(HKEY_CURRENT_USER, base);
        if (RegCreateKeyExW(HKEY_CURRENT_USER, base, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0 && hk) {
            if (RegCreateKeyExW(hk, L"ABCD", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hs, NULL) == 0 && hs) RegCloseKey(hs);
            RegSetValueExW(hk, L"VAL1", 0, REG_SZ, (const BYTE *)L"HELLO", 12);

            rk_ex = RegEnumKeyExW(hk, 0, buf, &ck_ex, NULL, NULL, NULL, NULL);
            rk_sh = RegEnumKeyExW(hk, 0, buf, &ck_sh, NULL, NULL, NULL, NULL);
            rk_0  = RegEnumKeyExW(hk, 0, buf, &ck_0,  NULL, NULL, NULL, NULL);

            rv_ex = RegEnumValueW(hk, 0, buf, &cv_ex, NULL, &ty, dbuf, &dv_ex);
            rv_sh = RegEnumValueW(hk, 0, buf, &cv_sh, NULL, &ty, NULL, NULL);
            rv_ds = RegEnumValueW(hk, 0, buf, &cv_ds, NULL, &ty, dbuf, &dv_sh);
            RegCloseKey(hk);
        }
        RegDeleteTreeW(HKEY_CURRENT_USER, base);

        g_ret = 1; g_err = 0;
        ROW("k=ex:%ld/%lu,sh:%ld/%lu,z:%ld/%lu v=ex:%ld/%lu/%lu,sh:%ld/%lu,ds:%ld/%lu/%lu",
            rk_ex, (unsigned long)ck_ex, rk_sh, (unsigned long)ck_sh, rk_0, (unsigned long)ck_0,
            rv_ex, (unsigned long)cv_ex, (unsigned long)dv_ex,
            rv_sh, (unsigned long)cv_sh, rv_ds, (unsigned long)cv_ds, (unsigned long)dv_sh);
    }

    /* S131-WO-39: RegSaveKeyExW bad args, RegNotifyChangeKeyValue bad args, RegSetValueExW cbData=0 NULL */
    if (CASE("S131-WO-39.advapi_reg_savekeyex_and_notify_badargs")) {
        static const WCHAR base[] = L"Software\\TitaniaS131Reg39";
        HKEY hk = NULL;
        LONG r_n_ev = -1, r_n_f0 = -1, r_n_fb = -1, r_n_hk = -1, r_sv_n = -1, r_sv_f = -1;
        LONG r_sb0 = -1, r_ss0 = -1;
        DWORD qb_sz = 99, qs_sz = 99, qb_ty = 0, qs_ty = 0;

        RegDeleteTreeW(HKEY_CURRENT_USER, base);
        if (RegCreateKeyExW(HKEY_CURRENT_USER, base, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0 && hk) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            r_n_ev = RegNotifyChangeKeyValue(hk, FALSE, REG_NOTIFY_CHANGE_NAME, NULL, TRUE);
            r_n_f0 = RegNotifyChangeKeyValue(hk, FALSE, 0, ev, TRUE);
            r_n_fb = RegNotifyChangeKeyValue(hk, FALSE, 0xFFFFu, ev, TRUE);
            r_n_hk = RegNotifyChangeKeyValue(NULL, FALSE, REG_NOTIFY_CHANGE_NAME, ev, TRUE);
            if (ev) CloseHandle(ev);

            r_sv_n = RegSaveKeyExW(hk, NULL, NULL, REG_STANDARD_FORMAT);
            r_sv_f = RegSaveKeyExW(hk, L"C:\\s131_nosuchdir_xyz\\hive.dat", NULL, 0x9999u);

            r_sb0  = RegSetValueExW(hk, L"Bin0", 0, REG_BINARY, NULL, 0);
            r_ss0  = RegSetValueExW(hk, L"Sz0",  0, REG_SZ,     NULL, 0);
            RegQueryValueExW(hk, L"Bin0", NULL, &qb_ty, NULL, &qb_sz);
            RegQueryValueExW(hk, L"Sz0",  NULL, &qs_ty, NULL, &qs_sz);
            RegCloseKey(hk);
        }
        RegDeleteTreeW(HKEY_CURRENT_USER, base);

        g_ret = 1; g_err = 0;
        ROW("n=ev:%ld,f0:%ld,fb:%ld,hk:%ld sv=n:%ld,f:%ld s0=b:%ld/%lu,s:%ld/%lu",
            r_n_ev, r_n_f0, r_n_fb, r_n_hk, r_sv_n, r_sv_f,
            r_sb0, (unsigned long)qb_sz, r_ss0, (unsigned long)qs_sz);
    }

    /* S131-WO-40: LCMapStringEx fullwidth/halfwidth/katakana/hiragana, conflict flags, in-place */
    if (CASE("S131-WO-40.nls_lcmapstringex_width_kana_inplace")) {
        WCHAR fw[32] = {0}, hw[32] = {0}, kk[32] = {0}, hk[32] = {0}, inp[16] = L"aBc";
        WCHAR hira[2] = { 0x3042, 0 }; /* Hiragana A */
        int n_fw, n_hw, n_kk, n_hk, n_cf, n_ip_up, n_ip_sk, n_sz;
        DWORD e_cf = 0, e_ip_sk = 0;
        char hw_a[32], inp_a[16], b1[16], b2[16];

        n_sz = LCMapStringEx(L"ja-JP", LCMAP_FULLWIDTH, L"Ab1", -1, NULL, 0, NULL, NULL, 0);
        n_fw = LCMapStringEx(L"ja-JP", LCMAP_FULLWIDTH, L"Ab1", -1, fw, 32, NULL, NULL, 0);
        n_hw = LCMapStringEx(L"ja-JP", LCMAP_HALFWIDTH, fw, -1, hw, 32, NULL, NULL, 0);
        w2a(hw, hw_a, sizeof hw_a);

        n_kk = LCMapStringEx(L"ja-JP", LCMAP_KATAKANA, hira, -1, kk, 32, NULL, NULL, 0);
        n_hk = LCMapStringEx(L"ja-JP", LCMAP_HIRAGANA, kk, -1, hk, 32, NULL, NULL, 0);

        SetLastError(S131_SENT);
        n_cf = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE | LCMAP_LOWERCASE, L"a", -1, hw, 32, NULL, NULL, 0);
        e_cf = GetLastError();

        n_ip_up = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, inp, 3, inp, 3, NULL, NULL, 0);
        w2a(inp, inp_a, sizeof inp_a);

        SetLastError(S131_SENT);
        n_ip_sk = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_SORTKEY, inp, 3, inp, 16, NULL, NULL, 0);
        e_ip_sk = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("sz=%d fw=%d:%04X hw=%d:%s kk=%d:%04X hk=%d:%04X cf=%d/%s ip=%d:%s,sk=%d/%s",
            n_sz, n_fw, (unsigned)fw[0], n_hw, hw_a,
            n_kk, (unsigned)kk[0], n_hk, (unsigned)hk[0],
            n_cf, fe(e_cf, b1), n_ip_up, inp_a, n_ip_sk, fe(e_ip_sk, b2));
    }

    /* S131-WO-41: CompareStringEx SORT_DIGITSASNUMBERS, LINGUISTIC_IGNORECASE, embedded NUL, IGNORESYMBOLS */
    if (CASE("S131-WO-41.nls_comparestringex_digits_ling_nul")) {
        int c_dig, c_nodig, c_sym, c_nul, c_ling, c_badloc;
        WCHAR nul_a[3] = { L'a', 0, L'b' }, nul_b[3] = { L'a', 0, L'c' };
        DWORD e_bl = 0;
        char b1[16];

        c_dig   = CompareStringEx(L"en-US", 0x00000008u /* SORT_DIGITSASNUMBERS */, L"file2", -1, L"file10", -1, NULL, NULL, 0);
        c_nodig = CompareStringEx(L"en-US", 0, L"file2", -1, L"file10", -1, NULL, NULL, 0);
        c_sym   = CompareStringEx(L"en-US", NORM_IGNORESYMBOLS, L"a-b", -1, L"ab", -1, NULL, NULL, 0);
        c_nul   = CompareStringEx(LOCALE_NAME_INVARIANT, 0, nul_a, 3, nul_b, 3, NULL, NULL, 0);
        c_ling  = CompareStringEx(L"en-US", 0x00000010u /* LINGUISTIC_IGNORECASE */, L"Hello", -1, L"hELLO", -1, NULL, NULL, 0);

        SetLastError(S131_SENT);
        c_badloc = CompareStringEx(L"zz-INVALID-LOCALE-999", 0, L"a", -1, L"b", -1, NULL, NULL, 0);
        e_bl = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("dig=%d nodig=%d sym=%d nul=%d ling=%d bad=%d/%s",
            c_dig, c_nodig, c_sym, c_nul, c_ling, c_badloc, fe(e_bl, b1));
    }

    /* S131-WO-42: FoldStringW PRECOMPOSED, COMPOSITE, EXPAND_LIGATURES, FOLDCZONE, FOLDDIGITS, conflict */
    if (CASE("S131-WO-42.nls_foldstringw_composite_compat_digits")) {
        WCHAR s_dec[3] = { L'e', 0x0301, 0 }, s_pre[2] = { 0x00E9, 0 };
        WCHAR s_lig[3] = { 0x00C6, 0x00DF, 0 }; /* AE + sharp-s */
        WCHAR s_cz[3]  = { 0xFF21, 0x00B2, 0 }; /* fullwidth A + superscript 2 */
        WCHAR s_dg[4]  = { 0x0660, 0x0661, 0x0662, 0 }; /* Arabic-Indic 012 */
        WCHAR out[16];
        int r_pre, r_cmp, r_lig, r_cz, r_dg, r_cf, r_ip, r_sz0;
        DWORD e_cf = 0, e_ip = 0;
        char lig_a[16], cz_a[16], dg_a[16], b1[16], b2[16];

        r_sz0 = FoldStringW(MAP_PRECOMPOSED, s_dec, -1, NULL, 0);
        r_pre = FoldStringW(MAP_PRECOMPOSED, s_dec, -1, out, 16);
        WCHAR pre0 = out[0];
        r_cmp = FoldStringW(MAP_COMPOSITE, s_pre, -1, out, 16);
        WCHAR cmp0 = out[0], cmp1 = out[1];
        r_lig = FoldStringW(MAP_EXPAND_LIGATURES, s_lig, -1, out, 16); w2a(out, lig_a, sizeof lig_a);
        r_cz  = FoldStringW(MAP_FOLDCZONE, s_cz, -1, out, 16);        w2a(out, cz_a, sizeof cz_a);
        r_dg  = FoldStringW(MAP_FOLDDIGITS, s_dg, -1, out, 16);       w2a(out, dg_a, sizeof dg_a);

        SetLastError(S131_SENT);
        r_cf = FoldStringW(MAP_PRECOMPOSED | MAP_COMPOSITE, s_dec, -1, out, 16);
        e_cf = GetLastError();

        wcscpy(out, L"abc");
        SetLastError(S131_SENT);
        r_ip = FoldStringW(MAP_FOLDDIGITS, out, 3, out, 3);
        e_ip = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("sz0=%d pre=%d:%04X cmp=%d:%04X,%04X lig=%d:%s cz=%d:%s dg=%d:%s cf=%d/%s ip=%d/%s",
            r_sz0, r_pre, (unsigned)pre0, r_cmp, (unsigned)cmp0, (unsigned)cmp1,
            r_lig, lig_a, r_cz, cz_a, r_dg, dg_a, r_cf, fe(e_cf, b1), r_ip, fe(e_ip, b2));
    }

    /* S131-WO-43: IdnToAscii / IdnToUnicode punycode roundtrip, STD3 underscore, empty, trailing dot, bad */
    if (CASE("S131-WO-43.nls_idn_ascii_unicode_punycode_edges")) {
        HMODULE hnm = LoadLibraryW(L"normaliz.dll");
        typedef int (WINAPI *fn_idn)(DWORD, LPCWSTR, int, LPWSTR, int);
        fn_idn p_a = hnm ? (fn_idn)GET(hnm, "IdnToAscii") : NULL;
        fn_idn p_u = hnm ? (fn_idn)GET(hnm, "IdnToUnicode") : NULL;
        WCHAR munchen[] = { L'm', 0x00FC, L'n', L'c', L'h', L'e', L'n', L'.', L'd', L'e', 0 };
        WCHAR out[128] = {0}, rt[128] = {0};
        int n_sz0 = -1, n_asc = -1, n_uni = -1, n_std3 = -1, n_emp = -1, n_dot = -1, n_bad = -1;
        DWORD e_std3 = 0, e_emp = 0, e_bad = 0;
        int rt_ok = 0;
        char asc_a[64] = "", dot_a[64] = "", b1[16], b2[16], b3[16];

        if (p_a && p_u) {
            n_sz0 = p_a(0, munchen, -1, NULL, 0);
            n_asc = p_a(0, munchen, -1, out, 128);
            w2a(out, asc_a, sizeof asc_a);
            n_uni = p_u(0, out, -1, rt, 128);
            rt_ok = (n_uni > 0 && wcscmp(rt, munchen) == 0);

            SetLastError(S131_SENT);
            n_std3 = p_a(0x2 /* IDN_USE_STD3_ASCII_RULES */, L"a_b.com", -1, out, 128);
            e_std3 = GetLastError();

            SetLastError(S131_SENT);
            n_emp = p_a(0, L"", -1, out, 128);
            e_emp = GetLastError();

            n_dot = p_a(0, L"example.com.", -1, out, 128);
            w2a(out, dot_a, sizeof dot_a);

            SetLastError(S131_SENT);
            n_bad = p_u(0, L"xn--!!!.com", -1, out, 128);
            e_bad = GetLastError();
        }
        if (hnm) FreeLibrary(hnm);

        g_ret = 1; g_err = 0;
        ROW("sz0=%d asc=%d:%s uni=%d:%d std3=%d/%s emp=%d/%s dot=%d:%s bad=%d/%s",
            n_sz0, n_asc, asc_a, n_uni, rt_ok, n_std3, fe(e_std3, b1),
            n_emp, fe(e_emp, b2), n_dot, dot_a, n_bad, fe(e_bad, b3));
    }

    /* S131-WO-44: GetDateFormatEx / GetTimeFormatEx / GetNumberFormatEx / GetCurrencyFormatEx custom pictures */
    if (CASE("S131-WO-44.nls_date_time_num_curr_custom_pics")) {
        SYSTEMTIME st = { 2025, 3, 0, 9, 14, 5, 7, 0 };
        SYSTEMTIME st_bad = { 2025, 13, 0, 1, 0, 0, 0, 0 };
        WCHAR d1[64] = {0}, t1[64] = {0}, n1[64] = {0}, c1[64] = {0};
        int rd, rd0, rd_bad, rt, rn, rn_bad, rc;
        DWORD e_db = 0, e_nb = 0;
        char da[64], ta[64], na[64], ca[64], b1[16], b2[16];

        rd0 = GetDateFormatEx(L"en-US", 0, &st, L"yyyy'-'MM'-'dd", NULL, 0, NULL);
        rd  = GetDateFormatEx(L"en-US", 0, &st, L"yyyy'-'MM'-'dd", d1, 64, NULL);
        w2a(d1, da, sizeof da);

        SetLastError(S131_SENT);
        rd_bad = GetDateFormatEx(L"en-US", 0, &st_bad, L"yyyy", d1, 64, NULL);
        e_db = GetLastError();

        rt = GetTimeFormatEx(L"en-US", 0, &st, L"HH':'mm':'ss", t1, 64);
        w2a(t1, ta, sizeof ta);

        rn = GetNumberFormatEx(L"en-US", 0, L"-1234567.89", NULL, n1, 64);
        w2a(n1, na, sizeof na);

        SetLastError(S131_SENT);
        rn_bad = GetNumberFormatEx(L"en-US", 0, L"12abc", NULL, n1, 64);
        e_nb = GetLastError();

        rc = GetCurrencyFormatEx(L"en-US", 0, L"1234.5", NULL, c1, 64);
        w2a(c1, ca, sizeof ca);

        g_ret = 1; g_err = 0;
        ROW("d=%d,%d:%s db=%d/%s t=%d:%s n=%d:%s nb=%d/%s c=%d:%s",
            rd0, rd, da, rd_bad, fe(e_db, b1), rt, ta, rn, na, rn_bad, fe(e_nb, b2), rc, ca);
    }

    /* S131-WO-45: SystemTimeToTzSpecificLocalTime / TzSpecificLocalTimeToSystemTime DST boundary & invalid ST */
    if (CASE("S131-WO-45.time_tz_specific_dst_and_invalid_st")) {
        TIME_ZONE_INFORMATION tzi;
        SYSTEMTIME utc_w = { 2025, 1, 0, 15, 12, 0, 0, 0 }; /* Winter -> EST (-5h) = 07:00 */
        SYSTEMTIME utc_s = { 2025, 7, 0, 15, 12, 0, 0, 0 }; /* Summer -> EDT (-4h) = 08:00 */
        SYSTEMTIME loc_gap = { 2025, 3, 0, 9, 2, 30, 0, 0 }; /* Spring-forward gap 02:30 */
        SYSTEMTIME loc_amb = { 2025, 11, 0, 2, 1, 30, 0, 0 }; /* Fall-back ambiguous 01:30 */
        SYSTEMTIME bad_st = { 2025, 2, 0, 30, 0, 0, 0, 0 };
        SYSTEMTIME out_w, out_s, out_gap, out_amb, out_bad;
        BOOL rw, rs, rg, ra, rb;
        DWORD e_b = 0;
        char b1[16];

        memset(&tzi, 0, sizeof tzi);
        tzi.Bias = 300; /* UTC-5 */
        /* DST starts 2nd Sunday of March at 02:00 */
        tzi.DaylightDate.wMonth = 3; tzi.DaylightDate.wDayOfWeek = 0; tzi.DaylightDate.wDay = 2; tzi.DaylightDate.wHour = 2;
        tzi.DaylightBias = -60;
        /* Standard starts 1st Sunday of November at 02:00 */
        tzi.StandardDate.wMonth = 11; tzi.StandardDate.wDayOfWeek = 0; tzi.StandardDate.wDay = 1; tzi.StandardDate.wHour = 2;
        tzi.StandardBias = 0;

        memset(&out_w, 0, sizeof out_w); memset(&out_s, 0, sizeof out_s);
        memset(&out_gap, 0, sizeof out_gap); memset(&out_amb, 0, sizeof out_amb);
        rw = SystemTimeToTzSpecificLocalTime(&tzi, &utc_w, &out_w);
        rs = SystemTimeToTzSpecificLocalTime(&tzi, &utc_s, &out_s);
        rg = TzSpecificLocalTimeToSystemTime(&tzi, &loc_gap, &out_gap);
        ra = TzSpecificLocalTimeToSystemTime(&tzi, &loc_amb, &out_amb);

        SetLastError(S131_SENT);
        rb = SystemTimeToTzSpecificLocalTime(&tzi, &bad_st, &out_bad);
        e_b = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("w=%d:%u:%02u s=%d:%u:%02u gap=%d:%u:%02u amb=%d:%u:%02u bad=%d/%s",
            rw, out_w.wHour, out_w.wMinute, rs, out_s.wHour, out_s.wMinute,
            rg, out_gap.wHour, out_gap.wMinute, ra, out_amb.wHour, out_amb.wMinute,
            rb, fe(e_b, b1));
    }

    /* S131-WO-46: MultiByteToWideChar / WideCharToMultiByte CP_UTF8 flags, lpDefaultChar, lone surrogates */
    if (CASE("S131-WO-46.nls_mbwc_wcmb_utf8_flags_defaultchar")) {
        const char overlong[2] = { (char)0xC0, (char)0xAF };
        const char lone_u8[3]  = { (char)0xED, (char)0xA0, (char)0x80 };
        WCHAR lone_u16[2] = { 0xD800, L'A' };
        WCHAR wb[8] = {0};
        char  mb[16] = {0};
        BOOL used = FALSE;
        int m_pre, m_err_ol, m_rep_ol, m_err_ls, w_def, w_used, w_err_ls, w_rep_ls;
        DWORD e_pre, e_eol, e_els, e_wdef, e_wusd, e_wels;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16];

        SetLastError(S131_SENT);
        m_pre = MultiByteToWideChar(CP_UTF8, MB_PRECOMPOSED, "a", 1, wb, 8);
        e_pre = GetLastError();

        SetLastError(S131_SENT);
        m_err_ol = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, overlong, 2, wb, 8);
        e_eol = GetLastError();

        m_rep_ol = MultiByteToWideChar(CP_UTF8, 0, overlong, 2, wb, 8);
        WCHAR rep0 = wb[0], rep1 = wb[1];

        SetLastError(S131_SENT);
        m_err_ls = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, lone_u8, 3, wb, 8);
        e_els = GetLastError();

        SetLastError(S131_SENT);
        w_def = WideCharToMultiByte(CP_UTF8, 0, L"a", 1, mb, 16, "?", NULL);
        e_wdef = GetLastError();

        SetLastError(S131_SENT);
        w_used = WideCharToMultiByte(CP_UTF8, 0, L"a", 1, mb, 16, NULL, &used);
        e_wusd = GetLastError();

        SetLastError(S131_SENT);
        w_err_ls = WideCharToMultiByte(CP_UTF8, 0x80 /* WC_ERR_INVALID_CHARS */, lone_u16, 2, mb, 16, NULL, NULL);
        e_wels = GetLastError();

        w_rep_ls = WideCharToMultiByte(CP_UTF8, 0, lone_u16, 2, mb, 16, NULL, NULL);

        g_ret = 1; g_err = 0;
        ROW("pre=%d/%s eol=%d/%s rol=%d:%04X,%04X els=%d/%s wdef=%d/%s wusd=%d/%s wels=%d/%s wrls=%d:%02X%02X%02X%02X",
            m_pre, fe(e_pre, b1), m_err_ol, fe(e_eol, b2),
            m_rep_ol, (unsigned)rep0, (unsigned)rep1, m_err_ls, fe(e_els, b3),
            w_def, fe(e_wdef, b4), w_used, fe(e_wusd, b5),
            w_err_ls, fe(e_wels, b6), w_rep_ls,
            (unsigned)(BYTE)mb[0], (unsigned)(BYTE)mb[1], (unsigned)(BYTE)mb[2], (unsigned)(BYTE)mb[3]);
    }

    /* S131-WO-47: GetPrivateProfileIntW, quote stripping, GetPrivateProfileSectionNamesW truncation */
    if (CASE("S131-WO-47.k32_ini_int_section_names_and_quotes")) {
        WCHAR ini[MAX_PATH], out[64];
        static const char body[] =
            "[S1]\r\n"
            "hex=0x10\r\n"
            "neg=-42\r\n"
            "emp=\r\n"
            "dq=\"hello\"\r\n"
            "sq='world'\r\n"
            "mq=\"abc'\r\n"
            "[LongSectionTwo]\r\n"
            "k=v\r\n";
        UINT i_hex, i_neg, i_emp, i_mis;
        DWORD n_dq, n_sq, n_mq, n_sn_sh, n_sn_ok;
        char sdq[32], ssq[32], smq[32];

        path_in(ini, L"s131_ini.ini");
        write_file_bytes(ini, body, (DWORD)(sizeof body - 1));

        i_hex = GetPrivateProfileIntW(L"S1", L"hex", 99, ini);
        i_neg = GetPrivateProfileIntW(L"S1", L"neg", 99, ini);
        i_emp = GetPrivateProfileIntW(L"S1", L"emp", 99, ini);
        i_mis = GetPrivateProfileIntW(L"S1", L"missing", 77, ini);

        n_dq = GetPrivateProfileStringW(L"S1", L"dq", L"", out, 64, ini); w2a(out, sdq, sizeof sdq);
        n_sq = GetPrivateProfileStringW(L"S1", L"sq", L"", out, 64, ini); w2a(out, ssq, sizeof ssq);
        n_mq = GetPrivateProfileStringW(L"S1", L"mq", L"", out, 64, ini); w2a(out, smq, sizeof smq);

        n_sn_sh = GetPrivateProfileSectionNamesW(out, 8, ini);
        n_sn_ok = GetPrivateProfileSectionNamesW(out, 64, ini);
        DeleteFileW(ini);

        g_ret = 1; g_err = 0;
        ROW("i=%u,%d,%u,%u q=%lu:%s,%lu:%s,%lu:%s sn=%lu,%lu",
            i_hex, (int)i_neg, i_emp, i_mis,
            (unsigned long)n_dq, sdq, (unsigned long)n_sq, ssq, (unsigned long)n_mq, smq,
            (unsigned long)n_sn_sh, (unsigned long)n_sn_ok);
    }

    /* S131-WO-48: Env vars: hidden =X: drive var, empty value vs delete, A=B invalid name, nSize=0 */
    if (CASE("S131-WO-48.k32_env_block_and_get_env_case_empty")) {
        WCHAR buf[32];
        BOOL s_drv, s_emp, s_bad;
        DWORD g_drv, g_emp0, g_emp, g_del, g_empty_name, e_bad = 0, e_del = 0, e_ename = 0;
        char drv_a[32], b1[16], b2[16], b3[16];

        s_drv = SetEnvironmentVariableW(L"=S:", L"C:\\s131");
        g_drv = GetEnvironmentVariableW(L"=S:", buf, 32);
        w2a(buf, drv_a, sizeof drv_a);
        SetEnvironmentVariableW(L"=S:", NULL);

        s_emp = SetEnvironmentVariableW(L"S131_EMP", L"");
        SetLastError(S131_SENT);
        g_emp0 = GetEnvironmentVariableW(L"S131_EMP", NULL, 0);
        g_emp  = GetEnvironmentVariableW(L"S131_EMP", buf, 32);
        SetEnvironmentVariableW(L"S131_EMP", NULL);
        SetLastError(S131_SENT);
        g_del = GetEnvironmentVariableW(L"S131_EMP", buf, 32);
        e_del = GetLastError();

        SetLastError(S131_SENT);
        s_bad = SetEnvironmentVariableW(L"S131=BAD", L"1");
        e_bad = GetLastError();

        SetLastError(S131_SENT);
        g_empty_name = GetEnvironmentVariableW(L"", buf, 32);
        e_ename = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("drv=%d:%lu:%s emp=%d:%lu,%lu del=%lu/%s bad=%d/%s ename=%lu/%s",
            s_drv, (unsigned long)g_drv, drv_a, s_emp, (unsigned long)g_emp0, (unsigned long)g_emp,
            (unsigned long)g_del, fe(e_del, b1), s_bad, fe(e_bad, b2),
            (unsigned long)g_empty_name, fe(e_ename, b3));
    }
}

/* ============================================================================
 * GROUP 6: User32 / GDI / GDI+ / DWrite / ComCtl / Dialog / Shell (S131-WO-49..64)
 * ============================================================================ */

static BOOL CALLBACK s131_enum_props_stop(HWND h, LPWSTR s, HANDLE data, ULONG_PTR lp)
{
    int *cnt = (int *)lp;
    (void)h; (void)s; (void)data;
    (*cnt)++;
    return FALSE;
}

static int CALLBACK s131_dpa_cmp(const void *a, const void *b, LPARAM lp)
{
    INT_PTR va = (INT_PTR)a, vb = (INT_PTR)b;
    (void)lp;
    return (va < vb) ? -1 : (va > vb ? 1 : 0);
}

static void grp_s131_ui_gdi(int arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    /* S131-WO-49: CreateWindowExW CW_USEDEFAULT on overlapped vs popup vs child & child without parent */
    if (CASE("S131-WO-49.u32_createwindow_cw_usedefault_styles")) {
        static const WCHAR cls[] = L"S131_CWDefCls";
        HWND hov, hpop, hch, hch_nop;
        RECT rov, rpop, rch;
        DWORD e_nop = 0;
        int ov_pos = 0, pop_w = -1, pop_h = -1, ch_w = -1, ch_h = -1;
        char b1[16];

        s131_reg_class(cls, 0, 0);
        hov = CreateWindowExW(0, cls, L"ov", WS_OVERLAPPEDWINDOW,
                              CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
                              NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (hov) {
            GetWindowRect(hov, &rov);
            ov_pos = (rov.right - rov.left > 0 && rov.bottom - rov.top > 0);
        }

        hpop = CreateWindowExW(0, cls, L"pop", WS_POPUP,
                               CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
                               NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (hpop) {
            GetWindowRect(hpop, &rpop);
            pop_w = (int)(rpop.right - rpop.left);
            pop_h = (int)(rpop.bottom - rpop.top);
            DestroyWindow(hpop);
        }

        hch = hov ? CreateWindowExW(0, cls, L"ch", WS_CHILD,
                                    CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
                                    hov, NULL, GetModuleHandleW(NULL), NULL) : NULL;
        if (hch) {
            GetWindowRect(hch, &rch);
            ch_w = (int)(rch.right - rch.left);
            ch_h = (int)(rch.bottom - rch.top);
            DestroyWindow(hch);
        }

        SetLastError(S131_SENT);
        hch_nop = CreateWindowExW(0, cls, L"nop", WS_CHILD, 0, 0, 10, 10,
                                  NULL, NULL, GetModuleHandleW(NULL), NULL);
        e_nop = GetLastError();
        if (hch_nop) DestroyWindow(hch_nop);
        if (hov) DestroyWindow(hov);

        g_ret = 1; g_err = 0;
        ROW("ov=%d:%d pop=%d:%d,%d ch=%d:%d,%d nop=%d/%s",
            hov != NULL, ov_pos, hpop != NULL, pop_w, pop_h,
            hch != NULL, ch_w, ch_h, hch_nop != NULL, fe(e_nop, b1));
    }

    /* S131-WO-50: Get/SetWindowLongPtrW cbWndExtra OOB, partial OOB, negative bogus index (1413) */
    if (CASE("S131-WO-50.u32_windowlongptr_oob_index_and_cbextra")) {
        static const WCHAR cls[] = L"S131_WLPCls";
        HWND hw;
        LONG_PTR s0 = 0, g0 = 0, s12 = 0, s16 = 0, sneg = 0, sud = 0, gud = 0;
        DWORD e_s0 = 0, e_s12 = 0, e_s16 = 0, e_sneg = 0;
        char b1[16], b2[16], b3[16], b4[16];

        s131_reg_class(cls, 0, 16);
        hw = CreateWindowExW(0, cls, L"w", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50,
                             NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (hw) {
            SetLastError(0);
            s0 = SetWindowLongPtrW(hw, 0, (LONG_PTR)0x123456);
            e_s0 = GetLastError();
            g0 = GetWindowLongPtrW(hw, 0);

            SetLastError(S131_SENT);
            s12 = SetWindowLongPtrW(hw, 12, (LONG_PTR)0x77);
            e_s12 = GetLastError();

            SetLastError(S131_SENT);
            s16 = SetWindowLongPtrW(hw, 16, (LONG_PTR)0x88);
            e_s16 = GetLastError();

            SetLastError(S131_SENT);
            sneg = SetWindowLongPtrW(hw, -99, (LONG_PTR)0x99);
            e_sneg = GetLastError();

            SetWindowLongPtrW(hw, GWLP_USERDATA, (LONG_PTR)0x4321);
            sud = SetWindowLongPtrW(hw, GWLP_USERDATA, 0);
            gud = GetWindowLongPtrW(hw, GWLP_USERDATA);
            DestroyWindow(hw);
        }

        g_ret = 1; g_err = 0;
        ROW("s0=%ld/%s,g0=%lX s12=%ld/%s s16=%ld/%s sneg=%ld/%s ud=%lX,%lX",
            (long)s0, fe(e_s0, b1), (unsigned long)g0,
            (long)s12, fe(e_s12, b2), (long)s16, fe(e_s16, b3),
            (long)sneg, fe(e_sneg, b4), (unsigned long)sud, (unsigned long)gud);
    }

    /* S131-WO-51: SetPropW / GetPropW / RemovePropW int atom 1..0xFFFF vs string case & EnumPropsExW stop */
    if (CASE("S131-WO-51.u32_prop_int_atom_vs_string_case")) {
        static const WCHAR cls[] = L"S131_PropCls";
        HWND hw;
        ATOM ga;
        BOOL sp0 = FALSE, sp1 = FALSE, spff = FALSE, spstr = FALSE;
        HANDLE g1 = NULL, gff = NULL, gci = NULL, gatom = NULL, rm_miss = NULL;
        int enum_cnt = 0, enum_ret = -99;
        DWORD e_sp0 = 0;
        char b1[16];

        s131_reg_class(cls, 0, 0);
        hw = CreateWindowExW(0, cls, L"p", WS_OVERLAPPEDWINDOW, 0, 0, 40, 40,
                             NULL, NULL, GetModuleHandleW(NULL), NULL);
        ga = GlobalAddAtomW(L"S131AtomSharedProp");
        if (hw) {
            SetLastError(S131_SENT);
            sp0 = SetPropW(hw, (LPCWSTR)(ULONG_PTR)0, (HANDLE)(ULONG_PTR)1);
            e_sp0 = GetLastError();

            sp1   = SetPropW(hw, (LPCWSTR)(ULONG_PTR)1,      (HANDLE)(ULONG_PTR)0x111);
            spff  = SetPropW(hw, (LPCWSTR)(ULONG_PTR)0xFFFF, (HANDLE)(ULONG_PTR)0x222);
            spstr = SetPropW(hw, L"S131CaseProp",            (HANDLE)(ULONG_PTR)0x333);
            SetPropW(hw, L"S131AtomSharedProp",              (HANDLE)(ULONG_PTR)0x444);

            g1    = GetPropW(hw, (LPCWSTR)(ULONG_PTR)1);
            gff   = GetPropW(hw, (LPCWSTR)(ULONG_PTR)0xFFFF);
            gci   = GetPropW(hw, L"s131caseprop");
            gatom = ga ? GetPropW(hw, (LPCWSTR)(ULONG_PTR)ga) : NULL;

            rm_miss = RemovePropW(hw, L"S131NoSuchProp");
            enum_ret = EnumPropsExW(hw, s131_enum_props_stop, (LPARAM)&enum_cnt);

            RemovePropW(hw, (LPCWSTR)(ULONG_PTR)1);
            RemovePropW(hw, (LPCWSTR)(ULONG_PTR)0xFFFF);
            RemovePropW(hw, L"S131CaseProp");
            RemovePropW(hw, L"S131AtomSharedProp");
            DestroyWindow(hw);
        }
        if (ga) GlobalDeleteAtom(ga);

        g_ret = 1; g_err = 0;
        ROW("p0=%d/%s p1=%d:%lX pff=%d:%lX ci=%d:%lX at=%lX rm=%d en=%d:%d",
            sp0, fe(e_sp0, b1), sp1, (unsigned long)(ULONG_PTR)g1,
            spff, (unsigned long)(ULONG_PTR)gff, spstr, (unsigned long)(ULONG_PTR)gci,
            (unsigned long)(ULONG_PTR)gatom, rm_miss != NULL, enum_ret, enum_cnt);
    }

    /* S131-WO-52: SendMessageTimeoutW SMTO flags, NULL lpdwResult, invalid HWND, WM_GETTEXTLENGTH */
    if (CASE("S131-WO-52.u32_sendmessagetimeout_flags_and_null_res")) {
        static const WCHAR cls[] = L"S131_SMTCls";
        HWND hw;
        DWORD_PTR res = 999;
        LRESULT r_nul = 0, r_ab = 0, r_inv = 0, r_bf = 0, r_tl = 0;
        DWORD e_inv = 0, e_bf = 0;
        char b1[16], b2[16];

        s131_reg_class(cls, 0, 0);
        hw = CreateWindowExW(0, cls, L"Hello", WS_OVERLAPPEDWINDOW, 0, 0, 40, 40,
                             NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (hw) {
            r_nul = SendMessageTimeoutW(hw, WM_NULL, 0, 0, SMTO_NORMAL, 100, NULL);
            r_ab  = SendMessageTimeoutW(hw, WM_NULL, 0, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK, 100, &res);
            r_tl  = SendMessageTimeoutW(hw, WM_GETTEXTLENGTH, 0, 0, SMTO_NORMAL, 100, &res);

            SetLastError(S131_SENT);
            r_bf = SendMessageTimeoutW(hw, WM_NULL, 0, 0, 0x8000u, 100, NULL);
            e_bf = GetLastError();
            DestroyWindow(hw);
        }

        SetLastError(S131_SENT);
        r_inv = SendMessageTimeoutW((HWND)(ULONG_PTR)0x12345, WM_NULL, 0, 0, SMTO_NORMAL, 100, NULL);
        e_inv = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("nul=%ld ab=%ld tl=%ld:%lu bf=%ld/%s inv=%ld/%s",
            (long)r_nul, (long)r_ab, (long)r_tl, (unsigned long)res,
            (long)r_bf, fe(e_bf, b1), (long)r_inv, fe(e_inv, b2));
    }

    /* S131-WO-53: MapWindowPoints HWND_DESKTOP vs NULL, same-window, cPoints=0, negative delta packing */
    if (CASE("S131-WO-53.u32_mapwindowpoints_desktop_null_same")) {
        static const WCHAR cls[] = L"S131_MWPCls";
        HWND hp, hc;
        POINT pt = { 5, 7 }, pt2 = { 5, 7 };
        int r_same = -1, r_c2p = -1, r_p2c = -1, r_c0 = -1, r_inv = -1, dsk_eq = 0;
        DWORD e_c0 = 0, e_inv = 0;
        char b1[16], b2[16];

        s131_reg_class(cls, 0, 0);
        hp = CreateWindowExW(0, cls, L"p", WS_POPUP, 100, 120, 200, 200,
                             NULL, NULL, GetModuleHandleW(NULL), NULL);
        hc = hp ? CreateWindowExW(0, cls, L"c", WS_CHILD, 13, 27, 50, 50,
                                  hp, NULL, GetModuleHandleW(NULL), NULL) : NULL;
        if (hp && hc) {
            r_same = MapWindowPoints(hc, hc, &pt, 1);
            r_c2p  = MapWindowPoints(hc, hp, &pt, 1);
            r_p2c  = MapWindowPoints(hp, hc, &pt, 1);

            POINT pd1 = { 1, 2 }, pd2 = { 1, 2 };
            MapWindowPoints(hc, HWND_DESKTOP, &pd1, 1);
            MapWindowPoints(hc, NULL, &pd2, 1);
            dsk_eq = (pd1.x == pd2.x && pd1.y == pd2.y);

            SetLastError(S131_SENT);
            r_c0 = MapWindowPoints(hc, hp, &pt2, 0);
            e_c0 = GetLastError();
        }
        SetLastError(S131_SENT);
        r_inv = MapWindowPoints((HWND)(ULONG_PTR)0x12345, NULL, &pt2, 1);
        e_inv = GetLastError();

        if (hc) DestroyWindow(hc);
        if (hp) DestroyWindow(hp);

        g_ret = 1; g_err = 0;
        ROW("same=%d c2p=%08lX p2c=%08lX rt=%ld,%ld dsk=%d c0=%d/%s inv=%d/%s",
            r_same, (unsigned long)(DWORD)r_c2p, (unsigned long)(DWORD)r_p2c,
            (long)pt.x, (long)pt.y, dsk_eq, r_c0, fe(e_c0, b1), r_inv, fe(e_inv, b2));
    }

    /* S131-WO-54: ClientToScreen/ScreenToClient + AdjustWindowRectExForDpi dpi=96/192/0, WS_CHILD, bMenu */
    if (CASE("S131-WO-54.u32_client_screen_and_adjustrect_dpi")) {
        HMODULE hu32 = GetModuleHandleW(L"user32.dll");
        typedef BOOL (WINAPI *fn_awrd)(LPRECT, DWORD, BOOL, DWORD, UINT);
        fn_awrd p_awrd = hu32 ? (fn_awrd)GET(hu32, "AdjustWindowRectExForDpi") : NULL;
        static const WCHAR cls[] = L"S131_DpiCls";
        HWND hw;
        POINT p = { 10, 20 };
        BOOL c2s = FALSE, s2c = FALSE, c2s_nul = FALSE;
        BOOL d96 = FALSE, d192 = FALSE, dmenu = FALSE, d0 = FALSE, dch = FALSE;
        RECT r96 = {0,0,100,100}, r192 = {0,0,100,100}, rm = {0,0,100,100}, r0 = {0,0,100,100}, rch = {0,0,100,100};
        DWORD e_nul = 0, e_d0 = 0;
        char b1[16], b2[16];

        s131_reg_class(cls, 0, 0);
        hw = CreateWindowExW(0, cls, L"d", WS_POPUP, 50, 60, 100, 100,
                             NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (hw) {
            c2s = ClientToScreen(hw, &p);
            s2c = ScreenToClient(hw, &p);
            DestroyWindow(hw);
        }
        SetLastError(S131_SENT);
        c2s_nul = ClientToScreen(NULL, &p);
        e_nul = GetLastError();

        if (p_awrd) {
            d96   = p_awrd(&r96,  WS_OVERLAPPEDWINDOW, FALSE, 0, 96);
            d192  = p_awrd(&r192, WS_OVERLAPPEDWINDOW, FALSE, 0, 192);
            dmenu = p_awrd(&rm,   WS_OVERLAPPEDWINDOW, TRUE,  0, 96);
            dch   = p_awrd(&rch,  WS_CHILD | WS_BORDER, FALSE, 0, 96);
            SetLastError(S131_SENT);
            d0    = p_awrd(&r0,   WS_OVERLAPPEDWINDOW, FALSE, 0, 0);
            e_d0  = GetLastError();
        }

        g_ret = 1; g_err = 0;
        ROW("cs=%d,%d:%ld,%ld nul=%d/%s dpi=96:%d,192:%d,sc:%d,mn:%d:%d,ch:%d,d0:%d/%s",
            c2s, s2c, (long)p.x, (long)p.y, c2s_nul, fe(e_nul, b1),
            d96, d192, (r192.bottom - r192.top) > (r96.bottom - r96.top),
            dmenu, (rm.bottom - rm.top) > (r96.bottom - r96.top),
            dch, d0, fe(e_d0, b2));
    }

    /* S131-WO-55: CreateDIBSection bpp 0/1/4/8/16/24/32, negative biHeight, biClrUsed, DIB_PAL_COLORS, ppvBits=NULL */
    if (CASE("S131-WO-55.gdi_createdibsection_bpp_matrix_and_pal")) {
        static const WORD bpps[7] = { 0, 1, 4, 8, 16, 24, 32 };
        int ok[7] = {0}, wb[7] = {0}, i;
        int td_ok = 0, td_h = 0, pal8_ok = 0, pal24_ok = 0, z0_ok = 0, npv_ok = 0;
        HDC hdc = CreateCompatibleDC(NULL);
        struct { BITMAPINFOHEADER h; RGBQUAD c[256]; } bi;

        for (i = 0; i < 7; i++) {
            void *bits = NULL;
            memset(&bi, 0, sizeof bi);
            bi.h.biSize = sizeof bi.h;
            bi.h.biWidth = 5;
            bi.h.biHeight = 4;
            bi.h.biPlanes = 1;
            bi.h.biBitCount = bpps[i];
            bi.h.biCompression = BI_RGB;
            HBITMAP hb = CreateDIBSection(hdc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0);
            if (hb) {
                DIBSECTION ds;
                memset(&ds, 0, sizeof ds);
                ok[i] = (bits != NULL);
                if (GetObjectW(hb, sizeof ds, &ds)) wb[i] = ds.dsBm.bmWidthBytes;
                DeleteObject(hb);
            }
        }
        /* Top-down negative height */
        {
            void *bits = NULL;
            memset(&bi, 0, sizeof bi);
            bi.h.biSize = sizeof bi.h; bi.h.biWidth = 4; bi.h.biHeight = -8; bi.h.biPlanes = 1; bi.h.biBitCount = 32;
            HBITMAP hb = CreateDIBSection(hdc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0);
            if (hb) {
                DIBSECTION ds;
                td_ok = 1;
                if (GetObjectW(hb, sizeof ds, &ds)) td_h = ds.dsBm.bmHeight;
                DeleteObject(hb);
            }
        }
        /* DIB_PAL_COLORS 8bpp vs 24bpp, zero width, ppvBits=NULL */
        {
            void *bits = NULL;
            HBITMAP hb;
            memset(&bi, 0, sizeof bi);
            bi.h.biSize = sizeof bi.h; bi.h.biWidth = 4; bi.h.biHeight = 4; bi.h.biPlanes = 1; bi.h.biBitCount = 8; bi.h.biClrUsed = 4;
            hb = CreateDIBSection(hdc, (BITMAPINFO *)&bi, DIB_PAL_COLORS, &bits, NULL, 0);
            pal8_ok = (hb != NULL); if (hb) DeleteObject(hb);

            bi.h.biBitCount = 24; bi.h.biClrUsed = 0;
            hb = CreateDIBSection(hdc, (BITMAPINFO *)&bi, DIB_PAL_COLORS, &bits, NULL, 0);
            pal24_ok = (hb != NULL); if (hb) DeleteObject(hb);

            bi.h.biWidth = 0;
            hb = CreateDIBSection(hdc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0);
            z0_ok = (hb != NULL); if (hb) DeleteObject(hb);

            bi.h.biWidth = 4; bi.h.biBitCount = 32;
            hb = CreateDIBSection(hdc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, NULL, NULL, 0);
            npv_ok = (hb != NULL); if (hb) DeleteObject(hb);
        }
        if (hdc) DeleteDC(hdc);

        g_ret = 1; g_err = 0;
        ROW("bpp=%d,%d:%d,%d:%d,%d:%d,%d:%d,%d:%d,%d:%d td=%d:%d pal=%d,%d z0=%d npv=%d",
            ok[0], ok[1], wb[1], ok[2], wb[2], ok[3], wb[3], ok[4], wb[4], ok[5], wb[5], ok[6], wb[6],
            td_ok, td_h, pal8_ok, pal24_ok, z0_ok, npv_ok);
    }

    /* S131-WO-56: GetDIBits lpvBits==NULL header fill, 24bpp odd-width stride, 32bpp BITFIELDS, bad biSize */
    if (CASE("S131-WO-56.gdi_getdibits_null_bits_sizeimage_colors")) {
        HDC hdc = CreateCompatibleDC(NULL);
        HBITMAP hb = CreateBitmap(5, 4, 1, 32, NULL);
        struct { BITMAPINFOHEADER h; DWORD extra[256]; } bi;
        int r0 = 0, r24 = 0, rbf = 0, rbad = 0;
        DWORD sz24 = 0, m0 = 0, m1 = 0, m2 = 0, q_w = 0, q_h = 0, q_bpp = 0;

        if (hdc && hb) {
            memset(&bi, 0, sizeof bi);
            bi.h.biSize = sizeof bi.h;
            r0 = GetDIBits(hdc, hb, 0, 4, NULL, (BITMAPINFO *)&bi, DIB_RGB_COLORS);
            q_w = (DWORD)bi.h.biWidth; q_h = (DWORD)bi.h.biHeight; q_bpp = bi.h.biBitCount;

            memset(&bi, 0, sizeof bi);
            bi.h.biSize = sizeof bi.h; bi.h.biWidth = 5; bi.h.biHeight = 4; bi.h.biPlanes = 1; bi.h.biBitCount = 24;
            r24 = GetDIBits(hdc, hb, 0, 4, NULL, (BITMAPINFO *)&bi, DIB_RGB_COLORS);
            sz24 = bi.h.biSizeImage;

            memset(&bi, 0, sizeof bi);
            bi.h.biSize = sizeof bi.h; bi.h.biWidth = 5; bi.h.biHeight = 4; bi.h.biPlanes = 1; bi.h.biBitCount = 32; bi.h.biCompression = BI_BITFIELDS;
            rbf = GetDIBits(hdc, hb, 0, 4, NULL, (BITMAPINFO *)&bi, DIB_RGB_COLORS);
            m0 = bi.extra[0]; m1 = bi.extra[1]; m2 = bi.extra[2];

            memset(&bi, 0, sizeof bi);
            bi.h.biSize = 99;
            rbad = GetDIBits(hdc, hb, 0, 4, NULL, (BITMAPINFO *)&bi, DIB_RGB_COLORS);
        }
        if (hb) DeleteObject(hb);
        if (hdc) DeleteDC(hdc);

        g_ret = 1; g_err = 0;
        ROW("r0=%d:%lu,%lu,%lu r24=%d:%lu bf=%d:%lX,%lX,%lX bad=%d",
            r0 != 0, (unsigned long)q_w, (unsigned long)q_h, (unsigned long)q_bpp,
            r24 != 0, (unsigned long)sz24,
            rbf != 0, (unsigned long)m0, (unsigned long)m1, (unsigned long)m2, rbad);
    }

    /* S131-WO-57: ExtCreateRegion nCount=0, XFORM scaling, tiny dwSize, CombineRgn RGN_COPY/DIFF/XOR NULL src2 */
    if (CASE("S131-WO-57.gdi_extcreateregion_degenerate_and_combine")) {
        struct { RGNDATAHEADER h; RECT r[1]; } rd;
        XFORM xf = { 2.0f, 0.0f, 0.0f, 2.0f, 0.0f, 0.0f };
        HRGN r_emp, r_sc, r_tiny, r_a, r_dst;
        RECT bx_e, bx_s;
        int t_e = -1, t_s = -1, c_copy = -1, c_and_n = -1, c_diff = -1, c_xor = -1;

        memset(&rd, 0, sizeof rd);
        rd.h.dwSize = sizeof rd.h; rd.h.iType = RDH_RECTANGLES; rd.h.nCount = 0; rd.h.nRgnSize = 0;
        r_emp = ExtCreateRegion(NULL, sizeof rd.h, (const RGNDATA *)&rd);
        if (r_emp) { t_e = GetRgnBox(r_emp, &bx_e); DeleteObject(r_emp); }

        rd.h.nCount = 1; rd.h.nRgnSize = sizeof(RECT);
        rd.r[0].left = 1; rd.r[0].top = 2; rd.r[0].right = 5; rd.r[0].bottom = 6;
        rd.h.rcBound = rd.r[0];
        r_sc = ExtCreateRegion(&xf, sizeof rd, (const RGNDATA *)&rd);
        memset(&bx_s, 0, sizeof bx_s);
        if (r_sc) { t_s = GetRgnBox(r_sc, &bx_s); DeleteObject(r_sc); }

        r_tiny = ExtCreateRegion(NULL, 8, (const RGNDATA *)&rd);
        if (r_tiny) DeleteObject(r_tiny);

        r_a = CreateRectRgn(0, 0, 10, 10);
        r_dst = CreateRectRgn(0, 0, 1, 1);
        c_copy  = CombineRgn(r_dst, r_a, NULL, RGN_COPY);
        c_and_n = CombineRgn(r_dst, r_a, NULL, RGN_AND);
        c_diff  = CombineRgn(r_dst, r_a, r_a,  RGN_DIFF);
        c_xor   = CombineRgn(r_dst, r_a, r_a,  RGN_XOR);
        DeleteObject(r_a); DeleteObject(r_dst);

        g_ret = 1; g_err = 0;
        ROW("emp=%d:%d sc=%d:%d(%ld,%ld,%ld,%ld) tiny=%d c=%d,%d,%d,%d",
            r_emp != NULL, t_e, r_sc != NULL, t_s,
            (long)bx_s.left, (long)bx_s.top, (long)bx_s.right, (long)bx_s.bottom,
            r_tiny != NULL, c_copy, c_and_n, c_diff, c_xor);
    }

    /* S131-WO-58: CreateFontIndirectW, GetTextMetricsW invariants, GetOutlineTextMetricsW cbData=0/4/sizeof */
    if (CASE("S131-WO-58.gdi_font_metrics_outline_cbdata0")) {
        HDC hdc = CreateCompatibleDC(NULL);
        LOGFONTW lf;
        HFONT hf, hold;
        TEXTMETRICW tm;
        OUTLINETEXTMETRICW otm;
        UINT sz0 = 0, sz4 = 99, sz_min = 0, sz_sys = 99;
        int tm_ok = 0, otm_mode = -1;

        memset(&lf, 0, sizeof lf);
        lf.lfHeight = -16;
        wcscpy(lf.lfFaceName, L"Arial");
        hf = CreateFontIndirectW(&lf);
        if (hdc && hf) {
            hold = (HFONT)SelectObject(hdc, hf);
            memset(&tm, 0, sizeof tm);
            if (GetTextMetricsW(hdc, &tm))
                tm_ok = (tm.tmHeight > 0 && tm.tmHeight == tm.tmAscent + tm.tmDescent);
            sz0 = GetOutlineTextMetricsW(hdc, 0, NULL);
            sz4 = GetOutlineTextMetricsW(hdc, 4, &otm);
            memset(&otm, 0, sizeof otm);
            sz_min = GetOutlineTextMetricsW(hdc, sizeof otm, &otm);
            if (sz_min > 0) {
                if (otm.otmSize == sz0) otm_mode = 1;
                else if (otm.otmSize == sizeof otm) otm_mode = 2;
                else otm_mode = 3;
            }
            SelectObject(hdc, GetStockObject(SYSTEM_FONT));
            sz_sys = GetOutlineTextMetricsW(hdc, 0, NULL);
            SelectObject(hdc, hold);
            DeleteObject(hf);
        }
        if (hdc) DeleteDC(hdc);

        g_ret = 1; g_err = 0;
        ROW("tm=%d sz0=%d sz4=%u min=%d:m=%d sys=%u",
            tm_ok, sz0 > sizeof(OUTLINETEXTMETRICW), sz4, sz_min > 0, otm_mode, sz_sys);
    }

    /* S131-WO-59: PathCanonicalizeW, PathCombineW, PathRelativePathToW, PathMatchSpecExW */
    if (CASE("S131-WO-59.shlwapi_path_canon_combine_rel_matchspec")) {
        WCHAR out[MAX_PATH];
        BOOL c1, c2, c3, c_emp, rel_sib, rel_drv;
        LPWSTR cb1, cb2, cb3;
        HRESULT m1, m2, m3;
        char s1[64], s2[64], s3[64], semp[32], scb1[64], scb2[64], srel[64];

        c1 = PathCanonicalizeW(out, L"C:\\a\\b\\..\\c\\.\\d"); w2a(out, s1, sizeof s1);
        c2 = PathCanonicalizeW(out, L"C:\\..\\..\\x");       w2a(out, s2, sizeof s2);
        c3 = PathCanonicalizeW(out, L"\\\\srv\\sh\\a\\..\\b"); w2a(out, s3, sizeof s3);
        c_emp = PathCanonicalizeW(out, L"");                 w2a(out, semp, sizeof semp);

        cb1 = PathCombineW(out, L"C:\\dir", L"sub\\f.txt");  w2a(out, scb1, sizeof scb1);
        cb2 = PathCombineW(out, L"C:\\dir", L"\\root");      w2a(out, scb2, sizeof scb2);
        cb3 = PathCombineW(out, L"C:\\dir", L"D:\\abs");

        rel_sib = PathRelativePathToW(out, L"C:\\a\\b\\f1.txt", 0, L"C:\\a\\c\\f2.txt", 0); w2a(out, srel, sizeof srel);
        rel_drv = PathRelativePathToW(out, L"C:\\a", FILE_ATTRIBUTE_DIRECTORY, L"D:\\b", FILE_ATTRIBUTE_DIRECTORY);

        m1 = PathMatchSpecExW(L"foo.h", L"*.c;*.h", 0x1 /* PMSF_MULTIPLE */);
        m2 = PathMatchSpecExW(L"foo.txt", L"*.c;*.h", 0x1);
        m3 = PathMatchSpecExW(L"foo.h", L"*.c; *.h", 0x1 | 0x00010000u /* PMSF_DONT_STRIP_SPACES */);

        g_ret = 1; g_err = 0;
        ROW("c=%d:%s,%d:%s,%d:%s,%d:%s cb=%d:%s,%d:%s,%d rel=%d:%s,%d m=%08lX,%08lX,%08lX",
            c1, s1, c2, s2, c3, s3, c_emp, semp,
            cb1 != NULL, scb1, cb2 != NULL, scb2, cb3 != NULL,
            rel_sib, srel, rel_drv,
            (unsigned long)m1, (unsigned long)m2, (unsigned long)m3);
    }

    /* S131-WO-60: UrlCanonicalizeW, UrlCombineW, UrlEscapeW, UrlUnescapeW */
    if (CASE("S131-WO-60.shlwapi_url_canon_combine_escape_query")) {
        WCHAR out[256];
        DWORD len;
        HRESULT h_c1, h_c2, h_cb1, h_cb2, h_es1, h_es_sh, h_un1, h_un_bad;
        char sc1[96], sc2[96], scb1[96], scb2[96], ses1[64], sun1[64], sunb[64];

        len = 256; h_c1 = UrlCanonicalizeW(L"http://a/b/../c?q=1#f", out, &len, 0); w2a(out, sc1, sizeof sc1);
        len = 256; h_c2 = UrlCanonicalizeW(L"http://a/b/../c", out, &len, URL_DONT_SIMPLIFY); w2a(out, sc2, sizeof sc2);

        len = 256; h_cb1 = UrlCombineW(L"http://h/a/b/c", L"../d", out, &len, 0); w2a(out, scb1, sizeof scb1);
        len = 256; h_cb2 = UrlCombineW(L"http://h/a/b/c", L"?q=2", out, &len, 0); w2a(out, scb2, sizeof scb2);

        len = 256; h_es1 = UrlEscapeW(L"a/b%20c", out, &len, URL_ESCAPE_SEGMENT_ONLY | URL_ESCAPE_PERCENT); w2a(out, ses1, sizeof ses1);
        len = 2;   h_es_sh = UrlEscapeW(L"a b", out, &len, 0);
        DWORD es_need = len;

        len = 256; h_un1 = UrlUnescapeW(L"a%20b%2Fc", out, &len, 0); w2a(out, sun1, sizeof sun1);
        len = 256; h_un_bad = UrlUnescapeW(L"a%ZZb", out, &len, 0); w2a(out, sunb, sizeof sunb);

        g_ret = 1; g_err = 0;
        ROW("c1=%08lX:%s c2=%08lX:%s cb1=%08lX:%s cb2=%08lX:%s es=%08lX:%s,sh=%08lX/%lu un=%08lX:%s,%08lX:%s",
            (unsigned long)h_c1, sc1, (unsigned long)h_c2, sc2,
            (unsigned long)h_cb1, scb1, (unsigned long)h_cb2, scb2,
            (unsigned long)h_es1, ses1, (unsigned long)h_es_sh, (unsigned long)es_need,
            (unsigned long)h_un1, sun1, (unsigned long)h_un_bad, sunb);
    }

    /* S131-WO-61: CommandLineToArgvW backslash-quote escaping torture tests */
    if (CASE("S131-WO-61.shell_cmdline_to_argv_backslash_torture")) {
        static const WCHAR *const cases[6] = {
            L"p a\\\"b a\\\\\"b\" a\\\\\\\"b",
            L"p a\"\"b \"a\"\"b\"",
            L"   \t  foo   \t bar  ",
            L"p \"unterminated quote",
            L"p \"\" arg2",
            L"   "
        };
        char buf[512] = "";
        int pos = 0, ci;
        for (ci = 0; ci < 6; ci++) {
            int argc_o = -1, j;
            LPWSTR *av = CommandLineToArgvW(cases[ci], &argc_o);
            pos += snprintf(buf + pos, sizeof buf - (size_t)pos, "%s[%d:", ci ? " " : "", argc_o);
            if (av) {
                for (j = 0; j < argc_o; j++) {
                    char a[48];
                    w2a(av[j], a, sizeof a);
                    pos += snprintf(buf + pos, sizeof buf - (size_t)pos, "%s%s", j ? "|" : "", a);
                }
                LocalFree(av);
            }
            pos += snprintf(buf + pos, sizeof buf - (size_t)pos, "]");
        }

        g_ret = 1; g_err = 0;
        ROW("%s", buf);
    }

    /* S131-WO-62: AssocQueryStringW unknown ext, ASSOCF_NOTRUNCATE, NULL out, NULL assoc */
    if (CASE("S131-WO-62.shlwapi_assoc_query_unknown_and_flags")) {
        WCHAR out[260];
        DWORD cch1 = 260, cch2 = 0, cch3 = 1, cch4 = 1, cch5 = 260;
        HRESULT h_unk, h_sz, h_sh_nt, h_sh_tr, h_nul;

        h_unk   = AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".s131_no_such_ext_xyz", NULL, out, &cch1);
        h_sz    = AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".txt", NULL, NULL, &cch2);
        h_sh_nt = AssocQueryStringW(ASSOCF_NOTRUNCATE, ASSOCSTR_EXECUTABLE, L".txt", NULL, out, &cch3);
        h_sh_tr = AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".txt", NULL, out, &cch4);
        h_nul   = AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, NULL, NULL, out, &cch5);

        g_ret = 1; g_err = 0;
        ROW("unk=%08lX sz=%08lX:%d shnt=%08lX:%d shtr=%08lX:%d nul=%08lX",
            (unsigned long)h_unk, (unsigned long)h_sz, cch2 > 0,
            (unsigned long)h_sh_nt, cch3 > 1, (unsigned long)h_sh_tr, cch4 >= 1,
            (unsigned long)h_nul);
    }

    /* S131-WO-63: DWrite IDWriteTextAnalyzer & IDWriteTextLayout multiline/SetMaxWidth/HitTest/Cluster */
    if (CASE("S131-WO-63.dwrite_text_analyzer_and_inline_obj")) {
        HMODULE hdw = LoadLibraryW(L"dwrite.dll");
        static const GUID IID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
        typedef HRESULT (WINAPI *fn_dwcf)(int, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ctf)(void *, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ctl)(void *, const WCHAR *, UINT32, void *, float, float, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cta)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_smw)(void *, float);
        typedef struct { float left, top, width, widthInc, height, layW, layH; UINT32 maxBidi, lineCount; } DW_TM;
        typedef struct { float width; UINT16 length; UINT16 flags; } DW_CM;
        typedef struct { UINT32 pos, len; float left, top, width, height; UINT32 bidi; BOOL isText, isTrim; } DW_HT;
        typedef HRESULT (STDMETHODCALLTYPE *fn_gm)(void *, DW_TM *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gcm)(void *, DW_CM *, UINT32, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_htp)(void *, float, float, BOOL *, BOOL *, DW_HT *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_htpos)(void *, UINT32, BOOL, float *, float *, DW_HT *);
        void *fac = NULL, *fmt = NULL, *lay = NULL, *ana = NULL;
        HRESULT h_f = -1, h_a = -1, h_gm = -1, h_mw0 = -1, h_mwn = -1, h_ht = -1, h_hp = -1, h_cm = -1;
        UINT32 lines = 0, cl_cnt = 0, ht_pos = 99, hp_pos = 99;
        BOOL ht_in = TRUE, ht_tr = TRUE;

        if (hdw) {
            fn_dwcf p_cf = (fn_dwcf)GET(hdw, "DWriteCreateFactory");
            if (p_cf) h_f = p_cf(0 /* SHARED */, &IID_IDWriteFactory, &fac);
            if (SUCCEEDED(h_f) && fac) {
                fn_cta p_cta = (fn_cta)vtbl_of(fac)[21];
                fn_ctf p_ctf = (fn_ctf)vtbl_of(fac)[15];
                fn_ctl p_ctl = (fn_ctl)vtbl_of(fac)[18];
                h_a = p_cta(fac, &ana);
                if (SUCCEEDED(p_ctf(fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-US", &fmt)) && fmt) {
                    if (SUCCEEDED(p_ctl(fac, L"A\r\nB\nC", 6, fmt, 200.0f, 200.0f, &lay)) && lay) {
                        DW_TM tm; DW_HT ht; DW_CM cm[16]; float px = 0, py = 0;
                        memset(&tm, 0, sizeof tm); memset(&ht, 0, sizeof ht);
                        h_gm = ((fn_gm)vtbl_of(lay)[60])(lay, &tm);
                        lines = tm.lineCount;
                        h_mw0 = ((fn_smw)vtbl_of(lay)[28])(lay, 0.0f);
                        h_mwn = ((fn_smw)vtbl_of(lay)[28])(lay, -1.0f);
                        ((fn_smw)vtbl_of(lay)[28])(lay, 200.0f);
                        h_ht = ((fn_htp)vtbl_of(lay)[64])(lay, -100.0f, -100.0f, &ht_tr, &ht_in, &ht);
                        ht_pos = ht.pos;
                        h_hp = ((fn_htpos)vtbl_of(lay)[65])(lay, 100, FALSE, &px, &py, &ht);
                        hp_pos = ht.pos;
                        h_cm = ((fn_gcm)vtbl_of(lay)[62])(lay, cm, 16, &cl_cnt);
                        com_rel(lay);
                    }
                    com_rel(fmt);
                }
                if (ana) com_rel(ana);
                com_rel(fac);
            }
            FreeLibrary(hdw);
        }

        g_ret = 1; g_err = 0;
        ROW("f=%08lX a=%08lX gm=%08lX:ln=%u mw=%08lX,%08lX ht=%08lX:%d,%u hp=%08lX:%u cm=%08lX:%u",
            (unsigned long)h_f, (unsigned long)h_a, (unsigned long)h_gm, (unsigned)lines,
            (unsigned long)h_mw0, (unsigned long)h_mwn,
            (unsigned long)h_ht, ht_in, (unsigned)ht_pos,
            (unsigned long)h_hp, (unsigned)hp_pos, (unsigned long)h_cm, (unsigned)cl_cnt);
    }

    /* S131-WO-64: ComCtl32 DPA_Create/Sort/Search/OOB & DSA_Create/Insert/Get/OOB */
    if (CASE("S131-WO-64.comctl_init_and_dpa_dsa_sort_search")) {
        HMODULE hcc = LoadLibraryW(L"comctl32.dll");
        typedef void * (WINAPI *fn_dpa_cr)(int);
        typedef BOOL   (WINAPI *fn_dpa_ds)(void *);
        typedef int    (WINAPI *fn_dpa_in)(void *, int, void *);
        typedef void * (WINAPI *fn_dpa_gt)(void *, INT_PTR);
        typedef void * (WINAPI *fn_dpa_dl)(void *, int);
        typedef BOOL   (WINAPI *fn_dpa_so)(void *, int (CALLBACK *)(const void *, const void *, LPARAM), LPARAM);
        typedef int    (WINAPI *fn_dpa_se)(void *, void *, int, int (CALLBACK *)(const void *, const void *, LPARAM), LPARAM, UINT);
        typedef void * (WINAPI *fn_dsa_cr)(int, int);
        typedef BOOL   (WINAPI *fn_dsa_ds)(void *);
        typedef int    (WINAPI *fn_dsa_in)(void *, int, const void *);
        typedef BOOL   (WINAPI *fn_dsa_gt)(void *, int, void *);
        typedef BOOL   (WINAPI *fn_dsa_da)(void *);
        int s_ok = 0, fnd = -9, ins_b = -9, oob_g = -1, oob_d = -1, dsa_ok = 0, dsa_oob = -1, v_out = -1;

        if (hcc) {
            fn_dpa_cr p_dc = (fn_dpa_cr)GET(hcc, "DPA_Create");     if (!p_dc) p_dc = (fn_dpa_cr)GET(hcc, (LPCSTR)328);
            fn_dpa_ds p_dd = (fn_dpa_ds)GET(hcc, "DPA_Destroy");    if (!p_dd) p_dd = (fn_dpa_ds)GET(hcc, (LPCSTR)329);
            fn_dpa_in p_di = (fn_dpa_in)GET(hcc, "DPA_InsertPtr");  if (!p_di) p_di = (fn_dpa_in)GET(hcc, (LPCSTR)334);
            fn_dpa_gt p_dg = (fn_dpa_gt)GET(hcc, "DPA_GetPtr");     if (!p_dg) p_dg = (fn_dpa_gt)GET(hcc, (LPCSTR)332);
            fn_dpa_dl p_dr = (fn_dpa_dl)GET(hcc, "DPA_DeletePtr");  if (!p_dr) p_dr = (fn_dpa_dl)GET(hcc, (LPCSTR)336);
            fn_dpa_so p_ds = (fn_dpa_so)GET(hcc, "DPA_Sort");       if (!p_ds) p_ds = (fn_dpa_so)GET(hcc, (LPCSTR)338);
            fn_dpa_se p_dq = (fn_dpa_se)GET(hcc, "DPA_Search");     if (!p_dq) p_dq = (fn_dpa_se)GET(hcc, (LPCSTR)339);
            fn_dsa_cr p_sc = (fn_dsa_cr)GET(hcc, "DSA_Create");     if (!p_sc) p_sc = (fn_dsa_cr)GET(hcc, (LPCSTR)320);
            fn_dsa_ds p_sd = (fn_dsa_ds)GET(hcc, "DSA_Destroy");    if (!p_sd) p_sd = (fn_dsa_ds)GET(hcc, (LPCSTR)321);
            fn_dsa_in p_si = (fn_dsa_in)GET(hcc, "DSA_InsertItem"); if (!p_si) p_si = (fn_dsa_in)GET(hcc, (LPCSTR)324);
            fn_dsa_gt p_sg = (fn_dsa_gt)GET(hcc, "DSA_GetItem");    if (!p_sg) p_sg = (fn_dsa_gt)GET(hcc, (LPCSTR)322);
            fn_dsa_da p_sa = (fn_dsa_da)GET(hcc, "DSA_DeleteAllItems"); if (!p_sa) p_sa = (fn_dsa_da)GET(hcc, (LPCSTR)327);

            if (p_dc && p_dd && p_di && p_dg && p_dr && p_ds && p_dq) {
                void *dpa = p_dc(4);
                if (dpa) {
                    p_di(dpa, 0x7FFFFFFF, (void *)(ULONG_PTR)30);
                    p_di(dpa, 0x7FFFFFFF, (void *)(ULONG_PTR)10);
                    p_di(dpa, 0x7FFFFFFF, (void *)(ULONG_PTR)20);
                    s_ok  = p_ds(dpa, s131_dpa_cmp, 0);
                    fnd   = p_dq(dpa, (void *)(ULONG_PTR)20, 0, s131_dpa_cmp, 0, 1 /* DPAS_SORTED */);
                    ins_b = p_dq(dpa, (void *)(ULONG_PTR)15, 0, s131_dpa_cmp, 0, 1 | 2 /* DPAS_SORTED | DPAS_INSERTBEFORE */);
                    oob_g = (p_dg(dpa, -1) != NULL) || (p_dg(dpa, 99) != NULL);
                    oob_d = (p_dr(dpa, 99) != NULL);
                    p_dd(dpa);
                }
            }
            if (p_sc && p_sd && p_si && p_sg && p_sa) {
                void *dsa = p_sc((int)sizeof(int), 4);
                if (dsa) {
                    int val = 42;
                    p_si(dsa, 0x7FFFFFFF, &val);
                    dsa_ok = p_sg(dsa, 0, &v_out);
                    dsa_oob = p_sg(dsa, 5, &v_out);
                    p_sa(dsa);
                    p_sd(dsa);
                }
            }
            FreeLibrary(hcc);
        }

        g_ret = 1; g_err = 0;
        ROW("dpa=s:%d,f:%d,ib:%d,og:%d,od:%d dsa=%d:%d,oob=%d",
            s_ok, fnd, ins_b, oob_g, oob_d, dsa_ok, v_out, dsa_oob);
    }

    CoUninitialize();
}

/* ============================================================================
 * GROUP 7: Winsock / WinHTTP / Crypto / Security / COM / OLE / CRT / RTL (S131-WO-65..84)
 * ============================================================================ */

static int s131_vsn_call(int (__cdecl *fn)(char *, size_t, size_t, const char *, va_list),
                         char *dst, size_t dsz, size_t cnt, const char *fmt, ...)
{
    va_list ap;
    int r;
    va_start(ap, fmt);
    r = fn(dst, dsz, cnt, fmt, ap);
    va_end(ap);
    return r;
}

static void grp_s131_netcomcrt(int arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    /* S131-WO-65: WSAStartup version negotiation (0x0000/0x0001/0x0101/0x0202/0x9999), NULL WSAData, refcount */
    if (CASE("S131-WO-65.ws2_startup_versions_and_cleanup_ref")) {
        WSADATA wd;
        int r0, r01, r11, r22, r99, rnul, cl1, cl2;
        WORD v01 = 0, v11 = 0, v22 = 0, v99 = 0;

        r0   = WSAStartup(0x0000, &wd);
        r01  = WSAStartup(0x0001, &wd); v01 = wd.wVersion; if (r01 == 0) WSACleanup();
        r11  = WSAStartup(0x0101, &wd); v11 = wd.wVersion; if (r11 == 0) WSACleanup();
        r22  = WSAStartup(0x0202, &wd); v22 = wd.wVersion;
        r99  = WSAStartup(0x9999, &wd); v99 = wd.wVersion; if (r99 == 0) WSACleanup();
        rnul = WSAStartup(0x0202, NULL);
        cl1  = WSACleanup();
        cl2  = WSACleanup(); /* extra cleanup when refcount is 0 */
        int cl2_err = (cl2 == SOCKET_ERROR) ? WSAGetLastError() : 0;

        g_ret = 1; g_err = 0;
        ROW("r0=%d r01=%d:%04X r11=%d:%04X r22=%d:%04X r99=%d:%04X nul=%d cl=%d,%d/%d",
            r0, r01, v01, r11, v11, r22, v22, r99, v99, rnul, cl1, cl2, cl2_err);
    }

    /* S131-WO-66: WSAStringToAddressW / WSAAddressToStringW IPv4/IPv6/port/scope/invalid/shortbuf */
    if (CASE("S131-WO-66.ws2_string_to_addr_and_addr_to_string")) {
        WSADATA wd;
        SOCKADDR_STORAGE ss;
        int len, r4, r4p, r6, r6p, r6s, rbad, rsh, as_ok, as_sh;
        DWORD slen, slen_sh;
        WCHAR sbuf[64], w4[] = L"127.0.0.1", w4p[] = L"127.0.0.1:8080", w6[] = L"::1";
        WCHAR w6p[] = L"[::1]:443", w6s[] = L"fe80::1%1", wbad[] = L"999.0.0.1";
        int e_bad = 0, e_sh = 0, e_assh = 0;
        char sbuf_a[64] = "";

        WSAStartup(0x0202, &wd);
        len = sizeof ss; r4  = WSAStringToAddressW(w4,  AF_INET,  NULL, (LPSOCKADDR)&ss, &len);
        len = sizeof ss; r4p = WSAStringToAddressW(w4p, AF_INET,  NULL, (LPSOCKADDR)&ss, &len);
        WORD port4 = (r4p == 0) ? ntohs(((struct sockaddr_in *)&ss)->sin_port) : 0;
        len = sizeof ss; r6  = WSAStringToAddressW(w6,  AF_INET6, NULL, (LPSOCKADDR)&ss, &len);
        len = sizeof ss; r6p = WSAStringToAddressW(w6p, AF_INET6, NULL, (LPSOCKADDR)&ss, &len);
        WORD port6 = (r6p == 0) ? ntohs(((struct sockaddr_in6 *)&ss)->sin6_port) : 0;
        len = sizeof ss; r6s = WSAStringToAddressW(w6s, AF_INET6, NULL, (LPSOCKADDR)&ss, &len);
        ULONG sc6  = (r6s == 0) ? ((struct sockaddr_in6 *)&ss)->sin6_scope_id : 99;

        len = sizeof ss; rbad = WSAStringToAddressW(wbad, AF_INET, NULL, (LPSOCKADDR)&ss, &len);
        e_bad = (rbad != 0) ? WSAGetLastError() : 0;

        len = 4; rsh = WSAStringToAddressW(w4, AF_INET, NULL, (LPSOCKADDR)&ss, &len);
        e_sh = (rsh != 0) ? WSAGetLastError() : 0;

        /* WSAAddressToStringW on 127.0.0.1:8080 */
        len = sizeof ss; WSAStringToAddressW(w4p, AF_INET, NULL, (LPSOCKADDR)&ss, &len);
        slen = 64; as_ok = WSAAddressToStringW((LPSOCKADDR)&ss, len, NULL, sbuf, &slen);
        w2a(sbuf, sbuf_a, sizeof sbuf_a);
        slen_sh = slen - 1;
        as_sh = WSAAddressToStringW((LPSOCKADDR)&ss, len, NULL, sbuf, &slen_sh);
        e_assh = (as_sh != 0) ? WSAGetLastError() : 0;
        WSACleanup();

        g_ret = 1; g_err = 0;
        ROW("v4=%d,%d:%u v6=%d,%d:%u,s:%d/%lu bad=%d/%d sh=%d/%d a2s=%d:%lu:%s,sh=%d/%d:%lu",
            r4, r4p, port4, r6, r6p, port6, r6s, (unsigned long)sc6,
            rbad, e_bad, rsh, e_sh, as_ok, (unsigned long)slen, sbuf_a,
            as_sh, e_assh, (unsigned long)slen_sh);
    }

    /* S131-WO-67: GetAddrInfoW AI_NUMERICHOST, AI_PASSIVE, both NULL, empty, bad service */
    if (CASE("S131-WO-67.ws2_getaddrinfow_numeric_passive_svc")) {
        WSADATA wd;
        ADDRINFOW hints, *res = NULL;
        int r_num4, r_numh, r_pas, r_nn, r_emp, r_bsvc;
        WORD pas_port = 0;

        WSAStartup(0x0202, &wd);
        memset(&hints, 0, sizeof hints);
        hints.ai_flags = AI_NUMERICHOST; hints.ai_family = AF_INET;
        r_num4 = GetAddrInfoW(L"127.0.0.1", L"80", &hints, &res);
        if (res) { FreeAddrInfoW(res); res = NULL; }

        r_numh = GetAddrInfoW(L"localhost", L"80", &hints, &res);
        if (res) { FreeAddrInfoW(res); res = NULL; }

        memset(&hints, 0, sizeof hints);
        hints.ai_flags = AI_PASSIVE; hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
        r_pas = GetAddrInfoW(NULL, L"8080", &hints, &res);
        if (r_pas == 0 && res) {
            pas_port = ntohs(((struct sockaddr_in *)res->ai_addr)->sin_port);
            FreeAddrInfoW(res); res = NULL;
        }

        r_nn = GetAddrInfoW(NULL, NULL, NULL, &res);
        if (res) { FreeAddrInfoW(res); res = NULL; }

        r_emp = GetAddrInfoW(L"", L"80", &hints, &res);
        if (res) { FreeAddrInfoW(res); res = NULL; }

        r_bsvc = GetAddrInfoW(L"127.0.0.1", L"s131_no_such_svc", NULL, &res);
        if (res) { FreeAddrInfoW(res); res = NULL; }
        WSACleanup();

        g_ret = 1; g_err = 0;
        ROW("n4=%d nh=%d pas=%d:%u nn=%d emp=%d bsvc=%d",
            r_num4, r_numh, r_pas, pas_port, r_nn, r_emp, r_bsvc);
    }

    /* S131-WO-68: getsockopt / setsockopt undersized optlen (0,1,2,-1), NULL optval, bad level/optname */
    if (CASE("S131-WO-68.ws2_sockopt_undersized_and_bad_level")) {
        WSADATA wd;
        SOCKET st, su;
        int val = 0, l0 = 0, l1 = 1, l2 = 2, lm1 = -1, l4 = 4;
        int g0 = -1, g1 = -1, g2 = -1, gm1 = -1, gnul = -1, gbl = -1, gbo = -1, sudp = -1;
        int e0 = 0, e1 = 0, e2 = 0, em1 = 0, enul = 0, ebl = 0, ebo = 0, eudp = 0;

        WSAStartup(0x0202, &wd);
        st = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        su = socket(AF_INET, SOCK_DGRAM,  IPPROTO_UDP);
        if (st != INVALID_SOCKET) {
            g0   = getsockopt(st, SOL_SOCKET, SO_TYPE, (char *)&val, &l0);  e0  = g0  ? WSAGetLastError() : 0;
            g1   = getsockopt(st, SOL_SOCKET, SO_TYPE, (char *)&val, &l1);  e1  = g1  ? WSAGetLastError() : 0;
            g2   = getsockopt(st, SOL_SOCKET, SO_TYPE, (char *)&val, &l2);  e2  = g2  ? WSAGetLastError() : 0;
            gm1  = getsockopt(st, SOL_SOCKET, SO_TYPE, (char *)&val, &lm1); em1 = gm1 ? WSAGetLastError() : 0;
            gnul = getsockopt(st, SOL_SOCKET, SO_TYPE, NULL, &l4);          enul = gnul ? WSAGetLastError() : 0;
            gbl  = getsockopt(st, 9999, SO_TYPE, (char *)&val, &l4);        ebl = gbl ? WSAGetLastError() : 0;
            gbo  = getsockopt(st, SOL_SOCKET, 9999, (char *)&val, &l4);     ebo = gbo ? WSAGetLastError() : 0;
            closesocket(st);
        }
        if (su != INVALID_SOCKET) {
            int one = 1;
            sudp = setsockopt(su, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
            eudp = sudp ? WSAGetLastError() : 0;
            closesocket(su);
        }
        WSACleanup();

        g_ret = 1; g_err = 0;
        ROW("g0=%d/%d g1=%d/%d g2=%d/%d gm1=%d/%d nul=%d/%d bl=%d/%d bo=%d/%d udp=%d/%d",
            g0, e0, g1, e1, g2, e2, gm1, em1, gnul, enul, gbl, ebl, gbo, ebo, sudp, eudp);
    }

    /* S131-WO-69: ioctlsocket FIONBIO/FIONREAD unconnected/listening + WSAIoctl ConnectEx/undersized/NULL br */
    if (CASE("S131-WO-69.ws2_ioctlsocket_wsaioctl_unconnected")) {
        static const GUID g_connectex = { 0x25a207b9, 0xddf3, 0x4660, { 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e } };
        WSADATA wd;
        SOCKET s;
        u_long argp = 1, avail_u = 99, avail_l = 99;
        DWORD br = 0;
        void *fn = NULL;
        int r_nb = -1, r_fru = -1, r_frl = -1, r_bog = -1, r_ce_sh = -1, r_ce_ok = -1, r_ce_nbr = -1;
        int e_frl = 0, e_bog = 0, e_cesh = 0, e_cenbr = 0;

        WSAStartup(0x0202, &wd);
        s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s != INVALID_SOCKET) {
            r_nb  = ioctlsocket(s, FIONBIO, &argp);
            r_fru = ioctlsocket(s, FIONREAD, &avail_u);
            r_bog = ioctlsocket(s, (long)0x12345678L, &argp); e_bog = r_bog ? WSAGetLastError() : 0;

            struct sockaddr_in sa;
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sa.sin_port = 0;
            if (bind(s, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(s, 1) == 0) {
                r_frl = ioctlsocket(s, FIONREAD, &avail_l); e_frl = r_frl ? WSAGetLastError() : 0;
            }

            r_ce_sh  = WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, (void *)&g_connectex, sizeof g_connectex, &fn, 2, &br, NULL, NULL);
            e_cesh   = r_ce_sh ? WSAGetLastError() : 0;
            r_ce_ok  = WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, (void *)&g_connectex, sizeof g_connectex, &fn, sizeof fn, &br, NULL, NULL);
            r_ce_nbr = WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, (void *)&g_connectex, sizeof g_connectex, &fn, sizeof fn, NULL, NULL, NULL);
            e_cenbr  = r_ce_nbr ? WSAGetLastError() : 0;
            closesocket(s);
        }
        WSACleanup();

        g_ret = 1; g_err = 0;
        ROW("nb=%d fru=%d:%lu frl=%d/%d:%lu bog=%d/%d ce=sh:%d/%d,ok:%d:%d,nbr:%d/%d",
            r_nb, r_fru, (unsigned long)avail_u, r_frl, e_frl, (unsigned long)avail_l,
            r_bog, e_bog, r_ce_sh, e_cesh, r_ce_ok, fn != NULL, r_ce_nbr, e_cenbr);
    }

    /* S131-WO-70: WinHttpCrackUrl / WinHttpCreateUrl IPv6 literal, default port, userinfo, empty path, ICU_ESCAPE */
    if (CASE("S131-WO-70.winhttp_crack_create_ipv6_userinfo_esc")) {
        HMODULE hwh = LoadLibraryW(L"winhttp.dll");
        typedef struct {
            DWORD dwStructSize;
            LPWSTR lpszScheme; DWORD dwSchemeLength;
            int nScheme;
            LPWSTR lpszHostName; DWORD dwHostNameLength;
            WORD nPort;
            LPWSTR lpszUserName; DWORD dwUserNameLength;
            LPWSTR lpszPassword; DWORD dwPasswordLength;
            LPWSTR lpszUrlPath; DWORD dwUrlPathLength;
            LPWSTR lpszExtraInfo; DWORD dwExtraInfoLength;
        } S131_URLC;
        typedef BOOL (WINAPI *fn_crack)(LPCWSTR, DWORD, DWORD, S131_URLC *);
        typedef BOOL (WINAPI *fn_create)(S131_URLC *, DWORD, LPWSTR, LPDWORD);
        BOOL r_v6 = FALSE, r_ui = FALSE, r_emp = FALSE, r_cr0 = FALSE, r_cr = FALSE;
        WORD p_v6 = 0, p_emp = 0;
        DWORD e_cr0 = 0, n_cr0 = 0, n_cr = 256;
        WCHAR host[64] = {0}, path[64] = {0}, user[32] = {0}, pass[32] = {0}, out[256] = {0};
        char ha[64] = "", pa[64] = "", ua[32] = "", psa[32] = "", oa[128] = "", b1[16];
        DWORD emp_plen = 99;

        if (hwh) {
            fn_crack  p_ck = (fn_crack)GET(hwh, "WinHttpCrackUrl");
            fn_create p_cr = (fn_create)GET(hwh, "WinHttpCreateUrl");
            if (p_ck && p_cr) {
                S131_URLC uc;
                memset(&uc, 0, sizeof uc);
                uc.dwStructSize = sizeof uc;
                uc.lpszHostName = host; uc.dwHostNameLength = 64;
                uc.lpszUrlPath  = path; uc.dwUrlPathLength  = 64;
                r_v6 = p_ck(L"http://[::1]:8080/a%20b?k=v", 0, 0x10000000u /* ICU_DECODE */, &uc);
                p_v6 = uc.nPort; w2a(host, ha, sizeof ha); w2a(path, pa, sizeof pa);

                memset(&uc, 0, sizeof uc);
                uc.dwStructSize = sizeof uc;
                uc.lpszUserName = user; uc.dwUserNameLength = 32;
                uc.lpszPassword = pass; uc.dwPasswordLength = 32;
                r_ui = p_ck(L"http://u1:p2@example.com/x", 0, 0, &uc);
                w2a(user, ua, sizeof ua); w2a(pass, psa, sizeof psa);

                memset(&uc, 0, sizeof uc);
                uc.dwStructSize = sizeof uc;
                uc.dwUrlPathLength = (DWORD)-1;
                r_emp = p_ck(L"https://example.com", 0, 0, &uc);
                p_emp = uc.nPort; emp_plen = uc.dwUrlPathLength;

                memset(&uc, 0, sizeof uc);
                uc.dwStructSize = sizeof uc;
                uc.nScheme = 1 /* HTTP */; uc.lpszHostName = L"h"; uc.nPort = 80; uc.lpszUrlPath = L"/a b";
                SetLastError(S131_SENT);
                r_cr0 = p_cr(&uc, 0x80000000u /* ICU_ESCAPE */, NULL, &n_cr0);
                e_cr0 = GetLastError();
                r_cr  = p_cr(&uc, 0x80000000u, out, &n_cr);
                w2a(out, oa, sizeof oa);
            }
            FreeLibrary(hwh);
        }

        g_ret = 1; g_err = 0;
        ROW("v6=%d:%u,%s,%s ui=%d:%s/%s emp=%d:%u,%lu cr0=%d/%s:%lu cr=%d:%s",
            r_v6, p_v6, ha, pa, r_ui, ua, psa, r_emp, p_emp, (unsigned long)emp_plen,
            r_cr0, fe(e_cr0, b1), (unsigned long)n_cr0, r_cr, oa);
    }

    /* S131-WO-71: CryptStringToBinaryW / CryptBinaryToStringW BASE64/HEX/HEXRAW/NOCRLF/shortbuf/invalid */
    if (CASE("S131-WO-71.crypt_string_binary_b64_hex_nocrlf")) {
        static const BYTE raw[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        WCHAR sb64[64] = {0}, shex[64] = {0}, s0[16] = {0};
        BYTE bin[16] = {0};
        DWORD n1 = 64, n2 = 64, n0 = 16, nb_sz = 0, nb_sh = 3, nb_ok = 16, nb_bad = 16;
        BOOL b1_ok, b2_ok, b0_ok, d_sz, d_sh, d_ok, d_bad;
        DWORD e_sh = 0, e_bad = 0;
        char c1[64], c2[64], b_sh[16], b_bad[16];

        b1_ok = CryptBinaryToStringW(raw, 4, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, sb64, &n1); w2a(sb64, c1, sizeof c1);
        b2_ok = CryptBinaryToStringW(raw, 4, 0x0000000Cu /* HEXRAW */ | CRYPT_STRING_NOCRLF, shex, &n2); w2a(shex, c2, sizeof c2);
        b0_ok = CryptBinaryToStringW(raw, 0, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, s0, &n0);

        d_sz = CryptStringToBinaryW(L"3q2+\r\n7w==", 0, CRYPT_STRING_BASE64, NULL, &nb_sz, NULL, NULL);
        SetLastError(S131_SENT);
        d_sh = CryptStringToBinaryW(L"3q2+7w==", 0, CRYPT_STRING_BASE64, bin, &nb_sh, NULL, NULL);
        e_sh = GetLastError();
        d_ok = CryptStringToBinaryW(L"3q2+ 7w==", 0, CRYPT_STRING_BASE64, bin, &nb_ok, NULL, NULL);

        SetLastError(S131_SENT);
        d_bad = CryptStringToBinaryW(L"!!!bad!!!", 0, CRYPT_STRING_BASE64, bin, &nb_bad, NULL, NULL);
        e_bad = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("b64=%d:%s hex=%d:%s z0=%d:%lu dsz=%d:%lu dsh=%d/%s:%lu dok=%d:%lu:%02X%02X bad=%d/%s",
            b1_ok, c1, b2_ok, c2, b0_ok, (unsigned long)n0,
            d_sz, (unsigned long)nb_sz, d_sh, fe(e_sh, b_sh), (unsigned long)nb_sh,
            d_ok, (unsigned long)nb_ok, (unsigned)bin[0], (unsigned)bin[3],
            d_bad, fe(e_bad, b_bad));
    }

    /* S131-WO-72: BCryptCreateHash reusable/non-reusable post-finish, 0-len, PBKDF2 RFC6070 & iter=0, bad RNG flags */
    if (CASE("S131-WO-72.bcrypt_hash_zero_reuse_and_pbkdf2")) {
        HMODULE hbc = LoadLibraryW(L"bcrypt.dll");
        typedef NTS (WINAPI *fn_open)(void **, LPCWSTR, LPCWSTR, ULONG);
        typedef NTS (WINAPI *fn_close)(void *, ULONG);
        typedef NTS (WINAPI *fn_chash)(void *, void **, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
        typedef NTS (WINAPI *fn_dhash)(void *);
        typedef NTS (WINAPI *fn_hdata)(void *, PUCHAR, ULONG, ULONG);
        typedef NTS (WINAPI *fn_fhash)(void *, PUCHAR, ULONG, ULONG);
        typedef NTS (WINAPI *fn_pbkdf)(void *, PUCHAR, ULONG, PUCHAR, ULONG, ULONGLONG, PUCHAR, ULONG, ULONG);
        typedef NTS (WINAPI *fn_rand)(void *, PUCHAR, ULONG, ULONG);
        NTS s_re0 = -1, s_re1 = -1, s_nr_again = -1, s_pb = -1, s_pb0 = -1, s_rbad = -1;
        BYTE d0[32] = {0}, d1[32] = {0}, dk[20] = {0}, rb[4] = {0};

        if (hbc) {
            fn_open   p_op = (fn_open)GET(hbc, "BCryptOpenAlgorithmProvider");
            fn_close  p_cl = (fn_close)GET(hbc, "BCryptCloseAlgorithmProvider");
            fn_chash  p_ch = (fn_chash)GET(hbc, "BCryptCreateHash");
            fn_dhash  p_dh = (fn_dhash)GET(hbc, "BCryptDestroyHash");
            fn_hdata  p_hd = (fn_hdata)GET(hbc, "BCryptHashData");
            fn_fhash  p_fh = (fn_fhash)GET(hbc, "BCryptFinishHash");
            fn_pbkdf  p_pb = (fn_pbkdf)GET(hbc, "BCryptDeriveKeyPBKDF2");
            fn_rand   p_rn = (fn_rand)GET(hbc, "BCryptGenRandom");
            void *alg = NULL, *alg_hmac = NULL, *hre = NULL, *hnr = NULL;

            if (p_op && p_cl && p_ch && p_dh && p_hd && p_fh) {
                if (p_op(&alg, L"SHA256", NULL, 0) == 0 && alg) {
                    /* Reusable hash: 0-byte hash -> reuse for "abc" */
                    if (p_ch(alg, &hre, NULL, 0, NULL, 0, 0x20 /* BCRYPT_HASH_REUSABLE_FLAG */) == 0 && hre) {
                        p_hd(hre, (PUCHAR)"", 0, 0);
                        s_re0 = p_fh(hre, d0, 32, 0);
                        p_hd(hre, (PUCHAR)"abc", 3, 0);
                        s_re1 = p_fh(hre, d1, 32, 0);
                        p_dh(hre);
                    }
                    /* Non-reusable hash called again after Finish */
                    if (p_ch(alg, &hnr, NULL, 0, NULL, 0, 0) == 0 && hnr) {
                        BYTE tmp[32];
                        p_fh(hnr, tmp, 32, 0);
                        s_nr_again = p_hd(hnr, (PUCHAR)"x", 1, 0);
                        p_dh(hnr);
                    }
                    p_cl(alg, 0);
                }
                if (p_pb && p_op(&alg_hmac, L"SHA1", NULL, 0x8 /* BCRYPT_ALG_HANDLE_HMAC_FLAG */) == 0 && alg_hmac) {
                    s_pb  = p_pb(alg_hmac, (PUCHAR)"password", 8, (PUCHAR)"salt", 4, 1, dk, 20, 0);
                    s_pb0 = p_pb(alg_hmac, (PUCHAR)"password", 8, (PUCHAR)"salt", 4, 0, dk, 20, 0);
                    p_cl(alg_hmac, 0);
                }
            }
            if (p_rn) s_rbad = p_rn(NULL, rb, 4, 0x9999u);
            FreeLibrary(hbc);
        }

        g_ret = 1; g_err = 0;
        ROW("re0=%08lX:%02X%02X re1=%08lX:%02X%02X nr=%08lX pb=%08lX:%02X%02X pb0=%08lX rbad=%08lX",
            (unsigned long)s_re0, (unsigned)d0[0], (unsigned)d0[31],
            (unsigned long)s_re1, (unsigned)d1[0], (unsigned)d1[31],
            (unsigned long)s_nr_again,
            (unsigned long)s_pb, (unsigned)dk[0], (unsigned)dk[19],
            (unsigned long)s_pb0, (unsigned long)s_rbad);
    }

    /* S131-WO-73: LookupAccountSidW / LookupAccountNameW well-known SIDs undersized 122 & nonexistent 1332 */
    if (CASE("S131-WO-73.advapi_lookup_account_sid_name_122")) {
        SID_IDENTIFIER_AUTHORITY world_a = SECURITY_WORLD_SID_AUTHORITY;
        SID_IDENTIFIER_AUTHORITY nt_a    = SECURITY_NT_AUTHORITY;
        PSID s_ev = NULL, s_sys = NULL;
        WCHAR nm[64], dom[64];
        DWORD cnm, cdom, cnm0 = 0, cdom0 = 0, cnm_sh, cdom_sh, cb_sid = 0, cdom_n = 0;
        SID_NAME_USE use0 = 0, use1 = 0, use2 = 0;
        BOOL r0 = FALSE, r_sh = FALSE, r_ok = FALSE, r_sys = FALSE, r_n0 = FALSE, r_nno = FALSE;
        DWORD e0 = 0, e_sh = 0, e_n0 = 0, e_nno = 0;
        char b1[16], b2[16], b3[16], b4[16];

        AllocateAndInitializeSid(&world_a, 1, SECURITY_WORLD_RID, 0,0,0,0,0,0,0, &s_ev);
        AllocateAndInitializeSid(&nt_a, 1, SECURITY_LOCAL_SYSTEM_RID, 0,0,0,0,0,0,0, &s_sys);

        if (s_ev) {
            SetLastError(S131_SENT);
            r0 = LookupAccountSidW(NULL, s_ev, NULL, &cnm0, NULL, &cdom0, &use0);
            e0 = GetLastError();

            cnm_sh = (cnm0 > 1) ? cnm0 - 1 : 1; cdom_sh = 64;
            SetLastError(S131_SENT);
            r_sh = LookupAccountSidW(NULL, s_ev, nm, &cnm_sh, dom, &cdom_sh, &use0);
            e_sh = GetLastError();

            cnm = 64; cdom = 64;
            r_ok = LookupAccountSidW(NULL, s_ev, nm, &cnm, dom, &cdom, &use1);
            FreeSid(s_ev);
        }
        if (s_sys) {
            cnm = 64; cdom = 64;
            r_sys = LookupAccountSidW(NULL, s_sys, nm, &cnm, dom, &cdom, &use2);
            FreeSid(s_sys);
        }

        SetLastError(S131_SENT);
        r_n0 = LookupAccountNameW(NULL, L"Everyone", NULL, &cb_sid, NULL, &cdom_n, &use0);
        e_n0 = GetLastError();

        BYTE sidbuf[64]; cb_sid = sizeof sidbuf; cdom_n = 64;
        SetLastError(S131_SENT);
        r_nno = LookupAccountNameW(NULL, L"S131_NoSuchUser_999", sidbuf, &cb_sid, dom, &cdom_n, &use0);
        e_nno = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("r0=%d/%s:%d sh=%d/%s ok=%d:%d sys=%d:%d n0=%d/%s:%d nno=%d/%s",
            r0, fe(e0, b1), cnm0 > 0, r_sh, fe(e_sh, b2),
            r_ok, (int)use1, r_sys, (int)use2,
            r_n0, fe(e_n0, b3), cb_sid > 0, r_nno, fe(e_nno, b4));
    }

    /* S131-WO-74: AdjustTokenPrivileges empty/bogus/NULL/RO-token & PrivilegeCheck empty */
    if (CASE("S131-WO-74.advapi_adjust_privs_and_priv_check")) {
        HANDLE htok = NULL, hro = NULL;
        TOKEN_PRIVILEGES tp0, tp_bog;
        PRIVILEGE_SET ps0;
        BOOL a_0 = FALSE, a_bog = FALSE, a_nul = FALSE, a_ro = FALSE, pc_0 = FALSE, pf_res = FALSE;
        DWORD e_0 = 0, e_bog = 0, e_nul = 0, e_ro = 0, e_pc0 = 0;
        char b1[16], b2[16], b3[16], b4[16], b5[16];

        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &htok)) {
            memset(&tp0, 0, sizeof tp0); tp0.PrivilegeCount = 0;
            SetLastError(S131_SENT);
            a_0 = AdjustTokenPrivileges(htok, FALSE, &tp0, 0, NULL, NULL);
            e_0 = GetLastError();

            memset(&tp_bog, 0, sizeof tp_bog);
            tp_bog.PrivilegeCount = 1;
            tp_bog.Privileges[0].Luid.LowPart = 0xDEADu;
            tp_bog.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            SetLastError(S131_SENT);
            a_bog = AdjustTokenPrivileges(htok, FALSE, &tp_bog, 0, NULL, NULL);
            e_bog = GetLastError();

            SetLastError(S131_SENT);
            a_nul = AdjustTokenPrivileges(htok, FALSE, NULL, 0, NULL, NULL);
            e_nul = GetLastError();

            memset(&ps0, 0, sizeof ps0);
            ps0.PrivilegeCount = 0; ps0.Control = PRIVILEGE_SET_ALL_NECESSARY;
            SetLastError(S131_SENT);
            pc_0 = PrivilegeCheck(htok, &ps0, &pf_res);
            e_pc0 = GetLastError();
            CloseHandle(htok);
        }
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hro)) {
            memset(&tp0, 0, sizeof tp0);
            SetLastError(S131_SENT);
            a_ro = AdjustTokenPrivileges(hro, FALSE, &tp0, 0, NULL, NULL);
            e_ro = GetLastError();
            CloseHandle(hro);
        }

        g_ret = 1; g_err = 0;
        ROW("a0=%d/%s bog=%d/%s nul=%d/%s ro=%d/%s pc0=%d/%s:%d",
            a_0, fe(e_0, b1), a_bog, fe(e_bog, b2), a_nul, fe(e_nul, b3),
            a_ro, fe(e_ro, b4), pc_0, fe(e_pc0, b5), pf_res);
    }

    /* S131-WO-75: CoCreateGuid / StringFromCLSID / CLSIDFromString vs IIDFromString empty/NULL/case/ws/braces */
    if (CASE("S131-WO-75.ole32_clsid_string_braces_case_ws")) {
        GUID g, g_up, g_lo, g_emp, g_nul, g_i_emp, g_i_nul;
        LPOLESTR s = NULL;
        HRESULT h_cg, h_sf, h_up, h_lo, h_nb, h_sp, h_emp, h_nul, h_iemp, h_inul;
        int ver = -1, var = -1, slen = -1, eq_up = 0, eq_lo = 0, emp_z = 0, nul_z = 0;
        static const GUID gz = {0};

        h_cg = CoCreateGuid(&g);
        if (SUCCEEDED(h_cg)) {
            ver = (g.Data3 >> 12) & 0xF;
            var = (g.Data4[0] >> 6) & 0x3;
        }
        h_sf = StringFromCLSID(&g, &s);
        if (SUCCEEDED(h_sf) && s) {
            slen = (int)wcslen(s);
            CoTaskMemFree(s);
        }

        h_up   = CLSIDFromString(L"{12345678-9ABC-DEF0-1234-56789ABCDEF0}", &g_up);
        h_lo   = CLSIDFromString(L"{12345678-9abc-def0-1234-56789abcdef0}", &g_lo);
        eq_up  = (SUCCEEDED(h_up) && g_up.Data1 == 0x12345678u);
        eq_lo  = (SUCCEEDED(h_lo) && memcmp(&g_up, &g_lo, sizeof g_up) == 0);
        h_nb   = CLSIDFromString(L"12345678-9ABC-DEF0-1234-56789ABCDEF0", &g_lo);
        h_sp   = CLSIDFromString(L"{12345678-9ABC-DEF0-1234-56789ABCDEF0} ", &g_lo);

        memset(&g_emp, 0xAA, sizeof g_emp);
        h_emp  = CLSIDFromString(L"", &g_emp);
        emp_z  = (memcmp(&g_emp, &gz, sizeof gz) == 0);

        memset(&g_nul, 0xAA, sizeof g_nul);
        h_nul  = CLSIDFromString(NULL, &g_nul);
        nul_z  = (memcmp(&g_nul, &gz, sizeof gz) == 0);

        h_iemp = IIDFromString(L"", &g_i_emp);
        h_inul = IIDFromString(NULL, &g_i_nul);

        g_ret = 1; g_err = 0;
        ROW("cg=%08lX:v=%d,%d sf=%08lX:%d up=%08lX:%d lo=%08lX:%d nb=%08lX sp=%08lX emp=%08lX:%d nul=%08lX:%d iid=%08lX,%08lX",
            (unsigned long)h_cg, ver, var, (unsigned long)h_sf, slen,
            (unsigned long)h_up, eq_up, (unsigned long)h_lo, eq_lo,
            (unsigned long)h_nb, (unsigned long)h_sp,
            (unsigned long)h_emp, emp_z, (unsigned long)h_nul, nul_z,
            (unsigned long)h_iemp, (unsigned long)h_inul);
    }

    /* S131-WO-76: SafeArrayCreateVector 0-elem negative lbound, locked redim/destroy, copy, unbalanced unaccess */
    if (CASE("S131-WO-76.oleaut_safearray_vector_0elem_locked_neg")) {
        SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, -5, 0);
        SAFEARRAY *sa_bad = SafeArrayCreateVector(VT_EMPTY, 0, 1);
        SAFEARRAY *cp = NULL;
        LONG lb = 99, ub = 99, clb = 99, cub = 99;
        void *pdata = NULL;
        HRESULT h_acc = -1, h_rdm = -1, h_des = -1, h_cp = -1, h_un1 = -1, h_un2 = -1;
        SAFEARRAYBOUND bnd = { 3, -5 };

        if (sa) {
            SafeArrayGetLBound(sa, 1, &lb);
            SafeArrayGetUBound(sa, 1, &ub);
            h_acc = SafeArrayAccessData(sa, &pdata);
            h_rdm = SafeArrayRedim(sa, &bnd);
            h_des = SafeArrayDestroy(sa);
            h_cp  = SafeArrayCopy(sa, &cp);
            if (SUCCEEDED(h_cp) && cp) {
                SafeArrayGetLBound(cp, 1, &clb);
                SafeArrayGetUBound(cp, 1, &cub);
                SafeArrayDestroy(cp);
            }
            h_un1 = SafeArrayUnaccessData(sa);
            h_un2 = SafeArrayUnaccessData(sa);
            SafeArrayDestroy(sa);
        }
        if (sa_bad) SafeArrayDestroy(sa_bad);

        g_ret = 1; g_err = 0;
        ROW("sa=%d:%ld..%ld bad=%d acc=%08lX rdm=%08lX des=%08lX cp=%08lX:%ld..%ld un=%08lX,%08lX",
            sa != NULL, (long)lb, (long)ub, sa_bad != NULL,
            (unsigned long)h_acc, (unsigned long)h_rdm, (unsigned long)h_des,
            (unsigned long)h_cp, (long)clb, (long)cub,
            (unsigned long)h_un1, (unsigned long)h_un2);
    }

    /* S131-WO-77: VariantChangeTypeEx weird coercions (true/42/""/0x10/&H10, EMPTY/NULL, ALPHABOOL) */
    if (CASE("S131-WO-77.oleaut_variant_changetypeex_coercions")) {
        VARIANT src, dst;
        HRESULT h_t, h_42, h_emp_i, h_0x, h_vh, h_eb, h_ei, h_nb, h_nn, h_ba, h_bn;
        int v_t = 0, v_42 = 0, v_vh = 0, v_ei = -1, eb_len = -1;
        char s_ba[16] = "", s_bn[16] = "";

        VariantInit(&src); VariantInit(&dst);
        V_VT(&src) = VT_BSTR; V_BSTR(&src) = SysAllocString(L"true");
        h_t = VariantChangeTypeEx(&dst, &src, LOCALE_INVARIANT, 0, VT_BOOL);
        v_t = (int)V_BOOL(&dst); VariantClear(&src); VariantClear(&dst);

        V_VT(&src) = VT_BSTR; V_BSTR(&src) = SysAllocString(L" 42 ");
        h_42 = VariantChangeTypeEx(&dst, &src, LOCALE_INVARIANT, 0, VT_I4);
        v_42 = (int)V_I4(&dst); VariantClear(&src); VariantClear(&dst);

        V_VT(&src) = VT_BSTR; V_BSTR(&src) = SysAllocString(L"");
        h_emp_i = VariantChangeTypeEx(&dst, &src, LOCALE_INVARIANT, 0, VT_I4);
        VariantClear(&src); VariantClear(&dst);

        V_VT(&src) = VT_BSTR; V_BSTR(&src) = SysAllocString(L"0x10");
        h_0x = VariantChangeTypeEx(&dst, &src, LOCALE_INVARIANT, 0, VT_I4);
        VariantClear(&src); VariantClear(&dst);

        V_VT(&src) = VT_BSTR; V_BSTR(&src) = SysAllocString(L"&H10");
        h_vh = VariantChangeTypeEx(&dst, &src, LOCALE_INVARIANT, 0, VT_I4);
        v_vh = (int)V_I4(&dst); VariantClear(&src); VariantClear(&dst);

        /* VT_EMPTY -> VT_BSTR & VT_I4 */
        V_VT(&src) = VT_EMPTY;
        h_eb = VariantChangeTypeEx(&dst, &src, LOCALE_INVARIANT, 0, VT_BSTR);
        eb_len = SUCCEEDED(h_eb) ? (int)SysStringLen(V_BSTR(&dst)) : -1;
        VariantClear(&dst);
        h_ei = VariantChangeTypeEx(&dst, &src, LOCALE_INVARIANT, 0, VT_I4);
        v_ei = SUCCEEDED(h_ei) ? (int)V_I4(&dst) : -1;
        VariantClear(&dst);

        /* VT_NULL -> VT_BSTR & VT_NULL */
        V_VT(&src) = VT_NULL;
        h_nb = VariantChangeTypeEx(&dst, &src, LOCALE_INVARIANT, 0, VT_BSTR); VariantClear(&dst);
        h_nn = VariantChangeTypeEx(&dst, &src, LOCALE_INVARIANT, 0, VT_NULL); VariantClear(&dst);

        /* VT_BOOL -> VT_BSTR with & without VARIANT_ALPHABOOL */
        V_VT(&src) = VT_BOOL; V_BOOL(&src) = VARIANT_TRUE;
        h_ba = VariantChangeTypeEx(&dst, &src, LOCALE_INVARIANT, VARIANT_ALPHABOOL, VT_BSTR);
        if (SUCCEEDED(h_ba)) w2a(V_BSTR(&dst), s_ba, sizeof s_ba);
        VariantClear(&dst);
        h_bn = VariantChangeTypeEx(&dst, &src, LOCALE_INVARIANT, 0, VT_BSTR);
        if (SUCCEEDED(h_bn)) w2a(V_BSTR(&dst), s_bn, sizeof s_bn);
        VariantClear(&dst);

        g_ret = 1; g_err = 0;
        ROW("t=%08lX:%d i42=%08lX:%d em=%08lX 0x=%08lX vh=%08lX:%d e=%08lX/%d,%08lX/%d n=%08lX,%08lX b=%08lX:%s,%08lX:%s",
            (unsigned long)h_t, v_t, (unsigned long)h_42, v_42, (unsigned long)h_emp_i,
            (unsigned long)h_0x, (unsigned long)h_vh, v_vh,
            (unsigned long)h_eb, eb_len, (unsigned long)h_ei, v_ei,
            (unsigned long)h_nb, (unsigned long)h_nn,
            (unsigned long)h_ba, s_ba, (unsigned long)h_bn, s_bn);
    }

    /* S131-WO-78: SysAllocStringLen / SysReAllocStringLen embedded NULs & NULL ptrs */
    if (CASE("S131-WO-78.oleaut_sysalloc_realloc_embedded_nul")) {
        static const WCHAR emb[5] = { L'a', 0, L'b', 0, L'c' };
        BSTR b = SysAllocStringLen(emb, 5);
        BSTR b0 = SysAllocStringLen(NULL, 0);
        UINT l1 = SysStringLen(b), bl1 = SysStringByteLen(b);
        int emb_ok = (b && b[0] == L'a' && b[1] == 0 && b[2] == L'b' && b[4] == L'c');
        INT r_grow = SysReAllocStringLen(&b, NULL, 8);
        UINT l2 = SysStringLen(b);
        int kept_prefix = (b && b[0] == L'a' && b[2] == L'b' && b[4] == L'c');
        INT r_shr = SysReAllocStringLen(&b, L"xy", 2);
        UINT l3 = SysStringLen(b);
        INT r_nul = SysReAllocString(&b, NULL);
        int b_is_null = (b == NULL);
        UINT l_nul = SysStringLen(NULL), bl_nul = SysStringByteLen(NULL);
        int b0_nn = (b0 != NULL);
        UINT b0_l = SysStringLen(b0);
        SysFreeString(b0);
        SysFreeString(NULL);

        g_ret = 1; g_err = 0;
        ROW("l1=%u/%u:%d grow=%d:%u,%d shr=%d:%u rnul=%d:%d b0=%d:%u nul=%u,%u",
            l1, bl1, emb_ok, r_grow, l2, kept_prefix, r_shr, l3, r_nul, b_is_null, b0_nn, b0_l, l_nul, bl_nul);
    }

    /* S131-WO-79: ucrtbase strtoll / strtoull / wcstoll / wcstoull bases 0/16/36/invalid, ERANGE, negative */
    if (CASE("S131-WO-79.crt_strtoll_wcstoull_bases_overflow")) {
        HMODULE huc = LoadLibraryW(L"ucrtbase.dll");
        typedef long long          (__cdecl *fn_stll)(const char *, char **, int);
        typedef unsigned long long (__cdecl *fn_stull)(const char *, char **, int);
        typedef unsigned long long (__cdecl *fn_wtull)(const WCHAR *, WCHAR **, int);
        typedef int *              (__cdecl *fn_err)(void);
        long long v_b0x = 0, v_b0o = 0, v_b36 = 0, v_ov = 0;
        unsigned long long v_neg = 0, v_wov = 0;
        int e_ov = 0, e_neg = 0, e_wov = 0, end_eq = 0;

        if (huc) {
            fn_stll  p_sll  = (fn_stll)GET(huc, "strtoll");
            fn_stull p_sull = (fn_stull)GET(huc, "strtoull");
            fn_wtull p_wull = (fn_wtull)GET(huc, "wcstoull");
            fn_err   p_err  = (fn_err)GET(huc, "_errno");
            if (p_sll && p_sull && p_wull && p_err) {
                char *ep = NULL; WCHAR *wep = NULL;
                const char *bad = "  xyz";
                *p_err() = 0; v_b0x = p_sll("0x10", &ep, 0);
                *p_err() = 0; v_b0o = p_sll("010",  &ep, 0);
                *p_err() = 0; v_b36 = p_sll("z",    &ep, 36);

                *p_err() = 0; v_ov = p_sll("99999999999999999999999", &ep, 10); e_ov = *p_err();
                *p_err() = 0; v_neg = p_sull("-1", &ep, 10); e_neg = *p_err();
                *p_err() = 0; v_wov = p_wull(L"99999999999999999999999", &wep, 10); e_wov = *p_err();

                p_sll(bad, &ep, 10);
                end_eq = (ep == bad);
            }
            FreeLibrary(huc);
        }

        g_ret = 1; g_err = 0;
        ROW("b=%lld,%lld,%lld ov=%d/%d neg=%d/%d wov=%d/%d end=%d",
            v_b0x, v_b0o, v_b36,
            v_ov == LLONG_MAX, e_ov,
            v_neg == ULLONG_MAX, e_neg,
            v_wov == ULLONG_MAX, e_wov, end_eq);
    }

    /* S131-WO-80: msvcrt wcstok_s, _vsnprintf_s / _snwprintf_s _TRUNCATE, memcpy_s */
    if (CASE("S131-WO-80.crt_wcstok_s_vsnprintf_s_swprintf_s")) {
        HMODULE hcr = LoadLibraryW(L"msvcrt.dll");
        typedef WCHAR * (__cdecl *fn_wtok)(WCHAR *, const WCHAR *, WCHAR **);
        typedef int     (__cdecl *fn_vsn)(char *, size_t, size_t, const char *, va_list);
        typedef int     (__cdecl *fn_swn)(WCHAR *, size_t, size_t, const WCHAR *, ...);
        typedef int     (__cdecl *fn_mcp)(void *, size_t, const void *, size_t);
        int tcnt = 0, r_tr = 99, r_ex = 99, r_vtr = 99, r_mcp = 99;
        char sbuf[8] = "ZZZZZZZ", vbuf[8] = "ZZZZZZZ", tok_a[32] = "";
        WCHAR wbuf[8] = L"ZZZZZZZ";

        if (hcr) {
            fn_wtok p_tok = (fn_wtok)GET(hcr, "wcstok_s");
            fn_swn  p_swn = (fn_swn)GET(hcr, "_snwprintf_s");
            fn_mcp  p_mcp = (fn_mcp)GET(hcr, "memcpy_s");
            fn_vsn  p_vsn = (fn_vsn)GET(hcr, "_vsnprintf_s");

            if (p_tok) {
                WCHAR src[32] = L",,a;,b,,c;", *ctx = NULL, *t;
                int pos = 0;
                for (t = p_tok(src, L",;", &ctx); t; t = p_tok(NULL, L",;", &ctx)) {
                    char a[16]; w2a(t, a, sizeof a);
                    pos += snprintf(tok_a + pos, sizeof tok_a - (size_t)pos, "%s%s", tcnt ? "|" : "", a);
                    tcnt++;
                }
            }
            if (p_swn) {
                r_tr = p_swn(wbuf, 5, (size_t)-1 /* _TRUNCATE */, L"ABCDEFGH");
                w2a(wbuf, sbuf, sizeof sbuf);
                r_ex = p_swn(wbuf, 5, (size_t)-1, L"ABCD");
            }
            if (p_vsn) {
                r_vtr = s131_vsn_call(p_vsn, vbuf, 5, (size_t)-1 /* _TRUNCATE */, "%s%d", "ABC", 1234);
            }
            if (p_mcp) {
                char d[8] = {0};
                r_mcp = p_mcp(d, 4, "1234", 4);
            }
            FreeLibrary(hcr);
        }

        g_ret = 1; g_err = 0;
        ROW("tok=%d:%s tr=%d:%s ex=%d vtr=%d:%s mcp=%d", tcnt, tok_a, r_tr, sbuf, r_ex, r_vtr, vbuf, r_mcp);
    }

    /* S131-WO-81: RtlUnicodeStringToInteger (0x/0o/0b/ws/empty/badbase) & RtlIntegerToUnicodeString */
    if (CASE("S131-WO-81.nt_rtl_unicodestring_to_integer_and_int_to_u")) {
        typedef NTS (NTAPI *fn_u2i)(const UStr *, ULONG, PULONG);
        typedef NTS (NTAPI *fn_i2u)(ULONG, ULONG, UStr *);
        fn_u2i p_u2i = (fn_u2i)GET(g_nt, "RtlUnicodeStringToInteger");
        fn_i2u p_i2u = (fn_i2u)GET(g_nt, "RtlIntegerToUnicodeString");
        NTS s_hex = -1, s_oct = -1, s_bin = -1, s_neg = -1, s_emp = -1, s_nondig = -1, s_badb = -1;
        NTS s_i10 = -1, s_i16 = -1, s_i0 = -1, s_ish = -1;
        ULONG v_hex = 0, v_oct = 0, v_bin = 0, v_neg = 0, v_emp = 99, v_nd = 99, v_bb = 99;
        WCHAR wb[32];
        UStr uout;
        char c10[16] = "", c16[16] = "", c0[16] = "";

        if (p_u2i) {
            WCHAR w1[] = L"  0x1A", w2[] = L"0o17", w3[] = L"0b1010", w4[] = L"-42", w5[] = L"", w6[] = L"xyz";
            UStr u1 = {12,14,w1}, u2 = {8,10,w2}, u3 = {12,14,w3}, u4 = {6,8,w4}, u5 = {0,2,w5}, u6 = {6,8,w6};
            s_hex    = p_u2i(&u1, 0, &v_hex);
            s_oct    = p_u2i(&u2, 0, &v_oct);
            s_bin    = p_u2i(&u3, 0, &v_bin);
            s_neg    = p_u2i(&u4, 10, &v_neg);
            s_emp    = p_u2i(&u5, 10, &v_emp);
            s_nondig = p_u2i(&u6, 10, &v_nd);
            s_badb   = p_u2i(&u4, 7,  &v_bb);
        }
        if (p_i2u) {
            uout.Length = 0; uout.MaximumLength = sizeof wb; uout.Buffer = wb;
            s_i10 = p_i2u(1234, 10, &uout); wb[uout.Length / 2] = 0; w2a(wb, c10, sizeof c10);
            s_i16 = p_i2u(0xAB, 16, &uout); wb[uout.Length / 2] = 0; w2a(wb, c16, sizeof c16);
            s_i0  = p_i2u(56,   0,  &uout); wb[uout.Length / 2] = 0; w2a(wb, c0,  sizeof c0);
            uout.MaximumLength = 4; /* 2 WCHARs, too small for "1234" */
            s_ish = p_i2u(1234, 10, &uout);
        }

        g_ret = 1; g_err = 0;
        ROW("u2i=x:%08lX/%lu,o:%08lX/%lu,b:%08lX/%lu,n:%08lX/%ld,e:%08lX/%lu,nd:%08lX/%lu,bb:%08lX i2u=10:%08lX/%s,16:%08lX/%s,0:%08lX/%s,sh:%08lX",
            (unsigned long)s_hex, (unsigned long)v_hex,
            (unsigned long)s_oct, (unsigned long)v_oct,
            (unsigned long)s_bin, (unsigned long)v_bin,
            (unsigned long)s_neg, (long)(INT)v_neg,
            (unsigned long)s_emp, (unsigned long)v_emp,
            (unsigned long)s_nondig, (unsigned long)v_nd,
            (unsigned long)s_badb,
            (unsigned long)s_i10, c10, (unsigned long)s_i16, c16,
            (unsigned long)s_i0, c0, (unsigned long)s_ish);
    }

    /* S131-WO-82: Get/SetHandleInformation PROTECT_FROM_CLOSE & CompareObjectHandles */
    if (CASE("S131-WO-82.k32_get_set_handle_info_and_compare_objs")) {
        HMODULE hkb = GetModuleHandleW(L"kernelbase.dll");
        typedef BOOL (WINAPI *fn_coh)(HANDLE, HANDLE);
        fn_coh p_coh = hkb ? (fn_coh)GET(hkb, "CompareObjectHandles") : NULL;
        HANDLE e1 = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE e2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE edup = NULL;
        DWORD fl = 0, e_cl = 0, exc_cl = 0;
        BOOL s_prot = FALSE, g_fl = FALSE, cl_prot = FALSE, c_same = FALSE, c_dup = FALSE, c_diff = FALSE, c_inv = FALSE;
        char b1[16];

        if (e1) {
            DuplicateHandle(GetCurrentProcess(), e1, GetCurrentProcess(), &edup, 0, FALSE, DUPLICATE_SAME_ACCESS);
            if (p_coh) {
                c_same = p_coh(e1, e1);
                c_dup  = edup ? p_coh(e1, edup) : FALSE;
                c_diff = e2   ? p_coh(e1, e2)   : FALSE;
                c_inv  = p_coh(e1, INVALID_HANDLE_VALUE);
            }
            s_prot = SetHandleInformation(e1, HANDLE_FLAG_PROTECT_FROM_CLOSE | HANDLE_FLAG_INHERIT,
                                          HANDLE_FLAG_PROTECT_FROM_CLOSE | HANDLE_FLAG_INHERIT);
            g_fl   = GetHandleInformation(e1, &fl);

            g_exc = 0;
            SetLastError(S131_SENT);
            TRY { cl_prot = CloseHandle(e1); e_cl = GetLastError(); } CATCH
            exc_cl = g_exc; g_exc = 0;

            SetHandleInformation(e1, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
            CloseHandle(e1);
        }
        if (e2) CloseHandle(e2);
        if (edup) CloseHandle(edup);

        g_ret = 1; g_err = 0;
        ROW("hi=%d,%d:%lX cl=%d/%s/%08lX coh=%d:%d,%d,%d,%d",
            s_prot, g_fl, (unsigned long)fl, cl_prot, fe(e_cl, b1), (unsigned long)exc_cl,
            p_coh != NULL, c_same, c_dup, c_diff, c_inv);
    }

    /* S131-WO-83: lstrcpynW, lstrlenW(NULL), lstrcmpW word-sort vs CompareStringOrdinal */
    if (CASE("S131-WO-83.k32_lstrcmp_lstrlen_lstrcpyn_edges")) {
        WCHAR b1[8] = L"ZZZZZZZ", b0[8] = L"ZZZZZZZ", b_sh[8] = L"ZZZZZZZ";
        LPWSTR r1, r0, rsh;
        int ln_nul, cmp_w, cmp_ord, cmp_ci, cmp_ci_s;
        char s1[16], s0[16], ssh[16];

        r1  = lstrcpynW(b1, L"HELLO", 1);  w2a(b1, s1, sizeof s1);
        r0  = lstrcpynW(b0, L"HELLO", 0);  w2a(b0, s0, sizeof s0);
        rsh = lstrcpynW(b_sh, L"HELLO", 4); w2a(b_sh, ssh, sizeof ssh);
        ln_nul = lstrlenW(NULL);

        /* Word sort ("a-b" > "ab" or < "ab") vs ordinal ("-" 0x2D < "b" 0x62) */
        cmp_w   = lstrcmpW(L"a-b", L"ab");
        cmp_ord = CompareStringOrdinal(L"a-b", -1, L"ab", -1, FALSE);
        cmp_ci  = CompareStringOrdinal(L"AbC", -1, L"aBc", -1, TRUE);
        /* Sharp-s (0x00DF) vs "SS": ordinal never expands ligatures! */
        WCHAR ss[2] = { 0x00DF, 0 };
        cmp_ci_s = CompareStringOrdinal(ss, -1, L"SS", -1, TRUE);

        g_ret = 1; g_err = 0;
        ROW("cp=1:%d/%s,0:%d/%s,4:%d/%s ln=%d w=%d ord=%d ci=%d cis=%d",
            r1 != NULL, s1, r0 != NULL, s0, rsh != NULL, ssh,
            ln_nul, cmp_w < 0 ? -1 : (cmp_w > 0 ? 1 : 0), cmp_ord, cmp_ci, cmp_ci_s);
    }

    /* S131-WO-84: Loopback TCP getsockname/getpeername, shutdown(SD_SEND) EOF & WSAESHUTDOWN, SO_ACCEPTCONN */
    if (CASE("S131-WO-84.ws2_socket_shutdown_dup_and_peer_sockname")) {
        WSADATA wd;
        SOCKET sl = INVALID_SOCKET, sc = INVALID_SOCKET, sa = INVALID_SOCKET;
        struct sockaddr_in addr, sn, pn;
        int alen = sizeof addr, r_unb = -1, e_unb = 0, r_sd_un = -1, e_sd_un = 0;
        int ac_l = -1, ac_c = -1, peer_ok = 0, r_eof = -9, r_send_after = -9, e_sa = 0;
        char buf[8];

        WSAStartup(0x0202, &wd);
        sl = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (sl != INVALID_SOCKET) {
            alen = sizeof sn;
            r_unb = getsockname(sl, (struct sockaddr *)&sn, &alen);
            e_unb = r_unb ? WSAGetLastError() : 0;

            r_sd_un = shutdown(sl, SD_SEND);
            e_sd_un = r_sd_un ? WSAGetLastError() : 0;

            memset(&addr, 0, sizeof addr);
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            if (bind(sl, (struct sockaddr *)&addr, sizeof addr) == 0 && listen(sl, 1) == 0) {
                int optl = sizeof ac_l;
                getsockopt(sl, SOL_SOCKET, SO_ACCEPTCONN, (char *)&ac_l, &optl);
                alen = sizeof sn;
                getsockname(sl, (struct sockaddr *)&sn, &alen);

                sc = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                if (sc != INVALID_SOCKET && connect(sc, (struct sockaddr *)&sn, sizeof sn) == 0) {
                    optl = sizeof ac_c;
                    getsockopt(sc, SOL_SOCKET, SO_ACCEPTCONN, (char *)&ac_c, &optl);
                    sa = accept(sl, NULL, NULL);
                    if (sa != INVALID_SOCKET) {
                        alen = sizeof pn;
                        if (getpeername(sc, (struct sockaddr *)&pn, &alen) == 0)
                            peer_ok = (pn.sin_port == sn.sin_port && pn.sin_addr.s_addr == sn.sin_addr.s_addr);
                        shutdown(sc, SD_SEND);
                        r_eof = recv(sa, buf, sizeof buf, 0);
                        r_send_after = send(sc, "x", 1, 0);
                        e_sa = (r_send_after == SOCKET_ERROR) ? WSAGetLastError() : 0;
                        closesocket(sa);
                    }
                }
                if (sc != INVALID_SOCKET) closesocket(sc);
            }
            closesocket(sl);
        }
        WSACleanup();

        g_ret = 1; g_err = 0;
        ROW("unb=%d/%d sdun=%d/%d ac=%d,%d peer=%d eof=%d sa=%d/%d",
            r_unb, e_unb, r_sd_un, e_sd_un, ac_l, ac_c, peer_ok, r_eof, r_send_after, e_sa);
    }

    CoUninitialize();
}

static const Group g_groups[] = {
    { "env",          grp_env,           0, 0, 15000 },
    { "s131_reprobe", grp_s131_reprobe,  0, 0, 20000 },
    { "s131_fileio",  grp_s131_fileio,   0, 0, 20000 },
    { "s131_procsync",grp_s131_procsync, 0, 0, 20000 },
    { "s131_memldr",  grp_s131_memldr,   0, 0, 20000 },
    { "s131_regnls",  grp_s131_regnls,   0, 0, 20000 },
    { "s131_ui_gdi",  grp_s131_ui_gdi,   0, 0, 20000 },
    { "s131_netcomcrt",grp_s131_netcomcrt,0, 0, 20000 }
};

int main(int argc, char **argv)
{
    (void)SKIPROW;
    (void)ROWST;
    return frame_main(argc, argv, g_groups, (int)(sizeof g_groups / sizeof g_groups[0]), "s131");
}
