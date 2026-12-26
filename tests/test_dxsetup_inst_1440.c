/*
 * Regression test for DXS-1, DXS-2, DXS-3, advpack siblings, and H18E-1:
 *  - DXS-1: leaf symlinks inside drive_c (Proton/Wine builtin stubs in SysWOW64/catroot)
 *           are unlinked and replaced with regular files inside drive_c without modifying
 *           the external host target (including read-only & dangling targets);
 *           escaping & dangling directory symlinks STILL fail with ERROR_ACCESS_DENIED (5).
 *  - DXS-2: overwriting existing FILE_ATTRIBUTE_READONLY / chmod 0444 targets inside drive_c
 *           succeeds in SetupCommitFileQueueW, SetupInstallFromInfSectionW, SetupIterateCabinetW,
 *           SetupInstallFileExW, pSetupInstallCatalog, AdvInstallFileW, ExtractFilesW, FileSaveRestoreW.
 *  - DXS-3: SetupCommitFileQueueW preserves the real Win32Error when a queue callback
 *           (like DXSETUP's CabCallback) opens a log with CreateFile(..., OPEN_ALWAYS)
 *           clobbering LastError to 183 (ERROR_ALREADY_EXISTS) before returning FILEOP_ABORT.
 *  - H18E-1: thread ExitThread inside SetupCommitFileQueueA (wtoa_cb) does not fault/deadlock
 *            calling tt_heap_free during tt_unwind_ending (at_end=false).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s (gle=%lu)\n", __LINE__, #cond, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- setupapi types & constants ---- */
#define INF_STYLE_WIN4              0x00000002u
#define SPINST_FILES                0x00000010u
#define SP_COPY_NEWER_OR_SAME       0x00000004u
#define FILEOP_ABORT                0u
#define FILEOP_DOIT                 1u
#define FILEOP_SKIP                 2u
#define SPFILENOTIFY_STARTQUEUE     0x00000001u
#define SPFILENOTIFY_ENDQUEUE       0x00000002u
#define SPFILENOTIFY_STARTSUBQUEUE  0x00000003u
#define SPFILENOTIFY_ENDSUBQUEUE    0x00000004u
#define SPFILENOTIFY_STARTDELETE    0x00000005u
#define SPFILENOTIFY_DELETEERROR    0x00000007u
#define SPFILENOTIFY_STARTRENAME    0x00000008u
#define SPFILENOTIFY_RENAMEERROR    0x0000000Au
#define SPFILENOTIFY_STARTCOPY      0x0000000Bu
#define SPFILENOTIFY_COPYERROR      0x0000000Du
#define SPFILENOTIFY_NEEDMEDIA      0x0000000Eu
#define SPFILENOTIFY_FILEINCABINET  0x00000011u
#define SPFILENOTIFY_FILEEXTRACTED  0x00000013u

typedef UINT (CALLBACK *PSP_FILE_CALLBACK_W_T)(PVOID, UINT, UINT_PTR, UINT_PTR);
typedef UINT (CALLBACK *PSP_FILE_CALLBACK_A_T)(PVOID, UINT, UINT_PTR, UINT_PTR);

typedef struct {
    PCWSTR Target;
    PCWSTR Source;
    UINT   Win32Error;
    DWORD  Flags;
} FILEPATHS_W_T;

typedef struct {
    PCWSTR NameInCabinet;
    DWORD  FileSize;
    DWORD  Win32Error;
    WORD   DosDate;
    WORD   DosTime;
    WORD   DosAttribs;
    WCHAR  FullTargetName[MAX_PATH];
} FILE_IN_CABINET_INFO_W_T;

typedef HANDLE (WINAPI *pSetupOpenInfFileW)(PCWSTR, PCWSTR, DWORD, PUINT);
typedef void   (WINAPI *pSetupCloseInfFile)(HANDLE);
typedef BOOL   (WINAPI *pSetupInstallFromInfSectionW)(HWND, HANDLE, PCWSTR, UINT, HKEY, PCWSTR, UINT, PSP_FILE_CALLBACK_W_T, PVOID, HANDLE, PVOID);
typedef HANDLE (WINAPI *pSetupOpenFileQueue)(void);
typedef BOOL   (WINAPI *pSetupCloseFileQueue)(HANDLE);
typedef BOOL   (WINAPI *pSetupQueueCopyW)(HANDLE, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR, DWORD);
typedef BOOL   (WINAPI *pSetupQueueDeleteW)(HANDLE, PCWSTR, PCWSTR);
typedef BOOL   (WINAPI *pSetupQueueRenameW)(HANDLE, PCWSTR, PCWSTR, PCWSTR, PCWSTR);
typedef BOOL   (WINAPI *pSetupCommitFileQueueW)(HWND, HANDLE, PSP_FILE_CALLBACK_W_T, PVOID);
typedef BOOL   (WINAPI *pSetupCommitFileQueueA)(HWND, HANDLE, PSP_FILE_CALLBACK_A_T, PVOID);
typedef BOOL   (WINAPI *pSetupIterateCabinetW)(PCWSTR, DWORD, PSP_FILE_CALLBACK_W_T, PVOID);
typedef BOOL   (WINAPI *pSetupInstallFileExW)(HANDLE, PVOID, PCWSTR, PCWSTR, PCWSTR, DWORD, PSP_FILE_CALLBACK_W_T, PVOID, PBOOL);
typedef DWORD  (WINAPI *ppSetupInstallCatalog)(PCWSTR, PCWSTR, PWSTR);
typedef DWORD  (WINAPI *ppSetupMakeSurePathExists)(PCWSTR);

/* ---- advpack types & constants ---- */
#define AIF_QUIET                   0x20000000u
#define AIF_NOVERSIONCHECK          0x00000004u
#define IE4_RESTORE                 0x00000001u
#define IE4_NOENUMKEY               0x00000020u

typedef HRESULT (WINAPI *pAdvInstallFileW)(HWND, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD);
typedef HRESULT (WINAPI *pExtractFilesW)(LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPVOID, DWORD);
typedef HRESULT (WINAPI *pFileSaveRestoreW)(HWND, LPWSTR, LPWSTR, LPWSTR, DWORD);

/* ---- helpers ---- */

static BOOL write_bytes_w(const WCHAR *path, const void *buf, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, buf, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

static BOOL write_str_w(const WCHAR *path, const char *s)
{
    return write_bytes_w(path, s, (DWORD)strlen(s));
}

static BOOL read_eq_w(const WCHAR *path, const char *expected)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    char buf[256];
    DWORD rd = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf) - 1, &rd, NULL);
    CloseHandle(h);
    if (!ok) return FALSE;
    buf[rd] = 0;
    return strcmp(buf, expected) == 0;
}

static BOOL file_exists_w(const WCHAR *path)
{
    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

/* Build a minimal uncompressed MSCF cabinet with one file and custom DOS attribs */
static size_t make_single_cab(BYTE *out, const char *name, const char *data, WORD dos_attribs)
{
    size_t nlen = strlen(name);
    size_t dlen = strlen(data);
    size_t hdr = 36, fold = 8, fentry = 16 + nlen + 1;
    size_t data_off = hdr + fold + fentry;
    size_t total_sz = data_off + 8 + dlen;
    memset(out, 0, total_sz);
    BYTE *p = out;
    memcpy(p, "MSCF", 4);
    *(DWORD *)(p + 8) = (DWORD)total_sz;
    *(DWORD *)(p + 16) = (DWORD)(hdr + fold);
    p[24] = 3; p[25] = 1;
    *(WORD *)(p + 26) = 1; *(WORD *)(p + 28) = 1; *(WORD *)(p + 32) = 0x4242;
    p += hdr;
    *(DWORD *)p = (DWORD)data_off; *(WORD *)(p + 4) = 1; *(WORD *)(p + 6) = 0;
    p += fold;
    *(DWORD *)p = (DWORD)dlen;
    *(DWORD *)(p + 4) = 0;
    *(WORD *)(p + 10) = 0x5A21;
    *(WORD *)(p + 12) = 0x6000;
    *(WORD *)(p + 14) = dos_attribs;
    memcpy(p + 16, name, nlen + 1);
    p += fentry;
    *(WORD *)(p + 4) = (WORD)dlen;
    *(WORD *)(p + 6) = (WORD)dlen;
    p += 8;
    memcpy(p, data, dlen);
    return total_sz;
}

/* ---- DXS-3 callback simulating DXSETUP CabCallback (clobbers LastError=183 via OPEN_ALWAYS) ---- */

typedef struct {
    UINT saw_error;
    DWORD gle_on_entry;
    DWORD abort_mode; /* 0 = abort on *ERROR with OPEN_ALWAYS(183), 1 = abort on STARTCOPY w/ custom err, 2 = abort on STARTCOPY w/ no SetLastError */
    const WCHAR *log_path;
} ClobberCtx;

static UINT CALLBACK clobber_cb(PVOID pv, UINT notif, UINT_PTR p1, UINT_PTR p2)
{
    (void)p2;
    ClobberCtx *c = (ClobberCtx *)pv;
    if (notif == SPFILENOTIFY_STARTQUEUE || notif == SPFILENOTIFY_STARTSUBQUEUE)
        return 1;
    if (notif == SPFILENOTIFY_NEEDMEDIA)
        return FILEOP_DOIT;
    if (notif == SPFILENOTIFY_STARTCOPY) {
        if (c->abort_mode == 1) {
            SetLastError(ERROR_DISK_FULL);
            return FILEOP_ABORT;
        }
        if (c->abort_mode == 2)
            return FILEOP_ABORT;
        return FILEOP_DOIT;
    }
    if (notif == SPFILENOTIFY_STARTDELETE || notif == SPFILENOTIFY_STARTRENAME)
        return FILEOP_DOIT;
    if (notif == SPFILENOTIFY_COPYERROR || notif == SPFILENOTIFY_DELETEERROR || notif == SPFILENOTIFY_RENAMEERROR) {
        const FILEPATHS_W_T *fp = (const FILEPATHS_W_T *)p1;
        c->gle_on_entry = GetLastError();
        c->saw_error = fp ? fp->Win32Error : 0;
        /* Simulate DXSETUP opening DXError.log with OPEN_ALWAYS -> sets LastError = 183 */
        HANDLE h = CreateFileW(c->log_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        return FILEOP_ABORT;
    }
    return 0;
}

/* ---- CAB extract callback ---- */

typedef struct {
    const WCHAR *target;
    UINT extract_err;
} CabCtx;

static UINT CALLBACK cab_cb(PVOID pv, UINT notif, UINT_PTR p1, UINT_PTR p2)
{
    (void)p2;
    CabCtx *c = (CabCtx *)pv;
    if (notif == SPFILENOTIFY_FILEINCABINET) {
        FILE_IN_CABINET_INFO_W_T *fi = (FILE_IN_CABINET_INFO_W_T *)p1;
        lstrcpynW(fi->FullTargetName, c->target, MAX_PATH);
        return FILEOP_DOIT;
    }
    if (notif == SPFILENOTIFY_FILEEXTRACTED) {
        const FILEPATHS_W_T *fp = (const FILEPATHS_W_T *)p1;
        c->extract_err = fp ? fp->Win32Error : 0;
        return c->extract_err;
    }
    return 0;
}

/* ---- H18E-1 worker thread exiting inside SetupCommitFileQueueA (wtoa_cb) ---- */

typedef struct {
    pSetupOpenFileQueue open_q;
    pSetupCloseFileQueue close_q;
    pSetupQueueCopyW queue_copy;
    pSetupCommitFileQueueA commit_a;
    const WCHAR *src_dir;
    const WCHAR *dst_dir;
} ExitCbArgs;

static UINT CALLBACK exit_inside_cb_a(PVOID pv, UINT notif, UINT_PTR p1, UINT_PTR p2)
{
    (void)pv; (void)p1; (void)p2;
    if (notif == SPFILENOTIFY_STARTQUEUE || notif == SPFILENOTIFY_STARTSUBQUEUE)
        return 1;
    if (notif == SPFILENOTIFY_NEEDMEDIA)
        return FILEOP_DOIT;
    if (notif == SPFILENOTIFY_STARTCOPY) {
        /* Triggers tt_unwind_ending while wtoa_cb's gb_undo is active on the stack */
        ExitThread(42);
    }
    return FILEOP_DOIT;
}

static DWORD WINAPI h18e1_worker(LPVOID lp)
{
    ExitCbArgs *a = (ExitCbArgs *)lp;
    HANDLE q = a->open_q();
    if (q == INVALID_HANDLE_VALUE) return 1;
    a->queue_copy(q, a->src_dir, NULL, L"payload.dll", NULL, NULL, a->dst_dir, L"h18e1_never.dll", 0);
    a->commit_a(NULL, q, exit_inside_cb_a, NULL);
    a->close_q(q);
    return 99;
}

static void wfmt(WCHAR *out, size_t cap, const WCHAR *a, const WCHAR *b)
{
    _snwprintf(out, cap, L"%ls\\%ls", a, b);
    out[cap - 1] = 0;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <Z:outside_dir_files> <Z:outside_dir_escape>\n", argv[0]);
        return 2;
    }
    WCHAR outside[MAX_PATH] = {0}, outside_dir[MAX_PATH] = {0};
    MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, outside, MAX_PATH);
    MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, outside_dir, MAX_PATH);

    HMODULE hsp = LoadLibraryW(L"setupapi.dll");
    HMODULE hadv = LoadLibraryW(L"advpack.dll");
    CHECK(hsp != NULL && hadv != NULL);
    if (!hsp || !hadv) return 1;

    pSetupOpenInfFileW          f_OpenInf    = (pSetupOpenInfFileW)GetProcAddress(hsp, "SetupOpenInfFileW");
    pSetupCloseInfFile          f_CloseInf   = (pSetupCloseInfFile)GetProcAddress(hsp, "SetupCloseInfFile");
    pSetupInstallFromInfSectionW f_InstInf   = (pSetupInstallFromInfSectionW)GetProcAddress(hsp, "SetupInstallFromInfSectionW");
    pSetupOpenFileQueue         f_OpenQ      = (pSetupOpenFileQueue)GetProcAddress(hsp, "SetupOpenFileQueue");
    pSetupCloseFileQueue        f_CloseQ     = (pSetupCloseFileQueue)GetProcAddress(hsp, "SetupCloseFileQueue");
    pSetupQueueCopyW            f_QCopy      = (pSetupQueueCopyW)GetProcAddress(hsp, "SetupQueueCopyW");
    pSetupQueueDeleteW          f_QDel       = (pSetupQueueDeleteW)GetProcAddress(hsp, "SetupQueueDeleteW");
    pSetupQueueRenameW          f_QRen       = (pSetupQueueRenameW)GetProcAddress(hsp, "SetupQueueRenameW");
    pSetupCommitFileQueueW      f_CommitW    = (pSetupCommitFileQueueW)GetProcAddress(hsp, "SetupCommitFileQueueW");
    pSetupCommitFileQueueA      f_CommitA    = (pSetupCommitFileQueueA)GetProcAddress(hsp, "SetupCommitFileQueueA");
    pSetupIterateCabinetW       f_IterCab    = (pSetupIterateCabinetW)GetProcAddress(hsp, "SetupIterateCabinetW");
    pSetupInstallFileExW        f_InstFileEx = (pSetupInstallFileExW)GetProcAddress(hsp, "SetupInstallFileExW");
    ppSetupInstallCatalog       f_InstCat    = (ppSetupInstallCatalog)GetProcAddress(hsp, "pSetupInstallCatalog");
    ppSetupMakeSurePathExists   f_MakePath   = (ppSetupMakeSurePathExists)GetProcAddress(hsp, "pSetupMakeSurePathExists");
    PSP_FILE_CALLBACK_W_T       f_DefCbW     = (PSP_FILE_CALLBACK_W_T)GetProcAddress(hsp, "SetupDefaultQueueCallbackW");

    pAdvInstallFileW            f_AdvInst    = (pAdvInstallFileW)GetProcAddress(hadv, "AdvInstallFileW");
    pExtractFilesW              f_ExtFiles   = (pExtractFilesW)GetProcAddress(hadv, "ExtractFilesW");
    pFileSaveRestoreW           f_SaveRest   = (pFileSaveRestoreW)GetProcAddress(hadv, "FileSaveRestoreW");

    CHECK(f_OpenInf && f_CloseInf && f_InstInf && f_OpenQ && f_CloseQ && f_QCopy && f_QDel && f_QRen &&
          f_CommitW && f_CommitA && f_IterCab && f_InstFileEx && f_InstCat && f_MakePath && f_DefCbW &&
          f_AdvInst && f_ExtFiles && f_SaveRest);
    if (g_fail) return 1;

    const WCHAR *syswow = L"C:\\windows\\SysWOW64";
    const WCHAR *tmp_src = L"C:\\windows\\Temp\\dxsrc";
    CreateDirectoryW(tmp_src, NULL);

    WCHAR payload_path[MAX_PATH], ren_src_path[MAX_PATH], cat_src_path[MAX_PATH], inf_path[MAX_PATH], log_path[MAX_PATH];
    wfmt(payload_path, MAX_PATH, tmp_src, L"payload.dll");
    wfmt(ren_src_path, MAX_PATH, tmp_src, L"ren_src.dll");
    wfmt(cat_src_path, MAX_PATH, tmp_src, L"dx_link.cat");
    wfmt(inf_path, MAX_PATH, tmp_src, L"dx_test.inf");
    lstrcpyW(log_path, L"C:\\windows\\Temp\\dxerr_sim.log");
    CHECK(write_str_w(payload_path, "NEW_DX9_PAYLOAD"));
    CHECK(write_str_w(ren_src_path, "REN_NEW_DATA"));
    CHECK(write_str_w(cat_src_path, "NEW_CAT_DATA"));
    CHECK(write_str_w(log_path, "existing log\n"));

    /* ==== 1. DXS-1a: SetupInstallFromInfSectionW over leaf symlinks (rw, ro, dangling) inside drive_c/windows/SysWOW64 ==== */
    const char *inf_text =
        "[Version]\r\n"
        "Signature=\"$Windows NT$\"\r\n"
        "[DestinationDirs]\r\n"
        "DxFiles=16425\r\n"
        "[InstallDx]\r\n"
        "CopyFiles=DxFiles\r\n"
        "[DxFiles]\r\n"
        "d3dx9_24_rw.dll,payload.dll\r\n"
        "d3dx9_24_ro.dll,payload.dll\r\n"
        "d3dx9_24_dang.dll,payload.dll\r\n";
    CHECK(write_str_w(inf_path, inf_text));
    UINT err_line = 0;
    HANDLE hinf = f_OpenInf(inf_path, NULL, INF_STYLE_WIN4, &err_line);
    CHECK(hinf != INVALID_HANDLE_VALUE);
    if (hinf != INVALID_HANDLE_VALUE) {
        BOOL ok = f_InstInf(NULL, hinf, L"InstallDx", SPINST_FILES, NULL, tmp_src,
                            SP_COPY_NEWER_OR_SAME, f_DefCbW, NULL, NULL, NULL);
        CHECK(ok);
        f_CloseInf(hinf);
    }
    /* Verify targets inside drive_c updated AND external host files untouched */
    CHECK(read_eq_w(L"C:\\windows\\SysWOW64\\d3dx9_24_rw.dll", "NEW_DX9_PAYLOAD"));
    CHECK(read_eq_w(L"C:\\windows\\SysWOW64\\d3dx9_24_ro.dll", "NEW_DX9_PAYLOAD"));
    CHECK(read_eq_w(L"C:\\windows\\SysWOW64\\d3dx9_24_dang.dll", "NEW_DX9_PAYLOAD"));
    WCHAR host_p[MAX_PATH];
    wfmt(host_p, MAX_PATH, outside, L"host_rw.dll");
    CHECK(read_eq_w(host_p, "HOST_PROTON_BUILTIN_DO_NOT_TOUCH"));
    wfmt(host_p, MAX_PATH, outside, L"host_ro.dll");
    CHECK(read_eq_w(host_p, "HOST_PROTON_BUILTIN_DO_NOT_TOUCH"));
    wfmt(host_p, MAX_PATH, outside, L"never_create_this.dll");
    CHECK(!file_exists_w(host_p));

    /* Rename over leaf symlink inside drive_c */
    {
        HANDLE q = f_OpenQ();
        CHECK(q != INVALID_HANDLE_VALUE);
        CHECK(f_QRen(q, tmp_src, L"ren_src.dll", syswow, L"ren_link.dll"));
        CHECK(f_CommitW(NULL, q, f_DefCbW, NULL));
        f_CloseQ(q);
        CHECK(read_eq_w(L"C:\\windows\\SysWOW64\\ren_link.dll", "REN_NEW_DATA"));
        wfmt(host_p, MAX_PATH, outside, L"host_ren.dll");
        CHECK(read_eq_w(host_p, "HOST_REN_ORIG"));
    }

    /* ==== 2. DXS-1b: Security boundary — escaping & dangling directory symlinks STILL rejected with ERROR_ACCESS_DENIED (5) ==== */
    {
        const WCHAR *bad_dirs[3] = {
            L"C:\\windows\\escaped_dir",
            L"C:\\windows\\escaped_dir\\new_sub",
            L"C:\\windows\\dangling_dir"
        };
        for (int i = 0; i < 3; i++) {
            HANDLE q = f_OpenQ();
            CHECK(q != INVALID_HANDLE_VALUE);
            CHECK(f_QCopy(q, tmp_src, NULL, L"payload.dll", NULL, NULL, bad_dirs[i], L"evil.dll", 0));
            SetLastError(0);
            BOOL ok = f_CommitW(NULL, q, f_DefCbW, NULL);
            DWORD gle = GetLastError();
            f_CloseQ(q);
            CHECK(!ok && gle == ERROR_ACCESS_DENIED);
        }
        wfmt(host_p, MAX_PATH, outside_dir, L"evil.dll");
        CHECK(!file_exists_w(host_p));
        wfmt(host_p, MAX_PATH, outside_dir, L"new_sub\\evil.dll");
        CHECK(!file_exists_w(host_p));

        /* SetupInstallFileExW to escaping directory symlink */
        SetLastError(0);
        BOOL ok = f_InstFileEx(NULL, NULL, L"payload.dll", tmp_src,
                               L"C:\\windows\\escaped_dir\\evil_sife.dll", 0, NULL, NULL, NULL);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED);
        wfmt(host_p, MAX_PATH, outside_dir, L"evil_sife.dll");
        CHECK(!file_exists_w(host_p));

        /* SetupQueueRenameW to escaping directory symlink */
        HANDLE q = f_OpenQ();
        CHECK(f_QRen(q, tmp_src, L"payload.dll", L"C:\\windows\\escaped_dir", L"evil_ren.dll"));
        SetLastError(0);
        ok = f_CommitW(NULL, q, f_DefCbW, NULL);
        DWORD gle = GetLastError();
        f_CloseQ(q);
        CHECK(!ok && gle == ERROR_ACCESS_DENIED);
        wfmt(host_p, MAX_PATH, outside_dir, L"evil_ren.dll");
        CHECK(!file_exists_w(host_p));

        /* R1 regression checks: trailing-slash escaping/dangling dir symlinks in pSetupMakeSurePathExists,
         * directory symlink target protection in SetupInstallFileExW / SetupQueueCopyW, and failed/aliased rename
         * leaving target leaf symlink intact */
        CHECK(f_MakePath(L"C:\\windows\\escaped_dir\\") == ERROR_ACCESS_DENIED);
        CHECK(f_MakePath(L"C:\\windows\\dangling_dir\\") == ERROR_ACCESS_DENIED);

        SetLastError(0);
        ok = f_InstFileEx(NULL, NULL, L"payload.dll", tmp_src,
                          L"C:\\windows\\escaped_dir", 0, NULL, NULL, NULL);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0);
        ok = f_InstFileEx(NULL, NULL, L"payload.dll", tmp_src,
                          L"C:\\windows\\escaped_dir\\", 0, NULL, NULL, NULL);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED);

        q = f_OpenQ();
        CHECK(f_QCopy(q, tmp_src, NULL, L"payload.dll", NULL, NULL, L"C:\\windows", L"escaped_dir", 0));
        SetLastError(0);
        ok = f_CommitW(NULL, q, f_DefCbW, NULL);
        gle = GetLastError();
        f_CloseQ(q);
        CHECK(!ok && gle == ERROR_ACCESS_DENIED);

        /* Failed rename (missing source) must NOT unlink existing target leaf symlink */
        q = f_OpenQ();
        CHECK(f_QRen(q, tmp_src, L"no_such_src_1440.dll", syswow, L"ren_keep_link.dll"));
        SetLastError(0);
        ok = f_CommitW(NULL, q, f_DefCbW, NULL);
        gle = GetLastError();
        f_CloseQ(q);
        CHECK(!ok && gle == ERROR_FILE_NOT_FOUND);
        CHECK(read_eq_w(L"C:\\windows\\SysWOW64\\ren_keep_link.dll", "HOST_REN_KEEP_ORIG"));

        /* Self-aliased rename (same target) must NOT unlink the leaf symlink */
        q = f_OpenQ();
        CHECK(f_QRen(q, syswow, L"ren_keep_link.dll", syswow, L"ren_keep_link.dll"));
        f_CommitW(NULL, q, f_DefCbW, NULL);
        f_CloseQ(q);
        CHECK(read_eq_w(L"C:\\windows\\SysWOW64\\ren_keep_link.dll", "HOST_REN_KEEP_ORIG"));
    }

    /* ==== 3. DXS-2: Overwriting read-only files (SetFileAttributesW READONLY + host chmod 0444) ==== */
    {
        const WCHAR *ro_attr = L"C:\\windows\\SysWOW64\\ro_attr.dll";
        CHECK(write_str_w(ro_attr, "RO_ATTR_ORIG"));
        CHECK(SetFileAttributesW(ro_attr, FILE_ATTRIBUTE_READONLY));
        HANDLE q = f_OpenQ();
        CHECK(f_QCopy(q, tmp_src, NULL, L"payload.dll", NULL, NULL, syswow, L"ro_attr.dll", 0));
        CHECK(f_QCopy(q, tmp_src, NULL, L"payload.dll", NULL, NULL, syswow, L"ro_chmod.dll", 0));
        CHECK(f_CommitW(NULL, q, f_DefCbW, NULL));
        f_CloseQ(q);
        CHECK(read_eq_w(ro_attr, "NEW_DX9_PAYLOAD"));
        CHECK(read_eq_w(L"C:\\windows\\SysWOW64\\ro_chmod.dll", "NEW_DX9_PAYLOAD"));
    }

    /* ==== 4. DXS-1c + DXS-2: SetupIterateCabinetW, SetupInstallFileExW, pSetupInstallCatalog ==== */
    {
        BYTE cab_buf[512];
        WCHAR cab1[MAX_PATH], cab2[MAX_PATH];
        wfmt(cab1, MAX_PATH, tmp_src, L"dx1.cab");
        wfmt(cab2, MAX_PATH, tmp_src, L"dx2.cab");
        size_t sz1 = make_single_cab(cab_buf, "cab_link.dll", "CAB_V1_DATA", 0x21 /* ARCHIVE | READONLY */);
        CHECK(write_bytes_w(cab1, cab_buf, (DWORD)sz1));
        size_t sz2 = make_single_cab(cab_buf, "cab_link.dll", "CAB_V2_DATA", 0x20 /* ARCHIVE */);
        CHECK(write_bytes_w(cab2, cab_buf, (DWORD)sz2));

        /* Extract v1 (READONLY) onto leaf symlink -> replaces symlink, leaves host untouched */
        CabCtx cc = { L"C:\\windows\\SysWOW64\\cab_link.dll", 999 };
        CHECK(f_IterCab(cab1, 0, cab_cb, &cc) && cc.extract_err == 0);
        CHECK(read_eq_w(L"C:\\windows\\SysWOW64\\cab_link.dll", "CAB_V1_DATA"));
        wfmt(host_p, MAX_PATH, outside, L"host_cab.dll");
        CHECK(read_eq_w(host_p, "HOST_CAB_ORIG"));

        /* Re-extract v2 onto the now-READONLY file -> succeeds (DXS-2) */
        cc.extract_err = 999;
        CHECK(f_IterCab(cab2, 0, cab_cb, &cc) && cc.extract_err == 0);
        CHECK(read_eq_w(L"C:\\windows\\SysWOW64\\cab_link.dll", "CAB_V2_DATA"));

        /* SetupInstallFileExW over leaf symlink + read-only target */
        CHECK(f_InstFileEx(NULL, NULL, L"payload.dll", tmp_src,
                           L"C:\\windows\\SysWOW64\\sife_link.dll", 0, NULL, NULL, NULL));
        CHECK(read_eq_w(L"C:\\windows\\SysWOW64\\sife_link.dll", "NEW_DX9_PAYLOAD"));
        wfmt(host_p, MAX_PATH, outside, L"host_sife.dll");
        CHECK(read_eq_w(host_p, "HOST_SIFE_ORIG"));

        const WCHAR *sife_ro = L"C:\\windows\\SysWOW64\\sife_ro.dll";
        CHECK(write_str_w(sife_ro, "SIFE_RO_OLD"));
        CHECK(SetFileAttributesW(sife_ro, FILE_ATTRIBUTE_READONLY));
        CHECK(f_InstFileEx(NULL, NULL, L"payload.dll", tmp_src, sife_ro, 0, NULL, NULL, NULL));
        CHECK(read_eq_w(sife_ro, "NEW_DX9_PAYLOAD"));

        /* pSetupInstallCatalog over leaf symlink + subsequent read-only overwrite */
        WCHAR cat_out[MAX_PATH] = {0};
        CHECK(f_InstCat(cat_src_path, L"dx_link.cat", cat_out) == 0);
        CHECK(read_eq_w(cat_out, "NEW_CAT_DATA"));
        wfmt(host_p, MAX_PATH, outside, L"host_cat.dll");
        CHECK(read_eq_w(host_p, "HOST_CAT_ORIG"));
        CHECK(SetFileAttributesW(cat_out, FILE_ATTRIBUTE_READONLY));
        CHECK(write_str_w(cat_src_path, "NEW_CAT_DATA_V2"));
        CHECK(f_InstCat(cat_src_path, L"dx_link.cat", cat_out) == 0);
        CHECK(read_eq_w(cat_out, "NEW_CAT_DATA_V2"));
    }

    /* ==== 5. DXS-3: CabCallback clobbering LastError=183 via OPEN_ALWAYS before FILEOP_ABORT ==== */
    {
        /* COPYERROR */
        HANDLE q = f_OpenQ();
        CHECK(f_QCopy(q, tmp_src, NULL, L"payload.dll", NULL, NULL, L"C:\\windows\\escaped_dir", L"nope.dll", 0));
        ClobberCtx cc = { 0, 0, 0, log_path };
        SetLastError(0);
        BOOL ok = f_CommitW(NULL, q, clobber_cb, &cc);
        DWORD gle = GetLastError();
        f_CloseQ(q);
        CHECK(!ok);
        CHECK(cc.saw_error == ERROR_ACCESS_DENIED);
        CHECK(cc.gle_on_entry == ERROR_ACCESS_DENIED);
        CHECK(gle == ERROR_ACCESS_DENIED); /* MUST NOT be 183 (ERROR_ALREADY_EXISTS)! */

        /* DELETEERROR */
        q = f_OpenQ();
        CHECK(f_QDel(q, L"C:\\windows\\escaped_dir", L"nope.dll"));
        memset(&cc, 0, sizeof(cc));
        cc.log_path = log_path;
        SetLastError(0);
        ok = f_CommitW(NULL, q, clobber_cb, &cc);
        gle = GetLastError();
        f_CloseQ(q);
        CHECK(!ok && cc.saw_error == ERROR_ACCESS_DENIED && gle == ERROR_ACCESS_DENIED);

        /* RENAMEERROR */
        q = f_OpenQ();
        CHECK(f_QRen(q, tmp_src, L"payload.dll", L"C:\\windows\\escaped_dir", L"nope.dll"));
        memset(&cc, 0, sizeof(cc));
        cc.log_path = log_path;
        SetLastError(0);
        ok = f_CommitW(NULL, q, clobber_cb, &cc);
        gle = GetLastError();
        f_CloseQ(q);
        CHECK(!ok && cc.saw_error == ERROR_ACCESS_DENIED && gle == ERROR_ACCESS_DENIED);

        /* STARTCOPY abort with custom SetLastError -> preserved */
        q = f_OpenQ();
        CHECK(f_QCopy(q, tmp_src, NULL, L"payload.dll", NULL, NULL, syswow, L"start_abort1.dll", 0));
        memset(&cc, 0, sizeof(cc));
        cc.abort_mode = 1;
        cc.log_path = log_path;
        SetLastError(ERROR_ALREADY_EXISTS);
        ok = f_CommitW(NULL, q, clobber_cb, &cc);
        gle = GetLastError();
        f_CloseQ(q);
        CHECK(!ok && gle == ERROR_DISK_FULL);

        /* STARTCOPY abort without SetLastError -> ERROR_CANCELLED, NOT stale 183 */
        q = f_OpenQ();
        CHECK(f_QCopy(q, tmp_src, NULL, L"payload.dll", NULL, NULL, syswow, L"start_abort2.dll", 0));
        memset(&cc, 0, sizeof(cc));
        cc.abort_mode = 2;
        cc.log_path = log_path;
        SetLastError(ERROR_ALREADY_EXISTS);
        ok = f_CommitW(NULL, q, clobber_cb, &cc);
        gle = GetLastError();
        f_CloseQ(q);
        CHECK(!ok && gle == ERROR_CANCELLED);
    }

    /* ==== 6. AdvPack siblings: AdvInstallFileW, ExtractFilesW, FileSaveRestoreW ==== */
    {
        /* AdvInstallFileW over leaf symlink + read-only target */
        HRESULT hr = f_AdvInst(NULL, tmp_src, L"payload.dll", syswow, L"adv_link.dll",
                               AIF_QUIET | AIF_NOVERSIONCHECK, 0);
        CHECK(hr == S_OK);
        CHECK(read_eq_w(L"C:\\windows\\SysWOW64\\adv_link.dll", "NEW_DX9_PAYLOAD"));
        wfmt(host_p, MAX_PATH, outside, L"host_adv.dll");
        CHECK(read_eq_w(host_p, "HOST_ADV_ORIG"));

        CHECK(SetFileAttributesW(L"C:\\windows\\SysWOW64\\adv_link.dll", FILE_ATTRIBUTE_READONLY));
        CHECK(write_str_w(payload_path, "ADV_RO_V2"));
        hr = f_AdvInst(NULL, tmp_src, L"payload.dll", syswow, L"adv_link.dll",
                       AIF_QUIET | AIF_NOVERSIONCHECK, 0);
        CHECK(hr == S_OK);
        CHECK(read_eq_w(L"C:\\windows\\SysWOW64\\adv_link.dll", "ADV_RO_V2"));

        /* ExtractFilesW over leaf symlink + read-only target */
        BYTE cab_buf[512];
        WCHAR ext_cab[MAX_PATH];
        wfmt(ext_cab, MAX_PATH, tmp_src, L"ext.cab");
        size_t esz = make_single_cab(cab_buf, "ext_link.dll", "EXT_V1", 0x21 /* READONLY */);
        CHECK(write_bytes_w(ext_cab, cab_buf, (DWORD)esz));
        hr = f_ExtFiles(ext_cab, syswow, 0, NULL, NULL, 0);
        CHECK(hr == S_OK);
        CHECK(read_eq_w(L"C:\\windows\\SysWOW64\\ext_link.dll", "EXT_V1"));
        wfmt(host_p, MAX_PATH, outside, L"host_ext.dll");
        CHECK(read_eq_w(host_p, "HOST_EXT_ORIG"));

        esz = make_single_cab(cab_buf, "ext_link.dll", "EXT_V2", 0x20);
        CHECK(write_bytes_w(ext_cab, cab_buf, (DWORD)esz));
        hr = f_ExtFiles(ext_cab, syswow, 0, NULL, NULL, 0);
        CHECK(hr == S_OK);
        CHECK(read_eq_w(L"C:\\windows\\SysWOW64\\ext_link.dll", "EXT_V2"));

        /* FileSaveRestoreW restoring over leaf symlink (must unlink symlink, never touch host_fsr.dll!) */
        WCHAR bdir[MAX_PATH];
        wfmt(bdir, MAX_PATH, tmp_src, L"fsr_bak");
        CreateDirectoryW(bdir, NULL);
        WCHAR flist[MAX_PATH * 2];
        memset(flist, 0, sizeof(flist));
        lstrcpyW(flist, L"C:\\windows\\SysWOW64\\fsr_link.dll");
        WCHAR bname[] = L"dxfsr";
        hr = f_SaveRest(NULL, flist, bdir, bname, 0 /* backup */);
        CHECK(hr == S_OK);
        /* Replace backup payload with new bytes while fsr_link.dll is still a leaf symlink to host_fsr.dll */
        WCHAR bak_file[MAX_PATH];
        wfmt(bak_file, MAX_PATH, bdir, L"dxfsr_1.bak");
        CHECK(write_str_w(bak_file, "FSR_RESTORED_NEW"));
        hr = f_SaveRest(NULL, flist, bdir, bname, IE4_RESTORE);
        CHECK(hr == S_OK);
        CHECK(read_eq_w(L"C:\\windows\\SysWOW64\\fsr_link.dll", "FSR_RESTORED_NEW"));
        wfmt(host_p, MAX_PATH, outside, L"host_fsr.dll");
        CHECK(read_eq_w(host_p, "HOST_FSR_ORIG"));
    }

    /* ==== 7. H18E-1: ExitThread inside SetupCommitFileQueueA callback (wtoa_cb at_end=false) ==== */
    {
        ExitCbArgs ea = { f_OpenQ, f_CloseQ, f_QCopy, f_CommitA, tmp_src, syswow };
        HANDLE th = CreateThread(NULL, 0, h18e1_worker, &ea, 0, NULL);
        CHECK(th != NULL);
        if (th) {
            DWORD wr = WaitForSingleObject(th, 5000);
            DWORD ec = 0;
            GetExitCodeThread(th, &ec);
            CloseHandle(th);
            CHECK(wr == WAIT_OBJECT_0 && ec == 42);
        }
    }

    if (g_fail) {
        printf("TEST_DXSETUP_INST_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_DXSETUP_INST_1440 OK\n");
    return 0;
}
