/*
 * Regression test for DXSETUP in-use file replacement in setupapi_inf.cpp:
 *  1. SetupCommitFileQueueW on a locked target with SP_COPY_IN_USE_NEEDS_REBOOT:
 *     stages sibling temp file + MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT),
 *     delivers SPFILENOTIFY_FILEOPDELAYED (0x14), no SPFILENOTIFY_COPYERROR,
 *     SetupPromptReboot returns SPFILEQ_FILE_IN_USE | SPFILEQ_REBOOT_RECOMMENDED,
 *     and PendingFileRenameOperations records the pending replacement.
 *  2. SetupInstallFromInfSectionA (wtoa_cb) on a locked target (CopyFlags=0x144,
 *     matching Microsoft infinst.exe): ANSI callback receives SPFILENOTIFY_FILEOPDELAYED
 *     with valid ANSI FILEPATHS_A paths and no SPFILENOTIFY_COPYERROR.
 *  3. COPYFLG_FORCE_FILE_IN_USE (8) in INF CopyFiles stages delayed copy even unlocked.
 *  4. SP_COPY_IN_USE_TRY_RENAME without SP_COPY_IN_USE_NEEDS_REBOOT renames an open
 *     FILE_SHARE_DELETE target in place without SPFILENOTIFY_FILEOPDELAYED or reboot.
 *  5. SetupInstallFileExW on a locked target sets *FileWasInUse = TRUE and notifies
 *     SPFILENOTIFY_FILEOPDELAYED.
 *  6. FILEOP_DELETE on a locked file schedules delayed delete + SPFILENOTIFY_FILEOPDELAYED
 *     (Source == NULL, Flags == FILEOP_DELETE) and sets SPFILEQ_FILE_IN_USE.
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

#define INF_STYLE_WIN4                  0x00000002u
#define SPINST_FILES                    0x00000010u
#define SP_COPY_NEWER_OR_SAME           0x00000004u
#define SP_COPY_SOURCE_ABSOLUTE         0x00000040u
#define SP_COPY_IN_USE_NEEDS_REBOOT     0x00000100u
#define SP_COPY_FORCE_IN_USE            0x00000200u
#define SP_COPY_IN_USE_TRY_RENAME       0x04000000u
#define FILEOP_COPY                     0u
#define FILEOP_DELETE                   2u
#define FILEOP_ABORT                    0u
#define FILEOP_DOIT                     1u
#define SPFILENOTIFY_STARTQUEUE         0x00000001u
#define SPFILENOTIFY_STARTSUBQUEUE      0x00000003u
#define SPFILENOTIFY_STARTDELETE        0x00000005u
#define SPFILENOTIFY_DELETEERROR        0x00000007u
#define SPFILENOTIFY_STARTCOPY          0x0000000Bu
#define SPFILENOTIFY_COPYERROR          0x0000000Du
#define SPFILENOTIFY_NEEDMEDIA          0x0000000Eu
#define SPFILENOTIFY_FILEOPDELAYED      0x00000014u
#define SPFILEQ_FILE_IN_USE             0x00000001
#define SPFILEQ_REBOOT_RECOMMENDED      0x00000002

typedef UINT (CALLBACK *PSP_FILE_CALLBACK_W_T)(PVOID, UINT, UINT_PTR, UINT_PTR);
typedef UINT (CALLBACK *PSP_FILE_CALLBACK_A_T)(PVOID, UINT, UINT_PTR, UINT_PTR);

typedef struct {
    PCWSTR Target;
    PCWSTR Source;
    UINT   Win32Error;
    DWORD  Flags;
} FILEPATHS_W_T;

typedef struct {
    PCSTR Target;
    PCSTR Source;
    UINT  Win32Error;
    DWORD Flags;
} FILEPATHS_A_T;

typedef HANDLE (WINAPI *pSetupOpenFileQueue)(void);
typedef BOOL   (WINAPI *pSetupCloseFileQueue)(HANDLE);
typedef BOOL   (WINAPI *pSetupQueueCopyW)(HANDLE, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR, DWORD);
typedef BOOL   (WINAPI *pSetupQueueDeleteW)(HANDLE, PCWSTR, PCWSTR);
typedef BOOL   (WINAPI *pSetupCommitFileQueueW)(HWND, HANDLE, PSP_FILE_CALLBACK_W_T, PVOID);
typedef INT    (WINAPI *pSetupPromptReboot)(HANDLE, HWND, BOOL);
typedef HANDLE (WINAPI *pSetupOpenInfFileA)(PCSTR, PCSTR, DWORD, PUINT);
typedef void   (WINAPI *pSetupCloseInfFile)(HANDLE);
typedef BOOL   (WINAPI *pSetupInstallFromInfSectionA)(HWND, HANDLE, PCSTR, UINT, HKEY, PCSTR, UINT, PSP_FILE_CALLBACK_A_T, PVOID, HANDLE, PVOID);
typedef BOOL   (WINAPI *pSetupInstallFileExW)(HANDLE, PVOID, PCWSTR, PCWSTR, PCWSTR, DWORD, PSP_FILE_CALLBACK_W_T, PVOID, PBOOL);

static BOOL write_str_w(const WCHAR *path, const char *s)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0, len = (DWORD)strlen(s);
    BOOL ok = WriteFile(h, s, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

static BOOL read_eq_w(const WCHAR *path, const char *expected)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    char buf[128];
    DWORD rd = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf) - 1, &rd, NULL);
    CloseHandle(h);
    if (!ok) return FALSE;
    buf[rd] = 0;
    return strcmp(buf, expected) == 0;
}

typedef struct {
    int delayed_count;
    int copy_err_count;
    int del_err_count;
    DWORD delayed_flags;
    UINT delayed_err;
    WCHAR delayed_src[MAX_PATH];
    WCHAR delayed_dst[MAX_PATH];
} DelayCtxW;

static UINT CALLBACK delay_cb_w(PVOID pv, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    (void)p2;
    DelayCtxW *c = (DelayCtxW *)pv;
    if (n == SPFILENOTIFY_STARTQUEUE || n == SPFILENOTIFY_STARTSUBQUEUE) return 1;
    if (n == SPFILENOTIFY_STARTCOPY || n == SPFILENOTIFY_STARTDELETE || n == SPFILENOTIFY_NEEDMEDIA) return FILEOP_DOIT;
    if (n == SPFILENOTIFY_COPYERROR) { c->copy_err_count++; return FILEOP_ABORT; }
    if (n == SPFILENOTIFY_DELETEERROR) { c->del_err_count++; return FILEOP_ABORT; }
    if (n == SPFILENOTIFY_FILEOPDELAYED) {
        const FILEPATHS_W_T *fp = (const FILEPATHS_W_T *)p1;
        c->delayed_count++;
        c->delayed_flags = fp->Flags;
        c->delayed_err = fp->Win32Error;
        c->delayed_src[0] = 0;
        c->delayed_dst[0] = 0;
        if (fp->Source) lstrcpynW(c->delayed_src, fp->Source, MAX_PATH);
        if (fp->Target) lstrcpynW(c->delayed_dst, fp->Target, MAX_PATH);
        return 0;
    }
    return 0;
}

typedef struct {
    int delayed_count;
    int copy_err_count;
    DWORD delayed_flags;
    UINT delayed_err;
    char delayed_src[MAX_PATH];
    char delayed_dst[MAX_PATH];
} DelayCtxA;

static UINT CALLBACK delay_cb_a(PVOID pv, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    (void)p2;
    DelayCtxA *c = (DelayCtxA *)pv;
    if (n == SPFILENOTIFY_STARTQUEUE || n == SPFILENOTIFY_STARTSUBQUEUE) return 1;
    if (n == SPFILENOTIFY_STARTCOPY || n == SPFILENOTIFY_STARTDELETE || n == SPFILENOTIFY_NEEDMEDIA) return FILEOP_DOIT;
    if (n == SPFILENOTIFY_COPYERROR) { c->copy_err_count++; return FILEOP_ABORT; }
    if (n == SPFILENOTIFY_FILEOPDELAYED) {
        const FILEPATHS_A_T *fp = (const FILEPATHS_A_T *)p1;
        c->delayed_count++;
        c->delayed_flags = fp->Flags;
        c->delayed_err = fp->Win32Error;
        c->delayed_src[0] = 0;
        c->delayed_dst[0] = 0;
        if (fp->Source) lstrcpynA(c->delayed_src, fp->Source, MAX_PATH);
        if (fp->Target) lstrcpynA(c->delayed_dst, fp->Target, MAX_PATH);
        return 0;
    }
    return 0;
}

static BOOL pfro_contains_w(const WCHAR *needle)
{
    HKEY k = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", 0, KEY_READ, &k) != ERROR_SUCCESS)
        return FALSE;
    DWORD type = 0, cb = 0;
    if (RegQueryValueExW(k, L"PendingFileRenameOperations", NULL, &type, NULL, &cb) != ERROR_SUCCESS || !cb) {
        RegCloseKey(k);
        return FALSE;
    }
    WCHAR *buf = (WCHAR *)calloc(1, cb + 4);
    BOOL found = FALSE;
    if (buf && RegQueryValueExW(k, L"PendingFileRenameOperations", NULL, &type, (BYTE *)buf, &cb) == ERROR_SUCCESS) {
        for (const WCHAR *p = buf; *p; p += lstrlenW(p) + 1) {
            if (wcsstr(p, needle)) { found = TRUE; break; }
        }
    }
    free(buf);
    RegCloseKey(k);
    return found;
}

int main(void)
{
    HMODULE hsp = LoadLibraryA("setupapi.dll");
    CHECK(hsp != NULL);
    if (!hsp) return 1;

    pSetupOpenFileQueue          f_OpenQ    = (pSetupOpenFileQueue)GetProcAddress(hsp, "SetupOpenFileQueue");
    pSetupCloseFileQueue         f_CloseQ   = (pSetupCloseFileQueue)GetProcAddress(hsp, "SetupCloseFileQueue");
    pSetupQueueCopyW             f_QCopyW   = (pSetupQueueCopyW)GetProcAddress(hsp, "SetupQueueCopyW");
    pSetupQueueDeleteW           f_QDelW    = (pSetupQueueDeleteW)GetProcAddress(hsp, "SetupQueueDeleteW");
    pSetupCommitFileQueueW       f_CommitW  = (pSetupCommitFileQueueW)GetProcAddress(hsp, "SetupCommitFileQueueW");
    pSetupPromptReboot           f_Prompt   = (pSetupPromptReboot)GetProcAddress(hsp, "SetupPromptReboot");
    pSetupOpenInfFileA           f_OpenInfA = (pSetupOpenInfFileA)GetProcAddress(hsp, "SetupOpenInfFileA");
    pSetupCloseInfFile           f_CloseInf = (pSetupCloseInfFile)GetProcAddress(hsp, "SetupCloseInfFile");
    pSetupInstallFromInfSectionA f_InstInfA = (pSetupInstallFromInfSectionA)GetProcAddress(hsp, "SetupInstallFromInfSectionA");
    pSetupInstallFileExW         f_InstExW  = (pSetupInstallFileExW)GetProcAddress(hsp, "SetupInstallFileExW");
    CHECK(f_OpenQ && f_CloseQ && f_QCopyW && f_QDelW && f_CommitW && f_Prompt && f_OpenInfA && f_CloseInf && f_InstInfA && f_InstExW);

    /* Save existing PendingFileRenameOperations so we don't pollute shared prefix state */
    HKEY hsm = NULL;
    BYTE *orig_pfro = NULL;
    DWORD orig_cb = 0, orig_type = 0;
    BOOL had_pfro = FALSE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", 0, KEY_READ | KEY_WRITE, &hsm) == ERROR_SUCCESS) {
        if (RegQueryValueExW(hsm, L"PendingFileRenameOperations", NULL, &orig_type, NULL, &orig_cb) == ERROR_SUCCESS && orig_cb > 0) {
            orig_pfro = (BYTE *)malloc(orig_cb);
            if (orig_pfro && RegQueryValueExW(hsm, L"PendingFileRenameOperations", NULL, &orig_type, orig_pfro, &orig_cb) == ERROR_SUCCESS)
                had_pfro = TRUE;
        }
    }

    WCHAR base[MAX_PATH], src_dir[MAX_PATH], dst_dir[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    swprintf(base, MAX_PATH, L"C:\\windows\\temp\\dxredist_%lu", (unsigned long)pid);
    swprintf(src_dir, MAX_PATH, L"%ls\\src", base);
    swprintf(dst_dir, MAX_PATH, L"%ls\\dst", base);
    CreateDirectoryW(base, NULL);
    CreateDirectoryW(src_dir, NULL);
    CreateDirectoryW(dst_dir, NULL);

    WCHAR src_file[MAX_PATH], dst_file[MAX_PATH];
    swprintf(src_file, MAX_PATH, L"%ls\\new.dll", src_dir);
    CHECK(write_str_w(src_file, "NEW_VERSION_DATA"));

    /* 1. SetupCommitFileQueueW on locked target with SP_COPY_IN_USE_NEEDS_REBOOT */
    {
        swprintf(dst_file, MAX_PATH, L"%ls\\locked_w.dll", dst_dir);
        CHECK(write_str_w(dst_file, "OLD_LOCKED_W"));
        HANDLE lk = CreateFileW(dst_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(lk != INVALID_HANDLE_VALUE);

        HANDLE q = f_OpenQ();
        CHECK(q != INVALID_HANDLE_VALUE);
        CHECK(f_QCopyW(q, src_dir, NULL, L"new.dll", NULL, NULL, dst_dir, L"locked_w.dll",
                       SP_COPY_NEWER_OR_SAME | SP_COPY_IN_USE_NEEDS_REBOOT));
        DelayCtxW dc;
        memset(&dc, 0, sizeof(dc));
        CHECK(f_CommitW(NULL, q, delay_cb_w, &dc));
        CHECK(dc.copy_err_count == 0);
        CHECK(dc.delayed_count == 1);
        CHECK(dc.delayed_flags == FILEOP_COPY && dc.delayed_err == 0);
        CHECK(dc.delayed_src[0] != 0 && lstrcmpiW(dc.delayed_dst, dst_file) == 0);
        CHECK(read_eq_w(dc.delayed_src, "NEW_VERSION_DATA"));
        CHECK(read_eq_w(dst_file, "OLD_LOCKED_W"));
        CHECK(f_Prompt(q, NULL, TRUE) == (SPFILEQ_FILE_IN_USE | SPFILEQ_REBOOT_RECOMMENDED));
        CHECK(pfro_contains_w(L"locked_w.dll"));
        f_CloseQ(q);
        CloseHandle(lk);
        if (dc.delayed_src[0]) DeleteFileW(dc.delayed_src);
        DeleteFileW(dst_file);
    }

    /* 2. SetupInstallFromInfSectionA (wtoa_cb) on locked target with CopyFlags=0x144 (infinst.exe path) */
    {
        swprintf(dst_file, MAX_PATH, L"%ls\\locked_a.dll", dst_dir);
        CHECK(write_str_w(dst_file, "OLD_LOCKED_A"));
        HANDLE lk = CreateFileW(dst_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(lk != INVALID_HANDLE_VALUE);

        char inf_path[MAX_PATH], dst_dir_a[MAX_PATH], src_dir_a[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, dst_dir, -1, dst_dir_a, MAX_PATH, NULL, NULL);
        WideCharToMultiByte(CP_ACP, 0, src_dir, -1, src_dir_a, MAX_PATH, NULL, NULL);
        snprintf(inf_path, sizeof(inf_path), "%s\\dx_inuse.inf", src_dir_a);
        char inf_body[1024];
        snprintf(inf_body, sizeof(inf_body),
                 "[Version]\r\nSignature=\"$Windows NT$\"\r\n"
                 "[DestinationDirs]\r\nDefaultDestDir=-1,%s\r\n"
                 "[DefaultInstall]\r\nCopyFiles=DXFiles\r\n"
                 "[DXFiles]\r\nlocked_a.dll,new.dll\r\n"
                 "[ForceInstall]\r\nCopyFiles=ForceFiles\r\n"
                 "[ForceFiles]\r\nforced_a.dll,new.dll,,8\r\n",
                 dst_dir_a);
        WCHAR inf_path_w[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, inf_path, -1, inf_path_w, MAX_PATH);
        CHECK(write_str_w(inf_path_w, inf_body));

        UINT err_line = 0;
        HANDLE hinf = f_OpenInfA(inf_path, NULL, INF_STYLE_WIN4, &err_line);
        CHECK(hinf != INVALID_HANDLE_VALUE);
        DelayCtxA dca;
        memset(&dca, 0, sizeof(dca));
        CHECK(f_InstInfA(NULL, hinf, "DefaultInstall", SPINST_FILES, NULL, src_dir_a,
                         SP_COPY_NEWER_OR_SAME | SP_COPY_SOURCE_ABSOLUTE | SP_COPY_IN_USE_NEEDS_REBOOT,
                         delay_cb_a, &dca, NULL, NULL));
        CHECK(dca.copy_err_count == 0);
        CHECK(dca.delayed_count == 1);
        CHECK(dca.delayed_flags == FILEOP_COPY && dca.delayed_err == 0);
        CHECK(dca.delayed_src[0] != 0 && strstr(dca.delayed_dst, "locked_a.dll") != NULL);
        CloseHandle(lk);
        if (dca.delayed_src[0]) DeleteFileA(dca.delayed_src);
        DeleteFileW(dst_file);

        /* 3. COPYFLG_FORCE_FILE_IN_USE (8) stages delayed copy even when target is unlocked */
        swprintf(dst_file, MAX_PATH, L"%ls\\forced_a.dll", dst_dir);
        CHECK(write_str_w(dst_file, "OLD_FORCED"));
        memset(&dca, 0, sizeof(dca));
        CHECK(f_InstInfA(NULL, hinf, "ForceInstall", SPINST_FILES, NULL, src_dir_a,
                         SP_COPY_NEWER_OR_SAME, delay_cb_a, &dca, NULL, NULL));
        CHECK(dca.copy_err_count == 0 && dca.delayed_count == 1);
        CHECK(read_eq_w(dst_file, "OLD_FORCED"));
        if (dca.delayed_src[0]) DeleteFileA(dca.delayed_src);
        DeleteFileW(dst_file);

        f_CloseInf(hinf);
        DeleteFileA(inf_path);
    }

    /* 4. SP_COPY_IN_USE_TRY_RENAME (without NEEDS_REBOOT) renames FILE_SHARE_DELETE target in place */
    {
        swprintf(dst_file, MAX_PATH, L"%ls\\rename_ok.dll", dst_dir);
        CHECK(write_str_w(dst_file, "OLD_RENAMABLE"));
        HANDLE lk = CreateFileW(dst_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(lk != INVALID_HANDLE_VALUE);

        HANDLE q = f_OpenQ();
        CHECK(q != INVALID_HANDLE_VALUE);
        CHECK(f_QCopyW(q, src_dir, NULL, L"new.dll", NULL, NULL, dst_dir, L"rename_ok.dll", SP_COPY_IN_USE_TRY_RENAME));
        DelayCtxW dc;
        memset(&dc, 0, sizeof(dc));
        CHECK(f_CommitW(NULL, q, delay_cb_w, &dc));
        CHECK(dc.copy_err_count == 0 && dc.delayed_count == 0);
        CHECK(f_Prompt(q, NULL, TRUE) == 0);
        CHECK(read_eq_w(dst_file, "NEW_VERSION_DATA"));
        f_CloseQ(q);
        CloseHandle(lk);
        DeleteFileW(dst_file);
    }

    /* 5. SetupInstallFileExW on locked target sets *FileWasInUse = TRUE and notifies FILEOPDELAYED */
    {
        swprintf(dst_file, MAX_PATH, L"%ls\\sife_locked.dll", dst_dir);
        CHECK(write_str_w(dst_file, "OLD_SIFE"));
        HANDLE lk = CreateFileW(dst_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(lk != INVALID_HANDLE_VALUE);

        DelayCtxW dc;
        memset(&dc, 0, sizeof(dc));
        BOOL was_in_use = FALSE;
        CHECK(f_InstExW(NULL, NULL, src_file, NULL, dst_file,
                        SP_COPY_SOURCE_ABSOLUTE | SP_COPY_IN_USE_NEEDS_REBOOT,
                        delay_cb_w, &dc, &was_in_use));
        CHECK(was_in_use == TRUE);
        CHECK(dc.delayed_count == 1 && dc.delayed_flags == FILEOP_COPY);
        CHECK(read_eq_w(dc.delayed_src, "NEW_VERSION_DATA"));
        CloseHandle(lk);
        if (dc.delayed_src[0]) DeleteFileW(dc.delayed_src);
        DeleteFileW(dst_file);
    }

    /* 6. FILEOP_DELETE on locked file schedules delayed delete + FILEOPDELAYED (Source == NULL) */
    {
        swprintf(dst_file, MAX_PATH, L"%ls\\locked_del.dll", dst_dir);
        CHECK(write_str_w(dst_file, "DEL_ME"));
        HANDLE lk = CreateFileW(dst_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(lk != INVALID_HANDLE_VALUE);

        HANDLE q = f_OpenQ();
        CHECK(q != INVALID_HANDLE_VALUE);
        CHECK(f_QDelW(q, dst_dir, L"locked_del.dll"));
        DelayCtxW dc;
        memset(&dc, 0, sizeof(dc));
        CHECK(f_CommitW(NULL, q, delay_cb_w, &dc));
        CHECK(dc.del_err_count == 0 && dc.delayed_count == 1);
        CHECK(dc.delayed_flags == FILEOP_DELETE && dc.delayed_src[0] == 0);
        CHECK(lstrcmpiW(dc.delayed_dst, dst_file) == 0);
        CHECK(f_Prompt(q, NULL, TRUE) == SPFILEQ_FILE_IN_USE);
        f_CloseQ(q);
        CloseHandle(lk);
        DeleteFileW(dst_file);

        /* 7. SetupPromptReboot(NULL, NULL, TRUE) -> -1 / ERROR_INVALID_PARAMETER (Win11 parity) */
        SetLastError(0);
        CHECK(f_Prompt(NULL, NULL, TRUE) == -1 && GetLastError() == ERROR_INVALID_PARAMETER);
    }

    /* Restore PendingFileRenameOperations */
    if (hsm) {
        if (had_pfro) RegSetValueExW(hsm, L"PendingFileRenameOperations", 0, orig_type, orig_pfro, orig_cb);
        else RegDeleteValueW(hsm, L"PendingFileRenameOperations");
        RegCloseKey(hsm);
    }
    free(orig_pfro);

    /* Remove any leftover temp files created by TRY_RENAME */
    WCHAR pat[MAX_PATH];
    swprintf(pat, MAX_PATH, L"%ls\\SET*.tmp", dst_dir);
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            WCHAR p[MAX_PATH];
            swprintf(p, MAX_PATH, L"%ls\\%ls", dst_dir, fd.cFileName);
            DeleteFileW(p);
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    DeleteFileW(src_file);
    RemoveDirectoryW(src_dir);
    RemoveDirectoryW(dst_dir);
    RemoveDirectoryW(base);

    if (g_fail) {
        printf("TEST_DXSETUP_REDIST_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_DXSETUP_REDIST_1440 OK\n");
    return 0;
}
