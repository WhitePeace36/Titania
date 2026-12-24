/*
 * Regression tests for B18-FILE-OPS-PERMS-XATTR:
 *   FSR-5:   directory listings on SMB/NFS/FAT32 skip per-entry getxattr(user.DOSATTRIB) without breaking stored attrs/reparse
 *   W19-98:  DeleteFileW and RemoveDirectoryW enforce DELETE (and parent FILE_DELETE_CHILD, plus SYNCHRONIZE for RemoveDirectoryW)
 *   W19-187: SetFilePointer without high part refuses new positions >= 4 GB with INVALID_SET_FILE_POINTER / ERROR_INVALID_PARAMETER
 *   E-D:     CreateHardLinkW and SetFileInformationByHandle(FileLinkInfo) across volumes return ERROR_NOT_SAME_DEVICE (17)
 *   RH-44:   DeleteFileW / DELETE_ON_CLOSE / replacing rename on hard-linked file (nlink > 1) keep its ADS on disk
 *   SD-207a: foreign owner in SECURITY_ATTRIBUTES opens existing targets instead of failing with ERROR_INVALID_OWNER (1307)
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s ", __LINE__, #c); \
        printf("" __VA_ARGS__); \
        printf("\n"); fflush(stdout); g_fail++; \
    } \
} while (0)
#define GLE ((unsigned long)GetLastError())

static WCHAR g_dir[MAX_PATH], g_other[MAX_PATH], g_count_file[MAX_PATH];

static const WCHAR *join(const WCHAR *base, const WCHAR *leaf)
{
    static WCHAR b[32][MAX_PATH];
    static int idx;
    WCHAR *r = b[idx++ & 31];
    _snwprintf(r, MAX_PATH, L"%ls\\%ls", base, leaf);
    return r;
}

static BOOL write_text(const WCHAR *p, const char *s)
{
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD n = 0;
    BOOL ok = WriteFile(h, s, (DWORD)strlen(s), &n, NULL) && n == strlen(s);
    CloseHandle(h);
    return ok;
}

/* ---- W19-187: SetFilePointer without high part >= 4 GB (RUN25 HQ.1) ---- */
static LONGLONG cur_pos(HANDLE h)
{
    LARGE_INTEGER z = {{0, 0}}, p = {{0, 0}};
    CHECK(SetFilePointerEx(h, z, &p, FILE_CURRENT), "cur_pos: %lu", GLE);
    return p.QuadPart;
}
static void set_pos(HANDLE h, LONGLONG v)
{
    LARGE_INTEGER li;
    li.QuadPart = v;
    CHECK(SetFilePointerEx(h, li, NULL, FILE_BEGIN), "set_pos %I64x: %lu", v, GLE);
}
static void test_w19_187(void)
{
    const WCHAR *p = join(g_dir, L"w19_187.bin");
    HANDLE h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create: %lu", GLE);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD br = 0;
    DeviceIoControl(h, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &br, NULL);
    /* grow sparse file to 4 GB + 16 (0x100000010) */
    set_pos(h, 0x100000010LL);
    CHECK(SetEndOfFile(h), "SetEndOfFile 4GB+16: %lu", GLE);

    /* 0xFFFFFFFF itself succeeds and sets LastError = 0 */
    set_pos(h, 0xFFFFFFFFLL);
    SetLastError(1234);
    DWORD r = SetFilePointer(h, 0, NULL, FILE_CURRENT);
    CHECK(r == 0xFFFFFFFFu && GetLastError() == 0 && cur_pos(h) == 0xFFFFFFFFLL,
          "at FFFFFFFF move 0: r=%#lx err=%lu pos=%I64x", r, GLE, cur_pos(h));

    /* 0xFFFFFFFF + 1 -> 0x100000000: refused with 87, position stays 0xFFFFFFFF */
    SetLastError(1234);
    r = SetFilePointer(h, 1, NULL, FILE_CURRENT);
    CHECK(r == 0xFFFFFFFFu && GetLastError() == ERROR_INVALID_PARAMETER && cur_pos(h) == 0xFFFFFFFFLL,
          "FFFFFFFF+1: r=%#lx err=%lu pos=%I64x", r, GLE, cur_pos(h));

    /* at 0x100000000, move 0: refused with 87, position stays */
    set_pos(h, 0x100000000LL);
    SetLastError(1234);
    r = SetFilePointer(h, 0, NULL, FILE_CURRENT);
    CHECK(r == 0xFFFFFFFFu && GetLastError() == ERROR_INVALID_PARAMETER && cur_pos(h) == 0x100000000LL,
          "at 100000000 move 0: r=%#lx err=%lu pos=%I64x", r, GLE, cur_pos(h));

    /* at 0x100000010: move -16 -> 0x100000000 (refused 87, stays); move -32 -> 0xFFFFFFF0 (succeeds, GLE preserved) */
    set_pos(h, 0x100000010LL);
    SetLastError(1234);
    r = SetFilePointer(h, -16, NULL, FILE_CURRENT);
    CHECK(r == 0xFFFFFFFFu && GetLastError() == ERROR_INVALID_PARAMETER && cur_pos(h) == 0x100000010LL,
          "100000010-16: r=%#lx err=%lu pos=%I64x", r, GLE, cur_pos(h));

    SetLastError(1234);
    r = SetFilePointer(h, -32, NULL, FILE_CURRENT);
    CHECK(r == 0xFFFFFFF0u && GetLastError() == 1234 && cur_pos(h) == 0xFFFFFFF0LL,
          "100000010-32: r=%#lx err=%lu pos=%I64x", r, GLE, cur_pos(h));

    /* from 0x80000010 by +0x7FFFFFFF -> 0x10000000F: refused 87, stays */
    set_pos(h, 0x80000010LL);
    SetLastError(1234);
    r = SetFilePointer(h, 0x7FFFFFFF, NULL, FILE_CURRENT);
    CHECK(r == 0xFFFFFFFFu && GetLastError() == ERROR_INVALID_PARAMETER && cur_pos(h) == 0x80000010LL,
          "80000010+7FFFFFFF: r=%#lx err=%lu pos=%I64x", r, GLE, cur_pos(h));

    /* FILE_BEGIN takes signed 32-bit when hi==NULL */
    set_pos(h, 5);
    SetLastError(1234);
    r = SetFilePointer(h, (LONG)0x80000000u, NULL, FILE_BEGIN);
    CHECK(r == 0xFFFFFFFFu && GetLastError() == ERROR_NEGATIVE_SEEK && cur_pos(h) == 5,
          "FILE_BEGIN 80000000: r=%#lx err=%lu pos=%I64x", r, GLE, cur_pos(h));

    /* FILE_END on 0x100000010 file: move 0 and -16 refused 87 (pos stays 5); -17 -> FFFFFFFF/0; -32 -> FFFFFFF0/1234 */
    set_pos(h, 5);
    SetLastError(1234);
    r = SetFilePointer(h, 0, NULL, FILE_END);
    CHECK(r == 0xFFFFFFFFu && GetLastError() == ERROR_INVALID_PARAMETER && cur_pos(h) == 5,
          "FILE_END 0: r=%#lx err=%lu pos=%I64x", r, GLE, cur_pos(h));
    SetLastError(1234);
    r = SetFilePointer(h, -16, NULL, FILE_END);
    CHECK(r == 0xFFFFFFFFu && GetLastError() == ERROR_INVALID_PARAMETER && cur_pos(h) == 5,
          "FILE_END -16: r=%#lx err=%lu pos=%I64x", r, GLE, cur_pos(h));
    SetLastError(1234);
    r = SetFilePointer(h, -17, NULL, FILE_END);
    CHECK(r == 0xFFFFFFFFu && GetLastError() == 0 && cur_pos(h) == 0xFFFFFFFFLL,
          "FILE_END -17: r=%#lx err=%lu pos=%I64x", r, GLE, cur_pos(h));
    SetLastError(1234);
    r = SetFilePointer(h, -32, NULL, FILE_END);
    CHECK(r == 0xFFFFFFF0u && GetLastError() == 1234 && cur_pos(h) == 0xFFFFFFF0LL,
          "FILE_END -32: r=%#lx err=%lu pos=%I64x", r, GLE, cur_pos(h));

    /* With high-part pointer, >= 4 GB works cleanly */
    LONG hi = 0;
    SetLastError(1234);
    r = SetFilePointer(h, 0, &hi, FILE_END);
    CHECK(r == 0x10u && hi == 1 && GetLastError() == 1234 && cur_pos(h) == 0x100000010LL,
          "with hi FILE_END: r=%#lx hi=%ld err=%lu pos=%I64x", r, hi, GLE, cur_pos(h));
    hi = 1;
    SetLastError(1234);
    r = SetFilePointer(h, (LONG)0xFFFFFFFFu, &hi, FILE_BEGIN);
    CHECK(r == 0xFFFFFFFFu && hi == 1 && GetLastError() == 0 && cur_pos(h) == 0x1FFFFFFFFLL,
          "with hi 1FFFFFFFF: r=%#lx hi=%ld err=%lu pos=%I64x", r, hi, GLE, cur_pos(h));

    CloseHandle(h);
    DeleteFileW(p);
}

/* ---- W19-98: DeleteFileW / RemoveDirectoryW DELETE & parent DELETE_CHILD check (RUN20 DJ) ---- */
static BYTE g_everyone[12] = { 1, 1, 0, 0, 0, 0, 0, 1 };
static BOOL set_dacl_rights(const WCHAR *p, DWORD allow_mask, DWORD deny_mask, BOOL empty_dacl)
{
    SECURITY_DESCRIPTOR sd;
    BYTE acl_buf[256];
    ACL *acl = (ACL *)acl_buf;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    InitializeAcl(acl, sizeof acl_buf, ACL_REVISION);
    if (!empty_dacl) {
        if (deny_mask) AddAccessDeniedAce(acl, ACL_REVISION, deny_mask, g_everyone);
        if (allow_mask) AddAccessAllowedAce(acl, ACL_REVISION, allow_mask, g_everyone);
    }
    SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE);
    SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED);
    return SetFileSecurityW(p, DACL_SECURITY_INFORMATION, &sd);
}
static BOOL set_label(const WCHAR *p, BYTE *il_sid)
{
    SECURITY_DESCRIPTOR sd;
    BYTE sacl_buf[64];
    memset(sacl_buf, 0, sizeof sacl_buf);
    ACL *sacl = (ACL *)sacl_buf;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    InitializeAcl(sacl, sizeof sacl_buf, ACL_REVISION);
    /* SYSTEM_MANDATORY_LABEL_ACE: type 0x11, flags 0, size 20, mask 1 (NO_WRITE_UP), 12-byte SID */
    BYTE *ace = sacl_buf + sizeof(ACL);
    ace[0] = 0x11; ace[1] = 0; ace[2] = 20; ace[3] = 0;
    ace[4] = 1; ace[5] = 0; ace[6] = 0; ace[7] = 0;
    memcpy(ace + 8, il_sid, 12);
    sacl->AceCount = 1;
    SetSecurityDescriptorSacl(&sd, TRUE, sacl, FALSE);
    return SetFileSecurityW(p, LABEL_SECURITY_INFORMATION, &sd);
}
static void test_w19_98(void)
{
    const WCHAR *d_nodc = join(g_dir, L"w19_98_nodc");
    const WCHAR *d_hasdc = join(g_dir, L"w19_98_hasdc");
    CHECK(CreateDirectoryW(d_nodc, NULL), "mkdir nodc: %lu", GLE);
    CHECK(CreateDirectoryW(d_hasdc, NULL), "mkdir hasdc: %lu", GLE);

    /* Folder WITHOUT FILE_DELETE_CHILD (0x40) */
    const WCHAR *f_nodel = join(d_nodc, L"f_nodel");
    const WCHAR *f_deny = join(d_nodc, L"f_deny");
    const WCHAR *f_empty = join(d_nodc, L"f_empty");
    const WCHAR *f_ok = join(d_nodc, L"f_ok");
    const WCHAR *sub_nodel = join(d_nodc, L"sub_nodel");
    const WCHAR *sub_ok = join(d_nodc, L"sub_ok");
    CHECK(write_text(f_nodel, "a") && write_text(f_deny, "b") && write_text(f_empty, "c") && write_text(f_ok, "d"), "create files");
    CHECK(CreateDirectoryW(sub_nodel, NULL) && CreateDirectoryW(sub_ok, NULL), "create subdirs");

    CHECK(set_dacl_rights(d_nodc, FILE_GENERIC_READ | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | SYNCHRONIZE | WRITE_DAC | READ_CONTROL | DELETE, 0, FALSE), "d_nodc dacl: %lu", GLE);
    CHECK(set_dacl_rights(f_nodel, FILE_GENERIC_READ | FILE_GENERIC_WRITE | WRITE_DAC | READ_CONTROL, 0, FALSE), "f_nodel dacl");
    CHECK(set_dacl_rights(f_deny, FILE_ALL_ACCESS, DELETE, FALSE), "f_deny dacl");
    CHECK(set_dacl_rights(f_empty, 0, 0, TRUE), "f_empty dacl");
    CHECK(set_dacl_rights(f_ok, DELETE | READ_CONTROL, 0, FALSE), "f_ok dacl");
    CHECK(set_dacl_rights(sub_nodel, FILE_GENERIC_READ | SYNCHRONIZE | WRITE_DAC | READ_CONTROL, 0, FALSE), "sub_nodel dacl");
    CHECK(set_dacl_rights(sub_ok, DELETE | SYNCHRONIZE | READ_CONTROL, 0, FALSE), "sub_ok dacl");

    SetLastError(0);
    CHECK(!DeleteFileW(f_nodel) && GetLastError() == ERROR_ACCESS_DENIED && GetFileAttributesW(f_nodel) != INVALID_FILE_ATTRIBUTES,
          "DeleteFile(f_nodel) in nodc: err=%lu", GLE);
    SetLastError(0);
    CHECK(!DeleteFileW(f_deny) && GetLastError() == ERROR_ACCESS_DENIED && GetFileAttributesW(f_deny) != INVALID_FILE_ATTRIBUTES,
          "DeleteFile(f_deny) in nodc: err=%lu", GLE);
    SetLastError(0);
    CHECK(!DeleteFileW(f_empty) && GetLastError() == ERROR_ACCESS_DENIED && GetFileAttributesW(f_empty) != INVALID_FILE_ATTRIBUTES,
          "DeleteFile(f_empty) in nodc: err=%lu", GLE);
    CHECK(DeleteFileW(f_ok) && GetFileAttributesW(f_ok) == INVALID_FILE_ATTRIBUTES,
          "DeleteFile(f_ok) in nodc: err=%lu", GLE);

    SetLastError(0);
    CHECK(!RemoveDirectoryW(sub_nodel) && GetLastError() == ERROR_ACCESS_DENIED && GetFileAttributesW(sub_nodel) != INVALID_FILE_ATTRIBUTES,
          "RemoveDirectory(sub_nodel) in nodc: err=%lu", GLE);
    CHECK(RemoveDirectoryW(sub_ok) && GetFileAttributesW(sub_ok) == INVALID_FILE_ATTRIBUTES,
          "RemoveDirectory(sub_ok) in nodc: err=%lu", GLE);

    /* Folder WITH FILE_DELETE_CHILD: DeleteFile succeeds even for nodel/deny/empty; RemoveDirectory succeeds for nodel (has SYNCHRONIZE) but FAILS for empty (lacks SYNCHRONIZE, RUN20 DJ.6)! */
    const WCHAR *g_nodel = join(d_hasdc, L"f_nodel");
    const WCHAR *g_deny = join(d_hasdc, L"f_deny");
    const WCHAR *g_empty = join(d_hasdc, L"f_empty");
    const WCHAR *gsub_nodel = join(d_hasdc, L"sub_nodel");
    const WCHAR *gsub_empty = join(d_hasdc, L"sub_empty");
    CHECK(write_text(g_nodel, "a") && write_text(g_deny, "b") && write_text(g_empty, "c"), "create hasdc files");
    CHECK(CreateDirectoryW(gsub_nodel, NULL) && CreateDirectoryW(gsub_empty, NULL), "create hasdc subdirs");

    CHECK(set_dacl_rights(d_hasdc, FILE_ALL_ACCESS, 0, FALSE), "d_hasdc dacl");
    CHECK(set_dacl_rights(g_nodel, FILE_GENERIC_READ | FILE_GENERIC_WRITE, 0, FALSE), "g_nodel dacl");
    CHECK(set_dacl_rights(g_deny, FILE_ALL_ACCESS, DELETE, FALSE), "g_deny dacl");
    CHECK(set_dacl_rights(g_empty, 0, 0, TRUE), "g_empty dacl");
    CHECK(set_dacl_rights(gsub_nodel, FILE_GENERIC_READ | SYNCHRONIZE, 0, FALSE), "gsub_nodel dacl");
    CHECK(set_dacl_rights(gsub_empty, 0, 0, TRUE), "gsub_empty dacl");

    CHECK(DeleteFileW(g_nodel) && GetFileAttributesW(g_nodel) == INVALID_FILE_ATTRIBUTES, "DeleteFile(g_nodel) via DELETE_CHILD: %lu", GLE);
    CHECK(DeleteFileW(g_deny) && GetFileAttributesW(g_deny) == INVALID_FILE_ATTRIBUTES, "DeleteFile(g_deny) via DELETE_CHILD: %lu", GLE);
    CHECK(DeleteFileW(g_empty) && GetFileAttributesW(g_empty) == INVALID_FILE_ATTRIBUTES, "DeleteFile(g_empty) via DELETE_CHILD: %lu", GLE);
    CHECK(RemoveDirectoryW(gsub_nodel) && GetFileAttributesW(gsub_nodel) == INVALID_FILE_ATTRIBUTES, "RemoveDirectory(gsub_nodel) via DELETE_CHILD: %lu", GLE);
    SetLastError(0);
    CHECK(!RemoveDirectoryW(gsub_empty) && GetLastError() == ERROR_ACCESS_DENIED && GetFileAttributesW(gsub_empty) != INVALID_FILE_ATTRIBUTES,
          "RemoveDirectory(gsub_empty) lacks SYNCHRONIZE: err=%lu", GLE);

    /* W19-98 MIC/IL checks (RUN20 DJ.2): Low-IL vs default-Medium, Med-IL vs High-label file/folder */
    {
        static BYTE sid_il_low[12]  = { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x10, 0, 0 }; /* S-1-16-4096 */
        static BYTE sid_il_med[12]  = { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x20, 0, 0 }; /* S-1-16-8192 */
        static BYTE sid_il_high[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x30, 0, 0 }; /* S-1-16-12288 */
        const WCHAR *d_med = join(g_dir, L"w19_98_il_med");
        const WCHAR *d_high = join(g_dir, L"w19_98_il_high");
        const WCHAR *f_def = join(d_med, L"f_def");
        const WCHAR *sub_def = join(d_med, L"sub_def");
        const WCHAR *f_low = join(d_med, L"f_low");
        const WCHAR *f_hi_in_med = join(d_med, L"f_hi");
        const WCHAR *f_hi_in_hi = join(d_high, L"f_hi");
        const WCHAR *sub_hi_in_hi = join(d_high, L"sub_hi");
        CHECK(CreateDirectoryW(d_med, NULL) && CreateDirectoryW(d_high, NULL), "il dirs");
        CHECK(write_text(f_def, "1") && CreateDirectoryW(sub_def, NULL) && write_text(f_low, "2") &&
              write_text(f_hi_in_med, "3") && write_text(f_hi_in_hi, "4") && CreateDirectoryW(sub_hi_in_hi, NULL), "il targets");
        CHECK(set_dacl_rights(d_med, FILE_ALL_ACCESS, 0, FALSE) && set_dacl_rights(d_high, FILE_ALL_ACCESS, 0, FALSE), "il dir dacls");
        CHECK(set_label(f_low, sid_il_low) && set_label(f_hi_in_med, sid_il_high) &&
              set_label(d_high, sid_il_high) && set_label(f_hi_in_hi, sid_il_high) && set_label(sub_hi_in_hi, sid_il_high), "il labels: %lu", GLE);

        HANDLE ptok = NULL, ltok = NULL, mtok = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok), "OpenProcessToken: %lu", GLE);
        if (ptok) {
            if (DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &ltok)) {
                TOKEN_MANDATORY_LABEL tml = { { sid_il_low, SE_GROUP_INTEGRITY } };
                CHECK(SetTokenInformation(ltok, TokenIntegrityLevel, &tml, sizeof tml), "set low il: %lu", GLE);
                CHECK(ImpersonateLoggedOnUser(ltok), "imp low: %lu", GLE);
                /* Low-IL cannot delete default-Medium file or dir (no user.wine.sd), CAN delete low-label file */
                SetLastError(0);
                CHECK(!DeleteFileW(f_def) && GetLastError() == ERROR_ACCESS_DENIED && GetFileAttributesW(f_def) != INVALID_FILE_ATTRIBUTES,
                      "Low-IL DeleteFile(default-Med): err=%lu", GLE);
                SetLastError(0);
                CHECK(!RemoveDirectoryW(sub_def) && GetLastError() == ERROR_ACCESS_DENIED && GetFileAttributesW(sub_def) != INVALID_FILE_ATTRIBUTES,
                      "Low-IL RemoveDirectory(default-Med): err=%lu", GLE);
                CHECK(DeleteFileW(f_low) && GetFileAttributesW(f_low) == INVALID_FILE_ATTRIBUTES,
                      "Low-IL DeleteFile(label_low): err=%lu", GLE);
                RevertToSelf();
                CloseHandle(ltok);
            }
            if (DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &mtok)) {
                TOKEN_MANDATORY_LABEL tml = { { sid_il_med, SE_GROUP_INTEGRITY } };
                CHECK(SetTokenInformation(mtok, TokenIntegrityLevel, &tml, sizeof tml), "set med il: %lu", GLE);
                CHECK(ImpersonateLoggedOnUser(mtok), "imp med: %lu", GLE);
                /* Med-IL CANNOT delete High-label file/dir in High-label folder, CAN delete High-label file in Med folder via DELETE_CHILD */
                SetLastError(0);
                CHECK(!DeleteFileW(f_hi_in_hi) && GetLastError() == ERROR_ACCESS_DENIED && GetFileAttributesW(f_hi_in_hi) != INVALID_FILE_ATTRIBUTES,
                      "Med-IL DeleteFile(high in high): err=%lu", GLE);
                SetLastError(0);
                CHECK(!RemoveDirectoryW(sub_hi_in_hi) && GetLastError() == ERROR_ACCESS_DENIED && GetFileAttributesW(sub_hi_in_hi) != INVALID_FILE_ATTRIBUTES,
                      "Med-IL RemoveDirectory(high in high): err=%lu", GLE);
                CHECK(DeleteFileW(f_hi_in_med) && GetFileAttributesW(f_hi_in_med) == INVALID_FILE_ATTRIBUTES,
                      "Med-IL DeleteFile(high in med): err=%lu", GLE);
                RevertToSelf();
                CloseHandle(mtok);
            }
            CloseHandle(ptok);
        }
        DeleteFileW(f_def); RemoveDirectoryW(sub_def); DeleteFileW(f_low); DeleteFileW(f_hi_in_med);
        DeleteFileW(f_hi_in_hi); RemoveDirectoryW(sub_hi_in_hi);
        RemoveDirectoryW(d_med); RemoveDirectoryW(d_high);
    }

    /* cleanup */
    set_dacl_rights(d_nodc, FILE_ALL_ACCESS, 0, FALSE);
    set_dacl_rights(f_nodel, FILE_ALL_ACCESS, 0, FALSE);
    set_dacl_rights(f_deny, FILE_ALL_ACCESS, 0, FALSE);
    set_dacl_rights(f_empty, FILE_ALL_ACCESS, 0, FALSE);
    set_dacl_rights(sub_nodel, FILE_ALL_ACCESS, 0, FALSE);
    set_dacl_rights(gsub_empty, FILE_ALL_ACCESS, 0, FALSE);
    DeleteFileW(f_nodel); DeleteFileW(f_deny); DeleteFileW(f_empty);
    RemoveDirectoryW(sub_nodel); RemoveDirectoryW(d_nodc);
    RemoveDirectoryW(gsub_empty); RemoveDirectoryW(d_hasdc);
}

/* ---- E-D: hard link across volumes returns ERROR_NOT_SAME_DEVICE (17) ---- */
static void test_e_d(void)
{
    if (!g_other[0]) return;
    const WCHAR *src = join(g_dir, L"ed_src.txt");
    const WCHAR *dst = join(g_other, L"ed_link.txt");
    CHECK(write_text(src, "x"), "ed src");
    DeleteFileW(dst);
    SetLastError(0);
    CHECK(!CreateHardLinkW(dst, src, NULL) && GetLastError() == ERROR_NOT_SAME_DEVICE,
          "CreateHardLinkW cross-vol: err=%lu (want 17)", GLE);

    /* NtSetInformationFile(FileLinkInformation = 11) across volumes -> STATUS_NOT_SAME_DEVICE (0xC00000D4) */
    typedef NTSTATUS (NTAPI *nt_sif_t)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, int);
    nt_sif_t pSif = (nt_sif_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetInformationFile");
    HANDLE h = CreateFileW(src, FILE_WRITE_ATTRIBUTES | DELETE | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && pSif != NULL, "ed open: %lu", GLE);
    if (h != INVALID_HANDLE_VALUE && pSif) {
        struct my_fli { BOOLEAN Replace; HANDLE Root; ULONG NameLen; WCHAR Name[MAX_PATH + 8]; };
        struct my_fli li;
        memset(&li, 0, sizeof li);
        WCHAR nt_dst[MAX_PATH + 8];
        _snwprintf(nt_dst, MAX_PATH + 8, L"\\??\\%ls", dst);
        li.NameLen = (ULONG)(wcslen(nt_dst) * sizeof(WCHAR));
        memcpy(li.Name, nt_dst, li.NameLen);
        IO_STATUS_BLOCK iosb;
        NTSTATUS st = pSif(h, &iosb, &li, (ULONG)(offsetof(struct my_fli, Name) + li.NameLen), 11 /* FileLinkInformation */);
        CHECK(st == (NTSTATUS)0xC00000D4 /* STATUS_NOT_SAME_DEVICE */,
              "FileLinkInformation cross-vol: st=%#lx (want C00000D4)", (unsigned long)st);
        CloseHandle(h);
    }
    DeleteFileW(src);
}

/* ---- RH-44: hardlink ADS retention on DeleteFileW, DELETE_ON_CLOSE, replacing rename ---- */
static void test_rh_44(void)
{
    /* 1. DeleteFileW on file with hard link (nlink == 2): stream must stay on disk (verified by shell wrapper) */
    const WCHAR *a1 = join(g_dir, L"rh44_del_a"), *b1 = join(g_dir, L"rh44_del_b"), *s1 = join(g_dir, L"rh44_del_a:stream");
    CHECK(write_text(a1, "main1") && write_text(s1, "keep1") && CreateHardLinkW(b1, a1, NULL), "rh44 del setup: %lu", GLE);
    CHECK(DeleteFileW(a1), "rh44 DeleteFileW: %lu", GLE);
    CHECK(GetFileAttributesW(a1) == INVALID_FILE_ATTRIBUTES && GetFileAttributesW(b1) != INVALID_FILE_ATTRIBUTES, "rh44 del state");

    /* 2. DELETE_ON_CLOSE on file with hard link (nlink == 2): stream must stay */
    const WCHAR *a2 = join(g_dir, L"rh44_doc_a"), *b2 = join(g_dir, L"rh44_doc_b"), *s2 = join(g_dir, L"rh44_doc_a:stream");
    CHECK(write_text(a2, "main2") && write_text(s2, "keep2") && CreateHardLinkW(b2, a2, NULL), "rh44 doc setup: %lu", GLE);
    HANDLE hd = CreateFileW(a2, DELETE, 7, NULL, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "rh44 doc open: %lu", GLE);
    if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);
    CHECK(GetFileAttributesW(a2) == INVALID_FILE_ATTRIBUTES && GetFileAttributesW(b2) != INVALID_FILE_ATTRIBUTES, "rh44 doc state");

    /* 3. Replacing rename over file with hard link (nlink == 2): replaced target's stream must stay */
    const WCHAR *a3 = join(g_dir, L"rh44_ren_a"), *b3 = join(g_dir, L"rh44_ren_b"), *s3 = join(g_dir, L"rh44_ren_a:stream"), *src3 = join(g_dir, L"rh44_ren_src");
    CHECK(write_text(a3, "main3") && write_text(s3, "keep3") && CreateHardLinkW(b3, a3, NULL) && write_text(src3, "new3"), "rh44 ren setup: %lu", GLE);
    CHECK(MoveFileExW(src3, a3, MOVEFILE_REPLACE_EXISTING), "rh44 MoveFileExW: %lu", GLE);

    /* 4. Single-link control (nlink == 1): DeleteFileW MUST remove its stream */
    const WCHAR *a4 = join(g_dir, L"rh44_one_a"), *s4 = join(g_dir, L"rh44_one_a:stream");
    CHECK(write_text(a4, "main4") && write_text(s4, "gone4"), "rh44 one setup: %lu", GLE);
    CHECK(DeleteFileW(a4), "rh44 one DeleteFileW: %lu", GLE);
}

/* ---- SD-207a: foreign owner in SECURITY_ATTRIBUTES opens existing targets (RUN16 AW) ---- */
static void test_sd_207a(void)
{
    static BYTE foreign_sid[28] = { 1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xE9, 3 };
    SECURITY_DESCRIPTOR sd;
    BYTE acl_buf[128];
    ACL *acl = (ACL *)acl_buf;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    InitializeAcl(acl, sizeof acl_buf, ACL_REVISION);
    AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, g_everyone);
    SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE);
    SetSecurityDescriptorOwner(&sd, foreign_sid, FALSE);
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };

    /* New targets MUST still fail with ERROR_INVALID_OWNER (1307) and create nothing */
    const WCHAR *new_f = join(g_dir, L"sd207_new_f");
    const WCHAR *new_d = join(g_dir, L"sd207_new_d");
    SetLastError(0);
    HANDLE h = CreateFileW(new_f, GENERIC_WRITE, 7, &sa, CREATE_NEW, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_OWNER && GetFileAttributesW(new_f) == INVALID_FILE_ATTRIBUTES,
          "new file foreign owner: h=%p err=%lu", (void *)h, GLE);
    SetLastError(0);
    CHECK(!CreateDirectoryW(new_d, &sa) && GetLastError() == ERROR_INVALID_OWNER && GetFileAttributesW(new_d) == INVALID_FILE_ATTRIBUTES,
          "new dir foreign owner: err=%lu", GLE);

    /* Existing file: OPEN_EXISTING, OPEN_ALWAYS, CREATE_ALWAYS, TRUNCATE_EXISTING, NUL open; CREATE_NEW -> 80; missing OPEN_EXISTING -> 2 */
    const WCHAR *ex_f = join(g_dir, L"sd207_ex_f");
    const WCHAR *ex_d = join(g_dir, L"sd207_ex_d");
    CHECK(write_text(ex_f, "hello") && CreateDirectoryW(ex_d, NULL), "sd207 setup");

    h = CreateFileW(ex_f, GENERIC_READ | GENERIC_WRITE, 7, &sa, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && GetLastError() == 0, "ex OPEN_EXISTING: h=%p err=%lu", (void *)h, GLE);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

    h = CreateFileW(ex_f, GENERIC_READ | GENERIC_WRITE, 7, &sa, OPEN_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && GetLastError() == ERROR_ALREADY_EXISTS, "ex OPEN_ALWAYS: h=%p err=%lu", (void *)h, GLE);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

    h = CreateFileW(ex_f, GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && GetLastError() == ERROR_ALREADY_EXISTS, "ex CREATE_ALWAYS: h=%p err=%lu", (void *)h, GLE);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

    h = CreateFileW(ex_f, GENERIC_READ | GENERIC_WRITE, 7, &sa, TRUNCATE_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && GetLastError() == 0, "ex TRUNCATE_EXISTING: h=%p err=%lu", (void *)h, GLE);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

    SetLastError(0);
    h = CreateFileW(ex_f, GENERIC_WRITE, 7, &sa, CREATE_NEW, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_EXISTS, "ex CREATE_NEW: h=%p err=%lu (want 80)", (void *)h, GLE);

    SetLastError(0);
    h = CreateFileW(join(g_dir, L"sd207_missing"), GENERIC_READ, 7, &sa, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "missing OPEN_EXISTING: h=%p err=%lu (want 2)", (void *)h, GLE);

    h = CreateFileW(L"NUL", GENERIC_WRITE, 7, &sa, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && GetLastError() == 0, "NUL foreign owner: h=%p err=%lu", (void *)h, GLE);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

    SetLastError(0);
    CHECK(!CreateDirectoryW(ex_d, &sa) && GetLastError() == ERROR_ALREADY_EXISTS, "ex CreateDirectoryW: err=%lu (want 183)", GLE);
    SetLastError(0);
    CHECK(!CreateDirectoryW(join(g_dir, L"sd207_no_parent\\child"), &sa) && GetLastError() == ERROR_PATH_NOT_FOUND, "missing parent CreateDirectoryW: err=%lu (want 3)", GLE);

    /* Existing named kernel objects (via tt_sa_refuses_new in sa_copy.h) */
    WCHAR nm[64];
    DWORD pid = GetCurrentProcessId();
    _snwprintf(nm, 64, L"sd207_ev_%lu", pid);
    HANDLE ev0 = CreateEventW(NULL, TRUE, FALSE, nm);
    CHECK(ev0 != NULL, "ev0");
    HANDLE ev1 = CreateEventW(&sa, TRUE, FALSE, nm);
    CHECK(ev1 != NULL && GetLastError() == ERROR_ALREADY_EXISTS, "ex CreateEventW foreign owner: h=%p err=%lu", (void *)ev1, GLE);
    if (ev1) CloseHandle(ev1);
    if (ev0) CloseHandle(ev0);
    SetLastError(0);
    HANDLE ev_new = CreateEventW(&sa, TRUE, FALSE, nm);
    CHECK(ev_new == NULL && GetLastError() == ERROR_INVALID_OWNER, "new CreateEventW foreign owner: h=%p err=%lu", (void *)ev_new, GLE);

    _snwprintf(nm, 64, L"sd207_map_%lu", pid);
    HANDLE m0 = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, nm);
    CHECK(m0 != NULL, "m0");
    HANDLE m1 = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, nm);
    CHECK(m1 != NULL && GetLastError() == ERROR_ALREADY_EXISTS, "ex CreateFileMappingW foreign owner: h=%p err=%lu", (void *)m1, GLE);
    if (m1) CloseHandle(m1);
    if (m0) CloseHandle(m0);

    /* SD-207a review #247: foreign_owner + real/NULL SACL without SeSecurityPrivilege MUST NOT bypass 1314 on existing targets */
    {
        SECURITY_DESCRIPTOR sd_sacl;
        BYTE sacl_buf[128];
        ACL *sacl = (ACL *)sacl_buf;
        InitializeSecurityDescriptor(&sd_sacl, SECURITY_DESCRIPTOR_REVISION);
        InitializeAcl(sacl, sizeof sacl_buf, ACL_REVISION);
        AddAuditAccessAce(sacl, ACL_REVISION, GENERIC_ALL, g_everyone, TRUE, TRUE);
        SetSecurityDescriptorDacl(&sd_sacl, TRUE, acl, FALSE);
        SetSecurityDescriptorOwner(&sd_sacl, foreign_sid, FALSE);
        SetSecurityDescriptorSacl(&sd_sacl, TRUE, sacl, FALSE);
        SECURITY_ATTRIBUTES sa_sacl = { sizeof sa_sacl, &sd_sacl, FALSE };
        SetLastError(0);
        h = CreateFileW(ex_f, GENERIC_READ, 7, &sa_sacl, OPEN_EXISTING, 0, NULL);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
              "ex file foreign+SACL: h=%p err=%lu (want 1314)", (void *)h, GLE);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        /* foreign_owner + NULL SACL (SE_SACL_PRESENT, Sacl == NULL) */
        SetSecurityDescriptorSacl(&sd_sacl, TRUE, NULL, FALSE);
        SetLastError(0);
        h = CreateFileW(ex_f, GENERIC_READ, 7, &sa_sacl, OPEN_EXISTING, 0, NULL);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
              "ex file foreign+NULL SACL: h=%p err=%lu (want 1314)", (void *)h, GLE);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        _snwprintf(nm, 64, L"sd207_ev_sacl_%lu", pid);
        HANDLE e0 = CreateEventW(NULL, TRUE, FALSE, nm);
        CHECK(e0 != NULL, "e0");
        SetLastError(0);
        HANDLE e1 = CreateEventW(&sa_sacl, TRUE, FALSE, nm);
        CHECK(e1 == NULL && (GetLastError() == ERROR_INVALID_OWNER || GetLastError() == ERROR_PRIVILEGE_NOT_HELD),
              "ex event foreign+NULL SACL: h=%p err=%lu", (void *)e1, GLE);
        if (e1) CloseHandle(e1);
        if (e0) CloseHandle(e0);
    }

    DeleteFileW(ex_f);
    RemoveDirectoryW(ex_d);
}

/* ---- FSR-5: listing on SMB/NFS/FAT32 elides per-entry getxattr(user.DOSATTRIB) ---- */
static DWORD xattr_count_now(void)
{
    if (!g_count_file[0]) return 0;
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExW(g_count_file, GetFileExInfoStandard, &d)) return 0;
    return d.nFileSizeLow;
}
typedef NTSTATUS (NTAPI *nt_qdf_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, int, BOOLEAN, UNICODE_STRING *, BOOLEAN);
static int list_nt_qdf(const WCHAR *dir, DWORD *found_hidden_attrs)
{
    nt_qdf_t pQdf = (nt_qdf_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryDirectoryFile");
    HANDLE h = CreateFileW(dir, FILE_LIST_DIRECTORY | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE || !pQdf) return -1;
    BYTE buf[8192];
    IO_STATUS_BLOCK iosb;
    BOOLEAN restart = TRUE;
    int count = 0;
    if (found_hidden_attrs) *found_hidden_attrs = 0;
    for (;;) {
        NTSTATUS st = pQdf(h, NULL, NULL, NULL, &iosb, buf, sizeof buf, 3 /* FileBothDirectoryInformation */, FALSE, NULL, restart);
        restart = FALSE;
        if (st == (NTSTATUS)0x80000006 /* STATUS_NO_MORE_FILES */) break;
        if (st < 0) { count = -1; break; }
        BYTE *p = buf;
        for (;;) {
            ULONG next_off = *(ULONG *)(p + 0);
            ULONG attrs = *(ULONG *)(p + 56);
            ULONG nlen = *(ULONG *)(p + 60);
            const WCHAR *wn = (const WCHAR *)(p + 94);
            count++;
            if (found_hidden_attrs && nlen == 22 && wcsncmp(wn, L"hidden_file", 11) == 0) *found_hidden_attrs = attrs;
            if (!next_off) break;
            p += next_off;
        }
    }
    CloseHandle(h);
    return count;
}
static int list_find_files(const WCHAR *dir, DWORD *found_hidden_attrs)
{
    WCHAR pat[MAX_PATH];
    _snwprintf(pat, MAX_PATH, L"%ls\\*", dir);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int count = 0;
    if (found_hidden_attrs) *found_hidden_attrs = 0;
    do {
        count++;
        if (found_hidden_attrs && wcscmp(fd.cFileName, L"hidden_file") == 0) *found_hidden_attrs = fd.dwFileAttributes;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return count;
}
static void test_fsr_5(void)
{
    static const WCHAR *const kinds[] = { L"tt_fs_smb", L"tt_fs_nfs", L"tt_fs_fat32" };
    for (int k = 0; k < 3; k++) {
        const WCHAR *sub = join(g_dir, kinds[k]);
        DWORD before = xattr_count_now();
        int n1 = list_find_files(sub, NULL);
        DWORD after_fff = xattr_count_now();
        int n2 = list_nt_qdf(sub, NULL);
        DWORD after_nt = xattr_count_now();
        CHECK(n1 >= 150 && n2 >= 150, "%ls count fff=%d nt=%d", kinds[k], n1, n2);
        CHECK(after_fff - before <= 2, "FSR-5 %ls FindFirstFile getxattr=%lu (want <=2 for %d files)", kinds[k], after_fff - before, n1);
        CHECK(after_nt - after_fff <= 2, "FSR-5 %ls NtQueryDirectoryFile getxattr=%lu (want <=2 for %d files)", kinds[k], after_nt - after_fff, n2);

        /* On SMB and NFS, setting HIDDEN|SYSTEM on a file must still be visible in listings! */
        if (k < 2) {
            const WCHAR *hf = join(sub, L"hidden_file");
            CHECK(write_text(hf, "secret"), "%ls create hidden_file", kinds[k]);
            CHECK(SetFileAttributesW(hf, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM), "%ls SetFileAttributes: %lu", kinds[k], GLE);
            DWORD a_fff = 0, a_nt = 0;
            list_find_files(sub, &a_fff);
            list_nt_qdf(sub, &a_nt);
            CHECK((a_fff & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) == (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM),
                  "FSR-5 %ls FindFirstFile lost HIDDEN|SYSTEM: %#lx", kinds[k], a_fff);
            CHECK((a_nt & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) == (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM),
                  "FSR-5 %ls NtQueryDirectoryFile lost HIDDEN|SYSTEM: %#lx", kinds[k], a_nt);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) { printf("usage: test_file_ops_1440 <dir> [other_vol_dir] [xattr_count_file]\n"); return 1; }
    MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, g_dir, MAX_PATH);
    if (argc >= 3 && argv[2][0]) MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, g_other, MAX_PATH);
    if (argc >= 4 && argv[3][0]) MultiByteToWideChar(CP_UTF8, 0, argv[3], -1, g_count_file, MAX_PATH);

    test_w19_187();
    test_w19_98();
    test_e_d();
    test_rh_44();
    test_sd_207a();
    if (g_count_file[0]) test_fsr_5();

    if (g_fail) { printf("TEST_FILE_OPS_1440 FAILED (%d)\n", g_fail); return 1; }
    printf("TEST_FILE_OPS_1440 OK\n");
    return 0;
}
