/*
 * Regression test for Bug Hunt 43 P0 H43-SNI-01 + P1 H43-SNI-11 (src/security_objects.cpp):
 *  1. H43-SNI-01: File DACL & Mandatory Integrity Level enforcement in SetFileSecurityA/W,
 *     GetFileSecurityA/W, SetNamedSecurityInfoA/W(SE_FILE_OBJECT), and
 *     GetNamedSecurityInfoA/W(SE_FILE_OBJECT), including:
 *     - Low-IL / Untrusted-IL / Medium-IL vs default-Medium & High-IL files (NO_WRITE_UP)
 *     - Restricted / WRITE_RESTRICTED / AppContainer tokens
 *     - OWNER_RIGHTS stripping implicit READ_CONTROL|WRITE_DAC
 *     - SeSecurityPrivilege, SeTakeOwnershipPrivilege, SeRestorePrivilege, SeBackupPrivilege
 *     - Verbatim '\\?\' '..' traversal rejection (ERROR_INVALID_NAME)
 *     - Non-following symlink protection (target SD remains untouched)
 *  2. H43-SNI-11: Probe/snapshot safety & zero RW->RO partial clobber in security_objects.cpp:
 *     - SetNamedSecurityInfoW/A with PAGE_NOACCESS name, SID, and ACL pointers
 *     - SetSecurityInfo with PAGE_NOACCESS / half-mapped SID and ACL pointers
 *     - GetNamedSecurityInfoW / GetSecurityInfo / GetFileSecurityW / NtQuerySecurityObject
 *       with RW+RO output pointers (no partial clobber)
 *     - RtlDeleteSecurityObject / DestroyPrivateObjectSecurity / FileEncryptionStatusW on RO
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL [%s:%d] (gle=%lu): " fmt "\n", __FILE__, __LINE__, (unsigned long)GetLastError(), ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

typedef LONG (WINAPI *pNtQuerySecurityObject_t)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, ULONG, PULONG);
typedef LONG (WINAPI *pRtlDeleteSecurityObject_t)(PSECURITY_DESCRIPTOR *);
typedef struct _TT_OBJECT_ATTRIBUTES {
    ULONG Length;
    HANDLE RootDirectory;
    void *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} TT_OBJECT_ATTRIBUTES;
typedef LONG (WINAPI *pNtCreateLowBoxToken_t)(HANDLE *, HANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, PSID, ULONG, PSID_AND_ATTRIBUTES, ULONG, HANDLE *);

static pNtQuerySecurityObject_t pNtQuerySecurityObject;
static pRtlDeleteSecurityObject_t pRtlDeleteSecurityObject;
static pNtCreateLowBoxToken_t pNtCreateLowBoxToken;

static WCHAR g_dir[MAX_PATH];
static char g_dir_a[MAX_PATH];
static BYTE *g_na_base;   /* [0..4095] RW, [4096..8191] NOACCESS */
static BYTE *g_ro_page;   /* [0..4095] READONLY */

static BYTE g_il_untrusted[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x00, 0, 0 }; /* S-1-16-0 */
static BYTE g_il_low[12]       = { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x10, 0, 0 }; /* S-1-16-4096 */
static BYTE g_il_med[12]       = { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x20, 0, 0 }; /* S-1-16-8192 */
static BYTE g_il_high[12]      = { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x30, 0, 0 }; /* S-1-16-12288 */
static BYTE g_everyone[12]     = { 1, 1, 0, 0, 0, 0, 0, 1,  0, 0, 0, 0 };       /* S-1-1-0 */
static BYTE g_restricted[12]   = { 1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0 };       /* S-1-5-12 */

static BOOL set_priv(HANDLE tok, LPCWSTR name, BOOL enable)
{
    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
    if (!LookupPrivilegeValueW(NULL, name, &tp.Privileges[0].Luid)) return FALSE;
    SetLastError(0);
    return AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
}

static BOOL make_file(const WCHAR *path)
{
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    WriteFile(h, "secret", 6, &wr, NULL);
    CloseHandle(h);
    return TRUE;
}

static BOOL set_sddl(const WCHAR *path, SECURITY_INFORMATION info, const char *sddl)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &sd, NULL))
        return FALSE;
    BOOL ok = SetFileSecurityW(path, info, sd);
    DWORD e = GetLastError();
    LocalFree(sd);
    SetLastError(e);
    return ok;
}

static BOOL get_sddl_eq(const WCHAR *path, SECURITY_INFORMATION info, const char *want)
{
    BYTE buf[4096];
    DWORD need = 0;
    if (!GetFileSecurityW(path, info, buf, sizeof buf, &need)) return FALSE;
    LPSTR str = NULL;
    if (!ConvertSecurityDescriptorToStringSecurityDescriptorA(buf, SDDL_REVISION_1, info, &str, NULL))
        return FALSE;
    BOOL eq = (strcmp(str, want) == 0);
    if (!eq) printf("  SDDL mismatch: got '%s', want '%s'\n", str, want);
    LocalFree(str);
    return eq;
}

static BOOL set_label_il(const WCHAR *path, const BYTE *il_sid)
{
    SECURITY_DESCRIPTOR sd;
    BYTE sacl_buf[64];
    memset(sacl_buf, 0, sizeof sacl_buf);
    ACL *sacl = (ACL *)sacl_buf;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    InitializeAcl(sacl, sizeof sacl_buf, ACL_REVISION);
    BYTE *ace = sacl_buf + sizeof(ACL);
    ace[0] = 0x11; ace[1] = 0; ace[2] = 20; ace[3] = 0;
    ace[4] = 1; ace[5] = 0; ace[6] = 0; ace[7] = 0; /* SYSTEM_MANDATORY_LABEL_NO_WRITE_UP */
    memcpy(ace + 8, il_sid, 12);
    sacl->AceCount = 1;
    SetSecurityDescriptorSacl(&sd, TRUE, sacl, FALSE);
    return SetFileSecurityW(path, LABEL_SECURITY_INFORMATION, &sd);
}

static void build_sd_everyone_fa(SECURITY_DESCRIPTOR *sd, BYTE acl_buf[64], PACL *out_acl)
{
    InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION);
    InitializeAcl((PACL)acl_buf, 64, ACL_REVISION);
    AddAccessAllowedAce((PACL)acl_buf, ACL_REVISION, FILE_ALL_ACCESS, g_everyone);
    SetSecurityDescriptorDacl(sd, TRUE, (PACL)acl_buf, FALSE);
    if (out_acl) *out_acl = (PACL)acl_buf;
}

static void build_label_sd(SECURITY_DESCRIPTOR *sd, BYTE sacl_buf[64], const BYTE *il_sid, PACL *out_sacl)
{
    memset(sacl_buf, 0, 64);
    ACL *sacl = (ACL *)sacl_buf;
    InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION);
    InitializeAcl(sacl, 64, ACL_REVISION);
    BYTE *ace = sacl_buf + sizeof(ACL);
    ace[0] = 0x11; ace[1] = 0; ace[2] = 20; ace[3] = 0;
    ace[4] = 1; ace[5] = 0; ace[6] = 0; ace[7] = 0;
    memcpy(ace + 8, il_sid, 12);
    sacl->AceCount = 1;
    SetSecurityDescriptorSacl(sd, TRUE, sacl, FALSE);
    if (out_sacl) *out_sacl = sacl;
}

static void test_sni01_il_and_dacl(void)
{
    WCHAR f_def[MAX_PATH], f_hi[MAX_PATH], f_low[MAX_PATH], f_low_ro[MAX_PATH], f_locked[MAX_PATH];
    char f_def_a[MAX_PATH], f_hi_a[MAX_PATH];
    wsprintfW(f_def,    L"%sf_def.txt",    g_dir);
    wsprintfW(f_hi,     L"%sf_hi.txt",     g_dir);
    wsprintfW(f_low,    L"%sf_low.txt",    g_dir);
    wsprintfW(f_low_ro, L"%sf_low_ro.txt", g_dir);
    wsprintfW(f_locked, L"%sf_locked.txt", g_dir);
    snprintf(f_def_a, sizeof f_def_a, "%sf_def.txt", g_dir_a);
    snprintf(f_hi_a,  sizeof f_hi_a,  "%sf_hi.txt",  g_dir_a);

    CHECK(make_file(f_def) && make_file(f_hi) && make_file(f_low) && make_file(f_low_ro) && make_file(f_locked),
          "create test files");
    CHECK(set_sddl(f_hi, DACL_SECURITY_INFORMATION, "D:P(A;;FA;;;WD)"), "f_hi dacl");
    CHECK(set_label_il(f_hi, g_il_high), "f_hi high label");
    CHECK(set_sddl(f_low, DACL_SECURITY_INFORMATION, "D:P(A;;FA;;;WD)"), "f_low dacl");
    CHECK(set_label_il(f_low, g_il_low), "f_low low label");
    CHECK(set_label_il(f_low_ro, g_il_low), "f_low_ro low label");
    CHECK(set_sddl(f_low_ro, DACL_SECURITY_INFORMATION, "D:P(A;;FR;;;WD)(A;;FR;;;OW)"), "f_low_ro dacl");

    SECURITY_DESCRIPTOR sd_fa, sd_lw;
    BYTE acl_fa_buf[64], sacl_lw_buf[64];
    PACL acl_fa = NULL, sacl_lw = NULL;
    build_sd_everyone_fa(&sd_fa, acl_fa_buf, &acl_fa);
    build_label_sd(&sd_lw, sacl_lw_buf, g_il_low, &sacl_lw);

    HANDLE ptok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok), "OpenProcessToken");
    if (!ptok) return;

    /* 1. Low-IL and Untrusted-IL cannot modify default-Medium or High-IL file DACL or Label */
    const BYTE *bad_ils[2] = { g_il_low, g_il_untrusted };
    for (int i = 0; i < 2; i++) {
        HANDLE tok = NULL;
        CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &tok), "dup il %d", i);
        if (!tok) continue;
        TOKEN_MANDATORY_LABEL tml = { { (PSID)bad_ils[i], SE_GROUP_INTEGRITY } };
        CHECK(SetTokenInformation(tok, TokenIntegrityLevel, &tml, sizeof tml), "set il %d", i);
        CHECK(ImpersonateLoggedOnUser(tok), "impersonate il %d", i);

        /* Default-Medium file (no explicit xattr!) */
        SetLastError(0);
        CHECK(!SetFileSecurityW(f_def, DACL_SECURITY_INFORMATION, &sd_fa) && GetLastError() == ERROR_ACCESS_DENIED,
              "il[%d] SetFileSecurityW(f_def, DACL) must fail 5", i);
        SetLastError(0);
        CHECK(!SetFileSecurityA(f_def_a, LABEL_SECURITY_INFORMATION, &sd_lw) && GetLastError() == ERROR_ACCESS_DENIED,
              "il[%d] SetFileSecurityA(f_def, LABEL) must fail 5", i);
        DWORD r = SetNamedSecurityInfoW(f_def, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl_fa, NULL);
        CHECK(r == ERROR_ACCESS_DENIED, "il[%d] SetNamedSecurityInfoW(f_def, DACL)=%lu", i, (unsigned long)r);
        r = SetNamedSecurityInfoA(f_def_a, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, sacl_lw);
        CHECK(r == ERROR_ACCESS_DENIED, "il[%d] SetNamedSecurityInfoA(f_def, LABEL)=%lu", i, (unsigned long)r);

        /* High-IL file */
        SetLastError(0);
        CHECK(!SetFileSecurityW(f_hi, DACL_SECURITY_INFORMATION, &sd_fa) && GetLastError() == ERROR_ACCESS_DENIED,
              "il[%d] SetFileSecurityW(f_hi, DACL) must fail 5", i);
        r = SetNamedSecurityInfoW(f_hi, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, sacl_lw);
        CHECK(r == ERROR_ACCESS_DENIED, "il[%d] SetNamedSecurityInfoW(f_hi, LABEL)=%lu", i, (unsigned long)r);

        /* Low-IL file with WRITE_DAC: Low-IL succeeds, Untrusted-IL denied */
        if (i == 0) {
            CHECK(SetFileSecurityW(f_low, DACL_SECURITY_INFORMATION, &sd_fa), "Low-IL SetFileSecurityW(f_low, DACL)");
            CHECK(SetNamedSecurityInfoW(f_low, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl_fa, NULL) == ERROR_SUCCESS,
                  "Low-IL SetNamedSecurityInfoW(f_low, DACL)");
            /* Low-IL file whose DACL + OWNER_RIGHTS denies WRITE_DAC: denied */
            SetLastError(0);
            CHECK(!SetFileSecurityW(f_low_ro, DACL_SECURITY_INFORMATION, &sd_fa) && GetLastError() == ERROR_ACCESS_DENIED,
                  "Low-IL SetFileSecurityW(f_low_ro, DACL) must fail 5");
            r = SetNamedSecurityInfoW(f_low_ro, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl_fa, NULL);
            CHECK(r == ERROR_ACCESS_DENIED, "Low-IL SetNamedSecurityInfoW(f_low_ro, DACL)=%lu", (unsigned long)r);
            /* Low-IL CAN read DACL of f_low_ro (FR grants READ_CONTROL) */
            BYTE buf[512]; DWORD need = 0;
            CHECK(GetFileSecurityW(f_low_ro, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need),
                  "Low-IL GetFileSecurityW(f_low_ro, DACL)");
        } else {
            SetLastError(0);
            CHECK(!SetFileSecurityW(f_low, DACL_SECURITY_INFORMATION, &sd_fa) && GetLastError() == ERROR_ACCESS_DENIED,
                  "Untrusted-IL SetFileSecurityW(f_low, DACL) must fail 5");
        }

        RevertToSelf();
        CloseHandle(tok);
    }

    /* Verify f_hi label was NOT lowered by Low/Untrusted-IL */
    CHECK(get_sddl_eq(f_hi, LABEL_SECURITY_INFORMATION, "S:(ML;;NW;;;HI)"), "f_hi label untouched");

    /* 2. Medium-IL cannot modify High-IL file */
    {
        HANDLE mtok = NULL;
        CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &mtok), "dup med");
        if (mtok) {
            TOKEN_MANDATORY_LABEL tml = { { g_il_med, SE_GROUP_INTEGRITY } };
            CHECK(SetTokenInformation(mtok, TokenIntegrityLevel, &tml, sizeof tml), "set med il");
            CHECK(ImpersonateLoggedOnUser(mtok), "imp med");
            SetLastError(0);
            CHECK(!SetFileSecurityW(f_hi, DACL_SECURITY_INFORMATION, &sd_fa) && GetLastError() == ERROR_ACCESS_DENIED,
                  "Med-IL SetFileSecurityW(f_hi, DACL) must fail 5");
            DWORD r = SetNamedSecurityInfoA(f_hi_a, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, sacl_lw);
            CHECK(r == ERROR_ACCESS_DENIED, "Med-IL SetNamedSecurityInfoA(f_hi, LABEL)=%lu", (unsigned long)r);
            RevertToSelf();
            CloseHandle(mtok);
        }
    }

    /* 3. Restricted and WRITE_RESTRICTED tokens */
    {
        SID_AND_ATTRIBUTES rs = { g_restricted, 0 };
        HANDLE rtok = NULL, wtok = NULL;
        if (CreateRestrictedToken(ptok, 0, 0, NULL, 0, NULL, 1, &rs, &rtok)) {
            HANDLE imp = NULL;
            if (DuplicateTokenEx(rtok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp)) {
                CHECK(ImpersonateLoggedOnUser(imp), "imp restricted");
                BYTE buf[512]; DWORD need = 0; PSECURITY_DESCRIPTOR psd = NULL;
                SetLastError(0);
                CHECK(!GetFileSecurityW(f_def, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetLastError() == ERROR_ACCESS_DENIED,
                      "Restricted GetFileSecurityW(f_def) must fail 5");
                CHECK(GetNamedSecurityInfoW(f_def, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &psd) == ERROR_ACCESS_DENIED,
                      "Restricted GetNamedSecurityInfoW(f_def) must fail 5");
                SetLastError(0);
                CHECK(!SetFileSecurityW(f_def, DACL_SECURITY_INFORMATION, &sd_fa) && GetLastError() == ERROR_ACCESS_DENIED,
                      "Restricted SetFileSecurityW(f_def) must fail 5");
                CHECK(SetNamedSecurityInfoW(f_def, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl_fa, NULL) == ERROR_ACCESS_DENIED,
                      "Restricted SetNamedSecurityInfoW(f_def) must fail 5");
                RevertToSelf();
                CloseHandle(imp);
            }
            CloseHandle(rtok);
        }
        if (CreateRestrictedToken(ptok, 0x8 /* WRITE_RESTRICTED */, 0, NULL, 0, NULL, 1, &rs, &wtok)) {
            HANDLE imp = NULL;
            if (DuplicateTokenEx(wtok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp)) {
                CHECK(ImpersonateLoggedOnUser(imp), "imp write_restricted");
                BYTE buf[512]; DWORD need = 0;
                CHECK(GetFileSecurityW(f_def, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need),
                      "WRITE_RESTRICTED GetFileSecurityW(f_def) allowed");
                SetLastError(0);
                CHECK(!SetFileSecurityW(f_def, DACL_SECURITY_INFORMATION, &sd_fa) && GetLastError() == ERROR_ACCESS_DENIED,
                      "WRITE_RESTRICTED SetFileSecurityW(f_def) must fail 5");
                CHECK(SetNamedSecurityInfoW(f_def, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl_fa, NULL) == ERROR_ACCESS_DENIED,
                      "WRITE_RESTRICTED SetNamedSecurityInfoW(f_def) must fail 5");
                RevertToSelf();
                CloseHandle(imp);
            }
            CloseHandle(wtok);
        }
    }

    /* 4. AppContainer token */
    if (pNtCreateLowBoxToken) {
        PSID pkg_sid = NULL;
        CHECK(ConvertStringSidToSidA("S-1-15-2-111-222-333-444-555-666-777", &pkg_sid), "pkg sid");
        if (pkg_sid) {
            HANDLE ac_tok = NULL;
            TT_OBJECT_ATTRIBUTES oa = { sizeof oa, NULL, NULL, 0, NULL, NULL };
            LONG st = pNtCreateLowBoxToken(&ac_tok, ptok, TOKEN_ALL_ACCESS, &oa, pkg_sid, 0, NULL, 0, NULL);
            CHECK(st == 0 && ac_tok != NULL, "NtCreateLowBoxToken st=0x%lx", (unsigned long)st);
            if (st == 0 && ac_tok) {
                WCHAR f_ac_ro[MAX_PATH], f_ac_rw[MAX_PATH], f_ac_hi[MAX_PATH];
                wsprintfW(f_ac_ro, L"%sf_ac_ro.txt", g_dir);
                wsprintfW(f_ac_rw, L"%sf_ac_rw.txt", g_dir);
                wsprintfW(f_ac_hi, L"%sf_ac_hi.txt", g_dir);
                CHECK(make_file(f_ac_ro) && make_file(f_ac_rw) && make_file(f_ac_hi), "ac files");
                CHECK(set_sddl(f_ac_ro, DACL_SECURITY_INFORMATION, "D:P(A;;FR;;;AC)(A;;FA;;;BA)"), "ac_ro dacl");
                CHECK(set_sddl(f_ac_rw, DACL_SECURITY_INFORMATION, "D:P(A;;FA;;;AC)(A;;FA;;;BA)"), "ac_rw dacl");
                CHECK(set_sddl(f_ac_hi, DACL_SECURITY_INFORMATION, "D:P(A;;FA;;;AC)(A;;FA;;;BA)"), "ac_hi dacl");
                CHECK(set_label_il(f_ac_hi, g_il_high), "ac_hi label");

                HANDLE imp = NULL;
                if (DuplicateTokenEx(ac_tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp)) {
                    CHECK(ImpersonateLoggedOnUser(imp), "imp ac");
                    BYTE buf[512]; DWORD need = 0; PSECURITY_DESCRIPTOR psd = NULL;
                    /* Normal file: both Get and Set denied */
                    SetLastError(0);
                    CHECK(!GetFileSecurityW(f_def, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetLastError() == ERROR_ACCESS_DENIED,
                          "AC GetFileSecurityW(f_def) denied");
                    CHECK(GetNamedSecurityInfoW(f_def, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &psd) == ERROR_ACCESS_DENIED,
                          "AC GetNamedSecurityInfoW(f_def) denied");
                    SetLastError(0);
                    CHECK(!SetFileSecurityW(f_def, DACL_SECURITY_INFORMATION, &sd_fa) && GetLastError() == ERROR_ACCESS_DENIED,
                          "AC SetFileSecurityW(f_def) denied");
                    CHECK(SetNamedSecurityInfoW(f_def, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl_fa, NULL) == ERROR_ACCESS_DENIED,
                          "AC SetNamedSecurityInfoW(f_def) denied");
                    /* AC FR file: Get allowed, Set denied */
                    CHECK(GetFileSecurityW(f_ac_ro, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need),
                          "AC GetFileSecurityW(f_ac_ro) allowed");
                    SetLastError(0);
                    CHECK(!SetFileSecurityW(f_ac_ro, DACL_SECURITY_INFORMATION, &sd_fa) && GetLastError() == ERROR_ACCESS_DENIED,
                          "AC SetFileSecurityW(f_ac_ro) denied");
                    /* AC FA + Medium: Set allowed */
                    CHECK(SetFileSecurityW(f_ac_rw, DACL_SECURITY_INFORMATION, &sd_fa),
                          "AC SetFileSecurityW(f_ac_rw) allowed");
                    /* AC FA + High-IL: Set denied by MIC */
                    SetLastError(0);
                    CHECK(!SetFileSecurityW(f_ac_hi, DACL_SECURITY_INFORMATION, &sd_fa) && GetLastError() == ERROR_ACCESS_DENIED,
                          "AC SetFileSecurityW(f_ac_hi) denied by High IL");
                    RevertToSelf();
                    CloseHandle(imp);
                }
                CloseHandle(ac_tok);
                DeleteFileW(f_ac_ro); DeleteFileW(f_ac_rw); DeleteFileW(f_ac_hi);
            }
            LocalFree(pkg_sid);
        }
    }

    /* 5. Locked DACL (SY only + OWNER_RIGHTS mask 0) + privileges (SeSecurity, SeBackup, SeTakeOwnership, SeRestore) */
    {
        CHECK(set_sddl(f_locked, DACL_SECURITY_INFORMATION, "D:P(A;;FA;;;SY)(A;;0;;;OW)"), "lock f_locked");
        set_priv(ptok, L"SeSecurityPrivilege", FALSE);
        set_priv(ptok, L"SeBackupPrivilege", FALSE);
        set_priv(ptok, L"SeTakeOwnershipPrivilege", FALSE);
        set_priv(ptok, L"SeRestorePrivilege", FALSE);

        BYTE buf[512]; DWORD need = 0; PSECURITY_DESCRIPTOR psd = NULL;
        SetLastError(0);
        CHECK(!GetFileSecurityW(f_locked, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetLastError() == ERROR_ACCESS_DENIED,
              "locked GetFileSecurityW(DACL) must fail 5");
        CHECK(GetNamedSecurityInfoW(f_locked, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &psd) == ERROR_ACCESS_DENIED,
              "locked GetNamedSecurityInfoW(DACL) must fail 5");
        SetLastError(0);
        CHECK(!SetFileSecurityW(f_locked, DACL_SECURITY_INFORMATION, &sd_fa) && GetLastError() == ERROR_ACCESS_DENIED,
              "locked SetFileSecurityW(DACL) must fail 5");
        CHECK(SetNamedSecurityInfoW(f_locked, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl_fa, NULL) == ERROR_ACCESS_DENIED,
              "locked SetNamedSecurityInfoW(DACL) must fail 5");

        /* SACL without SeSecurityPrivilege -> ERROR_PRIVILEGE_NOT_HELD (1314) */
        SetLastError(0);
        CHECK(!GetFileSecurityW(f_locked, SACL_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
              "locked GetFileSecurityW(SACL) -> 1314");
        SetLastError(0);
        CHECK(!SetFileSecurityW(f_locked, SACL_SECURITY_INFORMATION, &sd_fa) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
              "locked SetFileSecurityW(SACL) -> 1314");
        CHECK(GetNamedSecurityInfoW(f_locked, SE_FILE_OBJECT, SACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &psd) == ERROR_PRIVILEGE_NOT_HELD,
              "locked GetNamedSecurityInfoW(SACL) -> 1314");
        CHECK(SetNamedSecurityInfoW(f_locked, SE_FILE_OBJECT, SACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL) == ERROR_PRIVILEGE_NOT_HELD,
              "locked SetNamedSecurityInfoW(SACL) -> 1314");

        /* SeBackupPrivilege enables Get* */
        if (set_priv(ptok, L"SeBackupPrivilege", TRUE)) {
            CHECK(GetFileSecurityW(f_locked, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need),
                  "SeBackupPrivilege GetFileSecurityW(DACL)");
            psd = NULL;
            CHECK(GetNamedSecurityInfoW(f_locked, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &psd) == ERROR_SUCCESS && psd,
                  "SeBackupPrivilege GetNamedSecurityInfoW(DACL)");
            if (psd) LocalFree(psd);
            set_priv(ptok, L"SeBackupPrivilege", FALSE);
        }

        /* SeTakeOwnershipPrivilege enables OWNER_SECURITY_INFORMATION (WRITE_OWNER), NOT DACL (WRITE_DAC) */
        PSID ba_sid = NULL;
        CHECK(ConvertStringSidToSidA("BA", &ba_sid), "BA sid");
        if (ba_sid && set_priv(ptok, L"SeTakeOwnershipPrivilege", TRUE)) {
            SECURITY_DESCRIPTOR sd_own;
            InitializeSecurityDescriptor(&sd_own, SECURITY_DESCRIPTOR_REVISION);
            SetSecurityDescriptorOwner(&sd_own, ba_sid, FALSE);
            CHECK(SetFileSecurityW(f_locked, OWNER_SECURITY_INFORMATION, &sd_own),
                  "SeTakeOwnershipPrivilege SetFileSecurityW(OWNER)");
            CHECK(SetNamedSecurityInfoW(f_locked, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, ba_sid, NULL, NULL, NULL) == ERROR_SUCCESS,
                  "SeTakeOwnershipPrivilege SetNamedSecurityInfoW(OWNER)");
            SetLastError(0);
            CHECK(!SetFileSecurityW(f_locked, DACL_SECURITY_INFORMATION, &sd_fa) && GetLastError() == ERROR_ACCESS_DENIED,
                  "SeTakeOwnershipPrivilege must NOT bypass WRITE_DAC");
            set_priv(ptok, L"SeTakeOwnershipPrivilege", FALSE);
        }
        if (ba_sid) LocalFree(ba_sid);

        /* SeRestorePrivilege enables Set*(DACL) to unlock the file */
        if (set_priv(ptok, L"SeRestorePrivilege", TRUE)) {
            CHECK(SetFileSecurityW(f_locked, DACL_SECURITY_INFORMATION, &sd_fa),
                  "SeRestorePrivilege SetFileSecurityW(DACL)");
            set_priv(ptok, L"SeRestorePrivilege", FALSE);
        }
    }

    CloseHandle(ptok);
    DeleteFileW(f_def); DeleteFileW(f_hi); DeleteFileW(f_low); DeleteFileW(f_low_ro); DeleteFileW(f_locked);
}

static void test_sni01_verbatim_and_symlink(void)
{
    WCHAR sub[MAX_PATH], target[MAX_PATH], linkp[MAX_PATH], verb[MAX_PATH + 32];
    wsprintfW(sub, L"%ssub", g_dir);
    wsprintfW(target, L"%starget.txt", g_dir);
    wsprintfW(linkp, L"%ssymlink.txt", g_dir);
    CreateDirectoryW(sub, NULL);
    CHECK(make_file(target), "make target");
    CHECK(set_sddl(target, DACL_SECURITY_INFORMATION, "D:P(A;;FR;;;WD)(A;;FA;;;BA)"), "target dacl");

    SECURITY_DESCRIPTOR sd_fa;
    BYTE acl_fa_buf[64];
    PACL acl_fa = NULL;
    build_sd_everyone_fa(&sd_fa, acl_fa_buf, &acl_fa);

    /* 1. Verbatim '\\?\' with '..' must be rejected with ERROR_INVALID_NAME (123) */
    wsprintfW(verb, L"\\\\?\\%ssub\\..\\target.txt", g_dir);
    BYTE buf[512]; DWORD need = 0; PSECURITY_DESCRIPTOR psd = NULL;
    SetLastError(0);
    CHECK(!GetFileSecurityW(verb, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetLastError() == ERROR_INVALID_NAME,
          "verbatim .. GetFileSecurityW err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!SetFileSecurityW(verb, DACL_SECURITY_INFORMATION, &sd_fa) && GetLastError() == ERROR_INVALID_NAME,
          "verbatim .. SetFileSecurityW err=%lu", (unsigned long)GetLastError());
    CHECK(GetNamedSecurityInfoW(verb, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &psd) == ERROR_INVALID_NAME,
          "verbatim .. GetNamedSecurityInfoW");
    CHECK(SetNamedSecurityInfoW(verb, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl_fa, NULL) == ERROR_INVALID_NAME,
          "verbatim .. SetNamedSecurityInfoW");

    /* 2. Symlink must not be followed to overwrite target SD */
    DeleteFileW(linkp);
    if (CreateSymbolicLinkW(linkp, target, 0)) {
        SetLastError(0);
        CHECK(!SetFileSecurityW(linkp, DACL_SECURITY_INFORMATION, &sd_fa), "SetFileSecurityW(symlink) must fail");
        CHECK(SetNamedSecurityInfoW(linkp, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl_fa, NULL) != ERROR_SUCCESS,
              "SetNamedSecurityInfoW(symlink) must fail");
        CHECK(get_sddl_eq(target, DACL_SECURITY_INFORMATION, "D:P(A;;FR;;;WD)(A;;FA;;;BA)"),
              "target SD unchanged after symlink Set*");
        DeleteFileW(linkp);
    }

    DeleteFileW(target);
    RemoveDirectoryW(sub);
}

static void test_sni11_probes_and_no_clobber(void)
{
    WCHAR f[MAX_PATH];
    wsprintfW(f, L"%sprobe.txt", g_dir);
    CHECK(make_file(f), "make probe file");

    BYTE *na = g_na_base + 4096;

    /* 1. SetNamedSecurityInfoW/A with PAGE_NOACCESS name, SID, ACL */
    DWORD r = SetNamedSecurityInfoW((LPWSTR)na, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL);
    CHECK(r == ERROR_INVALID_PARAMETER, "SetNamedSecurityInfoW(NOACCESS name)=%lu", (unsigned long)r);
    r = SetNamedSecurityInfoA((LPSTR)na, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL);
    CHECK(r == ERROR_INVALID_PARAMETER, "SetNamedSecurityInfoA(NOACCESS name)=%lu", (unsigned long)r);

    r = SetNamedSecurityInfoW(f, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, na, NULL, NULL, NULL);
    CHECK(r == ERROR_INVALID_PARAMETER, "SetNamedSecurityInfoW(NOACCESS owner)=%lu", (unsigned long)r);
    r = SetNamedSecurityInfoW(f, SE_FILE_OBJECT, GROUP_SECURITY_INFORMATION, NULL, na, NULL, NULL);
    CHECK(r == ERROR_INVALID_PARAMETER, "SetNamedSecurityInfoW(NOACCESS group)=%lu", (unsigned long)r);
    r = SetNamedSecurityInfoW(f, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, (PACL)na, NULL);
    CHECK(r == ERROR_INVALID_PARAMETER, "SetNamedSecurityInfoW(NOACCESS dacl)=%lu", (unsigned long)r);
    r = SetNamedSecurityInfoW(f, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, (PACL)na);
    CHECK(r == ERROR_INVALID_PARAMETER, "SetNamedSecurityInfoW(NOACCESS sacl)=%lu", (unsigned long)r);

    /* Half-mapped SID & ACL straddling RW->NOACCESS boundary */
    BYTE *half_sid = na - 8;
    half_sid[0] = 1; half_sid[1] = 2; /* claims 16 bytes, only 8 readable */
    r = SetNamedSecurityInfoW(f, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, half_sid, NULL, NULL, NULL);
    CHECK(r == ERROR_INVALID_PARAMETER, "SetNamedSecurityInfoW(half_sid)=%lu", (unsigned long)r);
    BYTE *half_acl = na - 8;
    ACL *ha = (ACL *)half_acl;
    ha->AclRevision = 2; ha->Sbz1 = 0; ha->AclSize = 32; ha->AceCount = 1; ha->Sbz2 = 0;
    r = SetNamedSecurityInfoW(f, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, ha, NULL);
    CHECK(r == ERROR_INVALID_PARAMETER, "SetNamedSecurityInfoW(half_acl)=%lu", (unsigned long)r);

    /* 2. SetSecurityInfo with PAGE_NOACCESS / half-mapped SID & ACL */
    HANDLE h = CreateFileW(f, READ_CONTROL | WRITE_DAC | WRITE_OWNER, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open probe file");
    if (h != INVALID_HANDLE_VALUE) {
        r = SetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, half_sid, NULL, NULL, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "SetSecurityInfo(half_sid)=%lu", (unsigned long)r);
        r = SetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, ha, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "SetSecurityInfo(half_acl)=%lu", (unsigned long)r);

        /* 3. RW->RO zero partial clobber on GetNamedSecurityInfo / GetSecurityInfo / GetFileSecurity / NtQuerySecurityObject */
        PACL sentinel_acl = (PACL)(uintptr_t)0x5A5A5A5A;
        PACL out_dacl = sentinel_acl;
        r = GetNamedSecurityInfoW(f, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &out_dacl, NULL, (PSECURITY_DESCRIPTOR *)g_ro_page);
        CHECK(r == ERROR_NOACCESS && out_dacl == sentinel_acl,
              "GetNamedSecurityInfoW RW+RO: r=%lu out_dacl=%p", (unsigned long)r, (void *)out_dacl);

        out_dacl = sentinel_acl;
        r = GetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &out_dacl, NULL, (PSECURITY_DESCRIPTOR *)g_ro_page);
        CHECK(r == ERROR_NOACCESS && out_dacl == sentinel_acl,
              "GetSecurityInfo RW+RO: r=%lu out_dacl=%p", (unsigned long)r, (void *)out_dacl);

        DWORD need = 0x12345678u;
        SetLastError(0);
        CHECK(!GetFileSecurityW(f, DACL_SECURITY_INFORMATION, g_ro_page, 4096, &need) &&
              GetLastError() == ERROR_NOACCESS && need == 0x12345678u,
              "GetFileSecurityW RW need + RO buf: gle=%lu need=0x%lx", (unsigned long)GetLastError(), (unsigned long)need);

        if (pNtQuerySecurityObject) {
            ULONG nt_need = 0x87654321u;
            LONG st = pNtQuerySecurityObject(h, DACL_SECURITY_INFORMATION, g_ro_page, 4096, &nt_need);
            CHECK(st == (LONG)0xC0000005 && nt_need == 0x87654321u,
                  "NtQuerySecurityObject RW need + RO buf: st=0x%lx need=0x%lx", (unsigned long)st, (unsigned long)nt_need);
        }
        CloseHandle(h);
    }

    /* 4. RO output pointers on RtlDeleteSecurityObject, DestroyPrivateObjectSecurity, FileEncryptionStatusW */
    if (pRtlDeleteSecurityObject) {
        LONG st = pRtlDeleteSecurityObject((PSECURITY_DESCRIPTOR *)g_ro_page);
        CHECK(st == (LONG)0xC0000005, "RtlDeleteSecurityObject(RO)=0x%lx", (unsigned long)st);
    }
    SetLastError(0);
    CHECK(!DestroyPrivateObjectSecurity((PSECURITY_DESCRIPTOR *)g_ro_page) && GetLastError() == ERROR_NOACCESS,
          "DestroyPrivateObjectSecurity(RO) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!FileEncryptionStatusW(f, (LPDWORD)g_ro_page) && GetLastError() == ERROR_NOACCESS,
          "FileEncryptionStatusW(RO) gle=%lu", (unsigned long)GetLastError());

    DeleteFileW(f);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtQuerySecurityObject = (pNtQuerySecurityObject_t)(void *)GetProcAddress(nt, "NtQuerySecurityObject");
    pRtlDeleteSecurityObject = (pRtlDeleteSecurityObject_t)(void *)GetProcAddress(nt, "RtlDeleteSecurityObject");
    pNtCreateLowBoxToken = (pNtCreateLowBoxToken_t)(void *)GetProcAddress(nt, "NtCreateLowBoxToken");

    g_na_base = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    DWORD oldp = 0;
    CHECK(g_na_base && g_ro_page && VirtualProtect(g_na_base + 4096, 4096, PAGE_NOACCESS, &oldp), "guard pages");

    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(g_dir, L"%sh43_sni01_%lu\\", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_dir, NULL);
    WideCharToMultiByte(CP_ACP, 0, g_dir, -1, g_dir_a, sizeof g_dir_a, NULL, NULL);

    test_sni01_il_and_dacl();
    test_sni01_verbatim_and_symlink();
    test_sni11_probes_and_no_clobber();

    RemoveDirectoryW(g_dir);
    if (g_na_base) VirtualFree(g_na_base, 0, MEM_RELEASE);
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);

    printf(g_fails ? "TEST_H43_P0_SECOBJ_SNI01_1440 FAILED: %d\n" : "TEST_H43_P0_SECOBJ_SNI01_1440 OK\n", g_fails);
    return g_fails != 0;
}
