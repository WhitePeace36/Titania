/* Regression test for w1440-h18-sec-vm-p1:
 *  - src/security.cpp: remove artificial 65536 caps in NtFilterToken
 *    (SidsToDisable / PrivilegesToDelete), overflow-safe probing & fallible
 *    allocation (no throwing std::vector under -fno-exceptions).
 *  - src/kernel32_p3_ext.cpp: remove artificial 65536 cap & throwing vector in
 *    I_ScRegisterDeviceNotification, remove 32768 cap & throwing vector in
 *    FindFirstVolumeMountPointA, remove tiny probe caps in
 *    SetConsoleInputExeNameW/A, OpenConsoleW, CheckNameLegalDOS8Dot3W/A.
 *  - Sanity checks confirming already-landed H18E-8 (atomic OBJ_INHERIT in
 *    NtOpenProcessTokenEx) and H10K-13-SIB (finite mailslot timeout cap).
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS            ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION   ((NTSTATUS)0xC0000005L)
#endif
#define OBJ_INHERIT               0x00000002UL

typedef NTSTATUS (WINAPI *pNtFilterToken)(
    HANDLE ExistingTokenHandle, ULONG Flags,
    const void *SidsToDisable, const void *PrivilegesToDelete,
    const void *RestrictedSids, PHANDLE NewTokenHandle);

typedef NTSTATUS (WINAPI *pNtOpenProcessTokenEx)(
    HANDLE ProcessHandle, ACCESS_MASK DesiredAccess,
    ULONG HandleAttributes, PHANDLE TokenHandle);

typedef void * (WINAPI *pI_ScRegisterDeviceNotification)(
    HANDLE recipient, void *filter, DWORD flags);
typedef BOOL (WINAPI *pI_ScUnregisterDeviceNotification)(void *handle);

typedef BOOL (WINAPI *pSetConsoleInputExeNameW)(LPCWSTR);
typedef HANDLE (WINAPI *pOpenConsoleW)(LPCWSTR, DWORD, BOOL, DWORD);
typedef BOOL (WINAPI *pCheckNameLegalDOS8Dot3W)(LPCWSTR, LPSTR, DWORD, PBOOL, PBOOL);

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void test_nt_filter_token_uncapped(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtFilterToken fn = (pNtFilterToken)GetProcAddress(ntdll, "NtFilterToken");
    CHECK(fn != NULL, "NtFilterToken export missing");
    if (!fn) return;

    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &tok),
          "OpenProcessToken failed err=%lu", GetLastError());
    if (!tok) return;

    /* Valid SID: Everyone (S-1-1-0) */
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID,
                                   0, 0, 0, 0, 0, 0, 0, &world_sid),
          "AllocateAndInitializeSid failed");
    if (!world_sid) { CloseHandle(tok); return; }

    /* 1. SidsToDisable with GroupCount = 65537 (> old 65536 artificial cap) */
    const DWORD big_n = 65537;
    size_t tg_sz = offsetof(TOKEN_GROUPS, Groups) + (size_t)big_n * sizeof(SID_AND_ATTRIBUTES);
    TOKEN_GROUPS *tg = (TOKEN_GROUPS *)VirtualAlloc(NULL, tg_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(tg != NULL, "VirtualAlloc TOKEN_GROUPS failed");
    if (tg) {
        tg->GroupCount = big_n;
        for (DWORD i = 0; i < big_n; i++) {
            tg->Groups[i].Sid = world_sid;
            tg->Groups[i].Attributes = 0;
        }
        HANDLE out = NULL;
        NTSTATUS st = fn(tok, 0, tg, NULL, NULL, &out);
        CHECK(st == STATUS_SUCCESS && out != NULL,
              "NtFilterToken(>65536 SidsToDisable) st=0x%08lx out=%p", (unsigned long)st, out);
        if (out) {
            BYTE has_res = 0;
            DWORD ret_len = 0;
            CHECK(GetTokenInformation(out, TokenHasRestrictions, &has_res, sizeof(has_res), &ret_len) && has_res == 1,
                  "filtered token TokenHasRestrictions=%u err=%lu", (unsigned)has_res, GetLastError());
            CloseHandle(out);
        }
        VirtualFree(tg, 0, MEM_RELEASE);
    }

    /* 2. PrivilegesToDelete with PrivilegeCount = 65537 (> old 65536 artificial cap) */
    size_t tp_sz = offsetof(TOKEN_PRIVILEGES, Privileges) + (size_t)big_n * sizeof(LUID_AND_ATTRIBUTES);
    TOKEN_PRIVILEGES *tp = (TOKEN_PRIVILEGES *)VirtualAlloc(NULL, tp_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(tp != NULL, "VirtualAlloc TOKEN_PRIVILEGES failed");
    if (tp) {
        tp->PrivilegeCount = big_n;
        for (DWORD i = 0; i < big_n; i++) {
            tp->Privileges[i].Luid.LowPart = 20; /* SeDebugPrivilege */
            tp->Privileges[i].Luid.HighPart = 0;
            tp->Privileges[i].Attributes = 0;
        }
        HANDLE out = NULL;
        NTSTATUS st = fn(tok, 0, NULL, tp, NULL, &out);
        CHECK(st == STATUS_SUCCESS && out != NULL,
              "NtFilterToken(>65536 PrivilegesToDelete) st=0x%08lx out=%p", (unsigned long)st, out);
        if (out) CloseHandle(out);
        VirtualFree(tp, 0, MEM_RELEASE);
    }

    /* 3. Overflowing / huge unmapped counts MUST return STATUS_ACCESS_VIOLATION (never overflow or abort) */
    {
        TOKEN_GROUPS bad_tg;
        memset(&bad_tg, 0, sizeof(bad_tg));
        bad_tg.GroupCount = 0x20000001u; /* overflows 32-bit size_t*8 on i386, unmapped on x64 */
        HANDLE out = NULL;
        NTSTATUS st = fn(tok, 0, &bad_tg, NULL, NULL, &out);
        CHECK(st == STATUS_ACCESS_VIOLATION && out == NULL,
              "NtFilterToken(overflow GroupCount) expected C0000005 got 0x%08lx", (unsigned long)st);

        TOKEN_PRIVILEGES bad_tp;
        memset(&bad_tp, 0, sizeof(bad_tp));
        bad_tp.PrivilegeCount = 0x15555556u; /* overflows 32-bit 4+count*12 on i386, unmapped on x64 */
        st = fn(tok, 0, NULL, &bad_tp, NULL, &out);
        CHECK(st == STATUS_ACCESS_VIOLATION && out == NULL,
              "NtFilterToken(overflow PrivilegeCount) expected C0000005 got 0x%08lx", (unsigned long)st);
    }

    FreeSid(world_sid);
    CloseHandle(tok);
}

static void test_sechost_devnotify_uncapped(void)
{
    HMODULE sh = LoadLibraryA("sechost.dll");
    CHECK(sh != NULL, "LoadLibrary(sechost.dll) failed err=%lu", GetLastError());
    if (!sh) return;

    pI_ScRegisterDeviceNotification pReg =
        (pI_ScRegisterDeviceNotification)GetProcAddress(sh, "I_ScRegisterDeviceNotification");
    pI_ScUnregisterDeviceNotification pUnreg =
        (pI_ScUnregisterDeviceNotification)GetProcAddress(sh, "I_ScUnregisterDeviceNotification");
    CHECK(pReg && pUnreg, "I_Sc*DeviceNotification exports missing");
    if (!pReg || !pUnreg) { FreeLibrary(sh); return; }

    /* 1. Valid 70000-byte DEV_BROADCAST_HDR (> old 65536 artificial cap) */
    const DWORD big_sz = 70000;
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc big filter failed");
    if (buf) {
        DWORD *hdr = (DWORD *)buf;
        hdr[0] = big_sz; /* dbch_size */
        hdr[1] = 5;      /* DBT_DEVTYP_DEVICEINTERFACE */
        hdr[2] = 0;
        SetLastError(0);
        void *h = pReg((HANDLE)(ULONG_PTR)1, buf, 0);
        CHECK(h != NULL, "I_ScRegisterDeviceNotification(70000B) failed err=%lu", GetLastError());
        if (h) CHECK(pUnreg(h), "I_ScUnregisterDeviceNotification failed err=%lu", GetLastError());
        VirtualFree(buf, 0, MEM_RELEASE);
    }

    /* 2. Truncated filter hitting PAGE_NOACCESS guard page fails cleanly with ERROR_INVALID_PARAMETER */
    BYTE *guarded = (BYTE *)VirtualAlloc(NULL, 0x20000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (guarded) {
        DWORD oldp = 0;
        VirtualProtect(guarded + 0x10000, 0x10000, PAGE_NOACCESS, &oldp);
        DWORD *hdr = (DWORD *)guarded;
        hdr[0] = 0x14000; /* spans into guard page */
        hdr[1] = 5;
        hdr[2] = 0;
        SetLastError(0);
        void *h = pReg((HANDLE)(ULONG_PTR)1, guarded, 0);
        CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "I_ScRegisterDeviceNotification(guarded) expected INVALID_PARAMETER got h=%p err=%lu",
              h, GetLastError());
        VirtualFree(guarded, 0, MEM_RELEASE);
    }

    FreeLibrary(sh);
}

static void test_k32_probe_caps_removed(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pSetConsoleInputExeNameW pSetExe = (pSetConsoleInputExeNameW)GetProcAddress(k32, "SetConsoleInputExeNameW");
    pOpenConsoleW pOpenCon = (pOpenConsoleW)GetProcAddress(k32, "OpenConsoleW");
    pCheckNameLegalDOS8Dot3W pCheck83 = (pCheckNameLegalDOS8Dot3W)GetProcAddress(k32, "CheckNameLegalDOS8Dot3W");

    /* 1. SetConsoleInputExeNameW with 300-char valid string -> ERROR_INVALID_PARAMETER (not ERROR_NOACCESS) */
    if (pSetExe) {
        WCHAR long_exe[301];
        for (int i = 0; i < 300; i++) long_exe[i] = L'a';
        long_exe[300] = 0;
        SetLastError(0);
        BOOL ok = pSetExe(long_exe);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetConsoleInputExeNameW(300) ok=%d err=%lu (want INVALID_PARAMETER)", ok, GetLastError());
    }

    /* 2. OpenConsoleW with 300-char valid string -> ERROR_FILE_NOT_FOUND (not ERROR_NOACCESS) */
    if (pOpenCon) {
        WCHAR long_con[301];
        for (int i = 0; i < 300; i++) long_con[i] = L'X';
        long_con[300] = 0;
        SetLastError(0);
        HANDLE h = pOpenCon(long_con, GENERIC_READ, FALSE, OPEN_EXISTING);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
              "OpenConsoleW(300) h=%p err=%lu (want FILE_NOT_FOUND)", h, GetLastError());
    }

    /* 3. CheckNameLegalDOS8Dot3W with 1500-char valid string -> TRUE + is_legal=FALSE (not ERROR_NOACCESS) */
    if (pCheck83) {
        WCHAR long_name[1501];
        for (int i = 0; i < 1500; i++) long_name[i] = L'A';
        long_name[1500] = 0;
        BOOL spaces = TRUE, legal = TRUE;
        SetLastError(0);
        BOOL ok = pCheck83(long_name, NULL, 0, &spaces, &legal);
        CHECK(ok && !legal,
              "CheckNameLegalDOS8Dot3W(1500) ok=%d legal=%d err=%lu", ok, legal, GetLastError());
    }

    /* 4. SetVolumeLabelW/A with 65/257-char label -> ERROR_LABEL_TOO_LONG (not ERROR_NOACCESS) */
    {
        WCHAR long_lbl_w[66];
        for (int i = 0; i < 65; i++) long_lbl_w[i] = L'L';
        long_lbl_w[65] = 0;
        SetLastError(0);
        BOOL ok = SetVolumeLabelW(L"C:\\", long_lbl_w);
        CHECK(!ok && GetLastError() == ERROR_LABEL_TOO_LONG,
              "SetVolumeLabelW(65) ok=%d err=%lu (want ERROR_LABEL_TOO_LONG=154)", ok, GetLastError());

        char long_lbl_a[258];
        memset(long_lbl_a, 'L', 257);
        long_lbl_a[257] = 0;
        SetLastError(0);
        ok = SetVolumeLabelA("C:\\", long_lbl_a);
        CHECK(!ok && GetLastError() == ERROR_LABEL_TOO_LONG,
              "SetVolumeLabelA(257) ok=%d err=%lu (want ERROR_LABEL_TOO_LONG=154)", ok, GetLastError());
    }

    /* 5. FindFirstVolumeMountPointA with large out_len (> 32768) exercises unified zero-wcap path */
    {
        const DWORD big_len = 70000;
        char *buf = (char *)VirtualAlloc(NULL, big_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(buf != NULL, "VirtualAlloc mount buf failed");
        if (buf) {
            SetLastError(0);
            HANDLE h = FindFirstVolumeMountPointA("C:\\", buf, big_len);
            if (h != INVALID_HANDLE_VALUE) {
                FindVolumeMountPointClose(h);
            } else {
                DWORD e = GetLastError();
                CHECK(e == ERROR_NO_MORE_FILES || e == ERROR_ACCESS_DENIED,
                      "FindFirstVolumeMountPointA(70000) unexpected err=%lu", e);
            }
            VirtualFree(buf, 0, MEM_RELEASE);
        }
    }
}

static void test_already_fixed_sanity(void)
{
    /* H18E-8 sanity: NtOpenProcessTokenEx sets HANDLE_FLAG_INHERIT atomically */
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtOpenProcessTokenEx pOpenTok = (pNtOpenProcessTokenEx)GetProcAddress(ntdll, "NtOpenProcessTokenEx");
    CHECK(pOpenTok != NULL, "NtOpenProcessTokenEx missing");
    if (pOpenTok) {
        HANDLE h = NULL;
        NTSTATUS st = pOpenTok((HANDLE)(LONG_PTR)-1, TOKEN_QUERY, OBJ_INHERIT, &h);
        DWORD flags = 0;
        CHECK(st == STATUS_SUCCESS && h != NULL && GetHandleInformation(h, &flags) && (flags & HANDLE_FLAG_INHERIT),
              "NtOpenProcessTokenEx(OBJ_INHERIT) st=0x%08lx flags=0x%lx", (unsigned long)st, flags);
        if (h) CloseHandle(h);
    }

    /* H10K-13-SIB sanity: finite mailslot timeout 0xFFFFFFFE does not become INFINITE */
    HANDLE ms = CreateMailslotW(L"\\\\.\\mailslot\\tt_h18_secvmp1_sanity", 0, 0xFFFFFFFEu, NULL);
    CHECK(ms != INVALID_HANDLE_VALUE, "CreateMailslotW failed err=%lu", GetLastError());
    if (ms != INVALID_HANDLE_VALUE) {
        DWORD to = 0;
        CHECK(GetMailslotInfo(ms, NULL, NULL, NULL, &to) && to == 0xFFFFFFFEu,
              "GetMailslotInfo timeout=0x%lx (want 0xFFFFFFFE)", to);
        CloseHandle(ms);
    }
}

int main(void)
{
    test_nt_filter_token_uncapped();
    test_sechost_devnotify_uncapped();
    test_k32_probe_caps_removed();
    test_already_fixed_sanity();
    if (g_fail) {
        fprintf(stderr, "TEST_H18_SECVMP1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H18_SECVMP1_1440 OK\n");
    return 0;
}
