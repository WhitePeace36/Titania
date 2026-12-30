/* Regression test for H47-UNI-04 & H46-SEC-06 remaining:
 * 1. H47-UNI-04: Suspended child impersonation tokens > 8 KiB (removing TT_TOKEN_BLOB_MAX = 8192 cap)
 *    via dynamic spawn memfd tail; verifies SetThreadToken with >20 KiB and >32 KiB default DACLs,
 *    clearing with NULL and replacing before ResumeThread, and child adoption via OpenThreadToken.
 * 2. H46-SEC-06: tt_probe_unicode_string fault-safe out-of-line tt_probe_peek_copy + fallible resize:
 *    embedded NUL preservation, PAGE_GUARD -> STATUS_GUARD_PAGE_VIOLATION (consumed on 2nd call),
 *    unmapped/NOACCESS -> STATUS_ACCESS_VIOLATION, odd Length tail-byte fault, NULL/zero Length,
 *    and concurrent VirtualProtect TOCTOU stress without host SIGSEGV. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_;

typedef LONG (WINAPI *NtQueryLicenseValue_t)(UNICODE_STRING_ *name, ULONG *type, void *data, ULONG len, ULONG *ret);

static int g_fail;
#define CHECK(c, ...) do { DWORD e_ = GetLastError(); if (!(c)) { g_fail++; printf("FAIL line %d (err=%lu): ", __LINE__, (unsigned long)e_); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#define SMALL_EXPECTED_ACES 601u
#define SMALL_FINAL_MASK    0x00120089u
#define LARGE_EXPECTED_ACES 901u
#define LARGE_FINAL_MASK    0x0012019Fu

static ACL *build_large_dacl(DWORD n_strangers, DWORD final_mask, DWORD *out_bytes)
{
    /* Each stranger ACE with 5 sub-authorities is 36 bytes; final Everyone ACE is 20 bytes. */
    DWORD sz = 8u + 36u * n_strangers + 20u;
    if (sz > 65532u) return NULL;
    ACL *acl = (ACL *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz);
    if (!acl) return NULL;
    SID_IDENTIFIER_AUTHORITY nt = { SECURITY_NT_AUTHORITY };
    SID_IDENTIFIER_AUTHORITY world = { SECURITY_WORLD_SID_AUTHORITY };
    PSID stranger = NULL, everyone = NULL;
    if (!AllocateAndInitializeSid(&nt, 5, 21, 11, 22, 33, 44, 0, 0, 0, &stranger) ||
        !AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone)) {
        if (stranger) FreeSid(stranger);
        if (everyone) FreeSid(everyone);
        HeapFree(GetProcessHeap(), 0, acl);
        return NULL;
    }
    BOOL ok = InitializeAcl(acl, sz, ACL_REVISION);
    for (DWORD i = 0; ok && i < n_strangers; i++)
        ok = AddAccessAllowedAce(acl, ACL_REVISION, 0x00100001u | (i & 0xFFu), stranger);
    if (ok)
        ok = AddAccessAllowedAce(acl, ACL_REVISION, final_mask, everyone);
    FreeSid(stranger);
    FreeSid(everyone);
    if (!ok) {
        HeapFree(GetProcessHeap(), 0, acl);
        return NULL;
    }
    if (out_bytes) *out_bytes = sz;
    return acl;
}

static int run_child(DWORD exp_aces, DWORD exp_mask, DWORD min_bytes)
{
    HANDLE hTok = NULL;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &hTok)) {
        printf("CHILD FAIL: OpenThreadToken err=%lu\n", (unsigned long)GetLastError());
        return 10;
    }
    DWORD need = 0;
    GetTokenInformation(hTok, TokenDefaultDacl, NULL, 0, &need);
    if (need < min_bytes) {
        printf("CHILD FAIL: TokenDefaultDacl size=%lu (< %lu)\n", (unsigned long)need, (unsigned long)min_bytes);
        CloseHandle(hTok);
        return 11;
    }
    BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, need);
    if (!buf) { CloseHandle(hTok); return 12; }
    DWORD got = 0;
    if (!GetTokenInformation(hTok, TokenDefaultDacl, buf, need, &got)) {
        printf("CHILD FAIL: GetTokenInformation err=%lu\n", (unsigned long)GetLastError());
        HeapFree(GetProcessHeap(), 0, buf);
        CloseHandle(hTok);
        return 13;
    }
    TOKEN_DEFAULT_DACL *td = (TOKEN_DEFAULT_DACL *)buf;
    if (!td->DefaultDacl) {
        printf("CHILD FAIL: DefaultDacl is NULL\n");
        HeapFree(GetProcessHeap(), 0, buf);
        CloseHandle(hTok);
        return 14;
    }
    if (td->DefaultDacl->AceCount != exp_aces || td->DefaultDacl->AclSize < min_bytes) {
        printf("CHILD FAIL: AceCount=%u (exp %lu) AclSize=%u (min %lu)\n",
               (unsigned)td->DefaultDacl->AceCount, (unsigned long)exp_aces,
               (unsigned)td->DefaultDacl->AclSize, (unsigned long)min_bytes);
        HeapFree(GetProcessHeap(), 0, buf);
        CloseHandle(hTok);
        return 15;
    }
    ACCESS_ALLOWED_ACE *last_ace = NULL;
    if (!GetAce(td->DefaultDacl, exp_aces - 1u, (LPVOID *)&last_ace) || !last_ace ||
        last_ace->Mask != exp_mask) {
        printf("CHILD FAIL: last ACE mask=%#lx (exp %#lx)\n",
               (unsigned long)(last_ace ? last_ace->Mask : 0), (unsigned long)exp_mask);
        HeapFree(GetProcessHeap(), 0, buf);
        CloseHandle(hTok);
        return 16;
    }
    HeapFree(GetProcessHeap(), 0, buf);
    CloseHandle(hTok);
    return 0;
}

static void test_large_suspended_imp_token(void)
{
    HANDLE hProcTok = NULL, hImp1 = NULL, hImp2 = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &hProcTok), "OpenProcessToken");
    if (!hProcTok) return;
    CHECK(DuplicateTokenEx(hProcTok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &hImp1), "DuplicateTokenEx #1");
    CHECK(DuplicateTokenEx(hProcTok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &hImp2), "DuplicateTokenEx #2");
    CloseHandle(hProcTok);
    if (!hImp1 || !hImp2) {
        if (hImp1) CloseHandle(hImp1);
        if (hImp2) CloseHandle(hImp2);
        return;
    }

    /* Token #1: ~21.6 KiB DACL (> 8 KiB TT_TOKEN_BLOB_MAX). */
    DWORD dacl1_sz = 0, dacl2_sz = 0;
    ACL *dacl1 = build_large_dacl(SMALL_EXPECTED_ACES - 1u, SMALL_FINAL_MASK, &dacl1_sz);
    /* Token #2: ~32.4 KiB DACL (900 stranger ACEs + 1 Everyone ACE = 901 ACEs). */
    ACL *dacl2 = build_large_dacl(LARGE_EXPECTED_ACES - 1u, LARGE_FINAL_MASK, &dacl2_sz);
    CHECK(dacl1 && dacl1_sz > 20000u, "build_large_dacl #1 (%lu)", (unsigned long)dacl1_sz);
    CHECK(dacl2 && dacl2_sz > 32000u, "build_large_dacl #2 (%lu)", (unsigned long)dacl2_sz);
    if (dacl1 && dacl2) {
        TOKEN_DEFAULT_DACL td1 = { dacl1 };
        TOKEN_DEFAULT_DACL td2 = { dacl2 };
        CHECK(SetTokenInformation(hImp1, TokenDefaultDacl, &td1, sizeof(td1)), "SetTokenInformation #1");
        CHECK(SetTokenInformation(hImp2, TokenDefaultDacl, &td2, sizeof(td2)), "SetTokenInformation #2");

        WCHAR exe[MAX_PATH];
        DWORD elen = GetModuleFileNameW(NULL, exe, MAX_PATH);
        CHECK(elen > 0 && elen < MAX_PATH, "GetModuleFileNameW");

        /* Child A: direct shrink (>32 KiB -> >20 KiB) exercises ftruncate(end) shrink path. */
        {
            WCHAR cmd[MAX_PATH + 64];
            _snwprintf(cmd, MAX_PATH + 64, L"\"%ls\" --child %u %x %u",
                       exe, (unsigned)SMALL_EXPECTED_ACES, (unsigned)SMALL_FINAL_MASK, 20000u);
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            ZeroMemory(&si, sizeof(si));
            ZeroMemory(&pi, sizeof(pi));
            si.cb = sizeof(si);
            BOOL created = CreateProcessW(exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
            CHECK(created, "CreateProcessW CREATE_SUSPENDED (shrink)");
            if (created) {
                CHECK(SetThreadToken(&pi.hThread, hImp2), "SetThreadToken >32 KiB");
                CHECK(SetThreadToken(&pi.hThread, hImp1), "SetThreadToken shrink >32 KiB -> >20 KiB");
                CHECK(ResumeThread(pi.hThread) != (DWORD)-1, "ResumeThread (shrink)");
                CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "WaitForSingleObject child (shrink)");
                DWORD code = 999;
                CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0, "shrink child exit code=%lu", (unsigned long)code);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }

        /* Child B: grow + NULL clear (ftruncate to sh->size) + regrow (>20 KiB -> NULL -> >32 KiB). */
        {
            WCHAR cmd[MAX_PATH + 64];
            _snwprintf(cmd, MAX_PATH + 64, L"\"%ls\" --child %u %x %u",
                       exe, (unsigned)LARGE_EXPECTED_ACES, (unsigned)LARGE_FINAL_MASK, 32000u);
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            ZeroMemory(&si, sizeof(si));
            ZeroMemory(&pi, sizeof(pi));
            si.cb = sizeof(si);
            BOOL created = CreateProcessW(exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
            CHECK(created, "CreateProcessW CREATE_SUSPENDED (clear+grow)");
            if (created) {
                CHECK(SetThreadToken(&pi.hThread, hImp1), "SetThreadToken >20 KiB");
                CHECK(SetThreadToken(&pi.hThread, NULL), "SetThreadToken NULL clear");
                CHECK(SetThreadToken(&pi.hThread, hImp2), "SetThreadToken >32 KiB");
                CHECK(ResumeThread(pi.hThread) != (DWORD)-1, "ResumeThread (clear+grow)");
                CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "WaitForSingleObject child (clear+grow)");
                DWORD code = 999;
                CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0, "clear+grow child exit code=%lu", (unsigned long)code);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }
    if (dacl1) HeapFree(GetProcessHeap(), 0, dacl1);
    if (dacl2) HeapFree(GetProcessHeap(), 0, dacl2);
    CloseHandle(hImp1);
    CloseHandle(hImp2);
}

typedef struct {
    void *page;
    volatile LONG stop;
} race_ctx;

static DWORD WINAPI protect_racer(LPVOID arg)
{
    race_ctx *rc = (race_ctx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&rc->stop, 0, 0)) {
        VirtualProtect(rc->page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(rc->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(rc->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_probe_unicode_string(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    NtQueryLicenseValue_t pNtQLV = (NtQueryLicenseValue_t)(void *)GetProcAddress(ntdll, "NtQueryLicenseValue");
    CHECK(pNtQLV != NULL, "GetProcAddress(NtQueryLicenseValue)");
    if (!pNtQLV) return;

    ULONG ty = 0, val = 0, ret = 0;

    /* 1. Baseline valid key matches. */
    static const WCHAR ok_key[] = L"Kernel-MUI-Number-Allowed";
    UNICODE_STRING_ us;
    us.Length = (USHORT)(25u * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(26u * sizeof(WCHAR));
    us.Buffer = (PWSTR)ok_key;
    LONG st = pNtQLV(&us, &ty, &val, sizeof(val), &ret);
    CHECK(st == 0 && val == 1000u, "baseline NtQueryLicenseValue st=%#lx val=%lu", (unsigned long)st, (unsigned long)val);

    /* 2. Embedded NUL MUST NOT be truncated: "Kernel-MUI-Number-Allowed\0X" (27 WCHARs) != 25-char key. */
    WCHAR emb_key[28];
    memcpy(emb_key, ok_key, 25u * sizeof(WCHAR));
    emb_key[25] = 0;
    emb_key[26] = L'X';
    emb_key[27] = 0;
    us.Length = (USHORT)(27u * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(28u * sizeof(WCHAR));
    us.Buffer = emb_key;
    st = pNtQLV(&us, &ty, &val, sizeof(val), &ret);
    CHECK(st == (LONG)0xC0000034u /* STATUS_OBJECT_NAME_NOT_FOUND */,
          "embedded-NUL UNICODE_STRING must not truncate (st=%#lx)", (unsigned long)st);

    /* 3. Zero Length with NULL Buffer is valid empty UNICODE_STRING -> STATUS_INVALID_PARAMETER (not AV). */
    us.Length = 0;
    us.MaximumLength = 0;
    us.Buffer = NULL;
    st = pNtQLV(&us, &ty, &val, sizeof(val), &ret);
    CHECK(st == (LONG)0xC000000Du /* STATUS_INVALID_PARAMETER */, "zero-len NULL buf st=%#lx", (unsigned long)st);

    /* 4. Non-zero Length with NULL Buffer -> STATUS_ACCESS_VIOLATION. */
    us.Length = 4;
    us.MaximumLength = 4;
    us.Buffer = NULL;
    st = pNtQLV(&us, &ty, &val, sizeof(val), &ret);
    CHECK(st == (LONG)0xC0000005u /* STATUS_ACCESS_VIOLATION */, "non-zero NULL buf st=%#lx", (unsigned long)st);

    /* 5. Two-page region for PAGE_GUARD, PAGE_NOACCESS, odd-length tail, and TOCTOU race. */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 8192");
    if (!pages) return;
    DWORD oldp = 0;

    /* 5a. UNICODE_STRING struct itself on a PAGE_GUARD page -> STATUS_GUARD_PAGE_VIOLATION, consumed on 2nd call. */
    UNICODE_STRING_ *guard_us = (UNICODE_STRING_ *)pages;
    guard_us->Length = (USHORT)(25u * sizeof(WCHAR));
    guard_us->MaximumLength = (USHORT)(26u * sizeof(WCHAR));
    guard_us->Buffer = (PWSTR)(pages + 4096);
    memcpy(pages + 4096, ok_key, 26u * sizeof(WCHAR));
    CHECK(VirtualProtect(pages, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect struct PAGE_GUARD");
    st = pNtQLV(guard_us, &ty, &val, sizeof(val), &ret);
    CHECK(st == (LONG)0x80000001u /* STATUS_GUARD_PAGE_VIOLATION */, "struct PAGE_GUARD st=%#lx", (unsigned long)st);
    val = 0;
    st = pNtQLV(guard_us, &ty, &val, sizeof(val), &ret);
    CHECK(st == 0 && val == 1000u, "after struct PAGE_GUARD consumed st=%#lx val=%lu", (unsigned long)st, (unsigned long)val);

    /* 5b. Buffer straddling RW page 0 into PAGE_GUARD page 1 -> STATUS_GUARD_PAGE_VIOLATION, consumed on 2nd call. */
    WCHAR *straddle = (WCHAR *)(pages + 4096 - 10); /* 5 WCHARs on page 0, 20 WCHARs on page 1 */
    memcpy(straddle, ok_key, 25u * sizeof(WCHAR));
    us.Length = (USHORT)(25u * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(25u * sizeof(WCHAR));
    us.Buffer = straddle;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect buf PAGE_GUARD");
    st = pNtQLV(&us, &ty, &val, sizeof(val), &ret);
    CHECK(st == (LONG)0x80000001u /* STATUS_GUARD_PAGE_VIOLATION */, "buf straddle PAGE_GUARD st=%#lx", (unsigned long)st);
    val = 0;
    st = pNtQLV(&us, &ty, &val, sizeof(val), &ret);
    CHECK(st == 0 && val == 1000u, "after buf PAGE_GUARD consumed st=%#lx val=%lu", (unsigned long)st, (unsigned long)val);

    /* 5c. Buffer straddling RW page 0 into PAGE_NOACCESS page 1 -> STATUS_ACCESS_VIOLATION. */
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect buf PAGE_NOACCESS");
    st = pNtQLV(&us, &ty, &val, sizeof(val), &ret);
    CHECK(st == (LONG)0xC0000005u /* STATUS_ACCESS_VIOLATION */, "buf straddle PAGE_NOACCESS st=%#lx", (unsigned long)st);

    /* 5d. Odd Length (3 bytes): bytes 0..1 on RW page 0, trailing odd byte 2 on PAGE_NOACCESS / PAGE_GUARD page 1. */
    us.Length = 3;
    us.MaximumLength = 4;
    us.Buffer = (PWSTR)(pages + 4096 - 2);
    st = pNtQLV(&us, &ty, &val, sizeof(val), &ret);
    CHECK(st == (LONG)0xC0000005u /* STATUS_ACCESS_VIOLATION */, "odd-len tail PAGE_NOACCESS st=%#lx", (unsigned long)st);
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect odd-len PAGE_GUARD");
    st = pNtQLV(&us, &ty, &val, sizeof(val), &ret);
    CHECK(st == (LONG)0x80000001u /* STATUS_GUARD_PAGE_VIOLATION */, "odd-len tail PAGE_GUARD st=%#lx", (unsigned long)st);

    /* 5e. Concurrent VirtualProtect TOCTOU stress on Buffer while NtQueryLicenseValue reads it. */
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READWRITE, &oldp), "restore RW for race");
    memcpy(pages + 4096, ok_key, 26u * sizeof(WCHAR));
    us.Length = (USHORT)(25u * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(26u * sizeof(WCHAR));
    us.Buffer = (PWSTR)(pages + 4096);
    race_ctx rc = { pages + 4096, 0 };
    HANDLE th = CreateThread(NULL, 0, protect_racer, &rc, 0, NULL);
    CHECK(th != NULL, "CreateThread protect_racer");
    if (th) {
        int saw_ok = 0, saw_av = 0;
        for (int i = 0; i < 4000; i++) {
            st = pNtQLV(&us, &ty, &val, sizeof(val), &ret);
            if (st == 0) saw_ok++;
            else if (st == (LONG)0xC0000005u) saw_av++;
            else CHECK(0, "unexpected race st=%#lx", (unsigned long)st);
        }
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(saw_ok > 0 || saw_av > 0, "race ran (%d ok, %d av)", saw_ok, saw_av);
    }

    VirtualFree(pages, 0, MEM_RELEASE);
}

int main(int argc, char **argv)
{
    if (argc > 4 && strcmp(argv[1], "--child") == 0)
        return run_child((DWORD)strtoul(argv[2], NULL, 10),
                         (DWORD)strtoul(argv[3], NULL, 16),
                         (DWORD)strtoul(argv[4], NULL, 10));
    test_large_suspended_imp_token();
    test_probe_unicode_string();
    if (g_fail) {
        printf("TEST_H47_P1_HDR_UNI4_S6_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H47_P1_HDR_UNI4_S6_1440 OK\n");
    return 0;
}
