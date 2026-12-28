/*
 * Wave 990: Deep Audit #12 Part 2 — Security / ACL / Token / SD P0/P1 Hardening.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS;
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005L)
#endif

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

static BYTE *alloc_tail_guard(size_t *page_sz_out)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    size_t ps = si.dwPageSize ? (size_t)si.dwPageSize : 4096u;
    if (page_sz_out) *page_sz_out = ps;
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 2 * ps, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD oldp = 0;
    if (!VirtualProtect(p + ps, ps, PAGE_NOACCESS, &oldp)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

static void test_aclapi_hardening(void)
{
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL, users_sid = NULL, admins_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0,0,0,0,0,0,0, &world_sid), "world sid");
    CHECK(AllocateAndInitializeSid(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_USERS, 0,0,0,0,0,0, &users_sid), "users sid");
    CHECK(AllocateAndInitializeSid(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0,0,0,0,0,0, &admins_sid), "admins sid");

    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    BYTE *unmapped = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro != NULL && unmapped != NULL, "alloc ro/unmapped");

    /* 1a. GetExplicitEntriesFromAclW/A: zero AceSize (no hang), SubAuthorityCount=255, bad pointers */
    {
        ULONG cnt = 99;
        PEXPLICIT_ACCESS_W entries = (PEXPLICIT_ACCESS_W)(uintptr_t)0x1234;
        CHECK(GetExplicitEntriesFromAclW(NULL, (PULONG)ro, &entries) == ERROR_INVALID_PARAMETER, "GetExplicit ro count");
        CHECK(GetExplicitEntriesFromAclW(NULL, &cnt, (PEXPLICIT_ACCESS_W *)ro) == ERROR_INVALID_PARAMETER, "GetExplicit ro out");
        CHECK(GetExplicitEntriesFromAclW((PACL)unmapped, &cnt, &entries) == ERROR_INVALID_ACL, "GetExplicit unmapped acl");

        BYTE bad_zero[64];
        memset(bad_zero, 0, sizeof(bad_zero));
        PACL a_zero = (PACL)bad_zero;
        a_zero->AclRevision = ACL_REVISION;
        a_zero->AclSize = sizeof(bad_zero);
        a_zero->AceCount = 1;
        /* ACE header at offset 8 has AceSize == 0 */
        CHECK(GetExplicitEntriesFromAclW(a_zero, &cnt, &entries) == ERROR_INVALID_ACL && cnt == 0 && entries == NULL,
              "GetExplicit zero AceSize");
        CHECK(GetExplicitEntriesFromAclA(a_zero, &cnt, (PEXPLICIT_ACCESS_A *)&entries) == ERROR_INVALID_ACL,
              "GetExplicitA zero AceSize");

        BYTE bad_sid_acl[64];
        memset(bad_sid_acl, 0, sizeof(bad_sid_acl));
        PACL a_sid = (PACL)bad_sid_acl;
        a_sid->AclRevision = ACL_REVISION;
        a_sid->AclSize = 32;
        a_sid->AceCount = 1;
        bad_sid_acl[8] = ACCESS_ALLOWED_ACE_TYPE;
        bad_sid_acl[9] = 0;
        *(WORD *)(bad_sid_acl + 10) = 24;
        *(DWORD *)(bad_sid_acl + 12) = GENERIC_READ;
        bad_sid_acl[16] = 1;    /* SID Revision */
        bad_sid_acl[17] = 255;  /* SubAuthorityCount = 255 -> OOB if unvalidated */
        CHECK(GetExplicitEntriesFromAclW(a_sid, &cnt, &entries) == ERROR_INVALID_ACL, "GetExplicit SubAuth=255");
    }

    /* 1b. SetEntriesInAclW: Object ACE verbatim preservation + revoke + >64KB overflow */
    {
        /* Build an ACL_REVISION_DS ACL containing an ACCESS_ALLOWED_OBJECT_ACE (type 5) with both GUIDs */
        BYTE obj_acl_buf[128];
        memset(obj_acl_buf, 0, sizeof(obj_acl_buf));
        DWORD wlen = GetLengthSid(world_sid);
        WORD ace_len = (WORD)(12u + 32u + wlen); /* header(4)+mask(4)+flags(4)+2*GUID(32)+SID */
        PACL obj_acl = (PACL)obj_acl_buf;
        obj_acl->AclRevision = ACL_REVISION_DS;
        obj_acl->AclSize = (WORD)(sizeof(ACL) + ace_len);
        obj_acl->AceCount = 1;
        BYTE *ace = obj_acl_buf + sizeof(ACL);
        ace[0] = ACCESS_ALLOWED_OBJECT_ACE_TYPE; /* 5 */
        ace[1] = 0;
        *(WORD *)(ace + 2) = ace_len;
        *(DWORD *)(ace + 4) = 0x00000100u;
        *(DWORD *)(ace + 8) = ACE_OBJECT_TYPE_PRESENT | ACE_INHERITED_OBJECT_TYPE_PRESENT; /* 3 */
        for (int i = 0; i < 16; i++) {
            ace[12 + i] = (BYTE)(0x10 + i);
            ace[28 + i] = (BYTE)(0xA0 + i);
        }
        memcpy(ace + 44, world_sid, wlen);
        CHECK(IsValidAcl(obj_acl), "crafted Object ACE ACL valid");

        EXPLICIT_ACCESS_W ea;
        memset(&ea, 0, sizeof(ea));
        ea.grfAccessPermissions = GENERIC_READ;
        ea.grfAccessMode = GRANT_ACCESS;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.ptstrName = (LPWCH)users_sid;
        PACL out_acl = NULL;
        DWORD err = SetEntriesInAclW(1, &ea, obj_acl, &out_acl);
        CHECK(err == ERROR_SUCCESS && out_acl != NULL, "SetEntriesInAclW with Object ACE err=%lu", (unsigned long)err);
        if (out_acl) {
            CHECK(IsValidAcl(out_acl), "merged Object ACE ACL valid");
            CHECK(out_acl->AclRevision == ACL_REVISION_DS && out_acl->AceCount == 2,
                  "merged Object ACE rev=%u count=%u", out_acl->AclRevision, out_acl->AceCount);
            /* Find the preserved Object ACE and compare verbatim bytes */
            int found_obj = 0;
            for (DWORD i = 0; i < out_acl->AceCount; i++) {
                PVOID p = NULL;
                if (GetAce(out_acl, i, &p) && ((BYTE *)p)[0] == ACCESS_ALLOWED_OBJECT_ACE_TYPE) {
                    WORD sz = *(WORD *)((BYTE *)p + 2);
                    if (sz == ace_len && memcmp(p, ace, ace_len) == 0) found_obj = 1;
                }
            }
            CHECK(found_obj, "Object ACE preserved verbatim");

            /* Revoking world_sid drops the Object ACE cleanly */
            EXPLICIT_ACCESS_W rev_ea;
            memset(&rev_ea, 0, sizeof(rev_ea));
            rev_ea.grfAccessMode = REVOKE_ACCESS;
            rev_ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
            rev_ea.Trustee.ptstrName = (LPWCH)world_sid;
            PACL rev_acl = NULL;
            err = SetEntriesInAclW(1, &rev_ea, out_acl, &rev_acl);
            CHECK(err == ERROR_SUCCESS && rev_acl && rev_acl->AceCount == 1, "revoke Object ACE err=%lu cnt=%u",
                  (unsigned long)err, rev_acl ? rev_acl->AceCount : 999);
            if (rev_acl) LocalFree(rev_acl);
            LocalFree(out_acl);
        }

        /* >64 KB ACL overflow must fail with ERROR_ALLOTTED_SPACE_EXCEEDED and NULL output */
        const ULONG big_n = 3000; /* 3000 distinct 16-byte SIDs: 3000 * (8 + 16) = 72000 > 65535 */
        EXPLICIT_ACCESS_W *big_ea = (EXPLICIT_ACCESS_W *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, big_n * sizeof(*big_ea));
        BYTE *big_sids = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, big_n * 16);
        CHECK(big_ea != NULL && big_sids != NULL, "alloc big_ea");
        if (big_ea && big_sids) {
            for (ULONG i = 0; i < big_n; i++) {
                BYTE *sid = big_sids + i * 16;
                sid[0] = 1; sid[1] = 2; sid[7] = 5; /* S-1-5-21-<i> */
                DWORD sa0 = 21, sa1 = i + 1;
                memcpy(sid + 8, &sa0, 4);
                memcpy(sid + 12, &sa1, 4);
                big_ea[i].grfAccessPermissions = GENERIC_READ;
                big_ea[i].grfAccessMode = GRANT_ACCESS;
                big_ea[i].Trustee.TrusteeForm = TRUSTEE_IS_SID;
                big_ea[i].Trustee.ptstrName = (LPWCH)sid;
            }
            PACL ovf_acl = (PACL)(uintptr_t)0xdeadbeef;
            err = SetEntriesInAclW(big_n, big_ea, NULL, &ovf_acl);
            CHECK(err == ERROR_ALLOTTED_SPACE_EXCEEDED && ovf_acl == NULL,
                  "SetEntriesInAclW >64KB err=%lu acl=%p", (unsigned long)err, (void *)ovf_acl);
        }
        if (big_sids) HeapFree(GetProcessHeap(), 0, big_sids);
        if (big_ea) HeapFree(GetProcessHeap(), 0, big_ea);

        /* Bad SID trustee in SetEntriesInAclW/A must fail cleanly */
        EXPLICIT_ACCESS_W bad_ea;
        memset(&bad_ea, 0, sizeof(bad_ea));
        bad_ea.grfAccessPermissions = GENERIC_READ;
        bad_ea.grfAccessMode = GRANT_ACCESS;
        bad_ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        bad_ea.Trustee.ptstrName = (LPWCH)unmapped;
        PACL bad_out = NULL;
        CHECK(SetEntriesInAclW(1, &bad_ea, NULL, &bad_out) == ERROR_NONE_MAPPED && bad_out == NULL, "bad SID ptr W");
        CHECK(SetEntriesInAclA(1, (PEXPLICIT_ACCESS_A)&bad_ea, NULL, &bad_out) == ERROR_NONE_MAPPED && bad_out == NULL, "bad SID ptr A");
    }

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(unmapped, 0, MEM_RELEASE);
    FreeSid(world_sid);
    FreeSid(users_sid);
    FreeSid(admins_sid);
}

static void test_token_lock_no_deadlock(void)
{
    size_t ps = 0;
    BYTE *pg = alloc_tail_guard(&ps);
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    BYTE *unmapped = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(pg != NULL && ro != NULL && unmapped != NULL, "alloc pages");
    if (!pg || !ro || !unmapped) return;

    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_ADJUST_DEFAULT | TOKEN_QUERY, &tok), "OpenProcessToken");
    if (!tok) return;

    /* 2a. AdjustTokenPrivileges with truncated TOKEN_PRIVILEGES at page boundary */
    DWORD *trunc_tp = (DWORD *)(pg + ps - 16);
    trunc_tp[0] = 500; /* claims 500 entries, only 16 bytes readable */
    trunc_tp[1] = 23;  /* SeChangeNotifyPrivilege */
    trunc_tp[2] = 0;
    trunc_tp[3] = SE_PRIVILEGE_ENABLED;
    SetLastError(0);
    CHECK(!AdjustTokenPrivileges(tok, FALSE, (PTOKEN_PRIVILEGES)trunc_tp, 0, NULL, NULL) && GetLastError() == ERROR_NOACCESS,
          "AdjustTokenPrivileges truncated err=%lu", (unsigned long)GetLastError());

    /* Huge PrivilegeCount (32-bit overflow check) */
    DWORD huge_tp[4] = { 0xFFFFFFFFu, 23, 0, SE_PRIVILEGE_ENABLED };
    SetLastError(0);
    CHECK(!AdjustTokenPrivileges(tok, FALSE, (PTOKEN_PRIVILEGES)huge_tp, 0, NULL, NULL) && GetLastError() == ERROR_NOACCESS,
          "AdjustTokenPrivileges huge count err=%lu", (unsigned long)GetLastError());

    /* Unwritable retlen when prev==NULL */
    TOKEN_PRIVILEGES good_tp;
    good_tp.PrivilegeCount = 1;
    good_tp.Privileges[0].Luid.LowPart = 23;
    good_tp.Privileges[0].Luid.HighPart = 0;
    good_tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    SetLastError(0);
    CHECK(!AdjustTokenPrivileges(tok, FALSE, &good_tp, 0, NULL, (PDWORD)ro) && GetLastError() == ERROR_NOACCESS,
          "AdjustTokenPrivileges ro retlen err=%lu", (unsigned long)GetLastError());

    /* Verify token->lock was NOT leaked: subsequent calls must not deadlock */
    DWORD rlen = 0;
    BYTE tbuf[512];
    CHECK(GetTokenInformation(tok, TokenPrivileges, tbuf, sizeof(tbuf), &rlen), "GetTokenInformation after bad Adjust");
    CHECK(AdjustTokenPrivileges(tok, FALSE, &good_tp, 0, NULL, NULL), "good AdjustTokenPrivileges after bad Adjust");

    /* 2b. RtlAdjustPrivilege with unwritable PreviousValue */
    typedef NTSTATUS (NTAPI *fn_RtlAdjustPrivilege)(ULONG, BOOLEAN, BOOLEAN, PBOOLEAN);
    fn_RtlAdjustPrivilege pRtlAdj = (fn_RtlAdjustPrivilege)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlAdjustPrivilege");
    CHECK(pRtlAdj != NULL, "resolve RtlAdjustPrivilege");
    if (pRtlAdj) {
        CHECK(pRtlAdj(23, TRUE, FALSE, (PBOOLEAN)ro) == STATUS_ACCESS_VIOLATION, "RtlAdjustPrivilege ro was");
        CHECK(pRtlAdj(23, TRUE, FALSE, (PBOOLEAN)unmapped) == STATUS_ACCESS_VIOLATION, "RtlAdjustPrivilege unmapped was");
        /* Verify process token lock is NOT deadlocked */
        BOOLEAN was = FALSE;
        CHECK(pRtlAdj(23, TRUE, FALSE, &was) == 0, "RtlAdjustPrivilege after bad was");
    }

    /* 2c. SetTokenInformation with bad/unmapped inner pointers (must not crash or deadlock) */
    {
        TOKEN_DEFAULT_DACL td = { (PACL)unmapped };
        SetLastError(0);
        CHECK(!SetTokenInformation(tok, TokenDefaultDacl, &td, sizeof(td)) && GetLastError() == ERROR_NOACCESS,
              "SetTokenInformation bad DACL err=%lu", (unsigned long)GetLastError());
        TOKEN_PRIMARY_GROUP tpg = { (PSID)unmapped };
        SetLastError(0);
        CHECK(!SetTokenInformation(tok, TokenPrimaryGroup, &tpg, sizeof(tpg)) && GetLastError() == ERROR_NOACCESS,
              "SetTokenInformation bad PrimaryGroup err=%lu", (unsigned long)GetLastError());
        CHECK(GetTokenInformation(tok, TokenPrivileges, tbuf, sizeof(tbuf), &rlen), "GetTokenInformation after bad SetTokenInfo");
    }

    CloseHandle(tok);
    VirtualFree(pg, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(unmapped, 0, MEM_RELEASE);
}

static void test_sd_and_privcheck_hardening(void)
{
    size_t ps = 0;
    BYTE *pg = alloc_tail_guard(&ps);
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    BYTE *unmapped = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(pg != NULL && ro != NULL && unmapped != NULL, "alloc pages");
    if (!pg || !ro || !unmapped) return;

    /* 3a. MakeSelfRelativeSD: bad Owner SID (SubAuth=255), unmapped Owner, bad out len/buf */
    {
        BYTE bad_sid[12] = { 1, 255, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
        SECURITY_DESCRIPTOR abs_sd;
        InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
        abs_sd.Owner = bad_sid;
        BYTE rel[128];
        DWORD rlen = sizeof(rel);
        /* Win11 26100: the owner is copied unvalidated, 8 + 4 * 255 bytes do not fit (sweep 74, e14c7bf8) */
        CHECK(!MakeSelfRelativeSD(&abs_sd, rel, &rlen) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "MakeSelfRelativeSD SubAuth=255 err=%lu", (unsigned long)GetLastError());

        abs_sd.Owner = unmapped;
        rlen = sizeof(rel);
        CHECK(!MakeSelfRelativeSD(&abs_sd, rel, &rlen) && GetLastError() == ERROR_NOACCESS,
              "MakeSelfRelativeSD unmapped Owner err=%lu", (unsigned long)GetLastError());

        InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
        rlen = sizeof(rel);
        CHECK(!MakeSelfRelativeSD(&abs_sd, ro, &rlen) && GetLastError() == ERROR_NOACCESS,
              "MakeSelfRelativeSD ro rel buf err=%lu", (unsigned long)GetLastError());
        CHECK(!MakeSelfRelativeSD(&abs_sd, rel, (PDWORD)ro) && GetLastError() == ERROR_NOACCESS,
              "MakeSelfRelativeSD ro len err=%lu", (unsigned long)GetLastError());
    }

    /* 3b. MakeAbsoluteSD: bogus offsets (overlap, wraparound, unmapped), bad SID SubAuth=255, ro out */
    {
        BYTE bad_rel[64];
        memset(bad_rel, 0, sizeof(bad_rel));
        bad_rel[0] = 1;
        *(WORD *)(bad_rel + 2) = SE_SELF_RELATIVE;
        *(DWORD *)(bad_rel + 4) = 8; /* offset < 20 overlaps header */
        SECURITY_DESCRIPTOR abs_out;
        BYTE d[64], s[64], o[64], g[64];
        DWORD al = sizeof(abs_out), dl = sizeof(d), sl = sizeof(s), ol = sizeof(o), gl = sizeof(g);
        CHECK(!MakeAbsoluteSD(bad_rel, &abs_out, &al, (PACL)d, &dl, (PACL)s, &sl, o, &ol, g, &gl) &&
              GetLastError() == ERROR_BAD_DESCRIPTOR_FORMAT, "MakeAbsoluteSD offset<20 err=%lu", (unsigned long)GetLastError());

        *(DWORD *)(bad_rel + 4) = 0xFFFFFFFCu; /* wraparound offset */
        CHECK(!MakeAbsoluteSD(bad_rel, &abs_out, &al, (PACL)d, &dl, (PACL)s, &sl, o, &ol, g, &gl) &&
              GetLastError() == ERROR_NOACCESS, "MakeAbsoluteSD wrap offset err=%lu", (unsigned long)GetLastError());

        *(DWORD *)(bad_rel + 4) = 20;
        bad_rel[20] = 1;
        bad_rel[21] = 255; /* SubAuthorityCount = 255 */
        /* Win11 26100: the owner is copied unvalidated, 8 + 4 * 255 bytes do not fit (sweep 74, e14c7bf8) */
        CHECK(!MakeAbsoluteSD(bad_rel, &abs_out, &al, (PACL)d, &dl, (PACL)s, &sl, o, &ol, g, &gl) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER, "MakeAbsoluteSD SubAuth=255 err=%lu", (unsigned long)GetLastError());

        /* Valid minimal self-relative SD into read-only abs buffer */
        memset(bad_rel, 0, sizeof(bad_rel));
        bad_rel[0] = 1;
        *(WORD *)(bad_rel + 2) = SE_SELF_RELATIVE;
        al = sizeof(abs_out); dl = sl = ol = gl = 0;
        CHECK(!MakeAbsoluteSD(bad_rel, (PSECURITY_DESCRIPTOR)ro, &al, NULL, &dl, NULL, &sl, NULL, &ol, NULL, &gl) &&
              GetLastError() == ERROR_NOACCESS, "MakeAbsoluteSD ro abs err=%lu", (unsigned long)GetLastError());
    }

    /* 3c. BuildSecurityDescriptorW/A: bad old SD offsets/SID, and valid 20-byte old SD at page end */
    {
        ULONG sd_sz = 0;
        PSECURITY_DESCRIPTOR new_sd = (PSECURITY_DESCRIPTOR)(uintptr_t)0xdeadbeef;
        BYTE bad_old[64];
        memset(bad_old, 0, sizeof(bad_old));
        bad_old[0] = 1;
        *(WORD *)(bad_old + 2) = SE_SELF_RELATIVE;
        *(DWORD *)(bad_old + 4) = 20;
        bad_old[20] = 1;
        bad_old[21] = 255; /* bad Owner SID */
        CHECK(BuildSecurityDescriptorW(NULL, NULL, 0, NULL, 0, NULL, bad_old, &sd_sz, &new_sd) == ERROR_INVALID_SECURITY_DESCR &&
              new_sd == (PSECURITY_DESCRIPTOR)(uintptr_t)0xdeadbeef, "BuildSDW bad old Owner SID");
        CHECK(BuildSecurityDescriptorA(NULL, NULL, 0, NULL, 0, NULL, bad_old, &sd_sz, &new_sd) == ERROR_INVALID_SECURITY_DESCR,
              "BuildSDA bad old Owner SID");

        *(DWORD *)(bad_old + 4) = 0xFFFFFFFCu; /* wraparound offset */
        CHECK(BuildSecurityDescriptorW(NULL, NULL, 0, NULL, 0, NULL, bad_old, &sd_sz, &new_sd) == ERROR_INVALID_SECURITY_DESCR,
              "BuildSDW wraparound old offset");

        /* Valid 20-byte self-relative SD placed at the exact end of a page before PAGE_NOACCESS */
        BYTE *tail_sd = pg + ps - 20;
        memset(tail_sd, 0, 20);
        tail_sd[0] = 1;
        *(WORD *)(tail_sd + 2) = SE_SELF_RELATIVE;
        PSECURITY_DESCRIPTOR ok_sd = NULL;
        sd_sz = 0;
        CHECK(BuildSecurityDescriptorW(NULL, NULL, 0, NULL, 0, NULL, tail_sd, &sd_sz, &ok_sd) == ERROR_SUCCESS && ok_sd != NULL,
              "BuildSDW 20-byte old SD at page end");
        if (ok_sd) LocalFree(ok_sd);
    }

    /* 3d. PrivilegeCheck: huge PrivilegeCount (32-bit wrap), truncated page, ro set/result */
    {
        HANDLE tok = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok), "OpenProcessToken for PrivilegeCheck");
        if (tok) {
            BOOL res = FALSE;
            DWORD huge_ps[5] = { 0x55555556u, PRIVILEGE_SET_ALL_NECESSARY, 23, 0, 0 };
            SetLastError(0);
            CHECK(!PrivilegeCheck(tok, (PPRIVILEGE_SET)huge_ps, &res) && GetLastError() == ERROR_NOACCESS,
                  "PrivilegeCheck 32-bit wrap count err=%lu", (unsigned long)GetLastError());

            DWORD *trunc_ps = (DWORD *)(pg + ps - 16);
            trunc_ps[0] = 200;
            trunc_ps[1] = 0;
            trunc_ps[2] = 23;
            trunc_ps[3] = 0;
            SetLastError(0);
            CHECK(!PrivilegeCheck(tok, (PPRIVILEGE_SET)trunc_ps, &res) && GetLastError() == ERROR_NOACCESS,
                  "PrivilegeCheck truncated err=%lu", (unsigned long)GetLastError());

            PRIVILEGE_SET valid_ps;
            valid_ps.PrivilegeCount = 1;
            valid_ps.Control = PRIVILEGE_SET_ALL_NECESSARY;
            valid_ps.Privilege[0].Luid.LowPart = 23;
            valid_ps.Privilege[0].Luid.HighPart = 0;
            valid_ps.Privilege[0].Attributes = 0;
            SetLastError(0);
            CHECK(!PrivilegeCheck(tok, (PPRIVILEGE_SET)ro, &res) && GetLastError() == ERROR_NOACCESS,
                  "PrivilegeCheck ro set err=%lu", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(!PrivilegeCheck(tok, &valid_ps, (PBOOL)ro) && GetLastError() == ERROR_NOACCESS,
                  "PrivilegeCheck ro result err=%lu", (unsigned long)GetLastError());

            CHECK(PrivilegeCheck(tok, &valid_ps, &res) && res == TRUE &&
                  (valid_ps.Privilege[0].Attributes & SE_PRIVILEGE_USED_FOR_ACCESS),
                  "PrivilegeCheck valid succeeded");
            CloseHandle(tok);
        }
    }

    VirtualFree(pg, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(unmapped, 0, MEM_RELEASE);
}

int main(void)
{
    test_aclapi_hardening();
    test_token_lock_no_deadlock();
    test_sd_and_privcheck_hardening();
    if (g_fail) {
        printf("WAVE_990 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_990 OK\n");
    return 0;
}
