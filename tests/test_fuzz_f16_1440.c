/*
 * Wave F16 Win11 26100 parity regression tests:
 *   1. MakeSelfRelativeSD / RtlMakeSelfRelativeSD / RtlAbsoluteToSelfRelativeSD /
 *      RtlCopySecurityDescriptor canonical Win11 section order (SACL -> DACL -> Owner -> Group)
 *      and 4-byte alignment padding + full MakeAbsoluteSD round-trip.
 *   2. RtlNormalizeSecurityDescriptor pairwise non-overlap check on self-relative SD parts
 *      (mut_sd_blob s=14 st=8003 + DACL/Owner & SACL/DACL overlaps) and canonical normalization
 *      contract (dedup ALLOW ACEs, strip empty SACL, CheckOnly=TRUE, idempotence, exact FNV-1a).
 *   3. ntmarta AccRewriteSetHandleRights / AccRewriteSetNamedRights SE_DACL_AUTO_INHERIT_REQ
 *      (0x0100) and SE_SACL_AUTO_INHERIT_REQ (0x0200) marking on writable SDs, protected/
 *      unprotected/skip_inherit/NULL-handle/PAGE_READONLY invariants, and AccRewrite -> NormSD
 *      end-to-end Win11 FNV-1a hash parity.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <aclapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static const BYTE kSidWorld[12]       = { 1, 1, 0,0,0,0,0,1,  0,0,0,0 }; /* S-1-1-0 */
static const BYTE kSidOwnerRights[12] = { 1, 1, 0,0,0,0,0,3,  4,0,0,0 }; /* S-1-3-4 */
static const BYTE kSidAuthUsers[12]   = { 1, 1, 0,0,0,0,0,5, 11,0,0,0 }; /* S-1-5-11 */
static const BYTE kSidLowLabel[12]    = { 1, 1, 0,0,0,0,0,16, 0,0x10,0,0 }; /* S-1-16-4096 */

static uint64_t fnv1a_64(const void *p, size_t n)
{
    const uint8_t *b = (const uint8_t *)p;
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)b[i];
        h *= 0x100000001B3ULL;
    }
    return h;
}

static DWORD rd32_le(const BYTE *p)
{
    DWORD v = 0;
    memcpy(&v, p, sizeof v);
    return v;
}

static WORD rd16_le(const BYTE *p)
{
    WORD v = 0;
    memcpy(&v, p, sizeof v);
    return v;
}

static void wr32_le(BYTE *p, DWORD v) { memcpy(p, &v, sizeof v); }
static void wr16_le(BYTE *p, WORD v)  { memcpy(p, &v, sizeof v); }

typedef LONG    (WINAPI *pRtlMakeSelfRelativeSD)(const void *, void *, DWORD *);
typedef LONG    (WINAPI *pRtlAbsToSelfRelSD)(const void *, void *, DWORD *);
typedef LONG    (WINAPI *pRtlCopySD)(const void *, void *);
typedef BOOLEAN (WINAPI *pRtlValidRelSD)(const void *, ULONG, SECURITY_INFORMATION);
typedef BOOLEAN (WINAPI *pRtlNormSD)(PVOID *, ULONG, PVOID *, ULONG *, BOOLEAN);
typedef DWORD   (WINAPI *pAccRewriteSetHandleRights)(HANDLE, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
typedef DWORD   (WINAPI *pAccRewriteGetHandleRights)(HANDLE, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);
typedef DWORD   (WINAPI *pAccRewriteSetNamedRights)(LPWSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, BOOL);

static ULONG build_sample_sd(BYTE *out, ULONG cap, int with_owner_rights, int dup_ace)
{
    BYTE acl_buf[128];
    memset(acl_buf, 0, sizeof acl_buf);
    PACL acl = (PACL)acl_buf;
    if (!InitializeAcl(acl, sizeof acl_buf, ACL_REVISION)) return 0;
    AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, (PSID)(uintptr_t)kSidWorld);
    if (dup_ace)
        AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, (PSID)(uintptr_t)kSidWorld);
    if (with_owner_rights)
        AddAccessAllowedAce(acl, ACL_REVISION, READ_CONTROL, (PSID)(uintptr_t)kSidOwnerRights);

    SECURITY_DESCRIPTOR abs_sd;
    if (!InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION)) return 0;
    SetSecurityDescriptorOwner(&abs_sd, (PSID)(uintptr_t)kSidWorld, FALSE);
    SetSecurityDescriptorGroup(&abs_sd, (PSID)(uintptr_t)kSidAuthUsers, FALSE);
    SetSecurityDescriptorDacl(&abs_sd, TRUE, acl, FALSE);

    memset(out, 0, cap);
    DWORD sz = cap;
    if (!MakeSelfRelativeSD(&abs_sd, out, &sz)) return 0;
    return GetSecurityDescriptorLength(out);
}

/* ===================================================================== 1. Canonical SR SD order */
static void test_canonical_self_relative_order(HMODULE nt)
{
    pRtlMakeSelfRelativeSD fnRtlMakeSR = (pRtlMakeSelfRelativeSD)(void *)GetProcAddress(nt, "RtlMakeSelfRelativeSD");
    pRtlAbsToSelfRelSD     fnRtlAbs2SR = (pRtlAbsToSelfRelSD)(void *)GetProcAddress(nt, "RtlAbsoluteToSelfRelativeSD");
    pRtlCopySD             fnRtlCopySD = (pRtlCopySD)(void *)GetProcAddress(nt, "RtlCopySecurityDescriptor");
    pRtlValidRelSD         fnValidRel  = (pRtlValidRelSD)(void *)GetProcAddress(nt, "RtlValidRelativeSecurityDescriptor");
    CHECK(fnRtlMakeSR && fnRtlAbs2SR && fnRtlCopySD && fnValidRel, "ntdll SD exports present");
    if (!fnRtlMakeSR || !fnRtlAbs2SR || !fnRtlCopySD || !fnValidRel) return;

    /* 1a. Full 4-part SD: SACL -> DACL -> Owner -> Group */
    BYTE sacl_b[64], dacl_b[128];
    memset(sacl_b, 0, sizeof sacl_b);
    memset(dacl_b, 0, sizeof dacl_b);
    CHECK(InitializeAcl((PACL)sacl_b, sizeof sacl_b, ACL_REVISION), "init sacl");
    CHECK(AddAuditAccessAce((PACL)sacl_b, ACL_REVISION, GENERIC_READ, (PSID)(uintptr_t)kSidLowLabel, TRUE, FALSE), "add sacl ace");
    CHECK(InitializeAcl((PACL)dacl_b, sizeof dacl_b, ACL_REVISION), "init dacl");
    CHECK(AddAccessAllowedAce((PACL)dacl_b, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, (PSID)(uintptr_t)kSidWorld), "add dacl ace");

    SECURITY_DESCRIPTOR abs_sd;
    CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION), "init abs_sd");
    CHECK(SetSecurityDescriptorOwner(&abs_sd, (PSID)(uintptr_t)kSidWorld, FALSE), "set owner");
    CHECK(SetSecurityDescriptorGroup(&abs_sd, (PSID)(uintptr_t)kSidAuthUsers, FALSE), "set group");
    CHECK(SetSecurityDescriptorSacl(&abs_sd, TRUE, (PACL)sacl_b, FALSE), "set sacl");
    CHECK(SetSecurityDescriptorDacl(&abs_sd, TRUE, (PACL)dacl_b, FALSE), "set dacl");

    BYTE sr_k32[512], sr_nt1[512], sr_nt2[512], sr_cp[512];
    DWORD len_k32 = sizeof sr_k32, len_nt1 = sizeof sr_nt1, len_nt2 = sizeof sr_nt2;
    memset(sr_k32, 0xCC, sizeof sr_k32);
    memset(sr_nt1, 0xCC, sizeof sr_nt1);
    memset(sr_nt2, 0xCC, sizeof sr_nt2);
    memset(sr_cp,  0xCC, sizeof sr_cp);

    CHECK(MakeSelfRelativeSD(&abs_sd, sr_k32, &len_k32), "MakeSelfRelativeSD 4-part");
    CHECK(fnRtlMakeSR(&abs_sd, sr_nt1, &len_nt1) == 0, "RtlMakeSelfRelativeSD 4-part");
    CHECK(fnRtlAbs2SR(&abs_sd, sr_nt2, &len_nt2) == 0, "RtlAbsoluteToSelfRelativeSD 4-part");
    CHECK(fnRtlCopySD(sr_nt1, sr_cp) == 0, "RtlCopySecurityDescriptor 4-part");

    DWORD expect_len = 20u + sizeof(sacl_b) + sizeof(dacl_b) + 12u + 12u;
    const BYTE *variants[4] = { sr_k32, sr_nt1, sr_nt2, sr_cp };
    const char *vnames[4]   = { "MakeSelfRelativeSD", "RtlMakeSelfRelativeSD", "RtlAbsoluteToSelfRelativeSD", "RtlCopySecurityDescriptor" };
    for (int i = 0; i < 4; i++) {
        const BYTE *b = variants[i];
        DWORD off_o = rd32_le(b + 4);
        DWORD off_g = rd32_le(b + 8);
        DWORD off_s = rd32_le(b + 12);
        DWORD off_d = rd32_le(b + 16);
        DWORD slen  = GetSecurityDescriptorLength((PSECURITY_DESCRIPTOR)(uintptr_t)b);
        CHECK(slen == expect_len, "%s len=%lu expect=%lu", vnames[i], (unsigned long)slen, (unsigned long)expect_len);
        CHECK(off_s == 20u &&
              off_d == 20u + sizeof(sacl_b) &&
              off_o == 20u + sizeof(sacl_b) + sizeof(dacl_b) &&
              off_g == 20u + sizeof(sacl_b) + sizeof(dacl_b) + 12u,
              "%s canonical order S=%lu D=%lu O=%lu G=%lu",
              vnames[i], (unsigned long)off_s, (unsigned long)off_d, (unsigned long)off_o, (unsigned long)off_g);
        CHECK(fnValidRel(b, slen, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                                  DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION),
              "%s RtlValidRelativeSecurityDescriptor", vnames[i]);
    }
    CHECK(memcmp(sr_k32, sr_nt1, expect_len) == 0 && memcmp(sr_nt1, sr_nt2, expect_len) == 0 &&
          memcmp(sr_nt1, sr_cp, expect_len) == 0,
          "all 4 self-relative builders produce identical bytes");

    /* Round-trip back via MakeAbsoluteSD and verify all 4 parts intact */
    SECURITY_DESCRIPTOR rt_abs;
    BYTE rt_d[256], rt_s[256], rt_o[64], rt_g[64];
    DWORD rt_al = sizeof rt_abs, rt_dl = sizeof rt_d, rt_sl = sizeof rt_s, rt_ol = sizeof rt_o, rt_gl = sizeof rt_g;
    CHECK(MakeAbsoluteSD(sr_k32, &rt_abs, &rt_al, (PACL)rt_d, &rt_dl, (PACL)rt_s, &rt_sl, rt_o, &rt_ol, rt_g, &rt_gl),
          "MakeAbsoluteSD round-trip err=%lu", (unsigned long)GetLastError());
    CHECK(EqualSid(rt_o, (PSID)(uintptr_t)kSidWorld) && EqualSid(rt_g, (PSID)(uintptr_t)kSidAuthUsers) &&
          ((PACL)rt_d)->AceCount == 1 && ((PACL)rt_s)->AceCount == 1,
          "MakeAbsoluteSD preserved owner/group/dacl/sacl");

    /* 1b. 3-part SD (no SACL): D=20, O=148, G=160 (exact Win11 p8s1 base_sd layout) */
    BYTE sr3[256];
    ULONG sz3 = build_sample_sd(sr3, sizeof sr3, 1, 1);
    CHECK(sz3 == 172u && rd32_le(sr3 + 12) == 0u && rd32_le(sr3 + 16) == 20u &&
          rd32_le(sr3 + 4) == 148u && rd32_le(sr3 + 8) == 160u,
          "3-part SD layout sz=%lu D=%lu O=%lu G=%lu",
          (unsigned long)sz3, (unsigned long)rd32_le(sr3 + 16),
          (unsigned long)rd32_le(sr3 + 4), (unsigned long)rd32_le(sr3 + 8));

    /* 1c. Unaligned AclSize (10B empty ACL): 4-byte padded so Owner/Group stay 4-byte aligned */
    BYTE unaligned_acl[16];
    memset(unaligned_acl, 0, sizeof unaligned_acl);
    unaligned_acl[0] = 2; /* ACL_REVISION */
    wr16_le(unaligned_acl + 2, 10u); /* non-multiple of 4 */
    SECURITY_DESCRIPTOR abs_un;
    InitializeSecurityDescriptor(&abs_un, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorOwner(&abs_un, (PSID)(uintptr_t)kSidWorld, FALSE);
    SetSecurityDescriptorGroup(&abs_un, (PSID)(uintptr_t)kSidAuthUsers, FALSE);
    SetSecurityDescriptorDacl(&abs_un, TRUE, (PACL)unaligned_acl, FALSE);

    DWORD qlen = 0;
    CHECK(!MakeSelfRelativeSD(&abs_un, NULL, &qlen) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && qlen == 56u,
          "MakeSelfRelativeSD unaligned ACL size query len=%lu (expected 56)", (unsigned long)qlen);
    BYTE sr_un[64];
    memset(sr_un, 0xAA, sizeof sr_un);
    DWORD ulen = sizeof sr_un;
    CHECK(MakeSelfRelativeSD(&abs_un, sr_un, &ulen), "MakeSelfRelativeSD unaligned ACL");
    CHECK(rd32_le(sr_un + 16) == 20u && rd32_le(sr_un + 4) == 32u && rd32_le(sr_un + 8) == 44u,
          "unaligned ACL padded to 4B: D=%lu O=%lu G=%lu",
          (unsigned long)rd32_le(sr_un + 16), (unsigned long)rd32_le(sr_un + 4), (unsigned long)rd32_le(sr_un + 8));
    CHECK(sr_un[30] == 0 && sr_un[31] == 0, "padding bytes zeroed");
    CHECK(fnValidRel(sr_un, 56u, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION),
          "unaligned ACL self-relative SD valid");
}

/* ===================================================================== 2. RtlNormalizeSD overlap */
static void test_normalize_sd_overlap(HMODULE nt)
{
    pRtlValidRelSD fnValidRel = (pRtlValidRelSD)(void *)GetProcAddress(nt, "RtlValidRelativeSecurityDescriptor");
    pRtlNormSD     fnNormSD   = (pRtlNormSD)(void *)GetProcAddress(nt, "RtlNormalizeSecurityDescriptor");
    CHECK(fnValidRel && fnNormSD, "ntdll norm exports present");
    if (!fnValidRel || !fnNormSD) return;

    /* 2a. Exact mut_sd_blob s=14 st=8003 trigger: D=[20,148), O=[148,164) (SubAuth=2), G=[160,172) */
    BYTE ov_sd[256];
    ULONG ov_len = build_sample_sd(ov_sd, sizeof ov_sd, 1, 1);
    CHECK(ov_len == 172u, "base ov_len=%lu", (unsigned long)ov_len);
    ov_sd[148 + 1] = 2; /* Owner SubAuthorityCount 1 -> 2 (len 16: [148, 164) overlaps Group [160, 172)) */

    CHECK(fnValidRel(ov_sd, ov_len, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION) == TRUE,
          "overlapping O/G still passes RtlValidRelativeSecurityDescriptor (Win11 s=14 st=8003)");
    PVOID cur = ov_sd;
    PVOID out_sd = (PVOID)(uintptr_t)0x1234;
    ULONG out_len = 0x5678u;
    CHECK(fnNormSD(&cur, ov_len, NULL, &out_len, TRUE) == FALSE && out_len == 0x5678u,
          "RtlNormalizeSecurityDescriptor CheckOnly=TRUE rejects overlapping O/G");
    out_sd = NULL;
    out_len = 0;
    CHECK(fnNormSD(&cur, ov_len, &out_sd, &out_len, FALSE) == FALSE && out_sd == NULL && out_len == 0u,
          "RtlNormalizeSecurityDescriptor CheckOnly=FALSE rejects overlapping O/G without alloc");

    /* 2b. Overlapping DACL and Owner: D=[20,48), O=[44,56) inside len=56 */
    BYTE ov2[64];
    memset(ov2, 0, sizeof ov2);
    ov2[0] = 1;
    wr16_le(ov2 + 2, 0x8004u); /* SE_SELF_RELATIVE | SE_DACL_PRESENT */
    wr32_le(ov2 + 4, 44u);     /* Owner at 44 (len 12 -> [44, 56)) */
    wr32_le(ov2 + 16, 20u);    /* DACL at 20 (len 28 -> [20, 48)) */
    ov2[20] = 2;               /* ACL_REVISION */
    wr16_le(ov2 + 22, 28u);    /* AclSize = 28 (0 ACEs + 20B tail) */
    memcpy(ov2 + 44, kSidWorld, 12);
    cur = ov2;
    out_len = 0;
    CHECK(fnValidRel(ov2, 56u, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION) == TRUE,
          "overlapping D/O passes RtlValidRelativeSD");
    CHECK(fnNormSD(&cur, 56u, NULL, &out_len, TRUE) == FALSE,
          "RtlNormalizeSD rejects overlapping D/O");

    /* 2c. Overlapping SACL and DACL: S=[20,32), D=[28,56) */
    BYTE ov3[64];
    memset(ov3, 0, sizeof ov3);
    ov3[0] = 1;
    wr16_le(ov3 + 2, 0x8014u); /* SE_SELF_RELATIVE | SE_SACL_PRESENT | SE_DACL_PRESENT */
    wr32_le(ov3 + 12, 20u);    /* SACL at 20 (len 12 -> [20, 32)) */
    wr32_le(ov3 + 16, 28u);    /* DACL at 28 (len 28 -> [28, 56)) */
    ov3[20] = 2; wr16_le(ov3 + 22, 12u); /* empty SACL */
    ov3[28] = 2; wr16_le(ov3 + 30, 28u); /* empty DACL */
    cur = ov3;
    CHECK(fnNormSD(&cur, 56u, NULL, &out_len, TRUE) == FALSE,
          "RtlNormalizeSD rejects overlapping S/D");

    /* 2d. Non-overlapping valid SD normalizes to exact Win11 FNV-1a hash & is idempotent */
    BYTE ok_sd[256];
    ULONG ok_len = build_sample_sd(ok_sd, sizeof ok_sd, 1, 1);
    cur = ok_sd;
    out_sd = NULL;
    out_len = 0;
    CHECK(fnNormSD(&cur, ok_len, &out_sd, &out_len, FALSE) == TRUE && out_sd != NULL && out_len == 92u,
          "valid SD normalizes to 92B (got %lu)", (unsigned long)out_len);
    if (out_sd) {
        uint64_t h = fnv1a_64(out_sd, out_len);
        CHECK(h == 0x3ca70ffbf5caf0ffULL, "normalized 92B hash=%016llx expected=3ca70ffbf5caf0ff",
              (unsigned long long)h);
        PVOID cur2 = out_sd;
        ULONG len2 = 0;
        CHECK(fnNormSD(&cur2, out_len, NULL, &len2, TRUE) == FALSE, "normalized SD is idempotent");
        HeapFree(GetProcessHeap(), 0, out_sd);
    }
}

/* ===================================================================== 3. ntmarta AUTO_INHERIT_REQ */
static void test_ntmarta_auto_inherit_req(HMODULE nt)
{
    HMODULE hm = LoadLibraryW(L"ntmarta.dll");
    CHECK(hm != NULL, "LoadLibraryW(ntmarta.dll)");
    if (!hm) return;

    pAccRewriteSetHandleRights fnSetH = (pAccRewriteSetHandleRights)(void *)GetProcAddress(hm, "AccRewriteSetHandleRights");
    pAccRewriteGetHandleRights fnGetH = (pAccRewriteGetHandleRights)(void *)GetProcAddress(hm, "AccRewriteGetHandleRights");
    pAccRewriteSetNamedRights  fnSetN = (pAccRewriteSetNamedRights)(void *)GetProcAddress(hm, "AccRewriteSetNamedRights");
    pRtlNormSD                 fnNorm = (pRtlNormSD)(void *)GetProcAddress(nt, "RtlNormalizeSecurityDescriptor");
    CHECK(fnSetH && fnGetH && fnSetN && fnNorm, "ntmarta/ntdll exports present");
    if (!fnSetH || !fnGetH || !fnSetN || !fnNorm) { FreeLibrary(hm); return; }

    WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tdir) > 0 && GetTempFileNameW(tdir, L"f16", 0, tfile) > 0, "temp file");
    HANDLE hf = CreateFileW(tfile, GENERIC_READ | GENERIC_WRITE | READ_CONTROL | WRITE_DAC,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open temp file err=%lu", (unsigned long)GetLastError());

    /* 3a. NULL handle returns ERROR_INVALID_HANDLE and leaves sd->Control untouched */
    BYTE sd_null[256];
    ULONG sz_null = build_sample_sd(sd_null, sizeof sd_null, 0, 0);
    CHECK(sz_null == 172u && rd16_le(sd_null + 2) == 0x8004u, "initial ctrl=0x%04x", rd16_le(sd_null + 2));
    CHECK(fnSetH(NULL, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, sd_null) == ERROR_INVALID_HANDLE,
          "NULL handle -> ERROR_INVALID_HANDLE");
    CHECK(rd16_le(sd_null + 2) == 0x8004u, "NULL handle leaves Control untouched (0x%04x)", rd16_le(sd_null + 2));

    if (hf != INVALID_HANDLE_VALUE) {
        /* 3b-file. Win11 26100: SE_FILE_OBJECT rejects self-relative SD with 1338, accepts absolute SD */
        BYTE sd_rel_file[256];
        build_sample_sd(sd_rel_file, sizeof sd_rel_file, 0, 0);
        DWORD err = fnSetH(hf, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, sd_rel_file);
        CHECK(err == ERROR_INVALID_SECURITY_DESCR && rd16_le(sd_rel_file + 2) == 0x8004u,
              "AccRewriteSetHandleRights(file, self-rel) -> 1338, got err=%lu ctrl=0x%04x",
              (unsigned long)err, rd16_le(sd_rel_file + 2));

        SECURITY_DESCRIPTOR abs_file;
        BYTE acl_f[64];
        memset(acl_f, 0, sizeof acl_f);
        InitializeAcl((PACL)acl_f, sizeof acl_f, ACL_REVISION);
        AddAccessAllowedAce((PACL)acl_f, ACL_REVISION, FILE_ALL_ACCESS, (PSID)(uintptr_t)kSidWorld);
        InitializeSecurityDescriptor(&abs_file, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorDacl(&abs_file, TRUE, (PACL)acl_f, FALSE);
        err = fnSetH(hf, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, &abs_file);
        CHECK(err == ERROR_SUCCESS, "AccRewriteSetHandleRights(file, abs) err=%lu", (unsigned long)err);

        /* 3b. Named SE_KERNEL_OBJECT + self-relative SD sets SE_DACL_AUTO_INHERIT_REQ (0x0100) + round-trips */
        HANDLE hev = CreateEventW(NULL, TRUE, FALSE, L"Local\\tt_f16_acc_ev");
        CHECK(hev != NULL, "CreateEventW named for AccRewriteSetHandleRights");
        if (hev) {
            BYTE sd1[256];
            ULONG sz1 = build_sample_sd(sd1, sizeof sd1, 0, 0);
            err = fnSetH(hev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, sd1);
            CHECK(err == ERROR_SUCCESS, "AccRewriteSetHandleRights(named ev, DACL) err=%lu", (unsigned long)err);
            CHECK(rd16_le(sd1 + 2) == 0x8104u, "SE_DACL_AUTO_INHERIT_REQ set: ctrl=0x%04x (expected 0x8104)",
                  rd16_le(sd1 + 2));

            /* End-to-end Win11 FNV-1a parity: AccRewriteSetHandleRights -> RtlNormalizeSecurityDescriptor (72B) */
            PVOID cur = sd1, norm = NULL;
            ULONG nlen = 0;
            CHECK(fnNorm(&cur, sz1, &norm, &nlen, FALSE) == TRUE && norm != NULL && nlen == 72u,
                  "norm after AccRewrite (72B): nlen=%lu", (unsigned long)nlen);
            if (norm) {
                uint64_t h = fnv1a_64(norm, nlen);
                CHECK(h == 0x3397e820a2a451beULL, "Win11 s5:10/s6:6 hash=%016llx expected=3397e820a2a451be",
                      (unsigned long long)h);
                HeapFree(GetProcessHeap(), 0, norm);
            }

            /* End-to-end Win11 FNV-1a parity: 2-ACE SD (92B) */
            BYTE sd2[256];
            ULONG sz2 = build_sample_sd(sd2, sizeof sd2, 1, 1);
            err = fnSetH(hev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, sd2);
            CHECK(err == ERROR_SUCCESS && rd16_le(sd2 + 2) == 0x8104u,
                  "AccRewriteSetHandleRights 2-ACE err=%lu ctrl=0x%04x", (unsigned long)err, rd16_le(sd2 + 2));
            cur = sd2; norm = NULL; nlen = 0;
            CHECK(fnNorm(&cur, sz2, &norm, &nlen, FALSE) == TRUE && norm != NULL && nlen == 92u,
                  "norm after AccRewrite (92B): nlen=%lu", (unsigned long)nlen);
            if (norm) {
                uint64_t h = fnv1a_64(norm, nlen);
                CHECK(h == 0xaa91365770b6cfd8ULL, "Win11 s8:22 hash=%016llx expected=aa91365770b6cfd8",
                      (unsigned long long)h);
                HeapFree(GetProcessHeap(), 0, norm);
            }

            /* Read back DACL via AccRewriteGetHandleRights */
            PACL rd_dacl = NULL;
            PSECURITY_DESCRIPTOR rd_sd = NULL;
            err = fnGetH(hev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &rd_dacl, NULL, &rd_sd);
            CHECK(err == ERROR_SUCCESS && rd_sd != NULL && rd_dacl != NULL && rd_dacl->AceCount >= 1,
                  "AccRewriteGetHandleRights readback err=%lu aces=%u",
                  (unsigned long)err, rd_dacl ? (unsigned)rd_dacl->AceCount : 0u);
            if (rd_sd) LocalFree(rd_sd);

            /* 3c. PROTECTED_DACL_SECURITY_INFORMATION in si does NOT set SE_DACL_AUTO_INHERIT_REQ */
            BYTE sd_prot[256];
            build_sample_sd(sd_prot, sizeof sd_prot, 0, 0);
            err = fnSetH(hev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd_prot);
            CHECK(err == ERROR_SUCCESS && (rd16_le(sd_prot + 2) & 0x0100u) == 0u,
                  "PROTECTED_DACL_SI skips AUTO_INHERIT_REQ: err=%lu ctrl=0x%04x",
                  (unsigned long)err, rd16_le(sd_prot + 2));

            /* 3d. SE_DACL_PROTECTED already set in sd->Control skips AUTO_INHERIT_REQ unless UNPROTECTED_DACL_SI */
            BYTE sd_pctrl[256];
            build_sample_sd(sd_pctrl, sizeof sd_pctrl, 0, 0);
            wr16_le(sd_pctrl + 2, 0x9004u); /* SE_SELF_RELATIVE | SE_DACL_PROTECTED | SE_DACL_PRESENT */
            err = fnSetH(hev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, sd_pctrl);
            CHECK(err == ERROR_SUCCESS && rd16_le(sd_pctrl + 2) == 0x9004u,
                  "SE_DACL_PROTECTED skips AUTO_INHERIT_REQ: ctrl=0x%04x", rd16_le(sd_pctrl + 2));

            err = fnSetH(hev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, sd_pctrl);
            CHECK(err == ERROR_SUCCESS && (rd16_le(sd_pctrl + 2) & 0x0100u) != 0u,
                  "UNPROTECTED_DACL_SI overrides SE_DACL_PROTECTED: ctrl=0x%04x", rd16_le(sd_pctrl + 2));

            /* 3e. PAGE_READONLY SD buffer must NOT fault */
            BYTE *ro_sd = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(ro_sd != NULL, "VirtualAlloc ro_sd");
            if (ro_sd) {
                build_sample_sd(ro_sd, 256, 0, 0);
                DWORD oldp = 0;
                CHECK(VirtualProtect(ro_sd, 4096, PAGE_READONLY, &oldp), "VirtualProtect PAGE_READONLY");
                err = fnSetH(hev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, ro_sd);
                CHECK(err == ERROR_SUCCESS && rd16_le(ro_sd + 2) == 0x8004u,
                      "PAGE_READONLY SD succeeds safely without fault: err=%lu ctrl=0x%04x",
                      (unsigned long)err, rd16_le(ro_sd + 2));
                VirtualFree(ro_sd, 0, MEM_RELEASE);
            }
            CloseHandle(hev);
        }

        /* 3f. AccRewriteSetNamedRights: skip_inherit=FALSE marks 0x0100; skip_inherit=TRUE leaves untouched */
        BYTE sd_n1[256], sd_n2[256];
        build_sample_sd(sd_n1, sizeof sd_n1, 0, 0);
        build_sample_sd(sd_n2, sizeof sd_n2, 0, 0);
        err = fnSetN(tfile, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, sd_n1, FALSE);
        CHECK(err == ERROR_SUCCESS && rd16_le(sd_n1 + 2) == 0x8104u,
              "AccRewriteSetNamedRights(skip=FALSE) err=%lu ctrl=0x%04x", (unsigned long)err, rd16_le(sd_n1 + 2));
        err = fnSetN(tfile, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, sd_n2, TRUE);
        CHECK(err == ERROR_SUCCESS && rd16_le(sd_n2 + 2) == 0x8004u,
              "AccRewriteSetNamedRights(skip=TRUE) err=%lu ctrl=0x%04x", (unsigned long)err, rd16_le(sd_n2 + 2));

        CloseHandle(hf);
    }

    DeleteFileW(tfile);
    FreeLibrary(hm);
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleW(ntdll.dll)");
    if (nt) {
        test_canonical_self_relative_order(nt);
        test_normalize_sd_overlap(nt);
        test_ntmarta_auto_inherit_req(nt);
    }
    if (g_fails) {
        fprintf(stderr, "TEST_FUZZ_F16_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_F16_1440 OK\n");
    return 0;
}
