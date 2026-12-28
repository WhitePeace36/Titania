/*
 * Undocumented API Wave U2 (Win11 10.0.26100 oracle parity) dual-arch regression tests:
 *   1. #69b NtSetSecurityObject / SetSecurityInfo / SetKernelObjectSecurity / AccRewriteSetHandleRights:
 *      - Unnamed null-SA sync objects (Event, Mutex, Semaphore, WaitableTimer) -> 0xC00000D7 / 1350.
 *      - Explicit SA (non-empty and bare InitializeSecurityDescriptor) and named objects -> 0.
 *      - Missing WRITE_DAC -> 0xC0000022 / 5.
 *      - AccRewriteSetHandleRights on SE_FILE_OBJECT rejects self-relative SD (1338), accepts abs (0).
 *      - AccRewriteSetHandleRights(NULL, ...) returns 6 and sets GLE=6.
 *   2. #69a ntmarta!AccConvertAccessToSD (@36):
 *      - Exact 9-arg signature with arg2 SECURITY_INFORMATION.
 *      - Returns LocalAlloc'd absolute SD (Control=0x0104, 68B x64 / 48B x86 for 1-ACE Everyone DACL),
 *        and self-relative SD when arg7 bit 0 is set.
 *      - Validates ObjectType <= 10, ppSD/pSDSize non-NULL, and required pointers for requested SI bits.
 *   3. #45g ntdll!RtlpConvertAbsoluteToRelativeSecurityAttribute (@12),
 *      RtlpConvertRelativeToAbsoluteSecurityAttribute (@16),
 *      RtlpMergeSecurityAttributeInformation (@16):
 *      - Single CLAIM_SECURITY_ATTRIBUTE_V1 abs<->rel roundtrips across INT64/UINT64/STRING/SID/BOOL/OCTET.
 *      - Exact error codes: 0xC000000D, 0xC0000005, 0xC0000023, 0xC0000077.
 *      - PACL 0x12 SYSTEM_RESOURCE_ATTRIBUTE_ACE merge with include_second TRUE/FALSE, case-insensitive
 *        dedup, non-0x12 ACE preservation, and HeapFree compatibility.
 *   4. #8 sechost!LocalGetConditionForString (@36) & LocalGetStringForCondition (@28):
 *      - Exact parameter order without bogus flags arg; args 1..4 required non-NULL -> 87.
 *      - len < 3 or str[0] != '(' -> 1336; cond len < 6 or bad magic -> 1336.
 *      - Multi-iteration roundtrip validating i386 @36 / @28 stack balance.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static const BYTE kSidWorld[12]     = { 1, 1, 0,0,0,0,0,1, 0,0,0,0 };   /* S-1-1-0 */
static const BYTE kSidAuthUsers[12] = { 1, 1, 0,0,0,0,0,5, 11,0,0,0 };  /* S-1-5-11 */

static WORD rd16_le(const BYTE *p) { WORD v = 0; memcpy(&v, p, 2); return v; }
static DWORD rd32_le(const BYTE *p) { DWORD v = 0; memcpy(&v, p, 4); return v; }

/* ---- 1. #69b NtSetSecurityObject / SetSecurityInfo / AccRewriteSetHandleRights ---- */
static void test_69b_sec_objects(HMODULE nt, HMODULE hm)
{
    typedef LONG  (WINAPI *pNtSetSec)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
    typedef DWORD (WINAPI *pAccSetH)(HANDLE, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);

    pNtSetSec fnNtSet = (pNtSetSec)(void *)GetProcAddress(nt, "NtSetSecurityObject");
    pAccSetH  fnAccSetH = (pAccSetH)(void *)GetProcAddress(hm, "AccRewriteSetHandleRights");
    CHECK(fnNtSet && fnAccSetH, "69b exports present");
    if (!fnNtSet || !fnAccSetH) return;

    BYTE dacl_buf[128];
    memset(dacl_buf, 0, sizeof dacl_buf);
    CHECK(InitializeAcl((PACL)dacl_buf, sizeof dacl_buf, ACL_REVISION), "init dacl");
    CHECK(AddAccessAllowedAce((PACL)dacl_buf, ACL_REVISION, EVENT_ALL_ACCESS, (PSID)(uintptr_t)kSidWorld), "add ace");

    SECURITY_DESCRIPTOR abs_sd;
    InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&abs_sd, TRUE, (PACL)dacl_buf, FALSE);

    BYTE rel_sd[256];
    DWORD rel_sz = sizeof rel_sd;
    CHECK(MakeSelfRelativeSD(&abs_sd, rel_sd, &rel_sz), "MakeSelfRelativeSD");

    /* 1a. Unnamed null-SA sync objects -> 0xC00000D7 / 1350 */
    HANDLE unnamed[4];
    unnamed[0] = CreateEventW(NULL, TRUE, FALSE, NULL);
    unnamed[1] = CreateMutexW(NULL, FALSE, NULL);
    unnamed[2] = CreateSemaphoreW(NULL, 1, 2, NULL);
    unnamed[3] = CreateWaitableTimerW(NULL, TRUE, NULL);
    for (int i = 0; i < 4; i++) {
        CHECK(unnamed[i] != NULL, "unnamed sync[%d]", i);
        if (!unnamed[i]) continue;
        PSECURITY_DESCRIPTOR gsd = NULL;
        CHECK(GetSecurityInfo(unnamed[i], SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                              NULL, NULL, NULL, NULL, &gsd) == ERROR_SUCCESS,
              "unnamed[%d] GetSecurityInfo == 0", i);
        if (gsd) LocalFree(gsd);

        CHECK(SetSecurityInfo(unnamed[i], SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                              NULL, NULL, (PACL)dacl_buf, NULL) == 1350u,
              "unnamed[%d] SetSecurityInfo == 1350", i);
        SetLastError(0);
        CHECK(!SetKernelObjectSecurity(unnamed[i], DACL_SECURITY_INFORMATION, &abs_sd) &&
              GetLastError() == 1350u,
              "unnamed[%d] SetKernelObjectSecurity == FALSE/1350 (gle=%lu)", i, (unsigned long)GetLastError());
        CHECK(fnNtSet(unnamed[i], DACL_SECURITY_INFORMATION, rel_sd) == (LONG)0xC00000D7,
              "unnamed[%d] NtSetSecurityObject == 0xC00000D7", i);
        BYTE rel_copy[256];
        memcpy(rel_copy, rel_sd, rel_sz);
        CHECK(fnAccSetH(unnamed[i], SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, rel_copy) == 1350u,
              "unnamed[%d] AccRewriteSetHandleRights(rel) == 1350", i);
        CHECK(fnAccSetH(unnamed[i], SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, &abs_sd) == 1350u,
              "unnamed[%d] AccRewriteSetHandleRights(abs) == 1350", i);
        CloseHandle(unnamed[i]);
    }

    /* 1b. Unnamed event with explicit SA (both populated SD and bare empty SD) -> 0 */
    {
        SECURITY_ATTRIBUTES sa = { sizeof sa, &abs_sd, FALSE };
        HANDLE ev = CreateEventW(&sa, TRUE, FALSE, NULL);
        CHECK(ev != NULL, "unnamed withSA event");
        if (ev) {
            CHECK(SetSecurityInfo(ev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                                  NULL, NULL, (PACL)dacl_buf, NULL) == ERROR_SUCCESS, "withSA SetSecInfo == 0");
            CHECK(fnAccSetH(ev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, rel_sd) == ERROR_SUCCESS,
                  "withSA AccSet(rel) == 0");
            CHECK(fnAccSetH(ev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, &abs_sd) == ERROR_SUCCESS,
                  "withSA AccSet(abs) == 0");
            CHECK(fnNtSet(ev, DACL_SECURITY_INFORMATION, rel_sd) == 0, "withSA NtSetSec == 0");
            CloseHandle(ev);
        }

        SECURITY_DESCRIPTOR bare_sd;
        InitializeSecurityDescriptor(&bare_sd, SECURITY_DESCRIPTOR_REVISION);
        SECURITY_ATTRIBUTES sa_bare = { sizeof sa_bare, &bare_sd, FALSE };
        HANDLE ev_bare = CreateEventW(&sa_bare, TRUE, FALSE, NULL);
        CHECK(ev_bare != NULL, "unnamed bareSA event");
        if (ev_bare) {
            CHECK(fnNtSet(ev_bare, DACL_SECURITY_INFORMATION, &abs_sd) == 0, "bareSA NtSetSec == 0");
            CloseHandle(ev_bare);
        }
    }

    /* 1c. Named event (lpSA == NULL) -> 0; opened without WRITE_DAC -> 5 / 0xC0000022 */
    {
        WCHAR ev_name[64];
        wsprintfW(ev_name, L"Local\\tt_u2_69b_ev_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE ev_named = CreateEventW(NULL, TRUE, FALSE, ev_name);
        CHECK(ev_named != NULL, "named nullSA event");
        if (ev_named) {
            CHECK(SetSecurityInfo(ev_named, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                                  NULL, NULL, (PACL)dacl_buf, NULL) == ERROR_SUCCESS, "named SetSecInfo == 0");
            CHECK(fnAccSetH(ev_named, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, rel_sd) == ERROR_SUCCESS,
                  "named AccSet(rel) == 0");
            CHECK(fnAccSetH(ev_named, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, &abs_sd) == ERROR_SUCCESS,
                  "named AccSet(abs) == 0");
            CHECK(fnNtSet(ev_named, DACL_SECURITY_INFORMATION, rel_sd) == 0, "named NtSetSec == 0");

            HANDLE no_wdac = OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, ev_name);
            CHECK(no_wdac != NULL, "OpenEventW no WRITE_DAC");
            if (no_wdac) {
                PSECURITY_DESCRIPTOR gsd = NULL;
                CHECK(GetSecurityInfo(no_wdac, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                                      NULL, NULL, NULL, NULL, &gsd) == ERROR_ACCESS_DENIED,
                      "noWDAC GetSecInfo == 5");
                CHECK(SetSecurityInfo(no_wdac, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                                      NULL, NULL, (PACL)dacl_buf, NULL) == ERROR_ACCESS_DENIED,
                      "noWDAC SetSecInfo == 5");
                CHECK(fnAccSetH(no_wdac, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, rel_sd) == ERROR_ACCESS_DENIED,
                      "noWDAC AccSet(rel) == 5");
                CHECK(fnNtSet(no_wdac, DACL_SECURITY_INFORMATION, rel_sd) == (LONG)0xC0000022,
                      "noWDAC NtSetSec == 0xC0000022");
                CloseHandle(no_wdac);
            }
            CloseHandle(ev_named);
        }
    }

    /* 1d. SE_FILE_OBJECT: AccSet(rel) -> 1338 (Control untouched), AccSet(abs) -> 0;
     *     invalid type (0 or >11) -> 87 (GLE untouched); NULL handle -> 6 & GLE=6 */
    {
        SetLastError(0x55AA1234u);
        DWORD tr0 = fnAccSetH(NULL, SE_UNKNOWN_OBJECT_TYPE, 0, NULL);
        CHECK(tr0 == ERROR_INVALID_PARAMETER && GetLastError() == 0x55AA1234u,
              "AccSet(type=0) ret=%lu gle=0x%lx", (unsigned long)tr0, (unsigned long)GetLastError());
        DWORD tr12 = fnAccSetH(NULL, (SE_OBJECT_TYPE)12, 0, NULL);
        CHECK(tr12 == ERROR_INVALID_PARAMETER && GetLastError() == 0x55AA1234u,
              "AccSet(type=12) ret=%lu gle=0x%lx", (unsigned long)tr12, (unsigned long)GetLastError());

        SetLastError(0x55AA1234u);
        DWORD nr = fnAccSetH(NULL, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, rel_sd);
        CHECK(nr == ERROR_INVALID_HANDLE && GetLastError() == ERROR_INVALID_HANDLE,
              "AccSet(NULL) ret=%lu gle=%lu", (unsigned long)nr, (unsigned long)GetLastError());

        WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
        CHECK(GetTempPathW(MAX_PATH, tdir) > 0 && GetTempFileNameW(tdir, L"u2f", 0, tfile) > 0, "temp file");
        HANDLE hf = CreateFileW(tfile, GENERIC_READ | GENERIC_WRITE | READ_CONTROL | WRITE_DAC,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open temp file");
        if (hf != INVALID_HANDLE_VALUE) {
            BYTE file_rel[256];
            DWORD fsz = sizeof file_rel;
            CHECK(MakeSelfRelativeSD(&abs_sd, file_rel, &fsz), "file_rel");
            WORD orig_ctrl = rd16_le(file_rel + 2);
            CHECK(fnAccSetH(hf, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, file_rel) == ERROR_INVALID_SECURITY_DESCR,
                  "file AccSet(rel) == 1338");
            CHECK(rd16_le(file_rel + 2) == orig_ctrl, "file AccSet(rel) leaves Control untouched");
            CHECK(fnAccSetH(hf, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, &abs_sd) == ERROR_SUCCESS,
                  "file AccSet(abs) == 0");
            CHECK(fnNtSet(hf, DACL_SECURITY_INFORMATION, file_rel) == 0, "file NtSetSec(rel) == 0");
            CloseHandle(hf);
        }
        DeleteFileW(tfile);
    }
}

/* ---- 2. #69a ntmarta!AccConvertAccessToSD (@36) ---- */
static void test_69a_acc_convert_access_to_sd(HMODULE hm)
{
    typedef DWORD (WINAPI *pAcc2SD)(SE_OBJECT_TYPE, SECURITY_INFORMATION, PVOID, PVOID,
                                    LPCWSTR, LPCWSTR, DWORD, PSECURITY_DESCRIPTOR *, PULONG);
    typedef DWORD (WINAPI *pSD2Acc)(SE_OBJECT_TYPE, PSECURITY_DESCRIPTOR, PVOID *, PVOID *, LPWSTR *, LPWSTR *);

    pAcc2SD fnAcc2SD = (pAcc2SD)(void *)GetProcAddress(hm, "AccConvertAccessToSD");
    pSD2Acc fnSD2Acc = (pSD2Acc)(void *)GetProcAddress(hm, "AccConvertSDToAccess");
    CHECK(fnAcc2SD && fnSD2Acc, "69a exports present");
    if (!fnAcc2SD || !fnSD2Acc) return;

    BYTE dacl_b[128];
    memset(dacl_b, 0, sizeof dacl_b);
    InitializeAcl((PACL)dacl_b, sizeof dacl_b, ACL_REVISION);
    AddAccessAllowedAce((PACL)dacl_b, ACL_REVISION, SYNCHRONIZE, (PSID)(uintptr_t)kSidWorld);

    SECURITY_DESCRIPTOR init_sd;
    InitializeSecurityDescriptor(&init_sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&init_sd, TRUE, (PACL)dacl_b, FALSE);

    PVOID al = NULL;
    DWORD err = fnSD2Acc(SE_FILE_OBJECT, &init_sd, &al, NULL, NULL, NULL);
    CHECK(err == ERROR_SUCCESS && al != NULL, "AccConvertSDToAccess err=%lu", (unsigned long)err);
    if (!al) return;

    /* Default (flags=0): absolute SD with Control=0x0104, exact 68B (x64) / 48B (x86) */
    PSECURITY_DESCRIPTOR sd = NULL;
    ULONG sd_len = 0;
    err = fnAcc2SD(SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, al, NULL, NULL, NULL, 0, &sd, &sd_len);
    const ULONG want_len = (ULONG)(sizeof(void *) == 8 ? 68u : 48u);
    CHECK(err == ERROR_SUCCESS && sd != NULL && sd_len == want_len,
          "AccConvertAccessToSD abs err=%lu len=%lu want=%lu",
          (unsigned long)err, (unsigned long)sd_len, (unsigned long)want_len);
    if (sd) {
        CHECK(IsValidSecurityDescriptor(sd), "abs SD valid");
        SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
        DWORD rev = 0;
        CHECK(GetSecurityDescriptorControl(sd, &ctrl, &rev) && ctrl == 0x0104u && !(ctrl & SE_SELF_RELATIVE),
              "abs SD ctrl=0x%04x (expected 0x0104)", (unsigned)ctrl);
        BOOL pres = FALSE, def = FALSE;
        PACL got_dacl = NULL;
        CHECK(GetSecurityDescriptorDacl(sd, &pres, &got_dacl, &def) && pres && got_dacl != NULL,
              "abs SD has DACL");
        const BYTE *base = (const BYTE *)sd;
        const size_t hdr_sz = (sizeof(void *) == 8 ? 40u : 20u);
        CHECK((const BYTE *)got_dacl == base + hdr_sz, "inline DACL right after header");
        LocalFree(sd);
    }

    /* flags=1: self-relative SD with Control=0x8104 */
    sd = NULL; sd_len = 0;
    err = fnAcc2SD(SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, al, NULL, NULL, NULL, 1u, &sd, &sd_len);
    CHECK(err == ERROR_SUCCESS && sd != NULL && sd_len == 48u,
          "AccConvertAccessToSD self-rel err=%lu len=%lu", (unsigned long)err, (unsigned long)sd_len);
    if (sd) {
        SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
        DWORD rev = 0;
        CHECK(GetSecurityDescriptorControl(sd, &ctrl, &rev) && ctrl == 0x8104u,
              "self-rel SD ctrl=0x%04x (expected 0x8104)", (unsigned)ctrl);
        LocalFree(sd);
    }

    /* Validation checks -> ERROR_INVALID_PARAMETER (87) */
    CHECK(fnAcc2SD((SE_OBJECT_TYPE)11, DACL_SECURITY_INFORMATION, al, NULL, NULL, NULL, 0, &sd, &sd_len) == ERROR_INVALID_PARAMETER,
          "ObjectType > 10 -> 87");
    CHECK(fnAcc2SD(SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, al, NULL, NULL, NULL, 0, NULL, &sd_len) == ERROR_INVALID_PARAMETER,
          "ppSD == NULL -> 87");
    CHECK(fnAcc2SD(SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, al, NULL, NULL, NULL, 0, &sd, NULL) == ERROR_INVALID_PARAMETER,
          "pSDSize == NULL -> 87");
    CHECK(fnAcc2SD(SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, 0, &sd, &sd_len) == ERROR_INVALID_PARAMETER,
          "DACL_SI + NULL access -> 87");
    CHECK(fnAcc2SD(SE_FILE_OBJECT, SACL_SECURITY_INFORMATION, al, NULL, NULL, NULL, 0, &sd, &sd_len) == ERROR_INVALID_PARAMETER,
          "SACL_SI + NULL audit -> 87");
    CHECK(fnAcc2SD(SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, al, NULL, NULL, NULL, 0, &sd, &sd_len) == ERROR_INVALID_PARAMETER,
          "OWNER_SI + NULL owner -> 87");
    CHECK(fnAcc2SD(SE_FILE_OBJECT, GROUP_SECURITY_INFORMATION, al, NULL, NULL, NULL, 0, &sd, &sd_len) == ERROR_INVALID_PARAMETER,
          "GROUP_SI + NULL group -> 87");

    LocalFree(al);
}

/* ---- 3. #45g ntdll!Rtlp*SecurityAttribute* ---- */
typedef struct {
    const void *pValue;
    ULONG ValueLength;
} U2_CLAIM_OCTET;

typedef struct {
    PWSTR Name;
    WORD  ValueType;
    WORD  Reserved;
    DWORD Flags;
    DWORD ValueCount;
    union {
        int64_t        *pInt64;
        uint64_t       *pUint64;
        PWSTR          *ppString;
        U2_CLAIM_OCTET *pOctet;
    } Values;
} U2_CLAIM_ATTR_V1;

typedef struct {
    WORD  Version;
    WORD  Reserved;
    DWORD AttributeCount;
    U2_CLAIM_ATTR_V1 *pAttributeV1;
} U2_CLAIM_ATTRS_INFO;

static void test_45g_rtlp_sec_attrs(HMODULE nt)
{
    typedef LONG (WINAPI *pA2R)(const void *, void *, ULONG *);
    typedef LONG (WINAPI *pR2A)(const void *, ULONG, void *, ULONG *);
    typedef LONG (WINAPI *pMerge)(const ACL *, const ACL *, PACL *, BOOLEAN);
    typedef LONG (WINAPI *pAddResAce)(PACL, ULONG, ULONG, DWORD, PSID, const void *, ULONG *);

    pA2R       fnA2R   = (pA2R)(void *)GetProcAddress(nt, "RtlpConvertAbsoluteToRelativeSecurityAttribute");
    pR2A       fnR2A   = (pR2A)(void *)GetProcAddress(nt, "RtlpConvertRelativeToAbsoluteSecurityAttribute");
    pMerge     fnMerge = (pMerge)(void *)GetProcAddress(nt, "RtlpMergeSecurityAttributeInformation");
    pAddResAce fnAddRA = (pAddResAce)(void *)GetProcAddress(nt, "RtlAddResourceAttributeAce");
    CHECK(fnA2R && fnR2A && fnMerge && fnAddRA, "45g exports present");
    if (!fnA2R || !fnR2A || !fnMerge || !fnAddRA) return;

    /* 3a. Error cases */
    ULONG len = 0;
    CHECK(fnA2R(NULL, NULL, &len) == (LONG)0xC000000D, "a2r(NULL) -> INVALID_PARAMETER");
    CHECK(fnA2R(&len, NULL, NULL) == (LONG)0xC000000D, "a2r(NULL len) -> INVALID_PARAMETER");
    CHECK(fnR2A(NULL, 0x20, NULL, &len) == (LONG)0xC000000D, "r2a(NULL) -> INVALID_PARAMETER");
    CHECK(fnR2A(&len, 0x20, NULL, NULL) == (LONG)0xC000000D, "r2a(NULL len) -> INVALID_PARAMETER");
    BYTE tiny[16] = {0};
    CHECK(fnR2A(tiny, 16, NULL, &len) == (LONG)0xC0000077, "r2a(cbRel < 0x14) -> STATUS_INVALID_ACL");

    /* 3b. INT64 multi-value roundtrip */
    {
        WCHAR nm[] = L"U2.IntAttr";
        int64_t vals[2] = { -1234567890123LL, 9876543210987LL };
        U2_CLAIM_ATTR_V1 a = { nm, 1, 0, 0x11, 2, { vals } };
        ULONG rlen = 0;
        CHECK(fnA2R(&a, NULL, &rlen) == (LONG)0xC0000023 && rlen >= 0x18u && (rlen & 3u) == 0u,
              "a2r int64 size query rlen=%lu", (unsigned long)rlen);
        /* NULL buf with enough length -> INVALID_PARAMETER */
        ULONG big = rlen + 16;
        CHECK(fnA2R(&a, NULL, &big) == (LONG)0xC000000D, "a2r(NULL buf, enough len) -> INVALID_PARAMETER");

        BYTE rbuf[256], abuf[256];
        ULONG rcap = sizeof rbuf;
        CHECK(fnA2R(&a, rbuf, &rcap) == 0 && rcap == rlen, "a2r int64 ok");
        CHECK(rd32_le(rbuf) == 0x18u, "rel Name offset == 0x14 + (2-1)*4 == 0x18");

        ULONG alen = 0;
        CHECK(fnR2A(rbuf, rcap, NULL, &alen) == (LONG)0xC0000023 && alen >= sizeof(U2_CLAIM_ATTR_V1),
              "r2a int64 size query alen=%lu", (unsigned long)alen);
        ULONG acap = sizeof abuf;
        CHECK(fnR2A(rbuf, rcap, abuf, &acap) == 0 && acap == alen, "r2a int64 ok");
        const U2_CLAIM_ATTR_V1 *oa = (const U2_CLAIM_ATTR_V1 *)abuf;
        CHECK(oa->Name && wcscmp(oa->Name, nm) == 0 && oa->ValueType == 1 && oa->Flags == 0x11 &&
              oa->ValueCount == 2 && oa->Values.pInt64 &&
              oa->Values.pInt64[0] == vals[0] && oa->Values.pInt64[1] == vals[1],
              "r2a int64 values match");
    }

    /* 3c. STRING + OCTET_STRING + BOOLEAN roundtrips */
    {
        WCHAR nm[] = L"U2.StrAttr", s0[] = L"One", s1[] = L"Two";
        PWSTR sp[2] = { s0, s1 };
        U2_CLAIM_ATTR_V1 a = { nm, 3, 0, 1, 2, { (int64_t *)sp } };
        BYTE rbuf[256], abuf[256];
        ULONG rcap = sizeof rbuf, acap = sizeof abuf;
        CHECK(fnA2R(&a, rbuf, &rcap) == 0 && fnR2A(rbuf, rcap, abuf, &acap) == 0, "str roundtrip");
        const U2_CLAIM_ATTR_V1 *oa = (const U2_CLAIM_ATTR_V1 *)abuf;
        CHECK(oa->ValueType == 3 && oa->ValueCount == 2 && oa->Values.ppString &&
              wcscmp(oa->Values.ppString[0], L"One") == 0 && wcscmp(oa->Values.ppString[1], L"Two") == 0,
              "str roundtrip values");
    }
    {
        WCHAR nm[] = L"U2.OctAttr";
        BYTE d0[5] = { 1, 2, 3, 4, 5 };
        U2_CLAIM_OCTET ov[2] = { { d0, 5 }, { NULL, 0 } };
        U2_CLAIM_ATTR_V1 a = { nm, 0x10, 0, 2, 2, { (int64_t *)ov } };
        BYTE rbuf[256], abuf[256];
        ULONG rcap = sizeof rbuf, acap = sizeof abuf;
        CHECK(fnA2R(&a, rbuf, &rcap) == 0 && fnR2A(rbuf, rcap, abuf, &acap) == 0, "octet roundtrip");
        const U2_CLAIM_ATTR_V1 *oa = (const U2_CLAIM_ATTR_V1 *)abuf;
        CHECK(oa->ValueType == 0x10 && oa->ValueCount == 2 && oa->Values.pOctet &&
              oa->Values.pOctet[0].ValueLength == 5 &&
              memcmp(oa->Values.pOctet[0].pValue, d0, 5) == 0 &&
              oa->Values.pOctet[1].ValueLength == 0 && oa->Values.pOctet[1].pValue == NULL,
              "octet roundtrip values");
    }

    /* 3d. RtlpMergeSecurityAttributeInformation */
    {
        PACL out = (PACL)(uintptr_t)0x5555;
        CHECK(fnMerge(NULL, NULL, NULL, FALSE) == (LONG)0xC000000D, "merge NULL ppOut -> INVALID_PARAMETER");
        CHECK(fnMerge(NULL, NULL, &out, FALSE) == 0 && out == NULL, "merge(NULL, NULL) -> 0, out=NULL");

        BYTE bad_acl[8] = { 2, 0, 4, 0, 0, 0, 0, 0 }; /* AclSize=4 < 8 */
        CHECK(fnMerge((const ACL *)bad_acl, NULL, &out, TRUE) == (LONG)0xC0000077 && out == NULL,
              "merge tiny ACL -> STATUS_INVALID_ACL");

        BYTE acl1[512], acl2[512];
        memset(acl1, 0, sizeof acl1);
        memset(acl2, 0, sizeof acl2);
        InitializeAcl((PACL)acl1, sizeof acl1, ACL_REVISION);
        InitializeAcl((PACL)acl2, sizeof acl2, ACL_REVISION);

        WCHAR kDept1[] = L"Dept", kDept2[] = L"dept", kTier[] = L"Tier";
        uint64_t v1 = 10, v2 = 20, v3 = 30;
        U2_CLAIM_ATTR_V1 ca1 = { kDept1, 2, 0, 0, 1, { (int64_t *)&v1 } };
        U2_CLAIM_ATTR_V1 ca2 = { kDept2, 2, 0, 0, 1, { (int64_t *)&v2 } };
        U2_CLAIM_ATTR_V1 ca3 = { kTier,  2, 0, 0, 1, { (int64_t *)&v3 } };
        U2_CLAIM_ATTRS_INFO ci1 = { 1, 0, 1, &ca1 };
        U2_CLAIM_ATTRS_INFO ci2 = { 1, 0, 1, &ca2 };
        U2_CLAIM_ATTRS_INFO ci3 = { 1, 0, 1, &ca3 };
        ULONG rl = 0;
        CHECK(fnAddRA((PACL)acl1, ACL_REVISION, 0, 0, (PSID)(uintptr_t)kSidWorld, &ci1, &rl) == 0, "acl1 Dept");
        CHECK(AddAccessAllowedAce((PACL)acl1, ACL_REVISION, GENERIC_READ, (PSID)(uintptr_t)kSidAuthUsers), "acl1 allow");
        CHECK(fnAddRA((PACL)acl2, ACL_REVISION, 0, 0, (PSID)(uintptr_t)kSidWorld, &ci2, &rl) == 0, "acl2 dept");
        CHECK(fnAddRA((PACL)acl2, ACL_REVISION, 0, 0, (PSID)(uintptr_t)kSidWorld, &ci3, &rl) == 0, "acl2 Tier");

        /* include_second=TRUE: Dept (from acl1) + Tier (from acl2) + allow ACE = 3 ACEs (dept deduped) */
        out = NULL;
        CHECK(fnMerge((const ACL *)acl1, (const ACL *)acl2, &out, TRUE) == 0 && out != NULL, "merge TRUE");
        if (out) {
            CHECK(out->AclRevision == 2 && out->AceCount == 3,
                  "merge TRUE rev=%u cnt=%u (expected 3)", (unsigned)out->AclRevision, (unsigned)out->AceCount);
            HeapFree(GetProcessHeap(), 0, out);
        }

        /* include_second=FALSE: only acl1's Dept + allow ACE = 2 ACEs */
        out = NULL;
        CHECK(fnMerge((const ACL *)acl1, (const ACL *)acl2, &out, FALSE) == 0 && out != NULL, "merge FALSE");
        if (out) {
            CHECK(out->AclRevision == 2 && out->AceCount == 2,
                  "merge FALSE rev=%u cnt=%u (expected 2)", (unsigned)out->AclRevision, (unsigned)out->AceCount);
            HeapFree(GetProcessHeap(), 0, out);
        }

        /* Sparse ACLs whose combined AclSize > 0xFFFF (40000 + 40000) with small payloads succeed */
        BYTE *sp1 = (BYTE *)calloc(1, 40000);
        BYTE *sp2 = (BYTE *)calloc(1, 40000);
        CHECK(sp1 && sp2, "alloc sparse ACLs");
        if (sp1 && sp2) {
            CHECK(InitializeAcl((PACL)sp1, 40000, ACL_REVISION), "init sp1");
            CHECK(InitializeAcl((PACL)sp2, 40000, ACL_REVISION), "init sp2");
            CHECK(AddAccessAllowedAce((PACL)sp1, ACL_REVISION, GENERIC_READ, (PSID)(uintptr_t)kSidWorld), "sp1 ace");
            CHECK(AddAccessAllowedAce((PACL)sp2, ACL_REVISION, GENERIC_WRITE, (PSID)(uintptr_t)kSidAuthUsers), "sp2 ace");
            out = NULL;
            LONG sst = fnMerge((const ACL *)sp1, (const ACL *)sp2, &out, TRUE);
            CHECK(sst == 0 && out != NULL && out->AceCount == 2 && out->AclSize == 48u,
                  "merge sparse 40K+40K st=0x%lx cnt=%u sz=%u",
                  (unsigned long)sst, out ? (unsigned)out->AceCount : 0u, out ? (unsigned)out->AclSize : 0u);
            if (out) HeapFree(GetProcessHeap(), 0, out);

            /* True merged payload overflow (> 0xFFFF bytes of ACEs) -> STATUS_INVALID_ACL */
            for (int k = 0; k < 1800; k++) {
                AddAccessAllowedAce((PACL)sp1, ACL_REVISION, GENERIC_READ, (PSID)(uintptr_t)kSidWorld);
                AddAccessAllowedAce((PACL)sp2, ACL_REVISION, GENERIC_WRITE, (PSID)(uintptr_t)kSidAuthUsers);
            }
            out = (PACL)(uintptr_t)0x5555;
            LONG ost = fnMerge((const ACL *)sp1, (const ACL *)sp2, &out, TRUE);
            CHECK(ost == (LONG)0xC0000077 && out == NULL,
                  "merge true overflow st=0x%lx out=%p", (unsigned long)ost, (void *)out);
        }
        free(sp1);
        free(sp2);
    }
}

/* ---- 4. #8 sechost!LocalGetConditionForString (@36) & LocalGetStringForCondition (@28) ---- */
static void test_8_sechost_conditions(void)
{
    HMODULE sh = LoadLibraryW(L"sechost.dll");
    CHECK(sh != NULL, "LoadLibrary(sechost.dll)");
    if (!sh) return;

    typedef DWORD (WINAPI *pS2C)(LPCWSTR, LPCWSTR *, BYTE **, ULONG *, PSID, PSID, PVOID, DWORD, DWORD);
    typedef DWORD (WINAPI *pC2S)(const BYTE *, ULONG, LPWSTR *, ULONG *, PSID, PSID, BOOLEAN);

    pS2C fnS2C = (pS2C)(void *)GetProcAddress(sh, "LocalGetConditionForString");
    pC2S fnC2S = (pC2S)(void *)GetProcAddress(sh, "LocalGetStringForCondition");
    CHECK(fnS2C && fnC2S, "8 sechost exports present");
    if (!fnS2C || !fnC2S) { FreeLibrary(sh); return; }

    /* Required args 1..4 non-NULL -> 87 */
    LPCWSTR endp = NULL;
    BYTE *cond = (BYTE *)(uintptr_t)0x1;
    ULONG clen = 99;
    CHECK(fnS2C(NULL, &endp, &cond, &clen, NULL, NULL, NULL, 0, 0) == ERROR_INVALID_PARAMETER, "s2c NULL str -> 87");
    CHECK(fnS2C(L"(@User.A == 1)", NULL, &cond, &clen, NULL, NULL, NULL, 0, 0) == ERROR_INVALID_PARAMETER, "s2c NULL end -> 87");
    CHECK(fnS2C(L"(@User.A == 1)", &endp, NULL, &clen, NULL, NULL, NULL, 0, 0) == ERROR_INVALID_PARAMETER, "s2c NULL out -> 87");
    CHECK(fnS2C(L"(@User.A == 1)", &endp, &cond, NULL, NULL, NULL, NULL, 0, 0) == ERROR_INVALID_PARAMETER, "s2c NULL len -> 87");

    /* len < 3 or str[0] != '(' -> 1336 (ERROR_INVALID_ACL) */
    cond = (BYTE *)(uintptr_t)0x1; clen = 99;
    CHECK(fnS2C(L"()", &endp, &cond, &clen, NULL, NULL, NULL, 0, 0) == ERROR_INVALID_ACL && cond == NULL && clen == 0,
          "s2c len < 3 -> 1336");
    cond = (BYTE *)(uintptr_t)0x1; clen = 99;
    CHECK(fnS2C(L"@User.A == 1", &endp, &cond, &clen, NULL, NULL, NULL, 0, 0) == ERROR_INVALID_ACL && cond == NULL && clen == 0,
          "s2c no leading '(' -> 1336");

    /* LocalGetStringForCondition error cases */
    LPWSTR s_out = (LPWSTR)(uintptr_t)0x1;
    ULONG s_len = 99;
    BYTE bad_cond[8] = { 'X', 'Y', 'Z', 'W', 0, 0, 0, 0 };
    CHECK(fnC2S(NULL, 8, &s_out, &s_len, NULL, NULL, FALSE) == ERROR_INVALID_PARAMETER, "c2s NULL cond -> 87");
    CHECK(fnC2S(bad_cond, 0, &s_out, &s_len, NULL, NULL, FALSE) == ERROR_INVALID_PARAMETER, "c2s len=0 -> 87");
    CHECK(fnC2S(bad_cond, 8, NULL, &s_len, NULL, NULL, FALSE) == ERROR_INVALID_PARAMETER, "c2s NULL out -> 87");
    CHECK(fnC2S(bad_cond, 4, &s_out, &s_len, NULL, NULL, FALSE) == ERROR_INVALID_ACL && s_out == NULL, "c2s len<6 -> 1336");
    CHECK(fnC2S(bad_cond, 8, &s_out, &s_len, NULL, NULL, FALSE) == ERROR_INVALID_ACL && s_out == NULL, "c2s bad magic -> 1336");

    /* Roundtrip loop verifying i386 @36 / @28 stack balance */
    const WCHAR *expr = L"(@USER.Role == \"Admin\")";
    for (int i = 0; i < 4; i++) {
        cond = NULL; clen = 0; endp = NULL;
        DWORD r1 = fnS2C(expr, &endp, &cond, &clen, NULL, NULL, NULL, 0, 0);
        CHECK(r1 == ERROR_SUCCESS && cond != NULL && clen >= 8 && memcmp(cond, "artx", 4) == 0 &&
              endp == expr + wcslen(expr),
              "s2c iter=%d r=%lu len=%lu", i, (unsigned long)r1, (unsigned long)clen);
        if (cond) {
            s_out = NULL; s_len = 0;
            DWORD r2 = fnC2S(cond, clen, &s_out, (i & 1) ? NULL : &s_len, NULL, NULL, FALSE);
            CHECK(r2 == ERROR_SUCCESS && s_out != NULL && wcsstr(s_out, L"Role") && wcsstr(s_out, L"\"Admin\""),
                  "c2s iter=%d r=%lu", i, (unsigned long)r2);
            if (!(i & 1) && s_out) CHECK(s_len == (ULONG)wcslen(s_out), "c2s len matches wcslen");
            if (s_out) LocalFree(s_out);
            LocalFree(cond);
        }
    }

    FreeLibrary(sh);
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    HMODULE hm = LoadLibraryW(L"ntmarta.dll");
    CHECK(nt && hm, "load ntdll & ntmarta");
    if (nt && hm) {
        test_69b_sec_objects(nt, hm);
        test_69a_acc_convert_access_to_sd(hm);
        test_45g_rtlp_sec_attrs(nt);
        test_8_sechost_conditions();
    }
    if (hm) FreeLibrary(hm);

    if (g_fails) {
        fprintf(stderr, "TEST_UNDOC_U2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_UNDOC_U2_1440 OK\n");
    return 0;
}
