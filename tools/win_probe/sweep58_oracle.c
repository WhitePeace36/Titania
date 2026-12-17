/*
 * sweep58_oracle.c - Sweep Pack 58: Multi-Step NT Object/Security/Registry/Compression/BCrypt Fuzzer #24
 *
 * Covers 5 NT object manager, token/ACL security, advanced registry, RTL compression and CNG domains
 * (200 x 5 = 1,000 steps):
 *   1. fuzz.nt_obj_tmr  (200 steps): ntdll.dll (NtCreate/Open/QueryDirectoryObject in a private unnamed
 *                                    directory, NtCreate/Open/QuerySymbolicLinkObject, NtCreateTimer/
 *                                    NtSetTimer/NtCancelTimer/NtQueryTimer, NtCreateKeyedEvent/
 *                                    NtReleaseKeyedEvent/NtWaitForKeyedEvent zero timeout,
 *                                    NtQueryObject Basic/Name/Type info, NtClose)
 *   2. fuzz.nt_sec_tok  (200 steps): advapi32.dll (OpenProcessToken, DuplicateTokenEx, CreateRestrictedToken,
 *                                    GetTokenInformation classes 0..30 status/size parity,
 *                                    LookupPrivilegeValueW/NameW, InitializeSecurityDescriptor,
 *                                    SetSecurityDescriptorOwner/Group/Dacl, InitializeAcl,
 *                                    AddAccessAllowedAce/AddAccessDeniedAce, GetAclInformation/GetAce,
 *                                    AccessCheck, MakeSelfRelativeSD/MakeAbsoluteSD)
 *   3. fuzz.reg_adv     (200 steps): advapi32.dll under HKCU\Software\TitaniaSweep58 (RegCreateKeyExW
 *                                    volatile/normal, RegCopyTreeW/RegDeleteTreeW, RegSetValueExW/
 *                                    RegQueryValueExW/RegGetValueW RRF_RT_* + REG_EXPAND_SZ,
 *                                    RegEnumKeyExW/RegEnumValueW/RegQueryInfoKeyW,
 *                                    RegNotifyChangeKeyValue async event, RegOpenKeyExW WOW64 flags);
 *                                    the temp key is deleted on exit
 *   4. fuzz.rtl_comp    (200 steps): ntdll.dll (RtlGetCompressionWorkSpaceSize, RtlCompressBuffer/
 *                                    RtlDecompressBuffer(Ex)/RtlDecompressFragment LZNT1/XPRESS/XPRESS_HUFF
 *                                    round trips + garbage input, RtlComputeCrc32, RTL_BITMAP
 *                                    Set/Clear/FindClearBitsAndSet/NumberOfSetBits/AreBitsSet,
 *                                    SList Push/Pop/Flush/QueryDepth)
 *   5. fuzz.bcrypt_adv  (200 steps): bcrypt.dll (AES-GCM with AAD/tag + 1-bit tamper, AES-CBC,
 *                                    SHA256/SHA512/HMAC, BCryptDeriveKeyPBKDF2, ECDSA_P256
 *                                    GenerateKeyPair/FinalizeKeyPair/SignHash/VerifySignature + tamper,
 *                                    BCryptExportKey/BCryptImportKeyPair)
 *
 * Host independence: no handles, LUIDs, user SIDs, compressed sizes, ECDSA signatures/keys or timer
 * remaining times are logged; only statuses, error codes, fixed-size lengths and content hashes.
 * Static imports: ONLY kernel32.dll + CRT. All rng_u32() calls explicitly sequenced.
 * Each domain seeds g_rng independently so domains are 100% isolated.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 0x544954414E494158ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

/* Each step reseeds from (domain seed, step): a result that differs from Windows (e.g. a failed
 * create) changes later slot state at most, never the random inputs of later steps. */
static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static uint32_t fnv(const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

/* Typed function pointers are filled through memcpy so no FARPROC cast warnings appear. */
#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)

static void hex8(char *out, const unsigned char *b)
{
    for (int i = 0; i < 8; i++) snprintf(out + i * 2, 3, "%02X", b[i]);
}

/* =========================================================================
 * DOMAIN 1: NT object directories, symbolic links, timers, keyed events (200 steps)
 * ========================================================================= */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } SW_US;
typedef struct { ULONG Length; HANDLE RootDirectory; SW_US *ObjectName; ULONG Attributes; void *SD; void *QoS; } SW_OA;

static void oa_init(SW_OA *oa, SW_US *us, HANDLE root, const WCHAR *name, ULONG attr)
{
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->RootDirectory = root;
    oa->Attributes = attr;
    if (name) {
        us->Length = (USHORT)(wcslen(name) * sizeof(WCHAR));
        us->MaximumLength = (USHORT)(us->Length + sizeof(WCHAR));
        us->Buffer = (WCHAR *)name;
        oa->ObjectName = us;
    }
}

static void fuzz_nt_obj_tmr(void)
{
    g_rng = 0x4E544F424A544D52ULL;
    const uint64_t dom_seed = g_rng;
    HMODULE hN = GetModuleHandleA("ntdll.dll");
    NTSTATUS (WINAPI *p_NtCreateDirectoryObject)(HANDLE *, ACCESS_MASK, SW_OA *);
    NTSTATUS (WINAPI *p_NtOpenDirectoryObject)(HANDLE *, ACCESS_MASK, SW_OA *);
    NTSTATUS (WINAPI *p_NtQueryDirectoryObject)(HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
    NTSTATUS (WINAPI *p_NtCreateSymbolicLinkObject)(HANDLE *, ACCESS_MASK, SW_OA *, SW_US *);
    NTSTATUS (WINAPI *p_NtOpenSymbolicLinkObject)(HANDLE *, ACCESS_MASK, SW_OA *);
    NTSTATUS (WINAPI *p_NtQuerySymbolicLinkObject)(HANDLE, SW_US *, ULONG *);
    NTSTATUS (WINAPI *p_NtCreateTimer)(HANDLE *, ACCESS_MASK, SW_OA *, int);
    NTSTATUS (WINAPI *p_NtSetTimer)(HANDLE, LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *);
    NTSTATUS (WINAPI *p_NtCancelTimer)(HANDLE, BOOLEAN *);
    NTSTATUS (WINAPI *p_NtQueryTimer)(HANDLE, int, void *, ULONG, ULONG *);
    NTSTATUS (WINAPI *p_NtCreateKeyedEvent)(HANDLE *, ACCESS_MASK, SW_OA *, ULONG);
    NTSTATUS (WINAPI *p_NtReleaseKeyedEvent)(HANDLE, void *, BOOLEAN, LARGE_INTEGER *);
    NTSTATUS (WINAPI *p_NtWaitForKeyedEvent)(HANDLE, void *, BOOLEAN, LARGE_INTEGER *);
    NTSTATUS (WINAPI *p_NtQueryObject)(HANDLE, int, void *, ULONG, ULONG *);
    NTSTATUS (WINAPI *p_NtClose)(HANDLE);
    LOAD(hN, NtCreateDirectoryObject);
    LOAD(hN, NtOpenDirectoryObject);
    LOAD(hN, NtQueryDirectoryObject);
    LOAD(hN, NtCreateSymbolicLinkObject);
    LOAD(hN, NtOpenSymbolicLinkObject);
    LOAD(hN, NtQuerySymbolicLinkObject);
    LOAD(hN, NtCreateTimer);
    LOAD(hN, NtSetTimer);
    LOAD(hN, NtCancelTimer);
    LOAD(hN, NtQueryTimer);
    LOAD(hN, NtCreateKeyedEvent);
    LOAD(hN, NtReleaseKeyedEvent);
    LOAD(hN, NtWaitForKeyedEvent);
    LOAD(hN, NtQueryObject);
    LOAD(hN, NtClose);
    if (!p_NtCreateDirectoryObject || !p_NtOpenDirectoryObject || !p_NtQueryDirectoryObject ||
        !p_NtCreateSymbolicLinkObject || !p_NtOpenSymbolicLinkObject || !p_NtQuerySymbolicLinkObject ||
        !p_NtCreateTimer || !p_NtSetTimer || !p_NtCancelTimer || !p_NtQueryTimer || !p_NtCreateKeyedEvent ||
        !p_NtReleaseKeyedEvent || !p_NtWaitForKeyedEvent || !p_NtQueryObject || !p_NtClose) {
        printf("# nt_obj_tmr: missing ntdll exports\n");
        return;
    }

    /* All named objects live in a private unnamed directory: no global namespace collisions. */
    SW_OA oa;
    SW_US us;
    HANDLE root = NULL;
    oa_init(&oa, &us, NULL, NULL, 0);
    NTSTATUS st_root = p_NtCreateDirectoryObject(&root, 0x000F000Fu /* DIRECTORY_ALL_ACCESS */, &oa);
    printf("# nt_obj_tmr: root=%08lX\n", (unsigned long)st_root);
    if (st_root < 0) root = NULL;

    HANDLE h[3] = { NULL, NULL, NULL };
    static const WCHAR *kNames[6] = { L"o0", L"o1", L"O2", L"o3", L"dir.sub", L"o1" };
    static const ULONG kAttrs[3] = { 0x40 /* OBJ_CASE_INSENSITIVE */, 0xC0 /* + OBJ_OPENIF */, 0 };
    static const WCHAR *kTargets[3] = { L"\\SW58NoSuchDir\\x", L"\\??\\C:\\sw58", L"" };
    static const ULONG kSlMax[3] = { 0, 4, 256 };
    static const LONGLONG kDue[3] = { 1, -100000000LL /* 10 s */, -600000000LL /* 60 s */ };
    static const ULONG_PTR kKeys[3] = { 0x1000, 0x1001, 0x2000 };
    union { ULONG_PTR align; BYTE b[1024]; } buf;

    for (int step = 0; step < 200; step++) {
        step_seed(dom_seed, step);
        char k[48], val[192];
        snprintf(k, sizeof(k), "fuzz.nt_obj_tmr.%03d", step);
        uint32_t op = rng_u32(12);
        uint32_t s = rng_u32(3);   /* 3 handle slots, 6 names: frequent reuse and collisions */
        uint32_t ni = rng_u32(6);
        uint32_t named = rng_u32(4);
        uint32_t ai = rng_u32(3);
        NTSTATUS st;
        HANDLE nh = NULL;
        memset(&buf, 0, sizeof(buf));

        if (op == 0 || op == 3 || op == 6) {
            /* Create directory / symbolic link / timer into slot s. */
            uint32_t extra = rng_u32(3);
            if (op == 6) named = named == 1;   /* timers: mostly unnamed so set/query/cancel hit live ones */
            oa_init(&oa, &us, named ? root : NULL, named ? kNames[ni] : NULL, kAttrs[ai]);
            if (op == 0) {
                st = p_NtCreateDirectoryObject(&nh, 0x000F000Fu, &oa);
            } else if (op == 3) {
                SW_US tgt;
                tgt.Length = (USHORT)(wcslen(kTargets[extra]) * sizeof(WCHAR));
                tgt.MaximumLength = tgt.Length;
                tgt.Buffer = (WCHAR *)kTargets[extra];
                st = p_NtCreateSymbolicLinkObject(&nh, 0x000F0001u /* SYMBOLIC_LINK_ALL_ACCESS */, &oa, &tgt);
            } else {
                uint32_t tt = rng_u32(5);   /* Notification/Synchronization, 1 in 5 invalid type 2 */
                extra = tt < 4 ? (tt & 1) : 2;
                st = p_NtCreateTimer(&nh, 0x001F0003u /* TIMER_ALL_ACCESS */, &oa, (int)extra);
            }
            if (h[s]) p_NtClose(h[s]);
            h[s] = st >= 0 ? nh : NULL;
            snprintf(val, sizeof(val), "%s:%u:%d:%u:%u:%u:%08lX:%d", op == 0 ? "mkdir" : op == 3 ? "mklink" : "mktimer",
                     s, named != 0, ni, ai, extra, (unsigned long)st, h[s] != NULL);
        } else if (op == 1 || op == 4) {
            uint32_t acc = rng_u32(2);
            oa_init(&oa, &us, root, kNames[ni], kAttrs[ai]);
            if (op == 1) st = p_NtOpenDirectoryObject(&nh, acc ? 0x000F000Fu : 0x3u /* QUERY|TRAVERSE */, &oa);
            else st = p_NtOpenSymbolicLinkObject(&nh, acc ? 0x000F0001u : 0x1u /* QUERY */, &oa);
            if (h[s]) p_NtClose(h[s]);
            h[s] = st >= 0 ? nh : NULL;
            snprintf(val, sizeof(val), "%s:%u:%u:%u:%u:%08lX", op == 1 ? "opendir" : "openlink", s, ni, ai, acc,
                     (unsigned long)st);
        } else if (op == 2) {
            /* Enumerate root (or slot): order-independent sum of name/type hashes. */
            uint32_t tgt = rng_u32(3);
            HANDLE d = tgt ? root : h[s];
            if (tgt == 2) {
                ULONG ctx = 0, ret = 0;
                st = p_NtQueryDirectoryObject(d, buf.b, 8, TRUE, TRUE, &ctx, &ret);
                snprintf(val, sizeof(val), "qdir_small:%08lX:%lu:%lu", (unsigned long)st, (unsigned long)ret,
                         (unsigned long)ctx);
            } else {
                ULONG ctx = 0, ret = 0;
                uint32_t sum = 0;
                int n = 0;
                st = 0;
                for (int i = 0; i < 32; i++) {
                    st = p_NtQueryDirectoryObject(d, buf.b, sizeof(buf.b), TRUE, i == 0, &ctx, &ret);
                    if (st != 0) break;   /* STATUS_NO_MORE_ENTRIES or error */
                    const SW_US *e = (const SW_US *)buf.b;
                    sum += fnv(e[0].Buffer, e[0].Length) ^ (fnv(e[1].Buffer, e[1].Length) * 31u);
                    n++;
                }
                snprintf(val, sizeof(val), "qdir:%u:%u:%08lX:%d:%08X", tgt, s, (unsigned long)st, n, sum);
            }
        } else if (op == 5) {
            uint32_t mi = rng_u32(3);
            SW_US tgt;
            WCHAR tb[128];
            memset(tb, 0, sizeof(tb));
            tgt.Length = 0;
            tgt.MaximumLength = (USHORT)kSlMax[mi];
            tgt.Buffer = tb;
            ULONG ret = 0;
            st = p_NtQuerySymbolicLinkObject(h[s], &tgt, &ret);
            snprintf(val, sizeof(val), "qlink:%u:%lu:%08lX:%u:%lu:%08X", s, (unsigned long)kSlMax[mi],
                     (unsigned long)st, (unsigned)tgt.Length, (unsigned long)ret,
                     st >= 0 ? fnv(tb, tgt.Length < sizeof(tb) ? tgt.Length : sizeof(tb)) : 0u);
        } else if (op == 7) {
            uint32_t di = rng_u32(4);
            uint32_t per = rng_u32(2);
            LARGE_INTEGER due;
            due.QuadPart = di < 3 ? kDue[di] : 0;
            BOOLEAN prev = 7;
            st = p_NtSetTimer(h[s], di < 3 ? &due : NULL, NULL, NULL, FALSE, per ? 100000 : 0, &prev);
            snprintf(val, sizeof(val), "settimer:%u:%u:%u:%08lX:%d", s, di, per, (unsigned long)st,
                     st >= 0 ? (int)prev : -1);
        } else if (op == 8) {
            uint32_t sub = rng_u32(4);
            if (sub == 0) {
                BOOLEAN prev = 7;
                st = p_NtCancelTimer(h[s], &prev);
                snprintf(val, sizeof(val), "canceltimer:%u:%08lX:%d", s, (unsigned long)st, st >= 0 ? (int)prev : -1);
            } else if (sub == 1) {
                DWORD w = h[s] ? WaitForSingleObject(h[s], 0) : 0xFFFFu;
                snprintf(val, sizeof(val), "waittimer:%u:%08lX", s, (unsigned long)w);
            } else {
                /* TIMER_BASIC_INFORMATION: LARGE_INTEGER RemainingTime + BOOLEAN TimerState (16 bytes). */
                struct { LARGE_INTEGER rem; BOOLEAN state; } tbi;
                memset(&tbi, 0, sizeof(tbi));
                ULONG ret = 0;
                int cls = sub == 3 ? 1 : 0;
                ULONG len = sub == 3 ? (ULONG)sizeof(tbi) : (ULONG)(ni == 0 ? 4 : sizeof(tbi));
                st = p_NtQueryTimer(h[s], cls, &tbi, len, &ret);
                int sign = tbi.rem.QuadPart > 0 ? 1 : tbi.rem.QuadPart < 0 ? -1 : 0;
                snprintf(val, sizeof(val), "qtimer:%u:%d:%lu:%08lX:%lu:%d:%d", s, cls, (unsigned long)len,
                         (unsigned long)st, (unsigned long)ret, st >= 0 ? (int)tbi.state : -1, st >= 0 ? sign : 9);
            }
        } else if (op == 9) {
            uint32_t sub = rng_u32(4);
            uint32_t ki = rng_u32(3);
            LARGE_INTEGER zero;
            zero.QuadPart = 0;
            if (sub == 0) {
                named = named == 1;
                oa_init(&oa, &us, named ? root : NULL, named ? kNames[ni] : NULL, kAttrs[ai]);
                st = p_NtCreateKeyedEvent(&nh, 0x000F0003u /* KEYEDEVENT_ALL_ACCESS */, &oa, ki == 1 ? 1u : 0u);
                if (h[s]) p_NtClose(h[s]);
                h[s] = st >= 0 ? nh : NULL;
                snprintf(val, sizeof(val), "mkkeyed:%u:%d:%u:%u:%08lX", s, named != 0, ni, ki == 1, (unsigned long)st);
            } else {
                HANDLE kh = sub == 3 ? NULL : h[s];
                if (sub == 2) st = p_NtWaitForKeyedEvent(kh, (void *)kKeys[ki], FALSE, &zero);
                else st = p_NtReleaseKeyedEvent(kh, (void *)kKeys[ki], FALSE, &zero);
                snprintf(val, sizeof(val), "%s:%u:%u:%08lX", sub == 2 ? "waitkeyed" : sub == 3 ? "relkeyed_null" : "relkeyed",
                         s, ki, (unsigned long)st);
            }
        } else if (op == 10) {
            uint32_t ci = rng_u32(5);
            uint32_t tgt = rng_u32(4);
            HANDLE qh = tgt == 0 ? root : tgt == 1 ? NULL : h[s];
            static const int kCls[5] = { 0, 1, 2, 77, 0 };
            ULONG len = ci == 4 ? 4 : (ULONG)sizeof(buf.b);
            ULONG ret = 0;
            st = p_NtQueryObject(qh, kCls[ci], buf.b, len, &ret);
            char det[96] = "-";
            if (st >= 0 && ci == 0) {
                ULONG v[3];
                memcpy(v, buf.b, sizeof(v));
                snprintf(det, sizeof(det), "attr%lX:acc%08lX:hc%lu:ret%lu", (unsigned long)v[0], (unsigned long)v[1],
                         (unsigned long)v[2], (unsigned long)ret);
            } else if (st >= 0 && (ci == 1 || ci == 2)) {
                const SW_US *n = (const SW_US *)buf.b;
                size_t j = 0;
                if (ci == 2 && n->Buffer)
                    for (; j < n->Length / sizeof(WCHAR) && j < 40; j++) det[j] = (char)(n->Buffer[j] < 128 ? n->Buffer[j] : '?');
                if (ci == 2) det[j] = 0;
                else snprintf(det, sizeof(det), "len%u:%08X", (unsigned)n->Length, n->Buffer ? fnv(n->Buffer, n->Length) : 0u);
            }
            snprintf(val, sizeof(val), "qobj:%u:%u:%d:%08lX:%s", tgt, s, kCls[ci], (unsigned long)st, det);
        } else {
            st = p_NtClose(h[s]);
            h[s] = NULL;
            snprintf(val, sizeof(val), "close:%u:%08lX", s, (unsigned long)st);
        }
        emit(k, val, "0", "-");
    }
    for (int i = 0; i < 3; i++)
        if (h[i]) p_NtClose(h[i]);
    if (root) p_NtClose(root);
}

/* =========================================================================
 * DOMAIN 2: Tokens, privileges, security descriptors, ACLs, AccessCheck (200 steps)
 * ========================================================================= */
/* Only SIDs whose token membership is host-independent: Everyone (always), LocalSystem and a
 * fabricated domain SID (never in a user token). */
typedef union { BYTE b[28]; DWORD align; } SW_SID;
static SW_SID g_sids[3] = {
    { { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 } },
    { { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 } },
    { { 1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xA0, 0x0F, 0, 0 } } };

static int tok_fixed_len(uint32_t cls)
{
    switch (cls) {
    case 7: case 8: case 9: case 10: case 12: case 15: case 17: case 18: case 20: case 21: case 23: case 24:
    case 26: case 29:
        return 1;
    default:
        return 0;
    }
}

static void fuzz_nt_sec_tok(void)
{
    g_rng = 0x5345435F544F4B31ULL;
    const uint64_t dom_seed = g_rng;
    HMODULE hA = LoadLibraryA("advapi32.dll");
    BOOL (WINAPI *p_OpenProcessToken)(HANDLE, DWORD, HANDLE *);
    BOOL (WINAPI *p_DuplicateTokenEx)(HANDLE, DWORD, SECURITY_ATTRIBUTES *, SECURITY_IMPERSONATION_LEVEL, TOKEN_TYPE,
                                      HANDLE *);
    BOOL (WINAPI *p_CreateRestrictedToken)(HANDLE, DWORD, DWORD, SID_AND_ATTRIBUTES *, DWORD, LUID_AND_ATTRIBUTES *,
                                           DWORD, SID_AND_ATTRIBUTES *, HANDLE *);
    BOOL (WINAPI *p_GetTokenInformation)(HANDLE, TOKEN_INFORMATION_CLASS, void *, DWORD, DWORD *);
    BOOL (WINAPI *p_LookupPrivilegeValueW)(LPCWSTR, LPCWSTR, LUID *);
    BOOL (WINAPI *p_LookupPrivilegeNameW)(LPCWSTR, LUID *, LPWSTR, DWORD *);
    BOOL (WINAPI *p_InitializeSecurityDescriptor)(PSECURITY_DESCRIPTOR, DWORD);
    BOOL (WINAPI *p_SetSecurityDescriptorOwner)(PSECURITY_DESCRIPTOR, PSID, BOOL);
    BOOL (WINAPI *p_SetSecurityDescriptorGroup)(PSECURITY_DESCRIPTOR, PSID, BOOL);
    BOOL (WINAPI *p_SetSecurityDescriptorDacl)(PSECURITY_DESCRIPTOR, BOOL, PACL, BOOL);
    BOOL (WINAPI *p_GetSecurityDescriptorControl)(PSECURITY_DESCRIPTOR, SECURITY_DESCRIPTOR_CONTROL *, DWORD *);
    DWORD (WINAPI *p_GetSecurityDescriptorLength)(PSECURITY_DESCRIPTOR);
    BOOL (WINAPI *p_IsValidSecurityDescriptor)(PSECURITY_DESCRIPTOR);
    BOOL (WINAPI *p_InitializeAcl)(PACL, DWORD, DWORD);
    BOOL (WINAPI *p_AddAccessAllowedAce)(PACL, DWORD, DWORD, PSID);
    BOOL (WINAPI *p_AddAccessDeniedAce)(PACL, DWORD, DWORD, PSID);
    BOOL (WINAPI *p_GetAclInformation)(PACL, void *, DWORD, ACL_INFORMATION_CLASS);
    BOOL (WINAPI *p_GetAce)(PACL, DWORD, void **);
    BOOL (WINAPI *p_AccessCheck)(PSECURITY_DESCRIPTOR, HANDLE, DWORD, GENERIC_MAPPING *, PRIVILEGE_SET *, DWORD *,
                                 DWORD *, BOOL *);
    BOOL (WINAPI *p_MakeSelfRelativeSD)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, DWORD *);
    BOOL (WINAPI *p_MakeAbsoluteSD)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, DWORD *, PACL, DWORD *, PACL, DWORD *,
                                    PSID, DWORD *, PSID, DWORD *);
    LOAD(hA, OpenProcessToken);
    LOAD(hA, DuplicateTokenEx);
    LOAD(hA, CreateRestrictedToken);
    LOAD(hA, GetTokenInformation);
    LOAD(hA, LookupPrivilegeValueW);
    LOAD(hA, LookupPrivilegeNameW);
    LOAD(hA, InitializeSecurityDescriptor);
    LOAD(hA, SetSecurityDescriptorOwner);
    LOAD(hA, SetSecurityDescriptorGroup);
    LOAD(hA, SetSecurityDescriptorDacl);
    LOAD(hA, GetSecurityDescriptorControl);
    LOAD(hA, GetSecurityDescriptorLength);
    LOAD(hA, IsValidSecurityDescriptor);
    LOAD(hA, InitializeAcl);
    LOAD(hA, AddAccessAllowedAce);
    LOAD(hA, AddAccessDeniedAce);
    LOAD(hA, GetAclInformation);
    LOAD(hA, GetAce);
    LOAD(hA, AccessCheck);
    LOAD(hA, MakeSelfRelativeSD);
    LOAD(hA, MakeAbsoluteSD);
    if (!p_OpenProcessToken || !p_DuplicateTokenEx || !p_CreateRestrictedToken || !p_GetTokenInformation ||
        !p_LookupPrivilegeValueW || !p_LookupPrivilegeNameW || !p_InitializeSecurityDescriptor ||
        !p_SetSecurityDescriptorOwner || !p_SetSecurityDescriptorGroup || !p_SetSecurityDescriptorDacl ||
        !p_GetSecurityDescriptorControl || !p_GetSecurityDescriptorLength || !p_IsValidSecurityDescriptor ||
        !p_InitializeAcl || !p_AddAccessAllowedAce || !p_AddAccessDeniedAce || !p_GetAclInformation || !p_GetAce ||
        !p_AccessCheck || !p_MakeSelfRelativeSD || !p_MakeAbsoluteSD) {
        printf("# nt_sec_tok: missing advapi32 exports\n");
        return;
    }

    HANDLE tok[4] = { NULL, NULL, NULL, NULL };
    BOOL ok0 = p_OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &tok[0]);
    if (!ok0) tok[0] = NULL;
    SECURITY_DESCRIPTOR sd;
    static DWORD acl_buf[64];
    PACL acl = (PACL)acl_buf;
    /* A fixed impersonation token (outside the fuzzed slots) and an SD owned by Everyone with an
     * Everyone-read DACL, so AccessCheck rows exercise real decisions. */
    HANDLE imp = NULL;
    BOOL ok1 = ok0 && p_DuplicateTokenEx(tok[0], TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE, NULL,
                                         SecurityImpersonation, TokenImpersonation, &imp);
    if (!ok1) imp = NULL;
    BOOL sd_ok = p_InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) &&
                 p_InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION) &&
                 p_AddAccessAllowedAce(acl, ACL_REVISION, 0x120089, (PSID)&g_sids[0]) &&
                 p_SetSecurityDescriptorOwner(&sd, (PSID)&g_sids[0], FALSE) &&
                 p_SetSecurityDescriptorGroup(&sd, (PSID)&g_sids[0], FALSE) &&
                 p_SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE);
    printf("# nt_sec_tok: token=%d imp=%d sd=%d\n", ok0, ok1, sd_ok);

    static const DWORD kOpenAcc[4] = { TOKEN_QUERY, TOKEN_QUERY | TOKEN_DUPLICATE,
                                       TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE | TOKEN_QUERY_SOURCE, 0 };
    static const DWORD kDupAcc[3] = { MAXIMUM_ALLOWED, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE, TOKEN_QUERY };
    static const DWORD kRestrFlags[5] = { 0, DISABLE_MAX_PRIVILEGE, SANDBOX_INERT, LUA_TOKEN, WRITE_RESTRICTED };
    static const WCHAR *kPrivs[7] = { L"SeShutdownPrivilege", L"SeDebugPrivilege", L"SeChangeNotifyPrivilege",
                                      L"sechangenotifyprivilege", L"SeNoSuchPrivilege", L"",
                                      L"SeDelegateSessionUserImpersonatePrivilege" };
    static const DWORD kCch[3] = { 0, 5, 64 };
    static const DWORD kMasks[6] = { 1, 2, 0x120089, READ_CONTROL, GENERIC_ALL, 0x1F01FF };
    static const DWORD kAceRev[3] = { ACL_REVISION, ACL_REVISION_DS, 9 };
    static const DWORD kAclSize[4] = { 8, 4, 64, 256 };
    static const DWORD kDesired[8] = { 1, 2, 0x120089, MAXIMUM_ALLOWED, GENERIC_READ, READ_CONTROL, WRITE_DAC, 0 };
    static const DWORD kPsLen[3] = { sizeof(PRIVILEGE_SET), 0, 64 };
    GENERIC_MAPPING map = { 0x120089, 0x120116, 0x1200A0, 0x1F01FF };

    for (int step = 0; step < 200; step++) {
        step_seed(dom_seed, step);
        char k[48], val[192], e[16];
        snprintf(k, sizeof(k), "fuzz.nt_sec_tok.%03d", step);
        uint32_t op = rng_u32(11);
        uint32_t a = rng_u32(4);
        uint32_t b = rng_u32(4);
        DWORD gle = 0;
        SetLastError(0);

        if (op == 0) {
            uint32_t ai = rng_u32(4);
            HANDLE t = NULL;
            BOOL r = p_OpenProcessToken(GetCurrentProcess(), kOpenAcc[ai], &t);
            gle = r ? 0 : GetLastError();
            if (tok[a]) CloseHandle(tok[a]);
            tok[a] = r ? t : NULL;
            snprintf(val, sizeof(val), "open:%u:%u:%d", a, ai, (int)r);
        } else if (op == 1) {
            uint32_t ai = rng_u32(3);
            uint32_t lvl = rng_u32(4);
            uint32_t ty = rng_u32(2);
            HANDLE t = NULL;
            BOOL r = p_DuplicateTokenEx(tok[a], kDupAcc[ai], NULL, (SECURITY_IMPERSONATION_LEVEL)lvl,
                                        (TOKEN_TYPE)(ty + 1), &t);
            gle = r ? 0 : GetLastError();
            if (r) { if (tok[b]) CloseHandle(tok[b]); tok[b] = t; }
            snprintf(val, sizeof(val), "dup:%u->%u:%u:%u:%u:%d", a, b, ai, lvl, ty + 1, (int)r);
        } else if (op == 2) {
            uint32_t fi = rng_u32(5);
            uint32_t dis = rng_u32(2);
            uint32_t res = rng_u32(2);
            SID_AND_ATTRIBUTES sa;
            sa.Sid = (PSID)&g_sids[0];
            sa.Attributes = 0;
            HANDLE t = NULL;
            BOOL r = p_CreateRestrictedToken(tok[a], kRestrFlags[fi], dis, dis ? &sa : NULL, 0, NULL, res,
                                             res ? &sa : NULL, &t);
            gle = r ? 0 : GetLastError();
            if (r) { if (tok[b]) CloseHandle(tok[b]); tok[b] = t; }
            snprintf(val, sizeof(val), "restrict:%u->%u:%u:%u:%u:%d", a, b, fi, dis, res, (int)r);
        } else if (op == 3) {
            uint32_t cls = rng_u32(31);
            if (cls == 19) {
                /* TokenLinkedToken depends on the host UAC configuration and returns a handle. */
                snprintf(val, sizeof(val), "tokinfo:%u:19:skip", a);
            } else {
                DWORD len1 = 0, len2 = 0;
                BOOL r1 = p_GetTokenInformation(tok[a], (TOKEN_INFORMATION_CLASS)cls, NULL, 0, &len1);
                DWORD g1 = r1 ? 0 : GetLastError();
                static DWORD info[1024];
                BOOL r2 = FALSE;
                DWORD g2 = 0;
                if (len1 && len1 <= sizeof(info)) {
                    memset(info, 0, sizeof(info));
                    SetLastError(0);
                    r2 = p_GetTokenInformation(tok[a], (TOKEN_INFORMATION_CLASS)cls, info, len1, &len2);
                    g2 = r2 ? 0 : GetLastError();
                }
                int fixed = tok_fixed_len(cls);
                long v = -1;
                if (r2 && (cls == 8 || cls == 9 || cls == 15 || cls == 21 || cls == 26 || cls == 29)) v = (long)info[0];
                snprintf(val, sizeof(val), "tokinfo:%u:%u:%d:%lu:%s%lu:%d:%lu:%d:%ld", a, cls, (int)r1,
                         (unsigned long)g1, fixed ? "" : "v", fixed ? (unsigned long)len1 : (unsigned long)(len1 != 0),
                         (int)r2, (unsigned long)g2, r2 ? len2 == len1 : -1, v);
            }
        } else if (op == 4) {
            uint32_t pi = rng_u32(7);
            LUID luid = { 0, 0 };
            BOOL r = p_LookupPrivilegeValueW(NULL, kPrivs[pi], &luid);
            gle = r ? 0 : GetLastError();
            snprintf(val, sizeof(val), "privval:%u:%d:%lu:%ld", pi, (int)r, (unsigned long)luid.LowPart,
                     (long)luid.HighPart);
        } else if (op == 5) {
            uint32_t lo = rng_u32(41);
            uint32_t ci = rng_u32(3);
            LUID luid = { lo, 0 };
            WCHAR name[64];
            memset(name, 0, sizeof(name));
            DWORD cch = kCch[ci];
            BOOL r = p_LookupPrivilegeNameW(NULL, &luid, name, &cch);
            gle = r ? 0 : GetLastError();
            snprintf(val, sizeof(val), "privname:%u:%lu:%d:%lu:%08X", lo, (unsigned long)kCch[ci], (int)r,
                     (unsigned long)cch, r ? fnv(name, wcslen(name) * sizeof(WCHAR)) : 0u);
        } else if (op == 6) {
            /* Re-init and NULL owner/group are rare so the SD stays AccessCheck-valid most of the time. */
            uint32_t sub = rng_u32(8);
            uint32_t si = rng_u32(8);
            uint32_t def = rng_u32(2);
            PSID sid = si < 7 ? (PSID)&g_sids[si % 3] : NULL;
            BOOL r;
            if (sub == 0) r = p_InitializeSecurityDescriptor(&sd, si == 7 ? 2 : SECURITY_DESCRIPTOR_REVISION);
            else if (sub <= 2) r = p_SetSecurityDescriptorOwner(&sd, sid, (BOOL)def);
            else if (sub <= 4) r = p_SetSecurityDescriptorGroup(&sd, sid, (BOOL)def);
            else r = p_SetSecurityDescriptorDacl(&sd, si != 7, si == 0 ? NULL : acl, (BOOL)def);
            gle = r ? 0 : GetLastError();
            SECURITY_DESCRIPTOR_CONTROL ctl = 0;
            DWORD rev = 0;
            BOOL rc = p_GetSecurityDescriptorControl(&sd, &ctl, &rev);
            snprintf(val, sizeof(val), "sd:%u:%u:%u:%d:%d:%04X:%lu", sub, si, def, (int)r, (int)rc, (unsigned)ctl,
                     (unsigned long)rev);
        } else if (op == 7) {
            uint32_t sub = rng_u32(5);
            uint32_t ri = rng_u32(3);
            uint32_t mi = rng_u32(6);
            uint32_t si = rng_u32(3);
            BOOL r;
            if (sub == 0) {
                uint32_t zi = rng_u32(4);
                r = p_InitializeAcl(acl, kAclSize[zi], kAceRev[ri]);
                snprintf(val, sizeof(val), "initacl:%lu:%lu:", (unsigned long)kAclSize[zi], (unsigned long)kAceRev[ri]);
            } else if (sub <= 2) {
                r = p_AddAccessAllowedAce(acl, kAceRev[ri], kMasks[mi], (PSID)&g_sids[si]);
                snprintf(val, sizeof(val), "allow:%lu:%08lX:%u:", (unsigned long)kAceRev[ri], (unsigned long)kMasks[mi], si);
            } else {
                r = p_AddAccessDeniedAce(acl, kAceRev[ri], kMasks[mi], (PSID)&g_sids[si]);
                snprintf(val, sizeof(val), "deny:%lu:%08lX:%u:", (unsigned long)kAceRev[ri], (unsigned long)kMasks[mi], si);
            }
            gle = r ? 0 : GetLastError();
            size_t l = strlen(val);
            snprintf(val + l, sizeof(val) - l, "%d", (int)r);
        } else if (op == 8) {
            uint32_t sub = rng_u32(3);
            if (sub == 0) {
                ACL_SIZE_INFORMATION si;
                memset(&si, 0, sizeof(si));
                BOOL r = p_GetAclInformation(acl, &si, sizeof(si), AclSizeInformation);
                gle = r ? 0 : GetLastError();
                snprintf(val, sizeof(val), "aclinfo:%d:%lu:%lu:%lu", (int)r, (unsigned long)si.AceCount,
                         (unsigned long)si.AclBytesInUse, (unsigned long)si.AclBytesFree);
            } else if (sub == 1) {
                uint32_t bad = rng_u32(2);
                ACL_REVISION_INFORMATION ri;
                ri.AclRevision = 0;
                BOOL r = p_GetAclInformation(acl, &ri, bad ? 2 : sizeof(ri), bad ? (ACL_INFORMATION_CLASS)9
                                                                                 : AclRevisionInformation);
                gle = r ? 0 : GetLastError();
                snprintf(val, sizeof(val), "aclrev:%u:%d:%lu", bad, (int)r, (unsigned long)ri.AclRevision);
            } else {
                uint32_t idx = rng_u32(6);
                void *ace = NULL;
                BOOL r = p_GetAce(acl, idx, &ace);
                gle = r ? 0 : GetLastError();
                ACE_HEADER hdr = { 0, 0, 0 };
                DWORD mask = 0;
                if (r && ace) { memcpy(&hdr, ace, sizeof(hdr)); memcpy(&mask, (BYTE *)ace + 4, sizeof(mask)); }
                snprintf(val, sizeof(val), "getace:%u:%d:%u:%u:%u:%08lX", idx, (int)r, (unsigned)hdr.AceType,
                         (unsigned)hdr.AceFlags, (unsigned)hdr.AceSize, (unsigned long)mask);
            }
        } else if (op == 9) {
            uint32_t di = rng_u32(8);
            uint32_t pi = rng_u32(3);
            uint32_t ts = rng_u32(4);
            HANDLE at = ts ? imp : tok[a];   /* mostly the fixed impersonation token */
            DWORD ps[16];
            memset(ps, 0, sizeof(ps));
            DWORD pslen = kPsLen[pi];
            DWORD granted = 0xFFFFFFFFu;
            BOOL status = 2;
            BOOL r = p_AccessCheck(&sd, at, kDesired[di], &map, (PRIVILEGE_SET *)ps, &pslen, &granted, &status);
            gle = r ? 0 : GetLastError();
            snprintf(val, sizeof(val), "access:%d:%08lX:%lu:%d:%08lX:%d", ts ? 9 : (int)a, (unsigned long)kDesired[di],
                     (unsigned long)kPsLen[pi], (int)r, r ? (unsigned long)granted : 0ul, r ? (int)status : -1);
        } else {
            static DWORD rel[128], abs_sd[16], dacl[128], sacl[16], own[16], grp[16];
            DWORD len = 0;
            BOOL r1 = p_MakeSelfRelativeSD(&sd, NULL, &len);
            DWORD g1 = r1 ? 0 : GetLastError();
            DWORD len_q = len;
            BOOL r2 = FALSE;
            DWORD g2 = 0;
            if (len && len <= sizeof(rel)) {
                SetLastError(0);
                r2 = p_MakeSelfRelativeSD(&sd, rel, &len);
                g2 = r2 ? 0 : GetLastError();
            }
            char tail[96] = "-";
            if (r2) {
                DWORD sl = p_GetSecurityDescriptorLength(rel);
                BOOL valid = p_IsValidSecurityDescriptor(rel);
                DWORD dl = 0;
                BOOL r3 = p_MakeSelfRelativeSD(rel, abs_sd, &dl);
                DWORD g3 = r3 ? 0 : GetLastError();
                DWORD a1 = 0, a2 = 0, a3 = 0, a4 = 0, a5 = 0;
                BOOL r4 = p_MakeAbsoluteSD(rel, NULL, &a1, NULL, &a2, NULL, &a3, NULL, &a4, NULL, &a5);
                DWORD g4 = r4 ? 0 : GetLastError();
                BOOL r5 = FALSE;
                SECURITY_DESCRIPTOR_CONTROL ctl = 0;
                DWORD rev = 0;
                if (a1 <= sizeof(abs_sd) && a2 <= sizeof(dacl) && a3 <= sizeof(sacl) && a4 <= sizeof(own) &&
                    a5 <= sizeof(grp)) {
                    r5 = p_MakeAbsoluteSD(rel, abs_sd, &a1, (PACL)dacl, &a2, (PACL)sacl, &a3, own, &a4, grp, &a5);
                    if (r5) p_GetSecurityDescriptorControl(abs_sd, &ctl, &rev);
                }
                snprintf(tail, sizeof(tail), "%lu:%d:%d:%lu:%d:%lu:%lu,%lu,%lu,%lu,%lu:%d:%04X", (unsigned long)sl,
                         (int)valid, (int)r3, (unsigned long)g3, (int)r4, (unsigned long)g4, (unsigned long)a1,
                         (unsigned long)a2, (unsigned long)a3, (unsigned long)a4, (unsigned long)a5, (int)r5,
                         (unsigned)ctl);
            }
            snprintf(val, sizeof(val), "selfrel:%d:%lu:%lu:%d:%lu:%s", (int)r1, (unsigned long)g1, (unsigned long)len_q,
                     (int)r2, (unsigned long)g2, tail);
        }
        snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
        emit(k, val, e, "-");
    }
    for (int i = 0; i < 4; i++)
        if (tok[i]) CloseHandle(tok[i]);
    if (imp) CloseHandle(imp);
}

/* =========================================================================
 * DOMAIN 3: Registry advanced operations under HKCU\Software\TitaniaSweep58 (200 steps)
 * ========================================================================= */
#define SW_REG_ROOT L"Software\\TitaniaSweep58"

static void fuzz_reg_adv(void)
{
    g_rng = 0x5245475F41445631ULL;
    const uint64_t dom_seed = g_rng;
    HMODULE hA = LoadLibraryA("advapi32.dll");
    LONG (WINAPI *p_RegCreateKeyExW)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, SECURITY_ATTRIBUTES *, HKEY *, DWORD *);
    LONG (WINAPI *p_RegOpenKeyExW)(HKEY, LPCWSTR, DWORD, REGSAM, HKEY *);
    LONG (WINAPI *p_RegCloseKey)(HKEY);
    LONG (WINAPI *p_RegSetValueExW)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    LONG (WINAPI *p_RegQueryValueExW)(HKEY, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
    LONG (WINAPI *p_RegGetValueW)(HKEY, LPCWSTR, LPCWSTR, DWORD, DWORD *, void *, DWORD *);
    LONG (WINAPI *p_RegCopyTreeW)(HKEY, LPCWSTR, HKEY);
    LONG (WINAPI *p_RegDeleteTreeW)(HKEY, LPCWSTR);
    LONG (WINAPI *p_RegDeleteKeyW)(HKEY, LPCWSTR);
    LONG (WINAPI *p_RegDeleteValueW)(HKEY, LPCWSTR);
    LONG (WINAPI *p_RegEnumKeyExW)(HKEY, DWORD, LPWSTR, DWORD *, DWORD *, LPWSTR, DWORD *, FILETIME *);
    LONG (WINAPI *p_RegEnumValueW)(HKEY, DWORD, LPWSTR, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *);
    LONG (WINAPI *p_RegQueryInfoKeyW)(HKEY, LPWSTR, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *,
                                      DWORD *, DWORD *, FILETIME *);
    LONG (WINAPI *p_RegNotifyChangeKeyValue)(HKEY, BOOL, DWORD, HANDLE, BOOL);
    LOAD(hA, RegCreateKeyExW);
    LOAD(hA, RegOpenKeyExW);
    LOAD(hA, RegCloseKey);
    LOAD(hA, RegSetValueExW);
    LOAD(hA, RegQueryValueExW);
    LOAD(hA, RegGetValueW);
    LOAD(hA, RegCopyTreeW);
    LOAD(hA, RegDeleteTreeW);
    LOAD(hA, RegDeleteKeyW);
    LOAD(hA, RegDeleteValueW);
    LOAD(hA, RegEnumKeyExW);
    LOAD(hA, RegEnumValueW);
    LOAD(hA, RegQueryInfoKeyW);
    LOAD(hA, RegNotifyChangeKeyValue);
    if (!p_RegCreateKeyExW || !p_RegOpenKeyExW || !p_RegCloseKey || !p_RegSetValueExW || !p_RegQueryValueExW ||
        !p_RegGetValueW || !p_RegCopyTreeW || !p_RegDeleteTreeW || !p_RegDeleteKeyW || !p_RegDeleteValueW ||
        !p_RegEnumKeyExW || !p_RegEnumValueW || !p_RegQueryInfoKeyW || !p_RegNotifyChangeKeyValue) {
        printf("# reg_adv: missing advapi32 exports\n");
        return;
    }

    SetEnvironmentVariableW(L"SW58VAR", L"xyz");
    p_RegDeleteTreeW(HKEY_CURRENT_USER, SW_REG_ROOT);
    p_RegDeleteKeyW(HKEY_CURRENT_USER, SW_REG_ROOT);
    HKEY root = NULL;
    DWORD disp = 0;
    LONG st_root = p_RegCreateKeyExW(HKEY_CURRENT_USER, SW_REG_ROOT, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &root, &disp);
    printf("# reg_adv: root=%ld:%lu\n", (long)st_root, (unsigned long)disp);
    if (st_root != ERROR_SUCCESS) return;

    static const WCHAR *kSubs[8] = { L"a", L"b", L"a\\x", L"b\\y", L"v", L"v\\w", L"c", L"A" };
    static const WCHAR *kVals[7] = { L"", L"s", L"e", L"d", L"q", L"bin", L"m" };
    static const WCHAR *kTop[3] = { L"a", L"b", L"c" };
    static const DWORD kRrf[10] = { RRF_RT_REG_SZ, RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, RRF_RT_REG_SZ | RRF_NOEXPAND,
                                    RRF_RT_DWORD, RRF_RT_QWORD, RRF_RT_ANY, RRF_RT_REG_BINARY, RRF_RT_REG_MULTI_SZ,
                                    RRF_RT_DWORD | RRF_ZEROONFAILURE, 0 };
    static const DWORD kNotify[5] = { REG_NOTIFY_CHANGE_NAME, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_SECURITY,
                                      0, REG_NOTIFY_CHANGE_LAST_SET | 0x10000000u /* THREAD_AGNOSTIC */ };
    static const REGSAM kWow[4] = { 0, KEY_WOW64_64KEY, KEY_WOW64_32KEY, KEY_WOW64_64KEY | KEY_WOW64_32KEY };
    static const WCHAR s_sz[] = L"hello";
    static const WCHAR s_exp[] = L"%SW58VAR%\\p";
    static const WCHAR s_exp2[] = L"%SW58_UNDEFINED%";
    static const WCHAR s_multi[] = L"one\0two\0";

    for (int step = 0; step < 200; step++) {
        step_seed(dom_seed, step);
        char k[48], val[192];
        snprintf(k, sizeof(k), "fuzz.reg_adv.%03d", step);
        uint32_t op = rng_u32(12);
        uint32_t si = rng_u32(9);
        uint32_t vi = rng_u32(7);
        const WCHAR *sub = si < 8 ? kSubs[si] : NULL;   /* NULL = the root key itself */
        HKEY hk = NULL;
        LONG st;

        if (op == 0) {
            uint32_t vol = rng_u32(3);
            DWORD d = 0;
            st = p_RegCreateKeyExW(root, sub ? sub : L"", 0, NULL, vol == 0 ? REG_OPTION_VOLATILE : 0, KEY_ALL_ACCESS,
                                   NULL, &hk, &d);
            if (st == ERROR_SUCCESS) p_RegCloseKey(hk);
            snprintf(val, sizeof(val), "create:%u:%d:%ld:%lu", si, vol == 0, (long)st, (unsigned long)d);
        } else if (op == 1 || op == 10) {
            uint32_t ro = rng_u32(6);
            st = p_RegOpenKeyExW(root, sub, 0, ro == 0 ? KEY_READ : KEY_ALL_ACCESS, &hk);
            LONG s2 = -1;
            if (st == ERROR_SUCCESS && op == 1) {
                uint32_t dw = rng_u32(1000000);
                uint32_t bl = rng_u32(9);
                uint32_t cut = rng_u32(5);
                BYTE bin[8];
                for (uint32_t i = 0; i < 8; i++) {
                    uint32_t v = rng_u32(256);
                    bin[i] = (BYTE)v;
                }
                ULONGLONG q = ((ULONGLONG)dw << 32) | 0x5EEDu;
                DWORD type;
                const BYTE *data;
                DWORD cb;
                switch (vi) {
                case 1: type = REG_SZ; data = (const BYTE *)s_sz; cb = sizeof(s_sz); break;
                case 2: type = REG_EXPAND_SZ; data = (const BYTE *)(dw & 1 ? s_exp : s_exp2);
                        cb = dw & 1 ? sizeof(s_exp) : sizeof(s_exp2); break;
                case 3: type = REG_DWORD; data = (const BYTE *)&dw; cb = cut == 0 ? 2 : 4; break;
                case 4: type = REG_QWORD; data = (const BYTE *)&q; cb = 8; break;
                case 5: type = REG_BINARY; data = bin; cb = bl > 8 ? 8 : bl; break;
                case 6: type = REG_MULTI_SZ; data = (const BYTE *)s_multi; cb = sizeof(s_multi); break;
                default: type = REG_SZ; data = (const BYTE *)s_exp; cb = sizeof(s_exp); break;
                }
                s2 = p_RegSetValueExW(hk, kVals[vi], 0, type, data, cb);
                snprintf(val, sizeof(val), "set:%u:%u:%u:%lu:%ld:%ld", si, vi, ro == 0, (unsigned long)cb, (long)st,
                         (long)s2);
            } else if (st == ERROR_SUCCESS) {
                s2 = p_RegDeleteValueW(hk, kVals[vi]);
                snprintf(val, sizeof(val), "delval:%u:%u:%u:%ld:%ld", si, vi, ro == 0, (long)st, (long)s2);
            } else {
                snprintf(val, sizeof(val), "%s:%u:%u:%ld", op == 1 ? "set" : "delval", si, vi, (long)st);
            }
            if (st == ERROR_SUCCESS) p_RegCloseKey(hk);
        } else if (op == 2) {
            uint32_t ci = rng_u32(3);
            static const DWORD kCb[3] = { 0, 2, 512 };
            BYTE data[512];
            memset(data, 0, sizeof(data));
            DWORD type = 0xFFFF, cb = kCb[ci];
            st = p_RegOpenKeyExW(root, sub, 0, KEY_READ, &hk);
            LONG s2 = -1;
            if (st == ERROR_SUCCESS) {
                s2 = p_RegQueryValueExW(hk, kVals[vi], NULL, &type, ci == 0 ? NULL : data, &cb);
                p_RegCloseKey(hk);
            }
            snprintf(val, sizeof(val), "query:%u:%u:%lu:%ld:%ld:%lu:%lu:%08X", si, vi, (unsigned long)kCb[ci], (long)st,
                     (long)s2, s2 == ERROR_SUCCESS || s2 == ERROR_MORE_DATA ? (unsigned long)type : 0ul,
                     (unsigned long)cb, s2 == ERROR_SUCCESS && ci ? fnv(data, cb < 512 ? cb : 512) : 0u);
        } else if (op == 3) {
            uint32_t fi = rng_u32(10);
            uint32_t small = rng_u32(4);
            BYTE data[256];
            memset(data, 0xCC, sizeof(data));
            DWORD type = 0xFFFF, cb = small == 0 ? 2 : sizeof(data);
            st = p_RegGetValueW(root, sub, kVals[vi], kRrf[fi], &type, data, &cb);
            snprintf(val, sizeof(val), "getval:%u:%u:%u:%u:%ld:%lu:%lu:%08X", si, vi, fi, small == 0, (long)st,
                     st == ERROR_SUCCESS || st == ERROR_MORE_DATA ? (unsigned long)type : 0ul, (unsigned long)cb,
                     st == ERROR_SUCCESS || fi == 8 ? fnv(data, small == 0 ? 2 : (cb < sizeof(data) ? cb : sizeof(data))) : 0u);
        } else if (op == 4) {
            /* Copy between distinct top-level keys only (never into its own subtree). */
            uint32_t s1 = rng_u32(3);
            uint32_t d1 = rng_u32(2);
            uint32_t form = rng_u32(2);
            uint32_t dst = (s1 + 1 + d1) % 3;
            HKEY hs = NULL, hd = NULL;
            LONG a1 = form ? ERROR_SUCCESS : p_RegOpenKeyExW(root, kTop[s1], 0, KEY_READ, &hs);
            LONG a2 = p_RegCreateKeyExW(root, kTop[dst], 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hd, NULL);
            st = -1;
            if (a1 == ERROR_SUCCESS && a2 == ERROR_SUCCESS)
                st = p_RegCopyTreeW(form ? root : hs, form ? kTop[s1] : NULL, hd);
            if (hs) p_RegCloseKey(hs);
            if (hd) p_RegCloseKey(hd);
            snprintf(val, sizeof(val), "copytree:%u->%u:%u:%ld:%ld:%ld", s1, dst, form, (long)a1, (long)a2, (long)st);
        } else if (op == 5) {
            uint32_t self = rng_u32(4);
            if (self == 0 && sub) {
                st = p_RegOpenKeyExW(root, sub, 0, KEY_ALL_ACCESS, &hk);
                LONG s2 = -1;
                if (st == ERROR_SUCCESS) { s2 = p_RegDeleteTreeW(hk, NULL); p_RegCloseKey(hk); }
                snprintf(val, sizeof(val), "deltree_contents:%u:%ld:%ld", si, (long)st, (long)s2);
            } else {
                st = p_RegDeleteTreeW(root, sub ? sub : L"sw58_missing");
                snprintf(val, sizeof(val), "deltree:%u:%ld", si, (long)st);
            }
        } else if (op == 6) {
            uint32_t small = rng_u32(4);
            st = p_RegOpenKeyExW(root, sub, 0, KEY_READ, &hk);
            int nk = 0, nv = 0;
            uint32_t hkeys = 0, hvals = 0;
            LONG ek = 0, ev = 0;
            if (st == ERROR_SUCCESS) {
                for (DWORD i = 0; i < 64; i++) {
                    WCHAR name[64];
                    DWORD cch = small == 0 ? 1 : 64;
                    ek = p_RegEnumKeyExW(hk, i, name, &cch, NULL, NULL, NULL, NULL);
                    if (ek != ERROR_SUCCESS) break;
                    hkeys = hkeys * 31u + fnv(name, cch * sizeof(WCHAR));
                    nk++;
                }
                for (DWORD i = 0; i < 64; i++) {
                    WCHAR name[64];
                    DWORD cch = 64, type = 0, cb = 0;
                    ev = p_RegEnumValueW(hk, i, name, &cch, NULL, &type, NULL, &cb);
                    if (ev != ERROR_SUCCESS) break;
                    hvals = hvals * 31u + (fnv(name, cch * sizeof(WCHAR)) ^ (type << 24) ^ cb);
                    nv++;
                }
                p_RegCloseKey(hk);
            }
            snprintf(val, sizeof(val), "enum:%u:%u:%ld:%d:%ld:%08X:%d:%ld:%08X", si, small == 0, (long)st, nk, (long)ek,
                     hkeys, nv, (long)ev, hvals);
        } else if (op == 7) {
            st = p_RegOpenKeyExW(root, sub, 0, KEY_READ, &hk);
            DWORD n[6] = { 0, 0, 0, 0, 0, 0 };
            LONG s2 = -1;
            if (st == ERROR_SUCCESS) {
                s2 = p_RegQueryInfoKeyW(hk, NULL, NULL, NULL, &n[0], &n[1], &n[2], &n[3], &n[4], &n[5], NULL, NULL);
                p_RegCloseKey(hk);
            }
            snprintf(val, sizeof(val), "info:%u:%ld:%ld:%lu,%lu,%lu,%lu,%lu,%lu", si, (long)st, (long)s2,
                     (unsigned long)n[0], (unsigned long)n[1], (unsigned long)n[2], (unsigned long)n[3],
                     (unsigned long)n[4], (unsigned long)n[5]);
        } else if (op == 8) {
            /* Fresh event + key handle per notification so a late signal never leaks into a later step. */
            uint32_t fi = rng_u32(5);
            uint32_t tree = rng_u32(2);
            uint32_t trig = rng_u32(3);
            uint32_t noev = rng_u32(8);
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            st = p_RegOpenKeyExW(root, NULL, 0, KEY_NOTIFY | KEY_READ, &hk);
            LONG s2 = -1;
            DWORD w = 0xFFFF;
            if (st == ERROR_SUCCESS && ev) {
                s2 = p_RegNotifyChangeKeyValue(hk, (BOOL)tree, kNotify[fi], noev == 0 ? NULL : ev, TRUE);
                if (s2 == ERROR_SUCCESS) {
                    DWORD dv = (DWORD)step;
                    if (trig == 1) p_RegSetValueExW(root, L"notify", 0, REG_DWORD, (const BYTE *)&dv, sizeof(dv));
                    if (trig == 2) {
                        HKEY ha = NULL;
                        if (p_RegCreateKeyExW(root, L"a", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &ha, NULL) == ERROR_SUCCESS) {
                            p_RegSetValueExW(ha, L"notify", 0, REG_DWORD, (const BYTE *)&dv, sizeof(dv));
                            p_RegCloseKey(ha);
                        }
                    }
                    w = WaitForSingleObject(ev, trig ? 200 : 0);
                }
            }
            if (hk) p_RegCloseKey(hk);
            if (ev) CloseHandle(ev);
            snprintf(val, sizeof(val), "notify:%u:%u:%u:%d:%ld:%ld:%08lX", fi, tree, trig, noev == 0, (long)st,
                     (long)s2, (unsigned long)w);
        } else if (op == 9) {
            uint32_t wi = rng_u32(4);
            WCHAR path[96] = SW_REG_ROOT;
            if (sub) { wcscat(path, L"\\"); wcscat(path, sub); }
            st = p_RegOpenKeyExW(HKEY_CURRENT_USER, path, 0, KEY_READ | kWow[wi], &hk);
            if (st == ERROR_SUCCESS) p_RegCloseKey(hk);
            snprintf(val, sizeof(val), "openwow:%u:%u:%ld", si, wi, (long)st);
        } else {
            /* Writes through a read-only handle and invalid arguments. */
            uint32_t which = rng_u32(3);
            DWORD dv = 1;
            if (which == 0) {
                st = p_RegOpenKeyExW(root, NULL, 0, KEY_READ, &hk);
                LONG s2 = st == ERROR_SUCCESS ? p_RegSetValueExW(hk, L"ro", 0, REG_DWORD, (const BYTE *)&dv, 4) : -1;
                if (st == ERROR_SUCCESS) p_RegCloseKey(hk);
                snprintf(val, sizeof(val), "ro_set:%ld:%ld", (long)st, (long)s2);
            } else if (which == 1) {
                st = p_RegSetValueExW(root, L"badtype", 0, REG_DWORD, NULL, 4);
                snprintf(val, sizeof(val), "null_data:%ld", (long)st);
            } else {
                DWORD cb = 4;
                st = p_RegGetValueW(root, NULL, L"sw58_missing", RRF_RT_ANY, NULL, NULL, &cb);
                snprintf(val, sizeof(val), "missing:%ld:%lu", (long)st, (unsigned long)cb);
            }
        }
        emit(k, val, "0", "-");
    }

    p_RegCloseKey(root);
    LONG d1 = p_RegDeleteTreeW(HKEY_CURRENT_USER, SW_REG_ROOT);
    LONG d2 = p_RegDeleteKeyW(HKEY_CURRENT_USER, SW_REG_ROOT);
    printf("# reg_adv: cleanup=%ld:%ld\n", (long)d1, (long)(d2 == ERROR_FILE_NOT_FOUND ? 0 : d2));
}

/* =========================================================================
 * DOMAIN 4: RTL compression, CRC32, bitmaps, SLists (200 steps)
 * ========================================================================= */
typedef struct { ULONG SizeOfBitMap; ULONG *Buffer; } SW_BITMAP;
typedef struct { SLIST_ENTRY e; int id; } SW_SENTRY;
static SLIST_HEADER g_slh;
static SW_SENTRY g_sent[8];

static unsigned char g_src[8192], g_cmp[16384], g_out[8192];

static void fill_src(uint32_t kind, uint32_t n)
{
    static const char kText[] = "Titania sweep 58 compression ";
    for (uint32_t i = 0; i < n; i++) {
        uint32_t r = rng_u32(256);
        if (kind == 0) g_src[i] = (unsigned char)r;
        else if (kind == 1) g_src[i] = (unsigned char)kText[i % (sizeof(kText) - 1)];
        else if (kind == 2) g_src[i] = 0;
        else g_src[i] = (unsigned char)((i / 64) & 1 ? r & 3 : 0x41);
    }
}

static void fuzz_rtl_comp(void)
{
    g_rng = 0x52544C434F4D5031ULL;
    const uint64_t dom_seed = g_rng;
    HMODULE hN = GetModuleHandleA("ntdll.dll");
    NTSTATUS (WINAPI *p_RtlGetCompressionWorkSpaceSize)(USHORT, ULONG *, ULONG *);
    NTSTATUS (WINAPI *p_RtlCompressBuffer)(USHORT, UCHAR *, ULONG, UCHAR *, ULONG, ULONG, ULONG *, void *);
    NTSTATUS (WINAPI *p_RtlDecompressBuffer)(USHORT, UCHAR *, ULONG, UCHAR *, ULONG, ULONG *);
    NTSTATUS (WINAPI *p_RtlDecompressBufferEx)(USHORT, UCHAR *, ULONG, UCHAR *, ULONG, ULONG *, void *);
    NTSTATUS (WINAPI *p_RtlDecompressFragment)(USHORT, UCHAR *, ULONG, UCHAR *, ULONG, ULONG, ULONG *, void *);
    DWORD    (WINAPI *p_RtlComputeCrc32)(DWORD, const BYTE *, INT);
    void     (WINAPI *p_RtlInitializeBitMap)(SW_BITMAP *, ULONG *, ULONG);
    void     (WINAPI *p_RtlSetBits)(SW_BITMAP *, ULONG, ULONG);
    void     (WINAPI *p_RtlClearBits)(SW_BITMAP *, ULONG, ULONG);
    ULONG    (WINAPI *p_RtlFindClearBitsAndSet)(SW_BITMAP *, ULONG, ULONG);
    ULONG    (WINAPI *p_RtlNumberOfSetBits)(SW_BITMAP *);
    BOOLEAN  (WINAPI *p_RtlAreBitsSet)(SW_BITMAP *, ULONG, ULONG);
    void     (WINAPI *p_RtlInitializeSListHead)(SLIST_HEADER *);
    SLIST_ENTRY *(WINAPI *p_RtlInterlockedPushEntrySList)(SLIST_HEADER *, SLIST_ENTRY *);
    SLIST_ENTRY *(WINAPI *p_RtlInterlockedPopEntrySList)(SLIST_HEADER *);
    SLIST_ENTRY *(WINAPI *p_RtlInterlockedFlushSList)(SLIST_HEADER *);
    WORD     (WINAPI *p_RtlQueryDepthSList)(SLIST_HEADER *);
    LOAD(hN, RtlGetCompressionWorkSpaceSize);
    LOAD(hN, RtlCompressBuffer);
    LOAD(hN, RtlDecompressBuffer);
    LOAD(hN, RtlDecompressBufferEx);
    LOAD(hN, RtlDecompressFragment);
    LOAD(hN, RtlComputeCrc32);
    LOAD(hN, RtlInitializeBitMap);
    LOAD(hN, RtlSetBits);
    LOAD(hN, RtlClearBits);
    LOAD(hN, RtlFindClearBitsAndSet);
    LOAD(hN, RtlNumberOfSetBits);
    LOAD(hN, RtlAreBitsSet);
    LOAD(hN, RtlInitializeSListHead);
    LOAD(hN, RtlInterlockedPushEntrySList);
    LOAD(hN, RtlInterlockedPopEntrySList);
    LOAD(hN, RtlInterlockedFlushSList);
    LOAD(hN, RtlQueryDepthSList);
    if (!p_RtlGetCompressionWorkSpaceSize || !p_RtlCompressBuffer || !p_RtlDecompressBuffer ||
        !p_RtlDecompressFragment || !p_RtlComputeCrc32 || !p_RtlInitializeBitMap || !p_RtlSetBits || !p_RtlClearBits ||
        !p_RtlFindClearBitsAndSet || !p_RtlNumberOfSetBits || !p_RtlAreBitsSet || !p_RtlInitializeSListHead ||
        !p_RtlInterlockedPushEntrySList || !p_RtlInterlockedPopEntrySList || !p_RtlInterlockedFlushSList ||
        !p_RtlQueryDepthSList) {
        printf("# rtl_comp: missing ntdll exports\n");
        return;
    }

    /* Workspaces per format (LZNT1=2, XPRESS=3, XPRESS_HUFF=4) x engine (standard, maximum). */
    void *ws[3][2];
    void *ws_max = NULL;   /* largest workspace: safe for formats whose size is unknown here */
    ULONG ws_max_sz = 0;
    int ws_ok = 1;
    for (int f = 0; f < 3; f++)
        for (int e = 0; e < 2; e++) {
            ULONG w1 = 0, w2 = 0;
            NTSTATUS st = p_RtlGetCompressionWorkSpaceSize((USHORT)((f + 2) | (e ? 0x100 : 0)), &w1, &w2);
            ULONG sz = w1 > w2 ? w1 : w2;
            ws[f][e] = (st >= 0 && sz && sz < (64u << 20)) ? malloc(sz) : NULL;
            if (!ws[f][e]) ws_ok = 0;
            else if (sz > ws_max_sz) { ws_max = ws[f][e]; ws_max_sz = sz; }
        }
    printf("# rtl_comp: workspaces=%d\n", ws_ok);

    ULONG bm_buf[8];
    memset(bm_buf, 0, sizeof(bm_buf));
    SW_BITMAP bm;
    p_RtlInitializeBitMap(&bm, bm_buf, 256);
    p_RtlInitializeSListHead(&g_slh);
    int inlist[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
    for (int i = 0; i < 8; i++) g_sent[i].id = i;
    DWORD crc = 0;

    static const ULONG kSizes[5] = { 1, 100, 1000, 4096, 8192 };
    static const USHORT kBadFmt[4] = { 0, 1, 0x0F, 0xFF };

    for (int step = 0; step < 200; step++) {
        step_seed(dom_seed, step);
        char k[48], val[192];
        snprintf(k, sizeof(k), "fuzz.rtl_comp.%03d", step);
        uint32_t op = rng_u32(12);
        uint32_t fi = rng_u32(3);
        uint32_t eng = rng_u32(2);
        uint32_t kind = rng_u32(4);
        uint32_t zi = rng_u32(5);
        USHORT fmt = (USHORT)(fi + 2);
        ULONG n = kSizes[zi];

        if (op <= 4 && !ws[fi][eng]) {
            snprintf(val, sizeof(val), "nows:%u:%u", (unsigned)fmt, eng);
        } else if (op <= 2) {
            /* Round trip: compressed size is implementation-specific, so only status + match are logged. */
            fill_src(kind, n);
            ULONG csz = 0, dsz = 0;
            NTSTATUS s1 = p_RtlCompressBuffer((USHORT)(fmt | (eng ? 0x100 : 0)), g_src, n, g_cmp, sizeof(g_cmp), 4096,
                                              &csz, ws[fi][eng]);
            NTSTATUS s2 = -1;
            int match = -1;
            uint32_t plain = rng_u32(2);
            if (s1 == 0) {
                memset(g_out, 0xEE, sizeof(g_out));
                if (fmt == 2 && plain) s2 = p_RtlDecompressBuffer(fmt, g_out, n, g_cmp, csz, &dsz);
                else if (p_RtlDecompressBufferEx) s2 = p_RtlDecompressBufferEx(fmt, g_out, n, g_cmp, csz, &dsz, ws[fi][0]);
                match = s2 == 0 && dsz == n && !memcmp(g_out, g_src, n);
            }
            snprintf(val, sizeof(val), "roundtrip:%u:%u:%u:%lu:%08lX:%u:%08lX:%lu:%d", (unsigned)fmt, eng, kind,
                     (unsigned long)n, (unsigned long)s1, plain, (unsigned long)s2, (unsigned long)dsz, match);
        } else if (op == 3 && ws[0][0]) {
            /* Fragment decode of an LZNT1 stream; the expected bytes are fixed by the source data. */
            static const ULONG kOff[5] = { 0, 100, 4096, 5000, 9000 };
            uint32_t oi = rng_u32(5);
            uint32_t big = rng_u32(2);
            uint32_t xfmt = rng_u32(4);
            fill_src(kind == 2 ? 1 : kind, 8192);
            ULONG csz = 0, fsz = 0;
            NTSTATUS s1 = p_RtlCompressBuffer(2, g_src, 8192, g_cmp, sizeof(g_cmp), 4096, &csz, ws[0][0]);
            NTSTATUS s2 = -1;
            int match = -1;
            if (s1 == 0) {
                ULONG outsz = big ? 4096 : 100;
                memset(g_out, 0xEE, sizeof(g_out));
                s2 = p_RtlDecompressFragment(xfmt == 0 ? 3 : 2, g_out, outsz, g_cmp, csz, kOff[oi], &fsz, ws[0][0]);
                if (s2 == 0) match = kOff[oi] + fsz <= 8192 && !memcmp(g_out, g_src + kOff[oi], fsz);
            }
            snprintf(val, sizeof(val), "fragment:%u:%lu:%u:%u:%08lX:%08lX:%lu:%d", kind, (unsigned long)kOff[oi], big,
                     xfmt == 0, (unsigned long)s1, (unsigned long)s2, (unsigned long)fsz, match);
        } else if (op == 4 && ws[fi][0]) {
            /* Decoder-only behaviour on fixed pseudo-random garbage. */
            uint32_t len = 1 + rng_u32(64);
            for (uint32_t i = 0; i < len; i++) {
                uint32_t r = rng_u32(256);
                g_cmp[i] = (unsigned char)r;
            }
            ULONG dsz = 0;
            memset(g_out, 0, 4096);
            NTSTATUS s2 = (fmt == 2 || !p_RtlDecompressBufferEx) ? p_RtlDecompressBuffer(fmt, g_out, 4096, g_cmp, len, &dsz)
                                                                 : p_RtlDecompressBufferEx(fmt, g_out, 4096, g_cmp, len,
                                                                                           &dsz, ws[fi][0]);
            snprintf(val, sizeof(val), "garbage:%u:%u:%08lX:%lu:%08X", (unsigned)fmt, len, (unsigned long)s2,
                     s2 == 0 ? (unsigned long)dsz : 0ul, s2 == 0 ? fnv(g_out, dsz < 4096 ? dsz : 4096) : 0u);
        } else if (op == 5 && ws[0][0] && ws[fi][0]) {
            uint32_t bi = rng_u32(4);
            uint32_t which = rng_u32(4);
            ULONG w1 = 0, w2 = 0, csz = 0, dsz = 0;
            NTSTATUS st;
            if (which == 0) st = p_RtlGetCompressionWorkSpaceSize(kBadFmt[bi], &w1, &w2);
            else if (which == 1) { fill_src(0, 64); st = p_RtlCompressBuffer(kBadFmt[bi], g_src, 64, g_cmp, 256, 4096, &csz, ws_max); }
            else if (which == 2) st = p_RtlDecompressBuffer(kBadFmt[bi], g_out, 256, g_cmp, 16, &dsz);
            else { fill_src(0, 1000); st = p_RtlCompressBuffer(fmt, g_src, 1000, g_cmp, 16, 4096, &csz, ws[fi][0]); }
            snprintf(val, sizeof(val), "invalid:%u:%u:%u:%08lX", which, (unsigned)(which == 3 ? fmt : kBadFmt[bi]),
                     (unsigned)fi, (unsigned long)st);
        } else if (op == 6 || op == 4 || op == 5) {
            uint32_t ii = rng_u32(3);
            uint32_t len = rng_u32(257);
            fill_src(0, len);
            DWORD init = ii == 0 ? 0 : ii == 1 ? 0xFFFFFFFFu : crc;
            crc = p_RtlComputeCrc32(init, g_src, (INT)len);
            snprintf(val, sizeof(val), "crc32:%u:%u:%08lX", ii, len, (unsigned long)crc);
        } else if (op == 7 || op == 8) {
            uint32_t start = rng_u32(256);
            uint32_t cnt = 1 + rng_u32(256 - start);
            if (op == 7) p_RtlSetBits(&bm, start, cnt);
            else p_RtlClearBits(&bm, start, cnt);
            snprintf(val, sizeof(val), "%s:%u:%u:%lu:%08X", op == 7 ? "setbits" : "clearbits", start, cnt,
                     (unsigned long)p_RtlNumberOfSetBits(&bm), fnv(bm_buf, sizeof(bm_buf)));
        } else if (op == 9) {
            uint32_t big = rng_u32(8);
            uint32_t cnt = big == 0 ? 300 : 1 + rng_u32(40);
            uint32_t hint = rng_u32(300);
            ULONG idx = p_RtlFindClearBitsAndSet(&bm, cnt, hint);
            uint32_t s2 = rng_u32(300);
            uint32_t l2 = 1 + rng_u32(40);
            BOOLEAN set = p_RtlAreBitsSet(&bm, s2, l2);
            snprintf(val, sizeof(val), "findset:%u:%u:%08lX:%lu:%u:%u:%d:%08X", cnt, hint, (unsigned long)idx,
                     (unsigned long)p_RtlNumberOfSetBits(&bm), s2, l2, (int)set, fnv(bm_buf, sizeof(bm_buf)));
        } else {
            uint32_t sub = rng_u32(op == 10 ? 2 : 3);
            uint32_t ei = rng_u32(8);
            int id = -1;
            if (sub == 0) {
                /* push the first entry not on the list, starting at ei */
                int pick = -1;
                for (int i = 0; i < 8 && pick < 0; i++)
                    if (!inlist[(ei + (uint32_t)i) % 8]) pick = (int)((ei + (uint32_t)i) % 8);
                if (pick >= 0) {
                    SLIST_ENTRY *prev = p_RtlInterlockedPushEntrySList(&g_slh, &g_sent[pick].e);
                    inlist[pick] = 1;
                    id = prev ? ((SW_SENTRY *)prev)->id : -1;
                }
                snprintf(val, sizeof(val), "push:%d:%d", pick, id);
            } else if (sub == 1) {
                SLIST_ENTRY *e = p_RtlInterlockedPopEntrySList(&g_slh);
                if (e) { id = ((SW_SENTRY *)e)->id; inlist[id] = 0; }
                snprintf(val, sizeof(val), "pop:%d", id);
            } else {
                SLIST_ENTRY *e = p_RtlInterlockedFlushSList(&g_slh);
                int cnt = 0;
                uint32_t order = 0;
                for (; e && cnt < 16; e = e->Next, cnt++) {
                    int eid = ((SW_SENTRY *)e)->id;
                    inlist[eid] = 0;
                    order = order * 8u + (uint32_t)eid;
                }
                snprintf(val, sizeof(val), "flush:%d:%08X", cnt, order);
            }
            int depth = 0;
            for (int i = 0; i < 8; i++) depth += inlist[i];
            size_t l = strlen(val);
            snprintf(val + l, sizeof(val) - l, ":depth%u:%d", (unsigned)p_RtlQueryDepthSList(&g_slh), depth);
        }
        emit(k, val, "0", "-");
    }
    for (int f = 0; f < 3; f++)
        for (int e = 0; e < 2; e++) free(ws[f][e]);
}

/* =========================================================================
 * DOMAIN 5: CNG AES-GCM/CBC, hashes, PBKDF2, ECDSA P-256 (200 steps)
 * ========================================================================= */
static NTSTATUS (WINAPI *p_BCryptOpenAlgorithmProvider)(void **, LPCWSTR, LPCWSTR, ULONG);
static NTSTATUS (WINAPI *p_BCryptCloseAlgorithmProvider)(void *, ULONG);
static NTSTATUS (WINAPI *p_BCryptSetProperty)(void *, LPCWSTR, PUCHAR, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptGenerateSymmetricKey)(void *, void **, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptDestroyKey)(void *);
static NTSTATUS (WINAPI *p_BCryptEncrypt)(void *, PUCHAR, ULONG, void *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
static NTSTATUS (WINAPI *p_BCryptDecrypt)(void *, PUCHAR, ULONG, void *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
static NTSTATUS (WINAPI *p_BCryptCreateHash)(void *, void **, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptHashData)(void *, PUCHAR, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptFinishHash)(void *, PUCHAR, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptDestroyHash)(void *);
static NTSTATUS (WINAPI *p_BCryptDeriveKeyPBKDF2)(void *, PUCHAR, ULONG, PUCHAR, ULONG, ULONGLONG, PUCHAR, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptGenerateKeyPair)(void *, void **, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptFinalizeKeyPair)(void *, ULONG);
static NTSTATUS (WINAPI *p_BCryptSignHash)(void *, void *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
static NTSTATUS (WINAPI *p_BCryptVerifySignature)(void *, void *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptExportKey)(void *, void *, LPCWSTR, PUCHAR, ULONG, ULONG *, ULONG);
static NTSTATUS (WINAPI *p_BCryptImportKeyPair)(void *, void *, LPCWSTR, void **, PUCHAR, ULONG, ULONG);

static void rng_fill(unsigned char *b, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        uint32_t r = rng_u32(256);
        b[i] = (unsigned char)r;
    }
}

static void fuzz_bcrypt_adv(void)
{
    g_rng = 0x4243525950543231ULL;
    const uint64_t dom_seed = g_rng;
    HMODULE hB = LoadLibraryA("bcrypt.dll");
    LOAD(hB, BCryptOpenAlgorithmProvider);
    LOAD(hB, BCryptCloseAlgorithmProvider);
    LOAD(hB, BCryptSetProperty);
    LOAD(hB, BCryptGenerateSymmetricKey);
    LOAD(hB, BCryptDestroyKey);
    LOAD(hB, BCryptEncrypt);
    LOAD(hB, BCryptDecrypt);
    LOAD(hB, BCryptCreateHash);
    LOAD(hB, BCryptHashData);
    LOAD(hB, BCryptFinishHash);
    LOAD(hB, BCryptDestroyHash);
    LOAD(hB, BCryptDeriveKeyPBKDF2);
    LOAD(hB, BCryptGenerateKeyPair);
    LOAD(hB, BCryptFinalizeKeyPair);
    LOAD(hB, BCryptSignHash);
    LOAD(hB, BCryptVerifySignature);
    LOAD(hB, BCryptExportKey);
    LOAD(hB, BCryptImportKeyPair);
    if (!p_BCryptOpenAlgorithmProvider || !p_BCryptCloseAlgorithmProvider || !p_BCryptSetProperty ||
        !p_BCryptGenerateSymmetricKey || !p_BCryptDestroyKey || !p_BCryptEncrypt || !p_BCryptDecrypt ||
        !p_BCryptCreateHash || !p_BCryptHashData || !p_BCryptFinishHash || !p_BCryptDestroyHash ||
        !p_BCryptDeriveKeyPBKDF2 || !p_BCryptGenerateKeyPair || !p_BCryptFinalizeKeyPair || !p_BCryptSignHash ||
        !p_BCryptVerifySignature || !p_BCryptExportKey || !p_BCryptImportKeyPair) {
        printf("# bcrypt_adv: missing bcrypt exports\n");
        return;
    }

    void *gcm = NULL, *cbc = NULL, *sha[2] = { NULL, NULL }, *hmac[2] = { NULL, NULL }, *ecdsa = NULL;
    NTSTATUS o[7];
    o[0] = p_BCryptOpenAlgorithmProvider(&gcm, L"AES", NULL, 0);
    o[1] = p_BCryptOpenAlgorithmProvider(&cbc, L"AES", NULL, 0);
    o[2] = p_BCryptOpenAlgorithmProvider(&sha[0], L"SHA256", NULL, 0);
    o[3] = p_BCryptOpenAlgorithmProvider(&sha[1], L"SHA512", NULL, 0);
    o[4] = p_BCryptOpenAlgorithmProvider(&hmac[0], L"SHA256", NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    o[5] = p_BCryptOpenAlgorithmProvider(&hmac[1], L"SHA512", NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    o[6] = p_BCryptOpenAlgorithmProvider(&ecdsa, L"ECDSA_P256", NULL, 0);
    static const WCHAR kGcm[] = L"ChainingModeGCM";
    static const WCHAR kCbc[] = L"ChainingModeCBC";
    NTSTATUS m1 = gcm ? p_BCryptSetProperty(gcm, L"ChainingMode", (PUCHAR)kGcm, sizeof(kGcm), 0) : -1;
    NTSTATUS m2 = cbc ? p_BCryptSetProperty(cbc, L"ChainingMode", (PUCHAR)kCbc, sizeof(kCbc), 0) : -1;
    printf("# bcrypt_adv: open=%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX mode=%08lX,%08lX\n", (unsigned long)o[0],
           (unsigned long)o[1], (unsigned long)o[2], (unsigned long)o[3], (unsigned long)o[4], (unsigned long)o[5],
           (unsigned long)o[6], (unsigned long)m1, (unsigned long)m2);

    void *ek[2] = { NULL, NULL };
    int fin[2] = { 0, 0 };
    static const ULONG kKeyLen[4] = { 16, 24, 32, 15 };
    static const ULONG kTag[3] = { 16, 12, 4 };
    static const ULONGLONG kIter[5] = { 1, 2, 100, 1000, 0 };
    static const ULONG kOutLen[4] = { 16, 32, 64, 0 };

    for (int step = 0; step < 200; step++) {
        step_seed(dom_seed, step);
        char k[48], val[192];
        snprintf(k, sizeof(k), "fuzz.bcrypt_adv.%03d", step);
        uint32_t op = rng_u32(9);
        uint32_t s = rng_u32(2);
        unsigned char key[32], iv[16], aad[32], pt[64], ct[80], tag[16], dec[80];

        if (op == 0 && gcm) {
            uint32_t ki = rng_u32(4);
            uint32_t ti = rng_u32(3);
            uint32_t nb = rng_u32(6);
            uint32_t alen = rng_u32(33);
            uint32_t plen = rng_u32(65);
            uint32_t tw = rng_u32(3);
            rng_fill(key, 32);
            rng_fill(iv, 16);
            rng_fill(aad, 32);
            rng_fill(pt, 64);
            void *hk = NULL;
            NTSTATUS s0 = p_BCryptGenerateSymmetricKey(gcm, &hk, NULL, 0, key, kKeyLen[ki], 0);
            NTSTATUS s1 = -1, s2 = -1, s3 = -1;
            uint32_t h = 0;
            int match = -1;
            if (s0 >= 0) {
                BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
                BCRYPT_INIT_AUTH_MODE_INFO(ai);
                ai.pbNonce = iv;
                ai.cbNonce = nb == 0 ? 8 : 12;
                ai.pbAuthData = alen ? aad : NULL;
                ai.cbAuthData = alen;
                ai.pbTag = tag;
                ai.cbTag = kTag[ti];
                ULONG res = 0;
                memset(tag, 0, sizeof(tag));
                s1 = p_BCryptEncrypt(hk, pt, plen, &ai, NULL, 0, ct, plen, &res, 0);
                if (s1 >= 0) {
                    memcpy(ct + plen, tag, kTag[ti]);
                    h = fnv(ct, plen + kTag[ti]);
                    s2 = p_BCryptDecrypt(hk, ct, plen, &ai, NULL, 0, dec, plen, &res, 0);
                    match = s2 >= 0 && res == plen && !memcmp(dec, pt, plen);
                    /* 1-bit tamper of ciphertext, tag or AAD must fail authentication. */
                    if (tw == 0 && plen) ct[plen / 2] ^= 0x10;
                    else if (tw == 1 && alen) aad[alen - 1] ^= 0x01;
                    else tag[0] ^= 0x80;
                    s3 = p_BCryptDecrypt(hk, ct, plen, &ai, NULL, 0, dec, plen, &res, 0);
                }
                p_BCryptDestroyKey(hk);
            }
            snprintf(val, sizeof(val), "gcm:%lu:%lu:%u:%u:%u:%u:%08lX:%08lX:%08X:%08lX:%d:%08lX",
                     (unsigned long)kKeyLen[ki], (unsigned long)kTag[ti], nb == 0, alen, plen, tw, (unsigned long)s0,
                     (unsigned long)s1, h, (unsigned long)s2, match, (unsigned long)s3);
        } else if (op == 1 && cbc) {
            uint32_t ki = rng_u32(3);
            uint32_t plen = rng_u32(49);
            uint32_t pad = rng_u32(3);
            rng_fill(key, 32);
            rng_fill(iv, 16);
            rng_fill(pt, 64);
            void *hk = NULL;
            NTSTATUS s0 = p_BCryptGenerateSymmetricKey(cbc, &hk, NULL, 0, key, kKeyLen[ki], 0);
            NTSTATUS sq = -1, s1 = -1, s2 = -1;
            ULONG need = 0, res = 0, dres = 0;
            uint32_t h = 0;
            int match = -1;
            ULONG fl = pad ? BCRYPT_BLOCK_PADDING : 0;
            if (s0 >= 0) {
                unsigned char iv2[16];
                memcpy(iv2, iv, 16);
                sq = p_BCryptEncrypt(hk, pt, plen, NULL, iv2, 16, NULL, 0, &need, fl);
                if (sq >= 0 && need <= sizeof(ct)) {
                    s1 = p_BCryptEncrypt(hk, pt, plen, NULL, iv2, 16, ct, need, &res, fl);
                    if (s1 >= 0) {
                        h = fnv(ct, res);
                        memcpy(iv2, iv, 16);
                        s2 = p_BCryptDecrypt(hk, ct, res, NULL, iv2, 16, dec, sizeof(dec), &dres, fl);
                        match = s2 >= 0 && dres == plen && !memcmp(dec, pt, plen);
                    }
                }
                p_BCryptDestroyKey(hk);
            }
            snprintf(val, sizeof(val), "cbc:%lu:%u:%d:%08lX:%08lX:%lu:%08lX:%08X:%08lX:%d", (unsigned long)kKeyLen[ki],
                     plen, pad != 0, (unsigned long)s0, (unsigned long)sq, (unsigned long)need, (unsigned long)s1, h,
                     (unsigned long)s2, match);
        } else if (op == 2) {
            uint32_t ai = rng_u32(4);
            uint32_t klen = rng_u32(33);
            uint32_t len = rng_u32(65);
            uint32_t split = rng_u32(3);
            uint32_t bad = rng_u32(5);
            rng_fill(key, 32);
            rng_fill(pt, 64);
            void *alg = ai < 2 ? sha[ai] : hmac[ai - 2];
            void *hh = NULL;
            NTSTATUS s0 = alg ? p_BCryptCreateHash(alg, &hh, NULL, 0, ai >= 2 || bad == 1 ? key : NULL,
                                                   ai >= 2 || bad == 1 ? klen : 0, 0) : -1;
            NTSTATUS s1 = -1, s2 = -1;
            unsigned char dg[64];
            memset(dg, 0, sizeof(dg));
            ULONG dlen = (ai & 1) ? 64 : 32;
            if (s0 >= 0) {
                ULONG cut = split ? len / (split + 1) : len;
                s1 = p_BCryptHashData(hh, pt, cut, 0);
                if (s1 >= 0 && cut < len) s1 = p_BCryptHashData(hh, pt + cut, len - cut, 0);
                s2 = p_BCryptFinishHash(hh, dg, bad == 0 ? dlen - 1 : dlen, 0);
                p_BCryptDestroyHash(hh);
            }
            char hx[17] = "-";
            if (s2 >= 0) hex8(hx, dg);
            snprintf(val, sizeof(val), "hash:%u:%u:%u:%u:%u:%08lX:%08lX:%08lX:%s", ai, klen, len, split, bad,
                     (unsigned long)s0, (unsigned long)s1, (unsigned long)s2, hx);
        } else if (op == 3) {
            uint32_t pi = rng_u32(3);
            uint32_t plen = rng_u32(17);
            uint32_t slen = rng_u32(17);
            uint32_t ii = rng_u32(5);
            uint32_t oi = rng_u32(4);
            rng_fill(key, 32);
            rng_fill(aad, 32);
            void *prf = pi < 2 ? hmac[pi] : sha[0];
            unsigned char out[64];
            memset(out, 0, sizeof(out));
            NTSTATUS st = prf ? p_BCryptDeriveKeyPBKDF2(prf, key, plen, aad, slen, kIter[ii], out, kOutLen[oi], 0) : -1;
            char hx[17] = "-";
            if (st >= 0 && kOutLen[oi]) hex8(hx, out);
            snprintf(val, sizeof(val), "pbkdf2:%u:%u:%u:%lu:%lu:%08lX:%s", pi, plen, slen, (unsigned long)kIter[ii],
                     (unsigned long)kOutLen[oi], (unsigned long)st, hx);
        } else if (op == 4 && ecdsa) {
            uint32_t bits = rng_u32(5);
            uint32_t dofin = rng_u32(4);
            if (ek[s]) { p_BCryptDestroyKey(ek[s]); ek[s] = NULL; fin[s] = 0; }
            void *hk = NULL;
            NTSTATUS s0 = p_BCryptGenerateKeyPair(ecdsa, &hk, bits == 0 ? 384 : 256, 0);
            NTSTATUS s1 = -1;
            if (s0 >= 0) {
                ek[s] = hk;
                if (dofin) { s1 = p_BCryptFinalizeKeyPair(hk, 0); fin[s] = s1 >= 0; }
            }
            snprintf(val, sizeof(val), "genkey:%u:%u:%u:%08lX:%08lX", s, bits == 0 ? 384 : 256, dofin != 0,
                     (unsigned long)s0, (unsigned long)s1);
        } else if (op == 5 && ek[s]) {
            /* ECDSA signatures are randomized: log lengths and statuses only. */
            uint32_t tw = rng_u32(2);
            unsigned char hsh[32], sig[128];
            rng_fill(hsh, 32);
            ULONG cb = 0, res = 0;
            NTSTATUS sq = p_BCryptSignHash(ek[s], NULL, hsh, 32, NULL, 0, &cb, 0);
            NTSTATUS s1 = -1, s2 = -1, s3 = -1;
            if (sq >= 0 && cb <= sizeof(sig)) {
                s1 = p_BCryptSignHash(ek[s], NULL, hsh, 32, sig, cb, &res, 0);
                if (s1 >= 0) {
                    s2 = p_BCryptVerifySignature(ek[s], NULL, hsh, 32, sig, res, 0);
                    if (tw) sig[res / 3] ^= 0x04;
                    else hsh[5] ^= 0x01;
                    s3 = p_BCryptVerifySignature(ek[s], NULL, hsh, 32, sig, res, 0);
                }
            }
            snprintf(val, sizeof(val), "sign:%u:%d:%u:%08lX:%lu:%08lX:%lu:%08lX:%08lX", s, fin[s], tw, (unsigned long)sq,
                     (unsigned long)cb, (unsigned long)s1, (unsigned long)res, (unsigned long)s2, (unsigned long)s3);
        } else if (op == 6 && ek[s]) {
            uint32_t priv = rng_u32(3);
            uint32_t bad = rng_u32(4);
            unsigned char blob[160], hsh[32], sig[128];
            ULONG cb = 0, res = 0;
            LPCWSTR type = priv == 0 ? L"ECCPRIVATEBLOB" : L"ECCPUBLICBLOB";
            NTSTATUS sq = p_BCryptExportKey(ek[s], NULL, type, NULL, 0, &cb, 0);
            NTSTATUS s1 = -1, s2 = -1, s3 = -1;
            ULONG magic = 0, cbkey = 0;
            if (sq >= 0 && cb <= sizeof(blob)) {
                s1 = p_BCryptExportKey(ek[s], NULL, type, blob, cb, &res, 0);
                if (s1 >= 0) {
                    memcpy(&magic, blob, 4);
                    memcpy(&cbkey, blob + 4, 4);
                    if (bad == 0) blob[0] ^= 0x01;   /* wrong magic */
                    void *imp = NULL;
                    s2 = p_BCryptImportKeyPair(ecdsa, NULL, type, &imp, blob, res, 0);
                    if (s2 >= 0) {
                        rng_fill(hsh, 32);
                        ULONG sl = 0;
                        if (p_BCryptSignHash(ek[s], NULL, hsh, 32, sig, sizeof(sig), &sl, 0) >= 0)
                            s3 = p_BCryptVerifySignature(imp, NULL, hsh, 32, sig, sl, 0);
                        p_BCryptDestroyKey(imp);
                    }
                }
            }
            snprintf(val, sizeof(val), "export:%u:%d:%u:%u:%08lX:%lu:%08lX:%08lX:%lu:%08lX:%08lX", s, fin[s], priv == 0,
                     bad == 0, (unsigned long)sq, (unsigned long)cb, (unsigned long)s1, (unsigned long)magic,
                     (unsigned long)cbkey, (unsigned long)s2, (unsigned long)s3);
        } else if (op == 7) {
            uint32_t which = rng_u32(5);
            NTSTATUS st;
            void *h = NULL;
            if (which == 0) st = p_BCryptOpenAlgorithmProvider(&h, L"SW58_NO_SUCH_ALG", NULL, 0);
            else if (which == 1) st = p_BCryptOpenAlgorithmProvider(&h, L"PBKDF2", NULL, 0);
            else if (which == 2) { ULONG r = 0; st = p_BCryptEncrypt(NULL, pt, 16, NULL, NULL, 0, ct, 16, &r, 0); }
            else if (which == 3) { rng_fill(key, 16); st = sha[0] ? p_BCryptGenerateSymmetricKey(sha[0], &h, NULL, 0, key, 16, 0) : -1; }
            else st = ecdsa ? p_BCryptGenerateKeyPair(ecdsa, &h, 0, 0) : -1;
            if (h && which <= 1) p_BCryptCloseAlgorithmProvider(h, 0);
            else if (h) p_BCryptDestroyKey(h);
            snprintf(val, sizeof(val), "invalid:%u:%08lX", which, (unsigned long)st);
        } else if (op == 8 && ek[s]) {
            NTSTATUS st = p_BCryptDestroyKey(ek[s]);
            ek[s] = NULL;
            fin[s] = 0;
            snprintf(val, sizeof(val), "destroy:%u:%08lX", s, (unsigned long)st);
        } else {
            snprintf(val, sizeof(val), "skip");
        }
        emit(k, val, "0", "-");
    }
    for (int i = 0; i < 2; i++)
        if (ek[i]) p_BCryptDestroyKey(ek[i]);
    void *algs[7] = { gcm, cbc, sha[0], sha[1], hmac[0], hmac[1], ecdsa };
    for (int i = 0; i < 7; i++)
        if (algs[i]) p_BCryptCloseAlgorithmProvider(algs[i], 0);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("# sweep58_oracle: 5 stateful core library fuzzers x 200 steps = 1000 transitions\n");
    fuzz_nt_obj_tmr();
    fuzz_nt_sec_tok();
    fuzz_reg_adv();
    fuzz_rtl_comp();
    fuzz_bcrypt_adv();
    return 0;
}
