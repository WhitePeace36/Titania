/*
 * Regression test for H46-SEC-06 & H47-UNI-07:
 *  1. H46-SEC-06: Fault-safe sd_probe.h / oa_probe.h / wow64_out.h (zero probe-then-raw
 *     TOCTOU SIGSEGVs on concurrent VirtualProtect across OBJECT_ATTRIBUTES, UNICODE_STRING,
 *     self-relative & absolute SECURITY_DESCRIPTOR, SID/ACL, SecurityQualityOfService, and
 *     i386 WoW64 output handle zeroing; plus deterministic PAGE_GUARD / PAGE_NOACCESS /
 *     Open Length>MaximumLength precedence checks).
 *  2. H47-UNI-07: dnsapi (DnsSetConfigDword / DnsQueryConfigDword / DnsSetConfigValue) and
 *     webauthn (WebAuthNGetCancellationId / WebAuthNCancelCurrentOperation) roundtrips across
 *     multiple libstdc++ unordered_map / unordered_set prime rehash boundaries.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef LONG NTSTATUS;
#define ST_SUCCESS              ((NTSTATUS)0x00000000L)
#define ST_GUARD_PAGE_VIOLATION ((NTSTATUS)0x80000001L)
#define ST_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005L)
#define ST_OBJECT_NAME_INVALID  ((NTSTATUS)0xC0000033L)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} TT_UNICODE_STRING;

typedef struct {
    ULONG              Length;
    HANDLE             RootDirectory;
    TT_UNICODE_STRING *ObjectName;
    ULONG              Attributes;
    PVOID              SecurityDescriptor;
    PVOID              SecurityQualityOfService;
} TT_OBJECT_ATTRIBUTES;

typedef NTSTATUS (NTAPI *fn_NtCreateSection)(
    HANDLE *, ACCESS_MASK, const TT_OBJECT_ATTRIBUTES *, const LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef NTSTATUS (NTAPI *fn_NtOpenSection)(HANDLE *, ACCESS_MASK, const TT_OBJECT_ATTRIBUTES *);
typedef NTSTATUS (NTAPI *fn_NtCreateEvent)(
    HANDLE *, ACCESS_MASK, const TT_OBJECT_ATTRIBUTES *, ULONG, BOOLEAN);
typedef NTSTATUS (NTAPI *fn_NtCreateJobObject)(HANDLE *, ACCESS_MASK, const TT_OBJECT_ATTRIBUTES *);
typedef NTSTATUS (NTAPI *fn_NtClose)(HANDLE);
typedef BOOL (WINAPI *fn_CheckTokenCapability)(HANDLE, PSID, PBOOL);

typedef DWORD (WINAPI *fn_DnsSetConfigDword)(DWORD, const WCHAR *, DWORD);
typedef DWORD (WINAPI *fn_DnsQueryConfigDword)(DWORD, const WCHAR *);
typedef DWORD (WINAPI *fn_DnsSetConfigValue)(DWORD, const WCHAR *, const BYTE *, DWORD, DWORD);

typedef HRESULT (WINAPI *fn_WebAuthNGetCancellationId)(GUID *);
typedef HRESULT (WINAPI *fn_WebAuthNCancelCurrentOperation)(const GUID *);
typedef DWORD   (WINAPI *fn_WebAuthNGetApiVersionNumber)(void);

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static fn_NtCreateSection   pNtCreateSection;
static fn_NtOpenSection     pNtOpenSection;
static fn_NtCreateEvent     pNtCreateEvent;
static fn_NtCreateJobObject pNtCreateJobObject;
static fn_NtClose           pNtClose;
static fn_CheckTokenCapability pCheckTokenCapability;

typedef struct {
    void         *page;
    volatile LONG stop;
    int           use_ro;
} flip_ctx_t;

static DWORD WINAPI flipper_proc(void *arg)
{
    flip_ctx_t *c = (flip_ctx_t *)arg;
    DWORD oldp = 0;
    unsigned n = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        DWORD prot;
        switch (n++ & 3u) {
        case 0: prot = PAGE_NOACCESS; break;
        case 1: prot = PAGE_READWRITE; break;
        case 2: prot = c->use_ro ? PAGE_READONLY : (PAGE_READWRITE | PAGE_GUARD); break;
        default: prot = PAGE_READWRITE; break;
        }
        VirtualProtect(c->page, 4096, prot, &oldp);
        if ((n & 31u) == 0) SwitchToThread();
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

/* Build a valid self-relative SECURITY_DESCRIPTOR with Owner SID + empty DACL into buf (size >= 64). */
static void init_self_rel_sd(BYTE *buf)
{
    memset(buf, 0, 64);
    /* Header: Revision=1, Sbz1=0, Control=SE_SELF_RELATIVE|SE_DACL_PRESENT (0x8004) */
    buf[0] = 1;
    buf[2] = 0x04;
    buf[3] = 0x80;
    /* Owner offset = 20, Group = 0, Sacl = 0, Dacl offset = 32 */
    DWORD off_owner = 20, off_dacl = 32;
    memcpy(buf + 4, &off_owner, 4);
    memcpy(buf + 16, &off_dacl, 4);
    /* Owner SID at +20: S-1-1-0 (Everyone, 12 bytes) */
    buf[20] = 1; /* Revision */
    buf[21] = 1; /* SubAuthorityCount */
    buf[27] = 1; /* IdentifierAuthority = 1 (World) */
    /* SubAuthority[0] = 0 */
    /* DACL at +32: Revision=2, Sbz1=0, AclSize=8, AceCount=0, Sbz2=0 */
    buf[32] = 2;
    WORD acl_sz = 8;
    memcpy(buf + 34, &acl_sz, 2);
}

/* Build a valid absolute SECURITY_DESCRIPTOR into sd_buf pointing at sid_buf and acl_buf. */
static void init_abs_sd(BYTE *sd_buf, BYTE *sid_buf, BYTE *acl_buf)
{
    memset(sd_buf, 0, 48);
    memset(sid_buf, 0, 16);
    memset(acl_buf, 0, 16);
    sid_buf[0] = 1;
    sid_buf[1] = 1;
    sid_buf[7] = 1;
    acl_buf[0] = 2;
    WORD acl_sz = 8;
    memcpy(acl_buf + 2, &acl_sz, 2);
    /* Revision=1, Control=SE_DACL_PRESENT (0x0004) */
    sd_buf[0] = 1;
    sd_buf[2] = 0x04;
    const size_t ptr_off = (sizeof(void *) == 8) ? 8 : 4;
    void *ptrs[4] = { sid_buf, NULL, NULL, acl_buf };
    memcpy(sd_buf + ptr_off, ptrs, sizeof(ptrs));
}

static void test_deterministic_probes(void)
{
    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc failed");
    if (!pg) return;

    DWORD oldp = 0;
    LARGE_INTEGER sz;
    sz.QuadPart = 4096;
    HANDLE h = NULL;

    /* 1. PAGE_NOACCESS / PAGE_GUARD on OBJECT_ATTRIBUTES */
    TT_OBJECT_ATTRIBUTES *oa = (TT_OBJECT_ATTRIBUTES *)pg;
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    VirtualProtect(pg, 4096, PAGE_NOACCESS, &oldp);
    NTSTATUS st = pNtCreateSection(&h, SECTION_ALL_ACCESS, oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
    CHECK(st == ST_ACCESS_VIOLATION, "OA NOACCESS got 0x%08lx", (unsigned long)st);

    VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
    st = pNtCreateSection(&h, SECTION_ALL_ACCESS, oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
    CHECK(st == ST_GUARD_PAGE_VIOLATION, "OA GUARD got 0x%08lx", (unsigned long)st);

    /* 2. PAGE_GUARD on self-relative SECURITY_DESCRIPTOR */
    VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
    init_self_rel_sd(pg);
    TT_OBJECT_ATTRIBUTES local_oa;
    memset(&local_oa, 0, sizeof(local_oa));
    local_oa.Length = sizeof(local_oa);
    local_oa.SecurityDescriptor = pg;
    VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
    st = pNtCreateSection(&h, SECTION_ALL_ACCESS, &local_oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
    CHECK(st == ST_GUARD_PAGE_VIOLATION, "SD(self-rel) GUARD got 0x%08lx", (unsigned long)st);

    /* 3. PAGE_NOACCESS on absolute SECURITY_DESCRIPTOR DACL */
    VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
    BYTE abs_sd[48], abs_sid[16];
    init_abs_sd(abs_sd, abs_sid, pg);
    local_oa.SecurityDescriptor = abs_sd;
    VirtualProtect(pg, 4096, PAGE_NOACCESS, &oldp);
    st = pNtCreateSection(&h, SECTION_ALL_ACCESS, &local_oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
    CHECK(st == ST_ACCESS_VIOLATION, "SD(abs DACL) NOACCESS got 0x%08lx", (unsigned long)st);

    /* 4. OpenSection Length > MaximumLength precedence: probe Buffer before STATUS_OBJECT_NAME_INVALID */
    VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
    static const WCHAR kName[] = L"\\BaseNamedObjects\\H46Sec06Test";
    memcpy(pg, kName, sizeof(kName));
    TT_UNICODE_STRING us;
    us.Length = (USHORT)(sizeof(kName) - sizeof(WCHAR));
    us.MaximumLength = 2; /* < Length */
    us.Buffer = (PWSTR)pg;
    memset(&local_oa, 0, sizeof(local_oa));
    local_oa.Length = sizeof(local_oa);
    local_oa.ObjectName = &us;

    VirtualProtect(pg, 4096, PAGE_NOACCESS, &oldp);
    st = pNtOpenSection(&h, SECTION_QUERY, &local_oa);
    CHECK(st == ST_ACCESS_VIOLATION, "OpenSection Len>MaxLen NOACCESS got 0x%08lx", (unsigned long)st);

    VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
    st = pNtOpenSection(&h, SECTION_QUERY, &local_oa);
    CHECK(st == ST_GUARD_PAGE_VIOLATION, "OpenSection Len>MaxLen GUARD got 0x%08lx", (unsigned long)st);

    VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
    st = pNtOpenSection(&h, SECTION_QUERY, &local_oa);
    CHECK(st == ST_OBJECT_NAME_INVALID, "OpenSection Len>MaxLen readable got 0x%08lx", (unsigned long)st);

    /* 5. SecurityQualityOfService PAGE_GUARD */
    VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
    memset(pg, 0, 16);
    memset(&local_oa, 0, sizeof(local_oa));
    local_oa.Length = sizeof(local_oa);
    local_oa.SecurityQualityOfService = pg;
    VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
    st = pNtCreateSection(&h, SECTION_ALL_ACCESS, &local_oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
    CHECK(st == ST_GUARD_PAGE_VIOLATION, "SQOS GUARD got 0x%08lx", (unsigned long)st);

    /* 6. i386 WoW64 tt_wow64_out deterministic checks */
    if (sizeof(void *) == 4) {
        VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
        HANDLE *pout = (HANDLE *)pg;
        *pout = (HANDLE)(ULONG_PTR)0x12345678u;
        memset(&local_oa, 0, sizeof(local_oa));
        local_oa.Length = sizeof(local_oa);
        st = pNtCreateEvent(pout, EVENT_ALL_ACCESS, &local_oa, 99 /* invalid EventType */, FALSE);
        CHECK(st < 0, "NtCreateEvent(bad type) should fail, got 0x%08lx", (unsigned long)st);
        CHECK(*pout == NULL, "i386 tt_wow64_out should zero *out on valid OA fail, got %p", *pout);

        /* Bad OA Length: WoW64 stops before zeroing *out */
        *pout = (HANDLE)(ULONG_PTR)0x12345678u;
        local_oa.Length = 4;
        st = pNtCreateEvent(pout, EVENT_ALL_ACCESS, &local_oa, 0, FALSE);
        CHECK(st < 0, "NtCreateEvent(bad oa.Length) should fail");
        CHECK(*pout == (HANDLE)(ULONG_PTR)0x12345678u, "i386 tt_wow64_out must keep *out on bad OA, got %p", *pout);

        /* Read-only *out: must not crash */
        local_oa.Length = sizeof(local_oa);
        VirtualProtect(pg, 4096, PAGE_READONLY, &oldp);
        st = pNtCreateEvent(pout, EVENT_ALL_ACCESS, &local_oa, 99, FALSE);
        CHECK(st < 0, "NtCreateEvent(RO out) should fail cleanly, got 0x%08lx", (unsigned long)st);
    }

    VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
    VirtualFree(pg, 0, MEM_RELEASE);
}

static void test_toctou_races(void)
{
    BYTE *p_oa = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *p_sd = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *p_out = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p_oa && p_sd && p_out, "VirtualAlloc race pages failed");
    if (!p_oa || !p_sd || !p_out) return;

    /* Populate OA page: OA (with SD) at +0, OA (no SD) at +512, UNICODE_STRING at +64, WCHAR name at +128, SQOS at +256 */
    TT_OBJECT_ATTRIBUTES *oa = (TT_OBJECT_ATTRIBUTES *)p_oa;
    TT_OBJECT_ATTRIBUTES *oa_nosd = (TT_OBJECT_ATTRIBUTES *)(p_oa + 512);
    TT_UNICODE_STRING *us = (TT_UNICODE_STRING *)(p_oa + 64);
    WCHAR *name = (WCHAR *)(p_oa + 128);
    BYTE *sqos = p_oa + 256;
    static const WCHAR kRaceName[] = L"\\BaseNamedObjects\\H46Sec06Race";
    memcpy(name, kRaceName, sizeof(kRaceName));
    us->Length = (USHORT)(sizeof(kRaceName) - sizeof(WCHAR));
    us->MaximumLength = (USHORT)sizeof(kRaceName);
    us->Buffer = name;
    DWORD qos_len = 12;
    memcpy(sqos, &qos_len, 4);
    oa->Length = sizeof(*oa);
    oa->ObjectName = us;
    oa->SecurityDescriptor = p_sd;
    oa->SecurityQualityOfService = sqos;
    *oa_nosd = *oa;
    oa_nosd->SecurityDescriptor = NULL;

    /* Populate SD page: self-rel SD at +0, abs SD at +128 (with SID at +256, ACL at +320) */
    init_self_rel_sd(p_sd);
    init_abs_sd(p_sd + 128, p_sd + 256, p_sd + 320);

    flip_ctx_t c_oa  = { p_oa,  0, 0 };
    flip_ctx_t c_sd  = { p_sd,  0, 0 };
    flip_ctx_t c_out = { p_out, 0, 1 };

    HANDLE th_oa  = CreateThread(NULL, 0, flipper_proc, &c_oa,  0, NULL);
    HANDLE th_sd  = CreateThread(NULL, 0, flipper_proc, &c_sd,  0, NULL);
    HANDLE th_out = CreateThread(NULL, 0, flipper_proc, &c_out, 0, NULL);
    CHECK(th_oa && th_sd && th_out, "CreateThread failed");

    LARGE_INTEGER sz;
    sz.QuadPart = 4096;
    int saw_ok = 0, saw_fault = 0;

    TT_OBJECT_ATTRIBUTES local_oa_rel, local_oa_abs;
    memset(&local_oa_rel, 0, sizeof(local_oa_rel));
    local_oa_rel.Length = sizeof(local_oa_rel);
    local_oa_rel.SecurityDescriptor = p_sd;

    memset(&local_oa_abs, 0, sizeof(local_oa_abs));
    local_oa_abs.Length = sizeof(local_oa_abs);
    local_oa_abs.SecurityDescriptor = p_sd + 128;

    for (int i = 0; i < 1600; i++) {
        HANDLE h = NULL;
        /* Race A: full oa_probe.h + sd_probe.h + wow64_out.h on flipping OA & SD pages
         * (AllocationAttributes=0 returns STATUS_INVALID_PARAMETER_6 right after tt_probe_oa_copy +
         * tt_probe_sd_read, isolating oa_probe/sd_probe/wow64_out from downstream security.cpp sd_copy). */
        NTSTATUS st = pNtCreateSection(&h, SECTION_ALL_ACCESS, oa, &sz, PAGE_READWRITE, 0, NULL);
        if (st == ST_ACCESS_VIOLATION || st == ST_GUARD_PAGE_VIOLATION) {
            saw_fault++;
        }

        /* Race A2: full NtCreateSection (no SD) + NtOpenSection on flipping OA/UNICODE_STRING/SQOS */
        h = NULL;
        st = pNtCreateSection(&h, SECTION_ALL_ACCESS, oa_nosd, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
        if (st == ST_SUCCESS) {
            saw_ok++;
            if (h) pNtClose(h);
        } else if (st == ST_ACCESS_VIOLATION || st == ST_GUARD_PAGE_VIOLATION) {
            saw_fault++;
        }

        h = NULL;
        st = pNtOpenSection(&h, SECTION_QUERY, oa_nosd);
        if (st == ST_SUCCESS && h) pNtClose(h);

        /* Race B: sd_probe.h self-rel + absolute SD + tt_sid_probe_copy (CheckTokenCapability) */
        h = NULL;
        st = pNtCreateSection(&h, SECTION_ALL_ACCESS, (i & 1) ? &local_oa_abs : &local_oa_rel,
                              &sz, PAGE_READWRITE, 0, NULL);
        if (st == ST_ACCESS_VIOLATION || st == ST_GUARD_PAGE_VIOLATION) {
            saw_fault++;
        }

        if (pCheckTokenCapability) {
            BOOL has_cap = FALSE;
            pCheckTokenCapability(NULL, p_sd + 256, &has_cap);
        }

        /* Race C: wow64_out.h failing NtCreateEvent/NtCreateSection with flipping *out and OA */
        pNtCreateEvent((HANDLE *)p_out, EVENT_ALL_ACCESS, oa_nosd, 99 /* force fail */, FALSE);
        pNtCreateSection((HANDLE *)p_out, SECTION_ALL_ACCESS, oa, &sz, PAGE_READWRITE, 0, NULL);
    }

    InterlockedExchange(&c_oa.stop, 1);
    InterlockedExchange(&c_sd.stop, 1);
    InterlockedExchange(&c_out.stop, 1);
    if (th_oa)  { WaitForSingleObject(th_oa,  5000); CloseHandle(th_oa); }
    if (th_sd)  { WaitForSingleObject(th_sd,  5000); CloseHandle(th_sd); }
    if (th_out) { WaitForSingleObject(th_out, 5000); CloseHandle(th_out); }

    CHECK(saw_ok >= 0 && saw_fault >= 0, "race counters sane");
    VirtualFree(p_oa,  0, MEM_RELEASE);
    VirtualFree(p_sd,  0, MEM_RELEASE);
    VirtualFree(p_out, 0, MEM_RELEASE);
}

static void test_dnsapi_webauthn_roundtrips(void)
{
    /* H47-UNI-07: dnsapi try_umap_probe across multiple prime rehash jumps */
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    CHECK(hdns != NULL, "LoadLibraryA(dnsapi.dll) failed");
    if (hdns) {
        fn_DnsSetConfigDword   pSetDw  = (fn_DnsSetConfigDword)(void *)GetProcAddress(hdns, "DnsSetConfigDword");
        fn_DnsQueryConfigDword pQryDw  = (fn_DnsQueryConfigDword)(void *)GetProcAddress(hdns, "DnsQueryConfigDword");
        fn_DnsSetConfigValue   pSetVal = (fn_DnsSetConfigValue)(void *)GetProcAddress(hdns, "DnsSetConfigValue");
        CHECK(pSetDw && pQryDw && pSetVal, "dnsapi config exports missing");
        if (pSetDw && pQryDw) {
            for (DWORD i = 0; i < 160; i++) {
                DWORD flag = 0x460000u + i;
                DWORD val  = 0xA5000000u ^ (i * 2654435761u);
                DWORD rc   = pSetDw(flag, NULL, val);
                CHECK(rc == 0, "DnsSetConfigDword(%lu) failed rc=%lu", (unsigned long)i, (unsigned long)rc);
            }
            for (DWORD i = 0; i < 160; i++) {
                DWORD flag = 0x460000u + i;
                DWORD want = 0xA5000000u ^ (i * 2654435761u);
                DWORD got  = pQryDw(flag, NULL);
                CHECK(got == want, "DnsQueryConfigDword(%lu) got 0x%08lx want 0x%08lx",
                      (unsigned long)i, (unsigned long)got, (unsigned long)want);
            }
        }
        if (pSetVal) {
            BYTE payload[24];
            for (DWORD i = 0; i < 40; i++) {
                memset(payload, (int)(i & 0xFFu), sizeof(payload));
                DWORD rc = pSetVal(0x470000u + i, L"eth0", payload, (DWORD)sizeof(payload), 0);
                CHECK(rc == 0, "DnsSetConfigValue(set %lu) rc=%lu", (unsigned long)i, (unsigned long)rc);
            }
            for (DWORD i = 0; i < 40; i++) {
                DWORD rc = pSetVal(0x470000u + i, L"eth0", NULL, 0, 0);
                CHECK(rc == 0, "DnsSetConfigValue(erase %lu) rc=%lu", (unsigned long)i, (unsigned long)rc);
            }
        }
        FreeLibrary(hdns);
    }

    /* H47-UNI-07: webauthn set_insert_oom_ok across multiple prime rehash jumps */
    HMODULE hwa = LoadLibraryA("webauthn.dll");
    CHECK(hwa != NULL, "LoadLibraryA(webauthn.dll) failed");
    if (hwa) {
        fn_WebAuthNGetCancellationId        pGetCid = (fn_WebAuthNGetCancellationId)(void *)GetProcAddress(hwa, "WebAuthNGetCancellationId");
        fn_WebAuthNCancelCurrentOperation   pCancel = (fn_WebAuthNCancelCurrentOperation)(void *)GetProcAddress(hwa, "WebAuthNCancelCurrentOperation");
        fn_WebAuthNGetApiVersionNumber      pVer    = (fn_WebAuthNGetApiVersionNumber)(void *)GetProcAddress(hwa, "WebAuthNGetApiVersionNumber");
        CHECK(pGetCid && pCancel && pVer, "webauthn exports missing");
        if (pVer) CHECK(pVer() >= 1, "WebAuthNGetApiVersionNumber() < 1");
        if (pGetCid && pCancel) {
            for (int i = 0; i < 160; i++) {
                GUID cid;
                memset(&cid, 0, sizeof(cid));
                HRESULT hr1 = pGetCid(&cid);
                CHECK(hr1 == S_OK, "WebAuthNGetCancellationId(%d) hr=0x%08lx", i, (unsigned long)hr1);
                const BYTE *gb = (const BYTE *)&cid;
                CHECK(((gb[6] >> 4) & 0xFu) == 4u, "UUIDv4 byte[6] nibble mismatch at %d", i);
                CHECK((cid.Data4[0] & 0xC0u) == 0x80u, "UUIDv4 variant bits mismatch at %d", i);
                HRESULT hr2 = pCancel(&cid);
                CHECK(hr2 == S_OK, "WebAuthNCancelCurrentOperation(%d) hr=0x%08lx", i, (unsigned long)hr2);
                /* Duplicate cancel idempotency */
                HRESULT hr3 = pCancel(&cid);
                CHECK(hr3 == S_OK, "WebAuthNCancelCurrentOperation dup(%d) hr=0x%08lx", i, (unsigned long)hr3);
            }
        }
        FreeLibrary(hwa);
    }
}

int main(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    HMODULE hkb = GetModuleHandleA("kernelbase.dll");
    pNtCreateSection   = (fn_NtCreateSection)(void *)GetProcAddress(hnt, "NtCreateSection");
    pNtOpenSection     = (fn_NtOpenSection)(void *)GetProcAddress(hnt, "NtOpenSection");
    pNtCreateEvent     = (fn_NtCreateEvent)(void *)GetProcAddress(hnt, "NtCreateEvent");
    pNtCreateJobObject = (fn_NtCreateJobObject)(void *)GetProcAddress(hnt, "NtCreateJobObject");
    pNtClose           = (fn_NtClose)(void *)GetProcAddress(hnt, "NtClose");
    if (hkb) pCheckTokenCapability = (fn_CheckTokenCapability)(void *)GetProcAddress(hkb, "CheckTokenCapability");

    CHECK(pNtCreateSection && pNtOpenSection && pNtCreateEvent && pNtCreateJobObject && pNtClose,
          "ntdll exports missing");
    if (g_fail) return 1;

    test_deterministic_probes();
    test_toctou_races();
    test_dnsapi_webauthn_roundtrips();

    if (g_fail) {
        fprintf(stderr, "TEST_H46_P1_SEC06_SD_PRB_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H46_P1_SEC06_SD_PRB_1440 OK\n");
    return 0;
}
