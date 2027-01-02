/*
 * Focused dual-arch regression test for Bug Hunt 85 Domain 2 P2 package:
 *   - H85-AV-05: LdrSetDllDirectory/LdrGetDllDirectory, RtlDosSearchPath_Ustr,
 *                RtlConvertVariantToProperty/RtlQueryProperties,
 *                NtQuerySystemInformation(SystemHandleInformation/Ex)
 *   - H85-AV-06: AddResourceAttributeAce, Set/QueryProtectedPolicy,
 *                GetMemoryErrorHandlingCapabilities, NumaVirtualQueryNode,
 *                AppModel (ParseApplicationUserModelId/FormatApplicationUserModelId),
 *                State/Quirk (QuirkGetData/QuirkIsEnabledForProcess/AreThereVisible*),
 *                CreateNlsSecurityDescriptor, uaw_wcscpy, EnumerateLocalComputerNamesW/A,
 *                DnsHostnameToComputerNameW/A
 *   - H85-AV-11: NtSetInformationFile(FileRenameInformation) preserves handle path
 *   - H85-DLK-12 & H85-PRF-04: Named Job Object (mmap_unflocked + SysvScopedLock),
 *                NtQueryIntervalProfile, XMM6-15 preservation on x64.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_END(tag) ((void)0)
#endif

typedef LONG NTSTATUS;
#define ST_SUCCESS              ((NTSTATUS)0x00000000)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004)
#define ST_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005)
#define ST_BUFFER_TOO_SMALL     ((NTSTATUS)0xC0000023)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} USTR;

typedef struct {
    union { NTSTATUS Status; void *Pointer; };
    ULONG_PTR Information;
} IOSB;

typedef struct {
    USHORT vt, r1, r2, r3;
    union {
        ULONG ulVal;
        char *pszVal;
        WCHAR *pwszVal;
        GUID *puuid;
        struct { ULONG cb; BYTE *p; } blob;
        uint64_t pad;
    };
} PVAR;

typedef struct {
    DWORD dwType;
    BYTE rgb[1];
} SPV;

static BYTE *g_ro_page = NULL;
static BYTE *g_noacc_page = NULL;

static void init_fault_pages(void)
{
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_ro_page != NULL, "VirtualAlloc ro_page");
    memset(g_ro_page, 0x11, 4096);
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect ro_page");

    g_noacc_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noacc_page != NULL, "VirtualAlloc noacc_page");
}

static void test_ldr_dll_dir(HMODULE ntdll)
{
    typedef NTSTATUS (WINAPI *LdrSetDllDirectory_t)(const USTR *);
    typedef NTSTATUS (WINAPI *LdrGetDllDirectory_t)(USTR *);
    LdrSetDllDirectory_t pSet = (LdrSetDllDirectory_t)GetProcAddress(ntdll, "LdrSetDllDirectory");
    LdrGetDllDirectory_t pGet = (LdrGetDllDirectory_t)GetProcAddress(ntdll, "LdrGetDllDirectory");
    CHECK(pSet && pGet, "LdrSet/GetDllDirectory exports");
    if (!pSet || !pGet) return;

    WCHAR tmpdir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    if (n > 3 && tmpdir[n - 1] == L'\\') tmpdir[--n] = 0;

    USTR us = { (USHORT)(n * 2), (USHORT)((n + 1) * 2), tmpdir };
    NTSTATUS st = pSet(&us);
    CHECK(st == ST_SUCCESS, "LdrSetDllDirectory valid st=%#x", (unsigned)st);

    WCHAR out[MAX_PATH];
    USTR dst = { 0, sizeof(out), out };
    st = pGet(&dst);
    CHECK(st == ST_SUCCESS && dst.Length == n * 2 && wcscmp(out, tmpdir) == 0,
          "LdrGetDllDirectory valid st=%#x len=%u", (unsigned)st, (unsigned)dst.Length);

    /* Too small */
    WCHAR tiny[2] = { L'X', 0 };
    USTR dst_small = { 0, sizeof(tiny), tiny };
    st = pGet(&dst_small);
    CHECK(st == ST_BUFFER_TOO_SMALL && dst_small.Length == (n + 1) * 2 && tiny[0] == 0,
          "LdrGetDllDirectory small st=%#x len=%u", (unsigned)st, (unsigned)dst_small.Length);

    /* Fault-safe bad pointers */
    USTR bad_src = { 8, 8, (WCHAR *)g_noacc_page };
    st = pSet(&bad_src);
    CHECK(st == ST_ACCESS_VIOLATION, "LdrSetDllDirectory NOACCESS buf st=%#x", (unsigned)st);
    st = pSet((const USTR *)g_noacc_page);
    CHECK(st == ST_ACCESS_VIOLATION, "LdrSetDllDirectory NOACCESS struct st=%#x", (unsigned)st);

    st = pGet((USTR *)g_ro_page);
    CHECK(st == ST_ACCESS_VIOLATION, "LdrGetDllDirectory RO struct st=%#x", (unsigned)st);
    USTR ro_dst = { 0, 512, (WCHAR *)g_ro_page };
    st = pGet(&ro_dst);
    CHECK(st == ST_ACCESS_VIOLATION, "LdrGetDllDirectory RO buf st=%#x", (unsigned)st);

    /* Restore default */
    st = pSet(NULL);
    CHECK(st == ST_SUCCESS, "LdrSetDllDirectory(NULL) st=%#x", (unsigned)st);
}

static void test_dos_search_path(HMODULE ntdll)
{
    typedef NTSTATUS (WINAPI *RtlDosSearchPath_Ustr_t)(
        ULONG, const USTR *, const USTR *, const USTR *,
        USTR *, USTR *, const USTR **, SIZE_T *, SIZE_T *);
    typedef void (WINAPI *RtlFreeUnicodeString_t)(USTR *);
    RtlDosSearchPath_Ustr_t pSearch = (RtlDosSearchPath_Ustr_t)GetProcAddress(ntdll, "RtlDosSearchPath_Ustr");
    RtlFreeUnicodeString_t pFree = (RtlFreeUnicodeString_t)GetProcAddress(ntdll, "RtlFreeUnicodeString");
    CHECK(pSearch && pFree, "RtlDosSearchPath_Ustr export");
    if (!pSearch || !pFree) return;

    WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    const WCHAR *fname = L"tt_h85_av2_sp.tmp";
    swprintf(fpath, MAX_PATH, L"%ls%ls", tmpdir, fname);
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp search file");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    USTR p_us = { (USHORT)(wcslen(tmpdir) * 2), (USHORT)((wcslen(tmpdir) + 1) * 2), tmpdir };
    USTR f_us = { (USHORT)(wcslen(fname) * 2), (USHORT)((wcslen(fname) + 1) * 2), (WCHAR *)fname };

    /* Valid caller_buf */
    WCHAR cbuf[MAX_PATH];
    USTR caller_us = { 0, sizeof(cbuf), cbuf };
    const USTR *full_out = NULL;
    SIZE_T fp_sz = 0, need = 0;
    NTSTATUS st = pSearch(0, &p_us, &f_us, NULL, &caller_us, NULL, &full_out, &fp_sz, &need);
    CHECK(st == ST_SUCCESS && full_out == &caller_us && caller_us.Length > 0 && need == caller_us.Length + 2,
          "RtlDosSearchPath_Ustr caller_buf st=%#x", (unsigned)st);

    /* Valid dyn_str */
    USTR dyn_us = { 0, 0, NULL };
    full_out = NULL;
    st = pSearch(0, &p_us, &f_us, NULL, NULL, &dyn_us, &full_out, &fp_sz, &need);
    CHECK(st == ST_SUCCESS && full_out == &dyn_us && dyn_us.Buffer != NULL && dyn_us.Length > 0,
          "RtlDosSearchPath_Ustr dyn_str st=%#x", (unsigned)st);
    if (dyn_us.Buffer) pFree(&dyn_us);

    /* Fault-safe RO caller_buf->Buffer / RO dyn_str / RO full_name_out */
    USTR ro_cbuf = { 0, 512, (WCHAR *)g_ro_page };
    st = pSearch(0, &p_us, &f_us, NULL, &ro_cbuf, NULL, NULL, NULL, NULL);
    CHECK(st == ST_ACCESS_VIOLATION, "RtlDosSearchPath_Ustr RO caller_buf->Buffer st=%#x", (unsigned)st);

    st = pSearch(0, &p_us, &f_us, NULL, NULL, (USTR *)g_ro_page, NULL, NULL, NULL);
    CHECK(st == ST_ACCESS_VIOLATION, "RtlDosSearchPath_Ustr RO dyn_str st=%#x", (unsigned)st);

    st = pSearch(0, &p_us, &f_us, NULL, NULL, &dyn_us, (const USTR **)g_ro_page, NULL, NULL);
    CHECK(st == ST_ACCESS_VIOLATION, "RtlDosSearchPath_Ustr RO full_name_out st=%#x", (unsigned)st);

    DeleteFileW(fpath);
}

static void test_propset(HMODULE ntdll)
{
    typedef SPV *(WINAPI *RtlConvertVariantToProperty_t)(
        const PVAR *, USHORT, SPV *, ULONG *, ULONG, BOOLEAN, ULONG *);
    typedef NTSTATUS (WINAPI *RtlQueryProperties_t)(void *, ULONG, const void *, ULONG *, PVAR *, ULONG *);
    RtlConvertVariantToProperty_t pConv = (RtlConvertVariantToProperty_t)GetProcAddress(ntdll, "RtlConvertVariantToProperty");
    RtlQueryProperties_t pQuery = (RtlQueryProperties_t)GetProcAddress(ntdll, "RtlQueryProperties");
    CHECK(pConv && pQuery, "RtlConvertVariantToProperty/RtlQueryProperties exports");
    if (!pConv || !pQuery) return;

    /* Valid VT_LPSTR + VT_LPWSTR + VT_BLOB + VT_CLSID */
    BYTE outbuf[256];
    ULONG cb = sizeof(outbuf);
    PVAR v = {0};
    v.vt = 30; /* VT_LPSTR */
    v.pszVal = (char *)"hello_h85";
    SPV *end = pConv(&v, 1252, (SPV *)outbuf, &cb, 2, FALSE, NULL);
    CHECK(end != NULL && cb >= 18 && *(DWORD *)outbuf == 30, "RtlConvertVariantToProperty VT_LPSTR cb=%lu", (unsigned long)cb);

    cb = sizeof(outbuf);
    memset(&v, 0, sizeof(v));
    v.vt = 31; /* VT_LPWSTR */
    v.pwszVal = (WCHAR *)L"wide_h85";
    end = pConv(&v, 1200, (SPV *)outbuf, &cb, 2, FALSE, NULL);
    CHECK(end != NULL && *(DWORD *)outbuf == 31, "RtlConvertVariantToProperty VT_LPWSTR cb=%lu", (unsigned long)cb);

    GUID g = { 0x12345678, 0x9abc, 0xdef0, { 1,2,3,4,5,6,7,8 } };
    cb = sizeof(outbuf);
    memset(&v, 0, sizeof(v));
    v.vt = 72; /* VT_CLSID */
    v.puuid = &g;
    end = pConv(&v, 1200, (SPV *)outbuf, &cb, 2, FALSE, NULL);
    CHECK(end != NULL && cb == 20 && memcmp(outbuf + 4, &g, 16) == 0, "RtlConvertVariantToProperty VT_CLSID");

    BYTE blob_data[5] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x42 };
    cb = sizeof(outbuf);
    memset(&v, 0, sizeof(v));
    v.vt = 65; /* VT_BLOB */
    v.blob.cb = 5;
    v.blob.p = blob_data;
    end = pConv(&v, 1200, (SPV *)outbuf, &cb, 2, FALSE, NULL);
    CHECK(end != NULL && cb == 16 && memcmp(outbuf + 8, blob_data, 5) == 0, "RtlConvertVariantToProperty VT_BLOB");

    /* Fault-safe RO pcb / RO pprop / NOACCESS payload */
    end = pConv(&v, 1200, (SPV *)outbuf, (ULONG *)g_ro_page, 2, FALSE, NULL);
    CHECK(end == NULL, "RtlConvertVariantToProperty RO pcb");
    cb = sizeof(outbuf);
    end = pConv(&v, 1200, (SPV *)g_ro_page, &cb, 2, FALSE, NULL);
    CHECK(end == NULL, "RtlConvertVariantToProperty RO pprop");
    v.blob.p = g_noacc_page;
    cb = sizeof(outbuf);
    end = pConv(&v, 1200, (SPV *)outbuf, &cb, 2, FALSE, NULL);
    CHECK(end == NULL, "RtlConvertVariantToProperty NOACCESS blob");

    /* RtlQueryProperties RO pcpropFound */
    NTSTATUS st = pQuery(NULL, 0, NULL, NULL, NULL, (ULONG *)g_ro_page);
    CHECK(st == ST_ACCESS_VIOLATION, "RtlQueryProperties RO pcpropFound st=%#x", (unsigned)st);
}

static void test_sysinfo_handles(HMODULE ntdll)
{
    typedef NTSTATUS (WINAPI *NtQuerySystemInformation_t)(int, void *, ULONG, ULONG *);
    NtQuerySystemInformation_t pQSI = (NtQuerySystemInformation_t)GetProcAddress(ntdll, "NtQuerySystemInformation");
    CHECK(pQSI != NULL, "NtQuerySystemInformation export");
    if (!pQSI) return;

    ULONG ret = 0;
    NTSTATUS st = pQSI(16 /* SystemHandleInformation */, NULL, 0, &ret);
    CHECK((st == ST_INFO_LENGTH_MISMATCH || st == ST_SUCCESS) && ret > 0, "QSI(16) size query st=%#x ret=%lu", (unsigned)st, (unsigned long)ret);

    ULONG cap = ret + 8192;
    void *buf = malloc(cap);
    CHECK(buf != NULL, "malloc QSI(16)");
    if (buf) {
        st = pQSI(16, buf, cap, &ret);
        CHECK(st == ST_SUCCESS && *(ULONG *)buf > 0, "QSI(16) valid st=%#x cnt=%lu", (unsigned)st, (unsigned long)*(ULONG *)buf);
        free(buf);
    }

    ret = 0;
    st = pQSI(64 /* SystemExtendedHandleInformation */, NULL, 0, &ret);
    CHECK((st == ST_INFO_LENGTH_MISMATCH || st == ST_SUCCESS) && ret > 0, "QSI(64) size query st=%#x ret=%lu", (unsigned)st, (unsigned long)ret);

    /* RO buf / RO ret */
    st = pQSI(16, g_ro_page, 4096, &ret);
    CHECK(st == ST_ACCESS_VIOLATION, "QSI(16) RO buf st=%#x", (unsigned)st);
    st = pQSI(64, NULL, 0, (ULONG *)g_ro_page);
    CHECK(st == ST_ACCESS_VIOLATION, "QSI(64) RO ret st=%#x", (unsigned)st);
}

static void test_kb_sec_and_txf(HMODULE kb, HMODULE k32)
{
    typedef BOOL (WINAPI *SetProtectedPolicy_t)(const GUID *, ULONG_PTR, ULONG_PTR *);
    typedef BOOL (WINAPI *QueryProtectedPolicy_t)(const GUID *, ULONG_PTR *);
    typedef BOOL (WINAPI *GetMemoryErrorHandlingCapabilities_t)(ULONG *);
    typedef BOOL (WINAPI *AddResourceAttributeAce_t)(PACL, DWORD, DWORD, DWORD, PSID, void *, PDWORD);
    typedef uint64_t (WINAPI *NumaVirtualQueryNode_t)(ULONG, const ULONG_PTR *, ULONG_PTR *, SIZE_T);

    SetProtectedPolicy_t pSetPol = (SetProtectedPolicy_t)GetProcAddress(kb, "SetProtectedPolicy");
    QueryProtectedPolicy_t pQryPol = (QueryProtectedPolicy_t)GetProcAddress(kb, "QueryProtectedPolicy");
    GetMemoryErrorHandlingCapabilities_t pMemErr = (GetMemoryErrorHandlingCapabilities_t)GetProcAddress(kb, "GetMemoryErrorHandlingCapabilities");
    AddResourceAttributeAce_t pAddAce = (AddResourceAttributeAce_t)GetProcAddress(kb, "AddResourceAttributeAce");
    NumaVirtualQueryNode_t pNuma = (NumaVirtualQueryNode_t)GetProcAddress(k32, "NumaVirtualQueryNode");
    if (!pNuma) pNuma = (NumaVirtualQueryNode_t)GetProcAddress(kb, "NumaVirtualQueryNode");

    CHECK(pSetPol && pQryPol && pMemErr && pAddAce && pNuma, "KB1/TXF exports");
    if (pSetPol && pQryPol) {
        GUID pg = { 0x85a00001, 0x1111, 0x2222, { 3,4,5,6,7,8,9,10 } };
        ULONG_PTR oldv = 99, gotv = 0;
        CHECK(pSetPol(&pg, 0x1234, &oldv) && oldv == 0, "SetProtectedPolicy valid");
        CHECK(pQryPol(&pg, &gotv) && gotv == 0x1234, "QueryProtectedPolicy valid");
        SetLastError(0);
        CHECK(!pQryPol(&pg, (ULONG_PTR *)g_ro_page) && GetLastError() == ERROR_NOACCESS, "QueryProtectedPolicy RO out");
        SetLastError(0);
        CHECK(!pSetPol((const GUID *)g_noacc_page, 1, NULL) && GetLastError() == ERROR_NOACCESS, "SetProtectedPolicy NOACCESS guid");
        SetLastError(0);
        CHECK(!pSetPol(&pg, 0x5678, (ULONG_PTR *)g_ro_page) && GetLastError() == ERROR_NOACCESS, "SetProtectedPolicy RO oldv");
    }
    if (pMemErr) {
        ULONG caps = 0xdeadbeef;
        CHECK(pMemErr(&caps) && caps == 0, "GetMemoryErrorHandlingCapabilities valid");
        SetLastError(0);
        CHECK(!pMemErr((ULONG *)g_ro_page) && GetLastError() == ERROR_NOACCESS, "GetMemoryErrorHandlingCapabilities RO");
    }
    if (pAddAce) {
        BYTE acl_buf[256];
        memset(acl_buf, 0, sizeof(acl_buf));
        CHECK(InitializeAcl((PACL)acl_buf, sizeof(acl_buf), ACL_REVISION), "InitializeAcl");
        SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
        PSID sid = NULL;
        CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0,0,0,0,0,0,0, &sid), "AllocSid");
        struct {
            const WCHAR *Name;
            WORD ValueType;
            WORD Reserved;
            DWORD Flags;
            DWORD ValueCount;
            union { int64_t *pInt64; } Values;
        } attr = { L"H85Attr", 1 /* INT64 */, 0, 0, 1, { NULL } };
        int64_t val = 7;
        attr.Values.pInt64 = &val;
        struct { USHORT Version; USHORT Reserved; DWORD AttributeCount; void *pAttributeV1; } info = { 1, 0, 1, &attr };
        DWORD retlen = 0;
        CHECK(pAddAce((PACL)acl_buf, ACL_REVISION, 0, 0, sid, &info, &retlen) && retlen > 8, "AddResourceAttributeAce valid");
        BYTE *ro_acl = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro_acl != NULL && InitializeAcl((PACL)ro_acl, 256, ACL_REVISION), "init ro_acl");
        DWORD oldp = 0;
        CHECK(ro_acl && VirtualProtect(ro_acl, 4096, PAGE_READONLY, &oldp), "protect ro_acl");
        SetLastError(0);
        CHECK(!pAddAce((PACL)ro_acl, ACL_REVISION, 0, 0, sid, &info, &retlen) && GetLastError() == ERROR_NOACCESS, "AddResourceAttributeAce RO acl");
        if (ro_acl) VirtualFree(ro_acl, 0, MEM_RELEASE);
        SetLastError(0);
        CHECK(!pAddAce((PACL)acl_buf, ACL_REVISION, 0, 0, sid, &info, (PDWORD)g_ro_page) && GetLastError() == ERROR_NOACCESS, "AddResourceAttributeAce RO retlen");
        if (sid) FreeSid(sid);
    }
    if (pNuma) {
        ULONG_PTR in[2] = { (ULONG_PTR)g_ro_page + 0x123, (ULONG_PTR)g_ro_page + 0x456 };
        ULONG_PTR out[2] = { 0, 0 };
        uint64_t cnt = pNuma(2, in, out, sizeof(out));
        CHECK(cnt == 2 && out[0] == (in[0] & ~(ULONG_PTR)0xFFF) && out[1] == (in[1] & ~(ULONG_PTR)0xFFF),
              "NumaVirtualQueryNode valid cnt=%llu", (unsigned long long)cnt);
        SetLastError(0);
        CHECK(pNuma(2, (const ULONG_PTR *)g_noacc_page, out, sizeof(out)) == 0 && GetLastError() == ERROR_NOACCESS, "NumaVirtualQueryNode NOACCESS in");
        SetLastError(0);
        CHECK(pNuma(2, in, (ULONG_PTR *)g_ro_page, sizeof(out)) == 0 && GetLastError() == ERROR_NOACCESS, "NumaVirtualQueryNode RO out");
    }
}

static void test_appmodel_state_nls(HMODULE kb, HMODULE k32, HMODULE ntdll)
{
    typedef LONG (WINAPI *ParseAumid_t)(const WCHAR *, UINT32 *, WCHAR *, UINT32 *, WCHAR *);
    typedef LONG (WINAPI *FormatAumid_t)(const WCHAR *, const WCHAR *, UINT32 *, WCHAR *);
    typedef LONG (WINAPI *QuirkGetData_t)(ULONG, void *);
    typedef LONG (WINAPI *QuirkIsEnabledForProcess_t)(HANDLE, ULONG_PTR, BOOL *);
    typedef DWORD (WINAPI *AreThereScripts_t)(BOOL *);
    typedef BOOL (WINAPI *SetStateVersion_t)(HANDLE, UINT32);
    typedef NTSTATUS (WINAPI *CreateNlsSd_t)(void *, SIZE_T, ULONG);
    typedef void *(WINAPI *UawWcscpy_t)(void *, const void *); /* actually CDECL */
    typedef void *(__cdecl *UawWcscpyC_t)(void *, const void *);
    typedef DWORD (WINAPI *EnumCompW_t)(int, ULONG, WCHAR *, DWORD *);
    typedef DWORD (WINAPI *EnumCompA_t)(int, ULONG, char *, DWORD *);
    typedef BOOL (WINAPI *DnsToCompA_t)(const char *, char *, DWORD *);
    typedef NTSTATUS (WINAPI *NtQueryIntervalProfile_t)(ULONG, ULONG *);
    (void)sizeof(UawWcscpy_t);

    ParseAumid_t pParse = (ParseAumid_t)GetProcAddress(kb, "ParseApplicationUserModelId");
    FormatAumid_t pFormat = (FormatAumid_t)GetProcAddress(kb, "FormatApplicationUserModelId");
    if (pParse && pFormat) {
        WCHAR aumid[128], pfn[64], praid[64];
        UINT32 al = 128, fl = 64, pl = 64;
        LONG rc = pFormat(L"Contoso.App_8wekyb3d8bbwe", L"App", &al, aumid);
        CHECK(rc == ERROR_SUCCESS && wcscmp(aumid, L"Contoso.App_8wekyb3d8bbwe!App") == 0, "FormatAUMID valid rc=%ld", (long)rc);
        rc = pParse(aumid, &fl, pfn, &pl, praid);
        CHECK(rc == ERROR_SUCCESS && wcscmp(pfn, L"Contoso.App_8wekyb3d8bbwe") == 0 && wcscmp(praid, L"App") == 0, "ParseAUMID valid rc=%ld", (long)rc);
        fl = 64; pl = 64;
        rc = pParse(aumid, &fl, (WCHAR *)g_ro_page, &pl, praid);
        CHECK(rc == ERROR_NOACCESS, "ParseAUMID RO pfn rc=%ld", (long)rc);
        rc = pParse(aumid, (UINT32 *)g_ro_page, pfn, &pl, praid);
        CHECK(rc == ERROR_NOACCESS, "ParseAUMID RO pfnLen rc=%ld", (long)rc);
    }

    QuirkGetData_t pQgd = (QuirkGetData_t)GetProcAddress(kb, "QuirkGetData");
    QuirkIsEnabledForProcess_t pQep = (QuirkIsEnabledForProcess_t)GetProcAddress(kb, "QuirkIsEnabledForProcess");
    AreThereScripts_t pLogoff = (AreThereScripts_t)GetProcAddress(kb, "AreThereVisibleLogoffScriptsInternal");
    SetStateVersion_t pSsv = (SetStateVersion_t)GetProcAddress(kb, "SetStateVersion");
    if (pQgd && pQep && pLogoff) {
        DWORD d = 0x55;
        BOOL b = TRUE;
        CHECK(pQgd(1, &d) == ERROR_SUCCESS && d == 0, "QuirkGetData valid");
        CHECK(pQgd(1, g_ro_page) == ERROR_NOACCESS, "QuirkGetData RO");
        CHECK(pQep(GetCurrentProcess(), 1, &b) == ERROR_SUCCESS && b == FALSE, "QuirkIsEnabledForProcess valid");
        CHECK(pQep(GetCurrentProcess(), 1, (BOOL *)g_ro_page) == ERROR_NOACCESS, "QuirkIsEnabledForProcess RO");
        b = TRUE;
        CHECK(pLogoff(&b) == ERROR_SUCCESS && b == FALSE, "AreThereVisibleLogoffScriptsInternal valid");
        CHECK(pLogoff((BOOL *)g_ro_page) == ERROR_NOACCESS, "AreThereVisibleLogoffScriptsInternal RO");
    }
    if (pSsv) {
        XMM_GUARD_BEGIN();
        BOOL r = pSsv((HANDLE)(ULONG_PTR)0x1234, 1);
        XMM_GUARD_END("SetStateVersion");
        CHECK(!r, "SetStateVersion invalid handle");
    }

    NtQueryIntervalProfile_t pQip = (NtQueryIntervalProfile_t)GetProcAddress(ntdll, "NtQueryIntervalProfile");
    if (pQip) {
        ULONG iv = 0;
        XMM_GUARD_BEGIN();
        NTSTATUS st = pQip(0, &iv);
        XMM_GUARD_END("NtQueryIntervalProfile");
        CHECK(st == ST_SUCCESS && iv > 0, "NtQueryIntervalProfile valid st=%#x iv=%lu", (unsigned)st, (unsigned long)iv);
    }

    CreateNlsSd_t pNlsSd = (CreateNlsSd_t)GetProcAddress(k32, "CreateNlsSecurityDescriptor");
    UawWcscpyC_t pUawCpy = (UawWcscpyC_t)GetProcAddress(k32, "uaw_wcscpy");
    EnumCompW_t pEnumW = (EnumCompW_t)GetProcAddress(k32, "EnumerateLocalComputerNamesW");
    EnumCompA_t pEnumA = (EnumCompA_t)GetProcAddress(k32, "EnumerateLocalComputerNamesA");
    DnsToCompA_t pDnsA = (DnsToCompA_t)GetProcAddress(kb, "DnsHostnameToComputerNameA");
    if (pNlsSd) {
        BYTE sd[64];
        CHECK(pNlsSd(sd, sizeof(sd), 0) == ST_SUCCESS && sd[0] == 1, "CreateNlsSecurityDescriptor valid");
        CHECK(pNlsSd(g_ro_page, 64, 0) == ST_ACCESS_VIOLATION, "CreateNlsSecurityDescriptor RO");
    }
    if (pUawCpy) {
        WCHAR dst[16];
        CHECK(pUawCpy(dst, L"abc") == dst && wcscmp(dst, L"abc") == 0, "uaw_wcscpy valid");
        CHECK(pUawCpy(g_ro_page, L"abc") == NULL, "uaw_wcscpy RO");
    }
    if (pEnumW && pEnumA) {
        WCHAR wb[256];
        DWORD wn = 256;
        CHECK(pEnumW(0, 0, wb, &wn) == ERROR_SUCCESS && wn >= 2, "EnumerateLocalComputerNamesW valid");
        wn = 256;
        CHECK(pEnumW(0, 0, (WCHAR *)g_ro_page, &wn) == ERROR_NOACCESS, "EnumerateLocalComputerNamesW RO");
        char ab[256];
        DWORD an = 256;
        CHECK(pEnumA(0, 0, ab, &an) == ERROR_SUCCESS && an >= 2, "EnumerateLocalComputerNamesA valid");
        an = 256;
        CHECK(pEnumA(0, 0, (char *)g_ro_page, &an) == ERROR_NOACCESS, "EnumerateLocalComputerNamesA RO");
    }
    if (pDnsA) {
        char out[32];
        DWORD sz = sizeof(out);
        CHECK(pDnsA("host01.example.com", out, &sz) && strcmp(out, "HOST01") == 0, "DnsHostnameToComputerNameA valid");
        sz = 32;
        SetLastError(0);
        CHECK(!pDnsA("host01.example.com", (char *)g_ro_page, &sz) && GetLastError() == ERROR_NOACCESS, "DnsHostnameToComputerNameA RO");
    }
}

static void test_rename_and_job(HMODULE ntdll)
{
    typedef NTSTATUS (WINAPI *NtSetInformationFile_t)(HANDLE, IOSB *, void *, ULONG, int);
    NtSetInformationFile_t pSetInfo = (NtSetInformationFile_t)GetProcAddress(ntdll, "NtSetInformationFile");
    CHECK(pSetInfo != NULL, "NtSetInformationFile export");

    WCHAR tmpdir[MAX_PATH], src[MAX_PATH], dst[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    swprintf(src, MAX_PATH, L"%lstt_h85_ren_a_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    swprintf(dst, MAX_PATH, L"%lstt_h85_ren_b_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(src);
    DeleteFileW(dst);

    HANDLE hf = CreateFileW(src, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create rename test file");
    if (hf != INVALID_HANDLE_VALUE && pSetInfo) {
        const WCHAR *new_rel = wcsrchr(dst, L'\\') + 1;
        size_t nl = wcslen(new_rel) * sizeof(WCHAR);
        size_t sz = sizeof(BOOLEAN) + (sizeof(void *) - 1) + sizeof(HANDLE) + sizeof(ULONG) + nl;
        struct {
            BOOLEAN ReplaceIfExists;
            HANDLE RootDirectory;
            ULONG FileNameLength;
            WCHAR FileName[128];
        } ri;
        memset(&ri, 0, sizeof(ri));
        ri.ReplaceIfExists = TRUE;
        ri.RootDirectory = NULL;
        ri.FileNameLength = (ULONG)nl;
        memcpy(ri.FileName, new_rel, nl);
        IOSB iosb = { { 0 }, 0 };
        NTSTATUS st = pSetInfo(hf, &iosb, &ri, (ULONG)(offsetof(typeof(ri), FileName) + nl), 10 /* FileRenameInformation */);
        CHECK(st == ST_SUCCESS, "FileRenameInformation st=%#x", (unsigned)st);
        (void)sz;

        WCHAR final_path[MAX_PATH];
        DWORD flen = GetFinalPathNameByHandleW(hf, final_path, MAX_PATH, FILE_NAME_NORMALIZED);
        CHECK(flen > 0 && wcsstr(final_path, new_rel) != NULL, "GetFinalPathNameByHandleW after rename flen=%lu", (unsigned long)flen);
        CloseHandle(hf);
    }
    DeleteFileW(src);
    DeleteFileW(dst);

    /* Named Job Object (H85-DLK-12 mmap_unflocked + H85-PRF-04 SysvScopedLock) */
    WCHAR jname[64];
    swprintf(jname, 64, L"Local\\tt_h85_job_%lu", (unsigned long)GetCurrentProcessId());
    XMM_GUARD_BEGIN();
    HANDLE hj = CreateJobObjectW(NULL, jname);
    XMM_GUARD_END("CreateJobObjectW");
    CHECK(hj != NULL, "CreateJobObjectW named");
    if (hj) {
        XMM_GUARD_BEGIN();
        HANDLE hj2 = OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, jname);
        XMM_GUARD_END("OpenJobObjectW");
        CHECK(hj2 != NULL, "OpenJobObjectW named");
        if (hj2) CloseHandle(hj2);
        CloseHandle(hj);
    }
}

int main(void)
{
    init_fault_pages();
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE kb = LoadLibraryW(L"kernelbase.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(ntdll && kb && k32, "module handles");

    test_ldr_dll_dir(ntdll);
    test_dos_search_path(ntdll);
    test_propset(ntdll);
    test_sysinfo_handles(ntdll);
    test_kb_sec_and_txf(kb, k32);
    test_appmodel_state_nls(kb, k32, ntdll);
    test_rename_and_job(ntdll);

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_noacc_page) VirtualFree(g_noacc_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P2_AV2_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H85_P2_AV2_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
