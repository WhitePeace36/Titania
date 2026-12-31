/*
 * Sibling scan Lane B (sib-h68-cxa-guard.md) regression test:
 * Exercises every fixed __cxa_guard_acquire BB0 XMM6-15 spill & uncached tt_builtin_lookup
 * path across Core NT / Sync / Net / Crypto / File / DirectShow (sent_messages.h),
 * including multi-threaded cold-init races, functional parity, and x86_64 XMM6-15 preservation:
 *   1. src/wnf.cpp (WnfTables atomic lazy init)
 *   2. src/crypto.cpp + .inc (SystemFunction040/041 AES & 3DES, BCryptMultiHash,
 *      DSA 512-bit small cache, CAPI reg/default provider, DPAPI-NG descriptor table)
 *   3. src/ntdll_vm.cpp (MemoryPartition0 + named partition, AWE physical pages)
 *   4. src/iocp.cpp (named IoCompletion + named WaitCompletionPacket)
 *   5. src/winhttp.cpp (WINHTTP_OPTION_UNLOAD_NOTIFY_EVENT replace + session close signal)
 *   6. src/ws2_32_ws1.cpp + src/ws2_32_ext.cpp (WSASendDisconnect/WSARecvDisconnect, WSAIoctl)
 *   7. src/file.cpp (GetVolumeNameForVolumeMountPointW -> full_path_name_w, GetFileInformationByHandleEx)
 *   8. src/util/sent_messages.h (FilterGraph IMediaControl::GetState with message queue)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static volatile LONG g_fails = 0;
#define CHECK(c, ...) do { if (!(c)) { InterlockedIncrement(&g_fails); printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA_;

static void init_oa(OA_ *oa, US_ *us, const WCHAR *name)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    if (name) {
        size_t n = wcslen(name);
        us->Buffer = (WCHAR *)name;
        us->Length = (USHORT)(n * sizeof(WCHAR));
        us->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
        oa->ObjectName = us;
        oa->Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
    }
}

/* ---------------- 1. WNF ---------------- */
typedef LONG (WINAPI *pNtCreateWnfStateName)(uint64_t *, ULONG, ULONG, BOOLEAN, const void *, ULONG, void *);
typedef LONG (WINAPI *pNtUpdateWnfStateData)(const uint64_t *, const void *, ULONG, const void *, const void *, ULONG, ULONG);
typedef LONG (WINAPI *pNtQueryWnfStateData)(const uint64_t *, const void *, const void *, ULONG *, void *, ULONG *);
typedef LONG (WINAPI *pNtQueryWnfStateNameInformation)(const uint64_t *, ULONG, const void *, void *, ULONG);
typedef LONG (WINAPI *pNtSubscribeWnfStateChange)(const uint64_t *, ULONG, ULONG, uint64_t *);
typedef LONG (WINAPI *pNtUnsubscribeWnfStateChange)(const uint64_t *);
typedef LONG (WINAPI *pNtGetCompleteWnfStateSubscription)(const uint64_t *, const uint64_t *, ULONG, ULONG, void *, ULONG);
typedef LONG (WINAPI *pNtSetWnfProcessNotificationEvent)(HANDLE);
typedef LONG (WINAPI *pNtDeleteWnfStateData)(const uint64_t *, const void *);
typedef LONG (WINAPI *pNtDeleteWnfStateName)(const uint64_t *);

static struct {
    pNtCreateWnfStateName create_name;
    pNtUpdateWnfStateData update_data;
    pNtQueryWnfStateData query_data;
    pNtQueryWnfStateNameInformation query_info;
    pNtSubscribeWnfStateChange subscribe;
    pNtUnsubscribeWnfStateChange unsubscribe;
    pNtGetCompleteWnfStateSubscription get_complete;
    pNtSetWnfProcessNotificationEvent set_event;
    pNtDeleteWnfStateData del_data;
    pNtDeleteWnfStateName del_name;
} g_wnf;

static void wnf_one_call(void *arg)
{
    int idx = *(int *)arg;
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    uint64_t name = 0;
    LONG st = g_wnf.create_name(&name, 3 /* WnfTemporaryStateName */, 2 /* WnfDataScopeUser */, FALSE, NULL, 256, &sd);
    CHECK(st == 0 && name != 0, "NtCreateWnfStateName[%d] -> 0x%08lx", idx, (unsigned long)st);
    if (st != 0) return;

    uint32_t val = 0x14400000u + (uint32_t)idx;
    st = g_wnf.update_data(&name, &val, sizeof val, NULL, NULL, 0, 0);
    CHECK(st == 0, "NtUpdateWnfStateData[%d] -> 0x%08lx", idx, (unsigned long)st);

    ULONG exists = 0;
    st = g_wnf.query_info(&name, 0 /* WnfInfoStateNameExist */, NULL, &exists, sizeof exists);
    CHECK(st == 0 && exists != 0, "NtQueryWnfStateNameInformation[%d] -> 0x%08lx exists=%lu", idx, (unsigned long)st, (unsigned long)exists);

    ULONG stamp = 0, got_sz = sizeof val;
    uint32_t got = 0;
    st = g_wnf.query_data(&name, NULL, NULL, &stamp, &got, &got_sz);
    CHECK(st == 0 && stamp >= 1 && got_sz == sizeof val && got == val,
          "NtQueryWnfStateData[%d] -> 0x%08lx stamp=%lu got=0x%x", idx, (unsigned long)st, (unsigned long)stamp, got);

    uint64_t serial = 0;
    st = g_wnf.subscribe(&name, stamp, 1, &serial);
    CHECK(st == 0, "NtSubscribeWnfStateChange[%d] -> 0x%08lx", idx, (unsigned long)st);

    BYTE deliv[128] = {};
    st = g_wnf.get_complete(&name, &serial, 1, 0, deliv, sizeof deliv);
    CHECK(st == 0 || st == (LONG)0x00000102 /* STATUS_TIMEOUT */ || st == (LONG)0x8000001A /* STATUS_NO_MORE_ENTRIES */,
          "NtGetCompleteWnfStateSubscription[%d] -> 0x%08lx", idx, (unsigned long)st);

    st = g_wnf.unsubscribe(&name);
    CHECK(st == 0, "NtUnsubscribeWnfStateChange[%d] -> 0x%08lx", idx, (unsigned long)st);
    st = g_wnf.del_data(&name, NULL);
    CHECK(st == 0, "NtDeleteWnfStateData[%d] -> 0x%08lx", idx, (unsigned long)st);
    st = g_wnf.del_name(&name);
    CHECK(st == 0, "NtDeleteWnfStateName[%d] -> 0x%08lx", idx, (unsigned long)st);
}

static DWORD WINAPI wnf_worker(LPVOID p)
{
    int idx = (int)(INT_PTR)p;
    for (int i = 0; i < 4; i++) {
        int arg = idx * 16 + i;
        CHECK(run_check_xmm(wnf_one_call, &arg, 0x1100ULL + (uint64_t)arg), "WNF XMM6-15 clobbered");
    }
    return 0;
}

static void test_wnf(HMODULE ntdll)
{
    g_wnf.create_name = (pNtCreateWnfStateName)GetProcAddress(ntdll, "NtCreateWnfStateName");
    g_wnf.update_data = (pNtUpdateWnfStateData)GetProcAddress(ntdll, "NtUpdateWnfStateData");
    g_wnf.query_data = (pNtQueryWnfStateData)GetProcAddress(ntdll, "NtQueryWnfStateData");
    g_wnf.query_info = (pNtQueryWnfStateNameInformation)GetProcAddress(ntdll, "NtQueryWnfStateNameInformation");
    g_wnf.subscribe = (pNtSubscribeWnfStateChange)GetProcAddress(ntdll, "NtSubscribeWnfStateChange");
    g_wnf.unsubscribe = (pNtUnsubscribeWnfStateChange)GetProcAddress(ntdll, "NtUnsubscribeWnfStateChange");
    g_wnf.get_complete = (pNtGetCompleteWnfStateSubscription)GetProcAddress(ntdll, "NtGetCompleteWnfStateSubscription");
    g_wnf.set_event = (pNtSetWnfProcessNotificationEvent)GetProcAddress(ntdll, "NtSetWnfProcessNotificationEvent");
    g_wnf.del_data = (pNtDeleteWnfStateData)GetProcAddress(ntdll, "NtDeleteWnfStateData");
    g_wnf.del_name = (pNtDeleteWnfStateName)GetProcAddress(ntdll, "NtDeleteWnfStateName");
    CHECK(g_wnf.create_name && g_wnf.update_data && g_wnf.query_data && g_wnf.query_info &&
          g_wnf.subscribe && g_wnf.unsubscribe && g_wnf.get_complete && g_wnf.set_event &&
          g_wnf.del_data && g_wnf.del_name, "missing WNF exports");
    if (!g_wnf.create_name) return;

    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    LONG st = g_wnf.set_event(ev);
    CHECK(st == 0, "NtSetWnfProcessNotificationEvent -> 0x%08lx", (unsigned long)st);

    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, wnf_worker, (LPVOID)(INT_PTR)i, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);

    g_wnf.set_event(NULL);
    CloseHandle(ev);
}

/* ---------------- 2. Crypto ---------------- */
typedef LONG (WINAPI *pSF040)(void *, ULONG, ULONG);
typedef LONG (WINAPI *pBCryptCreateMultiHash)(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE *, ULONG, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
typedef LONG (WINAPI *pBCryptProcessMultiOperations)(BCRYPT_HANDLE, ULONG, void *, ULONG, ULONG);
typedef LONG (WINAPI *pNCryptCreateProtectionDescriptor)(const WCHAR *, DWORD, void **);
typedef LONG (WINAPI *pNCryptCloseProtectionDescriptor)(void *);

typedef struct {
    ULONG iHash;
    ULONG hashOperation;
    BYTE *pbBuffer;
    ULONG cbBuffer;
} BCRYPT_MULTI_HASH_OP_;

static pSF040 g_sf040, g_sf041;
static pBCryptCreateMultiHash g_bc_cmh;
static pBCryptProcessMultiOperations g_bc_pmo;
static pNCryptCreateProtectionDescriptor g_nc_cpd;
static pNCryptCloseProtectionDescriptor g_nc_clpd;

static void crypto_mem_call(void *arg)
{
    int idx = *(int *)arg;
    /* 16-byte AES path */
    BYTE b16[16], orig16[16];
    for (int i = 0; i < 16; i++) orig16[i] = b16[i] = (BYTE)(idx * 17 + i + 1);
    LONG st = g_sf040(b16, sizeof b16, 0);
    CHECK(st == 0 && memcmp(b16, orig16, 16) != 0, "SF040 AES failed st=0x%08lx", (unsigned long)st);
    st = g_sf041(b16, sizeof b16, 0);
    CHECK(st == 0 && memcmp(b16, orig16, 16) == 0, "SF041 AES roundtrip failed st=0x%08lx", (unsigned long)st);

    /* 8-byte 3DES path */
    BYTE b8[8], orig8[8];
    for (int i = 0; i < 8; i++) orig8[i] = b8[i] = (BYTE)(idx * 31 + i + 3);
    st = g_sf040(b8, sizeof b8, 0);
    CHECK(st == 0 && memcmp(b8, orig8, 8) != 0, "SF040 3DES failed st=0x%08lx", (unsigned long)st);
    st = g_sf041(b8, sizeof b8, 0);
    CHECK(st == 0 && memcmp(b8, orig8, 8) == 0, "SF041 3DES roundtrip failed st=0x%08lx", (unsigned long)st);

    /* Invalid length must return STATUS_INVALID_PARAMETER (0xC000000D) */
    st = g_sf040(b8, 7, 0);
    CHECK(st == (LONG)0xC000000D, "SF040 bad len -> 0x%08lx", (unsigned long)st);
}

static void crypto_multihash_call(void *arg)
{
    BCRYPT_ALG_HANDLE alg = (BCRYPT_ALG_HANDLE)arg;
    BCRYPT_HASH_HANDLE mh = NULL;
    LONG st = g_bc_cmh(alg, &mh, 2, NULL, 0, NULL, 0, 0);
    CHECK(st == 0 && mh != NULL, "BCryptCreateMultiHash -> 0x%08lx", (unsigned long)st);
    if (st != 0 || !mh) return;

    static const BYTE msg0[] = "abc";
    static const BYTE msg1[] = "";
    /* SHA-256("abc") and SHA-256("") */
    static const BYTE exp0[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    static const BYTE exp1[32] = {
        0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,
        0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55
    };
    BYTE d0[32] = {}, d1[32] = {};
    BCRYPT_MULTI_HASH_OP_ ops[4] = {
        { 0, 1 /* HASH_DATA */, (BYTE *)msg0, 3 },
        { 1, 1 /* HASH_DATA */, (BYTE *)msg1, 0 },
        { 0, 2 /* FINISH_HASH */, d0, 32 },
        { 1, 2 /* FINISH_HASH */, d1, 32 },
    };
    st = g_bc_pmo(mh, 1 /* BCRYPT_OPERATION_TYPE_HASH */, ops, sizeof ops, 0);
    CHECK(st == 0 && memcmp(d0, exp0, 32) == 0 && memcmp(d1, exp1, 32) == 0,
          "BCryptProcessMultiOperations -> 0x%08lx", (unsigned long)st);
    st = BCryptDestroyHash(mh);
    CHECK(st == 0, "BCryptDestroyHash(mh) -> 0x%08lx", (unsigned long)st);
}

static void crypto_dpapi_ng_call(void *arg)
{
    (void)arg;
    void *desc = NULL;
    LONG st = g_nc_cpd(L"LOCAL=user", 0, &desc);
    CHECK(st == 0 && desc != NULL, "NCryptCreateProtectionDescriptor -> 0x%08lx", (unsigned long)st);
    if (desc) {
        st = g_nc_clpd(desc);
        CHECK(st == 0, "NCryptCloseProtectionDescriptor -> 0x%08lx", (unsigned long)st);
    }
}

static DWORD WINAPI crypto_worker(LPVOID p)
{
    int idx = (int)(INT_PTR)p;
    for (int i = 0; i < 3; i++) {
        int arg = idx * 8 + i;
        CHECK(run_check_xmm(crypto_mem_call, &arg, 0x2100ULL + (uint64_t)arg), "SF040/041 XMM6-15 clobbered");
        if (g_nc_cpd && g_nc_clpd)
            CHECK(run_check_xmm(crypto_dpapi_ng_call, NULL, 0x2200ULL + (uint64_t)arg), "DPAPI-NG XMM6-15 clobbered");
    }
    return 0;
}

static void test_crypto(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE bc = LoadLibraryA("bcrypt.dll");
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    g_sf040 = (pSF040)GetProcAddress(adv, "SystemFunction040");
    g_sf041 = (pSF040)GetProcAddress(adv, "SystemFunction041");
    g_bc_cmh = (pBCryptCreateMultiHash)GetProcAddress(bc, "BCryptCreateMultiHash");
    g_bc_pmo = (pBCryptProcessMultiOperations)GetProcAddress(bc, "BCryptProcessMultiOperations");
    g_nc_cpd = (pNCryptCreateProtectionDescriptor)GetProcAddress(nc, "NCryptCreateProtectionDescriptor");
    g_nc_clpd = (pNCryptCloseProtectionDescriptor)GetProcAddress(nc, "NCryptCloseProtectionDescriptor");
    CHECK(g_sf040 && g_sf041 && g_bc_cmh && g_bc_pmo, "missing crypto exports");

    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, crypto_worker, (LPVOID)(INT_PTR)i, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);

    BCRYPT_ALG_HANDLE alg = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0 && alg, "BCryptOpenAlgorithmProvider");
    if (alg) {
        for (int i = 0; i < 4; i++)
            CHECK(run_check_xmm(crypto_multihash_call, alg, 0x2300ULL + (uint64_t)i), "BCryptMultiHash XMM6-15 clobbered");
        BCryptCloseAlgorithmProvider(alg, 0);
    }

    /* CAPI small DSS keygen (dsa_small_cache) + default provider + unique container */
    DWORD prov_len = 0;
    CHECK(CryptGetDefaultProviderA(PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT, NULL, &prov_len) && prov_len > 0,
          "CryptGetDefaultProviderA size err=%lu", (unsigned long)GetLastError());
    HCRYPTPROV hprov = 0;
    if (CryptAcquireContextA(&hprov, NULL, NULL, PROV_DSS, CRYPT_VERIFYCONTEXT)) {
        HCRYPTKEY hkey = 0;
        /* 512-bit DSS key exercises dsa_small_cache */
        BOOL ok = CryptGenKey(hprov, AT_SIGNATURE, (512u << 16), &hkey);
        CHECK(ok && hkey != 0, "CryptGenKey 512-bit DSS err=%lu", (unsigned long)GetLastError());
        if (hkey) CryptDestroyKey(hkey);
        CryptReleaseContext(hprov, 0);
    }
    if (CryptAcquireContextA(&hprov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        char uq[256] = {};
        DWORD uqlen = sizeof uq;
        BOOL ok = CryptGetProvParam(hprov, PP_UNIQUE_CONTAINER, (BYTE *)uq, &uqlen, 0);
        CHECK(ok || GetLastError() == (DWORD)NTE_BAD_KEYSET || GetLastError() == ERROR_MORE_DATA,
              "CryptGetProvParam PP_UNIQUE_CONTAINER err=%lu", (unsigned long)GetLastError());
        CryptReleaseContext(hprov, 0);
    }
}

/* ---------------- 3. NT VM (Partitions + AWE) ---------------- */
#ifdef _WIN64
typedef LONG (WINAPI *pNtCreatePartition)(HANDLE, HANDLE *, ACCESS_MASK, OA_ *, ULONG);
#else
typedef LONG (WINAPI *pNtCreatePartition)(HANDLE, HANDLE *, ACCESS_MASK, OA_ *);
#endif
typedef LONG (WINAPI *pNtOpenPartition)(HANDLE *, ACCESS_MASK, OA_ *);
typedef LONG (WINAPI *pNtAllocateUserPhysicalPages)(HANDLE, ULONG_PTR *, ULONG_PTR *);
typedef LONG (WINAPI *pNtMapUserPhysicalPages)(void *, ULONG_PTR, ULONG_PTR *);
typedef LONG (WINAPI *pNtMapUserPhysicalPagesScatter)(void **, ULONG_PTR, ULONG_PTR *);
typedef LONG (WINAPI *pNtFreeUserPhysicalPages)(HANDLE, ULONG_PTR *, ULONG_PTR *);

static struct {
    pNtCreatePartition create_part;
    pNtOpenPartition open_part;
    pNtAllocateUserPhysicalPages alloc_awe;
    pNtMapUserPhysicalPages map_awe;
    pNtMapUserPhysicalPagesScatter map_scatter;
    pNtFreeUserPhysicalPages free_awe;
} g_vm;

static void vm_call(void *arg)
{
    (void)arg;
    OA_ oa; US_ us;
    init_oa(&oa, &us, L"\\KernelObjects\\MemoryPartition0");
    HANDLE sys_p = NULL;
    LONG st = g_vm.open_part(&sys_p, 3 /* MEMORY_PARTITION_QUERY_ACCESS | MODIFY_ACCESS */, &oa);
    CHECK(st == 0 && sys_p != NULL, "NtOpenPartition(MemoryPartition0) -> 0x%08lx", (unsigned long)st);

    HANDLE child = NULL;
    OA_ coa; US_ cus;
    init_oa(&coa, &cus, L"\\BaseNamedObjects\\titania_sib_part_1440");
#ifdef _WIN64
    st = g_vm.create_part(sys_p, &child, 3 /* QUERY | MODIFY */, &coa, 0);
#else
    st = g_vm.create_part(sys_p, &child, 3 /* QUERY | MODIFY */, &coa);
#endif
    CHECK(st == 0 && child != NULL, "NtCreatePartition -> 0x%08lx", (unsigned long)st);
    if (child) {
        HANDLE opened = NULL;
        st = g_vm.open_part(&opened, 1, &coa);
        CHECK(st == 0 && opened != NULL, "NtOpenPartition(named) -> 0x%08lx", (unsigned long)st);
        if (opened) CloseHandle(opened);
        CloseHandle(child);
    }
    if (sys_p) CloseHandle(sys_p);

    /* AWE allocate -> map -> verify write/read -> scatter unmap -> free */
    ULONG_PTR npages = 2;
    ULONG_PTR pfns[2] = { 0, 0 };
    st = g_vm.alloc_awe(GetCurrentProcess(), &npages, pfns);
    CHECK(st == 0 && npages == 2, "NtAllocateUserPhysicalPages -> 0x%08lx n=%lu", (unsigned long)st, (unsigned long)npages);
    if (st == 0 && npages == 2) {
        BYTE *va = (BYTE *)VirtualAlloc(NULL, 2 * 4096, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
        CHECK(va != NULL, "VirtualAlloc(MEM_PHYSICAL) err=%lu", (unsigned long)GetLastError());
        if (va) {
            st = g_vm.map_awe(va, 2, pfns);
            CHECK(st == 0, "NtMapUserPhysicalPages -> 0x%08lx", (unsigned long)st);
            if (st == 0) {
                va[0] = 0x5A; va[4096] = 0xA5;
                CHECK(va[0] == 0x5A && va[4096] == 0xA5, "AWE data mismatch");
                void *vas[2] = { va, va + 4096 };
                st = g_vm.map_scatter(vas, 2, NULL);
                CHECK(st == 0, "NtMapUserPhysicalPagesScatter(unmap) -> 0x%08lx", (unsigned long)st);
            }
            VirtualFree(va, 0, MEM_RELEASE);
        }
        ULONG_PTR fn = 2;
        st = g_vm.free_awe(GetCurrentProcess(), &fn, pfns);
        CHECK(st == 0 && fn == 2, "NtFreeUserPhysicalPages -> 0x%08lx", (unsigned long)st);
    }
}

static void test_ntdll_vm(HMODULE ntdll)
{
    g_vm.create_part = (pNtCreatePartition)GetProcAddress(ntdll, "NtCreatePartition");
    g_vm.open_part = (pNtOpenPartition)GetProcAddress(ntdll, "NtOpenPartition");
    g_vm.alloc_awe = (pNtAllocateUserPhysicalPages)GetProcAddress(ntdll, "NtAllocateUserPhysicalPages");
    g_vm.map_awe = (pNtMapUserPhysicalPages)GetProcAddress(ntdll, "NtMapUserPhysicalPages");
    g_vm.map_scatter = (pNtMapUserPhysicalPagesScatter)GetProcAddress(ntdll, "NtMapUserPhysicalPagesScatter");
    g_vm.free_awe = (pNtFreeUserPhysicalPages)GetProcAddress(ntdll, "NtFreeUserPhysicalPages");
    CHECK(g_vm.create_part && g_vm.open_part && g_vm.alloc_awe && g_vm.map_awe && g_vm.map_scatter && g_vm.free_awe,
          "missing VM exports");
    if (!g_vm.create_part) return;

    for (int i = 0; i < 3; i++)
        CHECK(run_check_xmm(vm_call, NULL, 0x3100ULL + (uint64_t)i), "NT VM XMM6-15 clobbered");
}

/* ---------------- 4. IOCP + WCP ---------------- */
typedef LONG (WINAPI *pNtCreateIoCompletion)(HANDLE *, ACCESS_MASK, OA_ *, ULONG);
typedef LONG (WINAPI *pNtOpenIoCompletion)(HANDLE *, ACCESS_MASK, OA_ *);
typedef LONG (WINAPI *pNtSetIoCompletion)(HANDLE, PVOID, PVOID, LONG, ULONG_PTR);
typedef LONG (WINAPI *pNtCreateWaitCompletionPacket)(HANDLE *, ACCESS_MASK, OA_ *);
typedef LONG (WINAPI *pNtAssociateWaitCompletionPacket)(HANDLE, HANDLE, HANDLE, PVOID, PVOID, LONG, ULONG_PTR, BOOLEAN *);
typedef LONG (WINAPI *pNtCancelWaitCompletionPacket)(HANDLE, BOOLEAN);

static struct {
    pNtCreateIoCompletion create_iocp;
    pNtOpenIoCompletion open_iocp;
    pNtSetIoCompletion set_iocp;
    pNtCreateWaitCompletionPacket create_wcp;
    pNtAssociateWaitCompletionPacket assoc_wcp;
    pNtCancelWaitCompletionPacket cancel_wcp;
} g_iocp;

static void iocp_call(void *arg)
{
    (void)arg;
    OA_ oa; US_ us;
    init_oa(&oa, &us, L"\\BaseNamedObjects\\titania_sib_iocp_1440");
    HANDLE port = NULL;
    LONG st = g_iocp.create_iocp(&port, 0x1F0003 /* IO_COMPLETION_ALL_ACCESS */, &oa, 1);
    CHECK(st == 0 && port != NULL, "NtCreateIoCompletion -> 0x%08lx", (unsigned long)st);
    if (st == 0 && port) {
        HANDLE port2 = NULL;
        st = g_iocp.open_iocp(&port2, 0x1F0003, &oa);
        CHECK(st == 0 && port2 != NULL, "NtOpenIoCompletion -> 0x%08lx", (unsigned long)st);
        if (port2) {
            st = g_iocp.set_iocp(port2, (PVOID)0x1234, (PVOID)0x5678, 0, 42);
            CHECK(st == 0, "NtSetIoCompletion -> 0x%08lx", (unsigned long)st);
            DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
            BOOL ok = GetQueuedCompletionStatus(port, &bytes, &key, &ov, 1000);
            CHECK(ok && bytes == 42 && key == 0x1234 && (uintptr_t)ov == 0x5678, "GQCS mismatch");
            CloseHandle(port2);
        }
        OA_ woa; US_ wus;
        init_oa(&woa, &wus, L"\\BaseNamedObjects\\titania_sib_wcp_1440");
        HANDLE wcp = NULL;
        st = g_iocp.create_wcp(&wcp, 0x1F0001 /* WAIT_COMPLETION_PACKET_ALL_ACCESS */, &woa);
        CHECK(st == 0 && wcp != NULL, "NtCreateWaitCompletionPacket -> 0x%08lx", (unsigned long)st);
        if (wcp) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            BOOLEAN already = FALSE;
            st = g_iocp.assoc_wcp(wcp, port, ev, (PVOID)0x99, NULL, 0, 0, &already);
            CHECK(st == 0 && !already, "NtAssociateWaitCompletionPacket -> 0x%08lx", (unsigned long)st);
            st = g_iocp.cancel_wcp(wcp, FALSE);
            CHECK(st == 0, "NtCancelWaitCompletionPacket -> 0x%08lx", (unsigned long)st);
            CloseHandle(ev);
            CloseHandle(wcp);
        }
        CloseHandle(port);
    }
}

static void test_iocp(HMODULE ntdll)
{
    g_iocp.create_iocp = (pNtCreateIoCompletion)GetProcAddress(ntdll, "NtCreateIoCompletion");
    g_iocp.open_iocp = (pNtOpenIoCompletion)GetProcAddress(ntdll, "NtOpenIoCompletion");
    g_iocp.set_iocp = (pNtSetIoCompletion)GetProcAddress(ntdll, "NtSetIoCompletion");
    g_iocp.create_wcp = (pNtCreateWaitCompletionPacket)GetProcAddress(ntdll, "NtCreateWaitCompletionPacket");
    g_iocp.assoc_wcp = (pNtAssociateWaitCompletionPacket)GetProcAddress(ntdll, "NtAssociateWaitCompletionPacket");
    g_iocp.cancel_wcp = (pNtCancelWaitCompletionPacket)GetProcAddress(ntdll, "NtCancelWaitCompletionPacket");
    CHECK(g_iocp.create_iocp && g_iocp.open_iocp && g_iocp.set_iocp && g_iocp.create_wcp && g_iocp.assoc_wcp && g_iocp.cancel_wcp,
          "missing IOCP/WCP exports");
    if (!g_iocp.create_iocp) return;

    for (int i = 0; i < 3; i++)
        CHECK(run_check_xmm(iocp_call, NULL, 0x4100ULL + (uint64_t)i), "IOCP/WCP XMM6-15 clobbered");
}

/* ---------------- 5. WinHTTP ---------------- */
static void winhttp_call(void *arg)
{
    (void)arg;
    HINTERNET ses = WinHttpOpen(L"TitaniaSib1440/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(ses != NULL, "WinHttpOpen err=%lu", (unsigned long)GetLastError());
    if (!ses) return;

    DWORD to = 1234;
    CHECK(WinHttpSetOption(ses, WINHTTP_OPTION_CONNECT_TIMEOUT, &to, sizeof to), "WinHttpSetOption(timeout)");
    DWORD got = 0, sz = sizeof got;
    CHECK(WinHttpQueryOption(ses, WINHTTP_OPTION_CONNECT_TIMEOUT, &got, &sz) && got == 1234,
          "WinHttpQueryOption(timeout) got=%lu", (unsigned long)got);

    /* WINHTTP_OPTION_UNLOAD_NOTIFY_EVENT (99): set twice (exercises old CloseHandle) + close session (signals ev2) */
    HANDLE ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(WinHttpSetOption(ses, 99, &ev1, sizeof ev1), "WinHttpSetOption(UNLOAD_EVENT 1) err=%lu", (unsigned long)GetLastError());
    CHECK(WinHttpSetOption(ses, 99, &ev2, sizeof ev2), "WinHttpSetOption(UNLOAD_EVENT 2) err=%lu", (unsigned long)GetLastError());
    CHECK(WinHttpCloseHandle(ses), "WinHttpCloseHandle");
    CHECK(WaitForSingleObject(ev2, 2000) == WAIT_OBJECT_0, "unload_event not signaled on session close");
    CHECK(WaitForSingleObject(ev1, 0) == WAIT_TIMEOUT, "replaced unload_event unexpectedly signaled");
    CloseHandle(ev1);
    CloseHandle(ev2);
}

static void test_winhttp(void)
{
    for (int i = 0; i < 3; i++)
        CHECK(run_check_xmm(winhttp_call, NULL, 0x5100ULL + (uint64_t)i), "WinHTTP XMM6-15 clobbered");
}

/* ---------------- 6. Winsock (WSASendDisconnect / WSARecvDisconnect / WSAIoctl) ---------------- */
static void winsock_call(void *arg)
{
    (void)arg;
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "socket(listen)");
    if (ls == INVALID_SOCKET) return;

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sin, sizeof sin) == 0, "bind");
    int slen = sizeof sin;
    CHECK(getsockname(ls, (struct sockaddr *)&sin, &slen) == 0, "getsockname");
    CHECK(listen(ls, 2) == 0, "listen");

    SOCKET cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(cs != INVALID_SOCKET && connect(cs, (struct sockaddr *)&sin, sizeof sin) == 0, "connect");
    SOCKET as = accept(ls, NULL, NULL);
    CHECK(as != INVALID_SOCKET, "accept");

    /* WSASendDisconnect + WSARecvDisconnect (hot cached shutdown + TT_NOSP) */
    CHECK(WSASendDisconnect(cs, NULL) == 0, "WSASendDisconnect err=%d", WSAGetLastError());
    WSABUF rb = { 123, NULL };
    CHECK(WSARecvDisconnect(as, &rb) == 0 && rb.len == 0, "WSARecvDisconnect err=%d len=%lu",
          WSAGetLastError(), (unsigned long)rb.len);
    /* Bad pointer must return SOCKET_ERROR / WSAEFAULT */
    CHECK(WSARecvDisconnect(as, (WSABUF *)(uintptr_t)0x1000) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "WSARecvDisconnect bad ptr err=%d", WSAGetLastError());

    /* WSAIoctl: SIO_ADDRESS_LIST_QUERY + non-blocking SIO_ADDRESS_LIST_CHANGE */
    BYTE outbuf[1024] = {};
    DWORD ret = 0;
    int r = WSAIoctl(cs, SIO_ADDRESS_LIST_QUERY, NULL, 0, outbuf, sizeof outbuf, &ret, NULL, NULL);
    CHECK(r == 0 || WSAGetLastError() == WSAEFAULT, "WSAIoctl(ADDRESS_LIST_QUERY) r=%d err=%d", r, WSAGetLastError());
    u_long nb = 1;
    ioctlsocket(cs, FIONBIO, &nb);
    r = WSAIoctl(cs, SIO_ADDRESS_LIST_CHANGE, NULL, 0, NULL, 0, &ret, NULL, NULL);
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK,
          "WSAIoctl(ADDRESS_LIST_CHANGE nonblock) r=%d err=%d", r, WSAGetLastError());

    closesocket(as);
    closesocket(cs);
    closesocket(ls);
}

static void test_winsock(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    for (int i = 0; i < 3; i++)
        CHECK(run_check_xmm(winsock_call, NULL, 0x6100ULL + (uint64_t)i), "Winsock XMM6-15 clobbered");
    WSACleanup();
}

/* ---------------- 7. File (GetVolumeNameForVolumeMountPointW + GetFileInformationByHandleEx) ---------------- */
static void file_call(void *arg)
{
    (void)arg;
    WCHAR vol[128] = {};
    BOOL ok = GetVolumeNameForVolumeMountPointW(L"C:\\", vol, 128);
    CHECK(ok && wcsncmp(vol, L"\\\\?\\Volume{", 11) == 0, "GetVolumeNameForVolumeMountPointW ok=%d err=%lu", ok, (unsigned long)GetLastError());

    WCHAR tmp_dir[MAX_PATH] = {}, tmp_file[MAX_PATH] = {};
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmp_dir, L"sib", 0, tmp_file) != 0, "GetTempFileNameW");
    HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW");
    if (hf != INVALID_HANDLE_VALUE) {
        FILE_BASIC_INFO fbi = {};
        FILE_STANDARD_INFO fsi = {};
        BYTE fni_buf[512] = {};
        CHECK(GetFileInformationByHandleEx(hf, FileBasicInfo, &fbi, sizeof fbi), "GFIBHE(Basic)");
        CHECK(GetFileInformationByHandleEx(hf, FileStandardInfo, &fsi, sizeof fsi), "GFIBHE(Standard)");
        CHECK(GetFileInformationByHandleEx(hf, FileNameInfo, fni_buf, sizeof fni_buf), "GFIBHE(Name)");
        CloseHandle(hf);
    }
    DeleteFileW(tmp_file);
}

static void test_file(void)
{
    for (int i = 0; i < 3; i++)
        CHECK(run_check_xmm(file_call, NULL, 0x7100ULL + (uint64_t)i), "File XMM6-15 clobbered");
}

/* ---------------- 8. sent_messages.h via DirectShow FilterGraph::GetState ---------------- */
static const GUID CLSID_FilterGraph_ = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IMediaControl_ = { 0x56a868b1, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

typedef struct IMediaControlVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfoCount)(void *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (STDMETHODCALLTYPE *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(void *, DISPID, REFIID, LCID, WORD, void *, void *, void *, UINT *);
    HRESULT (STDMETHODCALLTYPE *Run)(void *);
    HRESULT (STDMETHODCALLTYPE *Pause)(void *);
    HRESULT (STDMETHODCALLTYPE *Stop)(void *);
    HRESULT (STDMETHODCALLTYPE *GetState)(void *, LONG, LONG *);
} IMediaControlVtbl_;

typedef struct { IMediaControlVtbl_ *lpVtbl; } IMediaControl_;

static void dshow_call(void *arg)
{
    IMediaControl_ *mc = (IMediaControl_ *)arg;
    LONG state = -1;
    HRESULT hr = mc->lpVtbl->GetState(mc, 0, &state);
    CHECK(SUCCEEDED(hr) && state == 0 /* State_Stopped */, "IMediaControl::GetState hr=0x%08lx state=%ld", (unsigned long)hr, state);
}

static void test_sent_messages_dshow(void)
{
    /* Ensure this thread has a message queue so sent_messages.h executes its cached PeekMessageW path */
    MSG msg;
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    IMediaControl_ *mc = NULL;
    hr = CoCreateInstance(&CLSID_FilterGraph_, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaControl_, (void **)&mc);
    CHECK(SUCCEEDED(hr) && mc != NULL, "CoCreateInstance(FilterGraph) hr=0x%08lx", (unsigned long)hr);
    if (mc) {
        for (int i = 0; i < 3; i++)
            CHECK(run_check_xmm(dshow_call, mc, 0x8100ULL + (uint64_t)i), "DShow GetState XMM6-15 clobbered");
        mc->lpVtbl->Release(mc);
    }
    CoUninitialize();
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "ntdll");
    test_wnf(ntdll);
    test_crypto();
    test_ntdll_vm(ntdll);
    test_iocp(ntdll);
    test_winhttp();
    test_winsock();
    test_file();
    test_sent_messages_dshow();
    if (g_fails == 0) {
        printf("TEST_SIB_CXA_CORE_NT_1440 OK\n");
        return 0;
    }
    printf("TEST_SIB_CXA_CORE_NT_1440 FAILED (%ld)\n", (long)g_fails);
    return 1;
}
