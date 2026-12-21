/*
 * Regression test for Hunt-6 Wave E (Core NTDLL / ABI / Probing / Perf / Clocks / ABA):
 *  1. i386 __stdcall @N stack-pointer preservation:
 *     - ntdll!LdrProcessRelocationBlockEx (@20, LONG_PTR diff)
 *     - user32!SetLogonNotifyWindow (@4, 1 arg)
 *     - rpcrt4!I_RpcFilterDCOMActivation (@20, 5 args)
 *     - rpcrt4!I_RpcMarshalBindingHandleAndInterfaceForNDF (@24, 6 args)
 *     - rpcrt4!I_RpcMgmtQueryDedicatedThreadPool (@0, 0 args, direct return)
 *     - rpcrt4!I_RpcNDRSContextEmergencyCleanup (@8, 2 args)
 *     - rpcrt4!I_RpcServerTurnOnOffKeepalives (@16, 4 args)
 *  2. Live PEB->ProcessParameters->Environment parity for ExpandEnvironmentStringsW/A,
 *     GetTempPathW, and RtlGetFullPathName_U ("=X:").
 *  3. NtWow64QueryInformationProcess64 self PEB64 from live TEB64.Peb on i386.
 *  4. CapturedErrorHeader cross-arch 32-byte layout (offsetof frames_addr == 24) via
 *     combase!RoInspectCapturedStackBackTrace.
 *  5. RtlIsProcessorFeaturePresent raw byte parity with KUSER_SHARED_DATA.
 *  6. Nt* probe-before-handle precedence across ALPC/LPC, Enclave, File/Quota/Copy, EA/Volume/Notify.
 *  7. ALPC NtAlpcCancelMessage wakes blocked synchronous sender instead of deadlocking.
 *  8. nt_timeout_to_mono huge timeout on i386 (no 32-bit time_t overflow / EINVAL busy-spin).
 *  9. MFGetPlaneSize 32-bit overflow + bad output pointer probe.
 * 10. Updown UDM_SETACCEL huge nSec * 1000 + 1 overflow safety.
 * 11. ETW / Threadpool (work + periodic timer) / SetLastErrorEx / WinRT cold-map fast paths.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <commctrl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} US_;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    US_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_;

typedef struct {
    union { NTSTATUS Status; void *Pointer; };
    ULONG_PTR Information;
} IOSB_;

typedef struct {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} CID_;

typedef struct {
    union {
        struct { USHORT DataLength; USHORT TotalLength; } s1;
        ULONG Length;
    } u1;
    union {
        struct { USHORT Type; USHORT DataInfoOffset; } s2;
        ULONG ZeroInit;
    } u2;
    CID_ ClientId;
    ULONG MessageId;
    union {
        SIZE_T ClientViewSize;
        ULONG CallbackId;
    };
} PORT_MSG_;

typedef struct {
    void *PortContext;
    void *MessageContext;
    ULONG Sequence;
    ULONG MessageId;
    ULONG CallbackId;
} ALPC_CTX_ATTR_;

/* ---- 1. i386 __stdcall @N stack-pointer preservation + Win11 return parity ---- */
#ifndef _WIN64
__attribute__((noinline, noipa))
static uint32_t call_stdcall_n_esp(void *fn, int nargs, const uint32_t *args, int32_t *esp_delta)
{
    uint32_t ret = 0;
    uint32_t before = 0, after = 0;
    switch (nargs) {
    case 0:
        __asm__ volatile (
            "movl %%esp, %1\n\t"
            "call *%3\n\t"
            "movl %%esp, %2\n\t"
            "movl %1, %%esp\n\t"
            : "=a"(ret), "=&r"(before), "=&r"(after)
            : "r"(fn)
            : "ecx", "edx", "memory"
        );
        break;
    case 1:
        __asm__ volatile (
            "movl %%esp, %1\n\t"
            "pushl 0(%4)\n\t"
            "call *%3\n\t"
            "movl %%esp, %2\n\t"
            "movl %1, %%esp\n\t"
            : "=a"(ret), "=&r"(before), "=&r"(after)
            : "r"(fn), "r"(args)
            : "ecx", "edx", "memory"
        );
        break;
    case 2:
        __asm__ volatile (
            "movl %%esp, %1\n\t"
            "pushl 4(%4)\n\t"
            "pushl 0(%4)\n\t"
            "call *%3\n\t"
            "movl %%esp, %2\n\t"
            "movl %1, %%esp\n\t"
            : "=a"(ret), "=&r"(before), "=&r"(after)
            : "r"(fn), "r"(args)
            : "ecx", "edx", "memory"
        );
        break;
    case 4:
        __asm__ volatile (
            "movl %%esp, %1\n\t"
            "pushl 12(%4)\n\t"
            "pushl 8(%4)\n\t"
            "pushl 4(%4)\n\t"
            "pushl 0(%4)\n\t"
            "call *%3\n\t"
            "movl %%esp, %2\n\t"
            "movl %1, %%esp\n\t"
            : "=a"(ret), "=&r"(before), "=&r"(after)
            : "r"(fn), "r"(args)
            : "ecx", "edx", "memory"
        );
        break;
    case 5:
        __asm__ volatile (
            "movl %%esp, %1\n\t"
            "pushl 16(%4)\n\t"
            "pushl 12(%4)\n\t"
            "pushl 8(%4)\n\t"
            "pushl 4(%4)\n\t"
            "pushl 0(%4)\n\t"
            "call *%3\n\t"
            "movl %%esp, %2\n\t"
            "movl %1, %%esp\n\t"
            : "=a"(ret), "=&r"(before), "=&r"(after)
            : "r"(fn), "r"(args)
            : "ecx", "edx", "memory"
        );
        break;
    case 6:
        __asm__ volatile (
            "movl %%esp, %1\n\t"
            "pushl 20(%4)\n\t"
            "pushl 16(%4)\n\t"
            "pushl 12(%4)\n\t"
            "pushl 8(%4)\n\t"
            "pushl 4(%4)\n\t"
            "pushl 0(%4)\n\t"
            "call *%3\n\t"
            "movl %%esp, %2\n\t"
            "movl %1, %%esp\n\t"
            : "=a"(ret), "=&r"(before), "=&r"(after)
            : "r"(fn), "r"(args)
            : "ecx", "edx", "memory"
        );
        break;
    }
    *esp_delta = (int32_t)(after - before);
    return ret;
}
#endif

static void test_stdcall_abi(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE u32 = LoadLibraryA("user32.dll");
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(nt && u32 && rpc, "load ntdll/user32/rpcrt4");

    void *pRelocEx = (void *)GetProcAddress(nt, "LdrProcessRelocationBlockEx");
    void *pLogon = (void *)GetProcAddress(u32, "SetLogonNotifyWindow");
    void *pFilter = (void *)GetProcAddress(rpc, "I_RpcFilterDCOMActivation");
    void *pMarshal = (void *)GetProcAddress(rpc, "I_RpcMarshalBindingHandleAndInterfaceForNDF");
    void *pEnPool = (void *)GetProcAddress(rpc, "I_RpcMgmtEnableDedicatedThreadPool");
    void *pQryPool = (void *)GetProcAddress(rpc, "I_RpcMgmtQueryDedicatedThreadPool");
    void *pClean = (void *)GetProcAddress(rpc, "I_RpcNDRSContextEmergencyCleanup");
    void *pKeep = (void *)GetProcAddress(rpc, "I_RpcServerTurnOnOffKeepalives");
    CHECK(pRelocEx && pLogon && pFilter && pMarshal && pEnPool && pQryPool && pClean && pKeep,
          "all ABI-checked exports present");

    /* Verify I_RpcMgmtQueryDedicatedThreadPool takes 0 args and returns BOOL/LONG directly */
    typedef LONG (WINAPI *pool0_t)(void);
    LONG before_en = ((pool0_t)pQryPool)();
    CHECK(before_en == 0, "I_RpcMgmtQueryDedicatedThreadPool initial=%ld", (long)before_en);
    CHECK(((pool0_t)pEnPool)() == 0, "I_RpcMgmtEnableDedicatedThreadPool");
    LONG after_en = ((pool0_t)pQryPool)();
    CHECK(after_en == 1, "I_RpcMgmtQueryDedicatedThreadPool after enable=%ld", (long)after_en);

#ifndef _WIN64
    int32_t delta = -999;
    /* LdrProcessRelocationBlockEx@20 */
    {
        uint8_t page[64] = {0};
        uint32_t val32 = 0x10000000u;
        memcpy(page + 16, &val32, 4);
        USHORT rels[2] = { (USHORT)((3u << 12) | 16u), 0 };
        uint32_t args[5] = { 0x014Cu, (uint32_t)(uintptr_t)page, 1u, (uint32_t)(uintptr_t)rels, 0x3000u };
        uint32_t end = call_stdcall_n_esp(pRelocEx, 5, args, &delta);
        memcpy(&val32, page + 16, 4);
        CHECK(delta == 0 && end == (uint32_t)(uintptr_t)(rels + 1) && val32 == 0x10003000u,
              "LdrProcessRelocationBlockEx@20 delta=%d end=%#x val=%#x", delta, end, val32);
    }
    /* SetLogonNotifyWindow@4 */
    {
        uint32_t args[1] = { 0 };
        uint32_t r = call_stdcall_n_esp(pLogon, 1, args, &delta);
        CHECK(delta == 0 && r == 1, "SetLogonNotifyWindow@4 delta=%d r=%u", delta, r);
    }
    /* I_RpcFilterDCOMActivation@20 */
    {
        DWORD act = 99;
        uint32_t args[5] = { 0, 0, (uint32_t)(uintptr_t)&act, 0, 0 };
        uint32_t r = call_stdcall_n_esp(pFilter, 5, args, &delta);
        CHECK(delta == 0 && r == 0 && act == 0, "I_RpcFilterDCOMActivation@20 delta=%d r=%u act=%lu", delta, r, (unsigned long)act);
    }
    /* I_RpcMarshalBindingHandleAndInterfaceForNDF@24 */
    {
        void *ob = (void *)0x1234; ULONG ol = 77;
        uint32_t args[6] = { 0, 0, 0, 0, (uint32_t)(uintptr_t)&ob, (uint32_t)(uintptr_t)&ol };
        uint32_t r = call_stdcall_n_esp(pMarshal, 6, args, &delta);
        CHECK(delta == 0 && r != 0 && ob == NULL && ol == 0, "I_RpcMarshalBindingHandleAndInterfaceForNDF@24 delta=%d r=%u", delta, r);
    }
    /* I_RpcMgmtQueryDedicatedThreadPool@0 */
    {
        uint32_t r = call_stdcall_n_esp(pQryPool, 0, NULL, &delta);
        CHECK(delta == 0 && r == 1, "I_RpcMgmtQueryDedicatedThreadPool@0 delta=%d r=%u", delta, r);
    }
    /* I_RpcNDRSContextEmergencyCleanup@8 */
    {
        uint32_t args[2] = { 0, 0 };
        (void)call_stdcall_n_esp(pClean, 2, args, &delta);
        CHECK(delta == 0, "I_RpcNDRSContextEmergencyCleanup@8 delta=%d", delta);
    }
    /* I_RpcServerTurnOnOffKeepalives@16 */
    {
        uint32_t args[4] = { 0, 1, 0, 0 };
        uint32_t r = call_stdcall_n_esp(pKeep, 4, args, &delta);
        CHECK(delta == 0 && r != 0, "I_RpcServerTurnOnOffKeepalives@16 delta=%d r=%u", delta, r);
    }
#else
    typedef void *(WINAPI *reloc_t)(ULONG, void *, ULONG, USHORT *, LONG_PTR);
    typedef BOOL (WINAPI *logon_t)(HWND);
    typedef LONG (WINAPI *flt_t)(const GUID *, void *, DWORD *, void *, void *);
    typedef LONG (WINAPI *msh_t)(void *, ULONG, void *, void *, void **, ULONG *);
    typedef void (WINAPI *cln_t)(void *, void *);
    typedef LONG (WINAPI *kp_t)(void *, int, int, void *);
    DWORD act = 99;
    void *ob = (void *)0x1234; ULONG ol = 77;
    CHECK(((logon_t)pLogon)(NULL) == TRUE, "SetLogonNotifyWindow x64");
    CHECK(((flt_t)pFilter)(NULL, NULL, &act, NULL, NULL) == 0 && act == 0, "I_RpcFilterDCOMActivation x64");
    CHECK(((msh_t)pMarshal)(NULL, 0, NULL, NULL, &ob, &ol) != 0 && ob == NULL && ol == 0, "I_RpcMarshalBindingHandleAndInterfaceForNDF x64");
    ((cln_t)pClean)(NULL, NULL);
    CHECK(((kp_t)pKeep)(NULL, 1, 0, NULL) != 0, "I_RpcServerTurnOnOffKeepalives x64");
    (void)pRelocEx;
#endif
}

/* ---- 2. Live PEB->ProcessParameters->Environment parity ---- */
static void test_live_peb_env(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef ULONG (WINAPI *full_t)(const WCHAR *, ULONG, WCHAR *, WCHAR **);
    full_t pFull = (full_t)(void *)GetProcAddress(nt, "RtlGetFullPathName_U");
    CHECK(pFull != NULL, "RtlGetFullPathName_U");

#ifdef _WIN64
    uint8_t *peb = (uint8_t *)__readgsqword(0x60);
    uint8_t *pp = *(uint8_t **)(peb + 0x20);
    WCHAR **env_slot = (WCHAR **)(pp + 0x80);
#else
    uint8_t *peb = (uint8_t *)__readfsdword(0x30);
    uint8_t *pp = *(uint8_t **)(peb + 0x10);
    WCHAR **env_slot = (WCHAR **)(pp + 0x48);
#endif
    WCHAR *orig_env = *env_slot;
    CHECK(orig_env != NULL, "PEB Environment non-NULL");

    static const WCHAR custom_env[] =
        L"=D:=C:\\hunt6_d\0"
        L"HUNT6_LIVE=from_peb_block\0"
        L"TMP=C:\\hunt6_tmp\0";
    WCHAR *heap_env = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, sizeof(custom_env));
    CHECK(heap_env != NULL, "HeapAlloc custom_env");
    memcpy(heap_env, custom_env, sizeof(custom_env));

    *env_slot = heap_env;

    WCHAR exp_w[128] = {0};
    DWORD n = ExpandEnvironmentStringsW(L"[%HUNT6_LIVE%]", exp_w, 128);
    CHECK(n == 17 && wcscmp(exp_w, L"[from_peb_block]") == 0,
          "ExpandEnvironmentStringsW live PEB n=%lu", (unsigned long)n);

    char exp_a[128] = {0};
    DWORD na = ExpandEnvironmentStringsA("[%HUNT6_LIVE%]", exp_a, 128);
    CHECK(na == 17 && strcmp(exp_a, "[from_peb_block]") == 0,
          "ExpandEnvironmentStringsA live PEB na=%lu val='%s'", (unsigned long)na, exp_a);

    WCHAR tmp_w[MAX_PATH] = {0};
    DWORD tn = GetTempPathW(MAX_PATH, tmp_w);
    CHECK(tn > 0 && _wcsicmp(tmp_w, L"C:\\hunt6_tmp\\") == 0,
          "GetTempPathW live PEB tn=%lu", (unsigned long)tn);

    WCHAR fp_w[MAX_PATH] = {0};
    WCHAR *fpart = NULL;
    ULONG fn = pFull ? pFull(L"D:hello.txt", sizeof(fp_w), fp_w, &fpart) : 0;
    CHECK(fn > 0 && _wcsicmp(fp_w, L"C:\\hunt6_d\\hello.txt") == 0,
          "RtlGetFullPathName_U =D: live PEB fn=%lu", (unsigned long)fn);

    *env_slot = orig_env;
    HeapFree(GetProcessHeap(), 0, heap_env);
}

/* ---- 3. NtWow64QueryInformationProcess64 self PEB64 on i386 ---- */
#ifndef _WIN64
static void test_wow64_peb64(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *qip64_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    qip64_t pQip64 = (qip64_t)(void *)GetProcAddress(nt, "NtWow64QueryInformationProcess64");
    CHECK(pQip64 != NULL, "NtWow64QueryInformationProcess64");
    if (!pQip64) return;

    struct {
        LONG ExitStatus;
        uint32_t _pad0;
        uint64_t PebBaseAddress;
        uint64_t AffinityMask;
        LONG BasePriority;
        uint32_t _pad1;
        uint64_t UniqueProcessId;
        uint64_t InheritedFromUniqueProcessId;
    } pbi = {0};
    ULONG ret = 0;
    NTSTATUS st = pQip64(GetCurrentProcess(), 0, &pbi, sizeof(pbi), &ret);
    uint8_t *teb32 = (uint8_t *)__readfsdword(0x18);
    uint8_t *teb64 = teb32 - 0x2000;
    uint64_t live_peb64 = 0;
    memcpy(&live_peb64, teb64 + 0x60, 8);
    CHECK(st == 0 && pbi.PebBaseAddress != 0 && pbi.PebBaseAddress == live_peb64,
          "NtWow64QueryInformationProcess64 self st=%#lx peb64=%#llx live=%#llx",
          (unsigned long)st, (unsigned long long)pbi.PebBaseAddress, (unsigned long long)live_peb64);

    /* Patch TEB64.Peb canary and verify NtWow64QueryInformationProcess64 reads live TEB64.Peb */
    uint64_t canary = 0x1122334455667788ULL;
    memcpy(teb64 + 0x60, &canary, 8);
    memset(&pbi, 0, sizeof(pbi));
    st = pQip64(GetCurrentProcess(), 0, &pbi, sizeof(pbi), &ret);
    memcpy(teb64 + 0x60, &live_peb64, 8);
    CHECK(st == 0 && pbi.PebBaseAddress == canary,
          "NtWow64QueryInformationProcess64 canary st=%#lx peb64=%#llx",
          (unsigned long)st, (unsigned long long)pbi.PebBaseAddress);
}
#endif

/* ---- 4. CapturedErrorHeader cross-arch layout via RoInspectCapturedStackBackTrace ---- */
static HRESULT WINAPI mem_read_cb(void *ctx, UINT_PTR addr, UINT32 len, BYTE *buf)
{
    (void)ctx;
    memcpy(buf, (const void *)addr, len);
    return S_OK;
}

static void test_captured_error_header(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "load combase.dll");
    if (!cb) return;
    typedef HRESULT (WINAPI *inspect_t)(UINT_PTR, USHORT, HRESULT (WINAPI *)(void *, UINT_PTR, UINT32, BYTE *), void *, UINT32 *, UINT_PTR *);
    inspect_t pInspect = (inspect_t)(void *)GetProcAddress(cb, "RoInspectCapturedStackBackTrace");
    CHECK(pInspect != NULL, "RoInspectCapturedStackBackTrace");
    if (!pInspect) return;

    struct {
        uint32_t magic;
        uint32_t version;
        HRESULT hr;
        uint32_t frame_count;
        uint32_t reserved;
        uint32_t pad_align8;
        uint64_t frames_addr;
    } hdr = { 0x524F4543u /* 'ROEC' */, 1u, E_FAIL, 3u, 0u, 0u, 0x00401234ULL };
    CHECK(sizeof(hdr) == 32, "wire CapturedErrorHeader size==32");

    UINT32 fc = 0;
    UINT_PTR addr = 0;
#ifdef _WIN64
    USHORT mach = 0x8664;
#else
    USHORT mach = 0x014C;
#endif
    HRESULT hr = pInspect((UINT_PTR)&hdr, mach, mem_read_cb, NULL, &fc, &addr);
    CHECK(hr == S_OK && fc == 3u && addr == (UINT_PTR)0x00401234u,
          "RoInspectCapturedStackBackTrace hr=%#lx fc=%u addr=%#lx",
          (unsigned long)hr, fc, (unsigned long)addr);
}

/* ---- 5. RtlIsProcessorFeaturePresent raw byte parity ---- */
static void test_processor_feature_parity(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef BOOLEAN (WINAPI *pf_t)(UINT);
    pf_t pPf = (pf_t)(void *)GetProcAddress(nt, "RtlIsProcessorFeaturePresent");
    CHECK(pPf != NULL, "RtlIsProcessorFeaturePresent");
    if (!pPf) return;
    const volatile uint8_t *kpf = (const volatile uint8_t *)(uintptr_t)0x7FFE0274u;
    for (UINT f = 0; f < 64; f++) {
        BOOLEAN got = pPf(f);
        CHECK(got == kpf[f], "RtlIsProcessorFeaturePresent(%u)=%u kuser=%u", f, got, kpf[f]);
    }
    CHECK(pPf(64) == 0 && pPf(255) == 0, "RtlIsProcessorFeaturePresent out-of-range");
}

/* ---- 6. Nt* probe-before-handle precedence ---- */
static void test_nt_probe_before_handle(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HANDLE bad_h = (HANDLE)(uintptr_t)0xDEAD1234u;
    void *bad_p = (void *)(uintptr_t)0x1000u;
    const NTSTATUS ST_AV = (NTSTATUS)0xC0000005;
    const NTSTATUS ST_MISALIGN = (NTSTATUS)0x80000002;
    BYTE buf[64] = {0};
    LONGLONG off = 0;
    SIZE_T sz = 0;
    BYTE unaligned_iosb_storage[32] = {0};
    IOSB_ *unaligned_iosb = (IOSB_ *)(unaligned_iosb_storage + 1);

    /* ALPC / LPC */
    typedef NTSTATUS (WINAPI *qip_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *rp_t)(HANDLE, PORT_MSG_ *);
    typedef NTSTATUS (WINAPI *acm_t)(HANDLE, ULONG, ALPC_CTX_ATTR_ *);
    typedef NTSTATUS (WINAPI *acps_t)(HANDLE, ULONG, HANDLE, SIZE_T, HANDLE *, SIZE_T *);
    typedef NTSTATUS (WINAPI *acsv_t)(HANDLE, ULONG, void *);
    typedef NTSTATUS (WINAPI *acrr_t)(HANDLE, ULONG, SIZE_T, HANDLE *);
    typedef NTSTATUS (WINAPI *aicc_t)(HANDLE, PORT_MSG_ *, ULONG);
    typedef NTSTATUS (WINAPI *asi_t)(HANDLE, ULONG, void *, ULONG);
    typedef NTSTATUS (WINAPI *aqim_t)(HANDLE, PORT_MSG_ *, ULONG, void *, ULONG, ULONG *);

    CHECK(((qip_t)(void *)GetProcAddress(nt, "NtQueryInformationPort"))(bad_h, 0, bad_p, 16, NULL) == ST_AV, "NtQueryInformationPort probe-before-handle");
    CHECK(((rp_t)(void *)GetProcAddress(nt, "NtRequestPort"))(bad_h, (PORT_MSG_ *)bad_p) == ST_AV, "NtRequestPort probe-before-handle");
    CHECK(((rp_t)(void *)GetProcAddress(nt, "NtReplyWaitReplyPort"))(bad_h, (PORT_MSG_ *)bad_p) == ST_AV, "NtReplyWaitReplyPort probe-before-handle");
    CHECK(((acm_t)(void *)GetProcAddress(nt, "NtAlpcCancelMessage"))(bad_h, 0, (ALPC_CTX_ATTR_ *)bad_p) == ST_AV, "NtAlpcCancelMessage probe-before-handle");
    CHECK(((acps_t)(void *)GetProcAddress(nt, "NtAlpcCreatePortSection"))(bad_h, 0, NULL, 4096, (HANDLE *)bad_p, &sz) == ST_AV, "NtAlpcCreatePortSection probe-before-handle");
    CHECK(((acsv_t)(void *)GetProcAddress(nt, "NtAlpcCreateSectionView"))(bad_h, 0, bad_p) == ST_AV, "NtAlpcCreateSectionView probe-before-handle");
    CHECK(((acrr_t)(void *)GetProcAddress(nt, "NtAlpcCreateResourceReserve"))(bad_h, 0, 64, (HANDLE *)bad_p) == ST_AV, "NtAlpcCreateResourceReserve probe-before-handle");
    CHECK(((acsv_t)(void *)GetProcAddress(nt, "NtAlpcCreateSecurityContext"))(bad_h, 0, bad_p) == ST_AV, "NtAlpcCreateSecurityContext probe-before-handle");
    CHECK(((aicc_t)(void *)GetProcAddress(nt, "NtAlpcImpersonateClientContainerOfPort"))(bad_h, (PORT_MSG_ *)bad_p, 0) == ST_AV, "NtAlpcImpersonateClientContainerOfPort probe-before-handle");
    CHECK(((asi_t)(void *)GetProcAddress(nt, "NtAlpcSetInformation"))(bad_h, 0, bad_p, 16) == ST_AV, "NtAlpcSetInformation probe-before-handle");
    CHECK(((aqim_t)(void *)GetProcAddress(nt, "NtAlpcQueryInformationMessage"))(bad_h, (PORT_MSG_ *)bad_p, 1, buf, 32, NULL) == ST_AV, "NtAlpcQueryInformationMessage probe-before-handle");

    /* Enclave + File/Quota/Copy */
    typedef NTSTATUS (WINAPI *ce_t)(HANDLE, void **, ULONG_PTR, SIZE_T, SIZE_T, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *led_t)(HANDLE, void *, void *, SIZE_T, ULONG, void *, ULONG, SIZE_T *, ULONG *);
    typedef NTSTATUS (WINAPI *ie_t)(HANDLE, void *, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *cfc_t)(HANDLE, HANDLE, HANDLE, IOSB_ *, ULONG, const LONGLONG *, const LONGLONG *, const ULONG *, const ULONG *, ULONG);
    typedef NTSTATUS (WINAPI *qq_t)(HANDLE, IOSB_ *, void *, ULONG, BOOLEAN, const void *, ULONG, const void *, BOOLEAN);
    typedef NTSTATUS (WINAPI *sq_t)(HANDLE, IOSB_ *, const void *, ULONG);

    CHECK(((ce_t)(void *)GetProcAddress(nt, "NtCreateEnclave"))(bad_h, (void **)bad_p, 0, 0x10000, 0x1000, 0x10, buf, 16, NULL) == ST_AV, "NtCreateEnclave probe-before-handle");
    CHECK(((led_t)(void *)GetProcAddress(nt, "NtLoadEnclaveData"))(bad_h, (void *)0x10000, bad_p, 16, PAGE_READWRITE, buf, 16, NULL, NULL) == ST_AV, "NtLoadEnclaveData probe-before-handle");
    CHECK(((ie_t)(void *)GetProcAddress(nt, "NtInitializeEnclave"))(bad_h, (void *)0x10000, bad_p, 16, NULL) == ST_AV, "NtInitializeEnclave probe-before-handle");
    CHECK(((cfc_t)(void *)GetProcAddress(nt, "NtCopyFileChunk"))(bad_h, bad_h, NULL, (IOSB_ *)bad_p, 4, &off, &off, NULL, NULL, 0) == ST_AV, "NtCopyFileChunk probe-before-handle");
    CHECK(((cfc_t)(void *)GetProcAddress(nt, "NtCopyFileChunk"))(bad_h, bad_h, NULL, unaligned_iosb, 4, &off, &off, NULL, NULL, 0) == ST_MISALIGN, "NtCopyFileChunk misaligned IOSB");
    CHECK(((qq_t)(void *)GetProcAddress(nt, "NtQueryQuotaInformationFile"))(bad_h, (IOSB_ *)bad_p, buf, 32, TRUE, NULL, 0, NULL, TRUE) == ST_AV, "NtQueryQuotaInformationFile probe-before-handle");
    CHECK(((sq_t)(void *)GetProcAddress(nt, "NtSetQuotaInformationFile"))(bad_h, (IOSB_ *)bad_p, buf, 32) == ST_AV, "NtSetQuotaInformationFile probe-before-handle");

    /* EA / Volume / NotifyChangeDirectoryFileEx */
    typedef NTSTATUS (WINAPI *ncdx_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, ULONG, BOOLEAN, ULONG);
    typedef NTSTATUS (WINAPI *sea_t)(HANDLE, IOSB_ *, const void *, ULONG);
    typedef NTSTATUS (WINAPI *qea_t)(HANDLE, IOSB_ *, void *, ULONG, BOOLEAN, const void *, ULONG, const ULONG *, BOOLEAN);
    typedef NTSTATUS (WINAPI *svi_t)(HANDLE, IOSB_ *, const void *, ULONG, ULONG);

    CHECK(((ncdx_t)(void *)GetProcAddress(nt, "NtNotifyChangeDirectoryFileEx"))(bad_h, NULL, NULL, NULL, (IOSB_ *)bad_p, buf, 32, 1, FALSE, 99) == ST_AV, "NtNotifyChangeDirectoryFileEx probe-before-handle");
    CHECK(((sea_t)(void *)GetProcAddress(nt, "NtSetEaFile"))(bad_h, (IOSB_ *)bad_p, buf, 16) == ST_AV, "NtSetEaFile probe-before-handle");
    CHECK(((sea_t)(void *)GetProcAddress(nt, "NtSetEaFile"))(bad_h, unaligned_iosb, buf, 16) == ST_MISALIGN, "NtSetEaFile misaligned IOSB");
    CHECK(((qea_t)(void *)GetProcAddress(nt, "NtQueryEaFile"))(bad_h, (IOSB_ *)bad_p, buf, 32, TRUE, NULL, 0, NULL, FALSE) == ST_AV, "NtQueryEaFile probe-before-handle");
    CHECK(((svi_t)(void *)GetProcAddress(nt, "NtSetVolumeInformationFile"))(bad_h, (IOSB_ *)bad_p, buf, 16, 2) == ST_AV, "NtSetVolumeInformationFile probe-before-handle");
}

/* ---- 7 & 8. ALPC NtAlpcCancelMessage wake + nt_timeout_to_mono huge timeout ---- */
typedef NTSTATUS (WINAPI *alpc_create_t)(HANDLE *, const OA_ *, const void *);
typedef NTSTATUS (WINAPI *alpc_conn_t)(HANDLE *, const US_ *, const OA_ *, const void *, DWORD, void *, PORT_MSG_ *, SIZE_T *, void *, void *, const LONGLONG *);
typedef NTSTATUS (WINAPI *alpc_acc_t)(HANDLE *, HANDLE, DWORD, const OA_ *, const void *, void *, PORT_MSG_ *, void *, BOOLEAN);
typedef NTSTATUS (WINAPI *alpc_swr_t)(HANDLE, DWORD, PORT_MSG_ *, void *, PORT_MSG_ *, SIZE_T *, void *, const LONGLONG *);
typedef NTSTATUS (WINAPI *alpc_cancel_t)(HANDLE, ULONG, ALPC_CTX_ATTR_ *);

struct alpc_sync_args {
    alpc_swr_t pSwr;
    HANDLE client;
    NTSTATUS result;
    HANDLE started;
};

static DWORD WINAPI alpc_sync_sender(void *p)
{
    struct alpc_sync_args *a = (struct alpc_sync_args *)p;
    struct { PORT_MSG_ hdr; BYTE data[16]; } req, rep;
    memset(&req, 0, sizeof req);
    memset(&rep, 0, sizeof rep);
    req.hdr.u1.s1.DataLength = 4;
    req.hdr.u1.s1.TotalLength = sizeof(PORT_MSG_) + 4;
    memcpy(req.data, "PING", 4);
    SIZE_T rsz = sizeof rep;
    SetEvent(a->started);
    a->result = a->pSwr(a->client, 0x20000 /* ALPC_MSGFLG_SYNC_REQUEST */, &req.hdr, NULL, &rep.hdr, &rsz, NULL, NULL);
    return 0;
}

struct alpc_accept_args {
    alpc_swr_t pSwr;
    alpc_acc_t pAcc;
    HANDLE listen;
    HANDLE srv_comm;
    NTSTATUS st;
};

static DWORD WINAPI alpc_accept_worker(void *p)
{
    struct alpc_accept_args *a = (struct alpc_accept_args *)p;
    struct { PORT_MSG_ hdr; BYTE data[64]; } msg;
    memset(&msg, 0, sizeof msg);
    SIZE_T sz = sizeof msg;
    a->st = a->pSwr(a->listen, 0, NULL, NULL, &msg.hdr, &sz, NULL, NULL);
    if (a->st == 0) {
        a->st = a->pAcc(&a->srv_comm, a->listen, 0, NULL, NULL, NULL, &msg.hdr, NULL, TRUE);
    }
    return 0;
}

struct alpc_delay_send_args {
    alpc_swr_t pSwr;
    HANDLE client;
};

static DWORD WINAPI alpc_delayed_datagram(void *p)
{
    struct alpc_delay_send_args *a = (struct alpc_delay_send_args *)p;
    Sleep(40);
    struct { PORT_MSG_ hdr; BYTE data[16]; } msg;
    memset(&msg, 0, sizeof msg);
    msg.hdr.u1.s1.DataLength = 4;
    msg.hdr.u1.s1.TotalLength = sizeof(PORT_MSG_) + 4;
    memcpy(msg.data, "WAKE", 4);
    a->pSwr(a->client, 0, &msg.hdr, NULL, NULL, NULL, NULL, NULL);
    return 0;
}

static void test_alpc_cancel_and_huge_timeout(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    alpc_create_t pCreate = (alpc_create_t)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    alpc_conn_t pConn = (alpc_conn_t)(void *)GetProcAddress(nt, "NtAlpcConnectPort");
    alpc_acc_t pAcc = (alpc_acc_t)(void *)GetProcAddress(nt, "NtAlpcAcceptConnectPort");
    alpc_swr_t pSwr = (alpc_swr_t)(void *)GetProcAddress(nt, "NtAlpcSendWaitReceivePort");
    alpc_cancel_t pCancel = (alpc_cancel_t)(void *)GetProcAddress(nt, "NtAlpcCancelMessage");
    CHECK(pCreate && pConn && pAcc && pSwr && pCancel, "ALPC functions present");
    if (!pCreate || !pConn || !pAcc || !pSwr || !pCancel) return;

    WCHAR pname[64];
    swprintf(pname, 64, L"\\RPC Control\\Hunt6Alpc_%lu", (unsigned long)GetCurrentProcessId());
    US_ us = { (USHORT)(wcslen(pname) * 2), (USHORT)((wcslen(pname) + 1) * 2), pname };
    OA_ oa = { sizeof(oa), NULL, &us, 0x40, NULL, NULL };

    HANDLE listen = NULL, client = NULL;
    CHECK(pCreate(&listen, &oa, NULL) == 0 && listen != NULL, "NtAlpcCreatePort");

    struct alpc_accept_args aa = { pSwr, pAcc, listen, NULL, -1 };
    HANDLE th_acc = CreateThread(NULL, 0, alpc_accept_worker, &aa, 0, NULL);
    CHECK(th_acc != NULL, "accept thread");

    NTSTATUS cst = pConn(&client, &us, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL);
    CHECK(cst == 0 && client != NULL, "NtAlpcConnectPort st=%#lx", (unsigned long)cst);
    CHECK(WaitForSingleObject(th_acc, 5000) == WAIT_OBJECT_0 && aa.st == 0 && aa.srv_comm != NULL,
          "ALPC accept ok st=%#lx", (unsigned long)aa.st);
    CloseHandle(th_acc);

    /* Test 7: NtAlpcCancelMessage must wake blocked synchronous sender */
    struct alpc_sync_args sa = { pSwr, client, 0x12345678, CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE th_snd = CreateThread(NULL, 0, alpc_sync_sender, &sa, 0, NULL);
    WaitForSingleObject(sa.started, 2000);

    struct { PORT_MSG_ hdr; BYTE data[64]; } rcv;
    memset(&rcv, 0, sizeof rcv);
    SIZE_T rsz = sizeof rcv;
    LONGLONG to_2s = -20000000LL;
    NTSTATUS rst = pSwr(listen, 0, NULL, NULL, &rcv.hdr, &rsz, NULL, &to_2s);
    CHECK(rst == 0 && rcv.hdr.MessageId != 0, "server recv sync request st=%#lx mid=%lu",
          (unsigned long)rst, (unsigned long)rcv.hdr.MessageId);

    ALPC_CTX_ATTR_ cctx = { NULL, NULL, 0, rcv.hdr.MessageId, 0 };
    NTSTATUS can_st = pCancel(listen, 0, &cctx);
    CHECK(can_st == 0, "NtAlpcCancelMessage st=%#lx", (unsigned long)can_st);
    DWORD wres = WaitForSingleObject(th_snd, 3000);
    CHECK(wres == WAIT_OBJECT_0 && sa.result == (NTSTATUS)0xC0000037 /* STATUS_PORT_DISCONNECTED */,
          "sender woke on cancel wres=%lu st=%#lx", (unsigned long)wres, (unsigned long)sa.result);
    CloseHandle(th_snd);
    CloseHandle(sa.started);

    /* Test 8: huge relative timeout (~317 years) must not overflow 32-bit time_t on i386 or busy-spin */
    struct alpc_delay_send_args dsa = { pSwr, client };
    HANDLE th_del = CreateThread(NULL, 0, alpc_delayed_datagram, &dsa, 0, NULL);
    LONGLONG huge_rel = -100000000000000000LL; /* ~317 years in 100ns ticks */
    memset(&rcv, 0, sizeof rcv);
    rsz = sizeof rcv;
    DWORD t0 = GetTickCount();
    NTSTATUS hst = pSwr(listen, 0, NULL, NULL, &rcv.hdr, &rsz, NULL, &huge_rel);
    DWORD elapsed = GetTickCount() - t0;
    CHECK(hst == 0 && elapsed >= 20 && memcmp(rcv.data, "WAKE", 4) == 0,
          "ALPC huge timeout st=%#lx elapsed=%lu", (unsigned long)hst, (unsigned long)elapsed);
    WaitForSingleObject(th_del, 2000);
    CloseHandle(th_del);

    CloseHandle(client);
    CloseHandle(aa.srv_comm);
    CloseHandle(listen);
}

/* ---- 9. MFGetPlaneSize overflow & pointer probe ---- */
static void test_mf_plane_size(void)
{
    HMODULE mf = LoadLibraryA("mfplat.dll");
    CHECK(mf != NULL, "load mfplat.dll");
    if (!mf) return;
    typedef HRESULT (WINAPI *gps_t)(DWORD, DWORD, DWORD, DWORD *);
    gps_t pGps = (gps_t)(void *)GetProcAddress(mf, "MFGetPlaneSize");
    CHECK(pGps != NULL, "MFGetPlaneSize");
    if (!pGps) return;

    DWORD nv12 = 'N' | ('V' << 8) | ('1' << 16) | ('2' << 24);
    DWORD sz = 0xDEADBEEFu;
    CHECK(pGps(nv12, 1920, 1080, &sz) == S_OK && sz == 1920u * 1080u * 3u / 2u,
          "MFGetPlaneSize 1080p NV12 sz=%lu", (unsigned long)sz);
    sz = 0xDEADBEEFu;
    CHECK(pGps(nv12, 0x10000u, 0x10000u, &sz) == (HRESULT)0x80070216 && sz == 0,
          "MFGetPlaneSize 32-bit overflow -> INTSAFE_E_ARITHMETIC_OVERFLOW sz=%lu", (unsigned long)sz);
    CHECK(pGps(nv12, 1920, 1080, NULL) == E_POINTER, "MFGetPlaneSize NULL -> E_POINTER");
    CHECK(pGps(nv12, 1920, 1080, (DWORD *)(uintptr_t)0x1000u) == E_POINTER, "MFGetPlaneSize bad ptr -> E_POINTER");
}

/* ---- 10. Updown UDM_SETACCEL nSec * 1000 + 1 overflow ---- */
static void test_updown_accel_overflow(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "load comctl32.dll");
    typedef BOOL (WINAPI *icc_t)(const INITCOMMONCONTROLSEX *);
    icc_t pIcc = cc ? (icc_t)(void *)GetProcAddress(cc, "InitCommonControlsEx") : NULL;
    if (pIcc) {
        INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_UPDOWN_CLASS };
        pIcc(&icc);
    }
    HWND hw = CreateWindowExW(0, L"msctls_updown32", NULL, WS_POPUP, 0, 0, 20, 40, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "create updown32");
    if (!hw) return;
    UDACCEL acc[2] = { { 0x40000000u, 5u }, { 0xFFFFFFFFu, 10u } };
    CHECK(SendMessageW(hw, UDM_SETACCEL, 2, (LPARAM)acc) == TRUE, "UDM_SETACCEL huge nSec");
    /* Trigger TIMER_AUTOREPEAT (1) and TIMER_ACCEL (2) directly to exercise overflow-clamped delay */
    SendMessageW(hw, WM_TIMER, 1, 0);
    SendMessageW(hw, WM_TIMER, 2, 0);
    DestroyWindow(hw);
}

/* ---- 11. ETW / Threadpool / SetLastErrorEx / WinRT smoke ---- */
static volatile LONG g_tp_work_cnt = 0;
static volatile LONG g_tp_timer_cnt = 0;
static VOID CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    InterlockedIncrement(&g_tp_work_cnt);
}
static VOID CALLBACK tp_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER timer)
{
    (void)inst; (void)ctx; (void)timer;
    InterlockedIncrement(&g_tp_timer_cnt);
}

static void test_hotpath_functional(void)
{
    /* SetLastErrorEx */
    SetLastErrorEx(0x13579u, 0);
    CHECK(GetLastError() == 0x13579u, "SetLastErrorEx sets TEB LastError");

    /* ETW EventRegister / EventEnabled / EventProviderEnabled / EventWrite / EventWriteString */
    HMODULE adv = LoadLibraryA("advapi32.dll");
    typedef ULONG (WINAPI *er_t)(const GUID *, void *, void *, ULONGLONG *);
    typedef ULONG (WINAPI *eu_t)(ULONGLONG);
    typedef BOOLEAN (WINAPI *ee_t)(ULONGLONG, const void *);
    typedef BOOLEAN (WINAPI *epe_t)(ULONGLONG, UCHAR, ULONGLONG);
    typedef ULONG (WINAPI *ew_t)(ULONGLONG, const void *, ULONG, void *);
    typedef ULONG (WINAPI *ews_t)(ULONGLONG, UCHAR, ULONGLONG, const WCHAR *);
    er_t pReg = (er_t)(void *)GetProcAddress(adv, "EventRegister");
    eu_t pUnreg = (eu_t)(void *)GetProcAddress(adv, "EventUnregister");
    ee_t pEn = (ee_t)(void *)GetProcAddress(adv, "EventEnabled");
    epe_t pPEn = (epe_t)(void *)GetProcAddress(adv, "EventProviderEnabled");
    ew_t pWr = (ew_t)(void *)GetProcAddress(adv, "EventWrite");
    ews_t pWrS = (ews_t)(void *)GetProcAddress(adv, "EventWriteString");
    CHECK(pReg && pUnreg && pEn && pPEn && pWr && pWrS, "ETW functions present");
    if (pReg && pUnreg && pEn && pPEn && pWr && pWrS) {
        GUID g = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
        ULONGLONG h = 0;
        BYTE desc[16] = { 1, 0, 0, 4 /* Level */, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0 };
        CHECK(pReg(&g, NULL, NULL, &h) == 0 && h != 0, "EventRegister");
        CHECK(pPEn(h, 4, 1) == FALSE, "EventProviderEnabled disabled");
        CHECK(pEn(h, desc) == FALSE, "EventEnabled disabled");
        CHECK(pEn(h, (const void *)(uintptr_t)0x1000) == FALSE, "EventEnabled disabled bad desc");
        CHECK(pWr(h, desc, 0, NULL) == 0, "EventWrite fast path");
        CHECK(pWrS(h, 4, 1, L"hello") == 0, "EventWriteString fast path");
        CHECK(pUnreg(h) == 0, "EventUnregister");
    }

    /* Threadpool work + periodic timer */
    PTP_WORK w = CreateThreadpoolWork(tp_work_cb, NULL, NULL);
    CHECK(w != NULL, "CreateThreadpoolWork");
    if (w) {
        for (int i = 0; i < 8; i++) SubmitThreadpoolWork(w);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CloseThreadpoolWork(w);
        CHECK(g_tp_work_cnt == 8, "SubmitThreadpoolWork count=%ld", (long)g_tp_work_cnt);
    }
    PTP_TIMER tm = CreateThreadpoolTimer(tp_timer_cb, NULL, NULL);
    CHECK(tm != NULL, "CreateThreadpoolTimer");
    if (tm) {
        FILETIME ft;
        LONGLONG due = -100000LL; /* 10ms */
        ft.dwLowDateTime = (DWORD)due;
        ft.dwHighDateTime = (DWORD)(due >> 32);
        SetThreadpoolTimer(tm, &ft, 15, 0);
        Sleep(90);
        SetThreadpoolTimer(tm, NULL, 0, 0);
        WaitForThreadpoolTimerCallbacks(tm, TRUE);
        CloseThreadpoolTimer(tm);
        CHECK(g_tp_timer_cnt >= 3, "Periodic threadpool timer fired %ld times", (long)g_tp_timer_cnt);
    }
}

/* ---- 12. wldap32 concurrent ldap_unbind during unlocked connect / StartTLS (Review #2 & #3) ---- */
typedef struct { LONG tv_sec; LONG tv_usec; } LDAP_TV_;
typedef void *(__cdecl *ldap_initA_t)(char *, ULONG);
typedef void *(__cdecl *ldap_sslinitA_t)(char *, ULONG, int);
typedef ULONG (__cdecl *ldap_connect_t)(void *, LDAP_TV_ *);
typedef ULONG (__cdecl *ldap_unbind_t)(void *);
typedef ULONG (__cdecl *ldap_start_tls_sA_t)(void *, ULONG *, void **, void **, void **);

struct ldap_conn_race_args {
    ldap_connect_t pConnect;
    void *ld;
    ULONG rc;
};

static DWORD WINAPI ldap_connect_worker(void *p)
{
    struct ldap_conn_race_args *a = (struct ldap_conn_race_args *)p;
    LDAP_TV_ tv = { 2, 0 };
    a->rc = a->pConnect(a->ld, &tv);
    return 0;
}

struct ldap_starttls_race_args {
    ldap_start_tls_sA_t pStartTls;
    void *ld;
    ULONG srv_rc;
    ULONG rc;
};

static DWORD WINAPI ldap_starttls_worker(void *p)
{
    struct ldap_starttls_race_args *a = (struct ldap_starttls_race_args *)p;
    a->srv_rc = 999;
    a->rc = a->pStartTls(a->ld, &a->srv_rc, NULL, NULL, NULL);
    return 0;
}

static SOCKET make_loopback_listener(USHORT *out_port)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(s, 4) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    int len = (int)sizeof sa;
    if (getsockname(s, (struct sockaddr *)&sa, &len) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    *out_port = ntohs(sa.sin_port);
    return s;
}

static void test_wldap32_unbind_races(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup for wldap32 race test");
    HMODULE wldap = LoadLibraryA("wldap32.dll");
    CHECK(wldap != NULL, "load wldap32.dll");
    if (!wldap) { WSACleanup(); return; }

    ldap_initA_t pInit = (ldap_initA_t)(void *)GetProcAddress(wldap, "ldap_initA");
    ldap_sslinitA_t pSslInit = (ldap_sslinitA_t)(void *)GetProcAddress(wldap, "ldap_sslinitA");
    ldap_connect_t pConnect = (ldap_connect_t)(void *)GetProcAddress(wldap, "ldap_connect");
    ldap_unbind_t pUnbind = (ldap_unbind_t)(void *)GetProcAddress(wldap, "ldap_unbind");
    ldap_start_tls_sA_t pStartTls = (ldap_start_tls_sA_t)(void *)GetProcAddress(wldap, "ldap_start_tls_sA");
    CHECK(pInit && pSslInit && pConnect && pUnbind && pStartTls, "wldap32 exports present");
    if (!pInit || !pSslInit || !pConnect || !pUnbind || !pStartTls) { WSACleanup(); return; }

    /* Must-Fix #2: concurrent ldap_unbind while session_connect_locked is off-lock in SSL_connect */
    {
        USHORT port = 0;
        SOCKET ls = make_loopback_listener(&port);
        CHECK(ls != INVALID_SOCKET && port != 0, "ldaps race listener port=%u", (unsigned)port);
        if (ls != INVALID_SOCKET) {
            void *ld = pSslInit("127.0.0.1", port, 1);
            CHECK(ld != NULL, "ldap_sslinitA");
            struct ldap_conn_race_args a = { pConnect, ld, 0 };
            HANDLE th = CreateThread(NULL, 0, ldap_connect_worker, &a, 0, NULL);
            CHECK(th != NULL, "ldap_connect_worker thread");
            SOCKET cs = accept(ls, NULL, NULL);
            CHECK(cs != INVALID_SOCKET, "accepted ldaps client");
            /* Client has connected TCP and is now inside off-lock SSL_connect; read ClientHello header */
            char ch[8];
            int rn = (cs != INVALID_SOCKET) ? recv(cs, ch, sizeof ch, 0) : -1;
            CHECK(rn > 0 && (unsigned char)ch[0] == 0x16u, "received LDAPS ClientHello rn=%d b0=%#x", rn, rn > 0 ? (unsigned char)ch[0] : 0);
            /* Concurrent ldap_unbind must succeed immediately without deadlocking on s->lock */
            ULONG urc = pUnbind(ld);
            CHECK(urc == 0, "concurrent ldap_unbind during SSL_connect rc=%lu", (unsigned long)urc);
            if (cs != INVALID_SOCKET) closesocket(cs);
            DWORD w = WaitForSingleObject(th, 4000);
            CHECK(w == WAIT_OBJECT_0 && a.rc != 0, "ldap_connect failed cleanly after unbind w=%lu rc=%lu", (unsigned long)w, (unsigned long)a.rc);
            CloseHandle(th);
            closesocket(ls);
        }
    }

    /* Must-Fix #3: concurrent ldap_unbind / sock_gen bump while do_start_tls is off-lock in SSL_connect */
    {
        USHORT port = 0;
        SOCKET ls = make_loopback_listener(&port);
        CHECK(ls != INVALID_SOCKET && port != 0, "starttls race listener port=%u", (unsigned)port);
        if (ls != INVALID_SOCKET) {
            void *ld = pInit("127.0.0.1", port);
            CHECK(ld != NULL, "ldap_initA");
            struct ldap_starttls_race_args a = { pStartTls, ld, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, ldap_starttls_worker, &a, 0, NULL);
            CHECK(th != NULL, "ldap_starttls_worker thread");
            SOCKET cs = accept(ls, NULL, NULL);
            CHECK(cs != INVALID_SOCKET, "accepted StartTLS client");
            if (cs != INVALID_SOCKET) {
                /* Read LDAPv3 ExtendedRequest (StartTLS) and reply ExtendedResponse LDAP_SUCCESS */
                unsigned char req[256];
                int rn = recv(cs, (char *)req, sizeof req, 0);
                CHECK(rn > 6 && req[0] == 0x30u, "received StartTLS ExtendedRequest rn=%d", rn);
                /* Extract 1-byte messageID (tag 0x02, len 0x01, val) */
                unsigned char mid = (rn > 5 && req[2] == 0x02u && req[3] == 0x01u) ? req[4] : 1u;
                unsigned char resp[14] = {
                    0x30, 0x0c,
                    0x02, 0x01, mid,
                    0x78, 0x07,
                    0x0a, 0x01, 0x00, /* resultCode = success (0) */
                    0x04, 0x00,       /* matchedDN = "" */
                    0x04, 0x00        /* diagnosticMessage = "" */
                };
                int sn = send(cs, (const char *)resp, (int)sizeof resp, 0);
                CHECK(sn == (int)sizeof resp, "sent StartTLS ExtendedResponse");
                /* Now client is inside off-lock SSL_connect(dup_fd); wait for ClientHello */
                unsigned char ch[8];
                int cn = recv(cs, (char *)ch, sizeof ch, 0);
                CHECK(cn > 0 && ch[0] == 0x16u, "received StartTLS ClientHello cn=%d b0=%#x", cn, cn > 0 ? ch[0] : 0);
                /* Concurrent ldap_unbind marks s->unbound, closes s->sock, bumps s->sock_gen */
                ULONG urc = pUnbind(ld);
                CHECK(urc == 0, "concurrent ldap_unbind during StartTLS rc=%lu", (unsigned long)urc);
                closesocket(cs);
            }
            DWORD w = WaitForSingleObject(th, 4000);
            CHECK(w == WAIT_OBJECT_0 && a.rc == 0x52 /* LDAP_LOCAL_ERROR */,
                  "ldap_start_tls_sA returned LDAP_LOCAL_ERROR after concurrent unbind w=%lu rc=%#lx",
                  (unsigned long)w, (unsigned long)a.rc);
            CloseHandle(th);
            closesocket(ls);
        }
    }

    WSACleanup();
}

int main(void)
{
    test_stdcall_abi();
    test_live_peb_env();
#ifndef _WIN64
    test_wow64_peb64();
#endif
    test_captured_error_header();
    test_processor_feature_parity();
    test_nt_probe_before_handle();
    test_alpc_cancel_and_huge_timeout();
    test_mf_plane_size();
    test_updown_accel_overflow();
    test_hotpath_functional();
    test_wldap32_unbind_races();

    if (g_fail) {
        fprintf(stderr, "TEST_HUNT6_CORE_NTDLL_PERF_1438 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_HUNT6_CORE_NTDLL_PERF_1438 OK\n");
    return 0;
}
