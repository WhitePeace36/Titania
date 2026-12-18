/* Wave 1238 (ARC Raiders in-ntdll NtQueryInformationProcess trampoline + AoE IV WorkingSetWatchEx parity):
 * Single source compiled in two modes:
 *   -DW1238_STATIC_DLL -> wave_1238_static.dll (statically imported; hooks NtQueryInformationProcess in DllMain)
 *   (default)          -> wave_1238_ntdll_internal_qip.exe
 *
 * Verifies:
 *   1. Static DLL hooking ntdll!NtQueryInformationProcess in DllMain receives tt_process_attach_all()
 *      calls (ProcessCookie=36, ProcessDebugPort=7, ProcessBasicInformation=0) with
 *      LdrFindEntryForAddress(return_address)->DllBase == ntdll.dll (and valid x64 .pdata unwind entry),
 *      with zero recursion when the hook itself calls RtlEncodePointer/RtlDecodePointer.
 *   2. RtlEncodePointer / EncodePointer / RtlDecodePointer lazily query ProcessCookie(36) once per
 *      hook detection via tt_ntdll_call5 (LdrFindEntryForAddress(ra) -> ntdll.dll).
 *   3. RtlEncodeRemotePointer / RtlDecodeRemotePointer, RtlWow64GetSharedInfoProcess, and
 *      CsrSetPriorityClass route hooked NtQueryInformationProcess via tt_ntdll_call5
 *      (LdrFindEntryForAddress(ra) -> ntdll.dll).
 *   4. On x64, ntdll.dll .pdata is strictly ascending and on-disk vs in-memory CheckSum matches.
 *   5. NtQueryInformationProcess(cls=42 ProcessWorkingSetWatchEx) returns STATUS_UNSUCCESSFUL before
 *      NtSetInformationProcess(cls=15 ProcessWorkingSetWatch, NULL, 0) and STATUS_NO_MORE_ENTRIES after. */
#define WIN32_LEAN_AND_MEAN
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

typedef LONG NTSTATUS;

typedef struct {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
} LDR_ENTRY_MIN;

typedef struct {
    LONG installed;
    LONG ntdll_hits;
    LONG total_hits;
    LONG reentry_ok;
    LONG reentry_bad;
    uint64_t ntdll_cls_mask;
    void *last_ntdll_ra;
} W1238_STATS;

typedef NTSTATUS (WINAPI *ldr_find_t)(const void *, LDR_ENTRY_MIN **);
typedef NTSTATUS (WINAPI *nt_qip_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *nt_sip_t)(HANDLE, ULONG, PVOID, ULONG);
typedef void *(WINAPI *rtl_enc_t)(void *);

#ifdef W1238_STATIC_DLL

static HMODULE g_nt;
static ldr_find_t pLdrFindEntryForAddress;
static rtl_enc_t pRtlEncodePointer;
static rtl_enc_t pRtlDecodePointer;
static nt_qip_t orig_qip;
static BYTE *fn_qip;
static BYTE saved_qip[16];
static size_t len_qip;
static BYTE *tramp_page;

static W1238_STATS g_stats;
static volatile LONG g_test_reentry = 1;

static size_t head_len(const BYTE *p, size_t need)
{
    size_t n = 0;
    while (n < need) {
        const BYTE *q = p + n;
        if (q[0] == 0x4C && q[1] == 0x8B && q[2] == 0xD1) n += 3;
        else if (q[0] == 0x48 && q[1] == 0x8B && q[2] >= 0xC0) n += 3;
        else if (q[0] == 0x8B && q[1] >= 0xC0) n += 2;
        else if (q[0] == 0xB8) n += 5;
        else if (q[0] == 0x90) n += 1;
        else return 0;
    }
    return n;
}

static void put_jmp(BYTE *at, const void *to)
{
#ifdef _WIN64
    at[0] = 0xFF; at[1] = 0x25; memset(at + 2, 0, 4); memcpy(at + 6, &to, 8);
#else
    int32_t rel = (int32_t)((uintptr_t)to - ((uintptr_t)at + 5));
    at[0] = 0xE9; memcpy(at + 1, &rel, 4);
#endif
}

static NTSTATUS WINAPI hook_qip(HANDLE h, ULONG cls, PVOID buf, ULONG len, PULONG ret)
{
    void *ra = __builtin_return_address(0);
    InterlockedIncrement(&g_stats.total_hits);
    LDR_ENTRY_MIN *ent = NULL;
    if (pLdrFindEntryForAddress && pLdrFindEntryForAddress(ra, &ent) == 0 && ent && ent->DllBase == (PVOID)g_nt) {
        InterlockedIncrement(&g_stats.ntdll_hits);
        g_stats.last_ntdll_ra = ra;
        if (cls < 64) g_stats.ntdll_cls_mask |= (1ULL << cls);
        /* Exercise reentrancy: calling RtlEncodePointer/RtlDecodePointer from inside the QIP hook must not recurse. */
        if (g_test_reentry && pRtlEncodePointer && pRtlDecodePointer) {
            void *sample = (void *)(uintptr_t)0x12345678u;
            void *enc = pRtlEncodePointer(sample);
            void *dec = pRtlDecodePointer(enc);
            if (dec == sample) InterlockedIncrement(&g_stats.reentry_ok);
            else InterlockedIncrement(&g_stats.reentry_bad);
        }
    }
    return orig_qip(h, cls, buf, len, ret);
}

static int install_qip_hook(void)
{
    g_nt = GetModuleHandleW(L"ntdll.dll");
    if (!g_nt) return 0;
    pLdrFindEntryForAddress = (ldr_find_t)(void *)GetProcAddress(g_nt, "LdrFindEntryForAddress");
    pRtlEncodePointer = (rtl_enc_t)(void *)GetProcAddress(g_nt, "RtlEncodePointer");
    pRtlDecodePointer = (rtl_enc_t)(void *)GetProcAddress(g_nt, "RtlDecodePointer");
    BYTE *fn = (BYTE *)GetProcAddress(g_nt, "NtQueryInformationProcess");
    if (!pLdrFindEntryForAddress || !fn) return 0;
#ifdef _WIN64
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)g_nt + ((IMAGE_DOS_HEADER *)g_nt)->e_lfanew);
    ULONG_PTR hint = ((ULONG_PTR)g_nt + nth->OptionalHeader.SizeOfImage + 0xFFFF) & ~(ULONG_PTR)0xFFFF;
    BYTE *page = NULL;
    for (int i = 0; i < 4096 && !page; i++, hint += 0x10000)
        page = VirtualAlloc((void *)hint, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    const size_t pre = 1;
#else
    BYTE *page = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    const size_t pre = 0;
#endif
    if (!page) return 0;
    size_t len = head_len(fn, pre + 5);
    if (!len) return 0;
    BYTE *slot = page, *relay = page + 32;
    memcpy(slot, fn, len);
    put_jmp(slot + len, fn + len);
    fn_qip = fn;
    orig_qip = (nt_qip_t)(void *)slot;
    len_qip = len;
    tramp_page = page;
#ifdef _WIN64
    put_jmp(relay, (const void *)hook_qip);
    const BYTE *target = relay;
#else
    (void)relay;
    const BYTE *target = (const BYTE *)hook_qip;
#endif
    int64_t rel = (int64_t)(uintptr_t)target - (int64_t)((uintptr_t)fn + pre + 5);
    if (rel < INT32_MIN || rel > INT32_MAX) return 0;
    int32_t r32 = (int32_t)rel;
    DWORD old = 0, tmp = 0;
    if (!VirtualProtect(fn, len, PAGE_EXECUTE_READWRITE, &old)) return 0;
    memcpy(saved_qip, fn, len);
    BYTE patch[16];
    memset(patch, 0x90, sizeof patch);
    patch[pre] = 0xE9;
    memcpy(patch + pre + 1, &r32, 4);
    memcpy(fn, patch, len);
    VirtualProtect(fn, len, old, &tmp);
    FlushInstructionCache(GetCurrentProcess(), fn, len);
    return 1;
}

__declspec(dllexport) void WINAPI w1238_get_stats(W1238_STATS *out)
{
    if (out) *out = g_stats;
}

__declspec(dllexport) void WINAPI w1238_reset_stats(void)
{
    g_stats.ntdll_hits = 0;
    g_stats.total_hits = 0;
    g_stats.ntdll_cls_mask = 0;
    g_stats.last_ntdll_ra = NULL;
}

__declspec(dllexport) void WINAPI w1238_unhook(void)
{
    DWORD old = 0, tmp = 0;
    if (fn_qip && len_qip && VirtualProtect(fn_qip, len_qip, PAGE_EXECUTE_READWRITE, &old)) {
        memcpy(fn_qip, saved_qip, len_qip);
        VirtualProtect(fn_qip, len_qip, old, &tmp);
        FlushInstructionCache(GetCurrentProcess(), fn_qip, len_qip);
        fn_qip = NULL;
    }
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)hinst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH)
        g_stats.installed = install_qip_hook();
    else if (reason == DLL_PROCESS_DETACH)
        w1238_unhook();
    return TRUE;
}

#else

__declspec(dllimport) void WINAPI w1238_get_stats(W1238_STATS *out);
__declspec(dllimport) void WINAPI w1238_reset_stats(void);
__declspec(dllimport) void WINAPI w1238_unhook(void);

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

#ifdef _WIN64
static DWORD pe_checksum_buf(const BYTE *buf, size_t sz)
{
    if (sz < sizeof(IMAGE_DOS_HEADER)) return 0;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)buf;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > sz) return 0;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(buf + dos->e_lfanew);
    return nt->OptionalHeader.CheckSum;
}

static void check_ntdll_pdata_and_checksum(HMODULE nt, void *observed_ra)
{
    const BYTE *base = (const BYTE *)nt;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    const IMAGE_NT_HEADERS *nth = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY exc = nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    CHECK(exc.VirtualAddress != 0 && exc.Size >= sizeof(RUNTIME_FUNCTION));
    const RUNTIME_FUNCTION *rf = (const RUNTIME_FUNCTION *)(base + exc.VirtualAddress);
    DWORD count = exc.Size / sizeof(RUNTIME_FUNCTION);
    for (DWORD i = 1; i < count; i++) {
        if (rf[i].BeginAddress < rf[i - 1].EndAddress || rf[i].EndAddress <= rf[i].BeginAddress) {
            printf("FAIL: ntdll .pdata not strictly ascending at %lu: [%lx,%lx) after [%lx,%lx)\n",
                   (unsigned long)i, (unsigned long)rf[i].BeginAddress, (unsigned long)rf[i].EndAddress,
                   (unsigned long)rf[i - 1].BeginAddress, (unsigned long)rf[i - 1].EndAddress);
            fails++;
            break;
        }
    }
    DWORD64 img_base = 0;
    PRUNTIME_FUNCTION found = RtlLookupFunctionEntry((DWORD64)(uintptr_t)observed_ra, &img_base, NULL);
    CHECK(found != NULL && img_base == (DWORD64)(uintptr_t)nt);

    char sysdir[MAX_PATH] = {}, path[MAX_PATH + 32] = {};
    UINT slen = GetSystemDirectoryA(sysdir, MAX_PATH);
    CHECK(slen > 0 && slen < MAX_PATH);
    snprintf(path, sizeof path, "%s\\ntdll.dll", sysdir);
    HANDLE fh = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE);
    if (fh != INVALID_HANDLE_VALUE) {
        BYTE hdr[4096];
        DWORD got = 0;
        CHECK(ReadFile(fh, hdr, sizeof hdr, &got, NULL) && got >= 512);
        DWORD disk_cs = pe_checksum_buf(hdr, got);
        DWORD mem_cs = nth->OptionalHeader.CheckSum;
        CHECK(disk_cs != 0 && disk_cs == mem_cs);
        CloseHandle(fh);
    }
}
#endif

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(nt != NULL && k32 != NULL);

    /* 1. Static DLL hooked NtQueryInformationProcess in DllMain -> tt_process_attach_all() invoked it from ntdll.dll. */
    W1238_STATS st = {};
    w1238_get_stats(&st);
    CHECK(st.installed == 1);
    CHECK(st.ntdll_hits >= 3);
    CHECK((st.ntdll_cls_mask & (1ULL << 36)) != 0); /* ProcessCookie */
    CHECK((st.ntdll_cls_mask & (1ULL << 7)) != 0);  /* ProcessDebugPort */
    CHECK((st.ntdll_cls_mask & (1ULL << 0)) != 0);  /* ProcessBasicInformation */
    CHECK(st.last_ntdll_ra != NULL);
    CHECK(st.reentry_ok >= 3 && st.reentry_bad == 0);
#ifdef _WIN64
    if (st.last_ntdll_ra) check_ntdll_pdata_and_checksum(nt, st.last_ntdll_ra);
#endif

    /* 2. RtlEncodePointer / EncodePointer / RtlDecodePointer: lazy once-per-hook ProcessCookie(36) from ntdll.dll. */
    rtl_enc_t pRtlEnc = (rtl_enc_t)(void *)GetProcAddress(nt, "RtlEncodePointer");
    rtl_enc_t pRtlDec = (rtl_enc_t)(void *)GetProcAddress(nt, "RtlDecodePointer");
    rtl_enc_t pEnc    = (rtl_enc_t)(void *)GetProcAddress(k32, "EncodePointer");
    CHECK(pRtlEnc && pRtlDec && pEnc);
    w1238_reset_stats();
    void *orig_p = (void *)(uintptr_t)0x00445566u;
    void *enc1 = pRtlEnc(orig_p);
    void *enc2 = pEnc(orig_p);
    void *dec1 = pRtlDec(enc1);
    CHECK(enc1 != orig_p && enc1 == enc2 && dec1 == orig_p);
    w1238_get_stats(&st);
    CHECK(st.ntdll_hits == 1);
    CHECK((st.ntdll_cls_mask & (1ULL << 36)) != 0);
    /* Subsequent calls stay cached (no repeated hook spam). */
    (void)pRtlEnc(orig_p);
    (void)pRtlDec(enc1);
    w1238_get_stats(&st);
    CHECK(st.ntdll_hits == 1);

    /* 3. RtlEncodeRemotePointer / RtlDecodeRemotePointer -> ProcessCookie(36) from ntdll.dll. */
    typedef NTSTATUS (WINAPI *rtl_rem_t)(HANDLE, void *, void **);
    rtl_rem_t pRemEnc = (rtl_rem_t)(void *)GetProcAddress(nt, "RtlEncodeRemotePointer");
    rtl_rem_t pRemDec = (rtl_rem_t)(void *)GetProcAddress(nt, "RtlDecodeRemotePointer");
    CHECK(pRemEnc && pRemDec);
    if (pRemEnc && pRemDec) {
        w1238_reset_stats();
        void *renc = NULL, *rdec = NULL;
        CHECK(pRemEnc(GetCurrentProcess(), orig_p, &renc) == 0);
        CHECK(pRemDec(GetCurrentProcess(), renc, &rdec) == 0 && rdec == orig_p);
        w1238_get_stats(&st);
        CHECK(st.ntdll_hits >= 2 && (st.ntdll_cls_mask & (1ULL << 36)) != 0);
    }

    /* 4. RtlWow64GetSharedInfoProcess (cls=26) & CsrSetPriorityClass (cls=18) -> from ntdll.dll. */
    typedef NTSTATUS (WINAPI *wow_shared_t)(HANDLE, BOOLEAN *, void *);
    wow_shared_t pWowShared = (wow_shared_t)(void *)GetProcAddress(nt, "RtlWow64GetSharedInfoProcess");
    CHECK(pWowShared != NULL);
    if (pWowShared) {
        w1238_reset_stats();
        BOOLEAN is_wow = 2;
        CHECK(pWowShared(GetCurrentProcess(), &is_wow, NULL) == 0);
        w1238_get_stats(&st);
        CHECK(st.ntdll_hits >= 1 && (st.ntdll_cls_mask & (1ULL << 26)) != 0);
    }
    typedef NTSTATUS (WINAPI *csr_prio_t)(HANDLE, PULONG);
    csr_prio_t pCsrPrio = (csr_prio_t)(void *)GetProcAddress(nt, "CsrSetPriorityClass");
    CHECK(pCsrPrio != NULL);
    if (pCsrPrio) {
        w1238_reset_stats();
        ULONG prio = 0;
        CHECK(pCsrPrio(GetCurrentProcess(), &prio) == 0 && prio != 0);
        w1238_get_stats(&st);
        CHECK(st.ntdll_hits >= 1 && (st.ntdll_cls_mask & (1ULL << 18)) != 0);
    }

    /* 5. Unhook and verify ProcessWorkingSetWatch (cls=15) / ProcessWorkingSetWatchEx (cls=42) Win11 parity. */
    w1238_unhook();
    nt_qip_t pNtQIP = (nt_qip_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    nt_sip_t pNtSIP = (nt_sip_t)(void *)GetProcAddress(nt, "NtSetInformationProcess");
    CHECK(pNtQIP && pNtSIP);
    if (pNtQIP && pNtSIP) {
        BYTE ws_buf[64] = {};
        ULONG rl = 0, dummy = 0;
        NTSTATUS q0 = pNtQIP(GetCurrentProcess(), 42 /* ProcessWorkingSetWatchEx */, ws_buf, sizeof ws_buf, &rl);
        CHECK(q0 == (NTSTATUS)0xC0000001u /* STATUS_UNSUCCESSFUL */);
        NTSTATUS s_bad = pNtSIP(GetCurrentProcess(), 15 /* ProcessWorkingSetWatch */, &dummy, sizeof dummy);
        CHECK(s_bad == (NTSTATUS)0xC0000048u);
        NTSTATUS q1 = pNtQIP(GetCurrentProcess(), 42 /* ProcessWorkingSetWatchEx */, ws_buf, sizeof ws_buf, &rl);
        CHECK(q1 == (NTSTATUS)0xC0000001u /* still disabled after failed set */);
        NTSTATUS s_ok = pNtSIP(GetCurrentProcess(), 15 /* ProcessWorkingSetWatch */, NULL, 0);
        CHECK(s_ok == 0 /* STATUS_SUCCESS */);
        NTSTATUS q2 = pNtQIP(GetCurrentProcess(), 42 /* ProcessWorkingSetWatchEx */, ws_buf, sizeof ws_buf, &rl);
        CHECK(q2 == (NTSTATUS)0x8000001Au /* STATUS_NO_MORE_ENTRIES */);
    }

    if (fails) { printf("WAVE_1238 FAIL (%d)\n", fails); return 1; }
    printf("WAVE_1238 OK\n");
    return 0;
}

#endif
