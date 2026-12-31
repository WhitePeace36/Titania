/* Regression test for New World hot x64 direct FF 25 thunks (ucrtbase/msvcrt & ntdll SRWLock/CS)
 * and SIB-H16CB2-6 (LdrRegisterDllNotification / notify_dll tt_code_callable validation + unwind-safe snapshot). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

typedef LONG NTSTATUS_;
typedef NTSTATUS_ (WINAPI *pLdrRegNotif_t)(ULONG, void *, void *, void **);
typedef NTSTATUS_ (WINAPI *pLdrUnregNotif_t)(void *);

typedef int (__cdecl *fn_tolower_t)(int);
typedef int (__cdecl *fn_toupper_t)(int);
typedef WCHAR (__cdecl *fn_tow_t)(WCHAR);
typedef int (__cdecl *fn_stricmp_t)(const char *, const char *);
typedef size_t (__cdecl *fn_strlen_t)(const char *);
typedef int (__cdecl *fn_strcmp_t)(const char *, const char *);
typedef int (__cdecl *fn_memcmp_t)(const void *, const void *, size_t);
typedef void *(__cdecl *fn_memcpy_t)(void *, const void *, size_t);
typedef void *(__cdecl *fn_memset_t)(void *, int, size_t);

typedef void (WINAPI *fn_srw_t)(SRWLOCK *);
typedef BOOLEAN (WINAPI *fn_try_srw_t)(SRWLOCK *);
typedef void (WINAPI *fn_cs_t)(CRITICAL_SECTION *);
typedef BOOL (WINAPI *fn_try_cs_t)(CRITICAL_SECTION *);

#ifdef _WIN64
static const BYTE k_x64_head[24] = {
    0x48, 0x8B, 0xC9,                   /* mov rcx, rcx */
    0x48, 0x8B, 0xD2,                   /* mov rdx, rdx */
    0x48, 0x8B, 0xC0,                   /* mov rax, rax */
    0x48, 0x8B, 0xDB,                   /* mov rbx, rbx */
    0x48, 0x8B, 0xF6,                   /* mov rsi, rsi */
    0x48, 0x8B, 0xFF,                   /* mov rdi, rdi */
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, /* 6x nop */
};
static const BYTE k_x64_core_head[24] = {
    0x48, 0x89, 0x4C, 0x24, 0x08,       /* mov [rsp+0x08], rcx */
    0x48, 0x89, 0x54, 0x24, 0x10,       /* mov [rsp+0x10], rdx */
    0x4C, 0x89, 0x44, 0x24, 0x18,       /* mov [rsp+0x18], r8 */
    0x4C, 0x89, 0x4C, 0x24, 0x20,       /* mov [rsp+0x20], r9 */
    0x48, 0x8B, 0x04, 0x24,             /* mov rax, [rsp] */
};

static DWORD rva_to_off(const BYTE *buf, DWORD size, const IMAGE_NT_HEADERS *nt, DWORD rva)
{
    if (rva < nt->OptionalHeader.SizeOfHeaders) return rva < size ? rva : (DWORD)-1;
    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        DWORD va = sec[i].VirtualAddress;
        DWORD vsz = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
        if (rva >= va && rva < va + vsz) {
            DWORD delta = rva - va;
            if (delta < sec[i].SizeOfRawData && sec[i].PointerToRawData + delta < size)
                return sec[i].PointerToRawData + delta;
            return (DWORD)-1;
        }
    }
    return (DWORD)-1;
}

static BYTE *read_sys_dll(const char *dll, DWORD *out_sz)
{
    *out_sz = 0;
    char sysdir[MAX_PATH] = { 0 }, path[MAX_PATH + 64];
    UINT slen = GetSystemDirectoryA(sysdir, MAX_PATH);
    if (!slen || slen >= MAX_PATH - 32) return NULL;
    snprintf(path, sizeof path, "%s\\%s", sysdir, dll);
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    DWORD sz = GetFileSize(f, NULL);
    if (sz == INVALID_FILE_SIZE || sz < 0x100 || sz > 32 * 1024 * 1024) { CloseHandle(f); return NULL; }
    BYTE *buf = (BYTE *)malloc(sz);
    if (!buf) { CloseHandle(f); return NULL; }
    DWORD got = 0, n = 0;
    while (got < sz && ReadFile(f, buf + got, sz - got, &n, NULL) && n) got += n;
    CloseHandle(f);
    if (got != sz) { free(buf); return NULL; }
    *out_sz = sz;
    return buf;
}

static const BYTE *eat_find_disk(const BYTE *buf, DWORD size, const char *target, DWORD *out_avail)
{
    *out_avail = 0;
    if (size < sizeof(IMAGE_DOS_HEADER)) return NULL;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)buf;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || (DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > size) return NULL;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(buf + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress || !dd->Size) return NULL;
    DWORD ed_off = rva_to_off(buf, size, nt, dd->VirtualAddress);
    if (ed_off == (DWORD)-1 || ed_off + sizeof(IMAGE_EXPORT_DIRECTORY) > size) return NULL;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(buf + ed_off);
    DWORD names_off = rva_to_off(buf, size, nt, ed->AddressOfNames);
    DWORD ords_off = rva_to_off(buf, size, nt, ed->AddressOfNameOrdinals);
    DWORD funcs_off = rva_to_off(buf, size, nt, ed->AddressOfFunctions);
    if (names_off == (DWORD)-1 || ords_off == (DWORD)-1 || funcs_off == (DWORD)-1) return NULL;
    const DWORD *names = (const DWORD *)(buf + names_off);
    const WORD *ords = (const WORD *)(buf + ords_off);
    const DWORD *funcs = (const DWORD *)(buf + funcs_off);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        DWORD noff = rva_to_off(buf, size, nt, names[i]);
        if (noff != (DWORD)-1 && !strcmp((const char *)(buf + noff), target)) {
            if (ords[i] >= ed->NumberOfFunctions) return NULL;
            DWORD rva = funcs[ords[i]];
            if (rva >= dd->VirtualAddress && rva < dd->VirtualAddress + dd->Size) return NULL;
            DWORD foff = rva_to_off(buf, size, nt, rva);
            if (foff == (DWORD)-1) return NULL;
            *out_avail = size - foff;
            return buf + foff;
        }
    }
    return NULL;
}

static void check_direct_ff25_thunk(HMODULE mod, const BYTE *disk, DWORD disk_sz, const char *dll, const char *name)
{
    const BYTE *p = (const BYTE *)(void *)GetProcAddress(mod, name);
    CHECK(p != NULL, "%s!%s missing", dll, name);
    if (!p) return;

    const BYTE *want_h = (!_stricmp(dll, "ntdll.dll") || !_stricmp(dll, "kernel32.dll") || !_stricmp(dll, "kernelbase.dll"))
                         ? k_x64_core_head : k_x64_head;
    CHECK(!memcmp(p, want_h, 24), "%s!%s head mismatch (%02x %02x %02x)", dll, name, p[0], p[1], p[2]);
    CHECK(p[24] == 0xFF && p[25] == 0x25, "%s!%s expected direct FF 25 at +24, got %02x %02x", dll, name, p[24], p[25]);
    CHECK(p[30] == 0xCC && p[31] == 0xCC, "%s!%s expected CC CC padding at +30..31, got %02x %02x", dll, name, p[30], p[31]);

    /* Verify .pdata RUNTIME_FUNCTION covers [rva, rva + 30) and leaf unwind works from +24. */
    DWORD rva = (DWORD)(p - (const BYTE *)mod);
    DWORD64 base = 0;
    RUNTIME_FUNCTION *rf0 = RtlLookupFunctionEntry((DWORD64)p, &base, NULL);
    RUNTIME_FUNCTION *rf24 = RtlLookupFunctionEntry((DWORD64)(p + 24), &base, NULL);
    RUNTIME_FUNCTION *rf29 = RtlLookupFunctionEntry((DWORD64)(p + 29), &base, NULL);
    CHECK(rf0 && rf24 && rf29 && base == (DWORD64)mod &&
          rf0 == rf24 && rf0 == rf29 && rf0->BeginAddress == rva && rf0->EndAddress == rva + 30,
          "%s!%s .pdata mismatch (rva=%#lx rf=%p beg=%#lx end=%#lx)",
          dll, name, (unsigned long)rva, (void *)rf0,
          rf0 ? (unsigned long)rf0->BeginAddress : 0ul, rf0 ? (unsigned long)rf0->EndAddress : 0ul);
    if (rf24) {
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        DWORD64 fake_ret = 0x123456789ABCDEF0ull;
        ctx.Rip = (DWORD64)(p + 24);
        ctx.Rsp = (DWORD64)&fake_ret;
        void *hd = NULL;
        DWORD64 est = 0;
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, ctx.Rip, rf24, &ctx, &hd, &est, NULL);
        CHECK(ctx.Rip == fake_ret && ctx.Rsp == (DWORD64)&fake_ret + 8,
              "%s!%s leaf unwind from +24 failed (rip=%#llx)", dll, name, (unsigned long long)ctx.Rip);
    }

    if (disk) {
        DWORD avail = 0;
        const BYTE *d = eat_find_disk(disk, disk_sz, name, &avail);
        CHECK(d && avail >= 32 && !memcmp(d, p, 30),
              "%s!%s disk/memory parity mismatch (d=%p avail=%lu)", dll, name, (const void *)d, (unsigned long)avail);
    }
}

/* Inline hook tests on top of direct FF 25 thunks (both 5-byte E9 and 14-byte FF 25 detours). */
static fn_tolower_t g_tramp_tolower;
static volatile LONG g_tolower_hook_hits;
static int __cdecl hook_tolower(int c)
{
    InterlockedIncrement(&g_tolower_hook_hits);
    return g_tramp_tolower(c);
}

static fn_srw_t g_tramp_srw_acq;
static volatile LONG g_srw_hook_hits;
static void WINAPI hook_srw_acq(SRWLOCK *l)
{
    InterlockedIncrement(&g_srw_hook_hits);
    g_tramp_srw_acq(l);
}

static BYTE *alloc_near_page(void *target)
{
    ULONG_PTR base = ((ULONG_PTR)target + 0x1000000ull) & ~(ULONG_PTR)0xFFFFull;
    for (int i = 0; i < 512; i++, base += 0x10000ull) {
        BYTE *p = (BYTE *)VirtualAlloc((void *)base, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        if (p) return p;
    }
    return NULL;
}

static void put_abs_jmp14(BYTE *at, const void *dst)
{
    at[0] = 0xFF; at[1] = 0x25;
    memset(at + 2, 0, 4);
    memcpy(at + 6, &dst, 8);
}

static void test_hooks_on_ff25_thunks(HMODULE ucrt, HMODULE nt, HMODULE k32)
{
    BYTE *p_tol = (BYTE *)(void *)GetProcAddress(ucrt, "tolower");
    BYTE *p_srw = (BYTE *)(void *)GetProcAddress(nt, "RtlAcquireSRWLockExclusive");
    fn_srw_t k32_acq = (fn_srw_t)(void *)GetProcAddress(k32, "AcquireSRWLockExclusive");
    fn_srw_t k32_rel = (fn_srw_t)(void *)GetProcAddress(k32, "ReleaseSRWLockExclusive");
    CHECK(p_tol && p_srw && k32_acq && k32_rel, "resolve hook targets");
    CHECK((BYTE *)(void *)k32_acq == p_srw, "kernel32!AcquireSRWLockExclusive forwards to ntdll");
    if (!p_tol || !p_srw || !k32_acq || !k32_rel) return;

    /* 1a. 5-byte E9 rel32 detour on ucrtbase!tolower */
    BYTE *near_u = alloc_near_page(p_tol);
    CHECK(near_u != NULL, "alloc near page for ucrtbase");
    if (near_u) {
        BYTE saved[15];
        memcpy(saved, p_tol, 15);
        put_abs_jmp14(near_u, (const void *)hook_tolower);
        /* Original trampoline: 6 prologue bytes + FF 25 back to p_tol + 6 */
        BYTE *tr = near_u + 0x40;
        memcpy(tr, p_tol, 6);
        put_abs_jmp14(tr + 6, p_tol + 6);
        g_tramp_tolower = (fn_tolower_t)(void *)tr;

        DWORD oldp = 0, tmp = 0;
        CHECK(VirtualProtect(p_tol, 16, PAGE_EXECUTE_READWRITE, &oldp), "VP ucrtbase!tolower");
        int64_t rel = (int64_t)((uintptr_t)near_u - ((uintptr_t)p_tol + 5));
        CHECK(rel >= INT32_MIN && rel <= INT32_MAX, "rel32 in range for ucrtbase");
        BYTE e9[6] = { 0xE9, 0, 0, 0, 0, 0x90 };
        int32_t rel32 = (int32_t)rel;
        memcpy(e9 + 1, &rel32, 4);
        memcpy(p_tol, e9, 6);
        FlushInstructionCache(GetCurrentProcess(), p_tol, 6);

        g_tolower_hook_hits = 0;
        int r1 = ((fn_tolower_t)(void *)p_tol)('Q');
        CHECK(r1 == 'q' && g_tolower_hook_hits == 1, "5-byte E9 hook on ucrtbase!tolower (r=%d hits=%ld)", r1, g_tolower_hook_hits);

        /* 1b. 14-byte FF 25 detour copying 15 prologue bytes on ucrtbase!tolower */
        memcpy(p_tol, saved, 15);
        BYTE *tr15 = near_u + 0x80;
        memcpy(tr15, p_tol, 15);
        put_abs_jmp14(tr15 + 15, p_tol + 15);
        g_tramp_tolower = (fn_tolower_t)(void *)tr15;

        BYTE ff25[15];
        put_abs_jmp14(ff25, (const void *)hook_tolower);
        ff25[14] = 0x90;
        memcpy(p_tol, ff25, 15);
        FlushInstructionCache(GetCurrentProcess(), p_tol, 15);

        g_tolower_hook_hits = 0;
        int r2 = ((fn_tolower_t)(void *)p_tol)('Z');
        CHECK(r2 == 'z' && g_tolower_hook_hits == 1, "14-byte FF 25 hook on ucrtbase!tolower (r=%d hits=%ld)", r2, g_tolower_hook_hits);

        memcpy(p_tol, saved, 15);
        FlushInstructionCache(GetCurrentProcess(), p_tol, 15);
        VirtualProtect(p_tol, 16, oldp, &tmp);
        CHECK(((fn_tolower_t)(void *)p_tol)('M') == 'm' && g_tolower_hook_hits == 1, "ucrtbase!tolower restored cleanly");
        VirtualFree(near_u, 0, MEM_RELEASE);
    }

    /* 2. 14-byte FF 25 detour on ntdll!RtlAcquireSRWLockExclusive (called via kernel32!AcquireSRWLockExclusive) */
    BYTE *tr_page = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(tr_page != NULL, "alloc trampoline for SRWLock");
    if (tr_page) {
        BYTE saved[15];
        memcpy(saved, p_srw, 15);
        memcpy(tr_page, p_srw, 15);
        put_abs_jmp14(tr_page + 15, p_srw + 15);
        g_tramp_srw_acq = (fn_srw_t)(void *)tr_page;

        DWORD oldp = 0, tmp = 0;
        CHECK(VirtualProtect(p_srw, 16, PAGE_EXECUTE_READWRITE, &oldp), "VP RtlAcquireSRWLockExclusive");
        BYTE ff25[15];
        put_abs_jmp14(ff25, (const void *)hook_srw_acq);
        ff25[14] = 0x90;
        memcpy(p_srw, ff25, 15);
        FlushInstructionCache(GetCurrentProcess(), p_srw, 15);

        SRWLOCK lock = SRWLOCK_INIT;
        g_srw_hook_hits = 0;
        k32_acq(&lock);
        CHECK(g_srw_hook_hits == 1 && TryAcquireSRWLockExclusive(&lock) == 0,
              "14-byte FF 25 hook on RtlAcquireSRWLockExclusive (hits=%ld)", g_srw_hook_hits);
        k32_rel(&lock);
        CHECK(TryAcquireSRWLockExclusive(&lock) != 0, "SRWLock released cleanly after hooked acquire");
        k32_rel(&lock);

        memcpy(p_srw, saved, 15);
        FlushInstructionCache(GetCurrentProcess(), p_srw, 15);
        VirtualProtect(p_srw, 16, oldp, &tmp);
        VirtualFree(tr_page, 0, MEM_RELEASE);
    }
}

static void test_x64_direct_thunks(void)
{
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    HMODULE msv = LoadLibraryA("msvcrt.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(ucrt && msv && nt && k32, "load core DLLs");
    if (!ucrt || !msv || !nt || !k32) return;

    DWORD ucrt_sz = 0, msv_sz = 0, nt_sz = 0;
    BYTE *ucrt_disk = read_sys_dll("ucrtbase.dll", &ucrt_sz);
    BYTE *msv_disk = read_sys_dll("msvcrt.dll", &msv_sz);
    BYTE *nt_disk = read_sys_dll("ntdll.dll", &nt_sz);
    CHECK(ucrt_disk && msv_disk && nt_disk, "read system32 DLL files");

    static const char *const ucrt_hot[] = {
        "tolower", "toupper", "towlower", "towupper",
        "isalpha", "isdigit", "isalnum", "isspace", "isupper", "islower", "isxdigit",
        "_stricmp", "strlen", "strcmp", "memcmp", "memcpy", "memmove", "memset"
    };
    for (size_t i = 0; i < sizeof ucrt_hot / sizeof ucrt_hot[0]; i++)
        check_direct_ff25_thunk(ucrt, ucrt_disk, ucrt_sz, "ucrtbase.dll", ucrt_hot[i]);

    static const char *const msv_hot[] = {
        "tolower", "toupper", "towlower", "towupper",
        "isalpha", "isdigit", "isspace",
        "_stricmp", "strlen", "strcmp", "memcmp", "memcpy", "memmove", "memset"
    };
    for (size_t i = 0; i < sizeof msv_hot / sizeof msv_hot[0]; i++)
        check_direct_ff25_thunk(msv, msv_disk, msv_sz, "msvcrt.dll", msv_hot[i]);

    static const char *const nt_hot[] = {
        "RtlAcquireSRWLockExclusive", "RtlAcquireSRWLockShared",
        "RtlReleaseSRWLockExclusive", "RtlReleaseSRWLockShared",
        "RtlTryAcquireSRWLockExclusive", "RtlTryAcquireSRWLockShared",
        "RtlInitializeSRWLock",
        "RtlEnterCriticalSection", "RtlLeaveCriticalSection", "RtlTryEnterCriticalSection"
    };
    for (size_t i = 0; i < sizeof nt_hot / sizeof nt_hot[0]; i++)
        check_direct_ff25_thunk(nt, nt_disk, nt_sz, "ntdll.dll", nt_hot[i]);

    /* Non-hot ntdll & kernel32 exports MUST stay on the E8 shared dispatcher (anti-hook invariant). */
    const BYTE *p_ldr = (const BYTE *)(void *)GetProcAddress(nt, "LdrFindResource_U");
    const BYTE *p_oem = (const BYTE *)(void *)GetProcAddress(k32, "GetOEMCP");
    CHECK(p_ldr && p_ldr[24] == 0xE8, "ntdll!LdrFindResource_U must keep E8 dispatcher (got %02x)", p_ldr ? p_ldr[24] : 0);
    CHECK(p_oem && p_oem[24] == 0xE8, "kernel32!GetOEMCP must keep E8 dispatcher (got %02x)", p_oem ? p_oem[24] : 0);

    free(ucrt_disk);
    free(msv_disk);
    free(nt_disk);

    test_hooks_on_ff25_thunks(ucrt, nt, k32);

    /* Measure dispatch latency (diagnostic print only; 2M iterations completes in ~10-20ms). */
    fn_tolower_t volatile p_tol = (fn_tolower_t)(void *)GetProcAddress(ucrt, "tolower");
    fn_srw_t volatile p_acq = (fn_srw_t)(void *)GetProcAddress(nt, "RtlAcquireSRWLockExclusive");
    fn_srw_t volatile p_rel = (fn_srw_t)(void *)GetProcAddress(nt, "RtlReleaseSRWLockExclusive");
    LARGE_INTEGER freq, t0, t1, t2;
    QueryPerformanceFrequency(&freq);
    int acc = 0;
    const int N = 2000000;
    QueryPerformanceCounter(&t0);
    for (int i = 0; i < N; i++) acc += p_tol('A' + (i & 15));
    QueryPerformanceCounter(&t1);
    SRWLOCK srw = SRWLOCK_INIT;
    for (int i = 0; i < N; i++) { p_acq(&srw); p_rel(&srw); }
    QueryPerformanceCounter(&t2);
    double ns_tol = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / ((double)freq.QuadPart * N);
    double ns_srw = (double)(t2.QuadPart - t1.QuadPart) * 1e9 / ((double)freq.QuadPart * N);
    printf("BENCH x64: ucrtbase!tolower=%.2f ns/call (acc=%d), ntdll!SRWLock pair=%.2f ns/pair\n", ns_tol, acc, ns_srw);
}
#endif

static void test_functional_crt_and_sync(void)
{
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    HMODULE msv = LoadLibraryA("msvcrt.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(ucrt && msv && nt, "load DLLs for functional checks");
    if (!ucrt || !msv || !nt) return;

    fn_tolower_t u_tol = (fn_tolower_t)(void *)GetProcAddress(ucrt, "tolower");
    fn_toupper_t u_tou = (fn_toupper_t)(void *)GetProcAddress(ucrt, "toupper");
    fn_tow_t u_towl = (fn_tow_t)(void *)GetProcAddress(ucrt, "towlower");
    fn_tow_t u_towu = (fn_tow_t)(void *)GetProcAddress(ucrt, "towupper");
    fn_stricmp_t u_icmp = (fn_stricmp_t)(void *)GetProcAddress(ucrt, "_stricmp");
    fn_strlen_t u_len = (fn_strlen_t)(void *)GetProcAddress(ucrt, "strlen");
    fn_strcmp_t u_cmp = (fn_strcmp_t)(void *)GetProcAddress(ucrt, "strcmp");
    fn_memcmp_t u_mcmp = (fn_memcmp_t)(void *)GetProcAddress(ucrt, "memcmp");
    fn_memcpy_t u_mcpy = (fn_memcpy_t)(void *)GetProcAddress(ucrt, "memcpy");
    fn_memcpy_t u_mmov = (fn_memcpy_t)(void *)GetProcAddress(ucrt, "memmove");
    fn_memset_t u_mset = (fn_memset_t)(void *)GetProcAddress(ucrt, "memset");
    CHECK(u_tol && u_tou && u_towl && u_towu && u_icmp && u_len && u_cmp && u_mcmp && u_mcpy && u_mmov && u_mset, "ucrt exports");
    if (u_tol && u_tou && u_towl && u_towu && u_icmp && u_len && u_cmp && u_mcmp && u_mcpy && u_mmov && u_mset) {
        CHECK(u_tol('A') == 'a' && u_tou('z') == 'Z' && u_towl(L'X') == L'x' && u_towu(L'y') == L'Y', "ucrt case");
        CHECK(u_icmp("AbC", "aBc") == 0 && u_len("hello") == 5 && u_cmp("ab", "ac") < 0, "ucrt str");
        char buf[16];
        u_mset(buf, 'A', 8); buf[8] = 0;
        u_mcpy(buf + 8, buf, 4);
        u_mmov(buf + 2, buf, 6);
        CHECK(u_mcmp(buf, "AAAAAAAA", 8) == 0, "ucrt mem");
    }

    fn_srw_t r_init = (fn_srw_t)(void *)GetProcAddress(nt, "RtlInitializeSRWLock");
    fn_srw_t r_acqe = (fn_srw_t)(void *)GetProcAddress(nt, "RtlAcquireSRWLockExclusive");
    fn_srw_t r_rele = (fn_srw_t)(void *)GetProcAddress(nt, "RtlReleaseSRWLockExclusive");
    fn_srw_t r_acqs = (fn_srw_t)(void *)GetProcAddress(nt, "RtlAcquireSRWLockShared");
    fn_srw_t r_rels = (fn_srw_t)(void *)GetProcAddress(nt, "RtlReleaseSRWLockShared");
    fn_try_srw_t r_trye = (fn_try_srw_t)(void *)GetProcAddress(nt, "RtlTryAcquireSRWLockExclusive");
    fn_try_srw_t r_trys = (fn_try_srw_t)(void *)GetProcAddress(nt, "RtlTryAcquireSRWLockShared");
    CHECK(r_init && r_acqe && r_rele && r_acqs && r_rels && r_trye && r_trys, "ntdll SRWLock exports");
    if (r_init && r_acqe && r_rele && r_acqs && r_rels && r_trye && r_trys) {
        SRWLOCK l;
        r_init(&l);
        r_acqe(&l);
        CHECK(r_trye(&l) == 0 && r_trys(&l) == 0, "SRWLock exclusive blocks try");
        r_rele(&l);
        r_acqs(&l);
        CHECK(r_trys(&l) != 0, "SRWLock shared nested try");
        r_rels(&l);
        r_rels(&l);
    }

    fn_cs_t r_ecs = (fn_cs_t)(void *)GetProcAddress(nt, "RtlEnterCriticalSection");
    fn_cs_t r_lcs = (fn_cs_t)(void *)GetProcAddress(nt, "RtlLeaveCriticalSection");
    fn_try_cs_t r_tcs = (fn_try_cs_t)(void *)GetProcAddress(nt, "RtlTryEnterCriticalSection");
    CHECK(r_ecs && r_lcs && r_tcs, "ntdll CS exports");
    if (r_ecs && r_lcs && r_tcs) {
        CRITICAL_SECTION cs;
        InitializeCriticalSection(&cs);
        r_ecs(&cs);
        CHECK(r_tcs(&cs) != 0, "CS re-entrant try");
        r_lcs(&cs);
        r_lcs(&cs);
        DeleteCriticalSection(&cs);
    }
}

/* SIB-H16CB2-6: LdrRegisterDllNotification / notify_dll tt_code_callable & unwind-safe snapshot */
static volatile LONG g_valid_loads;
static volatile LONG g_valid_unloads;
static volatile LONG g_many_hits;

static void WINAPI valid_dll_notif(ULONG reason, const void *data, void *ctx)
{
    (void)data;
    if (ctx == (void *)(uintptr_t)0xCAFE) {
        if (reason == 1) InterlockedIncrement(&g_valid_loads);
        else if (reason == 2) InterlockedIncrement(&g_valid_unloads);
    } else if (ctx == (void *)(uintptr_t)0xBEEF) {
        InterlockedIncrement(&g_many_hits);
    }
}

static void test_ldr_notif_code_callable(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pLdrRegNotif_t reg = (pLdrRegNotif_t)(void *)GetProcAddress(nt, "LdrRegisterDllNotification");
    pLdrUnregNotif_t unreg = (pLdrUnregNotif_t)(void *)GetProcAddress(nt, "LdrUnregisterDllNotification");
    CHECK(reg && unreg, "resolve LdrRegister/UnregisterDllNotification");
    if (!reg || !unreg) return;

    const NTSTATUS_ ST_INVALID = (NTSTATUS_)0xC000000D;
    const NTSTATUS_ ST_AV = (NTSTATUS_)0xC0000005;
    void *cookie = (void *)(uintptr_t)0xDEAD;

    /* 1. Reject non-callable fn at registration cleanly with STATUS_INVALID_PARAMETER. */
    CHECK(reg(0, NULL, NULL, &cookie) == ST_INVALID, "NULL fn -> STATUS_INVALID_PARAMETER");
    CHECK(reg(1, (void *)valid_dll_notif, NULL, &cookie) == ST_INVALID, "nonzero flags -> STATUS_INVALID_PARAMETER");
    CHECK(reg(0, (void *)valid_dll_notif, NULL, NULL) == ST_INVALID, "NULL cookie -> STATUS_INVALID_PARAMETER");
    CHECK(reg(0, (void *)(uintptr_t)0x1234, NULL, &cookie) == ST_INVALID, "unmapped 0x1234 fn -> STATUS_INVALID_PARAMETER");

    void *rw = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    void *na = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    void *gd = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READ | PAGE_GUARD);
    void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(rw && na && gd && ro, "VirtualAlloc probe pages");
    if (rw && na && gd && ro) {
        CHECK(reg(0, rw, NULL, &cookie) == ST_INVALID, "PAGE_READWRITE fn -> STATUS_INVALID_PARAMETER");
        CHECK(reg(0, na, NULL, &cookie) == ST_INVALID, "PAGE_NOACCESS fn -> STATUS_INVALID_PARAMETER");
        CHECK(reg(0, gd, NULL, &cookie) == ST_INVALID, "PAGE_GUARD exec fn -> STATUS_INVALID_PARAMETER");
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        CHECK(VirtualQuery(gd, &mbi, sizeof mbi) == sizeof mbi && (mbi.Protect & PAGE_GUARD),
              "PAGE_GUARD not consumed by tt_code_callable (prot=%#lx)", (unsigned long)mbi.Protect);
        CHECK(reg(0, (void *)valid_dll_notif, NULL, (void **)ro) == ST_AV,
              "valid fn + PAGE_READONLY cookie -> STATUS_ACCESS_VIOLATION");
    }
    if (rw) VirtualFree(rw, 0, MEM_RELEASE);
    if (na) VirtualFree(na, 0, MEM_RELEASE);
    if (gd) VirtualFree(gd, 0, MEM_RELEASE);
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);

    /* 2. Revoked/unmapped callback at notify_dll time must NOT jump into NX/freed memory. */
    BYTE *stub = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(stub != NULL, "VirtualAlloc RWX stub");
    if (stub) {
#ifdef _WIN64
        stub[0] = 0xC3; /* ret */
#else
        stub[0] = 0xC2; stub[1] = 0x0C; stub[2] = 0x00; /* ret 12 (stdcall 3 args) */
#endif
        FlushInstructionCache(GetCurrentProcess(), stub, 16);

        void *ck_stub = NULL, *ck_valid = NULL;
        CHECK(reg(0, stub, NULL, &ck_stub) == 0 && ck_stub != NULL, "register valid RWX stub");
        CHECK(reg(0, (void *)valid_dll_notif, (void *)(uintptr_t)0xCAFE, &ck_valid) == 0 && ck_valid != NULL,
              "register valid C callback");

        /* Flip stub to PAGE_READWRITE (NX) while registered: LoadLibrary/FreeLibrary must skip it safely! */
        DWORD oldp = 0;
        CHECK(VirtualProtect(stub, 4096, PAGE_READWRITE, &oldp), "flip stub to PAGE_READWRITE");
        g_valid_loads = 0;
        g_valid_unloads = 0;
        HMODULE dep = LoadLibraryA("unload_dep.dll");
        CHECK(dep != NULL, "LoadLibraryA(unload_dep.dll) with NX callback");
        if (dep) CHECK(FreeLibrary(dep), "FreeLibrary(unload_dep.dll) with NX callback");
        CHECK(g_valid_loads == 1 && g_valid_unloads == 1,
              "valid callback fired while NX callback skipped (load=%ld unload=%ld)", g_valid_loads, g_valid_unloads);

        /* VirtualFree stub while still registered: LoadLibrary/FreeLibrary must skip freed address safely! */
        CHECK(VirtualFree(stub, 0, MEM_RELEASE), "VirtualFree registered stub");
        g_valid_loads = 0;
        g_valid_unloads = 0;
        dep = LoadLibraryA("unload_dep.dll");
        CHECK(dep != NULL, "LoadLibraryA(unload_dep.dll) with freed callback");
        if (dep) CHECK(FreeLibrary(dep), "FreeLibrary(unload_dep.dll) with freed callback");
        CHECK(g_valid_loads == 1 && g_valid_unloads == 1,
              "valid callback fired while freed callback skipped (load=%ld unload=%ld)", g_valid_loads, g_valid_unloads);

        CHECK(unreg(ck_stub) == 0, "unregister freed stub cookie");
        CHECK(unreg(ck_valid) == 0, "unregister valid cookie");
    }

    /* 3. >16 callbacks simultaneously (exercises heap snapshot + UnwindUndo path in notify_dll). */
    void *many_ck[20];
    memset(many_ck, 0, sizeof many_ck);
    for (int i = 0; i < 20; i++) {
        CHECK(reg(0, (void *)valid_dll_notif, (void *)(uintptr_t)0xBEEF, &many_ck[i]) == 0 && many_ck[i] != NULL,
              "register many callback %d", i);
    }
    g_many_hits = 0;
    HMODULE dep2 = LoadLibraryA("unload_dep.dll");
    CHECK(dep2 != NULL, "LoadLibraryA(unload_dep.dll) with 20 callbacks");
    if (dep2) CHECK(FreeLibrary(dep2), "FreeLibrary(unload_dep.dll) with 20 callbacks");
    CHECK(g_many_hits == 40, "all 20 callbacks fired on load + unload (got %ld)", g_many_hits);
    for (int i = 0; i < 20; i++) {
        if (many_ck[i]) CHECK(unreg(many_ck[i]) == 0, "unregister many callback %d", i);
    }
}

int main(void)
{
#ifdef _WIN64
    test_x64_direct_thunks();
#endif
    test_functional_crt_and_sync();
    test_ldr_notif_code_callable();

    if (g_fail) {
        fprintf(stderr, "TEST_NW_FF25_THUNKS_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_NW_FF25_THUNKS_1440 OK\n");
    return 0;
}
