/* Regression test for Bodycam Pass 22 (w1440-bodycam-p22):
 *  1. x64 straight-line prologue invariant (>=16B branch-free, RIP-rel-free, 0F 1F-free, non-sled)
 *     across all ntdll Ldr* loader exports AND custom nt_body/k32_body prologues
 *     (RtlUserThreadStart, KiUserCallbackDispatcher, LdrInitializeThunk, KiUserApcDispatcher,
 *      wine_nt_to_unix_file_name, kernel32!GetProcAddress, kernel32!BaseThreadInitThunk),
 *     plus on-disk system32\{ntdll,kernel32}.dll byte parity.
 *  2. Live functional calls + simulated 14-byte verbatim-copy detour relocation (FF 25 [rip+0])
 *     for LdrLoadDll/LdrUnloadDll, LdrGetDllHandle/Ex, LdrGetProcedureAddress/ForCaller (5th arg),
 *     LdrRegisterDllNotification/Unregister, CreateThread (RtlUserThreadStart + BaseThreadInitThunk),
 *     and KiUserCallbackDispatcher + window callback.
 *  3. wine64-preloader 1 MiB VMA gap directly above ld-linux (--check-preloader-gap). */
#define WIN32_LEAN_AND_MEAN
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
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNI_STR;
typedef struct { USHORT Length, MaximumLength; char *Buffer; } ANSI_STR;

typedef NTSTATUS_ (WINAPI *pLdrLoadDll_t)(const WCHAR *, ULONG *, const UNI_STR *, HMODULE *);
typedef NTSTATUS_ (WINAPI *pLdrUnloadDll_t)(HMODULE);
typedef NTSTATUS_ (WINAPI *pLdrGetDllHandle_t)(const WCHAR *, ULONG *, const UNI_STR *, HMODULE *);
typedef NTSTATUS_ (WINAPI *pLdrGetDllHandleEx_t)(ULONG, const WCHAR *, ULONG *, const UNI_STR *, HMODULE *);
typedef NTSTATUS_ (WINAPI *pLdrGetProc_t)(HMODULE, const ANSI_STR *, ULONG, void **);
typedef NTSTATUS_ (WINAPI *pLdrGetProcCaller_t)(HMODULE, const ANSI_STR *, ULONG, void **, ULONG, void *);
typedef NTSTATUS_ (WINAPI *pLdrRegNotif_t)(ULONG, void (WINAPI *)(ULONG, const void *, void *), void *, void **);
typedef NTSTATUS_ (WINAPI *pLdrUnregNotif_t)(void *);
typedef NTSTATUS_ (WINAPI *pKiUserCb_t)(ULONG, void *, ULONG);

static volatile LONG g_notif_hits;
static void WINAPI notif_cb(ULONG reason, const void *data, void *ctx)
{
    (void)reason; (void)data; (void)ctx;
    InterlockedIncrement(&g_notif_hits);
}

static DWORD WINAPI worker_thread_proc(LPVOID arg)
{
    return (DWORD)((uintptr_t)arg ^ 0x5A5Au);
}

static LRESULT CALLBACK test_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_USER + 22) return (LRESULT)(wp + lp + 22);
    return DefWindowProcW(hwnd, msg, wp, lp);
}

#ifdef _WIN64
/* Minimal x64 instruction-stream checker: verifies >=16 straight-line bytes with
 * zero RIP-relative loads, zero branches/calls/rets, zero 0F 1F NOPs, zero mov-reg-reg sled,
 * and optional zero GS prefix. Returns exact decoded instruction boundary >= 16 (or 0 on fail). */
static size_t verify_x64_prologue(const char *label, const BYTE *p, int forbid_gs)
{
    static const BYTE sled_bad[6] = { 0x48, 0x8B, 0xC9, 0x48, 0x8B, 0xD2 };
    if (!p) {
        CHECK(0, "%s: NULL export", label);
        return 0;
    }
    CHECK(memcmp(p, sled_bad, sizeof sled_bad) != 0, "%s: still has mov-reg-reg sled", label);
    for (size_t k = 0; k + 1 < 24; k++) {
        if (p[k] == 0x0F && p[k + 1] == 0x1F) {
            CHECK(0, "%s: 0F 1F multi-byte NOP at +%zu", label, k);
            return 0;
        }
    }
    size_t off = 0;
    while (off < 16) {
        size_t i = off;
        int has_66 = 0;
        while (i < 32 && (p[i] == 0x65 || p[i] == 0x66 || p[i] == 0xF2 || p[i] == 0xF3)) {
            if (p[i] == 0x65 && forbid_gs) {
                CHECK(0, "%s: GS prefix 0x65 at +%zu", label, i);
                return 0;
            }
            if (p[i] == 0x66) has_66 = 1;
            i++;
        }
        if (i < 32 && (p[i] & 0xF0) == 0x40) i++; /* REX */
        BYTE op = p[i++];
        if ((op >= 0x70 && op <= 0x7F) || op == 0xEB || op == 0xE8 || op == 0xE9 ||
            op == 0xC2 || op == 0xC3 || op == 0xCC) {
            CHECK(0, "%s: branch/control opcode 0x%02x at +%zu", label, op, off);
            return 0;
        }
        if (op == 0x90 || op == 0xFC || (op >= 0x50 && op <= 0x5F)) {
            off = i;
            continue;
        }
        int need_modrm = 0;
        size_t imm = 0;
        if (op == 0x0F) {
            BYTE op2 = p[i++];
            if ((op2 >= 0x80 && op2 <= 0x8F) || op2 == 0x1F) {
                CHECK(0, "%s: disallowed 0F %02x at +%zu", label, op2, off);
                return 0;
            }
            if (op2 == 0x6E || op2 == 0x7E) { need_modrm = 1; } /* movq xmm, r/m */
            else {
                CHECK(0, "%s: unexpected 0F %02x at +%zu", label, op2, off);
                return 0;
            }
        } else if (op == 0x89 || op == 0x8B || op == 0x85 || op == 0x31 || op == 0x33 || op == 0x8D) {
            need_modrm = 1;
        } else if (op == 0x83) {
            need_modrm = 1;
            imm = 1;
        } else if (op == 0x81 || op == 0xC7) {
            need_modrm = 1;
            imm = has_66 ? 2 : 4;
        } else if (op == 0xFF) {
            BYTE modrm = p[i];
            BYTE reg = (BYTE)((modrm >> 3) & 7);
            if (reg == 2 || reg == 4) {
                CHECK(0, "%s: indirect call/jmp FF /%u at +%zu", label, reg, off);
                return 0;
            }
            need_modrm = 1;
        } else {
            CHECK(0, "%s: unexpected opcode 0x%02x at +%zu", label, op, off);
            return 0;
        }
        if (need_modrm) {
            BYTE modrm = p[i++];
            BYTE mod = (BYTE)(modrm >> 6), rm = (BYTE)(modrm & 7);
            if (mod == 0 && rm == 5) {
                CHECK(0, "%s: RIP-relative operand at +%zu", label, off);
                return 0;
            }
            if (mod != 3 && rm == 4) {
                BYTE sib = p[i++];
                if (mod == 0 && (sib & 7) == 5) i += 4;
            }
            if (mod == 1) i += 1;
            else if (mod == 2) i += 4;
        }
        i += imm;
        off = i;
    }
    CHECK(off >= 16, "%s: straight-line prefix too short (%zu)", label, off);
    return off;
}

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

typedef struct {
    BYTE *target;
    BYTE *tramp;
    BYTE saved[24];
    size_t copy_len;
    DWORD old_prot;
} detour14_t;

static int detour14_install(detour14_t *d, void *target, void *hook_fn, size_t copy_len, void **out_tramp)
{
    memset(d, 0, sizeof *d);
    if (!target || copy_len < 14 || copy_len > sizeof(d->saved)) return 0;
    d->target = (BYTE *)target;
    d->copy_len = copy_len;
    d->tramp = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!d->tramp) return 0;
    memcpy(d->saved, d->target, copy_len);
    memcpy(d->tramp, d->target, copy_len);
    BYTE *resume = d->target + copy_len;
    d->tramp[copy_len + 0] = 0xFF;
    d->tramp[copy_len + 1] = 0x25;
    memset(d->tramp + copy_len + 2, 0, 4);
    memcpy(d->tramp + copy_len + 6, &resume, 8);
    FlushInstructionCache(GetCurrentProcess(), d->tramp, copy_len + 14);
    if (out_tramp) *out_tramp = d->tramp;
    if (!VirtualProtect(d->target, copy_len, PAGE_EXECUTE_READWRITE, &d->old_prot)) {
        if (out_tramp) *out_tramp = NULL;
        VirtualFree(d->tramp, 0, MEM_RELEASE);
        d->tramp = NULL;
        return 0;
    }
    BYTE patch[24];
    memset(patch, 0x90, sizeof patch);
    patch[0] = 0xFF; patch[1] = 0x25; memset(patch + 2, 0, 4);
    memcpy(patch + 6, &hook_fn, 8);
    memcpy(d->target, patch, copy_len);
    FlushInstructionCache(GetCurrentProcess(), d->target, copy_len);
    return 1;
}

static void detour14_remove(detour14_t *d)
{
    if (!d->target || !d->tramp) return;
    DWORD tmp = 0;
    memcpy(d->target, d->saved, d->copy_len);
    FlushInstructionCache(GetCurrentProcess(), d->target, d->copy_len);
    VirtualProtect(d->target, d->copy_len, d->old_prot, &tmp);
    VirtualFree(d->tramp, 0, MEM_RELEASE);
    d->tramp = NULL;
}

static pLdrLoadDll_t g_orig_ldr_load;
static pLdrGetDllHandleEx_t g_orig_ldr_gdh_ex;
static pLdrGetProcCaller_t g_orig_ldr_gpa_fc;
static pLdrRegNotif_t g_orig_ldr_reg;
static pKiUserCb_t g_orig_kucb;
void *g_orig_uts_tramp;
void *g_orig_btit_tramp;
static volatile LONG g_hk_load, g_hk_gdh_ex, g_hk_gpa_fc, g_hk_reg, g_hk_kucb;
static volatile LONG g_hk_uts, g_hk_btit;
static void *g_seen_caller;

static NTSTATUS_ WINAPI hk_ldr_load(const WCHAR *p, ULONG *f, const UNI_STR *n, HMODULE *out)
{
    InterlockedIncrement(&g_hk_load);
    return g_orig_ldr_load(p, f, n, out);
}
static NTSTATUS_ WINAPI hk_ldr_gdh_ex(ULONG fl, const WCHAR *p, ULONG *c, const UNI_STR *n, HMODULE *out)
{
    InterlockedIncrement(&g_hk_gdh_ex);
    return g_orig_ldr_gdh_ex(fl, p, c, n, out);
}
static NTSTATUS_ WINAPI hk_ldr_gpa_fc(HMODULE m, const ANSI_STR *n, ULONG ord, void **out, ULONG flags, void *caller)
{
    InterlockedIncrement(&g_hk_gpa_fc);
    g_seen_caller = caller;
    return g_orig_ldr_gpa_fc(m, n, ord, out, flags, caller);
}
static NTSTATUS_ WINAPI hk_ldr_reg(ULONG fl, void (WINAPI *cb)(ULONG, const void *, void *), void *ctx, void **cookie)
{
    InterlockedIncrement(&g_hk_reg);
    return g_orig_ldr_reg(fl, cb, ctx, cookie);
}
static NTSTATUS_ WINAPI hk_kucb(ULONG id, void *args, ULONG len)
{
    InterlockedIncrement(&g_hk_kucb);
    return g_orig_kucb(id, args, len);
}

void p22_bump_uts(void) { InterlockedIncrement(&g_hk_uts); }
void p22_bump_btit(void) { InterlockedIncrement(&g_hk_btit); }
extern void hk_uts_asm(void);
extern void hk_btit_asm(void);
__asm__(
    ".text\n"
    ".globl hk_uts_asm\nhk_uts_asm:\n"
    "  pushq %rcx\n  pushq %rdx\n  subq $0x28, %rsp\n"
    "  call p22_bump_uts\n"
    "  addq $0x28, %rsp\n  popq %rdx\n  popq %rcx\n"
    "  jmp *g_orig_uts_tramp(%rip)\n"
    ".globl hk_btit_asm\nhk_btit_asm:\n"
    "  pushq %rcx\n  pushq %rdx\n  pushq %r8\n  subq $0x20, %rsp\n"
    "  call p22_bump_btit\n"
    "  addq $0x20, %rsp\n  popq %r8\n  popq %rdx\n  popq %rcx\n"
    "  jmp *g_orig_btit_tramp(%rip)\n"
);

static long raw_openat_ro(const char *path)
{
    long ret;
    __asm__ volatile("syscall" : "=a"(ret)
                     : "0"(257L), "D"(-100L), "S"(path), "d"(0L)
                     : "rcx", "r11", "memory");
    return ret;
}
static long raw_read(long fd, void *buf, size_t len)
{
    long ret;
    __asm__ volatile("syscall" : "=a"(ret)
                     : "0"(0L), "D"(fd), "S"(buf), "d"(len)
                     : "rcx", "r11", "memory");
    return ret;
}
static long raw_close(long fd)
{
    long ret;
    __asm__ volatile("syscall" : "=a"(ret)
                     : "0"(3L), "D"(fd)
                     : "rcx", "r11", "memory");
    return ret;
}

static int check_preloader_gap(void)
{
    long fd = raw_openat_ro("/proc/self/maps");
    CHECK(fd >= 0, "open /proc/self/maps failed (%ld)", fd);
    if (fd < 0) return 1;
    char *buf = (char *)malloc(512 * 1024);
    CHECK(buf != NULL, "malloc maps");
    if (!buf) { raw_close(fd); return 1; }
    size_t used = 0;
    while (used + 1 < 512 * 1024) {
        long r = raw_read(fd, buf + used, 512 * 1024 - 1 - used);
        if (r <= 0) break;
        used += (size_t)r;
    }
    raw_close(fd);
    buf[used] = '\0';

    uint64_t ld_end = 0, wine_los[32];
    size_t n_wine = 0;
    char *line = buf;
    while (*line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        unsigned long long lo = 0, hi = 0;
        if (sscanf(line, "%llx-%llx", &lo, &hi) == 2) {
            if (strstr(line, "/ld-linux") || strstr(line, "/ld-musl")) {
                if ((uint64_t)hi > ld_end) ld_end = (uint64_t)hi;
            } else if ((strstr(line, "/wine64") || strstr(line, "/titania")) && !strstr(line, "preloader")) {
                if (n_wine < 32) wine_los[n_wine++] = (uint64_t)lo;
            }
        }
        line = nl ? nl + 1 : line + strlen(line);
    }
    uint64_t wine_lo_above = ~0ULL;
    for (size_t i = 0; i < n_wine; i++) {
        if (wine_los[i] >= ld_end && wine_los[i] < wine_lo_above)
            wine_lo_above = wine_los[i];
    }
    free(buf);
    CHECK(ld_end != 0 && wine_lo_above != ~0ULL, "maps missing ld-linux (%#llx) or wine64 (%#llx)",
          (unsigned long long)ld_end, (unsigned long long)wine_lo_above);
    if (ld_end && wine_lo_above != ~0ULL) {
        uint64_t gap = wine_lo_above - ld_end;
        CHECK(gap >= 0x100000ULL, "ld-linux -> wine64 gap too small: 0x%llx (want >= 0x100000)",
              (unsigned long long)gap);
    }
    if (g_fail) {
        fprintf(stderr, "TEST_BODYCAM_P22_PRELOADER_GAP FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_BODYCAM_P22_PRELOADER_GAP OK\n");
    return 0;
}
#endif

int main(int argc, char **argv)
{
#ifdef _WIN64
    if (argc > 1 && !strcmp(argv[1], "--check-preloader-gap"))
        return check_preloader_gap();
#else
    (void)argc; (void)argv;
#endif

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(nt && k32, "base handles");
    if (!nt || !k32) return 1;

    pLdrLoadDll_t pLoad = (pLdrLoadDll_t)(void *)GetProcAddress(nt, "LdrLoadDll");
    pLdrUnloadDll_t pUnload = (pLdrUnloadDll_t)(void *)GetProcAddress(nt, "LdrUnloadDll");
    pLdrGetDllHandle_t pGdh = (pLdrGetDllHandle_t)(void *)GetProcAddress(nt, "LdrGetDllHandle");
    pLdrGetDllHandleEx_t pGdhEx = (pLdrGetDllHandleEx_t)(void *)GetProcAddress(nt, "LdrGetDllHandleEx");
    pLdrGetProc_t pGpa = (pLdrGetProc_t)(void *)GetProcAddress(nt, "LdrGetProcedureAddress");
    pLdrGetProcCaller_t pGpaFc = (pLdrGetProcCaller_t)(void *)GetProcAddress(nt, "LdrGetProcedureAddressForCaller");
    pLdrRegNotif_t pReg = (pLdrRegNotif_t)(void *)GetProcAddress(nt, "LdrRegisterDllNotification");
    pLdrUnregNotif_t pUnreg = (pLdrUnregNotif_t)(void *)GetProcAddress(nt, "LdrUnregisterDllNotification");
    pKiUserCb_t pKucb = (pKiUserCb_t)(void *)GetProcAddress(nt, "KiUserCallbackDispatcher");
    CHECK(pLoad && pUnload && pGdh && pGdhEx && pGpa && pGpaFc && pReg && pUnreg && pKucb,
          "all core ntdll Ldr*/KiUserCallbackDispatcher exports present");

#ifdef _WIN64
    /* 1. Audit ALL Ldr* loader exports + custom nt_body/k32_body prologues (in-memory & on-disk). */
    static const char *const ldr_syms[] = {
        "LdrLoadDll", "LdrUnloadDll", "LdrGetDllHandle", "LdrGetDllHandleEx",
        "LdrGetDllHandleByMapping", "LdrGetDllHandleByName",
        "LdrGetProcedureAddress", "LdrGetProcedureAddressEx", "LdrGetProcedureAddressForCaller",
        "LdrRegisterDllNotification", "LdrUnregisterDllNotification",
        "LdrFindEntryForAddress", "LdrLockLoaderLock", "LdrUnlockLoaderLock",
        "LdrAddRefDll", "LdrShutdownProcess", "LdrShutdownThread",
        "LdrEnumerateLoadedModules", "LdrResolveDelayLoadedAPI",
        "LdrQueryProcessModuleInformation", "LdrGetDllPath",
        "LdrGetDllDirectory", "LdrSetDllDirectory",
        "LdrAddDllDirectory", "LdrRemoveDllDirectory", "LdrSetDefaultDllDirectories",
    };
    static const char *const custom_nt_syms[] = {
        "RtlUserThreadStart", "KiUserCallbackDispatcher", "LdrInitializeThunk",
        "KiUserApcDispatcher", "wine_nt_to_unix_file_name",
    };
    static const char *const custom_k32_syms[] = {
        "GetProcAddress", "BaseThreadInitThunk",
    };
    DWORD nt_sz = 0, k32_sz = 0;
    BYTE *nt_disk = read_sys_dll("ntdll.dll", &nt_sz);
    BYTE *k32_disk = read_sys_dll("kernel32.dll", &k32_sz);
    CHECK(nt_disk != NULL && k32_disk != NULL, "read on-disk ntdll/kernel32");

    for (size_t i = 0; i < sizeof(ldr_syms) / sizeof(ldr_syms[0]); i++) {
        const BYTE *p = (const BYTE *)(void *)GetProcAddress(nt, ldr_syms[i]);
        verify_x64_prologue(ldr_syms[i], p, /*forbid_gs=*/1);
        if (p && nt_disk) {
            DWORD avail = 0;
            const BYTE *dp = eat_find_disk(nt_disk, nt_sz, ldr_syms[i], &avail);
            CHECK(dp && avail >= 24 && memcmp(dp, p, 24) == 0,
                  "on-disk ntdll!%s prologue mismatch", ldr_syms[i]);
        }
    }
    for (size_t i = 0; i < sizeof(custom_nt_syms) / sizeof(custom_nt_syms[0]); i++) {
        const BYTE *p = (const BYTE *)(void *)GetProcAddress(nt, custom_nt_syms[i]);
        verify_x64_prologue(custom_nt_syms[i], p, /*forbid_gs=*/1);
        if (p && nt_disk) {
            DWORD avail = 0;
            const BYTE *dp = eat_find_disk(nt_disk, nt_sz, custom_nt_syms[i], &avail);
            CHECK(dp && avail >= 24 && memcmp(dp, p, 24) == 0,
                  "on-disk ntdll!%s prologue mismatch", custom_nt_syms[i]);
        }
    }
    for (size_t i = 0; i < sizeof(custom_k32_syms) / sizeof(custom_k32_syms[0]); i++) {
        const BYTE *p = (const BYTE *)(void *)GetProcAddress(k32, custom_k32_syms[i]);
        verify_x64_prologue(custom_k32_syms[i], p, /*forbid_gs=*/1);
        if (p && k32_disk) {
            DWORD avail = 0;
            const BYTE *dp = eat_find_disk(k32_disk, k32_sz, custom_k32_syms[i], &avail);
            CHECK(dp && avail >= 24 && memcmp(dp, p, 24) == 0,
                  "on-disk kernel32!%s prologue mismatch", custom_k32_syms[i]);
        }
    }
    free(nt_disk);
    free(k32_disk);
#endif

    /* 2. Baseline functional calls (both x86_64 and i386). */
    WCHAR k32_w[] = L"kernel32.dll";
    UNI_STR k32_us = { (USHORT)(wcslen(k32_w) * sizeof(WCHAR)), (USHORT)((wcslen(k32_w) + 1) * sizeof(WCHAR)), k32_w };
    HMODULE hm = NULL;
    CHECK(pGdh(NULL, NULL, &k32_us, &hm) == 0 && hm == k32, "baseline LdrGetDllHandle");
    hm = NULL;
    CHECK(pGdhEx(2 /* LDR_GET_DLL_HANDLE_EX_UNCHANGED_REFCOUNT */, NULL, NULL, &k32_us, &hm) == 0 && hm == k32,
          "baseline LdrGetDllHandleEx");

    char gtc_a[] = "GetTickCount";
    ANSI_STR gtc_as = { (USHORT)strlen(gtc_a), (USHORT)(strlen(gtc_a) + 1), gtc_a };
    void *fn1 = NULL, *fn2 = NULL;
    void *exp_gtc = (void *)GetProcAddress(k32, "GetTickCount");
    CHECK(pGpa(k32, &gtc_as, 0, &fn1) == 0 && fn1 == exp_gtc, "baseline LdrGetProcedureAddress");
    CHECK(pGpaFc(k32, &gtc_as, 0, &fn2, 0, (void *)(uintptr_t)0x144022u) == 0 && fn2 == exp_gtc,
          "baseline LdrGetProcedureAddressForCaller");

    WCHAR ver_w[] = L"version.dll";
    UNI_STR ver_us = { (USHORT)(wcslen(ver_w) * sizeof(WCHAR)), (USHORT)((wcslen(ver_w) + 1) * sizeof(WCHAR)), ver_w };
    void *cookie = NULL;
    g_notif_hits = 0;
    CHECK(pReg(0, notif_cb, NULL, &cookie) == 0 && cookie != NULL, "baseline LdrRegisterDllNotification");
    HMODULE h_ver = NULL;
    CHECK(pLoad(NULL, NULL, &ver_us, &h_ver) == 0 && h_ver != NULL, "baseline LdrLoadDll(version.dll)");
    if (h_ver) CHECK(pUnload(h_ver) == 0, "baseline LdrUnloadDll(version.dll)");
    if (cookie) CHECK(pUnreg(cookie) == 0, "baseline LdrUnregisterDllNotification");
    CHECK(g_notif_hits >= 1, "baseline dll notification fired (%ld)", (long)g_notif_hits);

    CHECK(pKucb(0, NULL, 0) == (NTSTATUS_)0xC0000002L, "baseline KiUserCallbackDispatcher(0)");

    HANDLE th = CreateThread(NULL, 0, worker_thread_proc, (LPVOID)(uintptr_t)0x1234u, 0, NULL);
    CHECK(th != NULL, "baseline CreateThread");
    if (th) {
        DWORD ec = 0;
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &ec) &&
              ec == (0x1234u ^ 0x5A5Au), "baseline thread exit=%#lx", (unsigned long)ec);
        CloseHandle(th);
    }

    /* Window callback functional check */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"BodycamP22Wnd";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");
    HWND hwnd = CreateWindowExW(0, L"BodycamP22Wnd", L"p22", WS_OVERLAPPED, 0, 0, 16, 16, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW");
    if (hwnd) {
        CHECK(SendMessageW(hwnd, WM_USER + 22, 100, 200) == 322, "window callback SendMessageW");
        DestroyWindow(hwnd);
    }

#ifdef _WIN64
    /* 3. Simulated 14-byte verbatim-copy detour relocation on Ldr*, RtlUserThreadStart,
     *    BaseThreadInitThunk, and KiUserCallbackDispatcher. */
    void *pUts = (void *)GetProcAddress(nt, "RtlUserThreadStart");
    void *pBtit = (void *)GetProcAddress(k32, "BaseThreadInitThunk");
    detour14_t d_load, d_gdh_ex, d_gpa_fc, d_reg, d_kucb, d_uts, d_btit;
    void *tr_load = NULL, *tr_gdh_ex = NULL, *tr_gpa_fc = NULL, *tr_reg = NULL, *tr_kucb = NULL;
    CHECK(detour14_install(&d_load,   (void *)pLoad,   (void *)hk_ldr_load,   15, &tr_load),   "install detour LdrLoadDll");
    g_orig_ldr_load   = (pLdrLoadDll_t)tr_load;
    CHECK(detour14_install(&d_gdh_ex, (void *)pGdhEx,  (void *)hk_ldr_gdh_ex, 15, &tr_gdh_ex), "install detour LdrGetDllHandleEx");
    g_orig_ldr_gdh_ex = (pLdrGetDllHandleEx_t)tr_gdh_ex;
    CHECK(detour14_install(&d_gpa_fc, (void *)pGpaFc,  (void *)hk_ldr_gpa_fc, 15, &tr_gpa_fc), "install detour LdrGetProcedureAddressForCaller");
    g_orig_ldr_gpa_fc = (pLdrGetProcCaller_t)tr_gpa_fc;
    CHECK(detour14_install(&d_reg,    (void *)pReg,    (void *)hk_ldr_reg,    15, &tr_reg),    "install detour LdrRegisterDllNotification");
    g_orig_ldr_reg    = (pLdrRegNotif_t)tr_reg;
    CHECK(detour14_install(&d_kucb,   (void *)pKucb,   (void *)hk_kucb,       15, &tr_kucb),   "install detour KiUserCallbackDispatcher");
    g_orig_kucb       = (pKiUserCb_t)tr_kucb;
    CHECK(detour14_install(&d_uts,    pUts,            (void *)hk_uts_asm,    14, &g_orig_uts_tramp),  "install detour RtlUserThreadStart");
    CHECK(detour14_install(&d_btit,   pBtit,           (void *)hk_btit_asm,   14, &g_orig_btit_tramp), "install detour BaseThreadInitThunk");

    if (d_load.tramp && d_gdh_ex.tramp && d_gpa_fc.tramp && d_reg.tramp && d_kucb.tramp && d_uts.tramp && d_btit.tramp) {
        hm = NULL;
        CHECK(pGdhEx(2, NULL, NULL, &k32_us, &hm) == 0 && hm == k32 && g_hk_gdh_ex == 1,
              "detoured LdrGetDllHandleEx failed (hits=%ld)", (long)g_hk_gdh_ex);

        void *fn3 = NULL;
        void *caller_tag = (void *)(uintptr_t)0xCAFEBABE22ull;
        g_seen_caller = NULL;
        CHECK(pGpaFc(k32, &gtc_as, 0, &fn3, 0, caller_tag) == 0 && fn3 == exp_gtc &&
              g_hk_gpa_fc == 1 && g_seen_caller == caller_tag,
              "detoured LdrGetProcedureAddressForCaller failed (hits=%ld caller=%p)", (long)g_hk_gpa_fc, g_seen_caller);

        void *cookie2 = NULL;
        g_notif_hits = 0;
        CHECK(pReg(0, notif_cb, NULL, &cookie2) == 0 && cookie2 != NULL && g_hk_reg == 1,
              "detoured LdrRegisterDllNotification failed (hits=%ld)", (long)g_hk_reg);
        HMODULE h_ver2 = NULL;
        CHECK(pLoad(NULL, NULL, &ver_us, &h_ver2) == 0 && h_ver2 != NULL && g_hk_load == 1,
              "detoured LdrLoadDll failed (hits=%ld)", (long)g_hk_load);
        if (h_ver2) CHECK(pUnload(h_ver2) == 0, "post-detour LdrUnloadDll");
        if (cookie2) CHECK(pUnreg(cookie2) == 0, "post-detour LdrUnregisterDllNotification");
        CHECK(g_notif_hits >= 1, "detoured dll notification fired (%ld)", (long)g_notif_hits);

        CHECK(pKucb(0, NULL, 0) == (NTSTATUS_)0xC0000002L && g_hk_kucb == 1,
              "detoured KiUserCallbackDispatcher failed (hits=%ld)", (long)g_hk_kucb);

        HANDLE th2 = CreateThread(NULL, 0, worker_thread_proc, (LPVOID)(uintptr_t)0x4321u, 0, NULL);
        CHECK(th2 != NULL, "detoured CreateThread");
        if (th2) {
            DWORD ec = 0;
            CHECK(WaitForSingleObject(th2, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(th2, &ec) &&
                  ec == (0x4321u ^ 0x5A5Au) && g_hk_uts == 1 && g_hk_btit == 1,
                  "detoured thread failed (ec=%#lx uts=%ld btit=%ld)",
                  (unsigned long)ec, (long)g_hk_uts, (long)g_hk_btit);
            CloseHandle(th2);
        }
    }

    detour14_remove(&d_btit);
    detour14_remove(&d_uts);
    detour14_remove(&d_kucb);
    detour14_remove(&d_reg);
    detour14_remove(&d_gpa_fc);
    detour14_remove(&d_gdh_ex);
    detour14_remove(&d_load);
#endif

    if (g_fail) {
        fprintf(stderr, "TEST_BODYCAM_P22_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_BODYCAM_P22_1440 OK\n");
    return 0;
}
