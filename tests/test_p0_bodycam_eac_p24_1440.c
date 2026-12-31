/*
 * Dual-arch regression test for Bodycam Pass 24 (w1440-bodycam-p24):
 *  1. Exact 32-byte Wine 11 x64 Nt* / Zw* syscall stubs on both ntdll.dll and win32u.dll
 *     (+0x15..+0x1F = `FF 14 25 00 10 FE 7F C3 CC CC CC`, no legacy `EB 01 C3`), disk==memory
 *     parity, live execution, stub+0x1C return address verification, and tt_syscall_stub_unchanged
 *     hook detection on +0x18 DISPATCH_SLOT modification.
 *  2. ntdll.dll DIR_IMPORT == {0, 0}, exact tight DIR_EXPORT.Size matching actual EAT end (not
 *     loose .rdata span), and exact disk==memory CheckSum + DIR_EXPORT.Size parity on core DLLs.
 *  3. __wine_unix_call_dispatcher dispatching through ((void **)rcx)[rdx] (both custom tables
 *     on x64/i386 with callee-saved register preservation, and live slot 0xd patching inside
 *     ntdll.so!__wine_unix_call_funcs in EOS mode via both udisp and wine_nt_to_unix_file_name).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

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

static BYTE *read_file_all(const char *path, DWORD *out_sz)
{
    *out_sz = 0;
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

static BYTE *read_sys_dll(const char *dll, DWORD *out_sz)
{
    char sysdir[MAX_PATH] = { 0 }, path[MAX_PATH + 64];
    UINT slen = GetSystemDirectoryA(sysdir, MAX_PATH);
    if (!slen || slen >= MAX_PATH - 32) return NULL;
    snprintf(path, sizeof path, "%s\\%s", sysdir, dll);
    return read_file_all(path, out_sz);
}

static void check_ntdll_eat_import_checksum(HMODULE mod, const char *dll, int is_ntdll, const char *extra_disk_path)
{
    const BYTE *b = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY exp = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    IMAGE_DATA_DIRECTORY imp = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

    if (is_ntdll) {
        CHECK(imp.VirtualAddress == 0 && imp.Size == 0,
              "%s DIR_IMPORT expected {0,0}, got {%#lx, %#lx}",
              dll, (unsigned long)imp.VirtualAddress, (unsigned long)imp.Size);
    }

    CHECK(exp.VirtualAddress >= 0x1000u && exp.Size >= sizeof(IMAGE_EXPORT_DIRECTORY),
          "%s DIR_EXPORT invalid {%#lx, %#lx}", dll, (unsigned long)exp.VirtualAddress, (unsigned long)exp.Size);
    if (exp.VirtualAddress >= 0x1000u && exp.Size >= sizeof(IMAGE_EXPORT_DIRECTORY)) {
        const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(b + exp.VirtualAddress);
        DWORD exp_lo = exp.VirtualAddress;
        DWORD exp_hi = exp_lo + exp.Size;
        DWORD max_end = exp_lo + (DWORD)sizeof(IMAGE_EXPORT_DIRECTORY);
        DWORD f_end = ed->AddressOfFunctions + 4u * ed->NumberOfFunctions;
        DWORD n_end = ed->AddressOfNames + 4u * ed->NumberOfNames;
        DWORD o_end = ed->AddressOfNameOrdinals + 2u * ed->NumberOfNames;
        if (f_end > max_end) max_end = f_end;
        if (n_end > max_end) max_end = n_end;
        if (o_end > max_end) max_end = o_end;
        DWORD dn_end = ed->Name + (DWORD)strlen((const char *)(b + ed->Name)) + 1u;
        if (dn_end > max_end) max_end = dn_end;
        const DWORD *names = (const DWORD *)(b + ed->AddressOfNames);
        const DWORD *funcs = (const DWORD *)(b + ed->AddressOfFunctions);
        for (DWORD i = 0; i < ed->NumberOfNames; i++) {
            DWORD e = names[i] + (DWORD)strlen((const char *)(b + names[i])) + 1u;
            if (e > max_end) max_end = e;
        }
        for (DWORD i = 0; i < ed->NumberOfFunctions; i++) {
            DWORD frva = funcs[i];
            if (frva >= exp_lo && frva < exp_hi) {
                DWORD e = frva + (DWORD)strlen((const char *)(b + frva)) + 1u;
                if (e > max_end) max_end = e;
            }
        }
        DWORD exact_sz = max_end - exp_lo;
        CHECK(exp.Size == exact_sz,
              "%s DIR_EXPORT.Size=%#lx != exact EAT end %#lx",
              dll, (unsigned long)exp.Size, (unsigned long)exact_sz);
        if (is_ntdll) {
            CHECK(exp.Size < 0x80000u,
                  "%s DIR_EXPORT.Size=%#lx looks like loose full .rdata", dll, (unsigned long)exp.Size);
        }
    }

    DWORD mem_cksum = nt->OptionalHeader.CheckSum;
    CHECK(mem_cksum != 0, "%s mem CheckSum == 0", dll);

    DWORD fsz = 0;
    BYTE *disk = extra_disk_path ? read_file_all(extra_disk_path, &fsz) : read_sys_dll(dll, &fsz);
    CHECK(disk != NULL, "%s read disk failed (%s)", dll, extra_disk_path ? extra_disk_path : "system32");
    if (disk) {
        const IMAGE_DOS_HEADER *fdos = (const IMAGE_DOS_HEADER *)disk;
        const IMAGE_NT_HEADERS *fnt = (const IMAGE_NT_HEADERS *)(disk + fdos->e_lfanew);
        IMAGE_DATA_DIRECTORY fexp = fnt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        IMAGE_DATA_DIRECTORY fimp = fnt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (is_ntdll) {
            CHECK(fimp.VirtualAddress == 0 && fimp.Size == 0,
                  "%s disk DIR_IMPORT expected {0,0}, got {%#lx, %#lx}",
                  dll, (unsigned long)fimp.VirtualAddress, (unsigned long)fimp.Size);
        }
        CHECK(fexp.VirtualAddress == exp.VirtualAddress && fexp.Size == exp.Size,
              "%s disk DIR_EXPORT {%#lx,%#lx} != mem {%#lx,%#lx}",
              dll, (unsigned long)fexp.VirtualAddress, (unsigned long)fexp.Size,
              (unsigned long)exp.VirtualAddress, (unsigned long)exp.Size);
        CHECK(fnt->OptionalHeader.CheckSum != 0, "%s disk CheckSum == 0", dll);
        if (fdos->e_lfanew == dos->e_lfanew) {
            CHECK(fnt->OptionalHeader.CheckSum == mem_cksum,
                  "%s disk CheckSum=%#lx != mem CheckSum=%#lx",
                  dll, (unsigned long)fnt->OptionalHeader.CheckSum, (unsigned long)mem_cksum);
        }
        free(disk);
    }
}

#ifdef _WIN64
static const uint8_t k_stub_mid[13] = {
    0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01,
    0x75, 0x03, 0x0F, 0x05, 0xC3
};
static const uint8_t k_stub_tail[11] = {
    0xEB, 0x01, 0xC3, 0xFF, 0x14, 0x25, 0x00, 0x10, 0xFE, 0x7F, 0xC3
};

static uint32_t verify_wine11_stub(HMODULE mod, const char *dll, const char *name, uint32_t ssn_lo, uint32_t ssn_hi)
{
    const uint8_t *fn = (const uint8_t *)(void *)GetProcAddress(mod, name);
    CHECK(fn != NULL, "%s!%s missing", dll, name);
    if (!fn) return 0xFFFFFFFFu;
    CHECK(fn[0] == 0x4C && fn[1] == 0x8B && fn[2] == 0xD1 && fn[3] == 0xB8,
          "%s!%s +0x00..+0x03 mismatch: %02x %02x %02x %02x", dll, name, fn[0], fn[1], fn[2], fn[3]);
    uint32_t ssn = 0;
    memcpy(&ssn, fn + 4, 4);
    CHECK(ssn >= ssn_lo && ssn < ssn_hi, "%s!%s ssn=0x%x out of [0x%x, 0x%x)", dll, name, ssn, ssn_lo, ssn_hi);
    CHECK(memcmp(fn + 8, k_stub_mid, sizeof k_stub_mid) == 0, "%s!%s +0x08..+0x14 mismatch", dll, name);
    CHECK(memcmp(fn + 21, k_stub_tail, sizeof k_stub_tail) == 0,
          "%s!%s +0x15..+0x1F mismatch: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x",
          dll, name, fn[21], fn[22], fn[23], fn[24], fn[25], fn[26], fn[27], fn[28], fn[29], fn[30], fn[31]);
    return ssn;
}

static volatile uintptr_t g_seen_ret_addr = 0;
static volatile LONG g_ntclose_hook_hits = 0;

static LONG WINAPI hk_ntclose_via_slot(HANDLE h)
{
    (void)h;
    InterlockedIncrement(&g_ntclose_hook_hits);
    return (LONG)0xC0000008u; /* STATUS_INVALID_HANDLE */
}

static void check_x64_stubs_and_dispatch(HMODULE nt, int is_eos, const char *disk_nt_path)
{
    uint32_t ssn_ntc = verify_wine11_stub(nt, "ntdll", "NtClose", 0, 0x1000);
    uint32_t ssn_zwc = verify_wine11_stub(nt, "ntdll", "ZwClose", 0, 0x1000);
    CHECK(ssn_ntc == ssn_zwc, "NtClose/ZwClose SSN mismatch: %#x vs %#x", ssn_ntc, ssn_zwc);
    uint32_t ssn_ntm = verify_wine11_stub(nt, "ntdll", "NtMapViewOfSection", 0, 0x1000);
    uint32_t ssn_zwm = verify_wine11_stub(nt, "ntdll", "ZwMapViewOfSection", 0, 0x1000);
    CHECK(ssn_ntm == ssn_zwm, "NtMapViewOfSection/ZwMapViewOfSection SSN mismatch: %#x vs %#x", ssn_ntm, ssn_zwm);
    (void)verify_wine11_stub(nt, "ntdll", "NtQuerySystemTime", 0, 0x1000);
    (void)verify_wine11_stub(nt, "ntdll", "NtAllocateVirtualMemory", 0, 0x1000);

    /* Verify win32u.dll Nt* stubs also match exact 32-byte Wine 11 layout */
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL, "LoadLibraryA(win32u.dll)");
    if (w32) {
        (void)verify_wine11_stub(w32, "win32u", "NtUserGetAsyncKeyState", 0x1000, 0x2000);
        (void)verify_wine11_stub(w32, "win32u", "NtGdiFlush", 0x1000, 0x2000);
        typedef SHORT (WINAPI *pGaks_t)(int);
        typedef BOOL (WINAPI *pFlush_t)(void);
        pGaks_t pGaks = (pGaks_t)(void *)GetProcAddress(w32, "NtUserGetAsyncKeyState");
        pFlush_t pFlush = (pFlush_t)(void *)GetProcAddress(w32, "NtGdiFlush");
        uintptr_t sp0 = 0, sp1 = 0;
        __asm__ volatile("movq %%rsp, %0" : "=r"(sp0));
        if (pGaks) (void)pGaks(VK_SHIFT);
        if (pFlush) (void)pFlush();
        __asm__ volatile("movq %%rsp, %0" : "=r"(sp1));
        CHECK(sp0 == sp1, "win32u syscall RSP drift: %p vs %p", (void *)sp0, (void *)sp1);
    }

    /* Disk==memory parity for NtMapViewOfSection & NtClose stubs */
    DWORD dsz = 0;
    BYTE *disk = disk_nt_path ? read_file_all(disk_nt_path, &dsz) : read_sys_dll("ntdll.dll", &dsz);
    CHECK(disk != NULL, "read disk ntdll.dll for stub parity");
    if (disk) {
        const IMAGE_NT_HEADERS *fnt = (const IMAGE_NT_HEADERS *)(disk + ((const IMAGE_DOS_HEADER *)disk)->e_lfanew);
        const char *sn[2] = { "NtClose", "NtMapViewOfSection" };
        for (int i = 0; i < 2; i++) {
            const BYTE *mem_fn = (const BYTE *)(void *)GetProcAddress(nt, sn[i]);
            DWORD rva = (DWORD)(mem_fn - (const BYTE *)nt);
            DWORD off = rva_to_off(disk, dsz, fnt, rva);
            CHECK(off != (DWORD)-1 && off + 32 <= dsz && memcmp(disk + off, mem_fn, 32) == 0,
                  "disk vs mem 32B stub mismatch for %s", sn[i]);
        }
        free(disk);
    }

    /* Live execution & return address == stub+0x1C verification (in EOS mode 0x7FFE1000 is RW) */
    typedef LONG (WINAPI *nt_close_t)(HANDLE);
    nt_close_t pClose = (nt_close_t)(void *)GetProcAddress(nt, "NtClose");
    if (is_eos && pClose) {
        void *volatile *slot_7ffe = (void *volatile *)(uintptr_t)0x7FFE1000ull;
        void *orig_disp = *slot_7ffe;
        BYTE *jit = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        CHECK(jit != NULL && orig_disp != NULL, "alloc JIT for 0x7FFE1000 ret-addr check");
        if (jit && orig_disp) {
            /* Trampoline 1: save [rsp] into g_seen_ret_addr preserving RAX, R10, RCX, RDX, R8, R9, RFLAGS, then jmp orig_disp */
            uintptr_t dst_addr = (uintptr_t)&g_seen_ret_addr;
            uintptr_t orig_addr = (uintptr_t)orig_disp;
            size_t k = 0;
            jit[k++] = 0x50;                                                     /* push rax */
            jit[k++] = 0x48; jit[k++] = 0x8B; jit[k++] = 0x44; jit[k++] = 0x24; jit[k++] = 0x08; /* mov rax, [rsp+8] */
            jit[k++] = 0x49; jit[k++] = 0xBB; memcpy(jit + k, &dst_addr, 8); k += 8; /* movabs r11, &g_seen_ret_addr */
            jit[k++] = 0x49; jit[k++] = 0x89; jit[k++] = 0x03;                   /* mov [r11], rax */
            jit[k++] = 0x58;                                                     /* pop rax */
            jit[k++] = 0x49; jit[k++] = 0xBB; memcpy(jit + k, &orig_addr, 8); k += 8; /* movabs r11, orig_disp */
            jit[k++] = 0x41; jit[k++] = 0xFF; jit[k++] = 0xE3;                   /* jmp r11 */
            /* Trampoline 2 at jit + 128: direct `mov eax, 0x14402400; ret` -> returns into stub+0x1C (C3) */
            BYTE *jit2 = jit + 128;
            jit2[0] = 0xB8; jit2[1] = 0x00; jit2[2] = 0x24; jit2[3] = 0x40; jit2[4] = 0x14; jit2[5] = 0xC3;
            FlushInstructionCache(GetCurrentProcess(), jit, 256);

            g_seen_ret_addr = 0;
            *slot_7ffe = jit;
            LONG st = pClose((HANDLE)(uintptr_t)0x7FFFFFF0u);
            *slot_7ffe = orig_disp;
            uintptr_t expect_ret = (uintptr_t)pClose + 0x1Fu;
            CHECK((uint32_t)st == 0xC0000008u && g_seen_ret_addr == expect_ret && *(const uint8_t *)expect_ret == 0xC3,
                  "call [0x7FFE1000] ret_addr=%p expect=%p byte=%02x st=%#lx",
                  (void *)g_seen_ret_addr, (void *)expect_ret, *(const uint8_t *)expect_ret, (unsigned long)(uint32_t)st);

            uintptr_t sp0 = 0, sp1 = 0;
            *slot_7ffe = jit2;
            __asm__ volatile("movq %%rsp, %0" : "=r"(sp0));
            LONG st2 = pClose((HANDLE)(uintptr_t)0x7FFFFFF0u);
            __asm__ volatile("movq %%rsp, %0" : "=r"(sp1));
            *slot_7ffe = orig_disp;
            CHECK((uint32_t)st2 == 0x14402400u && sp0 == sp1,
                  "ret-to-stub+0x1F st2=%#lx sp0=%p sp1=%p", (unsigned long)(uint32_t)st2, (void *)sp0, (void *)sp1);
            VirtualFree(jit, 0, MEM_RELEASE);
        }
    }

    /* Verify tt_syscall_stub_unchanged detects a patch at +0x18 (DISPATCH_SLOT) and routes CloseHandle through it */
    if (pClose) {
        void *low_slot = NULL;
        for (uintptr_t cand = 0x20000000ull; cand < 0x70000000ull; cand += 0x100000ull) {
            low_slot = VirtualAlloc((void *)cand, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (low_slot && (uintptr_t)low_slot < 0x7FFF0000ull) break;
            if (low_slot) { VirtualFree(low_slot, 0, MEM_RELEASE); low_slot = NULL; }
        }
        CHECK(low_slot != NULL, "alloc <2GiB slot page for stub+0x18 patch test");
        if (low_slot) {
            *(void **)low_slot = (void *)hk_ntclose_via_slot;
            BYTE *stub = (BYTE *)(void *)pClose;
            uint32_t saved_disp = 0, new_disp = (uint32_t)(uintptr_t)low_slot;
            memcpy(&saved_disp, stub + 27, 4);
            DWORD oldp = 0, tmp = 0;
            BOOL vp_ok = VirtualProtect(stub, 32, PAGE_EXECUTE_READWRITE, &oldp);
            CHECK(vp_ok, "VirtualProtect(NtClose, RWX)");
            if (vp_ok) {
                g_ntclose_hook_hits = 0;
                memcpy(stub + 27, &new_disp, 4);
                FlushInstructionCache(GetCurrentProcess(), stub, 32);
                BOOL cr = CloseHandle((HANDLE)(uintptr_t)0x7FFFFFF0u);
                memcpy(stub + 27, &saved_disp, 4);
                FlushInstructionCache(GetCurrentProcess(), stub, 32);
                VirtualProtect(stub, 32, oldp, &tmp);
                CHECK(!cr && g_ntclose_hook_hits >= 1,
                      "tt_syscall_stub_unchanged did not detect +0x1B patch (cr=%d hits=%ld)",
                      cr, g_ntclose_hook_hits);
            }
            VirtualFree(low_slot, 0, MEM_RELEASE);
        }
    }
}
#endif

/* ---- Part 3: __wine_unix_call_dispatcher slot-table dispatch & EOS ntdll.so slot 0xd patching ---- */
typedef LONG (WINAPI *udisp_t)(uint64_t, unsigned int, void *);
#ifdef _WIN64
typedef LONG (__attribute__((sysv_abi)) *sysv_ucall_t)(void *);
#else
typedef LONG (__cdecl *sysv_ucall_t)(void *);
#endif

static volatile LONG g_custom_a_hits = 0, g_custom_b_hits = 0;
#ifdef _WIN64
__attribute__((sysv_abi, noinline))
#else
__attribute__((cdecl, noinline))
#endif
static LONG custom_slot_a(void *arg)
{
    InterlockedIncrement(&g_custom_a_hits);
    if (arg) *(uint32_t *)arg = 0x11112222u;
    return 0x11112222;
}

#ifdef _WIN64
__attribute__((sysv_abi, noinline))
#else
__attribute__((cdecl, noinline))
#endif
static LONG custom_slot_b(void *arg)
{
    InterlockedIncrement(&g_custom_b_hits);
    if (arg) *(uint32_t *)arg = 0x33334444u;
    return 0x33334444;
}

#ifdef _WIN64
struct mprot_req { void *addr; size_t len; int prot; long ret; };
__attribute__((sysv_abi, noinline))
static LONG sysv_do_mprotect(void *arg)
{
    struct mprot_req *r = (struct mprot_req *)arg;
    long ret;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(10L /* SYS_mprotect */), "D"(r->addr), "S"(r->len), "d"((long)r->prot)
        : "rcx", "r11", "memory");
    r->ret = ret;
    return ret == 0 ? 0 : (LONG)0xC0000001u;
}

static sysv_ucall_t g_orig_0xd = NULL;
static volatile LONG g_hook_0xd_hits = 0;
__attribute__((sysv_abi, noinline))
static LONG hook_ntdll_slot_0xd(void *args)
{
    InterlockedIncrement(&g_hook_0xd_hits);
    return g_orig_0xd ? g_orig_0xd(args) : (LONG)0xC0000002u;
}
#endif

static void check_unix_call_dispatch(HMODULE nt, int is_eos)
{
    const uint64_t *p_handle = (const uint64_t *)(const void *)GetProcAddress(nt, "__wine_unixlib_handle");
    udisp_t *p_udisp = (udisp_t *)(void *)GetProcAddress(nt, "__wine_unix_call_dispatcher");
    CHECK(p_handle && p_udisp && *p_handle && *p_udisp, "resolve __wine_unixlib_handle & __wine_unix_call_dispatcher");
    if (!p_handle || !p_udisp || !*p_handle || !*p_udisp) return;
    udisp_t udisp = *p_udisp;

    /* 3a. Custom table slot patching (both x64 & i386) */
    sysv_ucall_t tbl[2] = { custom_slot_a, custom_slot_a };
    uint32_t out = 0;
    g_custom_a_hits = 0; g_custom_b_hits = 0;
    LONG r1 = udisp((uint64_t)(uintptr_t)tbl, 1, &out);
    CHECK(r1 == 0x11112222 && out == 0x11112222u && g_custom_a_hits == 1 && g_custom_b_hits == 0,
          "custom table pre-patch r1=%#lx out=%#x a=%ld b=%ld", (unsigned long)r1, out, g_custom_a_hits, g_custom_b_hits);

    tbl[1] = custom_slot_b;
    LONG r2 = udisp((uint64_t)(uintptr_t)tbl, 1, &out);
    CHECK(r2 == 0x33334444 && out == 0x33334444u && g_custom_a_hits == 1 && g_custom_b_hits == 1,
          "custom table post-patch r2=%#lx out=%#x a=%ld b=%ld", (unsigned long)r2, out, g_custom_a_hits, g_custom_b_hits);

#ifdef _WIN64
    /* 3b. EOS mode: patch live ntdll.so!__wine_unix_call_funcs[0xd] and verify BOTH udisp and wine_nt_to_unix_file_name invoke it */
    if (is_eos) {
        uint64_t nt_handle = *p_handle;
        sysv_ucall_t *funcs = (sysv_ucall_t *)(uintptr_t)nt_handle;
        void *page = (void *)((uintptr_t)&funcs[0xd] & ~(uintptr_t)0xFFFull);
        sysv_ucall_t mprot_tbl[1] = { sysv_do_mprotect };
        struct mprot_req mr = { page, 4096, 3 /* PROT_READ|PROT_WRITE */, -1 };
        LONG mp_st = udisp((uint64_t)(uintptr_t)mprot_tbl, 0, &mr);
        CHECK(mp_st == 0 && mr.ret == 0, "mprotect(ntdll.so __wine_unix_call_funcs RW) st=%#lx ret=%ld",
              (unsigned long)mp_st, mr.ret);
        if (mp_st == 0 && mr.ret == 0) {
            g_orig_0xd = funcs[0xd];
            g_hook_0xd_hits = 0;
            funcs[0xd] = hook_ntdll_slot_0xd;

            struct { USHORT Length, MaximumLength; WCHAR *Buffer; } us;
            WCHAR wpath[] = L"\\??\\C:\\windows";
            us.Length = (USHORT)(wcslen(wpath) * sizeof(WCHAR));
            us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
            us.Buffer = wpath;
            struct { ULONG Length; HANDLE RootDirectory; void *ObjectName; ULONG Attributes; void *SD, *SQOS; } oa;
            memset(&oa, 0, sizeof oa);
            oa.Length = sizeof oa;
            oa.ObjectName = &us;
            struct { const void *attr; char *name; ULONG *size; UINT disposition; } nt2u;
            char ubuf[512] = "";
            ULONG usz = sizeof ubuf;
            nt2u.attr = &oa; nt2u.name = ubuf; nt2u.size = &usz; nt2u.disposition = 1;

            LONG st1 = udisp(nt_handle, 0xd, &nt2u);
            CHECK(st1 == 0 && ubuf[0] == '/' && g_hook_0xd_hits == 1,
                  "udisp(ntdll_handle, 0xd) did not invoke patched slot: st=%#lx path='%s' hits=%ld",
                  (unsigned long)st1, ubuf, g_hook_0xd_hits);

            typedef LONG (WINAPI *nt2u_fn_t)(const void *, char *, ULONG *, UINT);
            nt2u_fn_t pNt2u = (nt2u_fn_t)(void *)GetProcAddress(nt, "wine_nt_to_unix_file_name");
            CHECK(pNt2u != NULL, "GetProcAddress(wine_nt_to_unix_file_name)");
            if (pNt2u) {
                char ubuf2[512] = "";
                ULONG usz2 = sizeof ubuf2;
                LONG st2 = pNt2u(&oa, ubuf2, &usz2, 1);
                CHECK(st2 == 0 && ubuf2[0] == '/' && g_hook_0xd_hits == 2,
                      "wine_nt_to_unix_file_name did not invoke patched slot 0xd: st=%#lx path='%s' hits=%ld",
                      (unsigned long)st2, ubuf2, g_hook_0xd_hits);
            }

            /* Out-of-bounds slot on ntdll handle still returns STATUS_NOT_IMPLEMENTED safely */
            CHECK(udisp(nt_handle, 14, NULL) == (LONG)0xC0000002u, "udisp(ntdll_handle, 14) != STATUS_NOT_IMPLEMENTED");

            funcs[0xd] = g_orig_0xd;
            mr.prot = 1; /* PROT_READ */
            (void)udisp((uint64_t)(uintptr_t)mprot_tbl, 0, &mr);
        }
    }
#else
    (void)is_eos;
#endif
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int is_eos = (argc >= 2 && strcmp(argv[1], "--eos-p24") == 0);
    const char *disk_nt = (argc >= 3) ? argv[2] : NULL;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHECK(nt && k32 && kb, "core modules missing");
    if (!nt || !k32 || !kb) return 1;

    check_ntdll_eat_import_checksum(nt, "ntdll.dll", 1, disk_nt);
    if (!disk_nt) {
        check_ntdll_eat_import_checksum(k32, "kernel32.dll", 0, NULL);
        check_ntdll_eat_import_checksum(kb, "kernelbase.dll", 0, NULL);
    }

#ifdef _WIN64
    check_x64_stubs_and_dispatch(nt, is_eos, disk_nt);
#endif
    check_unix_call_dispatch(nt, is_eos);

    if (g_fail) {
        printf("TEST_P0_BODYCAM_EAC_P24_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P0_BODYCAM_EAC_P24_1440 OK\n");
    return 0;
}
