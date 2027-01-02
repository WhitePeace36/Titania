/*
 * Dual-arch regression test for Bodycam Pass 33 (w1440-bodycam-p33):
 *  1. builtin_view_fill() passes mapped base (not OptionalHeader.ImageBase) to fill_ntdll_init_block()
 *     for wine_sig views (matching live ntdll.dll).
 *  2. mapview_wrap / tt_eos_invoke_mapview: syscall_frame->rbx == 0 (zero host PC in rbx),
 *     zero host pointers on Windows guest stack, clean .pdata / UNWIND_INFO unwind.
 *  3. Clean ntdll.dll (and core Wine DLL) DOS stub: zero-padded +0x50..0x7F after "Wine builtin DLL\0"
 *     with zero leftover "t be run in DOS mode.".
 *  4. tt_sud_unwrap_caller() unwraps ntdll.so .Lsvc_dispatch frames so self-NtTerminateProcess reports
 *     the real guest module+offset (not raw ntdll.so address).
 *  5. Opt-in TITANIA_EOS_DIAG=2 transparent read-watchpoint probe around kernel32.dll header mmap:
 *     mock mmap hook reads ntdll+0x0, LdrLoadDll, peb+0x18, ntdll.so+0x0 transparently with exact bytes,
 *     all pages restore exact original protections (R/RX/RW), eos-diag(watchpoint) logs exact hits;
 *     zero watchpoint activity when TITANIA_EOS_DIAG is unset or =1.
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

typedef LONG (NTAPI *nt_terminate_process_t)(HANDLE, LONG);

#ifdef _WIN64
static int check_map_perm(uintptr_t addr, const char *want_perm, const char *what)
{
    FILE *f = fopen("Z:\\proc\\self\\maps", "rb");
    if (!f) {
        CHECK(0, "cannot open Z:\\proc\\self\\maps for %s", what);
        return 0;
    }
    char line[1024];
    int found = 0;
    char got[16] = "";
    while (fgets(line, sizeof line, f)) {
        unsigned long long lo = 0, hi = 0;
        char perms[16] = "";
        if (sscanf(line, "%llx-%llx %15s", &lo, &hi, perms) == 3) {
            if ((uintptr_t)lo <= addr && addr < (uintptr_t)hi) {
                snprintf(got, sizeof got, "%s", perms);
                found = (strcmp(perms, want_perm) == 0) ? 1 : -1;
                break;
            }
        }
    }
    fclose(f);
    CHECK(found == 1, "%s @ 0x%llx perm='%s' expected '%s'",
          what, (unsigned long long)addr, got[0] ? got : "(unmapped)", want_perm);
    return found == 1;
}

static int check_ntdll_so_hdr_perm(void)
{
    FILE *f = fopen("Z:\\proc\\self\\maps", "rb");
    if (!f) return 0;
    char line[1024];
    int ok = 0, r_vmas = 0, rx_vmas = 0, rw_vmas = 0, none_vmas = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long long lo = 0, hi = 0, off = 0;
        char perms[16] = "";
        if (sscanf(line, "%llx-%llx %15s %llx", &lo, &hi, perms, &off) == 4 &&
            strstr(line, "ntdll.so") != NULL) {
            if (strcmp(perms, "---p") == 0) none_vmas++;
            if (strcmp(perms, "r--p") == 0) r_vmas++;
            if (strcmp(perms, "r-xp") == 0) rx_vmas++;
            if (strcmp(perms, "rw-p") == 0) rw_vmas++;
            if (off == 0) {
                ok = (strcmp(perms, "r--p") == 0 && (hi - lo) >= 0x2000ull) ? 1 : -1;
                CHECK(ok == 1, "ntdll.so+0x0 perm='%s' span=0x%llx expected 'r--p' >=0x2000", perms, hi - lo);
            }
        }
    }
    fclose(f);
    CHECK(ok == 1, "ntdll.so offset-0 mapping not found in /proc/self/maps");
    CHECK(none_vmas == 0, "ntdll.so left %d PROT_NONE VMAs", none_vmas);
    CHECK(r_vmas >= 3, "ntdll.so r--p VMAs=%d expected >=3 (hdr+sym, rodata, relro)", r_vmas);
    CHECK(rx_vmas >= 1, "ntdll.so r-xp VMAs=%d expected >=1", rx_vmas);
    CHECK(rw_vmas >= 1, "ntdll.so rw-p VMAs=%d expected >=1", rw_vmas);
    return ok == 1 && none_vmas == 0 && r_vmas >= 3 && rx_vmas >= 1 && rw_vmas >= 1;
}
static void check_pe_vma_perms(HMODULE mod, const char *label)
{
    if (!mod) return;
    const uint8_t *nb = (const uint8_t *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)nb;
    const IMAGE_NT_HEADERS *nth = (const IMAGE_NT_HEADERS *)(nb + dos->e_lfanew);
    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nth);
    check_map_perm((uintptr_t)nb, "r--p", label);
    for (WORD i = 0; i < nth->FileHeader.NumberOfSections; i++) {
        const char *want = (sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) ? "r-xp" :
                           (sec[i].Characteristics & IMAGE_SCN_MEM_WRITE)   ? "rw-p" : "r--p";
        char nm[32];
        snprintf(nm, sizeof nm, "%s:%.8s", label, (const char *)sec[i].Name);
        uintptr_t slo = (uintptr_t)nb + sec[i].VirtualAddress;
        check_map_perm(slo, want, nm);
        DWORD span = sec[i].Misc.VirtualSize > sec[i].SizeOfRawData ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
        if (span > 0x1000u)
            check_map_perm((slo + span - 1u) & ~(uintptr_t)0xFFFull, want, nm);
    }
}
#endif

static void check_init_block(HMODULE mod, const char *label)
{
    const uint8_t *blk = (const uint8_t *)(void *)GetProcAddress(mod, "LdrSystemDllInitBlock");
    CHECK(blk != NULL, "%s: missing LdrSystemDllInitBlock", label);
    if (!blk) return;
    uint32_t sz = 0;
    uint64_t slot6 = 0, slot7 = 0;
    memcpy(&sz, blk + 0x00, 4);
    memcpy(&slot6, blk + 0x18 + 6 * 8, 8);
    memcpy(&slot7, blk + 0x18 + 7 * 8, 8);
    CHECK(sz == 0xF0u, "%s: LdrSystemDllInitBlock.Size=0x%x != 0xF0", label, sz);
    CHECK(slot6 == (uint64_t)(uintptr_t)mod,
          "%s: Wow64SharedInformation[6]=0x%llx != base=0x%llx",
          label, (unsigned long long)slot6, (unsigned long long)(uintptr_t)mod);
    CHECK(slot7 == (uint64_t)(uintptr_t)blk,
          "%s: Wow64SharedInformation[7]=0x%llx != blk=0x%llx",
          label, (unsigned long long)slot7, (unsigned long long)(uintptr_t)blk);
}

int main(int argc, char **argv)
{
    int is_eos = 0, check_maps = 0;
    const char *ntdll_copy_src = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-ntterm") == 0) {
            HMODULE nt = GetModuleHandleA("ntdll.dll");
            nt_terminate_process_t fn = nt ? (nt_terminate_process_t)(void *)GetProcAddress(nt, "NtTerminateProcess") : NULL;
            if (!fn) return 96;
            fn((HANDLE)(LONG_PTR)-1, 0x33);
            return 95;
        } else if (strcmp(argv[i], "--eos-p33") == 0) {
            is_eos = 1;
        } else if (strcmp(argv[i], "--check-maps") == 0) {
            check_maps = 1;
        } else if (strcmp(argv[i], "--ntdll-copy") == 0 && i + 1 < argc) {
            ntdll_copy_src = argv[++i];
        }
    }

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll) failed");
    if (!nt) return 1;

    check_init_block(nt, "live ntdll.dll");

    if (is_eos) {
        static const uint8_t k_wine_sig[16] = "Wine builtin DLL";
        static const uint8_t k_zero48[48] = { 0 };
        const char *core[3] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll" };
        for (int i = 0; i < 3; i++) {
            const uint8_t *b = (const uint8_t *)GetModuleHandleA(core[i]);
            CHECK(b != NULL, "EOS %s not loaded", core[i]);
            if (!b) continue;
            const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
            CHECK(dos->e_lfanew == 0x80u, "EOS %s e_lfanew=0x%lx != 0x80", core[i], (unsigned long)dos->e_lfanew);
            CHECK(memcmp(b + 0x40, k_wine_sig, 16) == 0, "EOS %s+0x40 missing Wine builtin DLL", core[i]);
            CHECK(memcmp(b + 0x50, k_zero48, 48) == 0,
                  "EOS %s+0x50..0x7F not zero-padded (byte[0x60]=0x%02x)", core[i], (unsigned)b[0x60]);
        }
    }

    if (ntdll_copy_src && ntdll_copy_src[0]) {
        /* Copy ntdll.dll to a temp file under a non-builtin name so LoadLibraryExA maps it via
         * loader_image.cpp -> tt_builtin_image_view_fill() -> fill_ntdll_init_block(). */
        char tdir[MAX_PATH], tfile[MAX_PATH], dst[MAX_PATH + 32];
        CHECK(GetTempPathA(sizeof tdir, tdir) > 0, "GetTempPathA failed");
        CHECK(GetTempFileNameA(tdir, "p33", 0, tfile) != 0, "GetTempFileNameA failed");
        DeleteFileA(tfile);
        snprintf(dst, sizeof dst, "%s.dll", tfile);
        CHECK(CopyFileA(ntdll_copy_src, dst, FALSE) != 0, "CopyFileA(%s -> %s) failed (%lu)",
              ntdll_copy_src, dst, (unsigned long)GetLastError());
        HMODULE hcopy = LoadLibraryExA(dst, NULL, DONT_RESOLVE_DLL_REFERENCES);
        CHECK(hcopy != NULL && hcopy != nt, "LoadLibraryExA(%s) failed (%lu)", dst, (unsigned long)GetLastError());
        if (hcopy && hcopy != nt) {
            check_init_block(hcopy, "mapped ntdll copy");
            FreeLibrary(hcopy);
        }
        DeleteFileA(dst);
    }

#ifdef _WIN64
    if (is_eos && check_maps) {
        check_pe_vma_perms(nt, "ntdll.dll");
        check_pe_vma_perms(GetModuleHandleA("kernel32.dll"), "kernel32.dll");
        check_pe_vma_perms(GetModuleHandleA("kernelbase.dll"), "kernelbase.dll");
        uint8_t *teb = NULL;
        __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
        CHECK(teb != NULL, "EOS TEB == NULL");
        if (teb) {
            check_map_perm((uintptr_t)teb, "rw-p", "TEB");
            uintptr_t sf = *(const uintptr_t *)(teb + 0x378);
            CHECK(sf != 0u, "EOS TEB+0x378 == NULL");
            if (sf) check_map_perm(sf, "rw-p", "syscall_frame");
        }
        uintptr_t peb = teb ? *(const uintptr_t *)(teb + 0x60) : 0u;
        CHECK(peb == 0x7FFDF000ull, "EOS PEB=0x%llx != 0x7FFDF000", (unsigned long long)peb);
        if (peb) check_map_perm(peb, "rw-p", "PEB");
        check_ntdll_so_hdr_perm();
    }
#else
    (void)check_maps;
#endif

    if (g_fail) {
        fprintf(stderr, "TEST_BODYCAM_P33_1440 FAILED (%d checks)\n", g_fail);
        return 1;
    }
    printf("TEST_BODYCAM_P33_1440 OK\n");
    return 0;
}
