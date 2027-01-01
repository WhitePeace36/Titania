/*
 * Dual-arch regression test for Bodycam Pass 32 (w1440-bodycam-p32):
 *  1. ntdll.so RTLD_NOW|RTLD_DEEPBIND (.got.plt resolves strictly inside libc.so.6) + libc PT_DYNAMIC def_val.
 *  2. Real NtMapViewOfSection -> 0x7FFE1000 -> ntdll.so!__wine_syscall_dispatcher -> ntdll.so!NtMapViewOfSection
 *     -> map_image_into_view -> map_pe_header -> mmap on SYSSTACK for kernel32.dll/kernelbase.dll,
 *     with clean guest unwind via LdrInitializeThunk -> 0 and __tt_eos_map_active cleared after startup.
 *  3. Zero __tt_* exports in ntdll.so .dynsym (__wine_main bridge).
 *  4. wine_get_version / wine_get_build_id in-image stubs (x64 & i386).
 *  5. [0x7ffc0000, 0x7ffe0000) committed before PR_SET_PTRACER.
 *  6. Expanded eos-diag(post-hooks) diffing ntdll.so .text, 0x7FFE1000, SDT[0], and rt_sigaction(SIGSYS/SIGSEGV).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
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

typedef LONG (NTAPI *nt_mapview_t)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T,
                                   const LARGE_INTEGER *, PSIZE_T, ULONG, ULONG, ULONG);
typedef LONG (NTAPI *nt_unmapview_t)(HANDLE, PVOID);
typedef LONG (NTAPI *nt_close_t)(HANDLE);
typedef const char *(CDECL *wine_str_t)(void);

int main(int argc, char **argv)
{
    int is_eos = (argc > 1 && strcmp(argv[1], "--eos-p32") == 0);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll) failed");
    if (!nt) return 1;

    /* Verify wine_get_version / wine_get_build_id in-image stubs on both x64 & i386 */
    const BYTE *pv = (const BYTE *)(void *)GetProcAddress(nt, "wine_get_version");
    const BYTE *pb = (const BYTE *)(void *)GetProcAddress(nt, "wine_get_build_id");
    CHECK(pv != NULL && pb != NULL, "missing wine_get_version / wine_get_build_id");
    if (pv && pb) {
#ifdef _WIN64
        CHECK(pv[0] == 0x48 && pv[1] == 0x8D && pv[2] == 0x05 && pv[7] == 0xC3,
              "x64 wine_get_version bytes mismatch");
        CHECK(pb[0] == 0x48 && pb[1] == 0x8D && pb[2] == 0x05 && pb[7] == 0xC3,
              "x64 wine_get_build_id bytes mismatch");
#else
        CHECK(pv[0] == 0xB8 && pv[5] == 0xC3, "i386 wine_get_version bytes mismatch");
        CHECK(pb[0] == 0xB8 && pb[5] == 0xC3, "i386 wine_get_build_id bytes mismatch");
#endif
        const char *vs = ((wine_str_t)(void *)pv)();
        const char *bs = ((wine_str_t)(void *)pb)();
        CHECK(vs && bs && vs[0] != 0 && bs[0] != 0, "empty wine version strings");
        if (is_eos) {
            CHECK(vs && strcmp(vs, "11.0") == 0 && bs && strcmp(bs, "wine-11.0") == 0,
                  "EOS wine version mismatch: %s / %s", vs ? vs : "(null)", bs ? bs : "(null)");
        }
    }

    /* Verify normal NtMapViewOfSection works and magic handle is disarmed after EOS startup */
    nt_mapview_t pMap = (nt_mapview_t)(void *)GetProcAddress(nt, "NtMapViewOfSection");
    nt_unmapview_t pUnmap = (nt_unmapview_t)(void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    nt_close_t pClose = (nt_close_t)(void *)GetProcAddress(nt, "NtClose");
    CHECK(pMap && pUnmap && pClose, "missing NtMapViewOfSection/NtUnmapViewOfSection/NtClose");
    if (pMap && pUnmap && pClose) {
        HANDLE sec = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x1000, NULL);
        CHECK(sec != NULL, "CreateFileMappingA failed");
        if (sec) {
            void *base = NULL;
            SIZE_T vsz = 0x1000;
            LONG st = pMap(sec, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 1, 0, PAGE_READWRITE);
            CHECK(st == 0 && base != NULL && vsz >= 0x1000,
                  "NtMapViewOfSection(real) failed: st=%#lx base=%p vsz=%#zx", (unsigned long)st, base, (size_t)vsz);
            if (st == 0 && base) {
                *(volatile uint32_t *)base = 0x32323232u;
                CHECK(*(volatile uint32_t *)base == 0x32323232u, "mapped view not writable");
                CHECK(pUnmap(GetCurrentProcess(), base) == 0, "NtUnmapViewOfSection failed");
            }
            CHECK(pClose(sec) == 0, "NtClose(sec) failed");
        }
#ifdef _WIN64
        void *mbase = NULL;
        SIZE_T msz = 0x1000;
        LONG mst = pMap((HANDLE)(uintptr_t)0x5454454F534D4150ULL, (HANDLE)(intptr_t)-1,
                        &mbase, 0, 0, NULL, &msz, 1, 0, PAGE_EXECUTE_READWRITE);
        CHECK((uint32_t)mst == 0xC0000008u,
              "disarmed magic handle NtMapViewOfSection returned %#lx (expected STATUS_INVALID_HANDLE)",
              (unsigned long)(uint32_t)mst);
#endif
    }

#ifdef _WIN64
    if (is_eos) {
        uint8_t *teb = NULL;
        __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
        CHECK((uintptr_t)teb == 0x7FFC0000ull, "EOS TEB=%p expected 0x7FFC0000", (void *)teb);
        if (teb) {
            CHECK((uintptr_t)*(void **)(teb + 0x60) == 0x7FFDF000ull,
                  "EOS PEB=%p expected 0x7FFDF000", *(void **)(teb + 0x60));
            CHECK(*(const uint8_t *)(teb + 0x340) == 1u,
                  "GameThread TEB+0x340=%u expected 1", (unsigned)*(const uint8_t *)(teb + 0x340));
        }
    }
#else
    if (is_eos) {
        /* Exercise i386 load_shim() -> RTLD_DEEPBIND + __wine_main bridge + libc PT_DYNAMIC .got.plt snapshot */
        typedef LONG (NTAPI *nt_qvm_t)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
        nt_qvm_t pQvm = (nt_qvm_t)(void *)GetProcAddress(nt, "NtQueryVirtualMemory");
        struct { USHORT Length, MaximumLength; WCHAR *Buffer; } us;
        static WCHAR wname[] = L"bridge";
        us.Length = (USHORT)(6 * sizeof(WCHAR));
        us.MaximumLength = (USHORT)(7 * sizeof(WCHAR));
        us.Buffer = wname;
        uint64_t uhandle = 0;
        SIZE_T rlen = 0;
        LONG qst = pQvm ? pQvm(GetCurrentProcess(), &us, 1002u, &uhandle, sizeof uhandle, &rlen) : -1;
        CHECK(qst == 0 && uhandle != 0, "i386 MemoryWineLoadUnixLibByName(bridge) failed: st=%#lx h=%#llx",
              (unsigned long)qst, (unsigned long long)uhandle);
    }
#endif

    if (g_fail) {
        fprintf(stderr, "TEST_BODYCAM_P32_1440 FAILED (%d checks)\n", g_fail);
        return 1;
    }
    printf("TEST_BODYCAM_P32_1440 OK\n");
    return 0;
}
