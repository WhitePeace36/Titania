/*
 * Regression tests for Hunt-13 post-Push-104 sibling pack 4:
 *   1. H13T-19-NTDLL: Direct NtGetCachedSigningLevel / ZwGetCachedSigningLevel
 *      with Thumbprint == NULL and *ThumbprintSize != 0 must not probe NULL
 *      Thumbprint (Win11 26100 returns STATUS_NOT_FOUND, not STATUS_ACCESS_VIOLATION),
 *      while non-NULL invalid/guard Thumbprint and invalid ThumbprintSize/Alg still fault.
 *   2. BODYCAM-EAC-P2 (x64): Non-LAA x64 process with EAC_LAUNCHERDIR set must not
 *      emit prctl(PR_SET_VMA, "titania-vmpool") on the traced original thread during
 *      tt_address_space_init() (before tt_anticheat_name_prepare() sets eos_on),
 *      while plain non-LAA x64 and non-original threads still name VMA slabs.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass, g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

typedef LONG NTSTATUS;
#define ST_NOT_FOUND            ((NTSTATUS)0xC0000225L)
#define ST_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005L)
#define ST_INVALID_HANDLE       ((NTSTATUS)0xC0000008L)
#define ST_INVALID_PARAMETER    ((NTSTATUS)0xC000000DL)
#define ST_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xC0000024L)
#define ST_GUARD_PAGE           ((NTSTATUS)0x80000001L)

typedef NTSTATUS (WINAPI *pNtGetCachedSigningLevel_t)(
    HANDLE File, ULONG *Flags, BYTE *SigningLevel,
    BYTE *Thumbprint, ULONG *ThumbprintSize, ULONG *ThumbprintAlgorithm);

/* ---- Part 1: H13T-19-NTDLL ---- */
static void test_h13t19_ntdll(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!nt) return;

    pNtGetCachedSigningLevel_t nt_gcl =
        (pNtGetCachedSigningLevel_t)(void *)GetProcAddress(nt, "NtGetCachedSigningLevel");
    pNtGetCachedSigningLevel_t zw_gcl =
        (pNtGetCachedSigningLevel_t)(void *)GetProcAddress(nt, "ZwGetCachedSigningLevel");
    CHECK(nt_gcl != NULL && zw_gcl != NULL, "resolve Nt/ZwGetCachedSigningLevel");
    if (!nt_gcl || !zw_gcl) return;

    WCHAR self_path[MAX_PATH];
    DWORD plen = GetModuleFileNameW(NULL, self_path, MAX_PATH);
    CHECK(plen > 0 && plen < MAX_PATH, "GetModuleFileNameW");
    HANDLE hf = CreateFileW(self_path, GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open self exe");
    if (hf == INVALID_HANDLE_VALUE) return;

    BYTE *guard_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    ULONG *ro_page = (ULONG *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(guard_page != NULL && ro_page != NULL, "VirtualAlloc probe pages");
    if (!guard_page || !ro_page) { CloseHandle(hf); return; }
    *ro_page = 64;
    DWORD old_prot = 0;
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");

    ULONG flags = 0x11111111u, tsz = 64, alg = 0x22222222u;
    BYTE level = 0xAA, thumb[64];

    /* Core bug: Thumbprint == NULL with *ThumbprintSize == 64 must return STATUS_NOT_FOUND, not ST_ACCESS_VIOLATION */
    NTSTATUS st = nt_gcl(hf, &flags, &level, NULL, &tsz, &alg);
    CHECK(st == ST_NOT_FOUND, "NtGetCachedSigningLevel(NULL, *tsz=64) got 0x%08lx want 0x%08lx",
          (unsigned long)st, (unsigned long)ST_NOT_FOUND);
    CHECK(tsz == 64, "NtGetCachedSigningLevel(NULL, *tsz=64) preserved tsz=%lu", (unsigned long)tsz);

    tsz = 64;
    st = zw_gcl(hf, &flags, &level, NULL, &tsz, NULL);
    CHECK(st == ST_NOT_FOUND, "ZwGetCachedSigningLevel(NULL, *tsz=64) got 0x%08lx want 0x%08lx",
          (unsigned long)st, (unsigned long)ST_NOT_FOUND);
    CHECK(tsz == 64, "ZwGetCachedSigningLevel(NULL, *tsz=64) preserved tsz=%lu", (unsigned long)tsz);

    /* Thumbprint == NULL with *ThumbprintSize == 0 still returns STATUS_NOT_FOUND */
    ULONG zsz = 0;
    st = nt_gcl(hf, &flags, &level, NULL, &zsz, NULL);
    CHECK(st == ST_NOT_FOUND, "NtGetCachedSigningLevel(NULL, *zsz=0) got 0x%08lx", (unsigned long)st);

    /* Non-NULL bad Thumbprint with *ThumbprintSize > 0 must still fail with STATUS_ACCESS_VIOLATION */
    tsz = 64;
    st = nt_gcl(hf, &flags, &level, (BYTE *)(uintptr_t)0x1234, &tsz, &alg);
    CHECK(st == ST_ACCESS_VIOLATION, "NtGetCachedSigningLevel(0x1234, *tsz=64) got 0x%08lx want ST_AV",
          (unsigned long)st);

    /* Non-NULL guard-page Thumbprint with *ThumbprintSize > 0 must hit guard page */
    CHECK(VirtualProtect(guard_page, 4096, PAGE_READWRITE | PAGE_GUARD, &old_prot), "arm guard");
    tsz = 64;
    st = nt_gcl(hf, &flags, &level, guard_page, &tsz, NULL);
    CHECK(st == ST_GUARD_PAGE, "NtGetCachedSigningLevel(guard, *tsz=64) got 0x%08lx want ST_GUARD",
          (unsigned long)st);

    /* Non-NULL Thumbprint with *ThumbprintSize == 0 does not probe Thumbprint */
    zsz = 0;
    st = nt_gcl(hf, &flags, &level, (BYTE *)(uintptr_t)0x1234, &zsz, NULL);
    CHECK(st == ST_NOT_FOUND, "NtGetCachedSigningLevel(0x1234, *zsz=0) got 0x%08lx want ST_NOT_FOUND",
          (unsigned long)st);

    /* Non-NULL Thumbprint with NULL ThumbprintSize -> STATUS_INVALID_PARAMETER */
    st = nt_gcl(hf, &flags, &level, thumb, NULL, NULL);
    CHECK(st == ST_INVALID_PARAMETER, "NtGetCachedSigningLevel(thumb, NULL) got 0x%08lx", (unsigned long)st);

    /* Bad / read-only ThumbprintSize with Thumbprint == NULL must still fault */
    st = nt_gcl(hf, &flags, &level, NULL, (ULONG *)(uintptr_t)0x1234, NULL);
    CHECK(st == ST_ACCESS_VIOLATION, "NtGetCachedSigningLevel(NULL, bad tsz) got 0x%08lx", (unsigned long)st);
    st = nt_gcl(hf, &flags, &level, NULL, ro_page, NULL);
    CHECK(st == ST_ACCESS_VIOLATION, "NtGetCachedSigningLevel(NULL, ro tsz) got 0x%08lx", (unsigned long)st);

    /* Bad ThumbprintAlgorithm with Thumbprint == NULL, *tsz == 64 must still fault */
    tsz = 64;
    st = nt_gcl(hf, &flags, &level, NULL, &tsz, (ULONG *)(uintptr_t)0x1234);
    CHECK(st == ST_ACCESS_VIOLATION, "NtGetCachedSigningLevel(NULL, *tsz=64, bad alg) got 0x%08lx",
          (unsigned long)st);

    /* Invalid / non-file handle with Thumbprint == NULL, *tsz == 64 */
    tsz = 64;
    st = nt_gcl((HANDLE)(uintptr_t)0x7FF0, &flags, &level, NULL, &tsz, NULL);
    CHECK(st == ST_INVALID_HANDLE, "NtGetCachedSigningLevel(bad handle, NULL, 64) got 0x%08lx",
          (unsigned long)st);
    st = nt_gcl(GetCurrentProcess(), &flags, &level, NULL, &tsz, NULL);
    CHECK(st == ST_OBJECT_TYPE_MISMATCH, "NtGetCachedSigningLevel(pseudo, NULL, 64) got 0x%08lx",
          (unsigned long)st);

    VirtualFree(guard_page, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);
    CloseHandle(hf);
}

/* ---- Part 2: BODYCAM-EAC-P2 (non-LAA x64 EOS skips PR_SET_VMA on original thread) ---- */
#ifdef __x86_64__
static int count_vmpool_in_maps(void)
{
    HANDLE h = CreateFileA("Z:\\proc\\self\\maps", GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;

    static const char needle[] = "[anon:titania-vmpool]";
    const size_t nlen = sizeof(needle) - 1;
    char buf[8192 + 64];
    size_t carry = 0;
    int count = 0;
    for (;;) {
        DWORD rd = 0;
        if (!ReadFile(h, buf + carry, 8192, &rd, NULL) || rd == 0) break;
        size_t total = carry + rd;
        for (size_t i = 0; i + nlen <= total; i++) {
            if (memcmp(buf + i, needle, nlen) == 0) count++;
        }
        carry = total >= nlen - 1 ? nlen - 1 : total;
        memmove(buf, buf + total - carry, carry);
    }
    CloseHandle(h);
    return count;
}

static int run_nonlaa_child(int eac_mode)
{
    /* Verify non-LAA below_2g layout actually ran region_insert() during tt_address_space_init() */
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    SIZE_T q = VirtualQuery((void *)(uintptr_t)0x80000000ULL, &mbi, sizeof mbi);
    CHECK(q == sizeof mbi && mbi.State == MEM_RESERVE && mbi.RegionSize >= 0x80000000ULL,
          "non-LAA child below_2g guard region missing (q=%zu state=0x%lx sz=0x%llx)",
          (size_t)q, (unsigned long)mbi.State, (unsigned long long)mbi.RegionSize);

    int initial = count_vmpool_in_maps();
    CHECK(initial >= 0, "read Z:\\proc\\self\\maps (rc=%d)", initial);

    if (eac_mode) {
        CHECK(initial == 0,
              "BODYCAM-EAC-P2: non-LAA x64 EOS child had %d [anon:titania-vmpool] slab(s) from original thread (want 0)",
              initial);

        /* Verify non-original thread (win_main_thread, gettid != getpid) still names grown slabs */
        enum { NREG = 1200 };
        void *ptrs[NREG];
        int allocated = 0;
        for (int i = 0; i < NREG; i++) {
            ptrs[i] = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
            if (!ptrs[i]) break;
            allocated++;
        }
        int after = count_vmpool_in_maps();
        for (int i = 0; i < allocated; i++) VirtualFree(ptrs[i], 0, MEM_RELEASE);
        CHECK(allocated == NREG, "non-LAA EOS child allocated %d/%d probe regions", allocated, NREG);
        CHECK(after >= 1, "non-original thread slab growth should name [anon:titania-vmpool] (got %d)", after);
    } else {
        CHECK(initial >= 1,
              "plain non-LAA x64 control child had %d [anon:titania-vmpool] slab(s) (want >= 1)",
              initial);
    }
    return g_fail ? 1 : 0;
}

static BOOL make_nonlaa_copy(const WCHAR *src_path, const WCHAR *dst_path)
{
    if (!CopyFileW(src_path, dst_path, FALSE)) return FALSE;
    HANDLE h = CreateFileW(dst_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;

    BYTE dos[0x40];
    DWORD io = 0;
    BOOL ok = ReadFile(h, dos, sizeof dos, &io, NULL) && io == sizeof dos && dos[0] == 'M' && dos[1] == 'Z';
    DWORD pe_off = 0;
    if (ok) memcpy(&pe_off, dos + 0x3C, sizeof pe_off);

    BYTE nt[24];
    if (ok) ok = SetFilePointer(h, (LONG)pe_off, NULL, FILE_BEGIN) != INVALID_SET_FILE_POINTER &&
                 ReadFile(h, nt, sizeof nt, &io, NULL) && io == sizeof nt &&
                 memcmp(nt, "PE\0\0", 4) == 0;
    if (ok) {
        WORD chars = 0;
        memcpy(&chars, nt + 4 + 18, sizeof chars);
        chars &= (WORD)~IMAGE_FILE_LARGE_ADDRESS_AWARE;
        memcpy(nt + 4 + 18, &chars, sizeof chars);
        ok = SetFilePointer(h, (LONG)(pe_off + 4 + 18), NULL, FILE_BEGIN) != INVALID_SET_FILE_POINTER &&
             WriteFile(h, &chars, sizeof chars, &io, NULL) && io == sizeof chars;
    }
    CloseHandle(h);
    if (!ok) DeleteFileW(dst_path);
    return ok;
}

static DWORD run_child_exe(const WCHAR *exe_path, const WCHAR *arg)
{
    WCHAR cmd[MAX_PATH + 64];
    _snwprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"\"%ls\" %ls", exe_path, arg);
    cmd[sizeof(cmd) / sizeof(cmd[0]) - 1] = 0;

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessW(exe_path, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    if (!ok) return 0xFFFFFFFFu;
    DWORD w = WaitForSingleObject(pi.hProcess, 4000);
    DWORD code = 0xFFFFFFFEu;
    if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    else TerminateProcess(pi.hProcess, 99);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

static void test_bodycam_eac_p2(int eac_mode)
{
    WCHAR self_path[MAX_PATH], tmp_dir[MAX_PATH], copy_path[MAX_PATH];
    DWORD plen = GetModuleFileNameW(NULL, self_path, MAX_PATH);
    DWORD tlen = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(plen > 0 && tlen > 0, "paths for non-LAA copy");
    if (!plen || !tlen) return;

    _snwprintf(copy_path, MAX_PATH, L"%lsh13_sib_p4_nonlaa_%lu_%d.exe", tmp_dir,
               (unsigned long)GetCurrentProcessId(), eac_mode);
    copy_path[MAX_PATH - 1] = 0;

    BOOL made = make_nonlaa_copy(self_path, copy_path);
    CHECK(made, "create non-LAA copy of test exe");
    if (!made) return;

    DWORD rc = run_child_exe(copy_path, eac_mode ? L"--child-eac" : L"--child-plain");
    CHECK(rc == 0, "%s non-LAA x64 child failed (rc=%lu)",
          eac_mode ? "EOS" : "plain", (unsigned long)rc);

    DeleteFileW(copy_path);
}
#endif

int main(int argc, char **argv)
{
#ifdef __x86_64__
    if (argc >= 2 && strcmp(argv[1], "--child-plain") == 0) return run_nonlaa_child(0);
    if (argc >= 2 && strcmp(argv[1], "--child-eac") == 0)   return run_nonlaa_child(1);
#endif
    int eac_mode = (argc >= 2 && strcmp(argv[1], "--eac") == 0);
    if (eac_mode) {
#ifdef __x86_64__
        test_bodycam_eac_p2(1);
#else
        test_h13t19_ntdll();
#endif
        if (g_fail) {
            printf("TEST_H13_SIB_PACK4_1440_EAC FAIL (%d passed, %d failed)\n", g_pass, g_fail);
            return 1;
        }
        printf("TEST_H13_SIB_PACK4_1440_EAC OK (%d checks)\n", g_pass);
        return 0;
    }
    test_h13t19_ntdll();
#ifdef __x86_64__
    test_bodycam_eac_p2(0);
#endif
    if (g_fail) {
        printf("TEST_H13_SIB_PACK4_1440 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H13_SIB_PACK4_1440 OK (%d checks)\n", g_pass);
    return 0;
}
