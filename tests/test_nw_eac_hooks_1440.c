/* Regression test for New World live-game EAC hook-chain & file-back parity:
 *   1. HOOK-BYPASS-EOS-1: native Linux mprotect() inline hooks on kernelbase/ntdll under EAC_LAUNCHERDIR
 *      must fire when called through kernel32!GetProcAddress (including 0xe08 binary IPC sentinel),
 *      kernel32!GetTickCount, and kernel32!HeapFree without prior Win32 VirtualProtect/WriteProcessMemory.
 *   2. GetProcAddress forward DAG: kernel32!GetProcAddress -> kernelbase!GetProcAddress ->
 *      kernelbase!GetProcAddressForCaller -> ntdll!LdrGetProcedureAddress* (passing raw 0xe08 and
 *      non-string binary payloads past leading NUL).
 *   3. FILEBACK-CLOBBER-EOS-1 (x64): early inline patches written into kernel32!GetProcAddress (k32_body),
 *      kernelbase!GetProcAddress, and user32!IsWindow before tt_builtin_file_back_base_dlls() runs on a
 *      proof==1 run must survive intact AND remain file-backed in /proc/self/maps. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <winver.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

/* Raw Linux syscalls (with TITANIA_SYSCALL_DISPATCH=0) — simulates native Linux EAC mprotect() bypassing Win32 */
static long linux_mprotect(void *addr, size_t len, int prot)
{
    long ret;
#ifdef _WIN64
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "0"(10L /* __NR_mprotect */), "D"(addr), "S"(len), "d"((long)prot)
                     : "rcx", "r11", "memory");
#else
    __asm__ volatile("push %%ebx\n\tmov %1, %%ebx\n\tint $0x80\n\tpop %%ebx"
                     : "=a"(ret)
                     : "r"(addr), "0"(125 /* __NR_mprotect */), "c"(len), "d"(prot)
                     : "memory");
#endif
    return ret;
}

#ifdef _WIN64
static long linux_openat(const char *path, long flags)
{
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "0"(257L /* __NR_openat */), "D"(-100L /* AT_FDCWD */), "S"(path), "d"(flags)
                     : "rcx", "r11", "memory");
    return ret;
}
static long linux_openat_ro(const char *path) { return linux_openat(path, 0L /* O_RDONLY */); }
static long linux_pread64(long fd, void *buf, size_t len, uint64_t off)
{
    long ret;
    register uint64_t r10 __asm__("r10") = off;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "0"(17L /* __NR_pread64 */), "D"(fd), "S"(buf), "d"(len), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
}
static long linux_pwrite64(long fd, const void *buf, size_t len, uint64_t off)
{
    long ret;
    register uint64_t r10 __asm__("r10") = off;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "0"(18L /* __NR_pwrite64 */), "D"(fd), "S"(buf), "d"(len), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
}
static long linux_read(long fd, void *buf, size_t len)
{
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "0"(0L /* __NR_read */), "D"(fd), "S"(buf), "d"(len)
                     : "rcx", "r11", "memory");
    return ret;
}
static long linux_close(long fd)
{
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "0"(3L /* __NR_close */), "D"(fd)
                     : "rcx", "r11", "memory");
    return ret;
}
#endif

typedef struct {
    BYTE *addr;
    BYTE orig[16];
    size_t len;
    int use_vp;
    DWORD old_prot;
} hook_state;

static int patch_fn_raw(FARPROC target, void *detour, hook_state *st, int use_vp)
{
    st->addr = (BYTE *)target;
    st->use_vp = use_vp;
#ifdef _WIN64
    st->len = 14;
    BYTE jmp[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t dst = (uint64_t)(uintptr_t)detour;
    memcpy(jmp + 6, &dst, 8);
#else
    st->len = 5;
    BYTE jmp[5] = { 0xE9 };
    int32_t rel = (int32_t)((uintptr_t)detour - ((uintptr_t)st->addr + 5));
    memcpy(jmp + 1, &rel, 4);
#endif
    if (!target) return 0;
    if (use_vp) {
        if (!VirtualProtect(st->addr, st->len, PAGE_EXECUTE_READWRITE, &st->old_prot)) return 0;
    } else {
        uintptr_t lo = (uintptr_t)st->addr & ~(uintptr_t)0xFFF;
        uintptr_t hi = ((uintptr_t)st->addr + st->len + 0xFFF) & ~(uintptr_t)0xFFF;
        if (linux_mprotect((void *)lo, hi - lo, 7 /* PROT_READ|PROT_WRITE|PROT_EXEC */) != 0) return 0;
    }
    memcpy(st->orig, st->addr, st->len);
    memcpy(st->addr, jmp, st->len);
    __builtin___clear_cache((char *)st->addr, (char *)st->addr + st->len);
    if (!use_vp) {
        uintptr_t lo = (uintptr_t)st->addr & ~(uintptr_t)0xFFF;
        uintptr_t hi = ((uintptr_t)st->addr + st->len + 0xFFF) & ~(uintptr_t)0xFFF;
        linux_mprotect((void *)lo, hi - lo, 5 /* PROT_READ|PROT_EXEC */);
    }
    return 1;
}

static void unpatch_fn_raw(const hook_state *st)
{
    if (st->use_vp) {
        DWORD dummy = 0;
        memcpy(st->addr, st->orig, st->len);
        __builtin___clear_cache((char *)st->addr, (char *)st->addr + st->len);
        VirtualProtect(st->addr, st->len, st->old_prot, &dummy);
    } else {
        uintptr_t lo = (uintptr_t)st->addr & ~(uintptr_t)0xFFF;
        uintptr_t hi = ((uintptr_t)st->addr + st->len + 0xFFF) & ~(uintptr_t)0xFFF;
        linux_mprotect((void *)lo, hi - lo, 7);
        memcpy(st->addr, st->orig, st->len);
        __builtin___clear_cache((char *)st->addr, (char *)st->addr + st->len);
        linux_mprotect((void *)lo, hi - lo, 5);
    }
}

typedef struct {
    uint8_t leading_nul;
    uint32_t magic;
    uint32_t out_cookie;
} eos_ipc_buf;

static volatile int g_hits;
static volatile const void *g_arg;
static void *g_ra;

static FARPROC WINAPI hk_gpa(HMODULE m, const char *n)
{
    if (m == (HMODULE)(uintptr_t)0xe08 && n != NULL) {
        eos_ipc_buf *buf = (eos_ipc_buf *)(void *)n;
        if (buf->leading_nul == 0 && buf->magic == 0x5150EAC1u) {
            buf->out_cookie = 0xCAFEBABEu;
            g_hits++;
            g_ra = __builtin_return_address(0);
            return (FARPROC)(uintptr_t)0x5150;
        }
    }
    return NULL;
}

static DWORD WINAPI hk_tick(void)
{
    g_hits++;
    return 0xC0FFEEu;
}

static BOOLEAN WINAPI hk_rfree(HANDLE h, ULONG f, void *p)
{
    (void)h; (void)f;
    if (p == g_arg) { g_hits++; return TRUE; }
    return FALSE;
}

typedef FARPROC (WINAPI *gpa_t)(HMODULE, const char *);
typedef void *(WINAPI *gpac_t)(HMODULE, const char *, void *);
typedef LONG NTSTATUS;
typedef struct { USHORT Length; USHORT MaximumLength; char *Buffer; } tt_ansi_str;

static void *WINAPI hk_gpac(HMODULE m, const char *n, void *caller)
{
    (void)caller;
    if (m == (HMODULE)(uintptr_t)0xe08 && n != NULL) {
        eos_ipc_buf *buf = (eos_ipc_buf *)(void *)n;
        if (buf->leading_nul == 0 && buf->magic == 0x5150EAC1u) {
            buf->out_cookie = 0xCAFEBABEu;
            g_hits++;
            return (void *)(uintptr_t)0x5150;
        }
    }
    return NULL;
}

static NTSTATUS WINAPI hk_ldr_gpafc(HMODULE m, const tt_ansi_str *as, ULONG ord, void **out, ULONG flags, void *caller)
{
    (void)ord; (void)flags; (void)caller;
    if (m == (HMODULE)(uintptr_t)0xe08 && as && as->Buffer) {
        eos_ipc_buf *buf = (eos_ipc_buf *)(void *)as->Buffer;
        if (as->Length == 0 && buf->leading_nul == 0 && buf->magic == 0x5150EAC1u) {
            buf->out_cookie = 0xCAFEBABEu;
            g_hits++;
            if (out) *out = (void *)(uintptr_t)0x5150;
            return 0;
        }
    }
    return (NTSTATUS)0xC0000139;
}

static __attribute__((noinline)) FARPROC call_gpa(gpa_t gpa, HMODULE m, const char *n)
{
    FARPROC r = gpa(m, n);
    __asm__ volatile("" ::: "memory");
    return r;
}

static void test_eos_raw_mprotect_hooks(HMODULE k32, HMODULE kb, HMODULE nt)
{
    gpa_t k32_gpa = (gpa_t)GetProcAddress(k32, "GetProcAddress");
    FARPROC kb_gpa = GetProcAddress(kb, "GetProcAddress");
    gpac_t kb_gpac = (gpac_t)GetProcAddress(kb, "GetProcAddressForCaller");
    DWORD (WINAPI *k32_tick)(void) = (DWORD (WINAPI *)(void))GetProcAddress(k32, "GetTickCount");
    FARPROC kb_tick = GetProcAddress(kb, "GetTickCount");
    BOOL (WINAPI *k32_hfree)(HANDLE, DWORD, void *) = (BOOL (WINAPI *)(HANDLE, DWORD, void *))GetProcAddress(k32, "HeapFree");
    FARPROC nt_rfree = GetProcAddress(nt, "RtlFreeHeap");
    CHECK(k32_gpa && kb_gpa && kb_gpac && k32_tick && kb_tick && k32_hfree && nt_rfree, "resolve base exports");
    if (!k32_gpa || !kb_gpa || !kb_gpac) return;

    /* 1. Raw Linux mprotect() inline hook on kernelbase!GetProcAddress (NO VirtualProtect!) */
    hook_state st;
    CHECK(patch_fn_raw(kb_gpa, (void *)hk_gpa, &st, 0), "raw mprotect patch kernelbase!GetProcAddress");
    if (st.addr) {
        eos_ipc_buf ipc = { 0, 0x5150EAC1u, 0 };
        g_hits = 0;
        g_ra = NULL;
        FARPROC r = call_gpa(k32_gpa, (HMODULE)(uintptr_t)0xe08, (const char *)&ipc);
        HMODULE exe = GetModuleHandleA(NULL);
        IMAGE_NT_HEADERS *nh = (IMAGE_NT_HEADERS *)((BYTE *)exe + ((IMAGE_DOS_HEADER *)exe)->e_lfanew);
        uintptr_t lo = (uintptr_t)exe, hi = lo + nh->OptionalHeader.SizeOfImage;
        CHECK(g_hits == 1 && r == (FARPROC)(uintptr_t)0x5150 && ipc.out_cookie == 0xCAFEBABEu,
              "KERNEL32!GetProcAddress(0xe08) bypassed raw-mprotect kernelbase hook (hits=%d r=%p out=%#x)",
              g_hits, (void *)r, ipc.out_cookie);
        CHECK((uintptr_t)g_ra >= lo && (uintptr_t)g_ra < hi,
              "KERNEL32!GetProcAddress lost caller return address (ra=%p exe=%p..%p)", g_ra, (void *)lo, (void *)hi);

        unpatch_fn_raw(&st);
    }

    /* 2a. Raw Linux mprotect() inline hook on kernelbase!GetProcAddressForCaller (forward Win11 DAG) */
    CHECK(patch_fn_raw((FARPROC)kb_gpac, (void *)hk_gpac, &st, 0), "raw mprotect patch kernelbase!GetProcAddressForCaller");
    if (st.addr) {
        eos_ipc_buf ipc2 = { 0, 0x5150EAC1u, 0 };
        g_hits = 0;
        FARPROC r2 = call_gpa(k32_gpa, (HMODULE)(uintptr_t)0xe08, (const char *)&ipc2);
        unpatch_fn_raw(&st);
        CHECK(g_hits == 1 && r2 == (FARPROC)(uintptr_t)0x5150 && ipc2.out_cookie == 0xCAFEBABEu,
              "KERNEL32!GetProcAddress(0xe08) bypassed raw-mprotect GetProcAddressForCaller hook (hits=%d r=%p out=%#x)",
              g_hits, (void *)r2, ipc2.out_cookie);
    }

    /* 2b. Raw Linux mprotect() inline hook on ntdll!LdrGetProcedureAddressForCaller (forward Win11 DAG) */
    FARPROC nt_lgpafc = GetProcAddress(nt, "LdrGetProcedureAddressForCaller");
    CHECK(nt_lgpafc != NULL, "resolve ntdll!LdrGetProcedureAddressForCaller");
    if (nt_lgpafc && patch_fn_raw(nt_lgpafc, (void *)hk_ldr_gpafc, &st, 0)) {
        eos_ipc_buf ipc3 = { 0, 0x5150EAC1u, 0 };
        g_hits = 0;
        FARPROC r3 = call_gpa(k32_gpa, (HMODULE)(uintptr_t)0xe08, (const char *)&ipc3);
        CHECK(g_hits == 1 && r3 == (FARPROC)(uintptr_t)0x5150 && ipc3.out_cookie == 0xCAFEBABEu,
              "KERNEL32!GetProcAddress(0xe08) bypassed raw-mprotect LdrGetProcedureAddressForCaller hook (hits=%d r=%p out=%#x)",
              g_hits, (void *)r3, ipc3.out_cookie);

        eos_ipc_buf ipc4 = { 0, 0x5150EAC1u, 0 };
        g_hits = 0;
        void *r4 = kb_gpac((HMODULE)(uintptr_t)0xe08, (const char *)&ipc4, (void *)&test_eos_raw_mprotect_hooks);
        unpatch_fn_raw(&st);
        CHECK(g_hits == 1 && r4 == (void *)(uintptr_t)0x5150 && ipc4.out_cookie == 0xCAFEBABEu,
              "GetProcAddressForCaller(0xe08) bypassed raw-mprotect LdrGetProcedureAddressForCaller hook (hits=%d r=%p out=%#x)",
              g_hits, r4, ipc4.out_cookie);
    } else if (nt_lgpafc) {
        CHECK(0, "raw mprotect patch ntdll!LdrGetProcedureAddressForCaller");
    }

    /* Post-unpatch sanity on GetProcAddressForCaller */
    void *tk = kb_gpac(k32, "GetTickCount", (void *)&test_eos_raw_mprotect_hooks);
    CHECK(tk != NULL, "GetProcAddressForCaller normal lookup after unpatch");
    SetLastError(0);
    void *np = kb_gpac(k32, NULL, NULL);
    CHECK(np == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetProcAddressForCaller(NULL) error=%lu", (unsigned long)GetLastError());

    /* 3. Raw Linux mprotect() hook on kernelbase!GetTickCount -> kernel32!GetTickCount */
    g_hits = 0;
    if (patch_fn_raw(kb_tick, (void *)hk_tick, &st, 0)) {
        DWORD t = k32_tick();
        unpatch_fn_raw(&st);
        CHECK(g_hits == 1 && t == 0xC0FFEEu,
              "KERNEL32!GetTickCount bypassed raw-mprotect kernelbase hook (hits=%d t=%#lx)", g_hits, (unsigned long)t);
    } else CHECK(0, "raw mprotect patch kernelbase!GetTickCount");

    /* 4. Raw Linux mprotect() hook on ntdll!RtlFreeHeap -> kernel32!HeapFree */
    void *p = HeapAlloc(GetProcessHeap(), 0, 16);
    CHECK(p != NULL, "HeapAlloc");
    if (p) {
        g_hits = 0;
        g_arg = p;
        if (patch_fn_raw(nt_rfree, (void *)hk_rfree, &st, 0)) {
            BOOL ok = k32_hfree(GetProcessHeap(), 0, p);
            unpatch_fn_raw(&st);
            CHECK(g_hits == 1 && ok,
                  "KERNEL32!HeapFree bypassed raw-mprotect ntdll!RtlFreeHeap hook (hits=%d ok=%d)", g_hits, ok);
            if (g_hits == 1) HeapFree(GetProcessHeap(), 0, p);
        } else {
            HeapFree(GetProcessHeap(), 0, p);
            CHECK(0, "raw mprotect patch ntdll!RtlFreeHeap");
        }
    }
}

/* Ordinary (non-AC) process test for Win11 forward GetProcAddress -> GetProcAddressForCaller -> LdrGetProcedureAddressForCaller hook chaining via VirtualProtect */
static int run_child_gpac(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    gpa_t k32_gpa = (gpa_t)GetProcAddress(k32, "GetProcAddress");
    gpac_t kb_gpac = (gpac_t)GetProcAddress(kb, "GetProcAddressForCaller");
    FARPROC nt_lgpafc = GetProcAddress(nt, "LdrGetProcedureAddressForCaller");
    CHECK(k32 && kb && nt && k32_gpa && kb_gpac && nt_lgpafc, "child-gpac resolve");
    if (k32_gpa && kb_gpac && nt_lgpafc) {
        hook_state st;
        CHECK(patch_fn_raw((FARPROC)kb_gpac, (void *)hk_gpac, &st, 1), "child-gpac VirtualProtect patch kb!GPAFC");
        if (st.addr) {
            eos_ipc_buf ipc = { 0, 0x5150EAC1u, 0 };
            g_hits = 0;
            FARPROC r = call_gpa(k32_gpa, (HMODULE)(uintptr_t)0xe08, (const char *)&ipc);
            unpatch_fn_raw(&st);
            CHECK(g_hits == 1 && r == (FARPROC)(uintptr_t)0x5150 && ipc.out_cookie == 0xCAFEBABEu,
                  "non-AC k32!GetProcAddress bypassed VirtualProtect kb!GPAFC hook (hits=%d r=%p out=%#x)",
                  g_hits, (void *)r, ipc.out_cookie);
        }
        CHECK(patch_fn_raw(nt_lgpafc, (void *)hk_ldr_gpafc, &st, 1), "child-gpac VirtualProtect patch nt!LdrGPAFC");
        if (st.addr) {
            eos_ipc_buf ipc = { 0, 0x5150EAC1u, 0 };
            g_hits = 0;
            void *r = kb_gpac((HMODULE)(uintptr_t)0xe08, (const char *)&ipc, (void *)&run_child_gpac);
            unpatch_fn_raw(&st);
            CHECK(g_hits == 1 && r == (void *)(uintptr_t)0x5150 && ipc.out_cookie == 0xCAFEBABEu,
                  "non-AC GetProcAddressForCaller bypassed VirtualProtect nt!LdrGPAFC hook (hits=%d r=%p out=%#x)",
                  g_hits, r, ipc.out_cookie);
        }
    }
    return g_fail != 0;
}

#ifdef _WIN64
/* FILEBACK-CLOBBER-EOS-1 test: parent patches child's kernel32!GetProcAddress+14, kernelbase!GetProcAddress,
 * and user32 .text (u32_kcb+0x80) while child is inside tt_load_exe() (TITANIA_TEST_SLOW_DLL=version.dll) BEFORE
 * tt_builtin_file_back_base_dlls() runs on a proof==1 run. Child verifies patches survive AND stay file-backed. */
static uintptr_t self_u32_kcb_rva(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    uint8_t *peb = NULL;
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    if (!u32 || !peb) return 0;
    void **kcb = *(void ***)(peb + 0x58);
    if (!kcb || !kcb[0]) return 0;
    return (uintptr_t)kcb[0] - (uintptr_t)u32;
}
static int proc_mem_read(long fd, uintptr_t addr, void *buf, size_t n)
{
    return fd >= 0 && linux_pread64(fd, buf, n, (uint64_t)addr) == (long)n;
}
static int proc_mem_patch_nops(long fd, uintptr_t addr, size_t n)
{
    if (fd < 0) return 0;
    BYTE nops[16];
    memset(nops, 0x90, sizeof nops);
    return linux_pwrite64(fd, nops, n, (uint64_t)addr) == (long)n;
}

static int maps_has_vma(const char *maps, uintptr_t addr, const char *perm, const char *suffix)
{
    size_t slen = strlen(suffix);
    for (const char *p = maps; p && *p; ) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        unsigned long long lo = 0, hi = 0;
        char perms[8] = "";
        if (sscanf(p, "%llx-%llx %7s", &lo, &hi, perms) == 3 && addr >= (uintptr_t)lo && addr < (uintptr_t)hi) {
            if (strncmp(perms, perm, strlen(perm)) != 0) return 0;
            return len >= slen && _strnicmp(p + len - slen, suffix, slen) == 0;
        }
        p = nl ? nl + 1 : NULL;
    }
    return 0;
}

static int check_all_nops(const BYTE *p, size_t n)
{
    for (size_t i = 0; i < n; i++) if (p[i] != 0x90) return 0;
    return 1;
}

static int run_child_fb(int check_thunks)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HMODULE u32 = GetModuleHandleA("user32.dll");
    const BYTE *k32_gpa = (const BYTE *)GetProcAddress(k32, "GetProcAddress");
    const BYTE *kb_gpa = (const BYTE *)GetProcAddress(kb, "GetProcAddress");
    uintptr_t kcb_rva = self_u32_kcb_rva();
    const BYTE *u32_kcb = kcb_rva ? (const BYTE *)u32 + kcb_rva + 0x80 : NULL;
    const BYTE *u32_iw = (const BYTE *)GetProcAddress(u32, "IsWindow");
    CHECK(k32_gpa && kb_gpa && u32_kcb && u32_iw, "child-fb resolve exports");
    if (!k32_gpa || !kb_gpa || !u32_kcb || !u32_iw) return 1;

    CHECK(check_all_nops(k32_gpa + 14, 10),
          "FILEBACK-CLOBBER: kernel32!GetProcAddress+14 patch was overwritten (first=%02x %02x)",
          k32_gpa[14], k32_gpa[15]);
    CHECK(check_all_nops(u32_kcb, 6),
          "FILEBACK-CLOBBER: user32 .text (u32_kcb+0x80) patch was overwritten (first=%02x %02x)",
          u32_kcb[0], u32_kcb[1]);
    if (check_thunks) {
        CHECK(check_all_nops(kb_gpa, 6),
              "FILEBACK-CLOBBER: materialized kernelbase!GetProcAddress thunk patch was overwritten (first=%02x %02x)",
              kb_gpa[0], kb_gpa[1]);
        CHECK(check_all_nops(u32_iw, 6),
              "FILEBACK-CLOBBER: materialized user32!IsWindow thunk patch was overwritten (first=%02x %02x)",
              u32_iw[0], u32_iw[1]);
    }

    char *mbuf = (char *)malloc(512 * 1024);
    long fd = mbuf ? linux_openat_ro("/proc/self/maps") : -1;
    CHECK(fd >= 0, "child-fb open /proc/self/maps");
    if (fd >= 0) {
        size_t mlen = 0;
        long r;
        while (mlen + 1 < 512 * 1024 && (r = linux_read(fd, mbuf + mlen, 512 * 1024 - 1 - mlen)) > 0) mlen += (size_t)r;
        linux_close(fd);
        mbuf[mlen] = 0;
        CHECK(maps_has_vma(mbuf, (uintptr_t)k32_gpa, "r-x", "/kernel32.dll"),
              "kernel32!GetProcAddress not file-backed after early patch");
        CHECK(maps_has_vma(mbuf, (uintptr_t)kb_gpa, "r-x", "/kernelbase.dll"),
              "kernelbase!GetProcAddress not file-backed after early patch");
        CHECK(maps_has_vma(mbuf, (uintptr_t)u32_kcb, "r-x", "/user32.dll"),
              "user32 .text not file-backed after early patch");
        if (check_thunks) {
            CHECK(maps_has_vma(mbuf, (uintptr_t)u32_iw, "r-x", "/user32.dll"),
                  "user32!IsWindow thunk not file-backed after early patch");
        }
    }
    free(mbuf);
    return g_fail != 0;
}

static int match_builtin_hdr(long mfd, uintptr_t base, HMODULE local)
{
    IMAGE_DOS_HEADER ldos, rdos;
    memcpy(&ldos, local, sizeof ldos);
    if (!proc_mem_read(mfd, base, &rdos, sizeof rdos) || rdos.e_magic != 0x5A4Du || rdos.e_lfanew != ldos.e_lfanew)
        return 0;
    IMAGE_NT_HEADERS64 lnt, rnt;
    memcpy(&lnt, (const BYTE *)local + ldos.e_lfanew, sizeof lnt);
    if (!proc_mem_read(mfd, base + (uintptr_t)rdos.e_lfanew, &rnt, sizeof rnt)) return 0;
    return rnt.Signature == IMAGE_NT_SIGNATURE &&
           rnt.OptionalHeader.SizeOfImage == lnt.OptionalHeader.SizeOfImage &&
           rnt.OptionalHeader.CheckSum == lnt.OptionalHeader.CheckSum &&
           rnt.OptionalHeader.DataDirectory[0].VirtualAddress == lnt.OptionalHeader.DataDirectory[0].VirtualAddress &&
           rnt.OptionalHeader.DataDirectory[0].Size == lnt.OptionalHeader.DataDirectory[0].Size;
}

static void find_child_builtins_via_maps(unsigned long lpid, long mfd, HMODULE pk32, HMODULE pkb, HMODULE pu32,
                                         uintptr_t *out_k32, uintptr_t *out_kb, uintptr_t *out_u32)
{
    char p[64];
    snprintf(p, sizeof p, "/proc/%lu/maps", lpid);
    long fd = linux_openat_ro(p);
    if (fd < 0) return;
    char *mbuf = (char *)malloc(512 * 1024);
    if (!mbuf) { linux_close(fd); return; }
    size_t mlen = 0;
    long r;
    while (mlen + 1 < 512 * 1024 && (r = linux_read(fd, mbuf + mlen, 512 * 1024 - 1 - mlen)) > 0) mlen += (size_t)r;
    linux_close(fd);
    mbuf[mlen] = 0;
    for (const char *q = mbuf; q && *q; ) {
        const char *nl = strchr(q, '\n');
        unsigned long long lo = 0, hi = 0;
        char perms[8] = "";
        if (sscanf(q, "%llx-%llx %7s", &lo, &hi, perms) == 3 &&
            perms[0] == 'r' && perms[1] == '-' && perms[2] == '-' &&
            hi - lo == 0x1000ull && lo >= 0x100000000ull) {
            uintptr_t b = (uintptr_t)lo;
            if (!*out_k32 && match_builtin_hdr(mfd, b, pk32)) *out_k32 = b;
            else if (!*out_kb && match_builtin_hdr(mfd, b, pkb)) *out_kb = b;
            else if (!*out_u32 && match_builtin_hdr(mfd, b, pu32)) *out_u32 = b;
            if (*out_k32 && *out_kb && *out_u32) break;
        }
        q = nl ? nl + 1 : NULL;
    }
    free(mbuf);
}

static void test_fileback_clobber_one(int with_relay)
{
    HMODULE pk32 = GetModuleHandleA("kernel32.dll");
    HMODULE pkb = GetModuleHandleA("kernelbase.dll");
    HMODULE pu32 = GetModuleHandleA("user32.dll");
    CHECK(pk32 && pkb && pu32, "parent base handles");
    if (!pk32 || !pkb || !pu32) return;

    char self[MAX_PATH] = "";
    CHECK(GetModuleFileNameA(NULL, self, sizeof self) > 0, "GetModuleFileNameA");
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, with_relay ? "child-fb-relay" : "child-fb");

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawn %s (err=%lu)", with_relay ? "child-fb-relay" : "child-fb", (unsigned long)GetLastError());
    if (!ok) return;

    unsigned long lpid = linux_id((unsigned long)pi.dwProcessId);
    char mem_path[64];
    snprintf(mem_path, sizeof mem_path, "/proc/%lu/mem", lpid);
    long mfd = lpid ? linux_openat(mem_path, 2L /* O_RDWR */) : -1;
    CHECK(mfd >= 0, "open %s", mem_path);

    uintptr_t r_k32 = 0, r_kb = 0, r_u32 = 0;
    DWORD t0 = GetTickCount();
    while (mfd >= 0 && (!r_k32 || !r_kb || !r_u32) && GetTickCount() - t0 < 2000) {
        find_child_builtins_via_maps(lpid, mfd, pk32, pkb, pu32, &r_k32, &r_kb, &r_u32);
        if (!r_k32 || !r_kb || !r_u32) Sleep(5);
    }
    DWORD found_ms = GetTickCount() - t0;
    CHECK(r_k32 && r_kb && r_u32 && found_ms < 450,
          "found child modules during tt_load_exe before file-back (relay=%d ms=%lu k32=%p kb=%p u32=%p)",
          with_relay, (unsigned long)found_ms, (void *)r_k32, (void *)r_kb, (void *)r_u32);
    if (mfd >= 0 && r_k32 && r_kb && r_u32) {
        uintptr_t rva_k32 = (uintptr_t)GetProcAddress(pk32, "GetProcAddress") - (uintptr_t)pk32;
        uintptr_t rva_kb = (uintptr_t)GetProcAddress(pkb, "GetProcAddress") - (uintptr_t)pkb;
        uintptr_t rva_u32_kcb = self_u32_kcb_rva();
        uintptr_t rva_u32_iw = (uintptr_t)GetProcAddress(pu32, "IsWindow") - (uintptr_t)pu32;
        CHECK(rva_u32_kcb != 0 && rva_u32_iw != 0, "resolve parent user32 rvas");
        CHECK(proc_mem_patch_nops(mfd, r_k32 + rva_k32 + 14, 10), "early /proc/pid/mem patch kernel32!GetProcAddress+14");
        if (with_relay) CHECK(proc_mem_patch_nops(mfd, r_kb + rva_kb, 6), "early /proc/pid/mem patch materialized kernelbase!GetProcAddress thunk");
        if (rva_u32_kcb) CHECK(proc_mem_patch_nops(mfd, r_u32 + rva_u32_kcb + 0x80, 6), "early /proc/pid/mem patch user32 .text (u32_kcb+0x80)");
        if (with_relay && rva_u32_iw) CHECK(proc_mem_patch_nops(mfd, r_u32 + rva_u32_iw, 6), "early /proc/pid/mem patch materialized user32!IsWindow thunk");
    }
    if (mfd >= 0) linux_close(mfd);

    DWORD w = WaitForSingleObject(pi.hProcess, 10000);
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(w == WAIT_OBJECT_0 && ec == 0, "%s failed (wait=%lu ec=%lu)",
          with_relay ? "child-fb-relay" : "child-fb", (unsigned long)w, (unsigned long)ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}
#endif

static void test_non_ac_gpac_child(void)
{
    char self[MAX_PATH] = "";
    CHECK(GetModuleFileNameA(NULL, self, sizeof self) > 0, "GetModuleFileNameA");
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" child-gpac", self);
    char saved_eac[256] = "";
    DWORD had_eac = GetEnvironmentVariableA("EAC_LAUNCHERDIR", saved_eac, sizeof saved_eac);
    SetEnvironmentVariableA("EAC_LAUNCHERDIR", NULL);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    if (had_eac) SetEnvironmentVariableA("EAC_LAUNCHERDIR", saved_eac);
    CHECK(ok, "spawn child-gpac");
    if (!ok) return;
    DWORD w = WaitForSingleObject(pi.hProcess, 10000);
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(w == WAIT_OBJECT_0 && ec == 0, "child-gpac failed (wait=%lu ec=%lu)", (unsigned long)w, (unsigned long)ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static void test_ntdll_unix_call_funcs(HMODULE nt)
{
    typedef LONG (WINAPI *udisp_t)(uint64_t, unsigned int, void *);
    const uint64_t *p_handle = (const uint64_t *)(const void *)GetProcAddress(nt, "__wine_unixlib_handle");
    udisp_t *p_udisp = (udisp_t *)(void *)GetProcAddress(nt, "__wine_unix_call_dispatcher");
    CHECK(p_handle && p_udisp && *p_handle && *p_udisp, "resolve __wine_unixlib_handle & __wine_unix_call_dispatcher");
    if (!p_handle || !p_udisp || !*p_handle || !*p_udisp) return;

    uint64_t handle = *p_handle;
    udisp_t udisp = *p_udisp;

    struct { USHORT Length, MaximumLength; WCHAR *Buffer; } us;
    WCHAR wpath[] = L"\\??\\C:\\windows";
    us.Length = (USHORT)((wcslen(wpath)) * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
    us.Buffer = wpath;

    struct { ULONG Length; HANDLE RootDirectory; void *ObjectName; ULONG Attributes; void *SD, *SQOS; } oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    oa.ObjectName = &us;

    struct { const void *attr; char *name; ULONG *size; UINT disposition; } nt2u;
    struct { const char *str; unsigned int len; } dbgw;
    struct { const char *name; char *val; unsigned int len; } genv;
    struct { const char *name; const char *val; } senv;
    struct { char *str; unsigned int size; unsigned int ctx; } ftr;

    char ubuf[512] = "";
    ULONG usz = 0;

    /* 1. Dispatcher call path (x64 & i386): slot 0xd (compat_wine_nt_to_unix_file_name) */
    usz = 2;
    nt2u.attr = &oa; nt2u.name = ubuf; nt2u.size = &usz; nt2u.disposition = 1;
    LONG st = udisp(handle, 0xd, &nt2u);
    CHECK(st == (LONG)0xC0000023 && usz > 2 && usz < sizeof ubuf,
          "udisp[0xd] short buffer: st=%#lx usz=%lu", (unsigned long)st, (unsigned long)usz);

    ULONG need = usz;
    usz = sizeof ubuf;
    st = udisp(handle, 0xd, &nt2u);
    CHECK(st == 0 && ubuf[0] == '/' && usz == need && strlen(ubuf) + 1 == usz,
          "udisp[0xd] translate: st=%#lx path='%s' usz=%lu need=%lu", (unsigned long)st, ubuf, (unsigned long)usz, (unsigned long)need);

    /* 2. Dispatcher call path: slots 0x7, 0x8, 0x9, 0x2, 0xa, and unwired 0x3 */
    int64_t ft = 0;
    st = udisp(handle, 0x7, &ft);
    CHECK(st == 0 && ft > 130000000000000000LL, "udisp[0x7] system_time_precise: st=%#lx ft=%lld", (unsigned long)st, (long long)ft);

    senv.name = "TT_P19_TEST_ENV"; senv.val = "ok19_disp";
    CHECK(udisp(handle, 0x9, &senv) == 0, "udisp[0x9] set_unix_env");
    char ev[32] = "";
    genv.name = "TT_P19_TEST_ENV"; genv.val = ev; genv.len = 2;
    CHECK(udisp(handle, 0x8, &genv) == (LONG)0xC0000023, "udisp[0x8] get_unix_env short");
    genv.len = sizeof ev;
    CHECK(udisp(handle, 0x8, &genv) == 0 && !strcmp(ev, "ok19_disp"), "udisp[0x8] get_unix_env val='%s'", ev);
    senv.val = NULL;
    CHECK(udisp(handle, 0x9, &senv) == 0, "udisp[0x9] unset_unix_env");
    CHECK(udisp(handle, 0x8, &genv) == (LONG)0xC0000100, "udisp[0x8] get_unix_env unset");

    dbgw.str = ""; dbgw.len = 0;
    CHECK(udisp(handle, 0x2, &dbgw) == 0, "udisp[0x2] dbg_write len=0");
    ftr.str = NULL; ftr.size = 0; ftr.ctx = 0;
    CHECK((unsigned int)udisp(handle, 0xa, &ftr) == ~0u, "udisp[0xa] ftrace NULL");
    CHECK(udisp(handle, 0x3, NULL) == (LONG)0xC0000002, "udisp[0x3] unwired -> STATUS_NOT_IMPLEMENTED");

#ifdef _WIN64
    /* 3. Direct SysV call through ntdll.so!__wine_unix_call_funcs[slot](&params) (matches native Linux EAC) */
    typedef LONG (__attribute__((sysv_abi)) *sysv_ucall_t)(void *);
    const sysv_ucall_t *funcs = (const sysv_ucall_t *)(uintptr_t)handle;
    char ubuf2[512] = "";
    ULONG usz2 = 2;
    nt2u.attr = &oa; nt2u.name = ubuf2; nt2u.size = &usz2; nt2u.disposition = 1;
    st = funcs[0xd](&nt2u);
    CHECK(st == (LONG)0xC0000023 && usz2 == need,
          "ntdll.so[0xd] short buffer: st=%#lx usz=%lu need=%lu", (unsigned long)st, (unsigned long)usz2, (unsigned long)need);

    usz2 = sizeof ubuf2;
    st = funcs[0xd](&nt2u);
    CHECK(st == 0 && !strcmp(ubuf2, ubuf) && usz2 == need,
          "ntdll.so[0xd] translate: st=%#lx path='%s' expect='%s'", (unsigned long)st, ubuf2, ubuf);

    CHECK(funcs[0xd](NULL) == (LONG)0xC000000D, "ntdll.so[0xd] NULL args -> INVALID_PARAMETER");
    nt2u.attr = NULL;
    CHECK(funcs[0xd](&nt2u) == (LONG)0xC000000D, "ntdll.so[0xd] NULL attr -> INVALID_PARAMETER");
    CHECK(funcs[0xd]((void *)(uintptr_t)0x1000) == (LONG)0xC0000005, "ntdll.so[0xd] unmapped args -> ACCESS_VIOLATION");

    /* Direct SysV calls for newly wired sibling slots 0x2, 0x7, 0x8, 0x9, 0xa, and unwired 0x3 */
    int64_t ft2 = 0;
    CHECK(funcs[0x7](&ft2) == 0 && ft2 >= ft, "ntdll.so[0x7] system_time_precise ft2=%lld", (long long)ft2);
    CHECK(funcs[0x7](NULL) == (LONG)0xC000000D, "ntdll.so[0x7] NULL -> INVALID_PARAMETER");

    senv.name = "TT_P19_TEST_SO"; senv.val = "ok19_so";
    CHECK(funcs[0x9](&senv) == 0, "ntdll.so[0x9] set_unix_env");
    ev[0] = 0;
    genv.name = "TT_P19_TEST_SO"; genv.val = ev; genv.len = sizeof ev;
    CHECK(funcs[0x8](&genv) == 0 && !strcmp(ev, "ok19_so"), "ntdll.so[0x8] get_unix_env val='%s'", ev);
    senv.val = NULL;
    CHECK(funcs[0x9](&senv) == 0, "ntdll.so[0x9] unset_unix_env");
    CHECK(funcs[0x8](&genv) == (LONG)0xC0000100, "ntdll.so[0x8] get_unix_env unset");

    CHECK(funcs[0x2](&dbgw) == 0, "ntdll.so[0x2] dbg_write len=0");
    CHECK((unsigned int)funcs[0xa](&ftr) == ~0u, "ntdll.so[0xa] ftrace NULL");
    CHECK(funcs[0x3](NULL) == (LONG)0xC0000002, "ntdll.so[0x3] unwired -> STATUS_NOT_IMPLEMENTED");

    /* 4. Pass 20: 14 distinct non-aliased __wine_unix_call_funcs[0..13] addresses */
    for (int i = 0; i < 14; i++) {
        CHECK(funcs[i] != NULL, "ntdll.so[%d] NULL", i);
        for (int j = i + 1; j < 14; j++)
            CHECK(funcs[i] != funcs[j], "ntdll.so[%d]==[%d] aliased (%p)", i, j, (void *)funcs[i]);
    }
    static const int unwired_slots[] = { 0x0, 0x1, 0x3, 0x4, 0x5, 0x6, 0xb, 0xc };
    for (size_t i = 0; i < sizeof unwired_slots / sizeof unwired_slots[0]; i++) {
        int s = unwired_slots[i];
        CHECK(funcs[s](NULL) == (LONG)0xC0000002, "ntdll.so[%#x] unwired ret != STATUS_NOT_IMPLEMENTED", s);
    }
#endif
}

static void test_eos_p20_pe_teb_prologues(HMODULE nt, HMODULE k32, HMODULE kb, int is_relay)
{
    /* 1. wine_sig core DLL FileAlignment == 0x1000, valid non-empty IMPORT & BASERELOC dirs */
    HMODULE mods[3] = { nt, k32, kb };
    const char *names[3] = { "ntdll", "kernel32", "kernelbase" };
    for (int i = 0; i < 3; i++) {
        const BYTE *b = (const BYTE *)mods[i];
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
        const IMAGE_NT_HEADERS *nh = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
        DWORD sz = nh->OptionalHeader.SizeOfImage;
        CHECK(dos->e_lfanew == 0x80u, "p20 %s e_lfanew=%#lx != 0x80", names[i], (unsigned long)dos->e_lfanew);
        CHECK(nh->OptionalHeader.FileAlignment == 0x1000u,
              "p20 %s FileAlignment=%#lx != 0x1000", names[i], (unsigned long)nh->OptionalHeader.FileAlignment);
        IMAGE_DATA_DIRECTORY imp = nh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        IMAGE_DATA_DIRECTORY rel = nh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (i == 0) {
            CHECK(imp.VirtualAddress == 0 && imp.Size == 0,
                  "p24 ntdll DIR_IMPORT expected {0,0}, got (%#lx, %#lx)", (unsigned long)imp.VirtualAddress, (unsigned long)imp.Size);
        } else {
            CHECK(imp.VirtualAddress >= 0x1000u && imp.Size >= sizeof(IMAGE_IMPORT_DESCRIPTOR) &&
                  imp.VirtualAddress + imp.Size <= sz,
                  "p20 %s DIR_IMPORT invalid (%#lx, %#lx)", names[i], (unsigned long)imp.VirtualAddress, (unsigned long)imp.Size);
        }
        CHECK(rel.VirtualAddress >= 0x1000u && rel.Size >= 12u && rel.VirtualAddress + rel.Size <= sz,
              "p20 %s DIR_BASERELOC invalid (%#lx, %#lx)", names[i], (unsigned long)rel.VirtualAddress, (unsigned long)rel.Size);
        if (i == 1 && imp.VirtualAddress >= 0x1000u && imp.VirtualAddress + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= sz) {
            const IMAGE_IMPORT_DESCRIPTOR *d = (const IMAGE_IMPORT_DESCRIPTOR *)(b + imp.VirtualAddress);
            CHECK(d->Name >= 0x1000u && d->Name < sz && _stricmp((const char *)(b + d->Name), "ntdll.dll") == 0,
                  "p20 kernel32 import[0] dll='%s'", (d->Name >= 0x1000u && d->Name < sz) ? (const char *)(b + d->Name) : "bad");
            CHECK(d->FirstThunk >= 0x1000u && d->FirstThunk + sizeof(uintptr_t) <= sz, "p20 kernel32 FirstThunk invalid");
            if (d->FirstThunk >= 0x1000u && d->FirstThunk + sizeof(uintptr_t) <= sz) {
                uintptr_t fn = *(const uintptr_t *)(b + d->FirstThunk);
                const IMAGE_NT_HEADERS *nt_nh = (const IMAGE_NT_HEADERS *)((const BYTE *)nt + ((const IMAGE_DOS_HEADER *)nt)->e_lfanew);
                CHECK(fn >= (uintptr_t)nt && fn < (uintptr_t)nt + nt_nh->OptionalHeader.SizeOfImage,
                      "p20 kernel32 IAT[0]=%p outside ntdll", (void *)fn);
            }
        }
    }

#ifdef _WIN64
    /* 2. TEB+0x378 (64B-aligned syscall_frame != NULL) & TEB+0x33c (mxcsr == 0x1f80) */
    uint8_t *teb = NULL;
    __asm__ volatile("mov %%gs:0x30, %0" : "=r"(teb));
    CHECK(teb != NULL, "p20 TEB self NULL");
    if (teb) {
        void *sf = *(void **)(teb + 0x378);
        uint32_t mxcsr = *(uint32_t *)(teb + 0x33c);
        CHECK(sf != NULL && (((uintptr_t)sf & 63u) == 0), "p20 TEB+0x378=%p (want non-NULL 64B-aligned)", sf);
        CHECK(mxcsr == 0x1f80u, "p20 TEB+0x33c=%#x (want 0x1f80)", mxcsr);
    }

    /* 3. Proton-shaped ntdll export prologues (when not under TITANIA_RELAY) */
    if (!is_relay) {
        const BYTE *wsc = (const BYTE *)(void *)GetProcAddress(nt, "wine_server_call");
        const void *p_uh = (const void *)GetProcAddress(nt, "__wine_unixlib_handle");
        const void *p_ud = (const void *)GetProcAddress(nt, "__wine_unix_call_dispatcher");
        CHECK(wsc && p_uh && p_ud, "p20 resolve wine_server_call/unixlib symbols");
        if (wsc && p_uh && p_ud) {
            static const BYTE head[11] = { 0xBA, 0x03, 0x00, 0x00, 0x00, 0x49, 0x89, 0xC8, 0x48, 0x8B, 0x0D };
            CHECK(memcmp(wsc, head, sizeof head) == 0 && wsc[15] == 0x48 && wsc[16] == 0xFF && wsc[17] == 0x25,
                  "p20 wine_server_call 22-byte inline unixcall wrapper mismatch");
            int32_t d_uh = 0, d_ud = 0;
            memcpy(&d_uh, wsc + 11, 4);
            memcpy(&d_ud, wsc + 18, 4);
            CHECK(wsc + 15 + d_uh == (const BYTE *)p_uh, "p20 wine_server_call handle disp mismatch");
            CHECK(wsc + 22 + d_ud == (const BYTE *)p_ud, "p20 wine_server_call dispatcher disp mismatch");
            typedef unsigned int (__cdecl *wsc_t)(void *);
            CHECK(((wsc_t)(void *)wsc)(NULL) == 0xC0000002u, "p20 wine_server_call(NULL) != STATUS_NOT_IMPLEMENTED");
        }
        const BYTE *uts = (const BYTE *)(void *)GetProcAddress(nt, "RtlUserThreadStart");
        const BYTE *kuad = (const BYTE *)(void *)GetProcAddress(nt, "KiUserApcDispatcher");
        const BYTE *ldr = (const BYTE *)(void *)GetProcAddress(nt, "LdrInitializeThunk");
        const BYTE *kucb = (const BYTE *)(void *)GetProcAddress(nt, "KiUserCallbackDispatcher");
        static const BYTE uts_want[24] = {
            0x48, 0x83, 0xEC, 0x48,
            0x48, 0x89, 0x4C, 0x24, 0x20,
            0x48, 0x89, 0x54, 0x24, 0x28,
            0x49, 0x89, 0xD0, 0x48, 0x89, 0xCA, 0x48, 0x31, 0xC9, 0x90
        };
        static const BYTE kuad_want[22] = { 0x48, 0x8B, 0x0C, 0x24, 0x48, 0x8B, 0x54, 0x24, 0x08, 0x4C, 0x8B, 0x44, 0x24, 0x10, 0x48, 0x8B, 0x44, 0x24, 0x18, 0x49, 0x89, 0xE1 };
        static const BYTE ldr_want[24] = {
            0x48, 0x83, 0xEC, 0x28,
            0x48, 0x89, 0x4C, 0x24, 0x08,
            0x48, 0x89, 0x54, 0x24, 0x10,
            0x4C, 0x89, 0x44, 0x24, 0x18,
            0x48, 0x85, 0xC9, 0xFC, 0x90
        };
        static const BYTE sled_bad[6] = { 0x48, 0x8B, 0xC9, 0x48, 0x8B, 0xD2 };
        static const BYTE kucb_want[24] = {
            0x48, 0x89, 0x4C, 0x24, 0x08,
            0x48, 0x89, 0x54, 0x24, 0x10,
            0x4C, 0x89, 0x44, 0x24, 0x18,
            0x48, 0x8B, 0x44, 0x24, 0x08,
            0x48, 0x85, 0xC0, 0xFC
        };
        CHECK(uts && memcmp(uts, uts_want, sizeof uts_want) == 0, "p22 RtlUserThreadStart prologue mismatch");
        CHECK(kuad && memcmp(kuad, kuad_want, sizeof kuad_want) == 0, "p20 KiUserApcDispatcher prologue mismatch");
        CHECK(ldr && memcmp(ldr, ldr_want, sizeof ldr_want) == 0 && ldr[24] == 0xFF && ldr[25] == 0x25 &&
              memcmp(ldr, sled_bad, sizeof sled_bad) != 0,
              "p22 LdrInitializeThunk non-sled prologue mismatch");
        CHECK(kucb && memcmp(kucb, kucb_want, sizeof kucb_want) == 0, "p22 KiUserCallbackDispatcher prologue mismatch");
        if (kucb) {
            typedef LONG (WINAPI *kucb_t)(ULONG, void *, ULONG);
            CHECK(((kucb_t)(void *)kucb)(0, NULL, 0) == (LONG)0xC0000002u, "p20 KiUserCallbackDispatcher(0) failed");
        }
    }

    /* 4. Pass 21: straight-line Wine/Proton 11 prologues on __wine_syscall_dispatcher & __wine_unix_call_dispatcher
     *    (zero RIP-relative loads and zero branches in the first 32 bytes) + TEB+0x378==0 fault-fallback safety. */
    {
        const void *const *p_sc = (const void *const *)(const void *)GetProcAddress(nt, "__wine_syscall_dispatcher");
        const void *const *p_uc = (const void *const *)(const void *)GetProcAddress(nt, "__wine_unix_call_dispatcher");
        const BYTE *sc = (p_sc && *p_sc) ? (const BYTE *)*p_sc : NULL;
        const BYTE *uc = (p_uc && *p_uc) ? (const BYTE *)*p_uc : NULL;
        static const BYTE sc_want[35] = {
            0x65, 0x48, 0x8B, 0x0C, 0x25, 0x78, 0x03, 0x00, 0x00, /* mov %gs:0x378, %rcx */
            0x4C, 0x89, 0x51, 0x10,                               /* mov %r10, 0x10(%rcx) */
            0x48, 0x89, 0x51, 0x18,                               /* mov %rdx, 0x18(%rcx) */
            0x4C, 0x89, 0x41, 0x20,                               /* mov %r8,  0x20(%rcx) */
            0x4C, 0x89, 0x49, 0x28,                               /* mov %r9,  0x28(%rcx) */
            0x89, 0x81, 0xB0, 0x00, 0x00, 0x00,                   /* mov %eax, 0xb0(%rcx) */
            0x48, 0x8B, 0x49, 0x10,                               /* mov 0x10(%rcx), %rcx */
        };
        static const BYTE uc_want[41] = {
            0x65, 0x4C, 0x8B, 0x1C, 0x25, 0x78, 0x03, 0x00, 0x00, /* mov %gs:0x378, %r11 */
            0x49, 0x89, 0x4B, 0x10,                               /* mov %rcx, 0x10(%r11) */
            0x49, 0x89, 0x53, 0x18,                               /* mov %rdx, 0x18(%r11) */
            0x4D, 0x89, 0x43, 0x20,                               /* mov %r8,  0x20(%r11) */
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00, /* mov %gs:0x30, %rax */
            0x41, 0xC7, 0x83, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, /* movl $0x20000, 0xb4(%r11) */
        };
        CHECK(sc && memcmp(sc, sc_want, sizeof sc_want) == 0,
              "p21 __wine_syscall_dispatcher leading 35B mismatch (b0=%02x %02x %02x %02x)",
              sc ? sc[0] : 0, sc ? sc[1] : 0, sc ? sc[2] : 0, sc ? sc[3] : 0);
        CHECK(uc && memcmp(uc, uc_want, sizeof uc_want) == 0,
              "p21 __wine_unix_call_dispatcher leading 41B mismatch (b0=%02x %02x %02x %02x)",
              uc ? uc[0] : 0, uc ? uc[1] : 0, uc ? uc[2] : 0, uc ? uc[3] : 0);
        /* Verify straight-line instruction stream (zero RIP-rel loads, zero branches) across first 32B */
        const BYTE *disps[2] = { sc, uc };
        const char *dnames[2] = { "__wine_syscall_dispatcher", "__wine_unix_call_dispatcher" };
        for (int di = 0; di < 2; di++) {
            const BYTE *p = disps[di];
            if (!p) continue;
            size_t off = 0;
            int bad_insn = 0;
            while (off < 32) {
                size_t i = off;
                while (i < 48 && (p[i] == 0x65 || p[i] == 0x66 || p[i] == 0xF2 || p[i] == 0xF3)) i++;
                if (i < 48 && (p[i] & 0xF0) == 0x40) i++; /* REX */
                BYTE op = p[i++];
                if ((op >= 0x70 && op <= 0x7F) || op == 0xE8 || op == 0xE9 || op == 0xEB || op == 0x0F) {
                    bad_insn = 1; break;
                }
                if (op != 0x89 && op != 0x8B && op != 0xC7) { bad_insn = 1; break; }
                BYTE modrm = p[i++];
                BYTE mod = (BYTE)(modrm >> 6), rm = (BYTE)(modrm & 7);
                if (mod == 0 && rm == 5) { bad_insn = 1; break; } /* RIP-relative */
                if (mod != 3 && rm == 4) {
                    BYTE sib = p[i++];
                    if (mod == 0 && (sib & 7) == 5) i += 4; /* disp32 absolute (e.g. %gs:0x378) */
                }
                if (mod == 1) i += 1;
                else if (mod == 2) i += 4;
                if (op == 0xC7) i += 4; /* imm32 */
                off = i;
            }
            CHECK(!bad_insn && off >= 32, "p21 %s has branch/RIP-rel in first 32B (off=%zu bad=%d)",
                  dnames[di], off, bad_insn);
        }
        /* Live TEB+0x378 == 0 fault-recovery check for both dispatchers */
        if (teb) {
            typedef LONG (WINAPI *nt_close_t)(HANDLE);
            typedef LONG (WINAPI *udisp_t)(uint64_t, unsigned int, void *);
            nt_close_t pClose = (nt_close_t)(void *)GetProcAddress(nt, "NtClose");
            const uint64_t *p_uh = (const uint64_t *)(const void *)GetProcAddress(nt, "__wine_unixlib_handle");
            void *saved_sf = *(void **)(teb + 0x378);
            *(void **)(teb + 0x378) = NULL;
            LONG c_st = pClose ? pClose((HANDLE)(uintptr_t)0x14401440u) : 0;
            int64_t ft_fb = 0;
            LONG u_st = (p_uh && *p_uh && uc) ? ((udisp_t)(const void *)uc)(*p_uh, 0x7, &ft_fb) : -1;
            *(void **)(teb + 0x378) = saved_sf;
            CHECK(c_st == (LONG)0xC0000008, "p21 TEB+0x378==0 syscall fallback st=%#lx", (unsigned long)c_st);
            CHECK(u_st == 0 && ft_fb > 130000000000000000LL, "p21 TEB+0x378==0 udisp fallback st=%#lx", (unsigned long)u_st);
        }
    }
#else
    (void)is_relay;
#endif
}

int main(int argc, char **argv)
{
    /* Force static imports: shell32 (pulls user32/gdi32/win32u) BEFORE version.dll (slow DLL for child-fb). */
    volatile int never = 0;
    if (never) {
        int n = 0;
        CommandLineToArgvW(L"a", &n);
        IsWindow(NULL);
        GetFileVersionInfoSizeA("x", NULL);
    }

    if (argc > 1 && !strcmp(argv[1], "child-gpac")) return run_child_gpac();
#ifdef _WIN64
    if (argc > 1 && !strcmp(argv[1], "child-fb")) return run_child_fb(0);
    if (argc > 1 && !strcmp(argv[1], "child-fb-relay")) return run_child_fb(1);
    if (argc > 1 && !strcmp(argv[1], "child-pre-k32")) return 0;
#endif

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(k32 && kb && nt, "base handles");

    /* Run EOS raw-mprotect hook test BEFORE anything calls VirtualProtect on kernelbase/ntdll */
    if (k32 && kb && nt) {
        test_eos_raw_mprotect_hooks(k32, kb, nt);
        test_ntdll_unix_call_funcs(nt);
        test_eos_p20_pe_teb_prologues(nt, k32, kb, argc > 1 && !strcmp(argv[1], "relay"));
    }
#ifdef _WIN64
    test_fileback_clobber_one(argc > 1 && !strcmp(argv[1], "relay"));
#endif
    test_non_ac_gpac_child();

    if (g_fail) {
        fprintf(stderr, "TEST_NW_EAC_HOOKS_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_NW_EAC_HOOKS_1440 OK\n");
    return 0;
}
